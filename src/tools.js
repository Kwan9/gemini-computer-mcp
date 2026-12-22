import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {
  BINS, DSH, WSL_DEFAULT_DISTRO, DEFAULT_CWD, ALLOWED_ROOTS, LOG_DIR,
  resolveCwd, clampTimeout, MAX_TIMEOUT_SEC, WORKSPACE_ROOTS, MCP_MODE,
  VERIFY_PROFILES_FILE, LSP_COMMAND, LSP_ARGS, TOOL_PROFILE, SSH_HOSTS,
  AUDIT_LOG, TELEMETRY_LOG, TELEMETRY_ENABLED, OUTPUT_BUDGET_CHARS,
  WORKSPACE_MODES, getWorkspaceSettings, updateWorkspaceSettings,
} from './config.js';
import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import crypto from 'node:crypto';
import { runProcess, formatResult, audit, buildChildEnv } from './runner.js';
import { startJob, getJobStatus, waitForJob, listJobs, getJobOutput, killJob, cleanupJobs, listJobEvents } from './jobs.js';
import { readStoredResult, usageStats } from './telemetry.js';

const COMMON_PROPS = {
  cwd: { type: 'string', description: 'Optional working directory (absolute path, or relative to the server default cwd).' },
  timeout_sec: { type: 'integer', description: 'Optional timeout in seconds (1-600, default 60).' },
};

const SHELL_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
};

function requireString(args, key) {
  const value = args[key];
  if (typeof value !== 'string' || value.trim() === '') {
    throw new Error(`"${key}" is required and must be a non-empty string`);
  }
  return value;
}

function optionalString(args, key) {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new Error(`"${key}" must be a string`);
  return value;
}

function missingBinary(name, hint) {
  return { text: `[${name}] ERROR: required executable not found. ${hint}`, isError: true };
}

const PWSH_PRELUDE = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; ";

async function runWithProgress(label, onProgress, fn) {
  if (typeof onProgress !== 'function') return fn();
  const started = Date.now();
  onProgress(0, 1, `Starting ${label}...`);
  const timer = setInterval(() => {
    const sec = Math.floor((Date.now() - started) / 1000);
    onProgress(Math.min(0.95, 0.05 + sec * 0.01), 1, `Running ${label} (${sec}s elapsed)...`);
  }, 500);
  if (typeof timer.unref === 'function') timer.unref();
  try {
    const result = await fn();
    onProgress(1, 1, `Finished ${label}.`);
    return result;
  } finally {
    clearInterval(timer);
  }
}

function buildInvocation(kind, opts = {}) {
  if (kind === 'pwsh') {
    if (!BINS.pwsh) return { error: 'Install PowerShell 7 or set GCM_PWSH to pwsh.exe.' };
    return {
      file: BINS.pwsh,
      args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PWSH_PRELUDE + opts.command],
      env: { POWERSHELL_TELEMETRY_OPTOUT: '1', POWERSHELL_UPDATECHECK: 'Off' },
      label: 'pwsh',
      requiredMode: 'edit',
      commandPreview: opts.command,
    };
  }
  if (kind === 'gitbash') {
    if (!BINS.gitBash) return { error: 'Install Git for Windows or set GCM_GIT_BASH to its bin\\bash.exe.' };
    return {
      file: BINS.gitBash,
      args: ['-c', opts.command],
      env: { CHERE_INVOKING: '1', MSYSTEM: 'MINGW64' },
      label: 'git_bash',
      requiredMode: 'edit',
      commandPreview: opts.command,
    };
  }
  if (kind === 'wsl') {
    if (!BINS.wsl) return { error: 'wsl.exe was not found. Install WSL or set GCM_WSL.' };
    const target = (opts.distro && opts.distro.trim()) || WSL_DEFAULT_DISTRO;
    if (target && !/^[\w.\-]+$/.test(target)) return { error: `invalid WSL distro name: ${target}` };
    return {
      file: BINS.wsl,
      args: target ? ['-d', target, '--', 'bash', '-lc', opts.command] : ['--', 'bash', '-lc', opts.command],
      env: { WSL_UTF8: '1' },
      label: target ? `wsl:${target}` : 'wsl',
      requiredMode: 'edit',
      commandPreview: `[${target}] ${opts.command}`,
    };
  }
  if (kind === 'agy') {
    if (!BINS.agy) return { error: 'Install Antigravity CLI or set GCM_AGY to agy.exe.' };
    const args = ['-p', opts.prompt, '--output-format', 'text'];
    if (opts.skipPermissions) args.push('--dangerously-skip-permissions');
    return {
      file: BINS.agy, args, env: {}, label: 'agy', requiredMode: 'allow-all',
      commandPreview: String(opts.prompt || '').slice(0, 200),
    };
  }
  if (kind === 'dsh') {
    if (!DSH.exe || !DSH.cli) return { error: 'DeepSeek Harness CLI launcher was not found; set GCM_DSH_EXE and GCM_DSH_CLI.' };
    const args = ['--expose-internals', DSH.cli, '--profile', 'headless', '--approval-policy', 'never'];
    if (opts.jsonEvents) args.push('--json');
    if (opts.sessionId) args.push('--session-id', opts.sessionId);
    args.push('-');
    return {
      file: DSH.exe, args, env: { ELECTRON_RUN_AS_NODE: '1' }, stdin: opts.prompt,
      label: 'dsh', requiredMode: 'allow-all', commandPreview: String(opts.prompt || '').slice(0, 200),
    };
  }
  return { error: `unsupported target: ${kind}` };
}

export function classifyAgyError(result) {
  if (!result || result.ok) return null;
  if (result.cancelled) {
    return { category: 'cancelled', exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: 'Process was cancelled by client.' };
  }
  if (result.timedOut) {
    return { category: 'timeout', exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: 'Process timed out before completion.' };
  }
  const stderr = String(result.stderr || '');
  const stdout = String(result.stdout || '');
  const combined = `${stderr}\n${stdout}\n${result.spawnError || ''}`;
  let category = 'execution_error';
  if (/\b429\b|RESOURCE_EXHAUSTED|quota|ai credits?|credits?\s+exhausted|rate[\s_-]?limit|insufficient[\s_-]?credits/i.test(combined)) {
    category = 'quota_exhausted';
  } else if (/\b401\b|\b403\b|unauthenticated|unauthorized|not logged in|login required|sign in|invalid[\s_-]?api[\s_-]?key|auth(?:entication|orization)?\s*(?:failed|error|required|expired)/i.test(combined)) {
    category = 'auth_error';
  }
  const summarySource = (stderr.trim() || stdout.trim() || String(result.spawnError || '').trim());
  const firstLine = summarySource.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || `exit_code=${result.exitCode ?? 'null'}`;
  return { category, exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: firstLine.slice(0, 300) };
}

// Advisory hint appended to shell results when the command looks like file
// reading, searching, listing, or diffing that a dedicated workspace tool
// handles with less output. Never blocks the command; disable with
// GCM_TOOL_HINTS=0.
export function shellToolHint(command) {
  if (process.env.GCM_TOOL_HINTS === '0') return '';
  const cmd = String(command || '');
  const hints = [];
  if (/(^|[;&|]\s*)(cat|head|tail|less|more|type)\s/i.test(cmd) || /\b(Get-Content|gc)\b/i.test(cmd)) {
    hints.push('reading files: use workspace_batch_read (multiple files) or workspace_read (single file, returns sha256 for patch guards)');
  }
  if (/(^|[;&|]\s*)(grep|rg|ag|ack)\s/i.test(cmd) || /\b(Select-String|findstr)\b/i.test(cmd)) {
    hints.push('searching: use workspace_search or workspace_batch_search, start with output_mode="count" or "files" to scope before reading matches');
  }
  if (/(^|[;&|]\s*)(ls|dir|find)\s/i.test(cmd) || /\b(Get-ChildItem|gci)\b/i.test(cmd)) {
    hints.push('listing files: use workspace_list or workspace_glob (gitignore-aware), or workspace_overview for a project summary');
  }
  if (/\bgit\s+diff\b/i.test(cmd)) {
    hints.push('reviewing changes: use git_diff_summary instead of full git diff output');
  }
  if (/\bgit\s+(status|log)\b/i.test(cmd)) {
    hints.push('repository state: use workspace_overview or workspace_util git_history for a compact summary');
  }
  if (!hints.length) return '';
  return `\n[hint] Prefer dedicated tools next time — ${hints.join('; ')}. Shell stays for builds, deploys, and system administration.`;
}

async function runPwsh(command, { cwd, timeoutSec, toolName = 'pwsh', signal, onProgress }) {
  const spec = buildInvocation('pwsh', { command });
  if (spec.error) return missingBinary(toolName, spec.error);
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label) + shellToolHint(command), isError: !res.ok };
}

async function runGitBash(command, { cwd, timeoutSec, toolName = 'git_bash', signal, onProgress }) {
  const spec = buildInvocation('gitbash', { command });
  if (spec.error) return missingBinary(toolName, spec.error);
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label) + shellToolHint(command), isError: !res.ok };
}

async function runWsl(command, { cwd, timeoutSec, distro, toolName = 'wsl', signal, onProgress }) {
  const spec = buildInvocation('wsl', { command, distro });
  if (spec.error) return { text: `[${toolName}] ERROR: ${spec.error}`, isError: true };
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label) + shellToolHint(command), isError: !res.ok };
}

async function runAgy(prompt, { cwd, timeoutSec, skipPermissions, signal, onProgress }) {
  const spec = buildInvocation('agy', { prompt, skipPermissions });
  if (spec.error) return missingBinary('agy', spec.error);
  const res = await runWithProgress('agy', onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, timeoutMs: timeoutSec * 1000, tool: 'agy', commandPreview: spec.commandPreview, signal }));
  let text = formatResult(res, 'agy');
  if (!res.ok) {
    const info = classifyAgyError(res);
    if (info) {
      text += `\n--- agy error ---\nerror_category: ${info.category}\nexit_code: ${info.exitCode ?? 'null'}\nduration_ms: ${info.durationMs}\nsummary: ${info.summary}`;
    }
  }
  return { text, isError: !res.ok };
}

export function classifyDshError(result) {
  if (!result || result.ok) return null;
  if (result.cancelled) {
    return { category: 'cancelled', exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: 'Process was cancelled by client.' };
  }
  if (result.timedOut) {
    return { category: 'timeout', exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: 'Process timed out before completion.' };
  }
  const stderr = String(result.stderr || '');
  const stdout = String(result.stdout || '');
  const combined = `${stderr}\n${stdout}\n${result.spawnError || ''}`;
  let category = 'execution_error';
  if (/MISSING_CREDENTIAL|no API key|DEEPSEEK_API_KEY/i.test(combined)) {
    category = 'missing_credential';
  } else if (/\b429\b|RESOURCE_EXHAUSTED|quota|rate[\s_-]?limit|insufficient[\s_-]?(?:balance|credits)/i.test(combined)) {
    category = 'quota_exhausted';
  } else if (/\b401\b|\b403\b|unauthenticated|unauthorized|invalid[\s_-]?api[\s_-]?key|auth(?:entication|orization)?\s*(?:failed|error|required|expired)/i.test(combined)) {
    category = 'auth_error';
  } else if (/unknown.*session|session.*not found|cannot find session/i.test(combined)) {
    category = 'session_not_found';
  } else if (/managed exclusively by the Electron application/i.test(combined)) {
    category = 'profile_unsupported';
  }
  const summarySource = (stderr.trim() || stdout.trim() || String(result.spawnError || '').trim());
  const firstLine = summarySource.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || `exit_code=${result.exitCode ?? 'null'}`;
  return { category, exitCode: result.exitCode ?? null, durationMs: result.durationMs ?? 0, summary: firstLine.slice(0, 300) };
}

async function runDsh(prompt, { cwd, timeoutSec, sessionId, jsonEvents, signal, onProgress }) {
  const spec = buildInvocation('dsh', { prompt, sessionId, jsonEvents });
  if (spec.error) return missingBinary('dsh', spec.error);
  const res = await runWithProgress('dsh', onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, stdin: spec.stdin, timeoutMs: timeoutSec * 1000, tool: 'dsh', commandPreview: spec.commandPreview, signal }));
  let text = formatResult(res, spec.label);
  if (!res.ok) {
    const info = classifyDshError(res);
    if (info) {
      text += `\n--- dsh error ---\nerror_category: ${info.category}\nexit_code: ${info.exitCode ?? 'null'}\nduration_ms: ${info.durationMs}\nsummary: ${info.summary}`;
    }
  }
  return { text, isError: !res.ok };
}

// The configured mode is the unified authorization: workspace browsing inside a root needs
// no per-tool approval, so these are honestly marked read-only.
const WORKSPACE_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const WORKSPACE_SKIP_DIRS = new Set(['.git', 'node_modules']);
const SENSITIVE_BASENAME = /^(\.env(\..*)?|oauth-store\.json|oauth-token\.json|oauth-credentials\.json|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.*\.(pem|key|pfx|p12|keystore)|credentials.*\.json|.*secret.*)$/i;

export function workspaceRoots() {
  return WORKSPACE_ROOTS.map((entry, index) => {
    let real = entry.path;
    let exists = false;
    try { real = fs.realpathSync(entry.path); exists = fs.statSync(real).isDirectory(); } catch { /* reported below */ }
    return { index, name: path.basename(real) || real, path: entry.path, mode: entry.mode, real, exists };
  });
}

const MODE_RANK = { 'read-only': 0, edit: 1, 'allow-all': 2 };

// Unified authorization check for mutating/delegating tools: the mode of the workspace
// containing cwd governs; outside every workspace the global mode governs. This is an
// authorization boundary, not a sandbox: shell commands can still use absolute paths.
function assertModeAllows(cwd, required, toolName) {
  const resolved = (() => { try { return fs.realpathSync(cwd); } catch { return cwd; } })();
  const owner = workspaceRoots()
    .filter((r) => r.exists && (resolved.toLowerCase() === r.real.toLowerCase()
      || resolved.toLowerCase().startsWith(r.real.toLowerCase() + path.sep)))
    .sort((a, b) => b.real.length - a.real.length)[0];
  const effective = owner ? owner.mode : MCP_MODE;
  if (MODE_RANK[effective] < MODE_RANK[required]) {
    throw new Error(`${toolName} requires mode "${required}" but ${owner ? `workspace "${owner.name}"` : 'the global setting'} is "${effective}"; ask the user to approve workspace_set_mode, or change it on the settings page`);
  }
}

export function selectWorkspace(selector, inputPath) {
  const roots = workspaceRoots();
  if (roots.length === 0) {
    throw new Error('no workspace roots configured; ask the user to approve workspace_add with an existing folder path, or add one on the settings page');
  }
  if (selector !== undefined && selector.trim() !== '') {
    const wanted = selector.trim();
    const byIndex = /^\d+$/.test(wanted) ? roots[Number(wanted)] : undefined;
    const found = byIndex || roots.find((r) => r.name.toLowerCase() === wanted.toLowerCase()
      || r.path.toLowerCase() === path.resolve(wanted).toLowerCase()
      || r.real.toLowerCase() === path.resolve(wanted).toLowerCase());
    if (!found) throw new Error(`unknown workspace "${wanted}"; call workspace_roots to list configured roots`);
    return found;
  }
  if (inputPath && path.isAbsolute(inputPath)) {
    const resolved = path.resolve(inputPath).toLowerCase();
    const found = roots.find((r) => resolved === r.real.toLowerCase()
      || resolved.startsWith(r.real.toLowerCase() + path.sep));
    if (found) return found;
  }
  return roots[0];
}

// Resolve a user-supplied path and prove the real target stays inside the workspace root,
// which also blocks symlink/junction escapes.
export function resolveWorkspacePath(root, inputPath) {
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  const candidate = path.resolve(root.real, inputPath && inputPath.trim() ? inputPath.trim() : '.');
  let real;
  try { real = fs.realpathSync(candidate); } catch { throw new Error(`path does not exist: ${inputPath || '.'}`); }
  const rel = path.relative(root.real, real);
  const inside = rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
  if (!inside) throw new Error(`path is outside workspace root ${root.path}: ${inputPath}`);
  return { real, rel: rel === '' ? '.' : rel };
}

const WORKSPACE_MUTATE_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

export function isInsideRoot(rootReal, targetReal) {
  const rel = path.relative(rootReal, targetReal);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
}

export function isSensitiveRel(rel) {
  const parts = rel.split(/[\\/]/);
  const normalized = parts.join('/').toLowerCase();
  return parts.some((part) => part.toLowerCase() === '.git')
    || normalized.endsWith('config/oauth/config.json')
    || SENSITIVE_BASENAME.test(parts[parts.length - 1] || '');
}

export function assertNotSensitive(rel, action = 'read') {
  if (isSensitiveRel(rel)) {
    throw new Error(`refusing to ${action} sensitive file: ${rel}`);
  }
}

function resolveWorkspaceWritePath(root, inputPath) {
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  const raw = inputPath.trim();
  if (!raw || raw.endsWith('/') || raw.endsWith('\\')) {
    throw new Error(`invalid file path: ${inputPath}`);
  }
  const candidate = path.resolve(root.real, raw);
  if (!isInsideRoot(root.real, candidate)) {
    throw new Error(`path is outside workspace root ${root.path}: ${inputPath}`);
  }
  if (fs.existsSync(candidate)) {
    const real = fs.realpathSync(candidate);
    if (!isInsideRoot(root.real, real)) {
      throw new Error(`path escapes workspace root ${root.path}: ${inputPath}`);
    }
    const rel = path.relative(root.real, real);
    if (rel === '') throw new Error('cannot write to workspace root directory itself');
    if (fs.statSync(real).isDirectory()) throw new Error(`path is a directory: ${rel}`);
    return { target: real, rel, exists: true };
  }
  let ancestor = path.dirname(candidate);
  while (!fs.existsSync(ancestor)) {
    const parent = path.dirname(ancestor);
    if (parent === ancestor) break;
    ancestor = parent;
  }
  if (!fs.existsSync(ancestor)) {
    throw new Error(`parent directory does not exist inside workspace: ${inputPath}`);
  }
  const ancestorReal = fs.realpathSync(ancestor);
  if (!isInsideRoot(root.real, ancestorReal)) {
    throw new Error(`parent path escapes workspace root ${root.path}: ${inputPath}`);
  }
  const tail = path.relative(ancestor, candidate);
  const target = path.resolve(ancestorReal, tail);
  if (!isInsideRoot(root.real, target)) {
    throw new Error(`path escapes workspace root ${root.path}: ${inputPath}`);
  }
  const rel = path.relative(root.real, target);
  if (rel === '') throw new Error('cannot write to workspace root directory itself');
  return { target, rel, exists: false };
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegExp(pattern) {
  const norm = String(pattern || '').replace(/\\/g, '/').replace(/^\.\//, '');
  let re = '^';
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') { re += '(?:.*/)?'; i += 2; }
        else { re += '.*'; i += 1; }
      } else { re += '[^/]*'; }
    } else if (ch === '?') { re += '[^/]'; }
    else if (ch === '{') {
      const end = norm.indexOf('}', i + 1);
      if (end !== -1) {
        re += `(?:${norm.slice(i + 1, end).split(',').map(escapeRegExp).join('|')})`;
        i = end;
      } else { re += '\\{'; }
    } else if (ch === '[') {
      const end = norm.indexOf(']', i + 1);
      if (end !== -1) { re += norm.slice(i, end + 1); i = end; }
      else { re += '\\['; }
    } else { re += escapeRegExp(ch); }
  }
  return new RegExp(re + '$', process.platform === 'win32' ? 'i' : '');
}

const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
const TEXT_FILE_EXTENSIONS = new Set([
  '.txt', '.md', '.json', '.jsonc', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.c', '.h', '.cpp', '.hpp', '.cc', '.hh', '.cs', '.java', '.py', '.rb', '.go',
  '.rs', '.php', '.sh', '.bash', '.ps1', '.bat', '.cmd', '.yml', '.yaml', '.toml',
  '.ini', '.cfg', '.conf', '.xml', '.html', '.css', '.scss', '.sql', '.lua',
  '.cmake', '.mk', '.gradle', '.properties', '.env.example', '.gitignore', '.editorconfig',
]);

function isProbablyTextFile(rel) {
  const base = path.posix.basename(rel).toLowerCase();
  if (['makefile', 'dockerfile', 'cmakelists.txt', '.gitignore', '.editorconfig'].includes(base)) return true;
  return TEXT_FILE_EXTENSIONS.has(path.posix.extname(base));
}

function decodeWorkspaceText(buffer) {
  const hadBom = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  const payload = hadBom ? buffer.subarray(3) : buffer;
  if (payload.subarray(0, 8192).includes(0)) throw new Error('binary file not supported');
  let text;
  try { text = UTF8_FATAL.decode(payload); }
  catch { throw new Error('file is not valid UTF-8'); }
  return { text, hadBom };
}

function encodeWorkspaceText(text, withBom) {
  return Buffer.concat([
    ...(withBom ? [Buffer.from([0xef, 0xbb, 0xbf])] : []),
    Buffer.from(text, 'utf8'),
  ]);
}


function atomicWriteFileSync(target, buffer) {
  const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmp, buffer);
    fs.renameSync(tmp, target);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    throw err;
  }
}

function clampInt(value, fallback, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(min, Math.round(n)), max);
}

// ---- .gitignore handling ----------------------------------------------------
// Listing/search/glob respect .gitignore by default so build output, vendor
// trees and generated files do not flood results or get mistaken for source.
// This is a pragmatic subset of gitignore semantics: comments, negation,
// directory-only patterns, anchored patterns and ** wildcards. The last
// matching pattern wins, and nested .gitignore files scope to their folder.
function parseGitignore(content, scopeRel) {
  const rules = [];
  for (const rawLine of String(content).split(/\r?\n/)) {
    let line = rawLine.replace(/\s+$/, '');
    if (!line || line.startsWith('#')) continue;
    let negated = false;
    if (line.startsWith('!')) { negated = true; line = line.slice(1); }
    else if (line.startsWith('\\!') || line.startsWith('\\#')) line = line.slice(1);
    if (!line) continue;
    const dirOnly = line.endsWith('/');
    if (dirOnly) line = line.slice(0, -1);
    if (!line) continue;
    const anchored = line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    if (!line) continue;
    rules.push({ pattern: line, negated, dirOnly, anchored, scopeRel });
  }
  return rules;
}

function gitignoreRuleMatches(rule, relPosix, isDir) {
  const scope = rule.scopeRel === '.' ? '' : rule.scopeRel;
  let rel = relPosix;
  if (scope) {
    if (rel !== scope && !rel.startsWith(scope + '/')) return false;
    rel = rel.slice(scope.length + 1);
    if (!rel) return false;
  }
  const parts = rel.split('/');
  // A pattern matching any parent directory ignores everything below it.
  for (let depth = 1; depth <= parts.length; depth += 1) {
    const candidate = parts.slice(0, depth).join('/');
    const candidateIsDir = depth < parts.length || isDir;
    if (rule.dirOnly && !candidateIsDir) continue;
    if (rule.anchored) {
      if (globToRegExp(rule.pattern).test(candidate)) return true;
    } else if (globToRegExp(rule.pattern).test(parts[depth - 1])) {
      return true;
    }
  }
  return false;
}

function createIgnoreMatcher(root, includeIgnored) {
  if (includeIgnored) return () => false;
  const cache = new Map();
  const rulesForDir = (dirRelPosix) => {
    if (cache.has(dirRelPosix)) return cache.get(dirRelPosix);
    let rules = [];
    try {
      const file = dirRelPosix === '.' ? path.join(root.real, '.gitignore')
        : path.join(root.real, ...dirRelPosix.split('/'), '.gitignore');
      rules = parseGitignore(fs.readFileSync(file, 'utf8'), dirRelPosix);
    } catch { rules = []; }
    cache.set(dirRelPosix, rules);
    return rules;
  };
  return (relPosix, isDir) => {
    if (!relPosix || relPosix === '.') return false;
    const parts = relPosix.split('/');
    let ignored = false;
    // Root rules first, then each ancestor folder's rules, so deeper
    // .gitignore files and later patterns override earlier ones.
    const scopes = ['.'];
    for (let i = 1; i < parts.length; i += 1) scopes.push(parts.slice(0, i).join('/'));
    for (const scope of scopes) {
      for (const rule of rulesForDir(scope)) {
        if (gitignoreRuleMatches(rule, relPosix, isDir)) ignored = !rule.negated;
      }
    }
    return ignored;
  };
}

function toPosix(rel) {
  return rel.split(path.sep).join('/');
}

function workspaceRootsTool() {
  const roots = workspaceRoots();
  const structuredContent = {
    count: roots.length,
    roots: roots.map((r) => ({ index: r.index, name: r.name, path: r.path, mode: r.mode, exists: r.exists })),
  };
  if (roots.length === 0) {
    return { text: 'No workspace roots configured. Ask the user to approve workspace_add with an existing folder path, or add one on the settings page.', isError: false, structuredContent };
  }
  const lines = roots.map((r) => `[${r.index}] ${r.name}  ${r.path}  mode=${r.mode}${r.exists ? '' : '  (MISSING)'}`);
  return { text: ['Configured workspace roots (use the name or index as "workspace"):', ...lines].join('\n'), isError: false, structuredContent };
}

function workspaceList(args) {
  const inputPath = optionalString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  if (!fs.statSync(real).isDirectory()) throw new Error(`not a directory: ${rel} (use workspace_read for files)`);
  const recursive = args.recursive === true;
  const maxDepth = recursive ? clampInt(args.max_depth, 3, 1, 5) : 1;
  const maxEntries = clampInt(args.max_entries, 200, 1, 1000);
  const includeIgnored = args.include_ignored === true;
  const isIgnored = createIgnoreMatcher(root, includeIgnored);
  const lines = [];
  const items = [];
  let truncated = false;
  let skippedIgnored = 0;
  if (recursive && BINS.rg) {
    const { files } = collectWorkspaceFiles(root, { includeIgnored, maxFiles: 20000, startRel: rel });
    const prefix = rel === '.' ? '' : `${toPosix(rel)}/`;
    const seenDirs = new Set();
    for (const file of files) {
      const relPosix = toPosix(file.rel);
      const sub = prefix && relPosix.startsWith(prefix) ? relPosix.slice(prefix.length) : relPosix;
      const parts = sub.split('/');
      if (parts.length > maxDepth) continue;
      for (let d = 1; d < parts.length; d += 1) {
        const dirRel = parts.slice(0, d).join('/');
        if (seenDirs.has(dirRel)) continue;
        seenDirs.add(dirRel);
        if (lines.length >= maxEntries) { truncated = true; break; }
        lines.push(`d ${dirRel}/`);
        items.push({ path: dirRel, kind: 'd', size: 0, mtime: '' });
      }
      if (truncated) break;
      if (lines.length >= maxEntries) { truncated = true; break; }
      const mtimeStr = file.mtimeMs ? new Date(file.mtimeMs).toISOString().slice(0, 10) : '';
      lines.push(`f ${sub} ${file.size}${mtimeStr ? ` ${mtimeStr}` : ''}`);
      items.push({ path: sub, kind: 'f', size: file.size, mtime: mtimeStr });
    }
    const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\npath: ${rel} (recursive, depth ${maxDepth}, engine=ripgrep)${includeIgnored ? ' (include_ignored=true)' : ''}`;
    return {
      text: [header, ...lines, ...(truncated ? [`... truncated at ${maxEntries} entries; narrow the path or raise max_entries`] : [])].join('\n'),
      isError: false,
      structuredContent: { workspace: root.name, path: rel, recursive, truncated, count: items.length, skipped_ignored: 0, entries: items },
    };
  }
  const walk = (dir, dirRel, depth) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (lines.length >= maxEntries) { truncated = true; return; }
      const entryRel = dirRel === '.' ? entry.name : path.join(dirRel, entry.name);
      if (isIgnored(toPosix(entryRel), entry.isDirectory())) { skippedIgnored += 1; continue; }
      let stat = null;
      try { stat = fs.lstatSync(path.join(dir, entry.name)); } catch { /* dangling link */ }
      const kind = entry.isSymbolicLink() ? 'l' : entry.isDirectory() ? 'd' : 'f';
      const sizeBytes = kind === 'f' && stat ? stat.size : 0;
      const mtimeStr = stat ? stat.mtime.toISOString().slice(0, 10) : '';
      const size = kind === 'f' && stat ? ` ${stat.size}` : '';
      const mtime = mtimeStr ? ` ${mtimeStr}` : '';
      lines.push(`${kind} ${entryRel}${kind === 'd' ? path.sep : ''}${size}${mtime}`);
      items.push({ path: entryRel.split(path.sep).join('/'), kind, size: sizeBytes, mtime: mtimeStr });
      if (recursive && depth < maxDepth && entry.isDirectory() && !entry.isSymbolicLink()
          && !WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) {
        walk(path.join(dir, entry.name), entryRel, depth + 1);
        if (truncated) return;
      }
    }
  };
  walk(real, rel, 1);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\npath: ${rel}${recursive ? ` (recursive, depth ${maxDepth}, .git/node_modules skipped)` : ''}${includeIgnored ? ' (include_ignored=true)' : ` (gitignored skipped: ${skippedIgnored})`}`;
  return {
    text: [header, ...lines, ...(truncated ? [`... truncated at ${maxEntries} entries; narrow the path or raise max_entries`] : [])].join('\n'),
    isError: false,
    structuredContent: { workspace: root.name, path: rel, recursive, truncated, count: items.length, skipped_ignored: skippedIgnored, entries: items },
  };
}

function workspaceRead(args) {
  const inputPath = requireString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  assertNotSensitive(rel);
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw new Error(`not a file: ${rel} (use workspace_list for directories)`);
  if (stat.size > 2_000_000) throw new Error(`file is ${stat.size} bytes; workspace_read is limited to 2 MB text files`);
  const buffer = fs.readFileSync(real);
  const expectedSha = optionalString(args, 'expected_sha256');
  const currentSha = crypto.createHash('sha256').update(buffer).digest('hex');
  if (expectedSha && currentSha.toLowerCase() !== expectedSha.trim().toLowerCase()) {
    throw new Error(`sha256 mismatch for ${rel}: file changed since it was read (expected ${expectedSha.trim()}, current ${currentSha}); re-read before patching`);
  }
  if (buffer.subarray(0, 8192).includes(0)) throw new Error(`binary file not supported: ${rel}`);
  const hasBom = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  const payload = hasBom ? buffer.subarray(3) : buffer;
  let decoded;
  let validUtf8 = true;
  try {
    decoded = UTF8_FATAL.decode(payload);
  } catch {
    validUtf8 = false;
    decoded = payload.toString('utf8');
  }
  const allLines = decoded.split(/\r?\n/);
  const startLine = clampInt(args.start_line, 1, 1, Math.max(1, allLines.length));
  const maxLines = clampInt(args.max_lines, 400, 1, 2000);
  const maxChars = clampInt(args.max_chars, 60000, 1000, 120000);
  let body = allLines.slice(startLine - 1, startLine - 1 + maxLines)
    .map((line, i) => `${startLine + i}: ${line}`).join('\n');
  let note = '';
  if (body.length > maxChars) { body = body.slice(0, maxChars); note = `\n... truncated at ${maxChars} chars; continue with start_line`; }
  const endLine = Math.min(allLines.length, startLine + maxLines - 1);
  const encInfo = validUtf8 ? `bom=${hasBom ? 'yes' : 'no'}` : `bom=${hasBom ? 'yes' : 'no'}, encoding=invalid-utf8`;
  const warning = validUtf8 ? '' : '\nWARNING: file contains invalid UTF-8 byte sequences (decoded with replacement chars U+FFFD).';
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (${stat.size} bytes, ${encInfo}, lines ${startLine}-${endLine} of ${allLines.length}, sha256=${sha256})${warning}`;
  return { text: `${header}\n${body}${note}`, isError: false };
}

// Optional ripgrep engine: used automatically when rg is installed (GCM_RG or
// PATH), with the built-in Node walker as fallback. Same output shape either way.
const searchCache = new Map();

function rgSearch(root, rel, query, opts) {
  const { isRegex, caseSensitive, globStr, maxResults, maxChars, maxFileBytes, contextLines, outputMode, includeIgnored } = opts;
  const rgArgs = [
    '--no-heading', '--with-filename', '--line-number', '--color=never',
    '--hidden', '--max-filesize', String(maxFileBytes),
    '--max-columns', '300', '--max-columns-preview',
  ];
  if (!isRegex) rgArgs.push('--fixed-strings');
  if (!caseSensitive) rgArgs.push('--ignore-case');
  if (includeIgnored) rgArgs.push('--no-ignore');
  if (globStr && globStr.trim()) rgArgs.push('--glob', globStr.trim());
  for (const dir of WORKSPACE_SKIP_DIRS) rgArgs.push('--glob', `!${dir}/**`);
  if (outputMode === 'lines' && contextLines > 0) rgArgs.push('--context', String(contextLines));
  if (outputMode !== 'lines') rgArgs.push('--count');
  rgArgs.push('--', query, rel === '.' ? '.' : rel);

  const res = spawnSync(BINS.rg, rgArgs, {
    cwd: root.real, encoding: 'utf8', timeout: 25000, windowsHide: true, maxBuffer: 32 * 1024 * 1024,
    env: buildChildEnv(),
  });
  if (res.error) throw res.error;
  if (res.status !== 0 && res.status !== 1) {
    throw new Error(`ripgrep failed (${res.status}): ${(res.stderr || '').trim().slice(0, 300)}`);
  }
  const normalizeRel = (file) => toPosix(file).replace(/^\.\//, '');
  const hits = [];
  const matchItems = [];
  const fileCounts = new Map();
  let totalMatches = 0;
  let totalChars = 0;
  let truncated = false;

  for (const rawLine of (res.stdout || '').split(/\r?\n/)) {
    if (!rawLine || rawLine === '--') {
      if (rawLine === '--' && outputMode === 'lines' && hits.length && matchItems.length < maxResults) hits.push('--');
      continue;
    }
    if (outputMode !== 'lines') {
      const match = rawLine.match(/^(.*):(\d+)$/);
      if (!match) continue;
      const file = normalizeRel(match[1]);
      if (isSensitiveRel(file)) continue;
      const count = Number(match[2]);
      fileCounts.set(file, count);
      totalMatches += count;
      continue;
    }
    const match = rawLine.match(/^(.*?)([:\-])(\d+)\2(.*)$/);
    if (!match) continue;
    const file = normalizeRel(match[1]);
    if (isSensitiveRel(file)) continue;
    const isMatchLine = match[2] === ':';
    const lineNo = Number(match[3]);
    const snippet = match[4].slice(0, 300);
    if (isMatchLine) {
      totalMatches += 1;
      fileCounts.set(file, (fileCounts.get(file) || 0) + 1);
      if (matchItems.length >= maxResults) { truncated = true; continue; }
      matchItems.push({ path: file, line: lineNo, snippet });
    }
    if (matchItems.length > maxResults) continue;
    const formatted = `${file}:${lineNo}${isMatchLine ? ':' : '-'} ${snippet}`;
    if (totalChars + formatted.length > maxChars) { truncated = true; continue; }
    hits.push(formatted);
    totalChars += formatted.length + 1;
  }
  if (outputMode === 'lines' && totalMatches > matchItems.length) truncated = true;

  const filesWithMatches = fileCounts.size;
  // Approximate the Node walker's scanned/skipped_ignored accounting with
  // ripgrep's own file listing (same ignore rules), so structuredContent
  // means the same thing on both engines.
  const countFiles = (extraArgs) => {
    const listArgs = ['--files', '--hidden', ...extraArgs];
    if (globStr && globStr.trim()) listArgs.push('--glob', globStr.trim());
    for (const dir of WORKSPACE_SKIP_DIRS) listArgs.push('--glob', `!${dir}/**`);
    listArgs.push('--', rel === '.' ? '.' : rel);
    const listed = spawnSync(BINS.rg, listArgs, {
      cwd: root.real, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024, windowsHide: true, env: buildChildEnv(),
    });
    if (listed.error || (listed.status !== 0 && listed.status !== 1)) return 0;
    return (listed.stdout || '').split(/\r?\n/).filter(Boolean)
      .filter((file) => !isSensitiveRel(normalizeRel(file))).length;
  };
  const scannedFiles = countFiles(includeIgnored ? ['--no-ignore'] : []);
  const skippedIgnored = includeIgnored ? 0 : Math.max(0, countFiles(['--no-ignore']) - scannedFiles);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nsearch: ${isRegex ? 'regex' : 'text'} "${query}" in ${rel} (engine=ripgrep, scanned=${scannedFiles}, gitignored_skipped=${skippedIgnored}, matches=${totalMatches}, files=${filesWithMatches}, output_mode=${outputMode})`;
  let bodyLines;
  if (outputMode === 'count') {
    bodyLines = [`total_matches: ${totalMatches}`, `files_with_matches: ${filesWithMatches}`];
  } else if (outputMode === 'files') {
    const sorted = [...fileCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    if (sorted.length > maxResults) truncated = true;
    bodyLines = sorted.slice(0, maxResults).map(([file, count]) => `${file}: ${count}`);
    if (bodyLines.length === 0) bodyLines = ['(no matches)'];
  } else {
    bodyLines = hits.length ? hits : ['(no matches)'];
  }
  const out = [header, ...bodyLines];
  if (truncated) out.push(`... truncated (max_results=${maxResults} / max_chars=${maxChars}); narrow path or query`);
  return {
    text: out.join('\n'),
    isError: false,
    structuredContent: {
      workspace: root.name, query, is_regex: isRegex,
      scanned_files: scannedFiles, skipped_files: 0, skipped_ignored: skippedIgnored,
      match_count: outputMode === 'lines' ? matchItems.length : totalMatches,
      files_with_matches: filesWithMatches, output_mode: outputMode,
      truncated, matches: matchItems,
    },
  };
}

// JS RegExp rejects PCRE inline flag groups like (?i); models emit them often.
// Strip leading (?flags) / (?flags:...) and return the equivalent JS flags.
function normalizeInlineFlags(pattern) {
  const rest = String(pattern);
  const group = rest.match(/^\(\?([imsux-]+)\)/);
  if (group) {
    return { pattern: rest.slice(group[0].length), flags: group[1].replace(/[-xu]/g, '') };
  }
  const scoped = rest.match(/^\(\?([imsux-]+):([\s\S]*)\)$/);
  if (scoped) {
    return { pattern: scoped[2], flags: scoped[1].replace(/[-xu]/g, '') };
  }
  return { pattern: rest, flags: '' };
}

function workspaceSearch(args, onProgress) {
  const query = requireString(args, 'query');
  const inputPath = optionalString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  if (!fs.statSync(real).isDirectory()) throw new Error(`not a directory: ${rel}`);
  const isRegex = args.is_regex === true;
  const caseSensitive = args.case_sensitive === true;
  const globStr = optionalString(args, 'glob');
  const globRe = globStr && globStr.trim() ? globToRegExp(globStr.trim()) : null;
  const maxResults = clampInt(args.max_results, 100, 1, 500);
  const maxChars = clampInt(args.max_chars, 60000, 1000, 120000);
  const maxFileBytes = clampInt(args.max_file_bytes, 2_000_000, 1024, 5_000_000);
  const contextLines = clampInt(args.context_lines, 0, 0, 5);
  const outputMode = optionalString(args, 'output_mode') || 'lines';
  if (!['lines', 'files', 'count'].includes(outputMode)) {
    throw new Error('"output_mode" must be one of: lines, files, count');
  }
  const includeIgnored = args.include_ignored === true;
  const isIgnored = createIgnoreMatcher(root, includeIgnored);

  let matcher;
  try {
    const norm = isRegex ? normalizeInlineFlags(query) : { pattern: escapeRegExp(query), flags: '' };
    matcher = new RegExp(norm.pattern, [...new Set((caseSensitive ? '' : 'i') + norm.flags)].join(''));
  } catch (err) {
    throw new Error(`invalid regex "${query}": ${err.message}`);
  }

  const engine = optionalString(args, 'engine') || 'auto';
  if (!['auto', 'node', 'ripgrep'].includes(engine)) {
    throw new Error('"engine" must be one of: auto, node, ripgrep');
  }
  const cacheTtlSec = clampInt(args.cache_ttl_sec, Number(process.env.GCM_SEARCH_CACHE_TTL_SEC ?? 30), 0, 300);
  const cacheKey = cacheTtlSec > 0
    ? JSON.stringify([root.real, rel, query, isRegex, caseSensitive, globStr, maxResults, maxChars, maxFileBytes, contextLines, outputMode, includeIgnored, engine])
    : null;
  if (cacheKey) {
    const cached = searchCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.result, text: `${cached.result.text}\n(cached result, ttl=${cacheTtlSec}s)` };
    }
  }
  const finishSearch = (result) => {
    if (cacheKey) {
      if (searchCache.size >= 100) searchCache.clear();
      searchCache.set(cacheKey, { result, expiresAt: Date.now() + cacheTtlSec * 1000 });
    }
    return result;
  };
  if (engine !== 'node' && BINS.rg) {
    try {
      return finishSearch(rgSearch(root, rel, query, {
        isRegex, caseSensitive, globStr, maxResults, maxChars, maxFileBytes, contextLines, outputMode, includeIgnored,
      }));
    } catch {
      if (engine === 'ripgrep') throw new Error('ripgrep engine failed; retry with engine=node');
      // auto: fall through to the built-in walker
    }
  } else if (engine === 'ripgrep') {
    throw new Error('ripgrep is not installed or not on PATH (set GCM_RG); use engine=auto or node');
  }

  const hits = [];
  const matchItems = [];
  const fileCounts = new Map();
  let totalMatches = 0;
  let scannedFiles = 0;
  let skippedFiles = 0;
  let skippedIgnored = 0;
  let totalChars = 0;
  let truncated = false;
  const MAX_COUNTED_MATCHES = 100000;

  const walk = (dir, dirRel) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    } catch { return; }
    for (const entry of entries) {
      if (truncated && outputMode === 'lines') return;
      if (entry.isSymbolicLink()) continue;
      const entryRel = dirRel === '.' ? entry.name : path.join(dirRel, entry.name);
      const posixRel = toPosix(entryRel);
      if (isIgnored(posixRel, entry.isDirectory())) { skippedIgnored += 1; continue; }
      const entryFull = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        walk(entryFull, entryRel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isSensitiveRel(entryRel)) { skippedFiles += 1; continue; }
      if (globRe && !globRe.test(posixRel) && !globRe.test(entry.name)) continue;
      let stat;
      try { stat = fs.statSync(entryFull); } catch { continue; }
      if (stat.size > maxFileBytes) { skippedFiles += 1; continue; }
      let realFile;
      try { realFile = fs.realpathSync(entryFull); } catch { continue; }
      if (!isInsideRoot(root.real, realFile)) { skippedFiles += 1; continue; }
      let buffer;
      try { buffer = fs.readFileSync(realFile); } catch { continue; }
      if (buffer.subarray(0, 8192).includes(0)) { skippedFiles += 1; continue; }
      scannedFiles += 1;
      if (typeof onProgress === 'function' && scannedFiles % 25 === 0) {
        onProgress(scannedFiles, 0, `Scanned ${scannedFiles} files (${totalMatches} matches)...`);
      }
      const lines = buffer.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        if (!matcher.test(lines[i])) continue;
        totalMatches += 1;
        fileCounts.set(posixRel, (fileCounts.get(posixRel) || 0) + 1);
        if (totalMatches >= MAX_COUNTED_MATCHES) { truncated = true; return; }
        if (outputMode !== 'lines') continue;
        if (matchItems.length >= maxResults) { truncated = true; return; }
        const snippet = lines[i].length > 300 ? lines[i].slice(0, 300) + '...' : lines[i];
        const block = [];
        if (contextLines > 0 && hits.length > 0) block.push('--');
        for (let j = Math.max(0, i - contextLines); j < i; j += 1) {
          block.push(`${posixRel}:${j + 1}- ${lines[j].slice(0, 300)}`);
        }
        block.push(`${posixRel}:${i + 1}: ${snippet}`);
        for (let j = i + 1; j <= Math.min(lines.length - 1, i + contextLines); j += 1) {
          block.push(`${posixRel}:${j + 1}- ${lines[j].slice(0, 300)}`);
        }
        const blockText = block.join('\n');
        if (totalChars + blockText.length > maxChars) { truncated = true; return; }
        hits.push(blockText);
        matchItems.push({ path: posixRel, line: i + 1, snippet });
        totalChars += blockText.length + 1;
      }
    }
  };

  walk(real, rel);
  const filesWithMatches = fileCounts.size;
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nsearch: ${isRegex ? 'regex' : 'text'} "${query}" in ${rel} (scanned=${scannedFiles}, skipped=${skippedFiles}, gitignored_skipped=${skippedIgnored}, matches=${totalMatches}, files=${filesWithMatches}, output_mode=${outputMode})`;
  let bodyLines;
  if (outputMode === 'count') {
    bodyLines = [`total_matches: ${totalMatches}`, `files_with_matches: ${filesWithMatches}`];
  } else if (outputMode === 'files') {
    const sorted = [...fileCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    if (sorted.length > maxResults) truncated = true;
    bodyLines = sorted.slice(0, maxResults).map(([file, count]) => `${file}: ${count}`);
    if (bodyLines.length === 0) bodyLines = ['(no matches)'];
  } else {
    bodyLines = hits.length ? hits : ['(no matches)'];
  }
  const out = [header, ...bodyLines];
  if (truncated) out.push(`... truncated (max_results=${maxResults} / max_chars=${maxChars}); narrow path or query`);
  if (typeof onProgress === 'function') onProgress(scannedFiles, scannedFiles, `Search complete: ${totalMatches} matches across ${scannedFiles} files.`);
  return finishSearch({
    text: out.join('\n'),
    isError: false,
    structuredContent: {
      workspace: root.name, query, is_regex: isRegex,
      scanned_files: scannedFiles, skipped_files: skippedFiles, skipped_ignored: skippedIgnored,
      match_count: outputMode === 'lines' ? matchItems.length : totalMatches,
      files_with_matches: filesWithMatches, output_mode: outputMode,
      truncated, matches: matchItems,
    },
  });
}

function workspaceGlob(args) {
  const pattern = requireString(args, 'pattern');
  const inputPath = optionalString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  if (!fs.statSync(real).isDirectory()) throw new Error(`not a directory: ${rel}`);
  const maxEntries = clampInt(args.max_entries, 200, 1, 1000);
  const includeIgnored = args.include_ignored === true;
  const re = globToRegExp(pattern.trim());
  // ripgrep file listing when available: the Node walker takes minutes on
  // large trees, rg --files is sub-second with the same ignore rules.
  if (BINS.rg) {
    const rgArgs = ['--files', '--hidden'];
    if (includeIgnored) rgArgs.push('--no-ignore');
    for (const dir of WORKSPACE_SKIP_DIRS) rgArgs.push('--glob', `!${dir}/**`);
    rgArgs.push('--', rel === '.' ? '.' : rel);
    const res = spawnSync(BINS.rg, rgArgs, {
      cwd: root.real, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024, windowsHide: true, env: buildChildEnv(),
    });
    if (!res.error && (res.status === 0 || res.status === 1)) {
      const all = (res.stdout || '').split(/\r?\n/).filter(Boolean)
        .map((file) => toPosix(file).replace(/^\.\//, ''))
        .filter((file) => !isSensitiveRel(file) && re.test(file))
        .sort();
      const matches = all.slice(0, maxEntries);
      const truncated = all.length > maxEntries;
      const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nglob: "${pattern}" in ${rel} (engine=ripgrep, matches=${matches.length}, .git/node_modules/sensitive skipped)`;
      const out = [header, ...(matches.length ? matches : ['(no matches)'])];
      if (truncated) out.push(`... truncated at max_entries=${maxEntries}; narrow pattern or path`);
      return {
        text: out.join('\n'),
        isError: false,
        structuredContent: { workspace: root.name, pattern, truncated, count: matches.length, skipped_ignored: 0, matches },
      };
    }
  }
  const isIgnored = createIgnoreMatcher(root, includeIgnored);
  const matches = [];
  let truncated = false;
  let skippedIgnored = 0;

  const walk = (dir, dirRel) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    } catch { return; }
    for (const entry of entries) {
      if (truncated) return;
      if (entry.isSymbolicLink()) continue;
      const entryRel = dirRel === '.' ? entry.name : path.join(dirRel, entry.name);
      if (isIgnored(toPosix(entryRel), entry.isDirectory())) { skippedIgnored += 1; continue; }
      const entryFull = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        walk(entryFull, entryRel);
        continue;
      }
      if (!entry.isFile() || isSensitiveRel(entryRel)) continue;
      const posixRel = toPosix(entryRel);
      if (re.test(posixRel)) {
        let realFile;
        try { realFile = fs.realpathSync(entryFull); } catch { continue; }
        if (!isInsideRoot(root.real, realFile)) continue;
        if (matches.length >= maxEntries) { truncated = true; return; }
        matches.push(posixRel);
      }
    }
  };

  walk(real, rel);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nglob: "${pattern}" in ${rel} (matches=${matches.length}, .git/node_modules/sensitive skipped, gitignored_skipped=${skippedIgnored})`;
  const out = [header, ...(matches.length ? matches : ['(no matches)'])];
  if (truncated) out.push(`... truncated at max_entries=${maxEntries}; narrow pattern or path`);
  return {
    text: out.join('\n'),
    isError: false,
    structuredContent: { workspace: root.name, pattern, truncated, count: matches.length, skipped_ignored: skippedIgnored, matches },
  };
}

function workspaceWrite(args) {
  const inputPath = requireString(args, 'path');
  if (typeof args.content !== 'string') throw new Error('"content" is required and must be a string');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  assertModeAllows(root.real, 'edit', 'workspace_write');
  const { target, rel, exists } = resolveWorkspaceWritePath(root, inputPath);
  assertNotSensitive(rel, 'write');
  const overwrite = args.overwrite !== false;
  const createDirs = args.create_dirs !== false;
  const addBom = args.bom === true;
  if (exists && !overwrite) throw new Error(`file already exists and overwrite=false: ${rel}`);
  const expectedSha = optionalString(args, 'expected_sha256');
  if (expectedSha) {
    if (!exists) throw new Error(`expected_sha256 given but file does not exist: ${rel}`);
    const currentSha = crypto.createHash('sha256').update(fs.readFileSync(target)).digest('hex');
    if (currentSha.toLowerCase() !== expectedSha.trim().toLowerCase()) {
      throw new Error(`sha256 mismatch for ${rel}: file changed since it was read (expected ${expectedSha.trim()}, current ${currentSha}); re-read before writing`);
    }
  }
  const body = args.content.replace(/^\uFEFF/, '');
  const outBuf = Buffer.concat([
    ...(addBom ? [Buffer.from([0xef, 0xbb, 0xbf])] : []),
    Buffer.from(body, 'utf8'),
  ]);
  if (outBuf.length > 2_000_000) throw new Error(`content is ${outBuf.length} bytes; workspace_write is limited to 2 MB`);
  if (args.dry_run === true) {
    const lineCount = body === '' ? 0 : body.split(/\r?\n/).length;
    return {
      text: `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (dry_run, would ${exists ? 'overwrite' : 'create'}, ${outBuf.length} bytes, ${lineCount} lines, bom=${addBom ? 'yes' : 'no'}, sha256=${crypto.createHash('sha256').update(outBuf).digest('hex')}); file was not modified`,
      isError: false,
    };
  }
  if (!exists && createDirs) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const parentReal = fs.realpathSync(path.dirname(target));
    if (!isInsideRoot(root.real, parentReal)) {
      throw new Error(`parent directory escapes workspace root ${root.path}: ${inputPath}`);
    }
  } else if (!exists && !fs.existsSync(path.dirname(target))) {
    throw new Error(`parent directory does not exist (set create_dirs=true): ${path.dirname(rel)}`);
  }
  assertNoForeignLease(root, rel, optionalString(args, 'lease_owner') || '');
  atomicWriteFileSync(target, outBuf);
  const lineCount = body === '' ? 0 : body.split(/\r?\n/).length;
  audit({ tool: 'workspace_write', event: exists ? 'overwrite' : 'create', cwd: root.real, path: rel, bytes: outBuf.length, bom: addBom });
  return {
    text: `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (${exists ? 'overwritten' : 'created'}, ${outBuf.length} bytes, ${lineCount} lines, bom=${addBom ? 'yes' : 'no'})${optionalString(args, 'lease_owner') ? '' : '\n[hint] no lease_owner: acquire file_lease before editing when multiple agents share this workspace'}`,
    isError: false,
  };
}

function workspacePatch(args) {
  const inputPath = requireString(args, 'path');
  if (typeof args.search !== 'string' || args.search === '') throw new Error('"search" is required and must be a non-empty string');
  if (typeof args.replace !== 'string') throw new Error('"replace" is required and must be a string');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  assertModeAllows(root.real, 'edit', 'workspace_patch');
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  assertNotSensitive(rel, 'patch');
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw new Error(`not a file: ${rel}`);
  if (stat.size > 2_000_000) throw new Error(`file is ${stat.size} bytes; workspace_patch is limited to 2 MB text files`);
  const buffer = fs.readFileSync(real);
  const expectedSha = optionalString(args, 'expected_sha256');
  const currentSha = crypto.createHash('sha256').update(buffer).digest('hex');
  if (expectedSha && currentSha.toLowerCase() !== expectedSha.trim().toLowerCase()) {
    throw new Error(`sha256 mismatch for ${rel}: file changed since it was read (expected ${expectedSha.trim()}, current ${currentSha}); re-read before patching`);
  }
  if (buffer.subarray(0, 8192).includes(0)) throw new Error(`binary file not supported: ${rel}`);
  const hasBom = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  const payload = hasBom ? buffer.subarray(3) : buffer;
  let content;
  try { content = UTF8_FATAL.decode(payload); }
  catch { throw new Error(`refusing to patch invalid UTF-8 file: ${rel}`); }

  let searchStr = args.search;
  let replaceStr = args.replace;
  const hasCrlf = content.includes('\r\n');
  const hasLfOnly = /(^|[^\r])\n/.test(content);
  const eolStyle = hasCrlf && hasLfOnly ? 'mixed' : hasCrlf ? 'crlf' : 'lf';

  const countOccurrences = (haystack, needle) => {
    let count = 0; let pos = 0;
    while (true) {
      const i = haystack.indexOf(needle, pos);
      if (i === -1) break;
      count += 1; pos = i + needle.length;
    }
    return count;
  };

  let count = countOccurrences(content, searchStr);
  if (count === 0 && hasCrlf && !searchStr.includes('\r\n') && searchStr.includes('\n')) {
    const crlfSearch = searchStr.replace(/\n/g, '\r\n');
    const crlfCount = countOccurrences(content, crlfSearch);
    if (crlfCount > 0) {
      searchStr = crlfSearch;
      if (!replaceStr.includes('\r\n') && replaceStr.includes('\n')) {
        replaceStr = replaceStr.replace(/\n/g, '\r\n');
      }
      count = crlfCount;
    }
  }

  if (count === 0) throw new Error(`patch target not found in ${rel}; file was not modified`);
  const replaceAll = args.replace_all === true;
  if (count > 1 && !replaceAll) {
    throw new Error(`patch target is ambiguous (${count} matches) in ${rel}; provide more context or set replace_all=true; file was not modified`);
  }

  const updated = replaceAll ? content.split(searchStr).join(replaceStr) : content.replace(searchStr, () => replaceStr);
  const outBuf = Buffer.concat([
    ...(hasBom ? [Buffer.from([0xef, 0xbb, 0xbf])] : []),
    Buffer.from(updated, 'utf8'),
  ]);
  if (outBuf.length > 2_000_000) throw new Error(`patched content would be ${outBuf.length} bytes; workspace_patch is limited to 2 MB`);
  if (args.dry_run === true) {
    const preview = (text) => (text.length > 500 ? text.slice(0, 500) + '...' : text);
    return {
      text: [
        `workspace: ${root.name} (${root.path}, mode=${root.mode})`,
        `file: ${rel} (dry_run, replacements=${replaceAll ? count : 1}, ${buffer.length} -> ${outBuf.length} bytes, bom=${hasBom ? 'yes' : 'no'}, eol=${eolStyle}, sha256_before=${currentSha}, sha256_after=${crypto.createHash('sha256').update(outBuf).digest('hex')}); file was not modified`,
        '--- search ---', preview(searchStr),
        '--- replace ---', preview(replaceStr),
      ].join('\n'),
      isError: false,
    };
  }
  assertNoForeignLease(root, rel, optionalString(args, 'lease_owner') || '');
  atomicWriteFileSync(real, outBuf);
  audit({ tool: 'workspace_patch', event: 'patch', cwd: root.real, path: rel, replacements: replaceAll ? count : 1, bytesBefore: buffer.length, bytesAfter: outBuf.length, bom: hasBom, eol: eolStyle });
  return {
    text: `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (patched, replacements=${replaceAll ? count : 1}, ${buffer.length} -> ${outBuf.length} bytes, bom=${hasBom ? 'yes' : 'no'}, eol=${eolStyle})`,
    isError: false,
  };
}

function formatJobSummary(job) {
  const lines = [
    `job_id: ${job.id}`,
    `kind: ${job.kind}`,
    `state: ${job.state}`,
    `exit_code: ${job.exitCode ?? 'null'}${job.signal ? ` signal=${job.signal}` : ''}`,
    `duration_ms: ${job.durationMs}`,
    `cwd: ${job.cwd}`,
    `started_at: ${job.startedAt}`,
    `finished_at: ${job.finishedAt || 'running'}`,
    `stdout_chars: ${job.stdoutChars}${job.stdoutTruncated ? ' (truncated)' : ''}`,
    `stderr_chars: ${job.stderrChars}${job.stderrTruncated ? ' (truncated)' : ''}`,
    progressLine(job.progress),
  ];
  if (job.spawnError) lines.push(`spawn_error: ${job.spawnError}`);
  if ((job.kind === 'agy' || job.kind === 'dsh') && job.state !== 'running' && job.state !== 'completed') {
    const classifier = job.kind === 'agy' ? classifyAgyError : classifyDshError;
    const info = classifier({
      ok: false, cancelled: job.cancelled, timedOut: job.timedOut, exitCode: job.exitCode,
      durationMs: job.durationMs, stderr: job.stderr, stdout: job.stdout, spawnError: job.spawnError,
    });
    if (info) { lines.push(`error_category: ${info.category}`); lines.push(`error_summary: ${info.summary}`); }
  }
  return lines.join('\n');
}

function jobStartTool(args) {
  const kind = requireString(args, 'kind');
  if (!['pwsh', 'gitbash', 'wsl', 'agy', 'dsh'].includes(kind)) {
    throw new Error('"kind" must be one of: pwsh, gitbash, wsl, agy, dsh');
  }
  const cwd = resolveCwd(optionalString(args, 'cwd'));
  const isAgent = kind === 'agy' || kind === 'dsh';
  assertModeAllows(cwd, isAgent ? 'allow-all' : 'edit', `job_start(${kind})`);
  const command = optionalString(args, 'command');
  const prompt = optionalString(args, 'prompt');
  if (isAgent && (!prompt || prompt.trim() === '')) throw new Error(`"prompt" is required for kind="${kind}"`);
  if (!isAgent && (!command || command.trim() === '')) throw new Error(`"command" is required for kind="${kind}"`);
  const spec = buildInvocation(kind, {
    command, prompt, distro: optionalString(args, 'distro'),
    skipPermissions: args.skip_permissions === true, sessionId: optionalString(args, 'session_id'),
    jsonEvents: args.json_events === true,
  });
  if (spec.error) return { text: `[job_start] ERROR: ${spec.error}`, isError: true };
  const timeoutSec = clampTimeout(args.timeout_sec, 300, isAgent ? 1800 : MAX_TIMEOUT_SEC);
  const job = startJob({
    kind, requiredMode: spec.requiredMode, file: spec.file, args: spec.args, cwd,
    env: spec.env, stdin: spec.stdin, timeoutMs: timeoutSec * 1000, commandPreview: spec.commandPreview,
  });
  return { text: `[job_start] started\n${formatJobSummary(job)}`, isError: job.state === 'spawn_error' };
}

function serializeJobForStructured(j) {
  let errorCategory = '';
  if ((j.kind === 'agy' || j.kind === 'dsh') && j.state !== 'running' && j.state !== 'completed') {
    const classifier = j.kind === 'agy' ? classifyAgyError : classifyDshError;
    const info = classifier({
      ok: false, cancelled: j.cancelled, timedOut: j.timedOut, exitCode: j.exitCode,
      durationMs: j.durationMs, stderr: j.stderr, stdout: j.stdout, spawnError: j.spawnError,
    });
    if (info) errorCategory = info.category;
  }
  return {
    id: j.id, kind: j.kind, state: j.state,
    exit_code: j.exitCode ?? -1,
    has_exit_code: j.exitCode !== null && j.exitCode !== undefined,
    duration_ms: j.durationMs, cwd: j.cwd,
    stdout_chars: j.stdoutChars, stderr_chars: j.stderrChars,
    error_category: errorCategory,
  };
}

async function jobStatusTool(args, onProgress) {
  const jobId = optionalString(args, 'job_id');
  if (!jobId || jobId.trim() === '') return jobListTool({});
  const waitSec = clampInt(args.wait_sec, 0, 0, 60);
  const job = waitSec > 0
    ? await runWithProgress(`wait job ${jobId.trim()}`, onProgress, () => waitForJob(jobId.trim(), waitSec))
    : getJobStatus(jobId.trim());
  if (!job) throw new Error(`unknown job_id: ${jobId}`);
  return {
    text: formatJobSummary(job), isError: false,
    structuredContent: { count: 1, state_filter: 'single', jobs: [serializeJobForStructured(job)] },
  };
}

function jobListTool(args) {
  const state = optionalString(args, 'state') || 'all';
  const validStates = ['all', 'running', 'completed', 'failed', 'timed_out', 'cancelled', 'spawn_error'];
  if (!validStates.includes(state)) throw new Error(`"state" must be one of: ${validStates.join(', ')}`);
  const all = listJobs({ state });
  const structuredContent = { count: all.length, state_filter: state, jobs: all.map(serializeJobForStructured) };
  if (all.length === 0) return { text: state === 'all' ? 'No background jobs recorded.' : `No background jobs with state="${state}".`, isError: false, structuredContent };
  const lines = all.map((j) => `${j.id}  kind=${j.kind}  state=${j.state}  exit_code=${j.exitCode ?? 'null'}  duration_ms=${j.durationMs}  cwd=${j.cwd}  stdout=${j.stdoutChars}  stderr=${j.stderrChars}`);
  return { text: [`Background jobs (${all.length}${state === 'all' ? '' : `, state=${state}`}):`, ...lines].join('\n'), isError: false, structuredContent };
}

function jobCleanupTool(args) {
  const jobId = optionalString(args, 'job_id');
  const olderThanSec = args.older_than_sec === undefined ? undefined : clampInt(args.older_than_sec, 0, 0, 86400 * 30);
  const res = cleanupJobs({ jobId: jobId ? jobId.trim() : undefined, olderThanSec });
  if (res.notFound) throw new Error(`unknown job_id: ${jobId}`);
  if (res.running) throw new Error(`job "${jobId}" is still running; call job_kill first`);
  return {
    text: `[job_cleanup] removed=${res.removed.length} remaining=${res.remaining}${res.removed.length ? ` ids=${res.removed.join(',')}` : ''}`,
    isError: false,
    structuredContent: { removed_count: res.removed.length, remaining: res.remaining, removed_ids: res.removed },
  };
}

function progressLine(progress) {
  if (!progress) return 'progress: percent=null';
  return `progress: percent=${progress.percent ?? 'null'}${progress.estimated ? ' (estimated)' : ''} basis=${progress.estimateBasis || '-'} compile_units=${progress.compileUnits ?? 0} project_outputs=${progress.projectOutputs ?? 0} last_task=${progress.lastTask || '-'} last_output_at=${progress.lastOutputAt || '-'} last_line=${progress.lastLine || '-'}`;
}

function jobOutputTool(args) {
  const jobId = requireString(args, 'job_id').trim();
  const stream = optionalString(args, 'stream') || 'both';
  if (!['both', 'stdout', 'stderr'].includes(stream)) throw new Error('"stream" must be one of: both, stdout, stderr');
  const tail = args.tail === true;
  const offset = clampInt(args.offset, 0, 0, 10_000_000);
  const summary = args.summary === true;
  const maxChars = summary ? 120000 : clampInt(args.max_chars, 12000, 1000, 120000);
  const out = getJobOutput(jobId, { stream, offset: summary ? 0 : offset, maxChars, tail: summary ? false : tail });
  if (!out) throw new Error(`unknown job_id: ${jobId}`);
  if (summary) {
    const combined = [out.stdout || '', out.stderr || ''].join('\n');
    const allLines = combined.split(/\r?\n/);
    const seen = new Set();
    const errorLines = [];
    for (const raw of allLines) {
      const line = raw.trim();
      if (!line || seen.has(line)) continue;
      if (/(?:\berror\b|\bfatal\b|\bexception\b|\bfailed\b|\bfailure\b|\bwarning\b|undefined reference|segmentation fault|access violation)/i.test(line)) {
        seen.add(line);
        errorLines.push(line.slice(0, 300));
        if (errorLines.length >= 50) break;
      }
    }
    const tailLines = allLines.filter((l) => l.trim() !== '').slice(-20);
    return {
      text: [
        `job_id: ${out.id}  kind=${out.kind}  state=${out.state}  summary=true`,
        `stdout_total: ${out.stdoutTotal}${out.stdoutTruncated ? ' (truncated)' : ''}  stderr_total: ${out.stderrTotal}${out.stderrTruncated ? ' (truncated)' : ''}`,
        progressLine(out.progress),
        `--- error/warning lines (${errorLines.length}) ---`,
        ...(errorLines.length ? errorLines : ['(none found)']),
        '--- artifacts ---',
        ...(allLines.filter((l) => l.includes('[artifacts]') || l.includes('sha256=') || l.startsWith('MISSING ')).slice(-20).length ? allLines.filter((l) => l.includes('[artifacts]') || l.includes('sha256=') || l.startsWith('MISSING ')).slice(-20) : ['(none in output)']),
        '--- last 20 non-empty lines ---',
        ...(tailLines.length ? tailLines : ['(no output)']),
        'Use job_output without summary (offset/tail/max_chars) or output_read for full output.',
      ].join('\n'),
      isError: false,
    };
  }
  const lines = [
    `job_id: ${out.id}  kind=${out.kind}  state=${out.state}  stream=${out.stream}${tail ? '  tail=true' : `  offset=${out.offset}`}`,
    `stdout_total: ${out.stdoutTotal}${out.stdoutTruncated ? ' (truncated)' : ''}  stderr_total: ${out.stderrTotal}${out.stderrTruncated ? ' (truncated)' : ''}`,
    progressLine(out.progress),
  ];
  if (stream === 'stdout') {
    lines.push(`next_offset: ${out.nextOffset}  has_more: ${out.hasMore}`, '--- stdout ---', out.stdout || '(empty)');
  } else if (stream === 'stderr') {
    lines.push(`next_offset: ${out.nextOffset}  has_more: ${out.hasMore}`, '--- stderr ---', out.stderr || '(empty)');
  } else {
    lines.push(`next_stdout_offset: ${out.nextStdoutOffset}  next_stderr_offset: ${out.nextStderrOffset}  has_more: ${out.hasMore}`);
    if (out.stdout) lines.push('--- stdout ---', out.stdout);
    if (out.stderr) lines.push('--- stderr ---', out.stderr);
    if (!out.stdout && !out.stderr) lines.push('(no output)');
  }
  return { text: lines.join('\n'), isError: false };
}

function jobKillTool(args) {
  const jobId = requireString(args, 'job_id').trim();
  const current = getJobStatus(jobId);
  if (!current) throw new Error(`unknown job_id: ${jobId}`);
  assertModeAllows(current.cwd, current.requiredMode || 'edit', 'job_kill');
  const killed = killJob(jobId);
  return { text: `[job_kill]\n${formatJobSummary(killed)}`, isError: false };
}

// ---- Workflow tools ----------------------------------------------------------
// Higher-level tools that collapse several round trips into one call and
// return summaries instead of raw dumps: batch read/search, project
// overview, compact git diff, mechanical checks, heuristic symbol context
// and file checkpoints. All stay inside configured workspace roots and
// respect .gitignore unless include_ignored=true.

function requireItems(args, maxItems = 20) {
  if (!Array.isArray(args.items) || args.items.length === 0) {
    throw new Error('"items" is required and must be a non-empty array');
  }
  if (args.items.length > maxItems) throw new Error(`"items" is limited to ${maxItems} entries per call`);
  return args.items;
}

function workspaceBatchRead(args) {
  const items = requireItems(args);
  const sections = [];
  let failures = 0;
  items.forEach((item, index) => {
    const spec = item && typeof item === 'object' ? item : {};
    try {
      const result = workspaceRead({
        workspace: optionalString(args, 'workspace'),
        path: spec.path,
        start_line: spec.start_line,
        max_lines: clampInt(spec.max_lines, 200, 1, 2000),
        max_chars: clampInt(spec.max_chars, 8000, 1000, 60000),
      });
      sections.push(`===== [${index}] ${spec.path} =====\n${result.text}`);
    } catch (err) {
      failures += 1;
      sections.push(`===== [${index}] ${spec.path || '(missing path)'} =====\nERROR: ${err.message}`);
    }
  });
  return {
    text: `[workspace_batch_read] items=${items.length} failures=${failures}\n${sections.join('\n\n')}`,
    isError: failures === items.length,
  };
}

function workspaceBatchSearch(args, onProgress) {
  const items = requireItems(args);
  const sections = [];
  let failures = 0;
  items.forEach((item, index) => {
    const spec = item && typeof item === 'object' ? item : {};
    try {
      const result = workspaceSearch({
        workspace: optionalString(args, 'workspace'),
        query: spec.query,
        path: spec.path,
        is_regex: spec.is_regex,
        case_sensitive: spec.case_sensitive,
        glob: spec.glob,
        context_lines: spec.context_lines,
        output_mode: spec.output_mode,
        include_ignored: spec.include_ignored === true || args.include_ignored === true,
        engine: spec.engine || args.engine,
        cache_ttl_sec: spec.cache_ttl_sec ?? args.cache_ttl_sec,
        max_results: clampInt(spec.max_results, 30, 1, 500),
        max_chars: clampInt(spec.max_chars, 6000, 1000, 60000),
      }, onProgress);
      sections.push(`===== [${index}] query=${JSON.stringify(spec.query)} =====\n${result.text}`);
    } catch (err) {
      failures += 1;
      sections.push(`===== [${index}] query=${JSON.stringify(spec.query)} =====\nERROR: ${err.message}`);
    }
  });
  return {
    text: `[workspace_batch_search] items=${items.length} failures=${failures}\n${sections.join('\n\n')}`,
    isError: failures === items.length,
  };
}

function runGit(root, gitArgs, { timeoutMs = 30000 } = {}) {
  const git = BINS.git || 'git';
  const res = spawnSync(git, ['-C', root.real, ...gitArgs], {
    encoding: 'utf8',
    timeout: timeoutMs, windowsHide: true,
    maxBuffer: 8 * 1024 * 1024,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
  });
  if (res.error) throw new Error(`git is not available: ${res.error.message}`);
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function isGitRepo(root) {
  try {
    return runGit(root, ['rev-parse', '--is-inside-work-tree']).stdout.trim() === 'true';
  } catch {
    return false;
  }
}

function collectWorkspaceFiles(root, { includeIgnored = false, maxFiles = 5000, startRel = '.' } = {}) {
  // ripgrep listing when available; Node walker fallback (slow on big trees).
  if (BINS.rg) {
    const rgArgs = ['--files', '--hidden'];
    if (includeIgnored) rgArgs.push('--no-ignore');
    for (const dir of WORKSPACE_SKIP_DIRS) rgArgs.push('--glob', `!${dir}/**`);
    rgArgs.push('--', startRel === '.' ? '.' : startRel);
    const res = spawnSync(BINS.rg, rgArgs, {
      cwd: root.real, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024, windowsHide: true, env: buildChildEnv(),
    });
    if (!res.error && (res.status === 0 || res.status === 1)) {
      const rels = (res.stdout || '').split(/\r?\n/).filter(Boolean)
        .map((file) => toPosix(file).replace(/^\.\//, ''))
        .filter((rel) => !isSensitiveRel(rel))
        .sort();
      const truncated = rels.length > maxFiles;
      const files = rels.slice(0, maxFiles).map((rel) => {
        const full = path.join(root.real, rel);
        let stat = null;
        try { stat = fs.statSync(full); } catch { /* ignore */ }
        return { rel, full, size: stat ? stat.size : 0, mtimeMs: stat ? stat.mtimeMs : 0 };
      });
      return { files, truncated };
    }
  }
  const isIgnored = createIgnoreMatcher(root, includeIgnored);
  const files = [];
  let truncated = false;
  const walk = (dir, dirRel) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    } catch { return; }
    for (const entry of entries) {
      if (files.length >= maxFiles) { truncated = true; return; }
      if (entry.isSymbolicLink()) continue;
      const entryRel = dirRel === '.' ? entry.name : path.join(dirRel, entry.name);
      const posixRel = toPosix(entryRel);
      if (isIgnored(posixRel, entry.isDirectory())) continue;
      if (entry.isDirectory()) {
        if (WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        walk(path.join(dir, entry.name), entryRel);
      } else if (entry.isFile() && !isSensitiveRel(entryRel)) {
        let stat = null;
        try { stat = fs.statSync(path.join(dir, entry.name)); } catch { /* ignore */ }
        files.push({ rel: posixRel, full: path.join(dir, entry.name), size: stat ? stat.size : 0, mtimeMs: stat ? stat.mtimeMs : 0 });
      }
    }
  };
  const startFull = startRel === '.' ? root.real : path.join(root.real, startRel);
  walk(startFull, startRel);
  return { files, truncated };
}

function readWorkspaceTextHead(root, rel, maxChars = 2000) {
  try {
    const full = path.join(root.real, rel);
    const stat = fs.statSync(full);
    if (!stat.isFile() || stat.size > 2_000_000 || isSensitiveRel(rel)) return null;
    const buffer = fs.readFileSync(full);
    if (buffer.subarray(0, 8192).includes(0)) return null;
    const text = buffer.toString('utf8').replace(/^\uFEFF/, '');
    return {
      text: text.slice(0, maxChars),
      sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
      bytes: stat.size,
    };
  } catch {
    return null;
  }
}

function workspaceOverview(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  const includeIgnored = args.include_ignored === true;
  const lines = [`workspace: ${root.name} (${root.path}, mode=${root.mode})`];

  const listing = workspaceList({ workspace: optionalString(args, 'workspace'), recursive: false, max_entries: 80, include_ignored: includeIgnored });
  lines.push('--- top level ---', listing.text.split('\n').slice(1).join('\n'));

  const { files, truncated } = collectWorkspaceFiles(root, { includeIgnored, maxFiles: 5000 });
  const extCounts = new Map();
  for (const file of files) {
    const ext = path.posix.extname(file.rel).toLowerCase() || '(none)';
    extCounts.set(ext, (extCounts.get(ext) || 0) + 1);
  }
  const topExt = [...extCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)
    .map(([ext, count]) => `${ext}=${count}`).join(' ');
  lines.push(`--- files ---`, `count=${files.length}${truncated ? ' (scan truncated at 5000)' : ''} extensions: ${topExt || '(none)'}`);
  const recent = [...files].sort((a, b) => b.mtimeMs - a.mtimeMs).slice(0, 15);
  if (recent.length) {
    lines.push('recently modified:');
    for (const file of recent) {
      lines.push(`  ${new Date(file.mtimeMs).toISOString().slice(0, 19).replace('T', ' ')}  ${file.rel}`);
    }
  }

  if (isGitRepo(root)) {
    const status = runGit(root, ['status', '--porcelain=v1', '-b']);
    const statusLines = status.stdout.split(/\r?\n/).filter(Boolean);
    lines.push('--- git ---', statusLines[0] || '(no branch info)',
      `changed_entries=${Math.max(0, statusLines.length - 1)}`);
    lines.push(...statusLines.slice(1, 31));
    if (statusLines.length > 31) lines.push(`... ${statusLines.length - 31} more changed entries; use git_diff_summary`);
  } else {
    lines.push('--- git ---', '(not a git repository)');
  }

  for (const doc of ['AGENTS.md', 'README.md']) {
    const head = readWorkspaceTextHead(root, doc, 1600);
    if (head) {
      lines.push(`--- ${doc} (sha256=${head.sha256.slice(0, 16)}, ${head.bytes} bytes, head) ---`, head.text.trimEnd());
    }
  }
  const pkg = readWorkspaceTextHead(root, 'package.json', 20000);
  if (pkg) {
    try {
      const parsed = JSON.parse(pkg.text);
      const scripts = parsed.scripts && typeof parsed.scripts === 'object' ? Object.keys(parsed.scripts) : [];
      lines.push('--- package.json ---',
        `name=${parsed.name || ''} version=${parsed.version || ''} scripts=${scripts.join(', ') || '(none)'}`);
    } catch { /* not valid JSON; skip */ }
  }
  // Shared memory handoff: surface recent project_memory notes automatically.
  try {
    const notes = JSON.parse(fs.readFileSync(projectMemoryFile(root), 'utf8'));
    if (Array.isArray(notes) && notes.length) {
      lines.push(`--- project_memory (latest ${Math.min(5, notes.length)}/${notes.length}) ---`);
      for (const note of notes.slice(-5).reverse()) {
        lines.push(`[${(note.tags || []).join(', ') || 'no tags'}] ${note.createdAt} ${String(note.text).slice(0, 300)}`);
      }
    }
  } catch { /* no notes yet */ }
  return { text: lines.join('\n'), isError: false };
}

function gitDiffSummary(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
  const staged = args.staged === true;
  const base = optionalString(args, 'base');
  if (base && (!/^[A-Za-z0-9._/@{}~^:+-]+$/.test(base.trim()) || base.trim().startsWith('-'))) {
    throw new Error(`invalid git ref: ${base}`);
  }
  const pathFilter = optionalString(args, 'path');
  const maxFiles = clampInt(args.max_files, 100, 1, 500);
  const maxHunks = clampInt(args.max_hunks, 30, 0, 200);
  const diffArgs = ['diff', '--no-color'];
  if (staged) diffArgs.push('--cached');
  if (base) diffArgs.push(base.trim());
  const tail = pathFilter ? ['--', pathFilter] : [];

  const numstat = runGit(root, [...diffArgs, '--numstat', ...tail]);
  if (numstat.status !== 0) throw new Error(`git diff failed: ${numstat.stderr.trim().slice(0, 500)}`);
  const nameStatus = runGit(root, [...diffArgs, '--name-status', ...tail]);
  const statusByPath = new Map();
  for (const line of nameStatus.stdout.split(/\r?\n/).filter(Boolean)) {
    const parts = line.split('\t');
    statusByPath.set(parts[parts.length - 1], parts[0]);
  }

  let totalInsertions = 0;
  let totalDeletions = 0;
  const fileRows = [];
  for (const line of numstat.stdout.split(/\r?\n/).filter(Boolean)) {
    const [ins, del, ...rest] = line.split('\t');
    const file = rest.join('\t');
    const insNum = ins === '-' ? 0 : Number(ins) || 0;
    const delNum = del === '-' ? 0 : Number(del) || 0;
    totalInsertions += insNum;
    totalDeletions += delNum;
    fileRows.push(`${statusByPath.get(file) || 'M'} ${file} +${insNum} -${delNum}${ins === '-' ? ' (binary)' : ''}`);
  }

  const symbols = new Set();
  const hunkHeaders = [];
  if (maxHunks > 0 && fileRows.length > 0) {
    const patch = runGit(root, [...diffArgs, '-U0', ...tail], { timeoutMs: 60000 });
    let currentFile = '';
    for (const line of patch.stdout.split(/\r?\n/)) {
      if (line.startsWith('+++ b/')) currentFile = line.slice(6);
      else if (line.startsWith('@@')) {
        const context = line.replace(/^@@[^@]*@@\s*/, '').trim();
        if (context) symbols.add(context.slice(0, 160));
        if (hunkHeaders.length < maxHunks) hunkHeaders.push(`${currentFile} ${line.slice(0, 200)}`);
      }
    }
  }

  const lines = [
    `workspace: ${root.name} (${root.path}, mode=${root.mode})`,
    `git_diff_summary: ${staged ? 'staged' : base ? `base=${base.trim()}` : 'working tree'} files=${fileRows.length} insertions=${totalInsertions} deletions=${totalDeletions}`,
    ...fileRows.slice(0, maxFiles),
  ];
  if (fileRows.length > maxFiles) lines.push(`... ${fileRows.length - maxFiles} more files`);
  if (!staged && !base) {
    const untracked = runGit(root, ['status', '--porcelain=v1', '--untracked-files=normal'])
      .stdout.split(/\r?\n/).filter((l) => l.startsWith('?? ')).map((l) => l.slice(3));
    if (untracked.length) {
      lines.push(`--- untracked (${untracked.length}) ---`, ...untracked.slice(0, maxFiles));
    }
  }
  if (symbols.size) lines.push(`--- changed symbol contexts (${symbols.size}) ---`, ...[...symbols].slice(0, 50));
  if (hunkHeaders.length) lines.push(`--- hunk headers (first ${hunkHeaders.length}) ---`, ...hunkHeaders);
  if (fileRows.length === 0) lines.push('(no diff)');
  return { text: lines.join('\n'), isError: false };
}

const CHECK_CONFIG_NAME = '.gcm-checks.json';

function loadCheckProfile(root, startRel) {
  const candidates = startRel && startRel !== '.'
    ? [path.posix.join(toPosix(startRel), CHECK_CONFIG_NAME), CHECK_CONFIG_NAME]
    : [CHECK_CONFIG_NAME];
  for (const rel of candidates) {
    const head = readWorkspaceTextHead(root, rel, 100000);
    if (!head) continue;
    try {
      const parsed = JSON.parse(head.text);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return { profile: parsed, source: rel };
    } catch (err) {
      throw new Error(`invalid ${rel}: ${err.message}`);
    }
  }
  return null;
}

function workspaceCheck(args) {
  const inputPath = optionalString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { rel } = resolveWorkspacePath(root, inputPath);
  let checks = args.checks && typeof args.checks === 'object' && !Array.isArray(args.checks) ? args.checks : null;
  let profileSource = 'inline checks';
  if (!checks) {
    const loaded = loadCheckProfile(root, rel);
    if (!loaded) {
      throw new Error(`no checks given and no ${CHECK_CONFIG_NAME} profile found in the workspace; pass "checks" or add a profile file (pattern/file rules only, no shell commands)`);
    }
    checks = loaded.profile;
    profileSource = loaded.source;
  }
  const globStr = optionalString(args, 'glob') || (typeof checks.glob === 'string' ? checks.glob : undefined);
  const globRe = globStr ? globToRegExp(globStr) : null;
  const maxFiles = clampInt(args.max_files, 500, 1, 5000);
  const maxViolations = clampInt(args.max_violations, 200, 1, 1000);
  const includeIgnored = args.include_ignored === true;
  const { files, truncated: scanTruncated } = collectWorkspaceFiles(root, {
    includeIgnored, maxFiles: 5000, startRel: rel,
  });
  const bomExtensions = Array.isArray(checks.bom_extensions)
    ? checks.bom_extensions.map((e) => String(e).toLowerCase().replace(/^\./, ''))
    : (checks.bom_required === true ? ['cpp', 'h', 'hpp', 'c', 'cc', 'cxx'] : []);
  const forbidden = [];
  if (Array.isArray(checks.forbidden_patterns)) {
    for (const pattern of checks.forbidden_patterns.slice(0, 50)) {
      try { forbidden.push({ pattern: String(pattern), regex: new RegExp(String(pattern)) }); }
      catch (err) { throw new Error(`invalid forbidden pattern ${JSON.stringify(pattern)}: ${err.message}`); }
    }
  }
  const maxLineLength = Number.isFinite(Number(checks.max_line_length)) && Number(checks.max_line_length) > 0
    ? Math.floor(Number(checks.max_line_length)) : 0;

  const violations = [];
  let checkedFiles = 0;
  let truncated = scanTruncated;
  const addViolation = (file, line, rule, detail) => {
    if (violations.length >= maxViolations) { truncated = true; return; }
    violations.push(`${file}:${line}: [${rule}] ${detail}`.slice(0, 400));
  };

  for (const file of files) {
    if (checkedFiles >= maxFiles) { truncated = true; break; }
    if (globRe && !globRe.test(file.rel) && !globRe.test(path.posix.basename(file.rel))) continue;
    if (file.size > 2_000_000) continue;
    let buffer;
    try { buffer = fs.readFileSync(file.full); } catch { continue; }
    if (buffer.subarray(0, 8192).includes(0)) continue;
    checkedFiles += 1;
    const ext = path.posix.extname(file.rel).toLowerCase().replace(/^\./, '');
    const hasBom = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
    if (bomExtensions.includes(ext) && !hasBom) addViolation(file.rel, 1, 'bom', 'missing UTF-8 BOM');
    let text;
    try { text = UTF8_FATAL.decode(hasBom ? buffer.subarray(3) : buffer); }
    catch { addViolation(file.rel, 1, 'encoding', 'invalid UTF-8'); continue; }
    const hasCrlf = text.includes('\r\n');
    const hasLfOnly = /(^|[^\r])\n/.test(text);
    if (checks.mixed_line_endings === true && hasCrlf && hasLfOnly) {
      addViolation(file.rel, 1, 'line-endings', 'mixed CRLF and LF line endings');
    }
    if (checks.final_newline === true && text.length > 0 && !text.endsWith('\n')) {
      addViolation(file.rel, text.split(/\r?\n/).length, 'final-newline', 'file does not end with a newline');
    }
    const lines = text.split(/\r?\n/);
    lines.forEach((line, index) => {
      const lineNo = index + 1;
      if (checks.trailing_whitespace === true && /[ \t]+$/.test(line)) {
        addViolation(file.rel, lineNo, 'trailing-whitespace', 'trailing whitespace');
      }
      if (maxLineLength && line.length > maxLineLength) {
        addViolation(file.rel, lineNo, 'line-length', `${line.length} chars > ${maxLineLength}`);
      }
      if (checks.endif_label === true && /^\s*#\s*endif\s*$/.test(line)) {
        addViolation(file.rel, lineNo, 'endif-label', '#endif without a trailing label comment');
      }
      for (const item of forbidden) {
        if (item.regex.test(line)) {
          addViolation(file.rel, lineNo, 'forbidden', `matches ${JSON.stringify(item.pattern)}: ${line.trim().slice(0, 160)}`);
        }
      }
    });
  }

  return {
    text: [
      `workspace: ${root.name} (${root.path}, mode=${root.mode})`,
      `workspace_check: profile=${profileSource} checked_files=${checkedFiles} violations=${violations.length}${truncated ? ' (truncated)' : ''}`,
      ...(violations.length ? violations : ['(no violations)']),
    ].join('\n'),
    isError: false,
  };
}

function symbolContext(args) {
  const symbol = requireString(args, 'symbol').trim();
  if (!/^[A-Za-z_$][\w$]*(?:::[A-Za-z_$][\w$]*)*$/.test(symbol)) {
    throw new Error(`invalid symbol name: ${symbol}`);
  }
  const shortName = symbol.split('::').pop();
  const maxReferences = clampInt(args.max_references, 50, 1, 200);
  const contextLines = clampInt(args.context_lines, 2, 0, 5);
  const search = workspaceSearch({
    workspace: optionalString(args, 'workspace'),
    query: shortName,
    path: optionalString(args, 'path'),
    glob: optionalString(args, 'glob'),
    case_sensitive: true,
    include_ignored: args.include_ignored === true,
    max_results: 500,
    max_chars: 120000,
  });
  const matches = search.structuredContent?.matches || [];
  const esc = escapeRegExp(shortName);
  const definitionPatterns = [
    new RegExp(`^\\s*(?:class|struct|enum(?:\\s+class)?|interface|trait)\\s+${esc}\\b`),
    new RegExp(`^\\s*(?:function|def|func|fn)\\s+${esc}\\s*\\(`),
    new RegExp(`^\\s*(?:const|let|var)\\s+${esc}\\s*=`),
    // C/C++/Java/C# style: return-type name(args) optionally followed by { or const {
    new RegExp(`^\\s*(?:[\\w:<>,*&~]+\\s+)+${esc}\\s*\\([^;]*\\)\\s*(?:const\\s*)?(?:\\{|$)`),
    new RegExp(`^\\s*(?:[\\w:<>,*&~]+\\s+)*[\\w:]+::${esc}\\s*\\([^;]*\\)\\s*(?:const\\s*)?(?:\\{|$)`),
  ];
  const definitions = [];
  const references = [];
  for (const match of matches) {
    if (definitionPatterns.some((re) => re.test(match.snippet))) definitions.push(match);
    else references.push(match);
  }
  const byFile = new Map();
  for (const ref of references) byFile.set(ref.path, (byFile.get(ref.path) || 0) + 1);

  const lines = [
    `symbol_context: ${symbol} (heuristic text analysis, not a compiler/LSP index; verify definitions before editing)`,
    `definitions=${definitions.length} references=${references.length} reference_files=${byFile.size} scanned_matches=${matches.length}`,
    '--- definition candidates ---',
    ...(definitions.length
      ? definitions.slice(0, 10).map((d) => `${d.path}:${d.line}: ${d.snippet.trim().slice(0, 240)}`)
      : ['(none found)']),
  ];
  for (const def of definitions.slice(0, 3)) {
    try {
      const body = workspaceRead({
        workspace: optionalString(args, 'workspace'),
        path: def.path,
        start_line: Math.max(1, def.line - contextLines),
        max_lines: 45,
        max_chars: 6000,
      });
      lines.push(`--- body around ${def.path}:${def.line} ---`, body.text.split('\n').slice(2).join('\n'));
    } catch { /* definition file unreadable; candidate line already shown */ }
  }
  lines.push('--- references by file ---',
    ...[...byFile.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([file, count]) => `${file}: ${count}`));
  lines.push(`--- reference samples (first ${Math.min(maxReferences, references.length)}) ---`,
    ...references.slice(0, maxReferences).map((r) => `${r.path}:${r.line}: ${r.snippet.trim().slice(0, 240)}`));
  return { text: lines.join('\n'), isError: false };
}

const CHECKPOINT_DIR = path.join(LOG_DIR, 'checkpoints');

function checkpointManifestPath(id) {
  if (!/^ckpt_[A-Za-z0-9_-]+$/.test(id)) throw new Error(`invalid checkpoint_id: ${id}`);
  return path.join(CHECKPOINT_DIR, id, 'manifest.json');
}

function workspaceCheckpoint(args) {
  const action = requireString(args, 'action');
  if (!['create', 'list', 'restore', 'delete'].includes(action)) {
    throw new Error('"action" must be one of: create, list, restore, delete');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));

  if (action === 'list') {
    let ids = [];
    try {
      ids = fs.readdirSync(CHECKPOINT_DIR, { withFileTypes: true })
        .filter((e) => e.isDirectory() && /^ckpt_/.test(e.name)).map((e) => e.name);
    } catch { ids = []; }
    const rows = [];
    for (const id of ids.sort().reverse().slice(0, 50)) {
      try {
        const manifest = JSON.parse(fs.readFileSync(checkpointManifestPath(id), 'utf8'));
        rows.push(`${id}  created=${manifest.createdAt}  workspace=${manifest.workspacePath}  files=${manifest.files.length}`);
      } catch { rows.push(`${id}  (manifest unreadable)`); }
    }
    return { text: [`[workspace_checkpoint] checkpoints=${rows.length}`, ...(rows.length ? rows : ['(none)'])].join('\n'), isError: false };
  }

  assertModeAllows(root.real, 'edit', 'workspace_checkpoint');

  if (action === 'create') {
    if (!Array.isArray(args.paths) || args.paths.length === 0) {
      throw new Error('"paths" is required for action=create and must be a non-empty array');
    }
    if (args.paths.length > 100) throw new Error('"paths" is limited to 100 files per checkpoint');
    const id = `ckpt_${new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)}_${crypto.randomBytes(4).toString('hex')}`;
    const dir = path.join(CHECKPOINT_DIR, id);
    const files = [];
    let totalBytes = 0;
    try {
      for (const input of args.paths) {
        if (typeof input !== 'string' || !input.trim()) throw new Error('every checkpoint path must be a non-empty string');
        const { target, rel, exists } = resolveWorkspaceWritePath(root, input);
        assertNotSensitive(rel, 'checkpoint');
        if (exists) {
          const stat = fs.statSync(target);
          if (!stat.isFile()) throw new Error(`not a file: ${rel}`);
          totalBytes += stat.size;
          if (totalBytes > 50 * 1024 * 1024) throw new Error('checkpoint is limited to 50 MB total');
          const buffer = fs.readFileSync(target);
          const stored = path.join(dir, 'files', rel);
          fs.mkdirSync(path.dirname(stored), { recursive: true });
          fs.writeFileSync(stored, buffer);
          files.push({ path: toPosix(rel), existed: true, bytes: buffer.length, sha256: crypto.createHash('sha256').update(buffer).digest('hex') });
        } else {
          files.push({ path: toPosix(rel), existed: false, bytes: 0, sha256: '' });
        }
      }
      fs.mkdirSync(dir, { recursive: true });
      const manifest = { id, createdAt: new Date().toISOString(), workspaceName: root.name, workspacePath: root.real, files };
      fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
    } catch (err) {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
      throw err;
    }
    audit({ tool: 'workspace_checkpoint', event: 'create', cwd: root.real, checkpoint: id, files: files.length, bytes: totalBytes });
    return {
      text: `[workspace_checkpoint] created checkpoint_id=${id} workspace=${root.name} files=${files.length} bytes=${totalBytes}\n${files.map((f) => `${f.existed ? 'saved' : 'absent'} ${f.path}`).join('\n')}`,
      isError: false,
    };
  }

  const id = requireString(args, 'checkpoint_id').trim();
  const manifestPath = checkpointManifestPath(id);
  if (action === 'delete') {
    if (args.confirm !== true) throw new Error('"confirm" must be true to delete a checkpoint');
    if (!fs.existsSync(manifestPath)) throw new Error(`unknown checkpoint_id: ${id}`);
    fs.rmSync(path.dirname(manifestPath), { recursive: true, force: true });
    audit({ tool: 'workspace_checkpoint', event: 'delete', cwd: root.real, checkpoint: id });
    return { text: `[workspace_checkpoint] deleted checkpoint_id=${id}`, isError: false };
  }

  // restore
  if (args.confirm !== true) throw new Error('"confirm" must be true to restore a checkpoint (it overwrites current files)');
  let manifest;
  try { manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); }
  catch { throw new Error(`unknown checkpoint_id: ${id}`); }
  if (path.resolve(manifest.workspacePath).toLowerCase() !== path.resolve(root.real).toLowerCase()) {
    throw new Error(`checkpoint ${id} belongs to workspace ${manifest.workspacePath}, not ${root.real}`);
  }
  const restored = [];
  for (const file of manifest.files) {
    const { target, rel } = resolveWorkspaceWritePath(root, file.path);
    assertNotSensitive(rel, 'restore');
    if (!file.existed) {
      if (fs.existsSync(target)) fs.unlinkSync(target);
      restored.push(`removed ${file.path} (did not exist at checkpoint)`);
      continue;
    }
    const stored = path.join(CHECKPOINT_DIR, id, 'files', file.path);
    const buffer = fs.readFileSync(stored);
    const sha = crypto.createHash('sha256').update(buffer).digest('hex');
    if (sha !== file.sha256) throw new Error(`checkpoint copy is corrupted for ${file.path}; restore stopped`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    atomicWriteFileSync(target, buffer);
    restored.push(`restored ${file.path} (${buffer.length} bytes)`);
  }
  audit({ tool: 'workspace_checkpoint', event: 'restore', cwd: root.real, checkpoint: id, files: restored.length });
  return {
    text: `[workspace_checkpoint] restored checkpoint_id=${id} files=${restored.length}\n${restored.join('\n')}`,
    isError: false,
  };
}

// ---- Generic workflow engines ------------------------------------------------
// Everything below is a generic engine: project-specific commands, rules and
// expectations live in operator config or tool arguments, never in code.

const COMPILER_ERROR_PATTERNS = [
  // MSVC: path(line,col): error C1234: message
  /^(.+?)\((\d+)(?:,(\d+))?\):\s*(error|warning)\s+([A-Z]+\d+):\s*(.*)$/,
  // gcc/clang: path:line:col: error: message
  /^(.+?):(\d+)(?::(\d+))?:\s*(error|warning|fatal error):\s*(.*)$/,
];

export function parseCompilerErrors(text, maxErrors = 50) {
  const seen = new Set();
  const errors = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    let formatted = null;
    for (const pattern of COMPILER_ERROR_PATTERNS) {
      const match = line.match(pattern);
      if (match) {
        const [, file, lineNo, col, severity, codeOrMessage, rest] = match;
        const message = rest !== undefined ? `${codeOrMessage}: ${rest}` : codeOrMessage;
        formatted = `${file}:${lineNo}${col ? `:${col}` : ''}: ${severity}: ${message}`.slice(0, 320);
        break;
      }
    }
    if (!formatted && /undefined reference to|unresolved external symbol|LNK\d{4}/i.test(line)) {
      formatted = line.slice(0, 320);
    }
    if (formatted && !seen.has(formatted)) {
      seen.add(formatted);
      errors.push(formatted);
      if (errors.length >= maxErrors) break;
    }
  }
  return errors;
}

function loadVerifyProfiles() {
  let raw;
  try {
    raw = fs.readFileSync(VERIFY_PROFILES_FILE, 'utf8');
  } catch {
    return {};
  }
  let parsed;
  try {
    parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
  } catch (err) {
    throw new Error(`invalid verify profiles file ${VERIFY_PROFILES_FILE}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`verify profiles file must contain a JSON object of profile name to steps: ${VERIFY_PROFILES_FILE}`);
  }
  return parsed;
}

function artifactSuffix(profile, shell) {
  const artifacts = Array.isArray(profile?.artifacts) ? profile.artifacts.filter((a) => typeof a === 'string' && a) : [];
  if (!artifacts.length) return '';
  if (shell === 'wsl' || shell === 'gitbash') {
    const list = artifacts.map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(' ');
    return `; __ec=$?; echo '[artifacts]'; for __f in ${list}; do if [ -f "$__f" ]; then echo "$__f mtime=$(stat -c '%y' "$__f" | cut -c1-19) size=$(stat -c '%s' "$__f") sha256=$(sha256sum "$__f" | cut -c1-16)"; else echo "MISSING $__f"; fi; done; exit $__ec`;
  }
  const list = artifacts.map((a) => `'${a.replace(/'/g, "''")}'`).join(',');
  return `; $global:__ec=$LASTEXITCODE; Write-Output '[artifacts]'; foreach ($__f in @(${list})) { if (Test-Path $__f) { $__i=Get-Item $__f; $__h=(Get-FileHash $__f -Algorithm SHA256).Hash.Substring(0,16); Write-Output ("{0} mtime={1} size={2} sha256={3}" -f $__f,$__i.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'),$__i.Length,$__h) } else { Write-Output "MISSING $__f" } }; exit $global:__ec`;
}

async function runVerify(args, context) {
  const profiles = loadVerifyProfiles();
  const names = Object.keys(profiles);
  const profileName = optionalString(args, 'profile');
  if (!profileName) {
    return {
      text: `[run_verify] profiles=${names.length}${names.length ? `\n${names.map((n) => `- ${n}`).join('\n')}` : `\n(no profiles defined; the server operator defines approved verification commands in ${VERIFY_PROFILES_FILE} or GCM_VERIFY_PROFILES)`}`,
      isError: false,
    };
  }
  const profile = profiles[profileName];
  if (!profile) throw new Error(`unknown verify profile "${profileName}"; available: ${names.join(', ') || '(none)'}`);
  const steps = Array.isArray(profile) ? profile : profile.steps;
  if (!Array.isArray(steps) || steps.length === 0 || steps.length > 20) {
    throw new Error(`verify profile "${profileName}" must define 1-20 steps`);
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));
  assertModeAllows(root.real, 'edit', 'run_verify');
  // Async mode: long builds exceed some MCP clients' RPC deadline (~60-120s
  // on Gemini web). Start the step as a background job and return its id
  // immediately; poll with job_events / job_status / job_output.
  if (args.async === true) {
    if (steps.length !== 1) throw new Error('run_verify async mode supports single-step profiles; use sync mode or split the profile');
    const spec = steps[0] && typeof steps[0] === 'object' ? steps[0] : {};
    const shell = typeof spec.shell === 'string' ? spec.shell : 'pwsh';
    if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error(`verify step has invalid shell: ${shell}`);
    if (typeof spec.command !== 'string' || !spec.command.trim()) throw new Error('verify step is missing a command');
    const cwd = spec.cwd ? resolveWorkspacePath(root, spec.cwd).real : root.real;
    const invocation = buildInvocation(shell, { command: spec.command + artifactSuffix(profile, shell), distro: spec.distro });
    if (invocation.error) throw new Error(`verify step: ${invocation.error}`);
    const timeoutSec = clampTimeout(spec.timeout_sec, 300, MAX_TIMEOUT_SEC);
    const job = startJob({
      kind: shell, requiredMode: 'edit', file: invocation.file, args: invocation.args, cwd,
      env: invocation.env, timeoutMs: timeoutSec * 1000,
      commandPreview: `run_verify/${profileName}: ${spec.command}`,
    });
    return {
      text: `[run_verify] profile=${profileName} async=true job_id=${job.id} state=${job.state}\nPoll job_events for completion, then job_output summary=true for exit code and errors.`,
      isError: job.state === 'spawn_error',
      structuredContent: { profile: profileName, async: true, job_id: job.id, state: job.state },
    };
  }
  const stopOnFailure = args.stop_on_failure !== false;
  const lines = [`[run_verify] profile=${profileName} workspace=${root.name} steps=${steps.length}`];
  let failed = 0;
  for (const [index, step] of steps.entries()) {
    const spec = step && typeof step === 'object' ? step : {};
    const name = typeof spec.name === 'string' && spec.name ? spec.name : `step-${index + 1}`;
    const shell = typeof spec.shell === 'string' ? spec.shell : 'pwsh';
    if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error(`verify step "${name}" has invalid shell: ${shell}`);
    if (typeof spec.command !== 'string' || !spec.command.trim()) {
      throw new Error(`verify step "${name}" is missing a command`);
    }
    const cwd = spec.cwd ? resolveWorkspacePath(root, spec.cwd).real : root.real;
    const invocation = buildInvocation(shell, { command: spec.command + artifactSuffix(profile, shell), distro: spec.distro });
    if (invocation.error) throw new Error(`verify step "${name}": ${invocation.error}`);
    const timeoutSec = clampTimeout(spec.timeout_sec, 300, MAX_TIMEOUT_SEC);
    const result = await runWithProgress(`verify ${name}`, context?.onProgress, () => runProcess({
      file: invocation.file, args: invocation.args, cwd, env: invocation.env,
      timeoutMs: timeoutSec * 1000, tool: 'run_verify',
      commandPreview: `${profileName}/${name}: ${spec.command}`, signal: context?.signal,
    }));
    const combined = `${result.stdout || ''}\n${result.stderr || ''}`;
    const errors = parseCompilerErrors(combined);
    const status = result.ok ? 'OK' : result.timedOut ? 'TIMED OUT' : result.cancelled ? 'CANCELLED' : 'FAILED';
    lines.push(`--- ${name} [${shell}] status=${status} exit_code=${result.exitCode ?? 'null'} duration_ms=${result.durationMs} errors=${errors.length} ---`);
    lines.push(...errors);
    lines.push(...combined.split(/\r?\n/).filter((l) => l.includes('[artifacts]') || l.includes('sha256=') || l.startsWith('MISSING ')).slice(-30));
    if (!result.ok) {
      failed += 1;
      const tail = combined.split(/\r?\n/).filter((l) => l.trim() !== '').slice(-15);
      if (tail.length) lines.push('last lines:', ...tail.map((l) => l.slice(0, 300)));
      if (stopOnFailure) break;
    }
  }
  lines.push(`[run_verify] result=${failed === 0 ? 'PASS' : 'FAIL'} failed_steps=${failed}`);
  return { text: lines.join('\n'), isError: failed > 0 };
}

// ---- Task state machine -------------------------------------------------------
const TASK_DIR = path.join(LOG_DIR, 'tasks');

function taskPath(id) {
  if (!/^task_[A-Za-z0-9_-]+$/.test(id)) throw new Error(`invalid task_id: ${id}`);
  return path.join(TASK_DIR, `${id}.json`);
}

function loadTask(id) {
  try {
    return JSON.parse(fs.readFileSync(taskPath(id), 'utf8'));
  } catch {
    throw new Error(`unknown task_id: ${id}`);
  }
}

function saveTask(task) {
  fs.mkdirSync(TASK_DIR, { recursive: true });
  fs.writeFileSync(taskPath(task.id), JSON.stringify(task, null, 2), 'utf8');
}

function stringArray(value, label, max = 100) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > max || !value.every((v) => typeof v === 'string')) {
    throw new Error(`"${label}" must be an array of at most ${max} strings`);
  }
  return value;
}

function describeTask(task) {
  return [
    `task_id: ${task.id}`,
    `title: ${task.title}`,
    `state: ${task.state}`,
    `workspace: ${task.workspacePath}`,
    `assignee: ${task.assignee || '(unassigned)'}  reviewer: ${task.reviewer || '(none)'}`,
    `expected_files: ${task.expectedFiles.join(', ') || '(not specified)'}`,
    `do_not_touch: ${task.doNotTouch.join(', ') || '(none)'}`,
    `verification: ${task.verification.join(' ; ') || '(not specified)'}`,
    `acceptance: ${task.acceptance.join(' ; ') || '(not specified)'}`,
    `created: ${task.createdAt}  updated: ${task.updatedAt}`,
    ...(task.report ? [`report: files_changed=${task.report.files_changed.length} verification_entries=${task.report.verification.length} unverified=${task.report.unverified.length}`] : []),
    ...(task.history.length ? ['history:', ...task.history.slice(-10).map((h) => `  ${h.at} ${h.event}${h.note ? ` - ${h.note}` : ''}`)] : []),
  ].join('\n');
}

function workspaceTask(args) {
  const action = requireString(args, 'action');
  if (!['create', 'get', 'list', 'update', 'report', 'verify_diff', 'compare_reports', 'queue_add', 'queue_list', 'queue_next', 'queue_done', 'queue_clear'].includes(action)) {
    throw new Error('"action" must be one of: create, get, list, update, report, verify_diff, compare_reports, queue_add, queue_list, queue_next, queue_done, queue_clear');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));

  if (action === 'list') {
    let ids = [];
    try {
      ids = fs.readdirSync(TASK_DIR).filter((f) => /^task_.*\.json$/.test(f)).map((f) => f.slice(0, -5));
    } catch { ids = []; }
    const rows = ids.sort().reverse().slice(0, 50).map((id) => {
      try {
        const task = loadTask(id);
        return `${id}  state=${task.state}  assignee=${task.assignee || '-'}  ${task.title}`;
      } catch { return `${id}  (unreadable)`; }
    });
    return { text: [`[workspace_task] tasks=${rows.length}`, ...(rows.length ? rows : ['(none)'])].join('\n'), isError: false };
  }

  if (action === 'create') {
    const title = requireString(args, 'title');
    const now = new Date().toISOString();
    const task = {
      id: `task_${now.replace(/[-:T]/g, '').slice(0, 14)}_${crypto.randomBytes(4).toString('hex')}`,
      title,
      state: 'briefed',
      workspaceName: root.name,
      workspacePath: root.real,
      assignee: optionalString(args, 'assignee') || '',
      reviewer: optionalString(args, 'reviewer') || '',
      expectedFiles: stringArray(args.expected_files, 'expected_files'),
      doNotTouch: stringArray(args.do_not_touch, 'do_not_touch'),
      verification: stringArray(args.verification, 'verification', 20),
      acceptance: stringArray(args.acceptance, 'acceptance', 20),
      report: null,
      reports: {},
      createdAt: now,
      updatedAt: now,
      history: [{ at: now, event: 'created', note: '' }],
    };
    saveTask(task);
    audit({ tool: 'workspace_task', event: 'create', cwd: root.real, task: task.id });
    return { text: `[workspace_task] created\n${describeTask(task)}`, isError: false };
  }

  if (action.startsWith('queue_')) {
    const queueFile = path.join(TASK_DIR, 'dispatch-queue.json');
    let queue = { maxConcurrent: 2, items: [] };
    try {
      const parsed = JSON.parse(fs.readFileSync(queueFile, 'utf8'));
      if (parsed && Array.isArray(parsed.items)) queue = parsed;
    } catch { /* fresh queue */ }
    const saveQueue = () => {
      fs.mkdirSync(TASK_DIR, { recursive: true });
      fs.writeFileSync(queueFile, JSON.stringify(queue, null, 2), 'utf8');
    };
    if (action === 'queue_clear') {
      const removed = queue.items.length;
      queue = { maxConcurrent: queue.maxConcurrent || 2, items: [] };
      saveQueue();
      return { text: `[workspace_task] queue_clear removed=${removed}`, isError: false };
    }
    if (action === 'queue_add') {
      const title = requireString(args, 'title');
      if (args.max_concurrent !== undefined) queue.maxConcurrent = clampInt(args.max_concurrent, 2, 1, 16);
      const item = {
        id: `queue_${crypto.randomBytes(4).toString('hex')}`,
        title,
        assignee: optionalString(args, 'assignee') || '',
        priority: clampInt(args.priority, 0, -100, 100),
        state: 'queued',
        createdAt: new Date().toISOString(),
      };
      queue.items.push(item);
      saveQueue();
      return { text: `[workspace_task] queue_add id=${item.id} queued=${queue.items.filter((i) => i.state === 'queued').length} max_concurrent=${queue.maxConcurrent}`, isError: false };
    }
    if (action === 'queue_list') {
      const lines = [`[workspace_task] queue max_concurrent=${queue.maxConcurrent} items=${queue.items.length}`];
      for (const item of queue.items.slice(-50)) {
        lines.push(`  ${item.id} state=${item.state} priority=${item.priority} assignee=${item.assignee || '-'} ${item.title}`);
      }
      return { text: lines.join('\n'), isError: false };
    }
    if (action === 'queue_next') {
      const running = queue.items.filter((i) => i.state === 'running').length;
      if (running >= queue.maxConcurrent) {
        return { text: `[workspace_task] queue_next: concurrency limit reached running=${running}/${queue.maxConcurrent}`, isError: false };
      }
      const next = queue.items.filter((i) => i.state === 'queued')
        .sort((a, b) => b.priority - a.priority || a.createdAt.localeCompare(b.createdAt))[0];
      if (!next) return { text: '[workspace_task] queue_next: queue empty', isError: false };
      next.state = 'running';
      next.startedAt = new Date().toISOString();
      saveQueue();
      return { text: `[workspace_task] queue_next id=${next.id} assignee=${next.assignee || '-'} title=${next.title}`, isError: false };
    }
    // queue_done
    const queueId = requireString(args, 'queue_id').trim();
    const item = queue.items.find((i) => i.id === queueId);
    if (!item) throw new Error(`unknown queue_id: ${queueId}`);
    item.state = args.failed === true ? 'failed' : 'done';
    item.finishedAt = new Date().toISOString();
    saveQueue();
    return { text: `[workspace_task] queue_done id=${queueId} state=${item.state} running=${queue.items.filter((i) => i.state === 'running').length}`, isError: false };
  }

  const id = requireString(args, 'task_id').trim();
  const task = loadTask(id);

  if (action === 'get') return { text: describeTask(task), isError: false };

  if (action === 'update') {
    const state = optionalString(args, 'state');
    const validStates = ['briefed', 'in_progress', 'implemented', 'verifying', 'rework', 'done', 'blocked'];
    if (state && !validStates.includes(state)) throw new Error(`"state" must be one of: ${validStates.join(', ')}`);
    if (state) task.state = state;
    if (args.assignee !== undefined) task.assignee = optionalString(args, 'assignee') || '';
    if (args.reviewer !== undefined) task.reviewer = optionalString(args, 'reviewer') || '';
    task.updatedAt = new Date().toISOString();
    task.history.push({ at: task.updatedAt, event: state ? `state=${state}` : 'updated', note: optionalString(args, 'note') || '' });
    saveTask(task);
    return { text: `[workspace_task] updated\n${describeTask(task)}`, isError: false };
  }

  if (action === 'report') {
    const report = args.report && typeof args.report === 'object' && !Array.isArray(args.report) ? args.report : null;
    if (!report) throw new Error('"report" object is required: { files_changed, verification, checks, unverified }');
    const filesChanged = stringArray(report.files_changed, 'report.files_changed');
    if (!Array.isArray(report.verification)) throw new Error('"report.verification" must be an array of { command, exit_code }');
    for (const entry of report.verification) {
      if (!entry || typeof entry.command !== 'string' || !Number.isInteger(entry.exit_code)) {
        throw new Error('every report.verification entry needs a string command and integer exit_code');
      }
    }
    const normalized = {
      files_changed: filesChanged,
      verification: report.verification,
      checks: stringArray(report.checks, 'report.checks', 50),
      unverified: stringArray(report.unverified, 'report.unverified', 50),
      submittedAt: new Date().toISOString(),
      submittedBy: optionalString(args, 'submitted_by') || task.assignee || 'unknown',
    };
    task.report = normalized;
    task.reports[normalized.submittedBy] = normalized;
    task.state = 'verifying';
    task.updatedAt = normalized.submittedAt;
    task.history.push({ at: task.updatedAt, event: 'report', note: `by ${normalized.submittedBy}` });
    saveTask(task);
    const failedVerification = normalized.verification.filter((v) => v.exit_code !== 0);
    return {
      text: [
        `[workspace_task] report accepted task_id=${task.id} state=verifying`,
        `files_changed=${filesChanged.length} verification_entries=${normalized.verification.length} failed_verification=${failedVerification.length} unverified=${normalized.unverified.length}`,
        ...failedVerification.map((v) => `FAILED: ${v.command} exit_code=${v.exit_code}`),
        ...normalized.unverified.map((u) => `UNVERIFIED: ${u}`),
      ].join('\n'),
      isError: failedVerification.length > 0,
    };
  }

  if (action === 'compare_reports') {
    const entries = Object.entries(task.reports || {});
    if (entries.length < 2) {
      return { text: `[workspace_task] compare_reports needs at least 2 submitted reports, found ${entries.length} (${entries.map(([who]) => who).join(', ') || 'none'})`, isError: false };
    }
    const lines = [`[workspace_task] compare_reports task_id=${task.id} reports=${entries.length}`];
    const allFiles = new Set(entries.flatMap(([, r]) => r.files_changed));
    for (const file of [...allFiles].sort()) {
      const who = entries.filter(([, r]) => r.files_changed.includes(file)).map(([name]) => name);
      if (who.length !== entries.length) lines.push(`file disagreement: ${file} reported by ${who.join(', ')} only`);
    }
    for (const [who, report] of entries) {
      const failed = report.verification.filter((v) => v.exit_code !== 0).length;
      lines.push(`${who}: files=${report.files_changed.length} verification=${report.verification.length} failed=${failed} unverified=${report.unverified.length}`);
    }
    if (lines.length === 1 + entries.length) lines.push('no file-list disagreements');
    return { text: lines.join('\n'), isError: false };
  }

  // verify_diff: actual git changes vs brief expectations
  if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
  const status = runGit(root, ['status', '--porcelain=v1', '--untracked-files=normal']);
  const actual = status.stdout.split(/\r?\n/).filter(Boolean)
    .map((line) => line.slice(3).split(' -> ').pop().replace(/^"|"$/g, ''));
  const matchesPattern = (file, pattern) => {
    const normalized = pattern.replace(/\\/g, '/');
    return file === normalized || globToRegExp(normalized).test(file)
      || file.startsWith(normalized.replace(/\/?$/, '/'));
  };
  const unexpected = task.expectedFiles.length
    ? actual.filter((file) => !task.expectedFiles.some((p) => matchesPattern(file, p)))
    : [];
  const touchedForbidden = actual.filter((file) => task.doNotTouch.some((p) => matchesPattern(file, p)));
  const missingExpected = task.expectedFiles.filter((p) => !actual.some((file) => matchesPattern(file, p)));
  const reported = task.report ? task.report.files_changed : [];
  const unreported = reported.length ? actual.filter((file) => !reported.some((p) => matchesPattern(file, p))) : [];
  const lines = [
    `[workspace_task] verify_diff task_id=${task.id} actual_changed=${actual.length}`,
    ...actual.map((file) => `  changed: ${file}`),
    ...unexpected.map((file) => `UNEXPECTED (not in expected_files): ${file}`),
    ...touchedForbidden.map((file) => `FORBIDDEN (in do_not_touch): ${file}`),
    ...missingExpected.map((file) => `MISSING (expected but unchanged): ${file}`),
    ...unreported.map((file) => `UNREPORTED (changed but not in report): ${file}`),
  ];
  const problems = unexpected.length + touchedForbidden.length + unreported.length;
  lines.push(`result=${problems === 0 ? 'MATCH' : 'MISMATCH'} problems=${problems}`);
  return { text: lines.join('\n'), isError: problems > 0 };
}

// ---- Runtime health -----------------------------------------------------------
function checkPort(host, port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (ok) => { socket.destroy(); resolve(ok); };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

async function runtimeHealth(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  const lines = [`[runtime_health] workspace=${root.name}`];
  let problems = 0;

  const processes = Array.isArray(args.processes) ? args.processes.slice(0, 20) : [];
  if (processes.length) {
    let processText = '';
    if (process.platform === 'win32' && BINS.pwsh) {
      const res = spawnSync(BINS.pwsh, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
        'Get-Process | ForEach-Object { "$($_.ProcessName) $($_.Id) $([math]::Round($_.WorkingSet64/1MB,1))" }'],
      { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024, windowsHide: true });
      processText = res.stdout || '';
    } else {
      const res = spawnSync('ps', ['-eo', 'comm=,pid=,rss='], { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024, windowsHide: true });
      processText = res.stdout || '';
    }
    const processLines = processText.split(/\r?\n/).filter(Boolean);
    for (const spec of processes) {
      const pattern = spec && typeof spec.pattern === 'string' ? spec.pattern : '';
      if (!pattern) continue;
      const minCount = clampInt(spec.min_count, 1, 0, 10000);
      let regex;
      try { regex = new RegExp(pattern, 'i'); } catch { throw new Error(`invalid process pattern: ${pattern}`); }
      const matched = processLines.filter((line) => regex.test(line));
      const ok = matched.length >= minCount;
      if (!ok) problems += 1;
      lines.push(`process /${pattern}/: count=${matched.length} expected>=${minCount} ${ok ? 'OK' : 'PROBLEM'}`);
    }
  }

  const ports = Array.isArray(args.ports) ? args.ports.slice(0, 20) : [];
  for (const spec of ports) {
    const host = spec && typeof spec.host === 'string' && spec.host ? spec.host : '127.0.0.1';
    const port = clampInt(spec?.port, 0, 1, 65535);
    if (!port) continue;
    const ok = await checkPort(host, port);
    if (!ok) problems += 1;
    lines.push(`port ${host}:${port}: ${ok ? 'open' : 'CLOSED (PROBLEM)'}`);
  }

  const logFiles = Array.isArray(args.log_files) ? args.log_files.slice(0, 10) : [];
  for (const spec of logFiles) {
    const rel = spec && typeof spec.path === 'string' ? spec.path : '';
    if (!rel) continue;
    const { real } = resolveWorkspacePath(root, rel);
    assertNotSensitive(toPosix(path.relative(root.real, real)));
    const stat = fs.statSync(real);
    const tailBytes = Math.min(stat.size, 256 * 1024);
    const fd = fs.openSync(real, 'r');
    let tail = '';
    try {
      const buf = Buffer.alloc(tailBytes);
      fs.readSync(fd, buf, 0, tailBytes, stat.size - tailBytes);
      tail = buf.toString('utf8');
    } finally { fs.closeSync(fd); }
    const pattern = typeof spec.pattern === 'string' && spec.pattern ? spec.pattern : 'error|fatal|exception';
    let regex;
    try { regex = new RegExp(pattern, 'i'); } catch { throw new Error(`invalid log pattern: ${pattern}`); }
    const matched = tail.split(/\r?\n/).filter((line) => regex.test(line));
    lines.push(`log ${rel}: size=${stat.size} mtime=${stat.mtime.toISOString()} pattern_matches_in_tail=${matched.length}`);
    lines.push(...matched.slice(-10).map((line) => `  ${line.trim().slice(0, 300)}`));
  }

  if (!processes.length && !ports.length && !logFiles.length) {
    lines.push('(nothing to check: pass processes, ports and/or log_files)');
  }
  lines.push(`result=${problems === 0 ? 'HEALTHY' : 'PROBLEMS'} problems=${problems}`);
  return { text: lines.join('\n'), isError: problems > 0 };
}

// ---- LSP symbol queries ---------------------------------------------------------
function lspRequest(child, state, method, params, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const id = ++state.nextId;
    const timer = setTimeout(() => {
      state.pending.delete(id);
      reject(new Error(`LSP request timed out: ${method}`));
    }, timeoutMs);
    state.pending.set(id, { resolve, reject, timer });
    const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
    child.stdin.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  });
}

function lspNotify(child, method, params) {
  const body = JSON.stringify({ jsonrpc: '2.0', method, params });
  child.stdin.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
}

async function lspSymbol(args) {
  const command = LSP_COMMAND || BINS.clangd || '';
  if (!command) {
    throw new Error('no language server configured: set GCM_LSP_COMMAND (e.g. clangd) or GCM_CLANGD; symbol_context remains available as the heuristic fallback');
  }
  const action = optionalString(args, 'action') || 'definition';
  if (!['definition', 'references', 'symbols', 'hover', 'diagnostics', 'rename', 'format'].includes(action)) {
    throw new Error('"action" must be one of: definition, references, symbols, hover, diagnostics, rename, format');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));
  const inputPath = requireString(args, 'path');
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  assertNotSensitive(rel);
  const line = clampInt(args.line, 1, 1, 1000000);
  const character = clampInt(args.character, 1, 1, 10000);
  const text = fs.readFileSync(real, 'utf8');
  const uri = `file:///${real.replace(/\\/g, '/').replace(/^\//, '')}`;
  const rootUri = `file:///${root.real.replace(/\\/g, '/').replace(/^\//, '')}`;

  const child = spawn(command, LSP_ARGS, { cwd: root.real, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  const state = { nextId: 0, pending: new Map(), buffer: Buffer.alloc(0) };
  child.stdout.on('data', (chunk) => {
    state.buffer = Buffer.concat([state.buffer, chunk]);
    while (true) {
      const headerEnd = state.buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) break;
      const header = state.buffer.subarray(0, headerEnd).toString('utf8');
      const lengthMatch = header.match(/Content-Length:\s*(\d+)/i);
      if (!lengthMatch) { state.buffer = state.buffer.subarray(headerEnd + 4); continue; }
      const length = Number(lengthMatch[1]);
      if (state.buffer.length < headerEnd + 4 + length) break;
      const body = state.buffer.subarray(headerEnd + 4, headerEnd + 4 + length).toString('utf8');
      state.buffer = state.buffer.subarray(headerEnd + 4 + length);
      let message;
      try { message = JSON.parse(body); } catch { continue; }
      if (message.method && message.id === undefined && state.onNotification) {
        state.onNotification(message.method, message.params);
      }
      if (message.id !== undefined && state.pending.has(message.id)) {
        const pending = state.pending.get(message.id);
        state.pending.delete(message.id);
        clearTimeout(pending.timer);
        if (message.error) pending.reject(new Error(`LSP error: ${message.error.message || JSON.stringify(message.error)}`));
        else pending.resolve(message.result);
      }
    }
  });
  let stderrText = '';
  child.stderr.on('data', (chunk) => { stderrText = (stderrText + chunk.toString('utf8')).slice(-2000); });

  try {
    await lspRequest(child, state, 'initialize', {
      processId: process.pid,
      rootUri,
      capabilities: { textDocument: { definition: {}, references: {}, documentSymbol: {}, hover: {} } },
      workspaceFolders: [{ uri: rootUri, name: root.name }],
    });
    lspNotify(child, 'initialized', {});
    lspNotify(child, 'textDocument/didOpen', {
      textDocument: { uri, languageId: path.extname(rel).slice(1) || 'plaintext', version: 1, text },
    });
    const position = { line: line - 1, character: character - 1 };
    let result;
    if (action === 'symbols') {
      result = await lspRequest(child, state, 'textDocument/documentSymbol', { textDocument: { uri } });
    } else if (action === 'references') {
      result = await lspRequest(child, state, 'textDocument/references', {
        textDocument: { uri }, position, context: { includeDeclaration: true },
      });
    } else if (action === 'hover') {
      result = await lspRequest(child, state, 'textDocument/hover', { textDocument: { uri }, position });
    } else if (action === 'rename') {
      const newName = requireString(args, 'new_name').trim();
      result = await lspRequest(child, state, 'textDocument/rename', { textDocument: { uri }, position, newName });
    } else if (action === 'format') {
      result = await lspRequest(child, state, 'textDocument/formatting', {
        textDocument: { uri }, options: { tabSize: clampInt(args.tab_size, 4, 1, 8), insertSpaces: true },
      });
    } else if (action === 'diagnostics') {
      // Collect publishDiagnostics notifications briefly after didOpen.
      result = await new Promise((resolve) => {
        const collected = [];
        const originalHandler = state.onNotification;
        state.onNotification = (method, params) => {
          if (method === 'textDocument/publishDiagnostics' && params?.uri === uri) {
            collected.push(...(params.diagnostics || []));
          }
          if (originalHandler) originalHandler(method, params);
        };
        setTimeout(() => { state.onNotification = originalHandler; resolve(collected); }, 3000);
      });
    } else {
      result = await lspRequest(child, state, 'textDocument/definition', { textDocument: { uri }, position });
    }
    const formatLocation = (loc) => {
      const targetUri = loc.uri || loc.targetUri || '';
      const range = loc.range || loc.targetRange || loc.targetSelectionRange;
      const file = decodeURIComponent(targetUri.replace(/^file:\/\//, '')).replace(/^\//, '');
      const relFile = path.relative(root.real, file) || file;
      return `${toPosix(relFile)}:${range ? range.start.line + 1 : '?'}:${range ? range.start.character + 1 : '?'}`;
    };
    const lines = [`[lsp_symbol] action=${action} file=${rel} line=${line} character=${character} server=${command}`];
    if (action === 'symbols') {
      const flatten = (symbols, depth = 0) => {
        for (const symbol of symbols || []) {
          const range = symbol.range || symbol.location?.range;
          lines.push(`${'  '.repeat(depth)}${symbol.name} kind=${symbol.kind} line=${range ? range.start.line + 1 : '?'}`);
          if (symbol.children) flatten(symbol.children, depth + 1);
          if (lines.length > 200) return;
        }
      };
      flatten(Array.isArray(result) ? result : []);
      if (lines.length === 1) lines.push('(no symbols)');
    } else if (action === 'diagnostics') {
      const diagnostics = Array.isArray(result) ? result : [];
      lines.push(`diagnostics=${diagnostics.length}`,
        ...diagnostics.slice(0, 100).map((d) => `  ${rel}:${(d.range?.start?.line ?? 0) + 1}:${(d.range?.start?.character ?? 0) + 1} severity=${d.severity ?? '-'} ${String(d.message || '').slice(0, 240)}`));
    } else if (action === 'rename') {
      const changes = result?.changes || {};
      const documentChanges = result?.documentChanges || [];
      let editCount = 0;
      for (const edits of Object.values(changes)) editCount += edits.length;
      for (const change of documentChanges) editCount += (change.edits || []).length;
      lines.push(`rename_edits=${editCount} files=${Object.keys(changes).length + documentChanges.length} (preview only; apply with workspace_codemod/patch after review)`);
      for (const [editUri, edits] of Object.entries(changes)) {
        for (const edit of edits.slice(0, 20)) {
          lines.push(`  ${decodeURIComponent(editUri.replace(/^file:\/\//, ''))}:${edit.range.start.line + 1} -> ${edit.newText}`);
        }
      }
    } else if (action === 'format') {
      const edits = Array.isArray(result) ? result : [];
      lines.push(`format_edits=${edits.length} (preview only; nothing written)`);
      for (const edit of edits.slice(0, 20)) {
        lines.push(`  line ${edit.range.start.line + 1}-${edit.range.end.line + 1}: ${JSON.stringify(edit.newText.slice(0, 160))}`);
      }
    } else if (action === 'hover') {
      const contents = result?.contents;
      const value = typeof contents === 'string' ? contents
        : Array.isArray(contents) ? contents.map((c) => (typeof c === 'string' ? c : c.value)).join('\n')
          : contents?.value || '(no hover info)';
      lines.push(String(value).slice(0, 4000));
    } else {
      const locations = Array.isArray(result) ? result : result ? [result] : [];
      lines.push(`locations=${locations.length}`, ...locations.slice(0, 100).map(formatLocation));
    }
    return { text: lines.join('\n'), isError: false };
  } catch (err) {
    throw new Error(`${err.message}${stderrText.trim() ? ` (server stderr: ${stderrText.trim().slice(-500)})` : ''}`);
  } finally {
    try { child.stdin.end(); } catch { /* ignore */ }
    try { child.kill(); } catch { /* ignore */ }
  }
}

// ---- File leases (multi-agent edit coordination) ------------------------------
const LEASE_FILE = path.join(LOG_DIR, 'file-leases.json');

function loadLeases() {
  let leases = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(LEASE_FILE, 'utf8'));
    if (Array.isArray(parsed)) leases = parsed;
  } catch { leases = []; }
  const now = Date.now();
  return leases.filter((lease) => lease && lease.expiresAt > now);
}

function saveLeases(leases) {
  fs.mkdirSync(path.dirname(LEASE_FILE), { recursive: true });
  fs.writeFileSync(LEASE_FILE, JSON.stringify(leases, null, 2), 'utf8');
}

function assertNoForeignLease(root, rel, owner) {
  const key = `${root.real}::${rel}`;
  const foreign = loadLeases().find((lease) => lease.key === key && lease.owner !== owner);
  if (foreign) {
    throw new Error(`file is leased by "${foreign.owner}" until ${new Date(foreign.expiresAt).toISOString()}: ${rel} (pass lease_owner="${foreign.owner}" only if you are that owner, or wait for expiry)`);
  }
}

function fileLease(args) {
  const action = requireString(args, 'action');
  if (!['acquire', 'release', 'list'].includes(action)) {
    throw new Error('"action" must be one of: acquire, release, list');
  }
  const leases = loadLeases();
  if (action === 'list') {
    const lines = [`[file_lease] active=${leases.length}`];
    for (const lease of leases) {
      lines.push(`${lease.owner}  ${lease.workspaceName}:${lease.rel}  expires=${new Date(lease.expiresAt).toISOString()}`);
    }
    return { text: lines.join('\n'), isError: false };
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));
  const owner = requireString(args, 'owner').trim();
  const paths = stringArray(args.paths, 'paths', 50);
  if (!paths.length) throw new Error('"paths" must list at least one file');
  const rels = paths.map((input) => resolveWorkspacePath(root, input).rel);

  if (action === 'release') {
    const kept = leases.filter((lease) => !(lease.owner === owner && lease.workspacePath === root.real && rels.includes(lease.rel)));
    saveLeases(kept);
    return { text: `[file_lease] released=${leases.length - kept.length} owner=${owner}`, isError: false };
  }

  const ttlSec = clampInt(args.ttl_sec, 600, 60, 86400);
  const conflicts = [];
  for (const rel of rels) {
    const key = `${root.real}::${rel}`;
    const foreign = leases.find((lease) => lease.key === key && lease.owner !== owner);
    if (foreign) conflicts.push(`${rel} (held by ${foreign.owner} until ${new Date(foreign.expiresAt).toISOString()})`);
  }
  if (conflicts.length) {
    return { text: [`[file_lease] acquire DENIED owner=${owner}`, ...conflicts.map((c) => `conflict: ${c}`)].join('\n'), isError: true };
  }
  const expiresAt = Date.now() + ttlSec * 1000;
  const kept = leases.filter((lease) => !(lease.owner === owner && lease.workspacePath === root.real && rels.includes(lease.rel)));
  for (const rel of rels) {
    kept.push({ key: `${root.real}::${rel}`, owner, workspaceName: root.name, workspacePath: root.real, rel, expiresAt });
  }
  saveLeases(kept);
  audit({ tool: 'file_lease', event: 'acquire', cwd: root.real, owner, files: rels.length });
  return {
    text: `[file_lease] acquired=${rels.length} owner=${owner} expires=${new Date(expiresAt).toISOString()}\n${rels.map((rel) => `  ${rel}`).join('\n')}`,
    isError: false,
  };
}

// ---- Multi-file atomic patch ----------------------------------------------------
function workspacePatchMulti(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  assertModeAllows(root.real, 'edit', 'workspace_patch_multi');
  const dryRun = args.dry_run === true;
  const leaseOwner = optionalString(args, 'lease_owner') || '';
  if (!Array.isArray(args.items) || args.items.length === 0 || args.items.length > 50) {
    throw new Error('"items" must be an array of 1-50 patch items');
  }
  // Phase 1: validate and compute every result before writing anything.
  const prepared = [];
  const seen = new Set();
  for (const [index, item] of args.items.entries()) {
    if (!item || typeof item !== 'object') throw new Error(`items[${index}] must be an object`);
    const { real, rel } = resolveWorkspacePath(root, requireString(item, 'path'));
    assertNotSensitive(rel);
    if (seen.has(rel)) throw new Error(`duplicate file in items: ${rel} (combine its edits into one item)`);
    seen.add(rel);
    const search = requireString(item, 'search');
    const replacement = typeof item.replace === 'string' ? item.replace : '';
    if (typeof item.replace !== 'string') throw new Error(`items[${index}].replace must be a string`);
    const original = fs.readFileSync(real);
    const currentSha = crypto.createHash('sha256').update(original).digest('hex');
    if (item.expected_sha256 && String(item.expected_sha256).toLowerCase() !== currentSha) {
      throw new Error(`expected_sha256 mismatch for ${rel}: file changed since it was read; nothing was written`);
    }
    const { text: decoded, hadBom } = decodeWorkspaceText(original);
    // Same CRLF fallback as workspace_patch: models usually send LF search
    // text while Windows source files use CRLF line endings.
    let effectiveSearch = search;
    let effectiveReplace = replacement;
    if (!decoded.includes(effectiveSearch) && decoded.includes('\r\n')
        && !effectiveSearch.includes('\r\n') && effectiveSearch.includes('\n')) {
      const crlfSearch = effectiveSearch.replace(/\n/g, '\r\n');
      if (decoded.includes(crlfSearch)) {
        effectiveSearch = crlfSearch;
        if (!effectiveReplace.includes('\r\n') && effectiveReplace.includes('\n')) {
          effectiveReplace = effectiveReplace.replace(/\n/g, '\r\n');
        }
      }
    }
    const occurrences = decoded.split(effectiveSearch).length - 1;
    if (occurrences === 0) throw new Error(`search text not found in ${rel}; nothing was written`);
    if (occurrences > 1 && item.replace_all !== true) {
      throw new Error(`search text occurs ${occurrences} times in ${rel}; set replace_all=true or use a longer unique search; nothing was written`);
    }
    const updated = item.replace_all === true ? decoded.split(effectiveSearch).join(effectiveReplace) : decoded.replace(effectiveSearch, () => effectiveReplace);
    prepared.push({ real, rel, original, updated: encodeWorkspaceText(updated, hadBom), occurrences });
  }
  const summary = prepared.map((entry) => `  ${entry.rel} replacements=${entry.occurrences} bytes=${entry.original.length}->${entry.updated.length}`);
  if (dryRun) {
    return { text: [`[workspace_patch_multi] dry_run files=${prepared.length} (nothing written)`, ...summary].join('\n'), isError: false };
  }
  for (const entry of prepared) assertNoForeignLease(root, entry.rel, leaseOwner);
  // Phase 2: write all; roll back already-written files on any failure.
  const written = [];
  try {
    for (const entry of prepared) {
      fs.writeFileSync(entry.real, entry.updated);
      written.push(entry);
    }
  } catch (err) {
    for (const entry of written) {
      try { fs.writeFileSync(entry.real, entry.original); } catch { /* best effort rollback */ }
    }
    throw new Error(`atomic patch failed and was rolled back (${written.length} file(s) restored): ${err.message}`);
  }
  audit({ tool: 'workspace_patch_multi', event: 'patch', cwd: root.real, files: prepared.length });
  return { text: [`[workspace_patch_multi] patched files=${prepared.length}`, ...summary].join('\n'), isError: false };
}

// ---- Mechanical fixes (detect -> fix loop) ---------------------------------------
function workspaceFix(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  assertModeAllows(root.real, 'edit', 'workspace_fix');
  const dryRun = args.dry_run !== false;
  const fixes = args.fixes && typeof args.fixes === 'object' ? args.fixes : {};
  const wantBom = fixes.bom === true;
  const wantTrailing = fixes.trailing_whitespace === true;
  const wantFinalNewline = fixes.final_newline === true;
  const eol = typeof fixes.eol === 'string' ? fixes.eol.toLowerCase() : '';
  if (eol && !['lf', 'crlf'].includes(eol)) throw new Error('"fixes.eol" must be "lf" or "crlf"');
  if (!wantBom && !wantTrailing && !wantFinalNewline && !eol) {
    throw new Error('specify at least one fix: fixes.bom, fixes.trailing_whitespace, fixes.final_newline, fixes.eol');
  }
  const bomExtensions = new Set((Array.isArray(fixes.bom_extensions) ? fixes.bom_extensions : [])
    .map((ext) => String(ext).toLowerCase().replace(/^\.?/, '.')));
  const glob = optionalString(args, 'glob');
  const singlePath = optionalString(args, 'path');
  let files;
  if (singlePath) {
    files = [resolveWorkspacePath(root, singlePath).rel];
  } else {
    files = collectWorkspaceFiles(root, { includeIgnored: false }).files
      .map((file) => file.rel)
      .filter((rel) => isProbablyTextFile(rel) && (!glob || globToRegExp(glob).test(rel)));
  }
  if (files.length > 500) throw new Error(`too many files matched (${files.length}); narrow with glob or path (limit 500)`);
  const changed = [];
  for (const rel of files) {
    assertNotSensitive(rel);
    const real = path.join(root.real, rel);
    const original = fs.readFileSync(real);
    const { text: decoded, hadBom } = decodeWorkspaceText(original);
    let text = decoded;
    const applied = [];
    if (wantTrailing) {
      const next = text.replace(/[ \t]+(\r?\n)/g, '$1').replace(/[ \t]+$/, '');
      if (next !== text) applied.push('trailing_whitespace');
      text = next;
    }
    if (eol === 'lf') {
      const next = text.replace(/\r\n/g, '\n');
      if (next !== text) applied.push('eol=lf');
      text = next;
    } else if (eol === 'crlf') {
      const next = text.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
      if (next !== text) applied.push('eol=crlf');
      text = next;
    }
    if (wantFinalNewline && text.length && !text.endsWith('\n')) {
      text += eol === 'crlf' ? '\r\n' : '\n';
      applied.push('final_newline');
    }
    const needsBom = wantBom && (bomExtensions.size === 0 || bomExtensions.has(path.extname(rel).toLowerCase()));
    const nextBom = needsBom ? true : hadBom;
    if (needsBom && !hadBom) applied.push('bom');
    const updated = encodeWorkspaceText(text, nextBom);
    if (!updated.equals(original)) {
      changed.push({ rel, real, updated, applied });
    }
  }
  if (!dryRun) {
    for (const entry of changed) fs.writeFileSync(entry.real, entry.updated);
    audit({ tool: 'workspace_fix', event: 'fix', cwd: root.real, files: changed.length });
  }
  return {
    text: [
      `[workspace_fix] dry_run=${dryRun} scanned=${files.length} changed=${changed.length}${dryRun ? ' (nothing written; pass dry_run=false to apply)' : ''}`,
      ...changed.slice(0, 100).map((entry) => `  ${entry.rel}: ${entry.applied.join(', ')}`),
    ].join('\n'),
    isError: false,
  };
}

// ---- Commit planner (plan only, never commits) -----------------------------------
const SECRET_PATTERNS = [
  { label: 'private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { label: 'credential assignment', regex: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|bearerToken)\s*[:=]\s*["'][^"'\s]{8,}["']/i },
  { label: 'known token format', regex: /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b/ },
];

function commitPlan(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
  const status = runGit(root, ['status', '--porcelain=v1', '--untracked-files=normal']);
  const entries = status.stdout.split(/\r?\n/).filter(Boolean).map((line) => ({
    code: line.slice(0, 2),
    file: line.slice(3).split(' -> ').pop().replace(/^"|"$/g, ''),
  }));
  if (!entries.length) return { text: '[commit_plan] working tree clean; nothing to plan', isError: false };

  const numstat = new Map();
  const diffStat = runGit(root, ['diff', '--numstat', 'HEAD'], { allowFailure: true });
  for (const line of diffStat.stdout.split(/\r?\n/).filter(Boolean)) {
    const [added, removed, file] = line.split('\t');
    if (file) numstat.set(file, { added: added === '-' ? 'bin' : Number(added), removed: removed === '-' ? 'bin' : Number(removed) });
  }

  const groups = new Map();
  for (const entry of entries) {
    const parts = entry.file.split('/');
    const group = parts.length > 1 ? `${parts[0]}/` : '(root)';
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(entry);
  }

  const diff = runGit(root, ['diff', 'HEAD', '--unified=0'], { allowFailure: true }).stdout;
  const secretFindings = [];
  let currentFile = '';
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) currentFile = line.slice(6);
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    for (const { label, regex } of SECRET_PATTERNS) {
      if (regex.test(line.slice(1))) secretFindings.push(`${currentFile}: possible ${label} in added line`);
    }
  }

  const lines = [`[commit_plan] changed=${entries.length} groups=${groups.size} secret_findings=${secretFindings.length} (plan only; nothing staged or committed)`];
  let batch = 0;
  for (const [group, groupEntries] of [...groups.entries()].sort((a, b) => b[1].length - a[1].length)) {
    batch += 1;
    const added = groupEntries.reduce((sum, e) => sum + (typeof numstat.get(e.file)?.added === 'number' ? numstat.get(e.file).added : 0), 0);
    const removed = groupEntries.reduce((sum, e) => sum + (typeof numstat.get(e.file)?.removed === 'number' ? numstat.get(e.file).removed : 0), 0);
    lines.push(`--- batch ${batch}: ${group} files=${groupEntries.length} +${added}/-${removed} ---`);
    for (const entry of groupEntries.slice(0, 50)) {
      const stat = numstat.get(entry.file);
      lines.push(`  ${entry.code} ${entry.file}${stat ? ` (+${stat.added}/-${stat.removed})` : ''}`);
    }
    if (groupEntries.length > 50) lines.push(`  ... and ${groupEntries.length - 50} more`);
    lines.push(`  suggested message: update ${group.replace(/\/$/, '')} (${groupEntries.length} file(s))`);
    lines.push(`  suggested staging: git add -- ${groupEntries.slice(0, 20).map((e) => `"${e.file}"`).join(' ')}${groupEntries.length > 20 ? ' ...' : ''}`);
  }
  lines.push(...secretFindings.map((finding) => `SECRET WARNING: ${finding}`));
  lines.push(secretFindings.length
    ? 'result=BLOCKED (resolve secret warnings before committing)'
    : 'result=READY (review batches and messages before committing)');
  return { text: lines.join('\n'), isError: secretFindings.length > 0 };
}

// ---- Project memory ----------------------------------------------------------------
const PROJECT_MEMORY_DIR = path.join(LOG_DIR, 'project-memory');

function projectMemoryFile(root) {
  const hash = crypto.createHash('sha256').update(root.real).digest('hex').slice(0, 16);
  return path.join(PROJECT_MEMORY_DIR, `${hash}.json`);
}

function projectMemory(args) {
  const action = requireString(args, 'action');
  if (!['add', 'list', 'search', 'delete'].includes(action)) {
    throw new Error('"action" must be one of: add, list, search, delete');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));
  const file = projectMemoryFile(root);
  let notes = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (Array.isArray(parsed)) notes = parsed;
  } catch { notes = []; }
  const save = () => {
    fs.mkdirSync(PROJECT_MEMORY_DIR, { recursive: true });
    fs.writeFileSync(file, JSON.stringify(notes, null, 2), 'utf8');
  };
  const describe = (note) => `${note.id}  [${note.tags.join(', ') || 'no tags'}]  ${note.createdAt}\n  ${note.text.slice(0, 500)}`;

  if (action === 'add') {
    const text = requireString(args, 'text').trim();
    if (text.length > 8000) throw new Error('"text" must be at most 8000 characters');
    const note = {
      id: `note_${crypto.randomBytes(4).toString('hex')}`,
      text,
      tags: stringArray(args.tags, 'tags', 10),
      createdAt: new Date().toISOString(),
    };
    notes.push(note);
    save();
    return { text: `[project_memory] added workspace=${root.name} notes=${notes.length}\n${describe(note)}`, isError: false };
  }
  if (action === 'list') {
    const limit = clampInt(args.limit, 20, 1, 100);
    return {
      text: [`[project_memory] workspace=${root.name} notes=${notes.length}`, ...notes.slice(-limit).reverse().map(describe)].join('\n'),
      isError: false,
    };
  }
  if (action === 'search') {
    const query = requireString(args, 'query').toLowerCase();
    const matched = notes.filter((note) => note.text.toLowerCase().includes(query)
      || note.tags.some((tag) => tag.toLowerCase().includes(query)));
    return {
      text: [`[project_memory] search "${query}" matched=${matched.length}/${notes.length}`, ...matched.slice(0, 50).map(describe)].join('\n'),
      isError: false,
    };
  }
  const id = requireString(args, 'note_id').trim();
  if (args.confirm !== true) throw new Error('delete requires confirm=true');
  const before = notes.length;
  notes = notes.filter((note) => note.id !== id);
  if (notes.length === before) throw new Error(`unknown note_id: ${id}`);
  save();
  return { text: `[project_memory] deleted ${id} notes=${notes.length}`, isError: false };
}

// ---- Codemod: cross-file pattern replacement with preview ---------------------
function workspaceCodemod(args) {
  const root = selectWorkspace(optionalString(args, 'workspace'));
  assertModeAllows(root.real, 'edit', 'workspace_codemod');
  const dryRun = args.dry_run !== false;
  const pattern = requireString(args, 'pattern');
  if (typeof args.replacement !== 'string') throw new Error('"replacement" is required and must be a string');
  const replacement = args.replacement;
  const isRegex = args.is_regex !== false;
  const caseSensitive = args.case_sensitive !== false;
  const maxFiles = clampInt(args.max_files, 200, 1, 1000);
  const maxReplacements = clampInt(args.max_replacements, 10000, 1, 100000);
  const includeIgnored = args.include_ignored === true;
  const leaseOwner = optionalString(args, 'lease_owner') || '';

  let regex;
  try {
    const norm = isRegex ? normalizeInlineFlags(pattern) : { pattern: escapeRegExp(pattern), flags: '' };
    regex = new RegExp(norm.pattern, [...new Set((caseSensitive ? 'g' : 'gi') + norm.flags)].join(''));
  } catch (err) {
    throw new Error(`invalid regex "${pattern}": ${err.message}`);
  }
  if (regex.test('')) throw new Error('pattern must not match the empty string');
  regex.lastIndex = 0;

  const glob = optionalString(args, 'glob');
  const scopePath = optionalString(args, 'path');
  let candidateRels;
  if (scopePath) {
    const { real, rel } = resolveWorkspacePath(root, scopePath);
    if (fs.statSync(real).isDirectory()) {
      candidateRels = collectWorkspaceFiles(root, { includeIgnored, startRel: rel }).files.map((file) => file.rel);
    } else {
      candidateRels = [rel];
    }
  } else {
    candidateRels = collectWorkspaceFiles(root, { includeIgnored }).files.map((file) => file.rel);
  }
  candidateRels = candidateRels.filter((rel) => isProbablyTextFile(rel)
    && (!glob || globToRegExp(glob).test(rel) || globToRegExp(glob).test(path.posix.basename(rel))));

  // Phase 1: compute every change before writing anything.
  const prepared = [];
  let totalReplacements = 0;
  let scanned = 0;
  for (const rel of candidateRels) {
    assertNotSensitive(rel);
    const real = path.join(root.real, rel);
    let original;
    try { original = fs.readFileSync(real); } catch { continue; }
    if (original.length > 2_000_000) continue;
    let decoded;
    try { decoded = decodeWorkspaceText(original); } catch { continue; }
    scanned += 1;
    regex.lastIndex = 0;
    const matches = [...decoded.text.matchAll(regex)];
    if (!matches.length) continue;
    totalReplacements += matches.length;
    if (totalReplacements > maxReplacements) {
      throw new Error(`codemod would make more than max_replacements=${maxReplacements} replacements; narrow pattern/path/glob or raise the limit; nothing was written`);
    }
    if (prepared.length >= maxFiles) {
      throw new Error(`codemod would touch more than max_files=${maxFiles} files; narrow pattern/path/glob or raise the limit; nothing was written`);
    }
    regex.lastIndex = 0;
    const updatedText = isRegex
      ? decoded.text.replace(regex, replacement)
      : decoded.text.replace(regex, () => replacement);
    const samples = [];
    const beforeLines = decoded.text.split(/\r?\n/);
    const afterLines = updatedText.split(/\r?\n/);
    for (let i = 0; i < beforeLines.length && samples.length < 3; i += 1) {
      if (beforeLines[i] !== afterLines[i]) {
        samples.push({ line: i + 1, before: beforeLines[i].slice(0, 240), after: (afterLines[i] || '').slice(0, 240) });
      }
    }
    prepared.push({
      rel, real, original,
      updated: encodeWorkspaceText(updatedText, decoded.hadBom),
      replacements: matches.length, samples,
    });
  }

  const lines = [
    `[workspace_codemod] dry_run=${dryRun} scanned=${scanned} files_changed=${prepared.length} replacements=${totalReplacements}${dryRun ? ' (nothing written; pass dry_run=false to apply atomically)' : ''}`,
  ];
  for (const entry of prepared.slice(0, 50)) {
    lines.push(`--- ${entry.rel} replacements=${entry.replacements} ---`);
    for (const sample of entry.samples) {
      lines.push(`  ${sample.line}- ${sample.before}`);
      lines.push(`  ${sample.line}+ ${sample.after}`);
    }
  }
  if (prepared.length > 50) lines.push(`... and ${prepared.length - 50} more file(s)`);
  if (!prepared.length) lines.push('(no matches)');
  if (dryRun || !prepared.length) return { text: lines.join('\n'), isError: false };

  for (const entry of prepared) assertNoForeignLease(root, entry.rel, leaseOwner);
  // Phase 2: write all; roll back already-written files on any failure.
  const written = [];
  try {
    for (const entry of prepared) {
      atomicWriteFileSync(entry.real, entry.updated);
      written.push(entry);
    }
  } catch (err) {
    for (const entry of written) {
      try { atomicWriteFileSync(entry.real, entry.original); } catch { /* best effort rollback */ }
    }
    throw new Error(`codemod failed and was rolled back (${written.length} file(s) restored): ${err.message}`);
  }
  audit({ tool: 'workspace_codemod', event: 'apply', cwd: root.real, files: prepared.length, replacements: totalReplacements });
  return { text: lines.join('\n'), isError: false };
}

// ---- Consolidated generic engines (action-routed to bound description cost) ---
function readWorkspaceFilesText(root, { glob, includeIgnored = false, maxFiles = 2000 } = {}) {
  const { files } = collectWorkspaceFiles(root, { includeIgnored, maxFiles });
  const out = [];
  for (const file of files) {
    if (!isProbablyTextFile(file.rel)) continue;
    if (glob && !globToRegExp(glob).test(file.rel) && !globToRegExp(glob).test(path.posix.basename(file.rel))) continue;
    if (file.size > 2_000_000) continue;
    try {
      const { text } = decodeWorkspaceText(fs.readFileSync(file.full));
      out.push({ rel: file.rel, full: file.full, text, lines: text.split(/\r?\n/) });
    } catch { /* skip binary/invalid */ }
  }
  return out;
}

const SIGNATURE_PATTERNS = [
  /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/,
  /^\s*(?:export\s+)?(?:class|struct|interface|trait|enum(?:\s+class)?)\s+([A-Za-z_$][\w$]*)/,
  /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/,
  /^\s*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/,
  /^\s*(?:[\w:<>,*&~]+\s+)+([A-Za-z_~]\w*(?:::[A-Za-z_~]\w*)?)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:\{|;|$)/,
];

function extractSignatures(text) {
  const signatures = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//') || line.startsWith('#') || line.startsWith('*')) continue;
    for (const pattern of SIGNATURE_PATTERNS) {
      const match = line.match(pattern);
      if (match) {
        const name = match[1].split('::').pop();
        if (['if', 'for', 'while', 'switch', 'return', 'sizeof'].includes(name)) break;
        const normalized = line.replace(/\s+/g, ' ').replace(/\s*\{\s*$/, '').slice(0, 240);
        if (!signatures.has(name)) signatures.set(name, normalized);
        break;
      }
    }
  }
  return signatures;
}

function codeIntel(args) {
  const action = requireString(args, 'action');
  if (!['impact', 'api_surface', 'include_graph', 'duplicates', 'dead_code'].includes(action)) {
    throw new Error('"action" must be one of: impact, api_surface, include_graph, duplicates, dead_code');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));
  const glob = optionalString(args, 'glob');
  const includeIgnored = args.include_ignored === true;

  if (action === 'impact') {
    if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
    const base = optionalString(args, 'base') || 'HEAD';
    const diff = runGit(root, ['diff', base, '--unified=0'], { allowFailure: true }).stdout;
    const changedFiles = new Set();
    const changedSymbols = new Set();
    let currentFile = '';
    for (const line of diff.split(/\r?\n/)) {
      if (line.startsWith('+++ b/')) { currentFile = line.slice(6); changedFiles.add(currentFile); continue; }
      const hunk = line.match(/^@@ .* @@\s*(.*)$/);
      if (hunk && hunk[1]) {
        for (const [name] of extractSignatures(hunk[1])) changedSymbols.add(name);
      }
      if ((line.startsWith('+') || line.startsWith('-')) && !line.startsWith('+++') && !line.startsWith('---')) {
        for (const [name] of extractSignatures(line.slice(1))) changedSymbols.add(name);
      }
    }
    const files = readWorkspaceFilesText(root, { glob, includeIgnored });
    const lines = [
      `[code_intel] impact base=${base} changed_files=${changedFiles.size} changed_symbols=${changedSymbols.size} (heuristic; verify before relying)`,
      ...[...changedFiles].sort().map((file) => `  changed: ${file}`),
    ];
    const affected = new Set();
    for (const symbol of [...changedSymbols].sort().slice(0, 50)) {
      const regex = new RegExp(`\\b${escapeRegExp(symbol)}\\b`);
      const referencing = files.filter((file) => !changedFiles.has(file.rel) && regex.test(file.text))
        .map((file) => file.rel);
      referencing.forEach((file) => affected.add(file));
      lines.push(`symbol ${symbol}: referencing_files=${referencing.length}${referencing.length ? ` (${referencing.slice(0, 10).join(', ')}${referencing.length > 10 ? ', ...' : ''})` : ''}`);
    }
    lines.push(`affected_files_outside_diff=${affected.size}`);
    lines.push('suggested verification: build/test the changed files plus affected files above; run workspace_check and git_diff_summary before committing');
    return { text: lines.join('\n'), isError: false };
  }

  if (action === 'api_surface') {
    const base = optionalString(args, 'base') || 'HEAD';
    const files = readWorkspaceFilesText(root, { glob, includeIgnored });
    const current = new Map();
    for (const file of files) {
      for (const [name, signature] of extractSignatures(file.text)) {
        if (!current.has(name)) current.set(name, { signature, file: file.rel });
      }
    }
    if (!isGitRepo(root)) {
      return {
        text: [`[code_intel] api_surface symbols=${current.size} (no git repo; current surface only)`,
          ...[...current.entries()].sort().slice(0, 200).map(([name, info]) => `  ${info.file}: ${info.signature}`)].join('\n'),
        isError: false,
      };
    }
    const before = new Map();
    const listed = runGit(root, ['ls-tree', '-r', '--name-only', base], { allowFailure: true }).stdout
      .split(/\r?\n/).filter(Boolean).filter((rel) => isProbablyTextFile(rel) && (!glob || globToRegExp(glob).test(rel)));
    for (const rel of listed.slice(0, 2000)) {
      const shown = runGit(root, ['show', `${base}:${rel}`], { allowFailure: true });
      if (shown.status !== 0) continue;
      for (const [name, signature] of extractSignatures(shown.stdout)) {
        if (!before.has(name)) before.set(name, { signature, file: rel });
      }
    }
    const added = [...current.keys()].filter((name) => !before.has(name)).sort();
    const removed = [...before.keys()].filter((name) => !current.has(name)).sort();
    const changed = [...current.keys()].filter((name) => before.has(name)
      && before.get(name).signature !== current.get(name).signature).sort();
    const lines = [
      `[code_intel] api_surface base=${base} before=${before.size} current=${current.size} added=${added.length} removed=${removed.length} signature_changed=${changed.length} (heuristic extraction; ABI changes need compiler verification)`,
      ...added.slice(0, 50).map((name) => `  ADDED ${current.get(name).file}: ${current.get(name).signature}`),
      ...removed.slice(0, 50).map((name) => `  REMOVED ${before.get(name).file}: ${before.get(name).signature}`),
      ...changed.slice(0, 50).map((name) => `  CHANGED ${name}:\n    before: ${before.get(name).signature}\n    after:  ${current.get(name).signature}`),
    ];
    return { text: lines.join('\n'), isError: removed.length > 0 || changed.length > 0 };
  }

  if (action === 'include_graph') {
    const target = optionalString(args, 'target');
    const files = readWorkspaceFilesText(root, { glob, includeIgnored });
    const edges = new Map();
    const includePatterns = [
      /^\s*#include\s*[<"]([^>"]+)[>"]/,
      /^\s*(?:import|export)\s+.*?\sfrom\s+['"]([^'"]+)['"]/,
      /^\s*(?:from|import)\s+([\w.]+)/,
      /^\s*(?:const|let|var)\s+.*?require\(['"]([^'"]+)['"]\)/,
    ];
    for (const file of files) {
      const deps = new Set();
      for (const line of file.lines) {
        for (const pattern of includePatterns) {
          const match = line.match(pattern);
          if (match) { deps.add(match[1]); break; }
        }
      }
      if (deps.size) edges.set(file.rel, deps);
    }
    if (target) {
      const base = path.posix.basename(target);
      const direct = [...edges.entries()].filter(([, deps]) => [...deps].some((dep) => dep === target || path.posix.basename(dep) === base))
        .map(([file]) => file);
      const transitive = new Set(direct);
      let frontier = direct;
      for (let depth = 0; depth < 5 && frontier.length; depth += 1) {
        const next = [];
        for (const [file, deps] of edges.entries()) {
          if (transitive.has(file)) continue;
          if ([...deps].some((dep) => frontier.some((f) => path.posix.basename(dep) === path.posix.basename(f)))) {
            transitive.add(file);
            next.push(file);
          }
        }
        frontier = next;
      }
      return {
        text: [
          `[code_intel] include_graph target=${target} direct_includers=${direct.length} transitive_includers=${transitive.size}`,
          ...[...transitive].sort().slice(0, 100).map((file) => `  ${file}${direct.includes(file) ? ' (direct)' : ''}`),
        ].join('\n'),
        isError: false,
      };
    }
    const mostIncluded = new Map();
    for (const deps of edges.values()) {
      for (const dep of deps) mostIncluded.set(dep, (mostIncluded.get(dep) || 0) + 1);
    }
    const top = [...mostIncluded.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30);
    return {
      text: [`[code_intel] include_graph files_with_includes=${edges.size} distinct_includes=${mostIncluded.size}`,
        ...top.map(([dep, count]) => `  ${dep}: included by ${count} file(s)`)].join('\n'),
      isError: false,
    };
  }

  if (action === 'duplicates') {
    const windowLines = clampInt(args.window_lines, 6, 3, 30);
    const files = readWorkspaceFilesText(root, { glob, includeIgnored });
    const blocks = new Map();
    for (const file of files) {
      const normalized = file.lines.map((line) => line.trim()).filter((line) => line && !line.startsWith('//'));
      for (let i = 0; i + windowLines <= normalized.length; i += 1) {
        const block = normalized.slice(i, i + windowLines).join('\n');
        if (block.length < 80) continue;
        const hash = crypto.createHash('sha256').update(block).digest('hex').slice(0, 12);
        if (!blocks.has(hash)) blocks.set(hash, { block, locations: [] });
        const entry = blocks.get(hash);
        if (!entry.locations.some((loc) => loc.file === file.rel)) entry.locations.push({ file: file.rel });
      }
    }
    const duplicated = [...blocks.values()].filter((entry) => entry.locations.length > 1)
      .sort((a, b) => b.locations.length - a.locations.length);
    const lines = [`[code_intel] duplicates window_lines=${windowLines} duplicated_blocks=${duplicated.length} (normalized text; review before refactoring)`];
    for (const entry of duplicated.slice(0, 20)) {
      lines.push(`--- in ${entry.locations.map((loc) => loc.file).join(', ')} ---`);
      lines.push(...entry.block.split('\n').slice(0, 3).map((line) => `  ${line.slice(0, 160)}`));
    }
    return { text: lines.join('\n'), isError: false };
  }

  // dead_code
  const files = readWorkspaceFilesText(root, { glob, includeIgnored });
  const definitions = new Map();
  for (const file of files) {
    for (const [name, signature] of extractSignatures(file.text)) {
      if (!definitions.has(name)) definitions.set(name, { signature, file: file.rel });
    }
  }
  const corpus = files.map((file) => file.text).join('\n');
  const candidates = [];
  for (const [name, info] of definitions.entries()) {
    if (name.length < 4 || name === 'main') continue;
    const occurrences = (corpus.match(new RegExp(`\\b${escapeRegExp(name)}\\b`, 'g')) || []).length;
    if (occurrences <= 1) candidates.push({ name, ...info, occurrences });
  }
  return {
    text: [
      `[code_intel] dead_code definitions=${definitions.size} unreferenced_candidates=${candidates.length} (heuristic: virtual overrides, exports and reflection are invisible here; verify before deleting)`,
      ...candidates.sort((a, b) => a.file.localeCompare(b.file)).slice(0, 100)
        .map((candidate) => `  ${candidate.file}: ${candidate.signature}`),
    ].join('\n'),
    isError: false,
  };
}

function workspaceUtil(args) {
  const action = requireString(args, 'action');
  if (!['diff_trees', 'cross_search', 'todo_tracker', 'git_history'].includes(action)) {
    throw new Error('"action" must be one of: diff_trees, cross_search, todo_tracker, git_history');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));

  if (action === 'cross_search') {
    const query = requireString(args, 'query');
    const sections = [];
    let total = 0;
    for (const candidate of WORKSPACE_ROOTS) {
      try {
        const result = workspaceSearch({
          workspace: candidate.name, query,
          is_regex: args.is_regex, case_sensitive: args.case_sensitive,
          glob: optionalString(args, 'glob'), output_mode: 'files',
          include_ignored: args.include_ignored === true,
          max_results: clampInt(args.max_results, 30, 1, 500),
        });
        const count = result.structuredContent?.match_count || 0;
        total += count;
        sections.push(`===== ${candidate.name} (${candidate.path}) matches=${count} =====\n${result.text.split('\n').slice(1).join('\n')}`);
      } catch (err) {
        sections.push(`===== ${candidate.name} ERROR: ${err.message} =====`);
      }
    }
    return { text: [`[workspace_util] cross_search workspaces=${WORKSPACE_ROOTS.length} total_matches=${total}`, ...sections].join('\n'), isError: false };
  }

  if (action === 'todo_tracker') {
    const files = readWorkspaceFilesText(root, { glob: optionalString(args, 'glob'), includeIgnored: args.include_ignored === true });
    const pattern = /\b(TODO|FIXME|XXX|HACK)\b[:\s]*(.*)$/;
    const items = [];
    for (const file of files) {
      file.lines.forEach((line, index) => {
        const match = line.match(pattern);
        if (match) items.push({ file: file.rel, line: index + 1, kind: match[1], text: match[2].trim().slice(0, 160) });
      });
    }
    const byKind = {};
    for (const item of items) byKind[item.kind] = (byKind[item.kind] || 0) + 1;
    return {
      text: [
        `[workspace_util] todo_tracker total=${items.length} ${Object.entries(byKind).map(([k, v]) => `${k}=${v}`).join(' ')}`,
        ...items.slice(0, 200).map((item) => `  ${item.file}:${item.line} ${item.kind} ${item.text}`),
      ].join('\n'),
      isError: false,
    };
  }

  if (action === 'diff_trees') {
    const leftRel = requireString(args, 'left');
    const rightRel = requireString(args, 'right');
    const left = resolveWorkspacePath(root, leftRel);
    const right = resolveWorkspacePath(root, rightRel);
    const collect = (baseReal) => {
      const map = new Map();
      const { files } = collectWorkspaceFiles({ real: baseReal }, { includeIgnored: true, maxFiles: 10000, startRel: '.' });
      for (const file of files) {
        if (WORKSPACE_SKIP_DIRS.has(file.rel.split('/')[0].toLowerCase())) continue;
        try {
          const buffer = fs.readFileSync(file.full);
          map.set(file.rel, { size: buffer.length, sha256: crypto.createHash('sha256').update(buffer).digest('hex') });
        } catch { /* unreadable file skipped */ }
      }
      return map;
    };
    const leftMap = collect(left.real);
    const rightMap = collect(right.real);
    const onlyLeft = [...leftMap.keys()].filter((file) => !rightMap.has(file)).sort();
    const onlyRight = [...rightMap.keys()].filter((file) => !leftMap.has(file)).sort();
    const changed = [...leftMap.keys()].filter((file) => rightMap.has(file)
      && leftMap.get(file).sha256 !== rightMap.get(file).sha256).sort();
    return {
      text: [
        `[workspace_util] diff_trees left=${leftRel} files=${leftMap.size} right=${rightRel} files=${rightMap.size} only_left=${onlyLeft.length} only_right=${onlyRight.length} changed=${changed.length}`,
        ...onlyLeft.slice(0, 50).map((file) => `  only in left: ${file} (${leftMap.get(file).size} bytes)`),
        ...onlyRight.slice(0, 50).map((file) => `  only in right: ${file} (${rightMap.get(file).size} bytes)`),
        ...changed.slice(0, 50).map((file) => `  changed: ${file} (${leftMap.get(file).size} -> ${rightMap.get(file).size} bytes)`),
      ].join('\n'),
      isError: false,
    };
  }

  // git_history: blame / pickaxe / conflicts
  if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
  const mode = optionalString(args, 'mode') || 'blame';
  if (mode === 'blame') {
    const file = requireString(args, 'path');
    const start = clampInt(args.start_line, 1, 1, 1000000);
    const end = clampInt(args.end_line, start + 20, start, start + 200);
    const result = runGit(root, ['blame', '-L', `${start},${end}`, '--date=short', '--', file], { allowFailure: true });
    if (result.status !== 0) throw new Error(`git blame failed: ${result.stderr.trim().slice(0, 300)}`);
    return { text: `[workspace_util] git_history blame ${file}:${start}-${end}\n${result.stdout.trim()}`, isError: false };
  }
  if (mode === 'pickaxe') {
    const query = requireString(args, 'query');
    const result = runGit(root, ['log', '--oneline', '--date=short', '--format=%h %ad %s', `-S${query}`, '--max-count=30'], { allowFailure: true });
    return {
      text: `[workspace_util] git_history pickaxe "${query}"\n${result.stdout.trim() || '(no commits changed the occurrence count of this string)'}`,
      isError: false,
    };
  }
  if (mode === 'conflicts') {
    const status = runGit(root, ['status', '--porcelain=v1'], { allowFailure: true }).stdout;
    const conflicted = status.split(/\r?\n/).filter((line) => /^(DD|AU|UD|UA|DU|AA|UU)/.test(line))
      .map((line) => line.slice(3));
    const lines = [`[workspace_util] git_history conflicts=${conflicted.length}`];
    for (const file of conflicted.slice(0, 20)) {
      lines.push(`--- ${file} ---`);
      try {
        const text = fs.readFileSync(path.join(root.real, file), 'utf8');
        const blocks = text.split(/^<{7}.*$/m).slice(1);
        lines.push(`  conflict blocks=${blocks.length}`);
        for (const block of blocks.slice(0, 3)) {
          const [ours, theirs] = block.split(/^={7}$/m);
          lines.push(`  ours: ${(ours || '').trim().split(/\r?\n/)[0]?.slice(0, 160) || ''}`);
          lines.push(`  theirs: ${(theirs || '').replace(/^>{7}.*$/m, '').trim().split(/\r?\n/)[0]?.slice(0, 160) || ''}`);
        }
      } catch { lines.push('  (unreadable)'); }
    }
    return { text: lines.join('\n'), isError: conflicted.length > 0 };
  }
  throw new Error('"mode" must be one of: blame, pickaxe, conflicts');
}

// ---- Ops: doctor, audit search, benchmark, watch, changelog, test/dependency --
const activeWatches = new Map();

async function opsTools(args, context) {
  const action = requireString(args, 'action');
  if (!['config_doctor', 'audit_search', 'benchmark', 'watch', 'changelog', 'test_results', 'dependency_audit'].includes(action)) {
    throw new Error('"action" must be one of: config_doctor, audit_search, benchmark, watch, changelog, test_results, dependency_audit');
  }
  const root = selectWorkspace(optionalString(args, 'workspace'));

  if (action === 'config_doctor') {
    const profiles = (() => { try { return Object.keys(loadVerifyProfiles()); } catch { return ['(invalid file)']; } })();
    const checksFile = path.join(root.real, '.gcm-checks.json');
    const lines = [
      '[ops_tools] config_doctor',
      `global_mode=${MCP_MODE} tool_profile=${TOOL_PROFILE}`,
      `workspaces=${WORKSPACE_ROOTS.map((r) => `${r.name}:${r.mode}${r.exists ? '' : ' (MISSING)'}`).join(', ') || '(none configured)'}`,
      `binaries: pwsh=${Boolean(BINS.pwsh)} gitBash=${Boolean(BINS.gitBash)} wsl=${Boolean(BINS.wsl)} git=${Boolean(BINS.git)} rg=${Boolean(BINS.rg)} clangd=${Boolean(BINS.clangd)} ssh=${Boolean(BINS.ssh)} agy=${Boolean(BINS.agy)} dsh=${Boolean(BINS.dsh)}`,
      `lsp: ${LSP_COMMAND || BINS.clangd || '(not configured; lsp_symbol disabled)'}`,
      `verify_profiles=${profiles.length ? profiles.join(', ') : '(none; run_verify has nothing to run)'}`,
      `workspace_checks_profile=${fs.existsSync(checksFile) ? checksFile : '(none; workspace_check needs inline checks)'}`,
      `telemetry=${TELEMETRY_ENABLED ? TELEMETRY_LOG : 'disabled'} output_budget_chars=${OUTPUT_BUDGET_CHARS}`,
      `ssh_hosts=${Object.keys(SSH_HOSTS).join(', ') || '(none configured; remote_ssh disabled)'}`,
      `active_watches=${activeWatches.size} active_leases=${loadLeases().length}`,
    ];
    const warnings = [];
    if (!BINS.rg) warnings.push('ripgrep not installed: search uses the slower Node engine');
    if (!LSP_COMMAND && !BINS.clangd) warnings.push('no language server: symbol_context stays heuristic');
    if (!profiles.length) warnings.push('no verify profiles: run_verify cannot run build/test pipelines');
    if (!fs.existsSync(checksFile)) warnings.push('no .gcm-checks.json in workspace: mechanical checks need inline rules');
    lines.push(...warnings.map((warning) => `WARNING: ${warning}`));
    return { text: lines.join('\n'), isError: false };
  }

  if (action === 'audit_search') {
    const query = (optionalString(args, 'query') || '').toLowerCase();
    const toolFilter = optionalString(args, 'tool');
    const limit = clampInt(args.limit, 50, 1, 500);
    const readJsonl = (file) => {
      try {
        return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean)
          .map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
      } catch { return []; }
    };
    const auditEntries = readJsonl(AUDIT_LOG).map((entry) => ({ source: 'audit', ...entry }));
    const telemetryEntries = readJsonl(TELEMETRY_LOG).map((entry) => ({ source: 'telemetry', ...entry }));
    const matched = [...auditEntries, ...telemetryEntries]
      .filter((entry) => (!toolFilter || entry.tool === toolFilter)
        && (!query || JSON.stringify(entry).toLowerCase().includes(query)))
      .slice(-limit);
    return {
      text: [
        `[ops_tools] audit_search matched=${matched.length} (audit=${auditEntries.length} telemetry=${telemetryEntries.length} total entries scanned)`,
        ...matched.map((entry) => `  ${entry.ts || entry.time || ''} [${entry.source}] tool=${entry.tool || '-'} ${entry.event || ''} ${entry.commandPreview ? String(entry.commandPreview).slice(0, 160) : ''} ${entry.cwd || ''}`.trimEnd()),
      ].join('\n'),
      isError: false,
    };
  }

  if (action === 'benchmark') {
    assertModeAllows(root.real, 'edit', 'ops_tools benchmark');
    const shell = optionalString(args, 'shell') || 'pwsh';
    if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error('"shell" must be one of: pwsh, gitbash, wsl');
    const command = requireString(args, 'command');
    const runs = clampInt(args.runs, 5, 1, 20);
    const invocation = buildInvocation(shell, { command, distro: optionalString(args, 'distro') });
    if (invocation.error) throw new Error(invocation.error);
    const durations = [];
    const exitCodes = [];
    for (let i = 0; i < runs; i += 1) {
      const result = await runProcess({
        file: invocation.file, args: invocation.args, cwd: root.real, env: invocation.env,
        timeoutMs: clampTimeout(args.timeout_sec, 120, MAX_TIMEOUT_SEC) * 1000,
        tool: 'ops_tools', commandPreview: `benchmark: ${command}`, signal: context?.signal,
      });
      durations.push(result.durationMs);
      exitCodes.push(result.exitCode);
    }
    const sorted = [...durations].sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length / 2)];
    const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
    return {
      text: `[ops_tools] benchmark shell=${shell} runs=${runs} durations_ms=${durations.join(',')} min=${sorted[0]} median=${median} p95=${p95} max=${sorted[sorted.length - 1]} exit_codes=${exitCodes.join(',')}`,
      isError: exitCodes.some((code) => code !== 0),
    };
  }

  if (action === 'watch') {
    const mode = optionalString(args, 'mode') || 'list';
    if (mode === 'list') {
      const lines = [`[ops_tools] watch active=${activeWatches.size}`];
      for (const [id, watch] of activeWatches.entries()) {
        lines.push(`  ${id} workspace=${watch.workspaceName} path=${watch.rel} pattern=${watch.pattern || '-'} events=${watch.events.length} started=${watch.startedAt}`);
      }
      return { text: lines.join('\n'), isError: false };
    }
    if (mode === 'stop') {
      const id = requireString(args, 'watch_id');
      const watch = activeWatches.get(id);
      if (!watch) throw new Error(`unknown watch_id: ${id}`);
      watch.watcher.close();
      activeWatches.delete(id);
      return { text: `[ops_tools] watch stopped ${id} events=${watch.events.length}`, isError: false };
    }
    if (mode === 'events') {
      const id = requireString(args, 'watch_id');
      const watch = activeWatches.get(id);
      if (!watch) throw new Error(`unknown watch_id: ${id}`);
      return {
        text: [`[ops_tools] watch events ${id} total=${watch.events.length}`,
          ...watch.events.slice(-100).map((event) => `  ${event.at} ${event.kind} ${event.file}${event.line ? ` :: ${event.line}` : ''}`)].join('\n'),
        isError: false,
      };
    }
    if (mode !== 'start') throw new Error('"mode" must be one of: start, list, events, stop');
    assertModeAllows(root.real, 'edit', 'ops_tools watch');
    const rel = optionalString(args, 'path') || '.';
    const { real } = resolveWorkspacePath(root, rel);
    const pattern = optionalString(args, 'pattern');
    let patternRegex = null;
    if (pattern) {
      try { patternRegex = new RegExp(pattern, 'i'); } catch (err) { throw new Error(`invalid pattern: ${err.message}`); }
    }
    const id = `watch_${crypto.randomBytes(4).toString('hex')}`;
    const watch = {
      workspaceName: root.name, rel, pattern: pattern || '', events: [],
      startedAt: new Date().toISOString(), watcher: null, lastSizes: new Map(),
    };
    const record = (kind, file, line) => {
      watch.events.push({ at: new Date().toISOString(), kind, file, line });
      if (watch.events.length > 500) watch.events.splice(0, watch.events.length - 500);
    };
    watch.watcher = fs.watch(real, { recursive: true }, (eventType, filename) => {
      const file = filename ? toPosix(String(filename)) : '(unknown)';
      if (patternRegex) {
        // Log-pattern mode: surface newly appended matching lines.
        try {
          const full = path.join(real, String(filename || ''));
          const stat = fs.statSync(full);
          if (!stat.isFile()) return;
          const previous = watch.lastSizes.get(file) || 0;
          if (stat.size <= previous) { watch.lastSizes.set(file, stat.size); return; }
          const fd = fs.openSync(full, 'r');
          try {
            const length = Math.min(stat.size - previous, 256 * 1024);
            const buf = Buffer.alloc(length);
            fs.readSync(fd, buf, 0, length, stat.size - length);
            for (const line of buf.toString('utf8').split(/\r?\n/)) {
              if (patternRegex.test(line)) record('log_match', file, line.trim().slice(0, 240));
            }
          } finally { fs.closeSync(fd); }
          watch.lastSizes.set(file, stat.size);
        } catch { /* file vanished mid-event */ }
        return;
      }
      record(eventType, file);
    });
    watch.watcher.on('error', () => {});
    activeWatches.set(id, watch);
    audit({ tool: 'ops_tools', event: 'watch_start', cwd: root.real, watch: id });
    return {
      text: `[ops_tools] watch started watch_id=${id} workspace=${root.name} path=${rel}${pattern ? ` pattern=/${pattern}/ (log matching lines recorded)` : ' (file changes recorded)'}; poll with mode=events, stop with mode=stop`,
      isError: false,
    };
  }

  if (action === 'changelog') {
    if (!isGitRepo(root)) throw new Error(`workspace is not a git repository: ${root.path}`);
    const from = optionalString(args, 'from');
    const to = optionalString(args, 'to') || 'HEAD';
    const range = from ? `${from}..${to}` : to;
    const result = runGit(root, ['log', '--date=short', '--format=%ad|%h|%s', '--max-count=200', range], { allowFailure: true });
    if (result.status !== 0) throw new Error(`git log failed: ${result.stderr.trim().slice(0, 300)}`);
    const groups = new Map();
    for (const line of result.stdout.split(/\r?\n/).filter(Boolean)) {
      const [date, hash, subject] = line.split('|');
      const typeMatch = subject.match(/^(\w+)(?:\([^)]*\))?!?:\s*(.*)$/);
      const group = typeMatch ? typeMatch[1].toLowerCase() : 'other';
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push(`- ${typeMatch ? typeMatch[2] : subject} (${hash}, ${date})`);
    }
    const lines = [`[ops_tools] changelog range=${range} commits=${[...groups.values()].reduce((sum, g) => sum + g.length, 0)}`];
    for (const [group, entries] of [...groups.entries()].sort()) {
      lines.push(`### ${group}`, ...entries);
    }
    return { text: lines.join('\n'), isError: false };
  }

  if (action === 'test_results') {
    const rel = requireString(args, 'path');
    const { real } = resolveWorkspacePath(root, rel);
    assertNotSensitive(rel);
    const text = fs.readFileSync(real, 'utf8');
    const failures = [];
    let total = 0;
    let passed = 0;
    let failed = 0;
    // JUnit/TRX XML
    const xmlCases = [...text.matchAll(/<testcase[^>]*name="([^"]*)"[^>]*>([\s\S]*?)<\/testcase>/g)];
    if (xmlCases.length) {
      total = xmlCases.length;
      for (const [, name, body] of xmlCases) {
        if (/<failure|<error/.test(body)) {
          failed += 1;
          const message = body.match(/message="([^"]*)"/)?.[1] || '';
          failures.push(`${name}: ${message}`.slice(0, 300));
        } else passed += 1;
      }
    } else {
      // gtest / generic text
      for (const line of text.split(/\r?\n/)) {
        if (/^\[\s+RUN\s+\]/.test(line)) total += 1;
        if (/^\[\s+OK\s+\]/.test(line)) passed += 1;
        const failedMatch = line.match(/^\[\s+FAILED\s+\]\s*(.*)$/);
        if (failedMatch) { failed += 1; failures.push(failedMatch[1].slice(0, 300)); }
        const genericFail = line.match(/^\s*(?:FAIL|FAILED|ERROR)[:\s]+(.+)$/);
        if (genericFail && !failedMatch) failures.push(genericFail[1].slice(0, 300));
      }
      if (!total) total = passed + failed;
    }
    return {
      text: [
        `[ops_tools] test_results file=${rel} total=${total} passed=${passed} failed=${failed}`,
        ...[...new Set(failures)].slice(0, 100).map((failure) => `  FAILED: ${failure}`),
      ].join('\n'),
      isError: failed > 0,
    };
  }

  // dependency_audit: operator profile commands only, summarized
  const profiles = loadVerifyProfiles();
  const profileName = optionalString(args, 'profile') || 'dependencies';
  const profile = profiles[profileName];
  if (!profile) {
    throw new Error(`no "${profileName}" profile in verify profiles; define one with your package manager audit/outdated commands (operator-approved), then retry`);
  }
  return runVerify({ profile: profileName, workspace: optionalString(args, 'workspace'), stop_on_failure: false }, context);
}

function briefLint(args) {
  const text = requireString(args, 'text');
  const checks = [
    { label: 'concrete file path', ok: /[\w./\\-]+\.(?:cpp|hpp|c|h|cc|js|mjs|ts|tsx|py|cs|java|go|rs|md|json|ya?ml|toml)\b/i.test(text), hint: 'name the exact file(s) to change' },
    { label: 'line number or range', ok: /:\d+(?:\s*[-–]\s*\d+)?\b|line\s+\d+/i.test(text), hint: 'give file:line or a line range per item' },
    { label: 'function/symbol name', ok: /\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)?\s*\(/.test(text) || /function|函數|方法/i.test(text), hint: 'name the function/symbol and its signature' },
    { label: 'current code quoted', ok: /```/.test(text) || /current|現有|目前.*code/i.test(text), hint: 'quote the current code being changed' },
    { label: 'exact change described', ok: /replace|change|add|remove|fix|改|加|刪|修/i.test(text), hint: 'state the exact change per location' },
    { label: 'do-not-touch scope', ok: /do not|don't|must not|唔好|不要|禁止|not touch/i.test(text), hint: 'state files/areas that must not be touched' },
    { label: 'verification commands', ok: /npm|cmake|msbuild|dotnet|cargo|pytest|build|test|編譯|驗證/i.test(text), hint: 'give exact build/test commands that prove the fix' },
    { label: 'report format', ok: /report|報告|回報/i.test(text), hint: 'state the required report format (files changed, exit codes, unverified)' },
  ];
  const mech = [];
  let root = null;
  const wsArg = optionalString(args, 'workspace');
  try { root = wsArg ? selectWorkspace(wsArg) : null; } catch { root = null; }
  if (root && root.exists) {
    mech.push({ label: 'header literal gemini-computer-mcp', ok: text.includes('gemini-computer-mcp'), detail: text.includes('gemini-computer-mcp') ? 'present' : 'missing' });
    const refs = [...text.matchAll(/([\w./\\[\]-]+\.(?:cpp|hpp|c|h|cc|js|ts|py|md|json|bat|ps1)):(\d+)(?:\s*[-–]\s*(\d+))?/gi)].slice(0, 60);
    const seen = new Set();
    for (const m of refs) {
      const key = `${m[1]}:${m[2]}`;
      if (seen.has(key)) continue; seen.add(key);
      try {
        const { real } = resolveWorkspacePath(root, m[1].replace(/\\/g, '/'));
        const lines = fs.readFileSync(real, 'utf8').split(/\r?\n/).length;
        const ln = Number(m[2]);
        mech.push({ label: `file:line ${m[1]}:${ln}`, ok: ln >= 1 && ln <= lines, detail: `lines=${lines}` });
      } catch (e) { mech.push({ label: `file:line ${m[1]}:${m[2]}`, ok: false, detail: String(e.message || e).slice(0, 120) }); }
    }
    const idents = [...new Set([...text.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{5,})\s*\(/g)].map((m) => m[1]))].slice(0, 20);
    for (const id of idents) {
      if (!BINS.rg) break;
      const res = spawnSync(BINS.rg, ['-l', '--max-count', '1', '-F', id, root.real], { encoding: 'utf8', timeout: 15000 });
      const count = (res.stdout || '').split(/\r?\n/).filter(Boolean).length;
      mech.push({ label: `identifier ${id}`, ok: count > 0, detail: `files>=${count}` });
    }
    const greps = [...text.matchAll(/grep[^\n`]*?["']([^"'\n]{2,80})["']/gi)].slice(0, 10);
    for (const g of greps) {
      if (!BINS.rg) break;
      const res = spawnSync(BINS.rg, ['-c', '-F', g[1], root.real], { encoding: 'utf8', timeout: 15000 });
      const total = (res.stdout || '').split(/\r?\n/).reduce((a, l) => a + (Number(l.split(':').pop()) || 0), 0);
      mech.push({ label: `acceptance grep "${g[1]}"`, ok: true, detail: `pre-run count=${total}` });
    }
  } else {
    mech.push({ label: 'header literal gemini-computer-mcp', ok: true, detail: text.includes('gemini-computer-mcp') ? 'present' : 'missing (strict when workspace given)' });
  }
  const missing = checks.filter((check) => !check.ok);
  const mechFail = mech.filter((m) => !m.ok);
  const precise = missing.length === 0 && mechFail.length === 0;
  return {
    text: [
      `[brief_lint] score=${checks.length - missing.length}/${checks.length} mechanical=${mech.length - mechFail.length}/${mech.length} precise=${precise}`,
      ...checks.map((check) => `  ${check.ok ? 'OK  ' : 'MISS'} ${check.label}${check.ok ? '' : ` — ${check.hint}`}`),
      ...mech.map((m) => `  ${m.ok ? 'OK  ' : 'FAIL'} ${m.label} ${m.detail}`),
    ].join('\n'),
    isError: !precise,
  };
}

const RECIPE_FILE = path.join(LOG_DIR, 'codemod-recipes.json');

function codemodRecipe(args) {
  const action = requireString(args, 'action');
  if (!['save', 'list', 'get', 'delete', 'run'].includes(action)) {
    throw new Error('"action" must be one of: save, list, get, delete, run');
  }
  let recipes = {};
  try {
    const parsed = JSON.parse(fs.readFileSync(RECIPE_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) recipes = parsed;
  } catch { recipes = {}; }
  const saveAll = () => {
    fs.mkdirSync(path.dirname(RECIPE_FILE), { recursive: true });
    fs.writeFileSync(RECIPE_FILE, JSON.stringify(recipes, null, 2), 'utf8');
  };
  if (action === 'list') {
    const names = Object.keys(recipes).sort();
    return {
      text: [`[codemod_recipe] recipes=${names.length}`,
        ...names.map((name) => `  ${name}: /${recipes[name].pattern}/ -> ${recipes[name].replacement}${recipes[name].description ? ` (${recipes[name].description})` : ''}`)].join('\n'),
      isError: false,
    };
  }
  const name = requireString(args, 'name').trim();
  if (action === 'save') {
    const pattern = requireString(args, 'pattern');
    if (typeof args.replacement !== 'string') throw new Error('"replacement" is required and must be a string');
    recipes[name] = {
      pattern, replacement: args.replacement,
      is_regex: args.is_regex !== false, case_sensitive: args.case_sensitive !== false,
      glob: optionalString(args, 'glob') || '',
      description: optionalString(args, 'description') || '',
      savedAt: new Date().toISOString(),
    };
    saveAll();
    return { text: `[codemod_recipe] saved "${name}"`, isError: false };
  }
  const recipe = recipes[name];
  if (!recipe) throw new Error(`unknown recipe: ${name}`);
  if (action === 'get') return { text: `[codemod_recipe] ${name}\n${JSON.stringify(recipe, null, 2)}`, isError: false };
  if (action === 'delete') {
    if (args.confirm !== true) throw new Error('delete requires confirm=true');
    delete recipes[name];
    saveAll();
    return { text: `[codemod_recipe] deleted "${name}"`, isError: false };
  }
  return workspaceCodemod({
    workspace: optionalString(args, 'workspace'),
    pattern: recipe.pattern, replacement: recipe.replacement,
    is_regex: recipe.is_regex, case_sensitive: recipe.case_sensitive,
    glob: optionalString(args, 'glob') || recipe.glob || undefined,
    path: optionalString(args, 'path'),
    dry_run: args.dry_run !== false,
    lease_owner: optionalString(args, 'lease_owner'),
    max_files: args.max_files, max_replacements: args.max_replacements,
  });
}

async function remoteSsh(args, context) {
  const action = requireString(args, 'action');
  if (!['list_hosts', 'run', 'read', 'list'].includes(action)) {
    throw new Error('"action" must be one of: list_hosts, run, read, list');
  }
  const hostNames = Object.keys(SSH_HOSTS);
  if (action === 'list_hosts') {
    return {
      text: [`[remote_ssh] configured_hosts=${hostNames.length}`,
        ...hostNames.map((name) => `  ${name}: ${SSH_HOSTS[name].user || ''}@${SSH_HOSTS[name].host || ''}:${SSH_HOSTS[name].port || 22}`),
        ...(hostNames.length ? [] : ['(none; the server operator configures GCM_SSH_HOSTS as JSON: name -> {host,user,port,identityFile})'])].join('\n'),
      isError: false,
    };
  }
  if (!BINS.ssh) throw new Error('ssh client not found (set GCM_SSH)');
  const hostName = requireString(args, 'host').trim();
  const config = SSH_HOSTS[hostName];
  if (!config || !config.host) throw new Error(`unknown SSH host "${hostName}"; configured: ${hostNames.join(', ') || '(none)'}`);
  const root = selectWorkspace(optionalString(args, 'workspace'));
  assertModeAllows(root.real, 'allow-all', 'remote_ssh');
  const sshArgs = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new'];
  if (config.port) sshArgs.push('-p', String(config.port));
  if (config.identityFile) sshArgs.push('-i', String(config.identityFile), '-o', 'IdentitiesOnly=yes');
  sshArgs.push(config.user ? `${config.user}@${config.host}` : String(config.host));
  const quote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;
  let remoteCommand;
  if (action === 'run') remoteCommand = requireString(args, 'command');
  else if (action === 'read') {
    const remotePath = requireString(args, 'path');
    const maxLines = clampInt(args.max_lines, 400, 1, 2000);
    remoteCommand = `head -n ${maxLines} -- ${quote(remotePath)}`;
  } else {
    const remotePath = optionalString(args, 'path') || '.';
    remoteCommand = `ls -la -- ${quote(remotePath)}`;
  }
  sshArgs.push(remoteCommand);
  const result = await runProcess({
    file: BINS.ssh, args: sshArgs, cwd: root.real,
    timeoutMs: clampTimeout(args.timeout_sec, 60, MAX_TIMEOUT_SEC) * 1000,
    tool: 'remote_ssh', commandPreview: `${hostName}: ${remoteCommand}`, signal: context?.signal,
  });
  return { text: formatResult(result, `remote_ssh ${hostName}`), isError: !result.ok };
}

// ---- Live workspace/mode changes ----------------------------------------------------------
// These tools change the authorization boundary itself, so they are always listed (even in
// read-only mode, otherwise the mode could never be raised) but marked destructive: the MCP
// client must ask the user to approve each call, and confirm=true records that the user
// explicitly asked for the change. Changes persist to the gitignored config file and apply
// to the running server immediately; no restart and no settings page needed.
const WORKSPACE_ADMIN_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: true,
  openWorldHint: false,
};

const MODE_SCHEMA = {
  type: 'string',
  enum: WORKSPACE_MODES,
  description: 'Authorization mode: "read-only" (browse only), "edit" (also shell tools with cwd in the workspace), or "allow-all" (also agy/dsh delegation).',
};
const CONFIRM_SCHEMA = {
  type: 'boolean',
  description: 'Must be true, and only after the user explicitly asked for this change and approved it. Never set this on your own initiative.',
};

function requireConfirm(args) {
  if (args.confirm !== true) {
    throw new Error('"confirm" must be true: only change workspace settings when the user explicitly asked for it and approved the change');
  }
}

function requireMode(args) {
  const mode = requireString(args, 'mode');
  if (!WORKSPACE_MODES.includes(mode)) {
    throw new Error(`"mode" must be one of: ${WORKSPACE_MODES.join(', ')}`);
  }
  return mode;
}

function assertRootsNotEnvOverridden() {
  if (getWorkspaceSettings().workspaceRootsOverriddenByEnv) {
    throw new Error('workspace roots are overridden by the GCM_WORKSPACE_ROOTS environment variable; remove it and restart the server before changing workspaces through MCP tools');
  }
}

// Config-file entries as { path, mode|null }, so untouched entries keep inheriting
// the global mode instead of freezing their current effective mode.
function configEntries() {
  return getWorkspaceSettings().configWorkspaceRoots;
}

function samePath(a, b) {
  return path.resolve(a).toLowerCase() === path.resolve(b).toLowerCase();
}

// Resolve a workspace selector (index, unique name, or absolute path) to the index
// of a config entry for mutation. Ambiguous names are rejected instead of guessing.
function findConfigEntryIndex(entries, selector) {
  const wanted = requireString({ workspace: selector }, 'workspace').trim();
  if (/^\d+$/.test(wanted)) {
    if (!entries[Number(wanted)]) throw new Error(`unknown workspace index "${wanted}"; call workspace_roots to list configured roots`);
    return Number(wanted);
  }
  const byPath = entries.findIndex((e) => samePath(e.path, wanted));
  if (byPath !== -1) return byPath;
  const byName = entries
    .map((e, i) => [(path.basename(path.resolve(e.path)) || e.path).toLowerCase(), i])
    .filter(([name]) => name === wanted.toLowerCase());
  if (byName.length === 1) return byName[0][1];
  if (byName.length > 1) {
    throw new Error(`workspace name "${wanted}" matches ${byName.length} roots; use the index or absolute path from workspace_roots`);
  }
  throw new Error(`unknown workspace "${wanted}"; call workspace_roots to list configured roots`);
}

function describeSettings(headline) {
  const settings = getWorkspaceSettings();
  const lines = [headline, `global mode: ${settings.mode}${settings.modeOverriddenByEnv ? ' (GCM_MODE environment override)' : ''}`];
  if (settings.workspaceRoots.length === 0) {
    lines.push('workspace roots: (none configured)');
  } else {
    lines.push('workspace roots:');
    settings.workspaceRoots.forEach((r, i) => {
      lines.push(`[${i}] ${path.basename(r.path) || r.path}  ${r.path}  mode=${r.mode}${r.explicitMode ? '' : ' (inherited)'}`);
    });
  }
  lines.push('Applied immediately and saved to the local config file; no restart needed. The tool list now reflects the new mode.');
  return { text: lines.join('\n'), isError: false };
}

function workspaceSetMode(args) {
  requireConfirm(args);
  const mode = requireMode(args);
  const selector = optionalString(args, 'workspace');
  if (selector === undefined || selector.trim() === '') {
    if (getWorkspaceSettings().modeOverriddenByEnv) {
      throw new Error('the global mode is overridden by the GCM_MODE environment variable; remove it and restart the server, or set a per-workspace mode instead');
    }
    updateWorkspaceSettings({ mode });
    audit({ tool: 'workspace_set_mode', event: 'global_mode', mode });
    return describeSettings(`Global default mode set to "${mode}". Workspaces with their own mode are unchanged.`);
  }
  assertRootsNotEnvOverridden();
  const entries = configEntries();
  const index = findConfigEntryIndex(entries, selector);
  const target = entries[index];
  entries[index] = { path: target.path, mode };
  updateWorkspaceSettings({ workspaceRoots: entries });
  audit({ tool: 'workspace_set_mode', event: 'workspace_mode', path: target.path, mode });
  return describeSettings(`Workspace "${path.basename(path.resolve(target.path)) || target.path}" (${target.path}) mode set to "${mode}".`);
}

function workspaceAdd(args) {
  requireConfirm(args);
  assertRootsNotEnvOverridden();
  const input = requireString(args, 'path').trim();
  const mode = args.mode === undefined ? 'read-only' : requireMode(args);
  if (!path.isAbsolute(input)) {
    throw new Error(`"path" must be an absolute path to an existing folder: ${input}`);
  }
  let real;
  try {
    real = fs.realpathSync(input);
  } catch {
    throw new Error(`folder does not exist: ${input}`);
  }
  if (!fs.statSync(real).isDirectory()) throw new Error(`not a folder: ${input}`);
  if (path.parse(real).root.toLowerCase() === real.toLowerCase()) {
    throw new Error(`refusing to add a filesystem root as a workspace: ${real}; choose a specific project folder`);
  }
  const entries = configEntries();
  const existing = entries.find((e) => samePath(e.path, real));
  if (existing) {
    if (args.mode === undefined) {
      return describeSettings(`Workspace already configured: ${existing.path} (mode unchanged).`);
    }
    updateWorkspaceSettings({
      workspaceRoots: entries.map((e) => (e === existing ? { path: e.path, mode } : e)),
    });
    audit({ tool: 'workspace_add', event: 'workspace_mode', path: existing.path, mode });
    return describeSettings(`Workspace already configured; mode of ${existing.path} set to "${mode}".`);
  }
  if (entries.length >= 32) throw new Error('at most 32 workspace roots can be configured; remove one first');
  updateWorkspaceSettings({ workspaceRoots: [...entries, { path: real, mode }] });
  audit({ tool: 'workspace_add', event: 'workspace_added', path: real, mode });
  return describeSettings(`Workspace added: ${real} (mode=${mode}).`);
}

function workspaceRemove(args) {
  requireConfirm(args);
  assertRootsNotEnvOverridden();
  const entries = configEntries();
  const target = entries[findConfigEntryIndex(entries, optionalString(args, 'workspace'))];
  updateWorkspaceSettings({ workspaceRoots: entries.filter((e) => e !== target) });
  audit({ tool: 'workspace_remove', event: 'workspace_removed', path: target.path });
  return describeSettings(`Workspace removed from the configuration: ${target.path}. The folder itself was not deleted.`);
}

export function envInfo() {
  const lines = [
    `server: gemini-computer-mcp (stdio + Streamable HTTP)`,
    `os: ${os.type()} ${os.release()} (${process.platform}/${process.arch})`,
    `hostname: ${os.hostname()}`,
    `node: ${process.version}`,
    `default_cwd: ${DEFAULT_CWD}`,
    `allowed_roots: ${ALLOWED_ROOTS.length ? ALLOWED_ROOTS.join('; ') : '(unrestricted)'}`,
    `mode: ${MCP_MODE}${getWorkspaceSettings().modeOverriddenByEnv ? ' (GCM_MODE override)' : ''}`,
    `workspace_admin_tools: workspace_set_mode, workspace_add, workspace_remove (destructive; user approval required)`,
    `workspace_roots: ${WORKSPACE_ROOTS.length ? WORKSPACE_ROOTS.map((r) => `${r.path} [${r.mode}]`).join('; ') : '(none configured)'}`,
    `max_timeout_sec: ${MAX_TIMEOUT_SEC}`,
    `wsl_default_distro: ${WSL_DEFAULT_DISTRO || '(system default)'}`,
    '',
    'executables:',
    `  pwsh (PowerShell 7 only): ${BINS.pwsh || 'NOT FOUND'}`,
    `  git_bash: ${BINS.gitBash || 'NOT FOUND'}`,
    `  wsl: ${BINS.wsl || 'NOT FOUND'}`,
    `  agy: ${BINS.agy || 'NOT FOUND'}`,
    `  dsh launcher: ${DSH.exe && DSH.cli ? 'FOUND' : 'NOT FOUND'}`,
    `  python: ${BINS.python || 'NOT FOUND'}`,
    `  uv: ${BINS.uv || 'NOT FOUND'}`,
  ];
  return {
    text: lines.join('\n'),
    isError: false,
    structuredContent: {
      server: 'gemini-computer-mcp',
      os: `${os.type()} ${os.release()}`,
      platform: process.platform,
      arch: process.arch,
      node: process.version,
      default_cwd: DEFAULT_CWD,
      mode: MCP_MODE,
      max_timeout_sec: MAX_TIMEOUT_SEC,
      workspace_roots_count: WORKSPACE_ROOTS.length,
      executables: {
        pwsh: Boolean(BINS.pwsh), git_bash: Boolean(BINS.gitBash), wsl: Boolean(BINS.wsl),
        agy: Boolean(BINS.agy), dsh: Boolean(DSH.exe && DSH.cli), python: Boolean(BINS.python), uv: Boolean(BINS.uv),
      },
    },
  };
}

function shellTools(executor) {
  return [
    {
      name: 'pwsh',
      title: 'Run PowerShell 7 command',
      description:
        'Run a PowerShell 7 (pwsh, never Windows PowerShell 5.1) command on the local Windows machine and return exit code, stdout and stderr. Output is UTF-8 and capped per stream (default 120k chars). Default timeout 60s, max 600s.',
      inputSchema: {
        type: 'object',
        properties: { command: { type: 'string', description: 'PowerShell 7 command or script text to execute.' }, ...COMMON_PROPS },
        required: ['command'],
      },
      annotations: SHELL_ANNOTATIONS,
      async run(args, context) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('pwsh', command, { cwd, timeoutSec: clampTimeout(args.timeout_sec, 60), signal: context?.signal, onProgress: context?.onProgress });
      },
    },
    {
      name: 'git_bash',
      title: 'Run Git Bash command',
      description:
        'Run a command in Git Bash (MSYS2 bash) on the local Windows machine. Use for Unix tools available in Git Bash (grep/rg/ls/curl/git/sed/awk). Not WSL. Default timeout 60s, max 600s.',
      inputSchema: {
        type: 'object',
        properties: { command: { type: 'string', description: 'Shell command line executed by Git Bash bash -c.' }, ...COMMON_PROPS },
        required: ['command'],
      },
      annotations: SHELL_ANNOTATIONS,
      async run(args, context) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('gitbash', command, { cwd, timeoutSec: clampTimeout(args.timeout_sec, 60), signal: context?.signal, onProgress: context?.onProgress });
      },
    },
    {
      name: 'wsl',
      title: 'Run Linux command in WSL',
      description:
        'Run a Linux command inside a WSL distribution (defaults to the system default WSL distribution) using bash -lc. Use for Linux toolchains or services that live inside WSL. Default timeout 60s, max 600s.',
      inputSchema: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'Linux shell command executed in the WSL distro via bash -lc.' },
          distro: { type: 'string', description: 'Optional WSL distro name; defaults to the system default WSL distribution.' },
          ...COMMON_PROPS,
        },
        required: ['command'],
      },
      annotations: SHELL_ANNOTATIONS,
      async run(args, context) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('wsl', command, {
          cwd, distro: optionalString(args, 'distro'), timeoutSec: clampTimeout(args.timeout_sec, 60), signal: context?.signal, onProgress: context?.onProgress,
        });
      },
    },
    {
      name: 'run_command',
      title: 'Run command in chosen shell',
      description:
        'Generic shell runner. Choose shell="pwsh" for PowerShell 7, "gitbash" for Git Bash, or "wsl" for WSL Linux bash. Same behavior as the dedicated tools. Default timeout 60s, max 600s.',
      inputSchema: {
        type: 'object',
        properties: {
          shell: { type: 'string', enum: ['pwsh', 'gitbash', 'wsl'], description: 'Which local shell to use.' },
          command: { type: 'string', description: 'Command text to execute.' },
          distro: { type: 'string', description: 'Optional WSL distro name (only for shell=wsl).' },
          ...COMMON_PROPS,
        },
        required: ['shell', 'command'],
      },
      annotations: SHELL_ANNOTATIONS,
      async run(args, context) {
        const shell = requireString(args, 'shell');
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error('"shell" must be one of pwsh, gitbash, wsl');
        return executor(shell, command, {
          cwd, distro: optionalString(args, 'distro'), timeoutSec: clampTimeout(args.timeout_sec, 60), signal: context?.signal, onProgress: context?.onProgress,
        });
      },
    },
  ];
}

const JOB_ITEM_OUTPUT_SCHEMA = {
  type: 'object',
  properties: {
    id: { type: 'string' },
    kind: { type: 'string' },
    state: { type: 'string' },
    exit_code: { type: 'integer' },
    has_exit_code: { type: 'boolean' },
    duration_ms: { type: 'integer' },
    cwd: { type: 'string' },
    stdout_chars: { type: 'integer' },
    stderr_chars: { type: 'integer' },
    error_category: { type: 'string' },
  },
  required: ['id', 'kind', 'state', 'exit_code', 'has_exit_code', 'duration_ms', 'cwd', 'stdout_chars', 'stderr_chars', 'error_category'],
};

const JOBS_OUTPUT_SCHEMA = {
  type: 'object',
  properties: {
    count: { type: 'integer' },
    state_filter: { type: 'string' },
    jobs: { type: 'array', items: JOB_ITEM_OUTPUT_SCHEMA },
  },
  required: ['count', 'state_filter', 'jobs'],
};

const ALL_TOOLS = [
  ...shellTools(async (shell, command, opts) => {
    if (shell === 'pwsh') return runPwsh(command, opts);
    if (shell === 'gitbash') return runGitBash(command, opts);
    if (shell === 'wsl') return runWsl(command, opts);
    throw new Error(`unsupported shell: ${shell}`);
  }),
  {
    name: 'agy',
    title: 'Delegate task to Antigravity CLI (agy)',
    description:
      'Run the local Antigravity CLI (agy) non-interactively in print mode with a prompt and optional working directory. Returns its final text, exit code and stderr. Useful for delegating a coding sub-task to agy. Default timeout 300s, max 1800s. Note: when called from Gemini web the MCP RPC itself may time out near 60s, so prefer short tasks or local stdio clients for long jobs.',
    inputSchema: {
      type: 'object',
      properties: {
        prompt: { type: 'string', description: 'Task prompt passed to agy -p.' },
        cwd: COMMON_PROPS.cwd,
        timeout_sec: { type: 'integer', description: 'Optional timeout in seconds (1-1800, default 300).' },
        skip_permissions: { type: 'boolean', description: 'Add --dangerously-skip-permissions so agy never asks for tool approval. Use only when you accept the risk.' },
      },
      required: ['prompt'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args, context) {
      const prompt = requireString(args, 'prompt');
      const cwd = resolveCwd(optionalString(args, 'cwd'));
      assertModeAllows(cwd, 'allow-all', 'agy');
      return runAgy(prompt, {
        cwd,
        timeoutSec: clampTimeout(args.timeout_sec, 300, 1800),
        skipPermissions: args.skip_permissions === true,
        signal: context?.signal,
        onProgress: context?.onProgress,
      });
    },
  },
  {
    name: 'dsh',
    title: 'Delegate task to DeepSeek Harness headless',
    description:
      'Run DeepSeek Harness (dsh) headless for one task and return its answer. The task is written to stdin (no shell quoting), approval policy is "never" for this non-interactive call. Default timeout 300s, max 1800s. Requires DEEPSEEK_API_KEY in the server environment or stored CLI credentials. Note: Gemini web RPC may time out near 60s; keep tasks short there.',
    inputSchema: {
      type: 'object',
      properties: {
        prompt: { type: 'string', description: 'Task text for dsh headless.' },
        cwd: COMMON_PROPS.cwd,
        session_id: { type: 'string', description: 'Optional existing dsh session id to resume.' },
        json_events: { type: 'boolean', description: 'Emit newline-delimited JSON run events (--json) instead of only the final message (default false).' },
        timeout_sec: { type: 'integer', description: 'Optional timeout in seconds (1-1800, default 300).' },
      },
      required: ['prompt'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args, context) {
      const prompt = requireString(args, 'prompt');
      const cwd = resolveCwd(optionalString(args, 'cwd'));
      assertModeAllows(cwd, 'allow-all', 'dsh');
      return runDsh(prompt, {
        cwd,
        timeoutSec: clampTimeout(args.timeout_sec, 300, 1800),
        sessionId: optionalString(args, 'session_id'),
        jsonEvents: args.json_events === true,
        signal: context?.signal,
        onProgress: context?.onProgress,
      });
    },
  },
  {
    name: 'workspace_roots',
    title: 'List configured workspace roots',
    description:
      'List the code/workspace folders configured on this machine and their modes. Call this first when the user refers to a project folder, then use workspace_list/workspace_read with the workspace name. To add a folder or change a mode, use workspace_add/workspace_set_mode (user approval required).',
    inputSchema: { type: 'object', properties: {} },
    outputSchema: {
      type: 'object',
      properties: {
        count: { type: 'integer' },
        roots: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              index: { type: 'integer' },
              name: { type: 'string' },
              path: { type: 'string' },
              mode: { type: 'string' },
              exists: { type: 'boolean' },
            },
            required: ['index', 'name', 'path', 'mode', 'exists'],
          },
        },
      },
      required: ['count', 'roots'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run() { return workspaceRootsTool(); },
  },
  {
    name: 'workspace_list',
    title: 'List files in a workspace folder',
    description:
      'List a directory inside a configured workspace root (like browsing an @folder attachment). Path is relative to the workspace root; paths escaping the root (including via symlink/junction) are rejected. Recursive listing skips .git and node_modules, and .gitignore-matched entries are skipped unless include_ignored=true. Authorized by the configured workspace mode; no per-tool approval.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root, or the root containing an absolute path.' },
        path: { type: 'string', description: 'Directory path relative to the workspace root (default ".").' },
        recursive: { type: 'boolean', description: 'Recurse into subdirectories (default false).' },
        max_depth: { type: 'integer', description: 'Recursive depth 1-5 (default 3).' },
        max_entries: { type: 'integer', description: 'Maximum entries returned, 1-1000 (default 200).' },
        include_ignored: { type: 'boolean', description: 'Include .gitignore-matched entries (default false: gitignored entries are skipped).' },
      },
    },
    outputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        path: { type: 'string' },
        recursive: { type: 'boolean' },
        truncated: { type: 'boolean' },
        count: { type: 'integer' },
        skipped_ignored: { type: 'integer' },
        entries: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              kind: { type: 'string' },
              size: { type: 'integer' },
              mtime: { type: 'string' },
            },
            required: ['path', 'kind', 'size', 'mtime'],
          },
        },
      },
      required: ['workspace', 'path', 'recursive', 'truncated', 'count', 'entries'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceList(args); },
  },
  {
    name: 'workspace_read',
    title: 'Read a text file in a workspace folder',
    description:
      'Read a UTF-8 text file inside a configured workspace root with line numbers, reporting UTF-8 BOM status, the file sha256 (pass it as expected_sha256 to workspace_patch/workspace_write to guard against concurrent edits), and warning on invalid UTF-8 bytes. Path is relative to the workspace root; escaping the root and sensitive files (.env, keys, OAuth config/store) are rejected. Binary files and files over 2 MB are not supported. Authorized by the configured workspace mode; no per-tool approval.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root, or the root containing an absolute path.' },
        path: { type: 'string', description: 'File path relative to the workspace root.' },
        start_line: { type: 'integer', description: 'First line to return, 1-based (default 1).' },
        max_lines: { type: 'integer', description: 'Maximum lines returned, 1-2000 (default 400).' },
        max_chars: { type: 'integer', description: 'Maximum characters returned, 1000-120000 (default 60000).' },
      },
      required: ['path'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceRead(args); },
  },
  {
    name: 'workspace_search',
    title: 'Search text or regex in a workspace folder',
    description:
      'Search UTF-8 text files inside a configured workspace root for literal text or a regular expression. Skips .git, node_modules, symlinks, binary files, sensitive files and .gitignore-matched files (unless include_ignored=true). output_mode=files returns per-file counts and output_mode=count totals only, which is much cheaper than line output; context_lines adds surrounding lines in lines mode.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Literal text or regular expression to search for.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root (default ".").' },
        is_regex: { type: 'boolean', description: 'Treat query as a regular expression (default false).' },
        case_sensitive: { type: 'boolean', description: 'Case-sensitive match (default false).' },
        glob: { type: 'string', description: 'Optional glob filter for filenames or relative paths (e.g. "*.js" or "src/**/*.mjs").' },
        max_results: { type: 'integer', description: 'Maximum matching lines (or files in output_mode=files) returned, 1-500 (default 100).' },
        max_chars: { type: 'integer', description: 'Maximum output characters, 1000-120000 (default 60000).' },
        max_file_bytes: { type: 'integer', description: 'Maximum file size to scan in bytes, 1024-5000000 (default 2000000).' },
        context_lines: { type: 'integer', description: 'Lines of context around each match in output_mode=lines, 0-5 (default 0).' },
        output_mode: { type: 'string', enum: ['lines', 'files', 'count'], description: 'lines = matching lines (default), files = per-file match counts, count = totals only.' },
        include_ignored: { type: 'boolean', description: 'Search .gitignore-matched files too (default false).' },
        engine: { type: 'string', enum: ['auto', 'node', 'ripgrep'], description: 'Search engine: auto uses ripgrep when installed, else the built-in walker (default auto).' },
        cache_ttl_sec: { type: 'integer', description: 'Cache identical searches for this many seconds, 0-300 (default 30, env GCM_SEARCH_CACHE_TTL_SEC; 0 = off).' },
      },
      required: ['query'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        query: { type: 'string' },
        is_regex: { type: 'boolean' },
        scanned_files: { type: 'integer' },
        skipped_files: { type: 'integer' },
        match_count: { type: 'integer' },
        skipped_ignored: { type: 'integer' },
        files_with_matches: { type: 'integer' },
        output_mode: { type: 'string' },
        truncated: { type: 'boolean' },
        matches: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              line: { type: 'integer' },
              snippet: { type: 'string' },
            },
            required: ['path', 'line', 'snippet'],
          },
        },
      },
      required: ['workspace', 'query', 'is_regex', 'scanned_files', 'skipped_files', 'match_count', 'truncated', 'matches'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args, context) { return workspaceSearch(args, context?.onProgress); },
  },
  {
    name: 'workspace_glob',
    title: 'Match files by glob in a workspace folder',
    description:
      'List files inside a configured workspace root matching a glob pattern (supports *, **, ?, {a,b}, [abc]). Skips .git, node_modules, symlinks, sensitive files and .gitignore-matched files (unless include_ignored=true).',
    inputSchema: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Glob pattern relative to the search path (e.g. "**/*.js" or "src/*.mjs").' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root (default ".").' },
        max_entries: { type: 'integer', description: 'Maximum matching file paths returned, 1-1000 (default 200).' },
        include_ignored: { type: 'boolean', description: 'Include .gitignore-matched files (default false).' },
      },
      required: ['pattern'],
    },
    outputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        pattern: { type: 'string' },
        truncated: { type: 'boolean' },
        count: { type: 'integer' },
        skipped_ignored: { type: 'integer' },
        matches: { type: 'array', items: { type: 'string' } },
      },
      required: ['workspace', 'pattern', 'truncated', 'count', 'matches'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceGlob(args); },
  },
  {
    name: 'workspace_write',
    title: 'Write a UTF-8 text file in a workspace folder',
    description:
      'Create or overwrite a UTF-8 text file inside a configured workspace root. Requires edit or allow-all mode. Rejects paths escaping the root (including symlink/junction parents), sensitive files, and payloads over 2 MB.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File path relative to the workspace root.' },
        content: { type: 'string', description: 'UTF-8 text content to write.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        create_dirs: { type: 'boolean', description: 'Create missing parent directories inside the root (default true).' },
        overwrite: { type: 'boolean', description: 'Allow overwriting an existing file (default true).' },
        bom: { type: 'boolean', description: 'Write a UTF-8 BOM prefix (default false).' },
        dry_run: { type: 'boolean', description: 'Report what would be written without modifying the file (default false).' },
        lease_owner: { type: 'string', description: 'Your file_lease owner name, if you hold a lease on this file.' },
        expected_sha256: { type: 'string', description: 'Optional sha256 from workspace_read; the write fails if the file changed since it was read.' },
      },
      required: ['path', 'content'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspaceWrite(args); },
  },
  {
    name: 'workspace_patch',
    title: 'Apply an exact text replacement patch in a workspace folder',
    description:
      'Safely replace targeted text in a UTF-8 file inside a configured workspace root. Requires edit or allow-all mode. Fails without modifying the file if the target does not match or is ambiguous (unless replace_all=true), or if expected_sha256 does not match the current file. dry_run=true previews without writing. Preserves existing UTF-8 BOM and CRLF/LF line endings.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File path relative to the workspace root.' },
        search: { type: 'string', description: 'Exact non-empty text to find.' },
        replace: { type: 'string', description: 'Replacement text.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        replace_all: { type: 'boolean', description: 'Replace all occurrences instead of failing when multiple matches exist (default false).' },
        dry_run: { type: 'boolean', description: 'Preview replacements, byte counts and before/after sha256 without modifying the file (default false).' },
        lease_owner: { type: 'string', description: 'Your file_lease owner name, if you hold a lease on this file.' },
        expected_sha256: { type: 'string', description: 'Optional sha256 from workspace_read; the patch fails if the file changed since it was read.' },
      },
      required: ['path', 'search', 'replace'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspacePatch(args); },
  },
  {
    name: 'job_start',
    title: 'Start a background command or agent job',
    description:
      'Start a long-running shell command (pwsh, gitbash, wsl) or CLI agent (agy, dsh) in the background and return its job_id immediately. Shells require edit mode; agy/dsh require allow-all mode.',
    inputSchema: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: ['pwsh', 'gitbash', 'wsl', 'agy', 'dsh'], description: 'Target executable type.' },
        command: { type: 'string', description: 'Command text (required for pwsh, gitbash, wsl).' },
        prompt: { type: 'string', description: 'Prompt text (required for agy, dsh).' },
        cwd: COMMON_PROPS.cwd,
        timeout_sec: { type: 'integer', description: 'Optional timeout in seconds (shells max 600, agy/dsh max 1800, default 300).' },
        distro: { type: 'string', description: 'Optional WSL distro name (only for kind=wsl).' },
        skip_permissions: { type: 'boolean', description: 'Optional --dangerously-skip-permissions flag (only for kind=agy).' },
        session_id: { type: 'string', description: 'Optional existing session id (only for kind=dsh).' },
        json_events: { type: 'boolean', description: 'Optional --json event stream (only for kind=dsh).' },
      },
      required: ['kind'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args) { return jobStartTool(args); },
  },
  {
    name: 'job_list',
    title: 'List tracked background jobs',
    description:
      'List all tracked background jobs with optional state filter (all, running, completed, failed, timed_out, cancelled, spawn_error).',
    inputSchema: {
      type: 'object',
      properties: {
        state: { type: 'string', enum: ['all', 'running', 'completed', 'failed', 'timed_out', 'cancelled', 'spawn_error'], description: 'Optional state filter (default "all").' },
      },
    },
    outputSchema: JOBS_OUTPUT_SCHEMA,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return jobListTool(args); },
  },
  {
    name: 'job_status',
    title: 'Check status of background jobs',
    description:
      'Return status and metadata for a specific background job_id (optionally waiting up to wait_sec seconds for completion), or list all tracked background jobs when job_id is omitted. Includes error_category for failed agy/dsh jobs.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'Optional job id returned by job_start. Omit to list all jobs.' },
        wait_sec: { type: 'integer', description: 'Optional seconds to wait for completion (0-60, default 0).' },
      },
    },
    outputSchema: JOBS_OUTPUT_SCHEMA,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args, context) { return jobStatusTool(args, context?.onProgress); },
  },
  {
    name: 'job_output',
    title: 'Read output from a background job',
    description:
      'Read captured UTF-8 stdout and/or stderr from a background job by job_id, with optional offset, tail=true (last max_chars), and max_chars for incremental polling. summary=true returns error/warning lines plus the tail only, which is the cheap way to check a build/test job.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'Job id returned by job_start.' },
        stream: { type: 'string', enum: ['both', 'stdout', 'stderr'], description: 'Which stream to read (default "both").' },
        offset: { type: 'integer', description: 'Character offset to start reading from (default 0; ignored when tail=true).' },
        tail: { type: 'boolean', description: 'Read the last max_chars characters instead of starting from offset (default false).' },
        max_chars: { type: 'integer', description: 'Maximum characters to return, 1000-120000 (default 12000).' },
        summary: { type: 'boolean', description: 'Return only error/warning lines plus the last 20 lines instead of raw output (default false). Prefer this for build/test jobs.' },
      },
      required: ['job_id'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return jobOutputTool(args); },
  },
  {
    name: 'job_events',
    title: 'Job completion events since a cursor',
    description:
      'Return background-job completion events with seq greater than since_seq (default 0), plus latest_seq. One cheap call replaces polling job_status for several jobs: remember latest_seq and pass it as since_seq next time. Completion is also pushed as an MCP logging notification when the client connection supports it.',
    inputSchema: {
      type: 'object',
      properties: {
        since_seq: { type: 'integer', description: 'Only events after this seq (default 0 = all retained).' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) {
      const { events, latestSeq } = listJobEvents({ sinceSeq: args.since_seq });
      const lines = events.map((e) => `seq=${e.seq} ${e.jobId} kind=${e.kind} state=${e.state} exit=${e.exitCode} duration_ms=${e.durationMs} finished=${e.finishedAt} cmd=${e.commandPreview}`);
      return { text: [`job completion events since_seq=${args.since_seq || 0} count=${events.length} latest_seq=${latestSeq}`, ...lines].join('\n'), isError: false, structuredContent: { events, latest_seq: latestSeq } };
    },
  },
  {
    name: 'job_cleanup',
    title: 'Remove finished background jobs',
    description:
      'Delete finished background jobs from memory (by job_id, older_than_sec, or all finished jobs). Running jobs are never removed.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'Optional specific finished job id to remove.' },
        older_than_sec: { type: 'integer', description: 'Optional minimum age in seconds for finished jobs (default 0 = all finished).' },
      },
    },
    outputSchema: {
      type: 'object',
      properties: {
        removed_count: { type: 'integer' },
        remaining: { type: 'integer' },
        removed_ids: { type: 'array', items: { type: 'string' } },
      },
      required: ['removed_count', 'remaining', 'removed_ids'],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return jobCleanupTool(args); },
  },
  {
    name: 'job_kill',
    title: 'Terminate a running background job',
    description:
      'Terminate a running background job process tree by job_id. Authorization matches the job target mode (edit for shells, allow-all for agy/dsh).',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'Job id returned by job_start.' },
      },
      required: ['job_id'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args) { return jobKillTool(args); },
  },
  {
    name: 'workspace_set_mode',
    title: 'Change workspace authorization mode (approval required)',
    description:
      'Change the authorization mode live, without the settings page or a restart: set "mode" for one workspace (by name, index or absolute path from workspace_roots), or omit "workspace" to change the global default mode. The change is saved to the local config file and the tool list updates immediately (e.g. raising to "edit" lists the shell tools, lowering to "read-only" hides them). This changes what the assistant is allowed to do, so it is marked destructive: only call it when the user explicitly asked to switch mode and approved this call, with confirm=true.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: MODE_SCHEMA,
        workspace: { type: 'string', description: 'Optional workspace name, index or absolute path from workspace_roots. Omit to change the global default mode.' },
        confirm: CONFIRM_SCHEMA,
      },
      required: ['mode', 'confirm'],
    },
    annotations: WORKSPACE_ADMIN_ANNOTATIONS,
    async run(args) { return workspaceSetMode(args); },
  },
  {
    name: 'workspace_add',
    title: 'Add a workspace folder (approval required)',
    description:
      'Add an existing folder on this machine as a workspace, live, without the settings page or a restart. "path" must be the absolute path of a folder that already exists (filesystem roots are refused); "mode" defaults to "read-only". Adding a folder that is already configured updates its mode when "mode" is given. The change is saved to the local config file and takes effect immediately. Marked destructive because it grants access to a new folder: only call it when the user explicitly asked to add that folder and approved this call, with confirm=true.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path of an existing folder to add as a workspace.' },
        mode: MODE_SCHEMA,
        confirm: CONFIRM_SCHEMA,
      },
      required: ['path', 'confirm'],
    },
    annotations: WORKSPACE_ADMIN_ANNOTATIONS,
    async run(args) { return workspaceAdd(args); },
  },
  {
    name: 'workspace_remove',
    title: 'Remove a workspace folder (approval required)',
    description:
      'Remove a workspace from the configuration, live, without the settings page or a restart. The folder itself is NOT deleted; the assistant simply loses workspace access to it and its mode no longer authorizes tools there. The change is saved to the local config file and takes effect immediately. Marked destructive: only call it when the user explicitly asked to remove that workspace and approved this call, with confirm=true.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name, index or absolute path from workspace_roots.' },
        confirm: CONFIRM_SCHEMA,
      },
      required: ['workspace', 'confirm'],
    },
    annotations: WORKSPACE_ADMIN_ANNOTATIONS,
    async run(args) { return workspaceRemove(args); },
  },
  {
    name: 'output_read',
    title: 'Read stored oversized tool output in slices',
    description:
      'Read the full output of an earlier tool call that exceeded the per-call output budget and was stored under a result_id (the truncated reply contains the result_id). Page with offset/max_chars, read the end with tail=true, or extract matching lines with pattern (case-insensitive regex) plus optional context_lines. Stored results live in memory for up to 1 hour. Prefer this over re-running the original call.',
    inputSchema: {
      type: 'object',
      properties: {
        result_id: { type: 'string', description: 'Result id from a truncated tool reply, e.g. res_xxxxxxxxxxxx.' },
        offset: { type: 'integer', description: 'Character offset to start reading from (default 0; ignored when tail=true or pattern is set).' },
        max_chars: { type: 'integer', description: 'Maximum characters to return, 500-60000 (default 12000).' },
        tail: { type: 'boolean', description: 'Read the last max_chars characters instead of starting from offset (default false).' },
        pattern: { type: 'string', description: 'Optional case-insensitive regex; return only matching lines with line numbers.' },
        context_lines: { type: 'integer', description: 'Lines of context around each pattern match, 0-20 (default 0).' },
      },
      required: ['result_id'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return readStoredResult(args); },
  },
  {
    name: 'workspace_batch_read',
    title: 'Read several workspace files in one call',
    description:
      'Read up to 20 files or line ranges inside a configured workspace root in a single call, instead of one workspace_read round trip per file. Each item takes path plus optional start_line/max_lines/max_chars; per-item errors are reported inline without failing the whole batch.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        items: {
          type: 'array',
          description: 'Up to 20 read specs.',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string', description: 'File path relative to the workspace root.' },
              start_line: { type: 'integer', description: 'First line to return, 1-based (default 1).' },
              max_lines: { type: 'integer', description: 'Maximum lines, 1-2000 (default 200).' },
              max_chars: { type: 'integer', description: 'Maximum characters, 1000-60000 (default 8000).' },
            },
            required: ['path'],
          },
        },
      },
      required: ['items'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceBatchRead(args); },
  },
  {
    name: 'workspace_batch_search',
    title: 'Run several workspace searches in one call',
    description:
      'Run up to 20 workspace_search queries in a single call. Each item takes query plus optional path/is_regex/case_sensitive/glob/context_lines/output_mode/max_results/max_chars. Prefer output_mode=files or count for cheap orientation queries.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        include_ignored: { type: 'boolean', description: 'Search .gitignore-matched files too (default false).' },
        items: {
          type: 'array',
          description: 'Up to 20 search specs.',
          items: {
            type: 'object',
            properties: {
              query: { type: 'string', description: 'Literal text or regular expression to search for.' },
              path: { type: 'string', description: 'Optional subdirectory relative to the workspace root.' },
              is_regex: { type: 'boolean', description: 'Treat query as a regular expression (default false).' },
              case_sensitive: { type: 'boolean', description: 'Case-sensitive match (default false).' },
              glob: { type: 'string', description: 'Optional glob filter for filenames or relative paths.' },
              context_lines: { type: 'integer', description: 'Lines of context around each match, 0-5 (default 0).' },
              output_mode: { type: 'string', enum: ['lines', 'files', 'count'], description: 'lines (default), files, or count.' },
              max_results: { type: 'integer', description: 'Maximum results per query, 1-500 (default 30).' },
              max_chars: { type: 'integer', description: 'Maximum characters per query, 1000-60000 (default 6000).' },
            },
            required: ['query'],
          },
        },
      },
      required: ['items'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args, context) { return workspaceBatchSearch(args, context?.onProgress); },
  },
  {
    name: 'workspace_overview',
    title: 'One-call workspace orientation summary',
    description:
      'Summarize a configured workspace in one call: top-level listing, file count and extension mix, recently modified files, git branch/status, AGENTS.md/README.md heads with hashes, and package.json scripts. Call this at the start of a session instead of several exploratory list/read calls.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        include_ignored: { type: 'boolean', description: 'Include .gitignore-matched files in counts (default false).' },
      },
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceOverview(args); },
  },
  {
    name: 'git_diff_summary',
    title: 'Compact git diff summary with changed symbols',
    description:
      'Summarize git changes in a workspace without dumping the full patch: per-file status with insertion/deletion counts, untracked files, changed symbol contexts from hunk headers, and the first hunk headers. Use staged=true for the index or base=<ref> to diff against a ref. Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        staged: { type: 'boolean', description: 'Diff the staged index instead of the working tree (default false).' },
        base: { type: 'string', description: 'Optional git ref to diff against (e.g. HEAD~1 or a branch name).' },
        path: { type: 'string', description: 'Optional path filter relative to the workspace root.' },
        max_files: { type: 'integer', description: 'Maximum files listed, 1-500 (default 100).' },
        max_hunks: { type: 'integer', description: 'Maximum hunk headers listed, 0-200 (default 30).' },
      },
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return gitDiffSummary(args); },
  },
  {
    name: 'workspace_check',
    title: 'Run configurable mechanical workspace checks',
    description:
      'Run mechanical file checks in a workspace and return only violations as file:line. Checks come from the inline "checks" object or a .gcm-checks.json profile in the workspace (pattern/file rules only, never shell commands): bom_extensions or bom_required, forbidden_patterns (regex list), endif_label, trailing_whitespace, mixed_line_endings, final_newline, max_line_length, and an optional glob. Respects .gitignore unless include_ignored=true.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root (default ".").' },
        glob: { type: 'string', description: 'Optional glob filter for files to check.' },
        include_ignored: { type: 'boolean', description: 'Check .gitignore-matched files too (default false).' },
        max_files: { type: 'integer', description: 'Maximum files checked, 1-5000 (default 500).' },
        max_violations: { type: 'integer', description: 'Maximum violations returned, 1-1000 (default 200).' },
        checks: {
          type: 'object',
          description: 'Inline check profile; omit to load .gcm-checks.json from the workspace.',
          properties: {
            bom_required: { type: 'boolean', description: 'Require UTF-8 BOM on C/C++ source extensions.' },
            bom_extensions: { type: 'array', items: { type: 'string' }, description: 'Extensions that must carry a UTF-8 BOM, e.g. ["cpp","h"].' },
            forbidden_patterns: { type: 'array', items: { type: 'string' }, description: 'Regex patterns that must not appear on any line.' },
            endif_label: { type: 'boolean', description: 'Flag #endif lines without a trailing label comment.' },
            trailing_whitespace: { type: 'boolean', description: 'Flag trailing whitespace.' },
            mixed_line_endings: { type: 'boolean', description: 'Flag files mixing CRLF and LF.' },
            final_newline: { type: 'boolean', description: 'Flag files not ending with a newline.' },
            max_line_length: { type: 'integer', description: 'Flag lines longer than this many characters.' },
            glob: { type: 'string', description: 'Glob filter stored in the profile.' },
          },
        },
      },
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceCheck(args); },
  },
  {
    name: 'symbol_context',
    title: 'Heuristic symbol definition and references',
    description:
      'Find definition candidates and references for a symbol (function/class name, optionally Class::method) in a workspace, with the definition body and per-file reference counts. This is heuristic text analysis, not a compiler/LSP index, so verify candidates before editing. Respects .gitignore unless include_ignored=true.',
    inputSchema: {
      type: 'object',
      properties: {
        symbol: { type: 'string', description: 'Symbol name, e.g. "parseConfig" or "Widget::render".' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root.' },
        glob: { type: 'string', description: 'Optional glob filter for filenames or relative paths.' },
        include_ignored: { type: 'boolean', description: 'Search .gitignore-matched files too (default false).' },
        max_references: { type: 'integer', description: 'Maximum reference samples listed, 1-200 (default 50).' },
        context_lines: { type: 'integer', description: 'Context lines before each definition body, 0-5 (default 2).' },
      },
      required: ['symbol'],
    },
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return symbolContext(args); },
  },
  {
    name: 'workspace_checkpoint',
    title: 'Snapshot and restore workspace files',
    description:
      'Snapshot files before a risky edit and restore them later. action=create with paths (files that do not exist yet are recorded as absent, so restore removes them), action=list, action=restore with checkpoint_id and confirm=true (overwrites current files), action=delete with checkpoint_id and confirm=true. Requires edit or allow-all mode except list. Snapshots live in the server log directory, capped at 100 files / 50 MB.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'list', 'restore', 'delete'], description: 'Checkpoint operation.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        paths: { type: 'array', items: { type: 'string' }, description: 'Files to snapshot, relative to the workspace root (action=create).' },
        checkpoint_id: { type: 'string', description: 'Checkpoint id from create/list (action=restore/delete).' },
        confirm: { type: 'boolean', description: 'Must be true for restore/delete.' },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspaceCheckpoint(args); },
  },
  {
    name: 'usage_stats',
    title: 'Tool usage summary from telemetry',
    description:
      'Summarize recent tool usage from the metadata-only telemetry log: call counts, errors, truncated calls, delivered characters, budget savings, and per-tool average/max duration. Contains no argument or result content.',
    inputSchema: {
      type: 'object',
      properties: {
        since_hours: { type: 'integer', description: 'Look-back window in hours, 1-720 (default 24).' },
        max_tools: { type: 'integer', description: 'Maximum per-tool rows, 1-50 (default 20).' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return usageStats(args); },
  },
  {
    name: 'run_verify',
    title: 'Run an operator-approved verification profile',
    description:
      'Run a named verification profile whose commands were defined by the server operator in config/verify-profiles.json (or GCM_VERIFY_PROFILES), never by the caller. Steps run sequentially; each reports status, exit code, duration and parsed compiler errors (MSVC/gcc/clang/linker) instead of raw build logs. Without a profile argument, lists available profiles. Requires edit or allow-all mode.',
    inputSchema: {
      type: 'object',
      properties: {
        profile: { type: 'string', description: 'Profile name to run. Omit to list profiles.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        stop_on_failure: { type: 'boolean', description: 'Stop after the first failing step (default true).' },
        async: { type: 'boolean', description: 'Start as background job and return job_id immediately (single-step profiles). Use for builds over ~60s to avoid MCP client RPC deadlines; poll job_events/job_output.' },
      },
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args, context) { return runVerify(args, context); },
  },
  {
    name: 'workspace_task',
    title: 'Task brief, report and diff verification',
    description:
      'Generic task state machine for delegated work: create a structured brief (expected files, do-not-touch, verification commands, acceptance criteria, assignee/reviewer), track state, submit a schema-validated report (files_changed, verification with exit codes, checks, unverified), compare reports from multiple agents, and verify the actual git diff against the brief and report.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'get', 'list', 'update', 'report', 'verify_diff', 'compare_reports', 'queue_add', 'queue_list', 'queue_next', 'queue_done', 'queue_clear'], description: 'Task operation.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        task_id: { type: 'string', description: 'Task id from create/list.' },
        title: { type: 'string', description: 'Task title (action=create).' },
        assignee: { type: 'string', description: 'Who implements the task.' },
        reviewer: { type: 'string', description: 'Who verifies the task.' },
        expected_files: { type: 'array', items: { type: 'string' }, description: 'Files the task is expected to change; globs and directories allowed.' },
        do_not_touch: { type: 'array', items: { type: 'string' }, description: 'Files/areas the task must not change; globs and directories allowed.' },
        verification: { type: 'array', items: { type: 'string' }, description: 'Verification commands the report must account for.' },
        acceptance: { type: 'array', items: { type: 'string' }, description: 'Acceptance criteria.' },
        state: { type: 'string', enum: ['briefed', 'in_progress', 'implemented', 'verifying', 'rework', 'done', 'blocked'], description: 'New state (action=update).' },
        note: { type: 'string', description: 'History note (action=update).' },
        submitted_by: { type: 'string', description: 'Report author (action=report); defaults to the assignee.' },
        queue_id: { type: 'string', description: 'Dispatch queue item id (action=queue_done).' },
        priority: { type: 'integer', description: 'Queue priority, higher runs first (action=queue_add).' },
        max_concurrent: { type: 'integer', description: 'Dispatch queue concurrency limit (action=queue_add).' },
        failed: { type: 'boolean', description: 'Mark queue item failed instead of done (action=queue_done).' },
        report: {
          type: 'object',
          description: 'Structured report (action=report).',
          properties: {
            files_changed: { type: 'array', items: { type: 'string' } },
            verification: {
              type: 'array',
              items: {
                type: 'object',
                properties: { command: { type: 'string' }, exit_code: { type: 'integer' } },
                required: ['command', 'exit_code'],
              },
            },
            checks: { type: 'array', items: { type: 'string' } },
            unverified: { type: 'array', items: { type: 'string' } },
          },
          required: ['files_changed', 'verification'],
        },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspaceTask(args); },
  },
  {
    name: 'runtime_health',
    title: 'Check processes, ports and logs',
    description:
      'Generic runtime health check: count processes matching patterns against expected minimums, probe TCP ports, and summarize pattern matches in the tail of workspace log files. Expectations come from the caller or profile, never hard-coded.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        processes: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              pattern: { type: 'string', description: 'Regex matched against process name/pid/memory lines.' },
              min_count: { type: 'integer', description: 'Minimum expected count (default 1).' },
            },
            required: ['pattern'],
          },
        },
        ports: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              host: { type: 'string', description: 'Host to probe (default 127.0.0.1).' },
              port: { type: 'integer', description: 'TCP port to probe.' },
            },
            required: ['port'],
          },
        },
        log_files: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string', description: 'Log file path inside the workspace.' },
              pattern: { type: 'string', description: 'Regex for lines to surface (default error|fatal|exception).' },
            },
            required: ['path'],
          },
        },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return runtimeHealth(args); },
  },
  {
    name: 'lsp_symbol',
    title: 'Language-server symbol queries',
    description:
      'Query a configured language server (GCM_LSP_COMMAND, e.g. clangd, or GCM_CLANGD) for definition, references, document symbols or hover at a file position. This is compiler-grade navigation when a server and compile database are available; symbol_context is the heuristic fallback when none is configured.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['definition', 'references', 'symbols', 'hover', 'diagnostics', 'rename', 'format'], description: 'Query type (default definition). rename/format are previews only.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'File path inside the workspace.' },
        line: { type: 'integer', description: '1-based line of the symbol.' },
        character: { type: 'integer', description: '1-based character column of the symbol.' },
        new_name: { type: 'string', description: 'New symbol name (action=rename).' },
        tab_size: { type: 'integer', description: 'Tab size for action=format (default 4).' },
      },
      required: ['path'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return lspSymbol(args); },
  },
  {
    name: 'file_lease',
    title: 'Coordinate multi-agent file edits',
    description:
      'Acquire, release or list short-lived file leases so multiple agents do not edit the same files concurrently. workspace_write, workspace_patch and workspace_patch_multi refuse to modify a file leased by another owner unless lease_owner matches. Leases expire automatically.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['acquire', 'release', 'list'], description: 'Lease operation.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        owner: { type: 'string', description: 'Agent/owner name holding the lease.' },
        paths: { type: 'array', items: { type: 'string' }, description: 'Files to lease, relative to the workspace root.' },
        ttl_sec: { type: 'integer', description: 'Lease lifetime in seconds, 60-86400 (default 600; renew for long tasks, release when done or stopping).' },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return fileLease(args); },
  },
  {
    name: 'workspace_patch_multi',
    title: 'Patch multiple files atomically',
    description:
      'Apply targeted replacements across up to 50 files as one atomic unit: every item is validated (including expected_sha256) before anything is written, and a write failure rolls back files already written. Requires edit or allow-all mode. dry_run previews.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        items: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              search: { type: 'string' },
              replace: { type: 'string' },
              replace_all: { type: 'boolean' },
              expected_sha256: { type: 'string' },
            },
            required: ['path', 'search', 'replace'],
          },
          description: 'Patch items, one per file.',
        },
        dry_run: { type: 'boolean', description: 'Validate and preview without writing (default false).' },
        lease_owner: { type: 'string', description: 'Your file_lease owner name, if you hold leases on these files.' },
      },
      required: ['items'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspacePatchMulti(args); },
  },
  {
    name: 'workspace_fix',
    title: 'Apply mechanical text fixes',
    description:
      'Fix mechanical issues workspace_check can detect: UTF-8 BOM, trailing whitespace, final newline and line-ending style. Dry-run by default; pass dry_run=false to apply. Requires edit or allow-all mode.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Single file to fix. Omit to scan the workspace.' },
        glob: { type: 'string', description: 'Only fix files matching this glob.' },
        fixes: {
          type: 'object',
          properties: {
            bom: { type: 'boolean', description: 'Ensure a UTF-8 BOM (optionally limited by bom_extensions).' },
            bom_extensions: { type: 'array', items: { type: 'string' }, description: 'Extensions that require BOM, e.g. [".cpp", ".h"].' },
            trailing_whitespace: { type: 'boolean' },
            final_newline: { type: 'boolean' },
            eol: { type: 'string', enum: ['lf', 'crlf'], description: 'Normalize line endings.' },
          },
        },
        dry_run: { type: 'boolean', description: 'Preview without writing (default true).' },
      },
      required: ['fixes'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspaceFix(args); },
  },
  {
    name: 'commit_plan',
    title: 'Plan commit batches with a secret scan',
    description:
      'Group working-tree changes into suggested commit batches by top-level area with per-file +/- counts, draft messages and staging commands, and scan added lines for possible secrets. Plan only: nothing is staged or committed.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return commitPlan(args); },
  },
  {
    name: 'project_memory',
    title: 'Per-workspace project notes',
    description:
      'Store and search durable project notes (decisions, pitfalls, handoff context) scoped to a workspace, kept server-side outside the repository. Delete requires confirm=true.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'search', 'delete'], description: 'Note operation.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        text: { type: 'string', description: 'Note text (action=add).' },
        tags: { type: 'array', items: { type: 'string' }, description: 'Tags for the note (action=add).' },
        query: { type: 'string', description: 'Search text (action=search).' },
        note_id: { type: 'string', description: 'Note id (action=delete).' },
        limit: { type: 'integer', description: 'Maximum notes to list (default 20).' },
        confirm: { type: 'boolean', description: 'Must be true for delete.' },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return projectMemory(args); },
  },
  {
    name: 'workspace_codemod',
    title: 'Cross-file pattern replacement with preview',
    description:
      'Replace a regex (with $1-style capture references) or literal pattern across many workspace files at once: dry-run by default with a per-file preview (replacement counts and before/after sample lines), then dry_run=false applies atomically with rollback on failure. Respects .gitignore, sensitive-file and file-lease rules; bounded by max_files/max_replacements. Requires edit or allow-all mode.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        pattern: { type: 'string', description: 'Regex (default) or literal text to replace. Must not match the empty string.' },
        replacement: { type: 'string', description: 'Replacement text; in regex mode $1..$9 and $& are supported.' },
        is_regex: { type: 'boolean', description: 'Treat pattern as regex (default true).' },
        case_sensitive: { type: 'boolean', description: 'Case-sensitive match (default true).' },
        path: { type: 'string', description: 'Limit to this file or subdirectory inside the workspace.' },
        glob: { type: 'string', description: 'Only touch files matching this glob.' },
        include_ignored: { type: 'boolean', description: 'Include .gitignore-matched files (default false).' },
        max_files: { type: 'integer', description: 'Refuse if more files would change, 1-1000 (default 200).' },
        max_replacements: { type: 'integer', description: 'Refuse if more replacements would be made, 1-100000 (default 10000).' },
        dry_run: { type: 'boolean', description: 'Preview without writing (default true).' },
        lease_owner: { type: 'string', description: 'Your file_lease owner name, if you hold leases on these files.' },
      },
      required: ['pattern', 'replacement'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return workspaceCodemod(args); },
  },
  {
    name: 'code_intel',
    title: 'Impact, API surface, include graph, duplicates, dead code',
    description:
      'Heuristic code intelligence in one tool. action=impact: changed symbols from git diff and referencing files outside the diff. api_surface: added/removed/signature-changed symbols vs a git base (ABI warning). include_graph: direct/transitive includers of a target, or most-included headers. duplicates: repeated normalized blocks. dead_code: defined-but-unreferenced candidates. All heuristic; verify before relying.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['impact', 'api_surface', 'include_graph', 'duplicates', 'dead_code'] },
        workspace: { type: 'string', description: 'Workspace name or index. Defaults to the first root.' },
        base: { type: 'string', description: 'Git base ref for impact/api_surface (default HEAD).' },
        target: { type: 'string', description: 'Header/module for include_graph includers.' },
        glob: { type: 'string', description: 'Only scan files matching this glob.' },
        include_ignored: { type: 'boolean' },
        window_lines: { type: 'integer', description: 'Duplicate block size in lines (default 6).' },
      },
      required: ['action'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return codeIntel(args); },
  },
  {
    name: 'workspace_util',
    title: 'Tree diff, cross-workspace search, TODO tracker, git history',
    description:
      'action=diff_trees: hash-compare two workspace directories. cross_search: search all configured workspaces at once (per-file counts). todo_tracker: TODO/FIXME/XXX/HACK list. git_history: mode=blame (path+line range), pickaxe (commits changing a string count), conflicts (unmerged files with ours/theirs heads).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['diff_trees', 'cross_search', 'todo_tracker', 'git_history'] },
        workspace: { type: 'string', description: 'Workspace name or index. Defaults to the first root.' },
        left: { type: 'string', description: 'Left directory (diff_trees).' },
        right: { type: 'string', description: 'Right directory (diff_trees).' },
        query: { type: 'string', description: 'Search text (cross_search/pickaxe).' },
        is_regex: { type: 'boolean' },
        case_sensitive: { type: 'boolean' },
        glob: { type: 'string' },
        include_ignored: { type: 'boolean' },
        max_results: { type: 'integer' },
        mode: { type: 'string', enum: ['blame', 'pickaxe', 'conflicts'], description: 'git_history mode.' },
        path: { type: 'string', description: 'File for blame.' },
        start_line: { type: 'integer' },
        end_line: { type: 'integer' },
      },
      required: ['action'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return workspaceUtil(args); },
  },
  {
    name: 'ops_tools',
    title: 'Config doctor, audit search, benchmark, watch, changelog, test/dependency summaries',
    description:
      'action=config_doctor: binaries, profiles, modes and what is not yet activated. audit_search: search audit/telemetry metadata. benchmark: run a shell command N times, report min/median/p95 (edit mode). watch: mode=start/list/events/stop file-change or log-pattern watching. changelog: grouped git log. test_results: summarize JUnit/TRX/gtest result files. dependency_audit: run the operator "dependencies" verify profile.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['config_doctor', 'audit_search', 'benchmark', 'watch', 'changelog', 'test_results', 'dependency_audit'] },
        workspace: { type: 'string', description: 'Workspace name or index. Defaults to the first root.' },
        query: { type: 'string', description: 'Audit search text.' },
        tool: { type: 'string', description: 'Audit search tool filter.' },
        limit: { type: 'integer' },
        shell: { type: 'string', enum: ['pwsh', 'gitbash', 'wsl'], description: 'Benchmark shell.' },
        command: { type: 'string', description: 'Benchmark command.' },
        runs: { type: 'integer', description: 'Benchmark runs, 1-20 (default 5).' },
        timeout_sec: { type: 'integer' },
        distro: { type: 'string' },
        mode: { type: 'string', enum: ['start', 'list', 'events', 'stop'], description: 'Watch mode.' },
        watch_id: { type: 'string' },
        path: { type: 'string', description: 'Watch path or test result file.' },
        pattern: { type: 'string', description: 'Log line pattern for watch.' },
        from: { type: 'string', description: 'Changelog start ref.' },
        to: { type: 'string', description: 'Changelog end ref (default HEAD).' },
        profile: { type: 'string', description: 'Dependency audit profile name (default dependencies).' },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args, context) { return opsTools(args, context); },
  },
  {
    name: 'brief_lint',
    title: 'Check a dispatch brief for precision',
    description:
      'Lint a task brief/prompt for the elements precise dispatch needs: concrete file path, line numbers, function/symbol, current code quoted, exact change, do-not-touch scope, verification commands, report format. Returns score and what is missing.',
    inputSchema: {
      type: 'object',
      properties: { text: { type: 'string', description: 'The brief/prompt text to check.' }, workspace: { type: 'string', description: 'Optional workspace root name/path for mechanical file:line, identifier and grep checks.' } },
      required: ['text'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return briefLint(args); },
  },
  {
    name: 'codemod_recipe',
    title: 'Saved codemod recipes',
    description:
      'Save, list, get, delete or run named workspace_codemod patterns. run defaults to dry-run preview; pass dry_run=false to apply atomically.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['save', 'list', 'get', 'delete', 'run'] },
        name: { type: 'string', description: 'Recipe name.' },
        workspace: { type: 'string' },
        pattern: { type: 'string' },
        replacement: { type: 'string' },
        is_regex: { type: 'boolean' },
        case_sensitive: { type: 'boolean' },
        glob: { type: 'string' },
        path: { type: 'string' },
        description: { type: 'string' },
        dry_run: { type: 'boolean', description: 'Preview on run (default true).' },
        lease_owner: { type: 'string' },
        max_files: { type: 'integer' },
        max_replacements: { type: 'integer' },
        confirm: { type: 'boolean', description: 'Must be true for delete.' },
      },
      required: ['action'],
    },
    annotations: WORKSPACE_MUTATE_ANNOTATIONS,
    async run(args) { return codemodRecipe(args); },
  },
  {
    name: 'remote_ssh',
    title: 'Run/read/list on operator-configured SSH hosts',
    description:
      'Access remote machines the server operator configured in GCM_SSH_HOSTS (name -> host/user/port/identityFile); callers cannot specify arbitrary hosts. action=list_hosts, run (command), read (head of a remote file), list (remote directory). Requires allow-all mode.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list_hosts', 'run', 'read', 'list'] },
        host: { type: 'string', description: 'Configured host name.' },
        workspace: { type: 'string', description: 'Workspace whose mode authorizes this (allow-all).' },
        command: { type: 'string', description: 'Remote command (action=run).' },
        path: { type: 'string', description: 'Remote path (action=read/list).' },
        max_lines: { type: 'integer' },
        timeout_sec: { type: 'integer' },
      },
      required: ['action'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args, context) { return remoteSsh(args, context); },
  },
  {
    name: 'environment_info',
    title: 'Inspect MCP environment',
    description: 'Return basic facts about this MCP server environment: OS, default cwd, allowed roots, and which local executables (pwsh, Git Bash, WSL, agy, dsh, python, uv) were found. Read-only.',
    inputSchema: { type: 'object', properties: {} },
    outputSchema: {
      type: 'object',
      properties: {
        server: { type: 'string' },
        os: { type: 'string' },
        platform: { type: 'string' },
        arch: { type: 'string' },
        node: { type: 'string' },
        default_cwd: { type: 'string' },
        mode: { type: 'string' },
        max_timeout_sec: { type: 'integer' },
        workspace_roots_count: { type: 'integer' },
        executables: {
          type: 'object',
          properties: {
            pwsh: { type: 'boolean' },
            git_bash: { type: 'boolean' },
            wsl: { type: 'boolean' },
            agy: { type: 'boolean' },
            dsh: { type: 'boolean' },
            python: { type: 'boolean' },
            uv: { type: 'boolean' },
          },
          required: ['pwsh', 'git_bash', 'wsl', 'agy', 'dsh', 'python', 'uv'],
        },
      },
      required: ['server', 'os', 'platform', 'arch', 'node', 'default_cwd', 'mode', 'max_timeout_sec', 'workspace_roots_count', 'executables'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run() {
      return envInfo();
    },
  },
];

// Hide tools no configured mode can authorize; call-time assertModeAllows still enforces
// the per-workspace boundary for tools that are listed. Evaluated on every request from
// the live mode/roots, so a mode switch is reflected in the next tools/list. The
// workspace admin tools stay listed in every mode so the mode can be raised or lowered.
export function listTools() {
  const maxModeRank = Math.max(MODE_RANK[MCP_MODE], ...WORKSPACE_ROOTS.map((r) => MODE_RANK[r.mode]));
  return ALL_TOOLS.filter((tool) => {
    if (TOOL_PROFILE === 'coding' && ![
      'pwsh', 'git_bash', 'wsl', 'run_command', 'environment_info',
      'workspace_roots', 'workspace_list', 'workspace_glob', 'workspace_read',
      'workspace_batch_read', 'workspace_search', 'workspace_batch_search',
      'workspace_write', 'workspace_patch', 'workspace_patch_multi',
      'workspace_codemod', 'workspace_fix', 'workspace_check',
      'workspace_overview', 'git_diff_summary', 'symbol_context', 'lsp_symbol',
      'code_intel', 'run_verify', 'runtime_health', 'file_lease', 'project_memory',
      'workspace_task', 'brief_lint', 'output_read', 'usage_stats',
      'job_start', 'job_list', 'job_status', 'job_output', 'job_kill', 'job_cleanup', 'job_events',
      'workspace_set_mode', 'workspace_add', 'workspace_remove',
    ].includes(tool.name)) return false;
    if ([
      'pwsh', 'git_bash', 'wsl', 'run_command',
      'workspace_write', 'workspace_patch', 'workspace_checkpoint',
      'run_verify', 'workspace_patch_multi', 'workspace_fix', 'workspace_codemod',
      'job_start', 'job_list', 'job_status', 'job_output', 'job_kill', 'job_cleanup', 'job_events',
    ].includes(tool.name)) return maxModeRank >= MODE_RANK.edit;
    if (['agy', 'dsh', 'remote_ssh'].includes(tool.name)) return maxModeRank >= MODE_RANK['allow-all'];
    return true;
  });
}

export function findTool(name) {
  return listTools().find((tool) => tool.name === name);
}
