import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {
  BINS, DSH, WSL_DEFAULT_DISTRO, DEFAULT_CWD, ALLOWED_ROOTS,
  resolveCwd, clampTimeout, MAX_TIMEOUT_SEC, WORKSPACE_ROOTS, MCP_MODE,
  WORKSPACE_MODES, getWorkspaceSettings, updateWorkspaceSettings,
} from './config.js';
import crypto from 'node:crypto';
import { runProcess, formatResult, audit } from './runner.js';
import { startJob, getJobStatus, waitForJob, listJobs, getJobOutput, killJob, cleanupJobs } from './jobs.js';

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

async function runPwsh(command, { cwd, timeoutSec, toolName = 'pwsh', signal, onProgress }) {
  const spec = buildInvocation('pwsh', { command });
  if (spec.error) return missingBinary(toolName, spec.error);
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label), isError: !res.ok };
}

async function runGitBash(command, { cwd, timeoutSec, toolName = 'git_bash', signal, onProgress }) {
  const spec = buildInvocation('gitbash', { command });
  if (spec.error) return missingBinary(toolName, spec.error);
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label), isError: !res.ok };
}

async function runWsl(command, { cwd, timeoutSec, distro, toolName = 'wsl', signal, onProgress }) {
  const spec = buildInvocation('wsl', { command, distro });
  if (spec.error) return { text: `[${toolName}] ERROR: ${spec.error}`, isError: true };
  const res = await runWithProgress(spec.label, onProgress, () =>
    runProcess({ file: spec.file, args: spec.args, cwd, env: spec.env, timeoutMs: timeoutSec * 1000, tool: toolName, commandPreview: spec.commandPreview, signal }));
  return { text: formatResult(res, spec.label), isError: !res.ok };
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
  const lines = [];
  const items = [];
  let truncated = false;
  const walk = (dir, dirRel, depth) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (lines.length >= maxEntries) { truncated = true; return; }
      const entryRel = dirRel === '.' ? entry.name : path.join(dirRel, entry.name);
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
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\npath: ${rel}${recursive ? ` (recursive, depth ${maxDepth}, .git/node_modules skipped)` : ''}`;
  return {
    text: [header, ...lines, ...(truncated ? [`... truncated at ${maxEntries} entries; narrow the path or raise max_entries`] : [])].join('\n'),
    isError: false,
    structuredContent: { workspace: root.name, path: rel, recursive, truncated, count: items.length, entries: items },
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
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (${stat.size} bytes, ${encInfo}, lines ${startLine}-${endLine} of ${allLines.length})${warning}`;
  return { text: `${header}\n${body}${note}`, isError: false };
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

  let matcher;
  try {
    matcher = new RegExp(isRegex ? query : escapeRegExp(query), caseSensitive ? '' : 'i');
  } catch (err) {
    throw new Error(`invalid regex "${query}": ${err.message}`);
  }

  const hits = [];
  const matchItems = [];
  let scannedFiles = 0;
  let skippedFiles = 0;
  let totalChars = 0;
  let truncated = false;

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
      const entryFull = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        walk(entryFull, entryRel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isSensitiveRel(entryRel)) { skippedFiles += 1; continue; }
      const posixRel = entryRel.split(path.sep).join('/');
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
        onProgress(scannedFiles, 0, `Scanned ${scannedFiles} files (${hits.length} matches)...`);
      }
      const lines = buffer.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        if (matcher.test(lines[i])) {
          const snippet = lines[i].length > 300 ? lines[i].slice(0, 300) + '...' : lines[i];
          const formatted = `${posixRel}:${i + 1}: ${snippet}`;
          if (hits.length >= maxResults || totalChars + formatted.length > maxChars) {
            truncated = true;
            return;
          }
          hits.push(formatted);
          matchItems.push({ path: posixRel, line: i + 1, snippet });
          totalChars += formatted.length + 1;
        }
      }
    }
  };

  walk(real, rel);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nsearch: ${isRegex ? 'regex' : 'text'} "${query}" in ${rel} (scanned=${scannedFiles}, skipped=${skippedFiles}, matches=${hits.length})`;
  const out = [header, ...(hits.length ? hits : ['(no matches)'])];
  if (truncated) out.push(`... truncated at max_results=${maxResults} / max_chars=${maxChars}; narrow path or query`);
  if (typeof onProgress === 'function') onProgress(scannedFiles, scannedFiles, `Search complete: ${hits.length} matches across ${scannedFiles} files.`);
  return {
    text: out.join('\n'),
    isError: false,
    structuredContent: {
      workspace: root.name, query, is_regex: isRegex,
      scanned_files: scannedFiles, skipped_files: skippedFiles,
      match_count: matchItems.length, truncated, matches: matchItems,
    },
  };
}

function workspaceGlob(args) {
  const pattern = requireString(args, 'pattern');
  const inputPath = optionalString(args, 'path');
  const root = selectWorkspace(optionalString(args, 'workspace'), inputPath);
  const { real, rel } = resolveWorkspacePath(root, inputPath);
  if (!fs.statSync(real).isDirectory()) throw new Error(`not a directory: ${rel}`);
  const maxEntries = clampInt(args.max_entries, 200, 1, 1000);
  const re = globToRegExp(pattern.trim());
  const matches = [];
  let truncated = false;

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
      const entryFull = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        walk(entryFull, entryRel);
        continue;
      }
      if (!entry.isFile() || isSensitiveRel(entryRel)) continue;
      const posixRel = entryRel.split(path.sep).join('/');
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
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nglob: "${pattern}" in ${rel} (matches=${matches.length}, .git/node_modules and sensitive files skipped)`;
  const out = [header, ...(matches.length ? matches : ['(no matches)'])];
  if (truncated) out.push(`... truncated at max_entries=${maxEntries}; narrow pattern or path`);
  return {
    text: out.join('\n'),
    isError: false,
    structuredContent: { workspace: root.name, pattern, truncated, count: matches.length, matches },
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
  const body = args.content.replace(/^\uFEFF/, '');
  const outBuf = Buffer.concat([
    ...(addBom ? [Buffer.from([0xef, 0xbb, 0xbf])] : []),
    Buffer.from(body, 'utf8'),
  ]);
  if (outBuf.length > 2_000_000) throw new Error(`content is ${outBuf.length} bytes; workspace_write is limited to 2 MB`);
  if (!exists && createDirs) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const parentReal = fs.realpathSync(path.dirname(target));
    if (!isInsideRoot(root.real, parentReal)) {
      throw new Error(`parent directory escapes workspace root ${root.path}: ${inputPath}`);
    }
  } else if (!exists && !fs.existsSync(path.dirname(target))) {
    throw new Error(`parent directory does not exist (set create_dirs=true): ${path.dirname(rel)}`);
  }
  atomicWriteFileSync(target, outBuf);
  const lineCount = body === '' ? 0 : body.split(/\r?\n/).length;
  audit({ tool: 'workspace_write', event: exists ? 'overwrite' : 'create', cwd: root.real, path: rel, bytes: outBuf.length, bom: addBom });
  return {
    text: `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (${exists ? 'overwritten' : 'created'}, ${outBuf.length} bytes, ${lineCount} lines, bom=${addBom ? 'yes' : 'no'})`,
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

function jobOutputTool(args) {
  const jobId = requireString(args, 'job_id').trim();
  const stream = optionalString(args, 'stream') || 'both';
  if (!['both', 'stdout', 'stderr'].includes(stream)) throw new Error('"stream" must be one of: both, stdout, stderr');
  const tail = args.tail === true;
  const offset = clampInt(args.offset, 0, 0, 10_000_000);
  const maxChars = clampInt(args.max_chars, 60000, 1000, 120000);
  const out = getJobOutput(jobId, { stream, offset, maxChars, tail });
  if (!out) throw new Error(`unknown job_id: ${jobId}`);
  const lines = [
    `job_id: ${out.id}  kind=${out.kind}  state=${out.state}  stream=${out.stream}${tail ? '  tail=true' : `  offset=${out.offset}`}`,
    `stdout_total: ${out.stdoutTotal}${out.stdoutTruncated ? ' (truncated)' : ''}  stderr_total: ${out.stderrTotal}${out.stderrTruncated ? ' (truncated)' : ''}`,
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
      'List a directory inside a configured workspace root (like browsing an @folder attachment). Path is relative to the workspace root; paths escaping the root (including via symlink/junction) are rejected. Recursive listing skips .git and node_modules. Authorized by the configured workspace mode; no per-tool approval.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root, or the root containing an absolute path.' },
        path: { type: 'string', description: 'Directory path relative to the workspace root (default ".").' },
        recursive: { type: 'boolean', description: 'Recurse into subdirectories (default false).' },
        max_depth: { type: 'integer', description: 'Recursive depth 1-5 (default 3).' },
        max_entries: { type: 'integer', description: 'Maximum entries returned, 1-1000 (default 200).' },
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
      'Read a UTF-8 text file inside a configured workspace root with line numbers, reporting UTF-8 BOM status and warning on invalid UTF-8 bytes. Path is relative to the workspace root; escaping the root and sensitive files (.env, keys, OAuth config/store) are rejected. Binary files and files over 2 MB are not supported. Authorized by the configured workspace mode; no per-tool approval.',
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
      'Search UTF-8 text files inside a configured workspace root for literal text or a regular expression. Skips .git, node_modules, symlinks, binary files and sensitive files. Returns matching relative paths, line numbers and snippets.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Literal text or regular expression to search for.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root (default ".").' },
        is_regex: { type: 'boolean', description: 'Treat query as a regular expression (default false).' },
        case_sensitive: { type: 'boolean', description: 'Case-sensitive match (default false).' },
        glob: { type: 'string', description: 'Optional glob filter for filenames or relative paths (e.g. "*.js" or "src/**/*.mjs").' },
        max_results: { type: 'integer', description: 'Maximum matching lines returned, 1-500 (default 100).' },
        max_chars: { type: 'integer', description: 'Maximum output characters, 1000-120000 (default 60000).' },
        max_file_bytes: { type: 'integer', description: 'Maximum file size to scan in bytes, 1024-5000000 (default 2000000).' },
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
      'List files inside a configured workspace root matching a glob pattern (supports *, **, ?, {a,b}, [abc]). Skips .git, node_modules, symlinks and sensitive files.',
    inputSchema: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Glob pattern relative to the search path (e.g. "**/*.js" or "src/*.mjs").' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        path: { type: 'string', description: 'Optional subdirectory relative to the workspace root (default ".").' },
        max_entries: { type: 'integer', description: 'Maximum matching file paths returned, 1-1000 (default 200).' },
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
      'Safely replace targeted text in a UTF-8 file inside a configured workspace root. Requires edit or allow-all mode. Fails without modifying the file if the target does not match or is ambiguous (unless replace_all=true). Preserves existing UTF-8 BOM and CRLF/LF line endings.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File path relative to the workspace root.' },
        search: { type: 'string', description: 'Exact non-empty text to find.' },
        replace: { type: 'string', description: 'Replacement text.' },
        workspace: { type: 'string', description: 'Workspace name or index from workspace_roots. Defaults to the first root.' },
        replace_all: { type: 'boolean', description: 'Replace all occurrences instead of failing when multiple matches exist (default false).' },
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
      'Read captured UTF-8 stdout and/or stderr from a background job by job_id, with optional offset, tail=true (last max_chars), and max_chars for incremental polling.',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'string', description: 'Job id returned by job_start.' },
        stream: { type: 'string', enum: ['both', 'stdout', 'stderr'], description: 'Which stream to read (default "both").' },
        offset: { type: 'integer', description: 'Character offset to start reading from (default 0; ignored when tail=true).' },
        tail: { type: 'boolean', description: 'Read the last max_chars characters instead of starting from offset (default false).' },
        max_chars: { type: 'integer', description: 'Maximum characters to return, 1000-120000 (default 60000).' },
      },
      required: ['job_id'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(args) { return jobOutputTool(args); },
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
    if ([
      'pwsh', 'git_bash', 'wsl', 'run_command',
      'workspace_write', 'workspace_patch',
      'job_start', 'job_list', 'job_status', 'job_output', 'job_kill', 'job_cleanup',
    ].includes(tool.name)) return maxModeRank >= MODE_RANK.edit;
    if (['agy', 'dsh'].includes(tool.name)) return maxModeRank >= MODE_RANK['allow-all'];
    return true;
  });
}

export function findTool(name) {
  return listTools().find((tool) => tool.name === name);
}
