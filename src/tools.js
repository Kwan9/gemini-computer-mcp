import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {
  BINS, DSH, WSL_DEFAULT_DISTRO, DEFAULT_CWD, ALLOWED_ROOTS,
  resolveCwd, clampTimeout, MAX_TIMEOUT_SEC, WORKSPACE_ROOTS, MCP_MODE,
} from './config.js';
import { runProcess, formatResult } from './runner.js';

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

/** Run a PowerShell 7 script/command. Never uses Windows PowerShell 5.1. */
async function runPwsh(command, { cwd, timeoutSec, toolName = 'pwsh' }) {
  if (!BINS.pwsh) {
    return missingBinary(toolName, 'Install PowerShell 7 or set GCM_PWSH to pwsh.exe.');
  }
  const prelude = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; ";
  const res = await runProcess({
    file: BINS.pwsh,
    args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', prelude + command],
    cwd,
    env: { POWERSHELL_TELEMETRY_OPTOUT: '1', POWERSHELL_UPDATECHECK: 'Off' },
    timeoutMs: timeoutSec * 1000,
    tool: toolName,
    commandPreview: command,
  });
  return { text: formatResult(res, 'pwsh'), isError: !res.ok };
}

/** Run a command in Git Bash (MSYS2 bash), not WSL bash and not cmd.exe. */
async function runGitBash(command, { cwd, timeoutSec, toolName = 'git_bash' }) {
  if (!BINS.gitBash) {
    return missingBinary(toolName, 'Install Git for Windows or set GCM_GIT_BASH to its bin\\bash.exe.');
  }
  const res = await runProcess({
    file: BINS.gitBash,
    args: ['-c', command],
    cwd,
    env: { CHERE_INVOKING: '1', MSYSTEM: 'MINGW64' },
    timeoutMs: timeoutSec * 1000,
    tool: toolName,
    commandPreview: command,
  });
  return { text: formatResult(res, 'git_bash'), isError: !res.ok };
}

/** Run a Linux command in a WSL distribution. */
async function runWsl(command, { cwd, timeoutSec, distro, toolName = 'wsl' }) {
  if (!BINS.wsl) {
    return missingBinary(toolName, 'wsl.exe was not found. Install WSL or set GCM_WSL.');
  }
  const target = (distro && distro.trim()) || WSL_DEFAULT_DISTRO;
  if (target && !/^[\w.\-]+$/.test(target)) {
    return { text: `[${toolName}] ERROR: invalid WSL distro name: ${target}`, isError: true };
  }
  const args = target ? ['-d', target, '--', 'bash', '-lc', command] : ['--', 'bash', '-lc', command];
  const res = await runProcess({
    file: BINS.wsl,
    args,
    cwd,
    env: { WSL_UTF8: '1' },
    timeoutMs: timeoutSec * 1000,
    tool: toolName,
    commandPreview: `[${target}] ${command}`,
  });
  return { text: formatResult(res, target ? `wsl:${target}` : 'wsl'), isError: !res.ok };
}

/** Delegate a task to the local Antigravity CLI (agy) in non-interactive print mode. */
async function runAgy(prompt, { cwd, timeoutSec, skipPermissions }) {
  if (!BINS.agy) {
    return missingBinary('agy', 'Install Antigravity CLI or set GCM_AGY to agy.exe.');
  }
  const args = ['-p', prompt, '--output-format', 'text'];
  if (skipPermissions) args.push('--dangerously-skip-permissions');
  const res = await runProcess({
    file: BINS.agy,
    args,
    cwd,
    timeoutMs: timeoutSec * 1000,
    tool: 'agy',
    commandPreview: prompt.slice(0, 200),
  });
  return { text: formatResult(res, 'agy'), isError: !res.ok };
}

/** Delegate a task to DeepSeek Harness headless mode (one task, then exit). */
async function runDsh(prompt, { cwd, timeoutSec, sessionId }) {
  if (!DSH.exe || !DSH.cli) {
    return missingBinary('dsh', 'DeepSeek Harness CLI launcher was not found; set GCM_DSH_EXE and GCM_DSH_CLI.');
  }
  const args = ['--expose-internals', DSH.cli, '--profile', 'headless', '--approval-policy', 'never'];
  if (sessionId) args.push('--session-id', sessionId);
  args.push('-'); // read the task text from stdin, avoiding any shell-quoting issues
  const res = await runProcess({
    file: DSH.exe,
    args,
    cwd,
    env: { ELECTRON_RUN_AS_NODE: '1' },
    stdin: prompt,
    timeoutMs: timeoutSec * 1000,
    tool: 'dsh',
    commandPreview: prompt.slice(0, 200),
  });
  return { text: formatResult(res, 'dsh'), isError: !res.ok };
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

function workspaceRoots() {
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
    throw new Error(`${toolName} requires mode "${required}" but ${owner ? `workspace "${owner.name}"` : 'the global setting'} is "${effective}"; change the workspace mode in config and restart`);
  }
}

function selectWorkspace(selector, inputPath) {
  const roots = workspaceRoots();
  if (roots.length === 0) {
    throw new Error('no workspace roots configured; set workspaceRoots in config/oauth/config.json or GCM_WORKSPACE_ROOTS, then restart the server');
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
function resolveWorkspacePath(root, inputPath) {
  if (!root.exists) throw new Error(`workspace root does not exist or is not a directory: ${root.path}`);
  const candidate = path.resolve(root.real, inputPath && inputPath.trim() ? inputPath.trim() : '.');
  let real;
  try { real = fs.realpathSync(candidate); } catch { throw new Error(`path does not exist: ${inputPath || '.'}`); }
  const rel = path.relative(root.real, real);
  const inside = rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
  if (!inside) throw new Error(`path is outside workspace root ${root.path}: ${inputPath}`);
  return { real, rel: rel === '' ? '.' : rel };
}

function assertNotSensitive(rel) {
  const parts = rel.split(path.sep);
  const normalized = parts.join('/').toLowerCase();
  if (parts.some((part) => part.toLowerCase() === '.git')
      || normalized.endsWith('config/oauth/config.json')
      || SENSITIVE_BASENAME.test(parts[parts.length - 1] || '')) {
    throw new Error(`refusing to read sensitive file: ${rel}`);
  }
}

function clampInt(value, fallback, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(min, Math.round(n)), max);
}

function workspaceRootsTool() {
  const roots = workspaceRoots();
  if (roots.length === 0) {
    return { text: 'No workspace roots configured. Set "workspaceRoots" in config/oauth/config.json (or GCM_WORKSPACE_ROOTS) and restart the server.', isError: false };
  }
  const lines = roots.map((r) => `[${r.index}] ${r.name}  ${r.path}  mode=${r.mode}${r.exists ? '' : '  (MISSING)'}`);
  return { text: ['Configured workspace roots (use the name or index as "workspace"):', ...lines].join('\n'), isError: false };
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
      const size = kind === 'f' && stat ? ` ${stat.size}` : '';
      const mtime = stat ? ` ${stat.mtime.toISOString().slice(0, 10)}` : '';
      lines.push(`${kind} ${entryRel}${kind === 'd' ? path.sep : ''}${size}${mtime}`);
      if (recursive && depth < maxDepth && entry.isDirectory() && !entry.isSymbolicLink()
          && !WORKSPACE_SKIP_DIRS.has(entry.name.toLowerCase())) {
        walk(path.join(dir, entry.name), entryRel, depth + 1);
        if (truncated) return;
      }
    }
  };
  walk(real, rel, 1);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\npath: ${rel}${recursive ? ` (recursive, depth ${maxDepth}, .git/node_modules skipped)` : ''}`;
  return { text: [header, ...lines, ...(truncated ? [`... truncated at ${maxEntries} entries; narrow the path or raise max_entries`] : [])].join('\n'), isError: false };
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
  const allLines = buffer.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
  const startLine = clampInt(args.start_line, 1, 1, Math.max(1, allLines.length));
  const maxLines = clampInt(args.max_lines, 400, 1, 2000);
  const maxChars = clampInt(args.max_chars, 60000, 1000, 120000);
  let body = allLines.slice(startLine - 1, startLine - 1 + maxLines)
    .map((line, i) => `${startLine + i}: ${line}`).join('\n');
  let note = '';
  if (body.length > maxChars) { body = body.slice(0, maxChars); note = `\n... truncated at ${maxChars} chars; continue with start_line`; }
  const endLine = Math.min(allLines.length, startLine + maxLines - 1);
  const header = `workspace: ${root.name} (${root.path}, mode=${root.mode})\nfile: ${rel} (${stat.size} bytes, lines ${startLine}-${endLine} of ${allLines.length})`;
  return { text: `${header}\n${body}${note}`, isError: false };
}

function envInfo() {
  const lines = [
    `server: gemini-computer-mcp (stdio + Streamable HTTP)`,
    `os: ${os.type()} ${os.release()} (${process.platform}/${process.arch})`,
    `hostname: ${os.hostname()}`,
    `node: ${process.version}`,
    `default_cwd: ${DEFAULT_CWD}`,
    `allowed_roots: ${ALLOWED_ROOTS.length ? ALLOWED_ROOTS.join('; ') : '(unrestricted)'}`,
    `mode: ${MCP_MODE}`,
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
  return { text: lines.join('\n'), isError: false };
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
      async run(args) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('pwsh', command, { cwd, timeoutSec: clampTimeout(args.timeout_sec, 60) });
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
      async run(args) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('gitbash', command, { cwd, timeoutSec: clampTimeout(args.timeout_sec, 60) });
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
      async run(args) {
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        return executor('wsl', command, {
          cwd, distro: optionalString(args, 'distro'), timeoutSec: clampTimeout(args.timeout_sec, 60),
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
      async run(args) {
        const shell = requireString(args, 'shell');
        const command = requireString(args, 'command');
        const cwd = resolveCwd(optionalString(args, 'cwd'));
        assertModeAllows(cwd, 'edit', 'shell tools');
        if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error('"shell" must be one of pwsh, gitbash, wsl');
        return executor(shell, command, {
          cwd, distro: optionalString(args, 'distro'), timeoutSec: clampTimeout(args.timeout_sec, 60),
        });
      },
    },
  ];
}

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
    async run(args) {
      const prompt = requireString(args, 'prompt');
      const cwd = resolveCwd(optionalString(args, 'cwd'));
      assertModeAllows(cwd, 'allow-all', 'agy');
      return runAgy(prompt, {
        cwd,
        timeoutSec: clampTimeout(args.timeout_sec, 300, 1800),
        skipPermissions: args.skip_permissions === true,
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
        timeout_sec: { type: 'integer', description: 'Optional timeout in seconds (1-1800, default 300).' },
      },
      required: ['prompt'],
    },
    annotations: SHELL_ANNOTATIONS,
    async run(args) {
      const prompt = requireString(args, 'prompt');
      const cwd = resolveCwd(optionalString(args, 'cwd'));
      assertModeAllows(cwd, 'allow-all', 'dsh');
      return runDsh(prompt, {
        cwd,
        timeoutSec: clampTimeout(args.timeout_sec, 300, 1800),
        sessionId: optionalString(args, 'session_id'),
      });
    },
  },
  {
    name: 'workspace_roots',
    title: 'List configured workspace roots',
    description:
      'List the code/workspace folders configured on this machine (workspaceRoots in config, or GCM_WORKSPACE_ROOTS). Call this first when the user refers to a project folder, then use workspace_list/workspace_read with the workspace name. Authorized by the configured workspace mode; no per-tool approval.',
    inputSchema: { type: 'object', properties: {} },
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
    annotations: WORKSPACE_ANNOTATIONS,
    async run(args) { return workspaceList(args); },
  },
  {
    name: 'workspace_read',
    title: 'Read a text file in a workspace folder',
    description:
      'Read a UTF-8 text file inside a configured workspace root with line numbers. Path is relative to the workspace root; escaping the root and sensitive files (.env, keys, OAuth config/store) are rejected. Binary files and files over 2 MB are not supported. Authorized by the configured workspace mode; no per-tool approval.',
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
    name: 'environment_info',
    title: 'Inspect MCP environment',
    description: 'Return basic facts about this MCP server environment: OS, default cwd, allowed roots, and which local executables (pwsh, Git Bash, WSL, agy, dsh, python, uv) were found. Read-only.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run() {
      return envInfo();
    },
  },
];

// Hide tools no configured mode can authorize; call-time assertModeAllows still enforces
// the per-workspace boundary for tools that are listed.
const maxModeRank = Math.max(MODE_RANK[MCP_MODE], ...WORKSPACE_ROOTS.map((r) => MODE_RANK[r.mode]));
export const TOOLS = ALL_TOOLS.filter((tool) => {
  if (['pwsh', 'git_bash', 'wsl', 'run_command'].includes(tool.name)) return maxModeRank >= MODE_RANK.edit;
  if (['agy', 'dsh'].includes(tool.name)) return maxModeRank >= MODE_RANK['allow-all'];
  return true;
});
export const TOOL_INDEX = new Map(TOOLS.map((t) => [t.name, t]));
