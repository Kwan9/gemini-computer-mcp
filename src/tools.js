import os from 'node:os';
import {
  BINS, DSH, WSL_DEFAULT_DISTRO, DEFAULT_CWD, ALLOWED_ROOTS,
  resolveCwd, clampTimeout, MAX_TIMEOUT_SEC,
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

function envInfo() {
  const lines = [
    `server: gemini-computer-mcp (stdio + Streamable HTTP)`,
    `os: ${os.type()} ${os.release()} (${process.platform}/${process.arch})`,
    `hostname: ${os.hostname()}`,
    `node: ${process.version}`,
    `default_cwd: ${DEFAULT_CWD}`,
    `allowed_roots: ${ALLOWED_ROOTS.length ? ALLOWED_ROOTS.join('; ') : '(unrestricted)'}`,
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
        if (!['pwsh', 'gitbash', 'wsl'].includes(shell)) throw new Error('"shell" must be one of pwsh, gitbash, wsl');
        return executor(shell, command, {
          cwd, distro: optionalString(args, 'distro'), timeoutSec: clampTimeout(args.timeout_sec, 60),
        });
      },
    },
  ];
}

export const TOOLS = [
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
      return runDsh(prompt, {
        cwd,
        timeoutSec: clampTimeout(args.timeout_sec, 300, 1800),
        sessionId: optionalString(args, 'session_id'),
      });
    },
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

export const TOOL_INDEX = new Map(TOOLS.map((t) => [t.name, t]));
