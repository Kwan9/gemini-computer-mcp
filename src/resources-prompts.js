import fs from 'node:fs';
import path from 'node:path';
import { McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import { MCP_MODE, WORKSPACE_ROOTS } from './config.js';
import {
  workspaceRoots, selectWorkspace, resolveWorkspacePath, assertNotSensitive, envInfo,
} from './tools.js';
import { listJobs } from './jobs.js';

const MODE_RANK = { 'read-only': 0, edit: 1, 'allow-all': 2 };
const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });

function maxModeRank() {
  return Math.max(MODE_RANK[MCP_MODE] ?? 0, ...WORKSPACE_ROOTS.map((r) => MODE_RANK[r.mode] ?? 0));
}

const MIME_BY_EXT = {
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.cjs': 'text/javascript; charset=utf-8',
  '.ts': 'text/typescript; charset=utf-8',
  '.tsx': 'text/typescript; charset=utf-8',
  '.jsx': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.yaml': 'application/yaml; charset=utf-8',
  '.yml': 'application/yaml; charset=utf-8',
  '.toml': 'text/plain; charset=utf-8',
  '.ini': 'text/plain; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.log': 'text/plain; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.py': 'text/x-python; charset=utf-8',
  '.ps1': 'text/plain; charset=utf-8',
  '.sh': 'text/x-shellscript; charset=utf-8',
};

function mimeForPath(rel) {
  return MIME_BY_EXT[path.extname(rel).toLowerCase()] || 'text/plain; charset=utf-8';
}

function safeDecodeSegment(raw, label) {
  if (typeof raw !== 'string') {
    throw new McpError(ErrorCode.InvalidParams, `Invalid resource ${label}`);
  }
  let decoded;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    throw new McpError(ErrorCode.InvalidParams, `Malformed percent-encoding in ${label}`);
  }
  if (decoded.includes('\0') || /%00/i.test(raw)) {
    throw new McpError(ErrorCode.InvalidParams, `NUL byte rejected in ${label}`);
  }
  // Reject double-encoded traversal or separators (e.g. %252e%252e, %252f, %255c).
  if (/%25(?:2e|2f|5c|00)/i.test(raw)) {
    throw new McpError(ErrorCode.InvalidParams, `Double-encoded path sequence rejected in ${label}`);
  }
  return decoded;
}

export function listResources() {
  const items = [
    {
      uri: 'gcm://workspaces',
      name: 'Configured Workspaces',
      description: 'Read-only list of configured workspace roots, names, and effective authorization modes (no secrets).',
      mimeType: 'application/json',
    },
    {
      uri: 'gcm://environment',
      name: 'Server Environment',
      description: 'Read-only summary of OS, Node version, authorization mode, and detected local executables (no secrets).',
      mimeType: 'application/json',
    },
  ];
  if (maxModeRank() >= MODE_RANK.edit) {
    items.push({
      uri: 'gcm://jobs',
      name: 'Background Jobs',
      description: 'Read-only snapshot of tracked background jobs and their statuses.',
      mimeType: 'application/json',
    });
  }
  return items;
}

export function listResourceTemplates() {
  return [
    {
      uriTemplate: 'gcm://workspace/{workspace}/{path}',
      name: 'Workspace Text File',
      description: 'Read a UTF-8 text file inside a configured workspace root (URL-encode slashes in path). Enforces root containment, sensitive-file rejection, binary detection, and a 2 MB size cap.',
      mimeType: 'text/plain',
    },
  ];
}

export function readResource(rawUri) {
  if (typeof rawUri !== 'string' || rawUri.trim() === '') {
    throw new McpError(ErrorCode.InvalidParams, 'Resource uri is required');
  }
  const uri = rawUri.trim();

  if (uri === 'gcm://workspaces') {
    const roots = workspaceRoots().map((r) => ({
      index: r.index, name: r.name, path: r.path, mode: r.mode, exists: r.exists,
    }));
    return {
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify({ global_mode: MCP_MODE, count: roots.length, roots }, null, 2),
      }],
    };
  }

  if (uri === 'gcm://environment') {
    const info = envInfo();
    return {
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(info.structuredContent, null, 2),
      }],
    };
  }

  if (uri === 'gcm://jobs') {
    if (maxModeRank() < MODE_RANK.edit) {
      throw new McpError(ErrorCode.InvalidRequest, 'gcm://jobs requires mode "edit" or "allow-all"');
    }
    const jobs = listJobs({ state: 'all' }).map((j) => ({
      id: j.id,
      kind: j.kind,
      state: j.state,
      exit_code: j.exitCode,
      duration_ms: j.durationMs,
      cwd: j.cwd,
      stdout_chars: j.stdoutChars,
      stderr_chars: j.stderrChars,
      started_at: j.startedAt,
      finished_at: j.finishedAt,
    }));
    return {
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify({ count: jobs.length, jobs }, null, 2),
      }],
    };
  }

  const prefix = 'gcm://workspace/';
  if (!uri.startsWith(prefix)) {
    throw new McpError(ErrorCode.InvalidParams, `Unknown resource URI: ${uri}`);
  }

  const rest = uri.slice(prefix.length);
  const slashIdx = rest.indexOf('/');
  if (slashIdx <= 0 || slashIdx === rest.length - 1) {
    throw new McpError(ErrorCode.InvalidParams, `Invalid workspace resource URI; expected gcm://workspace/{workspace}/{path}`);
  }

  const workspaceName = safeDecodeSegment(rest.slice(0, slashIdx), 'workspace');
  const rawRelPath = rest.slice(slashIdx + 1);
  // Reject raw query/fragment confusion or encoded backslashes / traversal before filesystem resolution.
  const decodedPath = safeDecodeSegment(rawRelPath, 'path');
  if (decodedPath.includes('\\')) {
    throw new McpError(ErrorCode.InvalidParams, `Backslash path traversal rejected: ${rawRelPath}`);
  }
  const segments = decodedPath.split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new McpError(ErrorCode.InvalidParams, `Path traversal segment ".." rejected: ${rawRelPath}`);
  }
  if (path.isAbsolute(decodedPath) || /^[A-Za-z]:/.test(decodedPath)) {
    throw new McpError(ErrorCode.InvalidParams, `Absolute path rejected in resource URI: ${rawRelPath}`);
  }

  let root;
  let resolved;
  try {
    root = selectWorkspace(workspaceName, decodedPath);
    resolved = resolveWorkspacePath(root, decodedPath);
    assertNotSensitive(resolved.rel, 'read');
  } catch (err) {
    throw new McpError(ErrorCode.InvalidParams, err?.message || String(err));
  }

  const stat = fs.statSync(resolved.real);
  if (!stat.isFile()) {
    throw new McpError(ErrorCode.InvalidParams, `Resource is not a file: ${resolved.rel}`);
  }
  if (stat.size > 2_000_000) {
    throw new McpError(ErrorCode.InvalidParams, `File exceeds 2 MB resource limit (${stat.size} bytes): ${resolved.rel}`);
  }

  const buffer = fs.readFileSync(resolved.real);
  if (buffer.subarray(0, 8192).includes(0)) {
    throw new McpError(ErrorCode.InvalidParams, `Binary file not supported as text resource: ${resolved.rel}`);
  }
  const hasBom = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  const payload = hasBom ? buffer.subarray(3) : buffer;
  let text;
  try {
    text = UTF8_FATAL.decode(payload);
  } catch {
    throw new McpError(ErrorCode.InvalidParams, `Invalid UTF-8 content cannot be served safely as text resource: ${resolved.rel}`);
  }

  return {
    contents: [{
      uri,
      mimeType: mimeForPath(resolved.rel),
      text,
    }],
  };
}

const PROMPTS = [
  {
    name: 'review-workspace',
    description: 'Inspect a configured workspace structure and key files using read-only tools.',
    arguments: [
      { name: 'workspace', description: 'Optional workspace name or index from workspace_roots.', required: false },
      { name: 'focus', description: 'Optional area to focus on (e.g. architecture, tests, error handling).', required: false },
    ],
  },
  {
    name: 'summarize-file',
    description: 'Read and summarize a single text file inside a configured workspace root.',
    arguments: [
      { name: 'path', description: 'Relative file path inside the workspace.', required: true },
      { name: 'workspace', description: 'Optional workspace name or index from workspace_roots.', required: false },
    ],
  },
  {
    name: 'git-status-check',
    description: 'Safely inspect git status and recent commits without modifying repository state.',
    arguments: [
      { name: 'workspace', description: 'Optional workspace name or index from workspace_roots.', required: false },
    ],
  },
  {
    name: 'precise-fix-brief',
    description: 'Build a precise, evidence-based fix brief (exact file:line:function, current code, exact change, do-not-touch scope, verification commands) before delegating a code change.',
    arguments: [
      { name: 'task', description: 'The fix or change to delegate.', required: true },
      { name: 'workspace', description: 'Optional workspace name or index from workspace_roots.', required: false },
      { name: 'files', description: 'Optional comma-separated files already known to be involved.', required: false },
      { name: 'verification', description: 'Optional build/test commands that prove the fix.', required: false },
    ],
  },
  {
    name: 'safe-test-plan',
    description: 'Inspect a workspace test setup and propose a minimal, safe verification plan.',
    arguments: [
      { name: 'workspace', description: 'Optional workspace name or index from workspace_roots.', required: false },
      { name: 'scope', description: 'Optional feature or file scope to cover.', required: false },
    ],
  },
];

export function listPrompts() {
  return PROMPTS.map((p) => ({ ...p }));
}

export function getPrompt(name, rawArgs = {}) {
  const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
  const ws = typeof args.workspace === 'string' && args.workspace.trim() ? args.workspace.trim() : undefined;
  const wsClause = ws ? `workspace "${ws}"` : 'the relevant configured workspace (call workspace_roots first)';

  if (name === 'review-workspace') {
    const focus = typeof args.focus === 'string' && args.focus.trim() ? ` Focus on: ${args.focus.trim()}.` : '';
    return {
      description: 'Read-only review of workspace layout and key source files.',
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: `Inspect ${wsClause} using read-only tools (workspace_roots, workspace_list, workspace_glob, workspace_search, workspace_read). Summarize the project layout, entry points, and test setup.${focus} Do not modify files, do not raise authorization modes, and never read or display secret files.`,
        },
      }],
    };
  }

  if (name === 'summarize-file') {
    if (typeof args.path !== 'string' || args.path.trim() === '') {
      throw new McpError(ErrorCode.InvalidParams, 'Missing required prompt argument: "path"');
    }
    return {
      description: 'Read and summarize a single workspace file.',
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: `Read "${args.path.trim()}" from ${wsClause} using workspace_read. Provide a concise summary of its purpose, exports, key functions, and any notable caveats. Do not modify files or expose secrets.`,
        },
      }],
    };
  }

  if (name === 'git-status-check') {
    return {
      description: 'Read-only git status and diff summary check.',
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: `If ${wsClause} is in edit or allow-all mode, run read-only git inspection commands (git status, git diff --stat, git log -n 5 --oneline). If it is read-only, explain that shell inspection is unavailable and do not raise the mode automatically. Do not commit, push, stash, reset, or read secret files.`,
        },
      }],
    };
  }

  if (name === 'precise-fix-brief') {
    if (typeof args.task !== 'string' || args.task.trim() === '') {
      throw new McpError(ErrorCode.InvalidParams, 'Missing required prompt argument: "task"');
    }
    const files = typeof args.files === 'string' && args.files.trim() ? args.files.trim() : '(inspect the workspace to identify them)';
    const verification = typeof args.verification === 'string' && args.verification.trim()
      ? args.verification.trim()
      : '(identify the exact build/test commands from the project setup)';
    return {
      description: 'Precise fix brief for delegating a code change.',
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Prepare a precise fix brief for this task in ${wsClause}: ${args.task.trim()}`,
            `Known files: ${files}. Verification: ${verification}.`,
            'Inspect the code first (workspace_overview, workspace_batch_search, workspace_batch_read, symbol_context) and do not guess. The brief must contain, per change item:',
            '1. Exact file path, line range, function signature, and the current code.',
            '2. The exact change to make at that location, and why.',
            '3. Files, categories and behavior that must NOT be touched.',
            '4. The exact build/test commands that prove the fix, with expected results.',
            '5. Any project rules that apply (read AGENTS.md/README first; run workspace_check where a profile exists).',
            'End with a fixed report schema for the implementer: files changed with line ranges, verification commands run with exit codes, checks run with violation counts, and anything left unverified stated plainly. Do not start editing until the brief is complete.',
          ].join('\n'),
        },
      }],
    };
  }

  if (name === 'safe-test-plan') {
    const scope = typeof args.scope === 'string' && args.scope.trim() ? ` for "${args.scope.trim()}"` : '';
    return {
      description: 'Propose a safe, non-destructive verification plan.',
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: `Inspect package.json and the test directory in ${wsClause} using workspace_list and workspace_read. Propose a safe, non-destructive test plan${scope} that uses existing scripts and avoids modifying files outside the workspace or printing secrets. Wait for user confirmation before running mutating commands.`,
        },
      }],
    };
  }

  throw new McpError(ErrorCode.MethodNotFound, `Unknown prompt: ${name}`);
}
