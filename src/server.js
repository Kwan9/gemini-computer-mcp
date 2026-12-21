#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  ListToolsRequestSchema, CallToolRequestSchema,
  ListResourcesRequestSchema, ListResourceTemplatesRequestSchema, ReadResourceRequestSchema,
  ListPromptsRequestSchema, GetPromptRequestSchema,
  McpError, ErrorCode,
} from '@modelcontextprotocol/sdk/types.js';
import {
  ROOT, SERVER_NAME, SERVER_VERSION, HOST, PORT, MCP_PATH, DEFAULT_PUBLIC_URL,
  OAUTH_CONFIG_FILE, OAUTH_TOKEN_CACHE_FILE, OAUTH_STORE_FILE, OAUTH_ACCESS_TOKEN_TTL_SEC, OAUTH_SCOPES, MCP_MODE,
  BEARER_TOKEN, OUTPUT_BUDGET_CHARS, TELEMETRY_ENABLED,
  reloadWorkspaceSettings,
} from './config.js';
import { listTools, findTool } from './tools.js';
import { telegramTools, findTelegramTool, telegramStatus } from './telegram.js';
import { applyOutputBudget, budgetStructuredContent, recordToolCall } from './telemetry.js';
import {
  listResources, listResourceTemplates, readResource,
  listPrompts, getPrompt,
} from './resources-prompts.js';
import { registerOAuthRoutes, requireOAuth } from './oauth.js';
import { registerSettingsRoutes } from './settings.js';
import { ensureProvisionedClient } from './oauth-store.js';
import { onJobComplete } from './jobs.js';

function instructions() {
  return [
    'This server exposes the local Windows machine of the user.',
    'Tools: pwsh (PowerShell 7 only), git_bash (Git for Windows MSYS2 bash), wsl (Linux bash inside WSL, default WSL distribution), run_command (shell selector), agy (Antigravity CLI print mode), dsh (DeepSeek Harness headless), job_start/job_list/job_status/job_output/job_kill/job_cleanup (background jobs), workspace_roots/workspace_list/workspace_read/workspace_search/workspace_glob (browse/search configured code folders; .gitignore is respected by default, pass include_ignored=true to override), workspace_overview (one-call project summary), workspace_batch_read/workspace_batch_search (many files/queries in one call), symbol_context (heuristic definition + references), git_diff_summary (compact diff with changed symbols), workspace_check (configurable mechanical checks), usage_stats (telemetry summary), workspace_write/workspace_patch (safe UTF-8 file edits in edit/allow-all mode; patch supports dry_run and expected_sha256), workspace_checkpoint (snapshot/restore files before risky edits), workspace_set_mode/workspace_add/workspace_remove (change workspace folders and authorization mode live), environment_info.',
    'When the user refers to a project/code folder, call workspace_roots first, then workspace_overview for orientation and workspace_list/workspace_glob/workspace_search/workspace_read (prefer workspace_batch_read/workspace_batch_search when you need several files or queries) (and workspace_write/workspace_patch when editing in edit/allow-all mode) with paths relative to that root instead of shell commands.',
    `Authorization mode is unified per workspace (global default: ${MCP_MODE}): read-only = browse only, edit = shell tools with cwd inside that workspace, allow-all = also agy/dsh. Do not ask per-tool approval inside the granted mode; still confirm destructive operations with the user.`,
    'If a needed tool is missing because the mode is too low, or the user asks to switch mode or add/remove a workspace folder, use workspace_set_mode/workspace_add/workspace_remove. They apply immediately without a restart, but only call them when the user explicitly asked for that change and approved it (confirm=true); never raise your own mode on your own initiative.',
    'Prefer pwsh for Windows files/processes, git_bash for Unix-style text tools on Windows, wsl for Linux-only tooling.',
    'Always inspect exit_code, stdout and stderr. Commands are real and can modify or delete data, so keep destructive actions intentional and explain them.',
    'Keep individual calls short when connected through a web chat because remote RPC timeouts can be near 60 seconds; use job_start/job_status/job_output/job_kill for long-running tasks.',
    `Tool output delivered per call is budgeted${OUTPUT_BUDGET_CHARS ? ` at ${OUTPUT_BUDGET_CHARS} chars` : ' (budget disabled)'}: oversized output arrives as head+tail with a result_id, and output_read pages through the stored full output by offset, tail, or pattern. Use output_read instead of re-running a call to see more output, and prefer narrow queries (workspace_read line ranges, workspace_search max_results) over dumping whole files or logs.`,
  ].join(' ');
}

const WORKSPACE_ADMIN_TOOLS = new Set(['workspace_set_mode', 'workspace_add', 'workspace_remove']);

const ASSETS_DIR = path.join(ROOT, 'assets');
const ICON_ASSETS = [
  { route: '/icon.svg', file: 'icon.svg', contentType: 'image/svg+xml; charset=utf-8' },
  { route: '/icon-32.png', file: 'icon-32.png', contentType: 'image/png' },
  { route: '/icon-48.png', file: 'icon-48.png', contentType: 'image/png' },
  { route: '/icon-64.png', file: 'icon-64.png', contentType: 'image/png' },
  { route: '/icon-128.png', file: 'icon-128.png', contentType: 'image/png' },
  { route: '/icon-192.png', file: 'icon-192.png', contentType: 'image/png' },
  { route: '/favicon.ico', file: 'favicon.ico', contentType: 'image/x-icon' },
];

function getServerIcons(baseUrl) {
  if (baseUrl) {
    return [
      { src: `${baseUrl}/icon.svg`, mimeType: 'image/svg+xml', sizes: ['any'] },
      { src: `${baseUrl}/icon-48.png`, mimeType: 'image/png', sizes: ['48x48'] },
      { src: `${baseUrl}/icon-128.png`, mimeType: 'image/png', sizes: ['128x128'] },
    ];
  }
  try {
    const svg = fs.readFileSync(path.join(ASSETS_DIR, 'icon.svg'));
    return [{ src: `data:image/svg+xml;base64,${svg.toString('base64')}`, mimeType: 'image/svg+xml', sizes: ['any'] }];
  } catch {
    return [];
  }
}

function registerIconRoutes(app) {
  for (const item of ICON_ASSETS) {
    app.get(item.route, (_req, res) => {
      const full = path.join(ASSETS_DIR, item.file);
      if (!fs.existsSync(full)) return res.status(404).end();
      res.set('Content-Type', item.contentType);
      res.set('Cache-Control', 'public, max-age=86400');
      return res.sendFile(full);
    });
  }
}

function buildServer({ iconBaseUrl = null, toolset = 'computer' } = {}) {
  const icons = getServerIcons(iconBaseUrl);
  const impl = {
    name: SERVER_NAME,
    version: SERVER_VERSION,
    description: 'Local Windows MCP server providing PowerShell 7, Git Bash, WSL, agy, dsh, background jobs, and workspace tools.',
    ...(icons.length > 0 ? { icons } : {}),
  };
  const server = new Server(
    impl,
    {
      capabilities: {
        tools: { listChanged: true },
        logging: {},
        resources: {},
        prompts: {},
      },
      instructions: instructions(),
    },
  );

  onJobComplete((event) => {
    server.sendLoggingMessage({
      level: event.state === 'completed' ? 'info' : 'warning',
      logger: 'gemini-computer-mcp.jobs',
      data: `job ${event.jobId} ${event.state} exit=${event.exitCode} duration_ms=${event.durationMs} seq=${event.seq}`,
    }).catch(() => {});
  });

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    // Pick up mode/workspace changes (admin tools, settings page, config edits)
    // so the list always reflects the current authorization mode.
    reloadWorkspaceSettings();
    return {
      tools: (toolset === 'telegram' ? telegramTools : listTools()).map(({ name, title, description, inputSchema, outputSchema, annotations }) => ({
        name, title, description, inputSchema, ...(outputSchema ? { outputSchema } : {}), annotations,
      })),
    };
  });

  server.setRequestHandler(ListResourcesRequestSchema, async () => {
    reloadWorkspaceSettings();
    return { resources: listResources() };
  });

  server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => {
    reloadWorkspaceSettings();
    return { resourceTemplates: listResourceTemplates() };
  });

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    reloadWorkspaceSettings();
    return readResource(request.params?.uri);
  });

  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: listPrompts(),
  }));

  server.setRequestHandler(GetPromptRequestSchema, async (request) =>
    getPrompt(request.params?.name, request.params?.arguments));

  function createProgressReporter(progressToken, sendNotification) {
    if (progressToken === undefined || typeof sendNotification !== 'function') {
      return { report: () => {}, stop: () => {} };
    }
    let stopped = false;
    let lastSentAt = 0;
    const report = (progress, total, message) => {
      if (stopped) return;
      const now = Date.now();
      const isTerminal = total > 0 && progress >= total;
      if (!isTerminal && now - lastSentAt < 250) return;
      lastSentAt = now;
      const params = { progressToken, progress };
      if (total > 0) params.total = total;
      if (message) params.message = String(message).slice(0, 200);
      try {
        Promise.resolve(sendNotification({ method: 'notifications/progress', params })).catch(() => {});
      } catch {
        // Stateless HTTP or disconnected clients ignore push notifications gracefully.
      }
    };
    return { report, stop: () => { stopped = true; } };
  }

  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const { name, arguments: rawArgs, _meta: meta } = request.params || {};
    const startedAt = Date.now();
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    // Telemetry is metadata only: sizes, timing and outcome, never content.
    const telemetryBase = {
      tool: typeof name === 'string' ? name : String(name),
      argChars: (() => { try { return JSON.stringify(args).length; } catch { return -1; } })(),
      argKeys: Object.keys(args).sort(),
      sessionId: extra?.sessionId,
      clientId: extra?.authInfo?.clientId || extra?.authInfo?.client_id || 'unknown',
    };
    // Per-client rate limit: one runaway agent must not starve the others.
    const rateKey = telemetryBase.clientId;
    const nowMs = Date.now();
    const bucket = (globalThis.__gcmRateBuckets ||= new Map());
    const hits = (bucket.get(rateKey) || []).filter((t) => nowMs - t < 60000);
    hits.push(nowMs);
    bucket.set(rateKey, hits);
    if (hits.length > 240) {
      recordToolCall({ ...telemetryBase, durationMs: 0, isError: true, errorKind: 'rate_limited', resultChars: 0, deliveredChars: 0, truncated: false });
      return { content: [{ type: 'text', text: `[${name}] ERROR: rate limit exceeded for this client (240 calls/min); wait and retry` }], isError: true };
    }
    reloadWorkspaceSettings();
    const tool = toolset === 'telegram' ? findTelegramTool(name) : findTool(name);
    if (!tool) {
      recordToolCall({ ...telemetryBase, durationMs: Date.now() - startedAt, isError: true, errorKind: 'unknown_tool', resultChars: 0, deliveredChars: 0, truncated: false });
      throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
    }
    const progress = createProgressReporter(meta?.progressToken, extra?.sendNotification);
    try {
      const result = await tool.run(args, { signal: extra?.signal, onProgress: progress.report });
      progress.stop();
      if (!result.isError && WORKSPACE_ADMIN_TOOLS.has(name)) {
        // The available tool set may have changed with the mode; tell the client.
        try { await server.sendToolListChanged(); } catch { /* stateless HTTP has no push channel */ }
      }
      const rawText = typeof result.text === 'string' ? result.text : String(result.text);
      // output_read already returns bounded slices; budgeting it again would
      // store slices of slices and waste a round trip.
      const budgeted = name === 'output_read'
        ? { text: rawText, truncated: false, resultId: null, originalChars: rawText.length, deliveredChars: rawText.length }
        : applyOutputBudget(rawText, name);
      // structuredContent duplicates the text payload for several tools, so
      // cap it too; otherwise it bypasses the output budget completely.
      const structuredCap = OUTPUT_BUDGET_CHARS ? Math.min(8000, OUTPUT_BUDGET_CHARS) : 8000;
      const structured = (!result.isError && result.structuredContent !== undefined)
        ? budgetStructuredContent(result.structuredContent, structuredCap)
        : null;
      const structuredChars = structured ? structured.chars : 0;
      const structuredOriginalChars = (!result.isError && result.structuredContent !== undefined)
        ? (() => { try { return JSON.stringify(result.structuredContent).length; } catch { return 0; } })()
        : 0;
      recordToolCall({
        ...telemetryBase,
        durationMs: Date.now() - startedAt,
        isError: Boolean(result.isError),
        resultChars: budgeted.originalChars + structuredOriginalChars,
        deliveredChars: budgeted.deliveredChars + structuredChars,
        truncated: budgeted.truncated || Boolean(structured?.truncated),
        ...(budgeted.resultId ? { resultId: budgeted.resultId } : {}),
      });
      const response = {
        content: [{ type: 'text', text: budgeted.text }],
        isError: Boolean(result.isError),
      };
      // Only attach structuredContent on success so SDK outputSchema validation never rejects errors.
      if (!response.isError && structured) {
        response.structuredContent = structured.value;
      }
      return response;
    } catch (err) {
      progress.stop();
      const errorText = `[${name}] ERROR: ${err && err.message ? err.message : String(err)}`;
      recordToolCall({
        ...telemetryBase,
        durationMs: Date.now() - startedAt,
        isError: true,
        errorKind: err && err.name ? String(err.name) : 'Error',
        resultChars: errorText.length,
        deliveredChars: errorText.length,
        truncated: false,
      });
      return {
        content: [{ type: 'text', text: errorText }],
        isError: true,
      };
    }
  });

  return server;
}

async function startStdio() {
  // stdout is reserved for JSON-RPC frames; all diagnostics go to stderr.
  // stdio transport is local-only (spawned by a trusted local client) and has no HTTP OAuth layer.
  const transport = new StdioServerTransport();
  const server = buildServer();
  await server.connect(transport);
  console.error(`[${SERVER_NAME}] stdio transport ready`);
}

function startHttp() {
  const app = express();
  app.disable('x-powered-by');
  // Trust X-Forwarded-Proto/Host when running behind an HTTPS tunnel (needed for correct OAuth issuer URLs).
  app.set('trust proxy', true);

  // CORS for browser-based MCP/OAuth clients (the server still requires OAuth bearer tokens on /mcp).
  app.use((req, res, next) => {
    res.set('Access-Control-Allow-Origin', '*');
    res.set('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID');
    res.set('Access-Control-Expose-Headers', 'WWW-Authenticate, Mcp-Session-Id');
    if (req.method === 'OPTIONS') return res.status(204).end();
    return next();
  });

  app.use(express.json({ limit: '4mb' }));

  app.get('/health', (_req, res) => {
    reloadWorkspaceSettings();
    res.json({
      ok: true,
      name: SERVER_NAME,
      version: SERVER_VERSION,
      transport: 'streamable-http',
      auth: 'oauth2.1',
      bearerAuth: Boolean(BEARER_TOKEN),
      scopes: OAUTH_SCOPES,
      mode: MCP_MODE,
      outputBudgetChars: OUTPUT_BUDGET_CHARS,
      telemetry: TELEMETRY_ENABLED,
      telegram: telegramStatus(),
    });
  });

  // Public icon assets (SVG, PNG, favicon.ico).
  registerIconRoutes(app);

  // Settings page for workspace folders and authorization modes.
  registerSettingsRoutes(app);

  // OAuth 2.1 authorization server endpoints + discovery metadata.
  registerOAuthRoutes(app);

  // Streamable HTTP MCP endpoint, protected by OAuth 2.1 access tokens.
  app.post(MCP_PATH, requireOAuth, async (req, res) => {
    let server;
    let transport;
    try {
      server = buildServer({ iconBaseUrl: DEFAULT_PUBLIC_URL });
      transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error(`[${SERVER_NAME}] HTTP MCP error:`, err);
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
      }
    } finally {
      res.on('close', () => {
        try { transport?.close(); } catch { /* ignore */ }
        try { server?.close(); } catch { /* ignore */ }
      });
    }
  });

  // Telegram-only MCP endpoint: same OAuth/Bearer auth, telegram tools only.
  app.post('/telegram', requireOAuth, async (req, res) => {
    let server;
    let transport;
    try {
      server = buildServer({ iconBaseUrl: DEFAULT_PUBLIC_URL, toolset: 'telegram' });
      transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error(`[${SERVER_NAME}] HTTP telegram MCP error:`, err);
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
      }
    } finally {
      res.on('close', () => {
        try { transport?.close(); } catch { /* ignore */ }
        try { server?.close(); } catch { /* ignore */ }
      });
    }
  });
  app.get('/telegram', requireOAuth, (_req, res) => res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed (stateless server; use POST to /telegram).' }, id: null }));
  app.delete('/telegram', requireOAuth, (_req, res) => res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed (stateless server; use POST to /telegram).' }, id: null }));

  // Stateless Streamable HTTP: no server-initiated SSE stream and no sessions to delete.
  const methodNotAllowed = (_req, res) => {
    res.status(405).set('Allow', 'POST').json({
      jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed (stateless server; use POST to ' + MCP_PATH + ').' }, id: null,
    });
  };
  app.get(MCP_PATH, requireOAuth, methodNotAllowed);
  app.delete(MCP_PATH, requireOAuth, methodNotAllowed);

  // Malformed JSON / oversized bodies are client errors; everything else is an internal error.
  app.use((err, _req, res, next) => {
    if (res.headersSent) return next(err);
    const bodyStatus = err?.status;
    if (bodyStatus === 400 || bodyStatus === 413) {
      return res.status(bodyStatus).json({
        jsonrpc: '2.0',
        error: { code: -32700, message: 'Invalid request body: ' + (err?.message || 'parse error') },
        id: null,
      });
    }
    console.error(`[${SERVER_NAME}] request error:`, err);
    return res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
  });

  const server = app.listen(PORT, HOST, () => {
    console.error(`[${SERVER_NAME}] v${SERVER_VERSION} OAuth 2.1 protected MCP endpoint: ${DEFAULT_PUBLIC_URL}${MCP_PATH}`);
    console.error(`[${SERVER_NAME}] Health: http://${HOST}:${PORT}/health`);
    console.error(`[${SERVER_NAME}] OAuth discovery: ${DEFAULT_PUBLIC_URL}/.well-known/oauth-protected-resource`);
    console.error(`[${SERVER_NAME}] OAuth AS metadata: ${DEFAULT_PUBLIC_URL}/.well-known/oauth-authorization-server`);
    console.error(`[${SERVER_NAME}] OAuth endpoints: authorize=${DEFAULT_PUBLIC_URL}/oauth/authorize token=${DEFAULT_PUBLIC_URL}/oauth/token register=${DEFAULT_PUBLIC_URL}/register`);
    console.error(`[${SERVER_NAME}] OAuth store: ${OAUTH_STORE_FILE} (tokens are stored hashed)`);
    console.error(`[${SERVER_NAME}] Static Bearer token auth: ${BEARER_TOKEN ? 'enabled (same mcp:tools scope & workspace modes apply)' : 'disabled (OAuth 2.1 only)'}`);
    try {
      const prov = ensureProvisionedClient();
      console.error(`[${SERVER_NAME}] OAuth client config: ${OAUTH_CONFIG_FILE} (client_id=${prov.clientId}; edit this file to adjust Client ID/Secret)`);
      console.error(`[${SERVER_NAME}] Access token TTL: ${OAUTH_ACCESS_TOKEN_TTL_SEC}s. Get a token: node src/oauth-cli.js token (cache: ${OAUTH_TOKEN_CACHE_FILE})`);
    } catch (err) {
      console.error(`[${SERVER_NAME}] WARNING: could not sync OAuth client config: ${err?.message || err}`);
    }
  });
  server.on('error', (err) => {
    console.error(`[${SERVER_NAME}] listen error: ${err.message}`);
    process.exit(1);
  });
  return server;
}

function usage() {
  console.error([
    `Usage: node src/server.js [--http | --stdio | --help]`,
    `  --http         Start OAuth 2.1 protected Streamable HTTP MCP endpoint (default) on ${HOST}:${PORT}${MCP_PATH}`,
    `  --stdio        Start MCP over stdio (for local MCP clients that spawn this process; no HTTP auth)`,
    `OAuth CLI: node src/oauth-cli.js provision [--force] | token`,
    `OAuth client config file: config/oauth/config.json (env GCM_OAUTH_CONFIG overrides path)`,
    `Environment: GCM_PORT, GCM_HOST, GCM_PUBLIC_URL, GCM_BEARER_TOKEN, GCM_OAUTH_ACCESS_TTL, GCM_OAUTH_REFRESH_TTL, GCM_OAUTH_DISABLE_DCR=1,`,
    `             GCM_OAUTH_STORE, GCM_OAUTH_TOKEN_CACHE, GCM_DEFAULT_CWD, GCM_ALLOWED_ROOTS, GCM_WORKSPACE_ROOTS, GCM_MODE,`,
    `             GCM_PWSH, GCM_GIT_BASH, GCM_WSL, GCM_WSL_DISTRO, GCM_AGY, GCM_DSH_EXE, GCM_DSH_CLI,`,
    `             GCM_OUTPUT_BUDGET_CHARS (per-call delivered text budget, default 24000, 0 disables),`,
    `             GCM_TELEMETRY=0 disables metadata-only tool-call telemetry, GCM_TELEMETRY_LOG overrides its path`,
  ].join('\n'));
}

const argv = process.argv.slice(2);
if (argv.includes('--help') || argv.includes('-h')) {
  usage();
  process.exit(0);
}
if (argv.includes('--stdio')) {
  startStdio().catch((err) => {
    console.error(`[${SERVER_NAME}] fatal: ${err?.stack || err}`);
    process.exit(1);
  });
} else if (argv.includes('--http') || argv.length === 0) {
  startHttp();
} else {
  usage();
  process.exit(2);
}
