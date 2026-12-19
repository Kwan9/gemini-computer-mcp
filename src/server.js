#!/usr/bin/env node
import express from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import {
  SERVER_NAME, SERVER_VERSION, HOST, PORT, MCP_PATH, DEFAULT_PUBLIC_URL,
  OAUTH_CONFIG_FILE, OAUTH_TOKEN_CACHE_FILE, OAUTH_STORE_FILE, OAUTH_ACCESS_TOKEN_TTL_SEC, OAUTH_SCOPES, MCP_MODE,
  reloadWorkspaceSettings,
} from './config.js';
import { listTools, findTool } from './tools.js';
import { registerOAuthRoutes, requireOAuth } from './oauth.js';
import { registerSettingsRoutes } from './settings.js';
import { ensureProvisionedClient } from './oauth-store.js';

function instructions() {
  return [
    'This server exposes the local Windows machine of the user.',
    'Tools: pwsh (PowerShell 7 only), git_bash (Git for Windows MSYS2 bash), wsl (Linux bash inside WSL, default WSL distribution), run_command (shell selector), agy (Antigravity CLI print mode), dsh (DeepSeek Harness headless), job_start/job_status/job_output/job_kill (background jobs), workspace_roots/workspace_list/workspace_read/workspace_search/workspace_glob (browse/search configured code folders), workspace_write/workspace_patch (safe UTF-8 file edits in edit/allow-all mode), workspace_set_mode/workspace_add/workspace_remove (change workspace folders and authorization mode live), environment_info.',
    'When the user refers to a project/code folder, call workspace_roots first, then workspace_list/workspace_glob/workspace_search/workspace_read (and workspace_write/workspace_patch when editing in edit/allow-all mode) with paths relative to that root instead of shell commands.',
    `Authorization mode is unified per workspace (global default: ${MCP_MODE}): read-only = browse only, edit = shell tools with cwd inside that workspace, allow-all = also agy/dsh. Do not ask per-tool approval inside the granted mode; still confirm destructive operations with the user.`,
    'If a needed tool is missing because the mode is too low, or the user asks to switch mode or add/remove a workspace folder, use workspace_set_mode/workspace_add/workspace_remove. They apply immediately without a restart, but only call them when the user explicitly asked for that change and approved it (confirm=true); never raise your own mode on your own initiative.',
    'Prefer pwsh for Windows files/processes, git_bash for Unix-style text tools on Windows, wsl for Linux-only tooling.',
    'Always inspect exit_code, stdout and stderr. Commands are real and can modify or delete data, so keep destructive actions intentional and explain them.',
    'Keep individual calls short when connected through a web chat because remote RPC timeouts can be near 60 seconds; use job_start/job_status/job_output/job_kill for long-running tasks.',
  ].join(' ');
}

const WORKSPACE_ADMIN_TOOLS = new Set(['workspace_set_mode', 'workspace_add', 'workspace_remove']);

function buildServer() {
  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    { capabilities: { tools: { listChanged: true } }, instructions: instructions() },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    // Pick up mode/workspace changes (admin tools, settings page, config edits)
    // so the list always reflects the current authorization mode.
    reloadWorkspaceSettings();
    return {
      tools: listTools().map(({ name, title, description, inputSchema, annotations }) => ({
        name, title, description, inputSchema, annotations,
      })),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const { name, arguments: rawArgs } = request.params || {};
    reloadWorkspaceSettings();
    const tool = findTool(name);
    if (!tool) {
      throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
    }
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    try {
      const result = await tool.run(args, { signal: extra?.signal });
      if (!result.isError && WORKSPACE_ADMIN_TOOLS.has(name)) {
        // The available tool set may have changed with the mode; tell the client.
        try { await server.sendToolListChanged(); } catch { /* stateless HTTP has no push channel */ }
      }
      return {
        content: [{ type: 'text', text: typeof result.text === 'string' ? result.text : String(result.text) }],
        isError: Boolean(result.isError),
      };
    } catch (err) {
      return {
        content: [{ type: 'text', text: `[${name}] ERROR: ${err && err.message ? err.message : String(err)}` }],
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
      scopes: OAUTH_SCOPES,
      mode: MCP_MODE,
    });
  });

  // Settings page for workspace folders and authorization modes.
  registerSettingsRoutes(app);

  // OAuth 2.1 authorization server endpoints + discovery metadata.
  registerOAuthRoutes(app);

  // Streamable HTTP MCP endpoint, protected by OAuth 2.1 access tokens.
  app.post(MCP_PATH, requireOAuth, async (req, res) => {
    let server;
    let transport;
    try {
      server = buildServer();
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
    `Environment: GCM_PORT, GCM_HOST, GCM_PUBLIC_URL, GCM_OAUTH_ACCESS_TTL, GCM_OAUTH_REFRESH_TTL, GCM_OAUTH_DISABLE_DCR=1,`,
    `             GCM_OAUTH_STORE, GCM_OAUTH_TOKEN_CACHE, GCM_DEFAULT_CWD, GCM_ALLOWED_ROOTS, GCM_WORKSPACE_ROOTS, GCM_MODE,`,
    `             GCM_PWSH, GCM_GIT_BASH, GCM_WSL, GCM_WSL_DISTRO, GCM_AGY, GCM_DSH_EXE, GCM_DSH_CLI`,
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
