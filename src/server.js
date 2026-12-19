#!/usr/bin/env node
import express from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import {
  SERVER_NAME, SERVER_VERSION, HOST, PORT, MCP_PATH, DEFAULT_PUBLIC_URL,
  OAUTH_CONFIG_FILE, OAUTH_TOKEN_CACHE_FILE, OAUTH_STORE_FILE, OAUTH_ACCESS_TOKEN_TTL_SEC, OAUTH_SCOPES, MCP_MODE,
} from './config.js';
import { TOOLS, TOOL_INDEX } from './tools.js';
import { registerOAuthRoutes, requireOAuth } from './oauth.js';
import { registerSettingsRoutes } from './settings.js';
import { ensureProvisionedClient } from './oauth-store.js';

const INSTRUCTIONS = [
  'This server exposes the local Windows machine of the user.',
  'Tools: pwsh (PowerShell 7 only), git_bash (Git for Windows MSYS2 bash), wsl (Linux bash inside WSL, default WSL distribution), run_command (shell selector), agy (Antigravity CLI print mode), dsh (DeepSeek Harness headless), workspace_roots/workspace_list/workspace_read (browse configured code folders), environment_info.',
  'When the user refers to a project/code folder, call workspace_roots first, then workspace_list and workspace_read with paths relative to that root instead of shell commands.',
  `Authorization mode is unified per workspace (global default: ${MCP_MODE}): read-only = browse only, edit = shell tools with cwd inside that workspace, allow-all = also agy/dsh. Do not ask per-tool approval inside the granted mode; still confirm destructive operations with the user.`,
  'Prefer pwsh for Windows files/processes, git_bash for Unix-style text tools on Windows, wsl for Linux-only tooling.',
  'Always inspect exit_code, stdout and stderr. Commands are real and can modify or delete data, so keep destructive actions intentional and explain them.',
  'Keep individual calls short when connected through a web chat because remote RPC timeouts can be near 60 seconds.',
].join(' ');

function buildServer() {
  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    { capabilities: { tools: {} }, instructions: INSTRUCTIONS },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOLS.map(({ name, title, description, inputSchema, annotations }) => ({
      name, title, description, inputSchema, annotations,
    })),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: rawArgs } = request.params || {};
    const tool = TOOL_INDEX.get(name);
    if (!tool) {
      throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
    }
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    try {
      const result = await tool.run(args);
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
