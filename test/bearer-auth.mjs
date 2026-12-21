// Tests for optional static Bearer token authentication on /mcp alongside OAuth 2.1.
// Self-contained: spawns isolated servers with temporary config/store in the OS temp directory.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { buildChildEnv, redactSecrets } from '../src/runner.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-bearer-'));
process.on('exit', () => {
  try { fs.rmSync(WORK_DIR, { recursive: true, force: true }); } catch { /* best effort */ }
});

let checks = 0;
function ok(cond, msg) {
  assert.ok(cond, msg);
  checks += 1;
  console.log('  ok - ' + msg);
}

const STRIP_ENV = [
  'GCM_PORT', 'GCM_HOST', 'GCM_PUBLIC_URL', 'GCM_MCP_PATH', 'GCM_OAUTH_CONFIG', 'GCM_OAUTH_STORE',
  'GCM_OAUTH_TOKEN_CACHE', 'GCM_OAUTH_CREDENTIALS', 'GCM_OAUTH_ACCESS_TTL', 'GCM_OAUTH_REFRESH_TTL',
  'GCM_OAUTH_DISABLE_DCR', 'GCM_APPROVAL_PASSWORD', 'GCM_BEARER_TOKEN', 'GCM_MAX_OUTPUT_CHARS',
  'GCM_MAX_TIMEOUT_SEC', 'GCM_DEFAULT_CWD', 'GCM_ALLOWED_ROOTS', 'GCM_WSL_DISTRO', 'GCM_PWSH',
  'GCM_GIT_BASH', 'GCM_WSL', 'GCM_AGY', 'GCM_DSH_EXE', 'GCM_DSH_CLI',
];

const FORBIDDEN_SCHEMA_KEYS = new Set(['$schema', 'additionalProperties', '$defs', 'const', '$ref']);

function findForbiddenKeys(obj, prefix = '') {
  const found = [];
  if (!obj || typeof obj !== 'object') return found;
  if (Array.isArray(obj)) {
    obj.forEach((item, i) => found.push(...findForbiddenKeys(item, `${prefix}[${i}]`)));
    return found;
  }
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k;
    if (FORBIDDEN_SCHEMA_KEYS.has(k)) found.push(p);
    found.push(...findForbiddenKeys(v, p));
  }
  return found;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function makeBaseEnv(dir, port, extraEnv = {}) {
  const configFile = path.join(dir, 'config.json');
  const storeFile = path.join(dir, 'oauth-store.json');
  const env = { ...process.env };
  for (const k of STRIP_ENV) delete env[k];
  Object.assign(env, {
    GCM_PORT: String(port),
    GCM_OAUTH_CONFIG: configFile,
    GCM_OAUTH_STORE: storeFile,
    GCM_OAUTH_TOKEN_CACHE: path.join(dir, 'oauth-token.json'),
    GCM_OAUTH_CREDENTIALS: path.join(dir, 'legacy-none.json'),
    GCM_MAX_TIMEOUT_SEC: '60',
    GCM_MODE: 'allow-all',
    GCM_TOOL_PROFILE: 'full',
    ...extraEnv,
  });
  return { env, configFile, storeFile };
}

function writeConfig(configFile, overrides = {}) {
  fs.writeFileSync(configFile, JSON.stringify({
    clientId: '',
    clientSecret: '',
    clientName: 'Bearer Test Client',
    scope: 'mcp:tools',
    publicUrl: '',
    accessTokenTtlSec: 3600,
    refreshTokenTtlSec: 2592000,
    dcrEnabled: true,
    approvalPassword: '',
    bearerToken: '',
    ...overrides,
  }, null, 2));
}

async function startServer(dir, { configOverrides = {}, extraEnv = {} } = {}) {
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const { env, configFile, storeFile } = makeBaseEnv(dir, port, extraEnv);
  writeConfig(configFile, configOverrides);

  const proc = spawn(process.execPath, ['src/server.js', '--http'], {
    cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  proc.stdout.on('data', (d) => { logs += d; });
  proc.stderr.on('data', (d) => { logs += d; });

  for (let i = 0; i < 150; i += 1) {
    if (proc.exitCode !== null) throw new Error(`server exited early (${proc.exitCode}):\n${logs}`);
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch { /* wait */ }
    await new Promise((r) => setTimeout(r, 100));
    if (i === 149) throw new Error(`server not ready:\n${logs}`);
  }
  const stop = async () => {
    if (proc.exitCode !== null) return;
    const exited = new Promise((r) => proc.once('exit', r));
    proc.kill();
    await Promise.race([exited, new Promise((r) => setTimeout(r, 3000))]);
  };
  return { base, env, configFile, storeFile, getLogs: () => logs, stop };
}

function expectStartFailure(dir, { configOverrides = {}, extraEnv = {} } = {}) {
  return new Promise(async (resolve) => {
    const port = await freePort();
    const { env, configFile } = makeBaseEnv(dir, port, extraEnv);
    writeConfig(configFile, configOverrides);
    const proc = spawn(process.execPath, ['src/server.js', '--http'], {
      cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    proc.stdout.on('data', (d) => { output += d; });
    proc.stderr.on('data', (d) => { output += d; });
    const timer = setTimeout(() => {
      proc.kill();
      resolve({ exitCode: null, output });
    }, 5000);
    proc.once('exit', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, output });
    });
  });
}

async function mcpPost(url, body, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    const dataLine = text.split('\n').find((l) => l.startsWith('data: '));
    if (dataLine) {
      try { json = JSON.parse(dataLine.slice(6)); } catch { /* ignore */ }
    }
  }
  return { res, status: res.status, text, json };
}

async function getOAuthToken(base, configFile) {
  const cfg = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    scope: 'mcp:tools',
  });
  const res = await fetch(`${base}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  const data = await res.json();
  assert.equal(res.status, 200, 'OAuth client_credentials should succeed');
  return data.access_token;
}

const INIT_REQ = {
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'bearer-test', version: '1.0.0' },
  },
};
const LIST_TOOLS_REQ = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };

async function run() {
  console.log('1) Unset token preserves existing OAuth-only behavior');
  {
    const dir = path.join(WORK_DIR, 'unset');
    fs.mkdirSync(dir, { recursive: true });
    const srv = await startServer(dir);
    try {
      const health = await (await fetch(`${srv.base}/health`)).json();
      ok(health.auth === 'oauth2.1' && health.bearerAuth === false, 'health reports oauth2.1 and bearerAuth=false');
      const noAuth = await mcpPost(`${srv.base}/mcp`, INIT_REQ);
      ok(noAuth.status === 401 && /Bearer\s+resource_metadata=/.test(noAuth.res.headers.get('www-authenticate') || ''), 'missing auth -> 401 with WWW-Authenticate');
      const oauthToken = await getOAuthToken(srv.base, srv.configFile);
      const initOk = await mcpPost(`${srv.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${oauthToken}` });
      ok(initOk.status === 200 && initOk.json?.result?.serverInfo?.name === 'gemini-computer-mcp', 'OAuth initialize works when bearerToken unset');
    } finally {
      await srv.stop();
    }
  }

  console.log('2) Configured env GCM_BEARER_TOKEN: initialize, tools/list, schema, 401, OAuth, query rejection, no leaks');
  {
    const dir = path.join(WORK_DIR, 'env-set');
    fs.mkdirSync(dir, { recursive: true });
    const token = `gcm_bt_${crypto.randomBytes(24).toString('base64url')}`;
    const nearMiss = token.slice(0, -1) + (token.endsWith('A') ? 'B' : 'A');
    const srv = await startServer(dir, { extraEnv: { GCM_BEARER_TOKEN: token } });
    try {
      const healthRes = await fetch(`${srv.base}/health`);
      const healthText = await healthRes.text();
      const health = JSON.parse(healthText);
      ok(health.auth === 'oauth2.1' && health.bearerAuth === true, 'health reports bearerAuth=true');
      ok(!healthText.includes(token), 'health does not leak token');

      const initRes = await mcpPost(`${srv.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${token}` });
      ok(initRes.status === 200 && initRes.json?.result?.serverInfo?.name === 'gemini-computer-mcp', 'valid Bearer token passes initialize');

      const listRes = await mcpPost(`${srv.base}/mcp`, LIST_TOOLS_REQ, { Authorization: `Bearer ${token}` });
      const tools = listRes.json?.result?.tools || [];
      ok(listRes.status === 200 && tools.length === 49, `valid Bearer token passes tools/list (${tools.length} tools)`);
      const badSchemaKeys = tools.flatMap((t) => [
        ...findForbiddenKeys(t.inputSchema, `${t.name}.inputSchema`),
        ...findForbiddenKeys(t.outputSchema, `${t.name}.outputSchema`),
      ]);
      ok(badSchemaKeys.length === 0, `no forbidden schema keys in 49 tools (found: ${badSchemaKeys.join(', ')})`);

      // Missing auth
      const missing = await mcpPost(`${srv.base}/mcp`, INIT_REQ);
      ok(missing.status === 401 && /Bearer\s+resource_metadata=/.test(missing.res.headers.get('www-authenticate') || ''), 'missing token -> 401 with WWW-Authenticate');

      // Invalid / near-miss token (same length, 1 char off)
      const invalid = await mcpPost(`${srv.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${nearMiss}` });
      const wwwAuth = invalid.res.headers.get('www-authenticate') || '';
      ok(invalid.status === 401 && /invalid_token/.test(wwwAuth) && !invalid.text.includes(token) && !invalid.text.includes(nearMiss) && !/close|prefix|mismatch|static/i.test(invalid.text), 'near-miss token -> generic 401 invalid_token without leaking closeness');

      // Query-string tokens rejected even when header is valid
      for (const param of ['access_token', 'token', 'bearer', 'api_key']) {
        const qRes = await mcpPost(`${srv.base}/mcp?${param}=${encodeURIComponent(token)}`, INIT_REQ, { Authorization: `Bearer ${token}` });
        ok(qRes.status === 401 && !qRes.text.includes(token) && /query string/i.test(qRes.text), `query-string ?${param}= rejected with 401`);
      }

      // OAuth path still works
      const oauthToken = await getOAuthToken(srv.base, srv.configFile);
      const oauthInit = await mcpPost(`${srv.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${oauthToken}` });
      ok(oauthInit.status === 200 && oauthInit.json?.result?.serverInfo?.name === 'gemini-computer-mcp', 'OAuth path still works with static Bearer token enabled');

      // Settings page masks Bearer token (loopback allowed when no approvalPassword)
      const settingsRes = await fetch(`${srv.base}/settings`);
      const settingsHtml = await settingsRes.text();
      ok(settingsRes.status === 200 && !settingsHtml.includes(token) && settingsHtml.includes('********'), 'settings page masks Bearer token');

      // Server logs never contain token
      ok(!srv.getLogs().includes(token), 'server stdout/stderr logs do not contain token');
    } finally {
      await srv.stop();
    }
  }

  console.log('3) Secret redaction & child env stripping');
  {
    const token = `gcm_bt_${crypto.randomBytes(24).toString('base64url')}`;
    const prev = process.env.GCM_BEARER_TOKEN;
    process.env.GCM_BEARER_TOKEN = token;
    try {
      const childEnv = buildChildEnv();
      ok(childEnv.GCM_BEARER_TOKEN === undefined, 'GCM_BEARER_TOKEN is stripped from child process env');
    } finally {
      if (prev === undefined) delete process.env.GCM_BEARER_TOKEN;
      else process.env.GCM_BEARER_TOKEN = prev;
    }
    const sample = redactSecrets(`Authorization: Bearer ${token}; GCM_BEARER_TOKEN=${token}; bearerToken="${token}"`);
    ok(!sample.includes(token) && sample.includes('[REDACTED]'), 'redactSecrets masks Bearer token in all formats');
  }

  console.log('4) Empty, whitespace, and too-short token handling');
  {
    // Empty env disables static auth even if config has one
    const dirEmpty = path.join(WORK_DIR, 'empty-override');
    fs.mkdirSync(dirEmpty, { recursive: true });
    const cfgToken = `gcm_bt_${crypto.randomBytes(24).toString('base64url')}`;
    const srvEmpty = await startServer(dirEmpty, {
      configOverrides: { bearerToken: cfgToken },
      extraEnv: { GCM_BEARER_TOKEN: '' },
    });
    try {
      const health = await (await fetch(`${srvEmpty.base}/health`)).json();
      ok(health.bearerAuth === false, 'GCM_BEARER_TOKEN="" disables config bearerToken');
      const res = await mcpPost(`${srvEmpty.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${cfgToken}` });
      ok(res.status === 401, 'disabled token rejected with 401');
    } finally {
      await srvEmpty.stop();
    }

    // Too-short env token fails startup without leaking value
    const dirShort = path.join(WORK_DIR, 'short-env');
    fs.mkdirSync(dirShort, { recursive: true });
    const shortSecret = 'too-short-secret-value';
    const failShort = await expectStartFailure(dirShort, { extraEnv: { GCM_BEARER_TOKEN: shortSecret } });
    ok(failShort.exitCode !== 0 && !failShort.output.includes(shortSecret) && /32-512/.test(failShort.output), 'too-short GCM_BEARER_TOKEN fails startup without leaking value');

    // Whitespace-only env token fails startup
    const dirWs = path.join(WORK_DIR, 'ws-env');
    fs.mkdirSync(dirWs, { recursive: true });
    const failWs = await expectStartFailure(dirWs, { extraEnv: { GCM_BEARER_TOKEN: '   ' } });
    ok(failWs.exitCode !== 0 && /GCM_BEARER_TOKEN/.test(failWs.output), 'whitespace-only GCM_BEARER_TOKEN fails startup');

    // Too-short config bearerToken fails startup without leaking value
    const dirCfgShort = path.join(WORK_DIR, 'short-cfg');
    fs.mkdirSync(dirCfgShort, { recursive: true });
    const failCfg = await expectStartFailure(dirCfgShort, { configOverrides: { bearerToken: shortSecret } });
    ok(failCfg.exitCode !== 0 && !failCfg.output.includes(shortSecret) && /bearerToken/.test(failCfg.output), 'too-short config bearerToken fails startup without leaking value');

    // Valid config bearerToken works when env is unset
    const dirCfgOk = path.join(WORK_DIR, 'ok-cfg');
    fs.mkdirSync(dirCfgOk, { recursive: true });
    const srvCfg = await startServer(dirCfgOk, { configOverrides: { bearerToken: cfgToken } });
    try {
      const initOk = await mcpPost(`${srvCfg.base}/mcp`, INIT_REQ, { Authorization: `Bearer ${cfgToken}` });
      ok(initOk.status === 200 && initOk.json?.result?.serverInfo?.name === 'gemini-computer-mcp', 'valid config bearerToken passes initialize');
    } finally {
      await srvCfg.stop();
    }
  }

  console.log(`\nALL ${checks} BEARER AUTH CHECKS PASSED`);
}

run().catch((err) => {
  console.error('BEARER AUTH TEST FAILED:', err);
  process.exit(1);
});
