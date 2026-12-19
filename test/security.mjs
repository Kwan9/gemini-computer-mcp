// Regression tests for the OAuth consent gate, token rotation, store corruption,
// and child-process environment. Self-contained: spawns isolated servers with a
// temporary config/store in the OS temp directory and random loopback ports.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const WORK_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-security-'));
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
  'GCM_OAUTH_DISABLE_DCR', 'GCM_APPROVAL_PASSWORD', 'GCM_MAX_OUTPUT_CHARS', 'GCM_MAX_TIMEOUT_SEC',
  'GCM_DEFAULT_CWD', 'GCM_ALLOWED_ROOTS', 'GCM_WSL_DISTRO', 'GCM_PWSH', 'GCM_GIT_BASH', 'GCM_WSL',
  'GCM_AGY', 'GCM_DSH_EXE', 'GCM_DSH_CLI',
];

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

function writeBaseConfig(dir, approvalPassword) {
  const configFile = path.join(dir, 'config.json');
  fs.writeFileSync(configFile, JSON.stringify({
    clientId: '', clientSecret: '', clientName: 'Security Test Client', scope: 'mcp:tools', publicUrl: '',
    accessTokenTtlSec: 3600, refreshTokenTtlSec: 2592000, dcrEnabled: true, approvalPassword,
  }, null, 2));
  return configFile;
}

async function startServer(dir, approvalPassword) {
  const configFile = writeBaseConfig(dir, approvalPassword);
  const storeFile = path.join(dir, 'oauth-store.json');
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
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
  });
  const proc = spawn(process.execPath, ['src/server.js', '--http'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  proc.stdout.on('data', (d) => { log += d; });
  proc.stderr.on('data', (d) => { log += d; });
  for (let i = 0; i < 150; i += 1) {
    if (proc.exitCode !== null) throw new Error(`server exited early (${proc.exitCode}):\n${log}`);
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch { /* not ready yet */ }
    await new Promise((r) => setTimeout(r, 100));
    if (i === 149) throw new Error(`server not ready:\n${log}`);
  }
  const stop = async () => {
    if (proc.exitCode !== null) return;
    const exited = new Promise((r) => proc.once('exit', r));
    proc.kill();
    await Promise.race([exited, new Promise((r) => setTimeout(r, 3000))]);
  };
  return { base, env, proc, stop, configFile, storeFile };
}

async function getJson(url, init) {
  const res = await fetch(url, init);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON */ }
  return { res, status: res.status, text, json };
}

function postForm(url, fields, headers = {}) {
  return getJson(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(fields).toString(),
  });
}

function sseResultText(body) {
  const line = body.split(/\r?\n/).find((l) => l.startsWith('data: '));
  if (line) {
    try {
      const msg = JSON.parse(line.slice(6));
      return msg?.result?.content?.[0]?.text ?? body;
    } catch { /* fall through */ }
  }
  try {
    return JSON.parse(body)?.result?.content?.[0]?.text ?? body;
  } catch {
    return body;
  }
}

async function mcpCall(server, token, name, args) {
  const r = await getJson(`${server.base}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json', accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  return { status: r.status, text: sseResultText(r.text), raw: r.text };
}

async function register(server, body) {
  return getJson(`${server.base}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
}

async function clientCredentialsToken(server, clientId, clientSecret) {
  return postForm(`${server.base}/oauth/token`, {
    grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret, scope: 'mcp:tools',
  });
}

const PASSWORD = 'correct-horse-battery-staple-2026';
const dirWithPassword = path.join(WORK_DIR, 'with-password');
const dirNoPassword = path.join(WORK_DIR, 'without-password');
fs.mkdirSync(dirWithPassword);
fs.mkdirSync(dirNoPassword);

let s1;
let s2;
try {
  // -------------------------------------------------------------------------------------------
  // 1) Consent password configured
  // -------------------------------------------------------------------------------------------
  s1 = await startServer(dirWithPassword, PASSWORD);

  const badGrants = [
    { name: 'client_credentials only', body: { client_name: 'x', redirect_uris: ['https://example.com/cb'], grant_types: ['client_credentials'], response_types: [], token_endpoint_auth_method: 'client_secret_basic' } },
    { name: 'mixed auth code + client_credentials', body: { client_name: 'x', redirect_uris: ['http://127.0.0.1:59999/cb'], grant_types: ['authorization_code', 'client_credentials'], response_types: ['code'], token_endpoint_auth_method: 'none' } },
  ];
  for (const g of badGrants) {
    const r = await register(s1, g.body);
    ok(r.status === 400 && r.json?.error === 'invalid_client_metadata',
      `DCR refuses ${g.name} (client_credentials is provisioned-client only)`);
  }

  const reg = await register(s1, {
    client_name: 'Security Test Public Client', redirect_uris: ['http://127.0.0.1:59999/callback'],
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
    token_endpoint_auth_method: 'none', scope: 'mcp:tools',
  });
  ok(reg.status === 201 && reg.json?.client_id, 'DCR still registers a PKCE public client');
  const clientId = reg.json.client_id;
  const verifier = crypto.randomBytes(48).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const qs = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:59999/callback',
    scope: 'mcp:tools', state: 'state-sec', code_challenge: challenge, code_challenge_method: 'S256',
  });
  const page = await fetch(`${s1.base}/oauth/authorize?${qs}`);
  const html = await page.text();
  ok(page.status === 200 && html.includes('name="approval_password"') && html.includes('type="password"'),
    'consent page asks for the server approval password');
  const inputs = Object.fromEntries([...html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1], m[2]]));
  ok(Boolean(inputs.request_id && inputs.csrf), 'consent form still carries request_id and csrf');

  const baseForm = { request_id: inputs.request_id, csrf: inputs.csrf, decision: 'approve' };
  const noPass = await postForm(`${s1.base}/oauth/authorize`, baseForm);
  ok(noPass.status === 403 && /access_denied/.test(noPass.text), 'approval without password is rejected (old self-approval bypass is closed)');
  const wrongPass = await postForm(`${s1.base}/oauth/authorize`, { ...baseForm, approval_password: 'wrong-password-12345678' });
  ok(wrongPass.status === 403 && /access_denied/.test(wrongPass.text), 'approval with a wrong password is rejected');

  const approve = await fetch(`${s1.base}/oauth/authorize`, {
    method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...baseForm, approval_password: PASSWORD }).toString(),
  });
  ok(approve.status === 302, 'approval with the correct password returns the redirect');
  const loc = new URL(approve.headers.get('location'));
  const code = loc.searchParams.get('code');
  ok(Boolean(code) && loc.searchParams.get('state') === 'state-sec', 'approved redirect carries code and state');
  const tokenRes = await postForm(`${s1.base}/oauth/token`, {
    grant_type: 'authorization_code', client_id: clientId, code, redirect_uri: 'http://127.0.0.1:59999/callback', code_verifier: verifier,
  });
  ok(tokenRes.status === 200 && Boolean(tokenRes.json?.access_token), 'authorization code exchanges for an access token after password approval');
  const codeToken = tokenRes.json.access_token;

  const envCall = await mcpCall(s1, codeToken, 'pwsh', {
    command: '"$env:PYTHONUTF8|$env:PYTHONIOENCODING|$env:LANG|$env:LC_ALL|$env:TERM|$env:NO_COLOR|$env:GIT_PAGER|$env:PAGER"',
  });
  ok(envCall.status === 200 && envCall.text.includes('1|utf-8|C.UTF-8|C.UTF-8|dumb|1|cat|cat'),
    'BASE_CHILD_ENV is applied to spawned child processes');

  // Credential rotation must invalidate every existing token of the old provisioned client.
  const cfg1 = JSON.parse(fs.readFileSync(s1.configFile, 'utf8'));
  const oldTokRes = await clientCredentialsToken(s1, cfg1.clientId, cfg1.clientSecret);
  ok(oldTokRes.status === 200 && oldTokRes.json?.access_token, 'provisioned client_credentials still works');
  const oldToken = oldTokRes.json.access_token;
  ok((await mcpCall(s1, oldToken, 'environment_info', {})).status === 200, 'existing provisioned access token works before rotation');

  const rot = spawnSync(process.execPath, ['src/oauth-cli.js', 'provision', '--force'], {
    cwd: ROOT, env: s1.env, encoding: 'utf8', windowsHide: true,
  });
  ok(rot.status === 0, 'oauth-cli provision --force succeeds');
  const cfg2 = JSON.parse(fs.readFileSync(s1.configFile, 'utf8'));
  ok(cfg2.clientId !== cfg1.clientId && cfg2.clientSecret !== cfg1.clientSecret, 'provision --force rotates both clientId and clientSecret');
  ok((await mcpCall(s1, oldToken, 'environment_info', {})).status === 401, 'access token issued to the rotated-away client is revoked immediately');
  ok((await clientCredentialsToken(s1, cfg1.clientId, cfg1.clientSecret)).status === 401, 'old client credentials are rejected after rotation');
  const newTokRes = await clientCredentialsToken(s1, cfg2.clientId, cfg2.clientSecret);
  ok(newTokRes.status === 200 && newTokRes.json?.access_token, 'new client credentials obtain a fresh token');
  let newToken = newTokRes.json.access_token;
  ok((await mcpCall(s1, newToken, 'environment_info', {})).status === 200, 'new token works after rotation');

  // revoke-all invalidates every token without touching client registrations.
  const revokeAll = spawnSync(process.execPath, ['src/oauth-cli.js', 'revoke-all'], {
    cwd: ROOT, env: s1.env, encoding: 'utf8', windowsHide: true,
  });
  ok(revokeAll.status === 0, 'oauth-cli revoke-all succeeds');
  ok((await mcpCall(s1, newToken, 'environment_info', {})).status === 401, 'revoke-all invalidates existing access tokens');
  const freshTokRes = await clientCredentialsToken(s1, cfg2.clientId, cfg2.clientSecret);
  ok(freshTokRes.status === 200 && Boolean(freshTokRes.json?.access_token), 'fresh token can be issued after revoke-all');
  newToken = freshTokRes.json.access_token;
  ok((await mcpCall(s1, newToken, 'environment_info', {})).status === 200, 'fresh token works after revoke-all');

  // A corrupt store must fail closed (500) and must never be silently replaced.
  const corrupt = '{ this is not valid json';
  fs.writeFileSync(s1.storeFile, corrupt);
  const brokenMcp = await mcpCall(s1, newToken, 'environment_info', {});
  ok(brokenMcp.status === 500 && brokenMcp.raw.includes('Internal server error'), 'corrupt OAuth store returns a clean 500 instead of wiping data');
  ok(fs.readFileSync(s1.storeFile, 'utf8') === corrupt, 'corrupt OAuth store file is left untouched');
  const brokenToken = await clientCredentialsToken(s1, cfg2.clientId, cfg2.clientSecret);
  ok(brokenToken.status === 500 && brokenToken.json?.error?.code === -32603, 'token endpoint also fails closed on a corrupt store');
  await s1.stop();
  s1 = null;

  // -------------------------------------------------------------------------------------------
  // 2) No approval password configured: Authorization Code consent is disabled by default
  // -------------------------------------------------------------------------------------------
  s2 = await startServer(dirNoPassword, '');
  const reg2 = await register(s2, {
    client_name: 'No-password Public Client', redirect_uris: ['http://127.0.0.1:59999/callback'],
    grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none', scope: 'mcp:tools',
  });
  ok(reg2.status === 201, 'DCR is still allowed (consent gate is separate)');
  const v2 = crypto.randomBytes(48).toString('base64url');
  const c2 = crypto.createHash('sha256').update(v2).digest('base64url');
  const qs2 = new URLSearchParams({
    response_type: 'code', client_id: reg2.json.client_id, redirect_uri: 'http://127.0.0.1:59999/callback',
    scope: 'mcp:tools', code_challenge: c2, code_challenge_method: 'S256',
  });
  const noPwPage = await fetch(`${s2.base}/oauth/authorize?${qs2}`, { redirect: 'manual' });
  const noPwHtml = await noPwPage.text();
  ok(noPwPage.status === 403 && /browser consent is disabled/.test(noPwHtml),
    'without approvalPassword, browser authorization fails closed with an explanatory error');
  ok(!noPwHtml.includes('approval_password'), 'no consent form is rendered when consent is disabled');

  const cfgNoPw = JSON.parse(fs.readFileSync(s2.configFile, 'utf8'));
  const cliTok = await clientCredentialsToken(s2, cfgNoPw.clientId, cfgNoPw.clientSecret);
  ok(cliTok.status === 200 && Boolean(cliTok.json?.access_token), 'local provisioned CLI client still works without an approval password');
  await s2.stop();
  s2 = null;

  console.log(`\nSECURITY REGRESSION TEST PASSED (${checks} checks)`);
} catch (err) {
  if (s1) await s1.stop();
  if (s2) await s2.stop();
  throw err;
}
