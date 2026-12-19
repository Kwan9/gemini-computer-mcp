// End-to-end OAuth 2.1 protocol test (no external test framework).
// Requires: node src/server.js --http running on BASE (default http://127.0.0.1:7391)
// and an approvalPassword configured in config/oauth/config.json (or GCM_APPROVAL_PASSWORD)
// for the browser-consent flows. For a self-contained isolated run use test/security.mjs.
import fs from 'node:fs';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ensureOAuthConfig, DEFAULT_PUBLIC_URL, OAUTH_APPROVAL_PASSWORD } from '../src/config.js';

const BASE = (process.env.GCM_URL_BASE || DEFAULT_PUBLIC_URL).replace(/\/+$/, '');
const MCP = `${BASE}/mcp`;
const REDIRECT = 'http://127.0.0.1:59999/callback';
// Client ID/Secret come from config/oauth/config.json (never tracked; values are not in README).
const creds = ensureOAuthConfig();
let passed = 0;

function ok(cond, message) {
  assert.ok(cond, message);
  passed += 1;
  console.log('  ok - ' + message);
}

async function getJson(url, init) {
  const res = await fetch(url, init);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON */ }
  return { res, status: res.status, text, json };
}

async function postForm(url, fields, headers = {}) {
  return getJson(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...headers },
    body: new URLSearchParams(fields).toString(),
  });
}

async function mcpClient(token) {
  const transport = new StreamableHTTPClientTransport(new URL(MCP), {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const client = new Client({ name: 'gcm-oauth-smoke', version: '0.1.0' });
  await client.connect(transport);
  return client;
}

async function authorizeFlow(clientId, { scope = 'mcp:tools', state = 'state-abc' } = {}) {
  const verifier = crypto.randomBytes(48).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const qs = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, scope, state,
    code_challenge: challenge, code_challenge_method: 'S256', resource: MCP,
  });
  const page = await fetch(`${BASE}/oauth/authorize?${qs}`, { redirect: 'manual' });
  const html = await page.text();
  ok(page.status === 200 && html.includes('Approve'), 'consent page rendered (200)');
  const inputs = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) inputs[m[1]] = m[2];
  ok(Boolean(inputs.request_id && inputs.csrf), 'consent form has request_id + csrf hidden fields');
  return { verifier, challenge, state, inputs };
}

async function approve({ inputs }) {
  const res = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      request_id: inputs.request_id, csrf: inputs.csrf, approval_password: OAUTH_APPROVAL_PASSWORD, decision: 'approve',
    }).toString(),
  });
  ok(res.status === 302, 'approve POST returns 302 redirect');
  const loc = new URL(res.headers.get('location'));
  return loc;
}

console.log(`OAuth smoke against ${BASE}`);
if (!OAUTH_APPROVAL_PASSWORD) {
  console.error('oauth:smoke needs approvalPassword (>= 12 chars) in config/oauth/config.json or GCM_APPROVAL_PASSWORD for the consent flows.');
  process.exit(1);
}

// ---------------------------------------------------------------------------------------------
// 1. Discovery metadata
// ---------------------------------------------------------------------------------------------
{
  const pr = await getJson(`${BASE}/.well-known/oauth-protected-resource`);
  ok(pr.status === 200 && pr.json.resource === MCP, 'protected-resource metadata: resource === <base>/mcp');
  ok(Array.isArray(pr.json.authorization_servers) && pr.json.authorization_servers.includes(BASE), 'protected-resource metadata: authorization_servers includes this issuer');
  ok(pr.json.scopes_supported.includes('mcp:tools') && pr.json.bearer_methods_supported.includes('header'), 'protected-resource metadata: scopes + bearer header method');
  const prPath = await getJson(`${BASE}/.well-known/oauth-protected-resource/mcp`);
  ok(prPath.status === 200 && prPath.json.resource === MCP, 'path-specific protected-resource metadata works');

  const as = await getJson(`${BASE}/.well-known/oauth-authorization-server`);
  ok(as.status === 200 && as.json.issuer === BASE, 'authorization-server metadata: issuer');
  ok(as.json.authorization_endpoint === `${BASE}/oauth/authorize` && as.json.token_endpoint === `${BASE}/oauth/token`, 'authorization-server metadata: authorize + token endpoints');
  ok(as.json.registration_endpoint === `${BASE}/register`, 'authorization-server metadata: registration_endpoint');
  ok(as.json.code_challenge_methods_supported.includes('S256'), 'authorization-server metadata: PKCE S256 supported');
  ok(as.json.grant_types_supported.includes('authorization_code') && as.json.grant_types_supported.includes('refresh_token'), 'authorization-server metadata: auth code + refresh grants');
}

// ---------------------------------------------------------------------------------------------
// 2. Unauthenticated / invalid / legacy token rejection
// ---------------------------------------------------------------------------------------------
{
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
  const noAuth = await fetch(MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body });
  const challenge = noAuth.headers.get('www-authenticate') || '';
  ok(noAuth.status === 401, 'POST /mcp without token -> 401');
  ok(challenge.includes('Bearer') && challenge.includes(`resource_metadata="${BASE}/.well-known/oauth-protected-resource"`), 'WWW-Authenticate advertises resource_metadata');

  const bad = await getJson(MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer not-a-real-token' }, body });
  ok(bad.status === 401 && /invalid_token/.test(bad.res.headers.get('www-authenticate') || ''), 'invalid bearer token -> 401 invalid_token');

  let legacy = '';
  try { legacy = fs.readFileSync(new URL('../.gcm-token', import.meta.url), 'utf8').trim(); } catch { /* no legacy file */ }
  if (legacy) {
    const old = await getJson(MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${legacy}` }, body });
    ok(old.status === 401, 'legacy static .gcm-token is no longer accepted');
  }
}

// ---------------------------------------------------------------------------------------------
// 3. client_credentials with provisioned confidential client
// ---------------------------------------------------------------------------------------------
let ccToken;
{
  const tokenRes = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'client_credentials', client_id: creds.clientId, client_secret: creds.clientSecret,
    scope: 'mcp:tools', resource: MCP,
  });
  ok(tokenRes.status === 200 && tokenRes.json.token_type === 'Bearer' && tokenRes.json.access_token.startsWith('gcm_at_'), 'client_credentials issues Bearer access token');
  ok(tokenRes.json.expires_in > 0 && tokenRes.json.scope === 'mcp:tools' && !('refresh_token' in tokenRes.json), 'client_credentials token response has expires_in/scope and no refresh_token');
  ccToken = tokenRes.json.access_token;

  const wrongSecret = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'client_credentials', client_id: creds.clientId, client_secret: 'wrong-secret', resource: MCP,
  });
  ok(wrongSecret.status === 401 && wrongSecret.json.error === 'invalid_client', 'wrong client_secret -> 401 invalid_client');

  const wrongResource = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'client_credentials', client_id: creds.clientId, client_secret: creds.clientSecret, resource: 'https://evil.example/mcp',
  });
  ok(wrongResource.status === 400 && wrongResource.json.error === 'invalid_target', 'foreign resource indicator -> 400 invalid_target');

  const wrongScope = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'client_credentials', client_id: creds.clientId, client_secret: creds.clientSecret, scope: 'admin',
  });
  ok(wrongScope.status === 400 && wrongScope.json.error === 'invalid_scope', 'unsupported scope -> 400 invalid_scope');

  const client = await mcpClient(ccToken);
  const listed = await client.listTools();
  ok(listed.tools.some((t) => t.name === 'workspace_roots'), 'client_credentials token can list MCP tools (mode-dependent)');
  const info = await client.callTool({ name: 'environment_info', arguments: {} });
  ok(!info.isError && info.content[0].text.includes('gemini-computer-mcp'), 'client_credentials token can call tools');
  await client.close();
}

// ---------------------------------------------------------------------------------------------
// 4. Dynamic Client Registration (RFC 7591)
// ---------------------------------------------------------------------------------------------
let publicClient;
{
  const reg = await getJson(`${BASE}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      client_name: 'OAuth Smoke Public PKCE Client',
      redirect_uris: [REDIRECT],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: 'mcp:tools',
    }),
  });
  ok(reg.status === 201 && typeof reg.json.client_id === 'string' && reg.json.client_id.startsWith('gcm_client_'), 'DCR (public client) -> 201 client_id');
  ok(!('client_secret' in reg.json) && reg.json.token_endpoint_auth_method === 'none', 'DCR public client has no client_secret');
  ok(Array.isArray(reg.json.redirect_uris) && reg.json.redirect_uris[0] === REDIRECT && reg.json.scope === 'mcp:tools', 'DCR echoes registered redirect_uri and scope');
  publicClient = reg.json;

  const badRedirect = await getJson(`${BASE}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Bad', redirect_uris: ['http://evil.example/cb'], token_endpoint_auth_method: 'none' }),
  });
  ok(badRedirect.status === 400 && badRedirect.json.error === 'invalid_redirect_uri', 'DCR rejects non-loopback http redirect_uri');

  const badMethod = await getJson(`${BASE}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Bad', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'private_key_jwt' }),
  });
  ok(badMethod.status === 400 && badMethod.json.error === 'invalid_client_metadata', 'DCR rejects unsupported auth method');

  // Confidential dynamic client (client_secret_post)
  const conf = await getJson(`${BASE}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'OAuth Smoke Confidential Client', redirect_uris: ['https://example.com/callback'], token_endpoint_auth_method: 'client_secret_post', scope: 'mcp:tools' }),
  });
  ok(conf.status === 201 && typeof conf.json.client_secret === 'string' && conf.json.client_secret.startsWith('gcm_cs_'), 'DCR (confidential client) returns one-time client_secret');
}

// ---------------------------------------------------------------------------------------------
// 5. Authorization endpoint error cases + PKCE enforcement
// ---------------------------------------------------------------------------------------------
{
  const noPkce = await fetch(`${BASE}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: publicClient.client_id, redirect_uri: REDIRECT, scope: 'mcp:tools', state: 's1' })}`, { redirect: 'manual' });
  const loc = new URL(noPkce.headers.get('location'));
  ok(noPkce.status === 302 && loc.searchParams.get('error') === 'invalid_request' && /PKCE/i.test(loc.searchParams.get('error_description')), 'authorize without PKCE -> redirect error=invalid_request');

  const badClient = await fetch(`${BASE}/oauth/authorize?client_id=gcm_client_unknown&redirect_uri=${encodeURIComponent(REDIRECT)}&response_type=code`, { redirect: 'manual' });
  ok(badClient.status === 400, 'authorize with unknown client_id -> 400 (never redirects)');

  const badRedirect = await fetch(`${BASE}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: publicClient.client_id, redirect_uri: 'http://127.0.0.1:59999/other', scope: 'mcp:tools' })}`, { redirect: 'manual' });
  ok(badRedirect.status === 400, 'authorize with unregistered redirect_uri -> 400');

  const badScope = await fetch(`${BASE}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: publicClient.client_id, redirect_uri: REDIRECT, scope: 'admin', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256', state: 's2' })}`, { redirect: 'manual' });
  const locScope = new URL(badScope.headers.get('location'));
  ok(badScope.status === 302 && locScope.searchParams.get('error') === 'invalid_scope', 'authorize with unallowed scope -> redirect invalid_scope');
}

// ---------------------------------------------------------------------------------------------
// 6. Full Authorization Code + PKCE flow, code single-use, refresh rotation
// ---------------------------------------------------------------------------------------------
let codeTokens;
{
  // Flow 1: approve, then exchange with wrong verifier -> invalid_grant; replay with correct verifier -> invalid_grant
  const flow = await authorizeFlow(publicClient.client_id, { state: 'state-1' });
  const loc = await approve(flow);
  ok(loc.origin + loc.pathname === REDIRECT && loc.searchParams.get('state') === 'state-1' && Boolean(loc.searchParams.get('code')), 'authorize approve redirects to redirect_uri with code + state');
  ok(loc.searchParams.get('iss') === BASE, 'authorization response includes iss (RFC 9207)');
  const code = loc.searchParams.get('code');

  const wrongVerifier = crypto.randomBytes(48).toString('base64url');
  const fail = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'authorization_code', client_id: publicClient.client_id, code, redirect_uri: REDIRECT, code_verifier: wrongVerifier,
  });
  ok(fail.status === 400 && fail.json.error === 'invalid_grant', 'wrong PKCE code_verifier -> 400 invalid_grant');

  const replay = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'authorization_code', client_id: publicClient.client_id, code, redirect_uri: REDIRECT, code_verifier: flow.verifier,
  });
  ok(replay.status === 400 && replay.json.error === 'invalid_grant', 'authorization code is single-use (replay after failed PKCE -> invalid_grant)');
}
{
  // Flow 2: fresh code with mismatched redirect_uri -> invalid_grant (consumes code)
  const flow = await authorizeFlow(publicClient.client_id, { state: 'state-2' });
  const loc = await approve(flow);
  const code = loc.searchParams.get('code');
  const mismatch = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'authorization_code', client_id: publicClient.client_id, code, redirect_uri: 'http://127.0.0.1:59999/other', code_verifier: flow.verifier,
  });
  ok(mismatch.status === 400 && mismatch.json.error === 'invalid_grant', 'redirect_uri mismatch at token endpoint -> invalid_grant');
}
{
  // Flow 3: success
  const flow = await authorizeFlow(publicClient.client_id, { state: 'state-3' });
  const loc = await approve(flow);
  const code = loc.searchParams.get('code');
  const tokens = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'authorization_code', client_id: publicClient.client_id, code, redirect_uri: REDIRECT, code_verifier: flow.verifier,
  });
  ok(tokens.status === 200 && tokens.json.token_type === 'Bearer' && tokens.json.access_token.startsWith('gcm_at_'), 'authorization_code + PKCE -> access token');
  ok(typeof tokens.json.refresh_token === 'string' && tokens.json.refresh_token.startsWith('gcm_rt_') && tokens.json.scope === 'mcp:tools', 'authorization_code -> refresh token + scope');
  codeTokens = tokens.json;

  const client = await mcpClient(codeTokens.access_token);
  const listed = await client.listTools();
  ok(listed.tools.some((t) => t.name === 'workspace_set_mode') && listed.tools.some((t) => t.name === 'environment_info'), 'PKCE access token can list MCP tools (incl. workspace admin)');
  await client.close();

  const refreshed = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'refresh_token', client_id: publicClient.client_id, refresh_token: codeTokens.refresh_token,
  });
  ok(refreshed.status === 200 && refreshed.json.access_token.startsWith('gcm_at_') && refreshed.json.refresh_token !== codeTokens.refresh_token, 'refresh_token rotates both tokens');
  const rotated = refreshed.json;

  const reuse = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'refresh_token', client_id: publicClient.client_id, refresh_token: codeTokens.refresh_token,
  });
  ok(reuse.status === 400 && reuse.json.error === 'invalid_grant', 'old refresh_token replay rejected after rotation');

  const client2 = await mcpClient(rotated.access_token);
  const tools2 = await client2.listTools();
  ok(tools2.tools.some((t) => t.name === 'environment_info'), 'rotated access token works on /mcp');
  await client2.close();

  // Revoke rotated refresh token via RFC 7009
  const rev = await postForm(`${BASE}/oauth/revoke`, { token: rotated.refresh_token, client_id: publicClient.client_id });
  ok(rev.status === 200, 'revocation endpoint returns 200');
  const afterRevoke = await postForm(`${BASE}/oauth/token`, {
    grant_type: 'refresh_token', client_id: publicClient.client_id, refresh_token: rotated.refresh_token,
  });
  ok(afterRevoke.status === 400 && afterRevoke.json.error === 'invalid_grant', 'revoked refresh token cannot be exchanged');
}
{
  // Deny consent
  const flow = await authorizeFlow(publicClient.client_id, { state: 'deny-state' });
  const res = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request_id: flow.inputs.request_id, csrf: flow.inputs.csrf, decision: 'deny' }).toString(),
  });
  const loc = new URL(res.headers.get('location'));
  ok(res.status === 302 && loc.searchParams.get('error') === 'access_denied' && loc.searchParams.get('state') === 'deny-state', 'deny consent -> redirect access_denied');

  // Bad CSRF
  const flow2 = await authorizeFlow(publicClient.client_id, { state: 'csrf-state' });
  const bad = await fetch(`${BASE}/oauth/authorize`, {
    method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request_id: flow2.inputs.request_id, csrf: 'wrong-csrf', decision: 'approve' }).toString(),
  });
  ok(bad.status === 400, 'authorize POST with wrong CSRF -> 400');
}

// ---------------------------------------------------------------------------------------------
// 7. Introspection + revocation of client_credentials access token
// ---------------------------------------------------------------------------------------------
{
  const introInitial = await postForm(`${BASE}/oauth/introspect`, { token: ccToken, client_id: creds.clientId, client_secret: creds.clientSecret });
  ok(introInitial.status === 200 && introInitial.json.active === true && introInitial.json.scope === 'mcp:tools', 'introspect active access token -> active:true');
  const rev = await postForm(`${BASE}/oauth/revoke`, { token: ccToken, client_id: creds.clientId, client_secret: creds.clientSecret });
  ok(rev.status === 200, 'revoke client_credentials access token -> 200');
  const introAfter = await postForm(`${BASE}/oauth/introspect`, { token: ccToken, client_id: creds.clientId, client_secret: creds.clientSecret });
  ok(introAfter.status === 200 && introAfter.json.active === false, 'introspect revoked token -> active:false');
  const rejected = await getJson(MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${ccToken}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) });
  ok(rejected.status === 401, 'revoked access token rejected by /mcp');
}

console.log(`\nOAUTH SMOKE PASSED (${passed} assertions)`);
