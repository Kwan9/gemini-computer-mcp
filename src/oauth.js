// OAuth 2.1 authorization server + protected-resource middleware for gemini-computer-mcp.
//
// Implements the MCP authorization shape (2025-06-18 / 2025-11-25):
//   - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
//   - RFC 8414 Authorization Server Metadata (/.well-known/oauth-authorization-server)
//   - RFC 7591 Dynamic Client Registration (POST /register)
//   - OAuth 2.1 Authorization Code + PKCE S256 (GET/POST /oauth/authorize, POST /oauth/token)
//   - Refresh token rotation, Client Credentials (for the provisioned local CLI client)
//   - RFC 7009 Revocation (/oauth/revoke) and RFC 7662 Introspection (/oauth/introspect)
import crypto from 'node:crypto';
import express from 'express';
import {
  HOST, PORT, MCP_PATH, OAUTH_SCOPES, OAUTH_AUTH_CODE_TTL_SEC, OAUTH_DCR_ENABLED, OAUTH_PUBLIC_URL,
  OAUTH_APPROVAL_PASSWORD, BEARER_TOKEN,
} from './config.js';
import {
  createClient, getClient, verifyClientSecret, issueTokenSet, verifyAccessToken,
  consumeRefreshToken, revokeToken, introspectToken, randomToken, sha256Hex, nowSec, countDynamicClients,
  savePendingAuthorization, getPendingAuthorization, deletePendingAuthorization,
  countPendingAuthorizations, saveAuthorizationCode, consumeAuthorizationCode,
  saveConsumedAuthorization, getConsumedAuthorization,
} from './oauth-store.js';

const PENDING_AUTH_TTL_SEC = 600;
const MAX_PENDING_AUTH = 1000;
const MAX_DYNAMIC_CLIENTS = 200;
const APPROVAL_MAX_FAILURES = 10;
const APPROVAL_MAX_ATTEMPTS_PER_REQUEST = 5;
const APPROVAL_LOCKOUT_MS = 60_000;
let approvalFailures = 0;
let approvalBlockedUntil = 0;

const urlencoded = express.urlencoded({ extended: false, limit: '100kb' });

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/** Public origin for this request. GCM_PUBLIC_URL / config publicUrl wins; otherwise derive from Host / forwarded headers. */
export function getPublicUrl(req) {
  if (OAUTH_PUBLIC_URL) return OAUTH_PUBLIC_URL;
  const host = (req && (req.get('x-forwarded-host') || req.get('host'))) || `${HOST}:${PORT}`;
  const proto = (req && (req.get('x-forwarded-proto') || req.protocol)) || 'http';
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function resourceMetadataUrl(req) {
  return `${getPublicUrl(req)}/.well-known/oauth-protected-resource`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function pkceS256(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

function pruneTransient() {
  // Pending authorizations and codes live in the persistent OAuth store and are
  // pruned on write there; nothing transient is kept in process memory.
}

/** Resolve requested scope against the client's allowed scopes ∩ server supported scopes. */
function resolveScope(requested, clientScope) {
  const supported = new Set(OAUTH_SCOPES);
  const allowed = new Set(String(clientScope || '').split(/\s+/).filter((s) => supported.has(s)));
  let scopes;
  if (requested === undefined || requested === null || String(requested).trim() === '') {
    scopes = [...allowed];
  } else if (typeof requested !== 'string') {
    return { ok: false };
  } else {
    scopes = requested.trim().split(/\s+/).filter(Boolean);
  }
  if (scopes.length === 0) return { ok: false };
  const out = [];
  for (const s of scopes) {
    if (!allowed.has(s)) return { ok: false };
    if (!out.includes(s)) out.push(s);
  }
  return { ok: true, scope: out.join(' ') };
}

/** Validate RFC 8707 resource indicator; defaults to <publicUrl>/mcp. */
function resolveResource(req, requested) {
  const publicUrl = getPublicUrl(req);
  const canonical = `${publicUrl}${MCP_PATH}`;
  if (requested === undefined || requested === null || requested === '') return { ok: true, resource: canonical };
  if (typeof requested !== 'string') return { ok: false };
  const norm = requested.replace(/\/+$/, '');
  if (norm !== publicUrl && norm !== canonical) return { ok: false };
  return { ok: true, resource: canonical };
}

function isValidRedirectUri(uri) {
  if (typeof uri !== 'string' || uri.length < 1 || uri.length > 2000) return false;
  let u;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.hash) return false;
  if (u.username || u.password) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]', '::1'].includes(u.hostname)) return true;
  return false;
}

function parseBasicAuth(req) {
  const header = req.get('authorization') || '';
  const m = /^Basic\s+(\S+)$/i.exec(header);
  if (!m) return null;
  let decoded;
  try {
    decoded = Buffer.from(m[1], 'base64').toString('utf8');
  } catch {
    return null;
  }
  const idx = decoded.indexOf(':');
  if (idx < 0) return null;
  const dec = (s) => {
    try {
      return decodeURIComponent(s.replace(/\+/g, ' '));
    } catch {
      return s;
    }
  };
  return { clientId: dec(decoded.slice(0, idx)), clientSecret: dec(decoded.slice(idx + 1)) };
}

/** Authenticate the OAuth client on the token/revoke/introspect endpoints. */
function authenticateClient(req, body) {
  const basic = parseBasicAuth(req);
  const bodyId = typeof body.client_id === 'string' ? body.client_id : undefined;
  const bodySecret = typeof body.client_secret === 'string' ? body.client_secret : undefined;
  if (basic && bodyId && basic.clientId !== bodyId) {
    return { ok: false, status: 400, error: 'invalid_request', description: 'client_id mismatch between Basic auth and request body' };
  }
  const clientId = basic ? basic.clientId : bodyId;
  const clientSecret = basic ? basic.clientSecret : bodySecret;
  if (!clientId) return { ok: false, status: 401, error: 'invalid_client', description: 'client_id is required' };
  const client = getClient(clientId);
  if (!client) return { ok: false, status: 401, error: 'invalid_client', description: 'unknown client' };
  if (client.token_endpoint_auth_method === 'none') {
    return { ok: true, client, publicClient: true };
  }
  if (!verifyClientSecret(client, clientSecret)) {
    return { ok: false, status: 401, error: 'invalid_client', description: 'invalid client credentials' };
  }
  return { ok: true, client, publicClient: false };
}

function oauthError(res, status, error, description, extraHeaders = {}) {
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
  for (const [k, v] of Object.entries(extraHeaders)) res.set(k, v);
  return res.status(status).json({ error, error_description: description });
}

function tokenError(res, status, error, description) {
  const headers = {};
  if (error === 'invalid_client') headers['WWW-Authenticate'] = 'Basic realm="gemini-computer-mcp"';
  return oauthError(res, status, error, description, headers);
}

function redirectWith(res, redirectUri, params) {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, v);
  }
  res.set('Cache-Control', 'no-store');
  return res.redirect(302, url.toString());
}

function redirectError(res, redirectUri, { error, error_description, state, iss }) {
  return redirectWith(res, redirectUri, { error, error_description, state, iss });
}

// ---------------------------------------------------------------------------------------------
// Discovery metadata (RFC 9728 / RFC 8414)
// ---------------------------------------------------------------------------------------------

function protectedResourceMetadata(req, res) {
  const pub = getPublicUrl(req);
  res.set('Cache-Control', 'no-store').json({
    resource: `${pub}${MCP_PATH}`,
    authorization_servers: [pub],
    scopes_supported: OAUTH_SCOPES,
    bearer_methods_supported: ['header'],
    resource_name: 'Gemini Computer MCP',
  });
}

function authorizationServerMetadata(req, res) {
  const pub = getPublicUrl(req);
  const metadata = {
    issuer: pub,
    authorization_endpoint: `${pub}/oauth/authorize`,
    token_endpoint: `${pub}/oauth/token`,
    revocation_endpoint: `${pub}/oauth/revoke`,
    introspection_endpoint: `${pub}/oauth/introspect`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    introspection_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: OAUTH_SCOPES,
    authorization_response_iss_parameter_supported: true,
    logo_uri: `${pub}/icon-128.png`,
  };
  if (OAUTH_DCR_ENABLED) metadata.registration_endpoint = `${pub}/register`;
  res.set('Cache-Control', 'no-store').json(metadata);
}

// ---------------------------------------------------------------------------------------------
// Dynamic Client Registration (RFC 7591)
// ---------------------------------------------------------------------------------------------

function handleRegister(req, res) {
  res.set('Cache-Control', 'no-store');
  if (!OAUTH_DCR_ENABLED) {
    return oauthError(res, 403, 'registration_disabled', 'Dynamic client registration is disabled on this server');
  }
  const b = req.body && typeof req.body === 'object' ? req.body : {};

  const redirectUris = b.redirect_uris;
  if (!Array.isArray(redirectUris) || redirectUris.length < 1 || redirectUris.length > 10
      || !redirectUris.every(isValidRedirectUri)) {
    return oauthError(res, 400, 'invalid_redirect_uri',
      'redirect_uris must contain 1-10 entries; each must be an https URL or a loopback (localhost/127.0.0.1/[::1]) http URL without a fragment');
  }

  const authMethod = b.token_endpoint_auth_method === undefined ? 'client_secret_basic' : b.token_endpoint_auth_method;
  if (!['client_secret_basic', 'client_secret_post', 'none'].includes(authMethod)) {
    return oauthError(res, 400, 'invalid_client_metadata', 'token_endpoint_auth_method must be client_secret_basic, client_secret_post or none');
  }

  const grantTypes = b.grant_types === undefined ? ['authorization_code', 'refresh_token'] : b.grant_types;
  // client_credentials is reserved for the provisioned local client whose secret lives in
  // config/oauth/config.json. It must never be grantable through unauthenticated DCR.
  const allowedGrants = ['authorization_code', 'refresh_token'];
  if (!Array.isArray(grantTypes) || grantTypes.length < 1 || !grantTypes.every((g) => allowedGrants.includes(g))) {
    return oauthError(res, 400, 'invalid_client_metadata', 'grant_types must be a non-empty subset of authorization_code, refresh_token');
  }
  if (grantTypes.includes('refresh_token') && !grantTypes.includes('authorization_code')) {
    return oauthError(res, 400, 'invalid_client_metadata', 'refresh_token requires authorization_code');
  }

  const responseTypes = b.response_types === undefined ? ['code'] : b.response_types;
  if (!Array.isArray(responseTypes) || responseTypes.length !== 1 || responseTypes[0] !== 'code') {
    return oauthError(res, 400, 'invalid_client_metadata', 'response_types must be ["code"]');
  }

  const scopeRes = resolveScope(b.scope, OAUTH_SCOPES.join(' '));
  if (!scopeRes.ok) {
    return oauthError(res, 400, 'invalid_client_metadata', `scope must be a subset of: ${OAUTH_SCOPES.join(' ')}`);
  }

  const clientName = typeof b.client_name === 'string' && b.client_name.trim()
    ? b.client_name.trim().slice(0, 120)
    : 'Dynamic MCP Client';

  if (countDynamicClients() >= MAX_DYNAMIC_CLIENTS) {
    return oauthError(res, 429, 'temporarily_unavailable', 'Too many dynamically registered clients; remove unused entries from the OAuth store');
  }

  const { client, clientSecret } = createClient({
    clientName,
    redirectUris,
    grantTypes,
    responseTypes,
    tokenEndpointAuthMethod: authMethod,
    scope: scopeRes.scope,
    provisioned: false,
  });

  const response = {
    client_id: client.client_id,
    client_id_issued_at: client.created_at,
    client_name: client.client_name,
    redirect_uris: client.redirect_uris,
    grant_types: client.grant_types,
    response_types: client.response_types,
    token_endpoint_auth_method: client.token_endpoint_auth_method,
    scope: client.scope,
  };
  if (clientSecret) {
    response.client_secret = clientSecret;
    response.client_secret_expires_at = 0; // does not expire
  }
  return res.status(201).json(response);
}

// ---------------------------------------------------------------------------------------------
// Authorization endpoint: Authorization Code + PKCE S256 with a local consent page
// ---------------------------------------------------------------------------------------------

function renderConsentPage(req, pending) {
  const hidden = Object.entries({
    request_id: pending.requestId,
    csrf: pending.csrf,
  }).map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`).join('\n      ');

  return `<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>授權 Gemini Computer MCP</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: "Segoe UI", "Microsoft JhengHei", sans-serif; max-width: 640px; margin: 40px auto; padding: 0 20px; line-height: 1.6; }
  .card { border: 1px solid #8884; border-radius: 12px; padding: 24px; }
  h1 { font-size: 1.35rem; margin-top: 0; }
  .warn { background: #b4530933; border-left: 4px solid #d97706; padding: 12px 14px; border-radius: 6px; margin: 18px 0; }
  code { background: #8882; padding: 2px 6px; border-radius: 4px; word-break: break-all; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 14px; }
  dt { font-weight: 600; }
  dd { margin: 0; }
  .actions { display: flex; gap: 12px; margin-top: 24px; }
  button { font-size: 1rem; padding: 10px 22px; border-radius: 8px; cursor: pointer; border: 1px solid #8886; }
  button.approve { background: #1d4ed8; color: white; border-color: #1d4ed8; }
  button.deny { background: transparent; }
  label { display: block; font-weight: 600; margin-top: 18px; }
  input[type="password"] { width: 100%; box-sizing: border-box; font-size: 1rem; padding: 10px 12px; margin-top: 6px; border: 1px solid #8886; border-radius: 8px; }
  small { opacity: .75; }
</style>
</head>
<body>
  <div class="card">
    <h1>授權要求 / Authorization request</h1>
    <p>用戶端 <strong>${escapeHtml(pending.clientName)}</strong> 要求存取本機的 Gemini Computer MCP 伺服器。</p>
    <dl>
      <dt>Client ID</dt><dd><code>${escapeHtml(pending.clientId)}</code></dd>
      <dt>Redirect URI</dt><dd><code>${escapeHtml(pending.redirectUri)}</code></dd>
      <dt>Scope</dt><dd><code>${escapeHtml(pending.scope)}</code></dd>
      <dt>Resource</dt><dd><code>${escapeHtml(pending.resource)}</code></dd>
    </dl>
    <div class="warn">
      <strong>安全警告：</strong>核准後，這個用戶端將可透過此 MCP 伺服器在你的電腦上執行 PowerShell 7、Git Bash、WSL、agy 與 dsh 指令。只在你信任該用戶端與其導向的網址時核准。
    </div>
    <form method="POST" action="/oauth/authorize">
      ${hidden}
      <label for="approval_password">伺服器核准密碼 / Server approval password</label>
      <input id="approval_password" name="approval_password" type="password" autocomplete="current-password" required>
      <p><small>請輸入你在伺服器設定中設定的核准密碼。沒有密碼就無法核准動態註冊的用戶端。</small></p>
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">允許 / Approve</button>
        <button class="deny" type="submit" name="decision" value="deny">拒絕 / Deny</button>
      </div>
    </form>
    <p><small>這項要求 10 分鐘內有效。必須由知道伺服器核准密碼的人核准；token 不會出現在此頁面。</small></p>
  </div>
</body>
</html>`;
}

function handleAuthorizeGet(req, res) {
  res.set('Cache-Control', 'no-store');
  pruneTransient();
  if (countPendingAuthorizations() >= MAX_PENDING_AUTH) {
    res.set('Retry-After', '60');
    return res.status(429).type('text/plain').send('OAuth error: temporarily_unavailable (too many pending authorization requests)');
  }
  const q = req.query || {};
  const clientId = typeof q.client_id === 'string' ? q.client_id : '';
  const redirectUri = typeof q.redirect_uri === 'string' ? q.redirect_uri : '';
  const state = typeof q.state === 'string' ? q.state : undefined;
  const iss = getPublicUrl(req);

  const client = clientId ? getClient(clientId) : null;
  if (!client) {
    return res.status(400).type('text/plain').send('OAuth error: invalid_request (unknown client_id)');
  }
  if (!redirectUri || !Array.isArray(client.redirect_uris) || !client.redirect_uris.includes(redirectUri)) {
    return res.status(400).type('text/plain').send('OAuth error: invalid_request (redirect_uri is not registered for this client)');
  }
  if (q.response_type !== 'code') {
    return redirectError(res, redirectUri, { error: 'unsupported_response_type', error_description: 'Only response_type=code is supported', state, iss });
  }
  if (!(client.grant_types || []).includes('authorization_code')) {
    return redirectError(res, redirectUri, { error: 'unauthorized_client', error_description: 'Client is not registered for authorization_code', state, iss });
  }
  if (!OAUTH_APPROVAL_PASSWORD) {
    res.set('X-Frame-Options', 'DENY');
    return res.status(403).type('text/plain').send(
      'OAuth error: unauthorized_client (browser consent is disabled). '
      + 'Set approvalPassword in config/oauth/config.json (or GCM_APPROVAL_PASSWORD) and restart the server; '
      + 'local CLI clients can use "npm run oauth:token".',
    );
  }
  const codeChallenge = typeof q.code_challenge === 'string' ? q.code_challenge : '';
  const codeChallengeMethod = typeof q.code_challenge_method === 'string' ? q.code_challenge_method : '';
  if (!codeChallenge || codeChallengeMethod !== 'S256') {
    return redirectError(res, redirectUri, { error: 'invalid_request', error_description: 'PKCE is required: provide code_challenge with code_challenge_method=S256', state, iss });
  }
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return redirectError(res, redirectUri, { error: 'invalid_request', error_description: 'Invalid code_challenge format', state, iss });
  }
  const scopeRes = resolveScope(q.scope, client.scope);
  if (!scopeRes.ok) {
    return redirectError(res, redirectUri, { error: 'invalid_scope', error_description: 'Requested scope is not allowed for this client', state, iss });
  }
  const resourceRes = resolveResource(req, q.resource);
  if (!resourceRes.ok) {
    return redirectError(res, redirectUri, { error: 'invalid_target', error_description: 'Requested resource is not valid for this server', state, iss });
  }

  const requestId = randomToken('gcm_req_', 18);
  const csrf = randomToken('gcm_csrf_', 18);
  const pending = {
    requestId,
    csrf,
    clientId: client.client_id,
    clientName: client.client_name || client.client_id,
    redirectUri,
    scope: scopeRes.scope,
    resource: resourceRes.resource,
    codeChallenge,
    state,
    expiresAt: nowSec() + PENDING_AUTH_TTL_SEC,
  };
  savePendingAuthorization(pending);

  // Browsers apply form-action to every hop of the redirect chain that
  // follows the form POST, not just the first one. OAuth clients commonly
  // receive the code on a dedicated redirect endpoint (for example Google's
  // oauth-redirect host) that then forwards to the application origin, so
  // allowing only that first origin still leaves the consent popup stuck on
  // this page even though the authorization code was issued. Allow https
  // redirect targets; the form itself posts to this origin and approval
  // still requires the CSRF token plus the server approval password.
  res.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'");
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'no-referrer');
  res.status(200).type('html').send(renderConsentPage(req, pending));
}

function handleAuthorizePost(req, res) {
  res.set('Cache-Control', 'no-store');
  pruneTransient();
  const b = req.body && typeof req.body === 'object' ? req.body : {};
  const requestId = typeof b.request_id === 'string' ? b.request_id : '';
  const csrf = typeof b.csrf === 'string' ? b.csrf : '';
  const decision = typeof b.decision === 'string' ? b.decision : '';
  const pending = requestId ? getPendingAuthorization(requestId) : null;
  if (!pending || pending.expiresAt <= nowSec() || !csrf || !safeEqualString(sha256Hex(csrf), pending.csrfHash || '')) {
    // Idempotent approve: a duplicate submission of an already-approved request
    // (browser retry, double click, proxy resend) returns the same redirect,
    // provided the approval password is presented again.
    const consumed = requestId && decision === 'approve' ? getConsumedAuthorization(requestId) : null;
    const replayPassword = typeof b.approval_password === 'string' ? b.approval_password : '';
    if (consumed && consumed.expiresAt > nowSec() && csrf
        && safeEqualString(sha256Hex(csrf), consumed.csrfHash || '')
        && OAUTH_APPROVAL_PASSWORD && replayPassword
        && safeEqualString(replayPassword, OAUTH_APPROVAL_PASSWORD)) {
      return redirectWith(res, consumed.redirectUri, {
        code: consumed.code, state: consumed.state, iss: getPublicUrl(req),
      });
    }
    const reason = !pending ? 'not_found' : pending.expiresAt <= nowSec() ? 'expired' : 'csrf_mismatch';
    console.error(`[oauth] authorize POST rejected: ${reason}`);
    return res.status(400).set('X-Frame-Options', 'DENY').type('text/plain')
      .send('OAuth error: invalid_request (authorization request is invalid or expired; restart the sign-in flow)');
  }
  const iss = getPublicUrl(req);
  if (decision !== 'approve') {
    deletePendingAuthorization(requestId);
    return redirectError(res, pending.redirectUri, {
      error: 'access_denied', error_description: 'The resource owner denied the request', state: pending.state, iss,
    });
  }
  // The CSRF token only proves that the form came from the consent page we issued;
  // it is readable by anyone who can fetch that page. Approval therefore also requires
  // a secret that only the server operator knows (fail closed when none is configured).
  if (!OAUTH_APPROVAL_PASSWORD) {
    return res.status(403).set('X-Frame-Options', 'DENY').type('text/plain')
      .send('OAuth error: unauthorized_client (browser consent is disabled)');
  }
  const nowMs = Date.now();
  if (nowMs < approvalBlockedUntil) {
    res.set('Retry-After', String(Math.max(1, Math.ceil((approvalBlockedUntil - nowMs) / 1000))));
    return res.status(429).set('X-Frame-Options', 'DENY').type('text/plain')
      .send('OAuth error: slow_down (too many failed approval attempts; try again later)');
  }
  const approvalPassword = typeof b.approval_password === 'string' ? b.approval_password : '';
  if (!approvalPassword || !safeEqualString(approvalPassword, OAUTH_APPROVAL_PASSWORD)) {
    approvalFailures += 1;
    pending.failedAttempts = (pending.failedAttempts || 0) + 1;
    if (approvalFailures >= APPROVAL_MAX_FAILURES) {
      approvalFailures = 0;
      approvalBlockedUntil = nowMs + APPROVAL_LOCKOUT_MS;
    }
    if (pending.failedAttempts >= APPROVAL_MAX_ATTEMPTS_PER_REQUEST) deletePendingAuthorization(requestId);
    else savePendingAuthorization(pending);
    return res.status(403).set('X-Frame-Options', 'DENY').type('text/plain')
      .send('OAuth error: access_denied (invalid approval password)');
  }
  approvalFailures = 0;
  deletePendingAuthorization(requestId);
  const code = randomToken('gcm_code_', 32);
  saveAuthorizationCode(code, {
    clientId: pending.clientId,
    redirectUri: pending.redirectUri,
    codeChallenge: pending.codeChallenge,
    scope: pending.scope,
    resource: pending.resource,
    expiresAt: nowSec() + OAUTH_AUTH_CODE_TTL_SEC,
  });
  saveConsumedAuthorization(requestId, {
    csrfHash: pending.csrfHash,
    redirectUri: pending.redirectUri,
    code,
    state: pending.state,
    expiresAt: nowSec() + PENDING_AUTH_TTL_SEC,
  });
  return redirectWith(res, pending.redirectUri, { code, state: pending.state, iss });
}

// ---------------------------------------------------------------------------------------------
// Token endpoint: authorization_code, refresh_token, client_credentials
// ---------------------------------------------------------------------------------------------

function handleToken(req, res) {
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
  pruneTransient();
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const grantType = typeof body.grant_type === 'string' ? body.grant_type : '';
  if (!grantType) return tokenError(res, 400, 'invalid_request', 'grant_type is required');

  const auth = authenticateClient(req, body);
  if (!auth.ok) return tokenError(res, auth.status, auth.error, auth.description);
  const { client } = auth;
  const grants = Array.isArray(client.grant_types) ? client.grant_types : [];

  if (grantType === 'authorization_code') {
    if (!grants.includes('authorization_code')) {
      return tokenError(res, 400, 'unauthorized_client', 'client is not allowed to use authorization_code');
    }
    const code = typeof body.code === 'string' ? body.code : '';
    const redirectUri = typeof body.redirect_uri === 'string' ? body.redirect_uri : '';
    const verifier = typeof body.code_verifier === 'string' ? body.code_verifier : '';
    if (!code || !redirectUri || !verifier) {
      return tokenError(res, 400, 'invalid_request', 'code, redirect_uri and code_verifier are required');
    }
    const record = consumeAuthorizationCode(code); // single use, even on failed PKCE
    if (!record || record.expiresAt <= nowSec()) {
      return tokenError(res, 400, 'invalid_grant', 'authorization code is invalid or expired');
    }
    if (record.clientId !== client.client_id || record.redirectUri !== redirectUri) {
      return tokenError(res, 400, 'invalid_grant', 'authorization code does not match client_id or redirect_uri');
    }
    if (!safeEqualString(pkceS256(verifier), record.codeChallenge)) {
      return tokenError(res, 400, 'invalid_grant', 'PKCE code_verifier verification failed');
    }
    const tokens = issueTokenSet({
      clientId: client.client_id, scope: record.scope, grantType, resource: record.resource, includeRefresh: true,
    });
    return res.json(tokens);
  }

  if (grantType === 'refresh_token') {
    if (!grants.includes('refresh_token')) {
      return tokenError(res, 400, 'unauthorized_client', 'client is not allowed to use refresh_token');
    }
    const token = typeof body.refresh_token === 'string' ? body.refresh_token : '';
    if (!token) return tokenError(res, 400, 'invalid_request', 'refresh_token is required');
    const consumed = consumeRefreshToken(token, client.client_id);
    if (!consumed.ok) return tokenError(res, 400, 'invalid_grant', consumed.reason);
    const tokens = issueTokenSet({
      clientId: client.client_id, scope: consumed.record.scope, grantType,
      resource: consumed.record.resource, includeRefresh: true,
    });
    return res.json(tokens);
  }

  if (grantType === 'client_credentials') {
    if (auth.publicClient) {
      return tokenError(res, 400, 'unauthorized_client', 'public clients cannot use client_credentials');
    }
    if (!grants.includes('client_credentials')) {
      return tokenError(res, 400, 'unauthorized_client', 'client is not allowed to use client_credentials');
    }
    const scopeRes = resolveScope(body.scope, client.scope);
    if (!scopeRes.ok) return tokenError(res, 400, 'invalid_scope', `scope must be a subset of: ${client.scope}`);
    const resourceRes = resolveResource(req, body.resource);
    if (!resourceRes.ok) return tokenError(res, 400, 'invalid_target', 'resource is not valid for this server');
    const tokens = issueTokenSet({
      clientId: client.client_id, scope: scopeRes.scope, grantType, resource: resourceRes.resource, includeRefresh: false,
    });
    return res.json(tokens);
  }

  return tokenError(res, 400, 'unsupported_grant_type', 'grant_type must be authorization_code, refresh_token or client_credentials');
}

// ---------------------------------------------------------------------------------------------
// Revocation (RFC 7009) / Introspection (RFC 7662)
// ---------------------------------------------------------------------------------------------

function handleRevoke(req, res) {
  res.set('Cache-Control', 'no-store');
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const auth = authenticateClient(req, body);
  if (!auth.ok) return tokenError(res, auth.status, auth.error, auth.description);
  const token = typeof body.token === 'string' ? body.token : '';
  if (!token) return tokenError(res, 400, 'invalid_request', 'token is required');
  revokeToken(token, auth.client.client_id);
  return res.status(200).json({ revoked: true });
}

function handleIntrospect(req, res) {
  res.set('Cache-Control', 'no-store');
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const auth = authenticateClient(req, body);
  if (!auth.ok) return tokenError(res, auth.status, auth.error, auth.description);
  const token = typeof body.token === 'string' ? body.token : '';
  if (!token) return tokenError(res, 400, 'invalid_request', 'token is required');
  const info = introspectToken(token);
  if (info.active && info.client_id !== auth.client.client_id) return res.json({ active: false });
  if (info.active) {
    return res.json({ ...info, iss: getPublicUrl(req) });
  }
  return res.json(info);
}

// ---------------------------------------------------------------------------------------------
// Protected-resource middleware for /mcp
// ---------------------------------------------------------------------------------------------

export function requireOAuth(req, res, next) {
  const pub = getPublicUrl(req);
  const metadataUrl = `${pub}/.well-known/oauth-protected-resource`;
  const header = req.get('authorization') || '';
  const m = /^Bearer\s+(\S+)$/i.exec(header);

  const reject = (status, error, description, includeError) => {
    let challenge = `Bearer resource_metadata="${metadataUrl}"`;
    if (status === 403) challenge += `, scope="${OAUTH_SCOPES.join(' ')}"`;
    if (includeError) {
      const safe = String(description || '').replace(/["\\\r\n]/g, ' ').slice(0, 160);
      challenge += `, error="${error}", error_description="${safe}"`;
    }
    return res.status(status).set('WWW-Authenticate', challenge).json({
      jsonrpc: '2.0',
      error: { code: status === 403 ? -32003 : -32001, message: description },
      id: null,
    });
  };

  const q = req.query || {};
  if (q.access_token !== undefined || q.token !== undefined || q.bearer !== undefined || q.api_key !== undefined) {
    return reject(401, 'invalid_token', 'Authentication required: bearer tokens are not accepted in query strings', true);
  }

  if (!m) {
    return reject(401, 'invalid_token', 'Authentication required: this MCP server uses OAuth 2.1; see WWW-Authenticate resource_metadata', false);
  }

  // Optional static Bearer token for headless/local clients (e.g. dsh).
  // Compared via SHA-256 + crypto.timingSafeEqual so neither length nor prefix leaks.
  // Same scope (mcp:tools) and workspace authorization modes still apply.
  if (BEARER_TOKEN && safeEqualString(m[1], BEARER_TOKEN)) {
    req.auth = { type: 'bearer', scope: OAUTH_SCOPES.join(' '), client_id: 'static-bearer' };
    return next();
  }

  const verified = verifyAccessToken(m[1]);
  if (!verified.ok) {
    return reject(401, 'invalid_token', verified.reason, true);
  }
  if (verified.record.resource !== `${pub}${MCP_PATH}`) {
    return reject(401, 'invalid_token', 'access token resource (audience) does not match this MCP server', true);
  }
  const granted = String(verified.record.scope || '').split(/\s+/);
  if (!OAUTH_SCOPES.some((s) => granted.includes(s))) {
    return reject(403, 'insufficient_scope', `insufficient_scope: one of ${OAUTH_SCOPES.join(' ')} is required`, true);
  }
  req.oauth = verified.record;
  req.auth = { type: 'oauth', scope: verified.record.scope, client_id: verified.record.client_id };
  return next();
}

// ---------------------------------------------------------------------------------------------
// Route registration
// ---------------------------------------------------------------------------------------------

export function registerOAuthRoutes(app) {
  app.get('/.well-known/oauth-protected-resource', protectedResourceMetadata);
  app.get(`/.well-known/oauth-protected-resource${MCP_PATH}`, protectedResourceMetadata);
  app.get('/.well-known/oauth-authorization-server', authorizationServerMetadata);

  app.post('/register', handleRegister);
  app.post('/oauth/register', handleRegister);

  app.get('/oauth/authorize', handleAuthorizeGet);
  app.post('/oauth/authorize', urlencoded, handleAuthorizePost);

  app.post('/oauth/token', urlencoded, handleToken);
  app.post('/oauth/revoke', urlencoded, handleRevoke);
  app.post('/oauth/introspect', urlencoded, handleIntrospect);
}
