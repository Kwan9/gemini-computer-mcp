// Persistent OAuth 2.1 state for gemini-computer-mcp.
// - clients: dynamic-registration clients + one provisioned CLI client
// - access_tokens / refresh_tokens: stored as SHA-256 hashes (opaque tokens are shown once at issuance)
// - client secrets: stored as scrypt hashes + per-client salt
// Everything is persisted to oauth-store.json (gitignored) with atomic tmp+rename writes.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  OAUTH_ACCESS_TOKEN_TTL_SEC,
  OAUTH_REFRESH_TOKEN_TTL_SEC,
  OAUTH_SCOPES,
  OAUTH_STORE_FILE,
  OAUTH_CONFIG_FILE,
  DEFAULT_PUBLIC_URL,
  MCP_PATH,
  ensureOAuthConfig,
} from './config.js';

const EMPTY_STORE = () => ({
  version: 1, clients: {}, access_tokens: {}, refresh_tokens: {},
  pending_authorizations: {}, authorization_codes: {}, consumed_authorizations: {},
});

export const nowSec = () => Math.floor(Date.now() / 1000);

export function randomToken(prefix, bytes = 32) {
  return `${prefix}${crypto.randomBytes(bytes).toString('base64url')}`;
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function hashClientSecret(secret, saltHex) {
  return crypto.scryptSync(String(secret), Buffer.from(saltHex, 'hex'), 32).toString('hex');
}

// Buckets are plain objects keyed by id/hash. Some external tools rewrite the
// store with a bucket wrapped in a one-element array; named properties added
// to an array are dropped by JSON.stringify, which would silently lose new
// clients/tokens, so unwrap that shape back into a plain object on load.
function normalizeBucket(value) {
  if (Array.isArray(value)) {
    const merged = {};
    for (const entry of value) {
      if (entry && typeof entry === 'object' && !Array.isArray(entry)) Object.assign(merged, entry);
    }
    return merged;
  }
  return value && typeof value === 'object' ? value : {};
}

export function loadStore() {
  let text;
  try {
    text = fs.readFileSync(OAUTH_STORE_FILE, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return EMPTY_STORE(); // no store yet
    throw new Error(`Cannot read OAuth store (${OAUTH_STORE_FILE}): ${err.message}`);
  }
  let parsed;
  try {
    // Tolerate a UTF-8 BOM added by Windows editors or scripts rewriting the store.
    parsed = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch (err) {
    throw new Error(`Cannot parse OAuth store (${OAUTH_STORE_FILE}): ${err.message}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid OAuth store (${OAUTH_STORE_FILE}): top-level JSON value must be an object`);
  }
  return {
    version: 1,
    clients: normalizeBucket(parsed.clients),
    access_tokens: normalizeBucket(parsed.access_tokens),
    refresh_tokens: normalizeBucket(parsed.refresh_tokens),
    pending_authorizations: normalizeBucket(parsed.pending_authorizations),
    authorization_codes: normalizeBucket(parsed.authorization_codes),
    consumed_authorizations: normalizeBucket(parsed.consumed_authorizations),
  };
}

export function saveStore(store) {
  fs.mkdirSync(path.dirname(OAUTH_STORE_FILE), { recursive: true });
  const tmp = `${OAUTH_STORE_FILE}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, OAUTH_STORE_FILE);
}

export function createClient({
  clientName,
  redirectUris = [],
  grantTypes = ['authorization_code', 'refresh_token'],
  responseTypes = ['code'],
  tokenEndpointAuthMethod = 'client_secret_basic',
  scope = OAUTH_SCOPES[0],
  provisioned = false,
}) {
  const store = loadStore();
  const clientId = randomToken(provisioned ? 'gcm_cli_' : 'gcm_client_', 18);
  let clientSecret = null;
  let secretSalt = null;
  let secretHash = null;
  if (tokenEndpointAuthMethod !== 'none') {
    clientSecret = randomToken('gcm_cs_', 32);
    secretSalt = crypto.randomBytes(16).toString('hex');
    secretHash = hashClientSecret(clientSecret, secretSalt);
  }
  const client = {
    client_id: clientId,
    client_name: String(clientName || 'MCP Client').slice(0, 120),
    redirect_uris: [...new Set(redirectUris)],
    grant_types: [...new Set(grantTypes)],
    response_types: [...new Set(responseTypes)],
    token_endpoint_auth_method: tokenEndpointAuthMethod,
    scope,
    client_secret_hash: secretHash,
    client_secret_salt: secretSalt,
    created_at: nowSec(),
    provisioned: Boolean(provisioned),
  };
  store.clients[clientId] = client;
  saveStore(store);
  return { client, clientSecret };
}

export function getClient(clientId) {
  if (typeof clientId !== 'string' || !clientId) return null;
  return loadStore().clients[clientId] || null;
}

export function countDynamicClients() {
  return Object.values(loadStore().clients).filter((c) => c && !c.provisioned).length;
}

export function verifyClientSecret(client, secret) {
  if (!client || typeof secret !== 'string' || !secret || !client.client_secret_hash || !client.client_secret_salt) {
    return false;
  }
  const actual = Buffer.from(hashClientSecret(secret, client.client_secret_salt), 'hex');
  const expected = Buffer.from(client.client_secret_hash, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function pruneExpired(store, now) {
  for (const bucket of ['access_tokens', 'refresh_tokens']) {
    for (const [key, rec] of Object.entries(store[bucket])) {
      if (!rec || typeof rec.expires_at !== 'number' || rec.expires_at <= now) delete store[bucket][key];
    }
  }
}

/** Issue an access token (+ optional refresh token). Returns the plaintext token response. */
export function issueTokenSet({ clientId, scope, grantType, resource, includeRefresh = false }) {
  const store = loadStore();
  const now = nowSec();
  pruneExpired(store, now);

  const accessToken = randomToken('gcm_at_', 32);
  store.access_tokens[sha256Hex(accessToken)] = {
    client_id: clientId,
    scope,
    resource,
    grant_type: grantType,
    created_at: now,
    expires_at: now + OAUTH_ACCESS_TOKEN_TTL_SEC,
  };

  let refreshToken;
  if (includeRefresh) {
    refreshToken = randomToken('gcm_rt_', 32);
    store.refresh_tokens[sha256Hex(refreshToken)] = {
      client_id: clientId,
      scope,
      resource,
      grant_type: grantType,
      created_at: now,
      expires_at: now + OAUTH_REFRESH_TOKEN_TTL_SEC,
    };
  }
  saveStore(store);

  const response = {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: OAUTH_ACCESS_TOKEN_TTL_SEC,
    scope,
  };
  if (refreshToken) response.refresh_token = refreshToken;
  return response;
}

export function verifyAccessToken(token) {
  if (typeof token !== 'string' || !token) return { ok: false, reason: 'access token is missing' };
  const store = loadStore();
  const key = sha256Hex(token);
  const record = store.access_tokens[key];
  if (!record) return { ok: false, reason: 'access token is invalid or revoked' };
  if (record.expires_at <= nowSec()) {
    delete store.access_tokens[key];
    saveStore(store);
    return { ok: false, reason: 'access token has expired' };
  }
  return { ok: true, record };
}

/** Single-use refresh token consumption with rotation (the caller issues a fresh pair). */
export function consumeRefreshToken(token, clientId) {
  if (typeof token !== 'string' || !token) return { ok: false, reason: 'refresh_token is required' };
  const store = loadStore();
  const key = sha256Hex(token);
  const record = store.refresh_tokens[key];
  if (!record) return { ok: false, reason: 'refresh token is invalid or was already used' };
  // Always consume, even if the checks below fail, so a stolen/incorrectly used token cannot be replayed.
  delete store.refresh_tokens[key];
  saveStore(store);
  if (record.expires_at <= nowSec()) return { ok: false, reason: 'refresh token has expired' };
  if (record.client_id !== clientId) return { ok: false, reason: 'refresh token was issued to another client' };
  return { ok: true, record };
}

/** Revoke an access or refresh token if it belongs to clientId (or any client when clientId is omitted). */
export function revokeToken(token, clientId) {
  if (typeof token !== 'string' || !token) return false;
  const store = loadStore();
  const key = sha256Hex(token);
  let changed = false;
  for (const bucket of ['access_tokens', 'refresh_tokens']) {
    const record = store[bucket][key];
    if (record && (!clientId || record.client_id === clientId)) {
      delete store[bucket][key];
      changed = true;
    }
  }
  if (changed) saveStore(store);
  return changed;
}

/** Remove every access/refresh token issued to any of the given client ids. */
function revokeTokensForClients(store, clientIds) {
  const ids = new Set(clientIds);
  let changed = false;
  for (const bucket of ['access_tokens', 'refresh_tokens']) {
    for (const [key, record] of Object.entries(store[bucket])) {
      if (record && ids.has(record.client_id)) {
        delete store[bucket][key];
        changed = true;
      }
    }
  }
  return changed;
}

/** Revoke every access and refresh token in the store (e.g. after rotating approvalPassword). */
export function revokeAllTokens() {
  const store = loadStore();
  const counts = {
    accessTokens: Object.keys(store.access_tokens).length,
    refreshTokens: Object.keys(store.refresh_tokens).length,
  };
  if (counts.accessTokens > 0 || counts.refreshTokens > 0) {
    store.access_tokens = {};
    store.refresh_tokens = {};
    saveStore(store);
  }
  return counts;
}

export function introspectToken(token) {
  if (typeof token !== 'string' || !token) return { active: false };
  const store = loadStore();
  const key = sha256Hex(token);
  const now = nowSec();
  for (const [bucket, tokenType] of [['access_tokens', 'access_token'], ['refresh_tokens', 'refresh_token']]) {
    const record = store[bucket][key];
    if (!record) continue;
    if (record.expires_at <= now) {
      delete store[bucket][key];
      saveStore(store);
      return { active: false };
    }
    return {
      active: true,
      scope: record.scope,
      client_id: record.client_id,
      token_type: tokenType,
      grant_type: record.grant_type,
      aud: record.resource,
      iat: record.created_at,
      exp: record.expires_at,
    };
  }
  return { active: false };
}

/**
 * Synchronize the provisioned confidential client (grant_type=client_credentials) from
 * config/oauth/config.json into the OAuth store. The config file is the single source of truth:
 * editing clientId/clientSecret there and running this (on server start or via the CLI) updates
 * the stored hashes; `force` first rotates the credentials in the config file.
 */
export function ensureProvisionedClient({ force = false } = {}) {
  const cfg = ensureOAuthConfig({ rotate: force });
  const store = loadStore();
  let changed = false;
  const revokedClientIds = [];

  // Only one provisioned client may exist; drop stale ones from earlier configs.
  for (const [id, c] of Object.entries(store.clients)) {
    if (c && c.provisioned && id !== cfg.clientId) {
      delete store.clients[id];
      revokedClientIds.push(id);
      changed = true;
    }
  }

  const existing = store.clients[cfg.clientId];
  const matchesExisting = existing && existing.provisioned
    && existing.client_name === cfg.clientName
    && existing.scope === cfg.scope
    && existing.token_endpoint_auth_method === 'client_secret_post'
    && verifyClientSecret(existing, cfg.clientSecret);

  if (!matchesExisting) {
    // Credentials/name/scope/grant changed (or this is a new client): every token issued
    // under the previous provisioned configuration must stop working immediately.
    revokedClientIds.push(cfg.clientId);
    const salt = existing && existing.client_secret_salt
      ? existing.client_secret_salt
      : crypto.randomBytes(16).toString('hex');
    store.clients[cfg.clientId] = {
      client_id: cfg.clientId,
      client_name: cfg.clientName,
      redirect_uris: [],
      grant_types: ['client_credentials'],
      response_types: [],
      token_endpoint_auth_method: 'client_secret_post',
      scope: cfg.scope,
      client_secret_hash: hashClientSecret(cfg.clientSecret, salt),
      client_secret_salt: salt,
      created_at: existing && existing.created_at ? existing.created_at : nowSec(),
      provisioned: true,
    };
    changed = true;
  }
  if (revokedClientIds.length > 0 && revokeTokensForClients(store, revokedClientIds)) changed = true;
  if (changed) saveStore(store);

  return {
    clientId: cfg.clientId,
    clientSecret: cfg.clientSecret,
    name: cfg.clientName,
    scope: cfg.scope,
    tokenEndpoint: `${DEFAULT_PUBLIC_URL}/oauth/token`,
    resource: `${DEFAULT_PUBLIC_URL}${MCP_PATH}`,
    accessTokenTtlSec: OAUTH_ACCESS_TOKEN_TTL_SEC,
    refreshTokenTtlSec: OAUTH_REFRESH_TOKEN_TTL_SEC,
    configFile: OAUTH_CONFIG_FILE,
    rotated: Boolean(force),
  };
}

// Pending consent requests and authorization codes are persisted (keyed by SHA-256
// hashes) so a server restart between rendering the consent page and the approve
// POST does not invalidate the request. Consumed requests are kept briefly so a
// duplicate approve submission (browser retry / double click) returns the same
// redirect instead of an invalid_request error.
function pruneAuthorizationState(store) {
  const now = nowSec();
  for (const bucket of ['pending_authorizations', 'authorization_codes', 'consumed_authorizations']) {
    for (const [key, rec] of Object.entries(store[bucket])) {
      if (!rec || typeof rec.expiresAt !== 'number' || rec.expiresAt <= now) delete store[bucket][key];
    }
  }
}

export function savePendingAuthorization(pending) {
  const store = loadStore();
  pruneAuthorizationState(store);
  const { csrf, ...rest } = pending;
  store.pending_authorizations[sha256Hex(pending.requestId)] = {
    ...rest,
    csrfHash: csrf ? sha256Hex(csrf) : pending.csrfHash,
  };
  saveStore(store);
}

export function getPendingAuthorization(requestId) {
  const store = loadStore();
  return store.pending_authorizations[sha256Hex(requestId)] || null;
}

export function deletePendingAuthorization(requestId) {
  const store = loadStore();
  if (delete store.pending_authorizations[sha256Hex(requestId)]) saveStore(store);
}

export function countPendingAuthorizations() {
  const store = loadStore();
  pruneAuthorizationState(store);
  return Object.keys(store.pending_authorizations).length;
}

export function saveAuthorizationCode(code, record) {
  const store = loadStore();
  pruneAuthorizationState(store);
  store.authorization_codes[sha256Hex(code)] = record;
  saveStore(store);
}

export function consumeAuthorizationCode(code) {
  const store = loadStore();
  const key = sha256Hex(code);
  const record = store.authorization_codes[key] || null;
  if (record) {
    delete store.authorization_codes[key];
    saveStore(store);
  }
  return record;
}

export function saveConsumedAuthorization(requestId, record) {
  const store = loadStore();
  pruneAuthorizationState(store);
  store.consumed_authorizations[sha256Hex(requestId)] = record;
  saveStore(store);
}

export function getConsumedAuthorization(requestId) {
  const store = loadStore();
  return store.consumed_authorizations[sha256Hex(requestId)] || null;
}
