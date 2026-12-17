#!/usr/bin/env node
// OAuth helper CLI for the provisioned confidential client (grant_type=client_credentials).
// Client ID/Secret are read from config/oauth/config.json (never hard-coded in source).
//   node src/oauth-cli.js provision [--force]   sync or rotate credentials in config/oauth/config.json + oauth-store.json
//   node src/oauth-cli.js token                 exchange the configured client for an OAuth access token
//   node src/oauth-cli.js revoke-all            revoke every access/refresh token in the OAuth store
//   node src/oauth-cli.js config-path           print the OAuth config file path
//   node src/oauth-cli.js token-cache-path      print the runtime token cache path
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  OAUTH_CONFIG_FILE, OAUTH_TOKEN_CACHE_FILE, DEFAULT_PUBLIC_URL, MCP_PATH,
  ensureOAuthConfig,
} from './config.js';
import { ensureProvisionedClient, revokeAllTokens } from './oauth-store.js';

function writeTokenCache(data) {
  const tmp = `${OAUTH_TOKEN_CACHE_FILE}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, OAUTH_TOKEN_CACHE_FILE);
}

async function getToken() {
  // Re-read config/oauth/config.json and sync its clientId/clientSecret into the OAuth store,
  // so editing the config file and running this command works without restarting the server.
  const prov = ensureProvisionedClient();
  const cfg = ensureOAuthConfig();
  const tokenEndpoint = `${DEFAULT_PUBLIC_URL}/oauth/token`;
  const resource = `${DEFAULT_PUBLIC_URL}${MCP_PATH}`;
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    scope: cfg.scope,
    resource,
  });
  let res;
  try {
    res = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: body.toString(),
    });
  } catch (err) {
    console.error(`[oauth-cli] cannot reach ${tokenEndpoint}: ${err?.cause?.code || err?.message || err}`);
    console.error('[oauth-cli] Make sure the MCP HTTP server is running (start-http.cmd or node src/server.js --http).');
    process.exit(1);
  }
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    console.error(`[oauth-cli] token endpoint returned non-JSON (HTTP ${res.status}): ${text.slice(0, 300)}`);
    process.exit(1);
  }
  if (!res.ok || !data.access_token) {
    console.error(`[oauth-cli] token request failed (HTTP ${res.status}): ${JSON.stringify(data)}`);
    if (res.status === 401) console.error('[oauth-cli] Check clientId/clientSecret in config/oauth/config.json (or run: provision --force).');
    process.exit(1);
  }
  const nowMs = Date.now();
  const expiresAt = new Date(nowMs + (Number(data.expires_in) || 0) * 1000).toISOString();
  writeTokenCache({
    accessToken: data.access_token,
    tokenType: data.token_type || 'Bearer',
    expiresIn: data.expires_in,
    expiresAt,
    scope: data.scope || cfg.scope,
    resource,
    tokenEndpoint,
    clientId: cfg.clientId,
    obtainedAt: new Date(nowMs).toISOString(),
  });
  console.log(JSON.stringify({
    accessToken: data.access_token,
    tokenType: data.token_type,
    expiresIn: data.expires_in,
    expiresAt,
    scope: data.scope,
    resource,
    tokenEndpoint,
    clientId: cfg.clientId,
    configFile: OAUTH_CONFIG_FILE,
    tokenCacheFile: OAUTH_TOKEN_CACHE_FILE,
    usage: `Authorization: Bearer ${data.access_token}`,
  }, null, 2));
}

const cmd = process.argv[2] || 'help';
if (cmd === 'provision') {
  const force = process.argv.includes('--force');
  const creds = ensureProvisionedClient({ force });
  console.log(JSON.stringify({
    rotated: creds.rotated,
    configFile: creds.configFile,
    clientId: creds.clientId,
    clientSecret: creds.clientSecret,
    name: creds.name,
    scope: creds.scope,
    accessTokenTtlSec: creds.accessTokenTtlSec,
    refreshTokenTtlSec: creds.refreshTokenTtlSec,
    tokenEndpoint: creds.tokenEndpoint,
    resource: creds.resource,
    note: 'Edit config/oauth/config.json (clientId/clientSecret) to change credentials; restart the server or run provision to sync.',
  }, null, 2));
} else if (cmd === 'token') {
  await getToken();
} else if (cmd === 'revoke-all') {
  const counts = revokeAllTokens();
  console.log(JSON.stringify({ revoked: true, ...counts }, null, 2));
} else if (cmd === 'config-path') {
  console.log(OAUTH_CONFIG_FILE);
} else if (cmd === 'token-cache-path') {
  console.log(OAUTH_TOKEN_CACHE_FILE);
} else {
  console.error([
    'Usage: node src/oauth-cli.js <command>',
    '  provision [--force]   sync config/oauth/config.json to the OAuth store (or generate new clientId/clientSecret and rotate with --force)',
    '  token                 exchange the configured client (client_credentials) for an OAuth access token; cached in oauth-token.json',
    '  revoke-all            revoke every access/refresh token in oauth-store.json',
    '  config-path           print the OAuth config file path',
    '  token-cache-path      print the runtime token cache path',
  ].join('\n'));
  process.exit(cmd === 'help' ? 0 : 2);
}
