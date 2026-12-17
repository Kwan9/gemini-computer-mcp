// Verifies that OAuth Client ID/Secret come from config/oauth/config.json (env-overridable path)
// and that editing that file changes the provisioned client after ensureProvisionedClient().
// Uses an isolated temporary directory under logs/ (never touches the real config/store).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const workDir = path.join(ROOT, 'logs', `config-adjust-${process.pid}`);
fs.mkdirSync(workDir, { recursive: true });
// Never leave test temp files behind, including on assertion failure.
process.on('exit', () => {
  try {
    fs.rmSync(workDir, { recursive: true, force: true });
  } catch {
    // best-effort cleanup
  }
});
const configFile = path.join(workDir, 'config.json');
const storeFile = path.join(workDir, 'oauth-store.json');
const tokenFile = path.join(workDir, 'oauth-token.json');
const legacyFile = path.join(workDir, 'legacy-nonexistent.json');

const baseEnv = { ...process.env };
for (const k of [
  'GCM_OAUTH_ACCESS_TTL', 'GCM_OAUTH_REFRESH_TTL', 'GCM_PUBLIC_URL', 'GCM_OAUTH_DISABLE_DCR',
  'GCM_OAUTH_CONFIG', 'GCM_OAUTH_STORE', 'GCM_OAUTH_TOKEN_CACHE', 'GCM_OAUTH_CREDENTIALS',
]) delete baseEnv[k];
const env = {
  ...baseEnv,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: storeFile,
  GCM_OAUTH_TOKEN_CACHE: tokenFile,
  GCM_OAUTH_CREDENTIALS: legacyFile,
};

function runModule(code, extraEnv = {}) {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: ROOT, env: { ...env, ...extraEnv }, encoding: 'utf8', windowsHide: true,
  });
  if (r.status !== 0) throw new Error(`child failed (${r.status}):\n${r.stderr}\n${r.stdout}`);
  const lastLine = r.stdout.trim().split('\n').pop();
  return JSON.parse(lastLine);
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks += 1; console.log('  ok - ' + msg); };

// 1) Missing config file -> generated with random Client ID/Secret (not hard-coded)
const first = runModule("import { ensureOAuthConfig, OAUTH_ACCESS_TOKEN_TTL_SEC } from './src/config.js'; console.log(JSON.stringify({ ...ensureOAuthConfig(), resolvedAccessTtl: OAUTH_ACCESS_TOKEN_TTL_SEC }));");
ok(fs.existsSync(configFile), 'missing config/oauth/config.json is auto-created');
ok(/^gcm_cli_/.test(first.clientId) && typeof first.clientSecret === 'string' && first.clientSecret.length >= 32, 'generated clientId + clientSecret are random-looking credentials');
ok(first.scope === 'mcp:tools' && first.accessTokenTtlSec === 3600 && first.refreshTokenTtlSec === 2592000 && first.dcrEnabled === true, 'defaults: scope mcp:tools, TTL 3600/2592000, dcrEnabled true');
ok(first.approvalPassword === '', 'defaults: browser consent is disabled until approvalPassword is set');
ok(first.resolvedAccessTtl === 3600, 'config accessTokenTtlSec is used by the module TTL export');

// 2) Template with empty credentials -> auto-filled by ensureOAuthConfig
const example = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'oauth', 'config.example.json'), 'utf8'));
fs.writeFileSync(configFile, JSON.stringify(example, null, 2));
const fromTemplate = runModule("import { ensureOAuthConfig } from './src/config.js'; console.log(JSON.stringify(ensureOAuthConfig()));");
ok(fromTemplate.clientId !== first.clientId && fromTemplate.clientSecret !== first.clientSecret && fromTemplate.clientSecret.length >= 32, 'example template with empty credentials is populated with a fresh client on first run');

// 3) Manual edit of config.json (custom Client ID/Secret/TTL/publicUrl/dcrEnabled) drives the provisioned client
const custom = {
  clientId: 'custom-client_id.001',
  clientSecret: 'custom-secret-0123456789abcdef-XYZ_' + crypto.randomBytes(12).toString('hex'),
  clientName: 'Custom Client Name From Config',
  scope: 'mcp:tools',
  publicUrl: 'https://mcp.example.test/',
  accessTokenTtlSec: 1800,
  refreshTokenTtlSec: 7200,
  dcrEnabled: false,
  approvalPassword: 'custom-approval-passphrase-2026',
};
fs.writeFileSync(configFile, JSON.stringify(custom, null, 2));
const second = runModule(
  "import { ensureOAuthConfig, DEFAULT_PUBLIC_URL, OAUTH_DCR_ENABLED, OAUTH_ACCESS_TOKEN_TTL_SEC, OAUTH_REFRESH_TOKEN_TTL_SEC } from './src/config.js';"
  + " import { ensureProvisionedClient, loadStore, verifyClientSecret } from './src/oauth-store.js';"
  + " const prov = ensureProvisionedClient(); const cfg = ensureOAuthConfig(); const store = loadStore(); const client = store.clients[cfg.clientId];"
  + " console.log(JSON.stringify({ prov, cfg, storedClientId: client?.client_id, storedName: client?.client_name, storedGrants: client?.grant_types,"
  + " okNewSecret: verifyClientSecret(client, cfg.clientSecret), okOldSecret: verifyClientSecret(client, process.env.OLD_SECRET),"
  + " publicUrl: DEFAULT_PUBLIC_URL, dcrEnabled: OAUTH_DCR_ENABLED, accessTtl: OAUTH_ACCESS_TOKEN_TTL_SEC, refreshTtl: OAUTH_REFRESH_TOKEN_TTL_SEC,"
  + " oldClientRemoved: !store.clients[process.env.OLD_CLIENT_ID] }));",
  { OLD_SECRET: first.clientSecret, OLD_CLIENT_ID: fromTemplate.clientId },
);
ok(second.prov.clientId === custom.clientId && second.storedClientId === custom.clientId, 'edited config clientId becomes the provisioned client id');
ok(second.storedName === custom.clientName && second.prov.name === custom.clientName, 'edited clientName is applied');
ok(second.okNewSecret === true && second.okOldSecret === false, 'store verifies the new config secret and rejects the previous one');
ok(second.oldClientRemoved === true, 'stale provisioned client from previous config is removed');
ok(JSON.stringify(second.storedGrants) === JSON.stringify(['client_credentials']), 'config-driven provisioned client only has client_credentials grant');
ok(second.publicUrl === 'https://mcp.example.test', 'config publicUrl drives OAuth public URL / issuer');
ok(second.dcrEnabled === false, 'config dcrEnabled=false disables DCR');
ok(second.accessTtl === 1800 && second.refreshTtl === 7200, 'config TTL values drive OAuth token lifetimes');
ok(second.cfg.approvalPassword === custom.approvalPassword, 'edited approvalPassword is loaded from config.json');
ok(second.prov.tokenEndpoint === 'https://mcp.example.test/oauth/token' && second.prov.resource === 'https://mcp.example.test/mcp', 'token endpoint/resource derive from config publicUrl');

// 4) Invalid config produces a clear error instead of silent fallback
fs.writeFileSync(configFile, JSON.stringify({ ...custom, clientId: 'bad id' }));
const bad = spawnSync(process.execPath, ['--input-type=module', '-e', "import { ensureOAuthConfig } from './src/config.js'; ensureOAuthConfig();"], {
  cwd: ROOT, env, encoding: 'utf8', windowsHide: true,
});
ok(bad.status !== 0 && /Invalid OAuth config/.test(bad.stderr), 'invalid config.json fails loudly with validation errors');
fs.writeFileSync(configFile, JSON.stringify({ ...custom, approvalPassword: 'too-short' }));
const badPass = spawnSync(process.execPath, ['--input-type=module', '-e', "import { ensureOAuthConfig } from './src/config.js'; ensureOAuthConfig();"], {
  cwd: ROOT, env, encoding: 'utf8', windowsHide: true,
});
ok(badPass.status !== 0 && /approvalPassword/.test(badPass.stderr), 'a too-short approvalPassword is rejected with a clear error');
fs.writeFileSync(configFile, JSON.stringify({ ...custom, publicUrl: 'https://mcp.example.test/subpath' }));
const badUrl = spawnSync(process.execPath, ['--input-type=module', '-e', "import { ensureOAuthConfig } from './src/config.js'; ensureOAuthConfig();"], {
  cwd: ROOT, env, encoding: 'utf8', windowsHide: true,
});
ok(badUrl.status !== 0 && /publicUrl/.test(badUrl.stderr), 'publicUrl with a path is rejected (origin only)');

// 4b) Environment validation and portable executable discovery
fs.writeFileSync(configFile, JSON.stringify(custom, null, 2));
const badPort = spawnSync(process.execPath, ['--input-type=module', '-e', "import './src/config.js';"], {
  cwd: ROOT, env: { ...env, GCM_PORT: 'not-a-port' }, encoding: 'utf8', windowsHide: true,
});
ok(badPort.status !== 0 && /GCM_PORT/.test(badPort.stderr), 'invalid GCM_PORT fails fast with a clear error');

const bins = runModule("import { BINS } from './src/config.js'; console.log(JSON.stringify({ gitBash: BINS.gitBash }));");
ok(!bins.gitBash || (!/\\Windows\\System32\\bash\.exe$/i.test(bins.gitBash) && !/WindowsApps\\bash\.exe$/i.test(bins.gitBash)),
  'git_bash never falls back to the System32/WindowsApps WSL bash stub');

const fakeExe = path.join(workDir, 'DeepSeek Harness.exe');
fs.writeFileSync(fakeExe, '');
const dsh = runModule("import { DSH } from './src/config.js'; console.log(JSON.stringify(DSH));", {
  GCM_DSH_EXE: fakeExe, GCM_DSH_CLI: '',
});
const expectedCli = path.join(workDir, 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai', 'dsh-desktop-host', 'lib', 'cli.js');
ok(dsh.exe === fakeExe && dsh.cli === expectedCli, 'DSH CLI path is derived from the configured launcher location');

// 5) No real secrets are hard-coded in src/ (no gcm_cli_/gcm_cs_ literal with values; random generation only)
for (const f of ['src/config.js', 'src/oauth-store.js', 'src/oauth.js', 'src/oauth-cli.js', 'src/server.js']) {
  const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
  ok(!/gcm_cli_[A-Za-z0-9_-]{10,}/.test(text) && !/gcm_cs_[A-Za-z0-9_-]{10,}/.test(text), `${f}: no hard-coded Client ID/Secret`);
}
ok(!fs.readFileSync(path.join(ROOT, 'config', 'oauth', 'config.example.json'), 'utf8').includes('gcm_cs_'), 'config.example.json contains no real secret');

console.log(`\nCONFIG ADJUST TEST PASSED (${checks} checks)`);
