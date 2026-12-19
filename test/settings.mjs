// Settings page test: spawns the HTTP server with a throwaway config and
// verifies password sign-in, CSRF protection, and saving workspace/mode.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const rootDir = fileURLToPath(new URL('..', import.meta.url));
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-settings-'));
const workspace = path.join(tempDir, 'project');
fs.mkdirSync(workspace, { recursive: true });
const configFile = path.join(tempDir, 'config.json');
const password = 'test-approval-password';
fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_testclient1',
  clientSecret: 'gcm_cs_testsecret_testsecret',
  approvalPassword: password,
  mode: 'read-only',
  workspaceRoots: [],
}, null, 2));
const port = 17400 + Math.floor(Math.random() * 500);
const base = `http://127.0.0.1:${port}`;
const child = spawn(process.execPath, [path.join(rootDir, 'src', 'server.js'), '--http'], {
  cwd: rootDir,
  env: {
    ...process.env,
    GCM_HOST: '127.0.0.1',
    GCM_PORT: String(port),
    GCM_OAUTH_CONFIG: configFile,
    GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
    GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
    GCM_OAUTH_CREDENTIALS: path.join(tempDir, 'legacy-none.json'),
    GCM_MODE: undefined,
    GCM_WORKSPACE_ROOTS: undefined,
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});
child.stderr.on('data', (d) => process.stderr.write('[server stderr] ' + d));
process.on('exit', () => {
  try { child.kill(); } catch { /* best effort */ }
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

async function waitHealth() {
  for (let i = 0; i < 50; i += 1) {
    try {
      const r = await fetch(base + '/health');
      if (r.ok) return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start');
}
await waitHealth();

function cookieFrom(res, name) {
  const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get('set-cookie') || ''];
  for (const c of cookies) {
    const m = c.match(new RegExp(`^${name}=([^;]*)`));
    if (m) return m[1];
  }
  return '';
}

// Unauthenticated visitors see the sign-in form, not the settings.
let res = await fetch(base + '/settings');
let body = await res.text();
if (!body.includes('核准密碼') || body.includes('Workspace 資料夾</h2>')) {
  throw new Error('unauthenticated /settings must show sign-in only');
}
// Wrong password is rejected.
res = await fetch(base + '/settings/login', {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ password: 'wrong-password-value' }),
  redirect: 'manual',
});
if (res.status !== 401) throw new Error('wrong password must return 401, got ' + res.status);
// Correct password sets a session cookie.
res = await fetch(base + '/settings/login', {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ password }),
  redirect: 'manual',
});
if (res.status !== 303) throw new Error('login must redirect, got ' + res.status);
const session = cookieFrom(res, 'gcm_settings_session');
if (!session) throw new Error('login must set session cookie');
const authHeaders = { cookie: `gcm_settings_session=${session}` };

res = await fetch(base + '/settings', { headers: authHeaders });
body = await res.text();
if (!body.includes('Workspace 資料夾')) throw new Error('authenticated /settings must show workspace form');
const csrf = body.match(/name="csrf" value="([^"]+)"/)?.[1];
const csrfCookie = cookieFrom(res, 'gcm_settings_csrf');
if (!csrf || !csrfCookie) throw new Error('settings form must carry CSRF token and cookie');
const saveHeaders = {
  ...authHeaders,
  cookie: `gcm_settings_session=${session}; gcm_settings_csrf=${csrfCookie}`,
  'content-type': 'application/x-www-form-urlencoded',
};
// Missing CSRF token is rejected and does not save.
res = await fetch(base + '/settings', {
  method: 'POST',
  headers: saveHeaders,
  body: new URLSearchParams({ mode: 'allow-all' }),
  redirect: 'manual',
});
if (res.status !== 403) throw new Error('missing CSRF must return 403, got ' + res.status);
// Valid save persists workspace + mode and preserves other fields.
res = await fetch(base + '/settings', {
  method: 'POST',
  headers: saveHeaders,
  body: new URLSearchParams({ csrf, mode: 'read-only', path: workspace, wsMode: 'edit' }),
  redirect: 'manual',
});
if (res.status !== 303) throw new Error('save must redirect, got ' + res.status + ' ' + await res.text());
const saved = JSON.parse(fs.readFileSync(configFile, 'utf8'));
if (saved.mode !== 'read-only' || saved.workspaceRoots.length !== 1
    || saved.workspaceRoots[0].path !== workspace || saved.workspaceRoots[0].mode !== 'edit'
    || saved.approvalPassword !== password || !saved.clientSecret) {
  throw new Error('saved config mismatch: ' + JSON.stringify({ mode: saved.mode, workspaceRoots: saved.workspaceRoots }));
}
// Saving applies to the running server immediately: raising the global mode
// on the settings page is reflected by /health without a restart.
res = await fetch(base + '/settings', { headers: authHeaders });
body = await res.text();
const csrfLive = body.match(/name="csrf" value="([^"]+)"/)[1];
const csrfCookieLive = cookieFrom(res, 'gcm_settings_csrf');
res = await fetch(base + '/settings', {
  method: 'POST',
  headers: {
    cookie: `gcm_settings_session=${session}; gcm_settings_csrf=${csrfCookieLive}`,
    'content-type': 'application/x-www-form-urlencoded',
  },
  body: new URLSearchParams({ csrf: csrfLive, mode: 'edit', path: workspace, wsMode: 'edit' }),
  redirect: 'manual',
});
if (res.status !== 303) throw new Error('live save must redirect, got ' + res.status);
const health = await (await fetch(base + '/health')).json();
if (health.mode !== 'edit') {
  throw new Error('settings save must apply live without restart, health mode=' + health.mode);
}
// Non-existent folder is rejected.
res = await fetch(base + '/settings', { headers: authHeaders });
body = await res.text();
const csrf2 = body.match(/name="csrf" value="([^"]+)"/)[1];
const csrfCookie2 = cookieFrom(res, 'gcm_settings_csrf');
res = await fetch(base + '/settings', {
  method: 'POST',
  headers: {
    cookie: `gcm_settings_session=${session}; gcm_settings_csrf=${csrfCookie2}`,
    'content-type': 'application/x-www-form-urlencoded',
  },
  body: new URLSearchParams({ csrf: csrf2, mode: 'read-only', path: path.join(tempDir, 'missing'), wsMode: 'edit' }),
  redirect: 'manual',
});
if (res.status !== 400) throw new Error('missing folder must return 400, got ' + res.status);

child.kill();
console.log('SETTINGS TEST PASSED');
