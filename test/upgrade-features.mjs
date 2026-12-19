// Tests for icons, OAuth logo_uri, head+tail buffer, audit redaction, env filtering,
// job_list/wait_sec/tail/job_cleanup, and dsh error classification.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-upgrade-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
fs.mkdirSync(root, { recursive: true });
fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_upgradetest1',
  clientSecret: 'gcm_cs_upgrade_test_secret_value',
  mode: 'edit',
  workspaceRoots: [{ path: root, mode: 'edit' }],
}, null, 2));

process.on('exit', () => {
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

let passed = 0;
function ok(label) {
  passed += 1;
  console.log(`  ok - ${label}`);
}
function getText(res) {
  return res.content.map((c) => c.text).join('\n');
}
function assertCleanSchema(obj, toolName, p = '') {
  if (!obj || typeof obj !== 'object') return;
  for (const [k, v] of Object.entries(obj)) {
    assert.ok(!['$schema', 'additionalProperties', '$defs', 'const', '$ref'].includes(k), `${toolName} schema contains ${k} at ${p}`);
    if (v && typeof v === 'object') assertCleanSchema(v, toolName, `${p}.${k}`);
  }
}

// --- Direct unit tests ---
process.env.GCM_OAUTH_CONFIG = configFile;
process.env.GCM_OAUTH_STORE = path.join(tempDir, 'oauth-store.json');
const { createCappedBuffer, redactSecrets, buildChildEnv } = await import('../src/runner.js');
const { classifyDshError } = await import('../src/tools.js');

// 1. Head + tail buffer truncation
{
  const buf = createCappedBuffer(300);
  buf.append('HEAD_MARKER_' + 'A'.repeat(250) + 'MIDDLE_' + 'B'.repeat(250) + '_TAIL_MARKER');
  const out = buf.toString();
  assert.equal(buf.truncated, true);
  assert.ok(out.startsWith('HEAD_MARKER_'), 'must keep head');
  assert.ok(out.endsWith('_TAIL_MARKER'), 'must keep tail');
  assert.ok(out.includes('truncated'), 'must include truncation marker');
  ok('createCappedBuffer keeps head and tail when truncating');
}

// 2. Secret redaction
{
  const sample = redactSecrets('curl -H "Authorization: Bearer abcdef123456" password=supersecret gcm_cs_1234567890abcdef DEEPSEEK_API_KEY=sk-1234567890abcdef');
  assert.ok(!sample.includes('abcdef123456'));
  assert.ok(!sample.includes('supersecret'));
  assert.ok(!sample.includes('gcm_cs_1234567890abcdef'));
  assert.ok(!sample.includes('sk-1234567890abcdef'));
  assert.ok(sample.includes('[REDACTED]'));
  ok('redactSecrets masks tokens, passwords, and API keys');
}

// 3. Child env filtering
{
  process.env.GCM_APPROVAL_PASSWORD = 'do-not-leak-password';
  process.env.GCM_CLIENT_SECRET = 'do-not-leak-secret';
  process.env.GCM_OAUTH_CUSTOM = 'do-not-leak-oauth';
  process.env.GCM_SAFE_EXAMPLE = 'keep-me';
  const env = buildChildEnv({ CUSTOM_VAR: 'ok' });
  assert.equal(env.GCM_APPROVAL_PASSWORD, undefined);
  assert.equal(env.GCM_CLIENT_SECRET, undefined);
  assert.equal(env.GCM_OAUTH_CUSTOM, undefined);
  assert.equal(env.GCM_SAFE_EXAMPLE, 'keep-me');
  assert.equal(env.CUSTOM_VAR, 'ok');
  assert.equal(env.PYTHONUTF8, '1');
  delete process.env.GCM_APPROVAL_PASSWORD;
  delete process.env.GCM_CLIENT_SECRET;
  delete process.env.GCM_OAUTH_CUSTOM;
  delete process.env.GCM_SAFE_EXAMPLE;
  ok('buildChildEnv strips server-only secret env vars');
}

// 4. dsh error classification
{
  assert.equal(classifyDshError({ ok: false, exitCode: 1, stderr: 'dsh: MISSING_CREDENTIAL: no API key' }).category, 'missing_credential');
  assert.equal(classifyDshError({ ok: false, exitCode: 1, stderr: '401 Unauthorized' }).category, 'auth_error');
  assert.equal(classifyDshError({ ok: false, exitCode: 1, stderr: '429 rate limit exceeded' }).category, 'quota_exhausted');
  assert.equal(classifyDshError({ ok: false, exitCode: 1, stderr: 'unknown session id foo' }).category, 'session_not_found');
  assert.equal(classifyDshError({ ok: false, exitCode: 1, stderr: 'error: profile "desktop" is managed exclusively by the Electron application' }).category, 'profile_unsupported');
  assert.equal(classifyDshError({ ok: false, timedOut: true, exitCode: null }).category, 'timeout');
  assert.equal(classifyDshError({ ok: false, cancelled: true, exitCode: null }).category, 'cancelled');
  assert.equal(classifyDshError({ ok: false, exitCode: 2, stderr: 'boom' }).category, 'execution_error');
  assert.equal(classifyDshError({ ok: true, exitCode: 0 }), null);
  ok('classifyDshError classifies all expected dsh error categories');
}

// --- HTTP icon routes + OAuth logo_uri ---
{
  const port = 18000 + Math.floor(Math.random() * 1000);
  const child = spawn(process.execPath, [serverEntry, '--http'], {
    cwd: repoRoot,
    env: {
      ...process.env,
      GCM_PORT: String(port),
      GCM_HOST: '127.0.0.1',
      GCM_OAUTH_CONFIG: configFile,
      GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store-http.json'),
      GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token-http.json'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    const base = `http://127.0.0.1:${port}`;
    let ready = false;
    for (let i = 0; i < 40; i += 1) {
      try {
        const r = await fetch(`${base}/health`);
        if (r.ok) { ready = true; break; }
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.equal(ready, true, 'HTTP server did not start');

    const svgRes = await fetch(`${base}/icon.svg`);
    assert.equal(svgRes.status, 200);
    assert.ok(svgRes.headers.get('content-type')?.includes('image/svg+xml'));
    assert.ok(svgRes.headers.get('cache-control')?.includes('max-age=86400'));
    const svgText = await svgRes.text();
    assert.ok(svgText.includes('<svg') && svgText.includes('</svg>'));

    for (const sz of [32, 48, 64, 128, 192]) {
      const res = await fetch(`${base}/icon-${sz}.png`);
      assert.equal(res.status, 200);
      assert.ok(res.headers.get('content-type')?.includes('image/png'));
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.deepEqual([...bytes.slice(0, 4)], [137, 80, 78, 71], `icon-${sz}.png PNG signature`);
    }

    const icoRes = await fetch(`${base}/favicon.ico`);
    assert.equal(icoRes.status, 200);
    const icoBytes = new Uint8Array(await icoRes.arrayBuffer());
    assert.deepEqual([...icoBytes.slice(0, 4)], [0, 0, 1, 0], 'favicon.ico header');

    const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
    assert.equal(meta.logo_uri, `${base}/icon-128.png`);
    ok('HTTP icon routes serve valid SVG/PNG/ICO and OAuth AS metadata declares logo_uri');
  } finally {
    child.kill('SIGKILL');
  }
}

// --- Stdio MCP: serverInfo.icons + job_list / wait_sec / tail / job_cleanup ---
{
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverEntry, '--stdio'],
    cwd: repoRoot,
    env: {
      ...process.env,
      GCM_OAUTH_CONFIG: configFile,
      GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store-stdio.json'),
      GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token-stdio.json'),
    },
    stderr: 'pipe',
  });
  const client = new Client({ name: 'gcm-upgrade-test', version: '0.1.0' });
  await client.connect(transport);

  const serverVersion = client.getServerVersion();
  assert.ok(Array.isArray(serverVersion?.icons) && serverVersion.icons.length >= 1, 'serverInfo.icons missing');
  assert.ok(serverVersion.icons[0].src.startsWith('data:image/svg+xml;base64,'));
  ok('stdio serverInfo.icons advertises embedded SVG data URI');

  const listed = (await client.listTools()).tools;
  for (const t of ['job_list', 'job_cleanup']) {
    assert.ok(listed.some((x) => x.name === t), `missing tool: ${t}`);
  }
  for (const tool of listed) assertCleanSchema(tool.inputSchema, tool.name);
  ok('all listed tools have clean schemas including job_list and job_cleanup');

  const start = await client.callTool({
    name: 'job_start',
    arguments: { kind: 'pwsh', command: '"FIRST_LINE"; "LAST_TAIL_LINE"', cwd: root },
  });
  assert.equal(start.isError, false);
  const jobId = getText(start).match(/job_id:\s*(job_[0-9a-f]+)/)[1];

  const waited = await client.callTool({
    name: 'job_status',
    arguments: { job_id: jobId, wait_sec: 10 },
  });
  assert.equal(waited.isError, false);
  assert.ok(getText(waited).includes('state: completed'));

  const list = await client.callTool({ name: 'job_list', arguments: { state: 'completed' } });
  assert.equal(list.isError, false);
  assert.ok(getText(list).includes(jobId));

  const tailOut = await client.callTool({
    name: 'job_output',
    arguments: { job_id: jobId, stream: 'stdout', tail: true, max_chars: 1000 },
  });
  assert.equal(tailOut.isError, false);
  assert.ok(getText(tailOut).includes('LAST_TAIL_LINE'));

  const cleanup = await client.callTool({ name: 'job_cleanup', arguments: { job_id: jobId } });
  assert.equal(cleanup.isError, false);
  assert.ok(getText(cleanup).includes('removed=1'));

  await client.close();
  ok('job_status wait_sec, job_list, job_output tail, and job_cleanup work end-to-end');
}

console.log(`UPGRADE FEATURES TEST PASSED (${passed} checks)`);
