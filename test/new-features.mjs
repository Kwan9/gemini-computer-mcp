// Comprehensive tests for background jobs, cancellation, new workspace tools,
// agy error classification, StringDecoder split UTF-8, and workspace_read BOM/UTF-8 checks.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-new-features-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
const outsideFile = path.join(tempDir, 'outside.txt');

fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.mkdirSync(path.join(root, '.git'), { recursive: true });
fs.mkdirSync(path.join(root, 'node_modules', 'pkg'), { recursive: true });
fs.mkdirSync(path.join(root, 'config', 'oauth'), { recursive: true });

fs.writeFileSync(path.join(root, 'src', 'app.js'), 'const greeting = "hello world";\nconsole.log(greeting);\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'dup.txt'), 'alpha\nbeta\nalpha\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'crlf.txt'), 'line1\r\nline2\r\nline3\r\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'bom.txt'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('bom-first\nsecond\n', 'utf8')]));
fs.writeFileSync(path.join(root, 'src', 'bad-utf8.txt'), Buffer.from([0x68, 0x69, 0x20, 0xff, 0xfe, 0x0a]));
fs.writeFileSync(path.join(root, '.env'), 'SECRET_KEY=topsecret\n', 'utf8');
fs.writeFileSync(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n', 'utf8');
fs.writeFileSync(path.join(root, 'node_modules', 'pkg', 'index.js'), 'const needle = "hello world";\n', 'utf8');
fs.writeFileSync(path.join(root, 'config', 'oauth', 'config.json'), '{"secret":"no-leak"}\n', 'utf8');
fs.writeFileSync(outsideFile, 'outside secret\n', 'utf8');

fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_newfeattest1',
  clientSecret: 'gcm_cs_newfeat_test_secret_value',
  mode: 'read-only',
  workspaceRoots: [{ path: root, mode: 'read-only' }],
}, null, 2));

const baseEnv = {
  ...process.env,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
  GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
  GCM_OAUTH_CREDENTIALS: path.join(tempDir, 'legacy-none.json'),
};
delete baseEnv.GCM_MODE;
delete baseEnv.GCM_WORKSPACE_ROOTS;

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
    assert.ok(
      !['$schema', 'additionalProperties', '$defs', 'const', '$ref'].includes(k),
      `${toolName} schema must not contain ${k} at ${p}`
    );
    if (v && typeof v === 'object') assertCleanSchema(v, toolName, `${p}.${k}`);
  }
}

// --- Direct unit tests for runner (StringDecoder + AbortSignal) and agy error classification ---
process.env.GCM_OAUTH_CONFIG = configFile;
process.env.GCM_OAUTH_STORE = path.join(tempDir, 'oauth-store.json');
const { runProcess } = await import('../src/runner.js');
const { classifyAgyError } = await import('../src/tools.js');

// 1. StringDecoder split multi-byte UTF-8 test
{
  const script = `
    const buf = Buffer.from('你好世界🚀', 'utf8');
    let i = 0;
    function writeNext() {
      if (i >= buf.length) return;
      process.stdout.write(buf.subarray(i, i + 1));
      i += 1;
      setTimeout(writeNext, 5);
    }
    writeNext();
  `;
  const res = await runProcess({
    file: process.execPath,
    args: ['-e', script],
    cwd: root,
    timeoutMs: 10000,
    tool: 'test-utf8',
  });
  assert.equal(res.ok, true);
  assert.equal(res.stdout, '你好世界🚀');
  assert.equal(res.stdout.includes('\uFFFD'), false);
  ok('StringDecoder preserves split multi-byte UTF-8 across chunks');
}

// 2. AbortSignal cancellation test
{
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 200);
  const start = Date.now();
  const res = await runProcess({
    file: process.execPath,
    args: ['-e', 'setTimeout(() => console.log("should-not-finish"), 30000)'],
    cwd: root,
    timeoutMs: 20000,
    signal: ac.signal,
    tool: 'test-cancel',
  });
  const elapsed = Date.now() - start;
  assert.equal(res.ok, false);
  assert.equal(res.cancelled, true);
  assert.ok(elapsed < 8000, `expected prompt cancellation, got ${elapsed}ms`);
  ok('AbortSignal terminates child process promptly');
}

// 3. Pre-aborted AbortSignal
{
  const ac = new AbortController();
  ac.abort();
  const res = await runProcess({
    file: process.execPath,
    args: ['-e', 'console.log("never")'],
    cwd: root,
    signal: ac.signal,
    tool: 'test-pre-cancel',
  });
  assert.equal(res.cancelled, true);
  assert.equal(res.ok, false);
  ok('Pre-aborted AbortSignal returns cancelled without spawning');
}

// 4. agy error classification
{
  const quota = classifyAgyError({ ok: false, exitCode: 1, durationMs: 420, stderr: 'Error: 429 RESOURCE_EXHAUSTED: AI credits exhausted', stdout: '' });
  assert.equal(quota.category, 'quota_exhausted');
  assert.equal(quota.exitCode, 1);
  assert.equal(quota.durationMs, 420);
  assert.ok(quota.summary.includes('RESOURCE_EXHAUSTED'));

  const auth = classifyAgyError({ ok: false, exitCode: 1, durationMs: 210, stderr: '401 Unauthorized: please sign in', stdout: '' });
  assert.equal(auth.category, 'auth_error');

  const timeout = classifyAgyError({ ok: false, timedOut: true, exitCode: null, durationMs: 5000, stderr: '', stdout: '' });
  assert.equal(timeout.category, 'timeout');

  const cancelled = classifyAgyError({ ok: false, cancelled: true, exitCode: null, durationMs: 300, stderr: '', stdout: '' });
  assert.equal(cancelled.category, 'cancelled');

  const execErr = classifyAgyError({ ok: false, exitCode: 2, durationMs: 120, stderr: 'unexpected crash', stdout: '' });
  assert.equal(execErr.category, 'execution_error');
  assert.ok(execErr.summary.includes('unexpected crash'));

  assert.equal(classifyAgyError({ ok: true, exitCode: 0, durationMs: 100 }), null);
  ok('classifyAgyError classifies quota/auth/timeout/cancelled/execution_error');
}

// --- End-to-end stdio MCP tests ---
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry, '--stdio'],
  cwd: repoRoot,
  env: baseEnv,
  stderr: 'pipe',
});
const client = new Client({ name: 'gcm-new-features-test', version: '0.1.0' });
await client.connect(transport);

// 5. read-only mode visibility + schema check
let listed = (await client.listTools()).tools;
let names = listed.map((t) => t.name);
assert.ok(names.includes('workspace_search'));
assert.ok(names.includes('workspace_glob'));
assert.ok(!names.includes('workspace_write'));
assert.ok(!names.includes('workspace_patch'));
assert.ok(!names.includes('job_start'));
assert.ok(!names.includes('job_kill'));
for (const tool of listed) assertCleanSchema(tool.inputSchema, tool.name);
ok('read-only mode hides mutating workspace/job tools and schemas are clean');

// 6. workspace_read BOM and invalid UTF-8 detection
{
  const noBom = await client.callTool({ name: 'workspace_read', arguments: { path: 'src/app.js' } });
  assert.equal(noBom.isError, false);
  assert.ok(getText(noBom).includes('bom=no'));

  const withBom = await client.callTool({ name: 'workspace_read', arguments: { path: 'src/bom.txt' } });
  assert.equal(withBom.isError, false);
  assert.ok(getText(withBom).includes('bom=yes'));
  assert.ok(getText(withBom).includes('1: bom-first'));

  const invalid = await client.callTool({ name: 'workspace_read', arguments: { path: 'src/bad-utf8.txt' } });
  assert.equal(invalid.isError, false);
  assert.ok(getText(invalid).includes('invalid-utf8'));
  assert.ok(getText(invalid).includes('WARNING'));
  ok('workspace_read reports BOM status and warns on invalid UTF-8');
}

// 7. workspace_search & workspace_glob (including sensitive/escape rejection)
{
  const search = await client.callTool({ name: 'workspace_search', arguments: { query: 'hello world' } });
  assert.equal(search.isError, false);
  const sText = getText(search);
  assert.ok(sText.includes('src/app.js:1:'));
  assert.ok(!sText.includes('node_modules'));
  assert.ok(!sText.includes('SECRET_KEY'));
  assert.ok(!sText.includes('no-leak'));

  const escaped = await client.callTool({ name: 'workspace_search', arguments: { query: 'outside', path: '..' } });
  assert.equal(escaped.isError, true);

  const glob = await client.callTool({ name: 'workspace_glob', arguments: { pattern: '**/*.js' } });
  assert.equal(glob.isError, false);
  const gBody = getText(glob).split('\n').slice(2).join('\n');
  assert.ok(gBody.includes('src/app.js'));
  assert.ok(!gBody.includes('node_modules'));

  const globSensitive = await client.callTool({ name: 'workspace_glob', arguments: { pattern: '**/*' } });
  assert.equal(globSensitive.isError, false);
  const gsBody = getText(globSensitive).split('\n').slice(2).join('\n');
  assert.ok(!gsBody.includes('.env'));
  assert.ok(!gsBody.includes('config/oauth/config.json'));
  ok('workspace_search and workspace_glob enforce skip rules, sensitive filtering and root containment');
}

// 8. Switch workspace to edit mode
{
  const sw = await client.callTool({
    name: 'workspace_set_mode',
    arguments: { workspace: 'project', mode: 'edit', confirm: true },
  });
  assert.equal(sw.isError, false);
  listed = (await client.listTools()).tools;
  names = listed.map((t) => t.name);
  for (const t of ['workspace_write', 'workspace_patch', 'job_start', 'job_status', 'job_output', 'job_kill']) {
    assert.ok(names.includes(t), `missing tool in edit mode: ${t}`);
  }
  for (const tool of listed) assertCleanSchema(tool.inputSchema, tool.name);
  ok('edit mode lists workspace_write/patch and job_* tools with clean schemas');
}

// 9. workspace_write & workspace_patch
{
  const w1 = await client.callTool({
    name: 'workspace_write',
    arguments: { path: 'nested/new.txt', content: 'first line\nsecond line\n' },
  });
  assert.equal(w1.isError, false);
  assert.equal(fs.readFileSync(path.join(root, 'nested', 'new.txt'), 'utf8'), 'first line\nsecond line\n');

  const wBom = await client.callTool({
    name: 'workspace_write',
    arguments: { path: 'nested/with-bom.txt', content: 'hello', bom: true },
  });
  assert.equal(wBom.isError, false);
  const bomBuf = fs.readFileSync(path.join(root, 'nested', 'with-bom.txt'));
  assert.deepEqual([...bomBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

  const wNoOverwrite = await client.callTool({
    name: 'workspace_write',
    arguments: { path: 'nested/new.txt', content: 'nope', overwrite: false },
  });
  assert.equal(wNoOverwrite.isError, true);

  const wEscape = await client.callTool({
    name: 'workspace_write',
    arguments: { path: '../escape.txt', content: 'nope' },
  });
  assert.equal(wEscape.isError, true);

  const wSensitive = await client.callTool({
    name: 'workspace_write',
    arguments: { path: '.env', content: 'HACK=1' },
  });
  assert.equal(wSensitive.isError, true);

  // Exact patch + CRLF preservation + BOM preservation
  const pOk = await client.callTool({
    name: 'workspace_patch',
    arguments: { path: 'src/crlf.txt', search: 'line2\nline3', replace: 'LINE2\nLINE3' },
  });
  assert.equal(pOk.isError, false);
  assert.equal(fs.readFileSync(path.join(root, 'src', 'crlf.txt'), 'utf8'), 'line1\r\nLINE2\r\nLINE3\r\n');

  const pBom = await client.callTool({
    name: 'workspace_patch',
    arguments: { path: 'src/bom.txt', search: 'bom-first', replace: 'BOM-FIRST' },
  });
  assert.equal(pBom.isError, false);
  const patchedBomBuf = fs.readFileSync(path.join(root, 'src', 'bom.txt'));
  assert.deepEqual([...patchedBomBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

  // Mismatched & ambiguous patches leave file untouched
  const dupBefore = fs.readFileSync(path.join(root, 'src', 'dup.txt'), 'utf8');
  const pMiss = await client.callTool({
    name: 'workspace_patch',
    arguments: { path: 'src/dup.txt', search: 'does-not-exist', replace: 'x' },
  });
  assert.equal(pMiss.isError, true);
  assert.equal(fs.readFileSync(path.join(root, 'src', 'dup.txt'), 'utf8'), dupBefore);

  const pAmbig = await client.callTool({
    name: 'workspace_patch',
    arguments: { path: 'src/dup.txt', search: 'alpha', replace: 'OMEGA' },
  });
  assert.equal(pAmbig.isError, true);
  assert.equal(fs.readFileSync(path.join(root, 'src', 'dup.txt'), 'utf8'), dupBefore);

  const pSens = await client.callTool({
    name: 'workspace_patch',
    arguments: { path: '.env', search: 'SECRET_KEY', replace: 'X' },
  });
  assert.equal(pSens.isError, true);
  ok('workspace_write and workspace_patch enforce mode, containment, BOM/CRLF, and safe rejection');
}

// 10. Background jobs: start, poll status, read output, kill, mode gating
{
  const start = await client.callTool({
    name: 'job_start',
    arguments: { kind: 'pwsh', command: '"JOB_OUT_123"', cwd: root },
  });
  assert.equal(start.isError, false);
  const match = getText(start).match(/job_id:\s*(job_[0-9a-f]+)/);
  assert.ok(match, 'expected job_id in job_start output: ' + getText(start));
  const jobId = match[1];

  let done = false;
  for (let i = 0; i < 40; i += 1) {
    await new Promise((r) => setTimeout(r, 150));
    const st = await client.callTool({ name: 'job_status', arguments: { job_id: jobId } });
    if (getText(st).includes('state: completed')) { done = true; break; }
  }
  assert.equal(done, true, 'background pwsh job should complete');

  const out = await client.callTool({ name: 'job_output', arguments: { job_id: jobId, stream: 'stdout' } });
  assert.equal(out.isError, false);
  assert.ok(getText(out).includes('JOB_OUT_123'));

  // Kill a long-running background job
  const longJob = await client.callTool({
    name: 'job_start',
    arguments: { kind: 'pwsh', command: 'Start-Sleep -Seconds 30', cwd: root },
  });
  assert.equal(longJob.isError, false);
  const longId = getText(longJob).match(/job_id:\s*(job_[0-9a-f]+)/)[1];
  const killed = await client.callTool({ name: 'job_kill', arguments: { job_id: longId } });
  assert.equal(killed.isError, false);
  assert.ok(getText(killed).includes('state: cancelled'));

  // Mode gating: agy job denied in edit mode
  const denied = await client.callTool({
    name: 'job_start',
    arguments: { kind: 'agy', prompt: 'hi', cwd: root },
  });
  assert.equal(denied.isError, true);
  assert.ok(getText(denied).includes('allow-all'));
  ok('job_start/status/output/kill work and enforce mode gating');
}

await client.close();
console.log(`NEW FEATURES TEST PASSED (${passed} checks)`);
