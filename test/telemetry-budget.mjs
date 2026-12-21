// Telemetry and output-budget tests: metadata-only tool-call records,
// per-call delivered-text cap, result_id storage and output_read paging.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-telemetry-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
const telemetryLog = path.join(tempDir, 'telemetry.jsonl');

fs.mkdirSync(root, { recursive: true });
// A file big enough to exceed the small test budget, with findable markers.
const lines = [];
for (let i = 1; i <= 1500; i += 1) lines.push(`line ${i} ${'x'.repeat(40)}`);
lines[749] = 'line 750 NEEDLE_MARKER middle of file';
fs.writeFileSync(path.join(root, 'big.txt'), lines.join('\n') + '\n', 'utf8');
fs.writeFileSync(path.join(root, 'small.txt'), 'small content\n', 'utf8');

fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_telemetrytest1',
  clientSecret: 'gcm_cs_telemetry_test_secret_999',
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

const env = {
  ...process.env,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
  GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
  GCM_TELEMETRY_LOG: telemetryLog,
  GCM_OUTPUT_BUDGET_CHARS: '4000',
};
delete env.GCM_MODE;
delete env.GCM_WORKSPACE_ROOTS;
delete env.GCM_TELEMETRY;

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry, '--stdio'],
  cwd: repoRoot,
  env,
  stderr: 'pipe',
});
const client = new Client({ name: 'gcm-telemetry-test', version: '0.1.0' });
await client.connect(transport);

function textOf(result) {
  return (result.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
}

// output_read is listed
const listed = await client.listTools();
assert.ok(listed.tools.some((t) => t.name === 'output_read'), 'output_read must be listed');
ok('output_read is listed');

// Small result passes through untruncated
const small = await client.callTool({ name: 'workspace_read', arguments: { path: 'small.txt' } });
assert.ok(textOf(small).includes('small content'), 'small read returns content');
assert.ok(!textOf(small).includes('result_id='), 'small read is not budgeted');
ok('small output is delivered untruncated');

// Oversized result is budgeted with a result_id
const big = await client.callTool({
  name: 'workspace_read',
  arguments: { path: 'big.txt', max_lines: 1500, max_chars: 200000 },
});
const bigText = textOf(big);
assert.ok(bigText.length <= 4200, `delivered text respects budget, got ${bigText.length}`);
const match = bigText.match(/result_id=(res_[A-Za-z0-9_-]+)/);
assert.ok(match, 'truncated reply carries a result_id');
const resultId = match[1];
assert.ok(bigText.includes('line 1 '), 'head is delivered');
assert.ok(bigText.includes('line 1500'), 'tail is delivered');
ok('oversized output is budgeted to head+tail with result_id');

// output_read paging by offset
const page = await client.callTool({
  name: 'output_read',
  arguments: { result_id: resultId, offset: 4000, max_chars: 2000 },
});
assert.ok(textOf(page).includes('chars=4000-6000'), 'offset page reports its range');
ok('output_read pages by offset');

// output_read pattern search finds the middle marker
const found = await client.callTool({
  name: 'output_read',
  arguments: { result_id: resultId, pattern: 'NEEDLE_MARKER', context_lines: 1 },
});
assert.ok(textOf(found).includes('NEEDLE_MARKER'), 'pattern search finds marker');
assert.ok(textOf(found).includes('pattern_matches=1'), 'pattern search reports match count');
ok('output_read searches by pattern');

// output_read tail
const tail = await client.callTool({
  name: 'output_read',
  arguments: { result_id: resultId, tail: true, max_chars: 1000 },
});
assert.ok(textOf(tail).includes('line 1500'), 'tail read reaches the end');
ok('output_read reads the tail');

// Unknown result_id is a clean error, not a crash
const missing = await client.callTool({
  name: 'output_read',
  arguments: { result_id: 'res_doesnotexist' },
});
assert.equal(missing.isError, true, 'unknown result_id is an error result');
ok('unknown result_id returns a clean error');

// Telemetry: one metadata record per call, no content anywhere
await client.close();
const records = fs.readFileSync(telemetryLog, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
assert.ok(records.length >= 6, `telemetry recorded each call, got ${records.length}`);
for (const r of records) {
  assert.equal(r.event, 'tool_call');
  assert.ok(typeof r.tool === 'string' && r.tool.length > 0);
  assert.ok(Number.isFinite(r.durationMs));
  assert.ok(Number.isFinite(r.argChars));
  assert.ok(Number.isFinite(r.resultChars));
  assert.ok(Number.isFinite(r.deliveredChars));
}
const bigRecord = records.find((r) => r.tool === 'workspace_read' && r.truncated === true);
assert.ok(bigRecord, 'budgeted call is marked truncated in telemetry');
assert.ok(bigRecord.resultChars > bigRecord.deliveredChars, 'telemetry shows original vs delivered size');
assert.equal(bigRecord.resultId, resultId);
const rawLog = fs.readFileSync(telemetryLog, 'utf8');
assert.ok(!rawLog.includes('NEEDLE_MARKER'), 'telemetry never contains result content');
assert.ok(!rawLog.includes('small content'), 'telemetry never contains file content');
assert.ok(!rawLog.includes('big.txt'), 'telemetry never contains argument values');
ok('telemetry records metadata only, with truncation accounting');

console.log(`telemetry-budget: ${passed} checks passed`);
