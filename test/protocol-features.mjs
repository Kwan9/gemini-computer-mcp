// Protocol-level tests for Resources, Prompts, Progress Notifications,
// Structured Output (outputSchema + structuredContent), and Gemini connector schema compatibility.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ProgressNotificationSchema } from '@modelcontextprotocol/sdk/types.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-protocol-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
const clientSecret = 'gcm_cs_protocol_test_secret_value_999';

fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.mkdirSync(path.join(root, 'config', 'oauth'), { recursive: true });
fs.writeFileSync(path.join(root, 'src', 'hello.js'), 'export const msg = "hello resource";\n', 'utf8');
fs.writeFileSync(path.join(root, '.env'), 'SECRET_ENV=do_not_expose\n', 'utf8');
fs.writeFileSync(path.join(root, 'config', 'oauth', 'config.json'), '{"secret":"no_leak"}\n', 'utf8');
fs.writeFileSync(path.join(tempDir, 'outside.txt'), 'OUTSIDE_DATA\n', 'utf8');

fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_protocoltest1',
  clientSecret,
  mode: 'allow-all',
  workspaceRoots: [{ path: root, mode: 'allow-all' }],
}, null, 2));

process.on('exit', () => {
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

let passed = 0;
function ok(label) {
  passed += 1;
  console.log(`  ok - ${label}`);
}

function assertCleanSchema(obj, label, p = '') {
  if (!obj || typeof obj !== 'object') return;
  for (const [k, v] of Object.entries(obj)) {
    assert.ok(!['$schema', 'additionalProperties', '$defs', 'const', '$ref'].includes(k), `${label} must not contain ${k} at ${p}`);
    if (v && typeof v === 'object') assertCleanSchema(v, label, `${p}.${k}`);
  }
}

function validateSimpleSchema(value, schema, label) {
  if (schema.type === 'object') {
    assert.equal(typeof value, 'object', `${label} must be object`);
    assert.notEqual(value, null, `${label} must not be null`);
    for (const req of schema.required || []) {
      assert.ok(Object.prototype.hasOwnProperty.call(value, req), `${label} missing required key "${req}"`);
    }
    for (const [k, prop] of Object.entries(schema.properties || {})) {
      if (Object.prototype.hasOwnProperty.call(value, k)) validateSimpleSchema(value[k], prop, `${label}.${k}`);
    }
  } else if (schema.type === 'array') {
    assert.ok(Array.isArray(value), `${label} must be array`);
    for (let i = 0; i < value.length; i += 1) validateSimpleSchema(value[i], schema.items, `${label}[${i}]`);
  } else if (schema.type === 'integer') {
    assert.ok(Number.isInteger(value), `${label} must be integer, got ${typeof value} (${value})`);
  } else if (schema.type === 'boolean') {
    assert.equal(typeof value, 'boolean', `${label} must be boolean`);
  } else if (schema.type === 'string') {
    assert.equal(typeof value, 'string', `${label} must be string`);
  }
}

const EXPECTED_TOOLS = [
  'pwsh', 'git_bash', 'wsl', 'run_command', 'agy', 'dsh',
  'workspace_roots', 'workspace_list', 'workspace_read', 'workspace_search', 'workspace_glob',
  'workspace_write', 'workspace_patch',
  'workspace_batch_read', 'workspace_batch_search', 'workspace_overview', 'git_diff_summary',
  'workspace_check', 'symbol_context', 'workspace_checkpoint', 'usage_stats',
  'workspace_set_mode', 'workspace_add', 'workspace_remove',
  'job_start', 'job_list', 'job_status', 'job_output', 'job_kill', 'job_cleanup',
  'output_read', 'environment_info',
];

// --- Stdio client tests ---
const stdioEnv = {
  ...process.env,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store-stdio.json'),
  GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token-stdio.json'),
};
delete stdioEnv.GCM_MODE;
delete stdioEnv.GCM_WORKSPACE_ROOTS;

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry, '--stdio'],
  cwd: repoRoot,
  env: stdioEnv,
  stderr: 'pipe',
});
const client = new Client({ name: 'gcm-protocol-test', version: '0.1.0' });
await client.connect(transport);

// 1. Capabilities
const caps = client.getServerCapabilities();
assert.ok(caps?.resources, 'server must declare capabilities.resources');
assert.ok(caps?.prompts, 'server must declare capabilities.prompts');
ok('initialize declares capabilities.resources and capabilities.prompts');

// 2. All 49 tools preserved & all inputSchema/outputSchema clean
const tools = (await client.listTools()).tools;
const toolNames = tools.map((t) => t.name);
for (const name of EXPECTED_TOOLS) assert.ok(toolNames.includes(name), `missing expected tool: ${name}`);
for (const tool of tools) {
  assertCleanSchema(tool.inputSchema, `${tool.name}.inputSchema`);
  if (tool.outputSchema) assertCleanSchema(tool.outputSchema, `${tool.name}.outputSchema`);
}
ok(`all ${EXPECTED_TOOLS.length} tools preserved and inputSchema/outputSchema are connector-clean`);

// 3. Resources
const resList = (await client.listResources()).resources;
const uris = resList.map((r) => r.uri);
assert.ok(uris.includes('gcm://workspaces'));
assert.ok(uris.includes('gcm://environment'));
assert.ok(uris.includes('gcm://jobs'));

const templates = (await client.listResourceTemplates()).resourceTemplates;
assert.ok(templates.some((t) => t.uriTemplate === 'gcm://workspace/{workspace}/{path}'));

const wsRes = await client.readResource({ uri: 'gcm://workspaces' });
assert.ok(!wsRes.contents[0].text.includes(clientSecret));
assert.equal(JSON.parse(wsRes.contents[0].text).count, 1);

const envRes = await client.readResource({ uri: 'gcm://environment' });
assert.ok(!envRes.contents[0].text.includes(clientSecret));
assert.equal(JSON.parse(envRes.contents[0].text).server, 'gemini-computer-mcp');

const jobsRes = await client.readResource({ uri: 'gcm://jobs' });
assert.equal(typeof JSON.parse(jobsRes.contents[0].text).count, 'number');

const fileRes = await client.readResource({ uri: 'gcm://workspace/project/src%2Fhello.js' });
assert.ok(fileRes.contents[0].text.includes('hello resource'));
assert.ok(fileRes.contents[0].mimeType.includes('javascript'));

for (const badUri of [
  'gcm://workspace/project/%2e%2e/outside.txt',
  'gcm://workspace/project/%252e%252e/outside.txt',
  'gcm://workspace/project/src%5chello.js',
  'gcm://workspace/project/src%00hello.js',
  'gcm://workspace/project/%E0%A4%A',
  'gcm://workspace/project/.env',
  'gcm://workspace/project/config%2Foauth%2Fconfig.json',
]) {
  let threw = false;
  try { await client.readResource({ uri: badUri }); } catch { threw = true; }
  assert.equal(threw, true, `resources/read must reject unsafe URI: ${badUri}`);
}
ok('resources/list, templates/list, and resources/read enforce containment, decoding and sensitive-file checks');

// 4. Prompts
const promptList = (await client.listPrompts()).prompts;
for (const p of ['review-workspace', 'summarize-file', 'git-status-check', 'safe-test-plan']) {
  assert.ok(promptList.some((x) => x.name === p), `missing prompt: ${p}`);
}
const pRes = await client.getPrompt({ name: 'summarize-file', arguments: { path: 'src/hello.js', workspace: 'project' } });
assert.ok(pRes.messages[0].content.text.includes('src/hello.js'));
assert.ok(pRes.messages[0].content.text.toLowerCase().includes('do not modify'));

let missingArgThrew = false;
try { await client.getPrompt({ name: 'summarize-file', arguments: {} }); } catch { missingArgThrew = true; }
assert.equal(missingArgThrew, true, 'summarize-file must require path');
ok('prompts/list and prompts/get validate args and return safe prompts');

// 5. Progress notifications on stdio (WITH vs WITHOUT progressToken)
const progressEvents = [];
client.setNotificationHandler(ProgressNotificationSchema, (notif) => {
  progressEvents.push(notif.params);
});
const withProg = await client.callTool({
  name: 'pwsh',
  arguments: { command: 'Start-Sleep -Milliseconds 150; "PROG_OK"', cwd: root },
  _meta: { progressToken: 'tok-123' },
});
assert.equal(withProg.isError, false);
assert.ok(progressEvents.length >= 1, 'stdio client with progressToken should receive notifications/progress');
assert.ok(progressEvents.every((e) => e.progressToken === 'tok-123'));

const beforeCount = progressEvents.length;
const noProg = await client.callTool({
  name: 'pwsh',
  arguments: { command: '"NO_PROG_OK"', cwd: root },
});
assert.equal(noProg.isError, false);
assert.equal(progressEvents.length, beforeCount, 'call without progressToken must not emit notifications/progress');
ok('stdio progress notifications work with progressToken and stay silent without it');

// 6. Structured output validation across all 8 tools with outputSchema
const schemaMap = new Map(tools.filter((t) => t.outputSchema).map((t) => [t.name, t.outputSchema]));
for (const name of ['workspace_roots', 'workspace_list', 'workspace_search', 'workspace_glob', 'job_list', 'job_status', 'job_cleanup', 'environment_info']) {
  assert.ok(schemaMap.has(name), `expected outputSchema on ${name}`);
}

const jobStart = await client.callTool({ name: 'job_start', arguments: { kind: 'pwsh', command: '"STRUCT_JOB"', cwd: root } });
const jobId = jobStart.content[0].text.match(/job_id:\s*(job_[0-9a-f]+)/)[1];

const structuredCalls = [
  ['workspace_roots', {}],
  ['workspace_list', { workspace: 'project' }],
  ['workspace_search', { workspace: 'project', query: 'hello' }],
  ['workspace_glob', { workspace: 'project', pattern: '**/*.js' }],
  ['job_list', { state: 'all' }],
  ['job_status', { job_id: jobId, wait_sec: 10 }],
  ['job_cleanup', { job_id: jobId }],
  ['environment_info', {}],
];
for (const [name, args] of structuredCalls) {
  const res = await client.callTool({ name, arguments: args });
  assert.equal(res.isError, false, `${name} failed`);
  assert.ok(res.content?.length >= 1 && res.content[0].text.length > 0, `${name} missing plain-text content fallback`);
  assert.ok(res.structuredContent !== undefined, `${name} missing structuredContent`);
  validateSimpleSchema(res.structuredContent, schemaMap.get(name), name);
}
ok('all 8 tools with outputSchema return valid structuredContent and plain-text fallback');

await client.close();

// 7. Stateless HTTP graceful degradation with progressToken
{
  const port = 18500 + Math.floor(Math.random() * 1000);
  const storeFile = path.join(tempDir, 'oauth-store-http.json');
  const child = spawn(process.execPath, [serverEntry, '--http'], {
    cwd: repoRoot,
    env: {
      ...process.env,
      GCM_PORT: String(port),
      GCM_HOST: '127.0.0.1',
      GCM_OAUTH_CONFIG: configFile,
      GCM_OAUTH_STORE: storeFile,
      GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token-http.json'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    const base = `http://127.0.0.1:${port}`;
    let ready = false;
    for (let i = 0; i < 40; i += 1) {
      try { const r = await fetch(`${base}/health`); if (r.ok) { ready = true; break; } } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.equal(ready, true, 'HTTP server did not start');

    const tokenRes = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: 'gcm_cli_protocoltest1',
        client_secret: clientSecret,
        scope: 'mcp:tools',
        resource: `${base}/mcp`,
      }),
    });
    const { access_token: token } = await tokenRes.json();
    assert.ok(token, 'failed to obtain OAuth access token');

    const httpTransport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${token}` } },
    });
    const httpClient = new Client({ name: 'gcm-http-protocol-test', version: '0.1.0' });
    await httpClient.connect(httpTransport);

    const r = await httpClient.callTool({
      name: 'environment_info',
      arguments: {},
      _meta: { progressToken: 'http-tok-1' },
    });
    assert.equal(r.isError, false);
    assert.ok(r.structuredContent?.server === 'gemini-computer-mcp');
    await httpClient.close();
    ok('stateless HTTP gracefully ignores progressToken without error and returns structuredContent');
  } finally {
    child.kill('SIGKILL');
  }
}

console.log(`PROTOCOL FEATURES TEST PASSED (${passed} checks)`);
