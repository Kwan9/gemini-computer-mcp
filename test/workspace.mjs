// Workspace tool test: spawns the stdio server with a throwaway workspace root and
// verifies listing/reading plus path-escape and sensitive-file rejection.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const serverEntry = fileURLToPath(new URL('../src/server.js', import.meta.url));
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-workspace-'));
const root = path.join(tempDir, 'project');
fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.writeFileSync(path.join(root, 'src', 'hello.txt'), 'line one\nline two\n');
fs.writeFileSync(path.join(root, '.env'), 'SHOULD_NOT_LEAK=1\n');
fs.writeFileSync(path.join(tempDir, 'outside.txt'), 'outside\n');
process.on('exit', () => {
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry, '--stdio'],
  cwd: fileURLToPath(new URL('..', import.meta.url)),
  env: {
    ...process.env,
    GCM_OAUTH_CONFIG: path.join(tempDir, 'config.json'),
    GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
    GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
    GCM_OAUTH_CREDENTIALS: path.join(tempDir, 'legacy-none.json'),
    GCM_WORKSPACE_ROOTS: root,
  },
  stderr: 'pipe',
});
transport.stderr?.on('data', (d) => process.stderr.write('[server stderr] ' + d));
const client = new Client({ name: 'gcm-workspace-test', version: '0.1.0' });
await client.connect(transport);
const listed = (await client.listTools()).tools;
const names = listed.map((t) => t.name);
for (const name of ['workspace_roots', 'workspace_list', 'workspace_read',
  'workspace_set_mode', 'workspace_add', 'workspace_remove']) {
  if (!names.includes(name)) throw new Error('missing tool: ' + name);
}
for (const name of ['workspace_set_mode', 'workspace_add', 'workspace_remove']) {
  const tool = listed.find((t) => t.name === name);
  if (tool.annotations?.destructiveHint !== true) {
    throw new Error(name + ' must be annotated destructive for client approval');
  }
}
const text = (r) => r.content.map((c) => c.text).join('\n');
if (names.includes('pwsh') || names.includes('agy')) throw new Error('read-only mode must hide shell/delegation tools: ' + names.join(','));
const roots = text(await client.callTool({ name: 'workspace_roots', arguments: {} }));
if (!roots.includes('project')) throw new Error('workspace_roots missing root: ' + roots);
const list = text(await client.callTool({ name: 'workspace_list', arguments: { recursive: true } }));
if (!list.includes('hello.txt')) throw new Error('workspace_list missing file: ' + list);
const read = await client.callTool({ name: 'workspace_read', arguments: { path: 'src/hello.txt' } });
if (read.isError || !text(read).includes('1: line one')) throw new Error('workspace_read failed: ' + text(read));
for (const bad of ['../outside.txt', '.env', path.join(tempDir, 'outside.txt')]) {
  const r = await client.callTool({ name: 'workspace_read', arguments: { path: bad } });
  if (!r.isError || text(r).includes('SHOULD_NOT_LEAK') || text(r).includes('outside\n')) {
    throw new Error('workspace_read should reject: ' + bad);
  }
}
// GCM_WORKSPACE_ROOTS overrides the config file, so live workspace changes
// must be refused instead of silently not taking effect.
const refused = await client.callTool({
  name: 'workspace_add',
  arguments: { path: root, mode: 'edit', confirm: true },
});
if (!refused.isError || !text(refused).includes('GCM_WORKSPACE_ROOTS')) {
  throw new Error('workspace_add must refuse while GCM_WORKSPACE_ROOTS overrides config: ' + text(refused));
}
await client.close();
console.log('WORKSPACE TEST PASSED');
