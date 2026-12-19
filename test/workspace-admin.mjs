// Live workspace/mode switching test: spawns the stdio server with a throwaway
// config in read-only mode and verifies workspace_add / workspace_set_mode /
// workspace_remove apply immediately (tool list reflects the mode), persist to
// the config file, reject unsafe input, and never leak config secrets.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const serverEntry = fileURLToPath(new URL('../src/server.js', import.meta.url));
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-workspace-admin-'));
const project = path.join(tempDir, 'project');
const other = path.join(tempDir, 'other');
fs.mkdirSync(project, { recursive: true });
fs.mkdirSync(other, { recursive: true });
fs.writeFileSync(path.join(project, 'hello.txt'), 'hello\n');
const aFile = path.join(tempDir, 'a-file.txt');
fs.writeFileSync(aFile, 'not a folder\n');
const configFile = path.join(tempDir, 'config.json');
const secret = 'gcm_cs_admin_test_secret_value';
const password = 'admin-test-approval-password';
fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_admintest1',
  clientSecret: secret,
  approvalPassword: password,
  mode: 'read-only',
  workspaceRoots: [],
}, null, 2));
process.on('exit', () => {
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

const env = {
  ...process.env,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
  GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
  GCM_OAUTH_CREDENTIALS: path.join(tempDir, 'legacy-none.json'),
};
delete env.GCM_MODE;
delete env.GCM_WORKSPACE_ROOTS;
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry, '--stdio'],
  cwd: fileURLToPath(new URL('..', import.meta.url)),
  env,
  stderr: 'pipe',
});
transport.stderr?.on('data', (d) => process.stderr.write('[server stderr] ' + d));
const client = new Client({ name: 'gcm-workspace-admin-test', version: '0.1.0' });
await client.connect(transport);

const text = (r) => r.content.map((c) => c.text).join('\n');
async function toolNames() {
  return (await client.listTools()).tools;
}
async function expectError(name, args, why) {
  const r = await client.callTool({ name, arguments: args });
  if (!r.isError) throw new Error(`${name} should reject ${why}: ${text(r)}`);
  if (text(r).includes(secret) || text(r).includes(password)) {
    throw new Error(`${name} leaked a config secret while rejecting ${why}`);
  }
  return r;
}
function savedConfig() {
  return JSON.parse(fs.readFileSync(configFile, 'utf8'));
}

// Admin tools are listed even in read-only mode (otherwise the mode could never
// be raised), marked destructive so clients ask the user to approve, while the
// shell/delegation tools stay hidden.
let tools = await toolNames();
let names = tools.map((t) => t.name);
for (const name of ['workspace_set_mode', 'workspace_add', 'workspace_remove']) {
  const tool = tools.find((t) => t.name === name);
  if (!tool) throw new Error('missing admin tool in read-only mode: ' + name);
  if (tool.annotations?.destructiveHint !== true || tool.annotations?.readOnlyHint !== false) {
    throw new Error(name + ' must be annotated destructive for client approval: ' + JSON.stringify(tool.annotations));
  }
}
const setModeSchema = tools.find((t) => t.name === 'workspace_set_mode').inputSchema;
if (JSON.stringify(setModeSchema.properties.mode.enum) !== JSON.stringify(['read-only', 'edit', 'allow-all'])) {
  throw new Error('workspace_set_mode mode must be an enum: ' + JSON.stringify(setModeSchema));
}
if (names.includes('pwsh') || names.includes('agy')) {
  throw new Error('read-only mode must hide shell/delegation tools: ' + names.join(','));
}

// Safety: explicit confirmation, absolute existing folders only, no fs root.
await expectError('workspace_add', { path: project }, 'missing confirm');
await expectError('workspace_add', { path: 'relative/project', confirm: true }, 'relative path');
await expectError('workspace_add', { path: path.join(tempDir, 'missing'), confirm: true }, 'missing folder');
await expectError('workspace_add', { path: aFile, confirm: true }, 'a file instead of a folder');
await expectError('workspace_add', { path: path.parse(project).root, confirm: true }, 'filesystem root');
await expectError('workspace_set_mode', { mode: 'root', confirm: true }, 'invalid mode');
await expectError('workspace_set_mode', { mode: 'edit' }, 'missing confirm');
await expectError('workspace_remove', { workspace: 'project', confirm: true }, 'unknown workspace');

// Add defaults to read-only, persists, preserves secrets without exposing them.
let r = await client.callTool({ name: 'workspace_add', arguments: { path: project, confirm: true } });
if (r.isError || !text(r).includes('mode=read-only')) throw new Error('workspace_add failed: ' + text(r));
if (text(r).includes(secret) || text(r).includes(password)) throw new Error('workspace_add leaked a config secret');
let saved = savedConfig();
if (saved.workspaceRoots.length !== 1 || saved.workspaceRoots[0].mode !== 'read-only'
    || saved.clientSecret !== secret || saved.approvalPassword !== password) {
  throw new Error('workspace_add did not persist correctly');
}
names = (await toolNames()).map((t) => t.name);
if (names.includes('pwsh')) throw new Error('read-only workspace must not list shell tools');

// Raising the workspace to edit lists shell tools immediately, no restart.
r = await client.callTool({
  name: 'workspace_set_mode',
  arguments: { workspace: 'project', mode: 'edit', confirm: true },
});
if (r.isError || !text(r).includes('mode set to "edit"')) throw new Error('workspace_set_mode failed: ' + text(r));
names = (await toolNames()).map((t) => t.name);
if (!names.includes('pwsh') || names.includes('agy')) {
  throw new Error('edit mode must list shell but not delegation tools: ' + names.join(','));
}
r = await client.callTool({ name: 'pwsh', arguments: { command: '"ADMIN_OK"', cwd: project } });
if (r.isError || !text(r).includes('ADMIN_OK')) throw new Error('pwsh in edit workspace failed: ' + text(r));
// Outside every workspace the global read-only mode still governs.
await expectError('pwsh', { command: '"NOPE"', cwd: other }, 'shell outside an edit workspace');

// Global mode switch: allow-all lists delegation tools; the explicit
// per-workspace mode is preserved in the config file.
r = await client.callTool({ name: 'workspace_set_mode', arguments: { mode: 'allow-all', confirm: true } });
if (r.isError) throw new Error('global workspace_set_mode failed: ' + text(r));
names = (await toolNames()).map((t) => t.name);
if (!names.includes('agy') || !names.includes('dsh')) {
  throw new Error('allow-all must list delegation tools: ' + names.join(','));
}
saved = savedConfig();
if (saved.mode !== 'allow-all' || saved.workspaceRoots[0].mode !== 'edit') {
  throw new Error('global mode change must persist and keep per-workspace mode: ' + JSON.stringify(saved.workspaceRoots));
}

// External config edits are hot-reloaded on the next tools/list.
saved.mode = 'read-only';
saved.workspaceRoots = [{ path: saved.workspaceRoots[0].path, mode: 'read-only' }];
fs.writeFileSync(configFile, JSON.stringify(saved, null, 2));
names = (await toolNames()).map((t) => t.name);
if (names.includes('pwsh') || names.includes('agy')) {
  throw new Error('external config edit must hot-reload to read-only: ' + names.join(','));
}

// Re-adding an existing workspace with a mode updates it; remove only drops
// the configuration entry, never the folder.
r = await client.callTool({ name: 'workspace_add', arguments: { path: project, mode: 'edit', confirm: true } });
if (r.isError || savedConfig().workspaceRoots.length !== 1
    || savedConfig().workspaceRoots[0].mode !== 'edit') {
  throw new Error('re-adding a workspace must update its mode without duplicating: ' + text(r));
}
r = await client.callTool({ name: 'workspace_remove', arguments: { workspace: '0', confirm: true } });
if (r.isError || savedConfig().workspaceRoots.length !== 0) {
  throw new Error('workspace_remove failed: ' + text(r));
}
if (!fs.existsSync(path.join(project, 'hello.txt'))) {
  throw new Error('workspace_remove must not delete the folder');
}
names = (await toolNames()).map((t) => t.name);
if (names.includes('pwsh')) throw new Error('removing the only edit workspace must hide shell tools again');

await client.close();
console.log('WORKSPACE ADMIN TEST PASSED');
