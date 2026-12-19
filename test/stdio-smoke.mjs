// Smoke test for the stdio MCP transport: spawns `node src/server.js --stdio` and talks MCP over stdin/stdout.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const serverEntry = fileURLToPath(new URL('../src/server.js', import.meta.url));
// Use a throwaway config/store so this smoke test never creates the real gitignored runtime files.
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-stdio-smoke-'));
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
    GCM_MODE: 'allow-all',
  },
  stderr: 'pipe',
});
transport.stderr?.on('data', (d) => process.stderr.write('[server stderr] ' + d));
const client = new Client({ name: 'gcm-stdio-smoke', version: '0.1.0' });
await client.connect(transport);
const tools = await client.listTools();
const names = tools.tools.map((t) => t.name);
if (!names.includes('dsh') || !names.includes('pwsh')) throw new Error('missing tools: ' + names.join(','));
const info = await client.callTool({ name: 'environment_info', arguments: {} });
const infoText = info.content.map((c) => c.text).join('\n');
console.log(infoText);
if (!infoText.includes('default_cwd:') || !infoText.includes('executables:')) throw new Error('environment_info output is incomplete');
const r = await client.callTool({ name: 'pwsh', arguments: { command: '"STDIO_OK"' } });
const text = r.content.map((c) => c.text).join('\n');
console.log(text);
if (r.isError || !text.includes('STDIO_OK')) throw new Error('stdio pwsh call failed');
await client.close();
console.log('STDIO SMOKE TEST PASSED');
