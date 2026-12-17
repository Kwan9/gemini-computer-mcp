// Smoke test for the Streamable HTTP MCP endpoint using the official MCP SDK client.
// Usage: node test/smoke.mjs [--all]
// Requires the server to be running: npm start (or node src/server.js --http)
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ensureOAuthConfig, DEFAULT_PUBLIC_URL } from '../src/config.js';

const all = process.argv.includes('--all');
const url = new URL(process.env.GCM_URL || `${DEFAULT_PUBLIC_URL}/mcp`);
const cfg = ensureOAuthConfig();

// Obtain a fresh OAuth 2.1 access token through the standard client_credentials grant,
// using the provisioned confidential client written by the server (oauth-credentials.json).
let token = process.env.GCM_OAUTH_ACCESS_TOKEN;
if (!token) {
  const tokenEndpoint = process.env.GCM_TOKEN_ENDPOINT || `${DEFAULT_PUBLIC_URL}/oauth/token`;
  const tokenRes = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret,
      scope: cfg.scope, resource: url.toString(),
    }).toString(),
  });
  const tokenJson = await tokenRes.json();
  if (!tokenRes.ok || !tokenJson.access_token) throw new Error('OAuth client_credentials failed: ' + JSON.stringify(tokenJson));
  token = tokenJson.access_token;
}

function check(cond, message) {
  if (!cond) throw new Error('ASSERT FAILED: ' + message);
  console.log('  ok - ' + message);
}

const unauth = await fetch(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'unauth', version: '1' } } }),
});
check(unauth.status === 401, `unauthenticated POST is rejected with 401 (got ${unauth.status})`);
check((unauth.headers.get('www-authenticate') || '').includes('resource_metadata='), '401 advertises OAuth resource_metadata');

const transport = new StreamableHTTPClientTransport(url, {
  requestInit: { headers: { Authorization: `Bearer ${token}` } },
});
const client = new Client({ name: 'gcm-smoke', version: '0.1.0' });
await client.connect(transport);
console.log('connected:', JSON.stringify(client.getServerVersion()));

const listed = await client.listTools();
const names = listed.tools.map((t) => t.name);
console.log('tools:', names.join(', '));
for (const expected of ['pwsh', 'git_bash', 'wsl', 'run_command', 'agy', 'dsh', 'environment_info']) {
  check(names.includes(expected), `tool listed: ${expected}`);
}
const rawSchemas = JSON.stringify(listed.tools.map((t) => t.inputSchema));
for (const forbidden of ['"$schema"', '"additionalProperties"', '"$defs"', '"const"', '"$ref"']) {
  check(!rawSchemas.includes(forbidden), `tool schemas avoid Gemini-hostile keyword ${forbidden}`);
}

async function call(name, args) {
  const res = await client.callTool({ name, arguments: args });
  const text = res.content.filter((c) => c.type === 'text').map((c) => c.text).join('\n');
  console.log(`\n[${name}] isError=${res.isError} :: ${text.slice(0, 600).replace(/\n/g, '\n  ')}`);
  return { res, text };
}

let r = await call('environment_info', {});
check(!r.res.isError && r.text.includes('gemini-computer-mcp'), 'environment_info works');
const infoText = r.text;
const has = (label) => infoText.split('\n').some((line) => line.trim().startsWith(label) && !line.includes('NOT FOUND'));
const hasPwsh = has('pwsh (PowerShell 7 only):');
const hasGitBash = has('git_bash:');
const hasWsl = has('wsl:');

if (hasPwsh) {
  r = await call('pwsh', { command: '$PSVersionTable.PSVersion.ToString(); "PWSH_OK"' });
  check(!r.res.isError && r.text.includes('PWSH_OK') && r.text.includes('7.'), 'pwsh runs PowerShell 7');
} else {
  console.log('  skip - pwsh not found in this environment');
}

if (hasGitBash) {
  r = await call('git_bash', { command: 'echo GITBASH_OK; pwd; uname -o' });
  check(!r.res.isError && r.text.includes('GITBASH_OK'), 'git_bash runs');
} else {
  console.log('  skip - git_bash not found in this environment');
}

if (hasWsl) {
  r = await call('wsl', { command: 'echo WSL_OK; whoami; uname -s' });
  check(!r.res.isError && r.text.includes('WSL_OK'), 'wsl runs Linux command');
} else {
  console.log('  skip - wsl not found in this environment');
}

if (hasPwsh) {
  r = await call('run_command', { shell: 'pwsh', command: '"RUNCMD_OK"' });
  check(!r.res.isError && r.text.includes('RUNCMD_OK'), 'run_command dispatches');

  r = await call('pwsh', { command: 'Write-Error boom; exit 7' });
  check(r.res.isError === true && /exit_code=7/.test(r.text), 'non-zero exit is surfaced as isError');

  r = await call('pwsh', { command: 'Start-Sleep -Seconds 5', timeout_sec: 1 });
  check(r.res.isError === true && r.text.includes('TIMED OUT'), 'timeout kills the process');
}

if (all) {
  console.log('\n--- slow / external agents ---');
  const agy = await call('agy', { prompt: 'Reply with exactly: AGY_OK', timeout_sec: 90 });
  console.log('agy isError:', agy.res.isError);
  const dsh = await call('dsh', { prompt: 'Reply with exactly: DSH_OK', timeout_sec: 120 });
  console.log('dsh isError:', dsh.res.isError);
}

await client.close();
console.log('\nSMOKE TEST PASSED');
