// Generic workflow engine tests: run_verify profiles, task state machine,
// runtime health, LSP queries, file leases, atomic multi-patch, mechanical
// fixes, commit planning, project memory, ripgrep engine and search cache.
// All project-specific values come from test config/arguments, not code.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-generic-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
const profilesFile = path.join(tempDir, 'verify-profiles.json');
const fakeLsp = path.join(tempDir, 'fake-lsp.mjs');

fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.writeFileSync(path.join(root, 'src', 'a.txt'), 'alpha NEEDLE   \nbeta\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'b.txt'), 'gamma NEEDLE\n', 'utf8');
fs.writeFileSync(path.join(root, 'app.log'), 'INFO start\nERROR boom happened\nINFO end\n', 'utf8');

const git = spawnSync('git', ['-C', root, 'init', '-q'], { encoding: 'utf8' });
const hasGit = !git.error && git.status === 0;
if (hasGit) {
  spawnSync('git', ['-C', root, 'config', 'user.email', 'test@example.com']);
  spawnSync('git', ['-C', root, 'config', 'user.name', 'Test']);
  spawnSync('git', ['-C', root, 'add', '-A']);
  spawnSync('git', ['-C', root, 'commit', '-qm', 'init']);
}

fs.writeFileSync(profilesFile, JSON.stringify({
  demo: {
    steps: [
      { name: 'build', shell: 'gitbash', command: 'echo "src/main.cpp(12,5): error C2065: undeclared identifier"; echo "src/main.cpp:20:3: error: expected semicolon"; exit 1' },
      { name: 'never', shell: 'gitbash', command: 'echo should-not-run' },
    ],
  },
  okprofile: { steps: [{ name: 'echo', shell: 'gitbash', command: 'echo all-good' }] },
}, null, 2));

fs.writeFileSync(fakeLsp, `
let buffer = Buffer.alloc(0);
process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  while (true) {
    const headerEnd = buffer.indexOf('\\r\\n\\r\\n');
    if (headerEnd === -1) break;
    const header = buffer.subarray(0, headerEnd).toString('utf8');
    const length = Number(header.match(/Content-Length:\\s*(\\d+)/i)[1]);
    if (buffer.length < headerEnd + 4 + length) break;
    const body = buffer.subarray(headerEnd + 4, headerEnd + 4 + length).toString('utf8');
    buffer = buffer.subarray(headerEnd + 4 + length);
    const message = JSON.parse(body);
    if (message.method === 'textDocument/didOpen') {
      const note = JSON.stringify({ jsonrpc: '2.0', method: 'textDocument/publishDiagnostics',
        params: { uri: message.params.textDocument.uri, diagnostics: [{ range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } }, severity: 2, message: 'demo warning' }] } });
      process.stdout.write('Content-Length: ' + Buffer.byteLength(note) + '\\r\\n\\r\\n' + note);
    }
    if (message.id === undefined) continue;
    let result = null;
    if (message.method === 'initialize') result = { capabilities: {} };
    if (message.method === 'textDocument/definition') {
      result = [{ uri: message.params.textDocument.uri, range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } } }];
    }
    if (message.method === 'textDocument/rename') {
      result = { changes: { [message.params.textDocument.uri]: [{ range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } }, newText: message.params.newName }] } };
    }
    if (message.method === 'textDocument/formatting') {
      result = [{ range: { start: { line: 0, character: 0 }, end: { line: 1, character: 0 } }, newText: 'formatted\\n' }];
    }
    if (message.method === 'textDocument/documentSymbol') {
      result = [{ name: 'alpha', kind: 12, range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } }, selectionRange: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } } }];
    }
    const payload = JSON.stringify({ jsonrpc: '2.0', id: message.id, result });
    process.stdout.write('Content-Length: ' + Buffer.byteLength(payload) + '\\r\\n\\r\\n' + payload);
  }
});
`, 'utf8');

fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_generictest1',
  clientSecret: 'gcm_cs_generic_test_secret_999',
  mode: 'edit',
  workspaceRoots: [{ path: root, mode: 'edit' }],
}, null, 2));

process.on('exit', () => {
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

let passed = 0;
function ok(label) { passed += 1; console.log(`  ok - ${label}`); }

const env = {
  ...process.env,
  GCM_OAUTH_CONFIG: configFile,
  GCM_OAUTH_STORE: path.join(tempDir, 'oauth-store.json'),
  GCM_OAUTH_TOKEN_CACHE: path.join(tempDir, 'oauth-token.json'),
  GCM_TELEMETRY_LOG: path.join(tempDir, 'telemetry.jsonl'),
  GCM_VERIFY_PROFILES: profilesFile,
  GCM_LSP_COMMAND: process.execPath,
  GCM_LSP_ARGS: JSON.stringify([fakeLsp]),
};
if (fs.existsSync('/bin/bash')) env.GCM_GIT_BASH = '/bin/bash';
delete env.GCM_MODE;
delete env.GCM_WORKSPACE_ROOTS;
delete env.GCM_TOOL_PROFILE;

const transport = new StdioClientTransport({
  command: process.execPath, args: [serverEntry, '--stdio'], cwd: repoRoot, env, stderr: 'pipe',
});
const client = new Client({ name: 'gcm-generic-test', version: '0.1.0' });
await client.connect(transport);

function textOf(result) {
  return (result.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
}
async function call(name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  return { result, text: textOf(result) };
}

const listed = await client.listTools();
const names = listed.tools.map((t) => t.name);
for (const name of ['run_verify', 'workspace_task', 'runtime_health', 'lsp_symbol', 'file_lease',
  'workspace_patch_multi', 'workspace_fix', 'commit_plan', 'project_memory', 'workspace_codemod',
  'code_intel', 'workspace_util', 'ops_tools', 'brief_lint', 'codemod_recipe']) {
  assert.ok(names.includes(name), `${name} must be listed`);
}
assert.equal(names.length, 46, `expected 46 tools in edit mode (agy/dsh hidden), got ${names.length}`);
ok('generic tools are listed (45 in edit mode, 48 in allow-all)');

// run_verify: operator profiles only, compiler errors parsed, stop on failure
const profileList = await call('run_verify', {});
assert.ok(profileList.text.includes('demo') && profileList.text.includes('okprofile'), 'profiles listed');
if (fs.existsSync('/bin/bash')) {
  const verify = await call('run_verify', { profile: 'demo' });
  assert.ok(verify.text.includes('src/main.cpp:12:5: error: C2065'), `MSVC error parsed: ${verify.text}`);
  assert.ok(verify.text.includes('src/main.cpp:20:3: error'), 'gcc/clang error parsed');
  assert.ok(!verify.text.includes('should-not-run'), 'stops after failing step');
  assert.ok(verify.text.includes('result=FAIL'), 'overall FAIL reported');
  const verifyOk = await call('run_verify', { profile: 'okprofile' });
  assert.ok(verifyOk.text.includes('result=PASS'), 'passing profile reported');
}
const unknownProfile = await call('run_verify', { profile: 'nope' });
assert.ok(unknownProfile.result.isError && unknownProfile.text.includes('unknown verify profile'), 'unknown profile rejected');
ok('run_verify runs operator profiles and parses compiler errors');

// Task state machine
const created = await call('workspace_task', {
  action: 'create', title: 'Fix the thing', assignee: 'agent-a', reviewer: 'agent-b',
  expected_files: ['src/a.txt'], do_not_touch: ['src/b.txt'],
  verification: ['npm test'], acceptance: ['tests pass'],
});
const taskId = created.text.match(/task_id: (\S+)/)[1];
assert.ok(taskId.startsWith('task_'), 'task id issued');
fs.appendFileSync(path.join(root, 'src', 'a.txt'), 'changed\n', 'utf8');
fs.appendFileSync(path.join(root, 'src', 'b.txt'), 'oops\n', 'utf8');
if (hasGit) {
  const verifyDiff = await call('workspace_task', { action: 'verify_diff', task_id: taskId });
  assert.ok(verifyDiff.text.includes('FORBIDDEN'), `do_not_touch violation flagged: ${verifyDiff.text}`);
  assert.ok(verifyDiff.text.includes('result=MISMATCH'), 'mismatch reported');
}
const report = await call('workspace_task', {
  action: 'report', task_id: taskId, submitted_by: 'agent-a',
  report: {
    files_changed: ['src/a.txt'],
    verification: [{ command: 'npm test', exit_code: 0 }],
    checks: ['bom ok'], unverified: ['ios build'],
  },
});
assert.ok(report.text.includes('report accepted') && report.text.includes('UNVERIFIED: ios build'), 'report schema accepted');
const report2 = await call('workspace_task', {
  action: 'report', task_id: taskId, submitted_by: 'agent-b',
  report: { files_changed: ['src/a.txt', 'src/b.txt'], verification: [{ command: 'npm test', exit_code: 1 }] },
});
assert.ok(report2.text.includes('FAILED: npm test'), 'failed verification surfaced');
const compared = await call('workspace_task', { action: 'compare_reports', task_id: taskId });
assert.ok(compared.text.includes('file disagreement: src/b.txt'), `report disagreement flagged: ${compared.text}`);
const badReport = await call('workspace_task', {
  action: 'report', task_id: taskId,
  report: { files_changed: [], verification: [{ command: 'npm test' }] },
});
assert.ok(badReport.result.isError, 'report without exit_code rejected');
ok('workspace_task brief/report/verify_diff/compare_reports work');

// Runtime health: process, port, log
const server = net.createServer(() => {});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const openPort = server.address().port;
const health = await call('runtime_health', {
  processes: [{ pattern: 'node', min_count: 1 }, { pattern: 'no-such-process-xyz', min_count: 1 }],
  ports: [{ host: '127.0.0.1', port: openPort }, { host: '127.0.0.1', port: 1 }],
  log_files: [{ path: 'app.log' }],
});
server.close();
assert.ok(health.text.includes('port 127.0.0.1:' + openPort + ': open'), 'open port detected');
assert.ok(health.text.includes('CLOSED'), 'closed port flagged');
assert.ok(health.text.includes('ERROR boom happened'), 'log error surfaced');
assert.ok(health.text.includes('result=PROBLEMS'), 'problems summarized');
ok('runtime_health checks processes, ports and logs');

// LSP symbol queries against a fake language server
const definition = await call('lsp_symbol', { action: 'definition', path: 'src/a.txt', line: 1, character: 1 });
assert.ok(definition.text.includes('locations=1') && definition.text.includes('src/a.txt:1:1'), `definition resolved: ${definition.text}`);
const symbols = await call('lsp_symbol', { action: 'symbols', path: 'src/a.txt' });
assert.ok(symbols.text.includes('alpha'), 'document symbols listed');
ok('lsp_symbol definition/symbols work with a configured server');

// File leases block foreign edits
const lease = await call('file_lease', { action: 'acquire', owner: 'agent-a', paths: ['src/a.txt'] });
assert.ok(lease.text.includes('acquired=1'), 'lease acquired');
const conflict = await call('file_lease', { action: 'acquire', owner: 'agent-b', paths: ['src/a.txt'] });
assert.ok(conflict.result.isError && conflict.text.includes('DENIED'), 'conflicting lease denied');
const blockedPatch = await call('workspace_patch', { path: 'src/a.txt', search: 'beta', replace: 'BETA' });
assert.ok(blockedPatch.result.isError && blockedPatch.text.includes('leased by "agent-a"'), 'foreign patch blocked by lease');
const ownPatch = await call('workspace_patch', { path: 'src/a.txt', search: 'beta', replace: 'BETA', lease_owner: 'agent-a' });
assert.ok(!ownPatch.result.isError, 'lease owner can patch');
await call('file_lease', { action: 'release', owner: 'agent-a', paths: ['src/a.txt'] });
ok('file_lease acquire/conflict/enforcement/release work');

// Atomic multi-patch: all-or-nothing
const multi = await call('workspace_patch_multi', {
  items: [
    { path: 'src/a.txt', search: 'alpha', replace: 'ALPHA' },
    { path: 'src/b.txt', search: 'gamma', replace: 'GAMMA' },
  ],
});
assert.ok(multi.text.includes('patched files=2'), 'multi patch applied');
const multiFail = await call('workspace_patch_multi', {
  items: [
    { path: 'src/a.txt', search: 'ALPHA', replace: 'alpha' },
    { path: 'src/b.txt', search: 'NOT-PRESENT', replace: 'x' },
  ],
});
assert.ok(multiFail.result.isError, 'multi patch with a bad item fails');
assert.ok(fs.readFileSync(path.join(root, 'src', 'a.txt'), 'utf8').includes('ALPHA'), 'failed multi patch wrote nothing');
ok('workspace_patch_multi is atomic');

// CRLF fallback: LF search text against a CRLF file (Windows sources)
fs.writeFileSync(path.join(root, 'src', 'crlf.txt'), 'one\r\ntwo\r\nthree\r\n');
const multiCrlf = await call('workspace_patch_multi', {
  items: [{ path: 'src/crlf.txt', search: 'one\ntwo', replace: 'ONE\nTWO' }],
});
assert.ok(!multiCrlf.result.isError, `multi patch CRLF fallback: ${multiCrlf.text}`);
assert.equal(fs.readFileSync(path.join(root, 'src', 'crlf.txt'), 'utf8'), 'ONE\r\nTWO\r\nthree\r\n', 'CRLF preserved');
ok('workspace_patch_multi CRLF fallback works');

// Mechanical fixes: dry-run default, then apply
const fixDry = await call('workspace_fix', { path: 'src/a.txt', fixes: { trailing_whitespace: true, bom: true, bom_extensions: ['.txt'] } });
assert.ok(fixDry.text.includes('dry_run=true') && fixDry.text.includes('changed=1'), `fix preview: ${fixDry.text}`);
assert.ok(!fs.readFileSync(path.join(root, 'src', 'a.txt')).subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'dry run wrote nothing');
const fixApply = await call('workspace_fix', { path: 'src/a.txt', dry_run: false, fixes: { trailing_whitespace: true, bom: true, bom_extensions: ['.txt'], final_newline: true } });
assert.ok(fixApply.text.includes('changed=1'), 'fix applied');
const fixed = fs.readFileSync(path.join(root, 'src', 'a.txt'));
assert.ok(fixed.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'BOM added');
assert.ok(!fixed.toString('utf8').includes('   \n'), 'trailing whitespace removed');
ok('workspace_fix previews then applies BOM/whitespace fixes');

// Commit plan with secret scan (plan only)
if (hasGit) {
  fs.appendFileSync(path.join(root, 'src', 'b.txt'), 'const apiKey = "sk-1234567890abcdefghij";\n', 'utf8');
  const plan = await call('commit_plan', {});
  assert.ok(plan.text.includes('batch 1'), 'batches planned');
  assert.ok(plan.text.includes('SECRET WARNING'), `secret flagged: ${plan.text}`);
  assert.ok(plan.text.includes('result=BLOCKED'), 'plan blocked on secret');
  const status = spawnSync('git', ['-C', root, 'status', '--porcelain'], { encoding: 'utf8' });
  assert.ok(!/^[MADRC]/.test(status.stdout), 'nothing was staged');
}
ok('commit_plan groups changes and blocks on secrets without staging');

// Project memory
const note = await call('project_memory', { action: 'add', text: 'Build needs the legacy SDK path', tags: ['build'] });
const noteId = note.text.match(/note_[0-9a-f]+/)[0];
const found = await call('project_memory', { action: 'search', query: 'legacy SDK' });
assert.ok(found.text.includes('matched=1'), 'note searchable');
const deleteNoConfirm = await call('project_memory', { action: 'delete', note_id: noteId });
assert.ok(deleteNoConfirm.result.isError, 'delete needs confirm');
const deleted = await call('project_memory', { action: 'delete', note_id: noteId, confirm: true });
assert.ok(deleted.text.includes('deleted'), 'note deleted');
ok('project_memory add/search/delete work');

// Search cache + engine selection
const cached1 = await call('workspace_search', { query: 'NEEDLE', output_mode: 'count', cache_ttl_sec: 60 });
const cached2 = await call('workspace_search', { query: 'NEEDLE', output_mode: 'count', cache_ttl_sec: 60 });
assert.ok(cached1.text.includes('total_matches: 2'), `count via engine: ${cached1.text}`);
assert.ok(cached2.text.includes('cached result'), 'second identical search served from cache');
const nodeEngine = await call('workspace_search', { query: 'NEEDLE', output_mode: 'count', engine: 'node' });
assert.ok(nodeEngine.text.includes('total_matches: 2'), 'node engine still works');
ok('search cache and engine selection work');


// Codemod: preview, capture-group replacement, atomic apply, limits
fs.writeFileSync(path.join(root, 'src', 'c.txt'), 'call oldApi(1) and oldApi(2)\n', 'utf8');
const codemodDry = await call('workspace_codemod', {
  pattern: 'oldApi\\((\\d+)\\)', replacement: 'newApi($1, true)', glob: 'src/*.txt',
});
assert.ok(codemodDry.text.includes('dry_run=true') && codemodDry.text.includes('replacements=2'),
  `codemod preview counts: ${codemodDry.text}`);
assert.ok(codemodDry.text.includes('newApi(1, true)'), 'codemod preview shows after line');
assert.ok(fs.readFileSync(path.join(root, 'src', 'c.txt'), 'utf8').includes('oldApi(1)'), 'dry run wrote nothing');
const codemodApply = await call('workspace_codemod', {
  pattern: 'oldApi\\((\\d+)\\)', replacement: 'newApi($1, true)', glob: 'src/*.txt', dry_run: false,
});
assert.ok(codemodApply.text.includes('dry_run=false') && codemodApply.text.includes('files_changed=1'), 'codemod applied');
assert.equal(fs.readFileSync(path.join(root, 'src', 'c.txt'), 'utf8'),
  'call newApi(1, true) and newApi(2, true)\n', 'capture groups substituted');
const codemodLimit = await call('workspace_codemod', {
  pattern: 'NEEDLE', replacement: 'FOUND', is_regex: false, max_files: 1, dry_run: false,
});
assert.ok(codemodLimit.result.isError && codemodLimit.text.includes('max_files'),
  `codemod limit enforced: ${codemodLimit.text}`);
assert.ok(fs.readFileSync(path.join(root, 'src', 'a.txt'), 'utf8').includes('NEEDLE'),
  'over-limit codemod wrote nothing');
const codemodEmpty = await call('workspace_codemod', { pattern: 'x*', replacement: 'y' });
assert.ok(codemodEmpty.result.isError, 'empty-matching pattern rejected');
ok('workspace_codemod previews, applies atomically and enforces limits');


// Consolidated engines: code_intel, workspace_util, ops_tools, brief_lint, recipes, queue, LSP deep
fs.writeFileSync(path.join(root, 'src', 'd.txt'), 'TODO fix this\nFIXME later\n#include "a.txt"\nint helperFn() { return 1; }\n', 'utf8');
fs.mkdirSync(path.join(root, 'copy'), { recursive: true });
fs.copyFileSync(path.join(root, 'src', 'b.txt'), path.join(root, 'copy', 'b.txt'));
fs.writeFileSync(path.join(root, 'copy', 'extra.txt'), 'extra\n', 'utf8');
const doctor = await call('ops_tools', { action: 'config_doctor' });
assert.ok(doctor.text.includes('config_doctor') && doctor.text.includes('verify_profiles='), 'config doctor reports');
const auditSearch = await call('ops_tools', { action: 'audit_search', tool: 'workspace_codemod' });
assert.ok(auditSearch.text.includes('audit_search'), 'audit search runs');
const changelog = await call('ops_tools', { action: 'changelog' });
assert.ok(changelog.text.includes('changelog'), 'changelog runs');
fs.writeFileSync(path.join(root, 'results.xml'),
  '<testsuite><testcase name="ok1"></testcase><testcase name="bad1"><failure message="boom"/></testcase></testsuite>', 'utf8');
const testResults = await call('ops_tools', { action: 'test_results', path: 'results.xml' });
assert.ok(testResults.text.includes('total=2') && testResults.text.includes('FAILED: bad1'), `test results parsed: ${testResults.text}`);
const watchStart = await call('ops_tools', { action: 'watch', mode: 'start', path: 'src' });
const watchId = watchStart.text.match(/watch_[0-9a-f]+/)[0];
fs.appendFileSync(path.join(root, 'src', 'd.txt'), 'changed\n', 'utf8');
await new Promise((resolve) => setTimeout(resolve, 600));
const watchEvents = await call('ops_tools', { action: 'watch', mode: 'events', watch_id: watchId });
assert.ok(watchEvents.text.includes('watch events'), `watch events readable: ${watchEvents.text}`);
await call('ops_tools', { action: 'watch', mode: 'stop', watch_id: watchId });
ok('ops_tools doctor/audit/changelog/test_results/watch work');

const todos = await call('workspace_util', { action: 'todo_tracker' });
assert.ok(todos.text.includes('TODO=1') && todos.text.includes('FIXME=1'), `todo tracker: ${todos.text}`);
const diffTrees = await call('workspace_util', { action: 'diff_trees', left: 'src', right: 'copy' });
assert.ok(diffTrees.text.includes('only_right=1'), `diff trees: ${diffTrees.text}`);
const cross = await call('workspace_util', { action: 'cross_search', query: 'NEEDLE' });
assert.ok(cross.text.includes('cross_search') && cross.text.includes('total_matches='), 'cross search runs');
if (hasGit) {
  const blame = await call('workspace_util', { action: 'git_history', mode: 'blame', path: 'src/b.txt', start_line: 1, end_line: 1 });
  assert.ok(blame.text.includes('blame'), 'git blame runs');
  const pickaxe = await call('workspace_util', { action: 'git_history', mode: 'pickaxe', query: 'NEEDLE' });
  assert.ok(pickaxe.text.includes('pickaxe'), 'git pickaxe runs');
  const conflicts = await call('workspace_util', { action: 'git_history', mode: 'conflicts' });
  assert.ok(conflicts.text.includes('conflicts=0'), 'git conflicts runs');
}
ok('workspace_util todo/diff_trees/cross_search/git_history work');

const includeGraph = await call('code_intel', { action: 'include_graph', target: 'a.txt' });
assert.ok(includeGraph.text.includes('direct_includers=1'), `include graph: ${includeGraph.text}`);
const deadCode = await call('code_intel', { action: 'dead_code' });
assert.ok(deadCode.text.includes('dead_code'), 'dead code scan runs');
const duplicates = await call('code_intel', { action: 'duplicates', window_lines: 3 });
assert.ok(duplicates.text.includes('duplicates'), 'duplicate scan runs');
if (hasGit) {
  const impact = await call('code_intel', { action: 'impact' });
  assert.ok(impact.text.includes('impact') && impact.text.includes('changed_files='), 'impact analysis runs');
  const apiSurface = await call('code_intel', { action: 'api_surface' });
  assert.ok(apiSurface.text.includes('api_surface'), 'api surface runs');
}
ok('code_intel include_graph/dead_code/duplicates/impact/api_surface work');

const lintBad = await call('brief_lint', { text: 'fix the bug please' });
assert.ok(lintBad.result.isError && lintBad.text.includes('MISS'), 'vague brief flagged');
const lintGood = await call('brief_lint', {
  text: 'In src/main.cpp:10-20 function computeValue(int) current code ```return 1;``` replace with return 2; do not touch src/other.cpp; verify with npm test and build; report files changed and exit codes',
});
assert.ok(lintGood.text.includes('precise=true'), `precise brief passes: ${lintGood.text}`);
ok('brief_lint flags vague briefs and passes precise ones');

await call('codemod_recipe', { action: 'save', name: 'rename-needle', pattern: 'NEEDLE', replacement: 'FOUND', is_regex: false });
const recipeRun = await call('codemod_recipe', { action: 'run', name: 'rename-needle' });
assert.ok(recipeRun.text.includes('dry_run=true'), 'recipe runs as preview by default');
const recipeList = await call('codemod_recipe', { action: 'list' });
assert.ok(recipeList.text.includes('rename-needle'), 'recipe listed');
ok('codemod_recipe save/list/run work');

await call('workspace_task', { action: 'queue_clear' });
await call('workspace_task', { action: 'queue_add', title: 'first job', assignee: 'agent-a', max_concurrent: 1, priority: 1 });
await call('workspace_task', { action: 'queue_add', title: 'second job', assignee: 'agent-b', priority: 5 });
const queueNext = await call('workspace_task', { action: 'queue_next' });
assert.ok(queueNext.text.includes('second job'), 'higher priority runs first');
const queueBlocked = await call('workspace_task', { action: 'queue_next' });
assert.ok(queueBlocked.text.includes('concurrency limit'), 'concurrency limit enforced');
const queueId = queueNext.text.match(/queue_[0-9a-f]+/)[0];
await call('workspace_task', { action: 'queue_done', queue_id: queueId });
const queueNext2 = await call('workspace_task', { action: 'queue_next' });
assert.ok(queueNext2.text.includes('first job'), 'next job starts after done');
ok('workspace_task dispatch queue priority/concurrency work');

const diagnostics = await call('lsp_symbol', { action: 'diagnostics', path: 'src/a.txt' });
assert.ok(diagnostics.text.includes('diagnostics=1') && diagnostics.text.includes('demo warning'),
  `lsp diagnostics: ${diagnostics.text}`);
const rename = await call('lsp_symbol', { action: 'rename', path: 'src/a.txt', line: 1, character: 1, new_name: 'omega' });
assert.ok(rename.text.includes('rename_edits=1'), 'lsp rename preview works');
const format = await call('lsp_symbol', { action: 'format', path: 'src/a.txt' });
assert.ok(format.text.includes('format_edits=1'), 'lsp format preview works');
ok('lsp_symbol diagnostics/rename/format work');

await client.close();
console.log(`generic-tools: ${passed} checks passed`);
