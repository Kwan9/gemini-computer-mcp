// Workflow tool tests: gitignore-aware browse/search, search modes, batch
// tools, overview, git diff summary, mechanical checks, symbol context,
// checkpoints, patch dry-run/hash guard, usage stats and structured budget.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const serverEntry = path.join(repoRoot, 'src', 'server.js');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-workflow-'));
const root = path.join(tempDir, 'project');
const configFile = path.join(tempDir, 'config.json');
const telemetryLog = path.join(tempDir, 'telemetry.jsonl');

fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.mkdirSync(path.join(root, 'build'), { recursive: true });
fs.writeFileSync(path.join(root, '.gitignore'), 'build/\n*.log\n!important.log\n', 'utf8');
fs.writeFileSync(path.join(root, 'AGENTS.md'), '# Project rules\nUse BOM in C++ files.\n', 'utf8');
fs.writeFileSync(path.join(root, 'README.md'), '# Demo\nDemo project.\n', 'utf8');
fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({
  name: 'demo', version: '1.0.0', scripts: { test: 'node test.js', build: 'node build.js' },
}, null, 2), 'utf8');
fs.writeFileSync(path.join(root, 'src', 'main.cpp'),
  'int computeValue(int input)\n{\n    return input + 1;\n}\nint main()\n{\n    return computeValue(41);\n}\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'util.js'),
  'export function helper() {\n  return computeValue;\n}\nconst marker = "NEEDLE";\n', 'utf8');
fs.writeFileSync(path.join(root, 'build', 'generated.cpp'), 'int generatedNeedle() { return 1; }\n', 'utf8');
fs.writeFileSync(path.join(root, 'debug.log'), 'NEEDLE in log\n', 'utf8');
fs.writeFileSync(path.join(root, 'important.log'), 'NEEDLE important\n', 'utf8');
fs.writeFileSync(path.join(root, '.gcm-checks.json'), JSON.stringify({
  bom_extensions: ['cpp'],
  forbidden_patterns: ['TODO_PROBE'],
  endif_label: true,
}), 'utf8');
fs.writeFileSync(path.join(root, 'src', 'bad.cpp'),
  '#ifndef BAD_H\n#define BAD_H\n// TODO_PROBE remove me\n#endif\n', 'utf8');

// Git repo for overview/diff tests (best effort: git may be absent).
const git = spawnSync('git', ['-C', root, 'init', '-q'], { encoding: 'utf8' });
const hasGit = !git.error && git.status === 0;
if (hasGit) {
  spawnSync('git', ['-C', root, 'config', 'user.email', 'test@example.com']);
  spawnSync('git', ['-C', root, 'config', 'user.name', 'Test']);
  spawnSync('git', ['-C', root, 'add', '-A']);
  spawnSync('git', ['-C', root, 'commit', '-qm', 'init']);
  fs.appendFileSync(path.join(root, 'src', 'main.cpp'), '// changed line\n', 'utf8');
}

fs.writeFileSync(configFile, JSON.stringify({
  clientId: 'gcm_cli_workflowtest1',
  clientSecret: 'gcm_cs_workflow_test_secret_999',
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
  GCM_TELEMETRY_LOG: telemetryLog,
  GCM_OUTPUT_BUDGET_CHARS: '4000',
};
delete env.GCM_MODE;
delete env.GCM_WORKSPACE_ROOTS;
delete env.GCM_TELEMETRY;

const transport = new StdioClientTransport({
  command: process.execPath, args: [serverEntry, '--stdio'], cwd: repoRoot, env, stderr: 'pipe',
});
const client = new Client({ name: 'gcm-workflow-test', version: '0.1.0' });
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
for (const name of ['workspace_batch_read', 'workspace_batch_search', 'workspace_overview',
  'git_diff_summary', 'workspace_check', 'symbol_context', 'workspace_checkpoint', 'usage_stats']) {
  assert.ok(names.includes(name), `${name} must be listed`);
}
assert.equal(names.length, 46, `expected 46 tools in edit mode (agy/dsh hidden), got ${names.length}`);
ok('workflow tools are listed (45 in edit mode, 48 in allow-all)');

// .gitignore: build/ and *.log skipped, negation kept
const search = await call('workspace_search', { query: 'NEEDLE' });
assert.ok(search.text.includes('src/util.js'), 'search finds source match');
assert.ok(search.text.includes('important.log'), 'negated gitignore pattern is searched');
assert.ok(!search.text.includes('debug.log:'), 'gitignored log is skipped');
assert.ok(search.result.structuredContent.skipped_ignored >= 1, 'skipped_ignored reported');
const searchIgnored = await call('workspace_search', { query: 'generatedNeedle', include_ignored: true });
assert.ok(searchIgnored.text.includes('build/generated.cpp'), 'include_ignored searches build output');
const glob = await call('workspace_glob', { pattern: '**/*.cpp' });
assert.ok(glob.text.includes('src/main.cpp') && !glob.text.includes('build/generated.cpp'), 'glob respects gitignore');
const list = await call('workspace_list', { recursive: true, max_depth: 2 });
assert.ok(!list.text.includes('debug.log'), 'list respects gitignore');
ok('.gitignore respected by search/glob/list, negation and include_ignored work');

// Search modes + context
const filesMode = await call('workspace_search', { query: 'NEEDLE', output_mode: 'files' });
assert.ok(filesMode.text.includes('src/util.js: 1'), 'files mode reports per-file counts');
assert.ok(!filesMode.text.includes('const marker'), 'files mode omits snippets');
const countMode = await call('workspace_search', { query: 'NEEDLE', output_mode: 'count' });
assert.ok(countMode.text.includes('total_matches: 2'), `count mode totals, got: ${countMode.text}`);
const context = await call('workspace_search', { query: 'return computeValue', context_lines: 1 });
assert.ok(context.text.includes('src/main.cpp:6-'), 'context lines are shown');
ok('search output_mode files/count and context_lines work');

// Batch tools
const batchRead = await call('workspace_batch_read', {
  items: [{ path: 'src/main.cpp', max_lines: 3 }, { path: 'src/util.js' }, { path: 'missing.txt' }],
});
assert.ok(batchRead.text.includes('computeValue') && batchRead.text.includes('failures=1'), 'batch read mixes success and inline error');
const batchSearch = await call('workspace_batch_search', {
  items: [{ query: 'NEEDLE', output_mode: 'count' }, { query: 'computeValue', output_mode: 'files' }],
});
assert.ok(batchSearch.text.includes('total_matches: 2') && batchSearch.text.includes('src/main.cpp'), 'batch search runs both queries');
ok('workspace_batch_read and workspace_batch_search work');

// Overview
const overview = await call('workspace_overview', {});
assert.ok(overview.text.includes('AGENTS.md') && overview.text.includes('scripts=test, build'), 'overview includes docs and scripts');
assert.ok(overview.text.includes('recently modified:'), 'overview includes recent files');
ok('workspace_overview summarizes the project in one call');

// Git diff summary
if (hasGit) {
  const diff = await call('git_diff_summary', {});
  assert.ok(diff.text.includes('src/main.cpp'), `diff summary lists changed file: ${diff.text}`);
  assert.ok(diff.text.includes('insertions=1'), 'diff summary counts insertions');
  ok('git_diff_summary reports changed files and counts');
} else {
  ok('git_diff_summary skipped (git unavailable)');
}

// Mechanical checks from profile
const check = await call('workspace_check', {});
assert.ok(check.text.includes('profile=.gcm-checks.json'), 'check loads profile');
assert.ok(check.text.includes('src/bad.cpp:1: [bom]'), `bom violation reported: ${check.text}`);
assert.ok(check.text.includes('[forbidden]'), 'forbidden pattern reported');
assert.ok(check.text.includes('[endif-label]'), 'endif label reported');
ok('workspace_check runs the .gcm-checks.json profile');

// Symbol context
const symbol = await call('symbol_context', { symbol: 'computeValue' });
assert.ok(symbol.text.includes('definition candidates'), 'symbol context has definitions section');
assert.ok(symbol.text.includes('src/main.cpp:1'), `definition found: ${symbol.text}`);
assert.ok(symbol.text.includes('references by file'), 'symbol context groups references');
ok('symbol_context finds definition and references');

// Patch dry-run + hash guard
const read = await call('workspace_read', { path: 'src/util.js' });
const sha = read.text.match(/sha256=([0-9a-f]{64})/)?.[1];
assert.ok(sha, 'workspace_read reports sha256');
const dry = await call('workspace_patch', {
  path: 'src/util.js', search: 'NEEDLE', replace: 'FOUND', dry_run: true, expected_sha256: sha,
});
assert.ok(dry.text.includes('dry_run') && dry.text.includes('sha256_after='), 'dry run previews hashes');
assert.ok(fs.readFileSync(path.join(root, 'src', 'util.js'), 'utf8').includes('NEEDLE'), 'dry run does not modify');
const stale = await call('workspace_patch', {
  path: 'src/util.js', search: 'NEEDLE', replace: 'FOUND', expected_sha256: '0'.repeat(64),
});
assert.equal(stale.result.isError, true, 'stale hash patch fails');
assert.ok(stale.text.includes('sha256 mismatch'), 'hash mismatch explained');
const patched = await call('workspace_patch', {
  path: 'src/util.js', search: 'NEEDLE', replace: 'FOUND', expected_sha256: sha,
});
assert.ok(!patched.result.isError && fs.readFileSync(path.join(root, 'src', 'util.js'), 'utf8').includes('FOUND'), 'guarded patch applies');
ok('patch dry_run and expected_sha256 guard work');

// Checkpoint create/restore/delete, including absent-file rollback
const checkpoint = await call('workspace_checkpoint', {
  action: 'create', paths: ['src/util.js', 'src/newfile.js'],
});
const checkpointId = checkpoint.text.match(/checkpoint_id=(ckpt_[A-Za-z0-9_-]+)/)?.[1];
assert.ok(checkpointId, `checkpoint created: ${checkpoint.text}`);
fs.writeFileSync(path.join(root, 'src', 'util.js'), 'corrupted\n', 'utf8');
fs.writeFileSync(path.join(root, 'src', 'newfile.js'), 'new\n', 'utf8');
const noConfirm = await call('workspace_checkpoint', { action: 'restore', checkpoint_id: checkpointId });
assert.equal(noConfirm.result.isError, true, 'restore requires confirm');
const restored = await call('workspace_checkpoint', { action: 'restore', checkpoint_id: checkpointId, confirm: true });
assert.ok(restored.text.includes('restored src/util.js'), 'restore reports files');
assert.ok(fs.readFileSync(path.join(root, 'src', 'util.js'), 'utf8').includes('FOUND'), 'restore brings content back');
assert.ok(!fs.existsSync(path.join(root, 'src', 'newfile.js')), 'restore removes file absent at checkpoint');
const deleted = await call('workspace_checkpoint', { action: 'delete', checkpoint_id: checkpointId, confirm: true });
assert.ok(deleted.text.includes('deleted'), 'checkpoint deleted');
ok('workspace_checkpoint create/restore/delete works');

// Structured budget: many matches, structured copy stays capped
for (let i = 0; i < 30; i += 1) {
  fs.writeFileSync(path.join(root, 'src', `many${i}.js`),
    Array.from({ length: 20 }, (_, j) => `const x${j} = "MANYNEEDLE ${'y'.repeat(80)}";`).join('\n'), 'utf8');
}
const many = await call('workspace_search', { query: 'MANYNEEDLE', max_results: 500, max_chars: 120000 });
const structuredChars = JSON.stringify(many.result.structuredContent).length;
assert.ok(structuredChars <= 4200, `structuredContent capped near budget, got ${structuredChars}`);
assert.ok(many.result.structuredContent.match_count >= 100, 'match_count stays accurate after trimming');
ok('structuredContent is budget-capped without losing counts');

// Usage stats + prompt
const usage = await call('usage_stats', { since_hours: 1 });
assert.ok(usage.text.includes('calls=') && usage.text.includes('workspace_search'), `usage stats: ${usage.text}`);
const prompts = await client.listPrompts();
assert.ok(prompts.prompts.some((p) => p.name === 'precise-fix-brief'), 'precise-fix-brief prompt listed');
const brief = await client.getPrompt({ name: 'precise-fix-brief', arguments: { task: 'fix the parser' } });
assert.ok(JSON.stringify(brief).includes('line range'), 'brief demands exact locations');
ok('usage_stats and precise-fix-brief prompt work');

await client.close();
console.log(`workflow-tools: ${passed} checks passed`);
