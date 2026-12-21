// Shell tool-hint tests: advisory suggestions appended when a shell command
// looks like reading, searching, listing, or diffing.
import assert from 'node:assert/strict';
import { shellToolHint } from '../src/tools.js';

assert.match(shellToolHint('cat src/main.cpp'), /workspace_batch_read/);
assert.match(shellToolHint('Get-Content README.md'), /workspace_batch_read/);
assert.match(shellToolHint('grep -rn TODO src'), /workspace_search/);
assert.match(shellToolHint('Select-String -Pattern foo *.cpp'), /workspace_search/);
assert.match(shellToolHint('ls -la'), /workspace_list/);
assert.match(shellToolHint('git diff HEAD'), /git_diff_summary/);
assert.match(shellToolHint('git status'), /workspace_overview/);
assert.equal(shellToolHint('cmake --build build'), '');
assert.equal(shellToolHint('npm test'), '');

process.env.GCM_TOOL_HINTS = '0';
assert.equal(shellToolHint('cat src/main.cpp'), '');
delete process.env.GCM_TOOL_HINTS;

console.log('tool-hints: 10 checks passed');
