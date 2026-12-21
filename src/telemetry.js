import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { LOG_DIR, TELEMETRY_LOG, TELEMETRY_ENABLED, OUTPUT_BUDGET_CHARS } from './config.js';

/**
 * Tool-call telemetry and output budgeting.
 *
 * Telemetry records sizes and timing only, never argument or result content,
 * so the log can answer "which tools are called, how often, how slow, and
 * how much text they return" without becoming a second copy of the data.
 *
 * The output budget caps how much text one tool call delivers to the model.
 * Oversized results are kept in a bounded in-memory store and the model
 * receives head + tail plus a result_id it can page through with the
 * output_read tool, so nothing is lost, it is just not all sent at once.
 */

const RESULT_TTL_MS = 60 * 60 * 1000;
const RESULT_MAX_ENTRIES = 50;
const RESULT_MAX_TOTAL_CHARS = 20 * 1024 * 1024;
const results = new Map();
let resultsTotalChars = 0;

function pruneResults(now = Date.now()) {
  for (const [id, entry] of results) {
    if (now - entry.createdAt > RESULT_TTL_MS) {
      results.delete(id);
      resultsTotalChars -= entry.text.length;
    }
  }
  while (results.size > RESULT_MAX_ENTRIES || resultsTotalChars > RESULT_MAX_TOTAL_CHARS) {
    const oldestId = results.keys().next().value;
    if (oldestId === undefined) break;
    resultsTotalChars -= results.get(oldestId).text.length;
    results.delete(oldestId);
  }
}

export function storeResult(text, tool) {
  pruneResults();
  const id = `res_${crypto.randomBytes(9).toString('base64url')}`;
  results.set(id, { text, tool, createdAt: Date.now() });
  resultsTotalChars += text.length;
  pruneResults();
  return id;
}

function clampInt(value, fallback, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

/**
 * Read a stored oversized result by offset, tail, or line pattern.
 * Returns a tool-style { text, isError } object.
 */
export function readStoredResult(args = {}) {
  pruneResults();
  const id = typeof args.result_id === 'string' ? args.result_id.trim() : '';
  if (!id) return { text: '[output_read] ERROR: "result_id" is required', isError: true };
  const entry = results.get(id);
  if (!entry) {
    return {
      text: `[output_read] ERROR: result_id not found or expired: ${id}. Stored results live in memory for up to 1 hour and do not survive a server restart; re-run the original tool call if you still need the output.`,
      isError: true,
    };
  }
  const maxChars = clampInt(args.max_chars, 12000, 500, 60000);
  const pattern = typeof args.pattern === 'string' && args.pattern !== '' ? args.pattern : null;

  if (pattern) {
    let regex;
    try {
      regex = new RegExp(pattern, 'i');
    } catch (err) {
      return { text: `[output_read] ERROR: invalid pattern regex: ${err.message}`, isError: true };
    }
    const context = clampInt(args.context_lines, 0, 0, 20);
    const lines = entry.text.split('\n');
    const picked = new Set();
    let matchCount = 0;
    for (let i = 0; i < lines.length; i += 1) {
      if (regex.test(lines[i])) {
        matchCount += 1;
        for (let j = Math.max(0, i - context); j <= Math.min(lines.length - 1, i + context); j += 1) {
          picked.add(j);
        }
      }
    }
    const body = [...picked].sort((a, b) => a - b).map((i) => `${i + 1}: ${lines[i]}`).join('\n');
    const header = `[output_read] result_id=${id} tool=${entry.tool} pattern_matches=${matchCount} lines_shown=${picked.size} total_chars=${entry.text.length}`;
    if (body.length <= maxChars) return { text: `${header}\n${body || '(no matching lines)'}` };
    return {
      text: `${header}\n${body.slice(0, maxChars)}\n...[pattern output truncated at ${maxChars} chars; narrow the pattern or raise max_chars]...`,
    };
  }

  if (args.tail === true) {
    const start = Math.max(0, entry.text.length - maxChars);
    return {
      text: `[output_read] result_id=${id} tool=${entry.tool} chars=${start}-${entry.text.length} of ${entry.text.length}\n${entry.text.slice(start)}`,
    };
  }

  const offset = clampInt(args.offset, 0, 0, entry.text.length);
  const end = Math.min(entry.text.length, offset + maxChars);
  const more = end < entry.text.length
    ? `\n...[${entry.text.length - end} chars remain; call output_read with offset=${end} to continue]...`
    : '';
  return {
    text: `[output_read] result_id=${id} tool=${entry.tool} chars=${offset}-${end} of ${entry.text.length}\n${entry.text.slice(offset, end)}${more}`,
  };
}

/**
 * Cap delivered text at the configured budget. Returns the text to deliver
 * plus metadata for telemetry. A budget of 0 disables capping.
 */
const ERROR_LINE = /(?:\berror\b|\bfatal\b|\bexception\b|\bfailed\b|\bfailure\b|\bwarning\b|:\s*error\s+[A-Z]+\d+|undefined reference|segmentation fault|access violation)/i;

function extractErrorLines(text, headChars, tailStart, maxLines = 20) {
  const middle = text.slice(headChars, tailStart);
  const seen = new Set();
  const picked = [];
  for (const raw of middle.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || !ERROR_LINE.test(line) || seen.has(line)) continue;
    seen.add(line);
    picked.push(line.slice(0, 240));
    if (picked.length >= maxLines) break;
  }
  return picked;
}

export function applyOutputBudget(text, tool) {
  const originalChars = text.length;
  const budget = OUTPUT_BUDGET_CHARS;
  if (!budget || originalChars <= budget) {
    return { text, truncated: false, resultId: null, originalChars, deliveredChars: originalChars };
  }
  const resultId = storeResult(text, tool);
  const marker = `\n...[output budget: delivered head+tail of ${originalChars} chars; full output stored as result_id=${resultId}. `
    + `Use output_read with result_id="${resultId}" and offset, tail=true, or pattern="<regex>" to read the rest in slices. Do not re-run the original call just to see more output.]...\n`;
  // Reserve part of the budget for error-like lines from the omitted middle,
  // which is usually the part a build/test log reader actually needs.
  const provisionalRoom = Math.max(400, budget - marker.length);
  const provisionalHead = Math.floor(provisionalRoom * 0.6);
  const provisionalTailStart = originalChars - Math.max(0, provisionalRoom - provisionalHead);
  const errorLines = extractErrorLines(text, provisionalHead, provisionalTailStart);
  const errorSection = errorLines.length
    ? `--- error/warning lines from omitted middle (${errorLines.length}) ---\n${errorLines.join('\n')}\n`
    : '';
  const room = Math.max(400, budget - marker.length - errorSection.length);
  const headChars = Math.floor(room * 0.6);
  const tailChars = Math.max(0, room - headChars);
  const delivered = text.slice(0, headChars) + marker + errorSection
    + (tailChars > 0 ? text.slice(originalChars - tailChars) : '');
  return { text: delivered, truncated: true, resultId, originalChars, deliveredChars: delivered.length };
}

/**
 * Cap structuredContent size. Text and structuredContent usually carry the
 * same matches/entries in two formats; without a cap the structured copy
 * bypasses the output budget entirely. Long arrays are halved (keeping the
 * schema valid) until the JSON fits; counts in sibling fields stay accurate.
 */
export function budgetStructuredContent(value, maxChars = 8000) {
  let json;
  try { json = JSON.stringify(value); } catch { return { value, chars: 0, truncated: false }; }
  if (!json || json.length <= maxChars) return { value, chars: json ? json.length : 0, truncated: false };
  const clone = JSON.parse(json);
  const arrays = [];
  const collect = (node) => {
    if (Array.isArray(node)) {
      arrays.push(node);
      node.forEach(collect);
    } else if (node && typeof node === 'object') {
      Object.values(node).forEach(collect);
    }
  };
  collect(clone);
  arrays.sort((a, b) => JSON.stringify(b).length - JSON.stringify(a).length);
  let truncated = false;
  for (const arr of arrays) {
    while (arr.length > 0 && JSON.stringify(clone).length > maxChars) {
      arr.length = Math.floor(arr.length / 2);
      truncated = true;
    }
    if (JSON.stringify(clone).length <= maxChars) break;
  }
  // Last resort for one huge string field: shorten strings in place.
  if (JSON.stringify(clone).length > maxChars) {
    const shorten = (node) => {
      if (!node || typeof node !== 'object') return;
      for (const key of Object.keys(node)) {
        if (typeof node[key] === 'string' && node[key].length > 500) {
          node[key] = node[key].slice(0, 500) + '...';
          truncated = true;
        } else {
          shorten(node[key]);
        }
      }
    };
    shorten(clone);
  }
  return { value: clone, chars: JSON.stringify(clone).length, truncated };
}

/** Aggregate the metadata-only telemetry log into a compact usage summary. */
export function usageStats(args = {}) {
  const sinceHours = clampInt(args.since_hours, 24, 1, 720);
  const maxTools = clampInt(args.max_tools, 20, 1, 50);
  if (!TELEMETRY_ENABLED) {
    return { text: '[usage_stats] telemetry is disabled (GCM_TELEMETRY=0); no usage data is being recorded.', isError: false };
  }
  let raw = '';
  try {
    const stat = fs.statSync(TELEMETRY_LOG);
    const maxBytes = 5 * 1024 * 1024;
    const start = Math.max(0, stat.size - maxBytes);
    const fd = fs.openSync(TELEMETRY_LOG, 'r');
    try {
      const buf = Buffer.alloc(stat.size - start);
      fs.readSync(fd, buf, 0, buf.length, start);
      raw = buf.toString('utf8');
    } finally { fs.closeSync(fd); }
    if (start > 0) raw = raw.slice(raw.indexOf('\n') + 1);
  } catch {
    return { text: '[usage_stats] no telemetry log yet; make some tool calls first.', isError: false };
  }
  const cutoff = Date.now() - sinceHours * 3600 * 1000;
  const byTool = new Map();
  let total = 0;
  let errors = 0;
  let truncatedCalls = 0;
  let delivered = 0;
  let result = 0;
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    let rec;
    try { rec = JSON.parse(line); } catch { continue; }
    if (rec.event !== 'tool_call' || Date.parse(rec.ts) < cutoff) continue;
    total += 1;
    if (rec.isError) errors += 1;
    if (rec.truncated) truncatedCalls += 1;
    delivered += rec.deliveredChars || 0;
    result += rec.resultChars || 0;
    const entry = byTool.get(rec.tool) || { tool: rec.tool, calls: 0, errors: 0, truncated: 0, delivered: 0, durationMs: 0, maxDurationMs: 0 };
    entry.calls += 1;
    if (rec.isError) entry.errors += 1;
    if (rec.truncated) entry.truncated += 1;
    entry.delivered += rec.deliveredChars || 0;
    entry.durationMs += rec.durationMs || 0;
    entry.maxDurationMs = Math.max(entry.maxDurationMs, rec.durationMs || 0);
    byTool.set(rec.tool, entry);
  }
  const rows = [...byTool.values()]
    .sort((a, b) => b.delivered - a.delivered || b.calls - a.calls)
    .slice(0, maxTools)
    .map((e) => `${e.tool}: calls=${e.calls} errors=${e.errors} truncated=${e.truncated} delivered_chars=${e.delivered} avg_ms=${Math.round(e.durationMs / e.calls)} max_ms=${e.maxDurationMs}`);
  const saved = result > 0 ? Math.round((1 - delivered / result) * 1000) / 10 : 0;
  return {
    text: [
      `[usage_stats] last ${sinceHours}h: calls=${total} errors=${errors} truncated_calls=${truncatedCalls}`,
      `result_chars=${result} delivered_chars=${delivered} budget_saved=${saved}%`,
      ...(rows.length ? rows : ['(no tool calls in this window)']),
    ].join('\n'),
    isError: false,
  };
}

/** Append one metadata-only telemetry record. Never throws. */
export function recordToolCall(entry) {
  if (!TELEMETRY_ENABLED) return;
  try {
    fs.mkdirSync(path.dirname(TELEMETRY_LOG) || LOG_DIR, { recursive: true });
    const record = { ts: new Date().toISOString(), event: 'tool_call', ...entry };
    if (record.sessionId) {
      record.sessionId = crypto.createHash('sha256').update(String(record.sessionId)).digest('hex').slice(0, 12);
    } else {
      delete record.sessionId;
    }
    fs.appendFileSync(TELEMETRY_LOG, JSON.stringify(record) + '\n', 'utf8');
  } catch {
    // Telemetry must never break tool execution.
  }
}

/** Test helper: drop all stored results. */
export function _resetResultsForTests() {
  results.clear();
  resultsTotalChars = 0;
}
