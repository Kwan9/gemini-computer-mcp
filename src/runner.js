import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { LOG_DIR, AUDIT_LOG, MAX_OUTPUT_CHARS, BASE_CHILD_ENV } from './config.js';

const isWin = process.platform === 'win32';

/** Strip server-only secret environment variables before spawning child processes. */
const STRIPPED_ENV_RE = /^(GCM_APPROVAL_PASSWORD|GCM_BEARER_TOKEN|GCM_CLIENT_SECRET|GCM_OAUTH_.*|OAUTH_.*)$/i;

export function buildChildEnv(extraEnv = {}) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (STRIPPED_ENV_RE.test(k)) continue;
    env[k] = v;
  }
  return { ...env, ...BASE_CHILD_ENV, ...extraEnv };
}

/** Mask common credential/token patterns before writing audit logs. */
export function redactSecrets(value) {
  if (typeof value === 'string') {
    return value
      .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
      .replace(/\b(gcm_cs_[A-Za-z0-9_-]{8,}|gcm_bt_[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{20,})\b/g, '[REDACTED]')
      .replace(/((?:password|passwd|secret|token|api[_-]?key|DEEPSEEK_API_KEY|GCM_APPROVAL_PASSWORD|GCM_BEARER_TOKEN|bearerToken)\s*[:=]\s*["']?)([^\s"',;]+)/gi, '$1[REDACTED]');
  }
  if (Array.isArray(value)) return value.map(redactSecrets);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = redactSecrets(v);
    return out;
  }
  return value;
}

/**
 * Bounded string buffer that keeps head (60%) + tail (40%) when total output exceeds maxChars,
 * ensuring both initial context and trailing error summaries are preserved.
 */
export function createCappedBuffer(maxChars = MAX_OUTPUT_CHARS) {
  const limit = Math.max(200, Math.floor(maxChars));
  const headLimit = Math.floor(limit * 0.6);
  const tailLimit = Math.max(80, limit - headLimit);
  let head = '';
  let tail = '';
  let total = 0;

  return {
    append(text) {
      if (!text) return;
      total += text.length;
      if (head.length < headLimit) {
        const take = Math.min(text.length, headLimit - head.length);
        head += text.slice(0, take);
        const rest = text.slice(take);
        if (rest) {
          tail += rest;
          if (tail.length > tailLimit) tail = tail.slice(tail.length - tailLimit);
        }
      } else {
        tail += text;
        if (tail.length > tailLimit) tail = tail.slice(tail.length - tailLimit);
      }
    },
    get total() { return total; },
    get truncated() { return total > head.length + tail.length; },
    toString() {
      if (total <= head.length + tail.length) return head + tail;
      const omitted = total - head.length - tail.length;
      return `${head}\n...[truncated ${omitted} chars; showing head ${head.length} + tail ${tail.length} of ${total} chars]...\n${tail}`;
    },
  };
}

export function killTree(child) {
  if (!child || child.exitCode !== null) return;
  if (isWin && child.pid) {
    try {
      const killed = spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      if (!killed.error && killed.status === 0) return;
    } catch {
      // fall through to child.kill
    }
  }
  try {
    child.kill('SIGKILL');
  } catch {
    // ignore
  }
}

export function audit(entry) {
  try {
    fs.mkdirSync(LOG_DIR, { recursive: true });
    const sanitized = redactSecrets({ ts: new Date().toISOString(), ...entry });
    fs.appendFileSync(AUDIT_LOG, JSON.stringify(sanitized) + '\n', 'utf8');
  } catch {
    // auditing must never break tool execution
  }
}

/**
 * Spawn a process without a shell, capture UTF-8 stdout/stderr (preserving multi-byte
 * characters split across chunks via StringDecoder and keeping head+tail on truncation),
 * strip server-only secrets from env, enforce timeout and cancellation.
 * Returns a plain result object; never throws for non-zero exits.
 */
export function runProcess({
  file, args = [], cwd, env = {}, stdin, timeoutMs = 60000,
  tool = 'unknown', commandPreview = '', signal: abortSignal,
}) {
  return new Promise((resolve) => {
    const id = crypto.randomUUID();
    const startedAt = Date.now();

    if (abortSignal?.aborted) {
      const result = {
        ok: false, exitCode: null, signal: null, stdout: '', stderr: '',
        timedOut: false, cancelled: true,
        durationMs: 0, spawnError: null,
        stdoutTruncated: false, stderrTruncated: false, stdoutTotal: 0, stderrTotal: 0, id,
      };
      audit({
        tool, event: 'cancelled_before_start', commandPreview: String(commandPreview).slice(0, 300), cwd,
      });
      resolve(result);
      return;
    }

    let child;
    try {
      child = spawn(file, args, {
        cwd,
        env: buildChildEnv(env),
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      const result = {
        ok: false, exitCode: null, signal: null, stdout: '', stderr: '',
        timedOut: false, cancelled: false,
        durationMs: Date.now() - startedAt, spawnError: String(err && err.message ? err.message : err),
        stdoutTruncated: false, stderrTruncated: false, stdoutTotal: 0, stderrTotal: 0, id,
      };
      audit({ tool, event: 'spawn_error', commandPreview: String(commandPreview).slice(0, 300), error: result.spawnError });
      resolve(result);
      return;
    }

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    const stdoutBuf = createCappedBuffer(MAX_OUTPUT_CHARS);
    const stderrBuf = createCappedBuffer(MAX_OUTPUT_CHARS);
    let timedOut = false;
    let cancelled = false;
    let spawnError = null;
    let settled = false;
    let exitCode = null;
    let signal = null;
    let hardStopTimer = null;

    const onAbort = () => {
      if (settled || cancelled) return;
      cancelled = true;
      killTree(child);
      if (!hardStopTimer) hardStopTimer = setTimeout(finish, 3000);
    };

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (hardStopTimer) clearTimeout(hardStopTimer);
      if (abortSignal) abortSignal.removeEventListener('abort', onAbort);
      // Flush any trailing multi-byte UTF-8 bytes held in the decoders.
      stdoutBuf.append(stdoutDecoder.end());
      stderrBuf.append(stderrDecoder.end());
      const stdout = stdoutBuf.toString();
      const stderr = stderrBuf.toString();
      const durationMs = Date.now() - startedAt;
      const result = {
        ok: !spawnError && !timedOut && !cancelled && exitCode === 0,
        exitCode, signal, stdout, stderr, timedOut, cancelled, durationMs, spawnError,
        stdoutTruncated: stdoutBuf.truncated,
        stderrTruncated: stderrBuf.truncated,
        stdoutTotal: stdoutBuf.total,
        stderrTotal: stderrBuf.total,
        id,
      };
      audit({
        tool, event: cancelled ? 'cancelled' : 'call', commandPreview: String(commandPreview).slice(0, 300), cwd,
        exitCode, signal, timedOut, cancelled, durationMs,
        stdoutChars: stdoutBuf.total, stderrChars: stderrBuf.total,
      });
      resolve(result);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killTree(child);
      // Make sure a stuck grandchild holding pipes cannot keep the Promise pending forever.
      if (!hardStopTimer) hardStopTimer = setTimeout(finish, 3000);
    }, Math.max(1000, timeoutMs));

    if (abortSignal) {
      abortSignal.addEventListener('abort', onAbort, { once: true });
      if (abortSignal.aborted) onAbort();
    }

    child.stdout.on('data', (chunk) => stdoutBuf.append(stdoutDecoder.write(chunk)));
    child.stderr.on('data', (chunk) => stderrBuf.append(stderrDecoder.write(chunk)));
    child.on('error', (err) => {
      spawnError = String(err && err.message ? err.message : err);
      finish();
    });
    child.on('close', (code, sig) => {
      exitCode = code;
      signal = sig;
      finish();
    });
    // Ignore EPIPE if the child exits before consuming its stdin (e.g. dsh fails immediately).
    child.stdin.on('error', () => {});

    try {
      if (stdin !== undefined && stdin !== null) child.stdin.write(String(stdin));
      child.stdin.end();
    } catch {
      // stdin may already be closed
    }
  });
}

export function formatResult(result, label) {
  const lines = [];
  const status = result.cancelled ? 'CANCELLED'
    : result.timedOut ? 'TIMED OUT'
    : result.spawnError ? 'SPAWN ERROR'
    : result.exitCode === 0 ? 'OK'
    : 'FAILED';
  lines.push(`[${label || 'command'}] status=${status} exit_code=${result.exitCode ?? 'null'}${result.signal ? ` signal=${result.signal}` : ''} duration_ms=${result.durationMs}`);
  if (result.spawnError) lines.push(`spawn_error: ${result.spawnError}`);
  if (result.stdout) {
    lines.push('--- stdout ---');
    lines.push(result.stdout);
    if (result.stdoutTruncated) lines.push(`...[stdout truncated: kept head+tail from ${result.stdoutTotal} chars]`);
  }
  if (result.stderr) {
    lines.push('--- stderr ---');
    lines.push(result.stderr);
    if (result.stderrTruncated) lines.push(`...[stderr truncated: kept head+tail from ${result.stderrTotal} chars]`);
  }
  if (!result.stdout && !result.stderr) lines.push('(no output)');
  if (result.cancelled) lines.push('NOTE: process was cancelled by client.');
  if (result.timedOut) lines.push('NOTE: process was killed after exceeding timeout_sec.');
  return lines.join('\n');
}
