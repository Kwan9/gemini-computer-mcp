import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { LOG_DIR, AUDIT_LOG, MAX_OUTPUT_CHARS, BASE_CHILD_ENV } from './config.js';

const isWin = process.platform === 'win32';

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
    fs.appendFileSync(AUDIT_LOG, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n', 'utf8');
  } catch {
    // auditing must never break tool execution
  }
}

/**
 * Spawn a process without a shell, capture UTF-8 stdout/stderr (preserving multi-byte
 * characters split across chunks via StringDecoder), enforce timeout, cancellation and output cap.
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
        env: { ...process.env, ...BASE_CHILD_ENV, ...env },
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
    let stdout = '';
    let stderr = '';
    let stdoutTotal = 0;
    let stderrTotal = 0;
    let timedOut = false;
    let cancelled = false;
    let spawnError = null;
    let settled = false;
    let exitCode = null;
    let signal = null;
    let hardStopTimer = null;

    const appendStdout = (text) => {
      if (!text) return;
      stdoutTotal += text.length;
      if (stdout.length < MAX_OUTPUT_CHARS) {
        stdout += text.slice(0, MAX_OUTPUT_CHARS - stdout.length);
      }
    };
    const appendStderr = (text) => {
      if (!text) return;
      stderrTotal += text.length;
      if (stderr.length < MAX_OUTPUT_CHARS) {
        stderr += text.slice(0, MAX_OUTPUT_CHARS - stderr.length);
      }
    };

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
      appendStdout(stdoutDecoder.end());
      appendStderr(stderrDecoder.end());
      const durationMs = Date.now() - startedAt;
      const result = {
        ok: !spawnError && !timedOut && !cancelled && exitCode === 0,
        exitCode, signal, stdout, stderr, timedOut, cancelled, durationMs, spawnError,
        stdoutTruncated: stdoutTotal > stdout.length,
        stderrTruncated: stderrTotal > stderr.length,
        stdoutTotal, stderrTotal, id,
      };
      audit({
        tool, event: cancelled ? 'cancelled' : 'call', commandPreview: String(commandPreview).slice(0, 300), cwd,
        exitCode, signal, timedOut, cancelled, durationMs,
        stdoutChars: stdoutTotal, stderrChars: stderrTotal,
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

    child.stdout.on('data', (chunk) => appendStdout(stdoutDecoder.write(chunk)));
    child.stderr.on('data', (chunk) => appendStderr(stderrDecoder.write(chunk)));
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
    if (result.stdoutTruncated) lines.push(`...[stdout truncated: showing ${result.stdout.length} of ${result.stdoutTotal} chars]`);
  }
  if (result.stderr) {
    lines.push('--- stderr ---');
    lines.push(result.stderr);
    if (result.stderrTruncated) lines.push(`...[stderr truncated: showing ${result.stderr.length} of ${result.stderrTotal} chars]`);
  }
  if (!result.stdout && !result.stderr) lines.push('(no output)');
  if (result.cancelled) lines.push('NOTE: process was cancelled by client.');
  if (result.timedOut) lines.push('NOTE: process was killed after exceeding timeout_sec.');
  return lines.join('\n');
}
