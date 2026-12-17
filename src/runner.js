import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { LOG_DIR, AUDIT_LOG, MAX_OUTPUT_CHARS, BASE_CHILD_ENV } from './config.js';

const isWin = process.platform === 'win32';

function killTree(child) {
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
 * Spawn a process without a shell, capture UTF-8 stdout/stderr, enforce timeout and output cap.
 * Returns a plain result object; never throws for non-zero exits.
 */
export function runProcess({ file, args = [], cwd, env = {}, stdin, timeoutMs = 60000, tool = 'unknown', commandPreview = '' }) {
  return new Promise((resolve) => {
    const id = crypto.randomUUID();
    const startedAt = Date.now();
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
        ok: false, exitCode: null, signal: null, stdout: '', stderr: '', timedOut: false,
        durationMs: Date.now() - startedAt, spawnError: String(err && err.message ? err.message : err),
        stdoutTruncated: false, stderrTruncated: false, stdoutTotal: 0, stderrTotal: 0,
      };
      audit({ tool, event: 'spawn_error', commandPreview: String(commandPreview).slice(0, 300), error: result.spawnError });
      resolve(result);
      return;
    }

    let stdout = '';
    let stderr = '';
    let stdoutTotal = 0;
    let stderrTotal = 0;
    let timedOut = false;
    let spawnError = null;
    let settled = false;
    let exitCode = null;
    let signal = null;
    let hardStopTimer = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (hardStopTimer) clearTimeout(hardStopTimer);
      const durationMs = Date.now() - startedAt;
      const result = {
        ok: !spawnError && !timedOut && exitCode === 0,
        exitCode, signal, stdout, stderr, timedOut, durationMs, spawnError,
        stdoutTruncated: stdoutTotal > stdout.length,
        stderrTruncated: stderrTotal > stderr.length,
        stdoutTotal, stderrTotal, id,
      };
      audit({
        tool, event: 'call', commandPreview: String(commandPreview).slice(0, 300), cwd,
        exitCode, signal, timedOut, durationMs,
        stdoutChars: stdoutTotal, stderrChars: stderrTotal,
      });
      resolve(result);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killTree(child);
      // Make sure a stuck grandchild holding pipes cannot keep the Promise pending forever.
      hardStopTimer = setTimeout(finish, 3000);
    }, Math.max(1000, timeoutMs));

    child.stdout.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stdoutTotal += text.length;
      if (stdout.length < MAX_OUTPUT_CHARS) {
        stdout += text.slice(0, MAX_OUTPUT_CHARS - stdout.length);
      }
    });
    child.stderr.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stderrTotal += text.length;
      if (stderr.length < MAX_OUTPUT_CHARS) {
        stderr += text.slice(0, MAX_OUTPUT_CHARS - stderr.length);
      }
    });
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
  const status = result.timedOut ? 'TIMED OUT' : result.spawnError ? 'SPAWN ERROR' : result.exitCode === 0 ? 'OK' : 'FAILED';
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
  if (result.timedOut) lines.push('NOTE: process was killed after exceeding timeout_sec.');
  return lines.join('\n');
}
