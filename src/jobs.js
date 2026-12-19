import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { MAX_OUTPUT_CHARS, BASE_CHILD_ENV } from './config.js';
import { killTree, audit } from './runner.js';

export const MAX_JOBS = 50;
export const JOB_TTL_MS = 60 * 60 * 1000;

const jobs = new Map();

function pruneJobs() {
  const now = Date.now();
  // Remove expired finished jobs first.
  for (const [id, job] of jobs) {
    if (job.state !== 'running' && job.finishedAt && (now - job.finishedAt) > JOB_TTL_MS) {
      jobs.delete(id);
    }
  }
  // Evict oldest finished jobs while over MAX_JOBS.
  if (jobs.size > MAX_JOBS) {
    const finished = [...jobs.values()]
      .filter((j) => j.state !== 'running')
      .sort((a, b) => (a.finishedAt || a.startedAt) - (b.finishedAt || b.startedAt));
    for (const j of finished) {
      if (jobs.size <= MAX_JOBS) break;
      jobs.delete(j.id);
    }
  }
}

function snapshot(job) {
  const end = job.finishedAt || Date.now();
  return {
    id: job.id,
    kind: job.kind,
    requiredMode: job.requiredMode,
    state: job.state,
    exitCode: job.exitCode,
    signal: job.signal,
    timedOut: job.timedOut,
    cancelled: job.cancelled,
    spawnError: job.spawnError,
    cwd: job.cwd,
    commandPreview: job.commandPreview,
    startedAt: new Date(job.startedAt).toISOString(),
    finishedAt: job.finishedAt ? new Date(job.finishedAt).toISOString() : null,
    durationMs: end - job.startedAt,
    stdoutChars: job.stdoutTotal,
    stderrChars: job.stderrTotal,
    stdoutRetained: job.stdout.length,
    stderrRetained: job.stderr.length,
    stdoutTruncated: job.stdoutTotal > job.stdout.length,
    stderrTruncated: job.stderrTotal > job.stderr.length,
    stdout: job.stdout,
    stderr: job.stderr,
  };
}

/**
 * Start a background process and return its initial job snapshot immediately.
 */
export function startJob({
  kind, requiredMode = 'edit', file, args = [], cwd, env = {}, stdin,
  timeoutMs = 300000, commandPreview = '',
}) {
  pruneJobs();
  const id = `job_${crypto.randomBytes(8).toString('hex')}`;
  const startedAt = Date.now();
  const preview = String(commandPreview).slice(0, 300);

  const job = {
    id,
    kind,
    requiredMode,
    cwd,
    commandPreview: preview,
    startedAt,
    finishedAt: null,
    state: 'running',
    exitCode: null,
    signal: null,
    timedOut: false,
    cancelled: false,
    spawnError: null,
    stdout: '',
    stderr: '',
    stdoutTotal: 0,
    stderrTotal: 0,
    child: null,
    timeoutTimer: null,
    hardStopTimer: null,
    settled: false,
  };

  jobs.set(id, job);

  let child;
  try {
    child = spawn(file, args, {
      cwd,
      env: { ...process.env, ...BASE_CHILD_ENV, ...env },
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err) {
    job.spawnError = String(err && err.message ? err.message : err);
    job.state = 'spawn_error';
    job.finishedAt = Date.now();
    job.settled = true;
    audit({ tool: `job_start:${kind}`, event: 'spawn_error', jobId: id, commandPreview: preview, cwd, error: job.spawnError });
    return snapshot(job);
  }

  job.child = child;
  const stdoutDecoder = new StringDecoder('utf8');
  const stderrDecoder = new StringDecoder('utf8');

  const appendStdout = (text) => {
    if (!text) return;
    job.stdoutTotal += text.length;
    if (job.stdout.length < MAX_OUTPUT_CHARS) {
      job.stdout += text.slice(0, MAX_OUTPUT_CHARS - job.stdout.length);
    }
  };
  const appendStderr = (text) => {
    if (!text) return;
    job.stderrTotal += text.length;
    if (job.stderr.length < MAX_OUTPUT_CHARS) {
      job.stderr += text.slice(0, MAX_OUTPUT_CHARS - job.stderr.length);
    }
  };

  const finish = () => {
    if (job.settled) return;
    job.settled = true;
    if (job.timeoutTimer) { clearTimeout(job.timeoutTimer); job.timeoutTimer = null; }
    if (job.hardStopTimer) { clearTimeout(job.hardStopTimer); job.hardStopTimer = null; }
    appendStdout(stdoutDecoder.end());
    appendStderr(stderrDecoder.end());
    job.finishedAt = Date.now();
    if (job.spawnError) job.state = 'spawn_error';
    else if (job.cancelled) job.state = 'cancelled';
    else if (job.timedOut) job.state = 'timed_out';
    else if (job.exitCode === 0) job.state = 'completed';
    else job.state = 'failed';
    job.child = null;

    audit({
      tool: `job:${kind}`, event: 'job_finished', jobId: id, state: job.state,
      commandPreview: preview, cwd, exitCode: job.exitCode, signal: job.signal,
      timedOut: job.timedOut, cancelled: job.cancelled,
      durationMs: job.finishedAt - job.startedAt,
      stdoutChars: job.stdoutTotal, stderrChars: job.stderrTotal,
    });
  };

  job._finish = finish;

  job.timeoutTimer = setTimeout(() => {
    if (job.settled) return;
    job.timedOut = true;
    killTree(child);
    if (!job.hardStopTimer) job.hardStopTimer = setTimeout(finish, 3000);
  }, Math.max(1000, timeoutMs));
  // Do not hold the Node event loop open for background job timers if server is exiting.
  if (typeof job.timeoutTimer.unref === 'function') job.timeoutTimer.unref();

  child.stdout.on('data', (chunk) => appendStdout(stdoutDecoder.write(chunk)));
  child.stderr.on('data', (chunk) => appendStderr(stderrDecoder.write(chunk)));
  child.on('error', (err) => {
    job.spawnError = String(err && err.message ? err.message : err);
    finish();
  });
  child.on('close', (code, sig) => {
    job.exitCode = code;
    job.signal = sig;
    finish();
  });
  child.stdin.on('error', () => {});

  try {
    if (stdin !== undefined && stdin !== null) child.stdin.write(String(stdin));
    child.stdin.end();
  } catch {
    // stdin may already be closed
  }

  audit({ tool: `job_start:${kind}`, event: 'job_started', jobId: id, commandPreview: preview, cwd, timeoutMs });
  return snapshot(job);
}

export function getJobStatus(id) {
  pruneJobs();
  const job = jobs.get(id);
  if (!job) return null;
  return snapshot(job);
}

export function listJobs() {
  pruneJobs();
  return [...jobs.values()]
    .sort((a, b) => b.startedAt - a.startedAt)
    .map(snapshot);
}

export function getJobOutput(id, { stream = 'both', offset = 0, maxChars = 60000 } = {}) {
  pruneJobs();
  const job = jobs.get(id);
  if (!job) return null;
  const start = Math.max(0, Math.floor(Number(offset) || 0));
  const limit = Math.min(Math.max(1000, Math.floor(Number(maxChars) || 60000)), 120000);
  const out = {
    id: job.id,
    kind: job.kind,
    state: job.state,
    stream,
    offset: start,
    stdoutTotal: job.stdoutTotal,
    stderrTotal: job.stderrTotal,
    stdoutRetained: job.stdout.length,
    stderrRetained: job.stderr.length,
    stdoutTruncated: job.stdoutTotal > job.stdout.length,
    stderrTruncated: job.stderrTotal > job.stderr.length,
  };
  if (stream === 'stdout') {
    const slice = job.stdout.slice(start, start + limit);
    out.stdout = slice;
    out.nextOffset = start + slice.length;
    out.hasMore = out.nextOffset < job.stdout.length;
  } else if (stream === 'stderr') {
    const slice = job.stderr.slice(start, start + limit);
    out.stderr = slice;
    out.nextOffset = start + slice.length;
    out.hasMore = out.nextOffset < job.stderr.length;
  } else {
    const half = Math.max(500, Math.floor(limit / 2));
    const so = job.stdout.slice(start, start + half);
    const se = job.stderr.slice(start, start + half);
    out.stdout = so;
    out.stderr = se;
    out.nextStdoutOffset = start + so.length;
    out.nextStderrOffset = start + se.length;
    out.hasMore = out.nextStdoutOffset < job.stdout.length || out.nextStderrOffset < job.stderr.length;
  }
  return out;
}

export function killJob(id) {
  pruneJobs();
  const job = jobs.get(id);
  if (!job) return null;
  if (job.state === 'running' && job.child) {
    job.cancelled = true;
    job.state = 'cancelled';
    killTree(job.child);
    if (!job.hardStopTimer && job._finish) {
      job.hardStopTimer = setTimeout(job._finish, 3000);
      if (typeof job.hardStopTimer.unref === 'function') job.hardStopTimer.unref();
    }
    audit({ tool: 'job_kill', event: 'job_kill_requested', jobId: id, kind: job.kind, cwd: job.cwd });
  }
  return snapshot(job);
}

/** Expose job count for tests/diagnostics. */
export function _clearJobsForTest() {
  for (const job of jobs.values()) {
    if (job.timeoutTimer) clearTimeout(job.timeoutTimer);
    if (job.hardStopTimer) clearTimeout(job.hardStopTimer);
    if (job.child) killTree(job.child);
  }
  jobs.clear();
}
