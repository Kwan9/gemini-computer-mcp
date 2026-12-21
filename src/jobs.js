import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { MAX_OUTPUT_CHARS } from './config.js';
import { killTree, audit, buildChildEnv, createCappedBuffer } from './runner.js';

export const MAX_JOBS = 50;
export const JOB_TTL_MS = 60 * 60 * 1000;

const jobs = new Map();
const completionEvents = [];
let completionSeq = 0;
const completionListeners = new Set();

export function onJobComplete(listener) {
  completionListeners.add(listener);
  return () => completionListeners.delete(listener);
}

export function listJobEvents({ sinceSeq = 0 } = {}) {
  const since = Math.max(0, Math.floor(Number(sinceSeq) || 0));
  return { events: completionEvents.filter((e) => e.seq > since), latestSeq: completionSeq };
}

function emitCompletion(job) {
  completionSeq += 1;
  const event = {
    seq: completionSeq, jobId: job.id, kind: job.kind, state: job.state,
    exitCode: job.exitCode, durationMs: (job.finishedAt || Date.now()) - job.startedAt,
    finishedAt: new Date(job.finishedAt || Date.now()).toISOString(),
    commandPreview: job.commandPreview,
  };
  completionEvents.push(event);
  if (completionEvents.length > 200) completionEvents.splice(0, completionEvents.length - 200);
  for (const listener of completionListeners) {
    try { listener(event); } catch { /* listener errors never affect jobs */ }
  }
}

function pruneJobs() {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if (job.state !== 'running' && job.finishedAt && (now - job.finishedAt) > JOB_TTL_MS) {
      jobs.delete(id);
    }
  }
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
  const stdout = job.stdoutBuf.toString();
  const stderr = job.stderrBuf.toString();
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
    stdoutChars: job.stdoutBuf.total,
    stderrChars: job.stderrBuf.total,
    stdoutRetained: stdout.length,
    stderrRetained: stderr.length,
    stdoutTruncated: job.stdoutBuf.truncated,
    stderrTruncated: job.stderrBuf.truncated,
    stdout,
    stderr,
  };
}

export function startJob({
  kind, requiredMode = 'edit', file, args = [], cwd, env = {}, stdin,
  timeoutMs = 300000, commandPreview = '',
}) {
  pruneJobs();
  const id = `job_${crypto.randomBytes(8).toString('hex')}`;
  const startedAt = Date.now();
  const preview = String(commandPreview).slice(0, 300);

  const job = {
    id, kind, requiredMode, cwd, commandPreview: preview,
    startedAt, finishedAt: null, state: 'running',
    exitCode: null, signal: null, timedOut: false, cancelled: false, spawnError: null,
    stdoutBuf: createCappedBuffer(MAX_OUTPUT_CHARS),
    stderrBuf: createCappedBuffer(MAX_OUTPUT_CHARS),
    child: null, timeoutTimer: null, hardStopTimer: null, settled: false,
  };

  jobs.set(id, job);

  let child;
  try {
    child = spawn(file, args, {
      cwd,
      env: buildChildEnv(env),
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

  const finish = () => {
    if (job.settled) return;
    job.settled = true;
    if (job.timeoutTimer) { clearTimeout(job.timeoutTimer); job.timeoutTimer = null; }
    if (job.hardStopTimer) { clearTimeout(job.hardStopTimer); job.hardStopTimer = null; }
    job.stdoutBuf.append(stdoutDecoder.end());
    job.stderrBuf.append(stderrDecoder.end());
    job.finishedAt = Date.now();
    if (job.spawnError) job.state = 'spawn_error';
    else if (job.cancelled) job.state = 'cancelled';
    else if (job.timedOut) job.state = 'timed_out';
    else if (job.exitCode === 0) job.state = 'completed';
    else job.state = 'failed';
    job.child = null;
    emitCompletion(job);

    audit({
      tool: `job:${kind}`, event: 'job_finished', jobId: id, state: job.state,
      commandPreview: preview, cwd, exitCode: job.exitCode, signal: job.signal,
      timedOut: job.timedOut, cancelled: job.cancelled,
      durationMs: job.finishedAt - job.startedAt,
      stdoutChars: job.stdoutBuf.total, stderrChars: job.stderrBuf.total,
    });
  };

  job._finish = finish;

  job.timeoutTimer = setTimeout(() => {
    if (job.settled) return;
    job.timedOut = true;
    killTree(child);
    if (!job.hardStopTimer) job.hardStopTimer = setTimeout(finish, 3000);
  }, Math.max(1000, timeoutMs));
  if (typeof job.timeoutTimer.unref === 'function') job.timeoutTimer.unref();

  child.stdout.on('data', (chunk) => job.stdoutBuf.append(stdoutDecoder.write(chunk)));
  child.stderr.on('data', (chunk) => job.stderrBuf.append(stderrDecoder.write(chunk)));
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

export async function waitForJob(id, waitSec = 0) {
  const maxMs = Math.min(Math.max(0, Number(waitSec) || 0), 60) * 1000;
  const deadline = Date.now() + maxMs;
  while (Date.now() < deadline) {
    const job = jobs.get(id);
    if (!job || job.state !== 'running') break;
    await new Promise((r) => setTimeout(r, 50));
  }
  return getJobStatus(id);
}

export function listJobs({ state = 'all' } = {}) {
  pruneJobs();
  const items = [...jobs.values()].sort((a, b) => b.startedAt - a.startedAt);
  const filtered = state && state !== 'all' ? items.filter((j) => j.state === state) : items;
  return filtered.map(snapshot);
}

export function getJobOutput(id, { stream = 'both', offset = 0, maxChars = 60000, tail = false } = {}) {
  pruneJobs();
  const job = jobs.get(id);
  if (!job) return null;
  const stdoutFull = job.stdoutBuf.toString();
  const stderrFull = job.stderrBuf.toString();
  const limit = Math.min(Math.max(1000, Math.floor(Number(maxChars) || 60000)), 120000);
  const start = Math.max(0, Math.floor(Number(offset) || 0));

  const sliceStream = (full, cap) => {
    if (tail) {
      const from = Math.max(0, full.length - cap);
      return { text: full.slice(from), offset: from, nextOffset: full.length, hasMore: false };
    }
    const text = full.slice(start, start + cap);
    return { text, offset: start, nextOffset: start + text.length, hasMore: start + text.length < full.length };
  };

  const out = {
    id: job.id, kind: job.kind, state: job.state, stream, tail: Boolean(tail),
    offset: tail ? null : start,
    stdoutTotal: job.stdoutBuf.total, stderrTotal: job.stderrBuf.total,
    stdoutRetained: stdoutFull.length, stderrRetained: stderrFull.length,
    stdoutTruncated: job.stdoutBuf.truncated, stderrTruncated: job.stderrBuf.truncated,
  };
  if (stream === 'stdout') {
    const s = sliceStream(stdoutFull, limit);
    out.stdout = s.text; out.offset = s.offset; out.nextOffset = s.nextOffset; out.hasMore = s.hasMore;
  } else if (stream === 'stderr') {
    const s = sliceStream(stderrFull, limit);
    out.stderr = s.text; out.offset = s.offset; out.nextOffset = s.nextOffset; out.hasMore = s.hasMore;
  } else {
    const half = Math.max(500, Math.floor(limit / 2));
    const so = sliceStream(stdoutFull, half);
    const se = sliceStream(stderrFull, half);
    out.stdout = so.text; out.stderr = se.text;
    out.nextStdoutOffset = so.nextOffset; out.nextStderrOffset = se.nextOffset;
    out.hasMore = so.hasMore || se.hasMore;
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

/** Remove finished jobs (optionally by jobId or olderThanSec). Running jobs are never removed. */
export function cleanupJobs({ jobId, olderThanSec } = {}) {
  pruneJobs();
  const now = Date.now();
  const removed = [];
  if (jobId) {
    const job = jobs.get(jobId);
    if (!job) return { removed, remaining: jobs.size, notFound: true };
    if (job.state === 'running') return { removed, remaining: jobs.size, running: true };
    jobs.delete(jobId);
    removed.push(jobId);
    audit({ tool: 'job_cleanup', event: 'job_removed', jobId });
    return { removed, remaining: jobs.size };
  }
  const minAgeMs = Math.max(0, Number(olderThanSec) || 0) * 1000;
  for (const [id, job] of jobs) {
    if (job.state === 'running') continue;
    const finished = job.finishedAt || job.startedAt;
    if (now - finished >= minAgeMs) {
      jobs.delete(id);
      removed.push(id);
    }
  }
  if (removed.length > 0) {
    audit({ tool: 'job_cleanup', event: 'jobs_cleaned', count: removed.length });
  }
  return { removed, remaining: jobs.size };
}

export function _clearJobsForTest() {
  for (const job of jobs.values()) {
    if (job.timeoutTimer) clearTimeout(job.timeoutTimer);
    if (job.hardStopTimer) clearTimeout(job.hardStopTimer);
    if (job.child) killTree(job.child);
  }
  jobs.clear();
}
