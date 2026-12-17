import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const LOG_DIR = path.join(ROOT, 'logs');
export const AUDIT_LOG = path.join(LOG_DIR, 'audit.jsonl');

export const SERVER_NAME = 'gemini-computer-mcp';
export const SERVER_VERSION = '0.3.0';

export const HOST = process.env.GCM_HOST || '127.0.0.1';
// 7391 is intentional: 7341 is the default of the separate "local-mcp-bridge-server" project.
export const PORT = Number(process.env.GCM_PORT || 7391);
export const MCP_PATH = process.env.GCM_MCP_PATH || '/mcp';

// ---- OAuth 2.1 / MCP authorization settings -----------------------------------------------
export const OAUTH_SCOPES = ['mcp:tools'];
export const OAUTH_AUTH_CODE_TTL_SEC = 300;
export const OAUTH_STORE_FILE = process.env.GCM_OAUTH_STORE || path.join(ROOT, 'oauth-store.json');

/** OAuth client credentials + tunables live here (NOT in source code; gitignored). */
export const OAUTH_CONFIG_FILE = process.env.GCM_OAUTH_CONFIG || path.join(ROOT, 'config', 'oauth', 'config.json');
/** Runtime cache of the last access token obtained by `oauth-cli.js token` (gitignored). */
export const OAUTH_TOKEN_CACHE_FILE = process.env.GCM_OAUTH_TOKEN_CACHE || path.join(ROOT, 'oauth-token.json');
/** Legacy v0.2 credentials file, read once for migration into config/oauth/config.json. */
const LEGACY_CREDENTIALS_FILE = process.env.GCM_OAUTH_CREDENTIALS || path.join(ROOT, 'oauth-credentials.json');

const OAUTH_CONFIG_DEFAULTS = {
  clientId: '',
  clientSecret: '',
  clientName: 'Gemini Computer MCP Provisioned CLI Client',
  scope: OAUTH_SCOPES[0],
  publicUrl: '',
  accessTokenTtlSec: 3600,
  refreshTokenTtlSec: 30 * 24 * 3600,
  dcrEnabled: true,
};

function generateOAuthClientCredentials() {
  return {
    clientId: `gcm_cli_${crypto.randomBytes(18).toString('base64url')}`,
    clientSecret: `gcm_cs_${crypto.randomBytes(32).toString('base64url')}`,
  };
}

/** Validate + normalize an OAuth config object; throws with all problems listed. */
function normalizeOAuthConfig(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const cfg = { ...OAUTH_CONFIG_DEFAULTS, ...input };
  const errors = [];

  const clientId = typeof cfg.clientId === 'string' ? cfg.clientId.trim() : '';
  if (!/^[A-Za-z0-9._-]{8,128}$/.test(clientId)) {
    errors.push('clientId must be 8-128 characters of [A-Za-z0-9._-]');
  }
  const clientSecret = typeof cfg.clientSecret === 'string' ? cfg.clientSecret.trim() : '';
  if (clientSecret.length < 16 || clientSecret.length > 256 || /\s/.test(clientSecret)) {
    errors.push('clientSecret must be 16-256 non-whitespace characters');
  }
  const clientName = typeof cfg.clientName === 'string' && cfg.clientName.trim()
    ? cfg.clientName.trim().slice(0, 120)
    : OAUTH_CONFIG_DEFAULTS.clientName;

  const scopeTokens = String(cfg.scope || '').trim().split(/\s+/).filter(Boolean);
  if (scopeTokens.length === 0 || !scopeTokens.every((s) => OAUTH_SCOPES.includes(s))) {
    errors.push(`scope must be a space-separated subset of: ${OAUTH_SCOPES.join(' ')}`);
  }
  const scope = [...new Set(scopeTokens)].join(' ');

  let publicUrl = '';
  if (typeof cfg.publicUrl === 'string' && cfg.publicUrl.trim() !== '') {
    try {
      const u = new URL(cfg.publicUrl.trim());
      if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.search || u.hash) {
        errors.push('publicUrl must be an http(s) origin URL without credentials, query or fragment');
      } else {
        publicUrl = cfg.publicUrl.trim().replace(/\/+$/, '');
      }
    } catch {
      errors.push('publicUrl must be a valid URL (or empty to derive from host/port)');
    }
  }

  const accessTokenTtlSec = Number(cfg.accessTokenTtlSec);
  if (!Number.isInteger(accessTokenTtlSec) || accessTokenTtlSec < 60 || accessTokenTtlSec > 31536000) {
    errors.push('accessTokenTtlSec must be an integer between 60 and 31536000');
  }
  const refreshTokenTtlSec = Number(cfg.refreshTokenTtlSec);
  if (!Number.isInteger(refreshTokenTtlSec) || refreshTokenTtlSec < 300 || refreshTokenTtlSec > 31536000) {
    errors.push('refreshTokenTtlSec must be an integer between 300 and 31536000');
  }
  if (typeof cfg.dcrEnabled !== 'boolean') errors.push('dcrEnabled must be true or false');

  if (errors.length > 0) {
    throw new Error(`Invalid OAuth config (${OAUTH_CONFIG_FILE}): ${errors.join('; ')}`);
  }
  return {
    clientId,
    clientSecret,
    clientName,
    scope,
    publicUrl,
    accessTokenTtlSec,
    refreshTokenTtlSec,
    dcrEnabled: cfg.dcrEnabled,
  };
}

function writeOAuthConfig(config) {
  fs.mkdirSync(path.dirname(OAUTH_CONFIG_FILE), { recursive: true });
  const tmp = `${OAUTH_CONFIG_FILE}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(config, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, OAUTH_CONFIG_FILE);
}

/**
 * Load config/oauth/config.json, creating it when missing (random clientId/clientSecret).
 * - First run after v0.2 migrates clientId/clientSecret from the legacy oauth-credentials.json.
 * - `rotate: true` generates a fresh clientId + clientSecret and persists them (CLI provision --force).
 * - An existing malformed file or invalid fields throw instead of being silently overwritten.
 */
export function ensureOAuthConfig({ rotate = false } = {}) {
  let raw = null;
  const exists = fs.existsSync(OAUTH_CONFIG_FILE);
  if (exists) {
    let text;
    try {
      text = fs.readFileSync(OAUTH_CONFIG_FILE, 'utf8');
      raw = JSON.parse(text);
    } catch (err) {
      throw new Error(`Cannot parse ${OAUTH_CONFIG_FILE}: ${err.message}. Fix or delete the file to regenerate it.`);
    }
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`Invalid OAuth config (${OAUTH_CONFIG_FILE}): top-level JSON value must be an object`);
    }
    const hasCredentials = typeof raw.clientId === 'string' && raw.clientId.trim() !== ''
      && typeof raw.clientSecret === 'string' && raw.clientSecret.trim() !== '';
    if (hasCredentials && !rotate) return normalizeOAuthConfig(raw);
  }

  let base = raw && typeof raw === 'object' ? { ...raw } : { ...OAUTH_CONFIG_DEFAULTS };

  // v0.2 -> v0.3 migration: reuse the existing provisioned client credentials once.
  if (!rotate && (!base.clientId || !base.clientSecret)) {
    try {
      const legacy = JSON.parse(fs.readFileSync(LEGACY_CREDENTIALS_FILE, 'utf8'));
      if (legacy && typeof legacy === 'object'
          && typeof legacy.clientId === 'string' && typeof legacy.clientSecret === 'string'
          && legacy.clientId.trim() && legacy.clientSecret.trim()) {
        base.clientId = legacy.clientId.trim();
        base.clientSecret = legacy.clientSecret.trim();
        if (!base.scope && legacy.scope) base.scope = legacy.scope;
      }
    } catch {
      // no legacy credentials to migrate
    }
  }

  if (rotate || !base.clientId || !base.clientSecret) {
    Object.assign(base, generateOAuthClientCredentials());
  }

  const config = normalizeOAuthConfig(base);
  writeOAuthConfig(config);
  return config;
}

const INITIAL_OAUTH_CONFIG = ensureOAuthConfig();
export const OAUTH_CLIENT_ID = INITIAL_OAUTH_CONFIG.clientId;
export const OAUTH_CLIENT_SECRET = INITIAL_OAUTH_CONFIG.clientSecret;
/**
 * Public base URL used in metadata, issuer and resource values. Priority:
 * GCM_PUBLIC_URL env > config.publicUrl > http://<GCM_HOST>:<GCM_PORT>.
 * Set GCM_PUBLIC_URL (or config.publicUrl) to your HTTPS tunnel origin when exposing this server.
 */
export const OAUTH_PUBLIC_URL = (process.env.GCM_PUBLIC_URL || INITIAL_OAUTH_CONFIG.publicUrl || '').replace(/\/+$/, '');
export const DEFAULT_PUBLIC_URL = OAUTH_PUBLIC_URL || `http://${HOST}:${PORT}`;
export const OAUTH_ACCESS_TOKEN_TTL_SEC = Number(process.env.GCM_OAUTH_ACCESS_TTL || INITIAL_OAUTH_CONFIG.accessTokenTtlSec);
export const OAUTH_REFRESH_TOKEN_TTL_SEC = Number(process.env.GCM_OAUTH_REFRESH_TTL || INITIAL_OAUTH_CONFIG.refreshTokenTtlSec);
export const OAUTH_DCR_ENABLED = process.env.GCM_OAUTH_DISABLE_DCR === '1' ? false : INITIAL_OAUTH_CONFIG.dcrEnabled;

export const DEFAULT_CWD = process.env.GCM_DEFAULT_CWD || ROOT;
export const MAX_OUTPUT_CHARS = Number(process.env.GCM_MAX_OUTPUT_CHARS || 120000);
export const MAX_TIMEOUT_SEC = Number(process.env.GCM_MAX_TIMEOUT_SEC || 600);
export const WSL_DEFAULT_DISTRO = process.env.GCM_WSL_DISTRO || 'Ubuntu-26.04';

/** Optional allow-list of directories the cwd argument may point to (path.delimiter separated). */
export const ALLOWED_ROOTS = (process.env.GCM_ALLOWED_ROOTS || '')
  .split(path.delimiter)
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => path.resolve(s));

function firstExisting(candidates) {
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return null;
}

export function findOnPath(exe) {
  const pathEnv = process.env.PATH || process.env.Path || '';
  for (const rawDir of pathEnv.split(path.delimiter)) {
    const dir = rawDir.replace(/^"|"$/g, '').trim();
    if (!dir) continue;
    const full = path.join(dir, exe);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');

export const BINS = {
  // Hard rule of this machine: only PowerShell 7 (pwsh), never Windows PowerShell 5.1.
  pwsh: firstExisting([
    process.env.GCM_PWSH,
    'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
    findOnPath('pwsh.exe'),
  ]),
  gitBash: firstExisting([
    process.env.GCM_GIT_BASH,
    'D:\\Program Files\\Git\\bin\\bash.exe',
    'C:\\Program Files\\Git\\bin\\bash.exe',
    findOnPath('bash.exe'),
  ]),
  wsl: firstExisting([
    process.env.GCM_WSL,
    'C:\\Windows\\System32\\wsl.exe',
    'C:\\Program Files\\WSL\\wsl.exe',
    findOnPath('wsl.exe'),
  ]),
  agy: firstExisting([
    process.env.GCM_AGY,
    path.join(localAppData, 'agy', 'bin', 'agy.exe'),
    findOnPath('agy.exe'),
  ]),
  python: firstExisting([findOnPath('python.exe')]),
  uv: firstExisting([findOnPath('uv.exe')]),
  node: process.execPath,
  git: firstExisting([findOnPath('git.exe')]),
};

// DSH CLI is shipped inside the installed app; launch it through the app's Electron binary in Node mode.
export const DSH = {
  exe: firstExisting([
    process.env.GCM_DSH_EXE,
    'D:\\Program Files\\DeepSeek Harness\\DeepSeek Harness.exe',
  ]),
  // This file lives inside resources\\app.asar (a virtual path only the Electron runtime can read),
  // so plain fs.existsSync from external Node returns false. Do not gate it on existsSync.
  cli: process.env.GCM_DSH_CLI
    || 'D:\\Program Files\\DeepSeek Harness\\resources\\app.asar\\dsh\\node_modules\\@deepseek-ai\\dsh-desktop-host\\lib\\cli.js',
};

/** Environment variables applied to every child process so output is UTF-8. */
export const BASE_CHILD_ENV = {
  LANG: 'C.UTF-8',
  LC_ALL: 'C.UTF-8',
  PYTHONIOENCODING: 'utf-8',
  PYTHONUTF8: '1',
  TERM: 'dumb',
  NO_COLOR: '1',
  GIT_PAGER: 'cat',
  PAGER: 'cat',
};

export function resolveCwd(input) {
  const cwd = path.resolve(DEFAULT_CWD, typeof input === 'string' && input.trim() ? input.trim() : '.');
  if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
    throw new Error(`cwd does not exist or is not a directory: ${cwd}`);
  }
  if (ALLOWED_ROOTS.length > 0) {
    const allowed = ALLOWED_ROOTS.some((root) => {
      const rel = path.relative(root, cwd);
      return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
    });
    if (!allowed) throw new Error(`cwd is outside GCM_ALLOWED_ROOTS: ${cwd}`);
  }
  return cwd;
}

export function clampTimeout(value, fallbackSec, maxSec = MAX_TIMEOUT_SEC) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallbackSec;
  return Math.min(Math.max(1, Math.round(n)), maxSec);
}
