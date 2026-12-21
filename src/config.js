import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const LOG_DIR = path.join(ROOT, 'logs');
export const AUDIT_LOG = path.join(LOG_DIR, 'audit.jsonl');
export const TELEMETRY_LOG = process.env.GCM_TELEMETRY_LOG || path.join(LOG_DIR, 'telemetry.jsonl');
export const TELEMETRY_ENABLED = process.env.GCM_TELEMETRY !== '0';
/** Operator-defined verification profiles (commands the server owner approved). */
export const VERIFY_PROFILES_FILE = process.env.GCM_VERIFY_PROFILES
  || path.join(ROOT, 'config', 'verify-profiles.json');
/** Optional language server command for lsp_symbol, e.g. clangd. Empty disables it. */
export const LSP_COMMAND = process.env.GCM_LSP_COMMAND || '';
export const LSP_ARGS = (() => {
  const raw = process.env.GCM_LSP_ARGS || '';
  if (!raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.every((a) => typeof a === 'string')) return parsed;
  } catch { /* fall through to whitespace split */ }
  return raw.split(/\s+/).filter(Boolean);
})();
/** Operator-configured SSH hosts for remote_ssh: JSON object name -> {host,user,port,identityFile}. */
export const SSH_HOSTS = (() => {
  const raw = process.env.GCM_SSH_HOSTS || '';
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch { return {}; }
})();
/** Tool list profile: "full" (default) or "coding" (hides admin/delegation tools). */
export const TOOL_PROFILE = (process.env.GCM_TOOL_PROFILE || 'full').toLowerCase();

export const SERVER_NAME = 'gemini-computer-mcp';
export const SERVER_VERSION = '0.3.0';

export const HOST = process.env.GCM_HOST || '127.0.0.1';
function positiveIntEnv(name, fallback, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

export const PORT = positiveIntEnv('GCM_PORT', 7391, { min: 1, max: 65535 });
export const MCP_PATH = process.env.GCM_MCP_PATH || '/mcp';

// ---- OAuth 2.1 / MCP authorization settings -----------------------------------------------
export const OAUTH_SCOPES = ['mcp:tools'];
/** Authorization modes, least to most permissive. */
export const WORKSPACE_MODES = ['read-only', 'edit', 'allow-all'];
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
  // Empty disables the browser Authorization Code consent flow (fail closed).
  // Set a passphrase of at least 12 characters to let the resource owner approve clients
  // that were registered through Dynamic Client Registration.
  approvalPassword: '',
  // Optional static Bearer token for headless/local MCP clients (e.g. dsh) that do not
  // run the interactive OAuth flow. Empty keeps OAuth-only behavior unchanged.
  // When set, must be 32-512 non-whitespace characters.
  bearerToken: '',
  // Directories exposed to the read-only workspace tools; empty disables them.
  workspaceRoots: [],
  // Default authorization mode: read-only | edit | allow-all. Per-workspace mode overrides it.
  mode: 'read-only',
};

export const BEARER_TOKEN_MIN_LENGTH = 32;
const BEARER_TOKEN_MAX_LENGTH = 512;

function validateBearerToken(value, label) {
  if (value === undefined) return '';
  if (typeof value !== 'string') {
    throw new Error(`${label} must be a string`);
  }
  if (value === '') return '';
  if (value.length < BEARER_TOKEN_MIN_LENGTH || value.length > BEARER_TOKEN_MAX_LENGTH || /\s/.test(value)) {
    throw new Error(`${label} must be empty (disables static Bearer auth) or ${BEARER_TOKEN_MIN_LENGTH}-${BEARER_TOKEN_MAX_LENGTH} non-whitespace characters`);
  }
  return value;
}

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

  if (cfg.publicUrl !== undefined && typeof cfg.publicUrl !== 'string') {
    errors.push('publicUrl must be a string');
  }
  let publicUrl = '';
  if (typeof cfg.publicUrl === 'string' && cfg.publicUrl.trim() !== '') {
    try {
      const u = new URL(cfg.publicUrl.trim());
      if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.search || u.hash
          || (u.pathname !== '/' && u.pathname !== '')) {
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

  if (cfg.approvalPassword !== undefined && typeof cfg.approvalPassword !== 'string') {
    errors.push('approvalPassword must be a string');
  }
  const approvalPassword = typeof cfg.approvalPassword === 'string' ? cfg.approvalPassword : '';
  if (approvalPassword !== ''
      && (approvalPassword.trim().length < 12 || approvalPassword.length > 256)) {
    errors.push('approvalPassword must be empty (disables browser consent) or 12-256 characters with at least 12 non-whitespace characters');
  }

  let bearerToken = '';
  try {
    bearerToken = validateBearerToken(cfg.bearerToken, 'bearerToken');
  } catch (err) {
    errors.push(err.message);
  }

  if (cfg.workspaceRoots !== undefined && !Array.isArray(cfg.workspaceRoots)) {
    errors.push('workspaceRoots must be an array of directory paths');
  }
  const workspaceRoots = [];
  if (Array.isArray(cfg.workspaceRoots)) {
    if (cfg.workspaceRoots.length > 32) errors.push('workspaceRoots must contain at most 32 directories');
    for (const entry of cfg.workspaceRoots) {
      const entryPath = typeof entry === 'string' ? entry : entry && typeof entry === 'object' ? entry.path : '';
      const entryMode = entry && typeof entry === 'object' && entry.mode !== undefined ? entry.mode : undefined;
      if (typeof entryPath !== 'string' || entryPath.trim() === '' || entryPath.length > 1024
          || (entryMode !== undefined && !WORKSPACE_MODES.includes(entryMode))) {
        errors.push('workspaceRoots entries must be path strings or {path, mode} objects with mode read-only, edit or allow-all');
        break;
      }
      workspaceRoots.push(entryMode === undefined ? entryPath.trim() : { path: entryPath.trim(), mode: entryMode });
    }
  }

  if (!WORKSPACE_MODES.includes(cfg.mode)) {
    errors.push('mode must be read-only, edit or allow-all');
  }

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
    approvalPassword,
    bearerToken,
    workspaceRoots,
    mode: cfg.mode,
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
      // Tolerate a UTF-8 BOM added by Windows editors or scripts rewriting the config.
      raw = JSON.parse(text.replace(/^\uFEFF/, ''));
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

// ---- Live workspace / authorization-mode state --------------------------------------------
// The global mode and workspace roots can change while the server runs (settings page,
// workspace_* MCP tools, or an external edit of the config file). MCP_MODE and
// WORKSPACE_ROOTS are live ESM bindings: importers always see the current values, and
// the tool list is filtered from them on every request. Environment overrides
// (GCM_MODE / GCM_WORKSPACE_ROOTS) still win over the config file for their own aspect.
// Only mode/workspaceRoots are hot-reloaded; credentials and other OAuth fields are not.

const ENV_MODE = process.env.GCM_MODE || undefined;
if (ENV_MODE !== undefined && !WORKSPACE_MODES.includes(ENV_MODE)) {
  throw new Error('GCM_MODE must be read-only, edit or allow-all');
}
const ENV_WORKSPACE_ROOTS = process.env.GCM_WORKSPACE_ROOTS === undefined
  ? undefined
  : process.env.GCM_WORKSPACE_ROOTS.split(path.delimiter).map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    const sep = entry.lastIndexOf('|');
    const mode = sep > 0 ? entry.slice(sep + 1).trim() : '';
    return WORKSPACE_MODES.includes(mode)
      ? { path: entry.slice(0, sep).trim(), mode }
      : { path: entry };
  });

/** Current global authorization mode (live binding; see reloadWorkspaceSettings). */
export let MCP_MODE = ENV_MODE || OAUTH_CONFIG_DEFAULTS.mode;
/** Current workspace roots: [{ path, mode (effective), explicitMode (null = inherits global) }]. */
export let WORKSPACE_ROOTS = [];
// Config-file values as last loaded, kept separately so a mutation can preserve
// entries that inherit the global mode instead of freezing their effective mode.
let configMode = OAUTH_CONFIG_DEFAULTS.mode;
let configWorkspaceRoots = [];

function applyWorkspaceSettings(config) {
  configMode = config.mode;
  configWorkspaceRoots = config.workspaceRoots.map((entry) => (typeof entry === 'string'
    ? { path: entry, mode: null }
    : { path: entry.path, mode: entry.mode ?? null }));
  MCP_MODE = ENV_MODE || configMode;
  const source = ENV_WORKSPACE_ROOTS ?? configWorkspaceRoots;
  WORKSPACE_ROOTS = [...new Map(source
    .map((entry) => ({
      path: path.resolve(entry.path),
      mode: entry.mode || MCP_MODE,
      explicitMode: entry.mode || null,
    }))
    .map((entry) => [entry.path.toLowerCase(), entry])).values()];
}

/**
 * Snapshot of the live workspace settings for display/mutation decisions.
 * Contains no credentials or other config fields.
 */
export function getWorkspaceSettings() {
  return {
    mode: MCP_MODE,
    configMode,
    modeOverriddenByEnv: ENV_MODE !== undefined,
    workspaceRootsOverriddenByEnv: ENV_WORKSPACE_ROOTS !== undefined,
    workspaceRoots: WORKSPACE_ROOTS.map((entry) => ({ ...entry })),
    configWorkspaceRoots: configWorkspaceRoots.map((entry) => ({ ...entry })),
  };
}

let lastReloadError = '';
/**
 * Re-read mode/workspaceRoots from the config file and apply them immediately.
 * Called before listing/calling tools so external edits (and settings-page saves
 * from another process) take effect without a restart. A malformed file keeps the
 * last good values instead of taking the server down; the error is logged once.
 */
export function reloadWorkspaceSettings() {
  try {
    const raw = JSON.parse(fs.readFileSync(OAUTH_CONFIG_FILE, 'utf8').replace(/^\uFEFF/, ''));
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('top-level JSON value must be an object');
    }
    applyWorkspaceSettings(normalizeOAuthConfig(raw));
    lastReloadError = '';
  } catch (err) {
    const message = `keeping previous workspace settings; cannot reload ${OAUTH_CONFIG_FILE}: ${err.message}`;
    if (message !== lastReloadError) {
      lastReloadError = message;
      console.error(`[${SERVER_NAME}] WARNING: ${message}`);
    }
  }
  return getWorkspaceSettings();
}

/**
 * Persist workspace folders and/or the global mode to the gitignored config file,
 * preserving every other config field (credentials are never returned), then apply
 * the new values to the running server immediately. Omitted fields keep their
 * current config values. workspaceRoots entries are path strings (inherit the
 * global mode) or { path, mode } objects; { path, mode: null } also inherits.
 * Environment overrides still win for their aspect until removed and restarted.
 */
export function updateWorkspaceSettings({ mode, workspaceRoots } = {}) {
  const current = ensureOAuthConfig();
  const entries = workspaceRoots === undefined
    ? current.workspaceRoots
    : workspaceRoots.map((entry) => (entry && typeof entry === 'object' && entry.mode == null
      ? entry.path
      : entry));
  const config = normalizeOAuthConfig({
    ...current,
    mode: mode === undefined ? current.mode : mode,
    workspaceRoots: entries,
  });
  writeOAuthConfig(config);
  applyWorkspaceSettings(config);
  return getWorkspaceSettings();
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
export const OAUTH_ACCESS_TOKEN_TTL_SEC = positiveIntEnv('GCM_OAUTH_ACCESS_TTL', INITIAL_OAUTH_CONFIG.accessTokenTtlSec, { min: 60, max: 31536000 });
export const OAUTH_REFRESH_TOKEN_TTL_SEC = positiveIntEnv('GCM_OAUTH_REFRESH_TTL', INITIAL_OAUTH_CONFIG.refreshTokenTtlSec, { min: 300, max: 31536000 });
export const OAUTH_DCR_ENABLED = process.env.GCM_OAUTH_DISABLE_DCR === '1' ? false : INITIAL_OAUTH_CONFIG.dcrEnabled;
const ENV_APPROVAL_PASSWORD = process.env.GCM_APPROVAL_PASSWORD;
if (ENV_APPROVAL_PASSWORD !== undefined && ENV_APPROVAL_PASSWORD !== ''
    && (ENV_APPROVAL_PASSWORD.trim().length < 12 || ENV_APPROVAL_PASSWORD.length > 256)) {
  throw new Error('GCM_APPROVAL_PASSWORD must be empty (disables browser consent) or 12-256 characters with at least 12 non-whitespace characters');
}
export const OAUTH_APPROVAL_PASSWORD = ENV_APPROVAL_PASSWORD !== undefined
  ? ENV_APPROVAL_PASSWORD
  : INITIAL_OAUTH_CONFIG.approvalPassword;

const ENV_BEARER_TOKEN = process.env.GCM_BEARER_TOKEN;
if (ENV_BEARER_TOKEN !== undefined) {
  validateBearerToken(ENV_BEARER_TOKEN, 'GCM_BEARER_TOKEN');
}
export const BEARER_TOKEN = ENV_BEARER_TOKEN !== undefined
  ? ENV_BEARER_TOKEN
  : INITIAL_OAUTH_CONFIG.bearerToken;

applyWorkspaceSettings(INITIAL_OAUTH_CONFIG);

export const DEFAULT_CWD = process.env.GCM_DEFAULT_CWD || ROOT;
export const MAX_OUTPUT_CHARS = positiveIntEnv('GCM_MAX_OUTPUT_CHARS', 120000, { min: 100 });
// Per-call budget for text delivered to the model. Oversized results are stored
// server-side and paged through with output_read. 0 disables the budget.
export const OUTPUT_BUDGET_CHARS = positiveIntEnv('GCM_OUTPUT_BUDGET_CHARS', 24000, { min: 0 });
export const MAX_TIMEOUT_SEC = positiveIntEnv('GCM_MAX_TIMEOUT_SEC', 600, { min: 1, max: 86400 });
// Empty means "let wsl.exe use the user's default distribution".
export const WSL_DEFAULT_DISTRO = process.env.GCM_WSL_DISTRO || '';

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

/** Locate Git for Windows' bash; never fall back to System32/WSL bash.exe. */
function findGitBash() {
  const candidates = [process.env.GCM_GIT_BASH];
  for (const base of [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], path.join(localAppData, 'Programs')]) {
    if (base) candidates.push(path.join(base, 'Git', 'bin', 'bash.exe'));
  }
  const gitExe = findOnPath('git.exe');
  if (gitExe) {
    const gitDir = path.dirname(gitExe); // ...\Git\cmd\git.exe or ...\Git\bin\git.exe
    const gitRoot = /^(cmd|bin)$/i.test(path.basename(gitDir)) ? path.dirname(gitDir) : gitDir;
    candidates.push(path.join(gitRoot, 'bin', 'bash.exe'), path.join(gitRoot, 'usr', 'bin', 'bash.exe'));
  }
  const launcher = findOnPath('git-bash.exe');
  if (launcher) candidates.push(path.join(path.dirname(launcher), 'bin', 'bash.exe'));
  return firstExisting(candidates);
}

export const BINS = {
  // Only PowerShell 7 (pwsh), never Windows PowerShell 5.1.
  pwsh: firstExisting([
    process.env.GCM_PWSH,
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'PowerShell', '7', 'pwsh.exe'),
    findOnPath('pwsh.exe'),
  ]),
  gitBash: findGitBash(),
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
  git: firstExisting([process.env.GCM_GIT, findOnPath('git.exe'), findOnPath('git')]),
  rg: firstExisting([process.env.GCM_RG, findOnPath('rg.exe'), findOnPath('rg')]),
  clangd: firstExisting([process.env.GCM_CLANGD, findOnPath('clangd.exe'), findOnPath('clangd')]),
  ssh: firstExisting([process.env.GCM_SSH, findOnPath('ssh.exe'), findOnPath('ssh')]),
};

// DSH CLI is shipped inside the installed app; launch it through the app's Electron binary in Node mode.
// The CLI path is derived from the launcher location and can be overridden with GCM_DSH_EXE / GCM_DSH_CLI.
function dshExeFromPathHint() {
  const pathEnv = process.env.PATH || process.env.Path || '';
  for (const rawDir of pathEnv.split(path.delimiter)) {
    const dir = rawDir.replace(/^"|"$/g, '').trim();
    if (!dir || !dir.toLowerCase().includes('deepseek harness')) continue;
    let current = path.resolve(dir);
    for (let depth = 0; depth < 8; depth += 1) {
      const candidate = path.join(current, 'DeepSeek Harness.exe');
      if (fs.existsSync(candidate)) return candidate;
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  return null;
}
const dshExe = firstExisting([
  process.env.GCM_DSH_EXE,
  path.join(process.env.ProgramFiles || 'C:\\Program Files', 'DeepSeek Harness', 'DeepSeek Harness.exe'),
  path.join(localAppData, 'Programs', 'DeepSeek Harness', 'DeepSeek Harness.exe'),
  findOnPath('DeepSeek Harness.exe'),
  dshExeFromPathHint(),
]);
export const DSH = {
  exe: dshExe,
  // This file lives inside resources\\app.asar (a virtual path only the Electron runtime can read),
  // so plain fs.existsSync from external Node returns false. Do not gate it on existsSync.
  cli: process.env.GCM_DSH_CLI || (dshExe
    ? path.join(path.dirname(dshExe), 'resources', 'app.asar', 'dsh', 'node_modules', '@deepseek-ai', 'dsh-desktop-host', 'lib', 'cli.js')
    : ''),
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
