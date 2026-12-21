// Settings page for workspace folders and authorization modes.
//
// Access control: when an approval password is configured, the page requires
// signing in with that password (the same passphrase used for OAuth consent).
// When no approval password is configured, only direct loopback requests are
// accepted, so a public tunnel cannot reach the page before a password exists.
// Saving writes the local config file and applies to the running MCP server
// immediately (the same live update the workspace_* MCP tools perform).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { ensureOAuthConfig, updateWorkspaceSettings, OAUTH_APPROVAL_PASSWORD, BEARER_TOKEN } from './config.js';

const MODES = ['read-only', 'edit', 'allow-all'];
const SESSION_COOKIE = 'gcm_settings_session';
const CSRF_COOKIE = 'gcm_settings_csrf';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const loginAttempts = new Map();

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function timingSafeEqualText(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function sessionValue() {
  const exp = String(Date.now() + SESSION_TTL_MS);
  const key = crypto.createHash('sha256').update(OAUTH_APPROVAL_PASSWORD).digest();
  const sig = crypto.createHmac('sha256', key).update(exp).digest('base64url');
  return `${exp}.${sig}`;
}

function hasValidSession(req) {
  if (!OAUTH_APPROVAL_PASSWORD) return false;
  const raw = parseCookies(req)[SESSION_COOKIE] || '';
  const [exp, sig] = raw.split('.');
  if (!exp || !sig || !/^\d+$/.test(exp) || Number(exp) < Date.now()) return false;
  const key = crypto.createHash('sha256').update(OAUTH_APPROVAL_PASSWORD).digest();
  const expected = crypto.createHmac('sha256', key).update(exp).digest('base64url');
  return timingSafeEqualText(sig, expected);
}

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function isDirectLoopback(req) {
  const remote = String(req.socket?.remoteAddress || '');
  const loopback = remote === '::1' || remote === '127.0.0.1' || remote.startsWith('127.')
    || remote === '::ffff:127.0.0.1';
  const forwarded = req.headers['x-forwarded-for'] || req.headers['x-forwarded-host'];
  const host = String(req.headers.host || '').toLowerCase();
  const localHost = host.startsWith('localhost') || host.startsWith('127.') || host.startsWith('[::1]');
  return loopback && !forwarded && localHost;
}

function isAuthorized(req) {
  return hasValidSession(req) || (!OAUTH_APPROVAL_PASSWORD && isDirectLoopback(req));
}

function setSecurityHeaders(res) {
  res.set('Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'no-referrer');
  res.set('Cache-Control', 'no-store');
}

function page(title, body) {
  return `<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:56rem;padding:0 1rem;line-height:1.5}
label{display:block;margin:.6rem 0 .2rem;font-weight:600}
input[type=text],input[type=password],select{width:100%;padding:.5rem;box-sizing:border-box}
.row{display:grid;grid-template-columns:1fr 10rem auto;gap:.5rem;margin:.5rem 0;align-items:end}
button{padding:.5rem 1rem;cursor:pointer}
.notice{border:1px solid #888;padding:.7rem 1rem;border-radius:.4rem}
.error{color:#b00020}
</style></head><body>${body}</body></html>`;
}

function loginPage(error = '') {
  return page('MCP 設定登入', `
<h1>MCP 設定</h1>
<p>請輸入核准密碼（approvalPassword）以管理 workspace 資料夾與授權模式。</p>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/settings/login">
<label for="password">核准密碼</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<p><button type="submit">登入</button></p>
</form>`);
}

function modeOptions(selected) {
  return MODES.map((m) => `<option value="${m}"${m === selected ? ' selected' : ''}>${m}</option>`).join('');
}

function settingsPage(req, res, { saved = false, error = '' } = {}) {
  const cfg = ensureOAuthConfig();
  const csrf = crypto.randomBytes(24).toString('base64url');
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.set('Set-Cookie',
    `${CSRF_COOKIE}=${csrf}; Path=/settings; HttpOnly; SameSite=Strict${secure ? '; Secure' : ''}`);
  const rows = cfg.workspaceRoots.map((entry) => {
    const entryPath = typeof entry === 'string' ? entry : entry.path;
    const entryMode = typeof entry === 'string' ? cfg.mode : (entry.mode || cfg.mode);
    return `<div class="row">
<div><label>資料夾絕對路徑</label><input type="text" name="path" value="${escapeHtml(entryPath)}"></div>
<div><label>模式</label><select name="wsMode">${modeOptions(entryMode)}</select></div>
<button type="button" class="remove">移除</button></div>`;
  }).join('');
  const envWarning = (process.env.GCM_MODE !== undefined || process.env.GCM_WORKSPACE_ROOTS !== undefined)
    ? '<p class="notice">注意：目前已設定環境變數 GCM_MODE／GCM_WORKSPACE_ROOTS，其優先順序高於設定檔；受環境變數覆寫的項目在此儲存後仍不會生效，須移除環境變數並重新啟動。</p>'
    : '';
  const noPassword = !OAUTH_APPROVAL_PASSWORD
    ? '<p class="notice">尚未設定 approvalPassword，因此本頁僅允許本機直連存取。建議在設定檔填入至少 12 字元的核准密碼後重新啟動。</p>'
    : '';
  const bearerStatus = BEARER_TOKEN
    ? `已設定（已遮罩：<code>********</code>${process.env.GCM_BEARER_TOKEN !== undefined ? '，由環境變數 GCM_BEARER_TOKEN 覆寫' : '，來自設定檔 bearerToken'}）`
    : '未設定（僅接受 OAuth 2.1 access token）';
  return page('MCP 設定', `
<h1>MCP 設定</h1>
<p>管理 workspace 資料夾與授權模式。儲存後寫入本機設定檔並<strong>立即生效</strong>，無須重新啟動伺服器；亦可在 MCP 客戶端以 workspace_set_mode／workspace_add／workspace_remove 即時切換（須經使用者核准）。</p>
${saved ? '<p class="notice">已儲存並立即生效。</p>' : ''}
${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
${envWarning}${noPassword}
<p class="notice">靜態 Bearer Token：${bearerStatus}。本頁不顯示或編輯 Token 明文；如需變更請修改環境變數 <code>GCM_BEARER_TOKEN</code> 或設定檔並重新啟動伺服器。</p>
<form method="post" action="/settings">
<input type="hidden" name="csrf" value="${csrf}">
<label for="mode">全域預設模式</label>
<select id="mode" name="mode">${modeOptions(cfg.mode)}</select>
<h2>Workspace 資料夾</h2>
<p>不預設任何資料夾；僅加入需要授權的資料夾。需要寫入者設為 edit，其餘維持 read-only；allow-all 另允許委派工具。</p>
<div id="rows">${rows}</div>
<p><button type="button" id="add">新增資料夾</button></p>
<p><button type="submit">儲存</button></p>
</form>
${OAUTH_APPROVAL_PASSWORD ? '<form method="post" action="/settings/logout"><button type="submit">登出</button></form>' : ''}
<script>
const rows=document.getElementById('rows');
function bindRemove(btn){btn.addEventListener('click',()=>btn.closest('.row').remove());}
document.querySelectorAll('.remove').forEach(bindRemove);
document.getElementById('add').addEventListener('click',()=>{
  const div=document.createElement('div');div.className='row';
  div.innerHTML='<div><label>資料夾絕對路徑</label><input type="text" name="path" placeholder="<absolute-path-to-your-project>"></div>'
    +'<div><label>模式</label><select name="wsMode">${modeOptions('read-only')}</select></div>'
    +'<button type="button" class="remove">移除</button>';
  rows.appendChild(div);bindRemove(div.querySelector('.remove'));
});
</script>`);
}

export function registerSettingsRoutes(app) {
  const urlencoded = express.urlencoded({ extended: false, limit: '64kb' });

  app.get('/settings', (req, res) => {
    setSecurityHeaders(res);
    if (!isAuthorized(req)) {
      if (!OAUTH_APPROVAL_PASSWORD) {
        return res.status(403).type('html').send(page('無法存取',
          '<h1>無法存取</h1><p>尚未設定 approvalPassword，設定頁僅允許本機直連（例如 http://127.0.0.1:7391/settings）。</p>'));
      }
      return res.type('html').send(loginPage());
    }
    return res.type('html').send(settingsPage(req, res, { saved: req.query.saved === '1' }));
  });

  app.post('/settings/login', urlencoded, (req, res) => {
    setSecurityHeaders(res);
    if (!OAUTH_APPROVAL_PASSWORD) return res.status(403).type('html').send(loginPage('尚未設定核准密碼。'));
    const key = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const now = Date.now();
    const attempts = (loginAttempts.get(key) || []).filter((t) => now - t < 10 * 60 * 1000);
    if (attempts.length >= 10) return res.status(429).type('html').send(loginPage('嘗試次數過多，請稍後再試。'));
    if (!timingSafeEqualText(req.body?.password || '', OAUTH_APPROVAL_PASSWORD)) {
      attempts.push(now);
      loginAttempts.set(key, attempts);
      return res.status(401).type('html').send(loginPage('密碼不正確。'));
    }
    loginAttempts.delete(key);
    const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
    res.set('Set-Cookie',
      `${SESSION_COOKIE}=${sessionValue()}; Path=/settings; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}${secure ? '; Secure' : ''}`);
    return res.redirect(303, '/settings');
  });

  app.post('/settings/logout', (req, res) => {
    setSecurityHeaders(res);
    res.set('Set-Cookie', `${SESSION_COOKIE}=; Path=/settings; HttpOnly; SameSite=Strict; Max-Age=0`);
    return res.redirect(303, '/settings');
  });

  app.post('/settings', urlencoded, (req, res) => {
    setSecurityHeaders(res);
    if (!isAuthorized(req)) return res.status(401).type('html').send(loginPage('請先登入。'));
    const csrfCookie = parseCookies(req)[CSRF_COOKIE] || '';
    if (!csrfCookie || !timingSafeEqualText(req.body?.csrf || '', csrfCookie)) {
      return res.status(403).type('html').send(page('請求無效', '<h1>請求無效</h1><p>CSRF 驗證失敗，請重新載入設定頁。</p>'));
    }
    const mode = String(req.body?.mode || '');
    if (!MODES.includes(mode)) {
      return res.status(400).type('html').send(settingsPage(req, res, { error: '全域模式不合法。' }));
    }
    const paths = [].concat(req.body?.path || []);
    const modes = [].concat(req.body?.wsMode || []);
    const seen = new Set();
    const workspaceRoots = [];
    for (let i = 0; i < paths.length; i += 1) {
      const entryPath = String(paths[i] || '').trim();
      if (!entryPath) continue;
      const entryMode = MODES.includes(modes[i]) ? modes[i] : 'read-only';
      if (!path.isAbsolute(entryPath)) {
        return res.status(400).type('html').send(settingsPage(req, res, { error: `路徑必須為絕對路徑：${entryPath}` }));
      }
      let stat;
      try { stat = fs.statSync(entryPath); } catch { stat = null; }
      if (!stat || !stat.isDirectory()) {
        return res.status(400).type('html').send(settingsPage(req, res, { error: `資料夾不存在：${entryPath}` }));
      }
      const dedupeKey = entryPath.toLowerCase();
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      workspaceRoots.push({ path: entryPath, mode: entryMode });
    }
    if (workspaceRoots.length > 32) {
      return res.status(400).type('html').send(settingsPage(req, res, { error: 'Workspace 資料夾最多 32 個。' }));
    }
    try {
      updateWorkspaceSettings({ mode, workspaceRoots });
    } catch (err) {
      return res.status(500).type('html').send(settingsPage(req, res, { error: `儲存失敗：${err.message}` }));
    }
    return res.redirect(303, '/settings?saved=1');
  });
}
