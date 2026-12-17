# Changelog

本專案遵循 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/) 風格，版本採用 [Semantic Versioning](https://semver.org/lang/zh-TW/)。

## 更新鏈 / Upgrade Path

```
0.1.0 ──► 0.2.0 ──► 0.3.0
靜態 Bearer   OAuth 2.1   OAuth 憑證外部化至 config/oauth/config.json
```

- **0.1.0 → 0.2.0**：HTTP `/mcp` 由靜態 `.gcm-token` Bearer 改為 OAuth 2.1 access token。舊靜態 token 直接回 `401`。MCP 客戶端需走 OAuth 流程或使用 `client_credentials` 取得 token。
- **0.2.0 → 0.3.0**：OAuth Client ID/Secret 由原本自動寫入的 `oauth-credentials.json` 改由 `config/oauth/config.json` 管理；token 快取改存 `oauth-token.json`。第一次啟動時若新設定檔不存在，會自動把舊 `oauth-credentials.json` 的 `clientId`/`clientSecret` 遷移到新設定檔，已註冊的 provisioned client 可直接沿用；之後請只修改 `config/oauth/config.json`。
- **0.1.0 → 0.3.0**：依序完成上述兩段；`npm install`、啟動伺服器、`npm run oauth:token`、更新呼叫端帶 OAuth access token。`.gcm-token`、`oauth-credentials.json` 遷移後可刪除。

---

## [0.3.0] - 2026-12-17

### Added

- `config/oauth/config.json`：外部化 OAuth 設定（`clientId`、`clientSecret`、`clientName`、`scope`、`publicUrl`、`accessTokenTtlSec`、`refreshTokenTtlSec`、`dcrEnabled`），可由檔案直接調整；含合法性驗證，錯誤時明確列出欄位並中止。
- `config/oauth/config.example.json`：不含密鑰的範本；空白的 `clientId`/`clientSecret` 於首次執行自動產生隨機值。
- `src/config.js`：`ensureOAuthConfig()` 負責讀取/建立/輪替設定檔；`GCM_OAUTH_CONFIG` 可覆寫路徑；`GCM_PUBLIC_URL` 或設定檔 `publicUrl` 決定公開 origin；TTL 與 DCR 開關可由設定檔控制。
- `test/config-adjust.mjs`（`npm run test:config`）：在隔離目錄驗證設定檔自動建立、範本自動填入、手動改 `clientId`/`clientSecret`/TTL/`publicUrl`/`dcrEnabled` 後生效、非法設定報錯、`src/` 無硬編碼密鑰。
- `CHANGELOG.md`、`LICENSE`（MIT）。
- `superassistant.config.json` 使用相對路徑 `src/server.js --stdio`，不再綁定特定機器路徑。

### Changed

- `src/oauth-store.js`：`ensureProvisionedClient()` 改為以 `config/oauth/config.json` 為唯一來源，同步 provisioned client 到 OAuth store（secret 以 scrypt hash 儲存）；移除舊的、其他 provisioned client。
- `src/oauth-cli.js`：`provision` / `token` 改讀 `config/oauth/config.json`；`--force` 輪替設定檔中的用戶端憑證；新增 `config-path`、`token-cache-path`；access token 快取改寫入 `oauth-token.json`。
- `src/oauth.js`：issuer / resource 的公開 URL 可由設定檔 `publicUrl` 或 `GCM_PUBLIC_URL` 控制。
- `src/server.js`：版本 `0.3.0`；啟動時同步外部化 OAuth 設定並在日誌顯示設定檔路徑（不輸出 secret）。
- `test/oauth-smoke.mjs`、`test/smoke.mjs`：改由 `config/oauth/config.json` 讀取測試用戶端憑證。
- `README.md`：改寫為通用開源文件風格，移除個人環境、路徑、主機與真實 token 等隱私資訊；補齊設定、OAuth、接入 Gemini、測試、安全、更新鏈與貢獻指南。
- `package.json`：版本 `0.3.0`，新增 `test:config`、`oauth:config-path` script。

### Security

- Client ID / Secret 不再由程式碼或 README 寫死；`config/oauth/config.json`、`oauth-token.json`、`oauth-store.json`、`oauth-credentials.json`、`.gcm-token`、`logs/` 全部列入 `.gitignore`。
- 舊 `oauth-credentials.json`（v0.2）僅在首次升級且新設定檔不存在時讀取以遷移憑證；之後不再使用。
- README 僅保留佔位符（`your-client-id` / `your-client-secret`），不包含真實密鑰或機器資訊。

### Migration

1. `npm install`
2. 啟動伺服器（`npm start`）：自動建立 `config/oauth/config.json`；若由 v0.2 升級，自動遷移舊 client 憑證並沿用。
3. 需要時編輯 `config/oauth/config.json`，執行 `npm run oauth:provision` 同步（`publicUrl`/TTL 變更需重啟）。
4. `npm run oauth:token` 重新取得 access token。
5. 確認連線正常後，可刪除舊 `oauth-credentials.json`、`.gcm-token`。

---

## [0.2.0] - 2026-12-17

### Added

- OAuth 2.1 授權伺服器與資源伺服器（`src/oauth.js`、`src/oauth-store.js`）：
  - RFC 9728 Protected Resource Metadata、RFC 8414 AS Metadata
  - RFC 7591 Dynamic Client Registration（`POST /register`）
  - Authorization Code + PKCE S256 同意頁（CSRF 防護、授權碼 300 秒單次使用、RFC 9207 `iss`）
  - Refresh token 輪替、`client_credentials`、RFC 7009 撤銷、RFC 7662 introspection
  - RFC 8707 `resource` audience 綁定、scope `mcp:tools`
- `src/oauth-cli.js`：`provision` / `token` 管理 provisioned confidential client。
- `test/oauth-smoke.mjs`：62 項斷言的 OAuth 端到端測試。
- HTTP CORS 標頭與 `GCM_PUBLIC_URL` 支援。

### Changed

- HTTP `/mcp` 改由 OAuth access token 保護；`401` 回應帶 `WWW-Authenticate: Bearer resource_metadata="..."`。
- `test/smoke.mjs` 改用 OAuth `client_credentials` 取得 token。
- 版本 `0.2.0`。

### Removed

- 靜態 `.gcm-token` Bearer 驗證與 `GCM_TOKEN` / `GCM_TOKEN_FILE` / `GCM_DISABLE_AUTH` 設定；舊靜態 token 一律 `401`。

---

## [0.1.0] - 2026-12-17

### Added

- 初版 MCP 伺服器：stdio 與 Streamable HTTP（靜態 Bearer token）。
- 7 個工具：`pwsh`（僅 PowerShell 7）、`git_bash`、`wsl`、`run_command`、`agy`、`dsh`、`environment_info`。
- 逾時 process tree 終止、UTF-8 輸出、輸出上限、JSONL 稽核記錄。
- SuperAssistant proxy 設定與 MCP 工具 smoke tests。
