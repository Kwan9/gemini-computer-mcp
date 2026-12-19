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

## [Unreleased]

### Security

- 修補 Dynamic Client Registration 權限過大：動態註冊只能申請 `authorization_code` / `refresh_token`，`client_credentials` 僅限 `config/oauth/config.json` 的 provisioned client；避免未認證的遠端用戶端自助註冊並取得執行本機命令的 access token。
- 授權同意頁不再只依賴可被任意抓取的 CSRF token：新增 `approvalPassword`（建議用 `GCM_APPROVAL_PASSWORD` 覆寫）；未設定時 Authorization Code 流程 fail closed（回 403），錯誤密碼 5 次使該次要求失效、全域連續 10 次失敗暫時鎖定 60 秒。
- `provision --force` 或同步變更 provisioned client 設定時，立即撤銷該用戶端既有所有 access/refresh token；舊 token 不再於 TTL 內繼續有效。
- `oauth-store.json` 損壞時 OAuth 端點 fail closed（HTTP 500），不再把損壞檔案當空 store 而靜默覆寫；錯誤回應區分 client body parse error（400/413）與內部錯誤（500）。
- 限制動態註冊用戶端最多 200 個、待核准授權最多 1000 個，降低未認證 DoS 的無界成長。
- 直接依賴 `zod` 由 `^3.25.0`（安裝到 3.25.76）升級至 `^4.6.7`，避開 GHSA-mrhx-c7xc-m3w5（high，受限集合驗證的記憶體耗盡）；`@modelcontextprotocol/sdk@1.32.2` 與 `zod-to-json-schema@3.25.2` 的 peer/dependency 範圍皆允許 `^4`，`npm audit --omit=dev` 為 0 vulnerabilities。

### Fixed

- `BASE_CHILD_ENV` 之前只有宣告、從未套用到子行程；現在 `runProcess` 會併入（UTF-8 locale、`PYTHONUTF8`、`NO_COLOR`、pager 設定等）。
- Windows 逾時終止時若 `taskkill` 失敗，會回退到 `child.kill('SIGKILL')`。
- 移除原始碼內 D 盤專屬預設路徑與 `Ubuntu-26.04` 預設發行版假設：Git Bash / PowerShell / WSL / DSH 從標準安裝位置、`PATH` 或執行檔相對位置尋找；WSL 預設使用系統預設發行版；DSH CLI 路徑由 `GCM_DSH_EXE` 安裝位置推導，仍可用環境變數覆寫。
- 環境變數 `GCM_PORT`、OAuth TTL、輸出上限、逾時上限加入整數範圍驗證；`publicUrl` 只接受 origin（拒絕帶路徑）；`approvalPassword` 過短會明確報錯。
- README 更正：Windows 不 enforce POSIX 0600；legacy `oauth-credentials.json` 僅首次遷移讀取；瀏覽器同意需設定核准密碼；更新測試與安全說明。
- 第二輪 README 規範校對：設定範例改為空白 `clientId` / `clientSecret` / `approvalPassword`，避免複製文件範例後沿用公開的已知憑證或密碼；統一 LICENSE 著作權標示為 `Kwan9`；補齊 legacy 遷移例外、`/oauth/token` 用戶端驗證、`approval_password` 表單欄位、WSL 預設發行版、輸出上限截斷與 `npm start` 需另開終端機等說明；移除對 Gemini 平台相容性的過度斷言；`test/stdio-smoke.mjs` 改用暫存 `GCM_OAUTH_CONFIG`，不碰真實設定檔；`pwsh` 工具描述改為 default 120k per stream 以符合可調輸出上限。
- `test/smoke.mjs` 會略過本機缺少的可選工具；`test/stdio-smoke.mjs` 不再要求安裝 `dsh`；`test/oauth-smoke.mjs` 的同意流程會帶入核准密碼。

### Added

- 新增即時切換 workspace／授權模式的 MCP 工具 `workspace_set_mode`／`workspace_add`／`workspace_remove`：不必開設定頁或重啟伺服器，在 MCP 客戶端經使用者核准後即可切換全域或單一 workspace 的模式（`read-only`／`edit`／`allow-all`）、新增已存在的資料夾（絕對路徑，拒絕檔案系統根目錄，預設 `read-only`）或移除 workspace 設定（不刪除資料夾）。三個工具在任何模式都列出，標記 `destructiveHint` 並要求 `confirm: true`；變更寫入 gitignored 的 `config/oauth/config.json`（保留其他欄位、回應不含密鑰）並立即生效，工具清單隨模式更新並發送 `tools/list_changed` 通知。環境變數 `GCM_MODE`／`GCM_WORKSPACE_ROOTS` 覆寫的項目會拒絕即時修改，避免改了卻不生效。
- 設定頁（`/settings`）儲存與直接編輯設定檔的 `mode`／`workspaceRoots` 改為熱載入：伺服器在下一次列出／呼叫工具時重新讀取這兩個欄位，無須重啟；設定檔損壞時保留上一次的有效值並記錄警告。其他設定欄位仍須重啟。
- `test/workspace-admin.mjs`（`npm run test:workspace-admin`，已納入 `npm test`）：驗證即時切換、持久化、工具清單反映模式、外部編輯熱載入與安全拒絕（未確認、相對路徑、不存在資料夾、檔案、檔案系統根目錄、非法模式）。
- 新增 `node src/oauth-cli.js revoke-all`（`npm run oauth:revoke-all`）一次撤銷 store 內全部 access/refresh token；更換 `approvalPassword` 後可立即清除既有授權，README 已註明更換密碼本身不會使已簽發 token 失效。
- `test/security.mjs`（`npm run test:security`）：以隨機 loopback 埠及系統暫存 config/store 自我啟動伺服器，覆蓋 DCR 權限、同意密碼 fail-closed、錯誤密碼、核准流程、輪替撤銷、store 損壞、子行程環境變數。
- `npm test`：依序執行設定測試、安全回歸測試與 stdio smoke（需要 PowerShell 7）。
- `package.json` 補上 `license: MIT`。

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
- README 的設定範例只保留空白佔位符（留空會自動產生隨機憑證；核准密碼須自行填入），不包含真實密鑰或機器資訊。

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
- `test/oauth-smoke.mjs`：61 項斷言的 OAuth 端到端測試。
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
