# gemini-computer-mcp

> 透過 [Model Context Protocol (MCP)](https://modelcontextprotocol.io) 把本機 Windows 電腦的工具提供給 MCP 客戶端；HTTP 傳輸以 **OAuth 2.1** 保護，設定與密鑰全部外部化，不寫死在原始碼中。

本伺服器把 **PowerShell 7（`pwsh`）、Git Bash、WSL、Antigravity CLI（`agy`）、DeepSeek Harness（`dsh`）** 包裝成 MCP 工具，讓網頁版 Gemini（透過瀏覽器橋接或原生 Connected Apps）或其他 MCP 客戶端能操作這台電腦。

> ⚠️ 本專案提供的是**真實的本機指令執行能力**，不是沙箱。使用前請閱讀「安全性」章節。

---

## 功能特點

- 7 個 MCP 工具：`pwsh`、`git_bash`、`wsl`、`run_command`、`agy`、`dsh`、`environment_info`。
- 兩種傳輸：**stdio**（本機子行程）與 **Streamable HTTP**（`POST /mcp`）。
- **OAuth 2.1**：同時實作 Resource Server 與 Authorization Server。
  - Protected Resource Metadata（RFC 9728）與 Authorization Server Metadata（RFC 8414）
  - Dynamic Client Registration（RFC 7591）
  - Authorization Code + **PKCE S256（必填）**、同意頁（CSRF 保護）
  - Refresh Token 輪替、Client Credentials、Revocation（RFC 7009）、Introspection（RFC 7662）
  - Resource Indicators（RFC 8707）、`iss` 回應參數（RFC 9207）
- Client ID / Client Secret / Scope / TTL / Public URL 全部可由 `config/oauth/config.json` 調整；未設定時自動產生。
- 指令逾時終止 process tree、UTF-8 輸出、輸出上限、JSONL 稽核記錄。
- 僅 Windows 專用；強制使用 PowerShell 7，絕不呼叫舊版 Windows PowerShell 5.1。

---

## 架構

```
MCP Client（瀏覽器擴充 / Gemini Custom app / CLI）
        │
        │  stdio（本機子行程）或 Streamable HTTP + OAuth 2.1
        ▼
gemini-computer-mcp
  ├─ server.js         MCP Server + Express
  ├─ oauth.js          OAuth 2.1 AS/RS（metadata、DCR、authorize/token、revoke/introspect）
  ├─ oauth-store.js    clients 與 access/refresh tokens（只存 hash）
  ├─ tools.js          7 個 MCP 工具定義與 JSON Schema
  ├─ runner.js         spawn、逾時、輸出上限、稽核
  └─ config/oauth/config.json   Client ID / Secret / TTL / Public URL（gitignored）

網頁版 Gemini 的瀏覽器橋接範例：
gemini.google.com → MCP SuperAssistant 擴充 → localhost:3006 (SSE proxy) → stdio → 本伺服器
```

---

## 系統需求

- Windows 10 / 11（x64）
- [Node.js](https://nodejs.org/) **>= 22**、npm
- [PowerShell 7](https://github.com/PowerShell/PowerShell)（`pwsh.exe`）
- 選用：Git for Windows（Git Bash）、WSL2 發行版、Antigravity CLI（`agy`）、DeepSeek Harness（`dsh`）

執行檔會自動從標準安裝位置與 `PATH` 尋找，可用下方「環境變數」覆寫路徑。

---

## 安裝與快速開始

```powershell
git clone <repository-url> gemini-computer-mcp
cd gemini-computer-mcp
npm install --no-fund --no-audit
```

第一次啟動會自動建立 `config/oauth/config.json`（隨機 Client ID/Secret）與 `oauth-store.json`：

```powershell
npm start                    # Streamable HTTP：http://127.0.0.1:7391/mcp（OAuth 2.1）
npm run oauth:token          # 用 config/oauth/config.json 的用戶端換取 access token
npm run smoke                # 選用：MCP 工具端到端測試
```

若想自己填設定，先複製範本再編輯：

```powershell
Copy-Item config\oauth\config.example.json config\oauth\config.json
notepad config\oauth\config.json
```

> 也可在檔案總管雙擊 `start-http.cmd`（HTTP 伺服器）或 `start-superassistant-proxy.cmd`（瀏覽器橋接 proxy）。

---

## 設定

### `config/oauth/config.json`（外部化設定，已 gitignore）

Client ID 與 Client Secret 只從這個檔案（或 `GCM_OAUTH_CONFIG` 指定的檔案）讀取，**不在原始碼中寫死**。Repo 只追蹤不含密鑰的 `config/oauth/config.example.json`。

| 欄位 | 型別 | 預設 | 說明 |
|---|---|---|---|
| `clientId` | string | 留空自動產生 | Provisioned confidential client 的 ID；8–128 字元，允許 `A-Z a-z 0-9 . _ -` |
| `clientSecret` | string | 留空自動產生 | 該用戶端的密鑰；16–256 個非空白字元 |
| `clientName` | string | `Gemini Computer MCP Provisioned CLI Client` | 顯示名稱（最長 120 字元） |
| `scope` | string | `mcp:tools` | 以空白分隔的 scope，必須是伺服器支援的 subset（目前僅 `mcp:tools`） |
| `publicUrl` | string | `""`（依 host/port） | OAuth issuer / metadata / resource 使用的公開 origin，例如 `https://mcp.example.com`；走 HTTPS 隧道時必填 |
| `accessTokenTtlSec` | integer | `3600` | Access token 有效秒數（60–31536000） |
| `refreshTokenTtlSec` | integer | `2592000` | Refresh token 有效秒數（300–31536000） |
| `dcrEnabled` | boolean | `true` | 是否開啟 `POST /register` 動態用戶端註冊 |

範例（實際值請自行填入，**不要提交到版本控制**）：

```json
{
  "clientId": "your-client-id",
  "clientSecret": "your-client-secret",
  "clientName": "My MCP CLI Client",
  "scope": "mcp:tools",
  "publicUrl": "",
  "accessTokenTtlSec": 3600,
  "refreshTokenTtlSec": 2592000,
  "dcrEnabled": true
}
```

套用方式：

- 修改 `clientId` / `clientSecret` / `clientName` / `scope` 後：**重啟伺服器**，或執行 `npm run oauth:provision` 立即同步到 OAuth store（不必重啟，`/oauth/token` 下一次請求就生效）。
- 修改 `publicUrl` / TTL / `dcrEnabled` 後：**重啟伺服器**。
- 輪替憑證：`npm run oauth:provision -- --force`（或 `node src/oauth-cli.js provision --force`），會在 `config/oauth/config.json` 產生新的 `clientId` + `clientSecret`，更新 store，並移除舊的 provisioned client。
- 設定檔格式錯誤或欄位不合法時，伺服器會**明確報錯**（列出有問題的欄位），不會默默沿用預設值。
- 檔案路徑可用 `GCM_OAUTH_CONFIG` 覆寫；token 快取路徑可用 `GCM_OAUTH_TOKEN_CACHE` 覆寫。

### 環境變數

| 變數 | 預設 | 說明 |
|---|---|---|
| `GCM_HOST` | `127.0.0.1` | HTTP 綁定位址；不建議改為 `0.0.0.0` |
| `GCM_PORT` | `7391` | HTTP 埠 |
| `GCM_PUBLIC_URL` | 讀 config 的 `publicUrl`，否則 `http://<GCM_HOST>:<GCM_PORT>` | 公開 origin；優先於 config |
| `GCM_OAUTH_CONFIG` | `config/oauth/config.json` | OAuth 用戶端設定檔路徑 |
| `GCM_OAUTH_STORE` | `oauth-store.json` | OAuth clients/tokens（hash）儲存檔 |
| `GCM_OAUTH_TOKEN_CACHE` | `oauth-token.json` | CLI 最近一次取得的 access token 快取 |
| `GCM_OAUTH_ACCESS_TTL` | config `accessTokenTtlSec` | 覆寫 access token TTL（秒） |
| `GCM_OAUTH_REFRESH_TTL` | config `refreshTokenTtlSec` | 覆寫 refresh token TTL（秒） |
| `GCM_OAUTH_DISABLE_DCR` | 未設 | 設 `1` 強制關閉動態註冊（覆寫 config `dcrEnabled`） |
| `GCM_OAUTH_CREDENTIALS` | `oauth-credentials.json` | v0.2 legacy 憑證檔路徑（僅用於首次升級遷移） |
| `GCM_DEFAULT_CWD` | 專案根目錄 | 工具預設工作目錄 |
| `GCM_ALLOWED_ROOTS` | 未設（不限） | 以 `;` 分隔允許的 `cwd` 根目錄 |
| `GCM_MAX_OUTPUT_CHARS` | `120000` | stdout/stderr 各自上限 |
| `GCM_MAX_TIMEOUT_SEC` | `600` | shell 工具逾時上限（秒） |
| `GCM_PWSH` | 自動尋找 `pwsh.exe` | PowerShell 7 執行檔路徑 |
| `GCM_GIT_BASH` | 自動尋找 `bash.exe` | Git Bash 路徑 |
| `GCM_WSL` / `GCM_WSL_DISTRO` | 自動尋找 `wsl.exe` / `Ubuntu-26.04` | WSL 執行檔與預設發行版 |
| `GCM_AGY` | 自動尋找 `agy.exe` | Antigravity CLI 路徑 |
| `GCM_DSH_EXE` / `GCM_DSH_CLI` | DeepSeek Harness 預設安裝路徑 | `dsh` 的 Electron 執行檔與 `cli.js` 路徑 |

### 執行期檔案（皆已 gitignore）

| 檔案 | 內容 | 備註 |
|---|---|---|
| `config/oauth/config.json` | Client ID / Client Secret / 可調參數 | 含密鑰，權限 0600 |
| `oauth-store.json` | 註冊的 clients（secret 以 scrypt hash）與 access/refresh tokens（SHA-256 hash） | 不存明文 token/secret |
| `oauth-token.json` | `oauth-cli.js token` 最近一次取得的 access token | 執行期快取，可隨時刪除 |
| `logs/audit.jsonl` | 每次工具呼叫的時間、工具、cwd、指令前 300 字、exit code、耗時、輸出字元數 | 可能含敏感指令內容 |
| `oauth-credentials.json` | v0.2 舊格式（legacy） | v0.3 不再讀寫，遷移後可刪除；`.gcm-token` 亦已淘汰 |

---

## 傳輸模式

### 1. stdio（本機信任邊界）

```powershell
npm run stdio      # node src/server.js --stdio
```

- 給本機 MCP 客戶端、SuperAssistant proxy、Gemini 桌面 App、Gemini CLI 等使用。
- stdout 只輸出 MCP JSON-RPC，日誌走 stderr。
- **stdio 沒有 HTTP/OAuth 認證**：能 spawn 這個行程的本機使用者本來就有同等權限。

### 2. Streamable HTTP + OAuth 2.1

```powershell
npm start          # node src/server.js --http
```

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/.well-known/oauth-protected-resource`（及 `.../mcp`） | RFC 9728 Protected Resource Metadata |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server Metadata |
| POST | `/register`（別名 `/oauth/register`） | RFC 7591 動態註冊（可用 config `dcrEnabled:false` 或 `GCM_OAUTH_DISABLE_DCR=1` 關閉） |
| GET | `/oauth/authorize` | Authorization Code + PKCE S256 同意頁 |
| POST | `/oauth/authorize` | 同意頁送出（`request_id` + `csrf` + `decision`） |
| POST | `/oauth/token` | `authorization_code`、`refresh_token`、`client_credentials` |
| POST | `/oauth/revoke` | RFC 7009 撤銷 |
| POST | `/oauth/introspect` | RFC 7662 查詢 |
| POST | `/mcp` | MCP Streamable HTTP（需 `Authorization: Bearer <access_token>`） |
| GET | `/health` | 健康檢查（免認證，只回版本/認證類型/scope） |

#### 一般 OAuth 客戶端（Authorization Code + PKCE）

1. 客戶端設定 MCP URL 為 `http://<host>:<port>/mcp`（或 `https://<public-host>/mcp`）。
2. 未帶 token 的請求回 `401`，`WWW-Authenticate` 帶 `resource_metadata`。
3. 客戶端讀 Protected Resource Metadata → Authorization Server Metadata。
4. 透過 `registration_endpoint` 動態註冊，或使用既有 `client_id`。
5. 開 `/oauth/authorize`（`response_type=code`、`redirect_uri`、`code_challenge`、`code_challenge_method=S256`、`state`、`scope=mcp:tools`、`resource=<publicUrl>/mcp`）。
6. 使用者在瀏覽器同意頁按「允許」→ redirect 回 `redirect_uri?code=...&state=...&iss=...`。
7. `POST /oauth/token`（`grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier`）取得 access token + refresh token。
8. 以 `Authorization: Bearer <access_token>` 呼叫 `POST /mcp`。

授權碼 300 秒、單次使用；refresh token 每次使用即輪替，舊 token 重放會得到 `invalid_grant`。

#### Provisioned client（Client Credentials）

`config/oauth/config.json` 的用戶端是一個 **confidential client，grant 僅限 `client_credentials`**，適合 CLI 或無法進行瀏覽器互動的 MCP 客戶端：

```powershell
npm run oauth:token
```

輸出 JSON 包含 `accessToken`、`tokenType`、`expiresIn`、`expiresAt`、`scope`、`resource`、`tokenEndpoint`、`clientId`、`usage`，並寫入 `oauth-token.json`（0600）。之後呼叫 `/mcp` 時帶：

```
Authorization: Bearer <accessToken>
```

- Scope：`mcp:tools`；Resource：`<publicUrl>/mcp`（或 `<publicUrl>`）。
- Token 綁定核發時的 `resource`；若變更 `publicUrl` / `GCM_PUBLIC_URL`，舊 token 會因 audience 不符被拒，需重新取得。
- 超過 TTL 後重新執行 `npm run oauth:token` 即可；過期/撤銷的 token 無法使用。
- **不要**把 `oauth-token.json`、`config/oauth/config.json` 或 token 值提交到版本控制、貼到 issue/聊天或放進同步資料夾。

---

## 接入網頁版 Gemini

MCP 的方向是「AI 客戶端 → MCP 伺服器」。`gemini.google.com` 不會直接連到你的本機，因此有兩種標準做法：

### 方法 A：瀏覽器擴充橋接（不需公開網路）

1. 在 Chrome 安裝 **MCP SuperAssistant**（或同類支援 MCP 的瀏覽器擴充）。
2. 專案目錄執行 `start-superassistant-proxy.cmd`，或：

   ```powershell
   npx -y @srbhptl39/mcp-superassistant-proxy@latest --config .\superassistant.config.json --port 3006 --host 127.0.0.1 --baseUrl http://127.0.0.1:3006
   ```

   proxy 會以 **stdio** 拉起 `node src/server.js --stdio`（不需要 OAuth；此路徑只綁 loopback）。
3. 在 Gemini 頁面的 MCP 擴充設定填入 SSE URL：`http://127.0.0.1:3006/sse`，重新整理工具後勾選 `computer` 的 7 個工具。
4. 在 Gemini 輸入例如：「請先用 environment_info 看環境，再用 pwsh 執行 `$PSVersionTable.PSVersion.ToString()` 告訴我結果。」

> 擴充的按鈕位置/設定文字可能隨版本改變，請以擴充畫面為準；proxy 視窗需保持開啟。

### 方法 B：Gemini 原生 Custom app（Connected Apps／Developer Mode）

Gemini 官方提供以 **HTTPS URL** 新增自訂 MCP app 的介面；可用性依 Google 帳號、所在地區與方案而定（請查閱 Google Connected Apps 官方文件）。本專案的 OAuth 2.1 已符合其 metadata/DCR/Authorize Code + PKCE 流程：

1. 準備把本機 `http://127.0.0.1:7391` 對外的 **HTTPS 隧道**（例如 cloudflared / ngrok / Tailscale Funnel 等；本專案不內建）。
2. 在 `config/oauth/config.json` 設定 `publicUrl: "https://<你的公開網域>"`，或啟動時設環境變數 `GCM_PUBLIC_URL=https://<你的公開網域>`。
3. 在 Gemini 的 Connected Apps → Custom apps 新增 `https://<你的公開網域>/mcp`，依畫面完成 Dynamic Client Registration 與 OAuth 同意頁。
4. 瀏覽器打開同意頁時請核對 client 名稱、redirect URI、scope 與 resource，只對你信任的用戶端按「允許」。

> 把 MCP 端點公開到互聯網會擴大攻擊面。僅在需要時開啟隧道，用完立即關閉；可考慮設 `dcrEnabled:false` 關閉動態註冊。不要把 `GCM_HOST` 改成 `0.0.0.0` 直接裸奔。

### 方法 C：本機 MCP 客戶端 / Gemini 桌面 App

- 在支援本地 stdio MCP 的客戶端設定指令：`node src/server.js --stdio`（工作目錄為專案根）。
- 任何支援 Streamable HTTP + OAuth 2.1 的 MCP 客戶端可直接連 `http://127.0.0.1:7391/mcp`。

---

## MCP 工具

| 工具 | 說明 | 預設 / 最大逾時 |
|---|---|---|
| `pwsh` | 以 PowerShell 7（`pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command`）執行；前置 UTF-8 設定。不使用 Windows PowerShell 5.1 | 60s / 600s |
| `git_bash` | 以 Git Bash（`bash.exe -c`）執行 Unix 風格指令 | 60s / 600s |
| `wsl` | 以 `wsl.exe -d <distro> -- bash -lc` 在 WSL 發行版執行 Linux 指令 | 60s / 600s |
| `run_command` | 通用 shell selector：`pwsh` / `gitbash` / `wsl` | 60s / 600s |
| `agy` | 以 `agy.exe -p <prompt> --output-format text` 非互動模式委派任務；可選 `skip_permissions` | 300s / 1800s |
| `dsh` | 以 DeepSeek Harness headless 執行單一任務；prompt 經 stdin 傳入 | 300s / 1800s |
| `environment_info` | 唯讀：回傳 OS、Node 版本、預設 cwd、允許根目錄、各執行檔路徑 | 即時 |

- 回應包含 `status=OK|FAILED|TIMED OUT|SPAWN ERROR`、`exit_code`、`duration_ms`、`stdout`、`stderr`。
- 非零 exit、逾時或 spawn 失敗會令 MCP 結果 `isError: true`，但仍回傳完整輸出供判斷。
- 輸出上限預設每串流 120,000 字元；逾時會以 `taskkill /T /F` 終止整個 process tree。
- 工具 JSON Schema 不使用 `$schema`、`additionalProperties`、`$defs`、`const`、`$ref`，以相容較嚴格的 connector schema 驗證器。
- 每個工具的可用性取決於對應執行檔是否安裝：`agy` 需要有效帳號額度；`dsh` headless 需要可用的模型憑證（例如在啟動環境中設好 `DEEPSEEK_API_KEY`，實際依你的 DSH 安裝而定）。

---

## 測試

```powershell
npm run test:config     # 驗證 Client ID/Secret 由 config/oauth/config.json 控制（隔離目錄，不碰真實 store）
npm run oauth:smoke     # OAuth 2.1 端到端（需先啟動 HTTP 伺服器）
npm run smoke           # MCP 工具 + Streamable HTTP（需先啟動 HTTP 伺服器）
npm run smoke:stdio     # stdio 傳輸
npm run smoke:all       # smoke 加上 agy / dsh（需外部 CLI 與憑證）
```

- `test/config-adjust.mjs`：以 `GCM_OAUTH_CONFIG` / `GCM_OAUTH_STORE` 指向暫存目錄，驗證自動產生、範本留空自動填入、手動修改 Client ID/Secret/TTL/publicUrl/dcrEnabled 後即生效、非法設定明確報錯、原始碼無硬編碼密鑰。
- `test/oauth-smoke.mjs`：metadata、401 challenge、DCR（public/confidential）、PKCE 錯誤與授權碼重放、refresh 輪替與重放、撤銷、introspection、`client_credentials`、舊靜態 token 拒絕等。
- `test/smoke.mjs`：以 `config/oauth/config.json` 的用戶端向 `/oauth/token` 取得 token，再透過官方 MCP SDK 呼叫 7 個工具與逾時/非零 exit 案例。

---

## 安全性

- **本工具不是沙箱**：被授權的 MCP 用戶端可在你的 Windows 使用者權限下執行任意 PowerShell / Git Bash / WSL 指令，讀寫你可存取的檔案。建議在低權限帳號、VM 或可還原環境中使用，不要以管理員權限啟動。
- **Prompt injection**：模型讀到的網頁、檔案、commit、issue 或工具輸出可能包含惡意指令；模型可能照做。只讓它處理可信內容，重要操作應有審批或由你確認。
- **OAuth 同意頁**是本機授權伺服器的主要防線：請核對 `client_name`、redirect URI、scope、resource；不認識的用戶端不要按允許。`dcrEnabled:false` 可關閉動態註冊。
- **隧道**：只有需要使用原生雲端 Custom app 時才開 HTTPS 隧道；用完關閉。伺服器預設只綁 `127.0.0.1`。HTTPS 由隧道終結時，`publicUrl` 必須是 `https://...`；`GCM_PUBLIC_URL` 優先於 config。
- **密鑰**：`config/oauth/config.json`、`oauth-token.json` 與 `oauth-store.json` 皆為本機檔案（gitignored）。`oauth-store.json` 只存 secret 的 scrypt hash 與 token 的 SHA-256 hash；但 `config.json` 與 `oauth-token.json` 含明文密鑰/access token，請限制檔案權限，外洩時立即用 `provision --force` 輪替並重新取得 token。
- **Token**：access token 短效（預設 1 小時）；提供 `/oauth/revoke` 撤銷。舊版 `.gcm-token` 靜態 Bearer 自 v0.2.0 起不再接受。
- **稽核**：工具呼叫寫入 `logs/audit.jsonl`（含指令前 300 字），可作為追查依據，也可能含敏感資訊。
- **遠端延遲**：經網頁版 MCP 呼叫可能受 RPC 約 60 秒逾時限制；長時間任務建議由本機 stdio 客戶端呼叫，或自行把命令改為背景工作。

---

## 專案結構

```
.
├─ config/oauth/
│  ├─ config.example.json      # 追蹤用範本（無密鑰，留空會自動產生）
│  └─ config.json              # 實際設定（gitignored，自動建立或自行填入）
├─ src/
│  ├─ server.js                # CLI（--http / --stdio）與路由
│  ├─ oauth.js                 # OAuth 2.1 端點 + /mcp 保護中介層
│  ├─ oauth-store.js           # 持久化（hash）、config → store 同步
│  ├─ oauth-cli.js             # provision / token / config-path CLI
│  ├─ tools.js                 # MCP 工具定義
│  ├─ runner.js                # 子行程執行、逾時、輸出上限、稽核
│  └─ config.js                # 路徑解析、OAuth 設定檔載入/驗證
├─ test/
│  ├─ config-adjust.mjs        # 設定檔可調整性測試
│  ├─ oauth-smoke.mjs          # OAuth 2.1 端到端測試
│  ├─ smoke.mjs                # MCP HTTP 工具測試
│  └─ stdio-smoke.mjs          # MCP stdio 測試
├─ start-http.cmd
├─ start-superassistant-proxy.cmd
├─ superassistant.config.json
├─ package.json
├─ README.md
├─ CHANGELOG.md
└─ LICENSE
```

---

## 版本與更新鏈

完整變更紀錄見 [CHANGELOG.md](CHANGELOG.md)。本專案使用語意化版本：

```
0.1.0  →  0.2.0  →  0.3.0
靜態 Bearer   OAuth 2.1   OAuth 憑證外部化至 config/oauth/config.json + 文件整理
```

| 版本 | 摘要 |
|---|---|
| **0.3.0** | Client ID/Secret 等設定移至 `config/oauth/config.json`；新增 `config/oauth/config.example.json` 與設定測試；新增 `CHANGELOG.md`、`LICENSE`；README 改為開源標準風格（移除個人化資訊）。 |
| **0.2.0** | HTTP `/mcp` 改用 OAuth 2.1（metadata、DCR、Authorization Code + PKCE、Refresh 輪替、Client Credentials、Revoke、Introspect）；移除靜態 `.gcm-token`；新增 `oauth-store.js`、`oauth-cli.js`、`oauth-smoke.mjs`。 |
| **0.1.0** | 初版：stdio / Streamable HTTP MCP 伺服器（靜態 Bearer）、7 個工具、逾時與稽核。 |

### 升級步驟

**0.1.0 → 0.3.0（或 0.2.0 → 0.3.0）**

1. 拉取新版本並執行 `npm install`。
2. 啟動伺服器：第一次啟動會自動建立 `config/oauth/config.json`。若你是從 v0.2 升級且 `config/oauth/config.json` 不存在，會自動把舊 `oauth-credentials.json` 的 `clientId`/`clientSecret` 遷移到新設定檔（只遷移一次）；v0.1 的 `.gcm-token` 不被沿用。
3. 檢查 `config/oauth/config.json`（或修改後執行 `npm run oauth:provision`）。
4. 執行 `npm run oauth:token` 取得新 access token；呼叫端改帶 `Authorization: Bearer <accessToken>`。
5. 確認瀏覽器橋接（SuperAssistant → proxy 3006 → stdio）仍正常；原生 Custom app 需先設定 `publicUrl` / `GCM_PUBLIC_URL` 與 HTTPS 隧道。
6. 遷移完成後可刪除舊 `oauth-credentials.json` 與 `.gcm-token`。

---

## 貢獻

1. 先開 issue 討論變更方向。
2. 遵循現有程式風格（ESM、Node >= 22、無額外框架）。
3. 提交前執行 `npm run test:config`、`npm run oauth:smoke`、`npm run smoke`、`npm run smoke:stdio`。
4. **不要提交** `config/oauth/config.json`、`oauth-token.json`、`oauth-store.json`、`oauth-credentials.json`、`logs/` 或任何真實 token/密碼。

---

## 授權

專案文件與原始碼沒有內嵌任何個人密鑰或機器路徑。散布、修改與使用條款見 [LICENSE](LICENSE)（MIT License，Copyright (c) 2026 gemini-computer-mcp contributors）。
