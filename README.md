# gemini-computer-mcp

> 透過 [Model Context Protocol (MCP)](https://modelcontextprotocol.io) 把本機 Windows 電腦的工具提供給 MCP 客戶端；HTTP 傳輸以 **OAuth 2.1** 保護，設定與密鑰全部外部化，不寫死在原始碼中。

本伺服器把 **PowerShell 7（`pwsh`）、Git Bash、WSL、Antigravity CLI（`agy`）、DeepSeek Harness（`dsh`）**，以及 **workspace 資料夾工具（`workspace_roots`／`workspace_list`／`workspace_read` 瀏覽，`workspace_set_mode`／`workspace_add`／`workspace_remove` 即時切換資料夾與授權模式）** 包裝成 MCP 工具，讓網頁版 Gemini（透過瀏覽器橋接或原生 Connected Apps）或其他 MCP 客戶端能操作這台電腦。

> ⚠️ 本專案提供的是**真實的本機指令執行能力**，不是沙箱。使用前請閱讀「安全性」章節。

---

## 功能特點

- 49 個 MCP 工具：shell／委派（`pwsh`、`git_bash`、`wsl`、`run_command`、`agy`、`dsh`）、背景工作（`job_start`、`job_list`、`job_status`、`job_output`、`job_kill`、`job_cleanup`、`job_events`（完成事件游標，一次查詢取代輪詢多個 job；連線支援時亦以 MCP logging notification 推送））、workspace 瀏覽／搜尋／安全寫入（`workspace_roots`、`workspace_list`、`workspace_read`、`workspace_search`、`workspace_glob`、`workspace_write`、`workspace_patch`）、工作流程工具（`workspace_batch_read`、`workspace_batch_search`、`workspace_overview`、`git_diff_summary`、`workspace_check`、`symbol_context`、`workspace_checkpoint`、`usage_stats`）、通用工作流引擎（`run_verify`、`workspace_task`、`runtime_health`、`lsp_symbol`、`file_lease`、`workspace_patch_multi`、`workspace_fix`、`commit_plan`、`project_memory`、`workspace_codemod`、`code_intel`、`workspace_util`、`ops_tools`、`brief_lint`、`codemod_recipe`、`remote_ssh`；專案專屬指令／規則／期望值一律由使用者設定檔或工具參數提供，程式碼不寫死任何專案）、即時模式／資料夾管理（`workspace_set_mode`、`workspace_add`、`workspace_remove`）、超額輸出分頁讀取（`output_read`）及 `environment_info`（實際列出的工具依目前模式而定，見模式表）。
- 即時切換 workspace／模式：不必開設定頁或重啟伺服器，在 MCP 客戶端要求切換即可——`workspace_set_mode` 切換全域或單一 workspace 的模式，`workspace_add`／`workspace_remove` 增減資料夾；變更寫入本機設定檔並立即生效，工具清單隨模式更新。這三個工具標記為 `destructiveHint`，客戶端應先請使用者核准（見「安全性」）。
- Workspace 資料夾：不預設任何資料夾；使用者在自己的本機設定中填寫 `workspaceRoots` 後，客戶端可用類似 `@folder` 的方式瀏覽／讀取該資料夾（見「MCP 工具」）；路徑不可跳出 root，敏感檔拒讀。
- 統一授權模式：全域 `mode` 或每個 workspace 的 `mode`（`read-only` 預設／`edit`／`allow-all`）一次授權該範圍內的工具，不需逐工具核准；危險操作仍由客戶端依 annotations 提示確認。
- 兩種傳輸：**stdio**（本機子行程）與 **Streamable HTTP**（`POST /mcp`）。
- **OAuth 2.1**：同時實作 Resource Server 與 Authorization Server。
  - Protected Resource Metadata（RFC 9728）與 Authorization Server Metadata（RFC 8414）
  - Dynamic Client Registration（RFC 7591）
  - Authorization Code + **PKCE S256（必填）**、同意頁（CSRF 保護）
  - Refresh Token 輪替、Client Credentials、Revocation（RFC 7009）、Introspection（RFC 7662）
  - Resource Indicators（RFC 8707）、`iss` 回應參數（RFC 9207）
- Client ID / Client Secret / Scope / TTL / Public URL / 同意頁核准密碼全部可由 `config/oauth/config.json` 調整；憑證未設定時自動產生。
- 指令逾時與 MCP 請求取消（`AbortSignal`）均會終止整個 process tree；stdout／stderr 以 `StringDecoder('utf8')` 解碼，避免多位元組 UTF-8 字元跨 chunk 亂碼；輸出超過上限時保留 **head（60%）+ tail（40%）**，避免遺失末尾錯誤摘要；寫入 JSONL 稽核前會遮罩常見密鑰／token，並從子行程環境移除 `GCM_APPROVAL_PASSWORD`、`GCM_CLIENT_SECRET`、`GCM_OAUTH_*` 等伺服器專用變數。
- 支援背景工作（`job_start`／`job_list`／`job_status`／`job_output`／`job_kill`／`job_cleanup`），支援 `wait_sec` 等候完成與 `tail: true` 讀取尾端輸出，並以 `MAX_JOBS=50`、1 小時 TTL 與單串流輸出上限控制記憶體。
- `agy` 與 `dsh` 失敗時自動分類為結構化錯誤（`agy`：`quota_exhausted`／`auth_error`／`timeout`／`cancelled`／`execution_error`；`dsh`：`missing_credential`／`auth_error`／`quota_exhausted`／`session_not_found`／`profile_unsupported`／`timeout`／`cancelled`／`execution_error`），並附上 `exit_code`、耗時與錯誤摘要。
- 內建原創向量與多尺寸點陣圖示（`assets/icon.svg`、`icon-32/48/64/128/192.png`、`favicon.ico`），透過 HTTP 靜態路由、MCP `serverInfo.icons`（HTTP 為公開 URL，stdio 為內嵌 SVG data URI）及 OAuth AS metadata `logo_uri` 對外宣告。
- 支援 MCP **Resources**（`gcm://workspaces`、`gcm://environment`、`gcm://jobs` 及 `gcm://workspace/{workspace}/{path}` 範本）、**Prompts**（4 個唯讀／安全導向範本）、**Progress Notifications**（`notifications/progress`，在 stateless HTTP 下安全降級為 no-op），以及部分唯讀／狀態工具的 **Structured Output**（`outputSchema` + `structuredContent`，同時保留完整純文字 `content` 作為 fallback）。
- 僅 Windows 專用；僅尋找並使用 PowerShell 7（`pwsh.exe`），不呼叫舊版 Windows PowerShell 5.1。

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
  ├─ tools.js          23 個 MCP 工具定義與 JSON Schema
  ├─ resources-prompts.js  MCP Resources／ResourceTemplates／Prompts 處理器
  ├─ jobs.js           背景工作管理（啟動、狀態、增量輸出、終止、TTL／上限清理）
  ├─ settings.js       /settings 設定頁（workspace／模式，儲存後立即生效）
  ├─ runner.js         spawn、StringDecoder UTF-8、逾時、取消、輸出上限、稽核
  └─ config/oauth/config.json   Client ID / Secret / approvalPassword / TTL / Public URL（gitignored）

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

第一次啟動會自動建立 `config/oauth/config.json`（隨機 Client ID/Secret）與 `oauth-store.json`。瀏覽器授權同意預設**停用**，要用 Gemini 原生 Custom app（Authorization Code 流程）時必須先在設定中填入 `approvalPassword`：

```powershell
npm start                    # Streamable HTTP：http://127.0.0.1:7391/mcp（OAuth 2.1）
npm run oauth:token          # 用 config/oauth/config.json 的用戶端換取 access token
npm run smoke                # 選用：MCP 工具端到端測試
```

`npm start` 會佔用終端機；`oauth:token` 與 `smoke` 請在另一個終端機、於專案目錄執行。

若想自己填設定，先複製範本再編輯：

```powershell
Copy-Item config\oauth\config.example.json config\oauth\config.json
notepad config\oauth\config.json
```

> 也可在檔案總管雙擊 `start-http.cmd`（HTTP 伺服器）或 `start-superassistant-proxy.cmd`（瀏覽器橋接 proxy）。

---

## 設定

### 設定頁面（`/settings`）

啟動 HTTP 伺服器後，可在瀏覽器開啟 `http://127.0.0.1:7391/settings`（埠號依 `GCM_PORT` 而定），以圖形介面管理 workspace 資料夾與授權模式，不必直接編輯設定檔：

- 可新增／移除 workspace 資料夾（須為本機存在的絕對路徑，最多 32 個），並逐一指定 `read-only`／`edit`／`allow-all` 模式；亦可修改全域預設模式。
- 存取控制：已設定 `approvalPassword` 時，須以該核准密碼登入（session cookie 為 HttpOnly、SameSite=Strict，表單具 CSRF 防護，登入失敗有速率限制）；尚未設定核准密碼時，設定頁僅允許本機直連，經公開隧道轉發的請求會被拒絕。
- 儲存後寫入本機 `config/oauth/config.json`（保留其他欄位）並**立即生效**，無須重新啟動；工具清單會依新模式更新。若已設定環境變數 `GCM_MODE`／`GCM_WORKSPACE_ROOTS`，其優先順序高於設定檔，受覆寫的項目儲存後仍不生效（須移除環境變數並重啟），頁面會顯示提醒。
- 亦可不開設定頁，直接在 MCP 客戶端以 `workspace_set_mode`／`workspace_add`／`workspace_remove` 即時切換（見「MCP 工具」）；效果與設定頁儲存相同。
- 設定頁不顯示 Client Secret、核准密碼或其他密鑰；請勿將設定頁公開至不受信任的網路。

### `config/oauth/config.json`（外部化設定，已 gitignore）

執行時 Client ID 與 Client Secret 只從這個檔案（或 `GCM_OAUTH_CONFIG` 指定的檔案）讀取，**不在原始碼中寫死**；唯一例外是首次升級遷移：新設定檔缺少憑證時會讀取舊 `oauth-credentials.json` 一次（見下方「執行期檔案」）。Repo 只追蹤不含密鑰的 `config/oauth/config.example.json`。

| 欄位 | 型別 | 預設 | 說明 |
|---|---|---|---|
| `clientId` | string | 留空自動產生 | Provisioned confidential client 的 ID；8–128 字元，允許 `A-Z a-z 0-9 . _ -` |
| `clientSecret` | string | 留空自動產生 | 該用戶端的密鑰；16–256 個非空白字元 |
| `clientName` | string | `Gemini Computer MCP Provisioned CLI Client` | 顯示名稱（最長 120 字元） |
| `scope` | string | `mcp:tools` | 以空白分隔的 scope，必須是伺服器支援的 subset（目前僅 `mcp:tools`） |
| `publicUrl` | string | `""`（依 host/port） | OAuth issuer / metadata / resource 使用的公開 origin，例如 `https://mcp.example.com`；只接受 origin（不可含路徑、query、fragment 或帳密）；走 HTTPS 隧道時必填 |
| `accessTokenTtlSec` | integer | `3600` | Access token 有效秒數（60–31536000） |
| `refreshTokenTtlSec` | integer | `2592000` | Refresh token 有效秒數（300–31536000） |
| `dcrEnabled` | boolean | `true` | 是否開啟 `POST /register` 動態用戶端註冊 |
| `mode` | string | `read-only` | 全域預設授權模式：`read-only`／`edit`／`allow-all`（見下方模式表）；workspace 未指定 `mode`、以及 `cwd` 不在任何 workspace 內時適用。可用 `GCM_MODE` 覆寫；以設定頁、MCP 工具或直接編輯設定檔修改後即時生效（環境變數覆寫時除外） |
| `workspaceRoots` | (string \| object)[] | `[]`（停用 workspace 工具） | 資料夾陣列（最多 32 個）：路徑字串（繼承全域 `mode`）或 `{"path": "<absolute-path-to-your-project>", "mode": "edit"}` 按 workspace 指定模式；以設定頁、MCP 工具或直接編輯設定檔修改後即時生效。可用 `GCM_WORKSPACE_ROOTS` 覆寫（`;` 分隔，可加 `\|mode` 後綴） |
| `approvalPassword` | string | `""`（停用瀏覽器同意） | 資源擁有者核准動態用戶端用的密碼；空白表示停用 Authorization Code 同意流程；非空白須 12–256 字元且至少 12 個非空白字元。可用 `GCM_APPROVAL_PASSWORD` 覆寫，不在日誌或同意頁顯示 |

範例（與 `config/oauth/config.example.json` 一致；`clientId` / `clientSecret` 留空會自動產生隨機值，`approvalPassword` 留空表示停用瀏覽器同意。要啟用瀏覽器同意請自行填入長期密碼短語，**不要把填好的檔案提交到版本控制**）：

```json
{
  "clientId": "",
  "clientSecret": "",
  "clientName": "Gemini Computer MCP Provisioned CLI Client",
  "scope": "mcp:tools",
  "publicUrl": "",
  "accessTokenTtlSec": 3600,
  "refreshTokenTtlSec": 2592000,
  "dcrEnabled": true,
  "approvalPassword": "",
  "mode": "read-only",
  "workspaceRoots": []
}
```

套用方式：

- 修改 `clientId` / `clientSecret` / `clientName` / `scope` 後：**重啟伺服器**，或執行 `npm run oauth:provision` 立即同步到 OAuth store（不必重啟，`/oauth/token` 下一次請求就生效）。憑證或設定變更會**立即撤銷**該 provisioned client 先前發出的所有 access/refresh token。
- 修改 `publicUrl` / TTL / `dcrEnabled` / `approvalPassword` 後：**重啟伺服器**。
- 修改 `mode` / `workspaceRoots` 後：**即時生效**，無須重啟——不論經設定頁、`workspace_set_mode`／`workspace_add`／`workspace_remove` 工具，或直接編輯設定檔，伺服器在下一次列出／呼叫工具時重新載入這兩個欄位（其他欄位不熱載入）；設定檔損壞時保留上一次的有效值並在日誌警告。環境變數 `GCM_MODE`／`GCM_WORKSPACE_ROOTS` 覆寫的項目不受設定檔修改影響，須移除環境變數並重啟。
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
| `GCM_APPROVAL_PASSWORD` | config `approvalPassword` | 同意頁核准密碼（覆寫 config；設空字串停用瀏覽器同意） |
| `GCM_OAUTH_DISABLE_DCR` | 未設 | 設 `1` 強制關閉動態註冊（覆寫 config `dcrEnabled`） |
| `GCM_OAUTH_CREDENTIALS` | `oauth-credentials.json` | v0.2 legacy 憑證檔路徑（僅用於首次升級遷移） |
| `GCM_DEFAULT_CWD` | 專案根目錄 | 工具預設工作目錄 |
| `GCM_ALLOWED_ROOTS` | 未設（不限） | 以 `;` 分隔允許的 `cwd` 根目錄 |
| `GCM_WORKSPACE_ROOTS` | 讀 config 的 `workspaceRoots` | 以 `;` 分隔的 workspace 資料夾，可加 `\|read-only`／`\|edit`／`\|allow-all` 後綴；優先於 config，設空字串停用 workspace 工具。設定後 `workspace_add`／`workspace_remove`／單一 workspace 的 `workspace_set_mode` 會被拒絕（避免改了卻不生效），移除環境變數並重啟後恢復 |
| `GCM_MODE` | 讀 config 的 `mode`（預設 `read-only`） | 全域授權模式覆寫；設定後全域 `workspace_set_mode` 會被拒絕（單一 workspace 模式仍可即時切換），移除環境變數並重啟後恢復 |
| `GCM_MAX_OUTPUT_CHARS` | `120000` | stdout/stderr 各自上限 |
| `GCM_OUTPUT_BUDGET_CHARS` | `24000` | 每次工具呼叫實際交付給模型的文字預算；超額時交付 head+tail 並將全文保存在伺服器記憶體（1 小時），以 `output_read` 以 offset／tail／pattern 分頁讀取；設 `0` 停用 |
| `GCM_TELEMETRY` | 未設（啟用） | 設 `0` 停用工具呼叫 telemetry（僅記錄工具名、耗時、參數與結果大小、是否截斷，不記錄內容） |
| `GCM_TELEMETRY_LOG` | `logs/telemetry.jsonl` | telemetry 記錄檔路徑 |
| `GCM_TOOL_HINTS` | 未設（啟用） | shell 指令疑似讀檔／搜尋／列目錄／看 diff 時，結果附建議改用專用工作區工具；設 `0` 停用 |
| `GCM_SEARCH_CACHE_TTL_SEC` | `30` | 相同搜尋快取秒數（0-300）；設 `0` 停用，呼叫時 `cache_ttl_sec` 可覆寫 |
| `GCM_VERIFY_PROFILES` | `config/verify-profiles.json` | `run_verify` 的驗證 profile 檔（操作者定義的已批准指令；格式見下） |
| `GCM_LSP_COMMAND` / `GCM_LSP_ARGS` | 未設（停用 `lsp_symbol`） | 語言伺服器指令與參數（`GCM_LSP_ARGS` 為 JSON 字串陣列），例如 clangd |
| `GCM_CLANGD` | 自動尋找 `clangd.exe`／`clangd` | 未設 `GCM_LSP_COMMAND` 時的 clangd 路徑 |
| `GCM_RG` | 自動尋找 `rg.exe`／`rg` | ripgrep 路徑；`workspace_search` 的 `engine: "auto"`（預設）在有 ripgrep 時使用它，否則使用內建搜尋；`cache_ttl_sec` 可快取相同搜尋 |
| `GCM_SSH_HOSTS` | JSON：名稱 -> {host,user,port,identityFile}，remote_ssh 允許主機 |
| `GCM_TOOL_PROFILE` | `full` | 設 `coding` 時工具清單只保留核心編碼工具（讀寫搜尋、patch、codemod、check、verify、job 等），隱藏委派與冷門工具，縮減工具描述佔用的上下文 |
| `GCM_MAX_TIMEOUT_SEC` | `600` | shell 工具逾時上限（秒） |
| `GCM_PWSH` | 自動尋找 `pwsh.exe` | PowerShell 7 執行檔路徑 |
| `GCM_GIT_BASH` | 自動尋找 `bash.exe` | Git Bash 路徑 |
| `GCM_GIT` | 自動尋找 `git.exe`／`git` | `git_diff_summary`／`workspace_overview` 使用的 Git 路徑 |
| `GCM_WSL` / `GCM_WSL_DISTRO` | 自動尋找 `wsl.exe` / 系統預設發行版 | WSL 執行檔與預設發行版（未指定時不傳 `-d`，由 `wsl.exe` 使用使用者預設發行版） |
| `GCM_AGY` | 自動尋找 `agy.exe` | Antigravity CLI 路徑 |
| `GCM_DSH_EXE` / `GCM_DSH_CLI` | 自動尋找 DeepSeek Harness 安裝位置 / 由執行檔位置推導 | `dsh` 的 Electron 執行檔與 `cli.js` 路徑；非標準安裝位置時請設定 |

`run_verify` 的 profile 由伺服器操作者定義（呼叫者不能自帶指令，避免任意執行）。範例 `config/verify-profiles.json`（路徑與指令僅為佔位符，替換為自己的專案）：

```json
{
  "verify": {
    "steps": [
      { "name": "build", "shell": "pwsh", "command": "<your-build-command>", "timeout_sec": 600 },
      { "name": "test", "shell": "wsl", "command": "<your-test-command>", "timeout_sec": 300 }
    ]
  }
}
```

每步 `shell` 可為 `pwsh`／`gitbash`／`wsl`，可選 `cwd`（workspace 內相對路徑）與 `distro`（wsl）。步驟依序執行，預設遇失敗即停；回報逐步狀態與解析後的編譯錯誤摘要。

### 執行期檔案（皆已 gitignore）

| 檔案 | 內容 | 備註 |
|---|---|---|
| `config/oauth/config.json` | Client ID / Client Secret / approvalPassword / 可調參數 | 含密鑰與明文核准密碼；POSIX 權限 0600，Windows 請自行限制 NTFS 存取權 |
| `oauth-store.json` | 註冊的 clients（secret 以 scrypt hash）與 access/refresh tokens（SHA-256 hash） | 不存明文 token/secret |
| `oauth-token.json` | `oauth-cli.js token` 最近一次取得的 access token | 執行期快取，含明文 token（POSIX 0600），可隨時刪除 |
| `logs/audit.jsonl` | process 類工具呼叫的時間、工具、cwd、指令前 300 字、exit code、耗時、輸出字元數 | 可能含敏感指令內容 |
| `logs/telemetry.jsonl` | 全部工具呼叫的中繼資料：時間、工具、耗時、參數大小與鍵名、結果／交付字元數、是否因輸出預算截斷、錯誤類別 | 不記錄參數值與結果內容 |
| `oauth-credentials.json` | v0.2 舊格式（legacy） | v0.3 僅在新設定檔缺少 `clientId` / `clientSecret` 時作為首次升級遷移讀取一次；遷移後可刪除；`.gcm-token` 亦已淘汰 |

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
| POST | `/oauth/authorize` | 同意頁送出（`request_id` + `csrf` + `decision` + 核准時的 `approval_password`） |
| POST | `/oauth/token` | `authorization_code`、`refresh_token`、`client_credentials`（僅限 provisioned client） |
| POST | `/oauth/revoke` | RFC 7009 撤銷 |
| POST | `/oauth/introspect` | RFC 7662 查詢 |
| POST | `/mcp` | MCP Streamable HTTP（需 `Authorization: Bearer <access_token>`） |
| GET | `/health` | 健康檢查（免認證，只回版本/認證類型/scope） |

#### 一般 OAuth 客戶端（Authorization Code + PKCE）

> 前提：已在 `config/oauth/config.json` 設定 `approvalPassword`（或設定環境變數 `GCM_APPROVAL_PASSWORD`）並重啟伺服器。未設定時 `GET /oauth/authorize` 會回 `403`，瀏覽器同意流程預設停用（本機 CLI 的 provisioned client 不受影響）。

1. 客戶端設定 MCP URL 為 `http://<host>:<port>/mcp`（或 `https://<public-host>/mcp`）。
2. 未帶 token 的請求回 `401`，`WWW-Authenticate` 帶 `resource_metadata`。
3. 客戶端讀 Protected Resource Metadata → Authorization Server Metadata。
4. 透過 `registration_endpoint` 動態註冊（僅限 `authorization_code` / `refresh_token` 用戶端；`client_credentials` 永遠只保留給 provisioned client），或使用既有 `client_id`。
5. 開 `/oauth/authorize`（`response_type=code`、`redirect_uri`、`code_challenge`、`code_challenge_method=S256`、`state`、`scope=mcp:tools`、`resource=<publicUrl>/mcp`）。
6. 使用者在瀏覽器同意頁核對資料、**輸入伺服器核准密碼**後按「允許」→ redirect 回 `redirect_uri?code=...&state=...&iss=...`。只有 CSRF token 不足以核准；核准密碼不會顯示在頁面或日誌。
7. `POST /oauth/token`（`grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier`，並以 `client_id` / `client_secret` 驗證用戶端；public client 只需 `client_id`）取得 access token + refresh token。
8. 以 `Authorization: Bearer <access_token>` 呼叫 `POST /mcp`。

授權碼 300 秒、單次使用；refresh token 每次使用即輪替，舊 token 重放會得到 `invalid_grant`。
同意密碼錯誤 5 次會令該次待核准要求失效；連續 10 次失敗會令同意端點暫時鎖定 60 秒。動態註冊最多保留 200 個用戶端，待核准要求最多 1000 個。

#### Provisioned client（Client Credentials）

`config/oauth/config.json` 的用戶端是一個 **confidential client，grant 僅限 `client_credentials`**，適合 CLI 或無法進行瀏覽器互動的 MCP 客戶端：

```powershell
npm run oauth:token
```

輸出 JSON 包含 `accessToken`、`tokenType`、`expiresIn`、`expiresAt`、`scope`、`resource`、`tokenEndpoint`、`clientId`、`usage`，並寫入 `oauth-token.json`（POSIX 0600；Windows 請自行限制 NTFS 存取權）。之後呼叫 `/mcp` 時帶：

```
Authorization: Bearer <accessToken>
```

- Scope：`mcp:tools`；Resource：`<publicUrl>/mcp`（或 `<publicUrl>`）。
- Token 綁定核發時的 `resource`；若變更 `publicUrl` / `GCM_PUBLIC_URL`，舊 token 會因 audience 不符被拒，需重新取得。
- 超過 TTL 後重新執行 `npm run oauth:token` 即可；過期/撤銷的 token 無法使用。
- 執行 `npm run oauth:provision -- --force`（或修改 `clientId`/`clientSecret` 後同步）會撤銷舊 provisioned client 的所有 access/refresh token；舊 token 立即失效，需重新執行 `npm run oauth:token`。
- 需要撤銷**所有**用戶端（包含透過 DCR 授權的用戶端）的 access/refresh token 時：執行 `npm run oauth:revoke-all`（直接更新 store，執行中的伺服器下一次請求即生效；用戶端需重新授權）。
- **不要**把 `oauth-token.json`、`config/oauth/config.json` 或 token 值提交到版本控制、貼到 issue/聊天或放進同步資料夾。

#### 靜態 Bearer Token（選用，供 `dsh` 等非互動客戶端使用）

若本機或無頭（headless）MCP 客戶端（例如 DeepSeek Harness `dsh`）不便執行互動式 OAuth 授權流程，可選擇啟用單一靜態 Bearer Token。**預設為停用（空字串）**，未設定時伺服器行為與純 OAuth 2.1 模式完全相同，不會影響 Gemini 連接器或既有 OAuth 用戶端。

**設定方式**（擇一；環境變數優先於設定檔）：

1. **環境變數**（建議）：

   ```powershell
   # 產生至少 32 字元的隨機 Token（切勿將實際值提交至版本控制）
   $env:GCM_BEARER_TOKEN = "gcm_bt_" + ([Convert]::ToBase64String((1..24 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 })) -replace '\+','-' -replace '/','_' -replace '=','')
   npm start
   ```

   若明確設定 `GCM_BEARER_TOKEN=""`（空字串），即使設定檔內有填寫 `bearerToken`，也會覆寫並停用靜態 Bearer 驗證。

2. **設定檔** `config/oauth/config.json`（已被 `.gitignore` 忽略）：

   ```json
   {
     "bearerToken": "<32-512 個非空白字元的隨機 Token>"
   }
   ```

   - **長度與格式限制**：非空時必須為 **32 至 512 個非空白字元**；過短或含空白字元會在啟動時直接失敗（fail closed），且錯誤訊息不會輸出 Token 明文。
   - **權限範圍與 OAuth 的關係**：靜態 Bearer Token 與 OAuth `access_token` 擁有相同的 `mcp:tools` 存取範圍，兩者可並存使用；**workspace 授權模式（`read-only` / `edit` / `allow-all`）依然適用**。
   - **僅接受 Header 傳遞**：僅讀取 `Authorization: Bearer <token>` 標頭。任何在 URL 查詢參數攜帶 `access_token`、`token`、`bearer` 或 `api_key` 的請求一律回傳 `401`（即使同時附帶有效標頭亦然）。
   - **驗證與錯誤回應**：使用 SHA-256 雜湊配合 `crypto.timingSafeEqual` 進行常數時間比對。缺少或無效 Token（且亦不符合 OAuth）時回傳 `401` 與 `WWW-Authenticate: Bearer resource_metadata="..."`，不會洩漏 Token 是否接近正確值。
   - **保護與遮罩**：Token 不會寫入伺服器日誌、稽核日誌（`src/runner.js` 的 `redactSecrets` 會遮罩 `Bearer`、`gcm_bt_`、`GCM_BEARER_TOKEN` 與 `bearerToken`）、子行程環境變數（啟動 `pwsh` / `git_bash` / `wsl` / `agy` / `dsh` 時會自動剔除 `GCM_BEARER_TOKEN`）或 `/health` 回應（僅回傳 `bearerAuth: true|false`）。`/settings` 設定頁亦只顯示遮罩狀態（`********`），不提供明文檢視或編輯。
   - **安全建議與已知限制**：對外連線時務必使用 HTTPS；Windows 環境請自行以 NTFS ACL 限制設定檔存取權。靜態 Bearer Token 沒有自動過期時間、不支援 `/oauth/revoke` 撤銷，且無法區分多個客戶端身分（稽核上不帶獨立 `client_id`）；若懷疑外洩，請立即更換 `GCM_BEARER_TOKEN` 或 `bearerToken` 並重新啟動伺服器。

**`dsh` 客戶端設定範例**

本專案提供符合 `dsh`（`@deepseek-ai/dsh-mcp-manager`）設定結構的 patch 範例檔：[`config/dsh/mcp-server.example.yml`](config/dsh/mcp-server.example.yml)。使用時在啟動 `dsh` 的環境中設定相同的 `GCM_BEARER_TOKEN`，並以 `--patch` 套用：

```yaml
- id: mcp-manager
  name: "@deepseek-ai/dsh-mcp-manager"
  config:
    servers:
      gemini-computer-mcp:
        transport: streamable-http
        url: http://127.0.0.1:7391/mcp
        headers:
          Authorization: !!js "'Bearer ' + (process.env.GCM_BEARER_TOKEN || '')"
        enabled: true
```

```powershell
dsh --profile web --patch .\config\dsh\mcp-server.example.yml
```

> 經遠端或隧道連線時，請將 `url` 改為你的 `https://<public-host>/mcp`。

**測試方式**

```powershell
npm run test:bearer   # 靜態 Bearer Token 專項測試
npm test              # 執行完整測試套件（含 OAuth、安全性、Bearer 與工具 schema 檢查）
```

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
3. 在 Gemini 頁面的 MCP 擴充設定填入 SSE URL：`http://127.0.0.1:3006/sse`，重新整理工具後勾選 `computer` 列出的工具（依目前模式而定）。
4. 在 Gemini 輸入例如：「請先用 environment_info 看環境，再用 pwsh 執行 `$PSVersionTable.PSVersion.ToString()` 告訴我結果。」

> 擴充的按鈕位置/設定文字可能隨版本改變，請以擴充畫面為準；proxy 視窗需保持開啟。

### 方法 B：Gemini 原生 Custom app（Connected Apps／Developer Mode）

Gemini 官方提供以 **HTTPS URL** 新增自訂 MCP app 的介面；可用性依 Google 帳號、所在地區與方案而定（請查閱 Google Connected Apps 官方文件）。本專案提供其所需的 metadata / DCR / Authorization Code + PKCE 流程（實際相容性與可用性仍以 Google 平台為準）：

1. 準備把本機 `http://127.0.0.1:7391` 對外的 **HTTPS 隧道**（例如 cloudflared / ngrok / Tailscale Funnel 等；本專案不內建）。
2. 在 `config/oauth/config.json` 設定 `publicUrl: "https://<你的公開網域>"`，以及至少 12 字元的 `approvalPassword`（或啟動時設環境變數 `GCM_PUBLIC_URL` / `GCM_APPROVAL_PASSWORD`），然後重啟伺服器。
3. 在 Gemini 的 Connected Apps → Custom apps 新增 `https://<你的公開網域>/mcp`，依畫面完成 Dynamic Client Registration 與 OAuth 同意頁。
4. 瀏覽器打開同意頁時請核對 client 名稱、redirect URI、scope 與 resource，並在確認是本人發起的註冊後才輸入核准密碼按「允許」。

> 把 MCP 端點公開到互聯網會擴大攻擊面。僅在需要時開啟隧道，用完立即關閉；可考慮設 `dcrEnabled:false` 關閉動態註冊。不要將 `GCM_HOST` 改為 `0.0.0.0` 並直接暴露於互聯網。**沒有設定 `approvalPassword` 時瀏覽器授權流程會直接拒絕**，這是刻意的 fail-closed 行為；`GCM_APPROVAL_PASSWORD` 只應透過環境變數或受限權限的設定檔提供。

### 方法 C：本機 MCP 客戶端 / Gemini 桌面 App

- 在支援本地 stdio MCP 的客戶端設定指令：`node src/server.js --stdio`（工作目錄為專案根）。
- 任何支援 Streamable HTTP + OAuth 2.1 的 MCP 客戶端可直接連 `http://127.0.0.1:7391/mcp`。

---

## MCP 工具

| 工具 | 說明 | 預設 / 最大逾時 |
|---|---|---|
| `pwsh` | 以 PowerShell 7（`pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command`）執行；前置 UTF-8 設定。不使用 Windows PowerShell 5.1 | 60s / 600s |
| `git_bash` | 以 Git Bash（`bash.exe -c`）執行 Unix 風格指令 | 60s / 600s |
| `wsl` | 以 `wsl.exe [-d <distro>] -- bash -lc` 在 WSL 發行版執行 Linux 指令；未指定 `distro` 時使用系統預設發行版 | 60s / 600s |
| `run_command` | 通用 shell selector：`pwsh` / `gitbash` / `wsl` | 60s / 600s |
| `agy` | 以 `agy.exe -p <prompt> --output-format text` 非互動模式委派任務；可選 `skip_permissions` | 300s / 1800s |
| `dsh` | 以 DeepSeek Harness `headless` profile（`--approval-policy never`，非互動自動執行）執行單一任務；prompt 經 stdin 傳入，可選 `json_events: true`（`--json`）。`desktop` profile 由 Electron 獨佔管理，無法經 CLI 啟動 | 300s / 1800s |
| `workspace_roots` | 列出已設定的 workspace 資料夾（名稱／索引／路徑） | 即時 |
| `workspace_list` | 列出 workspace 內目錄（可遞迴，跳過 `.git`／`node_modules` 與 `.gitignore` 符合項目，`include_ignored: true` 可包含；上限 1000 項） | 即時 |
| `workspace_read` | 以行號讀取 workspace 內 UTF-8 文字檔（回報 `bom=yes|no` 與檔案 `sha256`，偵測無效 UTF-8 位元組並發出警告；可指定起始行／行數／字元上限） | 即時 |
| `workspace_search` | 在 workspace 內以純文字或正規表示式搜尋 UTF-8 文字檔（跳過 `.git`／`node_modules`、symlink、敏感檔、二進位檔與 `.gitignore` 符合檔案；支援 `context_lines` 與 `output_mode: lines|files|count`） | 即時 |
| `workspace_glob` | 以 glob 模式（`*`／`**`／`?`／`{a,b}`／`[abc]`）列出 workspace 內檔案（跳過 `.git`／`node_modules`、symlink、敏感檔與 `.gitignore` 符合檔案） | 即時 |
| `workspace_write` | 在 workspace 內建立或覆寫 UTF-8 文字檔（需 `edit` 或更高模式；上限 2 MB，檢查父目錄 realpath 防範 symlink 跳出，可選 `bom`、`dry_run` 預覽、`expected_sha256` 併發守衛） | 即時 |
| `workspace_patch` | 安全進行精準文字替換（需 `edit` 或更高模式；找不到目標、多重匹配未指定 `replace_all=true`、或 `expected_sha256` 不符時拒改且不動原檔；`dry_run` 可預覽替換次數與前後雜湊；保留既有 BOM 與 CRLF／LF） | 即時 |
| `job_start` | 在背景啟動 shell（`pwsh`／`gitbash`／`wsl`，需 `edit`）或 CLI 代理（`agy`／`dsh`，需 `allow-all`），立即回傳 `job_id` | 背景（shell 600s／CLI 1800s） |
| `job_list` | 列出追蹤中的背景工作，可選 `state` 篩選 | 即時 |
| `job_status` | 查詢指定 `job_id` 的狀態與中繼資料，可選 `wait_sec`（0–60s）等候完成；省略 `job_id` 時等同 `job_list`（失敗的 `agy`／`dsh` 工作會附上 `error_category`） | 即時（可等候 60s） |
| `job_output` | 以 `stream`（`both`／`stdout`／`stderr`）、`offset`、`tail: true`（尾端讀取）與 `max_chars`（預設 12,000）讀取或增量輪詢背景工作輸出；`summary: true` 只回錯誤／警告行與尾端 20 行，適合檢查編譯／測試工作 | 即時 |
| `job_kill` | 依 `job_id` 以 process tree 終止執行中的背景工作（授權比照該工作目標模式） | 即時 |
| `job_cleanup` | 移除已結束的背景工作（可指定 `job_id` 或 `older_than_sec`）；不影響執行中的工作 | 即時 |
| `workspace_set_mode` | 即時切換授權模式：指定 `workspace`（名稱／索引／絕對路徑）改單一資料夾模式，省略則改全域預設模式；`mode` 為 `read-only`／`edit`／`allow-all`，須 `confirm: true`。寫入設定檔並立即生效，工具清單隨之更新 | 即時 |
| `workspace_add` | 即時新增 workspace 資料夾：`path` 須為已存在資料夾的絕對路徑（拒絕檔案系統根目錄），`mode` 預設 `read-only`，須 `confirm: true`；已存在的資料夾給 `mode` 時更新其模式 | 即時 |
| `workspace_remove` | 即時移除 workspace 設定（名稱／索引／絕對路徑），須 `confirm: true`；只移除設定，**不刪除資料夾本身** | 即時 |
| `output_read` | 唯讀：讀取先前因輸出預算被截斷、保存在伺服器記憶體的完整工具輸出（以回覆中的 `result_id` 指定）；支援 `offset`／`max_chars` 分頁、`tail: true` 讀尾端、`pattern` 正規表示式抽取符合行（可加 `context_lines`）；保存期限 1 小時，重啟後失效 | 即時 |
| `workspace_batch_read` | 一次讀取最多 20 個 workspace 檔案或行範圍，逐項回報錯誤而不中斷整批 | 即時 |
| `workspace_batch_search` | 一次執行最多 20 個 workspace 搜尋（各項可設 `output_mode`／`context_lines` 等） | 即時 |
| `workspace_overview` | 一次回傳 workspace 總覽：頂層清單、檔案數與副檔名分布、最近修改檔案、git 分支／狀態、`AGENTS.md`／`README.md` 開頭與雜湊、`package.json` scripts | 即時 |
| `git_diff_summary` | 精簡 git 差異摘要：逐檔狀態與增刪行數、未追蹤檔案、hunk 標頭中的變更符號脈絡（支援 `staged`／`base`／`path`）；唯讀 | 即時 |
| `workspace_check` | 執行可設定的機械檢查並只回 `file:line` 違規：內嵌 `checks` 或 workspace 內的 `.gcm-checks.json` profile（僅檔案／pattern 規則，永不執行 shell 指令；支援 BOM 副檔名、禁止 pattern、`#endif` 標籤、尾隨空白、混合換行、檔尾換行、行長上限） | 即時 |
| `symbol_context` | 啟發式符號脈絡：定義候選、定義本體、逐檔引用計數與引用樣本（文字分析，非編譯器／LSP 索引，修改前須核實） | 即時 |
| `workspace_checkpoint` | 檔案快照與還原（需 `edit` 或更高模式，`list` 除外）：`create` 保存指定檔案（不存在者記為 absent，還原時移除）、`restore`／`delete` 須 `confirm: true`；上限 100 檔／50 MB，存於伺服器 log 目錄 | 即時 |
| `usage_stats` | 由 telemetry 中繼資料彙總近期工具用量：呼叫數、錯誤、截斷次數、交付字元、預算節省比例、逐工具平均／最長耗時（不含參數或結果內容） | 即時 |
| `run_verify` | 執行伺服器操作者預先批准的驗證 profile（`config/verify-profiles.json` 或 `GCM_VERIFY_PROFILES`，呼叫者不能自帶指令）；逐步回報狀態／exit code／耗時，並解析 MSVC／gcc／clang／linker 編譯錯誤為 `file:line` 摘要而非原始 log；不帶 `profile` 時列出可用 profile（需 `edit` 或更高模式） | 即時 |
| `workspace_task` | 通用任務狀態機：建立結構化 brief（預期改動檔案、禁止觸碰範圍、驗證指令、驗收標準、執行者／複驗者）、追蹤狀態、提交 schema 驗證的報告（`files_changed`、含 exit code 的 `verification`、`checks`、`unverified`）、對比多位執行者的報告分歧，並以 `verify_diff` 將實際 git 改動與 brief／報告對照 | 即時 |
| `runtime_health` | 通用運行健康檢查：以 pattern 計數 process 並對照期望下限、探測 TCP port、摘要 workspace log 檔尾端的錯誤 pattern；期望值由呼叫者提供，不寫死 | 即時 |
| `lsp_symbol` | 向已設定的語言伺服器（`GCM_LSP_COMMAND`，例如 clangd，或 `GCM_CLANGD`）查詢定義／引用／文件符號／hover；未設定時明確報錯，`symbol_context` 為啟發式後備 | 即時 |
| `file_lease` | 多代理檔案租約：`acquire`／`release`／`list`，避免多個代理同時修改同一檔案；`workspace_write`／`workspace_patch`／`workspace_patch_multi` 會拒絕修改他人租約中的檔案（`lease_owner` 相符者除外），租約自動過期 | 即時 |
| `workspace_patch_multi` | 最多 50 個檔案的原子修補：全部項目先驗證（含 `expected_sha256`）才寫入，寫入失敗自動還原已寫檔案；`dry_run` 預覽（需 `edit` 或更高模式） | 即時 |
| `workspace_fix` | 機械修復（與 `workspace_check` 形成檢測→修復閉環）：UTF-8 BOM、尾隨空白、檔尾換行、換行風格正規化；預設 `dry_run`，傳 `dry_run: false` 才套用（需 `edit` 或更高模式） | 即時 |
| `commit_plan` | 提交規劃（只規劃、不 stage、不 commit）：依頂層目錄分批、逐檔增刪行數、草擬訊息與 staging 指令，並掃描新增行是否含疑似密鑰，有發現時回報 `BLOCKED` | 即時 |
| `code_intel` | 影響分析、API 表面對比（ABI 警示）、include 圖、重複碼、死碼候選（啟發式） |
| `workspace_util` | 目錄 hash 對比、跨 workspace 搜尋、TODO 追蹤、git blame/pickaxe/衝突 |
| `ops_tools` | config doctor、audit 搜尋、benchmark、檔案/log 監察、changelog、測試結果摘要、依賴審計 |
| `brief_lint` | 派工 brief 精確度檢查（檔案、行號、函數、驗證指令等） |
| `codemod_recipe` | 儲存／重用 codemod 配方（預設預覽） |
| `remote_ssh` | 操作者以 `GCM_SSH_HOSTS` 設定的 SSH 主機 run/read/list（allow-all） |
| `project_memory` | 按 workspace 保存的專案筆記（決策、陷阱、交接脈絡），存於伺服器端、repo 之外；支援標籤與搜尋，刪除須 `confirm: true` | 即時 |
| `workspace_codemod` | 跨檔 pattern 替換：regex（支援 `$1` 擷取參照）或字面文字，預設 `dry_run` 逐檔預覽替換數與前後樣本行，`dry_run: false` 時原子套用（失敗自動還原）；尊重 `.gitignore`、敏感檔與檔案租約，受 `max_files`／`max_replacements` 上限保護（需 `edit` 或更高模式） | 即時 |
| `environment_info` | 唯讀：回傳 OS、Node 版本、預設 cwd、允許根目錄、workspace roots、各工具執行檔的路徑或偵測結果 | 即時 |

### Workspace 資料夾用法（類似 `@folder`）

1. 本專案不預設任何可寫資料夾，預設 `workspaceRoots: []`、`mode: "read-only"`。加入資料夾有三種方式，效果相同且都寫入本機設定檔 `config/oauth/config.json`（已列入 `.gitignore`，不得提交至版本庫）：在 MCP 對話中要求新增（模型呼叫 `workspace_add`，經使用者核准後即時生效）、開啟 `/settings` 設定頁，或直接編輯設定檔。例如將範例中的 `<absolute-path-to-your-project>` 替換為自己的專案路徑；需要寫入的資料夾才設定為 `"mode": "edit"`，其餘維持 `"read-only"`。亦可用環境變數 `GCM_WORKSPACE_ROOTS`／`GCM_MODE` 覆寫（啟動時讀取，覆寫期間對應的即時切換會被拒絕）。
2. 設定完成後，在 MCP 客戶端指明已設定的資料夾名稱即可：模型會先呼叫 `workspace_roots`，再以相對路徑使用 `workspace_list`／`workspace_read` 瀏覽。也可以指明檔案，例如「讀取該專案的 `src\\main.js`」。
3. 授權以模式統一決定，不逐工具詢問：設定好 workspace 的 `mode` 即代表授權該模式內的工具。需要切換時在對話中說明即可（例如「把這個專案切到 edit」或「切回 read-only」），模型呼叫 `workspace_set_mode` 經核准後立即生效，不必開設定頁或重啟；切換後工具清單會更新（伺服器發送 `tools/list_changed` 通知，客戶端不支援通知時重新整理工具清單即可）。

#### 授權模式（全域 `mode`，或每個 workspace 的 `mode`）

| 模式 | 授權範圍 |
|---|---|
| `read-only`（預設） | `workspace_roots`／`workspace_list`／`workspace_read`／`workspace_search`／`workspace_glob`／`workspace_batch_read`／`workspace_batch_search`／`workspace_overview`／`git_diff_summary`／`workspace_check`／`symbol_context`／`usage_stats`／`workspace_task`／`runtime_health`／`lsp_symbol`／`file_lease`／`commit_plan`／`project_memory`／`output_read`／`environment_info`，以及三個 workspace 管理工具（`workspace_set_mode`／`workspace_add`／`workspace_remove`，在任何模式都列出，否則無法調高模式；標記 `destructiveHint`，應經使用者核准）；寫入、背景工作、shell 與委派工具不列出、不可呼叫 |
| `edit` | 上列 + `pwsh`／`git_bash`／`wsl`／`run_command`、`workspace_write`／`workspace_patch`／`workspace_checkpoint`／`run_verify`／`workspace_patch_multi`／`workspace_fix`／`workspace_codemod`、`job_start`／`job_list`／`job_status`／`job_output`／`job_kill`／`job_cleanup`（但 `cwd` 或檔案必須位於 `edit` 或更高模式 workspace 內；`job_start` 啟動 `agy`／`dsh` 仍需 `allow-all`） |
| `allow-all` | 上列 + `agy`／`dsh` 委派（含透過 `job_start` 在背景執行；同樣以 `cwd` 所屬 workspace 模式判定） |

- `cwd` 不在任何 workspace 內時，以全域 `mode` 判定；全域預設 `read-only`，即未設定 workspace 的資料夾不能執行 shell。
- 模式是授權邊界、不是沙箱：`edit` 的 shell 指令仍可用絕對路徑存取使用者帳號可及的其他檔案。危險操作保護靠三層：模式邊界、shell 工具的 `destructiveHint`（客戶端可據此彈出確認）、以及 OAuth 同意。刪除／覆寫等不可逆操作仍應由使用者確認，模型指示中已明示。
- 範例（路徑僅為佔位符，須替換為使用者自己的絕對路徑）：`"workspaceRoots": [{"path": "<absolute-path-to-your-project>", "mode": "edit"}, {"path": "<absolute-path-to-your-documents>", "mode": "read-only"}]`，全域 `"mode": "read-only"`。

不適用／限制：

- Gemini 網頁版沒有真正的 `@folder` 檔案選擇器 UI；即時附加資料夾是靠 `workspace_add` 以絕對路徑加入（資料夾必須已存在，檔案系統根目錄會被拒絕），不是圖形檔案選擇器。
- Workspace 寫入與修補僅在 `edit` 或 `allow-all` 模式開放，且不提供刪除工具；刪除檔案請明確確認後使用 shell 工具。
- 路徑必須留在 root 內：`..`、root 外絕對路徑、以及指向 root 外的 symlink／junction 都會被拒。
- 敏感檔拒讀：`.env*`、私鑰（`*.pem`／`*.key`／`id_rsa` 等）、`config/oauth/config.json`、OAuth store／token 檔、`.git` 內容。
- 只支援 UTF-8 文字檔，單檔上限 2 MB，單次回傳預設 400 行／60,000 字元（可調，上限 2,000 行／120,000 字元）；二進位檔不支援。
- 模式內不逐工具核准；客戶端是否對 `destructiveHint` 工具彈出確認取決於客戶端實作，伺服器本身不另行彈出核准視窗。workspace 管理工具另外要求 `confirm: true`，但那只是防止誤觸的約定，不是身分驗證。

- 回應包含 `status=OK|FAILED|TIMED OUT|CANCELLED|SPAWN ERROR`、`exit_code`、`duration_ms`、`stdout`、`stderr`。`agy` 失敗時額外附上結構化區塊（`error_category`：`quota_exhausted`／`auth_error`／`timeout`／`cancelled`／`execution_error`，含 `exit_code`、`duration_ms`、`summary`）。
- 非零 exit、逾時或 spawn 失敗會令 MCP 結果 `isError: true`，但仍回傳已擷取的 stdout/stderr 供判斷（受輸出上限截斷）。
- 輸出上限預設每串流 120,000 字元（`GCM_MAX_OUTPUT_CHARS` 可調）；逾時會以 `taskkill /T /F` 終止整個 process tree。
- 工具 JSON Schema 不使用 `$schema`、`additionalProperties`、`$defs`、`const`、`$ref`，以相容較嚴格的 connector schema 驗證器。
- 每個工具的可用性取決於對應執行檔是否安裝：`agy` 需要有效帳號額度；`dsh` headless 需要可用的模型憑證（例如在啟動環境中設好 `DEEPSEEK_API_KEY`，實際依你的 DSH 安裝而定）。

---

## 測試

```powershell
npm test                # 隔離測試（需要 PowerShell 7）：設定檔驗證 + OAuth 安全回歸 + workspace + 即時切換 + 設定頁 + stdio smoke + 新功能測試
npm run test:new        # 新功能測試：背景工作、取消、workspace search/glob/write/patch、agy 錯誤分類、UTF-8 BOM/跨 chunk 解碼
npm run test:upgrade    # 升級測試：圖示路由與宣告、head+tail 截斷、稽核遮罩、子行程環境過濾、job_list/wait_sec/tail/cleanup、dsh 錯誤分類
npm run test:protocol   # 協定測試：Resources、Prompts、Progress Notifications、Structured Output 與工具 schema 相容性
npm run test:telemetry  # telemetry 中繼資料記錄、輸出預算截斷與 output_read 分頁／pattern 讀取
npm run test:workflow   # .gitignore 搜尋模式、batch 工具、overview、git diff 摘要、機械檢查、符號脈絡、checkpoint、patch 守衛、usage stats
npm run test:generic    # run_verify、任務狀態機、runtime health、LSP、檔案租約、原子多檔修補、機械修復、commit 規劃、專案筆記、codemod、搜尋引擎／快取
npm run test:workspace  # workspace roots/list/read 與跳出 root／敏感檔拒讀
npm run test:workspace-admin  # workspace_add/set_mode/remove 即時切換、持久化與安全拒絕
npm run test:settings   # 設定頁登入／CSRF／儲存 workspace 與模式
npm run test:config     # 驗證 Client ID/Secret/approvalPassword 由 config/oauth/config.json 控制
npm run test:security   # OAuth 安全回歸：同意密碼、DCR、輪替撤銷、store 損壞、子行程環境
npm run oauth:smoke     # OAuth 2.1 端到端（需先啟動 HTTP 伺服器，且已設 approvalPassword）
npm run smoke           # MCP 工具 + Streamable HTTP（需先啟動 HTTP 伺服器；缺少的可選工具會略過）
npm run smoke:stdio     # stdio 傳輸（需要 PowerShell 7）
npm run smoke:all       # smoke 加上 agy / dsh（需外部 CLI 與憑證）
```

- `test/config-adjust.mjs`：以 `GCM_OAUTH_CONFIG` / `GCM_OAUTH_STORE` 指向專案 `logs/`（已 gitignore）內的暫存目錄，驗證自動產生、範本留空自動填入、手動修改 Client ID/Secret/TTL/publicUrl/dcrEnabled/approvalPassword 後即生效、非法設定（含過短核准密碼、publicUrl 帶路徑、無效埠號）明確報錯、原始碼無硬編碼密鑰，以及 Git Bash 不會誤選 System32/WindowsApps 的 WSL bash stub、DSH CLI 路徑由執行檔位置推導。
- `test/security.mjs`：自行以隨機 loopback 埠與暫存 config/store 啟動伺服器，驗證 DCR 不可申請 `client_credentials`、無/錯/正確核准密碼的授權結果、未設核准密碼時 fail-closed、`provision --force` 與 `revoke-all` 立即撤銷舊 token、OAuth store 損壞時回 500 且不覆寫檔案、`BASE_CHILD_ENV` 實際傳入子行程。`test:security` 需要 PowerShell 7。
- `test/oauth-smoke.mjs`（對執行中的伺服器）：metadata、401 challenge、DCR（public/confidential）、PKCE 錯誤與授權碼重放、refresh 輪替與重放、撤銷、introspection、`client_credentials`、舊靜態 token 拒絕等；同意流程需要伺服器與測試端使用同一個已設定的核准密碼。
- `test/smoke.mjs`（對執行中的伺服器）：以 `config/oauth/config.json` 的用戶端向 `/oauth/token` 取得 token，再透過官方 MCP SDK 呼叫工具；對缺少的可選工具（`git_bash`、`wsl`）會略過，PowerShell 7 存在時測試非零 exit 與逾時。
- `test/workspace.mjs`：以暫存 workspace root spawn stdio 伺服器，驗證 `workspace_roots`／`workspace_list`／`workspace_read`，以及 `../`、root 外絕對路徑與 `.env` 被拒；並驗證 `GCM_WORKSPACE_ROOTS` 覆寫時即時新增被拒絕。
- `test/workspace-admin.mjs`：以暫存設定檔（`read-only`、無 workspace）spawn stdio 伺服器，驗證管理工具在唯讀模式仍列出且標記 `destructiveHint`、未確認／相對路徑／不存在資料夾／檔案／檔案系統根目錄／非法模式被拒、新增與切換模式即時反映在工具清單並寫入設定檔（且不外洩密鑰）、外部編輯設定檔熱載入、移除不刪資料夾。
- `test/stdio-smoke.mjs`：以暫存 `GCM_OAUTH_CONFIG` spawn `node src/server.js --stdio`，驗證工具清單、`environment_info` 與 `pwsh` 呼叫；不要求安裝 `agy` 或 `dsh`，也不碰真實設定檔。
- `test/new-features.mjs`：驗證 `StringDecoder` 跨 chunk 多位元組 UTF-8、`AbortSignal` 取消行程、`classifyAgyError` 分類、`workspace_read` BOM／無效 UTF-8 偵測、`workspace_search`／`workspace_glob`（含跳出與敏感檔過濾）、`workspace_write`／`workspace_patch`（模式門檻、BOM／CRLF 保留、不匹配／歧義不改檔），以及 `job_start`／`job_list`／`job_status`／`job_output`／`job_kill`／`job_cleanup` 與 schema 規範。

---

## MCP 協定進階能力（Resources／Prompts／Progress／Structured Output）

### Resources（唯讀）
- `gcm://workspaces`（`application/json`）：已設定的 workspace roots、名稱與模式（不含密鑰）。
- `gcm://environment`（`application/json`）：OS、Node 版本、授權模式與執行檔偵測結果（不含密鑰）。
- `gcm://jobs`（`application/json`，需 `edit` 或更高模式）：目前追蹤中的背景工作摘要。
- `gcm://workspace/{workspace}/{path}`（Resource Template）：讀取 workspace 內 UTF-8 文字檔（路徑斜線須 URL-encode）。強制執行：
  - `decodeURIComponent` 嚴格解碼，拒絕 malformed percent-encoding、double-encoding（`%252e`／`%252f`／`%255c`）、NUL（`%00`）、反斜線與 `..` 跳出。
  - `realpathSync` 檢查防止 symlink／junction 跳出 root。
  - 敏感檔拒讀（`.env`、`.git`、私鑰、`config/oauth/config.json`、`oauth-store.json`、`oauth-token.json`）。
  - 二進位檔偵測、無效 UTF-8 拒讀、單檔上限 2 MB，並依副檔名回傳 `mimeType`。

### Prompts（唯讀／安全導向）
- `review-workspace`（選用 `workspace`、`focus`）：以唯讀工具檢視專案結構與重點程式碼。
- `summarize-file`（必填 `path`、選用 `workspace`）：讀取並摘要單一檔案。
- `git-status-check`（選用 `workspace`）：以唯讀指令檢查 git 狀態與差異（不會要求自動提權、commit 或 push）。
- `safe-test-plan`（選用 `workspace`、`scope`）：根據專案測試架構提出非破壞性驗證計畫。

### Progress Notifications（`notifications/progress`）
- 當客戶端在 `tools/call` 的 `_meta.progressToken` 傳入 token，伺服器會對耗時工具（`pwsh`、`git_bash`、`wsl`、`run_command`、`agy`、`dsh`、`job_status` 含 `wait_sec > 0`、`workspace_search`）以節流間隔（>= 250ms）發送進度通知，並在完成、取消或出錯時立即停止。
- **傳輸支援差異**：**stdio** 傳輸會完整送達 `notifications/progress`；**stateless Streamable HTTP** 因無 server-initiated push 通道，會安全降級為 no-op，不拋錯、不阻塞、不影響工具輸出。

### Structured Output（`outputSchema` + `structuredContent`）
- 已為結構明確的 8 個唯讀／狀態工具提供簡潔 `outputSchema` 與對應 `structuredContent`：`workspace_roots`、`workspace_list`、`workspace_search`、`workspace_glob`、`job_list`、`job_status`、`job_cleanup`、`environment_info`。
- 全部 23 個工具的 `inputSchema` 與 `outputSchema` 均**不使用** `$schema`、`additionalProperties`、`$defs`、`const`、`$ref`，並於回應中始終保留完整純文字 `content` 作為相容 fallback。
- 錯誤回應（`isError: true`）不會附加 `structuredContent`，避免觸發 SDK schema 驗證錯誤。

---

## 安全性

- **本工具不是沙箱**：被授權的 MCP 用戶端可在你的 Windows 使用者權限下執行任意 PowerShell / Git Bash / WSL 指令，讀寫你可存取的檔案。建議在低權限帳號、VM 或可還原環境中使用，不要以管理員權限啟動。
- **Prompt injection**：模型讀到的網頁、檔案、commit、issue 或工具輸出可能包含惡意指令；模型可能照做。只讓它處理可信內容，重要操作應有審批或由你確認。
- **OAuth 同意頁**以 `approvalPassword`（或 `GCM_APPROVAL_PASSWORD`）驗證資源擁有者；只有 CSRF token 不足以核准，未設定密碼時 Authorization Code 流程直接停用（fail closed）。請核對 `client_name`、redirect URI、scope、resource，不認識的用戶端不要輸入密碼。`dcrEnabled:false` 可關閉動態註冊；動態註冊的用戶端只能使用 `authorization_code` / `refresh_token`，不能取得 `client_credentials`。
- **隧道**：只有需要使用原生雲端 Custom app 時才開 HTTPS 隧道；用完關閉。伺服器預設只綁 `127.0.0.1`。HTTPS 由隧道終結時，`publicUrl` 必須是 `https://...`；`GCM_PUBLIC_URL` 優先於 config。
- **密鑰**：`config/oauth/config.json`、`oauth-token.json` 與 `oauth-store.json` 皆為本機檔案（gitignored）。`oauth-store.json` 只存 secret 的 scrypt hash 與 token 的 SHA-256 hash；但 `config.json`（含 `clientSecret` 與 `approvalPassword`）與 `oauth-token.json` 含明文密鑰/access token。POSIX 下以 `0600` 建立；Windows 的 `mode` 不 enforce POSIX 權限，請自行以 NTFS ACL 限制使用者目錄存取。外洩時立即用 `provision --force` 輪替（會撤銷舊 token）並重新取得 token；核准密碼外洩時立即更換 `approvalPassword` 並重啟，再執行 `npm run oauth:revoke-all` 撤銷所有既有 token（更換密碼本身不會使已簽發 token 失效）。
- **Token**：access token 短效（預設 1 小時）；提供 `/oauth/revoke` 撤銷。`provision --force` 或同步變更 provisioned client 設定會立即撤銷其所有既有 access/refresh token。舊版 `.gcm-token` 靜態 Bearer 自 v0.2.0 起不再接受；若需非互動存取，請明確設定 `GCM_BEARER_TOKEN` 或 `config/oauth/config.json` 的 `bearerToken`（至少 32 個非空白字元，不會自動產生，亦不支援 URL 查詢參數或 `/oauth/revoke`）。
- **Workspace 邊界與模式**：預設 `read-only`。`edit`／`allow-all` 只以 `cwd` 所屬 workspace 判定，shell 指令本身仍可在使用者權限下以絕對路徑存取其他檔案，不是沙箱（`GCM_ALLOWED_ROOTS` 可再限制 `cwd`）。不要把含密鑰的資料夾設為 root；敏感檔拒讀只是第二道防線。
- **即時切換模式的風險**：`workspace_set_mode`／`workspace_add`／`workspace_remove` 在任何模式都可呼叫，否則無法由 `read-only` 調高；這代表已授權的 MCP 用戶端可以**請求**擴大自己的授權範圍。防線是三個工具的 `destructiveHint` 標記（客戶端應彈出核准）加上 `confirm: true` 約定與模型指示（只在使用者明確要求時呼叫），伺服器本身無法分辨呼叫是否真的經使用者同意。因此不要把 OAuth 授權給不受信任的用戶端；若客戶端不支援工具核准提示，應把這三個工具視為與 shell 工具同等風險。切換只接受已存在的資料夾絕對路徑、拒絕檔案系統根目錄、模式限於三種 enum，且回應不包含任何設定檔密鑰。
- **稽核**：工具呼叫寫入 `logs/audit.jsonl`（含指令前 300 字），可作為追查依據，也可能含敏感資訊。
- **遠端延遲**：經網頁版 MCP 呼叫可能受 RPC 約 60 秒逾時限制；長時間任務建議由本機 stdio 客戶端呼叫，或自行把命令改為背景工作。

---

## 專案結構

```
.
├─ config/
│  ├─ dsh/
│  │  └─ mcp-server.example.yml  # dsh MCP client patch 範例（透過 env 讀取 Token）
│  └─ oauth/
│     ├─ config.example.json   # 追蹤用範本（無密鑰，留空會自動產生）
│     └─ config.json           # 實際設定（gitignored，自動建立或自行填入）
├─ src/
│  ├─ server.js                # CLI（--http / --stdio）與路由
│  ├─ oauth.js                 # OAuth 2.1 端點 + /mcp 保護中介層
│  ├─ oauth-store.js           # 持久化（hash）、config → store 同步
│  ├─ oauth-cli.js             # provision / token / revoke-all / config-path CLI
│  ├─ tools.js                 # MCP 工具定義
│  ├─ jobs.js                  # 背景工作管理
│  ├─ settings.js              # /settings 設定頁（workspace／模式）
│  ├─ runner.js                # 子行程執行、逾時、輸出上限、稽核
│  ├─ telemetry.js             # 工具呼叫 telemetry、輸出預算與超額結果保存
│  └─ config.js                # 路徑解析、OAuth 設定檔載入/驗證
├─ test/
│  ├─ config-adjust.mjs        # 設定檔可調整性測試
│  ├─ security.mjs             # OAuth 同意、輪替撤銷、store 與環境安全回歸
│  ├─ bearer-auth.mjs          # 靜態 Bearer Token 驗證與安全測試
│  ├─ oauth-smoke.mjs          # OAuth 2.1 端到端測試
│  ├─ workspace.mjs            # workspace 瀏覽與邊界測試
│  ├─ workspace-admin.mjs      # workspace／模式即時切換測試
│  ├─ settings.mjs             # 設定頁登入／CSRF／即時生效測試
│  ├─ smoke.mjs                # MCP HTTP 工具測試
│  ├─ stdio-smoke.mjs          # MCP stdio 測試
│  ├─ new-features.mjs         # 新功能整合與單元測試
│  └─ telemetry-budget.mjs     # telemetry 與輸出預算測試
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
2. 啟動伺服器：第一次啟動會自動建立 `config/oauth/config.json`。若你是從 v0.2 升級且新設定檔缺少 `clientId` / `clientSecret`（不存在或複製了空白範本），會自動把舊 `oauth-credentials.json` 的 `clientId`/`clientSecret` 遷移到新設定檔（只遷移一次）；v0.1 的 `.gcm-token` 不被沿用。
3. 檢查 `config/oauth/config.json`（或修改後執行 `npm run oauth:provision`）。若使用瀏覽器 Authorization Code（Gemini 原生 Custom app），另外設定至少 12 字元的 `approvalPassword`；未設定時瀏覽器同意會回 403，屬預期行為。
4. 執行 `npm run oauth:token` 取得新 access token；呼叫端改帶 `Authorization: Bearer <accessToken>`。
5. 確認瀏覽器橋接（SuperAssistant → proxy 3006 → stdio）仍正常；原生 Custom app 需先設定 `publicUrl` / `GCM_PUBLIC_URL` 與 HTTPS 隧道。
6. 遷移完成後可刪除舊 `oauth-credentials.json` 與 `.gcm-token`。

---

## 貢獻

1. 先開 issue 討論變更方向。
2. 遵循現有程式風格（ESM、Node >= 22、不引入建置步驟或額外測試框架）。
3. 提交前執行 `npm test`（隔離測試）；若本機環境有啟動 HTTP 伺服器，另外執行 `npm run oauth:smoke`（需先設好核准密碼）與 `npm run smoke`。
4. **不要提交** `config/oauth/config.json`、`oauth-token.json`、`oauth-store.json`、`oauth-credentials.json`、`logs/` 或任何真實 token/密碼。

---

## 授權

專案文件與原始碼沒有內嵌任何個人密鑰或個人專屬路徑；Windows 標準安裝路徑（`Program Files`、`LOCALAPPDATA`）與 `PATH` 會自動尋找，亦可用環境變數覆寫。散布、修改與使用條款見 [LICENSE](LICENSE)（MIT License，Copyright (c) 2026 Kwan9）。

## 編譯證據與派工核驗（通用）

- `run_verify` profile 可在使用者本機設定檔（gitignored）定義 `artifacts` 產物路徑；工作完成時自動輸出每項產物的 `mtime`、`size` 與 `sha256` 前綴，缺項標示 `MISSING`。完成 webhook（如有設定）與 `logs/jobs.jsonl` 會帶 `EVIDENCE=PASS/FAIL`，缺產物或無雜湊證據即為 `FAIL`，不應視為完成。
- `brief_lint` 除檢查 brief 結構外，在提供 workspace 時做機械核驗：引用 `file:line` 必須真實存在且行號在檔案範圍內、識別字必須能在工作區搜尋到、驗收 grep 會預跑並回報計數；未通過不應派工。
- 專案專屬的產物路徑、編譯指令與規則只放在使用者本機設定檔或 profile，不寫入程式碼或本文件；預設不設定任何可寫資料夾，由使用者在設定頁自行加入 roots 與 modes。
