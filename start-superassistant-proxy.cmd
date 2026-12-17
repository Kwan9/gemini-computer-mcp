@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [gemini-computer-mcp] 使用 MCP SuperAssistant Proxy 啟動（SSE http://localhost:3006/sse）
echo 這個視窗要一直開著；Ctrl+C 可停止。
npx -y @srbhptl39/mcp-superassistant-proxy@latest --config "%~dp0superassistant.config.json" --port 3006 --host 127.0.0.1 --baseUrl http://127.0.0.1:3006
