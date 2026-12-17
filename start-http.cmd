@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [gemini-computer-mcp] 啟動本機 Streamable HTTP MCP 伺服器 http://127.0.0.1:7391/mcp
echo 這個視窗要一直開著；Ctrl+C 可停止。
node src\server.js --http
