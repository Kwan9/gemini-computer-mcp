try {
  $r = Invoke-WebRequest -Uri http://127.0.0.1:7391/health -UseBasicParsing -TimeoutSec 8
  if ($r.StatusCode -eq 200) { exit 0 }
} catch {}
Stop-ScheduledTask -TaskName GeminiComputerMcp -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*src/server.js*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep -Seconds 3
Start-ScheduledTask -TaskName GeminiComputerMcp
"$(Get-Date -Format o) watchdog restarted GeminiComputerMcp" | Add-Content 'D:\MCP\gemini-computer-mcp\logs\watchdog.log'
