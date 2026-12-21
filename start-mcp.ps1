$env:GCM_TOOL_PROFILE = 'coding'
$env:NODE_USE_ENV_PROXY = '1'
$env:HTTPS_PROXY = 'http://127.0.0.1:7896'
$env:NO_PROXY = '127.0.0.1,localhost'
$env:Path = $env:Path + ';C:\Users\Kwanwing\AppData\Local\Microsoft\WinGet\Links;D:\Program Files\nodejs'
Set-Location 'D:\MCP\gemini-computer-mcp'
& 'D:\Program Files\nodejs\node.exe' src/server.js --http

