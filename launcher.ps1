# ==================================================
#  音频批量转 MP3 工具 - 启动器
#  双击 启动转换工具.bat 后自动运行本脚本：
#  1) 服务已在运行 -> 直接打开浏览器
#  2) 否则启动服务端(独立窗口) -> 等待就绪 -> 自动打开浏览器
# ==================================================
$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$work = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $work
$portFile = Join-Path $work "server.port"

function Test-Server([string]$port) {
    if (-not $port) { return $false }
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 ("http://127.0.0.1:$port/api/info")
        return ($r.StatusCode -eq 200)
    } catch {
        return $false
    }
}

# ---------- 1. 服务已在运行？直接打开浏览器 ----------
if (Test-Path $portFile) {
    $port = (Get-Content $portFile -Raw).Trim()
    if (Test-Server $port) {
        Write-Host "服务已在运行：http://127.0.0.1:$port"
        Start-Process "http://127.0.0.1:$port"
        exit 0
    }
}

# ---------- 2. 启动服务端（独立窗口） ----------
Write-Host "正在启动转换服务，请稍候..."
Remove-Item $portFile -ErrorAction SilentlyContinue
Start-Process cmd -ArgumentList '/k', 'title AudioToMP3-Server & node server.js' -WorkingDirectory $work

# ---------- 3. 等待服务就绪（最多 30 秒） ----------
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    if (Test-Path $portFile) {
        $port = (Get-Content $portFile -Raw).Trim()
        if (Test-Server $port) { $ready = $true; break }
    }
}

if (-not $ready) {
    Write-Host ""
    Write-Host "服务启动失败，请确认已安装 Node.js（运行 node --version 检查）。"
    exit 1
}

$port = (Get-Content $portFile -Raw).Trim()
Write-Host ""
Write-Host "=========================================="
Write-Host "  服务已就绪：http://127.0.0.1:$port"
Write-Host "  已自动打开浏览器。"
Write-Host "  停止服务：关闭「AudioToMP3-Server」服务窗口"
Write-Host "=========================================="
Start-Process "http://127.0.0.1:$port"
Start-Sleep -Seconds 6
exit 0
