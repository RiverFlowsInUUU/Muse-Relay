# Muse relay watchdog —— 保证中继始终在 127.0.0.1:8790 上听
#
# 用法：由计划任务「MuseRelay」在用户登录时以最高权限、隐藏窗口启动本脚本。
# 循环：每 20 秒 TCP 探活一次；探不到就拉起 relay.mjs，等 4 秒让端口起来。
#
# 可选环境变量：
#   MUSE_RELAY_PORT  监听端口，默认 8790
#   MUSE_RELAY_NODE  node.exe 绝对路径，默认自动探测
#   MUSE_RELAY_HOME  运行时目录，默认 ~/.muse-relay

$ErrorActionPreference = 'SilentlyContinue'

$relayDir = if ($PSScriptRoot) { $PSScriptRoot } else { Join-Path $env:USERPROFILE '.muse-relay' }
$port     = if ($env:MUSE_RELAY_PORT) { [int]$env:MUSE_RELAY_PORT } else { 8790 }
$script   = Join-Path $relayDir 'relay.mjs'
$logFile  = Join-Path $relayDir 'watchdog.log'
$checkIntervalSec = 20
$restartSettleSec = 4

function Write-WatchdogLog([string]$message) {
  $line = '{0} {1}' -f (Get-Date).ToString('s'), $message
  Add-Content -Path $logFile -Value $line -Encoding utf8
}

function Resolve-NodeExe {
  if ($env:MUSE_RELAY_NODE -and (Test-Path $env:MUSE_RELAY_NODE)) { return $env:MUSE_RELAY_NODE }
  $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  foreach ($candidate in @(
      (Join-Path $env:ProgramFiles 'nodejs\node.exe'),
      (Join-Path ${env:ProgramFiles(x86)} 'nodejs\node.exe'),
      (Join-Path $env:LOCALAPPDATA 'Programs\nodejs\node.exe'),
      (Join-Path $env:APPDATA 'npm\node.exe'))) {
    if ($candidate -and (Test-Path $candidate)) { return $candidate }
  }
  return $null
}

function Test-RelayPort([int]$p) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $iar = $client.BeginConnect('127.0.0.1', $p, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne(800)) { return $false }
    return $client.Connected
  } catch {
    return $false
  } finally {
    $client.Close()
  }
}

if (-not (Test-Path $script)) {
  Write-WatchdogLog "FATAL relay.mjs 不存在：$script"
  exit 1
}

$nodeExe = Resolve-NodeExe
if (-not $nodeExe) {
  Write-WatchdogLog 'FATAL 找不到 node.exe；请设 MUSE_RELAY_NODE 指向它'
  exit 1
}

Write-WatchdogLog "watchdog 启动 node=$nodeExe script=$script port=$port"

while ($true) {
  if (-not (Test-RelayPort $port)) {
    Write-WatchdogLog "端口 $port 无响应，拉起 relay"
    Start-Process -FilePath $nodeExe -ArgumentList @($script) -WorkingDirectory $relayDir -WindowStyle Hidden
    Start-Sleep -Seconds $restartSettleSec
  }
  Start-Sleep -Seconds $checkIntervalSec
}
