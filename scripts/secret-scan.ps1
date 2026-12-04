<#
.SYNOPSIS
    提交前扫密：确认没有令牌、密码、私钥能进仓库。

.DESCRIPTION
    四道检查：
      1. 文件名黑名单（token / sessions.json / *.log / *.pem / *.key / .env）
      2. 规则扫描（hex64、GitHub/OpenAI/AWS/Google/Slack 凭证、JWT、私钥块、
         password= 赋值、真实 tailnet 域名、个人绝对路径）
      3. 硬比对：拿真实令牌的每个 16 字符滑窗去所有文件里找
      4. 已知运行时凭证文件名是否被误纳入

    输出全部脱敏，绝不打印命中值本身。

.PARAMETER Path
    要扫的目录，默认当前目录。

.PARAMETER TokenFile
    真实令牌文件，用于第 3 道硬比对。不存在则跳过。

.EXAMPLE
    .\scripts\secret-scan.ps1
    .\scripts\secret-scan.ps1 -Path . -TokenFile "$env:USERPROFILE\.muse-relay\token"
#>
[CmdletBinding()]
param(
    [string]$Path = (Get-Location).Path,
    [string]$TokenFile = (Join-Path $env:USERPROFILE '.muse-relay\token')
)

$ErrorActionPreference = 'Stop'
$selfName = 'secret-scan.ps1'
$exitCode = 0

Write-Output "扫描目录: $Path"
if (-not (Test-Path $Path)) { Write-Output '目录不存在'; exit 2 }

Write-Output ''
Write-Output '===== 1. 文件清单 ====='
$files = Get-ChildItem -Path $Path -Recurse -File -Force | Where-Object { $_.FullName -notmatch '\\\.git\\' }
$files | ForEach-Object { '{0,10}  {1}' -f $_.Length, $_.FullName.Substring($Path.Length).TrimStart('\') }
Write-Output ("文件总数: " + $files.Count)

Write-Output ''
Write-Output '===== 2. 文件名黑名单 ====='
$badNames = @('token', 'token.txt', 'secrets.json', 'credentials.json', 'id_rsa', 'id_ed25519')
$badExt = @('.log', '.pem', '.key', '.pfx', '.p12', '.jks', '.keystore')
$badHits = $files | Where-Object {
    $n = $_.Name.ToLower()
    ($badNames -contains $n) -or ($badExt -contains $_.Extension.ToLower()) -or ($n -eq '.env')
}
if ($badHits) {
    $exitCode = 1
    $badHits | ForEach-Object { Write-Output ("!! 命中: " + $_.FullName) }
} else {
    Write-Output '通过：无凭证类文件名'
}

Write-Output ''
Write-Output '===== 3. 规则扫描（脱敏）====='

function Mask([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return '' }
    $n = $s.Length
    if ($n -le 8) { return ('*' * $n) + " (len=$n)" }
    return $s.Substring(0, 4) + ('*' * [Math]::Min(12, $n - 4)) + " (len=$n)"
}

$rules = @(
    @{ Name = 'hex64';             Pattern = '\b[0-9a-fA-F]{64}\b' },
    @{ Name = 'openai-key';        Pattern = 'sk-[A-Za-z0-9_\-]{20,}' },
    @{ Name = 'anthropic-key';     Pattern = 'sk-ant-[A-Za-z0-9_\-]{20,}' },
    @{ Name = 'github-token';      Pattern = 'gh[pousr]_[A-Za-z0-9]{20,}' },
    @{ Name = 'github-pat';        Pattern = 'github_pat_[A-Za-z0-9_]{20,}' },
    @{ Name = 'aws-akid';          Pattern = 'AKIA[0-9A-Z]{16}' },
    @{ Name = 'google-api-key';    Pattern = 'AIza[0-9A-Za-z_\-]{35}' },
    @{ Name = 'slack-token';       Pattern = 'xox[baprs]-[A-Za-z0-9\-]{10,}' },
    @{ Name = 'private-key-block'; Pattern = '-----BEGIN [A-Z ]*PRIVATE KEY-----' },
    @{ Name = 'jwt';               Pattern = 'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}' },
    @{ Name = 'bearer-literal';    Pattern = 'Bearer\s+[A-Za-z0-9_\-\.]{16,}' },
    @{ Name = 'password-assign';   Pattern = '(?i)(password|passwd|pwd|secret|api[_\-]?key|access[_\-]?key|private[_\-]?key)\s*[:=]\s*\S{6,}' },
    @{ Name = 'tailnet-real';      Pattern = 'tail[0-9a-z]{8,}\.ts\.net' },
    @{ Name = 'abs-user-path';     Pattern = 'C:\\\\Users\\\\[A-Za-z0-9]+\\\\' }
)

$hits = 0
foreach ($f in $files) {
    if ($f.Name -eq $selfName) { continue }
    # 必须强制成数组：单行文件的 Get-Content 返回 String，$lines[0] 会退化成首字符
    $lines = @(Get-Content -Path $f.FullName -Encoding utf8 -ErrorAction SilentlyContinue)
    if ($lines.Count -eq 0) { continue }
    $rel = $f.FullName.Substring($Path.Length).TrimStart('\')
    for ($i = 0; $i -lt $lines.Count; $i++) {
        foreach ($r in $rules) {
            foreach ($x in [regex]::Matches($lines[$i], $r.Pattern)) {
                $hits++
                $exitCode = 1
                Write-Output ("[{0}] {1}:{2}  值={3}" -f $r.Name, $rel, ($i + 1), (Mask $x.Value))
            }
        }
    }
}
Write-Output ("规则命中总数: " + $hits)

Write-Output ''
Write-Output '===== 4. 硬比对：真实令牌是否出现在任何文件里 ====='
if (Test-Path $TokenFile) {
    $sec = (Get-Content -Path $TokenFile -Raw -Encoding utf8).Trim()
    Write-Output ("真实令牌长度: " + $sec.Length + "（不打印内容）")
    if ($sec.Length -ge 16) {
        $windows = @()
        for ($i = 0; $i -le $sec.Length - 16; $i++) { $windows += $sec.Substring($i, 16) }
        Write-Output ("比对窗口数: " + $windows.Count)
        $leak = 0
        foreach ($f in $files) {
            $txt = Get-Content -Path $f.FullName -Raw -Encoding utf8 -ErrorAction SilentlyContinue
            if (-not $txt) { continue }
            if ($txt.Contains($sec)) { $leak++; Write-Output ("!! 完整令牌出现在: " + $f.Name); continue }
            foreach ($w in $windows) {
                if ($txt.Contains($w)) { $leak++; Write-Output ("!! 令牌片段出现在: " + $f.Name); break }
            }
        }
        if ($leak -eq 0) { Write-Output '通过：令牌的任何 16 字符窗口都没出现' } else { $exitCode = 1 }
    } else {
        Write-Output '令牌过短，跳过滑窗比对'
    }
} else {
    Write-Output "令牌文件不存在（$TokenFile），跳过硬比对"
}

Write-Output ''
Write-Output '===== 5. 运行时凭证是否被误纳入 ====='
$runtimeNames = @('token', 'sessions.json', 'access.log', 'relay.log', 'relay.err.log', 'watchdog.log')
$found = $files | Where-Object { $runtimeNames -contains $_.Name }
if ($found) { $exitCode = 1; $found | ForEach-Object { Write-Output ("!! 发现运行时文件: " + $_.Name) } }
else { Write-Output '通过：无运行时凭证/日志文件' }

Write-Output ''
if ($exitCode -eq 0) { Write-Output '结论：可以提交' } else { Write-Output '结论：拦下，先处理上面的命中项' }
exit $exitCode
