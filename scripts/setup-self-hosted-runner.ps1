#Requires -Version 5.1
<#
.SYNOPSIS
    在本机安装 GitHub Actions self-hosted runner，用于手动刷新本机实测种子。

.DESCRIPTION
    纯托管模式（scan-hosted.yml）不需要这个 runner；只有想重新测量
    “你家宽带 -> Cloudflare”的真实延迟/colo、刷新 seed/ 时才需要：
      - GitHub 官方托管 runner 没有 IPv6 出口，无法扫描 IPv6；
      - 官方 runner 位于国外，扫出来的延迟/colo 对国内宽带没有参考价值。
    本脚本默认安装到当前 Windows 用户目录。

    脚本会：
      1. 检查/尝试安装 Git；
      2. 下载最新版 actions runner；
      3. 用你提供的 token 注册 runner，并打上 cfscan 标签；
      4. 可选安装为 Windows 服务（开机自启，需要管理员权限）。

.EXAMPLE
    # 前台运行（关闭窗口就停止，适合先测试）
    .\setup-self-hosted-runner.ps1 -Repo "yourname/best-cf-ips-v4v6" -Token "AABBCC..."

.EXAMPLE
    # 安装为 Windows 服务（管理员 PowerShell）
    .\setup-self-hosted-runner.ps1 -Repo "yourname/best-cf-ips-v4v6" -Token "AABBCC..." -InstallService

.NOTES
    Token 在 GitHub 仓库 Settings -> Actions -> Runners -> New self-hosted runner 页面获取，
    有效期约 1 小时且只能使用一次。注册完成后 token 即失效。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Repo,

    [Parameter(Mandatory = $true)]
    [string]$Token,

    [string]$RunnerDir = "",

    [string]$Name = ("{0}-cfscan" -f $env:COMPUTERNAME),

    [string]$Labels = "cfscan",

    [switch]$InstallService
)

$ErrorActionPreference = "Stop"

if (-not $RunnerDir) {
    # 服务默认以 Network Service 运行，放在用户目录下会有权限问题，所以服务模式改用 C:\
    if ($InstallService) {
        $RunnerDir = "C:\actions-runner-cfscan"
    }
    else {
        $RunnerDir = Join-Path $env:USERPROFILE "actions-runner-cfscan"
    }
}

if ($Repo -notmatch '^[^/\s]+/[^/\s]+$') {
    throw "Repo 格式应为 owner/repo，例如 yourname/best-cf-ips-v4v6"
}

function Find-Git {
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        (Join-Path $env:ProgramFiles "Git\cmd\git.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Git\cmd\git.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Git\cmd\git.exe")
    )
    foreach ($path in $candidates) {
        if (Test-Path $path) { return $path }
    }
    return $null
}

$isAdmin = $false
if ($InstallService) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "安装为 Windows 服务需要管理员权限，请右键「以管理员身份运行」PowerShell 后再试。"
    }
}

$git = Find-Git
if (-not $git) {
    Write-Host "未检测到 Git，尝试通过 winget 安装..." -ForegroundColor Yellow
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $wingetArgs = @(
            "install", "--id", "Git.Git", "-e", "--source", "winget",
            "--accept-package-agreements", "--accept-source-agreements"
        )
        if ($isAdmin) { $wingetArgs += @("--scope", "machine") }
        & winget @wingetArgs
        $git = Find-Git
    }
}
if (-not $git) {
    throw "未找到 Git。请先安装 https://git-scm.com/download/win ，然后重新运行本脚本。"
}
$gitDir = Split-Path -Parent $git
$env:Path = $gitDir + ";" + $env:Path
Write-Host "Git: $git" -ForegroundColor Green

if ($InstallService -and $gitDir -like "$env:LOCALAPPDATA*") {
    throw "检测到 Git 安装在当前用户目录（$gitDir）。Windows 服务默认以 Network Service 运行，找不到这个 Git。请安装 Git for Windows 时选择「Install for all users」，或把 $gitDir 加入系统 PATH 后重试。"
}

Write-Host "查询最新版 actions runner ..."
$release = Invoke-RestMethod `
    -Uri "https://api.github.com/repos/actions/runner/releases/latest" `
    -Headers @{ "User-Agent" = "cfscan-setup" }
$asset = $release.assets |
    Where-Object { $_.name -match '^actions-runner-win-x64-.*\.zip$' } |
    Select-Object -First 1
if (-not $asset) {
    throw "没有在最新 release 中找到 Windows x64 runner 安装包。"
}

New-Item -ItemType Directory -Force -Path $RunnerDir | Out-Null
if (Test-Path (Join-Path $RunnerDir "config.cmd")) {
    Write-Host "检测到 $RunnerDir 已有 runner，跳过下载。" -ForegroundColor Yellow
}
else {
    $zip = Join-Path $env:TEMP $asset.name
    Write-Host "下载 $($asset.name) ..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $RunnerDir -Force
    Remove-Item $zip -Force
    Write-Host "已解压到 $RunnerDir" -ForegroundColor Green
}

Push-Location $RunnerDir
try {
    Write-Host "注册 runner（标签: self-hosted, Windows, X64, $Labels）..."
    $configArgs = @(
        "--unattended",
        "--url", "https://github.com/$Repo",
        "--token", $Token,
        "--name", $Name,
        "--labels", $Labels,
        "--work", "_work",
        "--replace"
    )
    if ($InstallService) {
        # config.cmd 会顺便把 RunnerDir 的权限授予服务账号
        $configArgs += @(
            "--runasservice",
            "--windowslogonaccount", "NT AUTHORITY\NETWORK SERVICE"
        )
    }

    & .\config.cmd @configArgs
    if ($LASTEXITCODE -ne 0) {
        throw "config.cmd 失败（退出码 $LASTEXITCODE）。Token 可能已过期，请到仓库 Runners 页面重新生成。"
    }

    if ($InstallService) {
        Write-Host "Runner 已安装为 Windows 服务并启动，开机会自动运行。" -ForegroundColor Green
    }
    else {
        Write-Host ""
        Write-Host "注册完成。下一步二选一：" -ForegroundColor Cyan
        Write-Host "  1) 现在前台启动：cd `"$RunnerDir`"; .\run.cmd"
        Write-Host "  2) 以管理员身份重新运行本脚本并加 -InstallService，安装为开机自启服务"
    }
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host "回到 GitHub 仓库 Settings -> Actions -> Runners，确认 runner 状态为 Idle。" -ForegroundColor Cyan
Write-Host "然后到 Actions -> Scan Cloudflare IPs (IPv4 + IPv6) -> Run workflow 手动触发一次。" -ForegroundColor Cyan
