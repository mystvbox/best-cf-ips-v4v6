#Requires -Version 5.1
<#
.SYNOPSIS
    在本机手动运行一次 Cloudflare 优选 IP 扫描。

.DESCRIPTION
    quick 模式用于验证环境和输出格式（几十秒）；
    full  模式用于生成正式结果（约 2~5 分钟，取决于网络）。

.EXAMPLE
    .\run-scan.ps1 -Mode quick
    .\run-scan.ps1 -Mode full -Commit
#>
[CmdletBinding()]
param(
    [ValidateSet("quick", "full")]
    [string]$Mode = "quick",

    [string]$Python = "python",

    # 扫描完成后自动 git add/commit/push（需要本机已配置 GitHub 凭据）
    [switch]$Commit
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$env:PYTHONIOENCODING = "utf-8"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

if ($Mode -eq "quick") {
    $scanArgs = @(
        "src/scan.py",
        "--family", "both",
        "--v4-samples", "400",
        "--v6-samples", "400",
        "--counts", "20,50,100",
        "--enrich", "150",
        "--threads", "200",
        "--ping-times", "3"
    )
    Write-Host "快速模式：IPv4 400 个 /24 样本 + IPv6 400 个地址，输出 top20/50/100" -ForegroundColor Cyan
}
else {
    $scanArgs = @(
        "src/scan.py",
        "--family", "both",
        "--v4-samples", "0",
        "--v6-samples", "1500",
        "--counts", "20,50,100,200,400",
        "--enrich", "500",
        "--update-seed"
    )
    Write-Host "完整模式：全部 IPv4 /24（约 5955 个）+ IPv6 1500 个地址，输出 top20~400，并刷新 seed/ 本机种子" -ForegroundColor Cyan
}

& $Python @scanArgs
if ($LASTEXITCODE -ne 0) {
    Write-Host "扫描失败，退出码 $LASTEXITCODE。上一次的 txt 结果未被覆盖。" -ForegroundColor Red
    exit $LASTEXITCODE
}

if ($Commit) {
    git add best-cf-ip*-scanned-top*.txt seed/
    git diff --cached --quiet
    if ($LASTEXITCODE -eq 0) {
        Write-Host "结果没有变化，无需提交。" -ForegroundColor Yellow
        exit 0
    }
    $stamp = Get-Date -Format "yyyy-MM-dd HH:mm"
    git commit -m "chore: update cf ips $stamp"
    git push
    Write-Host "已提交并推送。" -ForegroundColor Green
}
else {
    Write-Host ""
    Write-Host "完成。确认无误后可执行：" -ForegroundColor Cyan
    Write-Host "  git add best-cf-ip*-scanned-top*.txt seed/"
    Write-Host "  git commit -m `"chore: update cf ips and local seed`""
    Write-Host "  git push"
}
