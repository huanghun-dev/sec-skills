# 安装 sec-skills 到本机 skill 目录。
# 遇到同名目录先重命名备份，不覆盖。
$ErrorActionPreference = "Stop"

$src = Join-Path $PSScriptRoot "skills"
$dst = Join-Path $env:USERPROFILE ".workbuddy\skills"

if (-not (Test-Path $src)) { throw "找不到 skills 目录: $src" }
New-Item -ItemType Directory -Force -Path $dst | Out-Null

$n = 0
Get-ChildItem $src -Directory | ForEach-Object {
    $target = Join-Path $dst $_.Name
    if (Test-Path $target) {
        $bak = "$target.bak-" + (Get-Date -Format "yyyyMMddHHmmss")
        Rename-Item -Path $target -NewName (Split-Path $bak -Leaf)
        Write-Host "  备份 $($_.Name) -> $(Split-Path $bak -Leaf)"
    }
    Copy-Item -Path $_.FullName -Destination $target -Recurse
    Write-Host "  + $($_.Name)"
    $n++
}

Write-Host ""
Write-Host "已安装 $n 个技能到 $dst"
