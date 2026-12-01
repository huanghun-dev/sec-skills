# Install sec-skills into the local skill dir (playbooks + skills).
# Pure ASCII on purpose: PowerShell 5.1 reads UTF-8-without-BOM as ANSI,
# and multi-byte chars break the parser. Keep this file ASCII-only.
$ErrorActionPreference = "Stop"

$dst = Join-Path $env:USERPROFILE ".workbuddy\skills"
New-Item -ItemType Directory -Force -Path $dst | Out-Null

$n = 0
foreach ($sub in @("playbooks", "skills")) {
    $src = Join-Path $PSScriptRoot $sub
    if (-not (Test-Path $src)) { Write-Host "  skip $sub (not found)"; continue }
    Write-Host "[$sub]"
    Get-ChildItem $src -Directory | ForEach-Object {
        $target = Join-Path $dst $_.Name
        if (Test-Path $target) {
            $bak = "$($_.Name).bak-" + (Get-Date -Format "yyyyMMddHHmmss")
            Rename-Item -Path $target -NewName $bak
            Write-Host "  backup $($_.Name) -> $bak"
        }
        Copy-Item -Path $_.FullName -Destination $target -Recurse
        Write-Host "  + $($_.Name)"
        $n++
    }
}

Write-Host ""
Write-Host "installed $n skills to $dst"
