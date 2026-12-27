# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InstallRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($InstallRoot)
if (!(Test-Path -LiteralPath $root -PathType Container)) { throw 'Existing installation directory required.' }
$target = Join-Path $root 'dotnet'
$lock = Join-Path $root '.nativelens-deploy.lock'
$stage = Join-Path $root ('.nativelens-stage-' + [Guid]::NewGuid().ToString('N'))
$backup = Join-Path $root '.nativelens-dotnet-backup'
$guard = $null
$oldMoved = $false; $newMoved = $false; $committed = $false
function Assert-NoReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point rejected: $Path" }
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force) { Assert-NoReparse $child.FullName }
    }
}
function Test-Rules([string]$Dir) {
    $report = Join-Path $Dir 'runtime-rules.json'
    & dotnet (Join-Path $Dir 'NativeLens.NetJson.dll') --rules --out $report
    if ($LASTEXITCODE -ne 0) { throw 'Rule catalog invocation failed.' }
    $text = Get-Content -LiteralPath $report -Raw
    $null = ConvertFrom-Json $text
    foreach ($rule in @('runtime-compile-load-chain','managed-runtime-compilation')) {
        if (!$text.Contains($rule)) { throw "Rule missing: $rule" }
    }
}
try {
    $guard = [IO.File]::Open($lock, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    if (Test-Path -LiteralPath $backup) { throw "Previous backup exists; inspect and archive or restore it before deploying: $backup" }
    if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Installation root is a reparse point.' }
    if (Test-Path -LiteralPath $target) { Assert-NoReparse $target }
    & dotnet build (Join-Path $PSScriptRoot 'NativeLens.NetJson') -c Release -nologo
    if ($LASTEXITCODE -ne 0) { throw 'Build failed; installation unchanged.' }
    $source = Join-Path $PSScriptRoot 'NativeLens.NetJson\bin\Release\net9.0'
    Assert-NoReparse $source
    New-Item -ItemType Directory -Path $stage | Out-Null
    # Keep unrelated existing files, including GUI dependencies.
    if (Test-Path -LiteralPath $target) {
        foreach ($item in Get-ChildItem -LiteralPath $target -Force) { Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse -Force }
    }
    foreach ($item in Get-ChildItem -LiteralPath $source -Force) { Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse -Force }
    Test-Rules $stage
    # Same-volume directory renames. Stop the GUI and all users of the target first.
    if (Test-Path -LiteralPath $target) { [IO.Directory]::Move($target,$backup); $oldMoved = $true }
    [IO.Directory]::Move($stage,$target); $newMoved = $true
    Test-Rules $target
    $committed = $true
    Write-Host "Installed: $target. Previous installation retained at $backup if present."
} catch {
    if (!$committed) {
        try {
            if ($newMoved) { [IO.Directory]::Move($target,$stage) }
            if ($oldMoved) { [IO.Directory]::Move($backup,$target) }
        } catch { Write-Error -ErrorAction Continue "Automatic rollback failed. Preserve stage and backup for manual recovery: $_" }
    }
    throw
} finally {
    # Retain any failed stage for inspection; never delete the prior installation automatically.
    if ($guard) { $guard.Dispose() }
}
