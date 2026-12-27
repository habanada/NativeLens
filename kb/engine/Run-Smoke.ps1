# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
param([string]$Exe = (Join-Path $PSScriptRoot 'NativeLensKB.exe'),
      [string]$TestExe = (Join-Path $PSScriptRoot 'NativeLensKBTests.exe'))
$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$TestExe = (Resolve-Path -LiteralPath $TestExe).Path
Push-Location $PSScriptRoot
try {
  & $TestExe
  if ($LASTEXITCODE -ne 0) { throw "Native test failed: $LASTEXITCODE" }
  $dir = Join-Path ([IO.Path]::GetTempPath()) ("NLKB-smoke-"+[guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $dir | Out-Null
  $db = Join-Path $dir 'smoke.nlkb'
  & $Exe build $db '.\tests\fixture-manifest.tsv'
  if ($LASTEXITCODE -ne 0) { throw 'Builder failed' }
  & $Exe stats $db
  if ($LASTEXITCODE -ne 0) { throw 'Index failed' }
  $code = (Get-Content '.\tests\fixture.jsonl' | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object name -eq 'Alpha').code_hex
  & $Exe match $db 4 D13-Win32-Release $code
  if ($LASTEXITCODE -ne 0) { throw 'Match failed' }
  Write-Host "Smoke database: $db"
} finally { Pop-Location }
