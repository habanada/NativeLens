# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
<#
.SYNOPSIS
  Converts the knowledge base files of IDR (kb*.7z and syskb*.bin) into exports for NativeLensKB.exe.

.DESCRIPTION
  IDR (https://github.com/crypto2011/IDR) keeps one knowledge base per Delphi version: kbNNNN.7z holds kbNNNN.bin
  (the units of the library), syskbNNNN.bin holds the units System and SysInit. This script unpacks every
  kb*.7z, converts every .bin with NativeLensIdrImport.exe to a .jsonl file and writes the rows of a manifest
  for `NativeLensKB.exe build`. The files of IDR are not part of this repository and are not changed.

  The profile of a row is IDR-<name>, for example IDR-syskb2007 or IDR-kb2010. Open the resulting snapshot
  without a profile to search all versions. The routines are advisory only.

.PARAMETER Source
  Folder with the IDR files (the folder `bin` of an IDR checkout).
.PARAMETER Output
  Folder for the .jsonl files. It is created when it does not exist.
.PARAMETER Manifest
  Manifest file to write. With -Append the rows are added to an existing manifest (for example the one that
  make_catalog.py wrote), otherwise the file is replaced.
.PARAMETER Importer
  NativeLensIdrImport.exe (built from the project of the DCU exporter).
.PARAMETER SevenZip
  7z.exe. Default: the one in the path or in Program Files.

.EXAMPLE
  .\Import-IdrKb.ps1 -Source C:\IDR\bin -Output D:\kb\idr -Manifest D:\kb\manifest-idr.tsv -Importer D:\kb\bin\NativeLensIdrImport.exe
#>
param(
  [Parameter(Mandatory)][string]$Source,
  [Parameter(Mandatory)][string]$Output,
  [Parameter(Mandatory)][string]$Manifest,
  [Parameter(Mandatory)][string]$Importer,
  [string]$SevenZip,
  [switch]$Append
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Source -PathType Container)) { throw "Source folder not found: $Source" }
if (-not (Test-Path -LiteralPath $Importer -PathType Leaf)) { throw "Importer not found: $Importer" }
if (-not $SevenZip) {
  $cmd = Get-Command 7z -ErrorAction SilentlyContinue
  if ($cmd) { $SevenZip = $cmd.Source }
  elseif (Test-Path 'C:\Program Files\7-Zip\7z.exe') { $SevenZip = 'C:\Program Files\7-Zip\7z.exe' }
  else { throw '7z.exe not found, pass -SevenZip' }
}
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$Output = (Resolve-Path -LiteralPath $Output).Path
$work = Join-Path $Output '_unpacked'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# the .bin files: from the archives (kbNNNN.7z) and next to them (syskbNNNN.bin, kb6.bin)
$bins = @{}
foreach ($a in (Get-ChildItem -LiteralPath $Source -Filter 'kb*.7z' | Sort-Object Name)) {
  $dest = Join-Path $work $a.BaseName
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  & $SevenZip x -y "-o$dest" $a.FullName | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "unpack failed: $($a.Name)"; continue }
  foreach ($b in (Get-ChildItem -LiteralPath $dest -Filter '*.bin')) { $bins[$b.BaseName] = $b.FullName }
}
foreach ($b in (Get-ChildItem -LiteralPath $Source -Filter 'syskb*.bin')) { $bins[$b.BaseName] = $b.FullName }

$rows = New-Object System.Collections.Generic.List[string]
$total = 0
foreach ($name in ($bins.Keys | Sort-Object)) {
  $json = Join-Path $Output ($name + '.jsonl')
  $log = & $Importer $bins[$name] $json "IDR-$name" 2>&1
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $json)) { Write-Warning "import failed: $name ($log)"; continue }
  $text = ($log | Select-Object -Last 1)
  if ($text -match '(\d+) routines') { $total += [int]$Matches[1] }
  Write-Host ("{0,-12} {1}" -f $name, $text)
  $version = $name -replace '^sys', ''
  $rows.Add(("idr`tIDR-{0}`tIDR`t{1}`t{2}`t" -f $name, $version, $json))
}
Remove-Item -LiteralPath $work -Recurse -Force

$lines = New-Object System.Collections.Generic.List[string]
if ($Append -and (Test-Path -LiteralPath $Manifest)) { $lines.AddRange([string[]](Get-Content -LiteralPath $Manifest)) }
else { $lines.Add("# kind`tprofile`tlibrary`tversion`tpath`tdcu_sha256") }
$lines.AddRange($rows)
[IO.File]::WriteAllLines($Manifest, $lines, (New-Object Text.UTF8Encoding($false)))
Write-Host "$($rows.Count) files, $total routines; manifest: $Manifest"
