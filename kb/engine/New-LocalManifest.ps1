# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
param(
  [Parameter(Mandatory)][string]$CorpusRoot,
  [string]$Output = (Join-Path $PSScriptRoot 'manifest-local.tsv')
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw "Refusing to overwrite $Output" }
$ok = @('experimental-export','experimental-export-no-line-map','legacy-export','complete-export')
$rows = [System.Collections.Generic.List[string]]::new()
$rows.Add("# kind`tprofile`tlibrary`tversion`tpath`tdcu_sha256")
foreach ($v in @(12,13)) {
  foreach ($arch in @('Win32','Win64')) {
    foreach ($mode in @('Release','Debug')) {
      $profile = "D$v-$arch-$mode"
      if ($mode -eq 'Release') {
        $suffix = if ($v -eq 12) { 'Verified' } else { 'Final' }
        $dirs = @("D$v-$arch-$suffix")
      } else {
        $dirs = @("D$v-$arch-Debug", "D$v-$arch-Debug-Fix13")
      }
      $byPath = @{}
      foreach ($dir in $dirs) {
        $folder = Join-Path $CorpusRoot $dir
        $csv = Join-Path $folder 'results.csv'
        if (!(Test-Path -LiteralPath $csv)) { throw "Missing $csv" }
        foreach ($row in (Import-Csv -LiteralPath $csv)) {
          if ($row.status -notin $ok) { continue }
          $path = Join-Path (Join-Path $folder $row.id) 'unit.jsonl'
          if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing export $path" }
          if ($row.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw "Missing source SHA256: $path" }
          if ($path -match '[\t\r\n]') { throw 'Unsupported path' }
          $byPath[$row.path] = "dcu`t$profile`tDelphi bundled libs`t$v`t$path`t$($row.sha256)"
        }
      }
      Write-Host "$profile : $($byPath.Count) valid export paths"
      foreach ($key in ($byPath.Keys | Sort-Object)) { $rows.Add($byPath[$key]) }
    }
  }
}
[IO.File]::WriteAllLines([IO.Path]::GetFullPath($Output), $rows, [Text.UTF8Encoding]::new($false))
Write-Host "Manifest: $Output ($($rows.Count-1) sources)"
