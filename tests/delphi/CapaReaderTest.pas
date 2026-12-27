// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program CapaReaderTest;
{$MODE DELPHIUNICODE}
// CapaReaderTest: the reader of the JSON of capa with a made-up document (the shape is the one of capa/render/result_document.py).
uses SysUtils, NativeLens.CapaReader;

const
  Doc =
    '{"meta":{"version":"9.0.0"},"rules":{' +
    '"inject DLL":{"meta":{"name":"inject DLL","namespace":"host-interaction/process/inject","att&ck":[{"parts":["Defense Evasion","Process Injection","Dynamic-link Library Injection"],"id":"T1055.001","technique":"Process Injection"}],"mbc":[{"id":"E1055","behavior":"Process Injection"}]},"matches":[]},' +
    '"is library":{"meta":{"name":"is library","lib":true,"namespace":"","att&ck":[],"mbc":[]}},' +
    '"detect VM":{"meta":{"name":"check for VM","namespace":"anti-analysis/anti-vm/vm-detection","att&ck":[],"mbc":[]}},' +
    '"compiled":{"meta":{"name":"compiled with MSVC","namespace":"compiler/msvc","att&ck":[],"mbc":[]}}}}';

var
  LRules: TArray<TCapaRule>;
  LVersion: string;
  Failures: Integer;

procedure Check(const AName: string; const AOk: Boolean);
begin
  if AOk then WriteLn('ok    ', AName) else begin WriteLn('FAIL  ', AName); Inc(Failures); end;
end;

begin
  Check('the document is read', ReadCapaJson(Doc, LRules, LVersion));
  Check('version', LVersion = '9.0.0');
  Check('the library rule is left out', Length(LRules) = 3);
  Check('name of the first rule', (Length(LRules) > 0) and (LRules[0].Name = 'inject DLL'));
  Check('ATT&CK id and technique', (Length(LRules) > 0) and (Length(LRules[0].Attack) = 1) and (LRules[0].Attack[0] = 'T1055.001 Process Injection'));
  Check('MBC id', (Length(LRules) > 0) and (Length(LRules[0].Mbc) = 1) and (Pos('E1055', LRules[0].Mbc[0]) = 1));
  Check('category injection', CapaCategory('host-interaction/process/inject') = 'injection');
  Check('category anti-analysis', CapaCategory('anti-analysis/anti-vm/vm-detection') = 'anti-analysis');
  Check('category network', CapaCategory('communication/http/client') = 'network');
  Check('compiler says nothing', CapaCategory('compiler/msvc') = '');
  Check('no JSON', not ReadCapaJson('not json', LRules, LVersion));
  Check('JSON of something else', not ReadCapaJson('{"a":1}', LRules, LVersion));
  WriteLn(Failures, ' failed');
  if Failures > 0 then Halt(1);
end.
