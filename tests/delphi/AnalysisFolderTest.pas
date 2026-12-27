// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program AnalysisFolderTest;
{$MODE DELPHIUNICODE}
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform -Fu../../src/pe AnalysisFolderTest.pas      Run: AnalysisFolderTest <analysis folder>
uses SysUtils, NativeLens.AnalysisFolder;
var
  Items: TArray<TAnalysisItem>;
  Cats: TArray<TAnalysisCategory>;
  V: TAiVerdict;
  I, Fail: Integer;
  Names: TArray<string>;
  Prog, Args: string;

procedure Check(ACond: Boolean; const AText: string);
begin
  if not ACond then
  begin
    WriteLn('FAIL: ', AText);
    Inc(Fail);
  end;
end;

procedure Cls(const ARel, ACat, ASub: string; AProg: Boolean);
var
  C, S: string;
  P: Boolean;
begin
  ClassifyAnalysisFile(ARel, C, S, P);
  Check((C = ACat) and (S = ASub) and (P = AProg), 'classify ' + ARel + ' -> ' + C + '/' + S + '/' + BoolToStr(P, True));
end;

begin
  Fail := 0;
  Cls('sample.bin.report.md', 'Report', 'sample.bin', False);
  Cls('sample.bin.json', 'PE JSON', 'sample.bin', False);
  Cls('sample.bin.ioc.misp.json', 'Indicators', 'sample.bin', False);
  Cls('sample.bin.unpack.txt', 'Embedded files', 'sample.bin', False);
  Cls('sample.bin.unpacked\part1_abcd1234.bin', 'Extracted programs', 'sample.bin', True);
  Cls('sample.bin.ai\AI-REPORT.md', 'AI bundle', 'sample.bin', False);
  Cls('sample.bin.ai\routines-01.pas', 'Pascal reading', 'sample.bin', False);
  Cls('AIAnalysis.md', 'AI analysis', '', False);
  Cls('auto-summary.json', 'Summary', '', False);
  V := ParseAiVerdict('**VERDICT:** Suspicious' + #10 + 'CONFIDENCE: medium' + #10 + '- FAMILY: crtdll loader' + #10 + 'SUMMARY: packed loader, no payload seen' + #10 + '## x');
  Check(V.Present and (V.Verdict = 'SUSPICIOUS') and (V.Confidence = 'MEDIUM') and (V.Family = 'crtdll loader') and (V.Summary = 'packed loader, no payload seen'), 'verdict parse');
  V := ParseAiVerdict('nothing here');
  Check(not V.Present, 'no verdict');
  AgentCommand(akClaude, 'c:\x', 'a.bin', '', Prog, Args);
  Check((Prog = 'cmd.exe') and (Pos('/k claude "', Args) = 1) and (Pos('AIAnalysis.md', Args) > 0), 'claude command');
  AgentCommand(akLocal, 'c:\x', 'a.bin', 'aider --yes', Prog, Args);
  Check(Pos('/k aider --yes "', Args) = 1, 'local command');
  if ParamCount >= 1 then
  begin
    Items := ScanAnalysisFolder(ParamStr(1));
    Cats := SummarizeAnalysis(Items);
    WriteLn(Length(Items), ' files, main subject ', MainSubject(Items));
    for I := 0 to High(Cats) do
      WriteLn('  ', Cats[I].Name, ': ', Cats[I].Count, ' files, ', Cats[I].Bytes, ' bytes');
    Names := WriteAgentFiles(ParamStr(1), MainSubject(Items), False);
    WriteLn('agent files: ', Length(Names));
    Items := ScanAnalysisFolder(ParamStr(1));
    for I := 0 to High(Items) do
      if Pos('.claude', Items[I].Rel) > 0 then Check(False, 'skill folder in scan: ' + Items[I].Rel);
  end;
  if Fail = 0 then WriteLn('all passed') else Halt(1);
end.
