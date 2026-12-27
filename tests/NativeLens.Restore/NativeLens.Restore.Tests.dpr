// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensRestoreTests;
{$APPTYPE CONSOLE}
uses
  System.SysUtils, System.Classes, System.IOUtils,
  NativeLens.Restore.Pe, NativeLens.Restore, NativeLens.Restore.ExtendedTests;

procedure Check(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure ExpectFailure(const AName: string; const AAction: TProc);
begin
  try
    AAction();
  except
    on E: Exception do begin Writeln('Expected rejection: ', AName, ': ', E.Message); Exit; end;
  end;
  raise Exception.Create('Expected failure: ' + AName);
end;

procedure RunTests(const AFolder: string);
var
  S: TRestoreSession;
  LOriginal, LPlan, LOutput, LHash, LStaged: string;
  LFinding: TRestoreFinding;
  LMissing, LChild: Boolean;
  LPe: TRestorePe;
  LCandidates: TArray<TRestoreCandidate>;
  LCandidate: TRestoreCandidate;
begin
  LOriginal := TPath.Combine(AFolder, 'legacy.exe');
  LPlan := TPath.Combine(AFolder, 'test-plan.json');
  LOutput := TPath.Combine(AFolder, 'test-restored.exe');
  Check(not FileExists(LPlan) and not FileExists(LOutput), 'Use a fresh fixture folder');
  S := TRestoreSession.Create;
  try
    S.Open(LOriginal, '');
    LHash := S.SourceHash;
    Check((S.Machine = 'x64') and (Length(S.Imports) = 1), 'Root image');
    Check(Length(S.Imports[0].Functions) = 2, 'Name and ordinal imports');
    S.Analyze;
    LMissing := False;
    for LFinding in S.Findings do
      if (LFinding.Dll = 'old.dll') and (LFinding.Status = 'Not found') then LMissing := True;
    Check(LMissing, 'Missing dependency');
    LCandidates := S.Candidates(0);
    Check(Length(LCandidates) = 7, 'Candidates: every DLL of the program folder');
    Check(LCandidates[0].Usable and LCandidates[1].Usable and not LCandidates[2].Usable, 'Candidates: the usable ones first');
    for LCandidate in LCandidates do
      if (LCandidate.Name = 'new.dll') or (LCandidate.Name = 'legacy_compatibility.dll') then
        Check(LCandidate.Usable and (LCandidate.Status = 'Exports present'), 'Candidate usable: ' + LCandidate.Name)
      else if (LCandidate.Name = 'wrong.dll') or (LCandidate.Name = 'new32.dll') then
        Check(not LCandidate.Usable and (LCandidate.Status = 'Image mismatch'), 'Candidate machine: ' + LCandidate.Name)
      else if LCandidate.Name = 'missing.dll' then
        Check(not LCandidate.Usable and (LCandidate.Status = 'Missing exports') and (LCandidate.Missing = 1), 'Candidate missing export')
      else if LCandidate.Name = 'forward.dll' then
        Check(not LCandidate.Usable and (LCandidate.Status = 'Forwarded exports'), 'Candidate forwarded export')
      else if LCandidate.Name = 'hole.dll' then
        Check(not LCandidate.Usable, 'Candidate ordinal hole')
      else
        Check(False, 'Unexpected candidate: ' + LCandidate.Name);
    ExpectFailure('candidates of a bad descriptor', procedure begin S.Candidates(5); end);
    ExpectFailure('wrong machine', procedure begin S.StageReplacement(0, 'wrong.dll'); end);
    ExpectFailure('missing name', procedure begin S.StageReplacement(0, 'missing.dll'); end);
    ExpectFailure('forwarded name', procedure begin S.StageReplacement(0, 'forward.dll'); end);
    ExpectFailure('ordinal hole', procedure begin S.StageReplacement(0, 'hole.dll'); end);
    ExpectFailure('path', procedure begin S.StageReplacement(0, '..\new.dll'); end);
    Check((S.WorkingHash = LHash) and (Length(S.Steps) = 0), 'Failed edits do not mutate session');
    S.StageReplacement(0, 'new.dll');
    S.Analyze;
    LChild := False;
    for LFinding in S.Findings do
      if (LFinding.Dll = 'child.dll') and (LFinding.Depth > 0) then LChild := True;
    Check(LChild, 'Transitive dependency');
    S.Undo;
    Check(S.WorkingHash = LHash, 'Undo restores exact original');
    S.StageReplacement(0, 'legacy_compatibility.dll');
    LStaged := S.WorkingHash;
    S.SavePlan(LPlan);
    S.SaveImage(LOutput);
    Check(RestoreHash(ReadRestoreFile(LOriginal)) = LHash, 'Original unchanged');
    Check(RestoreHash(ReadRestoreFile(LOutput)) = LStaged, 'Saved bytes match staged image');
    LPe := TRestorePe.Create(ReadRestoreFile(LOutput));
    try
      Check(LPe.Imports[0].Dll = 'legacy_compatibility.dll', 'Long replacement name');
      Check(Length(LPe.Imports[0].Functions) = 2, 'Symbols retained');
    finally LPe.Free; end;
    ExpectFailure('overwrite', procedure begin S.SaveImage(LOutput); end);
    ExpectFailure('original overwrite', procedure begin S.SaveImage(LOriginal); end);
    S.Reset;
    S.LoadPlan(LPlan);
    Check(S.WorkingHash = LStaged, 'Plan replay');
    ExpectFailure('truncated PE', procedure begin S.Open(TPath.Combine(AFolder, 'truncated.exe'), ''); end);
    ExpectFailure('unterminated imports', procedure begin S.Open(TPath.Combine(AFolder, 'badimports.exe'), ''); end);
    Check(S.WorkingHash = LStaged, 'Failed open retains image');
    S.Open(TPath.Combine(AFolder, 'legacy32.exe'), '');
    Check(S.Machine = 'x86', 'PE32 support');
    ExpectFailure('different source hash', procedure begin S.LoadPlan(LPlan); end);
    S.StageReplacement(0, 'new32.dll');
    Writeln('PASS: Restore core fixtures');
  finally S.Free; end;
end;

begin
  try
    if ParamCount <> 1 then raise Exception.Create('Usage: NativeLens.Restore.Tests <fresh fixture folder>');
    RunTests(ExpandFileName(ParamStr(1)));
    if DirectoryExists(TPath.Combine(ExpandFileName(ParamStr(1)), 'extended')) then
      RunExtendedTests(ExpandFileName(ParamStr(1)))
    else Writeln('SKIP: extended fixtures absent; run make_extended_fixtures.py');
  except
    on E: Exception do begin Writeln('FAIL: ', E.Message); System.ExitCode := 1; end;
  end;
end.
