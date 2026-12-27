// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.ExtendedTests;

interface

procedure RunExtendedTests(const AFolder: string);

implementation

uses System.SysUtils, System.Classes, System.JSON, System.IOUtils,
  Winapi.Windows, NativeLens.Restore, NativeLens.Restore.Pe, NativeLens.Restore.Layout,
  NativeLens.Restore.Abi, NativeLens.Restore.Edits, NativeLens.Restore.Resources,
  NativeLens.Restore.Dialogs, NativeLens.Restore.Environment, NativeLens.Restore.Runtime;

procedure Check(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Reject(const AName: string; const AAction: TProc);
begin
  try AAction(); except on E: Exception do begin Writeln('Expected rejection: ', AName, ': ', E.Message); Exit; end; end;
  raise Exception.Create('Expected rejection: ' + AName);
end;

procedure RunExtendedTests(const AFolder: string);
var
  S: TRestoreSession;
  Step, Stale: TRestoreStep;
  Rows: TArray<TRestoreResource>;
  Steps: TArray<TRestoreStep>;
  Strings, Decoded: TArray<string>;
  Evidence: TRestoreRuntimeEvidence;
  AbiA, AbiB: TRestoreAbiContract;
  Shim: TRestoreShimSource;
  Forward: TRestoreForward;
  Edit: TRestoreDialogEdit;
  Dialog: TRestoreDialog;
  Hints: TArray<TRestoreEnvironmentHint>;
  B, Candidate, OldCandidate: TBytes;
  Pe: TRestorePe;
  O: TJSONObject;
  A: TJSONArray;
  Folder, Hash, Working, Path, Plan, Output, Name, Unexpected: string;
  I: Integer;
  Hint: TRestoreEnvironmentHint;
  Found: Boolean;

  function FileOf(const AName: string): string;
  begin Result := TPath.Combine(Folder, AName); end;

begin
  Folder := TPath.Combine(AFolder, 'extended');
  S := TRestoreSession.Create;
  try
    S.Open(FileOf('path.exe'), '');
    Hash := S.SourceHash;
    Hints := S.EnvironmentRows;
    Found := False;
    for Hint in Hints do if (Hint.Kind = 'file-path') and (Hint.Offset = $560) then Found := True;
    Check(Found, 'Static path hint');
    Step := S.MakePathStep($560, False, 'C:\Legacy\Data\settings.ini', 'D:\Data\settings.ini');
    Stale := Step;
    O := S.PreviewStep(Step);
    try Check(O.GetValue('afterSha256').Value <> Hash, 'Path preview'); finally O.Free; end;
    Check(S.WorkingHash = Hash, 'Preview is read-only');
    S.StageStep(Step);
    B := S.WorkingImage;
    Check(TEncoding.ASCII.GetString(B, $560, Length('D:\Data\settings.ini')) = 'D:\Data\settings.ini', 'ASCII path');
    Reject('stale preview', procedure begin S.StageStep(Stale); end);
    Reject('longer path', procedure begin S.StageStep(S.MakePathStep($560, False, 'D:\Data\settings.ini', 'D:\An\Overly\Long\Replacement\Path\settings.ini')); end);
    S.Undo;
    Check(S.WorkingHash = Hash, 'Path undo');
    S.StageStep(S.MakePathStep($5a0, True, 'C:\Legacy\Data\prefs.ini', 'D:\Data\prefs.ini'));
    Check(S.WorkingHash <> Hash, 'UTF-16 path');
    S.Reset;
    S.StageReplacement(0, 'facade.dll');
    Check(S.Imports[0].Dll = 'facade.dll', 'Verified local forwarder chain');
    S.Undo;
    Reject('forwarder cycle', procedure begin S.StageReplacement(0, 'cycle.dll'); end);
    S.StageStep(S.MakeSymbolStep(0, 0, '#9'));
    Check(S.Imports[0].Functions[0] = '#9', 'Symbol-only edit');
    S.Undo;
    S.StageReplacement(0, 'target.dll');
    Path := FileOf('target.dll');
    OldCandidate := ReadRestoreFile(Path);
    Candidate := Copy(OldCandidate);
    Candidate[$700] := Candidate[$700] xor 1;
    TFile.WriteAllBytes(Path, Candidate);
    Unexpected := FileOf('unexpected.exe');
    try Reject('candidate bytes changed', procedure begin S.SaveImage(Unexpected); end);
    finally TFile.WriteAllBytes(Path, OldCandidate); end;
    S.Reset;
    for Name in TArray<string>.Create('redirect64.exe', 'redirect32.exe') do
    begin
      S.Open(FileOf(Name), '');
      Hash := S.WorkingHash;
      Check(S.InspectCall(0, 0, $2000).IatRva = $12a0, 'Old IAT target');
      if Name = 'redirect64.exe' then Path := 'target.dll' else Path := 'target32.dll';
      Step := S.MakeRedirectStep(0, 0, Path, 'CompatFn', [$2000]);
      Reject('wrong call site', procedure begin S.StageStep(S.MakeRedirectStep(0, 0, Path, 'CompatFn', [$2001])); end);
      S.StageStep(Step);
      Check(Length(S.Imports) = 2, 'One added import');
      Check(S.InspectCall(1, 0, $2000).IatRva <> $12a0, 'New IAT target');
      Check(S.InspectCall(0, 0, $2008).IatRva = $12a0, 'Unselected call preserved');
      S.Undo;
      Check(S.WorkingHash = Hash, 'Redirect undo');
    end;
    S.Open(FileOf('resources.exe'), '');
    Rows := S.ResourceRows;
    Check(Length(Rows) = 2, 'Resource tree');
    Dialog := DecodeRestoreDialog(Rows[ResourceIndex(Rows, '#5', '#101', 1033)].Data);
    Check(not Dialog.Extended and (Dialog.Caption = 'Legacy dialog') and (Dialog.Items[0].Text = 'OK'), 'Standard dialog');
    Dialog := DecodeRestoreDialog(ReadRestoreFile(FileOf('dialogex.bin')));
    Check(Dialog.Extended and (Dialog.Items[0].Id = 100), 'Extended dialog');
    Edit := Default(TRestoreDialogEdit);
    Edit.Index := 0;
    Edit.ChangeText := True;
    Edit.Text := 'A longer button label';
    Edit.ChangeBounds := True;
    Edit.Bounds := Dialog.Items[0].Bounds;
    Edit.Bounds.CX := 100;
    Dialog := DecodeRestoreDialog(RewriteRestoreDialog(ReadRestoreFile(FileOf('dialogex.bin')), Edit));
    Check((Dialog.Items[0].Text = Edit.Text) and (Dialog.Items[0].Bounds.CX = 100), 'Extended dialog rewrite');
    Step := S.MakeDialogStep('#101', 1033, Edit);
    S.StageStep(Step);
    Rows := S.ResourceRows;
    Dialog := DecodeRestoreDialog(Rows[ResourceIndex(Rows, '#5', '#101', 1033)].Data);
    Check(Dialog.Items[0].Text = Edit.Text, 'Dialog staged in PE');
    Steps := S.Steps;
    Steps[0].Data[0] := Steps[0].Data[0] xor 1;
    Check(RestoreHash(S.Steps[0].Data) = S.Steps[0].NewName, 'Defensive copy of step payload');
    S.StageStep(S.MakeResourceStep('#24', '#1', 1033, 65001,
      NewCompatibilityManifest('NativeLens.Fixture', 'system', True, True, [])));
    Rows := S.ResourceRows;
    Check(Length(Rows) = 3, 'Manifest added without losing dialogs');
    O := ManifestDetails(Rows[ResourceIndex(Rows, '#24', '#1', 1033)].Data);
    try Check(O.GetValue('xml').Value.Contains('dpiAware'), 'Manifest DPI'); finally O.Free; end;
    Reject('DTD manifest', procedure begin ManifestBytes('<!DOCTYPE assembly [<!ENTITY x "a">]><assembly xmlns="urn:schemas-microsoft-com:asm.v1">&x;</assembly>'); end);
    Plan := FileOf('extended-plan.json');
    Output := FileOf('extended-restored.exe');
    Working := S.WorkingHash;
    S.SavePlan(Plan);
    S.SaveImage(Output);
    S.Reset;
    S.LoadPlan(Plan);
    Check(S.WorkingHash = Working, 'Resource plan replay');
    Check(RestoreHash(ReadRestoreFile(Output)) = Working, 'Resource output');
    SetLength(Strings, 16);
    Strings[0] := 'Hello';
    Strings[15] := 'Welt';
    Decoded := DecodeStringTable(EncodeStringTable(Strings));
    Check(Decoded[15] = 'Welt', 'String table round trip');
    AbiA := Default(TRestoreAbiContract);
    AbiA.Machine := $8664;
    AbiB := AbiA;
    Check(CompareAbiContracts(AbiA, AbiB).Status = 'unknown', 'Unknown ABI');
    AbiB.Machine := $014c;
    Check(CompareAbiContracts(AbiA, AbiB).Status = 'mismatch', 'Machine ABI mismatch');
    Forward := Default(TRestoreForward);
    Forward.ExportName := 'CompatFn';
    Forward.TargetName := 'CompatFn';
    Shim := BuildForwarderSource('replacement.dll', 'target.dll', $8664, OldCandidate, [Forward]);
    Check(Shim.DefText.Contains('CompatFn=target.CompatFn'), 'Forwarder source');
    Reject('missing forwarder export', procedure begin Forward.TargetName := 'Absent'; BuildForwarderSource('replacement.dll', 'target.dll', $8664, OldCandidate, [Forward]); end);
    Evidence := ReadProcMonCsv(FileOf('procmon.csv'), 'path.exe', 42);
    Check((Evidence.TotalRead = 5) and (Evidence.TotalMatching = 3) and (Length(Evidence.Events) = 2), 'ProcMon filter');
    Check(Evidence.Events[0].Path.Contains('Data, Inc'), 'Quoted CSV');
    Check(Evidence.Events[1].Category = 'access', 'Access failure');
    Reject('registry root', procedure begin ProbeRegistry('INVALID', 'Software', True); end);
    O := SnapshotModules(GetCurrentProcessId, ParamStr(0));
    try Check(TJSONArray(O.GetValue('modules')).Count > 0, 'Self module snapshot'); finally O.Free; end;
    S.Analyze;
    A := S.SuggestionsJson;
    try Check(A.Count > 0, 'Suggestions'); finally A.Free; end;
    Writeln('PASS: Extended Restore tests');
  finally S.Free; end;
end;

end.
