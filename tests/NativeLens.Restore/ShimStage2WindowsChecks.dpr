program ShimStage2WindowsChecks;

{$APPTYPE CONSOLE}
{$B-}

uses System.SysUtils, System.Classes, System.IOUtils, System.JSON,
  NativeLens.Restore, NativeLens.Restore.Pe, NativeLens.Restore.Shim;

procedure Check(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

var Session: TRestoreSession; Pe: TRestorePe; Step: TRestoreStep; Preview: TJSONObject;
    Source, Runtime, RulesFile, Folder, PlanFile, OriginalHash, StagedHash, Groups, Reason: string;
    Rules: TBytes; I, Descriptor: Integer; Blocked: Boolean;
begin
  try
    Check(ParamCount = 4, 'Usage: ShimStage2WindowsChecks OWN_TEST.exe NativeLensShim.dll rules.json NEW_OUTPUT_FOLDER');
    Source := ParamStr(1);
    Runtime := ParamStr(2);
    RulesFile := ParamStr(3);
    Folder := ParamStr(4);
    PlanFile := Folder + '.nlrestore.json';
    Rules := ReadRestoreFile(RulesFile,ShimMaxRulesBytes);
    Check(not FileExists(PlanFile) and not DirectoryExists(Folder),'Use a new test plan and output folder');
    Session := TRestoreSession.Create;
    try
      Session.Open(Source,'');
      OriginalHash := Session.SourceHash;
      Pe := TRestorePe.Create(Session.WorkingImage);
      try
        // the whole program: every import covered by an active rule is redirected on its own
        Descriptor := -1;
        Check(Length(ShimCandidates(Pe)) > 0,'Test fixture imports no function the shim can take over; do not skip the test');
      finally Pe.Free; end;
      Step := Session.MakeShimStep(Descriptor,Runtime,TEncoding.UTF8.GetString(Rules));
      Preview := Session.PreviewStep(Step);
      try Check(Preview.GetValue('shimAnalysis') is TJSONObject,'Missing shim preview analysis'); finally Preview.Free; end;
      Session.StageStep(Step);
      Check(Session.HasShim,'Shim step is not staged');
      Check(Session.WorkingHash <> OriginalHash,'PE was not changed');
      StagedHash := Session.WorkingHash;
      Blocked := False;
      try Session.MakeShimStep(Descriptor,Runtime,TEncoding.UTF8.GetString(Rules));
      except on E: ERestore do Blocked := True; end;
      Check(Blocked,'A duplicate shim import was accepted');
      Blocked := False;
      try Session.SaveImage(Folder + '.unsafe.exe');
      except on E: ERestore do Blocked := True; end;
      Check(Blocked and not FileExists(Folder + '.unsafe.exe'),'Plain image export bypassed package safety');
      Session.Undo;
      Check(not Session.HasShim and (Session.WorkingHash = OriginalHash),'Undo did not restore original bytes');
      Session.StageStep(Step);
      Check(Session.WorkingHash = StagedHash,'Redo by re-staging differs');
      Session.SavePlan(PlanFile);
      Session.Reset;
      Check(not Session.HasShim and (Session.WorkingHash = OriginalHash),'Reset failed');
      Session.LoadPlan(PlanFile);
      Check(Session.HasShim and (Session.WorkingHash = StagedHash),'Saved plan replay failed');
      Session.ExportShimPackage(Folder);
      Check(FileExists(TPath.Combine(Folder,ExtractFileName(Source))),'Package missing modified PE');
      Check(FileExists(TPath.Combine(Folder,'Original\' + ExtractFileName(Source))),'Package missing original PE');
      Check(FileExists(TPath.Combine(Folder,ShimRuntimeName)),'Package missing shim DLL');
      Check(FileExists(TPath.Combine(Folder,ShimRulesName)),'Package missing shim JSON');
      Check(FileExists(TPath.Combine(Folder,'shim-package-manifest.json')),'Package missing manifest');
      Check(RestoreHash(ReadRestoreFile(Source)) = OriginalHash,'Source file modified');
      Check(RestoreHash(ReadRestoreFile(TPath.Combine(Folder,ExtractFileName(Source)))) = StagedHash,'Packaged PE differs');
      Check(RestoreHash(ReadRestoreFile(TPath.Combine(Folder,ShimRuntimeName))) = Step.CandidateHash,'Packaged DLL differs');
      Check(RestoreHash(ReadRestoreFile(TPath.Combine(Folder,ShimRulesName))) = RestoreHash(Rules),'Packaged rules differ');
      Writeln('PASS: preview, stage, undo, replay, plan persistence, complete package, hashes, unchanged source');
      Writeln('NOT TESTED: launching the application or exercising its WinAPI calls');
    finally Session.Free; end;
  except
    on E: Exception do
    begin
      Writeln('FAIL: ' + E.ClassName + ': ' + E.Message);
      ExitCode := 1;
    end;
  end;
end.
