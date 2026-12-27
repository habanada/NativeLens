program ShimStage4WindowsChecks;

{$APPTYPE CONSOLE}
{$B-}

uses System.SysUtils, System.Classes, System.IOUtils, System.JSON,
  NativeLens.Restore, NativeLens.Restore.Pe, NativeLens.Restore.Shim,
  NativeLens.Restore.ShimProfiles;

procedure Check(AOK: Boolean; const AText: string);
begin
  if not AOK then raise Exception.Create(AText);
end;

function Compatible(const AProfile: string; const AImage: TBytes; const AName: string): Boolean;
var O: TJSONObject;
begin
  O := ShimProfileValidate(AProfile,AImage,AName);
  try Result := SameText(O.GetValue('compatible').Value,'true'); finally O.Free; end;
end;

procedure Run;
var S: TRestoreSession; Pe: TRestorePe; Img, Wrong: TBytes; Descriptor, I: Integer;
    Source, Runtime, RulesFile, Folder, Rules, Profile, Duplicate, Updated, PlanFile, G, Reason: string;
    Step: TRestoreStep; O: TJSONObject; Failed: Boolean;
begin
  Check(ParamCount = 4,'Usage: ShimStage4WindowsChecks OWN_TEST.exe NativeLensShim.dll rules.json NEW_OUTPUT_FOLDER');
  Source := ParamStr(1); Runtime := ParamStr(2); RulesFile := ParamStr(3); Folder := ParamStr(4);
  PlanFile := Folder + '.nlrestore.json';
  Check(not DirectoryExists(Folder) and not FileExists(PlanFile),'Output paths must not exist');
  Img := ReadRestoreFile(Source);
  Rules := TEncoding.UTF8.GetString(ReadRestoreFile(RulesFile,ShimMaxRulesBytes));
  Profile := ShimProfileCreate(Img,ExtractFileName(Source),'stage4.owned','Owned harmless test fixture',Rules);
  Check(Compatible(Profile,Img,ExtractFileName(Source)),'Created profile does not match');
  Check(not Compatible(Profile,Img,'another-name.exe'),'Different file name accepted');
  SetLength(Wrong,Length(Img));
  Move(Img[0],Wrong[0],Length(Img));
  Wrong[High(Wrong)] := Wrong[High(Wrong)] xor $01;
  Check(not Compatible(Profile,Wrong,ExtractFileName(Source)),'Different original SHA-256 accepted');
  Failed := False;
  try ShimProfileRules(Profile,Wrong,ExtractFileName(Source)); except on E: ERestore do Failed := True; end;
  Check(Failed,'Rules extracted for mismatched image');
  Duplicate := ShimProfileDuplicate(Profile,'stage4.owned.copy');
  Check(Compatible(Duplicate,Img,ExtractFileName(Source)),'Duplicated profile incompatible');
  O := ShimProfileDiff(Profile,Duplicate);
  try Check(SameText(O.GetValue('different').Value,'true'),'Duplicate profile diff empty'); finally O.Free; end;
  Updated := ShimProfileUpdate(Profile,'stage4.owned','Revised description',Rules);
  O := TJSONObject(TJSONObject.ParseJSONValue(Updated));
  try Check(O.GetValue('version').Value = '2','Modified profile version not incremented'); finally O.Free; end;
  Check(ShimProfileUpdate(Updated,'stage4.owned','Revised description',Rules) = Updated,
    'Unchanged profile must not be re-versioned');
  Failed := False;
  try ShimProfileDuplicate(Profile,'stage4.owned'); except on E: ERestore do Failed := True; end;
  Check(Failed,'Duplicate with identical profile ID accepted');
  Check(Compatible(Profile,Img,ExtractFileName(Source)),'Valid profile became incompatible');
  ShimProfileRequireRuntime(Profile,Runtime);
  Profile := ShimProfileBindRuntime(Profile,Runtime);
  Check(Compatible(Profile,Img,ExtractFileName(Source)),'Runtime-bound profile incompatible');
  S := TRestoreSession.Create;
  try
    S.Open(Source,'');
    Pe := TRestorePe.Create(Img);
    try
      Descriptor := -1;
      Check(Length(ShimCandidates(Pe)) > 0,'No import the shim can take over in owned fixture');
    finally Pe.Free; end;
    Step := S.MakeShimStep(Descriptor,Runtime,ShimProfileRules(Profile,Img,ExtractFileName(Source)));
    O := S.PreviewStep(Step);
    try Check(O.GetValue('shimAnalysis') is TJSONObject,'Missing shim preview'); finally O.Free; end;
    S.StageStep(Step);
    Check(S.HasShim,'Shim stage not retained');
    S.SavePlan(PlanFile);
    S.ExportShimPackage(Folder,Profile);
    Check(FileExists(TPath.Combine(Folder,ShimProfileFileName)),'Profile missing in deployment');
    Check(FileExists(TPath.Combine(Folder,'Original\' + ExtractFileName(Source))),'Rollback original missing');
    O := TJSONObject.ParseJSONValue(TEncoding.UTF8.GetString(ReadRestoreFile(TPath.Combine(Folder,'shim-package-manifest.json')))) as TJSONObject;
    try Check(O.GetValue('profileSha256').Value = RestoreHash(TEncoding.UTF8.GetBytes(Profile)),
      'Profile hash mismatch in deployment manifest'); finally O.Free; end;
    S.Undo;
    Check(not S.HasShim and SameText(S.WorkingHash,S.SourceHash),'Undo not restored');
    S.LoadPlan(PlanFile);
    Check(S.HasShim,'Plan replay lost shim');
    O := S.ShimDiagnosticsJsonFiltered('','','error',25);
    try Check(O.GetValue('count') <> nil,'Filtered diagnostics missing count'); finally O.Free; end;
    Failed := False;
    try
      O := S.ShimDiagnosticsJsonFiltered('','','unknown',25);
      O.Free;
    except on E: ERestore do Failed := True; end;
    Check(Failed,'Invalid diagnostics filter accepted');
  finally S.Free; end;
  Writeln('PASS: profile match/hash/imports, version, duplicate, diff, runtime ABI, preview, stage, plan, export, undo, diagnostics');
  Writeln('NOT TESTED: target application execution or unrestricted legacy application compatibility');
end;

begin
  try Run; except on E: Exception do begin Writeln('FAIL: ' + E.ClassName + ': ' + E.Message); ExitCode := 1; end; end;
end.
