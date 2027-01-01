// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensAuto;

// Headless analysis without clicks: NativeLens.Auto <file|folder>... [--out <folder>] [--flow <file>] [--recurse] [--verbose]
// For each file the kind is found (Delphi, .NET, C/C++, packed ...) and the steps of a flow run: by default the PE report and the analysis that fits the kind.
// Files are only read, nothing is run.

{$APPTYPE CONSOLE}

{$R 'NativeLens.Auto.res'}

uses
  System.SysUtils,
  NativeLens.Config,
  System.Classes,
  System.IOUtils,
  System.JSON,
  System.Generics.Collections,
  System.Generics.Defaults,
  Winapi.Windows,
  NativeLens.Log in '..\..\src\NativeLens.Log.pas',
  NativeLens.Flow in '..\..\src\NativeLens.Flow.pas',
  NativeLens.PeTree in '..\..\src\pe\NativeLens.PeTree.pas',
  NativeLens.PeSectionNames in '..\..\src\pe\NativeLens.PeSectionNames.pas',
  NativeLens.PeKind in '..\..\src\pe\NativeLens.PeKind.pas',
  NativeLens.PeKindDeep in '..\..\src\pe\NativeLens.PeKindDeep.pas',
  NativeLens.AutoIt in '..\..\src\NativeLens.AutoIt.pas',
  NativeLens.Matlab in '..\..\src\NativeLens.Matlab.pas',
  NativeLens.RustInfo in '..\..\src\NativeLens.RustInfo.pas',
  NativeLens.YaraScan in '..\..\src\NativeLens.YaraScan.pas',
  NativeLens.Inflate in '..\..\src\transform\NativeLens.Inflate.pas',
  NativeLens.Transform in '..\..\src\transform\NativeLens.Transform.pas',
  NativeLens.TransformCrypto in '..\..\src\transform\NativeLens.TransformCrypto.pas',
  NativeLens.Sosemanuk in '..\..\src\transform\NativeLens.Sosemanuk.pas',
  NativeLens.Blowfish in '..\..\src\transform\NativeLens.Blowfish.pas',
  NativeLens.TransformPack in '..\..\src\transform\NativeLens.TransformPack.pas',
  NativeLens.HexStats in '..\..\src\NativeLens.HexStats.pas',
  NativeLens.HexStruct in '..\..\src\NativeLens.HexStruct.pas',
  NativeLens.HexHash in '..\..\src\NativeLens.HexHash.pas',
  NativeLens.HexTlsh in '..\..\src\NativeLens.HexTlsh.pas',
  NativeLens.HexSteps in '..\..\src\NativeLens.HexSteps.pas',
  NativeLens.HexRegions in '..\..\src\NativeLens.HexRegions.pas',
  NativeLens.Components in '..\..\src\NativeLens.Components.pas',
  NativeLens.Auto in '..\..\src\NativeLens.Auto.pas';

const
  ExitOk = 0;
  ExitFailed = 1;
  ExitUsage = 2;

var
  GInputs: TArray<string>;
  GOut, GFlowFile: string;
  GRecurse, GVerbose, GQuiet, GPrintFlow, GExtractEmbedded, GComponents, GNoHint: Boolean;

procedure Say(const AText: string);
var
  LBytes: TBytes;
  LWritten: Cardinal;
begin
  if GQuiet then
    Exit;
  LBytes := TEncoding.UTF8.GetBytes(AText + sLineBreak);
  WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), LBytes[0], Length(LBytes), LWritten, nil);
end;

// the lines in yellow when the output is a console (a redirected output gets plain text)
procedure SayYellow(const AText: string);
var
  LHandle: THandle;
  LInfo: TConsoleScreenBufferInfo;
begin
  LHandle := GetStdHandle(STD_OUTPUT_HANDLE);
  if (not GQuiet) and GetConsoleScreenBufferInfo(LHandle, LInfo) then
  begin
    SetConsoleTextAttribute(LHandle, FOREGROUND_RED or FOREGROUND_GREEN or FOREGROUND_INTENSITY);
    try
      Say(AText);
    finally
      SetConsoleTextAttribute(LHandle, LInfo.wAttributes);
    end;
  end
  else
    Say(AText);
end;

// the optional parts that are missing, with the pages to get them from and the places to put them
procedure SayMissingComponents(const AAll: Boolean);
var
  LLines: TArray<string>;
  LLine: string;
begin
  LLines := ComponentLines(not AAll);
  if Length(LLines) = 0 then
  begin
    if AAll then
      Say('No optional parts are missing.');
    Exit;
  end;
  if AAll then
    Say('Optional parts of other projects ([x] found, [ ] missing):')
  else
    SayYellow('Optional parts that were not found (the run works without them, but some results are missing; --no-hint hides this, --components lists all):');
  for LLine in LLines do
    if AAll then
      Say(LLine)
    else
      SayYellow(LLine);
end;

procedure PrintUsage;
begin
  Say('NativeLens.Auto <file|folder>... [--out <folder>] [--flow <file>] [--recurse] [--verbose] [--quiet] [--print-flow]');
  Say('  file|folder  files to analyse; a folder gives all files in it (with --recurse also the sub folders)');
  Say('  --out        the folder for the results (default: nativelens-out in the current folder); a folder keeps its structure');
  Say('  --flow       a flow file with the steps (default: the PE report, then the analysis that fits the kind of the file; see --print-flow)');
  Say('  --verbose    also write the details to NativeLens.log');
  Say('  --quiet      no output, only the exit code (0 all ok, 1 a step failed, 2 wrong call)');
  Say('  --extract-embedded  write the PE files that lie inside a file (as .bin in <name>.embedded) the programs of an NSIS installer (in <name>.nsis; 7z.exe if it must) and the stub, the payload and the programs of other installers and self-extractors (in <name>.installer) and run the flow on each of them (two levels deep); nothing is run');
  Say('  --capa       run capa (off without this or --capa-always; capa.mode in settings.json) on files up to 8 MB (capa.maxMb)');
  Say('  --capa-always  run capa on every file, however large');
  Say('  --emu-inprocess  without NativeLens.EmuWorker.exe, interpret the loaders of packed files inside this program (off by default: then they are not unpacked)');
  Say('  --emu-engine basic|advanced|auto  which interpreter carries out the loaders of packed files: the basic one, the advanced one (more instructions, audit log) or auto (default): basic first, advanced as the second way and its diagnosis in the note');
  Say('  --pe-limit <name>=<number>  a limit of the PE parsers (repeatable; also the entry scan.peLimits of settings.json): ' + PeTreeLimitNames + '. A limit that is reached is told in the report.');
  Say('  --components list the optional parts of other projects (Detect It Easy, Capstone, SIG.txt, knowledge base ...) with what was found, where to get the missing ones and where to put them');
  Say('  --no-hint    do not list the missing optional parts at the start of a run');
  Say('  --print-flow the default flow as text; write it to a file to change it');
  Say('Steps of a flow:  kind | pe-json [file] | pe-report html|md [file] | delphi [file] | net [file]   (with "if delphi:" "if not dotnet:" in front)');
end;

function ParseArguments: Boolean;
var
  I: Integer;
  LArg: string;
begin
  Result := False;
  I := 1;
  while I <= ParamCount do
  begin
    LArg := ParamStr(I);
    if SameText(LArg, '--out') and (I < ParamCount) then
    begin
      Inc(I);
      GOut := ParamStr(I);
    end
    else if SameText(LArg, '--flow') and (I < ParamCount) then
    begin
      Inc(I);
      GFlowFile := ParamStr(I);
    end
    else if SameText(LArg, '--recurse') then
      GRecurse := True
    else if SameText(LArg, '--verbose') then
      GVerbose := True
    else if SameText(LArg, '--quiet') then
      GQuiet := True
    else if SameText(LArg, '--print-flow') then
      GPrintFlow := True
    else if SameText(LArg, '--components') then
      GComponents := True
    else if SameText(LArg, '--no-hint') then
      GNoHint := True
    else if SameText(LArg, '--pe-limit') and (I < ParamCount) then
    begin
      Inc(I);
      if SetPeTreeLimits(ParamStr(I)) <> '' then
      begin
        Say('Unknown limit or no number: ' + ParamStr(I) + '. Limits: ' + PeTreeLimitNames);
        Exit;
      end;
    end
    else if SameText(LArg, '--emu-inprocess') then
      SetConfigOverride('emulation.inProcess', 'true')
    else if SameText(LArg, '--emu-engine') and (I < ParamCount) then
    begin
      // basic | advanced | auto (default auto: the basic interpreter first, the advanced one as the second way, its audit log explains where a run stops)
      Inc(I);
      if not (SameText(ParamStr(I), 'basic') or SameText(ParamStr(I), 'advanced') or SameText(ParamStr(I), 'auto')) then Exit;
      SetConfigOverride('emulation.engine', LowerCase(ParamStr(I)));
    end
    else if SameText(LArg, '--capa') then
      SetConfigOverride('capa.mode', 'limit')
    else if SameText(LArg, '--capa-always') or SameText(LArg, '--capa-force') then
      SetConfigOverride('capa.force', 'true')
    else if SameText(LArg, '--extract-embedded') then
      GExtractEmbedded := True
    else if (SameText(LArg, 'help') or (LArg = '/?') or (LArg = '?')) and not FileExists(LArg) and not DirectoryExists(LArg) then
      Exit
    else if (LArg <> '') and (LArg[1] <> '-') then
    begin
      SetLength(GInputs, Length(GInputs) + 1);
      GInputs[High(GInputs)] := LArg;
    end
    else
      Exit;
    Inc(I);
  end;
  Result := GPrintFlow or GComponents or (Length(GInputs) > 0);
end;

// only the steps that a headless run knows; the others (commands of the windows) are told and left out
function HeadlessFlow(const AFlow: TFlow): TFlow;
var
  I: Integer;
begin
  Result := Default(TFlow);
  Result.Errors := AFlow.Errors;
  for I := 0 to High(AFlow.Steps) do
    if IsHeadlessVerb(AFlow.Steps[I].Verb) then
    begin
      SetLength(Result.Steps, Length(Result.Steps) + 1);
      Result.Steps[High(Result.Steps)] := AFlow.Steps[I];
    end
    else if IsWindowVerb(AFlow.Steps[I].Verb) then
      Say(Format('flow line %d: "%s" is a step for the windows, left out here', [AFlow.Steps[I].Line, AFlow.Steps[I].Verb]))
    else
    begin
      // neither a step of a headless run nor a command of a window: a typing mistake must not end as "ok"
      SetLength(Result.Errors, Length(Result.Errors) + 1);
      Result.Errors[High(Result.Errors)] := Format('line %d: unknown step "%s"', [AFlow.Steps[I].Line, AFlow.Steps[I].Verb]);
    end;
  if (Length(Result.Steps) = 0) and (Length(Result.Errors) = 0) then
  begin
    SetLength(Result.Errors, 1);
    Result.Errors[0] := 'the flow has no step that a headless run can do';
  end;
end;

function LoadFlow(out AFlow: TFlow): Boolean;
var
  I: Integer;
begin
  Result := True;
  if GFlowFile = '' then
  begin
    if GExtractEmbedded then
      AFlow := ParseFlow(StringReplace(StringReplace(StringReplace(DefaultAutoFlow, 'if pe: embedded' + sLineBreak, 'if pe: embedded --extract' + sLineBreak, []),
        'if pe: nsis' + sLineBreak, 'if pe: nsis --extract' + sLineBreak, []), 'if pe: installer' + sLineBreak, 'if pe: installer --extract' + sLineBreak, []))
    else
      AFlow := ParseFlow(DefaultAutoFlow);
  end
  else
  begin
    if not FileExists(GFlowFile) then
    begin
      Say('The flow file does not exist: ' + GFlowFile);
      Exit(False);
    end;
    AFlow := ParseFlow(TFile.ReadAllText(GFlowFile, TEncoding.UTF8));
  end;
  AFlow := HeadlessFlow(AFlow);
  for I := 0 to High(AFlow.Errors) do
    Say('flow: ' + AFlow.Errors[I]);
  Result := Length(AFlow.Errors) = 0;
end;

function Run: Integer;
var
  LFlow: TFlow;
  LInput, LFile, LOutDir, LRelative: string;
  LFilesList: TArray<string>;
  LResult: TAutoFileResult;
  LSummary: TJSONArray;
  LEntry: TJSONObject;
  LWritten, LFailed, LDetails: TJSONArray;
  S: string;
  LOk, LBad: Integer;
  LOption: TSearchOption;
  LUsed: TStringList;
  LCopy, K: Integer;
  LEntries: TList<TJSONObject>;
  LHashes: TList<string>;
  LFamilies: TDictionary<string, TStringList>;
  LGroup: TStringList;
  LPair: TPair<string, TStringList>;
  LFamilyList: TList<TPair<string, TStringList>>;
  LFamilyJson, LFamilyFiles: TJSONArray;
  LFamilyEntry: TJSONObject;
begin
  if not LoadFlow(LFlow) then
    Exit(ExitUsage);
  if GOut = '' then
    GOut := TPath.Combine(GetCurrentDir, 'nativelens-out');
  GOut := ExpandFileName(GOut);
  LSummary := TJSONArray.Create;
  // files of the same name from different folders get a folder of their own (a number), so that no result is overwritten
  LUsed := TStringList.Create;
  LUsed.CaseSensitive := False;
  LEntries := TList<TJSONObject>.Create;
  LHashes := TList<string>.Create;
  LFamilies := TDictionary<string, TStringList>.Create;
  LOk := 0;
  LBad := 0;
  try
    if GRecurse then LOption := TSearchOption.soAllDirectories else LOption := TSearchOption.soTopDirectoryOnly;
    for LInput in GInputs do
    begin
      if DirectoryExists(LInput) then
        LFilesList := TDirectory.GetFiles(LInput, '*', LOption)
      else if FileExists(LInput) then
        LFilesList := [LInput]
      else
      begin
        Say('Not found: ' + LInput);
        Inc(LBad);
        Continue;
      end;
      for LFile in LFilesList do
      begin
        LOutDir := GOut;
        if not DirectoryExists(LInput) then
        begin
          LCopy := 0;
          while LUsed.IndexOf(IntToStr(LCopy) + '|' + ExtractFileName(ExpandFileName(LFile))) >= 0 do
            Inc(LCopy);
          LUsed.Add(IntToStr(LCopy) + '|' + ExtractFileName(ExpandFileName(LFile)));
          if LCopy > 0 then
            LOutDir := TPath.Combine(GOut, 'copy' + IntToStr(LCopy));
        end;
        LogDebug(Format('input %s: folder=%s, name %s, results to %s', [LInput, BoolToStr(DirectoryExists(LInput), True), ExtractFileName(ExpandFileName(LFile)), LOutDir]));
        if DirectoryExists(LInput) then
        begin
          LRelative := ExtractRelativePath(IncludeTrailingPathDelimiter(ExpandFileName(LInput)), ExtractFilePath(ExpandFileName(LFile)));
          if LRelative <> '' then
            LOutDir := TPath.Combine(GOut, LRelative);
        end;
        LResult := RunFlowOnFile(LFlow, ExpandFileName(LFile), LOutDir,
          procedure(const AText: string)
          begin
            Say(AText);
          end);
        LEntry := TJSONObject.Create;
        LEntry.AddPair('file', LResult.FileName);
        LEntry.AddPair('kind', LResult.Kind);
        LWritten := TJSONArray.Create;
        for S in LResult.Written do
          LWritten.Add(S);
        LEntry.AddPair('written', LWritten);
        LFailed := TJSONArray.Create;
        for S in LResult.Failed do
          LFailed.Add(S);
        LEntry.AddPair('failed', LFailed);
        LEntry.AddPair('sha256', LResult.Sha256);
        LEntry.AddPair('imphash', LResult.Imphash);
        LEntry.AddPair('embedded', TJSONNumber.Create(LResult.Embedded));
        LDetails := TJSONArray.Create;
        for S in LResult.Details do
          LDetails.Add(S);
        LEntry.AddPair('details', LDetails);
        LSummary.AddElement(LEntry);
        // the files of one build share the import hash: they are grouped after the run
        LEntries.Add(LEntry);
        LHashes.Add(LResult.Imphash);
        if LResult.Imphash <> '' then
        begin
          if not LFamilies.TryGetValue(LResult.Imphash, LGroup) then
          begin
            LGroup := TStringList.Create;
            LFamilies.Add(LResult.Imphash, LGroup);
          end;
          LGroup.Add(ExtractFileName(LResult.FileName));
        end;
        if LResult.Ok then
          Inc(LOk)
        else
        begin
          Inc(LBad);
          for S in LResult.Failed do
            Say('  FAILED ' + S);
        end;
      end;
    end;
    // no file was looked at (every input missing): no result folder is made for nothing
    if (LEntries.Count = 0) and (LBad > 0) then
    begin
      Say('No file was analysed.');
      Exit(ExitFailed);
    end;
    TDirectory.CreateDirectory(GOut);
    // families: every file gets the size of its group; groups of three or more are listed in auto-families.json, the largest first
    for K := 0 to LEntries.Count - 1 do
      if (LHashes[K] <> '') and LFamilies.TryGetValue(LHashes[K], LGroup) and (LGroup.Count >= 2) then
        LEntries[K].AddPair('family_size', TJSONNumber.Create(LGroup.Count));
    LFamilyList := TList<TPair<string, TStringList>>.Create;
    try
      for LPair in LFamilies do
        if LPair.Value.Count >= 3 then
          LFamilyList.Add(LPair);
      LFamilyList.Sort(TComparer<TPair<string, TStringList>>.Construct(
        function(const A, B: TPair<string, TStringList>): Integer
        begin
          Result := B.Value.Count - A.Value.Count;
        end));
      LFamilyJson := TJSONArray.Create;
      try
        for LPair in LFamilyList do
        begin
          LFamilyEntry := TJSONObject.Create;
          LFamilyEntry.AddPair('imphash', LPair.Key);
          LFamilyEntry.AddPair('count', TJSONNumber.Create(LPair.Value.Count));
          LFamilyFiles := TJSONArray.Create;
          for S in LPair.Value do
            LFamilyFiles.Add(S);
          LFamilyEntry.AddPair('files', LFamilyFiles);
          LFamilyJson.AddElement(LFamilyEntry);
        end;
        if LFamilyJson.Count > 0 then
          TFile.WriteAllText(TPath.Combine(GOut, 'auto-families.json'), LFamilyJson.Format(2), TUTF8Encoding.Create(False));
        Say(Format('%d groups of three or more files with the same import hash (auto-families.json)', [LFamilyJson.Count]));
      finally
        LFamilyJson.Free;
      end;
    finally
      LFamilyList.Free;
    end;
    TFile.WriteAllText(TPath.Combine(GOut, 'auto-summary.json'), LSummary.Format(2), TUTF8Encoding.Create(False));
    Say(Format('%d files ok, %d with failures; the results and auto-summary.json are in %s', [LOk, LBad, GOut]));
  finally
    for LPair in LFamilies do
      LPair.Value.Free;
    LFamilies.Free;
    LHashes.Free;
    LEntries.Free;
    LUsed.Free;
    LSummary.Free;
  end;
  if LBad > 0 then
    Result := ExitFailed
  else
    Result := ExitOk;
end;

begin
  ExitCode := ExitUsage;
  try
    if not ParseArguments then
    begin
      PrintUsage;
      Exit;
    end;
    if GComponents then
    begin
      GQuiet := False;
      SayMissingComponents(True);
      ExitCode := ExitOk;
      Exit;
    end;
    if GPrintFlow then
    begin
      GQuiet := False;
      Say(DefaultAutoFlow);
      ExitCode := ExitOk;
      Exit;
    end;
    LogStart('NativeLens.Auto');
    LogSetVerbose(GVerbose);
    InstallCrashFilter;
    if not GNoHint then
      SayMissingComponents(False);
    ExitCode := Run;
    LogStop;
  except
    on E: Exception do
    begin
      LogException('NativeLens.Auto', E);
      Say('Error: ' + E.Message);
      ExitCode := ExitFailed;
    end;
  end;
end.
