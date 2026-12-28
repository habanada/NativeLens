// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Auto;

// The headless run of a flow (NativeLens.Flow) on a file: the kind of the file is found (NativeLens.PeKind), then the steps run in order, each writes its result
// to a file in the output folder. The steps: kind, pe-json, pe-report html|md, delphi, net. A step that fails does not stop the others; the result lists what
// was written and what failed. Files are read as data, nothing is run.

interface

uses
  System.SysUtils, NativeLens.Flow, NativeLens.PeKind;

type
  TAutoLog = reference to procedure(const AText: string);

  TAutoFileResult = record
    FileName: string;
    Kind: string;                 // 'Delphi, x64' and so on, '' if the file is no PE file
    Tags: TArray<string>;
    Written: TArray<string>;
    Failed: TArray<string>;       // "<line> <verb>: <reason>"
    StepsRun: Integer;
    StepsSkipped: Integer;
    Imphash: string;              // the import hash and the SHA-256 (filled by the steps pe-json and pe-report), for grouping files of the same build
    Sha256: string;
    Embedded: Integer;            // how many PE files lie inside the file (step embedded)
    Details: TArray<string>;      // what the file says about its toolchain (compiler text, Go version, Python runtime ...)
    function Ok: Boolean;
  end;

type
  // takes the place of a file: the name of what a step would have written (without the folder) and its text
  TAutoSink = reference to procedure(const AName, AText: string);

// With a sink every text that a step would write goes to the sink and no folder or file is made (nativelens.dll uses this). nil: files are written again.
// Not thread safe: set it while no other run is going.
procedure SetAutoSink(const ASink: TAutoSink);
// Frees what the runs keep for the next file (the compiled YARA rules); the next yara step compiles again.
procedure AutoReset;

// The tags of a file (see NativeLens.Flow): pe, delphi, dotnet, native, packed, x64, x86, dll, the packers and the language in lower case
function AutoTags(const AKind: TPeKindInfo): TArray<string>;

// Runs the flow on one file; the results go to AOut (created if needed). ALog may be nil.
function RunFlowOnFile(const AFlow: TFlow; const AFile, AOut: string; const ALog: TAutoLog): TAutoFileResult;

implementation

uses
  System.Classes, System.IOUtils, System.JSON, System.StrUtils, System.Math, System.Hash, NativeLens.Config,
  NativeLens.PeJson, NativeLens.PeReport, NativeLens.Delphi, NativeLens.Delphi.Deep, NativeLens.Delphi.View, NativeLens.PeKindDeep,
  NativeLens.NetAnalysis, NativeLens.Nsis, NativeLens.SevenZip, NativeLens.Installers, NativeLens.StringDecrypt, NativeLens.Visibility, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Log, NativeLens.AutoIt, NativeLens.AutoItScript, NativeLens.Matlab, NativeLens.Delphi.Payloads, NativeLens.YaraScan, Yara,
  NativeLens.PeTree, NativeLens.PeCapabilities, NativeLens.Attack, NativeLens.Ioc, NativeLens.Documents, NativeLens.Shellcode, NativeLens.YaraGen, NativeLens.Hypotheses, NativeLens.Hypotheses.Collect, NativeLens.Pseudo.GoTexts, NativeLens.Pseudo.Run, NativeLens.Pseudo.Export, NativeLens.AiBundle, NativeLens.PeInfo,
  NativeLens.HexSteps, NativeLens.HexRegions, NativeLens.EncodedBlobs, NativeLens.Delphi.EmuUnpack, NativeLens.ExternalTool, NativeLens.CapaReader, NativeLens.FlossReader, NativeLens.ExifToolReader, NativeLens.Delphi.Unwrap, NativeLens.KbPath, NativeLens.Settings, NativeLens.TransformSolve, NativeLens.SolveParallel, NativeLens.SolveBlocks,
  System.Generics.Collections{$IFDEF NL_KB}, NativeLens.Pseudo.KbHints{$ENDIF};

var
  // the YARA rules of the run (compiled by the first file that needs them)
  GYara: TYaraSession;
  GYaraNote: string;
  GYaraWarned: Boolean;
  GCapaWarned, GThemidaWarned, GFlossWarned, GExifWarned: Boolean;
  GYaraBroken: Boolean;
  // the folder of clean programs that the step yara-suggest has read (once per run)
  GCleanFolderLoaded: string;
  GSink: TAutoSink;
  // the step embedded --extract runs the flow on the parts it wrote: how deep the nesting is (a part inside a part inside the file ... is read down to two levels) and the SHA-256 of the parts
  // already read (the same part twice, or a part that holds itself, is read once)
  GEmbedDepth: Integer;
  GEmbedSeen: TStringList;
  // the small result files of the file that is processed (by file name): the ai-bundle step makes its text from them, and the GUI keeps no files
  GResults: TDictionary<string, string>;
  {$IFDEF NL_KB}
  // the knowledge base is opened once for all files of a run (the index is built when it is opened: about a minute for a KB of the whole Delphi library)
  GKbHints: TKbHints;
  GKbOpenFile, GKbOpenProfile: string;
  {$ENDIF}

function TAutoFileResult.Ok: Boolean;
begin
  Result := Length(Failed) = 0;
end;

procedure AddTo(var AList: TArray<string>; const AValue: string);
var
  I: Integer;
begin
  for I := 0 to High(AList) do
    if AList[I] = AValue then
      Exit;
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AValue;
end;

function TagOf(const AText: string): string;
begin
  Result := LowerCase(Trim(AText));
  Result := StringReplace(Result, ' ', '-', [rfReplaceAll]);
end;

function AutoTags(const AKind: TPeKindInfo): TArray<string>;
var
  I: Integer;
begin
  Result := nil;
  if not AKind.Valid then
  begin
    AddTo(Result, 'invalid');
    Exit;
  end;
  AddTo(Result, 'pe');
  if AKind.Is64 then AddTo(Result, 'x64') else AddTo(Result, 'x86');
  if AKind.IsDll then AddTo(Result, 'dll');
  if AKind.IsDelphi then AddTo(Result, 'delphi');
  if AKind.IsDotNet then AddTo(Result, 'dotnet');
  if Length(AKind.Packers) > 0 then
    AddTo(Result, 'packed');
  for I := 0 to High(AKind.Packers) do
    AddTo(Result, TagOf(AKind.Packers[I]));
  // the language: the names that a flow writes (delphi and dotnet are there already)
  if AKind.Language = 'Free Pascal' then
  begin
    AddTo(Result, 'fpc');
    AddTo(Result, 'pascal');
  end
  else if AKind.Language = 'C++ Builder' then
  begin
    AddTo(Result, 'cppbuilder');
    AddTo(Result, 'cpp');
    AddTo(Result, 'vcl');
  end
  else if AKind.Language = 'Borland C++' then
  begin
    AddTo(Result, 'borland-cpp');
    AddTo(Result, 'cpp');
  end
  else if (AKind.Language = 'Visual Basic 6') or (AKind.Language = 'Visual Basic 5') then
  begin
    AddTo(Result, 'vb');
    if AKind.Language = 'Visual Basic 6' then AddTo(Result, 'vb6') else AddTo(Result, 'vb5');
  end
  else if AKind.Language = 'C/C++ (Microsoft)' then
  begin
    AddTo(Result, 'cpp');
    AddTo(Result, 'msvc');
  end
  else if AKind.Language = 'C/C++ (GCC)' then
  begin
    AddTo(Result, 'cpp');
    AddTo(Result, 'gcc');
  end
  else if (AKind.Language <> '') and (AKind.Language <> 'Delphi') and (AKind.Language <> '.NET') and (AKind.Language <> 'Packed') then
    AddTo(Result, TagOf(AKind.Language));
  if (AKind.Language = 'Native') or (AKind.Language = '') then
    AddTo(Result, 'native');
end;

// "--option" words at the start of the argument of a step; the rest stays in AArg
function TakeOption(var AArg: string; out AOption: string): Boolean;
var
  P: Integer;
begin
  AArg := Trim(AArg);
  Result := Copy(AArg, 1, 2) = '--';
  if not Result then
    Exit;
  P := Pos(' ', AArg);
  if P = 0 then
  begin
    AOption := LowerCase(AArg);
    AArg := '';
  end
  else
  begin
    AOption := LowerCase(Copy(AArg, 1, P - 1));
    AArg := Trim(Copy(AArg, P + 1, MaxInt));
  end;
end;

function ReadStart(const AFile: string; const AMax: Integer): TBytes;
var
  LStream: TFileStream;
  LCount: Integer;
begin
  LStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
  try
    LCount := LStream.Size;
    if LCount > AMax then
      LCount := AMax;
    SetLength(Result, LCount);
    if LCount > 0 then
      LStream.ReadBuffer(Result[0], LCount);
  finally
    LStream.Free;
  end;
end;

// Text from a file that is read as data can hold half of a surrogate pair (a broken UTF-16 string): UTF-8 cannot take it, so it becomes a question mark
function ValidUtf16(const AText: string): string;
var
  I: Integer;
  C: Char;
begin
  Result := AText;
  I := 1;
  while I <= Length(Result) do
  begin
    C := Result[I];
    if (C >= #$D800) and (C <= #$DBFF) then
    begin
      if (I < Length(Result)) and (Result[I + 1] >= #$DC00) and (Result[I + 1] <= #$DFFF) then
        Inc(I)
      else
        Result[I] := '?';
    end
    else if (C >= #$DC00) and (C <= #$DFFF) then
      Result[I] := '?';
    Inc(I);
  end;
end;

procedure SetAutoSink(const ASink: TAutoSink);
begin
  GSink := ASink;
end;

procedure AutoReset;
begin
  {$IFDEF NL_KB}
  FreeAndNil(GKbHints);
  GKbOpenFile := '';
  {$ENDIF}
  FreeAndNil(GResults);
  FreeAndNil(GYara);
  FreeAndNil(GEmbedSeen);
  GYaraWarned := False;
  GCapaWarned := False;
  GFlossWarned := False;
  GExifWarned := False;
  GThemidaWarned := False;
  GYaraBroken := False;
  GYaraNote := '';
end;

// keeps the result files that the ai-bundle step reads: the PE report (md), the hypotheses, the YARA text, the result of the net step and the files of the code export
procedure CacheResult(const AFile, AText: string);
var
  LName: string;
begin
  LName := ExtractFileName(AFile);
  if not (EndsText('.report.md', LName) or EndsText('.hypotheses.txt', LName) or EndsText('.yara.txt', LName) or EndsText('.nsis.txt', LName) or EndsText('.installer.txt', LName) or EndsText('.strings.txt', LName) or EndsText('.net.json', LName) or EndsText('.au3', LName) or EndsText('.capa.json', LName) or EndsText('.floss.json', LName) or EndsText('.exiftool.json', LName) or EndsText('.exiftool.txt', LName) or EndsText('.floss.txt', LName) or EndsText('.blobs.txt', LName) or EndsText('.document.decoded.txt', LName) or EndsText('.decrypt.decoded.txt', LName) or MatchText(LName, AiFileNames)) then
    Exit;
  if GResults = nil then
    GResults := TDictionary<string, string>.Create;
  GResults.AddOrSetValue(LName, AText);
end;

function ReadResult(const AName: string): string;
begin
  Result := '';
  if GResults <> nil then
    GResults.TryGetValue(AName, Result);
end;

procedure WriteUtf8(const AFile, AText: string);
begin
  CacheResult(AFile, AText);
  if Assigned(GSink) then
  begin
    GSink(ExtractFileName(AFile), ValidUtf16(AText));
    Exit;
  end;
  TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(AFile)));
  TFile.WriteAllText(AFile, ValidUtf16(AText), TUTF8Encoding.Create(False));
end;

// the analysis of the Delphi window as text: the summary, every tab (columns, rows) and the identity
function DelphiText(const AView: TDelphiView): string;
const
  MaxRows = 20000;
var
  LBuilder: TStringBuilder;
  I, J, K: Integer;
  LTab: TDelphiViewTab;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.AppendLine(AView.Summary);
    for I := 0 to High(AView.Tabs) do
    begin
      LTab := AView.Tabs[I];
      LBuilder.AppendLine;
      LBuilder.AppendLine('== ' + LTab.Title + '  [' + IntToStr(Length(LTab.Rows)) + ' rows]');
      LBuilder.AppendLine(string.Join(#9, LTab.Columns));
      for J := 0 to High(LTab.Rows) do
      begin
        if J >= MaxRows then
        begin
          LBuilder.AppendLine('... ' + IntToStr(Length(LTab.Rows) - MaxRows) + ' more rows');
          Break;
        end;
        for K := 0 to High(LTab.Rows[J].Cells) do
        begin
          if K > 0 then
            LBuilder.Append(#9);
          LBuilder.Append(StringReplace(StringReplace(LTab.Rows[J].Cells[K], #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]));
        end;
        LBuilder.AppendLine;
      end;
    end;
    LBuilder.AppendLine;
    LBuilder.AppendLine('== Fingerprint / YARA');
    LBuilder.AppendLine(AView.Identity);
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

function RunFlowOnFile(const AFlow: TFlow; const AFile, AOut: string; const ALog: TAutoLog): TAutoFileResult;
var
  LKind: TPeKindInfo;
  LNames, LValues: TArray<string>;
  LStep: TFlowStep;
  I: Integer;
  LArg, LTarget, LFormat, LOption, LText: string;
  LJson, LItem: TJSONObject;
  LValue: TJSONValue;
  LOptions: TPeJsonOptions;
  LBytes, LImage, LSlice: TBytes;
  LNet: TNetResult;
  LAnalysis: TDelphiAnalysis;
  LView: TDelphiView;
  LInner: TPeKindInfo;
  LList: TStringList;
  LHash: THashSHA2;
  J, K, LXorKey: Integer;
  LOffset, LSize: Int64;
  LPhase: string;
  LAutoItems: TAutoItItems;
  LAutoRead: TAutoItScriptReading;
  LAutoText, LAutoNote: string;
  LAutoIndex: Integer;
  LMatlab: TMatlabArchive;
  LYaraFolder, LYaraNote: string;
  LToolExe, LToolArgs, LToolOut, LToolNote, LToolText, LToolRules, LCapaVersion, LThemidaRaw, LFlossVersion: string;
  LExifTags: TArray<TExifTag>;
  LFlossStrings: TArray<TFlossString>;
  LFlossLanguage: Integer;
  LToolCode: Cardinal;
  LCapaRules: TArray<TCapaRule>;
  LThemidaKind: TPeKindInfo;
  LThemidaPacked: Boolean;
  LThemidaBytes: TBytes;
  LYaraMatches: TArray<TYaraMatch>;
  LYaraNames: string;
  LYaraIndex: Integer;
  LEntryData: TBytes;
  LEntryKind: TPeKindInfo;
  LPseudoOptions: TPseudoRunOptions;
  LKbFile, LKbProfile, LKbWarning: string;
  LKbOff: Boolean;
  LKbSource: TKbSource;
  LLensSettings: TLensSettings;
  LPseudoText, LPseudoNote, LPseudoValue: string;
  LPseudoStats: TPseudoRunStats;
  LPseudoNumber: Int64;
  LPseudoSpace: Integer;
  LHypoModel: TPeModel;
  LHypoEngine: THypothesisEngine;
  LHypotheses: THypotheses;
  LHypoKey, LHypoFolder: string;
  LHypoCode: Boolean;
  LCodeOptions: TPseudoRunOptions;
  LCodeStats: TPseudoRunStats;
  LCapaMode: string;
  LCapaMaxMb, LCapaSize: Int64;
  LCapaStream: TFileStream;
  LCapaNumber: string;
  // what the step pseudo read in the code of this file: the step hypotheses uses it
  LSeenImports, LSeenStrings, LSeenNames: TArray<string>;
  LCodeNote: string;
  LAiIndex: Integer;
  LCapHits: TCapabilityHits;
  LAttackHints: TAttackHints;
  LIocInput: TIocInput;
  LDocReport: TDocReport;
  LShellReport: TShellReport;
  LYaraGen: TYaraGenResult;
  LCleanFolder, LCleanFile: string;
  LCleanSize: Int64;
  LDocBytes: TBytes;
  LDocStream: TFileStream;
  LIocItems: TIocItems;
  LMd5: THashMD5;
  LSha1: THashSHA1;
  LAiInput: TAiReportInput;
  LAiNames: TArray<string>;
  LPeInfo: TPeAnalysis;
  LExtract: Boolean;
  LNsis: TNsisInfo;
  LNsisFiles: TArray<TNsisFileData>;
  LNsisNote, LNsisHash: string;
  LSeven: TSevenZipResult;
  LNsisIndex: Integer;
  LInstallers: TArray<TInstallerInfo>;
  LDecrypted: TArray<TStringDecryption>;
  LDecryptImage: TDelphiImage;
  LDecryptedCount, LImportCount: Integer;
  LVisibilityInput: TVisibilityInput;
  LInstallerIndex, LPartIndex: Integer;
  LInstallerPart: TInstallerPart;
  LExtractSource: string;
  LPartDir, LPartFile, LPartHash: string;
  LBlobs: TArray<TEncodedBlob>;
  LSolveBlocks: TSolveBlocks;
  LSolveOptions: TSolveOptions;
  LSolveStats: TSolveStats;
  LSolveHits: TSolveHits;
  LSolveReportText, LSolveDecoded, LSolveValue, LSolveDir: string;
  LSolveIndex, LSolveHit, LSolveFound, LSolveFoundByte, LSolveProcesses: Integer;
  LSolveExtract: Boolean;
  LBlobIndex: Integer;
  LBlobDir: string;
  LParts: TArray<string>;
  LUnpacked: TBytes;
  LUnpackNote: string;
  LChild: TAutoFileResult;
  LHexOut: TBytes;
  LHexText, LHexLog: string;
  LHexRegions: TLensRegions;
  LCapPrograms: TArray<TBytes>;
  LCapNotes: TArray<string>;
  LCapNote, LCapName: string;
  LCapHigh: Int64;
  LCapForce: Boolean;
  LCapBlobs: TArray<TEncodedBlob>;
  LUnwrapped: TBytes;
  LUnwrapNote: string;

  procedure Say(const AText: string);
  begin
    if Assigned(ALog) then
      ALog(AText);
  end;

  procedure Fail(const AReason: string);
  begin
    AddTo(Result.Failed, Format('line %d %s: %s', [LStep.Line, LStep.Verb, AReason]));
    Log(Format('auto %s: line %d %s failed: %s', [AFile, LStep.Line, LStep.Verb, AReason]), llError);
  end;

  procedure Wrote(const APath: string);
  begin
    AddTo(Result.Written, APath);
    Say('  wrote ' + APath);
  end;

  // a file that a step wrote and that the flow runs on after the steps of this file: once for every content (SHA-256), and only down to the depth limit
  procedure AddChildFile(const APath: string);
  var
    LData: TBytes;
    LChildHash: THashSHA2;
    LKey: string;
  begin
    try
      LData := TFile.ReadAllBytes(APath);
    except
      Exit;
    end;
    LChildHash := THashSHA2.Create;
    LChildHash.Update(LData);
    LKey := LChildHash.HashAsString;
    if GEmbedSeen = nil then
      GEmbedSeen := TStringList.Create;
    if GEmbedSeen.IndexOf(LKey) >= 0 then
      Exit;
    GEmbedSeen.Add(LKey);
    AddTo(Result.Written, APath);
    AddTo(LParts, APath);
  end;

  // the target of a step: its argument with the variables, or the default
  function Target(const ADefault: string): string;
  begin
    if LArg <> '' then
      Result := LArg
    else
      Result := ADefault;
    Result := ExpandFlowText(Result, ['file', 'name', 'dir', 'out', 'kind'], LValues);
    if not TPath.IsPathRooted(Result) then
      Result := TPath.Combine(AOut, Result);
  end;

begin
  if GResults <> nil then
    GResults.Clear;
  Result := Default(TAutoFileResult);
  Result.FileName := AFile;
  LDecryptedCount := 0;
  LImportCount := 0;
  try
    // the whole file up to 96 MB: a packed file can only be unpacked from all of its data
    LBytes := ReadStart(AFile, 96 * 1024 * 1024);
  except
    on E: Exception do
    begin
      LStep := Default(TFlowStep);
      LStep.Verb := 'read';
      Fail(E.Message);
      Exit;
    end;
  end;
  // the language behind UPX, MPRESS and Petite is read after unpacking in memory (nothing is run)
  LKind := ClassifyPeDeep(LBytes);
  Result.Tags := AutoTags(LKind);
  Result.Details := LanguageDetails(LBytes, LKind);
  if LKind.Valid then
    Result.Kind := PeKindText(LKind);
  LNames := ['file', 'name', 'dir', 'out', 'kind'];
  LValues := [AFile, ExtractFileName(AFile), ExtractFilePath(AFile), AOut, Result.Kind];
  if not Assigned(GSink) then
    TDirectory.CreateDirectory(AOut);
  Say(Format('%s  [%s]', [AFile, IfThen(Result.Kind = '', 'not a PE file', Result.Kind)]));
  for I := 0 to High(AFlow.Steps) do
  begin
    LStep := AFlow.Steps[I];
    if not StepApplies(LStep, Result.Tags) then
    begin
      Inc(Result.StepsSkipped);
      Continue;
    end;
    Inc(Result.StepsRun);
    LArg := LStep.Arg;
    try
      if LStep.Verb = 'kind' then
      begin
        Say('  kind: ' + IfThen(Result.Kind = '', '-', Result.Kind) + ' (' + string.Join(', ', Result.Tags) + ')');
        if LKind.Evidence <> '' then
          Say('  because: ' + LKind.Evidence);
        if LKind.Note <> '' then
          Say('  note: ' + LKind.Note);
        for LText in Result.Details do
          Say('  ' + LText);
      end
      else if LStep.Verb = 'pe-json' then
      begin
        // options of the step: --no-tree (the summary without the field tree: much smaller), --sig, --strings, --functions
        LOptions := DefaultPeJsonOptions;
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--no-tree' then LOptions.IncludeTree := False
          else if LOption = '--sig' then LOptions.VerifySignature := True
          else if LOption = '--strings' then LOptions.IncludeStrings := True
          else if LOption = '--functions' then LOptions.IncludeFunctions := True
          else
            raise Exception.Create('unknown option ' + LOption + ' (--no-tree --sig --strings --functions)');
        end;
        LJson := PeFileToJson(AFile, LOptions);
        try
          if LJson.TryGetValue<string>('imphash', LText) then
            Result.Imphash := LText;
          if LJson.TryGetValue<string>('hashes.sha256', LText) then
            Result.Sha256 := LText;
          LTarget := Target('{name}.json');
          WriteUtf8(LTarget, PeJsonText(LJson));
          Wrote(LTarget);
        finally
          LJson.Free;
        end;
      end
      else if LStep.Verb = 'pe-report' then
      begin
        // "pe-report html [file]" or "pe-report md [file]"
        LFormat := LowerCase(Copy(LArg, 1, IfThen(Pos(' ', LArg) > 0, Pos(' ', LArg) - 1, Length(LArg))));
        if Pos(' ', LArg) > 0 then
          LArg := Trim(Copy(LArg, Pos(' ', LArg) + 1, MaxInt))
        else
          LArg := '';
        while TakeOption(LArg, LOption) do
          ; // a report is always made from the complete analysis: the options of pe-json do not apply
        if (LFormat <> 'html') and (LFormat <> 'md') then
          Fail('the format is html or md')
        else
        begin
          LOptions := DefaultPeJsonOptions;
          LOptions.IncludeTree := False;
          LOptions.IncludeStrings := True;
          LOptions.VerifySignature := True;
          LJson := PeFileToJson(AFile, LOptions);
          try
            LTarget := Target('{name}.report.' + LFormat);
            if LFormat = 'html' then
              WriteUtf8(LTarget, BuildReport(LJson, rfHtml))
            else
              WriteUtf8(LTarget, BuildReport(LJson, rfMarkdown));
            Wrote(LTarget);
          finally
            LJson.Free;
          end;
        end;
      end
      else if LStep.Verb = 'delphi' then
      begin
        LBytes := TFile.ReadAllBytes(AFile);
        LTarget := Target('{name}.delphi.txt');
        // a file that UPX, MPRESS or Petite packed is unpacked in memory first (nothing is run)
        // the name of the phase goes into the failure, so that the log says where an exception came from
        LPhase := 'analysis';
        try
          LAnalysis := AnalyzeDelphiDeep(LBytes, LImage, LText);
          LPhase := 'view';
          LView := BuildDelphiView(LImage, LAnalysis);
          if LText <> '' then
            LView.Summary := LText + sLineBreak + LView.Summary;
          LPhase := 'text';
          LText := DelphiText(LView);
          LPhase := 'write';
          WriteUtf8(LTarget, LText);
        except
          on E: Exception do
            raise Exception.Create('phase ' + LPhase + ': ' + E.ClassName + ': ' + E.Message);
        end;
        Wrote(LTarget);
      end
      else if LStep.Verb = 'embedded' then
      begin
        // the PE files that lie inside the file (the report finds them by their headers): kind, size, SHA-256 of each, written as a list; the bytes themselves are not written to a file (only with --extract)
        // option --extract: each complete PE file inside is written as <name>.embedded\part<N>_<hash>.bin (a .bin, nothing that starts by a double click) and gets its own run of
        // the flow in <name>.embedded\part<N>_<hash>, after the steps for this file are done (nothing is run; a part is only read like every other file)
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LOptions := DefaultPeJsonOptions;
        LOptions.IncludeTree := False;
        LJson := PeFileToJson(AFile, LOptions);
        try
          LValue := LJson.FindValue('packaging.embedded');
          if (LValue is TJSONArray) and (TJSONArray(LValue).Count > 0) then
          begin
            LBytes := TFile.ReadAllBytes(AFile);
            LList := TStringList.Create;
            try
              for J := 0 to TJSONArray(LValue).Count - 1 do
              begin
                LItem := TJSONArray(LValue).Items[J] as TJSONObject;
                LOffset := LItem.GetValue<Int64>('offset');
                LSize := LItem.GetValue<Int64>('size');
                if (LOffset < 0) or (LOffset >= Length(LBytes)) then
                  Continue;
                if LOffset + LSize > Length(LBytes) then
                  LSize := Length(LBytes) - LOffset;
                SetLength(LSlice, LSize);
                Move(LBytes[LOffset], LSlice[0], LSize);
                // a program kept masked with one byte is read after the key was applied
                if LItem.TryGetValue<Integer>('xorKey', LXorKey) then
                  for K := 0 to High(LSlice) do
                    LSlice[K] := LSlice[K] xor Byte(LXorKey);
                LInner := ClassifyPeDeep(LSlice);
                LHash := THashSHA2.Create;
                LHash.Update(LSlice);
                LList.Add(Format('#%d  offset %d (0x%s)  %d bytes  %s  [%s]  sha256 %s', [J + 1, LOffset, IntToHex(LOffset, 1), LSize,
                  IfThen(LInner.Valid, PeKindText(LInner), 'not a complete PE file'), IfThen(LInner.Valid, LInner.Evidence, LItem.GetValue<string>('info')),
                  LHash.HashAsString]));
                if LExtract and LInner.Valid then
                begin
                  LPartHash := LHash.HashAsString;
                  if Assigned(GSink) then
                    Say('  embedded: --extract writes files and is not done when the results go to a sink')
                  else
                  begin
                    if GEmbedSeen = nil then
                      GEmbedSeen := TStringList.Create;
                    if GEmbedSeen.IndexOf(LPartHash) >= 0 then
                      Say(Format('  embedded: part #%d was read already (same SHA-256)', [J + 1]))
                    else
                    begin
                      GEmbedSeen.Add(LPartHash);
                      LPartDir := Target('{name}.embedded');
                      TDirectory.CreateDirectory(LPartDir);
                      LPartFile := TPath.Combine(LPartDir, Format('part%d_%s.bin', [J + 1, Copy(LPartHash, 1, 8)]));
                      TFile.WriteAllBytes(LPartFile, LSlice);
                      Wrote(LPartFile);
                      AddTo(LParts, LPartFile);
                    end;
                  end;
                end;
              end;
              Result.Embedded := LList.Count;
              if LList.Count > 0 then
              begin
                LTarget := Target('{name}.embedded.txt');
                WriteUtf8(LTarget, LList.Text);
                Wrote(LTarget);
              end;
            finally
              LList.Free;
            end;
          end
          else
            Say('  embedded: no PE file inside');
        finally
          LJson.Free;
        end;
      end
      else if LStep.Verb = 'installer' then
      begin
        // an installer or a self-extracting archive (NSIS, Inno Setup, WiX Burn, InstallShield, 7-Zip/RAR/ZIP SFX, IExpress): the family, where the stub ends and the payload starts,
        // written to <name>.installer.txt. Option --extract: the stub, the payload and the pieces (containers, cabinets, the configuration text of an SFX) are written as .bin to
        // <name>.installer, the programs and scripts inside are taken out (7z.exe for archives and cabinets, innoextract.exe for Inno Setup; NSIS is done by the step nsis), and the flow
        // runs on the stub and on every program after the steps of this file. Nothing is run: the files are only read and written.
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        LInstallers := FindInstallers(LBytes);
        if Length(LInstallers) > 0 then
        begin
          for LInstallerIndex := 0 to High(LInstallers) do
            Say(Format('  installer: %s %s%s; stub %d bytes, payload %d bytes; the inside is taken out by %s', [LInstallers[LInstallerIndex].Family, LInstallers[LInstallerIndex].Version,
              IfThen(LInstallers[LInstallerIndex].Sure, ' (checked)', ' (not checked)'), LInstallers[LInstallerIndex].StubSize,
              LInstallers[LInstallerIndex].PayloadEnd - LInstallers[LInstallerIndex].PayloadStart, IfThen(LInstallers[LInstallerIndex].Extractor = '', 'nobody', LInstallers[LInstallerIndex].Extractor)]));
          LTarget := Target('{name}.installer.txt');
          WriteUtf8(LTarget, InstallersReportText(LInstallers, Length(LBytes)));
          Wrote(LTarget);
          if LExtract then
          begin
            if Assigned(GSink) then
              Say('  installer: --extract writes files and is not done when the results go to a sink')
            else
            begin
              LPartDir := Target('{name}.installer');
              TDirectory.CreateDirectory(LPartDir);
              for LInstallerIndex := 0 to High(LInstallers) do
              begin
                for LPartIndex := 0 to High(LInstallers[LInstallerIndex].Parts) do
                begin
                  LInstallerPart := LInstallers[LInstallerIndex].Parts[LPartIndex];
                  if (LInstallerPart.Offset < 0) or (LInstallerPart.Size <= 0) or (LInstallerPart.Offset + LInstallerPart.Size > Length(LBytes)) then
                    Continue;
                  SetLength(LSlice, LInstallerPart.Size);
                  Move(LBytes[LInstallerPart.Offset], LSlice[0], LInstallerPart.Size);
                  LPartFile := TPath.Combine(LPartDir, IfThen(Length(LInstallers) > 1, IntToStr(LInstallerIndex + 1) + '_', '') + NsisSafeFileName(LInstallerPart.Name) + '.bin');
                  TFile.WriteAllBytes(LPartFile, LSlice);
                  Wrote(LPartFile);
                  // the stub is a program: it is read like the others (it may be cut at the end of its sections; that is what it is)
                  if (LInstallerPart.Kind = 'stub') and (LInstallerPart.Size > 64) and (LSlice[0] = Ord('M')) and (LSlice[1] = Ord('Z')) then
                    AddChildFile(LPartFile);
                  // the pieces that 7-Zip can open: its programs and scripts are taken out
                  if (LInstallers[LInstallerIndex].Extractor = '7z') and ((LInstallerPart.Kind = 'archive') or (LInstallerPart.Kind = 'cabinet') or (LInstallerPart.Kind = 'container') or
                    (LInstallerPart.Kind = 'msi')) then
                  begin
                    // a ZIP archive behind a stub keeps its offsets from the start of the whole file: cut out it does not open, so 7-Zip gets the whole file
                    if Pos('ZIP', LInstallers[LInstallerIndex].Family) = 1 then
                      LSeven := SevenZipExtractPrograms(AFile, TPath.Combine(TPath.Combine(LPartDir, 'extracted'), NsisSafeFileName(LInstallerPart.Name)), 1024 * 1024 * 1024, 300)
                    else
                      LSeven := SevenZipExtractPrograms(LPartFile, TPath.Combine(TPath.Combine(LPartDir, 'extracted'), NsisSafeFileName(LInstallerPart.Name)), 1024 * 1024 * 1024, 300);
                    Say('  installer: ' + LInstallerPart.Name + ': ' + LSeven.Note);
                    for LNsisIndex := 0 to High(LSeven.Files) do
                    begin
                      Wrote(LSeven.Files[LNsisIndex]);
                      AddChildFile(LSeven.Files[LNsisIndex]);
                    end;
                  end;
                end;
                // Inno Setup: the files are in compressed blocks of the installer; innoextract reads them (versions up to 6.0.5)
                if LInstallers[LInstallerIndex].Extractor = 'innoextract' then
                begin
                  // a loader that grew shifts the offsets of the table: a copy with the table corrected is read instead (the file itself is not changed)
                  LExtractSource := AFile;
                  if LInstallers[LInstallerIndex].InnoTableShift <> 0 then
                  begin
                    LSlice := InnoRepairedCopy(LBytes, LInstallers[LInstallerIndex]);
                    if Length(LSlice) > 0 then
                    begin
                      LExtractSource := TPath.Combine(LPartDir, 'inno-repaired.bin');
                      TFile.WriteAllBytes(LExtractSource, LSlice);
                      Wrote(LExtractSource);
                      Say('  installer: the offsets of the Inno Setup table were shifted by ' + IntToStr(LInstallers[LInstallerIndex].InnoTableShift) + ' bytes; a corrected copy is read');
                    end;
                  end;
                  LSeven := InnoExtractPrograms(LExtractSource, TPath.Combine(LPartDir, 'extracted'), 1024 * 1024 * 1024, 300);
                  Say('  installer: ' + LSeven.Note);
                  for LNsisIndex := 0 to High(LSeven.Files) do
                  begin
                    Wrote(LSeven.Files[LNsisIndex]);
                    AddChildFile(LSeven.Files[LNsisIndex]);
                  end;
                end;
              end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'decrypt-strings' then
      begin
        // texts that the program keeps encrypted and decrypts one by one (a routine that is called from many places and gets the address of an encrypted text): found by trying the
        // ways that are easy (XOR with a key in the data, one byte), written to <name>.strings.txt. Nothing is run; the routine itself is not read, only the bytes of the texts and the key.
        LBytes := TFile.ReadAllBytes(AFile);
        LDecryptedCount := 0;
        try
          LDecryptImage := TDelphiImage.Create(LBytes);
          try
            LDecrypted := FindDecryptedStrings(LDecryptImage);
          finally
            LDecryptImage.Free;
          end;
        except
          on E: EDelphiRead do
            LDecrypted := nil;
        end;
        if Length(LDecrypted) > 0 then
        begin
          for LNsisIndex := 0 to High(LDecrypted) do
          begin
            Inc(LDecryptedCount, Length(LDecrypted[LNsisIndex].Texts));
            Say(Format('  decrypt-strings: the routine at 0x%s (%d calls): %s, %d texts', [IntToHex(LDecrypted[LNsisIndex].Routine, 1), LDecrypted[LNsisIndex].CallSites, LDecrypted[LNsisIndex].Scheme,
              Length(LDecrypted[LNsisIndex].Texts)]));
          end;
          LTarget := Target('{name}.strings.txt');
          WriteUtf8(LTarget, DecryptedStringsText(LDecrypted));
          Wrote(LTarget);
        end;
      end
      else if LStep.Verb = 'decrypt-data' then
      begin
        // the blocks of the file that may be data a program keeps hidden (resources without icons, bitmaps, dialogs ..., and the overlay): every block is read as it is and after hex,
        // base64 and base85, and every method of the transformation chain (XOR, RC4, AES, DES, 3DES, RC2, TEA, XTEA, XXTEA, Blowfish ...) is tried with the one-byte keys and with the
        // texts of the file as keys (also their MD5 and SHA-1, and a text that ends in a sign followed by a number). The work is divided among threads. A result that reads as text or
        // as a known file is a hit: <name>.decrypt.txt (the report), <name>.decrypt.decoded.txt (the texts, read by ioc), with --extract the bytes as <name>.decrypt\hit<N>_<hash>.bin.
        // Options: --threads <n> (worker programs, or threads when NativeLens.SolveWorker.exe is not there; default: one per processor), --key <text> (more keys, repeatable), --digits <n> (numbers behind a text that ends in a sign, 4 at most 5), --max-keys <n> (50000), --seconds <n> (90 per block; what was found until then is kept), --extract. Nothing is run.
        LSolveExtract := False;
        LSolveOptions := DefaultSolveOptions;
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--extract' then
            LSolveExtract := True
          else if (LOption = '--threads') or (LOption = '--key') or (LOption = '--digits') or (LOption = '--max-keys') or (LOption = '--seconds') then
          begin
            LArg := Trim(LArg);
            if Pos(' ', LArg) = 0 then
            begin
              LSolveValue := LArg;
              LArg := '';
            end
            else
            begin
              LSolveValue := Copy(LArg, 1, Pos(' ', LArg) - 1);
              LArg := Trim(Copy(LArg, Pos(' ', LArg) + 1, MaxInt));
            end;
            if LOption = '--key' then
            begin
              SetLength(LSolveOptions.ExtraKeys, Length(LSolveOptions.ExtraKeys) + 1);
              LSolveOptions.ExtraKeys[High(LSolveOptions.ExtraKeys)] := LSolveValue;
            end
            else if LOption = '--max-keys' then
              LSolveOptions.MaxKeys := StrToIntDef(LSolveValue, LSolveOptions.MaxKeys)
            else if LOption = '--seconds' then
              LSolveOptions.MaxSeconds := StrToIntDef(LSolveValue, LSolveOptions.MaxSeconds)
            else if LOption = '--threads' then
              LSolveOptions.Threads := StrToIntDef(LSolveValue, 0)
            else
              LSolveOptions.SuffixDigits := StrToIntDef(LSolveValue, 4);
          end
          else
            Fail('decrypt-data: unknown option ' + LOption);
        end;
        LBytes := TFile.ReadAllBytes(AFile);
        LSolveBlocks := ReadSolveBlocks(LBytes, 32, 8 * 1024 * 1024);
        // text blocks that decode to bytes (base64, base85, hex) and are no resource: scripts and programs keep their payload like this
        AddBlobBlocks(LBytes, Pos('x86', Result.Kind) = 0, 40, LSolveBlocks);
        if Length(LSolveBlocks) = 0 then
          Say('  decrypt-data: no block to read (no resource of interest, no overlay, no text block that decodes to bytes)')
        else
        begin
          LSolveReportText := '';
          LSolveDecoded := '';
          LSolveFound := 0;
          for LSolveIndex := 0 to High(LSolveBlocks) do
          begin
            LSolveHits := SolveDataParallel(LSolveBlocks[LSolveIndex].Data, LBytes, LSolveOptions, LSolveStats, LSolveProcesses);
            LSolveReportText := LSolveReportText + SolveReport(LSolveHits, LSolveStats,
              Format('%s (offset 0x%s, %d bytes)', [LSolveBlocks[LSolveIndex].Name, IntToHex(LSolveBlocks[LSolveIndex].Offset, 1), Length(LSolveBlocks[LSolveIndex].Data)])) + sLineBreak;
            Inc(LSolveFound, Length(LSolveHits));
            for LSolveHit := 0 to High(LSolveHits) do
            begin
              if Pos('text', LSolveHits[LSolveHit].Kind) = 1 then
              begin
                if LSolveHits[LSolveHit].Kind = 'text (UTF-16)' then
                  LSolveDecoded := LSolveDecoded + '# ' + LSolveBlocks[LSolveIndex].Name + ': ' + LSolveHits[LSolveHit].Chain + sLineBreak +
                    TEncoding.Unicode.GetString(Copy(LSolveHits[LSolveHit].Output, 0, 65536)) + sLineBreak
                else
                begin
                  LSolveValue := '';
                  for LSolveFoundByte := 0 to Min(Length(LSolveHits[LSolveHit].Output), 65536) - 1 do
                    LSolveValue := LSolveValue + Char(LSolveHits[LSolveHit].Output[LSolveFoundByte]);
                  LSolveDecoded := LSolveDecoded + '# ' + LSolveBlocks[LSolveIndex].Name + ': ' + LSolveHits[LSolveHit].Chain + sLineBreak + LSolveValue + sLineBreak;
                end;
              end;
              if LSolveExtract and (LSolveHit < 3) then
              begin
                if Assigned(GSink) then
                  Say('  decrypt-data: --extract writes files and is not done when the results go to a sink')
                else
                begin
                  LSolveDir := Target('{name}.decrypt');
                  TDirectory.CreateDirectory(LSolveDir);
                  LPartFile := TPath.Combine(LSolveDir, Format('block%d_hit%d.bin', [LSolveIndex + 1, LSolveHit + 1]));
                  TFile.WriteAllBytes(LPartFile, LSolveHits[LSolveHit].Output);
                  Wrote(LPartFile);
                end;
              end;
            end;
            if Length(LSolveHits) > 0 then
              Say(Format('  decrypt-data: %s: %s with %s%s', [LSolveBlocks[LSolveIndex].Name, LSolveHits[0].Kind, LSolveHits[0].Method,
                IfThen(LSolveHits[0].KeyText <> '', ', key ' + LSolveHits[0].KeyText, '')]));
          end;
          if LSolveFound = 0 then
            Say(Format('  decrypt-data: %d block(s) read, nothing decoded', [Length(LSolveBlocks)]))
          else
          begin
            LTarget := Target('{name}.decrypt.txt');
            WriteUtf8(LTarget, LSolveReportText);
            Wrote(LTarget);
            if LSolveDecoded <> '' then
            begin
              LTarget := Target('{name}.decrypt.decoded.txt');
              WriteUtf8(LTarget, LSolveDecoded);
              Wrote(LTarget);
            end;
          end;
        end;
      end
      else if LStep.Verb = 'nsis' then
      begin
        // an NSIS installer: the header (the script as a table of texts) is unpacked in memory and its texts are written as a list: addresses, files, plugin calls, commands.
        // The files that the installer carries are not unpacked. Nothing is run.
        // option --extract: the programs and scripts of the installer are written as <name>.nsis\<n>_<name>.bin (a .bin: nothing that starts by a double click) and the flow
        // runs on each of them after the steps of this file (like embedded --extract). The files are unpacked here (NativeLens.Nsis); when that does not work (a version or
        // a compression that is not read) 7z.exe is asked, when it is on the computer (NativeLens.SevenZip). Nothing of the installer is run.
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        // a file that is not an NSIS installer says nothing here (the step is in the default flow for every PE file)
        if NsisRead(LBytes, LNsis) then
        begin
          if LNsis.Note <> '' then
            Say('  nsis: ' + LNsis.Note);
          if Length(LNsis.Texts) > 0 then
          begin
            Say(Format('  nsis: header %s, %d bytes, %d texts, %d files', [LNsis.Method, Length(LNsis.Header), Length(LNsis.Texts), Length(LNsis.Files)]));
            LTarget := Target('{name}.nsis.txt');
            WriteUtf8(LTarget, NsisReportText(LNsis));
            Wrote(LTarget);
          end;
          if LExtract then
          begin
            if Assigned(GSink) then
              Say('  nsis: --extract writes files and is not done when the results go to a sink')
            else
            begin
              LPartDir := Target('{name}.nsis');
              LNsisFiles := nil;
              if NsisExtract(LBytes, LNsis, 1024 * 1024 * 1024, LNsisFiles, LNsisNote) then
              begin
                Say('  nsis: ' + LNsisNote);
                if GEmbedSeen = nil then
                  GEmbedSeen := TStringList.Create;
                TDirectory.CreateDirectory(LPartDir);
                for LNsisIndex := 0 to High(LNsisFiles) do
                begin
                  LHash := THashSHA2.Create;
                  LHash.Update(LNsisFiles[LNsisIndex].Data);
                  LNsisHash := LHash.HashAsString;
                  if GEmbedSeen.IndexOf(LNsisHash) >= 0 then
                    Continue;
                  GEmbedSeen.Add(LNsisHash);
                  LPartFile := TPath.Combine(LPartDir, Format('%d_%s.bin', [LNsisIndex + 1, NsisSafeFileName(LNsisFiles[LNsisIndex].Name)]));
                  TFile.WriteAllBytes(LPartFile, LNsisFiles[LNsisIndex].Data);
                  Wrote(LPartFile);
                  AddTo(LParts, LPartFile);
                end;
              end
              else
              begin
                Say('  nsis: not unpacked here (' + LNsisNote + '); asking 7z.exe');
                LSeven := SevenZipExtractPrograms(AFile, LPartDir, 1024 * 1024 * 1024, 300);
                Say('  nsis: ' + LSeven.Note);
                for LNsisIndex := 0 to High(LSeven.Files) do
                begin
                  Wrote(LSeven.Files[LNsisIndex]);
                  AddTo(LParts, LSeven.Files[LNsisIndex]);
                end;
              end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'autoit' then
      begin
        // the script of a program that AutoIt compiled: read from the file as bytes (nothing is run), the files that it carries are only listed
        LBytes := TFile.ReadAllBytes(AFile);
        if not AutoItExtract(LBytes, LAutoItems, LAutoNote) then
          Say('  autoit: ' + LAutoNote)
        else
        begin
          if LAutoNote <> '' then
            Say('  autoit: ' + LAutoNote);
          LList := TStringList.Create;
          try
            for J := 0 to High(LAutoItems) do
            begin
              LHash := THashSHA2.Create;
              if Length(LAutoItems[J].Data) > 0 then LHash.Update(LAutoItems[J].Data);
              LList.Add(Format('#%d  %s  |  %s  |  %d bytes  stored %d  checksum %s%s%s  sha256 %s', [J + 1, LAutoItems[J].Tag, LAutoItems[J].Path, Length(LAutoItems[J].Data),
                LAutoItems[J].PackedSize, IfThen(LAutoItems[J].Skipped, 'n/a', IfThen(LAutoItems[J].CrcOk, 'ok', 'WRONG')), IfThen(LAutoItems[J].Compressed, '  compressed', ''),
                IfThen(LAutoItems[J].Skipped, '  (skipped)', ''), IfThen(Length(LAutoItems[J].Data) > 0, LHash.HashAsString, '-')]));
            end;
            LTarget := Target('{name}.autoit.txt');
            WriteUtf8(LTarget, LList.Text);
            Wrote(LTarget);
          finally
            LList.Free;
          end;
          LAutoIndex := AutoItScriptIndex(LAutoItems);
          if LAutoIndex < 0 then
            Say('  autoit: the container holds no script')
          else if not AutoItScriptText(LAutoItems[LAutoIndex], LAutoText, LAutoNote) then
            Fail('the script could not be read: ' + LAutoNote)
          else
          begin
            if LAutoNote <> '' then
              Say('  autoit: ' + LAutoNote);
            LTarget := Target('{name}.au3');
            CacheResult(LTarget, ValidUtf16(LAutoText));
            if Assigned(GSink) then
              GSink(ExtractFileName(LTarget), ValidUtf16(LAutoText))
            else
            begin
              TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(LTarget)));
              TFile.WriteAllText(LTarget, ValidUtf16(LAutoText), TUTF8Encoding.Create(True));
            end;
            Wrote(LTarget);
            // a function of the script that decrypts its texts: the script with the texts in place, and the files that it carries read through the same function
            LAutoRead := ReadAutoItScript(LAutoText);
            if LAutoRead.Aliased > 0 then
              Say(Format('  autoit: %d calls through an alias of Execute were replaced by the function names', [LAutoRead.Aliased]));
            if LAutoRead.Hidden <> '' then
              Say('  autoit: ' + LAutoRead.Hidden);
            if (LAutoRead.FunctionName <> '') or (LAutoRead.Aliased > 0) then
            begin
              LTarget := Target('{name}.decoded.au3');
              WriteUtf8(LTarget, ValidUtf16(LAutoRead.Decoded));
              Wrote(LTarget);
              if LAutoRead.FunctionName <> '' then
                Say(Format('  autoit: the function %s decrypts the texts of the script (key %d, step %d); %d texts replaced', [LAutoRead.FunctionName, LAutoRead.Key, LAutoRead.Step, LAutoRead.Replaced]));
              if LAutoRead.FunctionName <> '' then
              for J := 0 to High(LAutoItems) do
                if (J <> LAutoIndex) and (Length(LAutoItems[J].Data) > 0) then
                begin
                  if DecryptAutoItFile(LAutoItems[J].Data, LAutoRead.Key, LAutoRead.Step, LSlice) then
                  begin
                    LTarget := Target('{name}.autoit-' + IntToStr(J + 1) + '.decrypted.bin');
                    TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(LTarget)));
                    TFile.WriteAllBytes(LTarget, LSlice);
                    Wrote(LTarget);
                    Say(Format('  autoit: the file %s of the script decrypts to %d bytes (a program or the hex text of one)', [LAutoItems[J].Path, Length(LSlice)]));
                  end;
                end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'yara' then
      begin
        // YARA rules of a folder (the argument of the step, else "rules" next to the program), compiled once for the whole run; the file is only read as bytes
        LYaraFolder := LArg;
        // the argument is the folder of the rules, not the target of the result (Target would take it for the file to write)
        LArg := '';
        if LYaraFolder = '' then
          LYaraFolder := DefaultYaraFolder;
        if (GYara = nil) or not SameText(GYara.Folder, LYaraFolder) then
        begin
          FreeAndNil(GYara);
          GYara := TYaraSession.Create;
          if not GYara.Load(LYaraFolder, LYaraNote) then
          begin
            GYaraNote := LYaraNote;
            GYaraBroken := GYara.RulesBroken;
            FreeAndNil(GYara);
          end
          else
          begin
            GYaraNote := '';
            Say(Format('  yara: %d rule file(s) loaded from %s%s', [GYara.FilesLoaded, LYaraFolder, IfThen(GYara.FilesSkipped > 0, ', ' + IntToStr(GYara.FilesSkipped) + ' skipped', '')]));
            for LYaraIndex := 0 to GYara.Notes.Count - 1 do
              Say('  yara: skipped ' + GYara.Notes[LYaraIndex]);
          end;
        end;
        if GYara = nil then
        begin
          // said once for the run, not for every file
          if not GYaraWarned then
            Say('  yara: ' + GYaraNote);
          GYaraWarned := True;
          // rules that are there but do not compile are a failure of the step (a missing library or folder stays a note: the default flow has a yara step for every program)
          if GYaraBroken then
            Fail('yara: ' + GYaraNote);
        end
        else
        begin
          LBytes := TFile.ReadAllBytes(AFile);
          LYaraMatches := GYara.Scan(LBytes);
          if Length(LYaraMatches) = 0 then
            Say('  yara: no rule matched')
          else
          begin
            LYaraNames := '';
            for LYaraIndex := 0 to High(LYaraMatches) do
              LYaraNames := LYaraNames + IfThen(LYaraNames <> '', ', ') + LYaraMatches[LYaraIndex].RuleName;
            Say(Format('  yara: %d rule(s): %s', [Length(LYaraMatches), LYaraNames]));
            LTarget := Target('{name}.yara.txt');
            WriteUtf8(LTarget, YaraReportText(AFile, LYaraMatches, GYara.FilesLoaded));
            Wrote(LTarget);
          end;
        end;
      end
      else if LStep.Verb = 'capa' then
      begin
        // capa of Mandiant (Apache 2.0) is not part of NativeLens: it is run from where the user put it (tools\capa\capa.exe next to the program, paths.capa of settings.json, the search path). It reads
        // the file; the JSON that it writes is kept as <name>.capa.json and the rules that matched become facts of the hypotheses. Without capa the step says so once and goes on.
        // capa takes many minutes on large files (a Go program carries its whole run time), so it runs only when it is asked for. capa.mode: off (default), limit (files up
        // to capa.maxMb) or always
        LCapaMode := LowerCase(ConfigText('capa.mode', 'off'));
        if ConfigFlag('capa.force') then
          LCapaMode := 'always';
        if (LCapaMode <> 'off') and (LCapaMode <> 'limit') and (LCapaMode <> 'always') then
          raise Exception.Create('capa.mode must be off, limit or always, not "' + LCapaMode + '"');
        LCapaMaxMb := ConfigInt('capa.maxMb', 8, 1, 4096);
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--force' then LCapaMode := 'always'
          else if (LOption = '--max-mb') and (Trim(LArg) <> '') then
          begin
            // the number is the first word; other options can follow it
            LCapaNumber := Trim(LArg);
            LArg := '';
            if Pos(' ', LCapaNumber) > 0 then
            begin
              LArg := Trim(Copy(LCapaNumber, Pos(' ', LCapaNumber) + 1, MaxInt));
              LCapaNumber := Copy(LCapaNumber, 1, Pos(' ', LCapaNumber) - 1);
            end;
            if LCapaMode = 'off' then
              LCapaMode := 'limit';
            LCapaMaxMb := StrToInt64Def(LCapaNumber, -1);
            if LCapaMaxMb < 1 then
              raise Exception.Create('--max-mb needs a number of at least 1');
          end
          else
            raise Exception.Create('unknown option ' + LOption + ' (--force --max-mb <n>)');
        end;
        LToolExe := '';
        if LCapaMode <> 'off' then
          LToolExe := FindExternalTool(etCapa);
        if LToolExe <> '' then
        begin
          LCapaStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
          try
            LCapaSize := LCapaStream.Size;
          finally
            LCapaStream.Free;
          end;
        end
        else
          LCapaSize := 0;
        if LCapaMode = 'off' then
        begin
          if not GCapaWarned then
            Say('  capa: not run: it is off (--capa of NativeLens.Auto: files up to the size limit, --capa-always: every file, or capa.mode in settings.json)');
          GCapaWarned := True;
        end
        else if (LToolExe <> '') and (LCapaMode = 'limit') and (LCapaSize > LCapaMaxMb * 1024 * 1024) then
          Say(Format('  capa: not run: the file has %.1f MB, more than %d MB (run it with "capa --force", --capa-always of NativeLens.Auto, or capa.mode always in settings.json)',
            [LCapaSize / (1024 * 1024), LCapaMaxMb]))
        else if LToolExe = '' then
        begin
          if not GCapaWarned then
            Say('  capa: not run: capa is not installed (capa.exe in the folder tools\capa next to the program, or paths.capa of settings.json)');
          GCapaWarned := True;
        end
        else if Assigned(GSink) then
          Say('  capa: not run when the results go to a sink')
        else
        begin
          LTarget := Target('{name}.capa.json');
          TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(LTarget)));
          LToolArgs := '-j';
          LToolRules := FindCapaRules(LToolExe);
          if LToolRules <> '' then
            LToolArgs := LToolArgs + ' -r "' + LToolRules + '"';
          LToolArgs := LToolArgs + ' "' + AFile + '"';
          if not RunExternalTool(LToolExe, LToolArgs, '', LTarget, LTarget + '.err', 900000, LToolCode, LToolNote) then
            Say('  capa: ' + LToolNote)
          else
          begin
            LToolText := '';
            if FileExists(LTarget) then
              LToolText := TFile.ReadAllText(LTarget, TEncoding.UTF8);
            if not ReadCapaJson(LToolText, LCapaRules, LCapaVersion) then
              Say(Format('  capa: ended with code %d and wrote no result (%s)', [LToolCode, LTarget + '.err']))
            else
            begin
              if FileExists(LTarget + '.err') and (Trim(TFile.ReadAllText(LTarget + '.err')) = '') then
                TFile.Delete(LTarget + '.err');
              CacheResult(LTarget, LToolText);
              Wrote(LTarget);
              Say(Format('  capa %s: %d rule(s) matched', [LCapaVersion, Length(LCapaRules)]));
            end;
          end;
        end;
      end
      else if LStep.Verb = 'exiftool' then
      begin
        // ExifTool of Phil Harvey (Perl Artistic License or GPL) is not part of NativeLens: it is run from where the user put it (tools\exiftool\exiftool.exe with its folder
        // exiftool_files, paths.exiftool of settings.json, the search path). It reads the file; the tags that say something about the maker (author, program, times, camera, GPS) are kept as
        // <name>.exiftool.json and <name>.exiftool.txt. Without ExifTool the step says so once and goes on.
        LToolExe := FindExternalTool(etExifTool);
        if LToolExe = '' then
        begin
          if not GExifWarned then
            Say('  exiftool: not run: ExifTool is not installed (exiftool.exe with the folder exiftool_files in the folder tools\exiftool next to the program, or paths.exiftool of settings.json)');
          GExifWarned := True;
        end
        else if Assigned(GSink) then
          Say('  exiftool: not run when the results go to a sink')
        else
        begin
          LTarget := Target('{name}.exiftool.json');
          TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(LTarget)));
          if not RunExternalTool(LToolExe, '-j -G -a "' + AFile + '"', '', LTarget, LTarget + '.err', 300000, LToolCode, LToolNote) then
            Say('  exiftool: ' + LToolNote)
          else
          begin
            LToolText := '';
            if FileExists(LTarget) then
              LToolText := TFile.ReadAllText(LTarget, TEncoding.UTF8);
            if not ReadExifToolJson(LToolText, LExifTags) then
              Say(Format('  exiftool: ended with code %d and wrote no result (%s)', [LToolCode, LTarget + '.err']))
            else
            begin
              if FileExists(LTarget + '.err') and (Trim(TFile.ReadAllText(LTarget + '.err')) = '') then
                TFile.Delete(LTarget + '.err');
              CacheResult(LTarget, LToolText);
              Wrote(LTarget);
              LToolOut := Target('{name}.exiftool.txt');
              WriteUtf8(LToolOut, ExifToolText(LExifTags));
              CacheResult(LToolOut, ExifToolText(LExifTags));
              Wrote(LToolOut);
              Say(Format('  exiftool: %d metadata tag(s)', [Length(LExifTags)]));
            end;
          end;
        end;
      end
      else if LStep.Verb = 'floss' then
      begin
        // FLOSS of Mandiant (Apache 2.0) is not part of NativeLens: it is run from where the user put it (tools\floss\floss.exe next to the program, paths.floss of settings.json, the search
        // path). It reads the file (no static strings: the report of NativeLens has them); the texts that the program builds or decrypts when it runs are kept as <name>.floss.txt
        // and the JSON as <name>.floss.json. They are read by the steps ioc and hypotheses. Without FLOSS the step says so once and goes on.
        LToolExe := FindExternalTool(etFloss);
        if LToolExe = '' then
        begin
          if not GFlossWarned then
            Say('  floss: not run: FLOSS is not installed (floss.exe in the folder tools\floss next to the program, or paths.floss of settings.json)');
          GFlossWarned := True;
        end
        else if Assigned(GSink) then
          Say('  floss: not run when the results go to a sink')
        else
        begin
          LTarget := Target('{name}.floss.json');
          TDirectory.CreateDirectory(ExtractFilePath(ExpandFileName(LTarget)));
          LToolArgs := '"' + AFile + '" -j -q --no-string-type static';
          if not RunExternalTool(LToolExe, LToolArgs, '', LTarget, LTarget + '.err', 1800000, LToolCode, LToolNote) then
            Say('  floss: ' + LToolNote)
          else
          begin
            LToolText := '';
            if FileExists(LTarget) then
              LToolText := TFile.ReadAllText(LTarget, TEncoding.UTF8);
            if not ReadFlossJson(LToolText, LFlossStrings, LFlossVersion, LFlossLanguage) then
              Say(Format('  floss: ended with code %d and wrote no result (%s)', [LToolCode, LTarget + '.err']))
            else
            begin
              if FileExists(LTarget + '.err') and (Trim(TFile.ReadAllText(LTarget + '.err')) = '') then
                TFile.Delete(LTarget + '.err');
              CacheResult(LTarget, LToolText);
              Wrote(LTarget);
              LToolText := FlossText(LFlossStrings);
              if LToolText <> '' then
              begin
                LToolOut := Target('{name}.floss.txt');
                WriteUtf8(LToolOut, LToolText);
                CacheResult(LToolOut, LToolText);
                Wrote(LToolOut);
              end;
              Say(Format('  floss %s: %d text(s) built at run time%s', [LFlossVersion, Length(LFlossStrings),
                IfThen(LFlossLanguage > 0, Format(', %d language strings (Go/Rust) not listed', [LFlossLanguage]), '')]));
            end;
          end;
        end;
      end
      else if LStep.Verb = 'themida' then
      begin
        // a program protected by Themida / WinLicense: unthemidator (the program of someone else, not part of NativeLens: tools\unthemidator\unthemidator.exe next to the program,
        // paths.unthemidator of settings.json, the search path) is run on it. It emulates the protection and does not run the file. Its result (the unpacked program) is kept as
        // <name>.unpacked\part1_<hash>.bin with --extract and gets its own run of the flow; the imports and the VM entry points go to <name>.themida-imports.json and -vms.json.
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        LThemidaKind := ClassifyPe(LBytes);
        LThemidaPacked := False;
        for J := 0 to High(LThemidaKind.Packers) do
          if ContainsText(LThemidaKind.Packers[J], 'themida') or ContainsText(LThemidaKind.Packers[J], 'winlicense') then
            LThemidaPacked := True;
        LToolExe := FindExternalTool(etUnthemidator);
        if Pos('.unpacked' + PathDelim, AFile) > 0 then
          Say('  themida: not run: this file is the result of an unpack already')
        else if not LThemidaPacked then
          Say('  themida: not run: the file is not marked as Themida / WinLicense')
        else if LToolExe = '' then
        begin
          if not GThemidaWarned then
            Say('  themida: not run: unthemidator is not installed (unthemidator.exe in the folder tools\unthemidator next to the program, or paths.unthemidator of settings.json)');
          GThemidaWarned := True;
        end
        else if Assigned(GSink) then
          Say('  themida: not run when the results go to a sink')
        else
        begin
          LPartDir := Target('{name}.unpacked');
          TDirectory.CreateDirectory(LPartDir);
          LThemidaRaw := TPath.Combine(LPartDir, 'themida_raw.bin');
          if FileExists(LThemidaRaw) then
            TFile.Delete(LThemidaRaw);
          LToolOut := Target('{name}.themida.txt');
          LToolArgs := '--out-file "' + LThemidaRaw + '" --imports-file "' + Target('{name}.themida-imports.json') + '" --vms-file "' + Target('{name}.themida-vms.json') + '" "' + AFile + '"';
          if not RunExternalTool(LToolExe, LToolArgs, '', LToolOut, LToolOut + '.err', 900000, LToolCode, LToolNote) then
            Say('  themida: ' + LToolNote)
          else
          begin
            Wrote(LToolOut);
            if FileExists(LToolOut + '.err') and (Trim(TFile.ReadAllText(LToolOut + '.err')) = '') then
              TFile.Delete(LToolOut + '.err');
            if not FileExists(LThemidaRaw) then
              Say(Format('  themida: unthemidator ended with code %d and wrote no program (%s)', [LToolCode, LToolOut]))
            else
            begin
              LThemidaBytes := TFile.ReadAllBytes(LThemidaRaw);
              LInner := ClassifyPeDeep(LThemidaBytes);
              LHash := THashSHA2.Create;
              LHash.Update(LThemidaBytes);
              LPartHash := LHash.HashAsString;
              Say(Format('  themida: unpacked to %d bytes (%s)', [Length(LThemidaBytes), IfThen(LInner.Valid, PeKindText(LInner), 'not a complete PE file')]));
              LPartFile := TPath.Combine(LPartDir, Format('part1_%s.bin', [Copy(LPartHash, 1, 8)]));
              if FileExists(LPartFile) then
                TFile.Delete(LPartFile);
              TFile.Move(LThemidaRaw, LPartFile);
              if GEmbedSeen = nil then
                GEmbedSeen := TStringList.Create;
              if LExtract and (GEmbedSeen.IndexOf(LPartHash) < 0) then
              begin
                GEmbedSeen.Add(LPartHash);
                Wrote(LPartFile);
                AddTo(LParts, LPartFile);
              end
              else if LExtract then
                Say('  themida: the program was read already (same SHA-256)');
            end;
          end;
        end;
      end
      else if LStep.Verb = 'matlab' then
      begin
        // the archive of the MATLAB Compiler behind the program: read from the bytes, nothing is unpacked to the disk and nothing is run. The licence number, the
        // identifiers and the signature of the manifest are not taken over.
        LBytes := TFile.ReadAllBytes(AFile);
        if not ReadMatlabArchive(LBytes, LMatlab) then
          Say('  matlab: ' + LMatlab.Note)
        else
        begin
          LList := TStringList.Create;
          try
            LList.Text := MatlabSummary(LMatlab);
            LList.Add('');
            LList.Add('size (unpacked) | stored | protected .m | name');
            for J := 0 to High(LMatlab.Entries) do
            begin
              LList.Add(Format('%d | %d | %s | %s', [LMatlab.Entries[J].Size, LMatlab.Entries[J].PackedSize, IfThen(LMatlab.Entries[J].Guarded, 'yes', ''), LMatlab.Entries[J].Name]));
            end;
            // the programs and libraries inside: their kind and checksum
            LList.Add('');
            LList.Add('programs and libraries in the archive:');
            for J := 0 to High(LMatlab.Entries) do
              if MatchText(LowerCase(ExtractFileExt(LMatlab.Entries[J].Name)), ['.dll', '.exe', '.mexw64', '.mexw32', '.sys']) and
                MatlabEntryData(LBytes, LMatlab.Entries[J], 256 * 1024 * 1024, LEntryData) then
              begin
                LEntryKind := ClassifyPeDeep(LEntryData);
                LList.Add(Format('%s  %d bytes  %s  sha256 %s', [LMatlab.Entries[J].Name, Length(LEntryData),
                  IfThen(LEntryKind.Valid, PeKindText(LEntryKind), 'not a PE file'), Sha256Hex(LEntryData)]));
              end;
            LTarget := Target('{name}.matlab.txt');
            WriteUtf8(LTarget, LList.Text);
            Wrote(LTarget);
          finally
            LList.Free;
          end;
          Say(Format('  matlab: %s, %d entries, %d of %d .m files protected', [IfThen(LMatlab.Release <> '', 'release ' + LMatlab.Release, 'MATLAB Compiler'),
            Length(LMatlab.Entries), LMatlab.ProtectedCount, LMatlab.ProtectedCount + LMatlab.PlainSourceCount]));
        end;
      end
      else if LStep.Verb = 'pseudo' then
      begin
        // the routines of the file as Pascal-like text: the code is read and turned into statements (if, while, for, try); what cannot be said stays a comment with the
        // instruction. Options: --rva <hex> one routine, --max <n> (300), --named, --skip-thunks (routines that only jump are not counted), --app (only the code of the program, not the libraries; file {name}.pseudo-app.pas), --addresses, --catalogs <folder>. Nothing is run.
        LPseudoOptions := DefaultPseudoRunOptions;
        LKbFile := '';
        LKbProfile := '';
        LKbOff := False;
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--named' then LPseudoOptions.OnlyNamed := True
          else if LOption = '--addresses' then LPseudoOptions.ShowAddresses := True
          else if LOption = '--skip-thunks' then LPseudoOptions.SkipThunks := True
          else if LOption = '--app' then LPseudoOptions.AppOnly := True
          else if LOption = '--ai' then LPseudoOptions.AiExport := True
          else if LOption = '--exact' then LPseudoOptions.Exact := True
          else if (LOption = '--rva') or (LOption = '--max') or (LOption = '--catalogs') or (LOption = '--kb') or (LOption = '--kb-profile') then
          begin
            // the value is the next word
            LPseudoSpace := Pos(' ', LArg);
            if LPseudoSpace = 0 then
            begin
              LPseudoValue := LArg;
              LArg := '';
            end
            else
            begin
              LPseudoValue := Copy(LArg, 1, LPseudoSpace - 1);
              LArg := Trim(Copy(LArg, LPseudoSpace + 1, MaxInt));
            end;
            // a value that is not a number is an error, not "all routines"
            if LOption = '--rva' then
            begin
              if not TryStrToInt64('$' + LPseudoValue, LPseudoNumber) or (LPseudoNumber <= 0) or (LPseudoNumber > High(Cardinal)) then
                raise Exception.Create('--rva needs a hexadecimal address above 0, not "' + LPseudoValue + '"');
              LPseudoOptions.Rva := Cardinal(LPseudoNumber);
            end
            else if LOption = '--max' then
            begin
              if not TryStrToInt64(LPseudoValue, LPseudoNumber) or (LPseudoNumber <= 0) or (LPseudoNumber > 1000000) then
                raise Exception.Create('--max needs a number from 1 to 1000000, not "' + LPseudoValue + '"');
              LPseudoOptions.MaxRoutines := Integer(LPseudoNumber);
            end
            else if (LOption = '--kb') and SameText(LPseudoValue, 'off') then
              LKbOff := True
            else if LOption = '--kb' then
            begin
              if (LPseudoValue = '') or not FileExists(LPseudoValue) then
                raise Exception.Create('--kb needs a knowledge base file (.nlkb) that exists, not "' + LPseudoValue + '"');
              LKbFile := LPseudoValue;
            end
            else if LOption = '--kb-profile' then
              LKbProfile := LPseudoValue
            else
            begin
              if (LPseudoValue = '') or not DirectoryExists(LPseudoValue) then
                raise Exception.Create('--catalogs needs a folder that exists, not "' + LPseudoValue + '"');
              LPseudoOptions.CatalogFolder := LPseudoValue;
            end;
          end
          else
            raise Exception.Create('unknown option ' + LOption + ' (--rva <hex> --max <n> --named --skip-thunks --app --addresses --catalogs <folder> --ai --exact --kb <file.nlkb|off> --kb-profile <name>)');
        end;
        LBytes := TFile.ReadAllBytes(AFile);
        if LPseudoOptions.AiExport then
        begin
          // --ai: every routine of the file, written for an outside reader into the folder {name}.ai (see NativeLens.Pseudo.Export); the hash and the kind go into its facts
          LPseudoOptions.AiFileName := ExtractFileName(AFile);
          LPseudoOptions.AiSha256 := Sha256Hex(LBytes);
          LPseudoOptions.AiKind := Result.Kind;
        end;
        {$IFDEF NL_KB}
        // the file: the switch, else the option knowledgeBase.file of settings.json, else the kb folder next to the program (see NativeLens.KbPath); --kb off uses none
        if LKbOff then
          LKbFile := ''
        else
        begin
          LLensSettings := TLensSettings.Load;
          LKbFile := ResolveKbFile(LKbFile, LLensSettings.KbFile, LKbSource, LKbWarning);
          if LKbProfile = '' then
            LKbProfile := LLensSettings.KbProfile;
          if LKbWarning <> '' then
            Say('  pseudo: ' + LKbWarning);
          if (LKbFile <> '') and (LKbSource <> ksSwitch) then
            Say('  pseudo: knowledge base from ' + KbSourceText(LKbSource) + ': ' + LKbFile);
        end;
        if LKbFile <> '' then
        begin
          // candidates from the knowledge base go into the header of each routine (advisory, never the name); the file must be a snapshot that NativeLensKB made
          if (GKbHints = nil) or not SameText(GKbOpenFile, LKbFile) or not SameText(GKbOpenProfile, LKbProfile) then
          begin
            FreeAndNil(GKbHints);
            Say('  pseudo: opening the knowledge base ' + LKbFile + ' (builds its index)');
            GKbHints := TKbHints.Create(LKbFile, LKbProfile);
            GKbOpenFile := LKbFile;
            GKbOpenProfile := LKbProfile;
          end;
          LPseudoOptions.KbLookup := GKbHints.Hint;
          LPseudoOptions.KbNameLookup := GKbHints.NameOf;
        end;
        {$ELSE}
        if (LKbFile <> '') and not LKbOff then
          Say('  pseudo: --kb is ignored, this program was built without the knowledge base (define NL_KB, see kb\README.md)');
        {$ENDIF}
        LPseudoText := PseudoPascalOfFile(LBytes, LPseudoOptions, LPseudoStats, LPseudoNote);
        if LPseudoStats.Lifted > 0 then
        begin
          LSeenImports := LPseudoStats.CodeImports;
          LSeenStrings := LPseudoStats.CodeStrings;
          LSeenNames := LPseudoStats.CodeNames;
        end;
        if LPseudoStats.Lifted = 0 then
        begin
          // nothing was made: the reason is a failure of the step when routines were tried, or when a routine was asked for by its address
          Say('  pseudo: no routine was lifted (' + PseudoStatsText(LPseudoStats) + ')' + IfThen(LPseudoNote <> '', '; ' + Trim(LPseudoNote), ''));
          if (LPseudoStats.Failed > 0) or (LPseudoOptions.Rva <> 0) then
            Fail('no routine was lifted: ' + PseudoStatsText(LPseudoStats) + IfThen(LPseudoNote <> '', '; ' + Trim(LPseudoNote), ''));
        end
        else if LPseudoOptions.AiExport then
        begin
          // the files of the export, in the folder {name}.ai; the text of all routines is in routines-NN.pas (not a second time as .pseudo.pas)
          for LAiIndex := 0 to High(LPseudoStats.ExportFiles) do
          begin
            LTarget := Target('{name}.ai\' + LPseudoStats.ExportFiles[LAiIndex].Name);
            WriteUtf8(LTarget, LPseudoStats.ExportFiles[LAiIndex].Text);
            Wrote(LTarget);
          end;
          Say('  pseudo --ai: ' + LPseudoStats.ExportSummary);
          if LPseudoStats.Failed > 0 then
            Fail(IntToStr(LPseudoStats.Failed) + ' routine(s) could not be lifted, for example ' + LPseudoStats.Failures[0]);
        end
        else
        begin
          if LPseudoOptions.AppOnly then
            LTarget := Target('{name}.pseudo-app.pas')
          else
            LTarget := Target('{name}.pseudo.pas');
          WriteUtf8(LTarget, LPseudoText);
          Wrote(LTarget);
          // the index of the routines (JSON Lines): the call graph, the references and how well each routine was read
          if LPseudoStats.IndexJsonl <> '' then
          begin
            if LPseudoOptions.AppOnly then
              LTarget := Target('{name}.pseudo-app-index.jsonl')
            else
              LTarget := Target('{name}.pseudo-index.jsonl');
            WriteUtf8(LTarget, LPseudoStats.IndexJsonl);
            Wrote(LTarget);
          end;
          Say('  pseudo: ' + PseudoStatsText(LPseudoStats));
          // the routines that failed do not make the step succeed quietly
          if LPseudoStats.Failed > 0 then
            Fail(IntToStr(LPseudoStats.Failed) + ' routine(s) could not be lifted, for example ' + LPseudoStats.Failures[0]);
        end;
      end
      else if LStep.Verb = 'ai-bundle' then
      begin
        // The entry text for an outside reader, made from the result files that the steps before wrote for this file (pe-report md, hypotheses, yara, pseudo --ai) and from
        // the imports of the file. A part whose step did not run is left out and the text says so. Nothing is run.
        LAiInput := Default(TAiReportInput);
        LAiInput.Name := ExtractFileName(AFile);
        LAiInput.Kind := Result.Kind;
        LAiInput.PeReportMd := ReadResult(ExtractFileName(AFile) + '.report.md');
        LAiInput.HypothesesTxt := ReadResult(ExtractFileName(AFile) + '.hypotheses.txt');
        LAiInput.YaraTxt := ReadResult(ExtractFileName(AFile) + '.yara.txt');
        LAiInput.NsisTxt := ReadResult(ExtractFileName(AFile) + '.nsis.txt');
        LAiInput.InstallerTxt := ReadResult(ExtractFileName(AFile) + '.installer.txt');
        LAiInput.StringsTxt := ReadResult(ExtractFileName(AFile) + '.strings.txt');
        LAiInput.Facts := ReadResult('facts.txt');
        LAiInput.Triage := ReadResult('triage.md');
        LAiInput.Telling := ReadResult('telling-strings.txt');
        LAiInput.Unresolved := ReadResult('unresolved.txt');
        LAiInput.ImportsCalled := ReadResult('imports-called.txt');
        // a .NET assembly has no machine code to lift: the net step (<name>.net.json) is what reads it
        LAiInput.BlobsTxt := ReadResult(ExtractFileName(AFile) + '.blobs.txt');
        LAiInput.NetSummary := NetAiSummary(ReadResult(ExtractFileName(AFile) + '.net.json'));
        LAiInput.FolderName := ExtractFileName(ExpandFileName(ExtractFilePath(Target('{name}.ai\x'))));
        try
          LPeInfo := AnalyzePeFile(AFile, False);
          if LPeInfo.Parsed then
          begin
            SetLength(LAiInput.Imports, Length(LPeInfo.Imports));
            for LAiIndex := 0 to High(LPeInfo.Imports) do
            begin
              LAiInput.Imports[LAiIndex].Name := LPeInfo.Imports[LAiIndex].DllName;
              LAiInput.Imports[LAiIndex].Functions := LPeInfo.Imports[LAiIndex].Functions;
            end;
          end;
        except
          on E: Exception do
            Say('  ai-bundle: the imports could not be read: ' + E.Message);
        end;
        if LAiInput.Facts <> '' then
        begin
          SetLength(LAiInput.FileNotes, Length(LAiInput.FileNotes) + 1);
          LAiInput.FileNotes[High(LAiInput.FileNotes)] := '`routines-01.pas`, `routines-02.pas` ... - the pseudo-Pascal of the routines of the program, in parts, with the address of each statement';
        end;
        LAiNames := AiFileNames;
        for LAiIndex := 0 to High(LAiNames) do
          if (ReadResult(LAiNames[LAiIndex]) <> '') and (AiFileNote(LAiNames[LAiIndex]) <> '') then
          begin
            SetLength(LAiInput.FileNotes, Length(LAiInput.FileNotes) + 1);
            LAiInput.FileNotes[High(LAiInput.FileNotes)] := AiFileNote(LAiNames[LAiIndex]);
          end;
        // how much the tool could see: "no hypothesis" must not be read as "harmless" (NativeLens.Visibility)
        LImportCount := 0;
        for LAiIndex := 0 to High(LAiInput.Imports) do
          Inc(LImportCount, Length(LAiInput.Imports[LAiIndex].Functions));
        LVisibilityInput := Default(TVisibilityInput);
        LVisibilityInput.FactsText := LAiInput.Facts;
        LVisibilityInput.PeReportMd := LAiInput.PeReportMd;
        LVisibilityInput.HypothesesText := LAiInput.HypothesesTxt;
        LVisibilityInput.TellingText := LAiInput.Telling;
        LVisibilityInput.ImportFunctions := LImportCount;
        LVisibilityInput.DecryptedTexts := LDecryptedCount;
        LAiInput.VisibilityTxt := VisibilityText(AnalysisVisibility(LVisibilityInput));
        // the texts that decrypt-strings made readable go into the folder of the bundle, so that an outside reader has them with the rest
        if LAiInput.StringsTxt <> '' then
        begin
          LTarget := Target('{name}.ai\decrypted-strings.txt');
          WriteUtf8(LTarget, LAiInput.StringsTxt);
          Wrote(LTarget);
          SetLength(LAiInput.FileNotes, Length(LAiInput.FileNotes) + 1);
          LAiInput.FileNotes[High(LAiInput.FileNotes)] := '`decrypted-strings.txt` - the texts that the program keeps encrypted, decrypted from the bytes by trying easy ways (XOR with a key in the data, one-byte ways)';
        end;
        LTarget := Target('{name}.ai\AI-REPORT.md');
        WriteUtf8(LTarget, BuildAiReport(LAiInput));
        Wrote(LTarget);
        Say('  ai-bundle: ' + IfThen(LAiInput.Facts <> '', 'with the reading of the code', 'without the reading of the code (no pseudo --ai step before it)'));
      end
      else if LStep.Verb = 'hypotheses' then
      begin
        // what the facts of the file carry as statements to check (capabilities, structure, signature, packer, embedded files, time stamps, strings and the
        // YARA matches of an earlier yara step), each with the evidence for it, against it and what is missing. The decisions of the analyst for this file
        // (SHA-256) are read from the hypotheses folder of the program data and never written here. Nothing is run.
        LHypoFolder := DefaultHypothesesFolder;
        LHypoCode := False;
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--no-states' then LHypoFolder := ''
          else if LOption = '--code' then LHypoCode := True
          else
            raise Exception.Create('unknown option ' + LOption + ' (--no-states --code)');
        end;
        LHypoModel := LoadPeModel(AFile);
        try
          if not LHypoModel.Valid then
            Say('  hypotheses: not a valid PE file')
          else
          begin
            LHypoEngine := THypothesisEngine.Create;
            try
              LHypoKey := HypothesisSampleKey(LHypoModel.Bytes);
              CollectPeFacts(LHypoModel, LHypoEngine);
              AddNetObfuscationFacts(LHypoEngine, ReadResult(ExtractFileName(AFile) + '.net.json'));
              AddNetNameFacts(LHypoEngine, ReadResult(ExtractFileName(AFile) + '.net.json'));
              AddCapaFacts(LHypoEngine, ReadResult(ExtractFileName(AFile) + '.capa.json'), LHypoModel.Bytes);
              AddFlossFacts(LHypoEngine, ReadResult(ExtractFileName(AFile) + '.floss.json'));
              // the data that decrypt-data read (a configuration that the file keeps encrypted, the addresses in it)
              AddDecryptedConfigFacts(LHypoEngine, ReadResult(ExtractFileName(AFile) + '.decrypt.decoded.txt'));
              if LHypoCode then
              begin
                // the code of the program is read (the routines of its own units, without the libraries), and what it calls is added as a second kind of evidence
                LCodeOptions := DefaultPseudoRunOptions;
                LCodeOptions.AppOnly := True;
                LCodeOptions.SkipThunks := True;
                LCodeOptions.MaxRoutines := 20000;
                PseudoPascalOfFile(LHypoModel.Bytes, LCodeOptions, LCodeStats, LCodeNote);
                if LCodeStats.Lifted > 0 then
                begin
                  AddCodeFacts(LHypoEngine, LCodeStats.CodeImports, LCodeStats.CodeStrings, LCodeStats.CodeNames);
                  Say(Format('  hypotheses: the code of the program was read (%d routines, %d imports called)', [LCodeStats.Lifted, Length(LCodeStats.CodeImports)]));
                end
                else
                  Say('  hypotheses: the code of the program could not be followed' + IfThen(Trim(LCodeNote) <> '', ': ' + Trim(LCodeNote), ''));
              end;
              if (not LHypoCode) and ((LSeenStrings <> nil) or (LSeenNames <> nil)) then
                AddCodeFacts(LHypoEngine, LSeenImports, LSeenStrings, LSeenNames);
              for LYaraIndex := 0 to High(LYaraMatches) do
                AddYaraFact(LHypoEngine, LYaraMatches[LYaraIndex].RuleName, '');
              LHypotheses := LHypoEngine.Evaluate;
              if LHypoFolder <> '' then
                ApplyStoredStates(LHypotheses, LHypoFolder, LHypoKey);
              LTarget := Target('{name}.hypotheses.json');
              WriteUtf8(LTarget, HypothesesJson(LHypoEngine, LHypotheses, LHypoKey));
              Wrote(LTarget);
              LTarget := ChangeFileExt(LTarget, '.txt');
              WriteUtf8(LTarget, HypothesesText(LHypoEngine, LHypotheses));
              Wrote(LTarget);
              Say(Format('  hypotheses: %d from %d facts', [Length(LHypotheses), LHypoEngine.FactCount]));
            finally
              LHypoEngine.Free;
            end;
          end;
        finally
          LHypoModel.Free;
        end;
      end
      else if LStep.Verb = 'attack' then
      begin
        // the hints of the capability step (imports and strings) with the ATT&CK techniques that they point to. Nothing is run; a hint is not a verdict.
        LHypoModel := LoadPeModel(AFile);
        try
          if not LHypoModel.Valid then
            Say('  attack: not a valid PE file')
          else
          begin
            LCapHits := FindModelCapabilities(LHypoModel);
            SetLength(LAttackHints, Length(LCapHits));
            for LAiIndex := 0 to High(LCapHits) do
            begin
              LAttackHints[LAiIndex].Name := LCapHits[LAiIndex].Name;
              LAttackHints[LAiIndex].Level := LCapHits[LAiIndex].Level;
              LAttackHints[LAiIndex].Evidence := LCapHits[LAiIndex].Evidence;
              LAttackHints[LAiIndex].CodeLevel := LCapHits[LAiIndex].CodeLevel;
              LAttackHints[LAiIndex].CodeText := LCapHits[LAiIndex].CodeText;
            end;
            LTarget := Target('{name}.attack.json');
            WriteUtf8(LTarget, AttackNavigatorJson(ExtractFileName(AFile), LAttackHints));
            Wrote(LTarget);
            LTarget := ChangeFileExt(LTarget, '.md');
            WriteUtf8(LTarget, AttackReportMd(ExtractFileName(AFile), LAttackHints));
            Wrote(LTarget);
            Say(Format('  attack: %d hints', [Length(LCapHits)]));
          end;
        finally
          LHypoModel.Free;
        end;
      end
      else if LStep.Verb = 'document' then
      begin
        // a script, an Office document, RTF, PDF, a shortcut or an archive: the structure is parsed and the encoded parts are made readable; nothing is opened
        // by a program that runs it. Files above 128 MB are left out.
        LDocStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
        try
          if LDocStream.Size > 128 * 1024 * 1024 then
            SetLength(LDocBytes, 0)
          else
          begin
            SetLength(LDocBytes, LDocStream.Size);
            if LDocStream.Size > 0 then
              LDocStream.ReadBuffer(LDocBytes[0], LDocStream.Size);
          end;
        finally
          LDocStream.Free;
        end;
        LDocReport := AnalyzeDocument(ExtractFileName(AFile), LDocBytes);
        if LDocReport.Tag = '' then
          Say('  document: not a script, Office document, RTF, PDF, shortcut or archive')
        else
        begin
          LTarget := Target('{name}.document.md');
          WriteUtf8(LTarget, DocumentReportMd(ExtractFileName(AFile), LDocReport));
          Wrote(LTarget);
          if LDocReport.Decoded <> '' then
          begin
            LTarget := ChangeFileExt(LTarget, '.decoded.txt');
            WriteUtf8(LTarget, LDocReport.Decoded);
            Wrote(LTarget);
          end;
          if Result.Kind = '' then
            Result.Kind := LDocReport.Kind;
          Say(Format('  document: %s, %d findings', [LDocReport.Kind, Length(LDocReport.Findings)]));
        end;
      end
      else if LStep.Verb = 'shellcode' then
      begin
        // a file that is no program and no document: the bytes are read as raw code (nothing is run or emulated). The report is written when the signs are clear.
        LDocStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
        try
          if LDocStream.Size > 8 * 1024 * 1024 then
            SetLength(LDocBytes, 0)
          else
          begin
            SetLength(LDocBytes, LDocStream.Size);
            if LDocStream.Size > 0 then
              LDocStream.ReadBuffer(LDocBytes[0], LDocStream.Size);
          end;
        finally
          LDocStream.Free;
        end;
        if (Length(LDocBytes) = 0) or not ShellcodeCandidate(LDocBytes) or (DetectDocument(LDocBytes, AFile) <> '') then
          Say('  shellcode: not a candidate (a program, document, archive or a file that is empty or too large)')
        else
        begin
          LShellReport := AnalyzeShellcode(LDocBytes, 0);
          if LShellReport.LooksLikeShellcode then
          begin
            LTarget := Target('{name}.shellcode.md');
            WriteUtf8(LTarget, ShellcodeReportMd(ExtractFileName(AFile), LShellReport));
            Wrote(LTarget);
            if Result.Kind = '' then
              Result.Kind := 'raw code (looks like shellcode)';
            Say(Format('  shellcode: looks like shellcode (score %d, %d function hashes)', [LShellReport.Score, Length(LShellReport.Hashes)]));
          end
          else
            Say(Format('  shellcode: no clear signs (score %d)', [LShellReport.Score]));
        end;
      end
      else if LStep.Verb = 'yara-suggest' then
      begin
        // a rule from the rare strings of the file; the strings that the clean programs of a folder carry are never used (the folder is read once per run)
        LCleanFolder := ConfigText('paths.cleanFolder');
        while TakeOption(LArg, LOption) do
        begin
          if LOption = '--clean' then
          begin
            LCleanFolder := LArg;
            LArg := '';
          end
          else
            raise Exception.Create('unknown option ' + LOption + ' (--clean <folder>)');
        end;
        if (LCleanFolder <> '') and not SameText(LCleanFolder, GCleanFolderLoaded) then
        begin
          YaraGenCleanClear;
          GCleanFolderLoaded := LCleanFolder;
          if DirectoryExists(LCleanFolder) then
          begin
            for LCleanFile in TDirectory.GetFiles(LCleanFolder, '*', TSearchOption.soAllDirectories) do
              try
                LDocStream := TFileStream.Create(LCleanFile, fmOpenRead or fmShareDenyNone);
                try
                  LCleanSize := LDocStream.Size;
                finally
                  LDocStream.Free;
                end;
                if LCleanSize <= 32 * 1024 * 1024 then
                  YaraGenCleanAdd(TFile.ReadAllBytes(LCleanFile));
              except
                // a file that cannot be read is left out
              end;
            Say(Format('  yara-suggest: the strings of %d clean files are not used in rules', [YaraGenCleanFiles]));
          end
          else
            Say('  yara-suggest: the folder of clean programs does not exist: ' + LCleanFolder);
        end;
        LBytes := TFile.ReadAllBytes(AFile);
        LYaraGen := SuggestGenericYaraRule(LBytes, ExtractFileName(AFile), Sha256Hex(LBytes));
        if LYaraGen.Available then
        begin
          LTarget := Target('{name}.suggested.yar');
          WriteUtf8(LTarget, LYaraGen.RuleText);
          Wrote(LTarget);
          Say(Format('  yara-suggest: %d strings, %d of them required%s', [Length(LYaraGen.Strings), LYaraGen.Required, IfThen(LYaraGen.Reason <> '', ' (' + LYaraGen.Reason + ')', '')]));
        end
        else
          Say('  yara-suggest: no rule: ' + LYaraGen.Reason);
      end
      else if LStep.Verb = 'transform' then
      begin
        // the transformation chain of the hex editor on the bytes of the file: transform xor 5a | unbase64 | zlib (output: <name>.transformed.bin)
        if Trim(LArg) = '' then
          Fail('the chain is missing (for example: transform xor 5a | unbase64 | zlib)')
        else if not TransformStep(LBytes, LArg, LHexOut, LHexLog) then
          Fail(Trim(LHexLog))
        else
        begin
          LTarget := TPath.Combine(AOut, ExtractFileName(AFile) + '.transformed.bin');
          TFile.WriteAllBytes(LTarget, LHexOut);
          Wrote(LTarget);
          Say(Format('  transform: %d bytes -> %d bytes', [Length(LBytes), Length(LHexOut)]));
        end;
      end
      else if LStep.Verb = 'stats' then
      begin
        // entropy, the shares of zero and printable bytes, a guess of a repeating xor key and the parts with an entropy near 8 (output: <name>.stats.txt)
        LTarget := TPath.Combine(AOut, ExtractFileName(AFile) + '.stats.txt');
        WriteUtf8(LTarget, StatsStep(LBytes));
        Wrote(LTarget);
      end
      else if LStep.Verb = 'struct' then
      begin
        // a structure laid over the bytes: struct IMAGE_FILE_HEADER at 0x80 (a name of the built-in structures or of a file: defs <file>; no name: guessed from the bytes) (output: <name>.struct.txt)
        if not StructStep(LBytes, LArg, LHexText) then
          Fail(Trim(LHexText))
        else
        begin
          LTarget := TPath.Combine(AOut, ExtractFileName(AFile) + '.struct.txt');
          WriteUtf8(LTarget, LHexText);
          Wrote(LTarget);
        end;
      end
      else if LStep.Verb = 'blobs' then
      begin
        // text blocks of the file that are an encoding of bytes (base64, base85 of git and Python, hex): where, how they decode, how random the decoded bytes are, what they are.
        // Option --extract writes the decoded bytes of every block as <name>.blobslob<N>_<offset>.bin (a .bin, nothing that starts by a double click). Nothing is run.
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        LBlobs := FindEncodedBlobs(LBytes, Pos('x86', Result.Kind) = 0);
        if Length(LBlobs) = 0 then
          Say('  blobs: no text block that decodes to bytes')
        else
        begin
          LTarget := Target('{name}.blobs.txt');
          WriteUtf8(LTarget, EncodedBlobsText(LBlobs));
          Wrote(LTarget);
          Say(Format('  blobs: %d text block(s) that decode to bytes', [Length(LBlobs)]));
          if LExtract then
          begin
            if Assigned(GSink) then
              Say('  blobs: --extract writes files and is not done when the results go to a sink')
            else
            begin
              LBlobDir := Target('{name}.blobs');
              TDirectory.CreateDirectory(LBlobDir);
              for LBlobIndex := 0 to High(LBlobs) do
                if Length(LBlobs[LBlobIndex].Decoded) > 0 then
                begin
                  LPartFile := TPath.Combine(LBlobDir, Format('blob%d_%s.bin', [LBlobIndex + 1, IntToHex(LBlobs[LBlobIndex].Offset, 1)]));
                  TFile.WriteAllBytes(LPartFile, LBlobs[LBlobIndex].Decoded);
                  Wrote(LPartFile);
                end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'regions' then
      begin
        // the named parts of the file (headers, sections, directories, entry point, overlay, files inside, parts with an entropy near 8) as JSON for the hex editor and other tools (output: <name>.regions.json)
        LHexRegions := FileLensRegions(LBytes, AFile);
        LTarget := TPath.Combine(AOut, ExtractFileName(AFile) + '.regions.json');
        WriteUtf8(LTarget, LensRegionsJson(LHexRegions, AFile, Length(LBytes)));
        Wrote(LTarget);
        Say(Format('  regions: %d parts', [Length(LHexRegions)]));
      end
      else if LStep.Verb = 'unwrap' then
      begin
        // a wrapper that keeps the header of the real program inside one of its sections and holds the sections of the real program at other addresses (all moved by the same amount): the
        // real program is put back together from the bytes (nothing is run, nothing is decrypted). Output: <name>.unwrap.txt. Option --extract: the program is written as
        // <name>.unwrapped\part1_<hash>.bin and gets its own run of the flow.
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        if not UnwrapShiftedImage(LBytes, LUnwrapped, LUnwrapNote) then
          Say('  unwrap: no program kept inside the file in pieces')
        else
        begin
          LHash := THashSHA2.Create;
          LHash.Update(LUnwrapped);
          LPartHash := LHash.HashAsString;
          LInner := ClassifyPeDeep(LUnwrapped);
          LTarget := Target('{name}.unwrap.txt');
          WriteUtf8(LTarget, LUnwrapNote + sLineBreak + Format('%d bytes  %s  sha256 %s', [Length(LUnwrapped), IfThen(LInner.Valid, PeKindText(LInner), 'a PE file that is not complete'), LPartHash]) + sLineBreak);
          Wrote(LTarget);
          Say('  unwrap: ' + LUnwrapNote);
          if LExtract then
          begin
            if Assigned(GSink) then
              Say('  unwrap: --extract writes files and is not done when the results go to a sink')
            else
            begin
              if GEmbedSeen = nil then
                GEmbedSeen := TStringList.Create;
              if GEmbedSeen.IndexOf(LPartHash) >= 0 then
                Say('  unwrap: the program was read already (same SHA-256)')
              else
              begin
                GEmbedSeen.Add(LPartHash);
                LPartDir := Target('{name}.unwrapped');
                TDirectory.CreateDirectory(LPartDir);
                LPartFile := TPath.Combine(LPartDir, Format('part1_%s.bin', [Copy(LPartHash, 1, 8)]));
                TFile.WriteAllBytes(LPartFile, LUnwrapped);
                Wrote(LPartFile);
                AddTo(LParts, LPartFile);
              end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'unpack' then
      begin
        // a packed program (the entry point is not in the first section, or the first section is empty on disk): its loader is carried out by the interpreter of NativeLens (a made-up
        // machine; no instruction of the file runs on the processor, no call into Windows is made) until it jumps into the code that it wrote. What the memory holds then is written as a PE file
        // with a real import directory, for reading and analysis, never to be started (output: <name>.unpack.txt). Option --extract: the file is written as <name>.unpacked\part1_<hash>.bin and
        // gets its own run of the flow. The interpreter runs in the worker program (NativeLens.EmuWorker.exe).
        LExtract := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True;
        LBytes := TFile.ReadAllBytes(AFile);
        if Pos('.unpacked' + PathDelim, AFile) > 0 then
          Say('  unpack: not run: this file is the result of an unpack already')
        else if not LooksPacked(LBytes) then
          Say('  unpack: not run: the file does not look packed (the entry point is in the first section)')
        else if not EmuUnpackToFile(LBytes, LUnpacked, LUnpackNote) then
          Say('  unpack: not unpacked: ' + LUnpackNote)
        else
        begin
          LInner := ClassifyPeDeep(LUnpacked);
          LHash := THashSHA2.Create;
          LHash.Update(LUnpacked);
          LPartHash := LHash.HashAsString;
          LTarget := Target('{name}.unpack.txt');
          WriteUtf8(LTarget, LUnpackNote + sLineBreak + Format('%d bytes  %s  sha256 %s', [Length(LUnpacked), IfThen(LInner.Valid, PeKindText(LInner), 'a PE file that is not complete'), LPartHash]) + sLineBreak);
          Wrote(LTarget);
          Say('  unpack: ' + LUnpackNote);
          if LExtract then
          begin
            if Assigned(GSink) then
              Say('  unpack: --extract writes files and is not done when the results go to a sink')
            else
            begin
              if GEmbedSeen = nil then
                GEmbedSeen := TStringList.Create;
              if GEmbedSeen.IndexOf(LPartHash) >= 0 then
                Say('  unpack: the program was read already (same SHA-256)')
              else
              begin
                GEmbedSeen.Add(LPartHash);
                LPartDir := Target('{name}.unpacked');
                TDirectory.CreateDirectory(LPartDir);
                LPartFile := TPath.Combine(LPartDir, Format('part1_%s.bin', [Copy(LPartHash, 1, 8)]));
                TFile.WriteAllBytes(LPartFile, LUnpacked);
                Wrote(LPartFile);
                AddTo(LParts, LPartFile);
              end;
            end;
          end;
        end;
      end
      else if LStep.Verb = 'emulate' then
      begin
        // a 64 bit program that decodes or decrypts a payload into its own memory and never writes it to its image (a loader): it is started at its entry point in the interpreter of
        // NativeLens (a made-up machine; no instruction of the file runs on the processor, no call into Windows is made) and the PE files that it builds in memory are kept as they were
        // before it wiped them (output: <name>.emulate.txt). It is only started for a file that carries an encoded or encrypted part of 64 KB or more (see --force). The interpreter runs in
        // the worker program (NativeLens.EmuWorker.exe). Option --extract: each program found is written as <name>.emulated\part<N>_<hash>.bin and gets its own run of the flow.
        LExtract := False;
        LCapForce := False;
        while TakeOption(LArg, LOption) do
          if LOption = '--extract' then
            LExtract := True
          else if LOption = '--force' then
            LCapForce := True;
        LBytes := TFile.ReadAllBytes(AFile);
        LCapHigh := 0;
        if not LCapForce then
        begin
          LHexRegions := EntropyLensRegions(LBytes);
          for J := 0 to High(LHexRegions) do
            if LHexRegions[J].Tone = 'error' then
              Inc(LCapHigh, LHexRegions[J].Length);
          if LCapHigh < 65536 then
          begin
            LCapBlobs := FindEncodedBlobs(LBytes, True);
            for J := 0 to High(LCapBlobs) do
              if LCapBlobs[J].Entropy >= 7.0 then
                Inc(LCapHigh, Length(LCapBlobs[J].Decoded));
          end;
        end;
        if (not LCapForce) and (LCapHigh < 65536) and not EmuUnpackStartedOnly(LBytes) then
          Say('  emulate: not run: no encoded or encrypted part of 64 KB or more (the loader of a payload is looked for; --force runs it anyway)')
        else if not EmuCapturePrograms(LBytes, LCapPrograms, LCapNotes, LCapNote) then
          Say('  emulate: ' + LCapNote)
        else
        begin
          LList := TStringList.Create;
          try
            LList.Add(LCapNote);
            for J := 0 to High(LCapPrograms) do
            begin
              LInner := ClassifyPeDeep(LCapPrograms[J]);
              LHash := THashSHA2.Create;
              LHash.Update(LCapPrograms[J]);
              LPartHash := LHash.HashAsString;
              LList.Add(Format('#%d  %d bytes  %s  [%s]  sha256 %s', [J + 1, Length(LCapPrograms[J]), IfThen(LInner.Valid, PeKindText(LInner), 'a PE file that is not complete'), LCapNotes[J], LPartHash]));
              if LExtract then
              begin
                if Assigned(GSink) then
                  Say('  emulate: --extract writes files and is not done when the results go to a sink')
                else
                begin
                  if GEmbedSeen = nil then
                    GEmbedSeen := TStringList.Create;
                  if GEmbedSeen.IndexOf(LPartHash) >= 0 then
                    Say(Format('  emulate: program #%d was read already (same SHA-256)', [J + 1]))
                  else
                  begin
                    GEmbedSeen.Add(LPartHash);
                    LPartDir := Target('{name}.emulated');
                    TDirectory.CreateDirectory(LPartDir);
                    LPartFile := TPath.Combine(LPartDir, Format('part%d_%s.bin', [J + 1, Copy(LPartHash, 1, 8)]));
                    TFile.WriteAllBytes(LPartFile, LCapPrograms[J]);
                    Wrote(LPartFile);
                    AddTo(LParts, LPartFile);
                  end;
                end;
              end;
            end;
            LTarget := Target('{name}.emulate.txt');
            WriteUtf8(LTarget, LList.Text);
            Wrote(LTarget);
          finally
            LList.Free;
          end;
          Say(Format('  emulate: %d program(s) found in the memory of the run', [Length(LCapPrograms)]));
        end;
      end
      else if LStep.Verb = 'ioc' then
      begin
        // the texts of the file that look like indicators (and the texts that the step decrypt-strings found); the hashes of the file come first. The file is
        // only read as bytes. The result is a list for a person: nothing is marked for detection.
        LIocInput := Default(TIocInput);
        LIocInput.FileName := ExtractFileName(AFile);
        LIocInput.Bytes := TFile.ReadAllBytes(AFile);
        LIocInput.Sha256 := Sha256Hex(LIocInput.Bytes);
        LSha1 := THashSHA1.Create;
        LSha1.Update(LIocInput.Bytes);
        LIocInput.Sha1 := LSha1.HashAsString;
        LMd5 := THashMD5.Create;
        LMd5.Update(LIocInput.Bytes);
        LIocInput.Md5 := LMd5.HashAsString;
        LIocInput.Imphash := Result.Imphash;
        LIocInput.ExtraText := ReadResult(ExtractFileName(AFile) + '.strings.txt') + sLineBreak + ReadResult(ExtractFileName(AFile) + '.floss.txt') + sLineBreak + ReadResult(ExtractFileName(AFile) + '.exiftool.txt');
        // the text that the document step made readable (base64, macro source, character codes ...)
        LIocInput.ExtraText := LIocInput.ExtraText + sLineBreak + ReadResult(ExtractFileName(AFile) + '.document.decoded.txt');
        // the data that the step decrypt-data decoded (configurations, addresses)
        LIocInput.ExtraText := LIocInput.ExtraText + sLineBreak + ReadResult(ExtractFileName(AFile) + '.decrypt.decoded.txt');
        LIocInput.TextEnds := GoTextEndsOf(LIocInput.Bytes);
        LIocItems := FindIocs(LIocInput);
        LTarget := Target('{name}.ioc.csv');
        WriteUtf8(LTarget, IocCsv(LIocItems));
        Wrote(LTarget);
        LTarget := ChangeFileExt(LTarget, '.txt');
        WriteUtf8(LTarget, IocText(ExtractFileName(AFile), LIocItems));
        Wrote(LTarget);
        LTarget := ChangeFileExt(LTarget, '') + '.misp.json';
        WriteUtf8(LTarget, IocMispJson(ExtractFileName(AFile), LIocItems));
        Wrote(LTarget);
        Say(Format('  ioc: %d indicators', [Length(LIocItems)]));
      end
      else if LStep.Verb = 'net' then
      begin
        LNet := AnalyzeNetFile(AFile);
        try
          if not LNet.Valid then
            Fail(LNet.Error)
          else
          begin
            LTarget := Target('{name}.net.json');
            WriteUtf8(LTarget, LNet.Json);
            Wrote(LTarget);
          end;
        finally
          LNet.Free;
        end;
      end
      else
        Fail('unknown step');
    except
      on E: Exception do
      begin
        Fail(E.ClassName + ': ' + E.Message);
        // where it happened (module and address, see NativeLens.Log)
        if E.StackTrace <> '' then
          Log('auto ' + AFile + ': the call chain of the failure:' + sLineBreak + E.StackTrace, llError);
      end;
    end;
  end;
  // the parts that the step embedded --extract wrote: the same flow on each (last, because a run keeps its results in variables of the unit that the steps of this file read)
  if (Length(LParts) > 0) and (GEmbedDepth < 2) then
  begin
    Inc(GEmbedDepth);
    try
      for LPartFile in LParts do
        try
          LChild := RunFlowOnFile(AFlow, LPartFile, TPath.Combine(TPath.GetDirectoryName(LPartFile), TPath.GetFileNameWithoutExtension(LPartFile)), ALog);
          for LText in LChild.Written do
            AddTo(Result.Written, LText);
          for LText in LChild.Failed do
            AddTo(Result.Failed, ExtractFileName(LPartFile) + ': ' + LText);
        except
          on E: Exception do
            AddTo(Result.Failed, ExtractFileName(LPartFile) + ': ' + E.ClassName + ': ' + E.Message);
        end;
    finally
      Dec(GEmbedDepth);
    end;
  end
  else if Length(LParts) > 0 then
    Say('  embedded: the parts inside the parts are not read (depth limit 2)');
  if GEmbedDepth = 0 then
    FreeAndNil(GEmbedSeen);
end;

initialization

finalization
  GSink := nil;
  FreeAndNil(GYara);

end.
