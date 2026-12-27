// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore;

{$B-}

interface

uses
  System.SysUtils, System.JSON, NativeLens.PeImportEdit, NativeLens.Restore.Pe,
  NativeLens.Restore.Resources, NativeLens.Restore.Workbench, NativeLens.Restore.Edits, NativeLens.Restore.Environment, NativeLens.Restore.Dialogs;

const
  RestoreMaxSteps = 256;

type
  TRestoreFinding = record
    Depth: Integer;
    Parent, Dll, Status, Candidate, Detail: string;
    Missing, Forwarded: Integer;
  end;
  TRestoreStep = record
    Kind: string;
    Descriptor: Integer;
    OldName, NewName: string;
    Thunk: Integer;
    TargetDll, ResourceType, ResourceName: string;
    Language: Word;
    CodePage: Cardinal;
    Offset: Int64;
    Unicode: Boolean;
    Data: TBytes;
    Sites: TArray<Cardinal>;
    PreHash, CandidateHash: string;
    WorkbenchTarget: string;
    WorkbenchIndex: Integer;
    WorkbenchValue, WorkbenchAuxValue: UInt64;
    ShimRuntimePath: string;
    // imports taken over by the shim, as 'library!function'
    ShimTargets: TArray<string>;
  end;
  TRestoreCandidate = record
    Name, Path, Status, Detail: string;
    Missing, Forwarded: Integer;
    Usable: Boolean;
  end;
  TRestoreSession = class
  private
    FSource, FSourceHash, FWorkingHash, FExtra: string;
    FOriginal, FWorking: TBytes;
    FSteps: TArray<TRestoreStep>;
    FPe: TRestorePe;
    FSourceSigned: Boolean;
    FFindings: TArray<TRestoreFinding>;
    procedure ReplaceWorking(const AImage: TBytes; const ASteps: TArray<TRestoreStep>);
    procedure AppendStep(const AStep: TRestoreStep; const AImage: TBytes);
    function ApplyStep(const AImage: TBytes; const AStep: TRestoreStep): TBytes;
    function VerifyTarget(AMachine: Word; const AName: string; const ASymbols: TArray<string>): string;
    function StepEvidence(const AImage: TBytes; const AStep: TRestoreStep): string;
    function PrepareStep(const AStep: TRestoreStep): TRestoreStep;
    function GetSteps: TArray<TRestoreStep>;
    function GetFindings: TArray<TRestoreFinding>;
    function GetWorkingHash: string;
    function CurrentPlanSchema: string;
    function GetLoaded: Boolean;
    function GetImports: TArray<TImportEntry>;
    function GetMachine: string;
    function GetSigned: Boolean;
  public
    destructor Destroy; override;
    procedure Open(const APath, AExtra: string);
    procedure SetExtra(const AExtra: string);
    procedure Analyze;
    procedure StageReplacement(ADescriptor: Integer; const AName: string);
    function WorkingImage: TBytes;
    function WorkbenchImage: TWorkbenchImage;
    function MakeWorkbenchStep(const AEdit: TWorkbenchEdit): TRestoreStep;
    function Difference: TWorkbenchDiff;
    function DifferenceJson: TJSONObject;
    function WorkbenchJson: TJSONObject;
    procedure SaveWorkbenchReport(const APath: string);
    function ResourceRows: TArray<TRestoreResource>;
    function EnvironmentRows: TArray<TRestoreEnvironmentHint>;
    function AbiPreflight(ADescriptor, AThunk: Integer; const ADll, ASymbol: string): TJSONObject;
    function InspectCall(ADescriptor, AThunk: Integer; ARva: Cardinal): TRestoreCallSite;
    function CallSites(ADescriptor, AThunk: Integer): TArray<TRestoreCallSite>;
    function MakeSymbolStep(ADescriptor, AThunk: Integer; const AName: string): TRestoreStep;
    function MakeRedirectStep(ADescriptor, AThunk: Integer; const ADll, ASymbol: string;
      const ASites: TArray<Cardinal>): TRestoreStep;
    function MakeResourceStep(const AType, AName: string; ALanguage: Word; ACodePage: Cardinal;
      const AData: TBytes): TRestoreStep;
    function MakeManifestStep(AId, ALanguage: Word; const AXml: string): TRestoreStep;
    function MakeStringTableStep(AId, ALanguage: Word; const AStrings: TArray<string>): TRestoreStep;
    function MakeDialogStep(const AName: string; ALanguage: Word; const AEdit: TRestoreDialogEdit): TRestoreStep;
    function MakePathStep(AOffset: Int64; AUnicode: Boolean; const AOld, ANew: string): TRestoreStep;
    function PreviewStep(const AStep: TRestoreStep): TJSONObject;
    function ShimAnalysisJson: TJSONObject;
    function ShimDiagnosticsJson: TJSONObject;
    function ShimDiagnosticsJsonFiltered(const AApi, ARule, AStatus: string; ALimit: Integer): TJSONObject;
    // ADescriptor -1: every import of the program; an empty selection takes every import covered by an active rule
    function MakeShimStep(ADescriptor: Integer; const ARuntimePath, ARulesJson: string;
      const ASelection: TArray<string> = nil): TRestoreStep;
    procedure ExportShimPackage(const AFolder: string; const AProfileText: string = '');
    function PlanJsonText: string;
    function HasShim: Boolean;
    procedure StageStep(const AStep: TRestoreStep);
    function SuggestionsJson: TJSONArray;
    function ValidationJson: TJSONObject;
    function Candidates(ADescriptor: Integer): TArray<TRestoreCandidate>;
    procedure StageHeaderRepairs;
    procedure StageChecksum;
    procedure Undo;
    procedure Reset;
    procedure SaveImage(const APath: string);
    procedure SavePlan(const APath: string);
    procedure LoadPlan(const APath: string);
    procedure SaveReport(const APath: string);
    function ReportJson: TJSONObject;
    property Loaded: Boolean read GetLoaded;
    property Source: string read FSource;
    property SourceHash: string read FSourceHash;
    property WorkingHash: string read GetWorkingHash;
    property Extra: string read FExtra;
    property Imports: TArray<TImportEntry> read GetImports;
    property Findings: TArray<TRestoreFinding> read GetFindings;
    property Steps: TArray<TRestoreStep> read GetSteps;
    property Machine: string read GetMachine;
    property SignedImage: Boolean read GetSigned;
  end;

implementation

uses
  Winapi.Windows, System.Classes, System.Generics.Collections, System.Generics.Defaults, System.StrUtils, System.Math,
  System.NetEncoding, System.IOUtils, NativeLens.PeRepair, NativeLens.PeSaveCheck, NativeLens.PeTree,
  NativeLens.Restore.Layout, NativeLens.Restore.Abi, NativeLens.Restore.Modernize, NativeLens.Restore.Shim, NativeLens.PeSections,
  NativeLens.Restore.ShimProfiles;

const
  MaxGraphRows = 4096;
  MaxDepth = 16;
  MaxGraphBytes = 256 * 1024 * 1024;
  MaxPlanBytes = 16 * 1024 * 1024;
  PlanSchema = 'nativelens.restore.plan/4';
  WorkbenchPlanSchema = 'nativelens.restore.plan/3';
  PreviousPlanSchema = 'nativelens.restore.plan/2';
  LegacyPlanSchema = 'nativelens.restore.plan/1';

type
  TScanItem = record
    Path: string;
    Pe: TRestorePe;
    Depth: Integer;
  end;

function NormalizeExtra(const APath: string): string;
begin
  Result := Trim(APath);
  if Result = '' then Exit;
  Result := ExpandFileName(Result);
  if not DirectoryExists(Result) then raise ERestore.Create('Additional search folder does not exist');
end;

function IsApiSet(const AName: string): Boolean;
begin
  Result := StartsText('api-ms-win-', AName) or StartsText('ext-ms-', AName);
end;

function SystemFolder(AIs64: Boolean): string;
var
  LBuffer: array[0..MAX_PATH] of Char;
  LSize: UINT;
begin
  LSize := GetWindowsDirectory(LBuffer, Length(LBuffer));
  if (LSize = 0) or (LSize >= UINT(Length(LBuffer))) then RaiseLastOSError;
  SetString(Result, LBuffer, LSize);
  {$IFDEF WIN64}
  if AIs64 then Result := Result + '\System32' else Result := Result + '\SysWOW64';
  {$ELSE}
  // The standalone project targets Win64. Avoid WOW64 redirection guesses in a 32-bit build.
  Result := '';
  {$ENDIF}
end;

function FindCandidate(const AName, AAppDir, AExtra, ASystem: string): string;
var
  LDir, LPath: string;
  LDirs: TArray<string>;
begin
  Result := '';
  if not ValidDllName(AName) then Exit;
  LDirs := [AAppDir, AExtra, ASystem];
  for LDir in LDirs do
    if LDir <> '' then
    begin
      LPath := ExpandFileName(IncludeTrailingPathDelimiter(LDir) + AName);
      if FileExists(LPath) then Exit(LPath);
    end;
end;

procedure CheckExports(APe: TRestorePe; const AImport: TImportEntry; out AMissing, AForwarded: Integer; out ADetail: string);
var
  LName: string;
  LKind: TExportKind;
begin
  AMissing := 0;
  AForwarded := 0;
  ADetail := '';
  for LName in AImport.Functions do
  begin
    LKind := APe.ExportKind(LName);
    if LKind = ekMissing then Inc(AMissing)
    else if LKind = ekForwarded then Inc(AForwarded)
    else Continue;
    if AMissing + AForwarded <= 12 then
      ADetail := ADetail + IfThen(ADetail = '', '', '; ') + LName + IfThen(LKind = ekMissing, ' (missing)', ' (forwarded)');
  end;
  if AMissing + AForwarded > 12 then ADetail := ADetail + '; ...';
end;

function SameImports(const A, B: TArray<TImportEntry>; AChanged: Integer; const ANew: string): Boolean;
var
  I, J: Integer;
  LName: string;
begin
  Result := False;
  if Length(A) <> Length(B) then Exit;
  for I := 0 to High(A) do
  begin
    LName := A[I].Dll;
    if I = AChanged then LName := ANew;
    if (LName <> B[I].Dll) or (Length(A[I].Functions) <> Length(B[I].Functions)) then Exit;
    for J := 0 to High(A[I].Functions) do
      if A[I].Functions[J] <> B[I].Functions[J] then Exit;
  end;
  Result := True;
end;

function StepJson(const AStep: TRestoreStep; AIncludeData: Boolean = True): TJSONObject;
var LRows: TJSONArray; R: Cardinal; Key: string;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('kind', AStep.Kind);
    Result.AddPair('descriptor', TJSONNumber.Create(AStep.Descriptor));
    Result.AddPair('old', AStep.OldName);
    Result.AddPair('new', AStep.NewName);
    Result.AddPair('preSha256', AStep.PreHash);
    Result.AddPair('candidateEvidenceSha256', AStep.CandidateHash);
    if (AStep.Kind = 'symbol') or (AStep.Kind = 'redirect') then
    begin
      Result.AddPair('thunk', TJSONNumber.Create(AStep.Thunk));
      Result.AddPair('targetDll', AStep.TargetDll);
      if AStep.Kind = 'redirect' then
      begin
        LRows := TJSONArray.Create;
        Result.AddPair('sites', LRows);
        for R in AStep.Sites do LRows.AddElement(TJSONNumber.Create(Int64(R)));
      end;
    end
    else if AStep.Kind = 'shim' then
    begin
      Result.AddPair('runtimePath', AStep.ShimRuntimePath);
      Result.AddPair('runtimeName', ShimRuntimeName);
      LRows := TJSONArray.Create;
      Result.AddPair('imports', LRows);
      for Key in AStep.ShimTargets do LRows.Add(Key);
      Result.AddPair('rulesSha256', RestoreHash(AStep.Data));
      Result.AddPair('rulesSize', TJSONNumber.Create(Length(AStep.Data)));
      if AIncludeData then Result.AddPair('base64', TNetEncoding.Base64.EncodeBytesToString(AStep.Data));
    end
    else if AStep.Kind = 'resource' then
    begin
      Result.AddPair('type', AStep.ResourceType);
      Result.AddPair('name', AStep.ResourceName);
      Result.AddPair('language', TJSONNumber.Create(Integer(AStep.Language)));
      Result.AddPair('codePage', TJSONNumber.Create(Int64(AStep.CodePage)));
      Result.AddPair('size', TJSONNumber.Create(Length(AStep.Data)));
      if AIncludeData then Result.AddPair('base64', TNetEncoding.Base64.EncodeBytesToString(AStep.Data));
    end
    else if StartsText('pe.', AStep.Kind) then
    begin
      Result.AddPair('target', AStep.WorkbenchTarget);
      Result.AddPair('index', TJSONNumber.Create(AStep.WorkbenchIndex));
      Result.AddPair('value', UIntToStr(AStep.WorkbenchValue));
      Result.AddPair('auxValue', UIntToStr(AStep.WorkbenchAuxValue));
      Result.AddPair('offset', TJSONNumber.Create(AStep.Offset));
      Result.AddPair('size', TJSONNumber.Create(Length(AStep.Data)));
      if AIncludeData then Result.AddPair('base64', TNetEncoding.Base64.EncodeBytesToString(AStep.Data));
    end
    else if AStep.Kind = 'path' then
    begin
      Result.AddPair('offset', TJSONNumber.Create(AStep.Offset));
      Result.AddPair('unicode', TJSONBool.Create(AStep.Unicode));
    end;
  except Result.Free; raise; end;
end;

function CloneStep(const AStep: TRestoreStep): TRestoreStep;
begin
  Result := AStep;
  Result.Data := Copy(AStep.Data);
  Result.Sites := Copy(AStep.Sites);
  Result.ShimTargets := Copy(AStep.ShimTargets);
end;

function RequiredString(AObject: TJSONObject; const AKey: string): string;
var
  LValue: TJSONValue;
begin
  LValue := AObject.GetValue(AKey);
  if not (LValue is TJSONString) then raise ERestore.Create('Expected string: ' + AKey);
  Result := LValue.Value;
end;

function RequiredNumber(AObject: TJSONObject; const AKey: string; AMin, AMax: Int64): Int64;
var V: TJSONValue;
begin
  V := AObject.GetValue(AKey);
  if not (V is TJSONNumber) or not TryStrToInt64(V.Value, Result) or (Result < AMin) or (Result > AMax) then
    raise ERestore.Create('Invalid numeric field: ' + AKey);
end;

function ParseStep(AObject: TJSONObject; ALegacy: Boolean): TRestoreStep;
var A: TJSONArray; V: TJSONValue; N: Int64; I: Integer; Encoded: string;
begin
  Result := Default(TRestoreStep);
  Result.Kind := RequiredString(AObject, 'kind');
  Result.Descriptor := Integer(RequiredNumber(AObject, 'descriptor', -1, 1023));
  Result.OldName := RequiredString(AObject, 'old');
  Result.NewName := RequiredString(AObject, 'new');
  if ALegacy then
  begin
    RestoreRequire((Result.Kind = 'replace') or (Result.Kind = 'headers') or (Result.Kind = 'checksum'), 'Invalid legacy plan step');
    if Result.Kind <> 'replace' then RestoreRequire((Result.Descriptor = -1) and (Result.OldName = '') and (Result.NewName = ''), 'Unexpected legacy step fields');
    Exit;
  end;
  Result.PreHash := RequiredString(AObject, 'preSha256');
  Result.CandidateHash := RequiredString(AObject, 'candidateEvidenceSha256');
  RestoreRequire(Length(Result.PreHash) = 64, 'Missing step precondition hash');
  if (Result.Kind = 'symbol') or (Result.Kind = 'redirect') then
  begin
    Result.Thunk := Integer(RequiredNumber(AObject, 'thunk', 0, 8191));
    Result.TargetDll := RequiredString(AObject, 'targetDll');
    if Result.Kind = 'redirect' then
    begin
      V := AObject.GetValue('sites');
      RestoreRequire(V is TJSONArray, 'Missing redirect sites');
      A := TJSONArray(V);
      RestoreRequire((A.Count > 0) and (A.Count <= RestoreMaxRedirectSites), 'Invalid redirect site count');
      SetLength(Result.Sites, A.Count);
      for I := 0 to A.Count - 1 do
      begin
        V := A.Items[I];
        RestoreRequire((V is TJSONNumber) and TryStrToInt64(V.Value, N) and (N >= 0) and (N <= High(Cardinal)), 'Invalid redirect RVA');
        Result.Sites[I] := Cardinal(N);
      end;
    end;
  end
  else if Result.Kind = 'shim' then
  begin
    RestoreRequire((Result.Descriptor = -1) and (Result.OldName = '') and SameText(Result.NewName, ShimRuntimeName), 'Invalid shim step');
    A := AObject.GetValue('imports') as TJSONArray;
    RestoreRequire((A <> nil) and (A.Count >= 1) and (A.Count <= 4096), 'Shim step needs a list of imports');
    SetLength(Result.ShimTargets, A.Count);
    for I := 0 to A.Count - 1 do
    begin
      RestoreRequire(A.Items[I] is TJSONString, 'Invalid shim import');
      Result.ShimTargets[I] := A.Items[I].Value;
      RestoreRequire(Pos('!', Result.ShimTargets[I]) > 1, 'Invalid shim import');
    end;
    Result.ShimRuntimePath := RequiredString(AObject, 'runtimePath');
    RestoreRequire(SameText(RequiredString(AObject, 'runtimeName'), ShimRuntimeName), 'Unknown shim DLL identity');
    Encoded := RequiredString(AObject, 'base64');
    RestoreRequire(Length(Encoded) <= 2 * ShimMaxRulesBytes, 'Encoded shim rules exceed limit');
    Result.Data := TNetEncoding.Base64.DecodeStringToBytes(Encoded);
    RestoreRequire(Length(Result.Data) = RequiredNumber(AObject, 'rulesSize', 1, ShimMaxRulesBytes), 'Shim rule length mismatch');
    RestoreRequire(SameText(RestoreHash(Result.Data), RequiredString(AObject, 'rulesSha256')), 'Shim rule hash mismatch');
  end
  else if Result.Kind = 'resource' then
  begin
    Result.ResourceType := RequiredString(AObject, 'type');
    Result.ResourceName := RequiredString(AObject, 'name');
    Result.Language := Word(RequiredNumber(AObject, 'language', 0, High(Word)));
    Result.CodePage := Cardinal(RequiredNumber(AObject, 'codePage', 0, High(Cardinal)));
    Encoded := RequiredString(AObject, 'base64');
    RestoreRequire(Length(Encoded) <= 2 * RestoreMaxResource, 'Encoded resource exceeds budget');
    Result.Data := TNetEncoding.Base64.DecodeStringToBytes(Encoded);
    RestoreRequire(Length(Result.Data) = RequiredNumber(AObject, 'size', 0, RestoreMaxResource), 'Resource length mismatch');
  end
  else if StartsText('pe.', Result.Kind) then
  begin
    Result.WorkbenchTarget := RequiredString(AObject, 'target');
    RestoreRequire(WorkbenchOperationKnown(Copy(Result.Kind, 4, MaxInt)), 'Unknown PE Workbench plan operation');
    RestoreRequire(Length(Result.WorkbenchTarget) <= 4096, 'Workbench target exceeds length budget');
    Result.WorkbenchIndex := Integer(RequiredNumber(AObject, 'index', -1, WorkbenchMaxRows - 1));
    Result.WorkbenchValue := WorkbenchUnsigned(RequiredString(AObject, 'value'));
    Result.WorkbenchAuxValue := WorkbenchUnsigned(RequiredString(AObject, 'auxValue'));
    Result.Offset := RequiredNumber(AObject, 'offset', 0, RestoreMaxImage);
    Encoded := RequiredString(AObject, 'base64');
    RestoreRequire(Length(Encoded) <= 2 * WorkbenchMaxPayload, 'Encoded Workbench payload exceeds budget');
    Result.Data := TNetEncoding.Base64.DecodeStringToBytes(Encoded);
    RestoreRequire(Length(Result.Data) = RequiredNumber(AObject, 'size', 0, WorkbenchMaxPayload), 'Workbench payload length mismatch');
  end
  else if Result.Kind = 'path' then
  begin
    Result.Offset := RequiredNumber(AObject, 'offset', 0, RestoreMaxImage);
    V := AObject.GetValue('unicode');
    RestoreRequire(V is TJSONBool, 'Missing path encoding');
    Result.Unicode := SameText(V.Value, 'true');
  end;
end;

procedure TRestoreSession.Open(const APath, AExtra: string);
var
  LImage: TBytes;
  LPe: TRestorePe;
  LPath, LHash, LExtra: string;
begin
  if Trim(APath) = '' then raise ERestore.Create('Source path is required');
  LPath := ExpandFileName(Trim(APath));
  LExtra := NormalizeExtra(AExtra);
  LImage := ReadRestoreFile(LPath);
  LPe := TRestorePe.Create(LImage);
  try
    LHash := RestoreHash(LImage);
    FPe.Free;
    FPe := LPe;
    FSourceSigned := LPe.HasSignature;
    LPe := nil;
    FSource := LPath;
    FSourceHash := LHash;
    FWorkingHash := LHash;
    FExtra := LExtra;
    FOriginal := LImage;
    FWorking := LImage;
    FSteps := nil;
    FFindings := nil;
  finally
    LPe.Free;
  end;
end;

destructor TRestoreSession.Destroy;
begin
  FPe.Free;
  inherited;
end;

procedure TRestoreSession.SetExtra(const AExtra: string);
var
  LExtra: string;
begin
  LExtra := NormalizeExtra(AExtra);
  if not SameText(LExtra, FExtra) then
  begin
    FExtra := LExtra;
    FFindings := nil;
  end;
end;

function TRestoreSession.GetLoaded: Boolean;
begin
  Result := FPe <> nil;
end;

function TRestoreSession.GetWorkingHash: string;
begin
  Result := FWorkingHash;
end;

function TRestoreSession.GetImports: TArray<TImportEntry>;
var I: Integer;
begin
  Result := nil;
  if Loaded then
  begin
    Result := Copy(FPe.Imports);
    for I := 0 to High(Result) do Result[I].Functions := Copy(Result[I].Functions);
  end;
end;

function TRestoreSession.GetSteps: TArray<TRestoreStep>;
var I: Integer;
begin
  Result := Copy(FSteps);
  for I := 0 to High(Result) do Result[I] := CloneStep(Result[I]);
end;

function TRestoreSession.GetFindings: TArray<TRestoreFinding>;
begin
  Result := Copy(FFindings);
end;

function TRestoreSession.GetMachine: string;
begin
  Result := '';
  if Loaded then Result := RestoreMachineName(FPe.Machine);
end;

function TRestoreSession.GetSigned: Boolean;
begin
  Result := Loaded and FSourceSigned;
end;

procedure TRestoreSession.Analyze;
var
  LRows: TList<TRestoreFinding>;
  LCache: TObjectDictionary<string, TRestorePe>;
  LFailures: TDictionary<string, string>;
  LQueue: TQueue<TScanItem>;
  LItem, LNext: TScanItem;
  LRequest: TImportEntry;
  LRow: TRestoreFinding;
  LCandidate, LKey, LAppDir, LSystem, LError: string;
  LPe: TRestorePe;
  LData: TBytes;
  LRead: Int64;
  LTruncated: Boolean;
  LHeader: TSaveFinding;
  LRepair: TRepairFinding;
  LByte: Byte;
  LHex: string;

  procedure Note(const AStatus, AText, APath: string; ADepth: Integer);
  var
    LNote: TRestoreFinding;
  begin
    if LRows.Count >= MaxGraphRows then begin LTruncated := True; Exit; end;
    LNote := Default(TRestoreFinding);
    LNote.Parent := APath;
    LNote.Depth := ADepth;
    LNote.Status := AStatus;
    LNote.Detail := AText;
    LRows.Add(LNote);
  end;

begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  FFindings := nil;
  LRows := TList<TRestoreFinding>.Create;
  LCache := nil;
  LFailures := nil;
  LQueue := nil;
  try
    LCache := TObjectDictionary<string, TRestorePe>.Create([doOwnsValues]);
    LFailures := TDictionary<string, string>.Create;
    LQueue := TQueue<TScanItem>.Create;
    LAppDir := ExtractFileDir(FSource);
    LSystem := SystemFolder(FPe.Is64);
    LRead := 0;
    LTruncated := False;
    LItem.Path := FSource;
    LItem.Pe := FPe;
    LItem.Depth := 0;
    LQueue.Enqueue(LItem);
    for LHeader in CheckImageBeforeSave(FWorking, Length(FSteps) > 0) do
      case LHeader.Severity of
        ssError: Note('PE error', LHeader.Text, FSource, 0);
        ssWarning: Note('PE warning', LHeader.Text, FSource, 0);
        ssInfo: Note('PE info', LHeader.Text, FSource, 0);
      end;
    for LRepair in FindHeaderProblems(FWorking) do
      if LRepair.Fixable then
      begin
        LHex := '';
        for LByte in LRepair.Bytes do LHex := LHex + IntToHex(LByte, 2);
        Note('Header proposal', Format('%s | offset 0x%x | new bytes %s', [LRepair.Text, LRepair.Offset, LHex]), FSource, 0);
      end;
    Note('Scope', 'Static search only: application folder, extra folder, architecture-specific Windows folder. KnownDLLs, SxS, API sets, PATH, dynamic loads and ABI are not resolved. Staged replacements may verify explicit local forwarder chains separately.', FSource, 0);
    if FSourceSigned and (Length(FSteps) > 0) then Note('Signature', 'Edits invalidate Authenticode. No signature is generated.', FSource, 0);
    while (LQueue.Count > 0) and not LTruncated do
    begin
      LItem := LQueue.Dequeue;
      if LItem.Pe.HasDelay then Note('Unverified', 'Delay-load imports are not enumerated.', LItem.Path, LItem.Depth);
      if LItem.Pe.HasBound then Note('Unverified', 'Bound imports are present; editing is blocked.', LItem.Path, LItem.Depth);
      for LRequest in LItem.Pe.Imports do
      begin
        if LRows.Count >= MaxGraphRows - 1 then begin LTruncated := True; Break; end;
        LRow := Default(TRestoreFinding);
        LRow.Depth := LItem.Depth;
        LRow.Parent := LItem.Path;
        LRow.Dll := LRequest.Dll;
        LRow.Status := 'Unverified';
        if IsApiSet(LRequest.Dll) then LRow.Detail := 'API set contract: loader mapping is not evaluated.'
        else if not ValidDllName(LRequest.Dll) then LRow.Detail := 'Unsupported import name; no path traversal or implicit extension lookup.'
        else
        begin
          LCandidate := FindCandidate(LRequest.Dll, LAppDir, FExtra, LSystem);
          LRow.Candidate := LCandidate;
          if LCandidate = '' then
          begin
            LRow.Status := 'Not found';
            LRow.Detail := 'Not found in configured search scope (not a loader verdict).';
          end
          else
          begin
            LKey := LowerCase(LCandidate);
            LPe := nil;
            if SameText(LCandidate, FSource) then LPe := FPe
            else if not LCache.TryGetValue(LKey, LPe) then
            begin
              if not LFailures.TryGetValue(LKey, LError) then
              begin
                if (LCache.Count + LFailures.Count >= RestoreMaxModules) or (LRead >= MaxGraphBytes) or (LItem.Depth >= MaxDepth) then
                begin
                  LError := 'Scan budget or recursion depth reached';
                end
                else
                begin
                  try
                    LData := ReadRestoreFile(LCandidate, Min(Int64(RestoreMaxImage), MaxGraphBytes - LRead));
                    Inc(LRead, Length(LData));
                    LPe := TRestorePe.Create(LData);
                    try
                      LCache.Add(LKey, LPe);
                    except
                      LPe.Free;
                      LPe := nil;
                      raise;
                    end;
                    if (LPe.Machine = LItem.Pe.Machine) and LPe.IsDll then
                    begin
                      LNext.Path := LCandidate;
                      LNext.Pe := LPe;
                      LNext.Depth := LItem.Depth + 1;
                      LQueue.Enqueue(LNext);
                    end;
                  except
                    on E: Exception do begin LError := E.Message; LPe := nil; end;
                  end;
                  LData := nil;
                end;
                if LPe = nil then
                begin
                  if LFailures.Count < RestoreMaxModules then LFailures.AddOrSetValue(LKey, LError);
                end;
              end;
              if LPe = nil then LRow.Detail := LError;
            end;
            if LPe <> nil then
            begin
              if (LPe.Machine <> LItem.Pe.Machine) or not LPe.IsDll then
              begin
                LRow.Status := 'Image mismatch';
                LRow.Detail := 'Expected a ' + RestoreMachineName(LItem.Pe.Machine) + ' DLL; found ' + RestoreMachineName(LPe.Machine) + '.';
              end
              else
              begin
                CheckExports(LPe, LRequest, LRow.Missing, LRow.Forwarded, LRow.Detail);
                if LRow.Missing > 0 then LRow.Status := 'Missing exports'
                else if LRow.Forwarded > 0 then LRow.Status := 'Forwarded exports'
                else begin LRow.Status := 'Exports present'; LRow.Detail := 'Names/ordinals and machine match; ABI and behavior unknown.'; end;
              end;
            end;
          end;
        end;
        LRows.Add(LRow);
      end;
    end;
    if LTruncated then
    begin
      LRow := Default(TRestoreFinding);
      LRow.Status := 'Incomplete';
      LRow.Detail := 'Finding limit reached; remaining dependencies were not inspected.';
      if LRows.Count = MaxGraphRows then LRows.Delete(LRows.Count - 1);
      LRows.Add(LRow);
    end;
    FFindings := LRows.ToArray;
  finally
    LQueue.Free;
    LFailures.Free;
    LCache.Free;
    LRows.Free;
  end;
end;

// A forwarded export is accepted only when its explicit local chain resolves.
// Evidence includes every inspected DLL hash (not path); no DLL is loaded.
function TRestoreSession.VerifyTarget(AMachine: Word; const AName: string; const ASymbols: TArray<string>): string;
var
  Cache: TObjectDictionary<string, TRestorePe>;
  Hashes: TStringList;
  Visiting: TDictionary<string, Boolean>;
  Total: Int64;
  Symbol: string;

  function GetModule(const AModule: string): TRestorePe;
  var K, Path: string; B: TBytes;
  begin
    RestoreRequire(ValidDllName(AModule) and not IsApiSet(AModule), 'Unsupported local target module');
    K := LowerCase(AModule);
    if Cache.TryGetValue(K, Result) then Exit;
    RestoreRequire(Cache.Count < RestoreMaxModules, 'Target module limit');
    Path := FindCandidate(AModule, ExtractFileDir(FSource), FExtra, '');
    RestoreRequire(Path <> '', 'Local target not found: ' + AModule);
    B := ReadRestoreFile(Path, Min(Int64(RestoreMaxImage), MaxGraphBytes - Total));
    Inc(Total, Length(B));
    Result := TRestorePe.Create(B);
    try
      RestoreRequire(Result.IsDll and (Result.Machine = AMachine), 'Target machine or image type differs: ' + AModule);
      Hashes.Add(K + '=' + RestoreHash(B));
      Cache.Add(K, Result);
    except Result.Free; raise; end;
  end;

  procedure Resolve(const AModule, ASymbol: string; ADepth: Integer);
  var Pe: TRestorePe; K, Target, Dll, Fn: string; P: Integer;
  begin
    RestoreRequire((ADepth <= 16) and ValidRestoreSymbol(ASymbol), 'Forwarder depth or symbol limit');
    K := LowerCase(AModule) + '!' + ASymbol;
    RestoreRequire(not Visiting.ContainsKey(K), 'Forwarder cycle: ' + K);
    Visiting.Add(K, True);
    try
      Pe := GetModule(AModule);
      case Pe.ExportKind(ASymbol) of
        ekMissing: raise ERestore.Create('Missing target export: ' + K);
        ekForwarded:
          begin
            Target := Pe.ForwarderTarget(ASymbol);
            P := Pos('.', Target);
            // PE forwarder convention is module.symbol, without the .dll extension.
            RestoreRequire((P > 1) and (P < Length(Target)), 'Invalid forwarder: ' + Target);
            Dll := Copy(Target, 1, P - 1) + '.dll';
            Fn := Copy(Target, P + 1, MaxInt);
            Resolve(Dll, Fn, ADepth + 1);
          end;
      end;
    finally Visiting.Remove(K); end;
  end;

begin
  Cache := TObjectDictionary<string, TRestorePe>.Create([doOwnsValues]);
  Hashes := nil;
  Visiting := nil;
  try
    Hashes := TStringList.Create;
    Hashes.Sorted := True;
    Hashes.CaseSensitive := True;
    Visiting := TDictionary<string, Boolean>.Create;
    Total := 0;
    GetModule(AName);
    for Symbol in ASymbols do Resolve(AName, Symbol, 0);
    Result := RestoreHash(TEncoding.UTF8.GetBytes(Hashes.Text));
  finally Visiting.Free; Hashes.Free; Cache.Free; end;
end;

function TRestoreSession.StepEvidence(const AImage: TBytes; const AStep: TRestoreStep): string;
var Pe: TRestorePe; D: Integer; Dll: string;
begin
  Result := '';
  D := AStep.Descriptor;
  if AStep.Kind = 'shim' then
  begin
    Pe := TRestorePe.Create(AImage);
    try
      RestoreRequire(SameText(AStep.NewName, ShimRuntimeName), 'Shim import precondition failed');
    finally Pe.Free; end;
    Exit(ShimRuntimeEvidence(AImage, AStep.ShimTargets, AStep.ShimRuntimePath, AStep.Data));
  end;
  if (AStep.Kind <> 'replace') and (AStep.Kind <> 'symbol') and (AStep.Kind <> 'redirect') then Exit;
  Pe := TRestorePe.Create(AImage);
  try
    RestoreRequire(not Pe.HasBound and (D >= 0) and (D < Length(Pe.Imports)), 'Invalid or bound import descriptor');
    if AStep.Kind = 'replace' then
    begin
      RestoreRequire(not SameText(Pe.Imports[D].Dll, AStep.NewName), 'Replacement name is unchanged');
      Result := VerifyTarget(Pe.Machine, AStep.NewName, Pe.Imports[D].Functions);
    end
    else
    begin
      RestoreRequire((AStep.Thunk >= 0) and (AStep.Thunk < Length(Pe.Imports[D].Functions)) and
        (Pe.Imports[D].Functions[AStep.Thunk] = AStep.OldName), 'Import symbol precondition failed');
      Dll := AStep.TargetDll;
      if AStep.Kind = 'symbol' then RestoreRequire(SameText(Dll, Pe.Imports[D].Dll), 'Symbol edit cannot change its DLL');
      Result := VerifyTarget(Pe.Machine, Dll, [AStep.NewName]);
    end;
  finally Pe.Free; end;
end;

function WorkbenchEditOf(const AStep: TRestoreStep): TWorkbenchEdit;
begin
  Result := Default(TWorkbenchEdit);
  Result.Kind := Copy(AStep.Kind, 4, MaxInt);
  Result.Target := AStep.WorkbenchTarget;
  Result.Index := AStep.WorkbenchIndex;
  Result.Value := AStep.WorkbenchValue;
  Result.AuxValue := AStep.WorkbenchAuxValue;
  Result.Offset := AStep.Offset;
  Result.Data := Copy(AStep.Data);
end;

function ApplyWorkbenchStep(const AImage: TBytes; const AStep: TRestoreStep): TBytes;
var Image: TWorkbenchImage; Edit: TWorkbenchEdit;
begin
  Edit := WorkbenchEditOf(AStep);
  if ModernOperation(Edit.Kind) then
  begin
    Result := ModernApply(AImage, Edit);
    RestoreRequire(Length(Result) <= RestoreMaxImage, 'Modernization result exceeds image budget');
    Exit;
  end;
  Image := TWorkbenchImage.Create(AImage);
  try
    Result := Image.ApplyEdit(Edit);
    RestoreRequire(Length(Result) <= RestoreMaxImage, 'Workbench result exceeds image budget');
  finally Image.Free; end;
end;

function TRestoreSession.ApplyStep(const AImage: TBytes; const AStep: TRestoreStep): TBytes;
var
  LBefore, LAfter: TRestorePe;
  LEdits: TArray<TImportEdit>;
  LRepairs: TArray<TRepairFinding>;
  LFinding: TRepairFinding;
  LMessage: string;
  LChecksum: Cardinal;
  LFixable: Boolean;
  LShim: TArray<TShimTarget>;
  LShimBase: TBytes;
  LOverlay: TArray<TImportOverlayTarget>;
  I, J: Integer;
begin
  if AStep.PreHash <> '' then RestoreRequire(RestoreHash(AImage) = AStep.PreHash, 'Working image precondition failed');
  if (AStep.Kind <> 'replace') and (AStep.Kind <> 'symbol') and (AStep.Kind <> 'redirect') then
    RestoreRequire(AStep.Descriptor = -1, 'Unexpected descriptor in non-import step');
  if (AStep.Kind = 'headers') or (AStep.Kind = 'checksum') then
    RestoreRequire((AStep.OldName = '') and (AStep.NewName = ''), 'Unexpected header step fields');
  LBefore := TRestorePe.Create(AImage);
  try
    if AStep.Kind = 'replace' then
    begin
      if (AStep.Descriptor < 0) or (AStep.Descriptor >= Length(LBefore.Imports)) then raise ERestore.Create('Invalid descriptor');
      if not SameText(LBefore.Imports[AStep.Descriptor].Dll, AStep.OldName) or not ValidDllName(AStep.NewName) or LBefore.HasBound then
        raise ERestore.Create('Import precondition failed');
      SetLength(LEdits, 1);
      LEdits[0].Descriptor := AStep.Descriptor;
      LEdits[0].Thunk := -1;
      LEdits[0].NewText := AStep.NewName;
      if not EditImports(AImage, LEdits, Result, LMessage) then raise ERestore.Create(LMessage);
    end
    else if AStep.Kind = 'shim' then
    begin
      LShim := ShimResolveTargets(LBefore, AStep.ShimTargets);
      LShimBase := AImage;
      if LBefore.HasBound then
      begin
        // the new import table is a copy: bound imports are removed from it (the loader resolves the names again)
        if not UnbindImportsInImage(AImage, LShimBase, LMessage) then raise ERestore.Create(LMessage);
        LBefore.Free;
        LBefore := TRestorePe.Create(LShimBase);
      end;
      SetLength(LOverlay, Length(LShim));
      for I := 0 to High(LShim) do
      begin
        LOverlay[I].Descriptor := LShim[I].Descriptor;
        LOverlay[I].Thunk := LShim[I].Thunk;
        LOverlay[I].IatRva := LShim[I].IatRva;
        LOverlay[I].Name := LShim[I].Func;
      end;
      if not AddImportOverlay(LShimBase, ShimRuntimeName, LOverlay, Result, LMessage) then raise ERestore.Create(LMessage);
    end
    else if AStep.Kind = 'symbol' then
      Result := RewriteImportSymbol(AImage, AStep.Descriptor, AStep.Thunk, AStep.OldName, AStep.NewName)
    else if AStep.Kind = 'redirect' then
      Result := RewriteRedirect(AImage, AStep.Descriptor, AStep.Thunk, AStep.OldName, AStep.TargetDll, AStep.NewName, AStep.Sites)
    else if AStep.Kind = 'resource' then
    begin
      RestoreRequire(RestoreHash(AStep.Data) = AStep.NewName, 'Resource payload hash mismatch');
      if AStep.ResourceType = '#5' then DecodeRestoreDialog(AStep.Data);
      Result := RewriteResource(AImage, AStep.ResourceType, AStep.ResourceName, AStep.Language,
        AStep.OldName, AStep.Data, AStep.CodePage);
    end
    else if AStep.Kind = 'path' then
      Result := RewritePath(AImage, AStep.Offset, AStep.Unicode, AStep.OldName, AStep.NewName)
    else if StartsText('pe.', AStep.Kind) then
      Result := ApplyWorkbenchStep(AImage, AStep)
    else if AStep.Kind = 'headers' then
    begin
      LRepairs := FindHeaderProblems(AImage);
      LFixable := False;
      for LFinding in LRepairs do if LFinding.Fixable then LFixable := True;
      if not LFixable then raise ERestore.Create('No fixable header findings');
      Result := Copy(AImage);
      ApplyHeaderRepairs(Result, LRepairs);
    end
    else if AStep.Kind = 'checksum' then
    begin
      Result := Copy(AImage);
      LChecksum := ComputePeChecksum(Result, LBefore.PeOffset);
      Move(LChecksum, Result[Int64(LBefore.PeOffset) + 24 + 64], SizeOf(LChecksum));
      if CompareMem(@Result[0], @AImage[0], Length(AImage)) then raise ERestore.Create('Checksum is already correct');
    end
    else raise ERestore.Create('Unknown plan step');
    LAfter := TRestorePe.Create(Result);
    try
      if (LAfter.Machine <> LBefore.Machine) or (LAfter.IsDll <> LBefore.IsDll) then raise ERestore.Create('PE machine or image type changed unexpectedly');
      if AStep.Kind = 'replace' then
      begin
        if not SameImports(LBefore.Imports, LAfter.Imports, AStep.Descriptor, AStep.NewName) then raise ERestore.Create('Unexpected import changes; edit rejected');
      end
      else if AStep.Kind = 'shim' then
      begin
        RestoreRequire(Length(LAfter.Imports) = Length(LBefore.Imports) + Length(LShim), 'Unexpected import changes; edit rejected');
        for I := 0 to High(LBefore.Imports) do
        begin
          RestoreRequire(SameText(LBefore.Imports[I].Dll, LAfter.Imports[I].Dll) and
            (Length(LBefore.Imports[I].Functions) = Length(LAfter.Imports[I].Functions)), 'Unexpected import changes; edit rejected');
          for J := 0 to High(LBefore.Imports[I].Functions) do
            RestoreRequire(LBefore.Imports[I].Functions[J] = LAfter.Imports[I].Functions[J], 'Unexpected import changes; edit rejected');
        end;
        for I := 0 to High(LShim) do
        begin
          J := Length(LBefore.Imports) + I;
          RestoreRequire(SameText(LAfter.Imports[J].Dll, ShimRuntimeName) and (Length(LAfter.Imports[J].Functions) = 1) and
            (LAfter.Imports[J].Functions[0] = LShim[I].Func), 'Unexpected import changes; edit rejected');
          if LShim[I].IatRva <> 0 then
            RestoreRequire(LAfter.IatRva(J, 0) = LShim[I].IatRva, 'Shim slot mismatch')
          else
            RestoreRequire(LAfter.IatRva(J, 0) = LBefore.IatRva(LShim[I].Descriptor, LShim[I].Thunk), 'Shim slot mismatch');
        end;
      end
      else if (AStep.Kind <> 'symbol') and (AStep.Kind <> 'redirect') and
        not SameImports(LBefore.Imports, LAfter.Imports, -1, '') then raise ERestore.Create('Unexpected import changes; edit rejected');
      if not LBefore.HasBound then
        for I := 0 to High(LBefore.Imports) do
          for J := 0 to High(LBefore.Imports[I].Functions) do
            RestoreRequire(LBefore.IatRva(I, J) = LAfter.IatRva(I, J), 'Existing IAT slot changed');
      if WorstSeverity(CheckImageBeforeSave(Result, True)) = ssError then raise ERestore.Create('Result has structural errors; edit rejected');
    finally
      LAfter.Free;
    end;
  finally
    LBefore.Free;
  end;
end;

procedure TRestoreSession.ReplaceWorking(const AImage: TBytes; const ASteps: TArray<TRestoreStep>);
var
  LPe: TRestorePe;
  LHash: string;
begin
  LHash := RestoreHash(AImage);
  LPe := TRestorePe.Create(AImage);
  FPe.Free;
  FPe := LPe;
  FWorking := AImage;
  FWorkingHash := LHash;
  FSteps := ASteps;
  FFindings := nil;
end;

procedure TRestoreSession.AppendStep(const AStep: TRestoreStep; const AImage: TBytes);
begin
  if Length(FSteps) >= RestoreMaxSteps then raise ERestore.Create('Plan step limit reached');
  ReplaceWorking(AImage, FSteps + [AStep]);
end;

procedure TRestoreSession.StageReplacement(ADescriptor: Integer; const AName: string);
var
  LStep: TRestoreStep;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  RestoreRequire((ADescriptor >= 0) and (ADescriptor < Length(FPe.Imports)), 'Invalid descriptor');
  LStep := Default(TRestoreStep);
  LStep.Kind := 'replace';
  LStep.Descriptor := ADescriptor;
  LStep.OldName := FPe.Imports[ADescriptor].Dll;
  LStep.NewName := AName;
  StageStep(LStep);
end;

function TRestoreSession.CurrentPlanSchema: string;
var S: TRestoreStep;
begin
  Result := PreviousPlanSchema;
  if Length(FSteps) > 32 then Result := WorkbenchPlanSchema;
  for S in FSteps do
  begin
    if S.Kind = 'shim' then Exit(PlanSchema);
    if StartsText('pe.', S.Kind) then Result := WorkbenchPlanSchema;
  end;
end;

function TRestoreSession.WorkbenchImage: TWorkbenchImage;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := TWorkbenchImage.Create(FWorking);
end;

function TRestoreSession.MakeWorkbenchStep(const AEdit: TWorkbenchEdit): TRestoreStep;
var Image: TWorkbenchImage; F: TWorkbenchField;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  RestoreRequire(WorkbenchOperationKnown(AEdit.Kind), 'Unknown PE Workbench edit');
  RestoreRequire(Length(AEdit.Data) <= WorkbenchMaxPayload, 'Workbench payload exceeds budget');
  RestoreRequire((AEdit.Offset >= 0) and (AEdit.Offset <= RestoreMaxImage) and
    (AEdit.Index >= -1) and (AEdit.Index < WorkbenchMaxRows) and (Length(AEdit.Target) <= 4096), 'Invalid Workbench edit metadata');
  Result := Default(TRestoreStep);
  Result.Kind := 'pe.' + AEdit.Kind; Result.Descriptor := -1;
  Result.WorkbenchTarget := AEdit.Target; Result.WorkbenchIndex := AEdit.Index;
  Result.WorkbenchValue := AEdit.Value; Result.WorkbenchAuxValue := AEdit.AuxValue;
  Result.Offset := AEdit.Offset; Result.Data := Copy(AEdit.Data);
  Result.NewName := AEdit.Target;
  if Result.NewName = '' then Result.NewName := UIntToStr(AEdit.Value);
  Image := WorkbenchImage;
  try
    if AEdit.Kind = 'field' then
      for F in Image.Fields do if F.Key = AEdit.Target then
      begin Result.OldName := UIntToStr(F.Value); Result.NewName := UIntToStr(AEdit.Value); Break; end;
    if AEdit.Kind = 'rebase' then Result.OldName := UIntToStr(Image.ImageBase);
    if (AEdit.Kind = 'patch') or (AEdit.Kind = 'section-data') or
      (AEdit.Kind = 'addsection') or (AEdit.Kind = 'overlay') or (AEdit.Kind = 'append-overlay') or
      (AEdit.Kind = 'fill') or (AEdit.Kind = 'replace-matches') or (AEdit.Kind = 'text') or
      (AEdit.Kind = 'exports') or (AEdit.Kind = 'relocations') or (AEdit.Kind = 'debug-guid') or
      ModernOperation(AEdit.Kind) then
      Result.NewName := Format('%d bytes; SHA-256 %s', [Length(AEdit.Data), RestoreHash(AEdit.Data)]);
  finally Image.Free; end;
  Result := PrepareStep(Result);
end;

function TRestoreSession.HasShim: Boolean;
var S: TRestoreStep;
begin
  Result := False;
  for S in FSteps do if S.Kind = 'shim' then Exit(True);
end;

function TRestoreSession.ShimAnalysisJson: TJSONObject;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := ShimAnalysis(FWorking);
end;

function TRestoreSession.ShimDiagnosticsJson: TJSONObject;
begin
  Result := ShimDiagnostics;
end;

function TRestoreSession.ShimDiagnosticsJsonFiltered(const AApi, ARule, AStatus: string; ALimit: Integer): TJSONObject;
begin
  Result := ShimDiagnosticsFiltered(AApi,ARule,AStatus,ALimit);
end;

function TRestoreSession.MakeShimStep(ADescriptor: Integer; const ARuntimePath, ARulesJson: string;
  const ASelection: TArray<string>): TRestoreStep;
var Targets: TArray<TShimTarget>; I: Integer; Keys: TStringList;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  RestoreRequire((ADescriptor = -1) or ((ADescriptor >= 0) and (ADescriptor < Length(FPe.Imports))), 'Invalid shim descriptor');
  Targets := ShimSelectTargets(FPe, TEncoding.UTF8.GetBytes(ARulesJson), ADescriptor, ASelection);
  Result := Default(TRestoreStep);
  Result.Kind := 'shim';
  Result.Descriptor := -1;
  Result.NewName := ShimRuntimeName;
  SetLength(Result.ShimTargets, Length(Targets));
  for I := 0 to High(Targets) do Result.ShimTargets[I] := Targets[I].Key;
  Keys := TStringList.Create;
  try
    Keys.Sorted := True; Keys.Duplicates := dupIgnore;
    for I := 0 to High(Targets) do Keys.Add(Targets[I].Key);
    SetLength(Result.ShimTargets, Keys.Count);
    for I := 0 to Keys.Count - 1 do Result.ShimTargets[I] := Keys[I];
  finally Keys.Free; end;
  Result.ShimRuntimePath := ExpandFileName(Trim(ARuntimePath));
  Result.Data := TEncoding.UTF8.GetBytes(ARulesJson);
  Result := PrepareStep(Result);
end;

function TRestoreSession.Difference: TWorkbenchDiff;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := WorkbenchCompare(FOriginal, FWorking);
end;

function TRestoreSession.WorkingImage: TBytes;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := Copy(FWorking);
end;

function TRestoreSession.ResourceRows: TArray<TRestoreResource>;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := RestoreResources(FWorking);
end;

function TRestoreSession.EnvironmentRows: TArray<TRestoreEnvironmentHint>;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := EnvironmentHints(FWorking);
end;

function TRestoreSession.AbiPreflight(ADescriptor, AThunk: Integer; const ADll, ASymbol: string): TJSONObject;
var Path, Evidence: string;
begin
  RestoreRequire(Loaded and (ADescriptor >= 0) and (ADescriptor < Length(FPe.Imports)), 'Select an import descriptor');
  RestoreRequire((AThunk >= 0) and (AThunk < Length(FPe.Imports[ADescriptor].Functions)), 'Select an import symbol');
  Path := FindCandidate(ADll, ExtractFileDir(FSource), FExtra, '');
  RestoreRequire(Path <> '', 'Local candidate not found');
  Result := InspectAbi(FPe.Imports[ADescriptor].Functions[AThunk], ASymbol, FPe.Machine, ReadRestoreFile(Path));
  try
    try
      Evidence := VerifyTarget(FPe.Machine, ADll, [ASymbol]);
      Result.AddPair('localChainVerified', TJSONBool.Create(True));
      Result.AddPair('candidateEvidenceSha256', Evidence);
    except
      on E: Exception do
      begin
        Result.AddPair('localChainVerified', TJSONBool.Create(False));
        Result.AddPair('localChainDetail', E.Message);
      end;
    end;
  except Result.Free; raise; end;
end;

function TRestoreSession.InspectCall(ADescriptor, AThunk: Integer; ARva: Cardinal): TRestoreCallSite;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := InspectRestoreCall(FWorking, ADescriptor, AThunk, ARva);
end;

function TRestoreSession.CallSites(ADescriptor, AThunk: Integer): TArray<TRestoreCallSite>;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := FindRestoreCallSites(FWorking, ADescriptor, AThunk);
end;

function TRestoreSession.MakeSymbolStep(ADescriptor, AThunk: Integer; const AName: string): TRestoreStep;
begin
  RestoreRequire(Loaded and (ADescriptor >= 0) and (ADescriptor < Length(FPe.Imports)), 'Select an import descriptor');
  RestoreRequire((AThunk >= 0) and (AThunk < Length(FPe.Imports[ADescriptor].Functions)), 'Select an import symbol');
  Result := Default(TRestoreStep);
  Result.Kind := 'symbol';
  Result.Descriptor := ADescriptor;
  Result.Thunk := AThunk;
  Result.TargetDll := FPe.Imports[ADescriptor].Dll;
  Result.OldName := FPe.Imports[ADescriptor].Functions[AThunk];
  Result.NewName := AName;
  Result := PrepareStep(Result);
end;

function TRestoreSession.MakeRedirectStep(ADescriptor, AThunk: Integer; const ADll, ASymbol: string;
  const ASites: TArray<Cardinal>): TRestoreStep;
begin
  RestoreRequire(Loaded and (ADescriptor >= 0) and (ADescriptor < Length(FPe.Imports)), 'Select an import descriptor');
  RestoreRequire((AThunk >= 0) and (AThunk < Length(FPe.Imports[ADescriptor].Functions)), 'Select an import symbol');
  Result := Default(TRestoreStep);
  Result.Kind := 'redirect';
  Result.Descriptor := ADescriptor;
  Result.Thunk := AThunk;
  Result.TargetDll := ADll;
  Result.OldName := FPe.Imports[ADescriptor].Functions[AThunk];
  Result.NewName := ASymbol;
  Result.Sites := Copy(ASites);
  Result := PrepareStep(Result);
end;

function TRestoreSession.MakeResourceStep(const AType, AName: string; ALanguage: Word; ACodePage: Cardinal;
  const AData: TBytes): TRestoreStep;
var Rows: TArray<TRestoreResource>; I: Integer;
begin
  RestoreRequire(Loaded and (Length(AData) <= RestoreMaxResource), 'No image or resource exceeds budget');
  Rows := ResourceRows;
  I := ResourceIndex(Rows, AType, AName, ALanguage);
  Result := Default(TRestoreStep);
  Result.Kind := 'resource';
  Result.Descriptor := -1;
  Result.ResourceType := AType;
  Result.ResourceName := AName;
  Result.Language := ALanguage;
  Result.CodePage := ACodePage;
  if I >= 0 then Result.OldName := Rows[I].Hash;
  Result.NewName := RestoreHash(AData);
  Result.Data := Copy(AData);
  Result := PrepareStep(Result);
end;

function TRestoreSession.MakeManifestStep(AId, ALanguage: Word; const AXml: string): TRestoreStep;
begin
  RestoreRequire(AId > 0, 'Manifest resource ID must be positive');
  Result := MakeResourceStep('#24', '#' + IntToStr(AId), ALanguage, 65001, ManifestBytes(AXml));
end;

function TRestoreSession.MakeStringTableStep(AId, ALanguage: Word; const AStrings: TArray<string>): TRestoreStep;
begin
  RestoreRequire(AId > 0, 'String table block ID must be positive');
  Result := MakeResourceStep('#6', '#' + IntToStr(AId), ALanguage, 1200, EncodeStringTable(AStrings));
end;

function TRestoreSession.MakeDialogStep(const AName: string; ALanguage: Word; const AEdit: TRestoreDialogEdit): TRestoreStep;
var Rows: TArray<TRestoreResource>; I: Integer;
begin
  Rows := ResourceRows;
  I := ResourceIndex(Rows, '#5', AName, ALanguage);
  RestoreRequire(I >= 0, 'Dialog resource not found');
  Result := MakeResourceStep('#5', AName, ALanguage, Rows[I].CodePage, RewriteRestoreDialog(Rows[I].Data, AEdit));
end;

function TRestoreSession.MakePathStep(AOffset: Int64; AUnicode: Boolean; const AOld, ANew: string): TRestoreStep;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := Default(TRestoreStep);
  Result.Kind := 'path';
  Result.Descriptor := -1;
  Result.Offset := AOffset;
  Result.Unicode := AUnicode;
  Result.OldName := AOld;
  Result.NewName := ANew;
  Result := PrepareStep(Result);
end;

function TRestoreSession.PrepareStep(const AStep: TRestoreStep): TRestoreStep;
var Evidence: string;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := CloneStep(AStep);
  RestoreRequire((AStep.PreHash = '') or (AStep.PreHash = WorkingHash), 'Stale repair step; refresh preview');
  Result.PreHash := WorkingHash;
  Evidence := StepEvidence(FWorking, Result);
  RestoreRequire((AStep.CandidateHash = '') or (AStep.CandidateHash = Evidence), 'Candidate DLL evidence changed');
  Result.CandidateHash := Evidence;
end;

function WorkbenchDiffJson(const ADiff: TWorkbenchDiff): TJSONObject;
var Rows: TJSONArray; R: TWorkbenchDiffRange; J: TJSONObject;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('beforeSize', TJSONNumber.Create(ADiff.BeforeSize));
    Result.AddPair('afterSize', TJSONNumber.Create(ADiff.AfterSize));
    Result.AddPair('differentBytePositions', TJSONNumber.Create(ADiff.ChangedBytes));
    Result.AddPair('truncated', TJSONBool.Create(ADiff.Truncated));
    Rows := TJSONArray.Create; Result.AddPair('ranges', Rows);
    for R in ADiff.Ranges do
    begin
      J := TJSONObject.Create; Rows.AddElement(J);
      J.AddPair('offset', TJSONNumber.Create(R.Offset)); J.AddPair('size', TJSONNumber.Create(R.Size));
      J.AddPair('kind', R.Kind); J.AddPair('beforeHex', R.BeforeHex); J.AddPair('afterHex', R.AfterHex);
    end;
  except Result.Free; raise; end;
end;

function TRestoreSession.PreviewStep(const AStep: TRestoreStep): TJSONObject;
var S: TRestoreStep; B: TBytes; D: TWorkbenchDiff; Findings: TJSONArray; F: TSaveFinding; J: TJSONObject;
begin
  S := PrepareStep(AStep);
  B := ApplyStep(FWorking, S);
  D := WorkbenchCompare(FWorking, B, 128);
  Result := TJSONObject.Create;
  try
    Result.AddPair('step', StepJson(S, False));
    Result.AddPair('beforeSha256', WorkingHash);
    Result.AddPair('afterSha256', RestoreHash(B));
    Result.AddPair('beforeSize', TJSONNumber.Create(Length(FWorking)));
    Result.AddPair('afterSize', TJSONNumber.Create(Length(B)));
    Result.AddPair('differentBytePositions', TJSONNumber.Create(D.ChangedBytes));
    Result.AddPair('signatureInvalidated', TJSONBool.Create(SignedImage));
    Result.AddPair('abiProven', TJSONBool.Create(False));
    Result.AddPair('requiresReview', TJSONBool.Create(True));
    Result.AddPair('diff', WorkbenchDiffJson(D));
    if S.Kind = 'shim' then
    begin
      Result.AddPair('shimRuntime', S.ShimRuntimePath);
      Result.AddPair('rulesSha256', RestoreHash(S.Data));
      Result.AddPair('deploymentRequired', TJSONBool.Create(True));
      Result.AddPair('staticCoverageOnly', TJSONBool.Create(True));
      Result.AddPair('shimAnalysis', ShimAnalysis(FWorking));
    end;
    if (Copy(S.Kind, 1, 3) = 'pe.') and ModernOperation(Copy(S.Kind, 4, MaxInt)) then
      Result.AddPair('modernization', ModernChangesJson(FWorking, B, WorkbenchEditOf(S)));
    Findings := TJSONArray.Create; Result.AddPair('validation', Findings);
    for F in CheckImageBeforeSave(B, True) do
    begin
      J := TJSONObject.Create; Findings.AddElement(J);
      J.AddPair('severity', TJSONNumber.Create(Ord(F.Severity))); J.AddPair('detail', F.Text);
    end;
  except Result.Free; raise; end;
end;

procedure TRestoreSession.StageStep(const AStep: TRestoreStep);
var S, Old: TRestoreStep; Total: Int64;
begin
  RestoreRequire(Length(FSteps) < RestoreMaxSteps, 'Plan step limit reached');
  Total := Length(AStep.Data);
  for Old in FSteps do Inc(Total, Length(Old.Data));
  RestoreRequire(Total <= 10 * 1024 * 1024, 'Plan payload budget reached');
  S := PrepareStep(AStep);
  if S.Kind = 'shim' then
    for Old in FSteps do if Old.Kind = 'shim' then
      RestoreRequire(SameText(Old.ShimRuntimePath, S.ShimRuntimePath) and
        SameText(Old.CandidateHash, S.CandidateHash) and SameText(RestoreHash(Old.Data), RestoreHash(S.Data)),
        'A package cannot contain different shim runtime or rule versions');
  AppendStep(S, ApplyStep(FWorking, S));
end;

function TRestoreSession.DifferenceJson: TJSONObject;
begin
  Result := WorkbenchDiffJson(Difference);
  Result.AddPair('sourceSha256', SourceHash);
  Result.AddPair('workingSha256', WorkingHash);
end;

function TRestoreSession.WorkbenchJson: TJSONObject;
var Image: TWorkbenchImage; A: TJSONArray; J: TJSONObject; F: TWorkbenchField;
  S: TWorkbenchSection; D: TWorkbenchDirectory; E: TWorkbenchExport; Debug: TWorkbenchDebug; Rel: TWorkbenchRelocation;
begin
  Image := WorkbenchImage;
  try
    Result := TJSONObject.Create;
    try
      Result.AddPair('schema', 'nativelens.restore.workbench/1');
      Result.AddPair('source', Source); Result.AddPair('sourceSha256', SourceHash);
      Result.AddPair('workingSha256', WorkingHash); Result.AddPair('size', TJSONNumber.Create(Length(FWorking)));
      Result.AddPair('machine', Machine); Result.AddPair('imageBase', UIntToStr(Image.ImageBase));
      Result.AddPair('overlayOffset', TJSONNumber.Create(Image.OverlayOffset));
      Result.AddPair('overlaySize', TJSONNumber.Create(Length(FWorking) - Image.OverlayOffset));
      A := TJSONArray.Create; Result.AddPair('fields', A);
      for F in Image.Fields do
      begin
        J := TJSONObject.Create; A.AddElement(J);
        J.AddPair('group', F.Group); J.AddPair('key', F.Key); J.AddPair('name', F.Name);
        J.AddPair('offset', TJSONNumber.Create(F.Offset)); J.AddPair('width', TJSONNumber.Create(F.Width));
        J.AddPair('value', UIntToStr(F.Value)); J.AddPair('hex', '0x' + IntToHex(F.Value, F.Width * 2));
        J.AddPair('editable', TJSONBool.Create(F.Editable)); J.AddPair('detail', F.Detail);
      end;
      A := TJSONArray.Create; Result.AddPair('sections', A);
      for S in Image.Sections do
      begin
        J := TJSONObject.Create; A.AddElement(J);
        J.AddPair('index', TJSONNumber.Create(S.Index)); J.AddPair('name', S.Name);
        J.AddPair('rva', TJSONNumber.Create(Int64(S.Rva))); J.AddPair('virtualSize', TJSONNumber.Create(Int64(S.VirtualSize)));
        J.AddPair('offset', TJSONNumber.Create(Int64(S.RawOffset))); J.AddPair('rawSize', TJSONNumber.Create(Int64(S.RawSize)));
        J.AddPair('characteristics', TJSONNumber.Create(Int64(S.Characteristics))); J.AddPair('permissions', WorkbenchPermissions(S.Characteristics));
        J.AddPair('entropy', TJSONNumber.Create(S.Entropy));
      end;
      A := TJSONArray.Create; Result.AddPair('directories', A);
      for D in Image.Directories do
      begin
        J := TJSONObject.Create; A.AddElement(J);
        J.AddPair('index', TJSONNumber.Create(D.Index)); J.AddPair('name', D.Name);
        J.AddPair('address', TJSONNumber.Create(Int64(D.Address))); J.AddPair('size', TJSONNumber.Create(Int64(D.Size)));
        J.AddPair('offset', TJSONNumber.Create(D.Offset)); J.AddPair('fileAddress', TJSONBool.Create(D.FileAddress));
        J.AddPair('mapped', TJSONBool.Create(D.Mapped)); J.AddPair('detail', D.Detail);
      end;
      A := TJSONArray.Create; Result.AddPair('exports', A);
      try
        for E in Image.ExportRows do
        begin
          J := TJSONObject.Create; A.AddElement(J);
          J.AddPair('name', E.Name); J.AddPair('ordinal', TJSONNumber.Create(Int64(E.Ordinal)));
          J.AddPair('rva', TJSONNumber.Create(Int64(E.Rva))); J.AddPair('offset', TJSONNumber.Create(E.Offset));
          J.AddPair('forwarder', E.Forwarder); J.AddPair('named', TJSONBool.Create(E.Named));
        end;
      except on Ex: ERestoreWorkbench do Result.AddPair('exportInventoryError', Ex.Message); end;
      A := TJSONArray.Create; Result.AddPair('debug', A);
      try
        for Debug in Image.DebugRows do
        begin
          J := TJSONObject.Create; A.AddElement(J);
          J.AddPair('index', TJSONNumber.Create(Debug.Index)); J.AddPair('type', TJSONNumber.Create(Int64(Debug.Kind)));
          J.AddPair('entryOffset', TJSONNumber.Create(Debug.EntryOffset)); J.AddPair('dataOffset', TJSONNumber.Create(Debug.DataOffset));
          J.AddPair('size', TJSONNumber.Create(Int64(Debug.Size))); J.AddPair('timestamp', UIntToStr(Debug.TimeDateStamp));
          J.AddPair('codeView', Debug.Signature); J.AddPair('pdbPath', Debug.PdbPath); J.AddPair('guid', Debug.Guid);
          J.AddPair('age', UIntToStr(Debug.Age)); J.AddPair('pathCapacity', TJSONNumber.Create(Debug.PathCapacity));
        end;
      except on Ex: ERestoreWorkbench do Result.AddPair('debugInventoryError', Ex.Message); end;
      A := TJSONArray.Create; Result.AddPair('relocations', A);
      try
        for Rel in Image.Relocations do
        begin
          J := TJSONObject.Create; A.AddElement(J);
          J.AddPair('rva', TJSONNumber.Create(Int64(Rel.Rva))); J.AddPair('type', TJSONNumber.Create(Rel.Kind));
          J.AddPair('width', TJSONNumber.Create(Rel.Width)); J.AddPair('entryOffset', TJSONNumber.Create(Rel.EntryOffset));
          J.AddPair('targetOffset', TJSONNumber.Create(Rel.TargetOffset));
        end;
      except on Ex: ERestoreWorkbench do Result.AddPair('relocationInventoryError', Ex.Message); end;
    except Result.Free; raise; end;
  finally Image.Free; end;
end;

procedure TRestoreSession.SaveWorkbenchReport(const APath: string);
var J: TJSONObject;
begin
  J := WorkbenchJson;
  try
    J.AddPair('validation', ValidationJson); J.AddPair('diff', DifferenceJson);
    J.AddPair('restore', ReportJson);
    WriteRestoreNew(APath, TEncoding.UTF8.GetBytes(J.ToJSON));
  finally J.Free; end;
end;

function TRestoreSession.Candidates(ADescriptor: Integer): TArray<TRestoreCandidate>;
const
  MaxCandidateFiles = 256;
var
  LRows: TList<TRestoreCandidate>;
  LSeen: TDictionary<string, Boolean>;
  LDirs: TArray<string>;
  LDir, LPath: string;
  LSearch: TSearchRec;
  LRow: TRestoreCandidate;
  LPe: TRestorePe;
  LRequest: TImportEntry;
  LCount: Integer;
  LBytes: Int64;
  LData: TBytes;
begin
  Result := nil;
  if not Loaded then raise ERestore.Create('Open a PE image first');
  if (ADescriptor < 0) or (ADescriptor >= Length(FPe.Imports)) then raise ERestore.Create('Select a root import descriptor');
  LRequest := FPe.Imports[ADescriptor];
  LRows := TList<TRestoreCandidate>.Create;
  LSeen := TDictionary<string, Boolean>.Create;
  try
    LDirs := [ExtractFileDir(FSource), FExtra];
    LCount := 0;
    LBytes := 0;
    for LDir in LDirs do
    begin
      if (LDir = '') or not DirectoryExists(LDir) then Continue;
      if System.SysUtils.FindFirst(IncludeTrailingPathDelimiter(LDir) + '*', faAnyFile, LSearch) <> 0 then Continue;
      try
        repeat
          if (LSearch.Attr and faDirectory) <> 0 then Continue;
          if not ValidDllName(LSearch.Name) or IsApiSet(LSearch.Name) then Continue;
          if SameText(LSearch.Name, LRequest.Dll) or LSeen.ContainsKey(LowerCase(LSearch.Name)) then Continue;
          LPath := IncludeTrailingPathDelimiter(LDir) + LSearch.Name;
          if SameText(ExpandFileName(LPath), FSource) then Continue;
          LSeen.Add(LowerCase(LSearch.Name), True);
          Inc(LCount);
          if (LCount > MaxCandidateFiles) or (LBytes >= MaxGraphBytes) then Break;
          LRow := Default(TRestoreCandidate);
          LRow.Name := LSearch.Name;
          LRow.Path := LPath;
          try
            LData := ReadRestoreFile(LPath, Min(Int64(RestoreMaxImage), MaxGraphBytes - LBytes));
            Inc(LBytes, Length(LData));
            LPe := TRestorePe.Create(LData);
            LData := nil;
            try
              if not LPe.IsDll or (LPe.Machine <> FPe.Machine) then
              begin
                LRow.Status := 'Image mismatch';
                LRow.Detail := 'Expected a ' + RestoreMachineName(FPe.Machine) + ' DLL; found ' + RestoreMachineName(LPe.Machine) + IfThen(LPe.IsDll, ' DLL', ' image') + '.';
              end
              else
              begin
                CheckExports(LPe, LRequest, LRow.Missing, LRow.Forwarded, LRow.Detail);
                if LRow.Missing > 0 then LRow.Status := 'Missing exports'
                else if LRow.Forwarded > 0 then
                begin
                  LRow.Status := 'Forwarded exports';
                  LRow.Detail := LRow.Detail + '; verify the local forwarder chain in a repair preview.';
                end
                else
                begin
                  LRow.Status := 'Exports present';
                  LRow.Detail := 'All imported names/ordinals exported, machine matches; ABI and behavior unknown.';
                  LRow.Usable := True;
                end;
              end;
            finally
              LPe.Free;
            end;
          except
            on E: Exception do
            begin
              LRow.Status := 'Unreadable';
              LRow.Detail := E.Message;
            end;
          end;
          LRows.Add(LRow);
        until System.SysUtils.FindNext(LSearch) <> 0;
      finally
        System.SysUtils.FindClose(LSearch);
      end;
      if (LCount > MaxCandidateFiles) or (LBytes >= MaxGraphBytes) then Break;
    end;
    LRows.Sort(TComparer<TRestoreCandidate>.Construct(
      function(const A, B: TRestoreCandidate): Integer
      begin
        Result := Ord(B.Usable) - Ord(A.Usable);
        if Result = 0 then Result := (A.Missing + A.Forwarded) - (B.Missing + B.Forwarded);
        if Result = 0 then Result := CompareText(A.Name, B.Name);
      end));
    Result := LRows.ToArray;
  finally
    LSeen.Free;
    LRows.Free;
  end;
end;

procedure TRestoreSession.StageHeaderRepairs;
var
  LStep: TRestoreStep;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  LStep := Default(TRestoreStep);
  LStep.Kind := 'headers';
  LStep.Descriptor := -1;
  StageStep(LStep);
end;

procedure TRestoreSession.StageChecksum;
var
  LStep: TRestoreStep;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  LStep := Default(TRestoreStep);
  LStep.Kind := 'checksum';
  LStep.Descriptor := -1;
  StageStep(LStep);
end;

procedure TRestoreSession.Undo;
var
  LImage: TBytes;
  LSteps: TArray<TRestoreStep>;
  LStep: TRestoreStep;
begin
  if Length(FSteps) = 0 then raise ERestore.Create('No staged changes');
  LSteps := Copy(FSteps, 0, Length(FSteps) - 1);
  LImage := FOriginal;
  for LStep in LSteps do LImage := ApplyStep(LImage, LStep);
  ReplaceWorking(LImage, LSteps);
end;

procedure TRestoreSession.Reset;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  ReplaceWorking(FOriginal, nil);
end;

procedure TRestoreSession.SaveImage(const APath: string);
var LStep: TRestoreStep; LImage: TBytes; Evidence: string;
begin
  if not Loaded or (Length(FSteps) = 0) then raise ERestore.Create('No staged image');
  if HasShim then raise ERestore.Create('Shim steps require Export Compatibility Package; plain image export would omit the DLL and rules');
  if WorstSeverity(CheckImageBeforeSave(FWorking, True)) = ssError then raise ERestore.Create('Image failed structural validation');
  if not SameText(RestoreHash(ReadRestoreFile(FSource)), FSourceHash) then raise ERestore.Create('Original changed on disk; reopen it');
  LImage := FOriginal;
  for LStep in FSteps do
  begin
    Evidence := StepEvidence(LImage, LStep);
    RestoreRequire(Evidence = LStep.CandidateHash, 'Candidate DLL evidence changed; restage the repair');
    LImage := ApplyStep(LImage, LStep);
  end;
  if RestoreHash(LImage) <> WorkingHash then raise ERestore.Create('Plan replay differs from staged image');
  WriteRestoreNew(APath, FWorking);
end;

procedure TRestoreSession.SavePlan(const APath: string);
var
  LRoot: TJSONObject;
  LSteps: TJSONArray;
  LStep: TRestoreStep;
  LBytes: TBytes;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  LRoot := TJSONObject.Create;
  try
    LRoot.AddPair('schema', CurrentPlanSchema);
    LRoot.AddPair('sourceSha256', FSourceHash);
    LRoot.AddPair('workingSha256', WorkingHash);
    LSteps := TJSONArray.Create;
    LRoot.AddPair('steps', LSteps);
    for LStep in FSteps do LSteps.AddElement(StepJson(LStep));
    LBytes := TEncoding.UTF8.GetBytes(LRoot.ToJSON);
    RestoreRequire(Length(LBytes) <= MaxPlanBytes, 'Serialized plan exceeds size limit');
    WriteRestoreNew(APath, LBytes);
  finally
    LRoot.Free;
  end;
end;

procedure TRestoreSession.LoadPlan(const APath: string);
var
  LValue, LEntry: TJSONValue;
  LRoot: TJSONObject;
  LSteps: TJSONArray;
  LPlan: TArray<TRestoreStep>;
  LStep: TRestoreStep;
  LImage: TBytes;
  LText, Schema, Evidence: string;
  Legacy: Boolean;
  I: Integer;
  TotalPayload: Int64;
begin
  if not Loaded then raise ERestore.Create('Open the original PE image before loading a plan');
  LText := TEncoding.UTF8.GetString(ReadRestoreFile(APath, MaxPlanBytes));
  ValidateRestoreJson(LText);
  LValue := TJSONObject.ParseJSONValue(LText, True);
  try
    if not (LValue is TJSONObject) then raise ERestore.Create('Invalid plan JSON');
    LRoot := TJSONObject(LValue);
    Schema := RequiredString(LRoot, 'schema');
    Legacy := Schema = LegacyPlanSchema;
    if not Legacy and (Schema <> PlanSchema) and (Schema <> WorkbenchPlanSchema) and (Schema <> PreviousPlanSchema) then raise ERestore.Create('Unsupported plan schema');
    if not SameText(RequiredString(LRoot, 'sourceSha256'), FSourceHash) then raise ERestore.Create('Original SHA-256 does not match plan');
    if not (LRoot.GetValue('steps') is TJSONArray) then raise ERestore.Create('Missing plan steps');
    LSteps := TJSONArray(LRoot.GetValue('steps'));
    if LSteps.Count > RestoreMaxSteps then raise ERestore.Create('Plan step limit reached');
    SetLength(LPlan, LSteps.Count);
    LImage := FOriginal;
    TotalPayload := 0;
    for I := 0 to LSteps.Count - 1 do
    begin
      LEntry := LSteps.Items[I];
      if not (LEntry is TJSONObject) then raise ERestore.Create('Invalid plan step');
      LStep := ParseStep(TJSONObject(LEntry), Legacy);
      if (LStep.Kind = 'shim') and not FileExists(LStep.ShimRuntimePath) and
        FileExists(TPath.Combine(ExtractFilePath(APath), ShimRuntimeName)) then
        LStep.ShimRuntimePath := TPath.Combine(ExtractFilePath(APath), ShimRuntimeName);
      if StartsText('pe.', LStep.Kind) then RestoreRequire((Schema = WorkbenchPlanSchema) or (Schema = PlanSchema), 'PE Workbench steps require plan schema 3 or 4');
      if LStep.Kind = 'shim' then
      begin
        RestoreRequire(Schema = PlanSchema, 'Shim steps require plan schema 4');
        RestoreRequire(SameText(LStep.PreHash, RestoreHash(LImage)), 'Shim step precondition does not match replay image');
      end;
      Inc(TotalPayload, Length(LStep.Data));
      RestoreRequire(TotalPayload <= 10 * 1024 * 1024, 'Plan payload budget reached');
      Evidence := StepEvidence(LImage, LStep);
      if Legacy then
      begin
        LStep.PreHash := RestoreHash(LImage);
        LStep.CandidateHash := Evidence;
      end
      else RestoreRequire(Evidence = LStep.CandidateHash, 'Candidate DLL evidence differs from plan');
      LImage := ApplyStep(LImage, LStep);
      LPlan[I] := LStep;
    end;
    if not SameText(RequiredString(LRoot, 'workingSha256'), RestoreHash(LImage)) then raise ERestore.Create('Replayed working SHA-256 does not match plan');
    ReplaceWorking(LImage, LPlan);
  finally LValue.Free; end;
end;

function TRestoreSession.SuggestionsJson: TJSONArray;
var R: TRestoreFinding; D, I: Integer; O: TJSONObject;

  procedure Add(const AKind, ASeverity, AAction, ADetail: string; ADescriptor: Integer);
  begin
    O := TJSONObject.Create;
    Result.AddElement(O);
    O.AddPair('id', AKind + ':' + IntToStr(Result.Count - 1));
    O.AddPair('kind', AKind);
    O.AddPair('severity', ASeverity);
    O.AddPair('action', AAction);
    O.AddPair('detail', ADetail);
    O.AddPair('descriptor', TJSONNumber.Create(ADescriptor));
    O.AddPair('requiresReview', TJSONBool.Create(True));
  end;

begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Result := TJSONArray.Create;
  try
    if Length(FFindings) = 0 then Add('analysis', 'info', 'restore.analyze', 'Run Dependency Doctor first.', -1);
    for R in FFindings do
    begin
      D := -1;
      if R.Depth = 0 then
        for I := 0 to High(FPe.Imports) do
          if FPe.Imports[I].Dll = R.Dll then
          begin
            if D <> -1 then begin D := -1; Break; end;
            D := I;
          end;
      if (R.Status = 'Not found') or (R.Status = 'Missing exports') or (R.Status = 'Image mismatch') then
      begin
        if D >= 0 then Add('dependency', 'warning', 'restore.replace', R.Dll + ': ' + R.Detail, D)
        else Add('dependency', 'warning', 'restore.inspect_dependency', R.Parent + ': ' + R.Dll + ': ' + R.Detail, -1);
      end
      else if R.Status = 'Forwarded exports' then Add('forwarder', 'info', 'restore.abi', R.Dll + ': ' + R.Detail, D)
      else if R.Status = 'Header proposal' then Add('header', 'warning', 'restore.headers', R.Detail, -1);
    end;
    Add('manifest', 'info', 'restore.manifest', 'Review manifest, DPI and documented compatibility declarations; no settings changed automatically.', -1);
    Add('environment', 'info', 'restore.environment', 'Inspect static file/registry/COM hints and optional runtime evidence.', -1);
    if Length(FSteps) > 0 then Add('validation', 'info', 'restore.checksum', 'Review checksum and validate repaired output; run application tests separately.', -1);
  except Result.Free; raise; end;
end;

function TRestoreSession.ValidationJson: TJSONObject;
var
  Findings: TArray<TSaveFinding>;
  Finding: TSaveFinding;
  Rows: TJSONArray;
  Row: TJSONObject;
  Severity: string;
begin
  RestoreRequire(Loaded, 'Open a PE image first');
  Findings := CheckImageBeforeSave(FWorking, WorkingHash <> SourceHash);
  Result := TJSONObject.Create;
  try
    Result.AddPair('workingSha256', WorkingHash);
    Result.AddPair('structuralErrors', TJSONBool.Create(WorstSeverity(Findings) = ssError));
    Result.AddPair('changed', TJSONBool.Create(WorkingHash <> SourceHash));
    Result.AddPair('signatureInvalidated', TJSONBool.Create(SignedImage and (WorkingHash <> SourceHash)));
    Result.AddPair('abiProven', TJSONBool.Create(False));
    Result.AddPair('loaderTested', TJSONBool.Create(False));
    Rows := TJSONArray.Create;
    Result.AddPair('findings', Rows);
    for Finding in Findings do
    begin
      case Finding.Severity of
        ssError: Severity := 'error';
        ssWarning: Severity := 'warning';
      else Severity := 'info'; end;
      Row := TJSONObject.Create;
      Rows.AddElement(Row);
      Row.AddPair('severity', Severity);
      Row.AddPair('detail', Finding.Text);
    end;
  except Result.Free; raise; end;
end;

function TRestoreSession.ReportJson: TJSONObject;
var
  LRows, LSteps: TJSONArray;
  LRow: TRestoreFinding;
  LStep: TRestoreStep;
  LObject: TJSONObject;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('schema', 'nativelens.restore.report/1');
    Result.AddPair('planSchema', CurrentPlanSchema);
    Result.AddPair('source', FSource);
    Result.AddPair('sourceSha256', FSourceHash);
    Result.AddPair('workingSha256', WorkingHash);
    Result.AddPair('extra', FExtra);
    Result.AddPair('machine', Machine);
    Result.AddPair('sourceCertificateTablePresent', TJSONBool.Create(SignedImage));
    Result.AddPair('analysisAvailable', TJSONBool.Create(Length(FFindings) > 0));
    Result.AddPair('abiVerified', TJSONBool.Create(False));
    LRows := TJSONArray.Create;
    Result.AddPair('findings', LRows);
    for LRow in FFindings do
    begin
      LObject := TJSONObject.Create;
      LRows.AddElement(LObject);
      LObject.AddPair('depth', TJSONNumber.Create(LRow.Depth));
      LObject.AddPair('parent', LRow.Parent);
      LObject.AddPair('dll', LRow.Dll);
      LObject.AddPair('status', LRow.Status);
      LObject.AddPair('candidate', LRow.Candidate);
      LObject.AddPair('detail', LRow.Detail);
      LObject.AddPair('missing', TJSONNumber.Create(LRow.Missing));
      LObject.AddPair('forwarded', TJSONNumber.Create(LRow.Forwarded));
    end;
    LSteps := TJSONArray.Create;
    Result.AddPair('steps', LSteps);
    for LStep in FSteps do LSteps.AddElement(StepJson(LStep, False));
    if Loaded then Result.AddPair('suggestions', SuggestionsJson);
    if Loaded and HasShim then Result.AddPair('shimAnalysis', ShimAnalysis(FWorking));
    Result.AddPair('shimDeploymentRequired', TJSONBool.Create(HasShim));
  except
    Result.Free;
    raise;
  end;
end;

function TRestoreSession.PlanJsonText: string;
var Root: TJSONObject; A: TJSONArray; S: TRestoreStep;
begin
  Root := TJSONObject.Create;
  try
    Root.AddPair('schema', CurrentPlanSchema);
    Root.AddPair('sourceSha256', FSourceHash);
    Root.AddPair('workingSha256', WorkingHash);
    A := TJSONArray.Create; Root.AddPair('steps', A);
    for S in FSteps do A.AddElement(StepJson(S));
    Result := Root.ToJSON;
    RestoreRequire(Length(Result) <= MaxPlanBytes, 'Plan exceeds serialization limit');
  finally Root.Free; end;
end;

procedure TRestoreSession.ExportShimPackage(const AFolder: string; const AProfileText: string);
var S, First: TRestoreStep; Before, RuntimeBytes, Replayed: TBytes;
    OutDir, TempDir, SourceName, SrcPath: string;
    Guid: TGUID; N: Integer; Root: TJSONObject; Files: TJSONArray; Entry: TJSONObject;
  procedure AddFile(const ARelative: string; const ABytes: TBytes);
  var Path: string;
  begin
    Path := TPath.Combine(TempDir, ARelative);
    ForceDirectories(ExtractFilePath(Path));
    WriteRestoreNew(Path, ABytes);
    Entry := TJSONObject.Create;
    Files.AddElement(Entry);
    Entry.AddPair('path', StringReplace(ARelative, '\', '/', [rfReplaceAll]));
    Entry.AddPair('sha256', RestoreHash(ABytes));
    Entry.AddPair('size', TJSONNumber.Create(Length(ABytes)));
  end;
begin
  RestoreRequire(Loaded and HasShim, 'Stage a compatibility shim before package export');
  RestoreRequire(WorstSeverity(CheckImageBeforeSave(FWorking, True)) <> ssError, 'Staged PE fails structural validation');
  SrcPath := ExpandFileName(Trim(AFolder));
  RestoreRequire((Length(SrcPath) >= 4) and (SrcPath[2] = ':') and (SrcPath[3] = '\') and
    not DirectoryExists(SrcPath) and not FileExists(SrcPath) and DirectoryExists(ExtractFileDir(SrcPath)),
    'Choose a new folder under an existing local directory');
  Before := ReadRestoreFile(FSource);
  RestoreRequire(SameText(RestoreHash(Before), FSourceHash), 'Original file changed; reopen');
  Replayed := FOriginal;
  First := Default(TRestoreStep);
  N := 0;
  for S in FSteps do
  begin
    RestoreRequire(SameText(StepEvidence(Replayed, S), S.CandidateHash), 'Shim DLL or other candidate evidence changed');
    if S.Kind = 'shim' then
    begin
      if N = 0 then First := S
      else RestoreRequire(SameText(First.CandidateHash, S.CandidateHash) and
        SameText(RestoreHash(First.Data), RestoreHash(S.Data)), 'Different shim package components');
      Inc(N);
    end;
    Replayed := ApplyStep(Replayed, S);
  end;
  RestoreRequire(N > 0, 'No staged shim');
  RestoreRequire(SameText(RestoreHash(Replayed), WorkingHash), 'Replayed working state differs');
  RuntimeBytes := ReadRestoreFile(First.ShimRuntimePath);
  RestoreRequire(SameText(RestoreHash(RuntimeBytes), First.CandidateHash), 'Shim DLL changed');
  if AProfileText <> '' then
  begin
    RestoreRequire(ShimProfileRules(AProfileText, FOriginal, ExtractFileName(FSource)) =
      TEncoding.UTF8.GetString(First.Data), 'Profile rules differ from the staged shim step');
    ShimProfileRequireRuntime(AProfileText, First.ShimRuntimePath);
  end;
  if CreateGUID(Guid) <> 0 then raise ERestore.Create('Cannot create package staging id');
  OutDir := SrcPath;
  TempDir := OutDir + '.' + GUIDToString(Guid) + '.tmp';
  RestoreRequire(not DirectoryExists(TempDir) and not FileExists(TempDir), 'Package staging already exists');
  ForceDirectories(TempDir);
  try
    SourceName := ExtractFileName(FSource);
    Files := TJSONArray.Create;
    Root := TJSONObject.Create;
    try
      Root.AddPair('schema', 'nativelens.restore.shim.package/1');
      Root.AddPair('sourceSha256', FSourceHash);
      Root.AddPair('workingSha256', WorkingHash);
      Root.AddPair('runtimeSha256', First.CandidateHash);
      Root.AddPair('rulesSha256', RestoreHash(First.Data));
      if AProfileText <> '' then Root.AddPair('profileSha256', RestoreHash(TEncoding.UTF8.GetBytes(AProfileText)));
      Root.AddPair('architecture', Machine);
      Root.AddPair('importChangeCount', TJSONNumber.Create(N));
      Root.AddPair('signatureInvalidated', TJSONBool.Create(SignedImage));
      Root.AddPair('windowsRuntimeVerified', TJSONBool.Create(False));
      Root.AddPair('rollback', 'Restore Original/' + SourceName + ' and remove the colocated DLL and JSON');
      Root.AddPair('files', Files);
      AddFile(SourceName, FWorking);
      AddFile('Original\' + SourceName, Before);
      AddFile(ShimRuntimeName, RuntimeBytes);
      AddFile(ShimRulesName, First.Data);
      if AProfileText <> '' then AddFile(ShimProfileFileName, TEncoding.UTF8.GetBytes(AProfileText));
      AddFile('restore-plan.json', TEncoding.UTF8.GetBytes(PlanJsonText));
      WriteRestoreNew(TPath.Combine(TempDir, 'shim-package-manifest.json'), TEncoding.UTF8.GetBytes(Root.ToJSON));
    finally Root.Free; end;
    if not MoveFileEx(PChar(TempDir), PChar(OutDir), MOVEFILE_WRITE_THROUGH) then RaiseLastOSError;
    TempDir := '';
  finally
    if (TempDir <> '') and DirectoryExists(TempDir) then TDirectory.Delete(TempDir, True);
  end;
end;

procedure TRestoreSession.SaveReport(const APath: string);
var
  LRoot: TJSONObject;
begin
  if not Loaded then raise ERestore.Create('Open a PE image first');
  LRoot := ReportJson;
  try WriteRestoreNew(APath, TEncoding.UTF8.GetBytes(LRoot.ToJSON)); finally LRoot.Free; end;
end;

end.
