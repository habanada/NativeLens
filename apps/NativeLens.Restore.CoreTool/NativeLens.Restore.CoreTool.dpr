// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensRestoreCoreTool;

{$R 'NativeLens.Restore.CoreTool.res'}

{$APPTYPE CONSOLE}
{$B-}

uses System.SysUtils, System.JSON, System.Classes, System.NetEncoding,
  Winapi.Windows, NativeLens.PeImportEdit, NativeLens.Restore, NativeLens.Restore.Pe, NativeLens.Restore.Layout,
  NativeLens.Restore.Resources, NativeLens.Restore.Dialogs, NativeLens.Restore.Edits,
  NativeLens.Restore.Abi, NativeLens.Restore.Environment, NativeLens.Restore.Runtime, NativeLens.Restore.Workbench,
  NativeLens.Restore.Modernize, NativeLens.Restore.Modernize.Core, NativeLens.Restore.ShimProfiles;

function Text(AObject: TJSONObject; const AKey: string; AOptional: Boolean = False): string;
var V: TJSONValue;
begin
  V := AObject.GetValue(AKey);
  if AOptional and (V = nil) then Exit('');
  RestoreRequire(V is TJSONString, 'Expected text field: ' + AKey);
  Result := V.Value;
end;

function Num(AObject: TJSONObject; const AKey: string; AMin, AMax: Int64): Int64;
var V: TJSONValue;
begin
  V := AObject.GetValue(AKey);
  RestoreRequire((V is TJSONNumber) and TryStrToInt64(V.Value, Result) and (Result >= AMin) and (Result <= AMax), 'Invalid numeric field: ' + AKey);
end;

function Flag(AObject: TJSONObject; const AKey: string): Boolean;
var V: TJSONValue;
begin
  V := AObject.GetValue(AKey);
  if V = nil then Exit(False);
  RestoreRequire(V is TJSONBool, 'Expected boolean: ' + AKey);
  Result := SameText(V.Value, 'true');
end;

function Arr(AObject: TJSONObject; const AKey: string; AMax: Integer): TJSONArray;
var V: TJSONValue;
begin
  V := AObject.GetValue(AKey);
  RestoreRequire((V is TJSONArray) and (TJSONArray(V).Count <= AMax), 'Invalid array: ' + AKey);
  Result := TJSONArray(V);
end;

function StringArray(AObject: TJSONObject; const AKey: string; AMax: Integer): TArray<string>;
var A: TJSONArray; I: Integer;
begin
  A := Arr(AObject, AKey, AMax);
  SetLength(Result, A.Count);
  for I := 0 to A.Count - 1 do
  begin
    RestoreRequire(A.Items[I] is TJSONString, 'Expected string array');
    Result[I] := A.Items[I].Value;
  end;
end;
function ShimDescriptorOf(AObject: TJSONObject): Integer;
begin
  // optional: restricts the shim to the imports of one library; absent = the whole program
  if AObject.GetValue('descriptor') = nil then Result := -1
  else Result := Integer(Num(AObject, 'descriptor', 0, 1023));
end;

function ShimFunctionsOf(AObject: TJSONObject): TArray<string>;
begin
  // optional list of "library!function"; absent = every import covered by an active rule
  Result := nil;
  if AObject.GetValue('functions') <> nil then Result := StringArray(AObject, 'functions', 4096);
end;


// Integer input is read from the original JSON text, never through Double.
function WorkbenchNum(O: TJSONObject; const AKey: string; ADefault: UInt64 = 0): UInt64;
var V: TJSONValue;
begin
  V := O.GetValue(AKey);
  if V = nil then Exit(ADefault);
  RestoreRequire((V is TJSONString) or (V is TJSONNumber), 'Expected integer or numeric string: ' + AKey);
  Result := WorkbenchUnsigned(V.Value);
end;

function WorkbenchEditFromJson(O: TJSONObject; const AKind: string): TWorkbenchEdit;
var P, H: string; N: UInt64; PayloadCount: Integer;
  procedure Required(const AKey: string);
  begin RestoreRequire(O.GetValue(AKey) <> nil, Result.Kind + ' requires ' + AKey); end;
begin
  Result := Default(TWorkbenchEdit); Result.Kind := Copy(AKind, 4, MaxInt);
  RestoreRequire(WorkbenchOperationKnown(Result.Kind), 'Unknown PE Workbench operation');
  if (Result.Kind = 'field') or (Result.Kind = 'section') or (Result.Kind = 'addsection') or
    (Result.Kind = 'directory') or (Result.Kind = 'rebase') or (Result.Kind = 'realign') or
    (Result.Kind = 'header-space') or (Result.Kind = 'resize-section') or (Result.Kind = 'bss-section') or
    (Result.Kind = 'exports') or (Result.Kind = 'fill') or (Result.Kind = 'copy-range') or
    (Result.Kind = 'replace-matches') or (Result.Kind = 'text') or
    (Result.Kind = 'debug-age') or (Result.Kind = 'debug-timestamp') or
    (Result.Kind = 'modern-icon') then Required('value');
  if Result.Kind = 'modern-icon' then Required('target');
  if (Result.Kind = 'directory') or (Result.Kind = 'addsection') or (Result.Kind = 'resize-section') or
    (Result.Kind = 'bss-section') or (Result.Kind = 'exports') or (Result.Kind = 'copy-range') then Required('auxValue');
  if (Result.Kind = 'section') or (Result.Kind = 'section-data') or (Result.Kind = 'directory') or
    (Result.Kind = 'resize-section') or (Result.Kind = 'remove-empty-section') or
    (Copy(Result.Kind, 1, 6) = 'debug-') then Required('index');
  if (Result.Kind = 'patch') or (Result.Kind = 'fill') or (Result.Kind = 'copy-range') or
    (Result.Kind = 'replace-matches') or (Result.Kind = 'text') then Required('offset');
  Result.Target := Text(O, 'target', True); Result.Index := -1;
  if O.GetValue('index') <> nil then Result.Index := Integer(Num(O, 'index', -1, WorkbenchMaxRows - 1));
  Result.Value := WorkbenchNum(O, 'value'); Result.AuxValue := WorkbenchNum(O, 'auxValue');
  N := WorkbenchNum(O, 'offset'); RestoreRequire(N <= RestoreMaxImage, 'Offset exceeds image limit'); Result.Offset := Int64(N);
  PayloadCount := Ord(O.GetValue('payloadPath') <> nil) + Ord(O.GetValue('hex') <> nil) +
    Ord(O.GetValue('text') <> nil) + Ord(O.GetValue('guid') <> nil);
  RestoreRequire(PayloadCount <= 1, 'Use only one of payloadPath, hex, text or guid');
  if (Result.Kind = 'patch') or (Result.Kind = 'section-data') or (Result.Kind = 'overlay') or
    (Result.Kind = 'append-overlay') or (Result.Kind = 'fill') or (Result.Kind = 'replace-matches') or
    (Result.Kind = 'text') or (Result.Kind = 'exports') or (Result.Kind = 'relocations') or
    (Result.Kind = 'debug-guid') or ModernOperation(Result.Kind) then
    RestoreRequire(PayloadCount = 1, 'This edit requires an explicit payload');
  P := Text(O, 'payloadPath', True); H := Text(O, 'hex', True);
  if O.GetValue('payloadPath') <> nil then RestoreRequire(P <> '', 'payloadPath must not be empty');
  if P <> '' then Result.Data := ReadRestoreFile(P, WorkbenchMaxPayload)
  else if O.GetValue('text') <> nil then Result.Data := TEncoding.UTF8.GetBytes(Text(O, 'text', True))
  else if O.GetValue('guid') <> nil then
  begin
    RestoreRequire(Result.Kind = 'debug-guid', 'guid is only valid for a debug-guid edit');
    Result.Data := WorkbenchGuidBytes(Text(O, 'guid'));
  end
  else if H <> '' then Result.Data := WorkbenchParseHex(H);
end;

function ExecuteWorkbench(S: TRestoreSession; O: TJSONObject; const AOp: string): TJSONObject;
var Image: TWorkbenchImage; Address: TWorkbenchAddress; Pattern: TWorkbenchPattern;
  Hits: TArray<TWorkbenchHit>; Hit: TWorkbenchHit; A: TJSONArray; J: TJSONObject;
  B: TBytes; Mode, Query, Path: string; I, Limit, MinLength: Integer;
  Offset, Size, N: UInt64; Truncated: Boolean; Info: TWorkbenchExportInfo;
  Debug: TWorkbenchDebug; Rel: TWorkbenchRelocation;
begin
  if AOp = 'workbench.inventory' then Exit(S.WorkbenchJson);
  if AOp = 'workbench.diff' then Exit(S.DifferenceJson);
  if AOp = 'workbench.report' then
  begin
    Path := Text(O, 'path'); S.SaveWorkbenchReport(Path);
    Result := TJSONObject.Create; Result.AddPair('saved', Path); Exit;
  end;
  Image := S.WorkbenchImage;
  try
    Result := TJSONObject.Create;
    try
      if AOp = 'workbench.address' then
      begin
        RestoreRequire(O.GetValue('value') <> nil, 'Address value is required');
        Address := Image.Resolve(Text(O, 'space'), WorkbenchNum(O, 'value'));
        Result.AddPair('offset', TJSONNumber.Create(Address.Offset));
        Result.AddPair('hasRva', TJSONBool.Create(Address.HasRva));
        Result.AddPair('hasVa', TJSONBool.Create(Address.HasVa));
        if Address.HasRva then Result.AddPair('rva', UIntToStr(Address.Rva));
        if Address.HasVa then Result.AddPair('va', UIntToStr(Address.Va));
        Result.AddPair('section', TJSONNumber.Create(Address.Section));
      end
      else if (AOp = 'workbench.search') or (AOp = 'workbench.strings') then
      begin
        N := WorkbenchNum(O, 'maxHits', WorkbenchMaxRows);
        RestoreRequire((N > 0) and (N <= WorkbenchMaxRows), 'maxHits must be 1..8192'); Limit := Integer(N);
        if AOp = 'workbench.search' then
        begin
          Mode := Text(O, 'mode', True); Query := Text(O, 'query');
          if (Mode = '') or (Mode = 'hex') then Pattern := WorkbenchParsePattern(Query)
          else
          begin
            if Mode = 'ascii' then
            begin
              for I := 1 to Length(Query) do RestoreRequire(Ord(Query[I]) <= 127, 'ASCII query contains non-ASCII characters');
              Pattern.Bytes := TEncoding.ASCII.GetBytes(Query);
            end
            else if Mode = 'utf16le' then Pattern.Bytes := TEncoding.Unicode.GetBytes(Query)
            else raise ERestore.Create('Search mode must be hex, ascii or utf16le');
            SetLength(Pattern.Masks, Length(Pattern.Bytes));
            for I := 0 to High(Pattern.Masks) do Pattern.Masks[I] := $FF;
          end;
          Offset := WorkbenchNum(O, 'offset'); RestoreRequire(Offset <= RestoreMaxImage, 'Invalid search offset');
          Hits := Image.Search(Pattern, Int64(Offset), Limit, Truncated);
        end
        else
        begin
          N := WorkbenchNum(O, 'minLength', 6);
          RestoreRequire((N >= 3) and (N <= 1024), 'minLength must be 3..1024'); MinLength := Integer(N);
          Hits := Image.Strings(MinLength, Limit, Truncated);
        end;
        A := TJSONArray.Create; Result.AddPair('hits', A);
        Result.AddPair('truncated', TJSONBool.Create(Truncated));
        for Hit in Hits do
        begin
          J := TJSONObject.Create; A.AddElement(J);
          J.AddPair('offset', TJSONNumber.Create(Hit.Offset)); J.AddPair('size', TJSONNumber.Create(Hit.Size));
          J.AddPair('encoding', Hit.Encoding); J.AddPair('text', Hit.Text);
        end;
      end
      else if (AOp = 'workbench.extract') or (AOp = 'workbench.hex') then
      begin
        Offset := WorkbenchNum(O, 'offset'); Size := WorkbenchNum(O, 'size', 512);
        RestoreRequire((Offset <= RestoreMaxImage) and (Size <= RestoreMaxImage), 'Invalid byte range');
        if AOp = 'workbench.hex' then
        begin
          RestoreRequire(Size <= 16384, 'Hex display is limited to 16384 bytes per request');
          Result.AddPair('text', Image.HexView(Int64(Offset), Integer(Size)));
        end
        else
        begin
          B := Image.Slice(Int64(Offset), Int64(Size)); Path := Text(O, 'path');
          WriteRestoreNew(Path, B); Result.AddPair('saved', Path);
          Result.AddPair('size', TJSONNumber.Create(Length(B))); Result.AddPair('sha256', RestoreHash(B));
        end;
      end
      else if AOp = 'workbench.exports' then
      begin
        Info := Image.ExportInfo; Result.AddPair('dll', Info.DllName);
        Result.AddPair('base', UIntToStr(Info.BaseOrdinal)); Result.AddPair('timestamp', UIntToStr(Info.TimeDateStamp));
        Result.AddPair('definition', Image.ExportDefinition);
      end
      else if AOp = 'workbench.relocations' then
      begin
        Result.AddPair('definition', Image.RelocationDefinition); A := TJSONArray.Create; Result.AddPair('rows', A);
        for Rel in Image.Relocations do
        begin
          J := TJSONObject.Create; A.AddElement(J); J.AddPair('rva', UIntToStr(Rel.Rva));
          J.AddPair('type', TJSONNumber.Create(Rel.Kind)); J.AddPair('targetOffset', TJSONNumber.Create(Rel.TargetOffset));
        end;
      end
      else if AOp = 'workbench.debug' then
      begin
        A := TJSONArray.Create; Result.AddPair('rows', A);
        for Debug in Image.DebugRows do
        begin
          J := TJSONObject.Create; A.AddElement(J); J.AddPair('index', TJSONNumber.Create(Debug.Index));
          J.AddPair('type', UIntToStr(Debug.Kind)); J.AddPair('timestamp', UIntToStr(Debug.TimeDateStamp));
          J.AddPair('dataOffset', TJSONNumber.Create(Debug.DataOffset)); J.AddPair('size', UIntToStr(Debug.Size));
          J.AddPair('signature', Debug.Signature); J.AddPair('pdbPath', Debug.PdbPath); J.AddPair('guid', Debug.Guid);
          J.AddPair('age', UIntToStr(Debug.Age)); J.AddPair('pathCapacity', TJSONNumber.Create(Debug.PathCapacity));
        end;
      end
      else raise ERestore.Create('Unknown Workbench operation: ' + AOp);
    except Result.Free; raise; end;
  finally Image.Free; end;
end;

function ExecuteOp(S: TRestoreSession; O: TJSONObject): TJSONValue;
var
  Op, Kind, Expected, Candidate: string;
  Step: TRestoreStep;
  Sites: TArray<Cardinal>;
  Rows: TArray<TRestoreResource>;
  A: TJSONArray;
  J, K: TJSONObject;
  Symbols: TJSONArray;
  Imports: TArray<TImportEntry>;
  Strings: TArray<string>;
  B: TBytes;
  I, D, T: Integer;
  N: Int64;
  R: TRestoreCallSite;
  E: TRestoreDialogEdit;
  F: TRestoreForward;
  Forwards: TArray<TRestoreForward>;
  Shim: TRestoreShimSource;
  Evidence: TRestoreRuntimeEvidence;
  ContractA, ContractB: TRestoreAbiContract;
  C: TRestoreCandidate;

  function Contract(AValue: TJSONValue): TRestoreAbiContract;
  var K: TJSONObject;
  begin
    RestoreRequire(AValue is TJSONObject, 'Expected ABI contract');
    K := TJSONObject(AValue);
    Result.Machine := Word(Num(K, 'machine', 0, High(Word)));
    Result.CallingConvention := Text(K, 'callingConvention');
    Result.ResultLayout := Text(K, 'resultLayout');
    Result.ParameterLayout := Text(K, 'parameterLayout');
    Result.Packing := Text(K, 'packing');
    Result.Ownership := Text(K, 'ownership');
    Result.Complete := Flag(K, 'complete');
  end;

begin
  Op := Text(O, 'op');
  Result := nil;
  if Copy(Op, 1, 10) = 'workbench.' then Exit(ExecuteWorkbench(S, O, Op));
  if Op = 'modernize.inventory' then Exit(ModernDetailsJson(S.WorkingImage));
  if Op = 'modernize.profile' then
  begin
    J := TJSONObject.Create;
    try
      J.AddPair('recipe', ModernProfile(Text(O, 'name')));
      J.AddPair('requiresReview', TJSONBool.Create(True));
      Result := J;
    except J.Free; raise; end;
    Exit;
  end;
  if Op = 'analyze' then begin S.Analyze; Exit(S.ReportJson); end;
  if Op = 'report' then Exit(S.ReportJson);
  if Op = 'shim.analysis' then Exit(S.ShimAnalysisJson);
  if Op = 'shim.profile.create' then Exit(TJSONObject.ParseJSONValue(ShimProfileCreate(
    ReadRestoreFile(S.Source), ExtractFileName(S.Source), Text(O,'id'), Text(O,'description'), Text(O,'rules'))));
  if Op = 'shim.profile.check' then Exit(ShimProfileValidate(Text(O,'profile'),
    ReadRestoreFile(S.Source), ExtractFileName(S.Source)));
  if Op = 'shim.profile.duplicate' then Exit(TJSONObject.ParseJSONValue(ShimProfileDuplicate(
    Text(O,'profile'),Text(O,'id'))));
  if Op = 'shim.profile.diff' then Exit(ShimProfileDiff(Text(O,'left'),Text(O,'right')));
  if Op = 'shim.profile.bindruntime' then Exit(TJSONObject.ParseJSONValue(ShimProfileBindRuntime(
    Text(O,'profile'),Text(O,'runtimePath'))));
  if Op = 'shim.diagnostics' then
  begin
    N := 200;
    if O.GetValue('limit') <> nil then N := Num(O,'limit',1,200);
    Exit(S.ShimDiagnosticsJsonFiltered(Text(O,'api',True),Text(O,'rule',True),Text(O,'status',True),Integer(N)));
  end;
  if Op = 'validate' then Exit(S.ValidationJson);
  if Op = 'imports' then
  begin
    Imports := S.Imports;
    A := TJSONArray.Create;
    try
      for D := 0 to High(Imports) do
      begin
        J := TJSONObject.Create;
        A.AddElement(J);
        J.AddPair('descriptor', TJSONNumber.Create(D));
        J.AddPair('dll', Imports[D].Dll);
        Symbols := TJSONArray.Create;
        J.AddPair('symbols', Symbols);
        for T := 0 to High(Imports[D].Functions) do
        begin
          K := TJSONObject.Create;
          Symbols.AddElement(K);
          K.AddPair('thunk', TJSONNumber.Create(T));
          K.AddPair('name', Imports[D].Functions[T]);
        end;
      end;
      Exit(A);
    except A.Free; raise; end;
  end;
  if Op = 'resources' then Exit(ResourceInventoryJson(S.ResourceRows));
  if Op = 'environment' then Exit(EnvironmentHintsJson(S.EnvironmentRows));
  if Op = 'suggestions' then Exit(S.SuggestionsJson);
  if Op = 'registry' then Exit(ProbeRegistry(Text(O, 'root'), Text(O, 'key'), Flag(O, 'is64'), Flag(O, 'readDefault')).ToJson);
  if Op = 'com' then Exit(ProbeComRegistration(Text(O, 'clsid'), Flag(O, 'is64')));
  if Op = 'runtime.csv' then
  begin
    Evidence := ReadProcMonCsv(Text(O, 'path'), Text(O, 'process'), Cardinal(Num(O, 'pid', 1, High(Cardinal))));
    Exit(Evidence.ToJson);
  end;
  if Op = 'runtime.modules' then Exit(SnapshotModules(Cardinal(Num(O, 'pid', 1, High(Cardinal))), Text(O, 'path')));
  if Op = 'abi.compare' then
  begin
    ContractA := Contract(O.GetValue('expected'));
    ContractB := Contract(O.GetValue('actual'));
    Exit(CompareAbiContracts(ContractA, ContractB).ToJson);
  end;
  if Op = 'abi' then Exit(S.AbiPreflight(Integer(Num(O, 'descriptor', 0, 1023)), Integer(Num(O, 'thunk', 0, 8191)), Text(O, 'dll'), Text(O, 'symbol')));
  if Op = 'candidates' then
  begin
    A := TJSONArray.Create;
    try
      for C in S.Candidates(Integer(Num(O, 'descriptor', 0, 1023))) do
      begin
        J := TJSONObject.Create;
        A.AddElement(J);
        J.AddPair('name', C.Name);
        J.AddPair('path', C.Path);
        J.AddPair('status', C.Status);
        J.AddPair('detail', C.Detail);
        J.AddPair('usable', TJSONBool.Create(C.Usable));
      end;
      Exit(A);
    except A.Free; raise; end;
  end;
  if Op = 'call' then
  begin
    R := S.InspectCall(Integer(Num(O, 'descriptor', 0, 1023)), Integer(Num(O, 'thunk', 0, 8191)), Cardinal(Num(O, 'rva', 0, High(Cardinal))));
    J := TJSONObject.Create;
    J.AddPair('rva', TJSONNumber.Create(Int64(R.Rva)));
    J.AddPair('iatRva', TJSONNumber.Create(Int64(R.IatRva)));
    J.AddPair('offset', TJSONNumber.Create(R.Offset));
    J.AddPair('instruction', R.Instruction);
    J.AddPair('relocationPresent', TJSONBool.Create(R.RelocationPresent));
    J.AddPair('base64', TNetEncoding.Base64.EncodeBytesToString(R.Bytes));
    Exit(J);
  end;
  if (Op = 'resource.read') or (Op = 'manifest.read') or (Op = 'dialog.read') or (Op = 'stringtable.read') then
  begin
    Rows := S.ResourceRows;
    if Op = 'manifest.read' then Kind := '#24' else if Op = 'dialog.read' then Kind := '#5'
    else if Op = 'stringtable.read' then Kind := '#6' else Kind := Text(O, 'type');
    I := ResourceIndex(Rows, Kind, Text(O, 'name'), Word(Num(O, 'language', 0, High(Word))));
    RestoreRequire(I >= 0, 'Resource not found');
    if Op = 'manifest.read' then Exit(ManifestDetails(Rows[I].Data));
    if Op = 'dialog.read' then Exit(DecodeRestoreDialog(Rows[I].Data).ToJson);
    if Op = 'stringtable.read' then
    begin
      Strings := DecodeStringTable(Rows[I].Data);
      A := TJSONArray.Create;
      try
        for I := 0 to High(Strings) do A.AddElement(TJSONString.Create(Strings[I]));
        Exit(A);
      except A.Free; raise; end;
    end;
    J := TJSONObject.Create;
    J.AddPair('base64', TNetEncoding.Base64.EncodeBytesToString(Rows[I].Data));
    J.AddPair('sha256', Rows[I].Hash);
    Exit(J);
  end;
  if Op = 'manifest.new' then
  begin
    B := NewCompatibilityManifest(Text(O, 'identity'), Text(O, 'dpiMode'), Flag(O, 'commonControls'),
      Flag(O, 'longPath'), StringArray(O, 'supportedOs', 16));
    Exit(ManifestDetails(B));
  end;
  if Op = 'shim' then
  begin
    A := Arr(O, 'forwards', 2048);
    SetLength(Forwards, A.Count);
    for I := 0 to A.Count - 1 do
    begin
      RestoreRequire(A.Items[I] is TJSONObject, 'Invalid forwarder');
      J := TJSONObject(A.Items[I]);
      F.ExportName := Text(J, 'name');
      F.Ordinal := Integer(Num(J, 'ordinal', 0, High(Word)));
      F.TargetName := Text(J, 'target');
      Forwards[I] := F;
    end;
    Shim := BuildForwarderSource(Text(O, 'name'), Text(O, 'targetDll'), Word(Num(O, 'machine', 0, High(Word))), ReadRestoreFile(Text(O, 'targetPath')), Forwards);
    J := TJSONObject.Create;
    J.AddPair('def', Shim.DefText);
    J.AddPair('c', Shim.CText);
    J.AddPair('build', Shim.BuildInstructions);
    J.AddPair('targetSha256', Shim.TargetSha256);
    Exit(J);
  end;
  if (Op = 'preview') or (Op = 'stage') then
  begin
    Expected := Text(O, 'expectedSha256');
    RestoreRequire(Expected = S.WorkingHash, 'Working SHA-256 differs; get a fresh report');
    Kind := Text(O, 'kind');
    Step := Default(TRestoreStep);
    if Kind = 'replace' then
    begin
      D := Integer(Num(O, 'descriptor', 0, 1023));
      RestoreRequire(D < Length(S.Imports), 'Invalid descriptor');
      Step.Kind := Kind;
      Step.Descriptor := D;
      Step.OldName := S.Imports[D].Dll;
      Step.NewName := Text(O, 'dll');
      Step.PreHash := Expected;
    end
    else if Kind = 'shim' then
    begin
      if O.GetValue('profilePath') <> nil then
      begin
        B := ReadRestoreFile(Text(O,'profilePath'),ShimProfileMaxBytes);
        ShimProfileRequireRuntime(TEncoding.UTF8.GetString(B),Text(O,'runtimePath'));
        Step := S.MakeShimStep(ShimDescriptorOf(O),Text(O,'runtimePath'),
          ShimProfileRules(TEncoding.UTF8.GetString(B),ReadRestoreFile(S.Source),ExtractFileName(S.Source)),ShimFunctionsOf(O));
      end
      else Step := S.MakeShimStep(ShimDescriptorOf(O),
        Text(O, 'runtimePath'), TEncoding.UTF8.GetString(ReadRestoreFile(Text(O, 'rulesPath'), 1024 * 1024)),
        ShimFunctionsOf(O));
    end
    else if Kind = 'symbol' then Step := S.MakeSymbolStep(Integer(Num(O, 'descriptor', 0, 1023)), Integer(Num(O, 'thunk', 0, 8191)), Text(O, 'symbol'))
    else if Kind = 'redirect' then
    begin
      D := Integer(Num(O, 'descriptor', 0, 1023));
      T := Integer(Num(O, 'thunk', 0, 8191));
      A := Arr(O, 'sites', RestoreMaxRedirectSites);
      SetLength(Sites, A.Count);
      for I := 0 to A.Count - 1 do
      begin
        RestoreRequire((A.Items[I] is TJSONNumber) and TryStrToInt64(A.Items[I].Value, N) and (N >= 0) and (N <= High(Cardinal)), 'Invalid site RVA');
        Sites[I] := Cardinal(N);
      end;
      Step := S.MakeRedirectStep(D, T, Text(O, 'dll'), Text(O, 'symbol'), Sites);
    end
    else if Kind = 'manifest' then Step := S.MakeManifestStep(Word(Num(O, 'id', 1, High(Word))), Word(Num(O, 'language', 0, High(Word))), Text(O, 'xml'))
    else if Kind = 'resource' then Step := S.MakeResourceStep(Text(O, 'type'), Text(O, 'name'), Word(Num(O, 'language', 0, High(Word))), Cardinal(Num(O, 'codePage', 0, High(Cardinal))), ReadRestoreFile(Text(O, 'payloadPath'), RestoreMaxResource))
    else if Kind = 'stringtable' then Step := S.MakeStringTableStep(Word(Num(O, 'id', 1, High(Word))), Word(Num(O, 'language', 0, High(Word))), StringArray(O, 'strings', 16))
    else if Kind = 'dialog' then
    begin
      E := Default(TRestoreDialogEdit);
      E.Index := Integer(Num(O, 'index', -1, 2047));
      E.ChangeText := Flag(O, 'changeText');
      E.ChangeBounds := Flag(O, 'changeBounds');
      if E.ChangeText then E.Text := Text(O, 'text');
      if E.ChangeBounds then
      begin
        E.Bounds.X := SmallInt(Num(O, 'x', Low(SmallInt), High(SmallInt)));
        E.Bounds.Y := SmallInt(Num(O, 'y', Low(SmallInt), High(SmallInt)));
        E.Bounds.CX := SmallInt(Num(O, 'cx', 0, High(SmallInt)));
        E.Bounds.CY := SmallInt(Num(O, 'cy', 0, High(SmallInt)));
      end;
      Step := S.MakeDialogStep(Text(O, 'name'), Word(Num(O, 'language', 0, High(Word))), E);
    end
    else if Kind = 'path' then Step := S.MakePathStep(Num(O, 'offset', 0, RestoreMaxImage), Flag(O, 'unicode'), Text(O, 'old'), Text(O, 'new'))
    else if Copy(Kind, 1, 3) = 'pe.' then Step := S.MakeWorkbenchStep(WorkbenchEditFromJson(O, Kind))
    else if (Kind = 'headers') or (Kind = 'checksum') then begin Step.Kind := Kind; Step.Descriptor := -1; Step.PreHash := Expected; end
    else raise ERestore.Create('Unknown step kind');
    if Op = 'preview' then Exit(S.PreviewStep(Step));
    RestoreRequire(Flag(O, 'confirmed'), 'Explicit repair confirmation required');
    Candidate := Text(O, 'candidateEvidenceSha256', True);
    if (Kind = 'replace') or (Kind = 'symbol') or (Kind = 'redirect') or (Kind = 'shim') then
      RestoreRequire(Candidate <> '', 'Use candidateEvidenceSha256 from the reviewed preview');
    if Candidate <> '' then
    begin
      RestoreRequire((Step.CandidateHash = '') or (Step.CandidateHash = Candidate), 'Candidate evidence differs from preview');
      Step.CandidateHash := Candidate;
    end;
    S.StageStep(Step);
    Exit(S.ReportJson);
  end;
  if Op = 'undo' then S.Undo
  else if Op = 'reset' then S.Reset
  else if Op = 'load.plan' then S.LoadPlan(Text(O, 'path'))
  else if Op = 'save.plan' then S.SavePlan(Text(O, 'path'))
  else if Op = 'save.image' then S.SaveImage(Text(O, 'path'))
  else if Op = 'shim.package' then
  begin
    if O.GetValue('profilePath') <> nil then
      S.ExportShimPackage(Text(O,'path'),TEncoding.UTF8.GetString(ReadRestoreFile(Text(O,'profilePath'),ShimProfileMaxBytes)))
    else S.ExportShimPackage(Text(O,'path'));
  end
  else if Op = 'save.report' then S.SaveReport(Text(O, 'path'))
  else raise ERestore.Create('Unknown operation: ' + Op);
  Result := S.ReportJson;
end;

procedure WriteJson(AValue: TJSONObject);
var B: TBytes; W: DWORD; H: THandle; Mode: DWORD; S: string;
begin
  S := AValue.ToJSON;
  H := GetStdHandle(STD_OUTPUT_HANDLE);
  if GetConsoleMode(H, Mode) then
  begin
    S := S + sLineBreak;
    if not WriteConsoleW(H, PWideChar(S), DWORD(Length(S)), W, nil) then RaiseLastOSError;
  end
  else
  begin
    B := TEncoding.UTF8.GetBytes(S + sLineBreak);
    if not WriteFile(H, B[0], DWORD(Length(B)), W, nil) then RaiseLastOSError;
    RestoreRequire(W = DWORD(Length(B)), 'Short stdout write');
  end;
end;

var S: TRestoreSession; Root, Response, Event: TJSONObject; V, Value: TJSONValue;
    Ops, Events: TJSONArray; Req: string; I: Integer;
begin
  S := TRestoreSession.Create;
  V := nil;
  Response := TJSONObject.Create;
  try
    try
      RestoreRequire(ParamCount = 1, 'Usage: NativeLens.Restore.CoreTool request.json');
      Req := TEncoding.UTF8.GetString(ReadRestoreFile(ParamStr(1), 16 * 1024 * 1024));
      ValidateRestoreJson(Req);
      V := TJSONObject.ParseJSONValue(Req, True);
      RestoreRequire(V is TJSONObject, 'Expected request JSON object');
      Root := TJSONObject(V);
      RestoreRequire(Text(Root, 'schema') = 'nativelens.restore.core/1', 'Unsupported request schema');
      S.Open(Text(Root, 'source'), Text(Root, 'extra', True));
      Ops := Arr(Root, 'operations', 64);
      Events := TJSONArray.Create;
      Response.AddPair('results', Events);
      for I := 0 to Ops.Count - 1 do
      begin
        RestoreRequire(Ops.Items[I] is TJSONObject, 'Invalid operation object');
        Event := TJSONObject.Create;
        Events.AddElement(Event);
        Event.AddPair('index', TJSONNumber.Create(I));
        Value := ExecuteOp(S, TJSONObject(Ops.Items[I]));
        Event.AddPair('result', Value);
      end;
      Response.AddPair('ok', TJSONBool.Create(True));
    except
      on E: Exception do
      begin
        Response.AddPair('ok', TJSONBool.Create(False));
        Response.AddPair('error', E.Message);
        System.ExitCode := 1;
      end;
    end;
    Response.AddPair('workingSha256', S.WorkingHash);
    WriteJson(Response);
  finally Response.Free; V.Free; S.Free; end;
end.
