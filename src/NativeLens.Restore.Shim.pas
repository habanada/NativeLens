unit NativeLens.Restore.Shim;

{$B-}

interface

uses System.SysUtils, System.JSON, NativeLens.Restore.Pe;

const
  ShimRuntimeName = 'NativeLensShim.dll';
  ShimRulesName = 'NativeLensShim.json';
  ShimMaxRulesBytes = 1024 * 1024;

type
  // One import of the program that the shim can take over. Group is file, registry or network/<family>.
  TShimTarget = record
    Descriptor, Thunk: Integer;
    // slot of a delay-load import (Descriptor is -1 then)
    IatRva: Cardinal;
    Dll, Func, Group: string;
    function Key: string;
  end;

function ShimApiGroup(const AName: string): string;
// The group of one import (library and function name together); empty when the shim cannot take it over.
function ShimFunctionGroup(const ADll, AFunc: string): string;
// Every import by name of the program that the shim can take over (one descriptor, or all with -1).
function ShimCandidates(APe: TRestorePe; ADescriptor: Integer = -1): TArray<TShimTarget>;
// True when the descriptor holds at least one import the shim can take over.
function ShimInspectDescriptor(APe: TRestorePe; ADescriptor: Integer; out AGroups, AReason: string): Boolean;
// The imports covered by the rules (or the explicit selection of "dll!function" keys).
function ShimSelectTargets(APe: TRestorePe; const ARules: TBytes; ADescriptor: Integer;
  const ASelection: TArray<string>): TArray<TShimTarget>;
// Resolves "dll!function" keys against an image; every match is returned.
function ShimResolveTargets(APe: TRestorePe; const AKeys: TArray<string>): TArray<TShimTarget>;
function ShimAnalysis(const AImage: TBytes): TJSONObject;
procedure ShimValidateRules(const ARules: TBytes; const AGroups: string);
function ShimRuntimeEvidence(const AImage: TBytes; const AKeys: TArray<string>; const ARuntimePath: string;
  const ARules: TBytes): string;
function ShimDiagnostics: TJSONObject;
function ShimDiagnosticsFiltered(const AApi, ARule, AStatus: string; ALimit: Integer): TJSONObject;

implementation

uses System.Classes, System.IOUtils, System.StrUtils, System.Generics.Collections, NativeLens.PeImportEdit, NativeLens.Shim.Rules, NativeLens.Shim.ApiNames;

function ShimApiGroup(const AName: string): string;
var Family: string;
begin
  if AName = 'GetProcAddress' then Exit('dynamic');
  Family := ShimApiFamily(AName);
  if Family = '' then Result := ''
  else if (Family = ShimFamilyFile) or (Family = ShimFamilyRegistry) then Result := Family
  else Result := 'network';
end;

function TShimTarget.Key: string;
begin
  Result := LowerCase(Dll) + '!' + Func;
end;

function ShimFunctionGroup(const ADll, AFunc: string): string;
var Family: string;
begin
  Result := '';
  if AFunc = 'GetProcAddress' then
  begin
    // functions that the program looks up at run time reach the shim through the lookup function
    if SameText(ADll,'kernel32.dll') or SameText(ADll,'kernelbase.dll') or
       StartsText('api-ms-win-core-libraryloader-',ADll) then Result := 'dynamic';
    Exit;
  end;
  Family := ShimApiFamily(AFunc);
  if Family = '' then Exit;
  if Family = ShimFamilyFile then
  begin
    if SameText(ADll,'kernel32.dll') or SameText(ADll,'kernelbase.dll') or
       StartsText('api-ms-win-core-file-',ADll) then Result := 'file';
  end
  else if Family = ShimFamilyRegistry then
  begin
    if SameText(ADll,'advapi32.dll') or SameText(ADll,'kernelbase.dll') or
       StartsText('api-ms-win-core-registry-',ADll) then Result := 'registry';
  end
  else if (Family = ShimFamilyWinSock) and (SameText(ADll,'ws2_32.dll') or
    (SameText(ADll,'wsock32.dll') and ShimWsock32Name(AFunc))) then Result := 'network/winsock'
  else if (Family = ShimFamilyWinHttp) and SameText(ADll,'winhttp.dll') then Result := 'network/winhttp'
  else if (Family = ShimFamilyWinInet) and SameText(ADll,'wininet.dll') then Result := 'network/wininet';
end;

function ShimCandidates(APe: TRestorePe; ADescriptor: Integer): TArray<TShimTarget>;
var I, J: Integer; T: TShimTarget; G: string; List: TList<TShimTarget>;
begin
  List := TList<TShimTarget>.Create;
  try
    if (APe.Machine = $014C) or (APe.Machine = $8664) then
      for I := 0 to High(APe.Imports) do
        begin
          if (ADescriptor >= 0) and (I <> ADescriptor) then Continue;
          if SameText(APe.Imports[I].Dll, ShimRuntimeName) then Continue;
          for J := 0 to High(APe.Imports[I].Functions) do
          begin
            G := ShimFunctionGroup(APe.Imports[I].Dll, APe.Imports[I].Functions[J]);
            if G = '' then Continue;
            T.Descriptor := I; T.Thunk := J; T.IatRva := 0; T.Dll := APe.Imports[I].Dll;
            T.Func := APe.Imports[I].Functions[J]; T.Group := G;
            List.Add(T);
          end;
        end;
    if (ADescriptor < 0) and ((APe.Machine = $014C) or (APe.Machine = $8664)) then
      // delay-load imports: the slot of the delay address table receives the shim function when the image is loaded
      for I := 0 to High(APe.DelayImports) do
        for J := 0 to High(APe.DelayImports[I].Functions) do
        begin
          G := ShimFunctionGroup(APe.DelayImports[I].Dll, APe.DelayImports[I].Functions[J]);
          if (G = '') or (G = 'dynamic') then Continue;
          T.Descriptor := -1; T.Thunk := J; T.IatRva := APe.DelayImports[I].IatRvas[J];
          T.Dll := APe.DelayImports[I].Dll; T.Func := APe.DelayImports[I].Functions[J]; T.Group := G;
          List.Add(T);
        end;
    Result := List.ToArray;
  finally List.Free; end;
end;

function ShimInspectDescriptor(APe: TRestorePe; ADescriptor: Integer; out AGroups, AReason: string): Boolean;
var Targets: TArray<TShimTarget>; T: TShimTarget; Groups: TStringList;
begin
  Result := False;
  AGroups := '';
  AReason := '';
  if (ADescriptor < 0) or (ADescriptor >= Length(APe.Imports)) then
  begin AReason := 'Invalid import descriptor'; Exit; end;
  if SameText(APe.Imports[ADescriptor].Dll, ShimRuntimeName) then begin AReason := 'Shim is already imported'; Exit; end;
  if (APe.Machine <> $014C) and (APe.Machine <> $8664) then begin AReason := 'Only x86 and x64 are supported'; Exit; end;
  Targets := ShimCandidates(APe, ADescriptor);
  if Length(Targets) = 0 then begin AReason := 'No import of this library can be taken over by the shim'; Exit; end;
  Groups := TStringList.Create;
  try
    Groups.Sorted := True; Groups.Duplicates := dupIgnore;
    for T in Targets do Groups.Add(T.Group);
    AGroups := Groups.CommaText;
  finally Groups.Free; end;
  Result := True;
end;

function ShimSelectTargets(APe: TRestorePe; const ARules: TBytes; ADescriptor: Integer;
  const ASelection: TArray<string>): TArray<TShimTarget>;
var All: TArray<TShimTarget>; T: TShimTarget; Rules: TShimRules; List: TList<TShimTarget>;
    Key: string; Found: Boolean; Active: Boolean;
begin
  All := ShimCandidates(APe, ADescriptor);
  List := TList<TShimTarget>.Create;
  Rules := TShimRules.Create;
  try
    Rules.LoadText(TEncoding.UTF8.GetString(ARules));
    if Length(ASelection) > 0 then
    begin
      for Key in ASelection do
      begin
        Found := False;
        for T in All do
          if SameText(T.Key, Key) then begin List.Add(T); Found := True; end;
        if not Found then raise ERestore.Create('The program does not import a function the shim can take over: ' + Key);
      end;
    end
    else
      for T in All do
      begin
        if T.Group = 'file' then Active := Rules.HasActiveGroup(sgFile)
        else if T.Group = 'registry' then Active := Rules.HasActiveGroup(sgRegistry)
        else if T.Group = 'dynamic' then Active := False
        else Active := Rules.HasActiveNetworkProtocol(Copy(T.Group,9,MaxInt)) and Rules.HasApplicableNetworkApi(T.Func);
        if Active then List.Add(T);
      end;
    if List.Count = 0 then
      raise ERestore.Create('No imported function of the program is covered by an active rule');
    if Length(ASelection) = 0 then
      // functions looked up at run time: the lookup function of the program is redirected as well
      for T in All do
        if T.Group = 'dynamic' then List.Add(T);
    Result := List.ToArray;
  finally Rules.Free; List.Free; end;
end;

function ShimResolveTargets(APe: TRestorePe; const AKeys: TArray<string>): TArray<TShimTarget>;
var All: TArray<TShimTarget>; T: TShimTarget; Key: string; Found: Boolean; List: TList<TShimTarget>;
begin
  All := ShimCandidates(APe, -1);
  List := TList<TShimTarget>.Create;
  try
    for Key in AKeys do
    begin
      Found := False;
      for T in All do
        if SameText(T.Key, Key) then begin List.Add(T); Found := True; end;
      if not Found then raise ERestore.Create('Shim import precondition failed: ' + Key);
    end;
    Result := List.ToArray;
  finally List.Free; end;
end;

function ShimAnalysis(const AImage: TBytes): TJSONObject;
var Pe: TRestorePe; Rows, Functions, Warnings: TJSONArray; O, Entry: TJSONObject;
    I, J: Integer; Group, Reason, Dll: string; Eligible: Boolean;
begin
  Pe := TRestorePe.Create(AImage);
  try
    Result := TJSONObject.Create;
    try
      Result.AddPair('schema','nativelens.restore.shim.analysis/1');
      Result.AddPair('machine',RestoreMachineName(Pe.Machine));
      Result.AddPair('signed',TJSONBool.Create(Pe.HasSignature));
      Result.AddPair('boundImports',TJSONBool.Create(Pe.HasBound));
      Result.AddPair('delayImports',TJSONBool.Create(Pe.HasDelay));
      Result.AddPair('loadedModuleOrDynamicImportsVisible',TJSONBool.Create(False));
      Warnings := TJSONArray.Create; Result.AddPair('limitations',Warnings);
      Warnings.Add('Only static imports by name can be taken over; each selected import is redirected on its own, the other imports of its library stay unchanged');
      Warnings.Add('LoadLibrary/GetProcAddress, API-sets, and already loaded modules cannot be inferred as covered');
      Warnings.Add('Imports of other DLLs of the program are not changed');
      Warnings.Add('Network APIs are observed only when calls pass the selected replacement DLL descriptor');
      Warnings.Add('WinSock DNS host rewrite does not cover hardcoded addresses or gethostbyname port changes');
      Warnings.Add('WinSock connect/WSAConnect map only exact numeric IP plus TCP port; no shared-IP hostname inference');
      Warnings.Add('WinHTTP/WinINet only map ports with the original host identity unchanged; proxy and TLS need runtime checks');
      if Pe.HasDelay then Warnings.Add('Delay-load imports by name are covered; delay imports by ordinal and in the old address form are not');
      if Pe.HasSignature then Warnings.Add('A PE modification invalidates the existing Authenticode signature');
      Rows := TJSONArray.Create; Result.AddPair('descriptors',Rows);
      for I := 0 to High(Pe.Imports) do
      begin
        Dll := Pe.Imports[I].Dll;
        Eligible := ShimInspectDescriptor(Pe,I,Group,Reason);
        O := TJSONObject.Create; Rows.AddElement(O);
        O.AddPair('index',TJSONNumber.Create(I));
        O.AddPair('dll',Dll);
        O.AddPair('eligible',TJSONBool.Create(Eligible));
        O.AddPair('groups',Group);
        O.AddPair('reason',Reason);
        Functions := TJSONArray.Create; O.AddPair('imports',Functions);
        for J := 0 to High(Pe.Imports[I].Functions) do
        begin
          Entry := TJSONObject.Create; Functions.AddElement(Entry);
          Entry.AddPair('name',Pe.Imports[I].Functions[J]);
          Group := ShimFunctionGroup(Pe.Imports[I].Dll,Pe.Imports[I].Functions[J]);
          Entry.AddPair('group',Group);
          Entry.AddPair('supported',TJSONBool.Create(Group <> ''));
        end;
      end;
    except Result.Free; raise; end;
  finally Pe.Free; end;
end;

procedure ShimValidateRules(const ARules: TBytes; const AGroups: string);
var Rules: TShimRules; Config: string;
begin
  if (Length(ARules) = 0) or (Length(ARules) > ShimMaxRulesBytes) then
    raise ERestore.Create('Shim configuration exceeds size limit or is empty');
  if (Length(ARules) >= 3) and (ARules[0] = $EF) and (ARules[1] = $BB) and (ARules[2] = $BF) then
    raise ERestore.Create('Shim configuration must be UTF-8 without BOM');
  Config := TEncoding.UTF8.GetString(ARules);
  Rules := TShimRules.Create;
  try
    Rules.LoadText(Config);
    if (AGroups = 'file') and not Rules.HasActiveGroup(sgFile) then
      raise ERestore.Create('An active file rule is required');
    if (AGroups = 'registry') and not Rules.HasActiveGroup(sgRegistry) then
      raise ERestore.Create('An active registry rule is required');
    if (Copy(AGroups,1,8) = 'network/') and
       not Rules.HasActiveNetworkProtocol(Copy(AGroups,9,MaxInt)) then
      raise ERestore.Create('An active rule for the selected network API family is required');
  finally Rules.Free; end;
end;

function ShimRuntimeEvidence(const AImage: TBytes; const AKeys: TArray<string>; const ARuntimePath: string;
  const ARules: TBytes): string;
var Pe, Runtime: TRestorePe; B: TBytes; Name, Schema: string;
    Config: TJSONValue; Rules: TShimRules; Targets: TArray<TShimTarget>; T, U: TShimTarget;
    Seen: TStringList; Applicable: Boolean; I: Integer;
begin
  Result := '';
  Pe := TRestorePe.Create(AImage);
  try
    if (Pe.Machine <> $014C) and (Pe.Machine <> $8664) then raise ERestore.Create('Only x86 and x64 are supported');
    for I := 0 to High(Pe.Imports) do
      if SameText(Pe.Imports[I].Dll, ShimRuntimeName) then raise ERestore.Create('Shim is already imported');
    if Length(AKeys) = 0 then raise ERestore.Create('No import selected for the shim');
    Targets := ShimResolveTargets(Pe, AKeys);
    Seen := TStringList.Create;
    try
      Seen.Sorted := True; Seen.Duplicates := dupIgnore;
      for T in Targets do Seen.Add(T.Group);
      for Name in Seen do if Name <> 'dynamic' then ShimValidateRules(ARules, Name);
    finally Seen.Free; end;
    if not SameText(ExtractFileName(ARuntimePath),ShimRuntimeName) then
      raise ERestore.Create('Runtime DLL must be named ' + ShimRuntimeName);
    B := ReadRestoreFile(ARuntimePath);
    Runtime := TRestorePe.Create(B);
    try
      Config := TJSONObject.ParseJSONValue(TEncoding.UTF8.GetString(ARules));
      try
        if not (Config is TJSONObject) then raise ERestore.Create('Shim rules must be JSON');
        Schema := TJSONObject(Config).GetValue('schema').Value;
      finally Config.Free; end;
      if Schema = 'nativelens.shim/2' then
        if (Runtime.ExportKind('GetAddrInfoW') <> ekPresent) or
           (Runtime.ExportKind('WinHttpConnect') <> ekPresent) then
          raise ERestore.Create('Rules schema /2 requires the Stage 3 network-capable Shim runtime');
      if not Runtime.IsDll or (Runtime.Machine <> Pe.Machine) then
        raise ERestore.Create('Shim DLL architecture/type differs from target');
      for T in Targets do
        if Runtime.ExportKind(T.Func) <> ekPresent then
          raise ERestore.Create('Shim DLL does not implement a real export: ' + T.Func);
      Rules := TShimRules.Create;
      try
        Rules.LoadText(TEncoding.UTF8.GetString(ARules));
        for T in Targets do
          if Copy(T.Group,1,8) = 'network/' then
          begin
            Applicable := False;
            for U in Targets do
              if (U.Group = T.Group) and Rules.HasApplicableNetworkApi(U.Func) then Applicable := True;
            if not Applicable then
              raise ERestore.Create('No configured network rule can affect any selected import of ' + T.Group);
          end;
      finally Rules.Free; end;
    finally Runtime.Free; end;
    Result := RestoreHash(B);
  finally Pe.Free; end;
end;

function ShimDiagnostics: TJSONObject;
begin
  Result := ShimDiagnosticsFiltered('','','all',200);
end;

function ShimDiagnosticsFiltered(const AApi, ARule, AStatus: string; ALimit: Integer): TJSONObject;
var Folder, FileName, Line, ApiValue, RuleValue, ModeValue, ActionValue, State: string;
    Files, Lines: TArray<string>; A: TJSONArray; O: TJSONObject;
    I, J, Count, Scanned, Skipped: Integer; B: TBytes; Entry, V: TJSONValue; IncludeEntry: Boolean;
begin
  if (Length(AApi) > 128) or (Length(ARule) > 128) or (ALimit < 1) or (ALimit > 200) then
    raise ERestore.Create('Invalid shim diagnostics filter or count');
  State := LowerCase(Trim(AStatus));
  if (State <> '') and (State <> 'all') and (State <> 'success') and (State <> 'error') and
     (State <> 'observe') and (State <> 'redirect') and (State <> 'blocked') then
    raise ERestore.Create('Invalid shim diagnostics status filter');
  Count := 0; Scanned := 0; Skipped := 0;
  Result := TJSONObject.Create;
  try
    Result.AddPair('schema','nativelens.restore.shim.diagnostics/2');
    Result.AddPair('scope','Only API calls through the selected Shim DLL imports are observable');
    A := TJSONArray.Create; Result.AddPair('events',A);
    Folder := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'),'NativeLens\Shims\Logs');
    if TDirectory.Exists(Folder) then
    begin
      Files := TDirectory.GetFiles(Folder,'ShimRuntime-*.jsonl');
      for I := High(Files) downto 0 do
      begin
        if (Count >= ALimit) or (Scanned >= 8) then Break;
        Inc(Scanned);
        FileName := Files[I];
        try
          if TFile.GetSize(FileName) > 4 * 1024 * 1024 then begin Inc(Skipped); Continue; end;
          B := TFile.ReadAllBytes(FileName);
        except Inc(Skipped); Continue; end;
        Lines := TEncoding.UTF8.GetString(B).Split([#10]);
        for J := High(Lines) downto 0 do
        begin
          if Count >= ALimit then Break;
          Line := Trim(Lines[J]);
          if (Line = '') or (Length(Line) > 4096) then Continue;
          try Entry := TJSONObject.ParseJSONValue(Line); except Inc(Skipped); Continue; end;
          if not (Entry is TJSONObject) then begin Entry.Free; Inc(Skipped); Continue; end;
          O := TJSONObject(Entry);
          V := O.GetValue('api'); ApiValue := ''; if V <> nil then ApiValue := V.Value;
          V := O.GetValue('rule'); RuleValue := ''; if V <> nil then RuleValue := V.Value;
          V := O.GetValue('mode'); ModeValue := ''; if V <> nil then ModeValue := V.Value;
          V := O.GetValue('action'); ActionValue := ''; if V <> nil then ActionValue := V.Value;
          IncludeEntry := ((AApi = '') or ContainsText(ApiValue,AApi)) and
            ((ARule = '') or ContainsText(RuleValue,ARule));
          if (State = 'success') then
          begin
            V := O.GetValue('success');
            IncludeEntry := IncludeEntry and (V <> nil) and SameText(V.Value,'true');
          end
          else if State = 'error' then
          begin
            V := O.GetValue('success');
            IncludeEntry := IncludeEntry and (V <> nil) and SameText(V.Value,'false');
          end
          else if State = 'observe' then IncludeEntry := IncludeEntry and SameText(ModeValue,'observe')
          else if State = 'redirect' then IncludeEntry := IncludeEntry and SameText(ModeValue,'redirect')
          else if State = 'blocked' then IncludeEntry := IncludeEntry and
            (ContainsText(ActionValue,'deny') or ContainsText(ActionValue,'reject') or ContainsText(ActionValue,'block'));
          if IncludeEntry then begin A.AddElement(Entry); Inc(Count); end else Entry.Free;
        end;
      end;
    end;
    Result.AddPair('count',TJSONNumber.Create(Count));
    Result.AddPair('scannedFiles',TJSONNumber.Create(Scanned));
    Result.AddPair('skippedEntriesOrFiles',TJSONNumber.Create(Skipped));
    Result.AddPair('limit',TJSONNumber.Create(ALimit));
    Result.AddPair('truncated',TJSONBool.Create(Count >= ALimit));
  except Result.Free; raise; end;
end;

end.
