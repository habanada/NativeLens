unit NativeLens.Shim.Rules;

{$B-}

interface

uses System.SysUtils, System.JSON, Winapi.Windows;

type
  TShimMode = (smDisabled, smObserve, smRedirect);
  TShimFallback = (sfDeny, sfOriginal);
  TShimGroup = (sgFile, sgRegistry, sgNetwork);
  TShimRule = record
    Id: string;
    Group: TShimGroup;
    Source, Target: string;
    Protocol, SourceHost, TargetHost: string;
    SourcePort, TargetPort: Word;
    Mode: TShimMode;
    Fallback: TShimFallback;
    Priority: Integer;
  end;
  TShimDecision = record
    Matched, Rejected: Boolean;
    Id, OriginalPath, VirtualPath, TargetRoot, StateRoot: string;
    Mode: TShimMode;
    Fallback: TShimFallback;
  end;
  TShimNetworkDecision = record
    Matched: Boolean;
    Id, Protocol, SourceHost, TargetHost: string;
    SourcePort, TargetPort: Word;
    Mode: TShimMode;
    Fallback: TShimFallback;
  end;
  TShimRules = class
  private
    FRules: TArray<TShimRule>;
    FLogPaths: Boolean;
    FStateRoot: string;
    class function Canonical(const APath: string; AAllowEnvironment: Boolean): string; static;
    class function RegistryCanonical(const APath: string): string; static;
    class function ChildOf(const APath, ARoot: string): Boolean; static;
    class function PotentialSource(const APath, ARoot: string): Boolean; static;
  public
    procedure Load(const AConfigFile: string);
    procedure LoadText(const AText: string);
    function HasActiveGroup(AGroup: TShimGroup): Boolean;
    function HasActiveNetworkProtocol(const AProtocol: string): Boolean;
    function HasApplicableNetworkApi(const AApi: string): Boolean;
    function DecideNetwork(const AProtocol, AHost: string; APort: Word): TShimNetworkDecision;
    function Decide(const APath: string): TShimDecision;
    function DecideRegistry(const APath: string; AView: DWORD): TShimDecision;
    function RegistryMayDescend(const APath: string): Boolean;
    function Count: Integer;
    property LogPaths: Boolean read FLogPaths;
  end;

implementation

uses System.Classes, System.IOUtils, NativeLens.Shim.NetAddress;

const
  MaxConfigBytes = 1024 * 1024;
  MaxRules = 128;

function ShimGetFullPathNameW(lpFileName: PWideChar; nBufferLength: DWORD;
  lpBuffer: PWideChar; lpFilePart: Pointer): DWORD; stdcall; external 'kernel32.dll' name 'GetFullPathNameW';

function Field(const O: TJSONObject; const AName: string): TJSONValue;
begin
  Result := O.GetValue(AName);
  if Result = nil then raise EArgumentException.Create('Missing field: ' + AName);
end;

function ReadText(const O: TJSONObject; const AName: string): string;
var V: TJSONValue;
begin
  V := Field(O, AName);
  if not (V is TJSONString) then raise EArgumentException.Create('Invalid string: ' + AName);
  Result := V.Value;
end;

function ReadNumber(const O: TJSONObject; const AName: string): Integer;
var V: TJSONValue;
begin
  V := Field(O, AName);
  if not (V is TJSONNumber) or not TryStrToInt(V.Value, Result) then
    raise EArgumentException.Create('Invalid number: ' + AName);
end;

function ReadBool(const O: TJSONObject; const AName: string): Boolean;
var V: TJSONValue;
begin
  V := Field(O, AName);
  if V is TJSONTrue then Exit(True);
  if V is TJSONFalse then Exit(False);
  raise EArgumentException.Create('Invalid boolean: ' + AName);
end;

procedure CheckFields(const O: TJSONObject; const ANames: array of string);
var I, J: Integer; Name: string; Found: Boolean;
begin
  for I := 0 to O.Count - 1 do
  begin
    Name := O.Pairs[I].JsonString.Value;
    Found := False;
    for J := Low(ANames) to High(ANames) do
      if Name = ANames[J] then begin Found := True; Break; end;
    if not Found then raise EArgumentException.Create('Unknown field: ' + Name);
    for J := 0 to I - 1 do
      if O.Pairs[J].JsonString.Value = Name then raise EArgumentException.Create('Duplicate field: ' + Name);
  end;
end;

class function TShimRules.Canonical(const APath: string; AAllowEnvironment: Boolean): string;
var B: array[0..32767] of Char; N: DWORD; S, Piece, Stem: string; I, J, Dot: Integer;
begin
  S := APath;
  if (S = '') or (Trim(S) <> S) then raise EArgumentException.Create('Empty or padded path');
  if AAllowEnvironment then
  begin
    N := ExpandEnvironmentStrings(PChar(S), B, Length(B));
    if (N = 0) or (N > DWORD(Length(B))) then raise EArgumentException.Create('Environment expansion failed');
    SetString(S, PChar(@B[0]), N - 1);
  end;
  if (Length(S) < 3) or (Length(S) > 32767) or not CharInSet(S[1], ['A'..'Z', 'a'..'z']) or (S[2] <> ':') or (S[3] <> '\') then
    raise EArgumentException.Create('Only absolute local drive paths are supported');
  for I := 1 to Length(S) do
    if (Ord(S[I]) < 32) or CharInSet(S[I], ['<', '>', '|', '"', '*', '?', '/', '%']) then
      raise EArgumentException.Create('Unsupported path syntax');
  while (Length(S) > 3) and (S[Length(S)] = '\') do Delete(S, Length(S), 1);
  I := 4;
  while I <= Length(S) do
  begin
    J := I;
    while (J <= Length(S)) and (S[J] <> '\') do Inc(J);
    Piece := Copy(S, I, J - I);
    if (Piece = '.') or (Piece = '..') or (Piece = '') or (Pos(':', Piece) > 0) or
       CharInSet(Piece[Length(Piece)], [' ', '.']) then
      raise EArgumentException.Create('Unsafe path component');
    Stem := UpperCase(Piece);
    Dot := Pos('.', Stem);
    if Dot > 0 then Stem := Copy(Stem, 1, Dot - 1);
    if (Stem = 'CON') or (Stem = 'PRN') or (Stem = 'AUX') or (Stem = 'NUL') or
       ((Length(Stem) = 4) and ((Copy(Stem, 1, 3) = 'COM') or (Copy(Stem, 1, 3) = 'LPT')) and
       CharInSet(Stem[4], ['1'..'9'])) then
      raise EArgumentException.Create('Reserved device name');
    I := J + 1;
  end;
  Result := ExcludeTrailingPathDelimiter(ExpandFileName(S));
  if Length(Result) = 2 then Result := Result + '\';
end;

class function TShimRules.RegistryCanonical(const APath: string): string;
var S, Part: string; I, J: Integer;
begin
  S := APath;
  if (S = '') or (Trim(S) <> S) or (Length(S) > 1024) then
    raise EArgumentException.Create('Invalid registry key');
  if not (SameText(Copy(S, 1, 5), 'HKLM\') or SameText(Copy(S, 1, 5), 'HKCU\')) then
    raise EArgumentException.Create('Only HKLM/HKCU registry keys supported');
  if (S[Length(S)] = '\') then raise EArgumentException.Create('Invalid trailing registry delimiter');
  I := 6;
  while I <= Length(S) do
  begin
    J := I;
    while (J <= Length(S)) and (S[J] <> '\') do Inc(J);
    Part := Copy(S, I, J - I);
    if (Part = '') or (Part = '.') or (Part = '..') then
      raise EArgumentException.Create('Invalid registry component');
    I := J + 1;
  end;
  for I := 1 to Length(S) do
    if (Ord(S[I]) < 32) or (S[I] = '/') then
      raise EArgumentException.Create('Invalid registry character');
  Result := S;
end;

class function TShimRules.ChildOf(const APath, ARoot: string): Boolean;
var Prefix: string;
begin
  Prefix := IncludeTrailingPathDelimiter(ARoot);
  Result := SameText(APath, ARoot) or
    ((Length(APath) > Length(Prefix)) and SameText(Copy(APath, 1, Length(Prefix)), Prefix));
end;

class function TShimRules.PotentialSource(const APath, ARoot: string): Boolean;
var S: string; L: Integer;
begin
  S := StringReplace(APath, '/', '\', [rfReplaceAll]);
  if (Copy(S, 1, 4) = '\\?\') or (Copy(S, 1, 4) = '\\.\') then S := Copy(S, 5, MaxInt);
  L := Length(ARoot);
  Result := (Length(S) >= L) and SameText(Copy(S, 1, L), ARoot) and
    ((Length(S) = L) or (ARoot[L] = '\') or CharInSet(S[L + 1], ['\', ':']));
end;

procedure TShimRules.Load(const AConfigFile: string);
var B: TBytes; Stream: TFileStream;
begin
  Stream := TFileStream.Create(AConfigFile, fmOpenRead or fmShareDenyWrite);
  try
    if (Stream.Size = 0) or (Stream.Size > MaxConfigBytes) then raise EArgumentException.Create('Invalid configuration size');
    SetLength(B, Integer(Stream.Size));
    Stream.ReadBuffer(B[0], Length(B));
  finally Stream.Free; end;
  LoadText(TEncoding.UTF8.GetString(B));
end;

procedure TShimRules.LoadText(const AText: string);
var Root: TJSONValue; Obj, Item, Diagnostics: TJSONObject; A: TJSONArray;
    LocalRoot, S, SchemaName, GroupName: string; I, J: Integer; R: TShimRule; Pending: TArray<TShimRule>;
    N: Integer;
    PendingLogPaths: Boolean;
begin
  if (AText = '') or (Length(AText) > MaxConfigBytes) then raise EArgumentException.Create('Invalid configuration length');
  S := AText;
  Root := TJSONObject.ParseJSONValue(S);
  if Root = nil then raise EArgumentException.Create('Invalid JSON');
  try
    if not (Root is TJSONObject) then raise EArgumentException.Create('Configuration must be an object');
    Obj := TJSONObject(Root);
    CheckFields(Obj, ['schema', 'rules', 'diagnostics']);
    SchemaName := ReadText(Obj, 'schema');
    if (SchemaName <> 'nativelens.shim.file/1') and (SchemaName <> 'nativelens.shim/1') and (SchemaName <> 'nativelens.shim/2') then
      raise EArgumentException.Create('Unsupported schema');
    if not (Field(Obj, 'rules') is TJSONArray) then raise EArgumentException.Create('Rules must be an array');
    PendingLogPaths := False;
    if Obj.GetValue('diagnostics') <> nil then
    begin
      if not (Obj.GetValue('diagnostics') is TJSONObject) then raise EArgumentException.Create('Invalid diagnostics');
      Diagnostics := TJSONObject(Obj.GetValue('diagnostics'));
      CheckFields(Diagnostics, ['logPaths']);
      PendingLogPaths := ReadBool(Diagnostics, 'logPaths');
    end;
    A := TJSONArray(Field(Obj, 'rules'));
    if A.Count > MaxRules then raise EArgumentException.Create('Too many rules');
    LocalRoot := Canonical(GetEnvironmentVariable('LOCALAPPDATA') + '\NativeLens\Shims', False);
    SetLength(Pending, A.Count);
    for I := 0 to A.Count - 1 do
    begin
      if not (A.Items[I] is TJSONObject) then raise EArgumentException.Create('Rule must be an object');
      Item := TJSONObject(A.Items[I]);
      GroupName := ReadText(Item, 'group');
      if GroupName = 'network' then
        CheckFields(Item, ['id','enabled','group','sourceHost','sourcePort','targetHost','targetPort','protocol','mode','priority','fallback'])
      else
        CheckFields(Item, ['id','enabled','group','source','target','mode','priority','fallback']);
      R := Default(TShimRule);
      R.Id := ReadText(Item, 'id');
      if (R.Id = '') or (Length(R.Id) > 80) then raise EArgumentException.Create('Invalid rule id');
      for J := 1 to Length(R.Id) do
        if not CharInSet(R.Id[J], ['A'..'Z', 'a'..'z', '0'..'9', '-', '_', '.']) then
          raise EArgumentException.Create('Unsupported rule id character');
      GroupName := ReadText(Item, 'group');
      if GroupName = 'file' then R.Group := sgFile
      else if (GroupName = 'registry') and (SchemaName <> 'nativelens.shim.file/1') then R.Group := sgRegistry
      else if (GroupName = 'network') and (SchemaName = 'nativelens.shim/2') then R.Group := sgNetwork
      else raise EArgumentException.Create('Unsupported API group');
      if R.Group = sgFile then
      begin
        R.Source := Canonical(ReadText(Item, 'source'), False);
        R.Target := Canonical(ReadText(Item, 'target'), True);
        if not ChildOf(R.Target, LocalRoot) or SameText(R.Target, LocalRoot) then
          raise EArgumentException.Create('Target must be under LOCALAPPDATA NativeLens Shims');
        if ChildOf(R.Target, LocalRoot + '\_State') or ChildOf(R.Target, LocalRoot + '\Logs') or
           ChildOf(R.Source, LocalRoot) then
          raise EArgumentException.Create('Rule overlaps private shim state or logs');
        if ChildOf(R.Target, R.Source) or ChildOf(R.Source, R.Target) then
          raise EArgumentException.Create('Overlapping source and target');
      end
      else if R.Group = sgRegistry then
      begin
        R.Source := RegistryCanonical(ReadText(Item, 'source'));
        R.Target := RegistryCanonical(ReadText(Item, 'target'));
        if not ChildOf(R.Source, 'HKLM\Software') or SameText(R.Source, 'HKLM\Software') then
          raise EArgumentException.Create('Registry source must be under HKLM\Software');
        if not ChildOf(R.Target, 'HKCU\Software\NativeLens\Shims') or
           SameText(R.Target, 'HKCU\Software\NativeLens\Shims') or
           ChildOf(R.Target, 'HKCU\Software\NativeLens\Shims\_State') or
           ChildOf(R.Target, 'HKCU\Software\NativeLens\Shims\Logs') then
          raise EArgumentException.Create('Registry target must be an isolated HKCU NativeLens subkey');
      end;
      if R.Group = sgNetwork then
      begin
        R.Protocol := ReadText(Item, 'protocol');
        if (R.Protocol <> 'winsock') and (R.Protocol <> 'winhttp') and (R.Protocol <> 'wininet') then
          raise EArgumentException.Create('Unsupported network protocol group');
        R.SourceHost := NetCanonicalHost(ReadText(Item, 'sourceHost'));
        R.TargetHost := NetCanonicalHost(ReadText(Item, 'targetHost'));
        N := ReadNumber(Item, 'sourcePort');
        if (N < 0) or (N > 65535) then raise EArgumentException.Create('Invalid source network port');
        R.SourcePort := Word(N);
        N := ReadNumber(Item, 'targetPort');
        if (N < 0) or (N > 65535) then raise EArgumentException.Create('Invalid target network port');
        R.TargetPort := Word(N);
        if (R.SourcePort = 0) <> (R.TargetPort = 0) then
          raise EArgumentException.Create('Network host-only rules require both ports zero');
        if (R.Protocol <> 'winsock') and not SameText(R.SourceHost, R.TargetHost) then
          raise EArgumentException.Create('WinHTTP/WinINet may only remap ports to preserve HTTP/TLS identity');
        if (R.Protocol <> 'winsock') and (R.SourcePort = 0) then
          raise EArgumentException.Create('WinHTTP/WinINet require explicit TCP ports');
        R.Source := R.SourceHost;
        R.Target := R.TargetHost;
      end;
      S := ReadText(Item, 'mode');
      if S = 'observe' then R.Mode := smObserve
      else if S = 'redirect' then R.Mode := smRedirect
      else if S = 'disabled' then R.Mode := smDisabled
      else raise EArgumentException.Create('Invalid mode');
      if not ReadBool(Item, 'enabled') then R.Mode := smDisabled;
      S := ReadText(Item, 'fallback');
      if S = 'deny' then R.Fallback := sfDeny
      else if S = 'original' then R.Fallback := sfOriginal
      else raise EArgumentException.Create('Invalid fallback');
      if (R.Group = sgRegistry) and (R.Fallback = sfOriginal) then
        raise EArgumentException.Create('Registry requires fallback=deny');
      R.Priority := ReadNumber(Item, 'priority');
      if (R.Priority < 0) or (R.Priority > 10000) then raise EArgumentException.Create('Invalid priority');
      for J := 0 to I - 1 do
      begin
        if SameText(Pending[J].Id, R.Id) then raise EArgumentException.Create('Duplicate rule id');
        if (R.Group = sgNetwork) and (Pending[J].Group = sgNetwork) and
           SameText(Pending[J].Protocol, R.Protocol) and SameText(Pending[J].SourceHost, R.SourceHost) and
           (Pending[J].SourcePort = R.SourcePort) and (Pending[J].Priority = R.Priority) then
          raise EArgumentException.Create('Ambiguous network rule priority');
        if (R.Group <> sgNetwork) and (Pending[J].Group = R.Group) and (Pending[J].Priority = R.Priority) and
           (ChildOf(Pending[J].Source, R.Source) or ChildOf(R.Source, Pending[J].Source)) then
          raise EArgumentException.Create('Ambiguous overlapping rule priority');
        if (R.Group <> sgNetwork) and (Pending[J].Group = R.Group) and (ChildOf(Pending[J].Target, R.Target) or
           ChildOf(R.Target, Pending[J].Target) or ChildOf(Pending[J].Target, R.Source) or
           ChildOf(R.Target, Pending[J].Source)) then
          raise EArgumentException.Create('Overlapping rule target');
      end;
      Pending[I] := R;
    end;
    FRules := Pending;
    FLogPaths := PendingLogPaths;
    FStateRoot := LocalRoot + '\_State';
  finally Root.Free; end;
end;

function TShimRules.HasActiveGroup(AGroup: TShimGroup): Boolean;
var R: TShimRule;
begin
  Result := False;
  for R in FRules do
    if (R.Group = AGroup) and (R.Mode <> smDisabled) then Exit(True);
end;

function TShimRules.HasActiveNetworkProtocol(const AProtocol: string): Boolean;
var R: TShimRule;
begin
  Result := False;
  for R in FRules do
    if (R.Group = sgNetwork) and (R.Mode <> smDisabled) and SameText(R.Protocol, AProtocol) then Exit(True);
end;

function TShimRules.HasApplicableNetworkApi(const AApi: string): Boolean;
var R: TShimRule; Family: Integer;
begin
  Result := False;
  for R in FRules do
  begin
    if (R.Group <> sgNetwork) or (R.Mode = smDisabled) then Continue;
    if (R.Protocol = 'winsock') and ((AApi = 'getaddrinfo') or (AApi = 'GetAddrInfoW')) then Exit(True);
    if (R.Protocol = 'winsock') and (AApi = 'gethostbyname') and (R.SourcePort = 0) and
       (NetNumericFamily(R.TargetHost) <> 23) then Exit(True);
    if (R.Protocol = 'winsock') and ((AApi = 'connect') or (AApi = 'WSAConnect')) then
    begin
      Family := NetNumericFamily(R.SourceHost);
      if (Family <> 0) and (Family = NetNumericFamily(R.TargetHost)) then Exit(True);
    end;
    if (R.Protocol = 'winhttp') and (AApi = 'WinHttpConnect') then Exit(True);
    if (R.Protocol = 'wininet') and ((AApi = 'InternetConnectW') or (AApi = 'InternetConnectA')) then Exit(True);
  end;
end;

function TShimRules.DecideNetwork(const AProtocol, AHost: string; APort: Word): TShimNetworkDecision;
var R: TShimRule; Host: string; Priority: Integer; Specificity, Current: Integer;
begin
  Result := Default(TShimNetworkDecision);
  Result.Mode := smDisabled;
  Priority := -1;
  Specificity := -1;
  try Host := NetCanonicalHost(AHost); except Exit; end;
  for R in FRules do
  begin
    if (R.Group <> sgNetwork) or (R.Mode = smDisabled) or
       not SameText(R.Protocol, AProtocol) or not SameText(R.SourceHost, Host) or
       ((R.SourcePort <> 0) and (R.SourcePort <> APort)) then Continue;
    Current := Ord(R.SourcePort <> 0);
    if (R.Priority < Priority) or ((R.Priority = Priority) and (Current <= Specificity)) then Continue;
    Priority := R.Priority;
    Specificity := Current;
    Result.Matched := True;
    Result.Id := R.Id;
    Result.Protocol := R.Protocol;
    Result.SourceHost := Host;
    Result.TargetHost := R.TargetHost;
    Result.SourcePort := APort;
    if R.SourcePort = 0 then Result.TargetPort := APort else Result.TargetPort := R.TargetPort;
    Result.Mode := R.Mode;
    Result.Fallback := R.Fallback;
  end;
end;

function TShimRules.Decide(const APath: string): TShimDecision;
var S, Suffix, Resolved: string; R: TShimRule; Winner: Integer; N, Written: DWORD;
begin
  Result := Default(TShimDecision);
  Result.Mode := smDisabled;
  Result.OriginalPath := APath;
  S := '';
  Resolved := '';
  try S := Canonical(APath, False); except end;
  if (S = '') and (APath <> '') and (Pos(#0, APath) = 0) and
     not ((Length(APath) >= 3) and (APath[2] = ':') and (APath[3] = '\')) and
     (Copy(APath, 1, 2) <> '\\') then
  begin
    N := ShimGetFullPathNameW(PWideChar(APath), 0, nil, nil);
    if (N > 1) and (N <= 32768) then
    begin
      SetLength(Resolved, N);
      Written := ShimGetFullPathNameW(PWideChar(APath), N, PWideChar(Resolved), nil);
      if (Written > 0) and (Written < N) then
      begin
        SetLength(Resolved, Written);
        try S := Canonical(Resolved, False); except end;
      end;
    end;
  end;
  if S = '' then
  begin
    Winner := -1;
    for R in FRules do
      if (R.Group = sgFile) and (R.Mode = smRedirect) and (PotentialSource(APath, R.Source) or PotentialSource(Resolved, R.Source)) and
         ((Winner < 0) or (R.Priority > Winner)) then
      begin
        Winner := R.Priority;
        Result.Matched := True;
        Result.Rejected := True;
        Result.Id := R.Id;
        Result.Mode := R.Mode;
        Result.Fallback := R.Fallback;
        Result.TargetRoot := R.Target;
        Result.StateRoot := FStateRoot;
      end;
    Exit;
  end;
  Winner := -1;
  for R in FRules do
    if (R.Group = sgFile) and (R.Mode <> smDisabled) and ChildOf(S, R.Source) and ((Winner < 0) or (R.Priority > Winner)) then
    begin
      Winner := R.Priority;
      Result.Matched := True;
      Result.Id := R.Id;
      Result.Mode := R.Mode;
      Result.Fallback := R.Fallback;
      Result.TargetRoot := R.Target;
      Result.StateRoot := FStateRoot;
      Result.OriginalPath := S;
      Suffix := Copy(S, Length(R.Source) + 1, MaxInt);
      if (Suffix <> '') and (Suffix[1] <> '\') then Suffix := '\' + Suffix;
      Result.VirtualPath := R.Target + Suffix;
    end;
end;

function TShimRules.DecideRegistry(const APath: string; AView: DWORD): TShimDecision;
var S, Suffix, ViewPart: string; R: TShimRule; Winner: Integer;
begin
  Result := Default(TShimDecision);
  Result.Mode := smDisabled;
  Result.OriginalPath := APath;
  try S := RegistryCanonical(APath);
  except
    for R in FRules do
      if (R.Group = sgRegistry) and (R.Mode = smRedirect) and
         (Length(APath) >= Length(R.Source)) and
         SameText(Copy(APath, 1, Length(R.Source)), R.Source) then
      begin
        Result.Matched := True;
        Result.Rejected := True;
        Result.Id := R.Id;
        Result.Mode := R.Mode;
        Result.Fallback := R.Fallback;
        Result.TargetRoot := R.Target;
        Exit;
      end;
    Exit;
  end;
  Winner := -1;
  for R in FRules do
    if (R.Group = sgRegistry) and (R.Mode <> smDisabled) and ChildOf(S, R.Source) and
       ((Winner < 0) or (R.Priority > Winner)) then
    begin
      Winner := R.Priority;
      Result.Matched := True;
      Result.Id := R.Id;
      Result.Mode := R.Mode;
      Result.Fallback := R.Fallback;
      Result.TargetRoot := R.Target;
      Result.OriginalPath := S;
      Suffix := Copy(S, Length(R.Source) + 1, MaxInt);
      if AView = KEY_WOW64_64KEY then ViewPart := '\View64' else ViewPart := '\View32';
      Result.VirtualPath := R.Target + ViewPart + Suffix;
    end;
end;

function TShimRules.RegistryMayDescend(const APath: string): Boolean;
var R: TShimRule; Prefix: string;
begin
  Result := False;
  if APath = '' then Exit;
  Prefix := APath + '\';
  for R in FRules do
    if (R.Group = sgRegistry) and (R.Mode <> smDisabled) and
       (Length(R.Source) > Length(Prefix)) and
       SameText(Copy(R.Source, 1, Length(Prefix)), Prefix) then Exit(True);
end;

function TShimRules.Count: Integer;
begin
  Result := Length(FRules);
end;

end.
