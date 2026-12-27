// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Environment;

// Read-only compatibility evidence. No registry writes, COM activation,
// DLL loading, path creation or program launching.
{$B-}

interface

uses System.SysUtils, System.JSON;

type
  TRestoreEnvironmentHint = record
    Kind, Text, Detail: string;
    Offset: Int64; // -1 for an imported API
    Unicode: Boolean;
  end;
  TRestoreRegistryProbe = record
    Root, Key, View, Status, DefaultValue: string;
    WinError: Cardinal;
    function ToJson: TJSONObject;
  end;

function EnvironmentHints(const AImage: TBytes): TArray<TRestoreEnvironmentHint>;
function EnvironmentHintsJson(const ARows: TArray<TRestoreEnvironmentHint>): TJSONArray;
function ProbeRegistry(const ARoot, AKey: string; AIs64: Boolean; AReadDefault: Boolean = False): TRestoreRegistryProbe;
function ProbeComRegistration(const AClsid: string; AIs64: Boolean): TJSONArray;

implementation

uses Winapi.Windows, System.Generics.Collections, System.StrUtils, NativeLens.PeExtras,
  NativeLens.Restore.Pe, NativeLens.PeImportEdit, NativeLens.Restore.Edits, NativeLens.Restore.Layout;

function ValidGuid(const AText: string; out AGuid: TGUID): Boolean;
begin
  Result := False;
  try
    AGuid := StringToGUID(AText);
    Result := True;
  except on E: EConvertError do Exit; end;
end;

function EnvironmentHints(const AImage: TBytes): TArray<TRestoreEnvironmentHint>;
var
  Pe: TRestorePe;
  Rows: TList<TRestoreEnvironmentHint>;
  Imp: TImportEntry;
  Fn, S: string;
  R: TRestoreEnvironmentHint;
  Found: TFoundString;
  G: TGUID;

  procedure Add(const AKind, AText, ADetail: string; AOffset: Int64; AUnicode: Boolean);
  begin
    if Rows.Count >= 4095 then Exit;
    R.Kind := AKind;
    R.Text := AText;
    R.Detail := ADetail;
    R.Offset := AOffset;
    R.Unicode := AUnicode;
    Rows.Add(R);
  end;

begin
  Pe := TRestorePe.Create(AImage);
  Rows := nil;
  try
    Rows := TList<TRestoreEnvironmentHint>.Create;
    for Imp in Pe.Imports do
      for Fn in Imp.Functions do
      begin
        if StartsText('RegOpen', Fn) or StartsText('RegCreate', Fn) or StartsText('RegQuery', Fn) or StartsText('RegSet', Fn) then
          Add('registry-api', Imp.Dll + '!' + Fn, 'Registry dependency possible; no key or access has been observed.', -1, False)
        else if StartsText('CoCreateInstance', Fn) or StartsText('CoGetClassObject', Fn) or StartsText('CLSIDFrom', Fn) or
          StartsText('OleCreate', Fn) or StartsText('LoadTypeLib', Fn) then
          Add('com-api', Imp.Dll + '!' + Fn, 'COM or type-library dependency possible; activation not attempted.', -1, False)
        else if StartsText('LoadLibrary', Fn) or StartsText('GetProcAddress', Fn) then
          Add('dynamic-loader', Imp.Dll + '!' + Fn, 'Dynamic imports may not appear in the static graph.', -1, False)
        else if StartsText('CreateFile', Fn) or StartsText('GetPrivateProfile', Fn) or StartsText('WritePrivateProfile', Fn) then
          Add('file-api', Imp.Dll + '!' + Fn, 'File/configuration dependency possible.', -1, False);
      end;
    for Found in ExtractStrings(AImage, 5, 20000) do
    begin
      if Rows.Count >= 4095 then Break;
      S := Found.Text;
      if IsRestoreDosPath(S) then
        Add('file-path', S, 'Static string; not proof of access. Review references before editing.', Found.Offset, Found.Unicode)
      else if StartsText('HKEY_', S) or StartsText('HKLM\', S) or StartsText('HKCU\', S) or StartsText('Software\', S) then
        Add('registry-key', S, 'Static string; hive, view and existence need explicit verification.', Found.Offset, Found.Unicode)
      else if (Length(S) = 38) and (S[1] = '{') and ValidGuid(S, G) then
        Add('guid', S, 'GUID could be a CLSID, IID or unrelated identifier.', Found.Offset, Found.Unicode)
      else if SameText(ExtractFileExt(S), '.ocx') or SameText(ExtractFileExt(S), '.tlb') then
        Add('com-file', S, 'Possible COM/type-library filename; no registration inferred.', Found.Offset, Found.Unicode);
    end;
    Add('scope', '', 'Bounded static strings and imports, not dynamic behavior.', -1, False);
    if Rows.Count >= 4095 then
    begin
      R := Default(TRestoreEnvironmentHint);
      R.Kind := 'incomplete';
      R.Offset := -1;
      R.Detail := 'Hint row limit reached.';
      Rows.Add(R);
    end;
    Result := Rows.ToArray;
  finally Rows.Free; Pe.Free; end;
end;

function EnvironmentHintsJson(const ARows: TArray<TRestoreEnvironmentHint>): TJSONArray;
var R: TRestoreEnvironmentHint; O: TJSONObject;
begin
  Result := TJSONArray.Create;
  try
    for R in ARows do
    begin
      O := TJSONObject.Create;
      Result.AddElement(O);
      O.AddPair('kind', R.Kind);
      O.AddPair('text', R.Text);
      O.AddPair('detail', R.Detail);
      O.AddPair('offset', TJSONNumber.Create(R.Offset));
      O.AddPair('unicode', TJSONBool.Create(R.Unicode));
    end;
  except Result.Free; raise; end;
end;

function TRestoreRegistryProbe.ToJson: TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('root', Root);
  Result.AddPair('key', Key);
  Result.AddPair('view', View);
  Result.AddPair('status', Status);
  Result.AddPair('defaultValue', DefaultValue);
  Result.AddPair('winError', TJSONNumber.Create(Int64(WinError)));
end;

function ProbeRegistry(const ARoot, AKey: string; AIs64: Boolean; AReadDefault: Boolean): TRestoreRegistryProbe;
var
  Root, Key: HKEY;
  Access, Kind, Size: DWORD;
  Err: Longint;
  Data: TBytes;
  Part: string;
begin
  Result := Default(TRestoreRegistryProbe);
  Result.Root := UpperCase(ARoot);
  Result.Key := AKey;
  if Result.Root = 'HKLM' then Root := HKEY_LOCAL_MACHINE
  else if Result.Root = 'HKCU' then Root := HKEY_CURRENT_USER
  else raise ERestore.Create('Only explicit HKLM/HKCU keys are supported');
  RestoreRequire((AKey <> '') and (Length(AKey) <= 1024) and (Pos(#0, AKey) = 0), 'Invalid registry key');
  for Part in AKey.Split(['\']) do RestoreRequire((Part <> '') and (Part <> '.') and (Part <> '..'), 'Invalid registry key component');
  // Probe existence and optionally the default value, not arbitrary enumeration.
  Access := KEY_QUERY_VALUE;
  if AIs64 then
  begin
    Access := Access or KEY_WOW64_64KEY;
    Result.View := '64';
  end
  else
  begin
    Access := Access or KEY_WOW64_32KEY;
    Result.View := '32';
  end;
  Err := RegOpenKeyEx(Root, PChar(AKey), 0, Access, Key);
  Result.WinError := Cardinal(Err);
  case Err of
    ERROR_SUCCESS: Result.Status := 'present';
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND: Result.Status := 'not-found';
    ERROR_ACCESS_DENIED: Result.Status := 'access-denied';
  else Result.Status := 'unverified'; end;
  if Err <> ERROR_SUCCESS then Exit;
  try
    if AReadDefault then
    begin
      Size := 0;
      Err := RegQueryValueEx(Key, nil, nil, @Kind, nil, @Size);
      if (Err = ERROR_SUCCESS) and ((Kind = REG_SZ) or (Kind = REG_EXPAND_SZ)) and (Size <= 8192) and (Size mod 2 = 0) then
      begin
        SetLength(Data, Integer(Size) + 2);
        Err := RegQueryValueEx(Key, nil, nil, @Kind, @Data[0], @Size);
        if (Err = ERROR_SUCCESS) and ((Kind = REG_SZ) or (Kind = REG_EXPAND_SZ)) and (Size <= DWORD(Length(Data) - 2)) and (Size mod 2 = 0) then
          Result.DefaultValue := TEncoding.Unicode.GetString(Data, 0, Integer(Size)).TrimRight([#0]);
      end;
    end;
  finally RegCloseKey(Key); end;
end;

function ProbeComRegistration(const AClsid: string; AIs64: Boolean): TJSONArray;
var G: TGUID; Root, Server, Key: string; R: TRestoreRegistryProbe;
begin
  RestoreRequire(ValidGuid(AClsid, G), 'Supply a valid CLSID');
  Result := TJSONArray.Create;
  try
    for Root in TArray<string>.Create('HKCU', 'HKLM') do
      for Server in TArray<string>.Create('InprocServer32', 'LocalServer32') do
      begin
        Key := 'Software\Classes\CLSID\' + GUIDToString(G) + '\' + Server;
        R := ProbeRegistry(Root, Key, AIs64, True);
        Result.AddElement(R.ToJson);
      end;
  except Result.Free; raise; end;
end;

end.
