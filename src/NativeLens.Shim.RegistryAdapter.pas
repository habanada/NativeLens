unit NativeLens.Shim.RegistryAdapter;

{$B-}

interface

uses Winapi.Windows;

type
  LSTATUS = Longint;
  PHKEY = ^HKEY;

function ShimRegOpenKeyExW(hKey: HKEY; lpSubKey: PWideChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall;
function ShimRegOpenKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall;
function ShimRegCreateKeyExW(hKey: HKEY; lpSubKey: PWideChar; Reserved: DWORD; lpClass: PWideChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall;
function ShimRegCreateKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; Reserved: DWORD; lpClass: PAnsiChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall;
function ShimRegQueryValueExW(hKey: HKEY; lpValueName: PWideChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
function ShimRegQueryValueExA(hKey: HKEY; lpValueName: PAnsiChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
function ShimRegSetValueExW(hKey: HKEY; lpValueName: PWideChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall;
function ShimRegSetValueExA(hKey: HKEY; lpValueName: PAnsiChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall;
function ShimRegEnumKeyExW(hKey: HKEY; dwIndex: DWORD; lpName: PWideChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PWideChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
function ShimRegEnumKeyExA(hKey: HKEY; dwIndex: DWORD; lpName: PAnsiChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PAnsiChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
function ShimRegEnumValueW(hKey: HKEY; dwIndex: DWORD; lpValueName: PWideChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
function ShimRegEnumValueA(hKey: HKEY; dwIndex: DWORD; lpValueName: PAnsiChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
function ShimRegDeleteValueW(hKey: HKEY; lpValueName: PWideChar): LSTATUS; stdcall;
function ShimRegDeleteValueA(hKey: HKEY; lpValueName: PAnsiChar): LSTATUS; stdcall;
function ShimRegDeleteKeyW(hKey: HKEY; lpSubKey: PWideChar): LSTATUS; stdcall;
function ShimRegDeleteKeyA(hKey: HKEY; lpSubKey: PAnsiChar): LSTATUS; stdcall;
function ShimRegQueryInfoKeyW(hKey: HKEY; lpClass: PWideChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
function ShimRegQueryInfoKeyA(hKey: HKEY; lpClass: PAnsiChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
function ShimRegCloseKey(hKey: HKEY): LSTATUS; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.RegistryState;

type
  TRegistryHandle = record
    Handle, Original: HKEY;
    Path: string;
    View, Access: DWORD;
    Opaque, Forwarded: Boolean;
  end;
  TRegistryEnumItem = record
    Name: string;
    Key: HKEY;
    Index: DWORD;
  end;

const
  MaxRegistryHandles = 512;
  MaxRegistryItems = 8192;
  RegistryViewMask = KEY_WOW64_32KEY or KEY_WOW64_64KEY;

var
  Handles: TArray<TRegistryHandle>;

function NativeRegOpenKeyExW(hKey: HKEY; lpSubKey: PWideChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall; external 'advapi32.dll' name 'RegOpenKeyExW';
function NativeRegOpenKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall; external 'advapi32.dll' name 'RegOpenKeyExA';
function NativeRegCreateKeyExW(hKey: HKEY; lpSubKey: PWideChar; Reserved: DWORD; lpClass: PWideChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegCreateKeyExW';
function NativeRegCreateKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; Reserved: DWORD; lpClass: PAnsiChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegCreateKeyExA';
function NativeRegQueryValueExW(hKey: HKEY; lpValueName: PWideChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegQueryValueExW';
function NativeRegQueryValueExA(hKey: HKEY; lpValueName: PAnsiChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegQueryValueExA';
function NativeRegSetValueExW(hKey: HKEY; lpValueName: PWideChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegSetValueExW';
function NativeRegSetValueExA(hKey: HKEY; lpValueName: PAnsiChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegSetValueExA';
function NativeRegEnumKeyExW(hKey: HKEY; dwIndex: DWORD; lpName: PWideChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PWideChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'advapi32.dll' name 'RegEnumKeyExW';
function NativeRegEnumKeyExA(hKey: HKEY; dwIndex: DWORD; lpName: PAnsiChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PAnsiChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'advapi32.dll' name 'RegEnumKeyExA';
function NativeRegEnumValueW(hKey: HKEY; dwIndex: DWORD; lpValueName: PWideChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegEnumValueW';
function NativeRegEnumValueA(hKey: HKEY; dwIndex: DWORD; lpValueName: PAnsiChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegEnumValueA';
function NativeRegDeleteValueW(hKey: HKEY; lpValueName: PWideChar): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteValueW';
function NativeRegDeleteValueA(hKey: HKEY; lpValueName: PAnsiChar): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteValueA';
function NativeRegDeleteKeyW(hKey: HKEY; lpSubKey: PWideChar): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteKeyW';
function NativeRegDeleteKeyA(hKey: HKEY; lpSubKey: PAnsiChar): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteKeyA';
function NativeRegDeleteKeyExW(hKey: HKEY; lpSubKey: PWideChar; samDesired, Reserved: DWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteKeyExW';
function NativeRegQueryInfoKeyW(hKey: HKEY; lpClass: PWideChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'advapi32.dll' name 'RegQueryInfoKeyW';
function NativeRegQueryInfoKeyA(hKey: HKEY; lpClass: PAnsiChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'advapi32.dll' name 'RegQueryInfoKeyA';
function NativeRegCloseKey(hKey: HKEY): LSTATUS; stdcall; external 'advapi32.dll' name 'RegCloseKey';

function RegistryText(AValue: PAnsiChar; out AText: string): Boolean;
var N: Integer;
begin
  AText := '';
  if AValue = nil then Exit(True);
  N := MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, AValue, -1, nil, 0);
  if N <= 0 then N := MultiByteToWideChar(CP_ACP, 0, AValue, -1, nil, 0);
  if (N <= 0) or (N > 32768) then Exit(False);
  SetLength(AText, N);
  Result := MultiByteToWideChar(CP_ACP, 0, AValue, -1, PWideChar(AText), N) = N;
  if Result then SetLength(AText, N - 1);
end;

function EffectiveView(AView: DWORD): DWORD;
begin
  if (AView and RegistryViewMask) <> 0 then Exit(AView and RegistryViewMask);
  {$IFDEF WIN64}
  Result := KEY_WOW64_64KEY;
  {$ELSE}
  Result := KEY_WOW64_32KEY;
  {$ENDIF}
end;

function FindHandle(AKey: HKEY): Integer;
var I: Integer;
begin
  for I := 0 to High(Handles) do
    if Handles[I].Handle = AKey then Exit(I);
  Result := -1;
end;

function ResolvePath(AKey: HKEY; const ASubkey: string; ARequestedView: DWORD;
  out APath: string; out AView: DWORD; out AParentMapped: Boolean): LSTATUS;
var I: Integer;
begin
  APath := '';
  AView := EffectiveView(ARequestedView);
  I := FindHandle(AKey);
  AParentMapped := I >= 0;
  if I >= 0 then
  begin
    if ((ARequestedView and RegistryViewMask) <> 0) and (EffectiveView(ARequestedView) <> Handles[I].View) then
      Exit(ERROR_INVALID_PARAMETER);
    AView := Handles[I].View;
    APath := Handles[I].Path;
    if (ASubkey <> '') then APath := APath + '\' + ASubkey;
    Exit(ERROR_SUCCESS);
  end;
  if AKey = HKEY_LOCAL_MACHINE then APath := 'HKLM'
  else if AKey = HKEY_CURRENT_USER then APath := 'HKCU'
  else Exit(ERROR_NOT_SUPPORTED);
  if ASubkey <> '' then APath := APath + '\' + ASubkey;
  Result := ERROR_SUCCESS;
end;

function OpenOriginal(const APath: string; AView: DWORD; out AKey: HKEY): LSTATUS;
var Root: HKEY; Relative: string;
begin
  AKey := 0;
  if SameText(Copy(APath, 1, 5), 'HKLM\') then Root := HKEY_LOCAL_MACHINE
  else if SameText(Copy(APath, 1, 5), 'HKCU\') then Root := HKEY_CURRENT_USER
  else Exit(ERROR_INVALID_PARAMETER);
  Relative := Copy(APath, 6, MaxInt);
  Result := NativeRegOpenKeyExW(Root, PWideChar(Relative), 0, KEY_READ or AView, @AKey);
end;

function OpenVirtual(const APath: string; AView, AAccess: DWORD; ACreate: Boolean;
  AClass: PWideChar; AOptions: DWORD; ASecurity: PSecurityAttributes; out AKey: HKEY): LSTATUS;
var Relative: string; Temp: HKEY; Disposition: DWORD;
begin
  AKey := 0;
  if not SameText(Copy(APath, 1, 5), 'HKCU\') then Exit(ERROR_INVALID_PARAMETER);
  Relative := Copy(APath, 6, MaxInt);
  if ACreate then
  begin
    Result := NativeRegCreateKeyExW(HKEY_CURRENT_USER, PWideChar(Relative), 0, AClass,
      AOptions, KEY_READ or KEY_WRITE or AView, ASecurity, @Temp, @Disposition);
    if Result <> ERROR_SUCCESS then Exit;
    NativeRegCloseKey(Temp);
  end;
  Result := NativeRegOpenKeyExW(HKEY_CURRENT_USER, PWideChar(Relative), 0, AAccess or AView, @AKey);
end;

function RecreateDeletedAncestors(const APath: string; AView: DWORD): LSTATUS;
var I: Integer; S: string; State: DWORD;
begin
  Result := ERROR_SUCCESS;
  for I := 1 to Length(APath) do
    if (I = Length(APath)) or (APath[I] = '\') then
    begin
      if I = Length(APath) then S := APath else S := Copy(APath, 1, I - 1);
      if Pos('\', S) = 0 then Continue;
      Result := ShimRegistryKeyState(S, AView, State);
      if Result <> ERROR_SUCCESS then Exit;
      if State = ShimKeyDeleted then
      begin
        Result := ShimRegistrySetKeyState(S, AView, ShimKeyOpaque);
        if Result <> ERROR_SUCCESS then Exit;
      end;
    end;
end;

function OpenMapped(const ADecision: TShimDecision; AView, AAccess: DWORD; ACreate: Boolean;
  AOptions: DWORD; AClass: PWideChar; ASecurity: PSecurityAttributes; AResult: PHKEY;
  ADisposition: PDWORD): LSTATUS;
var Original, Virtual: HKEY; OriginalStatus, VirtualStatus: LSTATUS;
    Deleted, Opaque, OrigExists, VirtExists: Boolean; VAccess: DWORD; N: Integer;
begin
  if AResult = nil then Exit(ERROR_INVALID_PARAMETER);
  AResult^ := 0;
  if Length(Handles) >= MaxRegistryHandles then Exit(ERROR_NOT_ENOUGH_MEMORY);
  if (AOptions <> REG_OPTION_NON_VOLATILE) and (AOptions <> REG_OPTION_VOLATILE) then Exit(ERROR_NOT_SUPPORTED);
  Result := ShimRegistryVisibility(ADecision.OriginalPath, AView, Deleted, Opaque);
  if Result <> ERROR_SUCCESS then Exit;
  if Deleted and not ACreate then Exit(ERROR_FILE_NOT_FOUND);
  Original := 0;
  OriginalStatus := ERROR_FILE_NOT_FOUND;
  if not Opaque then OriginalStatus := OpenOriginal(ADecision.OriginalPath, AView, Original);
  OrigExists := OriginalStatus = ERROR_SUCCESS;
  if not OrigExists and (OriginalStatus <> ERROR_FILE_NOT_FOUND) and (OriginalStatus <> ERROR_PATH_NOT_FOUND) and
     (OriginalStatus <> ERROR_ACCESS_DENIED) then Exit(OriginalStatus);
  VAccess := KEY_READ;
  Virtual := 0;
  VirtualStatus := OpenVirtual(ADecision.VirtualPath, AView, VAccess, False, nil, 0, nil, Virtual);
  VirtExists := VirtualStatus = ERROR_SUCCESS;
  if VirtExists then NativeRegCloseKey(Virtual);
  if not VirtExists and (VirtualStatus <> ERROR_FILE_NOT_FOUND) and (VirtualStatus <> ERROR_PATH_NOT_FOUND) then
  begin
    if OrigExists then NativeRegCloseKey(Original);
    Exit(VirtualStatus);
  end;
  if not ACreate and not VirtExists and not OrigExists then
  begin
    if OriginalStatus = ERROR_ACCESS_DENIED then Result := ERROR_ACCESS_DENIED
    else Result := ERROR_FILE_NOT_FOUND;
    Exit;
  end;
  Result := OpenVirtual(ADecision.VirtualPath, AView, AAccess, ACreate or not VirtExists, AClass,
    AOptions, ASecurity, Virtual);
  if Result <> ERROR_SUCCESS then
  begin
    if OrigExists then NativeRegCloseKey(Original);
    Exit;
  end;
  if ACreate and Deleted then
  begin
    Result := RecreateDeletedAncestors(ADecision.OriginalPath, AView);
    if Result <> ERROR_SUCCESS then
    begin
      NativeRegCloseKey(Virtual);
      if OrigExists then NativeRegCloseKey(Original);
      Exit;
    end;
    Opaque := True;
  end;
  if ACreate and (ADisposition <> nil) then
  begin
    if not Deleted and ((OrigExists and not Opaque) or VirtExists) then ADisposition^ := REG_OPENED_EXISTING_KEY
    else ADisposition^ := REG_CREATED_NEW_KEY;
  end;
  N := Length(Handles);
  try SetLength(Handles, N + 1);
  except
    NativeRegCloseKey(Virtual);
    if Original <> 0 then NativeRegCloseKey(Original);
    Exit(ERROR_NOT_ENOUGH_MEMORY);
  end;
  Handles[N].Handle := Virtual;
  Handles[N].Original := Original;
  Handles[N].Path := ADecision.OriginalPath;
  Handles[N].View := AView;
  Handles[N].Access := AAccess;
  Handles[N].Opaque := Opaque;
  Handles[N].Forwarded := False;
  AResult^ := Virtual;
  Result := ERROR_SUCCESS;
end;

function TrackForwarded(AKey: HKEY; const APath: string; AView, AAccess: DWORD): LSTATUS;
var N: Integer; D: TShimDecision;
begin
  Result := ERROR_SUCCESS;
  D := ShimDecideRegistry(APath, AView);
  if not ShimRegistryMayDescend(APath) and not D.Matched then Exit;
  if (AKey = 0) or (AKey = HKEY_LOCAL_MACHINE) or (AKey = HKEY_CURRENT_USER) then Exit;
  if Length(Handles) >= MaxRegistryHandles then Exit(ERROR_NOT_ENOUGH_MEMORY);
  N := Length(Handles);
  try SetLength(Handles, N + 1);
  except Exit(ERROR_NOT_ENOUGH_MEMORY); end;
  Handles[N].Handle := AKey;
  Handles[N].Original := 0;
  Handles[N].Path := APath;
  Handles[N].View := AView;
  Handles[N].Access := AAccess;
  Handles[N].Opaque := False;
  Handles[N].Forwarded := True;
end;

function RefreshVisibility(var C: TRegistryHandle): LSTATUS;
var Deleted, Hidden: Boolean;
begin
  Result := ShimRegistryVisibility(C.Path, C.View, Deleted, Hidden);
  if Result <> ERROR_SUCCESS then Exit;
  if Deleted then Exit(ERROR_KEY_DELETED);
  C.Opaque := C.Opaque or Hidden;
end;

function NativeOpen(AAnsi: Boolean; AKey: HKEY; ASubW: PWideChar; ASubA: PAnsiChar;
  AOptions, AAccess: DWORD; AResult: PHKEY): LSTATUS;
begin
  if AAnsi then Result := NativeRegOpenKeyExA(AKey, ASubA, AOptions, AAccess, AResult)
  else Result := NativeRegOpenKeyExW(AKey, ASubW, AOptions, AAccess, AResult);
end;

function NativeCreate(AAnsi: Boolean; AKey: HKEY; ASubW, AClassW: PWideChar; ASubA, AClassA: PAnsiChar;
  AReserved, AOptions, AAccess: DWORD; ASecurity: PSecurityAttributes; AResult: PHKEY;
  ADisposition: PDWORD): LSTATUS;
begin
  if AAnsi then Result := NativeRegCreateKeyExA(AKey, ASubA, AReserved, AClassA, AOptions,
    AAccess, ASecurity, AResult, ADisposition)
  else Result := NativeRegCreateKeyExW(AKey, ASubW, AReserved, AClassW, AOptions,
    AAccess, ASecurity, AResult, ADisposition);
end;

function HandleOpen(AAnsi, ACreate: Boolean; AKey: HKEY; ASubW, AClassW: PWideChar;
  ASubA, AClassA: PAnsiChar; AReserved, AOptions, AAccess: DWORD;
  ASecurity: PSecurityAttributes; AResult: PHKEY; ADisposition: PDWORD): LSTATUS;
var D: TShimDecision; Text, ClassText, Path, Action, Api: string; View: DWORD;
    Mapped: Boolean; Err: DWORD; ParentIndex: Integer;
begin
  if not ShimEnter then
  begin
    if ACreate then Exit(NativeCreate(AAnsi, AKey, ASubW, AClassW, ASubA, AClassA,
      AReserved, AOptions, AAccess, ASecurity, AResult, ADisposition));
    Exit(NativeOpen(AAnsi, AKey, ASubW, ASubA, AOptions, AAccess, AResult));
  end;
  Err := GetLastError;
  D := Default(TShimDecision);
  Result := ERROR_INVALID_DATA;
  Action := 'forwarded';
  Api := 'RegOpenKeyExW';
  if AAnsi then Api := 'RegOpenKeyExA';
  if ACreate then Api := 'RegCreateKeyExW';
  if ACreate and AAnsi then Api := 'RegCreateKeyExA';
  try
    try
      if not ShimReady then Exit;
      Text := '';
      ClassText := '';
      if AAnsi then
      begin
        if not RegistryText(ASubA, Text) or (ACreate and not RegistryText(AClassA, ClassText)) then
        begin Result := ERROR_NO_UNICODE_TRANSLATION; Exit; end;
      end
      else
      begin
        if ASubW <> nil then Text := ASubW;
        if ACreate and (AClassW <> nil) then ClassText := AClassW;
      end;
      ShimOverlayEnter;
      try
        ParentIndex := FindHandle(AKey);
        Result := ResolvePath(AKey, Text, AAccess and RegistryViewMask, Path, View, Mapped);
        if Result <> ERROR_SUCCESS then
        begin
          if Mapped then Exit;
          if ACreate then Result := NativeCreate(AAnsi, AKey, ASubW, AClassW, ASubA, AClassA,
            AReserved, AOptions, AAccess, ASecurity, AResult, ADisposition)
          else Result := NativeOpen(AAnsi, AKey, ASubW, ASubA, AOptions, AAccess, AResult);
          Exit;
        end;
        D := ShimDecideRegistry(Path, View);
        if not D.Matched or (D.Mode <> smRedirect) then
        begin
          if Mapped and not Handles[ParentIndex].Forwarded then
          begin Result := ERROR_NOT_SUPPORTED; Action := 'unsupported-mapped-child'; Exit; end;
          if D.Mode = smObserve then Action := 'observed';
          if ACreate then Result := NativeCreate(AAnsi, AKey, ASubW, AClassW, ASubA, AClassA,
            AReserved, AOptions, AAccess, ASecurity, AResult, ADisposition)
          else Result := NativeOpen(AAnsi, AKey, ASubW, ASubA, AOptions, AAccess, AResult);
          if (Result = ERROR_SUCCESS) and (AResult <> nil) then
          begin
            Result := TrackForwarded(AResult^, Path, View, AAccess and not DWORD(RegistryViewMask));
            if Result <> ERROR_SUCCESS then NativeRegCloseKey(AResult^);
          end;
          Exit;
        end;
        Action := 'redirect-failed';
        if D.Rejected then begin Result := ERROR_INVALID_NAME; Action := 'rejected-path'; Exit; end;
        if ACreate and ((AReserved <> 0) or (ASubW = nil) and not AAnsi or
           (AAnsi and (ASubA = nil))) then
        begin Result := ERROR_INVALID_PARAMETER; Exit; end;
        if not ACreate and (AOptions <> 0) then begin Result := ERROR_NOT_SUPPORTED; Exit; end;
        if Mapped and (ParentIndex >= 0) then
        begin
          if ACreate and ((Handles[ParentIndex].Access and KEY_CREATE_SUB_KEY) = 0) then
          begin Result := ERROR_ACCESS_DENIED; Exit; end;
          if not ACreate and (Text <> '') and ((Handles[ParentIndex].Access and KEY_ENUMERATE_SUB_KEYS) = 0) then
          begin Result := ERROR_ACCESS_DENIED; Exit; end;
        end;
        Result := OpenMapped(D, View, AAccess and not DWORD(RegistryViewMask), ACreate,
          AOptions, PWideChar(ClassText), ASecurity, AResult, ADisposition);
        if Result = ERROR_SUCCESS then Action := 'redirected';
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegOpenKeyExW(hKey: HKEY; lpSubKey: PWideChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall;
begin
  Result := HandleOpen(False, False, hKey, lpSubKey, nil, nil, nil, 0, ulOptions, samDesired, nil, phkResult, nil);
end;

function ShimRegOpenKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall;
begin
  Result := HandleOpen(True, False, hKey, nil, nil, lpSubKey, nil, 0, ulOptions, samDesired, nil, phkResult, nil);
end;

function ShimRegCreateKeyExW(hKey: HKEY; lpSubKey: PWideChar; Reserved: DWORD; lpClass: PWideChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleOpen(False, True, hKey, lpSubKey, lpClass, nil, nil, Reserved, dwOptions,
    samDesired, lpSecurityAttributes, phkResult, lpdwDisposition);
end;

function ShimRegCreateKeyExA(hKey: HKEY; lpSubKey: PAnsiChar; Reserved: DWORD; lpClass: PAnsiChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleOpen(True, True, hKey, nil, nil, lpSubKey, lpClass, Reserved, dwOptions,
    samDesired, lpSecurityAttributes, phkResult, lpdwDisposition);
end;

function NativeQuery(AAnsi: Boolean; AKey: HKEY; ANameW: PWideChar; ANameA: PAnsiChar;
  AReserved, AType: PDWORD; AData: PByte; ASize: PDWORD): LSTATUS;
begin
  if AAnsi then Result := NativeRegQueryValueExA(AKey, ANameA, AReserved, AType, AData, ASize)
  else Result := NativeRegQueryValueExW(AKey, ANameW, AReserved, AType, AData, ASize);
end;

function NativeSet(AAnsi: Boolean; AKey: HKEY; ANameW: PWideChar; ANameA: PAnsiChar;
  AReserved, AType: DWORD; AData: PByte; ASize: DWORD): LSTATUS;
begin
  if AAnsi then Result := NativeRegSetValueExA(AKey, ANameA, AReserved, AType, AData, ASize)
  else Result := NativeRegSetValueExW(AKey, ANameW, AReserved, AType, AData, ASize);
end;

function HandleValue(AAnsi, AWrite: Boolean; AKey: HKEY; ANameW: PWideChar; ANameA: PAnsiChar;
  AReserved: DWORD; AReservedPtr, ATypePtr: PDWORD; AType: DWORD; AData: PByte;
  ASize: DWORD; ASizePtr: PDWORD): LSTATUS;
var D: TShimDecision; C: TRegistryHandle; I: Integer; Name, Api, Action: string;
    Hidden: Boolean; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AWrite then Exit(NativeSet(AAnsi, AKey, ANameW, ANameA, AReserved, AType, AData, ASize));
    Exit(NativeQuery(AAnsi, AKey, ANameW, ANameA, AReservedPtr, ATypePtr, AData, ASizePtr));
  end;
  Err := GetLastError;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'RegQueryValueExW';
  if AAnsi then Api := 'RegQueryValueExA';
  if AWrite then Api := 'RegSetValueExW';
  if AWrite and AAnsi then Api := 'RegSetValueExA';
  Result := ERROR_GEN_FAILURE;
  try
    try
      if not ShimReady then begin Result := ERROR_INVALID_DATA; Exit; end;
      if AAnsi then
      begin
        if not RegistryText(ANameA, Name) then begin Result := ERROR_NO_UNICODE_TRANSLATION; Exit; end;
      end
      else
      begin
        Name := '';
        if ANameW <> nil then Name := ANameW;
      end;
      ShimOverlayEnter;
      try
        I := FindHandle(AKey);
        if I < 0 then
        begin
          if AWrite then Result := NativeSet(AAnsi, AKey, ANameW, ANameA, AReserved, AType, AData, ASize)
          else Result := NativeQuery(AAnsi, AKey, ANameW, ANameA, AReservedPtr, ATypePtr, AData, ASizePtr);
          Exit;
        end;
        C := Handles[I];
        if C.Forwarded then
        begin
          D := ShimDecideRegistry(C.Path, C.View);
          if D.Mode = smObserve then Action := 'observed';
          if AWrite then Result := NativeSet(AAnsi, AKey, ANameW, ANameA, AReserved, AType, AData, ASize)
          else Result := NativeQuery(AAnsi, AKey, ANameW, ANameA, AReservedPtr, ATypePtr, AData, ASizePtr);
          Exit;
        end;
        D := ShimDecideRegistry(C.Path, C.View);
        Action := 'redirected';
        Result := RefreshVisibility(C);
        if Result <> ERROR_SUCCESS then Exit;
        if AWrite then
        begin
          Result := NativeSet(AAnsi, C.Handle, ANameW, ANameA, AReserved, AType, AData, ASize);
          if Result = ERROR_SUCCESS then
            Result := ShimRegistrySetValueHidden(C.Path, Name, C.View, False);
        end
        else
        begin
          if (C.Access and KEY_QUERY_VALUE) = 0 then begin Result := ERROR_ACCESS_DENIED; Exit; end;
          Result := NativeQuery(AAnsi, C.Handle, ANameW, ANameA, AReservedPtr, ATypePtr, AData, ASizePtr);
          if Result <> ERROR_FILE_NOT_FOUND then Exit;
          Result := ShimRegistryValueHidden(C.Path, Name, C.View, Hidden);
          if Result <> ERROR_SUCCESS then Exit;
          if Hidden or C.Opaque or (C.Original = 0) then
          begin
            Result := ERROR_FILE_NOT_FOUND;
            Exit;
          end;
          Action := 'source-read';
          Result := NativeQuery(AAnsi, C.Original, ANameW, ANameA, AReservedPtr, ATypePtr, AData, ASizePtr);
        end;
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegQueryValueExW(hKey: HKEY; lpValueName: PWideChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleValue(False, False, hKey, lpValueName, nil, 0, lpReserved, lpType, 0, lpData, 0, lpcbData);
end;

function ShimRegQueryValueExA(hKey: HKEY; lpValueName: PAnsiChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleValue(True, False, hKey, nil, lpValueName, 0, lpReserved, lpType, 0, lpData, 0, lpcbData);
end;

function ShimRegSetValueExW(hKey: HKEY; lpValueName: PWideChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall;
begin
  Result := HandleValue(False, True, hKey, lpValueName, nil, Reserved, nil, nil, dwType, lpData, cbData, nil);
end;

function ShimRegSetValueExA(hKey: HKEY; lpValueName: PAnsiChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall;
begin
  Result := HandleValue(True, True, hKey, nil, lpValueName, Reserved, nil, nil, dwType, lpData, cbData, nil);
end;

function HandleDeleteValue(AAnsi: Boolean; AKey: HKEY; ANameW: PWideChar; ANameA: PAnsiChar): LSTATUS;
var D: TShimDecision; C: TRegistryHandle; Name, Action, Api: string;
    I: Integer; Err: DWORD; Hidden, OverlayExists, OriginalExists: Boolean; Size: DWORD;
begin
  if not ShimEnter then
  begin
    if AAnsi then Exit(NativeRegDeleteValueA(AKey, ANameA));
    Exit(NativeRegDeleteValueW(AKey, ANameW));
  end;
  Err := GetLastError;
  Result := ERROR_INVALID_DATA;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'RegDeleteValueW';
  if AAnsi then Api := 'RegDeleteValueA';
  try
    try
      if not ShimReady then Exit;
      if AAnsi then
      begin
        if not RegistryText(ANameA, Name) then begin Result := ERROR_NO_UNICODE_TRANSLATION; Exit; end;
      end
      else
      begin
        Name := '';
        if ANameW <> nil then Name := ANameW;
      end;
      ShimOverlayEnter;
      try
        I := FindHandle(AKey);
        if I < 0 then
        begin
          if AAnsi then Result := NativeRegDeleteValueA(AKey, ANameA)
          else Result := NativeRegDeleteValueW(AKey, ANameW);
          Exit;
        end;
        C := Handles[I];
        if C.Forwarded then
        begin
          D := ShimDecideRegistry(C.Path, C.View);
          if D.Mode = smObserve then Action := 'observed';
          if AAnsi then Result := NativeRegDeleteValueA(AKey, ANameA)
          else Result := NativeRegDeleteValueW(AKey, ANameW);
          Exit;
        end;
        D := ShimDecideRegistry(C.Path, C.View);
        Action := 'redirect-failed';
        Result := RefreshVisibility(C);
        if Result <> ERROR_SUCCESS then Exit;
        if (C.Access and KEY_SET_VALUE) = 0 then begin Result := ERROR_ACCESS_DENIED; Exit; end;
        Size := 0;
        OverlayExists := NativeRegQueryValueExW(C.Handle, PWideChar(Name), nil, nil, nil, @Size) = ERROR_SUCCESS;
        OriginalExists := False;
        if (C.Original <> 0) and not C.Opaque then
          OriginalExists := NativeRegQueryValueExW(C.Original, PWideChar(Name), nil, nil, nil, @Size) = ERROR_SUCCESS;
        Result := ShimRegistryValueHidden(C.Path, Name, C.View, Hidden);
        if Result <> ERROR_SUCCESS then Exit;
        if (not OverlayExists and not OriginalExists) or (Hidden and not OverlayExists) then
        begin Result := ERROR_FILE_NOT_FOUND; Exit; end;
        if OriginalExists then
        begin
          Result := ShimRegistrySetValueHidden(C.Path, Name, C.View, True);
          if Result <> ERROR_SUCCESS then Exit;
        end;
        if OverlayExists then
        begin
          Result := NativeRegDeleteValueW(C.Handle, PWideChar(Name));
          if Result <> ERROR_SUCCESS then
          begin
            if OriginalExists then ShimRegistrySetValueHidden(C.Path, Name, C.View, Hidden);
            Exit;
          end;
        end;
        Action := 'deleted-overlay';
        Result := ERROR_SUCCESS;
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegDeleteValueW(hKey: HKEY; lpValueName: PWideChar): LSTATUS; stdcall;
begin
  Result := HandleDeleteValue(False, hKey, lpValueName, nil);
end;

function ShimRegDeleteValueA(hKey: HKEY; lpValueName: PAnsiChar): LSTATUS; stdcall;
begin
  Result := HandleDeleteValue(True, hKey, nil, lpValueName);
end;

function HasName(const AItems: TArray<TRegistryEnumItem>; const AName: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(AItems) do
    if SameText(AItems[I].Name, AName) then Exit(True);
  Result := False;
end;

function CollectEntries(const C: TRegistryHandle; AKeys: Boolean; out AItems: TArray<TRegistryEnumItem>): LSTATUS;
var Pass, Count: Integer; H: HKEY; Index, N: DWORD; S, Child: string;
    Buf: string; Deleted, Opaque, Hidden, IncludeItem: Boolean;
begin
  AItems := nil;
  SetLength(Buf, 32768);
  Result := ERROR_SUCCESS;
  for Pass := 0 to 1 do
  begin
    if Pass = 0 then H := C.Handle else H := C.Original;
    if (H = 0) or ((Pass = 1) and C.Opaque) then Continue;
    Index := 0;
    while True do
    begin
      N := Length(Buf) - 1;
      if AKeys then Result := NativeRegEnumKeyExW(H, Index, PWideChar(Buf), @N, nil, nil, nil, nil)
      else Result := NativeRegEnumValueW(H, Index, PWideChar(Buf), @N, nil, nil, nil, nil);
      if Result = ERROR_NO_MORE_ITEMS then Break;
      if Result <> ERROR_SUCCESS then Exit;
      S := Copy(Buf, 1, N);
      IncludeItem := not HasName(AItems, S);
      if IncludeItem and AKeys then
      begin
        Child := C.Path + '\' + S;
        Result := ShimRegistryVisibility(Child, C.View, Deleted, Opaque);
        if Result <> ERROR_SUCCESS then Exit;
        IncludeItem := not Deleted and ((Pass = 0) or not Opaque);
      end;
      if IncludeItem and not AKeys and (Pass = 1) then
      begin
        Result := ShimRegistryValueHidden(C.Path, S, C.View, Hidden);
        if Result <> ERROR_SUCCESS then Exit;
        IncludeItem := not Hidden;
      end;
      if IncludeItem then
      begin
        Count := Length(AItems);
        if Count >= MaxRegistryItems then Exit(ERROR_NOT_ENOUGH_MEMORY);
        SetLength(AItems, Count + 1);
        AItems[Count].Name := S;
        AItems[Count].Key := H;
        AItems[Count].Index := Index;
      end;
      Inc(Index);
    end;
  end;
  Result := ERROR_SUCCESS;
end;

function NativeEnum(AAnsi, AKeys: Boolean; AKey: HKEY; AIndex: DWORD;
  ANameW, AClassW: PWideChar; ANameA, AClassA: PAnsiChar; ANameLen: PDWORD;
  AReserved: PDWORD; AClassLen: PDWORD; ATime: PFileTime; AType: PDWORD;
  AData: PByte; ADataLen: PDWORD): LSTATUS;
begin
  if AKeys then
  begin
    if AAnsi then Result := NativeRegEnumKeyExA(AKey, AIndex, ANameA, ANameLen, AReserved,
      AClassA, AClassLen, ATime)
    else Result := NativeRegEnumKeyExW(AKey, AIndex, ANameW, ANameLen, AReserved,
      AClassW, AClassLen, ATime);
  end
  else if AAnsi then Result := NativeRegEnumValueA(AKey, AIndex, ANameA, ANameLen,
    AReserved, AType, AData, ADataLen)
  else Result := NativeRegEnumValueW(AKey, AIndex, ANameW, ANameLen,
    AReserved, AType, AData, ADataLen);
end;

function HandleEnum(AAnsi, AKeys: Boolean; AKey: HKEY; AIndex: DWORD; ANameW, AClassW: PWideChar;
  ANameA, AClassA: PAnsiChar; ANameLen, AReserved, AClassLen: PDWORD;
  ATime: PFileTime; AType: PDWORD; AData: PByte; ADataLen: PDWORD): LSTATUS;
var D: TShimDecision; C: TRegistryHandle; Items: TArray<TRegistryEnumItem>;
    I: Integer; Api, Action: string; Err: DWORD;
begin
  if not ShimEnter then Exit(NativeEnum(AAnsi, AKeys, AKey, AIndex, ANameW, AClassW,
    ANameA, AClassA, ANameLen, AReserved, AClassLen, ATime, AType, AData, ADataLen));
  Err := GetLastError;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'RegEnumValueW';
  if AAnsi then Api := 'RegEnumValueA';
  if AKeys then Api := 'RegEnumKeyExW';
  if AKeys and AAnsi then Api := 'RegEnumKeyExA';
  Result := ERROR_INVALID_DATA;
  try
    try
      if not ShimReady then Exit;
      ShimOverlayEnter;
      try
        I := FindHandle(AKey);
        if I < 0 then
        begin
          Result := NativeEnum(AAnsi, AKeys, AKey, AIndex, ANameW, AClassW,
            ANameA, AClassA, ANameLen, AReserved, AClassLen, ATime, AType, AData, ADataLen);
          Exit;
        end;
        C := Handles[I];
        if C.Forwarded then
        begin
          D := ShimDecideRegistry(C.Path, C.View);
          if D.Mode = smObserve then Action := 'observed';
          Result := NativeEnum(AAnsi, AKeys, AKey, AIndex, ANameW, AClassW,
            ANameA, AClassA, ANameLen, AReserved, AClassLen, ATime, AType, AData, ADataLen);
          Exit;
        end;
        D := ShimDecideRegistry(C.Path, C.View);
        Action := 'enumerated';
        Result := RefreshVisibility(C);
        if Result <> ERROR_SUCCESS then Exit;
        if AKeys and ((C.Access and KEY_ENUMERATE_SUB_KEYS) = 0) then begin Result := ERROR_ACCESS_DENIED; Exit; end;
        if not AKeys and ((C.Access and KEY_QUERY_VALUE) = 0) then begin Result := ERROR_ACCESS_DENIED; Exit; end;
        Result := CollectEntries(C, AKeys, Items);
        if Result <> ERROR_SUCCESS then Exit;
        if AIndex >= DWORD(Length(Items)) then begin Result := ERROR_NO_MORE_ITEMS; Exit; end;
        Result := NativeEnum(AAnsi, AKeys, Items[AIndex].Key, Items[AIndex].Index,
          ANameW, AClassW, ANameA, AClassA, ANameLen, AReserved, AClassLen,
          ATime, AType, AData, ADataLen);
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegEnumKeyExW(hKey: HKEY; dwIndex: DWORD; lpName: PWideChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PWideChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
begin
  Result := HandleEnum(False, True, hKey, dwIndex, lpName, lpClass, nil, nil, lpcchName,
    lpReserved, lpcchClass, lpftLastWriteTime, nil, nil, nil);
end;

function ShimRegEnumKeyExA(hKey: HKEY; dwIndex: DWORD; lpName: PAnsiChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PAnsiChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
begin
  Result := HandleEnum(True, True, hKey, dwIndex, nil, nil, lpName, lpClass, lpcchName,
    lpReserved, lpcchClass, lpftLastWriteTime, nil, nil, nil);
end;

function ShimRegEnumValueW(hKey: HKEY; dwIndex: DWORD; lpValueName: PWideChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleEnum(False, False, hKey, dwIndex, lpValueName, nil, nil, nil,
    lpcchValueName, lpReserved, nil, nil, lpType, lpData, lpcbData);
end;

function ShimRegEnumValueA(hKey: HKEY; dwIndex: DWORD; lpValueName: PAnsiChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall;
begin
  Result := HandleEnum(True, False, hKey, dwIndex, nil, nil, lpValueName, nil,
    lpcchValueName, lpReserved, nil, nil, lpType, lpData, lpcbData);
end;

function NativeQueryInfo(AAnsi: Boolean; AKey: HKEY; AClassW: PWideChar; AClassA: PAnsiChar;
  AClassSize, AReserved, ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName,
  AMaxValue, ASecurity: PDWORD; ATime: PFileTime): LSTATUS;
begin
  if AAnsi then Result := NativeRegQueryInfoKeyA(AKey, AClassA, AClassSize, AReserved,
    ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName, AMaxValue, ASecurity, ATime)
  else Result := NativeRegQueryInfoKeyW(AKey, AClassW, AClassSize, AReserved,
    ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName, AMaxValue, ASecurity, ATime);
end;

function HandleQueryInfo(AAnsi: Boolean; AKey: HKEY; AClassW: PWideChar; AClassA: PAnsiChar;
  AClassSize, AReserved, ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName,
  AMaxValue, ASecurity: PDWORD; ATime: PFileTime): LSTATUS;
var D: TShimDecision; C: TRegistryHandle; Keys, Values: TArray<TRegistryEnumItem>;
    I, J, MaxKey, MaxName, NameSize: Integer; DataSize, MaxData, ExtraClass: DWORD;
    Action, Api: string; Err: DWORD; AnsiName: AnsiString;
begin
  if not ShimEnter then Exit(NativeQueryInfo(AAnsi, AKey, AClassW, AClassA,
    AClassSize, AReserved, ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName,
    AMaxValue, ASecurity, ATime));
  Err := GetLastError;
  Result := ERROR_INVALID_DATA;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'RegQueryInfoKeyW';
  if AAnsi then Api := 'RegQueryInfoKeyA';
  try
    try
      if not ShimReady then Exit;
      ShimOverlayEnter;
      try
        I := FindHandle(AKey);
        if I < 0 then
        begin
          Result := NativeQueryInfo(AAnsi, AKey, AClassW, AClassA, AClassSize, AReserved,
            ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName, AMaxValue, ASecurity, ATime);
          Exit;
        end;
        C := Handles[I];
        if C.Forwarded then
        begin
          D := ShimDecideRegistry(C.Path, C.View);
          if D.Mode = smObserve then Action := 'observed';
          Result := NativeQueryInfo(AAnsi, AKey, AClassW, AClassA, AClassSize, AReserved,
            ASubkeys, AMaxSubkey, AMaxClass, AValues, AMaxValueName, AMaxValue, ASecurity, ATime);
          Exit;
        end;
        D := ShimDecideRegistry(C.Path, C.View);
        Action := 'queried-overlay';
        Result := RefreshVisibility(C);
        if Result <> ERROR_SUCCESS then Exit;
        if ((C.Access and KEY_QUERY_VALUE) = 0) or ((C.Access and KEY_ENUMERATE_SUB_KEYS) = 0) then
        begin Result := ERROR_ACCESS_DENIED; Exit; end;
        Result := CollectEntries(C, True, Keys);
        if Result <> ERROR_SUCCESS then Exit;
        Result := CollectEntries(C, False, Values);
        if Result <> ERROR_SUCCESS then Exit;
        Result := NativeQueryInfo(AAnsi, C.Handle, AClassW, AClassA, AClassSize, AReserved,
          nil, nil, AMaxClass, nil, nil, nil, ASecurity, ATime);
        if Result <> ERROR_SUCCESS then Exit;
        MaxKey := 0;
        MaxName := 0;
        MaxData := 0;
        for J := 0 to High(Keys) do
        begin
          NameSize := Length(Keys[J].Name);
          if AAnsi then
            NameSize := WideCharToMultiByte(CP_ACP, 0, PWideChar(Keys[J].Name), -1, nil, 0, nil, nil) - 1;
          if NameSize > MaxKey then MaxKey := NameSize;
        end;
        for J := 0 to High(Values) do
        begin
          NameSize := Length(Values[J].Name);
          if AAnsi then
            NameSize := WideCharToMultiByte(CP_ACP, 0, PWideChar(Values[J].Name), -1, nil, 0, nil, nil) - 1;
          if NameSize > MaxName then MaxName := NameSize;
          DataSize := 0;
          if AAnsi then
          begin
            AnsiName := AnsiString(Values[J].Name);
            if NativeRegQueryValueExA(Values[J].Key, PAnsiChar(AnsiName), nil, nil, nil, @DataSize) = ERROR_SUCCESS then
              if DataSize > MaxData then MaxData := DataSize;
          end
          else if NativeRegQueryValueExW(Values[J].Key, PWideChar(Values[J].Name), nil, nil, nil,
            @DataSize) = ERROR_SUCCESS then
            if DataSize > MaxData then MaxData := DataSize;
        end;
        if ASubkeys <> nil then ASubkeys^ := Length(Keys);
        if AMaxSubkey <> nil then AMaxSubkey^ := MaxKey;
        if AValues <> nil then AValues^ := Length(Values);
        if AMaxValueName <> nil then AMaxValueName^ := MaxName;
        if AMaxValue <> nil then AMaxValue^ := MaxData;
        if (C.Original <> 0) and (AMaxClass <> nil) then
        begin
          ExtraClass := 0;
          if NativeRegQueryInfoKeyW(C.Original, nil, nil, nil, nil, nil, @ExtraClass,
            nil, nil, nil, nil, nil) = ERROR_SUCCESS then
            if ExtraClass > AMaxClass^ then AMaxClass^ := ExtraClass;
        end;
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegQueryInfoKeyW(hKey: HKEY; lpClass: PWideChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
begin
  Result := HandleQueryInfo(False, hKey, lpClass, nil, lpcchClass, lpReserved, lpcSubKeys,
    lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
    lpcbSecurityDescriptor, lpftLastWriteTime);
end;

function ShimRegQueryInfoKeyA(hKey: HKEY; lpClass: PAnsiChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall;
begin
  Result := HandleQueryInfo(True, hKey, nil, lpClass, lpcchClass, lpReserved, lpcSubKeys,
    lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
    lpcbSecurityDescriptor, lpftLastWriteTime);
end;

function CloseMappedAt(AIndex: Integer): LSTATUS;
var C: TRegistryHandle; N: Integer; OriginalStatus: LSTATUS;
begin
  N := High(Handles);
  C := Handles[AIndex];
  Handles[AIndex] := Handles[N];
  SetLength(Handles, N);
  Result := NativeRegCloseKey(C.Handle);
  if C.Original <> 0 then
  begin
    OriginalStatus := NativeRegCloseKey(C.Original);
    if Result = ERROR_SUCCESS then Result := OriginalStatus;
  end;
end;

function HandleDeleteKey(AAnsi: Boolean; AKey: HKEY; ASubW: PWideChar; ASubA: PAnsiChar): LSTATUS;
var D: TShimDecision; C: TRegistryHandle; Items: TArray<TRegistryEnumItem>;
    Text, Path, Action, Api, Relative: string; I: Integer; V: DWORD;
    ParentMapped, Deleted, Opaque: Boolean; H: HKEY; Err: DWORD; UndoState: DWORD;
begin
  if not ShimEnter then
  begin
    if AAnsi then Exit(NativeRegDeleteKeyA(AKey, ASubA));
    Exit(NativeRegDeleteKeyW(AKey, ASubW));
  end;
  Err := GetLastError;
  Result := ERROR_INVALID_DATA;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'RegDeleteKeyW';
  if AAnsi then Api := 'RegDeleteKeyA';
  try
    try
      if not ShimReady then Exit;
      if AAnsi then
      begin
        if not RegistryText(ASubA, Text) then begin Result := ERROR_NO_UNICODE_TRANSLATION; Exit; end;
      end
      else
      begin
        Text := '';
        if ASubW <> nil then Text := ASubW;
      end;
      ShimOverlayEnter;
      try
        Result := ResolvePath(AKey, Text, 0, Path, V, ParentMapped);
        if Result <> ERROR_SUCCESS then
        begin
          if ParentMapped then Exit;
          if AAnsi then Result := NativeRegDeleteKeyA(AKey, ASubA)
          else Result := NativeRegDeleteKeyW(AKey, ASubW);
          Exit;
        end;
        D := ShimDecideRegistry(Path, V);
        if not D.Matched or (D.Mode <> smRedirect) then
        begin
          if ParentMapped and not Handles[FindHandle(AKey)].Forwarded then
          begin Result := ERROR_NOT_SUPPORTED; Action := 'unsupported-mapped-child'; Exit; end;
          if D.Mode = smObserve then Action := 'observed';
          if AAnsi then Result := NativeRegDeleteKeyA(AKey, ASubA)
          else Result := NativeRegDeleteKeyW(AKey, ASubW);
          Exit;
        end;
        Action := 'redirect-failed';
        if D.Rejected then begin Result := ERROR_INVALID_NAME; Action := 'rejected-path'; Exit; end;
        if Text = '' then begin Result := ERROR_INVALID_PARAMETER; Exit; end;
        Result := ShimRegistryVisibility(Path, V, Deleted, Opaque);
        if Result <> ERROR_SUCCESS then Exit;
        if Deleted then begin Result := ERROR_FILE_NOT_FOUND; Exit; end;
        Result := OpenMapped(D, V, KEY_READ or KEY_ENUMERATE_SUB_KEYS, False,
          REG_OPTION_NON_VOLATILE, nil, nil, @H, nil);
        if Result <> ERROR_SUCCESS then Exit;
        I := FindHandle(H);
        if I < 0 then begin Result := ERROR_INVALID_HANDLE; Exit; end;
        C := Handles[I];
        Result := CollectEntries(C, True, Items);
        CloseMappedAt(I);
        if Result <> ERROR_SUCCESS then Exit;
        if Length(Items) > 0 then begin Result := ERROR_ACCESS_DENIED; Exit; end;
        Result := ShimRegistryKeyState(Path, V, UndoState);
        if Result <> ERROR_SUCCESS then Exit;
        Result := ShimRegistrySetKeyState(Path, V, ShimKeyDeleted);
        if Result <> ERROR_SUCCESS then Exit;
        Relative := Copy(D.VirtualPath, 6, MaxInt);
        Result := NativeRegDeleteKeyExW(HKEY_CURRENT_USER, PWideChar(Relative), 0, 0);
        if Result = ERROR_FILE_NOT_FOUND then Result := ERROR_SUCCESS;
        if Result <> ERROR_SUCCESS then ShimRegistrySetKeyState(Path, V, UndoState)
        else Action := 'deleted-overlay';
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog(Api, Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimRegDeleteKeyW(hKey: HKEY; lpSubKey: PWideChar): LSTATUS; stdcall;
begin
  Result := HandleDeleteKey(False, hKey, lpSubKey, nil);
end;

function ShimRegDeleteKeyA(hKey: HKEY; lpSubKey: PAnsiChar): LSTATUS; stdcall;
begin
  Result := HandleDeleteKey(True, hKey, nil, lpSubKey);
end;

function ShimRegCloseKey(hKey: HKEY): LSTATUS; stdcall;
var D: TShimDecision; I: Integer; Action: string; Err: DWORD;
begin
  if not ShimEnter then Exit(NativeRegCloseKey(hKey));
  Err := GetLastError;
  Result := ERROR_GEN_FAILURE;
  D := Default(TShimDecision);
  Action := 'forwarded';
  try
    try
      ShimOverlayEnter;
      try
        I := FindHandle(hKey);
        if I < 0 then Result := NativeRegCloseKey(hKey)
        else
        begin
          D := ShimDecideRegistry(Handles[I].Path, Handles[I].View);
          if Handles[I].Forwarded then Action := 'forwarded' else Action := 'closed-overlay';
          Result := CloseMappedAt(I);
        end;
      finally ShimOverlayLeave; end;
    except
      Result := ERROR_GEN_FAILURE;
      Action := 'adapter-error';
    end;
  finally
    ShimLog('RegCloseKey', Action, D, Result = ERROR_SUCCESS, DWORD(Result));
    ShimLeave;
    SetLastError(Err);
  end;
end;

end.
