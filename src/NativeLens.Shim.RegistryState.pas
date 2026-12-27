unit NativeLens.Shim.RegistryState;

{$B-}

interface

uses Winapi.Windows;

type
  LSTATUS = Longint;
  PHKEY = ^HKEY;

const
  ShimKeyDeleted = 1;
  ShimKeyOpaque = 2;

function ShimRegistryKeyState(const APath: string; AView: DWORD; out AState: DWORD): LSTATUS;
function ShimRegistrySetKeyState(const APath: string; AView, AState: DWORD): LSTATUS;
function ShimRegistryVisibility(const APath: string; AView: DWORD; out ADeleted, AHideOriginal: Boolean): LSTATUS;
function ShimRegistryValueHidden(const APath, AValue: string; AView: DWORD; out AHidden: Boolean): LSTATUS;
function ShimRegistrySetValueHidden(const APath, AValue: string; AView: DWORD; AHidden: Boolean): LSTATUS;

implementation

uses System.SysUtils, System.Hash;

const
  RegistryStateRoot = 'Software\NativeLens\Shims\_State\Registry';

function NativeRegOpenKeyExW(hKey: HKEY; lpSubKey: PWideChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall; external 'advapi32.dll' name 'RegOpenKeyExW';
function NativeRegCreateKeyExW(hKey: HKEY; lpSubKey: PWideChar; Reserved: DWORD; lpClass: PWideChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegCreateKeyExW';
function NativeRegQueryValueExW(hKey: HKEY; lpValueName: PWideChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegQueryValueExW';
function NativeRegSetValueExW(hKey: HKEY; lpValueName: PWideChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall; external 'advapi32.dll' name 'RegSetValueExW';
function NativeRegDeleteValueW(hKey: HKEY; lpValueName: PWideChar): LSTATUS; stdcall; external 'advapi32.dll' name 'RegDeleteValueW';
function NativeRegCloseKey(hKey: HKEY): LSTATUS; stdcall; external 'advapi32.dll' name 'RegCloseKey';

function HashName(const AText: string; AView: DWORD): string;
var H: THashSHA2; B: TBytes;
begin
  H := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  B := TEncoding.UTF8.GetBytes(UpperCase(AText) + '#' + IntToStr(AView));
  H.Update(B, Length(B));
  Result := LowerCase(H.HashAsString);
end;

function StateRead(const ASubkey, AName: string; out AState: DWORD): LSTATUS;
var H: HKEY; N, Typ: DWORD;
begin
  AState := 0;
  Result := NativeRegOpenKeyExW(HKEY_CURRENT_USER, PWideChar(ASubkey), 0, KEY_QUERY_VALUE, @H);
  if Result = ERROR_FILE_NOT_FOUND then Exit(ERROR_SUCCESS);
  if Result <> ERROR_SUCCESS then Exit;
  try
    N := SizeOf(AState);
    Result := NativeRegQueryValueExW(H, PWideChar(AName), nil, @Typ, @AState, @N);
    if Result = ERROR_FILE_NOT_FOUND then
    begin
      AState := 0;
      Result := ERROR_SUCCESS;
    end
    else if (Result = ERROR_SUCCESS) and ((Typ <> REG_DWORD) or (N <> SizeOf(AState))) then
      Result := ERROR_INVALID_DATA;
  finally NativeRegCloseKey(H); end;
end;

function StateWrite(const ASubkey, AName: string; AState: DWORD): LSTATUS;
var H: HKEY; Disposition: DWORD;
begin
  if AState = 0 then
  begin
    Result := NativeRegOpenKeyExW(HKEY_CURRENT_USER, PWideChar(ASubkey), 0, KEY_SET_VALUE, @H);
    if Result = ERROR_FILE_NOT_FOUND then Exit(ERROR_SUCCESS);
    if Result <> ERROR_SUCCESS then Exit;
    try
      Result := NativeRegDeleteValueW(H, PWideChar(AName));
      if Result = ERROR_FILE_NOT_FOUND then Result := ERROR_SUCCESS;
    finally NativeRegCloseKey(H); end;
    Exit;
  end;
  Result := NativeRegCreateKeyExW(HKEY_CURRENT_USER, PWideChar(ASubkey), 0, nil,
    REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nil, @H, @Disposition);
  if Result <> ERROR_SUCCESS then Exit;
  try
    Result := NativeRegSetValueExW(H, PWideChar(AName), 0, REG_DWORD, @AState, SizeOf(AState));
  finally NativeRegCloseKey(H); end;
end;

function ShimRegistryKeyState(const APath: string; AView: DWORD; out AState: DWORD): LSTATUS;
begin
  Result := StateRead(RegistryStateRoot + '\Keys', HashName(APath, AView), AState);
  if (Result = ERROR_SUCCESS) and (AState <> 0) and (AState <> ShimKeyDeleted) and
     (AState <> ShimKeyOpaque) then Result := ERROR_INVALID_DATA;
end;

function ShimRegistrySetKeyState(const APath: string; AView, AState: DWORD): LSTATUS;
begin
  if (AState <> 0) and (AState <> ShimKeyDeleted) and (AState <> ShimKeyOpaque) then
    Exit(ERROR_INVALID_PARAMETER);
  Result := StateWrite(RegistryStateRoot + '\Keys', HashName(APath, AView), AState);
end;

function ShimRegistryVisibility(const APath: string; AView: DWORD; out ADeleted, AHideOriginal: Boolean): LSTATUS;
var I: Integer; S: string; State: DWORD;
begin
  ADeleted := False;
  AHideOriginal := False;
  Result := ERROR_SUCCESS;
  for I := 1 to Length(APath) do
    if (I = Length(APath)) or (APath[I] = '\') then
    begin
      if I = Length(APath) then S := APath else S := Copy(APath, 1, I - 1);
      if Pos('\', S) = 0 then Continue;
      Result := ShimRegistryKeyState(S, AView, State);
      if Result <> ERROR_SUCCESS then Exit;
      if State = ShimKeyDeleted then ADeleted := True;
      if State = ShimKeyOpaque then AHideOriginal := True;
    end;
  if ADeleted then AHideOriginal := True;
end;

function ShimRegistryValueHidden(const APath, AValue: string; AView: DWORD; out AHidden: Boolean): LSTATUS;
var State: DWORD;
begin
  Result := StateRead(RegistryStateRoot + '\Values\' + HashName(APath, AView), HashName(AValue, AView), State);
  AHidden := State <> 0;
  if (Result = ERROR_SUCCESS) and (State <> 0) and (State <> 1) then Result := ERROR_INVALID_DATA;
end;

function ShimRegistrySetValueHidden(const APath, AValue: string; AView: DWORD; AHidden: Boolean): LSTATUS;
var State: DWORD;
begin
  State := 0;
  if AHidden then State := 1;
  Result := StateWrite(RegistryStateRoot + '\Values\' + HashName(APath, AView), HashName(AValue, AView), State);
end;

end.
