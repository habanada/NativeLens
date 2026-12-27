program ShimRegistryWindowsChecks;

{$APPTYPE CONSOLE}

uses System.SysUtils, Winapi.Windows;

type
  LSTATUS = Longint;
  PHKEY = ^HKEY;

function SOpenW(hKey: HKEY; lpSubKey: PWideChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegOpenKeyExW';
function SOpenA(hKey: HKEY; lpSubKey: PAnsiChar; ulOptions, samDesired: DWORD; phkResult: PHKEY): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegOpenKeyExA';
function SCreateW(hKey: HKEY; lpSubKey: PWideChar; Reserved: DWORD; lpClass: PWideChar;
  dwOptions, samDesired: DWORD; lpSecurityAttributes: PSecurityAttributes; phkResult: PHKEY;
  lpdwDisposition: PDWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegCreateKeyExW';
function SQueryW(hKey: HKEY; lpValueName: PWideChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegQueryValueExW';
function SQueryA(hKey: HKEY; lpValueName: PAnsiChar; lpReserved, lpType: PDWORD;
  lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegQueryValueExA';
function SSetW(hKey: HKEY; lpValueName: PWideChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegSetValueExW';
function SSetA(hKey: HKEY; lpValueName: PAnsiChar; Reserved, dwType: DWORD;
  lpData: PByte; cbData: DWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegSetValueExA';
function SEnumKeyW(hKey: HKEY; dwIndex: DWORD; lpName: PWideChar; lpcchName: PDWORD;
  lpReserved: PDWORD; lpClass: PWideChar; lpcchClass: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegEnumKeyExW';
function SEnumValueA(hKey: HKEY; dwIndex: DWORD; lpValueName: PAnsiChar; lpcchValueName: PDWORD;
  lpReserved, lpType: PDWORD; lpData: PByte; lpcbData: PDWORD): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegEnumValueA';
function SDeleteValueW(hKey: HKEY; lpValueName: PWideChar): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegDeleteValueW';
function SDeleteKeyW(hKey: HKEY; lpSubKey: PWideChar): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegDeleteKeyW';
function SInfoW(hKey: HKEY; lpClass: PWideChar; lpcchClass, lpReserved, lpcSubKeys,
  lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
  lpcbSecurityDescriptor: PDWORD; lpftLastWriteTime: PFileTime): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegQueryInfoKeyW';
function SClose(hKey: HKEY): LSTATUS; stdcall; external 'NativeLensShim.dll' name 'RegCloseKey';

procedure Check(AOK: Boolean; const AName: string);
begin
  if not AOK then raise Exception.Create('FAIL: ' + AName);
end;

procedure Run;
var Root, Child, Other, Parent: HKEY; Path: string; V, Value, Size, Kind, Dispo: DWORD;
    I, CountKeys, CountValues, Count: DWORD; Name: array[0..255] of AnsiChar;
    WName: array[0..255] of WideChar; Found: Boolean;
begin
  Path := 'Software\NativeLensShimTest\Run' + IntToStr(GetCurrentProcessId);
  Check(SCreateW(HKEY_LOCAL_MACHINE, PWideChar(Path), 0, nil, REG_OPTION_NON_VOLATILE,
    KEY_ALL_ACCESS, nil, @Root, @Dispo) = ERROR_SUCCESS, 'create virtual root');
  try
    V := 20261225;
    Check(SSetW(Root, 'Answer', 0, REG_DWORD, PByte(@V), SizeOf(V)) = ERROR_SUCCESS, 'set wide value');
    V := 0;
    Size := SizeOf(V);
    Check(SQueryW(Root, 'Answer', nil, @Kind, PByte(@V), @Size) = ERROR_SUCCESS, 'query wide value');
    Check((V = 20261225) and (Kind = REG_DWORD) and (Size = SizeOf(V)), 'wide value data');
    Size := SizeOf(V);
    Check(SQueryA(Root, PAnsiChar(AnsiString('Answer')), nil, @Kind, PByte(@V), @Size) = ERROR_SUCCESS, 'query ansi');
    V := 123;
    Check(SSetA(Root, PAnsiChar(AnsiString('Ansi')), 0, REG_DWORD, PByte(@V), SizeOf(V)) = ERROR_SUCCESS, 'set ansi');
    CountKeys := 0;
    CountValues := 0;
    Check(SInfoW(Root, nil, nil, nil, @CountKeys, nil, nil, @CountValues, nil, nil,
      nil, nil) = ERROR_SUCCESS, 'merged key info');
    Check(CountValues >= 2, 'merged value count');
    I := 0;
    Found := False;
    repeat
      Count := Length(Name);
      if SEnumValueA(Root, I, @Name[0], @Count, nil, nil, nil, nil) <> ERROR_SUCCESS then Break;
      if SameText(string(PAnsiChar(@Name[0])), 'Answer') then Found := True;
      Inc(I);
    until I > 100;
    Check(Found, 'enumeration includes overlay value');
    Check(SCreateW(Root, 'Child', 0, nil, REG_OPTION_NON_VOLATILE,
      KEY_ALL_ACCESS, nil, @Child, @Dispo) = ERROR_SUCCESS, 'child create');
    Check(SClose(Child) = ERROR_SUCCESS, 'child close');
    Count := Length(WName);
    Check(SEnumKeyW(Root, 0, @WName[0], @Count, nil, nil, nil, nil) = ERROR_SUCCESS, 'enum child');
    Check(SameText(string(PWideChar(@WName[0])), 'Child'), 'child name');
    Check(SDeleteKeyW(Root, 'Child') = ERROR_SUCCESS, 'delete virtual child');
    Check(SOpenW(Root, 'Child', 0, KEY_READ, @Child) = ERROR_FILE_NOT_FOUND, 'child tombstone');
    Check(SDeleteValueW(Root, 'Answer') = ERROR_SUCCESS, 'delete value');
    Size := SizeOf(Value);
    Check(SQueryW(Root, 'Answer', nil, nil, PByte(@Value), @Size) = ERROR_FILE_NOT_FOUND, 'value tombstone');
    Check(SOpenA(HKEY_LOCAL_MACHINE, PAnsiChar(AnsiString(Path)), 0, KEY_READ, @Other) = ERROR_SUCCESS, 'ansi open');
    Check(SClose(Other) = ERROR_SUCCESS, 'ansi close');
    Check(SOpenW(HKEY_LOCAL_MACHINE, 'Software', 0, KEY_READ, @Parent) = ERROR_SUCCESS, 'ancestor open');
    try
      Check(SOpenW(Parent, PWideChar('NativeLensShimTest\Run' + IntToStr(GetCurrentProcessId)),
        0, KEY_READ, @Other) = ERROR_SUCCESS, 'ancestor descendant mapped');
      Check(SClose(Other) = ERROR_SUCCESS, 'ancestor child close');
    finally
      Check(SClose(Parent) = ERROR_SUCCESS, 'ancestor close');
    end;
  finally
    Check(SClose(Root) = ERROR_SUCCESS, 'root close');
  end;
  Writeln('PASS: registry create/open, A/W values, enumeration, query-info, tombstones and close');
end;

begin
  try
    Run;
  except
    on E: Exception do
    begin
      Writeln(E.Message);
      ExitCode := 1;
    end;
  end;
end.
