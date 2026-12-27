program RegProbe;
{$mode objfpc}
{ Harmless probe: creates a key below HKLM\Software, writes a DWORD, reads it back.
  As a normal user the plain call fails with ERROR_ACCESS_DENIED (5); behind the shim it is redirected. }
uses Windows;

const
  KeyPath: PWideChar = 'Software\NativeLensShimE2E';
  ValueName: PWideChar = 'Answer';
var
  Key: HKEY;
  Disp, Data, Size, Kind: DWORD;
  Rc: LongInt;
begin
  Rc := RegCreateKeyExW(HKEY_LOCAL_MACHINE, KeyPath, 0, nil, 0, KEY_ALL_ACCESS, nil, Key, @Disp);
  Writeln('create=', Rc);
  if Rc <> 0 then Halt(10);
  Data := 4711;
  Rc := RegSetValueExW(Key, ValueName, 0, REG_DWORD, @Data, SizeOf(Data));
  Writeln('set=', Rc);
  if Rc <> 0 then Halt(11);
  Data := 0; Size := SizeOf(Data); Kind := 0;
  Rc := RegQueryValueExW(Key, ValueName, nil, @Kind, @Data, @Size);
  Writeln('query=', Rc, ' value=', Data);
  RegCloseKey(Key);
  if (Rc <> 0) or (Data <> 4711) then Halt(12);
  Writeln('OK');
end.
