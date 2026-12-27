// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Shim.DynamicLookup;

// GetProcAddress for programs that fetch functions at run time. Restore redirects the program's own import of
// GetProcAddress to this function. For a name that the shim implements, asked from the system library that owns it,
// the shim's function is returned; every other request is passed on unchanged.

interface

uses
  Winapi.Windows;

function ShimGetProcAddress(AModule: HMODULE; AName: PAnsiChar): Pointer; stdcall;

implementation

uses
  System.SysUtils, NativeLens.Shim.ApiNames;

function IsModule(AModule: HMODULE; const AFileName: PWideChar): Boolean;
var H: HMODULE;
begin
  H := GetModuleHandleW(AFileName);
  Result := (H <> 0) and (H = AModule);
end;

function OwnsFamily(AModule: HMODULE; const AFamily, AName: string): Boolean;
begin
  if AFamily = ShimFamilyFile then Result := IsModule(AModule, 'kernel32.dll') or IsModule(AModule, 'kernelbase.dll')
  else if AFamily = ShimFamilyRegistry then Result := IsModule(AModule, 'advapi32.dll') or IsModule(AModule, 'kernelbase.dll')
  else if AFamily = ShimFamilyWinSock then
    Result := IsModule(AModule, 'ws2_32.dll') or (IsModule(AModule, 'wsock32.dll') and ShimWsock32Name(AName))
  else if AFamily = ShimFamilyWinHttp then Result := IsModule(AModule, 'winhttp.dll')
  else if AFamily = ShimFamilyWinInet then Result := IsModule(AModule, 'wininet.dll')
  else Result := False;
end;

function ShimGetProcAddress(AModule: HMODULE; AName: PAnsiChar): Pointer; stdcall;
var Name, Family: string;
begin
  Result := nil;
  // by ordinal (the pointer holds a number below 64K): never ours
  if NativeUInt(AName) > $FFFF then
  begin
    Name := string(AnsiString(AName));
    if Name = 'GetProcAddress' then
    begin
      if IsModule(AModule, 'kernel32.dll') or IsModule(AModule, 'kernelbase.dll') then Exit(@ShimGetProcAddress);
    end
    else
    begin
      Family := ShimApiFamily(Name);
      if (Family <> '') and OwnsFamily(AModule, Family, Name) then
        Result := GetProcAddress(HInstance, AName);
    end;
  end;
  if Result = nil then Result := GetProcAddress(AModule, AName);
end;

end.
