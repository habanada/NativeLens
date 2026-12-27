// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Shim.ApiNames;

// The functions that the compatibility shim library exports, by API family. Shared by the library (dynamic lookup)
// and by Restore (selection of the imports to redirect), so that both agree on what is covered.

interface

const
  ShimFamilyFile = 'file';
  ShimFamilyRegistry = 'registry';
  ShimFamilyWinSock = 'winsock';
  ShimFamilyWinHttp = 'winhttp';
  ShimFamilyWinInet = 'wininet';

// The family of a shim function ('' when the shim does not implement the name). Names are case sensitive.
function ShimApiFamily(const AName: string): string;

// True for the WinSock functions that wsock32.dll exports by the same name; the shim takes over these from wsock32.dll too.
function ShimWsock32Name(const AName: string): Boolean;

implementation

const
  FileNames: array[0..16] of string = ('CreateFileW','CreateFileA','GetFileAttributesW','GetFileAttributesA',
    'GetFileAttributesExW','GetFileAttributesExA','CreateDirectoryW','CreateDirectoryA','DeleteFileW',
    'DeleteFileA','FindFirstFileW','FindFirstFileA','FindNextFileW','FindNextFileA','FindClose',
    'MoveFileExW','MoveFileExA');
  RegistryNames: array[0..18] of string = ('RegOpenKeyExW','RegOpenKeyExA','RegCreateKeyExW','RegCreateKeyExA',
    'RegQueryValueExW','RegQueryValueExA','RegSetValueExW','RegSetValueExA','RegEnumKeyExW',
    'RegEnumKeyExA','RegEnumValueW','RegEnumValueA','RegDeleteValueW','RegDeleteValueA',
    'RegDeleteKeyW','RegDeleteKeyA','RegQueryInfoKeyW','RegQueryInfoKeyA','RegCloseKey');
  // the functions that wsock32.dll (the old WinSock 1 library) exports under the same name and with the same signature
  Wsock32Names: array[0..1] of string = ('gethostbyname','connect');
  WinSockNames: array[0..4] of string = ('getaddrinfo','GetAddrInfoW','gethostbyname','connect','WSAConnect');

function ShimApiFamily(const AName: string): string;
var N: string;
begin
  Result := '';
  for N in FileNames do if N = AName then Exit(ShimFamilyFile);
  for N in RegistryNames do if N = AName then Exit(ShimFamilyRegistry);
  for N in WinSockNames do if N = AName then Exit(ShimFamilyWinSock);
  if AName = 'WinHttpConnect' then Exit(ShimFamilyWinHttp);
  if (AName = 'InternetConnectW') or (AName = 'InternetConnectA') then Exit(ShimFamilyWinInet);
end;

function ShimWsock32Name(const AName: string): Boolean;
var N: string;
begin
  Result := False;
  for N in Wsock32Names do
    if AName = N then Exit(True);
end;

end.
