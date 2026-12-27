program DelphiProbe;

{$APPTYPE CONSOLE}

{$R 'ProbeManifest.res' 'ProbeManifest.rc'}

// Harmless probe built with the Delphi RTL (Win32 and Win64). The first argument selects the check:
//   file <folder>   creates <folder>, writes <folder>\settings.ini and reads it back
//   dynfile <folder> the same, with the file functions fetched through GetProcAddress at run time
//   delayfile <folder> the same, with the file functions imported as delay-load imports
//   registry        creates HKLM\Software\NativeLensShimE2E, writes a DWORD and reads it back
//   net             connects to 127.0.0.1:45677 (nothing listens) with a listener on 127.0.0.1:45678
// Exit code 10 is a refused call, 0 with the line OK a successful check.

uses
  Winapi.Windows, Winapi.Winsock2, System.SysUtils;

function DelayedCreateFileW(AName: PWideChar; AAccess, AShare: DWORD; ASecurity: PSecurityAttributes;
  ADisposition, AFlags: DWORD; ATemplate: THandle): THandle; stdcall; external kernel32 name 'CreateFileW' delayed;
function DelayedCreateDirectoryW(APath: PWideChar; ASecurity: PSecurityAttributes): BOOL; stdcall;
  external kernel32 name 'CreateDirectoryW' delayed;
function DelayedGetFileAttributesW(AName: PWideChar): DWORD; stdcall; external kernel32 name 'GetFileAttributesW' delayed;

type
  TCreateFileW = function(AName: PWideChar; AAccess, AShare: DWORD; ASecurity: PSecurityAttributes; ADisposition, AFlags: DWORD;
    ATemplate: THandle): THandle; stdcall;
  TCreateDirectoryW = function(APath: PWideChar; ASecurity: PSecurityAttributes): BOOL; stdcall;
  TGetFileAttributesW = function(AName: PWideChar): DWORD; stdcall;

function CheckFile(const ADir: string; ADynamic: Boolean; ADelayed: Boolean = False): Integer;
var
  Path: string;
  H: THandle;
  Written, ReadCount: DWORD;
  Buf: array[0..63] of AnsiChar;
  Text: AnsiString;
  Kernel: HMODULE;
  FCreateFile: TCreateFileW;
  FCreateDirectory: TCreateDirectoryW;
  FGetAttributes: TGetFileAttributesW;
begin
  Text := 'hello from FileProbe';
  Path := ADir + '\settings.ini';
  if ADynamic then
  begin
    Kernel := GetModuleHandle('kernel32.dll');
    FCreateFile := GetProcAddress(Kernel, 'CreateFileW');
    FCreateDirectory := GetProcAddress(Kernel, 'CreateDirectoryW');
    FGetAttributes := GetProcAddress(Kernel, 'GetFileAttributesW');
  end
  else if ADelayed then
  begin
    FCreateFile := DelayedCreateFileW;
    FCreateDirectory := DelayedCreateDirectoryW;
    FGetAttributes := DelayedGetFileAttributesW;
  end
  else
  begin
    FCreateFile := CreateFileW;
    FCreateDirectory := CreateDirectoryW;
    FGetAttributes := GetFileAttributesW;
  end;
  Writeln('attributes before=', FGetAttributes(PWideChar(Path)));
  if not FCreateDirectory(PWideChar(ADir), nil) then Writeln('create directory: error=', GetLastError)
  else Writeln('create directory: ok');
  H := FCreateFile(PWideChar(Path), GENERIC_READ or GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if H = INVALID_HANDLE_VALUE then begin Writeln('create failed, error=', GetLastError); Exit(10); end;
  WriteFile(H, Text[1], Length(Text), Written, nil);
  CloseHandle(H);
  H := FCreateFile(PWideChar(Path), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if H = INVALID_HANDLE_VALUE then begin Writeln('reopen failed, error=', GetLastError); Exit(11); end;
  FillChar(Buf, SizeOf(Buf), 0);
  ReadFile(H, Buf, SizeOf(Buf) - 1, ReadCount, nil);
  CloseHandle(H);
  Writeln('read=', string(AnsiString(PAnsiChar(@Buf[0]))));
  if string(AnsiString(PAnsiChar(@Buf[0]))) <> string(Text) then Exit(12);
  Writeln('OK');
  Result := 0;
end;

function CheckRegistry: Integer;
var
  Key: HKEY;
  Disp, Data, Size, Kind: DWORD;
  Rc: LongInt;
begin
  Rc := RegCreateKeyExW(HKEY_LOCAL_MACHINE, 'Software\NativeLensShimE2E', 0, nil, 0, KEY_ALL_ACCESS, nil, Key, @Disp);
  Writeln('create=', Rc);
  if Rc <> 0 then Exit(10);
  Data := 4711;
  Rc := RegSetValueExW(Key, 'Answer', 0, REG_DWORD, @Data, SizeOf(Data));
  Writeln('set=', Rc);
  if Rc <> 0 then Exit(11);
  Data := 0; Size := SizeOf(Data); Kind := 0;
  Rc := RegQueryValueExW(Key, 'Answer', nil, @Kind, @Data, @Size);
  Writeln('query=', Rc, ' value=', Data);
  RegCloseKey(Key);
  if (Rc <> 0) or (Data <> 4711) then Exit(12);
  Writeln('OK');
  Result := 0;
end;

function Loopback(APort: Word): TSockAddrIn;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.sin_family := AF_INET;
  Result.sin_port := htons(APort);
  Result.sin_addr.S_addr := htonl(INADDR_LOOPBACK);
end;

function CheckNet: Integer;
var
  Data: TWSAData;
  Listener, Client, Peer: TSocket;
  A: TSockAddrIn;
begin
  if WSAStartup(MakeWord(2, 2), Data) <> 0 then Exit(4);
  Listener := socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  A := Loopback(45678);
  if (Listener = INVALID_SOCKET) or (bind(Listener, TSockAddr(A), SizeOf(A)) <> 0) or (listen(Listener, 1) <> 0) then
  begin Writeln('listener failed ', WSAGetLastError); Exit(5); end;
  Client := socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  A := Loopback(45677);
  if connect(Client, TSockAddr(A), SizeOf(A)) <> 0 then
  begin Writeln('connect to source port 45677 failed, error=', WSAGetLastError); Exit(10); end;
  Writeln('connect to source port 45677 succeeded');
  Peer := accept(Listener, nil, nil);
  if Peer = INVALID_SOCKET then begin Writeln('accept failed, error=', WSAGetLastError); Exit(11); end;
  Writeln('listener on port 45678 accepted the connection');
  closesocket(Peer); closesocket(Client); closesocket(Listener);
  WSACleanup;
  Writeln('OK');
  Result := 0;
end;

begin
  if ParamCount < 1 then Halt(2);
  if SameText(ParamStr(1), 'file') and (ParamCount >= 2) then Halt(CheckFile(ParamStr(2), False))
  else if SameText(ParamStr(1), 'dynfile') and (ParamCount >= 2) then Halt(CheckFile(ParamStr(2), True))
  else if SameText(ParamStr(1), 'delayfile') and (ParamCount >= 2) then Halt(CheckFile(ParamStr(2), False, True))
  else if SameText(ParamStr(1), 'registry') then Halt(CheckRegistry)
  else if SameText(ParamStr(1), 'net') then Halt(CheckNet)
  else Halt(2);
end.
