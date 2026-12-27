unit NativeLens.Shim.Runtime;

{$B-}

interface

uses Winapi.Windows, NativeLens.Shim.Rules;

function ShimEnter: Boolean;
procedure ShimLeave;
procedure ShimOverlayEnter;
procedure ShimOverlayLeave;
function ShimReady: Boolean;
function ShimAbiVersion: DWORD; stdcall;
function ShimDecide(const APath: string): TShimDecision;
function ShimDecideRegistry(const APath: string; AView: DWORD): TShimDecision;
function ShimDecideNetwork(const AProtocol, AHost: string; APort: Word): TShimNetworkDecision;
function ShimRegistryMayDescend(const APath: string): Boolean;
procedure ShimLog(const AApi, AAction: string; const ADecision: TShimDecision; ASuccess: Boolean; AError: DWORD);

implementation

uses System.SysUtils, System.Classes, System.IOUtils, System.JSON, System.SyncObjs;

const
  MaxLogBytes = 4 * 1024 * 1024;
  MaxEventBytes = 4096;
  MaxLogFiles = 64;
  MaxLogAgeDays = 14;

var
  Rules: TShimRules;
  InitState: Integer = 0;
  ConfigError: DWORD = ERROR_INVALID_DATA;
  LogLock: Pointer = nil;
  OverlayLock: Pointer = nil;

threadvar
  EnterDepth: Integer;

procedure AcquireLogLock(var ALock: Pointer); stdcall; external 'kernel32.dll' name 'AcquireSRWLockExclusive';
procedure ReleaseLogLock(var ALock: Pointer); stdcall; external 'kernel32.dll' name 'ReleaseSRWLockExclusive';
function LogCreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall; external 'kernel32.dll' name 'CreateFileW';
function LogGetFileSizeEx(hFile: THandle; var lpFileSize: Int64): BOOL; stdcall; external 'kernel32.dll' name 'GetFileSizeEx';
function LogWriteFile(hFile: THandle; const lpBuffer; nNumberOfBytesToWrite: DWORD;
  var lpNumberOfBytesWritten: DWORD; lpOverlapped: Pointer): BOOL; stdcall; external 'kernel32.dll' name 'WriteFile';
function LogCloseHandle(hObject: THandle): BOOL; stdcall; external 'kernel32.dll' name 'CloseHandle';

function ShimEnter: Boolean;
begin
  Result := EnterDepth = 0;
  if Result then Inc(EnterDepth);
end;

procedure ShimLeave;
begin
  if EnterDepth > 0 then Dec(EnterDepth);
end;

procedure ShimOverlayEnter;
begin
  AcquireLogLock(OverlayLock);
end;

procedure ShimOverlayLeave;
var Err: DWORD;
begin
  Err := GetLastError;
  ReleaseLogLock(OverlayLock);
  SetLastError(Err);
end;

procedure ShimPruneLogs;
var Folder, Oldest: string; Files: TArray<string>; I, Remaining: Integer; OldestTime, Current: TDateTime;
begin
  try
    Folder := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'),'NativeLens\Shims\Logs');
    if not TDirectory.Exists(Folder) then Exit;
    Files := TDirectory.GetFiles(Folder,'ShimRuntime-*.jsonl');
    Remaining := Length(Files);
    for I := 0 to High(Files) do
      try
        if TFile.GetLastWriteTime(Files[I]) < Now - MaxLogAgeDays then
        begin
          TFile.Delete(Files[I]);
          Files[I] := '';
          Dec(Remaining);
        end;
      except end;
    while Remaining > MaxLogFiles do
    begin
      Oldest := '';
      OldestTime := 1.0E10;
      for I := 0 to High(Files) do
        if Files[I] <> '' then
        begin
          try
            Current := TFile.GetLastWriteTime(Files[I]);
            if Current < OldestTime then begin OldestTime := Current; Oldest := Files[I]; end;
          except end;
        end;
      if Oldest = '' then Break;
      try
        TFile.Delete(Oldest);
        for I := 0 to High(Files) do
          if Files[I] = Oldest then begin Files[I] := ''; Break; end;
        Dec(Remaining);
      except Break; end;
    end;
  except end;
end;

function ShimReady: Boolean;
var ConfigPath: string; Buffer: array[0..32767] of WideChar; N: DWORD; Started: UInt64;
begin
  if TInterlocked.CompareExchange(InitState, 2, 2) <> 2 then
  begin
    if TInterlocked.CompareExchange(InitState, 1, 0) = 0 then
    begin
      try
        N := GetModuleFileNameW(HInstance, PWideChar(@Buffer[0]), Length(Buffer));
        if (N = 0) or (N >= DWORD(Length(Buffer))) then raise EArgumentException.Create('Shim module path is unavailable');
        ConfigPath := TPath.Combine(ExtractFilePath(string(PWideChar(@Buffer[0]))), 'NativeLensShim.json');
        if not TFile.Exists(ConfigPath) then
          ConfigPath := TPath.Combine(ExtractFilePath(string(PWideChar(@Buffer[0]))), 'NativeLensShimFile.json');
        Rules := TShimRules.Create;
        Rules.Load(ConfigPath);
        ConfigError := ERROR_SUCCESS;
        ShimPruneLogs;
      except
        FreeAndNil(Rules);
        ConfigError := ERROR_INVALID_DATA;
      end;
      TInterlocked.Exchange(InitState, 2);
    end
    else
    begin
      Started := GetTickCount64;
      while TInterlocked.CompareExchange(InitState, 2, 2) <> 2 do
      begin
        if GetTickCount64 - Started > 5000 then Exit(False);
        Sleep(1);
      end;
    end;
  end;
  Result := ConfigError = ERROR_SUCCESS;
end;

function ShimAbiVersion: DWORD; stdcall;
begin
  Result := $00040001;
end;

function ShimDecide(const APath: string): TShimDecision;
begin
  Result := Default(TShimDecision);
  if Rules <> nil then Result := Rules.Decide(APath);
end;

function ShimDecideRegistry(const APath: string; AView: DWORD): TShimDecision;
begin
  Result := Default(TShimDecision);
  if Rules <> nil then Result := Rules.DecideRegistry(APath, AView);
end;

function ShimDecideNetwork(const AProtocol, AHost: string; APort: Word): TShimNetworkDecision;
begin
  Result := Default(TShimNetworkDecision);
  if Rules <> nil then Result := Rules.DecideNetwork(AProtocol, AHost, APort);
end;

function ShimRegistryMayDescend(const APath: string): Boolean;
begin
  Result := (Rules <> nil) and Rules.RegistryMayDescend(APath);
end;

function ModeName(AMode: TShimMode): string;
begin
  case AMode of
    smObserve: Result := 'observe';
    smRedirect: Result := 'redirect';
  else Result := 'disabled';
  end;
end;

procedure ShimLog(const AApi, AAction: string; const ADecision: TShimDecision; ASuccess: Boolean; AError: DWORD);
var O: TJSONObject; Bytes: TBytes; Dir, FileName: string; H: THandle; Size: Int64; Written: DWORD; SavedError: DWORD;
begin
  SavedError := GetLastError;
  try
    try
      if not ADecision.Matched then Exit;
    O := TJSONObject.Create;
    try
      O.AddPair('schema', 'nativelens.shim.event/2');
      O.AddPair('time', FormatDateTime('yyyy-mm-dd"T"hh:nn:ss.zzz', Now));
      O.AddPair('timeBasis','local');
      O.AddPair('scope','import-shim-only');
      O.AddPair('pid', TJSONNumber.Create(Int64(GetCurrentProcessId)));
      O.AddPair('thread', TJSONNumber.Create(Int64(GetCurrentThreadId)));
      O.AddPair('api', AApi);
      O.AddPair('rule', ADecision.Id);
      O.AddPair('mode', ModeName(ADecision.Mode));
      O.AddPair('action', AAction);
      O.AddPair('success', TJSONBool.Create(ASuccess));
      O.AddPair('lastError', TJSONNumber.Create(Int64(AError)));
      if ADecision.Rejected then O.AddPair('warning','unsafe-rule-path')
      else if not ASuccess then O.AddPair('warning','api-call-failed');
      if (Rules <> nil) and Rules.LogPaths then
      begin
        O.AddPair('source', ADecision.OriginalPath);
        O.AddPair('target', ADecision.VirtualPath);
      end;
      Bytes := TEncoding.UTF8.GetBytes(O.ToJSON + #10);
      if Length(Bytes) > MaxEventBytes then Exit;
    finally O.Free; end;
    Dir := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'), 'NativeLens\Shims\Logs');
    if not ForceDirectories(Dir) then Exit;
    FileName := TPath.Combine(Dir, 'ShimRuntime-' + IntToStr(GetCurrentProcessId) + '.jsonl');
    AcquireLogLock(LogLock);
    try
      H := LogCreateFileW(PWideChar(FileName), FILE_APPEND_DATA or FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, nil, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
      if H = INVALID_HANDLE_VALUE then Exit;
      try
        if not LogGetFileSizeEx(H, Size) or (Size > MaxLogBytes - Length(Bytes)) then Exit;
        LogWriteFile(H, Bytes[0], DWORD(Length(Bytes)), Written, nil);
      finally LogCloseHandle(H); end;
    finally ReleaseLogLock(LogLock); end;
    except
    end;
  finally SetLastError(SavedError); end;
end;

initialization
  // nothing to set up; the rule engine is loaded on first use
finalization
  FreeAndNil(Rules);

end.
