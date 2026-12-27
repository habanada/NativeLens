unit NativeLens.Shim.FileAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimCreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall;
function ShimCreateFileA(lpFileName: PAnsiChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall;
function ShimGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall;
function ShimGetFileAttributesA(lpFileName: PAnsiChar): DWORD; stdcall;
function ShimGetFileAttributesExW(lpFileName: PWideChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
function ShimGetFileAttributesExA(lpFileName: PAnsiChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
function ShimCreateDirectoryW(lpPathName: PWideChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;
function ShimCreateDirectoryA(lpPathName: PAnsiChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.FileOverlay;

function NativeCreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall; external 'kernel32.dll' name 'CreateFileW';
function NativeCreateFileA(lpFileName: PAnsiChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall; external 'kernel32.dll' name 'CreateFileA';
function NativeGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall; external 'kernel32.dll' name 'GetFileAttributesW';
function NativeGetFileAttributesA(lpFileName: PAnsiChar): DWORD; stdcall; external 'kernel32.dll' name 'GetFileAttributesA';
function NativeGetFileAttributesExW(lpFileName: PWideChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall; external 'kernel32.dll' name 'GetFileAttributesExW';
function NativeGetFileAttributesExA(lpFileName: PAnsiChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall; external 'kernel32.dll' name 'GetFileAttributesExA';
function NativeCreateDirectoryW(lpPathName: PWideChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall; external 'kernel32.dll' name 'CreateDirectoryW';
function NativeCreateDirectoryA(lpPathName: PAnsiChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall; external 'kernel32.dll' name 'CreateDirectoryA';
function NativeCopyFileW(lpExistingFileName, lpNewFileName: PWideChar; bFailIfExists: BOOL): BOOL; stdcall; external 'kernel32.dll' name 'CopyFileW';
function NativeDeleteFileW(lpFileName: PWideChar): BOOL; stdcall; external 'kernel32.dll' name 'DeleteFileW';
function RedirectCreateFile(const ADecision: TShimDecision; AOriginalW: PWideChar; AOriginalA: PAnsiChar;
  AIsAnsi: Boolean; AAccess, AShareMode: DWORD; ASecurity: PSecurityAttributes;
  ADisposition, AFlags: DWORD; ATemplate: THandle; out AAction: string): THandle;
const
  WriteMask = GENERIC_WRITE or GENERIC_ALL or FILE_WRITE_DATA or FILE_APPEND_DATA or FILE_WRITE_EA or
    FILE_WRITE_ATTRIBUTES or $00010000 {DELETE} or WRITE_DAC or WRITE_OWNER;
var Err, OriginalError: DWORD; VirtualExists, OriginalExists, WriteIntent, Deleted, VisibleExists: Boolean; Attr: DWORD;
begin
  Result := INVALID_HANDLE_VALUE;
  AAction := 'redirect-failed';
  if (AFlags and (FILE_FLAG_DELETE_ON_CLOSE or FILE_FLAG_OPEN_REPARSE_POINT)) <> 0 then
  begin
    SetLastError(ERROR_NOT_SUPPORTED);
    Exit;
  end;
  WriteIntent := ((AAccess and WriteMask) <> 0) or (ADisposition <> OPEN_EXISTING);
  if not ShimIsDeleted(ADecision, Deleted, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if Deleted and not WriteIntent then
  begin
    AAction := 'tombstoned';
    SetLastError(ERROR_FILE_NOT_FOUND);
    Exit;
  end;
  if WriteIntent and not VisibleParent(ADecision) then
  begin
    SetLastError(ERROR_PATH_NOT_FOUND);
    Exit;
  end;
  if not CheckVirtualTarget(ADecision.VirtualPath, WriteIntent, Err) then
  begin
    if not WriteIntent and not Deleted and (ADecision.Fallback = sfOriginal) then
    begin
      AAction := 'fallback-original';
      if AIsAnsi then Result := NativeCreateFileA(AOriginalA, AAccess, AShareMode, ASecurity, ADisposition, AFlags, ATemplate)
      else Result := NativeCreateFileW(AOriginalW, AAccess, AShareMode, ASecurity, ADisposition, AFlags, ATemplate);
      Exit;
    end;
    SetLastError(Err);
    Exit;
  end;
  if not ProbePath(ADecision.VirtualPath, VirtualExists, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if not ProbePath(ADecision.OriginalPath, OriginalExists, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if Deleted then
  begin
    if VirtualExists and ((ADisposition = CREATE_NEW) or (ADisposition = CREATE_ALWAYS) or (ADisposition = OPEN_ALWAYS)) then
    begin
      if not NativeDeleteFileW(PWideChar(ADecision.VirtualPath)) then Exit;
    end;
    VirtualExists := False;
    OriginalExists := False;
  end;
  VisibleExists := VirtualExists or OriginalExists;
  if not WriteIntent and not VirtualExists then
  begin
    AAction := 'source-read';
    if AIsAnsi then Result := NativeCreateFileA(AOriginalA, AAccess, AShareMode, ASecurity, ADisposition, AFlags, ATemplate)
    else Result := NativeCreateFileW(AOriginalW, AAccess, AShareMode, ASecurity, ADisposition, AFlags, ATemplate);
    Exit;
  end;
  if WriteIntent then
  begin
    if (ADisposition = CREATE_NEW) and VisibleExists then
    begin
      SetLastError(ERROR_FILE_EXISTS);
      Exit;
    end;
    if ((ADisposition = TRUNCATE_EXISTING) or (ADisposition = OPEN_EXISTING)) and not VisibleExists then
    begin
      SetLastError(ERROR_FILE_NOT_FOUND);
      Exit;
    end;
    if not VirtualExists and OriginalExists and
      ((ADisposition = OPEN_EXISTING) or (ADisposition = OPEN_ALWAYS) or (ADisposition = TRUNCATE_EXISTING)) then
    begin
      Attr := NativeGetFileAttributesW(PWideChar(ADecision.OriginalPath));
      if (Attr <> INVALID_FILE_ATTRIBUTES) and ((Attr and FILE_ATTRIBUTE_DIRECTORY) <> 0) then
      begin
        if not NativeCreateDirectoryW(PWideChar(ADecision.VirtualPath), nil) and (GetLastError <> ERROR_ALREADY_EXISTS) then Exit;
      end
      else if not NativeCopyFileW(PWideChar(ADecision.OriginalPath), PWideChar(ADecision.VirtualPath), True) then Exit;
    end;
  end;
  AAction := 'redirected';
  Result := NativeCreateFileW(PWideChar(ADecision.VirtualPath), AAccess, AShareMode, ASecurity, ADisposition, AFlags, ATemplate);
  OriginalError := GetLastError;
  if (Result <> INVALID_HANDLE_VALUE) and Deleted then
  begin
    if not ShimClearDeleted(ADecision, Err) then
    begin
      Winapi.Windows.CloseHandle(Result);
      Result := INVALID_HANDLE_VALUE;
      AAction := 'redirect-failed';
      SetLastError(Err);
      Exit;
    end;
  end;
  if Result = INVALID_HANDLE_VALUE then SetLastError(OriginalError)
  else if VisibleExists and ((ADisposition = CREATE_ALWAYS) or (ADisposition = OPEN_ALWAYS)) then SetLastError(ERROR_ALREADY_EXISTS)
  else if (ADisposition = CREATE_ALWAYS) or (ADisposition = OPEN_ALWAYS) then SetLastError(ERROR_SUCCESS)
  else SetLastError(OriginalError);
end;

function CallCreateFile(AIsAnsi: Boolean; AOriginalW: PWideChar; AOriginalA: PAnsiChar;
  AAccess, AShare: DWORD; ASecurity: PSecurityAttributes; ADisposition, AFlags: DWORD; ATemplate: THandle): THandle;
begin
  if AIsAnsi then Result := NativeCreateFileA(AOriginalA, AAccess, AShare, ASecurity, ADisposition, AFlags, ATemplate)
  else Result := NativeCreateFileW(AOriginalW, AAccess, AShare, ASecurity, ADisposition, AFlags, ATemplate);
end;

function HandleCreateFile(const APath: string; AHasPath, AIsAnsi: Boolean; AOriginalW: PWideChar;
  AOriginalA: PAnsiChar; AAccess, AShare: DWORD; ASecurity: PSecurityAttributes;
  ADisposition, AFlags: DWORD; ATemplate: THandle): THandle;
var D: TShimDecision; Action, Api: string; Err: DWORD;
begin
  if not ShimEnter then Exit(CallCreateFile(AIsAnsi, AOriginalW, AOriginalA, AAccess, AShare, ASecurity, ADisposition, AFlags, ATemplate));
  Result := INVALID_HANDLE_VALUE;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'CreateFileW';
  if AIsAnsi then Api := 'CreateFileA';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if AHasPath then D := ShimDecide(APath);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        Result := CallCreateFile(AIsAnsi, AOriginalW, AOriginalA, AAccess, AShare, ASecurity, ADisposition, AFlags, ATemplate);
      end
      else
      begin
        if D.Rejected then
        begin
          Action := 'rejected-path';
          SetLastError(ERROR_INVALID_NAME);
          Exit;
        end;
        ShimOverlayEnter;
        try Result := RedirectCreateFile(D, AOriginalW, AOriginalA, AIsAnsi, AAccess, AShare, ASecurity, ADisposition, AFlags, ATemplate, Action);
        finally ShimOverlayLeave; end;
      end;
    except
      Result := INVALID_HANDLE_VALUE;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog(Api, Action, D, Result <> INVALID_HANDLE_VALUE, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimCreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall;
var S: string;
begin
  S := '';
  if lpFileName <> nil then S := lpFileName;
  Result := HandleCreateFile(S, lpFileName <> nil, False, lpFileName, nil, dwDesiredAccess, dwShareMode,
    lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
end;

function ShimCreateFileA(lpFileName: PAnsiChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpFileName, S);
  if (lpFileName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(INVALID_HANDLE_VALUE);
  end;
  Result := HandleCreateFile(S, Valid, True, nil, lpFileName, dwDesiredAccess, dwShareMode,
    lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
end;

function ReadPath(const ADecision: TShimDecision; out APath: string; out AError: DWORD;
  out AAction: string): Boolean;
var Exists, Deleted: Boolean;
begin
  APath := ADecision.OriginalPath;
  AAction := 'source-read';
  if not ShimIsDeleted(ADecision, Deleted, AError) then
  begin
    AAction := 'redirect-failed';
    Exit(False);
  end;
  if Deleted then
  begin
    AError := ERROR_FILE_NOT_FOUND;
    AAction := 'tombstoned';
    Exit(False);
  end;
  if not CheckVirtualTarget(ADecision.VirtualPath, False, AError) then
  begin
    Result := ADecision.Fallback = sfOriginal;
    if Result then AAction := 'fallback-original' else AAction := 'redirect-failed';
    Exit;
  end;
  if not ProbePath(ADecision.VirtualPath, Exists, AError) then
  begin
    Result := ADecision.Fallback = sfOriginal;
    if Result then AAction := 'fallback-original' else AAction := 'redirect-failed';
    Exit;
  end;
  if Exists then
  begin
    APath := ADecision.VirtualPath;
    AAction := 'redirected';
  end;
  Result := True;
end;

function HandleAttributes(const APath: string; AHasPath, AIsAnsi: Boolean; AOriginalW: PWideChar;
  AOriginalA: PAnsiChar): DWORD;
var D: TShimDecision; Action, Target, Api: string; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeGetFileAttributesA(AOriginalA)) else Exit(NativeGetFileAttributesW(AOriginalW));
  end;
  Result := INVALID_FILE_ATTRIBUTES;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'GetFileAttributesW';
  if AIsAnsi then Api := 'GetFileAttributesA';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if AHasPath then D := ShimDecide(APath);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        if AIsAnsi then Result := NativeGetFileAttributesA(AOriginalA) else Result := NativeGetFileAttributesW(AOriginalW);
      end
      else
      begin
        if D.Rejected then
        begin
          Action := 'rejected-path';
          SetLastError(ERROR_INVALID_NAME);
          Exit;
        end;
        ShimOverlayEnter;
        try
          if ReadPath(D, Target, Err, Action) then
          begin
            if Action = 'redirected' then Result := NativeGetFileAttributesW(PWideChar(Target))
            else if AIsAnsi then Result := NativeGetFileAttributesA(AOriginalA)
            else Result := NativeGetFileAttributesW(AOriginalW);
          end
          else SetLastError(Err);
        finally ShimOverlayLeave; end;
      end;
    except
      Result := INVALID_FILE_ATTRIBUTES;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog(Api, Action, D, Result <> INVALID_FILE_ATTRIBUTES, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall;
var S: string;
begin
  S := '';
  if lpFileName <> nil then S := lpFileName;
  Result := HandleAttributes(S, lpFileName <> nil, False, lpFileName, nil);
end;

function ShimGetFileAttributesA(lpFileName: PAnsiChar): DWORD; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpFileName, S);
  if (lpFileName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(INVALID_FILE_ATTRIBUTES);
  end;
  Result := HandleAttributes(S, Valid, True, nil, lpFileName);
end;

function HandleAttributesEx(const APath: string; AHasPath, AIsAnsi: Boolean; AOriginalW: PWideChar;
  AOriginalA: PAnsiChar; AInfoLevel: DWORD; AInfo: Pointer): BOOL;
var D: TShimDecision; Action, Target, Api: string; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeGetFileAttributesExA(AOriginalA, AInfoLevel, AInfo))
    else Exit(NativeGetFileAttributesExW(AOriginalW, AInfoLevel, AInfo));
  end;
  Result := False;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'GetFileAttributesExW';
  if AIsAnsi then Api := 'GetFileAttributesExA';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if AHasPath then D := ShimDecide(APath);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        if AIsAnsi then Result := NativeGetFileAttributesExA(AOriginalA, AInfoLevel, AInfo)
        else Result := NativeGetFileAttributesExW(AOriginalW, AInfoLevel, AInfo);
      end
      else
      begin
        if D.Rejected then
        begin
          Action := 'rejected-path';
          SetLastError(ERROR_INVALID_NAME);
          Exit;
        end;
        ShimOverlayEnter;
        try
          if ReadPath(D, Target, Err, Action) then
          begin
            if Action = 'redirected' then Result := NativeGetFileAttributesExW(PWideChar(Target), AInfoLevel, AInfo)
            else if AIsAnsi then Result := NativeGetFileAttributesExA(AOriginalA, AInfoLevel, AInfo)
            else Result := NativeGetFileAttributesExW(AOriginalW, AInfoLevel, AInfo);
          end
          else SetLastError(Err);
        finally ShimOverlayLeave; end;
      end;
    except
      Result := False;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog(Api, Action, D, Result, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimGetFileAttributesExW(lpFileName: PWideChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
var S: string;
begin
  S := '';
  if lpFileName <> nil then S := lpFileName;
  Result := HandleAttributesEx(S, lpFileName <> nil, False, lpFileName, nil, fInfoLevelId, lpFileInformation);
end;

function ShimGetFileAttributesExA(lpFileName: PAnsiChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpFileName, S);
  if (lpFileName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(False);
  end;
  Result := HandleAttributesEx(S, Valid, True, nil, lpFileName, fInfoLevelId, lpFileInformation);
end;

function HandleCreateDirectory(const APath: string; AHasPath, AIsAnsi: Boolean;
  AOriginalW: PWideChar; AOriginalA: PAnsiChar; ASecurity: PSecurityAttributes): BOOL;
var D: TShimDecision; Action, Api: string; Err: DWORD; VirtualExists, OriginalExists: Boolean;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeCreateDirectoryA(AOriginalA, ASecurity)) else Exit(NativeCreateDirectoryW(AOriginalW, ASecurity));
  end;
  Result := False;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'CreateDirectoryW';
  if AIsAnsi then Api := 'CreateDirectoryA';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if AHasPath then D := ShimDecide(APath);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        if AIsAnsi then Result := NativeCreateDirectoryA(AOriginalA, ASecurity)
        else Result := NativeCreateDirectoryW(AOriginalW, ASecurity);
        Exit;
      end;
      Action := 'redirect-failed';
      if D.Rejected then
      begin
        Action := 'rejected-path';
        SetLastError(ERROR_INVALID_NAME);
        Exit;
      end;
      ShimOverlayEnter;
      try
      if not VisibleParent(D) then
      begin
        SetLastError(ERROR_PATH_NOT_FOUND);
        Exit;
      end;
      if not CheckVirtualTarget(D.VirtualPath, True, Err) then
      begin
        SetLastError(Err);
        Exit;
      end;
      if not ProbePath(D.VirtualPath, VirtualExists, Err) or
         not ProbePath(D.OriginalPath, OriginalExists, Err) then
      begin
        SetLastError(Err);
        Exit;
      end;
      if VirtualExists or OriginalExists then
      begin
        SetLastError(ERROR_ALREADY_EXISTS);
        Exit;
      end;
      Action := 'redirected';
      Result := NativeCreateDirectoryW(PWideChar(D.VirtualPath), ASecurity);
      finally ShimOverlayLeave; end;
    except
      Result := False;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog(Api, Action, D, Result, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimCreateDirectoryW(lpPathName: PWideChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;
var S: string;
begin
  S := '';
  if lpPathName <> nil then S := lpPathName;
  Result := HandleCreateDirectory(S, lpPathName <> nil, False, lpPathName, nil, lpSecurityAttributes);
end;

function ShimCreateDirectoryA(lpPathName: PAnsiChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpPathName, S);
  if (lpPathName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(False);
  end;
  Result := HandleCreateDirectory(S, Valid, True, nil, lpPathName, lpSecurityAttributes);
end;

end.
