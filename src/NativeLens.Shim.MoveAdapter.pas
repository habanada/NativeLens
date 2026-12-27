unit NativeLens.Shim.MoveAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimMoveFileExW(lpExistingFileName, lpNewFileName: PWideChar; dwFlags: DWORD): BOOL; stdcall;
function ShimMoveFileExA(lpExistingFileName, lpNewFileName: PAnsiChar; dwFlags: DWORD): BOOL; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.FileOverlay;

function NativeMoveFileExW(lpExistingFileName, lpNewFileName: PWideChar; dwFlags: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'MoveFileExW';
function NativeMoveFileExA(lpExistingFileName, lpNewFileName: PAnsiChar; dwFlags: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'MoveFileExA';
function NativeCopyFileW(lpExistingFileName, lpNewFileName: PWideChar; bFailIfExists: BOOL): BOOL; stdcall; external 'kernel32.dll' name 'CopyFileW';
function NativeDeleteFileW(lpFileName: PWideChar): BOOL; stdcall; external 'kernel32.dll' name 'DeleteFileW';
function NativeGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall; external 'kernel32.dll' name 'GetFileAttributesW';

function VisibleAttributes(const APath: string; AExists: Boolean; out AError: DWORD): Boolean;
var Attr: DWORD;
begin
  Result := True;
  if not AExists then Exit;
  Attr := NativeGetFileAttributesW(PWideChar(APath));
  if Attr = INVALID_FILE_ATTRIBUTES then
  begin
    AError := GetLastError;
    Exit(False);
  end;
  if (Attr and (FILE_ATTRIBUTE_DIRECTORY or FILE_ATTRIBUTE_REPARSE_POINT)) <> 0 then
  begin
    AError := ERROR_NOT_SUPPORTED;
    Exit(False);
  end;
end;

function RedirectMove(const ASource, ADestination: TShimDecision; AFlags: DWORD; out AAction: string): BOOL;
const
  SupportedFlags = MOVEFILE_REPLACE_EXISTING or MOVEFILE_COPY_ALLOWED or MOVEFILE_WRITE_THROUGH;
var Err, UndoError, Attr: DWORD; SourceDeleted, DestDeleted, SourceOriginalExists, SourceVirtualExists,
    DestOriginalExists, DestVirtualExists, SourceMarked, DestVisible, Moved: Boolean;
begin
  Result := False;
  AAction := 'redirect-failed';
  if (AFlags and not DWORD(SupportedFlags)) <> 0 then
  begin
    AAction := 'unsupported-flags';
    SetLastError(ERROR_NOT_SUPPORTED);
    Exit;
  end;
  if SameText(ASource.OriginalPath, ADestination.OriginalPath) then
  begin
    AAction := 'unsupported-same-path';
    SetLastError(ERROR_NOT_SUPPORTED);
    Exit;
  end;
  if not ShimIsDeleted(ASource, SourceDeleted, Err) or
     not ShimIsDeleted(ADestination, DestDeleted, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if SourceDeleted then
  begin
    AAction := 'tombstoned-source';
    SetLastError(ERROR_FILE_NOT_FOUND);
    Exit;
  end;
  if not CheckVirtualTarget(ASource.VirtualPath, False, Err) or
     not ProbePath(ASource.VirtualPath, SourceVirtualExists, Err) or
     not ProbePath(ASource.OriginalPath, SourceOriginalExists, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if not SourceVirtualExists and not SourceOriginalExists then
  begin
    if VisibleParent(ASource) then SetLastError(ERROR_FILE_NOT_FOUND)
    else SetLastError(ERROR_PATH_NOT_FOUND);
    Exit;
  end;
  if not VisibleAttributes(ASource.VirtualPath, SourceVirtualExists, Err) or
     not VisibleAttributes(ASource.OriginalPath, SourceOriginalExists, Err) then
  begin
    AAction := 'unsupported-source-type';
    SetLastError(Err);
    Exit;
  end;
  if not VisibleParent(ADestination) then
  begin
    SetLastError(ERROR_PATH_NOT_FOUND);
    Exit;
  end;
  if not CheckVirtualTarget(ADestination.VirtualPath, False, Err) or
     not ProbePath(ADestination.VirtualPath, DestVirtualExists, Err) or
     not ProbePath(ADestination.OriginalPath, DestOriginalExists, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if not VisibleAttributes(ADestination.VirtualPath, DestVirtualExists, Err) or
     not VisibleAttributes(ADestination.OriginalPath, DestOriginalExists, Err) then
  begin
    AAction := 'unsupported-destination-type';
    SetLastError(Err);
    Exit;
  end;
  if DestDeleted and DestVirtualExists then
  begin
    AAction := 'inconsistent-destination';
    SetLastError(ERROR_INVALID_DATA);
    Exit;
  end;
  DestVisible := not DestDeleted and (DestVirtualExists or DestOriginalExists);
  if DestVisible then
  begin
    if (AFlags and MOVEFILE_REPLACE_EXISTING) <> 0 then
    begin
      AAction := 'unsupported-replacement';
      SetLastError(ERROR_NOT_SUPPORTED);
    end
    else SetLastError(ERROR_ALREADY_EXISTS);
    Exit;
  end;
  if not SourceVirtualExists and ((AFlags and MOVEFILE_WRITE_THROUGH) <> 0) then
  begin
    AAction := 'unsupported-write-through';
    SetLastError(ERROR_NOT_SUPPORTED);
    Exit;
  end;
  if not CheckVirtualTarget(ADestination.VirtualPath, True, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  SourceMarked := False;
  if SourceOriginalExists then
  begin
    if not ShimMarkDeleted(ASource, Err) then
    begin
      SetLastError(Err);
      Exit;
    end;
    SourceMarked := True;
  end;
  if SourceVirtualExists then
  begin
    Moved := NativeMoveFileExW(PWideChar(ASource.VirtualPath), PWideChar(ADestination.VirtualPath), AFlags);
    AAction := 'redirected-move';
  end
  else
  begin
    Moved := NativeCopyFileW(PWideChar(ASource.OriginalPath), PWideChar(ADestination.VirtualPath), True);
    AAction := 'redirected-copy-on-move';
  end;
  if not Moved then
  begin
    Err := GetLastError;
    AAction := 'redirect-failed';
    if not SourceVirtualExists and (Err <> ERROR_FILE_EXISTS) and (Err <> ERROR_ALREADY_EXISTS) then
    begin
      Attr := NativeGetFileAttributesW(PWideChar(ADestination.VirtualPath));
      if (Attr <> INVALID_FILE_ATTRIBUTES) and not NativeDeleteFileW(PWideChar(ADestination.VirtualPath)) then
      begin
        AAction := 'rollback-failed';
        Err := ERROR_GEN_FAILURE;
      end;
    end;
    if SourceMarked and not ShimClearDeleted(ASource, UndoError) then
    begin
      AAction := 'rollback-failed';
      Err := ERROR_GEN_FAILURE;
    end;
    SetLastError(Err);
    Exit;
  end;
  if DestDeleted and not ShimClearDeleted(ADestination, Err) then
  begin
    AAction := 'redirect-failed';
    if SourceVirtualExists then
      Moved := NativeMoveFileExW(PWideChar(ADestination.VirtualPath), PWideChar(ASource.VirtualPath), 0)
    else
      Moved := NativeDeleteFileW(PWideChar(ADestination.VirtualPath));
    if not Moved then
    begin
      AAction := 'rollback-failed';
      Err := ERROR_GEN_FAILURE;
    end;
    if SourceMarked and not ShimClearDeleted(ASource, UndoError) then
    begin
      AAction := 'rollback-failed';
      Err := ERROR_GEN_FAILURE;
    end;
    SetLastError(Err);
    Exit;
  end;
  Result := True;
  SetLastError(ERROR_SUCCESS);
end;

function HandleMove(const ASourcePath, ADestinationPath: string; ASourceValid, ADestinationValid, AIsAnsi: Boolean;
  ASourceW, ADestinationW: PWideChar; ASourceA, ADestinationA: PAnsiChar; AFlags: DWORD): BOOL;
var Source, Destination, Logged: TShimDecision; Action, Api: string; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeMoveFileExA(ASourceA, ADestinationA, AFlags))
    else Exit(NativeMoveFileExW(ASourceW, ADestinationW, AFlags));
  end;
  Result := False;
  Source := Default(TShimDecision);
  Destination := Default(TShimDecision);
  Logged := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'MoveFileExW';
  if AIsAnsi then Api := 'MoveFileExA';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if ASourceValid then Source := ShimDecide(ASourcePath);
      if ADestinationValid then Destination := ShimDecide(ADestinationPath);
      Logged := Source;
      if not Source.Matched then Logged := Destination;
      if Source.Rejected or Destination.Rejected then
      begin
        Action := 'rejected-path';
        SetLastError(ERROR_INVALID_NAME);
        Exit;
      end;
      if (Source.Mode = smRedirect) or (Destination.Mode = smRedirect) then
      begin
        if not (Source.Matched and Destination.Matched) or (Source.Mode <> smRedirect) or
           (Destination.Mode <> smRedirect) or not SameText(Source.Id, Destination.Id) or
           not SameText(Source.TargetRoot, Destination.TargetRoot) then
        begin
          Action := 'unsupported-cross-rule';
          SetLastError(ERROR_NOT_SUPPORTED);
          Exit;
        end;
        if not ADestinationValid then
        begin
          Action := 'unsupported-null-destination';
          SetLastError(ERROR_NOT_SUPPORTED);
          Exit;
        end;
        ShimOverlayEnter;
        try Result := RedirectMove(Source, Destination, AFlags, Action);
        finally ShimOverlayLeave; end;
      end
      else
      begin
        if (Source.Mode = smObserve) or (Destination.Mode = smObserve) then Action := 'observed';
        if AIsAnsi then Result := NativeMoveFileExA(ASourceA, ADestinationA, AFlags)
        else Result := NativeMoveFileExW(ASourceW, ADestinationW, AFlags);
      end;
    except
      Result := False;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog(Api, Action, Logged, Result, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimMoveFileExW(lpExistingFileName, lpNewFileName: PWideChar; dwFlags: DWORD): BOOL; stdcall;
var SourcePath, DestPath: string;
begin
  SourcePath := '';
  DestPath := '';
  if lpExistingFileName <> nil then SourcePath := lpExistingFileName;
  if lpNewFileName <> nil then DestPath := lpNewFileName;
  Result := HandleMove(SourcePath, DestPath, lpExistingFileName <> nil, lpNewFileName <> nil, False,
    lpExistingFileName, lpNewFileName, nil, nil, dwFlags);
end;

function ShimMoveFileExA(lpExistingFileName, lpNewFileName: PAnsiChar; dwFlags: DWORD): BOOL; stdcall;
var SourcePath, DestPath: string; SourceValid, DestValid: Boolean;
begin
  SourceValid := ToUnicode(lpExistingFileName, SourcePath);
  DestValid := ToUnicode(lpNewFileName, DestPath);
  if ((lpExistingFileName <> nil) and not SourceValid) or
     ((lpNewFileName <> nil) and not DestValid) then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(False);
  end;
  Result := HandleMove(SourcePath, DestPath, SourceValid, DestValid, True,
    nil, nil, lpExistingFileName, lpNewFileName, dwFlags);
end;

end.
