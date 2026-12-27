unit NativeLens.Shim.DeleteAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimDeleteFileW(lpFileName: PWideChar): BOOL; stdcall;
function ShimDeleteFileA(lpFileName: PAnsiChar): BOOL; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.FileOverlay;

function NativeDeleteFileW(lpFileName: PWideChar): BOOL; stdcall; external 'kernel32.dll' name 'DeleteFileW';
function NativeDeleteFileA(lpFileName: PAnsiChar): BOOL; stdcall; external 'kernel32.dll' name 'DeleteFileA';
function NativeGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall; external 'kernel32.dll' name 'GetFileAttributesW';

function RedirectDelete(const D: TShimDecision; out AAction: string): BOOL;
var Err, OriginalAttr, VirtualAttr: DWORD; Deleted, OriginalExists, VirtualExists, Marked: Boolean;
begin
  Result := False;
  AAction := 'redirect-failed';
  if not ShimIsDeleted(D, Deleted, Err) then
  begin
    SetLastError(Err);
    Exit;
  end;
  if Deleted then
  begin
    AAction := 'tombstoned';
    SetLastError(ERROR_FILE_NOT_FOUND);
    Exit;
  end;
  if not CheckVirtualTarget(D.VirtualPath, False, Err) then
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
  if not VirtualExists and not OriginalExists then
  begin
    if VisibleParent(D) then SetLastError(ERROR_FILE_NOT_FOUND) else SetLastError(ERROR_PATH_NOT_FOUND);
    Exit;
  end;
  OriginalAttr := 0;
  VirtualAttr := 0;
  if OriginalExists then
  begin
    OriginalAttr := NativeGetFileAttributesW(PWideChar(D.OriginalPath));
    if OriginalAttr = INVALID_FILE_ATTRIBUTES then Exit;
  end;
  if VirtualExists then
  begin
    VirtualAttr := NativeGetFileAttributesW(PWideChar(D.VirtualPath));
    if VirtualAttr = INVALID_FILE_ATTRIBUTES then Exit;
  end;
  if (VirtualExists and ((VirtualAttr and (FILE_ATTRIBUTE_DIRECTORY or FILE_ATTRIBUTE_REPARSE_POINT or FILE_ATTRIBUTE_READONLY)) <> 0)) or
     (not VirtualExists and OriginalExists and ((OriginalAttr and (FILE_ATTRIBUTE_DIRECTORY or FILE_ATTRIBUTE_REPARSE_POINT or FILE_ATTRIBUTE_READONLY)) <> 0)) then
  begin
    SetLastError(ERROR_ACCESS_DENIED);
    Exit;
  end;
  Marked := False;
  if OriginalExists then
  begin
    if not ShimMarkDeleted(D, Err) then
    begin
      SetLastError(Err);
      Exit;
    end;
    Marked := True;
  end;
  if VirtualExists and not NativeDeleteFileW(PWideChar(D.VirtualPath)) then
  begin
    Err := GetLastError;
    if Marked then ShimClearDeleted(D, OriginalAttr);
    SetLastError(Err);
    Exit;
  end;
  AAction := 'deleted-overlay';
  Result := True;
  SetLastError(ERROR_SUCCESS);
end;

function HandleDeleteFile(const APath: string; AHasPath, AIsAnsi: Boolean;
  AOriginalW: PWideChar; AOriginalA: PAnsiChar): BOOL;
var D: TShimDecision; Action, Api: string; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeDeleteFileA(AOriginalA)) else Exit(NativeDeleteFileW(AOriginalW));
  end;
  Result := False;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'DeleteFileW';
  if AIsAnsi then Api := 'DeleteFileA';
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
        if AIsAnsi then Result := NativeDeleteFileA(AOriginalA) else Result := NativeDeleteFileW(AOriginalW);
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
        try Result := RedirectDelete(D, Action);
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

function ShimDeleteFileW(lpFileName: PWideChar): BOOL; stdcall;
var S: string;
begin
  S := '';
  if lpFileName <> nil then S := lpFileName;
  Result := HandleDeleteFile(S, lpFileName <> nil, False, lpFileName, nil);
end;

function ShimDeleteFileA(lpFileName: PAnsiChar): BOOL; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpFileName, S);
  if (lpFileName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(False);
  end;
  Result := HandleDeleteFile(S, Valid, True, nil, lpFileName);
end;

end.
