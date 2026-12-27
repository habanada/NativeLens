unit NativeLens.Shim.FileOverlay;

{$B-}

interface

uses Winapi.Windows, NativeLens.Shim.Rules;

function ToUnicode(APath: PAnsiChar; out AText: string): Boolean;
function ProbePath(const APath: string; out AExists: Boolean; out AError: DWORD): Boolean;
function CheckVirtualTarget(const APath: string; ACreateParents: Boolean; out AError: DWORD): Boolean;
function VisibleParent(const ADecision: TShimDecision): Boolean;
function ShimIsDeleted(const ADecision: TShimDecision; out ADeleted: Boolean; out AError: DWORD): Boolean;
function ShimMarkDeleted(const ADecision: TShimDecision; out AError: DWORD): Boolean;
function ShimClearDeleted(const ADecision: TShimDecision; out AError: DWORD): Boolean;

implementation

uses System.SysUtils, System.Hash;

function NativeGetFileAttributesW(lpFileName: PWideChar): DWORD; stdcall; external 'kernel32.dll' name 'GetFileAttributesW';
function NativeCreateDirectoryW(lpPathName: PWideChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall; external 'kernel32.dll' name 'CreateDirectoryW';
function NativeCreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
  lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle; stdcall; external 'kernel32.dll' name 'CreateFileW';
function NativeDeleteFileW(lpFileName: PWideChar): BOOL; stdcall; external 'kernel32.dll' name 'DeleteFileW';
function NativeCloseHandle(hObject: THandle): BOOL; stdcall; external 'kernel32.dll' name 'CloseHandle';
function NativeAreFileApisANSI: BOOL; stdcall; external 'kernel32.dll' name 'AreFileApisANSI';

function ToUnicode(APath: PAnsiChar; out AText: string): Boolean;
var N, Page: Integer;
begin
  AText := '';
  Result := False;
  if APath = nil then Exit;
  Page := CP_OEMCP;
  if NativeAreFileApisANSI then Page := CP_ACP;
  N := MultiByteToWideChar(Page, 0, APath, -1, nil, 0);
  if (N <= 0) or (N > 32767) then Exit;
  SetLength(AText, N);
  if MultiByteToWideChar(Page, 0, APath, -1, PWideChar(AText), N) <> N then Exit;
  SetLength(AText, N - 1);
  Result := True;
end;

function ProbePath(const APath: string; out AExists: Boolean; out AError: DWORD): Boolean;
var Attr: DWORD;
begin
  Attr := NativeGetFileAttributesW(PWideChar(APath));
  AError := GetLastError;
  AExists := Attr <> INVALID_FILE_ATTRIBUTES;
  Result := AExists or (AError = ERROR_FILE_NOT_FOUND) or (AError = ERROR_PATH_NOT_FOUND);
end;

function CheckDirectory(const APath: string; ACreate: Boolean; out AError: DWORD): Boolean;
var Attr: DWORD;
begin
  Attr := NativeGetFileAttributesW(PWideChar(APath));
  if Attr = INVALID_FILE_ATTRIBUTES then
  begin
    AError := GetLastError;
    if not ACreate and ((AError = ERROR_FILE_NOT_FOUND) or (AError = ERROR_PATH_NOT_FOUND)) then Exit(True);
    if not ACreate or ((AError <> ERROR_FILE_NOT_FOUND) and (AError <> ERROR_PATH_NOT_FOUND)) then Exit(False);
    if not NativeCreateDirectoryW(PWideChar(APath), nil) and (GetLastError <> ERROR_ALREADY_EXISTS) then
    begin
      AError := GetLastError;
      Exit(False);
    end;
    Attr := NativeGetFileAttributesW(PWideChar(APath));
    if Attr = INVALID_FILE_ATTRIBUTES then
    begin
      AError := GetLastError;
      Exit(False);
    end;
  end;
  Result := ((Attr and FILE_ATTRIBUTE_DIRECTORY) <> 0) and ((Attr and FILE_ATTRIBUTE_REPARSE_POINT) = 0);
  if not Result then AError := ERROR_ACCESS_DENIED;
end;

function CheckVirtualTarget(const APath: string; ACreateParents: Boolean; out AError: DWORD): Boolean;
var I: Integer; Attr: DWORD;
begin
  Result := False;
  AError := ERROR_ACCESS_DENIED;
  if (Length(APath) < 3) or (APath[2] <> ':') or (APath[3] <> '\') then Exit;
  if not CheckDirectory(Copy(APath, 1, 3), False, AError) then Exit;
  for I := 4 to Length(APath) do
    if APath[I] = '\' then
      if not CheckDirectory(Copy(APath, 1, I - 1), ACreateParents, AError) then Exit;
  Attr := NativeGetFileAttributesW(PWideChar(APath));
  if Attr = INVALID_FILE_ATTRIBUTES then
  begin
    AError := GetLastError;
    if (AError <> ERROR_FILE_NOT_FOUND) and (AError <> ERROR_PATH_NOT_FOUND) then Exit;
  end
  else if (Attr and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
  begin
    AError := ERROR_ACCESS_DENIED;
    Exit;
  end;
  AError := ERROR_SUCCESS;
  Result := True;
end;

function VisibleParent(const ADecision: TShimDecision): Boolean;
var Attr: DWORD;
begin
  Attr := NativeGetFileAttributesW(PWideChar(ExtractFileDir(ADecision.VirtualPath)));
  if (Attr <> INVALID_FILE_ATTRIBUTES) and ((Attr and FILE_ATTRIBUTE_DIRECTORY) <> 0) then Exit(True);
  Attr := NativeGetFileAttributesW(PWideChar(ExtractFileDir(ADecision.OriginalPath)));
  Result := (Attr <> INVALID_FILE_ATTRIBUTES) and ((Attr and FILE_ATTRIBUTE_DIRECTORY) <> 0);
end;

function Sha256Path(const AText: string): string;
var Hash: THashSHA2; Bytes: TBytes;
begin
  Hash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  Bytes := TEncoding.UTF8.GetBytes(UpperCase(AText));
  if Length(Bytes) <> 0 then Hash.Update(Bytes, Length(Bytes));
  Result := LowerCase(Hash.HashAsString);
end;

function MarkerPath(const ADecision: TShimDecision): string;
var Root: string;
begin
  if not ADecision.Matched or (ADecision.Mode <> smRedirect) or ADecision.Rejected or
     (ADecision.TargetRoot = '') or (ADecision.StateRoot = '') or (ADecision.OriginalPath = '') then
    raise EArgumentException.Create('Invalid shim marker request');
  Root := ADecision.StateRoot;
  Result := Root + '\' + Sha256Path(ADecision.TargetRoot) + '\deleted\' + Sha256Path(ADecision.OriginalPath) + '.deleted';
end;

function ShimIsDeleted(const ADecision: TShimDecision; out ADeleted: Boolean; out AError: DWORD): Boolean;
var Path: string;
begin
  ADeleted := False;
  Path := MarkerPath(ADecision);
  if not CheckVirtualTarget(Path, False, AError) then Exit(False);
  Result := ProbePath(Path, ADeleted, AError);
  if Result then AError := ERROR_SUCCESS;
end;

function ShimMarkDeleted(const ADecision: TShimDecision; out AError: DWORD): Boolean;
var Path: string; H: THandle;
begin
  Result := False;
  Path := MarkerPath(ADecision);
  if not CheckVirtualTarget(Path, True, AError) then Exit;
  H := NativeCreateFileW(PWideChar(Path), GENERIC_WRITE, FILE_SHARE_READ, nil, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
  if H = INVALID_HANDLE_VALUE then
  begin
    AError := GetLastError;
    if (AError = ERROR_FILE_EXISTS) or (AError = ERROR_ALREADY_EXISTS) then
    begin
      Result := True;
      AError := ERROR_SUCCESS;
    end;
    Exit;
  end;
  AError := ERROR_SUCCESS;
  NativeCloseHandle(H);
  Result := True;
end;

function ShimClearDeleted(const ADecision: TShimDecision; out AError: DWORD): Boolean;
var Path: string; Exists: Boolean;
begin
  Path := MarkerPath(ADecision);
  if not CheckVirtualTarget(Path, False, AError) then Exit(False);
  if not ProbePath(Path, Exists, AError) then Exit(False);
  if not Exists then
  begin
    AError := ERROR_SUCCESS;
    Exit(True);
  end;
  Result := NativeDeleteFileW(PWideChar(Path));
  AError := GetLastError;
  if Result then AError := ERROR_SUCCESS;
end;

end.
