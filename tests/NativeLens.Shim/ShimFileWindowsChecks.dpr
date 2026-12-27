program ShimFileWindowsChecks;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils, System.JSON, System.Hash;

type
  TShimCreateFileW = function(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: DWORD;
    lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
    hTemplateFile: THandle): THandle; stdcall;
  TShimCreateFileA = function(lpFileName: PAnsiChar; dwDesiredAccess, dwShareMode: DWORD;
    lpSecurityAttributes: PSecurityAttributes; dwCreationDisposition, dwFlagsAndAttributes: DWORD;
    hTemplateFile: THandle): THandle; stdcall;
  TShimGetFileAttributesW = function(lpFileName: PWideChar): DWORD; stdcall;
  TShimGetFileAttributesA = function(lpFileName: PAnsiChar): DWORD; stdcall;
  TShimGetFileAttributesExA = function(lpFileName: PAnsiChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
  TShimGetFileAttributesExW = function(lpFileName: PWideChar; fInfoLevelId: DWORD; lpFileInformation: Pointer): BOOL; stdcall;
  TShimCreateDirectoryW = function(lpPathName: PWideChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;
  TShimCreateDirectoryA = function(lpPathName: PAnsiChar; lpSecurityAttributes: PSecurityAttributes): BOOL; stdcall;
  TShimDeleteFileW = function(lpFileName: PWideChar): BOOL; stdcall;
  TShimDeleteFileA = function(lpFileName: PAnsiChar): BOOL; stdcall;
  TShimFindFirstFileW = function(lpFileName: PWideChar; var lpFindFileData: TWin32FindDataW): THandle; stdcall;
  TShimFindFirstFileA = function(lpFileName: PAnsiChar; var lpFindFileData: TWin32FindDataA): THandle; stdcall;
  TShimFindNextFileW = function(hFindFile: THandle; var lpFindFileData: TWin32FindDataW): BOOL; stdcall;
  TShimFindNextFileA = function(hFindFile: THandle; var lpFindFileData: TWin32FindDataA): BOOL; stdcall;
  TShimFindClose = function(hFindFile: THandle): BOOL; stdcall;
  TShimMoveFileExW = function(lpExistingFileName, lpNewFileName: PWideChar; dwFlags: DWORD): BOOL; stdcall;
  TShimMoveFileExA = function(lpExistingFileName, lpNewFileName: PAnsiChar; dwFlags: DWORD): BOOL; stdcall;
  TFileAttributesExData = record
    Attributes: DWORD;
    CreationTime, LastAccessTime, LastWriteTime: TFileTime;
    SizeHigh, SizeLow: DWORD;
  end;

var
  TempRoot, SourceRoot, TargetRoot, StateRoot, DllPath, OriginalPath, ConfigPath, LogPath, RuleId, Mode: string;
  SourceDll: string;
  ModuleHandle: HMODULE;
  CreateFileWShim: TShimCreateFileW;
  CreateFileAShim: TShimCreateFileA;
  GetFileAttributesWShim: TShimGetFileAttributesW;
  GetFileAttributesAShim: TShimGetFileAttributesA;
  GetFileAttributesExWShim: TShimGetFileAttributesExW;
  GetFileAttributesExAShim: TShimGetFileAttributesExA;
  CreateDirectoryWShim: TShimCreateDirectoryW;
  CreateDirectoryAShim: TShimCreateDirectoryA;
  DeleteFileWShim: TShimDeleteFileW;
  DeleteFileAShim: TShimDeleteFileA;
  FindFirstFileWShim: TShimFindFirstFileW;
  FindFirstFileAShim: TShimFindFirstFileA;
  FindNextFileWShim: TShimFindNextFileW;
  FindNextFileAShim: TShimFindNextFileA;
  FindCloseShim: TShimFindClose;
  MoveFileExWShim: TShimMoveFileExW;
  MoveFileExAShim: TShimMoveFileExA;

procedure Require(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then raise Exception.Create(AMessage + ' (Win32=' + IntToStr(GetLastError) + ')');
end;

procedure WriteConfig;
var Root, Rule, Diag: TJSONObject; Items: TJSONArray;
begin
  Root := TJSONObject.Create;
  try
    Root.AddPair('schema', 'nativelens.shim.file/1');
    Diag := TJSONObject.Create;
    Diag.AddPair('logPaths', TJSONBool.Create(False));
    Root.AddPair('diagnostics', Diag);
    Items := TJSONArray.Create;
    Root.AddPair('rules', Items);
    Rule := TJSONObject.Create;
    Items.AddElement(Rule);
    Rule.AddPair('id', RuleId);
    Rule.AddPair('enabled', TJSONBool.Create(True));
    Rule.AddPair('group', 'file');
    Rule.AddPair('source', SourceRoot);
    Rule.AddPair('target', TargetRoot);
    Rule.AddPair('mode', Mode);
    Rule.AddPair('priority', TJSONNumber.Create(100));
    Rule.AddPair('fallback', 'deny');
    TFile.WriteAllText(ConfigPath, Root.ToJSON, TEncoding.UTF8);
  finally Root.Free; end;
end;

function ExportAddress(const AName: AnsiString): Pointer;
begin
  Result := GetProcAddress(ModuleHandle, PAnsiChar(AName));
  Require(Result <> nil, 'Missing export ' + string(AName));
end;

function ReadShimFile(const APath: string): string;
var H: THandle; Buffer: array[0..63] of AnsiChar; Count: DWORD; Raw: AnsiString;
begin
  H := CreateFileWShim(PWideChar(APath), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Require(H <> INVALID_HANDLE_VALUE, 'Read CreateFileW failed');
  try
    Require(Winapi.Windows.ReadFile(H, Buffer, SizeOf(Buffer), Count, nil), 'ReadFile failed');
    SetString(Raw, PAnsiChar(@Buffer[0]), Integer(Count));
    Result := string(Raw);
  finally CloseHandle(H); end;
end;

function PathHash(const AValue: string): string;
var H: THashSHA2; B: TBytes;
begin
  H := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  B := TEncoding.UTF8.GetBytes(UpperCase(AValue));
  if Length(B) <> 0 then H.Update(B, Length(B));
  Result := LowerCase(H.HashAsString);
end;

function ListShimW(const APattern: string): TStringList;
var H: THandle; D: TWin32FindDataW; Err: DWORD;
begin
  Result := TStringList.Create;
  Result.CaseSensitive := False;
  Result.Sorted := True;
  Result.Duplicates := dupError;
  try
    H := FindFirstFileWShim(PWideChar(APattern), D);
    Require(H <> INVALID_HANDLE_VALUE, 'FindFirstFileW failed');
    try
      repeat Result.Add(string(PWideChar(@D.cFileName[0])));
      until not FindNextFileWShim(H, D);
      Err := GetLastError;
      Require(Err = ERROR_NO_MORE_FILES, 'FindNextFileW failed without end-of-search status');
    finally Require(FindCloseShim(H), 'FindClose failed for W'); end;
  except Result.Free; raise; end;
end;

function ListShimA(const APattern: AnsiString): TStringList;
var H: THandle; D: TWin32FindDataA; Err: DWORD;
begin
  Result := TStringList.Create;
  Result.CaseSensitive := False;
  Result.Sorted := True;
  Result.Duplicates := dupError;
  try
    H := FindFirstFileAShim(PAnsiChar(APattern), D);
    Require(H <> INVALID_HANDLE_VALUE, 'FindFirstFileA failed');
    try
      repeat Result.Add(string(PAnsiChar(@D.cFileName[0])));
      until not FindNextFileAShim(H, D);
      Err := GetLastError;
      Require(Err = ERROR_NO_MORE_FILES, 'FindNextFileA failed without end-of-search status');
    finally Require(FindCloseShim(H), 'FindClose failed for A'); end;
  except Result.Free; raise; end;
end;

procedure RunMoveChecks;
var Source, Dest, NextDest, Target, Missing, Unmapped: string; H: THandle;
    E: DWORD; Names: TStringList; Bytes: TBytes; Written: DWORD;
begin
  Source := TPath.Combine(SourceRoot, 'move-source-w.ini');
  Dest := TPath.Combine(SourceRoot, 'move-dest-w.ini');
  NextDest := TPath.Combine(SourceRoot, 'move-next-w.ini');
  TFile.WriteAllText(Source, 'move-w', TEncoding.ASCII);
  Require(MoveFileExWShim(PWideChar(Source), PWideChar(Dest), 0), 'Original-only MoveFileExW failed');
  Require(TFile.ReadAllText(Source, TEncoding.ASCII) = 'move-w', 'Move changed original source');
  Require(not TFile.Exists(Dest), 'Move created original destination');
  Require(ReadShimFile(Dest) = 'move-w', 'Moved content not readable from overlay');
  Require(GetFileAttributesWShim(PWideChar(Source)) = INVALID_FILE_ATTRIBUTES, 'Moved source remained visible');
  Require(GetLastError = ERROR_FILE_NOT_FOUND, 'Moved source has incorrect missing-file error');
  Require(MoveFileExWShim(PWideChar(Dest), PWideChar(NextDest), 0), 'Overlay-to-overlay MoveFileExW failed');
  Require(ReadShimFile(NextDest) = 'move-w', 'Second move lost overlay contents');
  Require(GetFileAttributesWShim(PWideChar(Dest)) = INVALID_FILE_ATTRIBUTES, 'Second move kept old logical path');
  Require(not TFile.Exists(TPath.Combine(TargetRoot, 'move-dest-w.ini')), 'Second move left stale overlay');

  Source := TPath.Combine(SourceRoot, 'move-source-a.ini');
  Dest := TPath.Combine(SourceRoot, 'move-dest-a.ini');
  TFile.WriteAllText(Source, 'move-a', TEncoding.ASCII);
  Require(MoveFileExAShim(PAnsiChar(AnsiString(Source)), PAnsiChar(AnsiString(Dest)), 0), 'Original-only MoveFileExA failed');
  Require(ReadShimFile(Dest) = 'move-a', 'MoveFileExA did not redirect destination');
  Require(TFile.Exists(Source) and not TFile.Exists(Dest), 'MoveFileExA changed original files');

  Source := TPath.Combine(SourceRoot, 'move-overlay-source.ini');
  Dest := TPath.Combine(SourceRoot, 'move-overlay-target.ini');
  TFile.WriteAllText(Source, 'original-override', TEncoding.ASCII);
  H := CreateFileWShim(PWideChar(Source), GENERIC_WRITE, FILE_SHARE_READ, nil, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Require(H <> INVALID_HANDLE_VALUE, 'Could not create source overlay for move');
  try
    Bytes := TEncoding.ASCII.GetBytes('overlay-override');
    Require(Winapi.Windows.WriteFile(H, Bytes[0], Length(Bytes), Written, nil), 'Cannot write source overlay for move');
    Require(Written = DWORD(Length(Bytes)), 'Short write while preparing move');
  finally CloseHandle(H); end;
  Require(MoveFileExWShim(PWideChar(Source), PWideChar(Dest), MOVEFILE_WRITE_THROUGH), 'Overlay MoveFileExW with write-through failed');
  Require(ReadShimFile(Dest) = 'overlay-override', 'Overlay move returned original data');
  Require(TFile.ReadAllText(Source, TEncoding.ASCII) = 'original-override', 'Overlay move changed original');
  Require(GetFileAttributesWShim(PWideChar(Source)) = INVALID_FILE_ATTRIBUTES, 'Overlay move revived original');

  Source := TPath.Combine(SourceRoot, 'move-to-tombstone.ini');
  Dest := TPath.Combine(SourceRoot, 'move-deleted-dest.ini');
  TFile.WriteAllText(Source, 'new-destination', TEncoding.ASCII);
  TFile.WriteAllText(Dest, 'original-destination', TEncoding.ASCII);
  Require(DeleteFileWShim(PWideChar(Dest)), 'Could not tombstone move destination');
  Require(MoveFileExWShim(PWideChar(Source), PWideChar(Dest), 0), 'Move into tombstoned destination failed');
  Require(ReadShimFile(Dest) = 'new-destination', 'Move destination stayed tombstoned');
  Require(TFile.ReadAllText(Dest, TEncoding.ASCII) = 'original-destination', 'Move overwrote original destination');
  Require(GetFileAttributesWShim(PWideChar(Source)) = INVALID_FILE_ATTRIBUTES, 'Move into tombstone revived source');

  Source := TPath.Combine(SourceRoot, 'move-no-replace-src.ini');
  Dest := TPath.Combine(SourceRoot, 'move-no-replace-dst.ini');
  TFile.WriteAllText(Source, 'source', TEncoding.ASCII);
  TFile.WriteAllText(Dest, 'destination', TEncoding.ASCII);
  Require(not MoveFileExWShim(PWideChar(Source), PWideChar(Dest), 0), 'Move replaced existing destination');
  E := GetLastError;
  Require(E = ERROR_ALREADY_EXISTS, 'Move without replace had unexpected error');
  Require(not MoveFileExWShim(PWideChar(Source), PWideChar(Dest), MOVEFILE_REPLACE_EXISTING), 'Unsupported replace was accepted');
  E := GetLastError;
  Require(E = ERROR_NOT_SUPPORTED, 'Unsupported replace returned unexpected error');
  Require((TFile.ReadAllText(Source, TEncoding.ASCII) = 'source') and
    (TFile.ReadAllText(Dest, TEncoding.ASCII) = 'destination'), 'Failed replace changed source files');

  Unmapped := TPath.Combine(TempRoot, 'unmapped.ini');
  Require(not MoveFileExWShim(PWideChar(Source), PWideChar(Unmapped), 0), 'Move escaped mapped rule');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Cross-rule move returned unexpected error');
  Require(not TFile.Exists(Unmapped), 'Cross-rule move created unconfigured file');
  Require(not MoveFileExWShim(PWideChar(Source), PWideChar(Dest), MOVEFILE_DELAY_UNTIL_REBOOT), 'Delayed move was accepted');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Delayed move returned unexpected error');
  Missing := TPath.Combine(SourceRoot, 'move-does-not-exist.ini');
  Require(not MoveFileExWShim(PWideChar(Missing), PWideChar(Unmapped), 0), 'Missing source escaped mapped rule');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Missing cross-rule move returned unexpected error');
  Require(not MoveFileExWShim(PWideChar(Missing), PWideChar(TPath.Combine(SourceRoot, 'missing-target.ini')), 0),
    'Missing source move unexpectedly succeeded');
  Require(GetLastError = ERROR_FILE_NOT_FOUND, 'Missing source move returned unexpected error');
  Target := TPath.Combine(SourceRoot, 'move-src-unsupported.ini');
  TFile.WriteAllText(Target, 'source', TEncoding.ASCII);
  Require(not MoveFileExWShim(PWideChar(Target), PWideChar(TPath.Combine(SourceRoot, 'move-write-through.ini')),
    MOVEFILE_WRITE_THROUGH), 'Copy-on-move incorrectly claimed write-through');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Copy-on-move write-through error mismatch');
  Require(not MoveFileExWShim(PWideChar(Target), PWideChar(Target), 0), 'Same-path move unexpectedly succeeded');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Same-path move error mismatch');
  Target := TPath.Combine(SourceRoot, 'move-directory');
  TDirectory.CreateDirectory(Target);
  Require(not MoveFileExWShim(PWideChar(Target), PWideChar(TPath.Combine(SourceRoot, 'moved-directory')), 0),
    'Unsupported directory move succeeded');
  Require(GetLastError = ERROR_NOT_SUPPORTED, 'Directory move returned unexpected error');
  Source := TPath.Combine(SourceRoot, 'move-locked-source.ini');
  Dest := TPath.Combine(SourceRoot, 'move-locked-dest.ini');
  TFile.WriteAllText(Source, 'locked', TEncoding.ASCII);
  H := Winapi.Windows.CreateFileW(PWideChar(Source), GENERIC_READ, 0, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Require(H <> INVALID_HANDLE_VALUE, 'Cannot open exclusive source handle');
  try
    Require(not MoveFileExWShim(PWideChar(Source), PWideChar(Dest), 0), 'Move bypassed exclusive source handle');
    E := GetLastError;
    Require(E = ERROR_SHARING_VIOLATION, 'Failed copy-on-move returned unexpected sharing error');
  finally CloseHandle(H); end;
  Require(ReadShimFile(Source) = 'locked', 'Failed move left source tombstoned');
  Require(GetFileAttributesWShim(PWideChar(Dest)) = INVALID_FILE_ATTRIBUTES, 'Failed move left destination visible');

  Names := ListShimW(TPath.Combine(SourceRoot, 'move-*.ini'));
  try
    Require(Names.IndexOf('move-source-w.ini') < 0, 'Moved original source leaked into enumeration');
    Require(Names.IndexOf('move-dest-w.ini') < 0, 'Moved overlay source leaked into enumeration');
    Require(Names.IndexOf('move-next-w.ini') >= 0, 'Moved overlay missing from enumeration');
    Require(Names.IndexOf('move-dest-a.ini') >= 0, 'Moved ANSI destination missing from enumeration');
    Require(Names.IndexOf('move-deleted-dest.ini') >= 0, 'Revived tombstone destination missing from enumeration');
  finally Names.Free; end;
end;

procedure RunOverlayChecks;
var H: THandle; Err: DWORD; D: TWin32FindDataW; Names: TStringList; DeletedPath, OverlayOnly: string;
begin
  DeletedPath := TPath.Combine(SourceRoot, 'obsolete.ini');
  OverlayOnly := TPath.Combine(SourceRoot, 'overlay-only.ini');
  TFile.WriteAllText(DeletedPath, 'old', TEncoding.ASCII);
  TFile.WriteAllText(TPath.Combine(SourceRoot, 'rootonly.ini'), 'root', TEncoding.ASCII);
  TFile.WriteAllText(TPath.Combine(TargetRoot, 'onlyoverlay.ini'), 'overlay', TEncoding.ASCII);
  TFile.WriteAllText(TPath.Combine(TargetRoot, 'overlay-only.ini'), 'overlay', TEncoding.ASCII);
  Require(DeleteFileWShim(PWideChar(DeletedPath)), 'Tombstone delete from original failed');
  Require(TFile.Exists(DeletedPath), 'DeleteFileW modified original content');
  Require(GetFileAttributesWShim(PWideChar(DeletedPath)) = INVALID_FILE_ATTRIBUTES, 'Tombstoned file still visible');
  Err := GetLastError;
  Require(Err = ERROR_FILE_NOT_FOUND, 'Tombstoned attribute error mismatch');
  H := CreateFileWShim(PWideChar(DeletedPath), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Err := GetLastError;
  Require((H = INVALID_HANDLE_VALUE) and (Err = ERROR_FILE_NOT_FOUND), 'Tombstoned file was reopened');
  H := FindFirstFileWShim(PWideChar(DeletedPath), D);
  Err := GetLastError;
  Require((H = INVALID_HANDLE_VALUE) and (Err = ERROR_FILE_NOT_FOUND), 'Tombstoned file appeared in exact lookup');
  Names := ListShimW(TPath.Combine(SourceRoot, '*.ini'));
  try
    Require(Names.IndexOf('obsolete.ini') < 0, 'Tombstone leaked through FindFirstFileW');
    Require(Names.IndexOf('settings.ini') >= 0, 'Overlay did not appear in enumeration');
    Require(Names.IndexOf('rootonly.ini') >= 0, 'Read-through file missing in enumeration');
    Require(Names.IndexOf('onlyoverlay.ini') >= 0, 'Overlay-only file missing in enumeration');
    Require(Names.IndexOf('overlay-only.ini') >= 0, 'Overlay-only test file missing');
  finally Names.Free; end;
  Names := ListShimA(AnsiString(TPath.Combine(SourceRoot, '*.ini')));
  try
    Require(Names.IndexOf('obsolete.ini') < 0, 'Tombstone leaked through FindFirstFileA');
    Require(Names.IndexOf('rootonly.ini') >= 0, 'ANSI source file absent');
    Require(Names.IndexOf('onlyoverlay.ini') >= 0, 'ANSI overlay file absent');
  finally Names.Free; end;
  Require(DeleteFileAShim(PAnsiChar(AnsiString(OverlayOnly))), 'DeleteFileA of overlay-only file failed');
  Require(not TFile.Exists(TPath.Combine(TargetRoot, 'overlay-only.ini')), 'DeleteFileA left overlay file');
  Require(GetFileAttributesWShim(PWideChar(OverlayOnly)) = INVALID_FILE_ATTRIBUTES, 'Deleted virtual-only file visible');
  Require(DeleteFileWShim(PWideChar(OriginalPath)), 'DeleteFileW of overlay and original failed');
  Require(TFile.Exists(OriginalPath), 'Deletion changed original settings');
  Require(not TFile.Exists(TPath.Combine(TargetRoot, 'settings.ini')), 'Deletion left virtual settings file');
  H := CreateFileWShim(PWideChar(OriginalPath), GENERIC_WRITE, FILE_SHARE_READ, nil, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
  Require(H <> INVALID_HANDLE_VALUE, 'CREATE_NEW did not recreate deleted logical file');
  CloseHandle(H);
  Require(GetFileAttributesWShim(PWideChar(OriginalPath)) <> INVALID_FILE_ATTRIBUTES, 'Recreated file stayed tombstoned');
  Require(TFile.ReadAllText(OriginalPath, TEncoding.ASCII) = 'original', 'Recreation changed original file');
  Require(TFile.Exists(TPath.Combine(TargetRoot, 'settings.ini')), 'Recreation missing virtual file');
end;

procedure RunObserveChecks;
var Names: TStringList; DeletePath, Source, Dest: string;
begin
  TFile.WriteAllText(TPath.Combine(SourceRoot, 'observable.ini'), 'present', TEncoding.ASCII);
  DeletePath := TPath.Combine(SourceRoot, 'observable-delete.ini');
  TFile.WriteAllText(DeletePath, 'delete', TEncoding.ASCII);
  Names := ListShimW(TPath.Combine(SourceRoot, '*.ini'));
  try Require(Names.IndexOf('observable.ini') >= 0, 'Observe enumeration did not forward');
  finally Names.Free; end;
  Require(DeleteFileWShim(PWideChar(DeletePath)), 'Observe DeleteFileW did not forward');
  Require(not TFile.Exists(DeletePath), 'Observe DeleteFileW did not affect actual source');
  Source := TPath.Combine(SourceRoot, 'observe-move-source.ini');
  Dest := TPath.Combine(SourceRoot, 'observe-move-dest.ini');
  TFile.WriteAllText(Source, 'observe-move', TEncoding.ASCII);
  Require(MoveFileExWShim(PWideChar(Source), PWideChar(Dest), 0), 'Observe MoveFileExW did not forward');
  Require(not TFile.Exists(Source) and TFile.Exists(Dest), 'Observe MoveFileExW did not rename original');
  Source := TPath.Combine(SourceRoot, 'observe-move-source-a.ini');
  Dest := TPath.Combine(SourceRoot, 'observe-move-dest-a.ini');
  TFile.WriteAllText(Source, 'observe-a', TEncoding.ASCII);
  Require(MoveFileExAShim(PAnsiChar(AnsiString(Source)), PAnsiChar(AnsiString(Dest)), 0), 'Observe MoveFileExA did not forward');
  Require(not TFile.Exists(Source) and TFile.Exists(Dest), 'Observe MoveFileExA did not rename original');
  Require(not TDirectory.Exists(TargetRoot), 'Observation created a virtual directory');
  Require(not TDirectory.Exists(StateRoot), 'Observation created tombstones');
end;

procedure RunChecks;
var H: THandle; Written, ErrorCode: DWORD; Content: TBytes; Data: TFileAttributesExData;
    APath, Raw: AnsiString; OriginalDir: string; Buffer: array[0..15] of AnsiChar; Count: DWORD;
begin
  OriginalPath := TPath.Combine(SourceRoot, 'settings.ini');
  TFile.WriteAllText(OriginalPath, 'original', TEncoding.ASCII);
  Require((GetFileAttributesWShim(PWideChar(OriginalPath)) and FILE_ATTRIBUTE_DIRECTORY) = 0,
    'GetFileAttributesW did not find original file');
  Require(GetFileAttributesExWShim(PWideChar(OriginalPath), 0, @Data), 'GetFileAttributesExW failed');
  Require(Data.SizeLow = 8, 'GetFileAttributesExW returned incorrect source size');
  Require(ReadShimFile(OriginalPath) = 'original', 'Initial read did not return original');
  if Mode = 'observe' then
  begin
    Require(not TDirectory.Exists(TargetRoot), 'Observation created a virtual directory');
  end
  else
  begin
    H := CreateFileWShim(PWideChar(OriginalPath), GENERIC_WRITE, FILE_SHARE_READ, nil, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    Require(H <> INVALID_HANDLE_VALUE, 'Redirect CreateFileW failed');
    try
      Content := TEncoding.ASCII.GetBytes('virtual');
      Require(Winapi.Windows.WriteFile(H, Content[0], Length(Content), Written, nil), 'WriteFile failed');
      Require(Written = DWORD(Length(Content)), 'WriteFile did not write all bytes');
    finally CloseHandle(H); end;
    Require(TFile.ReadAllText(OriginalPath, TEncoding.ASCII) = 'original', 'Original content was modified');
    Require(ReadShimFile(OriginalPath) = 'virtual', 'Read did not prefer overlay');
    Require(GetFileAttributesExWShim(PWideChar(OriginalPath), 0, @Data), 'Overlay GetFileAttributesExW failed');
    Require(Data.SizeLow = 7, 'Overlay file size is incorrect');
    OriginalDir := GetCurrentDir;
    Require(SetCurrentDir(SourceRoot), 'Cannot change to test source directory');
    try
      H := CreateFileWShim(PWideChar('settings.ini'), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
      Require(H <> INVALID_HANDLE_VALUE, 'Relative source path was not redirected');
      try
        Require(Winapi.Windows.ReadFile(H, Buffer, SizeOf(Buffer), Count, nil), 'Relative read failed');
        SetString(Raw, PAnsiChar(@Buffer[0]), Integer(Count));
        Require(string(Raw) = 'virtual', 'Relative path did not read overlay');
      finally CloseHandle(H); end;
    finally SetCurrentDir(OriginalDir); end;
    H := CreateFileWShim(PWideChar(OriginalPath + ':NativeLensProbe'), GENERIC_WRITE, FILE_SHARE_READ,
      nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    ErrorCode := GetLastError;
    Require(H = INVALID_HANDLE_VALUE, 'Alternate data stream escaped file rule');
    Require(ErrorCode = ERROR_INVALID_NAME, 'Unsafe source path returned unexpected Win32 error');
    H := CreateFileWShim(PWideChar(OriginalPath), GENERIC_WRITE, FILE_SHARE_READ, nil, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    ErrorCode := GetLastError;
    Require(H = INVALID_HANDLE_VALUE, 'CREATE_NEW should not replace a visible source file');
    Require(ErrorCode = ERROR_FILE_EXISTS, 'CREATE_NEW returned incorrect Win32 error');
    Require(CreateDirectoryWShim(PWideChar(TPath.Combine(SourceRoot, 'new-wide')), nil), 'CreateDirectoryW failed');
    Require(TDirectory.Exists(TPath.Combine(TargetRoot, 'new-wide')), 'Virtual wide directory missing');
    Require(not TDirectory.Exists(TPath.Combine(SourceRoot, 'new-wide')), 'CreateDirectoryW modified source');
    APath := AnsiString(TPath.Combine(SourceRoot, 'new-ansi'));
    Require(CreateDirectoryAShim(PAnsiChar(APath), nil), 'CreateDirectoryA failed');
    Require(TDirectory.Exists(TPath.Combine(TargetRoot, 'new-ansi')), 'Virtual ANSI directory missing');
  end;
  APath := AnsiString(OriginalPath);
  Require(GetFileAttributesAShim(PAnsiChar(APath)) <> INVALID_FILE_ATTRIBUTES, 'GetFileAttributesA failed');
  Require(GetFileAttributesExAShim(PAnsiChar(APath), 0, @Data), 'GetFileAttributesExA failed');
  if Mode = 'redirect' then Require(Data.SizeLow = 7, 'ANSI attributes did not follow overlay');
  H := CreateFileAShim(PAnsiChar(APath), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Require(H <> INVALID_HANDLE_VALUE, 'CreateFileA failed');
  CloseHandle(H);
  if Mode = 'redirect' then
  begin
    RunMoveChecks;
    RunOverlayChecks;
  end
  else RunObserveChecks;
  Require(TFile.Exists(LogPath), 'Shim diagnostics log missing');
  Require(Pos(RuleId, TFile.ReadAllText(LogPath, TEncoding.UTF8)) > 0, 'Shim rule event missing');
end;

var G: TGUID;
begin
  ModuleHandle := 0;
  TempRoot := '';
  TargetRoot := '';
  try
    Require(ParamCount >= 1, 'Usage: ShimFileWindowsChecks.exe <built Shim DLL> [redirect|observe]');
    SourceDll := ExpandFileName(ParamStr(1));
    Require(TFile.Exists(SourceDll), 'Shim DLL not found');
    Mode := 'redirect';
    if ParamCount > 1 then Mode := ParamStr(2);
    Require((Mode = 'redirect') or (Mode = 'observe'), 'Invalid test mode');
    Require(CreateGUID(G) = 0, 'CreateGUID failed');
    RuleId := 'test-' + Copy(GuidToString(G), 2, 8);
    TempRoot := TPath.Combine(TPath.GetTempPath, 'NativeLensShim-' + RuleId);
    TargetRoot := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'), 'NativeLens\Shims\' + RuleId);
    StateRoot := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'), 'NativeLens\Shims\_State\' + PathHash(TargetRoot));
    Require(not TDirectory.Exists(TempRoot) and not TDirectory.Exists(TargetRoot), 'Test paths already exist');
    SourceRoot := TPath.Combine(TempRoot, 'source');
    TDirectory.CreateDirectory(SourceRoot);
    DllPath := TPath.Combine(TempRoot, 'NativeLensShimFile.dll');
    ConfigPath := TPath.Combine(TempRoot, 'NativeLensShimFile.json');
    TFile.Copy(SourceDll, DllPath);
    WriteConfig;
    ModuleHandle := LoadLibraryW(PWideChar(DllPath));
    Require(ModuleHandle <> 0, 'LoadLibraryW failed');
    CreateFileWShim := TShimCreateFileW(ExportAddress('CreateFileW'));
    CreateFileAShim := TShimCreateFileA(ExportAddress('CreateFileA'));
    GetFileAttributesWShim := TShimGetFileAttributesW(ExportAddress('GetFileAttributesW'));
    GetFileAttributesAShim := TShimGetFileAttributesA(ExportAddress('GetFileAttributesA'));
    GetFileAttributesExWShim := TShimGetFileAttributesExW(ExportAddress('GetFileAttributesExW'));
    GetFileAttributesExAShim := TShimGetFileAttributesExA(ExportAddress('GetFileAttributesExA'));
    CreateDirectoryWShim := TShimCreateDirectoryW(ExportAddress('CreateDirectoryW'));
    CreateDirectoryAShim := TShimCreateDirectoryA(ExportAddress('CreateDirectoryA'));
    DeleteFileWShim := TShimDeleteFileW(ExportAddress('DeleteFileW'));
    DeleteFileAShim := TShimDeleteFileA(ExportAddress('DeleteFileA'));
    FindFirstFileWShim := TShimFindFirstFileW(ExportAddress('FindFirstFileW'));
    FindFirstFileAShim := TShimFindFirstFileA(ExportAddress('FindFirstFileA'));
    FindNextFileWShim := TShimFindNextFileW(ExportAddress('FindNextFileW'));
    FindNextFileAShim := TShimFindNextFileA(ExportAddress('FindNextFileA'));
    FindCloseShim := TShimFindClose(ExportAddress('FindClose'));
    MoveFileExWShim := TShimMoveFileExW(ExportAddress('MoveFileExW'));
    MoveFileExAShim := TShimMoveFileExA(ExportAddress('MoveFileExA'));
    LogPath := TPath.Combine(GetEnvironmentVariable('LOCALAPPDATA'),
      'NativeLens\Shims\Logs\ShimRuntime-' + IntToStr(GetCurrentProcessId) + '.jsonl');
    RunChecks;
    if Mode = 'redirect' then
    begin
      Require(FreeLibrary(ModuleHandle), 'Could not unload shim for persistent marker test');
      ModuleHandle := 0;
      ModuleHandle := LoadLibraryW(PWideChar(DllPath));
      Require(ModuleHandle <> 0, 'Could not reload shim for persistent marker test');
      GetFileAttributesWShim := TShimGetFileAttributesW(ExportAddress('GetFileAttributesW'));
      Require(GetFileAttributesWShim(PWideChar(TPath.Combine(SourceRoot, 'obsolete.ini'))) = INVALID_FILE_ATTRIBUTES,
        'Deleted entry became visible after shim reload');
      Require(GetLastError = ERROR_FILE_NOT_FOUND, 'Persistent tombstone error mismatch');
    end;
    Writeln('PASS ShimFileWindowsChecks mode=', Mode);
  except
    on E: Exception do
    begin
      Writeln('FAIL ShimFileWindowsChecks: ', E.Message);
      ExitCode := 1;
    end;
  end;
  if ModuleHandle <> 0 then FreeLibrary(ModuleHandle);
  try
    if (TempRoot <> '') and TDirectory.Exists(TempRoot) then TDirectory.Delete(TempRoot, True);
    if (TargetRoot <> '') and TDirectory.Exists(TargetRoot) then TDirectory.Delete(TargetRoot, True);
    if (StateRoot <> '') and TDirectory.Exists(StateRoot) then TDirectory.Delete(StateRoot, True);
  except
    ExitCode := 1;
  end;
end.
