unit NativeLens.Shim.FindAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimFindFirstFileW(lpFileName: PWideChar; var lpFindFileData: TWin32FindDataW): THandle; stdcall;
function ShimFindFirstFileA(lpFileName: PAnsiChar; var lpFindFileData: TWin32FindDataA): THandle; stdcall;
function ShimFindNextFileW(hFindFile: THandle; var lpFindFileData: TWin32FindDataW): BOOL; stdcall;
function ShimFindNextFileA(hFindFile: THandle; var lpFindFileData: TWin32FindDataA): BOOL; stdcall;
function ShimFindClose(hFindFile: THandle): BOOL; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.FileOverlay;

type
  PShimFindDataW = ^TWin32FindDataW;
  PShimFindDataA = ^TWin32FindDataA;
  TFindContext = record
    Handle: THandle;
    Items: TArray<TWin32FindDataW>;
    Index: Integer;
    Native: Boolean;
    Decision: TShimDecision;
  end;

const
  MaxSearches = 64;
  MaxSearchEntries = 4096;
  MaxLiveEntries = 16384;

var
  Searches: TArray<TFindContext>;
  LiveEntries: Integer;

function NativeFindFirstFileW(lpFileName: PWideChar; var lpFindFileData: TWin32FindDataW): THandle; stdcall; external 'kernel32.dll' name 'FindFirstFileW';
function NativeFindFirstFileA(lpFileName: PAnsiChar; var lpFindFileData: TWin32FindDataA): THandle; stdcall; external 'kernel32.dll' name 'FindFirstFileA';
function NativeFindNextFileW(hFindFile: THandle; var lpFindFileData: TWin32FindDataW): BOOL; stdcall; external 'kernel32.dll' name 'FindNextFileW';
function NativeFindNextFileA(hFindFile: THandle; var lpFindFileData: TWin32FindDataA): BOOL; stdcall; external 'kernel32.dll' name 'FindNextFileA';
function NativeFindClose(hFindFile: THandle): BOOL; stdcall; external 'kernel32.dll' name 'FindClose';
function NativeCreateEventW(lpEventAttributes: PSecurityAttributes; bManualReset, bInitialState: BOOL;
  lpName: PWideChar): THandle; stdcall; external 'kernel32.dll' name 'CreateEventW';
function NativeCloseHandle(hObject: THandle): BOOL; stdcall; external 'kernel32.dll' name 'CloseHandle';
function NativeAreFileApisANSI: BOOL; stdcall; external 'kernel32.dll' name 'AreFileApisANSI';

function FindIndex(AHandle: THandle): Integer;
var I: Integer;
begin
  for I := 0 to High(Searches) do
    if Searches[I].Handle = AHandle then Exit(I);
  Result := -1;
end;

function HasName(const AItems: TArray<TWin32FindDataW>; const AName: string): Boolean;
var I: Integer;
begin
  for I := 0 to High(AItems) do
    if SameText(string(PWideChar(@AItems[I].cFileName[0])), AName) then Exit(True);
  Result := False;
end;

function AppendItem(var AItems: TArray<TWin32FindDataW>; const AData: TWin32FindDataW; out AError: DWORD): Boolean;
var N: Integer;
begin
  N := Length(AItems);
  Result := N < MaxSearchEntries;
  if not Result then
  begin
    AError := ERROR_NOT_SUPPORTED;
    Exit;
  end;
  SetLength(AItems, N + 1);
  AItems[N] := AData;
end;

function ConvertData(const W: TWin32FindDataW; out A: TWin32FindDataA): Boolean;
var Page: UINT;
begin
  FillChar(A, SizeOf(A), 0);
  A.dwFileAttributes := W.dwFileAttributes;
  A.ftCreationTime := W.ftCreationTime;
  A.ftLastAccessTime := W.ftLastAccessTime;
  A.ftLastWriteTime := W.ftLastWriteTime;
  A.nFileSizeHigh := W.nFileSizeHigh;
  A.nFileSizeLow := W.nFileSizeLow;
  A.dwReserved0 := W.dwReserved0;
  A.dwReserved1 := W.dwReserved1;
  Page := CP_OEMCP;
  if NativeAreFileApisANSI then Page := CP_ACP;
  Result := WideCharToMultiByte(Page, 0, @W.cFileName[0], -1, @A.cFileName[0], MAX_PATH, nil, nil) <> 0;
  if not Result then Exit;
  Result := WideCharToMultiByte(Page, 0, @W.cAlternateFileName[0], -1, @A.cAlternateFileName[0], 14, nil, nil) <> 0;
end;

function CopyData(const W: TWin32FindDataW; AIsAnsi: Boolean; AOut: Pointer): Boolean;
var A: TWin32FindDataA;
begin
  if AOut = nil then
  begin
    SetLastError(ERROR_INVALID_PARAMETER);
    Exit(False);
  end;
  if AIsAnsi then
  begin
    Result := ConvertData(W, A);
    if Result then Move(A, AOut^, SizeOf(A));
  end
  else
  begin
    Move(W, AOut^, SizeOf(W));
    Result := True;
  end;
end;

function CollectExact(const D: TShimDecision; var AItems: TArray<TWin32FindDataW>;
  out AError: DWORD; out AAction: string): Boolean;
var Deleted, Exists: Boolean; Path: string; H: THandle; Data: TWin32FindDataW;
begin
  Result := False;
  if not ShimIsDeleted(D, Deleted, AError) then Exit;
  if Deleted then
  begin
    AAction := 'tombstoned';
    AError := ERROR_FILE_NOT_FOUND;
    Exit;
  end;
  Path := D.OriginalPath;
  if not CheckVirtualTarget(D.VirtualPath, False, AError) then
  begin
    if D.Fallback <> sfOriginal then Exit;
    AAction := 'fallback-original';
  end
  else
  begin
    if not ProbePath(D.VirtualPath, Exists, AError) then Exit;
    if Exists then
    begin
      Path := D.VirtualPath;
      AAction := 'redirected';
    end
    else AAction := 'source-read';
  end;
  H := NativeFindFirstFileW(PWideChar(Path), Data);
  if H = INVALID_HANDLE_VALUE then
  begin
    AError := GetLastError;
    Exit;
  end;
  NativeFindClose(H);
  Result := AppendItem(AItems, Data, AError);
end;

function CollectDirectory(const D: TShimDecision; const APattern: string; AFromVirtual: Boolean;
  var AItems: TArray<TWin32FindDataW>; out AError: DWORD): Boolean;
var Search, Name, ChildPath: string; H: THandle; Data: TWin32FindDataW;
    Child: TShimDecision; Deleted, Accepted: Boolean;
begin
  Result := False;
  if AFromVirtual then Search := IncludeTrailingPathDelimiter(D.VirtualPath) + APattern
  else Search := IncludeTrailingPathDelimiter(D.OriginalPath) + APattern;
  H := NativeFindFirstFileW(PWideChar(Search), Data);
  if H = INVALID_HANDLE_VALUE then
  begin
    AError := GetLastError;
    Exit((AError = ERROR_FILE_NOT_FOUND) or (AError = ERROR_PATH_NOT_FOUND));
  end;
  try
    repeat
      Name := string(PWideChar(@Data.cFileName[0]));
      Accepted := True;
      if (Name <> '.') and (Name <> '..') then
      begin
        ChildPath := IncludeTrailingPathDelimiter(D.OriginalPath) + Name;
        Child := ShimDecide(ChildPath);
        if Child.Rejected then
        begin
          AError := ERROR_INVALID_NAME;
          Exit;
        end;
        if AFromVirtual then
          Accepted := Child.Matched and (Child.Mode = smRedirect) and
            SameText(Child.VirtualPath, IncludeTrailingPathDelimiter(D.VirtualPath) + Name);
        if Accepted and Child.Matched and (Child.Mode = smRedirect) then
        begin
          if not ShimIsDeleted(Child, Deleted, AError) then Exit;
          Accepted := not Deleted;
        end;
      end;
      if Accepted and not HasName(AItems, Name) then
        if not AppendItem(AItems, Data, AError) then Exit;
    until not NativeFindNextFileW(H, Data);
    AError := GetLastError;
    Result := AError = ERROR_NO_MORE_FILES;
  finally NativeFindClose(H); end;
end;

function CollectWildcard(const D: TShimDecision; const APattern: string;
  var AItems: TArray<TWin32FindDataW>; out AError: DWORD; out AAction: string): Boolean;
begin
  Result := False;
  if CheckVirtualTarget(D.VirtualPath, False, AError) then
  begin
    AAction := 'redirected';
    if not CollectDirectory(D, APattern, True, AItems, AError) then Exit;
  end
  else
  begin
    if D.Fallback <> sfOriginal then Exit;
    AAction := 'fallback-original';
  end;
  Result := CollectDirectory(D, APattern, False, AItems, AError);
  if Result and (Length(AItems) = 0) then
  begin
    AError := ERROR_FILE_NOT_FOUND;
    Result := False;
  end;
end;

function OpenSearch(const D: TShimDecision; const AItems: TArray<TWin32FindDataW>;
  AIsAnsi: Boolean; AData: Pointer): THandle;
var N: Integer;
begin
  Result := INVALID_HANDLE_VALUE;
  if (Length(Searches) >= MaxSearches) or (Length(AItems) > MaxLiveEntries - LiveEntries) then
  begin
    SetLastError(ERROR_NOT_SUPPORTED);
    Exit;
  end;
  if not CopyData(AItems[0], AIsAnsi, AData) then Exit;
  Result := NativeCreateEventW(nil, True, False, nil);
  if Result = 0 then
  begin
    Result := INVALID_HANDLE_VALUE;
    Exit;
  end;
  try
    N := Length(Searches);
    SetLength(Searches, N + 1);
    Searches[N].Handle := Result;
    Searches[N].Items := AItems;
    Searches[N].Index := 0;
    Searches[N].Native := False;
    Searches[N].Decision := D;
    Inc(LiveEntries, Length(AItems));
  except
    NativeCloseHandle(Result);
    raise;
  end;
  SetLastError(ERROR_SUCCESS);
end;

procedure TrackNativeSearch(AHandle: THandle; const D: TShimDecision);
var N: Integer; Err: DWORD;
begin
  if AHandle = INVALID_HANDLE_VALUE then Exit;
  Err := GetLastError;
  try
    ShimOverlayEnter;
    try
      N := Length(Searches);
      if N < MaxSearches then
      begin
        SetLength(Searches, N + 1);
        Searches[N].Handle := AHandle;
        Searches[N].Items := nil;
        Searches[N].Index := 0;
        Searches[N].Native := True;
        Searches[N].Decision := D;
      end;
    finally ShimOverlayLeave; end;
  except
  end;
  SetLastError(Err);
end;

function HandleFindFirst(const APath: string; AHasPath, AIsAnsi: Boolean; AOriginalW: PWideChar;
  AOriginalA: PAnsiChar; AData: Pointer): THandle;
var D, Exact: TShimDecision; Dir, Mask, Api, Action: string;
    Items: TArray<TWin32FindDataW>; Err: DWORD; Wildcards: Boolean;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeFindFirstFileA(AOriginalA, PShimFindDataA(AData)^))
    else Exit(NativeFindFirstFileW(AOriginalW, PShimFindDataW(AData)^));
  end;
  Result := INVALID_HANDLE_VALUE;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'FindFirstFileW';
  if AIsAnsi then Api := 'FindFirstFileA';
  try
    try
      if AData = nil then
      begin
        SetLastError(ERROR_INVALID_PARAMETER);
        Exit;
      end;
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      Wildcards := (Pos('*', APath) <> 0) or (Pos('?', APath) <> 0);
      Exact := Default(TShimDecision);
      if AHasPath then Exact := ShimDecide(APath);
      if not Wildcards and Exact.Matched then D := Exact
      else
      begin
        Dir := ExtractFilePath(APath);
        if Dir = '' then Dir := '.';
        D := ShimDecide(ExcludeTrailingPathDelimiter(Dir));
        if (Dir = '.') then D := ShimDecide('.');
      end;
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        if Exact.Rejected then
        begin
          Action := 'rejected-path';
          SetLastError(ERROR_INVALID_NAME);
          Exit;
        end;
        if AIsAnsi then Result := NativeFindFirstFileA(AOriginalA, PShimFindDataA(AData)^)
        else Result := NativeFindFirstFileW(AOriginalW, PShimFindDataW(AData)^);
        if (D.Mode = smObserve) and (Result <> INVALID_HANDLE_VALUE) then TrackNativeSearch(Result, D);
        Exit;
      end;
      if D.Rejected then
      begin
        Action := 'rejected-path';
        SetLastError(ERROR_INVALID_NAME);
        Exit;
      end;
      ShimOverlayEnter;
      try
        if not Wildcards and Exact.Matched then
        begin
          if not CollectExact(D, Items, Err, Action) then
          begin
            SetLastError(Err);
            Exit;
          end;
        end
        else
        begin
          Mask := ExtractFileName(APath);
          if Mask = '' then
          begin
            SetLastError(ERROR_INVALID_NAME);
            Exit;
          end;
          if not CollectWildcard(D, Mask, Items, Err, Action) then
          begin
            SetLastError(Err);
            Exit;
          end;
        end;
        Result := OpenSearch(D, Items, AIsAnsi, AData);
      finally ShimOverlayLeave; end;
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

function ShimFindFirstFileW(lpFileName: PWideChar; var lpFindFileData: TWin32FindDataW): THandle; stdcall;
var S: string;
begin
  S := '';
  if lpFileName <> nil then S := lpFileName;
  Result := HandleFindFirst(S, lpFileName <> nil, False, lpFileName, nil, @lpFindFileData);
end;

function ShimFindFirstFileA(lpFileName: PAnsiChar; var lpFindFileData: TWin32FindDataA): THandle; stdcall;
var S: string; Valid: Boolean;
begin
  Valid := ToUnicode(lpFileName, S);
  if (lpFileName <> nil) and not Valid then
  begin
    SetLastError(ERROR_INVALID_NAME);
    Exit(INVALID_HANDLE_VALUE);
  end;
  Result := HandleFindFirst(S, Valid, True, nil, lpFileName, @lpFindFileData);
end;

function HandleFindNext(AHandle: THandle; AIsAnsi: Boolean; AData: Pointer): BOOL;
var D: TShimDecision; Action, Api: string; I, NextIndex: Integer; Err: DWORD;
begin
  if not ShimEnter then
  begin
    if AIsAnsi then Exit(NativeFindNextFileA(AHandle, PShimFindDataA(AData)^))
    else Exit(NativeFindNextFileW(AHandle, PShimFindDataW(AData)^));
  end;
  Result := False;
  D := Default(TShimDecision);
  Action := 'forwarded';
  Api := 'FindNextFileW';
  if AIsAnsi then Api := 'FindNextFileA';
  try
    try
      if AData = nil then
      begin
        SetLastError(ERROR_INVALID_PARAMETER);
        Exit;
      end;
      ShimOverlayEnter;
      try
        I := FindIndex(AHandle);
        if I < 0 then
        begin
          if AIsAnsi then Result := NativeFindNextFileA(AHandle, PShimFindDataA(AData)^)
          else Result := NativeFindNextFileW(AHandle, PShimFindDataW(AData)^);
        end
        else
        begin
          D := Searches[I].Decision;
          if Searches[I].Native then
          begin
            Action := 'observed';
            if AIsAnsi then Result := NativeFindNextFileA(AHandle, PShimFindDataA(AData)^)
            else Result := NativeFindNextFileW(AHandle, PShimFindDataW(AData)^);
          end
          else
          begin
            Action := 'enumerated';
            NextIndex := Searches[I].Index + 1;
            if NextIndex >= Length(Searches[I].Items) then SetLastError(ERROR_NO_MORE_FILES)
            else
            begin
              Result := CopyData(Searches[I].Items[NextIndex], AIsAnsi, AData);
              if Result then
              begin
                Searches[I].Index := NextIndex;
                SetLastError(ERROR_SUCCESS);
              end;
            end;
          end;
        end;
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

function ShimFindNextFileW(hFindFile: THandle; var lpFindFileData: TWin32FindDataW): BOOL; stdcall;
begin
  Result := HandleFindNext(hFindFile, False, @lpFindFileData);
end;

function ShimFindNextFileA(hFindFile: THandle; var lpFindFileData: TWin32FindDataA): BOOL; stdcall;
begin
  Result := HandleFindNext(hFindFile, True, @lpFindFileData);
end;

function ShimFindClose(hFindFile: THandle): BOOL; stdcall;
var D: TShimDecision; Action: string; I, J: Integer; Err: DWORD;
begin
  if not ShimEnter then Exit(NativeFindClose(hFindFile));
  Result := False;
  D := Default(TShimDecision);
  Action := 'forwarded';
  try
    try
      ShimOverlayEnter;
      try
        I := FindIndex(hFindFile);
        if I < 0 then Result := NativeFindClose(hFindFile)
        else
        begin
          D := Searches[I].Decision;
          if Searches[I].Native then
          begin
            Action := 'observed';
            Result := NativeFindClose(hFindFile);
          end
          else
          begin
            Action := 'closed';
            Result := NativeCloseHandle(hFindFile);
          end;
          if Result then
          begin
            Dec(LiveEntries, Length(Searches[I].Items));
            for J := I to High(Searches) - 1 do Searches[J] := Searches[J + 1];
            SetLength(Searches, Length(Searches) - 1);
          end;
        end;
      finally ShimOverlayLeave; end;
    except
      Result := False;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    ShimLog('FindClose', Action, D, Result, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

procedure FinalizeSearches;
var I: Integer;
begin
  for I := 0 to High(Searches) do
    if not Searches[I].Native then NativeCloseHandle(Searches[I].Handle);
  SetLength(Searches, 0);
end;

initialization
  // nothing to set up; the rule engine is loaded on first use
finalization
  FinalizeSearches;

end.
