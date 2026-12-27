// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Die;

// Detect It Easy (die.dll, the C interface of the DIE engine, MIT licence) loaded at run time: packers,
// protectors, compilers, linkers, installers and libraries of a file, from the signature database that
// comes with the DLL. Nothing is linked: without die.dll next to its db folder every function reports
// "not available" and the rest of the program works as before.
//
// The engine is C++ with Qt, so every call (loading, the database, each scan) runs on one dedicated thread of
// this unit; callers wait for their result on their own (worker) thread and the user interface only reads the
// cache, which is never locked while the engine works.
//
// Files up to 16 MB are scanned as files; of bigger ones the first 16 MB are scanned from memory (the file scan of
// big programs took 5 to 25 seconds, node.exe did not finish; the first 16 MB give the same answer in 0.25 s).
// Not scanned at all: network and removable drives, and everything after a scan that did not finish within 30
// seconds (the engine thread is then considered stuck).
//
// Search folders for the 'die' directory (die.dll, its Qt5 DLLs and db): next to the program, data\die,
// ..\..\..\data\die and the data folder of NativeLens.Config (data\die next to the program).

interface

uses
  System.SysUtils, System.Generics.Collections;

type
  TDieItem = record
    // packer, protector, compiler, linker, library, installer, tool, ...
    Kind: string;
    Name: string;
    Version: string;
    Info: string;
    // the engine's own text, e.g. 'Packer: UPX(5.30)[NRV, brute]'
    Text: string;
  end;

  TDieResult = record
    Ok: Boolean;
    Items: TArray<TDieItem>;
    Error: string;
  end;

// True when die.dll and its db folder were found (the DLL itself is loaded on first use).
function DieAvailable: Boolean;
function DieFolder: string;
// Scans a file (about 70 ms); call it from a worker thread. The result is cached by path.
function DieScanFile(const APath: string): TDieResult;
function DieScanBytes(const ABytes: TBytes): TDieResult;
// Cached result of an earlier DieScanFile, without scanning.
function DieCachedFile(const APath: string; out AResult: TDieResult): Boolean;
// 'UPX 5.30 + Microsoft Visual C/C++ 19.38' (packers and protectors first, then compiler and library).
function DieShortText(const AResult: TDieResult): string;
// True for the kinds that wrap or protect a program.
function DieIsPackerKind(const AKind: string): Boolean;

implementation

uses
  NativeLens.AppPath, NativeLens.Config,
  Winapi.Windows, System.Classes, System.Math, System.StrUtils, System.JSON, System.SyncObjs, System.IOUtils;

const
  DieJson = $00020000;
  HeadBytes = 16 * 1024 * 1024;
  ScanTimeoutMs = 30000;

type
  TDieLoadDatabase = function(ADatabase: PAnsiChar): Integer; cdecl;
  TDieScanFileEx = function(AFile: PAnsiChar; AFlags: Cardinal): PAnsiChar; cdecl;
  TDieScanMemoryEx = function(AMemory: Pointer; ASize: Integer; AFlags: Cardinal): PAnsiChar; cdecl;
  TDieFree = procedure(AText: PAnsiChar); cdecl;

  TDieRequest = class
  public
    FileName: string;
    Bytes: TBytes;
    Memory: Boolean;
    Json: string;
    Error: string;
    Done: TEvent;
    constructor Create;
    destructor Destroy; override;
  end;

  TDieThread = class(TThread)
  private
    FQueue: TThreadedQueue<TDieRequest>;
    FLoaded: Boolean;
    FLoadTried: Boolean;
    FModule: HMODULE;
    FLoadDatabase: TDieLoadDatabase;
    FScanFile: TDieScanFileEx;
    FScanMemory: TDieScanMemoryEx;
    FFree: TDieFree;
    procedure EnsureLoaded;
    procedure Process(const ARequest: TDieRequest);
  protected
    procedure Execute; override;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Submit(const ARequest: TDieRequest);
    procedure Shutdown;
  end;

var
  // GLock guards the cache and the thread field only and is never held while the engine works.
  GLock: TCriticalSection;
  GFolder: string;
  GFolderTried: Boolean;
  GThread: TDieThread;
  GStuck: Boolean;
  GCache: TDictionary<string, TDieResult>;

function FindFolder: string;
var
  LDir, LCandidate: string;
  LList: TArray<string>;
begin
  LDir := ModuleDir;
  LList := [TPath.Combine(LDir, 'die'), TPath.Combine(TPath.Combine(LDir, 'data'), 'die'),
    TPath.GetFullPath(TPath.Combine(LDir, '..\..\..\data\die')),
    TPath.Combine(DataFolder, 'die')];
  for LCandidate in LList do
    if FileExists(TPath.Combine(LCandidate, 'die.dll')) and TDirectory.Exists(TPath.Combine(LCandidate, 'db')) then
      Exit(LCandidate);
  Result := '';
end;

// Why a file is not given to the engine ('' when it may be).
function SkipReason(const APath: string): string;
var
  LRoot: string;
  LSize: Int64;
begin
  Result := '';
  if (Length(APath) < 3) or (APath[2] <> ':') then
    Exit('not a local drive path');
  LRoot := Copy(APath, 1, 3);
  if GetDriveType(PChar(LRoot)) <> DRIVE_FIXED then
    Exit('not on a fixed drive');
  try
    LSize := TFile.GetSize(APath);
  except
    Exit('the file cannot be read');
  end;
  if LSize < 64 then
    Exit('the file is too small');
end;

{ TDieRequest }

constructor TDieRequest.Create;
begin
  inherited Create;
  Done := TEvent.Create(nil, True, False, '');
end;

destructor TDieRequest.Destroy;
begin
  Done.Free;
  inherited;
end;

{ TDieThread }

constructor TDieThread.Create;
begin
  FQueue := TThreadedQueue<TDieRequest>.Create(64, INFINITE, 200);
  inherited Create(False);
end;

destructor TDieThread.Destroy;
begin
  FQueue.Free;
  inherited;
end;

procedure TDieThread.Submit(const ARequest: TDieRequest);
begin
  FQueue.PushItem(ARequest);
end;

procedure TDieThread.Shutdown;
begin
  Terminate;
  FQueue.DoShutDown;
end;

// Runs on the engine thread only.
procedure TDieThread.EnsureLoaded;
var
  LDb: UTF8String;
begin
  if FLoadTried then
    Exit;
  FLoadTried := True;
  FModule := LoadLibraryEx(PChar(TPath.Combine(GFolder, 'die.dll')), 0, LOAD_WITH_ALTERED_SEARCH_PATH);
  if FModule = 0 then
    Exit;
  @FLoadDatabase := GetProcAddress(FModule, 'DIE_LoadDatabaseA');
  @FScanFile := GetProcAddress(FModule, 'DIE_ScanFileExA');
  @FScanMemory := GetProcAddress(FModule, 'DIE_ScanMemoryExA');
  @FFree := GetProcAddress(FModule, 'DIE_FreeMemoryA');
  if not (Assigned(FLoadDatabase) and Assigned(FScanFile) and Assigned(FScanMemory) and Assigned(FFree)) then
    Exit;
  LDb := UTF8Encode(TPath.Combine(GFolder, 'db'));
  FLoaded := FLoadDatabase(PAnsiChar(LDb)) <> 0;
end;

procedure TDieThread.Process(const ARequest: TDieRequest);
var
  LPath: UTF8String;
  LText: PAnsiChar;
  LMask: TArithmeticExceptionMask;
begin
  try
    EnsureLoaded;
    if not FLoaded then
    begin
      ARequest.Error := 'The engine (die.dll) could not be loaded';
      Exit;
    end;
    // C++ code: floating point exceptions would turn its harmless operations into errors
    LMask := SetExceptionMask(exAllArithmeticExceptions);
    try
      if ARequest.Memory then
        LText := FScanMemory(@ARequest.Bytes[0], Length(ARequest.Bytes), DieJson)
      else
      begin
        LPath := UTF8Encode(ARequest.FileName);
        LText := FScanFile(PAnsiChar(LPath), DieJson);
      end;
    finally
      SetExceptionMask(LMask);
    end;
    if LText = nil then
    begin
      ARequest.Error := 'The engine returned nothing';
      Exit;
    end;
    try
      ARequest.Json := UTF8ToString(LText);
    finally
      FFree(LText);
    end;
  except
    on E: Exception do
      ARequest.Error := E.Message;
  end;
end;

procedure TDieThread.Execute;
var
  LRequest: TDieRequest;
begin
  while not Terminated do
    if FQueue.PopItem(LRequest) = wrSignaled then
    begin
      Process(LRequest);
      LRequest.Done.SetEvent;
    end;
end;

{ public }

function DieAvailable: Boolean;
begin
  GLock.Enter;
  try
    if not GFolderTried then
    begin
      GFolderTried := True;
      GFolder := FindFolder;
    end;
    Result := GFolder <> '';
  finally
    GLock.Leave;
  end;
end;

function DieFolder: string;
begin
  DieAvailable;
  Result := GFolder;
end;

function DieIsPackerKind(const AKind: string): Boolean;
begin
  Result := SameText(AKind, 'packer') or SameText(AKind, 'protector') or SameText(AKind, 'cryptor') or
    SameText(AKind, 'joiner') or SameText(AKind, 'protection');
end;

function ParseResult(const AJson: string): TDieResult;
var
  LRoot, LDetect, LValue: TJSONValue;
  LDetects, LValues: TJSONArray;
  LObject: TJSONObject;
  LList: TList<TDieItem>;
  LItem: TDieItem;
  I, J: Integer;

  function Text(const AObject: TJSONObject; const AName: string): string;
  begin
    if not AObject.TryGetValue<string>(AName, Result) then
      Result := '';
  end;

begin
  Result := Default(TDieResult);
  LRoot := TJSONObject.ParseJSONValue(AJson);
  if LRoot = nil then
  begin
    Result.Error := 'The result of the engine could not be read';
    Exit;
  end;
  LList := TList<TDieItem>.Create;
  try
    if (LRoot is TJSONObject) and TJSONObject(LRoot).TryGetValue<TJSONArray>('detects', LDetects) then
      for I := 0 to LDetects.Count - 1 do
      begin
        LDetect := LDetects.Items[I];
        if (LDetect is TJSONObject) and TJSONObject(LDetect).TryGetValue<TJSONArray>('values', LValues) then
          for J := 0 to LValues.Count - 1 do
          begin
            LValue := LValues.Items[J];
            if not (LValue is TJSONObject) then
              Continue;
            LObject := TJSONObject(LValue);
            LItem.Kind := Text(LObject, 'type');
            LItem.Name := Text(LObject, 'name');
            LItem.Version := Text(LObject, 'version');
            LItem.Info := Text(LObject, 'info');
            LItem.Text := Text(LObject, 'string');
            if ((LItem.Name <> '') or (LItem.Text <> '')) and not SameText(LItem.Name, 'Unknown') then
              LList.Add(LItem);
          end;
      end;
    Result.Items := LList.ToArray;
    Result.Ok := True;
  finally
    LList.Free;
    LRoot.Free;
  end;
end;

// Hands the request to the engine thread (started on first use) and waits for it, at most 30 seconds.
function RunScan(const AFile: string; const ABytes: TBytes; const AMemory: Boolean): TDieResult;
var
  LRequest: TDieRequest;
  LThread: TDieThread;
begin
  Result := Default(TDieResult);
  if not DieAvailable then
  begin
    Result.Error := 'Detect It Easy is not installed';
    Exit;
  end;
  GLock.Enter;
  try
    if GStuck then
    begin
      Result.Error := 'The engine stopped answering earlier';
      Exit;
    end;
    if GThread = nil then
      GThread := TDieThread.Create;
    LThread := GThread;
  finally
    GLock.Leave;
  end;
  LRequest := TDieRequest.Create;
  LRequest.FileName := AFile;
  LRequest.Bytes := ABytes;
  LRequest.Memory := AMemory;
  LThread.Submit(LRequest);
  if LRequest.Done.WaitFor(ScanTimeoutMs) <> wrSignaled then
  begin
    // the engine thread still owns the request: it is left alone (a small leak) and no further scan is started
    GLock.Enter;
    try
      GStuck := True;
    finally
      GLock.Leave;
    end;
    Result.Error := 'The engine did not finish within 30 seconds';
    Exit;
  end;
  try
    if LRequest.Error <> '' then
    begin
      Result.Error := LRequest.Error;
      Exit;
    end;
    Result := ParseResult(LRequest.Json);
  finally
    LRequest.Free;
  end;
end;

// The first 16 MB of a file (empty when it cannot be read; running programs allow reading).
function ReadHead(const APath: string): TBytes;
var
  LStream: TFileStream;
  LCount: Integer;
begin
  SetLength(Result, 0);
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      SetLength(Result, HeadBytes);
      LCount := LStream.Read(Result[0], HeadBytes);
      SetLength(Result, LCount);
    finally
      LStream.Free;
    end;
  except
    SetLength(Result, 0);
  end;
end;

function DieScanFile(const APath: string): TDieResult;
var
  LKey, LReason: string;
  LHead: TBytes;
begin
  LKey := LowerCase(APath);
  GLock.Enter;
  try
    if GCache.TryGetValue(LKey, Result) then
      Exit;
  finally
    GLock.Leave;
  end;
  Result := Default(TDieResult);
  if not FileExists(APath) then
    Result.Error := 'The file does not exist'
  else
  begin
    LReason := SkipReason(APath);
    if LReason <> '' then
      Result.Error := 'Not scanned: ' + LReason
    else if TFile.GetSize(APath) <= HeadBytes then
      Result := RunScan(APath, nil, False)
    else
    begin
      LHead := ReadHead(APath);
      if Length(LHead) = 0 then
        Result.Error := 'Not scanned: the file cannot be read'
      else
        Result := RunScan('', LHead, True);
    end;
  end;
  GLock.Enter;
  try
    // failures are cached too, a file the engine cannot read is not asked again
    GCache.AddOrSetValue(LKey, Result);
  finally
    GLock.Leave;
  end;
end;

function DieScanBytes(const ABytes: TBytes): TDieResult;
begin
  if Length(ABytes) = 0 then
  begin
    Result := Default(TDieResult);
    Result.Error := 'There is nothing to scan';
    Exit;
  end;
  Result := RunScan('', ABytes, True);
end;

function DieCachedFile(const APath: string; out AResult: TDieResult): Boolean;
begin
  GLock.Enter;
  try
    Result := GCache.TryGetValue(LowerCase(APath), AResult);
  finally
    GLock.Leave;
  end;
end;

function DieShortText(const AResult: TDieResult): string;
const
  Order: array[0..9] of string = ('packer', 'protector', 'cryptor', 'joiner', 'protection', 'compiler', 'language',
    'library', 'installer', 'linker');
var
  LKind: string;
  LItem: TDieItem;
  LCount: Integer;
  LText: string;
begin
  Result := '';
  if not AResult.Ok then
    Exit;
  LCount := 0;
  for LKind in Order do
    for LItem in AResult.Items do
      if SameText(LItem.Kind, LKind) and (LCount < 3) then
      begin
        LText := Trim(LItem.Name + ' ' + LItem.Version);
        if (LText <> '') and (Pos(LText, Result) = 0) then
        begin
          Result := Result + IfThen(Result = '', '', ' + ') + LText;
          Inc(LCount);
        end;
      end;
end;

initialization
  GLock := TCriticalSection.Create;
  GCache := TDictionary<string, TDieResult>.Create;

finalization
  if (GThread <> nil) and not GStuck then
  begin
    GThread.Shutdown;
    GThread.WaitFor;
    GThread.Free;
  end;
  GCache.Free;
  GLock.Free;

end.
