// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Recorder;

// Code recorder, sampling mode: watches one process and keeps every executable region that is not
// backed by an image file (generated code, unpacked code, stubs). A region is stored again when its
// content changes. Read access only; nothing is injected into the target.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs, System.Hash, System.JSON,
  System.IOUtils, System.Generics.Collections,
  NativeProcesses.Processes,
  NativeLens.Memory;

type
  TRecordEntry = record
    Id: Integer;
    Time: TDateTime;
    Base: UInt64;
    Size: UInt64;
    Protect: Cardinal;
    Flag: TMemoryFlag;
    Version: Integer;
    Hash: string;
    FileName: string;
  end;

  TCodeRecorder = class
  private
    FIdentity: TNativeProcessIdentity;
    FProcessName: string;
    FFolder: string;
    FIntervalMs: Cardinal;
    FMaxBytes: Int64;
    FIs64: Boolean;
    FIncludeMapped: Boolean;
    FLock: TCriticalSection;
    FStop: TEvent;
    FThread: TThread;
    FEntries: TList<TRecordEntry>;
    FHashes: TDictionary<UInt64, string>;
    FVersions: TDictionary<UInt64, Integer>;
    FTotalBytes: Int64;
    FStatus: string;
    FRunning: Boolean;
    FStarted: TDateTime;
    procedure Run;
    function Sample: Boolean;
    procedure Store(const ARow: TMemoryRow; const ABytes: TBytes);
    procedure SaveIndex;
    procedure SetStatus(const AText: string);
    function GetStatus: string;
    function GetRunning: Boolean;
  public
    constructor Create(const AIdentity: TNativeProcessIdentity; const AProcessName, AFolder: string;
      const AIntervalMs: Cardinal; const AMaxBytes: Int64);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    function Entries: TArray<TRecordEntry>;
    function EntryCount: Integer;
    function PathOf(const AEntry: TRecordEntry): string;
    property Folder: string read FFolder;
    property Is64: Boolean read FIs64;
    // unnamed mapped executable regions: many harmless ones (runtime stubs), off by default
    property IncludeMapped: Boolean read FIncludeMapped write FIncludeMapped;
    property Status: string read GetStatus;
    property Running: Boolean read GetRunning;
  end;

// Folder for the recordings of one process, below the NativeLens data folder.
function RecordingFolder(const AProcessName: string; const APid: Cardinal): string;

implementation

uses
  NativeLens.Config;

const
  ProcessQueryLimitedInformation = $1000;
  MaxRegionBytes = 32 * 1024 * 1024;

function RecordingFolder(const AProcessName: string; const APid: Cardinal): string;
var
  LName: string;
  I: Integer;
begin
  LName := AProcessName;
  for I := 1 to Length(LName) do
    if CharInSet(LName[I], ['\', '/', ':', '*', '?', '"', '<', '>', '|']) then
      LName[I] := '_';
  if LName = '' then
    LName := 'process';
  Result := TPath.Combine(DataFolder, 'records');
  Result := TPath.Combine(Result, Format('%s_%d_%s', [LName, APid, FormatDateTime('yyyymmdd_hhnnss', Now)]));
end;

function AllZero(const ABytes: TBytes): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(ABytes) do
    if ABytes[I] <> 0 then
      Exit(False);
  Result := True;
end;

function HashOf(const ABytes: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  LHash.Update(ABytes, Length(ABytes));
  Result := LHash.HashAsString;
end;

type
  TRecorderThread = class(TThread)
  private
    FOwner: TCodeRecorder;
  protected
    procedure Execute; override;
  public
    constructor Create(const AOwner: TCodeRecorder);
  end;

constructor TRecorderThread.Create(const AOwner: TCodeRecorder);
begin
  FOwner := AOwner;
  inherited Create(False);
end;

procedure TRecorderThread.Execute;
begin
  FOwner.Run;
end;

constructor TCodeRecorder.Create(const AIdentity: TNativeProcessIdentity; const AProcessName, AFolder: string;
  const AIntervalMs: Cardinal; const AMaxBytes: Int64);
var
  LProcess: THandle;
  LWow: BOOL;
begin
  inherited Create;
  FIdentity := AIdentity;
  FProcessName := AProcessName;
  FFolder := AFolder;
  FIntervalMs := AIntervalMs;
  FMaxBytes := AMaxBytes;
  FLock := TCriticalSection.Create;
  FStop := TEvent.Create(nil, True, False, '');
  FEntries := TList<TRecordEntry>.Create;
  FHashes := TDictionary<UInt64, string>.Create;
  FVersions := TDictionary<UInt64, Integer>.Create;
  FIs64 := True;
  LProcess := OpenProcess(ProcessQueryLimitedInformation, False, Cardinal(AIdentity.ProcessId));
  if LProcess <> 0 then
  begin
    try
      LWow := False;
      if IsWow64Process(LProcess, LWow) and LWow then
        FIs64 := False;
    finally
      CloseHandle(LProcess);
    end;
  end;
  FStatus := 'Ready';
end;

destructor TCodeRecorder.Destroy;
begin
  Stop;
  FVersions.Free;
  FHashes.Free;
  FEntries.Free;
  FStop.Free;
  FLock.Free;
  inherited;
end;

procedure TCodeRecorder.SetStatus(const AText: string);
begin
  FLock.Enter;
  try
    FStatus := AText;
  finally
    FLock.Leave;
  end;
end;

function TCodeRecorder.GetStatus: string;
begin
  FLock.Enter;
  try
    Result := FStatus;
  finally
    FLock.Leave;
  end;
end;

function TCodeRecorder.GetRunning: Boolean;
begin
  FLock.Enter;
  try
    Result := FRunning;
  finally
    FLock.Leave;
  end;
end;

procedure TCodeRecorder.Start;
begin
  if FThread <> nil then
    Exit;
  TDirectory.CreateDirectory(FFolder);
  FStarted := Now;
  FStop.ResetEvent;
  FLock.Enter;
  try
    FRunning := True;
    FStatus := 'Recording';
  finally
    FLock.Leave;
  end;
  FThread := TRecorderThread.Create(Self);
end;

procedure TCodeRecorder.Stop;
begin
  if FThread = nil then
    Exit;
  FStop.SetEvent;
  FThread.WaitFor;
  FreeAndNil(FThread);
  FLock.Enter;
  try
    FRunning := False;
    if FStatus = 'Recording' then
      FStatus := 'Stopped';
  finally
    FLock.Leave;
  end;
  SaveIndex;
end;

procedure TCodeRecorder.Run;
begin
  try
    while FStop.WaitFor(FIntervalMs) = wrTimeout do
      if not Sample then
        Break;
  except
    on E: Exception do
      SetStatus('Stopped: ' + E.Message);
  end;
  FLock.Enter;
  try
    FRunning := False;
    if FStatus = 'Recording' then
      FStatus := 'Stopped';
  finally
    FLock.Leave;
  end;
end;

// One pass over the address space. False ends the recording (process gone, size limit reached).
function TCodeRecorder.Sample: Boolean;
var
  LRows: TMemoryList;
  LMessage: string;
  LProcess: THandle;
  LRow: TMemoryRow;
  LBytes: TBytes;
  LSize: UInt64;
  LRead: NativeUInt;
  LHash, LKnown: string;
  I: Integer;
begin
  Result := False;
  LProcess := OpenProcess(PROCESS_VM_READ or SYNCHRONIZE, False, Cardinal(FIdentity.ProcessId));
  if LProcess = 0 then
  begin
    SetStatus('Stopped: the process cannot be opened (it may have ended)');
    Exit;
  end;
  try
    if WaitForSingleObject(LProcess, 0) = WAIT_OBJECT_0 then
    begin
      SetStatus('Stopped: the process has ended');
      Exit;
    end;
    if not CaptureMemoryMap(FIdentity, nil, LRows, LMessage) then
    begin
      SetStatus('Stopped: ' + LMessage);
      Exit;
    end;
    for I := 0 to High(LRows) do
    begin
      LRow := LRows[I];
      if not ((LRow.Flag in [mfPrivateExecutable, mfPrivateRwx]) or
        (FIncludeMapped and (LRow.Flag = mfUnnamedMappedExecutable))) then
        Continue;
      LSize := LRow.RegionSize;
      if LSize > MaxRegionBytes then
        LSize := MaxRegionBytes;
      SetLength(LBytes, LSize);
      LRead := 0;
      if not ReadProcessMemory(LProcess, Pointer(NativeUInt(LRow.BaseAddress)), @LBytes[0], LSize, LRead) and
        (LRead = 0) then
        Continue;
      SetLength(LBytes, LRead);
      if AllZero(LBytes) then
        Continue;
      LHash := HashOf(LBytes);
      if FHashes.TryGetValue(LRow.BaseAddress, LKnown) and (LKnown = LHash) then
        Continue;
      if FTotalBytes + Length(LBytes) > FMaxBytes then
      begin
        SetStatus('Stopped: the size limit of the recording is reached');
        Exit;
      end;
      FHashes.AddOrSetValue(LRow.BaseAddress, LHash);
      Store(LRow, LBytes);
    end;
    Result := True;
  finally
    CloseHandle(LProcess);
  end;
end;

procedure TCodeRecorder.Store(const ARow: TMemoryRow; const ABytes: TBytes);
var
  LEntry: TRecordEntry;
  LVersion: Integer;
begin
  if not FVersions.TryGetValue(ARow.BaseAddress, LVersion) then
    LVersion := 0;
  Inc(LVersion);
  FVersions.AddOrSetValue(ARow.BaseAddress, LVersion);
  LEntry := Default(TRecordEntry);
  LEntry.Time := Now;
  LEntry.Base := ARow.BaseAddress;
  LEntry.Size := Length(ABytes);
  LEntry.Protect := ARow.Protect;
  LEntry.Flag := ARow.Flag;
  LEntry.Version := LVersion;
  LEntry.Hash := FHashes[ARow.BaseAddress];
  LEntry.FileName := Format('%s_v%d.bin', [IntToHex(ARow.BaseAddress, 16), LVersion]);
  TFile.WriteAllBytes(TPath.Combine(FFolder, LEntry.FileName), ABytes);
  Inc(FTotalBytes, Length(ABytes));
  FLock.Enter;
  try
    LEntry.Id := FEntries.Count + 1;
    FEntries.Add(LEntry);
  finally
    FLock.Leave;
  end;
  SaveIndex;
end;

procedure TCodeRecorder.SaveIndex;
var
  LRoot, LItem: TJSONObject;
  LList: TJSONArray;
  LEntry: TRecordEntry;
begin
  LRoot := TJSONObject.Create;
  try
    LRoot.AddPair('process', FProcessName);
    LRoot.AddPair('pid', TJSONNumber.Create(Int64(FIdentity.ProcessId)));
    LRoot.AddPair('is64', TJSONBool.Create(FIs64));
    LRoot.AddPair('started', FormatDateTime('yyyy-mm-dd hh:nn:ss', FStarted));
    LList := TJSONArray.Create;
    LRoot.AddPair('records', LList);
    for LEntry in Entries do
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('id', TJSONNumber.Create(LEntry.Id));
      LItem.AddPair('time', FormatDateTime('yyyy-mm-dd hh:nn:ss.zzz', LEntry.Time));
      LItem.AddPair('base', '0x' + IntToHex(LEntry.Base, 16));
      LItem.AddPair('size', TJSONNumber.Create(Int64(LEntry.Size)));
      LItem.AddPair('protect', '0x' + IntToHex(LEntry.Protect, 2));
      LItem.AddPair('kind', MemoryFlagText(LEntry.Flag));
      LItem.AddPair('version', TJSONNumber.Create(LEntry.Version));
      LItem.AddPair('sha256', LEntry.Hash);
      LItem.AddPair('file', LEntry.FileName);
      LList.AddElement(LItem);
    end;
    try
      TFile.WriteAllText(TPath.Combine(FFolder, 'index.json'), LRoot.Format(2), TEncoding.UTF8);
    except
      // the index is rewritten with the next record
    end;
  finally
    LRoot.Free;
  end;
end;

function TCodeRecorder.Entries: TArray<TRecordEntry>;
begin
  FLock.Enter;
  try
    Result := FEntries.ToArray;
  finally
    FLock.Leave;
  end;
end;

function TCodeRecorder.EntryCount: Integer;
begin
  FLock.Enter;
  try
    Result := FEntries.Count;
  finally
    FLock.Leave;
  end;
end;

function TCodeRecorder.PathOf(const AEntry: TRecordEntry): string;
begin
  Result := TPath.Combine(FFolder, AEntry.FileName);
end;

end.
