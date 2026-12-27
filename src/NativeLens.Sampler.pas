// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Sampler;

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections,
  NativeProcesses.NtApi.Provider, NativeProcesses.NtApi.Ntdll,
  NativeProcesses.Processes, NativeProcesses.Snapshots, NativeProcesses.Network;

type
  TProcessSnapshot = TArray<TNativeProcessInfo>;

  // Per-process figures, aligned by index with TProcessSnapshot.
  TProcessStats = record
    CpuPercent: Double;
    CpuTimeMs: UInt64;
    WorkingSetBytes: UInt64;
    PrivateBytes: UInt64;
    ReadBytes: UInt64;
    WriteBytes: UInt64;
    // Bytes per second since the previous sample; 0 for the first sample of a process.
    ReadRate: Double;
    WriteRate: Double;
    HardFaults: Cardinal;
  end;

  TThreadSnapshot = TArray<TNativeThreadInfo>;

  TSystemSample = record
    Processes: TProcessSnapshot;
    Stats: TArray<TProcessStats>;
    Threads: TThreadSnapshot;
    CpuPercent: Double;
  end;

  TNetworkSnapshot = TArray<TNativeNetworkConnection>;

  TNetworkSnapshotEvent = reference to procedure(const ASnapshot: TNetworkSnapshot);
  TSampleEvent = reference to procedure(const ASample: TSystemSample);
  TSamplerErrorEvent = reference to procedure(const AMessage: string);

  // Samples the process list on a worker thread and hands every result to the
  // UI thread through TThread.Queue. Owned by the creator; call Shutdown first.
  TProcessSampler = class(TThread)
  private
    FWake: TEvent;
    FGuard: TCriticalSection;
    FIntervalMs: Cardinal;
    FPaused: Boolean;
    FRefreshRequested: Boolean;
    FBackendName: string;
    FOnSample: TSampleEvent;
    FPrevTimes: TDictionary<string, UInt64>;
    FPrevRead: TDictionary<string, UInt64>;
    FPrevWrite: TDictionary<string, UInt64>;
    FPrevTick: UInt64;
    FOnNetwork: TNetworkSnapshotEvent;
    FOnError: TSamplerErrorEvent;
    function GetIntervalMs: Cardinal;
    function GetPaused: Boolean;
    function GetBackendName: string;
    function TakeRefreshRequest: Boolean;
    procedure SetIntervalMs(const AValue: Cardinal);
    procedure SetPaused(const AValue: Boolean);
    procedure PostError(const AMessage: string);
    function BuildSample(const ACapture: TNativeSystemSnapshot): TSystemSample;
    procedure SampleOnce(const ASource: INativeProcessSnapshotSource;
      const AInspector: TNativeNetworkInspector);
  protected
    procedure Execute; override;
  public
    constructor Create(const AOnSample: TSampleEvent;
      const AOnNetwork: TNetworkSnapshotEvent; const AOnError: TSamplerErrorEvent);
    destructor Destroy; override;
    procedure RequestRefresh;
    procedure Shutdown;
    property IntervalMs: Cardinal read GetIntervalMs write SetIntervalMs;
    property Paused: Boolean read GetPaused write SetPaused;
    property BackendName: string read GetBackendName;
  end;

implementation

constructor TProcessSampler.Create(const AOnSample: TSampleEvent;
  const AOnNetwork: TNetworkSnapshotEvent; const AOnError: TSamplerErrorEvent);
begin
  // Not created suspended: TThread starts itself in AfterConstruction, after
  // all fields below are initialized.
  inherited Create(False);
  FWake := TEvent.Create(nil, False, False, '');
  FGuard := TCriticalSection.Create;
  FIntervalMs := 1000;
  FOnSample := AOnSample;
  FPrevTimes := TDictionary<string, UInt64>.Create;
  FPrevRead := TDictionary<string, UInt64>.Create;
  FPrevWrite := TDictionary<string, UInt64>.Create;
  FOnNetwork := AOnNetwork;
  FOnError := AOnError;
end;

destructor TProcessSampler.Destroy;
begin
  Shutdown;
  FPrevTimes.Free;
  FPrevRead.Free;
  FPrevWrite.Free;
  FGuard.Free;
  FWake.Free;
  inherited;
end;

function TProcessSampler.GetIntervalMs: Cardinal;
begin
  FGuard.Enter;
  try
    Result := FIntervalMs;
  finally
    FGuard.Leave;
  end;
end;

function TProcessSampler.GetPaused: Boolean;
begin
  FGuard.Enter;
  try
    Result := FPaused;
  finally
    FGuard.Leave;
  end;
end;

function TProcessSampler.GetBackendName: string;
begin
  FGuard.Enter;
  try
    Result := FBackendName;
  finally
    FGuard.Leave;
  end;
end;

procedure TProcessSampler.SetIntervalMs(const AValue: Cardinal);
begin
  FGuard.Enter;
  try
    if AValue < 100 then FIntervalMs := 100 else FIntervalMs := AValue;
  finally
    FGuard.Leave;
  end;
  FWake.SetEvent;
end;

procedure TProcessSampler.SetPaused(const AValue: Boolean);
begin
  FGuard.Enter;
  try
    FPaused := AValue;
  finally
    FGuard.Leave;
  end;
  FWake.SetEvent;
end;

procedure TProcessSampler.RequestRefresh;
begin
  FGuard.Enter;
  try
    FRefreshRequested := True;
  finally
    FGuard.Leave;
  end;
  FWake.SetEvent;
end;

function TProcessSampler.TakeRefreshRequest: Boolean;
begin
  FGuard.Enter;
  try
    Result := FRefreshRequested;
    FRefreshRequested := False;
  finally
    FGuard.Leave;
  end;
end;

procedure TProcessSampler.Shutdown;
begin
  if Terminated then
    Exit;
  Terminate;
  FWake.SetEvent;
  WaitFor;
  // Drop callbacks that were queued but not yet delivered.
  TThread.RemoveQueuedEvents(Self);
  FOnSample := nil;
  FOnNetwork := nil;
  FOnError := nil;
end;

// The message is a per-call parameter so a queued callback keeps its own copy.
procedure TProcessSampler.PostError(const AMessage: string);
var
  LOnError: TSamplerErrorEvent;
begin
  LOnError := FOnError;
  if Assigned(LOnError) then
    Queue(
      procedure
      begin
        LOnError(AMessage);
      end);
end;

// Converts one raw capture into list-ready data. CPU percent is the change of
// kernel plus user time since the previous capture divided by wall time and
// logical processor count; the first capture has no baseline and reports 0.
function TProcessSampler.BuildSample(const ACapture: TNativeSystemSnapshot): TSystemSample;
var
  I: Integer;
  LKey: string;
  LTotal, LPrevious: UInt64;
  LWall: UInt64;
  LCurrent, LCurrentRead, LCurrentWrite: TDictionary<string, UInt64>;
  LPrevIo: UInt64;
  LSum: Double;
begin
  SetLength(Result.Processes, Length(ACapture.Processes));
  SetLength(Result.Stats, Length(ACapture.Processes));
  Result.Threads := ACapture.Threads;
  LWall := 0;
  if (FPrevTick <> 0) and (ACapture.CapturedTickMs > FPrevTick) then
    LWall := (ACapture.CapturedTickMs - FPrevTick) * 10000;
  LCurrent := TDictionary<string, UInt64>.Create;
  LCurrentRead := TDictionary<string, UInt64>.Create;
  LCurrentWrite := TDictionary<string, UInt64>.Create;
  try
    LSum := 0;
    for I := 0 to High(ACapture.Processes) do
    begin
      Result.Processes[I] := ACapture.Processes[I].ProcessInfo;
      LTotal := UInt64(ACapture.Processes[I].KernelTime) + UInt64(ACapture.Processes[I].UserTime);
      LKey := UIntToStr(Result.Processes[I].ProcessId) + ':' + IntToStr(Result.Processes[I].CreateTime);
      LCurrent.AddOrSetValue(LKey, LTotal);
      Result.Stats[I].CpuTimeMs := LTotal div 10000;
      Result.Stats[I].CpuPercent := 0;
      if (LWall > 0) and FPrevTimes.TryGetValue(LKey, LPrevious) and (LTotal >= LPrevious) then
      begin
        Result.Stats[I].CpuPercent := (LTotal - LPrevious) / (LWall * TThread.ProcessorCount) * 100.0;
        if Result.Stats[I].CpuPercent > 100.0 then
          Result.Stats[I].CpuPercent := 100.0;
        if Result.Processes[I].ProcessId <> 0 then
          LSum := LSum + Result.Stats[I].CpuPercent;
      end;
      Result.Stats[I].WorkingSetBytes := ACapture.Processes[I].WorkingSetBytes;
      Result.Stats[I].PrivateBytes := ACapture.Processes[I].PrivateBytes;
      Result.Stats[I].ReadBytes := ACapture.Processes[I].ReadBytes;
      Result.Stats[I].WriteBytes := ACapture.Processes[I].WriteBytes;
      Result.Stats[I].ReadRate := 0;
      Result.Stats[I].WriteRate := 0;
      LCurrentRead.AddOrSetValue(LKey, Result.Stats[I].ReadBytes);
      LCurrentWrite.AddOrSetValue(LKey, Result.Stats[I].WriteBytes);
      if LWall > 0 then
      begin
        // LWall is in 100 ns units.
        if FPrevRead.TryGetValue(LKey, LPrevIo) and (Result.Stats[I].ReadBytes >= LPrevIo) then
          Result.Stats[I].ReadRate := (Result.Stats[I].ReadBytes - LPrevIo) * 1.0E7 / LWall;
        if FPrevWrite.TryGetValue(LKey, LPrevIo) and (Result.Stats[I].WriteBytes >= LPrevIo) then
          Result.Stats[I].WriteRate := (Result.Stats[I].WriteBytes - LPrevIo) * 1.0E7 / LWall;
      end;
      Result.Stats[I].HardFaults := ACapture.Processes[I].HardFaultCount;
    end;
    if LSum > 100.0 then
      LSum := 100.0;
    Result.CpuPercent := LSum;
    FPrevTimes.Clear;
    for LKey in LCurrent.Keys do
      FPrevTimes.Add(LKey, LCurrent[LKey]);
    FPrevRead.Clear;
    for LKey in LCurrentRead.Keys do
      FPrevRead.Add(LKey, LCurrentRead[LKey]);
    FPrevWrite.Clear;
    for LKey in LCurrentWrite.Keys do
      FPrevWrite.Add(LKey, LCurrentWrite[LKey]);
  finally
    LCurrentWrite.Free;
    LCurrentRead.Free;
    LCurrent.Free;
  end;
  FPrevTick := ACapture.CapturedTickMs;
end;

procedure TProcessSampler.SampleOnce(const ASource: INativeProcessSnapshotSource;
  const AInspector: TNativeNetworkInspector);
var
  LSample: TSystemSample;
  LConnections: TNetworkSnapshot;
  LFailure: TNativeNetworkFailure;
  LOnSample: TSampleEvent;
  LOnNetwork: TNetworkSnapshotEvent;
begin
  LSample := BuildSample(ASource.Capture);
  LOnSample := FOnSample;
  if Assigned(LOnSample) then
    Queue(
      procedure
      begin
        LOnSample(LSample);
      end);
  LOnNetwork := FOnNetwork;
  if not Assigned(LOnNetwork) then
    Exit;
  // A failed table is reported and never delivered as a partial result.
  if AInspector.TryCapture(LConnections, LFailure) then
    Queue(
      procedure
      begin
        LOnNetwork(LConnections);
      end)
  else
    PostError(Format('Network table %d failed: Win32 error %d',
      [Ord(LFailure.Table), LFailure.ErrorCode]));
end;

procedure TProcessSampler.Execute;
var
  LBackend: INtSystemInformation;
  LSource: INativeProcessSnapshotSource;
  LInspector: TNativeNetworkInspector;
begin
  LInspector := nil;
  try
    LBackend := TNtdllSystemInformation.Create;
    LSource := TNativeProcessSnapshotSource.Create(LBackend);
    LInspector := TNativeNetworkInspector.Create(TIpHelperNetworkBackend.Create);
    FGuard.Enter;
    try
      FBackendName := LBackend.BackendName;
    finally
      FGuard.Leave;
    end;
    while not Terminated do
    begin
      if TakeRefreshRequest or not GetPaused then
      begin
        try
          SampleOnce(LSource, LInspector);
        except
          on E: Exception do
            PostError(E.Message);
        end;
      end;
      FWake.WaitFor(GetIntervalMs);
    end;
  finally
    LInspector.Free;
  end;
end;

end.
