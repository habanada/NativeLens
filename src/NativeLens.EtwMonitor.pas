// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.EtwMonitor;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs,
  NativeProcesses.NtApi.Provider, NativeProcesses.NtApi.Ntdll,
  NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.Coordinator,
  NativeProcesses.Monitoring.Pipeline,
  NativeTrace.Events, NativeTrace.Records, NativeTrace.Session, NativeTrace.Consumer,
  NativeTrace.SystemProviders, NativeTrace.Runtime;

type
  TEtwSource = (esProcess, esFile, esNetwork, esRegistry);
  TEtwSources = set of TEtwSource;

  TObservationList = TArray<TNativeProcessObservation>;

  TEtwHealth = record
    Generation: UInt64;
    Restarts: UInt64;
    EtwEventsLost: UInt64;
    TraceQueueDropped: UInt64;
    ObservationsPending: Integer;
    ObservationsDropped: UInt64;
    DispatchDropped: UInt64;
  end;

  TEtwObservationsEvent = reference to procedure(const AObservations: TObservationList;
    const AHealth: TEtwHealth);
  TEtwStateEvent = reference to procedure(const AMessage: string);

  // System-provider transport for the selected sources. Implements the runtime
  // backend contract so TNativeTraceRuntime provides restart and recovery.
  TLensEtwBackend = class(TInterfacedObject, INativeTraceRuntimeBackend)
  private
    FSessionName: string;
    FSources: TEtwSources;
    FQueueCapacity: Integer;
    FOnEvent: TNativeTraceEventHandler;
    FSession: TNativeTraceSession;
    FConsumer: TNativeTraceConsumer;
  public
    constructor Create(const ASessionName: string; const ASources: TEtwSources;
      const AQueueCapacity: Integer; const AOnEvent: TNativeTraceEventHandler);
    destructor Destroy; override;
    procedure Start;
    procedure Stop;
    function Healthy: Boolean;
    function Session: TNativeTraceSession;
    function Consumer: TNativeTraceConsumer;
  end;

  // Owns the ETW session, consumer and observation pipeline on one worker
  // thread (Tick/Poll are driven from this thread only) and hands batches to
  // the UI thread through TThread.Queue.
  TEtwMonitor = class(TThread)
  private
    FWake: TEvent;
    FSources: TEtwSources;
    FOnObservations: TEtwObservationsEvent;
    FOnState: TEtwStateEvent;
    procedure PostState(const AMessage: string);
    procedure PostObservations(const AObservations: TObservationList;
      const AHealth: TEtwHealth);
  protected
    procedure Execute; override;
  public
    constructor Create(const ASources: TEtwSources;
      const AOnObservations: TEtwObservationsEvent; const AOnState: TEtwStateEvent);
    destructor Destroy; override;
    procedure Shutdown;
  end;

implementation

const
  EtwQueueCapacity = 32768;
  DrainBatch = 8192;
  PollIntervalMs = 1000;
  LoopWaitMs = 100;

function ActiveProcessorCount(AGroup: Word): Cardinal; stdcall;
  external 'kernel32.dll' name 'GetActiveProcessorCount';

constructor TLensEtwBackend.Create(const ASessionName: string; const ASources: TEtwSources;
  const AQueueCapacity: Integer; const AOnEvent: TNativeTraceEventHandler);
begin
  inherited Create;
  FSessionName := ASessionName;
  FSources := ASources;
  FQueueCapacity := AQueueCapacity;
  FOnEvent := AOnEvent;
end;

destructor TLensEtwBackend.Destroy;
begin
  try
    Stop;
  except
  end;
  inherited;
end;

procedure TLensEtwBackend.Start;
var
  LKeywords: UInt64;
begin
  if (FSession <> nil) or (FConsumer <> nil) then
    raise ENativeTraceState.Create('ETW transport already started');
  FSession := TNativeTraceSession.Create(FSessionName, TNativeTraceSessionKind.SystemProvider);
  try
    FSession.Start;
    if esProcess in FSources then
      FSession.EnableProvider(NativeTraceSystemProcessProviderGuid,
        NativeTraceSystemProcessKwGeneral or NativeTraceSystemProcessKwThread or
        NativeTraceSystemProcessKwLoader);
    if (esFile in FSources) or (esNetwork in FSources) then
    begin
      LKeywords := 0;
      if esFile in FSources then
        LKeywords := LKeywords or NativeTraceSystemIoKwFileName or NativeTraceSystemIoKwFile or
          NativeTraceSystemIoKwFileInit;
      if esNetwork in FSources then
        LKeywords := LKeywords or NativeTraceSystemIoKwNetwork;
      FSession.EnableProvider(NativeTraceSystemIoProviderGuid, LKeywords);
    end;
    if esRegistry in FSources then
      FSession.EnableProvider(NativeTraceSystemRegistryProviderGuid,
        NativeTraceSystemRegistryKwGeneral);
    FConsumer := TNativeTraceConsumer.Create(FSession.SessionName, FQueueCapacity);
    FConsumer.HeaderFilter :=
      function(const AHeader: TTraceEventHeader): Boolean
      begin
        Result := TNativeProcessTracePipeline.IsResourceTraceCandidate(AHeader);
      end;
    FConsumer.OnEvent := FOnEvent;
    FConsumer.Start;
  except
    try
      Stop;
    except
    end;
    raise;
  end;
end;

procedure TLensEtwBackend.Stop;
var
  LError: string;
begin
  LError := '';
  if FConsumer <> nil then
  begin
    try
      FConsumer.Stop;
    except
      on E: Exception do LError := E.Message;
    end;
    FreeAndNil(FConsumer);
  end;
  if FSession <> nil then
  begin
    try
      FSession.Stop;
    except
      on E: ENativeTraceSession do
        if (E.ErrorCode <> 4201) and (E.ErrorCode <> 4200) then LError := E.Message;
      on E: Exception do LError := E.Message;
    end;
    FreeAndNil(FSession);
  end;
  if LError <> '' then
    raise ENativeTraceState.Create('ETW transport cleanup failed: ' + LError);
end;

function TLensEtwBackend.Healthy: Boolean;
var
  LStats: TNativeTraceConsumerStats;
begin
  Result := (FSession <> nil) and (FConsumer <> nil) and FSession.Running and FConsumer.Running;
  if not Result then
    Exit;
  FSession.GetStatistics;
  LStats := FConsumer.Snapshot;
  Result := not LStats.ProcessThreadExited;
end;

function TLensEtwBackend.Session: TNativeTraceSession;
begin
  Result := FSession;
end;

function TLensEtwBackend.Consumer: TNativeTraceConsumer;
begin
  Result := FConsumer;
end;

constructor TEtwMonitor.Create(const ASources: TEtwSources;
  const AOnObservations: TEtwObservationsEvent; const AOnState: TEtwStateEvent);
begin
  // Not created suspended: TThread starts itself in AfterConstruction.
  inherited Create(False);
  FWake := TEvent.Create(nil, False, False, '');
  FSources := ASources;
  FOnObservations := AOnObservations;
  FOnState := AOnState;
end;

destructor TEtwMonitor.Destroy;
begin
  Shutdown;
  FWake.Free;
  inherited;
end;

procedure TEtwMonitor.Shutdown;
begin
  if Terminated then
    Exit;
  Terminate;
  FWake.SetEvent;
  WaitFor;
  TThread.RemoveQueuedEvents(Self);
  FOnObservations := nil;
  FOnState := nil;
end;

procedure TEtwMonitor.PostState(const AMessage: string);
var
  LOnState: TEtwStateEvent;
begin
  LOnState := FOnState;
  if Assigned(LOnState) then
    Queue(
      procedure
      begin
        LOnState(AMessage);
      end);
end;

// Parameters are copied per call, so a queued callback never sees values that
// the worker loop overwrites in the next iteration.
procedure TEtwMonitor.PostObservations(const AObservations: TObservationList;
  const AHealth: TEtwHealth);
var
  LOnObservations: TEtwObservationsEvent;
begin
  LOnObservations := FOnObservations;
  if Assigned(LOnObservations) then
    Queue(
      procedure
      begin
        LOnObservations(AObservations, AHealth);
      end);
end;

procedure TEtwMonitor.Execute;
var
  LCoordinator: TNativeProcessCoordinator;
  LPipeline: TNativeProcessTracePipeline;
  LRuntime: TNativeTraceRuntime;
  LProcessors: Cardinal;
  LTick: TNativeTraceRuntimeTick;
  LObservations: TObservationList;
  LDiagnostics: TNativePipelineDiagnostics;
  LHealth: TEtwHealth;
  LNextPoll: UInt64;
  LPolled: Boolean;
begin
  LCoordinator := nil;
  LPipeline := nil;
  LRuntime := nil;
  try
    try
      LProcessors := ActiveProcessorCount($FFFF);
      if LProcessors = 0 then
        raise Exception.Create('Unable to query logical processor count');
      LCoordinator := TNativeProcessCoordinator.Create(
        TNativeProcessSnapshotSource.Create(TNtdllSystemInformation.Create), LProcessors);
      // Registry events carry emitter PIDs, so header PIDs are accepted and the
      // pipeline keeps their attribution provisional.
      LPipeline := TNativeProcessTracePipeline.Create(LCoordinator, True, EtwQueueCapacity, True);
      LRuntime := TNativeTraceRuntime.Create(TLensEtwBackend.Create(
        'NativeLens_' + IntToStr(GetCurrentProcessId), FSources, EtwQueueCapacity,
        procedure(const AEvent: TNativeTraceEvent)
        begin
          LPipeline.Consume(AEvent);
        end));
      LRuntime.Start;
      LCoordinator.Reconcile;
    except
      on E: Exception do
      begin
        PostState('ETW unavailable: ' + E.Message + ' (administrator rights are usually required)');
        Exit;
      end;
    end;
    PostState('ETW running');
    LNextPoll := GetTickCount64 + PollIntervalMs;
    try
      while not Terminated do
      begin
        FWake.WaitFor(LoopWaitMs);
        if Terminated then
          Break;
        try
          LPolled := GetTickCount64 >= LNextPoll;
          if LPolled then
          begin
            LNextPoll := GetTickCount64 + PollIntervalMs;
            LTick := LRuntime.Tick;
            if LTick = rtFailed then
            begin
              PostState('ETW recovery failed: ' + LRuntime.LastError);
              Break;
            end;
            if LTick = rtWaiting then
            begin
              PostState('ETW recovery pending: ' + LRuntime.LastError);
              LCoordinator.Reconcile;
              Continue;
            end;
            if LTick = rtRecovered then
              PostState('ETW recovered');
            LPipeline.Poll(LRuntime.Consumer, LRuntime.Session);
          end;
          LObservations := LPipeline.DrainObservations(DrainBatch);
          if (Length(LObservations) = 0) and not LPolled then
            Continue;
          LDiagnostics := LPipeline.Diagnostics(LRuntime.Consumer, LRuntime.Session);
          LHealth.Generation := LDiagnostics.Trace.SessionGeneration;
          LHealth.Restarts := LRuntime.RestartCount;
          LHealth.EtwEventsLost := LDiagnostics.Trace.EventsLost;
          LHealth.TraceQueueDropped := LDiagnostics.Trace.QueueDropped;
          LHealth.ObservationsPending := LDiagnostics.Observations.Pending;
          LHealth.ObservationsDropped := LDiagnostics.Observations.Dropped;
          LHealth.DispatchDropped := LDiagnostics.Subscriptions.QueueDropped +
            LDiagnostics.Subscriptions.SubscriberQueueDropped;
          PostObservations(LObservations, LHealth);
        except
          on E: Exception do
          begin
            PostState('ETW poll failed: ' + E.Message);
            LCoordinator.Reconcile;
          end;
        end;
      end;
    finally
      LRuntime.Stop;
    end;
  finally
    LRuntime.Free;
    LPipeline.Free;
    LCoordinator.Free;
  end;
end;

end.
