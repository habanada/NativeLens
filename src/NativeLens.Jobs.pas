// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Jobs;

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections;

type
  TJobProc = reference to procedure;
  TJobErrorEvent = reference to procedure(const AMessage: string);

  // Shared with queued callbacks: once cleared, a callback that is delivered
  // after its owner was shut down becomes a no-op.
  IAliveFlag = interface
    ['{5B0C8E4A-2F3D-4A71-9C66-7E1D3B8A4F20}']
    function IsAlive: Boolean;
    procedure Clear;
  end;

  TAliveFlag = class(TInterfacedObject, IAliveFlag)
  private
    FAlive: Integer;
  public
    constructor Create;
    function IsAlive: Boolean;
    procedure Clear;
  end;

  TJobPool = class;

  TJobWorker = class(TThread)
  private
    FPool: TJobPool;
  protected
    procedure Execute; override;
  public
    constructor Create(const APool: TJobPool);
  end;

  // Fixed-size pool of worker threads that run queued procedures in FIFO order.
  // A job must never touch VCL objects; it hands results to the UI thread with
  // TThread.Queue. Shutdown drops jobs that have not started yet.
  TJobPool = class
  private
    FLock: TCriticalSection;
    FSignal: TSemaphore;
    FQueue: TQueue<TJobProc>;
    FWorkers: TObjectList<TJobWorker>;
    FStopping: Boolean;
    FRunning: Integer;
    FOnError: TJobErrorEvent;
    FAlive: IAliveFlag;
    function TryTake(out AJob: TJobProc): Boolean;
    procedure RunOne;
    function GetPending: Integer;
    function GetRunning: Integer;
    procedure ReportError(const AMessage: string);
  public
    constructor Create(const AWorkerCount: Integer; const AOnError: TJobErrorEvent = nil);
    destructor Destroy; override;
    function Submit(const AJob: TJobProc): Boolean;
    procedure ClearPending;
    procedure Shutdown;
    function Stopping: Boolean;
    property Pending: Integer read GetPending;
    property Running: Integer read GetRunning;
    property Alive: IAliveFlag read FAlive;
  end;

implementation

constructor TAliveFlag.Create;
begin
  inherited Create;
  FAlive := 1;
end;

function TAliveFlag.IsAlive: Boolean;
begin
  Result := TInterlocked.CompareExchange(FAlive, 0, 0) <> 0;
end;

procedure TAliveFlag.Clear;
begin
  TInterlocked.Exchange(FAlive, 0);
end;

constructor TJobWorker.Create(const APool: TJobPool);
begin
  // Started by TThread.AfterConstruction once the pool field is assigned.
  FPool := APool;
  inherited Create(False);
end;

procedure TJobWorker.Execute;
begin
  FPool.FSignal.WaitFor(INFINITE);
  while not FPool.Stopping do
  begin
    FPool.RunOne;
    FPool.FSignal.WaitFor(INFINITE);
  end;
end;

constructor TJobPool.Create(const AWorkerCount: Integer; const AOnError: TJobErrorEvent);
var
  I: Integer;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FSignal := TSemaphore.Create(nil, 0, MaxInt, '');
  FQueue := TQueue<TJobProc>.Create;
  FWorkers := TObjectList<TJobWorker>.Create(True);
  FOnError := AOnError;
  FAlive := TAliveFlag.Create;
  if AWorkerCount < 1 then
    raise EArgumentOutOfRangeException.Create('AWorkerCount');
  for I := 1 to AWorkerCount do
    FWorkers.Add(TJobWorker.Create(Self));
end;

destructor TJobPool.Destroy;
begin
  Shutdown;
  FWorkers.Free;
  FQueue.Free;
  FSignal.Free;
  FLock.Free;
  inherited;
end;

function TJobPool.Stopping: Boolean;
begin
  FLock.Enter;
  try
    Result := FStopping;
  finally
    FLock.Leave;
  end;
end;

function TJobPool.GetPending: Integer;
begin
  FLock.Enter;
  try
    Result := FQueue.Count;
  finally
    FLock.Leave;
  end;
end;

function TJobPool.GetRunning: Integer;
begin
  FLock.Enter;
  try
    Result := FRunning;
  finally
    FLock.Leave;
  end;
end;

function TJobPool.Submit(const AJob: TJobProc): Boolean;
begin
  FLock.Enter;
  try
    Result := not FStopping;
    if Result then
      FQueue.Enqueue(AJob);
  finally
    FLock.Leave;
  end;
  if Result then
    FSignal.Release;
end;

procedure TJobPool.ClearPending;
begin
  FLock.Enter;
  try
    // Each queued job holds one semaphore count; consume them so workers do not
    // wake for jobs that no longer exist.
    while FQueue.Count > 0 do
    begin
      FQueue.Dequeue;
      FSignal.WaitFor(0);
    end;
  finally
    FLock.Leave;
  end;
end;

function TJobPool.TryTake(out AJob: TJobProc): Boolean;
begin
  FLock.Enter;
  try
    Result := (not FStopping) and (FQueue.Count > 0);
    if Result then
    begin
      AJob := FQueue.Dequeue();
      Inc(FRunning);
    end;
  finally
    FLock.Leave;
  end;
end;

procedure TJobPool.ReportError(const AMessage: string);
var
  LOnError: TJobErrorEvent;
  LAlive: IAliveFlag;
begin
  LOnError := FOnError;
  LAlive := FAlive;
  if Assigned(LOnError) then
    TThread.Queue(nil,
      procedure
      begin
        if LAlive.IsAlive then
          LOnError(AMessage);
      end);
end;

procedure TJobPool.RunOne;
var
  LJob: TJobProc;
begin
  if not TryTake(LJob) then
    Exit;
  try
    try
      LJob();
    except
      on E: Exception do
        ReportError(E.ClassName + ': ' + E.Message);
    end;
  finally
    FLock.Enter;
    try
      Dec(FRunning);
    finally
      FLock.Leave;
    end;
  end;
end;

procedure TJobPool.Shutdown;
var
  LWorker: TJobWorker;
begin
  FAlive.Clear;
  FLock.Enter;
  try
    if FStopping then
      Exit;
    FStopping := True;
    FQueue.Clear;
  finally
    FLock.Leave;
  end;
  for LWorker in FWorkers do
    LWorker.Terminate;
  FSignal.Release(FWorkers.Count);
  for LWorker in FWorkers do
    LWorker.WaitFor;
  FAlive.Clear;
end;

end.
