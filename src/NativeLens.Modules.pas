// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Modules;

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Images,
  NativeProcesses.Monitoring.ImageSnapshots;

type
  TModuleList = TArray<TNativeImageInfo>;

  TModulesLoadedEvent = reference to procedure(const AIdentity: TNativeProcessIdentity;
    const AModules: TModuleList; const ASuccess: Boolean);

  // Shared between the loader and queued callbacks so a callback delivered
  // after Shutdown or after a newer request is dropped instead of running.
  ILoaderToken = interface
    ['{3C7B1F52-6E0A-4D9B-8B1E-2F4A9D7C5E10}']
    function NextGeneration: Integer;
    procedure Deactivate;
    function IsCurrent(const AGeneration: Integer): Boolean;
  end;

  TLoaderToken = class(TInterfacedObject, ILoaderToken)
  private
    FGeneration: Integer;
    FActive: Integer;
  public
    constructor Create;
    function NextGeneration: Integer;
    procedure Deactivate;
    function IsCurrent(const AGeneration: Integer): Boolean;
  end;

  // Captures the module list of one process at a time on a short-lived worker
  // thread and delivers the newest result on the UI thread.
  TModuleLoader = class
  private
    FToken: ILoaderToken;
    FOnLoaded: TModulesLoadedEvent;
  public
    constructor Create(const AOnLoaded: TModulesLoadedEvent);
    destructor Destroy; override;
    procedure Request(const AIdentity: TNativeProcessIdentity);
    procedure Shutdown;
  end;

implementation

constructor TLoaderToken.Create;
begin
  inherited Create;
  FActive := 1;
end;

function TLoaderToken.NextGeneration: Integer;
begin
  Result := TInterlocked.Increment(FGeneration);
end;

procedure TLoaderToken.Deactivate;
begin
  TInterlocked.Exchange(FActive, 0);
end;

function TLoaderToken.IsCurrent(const AGeneration: Integer): Boolean;
begin
  Result := (TInterlocked.CompareExchange(FActive, 0, 0) <> 0) and
    (TInterlocked.CompareExchange(FGeneration, 0, 0) = AGeneration);
end;

constructor TModuleLoader.Create(const AOnLoaded: TModulesLoadedEvent);
begin
  inherited Create;
  FToken := TLoaderToken.Create;
  FOnLoaded := AOnLoaded;
end;

destructor TModuleLoader.Destroy;
begin
  Shutdown;
  inherited;
end;

procedure TModuleLoader.Request(const AIdentity: TNativeProcessIdentity);
var
  LToken: ILoaderToken;
  LGeneration: Integer;
  LOnLoaded: TModulesLoadedEvent;
begin
  LToken := FToken;
  LOnLoaded := FOnLoaded;
  LGeneration := LToken.NextGeneration;
  TThread.CreateAnonymousThread(
    procedure
    var
      LSource: INativeImageSnapshotSource;
      LModules: TModuleList;
      LOk: Boolean;
    begin
      LModules := nil;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        LOk := LSource.TryCaptureProcess(AIdentity, LModules);
      except
        LOk := False;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if LToken.IsCurrent(LGeneration) and Assigned(LOnLoaded) then
            LOnLoaded(AIdentity, LModules, LOk);
        end);
    end).Start;
end;

procedure TModuleLoader.Shutdown;
begin
  if FToken <> nil then
    FToken.Deactivate;
  FOnLoaded := nil;
end;

end.
