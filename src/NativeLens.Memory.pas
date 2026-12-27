// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Memory;

interface

uses
  Winapi.Windows, Winapi.PsAPI, System.SysUtils, System.Classes,
  System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots, NativeProcesses.Memory,
  NativeProcesses.NtApi.Memory, NativeProcesses.NtApi.NtdllMemory,
  NativeLens.Jobs, NativeLens.Modules, NativeLens.VclThunks;

type
  TMemoryFlag = (mfNone, mfPrivateExecutable, mfPrivateRwx, mfUnnamedMappedExecutable,
    mfWritableImage);

  TMemoryRow = record
    BaseAddress: UInt64;
    RegionSize: UInt64;
    AllocationBase: UInt64;
    State: Cardinal;
    Protect: Cardinal;
    MemType: Cardinal;
    MappedName: string;
    Flag: TMemoryFlag;
    // a private RWX page that is an instance block of the Delphi VCL (window thunks) whose code jumps into a
    // loaded module: see NativeLens.VclThunks
    VclThunks: Boolean;
  end;

  TMemoryList = TArray<TMemoryRow>;

  TMemoryLoadedEvent = reference to procedure(const AIdentity: TNativeProcessIdentity;
    const ARows: TMemoryList; const ASuccess: Boolean; const AMessage: string);

  // Walks the virtual address space of one process on the shared worker pool and
  // delivers only the newest request. Regions are flagged when they match the
  // usual shapes of injected code.
  TMemoryLoader = class
  private
    FPool: TJobPool;
    FToken: ILoaderToken;
    FOnLoaded: TMemoryLoadedEvent;
  public
    constructor Create(const APool: TJobPool; const AOnLoaded: TMemoryLoadedEvent);
    destructor Destroy; override;
    procedure Request(const AIdentity: TNativeProcessIdentity);
    procedure Shutdown;
  end;

// Synchronous address-space walk for worker threads.
function CaptureMemoryMap(const AIdentity: TNativeProcessIdentity; const AContinue: TFunc<Boolean>;
  out ARows: TMemoryList; out AMessage: string): Boolean;
// The start address of a thread, asked of the thread itself (NtQueryInformationThread, ThreadQuerySetWin32StartAddress). The system snapshot has 0 there when the program does not run
// as administrator (Windows 11); the thread can be asked anyway. 0: the thread is gone or may not be asked.
function ThreadStartOf(const AThreadId: NativeUInt): UInt64;
// Fills in the start address of every thread whose snapshot value is 0 (see ThreadStartOf)
procedure ResolveThreadStarts(var AThreads: TArray<TNativeThreadInfo>);
function MemoryStateText(const AState: Cardinal): string;
function MemoryTypeText(const AType: Cardinal): string;
function MemoryProtectText(const AProtect: Cardinal): string;
function MemoryFlagText(const AFlag: TMemoryFlag): string;
// the flag text of a row, naming the VCL window thunks
function MemoryRowFlagText(const ARow: TMemoryRow): string;
// RWX or an executable mapping without a file, not the window thunks of the VCL: shown highlighted
function IsSuspiciousRegion(const ARow: TMemoryRow): Boolean;

implementation

type
  TNtQueryInformationThread = function(AThread: THandle; AInfoClass: ULONG; AInfo: Pointer; ALength: ULONG; AReturnLength: PULONG): Longint; stdcall;

// not declared in Winapi.Windows of every Delphi version
function OpenThreadApi(ADesiredAccess: DWORD; AInheritHandle: BOOL; AThreadId: DWORD): THandle; stdcall; external kernel32 name 'OpenThread';

function ThreadStartOf(const AThreadId: NativeUInt): UInt64;
const
  ThreadQuerySetWin32StartAddress = 9;
  ThreadQueryInformation = $0040;
  ThreadQueryLimitedInformation = $0800;
var
  LHandle: THandle;
  LAccess: DWORD;
  LAddress: NativeUInt;
  LQuery: TNtQueryInformationThread;
begin
  Result := 0;
  LQuery := GetProcAddress(GetModuleHandle('ntdll.dll'), 'NtQueryInformationThread');
  if not Assigned(LQuery) then
    Exit;
  // the opening with THREAD_QUERY_LIMITED_INFORMATION succeeds, but the query then answers "access denied" (checked: status C0000022); only THREAD_QUERY_INFORMATION
  // gives the address. The limited right stays as a second try.
  for LAccess in [ThreadQueryInformation, ThreadQueryLimitedInformation] do
  begin
    LHandle := OpenThreadApi(LAccess, False, Cardinal(AThreadId));
    if LHandle = 0 then
      Continue;
    try
      LAddress := 0;
      if LQuery(LHandle, ThreadQuerySetWin32StartAddress, @LAddress, SizeOf(LAddress), nil) >= 0 then
      begin
        Result := UInt64(LAddress);
        Exit;
      end;
    finally
      CloseHandle(LHandle);
    end;
  end;
end;

procedure ResolveThreadStarts(var AThreads: TArray<TNativeThreadInfo>);
var
  I: Integer;
begin
  for I := 0 to High(AThreads) do
    if AThreads[I].StartAddress = 0 then
      AThreads[I].StartAddress := NativeUInt(ThreadStartOf(AThreads[I].ThreadId));
end;

const
  MemCommit = $1000;
  MemReserve = $2000;
  MemFree = $10000;
  MemPrivate = $20000;
  MemMapped = $40000;
  MemImage = $1000000;
  MaxRegions = 400000;

function IsExecutable(const AProtect: Cardinal): Boolean;
begin
  Result := (AProtect and $F0) <> 0;
end;

function MemoryStateText(const AState: Cardinal): string;
begin
  case AState of
    MemCommit: Result := 'Commit';
    MemReserve: Result := 'Reserve';
    MemFree: Result := 'Free';
  else
    Result := '0x' + IntToHex(AState, 1);
  end;
end;

function MemoryTypeText(const AType: Cardinal): string;
begin
  case AType of
    MemPrivate: Result := 'Private';
    MemMapped: Result := 'Mapped';
    MemImage: Result := 'Image';
    0: Result := '';
  else
    Result := '0x' + IntToHex(AType, 1);
  end;
end;

function MemoryProtectText(const AProtect: Cardinal): string;
begin
  case AProtect and $FF of
    $01: Result := '---';
    $02: Result := 'R--';
    $04: Result := 'RW-';
    $08: Result := 'RWC';
    $10: Result := '--X';
    $20: Result := 'R-X';
    $40: Result := 'RWX';
    $80: Result := 'RCX';
  else
    Result := '';
  end;
  if (AProtect and $100) <> 0 then
    Result := Result + ' G';
end;

function MemoryFlagText(const AFlag: TMemoryFlag): string;
begin
  case AFlag of
    mfPrivateExecutable: Result := 'Private executable memory';
    mfPrivateRwx: Result := 'Private RWX memory';
    mfUnnamedMappedExecutable: Result := 'Executable mapping without a file';
    mfWritableImage: Result := 'Writable executable image';
  else
    Result := '';
  end;
end;

function MemoryRowFlagText(const ARow: TMemoryRow): string;
begin
  if ARow.VclThunks then
    Result := 'Private RWX memory: Delphi VCL window thunks'
  else
    Result := MemoryFlagText(ARow.Flag);
end;

function IsSuspiciousRegion(const ARow: TMemoryRow): Boolean;
begin
  Result := (ARow.Flag in [mfPrivateRwx, mfUnnamedMappedExecutable]) and not ARow.VclThunks;
end;

constructor TMemoryLoader.Create(const APool: TJobPool; const AOnLoaded: TMemoryLoadedEvent);
begin
  inherited Create;
  FPool := APool;
  FToken := TLoaderToken.Create;
  FOnLoaded := AOnLoaded;
end;

destructor TMemoryLoader.Destroy;
begin
  Shutdown;
  inherited;
end;

procedure TMemoryLoader.Shutdown;
begin
  if FToken <> nil then
    FToken.Deactivate;
  FOnLoaded := nil;
end;

// Walks the address space of one process. AContinue (optional) is polled every
// 1024 regions so a superseded request can stop early.
function CaptureMemoryMap(const AIdentity: TNativeProcessIdentity; const AContinue: TFunc<Boolean>;
  out ARows: TMemoryList; out AMessage: string): Boolean;
var
  LInspector: TNativeMemoryInspector;
  LProcess: THandle;
  LSystem: TSystemInfo;
  LRegion: TNativeMemoryRegion;
  LRow: TMemoryRow;
  LList: TList<TMemoryRow>;
  LNames: TDictionary<UInt64, string>;
  LAddress, LNext, LLimit: UInt64;
  LCount: Integer;
  LBuffer: array[0..MAX_PATH] of WideChar;
  LLength: Cardinal;
  LName: string;
  LPage: TBytes;
  LRead: SIZE_T;
  LTarget: UInt64;
  LThunks: TDictionary<Integer, UInt64>; // row index -> where the block code jumps
  LThunk: TPair<Integer, UInt64>;
  LImage: TMemoryRow;
  LIndex: Integer;
begin
  ARows := nil;
  AMessage := '';
  Result := False;
  LProcess := 0;
  LNames := TDictionary<UInt64, string>.Create;
  LThunks := TDictionary<Integer, UInt64>.Create;
  LList := TList<TMemoryRow>.Create;
  try
    try
      LProcess := OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ, False,
        Cardinal(AIdentity.ProcessId));
      if LProcess = 0 then
        raise Exception.CreateFmt('OpenProcess failed (error %d)', [GetLastError]);
      LInspector := TNativeMemoryInspector.Create(TNtdllMemoryQuery.Create);
      try
        GetNativeSystemInfo(LSystem);
        LLimit := UInt64(NativeUInt(LSystem.lpMaximumApplicationAddress));
        LAddress := 0;
        LCount := 0;
        while (LAddress < LLimit) and (LCount < MaxRegions) do
        begin
          if ((LCount and 1023) = 0) and Assigned(AContinue) and not AContinue() then
          begin
            AMessage := 'cancelled';
            Exit;
          end;
          try
            LRegion := LInspector.QueryRegion(LProcess, NativeUInt(LAddress));
          except
            Break;
          end;
          if LRegion.RegionSize = 0 then
            Break;
          LNext := UInt64(LRegion.BaseAddress) + UInt64(LRegion.RegionSize);
          if LNext <= LAddress then
            Break;
          if LRegion.State <> MemFree then
          begin
            LRow := Default(TMemoryRow);
            LRow.BaseAddress := LRegion.BaseAddress;
            LRow.RegionSize := LRegion.RegionSize;
            LRow.AllocationBase := LRegion.AllocationBase;
            LRow.State := LRegion.State;
            LRow.Protect := LRegion.Protect;
            LRow.MemType := LRegion.MemoryType;
            if (LRegion.MemoryType = MemImage) or (LRegion.MemoryType = MemMapped) then
            begin
              if not LNames.TryGetValue(LRegion.AllocationBase, LName) then
              begin
                LLength := GetMappedFileNameW(LProcess, Pointer(LRegion.BaseAddress), LBuffer,
                  Length(LBuffer));
                if LLength > 0 then
                  SetString(LName, PWideChar(@LBuffer[0]), LLength)
                else
                  LName := '';
                LNames.Add(LRegion.AllocationBase, LName);
              end;
              LRow.MappedName := LName;
            end;
            if (LRegion.State = MemCommit) and IsExecutable(LRegion.Protect) then
            begin
              if LRegion.MemoryType = MemPrivate then
              begin
                if (LRegion.Protect and $FF) = $40 then
                begin
                  LRow.Flag := mfPrivateRwx;
                  // a Delphi program: one page per instance block of the VCL; checked once the modules are known
                  if (LRegion.RegionSize = VclInstanceBlockSize) and (LRegion.AllocationBase = LRegion.BaseAddress) then
                  begin
                    SetLength(LPage, VclInstanceBlockSize);
                    if ReadProcessMemory(LProcess, Pointer(LRegion.BaseAddress), @LPage[0], VclInstanceBlockSize,
                      LRead) and (LRead = VclInstanceBlockSize) and
                      IsVclInstanceBlock(LPage, LRegion.BaseAddress, LTarget) then
                      LThunks.Add(LList.Count, LTarget);
                  end;
                end
                else
                  LRow.Flag := mfPrivateExecutable;
              end
              else if (LRegion.MemoryType = MemMapped) and (LRow.MappedName = '') then
                LRow.Flag := mfUnnamedMappedExecutable
              else if (LRegion.MemoryType = MemImage) and ((LRegion.Protect and $FF) = $40) then
                LRow.Flag := mfWritableImage;
            end;
            LList.Add(LRow);
          end;
          Inc(LCount);
          LAddress := LNext;
        end;
      finally
        LInspector.Free;
      end;
      // the thunks count as VCL only when their code jumps into a module loaded from a file (StdWndProc)
      for LThunk in LThunks do
        for LIndex := 0 to LList.Count - 1 do
        begin
          LImage := LList[LIndex];
          if (LImage.MemType = MemImage) and (LImage.MappedName <> '') and (LThunk.Value >= LImage.BaseAddress) and
             (LThunk.Value < LImage.BaseAddress + LImage.RegionSize) and IsExecutable(LImage.Protect) then
          begin
            LRow := LList[LThunk.Key];
            LRow.VclThunks := True;
            LList[LThunk.Key] := LRow;
            Break;
          end;
        end;
      ARows := LList.ToArray;
      Result := True;
    except
      on E: Exception do
      begin
        AMessage := E.Message;
        ARows := nil;
      end;
    end;
  finally
    if LProcess <> 0 then
      CloseHandle(LProcess);
    LNames.Free;
    LThunks.Free;
    LList.Free;
  end;
end;

procedure TMemoryLoader.Request(const AIdentity: TNativeProcessIdentity);
var
  LToken: ILoaderToken;
  LGeneration: Integer;
  LOnLoaded: TMemoryLoadedEvent;
begin
  LToken := FToken;
  LOnLoaded := FOnLoaded;
  LGeneration := LToken.NextGeneration;
  FPool.Submit(
    procedure
    var
      LRows: TMemoryList;
      LMessage: string;
      LOk: Boolean;
    begin
      LOk := CaptureMemoryMap(AIdentity,
        function: Boolean
        begin
          Result := LToken.IsCurrent(LGeneration);
        end, LRows, LMessage);
      System.Classes.TThread.Queue(nil,
        procedure
        begin
          if LToken.IsCurrent(LGeneration) and Assigned(LOnLoaded) then
            LOnLoaded(AIdentity, LRows, LOk, LMessage);
        end);
    end);
end;

end.
