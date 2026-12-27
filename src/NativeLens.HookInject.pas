// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HookInject;

{
  Injects NativeMemoryHooks.dll (the MinHook-based hook DLL from UnifiedTrace) into
  an arbitrary running AMD64 process and activates its inline hooks on
  NtProtectVirtualMemory, NtAllocateVirtualMemory and NtMapViewOfSection.

  After injection the DLL publishes events via ETW provider
  {2DE8642B-29A1-492A-88B2-5CFCE130C0A4} (HookWire.HookProvider). Feed the events
  to TraceListener.AcceptHook as described in Gemeinsamer_Ablauf.md.

  Injection technique (two CreateRemoteThread calls, no shellcode):
    Step 1  CreateRemoteThread(target, LoadLibraryW, DllPath)
              kernel32!LoadLibraryW is at the same RVA in every 64-bit process.
              Thread exit code = HMODULE in the target (the remote base address).
    Step 2  Load the DLL locally, compute offset = GetProcAddress(hLocal,'HookStart') - hLocal,
            FreeLibrary(hLocal), then
              CreateRemoteThread(target, remote_base + offset, nil)
            This calls HookStart() in the target context. HookStart installs the
            MinHook trampolines and sets the active flag.

  Eject:
    PauseHooks via CreateRemoteThread, then FreeLibrary via CreateRemoteThread.
    MinHook keeps its trampolines allocated for the lifetime of the process; they
    contain no references to the DLL image so a FreeLibrary is safe, but the
    trampolines stay in memory. Full cleanup requires the target process to exit.

  Constraints:
    - Both injector and target must be 64-bit (AMD64).
    - Requires PROCESS_CREATE_THREAD + PROCESS_VM_* on the target handle.
      For system processes SeDebugPrivilege must be held by the host.
    - NativeMemoryHooks.dll must have been built beforehand (see
      UnifiedTrace\NativeMemoryHooks\CMakeLists.txt) and the path must be
      absolute so the target's working directory doesn't matter.
    - Only one injection per process: HookStart is not idempotent; calling it
      twice will return an error from MinHook.
}

interface

uses
  Winapi.Windows, Winapi.PsAPI, System.SysUtils, System.IOUtils;

{$IFNDEF WIN64}
  {$MESSAGE FATAL 'NativeLens.HookInject requires the 64-bit compiler (Win64 target).'}
{$ENDIF}

type
  THookInjectResult = record
    Done: Boolean;
    Error: Cardinal;
    Text: string;
  end;

  // One injection session for one target PID. Create, call InjectAndStart once,
  // keep the instance alive while you consume ETW events (the DLL lives in the
  // target regardless, but the instance holds the remote base address for eject).
  // Free (or call PauseAndEject) when done.
  THookInjection = class
  private
    FPid: Cardinal;
    FDllPath: string;
    FProcess: THandle;
    FRemoteBase: NativeUInt;   // HMODULE in the target; 0 until InjectAndStart succeeds
    // Runs AFnAddr in the target with AFnAddr(AArg). Returns the thread exit code
    // (= return value of the function for cdecl/stdcall single-pointer functions).
    // Waits up to ATimeoutMs ms. Raises on timeout or OS error.
    function RemoteCall(AFnAddr: Pointer; AArg: Pointer;
      ATimeoutMs: Cardinal = 10000): Cardinal;
    // Loads the DLL locally, looks up AExportName, returns its byte offset from the
    // module base, then unloads the local copy. The same offset plus FRemoteBase gives
    // the function address in the target. Returns False on any failure.
    function ExportOffset(const AExportName: string; out AOffset: NativeUInt): Boolean;
    // After LoadLibraryW in the target, EnumProcessModules gives us the actual 64-bit
    // module base (GetExitCodeThread is only 32-bit and would truncate it on Win64).
    function FindRemoteModuleBase(const ADllName: string): NativeUInt;
    function MakeResult(ADone: Boolean; const AText: string;
      AError: Cardinal = 0): THookInjectResult;
  public
    constructor Create(APid: Cardinal; const ADllPath: string);
    destructor Destroy; override;

    // Inject the DLL and call HookStart in the target. Must be called exactly once.
    function InjectAndStart: THookInjectResult;

    // Call HookPause and then FreeLibrary in the target. The DLL's trampolines
    // remain allocated in the target but the hooks are disabled. The object is
    // reset to the pre-inject state afterwards.
    function PauseAndEject: THookInjectResult;

    function IsInjected: Boolean;
    property Pid: Cardinal read FPid;
    property DllPath: string read FDllPath;
    // HMODULE of the DLL in the target process (0 when not injected).
    property RemoteBase: NativeUInt read FRemoteBase;
  end;

implementation

const
  RequiredAccess =
    PROCESS_CREATE_THREAD or
    PROCESS_QUERY_INFORMATION or
    PROCESS_VM_OPERATION or
    PROCESS_VM_WRITE or
    PROCESS_VM_READ;

function THookInjection.MakeResult(ADone: Boolean; const AText: string;
  AError: Cardinal = 0): THookInjectResult;
begin
  Result.Done := ADone;
  Result.Error := AError;
  if ADone then
    Result.Text := AText
  else if AError <> 0 then
    Result.Text := Format('%s (error %d: %s)', [AText, AError, SysErrorMessage(AError)])
  else
    Result.Text := AText;
end;

constructor THookInjection.Create(APid: Cardinal; const ADllPath: string);
begin
  inherited Create;
  FPid := APid;
  FDllPath := ADllPath;
  FProcess := 0;
  FRemoteBase := 0;
end;

destructor THookInjection.Destroy;
begin
  if FProcess <> 0 then
  begin
    CloseHandle(FProcess);
    FProcess := 0;
  end;
  inherited Destroy;
end;

function THookInjection.IsInjected: Boolean;
begin
  Result := FRemoteBase <> 0;
end;

function THookInjection.RemoteCall(AFnAddr: Pointer; AArg: Pointer;
  ATimeoutMs: Cardinal): Cardinal;
var
  LThread: THandle;
  LWait: Cardinal;
begin
  if AFnAddr = nil then
    raise EArgumentException.Create('RemoteCall: nil function address');
  LThread := CreateRemoteThread(FProcess, nil, 0,
    TFNThreadStartRoutine(AFnAddr), AArg, 0, nil);
  if LThread = 0 then
    RaiseLastOSError;
  try
    LWait := WaitForSingleObject(LThread, ATimeoutMs);
    if LWait = WAIT_TIMEOUT then
      raise ETimeout.CreateFmt('Remote thread did not return within %d ms', [ATimeoutMs]);
    if LWait <> WAIT_OBJECT_0 then
      RaiseLastOSError;
    if not GetExitCodeThread(LThread, Result) then
      RaiseLastOSError;
  finally
    CloseHandle(LThread);
  end;
end;

function THookInjection.FindRemoteModuleBase(const ADllName: string): NativeUInt;
var
  LModules: array of HMODULE;
  LCount, LNeeded: DWORD;
  I, LTry: Integer;
  LName: array[0..MAX_PATH] of Char;
begin
  // The module list in the target may not be updated immediately after
  // LoadLibraryW returns. Retry up to 5 times with 100 ms between attempts.
  for LTry := 1 to 5 do
  begin
    Result := 0;
    SetLength(LModules, 512);
    if EnumProcessModules(FProcess, @LModules[0],
      Length(LModules) * SizeOf(HMODULE), LNeeded) then
    begin
      LCount := LNeeded div SizeOf(HMODULE);
      if LCount > Cardinal(Length(LModules)) then
      begin
        SetLength(LModules, LCount);
        if not EnumProcessModules(FProcess, @LModules[0],
          Length(LModules) * SizeOf(HMODULE), LNeeded) then
          LCount := 0
        else
          LCount := LNeeded div SizeOf(HMODULE);
      end;
      for I := 0 to Integer(LCount) - 1 do
      begin
        if LModules[I] = 0 then Continue;
        if GetModuleFileNameEx(FProcess, LModules[I], LName, MAX_PATH) = 0 then Continue;
        if SameText(TPath.GetFileName(string(LName)), ADllName) then
        begin
          Result := NativeUInt(LModules[I]);
          Exit;
        end;
      end;
    end;
    if LTry < 5 then Sleep(100);
  end;
end;

function THookInjection.ExportOffset(const AExportName: string;
  out AOffset: NativeUInt): Boolean;
var
  LLocal: HMODULE;
  LFn: Pointer;
begin
  Result := False;
  AOffset := 0;
  LLocal := LoadLibraryEx(PChar(FDllPath), 0, DONT_RESOLVE_DLL_REFERENCES);
  if LLocal = 0 then
    Exit;
  try
    LFn := GetProcAddress(LLocal, PAnsiChar(AnsiString(AExportName)));
    if LFn = nil then
      Exit;
    AOffset := NativeUInt(LFn) - NativeUInt(LLocal);
    Result := True;
  finally
    FreeLibrary(LLocal);
  end;
end;

function THookInjection.InjectAndStart: THookInjectResult;
var
  LPathBytes: TBytes;
  LPathSize: NativeUInt;
  LRemoteMem: Pointer;
  LWritten: NativeUInt;
  LLoadResult: Cardinal;      // non-zero = LoadLibraryW succeeded (low 32 bits only, used as bool)
  LHookStartOffset: NativeUInt;
  LHookStartAddr: Pointer;
  LStartResult: Cardinal;
begin
  if FRemoteBase <> 0 then
  begin
    Result := MakeResult(False, 'Already injected into PID ' + FPid.ToString);
    Exit;
  end;
  if FPid = 0 then
  begin
    Result := MakeResult(False, 'PID 0 is not a valid target');
    Exit;
  end;
  if not FileExists(FDllPath) then
  begin
    Result := MakeResult(False, 'DLL not found: ' + FDllPath, ERROR_FILE_NOT_FOUND);
    Exit;
  end;

  // Open the target process
  if FProcess = 0 then
    FProcess := OpenProcess(RequiredAccess, False, FPid);
  if FProcess = 0 then
  begin
    Result := MakeResult(False, 'OpenProcess failed for PID ' + FPid.ToString, GetLastError);
    Exit;
  end;

  // --- Step 1: LoadLibraryW in the target ---
  // Write the DLL path as a UTF-16 string into the target's address space.
  LPathBytes := TEncoding.Unicode.GetBytes(FDllPath + #0);
  LPathSize := NativeUInt(Length(LPathBytes));
  LRemoteMem := VirtualAllocEx(FProcess, nil, LPathSize,
    MEM_COMMIT or MEM_RESERVE, PAGE_READWRITE);
  if LRemoteMem = nil then
  begin
    Result := MakeResult(False, 'VirtualAllocEx for DLL path failed', GetLastError);
    Exit;
  end;
  try
    if not WriteProcessMemory(FProcess, LRemoteMem, @LPathBytes[0],
      LPathSize, LWritten) or (LWritten <> LPathSize) then
    begin
      Result := MakeResult(False, 'WriteProcessMemory for DLL path failed', GetLastError);
      Exit;
    end;
    // kernel32!LoadLibraryW has the same RVA in all 64-bit processes (same OS image,
    // ASLR uses the same slide per session for well-known DLLs).
    try
      LLoadResult := RemoteCall(
        GetProcAddress(GetModuleHandle('kernel32.dll'), 'LoadLibraryW'),
        LRemoteMem);
    except
      on E: Exception do
      begin
        Result := MakeResult(False, 'LoadLibraryW in target failed: ' + E.Message);
        Exit;
      end;
    end;
    if LLoadResult = 0 then
    begin
      Result := MakeResult(False,
        'LoadLibraryW returned NULL in the target — check that the DLL and the ' +
        'target are both 64-bit and that all DLL dependencies (MinHook) are present');
      Exit;
    end;
    // GetExitCodeThread gives only 32 bits; use EnumProcessModules to get the actual
    // 64-bit HMODULE in the target's address space.
    FRemoteBase := FindRemoteModuleBase(TPath.GetFileName(FDllPath));
    if FRemoteBase = 0 then
    begin
      Result := MakeResult(False,
        'DLL was loaded (LoadLibraryW non-zero) but could not be found via ' +
        'EnumProcessModules — module list may not have refreshed yet');
      Exit;
    end;
  finally
    // LoadLibraryW has copied the path into its own storage; free the remote buffer.
    VirtualFreeEx(FProcess, LRemoteMem, 0, MEM_RELEASE);
  end;

  // --- Step 2: HookStart in the target ---
  // The DLL is now loaded but hooks are not yet active.
  // Find HookStart's offset in the DLL image (locally, without resolving deps).
  if not ExportOffset('HookStart', LHookStartOffset) then
  begin
    // DLL is loaded in the target but cannot be used; it is unloaded now.
    try
      RemoteCall(GetProcAddress(GetModuleHandle('kernel32.dll'), 'FreeLibrary'),
        Pointer(FRemoteBase));
    except end;
    FRemoteBase := 0;
    Result := MakeResult(False,
      'Could not resolve HookStart export in ' + FDllPath +
      ' — DLL may be a different build');
    Exit;
  end;
  LHookStartAddr := Pointer(FRemoteBase + LHookStartOffset);
  try
    LStartResult := RemoteCall(LHookStartAddr, nil);
  except
    on E: Exception do
    begin
      try
        RemoteCall(GetProcAddress(GetModuleHandle('kernel32.dll'), 'FreeLibrary'),
          Pointer(FRemoteBase));
      except end;
      FRemoteBase := 0;
      Result := MakeResult(False, 'HookStart in target failed: ' + E.Message);
      Exit;
    end;
  end;
  if LStartResult <> 0 then
  begin
    // HookStart returns the MinHook status code on failure (non-zero = error).
    // HookDll cleans up the pipe/event on its own; the wrapper DLL is unloaded.
    // NativeMemoryHooks.dll stays in the target (MinHook trampolines may already
    // be allocated even when HookStart returns an error code).
    try
      RemoteCall(GetProcAddress(GetModuleHandle('kernel32.dll'), 'FreeLibrary'),
        Pointer(FRemoteBase));
    except end;
    FRemoteBase := 0;
    Result := MakeResult(False,
      Format('HookStart returned error %d in the target — MinHook installation failed ' +
        '(another debugger or hook engine may already own these functions)',
        [LStartResult]));
    Exit;
  end;

  Result := MakeResult(True,
    Format('Hooks active in PID %d (DLL base 0x%x)', [FPid, FRemoteBase]));
end;

function THookInjection.PauseAndEject: THookInjectResult;
var
  LPauseOffset: NativeUInt;
  LPauseAddr: Pointer;
  LFreeAddr: Pointer;
begin
  if FRemoteBase = 0 then
  begin
    Result := MakeResult(False, 'Not injected; nothing to eject');
    Exit;
  end;

  // Pause: HookPause disables the C++ hooks, drains all remaining events, sends
  // a Bye record to the host, flushes the pipe, and waits for the pump thread
  // to exit before returning. After RemoteCall returns, no code from
  // NativeLensHook.dll is executing anywhere in the target.
  // HookPause itself may take up to 7 s (5 s drain timeout + 2 s CancelIo
  // fallback), so the remote call gets 15 s.
  if ExportOffset('HookPause', LPauseOffset) then
  begin
    LPauseAddr := Pointer(FRemoteBase + LPauseOffset);
    try
      RemoteCall(LPauseAddr, nil, 15000);
    except
      // Log but do not abort: proceed with FreeLibrary regardless
    end;
    // Extra margin for OS thread scheduling before the DLL image is unmapped.
    Sleep(200);
  end;

  // FreeLibrary: pass the HMODULE as the argument
  LFreeAddr := GetProcAddress(GetModuleHandle('kernel32.dll'), 'FreeLibrary');
  try
    RemoteCall(LFreeAddr, Pointer(FRemoteBase));
  except
    on E: Exception do
    begin
      Result := MakeResult(False, 'FreeLibrary in target failed: ' + E.Message);
      Exit;
    end;
  end;

  // Note: MinHook trampolines remain allocated in the target for safety
  // (they may still be referenced by concurrently running threads).
  // The hooks are disabled; the trampolines are dead code at this point.
  FRemoteBase := 0;
  Result := MakeResult(True,
    Format('DLL unloaded from PID %d (trampolines remain allocated)', [FPid]));
end;

end.
