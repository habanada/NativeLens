// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EmuWorker;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Runs the interpreters (NativeLens.Emu.X86 / .X64) in a process of their own: NativeLens.EmuWorker.exe, started with
//   * a job object: a limit for the memory of the process (the memory of the run + 512 MB), exactly one process, kill when the job is closed, no windows, clipboard, desktop or
//     system settings, and a limit of CPU time (the watchdog time + 30 s);
//   * a restricted token (all privileges removed, administrator groups made "deny only") and the LOW integrity level, so that the process can write only into the folder
//     "LocalLow" that the files for the exchange are in; when Windows refuses the token the process is started with the job object alone and the note says so;
//   * a watchdog: after the time limit (60 s by default) the whole job is terminated from here.
// All numbers come from NativeLens.Delphi.EmuSettings (section emulation of settings.json), they are not fixed in the program.
// The file to unpack and the result are exchanged through two files (NativeLens.Delphi.EmuWire). A crash, a hang or a use of too much memory of the interpreter ends this one process
// and the answer is "not unpacked" with the reason; the program that asked goes on.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Windows, StrUtils{$ELSE}System.SysUtils, System.Classes, Winapi.Windows, System.StrUtils{$ENDIF}, NativeLens.Emu.X86;

// The path of NativeLens.EmuWorker.exe (paths.emuWorker of settings.json, or next to the program, or in its folder "tools"); '' when it is not there
function FindEmuWorker: string;

// True when the worker ran and the loader of the file ended in a jump into the unpacked code (AResult.Stop = esTailJump); ANote says what happened in every case
function EmuUnpackInWorker(const AFile: TBytes; out AResult: TEmuResult; out ANote: string; AAdvanced: Boolean = False): Boolean;

// The capture run (Emu64Capture) in the worker: the program is started at its entry point on the made-up machine and the programs that it builds in memory come back in AResult.Captures.
// The limits are four times those of the unpacker (a loader that decodes a payload takes longer than one that unpacks itself). True when at least one program was found.
function EmuCaptureInWorker(const AFile: TBytes; out AResult: TEmuResult; out ANote: string; AAdvanced: Boolean = False): Boolean;
// AAdvanced: the advanced interpreter (NativeLens.Delphi.EmuAdvanced) in the same kind of worker process, with the same walls

implementation

uses
  NativeLens.Delphi.EmuWire, NativeLens.Delphi.EmuSettings, NativeLens.Config;

const
  JOB_OBJECT_LIMIT_PROCESS_TIME = $00000002;
  JOB_OBJECT_LIMIT_ACTIVE_PROCESS = $00000008;
  JOB_OBJECT_LIMIT_PROCESS_MEMORY = $00000100;
  JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = $00000400;
  JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = $00002000;
  NlJobObjectBasicUIRestrictions = 4;
  NlJobObjectExtendedLimitInformation = 9;
  NlTokenIntegrityLevel = 25;
  NlDisableMaxPrivilege = 1;
  NlLuaToken = 4;
  NlCreateSuspended = $00000004;
  NlCreateNoWindow = $08000000;
  NlTokenAssignPrimary = $0001;
  NlTokenDuplicate = $0002;
  NlTokenQuery = $0008;
  NlTokenAdjustDefault = $0080;
  NlSeGroupIntegrity = $00000020;
  NlTokenUser = 1;
  NlTokenOwner = 4;
  NlTokenDefaultDacl = 6;
  NlAclRevision = 2;
  NlGenericAll = $10000000;
  NlSemFailCriticalErrors = $0001;
  NlSemNoGpFaultErrorBox = $0002;

type
  {$IFDEF FPC}{$PACKRECORDS C}{$ELSE}{$A8}{$ENDIF}
  TNlBasicLimit = record
    PerProcessUserTimeLimit: Int64;
    PerJobUserTimeLimit: Int64;
    LimitFlags: DWORD;
    MinimumWorkingSetSize: NativeUInt;
    MaximumWorkingSetSize: NativeUInt;
    ActiveProcessLimit: DWORD;
    Affinity: NativeUInt;
    PriorityClass: DWORD;
    SchedulingClass: DWORD;
  end;

  TNlIoCounters = record
    ReadOperationCount, WriteOperationCount, OtherOperationCount: UInt64;
    ReadTransferCount, WriteTransferCount, OtherTransferCount: UInt64;
  end;

  TNlExtendedLimit = record
    BasicLimitInformation: TNlBasicLimit;
    IoInfo: TNlIoCounters;
    ProcessMemoryLimit: NativeUInt;
    JobMemoryLimit: NativeUInt;
    PeakProcessMemoryUsed: NativeUInt;
    PeakJobMemoryUsed: NativeUInt;
  end;

  TNlUiRestrictions = record
    UIRestrictionsClass: DWORD;
  end;

  TNlMandatoryLabel = record
    Sid: Pointer;
    Attributes: DWORD;
  end;

  TNlStartupInfo = record
    cb: DWORD;
    lpReserved: PWideChar;
    lpDesktop: PWideChar;
    lpTitle: PWideChar;
    dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags: DWORD;
    wShowWindow, cbReserved2: Word;
    lpReserved2: Pointer;
    hStdInput, hStdOutput, hStdError: THandle;
  end;

  TNlProcessInformation = record
    hProcess, hThread: THandle;
    dwProcessId, dwThreadId: DWORD;
  end;

function NlCreateJobObject(AAttributes: Pointer; AName: PWideChar): THandle; stdcall; external 'kernel32.dll' name 'CreateJobObjectW';
function NlSetInformationJobObject(AJob: THandle; AClass: Integer; AInfo: Pointer; ALength: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'SetInformationJobObject';
function NlAssignProcessToJobObject(AJob, AProcess: THandle): BOOL; stdcall; external 'kernel32.dll' name 'AssignProcessToJobObject';
function NlTerminateJobObject(AJob: THandle; AExitCode: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'TerminateJobObject';
function NlCreateProcess(AApplication, ACommandLine: PWideChar; AProcessAttributes, AThreadAttributes: Pointer; AInherit: BOOL; AFlags: DWORD; AEnvironment: Pointer;
  ADirectory: PWideChar; var AStartup: TNlStartupInfo; var AInfo: TNlProcessInformation): BOOL; stdcall; external 'kernel32.dll' name 'CreateProcessW';
function NlCreateProcessAsUser(AToken: THandle; AApplication, ACommandLine: PWideChar; AProcessAttributes, AThreadAttributes: Pointer; AInherit: BOOL; AFlags: DWORD;
  AEnvironment: Pointer; ADirectory: PWideChar; var AStartup: TNlStartupInfo; var AInfo: TNlProcessInformation): BOOL; stdcall; external 'advapi32.dll' name 'CreateProcessAsUserW';
function NlOpenProcessToken(AProcess: THandle; AAccess: DWORD; var AToken: THandle): BOOL; stdcall; external 'advapi32.dll' name 'OpenProcessToken';
function NlCreateRestrictedToken(AExisting: THandle; AFlags: DWORD; ADisableSidCount: DWORD; ADisableSids: Pointer; ADeletePrivilegeCount: DWORD; ADeletePrivileges: Pointer;
  ARestrictSidCount: DWORD; ARestrictSids: Pointer; var ANewToken: THandle): BOOL; stdcall; external 'advapi32.dll' name 'CreateRestrictedToken';
function NlSetTokenInformation(AToken: THandle; AClass: Integer; AInfo: Pointer; ALength: DWORD): BOOL; stdcall; external 'advapi32.dll' name 'SetTokenInformation';
function NlGetTokenInformation(AToken: THandle; AClass: Integer; AInfo: Pointer; ALength: DWORD; var AReturned: DWORD): BOOL; stdcall; external 'advapi32.dll' name 'GetTokenInformation';
function NlInitializeAcl(AAcl: Pointer; ALength, ARevision: DWORD): BOOL; stdcall; external 'advapi32.dll' name 'InitializeAcl';
function NlAddAccessAllowedAce(AAcl: Pointer; ARevision, AMask: DWORD; ASid: Pointer): BOOL; stdcall; external 'advapi32.dll' name 'AddAccessAllowedAce';
function NlSetErrorMode(AMode: UINT): UINT; stdcall; external 'kernel32.dll' name 'SetErrorMode';
function NlConvertStringSidToSid(AText: PWideChar; var ASid: Pointer): BOOL; stdcall; external 'advapi32.dll' name 'ConvertStringSidToSidW';
function NlGetLengthSid(ASid: Pointer): DWORD; stdcall; external 'advapi32.dll' name 'GetLengthSid';
function NlLocalFree(AMemory: Pointer): Pointer; stdcall; external 'kernel32.dll' name 'LocalFree';
function NlResumeThread(AThread: THandle): DWORD; stdcall; external 'kernel32.dll' name 'ResumeThread';
function NlWaitForSingleObject(AHandle: THandle; AMilliseconds: DWORD): DWORD; stdcall; external 'kernel32.dll' name 'WaitForSingleObject';
function NlGetExitCodeProcess(AProcess: THandle; var AExitCode: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'GetExitCodeProcess';
function NlTerminateProcess(AProcess: THandle; AExitCode: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'TerminateProcess';
function NlCloseHandle(AHandle: THandle): BOOL; stdcall; external 'kernel32.dll' name 'CloseHandle';
function NlGetCurrentProcess: THandle; stdcall; external 'kernel32.dll' name 'GetCurrentProcess';
function NlGetLastError: DWORD; stdcall; external 'kernel32.dll' name 'GetLastError';

// the value of an environment variable (the unit Windows has an own GetEnvironmentVariable that hides the one of SysUtils in FPC)
function EnvVar(const AName: string): string;
begin
  {$IFDEF FPC}Result := SysUtils.GetEnvironmentVariable(AName);{$ELSE}Result := System.SysUtils.GetEnvironmentVariable(AName);{$ENDIF}
end;

function FindEmuWorker: string;
var
  LDir: string;
begin
  Result := ConfigFile('paths.emuWorker');
  if Result <> '' then
    Exit;
  LDir := ExtractFilePath(ParamStr(0));
  Result := LDir + 'NativeLens.EmuWorker.exe';
  if FileExists(Result) then
    Exit;
  Result := LDir + 'tools\NativeLens.EmuWorker.exe';
  if FileExists(Result) then
    Exit;
  Result := '';
end;

// The owner and the default DACL of the new token become the user and SYSTEM. An elevated program has a token whose owner and default DACL are the
// administrators; with that group made deny only, the worker could not open its own process and thread objects and the loader stopped with 0xC0000142.
function GiveTokenToUser(AOwn, ANew: THandle; out AWhy: string): Boolean;
var
  // Windows refuses unaligned buffers here (error 998), so both are arrays of 8 byte values
  LUserBuf: array[0..31] of UInt64;
  LAclBuf: array[0..63] of UInt64;
  LReturned: DWORD;
  LUserSid, LSystemSid: Pointer;
  LOwner, LDacl: Pointer;
begin
  Result := False;
  AWhy := '';
  LReturned := 0;
  if not NlGetTokenInformation(AOwn, NlTokenUser, @LUserBuf[0], SizeOf(LUserBuf), LReturned) then
  begin
    AWhy := 'the user of the token was not read (error ' + IntToStr(NlGetLastError) + ')';
    Exit;
  end;
  LUserSid := PPointer(@LUserBuf[0])^;  // TOKEN_USER: SID_AND_ATTRIBUTES, the SID pointer first
  LSystemSid := nil;
  if not NlConvertStringSidToSid('S-1-5-18', LSystemSid) then
  begin
    AWhy := 'the SID of SYSTEM was not made';
    Exit;
  end;
  try
    if not (NlInitializeAcl(@LAclBuf[0], SizeOf(LAclBuf), NlAclRevision) and
      NlAddAccessAllowedAce(@LAclBuf[0], NlAclRevision, NlGenericAll, LUserSid) and
      NlAddAccessAllowedAce(@LAclBuf[0], NlAclRevision, NlGenericAll, LSystemSid)) then
    begin
      AWhy := 'the default DACL was not built (error ' + IntToStr(NlGetLastError) + ')';
      Exit;
    end;
    LOwner := LUserSid;  // TOKEN_OWNER: one SID pointer
    if not NlSetTokenInformation(ANew, NlTokenOwner, @LOwner, SizeOf(LOwner)) then
    begin
      AWhy := 'the owner of the token was refused (error ' + IntToStr(NlGetLastError) + ')';
      Exit;
    end;
    LDacl := @LAclBuf[0];  // TOKEN_DEFAULT_DACL: one ACL pointer
    if not NlSetTokenInformation(ANew, NlTokenDefaultDacl, @LDacl, SizeOf(LDacl)) then
    begin
      AWhy := 'the default DACL of the token was refused (error ' + IntToStr(NlGetLastError) + ')';
      Exit;
    end;
    Result := True;
  finally
    NlLocalFree(LSystemSid);
  end;
end;

// A token of this process with every privilege removed, administrator groups made deny only, and the low integrity level (when ALow). 0 when Windows refuses.
function MakeRestrictedToken(ALow: Boolean; out AWhy: string): THandle;
var
  LOwn, LNew: THandle;
  LSid: Pointer;
  LLabel: TNlMandatoryLabel;
begin
  Result := 0;
  AWhy := '';
  LOwn := 0;
  if not NlOpenProcessToken(NlGetCurrentProcess, NlTokenAssignPrimary or NlTokenDuplicate or NlTokenQuery or NlTokenAdjustDefault, LOwn) then
  begin
    AWhy := 'OpenProcessToken error ' + IntToStr(NlGetLastError);
    Exit;
  end;
  try
    LNew := 0;
    if not NlCreateRestrictedToken(LOwn, NlDisableMaxPrivilege or NlLuaToken, 0, nil, 0, nil, 0, nil, LNew) then
    begin
      AWhy := 'CreateRestrictedToken error ' + IntToStr(NlGetLastError);
      Exit;
    end;
    if not GiveTokenToUser(LOwn, LNew, AWhy) then
    begin
      NlCloseHandle(LNew);
      Exit;
    end;
    if ALow then
    begin
      LSid := nil;
      if NlConvertStringSidToSid('S-1-16-4096', LSid) then
      try
        LLabel.Sid := LSid;
        LLabel.Attributes := NlSeGroupIntegrity;
        if not NlSetTokenInformation(LNew, NlTokenIntegrityLevel, @LLabel, SizeOf(LLabel) + NlGetLengthSid(LSid)) then
        begin
          AWhy := 'the low integrity level was refused (error ' + IntToStr(NlGetLastError) + ')';
          NlCloseHandle(LNew);
          Exit;
        end;
      finally
        NlLocalFree(LSid);
      end
      else
      begin
        AWhy := 'the SID of the low integrity level was not made';
        NlCloseHandle(LNew);
        Exit;
      end;
    end;
    Result := LNew;
  finally
    NlCloseHandle(LOwn);
  end;
end;

function MakeJob(AMemoryBytes: UInt64; ACpuSeconds: Cardinal; out AWhy: string): THandle;
var
  LInfo: TNlExtendedLimit;
  LUi: TNlUiRestrictions;
begin
  AWhy := '';
  Result := NlCreateJobObject(nil, nil);
  if Result = 0 then
  begin
    AWhy := 'CreateJobObject error ' + IntToStr(NlGetLastError);
    Exit;
  end;
  FillChar(LInfo, SizeOf(LInfo), 0);
  LInfo.BasicLimitInformation.LimitFlags := JOB_OBJECT_LIMIT_PROCESS_MEMORY or JOB_OBJECT_LIMIT_ACTIVE_PROCESS or JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE or
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION or JOB_OBJECT_LIMIT_PROCESS_TIME;
  LInfo.BasicLimitInformation.ActiveProcessLimit := 1;
  LInfo.BasicLimitInformation.PerProcessUserTimeLimit := Int64(ACpuSeconds) * 10000000;
  LInfo.ProcessMemoryLimit := NativeUInt(AMemoryBytes);
  if not NlSetInformationJobObject(Result, NlJobObjectExtendedLimitInformation, @LInfo, SizeOf(LInfo)) then
  begin
    AWhy := 'the limits of the job were refused (error ' + IntToStr(NlGetLastError) + ')';
    NlCloseHandle(Result);
    Result := 0;
    Exit;
  end;
  LUi.UIRestrictionsClass := $FF;      // handles, clipboard (read and write), system parameters, display settings, global atoms, desktop, exit windows
  NlSetInformationJobObject(Result, NlJobObjectBasicUIRestrictions, @LUi, SizeOf(LUi));
end;

function ExchangeFolder(out ALow: Boolean): string;
var
  LBase: string;
begin
  ALow := False;
  LBase := EnvVar('USERPROFILE');
  if (LBase <> '') and DirectoryExists(LBase + '\AppData\LocalLow') then
  begin
    Result := LBase + '\AppData\LocalLow\NativeLens-emu';
    if ForceDirectories(Result) then
    begin
      ALow := True;
      Exit;
    end;
  end;
  Result := EnvVar('TEMP');
  if Result = '' then Result := '.';
  Result := Result + '\NativeLens-emu';
  ForceDirectories(Result);
end;

function RunInWorker(const AFile: TBytes; ACapture, AAdvanced: Boolean; out AResult: TEmuResult; out ANote: string): Boolean;
var
  LWorker, LFolder, LIn, LOut, LCommand, LWhy, LTokenWhy: string;
  LLow, LRestricted, LCreated: Boolean;
  LJob, LToken: THandle;
  LStartup: TNlStartupInfo;
  LInfo: TNlProcessInformation;
  LStream: TFileStream;
  LWait, LExit: DWORD;
  LOldMode: UINT;
  LStamp: string;
  LSettings: TEmuSettings;
begin
  Result := False;
  AResult := Default(TEmuResult);
  ANote := '';
  LSettings := EmuSettings;
  if ACapture then
  begin
    LSettings.Run.MaxSteps := LSettings.Run.MaxSteps * 4;
    LSettings.Run.MaxMilliseconds := LSettings.Run.MaxMilliseconds * 4;
    LSettings.TimeoutSeconds := LSettings.TimeoutSeconds * 4;
    LSettings.WorkerCpuSeconds := LSettings.TimeoutSeconds + 30;
  end;
  LWorker := FindEmuWorker;
  if LWorker = '' then
  begin
    ANote := 'the worker program NativeLens.EmuWorker.exe was not found';
    Exit;
  end;
  LFolder := ExchangeFolder(LLow);
  LStamp := IntToStr(GetCurrentProcessId) + '-' + IntToStr(GetTickCount64);
  LIn := LFolder + '\emu-' + LStamp + '.in';
  LOut := LFolder + '\emu-' + LStamp + '.out';
  LJob := 0;
  LToken := 0;
  FillChar(LInfo, SizeOf(LInfo), 0);
  try
    try
      LStream := TFileStream.Create(LIn, fmCreate);
      try
        if Length(AFile) > 0 then LStream.WriteBuffer(AFile[0], Length(AFile));
      finally
        LStream.Free;
      end;
    except
      on E: Exception do
      begin
        ANote := 'the file for the worker could not be written: ' + E.Message;
        Exit;
      end;
    end;
    LJob := MakeJob(LSettings.WorkerMemoryBytes, LSettings.WorkerCpuSeconds, LWhy);
    if LJob = 0 then
    begin
      // no job, no process: a worker without its limits is not started
      ANote := 'the worker was not started: ' + LWhy;
      Exit;
    end;
    // the limits go to the worker on its command line (steps, milliseconds, image bytes, memory bytes)
    LCommand := '"' + LWorker + '" "' + LIn + '" "' + LOut + '" ' + IntToStr(LSettings.Run.MaxSteps) + ' ' + IntToStr(LSettings.Run.MaxMilliseconds) + ' ' +
      IntToStr(LSettings.Run.MaxImageBytes) + ' ' + IntToStr(LSettings.Run.MaxMemoryBytes);
    if ACapture then LCommand := LCommand + ' capture';
    if AAdvanced then LCommand := LCommand + ' advanced';
    UniqueString(LCommand);
    FillChar(LStartup, SizeOf(LStartup), 0);
    LStartup.cb := SizeOf(LStartup);
    LToken := MakeRestrictedToken(LLow, LTokenWhy);
    LRestricted := LToken <> 0;
    LCreated := False;
    // the worker inherits the error mode: a failure of its loader or a crash ends it without a message box on the desktop of the user
    LOldMode := NlSetErrorMode(NlSemFailCriticalErrors or NlSemNoGpFaultErrorBox);
    NlSetErrorMode(LOldMode or NlSemFailCriticalErrors or NlSemNoGpFaultErrorBox);
    try
      if LRestricted then
        LCreated := NlCreateProcessAsUser(LToken, nil, PWideChar(LCommand), nil, nil, False, NlCreateSuspended or NlCreateNoWindow, nil, nil, LStartup, LInfo);
      if not LCreated then
      begin
        if LRestricted then
          LTokenWhy := 'CreateProcessAsUser error ' + IntToStr(NlGetLastError);
        LRestricted := False;
        FillChar(LInfo, SizeOf(LInfo), 0);
        LCreated := NlCreateProcess(nil, PWideChar(LCommand), nil, nil, False, NlCreateSuspended or NlCreateNoWindow, nil, nil, LStartup, LInfo);
      end;
    finally
      NlSetErrorMode(LOldMode);
    end;
    if not LCreated then
    begin
      ANote := 'the worker could not be started (error ' + IntToStr(NlGetLastError) + ')';
      Exit;
    end;
    // the process is in the job before its first instruction
    if not NlAssignProcessToJobObject(LJob, LInfo.hProcess) then
    begin
      NlTerminateProcess(LInfo.hProcess, 1);
      ANote := 'the worker was stopped: it could not be put into its job (error ' + IntToStr(NlGetLastError) + ')';
      Exit;
    end;
    NlResumeThread(LInfo.hThread);
    LWait := NlWaitForSingleObject(LInfo.hProcess, LSettings.TimeoutSeconds * 1000);
    if LWait <> 0 then
    begin
      NlTerminateJobObject(LJob, 1);
      NlWaitForSingleObject(LInfo.hProcess, 5000);
      ANote := 'the worker was stopped after ' + IntToStr(LSettings.TimeoutSeconds) + ' seconds (emulation.timeoutSeconds in settings.json changes the limit)';
      Exit;
    end;
    LExit := 0;
    NlGetExitCodeProcess(LInfo.hProcess, LExit);
    if LExit <> 0 then
    begin
      ANote := 'the worker ended with the code 0x' + IntToHex(LExit, 8) + ' (a crash of the interpreter, or a limit of the job)';
      Exit;
    end;
    if not EmuResultLoad(LOut, AResult) then
    begin
      ANote := 'the result of the worker could not be read';
      Exit;
    end;
    if ACapture then Result := Length(AResult.Captures) > 0 else Result := AResult.Stop = esTailJump;
    ANote := 'in a worker process (job object' + IfThen(LRestricted, ', restricted token' + IfThen(LLow, ', low integrity'), '; no restricted token: ' + LTokenWhy) + ')';
  finally
    if LInfo.hThread <> 0 then NlCloseHandle(LInfo.hThread);
    if LInfo.hProcess <> 0 then NlCloseHandle(LInfo.hProcess);
    if LToken <> 0 then NlCloseHandle(LToken);
    if LJob <> 0 then NlCloseHandle(LJob);
    {$IFDEF FPC}SysUtils.DeleteFile(LIn);
    SysUtils.DeleteFile(LOut);{$ELSE}System.SysUtils.DeleteFile(LIn);
    System.SysUtils.DeleteFile(LOut);{$ENDIF}
  end;
end;

function EmuUnpackInWorker(const AFile: TBytes; out AResult: TEmuResult; out ANote: string; AAdvanced: Boolean): Boolean;
begin
  Result := RunInWorker(AFile, False, AAdvanced, AResult, ANote);
end;

function EmuCaptureInWorker(const AFile: TBytes; out AResult: TEmuResult; out ANote: string; AAdvanced: Boolean): Boolean;
begin
  Result := RunInWorker(AFile, True, AAdvanced, AResult, ANote);
end;

end.
