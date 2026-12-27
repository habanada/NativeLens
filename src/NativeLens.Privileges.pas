// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Privileges;

// Elevation, debug privilege and the process actions that need rights beyond a
// plain query: suspend, resume and terminate with an identity check.

interface

uses
  Winapi.Windows, System.SysUtils, System.Generics.Collections;

function IsElevated: Boolean;
function EnableDebugPrivilege: Boolean;
// Starts a new elevated instance of this program. Returns False when the user declines.
function RestartElevated: Boolean;

function SuspendProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;
function ResumeProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;
function TerminateProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;

implementation

uses
  Winapi.ShellAPI;

const
  ProcessQueryLimitedInformation = $1000;
  ProcessSuspendResume = $0800;
  TokenElevationClass = 20;

type
  TNtProcessProc = function(AProcess: THandle): Cardinal; stdcall;

// Declared here because the overloads in Winapi.Windows differ between Delphi versions.
function AdjustTokenPrivilegesRaw(ATokenHandle: THandle; ADisableAll: BOOL; ANewState: Pointer;
  ABufferLength: DWORD; APreviousState: Pointer; AReturnLength: Pointer): BOOL; stdcall;
  external 'advapi32.dll' name 'AdjustTokenPrivileges';

function IsElevated: Boolean;
var
  LToken: THandle;
  LElevation: DWORD;
  LSize: DWORD;
begin
  Result := False;
  if not OpenProcessToken(GetCurrentProcess, TOKEN_QUERY, LToken) then
    Exit;
  try
    LSize := SizeOf(LElevation);
    if GetTokenInformation(LToken, TTokenInformationClass(TokenElevationClass), @LElevation,
      SizeOf(LElevation), LSize) then
      Result := LElevation <> 0;
  finally
    CloseHandle(LToken);
  end;
end;

function EnableDebugPrivilege: Boolean;
var
  LToken: THandle;
  LPrivileges: TTokenPrivileges;
begin
  Result := False;
  if not OpenProcessToken(GetCurrentProcess, TOKEN_ADJUST_PRIVILEGES or TOKEN_QUERY, LToken) then
    Exit;
  try
    LPrivileges.PrivilegeCount := 1;
    if not LookupPrivilegeValue(nil, 'SeDebugPrivilege', LPrivileges.Privileges[0].Luid) then
      Exit;
    LPrivileges.Privileges[0].Attributes := SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivilegesRaw(LToken, False, @LPrivileges, 0, nil, nil);
    Result := GetLastError = ERROR_SUCCESS;
  finally
    CloseHandle(LToken);
  end;
end;

function RestartElevated: Boolean;
begin
  Result := ShellExecute(0, 'runas', PChar(ParamStr(0)), nil, nil, SW_SHOWNORMAL) > 32;
end;

function CreateTimeOf(const AProcess: THandle): Int64;
var
  LCreate, LExit, LKernel, LUser: TFileTime;
begin
  Result := 0;
  if GetProcessTimes(AProcess, LCreate, LExit, LKernel, LUser) then
    Result := Int64(LCreate.dwLowDateTime) or (Int64(LCreate.dwHighDateTime) shl 32);
end;

function CallNtProcess(const AName: string; const APid: Cardinal; const ACreateTime: Int64;
  const AAccess: Cardinal; out AError: string): Boolean;
var
  LProcess: THandle;
  LProc: TNtProcessProc;
  LStatus: Cardinal;
begin
  Result := False;
  AError := '';
  LProc := TNtProcessProc(GetProcAddress(GetModuleHandle('ntdll.dll'), PChar(AName)));
  if not Assigned(LProc) then
  begin
    AError := AName + ' is not available';
    Exit;
  end;
  LProcess := OpenProcess(AAccess or ProcessQueryLimitedInformation, False, APid);
  if LProcess = 0 then
  begin
    AError := Format('Cannot open the process (error %d)', [GetLastError]);
    Exit;
  end;
  try
    if (ACreateTime <> 0) and (CreateTimeOf(LProcess) <> ACreateTime) then
    begin
      AError := 'The PID now belongs to a different process';
      Exit;
    end;
    LStatus := LProc(LProcess);
    Result := LStatus < $80000000;
    if not Result then
      AError := Format('%s failed (status 0x%x)', [AName, LStatus]);
  finally
    CloseHandle(LProcess);
  end;
end;

function SuspendProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;
begin
  Result := CallNtProcess('NtSuspendProcess', APid, ACreateTime, ProcessSuspendResume, AError);
end;

function ResumeProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;
begin
  Result := CallNtProcess('NtResumeProcess', APid, ACreateTime, ProcessSuspendResume, AError);
end;

function TerminateProcessById(const APid: Cardinal; const ACreateTime: Int64; out AError: string): Boolean;
var
  LProcess: THandle;
begin
  Result := False;
  AError := '';
  LProcess := OpenProcess(PROCESS_TERMINATE or ProcessQueryLimitedInformation, False, APid);
  if LProcess = 0 then
  begin
    AError := Format('Cannot open the process (error %d)', [GetLastError]);
    Exit;
  end;
  try
    if (ACreateTime <> 0) and (CreateTimeOf(LProcess) <> ACreateTime) then
    begin
      AError := 'The PID now belongs to a different process';
      Exit;
    end;
    Result := TerminateProcess(LProcess, 1);
    if not Result then
      AError := Format('TerminateProcess failed (error %d)', [GetLastError]);
  finally
    CloseHandle(LProcess);
  end;
end;

end.
