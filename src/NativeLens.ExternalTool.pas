// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.ExternalTool;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// Programs of other people that NativeLens calls when the user has them (capa, unthemidator). They are never part of NativeLens: they are looked for where the user put them,
// run with their output sent to files, and stopped when they take too long. Nothing is installed, downloaded or copied.

interface

type
  TExternalTool = (etCapa, etUnthemidator, etFloss, etExifTool);

// The short name of the tool ("capa", "unthemidator", "floss", "exiftool").
function ExternalToolName(const ATool: TExternalTool): string;
// Where the tool is: the entry of settings.json (paths.capa, paths.unthemidator, paths.floss, paths.exiftool: the path of the exe), the folder "tools" next to the program (tools\capa\capa.exe,
// tools\capa.exe), the folder of the program, then the search path of Windows. '' when it is not there.
function FindExternalTool(const ATool: TExternalTool): string;
// The folder of the rules of capa: paths.capaRules of settings.json, else "rules" next to the exe of capa, else tools\capa-rules; '' when there is none (capa then looks for its own).
function FindCapaRules(const ACapaExe: string): string;
// Runs AExe with AArguments (already quoted where needed), working directory AWorkDir (the folder of the exe when empty). Standard output goes to AOutFile, standard error to AErrFile
// (both may be ''), standard input is empty. After ATimeoutMs the program is stopped. True when it ran to its end (the exit code is in AExitCode); AMessage says why not.
function RunExternalTool(const AExe, AArguments, AWorkDir, AOutFile, AErrFile: string; const ATimeoutMs: Cardinal; out AExitCode: Cardinal; out AMessage: string): Boolean;

implementation

uses
  {$IFDEF FPC}Windows, SysUtils{$ELSE}Winapi.Windows, System.SysUtils{$ENDIF}, NativeLens.AppPath, NativeLens.Config;

function ExternalToolName(const ATool: TExternalTool): string;
begin
  case ATool of
    etCapa: Result := 'capa';
    etUnthemidator: Result := 'unthemidator';
    etFloss: Result := 'floss';
    etExifTool: Result := 'exiftool';
  else
    Result := '';
  end;
end;

function OnPath(const AFileName: string): string;
var
  LPath, LEntry: string;
  P: Integer;
begin
  Result := '';
  LPath := GetEnvironmentVariable('PATH');
  while LPath <> '' do
  begin
    P := Pos(';', LPath);
    if P = 0 then
    begin
      LEntry := LPath;
      LPath := '';
    end
    else
    begin
      LEntry := Copy(LPath, 1, P - 1);
      Delete(LPath, 1, P);
    end;
    LEntry := Trim(StringReplace(LEntry, '"', '', [rfReplaceAll]));
    if (LEntry <> '') and FileExists(IncludeTrailingPathDelimiter(LEntry) + AFileName) then
      Exit(IncludeTrailingPathDelimiter(LEntry) + AFileName);
  end;
end;

function FindExternalTool(const ATool: TExternalTool): string;
var
  LName, LConfigured, LBase: string;
begin
  LName := ExternalToolName(ATool);
  LConfigured := ConfigFile('paths.' + LName);
  if LConfigured <> '' then
    Exit(LConfigured);
  LBase := IncludeTrailingPathDelimiter(ModuleDir);
  if FileExists(LBase + 'tools\' + LName + '\' + LName + '.exe') then
    Exit(LBase + 'tools\' + LName + '\' + LName + '.exe');
  if FileExists(LBase + 'tools\' + LName + '.exe') then
    Exit(LBase + 'tools\' + LName + '.exe');
  if FileExists(LBase + LName + '.exe') then
    Exit(LBase + LName + '.exe');
  Result := OnPath(LName + '.exe');
end;

function FindCapaRules(const ACapaExe: string): string;
var
  LConfigured: string;
begin
  LConfigured := ConfigFolder('paths.capaRules');
  if LConfigured <> '' then
    Exit(LConfigured);
  Result := '';
  if ACapaExe <> '' then
    if DirectoryExists(ExtractFilePath(ACapaExe) + 'rules') then
      Exit(ExtractFilePath(ACapaExe) + 'rules');
  if DirectoryExists(IncludeTrailingPathDelimiter(ModuleDir) + 'tools\capa-rules') then
    Result := IncludeTrailingPathDelimiter(ModuleDir) + 'tools\capa-rules';
end;

function OpenForOutput(const AFileName: string; const AAttributes: PSecurityAttributes): THandle;
begin
  if AFileName = '' then
    Result := CreateFileW('NUL', GENERIC_WRITE, FILE_SHARE_READ or FILE_SHARE_WRITE, AAttributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0)
  else
    Result := CreateFileW(PWideChar(AFileName), GENERIC_WRITE, FILE_SHARE_READ, AAttributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
end;

function RunExternalTool(const AExe, AArguments, AWorkDir, AOutFile, AErrFile: string; const ATimeoutMs: Cardinal; out AExitCode: Cardinal; out AMessage: string): Boolean;
var
  LSecurity: TSecurityAttributes;
  LStartup: TStartupInfoW;
  LInfo: TProcessInformation;
  LIn, LOut, LErr: THandle;
  LCommand, LDir: string;
  LWait: Cardinal;
  LJob: THandle;
  LLimits: TJobObjectExtendedLimitInformation;
begin
  Result := False;
  AExitCode := 0;
  AMessage := '';
  if not FileExists(AExe) then
  begin
    AMessage := 'the program is not there: ' + AExe;
    Exit;
  end;
  FillChar(LSecurity, SizeOf(LSecurity), 0);
  LSecurity.nLength := SizeOf(LSecurity);
  LSecurity.bInheritHandle := True;
  LIn := CreateFileW('NUL', GENERIC_READ, FILE_SHARE_READ or FILE_SHARE_WRITE, @LSecurity, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  LOut := OpenForOutput(AOutFile, @LSecurity);
  LErr := OpenForOutput(AErrFile, @LSecurity);
  try
    if (LIn = INVALID_HANDLE_VALUE) or (LOut = INVALID_HANDLE_VALUE) or (LErr = INVALID_HANDLE_VALUE) then
    begin
      AMessage := 'the files for the output could not be opened';
      Exit;
    end;
    FillChar(LStartup, SizeOf(LStartup), 0);
    LStartup.cb := SizeOf(LStartup);
    LStartup.dwFlags := STARTF_USESTDHANDLES;
    LStartup.hStdInput := LIn;
    LStartup.hStdOutput := LOut;
    LStartup.hStdError := LErr;
    FillChar(LInfo, SizeOf(LInfo), 0);
    LCommand := '"' + AExe + '"';
    if AArguments <> '' then
      LCommand := LCommand + ' ' + AArguments;
    UniqueString(LCommand);
    LDir := AWorkDir;
    if LDir = '' then
      LDir := ExtractFilePath(AExe);
    // a job holds the program and what it starts: a tool packed with PyInstaller (capa) is a starter and a second process that does the work
    LJob := CreateJobObject(nil, nil);
    if LJob <> 0 then
    begin
      FillChar(LLimits, SizeOf(LLimits), 0);
      LLimits.BasicLimitInformation.LimitFlags := JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      SetInformationJobObject(LJob, JobObjectExtendedLimitInformation, @LLimits, SizeOf(LLimits));
    end;
    if not CreateProcessW(nil, PWideChar(LCommand), nil, nil, True, CREATE_NO_WINDOW or CREATE_SUSPENDED, nil, PWideChar(LDir), LStartup, LInfo) then
    begin
      AMessage := 'the program could not be started (error ' + IntToStr(GetLastError) + ')';
      if LJob <> 0 then CloseHandle(LJob);
      Exit;
    end;
    try
      if (LJob <> 0) and not AssignProcessToJobObject(LJob, LInfo.hProcess) then
      begin
        CloseHandle(LJob);
        LJob := 0;
      end;
      ResumeThread(LInfo.hThread);
      LWait := WaitForSingleObject(LInfo.hProcess, ATimeoutMs);
      if LWait = WAIT_TIMEOUT then
      begin
        if LJob <> 0 then TerminateJobObject(LJob, 1) else TerminateProcess(LInfo.hProcess, 1);
        WaitForSingleObject(LInfo.hProcess, 5000);
        AMessage := 'stopped after ' + IntToStr(ATimeoutMs div 1000) + ' seconds';
        Exit;
      end;
      GetExitCodeProcess(LInfo.hProcess, AExitCode);
      Result := True;
    finally
      if LJob <> 0 then CloseHandle(LJob);
      CloseHandle(LInfo.hThread);
      CloseHandle(LInfo.hProcess);
    end;
  finally
    if LIn <> INVALID_HANDLE_VALUE then CloseHandle(LIn);
    if LOut <> INVALID_HANDLE_VALUE then CloseHandle(LOut);
    if LErr <> INVALID_HANDLE_VALUE then CloseHandle(LErr);
  end;
end;

end.
