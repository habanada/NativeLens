// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.SevenZip;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// A fallback for containers that NativeLens cannot unpack itself: the programs and scripts are taken out of an archive or an installer with 7z.exe (7-Zip), when that
// program is on the computer. 7-Zip only writes files; nothing of the archive is run by it or by NativeLens. The files are written with the ending .bin added (a program
// that was extracted must not start by a double click). Needs Windows.

interface

type
  TSevenZipResult = record
    Found: Boolean;              // 7z.exe was found
    Path: string;                // where
    Ran: Boolean;                // it was started and ended
    ExitCode: Cardinal;          // 0 ok, 1 warning, 2 fatal error, 7 command line error, 8 not enough memory, 255 stopped by the user
    Note: string;
    Files: TArray<string>;       // the files that were written (with .bin)
  end;

// Where 7z.exe is: the entry paths.sevenZip of settings.json (the whole path), the folder of the program, 7-Zip in Program Files, the folder of the package manager, the path.
// '' if it is not found.
function FindSevenZip: string;

// Takes the programs and scripts of AArchive into ADestination (made if needed) and renames them to <name>.bin. At most AMaxBytes of files are written (7-Zip is stopped
// when the folder gets bigger), at most ASeconds are given. The files of an earlier run in ADestination are not touched; a name that exists is not overwritten by 7-Zip.
function SevenZipExtractPrograms(const AArchive, ADestination: string; const AMaxBytes: Int64; const ASeconds: Integer): TSevenZipResult;

// Where innoextract.exe is (Inno Setup 1.2.10 to 6.0.5): the entry paths.innoextract of settings.json, the folder of the program, its subfolder tools, the path. '' if not found.
function FindInnoExtract: string;

// Takes the files out of an Inno Setup installer with innoextract into a folder below ADestination, keeps the programs (files that start with MZ) and scripts as <n>_<name>.bin
// directly in ADestination and removes the rest. The same limits and the same result as SevenZipExtractPrograms (Path: the tool, Files: what was kept).
function InnoExtractPrograms(const AInstaller, ADestination: string; const AMaxBytes: Int64; const ASeconds: Integer): TSevenZipResult;

implementation

uses
  {$IFDEF FPC}SysUtils, Classes, Windows{$ELSE}System.SysUtils, System.Classes, Winapi.Windows{$ENDIF}, NativeLens.Config;

const
  // the kinds of file that are taken out: programs and scripts
  Wanted: array[0..13] of string = ('*.exe', '*.dll', '*.sys', '*.scr', '*.ocx', '*.cpl', '*.bat', '*.cmd', '*.ps1', '*.vbs', '*.vbe', '*.js', '*.jse', '*.hta');

function EnvOf(const AName: string): string;
begin
  // the unit of Windows has a function of this name too
  {$IFDEF FPC}
  Result := SysUtils.GetEnvironmentVariable(AName);
  {$ELSE}
  Result := System.SysUtils.GetEnvironmentVariable(AName);
  {$ENDIF}
end;

procedure CloseSearch(var ASearch: TSearchRec);
begin
  {$IFDEF FPC}
  SysUtils.FindClose(ASearch);
  {$ELSE}
  System.SysUtils.FindClose(ASearch);
  {$ENDIF}
end;

function FindSevenZip: string;
var
  LCandidates: array of string;
  I: Integer;

  procedure Add(const APath: string);
  begin
    SetLength(LCandidates, Length(LCandidates) + 1);
    LCandidates[High(LCandidates)] := APath;
  end;

begin
  Result := '';
  if ConfigText('paths.sevenZip') <> '' then
    Add(ConfigText('paths.sevenZip'));
  Add(ExtractFilePath(ParamStr(0)) + '7z.exe');
  if EnvOf('ProgramFiles') <> '' then
    Add(IncludeTrailingPathDelimiter(EnvOf('ProgramFiles')) + '7-Zip\7z.exe');
  if EnvOf('ProgramFiles(x86)') <> '' then
    Add(IncludeTrailingPathDelimiter(EnvOf('ProgramFiles(x86)')) + '7-Zip\7z.exe');
  if EnvOf('ProgramData') <> '' then
    Add(IncludeTrailingPathDelimiter(EnvOf('ProgramData')) + 'chocolatey\bin\7z.exe');
  for I := 0 to High(LCandidates) do
    if FileExists(LCandidates[I]) then
      Exit(LCandidates[I]);
  Result := FileSearch('7z.exe', EnvOf('PATH'));
end;

// the size of all files in a folder and below
function FolderBytes(const AFolder: string): Int64;
var
  LSearch: TSearchRec;
begin
  Result := 0;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*', faAnyFile, LSearch) = 0 then
  try
    repeat
      if (LSearch.Name = '.') or (LSearch.Name = '..') then
        Continue;
      if (LSearch.Attr and faDirectory) <> 0 then
        Inc(Result, FolderBytes(IncludeTrailingPathDelimiter(AFolder) + LSearch.Name))
      else
        Inc(Result, LSearch.Size);
    until FindNext(LSearch) <> 0;
  finally
    CloseSearch(LSearch);
  end;
end;

// every file below AFolder gets the ending .bin; the names are collected
procedure RenameFiles(const AFolder: string; var AFiles: TArray<string>);
var
  LSearch: TSearchRec;
  LFolders: TArray<string>;
  LPath, LTarget: string;
  I: Integer;
begin
  LFolders := nil;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*', faAnyFile, LSearch) = 0 then
  try
    repeat
      if (LSearch.Name = '.') or (LSearch.Name = '..') then
        Continue;
      LPath := IncludeTrailingPathDelimiter(AFolder) + LSearch.Name;
      if (LSearch.Attr and faDirectory) <> 0 then
      begin
        SetLength(LFolders, Length(LFolders) + 1);
        LFolders[High(LFolders)] := LPath;
      end
      else if LowerCase(ExtractFileExt(LPath)) <> '.bin' then
      begin
        LTarget := LPath + '.bin';
        if RenameFile(LPath, LTarget) then
          LPath := LTarget;
        SetLength(AFiles, Length(AFiles) + 1);
        AFiles[High(AFiles)] := LPath;
      end
      else
      begin
        SetLength(AFiles, Length(AFiles) + 1);
        AFiles[High(AFiles)] := LPath;
      end;
    until FindNext(LSearch) <> 0;
  finally
    CloseSearch(LSearch);
  end;
  for I := 0 to High(LFolders) do
    RenameFiles(LFolders[I], AFiles);
end;

// Runs a command line without a window and waits; stops the process when it takes longer than ASeconds or when AWatch has more than AMaxBytes of files.
function RunWatched(const ACommand, AWatch: string; const AMaxBytes: Int64; const ASeconds: Integer; out AExit: Cardinal; out AStopped: string): Boolean;
var
  LCommand: string;
  LStartInfo: TStartupInfoW;
  LProcess: TProcessInformation;
  LWait, LTicks: Cardinal;
  LSecurity: TSecurityAttributes;
  LNul: THandle;
begin
  Result := False;
  AExit := 0;
  AStopped := '';
  LCommand := ACommand;
  UniqueString(LCommand);
  // the program gets the device NUL for input and output: a tool that asks a question (a password) gets no answer and ends, it does not wait
  LSecurity := Default(TSecurityAttributes);
  LSecurity.nLength := SizeOf(LSecurity);
  LSecurity.bInheritHandle := True;
  LNul := CreateFileW('NUL', GENERIC_READ or GENERIC_WRITE, FILE_SHARE_READ or FILE_SHARE_WRITE, @LSecurity, OPEN_EXISTING, 0, 0);
  LStartInfo := Default(TStartupInfoW);
  LStartInfo.cb := SizeOf(LStartInfo);
  LStartInfo.dwFlags := STARTF_USESHOWWINDOW;
  LStartInfo.wShowWindow := SW_HIDE;
  if LNul <> INVALID_HANDLE_VALUE then
  begin
    LStartInfo.dwFlags := LStartInfo.dwFlags or STARTF_USESTDHANDLES;
    LStartInfo.hStdInput := LNul;
    LStartInfo.hStdOutput := LNul;
    LStartInfo.hStdError := LNul;
  end;
  LProcess := Default(TProcessInformation);
  if not CreateProcessW(nil, PWideChar(LCommand), nil, nil, LNul <> INVALID_HANDLE_VALUE, CREATE_NO_WINDOW, nil, nil, LStartInfo, LProcess) then
  begin
    if LNul <> INVALID_HANDLE_VALUE then
      CloseHandle(LNul);
    AStopped := 'could not be started (error ' + IntToStr(GetLastError) + ')';
    Exit;
  end;
  try
    LTicks := 0;
    repeat
      LWait := WaitForSingleObject(LProcess.hProcess, 500);
      if LWait = WAIT_TIMEOUT then
      begin
        Inc(LTicks);
        if Integer(LTicks) div 2 >= ASeconds then
          AStopped := 'stopped after ' + IntToStr(ASeconds) + ' seconds'
        else if (LTicks mod 2 = 0) and (FolderBytes(AWatch) > AMaxBytes) then
          AStopped := 'stopped: more than ' + IntToStr(AMaxBytes div (1024 * 1024)) + ' MB were written';
        if AStopped <> '' then
        begin
          TerminateProcess(LProcess.hProcess, 255);
          WaitForSingleObject(LProcess.hProcess, 5000);
          Break;
        end;
      end;
    until LWait <> WAIT_TIMEOUT;
    GetExitCodeProcess(LProcess.hProcess, AExit);
    Result := AStopped = '';
  finally
    CloseHandle(LProcess.hThread);
    CloseHandle(LProcess.hProcess);
    if LNul <> INVALID_HANDLE_VALUE then
      CloseHandle(LNul);
  end;
end;

function SevenZipExtractPrograms(const AArchive, ADestination: string; const AMaxBytes: Int64; const ASeconds: Integer): TSevenZipResult;
var
  LCommand, LStopped: string;
  I: Integer;
begin
  Result := Default(TSevenZipResult);
  Result.Path := FindSevenZip;
  Result.Found := Result.Path <> '';
  if not Result.Found then
  begin
    Result.Note := '7z.exe was not found (paths.sevenZip of settings.json, the folder of the program, Program Files\7-Zip, the path)';
    Exit;
  end;
  ForceDirectories(ADestination);
  // x: with the folders; -y: yes to questions; -bd -bso0 -bse0 -bsp0: no progress and no output; -aou: a name that exists gets another name; -ir!: only these names
  LCommand := '"' + Result.Path + '" x -y -bd -bso0 -bse0 -bsp0 -p- -aou "-o' + ExcludeTrailingPathDelimiter(ADestination) + '"';
  for I := 0 to High(Wanted) do
    LCommand := LCommand + ' -ir!' + Wanted[I];
  LCommand := LCommand + ' -- "' + AArchive + '"';
  Result.Ran := RunWatched(LCommand, ADestination, AMaxBytes, ASeconds, Result.ExitCode, LStopped);
  RenameFiles(ADestination, Result.Files);
  if LStopped <> '' then
    Result.Note := '7z.exe ' + LStopped
  else if Result.ExitCode > 1 then
    Result.Note := '7z.exe ended with the code ' + IntToStr(Result.ExitCode)
  else
    Result.Note := '7z.exe: ' + IntToStr(Length(Result.Files)) + ' programs and scripts written';
end;

function FindInnoExtract: string;
var
  LCandidates: array of string;
  I: Integer;

  procedure Add(const APath: string);
  begin
    SetLength(LCandidates, Length(LCandidates) + 1);
    LCandidates[High(LCandidates)] := APath;
  end;

begin
  Result := '';
  if ConfigText('paths.innoextract') <> '' then
    Add(ConfigText('paths.innoextract'));
  Add(ExtractFilePath(ParamStr(0)) + 'innoextract.exe');
  Add(ExtractFilePath(ParamStr(0)) + 'tools\innoextract.exe');
  for I := 0 to High(LCandidates) do
    if FileExists(LCandidates[I]) then
      Exit(LCandidates[I]);
  Result := FileSearch('innoextract.exe', EnvOf('PATH'));
end;

function IsProgramOrScript(const APath: string): Boolean;
var
  LStream: TFileStream;
  LHead: array[0..1] of Byte;
  LExt: string;
begin
  LExt := LowerCase(ExtractFileExt(APath));
  if (LExt = '.bat') or (LExt = '.cmd') or (LExt = '.ps1') or (LExt = '.vbs') or (LExt = '.vbe') or (LExt = '.js') or (LExt = '.jse') or (LExt = '.hta') then
    Exit(True);
  Result := False;
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      if (LStream.Size > 64) and (LStream.Read(LHead, 2) = 2) then
        Result := (LHead[0] = Ord('M')) and (LHead[1] = Ord('Z'));
    finally
      LStream.Free;
    end;
  except
    Result := False;
  end;
end;

// moves what is a program or a script out of AFolder (below it too) into ATarget as <n>_<name>.bin; the rest is not touched
procedure KeepPrograms(const AFolder, ATarget: string; var AFiles: TArray<string>);
var
  LSearch: TSearchRec;
  LFolders: TArray<string>;
  LPath, LTarget: string;
  I: Integer;
begin
  LFolders := nil;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*', faAnyFile, LSearch) = 0 then
  try
    repeat
      if (LSearch.Name = '.') or (LSearch.Name = '..') then
        Continue;
      LPath := IncludeTrailingPathDelimiter(AFolder) + LSearch.Name;
      if (LSearch.Attr and faDirectory) <> 0 then
      begin
        SetLength(LFolders, Length(LFolders) + 1);
        LFolders[High(LFolders)] := LPath;
      end
      else if IsProgramOrScript(LPath) then
      begin
        LTarget := IncludeTrailingPathDelimiter(ATarget) + IntToStr(Length(AFiles) + 1) + '_' + LSearch.Name + '.bin';
        if RenameFile(LPath, LTarget) then
        begin
          SetLength(AFiles, Length(AFiles) + 1);
          AFiles[High(AFiles)] := LTarget;
        end;
      end;
    until FindNext(LSearch) <> 0;
  finally
    CloseSearch(LSearch);
  end;
  for I := 0 to High(LFolders) do
    KeepPrograms(LFolders[I], ATarget, AFiles);
end;

// removes a folder and everything in it (only used for the folder that innoextract was told to write to)
procedure RemoveFolder(const AFolder: string);
var
  LSearch: TSearchRec;
  LPath: string;
begin
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*', faAnyFile, LSearch) = 0 then
  try
    repeat
      if (LSearch.Name = '.') or (LSearch.Name = '..') then
        Continue;
      LPath := IncludeTrailingPathDelimiter(AFolder) + LSearch.Name;
      if (LSearch.Attr and faDirectory) <> 0 then
        RemoveFolder(LPath)
      else
        {$IFDEF FPC}
        SysUtils.DeleteFile(LPath);
        {$ELSE}
        System.SysUtils.DeleteFile(LPath);
        {$ENDIF}
    until FindNext(LSearch) <> 0;
  finally
    CloseSearch(LSearch);
  end;
  RemoveDir(AFolder);
end;

function InnoExtractPrograms(const AInstaller, ADestination: string; const AMaxBytes: Int64; const ASeconds: Integer): TSevenZipResult;
var
  LAll, LCommand, LStopped: string;
begin
  Result := Default(TSevenZipResult);
  Result.Path := FindInnoExtract;
  Result.Found := Result.Path <> '';
  if not Result.Found then
  begin
    Result.Note := 'innoextract.exe was not found (paths.innoextract of settings.json, the folder of the program, its subfolder tools, the path)';
    Exit;
  end;
  ForceDirectories(ADestination);
  LAll := IncludeTrailingPathDelimiter(ADestination) + '_innoextract';
  ForceDirectories(LAll);
  // -e: extract; -q: quiet; -d: the folder. The installer is only read.
  LCommand := '"' + Result.Path + '" -e -q -d "' + LAll + '" "' + AInstaller + '"';
  Result.Ran := RunWatched(LCommand, LAll, AMaxBytes, ASeconds, Result.ExitCode, LStopped);
  KeepPrograms(LAll, ADestination, Result.Files);
  RemoveFolder(LAll);
  if LStopped <> '' then
    Result.Note := 'innoextract ' + LStopped
  else if Result.ExitCode <> 0 then
    Result.Note := 'innoextract ended with the code ' + IntToStr(Result.ExitCode) + ' (it reads Inno Setup 1.2.10 to 6.0.5), ' + IntToStr(Length(Result.Files)) + ' programs and scripts kept'
  else
    Result.Note := 'innoextract: ' + IntToStr(Length(Result.Files)) + ' programs and scripts written';
end;

end.
