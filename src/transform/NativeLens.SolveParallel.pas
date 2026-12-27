// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.SolveParallel;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The search of NativeLens.TransformSolve divided among worker programs (NativeLens.SolveWorker.exe, one per processor): every worker takes every n-th key and writes its hits
// to a file; the hits are merged. Threads inside one program do not scale in every build (the memory manager of the compiler can serialize them), and a program that crashes or
// hangs costs only its own process. Without the worker program the search runs in threads of this program.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, StrUtils{$ELSE}System.SysUtils, System.Classes, System.StrUtils{$ENDIF},
  NativeLens.TransformSolve;

// The files for the workers (the data, the image, the hits) are written to the temporary folder of NativeLens.Config (paths.temp of settings.json, else the temporary folder of Windows).

// The worker program: NativeLens.SolveWorker.exe next to the running program (or the path in the entry paths.solveWorker of settings.json); '' when there is none.
function FindSolveWorker: string;

// Like SolveData, divided among processes when the worker program is there and AOptions.Threads is not 1 (Threads: how many processes, 0 = one per processor). AUsedProcesses:
// how many workers ran (0: the search ran in this program).
function SolveDataParallel(const AData, AImage: TBytes; const AOptions: TSolveOptions; out AStats: TSolveStats; out AUsedProcesses: Integer): TSolveHits;

// How many processors the computer has.
function SolveProcessorCount: Integer;

implementation

uses
  {$IFDEF FPC}Windows{$ELSE}Winapi.Windows{$ENDIF}, NativeLens.Config;

const
  // a search that takes longer than this is stopped
  MaxSeconds = 1800;

type
  TSolveStartup = {$IFDEF FPC}TStartupInfoW{$ELSE}TStartupInfo{$ENDIF};

function FileExistsText(const AName: string): Boolean;
begin
  Result := {$IFDEF FPC}SysUtils.FileExists(AName){$ELSE}System.SysUtils.FileExists(AName){$ENDIF};
end;

procedure DeleteFileText(const AName: string);
begin
  {$IFDEF FPC}SysUtils.DeleteFile(AName){$ELSE}System.SysUtils.DeleteFile(AName){$ENDIF};
end;

function SolveProcessorCount: Integer;
var
  LInfo: TSystemInfo;
begin
  GetSystemInfo(LInfo);
  Result := LInfo.dwNumberOfProcessors;
  if Result < 1 then
    Result := 1;
end;

function FindSolveWorker: string;
begin
  Result := ConfigFile('paths.solveWorker');
  if Result <> '' then
    Exit;
  Result := ExtractFilePath(ParamStr(0)) + 'NativeLens.SolveWorker.exe';
  if FileExistsText(Result) then
    Exit;
  Result := '';
end;

// Where the files for the workers go
function SolveTempFolder: string;
begin
  Result := TempFolder;
end;

procedure WriteBytes(const AFileName: string; const ABytes: TBytes);
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(AFileName, fmCreate);
  try
    if Length(ABytes) > 0 then
      LStream.WriteBuffer(ABytes[0], Length(ABytes));
  finally
    LStream.Free;
  end;
end;

function ReadBytes(const AFileName: string): TBytes;
var
  LStream: TFileStream;
begin
  SetLength(Result, 0);
  if not FileExistsText(AFileName) then
    Exit;
  LStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, LStream.Size);
    if LStream.Size > 0 then
      LStream.ReadBuffer(Result[0], LStream.Size);
  finally
    LStream.Free;
  end;
end;

function StartWorker(const AExe, AArgs: string; out AProcess: THandle): Boolean;
var
  LStartup: TSolveStartup;
  LInfo: TProcessInformation;
  LCommand: string;
begin
  FillChar(LStartup, SizeOf(LStartup), 0);
  LStartup.cb := SizeOf(LStartup);
  LStartup.dwFlags := STARTF_USESHOWWINDOW;
  LStartup.wShowWindow := SW_HIDE;
  FillChar(LInfo, SizeOf(LInfo), 0);
  LCommand := '"' + AExe + '" ' + AArgs;
  UniqueString(LCommand);
  Result := CreateProcessW(nil, PWideChar(LCommand), nil, nil, False, CREATE_NO_WINDOW or BELOW_NORMAL_PRIORITY_CLASS, nil, nil, LStartup, LInfo);
  if Result then
  begin
    CloseHandle(LInfo.hThread);
    AProcess := LInfo.hProcess;
  end;
end;

procedure RemoveFolder(const AFolder: string; AProcesses: Integer);
var
  I: Integer;
begin
  DeleteFileText(AFolder + PathDelim + 'data.bin');
  DeleteFileText(AFolder + PathDelim + 'image.bin');
  DeleteFileText(AFolder + PathDelim + 'keys.txt');
  for I := 0 to AProcesses - 1 do
    DeleteFileText(AFolder + PathDelim + 'out' + IntToStr(I) + '.bin');
  RemoveDir(AFolder);
end;

function SolveDataParallel(const AData, AImage: TBytes; const AOptions: TSolveOptions; out AStats: TSolveStats; out AUsedProcesses: Integer): TSolveHits;
var
  LWorker, LFolder, LKeys, LArgs, LKey: string;
  LProcesses: array of THandle;
  LParts: array of TSolveHits;
  LStats: TSolveStats;
  LCount, I, LStarted: Integer;
  LStart: TDateTime;
  LKeyList: TStringList;
  LRead: TBytes;
  LHits: TSolveHits;
  LAllDone, LStop: Boolean;
  LMethods: string;
begin
  AUsedProcesses := 0;
  LMethods := '-';
  for LKey in AOptions.Methods do
    if (LKey <> '') and (Pos(' ', LKey) = 0) and (Pos(',', LKey) = 0) then
      LMethods := IfThen(LMethods = '-', LKey, LMethods + ',' + LKey);
  LWorker := FindSolveWorker;
  LCount := AOptions.Threads;
  if LCount <= 0 then
    LCount := SolveProcessorCount;
  if (LWorker = '') or (LCount < 2) or (AOptions.Parts > 1) then
  begin
    Result := SolveData(AData, AImage, AOptions, AStats);
    Exit;
  end;
  LStart := Now;
  LFolder := IncludeTrailingPathDelimiter(SolveTempFolder) + 'nlsolve_' + IntToStr(GetCurrentProcessId) + '_' + IntToStr(GetTickCount);
  ForceDirectories(LFolder);
  try
    WriteBytes(LFolder + PathDelim + 'data.bin', AData);
    WriteBytes(LFolder + PathDelim + 'image.bin', AImage);
    LKeyList := TStringList.Create;
    try
      for LKey in AOptions.ExtraKeys do
        LKeyList.Add(LKey);
      LKeys := LFolder + PathDelim + 'keys.txt';
      LKeyList.SaveToFile(LKeys, TEncoding.UTF8);
    finally
      LKeyList.Free;
    end;
    SetLength(LProcesses, LCount);
    LStarted := 0;
    for I := 0 to LCount - 1 do
    begin
      LArgs := '"' + LFolder + PathDelim + 'data.bin" "' + LFolder + PathDelim + 'image.bin" "' + LFolder + PathDelim + 'out' + IntToStr(I) + '.bin" ' + IntToStr(I) + ' ' + IntToStr(LCount) +
        ' ' + IntToStr(AOptions.SuffixDigits) + ' ' + IntToStr(AOptions.MaxKeys) + ' ' + IntToStr(AOptions.MaxHits) + ' "' + LKeys + '" ' + IntToStr(AOptions.MaxSeconds) + ' ' + LMethods;
      if StartWorker(LWorker, LArgs, LProcesses[LStarted]) then
        Inc(LStarted);
    end;
    if LStarted = 0 then
    begin
      Result := SolveData(AData, AImage, AOptions, AStats);
      Exit;
    end;
    // wait for all of them; stop them when asked or when it takes too long
    LStop := False;
    repeat
      LAllDone := True;
      for I := 0 to LStarted - 1 do
        if WaitForSingleObject(LProcesses[I], 0) = WAIT_TIMEOUT then
          LAllDone := False;
      if LAllDone then
        Break;
      Sleep(50);
      if (Assigned(AOptions.Cancel) and AOptions.Cancel()) or ((Now - LStart) * 86400 > MaxSeconds + AOptions.MaxSeconds) then
      begin
        LStop := True;
        for I := 0 to LStarted - 1 do
          TerminateProcess(LProcesses[I], 1);
        Break;
      end;
    until False;
    for I := 0 to LStarted - 1 do
    begin
      WaitForSingleObject(LProcesses[I], 5000);
      CloseHandle(LProcesses[I]);
    end;
    SetLength(LParts, LStarted);
    AStats.Variants := 0;
    AStats.Keys := 0;
    AStats.Tries := 0;
    AStats.Threads := LStarted;
    if not LStop then
      for I := 0 to LStarted - 1 do
      begin
        LRead := ReadBytes(LFolder + PathDelim + 'out' + IntToStr(I) + '.bin');
        if SolveHitsFromBytes(LRead, LHits, LStats) then
        begin
          LParts[I] := LHits;
          AStats.Variants := LStats.Variants;
          AStats.Keys := LStats.Keys;
          Inc(AStats.Tries, LStats.Tries);
        end;
      end;
    AStats.Seconds := (Now - LStart) * 86400;
    AUsedProcesses := LStarted;
    Result := MergeSolveHits(LParts, AOptions.MaxHits);
  finally
    RemoveFolder(LFolder, LCount);
  end;
end;

end.
