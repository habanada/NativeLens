// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program CodeCorrelateStat;
{$MODE DELPHIUNICODE}
// Reads every file of a folder as bytes (nothing is run) and counts the code levels (NativeLens.CodeCorrelate) of the
// injection rules. Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe CodeCorrelateStat.pas; run: CodeCorrelateStat <folder> [list]
uses SysUtils, Classes, NativeLens.CodeCorrelate;

const
  Names: array[0..5] of string = ('inject', 'alloc-remote', 'hollowing', 'hijack', 'dll-by-name', 'download-run');
  Rules: array[0..5] of string = (
    'WriteProcessMemory|NtWriteVirtualMemory + CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|NtQueueApcThread|SetThreadContext',
    'VirtualAllocEx|NtAllocateVirtualMemory + OpenProcess|NtOpenProcess',
    'NtUnmapViewOfSection|ZwUnmapViewOfSection + WriteProcessMemory|NtWriteVirtualMemory + SetThreadContext|NtSetContextThread|ResumeThread|NtResumeThread',
    'SuspendThread|NtSuspendThread + SetThreadContext|NtSetContextThread + ResumeThread|NtResumeThread',
    'CreateRemoteThread + LoadLibraryA|LoadLibraryW + WriteProcessMemory',
    'URLDownloadToFile|InternetReadFile|WinHttpReadData + ShellExecute|WinExec|CreateProcess');
var
  LSearch: TSearchRec;
  LDir: string;
  LBytes: TBytes;
  LStream: TFileStream;
  LCorr: TCorrelator;
  LRes: TCodeCorrelation;
  R, L, LFiles: Integer;
  LCount: array[0..5, 0..4] of Integer;
begin
  LDir := IncludeTrailingPathDelimiter(ParamStr(1));
  FillChar(LCount, SizeOf(LCount), 0);
  LFiles := 0;
  if FindFirst(LDir + '*', faAnyFile, LSearch) = 0 then
  repeat
    if (LSearch.Attr and faDirectory) <> 0 then Continue;
    if LSearch.Size > 64 * 1024 * 1024 then Continue;
    try
      LStream := TFileStream.Create(LDir + LSearch.Name, fmOpenRead or fmShareDenyNone);
      try
        SetLength(LBytes, LStream.Size);
        if LStream.Size > 0 then LStream.ReadBuffer(LBytes[0], LStream.Size);
      finally
        LStream.Free;
      end;
      LCorr := TCorrelator.Create(LBytes, False);
      try
        if not LCorr.Valid then Continue;
        Inc(LFiles);
        for R := 0 to High(Rules) do
        begin
          LRes := LCorr.Correlate(Rules[R]);
          Inc(LCount[R, LRes.Level]);
          if (ParamCount > 1) and (LRes.Level >= 1) then
            WriteLn(LSearch.Name, #9, Names[R], #9, LRes.Level);
        end;
      finally
        LCorr.Free;
      end;
    except
      on E: Exception do WriteLn('ERROR ', LSearch.Name, ': ', E.ClassName, ' ', E.Message);
    end;
  until FindNext(LSearch) <> 0;
  FindClose(LSearch);
  WriteLn('files (x86/x64 PE): ', LFiles);
  WriteLn('rule', #9, 'not imported/checked', #9, 'no call found', #9, 'apart', #9, 'call chain', #9, 'one routine');
  for R := 0 to High(Rules) do
    WriteLn(Names[R], #9, LCount[R, 0], #9, LCount[R, 1], #9, LCount[R, 2], #9, LCount[R, 3], #9, LCount[R, 4]);
end.
