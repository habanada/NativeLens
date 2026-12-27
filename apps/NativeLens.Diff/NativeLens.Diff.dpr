// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensDiff;

{$R 'NativeLens.Diff.res'}

// Which routines of a program are the same, changed, new or gone in a second version or variant: NativeLens.Diff <first.ai> <second.ai> [--out <folder>] [--max <lines>]
// The two arguments are the folders <name>.ai that the run of NativeLens.Auto writes (the step "pseudo --ai" makes routines-NN.pas in them). The routines are read as text and matched by
// name, by identical text and by the share of lines they have in common (NativeLens.RoutineDiff); nothing is run and no program file is opened.
// The report is written to the output; with --out the files diff.md and diff.csv are written to that folder as well.
// Exit code: 0 done, 2 wrong call, 3 no routines in one of the folders.

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$APPTYPE CONSOLE}

uses
  {$IFDEF FPC}Windows, SysUtils, Classes{$ELSE}Winapi.Windows, System.SysUtils, System.Classes{$ENDIF},
  NativeLens.RoutineDiff;

procedure SaveText(const AFile, AText: string);
var
  LStream: TFileStream;
  LBytes: TBytes;
begin
  LBytes := TEncoding.UTF8.GetBytes(AText);
  LStream := TFileStream.Create(AFile, fmCreate);
  try
    if Length(LBytes) > 0 then
      LStream.WriteBuffer(LBytes[0], Length(LBytes));
  finally
    LStream.Free;
  end;
end;

procedure WriteOut(const AText: string);
var
  LBytes: TBytes;
  LOut: THandleStream;
begin
  LBytes := TEncoding.UTF8.GetBytes(AText);
  LOut := THandleStream.Create(GetStdHandle(STD_OUTPUT_HANDLE));
  try
    if Length(LBytes) > 0 then
      LOut.WriteBuffer(LBytes[0], Length(LBytes));
  finally
    LOut.Free;
  end;
end;

var
  LOld, LNew: TDiffRoutines;
  LNoteOld, LNoteNew, LOutFolder, LArg: string;
  LResult: TDiffResult;
  LMax, I: Integer;
  LFolders: array[0..1] of string;
  LFolderCount: Integer;
  LReport: string;

begin
  ExitCode := 2;
  LOutFolder := '';
  LMax := 40;
  LFolderCount := 0;
  I := 1;
  while I <= ParamCount do
  begin
    LArg := ParamStr(I);
    if SameText(LArg, '--out') and (I < ParamCount) then
    begin
      LOutFolder := ParamStr(I + 1);
      Inc(I);
    end
    else if SameText(LArg, '--max') and (I < ParamCount) then
    begin
      LMax := StrToIntDef(ParamStr(I + 1), 40);
      Inc(I);
    end
    else if (LFolderCount < 2) and (Copy(LArg, 1, 2) <> '--') then
    begin
      LFolders[LFolderCount] := LArg;
      Inc(LFolderCount);
    end
    else
    begin
      WriteLn(ErrOutput, 'unknown argument: ', LArg);
      Exit;
    end;
    Inc(I);
  end;
  if LFolderCount <> 2 then
  begin
    WriteLn(ErrOutput, 'NativeLens.Diff <first.ai> <second.ai> [--out <folder>] [--max <lines>]');
    Exit;
  end;
  try
    LOld := LoadRoutines(LFolders[0], 60000, LNoteOld);
    LNew := LoadRoutines(LFolders[1], 60000, LNoteNew);
    if (Length(LOld) = 0) or (Length(LNew) = 0) then
    begin
      if LNoteOld <> '' then WriteLn(ErrOutput, 'first: ', LNoteOld);
      if LNoteNew <> '' then WriteLn(ErrOutput, 'second: ', LNoteNew);
      ExitCode := 3;
      Exit;
    end;
    LResult := DiffRoutines(LOld, LNew);
    LReport := DiffReportMd(ExtractFileName(ExcludeTrailingPathDelimiter(LFolders[0])), ExtractFileName(ExcludeTrailingPathDelimiter(LFolders[1])), LResult, LMax);
    WriteOut(LReport);
    if LOutFolder <> '' then
    begin
      ForceDirectories(LOutFolder);
      SaveText(IncludeTrailingPathDelimiter(LOutFolder) + 'diff.md', LReport);
      SaveText(IncludeTrailingPathDelimiter(LOutFolder) + 'diff.csv', DiffReportCsv(LResult));
    end;
    ExitCode := 0;
  except
    on E: Exception do
    begin
      WriteLn(ErrOutput, E.ClassName, ': ', E.Message);
      ExitCode := 3;
    end;
  end;
end.
