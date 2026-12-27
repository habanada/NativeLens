// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensSolveWorker;

{$R 'NativeLens.SolveWorker.res'}

// The worker program of the search for a cipher (NativeLens.TransformSolve): it takes every n-th key of the search and writes its hits to a file for the program that started it
// (NativeLens.SolveParallel). It only reads the files that it is given and computes; nothing of them is run.
// Call: NativeLens.SolveWorker <data file> <image file> <out file> <part> <parts> [digits [max keys [max hits [keys file [seconds]]]]]
// (keys file: one key text per line, tried first). Exit code: 0 result written, 2 wrong call, 3 failed (the text is on the error output).

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$APPTYPE CONSOLE}

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF},
  NativeLens.TransformSolve;

function ReadAll(const AFileName: string): TBytes;
var
  LStream: TFileStream;
begin
  SetLength(Result, 0);
  LStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
  try
    if LStream.Size > $20000000 then
      raise Exception.Create('the file is larger than 512 MB');
    SetLength(Result, LStream.Size);
    if LStream.Size > 0 then
      LStream.ReadBuffer(Result[0], LStream.Size);
  finally
    LStream.Free;
  end;
end;

var
  LData, LImage, LOut: TBytes;
  LOptions: TSolveOptions;
  LStats: TSolveStats;
  LHits: TSolveHits;
  LKeys, LList: TStringList;
  LStream: TFileStream;
  I: Integer;
begin
  ExitCode := 2;
  if (ParamCount < 5) or (ParamCount > 11) then
    Exit;
  try
    LOptions := DefaultSolveOptions;
    LOptions.Threads := 1;
    LOptions.Part := StrToIntDef(ParamStr(4), 0);
    LOptions.Parts := StrToIntDef(ParamStr(5), 1);
    if (LOptions.Parts < 1) or (LOptions.Part < 0) or (LOptions.Part >= LOptions.Parts) then
      Exit;
    if ParamCount >= 6 then LOptions.SuffixDigits := StrToIntDef(ParamStr(6), LOptions.SuffixDigits);
    if ParamCount >= 7 then LOptions.MaxKeys := StrToIntDef(ParamStr(7), LOptions.MaxKeys);
    if ParamCount >= 8 then LOptions.MaxHits := StrToIntDef(ParamStr(8), LOptions.MaxHits);
    if (ParamCount >= 9) and FileExists(ParamStr(9)) then
    begin
      LKeys := TStringList.Create;
      try
        LKeys.LoadFromFile(ParamStr(9), TEncoding.UTF8);
        SetLength(LOptions.ExtraKeys, LKeys.Count);
        for I := 0 to LKeys.Count - 1 do
          LOptions.ExtraKeys[I] := LKeys[I];
      finally
        LKeys.Free;
      end;
    end;
    if ParamCount >= 10 then LOptions.MaxSeconds := StrToIntDef(ParamStr(10), LOptions.MaxSeconds);
    // the methods to try, divided by commas ('-': all)
    if (ParamCount >= 11) and (ParamStr(11) <> '-') and (ParamStr(11) <> '') then
    begin
      LList := TStringList.Create;
      try
        LList.StrictDelimiter := True;
        LList.Delimiter := ',';
        LList.DelimitedText := ParamStr(11);
        SetLength(LOptions.Methods, LList.Count);
        for I := 0 to LList.Count - 1 do
          LOptions.Methods[I] := LList[I];
      finally
        LList.Free;
      end;
    end;
    LData := ReadAll(ParamStr(1));
    LImage := ReadAll(ParamStr(2));
    LHits := SolveData(LData, LImage, LOptions, LStats);
    LOut := SolveHitsToBytes(LHits, LStats);
    LStream := TFileStream.Create(ParamStr(3), fmCreate);
    try
      if Length(LOut) > 0 then
        LStream.WriteBuffer(LOut[0], Length(LOut));
    finally
      LStream.Free;
    end;
    ExitCode := 0;
  except
    on E: Exception do
    begin
      WriteLn(ErrOutput, E.ClassName + ': ' + E.Message);
      ExitCode := 3;
    end;
  end;
end.
