// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuCapture64;
{$MODE DELPHIUNICODE}
// Capture run of a 64 bit PE file in the interpreter (nothing of the file runs on the processor): EmuCapture64 <file> <out folder> [steps] [milliseconds]
// Writes every program that the run built in memory to <out folder>\capture<N>.bin and prints how the run ended.
// Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuCapture64.pas
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Emu.X64;
var
  LBytes: TBytes;
  LStream: TFileStream;
  LResult: TEmuResult;
  LLimits: TEmuLimits;
  I: Integer;
  LOk: Boolean;
begin
  if ParamCount < 2 then
  begin
    WriteLn('EmuCapture64 <file> <out folder> [steps] [milliseconds]');
    Halt(1);
  end;
  LStream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try
    SetLength(LBytes, LStream.Size);
    LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  LLimits := EmuDefaultLimits;
  LLimits.MaxSteps := 2000000000;
  LLimits.MaxMilliseconds := 240000;
  if ParamCount >= 3 then LLimits.MaxSteps := StrToInt64(ParamStr(3));
  if ParamCount >= 4 then LLimits.MaxMilliseconds := Cardinal(StrToInt64(ParamStr(4)));
  ForceDirectories(ParamStr(2));
  LOk := Emu64Capture(LBytes, LLimits, LResult);
  WriteLn('stop: ', EmuStopText(LResult.Stop), '; steps: ', LResult.Steps, '; note: ', LResult.Note);
  WriteLn('captures: ', Length(LResult.Captures));
  for I := 0 to High(LResult.ApiLog) do if (Copy(LResult.ApiLog[I], 1, 8) = 'capture:') or (Copy(LResult.ApiLog[I], 1, 9) = 'ringdebug') then WriteLn(LResult.ApiLog[I]);
  for I := 0 to High(LResult.Captures) do
  begin
    WriteLn('  ', I, ': ', LResult.CaptureNotes[I]);
    LStream := TFileStream.Create(ParamStr(2) + '\capture' + IntToStr(I) + '.bin', fmCreate);
    try
      LStream.WriteBuffer(LResult.Captures[I][0], Length(LResult.Captures[I]));
    finally
      LStream.Free;
    end;
  end;
  if not LOk then Halt(2);
end.
