// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuDiag64;
{$MODE DELPHIUNICODE}
// Capture run of a 64 bit PE file in the interpreter (nothing of the file runs on the processor) and the facts about why it ended: stop, note, registers, last
// instructions, the first API calls and the first reads of the made-up module list. EmuDiag64 <file> [steps] [milliseconds]
// Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuDiag64.pas
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Emu.X64;
var
  LBytes: TBytes;
  LStream: TFileStream;
  LResult: TEmuResult;
  LLimits: TEmuLimits;
  I: Integer;
begin
  if ParamCount < 1 then Halt(1);
  LStream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try
    SetLength(LBytes, LStream.Size);
    LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  LLimits := EmuDefaultLimits;
  LLimits.MaxSteps := 2000000000;
  LLimits.MaxMilliseconds := 120000;
  if ParamCount >= 2 then LLimits.MaxSteps := StrToInt64(ParamStr(2));
  if ParamCount >= 3 then LLimits.MaxMilliseconds := Cardinal(StrToInt64(ParamStr(3)));
  Emu64Capture(LBytes, LLimits, LResult);
  WriteLn('stop: ', EmuStopText(LResult.Stop), '; steps: ', LResult.Steps, '; note: ', LResult.Note);
  Write('regs:'); for I := 0 to High(LResult.Regs) do Write(' ', IntToHex(LResult.Regs[I], 1)); WriteLn;
  Write('trace:'); for I := 0 to High(LResult.Trace) do if I >= High(LResult.Trace) - 40 then Write(' ', IntToHex(LResult.Trace[I], 1)); WriteLn;
  WriteLn('api log: ', Length(LResult.ApiLog)); for I := 0 to High(LResult.ApiLog) do if I < 40 then WriteLn('  ', LResult.ApiLog[I]);
  WriteLn('read log: ', Length(LResult.ReadLog)); for I := 0 to High(LResult.ReadLog) do if I < 60 then WriteLn('  ', LResult.ReadLog[I]);
  WriteLn('captures: ', Length(LResult.Captures));
end.
