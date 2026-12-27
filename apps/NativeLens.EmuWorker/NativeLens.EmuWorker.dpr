// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensEmuWorker;

{$R 'NativeLens.EmuWorker.res'}

// The worker program of the interpreters (NativeLens.Emu.X86 / NativeLens.Emu.X64): NativeLens.EmuWorker <in file> <out file>
// It reads the packed file, carries out its loader in memory (nothing of the file is run on the processor, no call into Windows is made for it) and writes the result for the program that
// started it (NativeLens.Delphi.EmuWire). It is started by NativeLens.Delphi.EmuWorker inside a job object (memory limit, one process, no windows), with a restricted token and a low
// integrity level where Windows allows it, and is stopped from outside when it takes too long: a loader that crashes the interpreter or hangs it costs only this process.
// Call: NativeLens.EmuWorker <in file> <out file> [steps milliseconds image-bytes memory-bytes [capture] [advanced]] (capture: a 64 bit file is started at its entry point and the programs that it builds in memory are returned;
// advanced: the advanced interpreter (NativeLens.EmuAdv.*, through NativeLens.Delphi.EmuAdvanced) instead of the basic one); the limits that are not given are the defaults of NativeLens.Emu.X86.
// Exit code: 0 result written, 2 wrong call, 3 failed (the text is on the error output).

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$APPTYPE CONSOLE}

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF},
  NativeLens.Emu.X86, NativeLens.Emu.X64, NativeLens.Delphi.EmuWire, NativeLens.Delphi.EmuAdvanced;

var
  LLimits: TEmuLimits;
  LStream: TFileStream;
  LBytes: TBytes;
  LResult: TEmuResult;
  LMachine: Cardinal;
  LPE, LArg: Integer;
  LCapture, LAdvanced: Boolean;

begin
  ExitCode := 2;
  if (ParamCount <> 2) and (ParamCount < 6) then Exit;
  LCapture := False;
  LAdvanced := False;
  for LArg := 7 to ParamCount do
    if ParamStr(LArg) = 'capture' then LCapture := True
    else if ParamStr(LArg) = 'advanced' then LAdvanced := True
    else Exit;
  LLimits := EmuDefaultLimits;
  if ParamCount >= 6 then
  begin
    LLimits.MaxSteps := StrToInt64Def(ParamStr(3), LLimits.MaxSteps);
    LLimits.MaxMilliseconds := Cardinal(StrToInt64Def(ParamStr(4), LLimits.MaxMilliseconds));
    LLimits.MaxImageBytes := Cardinal(StrToInt64Def(ParamStr(5), LLimits.MaxImageBytes));
    LLimits.MaxMemoryBytes := Cardinal(StrToInt64Def(ParamStr(6), LLimits.MaxMemoryBytes));
  end;
  try
    LStream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
    try
      if LStream.Size > $20000000 then
        raise Exception.Create('the file is larger than 512 MB');
      SetLength(LBytes, LStream.Size);
      if LStream.Size > 0 then LStream.ReadBuffer(LBytes[0], LStream.Size);
    finally
      LStream.Free;
    end;
    LMachine := 0;
    if Length(LBytes) > $100 then
    begin
      LPE := Integer(LBytes[$3C]) or (Integer(LBytes[$3D]) shl 8) or (Integer(LBytes[$3E]) shl 16);
      if (LPE > 0) and (LPE + 6 < Length(LBytes)) then
        LMachine := Cardinal(LBytes[LPE + 4]) or (Cardinal(LBytes[LPE + 5]) shl 8);
    end;
    if LAdvanced then
    begin
      if (LMachine = $8664) and LCapture then EmuAdvCapture(LBytes, LLimits, LResult)
      else EmuAdvUnpack(LBytes, LLimits, LResult);
    end
    else if (LMachine = $8664) and LCapture then
      Emu64Capture(LBytes, LLimits, LResult)
    else if LMachine = $8664 then
      Emu64Unpack(LBytes, LLimits, LResult)
    else
      EmuUnpack(LBytes, LLimits, LResult);
    if LResult.Engine = '' then LResult.Engine := 'basic';
    EmuResultSave(LResult, ParamStr(2));
    ExitCode := 0;
  except
    on E: Exception do
    begin
      WriteLn(ErrOutput, E.ClassName + ': ' + E.Message);
      ExitCode := 3;
    end;
  end;
end.
