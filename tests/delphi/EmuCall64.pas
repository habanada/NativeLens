// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuCall64;
{$MODE DELPHIUNICODE}
// Interprets ONE routine of a 64 bit PE file in this process (nothing of the file runs on the processor: the interpreter reads its code as data) and prints how the run ended,
// the calls into Windows that were answered with 0, the last instructions, and writes the memory that the routine allocated to <out folder>\heap<N>_<address>.bin.
// Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuCall64.pas; run: EmuCall64 <file> <rva hex> <out folder> [arg0 hex] [arg1 hex] [arg2 hex] [arg3 hex]
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Emu.X64;
var
  LBytes: TBytes;
  LStream: TFileStream;
  LResult: TEmuResult;
  LLimits: TEmuLimits;
  LArgs, LStubs: array of UInt64;
  I, J: Integer;
  LLine: string;
  LNonZero: Int64;
begin
  if ParamCount < 3 then
  begin
    WriteLn('EmuCall64 <file> <rva hex> <out folder> [arg0 hex] ...');
    Halt(1);
  end;
  LStream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try
    SetLength(LBytes, LStream.Size);
    LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  SetLength(LArgs, 0);
  SetLength(LStubs, 0);
  for I := 4 to ParamCount do
    if Copy(ParamStr(I), 1, 1) = '!' then Emu64StopAt := StrToUInt64('$' + Copy(ParamStr(I), 2, 20))
    else if Copy(ParamStr(I), 1, 1) = '@' then Emu64Watch := Copy(ParamStr(I), 2, 1000)
    else if Copy(ParamStr(I), 1, 1) = '#' then
    begin
      SetLength(Emu64Pokes, Length(Emu64Pokes) + 2);
      Emu64Pokes[High(Emu64Pokes) - 1] := StrToUInt64('$' + Copy(ParamStr(I), 2, Pos('=', ParamStr(I)) - 2));
      Emu64Pokes[High(Emu64Pokes)] := StrToUInt64('$' + Copy(ParamStr(I), Pos('=', ParamStr(I)) + 1, 20));
    end
    else if Pos('=', ParamStr(I)) > 0 then
    begin
      // rva=value: the routine at that RVA is not run; it returns the value
      SetLength(LStubs, Length(LStubs) + 2);
      LStubs[High(LStubs) - 1] := StrToUInt64('$' + Copy(ParamStr(I), 1, Pos('=', ParamStr(I)) - 1));
      LStubs[High(LStubs)] := StrToUInt64('$' + Copy(ParamStr(I), Pos('=', ParamStr(I)) + 1, 20));
    end
    else
    begin
      SetLength(LArgs, Length(LArgs) + 1);
      LArgs[High(LArgs)] := StrToUInt64('$' + ParamStr(I));
    end;
  LLimits := EmuDefaultLimits;
  LLimits.MaxSteps := 2000000000;
  LLimits.MaxMilliseconds := 120000;
  Emu64CallRoutine(LBytes, StrToInt('$' + ParamStr(2)), LArgs, LStubs, LLimits, LResult);
  WriteLn('stop: ', EmuStopText(LResult.Stop), '; steps: ', LResult.Steps, '; rax 0x', IntToHex(LResult.Rax, 1));
  WriteLn('note: ', LResult.Note);
  for I := 0 to High(LResult.ApiCalls) do WriteLn('api: ', LResult.ApiCalls[I]);
  ForceDirectories(ParamStr(3));
  LLine := '';
  for I := 0 to High(LResult.Regs) do LLine := LLine + IntToHex(LResult.Regs[I], 1) + ' ';
  WriteLn('regs rax rcx rdx rbx rsp rbp rsi rdi r8-r15 rip: ', LLine);
  if Length(LResult.Image) > 0 then
  begin
    LStream := TFileStream.Create(ParamStr(3) + '\image.bin', fmCreate);
    try
      LStream.WriteBuffer(LResult.Image[0], Length(LResult.Image));
    finally
      LStream.Free;
    end;
  end;
  for I := 0 to High(LResult.ReadLog) do WriteLn('read ', I, ': ', LResult.ReadLog[I]);
  for I := 0 to High(LResult.ApiLog) do WriteLn('call ', I, ': ', LResult.ApiLog[I]);
  LLine := '';
  for J := 0 to High(LResult.Trace) do
    LLine := LLine + IntToHex(LResult.Trace[J], 8) + ' ';
  WriteLn('last ', Length(LResult.Trace), ': ', LLine);
  ForceDirectories(ParamStr(3));
  for I := 0 to High(LResult.Heap) do
  begin
    LNonZero := 0;
    for J := 0 to High(LResult.Heap[I].Data) do
      if LResult.Heap[I].Data[J] <> 0 then Inc(LNonZero);
    WriteLn('heap ', I, ' at 0x', IntToHex(LResult.Heap[I].Base, 1), ' size ', Length(LResult.Heap[I].Data), ' non-zero bytes ', LNonZero);
    if LNonZero > 0 then
    begin
      LStream := TFileStream.Create(ParamStr(3) + '\heap' + IntToStr(I) + '_' + IntToHex(LResult.Heap[I].Base, 1) + '.bin', fmCreate);
      try
        LStream.WriteBuffer(LResult.Heap[I].Data[0], Length(LResult.Heap[I].Data));
      finally
        LStream.Free;
      end;
    end;
  end;
end.
