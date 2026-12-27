// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuWorkerStart;
{$MODE DELPHIUNICODE}
// Starts NativeLens.EmuWorker.exe the way the analysis does (job object, restricted token, low integrity) on a file and prints the note:
// to check the start of the worker from an elevated and from a normal program. The interpreter only reads the file; nothing of it runs.
// Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuWorkerStart.pas; run: EmuWorkerStart <file> (paths.emuWorker of a settings.json next to this program names the worker when it is not beside this program)
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Delphi.EmuWorker;
var
  LBytes: TBytes;
  LStream: TFileStream;
  LResult: TEmuResult;
  LNote: string;
  LOk: Boolean;
begin
  LStream := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try
    SetLength(LBytes, LStream.Size);
    if LStream.Size > 0 then LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  WriteLn('worker: ', FindEmuWorker);
  LOk := EmuUnpackInWorker(LBytes, LResult, LNote);
  WriteLn('unpacked: ', LOk);
  WriteLn('note: ', LNote);
  // what the interpreter in the worker says about the run (why it ended)
  WriteLn('stop: ', EmuStopText(LResult.Stop), '; steps: ', LResult.Steps);
  if LResult.Note <> '' then WriteLn('interpreter: ', LResult.Note);
  if ParamCount > 1 then ReadLn;
end.
