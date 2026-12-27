// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DumpPeTool;
{$MODE DELPHIUNICODE}
// DumpPeTool <packed file> <out file>: interprets the loader (nothing is run) and writes the unpacked program as a PE file (BuildDumpPe).
// Build: fpc -Mdelphiunicode -Fu../../src/delphi -Fu../../src/emulation -Fu../../src/unpack DumpPeTool.pas
uses SysUtils, Classes, NativeLens.Emu.X86, NativeLens.Emu.X64, NativeLens.Delphi.Imports, NativeLens.Delphi.DumpPe;
var
  S: TFileStream;
  B, Exe: TBytes;
  R: TEmuResult;
  L: TEmuLimits;
  E: TArray<TDelphiImportEntry>;
  I: Integer;
  Note: string;
  Ok: Boolean;
begin
  S := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, S.Size);
  S.ReadBuffer(B[0], S.Size);
  S.Free;
  L := EmuDefaultLimits;
  if (Length(B) > $100) and (B[B[$3C] + 4] = $64) and (B[B[$3C] + 5] = $86) then Ok := Emu64Unpack(B, L, R) else Ok := EmuUnpack(B, L, R);
  WriteLn('unpack ', Ok, ' ', EmuStopText(R.Stop), ' ', R.Note);
  if not Ok then Halt(1);
  SetLength(E, Length(R.Imports));
  for I := 0 to High(R.Imports) do
  begin
    E[I].Module := R.Imports[I].Module;
    E[I].Name := R.Imports[I].Name;
    E[I].Ordinal := R.Imports[I].Ordinal;
    E[I].SlotRVA := R.Imports[I].SlotRVA;
  end;
  if not BuildDumpPe(R.Image, R.OepRVA, E, Exe, Note) then
  begin
    WriteLn('build failed: ', Note);
    Halt(2);
  end;
  WriteLn(Note, '; entry 0x', IntToHex(R.OepRVA, 1), '; ', Length(Exe), ' bytes');
  S := TFileStream.Create(ParamStr(2), fmCreate);
  S.WriteBuffer(Exe[0], Length(Exe));
  S.Free;
end.
