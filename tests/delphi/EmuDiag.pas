// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuDiag;
{$MODE DELPHIUNICODE}
// Interprets the loader of a packed 32 bit file in this process (nothing of the file runs on the processor: the interpreter reads its code as data) and prints why the run
// ended: the stop, the note, the entry found, the pages the run wrote, and the last instructions. To see why a packer is not undone.
// Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuDiag.pas; run: EmuDiag <file>...
uses SysUtils, Classes, NativeLens.Emu.X86;

function LoadBytes(const APath: string): TBytes;
var
  LStream: TFileStream;
begin
  Result := nil;
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, LStream.Size);
    if LStream.Size > 0 then LStream.ReadBuffer(Result[0], LStream.Size);
  finally
    LStream.Free;
  end;
end;

function InWritten(const AResult: TEmuResult; AAddr: Cardinal): Boolean;
var
  LRva: Cardinal;
  I: Integer;
begin
  Result := False;
  if AAddr < AResult.ImageBase then Exit;
  LRva := AAddr - AResult.ImageBase;
  for I := 0 to High(AResult.Written) do
    if (LRva >= AResult.Written[I]) and (LRva < AResult.Written[I] + 4096) then Exit(True);
end;

var
  I, J: Integer;
  LBytes: TBytes;
  LResult: TEmuResult;
  LOk: Boolean;
  LLine: string;
begin
  for I := 1 to ParamCount do
  begin
    LBytes := LoadBytes(ParamStr(I));
    LResult := Default(TEmuResult);
    LOk := EmuUnpack(LBytes, EmuDefaultLimits, LResult);
    WriteLn('== ', ExtractFileName(ParamStr(I)));
    WriteLn('ok: ', LOk, '; stop: ', EmuStopText(LResult.Stop), '; steps: ', LResult.Steps, '; base 0x', IntToHex(LResult.ImageBase, 8), '; entry RVA 0x', IntToHex(LResult.EntryRVA, 1),
      '; OEP RVA 0x', IntToHex(LResult.OepRVA, 1));
    WriteLn('note: ', LResult.Note);
    WriteLn('written pages: ', Length(LResult.Written), '; imports: ', Length(LResult.Imports));
    LLine := '';
    for J := High(LResult.Trace) - 19 to High(LResult.Trace) do
      if J >= 0 then
      begin
        LLine := LLine + IntToHex(LResult.Trace[J], 8);
        if InWritten(LResult, LResult.Trace[J]) then LLine := LLine + 'w';
        LLine := LLine + ' ';
      end;
    WriteLn('last 20: ', LLine);
  end;
end.
