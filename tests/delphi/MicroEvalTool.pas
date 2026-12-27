// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MicroEvalTool;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

uses SysUtils, Classes, NativeLens.Pseudo.Insn, NativeLens.Pseudo.MicroIR, NativeLens.Pseudo.MicroEval;

const FlagPositions: array[TMicroFlag] of Integer = (0, 6, 7, 11, 2);

function HexValue(const S: string): UInt64;
begin
  if not TryStrToUInt64('$' + S, Result) then raise EConvertError.Create('invalid hex field');
end;

function ReadFlags(const V: UInt64): TMicroFlags;
var F: TMicroFlag;
begin
  Result := [];
  for F := Low(TMicroFlag) to High(TMicroFlag) do if (V and (UInt64(1) shl FlagPositions[F])) <> 0 then Include(Result, F);
end;

function WriteFlags(const V: TMicroFlags): string;
var F: TMicroFlag; N: UInt64;
begin
  N := 0;
  for F := Low(TMicroFlag) to High(TMicroFlag) do if F in V then N := N or (UInt64(1) shl FlagPositions[F]);
  Result := IntToHex(N, 3);
end;

procedure Process(const Line: string; const Parts: TStringList);
var S: TMicroState; P: TMicroProgram; Ins: TAsmInsn; Trace: TMicroTrace; Status: TMicroEvalStatus;
  W, Size, I: Integer; Data: string;
begin
  Parts.DelimitedText := Line;
  if Parts.Count <> 24 then raise EConvertError.Create('expected 24 fields');
  W := StrToInt(Parts[0]); Size := StrToInt(Parts[2]);
  if not (W in [32, 64]) then raise EConvertError.Create('invalid width');
  InitMicroState(S, W); S.IP := HexValue(Parts[1]);
  S.Flags := ReadFlags(HexValue(Parts[4])); S.KnownFlags := ReadFlags(HexValue(Parts[5]));
  S.MemoryBase := HexValue(Parts[6]); Data := Parts[7];
  if Odd(Length(Data)) or (Length(Data) div 2 > MicroMemoryLimit) then raise EConvertError.Create('invalid memory size');
  SetLength(S.Memory, Length(Data) div 2);
  for I := 0 to High(S.Memory) do S.Memory[I] := Byte(HexValue(Copy(Data, I * 2 + 1, 2)));
  for I := 0 to 15 do S.Registers[I] := HexValue(Parts[I + 8]);
  if not ParseInsn(S.IP, Size, Parts[3], Ins) or not TryLiftMicroIR(Ins, W, P) then begin WriteLn('fallback'); Exit; end;
  Status := EvaluateMicroIR(P, S, Trace);
  Write(Ord(Status), #9, Trace.FailedOp, #9, IntToHex(S.IP, 16), #9, WriteFlags(S.Flags), #9, WriteFlags(S.KnownFlags), #9, Ord(Trace.Transfer), #9, Ord(Trace.Taken));
  for I := 0 to 15 do Write(#9, IntToHex(S.Registers[I], 16));
  for I := 0 to 15 do Write(#9, IntToHex(S.Known[I], 16));
  Write(#9);
  for I := 0 to High(S.Memory) do Write(IntToHex(S.Memory[I], 2));
  Write(#9, Trace.Count);
  for I := 1 to Trace.Count do
    Write(#9, Ord(Trace.Events[I].Write), ':', IntToHex(Trace.Events[I].Address, 16), ':', Trace.Events[I].Bits, ':', IntToHex(Trace.Events[I].Value, 16));
  WriteLn;
end;

var Line: string; Parts: TStringList;
begin
  Parts := TStringList.Create;
  try
    Parts.Delimiter := #9; Parts.StrictDelimiter := True; Parts.QuoteChar := #0;
    while not EOF do
    begin
      ReadLn(Line);
      if Line = '' then Continue;
      try Process(Line, Parts); except on E: Exception do WriteLn('error', #9, E.Message); end;
      Flush(Output);
    end;
  finally Parts.Free; end;
end.
