// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MicroSSAProbe;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

uses SysUtils, Classes, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Flow;

const
  FlagPositions: array[FlowCF..FlowPF] of Integer = (0, 6, 7, 11, 2);
  OutputRegisters: array[0..2] of Integer = (RegEax, RegEdx, RegEcx);

function HexValue(const S: string): UInt64;
begin
  if not TryStrToUInt64('$' + S, Result) then raise EConvertError.Create('invalid hex field');
end;

procedure Process(const Line: string; const Parts: TStringList);
var Insns: TAsmInsns; C: TCfg; G: TScalarFlow; W, Size, I, Target: Integer;
  Address, Flags, Values, Known, V, Prior, PriorKnown: UInt64;
  E: TFlowDivisionEffect;
  DivisionMode: Boolean;

  procedure Add(const Text: string; const Bytes: Integer);
  var K: Integer;
  begin
    K := Length(Insns); SetLength(Insns, K + 1);
    if not ParseInsn(Address, Bytes, Text, Insns[K]) then raise EConvertError.Create('invalid listing');
    Inc(Address, UInt64(Bytes));
  end;

  procedure PrintValue(const N: Integer);
  begin
    if G.ValueOf(N, V) = fvConstant then Write(#9, IntToHex(V, 16)) else Write(#9, '?');
  end;

  procedure ReadFlags(const After: Boolean; out AValues, AKnown: UInt64);
  var F, N: Integer; X: UInt64;
  begin
    AValues := 0; AKnown := 0;
    for F := FlowCF to FlowPF do
    begin
      if After then N := G.AfterVersion(Target, F) else N := G.BeforeVersion(Target, F);
      if G.ValueOf(N, X) = fvConstant then
      begin
        AKnown := AKnown or (UInt64(1) shl FlagPositions[F]);
        AValues := AValues or ((X and 1) shl FlagPositions[F]);
      end;
    end;
  end;

begin
  Parts.DelimitedText := Line;
  if Parts.Count <> 7 then raise EConvertError.Create('expected seven fields');
  W := StrToInt(Parts[0]); Size := StrToInt(Parts[1]); Flags := HexValue(Parts[3]);
  if not (W in [32, 64]) or not (Size in [1..15]) then raise EConvertError.Create('invalid instruction context');
  Address := $1000; Insns := nil;
  if (Flags and $800) <> 0 then
  begin
    Add('mov ebx, 0x7fffffff', 5); Add('add ebx, 1', 3);
  end
  else Add('xor ebx, ebx', 2);
  if (Flags and 1) <> 0 then Add('stc', 1) else Add('clc', 1);
  for I := 0 to High(OutputRegisters) do Add('mov ' + RegName(OutputRegisters[I], W) + ', 0x' + IntToHex(HexValue(Parts[I + 4]), W div 4), 5 + 5 * Ord(W = 64));
  Target := Length(Insns);
  Add(Parts[2], Size); Add('ret', 1);
  C := TCfg.Create(Insns, $1000, Address, W = 64);
  try
    DivisionMode := ParamStr(1) = '--division';
    if DivisionMode then G := TScalarFlow.CreateDivisionAnalysis(C) else G := TScalarFlow.Create(C);
    try
      if not G.Ready then begin WriteLn('unavailable'); Exit; end;
      ReadFlags(False, Prior, PriorKnown); ReadFlags(True, Values, Known);
      Write('ok', #9, IntToHex(Prior, 3), #9, IntToHex(PriorKnown, 3), #9, IntToHex(Values, 3), #9, IntToHex(Known, 3));
      for I := 0 to High(OutputRegisters) do
        PrintValue(G.AfterVersion(Target, OutputRegisters[I]));
      if DivisionMode then
      begin
        if G.DivisionEffect(Target, E) then
        begin
          PrintValue(E.Fault); PrintValue(E.Quotient); PrintValue(E.Remainder);
        end
        else Write(#9, 'unavailable');
      end;
      WriteLn;
    finally G.Free; end;
  finally C.Free; end;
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
