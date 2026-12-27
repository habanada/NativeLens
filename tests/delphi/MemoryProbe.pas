// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MemoryProbe;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Flow, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Lift;

procedure Probe(const AFile: string);
var
  Lines: TStringList;
  Insns: TAsmInsns;
  C: TCfg;
  G: TScalarFlow;
  L: TLifter;
  I, B: Integer;
  V: UInt64;
  E: TExpr;
begin
  Lines := TStringList.Create;
  try
    Lines.LoadFromFile(AFile);
    SetLength(Insns, Lines.Count);
    for I := 0 to High(Insns) do ParseInsn($1000 + UInt64(I) * 2, 2, Lines[I], Insns[I]);
  finally
    Lines.Free;
  end;
  L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True, nil);
  try
    C := L.Cfg;
    G := TScalarFlow.Create(C);
    try
      case G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) of
        fvConstant: Write(IntToHex(V, 16));
        fvOrigin: Write('r', V);
      else Write('?');
      end;
      Write(#9);
      L.Run;
      B := C.BlockAt(Insns[High(Insns)].Address);
      E := L.Blocks[B].ReturnValue;
      if E = nil then WriteLn('?') else WriteLn(ExprText(E));
    finally
      G.Free;
    end;
  finally
    L.Free;
  end;
end;

var I: Integer;
begin
  for I := 1 to ParamCount do Probe(ParamStr(I));
end.
