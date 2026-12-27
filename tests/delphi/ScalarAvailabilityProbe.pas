// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ScalarAvailabilityProbe;
{$MODE DELPHIUNICODE}
uses SysUtils, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Idioms, NativeLens.Pseudo.Print;
var A: TPseudoArena; L: TStmts; S: TStmt; I: Integer;
function V(const N: string): TExpr;
begin Result := A.Var_(N); end;
function C(const N: Int64): TExpr;
begin Result := A.Const_(N, 32); end;
function Calc: TExpr;
begin Result := A.Bin('xor', V('p1'), V('p2')); end;
function Put(const N: string; const E: TExpr): TStmt;
begin Result := A.Assign(V(N), E, 0); end;
function List(const Items: array of TStmt): TStmts;
var J: Integer;
begin
  SetLength(Result, Length(Items));
  for J := 0 to High(Items) do Result[J] := Items[J];
end;
function Branch(const Left, Right: TStmts): TStmt;
begin
  Result := A.Stmt(sIf, 0);
  Result.Value := A.Bin('=', V('p3'), C(0));
  Result.Body := Left; Result.Other := Right;
end;
begin
  for I := 0 to 7 do
  begin
    A := TPseudoArena.Create;
    try
      case I of
        0: L := List([Put('r8', Calc), Put('r9', Calc), Put('Result', A.Bin('or', V('r8'), V('r9')))]);
        1: L := List([Put('r8', Calc), Branch(List([Put('r9', Calc)]), List([Put('r9', C(7))])), Put('Result', V('r9'))]);
        2: L := List([Branch(List([Put('r8', Calc)]), List([Put('r8', Calc)])), Put('r9', Calc), Put('Result', V('r9'))]);
        3: L := List([Put('r8', Calc), Branch(List([Put('r8', C(7))]), List([Put('r8', C(9))])), Put('Result', V('r8'))]);
        4: L := List([Put('r8', Calc), Branch(List([Put('r8', C(7))]), nil), Put('Result', V('r8'))]);
        5: L := List([Put('r8', Calc), Put('p1', C(7)), Put('r9', Calc), Put('Result', A.Bin('xor', V('r8'), V('r9')))]);
        6: L := List([Put('r8', Calc), Branch(List([Put('r8', C(7))]), nil), Put('r9', Calc), Put('Result', A.Bin('xor', V('r8'), V('r9')))]);
        7: begin
          S := A.Stmt(sRepeat, 0);
          S.Body := List([Put('r8', Calc), Put('r9', Calc), Put('p3', A.Bin('-', V('p3'), C(1)))]);
          S.Value := A.Bin('=', V('p3'), C(0));
          L := List([S, Put('Result', V('r9'))]);
        end;
      end;
      if ParamStr(1) = 'opt' then OptimizeScalarCopies(A, L, True);
      WriteLn('function Fixture', I, '(p1, p2, p3: Int64): Int64;');
      WriteLn('var r8, r9: Int64;');
      WriteLn('begin');
      Write(PrintStatements(L, 1));
      WriteLn('end;');
    finally A.Free; end;
  end;
end.
