// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PseudoTests;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
// PseudoTests: positive and negative tests of the idioms and of the structuring of the pseudo-Pascal lifter. The idiom tests build statements by hand (no disassembler), the
// structure tests lift small made-up routines. A negative test is one where the pattern is nearly there but the rewriting would change what the code means: the statements
// must stay as they are.
//
//   PseudoTests          runs all checks; exit code 0 when all pass
uses SysUtils, Classes, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Structure,
  NativeLens.Pseudo.Idioms, NativeLens.Pseudo.Print, NativeLens.Pseudo.Flow, NativeLens.Pseudo.Memory, NativeLens.Pseudo.Dominance, NativeLens.Pseudo.ProgramFlow, NativeLens.Pseudo.MicroIR, NativeLens.Pseudo.MicroEval;

var
  Checks, Failures: Integer;
  A: TPseudoArena;
  NextAddress: UInt64;

procedure Check(const AName: string; const ACondition: Boolean; const ADetail: string = '');
begin
  Inc(Checks);
  if ACondition then
    WriteLn('ok    ', AName)
  else
  begin
    Inc(Failures);
    WriteLn('FAIL  ', AName, '  ', ADetail);
  end;
end;

function V(const AName: string): TExpr;
begin
  Result := A.Var_(AName);
end;

function C(const AValue: Int64): TExpr;
begin
  Result := A.Const_(AValue, 32);
end;

function Asg(const ATarget, AValue: TExpr): TStmt;
begin
  Inc(NextAddress, 2);
  Result := A.Assign(ATarget, AValue, NextAddress);
end;

function Lbl: TStmt;
begin
  Result := A.Stmt(sLabel, 0);
  Result.Used := True;
end;

function Stmts(const AList: array of TStmt): TStmts;
var
  I: Integer;
begin
  SetLength(Result, Length(AList));
  for I := 0 to High(AList) do
    Result[I] := AList[I];
end;

function IfS(const ACondition: TExpr; const ABody: TStmts): TStmt;
begin
  Inc(NextAddress, 2);
  Result := A.Stmt(sIf, NextAddress);
  Result.Value := ACondition;
  Result.Body := ABody;
end;

function RepeatS(const ABody: TStmts; const AUntil: TExpr): TStmt;
begin
  Inc(NextAddress, 2);
  Result := A.Stmt(sRepeat, NextAddress);
  Result.Value := AUntil;
  Result.Body := ABody;
end;

function Text(const AStmts: TStmts): string;
begin
  Result := PrintStatements(AStmts, 0);
end;

function Has(const AText, APart: string): Boolean;
begin
  Result := Pos(APart, AText) > 0;
end;

procedure NewArena;
begin
  A.Free;
  A := TPseudoArena.Create;
  NextAddress := $1000;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// Length

function LengthPattern(const ASource: string): TStmts;
begin
  // r := s; if s <> 0 then r := [r - 4]
  Result := Stmts([Asg(V('r'), V(ASource)),
    IfS(A.Bin('<>', V(ASource), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('r'), C(-4)), 32))]))]);
end;

procedure TestLength;
var
  L: TStmts;
  T: string;
begin
  NewArena;
  A.MarkString('s');
  L := LengthPattern('s');
  ApplyIdioms(A, L);
  T := Text(L);
  Check('Length: a string variable becomes Length(s)', (Length(L) = 1) and Has(T, 'r := Length(s)'), T);
  Check('Length: the folded statement keeps its address', (Length(L) = 1) and (Length(L[0].Origins) = 1));

  NewArena;
  L := LengthPattern('s');
  ApplyIdioms(A, L);
  T := Text(L);
  Check('Length: without proof that s is a string nothing changes', (Length(L) = 2) and not Has(T, 'Length('), T);

  NewArena;
  A.MarkString('s');
  L := Stmts([Asg(V('r'), V('s')), IfS(A.Bin('<>', V('t'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('r'), C(-4)), 32))]))]);
  ApplyIdioms(A, L);
  Check('Length: the test of another variable is no Length', (Length(L) = 2) and not Has(Text(L), 'Length('));

  NewArena;
  A.MarkString('s');
  L := Stmts([Asg(V('r'), V('s')), IfS(A.Bin('<>', V('s'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('r'), C(-8)), 32))]))]);
  ApplyIdioms(A, L);
  Check('Length: a read at -8 is not the length of a string', (Length(L) = 2) and not Has(Text(L), 'Length('));

  NewArena;
  A.MarkString('s');
  L := Stmts([Asg(V('r'), V('s')), IfS(A.Bin('<>', V('s'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('r'), C(-4)), 32)), Asg(V('q'), C(1))]))]);
  ApplyIdioms(A, L);
  Check('Length: an if that does more than read the length stays', (Length(L) = 2) and not Has(Text(L), 'Length('));

  // from zero
  NewArena;
  A.MarkString('s');
  L := Stmts([Asg(V('q'), V('s')), Asg(V('r'), C(0)), IfS(A.Bin('<>', V('s'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('q'), C(-4)), 32))]))]);
  ApplyIdioms(A, L);
  T := Text(L);
  Check('Length from zero: becomes Length(s)', Has(T, 'r := Length(s)') and (Length(L) = 2), T);

  NewArena;
  L := Stmts([Asg(V('q'), V('s')), Asg(V('r'), C(0)), IfS(A.Bin('<>', V('s'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('q'), C(-4)), 32))]))]);
  ApplyIdioms(A, L);
  Check('Length from zero: without proof nothing changes', (Length(L) = 3) and not Has(Text(L), 'Length('));

  NewArena;
  A.MarkString('s');
  L := Stmts([Asg(V('q'), V('other')), Asg(V('r'), C(0)), IfS(A.Bin('<>', V('s'), C(0)), Stmts([Asg(V('r'), A.Deref(A.Bin('+', V('q'), C(-4)), 32))]))]);
  ApplyIdioms(A, L);
  Check('Length from zero: a base that does not hold the string is no Length', (Length(L) = 3) and not Has(Text(L), 'Length('));
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// for

// n := E; if n >= 0 then begin i := START; c := n + 1; repeat <body>; i := i + 1; c := c - 1; until c = 0 end
function ForPattern(const AStart: TExpr; const ABody: TStmts; const ALimit: TExpr): TStmts;
var
  LRepeatBody: TStmts;
  I: Integer;
begin
  SetLength(LRepeatBody, Length(ABody) + 2);
  for I := 0 to High(ABody) do
    LRepeatBody[I] := ABody[I];
  LRepeatBody[Length(ABody)] := Asg(V('i'), A.Bin('+', V('i'), C(1)));
  LRepeatBody[Length(ABody) + 1] := Asg(V('c'), A.Bin('+', V('c'), C(-1)));
  Result := Stmts([Asg(V('n'), ALimit),
    IfS(A.Bin('>=', V('n'), C(0)), Stmts([Asg(V('i'), AStart), Asg(V('c'), A.Bin('+', V('n'), C(1))), RepeatS(LRepeatBody, A.Bin('=', V('c'), C(0)))]))]);
end;

function AppendStmt(const AList: TStmts; const AStmt: TStmt): TStmts;
begin
  Result := Copy(AList, 0, Length(AList));
  SetLength(Result, Length(Result) + 1);
  Result[High(Result)] := AStmt;
end;

procedure TestFor;
var
  L: TStmts;
  T: string;
  LBody: TStmts;
begin
  // positive: start 0
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('x'), A.Bin('+', V('x'), V('i')))]), V('count'));
  ApplyIdioms(A, L);
  T := Text(L);
  Check('for: start 0 gives "for i := 0 to count"', (Length(L) = 1) and Has(T, 'for i := 0 to count do'), T);
  Check('for: the folded statements keep their addresses', (Length(L) = 1) and (L[0].Kind = sFor) and (Length(L[0].Origins) >= 5), IntToStr(Length(L[0].Origins)));

  // positive: another start moves the bound (the loop runs n + 1 times)
  NewArena;
  L := ForPattern(C(3), Stmts([Asg(V('x'), V('i'))]), V('count'));
  ApplyIdioms(A, L);
  T := Text(L);
  Check('for: start 3 gives the bound count + 3', (Length(L) = 1) and Has(T, 'for i := 3 to count + 3 do'), T);

  // negative: the start is not a number
  NewArena;
  L := ForPattern(V('first'), Stmts([Asg(V('x'), V('i'))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a start that is not a number stays a repeat loop', (Length(L) = 2) and not Has(Text(L), 'for '), Text(L));

  // negative: the counter is read after the loop
  NewArena;
  L := AppendStmt(ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), V('count')), Asg(V('y'), V('c')));
  ApplyIdioms(A, L);
  Check('for: a counter that is read afterwards stays', not Has(Text(L), 'for '), Text(L));

  // negative: the index is read after the loop
  NewArena;
  L := AppendStmt(ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), V('count')), Asg(V('y'), V('i')));
  ApplyIdioms(A, L);
  Check('for: an index that is read afterwards stays', not Has(Text(L), 'for '), Text(L));

  // negative: n is read afterwards
  NewArena;
  L := AppendStmt(ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), V('count')), Asg(V('y'), V('n')));
  ApplyIdioms(A, L);
  Check('for: n that is read afterwards stays', not Has(Text(L), 'for '), Text(L));

  // positive: the counter is written afterwards before it is read (it is dead after the loop)
  NewArena;
  L := AppendStmt(ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), V('count')), Asg(V('c'), C(7)));
  L := AppendStmt(L, Asg(V('i'), C(7)));
  L := AppendStmt(L, Asg(V('n'), C(7)));
  ApplyIdioms(A, L);
  Check('for: values that are overwritten before they are read do not block the loop', Has(Text(L), 'for i := 0 to count do'), Text(L));

  // negative: the body changes the index
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('i'), A.Bin('+', V('i'), C(2)))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a body that changes the index stays a repeat loop', not Has(Text(L), 'for '), Text(L));

  // negative: the body takes the address of the index
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('x'), A.Call('Foo', [A.Addr(V('i'))]))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a body that gives away the address of the index stays', not Has(Text(L), 'for '), Text(L));

  // negative: the body reads the counter
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('x'), V('c'))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a body that reads the counter stays', not Has(Text(L), 'for '), Text(L));

  // negative: the body reads n before it writes it
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('x'), V('n'))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a body that depends on n stays', not Has(Text(L), 'for '), Text(L));

  // positive: the body uses n as a scratch register (written before it is read)
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('n'), C(5)), Asg(V('x'), V('n'))]), V('count'));
  ApplyIdioms(A, L);
  Check('for: a body that reuses n as scratch is still a for loop', Has(Text(L), 'for i := 0 to count do'), Text(L));

  // negative: a goto in the routine (the flow cannot be followed)
  NewArena;
  L := AppendStmt(ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), V('count')), A.Stmt(sGoto, 0));
  ApplyIdioms(A, L);
  Check('for: a goto in the routine stops the rewriting', not Has(Text(L), 'for '), Text(L));

  // negative: a label inside the loop (a jump from outside into it)
  NewArena;
  LBody := Stmts([Lbl, Asg(V('x'), V('i'))]);
  L := ForPattern(C(0), LBody, V('count'));
  ApplyIdioms(A, L);
  Check('for: a label inside the loop stops the rewriting', not Has(Text(L), 'for '), Text(L));

  // negative: the bound reads the index
  NewArena;
  L := ForPattern(C(0), Stmts([Asg(V('x'), V('i'))]), A.Bin('+', V('i'), C(1)));
  ApplyIdioms(A, L);
  Check('for: a bound that reads the index stays', not Has(Text(L), 'for '), Text(L));
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// while

procedure TestWhile;
var
  L: TStmts;
  T: string;
begin
  // i := 0; if 0 < b then repeat ...; i := i + 1 until i >= b      ->  while i < b
  NewArena;
  L := Stmts([Asg(V('i'), C(0)), IfS(A.Bin('<', C(0), V('b')), Stmts([RepeatS(Stmts([Asg(V('x'), V('i')), Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b')))]))]);
  ApplyIdioms(A, L);
  T := Text(L);
  Check('while: the test before a repeat loop becomes while', Has(T, 'while i < b do') and (Length(L) = 2), T);

  NewArena;
  L := Stmts([Asg(V('i'), C(0)), IfS(A.Bin('<=', C(0), V('b')), Stmts([RepeatS(Stmts([Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b')))]))]);
  ApplyIdioms(A, L);
  Check('while: a first test that is not the loop test stays', not Has(Text(L), 'while '), Text(L));

  NewArena;
  L := Stmts([Asg(V('i'), C(0)), IfS(A.Bin('<', C(0), A.Call('Count', [])), Stmts([RepeatS(Stmts([Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), A.Call('Count', [])))]))]);
  ApplyIdioms(A, L);
  Check('while: a test with a call is evaluated one time more and stays', not Has(Text(L), 'while '), Text(L));

  NewArena;
  L := Stmts([Asg(V('i'), C(0)), IfS(A.Bin('<', C(0), V('b')), Stmts([RepeatS(Stmts([Lbl, Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b')))]))]);
  ApplyIdioms(A, L);
  Check('while: a label inside the body stops the rewriting', not Has(Text(L), 'while '), Text(L));

  NewArena;
  L := Stmts([Asg(V('i'), V('start')), IfS(A.Bin('<', V('start'), V('b')), Stmts([RepeatS(Stmts([Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b')))]))]);
  ApplyIdioms(A, L);
  Check('while: the start value must be a number (no guessing which variable equals which)', not Has(Text(L), 'while '), Text(L));

  NewArena;
  L := Stmts([IfS(A.Bin('<', V('i'), V('b')), Stmts([RepeatS(Stmts([Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b')))]))]);
  ApplyIdioms(A, L);
  Check('while: the same test without any assignment before is a while loop', Has(Text(L), 'while i < b do'), Text(L));

  NewArena;
  L := Stmts([IfS(A.Bin('<', V('i'), V('b')), Stmts([RepeatS(Stmts([Asg(V('i'), A.Bin('+', V('i'), C(1)))]), A.Bin('>=', V('i'), V('b'))), Asg(V('z'), C(1))]))]);
  ApplyIdioms(A, L);
  Check('while: an if that holds more than the loop stays', not Has(Text(L), 'while '), Text(L));
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// dead assignments and moved expressions

procedure TestDeadAndInline;
var
  L: TStmts;
  T: string;
begin
  NewArena;
  L := Stmts([Asg(V('eax'), A.Bin('+', V('p1'), C(1))), Asg(V('var_4'), C(2))]);
  ApplyAllIdioms(A, L);
  Check('dead: a register that nothing reads is removed', (Length(L) = 1) and Has(Text(L), 'var_4 := 2'), Text(L));
  Check('dead: the address of the removed statement is noted', Length(A.Dropped) = 1);

  NewArena;
  L := Stmts([Asg(V('eax'), A.Bin('+', V('p1'), C(1))), Asg(V('var_4'), V('eax')), Asg(V('var_8'), V('eax'))]);
  ApplyAllIdioms(A, L);
  Check('dead: a register that is read twice stays', Has(Text(L), 'eax := p1 + 1') and (Length(L) = 3), Text(L));

  NewArena;
  L := Stmts([Asg(V('eax'), A.Call('Foo', [V('p1')])), Asg(V('var_4'), C(2))]);
  ApplyAllIdioms(A, L);
  T := Text(L);
  Check('dead: a call whose result is unused still happens', Has(T, 'Foo(p1);') and (Length(L) = 2), T);

  NewArena;
  L := Stmts([Asg(V('var_4'), C(2))]);
  ApplyAllIdioms(A, L);
  Check('dead: a stack slot is not a register: it stays', Length(L) = 1);

  // moving an expression
  NewArena;
  L := Stmts([Asg(V('t1'), A.Bin('+', V('x'), C(1))), Asg(V('var_4'), A.Bin('*', V('t1'), C(2)))]);
  ApplyAllIdioms(A, L);
  T := Text(L);
  Check('inline: a temporary that is used once moves into the next statement', (Length(L) = 1) and Has(T, 'var_4 := (x + 1) * 2'), T);
  Check('inline: the folded statement keeps its address', (Length(L) = 1) and (Length(L[0].Origins) = 1));

  NewArena;
  L := Stmts([Asg(V('t1'), A.Deref(V('p'), 32)), Asg(V('var_4'), A.Bin('+', V('t1'), A.Call('Foo', [])))]);
  ApplyAllIdioms(A, L);
  Check('inline: a memory read does not move beside another call', Length(L) = 2, Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), A.Call('Foo', [])), Asg(V('var_4'), A.Call('Bar', [V('t1')]))]);
  ApplyAllIdioms(A, L);
  T := Text(L);
  Check('inline: a call result that is the argument of the next call moves in (the order is fixed)', (Length(L) = 1) and Has(T, 'Bar(Foo())'), T);

  NewArena;
  L := Stmts([Asg(V('t1'), A.Bin('+', V('x'), C(1))), Asg(V('var_4'), V('t1')), Asg(V('var_8'), V('t1'))]);
  ApplyAllIdioms(A, L);
  Check('inline: a temporary that is read twice stays', Length(L) = 3, Text(L));
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// MayReadAfter

procedure TestScalarCopies;
var L: TStmts; S, N: TStmt; E, Old: TExpr; T: string;
  procedure Run;
  begin
    OptimizeScalarCopies(A, L, True);
  end;
begin
  NewArena;
  S := Asg(V('t1'), V('rax'));
  N := Asg(V('rdx'), A.Bin('+', V('t1'), V('t2')));
  L := Stmts([S, Asg(V('t2'), V('rbx')), N, Asg(V('Result'), A.Bin('+', V('t1'), V('rdx')))]);
  Run;
  T := Text(L);
  Check('copy pass: nonadjacent copies coalesced', (Length(L) = 2) and Has(T, 'rdx := rax + rbx') and Has(T, 'Result := rax + rdx'), T);
  Check('copy pass: provenance retained on rewritten use', (Length(N.Origins) >= 1) and (N.Origins[0] = S.Address));
  Run;
  Check('copy pass: fixed point is stable', Text(L) = T, Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Asg(V('rax'), A.Bin('+', V('rax'), C(1))), Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: source overwrite prevents propagation', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  S := A.Stmt(sCall); S.Value := A.Call('Use', [V('t1')]);
  L := Stmts([Asg(V('t1'), V('rax')), Asg(V('t1'), V('rbx')), S]);
  Run;
  Check('copy pass: overwritten definition killed before barrier', (Length(L) = 2) and Has(Text(L), 't1 := rbx') and not Has(Text(L), 't1 := rax'), Text(L));
  Check('copy pass: overwritten address noted', Length(A.Dropped) = 1);

  NewArena;
  L := Stmts([Asg(V('eax'), V('rdx')), Asg(V('Result'), V('eax'))]);
  Run;
  Check('copy pass: different storage widths remain distinct', (Length(L) = 2) and Has(Text(L), 'Result := eax'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Asg(V('eax'), V('edx')), Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: subregister alias blocks rewrite', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  S := A.Stmt(sCall); S.Value := A.Call('Foo', []);
  L := Stmts([Asg(V('t1'), V('rax')), S, Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: call barrier', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Asg(A.Deref(V('p1'), 64), C(9)), Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: store barrier', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Lbl, Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: label barrier', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Asg(V('Result'), V('t1')), Asg(V('p1'), A.Addr(V('t1')))]);
  Run;
  Check('copy pass: address escape prevents rewrite', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('rax')), Asg(V('Result'), V('t1')), Asg(V('p1'), A.Text_('opaque'))]);
  Run;
  Check('copy pass: opaque expression prevents rewrite', Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  E := V('t1'); E.Bits := 64;
  Old := A.Bin('<', E, V('rbx')); Old.Bits := 32; Old.Unsigned := True;
  N := Asg(V('Result'), Old);
  L := Stmts([Asg(V('t1'), V('rax')), N]);
  Run;
  Check('copy pass: exact comparison metadata retained', (Length(L) = 1) and (N.Value <> Old) and (N.Value.Bits = 32) and N.Value.Unsigned and (N.Value.A.Name = 'rax') and (N.Value.A.Bits = 64));
  Check('copy pass: shared original expression unchanged', (Old.A.Name = 't1') and (Old.Bits = 32) and Old.Unsigned);

  NewArena;
  S := RepeatS(Stmts([Asg(V('r8'), V('t1')), Asg(V('t1'), V('rax'))]), A.Bin('=', V('r8'), C(0)));
  L := Stmts([S]);
  Run;
  Check('copy pass: loop-carried definition preserved', Has(Text(L), 't1 := rax'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('t1')), Asg(V('Result'), V('t1'))]);
  Run;
  Check('copy pass: redundant self copy removed', (Length(L) = 1) and Has(Text(L), 'Result := t1'), Text(L));

  NewArena;
  L := Stmts([Asg(V('t1'), V('eax')), Asg(V('Result'), V('t1'))]);
  OptimizeScalarCopies(A, L, False);
  Check('copy pass: x86 equal width copy coalesced', (Length(L) = 1) and Has(Text(L), 'Result := eax'), Text(L));

  NewArena;
  S := RepeatS(Stmts([Asg(V('rax'), A.Bin('+', V('rax'), V('r10')))]), A.Bin('=', V('rax'), V('r10')));
  L := Stmts([Asg(V('r10'), V('p1')), S, Asg(V('Result'), V('r10'))]);
  Run;
  T := Text(L);
  Check('copy pass: entry parameter coalesced through loop and exit', (Length(L) = 2) and not Has(T, 'r10') and Has(T, 'rax := rax + p1') and Has(T, 'Result := p1'), T);

  NewArena;
  S := IfS(V('p2'), Stmts([Asg(V('r10'), C(7))]));
  L := Stmts([Asg(V('r10'), V('p1')), S, Asg(V('Result'), V('r10'))]);
  Run;
  Check('copy pass: conditional redefinition prevents coalescing', Has(Text(L), 'r10 := p1') and Has(Text(L), 'Result := r10'), Text(L));

  NewArena;
  S := IfS(V('p2'), Stmts([Asg(V('p1'), C(7))]));
  L := Stmts([Asg(V('r10'), V('p1')), S, Asg(V('Result'), V('r10'))]);
  Run;
  Check('copy pass: mutable source across branch prevents coalescing', Has(Text(L), 'r10 := p1') and Has(Text(L), 'Result := r10'), Text(L));

  NewArena;
  L := Stmts([Asg(V('rax'), V('p1')), Asg(V('Result'), V('rax'))]);
  OptimizeScalarCopies(A, L, True, 1);
  Check('copy pass: narrowed unsigned parameter is not a signed wide copy', (Length(L) = 2) and Has(Text(L), 'Result := rax'), Text(L));

  NewArena;
  E := A.Call('Use', [V('t1')]);
  S := A.Stmt(sCall); S.Value := E;
  L := Stmts([Asg(V('t1'), V('p1')), S]);
  Run;
  Check('copy pass: stable local copy in call argument preserves effect', (Length(L) = 1) and (S.Value.Kind = xCall) and S.Value.SideEffect and (S.Value.Args[0].Name = 'p1') and (E.Args[0].Name = 't1'));
end;

procedure TestScalarAvailability;
var L: TStmts; S, N, X: TStmt; E: TExpr; T: string;
  function Calc: TExpr;
  begin
    Result := A.Bin('xor', V('p1'), V('p2'));
  end;
  procedure Run;
  begin
    OptimizeScalarCopies(A, L, True);
  end;
  procedure CheckReused(const Name: string; const Expected: Boolean);
  begin
    Run;
    Check(Name, (N.Value.Kind = xVar) = Expected, Text(L));
  end;
begin
  NewArena;
  N := Asg(V('r9'), Calc);
  L := Stmts([Asg(V('r8'), Calc), N, Asg(V('Result'), A.Bin('+', V('r8'), V('r9')))]);
  CheckReused('availability: identical scalar expression reused', True);
  T := Text(L); Run;
  Check('availability: fixed point stable', Text(L) = T, Text(L));

  NewArena;
  N := Asg(V('r9'), Calc);
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([N]));
  L := Stmts([Asg(V('r8'), Calc), S, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: dominating expression reused inside branch', True);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), Calc)]));
  S.Other := Stmts([Asg(V('r8'), Calc)]);
  L := Stmts([S, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: equal expressions in both predecessors', True);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), Calc)]));
  L := Stmts([S, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: single predecessor is insufficient', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), C(9))]));
  L := Stmts([Asg(V('r8'), Calc), S, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: conditional result overwrite invalidates', False);

  NewArena;
  N := Asg(V('r9'), A.Bin('xor', V('rax'), V('p2')));
  L := Stmts([Asg(V('r8'), A.Bin('xor', V('rax'), V('p2'))), Asg(V('rax'), C(9)), N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: operand overwrite invalidates', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := A.Stmt(sCall); S.Value := A.Call('F', []);
  L := Stmts([Asg(V('r8'), Calc), S, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: calls invalidate', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  L := Stmts([Asg(V('r8'), Calc), Asg(A.Deref(V('p3'), 64), C(9)), N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: stores invalidate', False);

  NewArena;
  N := Asg(V('r9'), A.Deref(V('p1'), 64));
  L := Stmts([Asg(V('r8'), A.Deref(V('p1'), 64)), N, Asg(V('Result'), V('r9'))]);
  Run;
  Check('availability: memory reads not eliminated', N.Value.Kind = xDeref, Text(L));

  NewArena;
  N := Asg(V('r9'), Calc);
  L := Stmts([Asg(V('r8d'), Calc), N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: storage width mismatch', False);

  NewArena;
  E := Calc; E.Bits := 32;
  N := Asg(V('r9'), Calc); N.Value.Bits := 64;
  L := Stmts([Asg(V('r8'), E), N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: expression width metadata mismatch', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := RepeatS(Stmts([Asg(V('r8'), C(9))]), A.Bin('=', V('p3'), C(0)));
  L := Stmts([Asg(V('r8'), Calc), S, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: loop exit is a barrier', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  S := RepeatS(Stmts([Asg(V('r8'), Calc), N]), A.Bin('=', V('p3'), C(0)));
  L := Stmts([S, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: reuse within one loop iteration', True);

  NewArena;
  N := Asg(V('r9'), A.Bin('div', V('p1'), V('p2')));
  L := Stmts([Asg(V('r8'), A.Bin('div', V('p1'), V('p2'))), N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: division is not reusable', False);

  NewArena;
  N := Asg(V('r9'), A.Bin('xor', V('rax'), V('p2')));
  X := Asg(V('eax'), C(3));
  L := Stmts([Asg(V('r8'), A.Bin('xor', V('rax'), V('p2'))), X, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: register alias ambiguity blocks reuse', False);

  NewArena;
  N := Asg(V('r9'), Calc);
  L := Stmts([Asg(V('r8'), Calc), Lbl, N, Asg(V('Result'), V('r9'))]);
  CheckReused('availability: label prevents reuse', False);
end;

procedure TestScalarOverwrites;
var L: TStmts; S, Old, N: TStmt;
  function First: TStmt;
  begin
    Result := Asg(V('r8'), A.Bin('xor', V('p1'), V('p2')));
  end;
  procedure Run;
  begin
    OptimizeScalarCopies(A, L, True);
  end;
  function Dropped: Boolean;
  var Address: UInt64;
  begin
    Result := False;
    for Address in A.Dropped do
      if Address = Old.Address then Exit(True);
  end;
begin
  NewArena;
  Old := First;
  L := Stmts([Old, Asg(V('r8'), C(7)), Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: dead bitwise definition removed', (Length(L) = 2) and Dropped, Text(L));

  NewArena;
  Old := First;
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), C(7))]));
  S.Other := Stmts([Asg(V('r8'), C(9))]);
  L := Stmts([Old, S, Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: both branches kill old definition', (Length(L) = 2) and Dropped, Text(L));

  NewArena;
  Old := First;
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), C(7))]));
  L := Stmts([Old, S, Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: missing branch kill preserves old definition', not Dropped, Text(L));

  NewArena;
  Old := First;
  S := IfS(A.Bin('=', V('p3'), C(0)), Stmts([Asg(V('r8'), A.Bin('or', V('r8'), C(7)))]));
  S.Other := Stmts([Asg(V('r8'), C(9))]);
  L := Stmts([Old, S, Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: branch reading original value prevents removal', not Dropped, Text(L));

  NewArena;
  Old := First;
  S := IfS(A.Bin('=', V('r8'), C(0)), Stmts([Asg(V('r8'), C(7))]));
  S.Other := Stmts([Asg(V('r8'), C(9))]);
  L := Stmts([Old, S, Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: condition read prevents removal', not Dropped, Text(L));

  NewArena;
  Old := First;
  N := A.Stmt(sCall); N.Value := A.Call('F', []);
  L := Stmts([Old, N, Asg(V('r8'), C(7)), Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: call barrier prevents removal', not Dropped, Text(L));

  NewArena;
  Old := First;
  L := Stmts([Old, Asg(V('r9'), A.Bin('div', V('p1'), V('p2'))), Asg(V('r8'), C(7)), Asg(V('Result'), A.Bin('or', V('r8'), V('r9')))]);
  Run;
  Check('overwrite: possible trap prevents removal', not Dropped, Text(L));

  NewArena;
  Old := Asg(V('r8'), A.Deref(V('p1'), 64));
  L := Stmts([Old, Asg(V('r8'), C(7)), Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: dead memory read kept', not Dropped, Text(L));

  NewArena;
  Old := First;
  S := RepeatS(Stmts([Asg(V('r8'), C(7))]), A.Bin('=', V('p3'), C(0)));
  L := Stmts([Old, S, Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: loop is a barrier', not Dropped, Text(L));

  NewArena;
  Old := First;
  L := Stmts([Old, Asg(V('r8d'), C(7)), Asg(V('Result'), V('r8'))]);
  Run;
  Check('overwrite: ambiguous register storage preserved', not Dropped, Text(L));
end;

procedure TestReadAfter;
var
  L: TStmts;
  S: TStmt;
begin
  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([S, Asg(V('y'), V('c'))]);
  Check('read after: a read in the next statement', MayReadAfter(L, S, 'c'));
  Check('read after: no read of another variable', not MayReadAfter(L, S, 'z'));

  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([S, Asg(V('c'), C(0)), Asg(V('y'), V('c'))]);
  Check('read after: a write first kills it', not MayReadAfter(L, S, 'c'));

  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([IfS(V('k'), Stmts([S])), Asg(V('y'), V('c'))]);
  Check('read after: after the end of an if the rest of the outer list counts', MayReadAfter(L, S, 'c'));

  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([A.Stmt(sWhile, 0)]);
  L[0].Value := V('k');
  L[0].Body := Stmts([Asg(V('y'), V('c')), S]);
  Check('read after: a loop can go round again and read what is before in its body', MayReadAfter(L, S, 'c'));

  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([S, A.Stmt(sGoto, 0)]);
  Check('read after: a goto: the answer is "may be read"', MayReadAfter(L, S, 'never'));

  NewArena;
  S := Asg(V('x'), C(1));
  L := Stmts([S, A.Stmt(sExit, 0), Asg(V('y'), V('c'))]);
  Check('read after: nothing behind an Exit is reached', not MayReadAfter(L, S, 'c'));
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// structure of made-up routines

type
  TTestContext = class(TPseudoContext)
  public
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; override;
  end;

function TTestContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
begin
  Result := inherited RoutineAt(AAddress, AInfo);
  if AAddress = $2000 then
  begin
    AInfo.Known := True;
    AInfo.Name := 'System.@VarClr';
    AInfo.Conv := ccRegister;
    AInfo.ParamCount := 1;
    Result := True;
  end
  else if AAddress = $2010 then
  begin
    AInfo.Known := True;
    AInfo.Name := 'System.@UStrClr';
    AInfo.Conv := ccRegister;
    AInfo.ParamCount := 1;
    Result := True;
  end;
end;

// the text of a routine from lines of assembler; each instruction is two bytes long
function Lift(const ALines: array of string; out ALifter: TLifter; out AStructurer: TStructurer): string;
var
  LInsns: TAsmInsns;
  I: Integer;
  LCtx: TTestContext;
begin
  SetLength(LInsns, Length(ALines));
  for I := 0 to High(ALines) do
    ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
  LCtx := TTestContext.Create;
  ALifter := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, False, LCtx);
  ALifter.Run;
  AStructurer := TStructurer.Create(ALifter);
  Result := PrintRoutine(ALifter, AStructurer.Build, DefaultPrintOptions);
end;

procedure TestStructure;
var
  L: TLifter;
  S: TStructurer;
  T: string;
  LRaised: Boolean;
begin
  // a normal loop with an exit
  T := Lift(['xor ecx, ecx', 'inc ecx', 'cmp ecx, 5', 'jl 0x1002', 'ret'], L, S);
  Check('structure: a loop that tests at its end is a repeat loop', Has(T, 'repeat') and Has(T, 'until') and not Has(T, 'goto'), T);
  S.Free;
  L.Free;

  // irreducible: two ways into the loop
  T := Lift(['test eax, eax', 'jz 0x1008', 'inc ebx', 'nop', 'dec ecx', 'jnz 0x1004', 'ret'], L, S);
  Check('structure: a loop with two entries is written with gotos', Has(T, 'goto') and not Has(T, 'repeat') and not Has(T, 'while'), T);
  Check('structure: and says why', Has(T, 'irreducible'), T);
  S.Free;
  L.Free;

  // an endless loop: no way out; must not fail, must not invent an exit
  T := Lift(['inc eax', 'jmp 0x1000', 'ret'], L, S);
  Check('structure: an endless loop is written as one', Has(T, 'while True do') or Has(T, 'repeat'), T);
  S.Free;
  L.Free;

  // an endless loop in the middle of a routine that also has a way out
  T := Lift(['test eax, eax', 'jz 0x1008', 'inc ebx', 'jmp 0x1004', 'ret'], L, S);
  Check('structure: a branch into an endless loop does not break the post-dominators', Has(T, 'if '), T);
  S.Free;
  L.Free;

  // a breakpoint in the code is not dropped
  T := Lift(['inc eax', 'int3', 'ret'], L, S);
  Check('structure: int3 stays visible', Has(T, 'int3'), T);
  S.Free;
  L.Free;

  // VarClr is not a string assignment; UStrClr is
  T := Lift(['lea eax, [ebp - 4]', 'call 0x2000', 'ret'], L, S);
  Check('structure: VarClr is a call, not "x := ''''"', Has(T, '_VarClr(@var_4)') and not Has(T, ''''''), T);
  S.Free;
  L.Free;
  T := Lift(['lea eax, [ebp - 4]', 'call 0x2010', 'ret'], L, S);
  Check('structure: UStrClr is x := ''''', Has(T, 'var_4 := '''''), T);
  S.Free;
  L.Free;

  // the end of the routine that the caller guessed
  T := Lift(['inc eax', 'inc eax'], L, S);
  Check('cfg: a routine without ret falls off its end', L.Cfg.FallsOffEnd);
  S.Free;
  L.Free;
  T := Lift(['inc eax', 'jmp 0x5000'], L, S);
  Check('cfg: a jump out is noted with its target', (Length(L.Cfg.OutsideTargets) = 1) and (L.Cfg.OutsideTargets[0] = $5000) and not L.Cfg.OutsideConditional[0], T);
  S.Free;
  L.Free;
  T := Lift(['test eax, eax', 'jz 0x5000', 'ret'], L, S);
  Check('cfg: a conditional jump out is noted as conditional', (Length(L.Cfg.OutsideTargets) = 1) and L.Cfg.OutsideConditional[0], T);
  S.Free;
  L.Free;
  T := Lift(['inc eax', 'ret', 'inc ebx', 'inc ebx'], L, S);
  Check('cfg: code behind the ret that nothing reaches does not count', (not L.Cfg.FallsOffEnd) and (L.Cfg.ReachedEnd = $1004), T);
  S.Free;
  L.Free;

  // chains of doublings do not blow up
  T := Lift(['add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax',
    'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax',
    'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax', 'add eax, eax',
    'mov dword ptr [ebx], eax', 'ret'], L, S);
  Check('budget: a chain of doublings stays small', Length(T) < 6000, IntToStr(Length(T)));
  S.Free;
  L.Free;

  // the object budget
  LRaised := False;
  try
    T := Lift(['mov eax, 1', 'mov ebx, 2', 'mov ecx, 3', 'mov dword ptr [ebx], eax', 'mov dword ptr [ecx], eax', 'ret'], L, S);
  except
    on E: EPseudoBudget do
      LRaised := True;
  end;
  // the default budget is large: this routine fits
  Check('budget: a small routine is within the budget', not LRaised);
  S.Free;
  L.Free;
end;

procedure TestCfgOrder;
const
  DeepCount = 50000;
var
  LInsns: TAsmInsns;
  G: TCfg;
  I: Integer;
  LOk: Boolean;
  LOrder: TArray<Integer>;
begin
  G := TCfg.Create(nil, $1000, $1000, False);
  try
    Check('cfg order: empty graph', (G.BlockCount = 0) and (Length(G.Order) = 0) and (G.BlockAt($1000) = -1));
  finally
    G.Free;
  end;

  SetLength(LInsns, 7);
  ParseInsn($1000, 2, 'test eax, eax', LInsns[0]);
  ParseInsn($1002, 2, 'jz 0x1008', LInsns[1]);
  ParseInsn($1004, 2, 'jmp 0x100A', LInsns[2]);
  ParseInsn($1006, 2, 'ret', LInsns[3]);
  ParseInsn($1008, 2, 'jmp 0x100A', LInsns[4]);
  ParseInsn($100A, 2, 'jnz 0x1000', LInsns[5]);
  ParseInsn($100C, 2, 'ret', LInsns[6]);
  G := TCfg.Create(LInsns, $1000, $100E, False);
  try
    LOrder := G.Order;
    Check('cfg order: branch, shared successor and back edge', (Length(LOrder) = 5) and (LOrder[0] = 0) and (LOrder[1] = 1) and
      (LOrder[2] = 3) and (LOrder[3] = 4) and (LOrder[4] = 5));
    Check('cfg order: unreachable block remains unnumbered', not G[2].Reachable and (G[2].Order = -1));
    Check('cfg lookup: exact instruction addresses only', (G.BlockAt($1000) = 0) and (G.BlockAt($1002) = 0) and (G.BlockAt($1006) = 2) and
      (G.BlockAt($100C) = 5) and (G.BlockAt($1001) = -1) and (G.BlockAt($100E) = -1));
  finally
    G.Free;
  end;

  SetLength(LInsns, DeepCount);
  for I := 0 to DeepCount - 2 do
    ParseInsn($1000 + UInt64(I) * 2, 2, 'jmp ' + HexText($1000 + UInt64(I + 1) * 2), LInsns[I]);
  ParseInsn($1000 + UInt64(DeepCount - 1) * 2, 2, 'ret', LInsns[DeepCount - 1]);
  G := TCfg.Create(LInsns, $1000, $1000 + UInt64(DeepCount) * 2, True);
  try
    LOrder := G.Order;
    LOk := (G.BlockCount = DeepCount) and (Length(LOrder) = DeepCount);
    if LOk then
      for I := 0 to DeepCount - 1 do
        if (LOrder[I] <> I) or not G[I].Reachable or (G[I].Order <> I) or (G.BlockAt($1000 + UInt64(I) * 2) <> I) then
        begin
          LOk := False;
          Break;
        end;
    Check('cfg order: 50000 reachable blocks', LOk);
  finally
    G.Free;
  end;
end;

procedure TestSignExtension;

  procedure CheckResult(const AName: string; const ALines: array of string; const AExpected: Int64; const AExpectedText: string = ''; const AVolatile: Boolean = False);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
    LOk: Boolean;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      if AExpectedText = '' then
        LOk := IsConst(E) and (E.Value = AExpected) and (E.Bits = 64)
      else
        LOk := (E <> nil) and (ExprText(E) = AExpectedText) and (E.Bits = 64) and (E.Volatile = AVolatile) and not E.SideEffect;
      Check(AName, LOk, ExprText(E));
    finally
      L.Free;
    end;
  end;

begin
  CheckResult('cdqe: sign extends $FFFFFFFF', ['mov eax, 0xFFFFFFFF', 'cdqe', 'ret'], -1);
  CheckResult('cdqe: sign extends $80000000', ['mov eax, 0x80000000', 'cdqe', 'ret'], -2147483648);
  CheckResult('cdqe: positive signed limit', ['mov eax, 0x7FFFFFFF', 'cdqe', 'ret'], 2147483647);
  CheckResult('cdqe: zero', ['xor eax, eax', 'cdqe', 'ret'], 0);
  CheckResult('cdqe: truncates an earlier 64-bit value', ['mov rax, 0x100000000', 'cdqe', 'ret'], 0);
  CheckResult('movsxd: sign extends $FFFFFFFF', ['mov ecx, 0xFFFFFFFF', 'movsxd rax, ecx', 'ret'], -1);
  CheckResult('movsxd: sign extends $80000000', ['mov ecx, 0x80000000', 'movsxd rax, ecx', 'ret'], -2147483648);
  CheckResult('movsxd: positive signed limit', ['mov ecx, 0x7FFFFFFF', 'movsxd rax, ecx', 'ret'], 2147483647);
  CheckResult('movsxd: zero', ['xor ecx, ecx', 'movsxd rax, ecx', 'ret'], 0);
  CheckResult('movsxd: register input', ['movsxd rax, ecx', 'ret'], 0, 'Int64(Integer(Cardinal(p1)))');
  CheckResult('movsxd: memory input', ['movsxd rax, dword ptr [rcx]', 'ret'], 0, 'Int64(Integer(PInteger(p1)^))', True);
  CheckResult('cdqe: register input', ['mov eax, ecx', 'cdqe', 'ret'], 0, 'Int64(Integer(Cardinal(p1)))');
  CheckResult('movsxd: narrow a wider register', ['mov rcx, 0x1FFFFFFFF', 'movsxd rax, ecx', 'ret'], -1);
  CheckResult('movsxd: signed immediate representation', ['mov ecx, -2', 'movsxd rax, ecx', 'ret'], -2);
end;

procedure TestHighBytes;
  procedure CheckValue(const AName: string; const AIs64: Boolean; const ALines: array of string; const AExpected: Int64);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      Check(AName, IsConst(E) and (E.Value = AExpected), ExprText(E));
    finally
      L.Free;
    end;
  end;
begin
  CheckValue('high byte: AH read', False, ['mov eax, 0x12345678', 'movzx eax, ah', 'ret'], $56);
  CheckValue('high byte: BH read', False, ['mov ebx, 0x12345678', 'movzx eax, bh', 'ret'], $56);
  CheckValue('high byte: CH read', False, ['mov ecx, 0x12345678', 'movzx eax, ch', 'ret'], $56);
  CheckValue('high byte: DH read', False, ['mov edx, 0x12345678', 'movzx eax, dh', 'ret'], $56);
  CheckValue('high byte: AH write', False, ['mov eax, 0x12345678', 'mov ah, 0xAB', 'ret'], $1234AB78);
  CheckValue('high byte: BH write', False, ['mov ebx, 0x12345678', 'mov bh, 0xAB', 'mov eax, ebx', 'ret'], $1234AB78);
  CheckValue('high byte: CH write', False, ['mov ecx, 0x12345678', 'mov ch, 0xAB', 'mov eax, ecx', 'ret'], $1234AB78);
  CheckValue('high byte: DH write', False, ['mov edx, 0x12345678', 'mov dh, 0xAB', 'mov eax, edx', 'ret'], $1234AB78);
  CheckValue('high byte: add wraps within byte', False, ['mov eax, 0x1234FF78', 'add ah, 1', 'ret'], $12340078);
  CheckValue('high byte: xor with low byte', False, ['mov eax, 0x12345678', 'xor ah, al', 'ret'], $12342E78);
  CheckValue('high byte: exchange AH and AL', False, ['mov eax, 0x12345678', 'xchg ah, al', 'ret'], $12347856);
  CheckValue('high byte: exchange AL and AH', False, ['mov eax, 0x12345678', 'xchg al, ah', 'ret'], $12347856);
  CheckValue('high byte: preserve upper 56 bits in x64', True, ['mov rax, 0x123456789ABCDEF0', 'mov ah, 0x11', 'ret'], $123456789ABC11F0);
  CheckValue('high byte: x64 prior eax write clears upper half', True, ['mov eax, -1', 'mov ah, 0', 'ret'], $FFFF00FF);
  CheckValue('high byte: x64 prior rax write preserves upper half', True, ['mov eax, -1', 'cdqe', 'mov ah, 0', 'ret'], -65281);
  CheckValue('high byte: x64 read', True, ['mov rax, 0x123456789ABCDEF0', 'movzx eax, ah', 'ret'], $DE);
  CheckValue('high byte: AL control', False, ['mov eax, 0x12345678', 'mov al, 0xAB', 'mov edx, eax', 'mov eax, edx', 'ret'], $123456AB);
end;

procedure TestDwordWrites;
  procedure CheckValue(const AName: string; const ALines: array of string; const AExpected: Int64);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      Check(AName, IsConst(E) and (E.Value = AExpected), ExprText(E));
    finally
      L.Free;
    end;
  end;
begin
  CheckValue('dword write: negative immediate then qword read', ['mov ecx, -1', 'mov rax, rcx', 'ret'], $FFFFFFFF);
  CheckValue('dword write: signed limit then qword read', ['mov ecx, -2147483648', 'mov rax, rcx', 'ret'], $80000000);
  CheckValue('dword write: add wraps', ['mov ecx, 0xFFFFFFFF', 'add ecx, 1', 'mov rax, rcx', 'ret'], 0);
  CheckValue('dword write: subtraction wraps', ['xor ecx, ecx', 'sub ecx, 1', 'mov rax, rcx', 'ret'], $FFFFFFFF);
  CheckValue('dword write: inc wraps', ['mov ecx, 0xFFFFFFFF', 'inc ecx', 'mov rax, rcx', 'ret'], 0);
  CheckValue('dword write: dec wraps', ['xor ecx, ecx', 'dec ecx', 'mov rax, rcx', 'ret'], $FFFFFFFF);
  CheckValue('dword write: not clears upper half', ['xor ecx, ecx', 'not ecx', 'mov rax, rcx', 'ret'], $FFFFFFFF);
  CheckValue('dword write: neg clears upper half', ['mov ecx, 1', 'neg ecx', 'mov rax, rcx', 'ret'], $FFFFFFFF);
  CheckValue('dword write: following low byte preserves zeros', ['mov ecx, -1', 'mov cl, 0', 'mov rax, rcx', 'ret'], $FFFFFF00);
  CheckValue('dword write: following word preserves zeros', ['mov ecx, -1', 'mov cx, 0', 'mov rax, rcx', 'ret'], $FFFF0000);
  CheckValue('dword write: following high byte preserves zeros', ['mov ecx, -1', 'mov ch, 0', 'mov rax, rcx', 'ret'], $FFFF00FF);
  CheckValue('dword write: R8D also zero extends', ['mov r8d, -1', 'mov rax, r8', 'ret'], $FFFFFFFF);
  CheckValue('dword write: qword negative control', ['mov rcx, -1', 'mov rax, rcx', 'ret'], -1);
  CheckValue('dword write: signed extension control', ['mov ecx, -1', 'movsxd rax, ecx', 'ret'], -1);
  CheckValue('dword write: positive control', ['mov ecx, 42', 'mov rax, rcx', 'ret'], 42);
end;

procedure TestSymbolicDwordWrites;
  procedure CheckExpr(const AName: string; const ALines: array of string; const AExpected: string; const AVolatile: Boolean = False);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      Check(AName, (E <> nil) and (ExprText(E) = AExpected) and (E.Volatile = AVolatile) and not E.SideEffect, ExprText(E));
    finally
      L.Free;
    end;
  end;
  procedure CheckAcrossBlock;
  const
    ALines: array[0..4] of string = ('add ecx, 1', 'jmp 0x1006', 'nop', 'mov rax, rcx', 'ret');
  var
    LInsns: TAsmInsns;
    L: TLifter;
    S: TStructurer;
    I: Integer;
    T: string;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      S := TStructurer.Create(L);
      try
        T := PrintRoutine(L, S.Build, DefaultPrintOptions);
        Check('symbolic dword: zero extension survives a block boundary', Has(T, 'Result := Cardinal(Cardinal(p1) + 1)'), T);
      finally
        S.Free;
      end;
    finally
      L.Free;
    end;
  end;
begin
  CheckExpr('symbolic dword: add before qword read', ['add ecx, 1', 'mov rax, rcx', 'ret'], 'Cardinal(Cardinal(p1) + 1)');
  CheckExpr('symbolic dword: subtract before qword read', ['sub ecx, 1', 'mov rax, rcx', 'ret'], 'Cardinal(Cardinal(p1) - 1)');
  CheckExpr('symbolic dword: neg before qword read', ['neg ecx', 'mov rax, rcx', 'ret'], 'Cardinal(-Cardinal(p1))');
  CheckExpr('symbolic dword: not before qword read', ['not ecx', 'mov rax, rcx', 'ret'], 'Cardinal(not Cardinal(p1))');
  CheckExpr('symbolic dword: signed memory value before qword read', ['mov ecx, dword ptr [rdx]', 'mov rax, rcx', 'ret'], 'Cardinal(PInteger(p2)^)', True);
  CheckExpr('symbolic dword: explicit mask not duplicated', ['mov ecx, edx', 'mov rax, rcx', 'ret'], 'Cardinal(p2)');
  CheckExpr('symbolic dword: 64-bit arithmetic unchanged', ['add rcx, 1', 'mov rax, rcx', 'ret'], 'p1 + 1');
  CheckExpr('symbolic dword: 32-bit result without qword use unchanged', ['mov eax, ecx', 'ret'], 'Cardinal(p1)');
  CheckAcrossBlock;
end;

procedure TestConstantShifts;
  procedure CheckValue(const AName: string; const AIs64: Boolean; const ALines: array of string; const AExpected: Int64);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      Check(AName, IsConst(E) and (E.Value = AExpected), ExprText(E));
    finally
      L.Free;
    end;
  end;
  procedure CheckCondition(const AName: string; const ALines: array of string; const AExpected: string);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      Check(AName, ExprText(L.Blocks[0].Cond) = AExpected, ExprText(L.Blocks[0].Cond));
    finally
      L.Free;
    end;
  end;
begin
  CheckValue('shift: shr negative dword', True, ['mov eax, -1', 'shr eax, 1', 'ret'], 2147483647);
  CheckValue('shift: shr x86 negative', False, ['mov eax, -1', 'shr eax, 1', 'ret'], 2147483647);
  CheckValue('shift: sar negative dword', True, ['mov eax, 0x80000000', 'sar eax, 1', 'ret'], 3221225472);
  CheckValue('shift: sar positive dword', True, ['mov eax, 0x40000000', 'sar eax, 1', 'ret'], 536870912);
  CheckValue('shift: sar negative qword', True, ['mov rax, -2', 'sar rax, 1', 'ret'], -1);
  CheckValue('shift: shr qword count 63', True, ['mov rax, -1', 'shr rax, 63', 'ret'], 1);
  CheckValue('shift: shl qword count 63', True, ['mov rax, 1', 'shl rax, 63', 'ret'], Low(Int64));
  CheckValue('shift: sar qword count 63', True, ['mov rax, -2', 'sar rax, 63', 'ret'], -1);
  CheckValue('shift: shl dword masked count', True, ['mov eax, 7', 'shl eax, 33', 'ret'], 14);
  CheckValue('shift: sal dword masked count', True, ['mov eax, 7', 'sal eax, 33', 'ret'], 14);
  CheckValue('shift: shr qword masked count', True, ['mov rax, 8', 'shr rax, 65', 'ret'], 4);
  CheckValue('shift: shl x86 masked count', False, ['mov eax, 7', 'shl eax, 33', 'ret'], 14);
  CheckValue('shift: dword zero count clears upper', True, ['mov rax, -1', 'shl eax, 32', 'ret'], 4294967295);
  CheckValue('shift: qword zero count preserves', True, ['mov rax, -1', 'sar rax, 64', 'ret'], -1);
  CheckValue('shift: byte sar sign fill', True, ['mov eax, 0x12345680', 'sar al, 9', 'ret'], 305420031);
  CheckValue('shift: word sar sign fill', True, ['mov eax, 0x12348000', 'sar ax, 20', 'ret'], 305463295);
  CheckValue('shift: byte shr beyond width', True, ['mov eax, 0x12345680', 'shr al, 8', 'ret'], 305419776);
  CheckValue('shift: high byte sar', True, ['mov eax, 0x12348078', 'sar ah, 1', 'ret'], 305447032);
  CheckValue('shift: byte shl wrap', True, ['mov eax, 0x12345680', 'shl al, 1', 'ret'], 305419776);
  CheckValue('shift: count from cl', True, ['mov eax, 7', 'mov ecx, 33', 'shl eax, cl', 'ret'], 14);
  CheckValue('shift: implicit count', True, ['mov eax, 7', 'shl eax', 'ret'], 14);
  CheckValue('shift: x86 shl sign bit', False, ['mov eax, 1', 'shl eax, 31', 'ret'], -2147483648);
  CheckCondition('shift: zero count preserves prior comparison', ['mov eax, 1', 'cmp eax, 2', 'shl eax, 32', 'je 0x100A', 'ret', 'ret'], 'Cardinal(1) = Cardinal(2)');
  CheckCondition('shift: zero flag uses truncated byte', ['mov eax, 0x80', 'shl al, 1', 'je 0x1008', 'ret', 'ret'], '0 = 0');
  CheckCondition('shift: sign flag uses dword sign', ['mov eax, 1', 'shl eax, 31', 'js 0x1008', 'ret', 'ret'], '-2147483648 < 0');
end;

procedure TestFlagValidity;
  procedure CheckCondition(const AName: string; const AIs64: Boolean; const ALines: array of string; const AJump, AExpected: string);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    I, N: Integer;
    E: TExpr;
  begin
    N := Length(ALines);
    SetLength(LInsns, N + 3);
    for I := 0 to N - 1 do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    ParseInsn($1000 + UInt64(N) * 2, 2, AJump + ' 0x' + IntToHex($1000 + (N + 2) * 2, 4), LInsns[N]);
    ParseInsn($1000 + UInt64(N + 1) * 2, 2, 'ret', LInsns[N + 1]);
    ParseInsn($1000 + UInt64(N + 2) * 2, 2, 'ret', LInsns[N + 2]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(LInsns)) * 2, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      if AExpected = '' then
        Check(AName, (E = nil) and (L.Blocks[0].CondNote <> ''), ExprText(E))
      else
        Check(AName, (E <> nil) and (ExprText(E) = AExpected), ExprText(E));
    finally
      L.Free;
    end;
  end;
begin
  CheckCondition('flags: bsf ZF zero', True, ['mov eax, 0', 'bsf ecx, eax'], 'je', 'Cardinal(0) = Cardinal(0)');
  CheckCondition('flags: bsr ZF nonzero', True, ['mov eax, 16', 'bsr ecx, eax'], 'jne', 'Cardinal($10) <> Cardinal(0)');
  CheckCondition('flags: bsf CF undefined', True, ['mov eax, 16', 'bsf ecx, eax'], 'jb', '');
  CheckCondition('flags: bsr CF undefined', True, ['mov eax, 16', 'bsr ecx, eax'], 'jae', '');
  CheckCondition('flags: bsf SF undefined', False, ['mov eax, 16', 'bsf ecx, eax'], 'js', '');
  CheckCondition('flags: bsr signed comparison undefined', True, ['mov eax, 16', 'bsr ecx, eax'], 'jg', '');
  CheckCondition('flags: bsf unsigned comparison undefined', True, ['mov eax, 16', 'bsf ecx, eax'], 'ja', '');
  CheckCondition('flags: bsr OF undefined', True, ['mov eax, 16', 'bsr ecx, eax'], 'jo', '');
  CheckCondition('flags: div ZF undefined', False, ['mov eax, 12', 'mov edx, 0', 'mov ecx, 3', 'cmp eax, eax', 'div ecx'], 'je', '');
  CheckCondition('flags: idiv CF undefined', True, ['mov rax, 12', 'mov rdx, 0', 'mov rcx, 3', 'cmp rax, rax', 'idiv rcx'], 'jae', '');
  CheckCondition('flags: imul three operands ZF undefined', True, ['mov eax, 4', 'cmp eax, eax', 'imul ecx, eax, 3'], 'je', '');
  CheckCondition('flags: imul three operands CF no stale cmp', False, ['mov eax, 4', 'cmp eax, eax', 'imul ecx, eax, 3'], 'jb', '');
  CheckCondition('flags: cmp after div restores condition', True, ['mov rax, 12', 'mov rdx, 0', 'mov rcx, 3', 'div rcx', 'cmp rax, 4'], 'je', 'UInt64(rax) = UInt64(4)');
  CheckCondition('flags: mov preserves cmp', True, ['mov eax, 1', 'cmp eax, 2', 'mov ecx, 4'], 'je', 'Cardinal(1) = Cardinal(2)');
  CheckCondition('flags: test still defines CF', True, ['mov eax, 1', 'test eax, eax'], 'jb', '0 <> 0');
end;

// the readable text leaves out the casts of a comparison that only repeat the type of the operand; the exact text keeps them
procedure TestReadableCasts;
  function CondText(const AInsn, AJump: string; const AIs64, AReadable: Boolean): string;
  var
    LInsns: TAsmInsns;
    L: TLifter;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, AIs64, nil);
    try
      L.Run;
      GReadableCasts := AReadable;
      GReadableWide := AIs64;
      try
        Result := ExprText(L.Blocks[0].Cond);
      finally
        GReadableCasts := False;
        GReadableWide := False;
      end;
    finally
      L.Free;
    end;
  end;
begin
  Check('Readable: signed compare of a 32 bit variable with a number', CondText('cmp eax, 2', 'jl', False, True) = 'p1 < 2', CondText('cmp eax, 2', 'jl', False, True));
  Check('Exact: the same compare keeps its casts', CondText('cmp eax, 2', 'jl', False, False) = 'Integer(p1) < Integer(2)', CondText('cmp eax, 2', 'jl', False, False));
  Check('Readable: equality in 64 bit code, a parameter of unknown width keeps its cast and the number loses it', CondText('cmp edx, 0', 'jne', True, True) = 'Cardinal(p2) <> 0', CondText('cmp edx, 0', 'jne', True, True));
  Check('Readable: the unsigned order keeps the cast of the variable, not of the number', CondText('cmp eax, 5', 'jb', False, True) = 'Cardinal(p1) < 5', CondText('cmp eax, 5', 'jb', False, True));
  Check('Readable: -1 next to a kept unsigned cast is the unsigned number', CondText('cmp edx, -1', 'je', True, True) = 'Cardinal(p2) = $FFFFFFFF', CondText('cmp edx, -1', 'je', True, True));
  Check('Readable: -1 without a cast stays -1', CondText('cmp eax, -1', 'je', False, True) = 'p1 = -1', CondText('cmp eax, -1', 'je', False, True));
  Check('Readable: a 64 bit register compared as 64 bit', CondText('cmp rdi, 2', 'jl', True, True) = 'rdi < 2', CondText('cmp rdi, 2', 'jl', True, True));
  Check('Readable: a 64 bit register compared as 32 bit keeps the cast', CondText('cmp edi, 2', 'jl', True, True) = 'edi < 2', CondText('cmp edi, 2', 'jl', True, True));
end;

procedure TestUnsignedCompare;
  procedure CheckCondition(const AName, AInsn, AJump, ACast: string; const AIs64: Boolean; const ABits: Integer);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E, N, R: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check(AName, (E <> nil) and E.Unsigned and (E.Bits = ABits) and
        (Pos(ACast + '(', ExprText(E)) = 1), ExprText(E));
      if E <> nil then
      begin
        N := NegateCondition(L.Arena, E);
        R := ReplaceExpr(L.Arena, E, E.A, L.Arena.Var_('replacement'));
        Check(AName + ': negate', N.Unsigned and (N.Bits = ABits) and (Pos(ACast + '(', ExprText(N)) = 1), ExprText(N));
        Check(AName + ': replace', R.Unsigned and (R.Bits = ABits) and (Pos(ACast + '(replacement)', ExprText(R)) = 1), ExprText(R));
      end;
    finally
      L.Free;
    end;
  end;
var
  LLeft, LRight: TExpr;
begin
  CheckCondition('compare: x64 qword below', 'cmp rcx, rdx', 'jb', 'UInt64', True, 64);
  CheckCondition('compare: x64 qword above', 'cmp rcx, rdx', 'ja', 'UInt64', True, 64);
  CheckCondition('compare: x64 dword below', 'cmp ecx, edx', 'jb', 'Cardinal', True, 0);
  CheckCondition('compare: x86 dword above equal', 'cmp eax, edx', 'jae', 'Cardinal', False, 0);
  CheckCondition('compare: x86 byte below equal', 'cmp al, dl', 'jbe', 'Byte', False, 8);
  CheckCondition('compare: x64 word below', 'cmp cx, dx', 'jb', 'Word', True, 16);
  CheckCondition('compare: qword memory', 'cmp qword ptr [rcx], rdx', 'ja', 'UInt64', True, 64);
  CheckCondition('compare: qword sub flags', 'sub rcx, rdx', 'jb', 'UInt64', True, 64);
  NewArena;
  LLeft := A.Bin('<', V('x'), V('y'));
  LRight := A.Bin('<', V('x'), V('y'));
  LLeft.Unsigned := True;
  LRight.Unsigned := True;
  LLeft.Bits := 64;
  Check('compare: different widths not equivalent', not SameExpr(LLeft, LRight));
  LRight.Bits := 64;
  Check('compare: same width equivalent', SameExpr(LLeft, LRight));
  LRight.Unsigned := False;
  Check('compare: signed and unsigned not equivalent', not SameExpr(LLeft, LRight));
end;

procedure TestSignedCompare;
  procedure CheckCondition(const AName, AInsn, AJump, ACast: string; const AIs64: Boolean; const ABits: Integer);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E, N, R: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check(AName, (E <> nil) and not E.Unsigned and (E.Bits = ABits) and
        (Pos(ACast + '(', ExprText(E)) = 1), ExprText(E));
      if E <> nil then
      begin
        N := NegateCondition(L.Arena, E);
        R := ReplaceExpr(L.Arena, E, E.A, L.Arena.Var_('replacement'));
        Check(AName + ': negate', not N.Unsigned and (N.Bits = ABits) and (Pos(ACast + '(', ExprText(N)) = 1), ExprText(N));
        Check(AName + ': replace', not R.Unsigned and (R.Bits = ABits) and (Pos(ACast + '(replacement)', ExprText(R)) = 1), ExprText(R));
      end;
    finally
      L.Free;
    end;
  end;
var
  LLeft, LRight: TExpr;
begin
  CheckCondition('signed: x64 qword less', 'cmp rcx, rdx', 'jl', 'Int64', True, 64);
  CheckCondition('signed: x64 qword greater', 'cmp rcx, rdx', 'jg', 'Int64', True, 64);
  CheckCondition('signed: x64 dword less', 'cmp ecx, edx', 'jl', 'Integer', True, 32);
  CheckCondition('signed: x86 dword greater equal', 'cmp eax, edx', 'jge', 'Integer', False, 32);
  CheckCondition('signed: x86 byte less equal', 'cmp al, dl', 'jle', 'ShortInt', False, 8);
  CheckCondition('signed: x64 word less', 'cmp cx, dx', 'jl', 'SmallInt', True, 16);
  CheckCondition('signed: qword memory', 'cmp qword ptr [rcx], rdx', 'jg', 'Int64', True, 64);
  CheckCondition('signed: dword sub flags', 'sub ecx, edx', 'jl', 'Integer', True, 32);
  NewArena;
  LLeft := A.Bin('<', V('x'), V('y'));
  LRight := A.Bin('<', V('x'), V('y'));
  LLeft.Bits := 8;
  LRight.Bits := 16;
  Check('signed: different widths not equivalent', not SameExpr(LLeft, LRight));
  LRight.Bits := 8;
  Check('signed: same width equivalent', SameExpr(LLeft, LRight));
  LRight.Bits := 0;
  Check('signed: untyped compare not equivalent', not SameExpr(LLeft, LRight));
  Check('signed: untyped rendering stays unchanged', ExprText(LRight) = 'x < y', ExprText(LRight));
end;

procedure TestSignFlagWidth;
  procedure CheckSign(const AName, AInsn, AJump, ACast: string; const ABits: Integer; const AIs64: Boolean);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E, N, R: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check(AName, (E <> nil) and not E.Unsigned and (E.Bits = ABits) and
        (Pos(ACast + '(', ExprText(E)) = 1), ExprText(E));
      if E <> nil then
      begin
        N := NegateCondition(L.Arena, E);
        R := ReplaceExpr(L.Arena, E, E.A, L.Arena.Var_('replacement'));
        Check(AName + ': negate', (N.Bits = ABits) and not N.Unsigned, ExprText(N));
        Check(AName + ': replace', (R.Bits = ABits) and not R.Unsigned, ExprText(R));
      end;
    finally
      L.Free;
    end;
  end;
begin
  CheckSign('SF: cmp byte', 'cmp cl, dl', 'js', 'ShortInt', 8, True);
  CheckSign('SF: cmp word', 'cmp cx, dx', 'jns', 'SmallInt', 16, True);
  CheckSign('SF: cmp dword', 'cmp ecx, edx', 'js', 'Integer', 32, True);
  CheckSign('SF: cmp qword', 'cmp rcx, rdx', 'jns', 'Int64', 64, True);
  CheckSign('SF: test byte', 'test al, al', 'js', 'ShortInt', 8, False);
  CheckSign('SF: test word', 'test cx, dx', 'jns', 'SmallInt', 16, True);
  CheckSign('SF: test dword', 'test ecx, edx', 'js', 'Integer', 32, True);
  CheckSign('SF: test qword', 'test rcx, rdx', 'jns', 'Int64', 64, True);
  CheckSign('SF: add dword', 'add ecx, edx', 'js', 'Integer', 32, True);
  CheckSign('SF: sub word', 'sub cx, dx', 'jns', 'SmallInt', 16, True);
  CheckSign('SF: or byte', 'or cl, dl', 'js', 'ShortInt', 8, True);
  CheckSign('SF: inc dword', 'inc ecx', 'jns', 'Integer', 32, True);
  CheckSign('SF: dec word', 'dec cx', 'js', 'SmallInt', 16, True);
  CheckSign('SF: neg qword', 'neg rcx', 'js', 'Int64', 64, True);
end;

procedure TestZeroFlagWidth;
  procedure CheckZero(const AName, AInsn, AJump, ACast: string; const ABits: Integer; const AIs64: Boolean);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E, N, R: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, AIs64, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check(AName, (E <> nil) and not E.Unsigned and (E.Bits = ABits) and
        (Pos(ACast + '(', ExprText(E)) = 1), ExprText(E));
      if E <> nil then
      begin
        N := NegateCondition(L.Arena, E);
        R := ReplaceExpr(L.Arena, E, E.A, L.Arena.Var_('replacement'));
        Check(AName + ': negate', (N.Bits = ABits) and not N.Unsigned, ExprText(N));
        Check(AName + ': replace', (R.Bits = ABits) and not R.Unsigned, ExprText(R));
      end;
    finally
      L.Free;
    end;
  end;
var
  E, N: TExpr;
begin
  NewArena;
  E := A.Bin('=', V('p1'), V('p2'));
  N := A.Bin('=', V('p1'), V('p2'));
  E.Bits := 8;
  N.Bits := 16;
  Check('ZF: different widths not equivalent', not SameExpr(E, N));
  N.Bits := 8;
  Check('ZF: same width equivalent', SameExpr(E, N));
  N.Bits := 0;
  Check('ZF: legacy equality not equivalent', not SameExpr(E, N));
  Check('ZF: legacy text unchanged', ExprText(N) = 'p1 = p2');
  CheckZero('ZF: cmp byte', 'cmp cl, dl', 'jz', 'Byte', 8, True);
  CheckZero('ZF: cmp word', 'cmp cx, dx', 'jnz', 'Word', 16, True);
  CheckZero('ZF: cmp dword', 'cmp ecx, edx', 'jz', 'Cardinal', 32, True);
  CheckZero('ZF: cmp qword', 'cmp rcx, rdx', 'jnz', 'UInt64', 64, True);
  CheckZero('ZF: test byte', 'test al, al', 'jz', 'Byte', 8, False);
  CheckZero('ZF: test word', 'test cx, dx', 'jnz', 'Word', 16, True);
  CheckZero('ZF: test dword', 'test ecx, edx', 'jz', 'Cardinal', 32, True);
  CheckZero('ZF: test qword', 'test rcx, rdx', 'jnz', 'UInt64', 64, True);
  CheckZero('ZF: add dword', 'add ecx, edx', 'jz', 'Cardinal', 32, True);
  CheckZero('ZF: sub word', 'sub cx, dx', 'jnz', 'Word', 16, True);
  CheckZero('ZF: or byte', 'or cl, dl', 'jz', 'Byte', 8, True);
  CheckZero('ZF: inc dword', 'inc ecx', 'jnz', 'Cardinal', 32, True);
  CheckZero('ZF: dec word', 'dec cx', 'jz', 'Word', 16, True);
  CheckZero('ZF: neg qword', 'neg rcx', 'jz', 'UInt64', 64, True);
  CheckZero('ZF: test unsigned below equal', 'test cx, dx', 'jbe', 'Word', 16, True);
  CheckZero('ZF: test unsigned above', 'test ecx, edx', 'ja', 'Cardinal', 32, True);
  CheckZero('ZF: and byte', 'and cl, dl', 'jnz', 'Byte', 8, True);
  CheckZero('ZF: xor word', 'xor cx, dx', 'jz', 'Word', 16, True);
  CheckZero('ZF: scan dword', 'bsf eax, ecx', 'jz', 'Cardinal', 32, True);
  CheckZero('ZF: scan qword', 'bsr rax, rcx', 'jnz', 'UInt64', 64, True);
end;

procedure TestTestFlags;
const
  RegA: array[0..3] of string = ('cl', 'cx', 'ecx', 'rcx');
  RegB: array[0..3] of string = ('dl', 'dx', 'edx', 'rdx');
  Widths: array[0..3] of Integer = (8, 16, 32, 64);
  Jumps: array[0..3] of string = ('jl', 'jge', 'jle', 'jg');
  Ops: array[0..3] of string = ('<', '>=', '<=', '>');
  Casts: array[0..3] of string = ('ShortInt', 'SmallInt', 'Integer', 'Int64');
  function CheckBranch(const AInsn, AJump, AOp, ACast: string; const ABits: Integer; const AKnown: Boolean): Boolean;
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, True, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      if AKnown and (AOp = '') then Result := E <> nil
      else if AKnown then
      begin
        Result := (E <> nil) and (E.Name = AOp) and (E.Bits = ABits) and not E.Unsigned;
        if ACast <> '' then Result := Result and (Pos(ACast + '(', ExprText(E)) = 1)
        else Result := Result and (ExprText(E) = '0 ' + AOp + ' 0');
      end
      else Result := E = nil;
      Check('TEST flags: ' + AInsn + ' / ' + AJump, Result, ExprText(E));
    finally
      L.Free;
    end;
  end;
var
  I, J: Integer;
  S: string;
begin
  for I := 0 to 3 do
  begin
    S := 'test ' + RegA[I] + ', ' + RegB[I];
    for J := 0 to 3 do
    begin
      CheckBranch(S, Jumps[J], Ops[J], Casts[I], Widths[I], True);
      CheckBranch('test ' + RegA[I] + ', ' + RegA[I], Jumps[J], Ops[J], Casts[I], Widths[I], True);
    end;
    CheckBranch(S, 'jo', '<>', '', 0, True);
    CheckBranch(S, 'jno', '=', '', 0, True);
    CheckBranch(S, 'jp', '', '', 0, True);
    CheckBranch('cmp ' + RegA[I] + ', ' + RegB[I], 'jo', '', '', 0, True);
    CheckBranch('add ' + RegA[I] + ', ' + RegB[I], 'jno', '', '', 0, True);
  end;
end;

procedure TestLogicalFlags;
const
  RegA: array[0..3] of string = ('cl', 'cx', 'ecx', 'rcx');
  RegB: array[0..3] of string = ('dl', 'dx', 'edx', 'rdx');
  Widths: array[0..3] of Integer = (8, 16, 32, 64);
  Mnemonics: array[0..2] of string = ('and', 'or', 'xor');
  Jumps: array[0..3] of string = ('jl', 'jge', 'jle', 'jg');
  Ops: array[0..3] of string = ('<', '>=', '<=', '>');
  Casts: array[0..3] of string = ('ShortInt', 'SmallInt', 'Integer', 'Int64');
  function CheckBranch(const AInsn, AJump, AOp, ACast: string; const ABits: Integer; const AKnown: Boolean): Boolean;
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
  begin
    SetLength(LInsns, 4);
    ParseInsn($1000, 2, AInsn, LInsns[0]);
    ParseInsn($1002, 2, AJump + ' 0x1006', LInsns[1]);
    ParseInsn($1004, 2, 'ret', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    L := TLifter.Create(LInsns, $1000, $1008, True, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      if AKnown and (AOp = '') then Result := E <> nil
      else if AKnown then
      begin
        Result := (E <> nil) and (E.Name = AOp) and (E.Bits = ABits) and not E.Unsigned;
        if ACast <> '' then Result := Result and (Pos(ACast + '(', ExprText(E)) = 1)
        else if ABits = 0 then Result := Result and (ExprText(E) = '0 ' + AOp + ' 0');
      end
      else Result := E = nil;
      Check('Logical flags: ' + AInsn + ' / ' + AJump, Result, ExprText(E));
    finally
      L.Free;
    end;
  end;
  procedure CheckAfter(const AInsn, AJump: string; const AKnown: Boolean);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
  begin
    SetLength(LInsns, 5);
    ParseInsn($1000, 2, 'and ecx, edx', LInsns[0]);
    ParseInsn($1002, 2, AInsn, LInsns[1]);
    ParseInsn($1004, 2, AJump + ' 0x1008', LInsns[2]);
    ParseInsn($1006, 2, 'ret', LInsns[3]);
    ParseInsn($1008, 2, 'ret', LInsns[4]);
    L := TLifter.Create(LInsns, $1000, $100A, True, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check('Logical flags after ' + AInsn + ' / ' + AJump, (E <> nil) = AKnown, ExprText(E));
    finally
      L.Free;
    end;
  end;
var
  I, J, K: Integer;
  S: string;
begin
  for I := 0 to 3 do
    for K := 0 to 2 do
    begin
      S := Mnemonics[K] + ' ' + RegA[I] + ', ' + RegB[I];
      for J := 0 to 3 do CheckBranch(S, Jumps[J], Ops[J], Casts[I], Widths[I], True);
      CheckBranch(S, 'jo', '<>', '', 0, True);
      CheckBranch(S, 'jno', '=', '', 0, True);
      CheckBranch(S, 'jb', '<>', '', 0, True);
      CheckBranch(S, 'jae', '=', '', 0, True);
      CheckBranch(S, 'jbe', '=', '', Widths[I], True);
      CheckBranch(S, 'ja', '<>', '', Widths[I], True);
      CheckBranch(S, 'jp', '', '', 0, True);
      CheckBranch(S, 'jnp', '', '', 0, True);
    end;
  CheckBranch('xor ecx, ecx', 'jo', '<>', '', 0, True);
  CheckBranch('xor rcx, rcx', 'jae', '=', '', 0, True);
  CheckBranch('and ecx, 7', 'jb', '<>', '', 0, True);
  CheckBranch('or ecx, 1', 'jno', '=', '', 0, True);
  CheckBranch('xor ecx, 1', 'jl', '<', 'Integer', 32, True);
  CheckBranch('add ecx, edx', 'jo', '', '', 0, True);
  CheckBranch('add ecx, edx', 'jb', '', '', 0, True);
  CheckBranch('inc ecx', 'ja', '', '', 0, False);
  CheckBranch('and ecx, dword ptr [rdx]', 'jo', '', '', 0, False);
  CheckBranch('or dword ptr [rcx], edx', 'jb', '', '', 0, False);
  CheckAfter('bt dword ptr [rax], ecx', 'jb', False);
  CheckAfter('stc', 'jae', True);
  CheckAfter('adc ecx, edx', 'jo', True);
  CheckAfter('mov r8, r9', 'jb', True);
  CheckAfter('nop', 'jno', True);
end;

procedure TestIndependentFlags;
const
  RegA: array[0..3] of string = ('cl', 'cx', 'ecx', 'rcx');
  RegB: array[0..3] of string = ('dl', 'dx', 'edx', 'rdx');
  Mnemonics: array[0..6] of string = ('add', 'sub', 'cmp', 'test', 'and', 'or', 'xor');
  Jumps: array[0..15] of string = ('je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jl', 'jge', 'jle', 'jg', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp');
  procedure CheckCondition(const AName: string; const ALines: array of string; const AJump: string; const AKnown: Boolean; const AExpected: string = '');
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I, N: Integer;
  begin
    N := Length(ALines);
    SetLength(LInsns, N + 3);
    for I := 0 to N - 1 do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    ParseInsn($1000 + UInt64(N) * 2, 2, AJump + ' 0x' + IntToHex($1000 + (N + 2) * 2, 4), LInsns[N]);
    ParseInsn($1000 + UInt64(N + 1) * 2, 2, 'ret', LInsns[N + 1]);
    ParseInsn($1000 + UInt64(N + 2) * 2, 2, 'ret', LInsns[N + 2]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(LInsns)) * 2, True, nil);
    try
      L.Run;
      E := L.Blocks[0].Cond;
      Check(AName + ' / ' + AJump, ((E <> nil) = AKnown) and ((AExpected = '') or (ExprText(E) = AExpected)), ExprText(E));
    finally
      L.Free;
    end;
  end;
var
  I, J, K: Integer;
  S: string;
begin
  for I := 0 to 3 do
  begin
    for K := 0 to High(Mnemonics) do
    begin
      S := Mnemonics[K] + ' ' + RegA[I] + ', ' + RegB[I];
      for J := 0 to High(Jumps) do
        CheckCondition(S, [S], Jumps[J], True);
    end;
    for J := 0 to High(Jumps) do
    begin
      CheckCondition('preserved carry: inc ' + RegA[I], ['cmp ' + RegA[I] + ', ' + RegB[I], 'inc ' + RegA[I]], Jumps[J], True);
      CheckCondition('preserved carry: dec ' + RegA[I], ['cmp ' + RegA[I] + ', ' + RegB[I], 'dec ' + RegA[I]], Jumps[J], True);
      CheckCondition('neg ' + RegA[I], ['neg ' + RegA[I]], Jumps[J], True);
    end;
    CheckCondition('inc without carry', ['inc ' + RegA[I]], 'jb', False);
    CheckCondition('dec without carry', ['dec ' + RegA[I]], 'ja', False);
  end;
  CheckCondition('CLC preserves ZF', ['cmp ecx, edx', 'clc'], 'je', True, 'Cardinal(Cardinal(p1)) = Cardinal(Cardinal(p2))');
  CheckCondition('STC defines carry', ['stc'], 'jb', True, '0 = 0');
  CheckCondition('STC does not define zero', ['stc'], 'je', False);
  CheckCondition('CMC inverts carry', ['stc', 'cmc'], 'jb', True, '0 <> 0');
  CheckCondition('CMC unknown carry', ['cmc'], 'jb', False);
  CheckCondition('BT preserves ZF', ['cmp ecx, edx', 'bt ecx, 7'], 'je', True, 'Cardinal(Cardinal(p1)) = Cardinal(Cardinal(p2))');
  CheckCondition('BT invalidates SF', ['cmp ecx, edx', 'bt ecx, 7'], 'js', False);
  CheckCondition('BT register count', ['bt ecx, edx'], 'jb', True);
  CheckCondition('opaque invalidates CMP', ['cmp ecx, edx', 'rcl ecx, 1'], 'je', False);
  CheckCondition('opaque invalidates arithmetic', ['add ecx, edx', 'rcl ecx, 1'], 'jo', False);
  CheckCondition('NOT preserves CMP', ['cmp ecx, edx', 'not ecx'], 'jb', True);
  CheckCondition('flag-neutral opaque BSWAP', ['cmp ecx, edx', 'bswap ecx'], 'je', True);
  CheckCondition('zero symbolic shift', ['cmp ecx, edx', 'shl ecx, 32'], 'je', True, 'Cardinal(Cardinal(p1)) = Cardinal(Cardinal(p2))');
  CheckCondition('variable shift count', ['cmp ecx, edx', 'shl edx, cl'], 'je', False);
  CheckCondition('one-bit shift OF', ['shl ecx, 1'], 'jo', True);
  CheckCondition('multi-bit shift OF unknown', ['shl ecx, 2'], 'jo', False);
  CheckCondition('one-bit SHR OF', ['shr ecx, 1'], 'jo', True);
  CheckCondition('one-bit SAR OF', ['sar ecx, 1'], 'jno', True);
  CheckCondition('shift CF defined', ['shl ecx, 3'], 'jb', True);
  CheckCondition('shift CF undefined at operand width', ['shl cl, 8'], 'jb', False);
  CheckCondition('shift PF', ['shr ecx, 3'], 'jp', True);
  CheckCondition('memory arithmetic no new CF', ['add ecx, dword ptr [rdx]'], 'jb', False);
  CheckCondition('cross-block unknown flags', [], 'je', False);
  for I := 0 to 3 do
  begin
    for J := 0 to High(Jumps) do
    begin
      CheckCondition('ADC with carry ' + RegA[I], ['cmp ' + RegA[I] + ', ' + RegB[I], 'adc ' + RegA[I] + ', ' + RegB[I]], Jumps[J], True);
      CheckCondition('SBB with carry ' + RegA[I], ['cmp ' + RegA[I] + ', ' + RegB[I], 'sbb ' + RegA[I] + ', ' + RegB[I]], Jumps[J], True);
      CheckCondition('SBB same register ' + RegA[I], ['cmp ' + RegA[I] + ', ' + RegB[I], 'sbb ' + RegA[I] + ', ' + RegA[I]], Jumps[J], True);
    end;
    CheckCondition('ADC unknown incoming carry', ['adc ' + RegA[I] + ', ' + RegB[I]], 'je', False);
    CheckCondition('SBB unknown incoming carry', ['sbb ' + RegA[I] + ', ' + RegB[I]], 'jb', False);
  end;
  CheckCondition('NEG memory-derived value survives PUSH', ['mov eax, dword ptr [rcx]', 'and eax, 1', 'neg eax', 'push rdx', 'sbb eax, eax'], 'jb', True);
  CheckCondition('NEG partial memory-derived value survives MOV', ['mov eax, dword ptr [rcx]', 'and al, 1', 'neg al', 'mov eax, 1', 'sbb edx, edx'], 'jb', True);
  CheckCondition('NEG memory carry survives MOV', ['neg dword ptr [rcx]', 'mov edx, 1', 'sbb eax, eax'], 'jb', True);
  for I := 1 to 3 do
  begin
    for J := 0 to High(Jumps) do
      CheckCondition('POPCNT ' + RegA[I], ['popcnt ' + RegA[I] + ', ' + RegB[I]], Jumps[J], True);
    CheckCondition('TZCNT CF', ['tzcnt ' + RegA[I] + ', ' + RegB[I]], 'jb', True);
    CheckCondition('TZCNT ZF', ['tzcnt ' + RegA[I] + ', ' + RegB[I]], 'je', True);
    CheckCondition('TZCNT SF undefined', ['tzcnt ' + RegA[I] + ', ' + RegB[I]], 'js', False);
    CheckCondition('LZCNT CF', ['lzcnt ' + RegA[I] + ', ' + RegB[I]], 'jb', True);
    CheckCondition('LZCNT ZF', ['lzcnt ' + RegA[I] + ', ' + RegB[I]], 'je', True);
    CheckCondition('LZCNT OF undefined', ['lzcnt ' + RegA[I] + ', ' + RegB[I]], 'jo', False);
    CheckCondition('BTS carry', ['bts ' + RegA[I] + ', ' + RegB[I]], 'jb', True);
    CheckCondition('BTR carry', ['btr ' + RegA[I] + ', 1'], 'jb', True);
    CheckCondition('BTC preserved ZF', ['cmp ' + RegA[I] + ', ' + RegB[I], 'btc ' + RegA[I] + ', 1'], 'je', True);
    CheckCondition('BTS undefined OF', ['bts ' + RegA[I] + ', 1'], 'jo', False);
  end;
end;

procedure TestFullRegisterReturn;
  procedure CheckMerge(const AName: string; const ALines: array of string; const AMask: Int64);
  var
    LInsns: TAsmInsns;
    L: TLifter;
    E: TExpr;
    I: Integer;
  begin
    SetLength(LInsns, Length(ALines));
    for I := 0 to High(ALines) do
      ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], LInsns[I]);
    L := TLifter.Create(LInsns, $1000, $1000 + UInt64(Length(LInsns)) * 2, True, nil);
    try
      L.Run;
      E := L.Blocks[0].ReturnValue;
      Check(AName, (E <> nil) and (E.Kind = xBin) and (E.Name = 'or') and (E.A.Kind = xBin) and (E.A.Name = 'and') and IsConst(E.A.B) and (E.A.B.Value = AMask), ExprText(E));
    finally
      L.Free;
    end;
  end;
begin
  CheckMerge('return full register after byte write', ['add cl, 1', 'mov rax, rcx', 'ret'], -256);
  CheckMerge('return full register after word write', ['add cx, 1', 'mov rax, rcx', 'ret'], -65536);
  CheckMerge('return full register after carry', ['stc', 'adc cl, dl', 'mov rax, rcx', 'ret'], -256);
  CheckMerge('return full register after shift', ['shr cl, 1', 'mov rax, rcx', 'ret'], -256);
end;

procedure TestFixedHostArithmetic;
var
  E, L, R: TExpr;
begin
  NewArena;
  E := A.Bin('+', A.Const_(High(Int64), 64), A.Const_(1, 64));
  Check('folding: signed maximum plus one wraps', IsConst(E) and (E.Value = Low(Int64)), ExprText(E));
  E := A.Bin('-', A.Const_(Low(Int64), 64), A.Const_(1, 64));
  Check('folding: signed minimum minus one wraps', IsConst(E) and (E.Value = High(Int64)), ExprText(E));
  E := A.Un('neg', A.Const_(Low(Int64), 64));
  Check('folding: negation of signed minimum wraps', IsConst(E) and (E.Value = Low(Int64)), ExprText(E));
  E := A.Bin('*', A.Const_(High(Int64), 64), A.Const_(2, 64));
  Check('folding: multiplication wraps', IsConst(E) and (E.Value = -2), ExprText(E));
  E := A.Bin('*', A.Const_(-1, 64), A.Const_(-1, 64));
  Check('folding: unsigned limbs multiply safely', IsConst(E) and (E.Value = 1), ExprText(E));
  E := A.Bin('shl', A.Const_(1, 64), C(63));
  Check('folding: bit 63 shift', IsConst(E) and (E.Value = Low(Int64)), ExprText(E));
  E := A.Bin('shr', A.Const_(-1, 64), C(63));
  Check('folding: bit 63 logical right shift', IsConst(E) and (E.Value = 1), ExprText(E));
  E := A.Bin('+', A.Bin('+', V('p1'), A.Const_(High(Int64), 64)), C(1));
  Check('folding: adjacent constant sums wrap', (E.Kind = xBin) and IsConst(E.B) and (E.B.Value = Low(Int64)), ExprText(E));
  E := A.Bin('-', V('p1'), A.Const_(Low(Int64), 64));
  Check('folding: minimum immediate negation', (E.Kind = xBin) and IsConst(E.B) and (E.B.Value = Low(Int64)), ExprText(E));
  L := A.Bin('<', V('a'), C(0));
  R := A.Bin('<', V('b'), C(0));
  Check('printer: nested comparison operands', ExprText(A.Bin('<>', L, R)) = '(a < 0) <> (b < 0)');
  Check('printer: negated nested comparison', ExprText(NegateCondition(A, A.Bin('<>', L, R))) = '(a < 0) = (b < 0)');
end;

procedure TestNestedMasks;
var
  LValue, LInner, LOuter: TExpr;
  LInsns: TAsmInsns;
  L: TLifter;
begin
  NewArena;
  LValue := V('p1');
  LInner := A.Bin('and', LValue, A.Const_($FFFFFFFF, 64));
  LOuter := A.Bin('and', LInner, C($FF));
  Check('mask: byte after dword', (LOuter.A = LInner) and (LOuter.B.Value = $FF) and (ExprText(LOuter) = 'Byte(p1)'));
  Check('mask: equal masks printed once', ExprText(A.Bin('and', LInner, A.Const_($FFFFFFFF, 64))) = 'Cardinal(p1)');
  LInner := A.Bin('and', LValue, C($FF));
  Check('mask: wider mask preserves narrow result', ExprText(A.Bin('and', LInner, C($FFFF))) = 'Byte(p1)');
  Check('mask: word after dword', ExprText(A.Bin('and', A.Bin('and', LValue, A.Const_($FFFFFFFF, 64)), C($FFFF))) = 'Word(p1)');
  Check('mask: arithmetic between masks is retained', ExprText(A.Bin('and', A.Bin('+', LInner, C(1)), C($FF))) = 'Byte(Byte(p1) + 1)');
  Check('mask: other masks untouched', A.Bin('and', LInner, C($F0)).A = LInner);
  Check('mask: signed mask untouched', A.Bin('and', LInner, C(-1)).A = LInner);
  LValue := A.Deref(V('p2'), 32);
  LOuter := A.Bin('and', A.Bin('and', LValue, A.Const_($FFFFFFFF, 64)), C($FF));
  Check('mask: volatile read retained once', (LOuter.A.A = LValue) and LOuter.Volatile and not LOuter.SideEffect and (LOuter.Cost = LValue.Cost + 4) and (ExprText(LOuter) = 'Byte(PInteger(p2)^)'));
  LValue := A.Call('Sample', []);
  LOuter := A.Bin('and', A.Bin('and', LValue, C($FFFF)), C($FF));
  Check('mask: call retained once', (LOuter.A.A = LValue) and LOuter.Volatile and LOuter.SideEffect and (CallCount(LOuter) = 1) and (ExprText(LOuter) = 'Byte(Sample())'));
  SetLength(LInsns, 3);
  ParseInsn($1000, 6, 'and ecx, 0xffffffff', LInsns[0]);
  ParseInsn($1006, 3, 'movzx eax, cl', LInsns[1]);
  ParseInsn($1009, 1, 'ret', LInsns[2]);
  L := TLifter.Create(LInsns, $1000, $100A, True, nil);
  try
    L.Run;
    Check('mask: lifted byte result', ExprText(L.Blocks[0].ReturnValue) = 'Byte(p1)', ExprText(L.Blocks[0].ReturnValue));
  finally
    L.Free;
  end;
end;

procedure TestBudgetRaises;
var
  LInsns: TAsmInsns;
  I: Integer;
  L: TLifter;
  LRaised: Boolean;
begin
  SetLength(LInsns, 6);
  ParseInsn($1000, 2, 'mov eax, 1', LInsns[0]);
  ParseInsn($1002, 2, 'mov ebx, 2', LInsns[1]);
  ParseInsn($1004, 2, 'mov dword ptr [ebx], eax', LInsns[2]);
  ParseInsn($1006, 2, 'mov dword ptr [ebx + 4], eax', LInsns[3]);
  ParseInsn($1008, 2, 'mov dword ptr [ebx + 8], eax', LInsns[4]);
  ParseInsn($100A, 2, 'ret', LInsns[5]);
  L := TLifter.Create(LInsns, $1000, $100C, False, nil);
  L.Arena.MaxObjects := 8;
  LRaised := False;
  try
    L.Run;
  except
    on E: EPseudoBudget do
      LRaised := True;
  end;
  Check('budget: a routine that needs more objects than allowed raises EPseudoBudget', LRaised);
  L.Free;
  I := 0;
  if I > 0 then
    WriteLn;
end;


procedure TestScalarFlow;
var
  G: TScalarFlow;
  Cfg: TCfg;
  Insns: TAsmInsns;
  I, B, N, J, R, P: Integer;
  V, Expected: UInt64;
  LEdges: Integer;

  procedure OpenFlow(const ALines: array of string; const AIs64: Boolean = False; const ABudget: Integer = 250000;
    const AAllowAddressConstants: Boolean = True; const AEdgeBudget: Integer = 1000000);
  var K: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for K := 0 to High(ALines) do ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64);
    G := TScalarFlow.Create(Cfg, AAllowAddressConstants, ABudget, AEdgeBudget);
  end;

  procedure CloseFlow;
  begin
    G.Free;
    Cfg.Free;
  end;

  procedure CheckValue(const AName: string; const ANode: Integer; const AExpected: UInt64);
  begin
    Check(AName, (G.ValueOf(ANode, V) = fvConstant) and (V = AExpected), IntToHex(V, 16));
  end;

  procedure CheckUnknown(const AName: string; const ANode: Integer);
  begin
    Check(AName, G.ValueOf(ANode, V) = fvUnknown);
  end;

begin
  OpenFlow(['mov eax, ecx', 'add eax, edx', 'mov ebx, edx', 'add ebx, ecx', 'ret'], True);
  N := G.AfterVersion(1, RegEax); J := G.AfterVersion(3, RegEbx);
  Check('GVN: distinct SSA definitions retain identity', N <> J);
  Check('GVN: swapped commutative operands share a value number', (G.ValueNumber(N) > 0) and (G.ValueNumber(N) = G.ValueNumber(J)));
  Check('GVN: repeated query stable', G.ValueNumber(N) = G.ValueNumber(J));
  Check('GVN: flags excluded', G.ValueNumber(G.AfterVersion(1, FlowZF)) = 0);
  Check('GVN: invalid node excluded', (G.ValueNumber(0) = 0) and (G.ValueNumber(G.NodeCount + 1) = 0));
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'sub eax, edx', 'mov ebx, edx', 'sub ebx, ecx', 'ret'], True);
  N := G.ValueNumber(G.AfterVersion(1, RegEax)); J := G.ValueNumber(G.AfterVersion(3, RegEbx));
  Check('GVN: subtraction operand order preserved', (N > 0) and (J > 0) and (N <> J));
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'add eax, 7', 'mov ebx, ecx', 'add ebx, 7', 'mov edx, ecx', 'add edx, 8', 'ret']);
  N := G.ValueNumber(G.AfterVersion(1, RegEax)); J := G.ValueNumber(G.AfterVersion(3, RegEbx)); R := G.ValueNumber(G.AfterVersion(5, RegEdx));
  Check('GVN: repeated constants and x86 copies', (N > 0) and (N = J));
  Check('GVN: distinct constants do not merge', (R > 0) and (R <> N));
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'mov rbx, rcx', 'movsxd rdx, ecx', 'ret'], True);
  N := G.ValueNumber(G.AfterVersion(0, RegEax)); J := G.ValueNumber(G.AfterVersion(1, RegEbx)); R := G.ValueNumber(G.AfterVersion(2, RegEdx));
  Check('GVN: full register and zero extension differ', (N > 0) and (J > 0) and (N <> J));
  Check('GVN: signed and unsigned extension differ', (R > 0) and (N <> R));
  CloseFlow;
  OpenFlow(['movzx eax, cl', 'movzx ebx, ch', 'ret'], True);
  N := G.ValueNumber(G.AfterVersion(0, RegEax)); J := G.ValueNumber(G.AfterVersion(1, RegEbx));
  Check('GVN: high byte offset participates in key', (N > 0) and (J > 0) and (N <> J));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x100A', 'mov eax, edx', 'add eax, r8d', 'jmp 0x100E', 'mov eax, r8d', 'add eax, edx', 'ret'], True);
  N := G.EntryVersion(Cfg.BlockAt($100E), RegEax); J := G.ValueNumber(G.AfterVersion(3, RegEax));
  Check('GVN: equivalent incoming expressions resolve phi', (J > 0) and (G.ValueNumber(N) = J));
  Check('GVN: phi remains an explicit SSA definition', (G.NodeKind(N) = fkPhi) and (G.InputCount(N) = 2) and (G.CanonicalVersion(N) = 0));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x100A', 'mov eax, edx', 'sub eax, r8d', 'jmp 0x100E', 'mov eax, r8d', 'sub eax, edx', 'ret'], True);
  Check('GVN: conflicting phi has no value number', G.ValueNumber(G.EntryVersion(Cfg.BlockAt($100E), RegEax)) = 0);
  CloseFlow;
  OpenFlow(['mov eax, dword ptr [rcx]', 'mov ebx, dword ptr [rcx]', 'ret'], True);
  Check('GVN: opaque memory reads excluded', (G.ValueNumber(G.AfterVersion(0, RegEax)) = 0) and (G.ValueNumber(G.AfterVersion(1, RegEbx)) = 0));
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'inc eax', 'test edx, edx', 'jnz 0x1002', 'ret'], True);
  Check('GVN: cyclic induction value excluded', G.ValueNumber(G.EntryVersion(Cfg.BlockAt($1002), RegEax)) = 0);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'add eax, edx', 'jmp rax'], True);
  Check('GVN: incomplete indirect control flow excluded', G.ValueNumber(G.AfterVersion(1, RegEax)) = 0);
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'mov eax, 9', 'jmp 0x100A', 'mov eax, 9', 'ret']);
  Check('SSA: graph is available', G.Ready);
  B := Cfg.BlockAt($100A);
  N := G.EntryVersion(B, RegEax);
  Check('SSA: merge node has two explicit predecessor versions', (G.NodeKind(N) = fkPhi) and (G.InputCount(N) = 2));
  Check('SSA: incoming definitions remain distinct', G.InputVersion(N, 0) <> G.InputVersion(N, 1));
  for J := 0 to High(Cfg.Blocks[B].Pred) do
    Check('SSA: merge input follows CFG predecessor order ' + IntToStr(J), G.InputVersion(N, J) = G.ExitVersion(Cfg.Blocks[B].Pred[J], RegEax));
  CheckValue('SSA: equal values merge to one constant', N, 9);
  Check('SSA: return observes reaching definition', G.UserCount(N) > 0);
  LEdges := 0;
  for I := 1 to G.NodeCount do Inc(LEdges, G.UserCount(I));
  Check('SSA: complete reverse use edges', LEdges = G.EdgeCount);
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'mov eax, 9', 'jmp 0x100A', 'mov eax, 10', 'ret']);
  CheckUnknown('SSA: conflicting constants at join', G.EntryVersion(Cfg.BlockAt($100A), RegEax));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'test ecx, ecx', 'jz 0x100A', 'dec ecx', 'jmp 0x1002', 'ret']);
  B := Cfg.BlockAt($1002);
  CheckValue('SSA: loop header invariant reaches fixed point', G.EntryVersion(B, RegEax), 7);
  CheckUnknown('SSA: loop counter remains unknown', G.EntryVersion(B, RegEcx));
  CheckValue('SSA: invariant reaches loop exit', G.EntryVersion(Cfg.BlockAt($100A), RegEax), 7);
  CloseFlow;
  OpenFlow(['mov eax, 7', 'test ecx, ecx', 'jz 0x100C', 'inc eax', 'dec ecx', 'jmp 0x1002', 'ret']);
  CheckUnknown('SSA: loop-carried change defeats optimistic constant', G.EntryVersion(Cfg.BlockAt($1002), RegEax));
  CloseFlow;
  OpenFlow(['inc eax', 'jmp 0x1000']);
  N := G.EntryVersion(0, RegEax);
  Check('SSA: entry loop has external and backedge inputs', G.InputCount(N) = 2);
  Check('SSA: external input is explicit', G.NodeKind(G.InputVersion(N, 0)) = fkInput);
  CheckUnknown('SSA: entry loop never assumes constant argument', N);
  CloseFlow;
  OpenFlow(['mov eax, 7', 'jmp 0x1006', 'mov eax, 9', 'ret']);
  B := Cfg.BlockAt($1006);
  Check('SSA: unreachable block has no definition', G.BeforeVersion(2, RegEax) = 0);
  CheckValue('SSA: unreachable predecessor ignored', G.EntryVersion(B, RegEax), 7);
  CloseFlow;
  OpenFlow(['mov rax, 0x1122334455667788', 'mov ah, 0xAB', 'mov al, 0xCD', 'mov ax, 0xEF01', 'mov eax, 0xFFFFFFFF', 'ret'], True);
  CheckValue('SSA: high byte modifies only its lane', G.AfterVersion(1, RegEax), $112233445566AB88);
  CheckValue('SSA: low byte modifies only its lane', G.AfterVersion(2, RegEax), $112233445566ABCD);
  CheckValue('SSA: word modifies only its lane', G.AfterVersion(3, RegEax), $112233445566EF01);
  CheckValue('SSA: dword write clears upper half', G.AfterVersion(4, RegEax), $FFFFFFFF);
  Check('SSA: partial update uses its old version', G.InputVersion(G.AfterVersion(1, RegEax), 0) = G.BeforeVersion(1, RegEax));
  CloseFlow;
  OpenFlow(['mov eax, 0x80', 'movsx rcx, al', 'movzx edx, al', 'movsxd rax, eax', 'ret'], True);
  CheckValue('SSA: byte sign extension', G.AfterVersion(1, RegEcx), UInt64($FFFFFFFFFFFFFF80));
  CheckValue('SSA: byte zero extension', G.AfterVersion(2, RegEdx), $80);
  CheckValue('SSA: dword sign extension', G.AfterVersion(3, RegEax), $80);
  CloseFlow;
  OpenFlow(['mov rax, -1', 'add rax, 1', 'dec rax', 'imul rax, 3', 'neg rax', 'not rax', 'ret'], True);
  CheckValue('SSA: qword addition wraps', G.AfterVersion(1, RegEax), 0);
  CheckValue('SSA: qword decrement wraps', G.AfterVersion(2, RegEax), High(UInt64));
  CheckValue('SSA: qword multiplication wraps', G.AfterVersion(3, RegEax), UInt64($FFFFFFFFFFFFFFFD));
  CheckValue('SSA: qword negation wraps', G.AfterVersion(4, RegEax), 3);
  CheckValue('SSA: qword bit complement', G.AfterVersion(5, RegEax), UInt64($FFFFFFFFFFFFFFFC));
  CloseFlow;
  OpenFlow(['mov rax, -1', 'mov rcx, -1', 'mov r8d, 77', 'mul rcx', 'ret'], True);
  CheckValue('multi-result: unsigned qword low half', G.AfterVersion(3, RegEax), 1);
  CheckValue('multi-result: unsigned qword high half', G.AfterVersion(3, RegEdx), High(UInt64) - 1);
  CheckValue('multi-result: unsigned multiply carry', G.AfterVersion(3, FlowCF), 1);
  CheckValue('multi-result: unsigned multiply overflow', G.AfterVersion(3, FlowOF), 1);
  CheckUnknown('multi-result: multiply ZF undefined', G.AfterVersion(3, FlowZF));
  CheckUnknown('multi-result: multiply SF undefined', G.AfterVersion(3, FlowSF));
  CheckUnknown('multi-result: multiply PF undefined', G.AfterVersion(3, FlowPF));
  CheckValue('multi-result: unrelated register preserved', G.AfterVersion(3, 8), 77);
  Check('multi-result: no unverified high-level scalar lowering', not G.AllScalar);
  CloseFlow;
  OpenFlow(['mov eax, 0x123400FF', 'mov ecx, 2', 'mov edx, 19', 'mul cl', 'ret'], True);
  CheckValue('multi-result: AL and AH updated together', G.AfterVersion(3, RegEax), $123401FE);
  CheckValue('multi-result: byte MUL leaves RDX unchanged', G.AfterVersion(3, RegEdx), 19);
  CheckValue('multi-result: byte multiply carry', G.AfterVersion(3, FlowCF), 1);
  CloseFlow;
  OpenFlow(['mov rax, -1', 'mov rcx, 2', 'imul rcx', 'ret'], True);
  CheckValue('multi-result: signed low half', G.AfterVersion(2, RegEax), High(UInt64) - 1);
  CheckValue('multi-result: signed high half', G.AfterVersion(2, RegEdx), High(UInt64));
  CheckValue('multi-result: signed no carry', G.AfterVersion(2, FlowCF), 0);
  CheckValue('multi-result: signed no overflow', G.AfterVersion(2, FlowOF), 0);
  CloseFlow;
  OpenFlow(['mov eax, 0x80000000', 'imul eax, eax, -1', 'ret'], True);
  CheckValue('multi-result: signed dword overflow result', G.AfterVersion(1, RegEax), $80000000);
  CheckValue('multi-result: signed dword overflow flag', G.AfterVersion(1, FlowOF), 1);
  CloseFlow;
  OpenFlow(['mov eax, 0x80', 'test eax, eax', 'stc', 'rcl al, 1', 'ret'], True);
  CheckValue('multi-result: RCL through entry carry', G.AfterVersion(3, RegEax), 1);
  CheckValue('multi-result: RCL carry', G.AfterVersion(3, FlowCF), 1);
  CheckValue('multi-result: RCL overflow', G.AfterVersion(3, FlowOF), 1);
  CheckValue('multi-result: RCL preserves ZF', G.AfterVersion(3, FlowZF), 0);
  Check('multi-result: RCL preserves exact SF/PF versions', (G.BeforeVersion(3, FlowSF) = G.AfterVersion(3, FlowSF)) and (G.BeforeVersion(3, FlowPF) = G.AfterVersion(3, FlowPF)));
  CloseFlow;
  OpenFlow(['mov eax, 0x80', 'test eax, eax', 'stc', 'rcl al, 9', 'ret'], True);
  CheckValue('multi-result: RCL full ring preserves byte', G.AfterVersion(3, RegEax), $80);
  CheckValue('multi-result: RCL full ring preserves carry', G.AfterVersion(3, FlowCF), 1);
  CheckUnknown('multi-result: RCL masked nonzero full ring OF not assumed', G.AfterVersion(3, FlowOF));
  CloseFlow;
  OpenFlow(['mov eax, 0x12340100', 'mov ecx, 1', 'ror ah, cl', 'ret'], True);
  CheckValue('multi-result: ROR high byte only', G.AfterVersion(2, RegEax), $12348000);
  CheckValue('multi-result: ROR high byte CF', G.AfterVersion(2, FlowCF), 1);
  CheckValue('multi-result: ROR high byte OF', G.AfterVersion(2, FlowOF), 1);
  CloseFlow;
  OpenFlow(['mov rax, -1', 'test eax, eax', 'stc', 'rol eax, 32', 'ret'], True);
  CheckValue('multi-result: zero masked dword count clears upper bits', G.AfterVersion(3, RegEax), $FFFFFFFF);
  CheckValue('multi-result: masked zero preserves CF', G.AfterVersion(3, FlowCF), 1);
  CheckValue('multi-result: masked zero preserves OF', G.AfterVersion(3, FlowOF), 0);
  CloseFlow;
  OpenFlow(['mov eax, 0x80', 'rcl al, 1', 'ret'], True);
  CheckUnknown('multi-result: RCL unknown incoming CF does not guess value', G.AfterVersion(1, RegEax));
  CheckValue('multi-result: RCL outgoing CF independent of incoming CF', G.AfterVersion(1, FlowCF), 1);
  CheckUnknown('multi-result: RCL unknown incoming CF does not guess OF', G.AfterVersion(1, FlowOF));
  CloseFlow;
  OpenFlow(['mov eax, 0x80', 'rcr al, 9', 'ret'], True);
  CheckValue('multi-result: RCR full ring independent of unknown CF', G.AfterVersion(1, RegEax), $80);
  CheckUnknown('multi-result: RCR full ring unknown CF remains unknown', G.AfterVersion(1, FlowCF));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'test eax, eax', 'mov edx, 31', 'ror eax, cl', 'ret'], True);
  CheckUnknown('multi-result: variable unknown count result', G.AfterVersion(3, RegEax));
  CheckUnknown('multi-result: variable unknown count CF', G.AfterVersion(3, FlowCF));
  CheckValue('multi-result: variable unknown count preserves ZF', G.AfterVersion(3, FlowZF), 0);
  CheckValue('multi-result: variable unknown count preserves unrelated EDX', G.AfterVersion(3, RegEdx), 31);
  CloseFlow;
  OpenFlow(['mov eax, 0xFFFFFFFF', 'mov ecx, 2', 'mul ecx', 'ret']);
  CheckValue('multi-result: native x86 low dword', G.AfterVersion(2, RegEax), $FFFFFFFE);
  CheckValue('multi-result: native x86 high dword', G.AfterVersion(2, RegEdx), 1);
  CheckValue('multi-result: native x86 carry', G.AfterVersion(2, FlowCF), 1);
  CloseFlow;
  OpenFlow(['mov rax, -1', 'shl rax, 64', 'shr eax, 32', 'sar al, 31', 'shl ax, 17', 'ret'], True);
  CheckValue('SSA: qword masked zero shift preserves value', G.AfterVersion(1, RegEax), High(UInt64));
  CheckValue('SSA: dword masked zero shift clears upper half', G.AfterVersion(2, RegEax), $FFFFFFFF);
  CheckValue('SSA: arithmetic byte overshift sign fills', G.AfterVersion(3, RegEax), $FFFFFFFF);
  CheckValue('SSA: word overshift zeros destination lane', G.AfterVersion(4, RegEax), $FFFF0000);
  CloseFlow;
  OpenFlow(['mov ecx, 17', 'mov edx, 25', 'stc', 'lea eax, [rcx+rdx*4-7]', 'jmp 0x100A', 'ret'], True);
  CheckValue('SSA: scaled LEA without routine provider', G.EntryVersion(Cfg.BlockAt($100A), RegEax), 110);
  CheckValue('SSA: LEA preserves independent carry', G.EntryVersion(Cfg.BlockAt($100A), FlowCF), 1);
  CloseFlow;
  OpenFlow(['mov rcx, 0x100000001', 'mov edx, 3', 'lea rax, [ecx+edx*2+9]', 'jmp 0x1008', 'ret'], True);
  CheckValue('SSA: LEA address width truncation and zero extension', G.EntryVersion(Cfg.BlockAt($1008), RegEax), 16);
  CloseFlow;
  OpenFlow(['mov eax, 0x12340000', 'mov ecx, 0xFFFF', 'lea ax, [ecx+5]', 'jmp 0x1008', 'ret'], False);
  CheckValue('SSA: LEA word destination preserves other lanes', G.EntryVersion(Cfg.BlockAt($1008), RegEax), $12340004);
  CloseFlow;
  OpenFlow(['mov ecx, 17', 'lea rax, [rip+9]', 'jmp 0x1006', 'ret'], True);
  CheckUnknown('SSA: LEA image address not assumed scalar', G.EntryVersion(Cfg.BlockAt($1006), RegEax));
  CloseFlow;
  OpenFlow(['mov ecx, 17', 'lea rax, [rsp+8]', 'jmp 0x1006', 'ret'], True);
  CheckUnknown('SSA: LEA stack address not assumed scalar', G.EntryVersion(Cfg.BlockAt($1006), RegEax));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'call 0x2000', 'jmp 0x1006', 'ret']);
  CheckUnknown('SSA: opaque call clobbers reaching register', G.AfterVersion(1, RegEax));
  CheckUnknown('SSA: clobber propagates to successor', G.EntryVersion(Cfg.BlockAt($1006), RegEax));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'cpuid', 'mov ecx, 9', 'jmp 0x1008', 'ret']);
  CheckUnknown('SSA: unknown implicit writes invalidate register', G.AfterVersion(1, RegEax));
  CheckValue('SSA: known write after barrier establishes fresh value', G.AfterVersion(2, RegEcx), 9);
  CloseFlow;
  OpenFlow(['mov eax, 0x401000', 'jmp 0x1004', 'ret'], False, 250000, False);
  CheckUnknown('SSA: context may give immediate a symbolic interpretation', G.AfterVersion(0, RegEax));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'mov ebx, dword ptr [ecx]', 'mov dword ptr [ecx], eax', 'jmp 0x1008', 'ret']);
  CheckValue('SSA: explicit memory access preserves unrelated register', G.EntryVersion(Cfg.BlockAt($1008), RegEax), 7);
  CheckUnknown('SSA: memory load does not invent a value', G.AfterVersion(1, RegEbx));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'push eax', 'pop ebx', 'jmp 0x1008', 'ret']);
  CheckValue('SSA: stack operations preserve unrelated register', G.EntryVersion(Cfg.BlockAt($1008), RegEax), 7);
  CheckValue('SSA: explicit push definition reaches pop', G.AfterVersion(2, RegEbx), 7);
  CloseFlow;
  OpenFlow(['stc', 'mov eax, 0xFFFFFFFF', 'inc eax', 'jmp 0x1008', 'ret']);
  B := Cfg.BlockAt($1008);
  CheckValue('SSA: independent CF preserved by INC', G.EntryVersion(B, FlowCF), 1);
  CheckValue('SSA: INC computes ZF', G.EntryVersion(B, FlowZF), 1);
  CheckValue('SSA: INC computes SF', G.EntryVersion(B, FlowSF), 0);
  CheckValue('SSA: INC computes OF', G.EntryVersion(B, FlowOF), 0);
  CheckValue('SSA: INC computes PF', G.EntryVersion(B, FlowPF), 1);
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'stc', 'jmp 0x100A', 'clc', 'ret']);
  CheckUnknown('SSA: incompatible flag sources at merge remain unknown', G.EntryVersion(Cfg.BlockAt($100A), FlowCF));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'stc', 'jmp 0x100A', 'stc', 'ret']);
  CheckValue('SSA: matching flag values merge', G.EntryVersion(Cfg.BlockAt($100A), FlowCF), 1);
  CloseFlow;
  OpenFlow(['stc', 'cpuid', 'jmp 0x1006', 'ret']);
  CheckUnknown('SSA: opaque flag clobber', G.EntryVersion(Cfg.BlockAt($1006), FlowCF));
  CloseFlow;
  OpenFlow(['cmp ecx, edx', 'jmp 0x1004', 'ret']);
  N := G.EntryVersion(Cfg.BlockAt($1004), FlowZF);
  Check('SSA: comparison source survives edge', G.NodeKind(G.CanonicalVersion(N)) = fkFlag);
  CloseFlow;
  OpenFlow(['mov eax, 7', 'loop 0x1000', 'jmp 0x1006', 'ret']);
  Check('SSA: unmodeled control transfer disables seeding', not G.CanSeed(Cfg.BlockAt($1006)));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'jmp 0x1004', 'jmp ecx']);
  Check('SSA: indirect control transfer disables seeding', not G.CanSeed(Cfg.BlockAt($1004)));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'test ecx, ecx', 'jz 0x100A', 'dec edx', 'jz 0x100E', 'dec ecx', 'jnz 0x1006', 'ret']);
  CheckValue('SSA: invariant through two-entry cycle', G.EntryVersion(Cfg.BlockAt($100E), RegEax), 7);
  CheckUnknown('SSA: varying counter through two-entry cycle', G.EntryVersion(Cfg.BlockAt($100A), RegEcx));
  CloseFlow;
  SetLength(Insns, 5000);
  ParseInsn($1000, 2, 'mov eax, 9', Insns[0]);
  for I := 1 to High(Insns) - 1 do ParseInsn($1000 + UInt64(I) * 2, 2, 'jmp 0x' + IntToHex($1000 + UInt64(I + 1) * 2, 1), Insns[I]);
  ParseInsn($1000 + UInt64(High(Insns)) * 2, 2, 'ret', Insns[High(Insns)]);
  Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True);
  G := TScalarFlow.Create(Cfg);
  Check('SSA: large graph available within budget', G.Ready and (Cfg.BlockCount = 4999));
  CheckValue('SSA: 4999-block chain has correct reaching constant', G.BeforeVersion(High(Insns), RegEax), 9);
  N := G.NodeCount;
  LEdges := G.EdgeCount;
  G.Free;
  G := TScalarFlow.Create(Cfg);
  Check('SSA: deterministic large graph size and edges', G.Ready and (G.NodeCount = N) and (G.EdgeCount = LEdges));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'jmp 0x1004', 'ret'], False, 1);
  Check('SSA: node budget fallback is atomic', not G.Ready and (G.NodeCount = 0) and (G.EntryVersion(0, RegEax) = 0));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'jmp 0x1004', 'ret'], False, 250000, True, 1);
  Check('SSA: edge budget fallback is atomic', not G.Ready and (G.EdgeCount = 0));
  CloseFlow;
end;

procedure TestTypeEvidence;
var
  G: TScalarFlow;
  Cfg: TCfg;
  Insns: TAsmInsns;
  E: TFlowTypeEvidence;
  K: TFlowTypeCandidate;
  Access: TMemoryAccess;

  procedure OpenFlow(const ALines: array of string; const AIs64: Boolean = True; const ABudget: Integer = 250000);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64);
    G := TScalarFlow.Create(Cfg, True, ABudget);
  end;

  procedure CloseFlow;
  begin
    G.Free;
    Cfg.Free;
  end;

  procedure CheckInput(const AName: string; const AReg: Integer; const AUses: TFlowTypeUses);
  begin
    E := G.InputTypeEvidence(AReg);
    Check(AName, E.Observed = AUses);
  end;

begin
  OpenFlow(['mov rax, rcx', 'mov dl, byte ptr [rax]', 'mov word ptr [rax+2], r8w', 'mov eax, dword ptr [rax+4]', 'ret']);
  Check('types: graph available', G.TypeEvidenceAvailable);
  CheckInput('types: full-width copies carry mixed-width address evidence', RegEcx, [tuAddressBase, tuAccess8, tuAccess16, tuAccess32]);
  E := G.TypeEvidence(G.BeforeVersion(1, RegEax));
  Check('types: direct address use distinguished from inherited evidence', (E.Bits = 64) and (tuAccess8 in E.Direct) and (tuAddressBase in E.Direct));
  E := G.InputTypeEvidence(RegEcx);
  Check('types: entry origin has inherited evidence only', (E.Bits = 64) and (E.Direct = []));
  CheckInput('types: scalar store value not inferred as address', 8, []);
  CloseFlow;
  OpenFlow(['movsx eax, byte ptr [rcx]', 'movzx edx, word ptr [rcx+2]', 'movsxd rax, dword ptr [rcx+4]', 'ret']);
  CheckInput('types: extending loads retain actual memory access widths', RegEcx, [tuAddressBase, tuAccess8, tuAccess16, tuAccess32]);
  CloseFlow;
  OpenFlow(['sub rsp, 0x20', 'mov [rsp+8], rcx', 'mov rax, [rsp+8]', 'mov eax, [rax]', 'add rsp, 0x20', 'ret']);
  CheckInput('types: proven full-width stack spill carries address evidence', RegEcx, [tuAddressBase, tuAccess32]);
  CloseFlow;
  OpenFlow(['sub rsp, 0x20', 'mov [rsp+8], rcx', 'mov byte ptr [rsp+8], 7', 'mov rax, [rsp+8]', 'mov eax, [rax]', 'add rsp, 0x20', 'ret']);
  CheckInput('types: partial stack spill overwrite blocks identity', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov rax, [rcx+rdx*8+16]', 'ret']);
  CheckInput('types: base access width inferred from MOV register', RegEcx, [tuAddressBase, tuAccess64]);
  CheckInput('types: scaled index distinct from address base', RegEdx, [tuAddressIndex]);
  CloseFlow;
  OpenFlow(['mov rax, [rcx+rcx*8]', 'ret']);
  CheckInput('types: mixed address roles retained', RegEcx, [tuAddressBase, tuAddressIndex, tuAccess64]);
  CloseFlow;
  OpenFlow(['test r8d, r8d', 'jz 0x1008', 'mov rax, rcx', 'jmp 0x100A', 'mov rax, rdx', 'mov eax, [rax]', 'ret']);
  CheckInput('types: address requirement reaches first phi alternative', RegEcx, [tuAddressBase, tuAccess32]);
  CheckInput('types: address requirement reaches second phi alternative', RegEdx, [tuAddressBase, tuAccess32]);
  CheckInput('types: branch selector is not pointer evidence', 8, []);
  CloseFlow;
  OpenFlow(['mov eax, [rcx]', 'test r8d, r8d', 'jz 0x100A', 'mov rax, rcx', 'jmp 0x100C', 'mov rax, rdx', 'ret']);
  CheckInput('types: evidence before merge remains on its own input', RegEcx, [tuAddressBase, tuAccess32]);
  CheckInput('types: no sideways propagation between unrelated phi arms', RegEdx, []);
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'test r8d, r8d', 'cmovz rax, rdx', 'mov eax, [rax]', 'ret']);
  CheckInput('types: conditional move true arm address requirement', RegEcx, [tuAddressBase, tuAccess32]);
  CheckInput('types: conditional move false arm address requirement', RegEdx, [tuAddressBase, tuAccess32]);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'mov eax, [rax]', 'ret']);
  CheckInput('types: x64 dword copy does not propagate full pointer to original input', RegEcx, []);
  E := G.TypeEvidence(G.BeforeVersion(1, RegEax));
  Check('types: zero-extended address value retains actual use', (E.Bits = 64) and (tuAddressBase in E.Observed));
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'mov al, 1', 'mov eax, [rax]', 'ret']);
  CheckInput('types: partial overwrite blocks pointer identity', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov eax, [ecx]', 'ret']);
  CheckInput('types: x64 address-size override not treated as full pointer', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov eax, [ecx]', 'ret'], False);
  CheckInput('types: x86 address width inferred independently', RegEcx, [tuAddressBase, tuAccess32]);
  CloseFlow;
  OpenFlow(['lea rax, [rcx+8]', 'ret']);
  CheckInput('types: LEA alone is not dereference evidence', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov eax, dword ptr fs:[rcx]', 'ret']);
  CheckInput('types: segmented addressing not treated as flat pointer', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov eax, dword ptr [rcx+rdx*3]', 'ret']);
  CheckInput('types: malformed address cannot seed type evidence', RegEcx, []);
  CloseFlow;
  OpenFlow(['jmp 0x1004', 'mov eax, [rcx]', 'ret']);
  CheckInput('types: unreachable use ignored', RegEcx, []);
  CloseFlow;
  OpenFlow(['cmp rcx, rdx', 'setl al', 'setb ah', 'ret']);
  CheckInput('types: signed and unsigned full-width comparisons retained', RegEcx, [tuSignedCompare, tuUnsignedCompare]);
  E := G.InputTypeEvidence(RegEcx);
  Check('types: mixed integer interpretation is explicitly flagged', E.MixedIntegerInterpretation);
  CloseFlow;
  OpenFlow(['cmp ecx, edx', 'setl al', 'cmp ecx, edx', 'setb ah', 'ret']);
  CheckInput('types: dword comparison does not imply full-width interpretation', RegEcx, []);
  E := G.InputSliceTypeEvidence(RegEcx, 32, 0);
  Check('types: repeated low dword uses retain mixed interpretation', (E.Bits = 32) and E.MixedIntegerInterpretation and (E.Observed = [tuSignedCompare, tuUnsignedCompare]));
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'movsx edx, ah', 'movzx r8d, al', 'movzx r9w, al', 'ret']);
  E := G.InputSliceTypeEvidence(RegEcx, 8, 8);
  Check('types: signed high-byte evidence isolated', (E.Bits = 8) and (E.Observed = [tuSignedExtend]));
  E := G.InputSliceTypeEvidence(RegEcx, 8, 0);
  Check('types: zero extension applies to low byte only', (E.Observed = [tuUnsignedExtend]) and not E.MixedIntegerInterpretation);
  Check('types: word slice not inferred from byte use', G.InputSliceTypeEvidence(RegEcx, 16, 0).Observed = []);
  CloseFlow;
  OpenFlow(['movzx ax, cl', 'ret']);
  Check('types: word destination zero extension retains source evidence', G.InputSliceTypeEvidence(RegEcx, 8, 0).Observed = [tuUnsignedExtend]);
  CloseFlow;
  OpenFlow(['cmp rcx, rdx', 'stc', 'setbe al', 'ret']);
  CheckInput('types: mixed flag producers cannot seed relational interpretation', RegEcx, []);
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'mov edx, 0', 'mov rax, [rax]', 'ret']);
  CheckInput('types: unknown loaded address never leaks to the load base', RegEdx, []);
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'mov eax, [rax]', 'ret'], True, 1);
  Check('types: exhausted graph budget explicitly unavailable', not G.TypeEvidenceAvailable and (G.InputTypeEvidence(RegEcx).Bits = 0));
  CloseFlow;
  OpenFlow(['jmp rax']);
  Check('types: indirect incomplete flow is unavailable', not G.TypeEvidenceAvailable and (G.InputSliceTypeEvidence(RegEcx, 32, 0).Bits = 0));
  CloseFlow;
  OpenFlow(['mov rax, rcx', 'mov edx, [rax]', 'test r8d, r8d', 'jnz 0x1002', 'ret']);
  CheckInput('types: cyclic phi requirements reach fixed point', RegEcx, [tuAddressBase, tuAccess32]);
  CloseFlow;
  Check('type candidate: signed evidence', ResolveTypeEvidence(32, [tuSignedCompare]).Kind = ftSigned);
  Check('type candidate: unsigned evidence', ResolveTypeEvidence(32, [tuUnsignedExtend]).Kind = ftUnsigned);
  Check('type candidate: mixed integer evidence', ResolveTypeEvidence(32, [tuSignedCompare, tuUnsignedCompare]).Kind = ftMixedInteger);
  Check('type candidate: address view, not pointee type', ResolveTypeEvidence(64, [tuAddressBase, tuAccess8, tuAccess32]).Kind = ftAddress);
  Check('type candidate: address and index ambiguity', ResolveTypeEvidence(64, [tuAddressBase, tuAddressIndex]).Kind = ftAmbiguous);
  Check('type candidate: address and integer ambiguity', ResolveTypeEvidence(64, [tuAddressBase, tuSignedCompare]).Kind = ftAmbiguous);
  Check('type candidate: index only', ResolveTypeEvidence(64, [tuAddressIndex]).Kind = ftIndex);
  Check('type candidate: access width alone is not a type', ResolveTypeEvidence(64, [tuAccess8]).Kind = ftUnknown);
  Check('type candidate: invalid bit width', ResolveTypeEvidence(1, [tuSignedCompare]).Bits = 0);
  OpenFlow(['cmp rcx, r9', 'setl al', 'cmp rdx, r9', 'setl al', 'test r8d, r8d', 'jz 0x1010', 'mov rax, rcx', 'jmp 0x1012', 'mov rax, rdx', 'ret']);
  E := G.TypeEvidence(G.BeforeVersion(9, RegEax));
  Check('type candidate: merge has no backward use requirement', E.Observed = []);
  K := G.TypeCandidate(G.BeforeVersion(9, RegEax));
  Check('type candidate: forward phi common signed observation', (K.Bits = 64) and (K.Kind = ftSigned));
  K := G.ReturnRegisterCandidate;
  Check('type candidate: return register carries common signed evidence', (K.Bits = 64) and (K.Kind = ftSigned));
  CloseFlow;
  OpenFlow(['cmp rcx, r9', 'setl al', 'cmp rdx, r9', 'setb al', 'test r8d, r8d', 'jz 0x1010', 'mov rax, rcx', 'jmp 0x1012', 'mov rax, rdx', 'ret']);
  K := G.TypeCandidate(G.BeforeVersion(9, RegEax));
  Check('type candidate: disagreeing alternatives do not select a type', (K.Bits = 64) and (K.Kind = ftUnknown));
  CloseFlow;
  OpenFlow(['cmp rcx, r9', 'setl al', 'test r8d, r8d', 'jz 0x100C', 'mov rax, rcx', 'jmp 0x100E', 'mov rax, 1', 'ret']);
  K := G.TypeCandidate(G.BeforeVersion(7, RegEax));
  Check('type candidate: constant alternative does not acquire signed type', K.Kind = ftUnknown);
  CloseFlow;
  OpenFlow(['cmp ecx, edx', 'setl al', 'mov eax, ecx', 'ret']);
  K := G.ReturnRegisterCandidate;
  Check('type candidate: narrow input evidence not widened to return register', (K.Bits = 64) and (K.Kind = ftUnknown));
  CloseFlow;
  OpenFlow(['mov al, 1', 'ret']);
  Check('type candidate: partial return register not declared', G.ReturnRegisterCandidate.Bits = 0);
  CloseFlow;
  OpenFlow(['ret']);
  Check('type candidate: no return declaration from untouched register', G.ReturnRegisterCandidate.Bits = 0);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'ret']);
  Check('ABI: EAX write proves zero upper RAX bits', G.ReturnRegisterZeroUpper32);
  Check('ABI: first argument slot', G.Win64EntrySlotMask = 1);
  CloseFlow;
  OpenFlow(['mov eax, r9d', 'ret']);
  Check('ABI: fourth argument slot not compacted', G.Win64EntrySlotMask = 8);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'add eax, r8d', 'ret']);
  Check('ABI: sparse first and third slots', G.Win64EntrySlotMask = 5);
  CloseFlow;
  OpenFlow(['mov ecx, 1', 'mov eax, ecx', 'ret']);
  Check('ABI: overwritten entry register is not live in', G.Win64EntrySlotMask = 0);
  CloseFlow;
  OpenFlow(['mov eax, dword ptr [rcx]', 'ret']);
  Check('ABI: opaque 32-bit load still clears upper register', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['movzx rax, cl', 'ret']);
  Check('ABI: narrow zero-extended source proves upper bits', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'mov r10, rax', 'mov rax, r10', 'ret']);
  Check('ABI: upper zero proof follows full-width copies', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'mov ah, dl', 'ret']);
  Check('ABI: high-byte write preserves previously cleared upper bits', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'test r8d, r8d', 'cmovnz eax, edx', 'ret']);
  Check('ABI: 32-bit conditional destination clears upper bits', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['test r8d, r8d', 'jz 0x1008', 'mov eax, ecx', 'jmp 0x100A', 'mov eax, edx', 'ret']);
  Check('ABI: all phi arms prove upper bits zero', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['test r8d, r8d', 'jz 0x1008', 'mov eax, ecx', 'jmp 0x100A', 'mov rax, rdx', 'ret']);
  Check('ABI: mixed-width phi not narrowed', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['test r8d, r8d', 'jz 0x1008', 'mov eax, ecx', 'ret', 'mov eax, edx', 'ret']);
  Check('ABI: all separate return sites prove upper bits', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['test r8d, r8d', 'jz 0x1008', 'mov eax, ecx', 'ret', 'mov rax, rdx', 'ret']);
  Check('ABI: separate wide return prevents narrowing', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['movsxd rax, ecx', 'ret']);
  Check('ABI: sign extension is not zero extension', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov al, cl', 'ret']);
  Check('ABI: partial register alone does not clear upper bits', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['ret']);
  Check('ABI: untouched return is unproven', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'call 0x2000', 'ret']);
  Check('ABI: unresolved call invalidates upper bits proof', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'test edx, edx', 'jz 0x2000', 'ret']);
  Check('ABI: outside path prevents return proof', not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'test edx, edx', 'jnz 0x1002', 'ret']);
  Check('ABI: loop-carried copy preserves proven upper zero bits', G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'ret'], False);
  Check('ABI: Win64 evidence not applied to x86', (G.Win64EntrySlotMask = 0) and not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  OpenFlow(['mov eax, ecx', 'ret'], True, 1);
  Check('ABI: exhausted graph budget does not produce evidence', (G.Win64EntrySlotMask = 0) and not G.ReturnRegisterZeroUpper32);
  CloseFlow;
  Access := Default(TMemoryAccess);
  Access.Region := mrStackIncoming; Access.Offset := 40; Access.Bits := 64; Access.Evidence := [meRead];
  Check('ABI: fifth argument position at entry RSP+40', TStackMemoryLayout.Win64StackSlot(Access) = 5);
  Access.Offset := 48; Access.Bits := 32;
  Check('ABI: sixth argument position at entry RSP+48', TStackMemoryLayout.Win64StackSlot(Access) = 6);
  Access.Offset := 44;
  Check('ABI: in-slot partial access retained', TStackMemoryLayout.Win64StackSlot(Access) = 5);
  Access.Offset := 46;
  Check('ABI: crossing access not assigned a single slot', TStackMemoryLayout.Win64StackSlot(Access) = 0);
  Access.Offset := 32;
  Check('ABI: shadow space not counted as stack arguments', TStackMemoryLayout.Win64StackSlot(Access) = 0);
  Access.Offset := 0;
  Check('ABI: return address not counted as stack argument', TStackMemoryLayout.Win64StackSlot(Access) = 0);
  Access.Offset := 40; Access.Region := mrStackLocal;
  Check('ABI: non-incoming region rejected', TStackMemoryLayout.Win64StackSlot(Access) = 0);
  Access.Region := mrStackIncoming; Access.Evidence := [];
  Check('ABI: address without memory access rejected', TStackMemoryLayout.Win64StackSlot(Access) = 0);

end;

procedure TestTypedReturn;
var L: TLifter; S: TStructurer; Insns: TAsmInsns; T: string;
  procedure Run(const ALines: array of string; const AIs64: Boolean = True; const ATyped: Boolean = True);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, AIs64, nil);
    try
      L.Run;
      S := TStructurer.Create(L);
      try T := PrintRoutine(L, S.Build, DefaultPrintOptions, ATyped); finally S.Free; end;
    finally L.Free; end;
  end;
begin
  Run(['mov eax, ecx', 'ret']);
  Check('typed return: narrow storage with explicit cast', Has(T, '): Cardinal;') and Has(T, 'Result := Cardinal(p1);'), T);
  Check('typed return: source type qualification', Has(T, 'original source type unknown'), T);
  Run(['mov eax, ecx', 'ret'], True, False);
  Check('typed return: legacy signature unchanged', Has(T, '): Int64;') and not Has(T, 'Return storage:'), T);
  Run(['mov eax, 0xFFFFFFFF', 'ret']);
  Check('typed return: unsigned maximum', Has(T, ': Cardinal;') and Has(T, 'Result := Cardinal($FFFFFFFF);'), T);
  Run(['test edx, edx', 'jz 0x1008', 'mov eax, ecx', 'ret', 'mov eax, edx', 'ret']);
  Check('typed return: both explicit exit sites', Has(T, '): Cardinal;') and Has(T, 'Result := Cardinal(p1);') and Has(T, 'Result := Cardinal(p2);'), T);
  Run(['test edx, edx', 'jz 0x1008', 'mov eax, ecx', 'jmp 0x100A', 'mov eax, edx', 'ret']);
  Check('typed return: merged SSA value', Has(T, '): Cardinal;') and Has(T, 'Result := Cardinal(eax);'), T);
  Run(['test edx, edx', 'jz 0x1008', 'mov eax, ecx', 'ret', 'mov rax, rdx', 'ret']);
  Check('typed return: mixed return width not narrowed', Has(T, '): Int64;') and not Has(T, 'Return storage:'), T);
  Run(['mov rax, rcx', 'ret']);
  Check('typed return: wide value not narrowed', Has(T, '): Int64;'), T);
  Run(['movsxd rax, ecx', 'ret']);
  Check('typed return: sign extension not narrowed', Has(T, '): Int64;'), T);
  Run(['mov al, cl', 'ret']);
  Check('typed return: partial input not narrowed', not Has(T, 'Return storage:'), T);
  Run(['mov eax, dword ptr [rcx]', 'ret']);
  Check('typed return: non-scalar body not narrowed', not Has(T, 'Return storage:'), T);
  Run(['mov eax, ecx', 'call 0x2000', 'ret']);
  Check('typed return: unknown call not narrowed', not Has(T, 'Return storage:'), T);
  Run(['mov eax, ecx', 'test edx, edx', 'jz 0x2000', 'ret']);
  Check('typed return: outside path not narrowed', not Has(T, 'Return storage:'), T);
  Run(['mov eax, ecx', 'ret'], False);
  Check('typed return: x86 excluded', not Has(T, 'Return storage:'), T);
  Run(['mov eax, ecx', 'ret']);
  Check('typed parameter: low dword input declaration', Has(T, '(p1: Cardinal): Cardinal;'), T);
  Run(['mov eax, ecx', 'add eax, edx', 'ret']);
  Check('typed parameter: adjacent narrow inputs grouped', Has(T, '(p1, p2: Cardinal): Cardinal;'), T);
  Run(['mov eax, ecx', 'add rax, rdx', 'ret']);
  Check('typed parameter: mixed width declaration', Has(T, '(p1: Cardinal; p2: Int64): Int64;'), T);
  Run(['mov rax, rcx', 'add eax, edx', 'ret']);
  Check('typed parameter: narrow use through full register copy', Has(T, '(p1, p2: Cardinal): Cardinal;'), T);
  Run(['mov eax, r8d', 'ret']);
  Check('typed parameter: sparse ABI position kept', Has(T, '(p3: Cardinal): Cardinal;') and not Has(T, 'p1:'), T);
  Run(['mov eax, r9d', 'ret']);
  Check('typed parameter: fourth register position kept', Has(T, '(p4: Cardinal): Cardinal;'), T);
  Run(['movsxd rax, ecx', 'ret']);
  Check('typed parameter: sign extension has narrow input and wide output', Has(T, '(p1: Cardinal): Int64;'), T);
  Run(['mov rax, rcx', 'shr rax, 32', 'ret']);
  Check('typed parameter: high-bit read not narrowed', Has(T, '(p1: Int64): Int64;') and not Has(T, 'Parameter storage:'), T);
  Run(['mov eax, ecx', 'cmp rcx, rdx', 'jz 0x1008', 'ret', 'mov eax, edx', 'ret']);
  Check('typed parameter: full-width comparison prevents narrowing', Has(T, '(p1, p2: Int64): Cardinal;'), T);
  Run(['cmp ecx, edx', 'jl 0x1008', 'mov eax, 1', 'ret', 'mov eax, 2', 'ret']);
  Check('typed parameter: signed dword comparison', Has(T, '(p1, p2: Cardinal): Cardinal;'), T);
  Check('typed expression: signed dword cast retains signed comparison', Has(T, 'Integer(p1) >= Integer(p2)') and not Has(T, 'Integer(Cardinal('), T);
  Run(['cmp cl, dl', 'jl 0x1008', 'mov eax, 1', 'ret', 'mov eax, 2', 'ret']);
  Check('typed expression: signed byte comparison', Has(T, 'ShortInt(p1) >= ShortInt(p2)') and not Has(T, 'ShortInt(Byte('), T);
  Run(['cmp ecx, edx', 'jb 0x1008', 'mov eax, 1', 'ret', 'mov eax, 2', 'ret']);
  Check('typed expression: unsigned dword comparison', Has(T, 'Cardinal(p1) >= Cardinal(p2)') and not Has(T, 'Cardinal(Cardinal('), T);
  Run(['cmp ecx, edx', 'jl 0x1008', 'mov eax, 1', 'ret', 'mov eax, 2', 'ret'], True, False);
  Check('typed expression: legacy cast text preserved', Has(T, 'Integer(Cardinal(p1))') and not Has(T, 'Parameter storage:'), T);
  Run(['mov eax, ecx', 'test edx, edx', 'jz 0x100C', 'add al, 3', 'dec edx', 'jnz 0x1006', 'ret']);
  Check('typed return: partial-register loop induction preserves zero upper bits', Has(T, '): Cardinal;') and Has(T, 'repeat'), T);
  Run(['mov rax, rcx', 'test edx, edx', 'jz 0x100C', 'add al, 3', 'dec edx', 'jnz 0x1006', 'ret']);
  Check('typed return: wide initial loop value prevents narrowing', Has(T, '): Int64;') and not Has(T, 'Return storage:'), T);
  Run(['mov eax, ecx', 'test edx, edx', 'jz 0x100C', 'add rax, 3', 'dec edx', 'jnz 0x1006', 'ret']);
  Check('typed return: wide loop update prevents narrowing', Has(T, '): Int64;') and not Has(T, 'Return storage:'), T);
  Run(['mov eax, dword ptr [rcx]', 'ret']);
  Check('typed parameter: memory base not narrowed', Has(T, '(p1: Pointer)') and not Has(T, 'Parameter storage:'), T);
  Run(['mov eax, ecx', 'call 0x2000', 'ret']);
  Check('typed parameter: unknown call prevents narrowing', not Has(T, 'Parameter storage:'), T);
  Run(['mov eax, 0', 'inc eax', 'cmp eax, 9', 'jb 0x1002', 'ret']);
  Check('counted loop: ascending for and final counter', Has(T, 'for eax := 0 to 8 do') and Has(T, 'eax := 9;'), T);
  Run(['mov eax, 9', 'dec eax', 'cmp eax, 2', 'ja 0x1002', 'ret']);
  Check('counted loop: descending for and final counter', Has(T, 'for eax := 9 downto 3 do') and Has(T, 'eax := 2;'), T);
  Run(['mov eax, 0', 'add eax, 2', 'cmp eax, 9', 'jb 0x1002', 'ret']);
  Check('counted loop: nonunit step stays repeat', Has(T, 'repeat') and not Has(T, 'for eax :='), T);
  Run(['mov eax, ecx', 'inc eax', 'cmp eax, 9', 'jb 0x1002', 'ret']);
  Check('counted loop: symbolic start stays repeat', Has(T, 'repeat') and not Has(T, 'for eax :='), T);
  Run(['mov eax, 0', 'inc eax', 'cmp eax, 9', 'jb 0x1002', 'ret'], True, False);
  Check('counted loop: default output stays repeat', Has(T, 'repeat') and not Has(T, 'for eax :='), T);
  Run(['mov eax, 0', 'mov edx, 0', 'add edx, eax', 'inc eax', 'cmp eax, 9', 'jb 0x1004', 'mov eax, edx', 'ret']);
  Check('counted loop: preserves accumulator body', Has(T, 'for eax := 0 to 8 do') and Has(T, 'edx := edx + eax;'), T);
  Run(['mov eax, 0', 'mov edx, 0', 'cmp eax, 9', 'jae 0x100E', 'add edx, eax', 'inc eax', 'jmp 0x1004', 'mov eax, edx', 'ret']);
  Check('pretest lowering: ascending for preserves accumulator', Has(T, 'for eax := 0 to 8 do') and Has(T, 'edx := edx + eax;') and Has(T, 'eax := 9;'), T);
  Run(['mov eax, 9', 'cmp eax, 2', 'jbe 0x100A', 'dec eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: descending for', Has(T, 'for eax := 9 downto 3 do') and Has(T, 'eax := 2;'), T);
  Run(['mov eax, 9', 'cmp eax, 9', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: zero iterations', not Has(T, 'while ') and not Has(T, 'for eax :=') and Has(T, 'eax := 9;'), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: symbolic pure counter', not Has(T, 'while ') and Has(T, 'eax := Integer('), T);
  Run(['mov rax, 0', 'cmp rax, rcx', 'je 0x100A', 'inc rax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: symbolic qword counter', not Has(T, 'while ') and Has(T, 'rax := Int64('), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], True, False);
  Check('pretest lowering: default output unchanged', Has(T, 'while '), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jge 0x100A', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: signed symbolic fallback', Has(T, 'while '), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100A', 'add eax, 2', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: symbolic nonunit fallback', Has(T, 'while '), T);
  Run(['mov eax, 0', 'mov edx, 0', 'cmp eax, ecx', 'jae 0x100E', 'add edx, eax', 'inc eax', 'jmp 0x1004', 'mov eax, edx', 'ret']);
  Check('pretest lowering: symbolic accumulator retained', Has(T, 'while ') and Has(T, 'edx := edx + eax;'), T);
  Run(['mov eax, 0', 'cmp eax, 9', 'jae 0x100A', 'add eax, 2', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: constant nonunit fallback', Has(T, 'while '), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100C', 'inc ecx', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: changed bound fallback', Has(T, 'while '), T);
  Run(['mov rax, 0x100000000', 'cmp eax, ecx', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: wide initial counter fallback', Has(T, 'while '), T);
  Run(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100C', 'mov dword ptr [rdx], eax', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('pretest lowering: memory side effect retained', Has(T, 'while ') and Has(T, '^ :='), T);
end;

procedure TestLoopInduction;
var
  G: TScalarFlow;
  C: TCfg;
  Insns: TAsmInsns;
  Info: TFlowInduction;
  Found: Boolean;

  procedure Run(const ALines: array of string; const AName: string; const AReg, AHeader: Integer;
    const AIs64, AFound, AKnown: Boolean; const AStep, ACount: UInt64; const ADescending: Boolean = False);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    C := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64);
    try
      G := TScalarFlow.Create(C);
      try
        Found := G.LoopInduction(C.BlockAt($1000 + UInt64(AHeader) * 2), AReg, Info);
        Check(AName, (Found = AFound) and (not AFound or ((Info.Step = AStep) and (Info.Descending = ADescending) and
          (Info.TripCountKnown = AKnown) and (not AKnown or (Info.TripCount = ACount)))));
      finally
        G.Free;
      end;
    finally
      C.Free;
    end;
  end;

  procedure Evidence(const ALines: array of string; const AName: string; const APreTest, AInvariant, ACountIsBound: Boolean;
    const AFinalKnown: Boolean = False; const AFinal: UInt64 = 0);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    C := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, True);
    try
      G := TScalarFlow.Create(C);
      try
        Found := G.LoopInduction(C.BlockAt($1002), RegEax, Info);
        Check(AName, Found and (Info.PreTest = APreTest) and (Info.BoundInvariant = AInvariant) and
          ((Info.BoundNode > 0) = AInvariant) and (Info.TripCountIsBound = ACountIsBound) and
          (Info.TripCountKnown = AFinalKnown) and (not AFinalKnown or (Info.FinalValue = AFinal)));
      finally
        G.Free;
      end;
    finally
      C.Free;
    end;
  end;

begin
  Run(['mov eax, 0', 'add eax, 2', 'cmp eax, 9', 'jb 0x1002', 'ret'], 'loop: unsigned rounded trip count', RegEax, 1, True, True, True, 2, 5);
  Run(['mov eax, 2', 'add eax, 2', 'cmp eax, 8', 'jbe 0x1002', 'ret'], 'loop: inclusive upper bound', RegEax, 1, False, True, True, 2, 4);
  Run(['mov eax, 10', 'sub eax, 3', 'cmp eax, 2', 'ja 0x1002', 'ret'], 'loop: descending unsigned', RegEax, 1, True, True, True, 3, 3, True);
  Run(['mov eax, 0xFFFFFFFB', 'inc eax', 'cmp eax, 3', 'jl 0x1002', 'ret'], 'loop: signed crosses zero', RegEax, 1, True, True, True, 1, 8);
  Run(['mov rax, 3', 'dec rax', 'cmp rax, -2', 'jge 0x1002', 'ret'], 'loop: signed descending 64', RegEax, 1, True, True, True, 1, 6, True);
  Run(['mov eax, 8', 'inc eax', 'cmp eax, 3', 'jb 0x1002', 'ret'], 'loop: posttest at least once', RegEax, 1, True, True, True, 1, 1);
  Run(['mov eax, 2', 'add eax, 3', 'cmp eax, 11', 'jne 0x1002', 'ret'], 'loop: exact equality termination', RegEax, 1, True, True, True, 3, 3);
  Run(['mov eax, 2', 'add eax, 3', 'cmp eax, 10', 'jne 0x1002', 'ret'], 'loop: nondivisible equality unknown', RegEax, 1, True, True, False, 3, 0);
  Run(['mov eax, 0xFFFFFFFE', 'add eax, 2', 'cmp eax, 10', 'jb 0x1002', 'ret'], 'loop: unsigned wrap unknown', RegEax, 1, True, True, False, 2, 0);
  Run(['mov eax, 0x7FFFFFFE', 'add eax, 2', 'cmp eax, 10', 'jl 0x1002', 'ret'], 'loop: signed overflow unknown', RegEax, 1, True, True, False, 2, 0);
  Run(['mov eax, 0', 'inc eax', 'cmp eax, 0xFFFFFFFF', 'jbe 0x1002', 'ret'], 'loop: maximal inclusive bound unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, ecx', 'inc eax', 'cmp eax, 10', 'jb 0x1002', 'ret'], 'loop: symbolic start recurrence only', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'inc eax', 'cmp edx, 10', 'jb 0x1002', 'ret'], 'loop: unrelated comparison unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'inc eax', 'cmp eax, 10', 'test edx, edx', 'jne 0x1002', 'ret'], 'loop: stale comparison unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'add eax, 0', 'cmp eax, 10', 'jb 0x1002', 'ret'], 'loop: zero step rejected', RegEax, 1, True, False, False, 0, 0);
  Run(['mov eax, 0', 'inc ax', 'cmp eax, 10', 'jb 0x1002', 'ret'], 'loop: partial update rejected', RegEax, 1, True, False, False, 0, 0);
  Run(['mov eax, 0', 'inc eax', 'jmp 0x1008', 'nop', 'cmp eax, 3', 'jb 0x1002', 'ret'], 'loop: straight multi-block recurrence', RegEax, 1, True, True, True, 1, 3);
  Run(['mov eax, 0', 'jmp 0x1006', 'ret', 'inc eax', 'cmp eax, 1', 'je 0x1006', 'ret'], 'loop: equality repeats once then exits', RegEax, 3, True, True, True, 1, 2);
  Run(['mov rax, 0', 'inc rax', 'cmp rax, -1', 'jbe 0x1002', 'ret'], 'loop: 64-bit inclusive maximum unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'cmp eax, 9', 'jae 0x100C', 'add eax, 2', 'jmp 0x1002', 'nop', 'ret'], 'pretest: increasing fallthrough', RegEax, 1, True, True, True, 2, 5);
  Run(['mov eax, 9', 'cmp eax, 9', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: zero iterations', RegEax, 1, True, True, True, 1, 0);
  Run(['mov eax, 10', 'cmp eax, 2', 'ja 0x1008', 'ret', 'sub eax, 3', 'jmp 0x1002'], 'pretest: taken descending', RegEax, 1, True, True, True, 3, 3, True);
  Run(['mov eax, 0xFFFFFFFB', 'cmp eax, 3', 'jge 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: signed crosses zero', RegEax, 1, True, True, True, 1, 8);
  Run(['mov rax, 3', 'cmp rax, -2', 'jl 0x100A', 'dec rax', 'jmp 0x1002', 'ret'], 'pretest: signed inclusive descending', RegEax, 1, True, True, True, 1, 6, True);
  Run(['mov eax, 2', 'cmp eax, 8', 'je 0x100A', 'add eax, 3', 'jmp 0x1002', 'ret'], 'pretest: exact equality termination', RegEax, 1, True, True, True, 3, 2);
  Run(['mov eax, 2', 'cmp eax, 9', 'je 0x100A', 'add eax, 3', 'jmp 0x1002', 'ret'], 'pretest: nondivisible equality unknown', RegEax, 1, True, True, False, 3, 0);
  Run(['mov eax, 0xFFFFFFFF', 'cmp eax, 0xFFFFFFFF', 'ja 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: inclusive maximum overflow unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'cmp eax, 3', 'jae 0x100C', 'inc eax', 'jmp 0x100A', 'jmp 0x1002', 'ret'], 'pretest: multi-block recurrence', RegEax, 1, True, True, True, 1, 3);
  Run(['mov eax, 0', 'cmp edx, 3', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: unrelated compare unknown', RegEax, 1, True, True, False, 1, 0);
  Run(['mov eax, 0', 'cmp eax, 3', 'jae 0x100A', 'inc ax', 'jmp 0x1002', 'ret'], 'pretest: partial update rejected', RegEax, 1, True, False, False, 0, 0);
  Run(['mov eax, 0', 'mov edx, 7', 'cmp eax, edx', 'jae 0x100C', 'inc eax', 'jmp 0x1004', 'ret'], 'pretest: constant register bound', RegEax, 2, True, True, True, 1, 7);

  Evidence(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: symbolic unsigned count equals bound', True, True, True);
  Evidence(['mov rax, 0', 'cmp rax, rcx', 'je 0x100A', 'inc rax', 'jmp 0x1002', 'ret'], 'pretest: symbolic equality target count', True, True, True);
  Evidence(['mov eax, 0', 'cmp eax, ecx', 'jge 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: signed symbolic count not assumed', True, True, False);
  Evidence(['mov eax, 0', 'cmp eax, ecx', 'ja 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: inclusive symbolic count not assumed', True, True, False);
  Evidence(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100A', 'add eax, 2', 'jmp 0x1002', 'ret'], 'pretest: nonunit symbolic count not assumed', True, True, False);
  Evidence(['mov eax, 0', 'cmp eax, ecx', 'jae 0x100C', 'inc ecx', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: changing bound rejected', True, False, False);
  Evidence(['mov eax, 0', 'inc eax', 'cmp eax, ecx', 'jb 0x1002', 'ret'], 'posttest: symbolic invariant bound', False, True, False);
  Evidence(['mov eax, 9', 'cmp eax, 9', 'jae 0x100A', 'inc eax', 'jmp 0x1002', 'ret'], 'pretest: zero iteration final value', True, True, False, True, 9);
  Evidence(['mov eax, 0', 'cmp eax, 9', 'jae 0x100A', 'add eax, 2', 'jmp 0x1002', 'ret'], 'pretest: rounded final value', True, True, False, True, 10);

end;

procedure TestFlowLayout;
var
  Insns: TAsmInsns;
  Cfg: TCfg;
  G: TScalarFlow;
  V: UInt64;

  procedure CheckLayout(const AName: string; const AAddresses: array of UInt64; const ASizes: array of Integer; const ALines: array of string; const AStart, AEnd: UInt64; const AExpected: Boolean);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn(AAddresses[I], ASizes[I], ALines[I], Insns[I]);
    Cfg := TCfg.Create(Insns, AStart, AEnd, True);
    G := TScalarFlow.Create(Cfg);
    try
      Check('integration layout: ' + AName, G.Ready = AExpected);
      if AExpected then Check('integration layout value: ' + AName, (G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) = fvConstant) and (V = 7));
    finally
      G.Free;
      Cfg.Free;
    end;
  end;

begin
  CheckLayout('continuous', [$1000, $1002], [2, 1], ['mov eax, 7', 'ret'], $1000, $1003, True);
  CheckLayout('gap inside block', [$1000, $1004], [2, 1], ['mov eax, 7', 'ret'], $1000, $1005, False);
  CheckLayout('overlapping instructions', [$1000, $1001], [2, 1], ['mov eax, 7', 'ret'], $1000, $1002, False);
  CheckLayout('missing entry', [$1002, $1004], [2, 1], ['mov eax, 7', 'ret'], $1000, $1005, False);
  CheckLayout('invalid instruction length', [$1000, $1010], [16, 1], ['mov eax, 7', 'ret'], $1000, $1011, False);
  CheckLayout('instruction exceeds bound', [$1000, $1002], [2, 2], ['mov eax, 7', 'ret'], $1000, $1003, False);
  CheckLayout('explicit jump over gap', [$1000, $1002, $1008], [2, 2, 1], ['mov eax, 7', 'jmp 0x1008', 'ret'], $1000, $1009, True);
  CheckLayout('conditional fallthrough gap', [$1000, $1002, $1006, $1008], [2, 2, 2, 1], ['mov eax, 7', 'jz 0x1008', 'nop', 'ret'], $1000, $1009, False);
  CheckLayout('unreachable gap allowed', [$1000, $1002, $1004, $1008], [2, 2, 1, 1], ['mov eax, 7', 'jmp 0x1008', 'nop', 'ret'], $1000, $1009, True);
end;

procedure TestGlobalPropagation;
var
  L: TLifter;
  S: TStructurer;
  T: string;
  B: Integer;
  E: TExpr;

  procedure CheckReturn(const AName: string; const AValue: Int64; const AKnown: Boolean);
  begin
    B := L.Cfg.BlockCount - 1;
    E := L.Blocks[B].ReturnValue;
    if AKnown then Check(AName, IsConst(E) and (E.Value = AValue), T)
    else Check(AName, (E <> nil) and not IsConst(E), T);
    S.Free;
    L.Free;
  end;

begin
  T := Lift(['mov eax, 7', 'jmp 0x1004', 'ret'], L, S);
  CheckReturn('global: constant across unconditional edge', 7, True);
  T := Lift(['test ecx, ecx', 'jz 0x1008', 'mov eax, 9', 'jmp 0x100A', 'mov eax, 9', 'ret'], L, S);
  CheckReturn('global: equal constants at diamond merge', 9, True);
  T := Lift(['test ecx, ecx', 'jz 0x1008', 'mov eax, 9', 'jmp 0x100A', 'mov eax, 10', 'ret'], L, S);
  CheckReturn('global: conflicting diamond values are not constant', 0, False);
  T := Lift(['mov eax, 7', 'test ecx, ecx', 'jz 0x100A', 'dec ecx', 'jmp 0x1002', 'ret'], L, S);
  CheckReturn('global: loop invariant register value', 7, True);
  T := Lift(['mov eax, 7', 'test ecx, ecx', 'jz 0x100C', 'inc eax', 'dec ecx', 'jmp 0x1002', 'ret'], L, S);
  CheckReturn('global: loop-carried register is not constant', 0, False);
  T := Lift(['mov eax, 7', 'jmp 0x1006', 'mov eax, 9', 'ret'], L, S);
  CheckReturn('global: unreachable predecessor does not pollute merge', 7, True);
  T := Lift(['mov eax, 7', 'call 0x2000', 'jmp 0x1006', 'mov eax, eax', 'ret'], L, S);
  CheckReturn('global: call clobber prevents stale constant', 0, False);
  T := Lift(['mov eax, 7', 'cpuid', 'jmp 0x1006', 'mov eax, eax', 'ret'], L, S);
  CheckReturn('global: implicit opaque clobber prevents stale constant', 0, False);
  T := Lift(['mov eax, 0x1234', 'jmp 0x1004', 'mov ah, 0x56', 'ret'], L, S);
  CheckReturn('global: high byte update preserves reaching low byte', $5634, True);
  T := Lift(['mov ecx, 17', 'mov edx, 25', 'lea eax, [ecx+edx*4-7]', 'jmp 0x1008', 'ret'], L, S);
  CheckReturn('global: LEA arithmetic across block', 110, True);
  T := Lift(['mov eax, 0x1234', 'jmp 0x1004', 'add eax, 2', 'ret'], L, S);
  CheckReturn('global: reaching constant feeds register arithmetic', $1236, True);
end;

procedure TestStackMemoryValues;
var
  G: TScalarFlow;
  Cfg: TCfg;
  Insns: TAsmInsns;
  V: UInt64;

  procedure CaseOf(const AName: string; const ALines: array of string; const AValue: UInt64; const AKnown: Boolean; const AIs64: Boolean = True);
  var I: Integer; K: TFlowValue;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64);
    G := TScalarFlow.Create(Cfg);
    try
      K := G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V);
      if AKnown then Check('memory: ' + AName, (K = fvConstant) and (V = AValue), IntToHex(V, 16))
      else Check('memory: ' + AName, K <> fvConstant, IntToHex(V, 16));
    finally
      G.Free;
      Cfg.Free;
    end;
  end;

begin
  CaseOf('direct dword round trip', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('x86 frame round trip', ['push ebp', 'mov ebp, esp', 'sub esp, 16', 'mov dword ptr [ebp-4], 9', 'mov eax, dword ptr [esp+12]', 'leave', 'ret'], 9, True, False);
  CaseOf('overlap replaces exactly one byte', ['sub rsp, 32', 'mov dword ptr [rsp+4], 0x11223344', 'mov byte ptr [rsp+5], 0xAB', 'mov eax, dword ptr [rsp+4]', 'add rsp, 32', 'ret'], $1122AB44, True);
  CaseOf('uncovered byte stays unknown', ['sub rsp, 32', 'mov word ptr [rsp], 0xABCD', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('little endian byte extraction', ['sub rsp, 32', 'mov dword ptr [rsp], 0x11223344', 'movzx eax, byte ptr [rsp+2]', 'add rsp, 32', 'ret'], $22, True);
  CaseOf('signed byte extension', ['sub rsp, 32', 'mov byte ptr [rsp], 0x80', 'movsx rax, byte ptr [rsp]', 'add rsp, 32', 'ret'], UInt64($FFFFFFFFFFFFFF80), True);
  CaseOf('signed dword extension', ['sub rsp, 32', 'mov dword ptr [rsp], 0x80000000', 'movsxd rax, dword ptr [rsp]', 'add rsp, 32', 'ret'], UInt64($FFFFFFFF80000000), True);
  CaseOf('qword register store', ['sub rsp, 32', 'mov rdx, 0x1122334455667788', 'mov qword ptr [rsp], rdx', 'mov rax, qword ptr [rsp]', 'add rsp, 32', 'ret'], UInt64($1122334455667788), True);
  CaseOf('qword negative immediate store', ['sub rsp, 32', 'mov qword ptr [rsp], -1', 'mov rax, qword ptr [rsp]', 'add rsp, 32', 'ret'], High(UInt64), True);
  CaseOf('high byte register store', ['sub rsp, 32', 'mov edx, 0x1234', 'mov byte ptr [rsp], dh', 'movzx eax, byte ptr [rsp]', 'add rsp, 32', 'ret'], $12, True);
  CaseOf('symbolic register store stays unknown', ['sub rsp, 32', 'mov dword ptr [rsp], ecx', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('equal memory phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp], 9', 'jmp 0x100C', 'mov dword ptr [rsp], 9', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 9, True);
  CaseOf('conflicting memory phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp], 9', 'jmp 0x100C', 'mov dword ptr [rsp], 10', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('missing store on one path', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x1008', 'mov dword ptr [rsp], 9', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('loop invariant memory', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'test ecx, ecx', 'jz 0x100C', 'dec ecx', 'jmp 0x1004', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('loop variant memory', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'test ecx, ecx', 'jz 0x100E', 'mov dword ptr [rsp], 8', 'dec ecx', 'jmp 0x1004', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('known address alias through LEA', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov dword ptr [rdx], 11', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 11, True);
  CaseOf('known address alias through MOV and ADD', ['sub rsp, 32', 'mov rdx, rsp', 'add rdx, 8', 'mov dword ptr [rsp+8], 12', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 12, True);
  CaseOf('equal pointer phi', ['sub rsp, 32', 'mov dword ptr [rsp+8], 13', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'jmp 0x100E', 'lea rdx, [rsp+8]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 13, True);
  CaseOf('conflicting pointer phi', ['sub rsp, 32', 'mov dword ptr [rsp+8], 13', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'jmp 0x100E', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('unknown pointer store kills old definition', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rcx], 8', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('known disjoint store retains value', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rsp+8], 8', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('known alias overwrite', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'lea rdx, [rsp]', 'mov dword ptr [rdx], 8', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 8, True);
  CaseOf('partial pointer clobber', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov rdx, rsp', 'mov dl, 0', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('implicit pointer clobber', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov rdx, rsp', 'mul ecx', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('opaque instruction kills memory', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'cpuid', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('call kills memory and address assumptions', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'call 0x2000', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('deallocation ends slot lifetime', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'add rsp, 32', 'sub rsp, 32', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('read after reallocation with new definition', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'add rsp, 32', 'sub rsp, 32', 'mov dword ptr [rsp], 8', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 8, True);
  CaseOf('unallocated memory not assumed local', ['mov dword ptr [rsp-4], 7', 'mov eax, dword ptr [rsp-4]', 'ret'], 0, False);
  CaseOf('caller slot not folded', ['mov dword ptr [rsp+8], 7', 'mov eax, dword ptr [rsp+8]', 'ret'], 0, False);
  CaseOf('non-native address width rejected', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr [esp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('segment override rejected', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr fs:[rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('unparsed address terms rejected', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr [rsp+foo]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('read-modify-write updates memory version', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'inc dword ptr [rsp]', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 8, True);
  CaseOf('native push and pop', ['mov edx, 7', 'push rdx', 'pop rax', 'ret'], 7, True);
  CaseOf('native push and pop x86', ['push 9', 'pop eax', 'ret'], 9, True, False);
  CaseOf('push memory overlap', ['push 7', 'mov byte ptr [rsp+1], 1', 'pop rax', 'ret'], 263, True);
  CaseOf('memory adc with carry', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'stc', 'adc dword ptr [rsp], 1', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 9, True);
  CaseOf('memory sbb with carry', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'stc', 'sbb dword ptr [rsp], 1', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 5, True);
  CaseOf('memory neg modular', ['sub rsp, 32', 'mov byte ptr [rsp], 1', 'neg byte ptr [rsp]', 'movzx eax, byte ptr [rsp]', 'add rsp, 32', 'ret'], 255, True);
  CaseOf('memory flag definition', ['sub rsp, 32', 'mov dword ptr [rsp], 0xffffffff', 'add dword ptr [rsp], 1', 'mov eax, 0', 'setz al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('unsupported memory shift is a barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'shl dword ptr [rsp], cl', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('escaped stack address prevents local proof', ['sub rsp, 32', 'lea rdx, [rsp]', 'mov qword ptr [rcx], rdx', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('memory source add', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'add eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $A, True);
  CaseOf('memory source sub', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'sub eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $FFFFFFFC, True);
  CaseOf('memory source xor', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'xor eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 4, True);
  CaseOf('memory source and', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'and eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 3, True);
  CaseOf('memory source or', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 8', 'or eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $F, True);
  CaseOf('memory source multiply', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'imul eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $15, True);
  CaseOf('memory source multiply immediate', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'imul eax, dword ptr [rsp], 3', 'add rsp, 32', 'ret'], $15, True);
  CaseOf('memory source adc', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'stc', 'adc eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $B, True);
  CaseOf('memory source sbb', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 9', 'stc', 'sbb eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory compare register', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 7', 'cmp eax, dword ptr [rsp]', 'mov eax, 0', 'setz al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory compare immediate', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'cmp dword ptr [rsp], 7', 'mov eax, 0', 'setz al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory compare register reversed', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 8', 'cmp dword ptr [rsp], eax', 'mov eax, 0', 'setb al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory test immediate', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'test dword ptr [rsp], 8', 'mov eax, 0', 'setz al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory test register', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 8', 'test eax, dword ptr [rsp]', 'mov eax, 0', 'setz al', 'add rsp, 32', 'ret'], 1, True);
  CaseOf('memory conditional move', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'xor eax, eax', 'cmovz eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('memory count bits', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'popcnt eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 3, True);
  CaseOf('memory count trailing zeros', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'tzcnt eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, True);
  CaseOf('memory count leading zeros', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'lzcnt eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], $1D, True);
  CaseOf('memory bit scan', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'bsr eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 2, True);
  CaseOf('memory source after unknown write', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rcx], 8', 'mov eax, 3', 'add eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('memory source segment', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'add eax, dword ptr fs:[rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('memory source mismatched width', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'add eax, word ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('memory source disjoint', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov eax, 3', 'add eax, dword ptr [rsp+4]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('memory source preserves other slot', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rsp+4], 13', 'cmp dword ptr [rsp], 7', 'mov eax, dword ptr [rsp+4]', 'add rsp, 32', 'ret'], $D, True);
  CaseOf('scaled index read', ['sub rsp, 32', 'mov eax, 2', 'mov dword ptr [rsp+8], 19', 'mov eax, dword ptr [rsp+rax*4]', 'add rsp, 32', 'ret'], 19, True);
  CaseOf('scaled index write', ['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], 20', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 20, True);
  CaseOf('scaled index LEA', ['sub rsp, 32', 'mov edx, 2', 'lea r8, [rsp+rdx*4]', 'mov dword ptr [r8], 21', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 21, True);
  CaseOf('scaled index scalar arithmetic', ['sub rsp, 32', 'mov edx, 1', 'inc edx', 'shl edx, 1', 'sub edx, 2', 'mov dword ptr [rsp+rdx*4], 22', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 22, True);
  CaseOf('unscaled pointer with scalar base', ['sub rsp, 32', 'mov edx, 8', 'mov r8, rsp', 'mov dword ptr [rdx+r8], 23', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 23, True);
  CaseOf('scaled index signed displacement', ['sub rsp, 32', 'mov rdx, -2', 'lea r8, [rsp+16]', 'mov dword ptr [r8+rdx*4], 24', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 24, True);
  CaseOf('pointer register exchange', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'lea r8, [rsp+16]', 'xchg rdx, r8', 'mov dword ptr [rdx], 25', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 25, True);
  CaseOf('pointer add known index', ['sub rsp, 32', 'lea rdx, [rsp]', 'mov r8d, 8', 'add rdx, r8', 'mov dword ptr [rdx], 26', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 26, True);
  CaseOf('index zero register fill', ['sub rsp, 32', 'xor edx, edx', 'mov dword ptr [rsp+rdx*8+8], 27', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 27, True);
  CaseOf('unknown index never guessed', ['sub rsp, 32', 'mov dword ptr [rsp+8], 28', 'mov eax, dword ptr [rsp+rcx*4]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('partial register invalidates index', ['sub rsp, 32', 'mov edx, 2', 'mov dl, cl', 'mov dword ptr [rsp+8], 29', 'mov eax, dword ptr [rsp+rdx*4]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('address width rejected', ['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+8], 30', 'mov eax, dword ptr [esp+edx*4]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('invalid scale rejected', ['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+8], 31', 'mov eax, dword ptr [rsp+rdx*3]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('invalid address term rejected', ['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+8], 32', 'mov eax, dword ptr [rsp+rdx*4+foo]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('scaled stack pointer index rejected', ['sub rsp, 32', 'mov rdx, rsp', 'mov dword ptr [rsp+8], 33', 'mov eax, dword ptr [rdx*2+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('zero-extended negative dword index rejected', ['sub rsp, 32', 'mov edx, -2', 'lea r8, [rsp+16]', 'mov dword ptr [rsp+8], 34', 'mov eax, dword ptr [r8+rdx*4]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('unproven index write kills memory', ['sub rsp, 32', 'mov dword ptr [rsp+8], 35', 'mov dword ptr [rsp+rcx*4], 36', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('index phi equal', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov edx, 2', 'jmp 0x100C', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], 37', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 37, True);
  CaseOf('index phi conflict', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov edx, 2', 'jmp 0x100C', 'mov edx, 3', 'mov dword ptr [rsp+rdx*4], 38', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('scaled index x86', ['sub esp, 32', 'mov ecx, 2', 'mov dword ptr [esp+ecx*4], 39', 'mov eax, dword ptr [esp+8]', 'add esp, 32', 'ret'], 39, True, False);
  CaseOf('spilled scalar index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 41', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 41, True);
  CaseOf('spilled pointer', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 42', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 42, True);
  CaseOf('spilled pointer load', ['sub rsp, 32', 'mov dword ptr [rsp+8], 43', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'mov rdx, qword ptr [rsp]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 43, True);
  CaseOf('spilled index register store', ['sub rsp, 32', 'mov rdx, 2', 'mov qword ptr [rsp], rdx', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 44', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 44, True);
  CaseOf('spilled index partial overwrite', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'mov byte ptr [rsp], cl', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 45', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled pointer partial overwrite', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'mov byte ptr [rsp], cl', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 46', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled index unknown write', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'mov dword ptr [rcx], 3', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 47', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled index disjoint write', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'mov byte ptr [rsp+4], cl', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 48', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 48, True);
  CaseOf('spilled index lifetime', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'add rsp, 32', 'sub rsp, 32', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 49', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled index call barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'call 0x2000', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 50', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled index unsupported memory operation', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'shl dword ptr [rsp], cl', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 51', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('spilled pointer x86', ['sub esp, 32', 'lea edx, [esp+8]', 'mov dword ptr [esp], edx', 'mov edx, dword ptr [esp]', 'mov dword ptr [edx], 52', 'mov eax, dword ptr [esp+8]', 'add esp, 32', 'ret'], 52, True, False);
  CaseOf('cross-block spilled index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 51', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 51, True);
  CaseOf('cross-block spilled pointer', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'jmp 0x1008', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 52', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 52, True);
  CaseOf('equal spilled index phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp], 2', 'jmp 0x100C', 'mov dword ptr [rsp], 2', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 53', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 53, True);
  CaseOf('conflicting spilled index phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp], 2', 'jmp 0x100C', 'mov dword ptr [rsp], 3', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 53', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('missing spilled index phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x1008', 'mov dword ptr [rsp], 2', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 53', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('equal spilled pointer phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'jmp 0x1010', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 54', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 54, True);
  CaseOf('conflicting spilled pointer phi', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'jmp 0x1010', 'lea rdx, [rsp+12]', 'mov qword ptr [rsp], rdx', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 54', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('cross-block partial overwrite', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'mov byte ptr [rsp], cl', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 55', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('cross-block disjoint overwrite', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'mov byte ptr [rsp+4], cl', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 56', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 56, True);
  CaseOf('cross-block lifetime', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'add rsp, 32', 'sub rsp, 32', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 57', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('cross-block call barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'call 0x2000', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 57', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('cross-block spilled pointer x86', ['sub esp, 32', 'lea edx, [esp+8]', 'mov dword ptr [esp], edx', 'jmp 0x1008', 'mov edx, dword ptr [esp]', 'mov dword ptr [edx], 58', 'mov eax, dword ptr [esp+8]', 'add esp, 32', 'ret'], 58, True, False);
  CaseOf('loop invariant spilled index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'test ecx, ecx', 'jz 0x100C', 'dec ecx', 'jmp 0x1004', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 59', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 59, True);
  CaseOf('loop conflicting spilled index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'test ecx, ecx', 'jz 0x100E', 'mov dword ptr [rsp], 3', 'dec ecx', 'jmp 0x1004', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 59', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('loop invariant spilled pointer', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'test ecx, ecx', 'jz 0x100E', 'dec ecx', 'jmp 0x1006', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 60', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 60, True);
  CaseOf('spilled index cdqe', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'mov eax, dword ptr [rsp]', 'cdqe', 'mov dword ptr [rsp+rax*4+8], 61', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 61, True);
  CaseOf('spilled index movsxd register', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'mov edx, dword ptr [rsp]', 'movsxd rdx, edx', 'mov dword ptr [rsp+rdx*4+8], 62', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 62, True);
  CaseOf('spilled index movsxd memory', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'jmp 0x1006', 'movsxd rdx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 63', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 63, True);
  CaseOf('sign extension negative register index', ['sub rsp, 32', 'mov rdx, -1', 'movsxd rdx, edx', 'mov dword ptr [rsp+rdx*4+12], 64', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 64, True);
  CaseOf('sign extension unknown register index', ['sub rsp, 32', 'movsxd rdx, ecx', 'mov dword ptr [rsp+rdx*4+8], 64', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('incoming write disjoint from local', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rsp+40], ecx', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('incoming RMW disjoint from local', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'sub dword ptr [rsp+40], 1', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 7, True);
  CaseOf('incoming read preserves spilled index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'cmp dword ptr [rsp+40], 0', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 65', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 65, True);
  CaseOf('incoming loop counter preserves spilled index', ['sub rsp, 32', 'mov dword ptr [rsp], 2', 'cmp dword ptr [rsp+40], 0', 'jz 0x100C', 'sub dword ptr [rsp+40], 1', 'jmp 0x1004', 'mov edx, dword ptr [rsp]', 'mov dword ptr [rsp+rdx*4+8], 66', 'mov eax, dword ptr [rsp+16]', 'add rsp, 32', 'ret'], 66, True);
  CaseOf('incoming write preserves spilled pointer', ['sub rsp, 32', 'lea rdx, [rsp+8]', 'mov qword ptr [rsp], rdx', 'mov dword ptr [rsp+40], ecx', 'mov rdx, qword ptr [rsp]', 'mov dword ptr [rdx], 67', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 67, True);
  CaseOf('return slot write remains a barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov qword ptr [rsp+32], 0', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('incoming unknown pointer write remains a barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 7', 'mov dword ptr [rcx], 0', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('path read same value', ['sub rsp, 32', 'mov dword ptr [rsp+8], 73', 'mov dword ptr [rsp+12], 73', 'test ecx, ecx', 'jz 0x100E', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 73, True);
  CaseOf('path read different value', ['sub rsp, 32', 'mov dword ptr [rsp+8], 73', 'mov dword ptr [rsp+12], 74', 'test ecx, ecx', 'jz 0x100E', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('path write preserves disjoint slot', ['sub rsp, 32', 'mov dword ptr [rsp], 75', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'jmp 0x100E', 'lea rdx, [rsp+12]', 'mov dword ptr [rdx], 76', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 75, True);
  CaseOf('path write overlaps slot', ['sub rsp, 32', 'mov dword ptr [rsp], 75', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+2]', 'jmp 0x100E', 'lea rdx, [rsp+12]', 'mov dword ptr [rdx], 76', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('path write unknown alternative', ['sub rsp, 32', 'mov dword ptr [rsp], 75', 'test ecx, ecx', 'jz 0x100C', 'lea rdx, [rsp+8]', 'jmp 0x100E', 'mov rdx, r8', 'mov dword ptr [rdx], 76', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('path read affine indices', ['sub rsp, 32', 'mov dword ptr [rsp+8], 77', 'mov dword ptr [rsp+12], 77', 'test ecx, ecx', 'jz 0x100E', 'mov edx, 1', 'jmp 0x1010', 'mov edx, 2', 'lea rdx, [rsp+rdx*4+4]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 77, True);
  CaseOf('path read x86', ['sub esp, 32', 'mov dword ptr [esp+8], 78', 'mov dword ptr [esp+12], 78', 'test ecx, ecx', 'jz 0x100E', 'lea edx, [esp+8]', 'jmp 0x1010', 'lea edx, [esp+12]', 'mov eax, dword ptr [edx]', 'add esp, 32', 'ret'], 78, True, False);
  CaseOf('edge selected store', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 81', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 81, True);
  CaseOf('edge conflicting selected stores', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('edge missing selected store', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('edge selected store after disjoint write', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 83', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 83', 'lea rdx, [rsp+12]', 'mov dword ptr [rsp], 7', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 83, True);
  CaseOf('edge selected store after overlapping write', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 83', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 83', 'lea rdx, [rsp+12]', 'mov byte ptr [rsp+8], 7', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('edge selected store x86', ['sub esp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [esp+8], 84', 'lea edx, [esp+8]', 'jmp 0x1010', 'mov dword ptr [esp+12], 84', 'lea edx, [esp+12]', 'mov eax, dword ptr [edx]', 'add esp, 32', 'ret'], 84, True, False);
  CaseOf('edge selected affine store', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 85', 'mov edx, 2', 'jmp 0x1010', 'mov dword ptr [rsp+12], 85', 'mov edx, 3', 'mov eax, dword ptr [rsp+rdx*4]', 'add rsp, 32', 'ret'], 85, True);
  CaseOf('masked index equal values', ['sub rsp, 32', 'mov dword ptr [rsp+8], 73', 'mov dword ptr [rsp+12], 73', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], 73, True);
  CaseOf('masked index conflicting values', ['sub rsp, 32', 'mov dword ptr [rsp+8], 73', 'mov dword ptr [rsp+12], 74', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('masked write preserves disjoint slot', ['sub rsp, 32', 'mov dword ptr [rsp], 73', 'and ecx, 1', 'mov dword ptr [rsp+rcx*4+8], 74', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 73, True);
  CaseOf('masked write invalidates overlap', ['sub rsp, 32', 'mov dword ptr [rsp], 73', 'and ecx, 1', 'mov dword ptr [rsp+rcx*2], 74', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('masked write out of frame remains barrier', ['sub rsp, 32', 'mov dword ptr [rsp], 73', 'and ecx, 1', 'mov dword ptr [rsp+rcx*4+28], 74', 'mov eax, dword ptr [rsp]', 'add rsp, 32', 'ret'], 0, False);
  CaseOf('masked index x86', ['sub esp, 32', 'mov dword ptr [esp+8], 73', 'mov dword ptr [esp+12], 73', 'and ecx, 1', 'mov eax, dword ptr [esp+ecx*4+8]', 'add esp, 32', 'ret'], 73, True, False);
end;

procedure TestConditionalMemory;
  procedure CaseOf(const AName: string; const ALines: array of string; const AExpected: Boolean; const AIs64: Boolean = True; const AMaxChoices: Integer = -1);
  var
    Insns: TAsmInsns;
    L: TLifter;
    I, B: Integer;
    E: TExpr;
    T: string;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64, nil);
    try
      L.Run;
      B := L.Cfg.BlockAt(Insns[High(Insns)].Address);
      E := L.Blocks[B].ReturnValue;
      T := ExprText(E);
      Check('conditional memory: ' + AName, Has(T, 'IfThen(') = AExpected, T);
      if AMaxChoices >= 0 then
      begin
        I := 0;
        while Pos('IfThen(', T) > 0 do
        begin
          Inc(I);
          Delete(T, 1, Pos('IfThen(', T) + 6);
        end;
        Check('conditional memory: ' + AName + ' choice count', I = AMaxChoices, IntToStr(I));
      end;
    finally
      L.Free;
    end;
  end;
begin
  CaseOf('jz selected values', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], True);
  CaseOf('jnz selected values', ['sub rsp, 32', 'cmp ecx, 17', 'jnz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], True);
  CaseOf('x86 selected values', ['sub esp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [esp+8], 81', 'lea edx, [esp+8]', 'jmp 0x1010', 'mov dword ptr [esp+12], 82', 'lea edx, [esp+12]', 'mov eax, dword ptr [edx]', 'add esp, 32', 'ret'], True, False);
  CaseOf('missing store', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+8], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], False);
  CaseOf('signed relational condition', ['sub rsp, 32', 'cmp ecx, 17', 'jl 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], True);
  CaseOf('undefined initial flags', ['sub rsp, 32', 'sahf', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], False);
  CaseOf('unknown pointer write after merge', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100C', 'mov dword ptr [rsp+8], 81', 'lea rdx, [rsp+8]', 'jmp 0x1010', 'mov dword ptr [rsp+12], 82', 'lea rdx, [rsp+12]', 'mov dword ptr [r9], 7', 'mov eax, dword ptr [rdx]', 'add rsp, 32', 'ret'], False);
  CaseOf('same slot jz', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('same slot jnz', ['sub rsp, 32', 'cmp ecx, 17', 'jnz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('same slot x86', ['sub esp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [esp+8], 81', 'jmp 0x100C', 'mov dword ptr [esp+8], 82', 'mov eax, dword ptr [esp+8]', 'add esp, 32', 'ret'], True, False);
  CaseOf('same slot partial overwrite', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov byte ptr [rsp+9], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('same slot full overwrite', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov dword ptr [rsp+8], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('same slot missing byte', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov byte ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('same slot unknown write', ['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov dword ptr [r9], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('jle', ['sub rsp, 32', 'cmp ecx, edx', 'jle 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('jg', ['sub rsp, 32', 'cmp ecx, edx', 'jg 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('jge', ['sub rsp, 32', 'cmp ecx, edx', 'jge 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('jb', ['sub rsp, 32', 'cmp ecx, edx', 'jb 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('jbe', ['sub rsp, 32', 'cmp ecx, edx', 'jbe 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('ja', ['sub rsp, 32', 'cmp ecx, edx', 'ja 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('jae', ['sub rsp, 32', 'cmp ecx, edx', 'jae 0x100A', 'mov dword ptr [rsp+8], 81', 'jmp 0x100C', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('mixed flag definitions', ['sub rsp, 32', 'cmp ecx, edx', 'inc r9d', 'jbe 0x100C', 'mov dword ptr [rsp+8], 81', 'jmp 0x100E', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('symbolic same slot', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100A', 'mov dword ptr [rsp+8], ecx', 'jmp 0x100C', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('symbolic selected slot', ['sub rsp, 32', 'cmp ecx, edx', 'ja 0x100C', 'mov qword ptr [rsp+8], rcx', 'lea r8, [rsp+8]', 'jmp 0x1010', 'mov qword ptr [rsp+16], rdx', 'lea r8, [rsp+16]', 'mov rax, qword ptr [r8]', 'add rsp, 32', 'ret'], True);
  CaseOf('symbolic partial overwrite', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100A', 'mov dword ptr [rsp+8], ecx', 'jmp 0x100C', 'mov dword ptr [rsp+8], edx', 'mov byte ptr [rsp+9], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('unknown symbolic source', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100A', 'mov dword ptr [rsp+8], ecx', 'jmp 0x100C', 'mov dword ptr [rsp+8], r15d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('nested same slot', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x1012', 'test ecx, ecx', 'jz 0x100E', 'mov dword ptr [rsp+8], ecx', 'jmp 0x1010', 'mov dword ptr [rsp+8], 81', 'jmp 0x1014', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('nested unknown leaf', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x1012', 'test ecx, ecx', 'jz 0x100E', 'mov dword ptr [rsp+8], ecx', 'jmp 0x1010', 'mov dword ptr [rsp+8], r15d', 'jmp 0x1014', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('conditional across successor block', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100A', 'mov dword ptr [rsp+8], ecx', 'jmp 0x100C', 'mov dword ptr [rsp+8], edx', 'jmp 0x100E', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('GVN equivalent nested scalar phi', ['sub rsp, 24', 'test ecx, ecx', 'jz 0x100C', 'mov eax, edx', 'add eax, r8d', 'jmp 0x1010', 'mov eax, r8d', 'add eax, edx', 'test r9d, r9d', 'jz 0x1018', 'mov dword ptr [rsp+8], eax', 'jmp 0x101A', 'mov dword ptr [rsp+8], 81', 'mov eax, dword ptr [rsp+8]', 'add rsp, 24', 'ret'], True, True, 1);
  CaseOf('GVN differing nested scalar phi', ['sub rsp, 24', 'test ecx, ecx', 'jz 0x100C', 'mov eax, edx', 'sub eax, r8d', 'jmp 0x1010', 'mov eax, r8d', 'sub eax, edx', 'test r9d, r9d', 'jz 0x1018', 'mov dword ptr [rsp+8], eax', 'jmp 0x101A', 'mov dword ptr [rsp+8], 81', 'mov eax, dword ptr [rsp+8]', 'add rsp, 24', 'ret'], True, True, 2);
  CaseOf('computed add', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'add r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed sub', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'sub r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed imul', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'imul r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed and', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'and r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed or', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'or r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed xor', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'xor r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed shl', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'shl r9d, 5', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed shr', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'shr r9d, 5', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed sar', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'sar r9d, 5', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed byte', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9b, cl', 'add r9b, dl', 'mov byte ptr [rsp+8], r9b', 'jmp 0x1010', 'mov byte ptr [rsp+8], dl', 'movzx eax, byte ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed word', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9w, cx', 'neg r9w', 'mov word ptr [rsp+8], r9w', 'jmp 0x1010', 'mov word ptr [rsp+8], dx', 'movzx eax, word ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed qword', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x1010', 'mov r9, rcx', 'imul r9, rdx', 'shr r9, 17', 'mov qword ptr [rsp+8], r9', 'jmp 0x1012', 'mov qword ptr [rsp+8], rdx', 'mov rax, qword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed sign extension', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100C', 'movsxd r9, ecx', 'mov qword ptr [rsp+8], r9', 'jmp 0x100E', 'mov qword ptr [rsp+8], rdx', 'mov rax, qword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed comparison', ['sub rsp, 32', 'mov r9d, ecx', 'add r9d, 7', 'cmp r9d, edx', 'jl 0x100E', 'mov dword ptr [rsp+8], 81', 'jmp 0x1010', 'mov dword ptr [rsp+8], 82', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('computed unknown input', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, r15d', 'add r9d, ecx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('computed partial overwrite', ['sub rsp, 32', 'cmp ecx, edx', 'jl 0x100E', 'mov r9d, ecx', 'imul r9d, edx', 'mov dword ptr [rsp+8], r9d', 'jmp 0x1010', 'mov dword ptr [rsp+8], edx', 'mov byte ptr [rsp+9], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('masked index 1', ['sub rsp, 64', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 64', 'ret'], True);
  CaseOf('masked index 3', ['sub rsp, 64', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'mov dword ptr [rsp+16], 83', 'mov dword ptr [rsp+20], 84', 'and ecx, 3', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 64', 'ret'], True);
  CaseOf('masked index 7', ['sub rsp, 64', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'mov dword ptr [rsp+16], 83', 'mov dword ptr [rsp+20], 84', 'mov dword ptr [rsp+24], 85', 'mov dword ptr [rsp+28], 86', 'mov dword ptr [rsp+32], 87', 'mov dword ptr [rsp+36], 88', 'and ecx, 7', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 64', 'ret'], True);
  CaseOf('masked index symbolic values', ['sub rsp, 32', 'mov dword ptr [rsp+8], edx', 'mov dword ptr [rsp+12], ecx', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('masked index missing slot', ['sub rsp, 32', 'mov dword ptr [rsp+8], edx', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index partial register', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and cl, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index out of frame', ['sub rsp, 16', 'mov dword ptr [rsp+12], 81', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+12]', 'add rsp, 16', 'ret'], False);
  CaseOf('masked index unsupported mask', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 15', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index separated by independent instruction', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'mov edx, 7', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('masked index through single predecessor', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'jmp 0x100C', 'nop', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('masked index through two forward edges', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'jmp 0x100C', 'nop', 'jmp 0x1012', 'nop', 'nop', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('masked index partial overwrite invalidates bound', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'mov cl, dl', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index alternate path bypasses mask', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'test edx, edx', 'jz 0x100C', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index unsupported implicit clobber', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'cpuid', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('mask dominates diamond', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'test edx, edx', 'jz 0x1010', 'mov r9d, 7', 'jmp 0x1012', 'mov r9d, 8', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('separate masks at diamond', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'test edx, edx', 'jz 0x1010', 'mov ecx, edx', 'and ecx, 1', 'jmp 0x1012', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('separate masks through successor', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'test edx, edx', 'jz 0x1010', 'mov ecx, edx', 'and ecx, 1', 'jmp 0x1012', 'and ecx, 1', 'jmp 0x1014', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('separate masks through unreachable predecessor', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'test edx, 1', 'jz 0x1010', 'mov ecx, edx', 'and ecx, 1', 'jmp 0x1012', 'and ecx, 1', 'jmp 0x1016', 'nop', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], True);
  CaseOf('mask loop backedge', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'mov ecx, edx', 'test edx, edx', 'jnz 0x1008', 'add rsp, 32', 'ret'], False);
  CaseOf('mask full overwrite one arm', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'test edx, edx', 'jz 0x1010', 'mov ecx, edx', 'jmp 0x1012', 'mov r9d, 8', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('separate masks x86', ['sub esp, 32', 'mov dword ptr [esp+8], 81', 'mov dword ptr [esp+12], 82', 'test edx, 1', 'jz 0x1010', 'mov ecx, edx', 'and ecx, 1', 'jmp 0x1012', 'and ecx, 1', 'mov eax, dword ptr [esp+ecx*4+8]', 'add esp, 32', 'ret'], True, False);
  CaseOf('mask overwritten on one edge', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and ecx, 1', 'test edx, edx', 'jz 0x1010', 'mov cl, dl', 'jmp 0x1012', 'mov r9d, 8', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('unequal mask bounds', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'test edx, edx', 'jz 0x100E', 'and ecx, 3', 'jmp 0x1010', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret'], False);
  CaseOf('masked index unknown input', ['sub rsp, 32', 'mov dword ptr [rsp+8], 81', 'mov dword ptr [rsp+12], 82', 'and r15d, 1', 'mov eax, dword ptr [rsp+r15*4+8]', 'add rsp, 32', 'ret'], False);
end;

procedure TestMemoryEvidence;
var
  G: TScalarFlow;
  Cfg: TCfg;
  Layout: TStackMemoryLayout;
  Insns: TAsmInsns;
  A, B: TMemoryAccess;
  O: TMemoryObject;
  R: TMemoryArrayEvidence;
  V: UInt64;
  I, N, K: Integer;

  procedure Open(const ALines: array of string; const AIs64: Boolean = True);
  var J: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for J := 0 to High(ALines) do ParseInsn($1000 + UInt64(J) * 2, 2, ALines[J], Insns[J]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, AIs64);
    G := TScalarFlow.Create(Cfg);
    Layout := TStackMemoryLayout.Create(Cfg);
  end;

  procedure Close;
  begin
    Layout.Free;
    G.Free;
    Cfg.Free;
  end;

begin
  Open(['sub rsp, 32', 'mov dword ptr [rsp+4], 0x11223344', 'lea rdx, [rsp+4]', 'movsx ecx, byte ptr [rdx+1]', 'movzx eax, byte ptr [rsp+5]', 'mov dword ptr [rsp+12], 7', 'mov eax, dword ptr [rsp+4]', 'add rsp, 32', 'ret']);
  A := Layout.AccessAt(1);
  B := Layout.AccessAt(6);
  Check('memory evidence: local canonical offset', (A.Region = mrStackLocal) and (A.Offset = -28) and (A.Bits = 32) and (A.Evidence = [meWrite]));
  Check('memory evidence: identical range', TStackMemoryLayout.AliasOf(A, B) = maExact);
  B := Layout.AccessAt(3);
  Check('memory evidence: signed byte use', (B.Region = mrStackLocal) and (B.Offset = -27) and (B.Bits = 8) and (B.Evidence = [meRead, meSignedExtension]));
  Check('memory evidence: byte overlaps dword', TStackMemoryLayout.AliasOf(A, B) = maOverlap);
  Check('memory evidence: disjoint stack ranges', TStackMemoryLayout.AliasOf(A, Layout.AccessAt(5)) = maDisjoint);
  O := Layout.ObjectAt(3);
  Check('memory evidence: aliases identify same byte range', (O.ExactReads = 2) and (O.ExactWrites = 0) and (O.OverlappingAccesses = 2));
  Check('memory evidence: conflicting extension uses retained', (meSignedExtension in O.Evidence) and (meZeroExtension in O.Evidence));
  N := G.MemoryLoadVersion(6);
  Check('memory SSA: load has four byte definitions', (G.NodeKind(N) = fkMemPack) and (G.InputCount(N) = 4) and (G.NodeOffset(N) = -28));
  for I := 0 to 3 do
  begin
    K := G.InputVersion(N, I);
    Check('memory SSA: little endian byte definition ' + IntToStr(I), (G.NodeKind(K) = fkMemByte) and (G.NodeOffset(K) = I) and (G.UserCount(K) > 0));
  end;
  Check('memory SSA: constant load accessible at correct width', G.MemoryConstant(6, 32, V) and (V = $11223344));
  Check('memory SSA: mismatched load width rejected', not G.MemoryConstant(6, 16, V));
  Close;
  Open(['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov qword ptr [rsp], rdx', 'jmp 0x100C', 'mov qword ptr [rsp], rdx', 'mov rax, qword ptr [rsp]', 'add rsp, 32', 'ret']);
  N := G.MemoryEntryVersion(Cfg.BlockAt($100C), -32);
  Check('memory SSA: byte phi has two inputs', (G.NodeKind(N) = fkPhi) and (G.InputCount(N) = 2) and (G.InputVersion(N, 0) <> G.InputVersion(N, 1)));
  Check('memory SSA: byte origin survives equal phi', (G.ValueOf(N, V) = fvOriginByte) and (V = UInt64(RegEdx * 8)));
  Check('memory SSA: complete symbolic register restored across join', (G.ValueOf(G.BeforeVersion(8, RegEax), V) = fvOrigin) and (V = RegEdx));
  Close;
  Open(['sub rsp, 32', 'mov qword ptr [rsp], rdx', 'mov byte ptr [rsp], 7', 'mov rax, qword ptr [rsp]', 'add rsp, 32', 'ret']);
  Check('memory SSA: mixed symbolic and constant bytes remain unknown', G.ValueOf(G.BeforeVersion(5, RegEax), V) = fvUnknown);
  Close;
  Open(['sub rsp, 32', 'test ecx, ecx', 'jz 0x100A', 'mov qword ptr [rsp], rdx', 'jmp 0x100C', 'mov qword ptr [rsp], rcx', 'mov rax, qword ptr [rsp]', 'add rsp, 32', 'ret']);
  Check('memory SSA: conflicting symbolic origins remain unknown', G.ValueOf(G.BeforeVersion(8, RegEax), V) = fvUnknown);
  Close;
  Open(['sub esp, 16', 'mov dword ptr [esp], edx', 'mov eax, dword ptr [esp]', 'add esp, 16', 'ret'], False);
  Check('memory SSA: x86 complete input origin restored', (G.ValueOf(G.BeforeVersion(4, RegEax), V) = fvOrigin) and (V = RegEdx));
  Close;
  Open(['mov eax, dword ptr [rsp+8]', 'mov eax, dword ptr [rip+0x100]', 'mov eax, dword ptr [0x401000]', 'mov eax, dword ptr [unknown]', 'mov eax, dword ptr [rax]', 'ret']);
  A := Layout.AccessAt(0);
  Check('memory evidence: incoming stack range not guessed as parameter type', (A.Region = mrStackIncoming) and (A.Offset = 8) and (A.Bits = 32));
  B := Layout.AccessAt(1);
  Check('memory evidence: exact RIP-relative address', (B.Region = mrStaticAddress) and (B.Address = $1104));
  Check('memory evidence: exact absolute address', (Layout.AccessAt(2).Region = mrStaticAddress) and (Layout.AccessAt(2).Address = $401000));
  Check('memory evidence: unparsed static text is not address zero', Layout.AccessAt(3).Region = mrUnknown);
  Check('memory evidence: unknown pointer not classified as stack or static', Layout.AccessAt(4).Region = mrUnknown);
  Check('memory evidence: static and stack not assumed disjoint', TStackMemoryLayout.AliasOf(A, B) = maUnknown);
  Close;
  Open(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret']);
  Check('memory evidence: homogeneous bounded array', G.MemoryArrayEvidence(4, R) and (R.Offset = -24) and (R.ElementBits = 32) and (R.AccessedElements = 2) and (R.Evidence = [meRead, meWrite]));
  Check('memory evidence: bounded read preserves storage width', (G.MemoryStorageWidth(1, K) = 32) and (K = -24));
  Close;
  Open(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov byte ptr [rsp+9], 7', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'add rsp, 32', 'ret']);
  Check('memory evidence: overlapping access rejects homogeneous array', not G.MemoryArrayEvidence(5, R));
  Check('memory evidence: overlapping width remains unknown', G.MemoryStorageWidth(1, K) = 0);
  Close;
  Open(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*2+8]', 'add rsp, 32', 'ret']);
  Check('memory evidence: overlapping stride rejects homogeneous array', not G.MemoryArrayEvidence(4, R));
  Close;
  Open(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and ecx, 1', 'mov eax, dword ptr [rsp+rcx*4+8]', 'mov dword ptr [rdx], 7', 'add rsp, 32', 'ret']);
  Check('memory evidence: unknown external write rejects aggregate typing', not G.MemoryArrayEvidence(4, R));
  Close;

end;

procedure TestMemoryTypes;
var
  L: TLifter;
  S: TStructurer;
  T: string;
  Insns: TAsmInsns;
  procedure CheckType(const ALines: array of string; const AName, AType: string; const ABits: Integer);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(ALines)) * 2, True, nil);
    try
      L.Run;
      S := TStructurer.Create(L);
      try
        T := PrintRoutine(L, S.Build, DefaultPrintOptions);
        Check('memory declaration width ' + AType, L.StorageBits(AName) = ABits, T);
        if ABits > 0 then Check('memory declaration text ' + AType, Pos(AName + ': ' + AType + ';', T) > 0, T);
      finally
        S.Free;
      end;
    finally
      L.Free;
    end;
  end;
  procedure CheckIndexed(const ALines: array of string; const AName: string; const AKnown: Boolean);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True, nil);
    try
      L.Run;
      S := TStructurer.Create(L);
      try
        T := PrintRoutine(L, S.Build, DefaultPrintOptions);
        if AKnown then Check('indexed slot: ' + AName, Pos('rsp', T) = 0, T)
        else Check('indexed slot stays explicit: ' + AName, Pos('rsp', T) > 0, T);
      finally
        S.Free;
      end;
    finally
      L.Free;
    end;
  end;
begin
  CheckType(['sub rsp, 32', 'mov byte ptr [rsp+8], cl', 'movzx eax, byte ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'Byte', 8);
  CheckType(['sub rsp, 32', 'mov word ptr [rsp+8], cx', 'movzx eax, word ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'Word', 16);
  CheckType(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'Cardinal', 32);
  CheckType(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'movzx eax, byte ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'overlap', 0);
  CheckType(['sub rsp, 32', 'mov byte ptr [rsp+8], cl', 'lea r8, [rsp+8]', 'movzx eax, byte ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'address taken', 0);
  CheckType(['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], ecx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'Cardinal', 32);
  CheckType(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov edx, 2', 'mov eax, dword ptr [rsp+rdx*4]', 'add rsp, 32', 'ret'], 'loc_8', 'Cardinal', 32);
  CheckType(['sub rsp, 32', 'mov rdx, 2', 'mov qword ptr [rsp+rdx*8], rcx', 'mov rax, qword ptr [rsp+16]', 'add rsp, 32', 'ret'], 'loc_10', 'Int64', 64);
  CheckIndexed(['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], ecx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'known index store', True);
  CheckIndexed(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov edx, 2', 'mov eax, dword ptr [rsp+rdx*4]', 'add rsp, 32', 'ret'], 'known index read', True);
  CheckIndexed(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov eax, dword ptr [rsp+rdx*4]', 'add rsp, 32', 'ret'], 'unknown index', False);
  CheckIndexed(['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], ecx', 'movzx eax, byte ptr [rsp+8]', 'add rsp, 32', 'ret'], 'overlapping widths', False);
  CheckIndexed(['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], ecx', 'sub rsp, 16', 'mov eax, dword ptr [rsp+24]', 'add rsp, 48', 'ret'], 'different stack depths', False);
  CheckIndexed(['sub rsp, 32', 'mov dword ptr [rsp+4], 1', 'mov eax, dword ptr [rsp+4]', 'lea edx, [rax+7]', 'mov eax, dword ptr [rsp+4]', 'mov dword ptr [rsp+rax*8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'scalar LEA and spilled index', True);
  CheckIndexed(['sub rsp, 32', 'mov edx, 2', 'lea r8, [rsp+8]', 'mov dword ptr [rsp+rdx*4], ecx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'address taken', False);
  CheckIndexed(['sub rsp, 32', 'mov edx, 2', 'mov dword ptr [rsp+rdx*4], ecx', 'cpuid', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'opaque instruction', False);
  CheckType(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'and edx, 1', 'mov dword ptr [rsp+rdx*4+8], 7', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret'], 'loc_8', 'Cardinal', 32);
end;

procedure TestAggregateRecovery;
var L: TLifter; S: TStructurer; Insns: TAsmInsns; T: string;
  procedure Run(const ALines: array of string);
  var I: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True, nil);
    try
      L.Run;
      S := TStructurer.Create(L);
      try T := PrintRoutine(L, S.Build, DefaultPrintOptions); finally S.Free; end;
    finally L.Free; end;
  end;
begin
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: typed array declaration', Has(T, 'arr_8: array[0..1] of Cardinal;'), T);
  Check('aggregate: both fixed stores use same array', Has(T, 'arr_8[0] :=') and Has(T, 'arr_8[1] :='), T);
  Check('aggregate: dynamic store uses same array', Has(T, 'arr_8[') and Has(T, 'and 1] :='), T);
  Check('aggregate: load uses same array', Has(T, 'Result := arr_8[0]'), T);
  Check('aggregate: no inconsistent scalar aliases', not Has(T, 'loc_8') and not Has(T, 'loc_C') and not Has(T, 'rsp'), T);
  Run(['sub rsp, 32', 'mov byte ptr [rsp+8], cl', 'mov byte ptr [rsp+9], dl', 'and r8d, 1', 'mov byte ptr [rsp+r8+8], r9b', 'movzx eax, byte ptr [rsp+9]', 'add rsp, 32', 'ret']);
  Check('aggregate: byte elements', Has(T, 'arr_8: array[0..1] of Byte;') and Has(T, 'arr_8[1]'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'movzx eax, byte ptr [rsp+9]', 'add rsp, 32', 'ret']);
  Check('aggregate: overlapping access not promoted', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: unknown bounds not promoted', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'lea rax, [rsp+8]', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: escaped address not promoted', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: incomplete fixed evidence not promoted', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 48', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov word ptr [rsp+24], cx', 'mov word ptr [rsp+26], dx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov word ptr [rsp+r8*2+24], r9w', 'mov eax, dword ptr [rsp+8]', 'movzx edx, word ptr [rsp+26]', 'add eax, edx', 'add rsp, 48', 'ret']);
  Check('aggregate: disjoint arrays declared independently', Has(T, 'arr_8: array[0..1] of Cardinal;') and Has(T, 'arr_18: array[0..1] of Word;'), T);
  Check('aggregate: disjoint arrays use distinct lvalues', Has(T, 'arr_8[0] :=') and Has(T, 'arr_18[1] :=') and not Has(T, 'rsp') and not Has(T, 'loc_'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and r8d, 1', 'test r9d, r9d', 'jz 0x1010', 'mov dword ptr [rsp+r8*4+8], r9d', 'jmp 0x1012', 'mov dword ptr [rsp+r8*4+8], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: array through forward branches', Has(T, 'arr_8: array[0..1] of Cardinal;') and Has(T, 'r8 := Cardinal(p3) and 1') and Has(T, 'arr_8[r8] := r9d') and Has(T, 'arr_8[r8] := edx') and not Has(T, 'rsp') and not Has(T, 'loc_'), T);
  Check('aggregate: merged load uses common array', Has(T, 'Result := arr_8[0]'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'test r9d, r9d', 'jnz 0x1008', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: backward edges not promoted', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov ecx, 4', 'mov r8d, ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'dec ecx', 'jnz 0x1008', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: locally masked loop index', Has(T, 'arr_8: array[0..1] of Cardinal;') and not Has(T, 'rsp') and not Has(T, 'loc_'), T);
  Check('aggregate: loop stores and final read share object', Has(T, 'arr_8[0] :=') and Has(T, 'arr_8[1] :=') and Has(T, 'Result := arr_8[0]'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov ecx, 4', 'mov r8d, ecx', 'and r8d, 1', 'inc r8d', 'mov dword ptr [rsp+r8*4+8], r9d', 'dec ecx', 'jnz 0x1008', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: loop index modified after mask rejected', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov ecx, 4', 'mov r8d, ecx', 'and r8d, 1', 'mov r10d, dword ptr [rsp+r8*4+8]', 'add r10d, r9d', 'mov dword ptr [rsp+r8*4+8], r10d', 'dec ecx', 'jnz 0x1008', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: loop carried read and write', Has(T, 'arr_8: array[0..1] of Cardinal;') and not Has(T, 'rsp') and not Has(T, 'loc_'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov ecx, 4', 'test ecx, ecx', 'jz 0x1016', 'mov r8d, ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'dec ecx', 'jmp 0x1008', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: pretest loop array', Has(T, 'arr_8: array[0..1] of Cardinal;') and not Has(T, 'rsp') and not Has(T, 'loc_'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov ecx, 4', 'mov r8d, ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'dec ecx', 'jnz 0x1006', 'mov dword ptr [rsp+12], edx', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: fixed initialization after loop is insufficient', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 32', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov ecx, 4', 'mov r8d, ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'dec ecx', 'jnz 0x1008', 'mov ecx, 2', 'dec ecx', 'jnz 0x1014', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
  Check('aggregate: multiple backward edges remain unsupported', not Has(T, 'arr_8:'), T);
  Run(['sub rsp, 48', 'mov dword ptr [rsp+8], ecx', 'mov dword ptr [rsp+12], edx', 'mov dword ptr [rsp+16], ecx', 'and r8d, 1', 'mov dword ptr [rsp+r8*4+8], r9d', 'mov dword ptr [rsp+r8*4+12], r9d', 'mov eax, dword ptr [rsp+8]', 'add rsp, 48', 'ret']);
  Check('aggregate: overlapping array candidates rejected', not Has(T, 'arr_8:') and not Has(T, 'arr_C:'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'movzx eax, byte ptr [rcx]', 'ret']);
  Check('record view: mixed widths produce packed layout', Has(T, 'TStorage_p1 = packed record') and Has(T, 'field_0: Byte;') and Has(T, 'pad_1: array[0..2] of Byte;') and Has(T, 'field_4: Integer;'), T);
  Check('record view: stores and reads share fields', Has(T, 'PStorage_p1(p1)^.field_0 :=') and Has(T, 'PStorage_p1(p1)^.field_4 :=') and Has(T, 'Result := PStorage_p1(p1)^.field_0'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'mov eax, dword ptr [rcx+4]', 'ret']);
  Check('record view: dword load zero extends into return register', Has(T, 'Result := Cardinal(PStorage_p1(p1)^.field_4)'), T);
  Run(['mov eax, dword ptr [rcx]', 'ret']);
  Check('memory return: direct dword load zero extends', Has(T, 'Result := Cardinal(PInteger(p1)^)'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'movzx eax, word ptr [rcx]', 'ret']);
  Check('record view: overlapping access remains raw', not Has(T, 'TStorage_p1'), T);
  Run(['mov dword ptr [rcx], edx', 'mov dword ptr [rcx+4], r8d', 'mov eax, dword ptr [rcx]', 'ret']);
  Check('record view: homogeneous accesses are not a record proof', not Has(T, 'TStorage_p1'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'movzx eax, byte ptr [rcx+r9]', 'ret']);
  Check('record view: unbounded address is not promoted', not Has(T, 'TStorage_p1'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'test r9d, r9d', 'jz 0x100C', 'movzx eax, byte ptr [rcx]', 'ret', 'mov eax, dword ptr [rcx+4]', 'ret']);
  Check('record view: stable parameter copy across CFG', Has(T, 'TStorage_p1 = packed record') and Has(T, 'rcx := p1') and Has(T, 'PStorage_p1(rcx)^.field_0') and Has(T, 'PStorage_p1(rcx)^.field_4'), T);
  Run(['mov byte ptr [rcx], dl', 'mov dword ptr [rcx+4], r8d', 'test r9d, r9d', 'jz 0x100A', 'mov rcx, rdx', 'movzx eax, byte ptr [rcx]', 'ret']);
  Check('record view: modified parameter copy not promoted', not Has(T, 'TStorage_p1'), T);
  Run(['and edx, 3', 'shl rdx, 4', 'mov byte ptr [rcx+rdx], r8b', 'mov dword ptr [rcx+rdx+4], r9d', 'movzx eax, byte ptr [rcx]', 'ret']);
  Check('record array: bounded element count', Has(T, 'TStorage_p1 = array[0..3] of TElement_p1;'), T);
  Check('record array: packed fields and full stride padding', Has(T, 'TElement_p1 = packed record') and Has(T, 'field_0: Byte;') and Has(T, 'pad_1: array[0..2] of Byte;') and Has(T, 'field_4: Integer;') and Has(T, 'pad_8: array[0..7] of Byte;'), T);
  Check('record array: indexed stores and fixed read share element view', Has(T, 'PStorage_p1(p1)^[Cardinal(p2) and 3].field_0 :=') and Has(T, 'PStorage_p1(p1)^[Cardinal(p2) and 3].field_4 :=') and Has(T, 'Result := PStorage_p1(p1)^[0].field_0'), T);
  Run(['lea r10, [rcx+16]', 'and edx, 3', 'mov byte ptr [rcx], r8b', 'mov dword ptr [r10+rdx*4], r9d', 'mov eax, dword ptr [rcx+16]', 'ret']);
  Check('embedded array: bounded field retains preceding layout', Has(T, 'field_0: Byte;') and Has(T, 'pad_1: array[0..14] of Byte;') and Has(T, 'field_10: array[0..3] of Integer;'), T);
  Check('embedded array: indexed write and fixed read share field', Has(T, 'PStorage_p1(p1)^.field_10[Cardinal(p2) and 3] :=') and Has(T, 'Result := Cardinal(PStorage_p1(p1)^.field_10[0])'), T);
  Run(['and edx, 1', 'and r8d, 1', 'mov dword ptr [rcx+rdx*4+8], r9d', 'mov word ptr [rcx+r8*2+24], r9w', 'mov eax, dword ptr [rcx+8]', 'ret']);
  Check('embedded arrays: disjoint fields retain independent bounds and widths', Has(T, 'field_8: array[0..1] of Integer;') and Has(T, 'pad_10: array[0..7] of Byte;') and Has(T, 'field_18: array[0..1] of Word;') and Has(T, 'PStorage_p1(p1)^.field_8[Cardinal(p2) and 1] :=') and Has(T, 'PStorage_p1(p1)^.field_18[Cardinal(p3) and 1] :=') and Has(T, 'Result := Cardinal(PStorage_p1(p1)^.field_8[0])'), T);
  Run(['and edx, 3', 'shl rdx, 4', 'mov dword ptr [rcx+rdx], r8d', 'mov word ptr [rcx+rdx+2], r9w', 'ret']);
  Check('record array: overlapping widths retain raw stores', not Has(T, 'TStorage_p1') and Has(T, 'PInteger(') and Has(T, 'PWord(') and Has(T, 'shl 4') and Has(T, '^ := Cardinal(p3)') and Has(T, '^ := p4'), T);
  Run(['shl rdx, 4', 'mov byte ptr [rcx+rdx], r8b', 'mov dword ptr [rcx+rdx+4], r9d', 'ret']);
  Check('record array: unbounded stride retains raw stores', not Has(T, 'TStorage_p1') and Has(T, 'PByte(') and Has(T, 'PInteger(') and Has(T, 'p2 shl 4') and Has(T, '^ := p3') and Has(T, '^ := Cardinal(p4)'), T);
end;

type
  TProgramTestRoutine = record
    Start: UInt64;
    Is64: Boolean;
    Insns: TAsmInsns;
  end;
  TProgramTestContext = class(TPseudoContext)
  private
    FRoutines: TArray<TProgramTestRoutine>;
  public
    Loads, Params, ReturnContract: Integer;
    constructor Create;
    procedure Add(const AStart: UInt64; const AIs64: Boolean; const ALines: array of string);
    function Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
    function CallConvOf(const AAddress: UInt64): TCallConv; override;
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; override;
  end;

constructor TProgramTestContext.Create;
begin
  inherited Create;
  Params := 6;
  ReturnContract := -1;
  SetRoutineSource(Load);
end;

procedure TProgramTestContext.Add(const AStart: UInt64; const AIs64: Boolean; const ALines: array of string);
var I, N: Integer;
begin
  N := Length(FRoutines);
  SetLength(FRoutines, N + 1);
  FRoutines[N].Start := AStart;
  FRoutines[N].Is64 := AIs64;
  SetLength(FRoutines[N].Insns, Length(ALines));
  for I := 0 to High(ALines) do ParseInsn(AStart + UInt64(I) * 2, 2, ALines[I], FRoutines[N].Insns[I]);
end;

function TProgramTestContext.Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
var I: Integer;
begin
  Inc(Loads);
  AInsns := nil;
  AEnd := 0;
  for I := 0 to High(FRoutines) do
    if (FRoutines[I].Start = AAddress) and (FRoutines[I].Is64 = AIs64) then
    begin
      AInsns := FRoutines[I].Insns;
      AEnd := AAddress + UInt64(Length(AInsns)) * 2;
      Exit(True);
    end;
  Result := False;
end;

function TProgramTestContext.CallConvOf(const AAddress: UInt64): TCallConv;
begin
  Result := ccWin64;
end;

function TProgramTestContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
begin
  Result := inherited RoutineAt(AAddress, AInfo);
  if (AAddress = $1000) and (ReturnContract >= 0) then
  begin
    AInfo.Known := True;
    AInfo.Name := 'ContractCaller';
    AInfo.Source := NameMap;
    AInfo.Returns := ReturnContract;
    Result := True;
  end
  else if AAddress = $7000 then
  begin
    AInfo.Known := True;
    AInfo.Name := 'KnownSlots';
    AInfo.Conv := ccWin64;
    AInfo.ParamCount := Params;
    Result := True;
  end;
end;

procedure TestProgramFlow;
var
  Ctx: TProgramTestContext;
  P: TProgramFlow;
  K: TFlowTypeCandidate;
  S: TFlowCallSummary;
  Insns: TAsmInsns;
  G: TScalarFlow;
  Cfg: TCfg;
  L: TLifter;
  St: TStructurer;
  I, BeforeLoads: Integer;
  V: UInt64;
  T: string;

  procedure OpenCaller(const ALines: array of string; const AIs64: Boolean = True);
  var K: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for K := 0 to High(ALines) do ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, AIs64);
    G := TScalarFlow.Create(Cfg, True, 250000, 1000000, Ctx.ScalarCallAt);
  end;

  procedure CheckCall(const AName: string; const AIndex, AReg: Integer; const AExpected: UInt64);
  begin
    Check(AName, G.CallConstant(AIndex, AReg, V) and (V = AExpected), IntToHex(V, 16));
  end;

  procedure CloseCaller;
  begin
    G.Free;
    Cfg.Free;
  end;

  function Render(const ALines: array of string): string;
  var K: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for K := 0 to High(ALines) do ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True, Ctx);
    try
      L.Run;
      St := TStructurer.Create(L);
      try
        Result := PrintRoutine(L, St.Build, DefaultPrintOptions);
        Check('program: call fact retained', Length(L.Calls) = 1, Result);
      finally
        St.Free;
      end;
    finally
      L.Free;
    end;
  end;

begin
  Ctx := TProgramTestContext.Create;
  try
    Ctx.Add($2000, True, ['mov eax, ecx', 'add eax, edx', 'ret']);
    Ctx.Add($7A00, True, ['cmp rcx, rdx', 'setl al', 'movzx eax, al', 'ret']);
    OpenCaller(['mov rcx, r8', 'call 0x7A00', 'ret']);
    Check('types: imported comparison observes actual caller definition', G.InputTypeEvidence(8).Observed = [tuSignedCompare]);
    Check('types: imported comparison observes unchanged caller argument', G.InputTypeEvidence(RegEdx).Observed = [tuSignedCompare]);
    Check('types: overwritten caller argument not attributed to callee', G.InputTypeEvidence(RegEcx).Observed = []);
    CloseCaller;
    Ctx.Add($7B00, True, ['cmp ecx, edx', 'setl al', 'xor eax, eax', 'ret']);
    Ctx.Add($7C00, True, ['call 0x7B00', 'ret']);
    Ctx.Add($7D00, True, ['lea rax, [rcx+rdx]', 'cmp rax, rdx', 'setl r8b', 'xor r8d, r8d', 'ret']);
    P := TProgramFlow.Create(Ctx.Load, True);
    try
      Check('type summary: independent observations exported', P.Lookup($7B00, True, S) and (S.TypeInputs[RegEcx, 3] = [tuSignedCompare]) and (S.TypeInputs[RegEcx, 4] = []));
      Check('type summary: transitive observations exported', P.Lookup($7C00, True, S) and (S.TypeInputs[RegEcx, 3] = [tuSignedCompare]));
      OpenCaller(['mov rcx, r8', 'call 0x7C00', 'ret']);
      G.Free;
      G := TScalarFlow.Create(Cfg, True, 250000, 1000000, P.Lookup);
      Check('type summary: remapped caller low dword', G.InputSliceTypeEvidence(8, 32, 0).Observed = [tuSignedCompare]);
      Check('type summary: caller full register not narrowed', G.InputTypeEvidence(8).Observed = []);
      Check('type summary: overwritten caller input excluded', G.InputSliceTypeEvidence(RegEcx, 32, 0).Observed = []);
      Check('type summary: unchanged caller argument', G.InputSliceTypeEvidence(RegEdx, 32, 0).Observed = [tuSignedCompare]);
      CloseCaller;
      Check('type summary: computed return carries independent observation', P.Lookup($7D00, True, S) and (S.TypeReturn.Kind = ftSigned) and (S.TypeReturn.Bits = 64));
      OpenCaller(['call 0x7D00', 'ret']);
      G.Free;
      G := TScalarFlow.Create(Cfg, True, 250000, 1000000, P.Lookup);
      K := G.CallReturnRegisterCandidate(0);
      Check('type summary: caller receives computed return evidence', (K.Bits = 64) and (K.Kind = ftSigned));
      Check('type summary: noncall has no return contract', G.CallReturnRegisterCandidate(1).Bits = 0);
      CloseCaller;
      OpenCaller(['call 0x7D00', 'cmp rax, r9', 'setb al', 'ret']);
      G.Free;
      G := TScalarFlow.Create(Cfg, True, 250000, 1000000, P.Lookup);
      K := G.CallReturnRegisterCandidate(0);
      Check('type summary: caller interpretation conflict preserved', K.Kind = ftMixedInteger);
      CloseCaller;
      OpenCaller(['call 0x7E00', 'ret']);
      G.Free;
      G := TScalarFlow.Create(Cfg, True, 250000, 1000000, P.Lookup);
      Check('type summary: unresolved call has no typed return', G.CallReturnRegisterCandidate(0).Bits = 0);
      CloseCaller;
    finally
      P.Free;
    end;
    Ctx.Add($2100, True, ['call 0x2000', 'inc eax', 'ret']);
    Ctx.Add($2200, True, ['test ecx, ecx', 'jz 0x2208', 'mov eax, 9', 'ret', 'mov eax, 9', 'ret']);
    Ctx.Add($2300, True, ['test ecx, ecx', 'jz 0x2308', 'mov eax, 9', 'ret', 'mov eax, 10', 'ret']);
    Ctx.Add($2400, True, ['mov eax, ecx', 'adc eax, edx', 'ret']);
    Ctx.Add($2500, True, ['mov ah, 0x56', 'ret']);
    Ctx.Add($2600, True, ['call 0x2600', 'ret']);
    Ctx.Add($2700, True, ['call 0x2800', 'ret']);
    Ctx.Add($2800, True, ['call 0x2700', 'ret']);
    Ctx.Add($2900, True, ['mov eax, [rcx]', 'ret']);
    Ctx.Add($2A00, True, ['mov [rcx], eax', 'ret']);
    Ctx.Add($2B00, True, ['mov ebx, 7', 'ret']);
    Ctx.Add($2C00, True, ['mov eax, 7', 'ret 8']);
    Ctx.Add($2D00, True, ['dec ecx', 'jnz 0x2D00', 'ret']);
    Ctx.Add($2E00, True, ['jmp 0x2E03', 'ret']);
    Ctx.Add($2F00, True, ['mov eax, 7']);
    Ctx.Add($3000, False, ['xor eax, edx', 'ret']);
    Ctx.Add($3100, True, ['call rax', 'ret']);
    Ctx.Add($3200, True, ['stc', 'ret']);
    Ctx.Add($3300, True, ['mov eax, 7', 'ret']);
    Ctx.Add($3400, True, ['mov rsp, rax', 'ret']);
    Ctx.Add($3500, True, ['mov eax, 7', 'jmp 0x5500']);
    Ctx.Add($3600, True, ['lea eax, [rcx+rdx*4-7]', 'ret']);
    Ctx.Add($3700, True, ['lea rax, [ecx+edx*2+9]', 'ret']);
    Ctx.Add($3800, True, ['lea rax, [rip+9]', 'ret']);
    Ctx.Add($3900, True, ['lea rax, [rcx+unknown]', 'ret']);
    Ctx.Add($3A00, True, ['lea rax, [rcx+edx*2]', 'ret']);
    Ctx.Add($3B00, True, ['lea rax, [rsp+8]', 'ret']);
    for I := 0 to 8 do Ctx.Add($A000 + UInt64(I) * $100, True, ['call 0x' + IntToHex($A100 + UInt64(I) * $100, 4), 'ret']);
    Ctx.Add($A900, True, ['mov eax, 7', 'ret']);
    Check('program: deep first lookup respects depth budget', not Ctx.ScalarCallAt($A000, True, S));
    Check('program: depth-limited lookup is not a permanent negative', Ctx.ScalarCallAt($A700, True, S));
    OpenCaller(['call 0xA700', 'ret']);
    CheckCall('program: later bounded call recovers result', 0, RegEax, 7);
    CloseCaller;
    Check('program: newly cached tail permits root lookup', Ctx.ScalarCallAt($A000, True, S));
    Ctx.Add($B000, True, ['endbr64', 'mov eax, ecx', 'imul eax, eax, 13', 'ret']);
    Ctx.Add($B100, True, ['mov eax, ecx', 'bswap eax', 'ret']);
    Ctx.Add($B200, True, ['mov eax, ecx', 'cdqe', 'ret']);
    Ctx.Add($B300, True, ['mov eax, ecx', 'xchg al, ah', 'ret']);
    Ctx.Add($B400, True, ['mov eax, ecx', 'bts eax, 5', 'ret']);
    Ctx.Add($B500, True, ['mov eax, ecx', 'pause', 'ret']);
    Ctx.Add($B600, True, ['mov eax, ecx', 'mov edx, 7', 'div edx', 'ret']);
    Ctx.Add($B700, True, ['mov eax, ecx', 'std', 'ret']);
    Ctx.Add($B800, True, ['mov eax, ecx', 'lahf', 'ret']);
    Ctx.Add($B900, True, ['mov eax, ecx', 'imul eax, dword ptr [rdx], 13', 'ret']);
    OpenCaller(['mov ecx, 17', 'call 0xB000', 'ret']);
    CheckCall('program: CET entry and immediate multiply', 1, RegEax, 221);
    CheckCall('program: multiply carry proved clear', 1, FlowCF, 0);
    CheckCall('program: multiply overflow proved clear', 1, FlowOF, 0);
    Check('program: multiply ZF still undefined', not G.CallConstant(1, FlowZF, V));
    CloseCaller;
    OpenCaller(['mov ecx, 0x1234', 'stc', 'call 0xB100', 'ret']);
    CheckCall('program: byte swap result', 2, RegEax, $34120000);
    CheckCall('program: byte swap preserves carry', 2, FlowCF, 1);
    CloseCaller;
    OpenCaller(['mov ecx, 0x80000000', 'call 0xB200', 'ret']);
    CheckCall('program: implicit sign extension', 1, RegEax, UInt64($FFFFFFFF80000000));
    CloseCaller;
    OpenCaller(['mov ecx, 0x1234', 'call 0xB300', 'ret']);
    CheckCall('program: register lane exchange', 1, RegEax, $3412);
    CloseCaller;
    OpenCaller(['mov ecx, 1', 'call 0xB400', 'ret']);
    CheckCall('program: bit change result', 1, RegEax, 33);
    CheckCall('program: bit change carry', 1, FlowCF, 0);
    CloseCaller;
    OpenCaller(['mov ecx, 7', 'stc', 'call 0xB500', 'ret']);
    CheckCall('program: pause result', 2, RegEax, 7);
    CheckCall('program: pause preserves carry', 2, FlowCF, 1);
    CloseCaller;
    for I := $B600 to $B900 do
      if I mod $100 = 0 then Check('program: excluded effects ' + IntToHex(I, 4), not Ctx.ScalarCallAt(I, True, S));
    Check('program: scalar summary available', Ctx.ScalarCallAt($2000, True, S));
    Check('program: input dependencies ECX EDX', (S.InputMask and 6) = 6);
    BeforeLoads := Ctx.Loads;
    Check('program: summary cache hit', Ctx.ScalarCallAt($2000, True, S) and (Ctx.Loads = BeforeLoads));
    Check('program: architecture mismatch rejected', not Ctx.ScalarCallAt($2000, False, S));
    for I := $2600 to $2F00 do
      if I mod $100 = 0 then Check('program: unsafe summary rejected ' + IntToHex(I, 4), not Ctx.ScalarCallAt(I, True, S));
    Check('program: indirect call rejected', not Ctx.ScalarCallAt($3100, True, S));
    Check('program: stack pointer change rejected', not Ctx.ScalarCallAt($3400, True, S));
    Check('program: outside branch rejected', not Ctx.ScalarCallAt($3500, True, S));
    Check('program: absent target rejected', not Ctx.ScalarCallAt($9000, True, S));
    BeforeLoads := Ctx.Loads;
    Check('program: negative lookup cached', not Ctx.ScalarCallAt($9000, True, S) and (Ctx.Loads = BeforeLoads));
    OpenCaller(['mov ecx, 17', 'mov edx, 25', 'call 0x2000', 'ret']);
    CheckCall('program: caller values substituted', 2, RegEax, 42);
    CheckCall('program: arithmetic carry', 2, FlowCF, 0);
    CheckCall('program: arithmetic zero', 2, FlowZF, 0);
    CloseCaller;
    OpenCaller(['mov ecx, 17', 'mov edx, 25', 'call 0x2100', 'ret']);
    CheckCall('program: nested call composition', 2, RegEax, 43);
    CloseCaller;
    OpenCaller(['call 0x2200', 'ret']);
    CheckCall('program: equal values across returns', 0, RegEax, 9);
    CloseCaller;
    OpenCaller(['call 0x2300', 'ret']);
    Check('program: conflicting returns not constant', not G.CallConstant(0, RegEax, V));
    CloseCaller;
    OpenCaller(['mov ecx, 17', 'mov edx, 25', 'stc', 'call 0x2400', 'ret']);
    CheckCall('program: input carry passed to ADC', 3, RegEax, 43);
    CloseCaller;
    OpenCaller(['mov eax, 0x1234', 'call 0x2500', 'ret']);
    CheckCall('program: partial register across call', 1, RegEax, $5634);
    CloseCaller;
    OpenCaller(['mov eax, 17', 'mov edx, 25', 'call 0x3000', 'ret'], False);
    CheckCall('program: x86 scalar call', 2, RegEax, 8);
    CloseCaller;
    OpenCaller(['xor eax, eax', 'call 0x3200', 'ret']);
    CheckCall('program: callee sets carry', 1, FlowCF, 1);
    CheckCall('program: callee preserves zero', 1, FlowZF, 1);
    CloseCaller;
    OpenCaller(['mov eax, 7', 'call 0x2600', 'ret']);
    Check('program: rejected call kills stale result', not G.CallConstant(1, RegEax, V));
    CloseCaller;
    OpenCaller(['sub rsp, 32', 'mov dword ptr [rsp+8], 7', 'call 0x3300', 'mov eax, dword ptr [rsp+8]', 'add rsp, 32', 'ret']);
    Check('program: memory invalidated across call', not G.MemoryConstant(3, 32, V));
    CloseCaller;
    OpenCaller(['mov ecx, 17', 'mov edx, 25', 'stc', 'call 0x3600', 'ret']);
    CheckCall('program: scaled LEA and signed displacement', 3, RegEax, 110);
    CheckCall('program: LEA preserves carry', 3, FlowCF, 1);
    CloseCaller;
    OpenCaller(['mov ecx, 1', 'shl rcx, 32', 'mov edx, 3', 'call 0x3700', 'ret']);
    CheckCall('program: address-size override zero extends', 3, RegEax, 15);
    CloseCaller;
    for I := $3800 to $3B00 do
      if I mod $100 = 0 then Check('program: unsupported LEA rejected ' + IntToHex(I, 4), not Ctx.ScalarCallAt(I, True, S));
    T := Render(['mov ecx, 17', 'mov edx, 25', 'jmp 0x1006', 'call 0x2000', 'add eax, 1', 'ret']);
    Check('program: cross-block argument dependencies', Has(T, 'Sub_00002000($11, $19)'), T);
    Check('program: lifted result uses proof', Has(T, 'Result := $2B'), T);
    T := Render(['mov ecx, 1', 'mov edx, 2', 'mov r8d, 3', 'mov r9d, 4', 'call 0x7000', 'ret']);
    Check('program: explicit six-slot prototype preserves missing slots', Has(T, 'KnownSlots(1, 2, 3, 4, <arg_5 unknown>, <arg_6 unknown>)'), T);
    Ctx.Params := 0;
    T := Render(['mov ecx, 1', 'call 0x7000', 'ret']);
    Check('program: explicit zero-argument prototype', Has(T, 'KnownSlots()'), T);
    Ctx.ReturnContract := 1;
    T := Render(['call 0x3300', 'ret']);
    Check('program: explicit return contract recovers call-only wrapper', Has(T, 'Result := 7'), T);
    T := Render(['call 0x9000', 'ret']);
    Check('program: explicit return contract retains unresolved call result', Has(T, 'Result := Sub_00009000('), T);
    Ctx.ReturnContract := 0;
    T := Render(['call 0x3300', 'mov eax, 7', 'ret']);
    Check('program: explicit procedure contract avoids invented result', not Has(T, 'Result :='), T);
  finally
    Ctx.Free;
  end;
end;


procedure TestDominance;
var
  Graph, RefGraph: TControlGraph;
  ForwardTree, PostTree: TDominanceTree;
  Reachable: TArray<Boolean>;
  ForwardExpected, PostExpected: TArray<TArray<Boolean>>;
  State: UInt64;
  N, CaseIndex, I, J, K, M, Expected, Count: Integer;
  AllGood, PostGood, ParentGood: Boolean;

  function RandomBelow(const AMax: Integer): Integer;
  begin
    State := (State * 1664525 + 1013904223) and $FFFFFFFF;
    Result := Integer((State shr 8) mod UInt64(AMax));
  end;

  procedure AddEdge(var G: TControlGraph; const A, B: Integer);
  begin
    SetLength(G[A], Length(G[A]) + 1);
    G[A][High(G[A])] := B;
  end;

  function Reaches(const G: TControlGraph; const AStart, ATarget, ABlocked: Integer): Boolean;
  var
    Seen: TArray<Boolean>;
    Queue: TArray<Integer>;
    Head, Tail, B, P, X: Integer;
  begin
    Result := False;
    if AStart = ABlocked then Exit;
    SetLength(Seen, Length(G));
    SetLength(Queue, Length(G));
    Head := 0; Tail := 1;
    Queue[0] := AStart; Seen[AStart] := True;
    while Head < Tail do
    begin
      B := Queue[Head]; Inc(Head);
      if B = ATarget then Exit(True);
      for X := 0 to High(G[B]) do
      begin
        P := G[B][X];
        if (P = ABlocked) or Seen[P] then Continue;
        Seen[P] := True; Queue[Tail] := P; Inc(Tail);
      end;
    end;
  end;

begin
  State := 1801;
  Count := 0; AllGood := True; PostGood := True; ParentGood := True;
  for CaseIndex := 0 to 1023 do
  begin
    N := 1 + RandomBelow(24);
    Graph := nil; SetLength(Graph, N);
    for I := 0 to N - 1 do
      for J := 0 to N - 1 do
        if RandomBelow(100) < 8 + CaseIndex mod 24 then AddEdge(Graph, I, J);
    SetLength(Reachable, N);
    for I := 0 to N - 1 do Reachable[I] := Reaches(Graph, 0, I, -1);
    if not ComputeDominance(Graph, 0, ForwardTree) or not ComputePostDominance(Graph, Reachable, PostTree) then
    begin
      AllGood := False; PostGood := False; Continue;
    end;
    RefGraph := nil; SetLength(RefGraph, N + 1);
    for I := 0 to N - 1 do
      if Reachable[I] then
      begin
        RefGraph[I] := Copy(Graph[I], 0, Length(Graph[I]));
        M := 0;
        for J := 0 to N - 1 do
          if Reachable[J] and (Length(Graph[J]) = 0) and Reaches(Graph, I, J, -1) then Inc(M);
        if (Length(Graph[I]) = 0) or (M = 0) then AddEdge(RefGraph, I, N);
      end;
    SetLength(ForwardExpected, N, N);
    SetLength(PostExpected, N + 1, N + 1);
    for I := 0 to N - 1 do
      for J := 0 to N - 1 do
      begin
        ForwardExpected[I][J] := Reachable[I] and Reachable[J] and not Reaches(Graph, 0, J, I);
        if ForwardTree.Dominates(I, J) <> ForwardExpected[I][J] then AllGood := False;
        Inc(Count);
      end;
    for I := 0 to N do
      for J := 0 to N do
      begin
        PostExpected[I][J] := ((I = N) or Reachable[I]) and ((J = N) or Reachable[J]) and not Reaches(RefGraph, J, N, I);
        if PostTree.Dominates(I, J) <> PostExpected[I][J] then PostGood := False;
        Inc(Count);
      end;
    for I := 0 to N - 1 do
    begin
      Expected := -1;
      if I = 0 then Expected := 0
      else if Reachable[I] then
        for J := 0 to N - 1 do
          if (J <> I) and ForwardExpected[J][I] then
          begin
            M := 0;
            for K := 0 to N - 1 do
              if (K <> I) and ForwardExpected[K][I] and not ForwardExpected[K][J] then Inc(M);
            if M = 0 then Expected := J;
          end;
      if ForwardTree.Parent[I] <> Expected then ParentGood := False;
      Expected := -1;
      if Reachable[I] then
        for J := 0 to N do
          if (J <> I) and PostExpected[J][I] then
          begin
            M := 0;
            for K := 0 to N do
              if (K <> I) and PostExpected[K][I] and not PostExpected[K][J] then Inc(M);
            if M = 0 then Expected := J;
          end;
      if PostTree.Parent[I] <> Expected then ParentGood := False;
    end;
    if PostTree.Parent[N] <> N then ParentGood := False;
  end;
  Check('dominance: independent blocked-vertex reachability reference', AllGood);
  Check('post-dominance: independent synthetic-exit reference', PostGood);
  Check('dominance: exact immediate parents', ParentGood);
  WriteLn('dominance oracle: 1024 graphs, ', Count, ' pairwise comparisons');
  N := 50000; Graph := nil; SetLength(Graph, N); SetLength(Reachable, N);
  for I := 0 to N - 1 do
  begin
    Reachable[I] := True;
    if I + 1 < N then AddEdge(Graph, I, I + 1);
  end;
  Check('dominance: 50000-block chain', ComputeDominance(Graph, 0, ForwardTree) and ForwardTree.Dominates(0, N - 1) and (ForwardTree.Parent[N - 1] = N - 2));
  Check('post-dominance: 50000-block chain', ComputePostDominance(Graph, Reachable, PostTree) and PostTree.Dominates(N - 1, 0) and (PostTree.Parent[0] = 1));
  AddEdge(Graph, N - 1, 0);
  Check('post-dominance: nonterminating 50000-block cycle', ComputePostDominance(Graph, Reachable, PostTree) and (PostTree.Parent[0] = N) and (PostTree.Parent[N - 1] = N));
end;

procedure TestReturnDataFlow;
var
  Insns: TAsmInsns;
  G: TCfg;
  I: Integer;

  procedure Expect(const AName: string; const ALines: array of string; const AReturns, ALow: Boolean);
  var K: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for K := 0 to High(ALines) do ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]);
    G := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, True);
    try
      Check(AName, (G.ReturnsValue = AReturns) and (G.LowReturn = ALow));
    finally
      G.Free;
    end;
  end;

begin
  Expect('return flow: mixed partial/full paths retain full register', ['test ecx, ecx', 'jz 0x1008', 'mov eax, 0x1234', 'jmp 0x100A', 'mov al, 7', 'ret'], True, False);
  Expect('return flow: partial-only paths', ['test ecx, ecx', 'jz 0x1008', 'mov al, 6', 'jmp 0x100A', 'mov al, 7', 'ret'], True, True);
  Expect('return flow: call-only wrapper still unknown', ['call 0x2000', 'ret'], False, False);
  Expect('return flow: call and partial paths retain full register', ['test ecx, ecx', 'jz 0x1008', 'call 0x2000', 'jmp 0x100A', 'mov al, 7', 'ret'], True, False);
  Expect('return flow: unreachable predecessor does not invent return', ['jmp 0x1004', 'mov eax, 7', 'ret'], False, False);
  SetLength(Insns, 34);
  ParseInsn($1000, 2, 'mov eax, 7', Insns[0]);
  for I := 1 to 32 do ParseInsn($1000 + UInt64(I) * 2, 2, 'jmp 0x' + IntToHex($1000 + UInt64(I + 1) * 2, 4), Insns[I]);
  ParseInsn($1042, 2, 'ret', Insns[33]);
  G := TCfg.Create(Insns, $1000, $1044, True);
  try
    Check('return flow: definition survives 32 control-flow edges', G.ReturnsValue and not G.LowReturn);
  finally
    G.Free;
  end;
end;



procedure TestLogicalFillAndByteSwap;
var
  Insns: TAsmInsns;
  L: TLifter;
  G: TScalarFlow;
  E: TExpr;
  V: UInt64;
  Reads, Writes: Cardinal;
  I: Integer;
  procedure Open(const ALines: array of string; const AIs64: Boolean);
  var K: Integer;
  begin
    SetLength(Insns, Length(ALines));
    for K := 0 to High(Insns) do ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, AIs64, nil);
    L.Run;
    G := TScalarFlow.Create(L.Cfg, True);
  end;
  procedure Close;
  begin
    G.Free;
    L.Free;
  end;
  procedure CheckValue(const AName: string; const AExpected: UInt64; const AParamCount: Integer);
  begin
    E := L.Blocks[L.Cfg.BlockCount - 1].ReturnValue;
    Check(AName + ': local value', IsConst(E) and (UInt64(E.Value) = AExpected), ExprText(E));
    Check(AName + ': parameters', L.Params.Count = AParamCount, IntToStr(L.Params.Count));
    Check(AName + ': SSA value', (G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) = fvConstant) and (V = AExpected), IntToHex(V, 16));
  end;
  procedure CheckFlags(const AName: string; const ASign, AZero: Boolean);
  var F: Integer;
  begin
    for F := FlowCF to FlowPF do
    begin
      I := 0;
      if F = FlowSF then I := Ord(ASign)
      else if F = FlowZF then I := Ord(AZero)
      else if F = FlowPF then I := 1;
      Check(AName + ': SSA flag ' + IntToStr(F), (G.ValueOf(G.BeforeVersion(High(Insns), F), V) = fvConstant) and (V = UInt64(I)), IntToHex(V, 16));
    end;
  end;
begin
  Open(['or rcx, 0xffffffffffffffff', 'mov rax, rcx', 'ret'], True);
  CheckValue('fill qword OR', High(UInt64), 0);
  CheckFlags('fill qword OR', True, False);
  InsnRegEffects(Insns[0], True, Reads, Writes);
  Check('fill qword OR: no incoming register read', (Reads = 0) and (Writes = 2));
  Close;
  Open(['or ecx, -1', 'mov rax, rcx', 'ret'], True);
  CheckValue('fill dword OR zero extends', $FFFFFFFF, 0);
  CheckFlags('fill dword OR', True, False);
  Close;
  Open(['and rcx, 0', 'mov rax, rcx', 'ret'], True);
  CheckValue('fill qword AND', 0, 0);
  CheckFlags('fill qword AND', False, True);
  Close;
  Open(['mov rcx, 0x1122334455667788', 'or ch, 0xff', 'mov rax, rcx', 'ret'], True);
  CheckValue('fill high byte OR', $112233445566FF88, 0);
  CheckFlags('fill high byte OR', True, False);
  Close;
  Open(['mov rcx, 0x1122334455667788', 'and cx, 0', 'mov rax, rcx', 'ret'], True);
  CheckValue('fill word AND', $1122334455660000, 0);
  CheckFlags('fill word AND', False, True);
  Close;
  Open(['or cl, -1', 'mov rax, rcx', 'ret'], True);
  Check('partial fill retains incoming full register', L.Params.Count = 1);
  Check('partial fill retains unknown upper bits', G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) <> fvConstant);
  CheckFlags('partial fill flags independent of unknown upper bits', True, False);
  Close;
  Open(['or rcx, 0x7fffffff', 'mov rax, rcx', 'ret'], True);
  Check('non-full OR retains input', L.Params.Count = 1);
  Check('non-full OR remains unknown', G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) <> fvConstant);
  Close;
  Open(['or ecx, -1', 'mov eax, ecx', 'ret'], False);
  CheckValue('fill x86 dword', $FFFFFFFF, 0);
  CheckFlags('fill x86 dword', True, False);
  Close;
  Open(['mov rax, qword ptr [rcx]', 'or rax, -1', 'ret'], True);
  E := L.Blocks[0].ReturnValue;
  Check('fill retains volatile prior load', (E <> nil) and E.Volatile and (E.Kind = xBin) and (E.A.Kind = xDeref), ExprText(E));
  Close;
  Open(['or qword ptr [rcx], -1', 'ret'], True);
  InsnRegEffects(Insns[0], True, Reads, Writes);
  Check('memory OR retains address read', (Reads and 2) <> 0);
  Close;
  Open(['mov rax, 0x1122334455667788', 'bswap rax', 'ret'], True);
  CheckValue('bswap qword constant', UInt64($8877665544332211), 0);
  Close;
  Open(['mov rax, 0x1122334455667788', 'bswap eax', 'ret'], True);
  CheckValue('bswap dword zero extends', $88776655, 0);
  Close;
  Open(['mov eax, 0x12345678', 'bswap eax', 'ret'], False);
  CheckValue('bswap x86 constant', $78563412, 0);
  Close;
  Open(['bswap rcx', 'mov rax, rcx', 'ret'], True);
  E := L.Blocks[0].ReturnValue;
  Check('bswap symbolic qword intrinsic', (E <> nil) and (E.Kind = xCall) and (E.Name = 'ByteSwap') and (Length(E.Args) = 2) and (E.Args[0].Name = 'p1') and IsConst(E.Args[1]) and (E.Args[1].Value = 64), ExprText(E));
  Check('bswap symbolic result is pure', (E <> nil) and not E.SideEffect and not E.Volatile);
  Close;
  Open(['mov rax, qword ptr [rcx]', 'bswap rax', 'ret'], True);
  E := L.Blocks[0].ReturnValue;
  Check('bswap memory-origin expression retained once', (E <> nil) and (E.Kind = xCall) and (Length(E.Args) = 2) and E.Volatile and (E.Args[0].Kind = xDeref), ExprText(E));
  Close;
  Open(['stc', 'bswap rcx', 'mov eax, 0', 'setb al', 'ret'], True);
  E := L.Blocks[0].ReturnValue;
  Check('bswap preserves carry flag', (E <> nil) and (Pos('undefined', ExprText(E)) = 0), ExprText(E));
  Check('bswap preserves SSA carry flag', (G.ValueOf(G.BeforeVersion(High(Insns), RegEax), V) = fvConstant) and (V = 1));
  Close;
  Open(['bswap cx', 'mov rax, rcx', 'ret'], True);
  E := L.Blocks[0].ReturnValue;
  Check('unsupported word bswap not modeled', Pos('ByteSwap', ExprText(E)) = 0, ExprText(E));
  Close;
end;

procedure TestMicroIR;
const
  Widths: array[0..4] of Integer = (8, 8, 16, 32, 64);
  Dests: array[0..4] of string = ('al', 'ah', 'ax', 'eax', 'rax');
  Sources: array[0..4] of string = ('cl', 'ch', 'cx', 'ecx', 'rcx');
  BinaryOps: array[0..8] of string = ('add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb', 'cmp', 'test');
  UnaryOps: array[0..3] of string = ('inc', 'dec', 'neg', 'not');
  Shifts: array[0..3] of string = ('shl', 'sal', 'shr', 'sar');
  BitOps: array[0..3] of string = ('bt', 'bts', 'btr', 'btc');
  Counts: array[0..4] of string = ('popcnt', 'lzcnt', 'tzcnt', 'bsf', 'bsr');
var
  P, Q: TMicroProgram;
  Ins: TAsmInsn;
  I, J, K, N, Mode: Integer;
  Cnd: TMicroCondition;
  D, S: string;
  Seen: set of TMicroFlag;

  procedure Supported(const AText: string; const AMode: Integer);
  begin
    Check('MicroIR lift ' + IntToStr(AMode) + ' ' + AText,
      ParseInsn($1000, 3, AText, Ins) and TryLiftMicroIR(Ins, AMode, P) and ValidateMicroIR(P) and
      (P.Address = $1000) and (P.Size = 3) and (P.Width = AMode));
  end;

  procedure Unsupported(const AText: string; const AMode: Integer);
  begin
    ParseInsn($1000, 3, AText, Ins);
    Check('MicroIR conservative fallback ' + AText, not TryLiftMicroIR(Ins, AMode, P) and (P.Count = 0));
  end;

  function LastWrite: Integer;
  var L: Integer;
  begin
    Result := 0;
    for L := 1 to P.Count do if P.Ops[L].Kind = miWriteReg then Result := L;
  end;

begin
  for Mode := 1 to 2 do
    for I := Low(Widths) to High(Widths) do
    begin
      if Widths[I] > Mode * 32 then Continue;
      D := Dests[I]; S := Sources[I];
      Supported('mov ' + D + ', ' + S, Mode * 32);
      Supported('mov ' + D + ', -1', Mode * 32);
      Supported('xchg ' + D + ', ' + S, Mode * 32);
      for J := Low(BinaryOps) to High(BinaryOps) do
      begin
        Supported(BinaryOps[J] + ' ' + D + ', ' + S, Mode * 32);
        Supported(BinaryOps[J] + ' ' + D + ', 1', Mode * 32);
        Supported(BinaryOps[J] + ' ' + D + ', ' + D, Mode * 32);
      end;
      for J := Low(UnaryOps) to High(UnaryOps) do Supported(UnaryOps[J] + ' ' + D, Mode * 32);
      for J := Low(Shifts) to High(Shifts) do
      begin
        Supported(Shifts[J] + ' ' + D, Mode * 32);
        Supported(Shifts[J] + ' ' + D + ', cl', Mode * 32);
        Supported(Shifts[J] + ' ' + D + ', 0', Mode * 32);
        Supported(Shifts[J] + ' ' + D + ', 255', Mode * 32);
      end;
      if Widths[I] <> 8 then
      begin
        Supported('imul ' + D + ', ' + S, Mode * 32);
        Supported('imul ' + D + ', ' + S + ', -3', Mode * 32);
        Supported('movzx ' + D + ', ch', Mode * 32);
        Supported('movsx ' + D + ', ch', Mode * 32);
        for J := Low(BitOps) to High(BitOps) do
        begin
          Supported(BitOps[J] + ' ' + D + ', ' + S, Mode * 32);
          Supported(BitOps[J] + ' ' + D + ', 255', Mode * 32);
        end;
        for J := Low(Counts) to High(Counts) do Supported(Counts[J] + ' ' + D + ', ' + S, Mode * 32);
      end;
    end;
  for Cnd := Low(TMicroCondition) to High(TMicroCondition) do
  begin
    Supported('set' + MicroConditions[Cnd] + ' ah', 64);
    Supported('cmov' + MicroConditions[Cnd] + ' rax, rcx', 64);
    Supported('j' + MicroConditions[Cnd] + ' 0x1234', 64);
    Check('MicroIR conditional target ' + MicroConditions[Cnd], (P.Count > 0) and (P.Ops[P.Count].Kind = miBranch) and (P.Ops[P.Count].Value = $1234));
  end;
  Supported('jmp 0x1234', 32);
  Check('MicroIR direct target', (P.Count = 1) and (P.Ops[1].Kind = miJump) and (P.Ops[1].Value = $1234));
  Supported('nop', 64); Supported('clc', 32); Supported('stc', 64); Supported('cmc', 64);
  Supported('cbw', 32); Supported('cwde', 32); Supported('cdqe', 64);
  Supported('cwd', 32); Supported('cdq', 32); Supported('cqo', 64);
  Supported('movsxd rax, ecx', 64); Supported('bswap eax', 32); Supported('bswap rax', 64);
  Supported('movabs rax, 0x100000000', 64);
  Supported('mov eax, ecx', 64);
  N := LastWrite;
  Check('MicroIR dword write clears upper bits', (N > 0) and (P.Ops[N].WriteMode = mwZeroUpper));
  Q := P; Q.Ops[N].WriteMode := mwPreserve;
  Check('MicroIR verifier rejects wrong dword write', not ValidateMicroIR(Q));
  Q := P; Q.Ops[N].Left := N;
  Check('MicroIR verifier rejects forward dependency', not ValidateMicroIR(Q));
  Q := P; Q.Ops[1].Left := -1;
  Check('MicroIR verifier rejects negative dependency', not ValidateMicroIR(Q));
  Q := P; Q.Ops[N].Bits := 16;
  Check('MicroIR verifier rejects width mismatch', not ValidateMicroIR(Q));
  Q := P; Q.Count := MicroOpLimit + 1;
  Check('MicroIR verifier rejects excess operations', not ValidateMicroIR(Q));
  Supported('mov ah, ch', 64);
  N := LastWrite;
  Check('MicroIR high byte slices and preserve mode', (P.Ops[1].Offset = 8) and (N > 0) and (P.Ops[N].Offset = 8) and (P.Ops[N].WriteMode = mwPreserve));
  Q := P; Q.Ops[1].Reg := 8;
  Check('MicroIR verifier rejects nonexistent high byte', not ValidateMicroIR(Q));
  Supported('inc ecx', 64);
  Seen := [];
  for I := 1 to P.Count do if P.Ops[I].Kind = miFlagCompute then Include(Seen, P.Ops[I].Flag);
  Check('MicroIR INC preserves CF explicitly', Seen = [mfZero, mfSign, mfOverflow, mfParity]);
  Supported('adc eax, ecx', 64);
  N := 0;
  for I := 1 to P.Count do if P.Ops[I].Kind = miCarryAdd then N := I;
  Check('MicroIR ADC has entry carry dependency', (N > 0) and (P.Ops[N].Third > 0) and (P.Ops[P.Ops[N].Third].Kind = miReadFlag) and (P.Ops[P.Ops[N].Third].Flag = mfCarry));
  Supported('shl eax, cl', 64);
  Seen := [];
  for I := 1 to P.Count do if P.Ops[I].Kind = miFlagCompute then
  begin
    J := P.Ops[I].Third;
    if (J > 0) and (P.Ops[J].Kind = miReadFlag) and (P.Ops[J].Flag = P.Ops[I].Flag) then Include(Seen, P.Ops[I].Flag);
  end;
  Check('MicroIR zero-count shift preserves incoming flags', Seen = [mfCarry, mfZero, mfSign, mfOverflow, mfParity]);
  for I := 1 to P.Count do if P.Ops[I].Kind = miFlagCompute then
  begin
    Q := P; Q.Ops[I].Third := 0;
    Check('MicroIR verifier rejects lost prior shift flag', not ValidateMicroIR(Q)); Break;
  end;
  Supported('cmovle eax, ecx', 64);
  N := 0;
  for I := 1 to P.Count do if P.Ops[I].Kind = miCondition then N := I;
  Check('MicroIR compound condition has three explicit flag inputs', (N > 0) and (P.Ops[N].Left > 0) and (P.Ops[N].Right > 0) and (P.Ops[N].Third > 0));
  Q := P; Q.Ops[N].Third := Q.Ops[N].Left;
  Check('MicroIR verifier rejects wrong condition flag', not ValidateMicroIR(Q));
  Supported('imul eax, ecx', 64);
  Seen := [];
  for I := 1 to P.Count do if P.Ops[I].Kind = miFlagUnknown then Include(Seen, P.Ops[I].Flag);
  Check('MicroIR multiplication leaves only undefined flags unknown', Seen = [mfZero, mfSign, mfParity]);
  Seen := [];
  for I := 1 to P.Count do if P.Ops[I].Kind = miMulFlag then Include(Seen, P.Ops[I].Flag);
  Check('MicroIR multiplication computes CF and OF', Seen = [mfCarry, mfOverflow]);
  Supported('xchg al, ah', 64);
  Check('MicroIR exchange reads both entry slices before writing', (P.Count = 4) and (P.Ops[1].Kind = miReadReg) and (P.Ops[2].Kind = miReadReg) and (P.Ops[3].Left = 2) and (P.Ops[4].Left = 1));
  Supported('movzx eax, cl', 64);
  N := LastWrite;
  Check('MicroIR explicit zero extension', (N > 0) and (P.Ops[P.Ops[N].Left].Kind = miZeroExtend));
  Supported('mov eax, dword ptr [rcx]', 64);
  Supported('mov dword ptr [rcx], eax', 64);
  Supported('lea rax, [rcx+rdx]', 64);
  Unsupported('mov eax, esp', 32);
  Unsupported('mov rbp, rax', 64);
  Unsupported('call 0x1234', 64); Unsupported('ret', 64);
  Supported('jmp rax', 64); Unsupported('jrcxz 0x1234', 64);
  Unsupported('addps xmm0, xmm1', 64); Supported('div ecx', 64);
  Check('MicroIR division retains legacy SSA route', P.ReferenceOnly and not P.SummarySafe and not P.Lowerable);
  Unsupported('mov rax, rcx', 32); Unsupported('mov sil, al', 32);
  Unsupported('add eax, cl', 64); Unsupported('shl eax, dl', 64);
  Unsupported('mov ah, ax', 64); Unsupported('cdqe', 32);
  Supported('add eax, ecx', 64);
  Ins.Prefix := 'lock';
  Check('MicroIR rejects unmodeled prefix', not TryLiftMicroIR(Ins, 64, P) and (P.Count = 0));
  Ins.Prefix := ''; Ins.Size := 0;
  Check('MicroIR rejects missing instruction extent', not TryLiftMicroIR(Ins, 64, P) and (P.Count = 0));
end;

procedure TestMicroIRMemory;
const
  Widths: array[0..3] of Integer = (8, 16, 32, 64);
  Sizes: array[0..3] of string = ('byte', 'word', 'dword', 'qword');
  Regs: array[0..3] of string = ('al', 'ax', 'eax', 'rax');
  BinaryOps: array[0..6] of string = ('add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb');
  UnaryOps: array[0..3] of string = ('inc', 'dec', 'neg', 'not');
var
  P, Q: TMicroProgram;
  Ins: TAsmInsn;
  Mode, I, J, K, L, N, W: Integer;
  Mem, R: string;
  Flags: set of TMicroFlag;

  function Count(const AKind: TMicroKind): Integer;
  var K: Integer;
  begin
    Result := 0;
    for K := 1 to P.Count do if P.Ops[K].Kind = AKind then Inc(Result);
  end;

  procedure Supported(const AText: string; const AMode, ALoad, AStore: Integer; const ABridge: Boolean = True);
  begin
    Check('MicroIR memory ' + IntToStr(AMode) + ' ' + AText,
      ParseInsn($1000, 3, AText, Ins) and TryLiftMicroIR(Ins, AMode, P) and ValidateMicroIR(P) and P.HasMemory and
      (P.MemoryBridge = ABridge) and not P.SummarySafe and not P.Lowerable and (P.Ops[1].Kind = miAddress) and
      (Count(miLoad) = ALoad) and (Count(miStore) = AStore));
  end;

  procedure Unsupported(const AText: string; const AMode: Integer);
  begin
    ParseInsn($1000, 3, AText, Ins);
    Check('MicroIR memory fallback ' + AText, not TryLiftMicroIR(Ins, AMode, P) and (P.Count = 0));
  end;

begin
  for Mode := 32 to 64 do
  begin
    if (Mode <> 32) and (Mode <> 64) then Continue;
    for I := Low(Widths) to High(Widths) do
    begin
      W := Widths[I]; if W > Mode then Continue;
      if Mode = 32 then Mem := Sizes[I] + ' ptr [ebx+ecx*4-8]' else Mem := Sizes[I] + ' ptr [rbx+rcx*4-8]';
      R := Regs[I];
      Supported('mov ' + R + ', ' + Mem, Mode, 1, 0);
      Check('MicroIR memory affine address and width', (P.Ops[1].Address.Base = RegEbx) and (P.Ops[1].Address.Index = RegEcx) and
        (P.Ops[1].Address.Scale = 4) and (P.Ops[1].Address.Disp = -8) and (P.Ops[1].Bits = Mode) and (P.Ops[3].Bits = W));
      Supported('mov ' + Mem + ', ' + R, Mode, 0, 1);
      Supported('mov ' + Mem + ', -1', Mode, 0, 1);
      for J := Low(BinaryOps) to High(BinaryOps) do
      begin
        Supported(BinaryOps[J] + ' ' + Mem + ', ' + R, Mode, 1, 1);
        Supported(BinaryOps[J] + ' ' + R + ', ' + Mem, Mode, 1, 0);
        Supported(BinaryOps[J] + ' ' + Mem + ', -1', Mode, 1, 1);
      end;
      for J := Low(UnaryOps) to High(UnaryOps) do
      begin
        Supported(UnaryOps[J] + ' ' + Mem, Mode, 1, 1);
        Flags := [];
        for K := 1 to P.Count do if P.Ops[K].Kind = miFlagCompute then Include(Flags, P.Ops[K].Flag);
        if J < 2 then Check('MicroIR memory INC/DEC preserves carry', Flags = [mfZero, mfSign, mfOverflow, mfParity])
        else if J = 3 then Check('MicroIR memory NOT preserves flags', Flags = []);
      end;
      Supported('cmp ' + Mem + ', ' + R, Mode, 1, 0);
      Supported('cmp ' + R + ', ' + Mem, Mode, 1, 0);
      Supported('test ' + Mem + ', -1', Mode, 1, 0);
      Supported('test ' + R + ', ' + Mem, Mode, 1, 0);
    end;
  end;
  Supported('movzx eax, byte ptr [rsp+8]', 64, 1, 0);
  Check('MicroIR memory zero extension', (P.Ops[4].Kind = miZeroExtend) and (P.Ops[4].Left = 3));
  Supported('movsx rax, word ptr [rbp-16]', 64, 1, 0);
  Check('MicroIR memory sign extension', (P.Ops[4].Kind = miSignExtend) and (P.Ops[3].Bits = 16) and (P.Ops[4].Bits = 64));
  Supported('movsxd rax, dword ptr [rip+0x1234]', 64, 1, 0);
  Check('MicroIR memory next-IP-relative address', (P.Ops[1].Address.Base = RegRip) and (P.Ops[1].Address.Disp = $1234));
  Supported('mov ah, byte ptr [rbx]', 64, 1, 0);
  Check('MicroIR memory high byte write', (P.Ops[P.Count].Offset = 8) and (P.Ops[P.Count].WriteMode = mwPreserve));
  Supported('mov byte ptr [ebx], ah', 32, 0, 1);
  Supported('mov eax, dword ptr [ecx+edx*8-4]', 64, 1, 0, False);
  Check('MicroIR memory address override distinct from data width', (P.Ops[1].Address.Bits = 32) and (P.Width = 64));
  Supported('mov rax, qword ptr [eax]', 64, 1, 0, False);
  Supported('mov eax, dword ptr [0x1234]', 32, 1, 0);
  Supported('mov eax, dword ptr [rcx*4-8]', 64, 1, 0);
  Supported('mov eax, [rcx]', 64, 1, 0);
  Supported('mov [rcx], eax', 64, 0, 1);
  Supported('adc dword ptr [rcx], eax', 64, 1, 1);
  L := 0; N := 0;
  for K := 1 to P.Count do
  begin
    if P.Ops[K].Kind = miLoad then L := K;
    if P.Ops[K].Kind = miStore then N := K;
  end;
  Check('MicroIR RMW load precedes store and reads entry carry', (L > 0) and (N > L) and
    (P.Ops[P.Ops[N].Right].Kind = miCarryAdd) and (P.Ops[P.Ops[N].Right].Left = L) and
    (P.Ops[P.Ops[P.Ops[N].Right].Third].Kind = miReadFlag));
  Q := P; Q.Ops[N].Right := 1;
  Check('MicroIR memory validator rejects address as stored value', not ValidateMicroIR(Q));
  Q := P; Q.Ops[N].Bits := 16;
  Check('MicroIR memory validator rejects store width mismatch', not ValidateMicroIR(Q));
  Q := P; Q.Ops[1].Address.Scale := 3;
  Check('MicroIR memory validator rejects bad scale', not ValidateMicroIR(Q));
  Q := P; Q.Ops[L].Left := 2;
  Check('MicroIR memory validator rejects nonaddress load', not ValidateMicroIR(Q));
  Q := P; Q.HasMemory := False;
  Check('MicroIR memory validator rejects hidden effects', not ValidateMicroIR(Q));
  Q := P; Q.SummarySafe := True;
  Check('MicroIR memory validator rejects unsafe summary', not ValidateMicroIR(Q));
  Unsupported('mov eax, dword ptr fs:[rcx]', 64);
  Unsupported('mov eax, dword ptr [rcx+rdx*3]', 64);
  Unsupported('mov eax, dword ptr [rcx+bogus]', 64);
  Unsupported('mov eax, dword ptr [rcx-rdx]', 64);
  Unsupported('mov eax, dword ptr [rcx+edx]', 64);
  Unsupported('mov eax, dword ptr [rip+rcx]', 64);
  Unsupported('mov eax, dword ptr [bx+si]', 32);
  Unsupported('mov eax, dword ptr [0x1234]', 64);
  Unsupported('mov eax, word ptr [rcx]', 64);
  Unsupported('mov qword ptr [rcx], 0x100000000', 64);
  Unsupported('lock add dword ptr [rcx], eax', 64);
  Unsupported('mov dword ptr [rcx], dword ptr [rdx]', 64);
  Unsupported('xchg dword ptr [rcx], eax', 64);
  Unsupported('shl dword ptr [rcx], cl', 64);
  Unsupported('mov eax, dword ptr [rcx]+4', 64);
  Unsupported('mov eax, dword ptr [rcx+0x100000000]', 64);
  Unsupported('mov ah, byte ptr [r8]', 64);
  Supported('mov eax, dword ptr [ebx+0xffffffff]', 32, 1, 0);
  Supported('add dword ptr [rcx], eax', 64, 1, 1);
  Q := P;
  for K := 1 to Q.Count do if Q.Ops[K].Kind = miFlagCompute then begin Q.Ops[K + 1].Flag := Q.Ops[K].Flag; Break; end;
  Check('MicroIR memory verifier rejects duplicate flag effects', not ValidateMicroIR(Q));
end;

procedure TestMicroEval;
var S, Saved: TMicroState; P, Bad: TMicroProgram; T: TMicroTrace; Ins: TAsmInsn; Status: TMicroEvalStatus;

  procedure Reset(const Mode: Integer = 64);
  begin
    InitMicroState(S, Mode); S.IP := $1000; S.MemoryBase := $2000; SetLength(S.Memory, 32);
  end;

  function Run(const Text: string; const Size: Integer): TMicroEvalStatus;
  begin
    if not ParseInsn(S.IP, Size, Text, Ins) or not TryLiftMicroIR(Ins, S.Width, P) then Exit(meInvalidProgram);
    Result := EvaluateMicroIR(P, S, T);
  end;

begin
  Reset; S.Registers[RegEax] := $123456789ABC12FF;
  Check('MicroEval byte add wraps and preserves upper bits', (Run('add al, 1', 2) = meOk) and (S.Registers[RegEax] = $123456789ABC1200));
  Check('MicroEval arithmetic flags from entry operands', (S.Flags = [mfCarry, mfZero, mfParity]) and (S.KnownFlags = [Low(TMicroFlag)..High(TMicroFlag)]));
  Check('MicroEval exchange reads both entry slices', (Run('xchg al, ah', 2) = meOk) and (S.Registers[RegEax] = $123456789ABC0012));
  Check('MicroEval sign extension clears upper dword', (Run('movsx eax, al', 3) = meOk) and (S.Registers[RegEax] = $12));
  Reset; S.Registers[RegEax] := UInt64($FFFFFFFFFFFFFFFF); S.Flags := [mfCarry];
  Check('MicroEval adc wrap at 64 bits', (Run('adc rax, 0', 4) = meOk) and (S.Registers[RegEax] = 0) and (S.Flags = [mfCarry, mfZero, mfParity]));
  Reset; S.Registers[RegEax] := $7F; S.Flags := [mfCarry];
  Check('MicroEval carry add signed overflow', (Run('adc al, 0', 2) = meOk) and (S.Registers[RegEax] = $80) and (S.Flags = [mfSign, mfOverflow]));
  Reset; S.Registers[RegEax] := $80; S.Flags := [mfCarry];
  Check('MicroEval borrow signed overflow', (Run('sbb al, 0', 2) = meOk) and (S.Registers[RegEax] = $7F) and (S.Flags = [mfOverflow]));
  Reset; S.Registers[RegEax] := UInt64($FEDCBA9876543210); S.Flags := [mfCarry, mfOverflow]; S.KnownFlags := [mfCarry, mfZero];
  Check('MicroEval zero shift retains known flags and clears dword upper', (Run('shl eax, 0', 3) = meOk) and (S.Registers[RegEax] = $76543210) and (S.KnownFlags = [mfCarry, mfZero]) and (S.Flags * S.KnownFlags = [mfCarry]));
  Reset; S.Registers[RegEax] := $80;
  Check('MicroEval oversized SHL marks CF/OF unknown', (Run('shl al, 8', 3) = meOk) and (S.Registers[RegEax] = 0) and (S.KnownFlags = [mfZero, mfSign, mfParity]) and (S.Flags = [mfZero, mfParity]));
  Reset; S.Registers[RegEax] := $80;
  Check('MicroEval oversized SAR preserves sign', (Run('sar al, 31', 3) = meOk) and (S.Registers[RegEax] = $FF) and (S.Flags = [mfCarry, mfSign, mfParity]) and not (mfOverflow in S.KnownFlags));
  Reset; S.Registers[RegEax] := UInt64($FFFFFFFFFFFFFFFF);
  Check('MicroEval bsf zero result is unknown not zero', (Run('bsf eax, edx', 3) = meOk) and (S.Known[RegEax] = 0) and (S.KnownFlags = [mfZero]) and (mfZero in S.Flags));
  Check('MicroEval unknown partial result stays unknown through copy', (Run('mov ecx, eax', 2) = meOk) and (S.Known[RegEcx] = UInt64($FFFFFFFF00000000)));
  Check('MicroEval zero idiom recovers knownness', (Run('xor ecx, ecx', 2) = meOk) and (S.Known[RegEcx] = High(UInt64)) and (S.Registers[RegEcx] = 0));
  Reset; S.KnownFlags := []; S.Registers[RegEax] := 17; S.Registers[RegEdx] := 17;
  Check('MicroEval equal choice known despite unknown predicate', (Run('cmove eax, edx', 3) = meOk) and (S.Registers[RegEax] = 17) and (S.Known[RegEax] = High(UInt64)));
  Reset; S.KnownFlags := []; Saved := S;
  Check('MicroEval unknown branch rolls back', (Run('je 0x1020', 2) = meUnknownControl) and (S.IP = Saved.IP) and (T.Count = 0) and (T.FailedOp > 0));
  Reset; S.Flags := [mfZero];
  Check('MicroEval branch target and taken trace', (Run('je 0x1020', 2) = meOk) and (S.IP = $1020) and (T.Transfer = mtBranch) and T.Taken);
  Reset;
  Check('MicroEval not-taken branch advances IP', (Run('je 0x1020', 2) = meOk) and (S.IP = $1002) and (T.Transfer = mtBranch) and not T.Taken);
  Reset; S.Registers[RegEbx] := $2000; S.Memory[0] := $FF; Saved := S;
  Check('MicroEval RMW little endian trace', (Run('add byte ptr [rbx], 1', 3) = meOk) and (S.Memory[0] = 0) and (T.Count = 2) and not T.Events[1].Write and (T.Events[1].Value = $FF) and T.Events[2].Write and (T.Events[2].Value = 0));
  Check('MicroEval copy-on-write preserves caller buffer', Saved.Memory[0] = $FF);
  Reset; S.Registers[RegEbx] := $201F; S.Registers[RegEax] := 99; Saved := S;
  Check('MicroEval out-of-range load transactional', (Run('mov eax, dword ptr [rbx]', 2) = meMemoryRange) and (S.IP = Saved.IP) and (S.Registers[RegEax] = 99) and (T.Count = 0));
  Reset; S.Registers[RegEbx] := $2000; S.Known[RegEbx] := 0;
  Check('MicroEval unknown address is explicit', (Run('mov eax, dword ptr [rbx]', 2) = meUnknownAddress) and (S.IP = $1000));
  Reset; S.Registers[RegEbx] := $2000; S.Known[RegEax] := 0; S.Memory[0] := $A5;
  Check('MicroEval unknown store is explicit', (Run('mov dword ptr [rbx], eax', 2) = meUnknownStore) and (S.Memory[0] = $A5));
  Reset; S.Registers[RegEsp] := $2010; S.Known[RegEax] := 0; S.Memory[8] := $A5;
  Check('MicroEval failed indirect CALL rolls back SP and memory', (Run('call rax', 2) = meUnknownControl) and (S.Registers[RegEsp] = $2010) and (S.Memory[8] = $A5) and (T.Count = 0));
  Reset; S.Registers[RegEsp] := $2010;
  Check('MicroEval PUSH RSP uses entry SP', (Run('push rsp', 1) = meOk) and (S.Registers[RegEsp] = $2008) and (T.Events[1].Value = $2010));
  Check('MicroEval POP RSP writes after adjust', (Run('pop rsp', 1) = meOk) and (S.Registers[RegEsp] = $2010) and (T.Count = 1) and not T.Events[1].Write);
  Reset; S.Registers[RegEsp] := $2010;
  Check('MicroEval direct CALL stores next IP', (Run('call 0x1020', 5) = meOk) and (S.IP = $1020) and (T.Transfer = mtCall) and (T.Events[1].Value = $1005));
  Check('MicroEval RET reloads next IP and adjusts SP', (Run('ret', 1) = meOk) and (S.IP = $1005) and (T.Transfer = mtReturn) and (S.Registers[RegEsp] = $2010));
  Reset(32); S.Registers[RegEax] := $FFFFFFFF;
  Check('MicroEval x86 native width wraps', (Run('inc eax', 1) = meOk) and (S.Registers[RegEax] = 0) and (S.Known[RegEax] = $FFFFFFFF));
  Reset(32); S.IP := $FFFFFFFF;
  Check('MicroEval x86 IP wraps at native width', (Run('nop', 1) = meOk) and (S.IP = 0));
  Reset(32); S.Registers[RegEax] := UInt64(1) shl 32;
  Check('MicroEval x86 state rejects out-of-width register bits', Run('nop', 1) = meInvalidState);
  Reset; S.IP := $1000; Status := Run('add eax, 1', 3); Bad := P; Bad.Ops[1].Reg := 99;
  S.IP := $1000;
  Check('MicroEval invalid program rejected before effects', (Status = meOk) and (EvaluateMicroIR(Bad, S, T) = meInvalidProgram) and (S.IP = $1000));
  Reset; S.IP := $1001;
  Check('MicroEval mismatched IP rejected', EvaluateMicroIR(P, S, T) = meInvalidState);
  Reset; S.MemoryBase := High(UInt64) - 3;
  Check('MicroEval memory mapping overflow rejected', EvaluateMicroIR(P, S, T) = meInvalidState);
end;

procedure TestMicroInteger;
var S, Saved: TMicroState; P, Bad: TMicroProgram; T: TMicroTrace; Ins: TAsmInsn; I: Integer;

  procedure Reset(const A, B, C: UInt64);
  begin
    InitMicroState(S, 64); S.IP := $1000; S.Registers[RegEax] := A;
    S.Registers[RegEdx] := B; S.Registers[RegEcx] := C;
    S.Flags := [mfCarry, mfZero, mfSign, mfOverflow, mfParity];
  end;

  function Run(const Text: string): TMicroEvalStatus;
  begin
    if not ParseInsn(S.IP, 3, Text, Ins) or not TryLiftMicroIR(Ins, S.Width, P) then Exit(meInvalidProgram);
    Result := EvaluateMicroIR(P, S, T);
  end;

begin
  Reset($80, 0, 0);
  Check('ROL byte carry and overflow', (Run('rol al, 1') = meOk) and (S.Registers[RegEax] = 1) and
    (S.Flags = [mfCarry, mfZero, mfSign, mfOverflow, mfParity]));
  Reset(1, 0, 0);
  Check('ROR byte carry and overflow', (Run('ror al, 1') = meOk) and (S.Registers[RegEax] = $80) and (mfCarry in S.Flags) and (mfOverflow in S.Flags));
  Reset($80, 0, 0);
  Check('RCL through incoming carry', (Run('rcl al, 1') = meOk) and (S.Registers[RegEax] = 1) and (mfCarry in S.Flags) and (mfOverflow in S.Flags));
  Reset(0, 0, 0);
  Check('RCR through incoming carry', (Run('rcr al, 1') = meOk) and (S.Registers[RegEax] = $80) and not (mfCarry in S.Flags) and (mfOverflow in S.Flags));
  Check('RCR register is SSA-routed but not high-level lowerable or summary safe', not P.ReferenceOnly and not P.Lowerable and not P.SummarySafe);
  Bad := P; Bad.SummarySafe := True; Check('RCR validator rejects unsupported summary route', not ValidateMicroIR(Bad));
  Reset($123456789ABCDEF0, 0, 0);
  Check('ROL masked zero dword clears upper bits and preserves flags', (Run('rol eax, 32') = meOk) and (S.Registers[RegEax] = $9ABCDEF0) and (S.Flags = S.KnownFlags));
  Reset($80, 0, 0);
  Check('RCL full ring leaves OF unknown on masked nonzero count', (Run('rcl al, 9') = meOk) and
    (S.Registers[RegEax] = $80) and (S.KnownFlags = [mfCarry, mfZero, mfSign, mfParity]) and (mfCarry in S.Flags));
  Reset($80, 0, 0);
  Check('RCR full ring leaves OF unknown on masked nonzero count', (Run('rcr al, 9') = meOk) and
    (S.Registers[RegEax] = $80) and (S.KnownFlags = [mfCarry, mfZero, mfSign, mfParity]) and (mfCarry in S.Flags));
  Reset($80, 0, 0); S.KnownFlags := [mfZero];
  Check('RCL effective zero preserves unknown carry and known operand', (Run('rcl al, 9') = meOk) and (S.Registers[RegEax] = $80) and (S.Known[RegEax] = High(UInt64)) and (S.KnownFlags = [mfZero]));
  Reset($80, 0, 0); Exclude(S.KnownFlags, mfCarry);
  Check('RCL unknown carry invalidates result and computed flags', (Run('rcl al, 1') = meOk) and (S.Known[RegEax] = UInt64($FFFFFFFFFFFFFF00)) and not (mfCarry in S.KnownFlags) and not (mfOverflow in S.KnownFlags));
  Reset($80, 0, 0);
  Check('ROL full byte rotation defines carry only', (Run('rol al, 8') = meOk) and (S.Registers[RegEax] = $80) and not (mfCarry in S.Flags) and not (mfOverflow in S.KnownFlags));
  Reset($123400FF, 0, 2);
  Check('MUL byte writes AL and AH preserving upper bits', (Run('mul cl') = meOk) and (S.Registers[RegEax] = $123401FE) and (S.Flags = [mfCarry, mfOverflow]) and (S.KnownFlags = [mfCarry, mfOverflow]));
  Reset(High(UInt64), 0, High(UInt64));
  Check('MUL full 128-bit product split', (Run('mul rcx') = meOk) and (S.Registers[RegEax] = 1) and (S.Registers[RegEdx] = High(UInt64) - 1) and (S.Flags = [mfCarry, mfOverflow]));
  Check('MUL register is SSA-routed but not high-level lowerable or summary safe', not P.ReferenceOnly and not P.Lowerable and not P.SummarySafe);
  Bad := P; Bad.Lowerable := True; Check('MUL validator rejects unsupported high-level route', not ValidateMicroIR(Bad));
  Reset(High(UInt64), 0, 2);
  Check('IMUL negative full product no signed overflow', (Run('imul rcx') = meOk) and (S.Registers[RegEax] = High(UInt64) - 1) and (S.Registers[RegEdx] = High(UInt64)) and (S.Flags = []));
  Reset(UInt64($8000000000000000), 0, High(UInt64));
  Check('IMUL signed overflow at minimum times minus one', (Run('imul rax, rcx') = meOk) and (S.Registers[RegEax] = UInt64($8000000000000000)) and (S.Flags = [mfCarry, mfOverflow]));
  Reset(0, 0, 7);
  Check('IMUL three operands computes signed overflow flags', (Run('imul eax, ecx, -3') = meOk) and (S.Registers[RegEax] = $FFFFFFEB) and (S.Flags = []) and (S.KnownFlags = [mfCarry, mfOverflow]));
  Reset($123401FE, 0, 3);
  Check('DIV byte quotient and remainder share AX', (Run('div cl') = meOk) and (S.Registers[RegEax] = $123400AA) and (S.KnownFlags = []));
  Reset(0, 1, 2);
  Check('DIV full 128-bit dividend', (Run('div rcx') = meOk) and (S.Registers[RegEax] = UInt64($8000000000000000)) and (S.Registers[RegEdx] = 0));
  Reset(High(UInt64) - 6, High(UInt64), 3);
  Check('IDIV negative dividend truncates toward zero', (Run('idiv rcx') = meOk) and (S.Registers[RegEax] = High(UInt64) - 1) and (S.Registers[RegEdx] = High(UInt64)));
  Reset(7, 0, High(UInt64) - 2);
  Check('IDIV negative divisor keeps positive remainder', (Run('idiv rcx') = meOk) and (S.Registers[RegEax] = High(UInt64) - 1) and (S.Registers[RegEdx] = 1));
  Reset(1, 0, 0); Saved := S;
  Check('DIV zero divisor rollback', (Run('div rcx') = meDivideError) and (S.IP = Saved.IP) and (S.Registers[RegEax] = 1) and (S.Flags = Saved.Flags) and (T.Count = 0));
  Reset(1, 2, 2); Saved := S;
  Check('DIV unsigned quotient overflow rollback', (Run('div rcx') = meDivideError) and (S.IP = Saved.IP) and (S.Registers[RegEdx] = 2));
  Reset(UInt64($8000000000000000), High(UInt64), High(UInt64));
  Check('IDIV signed quotient overflow rollback', (Run('idiv rcx') = meDivideError) and (S.IP = $1000));
  Reset(1, 0, 2); S.Known[RegEcx] := 0;
  Check('DIV unknown input rollback', (Run('div rcx') = meUnknownDivision) and (S.IP = $1000) and (S.Known[RegEcx] = 0));
  Reset(1, 0, 2);
  Check('DIV separate explicit quotient and remainder', (Run('div rcx') = meOk) and P.ReferenceOnly and ValidateMicroIR(P));
  Bad := P;
  for I := 1 to Bad.Count do if Bad.Ops[I].Kind = miDiv then begin Bad.Ops[I].Third := 0; Break; end;
  Check('DIV validator rejects missing divisor', not ValidateMicroIR(Bad));
  Bad := P; Bad.ReferenceOnly := False;
  Check('DIV validator rejects unsupported SSA route', not ValidateMicroIR(Bad));
  Reset(1, 0, 1);
  Check('rotate rejects non-CL count register', Run('rol rax, dl') = meInvalidProgram);
  Reset(1, 0, 1);
  S.Registers[RegEcx] := $2000; S.MemoryBase := $2000; SetLength(S.Memory, 8); S.Memory[0] := 2;
  Check('DIV memory quotient and one load effect', (Run('div qword ptr [rcx]') = meOk) and (S.Registers[RegEax] = 0) and
    (S.Registers[RegEdx] = 1) and (T.Count = 1) and not T.Events[1].Write);
  Reset(0, 0, $2000); S.MemoryBase := $2000; SetLength(S.Memory, 8); S.Memory[0] := $80; S.Memory[1] := $11;
  Check('ROL memory rotates one byte and records ordered effects', (Run('rol byte ptr [rcx], 1') = meOk) and (S.Memory[0] = 1) and
    (S.Memory[1] = $11) and (T.Count = 2) and not T.Events[1].Write and T.Events[2].Write and (mfCarry in S.Flags));
  Reset(7, 0, $2000); S.MemoryBase := $2000; SetLength(S.Memory, 8); S.Memory[0] := 3;
  Check('IMUL memory and immediate', (Run('imul rax, qword ptr [rcx], -3') = meOk) and (S.Registers[RegEax] = High(UInt64) - 8) and
    (T.Count = 1) and (S.KnownFlags = [mfCarry, mfOverflow]) and (S.Flags = []));
  Reset(3, 0, $2000); S.MemoryBase := $2000; SetLength(S.Memory, 8);
  Check('DIV memory zero rollback', (Run('div qword ptr [rcx]') = meDivideError) and (S.Registers[RegEax] = 3) and (T.Count = 0) and (S.IP = $1000));
  Reset(1, 0, $2008); S.MemoryBase := $2000; SetLength(S.Memory, 8);
  Check('rotate memory range rollback', (Run('rol byte ptr [rcx], 1') = meMemoryRange) and (T.Count = 0) and (S.IP = $1000));
  Reset(1, 0, $2000);
  Check('divide unknown memory width rejected', Run('div [rcx]') = meInvalidProgram);
end;

procedure TestDivisionEffects;
var G: TScalarFlow; Cfg: TCfg; Insns: TAsmInsns; E: TFlowDivisionEffect; V: UInt64;
  Summary: TFlowCallSummary; P, Bad: TMicroProgram; Ins: TAsmInsn; I, J: Integer; State: TFlowState;

  procedure OpenFlow(const Lines: array of string; const Mode64: Boolean; const Analyze: Boolean = True);
  var K: Integer;
  begin
    SetLength(Insns, Length(Lines));
    for K := 0 to High(Lines) do ParseInsn($1000 + UInt64(K) * 2, 2, Lines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Lines)) * 2, Mode64);
    if Analyze then G := TScalarFlow.CreateDivisionAnalysis(Cfg) else G := TScalarFlow.Create(Cfg);
  end;

  procedure CloseFlow;
  begin
    G.Free; Cfg.Free;
  end;

  procedure ConstantValue(const Name: string; const N: Integer; const Expected: UInt64);
  begin
    Check(Name, (G.ValueOf(N, V) = fvConstant) and (V = Expected), IntToHex(V, 16));
  end;

  procedure UnknownValue(const Name: string; const N: Integer);
  begin
    Check(Name, G.ValueOf(N, V) = fvUnknown);
  end;

  procedure Effect(const Name: string; const Target, Bits: Integer; const Signed: Boolean);
  begin
    Check(Name + ': guard and two results', G.DivisionEffect(Target, E) and (E.Bits = Bits) and (E.Signed = Signed) and
      (G.NodeKind(E.Fault) = fkDivideFault) and (G.NodeKind(E.Quotient) = fkDivideQuotient) and (G.NodeKind(E.Remainder) = fkDivideRemainder));
    Check(Name + ': shared input and fault dependencies', (G.InputCount(E.Fault) = 3) and (G.InputCount(E.Quotient) = 4) and
      (G.InputCount(E.Remainder) = 4) and (G.InputVersion(E.Quotient, 3) = E.Fault) and (G.InputVersion(E.Remainder, 3) = E.Fault) and
      (G.InputVersion(E.Quotient, 0) = G.InputVersion(E.Remainder, 0)) and (G.InputVersion(E.Quotient, 1) = G.InputVersion(E.Remainder, 1)) and
      (G.InputVersion(E.Quotient, 2) = G.InputVersion(E.Remainder, 2)));
  end;

begin
  Check('DIV explicit fault metadata', ParseInsn($1000, 3, 'div rcx', Ins) and TryLiftMicroIR(Ins, 64, P) and P.MayDivideFault and P.ReferenceOnly and ValidateMicroIR(P));
  Bad := P; Bad.MayDivideFault := False;
  Check('DIV rejects missing fault metadata', not ValidateMicroIR(Bad));
  I := 0;
  for J := 1 to P.Count do if P.Ops[J].Kind = miRem then I := J;
  Bad := P; Bad.Ops[I].Third := Bad.Ops[I].Left;
  Check('DIV rejects remainder from different operands', not ValidateMicroIR(Bad));
  Bad := P; Bad.Ops[I].Kind := miSignedRem;
  Check('DIV rejects mismatched signed remainder', not ValidateMicroIR(Bad));
  Bad := P; Bad.Ops[I + 1].Left := I;
  Check('DIV rejects wrong quotient write', not ValidateMicroIR(Bad));
  Bad := P; Bad.Ops[P.Count].Flag := Bad.Ops[P.Count - 1].Flag;
  Check('DIV rejects duplicate undefined flag effect', not ValidateMicroIR(Bad));
  Check('DIV memory effect validates', ParseInsn($1000, 3, 'div qword ptr [rcx]', Ins) and TryLiftMicroIR(Ins, 64, P) and P.MayDivideFault and ValidateMicroIR(P));
  Check('nondivision has no fault metadata', ParseInsn($1000, 3, 'mul rcx', Ins) and TryLiftMicroIR(Ins, 64, P) and not P.MayDivideFault and ValidateMicroIR(P));
  Bad := P; Bad.MayDivideFault := True; Bad.ReferenceOnly := True;
  Check('nondivision rejects spurious fault effect', not ValidateMicroIR(Bad));
  OpenFlow(['mov rax, 0', 'mov rdx, 1', 'mov rcx, 2', 'div rcx', 'ret'], True, False);
  Check('legacy flow does not opt into division effects', not G.DivisionEffect(3, E));
  UnknownValue('legacy quotient remains opaque', G.AfterVersion(3, RegEax));
  CloseFlow;
  OpenFlow(['mov rax, 0', 'mov rdx, 1', 'mov rcx, 2', 'div rcx', 'ret'], True);
  Effect('DIV 128-bit', 3, 64, False);
  ConstantValue('DIV successful guard', E.Fault, 0);
  ConstantValue('DIV 128-bit quotient', E.Quotient, UInt64($8000000000000000));
  ConstantValue('DIV 128-bit remainder', E.Remainder, 0);
  ConstantValue('DIV normal RAX', G.AfterVersion(3, RegEax), UInt64($8000000000000000));
  ConstantValue('DIV normal RDX', G.AfterVersion(3, RegEdx), 0);
  for I := FlowCF to FlowPF do UnknownValue('DIV normal flags undefined ' + IntToStr(I), G.AfterVersion(3, I));
  Check('DIV known success offers only normal state', G.DivisionState(3, fdpNormal, State) and (State[RegEax] = G.AfterVersion(3, RegEax)));
  Check('DIV proven success has no fault state', not G.DivisionState(3, fdpFault, State) and (State[RegEax] = 0));
  Check('DIV not lowerable or summary safe', not G.AllScalar and not G.TryCallSummary(Summary));
  Check('DIV excluded from value numbering', (G.ValueNumber(E.Fault) = 0) and (G.ValueNumber(E.Quotient) = 0) and (G.ValueNumber(E.Remainder) = 0));
  Check('DIV invalid instruction index', not G.DivisionEffect(-1, E) and not G.DivisionEffect(5, E) and not G.DivisionEffect(0, E));
  CloseFlow;
  OpenFlow(['mov rax, 0x12340000000001fe', 'mov rcx, 3', 'div cl', 'ret'], True);
  Effect('DIV byte', 2, 8, False);
  ConstantValue('DIV byte quotient', E.Quotient, $AA);
  ConstantValue('DIV byte remainder', E.Remainder, 0);
  ConstantValue('DIV byte partial AX', G.AfterVersion(2, RegEax), UInt64($12340000000000AA));
  Check('DIV byte does not change RDX', G.BeforeVersion(2, RegEdx) = G.AfterVersion(2, RegEdx));
  CloseFlow;
  OpenFlow(['mov rax, 0x1234000000000007', 'mov rdx, 0x8765000000000000', 'mov rcx, 3', 'div cx', 'ret'], True);
  Effect('DIV word', 3, 16, False);
  ConstantValue('DIV word preserves accumulator upper bits', G.AfterVersion(3, RegEax), UInt64($1234000000000002));
  ConstantValue('DIV word preserves high register upper bits', G.AfterVersion(3, RegEdx), UInt64($8765000000000001));
  CloseFlow;
  OpenFlow(['mov rax, 0x1234000000000007', 'mov rdx, 0x8765000000000000', 'mov rcx, 3', 'div ecx', 'ret'], True);
  Effect('DIV dword', 3, 32, False);
  ConstantValue('DIV dword zero extends accumulator', G.AfterVersion(3, RegEax), 2);
  ConstantValue('DIV dword zero extends high register', G.AfterVersion(3, RegEdx), 1);
  CloseFlow;
  OpenFlow(['mov eax, 0xfffffff9', 'mov edx, 0xffffffff', 'mov ecx, 3', 'idiv ecx', 'ret'], False);
  Effect('IDIV x86', 3, 32, True);
  ConstantValue('IDIV negative quotient', E.Quotient, $FFFFFFFE);
  ConstantValue('IDIV negative remainder', E.Remainder, $FFFFFFFF);
  CloseFlow;
  OpenFlow(['mov eax, 0x0207', 'div al', 'ret'], True);
  Effect('DIV alias AL', 1, 8, False);
  ConstantValue('DIV alias reads old AL', E.Quotient, 74);
  ConstantValue('DIV alias reads old AH', E.Remainder, 1);
  CloseFlow;
  OpenFlow(['xor ecx, ecx', 'div rcx', 'ret'], True);
  Effect('DIV zero', 1, 64, False);
  ConstantValue('DIV zero faults even with unknown dividend', E.Fault, 1);
  UnknownValue('DIV zero has no normal quotient', E.Quotient);
  UnknownValue('DIV zero has no normal remainder', E.Remainder);
  UnknownValue('DIV zero no normal RAX', G.AfterVersion(1, RegEax));
  Check('DIV zero rejects normal state', not G.DivisionState(1, fdpNormal, State) and (State[RegEax] = 0));
  Check('DIV zero exposes precise fault pre-state', G.DivisionState(1, fdpFault, State));
  for I := RegEax to FlowLastSlot do
    Check('DIV fault retains entry definition ' + IntToStr(I), State[I] = G.BeforeVersion(1, I));
  CloseFlow;
  OpenFlow(['mov rax, 1', 'mov rdx, 2', 'div rdx', 'ret'], True);
  Effect('DIV quotient overflow', 2, 64, False);
  ConstantValue('DIV unsigned overflow faults', E.Fault, 1);
  UnknownValue('DIV overflow quotient unknown', E.Quotient);
  CloseFlow;
  OpenFlow(['mov rax, 0x8000000000000000', 'mov rdx, -1', 'mov rcx, -1', 'idiv rcx', 'ret'], True);
  Effect('IDIV minimum by minus one', 3, 64, True);
  ConstantValue('IDIV signed overflow faults', E.Fault, 1);
  UnknownValue('IDIV overflow remainder unknown', E.Remainder);
  CloseFlow;
  OpenFlow(['div rcx', 'ret'], True);
  Effect('DIV unknown', 0, 64, False);
  UnknownValue('DIV unknown guard remains unknown', E.Fault);
  UnknownValue('DIV unknown quotient remains unknown', E.Quotient);
  UnknownValue('DIV unknown remainder remains unknown', E.Remainder);
  Check('DIV unknown exposes normal state conditionally', G.DivisionState(0, fdpNormal, State) and (State[RegEax] = G.AfterVersion(0, RegEax)));
  Check('DIV unknown exposes possible fault pre-state', G.DivisionState(0, fdpFault, State) and (State[FlowCF] = G.BeforeVersion(0, FlowCF)));
  CloseFlow;
  OpenFlow(['div qword ptr [rcx]', 'ret'], True);
  Check('DIV memory stays on legacy path', not G.DivisionEffect(0, E) and not G.DivisionState(0, fdpFault, State));
  CloseFlow;
  OpenFlow(['mov ecx, 3', 'xor edx, edx', 'mov eax, 7', 'div ecx', 'add eax, edx', 'ret'], True);
  Effect('DIV normal continuation', 3, 32, False);
  ConstantValue('DIV both results feed following SSA operation', G.AfterVersion(4, RegEax), 3);
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'mov ecx, 0', 'jmp 0x100a', 'mov ecx, 3', 'mov eax, 7', 'xor edx, edx', 'div ecx', 'ret'], True);
  Effect('DIV conflicting predecessor divisor', 7, 32, False);
  UnknownValue('DIV conflicting predecessor leaves guard unknown', E.Fault);
  UnknownValue('DIV conflicting predecessor leaves quotient unknown', E.Quotient);
  CloseFlow;
end;

procedure TestTrapFlow;
var G: TScalarFlow; Cfg: TCfg; Insns: TAsmInsns; E: TFlowTrapEdge; D: TFlowDivisionEffect;
  State: TFlowState; B, N, I, Live, Dead: Integer; Reach: Boolean;

  procedure OpenFlow(const Lines: array of string; const Analyze: Boolean = True; const Mode64: Boolean = True);
  var K: Integer;
  begin
    SetLength(Insns, Length(Lines));
    for K := 0 to High(Lines) do ParseInsn($1000 + UInt64(K) * 2, 2, Lines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Lines)) * 2, Mode64);
    if Analyze then G := TScalarFlow.CreateDivisionAnalysis(Cfg) else G := TScalarFlow.Create(Cfg);
  end;

  procedure CloseFlow;
  begin
    G.Free; Cfg.Free;
  end;

  function EdgeIs(const Insn, Index: Integer; const Kind: TFlowTrapEdgeKind; const Target: Integer): Boolean;
  begin
    Result := G.TrapEdge(Insn, Index, E) and (E.Kind = Kind) and (E.Target = Target);
  end;

begin
  OpenFlow(['xor ecx, ecx', 'div ecx', 'mov eax, 7', 'div ecx', 'ret']);
  Check('trap graph explicit opt-in', not G.TrapReachable(0) and (G.TrapEdgeCount(0) = 0));
  Check('trap graph builds and is idempotent', G.BuildTrapFlow and G.BuildTrapFlow);
  Check('trap graph reaches fault instruction', G.TrapReachable(0) and G.TrapReachable(1));
  Check('trap graph proven fault cuts same-block suffix', not G.TrapReachable(2) and not G.TrapReachable(3) and not G.TrapReachable(4));
  Check('trap graph proven fault has only exception edge', (G.TrapEdgeCount(1) = 1) and EdgeIs(1, 0, fteDivideFault, -1) and G.DivisionEffect(1, D) and (E.Guard = D.Fault));
  Check('trap graph fault retains incoming SSA registers and flags', G.TrapEdgeState(1, 0, State) and (State[RegEax] = G.BeforeVersion(1, RegEax)) and (State[FlowCF] = G.BeforeVersion(1, FlowCF)));
  Check('trap graph unreachable state unavailable', not G.TrapEdgeState(3, 0, State) and (State[RegEax] = 0));
  Check('trap graph invalid indices rejected', not G.TrapReachable(-1) and not G.TrapReachable(5) and not G.TrapEdge(1, -1, E) and not G.TrapEdge(1, 1, E));
  CloseFlow;
  OpenFlow(['mov eax, 7', 'xor edx, edx', 'mov ecx, 3', 'div ecx', 'ret']);
  Check('trap graph proven success builds', G.BuildTrapFlow);
  Check('trap graph proven success has only normal edge', (G.TrapEdgeCount(3) = 1) and EdgeIs(3, 0, fteNormal, 4) and G.DivisionEffect(3, D) and (E.Guard = D.Fault));
  Check('trap graph successful edge uses after state', G.TrapEdgeState(3, 0, State) and (State[RegEax] = G.AfterVersion(3, RegEax)) and (State[RegEdx] = G.AfterVersion(3, RegEdx)));
  Check('trap graph routine boundary distinct', G.TrapReachable(4) and (G.TrapEdgeCount(4) = 1) and EdgeIs(4, 0, fteBoundary, -1));
  CloseFlow;
  OpenFlow(['div rcx', 'idiv r8', 'ret']);
  Check('trap graph unknown guards keep both paths', G.BuildTrapFlow and (G.TrapEdgeCount(0) = 2) and EdgeIs(0, 0, fteDivideFault, -1) and EdgeIs(0, 1, fteNormal, 1) and (G.TrapEdgeCount(1) = 2) and G.TrapReachable(2));
  Check('trap graph unknown edges share guard', G.DivisionEffect(0, D) and G.TrapEdge(0, 0, E) and (E.Guard = D.Fault) and G.TrapEdge(0, 1, E) and (E.Guard = D.Fault));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x100a', 'xor ecx, ecx', 'div ecx', 'jmp 0x100c', 'mov eax, 7', 'ret']);
  Check('trap graph branch keeps bypass reachable', G.BuildTrapFlow and G.TrapReachable(3) and not G.TrapReachable(4) and G.TrapReachable(5) and G.TrapReachable(6));
  B := Cfg.BlockAt($100c); N := G.EntryVersion(B, RegEax); Live := 0; Dead := 0;
  for I := 0 to G.InputCount(N) - 1 do
    if G.TrapPhiInput(N, I, Reach) then
      if Reach then Inc(Live) else Inc(Dead);
  Check('trap graph phi predecessor mask preserves bypass only', (Live = 1) and (Dead = 1));
  Check('trap graph invalid phi input rejected', not G.TrapPhiInput(N, -1, Reach) and not G.TrapPhiInput(N, G.InputCount(N), Reach));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x1008', 'xor edx, edx', 'jmp 0x1000', 'ret']);
  Check('trap graph loop terminates with backedge', G.BuildTrapFlow and G.TrapReachable(3) and EdgeIs(3, 0, fteNormal, 0) and G.TrapReachable(4));
  N := G.EntryVersion(0, RegEax);
  Check('trap graph entry phi includes external entry and backedge', G.TrapPhiInput(N, 0, Reach) and Reach and G.TrapPhiInput(N, 1, Reach) and Reach);
  CloseFlow;
  OpenFlow(['div qword ptr [rcx]', 'ret']);
  Check('trap graph unmodeled memory division is conservative', G.BuildTrapFlow and (G.TrapEdgeCount(0) = 2) and EdgeIs(0, 0, fteUnmodeledDivision, -1) and (E.Guard = 0) and EdgeIs(0, 1, fteNormal, 1));
  Check('trap graph unmodeled fault has no fabricated state', not G.TrapEdgeState(0, 0, State) and (State[RegEax] = 0));
  CloseFlow;
  OpenFlow(['xor ecx, ecx', 'div ecx', 'ret'], True, False);
  Check('trap graph x86 proven fault', G.BuildTrapFlow and EdgeIs(1, 0, fteDivideFault, -1) and not G.TrapReachable(2));
  CloseFlow;
  OpenFlow(['div rcx', 'ret'], False);
  Check('trap graph unavailable in legacy flow', not G.BuildTrapFlow and not G.TrapReachable(0));
  CloseFlow;
  OpenFlow(['div rcx', 'jmp rax']);
  Check('trap graph rejects unresolved indirect CFG', not G.BuildTrapFlow and not G.TrapReachable(0));
  CloseFlow;
end;

procedure TestMemoryTrapFlow;
var G: TScalarFlow; Cfg: TCfg; Insns: TAsmInsns; E: TFlowTrapEdge; State: TFlowState;
  FirstOp: Integer;

  procedure OpenFlow(const Lines: array of string; const Mode64: Boolean = True);
  var K: Integer;
  begin
    SetLength(Insns, Length(Lines));
    for K := 0 to High(Lines) do
      if Lines[K] = 'ret' then ParseInsn($1000 + UInt64(K) * 2, 1, Lines[K], Insns[K])
      else ParseInsn($1000 + UInt64(K) * 2, 2, Lines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Lines)) * 2, Mode64);
    G := TScalarFlow.CreateDivisionAnalysis(Cfg);
  end;

  procedure CloseFlow;
  begin
    G.Free; Cfg.Free;
  end;

  function IsEffect(const Insn, Index: Integer; const Kind: TFlowTrapEdgeKind; const Bits: Integer): Boolean;
  begin
    Result := G.TrapEdge(Insn, Index, E) and (E.Kind = Kind) and (E.Target = -1) and
      (E.Guard = 0) and (E.Operation > 0) and (E.AccessBits = Bits) and not G.TrapEdgeState(Insn, Index, State);
  end;

begin
  OpenFlow(['mov al, byte ptr [rcx]', 'mov word ptr [rdx], ax', 'add dword ptr [rcx], 1', 'lea rax, [rcx]', 'push rax', 'pop rax', 'div qword ptr [rcx]', 'ret']);
  Check('memory trap builds and is idempotent', G.BuildMemoryTrapFlow and G.BuildMemoryTrapFlow);
  Check('memory trap byte read before normal', (G.TrapEdgeCount(0) = 2) and IsEffect(0, 0, fteMemoryReadFault, 8));
  Check('memory trap word write before normal', (G.TrapEdgeCount(1) = 2) and IsEffect(1, 0, fteMemoryWriteFault, 16));
  Check('memory trap RMW read', (G.TrapEdgeCount(2) = 3) and IsEffect(2, 0, fteMemoryReadFault, 32));
  FirstOp := E.Operation;
  Check('memory trap RMW write follows read', IsEffect(2, 1, fteMemoryWriteFault, 32) and (E.Operation > FirstOp));
  Check('memory trap RMW normal state', G.TrapEdge(2, 2, E) and (E.Kind = fteNormal) and (E.Target = 3) and G.TrapEdgeState(2, 2, State) and (State[FlowZF] = G.AfterVersion(2, FlowZF)));
  Check('memory trap LEA has no access fault', (G.TrapEdgeCount(3) = 1) and G.TrapEdge(3, 0, E) and (E.Kind = fteNormal));
  Check('memory trap push implicit write', IsEffect(4, 0, fteMemoryWriteFault, 64));
  Check('memory trap pop implicit read', IsEffect(5, 0, fteMemoryReadFault, 64));
  Check('memory trap division reads first', (G.TrapEdgeCount(6) = 3) and IsEffect(6, 0, fteMemoryReadFault, 64));
  FirstOp := E.Operation;
  Check('memory trap division arithmetic follows load', IsEffect(6, 1, fteUnmodeledDivision, 0) and (E.Operation > FirstOp));
  Check('memory trap return implicit read', IsEffect(7, 0, fteMemoryReadFault, 64));
  Check('memory trap return boundary follows read', G.TrapEdge(7, 1, E) and (E.Kind = fteBoundary));
  Check('memory trap switch back to division-only', G.BuildTrapFlow and (G.TrapEdgeCount(2) = 1) and (G.TrapEdgeCount(6) = 2));
  Check('memory trap switch back to ordered mode', G.BuildMemoryTrapFlow and (G.TrapEdgeCount(2) = 3));
  CloseFlow;
  OpenFlow(['mov eax, dword ptr [ecx]', 'push eax', 'pop eax', 'ret'], False);
  Check('memory trap x86 width', G.BuildMemoryTrapFlow and IsEffect(0, 0, fteMemoryReadFault, 32) and IsEffect(1, 0, fteMemoryWriteFault, 32) and IsEffect(2, 0, fteMemoryReadFault, 32));
  CloseFlow;
  OpenFlow(['xor ecx, ecx', 'div ecx', 'mov eax, dword ptr [rdx]', 'ret']);
  Check('memory trap proven division fault cuts suffix', G.BuildMemoryTrapFlow and (G.TrapEdgeCount(1) = 1) and not G.TrapReachable(2) and not G.TrapReachable(3));
  Check('memory trap register division records operation', G.TrapEdge(1, 0, E) and (E.Kind = fteDivideFault) and (E.Operation > 0) and G.TrapEdgeState(1, 0, State) and (State[RegEax] = G.BeforeVersion(1, RegEax)));
  CloseFlow;
  OpenFlow(['movss xmm0, dword ptr [rcx]', 'ret']);
  Check('memory trap unsupported operation stays opaque', G.BuildMemoryTrapFlow and (G.TrapEdgeCount(0) = 2) and G.TrapEdge(0, 0, E) and (E.Kind = fteUnmodeledInstruction) and (E.Operation = 0) and not G.TrapEdgeState(0, 0, State));
  Check('memory trap unsupported operation may complete', G.TrapReachable(1));
  CloseFlow;
  OpenFlow(['cmp dword ptr [rcx], 1', 'test byte ptr [rdx], 1', 'ret']);
  Check('memory trap compare/test read only', G.BuildMemoryTrapFlow and (G.TrapEdgeCount(0) = 2) and (G.TrapEdgeCount(1) = 2) and IsEffect(0, 0, fteMemoryReadFault, 32) and IsEffect(1, 0, fteMemoryReadFault, 8));
  CloseFlow;
  OpenFlow(['jmp rax']);
  Check('memory trap rejects unresolved indirect CFG', not G.BuildMemoryTrapFlow);
  CloseFlow;
end;

procedure TestTrapValues;
var G: TScalarFlow; Cfg: TCfg; Insns: TAsmInsns; N, B: Integer; V: UInt64;

  procedure OpenFlow(const Lines: array of string);
  var K: Integer;
  begin
    SetLength(Insns, Length(Lines));
    for K := 0 to High(Lines) do
      if Lines[K] = 'ret' then ParseInsn($1000 + UInt64(K) * 2, 1, Lines[K], Insns[K])
      else ParseInsn($1000 + UInt64(K) * 2, 2, Lines[K], Insns[K]);
    Cfg := TCfg.Create(Insns, $1000, $1000 + UInt64(Length(Lines)) * 2, True);
    G := TScalarFlow.CreateDivisionAnalysis(Cfg);
  end;

  procedure CloseFlow;
  begin
    G.Free; Cfg.Free;
  end;

  function IsConstant(const Node: Integer; const Expected: UInt64): Boolean;
  begin
    Result := (G.TrapValueOf(Node, V) = fvConstant) and (V = Expected);
  end;

begin
  OpenFlow(['test ecx, ecx', 'jz 0x100c', 'mov ebx, 99', 'xor ecx, ecx', 'div ecx', 'jmp 0x1010', 'mov ebx, 7', 'jmp 0x1010', 'add ebx, 1', 'mov eax, ebx', 'ret']);
  B := Cfg.BlockAt($1010);
  N := G.EntryVersion(B, RegEbx);
  Check('trap values original phi is not constant', G.ValueOf(N, V) <> fvConstant);
  Check('trap values requires explicit graph', not G.BuildTrapValues and (G.TrapValueOf(N, V) = fvUnknown));
  Check('trap values refinement builds', G.BuildMemoryTrapFlow and G.BuildTrapValues and G.BuildTrapValues);
  Check('trap values excludes dead predecessor', IsConstant(N, 7));
  Check('trap values propagates across arithmetic', IsConstant(G.AfterVersion(8, RegEbx), 8) and IsConstant(G.AfterVersion(9, RegEax), 8));
  Check('trap values leaves original graph unchanged', G.ValueOf(N, V) <> fvConstant);
  Check('trap values invalid nodes remain unknown', (G.TrapValueOf(-1, V) = fvUnknown) and (G.TrapValueOf(G.NodeCount + 1, V) = fvUnknown));
  Check('trap values graph mode switch invalidates cache', G.BuildTrapFlow and (G.TrapValueOf(N, V) = fvUnknown) and G.BuildTrapValues and IsConstant(N, 7));
  CloseFlow;
  OpenFlow(['test ecx, ecx', 'jz 0x100c', 'mov ebx, 99', 'div edx', 'nop', 'jmp 0x1010', 'mov ebx, 7', 'jmp 0x1010', 'add ebx, 1', 'mov eax, ebx', 'ret']);
  Check('trap values possible fault does not remove live predecessor', G.BuildMemoryTrapFlow and G.BuildTrapValues and (G.TrapValueOf(G.AfterVersion(9, RegEax), V) <> fvConstant));
  CloseFlow;
  OpenFlow(['sub rsp, 16', 'test ecx, ecx', 'jz 0x100e', 'mov dword ptr [rsp], 99', 'xor ecx, ecx', 'div ecx', 'jmp 0x1012', 'mov dword ptr [rsp], 7', 'jmp 0x1012', 'mov eax, dword ptr [rsp]', 'add eax, 1', 'add rsp, 16', 'ret']);
  Check('trap values memory phi refinement builds', G.BuildMemoryTrapFlow and G.BuildTrapValues);
  Check('trap values memory phi load and arithmetic', IsConstant(G.AfterVersion(9, RegEax), 7) and IsConstant(G.AfterVersion(10, RegEax), 8));
  CloseFlow;
  OpenFlow(['xor eax, eax', 'test ecx, ecx', 'jz 0x100a', 'inc eax', 'jmp 0x1002', 'ret']);
  Check('trap values loop unresolved recurrence stays unknown', G.BuildMemoryTrapFlow and G.BuildTrapValues and (G.TrapValueOf(G.BeforeVersion(5, RegEax), V) <> fvConstant));
  CloseFlow;
end;

procedure TestMicroIRStack;
var P, Q: TMicroProgram; Ins: TAsmInsn; Mode, B, I: Integer;
  Reg, Sp, Bp: string;

  procedure Supported(const Text: string; const Size: Integer; const Kind: TMicroStackKind);
  begin
    Check('stack MicroIR ' + IntToStr(Mode) + ' ' + Text,
      ParseInsn($1000, Size, Text, Ins) and TryLiftMicroIR(Ins, Mode, P) and ValidateMicroIR(P) and
      (P.StackKind = Kind) and not P.SummarySafe and not P.Lowerable and not P.MemoryBridge);
  end;

  procedure Unsupported(const Text: string; const Size: Integer);
  begin
    ParseInsn($1000, Size, Text, Ins);
    Check('stack MicroIR fallback ' + Text, not TryLiftMicroIR(Ins, Mode, P) and (P.Count = 0));
  end;

begin
  for I := 1 to 2 do
  begin
    Mode := I * 32; B := Mode div 8;
    Reg := RegName(RegEax, Mode); Sp := RegName(RegEsp, Mode); Bp := RegName(RegEbp, Mode);
    Supported('push ' + Reg, 1, msPush);
    Check('push stores entry value at decremented stack address', (P.Ops[1].Address.Disp = -B) and
      (P.Ops[2].Kind = miReadReg) and (P.Ops[3].Kind = miStackAdjust) and (Int64(P.Ops[3].Value) = -B) and
      (P.Ops[4].Kind = miStore) and (P.Ops[4].Right = 2));
    Supported('push ' + Sp, 1, msPush);
    Check('push stack pointer uses entry register', (P.Ops[2].Reg = RegEsp) and (P.Ops[2].Bits = Mode));
    Supported('push ' + Bp, 1, msPush);
    Supported('push -1', 2, msPush);
    Check('push immediate sign extends', (P.Ops[2].Kind = miLiteral) and (P.Ops[2].Value = High(UInt64)));
    Supported('push 0x12345678', 5, msPush);
    Supported('push ax', 2, msPush);
    Check('word push uses two bytes', (P.Ops[1].Address.Disp = -2) and (P.Ops[4].Bits = 16));
    Supported('pop ' + Reg, 1, msPop);
    Check('pop reads entry stack and increments before writing', (P.Ops[2].Kind = miLoad) and
      (P.Ops[3].Kind = miStackAdjust) and (P.Ops[3].Value = UInt64(B)) and (P.Ops[4].Left = 2));
    Supported('pop ' + Sp, 1, msPop);
    Check('pop stack pointer final write uses loaded value', (P.Ops[4].Reg = RegEsp) and (P.Ops[4].Left = 2));
    Supported('pop ax', 2, msPop);
    Check('word pop preserves upper register', (P.Ops[3].Value = 2) and (P.Ops[4].WriteMode = mwPreserve));
    Supported('call 0x1234', 5, msCall);
    Check('call stores next instruction and has direct target', (P.Ops[2].Value = $1005) and (P.Ops[4].Kind = miStore) and
      (P.Ops[5].Kind = miCall) and (P.Ops[5].Left = 0) and (P.Ops[5].Value = $1234));
    Q := P; Q.Ops[2].Value := $1000; Check('reject invalid call return address', not ValidateMicroIR(Q));
    Supported('call ' + Sp, 2, msCall);
    Check('indirect call samples stack pointer before adjustment', (P.Ops[3].Kind = miReadReg) and
      (P.Ops[3].Reg = RegEsp) and (P.Ops[6].Left = 3));
    Supported('ret', 1, msReturn);
    Check('return reads target from entry stack', (P.Ops[2].Kind = miLoad) and (P.Ops[4].Kind = miReturn) and (P.Ops[4].Left = 2));
    Supported('ret 0x10', 3, msReturn);
    Check('return cleanup includes return address', P.Ops[3].Value = UInt64(B + 16));
    Q := P; Q.Ops[3].Value := 1; Check('reject invalid return cleanup', not ValidateMicroIR(Q));
    Q := P; Q.Ops[4].Left := 3; Check('reject return using nonvalue effect', not ValidateMicroIR(Q));
    Q := P; Q.HasMemory := False; Check('reject hidden return load', not ValidateMicroIR(Q));
    Supported('leave', 1, msLeave);
    Check('leave loads saved frame pointer and derives stack from entry frame', (P.Ops[1].Address.Base = RegEbp) and
      (P.Ops[3].Reg = RegEbp) and (P.Ops[4].Reg = RegEbp));
    Supported('jmp ' + Reg, 2, msIndirectJump);
    Check('indirect jump without memory effects', not P.HasMemory and (P.Ops[2].Kind = miIndirectJump));
    Supported('lea ' + Reg + ', [' + Sp + '+4]', 4, msNone);
    Check('LEA is an address value without a memory access', not P.HasMemory and
      (P.Ops[1].Kind = miEffectiveAddress) and (P.Ops[1].Address.Base = RegEsp) and (P.Ops[2].Left = 1));
    Q := P; Q.Ops[1].Address.Scale := 3; Check('reject invalid effective address', not ValidateMicroIR(Q));
    Q := P; Q.Ops[2].Left := 0; Check('reject missing effective address value', not ValidateMicroIR(Q));
    Unsupported('push al', 1); Unsupported('pop 3', 1); Unsupported('ret 0x10000', 3);
    Unsupported('ret -1', 3); Unsupported('call word ptr [' + Reg + ']', 2);
    Unsupported('push dword ptr [' + Reg + ']', 2); Unsupported('jmp word ptr [' + Reg + ']', 2);
    Unsupported('retf', 1); Unsupported('enter 4, 0', 4); Unsupported('push 0x100', 2);
  end;
  Mode := 32;
  Supported('push 0xffffffff', 2, msPush);
  Check('x86 unsigned rendering of sign-extended immediate', P.Ops[2].Value = UInt64(High(Cardinal)));
  Supported('push 0xffffff80', 2, msPush);
  Unsupported('push 0xffffff7f', 2);
  Mode := 64;
  Unsupported('push 0xffffffff', 2);
  Supported('lea eax, [rcx+rdx*4-8]', 4, msNone);
  Check('LEA distinct address and destination widths', (P.Ops[1].Bits = 32) and (P.Ops[1].Address.Bits = 64) and (P.Ops[2].WriteMode = mwZeroUpper));
  Supported('lea rax, [ecx+edx*4-8]', 5, msNone);
  Check('LEA address override zero extends', (P.Ops[1].Bits = 64) and (P.Ops[1].Address.Bits = 32));
  Supported('lea rax, [rip+0x100]', 7, msNone);
  Check('LEA next IP relative', P.Ops[1].Address.Base = RegRip);
  Unsupported('lea al, [rax]', 2); Unsupported('lea rax, fs:[rax]', 4);
  Unsupported('push eax', 1); Unsupported('pop eax', 1); Unsupported('push 0x100000000', 5);
end;

type
  TReconstructionContext = class(TPseudoContext)
  public
    Is64: Boolean;
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; override;
    function JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean; override;
    function StringAt(const AAddress: UInt64; out AText: string): Boolean; override;
  end;

function TReconstructionContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
begin
  AInfo := Default(TRoutineInfo); AInfo.ParamCount := -1; AInfo.Returns := -1;
  case AAddress of
    $2000: AInfo.Name := 'CheckValue';
    $2002: AInfo.Name := 'NextValue';
    $2004: AInfo.Name := 'Observe';
    $2100: AInfo.Name := 'System.@UStrAsg';
    $2102: AInfo.Name := 'System.@UStrAddRef';
    $2104: AInfo.Name := 'System.@IntfCopy';
    $2106: AInfo.Name := 'System.@IntfClear';
    $2108: AInfo.Name := 'System.@UStrCopy';
    $2200: AInfo.Name := 'System._HandleAnyException';
    $2202: AInfo.Name := 'System._DoneExcept';
    $2204: AInfo.Name := 'System._HandleFinally';
    $2206: AInfo.Name := 'System.@TryFinallyExit';
    $2208: AInfo.Name := 'System.@RaiseExcept';
    $2300: AInfo.Name := 'kernel32.SetErrorMode';
    $2302: AInfo.Name := 'SetErrorMode';
    $2304: AInfo.Name := 'user32.ReleaseDC';
    $2306: AInfo.Name := 'CustomCleanup';
    $2400: AInfo.Name := 'CaptureValue';
    $2402: AInfo.Name := 'CapturePair';
  else Exit(False);
  end;
  AInfo.Known := True; AInfo.Source := NameMap;
  if Is64 then AInfo.Conv := ccWin64 else AInfo.Conv := ccRegister;
  if AAddress <= $2004 then
  begin
    AInfo.ParamCount := 0; AInfo.Returns := 1;
    if AAddress = $2004 then begin AInfo.ParamCount := 1; AInfo.Returns := 0; end;
  end;
  if (AAddress >= $2200) and (AAddress < $2300) then begin AInfo.ParamCount := 0; AInfo.Returns := 0; end;
  if AAddress = $2208 then AInfo.ParamCount := 1;
  if AAddress = $2300 then begin AInfo.Conv := ccStdcall; AInfo.ParamCount := 1; AInfo.Returns := 1; AInfo.Source := NameImport; end;
  if AAddress = $2304 then begin AInfo.Conv := ccStdcall; AInfo.ParamCount := 2; AInfo.Returns := 1; AInfo.Source := NameImport; end;
  if AAddress = $2402 then begin AInfo.ParamCount := 2; AInfo.Returns := 0; end;
  Result := True;
end;

function TReconstructionContext.JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean;
begin
  Result := (ATable = $3000) and (ACount in [3, 4]);
  if not Result then Exit;
  SetLength(ATargets, ACount);
  ATargets[0] := $1008; ATargets[1] := $100C; ATargets[2] := $1010;
  if ACount = 4 then begin ATargets[1] := $1008; ATargets[2] := $1008; ATargets[3] := $100C; end;
end;

function TReconstructionContext.StringAt(const AAddress: UInt64; out AText: string): Boolean;
begin
  Result := AAddress = $10000;
  if Result then AText := 'hello' else AText := '';
end;

function ReconstructionValue(const E: TExpr; const AInput, AProbe: Int64; var ACalls: Integer): Int64;
var L, R: Int64;
  function Width(const AValue: Int64): Int64;
  begin
    Result := AValue;
    case E.Bits of
      0: ;
      8: if E.Unsigned then Result := Byte(AValue) else Result := ShortInt(AValue);
      16: if E.Unsigned then Result := Word(AValue) else Result := SmallInt(AValue);
      32: if E.Unsigned then Result := Cardinal(AValue) else Result := Integer(AValue);
    else raise Exception.Create('Unsupported regression comparison width');
    end;
  end;
begin
  if E = nil then raise Exception.Create('Missing regression expression');
  case E.Kind of
    xConst: Exit(E.Value);
    xVar: if (E.Name = 'p1') or (E.Name = 'ebx') then Exit(AInput);
    xText: begin if E.Name = 'True' then Exit(1); if E.Name = 'False' then Exit(0); end;
    xUn: if E.Name = 'not' then Exit(Ord(ReconstructionValue(E.A, AInput, AProbe, ACalls) = 0));
    xCall:
      begin
        if (E.Name = 'CheckValue') and (Length(E.Args) = 0) then begin Inc(ACalls); Exit(AProbe); end;
        if Length(E.Args) = 1 then
        begin
          L := ReconstructionValue(E.Args[0], AInput, AProbe, ACalls);
          if (E.Name = 'Ord') or (E.Name = 'Boolean') then Exit(Ord(L <> 0));
          if E.Name = 'Cardinal' then Exit(Cardinal(L));
          if E.Name = 'Integer' then Exit(Integer(L));
          if E.Name = 'Byte' then Exit(Byte(L));
          if E.Name = 'ShortInt' then Exit(ShortInt(L));
          if E.Name = 'Int64' then Exit(L);
        end;
      end;
    xBin:
      begin
        L := ReconstructionValue(E.A, AInput, AProbe, ACalls);
        if E.Name = 'and' then
        begin
          if not IsBooleanExpr(E.A) or not IsBooleanExpr(E.B) then raise Exception.Create('Nonboolean regression AND');
          if L = 0 then Exit(0);
          Exit(Ord(ReconstructionValue(E.B, AInput, AProbe, ACalls) <> 0));
        end;
        if E.Name = 'or' then
        begin
          if not IsBooleanExpr(E.A) or not IsBooleanExpr(E.B) then raise Exception.Create('Nonboolean regression OR');
          if L <> 0 then Exit(1);
          Exit(Ord(ReconstructionValue(E.B, AInput, AProbe, ACalls) <> 0));
        end;
        R := ReconstructionValue(E.B, AInput, AProbe, ACalls); L := Width(L); R := Width(R);
        if E.Name = '=' then Exit(Ord(L = R));
        if E.Name = '<>' then Exit(Ord(L <> R));
        if E.Name = '<' then Exit(Ord(L < R));
        if E.Name = '<=' then Exit(Ord(L <= R));
        if E.Name = '>' then Exit(Ord(L > R));
        if E.Name = '>=' then Exit(Ord(L >= R));
      end;
  end;
  raise Exception.Create('Unsupported regression expression: ' + ExprText(E));
end;

function ReconstructionResult(const ABody: TStmts; const AInput, AProbe: Int64; out ACalls: Integer): Int64;
var LValue: Int64; LHaveValue, LExited: Boolean;
  procedure Walk(const AList: TStmts);
  var I: Integer; S: TStmt;
  begin
    for I := 0 to High(AList) do
    begin
      S := AList[I];
      case S.Kind of
        sAssign:
          begin
            if (S.Target = nil) or (S.Target.Kind <> xVar) or (S.Target.Name <> 'Result') then raise Exception.Create('Unsupported regression assignment');
            LValue := ReconstructionValue(S.Value, AInput, AProbe, ACalls); LHaveValue := True;
          end;
        sIf: if ReconstructionValue(S.Value, AInput, AProbe, ACalls) <> 0 then Walk(S.Body) else Walk(S.Other);
        sExit:
          begin
            if S.Value <> nil then begin LValue := ReconstructionValue(S.Value, AInput, AProbe, ACalls); LHaveValue := True; end;
            LExited := True;
          end;
        sLabel: ;
      else raise Exception.Create('Unsupported regression statement: ' + IntToStr(Ord(S.Kind)));
      end;
      if LExited then Exit;
    end;
  end;
begin
  ACalls := 0; LValue := 0; LHaveValue := False; LExited := False;
  Walk(ABody);
  if not LHaveValue then raise Exception.Create('Missing regression result');
  Result := LValue;
end;

procedure TestReconstruction;
var L: TLifter; S: TStructurer; Ctx: TReconstructionContext; B: TStmts; T: string; I, J, Calls: Integer; Actual: Int64;
  procedure Run(const ALines: array of string; const AIs64: Boolean = False);
  var Insns: TAsmInsns; K: Integer;
  begin
    S.Free; S := nil; L.Free; L := nil; B := nil;
    SetLength(Insns, Length(ALines));
    for K := 0 to High(ALines) do
      if not ParseInsn($1000 + UInt64(K) * 2, 2, ALines[K], Insns[K]) then raise Exception.Create('Invalid regression instruction: ' + ALines[K]);
    Ctx.Is64 := AIs64;
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, AIs64, Ctx);
    L.Run; S := TStructurer.Create(L); B := S.Build;
    T := PrintRoutine(L, B, DefaultPrintOptions);
  end;
  function Count(const APart: string): Integer;
  var P, Q: Integer;
  begin
    Result := 0; P := 1;
    repeat
      Q := Pos(APart, Copy(T, P, MaxInt));
      if Q = 0 then Exit;
      Inc(Result); Inc(P, Q + Length(APart) - 1);
    until P > Length(T);
  end;
  function CaseValue(const ALabel, AValue: string): Boolean;
  var P, Q: Integer; Part: string;
  begin
    P := Pos('    ' + ALabel + ':', T);
    if P = 0 then Exit(False);
    Part := Copy(T, P, MaxInt); Q := Pos('end;', Part);
    Result := (Q > 0) and Has(Copy(Part, 1, Q), 'Result := ' + AValue + ';');
  end;
begin
  L := nil; S := nil; Ctx := TReconstructionContext.Create;
  try
    Run(['cmp eax, 10', 'setl dl', 'movzx edx, dl', 'test edx, edx', 'je 0x1010', 'mov eax, 11', 'ret', 'nop', 'mov eax, 22', 'ret']);
    Check('reconstruction: SETcc retains signed comparison and both branches', Has(T, 'Integer(p1) < Integer($0A)') and Has(T, 'Result := $0B;') and Has(T, 'Result := $16;') and not Has(T, 'Ord(') and not Has(T, 'p2'), T);
    Check('reconstruction: SETcc below boundary', ReconstructionResult(B, 9, 0, Calls) = 11, T);
    Check('reconstruction: SETcc at boundary', ReconstructionResult(B, 10, 0, Calls) = 22, T);
    Check('reconstruction: SETcc negative input is signed', ReconstructionResult(B, -1, 0, Calls) = 11, T);
    Run(['mov eax, 255', 'movsx eax, al', 'ret']);
    Check('reconstruction: folded MOVSX retains minus one', Has(T, 'Result := -1;') and (ReconstructionResult(B, 0, 0, Calls) = -1), T);
    Run(['xor edx, edx', 'mov ecx, 1', 'cmp eax, 10', 'cmovl edx, ecx', 'mov eax, edx', 'ret']);
    Check('reconstruction: CMOV 0/1 becomes Boolean with original direction', Has(T, ': Boolean;') and not Has(T, 'IfThen(') and (ReconstructionResult(B, 9, 0, Calls) = 1) and (ReconstructionResult(B, 10, 0, Calls) = 0), T);
    Run(['mov edx, 1', 'xor ecx, ecx', 'cmp eax, 10', 'cmovl edx, ecx', 'mov eax, edx', 'ret']);
    Check('reconstruction: inverse CMOV preserves both values', Has(T, ': Boolean;') and not Has(T, 'IfThen(') and (ReconstructionResult(B, 9, 0, Calls) = 0) and (ReconstructionResult(B, 10, 0, Calls) = 1), T);
    Run(['xor edx, edx', 'cmp eax, eax', 'cmovnz edx, dword ptr [ecx]', 'mov eax, edx', 'ret']);
    Check('reconstruction: false CMOV still exposes memory source', Has(T, '^') or Has(T, 'cmovnz'), T);
    Run(['test ebx, ebx', 'jz 0x1010', 'call 0x2000', 'mov [ebp-4], eax', 'cmp dword ptr [ebp-4], 0', 'jz 0x1010', 'mov eax, 1', 'ret', 'xor eax, eax', 'ret']);
    Check('reconstruction: captured AND call printed once without local', Has(T, ' and ') and (Count('CheckValue()') = 1) and not Has(T, 'var_4') and not Has(T, 'goto'), T);
    for I := 0 to 1 do
      for J := 0 to 1 do
      begin
        Actual := ReconstructionResult(B, I, J, Calls);
        Check('reconstruction: AND result and call count ' + IntToStr(I) + '/' + IntToStr(J), (Actual = I * J) and (Calls = I), T);
      end;
    Run(['test ebx, ebx', 'jnz 0x1010', 'call 0x2000', 'mov [ebp-4], eax', 'cmp dword ptr [ebp-4], 0', 'jnz 0x1010', 'xor eax, eax', 'ret', 'mov eax, 1', 'ret']);
    Check('reconstruction: captured OR call printed once without local', Has(T, ' or ') and (Count('CheckValue()') = 1) and not Has(T, 'var_4'), T);
    for I := 0 to 1 do
      for J := 0 to 1 do
      begin
        Actual := ReconstructionResult(B, I, J, Calls);
        Check('reconstruction: OR result and call count ' + IntToStr(I) + '/' + IntToStr(J), (Actual = Ord((I <> 0) or (J <> 0))) and (Calls = 1 - I), T);
      end;
    Run(['call 0x2000', 'mov [ebp-4], eax', 'cmp dword ptr [ebp-4], 0', 'jz 0x100C', 'inc dword ptr [edi]', 'jmp 0x1000', 'xor eax, eax', 'ret']);
    Check('reconstruction: WHILE reevaluates call and retains body write', Has(T, 'while ') and not Has(T, 'while True') and not Has(T, 'var_4') and (Count('CheckValue()') = 1) and Has(T, 'PInteger(edi)^ := PInteger(edi)^ + 1;'), T);
    Run(['test ebx, ebx', 'jz 0x1010', 'call 0x2000', 'mov [ebp-4], eax', 'cmp dword ptr [ebp-4], 0', 'jz 0x1010', 'mov eax, [ebp-4]', 'ret', 'xor eax, eax', 'ret']);
    Check('reconstruction: reused call result stays captured', Has(T, 'var_4 := CheckValue();') and Has(T, 'Result := var_4;') and (Count('CheckValue()') = 1), T);
    Run(['lea eax, [ebp-4]', 'call 0x2004', 'test ebx, ebx', 'jz 0x1014', 'call 0x2000', 'mov [ebp-4], eax', 'cmp dword ptr [ebp-4], 0', 'jz 0x1014', 'mov eax, 1', 'ret', 'xor eax, eax', 'ret']);
    Check('reconstruction: escaped local keeps address and store order', Has(T, 'Observe(@var_4);') and Has(T, 'var_4 := CheckValue();') and (Pos('Observe(', T) < Pos('CheckValue()', T)) and (Count('CheckValue()') = 1), T);
    Run(['test ebx, ebx', 'jz 0x1012', 'call 0x2000', 'mov [ebp-4], eax', 'mov eax, [edi]', 'cmp [ebp-4], eax', 'jz 0x1012', 'mov eax, 1', 'ret', 'xor eax, eax', 'ret']);
    Check('reconstruction: call stays before memory read', Has(T, 'var_4 := CheckValue();') and Has(T, 'PInteger(edi)^') and (Pos('CheckValue()', T) < Pos('PInteger(edi)^', T)) and (Count('CheckValue()') = 1), T);
    Run(['test ebx, ebx', 'jz 0x1012', 'call 0x2000', 'mov [ebp-4], eax', 'call 0x2002', 'cmp [ebp-4], eax', 'jz 0x1012', 'mov eax, 1', 'ret', 'xor eax, eax', 'ret']);
    Check('reconstruction: independent calls retain order and multiplicity', Has(T, 'var_4 := CheckValue();') and (Pos('CheckValue()', T) < Pos('NextValue()', T)) and (Count('CheckValue()') = 1) and (Count('NextValue()') = 1), T);
    Run(['inc dword ptr [edi]', 'test ebx, ebx', 'jz 0x1000', 'call 0x2000', 'test eax, eax', 'jnz 0x1000', 'xor eax, eax', 'ret']);
    Check('reconstruction: loop back edge retains lazy call guard', Has(T, 'repeat') and Has(T, 'until ') and Has(T, ' and ') and (Count('CheckValue()') = 1) and (Length(B) > 0) and (B[0].Kind = sRepeat), T);
    if (Length(B) > 0) and (B[0].Kind = sRepeat) then
      for I := 0 to 1 do
        for J := 0 to 1 do
        begin
          Calls := 0; Actual := ReconstructionValue(B[0].Value, I, J, Calls);
          Check('reconstruction: back edge skips call and preserves exit ' + IntToStr(I) + '/' + IntToStr(J), (Actual = I * (1 - J)) and (Calls = I), T);
        end;
    Run(['sub eax, 5', 'cmp eax, 2', 'ja 0x1014', 'jmp dword ptr [eax*4+0x3000]', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret', 'mov eax, 0', 'ret']);
    Check('reconstruction: biased table restores selector and branch values', Has(T, 'case p1 of') and CaseValue('5', '$0A') and CaseValue('6', '$14') and CaseValue('7', '$1E') and not Has(T, 'if ') and not Has(T, 'eax :='), T);
    Check('reconstruction: table default survives once', Has(T, 'else') and (Count('Result := 0;') = 1), T);
    Run(['sub eax, 5', 'cmp eax, 3', 'ja 0x1014', 'jmp dword ptr [eax*4+0x3000]', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret', 'mov eax, 0', 'ret']);
    Check('reconstruction: table range preserves shared and distinct targets', CaseValue('5..7', '$0A') and CaseValue('8', '$14') and (Count('Result := 0;') = 1), T);
    Run(['add eax, 3', 'cmp eax, 2', 'ja 0x1014', 'jmp dword ptr [eax*4+0x3000]', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret', 'mov eax, 0', 'ret']);
    Check('reconstruction: negative table labels retain branch mapping', Has(T, 'case p1 of') and CaseValue('-3', '$0A') and CaseValue('-2', '$14') and CaseValue('-1', '$1E'), T);
    Run(['sub eax, 0x7FFFFFFF', 'cmp eax, 2', 'ja 0x1014', 'jmp dword ptr [eax*4+0x3000]', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret', 'mov eax, 0', 'ret']);
    Check('reconstruction: overflowing table bias stays explicit', not Has(T, 'case p1 of') and CaseValue('0', '$0A') and CaseValue('2', '$1E') and Has(T, '2147483647') and (Count('Result := 0;') = 1), T);
    Run(['sub eax, 5', 'cmp eax, 2', 'jg 0x1014', 'jmp dword ptr [eax*4+0x3000]', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret', 'mov eax, 0', 'ret']);
    Check('reconstruction: signed guard does not prove full table bounds', Has(T, 'if ') and not Has(T, 'case p1 of') and Has(T, 'Result := 0;'), T);
    Run(['cmp ecx, 1', 'je 0x1010', 'cmp ecx, 5', 'je 0x1014', 'cmp ecx, 9', 'je 0x1018', 'mov eax, 40', 'ret', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret'], True);
    Check('reconstruction: sparse case retains every label and default', Has(T, 'case ') and CaseValue('1', '$0A') and CaseValue('5', '$14') and CaseValue('9', '$1E') and (Count('Result := $28;') = 1) and not Has(T, 'jump-table'), T);
    Run(['cmp cl, 1', 'je 0x1010', 'cmp ecx, 5', 'je 0x1014', 'cmp ecx, 9', 'je 0x1018', 'mov eax, 40', 'ret', 'mov eax, 10', 'ret', 'mov eax, 20', 'ret', 'mov eax, 30', 'ret'], True);
    Check('reconstruction: mixed selector widths retain separate first test', (Count('if ') = 3) and not Has(T, 'case ') and Has(T, 'Byte(1)') and Has(T, 'Cardinal(5)') and Has(T, 'Result := $0A;') and Has(T, 'Result := $28;'), T);
    Run(['push ebp', 'mov ebp, esp', 'sub esp, 4', 'cmp eax, edx', 'sete cl', 'movzx ecx, cl', 'mov word ptr [ebp-4], cx', 'movzx eax, word ptr [ebp-4]', 'leave', 'ret']);
    Check('reconstruction: Boolean-like WORD storage remains sixteen bits', (L.StorageBits('var_4') = 16) and Has(T, 'var_4: Word;') and not Has(T, 'var_4: Boolean;'), T);
    Run(['push ebp', 'mov ebp, esp', 'sub esp, 4', 'mov dword ptr [ebp-4], 0', 'mov edx, 0x10000', 'lea eax, [ebp-4]', 'call 0x2100', 'mov eax, [ebp-4]', 'leave', 'ret']);
    Check('reconstruction: managed string keeps initialization and literal', Has(T, 'var_4: string;') and Has(T, 'Initialize(var_4);') and Has(T, 'var_4 := ''hello'';'), T);
    Run(['sub rsp, 40', 'mov rdx, 0x10000', 'lea rcx, [rsp+8]', 'mov r8d, 1', 'mov r9d, 2', 'call 0x2108', 'mov rax, [rsp+8]', 'add rsp, 40', 'ret'], True);
    Check('reconstruction: Win64 hidden string result uses correct arguments', Has(T, 'Copy(''hello'', 1, 2)') and not Has(T, 'p1'), T);
    Run(['call 0x2102', 'ret']);
    Check('reconstruction: string reference count operation remains visible', Has(T, 'p1: string') and (Count('_UStrAddRef(p1)') = 1), T);
    Run(['push ebp', 'mov ebp, esp', 'sub esp, 4', 'mov edx, eax', 'lea eax, [ebp-4]', 'call 0x2104', 'mov eax, [ebp-4]', 'mov edx, [eax]', 'push eax', 'call dword ptr [edx+4]', 'leave', 'ret']);
    Check('reconstruction: interface copy and VMT call retain receiver', Has(T, 'var_4: IInterface;') and (Count('var_4._AddRef()') = 1), T);
    Run(['cmp ecx, 3', 'jge 0x1022', 'xor edx, edx', 'cmp edx, 5', 'jge 0x101C', 'inc edx', 'test eax, eax', 'jz 0x1006', 'cmp edx, 3', 'je 0x101C', 'add ebx, edx', 'jmp 0x1006', 'nop', 'nop', 'inc ecx', 'jmp 0x1000', 'nop', 'mov eax, ebx', 'ret']);
    Check('reconstruction: nested loops keep inner BREAK and CONTINUE', (Count('while ') = 2) and Has(T, 'Break;') and Has(T, 'Continue;') and not Has(T, 'goto'), T);
    Run(['xor ecx, ecx', 'cmp ecx, 10', 'jge 0x1010', 'add dword ptr [ebx], ecx', 'inc ecx', 'jmp 0x1002', 'nop', 'nop', 'ret']);
    Check('reconstruction: counted FOR keeps bounds and memory effect', Has(T, 'for ecx := 0 to 9 do') and Has(T, 'PInteger(ebx)^ := PInteger(ebx)^ + ecx;'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x1028', 'nop', 'nop', 'jmp 0x2200', 'mov dword ptr [ebp-4], 2', 'call 0x2202', 'jmp 0x1028', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('reconstruction: SEH except keeps protected and handler writes', Has(T, 'try') and Has(T, 'except') and Has(T, 'var_4 := 1;') and Has(T, 'var_4 := 2;') and not Has(T, '_DoneExcept'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'inc dword ptr [ebp-4]', 'ret', 'nop', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('reconstruction: SEH finally retains one cleanup', Has(T, 'try') and Has(T, 'finally') and (Count('var_4 := var_4 + 1;') + Count('Inc(var_4);') = 1), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push ebx', 'inc dword ptr [ebp-4]', 'ret', 'nop', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('reconstruction: unbalanced finally stays explicit', not Has(T, 'finally'), T);
  finally S.Free; L.Free; Ctx.Free; end;
end;

procedure TestLegacySehFrames;
var L: TLifter; S: TStructurer; Ctx: TReconstructionContext; B: TStmts; T: string; I: Integer; LHasTable: Boolean;
  procedure Run(const ALines: array of string);
  var Insns: TAsmInsns; I: Integer;
  begin
    S.Free; S := nil; L.Free; L := nil; B := nil;
    SetLength(Insns, Length(ALines));
    for I := 0 to High(ALines) do
      if not ParseInsn($1000 + UInt64(I) * 2, 2, ALines[I], Insns[I]) then raise Exception.Create('Invalid SEH regression instruction: ' + ALines[I]);
    L := TLifter.Create(Insns, $1000, $1000 + UInt64(Length(Insns)) * 2, False, Ctx);
    L.Run; S := TStructurer.Create(L); B := S.Build;
    T := PrintRoutine(L, B, DefaultPrintOptions);
  end;
  function FrameMatches(const AHandler, AFinally, AContinue: UInt64; const APop: Integer; const AExcept: Boolean): Boolean;
  var I: Integer; F: TFrame;
  begin
    Result := False;
    for I := 0 to High(L.Cfg.Frames) do
    begin
      F := L.Cfg.Frames[I];
      if F.HandlerAddr = AHandler then Exit((F.FinallyAddr = AFinally) and (F.ContinueAddr = AContinue) and (F.PopFirst = APop) and (F.IsExcept = AExcept));
    end;
  end;
  function SharedReturnAfterTry(const ATryDepth: Integer; const AContinue, AExit: UInt64): Boolean;
  var J: Integer; N: TStmt;
  begin
    Result := False;
    if (Length(B) <> 3) or (B[0].Kind <> sTry) or (B[1].Kind <> sLabel) or (B[2].Kind <> sExit) then Exit;
    if (B[1].Address <> AContinue) or not B[1].Used or (B[2].Address <> AExit) then Exit;
    if (B[2].Value = nil) or (B[2].Value.Kind <> xConst) or (B[2].Value.Value <> 9) then Exit;
    N := B[0];
    for J := 1 to ATryDepth - 1 do
    begin
      if (Length(N.Body) <> 1) or (N.Body[0].Kind <> sTry) then Exit;
      N := N.Body[0];
    end;
    if (N.TryKind <> 'finally') or (Length(N.Body) <> 1) or (N.Body[0].Kind <> sIf) then Exit;
    N := N.Body[0];
    if (Length(N.Body) <> 2) or (Length(N.Other) <> 0) or (N.Body[0].Kind <> sCall) or (N.Body[1].Kind <> sGoto) then Exit;
    Result := (N.Body[1].Address = AContinue) and (N.Body[1].LabelNo = B[1].LabelNo);
  end;
  function Count(const APart: string): Integer;
  var P, Q: Integer;
  begin
    Result := 0; P := 1;
    repeat
      Q := Pos(APart, Copy(T, P, MaxInt));
      if Q = 0 then Exit;
      Inc(Result); Inc(P, Q + Length(APart) - 1);
    until P > Length(T);
  end;
begin
  L := nil; S := nil; Ctx := TReconstructionContext.Create;
  try
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: classical handler and normal continuation pair exactly', (Length(L.Cfg.Frames) = 1) and FrameMatches($1020, $101C, $1024, 8, False), T);
    Check('legacy SEH: classical cleanup appears once without frame assembly', Has(T, 'try') and Has(T, 'finally') and not Has(T, 'fs:[') and not Has(T, '{ asm:') and (Count('var_4 := var_4 + 1;') + Count('Inc(var_4);') = 1), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'jne 0x1016', 'call 0x2206', 'jmp 0x102C', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: TryFinallyExit keeps the normal restore and handler', (Length(L.Cfg.Frames) = 1) and FrameMatches($1028, $1022, $102C, 11, False), T);
    Check('legacy SEH: early runtime exit retains one finally cleanup and continuation', Has(T, 'finally') and (Count('Observe(7);') = 1) and Has(T, 'Result := 9;') and not Has(T, 'fs:[') and not Has(T, '{ asm:'), T);
    Check('legacy SEH: early runtime exit targets the shared return after its try body', SharedReturnAfterTry(1, $102C, $1030), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'jne 0x1016', 'call 0x2000', 'jmp 0x102C', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: unrelated call does not authorize an exit past cleanup', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x104C', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'xor eax, eax', 'push ebp', 'push 0x103C', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'jne 0x102A', 'call 0x2206', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x1050', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1040', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1036', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x1050', 'jmp 0x2200', 'call 0x2202', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: nested finally pairs with its handler instead of the early outer restore', FrameMatches($103C, $1036, $1040, 21, False), T);
    Check('legacy SEH: enclosing except keeps the normal outer restore', (Length(L.Cfg.Frames) = 2) and FrameMatches($104C, $104E, $1050, 32, True), T);
    Check('legacy SEH: alternate unwind preserves cleanup without argument pollution', (Count('Observe(7);') = 1) and Has(T, 'finally') and Has(T, 'except') and not Has(T, 'fs:[') and not Has(T, '{ asm:'), T);
    Check('legacy SEH: nested runtime exit keeps the shared return outside both try bodies', SharedReturnAfterTry(2, $1050, $1054), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1800', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov eax, 7', 'call 0x2400', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1808', 'mov eax, 9', 'call 0x2400', 'ret']);
    Check('legacy SEH: missing handler remains unstructured', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Check('legacy SEH: missing handler cannot leak frame words into body or cleanup calls', Has(T, 'CaptureValue(7)') and Has(T, 'CaptureValue(9)') and (Count('CaptureValue(') = 2), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov eax, 7', 'call 0x2400', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push ebx', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101E', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: additional cleanup push still rejects the frame', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Check('legacy SEH: rejected balanced-pattern frame cannot add call arguments', Has(T, 'CaptureValue(7)') and (Count('CaptureValue(') = 1), T);
    Check('legacy SEH: rejected frame retains extent through handler and continuation', L.Cfg.ReachedEnd >= $102E, IntToHex(L.Cfg.ReachedEnd, 1));
    Run(['push ebp', 'mov ebp, esp', 'test ebx, ebx', 'jnz 0x100C', 'xor eax, eax', 'push ebp', 'push 0x1026', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov eax, 7', 'call 0x2004', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102A', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: branch into frame setup is not structured', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'leave', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: cleanup leave cannot prove return-stack balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'xchg eax, esp', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: cleanup xchg eax, esp cannot prove return-stack balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push 7', 'call 0x2300', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: qualified stdcall cleanup preserves balanced finally', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and (Count('SetErrorMode(7)') = 1), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push 7', 'call 0x2302', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: unqualified API name cannot prove callee stack cleanup', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push 7', 'push 8', 'call 0x2300', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: known stdcall leaves unmatched pushes unbalanced', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop eax', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: second restore pop cannot replace the zero address register', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and (L.Cfg.Role[10] <> irFramePop), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop eax', 'mov fs:[eax], edx', 'push 0x1024', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: third restore pop cannot replace the zero address register', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and (L.Cfg.Role[11] <> irFramePop), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop edx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: second restore pop cannot replace the prior FS chain', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and (L.Cfg.Role[10] <> irFramePop), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop edx', 'mov fs:[eax], edx', 'push 0x1024', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: third restore pop cannot replace the prior FS chain', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and (L.Cfg.Role[11] <> irFramePop), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1020', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1024', 'pushfd', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: implicit flags push cannot prove return-stack balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push ax', 'pop eax', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: word push and dword pop do not balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push eax', 'pop ax', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: dword push and word pop do not balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'inc dword ptr [ebp-4]', 'pop ax', 'jmp eax', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: word pop cannot supply a dword indirect finally return', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'loop 0x1026', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101E', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: LOOP cannot bypass protected cleanup', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'loop 0x100A', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x101E', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: LOOP into frame setup stays explicit', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and (L.Cfg.Role[5] <> irFrameSet), T);
    Run(['cmp eax, 2', 'ja 0x1006', 'jmp dword ptr [eax*4+0x3000]', 'push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1026', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102A', 'inc dword ptr [ebp-4]', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    LHasTable := False;
    for I := 0 to L.Cfg.BlockCount - 1 do
      if Length(L.Cfg.Blocks[I].CaseTargets) = 3 then LHasTable := True;
    Check('legacy SEH: resolved table entering setup removes frame-skipping roles', LHasTable and (Length(L.Cfg.Frames) = 0) and (L.Cfg.Role[6] <> irFrameSet) and (L.Cfg.Role[8] <> irFrameSet), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push eax', 'add sp, 4', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: word stack-pointer arithmetic cannot prove dword stack balance', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push word ptr [ebx]', 'pop eax', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: word memory push cannot balance a dword pop', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push eax', 'pop word ptr [ebx]', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, [ebp-4]', 'pop ebp', 'ret']);
    Check('legacy SEH: word memory pop cannot balance a dword push', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor edx, edx', 'push ebp', 'push 0x1800', 'push dword ptr fs:[edx]', 'mov fs:[edx], esp', 'call 0x2402', 'xor edx, edx', 'pop ecx', 'pop eax', 'pop eax', 'mov fs:[edx], ecx', 'mov eax, 7', 'call 0x2402', 'pop ebp', 'ret']);
    Check('legacy SEH: unproven frame preserves setup and restore zero-valued call arguments', Has(T, 'CapturePair(p1, 0);') and Has(T, 'CapturePair(7, 0);') and (Count('CapturePair(') = 2), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push 7', 'call 0x9000', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: fresh unknown stack arguments require an explicit ABI assumption', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and Has(L.Cfg.Notes.Text, 'callee-cleanup assumed for 4 bytes') and Has(L.Cfg.Notes.Text, 'ABI is not proven'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push 7', 'call 0x9000', 'add esp, 4', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: explicit caller cleanup preserves finally without ABI assumptions', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and not Has(L.Cfg.Notes.Text, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push ebx', 'call 0x9000', 'pop ebx', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: saved-register push and pop preserve finally without ABI assumptions', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and not Has(L.Cfg.Notes.Text, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'push 7', 'test ebx, ebx', 'jz 0x1024', 'nop', 'call 0x9000', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: branch join prevents a fresh-argument cleanup assumption', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and not Has(L.Cfg.Notes.Text, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1022', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'jmp 0x1026', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1026', 'push 7', 'call 0x9000', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH: discarded frame leaves no unused ABI assumption note', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and not Has(L.Cfg.Notes.Text, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push 7', 'push 0', 'call 0x2304', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: qualified two-argument API cleanup uses its exact contract', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and (Count('ReleaseDC(0, 7)') = 1) and not Has(T, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1026', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102A', 'push 8', 'push 7', 'push 0', 'call 0x2304', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: known two-argument cleanup cannot consume an extra stack value', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and Has(T, 'SEH frame at 0x1004:') and not Has(T, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1024', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'mov dword ptr [ebp-4], 1', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1028', 'push 7', 'push 0', 'call 0x2306', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: named unknown cleanup keeps the rejected-frame explanation', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and Has(T, 'SEH frame at 0x1004:') and Has(T, 'CustomCleanup(') and not Has(T, 'callee-cleanup assumed'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'test ebx, ebx', 'je 0x1016', 'mov eax, 9', 'jmp 0x2208', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: resolved RaiseExcept terminal preserves its finally', (Length(L.Cfg.Frames) = 1) and Has(T, 'finally') and (Count('Observe(7);') = 1) and not Has(T, 'SEH frame at'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'test ebx, ebx', 'je 0x1016', 'mov eax, 9', 'jmp 0x9000', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: unknown external terminal keeps an addressed rejection', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and Has(T, 'SEH frame at 0x1004:') and Has(L.Cfg.Notes.Text, '0x1014') and Has(L.Cfg.Notes.Text, '0x9000'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'test ebx, ebx', 'je 0x1016', 'mov eax, 9', 'jmp 0x2000', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: ordinary named terminal is not an exception unwind', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and Has(T, 'SEH frame at 0x1004:') and Has(L.Cfg.Notes.Text, '0x2000'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1046', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'xor eax, eax', 'push ebp', 'push 0x1036', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'je 0x1024', 'call 0x2206', 'pop dword ptr fs:[0]', 'add esp, 8', 'jmp 0x104A', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x103A', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1030', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x104A', 'jmp 0x2200', 'call 0x2202', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: direct FS restore retains nested cleanup and shared continuation', (Length(L.Cfg.Frames) = 2) and Has(T, 'finally') and Has(T, 'except') and (Count('Observe(7);') = 1) and Has(T, 'Result := 9;') and not Has(T, 'fs:[') and not Has(T, '{ asm:'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1046', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'xor eax, eax', 'push ebp', 'push 0x1036', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'je 0x1024', 'call 0x2206', 'pop dword ptr fs:[0]', 'add esp, 4', 'jmp 0x104A', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x103A', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1030', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x104A', 'jmp 0x2200', 'call 0x2202', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: partial direct FS restore cannot prove an unwind', not Has(T, 'finally') and (L.Cfg.Role[15] <> irFramePop) and Has(T, 'SEH frame at 0x100E:'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1046', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'xor eax, eax', 'push ebp', 'push 0x1036', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'je 0x1020', 'call 0x2206', 'pop dword ptr fs:[0]', 'add esp, 8', 'jmp 0x104A', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x103A', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1030', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'jmp 0x104A', 'jmp 0x2200', 'call 0x2202', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: entry into direct FS restore cannot prove an unwind', not Has(T, 'finally') and (L.Cfg.Role[15] <> irFramePop) and Has(T, 'SEH frame at 0x100E:'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor edx, edx', 'push ebp', 'push 0x1022', 'push dword ptr fs:[edx]', 'mov fs:[edx], esp', 'call 0x2402', 'xor edx, edx', 'pop ecx', 'pop eax', 'pop eax', 'mov fs:[edx], ecx', 'push 0x1026', 'mov eax, 7', 'call 0x2402', 'ret', 'jmp 0x2204', 'jmp 0x101C', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: accepted frame preserves setup and cleanup zero arguments', (Length(L.Cfg.Frames) = 1) and (L.Cfg.Role[2] = irNormal) and (L.Cfg.Role[8] = irNormal) and (Count('edx := 0;') = 2) and (Pos('edx := 0;', T) < Pos('try', T)) and Has(T, 'CapturePair(eax, edx);') and Has(T, 'CapturePair(7, edx);') and not Has(T, 'p2') and not Has(T, 'undefined'), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x104C', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'xor eax, eax', 'push ebp', 'push 0x1032', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'je 0x1020', 'call 0x2206', 'jmp 0x103A', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1036', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x102C', 'mov eax, 3', 'call 0x2004', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x1050', 'mov eax, 8', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1046', 'mov eax, 9', 'pop ebp', 'ret']);
    Check('legacy SEH round 2: inner unwind can reach the enclosing normal restore', (Length(L.Cfg.Frames) = 2) and (Count('finally') = 2) and (Count('Observe(3);') = 1) and (Count('Observe(7);') = 1) and (Count('Observe(8);') = 1) and Has(T, 'Result := 9;') and not Has(T, 'fs:['), T);
    Run(['push ebp', 'mov ebp, esp', 'xor eax, eax', 'push ebp', 'push 0x1028', 'push dword ptr fs:[eax]', 'mov fs:[eax], esp', 'cmp ebx, 0', 'je 0x1016', 'call 0x2206', 'jmp 0x1030', 'xor eax, eax', 'pop edx', 'pop ecx', 'pop ecx', 'mov fs:[eax], edx', 'push 0x102C', 'mov eax, 7', 'call 0x2004', 'ret', 'jmp 0x2204', 'jmp 0x1022', 'mov eax, 3', 'call 0x2004', 'mov eax, ebx', 'pop bx', 'ret']);
    Check('legacy SEH round 2: word pop cannot prove a shared unwind epilogue', (Length(L.Cfg.Frames) = 0) and not Has(T, 'finally') and Has(T, 'SEH frame at 0x1004:'), T);
  finally S.Free; L.Free; Ctx.Free; end;
end;


procedure TestPredicateSafety;
var P, Q, E, R, F, W: TExpr;
begin
  NewArena;
  P := A.Bin('>', V('p1'), C(0)); P.Bits := 32;
  Q := A.Bin('<>', A.Call('ReadState', []), C(0));
  E := A.Bin('<>', A.Bin('and', A.Cast('Ord', P), A.Cast('Ord', Q)), C(0));
  R := NormalizeCondition(A, E);
  Check('predicate safety: eager ordinal and retains unconditional call', (R = E) and R.SideEffect and R.Volatile, ExprText(R));
  Q := A.Bin('<>', A.Deref(V('ptr'), 32), C(0));
  E := A.Bin('<>', A.Bin('and', A.Cast('Ord', P), A.Cast('Ord', Q)), C(0));
  R := NormalizeCondition(A, E);
  Check('predicate safety: eager ordinal and retains unconditional load', (R = E) and R.Volatile and ExprHasVar(R, 'ptr'), ExprText(R));
  Q := A.Bin('<>', A.Call('ReadState', []), C(0));
  E := A.Bin('and', Q, A.Text_('False')); R := NormalizeCondition(A, E);
  Check('predicate safety: call before false still executes once', (R = E) and (CallCount(R) = 1), ExprText(R));
  E := A.Bin('and', A.Text_('False'), Q); R := NormalizeCondition(A, E);
  Check('predicate safety: unreachable short circuit call is removed', (R.Kind = xText) and (R.Name = 'False') and (CallCount(R) = 0), ExprText(R));
  E := A.Bin('or', A.Bin('and', A.Deref(V('ptr'), 32), A.Const_(-256, 64)), A.Cast('Ord', P));
  R := A.Bin('and', E, C(255));
  Check('predicate safety: masked upper bits do not discard memory read', R.Volatile and ExprHasVar(R, 'ptr'), ExprText(R));
  F := A.Bin('div', V('numerator'), V('denominator'));
  E := A.Bin('and', A.Bin('>', F, C(0)), A.Text_('False')); R := NormalizeCondition(A, E);
  Check('predicate safety: constant condition retains division trap', (R = E) and ExprHasVar(R, 'denominator'), ExprText(R));
  R := A.Cast('Byte', A.Bin('and', F, A.Const_(-256, 64)));
  Check('predicate safety: narrowing retains division trap', not IsConst(R) and ExprHasVar(R, 'denominator') and Has(ExprText(R), 'div'), ExprText(R));
  R := A.Bin('*', F, C(0));
  Check('predicate safety: multiplication by zero retains division trap', not IsConst(R) and ExprHasVar(R, 'denominator') and Has(ExprText(R), 'div'), ExprText(R));
  E := A.Cast('Int64', V('p1')); R := ReplaceExpr(A, E, V('p1'), C(9));
  Check('predicate safety: substitution retains pure cast width', (R.Bits = 64) and not R.SideEffect and not R.Volatile, ExprText(R));
  F := A.Call('ReadState', []); R := ReplaceExpr(A, E, V('p1'), F);
  Check('predicate safety: substitution retains inserted call effects', (R.Bits = 64) and R.SideEffect and R.Volatile and (Length(R.Args) = 1) and (R.Args[0] = F), ExprText(R));
  F := A.Deref(V('ptr'), 32); R := ReplaceExpr(A, E, V('p1'), F);
  Check('predicate safety: substitution retains inserted volatile load', (R.Bits = 64) and R.Volatile and not R.SideEffect and (Length(R.Args) = 1) and (R.Args[0] = F), ExprText(R));
  W := V('wide'); W.Bits := 64;
  E := A.Bin('+', W, V('removed')); R := ReplaceExpr(A, E, V('removed'), C(0));
  Check('predicate safety: substitution does not narrow shared scalar', (R = W) and (W.Bits = 64), ExprText(R));
  E := A.Bin('<>', A.Cast('Boolean', V('raw')), C(1)); R := NormalizeCondition(A, E);
  Check('predicate safety: raw Boolean is not canonical zero or one', R = E, ExprText(R));
  E := A.Bin('<>', A.Cast('LongBool', V('raw')), C(1)); R := NormalizeCondition(A, E);
  Check('predicate safety: LongBool is not canonical zero or one', R = E, ExprText(R));
  Q := A.Bin('<', V('possibly_float'), V('other'));
  E := A.Bin('=', A.Cast('Ord', Q), C(0)); R := NormalizeCondition(A, E);
  Check('predicate safety: untyped comparison keeps logical negation', (R.Kind = xUn) and (R.Name = 'not') and (R.A = Q), ExprText(R));
  E := A.Bin('or', Q, A.Bin('>=', Q.A, Q.B)); R := NormalizeCondition(A, E);
  Check('predicate safety: unordered relational pair is not exhaustive', R = E, ExprText(R));
end;

procedure TestIdiomSafety;
var L: TStmts; W, S: TStmt; E: TExpr; T: string;
begin
  NewArena;
  L := Stmts([Asg(V('t1'), A.Bin('div', V('p1'), V('p2')))]);
  ApplyAllIdioms(A, L); T := Text(L);
  Check('idiom safety: unused division retains possible exception', (Length(L) = 1) and (L[0].Kind = sAssign) and Has(T, 'div'), T);
  NewArena;
  L := Stmts([Asg(V('t1'), A.Deref(V('p1'), 32))]);
  ApplyAllIdioms(A, L); T := Text(L);
  Check('idiom safety: unused load retains possible exception', (Length(L) = 1) and (L[0].Kind = sAssign) and (L[0].Value.Kind = xDeref), T);
  NewArena;
  W := A.Stmt(sWhile); W.Value := A.Bin('<>', V('t1'), C(0));
  W.Body := Stmts([Asg(V('sum'), A.Bin('+', V('sum'), C(1)))]);
  L := Stmts([Asg(V('t1'), A.Call('Probe', [])), W]);
  ApplyAllIdioms(A, L); T := Text(L);
  Check('idiom safety: preloop call is not repeated in while test', (Length(L) = 2) and (L[0].Kind = sAssign) and (CallCount(L[0].Value) = 1) and (CallCount(L[1].Value) = 0) and ExprHasVar(L[1].Value, 't1'), T);
  NewArena;
  E := A.Bin('and', A.Bin('<>', V('p1'), C(0)), A.Bin('<>', V('t1'), C(0)));
  L := Stmts([Asg(V('t1'), A.Call('Probe', [])), Asg(V('outvalue'), E)]);
  ApplyAllIdioms(A, L); T := Text(L);
  Check('idiom safety: unconditional call stays before lazy right operand', (Length(L) = 2) and (L[0].Kind = sAssign) and (CallCount(L[0].Value) = 1) and (CallCount(L[1].Value) = 0) and ExprHasVar(L[1].Value, 't1'), T);
  NewArena;
  E := A.Bin('<>', A.Call('CheckValue', []), C(0));
  L := Stmts([Asg(V('flag'), E), IfS(A.Bin('=', V('ready'), C(1)), Stmts([Asg(V('flag'), A.Text_('True'))]))]);
  ApplyIdioms(A, L); T := Text(L);
  Check('idiom safety: effectful Boolean initializer stays unconditional', (Length(L) = 2) and (L[0].Kind = sAssign) and (L[0].Value = E) and (L[1].Kind = sIf), T);
  NewArena;
  S := IfS(A.Bin('=', A.Call('Probe', []), C(0)), Stmts([Asg(V('outvalue'), C(1))]));
  S.Other := Stmts([Asg(V('outvalue'), C(1))]); L := Stmts([S]);
  ApplyIdioms(A, L); T := Text(L);
  Check('idiom safety: identical branches retain effectful condition', (Length(L) = 1) and (L[0].Kind = sIf) and (CallCount(L[0].Value) = 1), T);
  NewArena;
  W := A.Stmt(sWhile); W.Value := A.Text_('True');
  W.Body := Stmts([IfS(A.Bin('=', V('p1'), C(0)), Stmts([A.Stmt(sBreak)])), Asg(V('sum'), A.Bin('+', V('sum'), C(1)))]);
  L := Stmts([W]); ApplyIdioms(A, L); T := Text(L);
  Check('idiom safety: top break guard becomes while condition', (Length(L) = 1) and (L[0].Kind = sWhile) and (L[0].Value.Kind = xBin) and (L[0].Value.Name = '<>') and (Length(L[0].Body) = 1), T);
  NewArena;
  W := A.Stmt(sWhile); W.Value := A.Text_('True');
  W.Body := Stmts([Asg(V('sum'), A.Bin('+', V('sum'), C(1))), IfS(A.Bin('=', V('p1'), C(0)), Stmts([A.Stmt(sBreak)]))]);
  L := Stmts([W]); ApplyIdioms(A, L); T := Text(L);
  Check('idiom safety: tail break guard becomes repeat when always reached', (Length(L) = 1) and (L[0].Kind = sRepeat) and (L[0].Value.Kind = xBin) and (L[0].Value.Name = '=') and (Length(L[0].Body) = 1), T);
  NewArena;
  W := A.Stmt(sWhile); W.Value := A.Text_('True');
  W.Body := Stmts([IfS(A.Bin('=', V('p2'), C(0)), Stmts([A.Stmt(sContinue)])), IfS(A.Bin('=', V('p1'), C(0)), Stmts([A.Stmt(sBreak)]))]);
  L := Stmts([W]); ApplyIdioms(A, L); T := Text(L);
  Check('idiom safety: continue bypass prevents tail guard conversion', (Length(L) = 1) and (L[0].Kind = sWhile) and (Length(L[0].Body) = 2) and (L[0].Body[0].Body[0].Kind = sContinue) and not Has(T, 'repeat'), T);
end;

procedure TestPrintContracts;
var
  L: TLifter;
  Ctx: TProgramTestContext;
  R: TPseudoArena;
  Insns: TAsmInsns;
  Body: TStmts;
  Guard, Branch: TStmt;
  T, U, SavedParams, SavedBody: string;

  function PV(const N: string): TExpr;
  begin Result := R.Var_(N); end;

  function PC(const N: Int64): TExpr;
  begin Result := R.Const_(N, 32); end;

  function Put(const N: string; const E: TExpr): TStmt;
  begin Result := R.Assign(PV(N), E); end;

  function Observe(const N: string): TStmt;
  begin Result := R.Stmt(sCall); Result.Value := R.Call('Observe', [PV(N)]); end;

  procedure Open(const AContract: Boolean = False);
  begin
    Body := nil;
    L.Free; L := nil; R := nil;
    Ctx.Free; Ctx := nil;
    if AContract then begin Ctx := TProgramTestContext.Create; Ctx.Params := 4; end;
    SetLength(Insns, 2);
    ParseInsn($7000, 2, 'mov eax, 1', Insns[0]);
    ParseInsn($7002, 2, 'ret', Insns[1]);
    L := TLifter.Create(Insns, $7000, $7004, True, Ctx);
    L.Run;
    R := L.Arena;
    L.Params.Clear;
    L.Vars.Clear;
  end;

  procedure Params(const Names: array of string);
  var I: Integer;
  begin
    for I := 0 to High(Names) do L.Params.Add(Names[I]);
  end;

begin
  L := nil; Ctx := nil; R := nil;
  try
    Open;
    L.Vars.Add('s');
    Body := Stmts([Put('s', PC(0)), Put('s', R.Call('Trim', [R.Text_('''  hello  ''')])), Put('Result', PV('s'))]);
    T := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: neutral zero preserves string evidence and initialization', Has(T, 's: string;') and Has(T, 'Initialize(s);') and Has(T, ': string;'), T);
    U := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: repeated string rendering is identical', T = U, T + #13#10 + U);

    Open;
    L.Vars.Add('b'); Params(['p1', 'p2']);
    Branch := R.Stmt(sIf); Branch.Value := R.Bin('=', PV('p2'), PC(5));
    Branch.Body := Stmts([Put('b', R.Cast('Ord', R.Bin('<', PV('p1'), PC(9))))]);
    Guard := R.Stmt(sIf); Guard.Value := R.Bin('=', PV('b'), PC(0));
    Guard.Body := Stmts([Observe('b')]);
    Body := Stmts([Put('b', PC(0)), Observe('b'), Branch, Guard, Put('Result', PV('b'))]);
    SavedBody := PrintStatements(Body, 0);
    T := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: Boolean rendering leaves input statements unchanged', SavedBody = PrintStatements(Body, 0), T);
    Check('print types: neutral zero preserves Boolean evidence', Has(T, 'b: Boolean;') and Has(T, 'b := False;'), T);
    Check('print types: Boolean condition and return stay logical', Has(T, 'if not b then') and Has(T, '): Boolean;'), T);
    U := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: repeated Boolean rendering is identical', T = U, T + #13#10 + U);

    Open;
    L.Vars.Add('b'); Params(['p1']);
    Body := Stmts([Put('b', R.Call('UnknownValue', nil)), Observe('b'), Put('b', R.Cast('Ord', R.Bin('<', PV('p1'), PC(9)))), Put('Result', PV('b'))]);
    T := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: unknown definition blocks Boolean promotion', not Has(T, 'b: Boolean;') and not Has(T, '): Boolean;') and Has(T, 'UnknownValue()'), T);
    U := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print types: repeated unknown rendering is identical', T = U, T + #13#10 + U);

    Open;
    Params(['p3', 'p1', 'p4']);
    SavedParams := L.Params.Text;
    Body := Stmts([Put('Result', R.Bin('+', PV('p1'), PV('p3')))]);
    T := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print parameters: ordered positions keep gaps and drop unused tail', Has(T, '(p1, p2, p3: Int64)') and not Has(T, 'p4'), T);
    U := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print parameters: repeated rendering preserves inferred parameter list', (T = U) and (SavedParams = L.Params.Text), T + #13#10 + U);

    Open(True);
    Params(['p3', 'p1', 'p4', 'p2']);
    SavedParams := L.Params.Text;
    Body := Stmts([Put('Result', PV('p1'))]);
    T := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print parameters: explicit four-parameter contract keeps unused slots', L.HasParameterContract and Has(T, '(p1, p2, p3, p4: Int64)'), T);
    U := PrintRoutine(L, Body, DefaultPrintOptions);
    Check('print parameters: repeated rendering preserves explicit parameter list', (T = U) and (SavedParams = L.Params.Text), T + #13#10 + U);
  finally
    L.Free;
    Ctx.Free;
  end;
end;

begin
  A := nil;
  NewArena;
  TestLength;
  TestFor;
  TestWhile;
  TestDeadAndInline;
  TestScalarCopies;
  TestScalarAvailability;
  TestScalarOverwrites;
  TestReadAfter;
  TestStructure;
  TestBudgetRaises;
  TestCfgOrder;
  TestSignExtension;
  TestHighBytes;
  TestDwordWrites;
  TestConstantShifts;
  TestSymbolicDwordWrites;
  TestFlagValidity;
  TestNestedMasks;
  TestUnsignedCompare;
  TestReadableCasts;
  TestSignedCompare;
  TestSignFlagWidth;
  TestZeroFlagWidth;
  TestTestFlags;
  TestLogicalFlags;
  TestIndependentFlags;
  TestFixedHostArithmetic;
  TestFullRegisterReturn;
  TestScalarFlow;
  TestMicroIR;
  TestMicroIRMemory;
  TestMicroIRStack;
  TestMicroEval;
  TestMicroInteger;
  TestDivisionEffects;
  TestTrapFlow;
  TestMemoryTrapFlow;
  TestTrapValues;
  TestLoopInduction;
  TestTypeEvidence;
  TestTypedReturn;
  TestGlobalPropagation;
  TestFlowLayout;
  TestStackMemoryValues;
  TestConditionalMemory;
  TestMemoryEvidence;
  TestMemoryTypes;
  TestAggregateRecovery;
  TestProgramFlow;
  TestDominance;
  TestReturnDataFlow;
  TestLogicalFillAndByteSwap;
  TestReconstruction;
  TestLegacySehFrames;
  TestPredicateSafety;
  TestIdiomSafety;
  TestPrintContracts;
  WriteLn;
  WriteLn(Checks, ' checks, ', Failures, ' failed');
  if Failures > 0 then
    Halt(1);
end.
