// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Idioms;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What the compilers write for a few common statements is recognized and written the way it is in source:
//
//   Length of a string       R := X; if X <> 0 then R := [R - 4]         ->  R := Length(X)            (X is known to be a string)
//                            R := 0; if X <> 0 then R := [X - 4]         ->  R := Length(X)
//   for loop                 n := e; if n >= 0 then begin i := a; c := n + 1; repeat ... i := i + 1; c := c - 1; until c = 0 end
//                                                                         ->  for i := a to a + e do ...  (a is a number)
//   while loop               if c then repeat ... until not c            ->  while c do ...
//   array of const          Byte(s1) := type; s0 := value; ...; F(x, @s0, n)   ->  F(x, [value, ...])  and a comment with the types (TVarRec: value, type, 4 + 4 bytes in 32 bit, 8 + 8 in 64 bit)
//   dead assignments         a register or temporary that nothing reads
//   moved expressions        R := e followed by the one statement that uses R
//
// THE RULE: a rewriting is made only when the old and the new text mean the same. Each idiom checks, besides its pattern,
//   - that no label lies inside the part that is rewritten (a goto from outside into the middle would be a jump into the new structure);
//   - that what the original code leaves behind (the counter, the index, the saved length) is not read afterwards, on any path that can be followed in the statement tree;
//     where the flow cannot be followed (a goto anywhere in the routine) the answer is "may be read", and the rewriting is not made;
//   - that the body does not touch the counter, and does not change the index of a for loop (nor take its address);
//   - that an expression that reads memory or calls something is not moved past another call.
// The addresses of the statements that are folded into a new one stay with it (TStmt.Origins); the addresses of statements that are removed are noted in the arena.
// When equivalence cannot be shown, the original statements stay: a less readable text is better than a wrong one.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Known;

// The idioms (not the removal of dead assignments)
procedure ApplyIdioms(const AArena: TPseudoArena; var AStmts: TStmts);
// ApplyIdioms and then the removal of assignments to registers and temporaries that nothing reads, and the moving of single-use expressions
procedure ApplyAllIdioms(const AArena: TPseudoArena; var AStmts: TStmts);
procedure OptimizeScalarCopies(const AArena: TPseudoArena; var AStmts: TStmts; const AIs64: Boolean; const AParamMask: Cardinal = 0);

// Whether the variable may be read after the statement, on a path that the tree shows. Exposed for the tests.
function MayReadAfter(const ARoot: TStmts; const AStmt: TStmt; const AName: string): Boolean;

implementation

type
  PStmts = ^TStmts;

  TPathFrame = record
    List: TStmts;
    Index: Integer;
    Owner: TStmt;
    // 0: the body of the owner, 1: its other part
    Which: Integer;
  end;

  TScanResult = (srNone, srRead, srKilled);

const
  MaxDepth = 200;
  MaxWork = 400000;
  MaxDeadRounds = 100;

var
  // work counter of the call that is running (a budget against a defect that would loop)
  GWork: Integer;

function Tick: Boolean;
begin
  Inc(GWork);
  Result := GWork <= MaxWork;
end;

function IfInt(const ACondition: Boolean; const A, B: Integer): Integer;
begin
  if ACondition then
    Result := A
  else
    Result := B;
end;

function IsStep(const AExpr, ATarget: TExpr; const AStep: Int64): Boolean;
begin
  Result := (AExpr <> nil) and (AExpr.Kind = xBin) and (AExpr.Name = '+') and SameExpr(AExpr.A, ATarget) and IsConst(AExpr.B) and (AExpr.B.Value = AStep);
end;

function IsPlainVar(const AExpr: TExpr): Boolean;
begin
  Result := (AExpr <> nil) and (AExpr.Kind = xVar);
end;

procedure DeleteAt(var AStmts: TStmts; const AIndex: Integer);
var
  I: Integer;
begin
  for I := AIndex to High(AStmts) - 1 do
    AStmts[I] := AStmts[I + 1];
  SetLength(AStmts, Length(AStmts) - 1);
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// what a part of the tree contains

function ExprReads(const AExpr: TExpr; const AName: string): Boolean;
begin
  Result := ExprHasVar(AExpr, AName);
end;

function ContainsLabel(const AStmts: TStmts): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(AStmts) do
    if (AStmts[I].Kind = sLabel) or ContainsLabel(AStmts[I].Body) or ContainsLabel(AStmts[I].Other) then
      Exit(True);
end;

function HasGoto(const AStmts: TStmts): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(AStmts) do
    if (AStmts[I].Kind = sGoto) or HasGoto(AStmts[I].Body) or HasGoto(AStmts[I].Other) then
      Exit(True);
end;

// any read of the variable in the statement, including conditions and the address of the target of a store
function StmtReads(const AStmt: TStmt; const AName: string): Boolean;
begin
  Result := ExprReads(AStmt.Value, AName) or ExprReads(AStmt.Limit, AName);
  if Result then
    Exit;
  // the target of an assignment to the variable itself is a write; any other target reads the variables of its address
  if (AStmt.Target <> nil) and not ((AStmt.Target.Kind = xVar) and (AStmt.Kind = sAssign)) then
    Result := ExprReads(AStmt.Target, AName);
end;

function ReadsAnywhere(const AStmts: TStmts; const AName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(AStmts) do
    if StmtReads(AStmts[I], AName) or ReadsAnywhere(AStmts[I].Body, AName) or ReadsAnywhere(AStmts[I].Other, AName) then
      Exit(True);
end;

function ExprTakesAddress(const AExpr: TExpr; const AName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AExpr = nil then
    Exit;
  if (AExpr.Kind = xAddr) and ExprHasVar(AExpr.A, AName) then
    Exit(True);
  if ExprTakesAddress(AExpr.A, AName) or ExprTakesAddress(AExpr.B, AName) then
    Exit(True);
  for I := 0 to High(AExpr.Args) do
    if ExprTakesAddress(AExpr.Args[I], AName) then
      Exit(True);
end;

// a write of the variable: an assignment to it (a for loop counts), or its address given away
function WritesAnywhere(const AStmts: TStmts; const AName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(AStmts) do
  begin
    if ((AStmts[I].Kind in [sAssign, sFor, sForIn]) and IsPlainVar(AStmts[I].Target) and (AStmts[I].Target.Name = AName)) or
      ExprTakesAddress(AStmts[I].Value, AName) or ExprTakesAddress(AStmts[I].Target, AName) or ExprTakesAddress(AStmts[I].Limit, AName) or
      WritesAnywhere(AStmts[I].Body, AName) or WritesAnywhere(AStmts[I].Other, AName) then
      Exit(True);
  end;
end;

function TouchesAnywhere(const AStmts: TStmts; const AName: string): Boolean;
begin
  Result := ReadsAnywhere(AStmts, AName) or WritesAnywhere(AStmts, AName);
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// the variable after a statement

// The frames from the list that holds the statement (first) to the top of the routine (last)
function FindPath(const AList: TStmts; const ATarget: TStmt; var APath: TArray<TPathFrame>; const ADepth: Integer): Boolean;
var
  I: Integer;

  procedure Add(const AOwner: TStmt; const AWhich: Integer);
  begin
    SetLength(APath, Length(APath) + 1);
    APath[High(APath)].List := AList;
    APath[High(APath)].Index := I;
    APath[High(APath)].Owner := AOwner;
    APath[High(APath)].Which := AWhich;
  end;

begin
  Result := False;
  if ADepth > MaxDepth then
    Exit;
  for I := 0 to High(AList) do
  begin
    if AList[I] = ATarget then
    begin
      Add(nil, 0);
      Exit(True);
    end;
    if FindPath(AList[I].Body, ATarget, APath, ADepth + 1) then
    begin
      Add(AList[I], 0);
      Exit(True);
    end;
    if FindPath(AList[I].Other, ATarget, APath, ADepth + 1) then
    begin
      Add(AList[I], 1);
      Exit(True);
    end;
  end;
end;

function ScanStmt(const AStmt: TStmt; const AName: string): TScanResult;
begin
  case AStmt.Kind of
    sAssign:
      begin
        if StmtReads(AStmt, AName) then
          Exit(srRead);
        // a plain assignment to the variable kills it (anything inside a branch does not: this is the top of a list)
        if IsPlainVar(AStmt.Target) and (AStmt.Target.Name = AName) then
          Exit(srKilled);
        Result := srNone;
      end;
    sCall, sComment, sAsm:
      if StmtReads(AStmt, AName) then
        Result := srRead
      else
        Result := srNone;
    sLabel:
      Result := srNone;
    sExit:
      // the routine ends: what the statement returns counts, nothing after it is reached
      if StmtReads(AStmt, AName) then
        Result := srRead
      else
        Result := srKilled;
    sGoto, sBreak, sContinue:
      // the flow goes somewhere that this scan does not follow
      Result := srRead;
  else
    // if, while, repeat, for, try: any read inside may be reached
    if StmtReads(AStmt, AName) or ReadsAnywhere(AStmt.Body, AName) or ReadsAnywhere(AStmt.Other, AName) then
      Result := srRead
    else
      Result := srNone;
  end;
end;

function MayReadAfter(const ARoot: TStmts; const AStmt: TStmt; const AName: string): Boolean;
var
  LPath: TArray<TPathFrame>;
  LLevel, K: Integer;
  LFrame: TPathFrame;
  LResult: TScanResult;
begin
  // a goto anywhere: the flow cannot be followed
  if HasGoto(ARoot) then
    Exit(True);
  SetLength(LPath, 0);
  if not FindPath(ARoot, AStmt, LPath, 0) then
    Exit(True);
  for LLevel := 0 to High(LPath) do
  begin
    LFrame := LPath[LLevel];
    K := LFrame.Index + 1;
    // the rest of the list that the frame is in
    while K <= High(LFrame.List) do
    begin
      LResult := ScanStmt(LFrame.List[K], AName);
      if LResult = srRead then
        Exit(True);
      if LResult = srKilled then
        Exit(False);
      Inc(K);
    end;
    if LFrame.Owner = nil then
      Continue;
    // reached the end of a list inside the owner: what the owner does next
    case LFrame.Owner.Kind of
      sWhile, sRepeat, sFor, sForIn:
        // the loop may go round again: its test and its whole body can read the variable before it is written
        if StmtReads(LFrame.Owner, AName) or ReadsAnywhere(LFrame.Owner.Body, AName) then
          Exit(True);
      sTry:
        // the finally part runs after the body
        if (LFrame.Which = 0) and ReadsAnywhere(LFrame.Owner.Other, AName) then
          Exit(True);
    end;
  end;
  Result := False;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// Length of a string

// Whether the statements read the variable before they write it (the first access decides; anything inside a branch counts as a read when it reads)
function ReadsBeforeWrite(const AStmts: TStmts; const AName: string): Boolean;
var
  I: Integer;
  LResult: TScanResult;
begin
  for I := 0 to High(AStmts) do
  begin
    LResult := ScanStmt(AStmts[I], AName);
    if LResult = srRead then
      Exit(True);
    if LResult = srKilled then
      Exit(False);
  end;
  Result := False;
end;

// the variable that the pattern says is a string must be known as one: the length of a dynamic array sits at the same place, but so does other data
function StringProved(const AArena: TPseudoArena; const AExpr: TExpr): Boolean;
begin
  Result := IsPlainVar(AExpr) and AArena.IsString(AExpr.Name);
end;

// "R := X" then "if X <> 0 then R := [R - 4]" is R := Length(X)
function TryLength(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  A, B: TStmt;
  LAddress: TExpr;
begin
  Result := False;
  if AIndex + 1 > High(AStmts) then
    Exit;
  A := AStmts[AIndex];
  B := AStmts[AIndex + 1];
  if not ((A.Kind = sAssign) and IsPlainVar(A.Target) and (B.Kind = sIf) and (Length(B.Other) = 0) and (Length(B.Body) = 1)) then
    Exit;
  if not ((B.Value <> nil) and (B.Value.Kind = xBin) and (B.Value.Name = '<>') and IsConst(B.Value.B) and (B.Value.B.Value = 0) and SameExpr(B.Value.A, A.Value)) then
    Exit;
  if not ((B.Body[0].Kind = sAssign) and SameExpr(B.Body[0].Target, A.Target) and (B.Body[0].Value <> nil) and (B.Body[0].Value.Kind = xDeref)) then
    Exit;
  LAddress := B.Body[0].Value.A;
  // [R - 4] where R is the target or the string itself
  if not ((LAddress.Kind = xBin) and (LAddress.Name = '+') and IsConst(LAddress.B) and (LAddress.B.Value = -4) and
    (SameExpr(LAddress.A, A.Target) or SameExpr(LAddress.A, A.Value))) then
    Exit;
  // the string must be known as one, and the parts must not be a target of a goto
  if not StringProved(AArena, A.Value) or ContainsLabel(B.Body) then
    Exit;
  A.Value := AArena.Call('Length', [A.Value]);
  A.Value.SideEffect := False;
  MergeOrigins(A, B);
  DeleteAt(AStmts, AIndex + 1);
  Result := True;
end;

// "R := 0" then "if X <> 0 then R := [X - 4]" (X or a variable that holds X) is R := Length(X)
function TryLengthFromZero(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  A, B: TStmt;
  LAddress, LBase: TExpr;
  I: Integer;
  LIsAlias: Boolean;
begin
  Result := False;
  if AIndex + 1 > High(AStmts) then
    Exit;
  A := AStmts[AIndex];
  B := AStmts[AIndex + 1];
  if not ((A.Kind = sAssign) and IsPlainVar(A.Target) and IsConst(A.Value) and (A.Value.Value = 0) and (B.Kind = sIf) and (Length(B.Other) = 0) and
    (Length(B.Body) = 1)) then
    Exit;
  if not ((B.Value <> nil) and (B.Value.Kind = xBin) and (B.Value.Name = '<>') and IsConst(B.Value.B) and (B.Value.B.Value = 0)) then
    Exit;
  if not ((B.Body[0].Kind = sAssign) and SameExpr(B.Body[0].Target, A.Target) and (B.Body[0].Value <> nil) and (B.Body[0].Value.Kind = xDeref)) then
    Exit;
  LAddress := B.Body[0].Value.A;
  if not ((LAddress.Kind = xBin) and (LAddress.Name = '+') and IsConst(LAddress.B) and (LAddress.B.Value = -4)) then
    Exit;
  LBase := LAddress.A;
  LIsAlias := SameExpr(LBase, B.Value.A);
  // a variable that was just set to the string, with nothing in between that changes either of them
  I := AIndex - 1;
  while (not LIsAlias) and (I >= 0) and (I >= AIndex - 3) do
  begin
    if (AStmts[I].Kind = sAssign) and SameExpr(AStmts[I].Target, LBase) and SameExpr(AStmts[I].Value, B.Value.A) then
      LIsAlias := True
    else if (AStmts[I].Kind <> sLabel) and (not (AStmts[I].Kind = sAssign) or SameExpr(AStmts[I].Target, B.Value.A)) then
      Break;
    Dec(I);
  end;
  if not LIsAlias then
    Exit;
  if not StringProved(AArena, B.Value.A) or ContainsLabel(B.Body) then
    Exit;
  A.Value := AArena.Call('Length', [B.Value.A]);
  A.Value.SideEffect := False;
  MergeOrigins(A, B);
  DeleteAt(AStmts, AIndex + 1);
  Result := True;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// the for loop of the compilers

// The compilers write "for i := a to b do" as   n := b - a;  if n >= 0 then begin  i := a;  c := n + 1;  repeat body; i := i + 1; c := c - 1;  until c = 0  end.
// Then the loop runs n + 1 times and i takes the values a .. a + n. With a = 0 the bound is n; for another start a the bound is a + n (and a must be a number here).
function TryFor(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  LIf, LRepeat, LFor, LPrev, LPrefix: TStmt;
  LN, LCounter, LIndex, LLimit, LStart: TExpr;
  LBody: TStmts;
  I, LLast, LInitIndex, LCountInit, LTail1, LTail2: Integer;
  LHasInc, LHasDec, LPrevIsN: Boolean;
  LStmts: TStmts;
begin
  Result := False;
  LIf := AStmts[AIndex];
  if LIf.Kind <> sIf then
    Exit;
  if Length(LIf.Other) > 0 then
    Exit;
  // if n >= 0
  if not ((LIf.Value <> nil) and (LIf.Value.Kind = xBin) and (LIf.Value.Name = '>=') and IsConst(LIf.Value.B) and (LIf.Value.B.Value = 0) and IsPlainVar(LIf.Value.A)) then
    Exit;
  LN := LIf.Value.A;
  LBody := LIf.Body;
  // a jump from outside into the loop or its set-up would be a jump into the new for statement
  if ContainsLabel(LBody) then
    Exit;
  // the last statement is the repeat
  LLast := High(LBody);
  if LLast < 0 then
    Exit;
  LRepeat := LBody[LLast];
  if (LRepeat.Kind <> sRepeat) or (LRepeat.Value = nil) or (LRepeat.Value.Kind <> xBin) or (LRepeat.Value.Name <> '=') or not IsConst(LRepeat.Value.B) or
    (LRepeat.Value.B.Value <> 0) or not IsPlainVar(LRepeat.Value.A) then
    Exit;
  LCounter := LRepeat.Value.A;
  // the end of the loop body: i := i + 1 and c := c - 1, in either order
  LTail1 := High(LRepeat.Body);
  LTail2 := LTail1 - 1;
  if (LTail1 < 1) or (LTail2 < 0) then
    Exit;
  LHasInc := False;
  LHasDec := False;
  LIndex := nil;
  for I := 0 to 1 do
  begin
    LPrev := LRepeat.Body[IfInt(I = 0, LTail1, LTail2)];
    if (LPrev.Kind = sAssign) and IsPlainVar(LPrev.Target) and SameExpr(LPrev.Target, LCounter) and IsStep(LPrev.Value, LCounter, -1) then
      LHasDec := True
    else if (LPrev.Kind = sAssign) and IsPlainVar(LPrev.Target) and IsStep(LPrev.Value, LPrev.Target, 1) then
    begin
      LHasInc := True;
      LIndex := LPrev.Target;
    end;
  end;
  if not (LHasInc and LHasDec) or SameExpr(LIndex, LCounter) then
    Exit;
  // before the repeat: the index gets its start value, the counter gets n + 1 (or n itself is the counter and counts one more)
  LInitIndex := -1;
  LCountInit := -1;
  LStart := nil;
  for I := 0 to LLast - 1 do
  begin
    if (LBody[I].Kind = sAssign) and SameExpr(LBody[I].Target, LIndex) and (LInitIndex < 0) then
    begin
      LInitIndex := I;
      LStart := LBody[I].Value;
    end
    else if (LBody[I].Kind = sAssign) and SameExpr(LBody[I].Target, LCounter) and IsStep(LBody[I].Value, LN, 1) and (LCountInit < 0) then
      LCountInit := I
    else
      Exit;
  end;
  if (LInitIndex < 0) or (LCountInit < 0) then
    Exit;
  // the start must be a number: the bound is then start + n; for any other start the count n + 1 does not say where the index ends
  if not IsConst(LStart) then
    Exit;
  // the bound: what n was set to just before the test, else n itself
  LPrevIsN := (AIndex > 0) and (AStmts[AIndex - 1].Kind = sAssign) and SameExpr(AStmts[AIndex - 1].Target, LN);
  if LPrevIsN then
    LLimit := AStmts[AIndex - 1].Value
  else
    LLimit := LN;
  // the new bound is evaluated once at the start of the loop, where n := e was: e must not read the index or the counter (they are set in between)
  if ExprReads(LLimit, LIndex.Name) or ExprReads(LLimit, LCounter.Name) then
    Exit;
  // the body: it must not touch the counter or n, and not change the index (nor take its address)
  SetLength(LStmts, 0);
  for I := 0 to High(LRepeat.Body) do
    if (I <> LTail1) and (I <> LTail2) then
    begin
      SetLength(LStmts, Length(LStmts) + 1);
      LStmts[High(LStmts)] := LRepeat.Body[I];
    end;
  // n may be used again as a scratch register inside the body (it was copied to the counter before the loop); the body must not depend on its value
  if TouchesAnywhere(LStmts, LCounter.Name) or ReadsBeforeWrite(LStmts, LN.Name) or WritesAnywhere(LStmts, LIndex.Name) then
    Exit;
  // what the original loop leaves behind: the index (one past the end), the counter (0) and n must not be read afterwards
  if MayReadAfter(ARoot^, LIf, LIndex.Name) or MayReadAfter(ARoot^, LIf, LCounter.Name) or MayReadAfter(ARoot^, LIf, LN.Name) then
    Exit;
  LFor := AArena.Stmt(sFor, LIf.Address);
  LFor.Target := LIndex;
  LFor.Value := LStart;
  if LStart.Value = 0 then
    LFor.Limit := LLimit
  else
    LFor.Limit := AArena.Bin('+', LLimit, LStart);
  LFor.Body := LStmts;
  // everything that was folded keeps its address
  MergeOrigins(LFor, LIf);
  for I := 0 to LLast - 1 do
    MergeOrigins(LFor, LBody[I]);
  MergeOrigins(LFor, LRepeat);
  MergeOrigins(LFor, LRepeat.Body[LTail1]);
  MergeOrigins(LFor, LRepeat.Body[LTail2]);
  // replace "n := e" (when it is just before) and the if by the loop
  if LPrevIsN then
  begin
    LPrefix := AStmts[AIndex - 1];
    MergeOrigins(LFor, LPrefix);
    AStmts[AIndex - 1] := LFor;
    DeleteAt(AStmts, AIndex);
  end
  else
    AStmts[AIndex] := LFor;
  Result := True;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// the compilers' loop inversion

// "if c0 then repeat B until u" where c0 is the condition (not u) at the start of the loop is "while (not u) do B". The condition is evaluated one time more in the while
// form, so it must have no side effects; the values of its variables at the start are known from numbers assigned just before.
function TryWhile(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  LIf, LRepeat, LWhile: TStmt;
  LPositive, LTested: TExpr;
  I: Integer;
begin
  Result := False;
  LIf := AStmts[AIndex];
  if (LIf.Kind <> sIf) or (Length(LIf.Other) > 0) or (Length(LIf.Body) <> 1) then
    Exit;
  LRepeat := LIf.Body[0];
  if (LRepeat.Kind <> sRepeat) or (LRepeat.Value = nil) or (LIf.Value = nil) then
    Exit;
  // a jump into the body from outside
  if ContainsLabel(LRepeat.Body) then
    Exit;
  LPositive := NegateCondition(AArena, LRepeat.Value);
  // the test is made one time more and at another place: no call, no side effect
  if LPositive.SideEffect or (CallCount(LPositive) > 0) or LIf.Value.SideEffect then
    Exit;
  LTested := LPositive;
  // the values that the variables of the condition had when the loop started: numbers assigned just before
  I := AIndex - 1;
  while (I >= 0) and (I >= AIndex - 4) and not SameExpr(LTested, LIf.Value) do
  begin
    if (AStmts[I].Kind = sAssign) and IsPlainVar(AStmts[I].Target) and IsConst(AStmts[I].Value) then
      LTested := ReplaceExpr(AArena, LTested, AStmts[I].Target, AStmts[I].Value)
    else if AStmts[I].Kind <> sLabel then
      Break;
    Dec(I);
  end;
  if not SameExpr(LTested, LIf.Value) then
    Exit;
  LWhile := AArena.Stmt(sWhile, LIf.Address);
  LWhile.Value := LPositive;
  LWhile.Body := LRepeat.Body;
  MergeOrigins(LWhile, LRepeat);
  AStmts[AIndex] := LWhile;
  Result := True;
end;

function HasLoopContinue(const AStmts: TStmts): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(AStmts) do
  begin
    if AStmts[I].Kind = sContinue then Exit(True);
    if not (AStmts[I].Kind in [sWhile, sRepeat, sFor, sForIn]) and
      (HasLoopContinue(AStmts[I].Body) or HasLoopContinue(AStmts[I].Other)) then Exit(True);
  end;
end;

function TryMonotoneFor(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  LInit, LLoop, LStep, LFor: TStmt;
  LCond: TExpr;
  LBody: TStmts;
  LDirection, LLast, I, LBits: Integer;
  LLimit, LMinimum, LMaximum: Int64;
begin
  Result := False;
  if AIndex < 1 then Exit;
  LInit := AStmts[AIndex - 1];
  LLoop := AStmts[AIndex];
  if (LInit.Kind <> sAssign) or not IsPlainVar(LInit.Target) or (LInit.Value = nil) or
    (LLoop.Kind <> sWhile) or (Length(LLoop.Body) = 0) then Exit;
  LCond := LLoop.Value;
  if (LCond = nil) or (LCond.Kind <> xBin) or not SameExpr(LCond.A, LInit.Target) or not IsConst(LCond.B) then Exit;
  if (LCond.Name = '<') or (LCond.Name = '<=') then LDirection := 1
  else if (LCond.Name = '>') or (LCond.Name = '>=') then LDirection := -1
  else Exit;
  LLast := High(LLoop.Body);
  LStep := LLoop.Body[LLast];
  if (LStep.Kind <> sAssign) or not SameExpr(LStep.Target, LInit.Target) or not IsStep(LStep.Value, LInit.Target, LDirection) then Exit;
  if ContainsLabel(LLoop.Body) or HasGoto(LLoop.Body) or HasLoopContinue(LLoop.Body) then Exit;
  SetLength(LBody, LLast);
  for I := 0 to LLast - 1 do LBody[I] := LLoop.Body[I];
  if WritesAnywhere(LBody, LInit.Target.Name) or MayReadAfter(ARoot^, LLoop, LInit.Target.Name) then Exit;
  LBits := LCond.A.Bits;
  if not (LBits in [8, 16, 32, 64]) then LBits := 32;
  if LBits = 64 then
  begin
    LMinimum := Low(Int64);
    LMaximum := High(Int64);
  end
  else
  begin
    LMaximum := (Int64(1) shl (LBits - 1)) - 1;
    LMinimum := -LMaximum - 1;
  end;
  if LCond.Unsigned then
  begin
    LMinimum := 0;
    if LBits < 64 then LMaximum := (Int64(1) shl LBits) - 1;
  end;
  LLimit := LCond.B.Value;
  if (LLimit <= LMinimum) or (LLimit >= LMaximum) then Exit;
  if LCond.Name = '<' then Dec(LLimit)
  else if LCond.Name = '>' then Inc(LLimit);
  LFor := AArena.Stmt(sFor, LInit.Address);
  LFor.Target := LInit.Target;
  LFor.Value := LInit.Value;
  LFor.Limit := AArena.Const_(LLimit, LBits);
  LFor.Descending := LDirection < 0;
  LFor.Body := LBody;
  MergeOrigins(LFor, LInit);
  MergeOrigins(LFor, LLoop);
  MergeOrigins(LFor, LStep);
  AStmts[AIndex - 1] := LFor;
  DeleteAt(AStmts, AIndex);
  Result := True;
end;

function MethodReceiver(const AExpr: TExpr; const AMethod: string; out AReceiver: TExpr): Boolean;
begin
  Result := False;
  AReceiver := nil;
  if (AExpr = nil) or (AExpr.Kind <> xCall) or (KnownKey(AExpr.Name) <> AMethod) then Exit;
  if (AExpr.A <> nil) and (Length(AExpr.Args) = 0) then AReceiver := AExpr.A
  else if (AExpr.A = nil) and (Length(AExpr.Args) = 1) then AReceiver := AExpr.Args[0];
  Result := AReceiver <> nil;
end;

function MoveNextCondition(const AExpr, AEnumerator: TExpr; const APositive: Boolean): Boolean;
var
  LExpr, LReceiver: TExpr;
  LPositive: Boolean;
begin
  Result := False;
  if AExpr = nil then Exit;
  LExpr := AExpr;
  LPositive := APositive;
  if (LExpr.Kind = xUn) and (LExpr.Name = 'not') then
  begin
    LExpr := LExpr.A;
    LPositive := not LPositive;
  end;
  if (LExpr <> nil) and (LExpr.Kind = xBin) and IsConst(LExpr.B) then
  begin
    if ((LExpr.Name = '=') and (LExpr.B.Value = 0)) or ((LExpr.Name = '<>') and (LExpr.B.Value = 1)) then LPositive := not LPositive
    else if not (((LExpr.Name = '<>') and (LExpr.B.Value = 0)) or ((LExpr.Name = '=') and (LExpr.B.Value = 1))) then Exit;
    LExpr := LExpr.A;
  end;
  while (LExpr <> nil) and (LExpr.Kind = xUn) and ((LExpr.Name = 'Boolean') or (LExpr.Name = 'Byte') or (LExpr.Name = 'LongBool') or (LExpr.Name = 'WordBool') or
    (LExpr.Name = 'ByteBool') or (LExpr.Name = 'Integer') or (LExpr.Name = 'Cardinal')) do LExpr := LExpr.A;
  Result := LPositive and MethodReceiver(LExpr, 'movenext', LReceiver) and SameExpr(LReceiver, AEnumerator);
end;

function EnumeratorCleanup(const AStmts: TStmts; const AEnumerator: TExpr): Boolean;
var
  S: TStmt;
  E, R: TExpr;
begin
  Result := False;
  if Length(AStmts) <> 1 then Exit;
  S := AStmts[0];
  if S.Kind = sIf then
  begin
    E := S.Value;
    if (Length(S.Other) > 0) or (E = nil) or (E.Kind <> xBin) or (E.Name <> '<>') or not SameExpr(E.A, AEnumerator) or
      not IsConst(E.B) or (E.B.Value <> 0) then Exit;
    Exit(EnumeratorCleanup(S.Body, AEnumerator));
  end;
  if S.Kind <> sCall then Exit;
  E := S.Value;
  if MethodReceiver(E, 'free', R) then Exit(SameExpr(R, AEnumerator));
  if (E = nil) or (E.Kind <> xCall) or (KnownKey(E.Name) <> 'intfclear') or (Length(E.Args) <> 1) then Exit;
  R := E.Args[0];
  if (R <> nil) and (R.Kind = xAddr) then R := R.A;
  Result := SameExpr(R, AEnumerator);
end;

function TryForIn(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; const AIndex: Integer): Boolean;
var
  LInit, LOwner, LLoop, LCurrent, LGuard, LFor: TStmt;
  LCollection, LReceiver: TExpr;
  LFirst, I: Integer;
  LBody: TStmts;
begin
  Result := False;
  if AIndex < 1 then Exit;
  LInit := AStmts[AIndex - 1];
  LOwner := AStmts[AIndex];
  if (LInit.Kind <> sAssign) or not IsPlainVar(LInit.Target) or not MethodReceiver(LInit.Value, 'getenumerator', LCollection) then Exit;
  LLoop := LOwner;
  if LOwner.Kind = sTry then
  begin
    if (LOwner.TryKind <> 'finally') or (Length(LOwner.Body) <> 1) or not EnumeratorCleanup(LOwner.Other, LInit.Target) then Exit;
    LLoop := LOwner.Body[0];
  end;
  if (LLoop.Kind <> sWhile) or ContainsLabel(LLoop.Body) or HasGoto(LLoop.Body) then Exit;
  LFirst := 0;
  if not MoveNextCondition(LLoop.Value, LInit.Target, True) then
  begin
    if (LLoop.Value = nil) or (LLoop.Value.Kind <> xText) or not SameText(LLoop.Value.Name, 'True') or (Length(LLoop.Body) < 2) then Exit;
    LGuard := LLoop.Body[0];
    if (LGuard.Kind <> sIf) or (Length(LGuard.Other) <> 0) or (Length(LGuard.Body) <> 1) or (LGuard.Body[0].Kind <> sBreak) or
      not MoveNextCondition(LGuard.Value, LInit.Target, False) then Exit;
    LFirst := 1;
  end;
  if LFirst > High(LLoop.Body) then Exit;
  LCurrent := LLoop.Body[LFirst];
  if (LCurrent.Kind <> sAssign) or not IsPlainVar(LCurrent.Target) or SameExpr(LCurrent.Target, LInit.Target) then Exit;
  if not (MethodReceiver(LCurrent.Value, 'getcurrent', LReceiver) or MethodReceiver(LCurrent.Value, 'current', LReceiver)) or
    not SameExpr(LReceiver, LInit.Target) then Exit;
  SetLength(LBody, Length(LLoop.Body) - LFirst - 1);
  for I := LFirst + 1 to High(LLoop.Body) do LBody[I - LFirst - 1] := LLoop.Body[I];
  if TouchesAnywhere(LBody, LInit.Target.Name) or MayReadAfter(ARoot^, LOwner, LInit.Target.Name) then Exit;
  LFor := AArena.Stmt(sForIn, LInit.Address);
  LFor.Target := LCurrent.Target;
  LFor.Value := LCollection;
  LFor.Body := LBody;
  MergeOrigins(LFor, LInit);
  MergeOrigins(LFor, LOwner);
  MergeOrigins(LFor, LLoop);
  MergeOrigins(LFor, LCurrent);
  if LFirst = 1 then MergeOrigins(LFor, LLoop.Body[0]);
  if LOwner.Kind = sTry then
    for I := 0 to High(LOwner.Other) do MergeOrigins(LFor, LOwner.Other[I]);
  AStmts[AIndex - 1] := LFor;
  DeleteAt(AStmts, AIndex);
  Result := True;
end;

const
  // the types of a TVarRec (System.vtInteger ... vtUnicodeString)
  VarRecTypes: array[0..17] of string = ('Integer', 'Boolean', 'Char', 'Extended', 'String', 'Pointer', 'PChar', 'Object', 'Class', 'WideChar', 'PWideChar', 'AnsiString',
    'Currency', 'Variant', 'Interface', 'WideString', 'Int64', 'UnicodeString');

// "var_38" is the stack slot at 0x38 below the frame pointer
function SlotOffset(const AName: string; out AOffset: Int64): Boolean;
begin
  Result := (Copy(AName, 1, 4) = 'var_') and TryStrToInt64('$' + Copy(AName, 5, MaxInt), AOffset) and (AOffset > 0);
end;

function SlotNameOf(const AOffset: Int64): string;
begin
  Result := 'var_' + UpperCase(IntToHex(AOffset, 1));
end;

// the statement is "Byte(var_X) := constant"
function IsTypeStore(const AStmt: TStmt; out AName: string; out AType: Int64): Boolean;
begin
  Result := False;
  if (AStmt.Kind <> sAssign) or (AStmt.Target = nil) or (AStmt.Value = nil) or (AStmt.Target.Kind <> xDeref) or (AStmt.Target.Bits <> 8) or (AStmt.Target.A.Kind <> xAddr) or
    (AStmt.Target.A.A.Kind <> xVar) or not IsConst(AStmt.Value) then
    Exit;
  AName := AStmt.Target.A.A.Name;
  AType := AStmt.Value.Value;
  Result := True;
end;

procedure InsertAt(var AStmts: TStmts; const AIndex: Integer; const AStmt: TStmt);
var
  I: Integer;
begin
  SetLength(AStmts, Length(AStmts) + 1);
  for I := High(AStmts) downto AIndex + 1 do
    AStmts[I] := AStmts[I - 1];
  AStmts[AIndex] := AStmt;
end;

// An array of const as the compilers build it: a block of TVarRec in the stack frame (the value, then one byte for the type), the address of the block and its high index as
// the last arguments of the call. The type bytes are constants in slots that only the call reads: they go, and the types are said in a comment. A value that was stored
// right in front of the call goes into the brackets; one that was stored earlier (behind other statements) stays a name, so that nothing changes its place.
// AStride is the size of a TVarRec: 8 (32 bit) or 16 (64 bit).
function TryArrayOfConstStride(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; var AIndex: Integer; const AArgIndex, AStride: Integer): Boolean;
var
  S: TStmt;
  LCall, LArray, LNew: TExpr;
  LBase: Int64;
  LCount, K, I, J, LFirst, LDeleted: Integer;
  LTypeSlot, LValueSlot: array of string;
  LTypeAt, LValueAt, LType: array of Integer;
  LName: string;
  LValue: Int64;
  LArgs, LElements: TArray<TExpr>;
  LDelete: array of Boolean;
  LComment: TStmt;
  LTypes: string;
  LRun: Integer;
begin
  Result := False;
  S := AStmts[AIndex];
  LCall := S.Value;
  if not SlotOffset(LCall.Args[AArgIndex].A.Name, LBase) then
    Exit;
  LCount := Integer(LCall.Args[AArgIndex + 1].Value) + 1;
  if (LCount < 1) or (LCount > 32) or (LBase - AStride * (LCount - 1) - (AStride div 2) <= 0) then
    Exit;
  SetLength(LTypeSlot, LCount);
  SetLength(LValueSlot, LCount);
  SetLength(LTypeAt, LCount);
  SetLength(LValueAt, LCount);
  SetLength(LType, LCount);
  for K := 0 to LCount - 1 do
  begin
    LValueSlot[K] := SlotNameOf(LBase - AStride * K);
    LTypeSlot[K] := SlotNameOf(LBase - AStride * K - AStride div 2);
    LTypeAt[K] := -1;
    LValueAt[K] := -1;
  end;
  // the stores in the straight code in front of the call
  I := AIndex - 1;
  while (I >= 0) and (I >= AIndex - 80) do
  begin
    if not (AStmts[I].Kind in [sAssign, sCall, sComment, sAsm]) then
      Break;
    if IsTypeStore(AStmts[I], LName, LValue) then
      for K := 0 to LCount - 1 do
        if LName = LTypeSlot[K] then
        begin
          // two stores to the same slot: no clear picture
          if LTypeAt[K] >= 0 then
            Exit;
          if (LValue < 0) or (LValue > High(VarRecTypes)) then
            Exit;
          LTypeAt[K] := I;
          LType[K] := Integer(LValue);
        end;
    if (AStmts[I].Kind = sAssign) and (AStmts[I].Target <> nil) and (AStmts[I].Target.Kind = xVar) then
      for K := 0 to LCount - 1 do
        if (AStmts[I].Target.Name = LValueSlot[K]) and (LValueAt[K] < 0) then
          LValueAt[K] := I;
    Dec(I);
  end;
  for K := 0 to LCount - 1 do
    if LTypeAt[K] < 0 then
      Exit;
  // nothing may read the slots later: they are only the array
  for K := 0 to LCount - 1 do
    if MayReadAfter(ARoot^, S, LTypeSlot[K]) or MayReadAfter(ARoot^, S, LValueSlot[K]) then
      Exit;
  // the values that were stored right in front of the call (the type stores in between are going away anyway)
  SetLength(LDelete, Length(AStmts));
  for K := 0 to LCount - 1 do
    LDelete[LTypeAt[K]] := True;
  SetLength(LElements, LCount);
  for K := 0 to LCount - 1 do
    LElements[K] := AArena.Var_(LValueSlot[K]);
  I := AIndex - 1;
  K := LCount - 1;
  LRun := 0;
  while (I >= 0) and (K >= 0) do
  begin
    if LDelete[I] then
    begin
      Dec(I);
      Continue;
    end;
    if (LValueAt[K] = I) and (AStmts[I].Value <> nil) and not ExprReads(AStmts[I].Value, LValueSlot[K]) then
    begin
      LElements[K] := AStmts[I].Value;
      LDelete[I] := True;
      Inc(LRun);
      Dec(K);
      Dec(I);
    end
    else
      Break;
  end;
  // the new call: the array in brackets in place of the address and the index
  SetLength(LArgs, Length(LCall.Args) - 1);
  J := 0;
  for I := 0 to High(LCall.Args) do
  begin
    if I = AArgIndex + 1 then
      Continue;
    if I = AArgIndex then
    begin
      LArray := AArena.Call('[]', LElements);
      LArgs[J] := LArray;
    end
    else
      LArgs[J] := LCall.Args[I];
    Inc(J);
  end;
  if LCall.A <> nil then
    LNew := AArena.CallOn(LCall.A, LCall.Name, LArgs)
  else
    LNew := AArena.Call(LCall.Name, LArgs);
  LNew.SideEffect := LCall.SideEffect;
  LNew.Volatile := LCall.Volatile;
  S.Value := LNew;
  LTypes := '';
  for K := 0 to LCount - 1 do
  begin
    if K > 0 then
      LTypes := LTypes + ', ';
    LTypes := LTypes + 'vt' + VarRecTypes[LType[K]];
  end;
  // the removed statements go, their addresses stay with the call
  LDeleted := 0;
  for I := High(LDelete) downto 0 do
    if LDelete[I] and (I < AIndex) then
    begin
      MergeOrigins(S, AStmts[I]);
      DeleteAt(AStmts, I);
      Inc(LDeleted);
    end;
  Dec(AIndex, LDeleted);
  LFirst := AIndex;
  LComment := AArena.Stmt(sComment, S.Address);
  LComment.Text := 'array of const: ' + LTypes;
  InsertAt(AStmts, LFirst, LComment);
  Inc(AIndex);
  Result := True;
end;

function TryArrayOfConst(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; var AIndex: Integer): Boolean;
var
  S: TStmt;
  J: Integer;
begin
  Result := False;
  S := AStmts[AIndex];
  if not (S.Kind in [sCall, sAssign]) or (S.Value = nil) or (S.Value.Kind <> xCall) then
    Exit;
  for J := 0 to Length(S.Value.Args) - 2 do
    if (S.Value.Args[J].Kind = xAddr) and (S.Value.Args[J].A.Kind = xVar) and IsConst(S.Value.Args[J + 1]) and (S.Value.Args[J + 1].Value >= 0) and
      (S.Value.Args[J + 1].Value <= 31) then
    begin
      if TryArrayOfConstStride(AArena, ARoot, AStmts, AIndex, J, 8) then
        Exit(True);
      if TryArrayOfConstStride(AArena, ARoot, AStmts, AIndex, J, 16) then
        Exit(True);
    end;
end;

function ClosedRegion(const ABody: TStmts; const ANoGoto: Boolean; const ADepth: Integer = 0): Boolean;
var I: Integer;
begin
  Result := False;
  if (ADepth > MaxDepth) or not Tick then Exit;
  for I := 0 to High(ABody) do
  begin
    if not Tick or (ABody[I].Kind = sLabel) or (ANoGoto and (ABody[I].Kind = sGoto)) then Exit;
    if not ClosedRegion(ABody[I].Body, ANoGoto, ADepth + 1) or not ClosedRegion(ABody[I].Other, ANoGoto, ADepth + 1) then Exit;
  end;
  Result := True;
end;

function ScalarCast(const AName: string): Boolean;
begin
  Result := (AName = 'Byte') or (AName = 'Word') or (AName = 'Cardinal') or (AName = 'UInt64') or
    (AName = 'ShortInt') or (AName = 'SmallInt') or (AName = 'Integer') or (AName = 'Int64') or (AName = 'Ord');
end;

function DiscardableTest(const E: TExpr; const ADepth: Integer = 0): Boolean;
begin
  Result := False;
  if (E = nil) or (ADepth > 64) or E.Volatile or E.SideEffect then Exit;
  case E.Kind of
    xConst, xVar: Exit(True);
    xText: Exit(SameText(E.Name, 'True') or SameText(E.Name, 'False'));
    xUn:
      if (E.Name = 'not') or (E.Name = 'neg') then Exit(DiscardableTest(E.A, ADepth + 1));
    xBin:
      if (E.Name = '+') or (E.Name = '-') or (E.Name = '*') or (E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor') or
        (E.Name = 'shl') or (E.Name = 'shr') or (E.Name = 'sar') or (E.Name = '=') or (E.Name = '<>') or
        (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=') then
        Exit(DiscardableTest(E.A, ADepth + 1) and DiscardableTest(E.B, ADepth + 1));
    xCall:
      if (E.A = nil) and ScalarCast(E.Name) and (Length(E.Args) = 1) then Exit(DiscardableTest(E.Args[0], ADepth + 1));
  end;
end;

function TruthLiteral(const E: TExpr; out AValue: Boolean): Boolean;
begin
  Result := (E <> nil) and (E.Kind = xText) and (SameText(E.Name, 'True') or SameText(E.Name, 'False'));
  AValue := Result and SameText(E.Name, 'True');
end;

function BooleanOrdinal(const AArena: TPseudoArena; const E: TExpr; out AValue: TExpr; out ANumeric: Boolean): Boolean;
begin
  Result := True; AValue := E; ANumeric := False;
  if IsConst(E) and ((E.Value = 0) or (E.Value = 1)) then
  begin
    ANumeric := True;
    if E.Value = 0 then AValue := AArena.Text_('False') else AValue := AArena.Text_('True');
    Exit;
  end;
  if (E <> nil) and (E.Kind = xCall) and (E.A = nil) and (E.Name = 'Ord') and (Length(E.Args) = 1) and IsBooleanExpr(E.Args[0]) then
  begin ANumeric := True; AValue := E.Args[0]; Exit; end;
  Result := IsBooleanExpr(E);
end;

function SelectBoolean(const AArena: TPseudoArena; const ACondition, AThen, AElse: TExpr; out AValue: TExpr): Boolean;
var T, E: TExpr; TN, EN, TL, EL, TV, EV: Boolean;
begin
  Result := False; AValue := nil;
  if (ACondition = nil) or not BooleanOrdinal(AArena, AThen, T, TN) or not BooleanOrdinal(AArena, AElse, E, EN) then Exit;
  TL := TruthLiteral(T, TV); EL := TruthLiteral(E, EV);
  if TL and EL then
  begin
    if TV = EV then
    begin
      if not DiscardableTest(ACondition) then Exit;
      AValue := T;
    end
    else if TV then AValue := ACondition else AValue := NegateCondition(AArena, ACondition);
  end
  else if TL then
  begin
    if TV then AValue := AArena.Bin('or', ACondition, E)
    else AValue := AArena.Bin('and', NegateCondition(AArena, ACondition), E);
  end
  else if EL then
  begin
    if EV then AValue := AArena.Bin('or', NegateCondition(AArena, ACondition), T)
    else AValue := AArena.Bin('and', ACondition, T);
  end
  else Exit;
  if TN or EN then AValue := AArena.Cast('Ord', AValue);
  Result := True;
end;

function TryBooleanBranch(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var S, T, E, R: TStmt; V: TExpr; LNextExit: Boolean;
begin
  Result := False; S := AStmts[AIndex];
  if (S.Kind <> sIf) or (Length(S.Body) <> 1) then Exit;
  T := S.Body[0]; LNextExit := False;
  if Length(S.Other) = 1 then E := S.Other[0]
  else if (Length(S.Other) = 0) and (T.Kind = sExit) and (AIndex < High(AStmts)) and (AStmts[AIndex + 1].Kind = sExit) then
  begin E := AStmts[AIndex + 1]; LNextExit := True; end
  else Exit;
  if (T.Kind <> E.Kind) or not (T.Kind in [sAssign, sExit]) then Exit;
  if (T.Kind = sAssign) and (not IsPlainVar(T.Target) or not SameExpr(T.Target, E.Target) or
    AArena.IsString(T.Target.Name) or AArena.IsInterface(T.Target.Name)) then Exit;
  if not SelectBoolean(AArena, S.Value, T.Value, E.Value, V) then Exit;
  R := AArena.Stmt(T.Kind, S.Address); R.Target := T.Target; R.Value := V;
  MergeOrigins(R, S); MergeOrigins(R, T); MergeOrigins(R, E);
  AStmts[AIndex] := R;
  if LNextExit then DeleteAt(AStmts, AIndex + 1);
  Result := True;
end;

function TryBooleanInitialization(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var S, C, T, R: TStmt; V: TExpr;
begin
  Result := False;
  if AIndex >= High(AStmts) then Exit;
  S := AStmts[AIndex]; C := AStmts[AIndex + 1];
  if (S.Kind <> sAssign) or not IsPlainVar(S.Target) or AArena.IsString(S.Target.Name) or AArena.IsInterface(S.Target.Name) or not DiscardableTest(S.Value) or
    (C.Kind <> sIf) or (Length(C.Body) <> 1) or (Length(C.Other) <> 0) or not DiscardableTest(C.Value) or ExprHasVar(C.Value, S.Target.Name) then Exit;
  T := C.Body[0];
  if (T.Kind <> sAssign) or not SameExpr(S.Target, T.Target) or not DiscardableTest(T.Value) or ExprHasVar(T.Value, S.Target.Name) then Exit;
  if not SelectBoolean(AArena, C.Value, T.Value, S.Value, V) then Exit;
  R := AArena.Assign(S.Target, V, S.Address);
  MergeOrigins(R, S); MergeOrigins(R, C); MergeOrigins(R, T);
  AStmts[AIndex] := R; DeleteAt(AStmts, AIndex + 1);
  Result := True;
end;

function TrySameBranches(const AArena: TPseudoArena; var AStmts: TStmts; const AIndex: Integer): Boolean;
var S, T, E, R: TStmt;
begin
  Result := False; S := AStmts[AIndex];
  if (S.Kind <> sIf) or (Length(S.Body) <> 1) or (Length(S.Other) <> 1) or not DiscardableTest(S.Value) then Exit;
  T := S.Body[0]; E := S.Other[0];
  if (T.Kind <> E.Kind) or not (T.Kind in [sAssign, sCall, sExit, sBreak, sContinue]) or
    not SameExpr(T.Target, E.Target) or not SameExpr(T.Value, E.Value) then Exit;
  if (T.Kind = sAssign) and not IsPlainVar(T.Target) then Exit;
  R := AArena.Stmt(T.Kind, S.Address); R.Target := T.Target; R.Value := T.Value;
  MergeOrigins(R, S); MergeOrigins(R, T); MergeOrigins(R, E);
  AStmts[AIndex] := R; Result := True;
end;

function TryCaseChain(const AArena: TPseudoArena; var AStmt: TStmt): Boolean;
const MaxArms = 64; MaxLabels = 128;
var
  S, R, Arm: TStmt;
  LSelector, ESelector, LCaseSelector: TExpr;
  LMatch, LRest: TStmts;
  LArms, LSources: TStmts;
  LLabels: TArray<Int64>;
  LBits, LCount, LStart, I, J: Integer;
  LNotEqual: Boolean;
  LCast, LText: string;

  function SimpleSelector(const E: TExpr; const ADepth: Integer = 0): Boolean;
  begin
    Result := False;
    if (E = nil) or (ADepth > 32) or E.Volatile or E.SideEffect then Exit;
    case E.Kind of
      xVar: Result := not AArena.IsString(E.Name) and not AArena.IsInterface(E.Name);
      xConst: Result := True;
      xCall:
        if (E.A = nil) and ScalarCast(E.Name) and (Length(E.Args) = 1) then Result := SimpleSelector(E.Args[0], ADepth + 1);
      xUn:
        if (E.Name = 'neg') or (E.Name = 'not') then Result := SimpleSelector(E.A, ADepth + 1);
      xBin:
        if (E.Name = '+') or (E.Name = '-') or (E.Name = '*') or (E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor') or
          (E.Name = 'shl') or (E.Name = 'shr') or (E.Name = 'sar') then
          Result := SimpleSelector(E.A, ADepth + 1) and SimpleSelector(E.B, ADepth + 1);
    end;
  end;

  function AddLabel(const E: TExpr; const ADepth: Integer; const AAllowOr: Boolean): Boolean;
  var L, C: TExpr; Bits, K: Integer; V: Int64;
  begin
    Result := False;
    if (E = nil) or (ADepth > 32) or not Tick then Exit;
    if AAllowOr and (E.Kind = xBin) and (E.Name = 'or') then
      Exit(AddLabel(E.A, ADepth + 1, True) and AddLabel(E.B, ADepth + 1, True));
    if (E.Kind <> xBin) or not ((E.Name = '=') or ((E.Name = '<>') and not AAllowOr)) then Exit;
    L := E.A; C := E.B;
    if IsConst(L) then begin C := L; L := E.B; end;
    if IsConst(L) or not SimpleSelector(L) or not IsConst(C) then Exit;
    Bits := E.Bits;
    if (Bits = 0) and E.Unsigned then Bits := 32;
    if not ((Bits = 0) or (Bits in [8, 16, 32, 64])) then Exit;
    if LSelector = nil then begin LSelector := L; LBits := Bits; end
    else if not SameExpr(LSelector, L) or (LBits <> Bits) then Exit;
    V := C.Value;
    if (Bits > 0) and (Bits < 64) then V := Int64(UInt64(V) and ((UInt64(1) shl Bits) - 1));
    for K := 0 to High(LLabels) do if LLabels[K] = V then Exit;
    if Length(LLabels) >= MaxLabels then Exit;
    SetLength(LLabels, Length(LLabels) + 1); LLabels[High(LLabels)] := V;
    Result := True;
  end;

begin
  Result := False;
  if AStmt.Kind <> sIf then Exit;
  LSelector := nil; LBits := 0; LCount := 0; S := AStmt;
  SetLength(LArms, 0); SetLength(LSources, 0); SetLength(LLabels, 0); SetLength(LRest, 0);
  while (S <> nil) and (S.Kind = sIf) and (LCount < MaxArms) and Tick do
  begin
    LStart := Length(LLabels); ESelector := S.Value;
    LNotEqual := (ESelector <> nil) and (ESelector.Kind = xBin) and (ESelector.Name = '<>');
    if not AddLabel(ESelector, 0, not LNotEqual) then Exit;
    if LNotEqual then begin LMatch := S.Other; LRest := S.Body; end
    else begin LMatch := S.Body; LRest := S.Other; end;
    if (Length(LMatch) = 0) or not ClosedRegion(LMatch, False) then Exit;
    Arm := AArena.Stmt(sCase, S.Address); Arm.Body := LMatch; LText := '';
    for I := LStart to High(LLabels) do
    begin
      if I > LStart then LText := LText + ', ';
      if (LBits = 64) and (LLabels[I] < 0) then LText := LText + '$' + IntToHex(LLabels[I], 16)
      else LText := LText + IntToStr(LLabels[I]);
    end;
    Arm.Text := LText;
    SetLength(LArms, Length(LArms) + 1); LArms[High(LArms)] := Arm;
    SetLength(LSources, Length(LSources) + 1); LSources[High(LSources)] := S; Inc(LCount);
    if (Length(LRest) <> 1) or (LRest[0].Kind <> sIf) then Break;
    S := LRest[0];
  end;
  if (LCount < 2) or (Length(LLabels) < 3) or ((Length(LRest) = 1) and (LRest[0].Kind = sIf)) or not ClosedRegion(LRest, False) then Exit;
  LCaseSelector := LSelector; LCast := '';
  case LBits of
    8: LCast := 'Byte';
    16: LCast := 'Word';
    32: LCast := 'Cardinal';
    64: LCast := 'UInt64';
  end;
  if LCast <> '' then LCaseSelector := AArena.Cast(LCast, LSelector);
  R := AArena.Stmt(sCase, AStmt.Address); R.Value := LCaseSelector; R.Body := LArms; R.Other := LRest;
  for J := 0 to High(LSources) do MergeOrigins(R, LSources[J]);
  AStmt := R; Result := True;
end;

function TryLoopGuard(const AArena: TPseudoArena; var AStmt: TStmt): Boolean;
var G, R: TStmt; V: Boolean;

  function IsBreakGuard(const S: TStmt): Boolean;
  begin
    Result := (S.Kind = sIf) and (S.Value <> nil) and (Length(S.Body) = 1) and (S.Body[0].Kind = sBreak) and (Length(S.Other) = 0);
  end;

begin
  Result := False;
  if (AStmt.Kind <> sWhile) or not TruthLiteral(AStmt.Value, V) or not V or (Length(AStmt.Body) = 0) or
    not ClosedRegion(AStmt.Body, True) then Exit;
  G := AStmt.Body[0];
  if IsBreakGuard(G) then
  begin
    R := AArena.Stmt(sWhile, AStmt.Address); R.Value := NegateCondition(AArena, G.Value);
    R.Body := Copy(AStmt.Body, 1, Length(AStmt.Body) - 1);
  end
  else
  begin
    G := AStmt.Body[High(AStmt.Body)];
    if not IsBreakGuard(G) or HasLoopContinue(AStmt.Body) then Exit;
    R := AArena.Stmt(sRepeat, AStmt.Address); R.Value := G.Value;
    R.Body := Copy(AStmt.Body, 0, Length(AStmt.Body) - 1);
  end;
  MergeOrigins(R, AStmt); MergeOrigins(R, G); MergeOrigins(R, G.Body[0]);
  AStmt := R; Result := True;
end;

procedure ApplyIn(const AArena: TPseudoArena; const ARoot: PStmts; var AStmts: TStmts; const ADepth: Integer);
var
  I: Integer;
begin
  if (ADepth > MaxDepth) or not Tick then
    Exit;
  for I := 0 to High(AStmts) do
  begin
    TryCaseChain(AArena, AStmts[I]);
    ApplyIn(AArena, ARoot, AStmts[I].Body, ADepth + 1);
    ApplyIn(AArena, ARoot, AStmts[I].Other, ADepth + 1);
  end;
  I := 0;
  while (I <= High(AStmts)) and Tick do
  begin
    if TryBooleanBranch(AArena, AStmts, I) or TryBooleanInitialization(AArena, AStmts, I) or TrySameBranches(AArena, AStmts, I) then Continue;
    if TryLoopGuard(AArena, AStmts[I]) then Continue;
    if TryLength(AArena, AStmts, I) then
      Continue;
    if TryLengthFromZero(AArena, AStmts, I) then
      Continue;
    if TryFor(AArena, ARoot, AStmts, I) then
      Continue;
    if TryForIn(AArena, ARoot, AStmts, I) then Continue;
    if TryMonotoneFor(AArena, ARoot, AStmts, I) then Continue;
    if TryWhile(AArena, AStmts, I) then
      Continue;
    if TryArrayOfConst(AArena, ARoot, AStmts, I) then
    begin
      // the call is a statement further on now, and the idiom is not tried on it again
      Inc(I);
      Continue;
    end;
    Inc(I);
  end;
end;

procedure ApplyIdioms(const AArena: TPseudoArena; var AStmts: TStmts);
begin
  GWork := 0;
  ApplyIn(AArena, @AStmts, AStmts, 0);
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// assignments to registers and temporaries that nothing reads

function IsRegisterOrTemp(const AName: string): Boolean;
var
  LReg, LBits: Integer;
  LHigh: Boolean;
begin
  if RegFromName(AName, LReg, LBits, LHigh) then
    Exit(True);
  Result := (Length(AName) > 1) and (AName[1] = 't') and CharInSet(AName[2], ['0'..'9']);
end;

function CountReadsOf(const AExpr: TExpr; const AName: string): Integer;
var
  I: Integer;
begin
  Result := 0;
  if AExpr = nil then
    Exit;
  if (AExpr.Kind = xVar) and (AExpr.Name = AName) then
    Inc(Result);
  Inc(Result, CountReadsOf(AExpr.A, AName) + CountReadsOf(AExpr.B, AName));
  for I := 0 to High(AExpr.Args) do
    Inc(Result, CountReadsOf(AExpr.Args[I], AName));
end;

procedure CountReads(const AExpr: TExpr; const ACounts: TStringList);
var
  I, P: Integer;
begin
  if AExpr = nil then
    Exit;
  if AExpr.Kind = xVar then
  begin
    P := ACounts.IndexOf(AExpr.Name);
    if P < 0 then
      ACounts.AddObject(AExpr.Name, TObject(1))
    else
      ACounts.Objects[P] := TObject(NativeInt(ACounts.Objects[P]) + 1);
  end;
  CountReads(AExpr.A, ACounts);
  CountReads(AExpr.B, ACounts);
  for I := 0 to High(AExpr.Args) do
    CountReads(AExpr.Args[I], ACounts);
end;

procedure CountAll(const AStmts: TStmts; const ACounts: TStringList);
var
  I: Integer;
begin
  for I := 0 to High(AStmts) do
  begin
    CountReads(AStmts[I].Value, ACounts);
    CountReads(AStmts[I].Limit, ACounts);
    // a target that is not a plain variable reads the variables of its address
    if (AStmts[I].Target <> nil) and (AStmts[I].Target.Kind <> xVar) then
      CountReads(AStmts[I].Target, ACounts);
    // the loop variable of a for is read by the loop
    if (AStmts[I].Kind in [sFor, sForIn]) and (AStmts[I].Target <> nil) then
      CountReads(AStmts[I].Target, ACounts);
    CountAll(AStmts[I].Body, ACounts);
    CountAll(AStmts[I].Other, ACounts);
  end;
end;

function RemoveDead(const AArena: TPseudoArena; var AStmts: TStmts; const ACounts: TStringList): Boolean;
var
  I, J, P: Integer;
  LKeep: TStmts;
  LCall: TStmt;
begin
  Result := False;
  SetLength(LKeep, 0);
  for I := 0 to High(AStmts) do
  begin
    if (AStmts[I].Kind = sAssign) and (AStmts[I].Target <> nil) and (AStmts[I].Target.Kind = xVar) and IsRegisterOrTemp(AStmts[I].Target.Name) then
    begin
      P := ACounts.IndexOf(AStmts[I].Target.Name);
      if (P < 0) or (NativeInt(ACounts.Objects[P]) = 0) then
      begin
        if CanDiscardExpr(AStmts[I].Value) then
        begin
          // nothing reads it and it does nothing: gone, its address is noted
          Result := True;
          AArena.NoteDropped(AStmts[I].Address);
          Continue;
        end;
        if AStmts[I].Value.Kind = xCall then
        begin
          // the result is not needed; the call still happens
          Result := True;
          LCall := AArena.Stmt(sCall, AStmts[I].Address);
          LCall.Value := AStmts[I].Value;
          LCall.Origins := AStmts[I].Origins;
          J := Length(LKeep);
          SetLength(LKeep, J + 1);
          LKeep[J] := LCall;
          Continue;
        end;
        // a call inside a larger expression: the assignment stays as it is
      end;
    end;
    if RemoveDead(AArena, AStmts[I].Body, ACounts) then
      Result := True;
    if RemoveDead(AArena, AStmts[I].Other, ACounts) then
      Result := True;
    J := Length(LKeep);
    SetLength(LKeep, J + 1);
    LKeep[J] := AStmts[I];
  end;
  AStmts := LKeep;
end;

procedure RemoveDeadAssignments(const AArena: TPseudoArena; var AStmts: TStmts);
var
  LCounts: TStringList;
  LRounds: Integer;
begin
  LCounts := TStringList.Create;
  try
    LRounds := 0;
    repeat
      LCounts.Clear;
      CountAll(AStmts, LCounts);
      Inc(LRounds);
    until (not RemoveDead(AArena, AStmts, LCounts)) or (LRounds >= MaxDeadRounds);
  finally
    LCounts.Free;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// an expression that is used once, right behind the statement that made it

function FirstUse(const AStmt: TStmt; const AName: string): Boolean;

  function UnconditionalRead(const E: TExpr; const ADepth: Integer): Boolean;
  var J: Integer;
  begin
    Result := False;
    if (E = nil) or (ADepth > 64) then Exit;
    if (E.Kind = xVar) and (E.Name = AName) then Exit(True);
    if UnconditionalRead(E.A, ADepth + 1) then Exit(True);
    if not ((E.Kind = xBin) and ((E.Name = 'and') or (E.Name = 'or'))) and UnconditionalRead(E.B, ADepth + 1) then Exit(True);
    for J := 0 to High(E.Args) do if UnconditionalRead(E.Args[J], ADepth + 1) then Exit(True);
  end;

begin
  Result := False;
  case AStmt.Kind of
    sAssign, sCall, sIf, sExit, sCase:
      if (CountReadsOf(AStmt.Value, AName) = 1) and UnconditionalRead(AStmt.Value, 0) then
      begin
        // the target of an assignment through a pointer is evaluated too: it must not use the variable as well
        if (AStmt.Target <> nil) and (AStmt.Target.Kind <> xVar) and (CountReadsOf(AStmt.Target, AName) > 0) then
          Exit(False);
        Result := True;
      end;
  end;
end;

procedure InlineOnce(const AArena: TPseudoArena; var AStmts: TStmts; const ACounts: TStringList; const ADepth: Integer);
var
  I, P: Integer;
  S, LNext: TStmt;
begin
  if (ADepth > MaxDepth) or not Tick then
    Exit;
  for I := 0 to High(AStmts) do
  begin
    InlineOnce(AArena, AStmts[I].Body, ACounts, ADepth + 1);
    InlineOnce(AArena, AStmts[I].Other, ACounts, ADepth + 1);
  end;
  I := 0;
  while (I < High(AStmts)) and Tick do
  begin
    S := AStmts[I];
    if (S.Kind = sAssign) and (S.Target <> nil) and (S.Target.Kind = xVar) and IsRegisterOrTemp(S.Target.Name) then
    begin
      P := ACounts.IndexOf(S.Target.Name);
      LNext := AStmts[I + 1];
      if (P >= 0) and (NativeInt(ACounts.Objects[P]) = 1) and FirstUse(LNext, S.Target.Name) and
        // an expression that reads memory or calls must not end up beside another call of the statement, where the order is not fixed
        ((not S.Value.Volatile and not S.Value.SideEffect) or ((CallCountOutside(LNext.Value, S.Target.Name) = 0) and (CallCount(LNext.Target) = 0))) then
      begin
        LNext.Value := ReplaceExpr(AArena, LNext.Value, S.Target, S.Value);
        MergeOrigins(LNext, S);
        DeleteAt(AStmts, I);
        Continue;
      end;
    end;
    Inc(I);
  end;
end;

procedure OptimizeScalarCopies(const AArena: TPseudoArena; var AStmts: TStmts; const AIs64: Boolean; const AParamMask: Cardinal);
const MaxRounds = 8; MaxDistance = 32; MaxNodes = 200000;
type
  TAvailableScalar = record
    Target, Value: TExpr;
  end;
  TAvailability = array[0..15] of TAvailableScalar;
var
  Names: array[0..15] of string;
  Ambiguous: array[0..15] of Boolean;
  Counts: TStringList;
  Budget, Work, Round, NodeCount: Integer;
  Changed, HasCall, Structured: Boolean;

  function InspectExpr(const E: TExpr; const Depth: Integer): Boolean;
  var I, R, B: Integer; H: Boolean;
  begin
    Result := True;
    if E = nil then Exit;
    Dec(Budget);
    if (Budget < 0) or (Depth > 128) or (E.Kind in [xText, xAddr]) then Exit(False);
    if (E.Kind = xCall) and (E.Volatile or E.SideEffect) then HasCall := True;
    if (E.Kind = xVar) and RegFromName(E.Name, R, B, H) then
    begin
      if Names[R] = '' then Names[R] := E.Name
      else if Names[R] <> E.Name then Ambiguous[R] := True;
    end;
    if not InspectExpr(E.A, Depth + 1) or not InspectExpr(E.B, Depth + 1) then Exit(False);
    for I := 0 to High(E.Args) do
      if not InspectExpr(E.Args[I], Depth + 1) then Exit(False);
  end;

  function Inspect(const L: TStmts; const Depth: Integer): Boolean;
  var S: TStmt;
  begin
    Result := False;
    if Depth > 128 then Exit;
    for S in L do
    begin
      Dec(Budget, 1 + Length(S.Origins));
      if S.Kind = sForIn then HasCall := True;
      if (Budget < 0) or (S.Kind = sAsm) or not InspectExpr(S.Target, 0) or not InspectExpr(S.Value, 0) or
        not InspectExpr(S.Limit, 0) or not Inspect(S.Body, Depth + 1) or not Inspect(S.Other, Depth + 1) then Exit;
    end;
    Result := True;
  end;

  function Storage(const E: TExpr): Integer;
  var I, R, B: Integer; H: Boolean;
  begin
    Result := 0;
    if (E = nil) or (E.Kind <> xVar) or E.Volatile or E.SideEffect then Exit;
    if RegFromName(E.Name, R, B, H) then
    begin
      if not Ambiguous[R] and (E.Name = RegName(R, B)) and (B in [32, 64]) and (AIs64 or (B = 32)) then Result := B;
      Exit;
    end;
    if (Length(E.Name) < 2) or (E.Name[1] <> 't') then Exit;
    for I := 2 to Length(E.Name) do
      if not CharInSet(E.Name[I], ['0'..'9']) then Exit;
    if AIs64 then Result := 64 else Result := 32;
  end;

  function SourceStorage(const E: TExpr): Integer;
  var I: Integer;
  begin
    Result := Storage(E);
    if (Result <> 0) or (E = nil) or (E.Kind <> xVar) or E.Volatile or E.SideEffect then Exit;
    if (Length(E.Name) <> 2) or (E.Name[1] <> 'p') or not CharInSet(E.Name[2], ['1'..'4']) then Exit;
    I := Ord(E.Name[2]) - Ord('1');
    if AIs64 then
    begin
      if (AParamMask and (Cardinal(1) shl I)) = 0 then Result := 64;
    end
    else Result := 32;
  end;

  function Pure(const E: TExpr): Boolean;
  begin
    Result := False;
    if E = nil then Exit(True);
    Dec(Work);
    if (Work < 0) or E.Volatile or E.SideEffect or (Length(E.Args) <> 0) then Exit;
    case E.Kind of
      xVar, xConst: Result := True;
      xBin, xUn: Result := Pure(E.A) and Pure(E.B);
    end;
  end;

  function CopyStmt(const S: TStmt): Boolean;
  var B: Integer;
  begin
    Result := False;
    if S.Kind <> sAssign then Exit;
    B := Storage(S.Target);
    Result := (B <> 0) and (SourceStorage(S.Value) = B);
  end;

  procedure Propagate(var L: TStmts);
  var I, J: Integer; S, N: TStmt; E: TExpr;
  begin
    for I := 0 to High(L) do
    begin
      if Work < 0 then Exit;
      Propagate(L[I].Body);
      Propagate(L[I].Other);
      S := L[I];
      if not CopyStmt(S) or (S.Target.Name = S.Value.Name) then Continue;
      J := I + 1;
      while (J <= High(L)) and (J - I <= MaxDistance) do
      begin
        N := L[J];
        if not (N.Kind in [sAssign, sExit]) or not Pure(N.Value) then Break;
        if (N.Kind = sAssign) and not IsPlainVar(N.Target) then Break;
        if Work < 1 + Length(S.Origins) then Break;
        E := AArena.ReplaceScalarRead(N.Value, S.Target, S.Value);
        if E <> N.Value then
        begin
          Dec(Work, 1 + Length(S.Origins));
          N.Value := E;
          MergeOrigins(N, S);
          Changed := True;
        end;
        if (N.Kind = sExit) or (Storage(N.Target) = 0) or
          (N.Target.Name = S.Target.Name) or (N.Target.Name = S.Value.Name) then Break;
        Inc(J);
      end;
    end;
  end;

  function NoWrites(const L: TStmts; const Start: Integer; const FromName, ToName: string): Boolean;
  var J: Integer; S: TStmt;
  begin
    Result := False;
    for J := Start to High(L) do
    begin
      Dec(Work);
      if Work < 0 then Exit;
      S := L[J];
      if (S.Kind = sAssign) and not IsPlainVar(S.Target) then Exit;
      if (S.Kind in [sAssign, sFor, sForIn]) and IsPlainVar(S.Target) and
        ((S.Target.Name = FromName) or (S.Target.Name = ToName)) then Exit;
      if not NoWrites(S.Body, 0, FromName, ToName) or not NoWrites(S.Other, 0, FromName, ToName) then Exit;
    end;
    Result := True;
  end;

  procedure RewriteSuffix(const L: TStmts; const Start: Integer; const S: TStmt; var AnyReplaced: Boolean);
  var J: Integer; N: TStmt; E: TExpr; Replaced: Boolean;
    procedure Replace(var Value: TExpr);
    begin
      E := AArena.ReplaceScalarRead(Value, S.Target, S.Value);
      if E <> Value then
      begin
        Value := E;
        Replaced := True;
      end;
    end;
  begin
    for J := Start to High(L) do
    begin
      N := L[J];
      Replaced := False;
      Replace(N.Value);
      Replace(N.Limit);
      if not IsPlainVar(N.Target) then Replace(N.Target);
      if Replaced then
      begin
        AnyReplaced := True;
        MergeOrigins(N, S);
      end;
      RewriteSuffix(N.Body, 0, S, AnyReplaced);
      RewriteSuffix(N.Other, 0, S, AnyReplaced);
    end;
  end;

  procedure RecordDrop(const S: TStmt);
  var J: Integer;
  begin
    AArena.NoteDropped(S.Address);
    for J := 0 to High(S.Origins) do AArena.NoteDropped(S.Origins[J]);
  end;

  procedure CoalesceEntry;
  var I: Integer; Cost: Int64; S: TStmt; AnyReplaced: Boolean;
  begin
    if HasGoto(AStmts) or ContainsLabel(AStmts) then Exit;
    I := 0;
    while (I <= High(AStmts)) and (I < MaxDistance) and (Work >= 0) do
    begin
      S := AStmts[I];
      if (S.Kind <> sAssign) or not IsPlainVar(S.Target) or not Pure(S.Value) then Break;
      Cost := Int64(NodeCount) * (1 + Length(S.Origins));
      if CopyStmt(S) and (S.Target.Name <> S.Value.Name) and
        (not HasCall or ((S.Target.Name[1] = 't') and CharInSet(S.Value.Name[1], ['t', 'p']))) and
        (Work >= Cost) and NoWrites(AStmts, I + 1, S.Target.Name, S.Value.Name) and (Work >= Cost) then
      begin
        Dec(Work, Integer(Cost));
        AnyReplaced := False;
        RewriteSuffix(AStmts, I + 1, S, AnyReplaced);
        if not AnyReplaced then RecordDrop(S);
        DeleteAt(AStmts, I);
        Changed := True;
      end
      else Inc(I);
    end;
  end;

  function Reusable(const E: TExpr): Boolean;
  begin
    Result := False;
    if E = nil then Exit;
    Dec(Work);
    if (Work < 0) or E.Volatile or E.SideEffect or (Length(E.Args) <> 0) then Exit;
    case E.Kind of
      xConst: Result := True;
      xVar: Result := (Storage(E) <> 0) or ((Length(E.Name) = 2) and (E.Name[1] = 'p') and CharInSet(E.Name[2], ['1'..'4']));
      xUn: Result := ((E.Name = 'neg') or (E.Name = 'not')) and Reusable(E.A);
      xBin: Result := ((E.Name = '+') or (E.Name = '-') or (E.Name = '*') or (E.Name = 'and') or (E.Name = 'or') or
        (E.Name = 'xor') or (E.Name = 'shl') or (E.Name = 'shr')) and Reusable(E.A) and Reusable(E.B);
    end;
  end;

  function ExactExpr(const E, F: TExpr): Boolean;
  begin
    Dec(Work);
    if Work < 0 then Exit(False);
    if E = F then Exit(True);
    Result := (E <> nil) and (F <> nil) and (E.Kind = F.Kind) and (E.Name = F.Name) and (E.Value = F.Value) and
      (E.Bits = F.Bits) and (E.Unsigned = F.Unsigned) and (E.Volatile = F.Volatile) and (E.SideEffect = F.SideEffect) and
      ExactExpr(E.A, F.A) and ExactExpr(E.B, F.B);
  end;

  procedure Invalidate(var Facts: TAvailability; const Name: string);
  var I: Integer;
  begin
    for I := Low(Facts) to High(Facts) do
      if Facts[I].Target <> nil then
      begin
        Dec(Work, 1 + Facts[I].Value.Cost);
        if Work < 0 then begin FillChar(Facts, SizeOf(Facts), 0); Exit; end;
        if (Facts[I].Target.Name = Name) or ExprHasVar(Facts[I].Value, Name) then Facts[I].Target := nil;
      end;
  end;

  procedure AvailableIn(const L: TStmts; var Facts: TAvailability);
  var I, J, K, FreeSlot, B: Integer; S: TStmt; E: TExpr; LeftFacts, RightFacts: TAvailability;
  begin
    for I := 0 to High(L) do
    begin
      Dec(Work);
      if Work < 0 then Exit;
      S := L[I];
      case S.Kind of
        sAssign:
          begin
            B := Storage(S.Target);
            E := S.Value;
            if (B = 0) or not Reusable(E) then
            begin
              FillChar(Facts, SizeOf(Facts), 0);
              Continue;
            end;
            if E.Kind in [xBin, xUn] then
              for J := Low(Facts) to High(Facts) do
                if (Facts[J].Target <> nil) and (Storage(Facts[J].Target) = B) and ExactExpr(Facts[J].Value, E) then
                begin
                  S.Value := Facts[J].Target;
                  Changed := True;
                  Break;
                end;
            Invalidate(Facts, S.Target.Name);
            if Work < 0 then Exit;
            if not (E.Kind in [xBin, xUn]) or ExprHasVar(E, S.Target.Name) then Continue;
            FreeSlot := Low(Facts);
            for J := Low(Facts) to High(Facts) do
              if Facts[J].Target = nil then begin FreeSlot := J; Break; end;
            Facts[FreeSlot].Target := S.Target;
            Facts[FreeSlot].Value := E;
          end;
        sIf:
          begin
            if not Pure(S.Value) then FillChar(Facts, SizeOf(Facts), 0);
            LeftFacts := Facts;
            RightFacts := Facts;
            AvailableIn(S.Body, LeftFacts);
            AvailableIn(S.Other, RightFacts);
            if Work < 0 then Exit;
            FillChar(Facts, SizeOf(Facts), 0);
            for J := Low(LeftFacts) to High(LeftFacts) do
              if LeftFacts[J].Target <> nil then
                for K := Low(RightFacts) to High(RightFacts) do
                  if (RightFacts[K].Target <> nil) and (LeftFacts[J].Target.Name = RightFacts[K].Target.Name) and
                    ExactExpr(LeftFacts[J].Value, RightFacts[K].Value) then
                  begin
                    Facts[J] := LeftFacts[J];
                    Break;
                  end;
          end;
        sWhile, sRepeat, sFor, sForIn:
          begin
            FillChar(Facts, SizeOf(Facts), 0);
            AvailableIn(S.Body, Facts);
            FillChar(Facts, SizeOf(Facts), 0);
          end;
        sComment: ;
      else
        FillChar(Facts, SizeOf(Facts), 0);
      end;
    end;
  end;

  procedure EliminateCommonExpressions;
  var Facts: TAvailability;
  begin
    if not Structured then Exit;
    FillChar(Facts, SizeOf(Facts), 0);
    AvailableIn(AStmts, Facts);
  end;

  function Overwritten(const L: TStmts; const I: Integer): Boolean;
  var J: Integer; N: TStmt; Name: string;
  begin
    Result := False;
    Name := L[I].Target.Name;
    J := I + 1;
    while (J <= High(L)) and (J - I <= MaxDistance) do
    begin
      N := L[J];
      if (N.Kind <> sAssign) or (Storage(N.Target) = 0) or not Pure(N.Value) or ExprHasVar(N.Value, Name) then Exit;
      if N.Target.Name = Name then Exit(True);
      Inc(J);
    end;
  end;

  function Discardable(const E: TExpr): Boolean;
  begin
    Result := False;
    if E = nil then Exit;
    Dec(Work);
    if (Work < 0) or E.Volatile or E.SideEffect or (Length(E.Args) <> 0) then Exit;
    case E.Kind of
      xConst, xVar: Result := Reusable(E);
      xUn: Result := (E.Name = 'not') and Discardable(E.A);
      xBin: Result := ((E.Name = 'and') or (E.Name = 'or') or (E.Name = 'xor')) and Discardable(E.A) and Discardable(E.B);
    end;
  end;

  function ScalarCondition(const E: TExpr): Boolean;
  begin
    Result := Reusable(E) or ((E <> nil) and not E.Volatile and not E.SideEffect and (E.Kind = xBin) and
      ((E.Name = '=') or (E.Name = '<>') or (E.Name = '<') or (E.Name = '<=') or (E.Name = '>') or (E.Name = '>=')) and
      Reusable(E.A) and Reusable(E.B));
  end;

  function ScanOverwrite(const L: TStmts; const Start: Integer; const Name: string): TScanResult;
  var I: Integer; S: TStmt; Left, Right: TScanResult;
  begin
    for I := Start to High(L) do
    begin
      Dec(Work);
      if (Work < 0) or (I - Start >= MaxDistance) then Exit(srRead);
      S := L[I];
      case S.Kind of
        sAssign:
          begin
            if (Storage(S.Target) = 0) or not Reusable(S.Value) or ExprHasVar(S.Value, Name) then Exit(srRead);
            if S.Target.Name = Name then Exit(srKilled);
          end;
        sIf:
          begin
            if not ScalarCondition(S.Value) or ExprHasVar(S.Value, Name) then Exit(srRead);
            Left := ScanOverwrite(S.Body, 0, Name);
            if Left = srRead then Exit(srRead);
            Right := ScanOverwrite(S.Other, 0, Name);
            if Right = srRead then Exit(srRead);
            if (Left = srKilled) and (Right = srKilled) then Exit(srKilled);
          end;
        sComment: ;
      else
        Exit(srRead);
      end;
    end;
    Result := srNone;
  end;

  procedure Eliminate(var L: TStmts);
  var I, K: Integer; S: TStmt; Keep: TStmts;
  begin
    SetLength(Keep, Length(L));
    K := 0;
    for I := 0 to High(L) do
    begin
      S := L[I];
      Eliminate(S.Body);
      Eliminate(S.Other);
      if CopyStmt(S) and ((S.Target.Name = S.Value.Name) or
        ((not HasCall or (S.Target.Name[1] = 't')) and (Counts.IndexOf(S.Target.Name) < 0)) or Overwritten(L, I)) or
        (Structured and (S.Kind = sAssign) and (Storage(S.Target) <> 0) and Discardable(S.Value) and
          (ScanOverwrite(L, I + 1, S.Target.Name) = srKilled)) then
      begin
        RecordDrop(S);
        Changed := True;
      end
      else
      begin
        Keep[K] := S;
        Inc(K);
      end;
    end;
    if K <> Length(L) then
    begin
      SetLength(Keep, K);
      L := Keep;
    end;
  end;

begin
  Budget := MaxNodes;
  HasCall := False;
  FillChar(Ambiguous, SizeOf(Ambiguous), 0);
  if not Inspect(AStmts, 0) then Exit;
  NodeCount := MaxNodes - Budget;
  Structured := not HasGoto(AStmts) and not ContainsLabel(AStmts);
  Counts := TStringList.Create;
  try
    Counts.CaseSensitive := True;
    Counts.Sorted := True;
    Round := 0;
    Work := MaxWork;
    repeat
      Changed := False;
      CoalesceEntry;
      EliminateCommonExpressions;
      Propagate(AStmts);
      Counts.Clear;
      CountAll(AStmts, Counts);
      Eliminate(AStmts);
      Inc(Round);
    until not Changed or (Round >= MaxRounds) or (Work < 0);
  finally Counts.Free; end;
end;

procedure ApplyAllIdioms(const AArena: TPseudoArena; var AStmts: TStmts);
var
  LCounts: TStringList;
begin
  ApplyIdioms(AArena, AStmts);
  GWork := 0;
  RemoveDeadAssignments(AArena, AStmts);
  LCounts := TStringList.Create;
  try
    CountAll(AStmts, LCounts);
    InlineOnce(AArena, AStmts, LCounts, 0);
  finally
    LCounts.Free;
  end;
end;

end.
