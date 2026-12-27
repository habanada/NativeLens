// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Structure;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Statements in blocks become one statement tree: if / else, while, repeat, try / finally. The shapes are the ones that compilers write for such statements; whatever is
// not one of them is written with goto and labels, so nothing is lost and nothing is invented.
//
// The method: a block ends in a conditional jump, the two ways meet again at the block's immediate post-dominator (the merge), and the code between is the then and the
// else part. A loop is found by its retreating edge; a loop whose last block jumps back under a condition is a repeat ... until, a loop whose first block decides to
// leave is a while. The exception frames that NativeLens.Pseudo.Cfg recognized become try / finally. The "then" part is the one that falls through, because compilers
// jump over the else part: "jl else" means "if not (a < b) then".

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Dominance;

type
  TStructurer = class
  private
    FL: TLifter;
    FCfg: TCfg;
    FA: TPseudoArena;
    FN: Integer;
    FEmitted: TArray<Boolean>;
    FLabel: TArray<TStmt>;
    FIpdom: TArray<Integer>;
    FActiveFrame: Integer;
    FDominance: TDominanceTree;
    FIsHeader: TArray<Boolean>;
    FEntered: TArray<Boolean>;
    FLoopBody: TArray<TArray<Boolean>>;
    FLatches: TArray<TArray<Integer>>;
    FLoopHeader: TArray<Integer>;
    FLoopExit: TArray<Integer>;
    FLoopRepeat: TArray<Integer>;
    FRepeatCond: TArray<TExpr>;
    FConditionOnly: TArray<Boolean>;
    FConditionOrigins: TArray<TStmt>;
    FConditionWork: Integer;
    FDepth: Integer;
    FLabelCount: Integer;
    // the routine is written block by block with gotos: it is too big, or its flow graph is irreducible (a loop with more than one way in), or a budget ran out
    FFlat: Boolean;
    FFlatReason: string;
    FStatements: Integer;
    FSteps: Integer;
    function IsFrameBlock(const ABlock: Integer): Boolean;
    // "if a then if b then x" compiled with short circuit evaluation: two blocks that only test, joined into one test "a and b" / "a or b"
    procedure PrepareConditions;
    function HasBlockStatements(const ABlock: Integer): Boolean;
    procedure MergeConditions;
    procedure ComputeIpdom(const AGraph: TControlGraph; const AReachable: TArray<Boolean>);
    procedure FindLoops(const AGraph: TControlGraph);
    procedure ExpandLoop(const AHeader, AExit: Integer);
    procedure EmitFlat(var AOut: TStmts);
    procedure Spend(const ACount: Integer);
    function MakeGoto(const ATarget: Integer): TStmt;
    // "case index of 0: goto ...": the blocks that a table leads to, the arms of one block together
    // AStructured: an arm whose block has no other way in is written out (up to the merge of the flow), the others are gotos
    function MakeCase(const ABlock: Integer; const AStructured: Boolean; const AStop: Integer): TStmt;
    function ArriveAt(const ANext, AStop: Integer; var AOut: TStmts): Boolean;
    function LoopTop: Integer;
    function LoopTransfer(const ATarget: Integer): TStmt;
    function EmitFrom(const AStart, AStop: Integer): TStmts;
    function EmitLoop(const AHeader, AStop: Integer; var AOut: TStmts): Integer;
    function FrameAtEnd(const ABlock: Integer): Integer;
    function CondExpr(const ABlock: Integer): TExpr;
    procedure AppendBlock(const ABlock: Integer; var AOut: TStmts);
    procedure AppendAll(var AOut: TStmts; const AMore: TStmts);
    procedure DropUnusedLabels(var AStmts: TStmts);
    procedure ReconstructCases(var AStmts: TStmts);
  public
    constructor Create(const ALifter: TLifter);
    // the statements of the routine
    function Build: TStmts;
  end;

implementation

const
  MaxBlocksForStructure = 4000;
  // the statements that one routine may produce, and the blocks that the emitting may visit (a loop of the emitter would be a defect: the budget turns it into an error)
  MaxStatements = 400000;
  MaxStepsPerBlock = 64;

function IfThenInt(const ACondition: Boolean; const A, B: Integer): Integer;
begin
  if ACondition then
    Result := A
  else
    Result := B;
end;

procedure TStructurer.AppendAll(var AOut: TStmts; const AMore: TStmts);
var
  I: Integer;
begin
  for I := 0 to High(AMore) do
    AddStmt(AOut, AMore[I]);
end;

constructor TStructurer.Create(const ALifter: TLifter);
var
  I: Integer;
  LGraph: TControlGraph;
  LReachable: TArray<Boolean>;
begin
  inherited Create;
  FL := ALifter;
  FCfg := ALifter.Cfg;
  FA := ALifter.Arena;
  FN := FCfg.BlockCount;
  FActiveFrame := -1;
  SetLength(FEmitted, FN);
  SetLength(FLabel, FN);
  SetLength(FIpdom, FN);
  SetLength(FIsHeader, FN);
  SetLength(FEntered, FN);
  SetLength(FLoopBody, FN);
  SetLength(FLatches, FN);
  SetLength(FConditionOnly, FN);
  SetLength(FConditionOrigins, FN);
  FFlat := FN > MaxBlocksForStructure;
  if FFlat then
    FFlatReason := 'the routine has too many blocks to structure'
  else
  begin
    PrepareConditions;
    MergeConditions;
    SetLength(LGraph, FN);
    SetLength(LReachable, FN);
    for I := 0 to FN - 1 do
    begin
      LReachable[I] := FCfg.Blocks[I].Reachable;
      if LReachable[I] then LGraph[I] := FCfg.Blocks[I].Succ;
    end;
    ComputeIpdom(LGraph, LReachable);
    if not FFlat then FindLoops(LGraph);
  end;
end;

procedure TStructurer.Spend(const ACount: Integer);
begin
  Inc(FStatements, ACount);
  if FStatements > MaxStatements then
    raise EPseudoBudget.Create('the routine needs more than ' + IntToStr(MaxStatements) + ' statements');
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// analysis

function TStructurer.IsFrameBlock(const ABlock: Integer): Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 0 to High(FCfg.Frames) do
    if (FCfg.Frames[I].BodyBlock = ABlock) or (FCfg.Frames[I].PopBlock = ABlock) or (FCfg.Frames[I].FinallyBlock = ABlock) or (FCfg.Frames[I].ContinueBlock = ABlock) or
      (FCfg.Frames[I].SetLast = FCfg.Blocks[ABlock].Last) then
      Exit;
  Result := False;
end;

function TStructurer.HasBlockStatements(const ABlock: Integer): Boolean;
begin
  Result := not FConditionOnly[ABlock] and (Length(FL.Blocks[ABlock].Stmts) > 0);
end;

procedure TStructurer.PrepareConditions;
var
  B, I, J, R, LBits, LCount: Integer;
  LHigh, LSafe: Boolean;
  S: TStmt;
  LCond, LValue: TExpr;
  LName: string;

  function Charge(const E: TExpr): Boolean;
  begin
    if E <> nil then
      if E.Cost > 0 then Inc(FConditionWork, E.Cost)
      else Inc(FConditionWork);
    Result := FConditionWork <= 250000;
  end;

  function Mentions(const E: TExpr; const N: string): Boolean;
  begin
    Result := not Charge(E) or ExprHasVar(E, N);
  end;

  function StmtMentions(const AStmt: TStmt; const N: string; const ADepth: Integer): Boolean;
  var K: Integer;
  begin
    if (ADepth > 64) or (AStmt.Kind = sAsm) or Mentions(AStmt.Target, N) or Mentions(AStmt.Value, N) or Mentions(AStmt.Limit, N) then Exit(True);
    for K := 0 to High(AStmt.Body) do if StmtMentions(AStmt.Body[K], N, ADepth + 1) then Exit(True);
    for K := 0 to High(AStmt.Other) do if StmtMentions(AStmt.Other[K], N, ADepth + 1) then Exit(True);
    Result := False;
  end;

  function AddressTaken(const E: TExpr; const N: string): Boolean;
  var K: Integer;
  begin
    Result := False;
    if E = nil then Exit;
    if not Charge(E) then Exit(True);
    if (E.Kind = xAddr) and ExprHasVar(E.A, N) then Exit(True);
    if AddressTaken(E.A, N) or AddressTaken(E.B, N) then Exit(True);
    for K := 0 to High(E.Args) do if AddressTaken(E.Args[K], N) then Exit(True);
  end;

  function PrivateValue(const N: string; const ABlock: Integer): Boolean;
  var K, M: Integer;
  begin
    Result := False;
    for K := 0 to FN - 1 do
      if FCfg.Blocks[K].Reachable then
      begin
        if K <> ABlock then
        begin
          if Mentions(FL.Blocks[K].Cond, N) or Mentions(FL.Blocks[K].ReturnValue, N) then Exit;
          for M := 0 to High(FL.Blocks[K].Stmts) do if StmtMentions(FL.Blocks[K].Stmts[M], N, 0) then Exit;
        end
        else
        begin
          if AddressTaken(FL.Blocks[K].Cond, N) then Exit;
          for M := 0 to High(FL.Blocks[K].Stmts) do
            if AddressTaken(FL.Blocks[K].Stmts[M].Target, N) or AddressTaken(FL.Blocks[K].Stmts[M].Value, N) then Exit;
        end;
      end;
    Result := FConditionWork <= 250000;
  end;

  function ReadCount(const E: TExpr; const N: string): Integer;
  var K: Integer;
  begin
    if E = nil then Exit(0);
    if (E.Kind = xVar) and (E.Name = N) then Exit(1);
    Result := ReadCount(E.A, N) + ReadCount(E.B, N);
    for K := 0 to High(E.Args) do Inc(Result, ReadCount(E.Args[K], N));
  end;

  function Harmless(const E: TExpr): Boolean;
  begin
    if E = nil then Exit(True);
    if E.Volatile or E.SideEffect then Exit(False);
    if E.Kind in [xConst, xVar] then Exit(True);
    if E.Kind = xUn then Exit(((E.Name = 'neg') or (E.Name = 'not')) and Harmless(E.A));
    if E.Kind <> xBin then Exit(False);
    Result := (E.Name <> 'div') and (E.Name <> 'mod') and (E.Name <> '/') and Harmless(E.A) and Harmless(E.B);
  end;

  function SafeUse(const E: TExpr; const N: string): Boolean;
  var K: Integer;
  begin
    if E = nil then Exit(True);
    if not ExprHasVar(E, N) then Exit(Harmless(E));
    if E.Kind = xAddr then Exit(False);
    if (E.Kind = xBin) and ((E.Name = 'and') or (E.Name = 'or')) and ExprHasVar(E.B, N) then Exit(False);
    Result := SafeUse(E.A, N) and SafeUse(E.B, N);
    if Result then for K := 0 to High(E.Args) do if not SafeUse(E.Args[K], N) then Exit(False);
  end;

begin
  for B := 0 to FN - 1 do
  begin
    if FConditionWork > 250000 then Break;
    if not FCfg.Blocks[B].Reachable or (FCfg.Blocks[B].Kind <> bkCond) or IsFrameBlock(B) then Continue;
    if (FL.Blocks[B].Cond = nil) or not HasBlockStatements(B) or (Length(FL.Blocks[B].Stmts) > 12) then Continue;
    LCond := FL.Blocks[B].Cond;
    if LCond.Cost > 256 then Continue;
    LSafe := True;
    for I := High(FL.Blocks[B].Stmts) downto 0 do
    begin
      S := FL.Blocks[B].Stmts[I];
      if (S.Kind <> sAssign) or (S.Target = nil) or (S.Target.Kind <> xVar) or (S.Value = nil) or (S.Value.Cost > 256) then begin LSafe := False; Break; end;
      LName := S.Target.Name;
      if FA.IsString(LName) or FA.IsInterface(LName) then begin LSafe := False; Break; end;
      if RegFromName(LName, R, LBits, LHigh) then
      begin
        if (R in [RegEsp, RegEbp]) or ((FCfg.Blocks[B].LiveOut and (Cardinal(1) shl R)) <> 0) then begin LSafe := False; Break; end;
      end
      else if not (((Length(LName) > 1) and (LName[1] = 't') and CharInSet(LName[2], ['0'..'9'])) or
        (Copy(LName, 1, 4) = 'var_') or (Copy(LName, 1, 4) = 'loc_')) then begin LSafe := False; Break; end;
      if not PrivateValue(LName, B) then begin LSafe := False; Break; end;
      LCount := ReadCount(LCond, LName);
      if not Harmless(S.Value) and ((LCount <> 1) or not SafeUse(LCond, LName)) then begin LSafe := False; Break; end;
      LValue := S.Value;
      LBits := S.Target.Bits;
      if LBits = 0 then LBits := FL.StorageBits(LName);
      if LBits = 8 then LValue := FA.Cast('Byte', LValue)
      else if LBits = 16 then LValue := FA.Cast('Word', LValue)
      else if LBits = 32 then LValue := FA.Cast('Cardinal', LValue);
      LCond := ReplaceExpr(FA, LCond, S.Target, LValue);
      if (LCond = nil) or (LCond.Cost > 256) then begin LSafe := False; Break; end;
    end;
    if not LSafe then Continue;
    FConditionOnly[B] := True;
    FL.SetBlockCond(B, LCond);
    FConditionOrigins[B] := FA.Stmt(sComment, FCfg.Blocks[B].Start);
    for J := 0 to High(FL.Blocks[B].Stmts) do MergeOrigins(FConditionOrigins[B], FL.Blocks[B].Stmts[J]);
  end;
end;

// The short circuit: a block B ends in "jump to X if c1" and one of its two ways leads to a block B2 that does nothing but test again (no statements, no other way in),
// and whose own ways are the other way of B and one more, R.
//   B2 is the fall through of B:  "jump to X if c1, else test c2 (to X or to R)"   ==  jump to X if (c1 or c2 goes to X), else R
//   B2 is the jump target of B:   "jump to B2 if c1, B2 goes to R or back to the fall through Y"   ==  jump to R if (c1 and c2 goes to R), else Y
// c2 is only looked at when c1 allowed it, which is what "or" and "and" do in the source. Nothing else changes: B2 is no longer a block of the routine.
procedure TStructurer.MergeConditions;
var
  B, B2, LSide, LOther, LRest, X, I, J, LPasses: Integer;
  LChanged: Boolean;
  LBlock, LNext: TBlock;
  LCond1, LCond2, LGoes: TExpr;
  LSucc: TArray<Integer>;
begin
  LPasses := 0;
  repeat
    LChanged := False;
    Inc(LPasses);
    for B := 0 to FN - 1 do
    begin
      LBlock := FCfg.Blocks[B];
      // B stays a block of the routine (it may be the start of a try body): only the block that is joined into it must not be one that an exception frame names
      if (not LBlock.Reachable) or (LBlock.Kind <> bkCond) or (Length(LBlock.Succ) <> 2) or (FL.Blocks[B].Cond = nil) then
        Continue;
      for LSide := 1 downto 0 do
      begin
        B2 := LBlock.Succ[LSide];
        LOther := LBlock.Succ[1 - LSide];
        if (B2 = B) or (B2 = LOther) then
          Continue;
        LNext := FCfg.Blocks[B2];
        if (not LNext.Reachable) or (LNext.Kind <> bkCond) or (Length(LNext.Succ) <> 2) or (Length(LNext.Pred) <> 1) or (LNext.Pred[0] <> B) or
          HasBlockStatements(B2) or (FL.Blocks[B2].Cond = nil) or IsFrameBlock(B2) then
          Continue;
        // B2 must lead to the other way of B (and to one more block R, which is not B)
        if LNext.Succ[0] = LOther then
          LRest := LNext.Succ[1]
        else if LNext.Succ[1] = LOther then
          LRest := LNext.Succ[0]
        else
          Continue;
        if (LRest = B) or (LRest = B2) or (LRest = LOther) then
          Continue;
        LCond1 := FL.Blocks[B].Cond;
        LCond2 := FL.Blocks[B2].Cond;
        if LSide = 1 then
        begin
          // B2 is the fall through; X = the jump target of B
          X := LOther;
          // does B2 go to X when its condition holds?
          if LNext.Succ[0] = X then
            LGoes := LCond2
          else
            LGoes := NegateCondition(FA, LCond2);
          FL.SetBlockCond(B, FA.Bin('or', LCond1, LGoes));
          SetLength(LSucc, 2);
          LSucc[0] := X;
          LSucc[1] := LRest;
        end
        else
        begin
          // B2 is the jump target; Y = the fall through of B; R is where B2 goes when it does not return to Y
          if LNext.Succ[0] = LRest then
            LGoes := LCond2
          else
            LGoes := NegateCondition(FA, LCond2);
          FL.SetBlockCond(B, FA.Bin('and', LCond1, LGoes));
          SetLength(LSucc, 2);
          LSucc[0] := LRest;
          LSucc[1] := LOther;
        end;
        // the flow graph: B goes to LSucc, B2 is gone, and the blocks that B2 led to have B as a way in instead
        for I := 0 to High(LNext.Succ) do
        begin
          X := LNext.Succ[I];
          for J := High(FCfg.Blocks[X].Pred) downto 0 do
            if FCfg.Blocks[X].Pred[J] = B2 then
            begin
              FCfg.Blocks[X].Pred[J] := FCfg.Blocks[X].Pred[High(FCfg.Blocks[X].Pred)];
              SetLength(FCfg.Blocks[X].Pred, Length(FCfg.Blocks[X].Pred) - 1);
            end;
        end;
        // the old targets of B lose B as a way in; the new ones gain it
        for I := 0 to 1 do
        begin
          X := LBlock.Succ[I];
          for J := High(FCfg.Blocks[X].Pred) downto 0 do
            if FCfg.Blocks[X].Pred[J] = B then
            begin
              FCfg.Blocks[X].Pred[J] := FCfg.Blocks[X].Pred[High(FCfg.Blocks[X].Pred)];
              SetLength(FCfg.Blocks[X].Pred, Length(FCfg.Blocks[X].Pred) - 1);
            end;
        end;
        LBlock.Succ := LSucc;
        for I := 0 to 1 do
        begin
          X := LSucc[I];
          SetLength(FCfg.Blocks[X].Pred, Length(FCfg.Blocks[X].Pred) + 1);
          FCfg.Blocks[X].Pred[High(FCfg.Blocks[X].Pred)] := B;
        end;
        if FConditionOrigins[B] = nil then FConditionOrigins[B] := FA.Stmt(sComment, LBlock.Start);
        if FConditionOrigins[B2] <> nil then MergeOrigins(FConditionOrigins[B], FConditionOrigins[B2])
        else MergeOrigins(FConditionOrigins[B], FA.Stmt(sComment, LNext.Start));
        LNext.Reachable := False;
        LNext.Pred := nil;
        LNext.Succ := nil;
        LBlock.Last := LNext.Last;
        LChanged := True;
        Break;
      end;
    end;
  until (not LChanged) or (LPasses >= 50);
end;

procedure TStructurer.ComputeIpdom(const AGraph: TControlGraph; const AReachable: TArray<Boolean>);
var
  LTree: TDominanceTree;
  I: Integer;
begin
  if not ComputePostDominance(AGraph, AReachable, LTree) then
  begin
    FFlat := True;
    FFlatReason := 'the post-dominance analysis budget was exhausted';
    Exit;
  end;
  for I := 0 to FN - 1 do
    if LTree.Parent[I] = FN then FIpdom[I] := -1
    else FIpdom[I] := LTree.Parent[I];
end;

// The loops: an edge u -> v is a back edge when v dominates u. A retreating edge whose target does not dominate its source means a loop with more than one entry (an
// irreducible graph): then no structure is invented and the routine is written block by block.
procedure TStructurer.FindLoops(const AGraph: TControlGraph);
var
  LTree: TDominanceTree;
  I, J, K, LHeader: Integer;
  LStack: TArray<Integer>;
  LBlock: TBlock;
begin
  if FN = 0 then Exit;
  if not ComputeDominance(AGraph, 0, LTree) then
  begin
    FFlat := True;
    FFlatReason := 'the dominance analysis budget was exhausted';
    Exit;
  end;
  FDominance := LTree;
  for I := 0 to FN - 1 do
  begin
    LBlock := FCfg.Blocks[I];
    if not LBlock.Reachable then Continue;
    for J := 0 to High(LBlock.Succ) do
      if FCfg.Blocks[LBlock.Succ[J]].Reachable then
      begin
        LHeader := LBlock.Succ[J];
        if LTree.Dominates(LHeader, I) then
        begin
          FIsHeader[LHeader] := True;
          SetLength(FLatches[LHeader], Length(FLatches[LHeader]) + 1);
          FLatches[LHeader][High(FLatches[LHeader])] := I;
        end
        else if LTree.Rank[LHeader] <= LTree.Rank[I] then
        begin
          FFlat := True;
          FFlatReason := 'the flow graph is irreducible (a loop with more than one entry): written block by block';
        end;
      end;
  end;
  if FFlat then
    Exit;
  for I := 0 to FN - 1 do
    if FIsHeader[I] then
    begin
      SetLength(FLoopBody[I], FN);
      FLoopBody[I][I] := True;
      SetLength(LStack, 0);
      for J := 0 to High(FLatches[I]) do
        if not FLoopBody[I][FLatches[I][J]] then
        begin
          FLoopBody[I][FLatches[I][J]] := True;
          SetLength(LStack, Length(LStack) + 1);
          LStack[High(LStack)] := FLatches[I][J];
        end;
      while Length(LStack) > 0 do
      begin
        K := LStack[High(LStack)];
        SetLength(LStack, Length(LStack) - 1);
        for J := 0 to High(FCfg.Blocks[K].Pred) do
          if FCfg.Blocks[FCfg.Blocks[K].Pred[J]].Reachable and not FLoopBody[I][FCfg.Blocks[K].Pred[J]] then
          begin
            FLoopBody[I][FCfg.Blocks[K].Pred[J]] := True;
            SetLength(LStack, Length(LStack) + 1);
            LStack[High(LStack)] := FCfg.Blocks[K].Pred[J];
          end;
      end;
    end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// building

procedure TStructurer.ExpandLoop(const AHeader, AExit: Integer);
var
  LSeen: TArray<Boolean>;
  LStack: TArray<Integer>;
  B, I, N, LCount: Integer;
begin
  SetLength(LSeen, FN);
  SetLength(LStack, FN);
  LStack[0] := AHeader;
  LSeen[AHeader] := True;
  LCount := 1;
  while LCount > 0 do
  begin
    Dec(LCount);
    B := LStack[LCount];
    FLoopBody[AHeader][B] := True;
    for I := 0 to High(FCfg.Blocks[B].Succ) do
    begin
      N := FCfg.Blocks[B].Succ[I];
      if (N = AExit) or LSeen[N] or not FDominance.Dominates(AHeader, N) then Continue;
      LSeen[N] := True;
      LStack[LCount] := N;
      Inc(LCount);
    end;
  end;
end;

function TStructurer.MakeGoto(const ATarget: Integer): TStmt;
begin
  if FLabel[ATarget] = nil then
  begin
    // the block is not emitted yet: its label is made when it is
    FLabel[ATarget] := FA.Stmt(sLabel, FCfg.Blocks[ATarget].Start);
    Inc(FLabelCount);
    FLabel[ATarget].LabelNo := ATarget;
  end;
  FLabel[ATarget].Used := True;
  Result := FA.Stmt(sGoto, FCfg.Blocks[ATarget].Start);
  Result.LabelNo := ATarget;
end;

function TStructurer.MakeCase(const ABlock: Integer; const AStructured: Boolean; const AStop: Integer): TStmt;
var
  LBlock: TBlock;
  I, J, LMerge, LStop: Integer;
  LDone: array of Boolean;
  LArm: TStmt;
  LText: string;
begin
  LMerge := FIpdom[ABlock];
  LBlock := FCfg.Blocks[ABlock];
  Result := FA.Stmt(sCase, FCfg.Insns[LBlock.Last].Address);
  Result.Text := 'jump-table';
  Result.Value := FL.Blocks[ABlock].Cond;
  SetLength(LDone, Length(LBlock.CaseTargets));
  for I := 0 to High(LBlock.CaseTargets) do
  begin
    if LDone[I] or (LBlock.CaseTargets[I] < 0) then
      Continue;
    LText := IntToStr(I);
    for J := I + 1 to High(LBlock.CaseTargets) do
      if LBlock.CaseTargets[J] = LBlock.CaseTargets[I] then
      begin
        LDone[J] := True;
        LText := LText + ', ' + IntToStr(J);
      end;
    if AStructured and (LBlock.CaseTargets[I] = LMerge) then
    begin
      // the arm does nothing: the flow goes on behind the case
      LArm := FA.Stmt(sCase, FCfg.Blocks[LBlock.CaseTargets[I]].Start);
      LArm.Text := LText;
    end
    else if AStructured and (Length(FCfg.Blocks[LBlock.CaseTargets[I]].Pred) = 1) and not FEmitted[LBlock.CaseTargets[I]] and not FIsHeader[LBlock.CaseTargets[I]] then
    begin
      LStop := IfThenInt(LMerge >= 0, LMerge, AStop);
      LArm := FA.Stmt(sCase, FCfg.Blocks[LBlock.CaseTargets[I]].Start);
      LArm.Text := LText;
      LArm.Body := EmitFrom(LBlock.CaseTargets[I], LStop);
    end
    else
    begin
      LArm := MakeGoto(LBlock.CaseTargets[I]);
      LArm.Text := LText;
    end;
    AddStmt(Result.Body, LArm);
  end;
end;

function TStructurer.LoopTop: Integer;
begin
  Result := Length(FLoopHeader) - 1;
end;

// True: continue with the block ANext. False: the region ends here (the statement for it, if one is needed, is appended).
function TStructurer.LoopTransfer(const ATarget: Integer): TStmt;
var
  LTop: Integer;
begin
  Result := nil;
  LTop := LoopTop;
  if (LTop < 0) or (ATarget < 0) or (ATarget >= FN) then Exit;
  if ATarget = FLoopExit[LTop] then
    Exit(FA.Stmt(sBreak, FCfg.Blocks[ATarget].Start));
  if ATarget = FLoopHeader[LTop] then
  begin
    if FLoopRepeat[LTop] < 0 then Result := FA.Stmt(sContinue, FCfg.Blocks[ATarget].Start)
    else Result := MakeGoto(ATarget);
    Exit;
  end;
  if (ATarget = FLoopRepeat[LTop]) and not HasBlockStatements(ATarget) then
    Exit(FA.Stmt(sContinue, FCfg.Blocks[ATarget].Start));
  if not FLoopBody[FLoopHeader[LTop]][ATarget] then Result := MakeGoto(ATarget);
end;

function TStructurer.ArriveAt(const ANext, AStop: Integer; var AOut: TStmts): Boolean;
var
  LTop: Integer;
  LTransfer: TStmt;
begin
  Result := False;
  if (ANext < 0) or (ANext = AStop) then Exit;
  LTop := LoopTop;
  if (LTop >= 0) and (ANext <> FLoopRepeat[LTop]) then
  begin
    LTransfer := LoopTransfer(ANext);
    if LTransfer <> nil then
    begin
      AddStmt(AOut, LTransfer);
      Exit;
    end;
  end;
  if FEmitted[ANext] then
  begin
    AddStmt(AOut, MakeGoto(ANext));
    Exit;
  end;
  Result := True;
end;

function TStructurer.CondExpr(const ABlock: Integer): TExpr;
begin
  Result := FL.Blocks[ABlock].Cond;
  if Result = nil then
    Result := FA.Text_('{' + FL.Blocks[ABlock].CondNote + '}');
end;

procedure TStructurer.AppendBlock(const ABlock: Integer; var AOut: TStmts);
var
  I: Integer;
begin
  FEmitted[ABlock] := True;
  Spend(Length(FL.Blocks[ABlock].Stmts) + 1);
  if FLabel[ABlock] = nil then
  begin
    FLabel[ABlock] := FA.Stmt(sLabel, FCfg.Blocks[ABlock].Start);
    FLabel[ABlock].LabelNo := ABlock;
  end;
  AddStmt(AOut, FLabel[ABlock]);
  if HasBlockStatements(ABlock) then
    for I := 0 to High(FL.Blocks[ABlock].Stmts) do AddStmt(AOut, FL.Blocks[ABlock].Stmts[I]);
end;

// the frame whose frame set is the last instruction of the block (-1: none)
function TStructurer.FrameAtEnd(const ABlock: Integer): Integer;
var
  I: Integer;
begin
  for I := 0 to High(FCfg.Frames) do
    if FCfg.Frames[I].SetLast = FCfg.Blocks[ABlock].Last then
      Exit(I);
  Result := -1;
end;

function TStructurer.EmitLoop(const AHeader, AStop: Integer; var AOut: TStmts): Integer;
var
  LHeaderBlock: TBlock;
  LLatch, LInside, LTop, LExit: Integer;
  LRepeat, LWhile: Boolean;
  LCond: TExpr;
  LLoop, LIf: TStmt;
  LBody: TStmts;
  LLatchBlock: TBlock;
  LBackIsFirst: Boolean;
begin
  LBackIsFirst := False;
  LInside := -1;
  LBody := nil;
  FEntered[AHeader] := True;
  LHeaderBlock := FCfg.Blocks[AHeader];
  Result := -1;
  LRepeat := False;
  LWhile := False;
  LLatch := -1;
  LExit := -1;
  // a repeat loop: one latch, which jumps back under a condition and otherwise leaves
  if Length(FLatches[AHeader]) = 1 then
  begin
    LLatch := FLatches[AHeader][0];
    LLatchBlock := FCfg.Blocks[LLatch];
    if (LLatchBlock.Kind = bkCond) and (Length(LLatchBlock.Succ) = 2) then
    begin
      if (LLatchBlock.Succ[0] = AHeader) and not FLoopBody[AHeader][LLatchBlock.Succ[1]] then
      begin
        LRepeat := True;
        LBackIsFirst := True;
        LExit := LLatchBlock.Succ[1];
      end
      else if (LLatchBlock.Succ[1] = AHeader) and not FLoopBody[AHeader][LLatchBlock.Succ[0]] then
      begin
        LRepeat := True;
        LBackIsFirst := False;
        LExit := LLatchBlock.Succ[0];
      end;
    end;
  end;
  if not LRepeat then
  begin
    // a while loop: the header decides
    if (LHeaderBlock.Kind = bkCond) and (Length(LHeaderBlock.Succ) = 2) then
    begin
      if FLoopBody[AHeader][LHeaderBlock.Succ[1]] and not FLoopBody[AHeader][LHeaderBlock.Succ[0]] then
      begin
        LWhile := True;
        LExit := LHeaderBlock.Succ[0];
        LInside := LHeaderBlock.Succ[1];
      end
      else if FLoopBody[AHeader][LHeaderBlock.Succ[0]] and not FLoopBody[AHeader][LHeaderBlock.Succ[1]] then
      begin
        LWhile := True;
        LExit := LHeaderBlock.Succ[1];
        LInside := LHeaderBlock.Succ[0];
      end;
    end;
  end;
  if (not LRepeat) and (not LWhile) then
  begin
    // some other shape: while True with the exits as break; the exit is the merge of the header
    LExit := FIpdom[AHeader];
    if (LExit >= 0) and FLoopBody[AHeader][LExit] then
      LExit := -1;
  end;
  ExpandLoop(AHeader, LExit);
  // the loop
  SetLength(FLoopHeader, Length(FLoopHeader) + 1);
  SetLength(FLoopExit, Length(FLoopExit) + 1);
  SetLength(FLoopRepeat, Length(FLoopRepeat) + 1);
  LTop := LoopTop;
  FLoopHeader[LTop] := AHeader;
  FLoopExit[LTop] := LExit;
  FLoopRepeat[LTop] := IfThenInt(LRepeat, LLatch, -1);
  if LRepeat then
  begin
    LLoop := FA.Stmt(sRepeat, LHeaderBlock.Start);
    // the body: everything from the header to the latch (the latch's statements are part of it, its condition is the "until")
    LLoop.Body := EmitFrom(AHeader, -2);
    LCond := CondExpr(LLatch);
    // the loop repeats while the condition of the jump holds when the jump goes back; "until" is the opposite
    if LBackIsFirst then
      LLoop.Value := NegateCondition(FA, LCond)
    else
      LLoop.Value := LCond;
    MergeOrigins(LLoop, FConditionOrigins[LLatch]);
    AddStmt(AOut, LLoop);
  end
  else if LWhile then
  begin
    LCond := CondExpr(AHeader);
    // the condition of the header jumps out when it holds if the exit is the first successor
    if LExit = LHeaderBlock.Succ[0] then
      LCond := NegateCondition(FA, LCond);
    if not HasBlockStatements(AHeader) then
    begin
      LLoop := FA.Stmt(sWhile, LHeaderBlock.Start);
      LLoop.Value := LCond;
      MergeOrigins(LLoop, FConditionOrigins[AHeader]);
      FEmitted[AHeader] := True;
      if FLabel[AHeader] = nil then
      begin
        FLabel[AHeader] := FA.Stmt(sLabel, LHeaderBlock.Start);
        FLabel[AHeader].LabelNo := AHeader;
      end;
      LLoop.Body := EmitFrom(LInside, AHeader);
      AddStmt(AOut, FLabel[AHeader]);
      AddStmt(AOut, LLoop);
    end
    else
    begin
      // statements before the test: while True do begin <statements>; if exit then Break; <body> end
      LLoop := FA.Stmt(sWhile, LHeaderBlock.Start);
      LLoop.Value := FA.Text_('True');
      AppendBlock(AHeader, LBody);
      LIf := FA.Stmt(sIf, LHeaderBlock.Start);
      LIf.Value := NegateCondition(FA, LCond);
      MergeOrigins(LIf, FConditionOrigins[AHeader]);
      AddStmt(LIf.Body, FA.Stmt(sBreak));
      AddStmt(LBody, LIf);
      AppendAll(LBody, EmitFrom(LInside, AHeader));
      LLoop.Body := LBody;
      AddStmt(AOut, LLoop);
    end;
  end
  else
  begin
    LLoop := FA.Stmt(sWhile, LHeaderBlock.Start);
    LLoop.Value := FA.Text_('True');
    LLoop.Body := EmitFrom(AHeader, -2);
    AddStmt(AOut, LLoop);
  end;
  SetLength(FLoopHeader, Length(FLoopHeader) - 1);
  SetLength(FLoopExit, Length(FLoopExit) - 1);
  SetLength(FLoopRepeat, Length(FLoopRepeat) - 1);
  Result := LExit;
end;

function TStructurer.EmitFrom(const AStart, AStop: Integer): TStmts;
var
  B, LNext, LFrame, LOuterFrame, LMerge, LThen, LElse: Integer;
  LBlock: TBlock;
  LIf: TStmt;
  LTry: TStmt;
  LCond: TExpr;
  LThenStmts, LElseStmts: TStmts;
  LLast: TAsmInsn;
  LExitStmt: TStmt;
  LTopHeader: Integer;
  LThenTransfer, LElseTransfer: TStmt;
begin
  Result := nil;
  if FFlat then
    Exit;
  Inc(FDepth);
  if FDepth > 150 then
  begin
    AddStmt(Result, FA.Stmt(sComment));
    Result[High(Result)].Text := 'the nesting is too deep to show';
    Dec(FDepth);
    Exit;
  end;
  B := AStart;
  while (B >= 0) and (B < FN) and (B <> AStop) do
  begin
    Inc(FSteps);
    if FSteps > FN * MaxStepsPerBlock + 1000 then
      raise EPseudoBudget.Create('the structuring needs more steps than the budget allows');
    if not FCfg.Blocks[B].Reachable then
      Break;
    if (FActiveFrame >= 0) and ((FCfg.Blocks[B].First <= FCfg.Frames[FActiveFrame].SetLast) or
      (FCfg.Blocks[B].First >= FCfg.Frames[FActiveFrame].PopFirst)) then
    begin
      AddStmt(Result, MakeGoto(B));
      Break;
    end;
    if (LoopTop >= 0) and not FLoopBody[FLoopHeader[LoopTop]][B] then
    begin
      LThenTransfer := LoopTransfer(B);
      if LThenTransfer <> nil then AddStmt(Result, LThenTransfer);
      Break;
    end;
    if FEmitted[B] and not (FIsHeader[B] and not FEntered[B]) then
    begin
      AddStmt(Result, MakeGoto(B));
      Break;
    end;
    // the loop that starts here
    if FIsHeader[B] and not FEntered[B] then
    begin
      LNext := EmitLoop(B, AStop, Result);
      if ArriveAt(LNext, AStop, Result) then
      begin
        B := LNext;
        Continue;
      end;
      Break;
    end;
    LBlock := FCfg.Blocks[B];
    LTopHeader := LoopTop;
    // the last block of a repeat loop: its statements are the end of the body and its condition is the "until"
    if (LTopHeader >= 0) and (Length(FLatches[FLoopHeader[LTopHeader]]) = 1) and (FLatches[FLoopHeader[LTopHeader]][0] = B) and (LBlock.Kind = bkCond) and
      ((LBlock.Succ[0] = FLoopHeader[LTopHeader]) or (LBlock.Succ[1] = FLoopHeader[LTopHeader])) and
      (not FLoopBody[FLoopHeader[LTopHeader]][LBlock.Succ[0]] or not FLoopBody[FLoopHeader[LTopHeader]][LBlock.Succ[1]]) and (AStop = -2) then
    begin
      AppendBlock(B, Result);
      Break;
    end;
    AppendBlock(B, Result);
    LFrame := FrameAtEnd(B);
    if (LFrame >= 0) and ((FCfg.Frames[LFrame].PushIndex >= 0) or FCfg.Frames[LFrame].IsExcept) and (FCfg.Frames[LFrame].PopBlock >= 0) and (FCfg.Frames[LFrame].BodyBlock >= 0) and
      (FCfg.Frames[LFrame].FinallyBlock >= 0) and (FCfg.Frames[LFrame].ContinueBlock >= 0) then
    begin
      LTry := FA.Stmt(sTry, LBlock.Start);
      if FCfg.Frames[LFrame].IsExcept then LTry.TryKind := 'except'
      else LTry.TryKind := 'finally';
      LOuterFrame := FActiveFrame;
      FActiveFrame := LFrame;
      try
        LTry.Body := EmitFrom(FCfg.Frames[LFrame].BodyBlock, FCfg.Frames[LFrame].PopBlock);
      finally
        FActiveFrame := LOuterFrame;
      end;
      // what the block that pops the frame does belongs to the end of the body
      if not FEmitted[FCfg.Frames[LFrame].PopBlock] then AppendBlock(FCfg.Frames[LFrame].PopBlock, LTry.Body);
      LTry.Other := EmitFrom(FCfg.Frames[LFrame].FinallyBlock, FCfg.Frames[LFrame].ContinueBlock);
      AddStmt(Result, LTry);
      LNext := FCfg.Frames[LFrame].ContinueBlock;
      if ArriveAt(LNext, AStop, Result) then
      begin
        B := LNext;
        Continue;
      end;
      Break;
    end;
    case LBlock.Kind of
      bkRet, bkEnd:
        begin
          LLast := FCfg.Insns[LBlock.Last];
          if LBlock.ExitTarget <> 0 then
          begin
            AddStmt(Result, FA.Stmt(sComment));
            Result[High(Result)].Text := 'continues at 0x' + IntToHex(LBlock.ExitTarget, 1) + ' (a jump out of the routine)';
          end;
          LExitStmt := FA.Stmt(sExit, LLast.Address);
          if FL.Blocks[B].ReturnValue <> nil then
            LExitStmt.Value := FL.Blocks[B].ReturnValue;
          AddStmt(Result, LExitStmt);
          Break;
        end;
      bkIndirect:
        begin
          if (Length(LBlock.CaseTargets) > 0) and (FL.Blocks[B].Cond <> nil) then
          begin
            AddStmt(Result, MakeCase(B, True, AStop));
            LNext := FIpdom[B];
            if (LNext >= 0) and ArriveAt(LNext, AStop, Result) then
            begin
              B := LNext;
              Continue;
            end;
          end
          else
          begin
            AddStmt(Result, FA.Stmt(sAsm));
            Result[High(Result)].Text := 'asm: ' + IntToHex(FCfg.Insns[LBlock.Last].Address, 8) + '  ' + FCfg.Insns[LBlock.Last].Text +
              '   (an indirect jump, for example a case table: not followed)';
          end;
          Break;
        end;
      bkFall, bkJump:
        begin
          if Length(LBlock.Succ) = 0 then
            Break;
          LNext := LBlock.Succ[0];
          if ArriveAt(LNext, AStop, Result) then
          begin
            B := LNext;
            Continue;
          end;
          Break;
        end;
      bkCond:
        begin
          LCond := CondExpr(B);
          LThen := LBlock.Succ[1];
          LElse := LBlock.Succ[0];
          LThenTransfer := LoopTransfer(LThen);
          LElseTransfer := LoopTransfer(LElse);
          if (LThenTransfer <> nil) or (LElseTransfer <> nil) then
          begin
            LIf := FA.Stmt(sIf, LBlock.Start);
            MergeOrigins(LIf, FConditionOrigins[B]);
            if LElseTransfer <> nil then
            begin
              LIf.Value := LCond;
              AddStmt(LIf.Body, LElseTransfer);
              if LThenTransfer <> nil then AddStmt(LIf.Other, LThenTransfer);
              LNext := LThen;
            end
            else
            begin
              LIf.Value := NegateCondition(FA, LCond);
              AddStmt(LIf.Body, LThenTransfer);
              LNext := LElse;
            end;
            AddStmt(Result, LIf);
            if (LThenTransfer <> nil) and (LElseTransfer <> nil) then Break;
            if ArriveAt(LNext, AStop, Result) then
            begin
              B := LNext;
              Continue;
            end;
            Break;
          end;
          LMerge := FIpdom[B];
          if (AStop >= 0) and ((LThen = AStop) or (LElse = AStop)) then LMerge := AStop;
          // the merge must be a block of this region: not before the start of it
          LIf := FA.Stmt(sIf, LBlock.Start);
          MergeOrigins(LIf, FConditionOrigins[B]);
          // then = the fall through, with the condition of the jump negated
          if (LElse = LMerge) or (LElse = AStop) then
          begin
            LIf.Value := NegateCondition(FA, LCond);
            LIf.Body := EmitFrom(LThen, IfThenInt(LMerge >= 0, LMerge, AStop));
            AddStmt(Result, LIf);
          end
          else if (LThen = LMerge) or (LThen = AStop) then
          begin
            LIf.Value := LCond;
            LIf.Body := EmitFrom(LElse, IfThenInt(LMerge >= 0, LMerge, AStop));
            AddStmt(Result, LIf);
          end
          else
          begin
            LIf.Value := NegateCondition(FA, LCond);
            LIf.Body := EmitFrom(LThen, IfThenInt(LMerge >= 0, LMerge, AStop));
            LIf.Other := EmitFrom(LElse, IfThenInt(LMerge >= 0, LMerge, AStop));
            AddStmt(Result, LIf);
          end;
          LNext := LMerge;
          if (LNext >= 0) and ArriveAt(LNext, AStop, Result) then
          begin
            B := LNext;
            Continue;
          end;
          Break;
        end;
    end;
    Break;
  end;
  Dec(FDepth);
end;

// The labels that no goto names are only the bookkeeping of the blocks and are removed; the same comment twice in a row is written once.
procedure TStructurer.DropUnusedLabels(var AStmts: TStmts);
var
  I: Integer;
  LKeep: TStmts;
begin
  SetLength(LKeep, 0);
  for I := 0 to High(AStmts) do
  begin
    if (AStmts[I].Kind = sLabel) and not AStmts[I].Used then
      Continue;
    if (AStmts[I].Kind = sComment) and (Length(LKeep) > 0) and (LKeep[High(LKeep)].Kind = sComment) and (LKeep[High(LKeep)].Text = AStmts[I].Text) then
      Continue;
    DropUnusedLabels(AStmts[I].Body);
    DropUnusedLabels(AStmts[I].Other);
    SetLength(LKeep, Length(LKeep) + 1);
    LKeep[High(LKeep)] := AStmts[I];
  end;
  AStmts := LKeep;
end;

procedure TStructurer.ReconstructCases(var AStmts: TStmts);
var
  LWork: Integer;

  function ParseLabels(const AText: string; out AValues: TArray<Int64>): Boolean;
  var P, Q, N: Integer; V: Int64; Part: string;
  begin
    Result := False;
    AValues := nil;
    if (AText = '') or (Length(AText) > 8192) then Exit;
    P := 1;
    while P <= Length(AText) do
    begin
      Q := P;
      while (Q <= Length(AText)) and (AText[Q] <> ',') do Inc(Q);
      Part := Trim(Copy(AText, P, Q - P));
      if not TryStrToInt64(Part, V) or (Length(AValues) >= 256) then Exit;
      N := Length(AValues);
      SetLength(AValues, N + 1);
      AValues[N] := V;
      P := Q + 1;
    end;
    Result := Length(AValues) > 0;
  end;

  function LabelText(const AValues: TArray<Int64>): string;
  var P, Q: Integer;
  begin
    Result := '';
    P := 0;
    while P < Length(AValues) do
    begin
      Q := P;
      while (Q < High(AValues)) and (AValues[Q] <> High(Int64)) and (AValues[Q + 1] = AValues[Q] + 1) do Inc(Q);
      if Result <> '' then Result := Result + ', ';
      Result := Result + IntToStr(AValues[P]);
      if Q > P + 1 then Result := Result + '..' + IntToStr(AValues[Q])
      else if Q > P then Result := Result + ', ' + IntToStr(AValues[Q]);
      P := Q + 1;
    end;
  end;

  function TableCount(const C: TStmt): Integer;
  var Seen: array[0..255] of Boolean; V: TArray<Int64>; I, J, N: Integer;
  begin
    Result := 0;
    FillChar(Seen, SizeOf(Seen), 0);
    N := 0;
    for I := 0 to High(C.Body) do
    begin
      if not ParseLabels(C.Body[I].Text, V) then Exit(0);
      for J := 0 to High(V) do
      begin
        if (V[J] < 0) or (V[J] > 255) or Seen[Integer(V[J])] then Exit(0);
        Seen[Integer(V[J])] := True;
        Inc(N);
      end;
    end;
    for I := 0 to N - 1 do if not Seen[I] then Exit(0);
    Result := N;
  end;

  function RangeGuard(const E, ASelector: TExpr; const ACount: Integer; out AInside: Boolean): Boolean;
  begin
    Result := False;
    AInside := False;
    if (E = nil) or (ASelector = nil) or (ACount <= 0) or (ASelector.Cost > 256) or (E.Kind <> xBin) or not E.Unsigned or not IsConst(E.B) or
      not SameExpr(E.A, ASelector) or ASelector.Volatile or ASelector.SideEffect then Exit;
    if ((E.Name = '<=') and (E.B.Value = ACount - 1)) or ((E.Name = '<') and (E.B.Value = ACount)) then AInside := True
    else if not (((E.Name = '>') and (E.B.Value = ACount - 1)) or ((E.Name = '>=') and (E.B.Value = ACount))) then Exit;
    Result := True;
  end;

  function HasName(const E: TExpr; const N: string): Boolean;
  begin
    if E <> nil then Inc(LWork, E.Cost + 1);
    Result := (LWork > 250000) or ExprHasVar(E, N);
  end;

  function UsedElsewhere(const AList: TStmts; const N: string; const AAssignment, ACase: TStmt; const ADepth: Integer): Boolean;
  var K: Integer; S: TStmt;
  begin
    Result := True;
    if ADepth > 64 then Exit;
    for K := 0 to High(AList) do
    begin
      S := AList[K];
      if S = AAssignment then Continue;
      if (S.Kind = sAsm) or HasName(S.Target, N) or HasName(S.Limit, N) or ((S <> ACase) and HasName(S.Value, N)) or
        UsedElsewhere(S.Body, N, AAssignment, ACase, ADepth + 1) or UsedElsewhere(S.Other, N, AAssignment, ACase, ADepth + 1) then Exit;
    end;
    Result := False;
  end;

  procedure FormatLabels(const C: TStmt; const ABits: Integer);
  var I, J: Integer; Bias: Int64; Base: TExpr; Values: TArray<Int64>; Texts: TArray<string>; Shifted: Boolean;
  begin
    Bias := 0;
    Base := C.Value;
    Shifted := False;
    if (Base <> nil) and (Base.Kind = xBin) and (Base.Name = '+') and IsConst(Base.B) and (ABits in [32, 64]) then
    begin
      Bias := Base.B.Value;
      Base := Base.A;
      Shifted := True;
    end;
    SetLength(Texts, Length(C.Body));
    for I := 0 to High(C.Body) do
    begin
      if not ParseLabels(C.Body[I].Text, Values) then Exit;
      for J := 0 to High(Values) do
      begin
        if ((Bias < 0) and (Values[J] > High(Int64) + Bias)) or ((Bias > 0) and (Values[J] < Low(Int64) + Bias)) then Exit;
        Values[J] := Values[J] - Bias;
        if Shifted and (ABits = 32) and ((Values[J] < Low(Integer)) or (Values[J] > High(Integer))) then Exit;
      end;
      Texts[I] := LabelText(Values);
    end;
    for I := 0 to High(C.Body) do C.Body[I].Text := Texts[I];
    if Shifted then
    begin
      C.Value := Base;
      C.Text := '';
    end;
  end;

  procedure Visit(var AList: TStmts; const ADepth: Integer);
  var I, J, N, R, Bits: Integer; S, C, A: TStmt; Inside, HighByte, Guarded: Boolean; DefaultBody: TStmts;
  begin
    if (ADepth > 64) or (LWork > 250000) then Exit;
    for I := 0 to High(AList) do
    begin
      Visit(AList[I].Body, ADepth + 1);
      Visit(AList[I].Other, ADepth + 1);
    end;
    I := 0;
    while I <= High(AList) do
    begin
      if LWork > 250000 then Exit;
      S := AList[I];
      C := nil;
      Guarded := False;
      if (S.Kind = sIf) and (Length(S.Body) = 1) and (S.Body[0].Kind = sCase) then
      begin
        C := S.Body[0];
        Guarded := (C.Text = 'jump-table') and (Length(C.Other) = 0) and RangeGuard(S.Value, C.Value, TableCount(C), Inside) and Inside;
        DefaultBody := S.Other;
      end;
      if not Guarded and (S.Kind = sIf) and (Length(S.Other) = 1) and (S.Other[0].Kind = sCase) then
      begin
        C := S.Other[0];
        Guarded := (C.Text = 'jump-table') and (Length(C.Other) = 0) and RangeGuard(S.Value, C.Value, TableCount(C), Inside) and not Inside;
        DefaultBody := S.Body;
      end;
      if Guarded then
      begin
        C.Other := DefaultBody;
        MergeOrigins(C, S);
        AList[I] := C;
        Bits := C.Value.Bits;
        if Bits = 0 then Bits := 32 + 32 * Ord(FCfg.Is64);
        if I > 0 then
        begin
          A := AList[I - 1];
          if (A.Kind = sAssign) and (A.Target <> nil) and (A.Target.Kind = xVar) and (A.Value <> nil) and (A.Value.Cost <= 256) and SameExpr(C.Value, A.Target) and
            (RegFromName(A.Target.Name, R, N, HighByte) or ((Length(A.Target.Name) > 1) and (A.Target.Name[1] = 't') and CharInSet(A.Target.Name[2], ['0'..'9']))) and
            not UsedElsewhere(AStmts, A.Target.Name, A, C, 0) then
          begin
            C.Value := A.Value;
            if Bits = 8 then C.Value := FA.Cast('Byte', C.Value)
            else if Bits = 16 then C.Value := FA.Cast('Word', C.Value)
            else if (Bits = 32) and ((C.Value.Bits > 32) or (FCfg.Is64 and (C.Value.Bits = 0))) then C.Value := FA.Cast('Cardinal', C.Value);
            MergeOrigins(C, A);
            for J := I - 1 to High(AList) - 1 do AList[J] := AList[J + 1];
            SetLength(AList, Length(AList) - 1);
            Dec(I);
          end;
        end;
        FormatLabels(C, Bits);
      end;
      Inc(I);
    end;
  end;

begin
  LWork := 0;
  Visit(AStmts, 0);
end;

// Every reachable block in the order of its address, with the jumps written as goto. Nothing is assumed about the shape of the flow.
procedure TStructurer.EmitFlat(var AOut: TStmts);
var
  I, LNext: Integer;
  LBlock: TBlock;
  LIf, LExitStmt: TStmt;
begin
  for I := 0 to FN - 1 do
  begin
    if not FCfg.Blocks[I].Reachable then
      Continue;
    LBlock := FCfg.Blocks[I];
    AppendBlock(I, AOut);
    // the next reachable block in address order: a fall through to it needs no goto
    LNext := I + 1;
    while (LNext < FN) and not FCfg.Blocks[LNext].Reachable do
      Inc(LNext);
    case LBlock.Kind of
      bkCond:
        begin
          LIf := FA.Stmt(sIf, LBlock.Start);
          MergeOrigins(LIf, FConditionOrigins[I]);
          LIf.Value := CondExpr(I);
          AddStmt(LIf.Body, MakeGoto(LBlock.Succ[0]));
          AddStmt(AOut, LIf);
          if LBlock.Succ[1] <> LNext then
            AddStmt(AOut, MakeGoto(LBlock.Succ[1]));
        end;
      bkFall, bkJump:
        if (Length(LBlock.Succ) > 0) and (LBlock.Succ[0] <> LNext) then
          AddStmt(AOut, MakeGoto(LBlock.Succ[0]));
      bkIndirect:
        if (Length(LBlock.CaseTargets) > 0) and (FL.Blocks[I].Cond <> nil) then
          AddStmt(AOut, MakeCase(I, False, -1))
        else
        begin
          AddStmt(AOut, FA.Stmt(sAsm));
          AOut[High(AOut)].Text := 'asm: ' + IntToHex(FCfg.Insns[LBlock.Last].Address, 8) + '  ' + FCfg.Insns[LBlock.Last].Text +
            '   (an indirect jump, for example a case table: not followed)';
        end;
    else
      begin
        LExitStmt := FA.Stmt(sExit, FCfg.Insns[LBlock.Last].Address);
        if FL.Blocks[I].ReturnValue <> nil then
          LExitStmt.Value := FL.Blocks[I].ReturnValue;
        AddStmt(AOut, LExitStmt);
      end;
    end;
  end;
end;

function TStructurer.Build: TStmts;
var
  I: Integer;
  LLeft: TStmts;
  LNote: TStmt;
begin
  Result := nil;
  if FN = 0 then
  begin
    LNote := FA.Stmt(sComment);
    LNote.Text := 'no instructions';
    AddStmt(Result, LNote);
    Exit;
  end;
  if FFlat then
  begin
    LNote := FA.Stmt(sComment);
    LNote.Text := FFlatReason;
    AddStmt(Result, LNote);
    EmitFlat(Result);
    DropUnusedLabels(Result);
    Exit;
  end;
  Result := EmitFrom(0, -1);
  // the reachable blocks that the structure did not take: written out with their labels, so nothing is lost
  for I := 0 to FN - 1 do
    if FCfg.Blocks[I].Reachable and not FEmitted[I] then
    begin
      LNote := FA.Stmt(sComment);
      LNote.Text := 'not structured: the block at 0x' + IntToHex(FCfg.Blocks[I].Start, 1);
      AddStmt(Result, LNote);
      LLeft := nil;
      AppendBlock(I, LLeft);
      AppendAll(Result, LLeft);
      case FCfg.Blocks[I].Kind of
        bkCond:
          begin
            LNote := FA.Stmt(sIf, FCfg.Blocks[I].Start);
            MergeOrigins(LNote, FConditionOrigins[I]);
            LNote.Value := CondExpr(I);
            AddStmt(LNote.Body, MakeGoto(FCfg.Blocks[I].Succ[0]));
            AddStmt(Result, LNote);
            AddStmt(Result, MakeGoto(FCfg.Blocks[I].Succ[1]));
          end;
        bkFall, bkJump:
          if Length(FCfg.Blocks[I].Succ) > 0 then
            AddStmt(Result, MakeGoto(FCfg.Blocks[I].Succ[0]));
      else
        AddStmt(Result, FA.Stmt(sExit));
      end;
    end;
  DropUnusedLabels(Result);
  ReconstructCases(Result);
end;

end.
