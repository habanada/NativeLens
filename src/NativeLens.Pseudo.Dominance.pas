// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Dominance;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TControlGraph = TArray<TArray<Integer>>;
  TDominanceTree = record
    Parent, Rank, First, Last: TArray<Integer>;
    function Dominates(const AAncestor, ANode: Integer): Boolean;
  end;

function ComputeDominance(const AGraph: TControlGraph; const ARoot: Integer; out ATree: TDominanceTree): Boolean;
function ComputePostDominance(const AGraph: TControlGraph; const AReachable: TArray<Boolean>; out ATree: TDominanceTree): Boolean;

implementation

function TDominanceTree.Dominates(const AAncestor, ANode: Integer): Boolean;
begin
  Result := (AAncestor >= 0) and (ANode >= 0) and (AAncestor < Length(First)) and (ANode < Length(First)) and
    (First[AAncestor] >= 0) and (First[ANode] >= 0) and (First[AAncestor] <= First[ANode]) and (Last[ANode] <= Last[AAncestor]);
end;

function ReverseGraph(const AGraph: TControlGraph; out AReverse: TControlGraph; out AEdges: Int64): Boolean;
var
  LCounts: TArray<Integer>;
  I, J, N, B: Integer;
begin
  Result := False;
  AEdges := 0;
  N := Length(AGraph);
  SetLength(AReverse, N);
  SetLength(LCounts, N);
  for I := 0 to N - 1 do
    for J := 0 to High(AGraph[I]) do
    begin
      if (AGraph[I][J] < 0) or (AGraph[I][J] >= N) or (AEdges >= 2000000) then Exit;
      Inc(LCounts[AGraph[I][J]]);
      Inc(AEdges);
    end;
  for I := 0 to N - 1 do
  begin
    SetLength(AReverse[I], LCounts[I]);
    LCounts[I] := 0;
  end;
  for I := 0 to N - 1 do
    for J := 0 to High(AGraph[I]) do
    begin
      B := AGraph[I][J];
      AReverse[B][LCounts[B]] := I;
      Inc(LCounts[B]);
    end;
  Result := True;
end;

function ComputeDominance(const AGraph: TControlGraph; const ARoot: Integer; out ATree: TDominanceTree): Boolean;
var
  N, I, J, B, P, LDepth, LCount, LNew, LClock: Integer;
  LEdges, LSteps, LBudget: Int64;
  LPred, LChildren: TControlGraph;
  LStack, LNext, LPost, LCounts: TArray<Integer>;
  LSeen: TArray<Boolean>;
  LChanged: Boolean;
  LTree: TDominanceTree;

  function Intersect(A, B: Integer): Integer;
  begin
    while A <> B do
    begin
      Inc(LSteps);
      if LSteps > LBudget then Exit(-1);
      if LTree.Rank[A] > LTree.Rank[B] then A := LTree.Parent[A]
      else B := LTree.Parent[B];
    end;
    Result := A;
  end;

begin
  Result := False;
  ATree := Default(TDominanceTree);
  N := Length(AGraph);
  if (N = 0) or (N > 100000) or (ARoot < 0) or (ARoot >= N) or not ReverseGraph(AGraph, LPred, LEdges) then Exit;
  LBudget := (Int64(N) + LEdges) * 128 + 100000;
  if LBudget > 50000000 then LBudget := 50000000;
  LSteps := 0;
  SetLength(LTree.Parent, N);
  SetLength(LTree.Rank, N);
  SetLength(LTree.First, N);
  SetLength(LTree.Last, N);
  SetLength(LStack, N);
  SetLength(LNext, N);
  SetLength(LPost, N);
  SetLength(LSeen, N);
  for I := 0 to N - 1 do
  begin
    LTree.Parent[I] := -1;
    LTree.Rank[I] := -1;
    LTree.First[I] := -1;
    LTree.Last[I] := -1;
  end;
  LDepth := 0;
  LCount := 0;
  LStack[0] := ARoot;
  LSeen[ARoot] := True;
  while LDepth >= 0 do
  begin
    B := LStack[LDepth];
    if LNext[LDepth] < Length(AGraph[B]) then
    begin
      P := AGraph[B][LNext[LDepth]];
      Inc(LNext[LDepth]);
      if not LSeen[P] then
      begin
        LSeen[P] := True;
        Inc(LDepth);
        LStack[LDepth] := P;
        LNext[LDepth] := 0;
      end;
    end
    else
    begin
      LPost[LCount] := B;
      Inc(LCount);
      Dec(LDepth);
    end;
  end;
  for I := 0 to LCount - 1 do LTree.Rank[LPost[LCount - 1 - I]] := I;
  LTree.Parent[ARoot] := ARoot;
  repeat
    LChanged := False;
    for I := LCount - 2 downto 0 do
    begin
      B := LPost[I];
      LNew := -1;
      Inc(LSteps);
      if LSteps > LBudget then Exit;
      for J := 0 to High(LPred[B]) do
      begin
        Inc(LSteps);
        if LSteps > LBudget then Exit;
        P := LPred[B][J];
        if LTree.Parent[P] < 0 then Continue;
        if LNew < 0 then LNew := P
        else
        begin
          LNew := Intersect(P, LNew);
          if LNew < 0 then Exit;
        end;
      end;
      if (LNew >= 0) and (LTree.Parent[B] <> LNew) then
      begin
        LTree.Parent[B] := LNew;
        LChanged := True;
      end;
    end;
  until not LChanged;
  SetLength(LCounts, N);
  SetLength(LChildren, N);
  for I := 0 to N - 1 do
    if (I <> ARoot) and LSeen[I] then
    begin
      P := LTree.Parent[I];
      if (P < 0) or (LTree.Rank[P] >= LTree.Rank[I]) then Exit;
      Inc(LCounts[P]);
    end;
  for I := 0 to N - 1 do
  begin
    SetLength(LChildren[I], LCounts[I]);
    LCounts[I] := 0;
  end;
  for I := 0 to N - 1 do
    if (I <> ARoot) and LSeen[I] then
    begin
      P := LTree.Parent[I];
      LChildren[P][LCounts[P]] := I;
      Inc(LCounts[P]);
    end;
  LDepth := 0;
  LStack[0] := ARoot;
  LNext[0] := 0;
  LTree.First[ARoot] := 0;
  LClock := 0;
  while LDepth >= 0 do
  begin
    B := LStack[LDepth];
    if LNext[LDepth] < Length(LChildren[B]) then
    begin
      P := LChildren[B][LNext[LDepth]];
      Inc(LNext[LDepth]);
      Inc(LDepth);
      LStack[LDepth] := P;
      LNext[LDepth] := 0;
      Inc(LClock);
      LTree.First[P] := LClock;
    end
    else
    begin
      LTree.Last[B] := LClock;
      Dec(LDepth);
    end;
  end;
  if LClock + 1 <> LCount then Exit;
  ATree := LTree;
  Result := True;
end;

function ComputePostDominance(const AGraph: TControlGraph; const AReachable: TArray<Boolean>; out ATree: TDominanceTree): Boolean;
var
  N, I, J, B, P, LTop, LCount: Integer;
  LEdges: Int64;
  LGraph, LReverse: TControlGraph;
  LCanExit: TArray<Boolean>;
  LStack: TArray<Integer>;
begin
  Result := False;
  ATree := Default(TDominanceTree);
  N := Length(AGraph);
  if (N >= 100000) or (Length(AReachable) <> N) then Exit;
  SetLength(LGraph, N);
  for I := 0 to N - 1 do
    if AReachable[I] then
    begin
      for J := 0 to High(AGraph[I]) do
        if (AGraph[I][J] < 0) or (AGraph[I][J] >= N) or not AReachable[AGraph[I][J]] then Exit;
      LGraph[I] := AGraph[I];
    end;
  if not ReverseGraph(LGraph, LReverse, LEdges) then Exit;
  SetLength(LCanExit, N);
  SetLength(LStack, N);
  LTop := 0;
  for I := 0 to N - 1 do
    if AReachable[I] and (Length(LGraph[I]) = 0) then
    begin
      LCanExit[I] := True;
      LStack[LTop] := I;
      Inc(LTop);
    end;
  while LTop > 0 do
  begin
    Dec(LTop);
    B := LStack[LTop];
    for J := 0 to High(LReverse[B]) do
    begin
      P := LReverse[B][J];
      if LCanExit[P] then Continue;
      LCanExit[P] := True;
      LStack[LTop] := P;
      Inc(LTop);
    end;
  end;
  SetLength(LReverse, N + 1);
  SetLength(LReverse[N], N);
  LCount := 0;
  for I := 0 to N - 1 do
    if AReachable[I] and ((Length(LGraph[I]) = 0) or not LCanExit[I]) then
    begin
      LReverse[N][LCount] := I;
      Inc(LCount);
    end;
  SetLength(LReverse[N], LCount);
  Result := ComputeDominance(LReverse, N, ATree);
end;

end.
