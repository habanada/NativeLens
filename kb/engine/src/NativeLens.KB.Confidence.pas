// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Confidence;
{$B-}

interface
uses NativeLens.KB.Types;
function CandidateScore(Kind:TKBMatchKind; FixedBytes:Integer):Integer;
procedure ResolveConfidence(var R:TKBResult);
implementation
uses System.SysUtils;
function CandidateScore(Kind:TKBMatchKind; FixedBytes:Integer):Integer;
begin case Kind of mkExact:Result:=90; mkMasked:Result:=75; mkMapPrefix:Result:=50; else Result:=35 end; if FixedBytes<32 then Dec(Result,10) end;
procedure ResolveConfidence(var R:TKBResult);
var C:TKBCandidate; N:string;
begin R.SuggestedSymbol:=''; R.Ambiguous:=R.Truncated; N:=''; for C in R.Candidates do begin if Pos('[class#',C.Symbol)>0 then R.Ambiguous:=True; if N='' then N:=C.Symbol else if not SameText(N,C.Symbol) then R.Ambiguous:=True end; if not R.Ambiguous then R.SuggestedSymbol:=N end;
end.
