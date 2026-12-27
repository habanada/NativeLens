// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Matcher;
{$B-}

interface
uses System.SysUtils,NativeLens.KB.Types,NativeLens.KB.Storage,NativeLens.KB.Index;
function MatchRoutine(Store:TKBStorage; Index:TKBIndex; const Code:TBytes; Width:Integer; const Profile:string=''):TKBResult;
implementation
uses System.JSON,System.Generics.Collections,System.Generics.Defaults,NativeLens.KB.Signatures,NativeLens.KB.Fingerprint,NativeLens.KB.Confidence;
function MatchRoutine(Store:TKBStorage; Index:TKBIndex; const Code:TBytes; Width:Integer; const Profile:string):TKBResult;
var Ref:TKBRef; H,J:TJSONObject; S:TKBSource; Sig:TKBSignature; C:TKBCandidate; L:TList<TKBCandidate>; F1,F2:string; Refs:TArray<TKBRef>;
begin Result:=Default(TKBResult); L:=TList<TKBCandidate>.Create; try F1:=''; if Index.Fingerprints then F1:=InstructionFingerprint(Code,Width);
  Refs:=Index.Candidates(Code,Width,Result.Truncated); for Ref in Refs do begin H:=Store.ReadObject(Ref.HeaderOffset); try S:=SourceOf(H) finally H.Free end;
    if (S.Width<>Width) or ((Profile<>'') and not SameText(S.Profile,Profile)) then Continue;
    J:=Store.ReadObject(Ref.RowOffset); try if not MakeSignature(S,J,Sig) then Continue; C:=Default(TKBCandidate);
      if Matches(Sig,Code) then begin if Sig.PrefixOnly then C.Kind:=mkMapPrefix else if Sig.Masked then C.Kind:=mkMasked else C.Kind:=mkExact end
      else begin if (F1='') or Sig.PrefixOnly then Continue; F2:=InstructionFingerprint(Sig.Code,Width); if F1<>F2 then Continue; C.Kind:=mkInstruction end;
      C.Source:=S; C.Ref:=Ref; C.Symbol:=Qualified(S,J); C.FixedBytes:=FixedCount(Sig); C.Score:=CandidateScore(C.Kind,C.FixedBytes); L.Add(C);
    finally J.Free end;
  end;
  L.Sort(TComparer<TKBCandidate>.Construct(function(const A,B:TKBCandidate):Integer begin Result:=B.Score-A.Score; if Result=0 then Result:=CompareText(A.Symbol,B.Symbol); if Result=0 then begin if A.Ref.RowOffset<B.Ref.RowOffset then Result:=-1 else if A.Ref.RowOffset>B.Ref.RowOffset then Result:=1 end end));
  Result.Candidates:=L.ToArray; ResolveConfidence(Result);
finally L.Free end end;
end.
