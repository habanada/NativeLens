// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program BudgetTool;
{$MODE DELPHIUNICODE}
// BudgetTool <file> <budget>: the event bindings with a small lookup budget: how many are resolved, how many ended at the budget, and the code of the resolved ones.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; L: TDelphiLimits; I, R, Lim: Integer; S: string; Issue: Boolean;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  L := TDelphiLimits.Standard;
  L.MaxBindingChecks := StrToInt(ParamStr(2));
  A := AnalyzeDelphi(B, L);
  R := 0; Lim := 0; S := '';
  for I := 0 to High(A.Bindings) do
  begin
    if A.Bindings[I].State = bsResolved then begin Inc(R); S := S + IntToHex(A.Bindings[I].CodeRVA, 1) + ','; end
    else if A.Bindings[I].State = bsLimit then Inc(Lim);
  end;
  Issue := False;
  for I := 0 to High(A.Issues) do if (A.Issues[I].Kind = diLimit) and (Pos('Event', A.Issues[I].Context) > 0) then Issue := True;
  WriteLn('bindings=', Length(A.Bindings), ' resolved=', R, ' limit=', Lim, ' issue=', Issue);
  WriteLn(S);
end.
