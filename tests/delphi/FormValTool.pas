// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program FormValTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.FormValues, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; C: TArray<TFormConnection>; L: TArray<TFormLink>; P: TArray<TFormPlacement>; M: TArray<TMonitorRect>; I: Integer;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  C := FormConnections(B, A);
  L := FormLinks(B, A);
  SetLength(M, 1); M[0].Left := 0; M[0].Top := 0; M[0].Right := 1920; M[0].Bottom := 1080;
  P := FormPlacements(B, A, M);
  WriteLn('summary'#9, Length(C), #9, Length(L), #9, Length(P));
  for I := 0 to High(C) do WriteLn('conn'#9, C[I].ObjectName, #9, C[I].ClassName, #9, C[I].Summary);
  for I := 0 to High(L) do WriteLn('link'#9, L[I].ObjectName, #9, L[I].PropertyName, #9, L[I].Kind, #9, L[I].Url);
  for I := 0 to High(P) do WriteLn('place'#9, P[I].FormName, #9, P[I].Left, #9, P[I].Top, #9, P[I].Width, #9, P[I].Height, #9, P[I].Visible.Text, '/', Ord(P[I].Visible.Source), #9, P[I].Verdict);
end.
