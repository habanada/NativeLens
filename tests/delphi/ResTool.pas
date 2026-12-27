// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ResTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.ResStrings, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; I, J: Integer; S: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B);
  WriteLn('modulevar=', IntToHex(A.ResourceStrings.ModuleVariableRVA, 8), ' strings=', Length(A.ResourceStrings.Strings), ' named=', A.ResourceStrings.Named);
  for I := 0 to High(A.ResourceStrings.Strings) do
    with A.ResourceStrings.Strings[I] do
    begin
      S := '';
      for J := 0 to High(Usages) do S := S + #9 + IntToHex(Usages[J].SiteRVA, 8) + '/' + IntToHex(Usages[J].FunctionRVA, 8);
      WriteLn('rs'#9, IntToHex(RVA, 8), #9, ID, #9, UnitName, #9, Copy(StringReplace(StringReplace(StringReplace(Text, #10, ' ', [rfReplaceAll]), #13, ' ', [rfReplaceAll]), #9, ' ', [rfReplaceAll]), 1, 50), S);
    end;
end.
