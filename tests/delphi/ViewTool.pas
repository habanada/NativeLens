// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ViewTool;
{$MODE DELPHIUNICODE}
// Prints the tabs of the Delphi view of a file (first rows of each). Only reads the file as bytes.
uses SysUtils, Classes, NativeLens.Delphi.View, NativeLens.Delphi;
var
  F: TFileStream; B: TBytes; V: TDelphiView; T: TDelphiViewTab; I, J, K: Integer; S: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  V := BuildDelphiView(B, AnalyzeDelphi(B));
  WriteLn(V.Summary);
  for I := 0 to High(V.Tabs) do
  begin
    T := V.Tabs[I];
    WriteLn('== ', T.Title, '  [', Length(T.Rows), ' rows]');
    for J := 0 to High(T.Rows) do
    begin
      if J >= 4 then Break;
      S := '';
      for K := 0 to High(T.Rows[J].Cells) do S := S + T.Rows[J].Cells[K] + ' | ';
      WriteLn('   ', S, ' rva=', T.Rows[J].RVA);
    end;
  end;
  WriteLn(V.Identity);
end.
