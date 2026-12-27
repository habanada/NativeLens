// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program deeptool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.View, NativeLens.Delphi.Deep;
var F: TFileStream; B, Img: TBytes; A: TDelphiAnalysis; V: TDelphiView; I: Integer; N: string;
begin
  for I := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
    A := AnalyzeDelphiDeep(B, Img, N);
    V := BuildDelphiView(Img, A);
    WriteLn(ExtractFileName(ParamStr(I)), #9, 'classes=', Length(A.Types.Classes), #9, 'tabs=', Length(V.Tabs), #9, A.EditionHash, #9, N);
  end;
end.
