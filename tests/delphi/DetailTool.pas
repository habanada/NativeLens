// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program detailtool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.PeKind;
var I, J: Integer; F: TFileStream; B: TBytes; K: TPeKindInfo; D: TArray<string>;
begin
  for I := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
    K := ClassifyPe(B); D := LanguageDetails(B, K);
    for J := 0 to High(D) do WriteLn(ExtractFileName(ParamStr(I)), #9, PeKindText(K), #9, D[J]);
  end;
end.
