// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ImageStrings;
{$MODE DELPHIUNICODE}
// Prints the readable strings of the image that NativeLens reads (a file that a packer has packed is unpacked in memory first; nothing is run or written).
// ImageStrings <file> [from rva] [to rva] [minimum length]
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi, NativeLens.Delphi.Deep;
var
  F: TFileStream; B, Img: TBytes; A: TDelphiAnalysis; Note: string; I, J, From, Upto, Min: Integer; S: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphiDeep(B, Img, Note);
  From := 0; Upto := Length(Img); Min := 6;
  if ParamCount >= 2 then From := StrToInt(ParamStr(2));
  if ParamCount >= 3 then Upto := StrToInt(ParamStr(3));
  if ParamCount >= 4 then Min := StrToInt(ParamStr(4));
  if Upto > Length(Img) then Upto := Length(Img);
  I := From;
  while I < Upto do
  begin
    J := I; S := '';
    while (J < Upto) and (Img[J] >= 32) and (Img[J] < 127) do begin S := S + Chr(Img[J]); Inc(J); end;
    if Length(S) >= Min then WriteLn(IntToHex(I, 8), ' ', S);
    if J = I then Inc(I) else I := J;
  end;
end.
