// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EntropyMap;
{$MODE DELPHIUNICODE}
// Entropy per block of the image that NativeLens reads (unpacked in memory when a packer packed the file) and the resource entries. Only reads, writes nothing.
uses SysUtils, Classes, Math, NativeLens.Delphi.Binary, NativeLens.Delphi, NativeLens.Delphi.Resources, NativeLens.Delphi.Deep;
var
  F: TFileStream; B, Img: TBytes; A: TDelphiAnalysis; Note: string; I, K, Blk, N: Integer; C: array[0..255] of Integer; E, P: Double;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphiDeep(B, Img, Note);
  WriteLn('image bytes: ', Length(Img), ' ', Note);
  Blk := 4096;
  I := 0;
  while I < Length(Img) do
  begin
    N := Min(Blk, Length(Img) - I);
    FillChar(C, SizeOf(C), 0);
    for K := I to I + N - 1 do Inc(C[Img[K]]);
    E := 0;
    for K := 0 to 255 do if C[K] > 0 then begin P := C[K] / N; E := E - P * Ln(P) / Ln(2); end;
    if E > 6.8 then WriteLn('block ', IntToHex(I, 8), ' entropy ', FormatFloat('0.00', E));
    Inc(I, Blk);
  end;
  for I := 0 to High(A.Resources.Entries) do
    WriteLn('res type ', A.Resources.Entries[I].ResourceType.ID, A.Resources.Entries[I].ResourceType.Name, ' name ', A.Resources.Entries[I].Name.ID, A.Resources.Entries[I].Name.Name, ' size ', A.Resources.Entries[I].Data.Size);
end.
