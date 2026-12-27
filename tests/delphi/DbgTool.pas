// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DbgTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi;
var F: TFileStream; B: TBytes; A: TDelphiAnalysis; Img: TDelphiImage; I, S, N, Raw: Integer; Sec: TDelphiSection; Off: NativeInt; Tgt: Int64; CRVA: Cardinal; Pat: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  A := AnalyzeDelphi(B); Img := TDelphiImage.Create(B);
  for I := 0 to High(A.Types.Classes) do
    if A.Types.Classes[I].Name = ParamStr(2) then
    begin
      CRVA := A.Types.Classes[I].ClassRVA;
      WriteLn('class ', ParamStr(2), ' rva=', IntToHex(CRVA, 8), ' base=', IntToHex(Img.ImageBase, 8));
      N := 0;
      for S := 0 to Img.SectionCount - 1 do
      begin
        Sec := Img.Sections[S];
        if Sec.Raw.Size < 8 then Continue;
        for Off := Sec.Raw.Offset to Sec.Raw.Offset + Sec.Raw.Size - 5 do
        begin
          if Img.Width = 8 then
          begin
            Tgt := Int64(Sec.RVA) + (Off - Sec.Raw.Offset) + 4 + Int32(Cardinal(ReadLE(B, Off, 4)));
            if (Tgt = CRVA) then begin Inc(N); if N < 6 then WriteLn(' rip-rel hit at ', IntToHex(Sec.RVA + (Off - Sec.Raw.Offset), 8), ' bytes ', IntToHex(B[Off-3],2), ' ', IntToHex(B[Off-2],2), ' ', IntToHex(B[Off-1],2), ' exec=', (Sec.Flags and $20000000) <> 0); end;
          end
          else if ReadLE(B, Off, 4) = Img.ImageBase + CRVA then begin Inc(N); if N < 6 then WriteLn(' abs hit at ', IntToHex(Sec.RVA + (Off - Sec.Raw.Offset), 8), ' bytes ', IntToHex(B[Off-2],2), ' ', IntToHex(B[Off-1],2), ' exec=', (Sec.Flags and $20000000) <> 0); end;
        end;
      end;
      WriteLn(' total hits ', N);
    end;
end.
