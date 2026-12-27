// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PackTool;
{$MODE DELPHIUNICODE}
// PackTool <file>: what the scanner finds in a (packed) file without running it: the packer markers, the sections, the Delphi structures that are still readable.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Packers, NativeLens.Delphi;
var
  F: TFileStream;
  B: TBytes;
  A: TDelphiAnalysis;
  I: Integer;
  S: string;
  Img: TDelphiImage;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  if F.Size > 0 then F.ReadBuffer(B[0], F.Size);
  F.Free;
  try
    Img := TDelphiImage.Create(B);
    S := '';
    for I := 0 to Img.SectionCount - 1 do S := S + IntToHex(Img.Sections[I].RVA, 1) + '+' + IntToHex(Img.Sections[I].Raw.Size, 1) + ' ';
    WriteLn('image'#9, 'width=', Img.Width * 8, #9, 'sections=', Img.SectionCount, #9, S);
    A := AnalyzeDelphi(B);
    S := '';
    for I := 0 to High(A.Packing.Markers) do S := S + A.Packing.Markers[I].Name + ' ';
    WriteLn('scan'#9, 'markers=', S, #9, 'marker=', A.PackerSectionMarker, #9, 'classes=', Length(A.Types.Classes), #9, 'forms=', Length(A.Forms), #9, 'packages=', Length(A.Packages),
      #9, 'resources=', Length(A.Resources.Entries), #9, 'payloads=', Length(A.Payloads.Findings), #9, 'upx=', Ord(A.Packing.UPXState), #9, 'note=', A.ClassRecoveryNote);
  except
    on E: Exception do WriteLn('ERROR'#9, E.ClassName, #9, Copy(E.Message, 1, 100));
  end;
end.
