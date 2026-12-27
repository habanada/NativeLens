// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ClassNames;
{$MODE DELPHIUNICODE}
// Lists the classes that the Delphi analysis finds: name, header size (words), instance size, parent. Only reads the file.
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes;
var
  F: TFileStream; B: TBytes; Img: TDelphiImage; Cat: TDelphiClassCatalog; I: Integer; Only: Integer;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  Only := -1;
  if ParamCount >= 2 then Only := StrToInt(ParamStr(2));
  Img := TDelphiImage.Create(B);
  Cat := ReadDelphiClasses(Img, 256 * 1024 * 1024, 100000, 1000000, 1000);
  for I := 0 to High(Cat.Classes) do
    if (Only < 0) or (Cat.Classes[I].HeaderSlots = Only) then
      WriteLn(Cat.Classes[I].HeaderSlots, ' hdr=', IntToHex(Cat.Classes[I].HeaderRVA, 1), ' vmt=', IntToHex(Cat.Classes[I].ClassRVA, 1), ' ', Cat.Classes[I].Name, ' size=', Cat.Classes[I].InstanceSize, ' unit=', Cat.Classes[I].UnitName, ' parent=', Cat.Classes[I].ParentIndex);
end.
