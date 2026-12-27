// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program FpcTool;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Classes, NativeLens.Delphi.FpcClasses;
var
  A: Integer;
  B: TBytes;
  F: TFileStream;
  Img: TDelphiImage;
  Cat: TDelphiClassCatalog;
  I, K: Integer;
  Line: string;
begin
  for A := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(A), fmOpenRead or fmShareDenyNone);
    try
      SetLength(B, F.Size);
      if F.Size > 0 then F.ReadBuffer(B[0], F.Size);
    finally
      F.Free;
    end;
    Img := TDelphiImage.Create(B);
    try
      Cat := ReadFpcClasses(Img, 5000, 100000);
      WriteLn(ExtractFileName(ParamStr(A)), #9, 'classes=', Length(Cat.Classes));
      if ParamCount = 1 then
        for I := 0 to High(Cat.Classes) do
        begin
          Line := Cat.Classes[I].Name + ' size=' + IntToStr(Cat.Classes[I].InstanceSize) + ' unit=' + Cat.Classes[I].UnitName;
          if Cat.Classes[I].ParentIndex >= 0 then Line := Line + ' parent=' + Cat.Classes[Cat.Classes[I].ParentIndex].Name;
          for K := 0 to High(Cat.Classes[I].Methods) do Line := Line + ' m:' + Cat.Classes[I].Methods[K].Name;
          for K := 0 to High(Cat.Classes[I].Properties) do Line := Line + ' p:' + Cat.Classes[I].Properties[K].Name;
          if Cat.Classes[I].InterfaceVA <> 0 then Line := Line + ' [interfaces]';
          WriteLn('  ', Line);
        end;
    finally
      Img.Free;
    end;
  end;
end.
