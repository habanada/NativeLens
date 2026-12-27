// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ImportNamesTool;
{$MODE DELPHIUNICODE}
// ImportNamesTool <pe file>: the imports as ReadDelphiImports gives them (hidden names are decoded there). Build: fpc -Mdelphiunicode -Fu../../src/delphi -Fu../../src/emulation -Fu../../src/unpack ImportNamesTool.pas
uses SysUtils, Classes, NativeLens.Delphi.Image, NativeLens.Delphi.Imports;
var
  S: TFileStream;
  B: TBytes;
  Img: TDelphiImage;
  R: TDelphiImportReport;
  I: Integer;
begin
  S := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, S.Size);
  S.ReadBuffer(B[0], S.Size);
  S.Free;
  Img := TDelphiImage.Create(B);
  R := ReadDelphiImports(Img);
  WriteLn(Length(R.Entries), ' imports, ', Length(R.Issues), ' issue(s)');
  for I := 0 to High(R.Issues) do WriteLn('  issue: ', Copy(R.Issues[I].Detail, 1, 200));
  for I := 0 to High(R.Entries) do
    WriteLn('  ', R.Entries[I].Module, '!', R.Entries[I].Name);
end.
