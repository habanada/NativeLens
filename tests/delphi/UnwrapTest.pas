// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program UnwrapTest;
{$MODE DELPHIUNICODE}
// UnwrapTest <file> <out file>: puts back together a program that a wrapper took apart (nothing is run)
uses SysUtils, Classes, NativeLens.Delphi.Unwrap;
var
  B, O: TBytes;
  S: TFileStream;
  Note: string;
begin
  S := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, S.Size);
  S.ReadBuffer(B[0], S.Size);
  S.Free;
  if UnwrapShiftedImage(B, O, Note) then
  begin
    WriteLn('found: ', Note);
    S := TFileStream.Create(ParamStr(2), fmCreate);
    S.WriteBuffer(O[0], Length(O));
    S.Free;
  end
  else
    WriteLn('nothing found');
end.
