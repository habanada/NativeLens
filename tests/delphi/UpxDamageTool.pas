// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program UpxDamageTool;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
// Free Pascal only: QWord and GetTickCount64 are used without the units Delphi would need.
// UpxDamageTool <upx packed file>: the compressed data are cut at many places and changed at many places; UpxUnpackStatic must come back every time (a stream that ends inside a
// number made the decoder loop for ever once). Prints "ok <cases>" and the longest time in milliseconds. Nothing is run.
uses SysUtils, Classes, NativeLens.Delphi.UpxUnpack;
var
  F: TFileStream;
  B, C: TBytes;
  R: TUpxResult;
  I, N, Cases: Integer;
  T0, Worst, D: QWord;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  F.ReadBuffer(B[0], F.Size);
  F.Free;
  Cases := 0;
  Worst := 0;
  RandSeed := 12345;
  for I := 1 to 120 do
  begin
    C := Copy(B, 0, Length(B));
    if I mod 2 = 0 then
      SetLength(C, Length(C) - Random(Length(C) div 2) - 1)
    else
      for N := 1 to 1 + Random(40) do
        C[Random(Length(C))] := Random(256);
    T0 := GetTickCount64;
    UpxUnpackStatic(C, R);
    D := GetTickCount64 - T0;
    if D > Worst then Worst := D;
    Inc(Cases);
  end;
  WriteLn('ok ', Cases, ' cases, longest ', Worst, ' ms');
end.
