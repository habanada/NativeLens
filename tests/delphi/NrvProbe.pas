// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program nrvprobe;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.UpxUnpack;
var F: TFileStream; B, O: TBytes; Off, Ul, V, P, I: Integer;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  Ul := StrToInt(ParamStr(2));
  for I := 3 to ParamCount do
  begin
    Off := StrToInt(ParamStr(I));
    for V in [2, 5, 8] do
    begin
      P := UpxNrv2Decode(B, Off, Length(B) - Off, V, Ul, O);
      WriteLn('offset ', Off, ' variant ', V, ' -> ', P);
    end;
  end;
end.
