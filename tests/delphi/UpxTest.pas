// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program upxtest;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.Delphi.UpxUnpack;
var F: TFileStream; B: TBytes; R: TUpxResult; I: Integer;
begin
  for I := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size); if F.Size > 0 then F.ReadBuffer(B[0], F.Size); F.Free;
    if UpxUnpackStatic(B, R) then WriteLn('OK   ', ExtractFileName(ParamStr(I)), #9, R.Note)
    else WriteLn('FAIL ', ExtractFileName(ParamStr(I)), #9, R.Note);
  end;
end.
