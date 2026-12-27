// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program CarveTool;
{$MODE DELPHIUNICODE}
// CarveTool <file>...: lists what NativeLens.PeCarve finds inside each file (read only).
uses SysUtils, Classes, NativeLens.PeCarve;
var
  I: Integer;
  LStream: TFileStream;
  LBytes: TBytes;
  LItem: TCarveItem;
  LCount: Integer;
begin
  for I := 1 to ParamCount do
  begin
    LStream := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    try
      SetLength(LBytes, LStream.Size);
      if LStream.Size > 0 then LStream.ReadBuffer(LBytes[0], LStream.Size);
    finally
      LStream.Free;
    end;
    LCount := 0;
    for LItem in FindEmbedded(LBytes, 0) do
    begin
      WriteLn(ExtractFileName(ParamStr(I)), #9, CarveKindName(LItem.Kind), #9, LItem.Offset, #9, LItem.Size, #9, LItem.Headless, #9, LItem.Info);
      Inc(LCount);
    end;
    if LCount = 0 then WriteLn(ExtractFileName(ParamStr(I)), #9, 'nothing');
  end;
end.
