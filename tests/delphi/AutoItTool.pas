// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program AutoItTool;
{$MODE DELPHIUNICODE}
// AutoItTool <file> [output file of the script]   Reads the AutoIt container of a file (bytes only) and lists the entries; the script goes to the output file.
uses SysUtils, Classes, NativeLens.AutoIt;
var
  F: TFileStream; B: TBytes; Items: TAutoItItems; Note, Text: string; I, S: Integer; Out_: TFileStream; U: UTF8String;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  if not AutoItExtract(B, Items, Note) then
  begin
    WriteLn('no container: ', Note);
    Halt(1);
  end;
  for I := 0 to High(Items) do
    WriteLn(I, ' ', Items[I].Tag, ' | ', Items[I].Path, ' | size ', Length(Items[I].Data), ' (stored ', Items[I].PackedSize, ' says ', Items[I].Size, ') crc ', Items[I].CrcOk, ' packed ', Items[I].Compressed, ' skipped ', Items[I].Skipped);
  S := AutoItScriptIndex(Items);
  if S >= 0 then
  begin
    if AutoItScriptText(Items[S], Text, Note) then WriteLn('script: ', Length(Text), ' chars ', Note) else WriteLn('script failed: ', Note);
    if ParamCount >= 2 then
    begin
      U := UTF8Encode(Text);
      Out_ := TFileStream.Create(ParamStr(2), fmCreate);
      if Length(U) > 0 then Out_.WriteBuffer(U[1], Length(U));
      Out_.Free;
    end;
  end;
end.
