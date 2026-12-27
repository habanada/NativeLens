// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program EmuEngineTool;
{$MODE DELPHIUNICODE}
// Test of the whole chain of EmuUnpackImage (worker process, basic / advanced / auto): EmuEngineTool <file> [basic|advanced|auto]
// prints  name|ok|note.  Nothing of the file runs on the processor. Build: fpc -Mdelphiunicode -Fu..\..\src -Fu..\..\src\transform -Fu..\..\src\pe -Fu..\..\src\delphi -Fu..\..\src\emulation -Fu..\..\src\unpack EmuEngineTool.pas ; paths.emuWorker of a settings.json next to this program names NativeLens.EmuWorker.exe.
uses SysUtils, Classes, NativeLens.Delphi.EmuUnpack, NativeLens.Delphi.EmuSettings;

var
  S: TFileStream; B, Img: TBytes; Base: UInt64; Entry: Cardinal; Note: string; Ok: Boolean;
begin
  if ParamCount >= 2 then EmuEngineOverride := ParamStr(2);
  S := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  try SetLength(B, S.Size); if S.Size > 0 then S.ReadBuffer(B[0], S.Size); finally S.Free; end;
  Ok := EmuUnpackImage(B, Img, Base, Entry, Note);
  Note := StringReplace(StringReplace(Note, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
  WriteLn(ExtractFileName(ParamStr(1)), '|', Ok, '|', IntToHex(Entry, 1), '|', Length(Img), '|', Copy(Note, 1, 400));
end.
