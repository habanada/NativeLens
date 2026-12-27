// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program YaraScanTool;
{$MODE DELPHIUNICODE}
// YaraScanTool <rules folder> <file>...   Scans files (read as bytes only) with the YARA rules of a folder, through libyara.dll.
uses SysUtils, Classes, Yara.Api, Yara, NativeLens.YaraScan;
var
  S: TYaraSession; Note: string; I: Integer; F: TFileStream; B: TBytes; M: TArray<TYaraMatch>;
begin
  S := TYaraSession.Create;
  try
    if not S.Load(ParamStr(1), Note) then
    begin
      WriteLn('not loaded: ', Note);
      Halt(1);
    end;
    WriteLn('rule files loaded: ', S.FilesLoaded, ', skipped: ', S.FilesSkipped);
    for I := 0 to S.Notes.Count - 1 do WriteLn('  skipped: ', S.Notes[I]);
    for I := 2 to ParamCount do
    begin
      F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
      SetLength(B, F.Size); if F.Size > 0 then F.ReadBuffer(B[0], F.Size); F.Free;
      M := S.Scan(B);
      Write(YaraReportText(ParamStr(I), M, S.FilesLoaded));
    end;
  finally
    S.Free;
  end;
end.
