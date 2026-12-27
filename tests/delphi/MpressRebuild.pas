// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MpressRebuild;
{$MODE DELPHIUNICODE}
// MpressRebuild <packed.exe> <rebuilt.exe>: unpacks an MPRESS file without running it and writes a PE file from the unpacked image (for reading and analysis, never started).
uses SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.StaticUnpack;
var
  F: TFileStream;
  B, Exe: TBytes;
  R: TStaticUnpackResult;
  Note: string;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size);
  F.ReadBuffer(B[0], F.Size);
  F.Free;
  if not StaticUnpackMPRESS(B, R) then
  begin
    WriteLn('NOT UNPACKED'#9, R.Note);
    Halt(1);
  end;
  WriteLn('unpack'#9, R.Note);
  if not BuildMpressExe(B, R, Exe, Note) then
  begin
    WriteLn('NOT REBUILT'#9, Note);
    Halt(2);
  end;
  WriteLn('rebuild'#9, Note);
  WriteLn('layout'#9, 'BlockRVA=', IntToHex(R.BlockRVA, 1), ' ListRVA=', IntToHex(R.ListRVA, 1), ' Entry=', IntToHex(R.EntryRVA, 1), ' PageBytes=', IntToHex(R.PageBytes, 1));
  F := TFileStream.Create(ParamStr(2), fmCreate);
  F.WriteBuffer(Exe[0], Length(Exe));
  F.Free;
end.
