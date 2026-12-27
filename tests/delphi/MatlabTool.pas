// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MatlabTool;
{$MODE DELPHIUNICODE}
// MatlabTool <file> [full]   Reads the MATLAB Compiler archive behind a program (bytes only): the summary, and with "full" every entry.
uses SysUtils, Classes, NativeLens.Matlab;
var
  F: TFileStream; B: TBytes; A: TMatlabArchive; I: Integer;
begin
  F := TFileStream.Create(ParamStr(1), fmOpenRead or fmShareDenyNone);
  SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); F.Free;
  WriteLn('looks like: ', MatlabLooksLike(B));
  if not ReadMatlabArchive(B, A) then
  begin
    WriteLn('not read: ', A.Note);
    Halt(1);
  end;
  Write(MatlabSummary(A));
  if ParamCount >= 2 then
    for I := 0 to High(A.Entries) do
      WriteLn(A.Entries[I].Size, ' ', A.Entries[I].Method, ' ', A.Entries[I].Guarded, ' ', A.Entries[I].Name);
end.
