// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PeDump;

// Reads one PE file with NativeLens.PeTree and prints the headline values and the sections.
// The file is only read, never started.
//
// PeDump <file>

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  NativeLens.PeTree;

var
  M: TPeModel;
  I: Integer;
begin
  if ParamCount < 1 then
  begin
    Writeln('PeDump <file>');
    ExitCode := 2;
    Exit;
  end;
  try
    M := LoadPeModel(ParamStr(1));
    try
      if not M.Valid then
      begin
        Writeln('not a PE file');
        ExitCode := 1;
        Exit;
      end;
      Writeln('64 bit      : ', M.Is64);
      Writeln('entry point : ', IntToHex(M.EntryPointRva, 8));
      Writeln('import hash : ', M.ImpHash);
      Writeln('sections    : ', Length(M.Sections));
      for I := 0 to High(M.Sections) do
        Writeln('  ', M.Sections[I].Name:-8, ' entropy ', M.Sections[I].Entropy:0:2);
      if Trim(M.ParserNotes.Text) <> '' then
      begin
        Writeln('notes:');
        Writeln(M.ParserNotes.Text);
      end;
    finally
      M.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
