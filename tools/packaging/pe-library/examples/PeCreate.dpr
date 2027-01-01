// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PeCreate;

// Creates a small 64 bit DLL with one export (TPeBuilder), adds an import to it (TPeImage) and writes it to a file.
// The file is only written, never loaded.
//
// PeCreate <output file>

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  NativeLens.PeBuilder,
  NativeLens.PeImage;

procedure Run(const APath: string);
var
  LBuilder: TPeBuilder;
  LImage: TPeImage;
  LText: Integer;
begin
  LBuilder := TPeBuilder.Create(True, True);
  try
    LBuilder.DllName := ExtractFileName(APath);
    // mov eax, 42 / ret
    LText := LBuilder.AddSection('.text', PeSectionCode, TBytes.Create($B8, $2A, 0, 0, 0, $C3));
    LBuilder.AddExport('Answer', LText, 0);
    LImage := TPeImage.Create(LBuilder.Build);
    try
      LImage.AddImport('kernel32.dll', ['Sleep']);
      LImage.SaveToFile(APath);
      Writeln('64 bit   : ', LImage.Is64);
      Writeln('sections : ', Length(LImage.Sections));
      Writeln('imports  : ', Length(LImage.Imports));
      Writeln('exports  : ', Length(LImage.ExportRows));
    finally
      LImage.Free;
    end;
  finally
    LBuilder.Free;
  end;
end;

begin
  if ParamCount < 1 then
  begin
    Writeln('PeCreate <output file>');
    ExitCode := 2;
    Exit;
  end;
  try
    Run(ParamStr(1));
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      ExitCode := 1;
    end;
  end;
end.
