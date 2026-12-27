// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program AiBundleTool;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$APPTYPE CONSOLE}

// AiBundleTool <folder with the result files of a run> <export folder> <name> [symbols.tsv]
// Reads {name}.report.md, {name}.hypotheses.txt, {name}.yara.txt from the first folder and the files of the AI export from the second, and writes AI-REPORT.md into the second.
// The imports are read from the "module.function" lines of symbols.tsv when it is given (a test aid: the program gets them from the PE analysis).

uses SysUtils, Classes, NativeLens.AiBundle;

function ReadAll(const APath: string): string;
var
  L: TStringList;
begin
  Result := '';
  if not FileExists(APath) then
    Exit;
  L := TStringList.Create;
  try
    L.LoadFromFile(APath, TEncoding.UTF8);
    Result := L.Text;
  finally
    L.Free;
  end;
end;

var
  LInput: TAiReportInput;
  LResults, LExport, LName, LSymbols: string;
  LLines: TStringList;
  I, P: Integer;
  LModules: TStringList;
  LModule, LFunction: string;
  LIndex: Integer;
  LSearch: TSearchRec;
begin
  LResults := IncludeTrailingPathDelimiter(ParamStr(1));
  LExport := IncludeTrailingPathDelimiter(ParamStr(2));
  LName := ParamStr(3);
  LInput := Default(TAiReportInput);
  LInput.Name := LName;
  LInput.PeReportMd := ReadAll(LResults + LName + '.report.md');
  LInput.HypothesesTxt := ReadAll(LResults + LName + '.hypotheses.txt');
  LInput.YaraTxt := ReadAll(LResults + LName + '.yara.txt');
  LInput.Facts := ReadAll(LExport + 'facts.txt');
  LInput.Triage := ReadAll(LExport + 'triage.md');
  LInput.Telling := ReadAll(LExport + 'telling-strings.txt');
  LInput.Unresolved := ReadAll(LExport + 'unresolved.txt');
  LInput.ImportsCalled := ReadAll(LExport + 'imports-called.txt');
  LInput.FolderName := ExtractFileName(ExcludeTrailingPathDelimiter(ParamStr(2)));
  if FindFirst(LExport + '*', faAnyFile, LSearch) = 0 then
  begin
    repeat
      if (LSearch.Attr and faDirectory) = 0 then
      begin
        SetLength(LInput.FileNotes, Length(LInput.FileNotes) + 1);
        LInput.FileNotes[High(LInput.FileNotes)] := '`' + LSearch.Name + '` (' + IntToStr(LSearch.Size) + ' bytes)';
      end;
    until FindNext(LSearch) <> 0;
    FindClose(LSearch);
  end;
  LSymbols := ParamStr(4);
  if (LSymbols <> '') and FileExists(LSymbols) then
  begin
    LLines := TStringList.Create;
    LModules := TStringList.Create;
    try
      LModules.CaseSensitive := False;
      LLines.LoadFromFile(LSymbols, TEncoding.UTF8);
      for I := 0 to LLines.Count - 1 do
      begin
        P := Pos(#9, LLines[I]);
        if P = 0 then
          Continue;
        LFunction := Copy(LLines[I], P + 1, MaxInt);
        P := Pos('.', LFunction);
        if (P < 2) or (Copy(LFunction, 1, 4) = 'sub_') then
          Continue;
        LModule := Copy(LFunction, 1, P - 1);
        LFunction := Copy(LFunction, P + 1, MaxInt);
        LIndex := LModules.IndexOf(LModule);
        if LIndex < 0 then
        begin
          LIndex := LModules.Add(LModule);
          SetLength(LInput.Imports, LModules.Count);
          LInput.Imports[LIndex].Name := LModule;
        end;
        SetLength(LInput.Imports[LIndex].Functions, Length(LInput.Imports[LIndex].Functions) + 1);
        LInput.Imports[LIndex].Functions[High(LInput.Imports[LIndex].Functions)] := LFunction;
      end;
    finally
      LModules.Free;
      LLines.Free;
    end;
  end;
  LLines := TStringList.Create;
  try
    LLines.Text := BuildAiReport(LInput);
    LLines.SaveToFile(LExport + 'AI-REPORT.md', TEncoding.UTF8);
    WriteLn(Length(LLines.Text), ' characters, ', LLines.Count, ' lines');
  finally
    LLines.Free;
  end;
end.
