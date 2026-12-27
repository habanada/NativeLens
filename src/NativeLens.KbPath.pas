// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KbPath;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// Which knowledge base file (.nlkb) is used. The order, strongest first:
//   1. the switch of the command line (--kb <file>)
//   2. the option "knowledgeBase.file" of settings.json (set in the Options window)
//   3. the folder "kb" next to the program (kb\NativeLens.nlkb, else the first *.nlkb in it); the parent folders up to four levels are tried too,
//      so a program in bin\Win64\Release finds the kb folder of the repository
// The data file is not part of the program; without any of the three there is no knowledge base and nothing is looked up.

interface

type
  TKbSource = (ksNone, ksSwitch, ksOptions, ksFolder);

const
  KbDefaultFileName = 'NativeLens.nlkb';

// The file to use, or '' for none. The switch is returned as given (the caller reports a file that does not exist). The option and the folder only count
// when the file exists. AWarning is set when the option names a file that does not exist and the next way was used instead.
function ResolveKbFile(const ASwitch, AOption: string; out ASource: TKbSource; out AWarning: string): string;

// The file in the kb folder next to the program (or a parent), '' when there is none.
function FindKbInFolder: string;
function FindKbInFolderOf(const ABaseDir: string): string;

function KbSourceText(const ASource: TKbSource): string;

implementation

uses
{$IFDEF FPC}
  SysUtils, Classes,
{$ELSE}
  System.SysUtils, System.Classes, System.IOUtils,
{$ENDIF}
  NativeLens.AppPath;

function KbSourceText(const ASource: TKbSource): string;
begin
  case ASource of
    ksSwitch: Result := 'the --kb switch';
    ksOptions: Result := 'the Options (settings.json)';
    ksFolder: Result := 'the kb folder';
  else
    Result := 'none';
  end;
end;

function FirstNlkbIn(const AFolder: string): string;
var
  LRec: TSearchRec;
  LBest: string;
begin
  Result := IncludeTrailingPathDelimiter(AFolder) + KbDefaultFileName;
  if FileExists(Result) then
    Exit;
  Result := '';
  LBest := '';
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*.nlkb', faAnyFile and not faDirectory, LRec) = 0 then
  begin
    repeat
      if (LBest = '') or (CompareText(LRec.Name, LBest) < 0) then
        LBest := LRec.Name;
    until FindNext(LRec) <> 0;
    FindClose(LRec);
  end;
  if LBest <> '' then
    Result := IncludeTrailingPathDelimiter(AFolder) + LBest;
end;

function FindKbInFolderOf(const ABaseDir: string): string;
var
  LDir, LParent: string;
  LLevel: Integer;
begin
  Result := '';
  LDir := ExcludeTrailingPathDelimiter(ABaseDir);
  for LLevel := 0 to 4 do
  begin
    if LDir = '' then
      Exit;
    if DirectoryExists(LDir + PathDelim + 'kb') then
    begin
      Result := FirstNlkbIn(LDir + PathDelim + 'kb');
      if Result <> '' then
        Exit;
    end;
    LParent := ExcludeTrailingPathDelimiter(ExtractFilePath(LDir));
    if (LParent = '') or (LParent = LDir) then
      Exit;
    LDir := LParent;
  end;
end;

function FindKbInFolder: string;
begin
  Result := FindKbInFolderOf(ModuleDir);
end;

function ResolveKbFile(const ASwitch, AOption: string; out ASource: TKbSource; out AWarning: string): string;
begin
  AWarning := '';
  ASource := ksNone;
  Result := '';
  if Trim(ASwitch) <> '' then
  begin
    ASource := ksSwitch;
    Result := Trim(ASwitch);
    Exit;
  end;
  if Trim(AOption) <> '' then
  begin
    if FileExists(Trim(AOption)) then
    begin
      ASource := ksOptions;
      Result := Trim(AOption);
      Exit;
    end;
    AWarning := 'the knowledge base file of the Options does not exist: ' + Trim(AOption);
  end;
  Result := FindKbInFolder;
  if Result <> '' then
    ASource := ksFolder;
end;

end.
