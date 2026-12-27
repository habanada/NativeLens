// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.YaraScan;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// YARA rules for NativeLens: the rule files of a folder are compiled once (a file that does not compile is skipped and named, the others still count), and the bytes of a
// file are scanned with them. The scan only reads the bytes. The engine is libyara.dll through DelphiYara (E:\Projects\DelphiYara); without the DLL a scan says so and nothing
// else changes.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Generics.Collections{$ELSE}System.SysUtils, System.Classes, System.Generics.Collections{$ENDIF},
  Yara.Api, Yara;

type
  TYaraSession = class
  private
    FFolder: string;
    FRules: TYaraRules;
    FFilesLoaded: Integer;
    FFilesSkipped: Integer;
    FRulesBroken: Boolean;
    FNotes: TStringList;
    function GetLoaded: Boolean;
  public
    constructor Create;
    destructor Destroy; override;
    // Compiles the rule files (*.yar, *.yara) of AFolder and of its subfolders. False when the library is missing or no rule file compiles; Note says why.
    function Load(const AFolder: string; out ANote: string): Boolean;
    // The rules that match the bytes (empty when no rules are loaded)
    function Scan(const ABytes: TBytes): TArray<TYaraMatch>;
    property Folder: string read FFolder;
    property FilesLoaded: Integer read FFilesLoaded;
    property FilesSkipped: Integer read FFilesSkipped;
    // True when there were rule files, but the rules could not be used (none compiles, or they clash): a mistake in the rules, not a missing library or folder
    property RulesBroken: Boolean read FRulesBroken;
    // one line for every file that was skipped, with the first error of the compiler
    property Notes: TStringList read FNotes;
    property Loaded: Boolean read GetLoaded;
  end;

// Loads libyara.dll when it is not loaded yet: next to the program, in DelphiYara\bin\Win64 beside the NativeLens folder (a checkout of both projects), or what the
// environment variable DELPHIYARA_DLL names. False with the reason in AReason when it is not found.
function EnsureYaraLibrary(out AReason: string): Boolean;
// The folder for the rules that a program looks at when nothing else is said: "rules" next to the program.
function DefaultYaraFolder: string;
// The result of a scan as text: one block per rule (tags, meta values, the matching strings with offset and the first bytes).
function YaraReportText(const AFileName: string; const AMatches: TArray<TYaraMatch>; const ARuleFiles: Integer): string;

implementation

uses
  NativeLens.AppPath;

function DefaultYaraFolder: string;
begin
  Result := IncludeTrailingPathDelimiter(ModuleDir) + 'rules';
end;

function EnsureYaraLibrary(out AReason: string): Boolean;
var
  LBase, LCandidate: string;
begin
  AReason := '';
  if YaraLibraryLoaded then
    Exit(True);
  LBase := IncludeTrailingPathDelimiter(ModuleDir);
  if FileExists(LBase + 'libyara.dll') then
    Exit(YaraLoadLibrary(LBase + 'libyara.dll'));
  // bin\Win64\Release of NativeLens beside the DelphiYara folder of the same checkout
  {$IFDEF CPUX64}
  LCandidate := ExpandFileName(LBase + '..\..\..\..\DelphiYara\bin\Win64\libyara.dll');
  {$ELSE}
  LCandidate := ExpandFileName(LBase + '..\..\..\..\DelphiYara\bin\Win32\libyara.dll');
  {$ENDIF}
  if FileExists(LCandidate) then
    Exit(YaraLoadLibrary(LCandidate));
  Result := YaraLoadLibrary;
  if not Result then
    AReason := YaraLastError;
end;

function Hex(const ABytes: TBytes; const AMax: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(ABytes) do
  begin
    if I >= AMax then
    begin
      Result := Result + ' ...';
      Break;
    end;
    if I > 0 then Result := Result + ' ';
    Result := Result + IntToHex(ABytes[I], 2);
  end;
end;

function YaraReportText(const AFileName: string; const AMatches: TArray<TYaraMatch>; const ARuleFiles: Integer): string;
const
  MaxStringLines = 8;
var
  LBuilder: TStringList;
  I, J, K: Integer;
  LLine: string;
begin
  LBuilder := TStringList.Create;
  try
    LBuilder.Add(Format('YARA: %d rule(s) matched in %s (%d rule file(s))', [Length(AMatches), ExtractFileName(AFileName), ARuleFiles]));
    for I := 0 to High(AMatches) do
    begin
      LLine := AMatches[I].RuleName;
      if AMatches[I].Namespace <> '' then
        LLine := LLine + '  [' + AMatches[I].Namespace + ']';
      if Length(AMatches[I].Tags) > 0 then
      begin
        LLine := LLine + '  tags:';
        for J := 0 to High(AMatches[I].Tags) do
          LLine := LLine + ' ' + AMatches[I].Tags[J];
      end;
      LBuilder.Add('');
      LBuilder.Add(LLine);
      for J := 0 to High(AMatches[I].Meta) do
        LBuilder.Add('  ' + AMatches[I].Meta[J].Name + ' = ' + AMatches[I].Meta[J].ValueText);
      K := 0;
      for J := 0 to High(AMatches[I].Strings) do
      begin
        if K >= MaxStringLines then
        begin
          LBuilder.Add(Format('  ... %d more match(es) of strings', [Length(AMatches[I].Strings) - K]));
          Break;
        end;
        LBuilder.Add(Format('  %s at 0x%s (%d bytes): %s', [AMatches[I].Strings[J].Identifier, IntToHex(AMatches[I].Strings[J].Offset, 1),
          AMatches[I].Strings[J].Length, Hex(AMatches[I].Strings[J].Data, 16)]));
        Inc(K);
      end;
    end;
    Result := LBuilder.Text;
  finally
    LBuilder.Free;
  end;
end;

{ TYaraSession }

function TYaraSession.GetLoaded: Boolean;
begin
  Result := FRules <> nil;
end;

constructor TYaraSession.Create;
begin
  inherited Create;
  FNotes := TStringList.Create;
end;

destructor TYaraSession.Destroy;
begin
  FRules.Free;
  FNotes.Free;
  inherited Destroy;
end;

procedure CollectFiles(const AFolder: string; const AList: TStringList);
var
  LSearch: TSearchRec;
begin
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*', faAnyFile, LSearch) = 0 then
  begin
    try
      repeat
        if (LSearch.Name = '.') or (LSearch.Name = '..') then
          Continue;
        if (LSearch.Attr and faDirectory) <> 0 then
          CollectFiles(IncludeTrailingPathDelimiter(AFolder) + LSearch.Name, AList)
        else if SameText(ExtractFileExt(LSearch.Name), '.yar') or SameText(ExtractFileExt(LSearch.Name), '.yara') then
          AList.Add(IncludeTrailingPathDelimiter(AFolder) + LSearch.Name);
      until FindNext(LSearch) <> 0;
    finally
      FindClose(LSearch);
    end;
  end;
end;

function TYaraSession.Load(const AFolder: string; out ANote: string): Boolean;
var
  LFiles: TStringList;
  LReason: string;
  LCheck, LCompiler: TYaraCompiler;
  LMessages: TArray<TYaraMessage>;
  I: Integer;
  LGood: TStringList;
begin
  Result := False;
  ANote := '';
  FFolder := AFolder;
  FreeAndNil(FRules);
  FFilesLoaded := 0;
  FFilesSkipped := 0;
  FRulesBroken := False;
  FNotes.Clear;
  if not EnsureYaraLibrary(LReason) then
  begin
    ANote := 'libyara.dll is not available: ' + LReason;
    Exit;
  end;
  if not DirectoryExists(AFolder) then
  begin
    ANote := 'no rules folder: ' + AFolder;
    Exit;
  end;
  LFiles := TStringList.Create;
  LGood := TStringList.Create;
  try
    CollectFiles(AFolder, LFiles);
    LFiles.Sort;
    if LFiles.Count = 0 then
    begin
      ANote := 'no rule files (*.yar, *.yara) in ' + AFolder;
      Exit;
    end;
    // a file of its own at first: a file with an error is named and left out, the others are used
    for I := 0 to LFiles.Count - 1 do
    begin
      LCheck := TYaraCompiler.Create;
      try
        try
          if LCheck.AddFile(LFiles[I]) = 0 then
            LGood.Add(LFiles[I])
          else
          begin
            Inc(FFilesSkipped);
            LMessages := LCheck.Messages;
            if Length(LMessages) > 0 then
              FNotes.Add(ExtractFileName(LFiles[I]) + ': ' + LMessages[0].ToString)
            else
              FNotes.Add(ExtractFileName(LFiles[I]) + ': does not compile');
          end;
        except
          on E: Exception do
          begin
            Inc(FFilesSkipped);
            FNotes.Add(ExtractFileName(LFiles[I]) + ': ' + E.Message);
          end;
        end;
      finally
        LCheck.Free;
      end;
    end;
    if LGood.Count = 0 then
    begin
      FRulesBroken := True;
      ANote := 'no rule file compiles';
      // the first mistakes of the compiler, so that nobody has to guess
      for I := 0 to FNotes.Count - 1 do
        if I < 3 then
          ANote := ANote + '; ' + FNotes[I];
      Exit;
    end;
    LCompiler := TYaraCompiler.Create;
    try
      for I := 0 to LGood.Count - 1 do
        LCompiler.AddFile(LGood[I], ChangeFileExt(ExtractFileName(LGood[I]), ''));
      try
        FRules := LCompiler.GetRules;
      except
        on E: Exception do
        begin
          // two files that were good alone can still clash (the same rule name in one namespace is not a problem, a global rule can be)
          FRulesBroken := True;
          ANote := E.Message;
          Exit;
        end;
      end;
    finally
      LCompiler.Free;
    end;
    FFilesLoaded := LGood.Count;
    Result := True;
  finally
    LGood.Free;
    LFiles.Free;
  end;
end;

function TYaraSession.Scan(const ABytes: TBytes): TArray<TYaraMatch>;
begin
  if FRules = nil then
    Exit(nil);
  Result := FRules.Scan(ABytes);
end;

end.
