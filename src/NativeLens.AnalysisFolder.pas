// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.AnalysisFolder;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The folder that an analysis writes (NativeLens.Auto, "Export the analysis", the PE window): what is in it, sorted by what each file is, and the files for an outside reader
// that an agent (Claude Code, Codex, a local model) works in. Nothing here starts a program: the launch command is built here and carried out by the window, after the person pressed
// the button (an agent run costs time and tokens, so it is never started by itself). The agent writes its result to AIAnalysis.md; its first lines are read back (ReadAiVerdict).

interface

uses {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TAnalysisItem = record
    Path: string;        // full path
    Rel: string;         // path relative to the folder, with '\'
    Subject: string;     // the file that the analysis is about (the part of the name before the analysis suffix); '' = the folder as a whole
    Category: string;    // 'Report', 'PE JSON', 'Delphi', ... (see CategoryOf)
    Size: Int64;
    IsProgram: Boolean;  // an extracted program (a .bin in <name>.unpacked / .embedded / .unwrapped / .emulated / .blobs / .installer / .decoded ...)
  end;

  TAnalysisCategory = record
    Name: string;
    Count: Integer;
    Bytes: Int64;
  end;

  TAiVerdict = record
    Present: Boolean;
    Verdict: string;     // MALICIOUS, SUSPICIOUS, CLEAN or UNKNOWN (as the agent wrote it, upper case)
    Confidence: string;  // LOW, MEDIUM, HIGH or ''
    Family: string;
    Summary: string;     // the one-line summary
  end;

  TAgentKind = (akClaude, akCodex, akLocal);

const
  AiAnalysisFile = 'AIAnalysis.md';

// All files of the folder (up to AMaxFiles), classified; the folder of the agent files (.claude) is left out.
function ScanAnalysisFolder(const AFolder: string; AMaxFiles: Integer = 20000): TArray<TAnalysisItem>;

// The categories that occur, largest first
function SummarizeAnalysis(const AItems: TArray<TAnalysisItem>): TArray<TAnalysisCategory>;

// The category and the subject of one file name (path relative to the folder)
procedure ClassifyAnalysisFile(const ARel: string; out ACategory, ASubject: string; out AIsProgram: Boolean);

// The text of AIAnalysis.md of the folder: the first lines "VERDICT: ...", "CONFIDENCE: ...", "FAMILY: ...", "SUMMARY: ..." are read
function ReadAiVerdict(const AFolder: string): TAiVerdict;
function ParseAiVerdict(const AText: string): TAiVerdict;

// The instruction file for the agent (the same text for CLAUDE.md, AGENTS.md and the skill of Claude Code): what the folder holds, the rules (never start the sample), the format of AIAnalysis.md
function AgentInstructionText(const AMainName: string): string;
function AgentSkillText(const AMainName: string): string;
function AgentPromptText(const AMainName: string): string;

// Writes CLAUDE.md, AGENTS.md and .claude\skills\nativelens-analysis\SKILL.md into the folder. Existing files are replaced only when ARewrite is True (the person may have changed them).
// Returns the names that were written.
function WriteAgentFiles(const AFolder, AMainName: string; ARewrite: Boolean): TArray<string>;

// The command line to start an agent in the folder: the program and the argument line (a console window is opened by the caller; the folder is its working directory).
// akLocal uses ALocalCommand (the person's own command, e.g. 'ollama run llama3 ' or 'aider'); the prompt is appended as one quoted argument.
procedure AgentCommand(AKind: TAgentKind; const AFolder, AMainName, ALocalCommand: string; out AProgram, AArguments: string);

// The name of the main subject of the folder (the first subject that is not an extracted program), '' when there is none
function MainSubject(const AItems: TArray<TAnalysisItem>): string;

implementation

type
  TSuffix = record
    Suffix, Category: string;
  end;

const
  // longest first where one suffix ends in another
  Suffixes: array[0..28] of TSuffix = (
    (Suffix: '.report.html'; Category: 'Report'),
    (Suffix: '.report.md'; Category: 'Report'),
    (Suffix: '.net.json'; Category: '.NET'),
    (Suffix: '.regions.json'; Category: 'Regions'),
    (Suffix: '.attack.json'; Category: 'ATT&CK'),
    (Suffix: '.attack.md'; Category: 'ATT&CK'),
    (Suffix: '.ioc.misp.json'; Category: 'Indicators'),
    (Suffix: '.ioc.txt'; Category: 'Indicators'),
    (Suffix: '.ioc.csv'; Category: 'Indicators'),
    (Suffix: '.hypotheses.json'; Category: 'Hypotheses'),
    (Suffix: '.hypotheses.txt'; Category: 'Hypotheses'),
    (Suffix: '.suggested.yar'; Category: 'YARA'),
    (Suffix: '.yara.txt'; Category: 'YARA'),
    (Suffix: '.delphi.txt'; Category: 'Delphi'),
    (Suffix: '.embedded.txt'; Category: 'Embedded files'),
    (Suffix: '.unwrap.txt'; Category: 'Embedded files'),
    (Suffix: '.unpack.txt'; Category: 'Embedded files'),
    (Suffix: '.emulate.txt'; Category: 'Embedded files'),
    (Suffix: '.blobs.txt'; Category: 'Embedded files'),
    (Suffix: '.installer.txt'; Category: 'Installer'),
    (Suffix: '.nsis.txt'; Category: 'Installer'),
    (Suffix: '.strings.txt'; Category: 'Strings'),
    (Suffix: '.autoit.au3'; Category: 'Scripts'),
    (Suffix: '.matlab.txt'; Category: 'Scripts'),
    (Suffix: '.document.txt'; Category: 'Documents'),
    (Suffix: '.shellcode.txt'; Category: 'Shellcode'),
    (Suffix: '.pseudo.pas'; Category: 'Pascal reading'),
    (Suffix: '.app.pas'; Category: 'Pascal reading'),
    (Suffix: '.json'; Category: 'PE JSON'));

  ProgramFolders: array[0..7] of string = ('.unpacked', '.embedded', '.unwrapped', '.emulated', '.blobs', '.installer', '.decoded', '.extracted');

function Either(ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then Result := AYes else Result := ANo;
end;

function EndsWithText(const AText, ASuffix: string): Boolean;
begin
  Result := (Length(AText) >= Length(ASuffix)) and SameText(Copy(AText, Length(AText) - Length(ASuffix) + 1, Length(ASuffix)), ASuffix);
end;

function StartsWithText(const AText, APrefix: string): Boolean;
begin
  Result := (Length(AText) >= Length(APrefix)) and SameText(Copy(AText, 1, Length(APrefix)), APrefix);
end;

procedure ClassifyAnalysisFile(const ARel: string; out ACategory, ASubject: string; out AIsProgram: Boolean);
var
  LParts: TStringList;
  LName, LFirst: string;
  I, P: Integer;
begin
  ACategory := 'Other';
  ASubject := '';
  AIsProgram := False;
  LParts := TStringList.Create;
  try
    LParts.Delimiter := '\';
    LParts.StrictDelimiter := True;
    LParts.DelimitedText := StringReplace(ARel, '/', '\', [rfReplaceAll]);
    LName := LParts[LParts.Count - 1];
    LFirst := LParts[0];
    if SameText(LName, AiAnalysisFile) then
    begin
      ACategory := 'AI analysis';
      Exit;
    end;
    if SameText(LName, 'CLAUDE.md') or SameText(LName, 'AGENTS.md') or SameText(LName, 'SKILL.md') then
    begin
      ACategory := 'Agent files';
      Exit;
    end;
    if LParts.Count > 1 then
    begin
      // <name>.ai\...: the bundle for an outside reader
      if EndsWithText(LFirst, '.ai') then
      begin
        ASubject := Copy(LFirst, 1, Length(LFirst) - 3);
        if EndsWithText(LName, '.pas') or EndsWithText(LName, '.jsonl') or SameText(LName, 'callgraph.txt') then
          ACategory := 'Pascal reading'
        else
          ACategory := 'AI bundle';
        Exit;
      end;
      for I := 0 to High(ProgramFolders) do
        if EndsWithText(LFirst, ProgramFolders[I]) then
        begin
          ASubject := Copy(LFirst, 1, Length(LFirst) - Length(ProgramFolders[I]));
          AIsProgram := EndsWithText(LName, '.bin') or EndsWithText(LName, '.dll') or EndsWithText(LName, '.exe');
          if AIsProgram then
            ACategory := 'Extracted programs'
          else
            ACategory := 'Extracted data';
          Exit;
        end;
      ASubject := LFirst;
      ACategory := 'Other';
      Exit;
    end;
    if SameText(LName, 'auto-summary.json') or SameText(LName, 'auto-families.json') then
    begin
      ACategory := 'Summary';
      Exit;
    end;
    for I := 0 to High(Suffixes) do
      if EndsWithText(LName, Suffixes[I].Suffix) then
      begin
        ACategory := Suffixes[I].Category;
        ASubject := Copy(LName, 1, Length(LName) - Length(Suffixes[I].Suffix));
        Exit;
      end;
    // a file made by a flow step with another name: the part before the first '.' is the subject
    P := Pos('.', LName);
    if P > 1 then
      ASubject := Copy(LName, 1, P - 1);
    if EndsWithText(LName, '.html') then ACategory := 'Report'
    else if EndsWithText(LName, '.json') then ACategory := 'PE JSON'
    else if EndsWithText(LName, '.txt') or EndsWithText(LName, '.md') then ACategory := 'Text';
  finally
    LParts.Free;
  end;
end;

function ScanAnalysisFolder(const AFolder: string; AMaxFiles: Integer): TArray<TAnalysisItem>;
var
  LRoot: string;
  LCount: Integer;

  procedure Walk(const ADir: string; ADepth: Integer);
  var
    LRec: TSearchRec;
    LItem: TAnalysisItem;
  begin
    if (ADepth > 6) or (LCount >= AMaxFiles) then Exit;
    if FindFirst(IncludeTrailingPathDelimiter(ADir) + '*', faAnyFile, LRec) <> 0 then Exit;
    try
      repeat
        if (LRec.Name = '.') or (LRec.Name = '..') then Continue;
        if (LRec.Attr and faDirectory) <> 0 then
        begin
          if SameText(LRec.Name, '.claude') then Continue;
          Walk(IncludeTrailingPathDelimiter(ADir) + LRec.Name, ADepth + 1);
        end
        else if LCount < AMaxFiles then
        begin
          LItem.Path := IncludeTrailingPathDelimiter(ADir) + LRec.Name;
          LItem.Rel := Copy(LItem.Path, Length(LRoot) + 1, MaxInt);
          LItem.Size := LRec.Size;
          ClassifyAnalysisFile(LItem.Rel, LItem.Category, LItem.Subject, LItem.IsProgram);
          SetLength(Result, LCount + 1);
          Result[LCount] := LItem;
          Inc(LCount);
        end;
      until FindNext(LRec) <> 0;
    finally
      FindClose(LRec);
    end;
  end;

begin
  Result := nil;
  LCount := 0;
  LRoot := IncludeTrailingPathDelimiter(AFolder);
  if DirectoryExists(AFolder) then
    Walk(AFolder, 0);
end;

function SummarizeAnalysis(const AItems: TArray<TAnalysisItem>): TArray<TAnalysisCategory>;
var
  I, J, N: Integer;
  LFound: Boolean;
  LTmp: TAnalysisCategory;
begin
  Result := nil;
  N := 0;
  for I := 0 to High(AItems) do
  begin
    LFound := False;
    for J := 0 to N - 1 do
      if Result[J].Name = AItems[I].Category then
      begin
        Inc(Result[J].Count);
        Inc(Result[J].Bytes, AItems[I].Size);
        LFound := True;
        Break;
      end;
    if not LFound then
    begin
      SetLength(Result, N + 1);
      Result[N].Name := AItems[I].Category;
      Result[N].Count := 1;
      Result[N].Bytes := AItems[I].Size;
      Inc(N);
    end;
  end;
  for I := 1 to N - 1 do
  begin
    LTmp := Result[I];
    J := I - 1;
    while (J >= 0) and (Result[J].Bytes < LTmp.Bytes) do
    begin
      Result[J + 1] := Result[J];
      Dec(J);
    end;
    Result[J + 1] := LTmp;
  end;
end;

function MainSubject(const AItems: TArray<TAnalysisItem>): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(AItems) do
    if (AItems[I].Subject <> '') and not AItems[I].IsProgram and (AItems[I].Category <> 'Extracted data') and (AItems[I].Category <> 'Extracted programs') and
       (Pos('\', AItems[I].Rel) = 0) then
      Exit(AItems[I].Subject);
end;

function ParseAiVerdict(const AText: string): TAiVerdict;
var
  LLines: TStringList;
  I: Integer;
  LLine, LKey, LValue: string;
  P: Integer;
begin
  Result := Default(TAiVerdict);
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    for I := 0 to LLines.Count - 1 do
    begin
      if I > 30 then Break;
      LLine := Trim(LLines[I]);
      // "**VERDICT:** x", "VERDICT: x", "- VERDICT: x"
      LLine := StringReplace(LLine, '**', '', [rfReplaceAll]);
      while (LLine <> '') and (CharInSet(LLine[1], ['-', '*', '#', ' '])) do
        Delete(LLine, 1, 1);
      P := Pos(':', LLine);
      if P < 2 then Continue;
      LKey := UpperCase(Trim(Copy(LLine, 1, P - 1)));
      LValue := Trim(Copy(LLine, P + 1, MaxInt));
      if LKey = 'VERDICT' then
      begin
        Result.Verdict := UpperCase(LValue);
        Result.Present := True;
      end
      else if LKey = 'CONFIDENCE' then
        Result.Confidence := UpperCase(LValue)
      else if LKey = 'FAMILY' then
        Result.Family := LValue
      else if LKey = 'SUMMARY' then
        Result.Summary := LValue;
    end;
  finally
    LLines.Free;
  end;
end;

function ReadAiVerdict(const AFolder: string): TAiVerdict;
var
  LPath: string;
  LStream: TFileStream;
  LBytes: TBytes;
  LSize: Integer;
begin
  Result := Default(TAiVerdict);
  LPath := IncludeTrailingPathDelimiter(AFolder) + AiAnalysisFile;
  if not FileExists(LPath) then Exit;
  try
    LStream := TFileStream.Create(LPath, fmOpenRead or fmShareDenyNone);
    try
      LSize := Integer(LStream.Size);
      if LSize > 4096 then LSize := 4096;
      SetLength(LBytes, LSize);
      if LSize > 0 then LStream.ReadBuffer(LBytes[0], LSize);
    finally
      LStream.Free;
    end;
    Result := ParseAiVerdict(TEncoding.UTF8.GetString(LBytes));
  except
    Result := Default(TAiVerdict);
  end;
end;

function AgentInstructionText(const AMainName: string): string;
begin
  Result :=
    '# NativeLens analysis folder' + sLineBreak + sLineBreak +
    'This folder holds the result of a static analysis of ' + Either(AMainName <> '', '`' + AMainName + '`', 'a Windows program') + ' made by NativeLens.' + sLineBreak +
    'The sample itself is not here. Everything in the folder is text, JSON or an extracted program as a `.bin` file.' + sLineBreak + sLineBreak +
    '## Rules' + sLineBreak + sLineBreak +
    '1. **Never start or load any `.bin`, `.exe` or `.dll` of this folder** (no execution, no `LoadLibrary`, no double click, no debugger, no sandbox). Read files as data only.' + sLineBreak +
    '2. Do not send anything from this folder to a web service and do not download anything. Work offline with the files here.' + sLineBreak +
    '3. Do not change the analysis files. The only file you write is `' + AiAnalysisFile + '`.' + sLineBreak +
    '4. Say what you do not know. A finding needs a file and a line or a name from this folder as its evidence; no guesses written as facts.' + sLineBreak + sLineBreak +
    '## Where to read' + sLineBreak + sLineBreak +
    '1. `*.ai\AI-REPORT.md` first: the entry of the bundle for an outside reader (facts, what the code does, imports that are called, the Pascal reading of the routines in `routines-*.pas`).' + sLineBreak +
    '2. `*.report.md`: the PE report (sections, entropy, imports, resources, signature, packer signs).' + sLineBreak +
    '3. `*.json` (PE JSON), `*.hypotheses.txt` (what the code is probably for, with the evidence), `*.attack.md` (ATT&CK techniques of the hints), `*.ioc.txt` (URLs, addresses, hashes).' + sLineBreak +
    '4. `*.unpack.txt`, `*.embedded.txt`, `*.emulate.txt`, `*.unwrap.txt`, `*.blobs.txt`: programs that were found inside or unpacked; they lie as `.bin` in `<name>.unpacked`, `<name>.embedded` and so on and have their own result files in this folder.' + sLineBreak +
    '5. `*.delphi.txt`, `*.net.json`, `*.strings.txt`, `*.yara.txt`, `*.regions.json`: the analysis of the language and the other steps, when they exist.' + sLineBreak + sLineBreak +
    '## What to write: ' + AiAnalysisFile + sLineBreak + sLineBreak +
    'The first four lines are read by the program, so keep exactly this form (one line each, no other text before them):' + sLineBreak + sLineBreak +
    '    VERDICT: MALICIOUS | SUSPICIOUS | CLEAN | UNKNOWN' + sLineBreak +
    '    CONFIDENCE: LOW | MEDIUM | HIGH' + sLineBreak +
    '    FAMILY: the family or the kind of program in a few words, or none' + sLineBreak +
    '    SUMMARY: one sentence for a person who has ten seconds' + sLineBreak + sLineBreak +
    'Then, as Markdown sections:' + sLineBreak + sLineBreak +
    '- `## What the program is` - language, compiler, packer or protector, size, signature.' + sLineBreak +
    '- `## Behaviour` - what it does, in order, with the evidence (file and name).' + sLineBreak +
    '- `## Indicators` - URLs, addresses, mutexes, file and registry names, keys; only those found in the folder.' + sLineBreak +
    '- `## Unpacking and extracted programs` - what was unpacked or found inside, and what each part is.' + sLineBreak +
    '- `## Why this verdict` - the evidence for and against; what would change the verdict.' + sLineBreak +
    '- `## Open questions and next steps` - what the static analysis could not show (for example a virtualized or encrypted part) and what to do next.' + sLineBreak + sLineBreak +
    'Verdict words: MALICIOUS only with clear evidence of harmful behaviour; SUSPICIOUS for signs that are common in malware but not proof (packing alone is not proof); CLEAN only when the code was read and nothing speaks against it; otherwise UNKNOWN.' + sLineBreak;
end;

function AgentSkillText(const AMainName: string): string;
begin
  Result :=
    '---' + sLineBreak +
    'name: nativelens-analysis' + sLineBreak +
    'description: Read a NativeLens analysis folder (static analysis of a Windows program) and write AIAnalysis.md with a verdict, evidence and next steps. Use when the working folder holds *.ai\AI-REPORT.md, *.report.md or *.hypotheses.txt.' + sLineBreak +
    '---' + sLineBreak + sLineBreak +
    AgentInstructionText(AMainName);
end;

function AgentPromptText(const AMainName: string): string;
begin
  Result := 'Read CLAUDE.md or AGENTS.md in this folder and follow it: analyse the NativeLens result of ' + Either(AMainName <> '', AMainName, 'the program') +
    ' (start with the AI-REPORT.md in the .ai folder), never start any program of this folder, and write ' + AiAnalysisFile + ' with the VERDICT, CONFIDENCE, FAMILY and SUMMARY lines first.';
end;

procedure WriteTextFile(const APath, AText: string);
var
  LBytes: TBytes;
  LStream: TFileStream;
begin
  ForceDirectories(ExtractFilePath(APath));
  LBytes := TEncoding.UTF8.GetBytes(AText);
  LStream := TFileStream.Create(APath, fmCreate);
  try
    if Length(LBytes) > 0 then
      LStream.WriteBuffer(LBytes[0], Length(LBytes));
  finally
    LStream.Free;
  end;
end;

function WriteAgentFiles(const AFolder, AMainName: string; ARewrite: Boolean): TArray<string>;
var
  LRoot: string;

  procedure Put(const ARel, AText: string);
  var
    LPath: string;
  begin
    LPath := LRoot + ARel;
    if FileExists(LPath) and not ARewrite then Exit;
    WriteTextFile(LPath, AText);
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := ARel;
  end;

begin
  Result := nil;
  LRoot := IncludeTrailingPathDelimiter(AFolder);
  Put('CLAUDE.md', AgentInstructionText(AMainName));
  Put('AGENTS.md', AgentInstructionText(AMainName));
  Put('.claude\skills\nativelens-analysis\SKILL.md', AgentSkillText(AMainName));
end;

procedure AgentCommand(AKind: TAgentKind; const AFolder, AMainName, ALocalCommand: string; out AProgram, AArguments: string);
var
  LPrompt: string;
begin
  LPrompt := '"' + StringReplace(AgentPromptText(AMainName), '"', '''', [rfReplaceAll]) + '"';
  AProgram := 'cmd.exe';
  case AKind of
    akClaude: AArguments := '/k claude ' + LPrompt;
    akCodex: AArguments := '/k codex ' + LPrompt;
  else
    AArguments := '/k ' + Trim(ALocalCommand) + ' ' + LPrompt;
  end;
end;

end.
