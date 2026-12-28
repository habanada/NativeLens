// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Flow;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// A flow: several steps of the programs in one text file, run with one call. A flow is a plain text file, one step per line:
//
//   # a comment                          (empty lines and lines that start with # are ignored)
//   [if <tag>:] <verb> [argument]        a step; with "if <tag>:" it runs only for files that have the tag, "if not <tag>:" for the others
//
// The same file serves two ways of working:
//   headless (NativeLens.Auto):  kind | pe-json [file] | pe-report html|md [file] | delphi [file] | net [file] | embedded [--extract] [file] | emulate [--extract] [--force] [file] | unwrap [--extract] [file] | nsis [--extract] [file] | installer [--extract] [file] | decrypt-strings [file] | autoit [file] | matlab [file] | capa | themida [--extract] | yara [rules folder]
//   window  (NativeLens, NativeLens.PE, /flow:<file>):  run <command> (or just the command, e.g. pe.delphi) | goto <place> | delay <ms> | quit
// The tags of a file are what NativeLens.PeKind finds: pe, delphi, dotnet, native, packed, x64, x86, dll and the name of the language in lower case
// (go, rust, ...). In an argument {file} {name} {dir} {out} {kind} are replaced.

interface

type
  TFlowStep = record
    Verb: string;            // lower case
    Arg: string;
    Condition: string;       // the tag, '' if the step always runs
    Negated: Boolean;        // "if not <tag>:"
    Line: Integer;           // 1 based, for messages
  end;

  TFlow = record
    Steps: TArray<TFlowStep>;
    Errors: TArray<string>;  // lines that could not be read, with the line number
  end;

  // what a flow asks of a window, made from its steps
  TFlowGuiPlan = record
    Runs: TArray<string>;
    GotoPlace: string;
    DelayMs: Integer;
    Quit: Boolean;
  end;


  // One step that a person can pick (the right-click menu of the PE window). The list follows the verbs of the headless run: FlowTest checks that every verb of
  // IsHeadlessVerb is in it, so a step that is added to NativeLens.Auto shows up in the menu.
  TAutoStepInfo = record
    Group: string;
    Verb: string;
    Title: string;
    FlowLine: string;
    Hint: string;
  end;

  TAutoBundle = record
    Title: string;
    FlowText: string;       // the lines of a flow, separated by a line break
  end;

function AutoStepCount: Integer;
function AutoStepInfo(AIndex: Integer): TAutoStepInfo;
function AutoBundleCount: Integer;
function AutoBundleInfo(AIndex: Integer): TAutoBundle;
// A flow text with the steps that write the parts of a file (embedded files, unpacked programs, the programs of installers) in front of it: the parts are read with the same steps
// (a run does that for every part, down to two levels). Extractor steps that the text has already are not added twice. It takes much longer.
function AutoWithParts(const AFlowText: string): string;

function ParseFlow(const AText: string): TFlow;

// True if the step applies to a file with these tags (lower case)
function StepApplies(const AStep: TFlowStep; const ATags: array of string): Boolean;

// Replaces {name} by the value; the names and values are given as two lists of the same length. Unknown {words} stay as they are.
function ExpandFlowText(const AText: string; const ANames, AValues: array of string): string;

// The steps for a window: commands (run <id> or just the id), goto, delay, quit. Other verbs are ignored here.
function FlowGuiPlan(const AFlow: TFlow): TFlowGuiPlan;

// The verbs that mean something in a headless run
function IsHeadlessVerb(const AVerb: string): Boolean;

// The verbs that only a window runs: run, goto, delay, quit, and a command id written as it is (pe.delphi)
function IsWindowVerb(const AVerb: string): Boolean;

// The flow that is run for --auto when no flow is given
function DefaultAutoFlow: string;

implementation

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  AutoSteps: array[0..32] of TAutoStepInfo = (
    (Group: 'Overview'; Verb: 'kind'; Title: 'File kind'; FlowLine: 'kind'; Hint: 'what kind of file it is and which tags it has'),
    (Group: 'Overview'; Verb: 'pe-json'; Title: 'Report as JSON'; FlowLine: 'pe-json --no-tree'; Hint: 'the PE report as a JSON file'),
    (Group: 'Overview'; Verb: 'pe-report'; Title: 'Report as Markdown'; FlowLine: 'pe-report md'; Hint: 'the PE report as text'),
    (Group: 'Overview'; Verb: 'exiftool'; Title: 'Metadata (ExifTool)'; FlowLine: 'exiftool'; Hint: 'the external program ExifTool, when it is installed (tools folder): author, program, times, camera, GPS of documents, images and more'),
    (Group: 'Overview'; Verb: 'stats'; Title: 'Statistics'; FlowLine: 'stats'; Hint: 'counts and entropy of the file'),
    (Group: 'Overview'; Verb: 'struct'; Title: 'Structure'; FlowLine: 'struct'; Hint: 'the structure of the file (headers, sections, regions)'),
    (Group: 'Overview'; Verb: 'regions'; Title: 'Regions'; FlowLine: 'regions'; Hint: 'which parts of the file are code, data, encrypted or hidden'),
    (Group: 'Language'; Verb: 'delphi'; Title: 'Delphi analysis'; FlowLine: 'delphi'; Hint: 'forms, classes and units of a Delphi program'),
    (Group: 'Language'; Verb: 'net'; Title: '.NET analysis'; FlowLine: 'net'; Hint: 'methods, strings and obfuscation of a .NET assembly'),
    (Group: 'Language'; Verb: 'autoit'; Title: 'AutoIt script'; FlowLine: 'autoit'; Hint: 'the script of a compiled AutoIt program'),
    (Group: 'Language'; Verb: 'matlab'; Title: 'MATLAB archive'; FlowLine: 'matlab'; Hint: 'the contents of a MATLAB archive'),
    (Group: 'Unpack'; Verb: 'embedded'; Title: 'Embedded files'; FlowLine: 'embedded --extract'; Hint: 'programs, archives and compiled scripts inside the file, written as files'),
    (Group: 'Unpack'; Verb: 'unpack'; Title: 'Unpack (interpreter)'; FlowLine: 'unpack --extract'; Hint: 'the loader of a packed program is interpreted; the unpacked program is written'),
    (Group: 'Unpack'; Verb: 'themida'; Title: 'Themida / WinLicense (unthemidator)'; FlowLine: 'themida --extract'; Hint: 'the external program unthemidator, when it is installed (tools folder)'),
    (Group: 'Unpack'; Verb: 'emulate'; Title: 'Run the loader in the interpreter'; FlowLine: 'emulate --extract'; Hint: 'a loader that builds its payload in memory; nothing runs on the processor'),
    (Group: 'Unpack'; Verb: 'unwrap'; Title: 'Unwrap (self-extractors, SFX)'; FlowLine: 'unwrap --extract'; Hint: 'packed layers of known wrappers'),
    (Group: 'Unpack'; Verb: 'nsis'; Title: 'NSIS installer'; FlowLine: 'nsis --extract'; Hint: 'the programs of an NSIS installer'),
    (Group: 'Unpack'; Verb: 'installer'; Title: 'Other installers'; FlowLine: 'installer --extract'; Hint: 'stub, payload and programs of other installers'),
    (Group: 'Unpack'; Verb: 'blobs'; Title: 'Hidden data blocks'; FlowLine: 'blobs'; Hint: 'encrypted or compressed blocks and resources'),
    (Group: 'Detect'; Verb: 'yara'; Title: 'YARA rules'; FlowLine: 'yara'; Hint: 'the rules of the rules folder'),
    (Group: 'Detect'; Verb: 'capa'; Title: 'Capabilities (capa)'; FlowLine: 'capa'; Hint: 'the external program capa, when it is installed (tools folder)'),
    (Group: 'Detect'; Verb: 'floss'; Title: 'Strings built at run time (FLOSS)'; FlowLine: 'floss'; Hint: 'the external program FLOSS, when it is installed (tools folder): decoded, stack and tight strings'),
    (Group: 'Detect'; Verb: 'hypotheses'; Title: 'Hypotheses'; FlowLine: 'hypotheses'; Hint: 'what the file probably is and does, with the facts behind it'),
    (Group: 'Detect'; Verb: 'attack'; Title: 'ATT&CK techniques'; FlowLine: 'attack'; Hint: 'the techniques of the hints, as a file'),
    (Group: 'Detect'; Verb: 'ioc'; Title: 'Indicators'; FlowLine: 'ioc'; Hint: 'URLs, addresses, hashes and keys in the file'),
    (Group: 'Detect'; Verb: 'decrypt-strings'; Title: 'Decrypt strings'; FlowLine: 'decrypt-strings'; Hint: 'strings that the program decrypts itself'),
    (Group: 'Detect'; Verb: 'decrypt-data'; Title: 'Decrypt data blocks'; FlowLine: 'decrypt-data --extract'; Hint: 'resources and overlay tried with all ciphers and the texts of the file as keys (all processors)'),
    (Group: 'Detect'; Verb: 'yara-suggest'; Title: 'Suggest a YARA rule'; FlowLine: 'yara-suggest'; Hint: 'a rule made from the file'),
    (Group: 'Detect'; Verb: 'document'; Title: 'Document / script analysis'; FlowLine: 'document'; Hint: 'scripts, Office files, PDF, shortcuts, archives, V8 code caches'),
    (Group: 'Detect'; Verb: 'shellcode'; Title: 'Shellcode'; FlowLine: 'shellcode'; Hint: 'raw code that may be shellcode'),
    (Group: 'Detect'; Verb: 'transform'; Title: 'Transform'; FlowLine: 'transform'; Hint: 'decoding chains (base64, xor, ...)'),
    (Group: 'Reading'; Verb: 'pseudo'; Title: 'Routines as Pascal'; FlowLine: 'pseudo --skip-thunks --max 20000'; Hint: 'the code of the routines as readable Pascal'),
    (Group: 'Reading'; Verb: 'ai-bundle'; Title: 'Report for an AI agent'; FlowLine: 'ai-bundle'; Hint: 'a folder with AI-REPORT.md as the entry')
  );
  AutoBundles: array[0..2] of TAutoBundle = (
    (Title: 'Quick look'; FlowText: 'kind|pe-json --no-tree|pe-report md|yara'),
    (Title: 'Is it packed? Take it apart'; FlowText: 'kind|embedded --extract|unpack --extract|themida --extract|emulate --extract|regions'),
    (Title: 'What does it do?'; FlowText: 'yara|capa|decrypt-strings|attack|ioc|hypotheses')
  );

function AutoStepCount: Integer;
begin
  Result := Length(AutoSteps);
end;

function AutoStepInfo(AIndex: Integer): TAutoStepInfo;
begin
  Result := AutoSteps[AIndex];
end;

function AutoBundleCount: Integer;
begin
  Result := Length(AutoBundles);
end;

function AutoBundleInfo(AIndex: Integer): TAutoBundle;
begin
  Result := AutoBundles[AIndex];
  Result.FlowText := StringReplace(Result.FlowText, '|', sLineBreak, [rfReplaceAll]);
end;

function AutoWithParts(const AFlowText: string): string;
const
  Extractors: array[0..5] of string = ('if pe: embedded --extract', 'if pe: unwrap --extract', 'if pe: unpack --extract', 'if packed: themida --extract',
    'if pe: nsis --extract', 'if pe: installer --extract');
var
  LOwn: TFlow;
  I, J: Integer;
  LVerb: string;
  LHas: Boolean;
begin
  Result := '';
  LOwn := ParseFlow(AFlowText);
  for I := 0 to High(Extractors) do
  begin
    LVerb := Copy(Extractors[I], Pos(': ', Extractors[I]) + 2, MaxInt);
    LVerb := Copy(LVerb, 1, Pos(' ', LVerb) - 1);
    LHas := False;
    for J := 0 to High(LOwn.Steps) do
      if LOwn.Steps[J].Verb = LVerb then
        LHas := True;
    if not LHas then
      Result := Result + Extractors[I] + sLineBreak;
  end;
  Result := Result + AFlowText;
end;

function IsHeadlessVerb(const AVerb: string): Boolean;
begin
  Result := (AVerb = 'kind') or (AVerb = 'pe-json') or (AVerb = 'pe-report') or (AVerb = 'delphi') or (AVerb = 'net') or (AVerb = 'embedded') or (AVerb = 'emulate') or (AVerb = 'unpack') or (AVerb = 'unwrap') or (AVerb = 'blobs') or (AVerb = 'nsis') or (AVerb = 'installer') or (AVerb = 'decrypt-strings') or (AVerb = 'decrypt-data') or (AVerb = 'autoit') or (AVerb = 'matlab') or (AVerb = 'yara') or (AVerb = 'capa') or (AVerb = 'themida') or (AVerb = 'floss') or (AVerb = 'exiftool') or (AVerb = 'hypotheses') or (AVerb = 'pseudo') or (AVerb = 'ai-bundle') or (AVerb = 'attack') or (AVerb = 'ioc') or (AVerb = 'document') or (AVerb = 'shellcode') or (AVerb = 'yara-suggest') or (AVerb = 'transform') or (AVerb = 'stats') or (AVerb = 'struct') or (AVerb = 'regions');
end;

function IsWindowVerb(const AVerb: string): Boolean;
begin
  Result := (AVerb = 'run') or (AVerb = 'goto') or (AVerb = 'delay') or (AVerb = 'quit') or (Pos('.', AVerb) > 1);
end;

function DefaultAutoFlow: string;
begin
  Result :=
    '# the flow of --auto: the report of the PE file, then the analysis that fits the kind of the file' + sLineBreak +
    'kind' + sLineBreak +
    'if pe: pe-json --no-tree' + sLineBreak +
    'if pe: pe-report html' + sLineBreak +
    'if pe: pe-report md' + sLineBreak +
    'if delphi: delphi' + sLineBreak +
    'if dotnet: net' + sLineBreak +
    'if pe: embedded' + sLineBreak +
    'if pe: unwrap --extract' + sLineBreak +
    'if pe: blobs' + sLineBreak +
    '# a packed program: its loader is interpreted (nothing is run) and the unpacked program is written as a PE file that is read like a part of the file' + sLineBreak +
    'if pe: unpack --extract' + sLineBreak +
    '# a program protected by Themida / WinLicense: unthemidator (a program of someone else that the user has; skipped when it is not there) emulates the protection, nothing is run' + sLineBreak +
    'if packed: themida --extract' + sLineBreak +
    '# a loader that builds its payload in memory: started in the interpreter (worker program), the programs it builds are read like parts of the file' + sLineBreak +
    'if x64: emulate --extract' + sLineBreak +
    'if pe: regions' + sLineBreak +
    'if pe: nsis --extract' + sLineBreak +
    'if pe: installer --extract' + sLineBreak +
    'if pe: decrypt-strings' + sLineBreak +
    'if autoit: autoit' + sLineBreak +
    'if matlab: matlab' + sLineBreak +
    'if pe: yara' + sLineBreak +
    '# the capabilities that capa finds (capa is not part of NativeLens; skipped when it is not there)' + sLineBreak +
    'if pe: capa' + sLineBreak +
    '# what an analyst takes on: the ATT&CK techniques of the hints and the indicators (URLs, addresses, hashes ...) as files of their own' + sLineBreak +
    'if pe: yara-suggest' + sLineBreak +
    'if pe: attack' + sLineBreak +
    '# files that are not programs: scripts, Office documents, RTF, PDF, shortcuts, archives' + sLineBreak +
    'if not pe: document' + sLineBreak +
    '# the metadata of documents and images (ExifTool is not part of NativeLens; skipped when it is not there)' + sLineBreak +
    'if not pe: exiftool' + sLineBreak +
    'if not pe: shellcode' + sLineBreak +
    'ioc' + sLineBreak +
    '# the reading of the code and the report for an outside reader (a person or a language model): one folder <name>.ai with AI-REPORT.md as the entry' + sLineBreak +
    'if pe: pseudo --ai' + sLineBreak +
    'if pe: hypotheses --no-states' + sLineBreak +
    'if pe: ai-bundle' + sLineBreak;
end;

procedure AddError(var AFlow: TFlow; const AMessage: string);
begin
  SetLength(AFlow.Errors, Length(AFlow.Errors) + 1);
  AFlow.Errors[High(AFlow.Errors)] := AMessage;
end;

function ParseFlow(const AText: string): TFlow;
var
  LLines: TArray<string>;
  I, P, LStart: Integer;
  LLine, LRest, LWord, LCondition: string;
  LStep: TFlowStep;
  LNegated: Boolean;
begin
  Result := Default(TFlow);
  // the lines, whatever the line ends are
  SetLength(LLines, 0);
  LStart := 1;
  for I := 1 to Length(AText) + 1 do
    if (I > Length(AText)) or (AText[I] = #10) then
    begin
      SetLength(LLines, Length(LLines) + 1);
      LLines[High(LLines)] := Copy(AText, LStart, I - LStart);
      LStart := I + 1;
    end;
  for I := 0 to High(LLines) do
  begin
    LLine := Trim(StringReplace(LLines[I], #13, '', [rfReplaceAll]));
    if (LLine = '') or (LLine[1] = '#') then
      Continue;
    LStep := Default(TFlowStep);
    LStep.Line := I + 1;
    LRest := LLine;
    LCondition := '';
    LNegated := False;
    if (LowerCase(Copy(LRest, 1, 3)) = 'if ') then
    begin
      P := Pos(':', LRest);
      if P = 0 then
      begin
        AddError(Result, Format('line %d: "if" needs a colon (if delphi: net)', [I + 1]));
        Continue;
      end;
      LCondition := LowerCase(Trim(Copy(LRest, 4, P - 4)));
      LRest := Trim(Copy(LRest, P + 1, MaxInt));
      if Copy(LCondition, 1, 4) = 'not ' then
      begin
        LNegated := True;
        LCondition := Trim(Copy(LCondition, 5, MaxInt));
      end;
      if (LCondition = '') or (LRest = '') then
      begin
        AddError(Result, Format('line %d: the condition or the step is missing', [I + 1]));
        Continue;
      end;
    end;
    P := Pos(' ', LRest);
    if P = 0 then
    begin
      LWord := LRest;
      LRest := '';
    end
    else
    begin
      LWord := Copy(LRest, 1, P - 1);
      LRest := Trim(Copy(LRest, P + 1, MaxInt));
    end;
    LStep.Verb := LowerCase(LWord);
    LStep.Arg := LRest;
    LStep.Condition := LCondition;
    LStep.Negated := LNegated;
    SetLength(Result.Steps, Length(Result.Steps) + 1);
    Result.Steps[High(Result.Steps)] := LStep;
  end;
end;

function StepApplies(const AStep: TFlowStep; const ATags: array of string): Boolean;
var
  I: Integer;
  LHas: Boolean;
begin
  if AStep.Condition = '' then
    Exit(True);
  LHas := False;
  for I := 0 to High(ATags) do
    if ATags[I] = AStep.Condition then
      LHas := True;
  Result := LHas <> AStep.Negated;
end;

function ExpandFlowText(const AText: string; const ANames, AValues: array of string): string;
var
  I, J, K: Integer;
  LName: string;
  LFound: Boolean;
begin
  Result := '';
  I := 1;
  while I <= Length(AText) do
  begin
    if AText[I] = '{' then
    begin
      J := I + 1;
      while (J <= Length(AText)) and (AText[J] <> '}') and (AText[J] <> '{') do
        Inc(J);
      if (J <= Length(AText)) and (AText[J] = '}') then
      begin
        LName := LowerCase(Copy(AText, I + 1, J - I - 1));
        LFound := False;
        for K := 0 to High(ANames) do
          if (LowerCase(ANames[K]) = LName) and (K <= High(AValues)) then
          begin
            Result := Result + AValues[K];
            LFound := True;
            Break;
          end;
        if not LFound then
          Result := Result + Copy(AText, I, J - I + 1);
        I := J + 1;
        Continue;
      end;
    end;
    Result := Result + AText[I];
    Inc(I);
  end;
end;

function FlowGuiPlan(const AFlow: TFlow): TFlowGuiPlan;
var
  I: Integer;
  LStep: TFlowStep;
begin
  Result := Default(TFlowGuiPlan);
  for I := 0 to High(AFlow.Steps) do
  begin
    LStep := AFlow.Steps[I];
    if LStep.Verb = 'run' then
    begin
      if LStep.Arg <> '' then
      begin
        SetLength(Result.Runs, Length(Result.Runs) + 1);
        Result.Runs[High(Result.Runs)] := LStep.Arg;
      end;
    end
    else if LStep.Verb = 'goto' then
      Result.GotoPlace := LStep.Arg
    else if LStep.Verb = 'delay' then
      Result.DelayMs := StrToIntDef(LStep.Arg, 0)
    else if LStep.Verb = 'quit' then
      Result.Quit := True
    else if (Pos('.', LStep.Verb) > 1) and (LStep.Arg = '') then
    begin
      // a command written as it is: pe.delphi
      SetLength(Result.Runs, Length(Result.Runs) + 1);
      Result.Runs[High(Result.Runs)] := LStep.Verb;
    end;
  end;
end;

end.
