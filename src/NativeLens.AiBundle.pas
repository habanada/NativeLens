// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.AiBundle;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The entry file for an outside reader (a person or a language model) of everything that NativeLens found about one file: the facts of the PE analysis, what the tool
// concludes from them (with the evidence), the imports by what they are used for, and the reading of the code (see NativeLens.Pseudo.Export), in one text with an order:
// first who the file is, then what it can do, then how it is built, then what the code does, and at the end what the text cannot say. The text is made from the other
// result files of the same run (the parts that are not there are left out and said so); nothing is read from the file itself and nothing is run.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TAiImportModule = record
    Name: string;
    Functions: TArray<string>;
  end;

  TAiReportInput = record
    // the name of the file and the kind that NativeLens gave it ("C/C++ (Microsoft), x64")
    Name: string;
    Kind: string;
    // the other result files of the run; '' when the step did not run
    PeReportMd: string;
    HypothesesTxt: string;
    YaraTxt: string;
    // the texts of the header of an NSIS installer (the step nsis, <name>.nsis.txt); '' when the file is no NSIS installer
    NsisTxt: string;
    // the findings of the step installer (<name>.installer.txt): the family, where the stub ends and the payload starts, the pieces; '' when the file is no installer
    InstallerTxt: string;
    // the texts that the step decrypt-strings made readable (<name>.strings.txt), and how much the tool could see (NativeLens.Visibility); '' when not made
    StringsTxt: string;
    VisibilityTxt: string;
    // the files of the AI export of the code (NativeLens.Pseudo.Export); '' when the code was not read
    Facts: string;
    Triage: string;
    Telling: string;
    Unresolved: string;
    // the reading of a .NET assembly (NetAiSummary of NativeLens.NetAnalysis: findings, hidden files, capabilities of the IL); '' when the file is no .NET assembly or the net step did not run
    NetSummary: string;
    // the text blocks of the file that decode to bytes (step blobs, <name>.blobs.txt); '' when there are none or the step did not run
    BlobsTxt: string;
    // imports-called.txt of the export: the imports that the code of the program calls
    ImportsCalled: string;
    // all imports of the file (module and function names)
    Imports: TArray<TAiImportModule>;
    // the names of the files that are next to this text, with a line about each ("routines-01.pas: ...")
    FolderName: string;
    FileNotes: TArray<string>;
  end;

function BuildAiReport(const AInput: TAiReportInput): string;
// The imports that imports-called.txt names, grouped by use
function CalledImportsText(const AImportsCalled: string): string;
// The imports grouped by what they are used for, as text lines
function ImportGroupsText(const AImports: TArray<TAiImportModule>): string;
// the text of a "## heading" part of a Markdown text, without the heading line; '' if there is none
function MarkdownSection(const AMarkdown, AHeading: string): string;
// the names of the standard files of the code export, and a line that says what a file is
function AiFileNames: TArray<string>;
function AiFileNote(const AName: string): string;

implementation

type
  TGroupRule = record
    Group: string;
    // a function whose lower case name starts with one of these (separated by |) belongs to the group; the first group that matches wins
    Prefixes: string;
  end;

const
  Groups: array[0..11] of TGroupRule = (
    (Group: 'Dynamic loading of code'; Prefixes: 'loadlibrary|getprocaddress|ldrloaddll|ldrgetprocedureaddress|getmodulehandle|freelibrary'),
    (Group: 'Anti-analysis'; Prefixes: 'isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|outputdebugstring|ntsetinformationthread|debugactiveprocess|queryperformancecounter'),
    (Group: 'Process and thread control'; Prefixes: 'createprocess|openprocess|terminateprocess|createthread|createremotethread|resumethread|suspendthread|setthreadcontext|getthreadcontext|shellexecute|winexec|createtoolhelp32snapshot|process32|thread32|module32|queueuserapc|createmutex|openmutex|ntcreatethread|rtlcreateuserthread'),
    (Group: 'Memory of this or other processes'; Prefixes: 'virtualalloc|virtualprotect|virtualfree|virtualqueryex|writeprocessmemory|readprocessmemory|ntallocatevirtualmemory|ntwritevirtualmemory|ntprotectvirtualmemory|mapviewoffile|ntmapviewofsection|flushinstructioncache'),
    (Group: 'Registry'; Prefixes: 'reg'),
    (Group: 'Services, privileges, accounts'; Prefixes: 'openscmanager|createservice|startservice|openservice|controlservice|deleteservice|adjusttokenprivileges|openprocesstoken|lookupprivilegevalue|impersonate|logonuser|getusername|netuser|netshare|netlocalgroup'),
    (Group: 'Network'; Prefixes: 'wsastartup|wsasocket|wsasend|wsarecv|socket|connect|send|recv|bind|listen|accept|gethostby|getaddrinfo|inet_|internet|http|winhttp|urldownload|dnsquery|ioctlsocket|closesocket|getsockname|gethostname|netbios'),
    (Group: 'Cryptography'; Prefixes: 'crypt|bcrypt|ncrypt|cert|rtldecompress|rtlcompress'),
    (Group: 'Keyboard, mouse, windows, screen, clipboard'; Prefixes: 'getasynckeystate|getkeystate|setwindowshook|keybd_event|mouse_event|sendinput|getforegroundwindow|getwindowtext|findwindow|getclipboard|openclipboard|setclipboard|bitblt|stretchblt|getdc|getdibits|createcompatible|getcursorpos|registerhotkey|postmessage|sendmessage|enumwindows|getwindowrect|showwindow|createwindow|getmessage|dispatchmessage|mapvirtualkey|messagebox'),
    (Group: 'Files and folders'; Prefixes: 'createfile|readfile|writefile|deletefile|copyfile|movefile|findfirstfile|findnextfile|getfileattributes|setfileattributes|getfilesize|createdirectory|removedirectory|gettemppath|gettempfilename|getfullpathname|flushfilebuffers|setfilepointer|setendoffile|getfiletime|setfiletime|createfilemapping|shgetfolderpath|shgetknownfolderpath|shfileoperation|getmodulefilename'),
    (Group: 'System information'; Prefixes: 'getcomputername|getversion|getsysteminfo|getnativesysteminfo|getwindowsdirectory|getsystemdirectory|globalmemorystatus|getdisk|getvolumeinformation|gettickcount|getsystemtime|getlocaltime|getlogicaldrives|getdrivetype|getenvironmentvariable|expandenvironmentstrings|getcommandline|getcurrentdirectory|getuserdefault|getkeyboardlayout|getsystemmetrics|sysallocstring'),
    (Group: 'Exit, errors, other plumbing'; Prefixes: 'exitprocess|exitthread|raiseexception|setunhandledexceptionfilter|getlasterror|setlasterror|sleep|closehandle|waitforsingleobject|waitformultipleobjects'));

  StructureHeadings: array[0..3] of string = ('Sections', 'Embedded files', 'Time stamps', 'Data directories');

function AiFileNames: TArray<string>;
begin
  Result := TArray<string>.Create('facts.txt', 'triage.md', 'telling-strings.txt', 'string-xrefs.txt', 'callgraph.txt', 'unresolved.txt', 'imports-called.txt', 'routine-list.txt',
    'index.jsonl', 'README.md');
end;

function AiFileNote(const AName: string): string;
begin
  Result := '';
  if AName = 'facts.txt' then Result := '`facts.txt` - hash, size and the numbers of the code reading'
  else if AName = 'triage.md' then Result := '`triage.md` - the routines to read first, with the reason'
  else if AName = 'telling-strings.txt' then Result := '`telling-strings.txt` - urls, paths, commands, key words in the code, with the routines that point to them'
  else if AName = 'string-xrefs.txt' then Result := '`string-xrefs.txt` - every string of the code (ascii or wide) and the routines that point to it'
  else if AName = 'callgraph.txt' then Result := '`callgraph.txt` - for every routine of the program: what it calls, which imports, who calls it'
  else if AName = 'unresolved.txt' then Result := '`unresolved.txt` - calls that have no name (function pointers) and the routines that look up functions at run time'
  else if AName = 'imports-called.txt' then Result := '`imports-called.txt` - the imports that the code of the program calls, with the number of call sites'
  else if AName = 'routine-list.txt' then Result := '`routine-list.txt` - every routine of the file with its scope (program or library), size and confidence'
  else if AName = 'index.jsonl' then Result := '`index.jsonl` - one JSON object per routine (calls, strings, quality), for search with jq or ripgrep'
  else if AName = 'README.md' then Result := '`README.md` - how to read the code export';
end;

function CapText(const AText: string; const AMax: Integer; const AHint: string): string;
var
  LCut: Integer;
begin
  Result := AText;
  if Length(Result) <= AMax then
    Exit;
  LCut := AMax;
  while (LCut > 1) and (Result[LCut] <> #10) do
    Dec(LCut);
  if LCut < 2 then
    LCut := AMax;
  Result := Copy(Result, 1, LCut) + #10 + '[... ' + IntToStr(Length(AText) - LCut) + ' more characters: ' + AHint + ']' + #10;
end;

function NormalizeLines(const AText: string): string;
begin
  Result := StringReplace(StringReplace(AText, #13#10, #10, [rfReplaceAll]), #13, #10, [rfReplaceAll]);
end;

function MarkdownSection(const AMarkdown, AHeading: string): string;
var
  LLines: TStringList;
  I: Integer;
  LIn: Boolean;
begin
  Result := '';
  LLines := TStringList.Create;
  try
    LLines.Text := NormalizeLines(AMarkdown);
    LIn := False;
    for I := 0 to LLines.Count - 1 do
    begin
      if Copy(LLines[I], 1, 3) = '## ' then
      begin
        if LIn then
          Break;
        LIn := SameText(Trim(Copy(LLines[I], 4, MaxInt)), AHeading);
        Continue;
      end;
      if LIn and (LLines[I] = '---') then
        Break;
      if LIn then
        Result := Result + LLines[I] + #10;
    end;
  finally
    LLines.Free;
  end;
  Result := Trim(Result);
end;

// the part before the first "## " heading
function MarkdownHead(const AMarkdown: string): string;
var
  LLines: TStringList;
  I: Integer;
begin
  Result := '';
  LLines := TStringList.Create;
  try
    LLines.Text := NormalizeLines(AMarkdown);
    for I := 0 to LLines.Count - 1 do
    begin
      if Copy(LLines[I], 1, 3) = '## ' then
        Break;
      Result := Result + LLines[I] + #10;
    end;
  finally
    LLines.Free;
  end;
  Result := Trim(Result);
end;

function GroupOfFunction(const AName: string): Integer;
var
  I, P: Integer;
  LLower, LRest, LPart: string;
begin
  Result := -1;
  LLower := LowerCase(AName);
  // the A and W forms and the leading underscore do not matter
  while (LLower <> '') and (LLower[1] = '_') do
    Delete(LLower, 1, 1);
  for I := Low(Groups) to High(Groups) do
  begin
    LRest := Groups[I].Prefixes;
    while LRest <> '' do
    begin
      P := Pos('|', LRest);
      if P = 0 then
      begin
        LPart := LRest;
        LRest := '';
      end
      else
      begin
        LPart := Copy(LRest, 1, P - 1);
        LRest := Copy(LRest, P + 1, MaxInt);
      end;
      if (LPart <> '') and (Copy(LLower, 1, Length(LPart)) = LPart) then
        Exit(I);
    end;
  end;
end;

function ImportGroupsText(const AImports: TArray<TAiImportModule>): string;
var
  LLists: array[0..High(Groups)] of TStringList;
  LOther, LModules: TStringList;
  I, J, G, LTotal: Integer;
  LName: string;
begin
  Result := '';
  for G := Low(Groups) to High(Groups) do
  begin
    LLists[G] := TStringList.Create;
    LLists[G].Sorted := True;
    LLists[G].Duplicates := dupIgnore;
  end;
  LOther := TStringList.Create;
  LOther.Sorted := True;
  LOther.Duplicates := dupIgnore;
  LModules := TStringList.Create;
  try
    LTotal := 0;
    for I := 0 to High(AImports) do
    begin
      LModules.Add(AImports[I].Name + ' (' + IntToStr(Length(AImports[I].Functions)) + ')');
      for J := 0 to High(AImports[I].Functions) do
      begin
        Inc(LTotal);
        LName := AImports[I].Functions[J];
        G := GroupOfFunction(LName);
        if G >= 0 then
          LLists[G].Add(LName)
        else
          LOther.Add(LName);
      end;
    end;
    Result := IntToStr(LTotal) + ' imported functions from ' + IntToStr(Length(AImports)) + ' module(s): ';
    for I := 0 to LModules.Count - 1 do
    begin
      if I > 0 then
        Result := Result + ', ';
      Result := Result + LModules[I];
    end;
    Result := Result + #10 + #10;
    for G := Low(Groups) to High(Groups) do
      if LLists[G].Count > 0 then
      begin
        Result := Result + '- **' + Groups[G].Group + '** (' + IntToStr(LLists[G].Count) + '): ';
        for J := 0 to LLists[G].Count - 1 do
        begin
          if J >= 40 then
          begin
            Result := Result + ', ... (+' + IntToStr(LLists[G].Count - 40) + ')';
            Break;
          end;
          if J > 0 then
            Result := Result + ', ';
          Result := Result + LLists[G][J];
        end;
        Result := Result + #10;
      end;
    Result := Result + '- Other (' + IntToStr(LOther.Count) + '): ';
    for J := 0 to LOther.Count - 1 do
    begin
      if J >= 25 then
      begin
        Result := Result + ', ... (+' + IntToStr(LOther.Count - 25) + ')';
        Break;
      end;
      if J > 0 then
        Result := Result + ', ';
      Result := Result + LOther[J];
    end;
    Result := Result + #10;
    if LTotal < 40 then
      Result := Result + #10 + 'Few imports: a program with so few imports often looks up the rest at run time (LoadLibrary / GetProcAddress) or is packed.' + #10;
  finally
    for G := Low(Groups) to High(Groups) do
      LLists[G].Free;
    LOther.Free;
    LModules.Free;
  end;
end;

// the part of the text of the nsis step that says what the script touches ("## Texts that matter"), without the list of all texts behind it
function NsisBrief(const AText: string): string;
var
  LFrom, LTo: Integer;
begin
  LFrom := Pos('## Texts that matter', AText);
  if LFrom = 0 then
    Exit(Trim(AText));
  LTo := Pos('## All texts', AText);
  if LTo <= LFrom then
    LTo := Length(AText) + 1;
  Result := Trim(Copy(AText, 1, Pos(#10, AText + #10) - 1)) + #10 + #10 + Trim(Copy(AText, LFrom, LTo - LFrom));
end;

// the YARA text without the lines of the single matches ("$g1_1 at 0x...: bytes"): the rules and what they say
function YaraBrief(const AText: string): string;
var
  LLines: TStringList;
  I: Integer;
begin
  Result := '';
  LLines := TStringList.Create;
  try
    LLines.Text := NormalizeLines(AText);
    for I := 0 to LLines.Count - 1 do
      if Copy(Trim(LLines[I]), 1, 1) <> '$' then
        Result := Result + LLines[I] + #10;
  finally
    LLines.Free;
  end;
end;

function CalledImportsText(const AImportsCalled: string): string;
var
  LLines: TStringList;
  LModules: TArray<TAiImportModule>;
  I, P: Integer;
  LName: string;
begin
  Result := '';
  SetLength(LModules, 1);
  LModules[0].Name := 'program code';
  LLines := TStringList.Create;
  try
    LLines.Text := NormalizeLines(AImportsCalled);
    for I := 0 to LLines.Count - 1 do
    begin
      if (LLines[I] = '') or (LLines[I][1] = '#') then
        Continue;
      P := Pos(#9, LLines[I]);
      if P > 0 then
        LName := Copy(LLines[I], 1, P - 1)
      else
        LName := LLines[I];
      P := Pos('.', LName);
      if P > 0 then
        LName := Copy(LName, P + 1, MaxInt);
      SetLength(LModules[0].Functions, Length(LModules[0].Functions) + 1);
      LModules[0].Functions[High(LModules[0].Functions)] := LName;
    end;
  finally
    LLines.Free;
  end;
  if Length(LModules[0].Functions) > 0 then
  begin
    Result := ImportGroupsText(LModules);
    // the remark about a short import list is about the whole file, not about this list
    P := Pos(#10 + 'Few imports', Result);
    if P > 0 then
      Result := Trim(Copy(Result, 1, P - 1));
  end;
end;

function FirstLines(const AText: string; const ACount: Integer): string;
var
  LLines: TStringList;
  I: Integer;
begin
  Result := '';
  LLines := TStringList.Create;
  try
    LLines.Text := NormalizeLines(AText);
    for I := 0 to LLines.Count - 1 do
    begin
      if I >= ACount then
      begin
        Result := Result + '[... ' + IntToStr(LLines.Count - ACount) + ' more lines in the file]' + #10;
        Break;
      end;
      Result := Result + LLines[I] + #10;
    end;
  finally
    LLines.Free;
  end;
end;

function BuildAiReport(const AInput: TAiReportInput): string;
var
  LText, LPart: string;
  I: Integer;
  procedure Add(const ALine: string);
  begin
    Result := Result + ALine + #10;
  end;
begin
  Result := '';
  Add('# Analysis of ' + AInput.Name + ' (for an outside reader)');
  Add('');
  Add('Made by NativeLens from the bytes of the file; **nothing was run**. Order of this text: 1 who the file is, 2 what the tool concludes (statements to check, with ' +
    'evidence), 3 how the file is built, 4 what it imports, 5 what the code does, 6 how to ask for more, 7 what this text cannot say.');
  Add('');
  Add('## 1. Identity');
  Add('');
  if AInput.Kind <> '' then
  begin
    Add('Kind: **' + AInput.Kind + '**');
    Add('');
  end;
  LText := MarkdownHead(AInput.PeReportMd);
  if LText <> '' then
  begin
    // the first line is the title of the PE report
    if Copy(LText, 1, 2) = '# ' then
      LText := Trim(Copy(LText, Pos(#10, LText) + 1, MaxInt));
    Add(LText);
    Add('');
  end
  else
    Add('(the PE report was not part of this run)' + #10);
  LPart := MarkdownSection(AInput.PeReportMd, 'What stands out');
  if LPart <> '' then
  begin
    Add('**What stands out**');
    Add('');
    Add(LPart);
    Add('');
  end;
  LPart := MarkdownSection(AInput.PeReportMd, 'Signature');
  if LPart <> '' then
  begin
    Add('**Signature**');
    Add('');
    Add(LPart);
    Add('');
  end;
  if Pos('WARNING', AInput.Facts) > 0 then
  begin
    for I := 0 to 0 do
    begin
      LPart := Copy(AInput.Facts, Pos('WARNING', AInput.Facts), MaxInt);
      LPart := Copy(LPart, 1, Pos(#10, LPart + #10) - 1);
      Add('> **' + LPart + '**');
      Add('');
    end;
  end;

  Add('## 2. What the tool concludes');
  Add('');
  if AInput.HypothesesTxt <> '' then
  begin
    Add('Statements to check, not verdicts. Each has evidence for it (+), what is missing (?) and a confidence that only counts what was read from the file.');
    Add('');
    Add('```text');
    Add(Trim(CapText(NormalizeLines(AInput.HypothesesTxt), 7000, 'hypotheses file')));
    Add('```');
    Add('');
  end
  else
    Add('(no hypotheses were made in this run)' + #10);
  LPart := MarkdownSection(AInput.PeReportMd, 'Capabilities');
  if LPart <> '' then
  begin
    Add('**Capabilities from imports and strings** (hints, legitimate programs use the same functions):');
    Add('');
    Add(Trim(StringReplace(LPart, 'Hints from imports and strings, not a verdict: legitimate programs use the same functions.', '', [])));
    Add('');
  end;
  if AInput.VisibilityTxt <> '' then
  begin
    Add('**How much the tool could see** (a report without a hypothesis is not a statement that the file is harmless; these rows say what was visible):');
    Add('');
    Add('```text');
    Add(Trim(AInput.VisibilityTxt));
    Add('```');
    Add('');
  end;
  if AInput.StringsTxt <> '' then
  begin
    Add('**Texts that the program keeps encrypted** (decrypted from the bytes by trying easy ways; all texts are in the file `decrypted-strings.txt` of this folder; what they say about the behaviour is not decided here):');
    Add('');
    Add('```text');
    Add(Trim(CapText(NormalizeLines(AInput.StringsTxt), 6000, 'strings file')));
    Add('```');
    Add('');
  end;
  if AInput.YaraTxt <> '' then
  begin
    Add('**YARA rules that matched:**');
    Add('');
    Add('```text');
    Add(Trim(CapText(YaraBrief(AInput.YaraTxt), 3500, 'yara file')));
    Add('```');
    Add('');
  end;
  if AInput.InstallerTxt <> '' then
  begin
    Add('**Installer or self-extracting archive** (the stub is the program in front, the payload is what was put behind it; the places are read from the structure of the family where it says "checked"):');
    Add('');
    Add('```text');
    Add(Trim(CapText(NormalizeLines(AInput.InstallerTxt), 3500, 'installer file')));
    Add('```');
    Add('');
  end;
  if AInput.NsisTxt <> '' then
  begin
    Add('**The script of the NSIS installer** (the texts of its header that name addresses, files, plugin calls, commands and registry keys; the commands are not in order, and the files that the installer carries are not unpacked; the file `nsis.txt` of the run has all texts):');
    Add('');
    Add('```text');
    Add(Trim(CapText(NsisBrief(AInput.NsisTxt), 4500, 'nsis file')));
    Add('```');
    Add('');
  end;

  Add('## 3. How the file is built');
  Add('');
  for I := 0 to 3 do
  begin
    LPart := StructureHeadings[I];
    LText := MarkdownSection(AInput.PeReportMd, LPart);
    if LText <> '' then
    begin
      Add('**' + LPart + '**');
      Add('');
      Add(LText);
      Add('');
    end;
  end;

  Add('## 4. Imports by use');
  Add('');
  if Length(AInput.Imports) > 0 then
    Add(ImportGroupsText(AInput.Imports))
  else
    Add('(the imports were not part of this run)');
  Add('');

  Add('## 5. What the code does');
  Add('');
  if AInput.Facts <> '' then
  begin
    Add('The machine code was turned into pseudo-Pascal (a reading, not source). The numbers:');
    Add('');
    Add('```text');
    Add(Trim(NormalizeLines(AInput.Facts)));
    Add('```');
    Add('');
    LPart := CalledImportsText(AInput.ImportsCalled);
    if LPart <> '' then
    begin
      Add('**What the code of the program calls, by use** (only the imports that its routines call; the table above lists all imports of the file):');
      Add('');
      Add(LPart);
      Add('');
    end;
    if AInput.Triage <> '' then
    begin
      Add('**Where to start reading** (the routines with the most system work; the full list is in `triage.md`):');
      Add('');
      Add(Trim(CapText(NormalizeLines(AInput.Triage), 6000, 'triage.md')));
      Add('');
    end;
    if (AInput.Telling <> '') and (Pos(#10, Trim(AInput.Telling)) > 0) then
    begin
      Add('**Telling strings of the code** (with the routines that point to them):');
      Add('');
      Add('```text');
      Add(Trim(FirstLines(AInput.Telling, 50)));
      Add('```');
      Add('');
    end;
    if AInput.Unresolved <> '' then
    begin
      Add('**Calls that have no name** (a program that looks up its functions at run time shows many; the names are then not visible here):');
      Add('');
      Add('```text');
      Add(Trim(FirstLines(AInput.Unresolved, 25)));
      Add('```');
      Add('');
    end;
  end
  else if AInput.NetSummary <> '' then
    Add(Trim(AInput.NetSummary) + #10)
  else
    Add('The code was not read in this run (no `pseudo --ai` step, or the file has no code that could be read).' + #10);
  if Trim(AInput.BlobsTxt) <> '' then
  begin
    Add('**Text blocks that decode to bytes** (a payload kept as text; the decoded bytes of a block are written with `blobs --extract`; "random-looking" means encrypted or compressed with no known header):');
    Add('');
    Add('```text');
    Add(Trim(FirstLines(AInput.BlobsTxt, 40)));
    Add('```');
    Add('');
  end;
  LPart := MarkdownSection(AInput.PeReportMd, 'Interesting strings');
  if LPart <> '' then
  begin
    Add('**Interesting strings found in the whole file** (not only in the code; the score says how telling the kind of string is):');
    Add('');
    Add(Trim(FirstLines(LPart, 40)));
    Add('');
  end;

  Add('## 6. The files next to this text');
  Add('');
  if AInput.FolderName <> '' then
    Add('Folder `' + AInput.FolderName + '`:');
  for I := 0 to High(AInput.FileNotes) do
    Add('- ' + AInput.FileNotes[I]);
  Add('');
  Add('To look closer: name a routine ("show `sub_14002dd30` and its callers"), a string or an import, and read that part of `routines-NN.pas`, `callgraph.txt` or `string-xrefs.txt`.');
  Add('');

  Add('## 7. What this text cannot say');
  Add('');
  Add('- It is a static reading. What a program is able to do is not what it does; nothing here was observed at run time.');
  Add('- The pseudo-Pascal is a reading of machine code, not the original source: names of variables and types are guesses by position (registers, stack slots). A line that says ' +
    '`asm:` is an instruction that was not turned into a statement.');
  Add('- The code export holds the routines of the program, not the run time library of the compiler. The separation is a heuristic; every routine is in `routine-list.txt`.');
  Add('- Texts that a program decrypts at run time, functions it looks up by hash, and code that is packed or generated at run time are not visible. If the file unpacks itself, only the ' +
    'unpacker was read.');
  Add('- Ask for the evidence behind a claim: every statement of this text can be traced to an address, an import or a string in the files next to it.');
end;

end.
