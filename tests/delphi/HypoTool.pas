// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HypoTool;
{$MODE DELPHIUNICODE}
// HypoTool: checks of the hypothesis engine (NativeLens.Hypotheses) with made-up facts; nothing is read from a file except the stored states.
// HypoTool            runs the checks, prints one line per check and the number of failures (exit code 0 = all passed)
// HypoTool --show     prints the report of a made-up injector, as text and as JSON
uses SysUtils, Classes, fpjson, jsonparser, NativeLens.Hypotheses;

var
  Failures, Checks: Integer;

procedure Check(const AName: string; const ACondition: Boolean; const ADetail: string = '');
begin
  Inc(Checks);
  if ACondition then
    WriteLn('ok    ', AName)
  else
  begin
    Inc(Failures);
    WriteLn('FAIL  ', AName, '  ', ADetail);
  end;
end;

function Find(const AHyps: THypotheses; const AId: string): Integer;
var
  I: Integer;
begin
  for I := 0 to High(AHyps) do
    if AHyps[I].Id = AId then
      Exit(I);
  Result := -1;
end;

function ConfOf(const AHyps: THypotheses; const AId: string): string;
var
  I: Integer;
begin
  I := Find(AHyps, AId);
  if I < 0 then
    Result := 'none'
  else
    Result := ConfidenceName(AHyps[I].Confidence);
end;

function CountDirection(const AHyp: THypothesis; const ADirection: TEvidenceDirection): Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(AHyp.Evidence) do
    if AHyp.Evidence[I].Direction = ADirection then
      Inc(Result);
end;

procedure AddInjector(const E: THypothesisEngine);
begin
  E.AddFact(fsCapability, 'cap.injection.thread-hijacking', 'Thread hijacking', 'imports: SuspendThread, SetThreadContext, ResumeThread', 2);
end;

procedure TestSlug;
begin
  Check('slug of a capability name', TagSlug('Hides its window') = 'hides-its-window');
  Check('slug drops punctuation', TagSlug('Allocates and re-protects memory (shellcode loader shape)') = 'allocates-and-re-protects-memory-shellcode-loader-shape');
  Check('slug of ".NET dynamic code"', TagSlug('.NET dynamic code') = 'net-dynamic-code');
end;

procedure TestOneKindStaysLow;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'imports', 1);
    E.AddFact(fsCapability, 'cap.anti-analysis.enumerates-processes', 'Enumerates processes', 'imports', 1);
    E.AddFact(fsCapability, 'cap.execution.resolves-apis-at-run-time', 'Resolves APIs at run time', 'imports', 1);
    H := E.Evaluate;
    Check('imports alone: injection is found', Find(H, 'process-injection') >= 0);
    Check('imports alone: confidence stays low', ConfOf(H, 'process-injection') = 'low', ConfOf(H, 'process-injection'));
    if Find(H, 'process-injection') >= 0 then
      Check('imports alone: missing evidence is listed', CountDirection(H[Find(H, 'process-injection')], edMissing) >= 1);
  finally
    E.Free;
  end;
end;

procedure TestMoreKindsRaise;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'imports', 1);
    E.AddFact(fsStructure, 'struct.rwx-section', 'Section .text is writable and executable', '.text', 1);
    H := E.Evaluate;
    Check('two kinds: medium at most', ConfOf(H, 'process-injection') = 'medium', ConfOf(H, 'process-injection'));
    E.AddFact(fsPacker, 'pack.upx', 'Packed with UPX', 'sections UPX0/UPX1', 1);
    E.AddFact(fsCapability, 'cap.anti-analysis.enumerates-processes', 'Enumerates processes', 'imports', 1);
    E.AddFact(fsCapability, 'cap.execution.resolves-apis-at-run-time', 'Resolves APIs at run time', 'imports', 1);
    H := E.Evaluate;
    Check('packer and its sections are one kind: still medium', ConfOf(H, 'process-injection') = 'medium', ConfOf(H, 'process-injection'));
    E.AddFact(fsTimeline, 'time.forged', 'The compile time 1970-01-01 is before any PE toolchain existed', 'file header', 1);
    H := E.Evaluate;
    Check('a third independent kind and enough points: high', ConfOf(H, 'process-injection') = 'high', ConfOf(H, 'process-injection'));
  finally
    E.Free;
  end;
end;

// the machine code of the program calls what the import table only names: a second kind of evidence for the same observation (no second set of points), and it is
// said to be read in the code, not observed
procedure TestCodeEvidence;
var
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
  LText: string;
  LHasCodeText, LHasObservedText: Boolean;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'imports', 1);
    H := E.Evaluate;
    Check('code: before, imports alone stay low', ConfOf(H, 'process-injection') = 'low', ConfOf(H, 'process-injection'));
    I := Find(H, 'process-injection');
    if I >= 0 then
      LText := IntToStr(H[I].Score)
    else
      LText := '';
    E.AddFact(fsCode, 'cap.injection.thread-hijacking', 'Thread hijacking (followed in the code of the program)', 'code of the program: SuspendThread', 3);
    H := E.Evaluate;
    I := Find(H, 'process-injection');
    Check('code: the hypothesis is still there', I >= 0);
    if I >= 0 then
    begin
      Check('code: a direct fact of a second kind: high', ConfOf(H, 'process-injection') = 'high', ConfOf(H, 'process-injection'));
      // the direct fact carries the core with 5 points; the import fact of the same capability is used up with it (5 + 2 for the debug privilege, not 5 + 2 + 2)
      Check('code: the same capability is counted once (5 + 2)', H[I].Score = 7, IntToStr(H[I].Score) + ' (before: ' + LText + ')');
      LHasCodeText := Pos('followed in the machine code of the program', H[I].Basis) > 0;
      LHasObservedText := Pos('Part of it was observed', H[I].Basis) > 0;
      Check('code: the basis says that the code was followed', LHasCodeText, H[I].Basis);
      Check('code: the basis does not say that it was observed', not LHasObservedText, H[I].Basis);
      Check('code: the run time is still missing', CountDirection(H[I], edMissing) >= 1);
    end;
  finally
    E.Free;
  end;
  // a level 1 capability that the code calls is strength 2: two kinds, medium at most
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCode, 'cap.injection.thread-hijacking', 'Thread hijacking (followed in the code of the program)', 'code of the program: SuspendThread', 2);
    H := E.Evaluate;
    Check('code: strength 2 from the code and 2 from the imports: medium at most', Ord(H[Find(H, 'process-injection')].Confidence) <= Ord(hcMedium), ConfOf(H, 'process-injection'));
  finally
    E.Free;
  end;
end;

procedure TestDirectFactAllowsHighWithTwoKinds;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    // the run time side reports the same capability, with strength 3: it carries the core and the static fact is the same evidence a second time
    E.AddFact(fsCapability, 'cap.injection.writes-into-another-process-and-starts-code-there', 'Writes into another process', 'imports', 2);
    E.AddFact(fsRuntime, 'cap.injection.writes-into-another-process-and-starts-code-there', 'WriteProcessMemory and CreateRemoteThread into PID 4242', 'ETW', 3);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'imports', 1);
    H := E.Evaluate;
    Check('observed behaviour: high with two kinds', ConfOf(H, 'process-injection') = 'high', ConfOf(H, 'process-injection'));
    if Find(H, 'process-injection') >= 0 then
    begin
      Check('observed behaviour: no "not seen at run time" entry', CountDirection(H[Find(H, 'process-injection')], edMissing) = 0);
      Check('observed behaviour: the static fact adds no points (5 + 2)', H[Find(H, 'process-injection')].Score = 7, IntToStr(H[Find(H, 'process-injection')].Score));
    end;
  finally
    E.Free;
  end;
end;

procedure TestTrustedSignatureSpeaksAgainst;
var
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'imports', 1);
    E.AddFact(fsStructure, 'struct.rwx-section', 'Section .text is writable and executable', '.text', 1);
    E.AddFact(fsSignature, 'sig.trusted', 'Signed by Example Corp, the signature is trusted', 'certificate table', 2);
    H := E.Evaluate;
    I := Find(H, 'process-injection');
    Check('trusted signature: the hypothesis is still listed', I >= 0);
    if I >= 0 then
    begin
      Check('trusted signature: below medium', Ord(H[I].Confidence) <= Ord(hcLow), ConfOf(H, 'process-injection'));
      Check('trusted signature: one piece of evidence against', CountDirection(H[I], edAgainst) = 1);
    end;
  finally
    E.Free;
  end;
end;

procedure TestInformationOnly;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsCapability, 'cap.injection.thread-hijacking', 'Thread hijacking (stub of the packer)', 'imports', 0);
    E.AddFact(fsCapability, 'cap.persistence.registry-autorun', 'Registry autorun', 'imports', 0);
    H := E.Evaluate;
    Check('information only creates no hypothesis', Length(H) = 0, IntToStr(Length(H)));
  finally
    E.Free;
  end;
end;

procedure TestNoDoubleCounting;
var
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
begin
  E := THypothesisEngine.Create;
  try
    // the shadow copy fact is the core of the ransomware rule and also fits a support item: it must count once
    E.AddFact(fsCapability, 'cap.crypto.deletes-shadow-copies', 'Deletes shadow copies', 'strings: vssadmin', 2);
    H := E.Evaluate;
    I := Find(H, 'ransomware');
    Check('shadow copies: ransomware is found', I >= 0);
    if I >= 0 then
      Check('a fact counts once (score 2)', H[I].Score = 2, IntToStr(H[I].Score));
  finally
    E.Free;
  end;
end;

procedure TestSameFactTwice;
var
  E: THypothesisEngine;
  A, B: string;
begin
  E := THypothesisEngine.Create;
  try
    A := E.AddFact(fsCapability, 'cap.network.listens-for-connections', 'Listens for connections', 'imports', 1);
    B := E.AddFact(fsCapability, 'cap.network.listens-for-connections', 'Listens for connections', 'imports', 2);
    Check('the same fact twice is one fact', (A = B) and (E.FactCount = 1));
    Check('the stronger strength stands', E.Fact(0).Strength = 2);
  finally
    E.Free;
  end;
end;

procedure TestUnpackedSpeaksAgainstHidden;
var
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
begin
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsPacker, 'pack.upx', 'Packed with UPX', 'sections UPX0/UPX1', 1);
    E.AddFact(fsStructure, 'struct.high-entropy-section', 'Section UPX1 has high entropy', 'UPX1', 1);
    E.AddFact(fsPacker, 'unpack.static', 'Unpacked without running it: 757762 bytes', 'UPX1', 2);
    H := E.Evaluate;
    I := Find(H, 'hidden-content');
    Check('packed and unpacked: listed', I >= 0);
    if I >= 0 then
      Check('packed and unpacked: one piece against', CountDirection(H[I], edAgainst) = 1);
  finally
    E.Free;
  end;
end;

procedure TestSignatureTampering;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsSignature, 'sig.invalid-digest', 'The digest in the signature of Example Corp differs from the file', 'certificate table', 3);
    E.AddFact(fsTimeline, 'time.edited', 'The debug directory time stamp differs from the header', 'debug directory', 1);
    H := E.Evaluate;
    Check('proven broken signature: tampering found', Find(H, 'signature-tampering') >= 0);
    Check('proven broken signature with a second kind: high', ConfOf(H, 'signature-tampering') = 'high', ConfOf(H, 'signature-tampering'));
  finally
    E.Free;
  end;
  // the signature alone: a checked fact is no guess
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsSignature, 'sig.invalid-digest', 'The digest in the signature of Example Corp differs from the file', 'certificate table', 3);
    H := E.Evaluate;
    Check('proven broken signature alone is not capped at low', ConfOf(H, 'signature-tampering') <> 'low', ConfOf(H, 'signature-tampering'));
  finally
    E.Free;
  end;
  // a program without a DOS header inside the file
  E := THypothesisEngine.Create;
  try
    AddEmbeddedFacts(E, 0, '', 0, '', 1, 'offset 5000: x64 EXE, DOS header wiped');
    H := E.Evaluate;
    Check('program without DOS header: hidden-program found', Find(H, 'hidden-program') >= 0);
    Check('program without DOS header alone: at least medium', (ConfOf(H, 'hidden-program') = 'medium') or (ConfOf(H, 'hidden-program') = 'high'), ConfOf(H, 'hidden-program'));
    E.AddFact(fsStructure, 'struct.high-entropy-section', 'Section .x has high entropy', 'section table', 1);
    H := E.Evaluate;
    Check('program without DOS header plus an encrypted section: high', ConfOf(H, 'hidden-program') = 'high', ConfOf(H, 'hidden-program'));
  finally
    E.Free;
  end;
  // compiled JavaScript inside a program
  E := THypothesisEngine.Create;
  try
    AddEmbeddedFacts(E, 0, '', 0, '', 0, '', 1, 'offset 41737, 3265680 bytes: V8 code cache');
    E.AddFact(fsString, 'str.url', 'a web address', 'strings', 1);
    E.AddFact(fsCapability, 'cap.collection.reads-browser-data', 'It reads browser data', 'imports', 2);
    H := E.Evaluate;
    Check('V8 code cache inside: hidden-script found', Find(H, 'hidden-script') >= 0);
    Check('V8 code cache with collection and an address: at least medium', (ConfOf(H, 'hidden-script') = 'medium') or (ConfOf(H, 'hidden-script') = 'high'), ConfOf(H, 'hidden-script'));
  finally
    E.Free;
  end;
  // encrypted stretch of the file plus encrypted section: packed
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsCapability, 'cap.loader.region-of-encrypted-or-compressed-data', 'Region of encrypted data', 'file', 1);
    E.AddFact(fsStructure, 'struct.high-entropy-section', 'Section .bdata (8,00) has high entropy', 'section table', 1);
    E.AddFact(fsStructure, 'struct.odd-section-names', 'Non-standard section name', 'section table', 1);
    E.AddFact(fsTimeline, 'time.none', 'The file header has no time stamp', 'file header', 1);
    H := E.Evaluate;
    Check('region plus encrypted section plus odd name plus no time stamp (the Emotet shape): hidden content at least medium', (ConfOf(H, 'hidden-content') = 'medium') or (ConfOf(H, 'hidden-content') = 'high'), ConfOf(H, 'hidden-content'));
  finally
    E.Free;
  end;
end;

procedure TestOrder;
var
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
  LSorted: Boolean;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.persistence.registry-autorun', 'Registry autorun', 'imports', 2);
    E.AddFact(fsCapability, 'cap.collection.keyboard-capture', 'Keyboard capture', 'imports', 2);
    E.AddFact(fsCapability, 'cap.network.sends-data-to-chat-and-web-services', 'Sends data to chat and web services', 'strings', 2);
    E.AddFact(fsStructure, 'struct.rwx-section', 'Section .text is writable and executable', '.text', 1);
    H := E.Evaluate;
    LSorted := True;
    for I := 1 to High(H) do
      if Ord(H[I - 1].Confidence) < Ord(H[I].Confidence) then
        LSorted := False;
    Check('the most certain hypothesis comes first', LSorted and (Length(H) >= 3));
  finally
    E.Free;
  end;
end;

procedure TestJson;
var
  E: THypothesisEngine;
  H: THypotheses;
  LText: string;
  LData: TJSONData;
  LRoot: TJSONObject;
begin
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Quote " backslash \ tab ' + #9 + ' control ' + #1 + ' umlaut ä', 'imports', 1);
    H := E.Evaluate;
    LText := HypothesesJson(E, H, 'abc123');
    try
      LData := GetJSON(LText);
    except
      on Ex: Exception do
      begin
        Check('the JSON parses', False, Ex.Message);
        Exit;
      end;
    end;
    try
      LRoot := LData as TJSONObject;
      Check('the JSON parses', True);
      Check('schema name', LRoot.Get('schema', '') = HypothesesSchemaName);
      Check('hypotheses array', LRoot.Arrays['hypotheses'].Count = Length(H));
      Check('facts array', LRoot.Arrays['facts'].Count = E.FactCount);
    finally
      LData.Free;
    end;
    Check('the text report names the hypothesis', Pos('Places code into other processes', HypothesesText(E, H)) > 0);
  finally
    E.Free;
  end;
end;

procedure TestStore;
var
  LFolder: string;
  E: THypothesisEngine;
  H: THypotheses;
  I: Integer;
begin
  LFolder := IncludeTrailingPathDelimiter(GetTempDir) + 'hypo-test-' + IntToStr(GetProcessID);
  E := THypothesisEngine.Create;
  try
    AddInjector(E);
    H := E.Evaluate;
    Check('store: nothing stored yet, state is open', (Length(H) > 0) and (H[0].State = hsOpen));
    Check('store: write a decision', StoreAnalystState(LFolder, 'ABCDEF0123', 'process-injection', hsRejected, 'It is the debugger of ' + #10 + 'the team' + #9 + 'tab'));
    ApplyStoredStates(H, LFolder, 'abcdef0123');
    I := Find(H, 'process-injection');
    Check('store: state comes back (the key is not case sensitive)', (I >= 0) and (H[I].State = hsRejected));
    Check('store: the note comes back with line break and tab', (I >= 0) and (H[I].Note = 'It is the debugger of ' + #10 + 'the team' + #9 + 'tab'), H[I].Note);
    Check('store: reset to open without a note removes the line', StoreAnalystState(LFolder, 'abcdef0123', 'process-injection', hsOpen, ''));
    ApplyStoredStates(H, LFolder, 'abcdef0123');
    Check('store: open again', H[I].State = hsOpen);
    Check('store: a key with path characters writes nowhere', not StoreAnalystState(LFolder, '..\..\', 'process-injection', hsConfirmed, 'x'));
  finally
    E.Free;
    DeleteFile(IncludeTrailingPathDelimiter(LFolder) + 'abcdef0123.hyp');
    RemoveDir(LFolder);
  end;
end;

procedure TestRulesAreWellFormed;
var
  I: Integer;
  LSeen: string;
begin
  LSeen := '|';
  for I := 0 to HypothesisRuleCount - 1 do
  begin
    Check('rule id is unique: ' + HypothesisRuleId(I), Pos('|' + HypothesisRuleId(I) + '|', LSeen) = 0);
    LSeen := LSeen + HypothesisRuleId(I) + '|';
  end;
end;

procedure Show;
var
  E: THypothesisEngine;
  H: THypotheses;
begin
  E := THypothesisEngine.Create;
  try
    E.AddFact(fsCapability, 'cap.injection.writes-into-another-process-and-starts-code-there', 'Writes into another process and starts code there', 'imports: WriteProcessMemory, CreateRemoteThread', 2);
    E.AddFact(fsCapability, 'cap.privilege.debug-privilege', 'Debug privilege', 'strings: sedebugprivilege', 1);
    E.AddFact(fsCapability, 'cap.anti-analysis.enumerates-processes', 'Enumerates processes', 'imports: CreateToolhelp32Snapshot', 1);
    E.AddFact(fsStructure, 'struct.rwx-section', 'Section .text is writable and executable', '.text', 1);
    E.AddFact(fsPacker, 'pack.upx', 'Packed with UPX', 'sections UPX0, UPX1', 1);
    E.AddFact(fsCapability, 'cap.persistence.registry-autorun', 'Registry autorun', 'strings: \currentversion\run', 2);
    H := E.Evaluate;
    Write(HypothesesText(E, H));
    WriteLn;
    Write(HypothesesJson(E, H, 'example'));
  finally
    E.Free;
  end;
end;

begin
  if (ParamCount > 0) and (ParamStr(1) = '--show') then
  begin
    Show;
    Exit;
  end;
  TestSlug;
  TestOneKindStaysLow;
  TestMoreKindsRaise;
  TestDirectFactAllowsHighWithTwoKinds;
  TestCodeEvidence;
  TestTrustedSignatureSpeaksAgainst;
  TestInformationOnly;
  TestNoDoubleCounting;
  TestSameFactTwice;
  TestUnpackedSpeaksAgainstHidden;
  TestSignatureTampering;
  TestOrder;
  TestJson;
  TestStore;
  TestRulesAreWellFormed;
  WriteLn;
  WriteLn(Checks, ' checks, ', Failures, ' failed');
  if Failures > 0 then
    Halt(1);
end.
