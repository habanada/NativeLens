// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Hypotheses.Collect;

// The facts for the hypothesis engine (NativeLens.Hypotheses), collected from a PE model. Nothing is run; the file is only read. Each part has its own
// try/except: a part that fails leaves its facts out and the others still count (the failure is a fact "note.failed" with strength 0).
//
//   capabilities   FindModelCapabilities: tag cap.<category>.<name> (the slug of the texts), strength = level (0 information, 1 notable, 2 suspicious in combination)
//   kind, packer   ClassifyPeDeep: kind.<language>, pack.<packer>, unpack.static (the packer was undone in memory, so the content could be read)
//   installers     FindInstallers: kind.installer.<name>
//   embedded       FindEmbedded: embed.pe (PE files inside), embed.archive
//   signature      the Windows verdict and the Authenticode table: sig.trusted / sig.unsigned / sig.untrusted / sig.revoked / sig.invalid-digest / sig.appended-data / sig.broken-table
//   time stamps    BuildTimeline: time.forged / time.future / time.none / time.reproducible / time.edited
//   structure      the structural findings of the analysis: struct.*
//   side-loading   the file against its folder (NativeLens.PeSideload): load.local-copy[.unsigned|.unsigned-beside-signed], load.signed-copy,
//                  load.windows-name-dll[.unsigned], load.windows-name-copy, load.own-dll-unsigned, load.elevated-writable-folder
//   strings        str.url / str.ip / str.base64 (counts and one example)
//
// The mapping from texts to tags lives in NativeLens.Hypotheses (it is also used on saved reports in the tests). The tags are the contract with the rules there;
// tools\check_hypothesis_tags.py checks the capability ones.

interface

uses
  System.SysUtils, NativeLens.PeTree, NativeLens.Hypotheses;

// Adds the facts of the model to the engine. Does nothing for a model that is not valid.
procedure CollectPeFacts(const AModel: TPeModel; const AEngine: THypothesisEngine);
// The findings of the net step (its JSON) that say the code was scrambled on purpose (control-flow flattening, junk code): facts struct.obfuscated-code.
// Called by whoever ran the net step; CollectPeFacts does not run it.
procedure AddNetObfuscationFacts(const AEngine: THypothesisEngine; const ANetJson: string);
// What capa found (the JSON of "capa -j"): one fact of the kind "rule" for every rule that matched, tagged with the category of its namespace; ATT&CK ids in the evidence.
// ABytes: the file, so that in a Go program a match that lies only in the run time or the standard library is not counted.
procedure AddCapaFacts(const AEngine: THypothesisEngine; const ACapaJson: string; const ABytes: TBytes = nil);
// the texts that FLOSS found (JSON of floss -j): the ones that look like web addresses, addresses, paths, registry keys or commands are facts
procedure AddFlossFacts(const AEngine: THypothesisEngine; const AFlossJson: string);
// The text that the step decrypt-data decoded ({name}.decrypt.decoded.txt: a line `# <block>: <chain>` before the text of each hit): facts struct.encrypted-config (the file keeps
// a configuration or data encrypted and NativeLens read it), str.url and str.ip for the addresses in the decoded text. Does nothing for an empty text.
procedure AddDecryptedConfigFacts(const AEngine: THypothesisEngine; const ADecodedText: string);
// One YARA match as a fact (strength 2); called by whoever ran the rules.
procedure AddYaraFact(const AEngine: THypothesisEngine; const ARuleName, ATags: string);
// What the machine code of the program calls and names (the imports that its routines call, the strings that they refer to; see NativeLens.Pseudo.Run), read with the rules of
// the capability scan: the same capabilities, but found in the code that the program runs through, not in a table. Each hit is a fact of the kind "code" with the tag of the
// capability, so the engine counts it as the same observation with a second kind of evidence.
procedure AddCodeFacts(const AEngine: THypothesisEngine; const AImportNames, AStrings: TArray<string>; const ARoutineNames: TArray<string> = nil);
// The names of the methods of a .NET assembly (the list methodNames of the JSON of the net step) against the rules that look at names. Does nothing for an empty text.
procedure AddNetNameFacts(const AEngine: THypothesisEngine; const ANetJson: string);
// The SHA-256 of the file (lower-case hex): the key under which the decisions of the analyst are kept.
function HypothesisSampleKey(const ABytes: TBytes): string;
// The hypotheses folder in the data folder of NativeLens.Config.
function DefaultHypothesesFolder: string;
// The whole run: facts of the model, the hypotheses, the decisions kept for this file (AStatesFolder = '' reads none). The caller frees AEngine.
function EvaluateModelHypotheses(const AModel: TPeModel; const AStatesFolder: string; out AEngine: THypothesisEngine; out ASampleKey: string): THypotheses;

implementation

uses
  System.Classes, System.IOUtils, System.Hash, System.JSON, NativeLens.Config, NativeLens.AutoIt, NativeLens.AutoItScript, System.StrUtils, System.Math,
  NativeLens.PeInfo, NativeLens.PeCapabilities, NativeLens.PeKind, NativeLens.PeKindDeep, NativeLens.PeInstallers, NativeLens.PeCarve,
  NativeLens.Ioc, NativeLens.CapaReader, NativeLens.FlossReader, NativeLens.PeAuthenticode, NativeLens.PeTimeline, NativeLens.PeExtras, NativeLens.PeStringIntel, NativeLens.WinImageCheck, NativeLens.PeSideload, NativeLens.CapabilityRules, NativeLens.Pseudo.GoTexts, NativeLens.GoRuntime;

function HypothesisSampleKey(const ABytes: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create;
  LHash.Update(ABytes);
  Result := LowerCase(LHash.HashAsString);
end;

function DefaultHypothesesFolder: string;
begin
  Result := TPath.Combine(DataFolder, 'hypotheses');
end;

function Shorten(const AText: string; const AMax: Integer): string;
begin
  if Length(AText) <= AMax then
    Result := AText
  else
    Result := Copy(AText, 1, AMax - 3) + '...';
end;

procedure NoteFailure(const AEngine: THypothesisEngine; const APart: string; const AError: Exception);
begin
  AEngine.AddFact(fsKind, 'note.failed', 'The part "' + APart + '" could not be read: ' + AError.Message, '', 0);
end;

procedure AddCapabilities(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LHit: TCapabilityHit;
begin
  for LHit in FindModelCapabilities(AModel) do
  begin
    // IsDebuggerPresent and QueryPerformanceCounter are imported by the start code and the exception handling of the C run time of every program; when the code was read and only
    // calls them apart, they are no sign of a check for analysis. (Level 1, imported but no call found, says nothing: packed code is not visible.) The capability stays in the
    // report; only the statement to check does not use it.
    if (LHit.Category = 'Anti-analysis') and ((LHit.Name = 'Timing checks') or (LHit.Name = 'Debugger detection')) and (LHit.CodeLevel = 2) then
      Continue;
    if LHit.GoRuntimeOnly then
      AEngine.AddFact(fsCapability, 'cap.' + TagSlug(LHit.Category) + '.' + TagSlug(LHit.Name), LHit.Name + GoRuntimeMark,
        Shorten('imported by every Go program: ' + LHit.Evidence, 200), 0)
    else
      AddCapabilityFact(AEngine, LHit.Category, LHit.Name, LHit.Evidence, LHit.Level);
  end;
end;

procedure AddKind(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LKind: TPeKindInfo;
  LPacker: string;
begin
  LKind := ClassifyPeDeep(AModel.Bytes);
  if not LKind.Valid then
    Exit;
  if LKind.Language <> '' then
    AEngine.AddFact(fsKind, 'kind.' + TagSlug(LKind.Language), 'Built with ' + LKind.Language, Shorten(LKind.Evidence, 160), 0);
  if LKind.IsDll then
    AEngine.AddFact(fsKind, 'kind.dll', 'The file is a DLL', '', 0);
  for LPacker in LKind.Packers do
    AddPackerFact(AEngine, LPacker, LKind.Evidence);
  if (Length(LKind.Packers) > 0) and TextHas(LKind.Evidence, 'unpacked statically') then
    AddUnpackedFact(AEngine, LKind.Evidence);
end;

procedure AddInstallers(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LHit: TInstallerHit;
begin
  for LHit in FindInstallers(AModel) do
    AddInstallerFact(AEngine, LHit.Name, LHit.Version, LHit.Evidence, LHit.Weak);
end;

procedure AddEmbedded(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LItem: TCarveItem;
  LPeCount, LOtherCount, LHeadlessCount, LV8Count: Integer;
  LFirst, LFirstOther, LFirstHeadless, LFirstV8: string;
begin
  LV8Count := 0;
  LFirstV8 := '';
  LPeCount := 0;
  LHeadlessCount := 0;
  LFirstHeadless := '';
  LOtherCount := 0;
  LFirst := '';
  LFirstOther := '';
  for LItem in FindEmbedded(AModel.Bytes) do
    if (LItem.Kind = ckPe) and LItem.Headless then
    begin
      if LHeadlessCount = 0 then
        LFirstHeadless := Format('offset %d, %d bytes: %s', [LItem.Offset, LItem.Size, LItem.Info]);
      Inc(LHeadlessCount);
    end
    else if LItem.Kind = ckV8Cache then
    begin
      if LV8Count = 0 then
        LFirstV8 := Format('offset %d, %d bytes: %s', [LItem.Offset, LItem.Size, LItem.Info]);
      Inc(LV8Count);
    end
    else if LItem.Kind = ckPe then
    begin
      if LPeCount = 0 then
        LFirst := Format('offset %d, %d bytes: %s', [LItem.Offset, LItem.Size, LItem.Info]);
      Inc(LPeCount);
    end
    else
    begin
      if LOtherCount = 0 then
        LFirstOther := Format('%s at offset %d, %d bytes', [CarveKindName(LItem.Kind), LItem.Offset, LItem.Size]);
      Inc(LOtherCount);
    end;
  AddEmbeddedFacts(AEngine, LPeCount, LFirst, LOtherCount, LFirstOther, LHeadlessCount, LFirstHeadless, LV8Count, LFirstV8);
end;

procedure AddSignature(const AModel: TPeModel; const AAnalysis: TPeAnalysis; const AHasAnalysis: Boolean; const AEngine: THypothesisEngine);
var
  LAuth: TAuthenticode;
  LInfo: TSignatureInfo;
  LDifferent, LBroken: Boolean;
  LVerdict, LNote, LBrokenNote: string;
begin
  LVerdict := '';
  if AHasAnalysis then
  begin
    LVerdict := AAnalysis.SignatureVerdict;
    AddSignatureVerdict(AEngine, LVerdict, AAnalysis.SignatureSigner);
  end;
  // the table itself: a digest that differs, data behind it, entries that do not fit
  LAuth := AnalyzeAuthenticode(AModel, nil);
  if not LAuth.HasTable then
    Exit;
  LDifferent := False;
  for LInfo in LAuth.Signatures do
    if LInfo.DigestState = 2 then
      LDifferent := True;
  // the verdict of Windows already said it
  if SameText(LVerdict, 'InvalidDigest') then
    LDifferent := False;
  LBroken := Length(LAuth.Signatures) = 0;
  LBrokenNote := '';
  for LNote in LAuth.Notes do
    if TextHas(LNote, 'does not fit') or TextHas(LNote, 'reaches beyond') or TextHas(LNote, 'damaged') then
    begin
      LBroken := True;
      LBrokenNote := LNote;
    end;
  AddCertificateTable(AEngine, LAuth.TableOffset, LDifferent, LAuth.TrailingBytes, LBroken, LBrokenNote);
end;

procedure AddTimeline(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LFinding: TTimeFinding;
begin
  for LFinding in BuildTimeline(AModel).Findings do
    AddTimelineText(AEngine, LFinding.Text);
end;

procedure AddStructure(const AModel: TPeModel; const AAnalysis: TPeAnalysis; const AHasAnalysis: Boolean; const AEngine: THypothesisEngine);
var
  LText: string;
  LCheck: TWinImageCheck;
  LHit: TSideloadHit;
begin
  if AHasAnalysis then
  begin
    for LText in AAnalysis.Warnings do
      AddStructureText(AEngine, LText);
    // the names of the imports are kept encrypted in the import table (a second kind of evidence next to the structure of the headers)
    if AAnalysis.HiddenImportNote <> '' then
      AEngine.AddFact(fsCapability, 'struct.hidden-import-names', 'The names of the imported libraries and functions are kept encrypted in the import table; NativeLens decoded them (' +
        Shorten(AAnalysis.HiddenImportNote, 200) + ')', 'import table', 2);
    // DLL side-loading: the file against its folder (NativeLens.PeSideload)
    for LHit in AAnalysis.Sideload.Hits do
      AEngine.AddFact(fsStructure, LHit.Tag, LHit.Text, IfThen(LHit.Path <> '', LHit.Path, 'folder of the file'), LHit.Level);
  end
  else if AModel.Warnings <> nil then
    for LText in AModel.Warnings do
      AddStructureText(AEngine, LText);
  // the loader of Windows is the judge of "is this a program"
  if (not AModel.Mapped) and (AModel.FileName <> '') and FileExists(AModel.FileName) then
  begin
    LCheck := CheckWindowsImage(AModel.FileName);
    if LCheck.Done and not LCheck.Mapped then
      AEngine.AddFact(fsStructure, 'struct.invalid-image', 'Windows does not accept the file as a program or library: ' + LCheck.Text, 'headers', 1);
  end;
end;

// certificate and standards addresses are in every signed file: they say nothing about what the program does
function IsNoiseUrl(const AUrl: string): Boolean;
const
  Noise: array[0..13] of string = ('schemas.microsoft.com', 'w3.org', 'microsoft.com/pki', 'verisign', 'digicert', 'symantec', 'ocsp', 'crl.', 'sectigo', 'globalsign',
    'thawte', 'usertrust', 'comodo', 'schemas.openxmlformats');
var
  I: Integer;
begin
  for I := 0 to High(Noise) do
    if TextHas(AUrl, Noise[I]) then
      Exit(True);
  Result := False;
end;

// an AutoIt script that decrypts its own texts, and one that puts data into memory and jumps into it (the script is read from the file; nothing is run)
procedure AddAutoItScriptFacts(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LItems: TAutoItItems;
  LNote, LScript: string;
  LIndex: Integer;
  LRead: TAutoItScriptReading;
begin
  if not AutoItExtract(AModel.Bytes, LItems, LNote) then
    Exit;
  LIndex := AutoItScriptIndex(LItems);
  if (LIndex < 0) or not AutoItScriptText(LItems[LIndex], LScript, LNote) then
    Exit;
  LRead := ReadAutoItScript(LScript);
  if LRead.FunctionName <> '' then
    AddObfuscationFact(AEngine, 'The script decrypts its own texts (' + IntToStr(LRead.Replaced) + ' texts, function ' + LRead.FunctionName + ')', 'script function ' + LRead.FunctionName, 2);
  if LRead.Aliased > 0 then
    AddObfuscationFact(AEngine, 'The script calls its functions through an alias of Execute (' + IntToStr(LRead.Aliased) + ' calls)', 'Execute alias', 2);
  if LRead.Hidden <> '' then
    AddObfuscationFact(AEngine, 'The script keeps code as hex text that it runs with Execute', LRead.Hidden, 2);
  if LRead.ShellcodeLoader <> '' then
    AddScriptShellcodeFact(AEngine, LRead.ShellcodeLoader);
end;

procedure AddStrings(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LStrings: TArray<TFoundString>;
  I, LScore, LUrls, LIps, LBase64: Integer;
  LNote, LFirstUrl, LFirstIp, LFirstBase64, LFirstMasked: string;
  LInput: TIocInput;
  LIoc: TIocItem;
  LMasked: Integer;
  LEnds: TGoTextEnds;
begin
  LStrings := ExtractStrings(AModel.Bytes, 5, 60000);
  LEnds := GoTextEndsOf(AModel.Bytes);
  LUrls := 0;
  LIps := 0;
  LBase64 := 0;
  for I := 0 to High(LStrings) do
    case ClassifyString(LStrings[I].Text, LScore, LNote) of
      skUrl:
        // in a Go program the address ends where its text ends: when nothing but the scheme is left there, it is no address
        if not IsNoiseUrl(LStrings[I].Text) and (CutAtGoText(LEnds, LStrings[I].Text, LStrings[I].Offset) <> '') then
        begin
          if LUrls = 0 then
            LFirstUrl := Shorten(CutAtGoText(LEnds, LStrings[I].Text, LStrings[I].Offset), 100);
          Inc(LUrls);
        end;
      skIpAddress:
        begin
          if LIps = 0 then
            LFirstIp := Shorten(LStrings[I].Text, 60);
          Inc(LIps);
        end;
      skBase64:
        if Length(LStrings[I].Text) >= 64 then
        begin
          if LBase64 = 0 then
            LFirstBase64 := Shorten(LStrings[I].Text, 40);
          Inc(LBase64);
        end;
    end;
  if LUrls > 0 then
    AEngine.AddFact(fsString, 'str.url', IntToStr(LUrls) + ' web address(es) in the file', 'e.g. ' + LFirstUrl, 1);
  // web addresses that the file keeps masked with one byte (the indicator scan finds them by the pattern of "http")
  LInput.FileName := '';
  LInput.Bytes := AModel.Bytes;
  LInput.TextEnds := LEnds;
  LInput.Sha256 := '';
  LInput.Sha1 := '';
  LInput.Md5 := '';
  LInput.Imphash := '';
  LInput.ExtraText := '';
  LMasked := 0;
  for LIoc in FindIocs(LInput) do
    if (LIoc.Kind = 'url') and (Copy(LIoc.Source, 1, 3) = 'xor') and not LIoc.Common then
    begin
      if LMasked = 0 then
        LFirstMasked := Shorten(LIoc.Value, 100) + ' (' + LIoc.Source + ')';
      Inc(LMasked);
    end;
  if LMasked > 0 then
    AEngine.AddFact(fsString, 'str.url', IntToStr(LMasked) + ' web address(es) kept masked in the file', 'e.g. ' + LFirstMasked, 2);
  if LIps > 0 then
    AEngine.AddFact(fsString, 'str.ip', IntToStr(LIps) + ' IP address(es) in the file', 'e.g. ' + LFirstIp, 1);
  if LBase64 > 0 then
    AEngine.AddFact(fsString, 'str.base64', IntToStr(LBase64) + ' long Base64 text(s) in the file', 'e.g. ' + LFirstBase64, 1);
end;

procedure AddCodeFacts(const AEngine: THypothesisEngine; const AImportNames, AStrings: TArray<string>; const ARoutineNames: TArray<string>);
var
  LNamesLower: TArray<string>;
  LText: string;
  LCount: Integer;
  LNames, LLower: TArray<string>;
  I, P: Integer;
  LHit: TCapabilityHit;
begin
  // "kernel32.CreateProcessA" is "CreateProcessA" for the rules
  SetLength(LNames, Length(AImportNames));
  for I := 0 to High(AImportNames) do
  begin
    P := LastDelimiter('.', AImportNames[I]);
    if P > 0 then
      LNames[I] := Copy(AImportNames[I], P + 1, MaxInt)
    else
      LNames[I] := AImportNames[I];
  end;
  // a program that looks its functions up at run time (Go does it for most of them) names them in a text: such a text counts like an import that the code calls
  LCount := Length(LNames);
  SetLength(LNames, LCount + Length(AStrings));
  for LText in AStrings do
    if (Length(LText) >= 6) and (Length(LText) <= 64) and IsValidIdent(LText) then
    begin
      LNames[LCount] := LText;
      Inc(LCount);
    end;
  SetLength(LNames, LCount);
  SetLength(LNamesLower, Length(ARoutineNames));
  for I := 0 to High(ARoutineNames) do
    LNamesLower[I] := LowerCase(ARoutineNames[I]);
  SetLength(LLower, Length(AStrings));
  for I := 0 to High(AStrings) do
    LLower[I] := LowerCase(AStrings[I]);
  for LHit in FindCapabilities(LNames, LLower, LNamesLower) do
    if LHit.ByNamesOnly then
      AddNameCapabilityFact(AEngine, LHit.Category, LHit.Name, LHit.Evidence, LHit.Level)
    else
      AddCodeCapabilityFact(AEngine, LHit.Category, LHit.Name, LHit.Evidence, LHit.Level, LHit.ByFunction);
end;

procedure AddNetNameFacts(const AEngine: THypothesisEngine; const ANetJson: string);
var
  LValue: TJSONValue;
  LList: TJSONArray;
  LNames: TArray<string>;
  I: Integer;
begin
  if ANetJson = '' then
    Exit;
  try
    LValue := TJSONObject.ParseJSONValue(ANetJson);
  except
    Exit;
  end;
  if LValue = nil then
    Exit;
  try
    if not ((LValue is TJSONObject) and TJSONObject(LValue).TryGetValue<TJSONArray>('methodNames', LList)) then
      Exit;
    SetLength(LNames, LList.Count);
    for I := 0 to LList.Count - 1 do
      LNames[I] := LList.Items[I].Value;
    AddCodeFacts(AEngine, nil, nil, LNames);
  finally
    LValue.Free;
  end;
end;

// the findings of the net step that say the code was scrambled on purpose (control-flow flattening, junk code): facts of the hypothesis engine
procedure AddNetObfuscationFacts(const AEngine: THypothesisEngine; const ANetJson: string);
var
  LRoot, LFinding: TJSONObject;
  LList: TJSONArray;
  LValue: TJSONValue;
  I, LStrength: Integer;
  LId, LConfidence, LTitle: string;
begin
  if ANetJson = '' then
    Exit;
  try
    LValue := TJSONObject.ParseJSONValue(ANetJson);
  except
    Exit;
  end;
  if LValue = nil then
    Exit;
  try
    if not (LValue is TJSONObject) then
      Exit;
    LRoot := TJSONObject(LValue);
    // blocks in the resources (an image, a data entry) that are encrypted or compressed and large: the payload of a loader that takes it out of its own resources
    if LRoot.GetValue('payloads') is TJSONArray then
    begin
      LList := TJSONArray(LRoot.GetValue('payloads'));
      for I := 0 to LList.Count - 1 do
        if LList.Items[I] is TJSONObject then
        begin
          LFinding := TJSONObject(LList.Items[I]);
          if SameText(LFinding.GetValue<string>('kind', ''), 'encrypted-or-compressed') and (LFinding.GetValue<Integer>('size', 0) >= 16384) then
          begin
            AddCapabilityFact(AEngine, 'Loader', 'Payload kept in a resource', IntToStr(LFinding.GetValue<Integer>('size', 0)) + ' bytes, ' +
              LFinding.GetValue<string>('detail', '') + ' (' + Copy(LFinding.GetValue<string>('source', ''), 1, 80) + ')', 2);
            Break;
          end;
        end;
    end;
    if not (LRoot.GetValue('findings') is TJSONArray) then
      Exit;
    LList := TJSONArray(LRoot.GetValue('findings'));
    for I := 0 to LList.Count - 1 do
    begin
      if not (LList.Items[I] is TJSONObject) then
        Continue;
      LFinding := TJSONObject(LList.Items[I]);
      LId := LFinding.GetValue<string>('id', '');
      if (LId <> 'control-flow-flattening-candidate') and (LId <> 'junk-code') then
        Continue;
      LConfidence := LFinding.GetValue<string>('confidence', 'low');
      LTitle := LFinding.GetValue<string>('title', LId);
      if SameText(LConfidence, 'high') then LStrength := 3
      else if SameText(LConfidence, 'medium') then LStrength := 2
      else LStrength := 1;
      AddObfuscationFact(AEngine, '.NET code scrambled on purpose: ' + LTitle, LId + ' (net step, ' + LConfidence + ')', LStrength);
    end;
  finally
    LValue.Free;
  end;
end;

procedure AddCapaFacts(const AEngine: THypothesisEngine; const ACapaJson: string; const ABytes: TBytes);
var
  LRules: TArray<TCapaRule>;
  LVersion, LCategory, LEvidence: string;
  LRule: TCapaRule;
  LCount: Integer;
  LStandard: TGoStandardMap;
  LOwn: Boolean;
  LAddress: UInt64;
begin
  if (ACapaJson = '') or not ReadCapaJson(ACapaJson, LRules, LVersion) then
    Exit;
  LCount := 0;
  LStandard := nil;
  if ABytes <> nil then
    LStandard := TGoStandardMap.Load(ABytes);
  try
  for LRule in LRules do
  begin
    LCategory := CapaCategory(LRule.Namespace);
    if LCategory = '' then
      Continue;
    LEvidence := 'capa rule, namespace ' + LRule.Namespace;
    if Length(LRule.Attack) > 0 then
      LEvidence := LEvidence + ', ATT&CK ' + LRule.Attack[0];
    // a match counts when one of its places is not in the run time or the standard library (a match without a place is one of the whole file)
    LOwn := (LStandard = nil) or (Length(LRule.Addresses) = 0);
    if not LOwn then
      for LAddress in LRule.Addresses do
        if not LStandard.IsStandard(LAddress) then
        begin
          LOwn := True;
          Break;
        end;
    if LOwn then
      AEngine.AddFact(fsRule, 'cap.' + LCategory + '.' + TagSlug(LRule.Name), 'capa: ' + LRule.Name, Shorten(LEvidence, 160), 2)
    else
      AEngine.AddFact(fsRule, 'cap.' + LCategory + '.' + TagSlug(LRule.Name), 'capa: ' + LRule.Name + GoRuntimeMark,
        Shorten('only in the run time or standard library of Go; ' + LEvidence, 200), 0);
    Inc(LCount);
    if LCount >= 300 then
      Break;
  end;
  finally
    LStandard.Free;
  end;
end;

procedure AddDecryptedConfigFacts(const AEngine: THypothesisEngine; const ADecodedText: string);
var
  LInput: TIocInput;
  LIoc: TIocItem;
  LLines: TStringList;
  I, LBlocks, LUrls, LIps: Integer;
  LFirstHeader, LFirstUrl, LFirstIp: string;
begin
  if Trim(ADecodedText) = '' then
    Exit;
  LBlocks := 0;
  LFirstHeader := '';
  LLines := TStringList.Create;
  try
    LLines.Text := ADecodedText;
    for I := 0 to LLines.Count - 1 do
      if Copy(LLines[I], 1, 2) = '# ' then
      begin
        if LBlocks = 0 then
          LFirstHeader := Shorten(Copy(LLines[I], 3, MaxInt), 140);
        Inc(LBlocks);
      end;
  finally
    LLines.Free;
  end;
  if LBlocks = 0 then
    Exit;
  AEngine.AddFact(fsStructure, 'struct.encrypted-config', IntToStr(LBlocks) + ' block(s) of the file hold readable text that was kept encrypted (decoded by NativeLens)', LFirstHeader, 2);
  LInput.FileName := '';
  LInput.Bytes := nil;
  LInput.Sha256 := '';
  LInput.Sha1 := '';
  LInput.Md5 := '';
  LInput.Imphash := '';
  LInput.ExtraText := ADecodedText;
  LUrls := 0;
  LIps := 0;
  for LIoc in FindIocs(LInput) do
    if not LIoc.Common then
    begin
      if (LIoc.Kind = 'url') or (LIoc.Kind = 'domain') then
      begin
        if LUrls = 0 then
          LFirstUrl := Shorten(LIoc.Value, 100);
        Inc(LUrls);
      end
      else if LIoc.Kind = 'ip' then
      begin
        if LIps = 0 then
          LFirstIp := Shorten(LIoc.Value, 60);
        Inc(LIps);
      end;
    end;
  if LUrls > 0 then
    AEngine.AddFact(fsString, 'str.url', IntToStr(LUrls) + ' web address(es) or host name(s) in the decrypted data', 'e.g. ' + LFirstUrl, 2);
  if LIps > 0 then
    AEngine.AddFact(fsString, 'str.ip', IntToStr(LIps) + ' IP address(es) in the decrypted data', 'e.g. ' + LFirstIp, 2);
end;

procedure AddFlossFacts(const AEngine: THypothesisEngine; const AFlossJson: string);
var
  LStrings: TArray<TFlossString>;
  LVersion, LFirst: string;
  LLanguage, I, LScore, LUrls, LOthers: Integer;
  LNote: string;
begin
  if (AFlossJson = '') or not ReadFlossJson(AFlossJson, LStrings, LVersion, LLanguage) then
    Exit;
  LUrls := 0;
  LOthers := 0;
  LFirst := '';
  for I := 0 to High(LStrings) do
    case ClassifyString(LStrings[I].Text, LScore, LNote) of
      skUrl:
        if not IsNoiseUrl(LStrings[I].Text) then
        begin
          if LUrls + LOthers = 0 then
            LFirst := Shorten(LStrings[I].Text, 100);
          Inc(LUrls);
        end;
      skIpAddress, skDomain, skEmail, skFilePath, skRegistry, skCommand, skUserAgent:
        begin
          if LUrls + LOthers = 0 then
            LFirst := Shorten(LStrings[I].Text, 100);
          Inc(LOthers);
        end;
    end;
  if LUrls > 0 then
    AEngine.AddFact(fsString, 'str.url', IntToStr(LUrls) + ' web address(es) that the program builds when it runs (FLOSS)', 'e.g. ' + LFirst, 2);
  if LUrls + LOthers > 0 then
    AddObfuscationFact(AEngine, 'The program builds ' + IntToStr(LUrls + LOthers) + ' text(s) when it runs that look like addresses, paths or commands (FLOSS)', 'e.g. ' + LFirst, 2);
end;

procedure AddYaraFact(const AEngine: THypothesisEngine; const ARuleName, ATags: string);
begin
  AEngine.AddFact(fsRule, 'yara.match', 'YARA rule ' + ARuleName + ' matched' + IfThen(ATags <> '', ' (' + ATags + ')', ''), 'rule ' + ARuleName, 2);
end;

procedure CollectPeFacts(const AModel: TPeModel; const AEngine: THypothesisEngine);
var
  LAnalysis: TPeAnalysis;
  LHasAnalysis: Boolean;
begin
  if (AModel = nil) or not AModel.Valid then
    Exit;
  LHasAnalysis := False;
  LAnalysis := Default(TPeAnalysis);
  // the analysis of the file (Windows verdict of the signature, structural findings); it reads the file again from the path
  if (not AModel.Mapped) and (AModel.FileName <> '') and FileExists(AModel.FileName) then
    try
      LAnalysis := AnalyzePeFile(AModel.FileName, True);
      LHasAnalysis := LAnalysis.Parsed;
    except
      on E: Exception do
        NoteFailure(AEngine, 'analysis of the file', E);
    end;
  try
    AddCapabilities(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'capabilities', E);
  end;
  try
    AddKind(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'kind of file', E);
  end;
  try
    AddInstallers(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'installers', E);
  end;
  try
    AddEmbedded(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'embedded files', E);
  end;
  try
    AddSignature(AModel, LAnalysis, LHasAnalysis, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'signature', E);
  end;
  try
    AddTimeline(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'time stamps', E);
  end;
  try
    AddStructure(AModel, LAnalysis, LHasAnalysis, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'structure', E);
  end;
  try
    AddStrings(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'strings', E);
  end;
  try
    AddAutoItScriptFacts(AModel, AEngine);
  except
    on E: Exception do
      NoteFailure(AEngine, 'script', E);
  end;
end;

function EvaluateModelHypotheses(const AModel: TPeModel; const AStatesFolder: string; out AEngine: THypothesisEngine; out ASampleKey: string): THypotheses;
begin
  AEngine := THypothesisEngine.Create;
  ASampleKey := '';
  if (AModel <> nil) and AModel.Valid then
    ASampleKey := HypothesisSampleKey(AModel.Bytes);
  CollectPeFacts(AModel, AEngine);
  Result := AEngine.Evaluate;
  if (AStatesFolder <> '') and (ASampleKey <> '') then
    ApplyStoredStates(Result, AStatesFolder, ASampleKey);
end;

end.
