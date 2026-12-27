// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program HypoJsonTool;
{$MODE DELPHIUNICODE}
// HypoJsonTool: the hypothesis engine on saved reports (NativeLens.PeJson output, schema nativelens-pe/1). The facts are taken from the report with the same mapping
// as NativeLens.Hypotheses.Collect uses on a PE model, so this shows what the rules say about real files without the Delphi build. The reports are only read.
//
//   HypoJsonTool <report.json|folder>...         one line per report: name, number of facts, the hypotheses (id:confidence:score)
//   HypoJsonTool --detail <report.json>...       the full text report of each
//   HypoJsonTool --json <report.json>            the JSON of one report
uses SysUtils, Classes, fpjson, jsonparser, NativeLens.Hypotheses;

function Str(const AObject: TJSONObject; const AName: string): string;
begin
  if (AObject <> nil) and (AObject.Find(AName) <> nil) and (AObject.Find(AName).JSONType = jtString) then
    Result := AObject.Strings[AName]
  else
    Result := '';
end;

function Int(const AObject: TJSONObject; const AName: string): Int64;
begin
  if (AObject <> nil) and (AObject.Find(AName) <> nil) and (AObject.Find(AName).JSONType = jtNumber) then
    Result := AObject.Int64s[AName]
  else
    Result := 0;
end;

function Arr(const AObject: TJSONObject; const AName: string): TJSONArray;
begin
  if (AObject <> nil) and (AObject.Find(AName) <> nil) and (AObject.Find(AName).JSONType = jtArray) then
    Result := AObject.Arrays[AName]
  else
    Result := nil;
end;

function Obj(const AObject: TJSONObject; const AName: string): TJSONObject;
begin
  if (AObject <> nil) and (AObject.Find(AName) <> nil) and (AObject.Find(AName).JSONType = jtObject) then
    Result := AObject.Objects[AName]
  else
    Result := nil;
end;

function LoadReport(const AFile: string): TJSONObject;
var
  LStream: TFileStream;
  LData: TJSONData;
begin
  Result := nil;
  LStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
  try
    LData := GetJSON(LStream);
  finally
    LStream.Free;
  end;
  if LData is TJSONObject then
    Result := TJSONObject(LData)
  else
    LData.Free;
end;

procedure CollectFromReport(const AReport: TJSONObject; const AEngine: THypothesisEngine);
var
  I: Integer;
  LItem: TJSONObject;
  LArray: TJSONArray;
  LPackers, LPeCount, LOtherCount: Integer;
  LFirstPe, LFirstOther, LKind, LBrokenNote, LNote, LName: string;
  LDifferent, LBroken: Boolean;
  LSignatures, LNotes: TJSONArray;
  LAuth, LSig, LWin: TJSONObject;
begin
  LArray := Arr(AReport, 'capabilities');
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
    begin
      LItem := LArray.Objects[I];
      AddCapabilityFact(AEngine, Str(LItem, 'category'), Str(LItem, 'name'), Str(LItem, 'evidence'), Integer(Int(LItem, 'level')));
    end;
  LArray := Arr(AReport, 'findings');
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
      AddStructureText(AEngine, LArray.Strings[I]);
  LArray := Arr(AReport, 'packers');
  LPackers := 0;
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
    begin
      if LArray.Items[I].JSONType = jtString then
        LName := LArray.Strings[I]
      else if LArray.Items[I].JSONType = jtObject then
        LName := Str(LArray.Objects[I], 'name')
      else
        LName := '';
      if LName <> '' then
      begin
        AddPackerFact(AEngine, LName, '');
        Inc(LPackers);
      end;
    end;
  LItem := Obj(AReport, 'timeline');
  LArray := Arr(LItem, 'findings');
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
      AddTimelineText(AEngine, Str(LArray.Objects[I], 'text'));
  LItem := Obj(AReport, 'packaging');
  LArray := Arr(LItem, 'installers');
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
      AddInstallerFact(AEngine, Str(LArray.Objects[I], 'name'), Str(LArray.Objects[I], 'version'), Str(LArray.Objects[I], 'evidence'),
        (LArray.Objects[I].Find('weak') <> nil) and (LArray.Objects[I].Booleans['weak']));
  LArray := Arr(LItem, 'embedded');
  LPeCount := 0;
  LOtherCount := 0;
  LFirstPe := '';
  LFirstOther := '';
  if LArray <> nil then
    for I := 0 to LArray.Count - 1 do
    begin
      LKind := LowerCase(Str(LArray.Objects[I], 'kind'));
      if (LKind = 'pe') or (LKind = 'ckpe') then
      begin
        if LPeCount = 0 then
          LFirstPe := 'offset ' + IntToStr(Int(LArray.Objects[I], 'offset')) + ', ' + IntToStr(Int(LArray.Objects[I], 'size')) + ' bytes: ' + Str(LArray.Objects[I], 'info');
        Inc(LPeCount);
      end
      else
      begin
        if LOtherCount = 0 then
          LFirstOther := LKind + ' at offset ' + IntToStr(Int(LArray.Objects[I], 'offset'));
        Inc(LOtherCount);
      end;
    end;
  AddEmbeddedFacts(AEngine, LPeCount, LFirstPe, LOtherCount, LFirstOther, 0, '', 0, '');
  LWin := Obj(AReport, 'windowsImage');
  if (LWin <> nil) and (LWin.Find('mapped') <> nil) and (not LWin.Booleans['mapped']) then
    AEngine.AddFact(fsStructure, 'struct.invalid-image', 'Windows does not accept the file as a program or library: ' + Str(LWin, 'text'), 'headers', 1);
  LSig := Obj(AReport, 'signature');
  if LSig <> nil then
    AddSignatureVerdict(AEngine, Str(LSig, 'verdict'), Str(LSig, 'signer'));
  LAuth := Obj(AReport, 'authenticode');
  if LAuth <> nil then
  begin
    LDifferent := False;
    LSignatures := Arr(LAuth, 'signatures');
    LBroken := (LSignatures = nil) or (LSignatures.Count = 0);
    if LSignatures <> nil then
      for I := 0 to LSignatures.Count - 1 do
        if Str(LSignatures.Objects[I], 'digestCheck') = 'different' then
          LDifferent := True;
    if (LSig <> nil) and (Str(LSig, 'verdict') = 'InvalidDigest') then
      LDifferent := False;
    LBrokenNote := '';
    LNotes := Arr(LAuth, 'notes');
    if LNotes <> nil then
      for I := 0 to LNotes.Count - 1 do
      begin
        LNote := LNotes.Strings[I];
        if TextHas(LNote, 'does not fit') or TextHas(LNote, 'reaches beyond') or TextHas(LNote, 'damaged') then
        begin
          LBroken := True;
          LBrokenNote := LNote;
        end;
      end;
    AddCertificateTable(AEngine, Int(LAuth, 'tableOffset'), LDifferent, Int(LAuth, 'trailingBytes'), LBroken, LBrokenNote);
  end;
end;

procedure One(const AFile: string; const AMode: string);
var
  LReport: TJSONObject;
  LEngine: THypothesisEngine;
  LHyps: THypotheses;
  I: Integer;
  LLine: string;
begin
  try
    LReport := LoadReport(AFile);
  except
    on E: Exception do
    begin
      WriteLn(ExtractFileName(AFile), #9, 'error ', E.Message);
      Exit;
    end;
  end;
  if LReport = nil then
    Exit;
  LEngine := THypothesisEngine.Create;
  try
    CollectFromReport(LReport, LEngine);
    LHyps := LEngine.Evaluate;
    if AMode = '--detail' then
    begin
      WriteLn('== ', ExtractFileName(AFile));
      Write(HypothesesText(LEngine, LHyps));
      WriteLn;
    end
    else if AMode = '--json' then
      Write(HypothesesJson(LEngine, LHyps, Str(LReport.Objects['hashes'], 'sha256')))
    else
    begin
      LLine := '';
      for I := 0 to High(LHyps) do
      begin
        if LLine <> '' then
          LLine := LLine + ', ';
        LLine := LLine + LHyps[I].Id + ':' + ConfidenceName(LHyps[I].Confidence) + ':' + IntToStr(LHyps[I].Score);
      end;
      WriteLn(ExtractFileName(AFile), #9, LEngine.FactCount, #9, LLine);
    end;
  finally
    LEngine.Free;
    LReport.Free;
  end;
end;

var
  I: Integer;
  LMode, LArgument: string;
  LSearch: TSearchRec;
begin
  LMode := '';
  for I := 1 to ParamCount do
  begin
    LArgument := ParamStr(I);
    if (LArgument = '--detail') or (LArgument = '--json') then
    begin
      LMode := LArgument;
      Continue;
    end;
    if DirectoryExists(LArgument) then
    begin
      if FindFirst(IncludeTrailingPathDelimiter(LArgument) + '*.json', faAnyFile, LSearch) = 0 then
        repeat
          if (LSearch.Attr and faDirectory) = 0 then
            One(IncludeTrailingPathDelimiter(LArgument) + LSearch.Name, LMode);
        until FindNext(LSearch) <> 0;
      FindClose(LSearch);
    end
    else
      One(LArgument, LMode);
  end;
end.
