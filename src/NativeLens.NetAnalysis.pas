// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.NetAnalysis;

// The bridge to the .NET analysis tool (dotnet\NativeLens.NetJson, built as NativeLens.NetJson.exe). The tool reads a .NET
// assembly as data (metadata, IL, resources) and never loads or runs it. Here it is started hidden on a file, its JSON is read
// into objects the windows can show: findings with their evidence, data flow chains, the graph, hidden files that were found
// and analysed on their own, and a few lines of facts about the file.

interface

uses
  System.SysUtils, System.Classes, System.IOUtils, System.StrUtils, System.JSON, System.Generics.Collections, Winapi.Windows;

type
  TNetFinding = record
    Id, Confidence, Title, Method, Token: string;
    Evidence: TArray<string>;
  end;

  // one chain of the data flow: where bytes come from, what was done to them, where they end up
  TNetFlow = record
    Method, Sink, Recovered: string;
    Sources, Steps: TArray<string>;
  end;

  TNetNode = record
    Id, Kind, Caption, Risk: string;
  end;

  TNetEdge = record
    Source, Target, Kind, Caption: string;
  end;

  // a .NET file that was hidden inside the analysed one; Json is its own complete result
  TNetChild = class
  public
    Origin, Name, Json: string;
    High, Medium, Low: Integer;
    NoGo: Boolean;
  end;

  // a blob the tool found (a hidden PE file, decoded code bytes, a script, random-looking data); FileName is the <sha16>.bin
  // that the tool wrote into the extract folder. Owner names the hidden file it was found in ('' = the analysed file itself).
  TNetPayload = record
    Id, Source, StoredAs, Kind, Detail, Sha256, FileName, Owner: string;
    Size: Int64;
    Entropy: Double;
  end;

  // the IL of a method that a finding, a data flow or a decrypted string points to; Marks are the IL offsets that matter there
  TNetMethodCode = record
    Token, Name, Signature: string;
    Lines, Marks: TArray<string>;
  end;

  TNetSite = record
    Method, Token, Offset: string;
  end;

  // one string that a decryption routine computed: the call that makes it and the places where it is used
  TNetDecrypted = record
    Routine, Token, Call, Text: string;
    Sites: TArray<TNetSite>;
  end;

  TNetResult = class
  public
    Valid: Boolean;
    Error: string;
    High, Medium, Low, Anomalies, HiddenPayloads: Integer;
    NoGo: Boolean;
    Findings: TList<TNetFinding>;
    Flows: TList<TNetFlow>;
    Nodes: TList<TNetNode>;
    Edges: TList<TNetEdge>;
    Children: TObjectList<TNetChild>;
    Payloads: TList<TNetPayload>;
    Code: TList<TNetMethodCode>;
    Decrypted: TList<TNetDecrypted>;
    Facts: TStringList;
    Json: string;
    constructor Create;
    destructor Destroy; override;
  end;

// The path of NativeLens.NetJson.exe, or '' when it cannot be found. Looked for in the entry paths.netJson of settings.json,
// next to the program, in a dotnet folder next to it and in the dotnet\NativeLens.NetJson build folders above the program.
function NetToolPath: string;

// The path of NativeLens.ManagedWorker.exe (the optional ILSpy / managed-memory worker), or ''. Looked for like the tool above;
// the entry is paths.managedWorker.
function NetWorkerPath: string;

// Decompiles the whole assembly to C# with ILSpy in the worker (a few seconds; call it from a thread). The file is only read as data,
// nothing is loaded or run. True with the text in ASource, else AError says why. The text is a reading aid, not the original source.
// AReader is 'default' (ILSpy on the file, repaired in memory where NetJson knows the trick) or 'dnlib' (opt-in: dnlib reads the file tolerantly and writes a COPY
// in memory that ILSpy gets; for files whose metadata ILSpy refuses).
function DecompileNetFile(const APath: string; out ASource, AError: string; const AReader: string = 'default';
  const ATimeoutMs: Cardinal = 180000): Boolean;

// Runs the tool on a file (a few seconds; call it from a thread) and returns the result; never nil. Valid is False with an
// Error text when the tool is missing, fails, or the file is no .NET assembly.
// With AExtractDir the hidden PE files that are found are also written there as <sha16>.bin (never as .exe or .dll).
function AnalyzeNetFile(const APath: string; const ATimeoutMs: Cardinal = 240000;
  const AExtractDir: string = ''): TNetResult;

// Reads the JSON of the tool (never nil).
function ParseNetResult(const AJson: string): TNetResult;

// The result of the tool as Markdown text for the entry text of a reader (AI-REPORT.md): facts, findings (grouped, with the first evidence), hidden files and
// the files that were analysed on their own, the capabilities of the IL and the types. '' when AJson is empty or no valid result. Nothing is added that the tool did not find.
function NetAiSummary(const AJson: string): string;

// The graph as Graphviz text (dot -Tsvg file.dot -o file.svg).
function NetGraphToDot(const AResult: TNetResult): string;

implementation

uses
  NativeLens.AppPath, NativeLens.Config;

const
  ToolName = 'NativeLens.NetJson.exe';
  WorkerName = 'NativeLens.ManagedWorker.exe';

constructor TNetResult.Create;
begin
  inherited Create;
  Findings := TList<TNetFinding>.Create;
  Flows := TList<TNetFlow>.Create;
  Nodes := TList<TNetNode>.Create;
  Edges := TList<TNetEdge>.Create;
  Children := TObjectList<TNetChild>.Create(True);
  Payloads := TList<TNetPayload>.Create;
  Code := TList<TNetMethodCode>.Create;
  Decrypted := TList<TNetDecrypted>.Create;
  Facts := TStringList.Create;
end;

destructor TNetResult.Destroy;
begin
  Facts.Free;
  Decrypted.Free;
  Code.Free;
  Payloads.Free;
  Children.Free;
  Edges.Free;
  Nodes.Free;
  Flows.Free;
  Findings.Free;
  inherited Destroy;
end;

function FindDotnetTool(const AConfigKey, AProject, AFileName: string): string;
var
  LHere, LDir, LCandidate: string;
  LLevel: Integer;

  function Found(const APath: string): Boolean;
  begin
    Result := TFile.Exists(APath);
    if Result then
      LCandidate := APath;
  end;

begin
  Result := ConfigFile(AConfigKey);
  if Result <> '' then
    Exit;
  LHere := ModuleDir;
  if Found(TPath.Combine(LHere, AFileName)) or Found(TPath.Combine(LHere, 'dotnet\' + AFileName)) or
    Found(TPath.Combine(LHere, 'tools\' + AFileName)) then
    Exit(LCandidate);
  // the build folders of the repository, a few levels above the program
  LDir := ExcludeTrailingPathDelimiter(LHere);
  for LLevel := 0 to 6 do
  begin
    if Found(TPath.Combine(LDir, 'dotnet\' + AProject + '\bin\Release\net9.0\' + AFileName)) or
      Found(TPath.Combine(LDir, 'dotnet\' + AProject + '\bin\Debug\net9.0\' + AFileName)) then
      Exit(LCandidate);
    LDir := ExtractFileDir(LDir);
    if LDir = '' then
      Break;
  end;
  Result := '';
end;

function NetToolPath: string;
begin
  Result := FindDotnetTool('paths.netJson', 'NativeLens.NetJson', ToolName);
end;

function NetWorkerPath: string;
begin
  Result := FindDotnetTool('paths.managedWorker', 'NativeLens.ManagedWorker', WorkerName);
end;

{ ---------------------------------------------------------------- JSON helpers }

function JText(const AValue: TJSONValue; const APath: string; const ADefault: string = ''): string;
begin
  if (AValue = nil) or not AValue.TryGetValue<string>(APath, Result) then
    Result := ADefault;
end;

function JInt(const AValue: TJSONValue; const APath: string): Int64;
var
  LText: string;
begin
  Result := 0;
  if (AValue <> nil) and AValue.TryGetValue<string>(APath, LText) then
    TryStrToInt64(LText, Result);
end;

function JBool(const AValue: TJSONValue; const APath: string): Boolean;
var
  LText: string;
begin
  Result := (AValue <> nil) and AValue.TryGetValue<string>(APath, LText) and SameText(LText, 'true');
end;

function JStrings(const AArray: TJSONArray): TArray<string>;
var
  I: Integer;
begin
  SetLength(Result, 0);
  if AArray = nil then
    Exit;
  SetLength(Result, AArray.Count);
  for I := 0 to AArray.Count - 1 do
    Result[I] := AArray.Items[I].Value;
end;

function JArray(const AValue: TJSONValue; const APath: string): TJSONArray;
begin
  if (AValue = nil) or not AValue.TryGetValue<TJSONArray>(APath, Result) then
    Result := nil;
end;

procedure AddFact(const AFacts: TStringList; const AName, AValue: string);
begin
  if AValue <> '' then
    AFacts.Add(Format('%-22s %s', [AName, AValue]));
end;

procedure ReadPayloads(const ARoot: TJSONValue; const AOwner: string; const AList: TList<TNetPayload>;
  const ASeen: TDictionary<string, Boolean>; const ADepth: Integer);
var
  LArray: TJSONArray;
  LItem, LAnalysis: TJSONValue;
  LPayload: TNetPayload;
begin
  if (ARoot = nil) or (ADepth > 4) then
    Exit;
  LArray := JArray(ARoot, 'payloads');
  if LArray <> nil then
    for LItem in LArray do
    begin
      LPayload := Default(TNetPayload);
      LPayload.Sha256 := JText(LItem, 'sha256');
      if ASeen.ContainsKey(LPayload.Sha256) then
        Continue;
      ASeen.Add(LPayload.Sha256, True);
      LPayload.Id := JText(LItem, 'id');
      LPayload.Source := JText(LItem, 'source');
      LPayload.StoredAs := JText(LItem, 'storedAs');
      LPayload.Kind := JText(LItem, 'kind');
      LPayload.Detail := JText(LItem, 'detail');
      LPayload.FileName := JText(LItem, 'file');
      LPayload.Size := JInt(LItem, 'size');
      LPayload.Entropy := StrToFloatDef(JText(LItem, 'entropy'), 0, TFormatSettings.Invariant);
      LPayload.Owner := AOwner;
      AList.Add(LPayload);
    end;
  LArray := JArray(ARoot, 'children');
  if LArray <> nil then
    for LItem in LArray do
      if LItem is TJSONObject then
      begin
        LAnalysis := TJSONObject(LItem).GetValue('analysis');
        ReadPayloads(LAnalysis, JText(LAnalysis, 'assembly.name', '(hidden file)'), AList, ASeen, ADepth + 1);
      end;
end;

{ ---------------------------------------------------------------- reading the result }

function ParseNetResult(const AJson: string): TNetResult;
var
  LRoot: TJSONValue;
  LArray: TJSONArray;
  LItem: TJSONValue;
  LFinding: TNetFinding;
  LFlow: TNetFlow;
  LNode: TNetNode;
  LEdge: TNetEdge;
  LChild: TNetChild;
  LAll: TList<TNetFinding>;
  LAnalysis: TJSONValue;
  LRank: Integer;
  LSeen: TDictionary<string, Boolean>;
  LCode: TNetMethodCode;
  LDecrypted: TNetDecrypted;
  LSites: TJSONArray;
  LArgs: string;
  J: Integer;
const
  Ranks: array[0..2] of string = ('high', 'medium', 'low');
begin
  Result := TNetResult.Create;
  Result.Json := AJson;
  LRoot := TJSONObject.ParseJSONValue(AJson);
  if not (LRoot is TJSONObject) then
  begin
    LRoot.Free;
    Result.Error := 'The result of the .NET tool could not be read';
    Exit;
  end;
  try
    Result.Valid := JBool(LRoot, 'valid');
    Result.Error := JText(LRoot, 'error');
    Result.High := JInt(LRoot, 'summary.high');
    Result.Medium := JInt(LRoot, 'summary.medium');
    Result.Low := JInt(LRoot, 'summary.low');
    Result.Anomalies := JInt(LRoot, 'summary.anomalies');
    Result.HiddenPayloads := JInt(LRoot, 'summary.hiddenPayloads');
    Result.NoGo := JBool(LRoot, 'summary.noGo');

    // findings, the most serious first (high, medium, low, then the rest)
    LArray := JArray(LRoot, 'findings');
    if LArray <> nil then
    begin
      LAll := TList<TNetFinding>.Create;
      try
        for LItem in LArray do
        begin
          LFinding := Default(TNetFinding);
          LFinding.Id := JText(LItem, 'id');
          LFinding.Confidence := JText(LItem, 'confidence');
          LFinding.Title := JText(LItem, 'title');
          LFinding.Method := JText(LItem, 'method');
          LFinding.Token := JText(LItem, 'token');
          LFinding.Evidence := JStrings(JArray(LItem, 'evidence'));
          LAll.Add(LFinding);
        end;
        for LRank := 0 to 2 do
          for LFinding in LAll do
            if SameText(LFinding.Confidence, Ranks[LRank]) then
              Result.Findings.Add(LFinding);
        for LFinding in LAll do
          if (not SameText(LFinding.Confidence, Ranks[0])) and (not SameText(LFinding.Confidence, Ranks[1])) and
            (not SameText(LFinding.Confidence, Ranks[2])) then
            Result.Findings.Add(LFinding);
      finally
        LAll.Free;
      end;
    end;

    // data flow chains
    LArray := JArray(LRoot, 'dataflow');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LFlow := Default(TNetFlow);
        LFlow.Method := JText(LItem, 'method');
        LFlow.Sink := JText(LItem, 'sink');
        LFlow.Recovered := JText(LItem, 'recovered');
        LFlow.Sources := JStrings(JArray(LItem, 'sources'));
        LFlow.Steps := JStrings(JArray(LItem, 'steps'));
        Result.Flows.Add(LFlow);
      end;

    // graph
    LArray := JArray(LRoot, 'graph.nodes');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LNode.Id := JText(LItem, 'id');
        LNode.Kind := JText(LItem, 'kind');
        LNode.Caption := JText(LItem, 'label');
        LNode.Risk := JText(LItem, 'risk');
        Result.Nodes.Add(LNode);
      end;
    LArray := JArray(LRoot, 'graph.edges');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LEdge.Source := JText(LItem, 'from');
        LEdge.Target := JText(LItem, 'to');
        LEdge.Kind := JText(LItem, 'kind');
        LEdge.Caption := JText(LItem, 'label');
        Result.Edges.Add(LEdge);
      end;

    // hidden .NET files that were analysed on their own
    LArray := JArray(LRoot, 'children');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LChild := TNetChild.Create;
        LChild.Origin := JText(LItem, 'source');
        LChild.Name := JText(LItem, 'analysis.assembly.name', '(no name)');
        LChild.High := JInt(LItem, 'analysis.summary.high');
        LChild.Medium := JInt(LItem, 'analysis.summary.medium');
        LChild.Low := JInt(LItem, 'analysis.summary.low');
        LChild.NoGo := JBool(LItem, 'analysis.summary.noGo');
        if LItem is TJSONObject then
        begin
          LAnalysis := TJSONObject(LItem).GetValue('analysis');
          if LAnalysis <> nil then
            LChild.Json := LAnalysis.ToJSON;
        end;
        Result.Children.Add(LChild);
      end;

    // every blob the tool found, also the ones inside hidden files
    LSeen := TDictionary<string, Boolean>.Create;
    try
      ReadPayloads(LRoot, '', Result.Payloads, LSeen, 0);
    finally
      LSeen.Free;
    end;

    // the IL of the methods the findings point to
    LArray := JArray(LRoot, 'code');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LCode := Default(TNetMethodCode);
        LCode.Token := JText(LItem, 'token');
        LCode.Name := JText(LItem, 'name');
        LCode.Signature := JText(LItem, 'signature');
        LCode.Lines := JStrings(JArray(LItem, 'code'));
        LCode.Marks := JStrings(JArray(LItem, 'marks'));
        Result.Code.Add(LCode);
      end;

    // the strings that decryption routines computed, with the calls and the places where they are used
    LArray := JArray(LRoot, 'decryptedStrings.items');
    if LArray <> nil then
      for LItem in LArray do
      begin
        LDecrypted := Default(TNetDecrypted);
        LDecrypted.Routine := JText(LItem, 'routine');
        LDecrypted.Token := JText(LItem, 'token');
        LDecrypted.Text := JText(LItem, 'text');
        if JArray(LItem, 'arguments') <> nil then
          LArgs := string.Join(', ', JStrings(JArray(LItem, 'arguments')))
        else
          LArgs := JText(LItem, 'argument');
        LDecrypted.Call := LDecrypted.Routine + '(' + LArgs + ')';
        LSites := JArray(LItem, 'sites');
        if LSites <> nil then
        begin
          SetLength(LDecrypted.Sites, LSites.Count);
          for J := 0 to LSites.Count - 1 do
          begin
            LDecrypted.Sites[J].Method := JText(LSites.Items[J], 'method');
            LDecrypted.Sites[J].Token := JText(LSites.Items[J], 'token');
            LDecrypted.Sites[J].Offset := JText(LSites.Items[J], 'offset');
          end;
        end;
        Result.Decrypted.Add(LDecrypted);
      end;

    // facts
    AddFact(Result.Facts, 'File', JText(LRoot, 'file'));
    AddFact(Result.Facts, 'Size', JText(LRoot, 'size') + ' bytes');
    AddFact(Result.Facts, 'SHA-256', JText(LRoot, 'hashes.sha256'));
    AddFact(Result.Facts, 'Assembly', Trim(JText(LRoot, 'assembly.name') + ' ' + JText(LRoot, 'assembly.version')));
    AddFact(Result.Facts, 'Target framework', JText(LRoot, 'assembly.targetFramework'));
    AddFact(Result.Facts, 'Company', JText(LRoot, 'assembly.info.company'));
    AddFact(Result.Facts, 'Product', JText(LRoot, 'assembly.info.product'));
    AddFact(Result.Facts, 'Copyright', JText(LRoot, 'assembly.info.copyright'));
    AddFact(Result.Facts, 'Platform', JText(LRoot, 'clr.platform') + IfThen(JBool(LRoot, 'clr.readyToRun'), ', ReadyToRun', ''));
    AddFact(Result.Facts, 'Entry point', JText(LRoot, 'clr.entryPoint.name'));
    AddFact(Result.Facts, 'Linker time (UTC)', JText(LRoot, 'clr.linkerTimestampUtc'));
    AddFact(Result.Facts, 'PDB path', JText(LRoot, 'clr.pdbPath'));
    AddFact(Result.Facts, 'Authenticode', IfThen(JBool(LRoot, 'clr.authenticodePresent'), 'signature present (not verified here)', 'not signed'));
    AddFact(Result.Facts, 'Strong name', IfThen(JBool(LRoot, 'clr.strongNameSigned'), 'signed', 'no'));
    if JBool(LRoot, 'clr.metadataRepaired') then
      AddFact(Result.Facts, 'Metadata', 'manipulated; analysed through a repaired copy in memory (the file is unchanged)');
    AddFact(Result.Facts, 'Types / methods', JText(LRoot, 'types') + ' / ' + JText(LRoot, 'methods.withBody'));
    AddFact(Result.Facts, 'User strings', JText(LRoot, 'strings.count') + ' (URLs ' + JText(LRoot, 'strings.urls') + ', IPs ' +
      JText(LRoot, 'strings.ips') + ', base64 ' + JText(LRoot, 'strings.base64Blobs') + ')');
    if JInt(LRoot, 'decryptedStrings.count') > 0 then
      AddFact(Result.Facts, 'Decrypted strings', JText(LRoot, 'decryptedStrings.count') + ' computed by running the decryption routine');
    AddFact(Result.Facts, 'Overlay', JText(LRoot, 'overlay.size'));
    AddFact(Result.Facts, 'Unreferenced bytes', JText(LRoot, 'clr.unreferencedBytes'));
    LArray := JArray(LRoot, 'anomalies');
    if LArray <> nil then
      for LItem in LArray do
        Result.Facts.Add('Anomaly:               ' + JText(LItem, 'text'));
  finally
    LRoot.Free;
  end;
end;

{ ---------------------------------------------------------------- running the tool }

function AnalyzeNetFile(const APath: string; const ATimeoutMs: Cardinal; const AExtractDir: string): TNetResult;
var
  LTool, LOut, LCommand, LJson: string;
  LStart: TStartupInfo;
  LInfo: TProcessInformation;
  LExit: DWORD;
begin
  LTool := NetToolPath;
  if LTool = '' then
  begin
    Result := TNetResult.Create;
    Result.Error := 'NativeLens.NetJson.exe was not found. Build dotnet\NativeLens.NetJson (dotnet build) or set ' +
      'paths.netJson in settings.json to its path. The .NET 9 runtime is needed to run it.';
    Exit;
  end;
  LOut := TPath.Combine(TempFolder, 'nativelens-net-' + TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '') + '.json');
  LCommand := Format('"%s" "%s" --all --out "%s"', [LTool, APath, LOut]);
  if AExtractDir <> '' then
    LCommand := LCommand + Format(' --extract "%s"', [ExcludeTrailingPathDelimiter(AExtractDir)]);
  UniqueString(LCommand);
  FillChar(LStart, SizeOf(LStart), 0);
  LStart.cb := SizeOf(LStart);
  LStart.dwFlags := STARTF_USESHOWWINDOW;
  LStart.wShowWindow := SW_HIDE;
  if not CreateProcess(nil, PChar(LCommand), nil, nil, False, CREATE_NO_WINDOW, nil, PChar(ExtractFilePath(LTool)), LStart, LInfo) then
  begin
    Result := TNetResult.Create;
    Result.Error := 'The .NET tool could not be started: ' + SysErrorMessage(GetLastError);
    Exit;
  end;
  try
    if WaitForSingleObject(LInfo.hProcess, ATimeoutMs) = WAIT_TIMEOUT then
    begin
      TerminateProcess(LInfo.hProcess, 1);
      Result := TNetResult.Create;
      Result.Error := 'The .NET tool did not finish in time and was stopped';
      Exit;
    end;
    GetExitCodeProcess(LInfo.hProcess, LExit);
  finally
    CloseHandle(LInfo.hThread);
    CloseHandle(LInfo.hProcess);
  end;
  if not TFile.Exists(LOut) then
  begin
    Result := TNetResult.Create;
    Result.Error := Format('The .NET tool made no result (exit code %d). Is the .NET 9 runtime installed?', [LExit]);
    Exit;
  end;
  try
    LJson := TFile.ReadAllText(LOut, TEncoding.UTF8);
  finally
    TFile.Delete(LOut);
  end;
  Result := ParseNetResult(LJson);
  if (not Result.Valid) and (Result.Error = '') then
    Result.Error := 'The file is not a .NET assembly';
end;

function DecompileNetFile(const APath: string; out ASource, AError: string; const AReader: string; const ATimeoutMs: Cardinal): Boolean;
var
  LTool, LOut, LCommand: string;
  LStart: TStartupInfo;
  LInfo: TProcessInformation;
  LExit: DWORD;
  LRoot: TJSONValue;
begin
  Result := False;
  ASource := '';
  AError := '';
  LTool := NetWorkerPath;
  if LTool = '' then
  begin
    AError := 'NativeLens.ManagedWorker.exe was not found. Build dotnet\NativeLens.ManagedWorker (dotnet build) or set ' +
      'paths.managedWorker in settings.json to its path. The .NET 9 runtime is needed to run it.';
    Exit;
  end;
  LOut := TPath.Combine(TempFolder, 'nativelens-cs-' + TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '') + '.json');
  LCommand := Format('"%s" decompile "%s" --selector @module --out "%s"', [LTool, APath, LOut]);
  if SameText(AReader, 'dnlib') then
    LCommand := LCommand + ' --reader dnlib';
  UniqueString(LCommand);
  FillChar(LStart, SizeOf(LStart), 0);
  LStart.cb := SizeOf(LStart);
  LStart.dwFlags := STARTF_USESHOWWINDOW;
  LStart.wShowWindow := SW_HIDE;
  if not CreateProcess(nil, PChar(LCommand), nil, nil, False, CREATE_NO_WINDOW, nil, PChar(ExtractFilePath(LTool)), LStart, LInfo) then
  begin
    AError := 'The worker could not be started: ' + SysErrorMessage(GetLastError);
    Exit;
  end;
  try
    if WaitForSingleObject(LInfo.hProcess, ATimeoutMs) = WAIT_TIMEOUT then
    begin
      TerminateProcess(LInfo.hProcess, 1);
      AError := 'The worker did not finish in time and was stopped';
      Exit;
    end;
    GetExitCodeProcess(LInfo.hProcess, LExit);
  finally
    CloseHandle(LInfo.hThread);
    CloseHandle(LInfo.hProcess);
  end;
  if not TFile.Exists(LOut) then
  begin
    AError := Format('The worker made no result (exit code %d). Is the .NET 9 runtime installed?', [LExit]);
    Exit;
  end;
  try
    LRoot := TJSONObject.ParseJSONValue(TFile.ReadAllText(LOut, TEncoding.UTF8));
  finally
    TFile.Delete(LOut);
  end;
  try
    if not (LRoot is TJSONObject) then
    begin
      AError := 'The worker result cannot be read';
      Exit;
    end;
    if not JBool(LRoot, 'valid') then
    begin
      // the reason of the worker says it better than a guess: a file with damaged or manipulated metadata is a .NET file that ILSpy cannot read
      AError := JText(LRoot, 'error');
      if AError = '' then
        AError := 'ILSpy could not decompile this file'
      else
        AError := 'ILSpy could not decompile this file: ' + AError;
      Exit;
    end;
    ASource := JText(LRoot, 'source');
    if ASource = '' then
    begin
      AError := 'ILSpy made no C# text for this file (an empty result is not a successful decompilation)';
      Exit;
    end;
    ASource := '// Decompiled by ' + JText(LRoot, 'engine') + ' ' + JText(LRoot, 'engineVersion') + ' from the bytes of ' +
      ExtractFileName(APath) + '.' + sLineBreak +
      '// A reading aid made from the IL, not the original source. NativeLens did not run the file.' + sLineBreak +
      IfThen(JBool(LRoot, 'truncated'), '// The text is cut: the output limit of the worker was reached.' + sLineBreak, '') +
      IfThen(JBool(LRoot, 'metadataRepaired'), '// The metadata of the file was manipulated (' + JText(LRoot, 'metadataTricks') +
        '); it was read through a repaired copy in memory.' + sLineBreak, '') +
      IfThen(JBool(LRoot, 'rewrittenByDnlib'), '// Read by dnlib and rewritten as a copy in memory (other bytes, other hash, bodies encoded again): this is the text of the copy.' + sLineBreak, '') +
      sLineBreak + ASource;
    Result := True;
  finally
    LRoot.Free;
  end;
end;

{ ---------------------------------------------------------------- Graphviz }

function DotQuote(const AText: string): string;
begin
  Result := '"' + AText.Replace('\', '\\').Replace('"', '''').Replace(#13, ' ').Replace(#10, ' ') + '"';
end;

function NetGraphToDot(const AResult: TNetResult): string;
var
  LNode: TNetNode;
  LEdge: TNetEdge;
  LColor, LShape, LStyle, LLabel: string;
  LBuilder: TStringBuilder;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.AppendLine('digraph analysis {');
    LBuilder.AppendLine('  rankdir=LR;');
    LBuilder.AppendLine('  node [fontname="Segoe UI", fontsize=10, style=filled];');
    for LNode in AResult.Nodes do
    begin
      if LNode.Risk = 'high' then LColor := '#f4a6a6'
      else if LNode.Risk = 'medium' then LColor := '#f9d28b'
      else if LNode.Risk = 'low' then LColor := '#f6efa1'
      else LColor := '#e6e6e6';
      if LNode.Kind = 'file' then LShape := 'folder'
      else if LNode.Kind = 'resource' then LShape := 'note'
      else if LNode.Kind = 'source' then LShape := 'invhouse'
      else if LNode.Kind = 'sink' then LShape := 'house'
      else if LNode.Kind = 'payload' then LShape := 'octagon'
      else if LNode.Kind = 'child' then LShape := 'box3d'
      else if LNode.Kind = 'finding' then LShape := 'diamond'
      else LShape := 'box';
      LBuilder.AppendLine(Format('  %s [label=%s, shape=%s, fillcolor="%s"];', [DotQuote(LNode.Id), DotQuote(LNode.Caption), LShape, LColor]));
    end;
    for LEdge in AResult.Edges do
    begin
      if LEdge.Kind = 'data' then LStyle := 'color="#c0392b"'
      else if LEdge.Kind = 'recovered' then LStyle := 'color="#c0392b", style=dashed'
      else if LEdge.Kind = 'calls' then LStyle := 'color="#555555"'
      else LStyle := 'color="#999999"';
      LLabel := '';
      if LEdge.Caption <> '' then
        LLabel := ', fontsize=8, label=' + DotQuote(LEdge.Caption);
      LBuilder.AppendLine(Format('  %s -> %s [%s%s];', [DotQuote(LEdge.Source), DotQuote(LEdge.Target), LStyle, LLabel]));
    end;
    LBuilder.AppendLine('}');
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

function NetAiSummary(const AJson: string): string;
const
  MaxGroups = 40;
  MaxPayloads = 30;
  MaxTypes = 40;
var
  LNet: TNetResult;
  LRoot: TJSONValue;
  LBuilder: TStringBuilder;
  LFinding: TNetFinding;
  LPayload: TNetPayload;
  LChild: TNetChild;
  LKeys: TList<string>;
  LFirst: TDictionary<string, TNetFinding>;
  LCount: TDictionary<string, Integer>;
  LKey, LLine, LName: string;
  LCaps: TJSONObject;
  LPair: TJSONPair;
  LTypes: TJSONArray;
  LItem: TJSONValue;
  LShown, I: Integer;
  LKeyed: TJSONObject;
  LKeyedItems: TJSONArray;
  LKeyedItem: TJSONObject;
  LText, LInput, LAfter: string;

  function Cell(const AText: string): string;
  begin
    Result := StringReplace(StringReplace(AText, '|', '/', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
    if Length(Result) > 140 then
      Result := Copy(Result, 1, 137) + '...';
  end;

begin
  Result := '';
  if Trim(AJson) = '' then
    Exit;
  LNet := ParseNetResult(AJson);
  try
    if not LNet.Valid then
      Exit;
    LBuilder := TStringBuilder.Create;
    try
      LBuilder.AppendLine('The file is a .NET assembly. NativeLens.NetJson read its metadata and IL as data (nothing was loaded or run); the whole result is in `<name>.net.json`.');
      LBuilder.AppendLine;
      LBuilder.AppendLine('```text');
      for LLine in LNet.Facts do
        LBuilder.AppendLine(LLine);
      LBuilder.AppendLine(Format('Findings              %d high, %d medium, %d low; hidden files %d; analysed on their own %d',
        [LNet.High, LNet.Medium, LNet.Low, LNet.HiddenPayloads, LNet.Children.Count]));
      LBuilder.AppendLine('```');
      LBuilder.AppendLine;

      if LNet.Findings.Count > 0 then
      begin
        LKeys := TList<string>.Create;
        LFirst := TDictionary<string, TNetFinding>.Create;
        LCount := TDictionary<string, Integer>.Create;
        try
          for LFinding in LNet.Findings do
          begin
            LKey := LFinding.Confidence + '|' + LFinding.Id + '|' + LFinding.Title;
            if LCount.ContainsKey(LKey) then
              LCount[LKey] := LCount[LKey] + 1
            else
            begin
              LKeys.Add(LKey);
              LFirst.Add(LKey, LFinding);
              LCount.Add(LKey, 1);
            end;
          end;
          LBuilder.AppendLine('**Findings of the .NET analysis** (statements to check, most serious first; "x2" = the same finding in two methods):');
          LBuilder.AppendLine;
          LBuilder.AppendLine('| Confidence | Finding | Method | Evidence |');
          LBuilder.AppendLine('| --- | --- | --- | --- |');
          LShown := 0;
          for LKey in LKeys do
          begin
            if LShown >= MaxGroups then
              Break;
            Inc(LShown);
            LFinding := LFirst[LKey];
            LLine := '';
            for I := 0 to High(LFinding.Evidence) do
              if I < 2 then
                LLine := LLine + IfThen(LLine <> '', '; ', '') + Trim(LFinding.Evidence[I]);
            LName := LFinding.Title;
            if LCount[LKey] > 1 then
              LName := LName + ' (x' + IntToStr(LCount[LKey]) + ')';
            LBuilder.AppendLine('| ' + LFinding.Confidence + ' | ' + Cell(LName) + ' | ' + Cell(IfThen(LFinding.Method <> '', LFinding.Method, '-')) + ' | ' + Cell(LLine) + ' |');
          end;
          if LKeys.Count > MaxGroups then
            LBuilder.AppendLine('| | ... | | ' + IntToStr(LKeys.Count - MaxGroups) + ' more kinds of finding in `<name>.net.json` |');
          LBuilder.AppendLine;
        finally
          LCount.Free;
          LFirst.Free;
          LKeys.Free;
        end;
      end;

      if LNet.Payloads.Count > 0 then
      begin
        LBuilder.AppendLine('**Hidden files and blocks** (found inside the assembly, for example embedded resources; `.bin` files are written only with an extract folder):');
        LBuilder.AppendLine;
        LBuilder.AppendLine('| Id | Kind | Stored as | Size | Entropy | Where |');
        LBuilder.AppendLine('| --- | --- | --- | --- | --- | --- |');
        LShown := 0;
        for LPayload in LNet.Payloads do
        begin
          if LShown >= MaxPayloads then
            Break;
          Inc(LShown);
          LBuilder.AppendLine('| ' + LPayload.Id + ' | ' + Cell(LPayload.Detail) + ' | ' + Cell(LPayload.StoredAs) + ' | ' + IntToStr(LPayload.Size) + ' | ' +
            FormatFloat('0.00', LPayload.Entropy) + ' | ' + Cell(LPayload.Source) + ' |');
        end;
        if LNet.Payloads.Count > MaxPayloads then
          LBuilder.AppendLine('| | ... | | | | ' + IntToStr(LNet.Payloads.Count - MaxPayloads) + ' more in `<name>.net.json` |');
        LBuilder.AppendLine;
      end;

      if LNet.Children.Count > 0 then
      begin
        LBuilder.AppendLine('**Hidden .NET files that were analysed on their own** (findings per file; the full result of each is under `children` in `<name>.net.json`):');
        LBuilder.AppendLine;
        for LChild in LNet.Children do
          LBuilder.AppendLine('- ' + LChild.Name + ': ' + IntToStr(LChild.High) + ' high, ' + IntToStr(LChild.Medium) + ' medium, ' + IntToStr(LChild.Low) + ' low' +
            IfThen(LChild.Origin <> '', ' (' + LChild.Origin + ')', ''));
        LBuilder.AppendLine;
      end;

      LRoot := TJSONObject.ParseJSONValue(AJson);
      try
        if LRoot is TJSONObject then
        begin
          if LRoot.TryGetValue<TJSONObject>('keyedDecryption', LKeyed) and LKeyed.TryGetValue<TJSONArray>('items', LKeyedItems) and (LKeyedItems.Count > 0) then
          begin
            LBuilder.AppendLine('**Values decrypted with key material that is stored in the file** (the decryption routine was run on the constants of the file by the interpreter; nothing was executed on the system. ' +
              'A row marked "after skipped calls" came after a call of the machine that the interpreter does not know; its result was taken as empty, so the input may depend on it):');
            LBuilder.AppendLine;
            LBuilder.AppendLine('| Routine | Input (start) | Result | Note |');
            LBuilder.AppendLine('| --- | --- | --- | --- |');
            LShown := 0;
            for I := 0 to LKeyedItems.Count - 1 do
            begin
              if (LShown >= 60) or not (LKeyedItems.Items[I] is TJSONObject) then
                Continue;
              LKeyedItem := TJSONObject(LKeyedItems.Items[I]);
              Inc(LShown);
              if not LKeyedItem.TryGetValue<string>('text', LText) then
                if LKeyedItem.TryGetValue<string>('hex', LText) then
                  LText := 'bytes ' + LText + '...'
                else
                  LText := '';
              if not LKeyedItem.TryGetValue<string>('input', LInput) then
                LInput := '';
              LAfter := '';
              if LKeyedItem.TryGetValue<string>('recovered', LName) then
                LAfter := LName
              else if LKeyedItem.GetValue('afterSkippedCalls') <> nil then
                LAfter := 'after skipped calls';
              if not LKeyedItem.TryGetValue<string>('routine', LName) then
                LName := '';
              LBuilder.AppendLine('| ' + Cell(LName) + ' | ' + Cell(LInput) + ' | ' + Cell(LText) + ' | ' + Cell(LAfter) + ' |');
            end;
            if LKeyedItems.Count > 60 then
              LBuilder.AppendLine('| | | ... ' + IntToStr(LKeyedItems.Count - 60) + ' more in `<name>.net.json` under `keyedDecryption` | |');
            LBuilder.AppendLine;
          end;

          if LRoot.TryGetValue<TJSONObject>('capabilities', LCaps) and (LCaps.Count > 0) then
          begin
            LBuilder.AppendLine('**What the IL calls, by kind** (call sites in the assembly itself; a legitimate program uses the same calls):');
            LBuilder.AppendLine;
            for LPair in LCaps do
              LBuilder.AppendLine('- ' + LPair.JsonString.Value + ': ' + JText(LPair.JsonValue, 'calls') + ' call(s) in ' + JText(LPair.JsonValue, 'methods') + ' method(s)');
            LBuilder.AppendLine;
          end;
          LTypes := JArray(LRoot, 'typeList');
          if (LTypes <> nil) and (LTypes.Count > 0) then
          begin
            LLine := '';
            LShown := 0;
            for LItem in LTypes do
            begin
              LName := JText(LItem, 'name');
              if (LName = '') or (LName = '<Module>') or (Pos('<', LName) > 0) or (Pos('+', LName) > 0) then
                Continue;
              if LShown >= MaxTypes then
                Break;
              Inc(LShown);
              LLine := LLine + IfThen(LLine <> '', ', ', '') + LName + ' (' + JText(LItem, 'methods') + ')';
            end;
            if LLine <> '' then
            begin
              LBuilder.AppendLine('**Types of the assembly** (name and number of methods; compiler-made and nested types left out; the names are the names in the file, which can be chosen freely):');
              LBuilder.AppendLine;
              LBuilder.AppendLine(LLine);
              LBuilder.AppendLine;
            end;
          end;
        end;
      finally
        LRoot.Free;
      end;
      LBuilder.AppendLine('The IL of the methods behind a finding is in `<name>.net.json` under `code` and `methodDetails`; the managed code was not turned into pseudo-Pascal.');
      Result := LBuilder.ToString;
    finally
      LBuilder.Free;
    end;
  finally
    LNet.Free;
  end;
end;

end.
