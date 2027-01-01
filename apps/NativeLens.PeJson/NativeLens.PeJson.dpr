// SPDX-License-Identifier: MIT
program NativeLensPeJson;

{$R 'NativeLens.PeJson.res'}

// Headless PE export: NativeLens.PeJson <file|folder> [--out <file|folder>] [--no-tree] [--sig] [--strings] [--functions] [--recurse]
// Reads files only; nothing is executed.

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  System.JSON,
  Winapi.Windows,
  NativeLens.PeOrdinals in '..\..\src\pe\NativeLens.PeOrdinals.pas',
  NativeLens.PeCarve in '..\..\src\pe\NativeLens.PeCarve.pas',
  NativeLens.PeInstallers in '..\..\src\pe\NativeLens.PeInstallers.pas',
  NativeLens.PeLayout in '..\..\src\pe\NativeLens.PeLayout.pas',
  NativeLens.PeCaves in '..\..\src\pe\NativeLens.PeCaves.pas',
  NativeLens.PeTree in '..\..\src\pe\NativeLens.PeTree.pas',
  NativeLens.PeSectionNames in '..\..\src\pe\NativeLens.PeSectionNames.pas',
  NativeLens.PeSignatures in '..\..\src\pe\NativeLens.PeSignatures.pas',
  NativeLens.PeInfo in '..\..\src\pe\NativeLens.PeInfo.pas',
// Copyright (c) 2026 Selahattin Erkoc
  NativeLens.PeSideload in '..\..\src\pe\NativeLens.PeSideload.pas',
  NativeLens.PeExtras in '..\..\src\pe\NativeLens.PeExtras.pas',
  NativeLens.CodeCorrelate in '..\..\src\NativeLens.CodeCorrelate.pas',
  NativeLens.PeCapabilities in '..\..\src\pe\NativeLens.PeCapabilities.pas',
  NativeLens.LoaderScan in '..\..\src\NativeLens.LoaderScan.pas',
  NativeLens.PeStringIntel in '..\..\src\pe\NativeLens.PeStringIntel.pas',
  NativeLens.PeFuzzy in '..\..\src\pe\NativeLens.PeFuzzy.pas',
  NativeLens.PeTimeline in '..\..\src\pe\NativeLens.PeTimeline.pas',
  NativeLens.PeXrefs in '..\..\src\pe\NativeLens.PeXrefs.pas',
  NativeLens.Disasm in '..\..\src\NativeLens.Disasm.pas',
  NativeLens.Disasm.Capstone in '..\..\src\NativeLens.Disasm.Capstone.pas',
  NativeLens.Disasm.NativeAsm in '..\..\src\NativeLens.Disasm.NativeAsm.pas',
  NativeLens.PeAuthenticode in '..\..\src\pe\NativeLens.PeAuthenticode.pas',
  NativeLens.WinImageCheck in '..\..\src\NativeLens.WinImageCheck.pas',
  NativeLens.PeSecurity in '..\..\src\pe\NativeLens.PeSecurity.pas',
  NativeLens.PeReport in '..\..\src\pe\NativeLens.PeReport.pas',
  NativeLens.PeJson in '..\..\src\pe\NativeLens.PeJson.pas';

const
  ExitOk = 0;
  ExitFailed = 1;
  ExitUsage = 2;

var
  GInput, GOut: string;
  GOptions: TPeJsonOptions;
  GRecurse: Boolean;
  GFormat: string;

procedure PrintUsage;
begin
  Writeln('NativeLens.PeJson <file|folder> [--out <file|folder>] [--no-tree] [--sig] [--strings] [--functions] [--format json|html|md] [--recurse]');
  Writeln('  file     JSON to --out, or to standard output');
  Writeln('  folder   one <name>.json per file in the --out folder (required), plus index.json');
  Writeln('  --no-tree  summary only, without the field tree');
  Writeln('  --sig      Authenticode verdict (slower)');
  Writeln('  --strings  classified strings incl. XOR and stack strings (slow)');
  Writeln('  --functions  function list and reference counts (disassembles the code)');
  Writeln('  --format   json (default), html or md: a readable report of one file (implies --sig and --strings)');
  Writeln('  --recurse  include sub folders');
end;

function ParseArguments: Boolean;
var
  I: Integer;
  LArg: string;
begin
  Result := False;
  GOptions := DefaultPeJsonOptions;
  GRecurse := False;
  I := 1;
  while I <= ParamCount do
  begin
    LArg := ParamStr(I);
    if SameText(LArg, '--out') and (I < ParamCount) then
    begin
      Inc(I);
      GOut := ParamStr(I);
    end
    else if SameText(LArg, '--no-tree') then
      GOptions.IncludeTree := False
    else if SameText(LArg, '--sig') then
      GOptions.VerifySignature := True
    else if SameText(LArg, '--strings') then
      GOptions.IncludeStrings := True
    else if SameText(LArg, '--functions') then
      GOptions.IncludeFunctions := True
    else if SameText(LArg, '--format') and (I < ParamCount) then
    begin
      Inc(I);
      GFormat := LowerCase(ParamStr(I));
      if (GFormat <> 'json') and (GFormat <> 'html') and (GFormat <> 'md') then
        Exit;
    end
    else if SameText(LArg, '--recurse') then
      GRecurse := True
    else if (LArg <> '') and (LArg[1] <> '-') and (GInput = '') then
      GInput := LArg
    else
      Exit;
    Inc(I);
  end;
  // a report is made from the complete analysis
  if (GFormat = 'html') or (GFormat = 'md') then
  begin
    GOptions.IncludeTree := False;
    GOptions.IncludeStrings := True;
    GOptions.VerifySignature := True;
  end;
  Result := GInput <> '';
end;

procedure WriteUtf8(const AText: string; const AFileName: string);
begin
  if AFileName = '' then
  begin
    var LBytes := TEncoding.UTF8.GetBytes(AText + sLineBreak);
    var LWritten: Cardinal;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), LBytes[0], Length(LBytes), LWritten, nil);
  end
  else
    TFile.WriteAllText(AFileName, AText, TUTF8Encoding.Create(False));
end;

// "valid" is a JSON boolean (a TJSONBool, not necessarily a TJSONTrue).
function IsValidResult(const AJson: TJSONObject): Boolean;
var
  LValue: Boolean;
begin
  Result := AJson.TryGetValue<Boolean>('valid', LValue) and LValue;
end;

function RunSingle: Integer;
var
  LJson: TJSONObject;
begin
  LJson := PeFileToJson(GInput, GOptions);
  try
    if GFormat = 'html' then
      WriteUtf8(BuildReport(LJson, rfHtml), GOut)
    else if GFormat = 'md' then
      WriteUtf8(BuildReport(LJson, rfMarkdown), GOut)
    else
      WriteUtf8(PeJsonText(LJson), GOut);
    if IsValidResult(LJson) then
      Result := ExitOk
    else
      Result := ExitFailed;
  finally
    LJson.Free;
  end;
end;

function RunFolder: Integer;
var
  LFiles: TArray<string>;
  LFile, LTarget: string;
  LJson, LEntry, LIndex: TJSONObject;
  LList: TJSONArray;
  LValid, LInvalid: Integer;
  LOption: TSearchOption;
begin
  if GOut = '' then
  begin
    PrintUsage;
    Exit(ExitUsage);
  end;
  TDirectory.CreateDirectory(GOut);
  if GRecurse then
    LOption := TSearchOption.soAllDirectories
  else
    LOption := TSearchOption.soTopDirectoryOnly;
  LFiles := TDirectory.GetFiles(GInput, '*', LOption);
  LList := TJSONArray.Create;
  LIndex := TJSONObject.Create;
  try
    LValid := 0;
    LInvalid := 0;
    for LFile in LFiles do
    begin
      LEntry := TJSONObject.Create;
      LList.AddElement(LEntry);
      LEntry.AddPair('file', LFile);
      // one file that cannot be read or written must not end the run
      try
        LJson := PeFileToJson(LFile, GOptions);
        try
          if IsValidResult(LJson) then
          begin
            LTarget := TPath.Combine(GOut, TPath.GetFileName(LFile) + '.' +
              Copy(LJson.GetValue<string>('hashes.sha256'), 1, 8) + '.json');
            WriteUtf8(PeJsonText(LJson), LTarget);
            LEntry.AddPair('json', TPath.GetFileName(LTarget));
            Inc(LValid);
          end
          else
          begin
            Inc(LInvalid);
            LEntry.AddPair('skipped', 'not a valid PE');
          end;
        finally
          LJson.Free;
        end;
      except
        on E: Exception do
        begin
          Inc(LInvalid);
          LEntry.AddPair('skipped', 'error: ' + E.Message);
        end;
      end;
    end;
    LIndex.AddPair('schema', JsonSchemaName);
    LIndex.AddPair('valid', TJSONNumber.Create(LValid));
    LIndex.AddPair('skipped', TJSONNumber.Create(LInvalid));
    LIndex.AddPair('files', LList);
    LList := nil;
    WriteUtf8(PeJsonText(LIndex), TPath.Combine(GOut, 'index.json'));
    Writeln(Format('%d PE file(s) written, %d skipped', [LValid, LInvalid]));
    Result := ExitOk;
  finally
    LList.Free;
    LIndex.Free;
  end;
end;

begin
  try
    if not ParseArguments then
    begin
      PrintUsage;
      ExitCode := ExitUsage;
      Exit;
    end;
    if TDirectory.Exists(GInput) then
      ExitCode := RunFolder
    else if TFile.Exists(GInput) then
      ExitCode := RunSingle
    else
    begin
      Writeln('Not found: ' + GInput);
      ExitCode := ExitFailed;
    end;
  except
    on E: Exception do
    begin
      Writeln('Error: ' + E.Message);
      ExitCode := ExitFailed;
    end;
  end;
end.
