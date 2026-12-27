// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Core;

// The engine behind nativelens.dll, without the C interface: analyse a file with the steps of a flow and give the result as one JSON text.
// The result holds what the headless program (NativeLens.Auto) would have written to files, in memory: the same steps, the same texts. Files are only read.
//
//   options (JSON object, all optional):
//     "steps"            ["kind", "pe-json --functions", "delphi", ...]   the steps to run (see nl_describe); default: the steps of NativeLens.Auto
//     "flow"             "kind\nif delphi: delphi\n..."                    the same as a flow text (with "if <tag>:" conditions); wins over "steps"
//     "yara_rules"       "C:\\rules"                                       folder with *.yar / *.yara; without it the default steps run no YARA scan
//     "include_outputs"  true | false                                      the texts of the steps in the result (default true); false: only their names and sizes
//     "include_log"      true | false                                      the progress lines of the run in the result (default false)
//     "output_dir"       "C:\\out"                                         write the files there as NativeLens.Auto does (then "outputs" lists names and sizes only)
//     "reset_yara"       true | false                                      compile the rules again for this call (after a rule file changed)
//     "max_file_mb"      96                                                files larger than this are refused (at most 96)

interface

const
  NlInterfaceVersion = 1;
  NlVersion = '1.0.0';

  // the codes of a failure of the call itself ("error_code" in the result); a step that fails is in "failed", not here
  NlErrBadOptions = 1;      // the options are not a JSON object, an option is unknown or has the wrong type
  NlErrFileNotFound = 2;    // no path given, the file does not exist or is not a file
  NlErrFileTooLarge = 3;    // larger than max_file_mb
  NlErrBadSteps = 4;        // the steps or the flow cannot be read, or name a step that is not an analysis step
  NlErrInternal = 9;        // an exception inside the library (the text says which)

// The analysis of one file as JSON text. Never raises: a failure is {"ok":false,"error":"..."}.
function NlAnalyzeFile(const APath, AOptionsJson: string): string;
// What the library offers: version, steps with their options, the options of the call, the default steps (JSON text).
function NlDescribe: string;
// Frees what the library keeps between calls (the compiled YARA rules).
procedure NlReset;

implementation

uses
  System.SysUtils, System.Classes, System.IOUtils, System.JSON, System.SyncObjs, System.Generics.Collections, System.StrUtils, System.Math,
  NativeLens.Flow, NativeLens.Auto;

type
  TNlOptions = record
    Flow: string;
    Steps: TArray<string>;
    YaraRules: string;
    OutputDir: string;
    IncludeOutputs: Boolean;
    IncludeLog: Boolean;
    ResetYara: Boolean;
    MaxFileMB: Integer;
  end;

var
  // one analysis at a time: the steps keep state (the compiled rules) and the sink of the output is one variable
  GLock: TCriticalSection;

function NewRoot: TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('interface_version', TJSONNumber.Create(NlInterfaceVersion));
end;

function ErrorName(const ACode: Integer): string;
begin
  case ACode of
    NlErrBadOptions: Result := 'bad_options';
    NlErrFileNotFound: Result := 'file_not_found';
    NlErrFileTooLarge: Result := 'file_too_large';
    NlErrBadSteps: Result := 'bad_steps';
  else
    Result := 'internal';
  end;
end;

function ErrorJson(const ACode: Integer; const AMessage, APath: string): string;
var
  LRoot: TJSONObject;
begin
  LRoot := NewRoot;
  try
    LRoot.AddPair('ok', TJSONBool.Create(False));
    if APath <> '' then
      LRoot.AddPair('file', APath);
    LRoot.AddPair('error_code', TJSONNumber.Create(ACode));
    LRoot.AddPair('error_name', ErrorName(ACode));
    LRoot.AddPair('error', AMessage);
    Result := LRoot.ToJSON;
  finally
    LRoot.Free;
  end;
end;

function StringArray(const AItems: TArray<string>): TJSONArray;
var
  LItem: string;
begin
  Result := TJSONArray.Create;
  for LItem in AItems do
    Result.Add(LItem);
end;

function ParseOptions(const AJson: string; out AOptions: TNlOptions; out AError: string): Boolean;
var
  LValue: TJSONValue;
  LObject: TJSONObject;
  LPair: TJSONPair;
  LName, LText: string;
  LBool: Boolean;
  LNumber: Integer;
  LArray: TJSONArray;
  I: Integer;
begin
  AOptions := Default(TNlOptions);
  AOptions.IncludeOutputs := True;
  AOptions.MaxFileMB := 96;
  AError := '';
  Result := True;
  if Trim(AJson) = '' then
    Exit;
  LValue := TJSONObject.ParseJSONValue(AJson);
  try
    if not (LValue is TJSONObject) then
    begin
      AError := 'the options are not a JSON object';
      Exit(False);
    end;
    LObject := TJSONObject(LValue);
    for LPair in LObject do
    begin
      LName := LPair.JsonString.Value;
      if (LName = 'flow') or (LName = 'yara_rules') or (LName = 'output_dir') then
      begin
        if not LPair.JsonValue.TryGetValue<string>(LText) then
        begin
          AError := 'option "' + LName + '" must be a string';
          Exit(False);
        end;
        if LName = 'flow' then AOptions.Flow := LText
        else if LName = 'yara_rules' then AOptions.YaraRules := LText
        else AOptions.OutputDir := LText;
      end
      else if (LName = 'include_outputs') or (LName = 'include_log') or (LName = 'reset_yara') then
      begin
        if not LPair.JsonValue.TryGetValue<Boolean>(LBool) then
        begin
          AError := 'option "' + LName + '" must be true or false';
          Exit(False);
        end;
        if LName = 'include_outputs' then AOptions.IncludeOutputs := LBool
        else if LName = 'include_log' then AOptions.IncludeLog := LBool
        else AOptions.ResetYara := LBool;
      end
      else if LName = 'max_file_mb' then
      begin
        if not LPair.JsonValue.TryGetValue<Integer>(LNumber) or (LNumber < 1) then
        begin
          AError := 'option "max_file_mb" must be a number of at least 1';
          Exit(False);
        end;
        AOptions.MaxFileMB := Min(LNumber, 96);
      end
      else if LName = 'steps' then
      begin
        if not (LPair.JsonValue is TJSONArray) then
        begin
          AError := 'option "steps" must be an array of strings';
          Exit(False);
        end;
        LArray := TJSONArray(LPair.JsonValue);
        SetLength(AOptions.Steps, LArray.Count);
        for I := 0 to LArray.Count - 1 do
          AOptions.Steps[I] := LArray.Items[I].Value;
      end
      else
      begin
        AError := 'unknown option "' + LName + '" (steps, flow, yara_rules, output_dir, include_outputs, include_log, reset_yara, max_file_mb)';
        Exit(False);
      end;
    end;
  finally
    LValue.Free;
  end;
end;

// The flow of the call: the text of "flow", else the lines of "steps", else the default steps (with the yara step only when a rules folder is given)
function BuildFlow(const AOptions: TNlOptions; out AFlow: TFlow; out AError: string): Boolean;
var
  LText, LStepName: string;
  LKept: TArray<TFlowStep>;
  I: Integer;
  LCustom: Boolean;
begin
  AError := '';
  LCustom := (AOptions.Flow <> '') or (Length(AOptions.Steps) > 0);
  if AOptions.Flow <> '' then
    LText := AOptions.Flow
  else if Length(AOptions.Steps) > 0 then
    LText := string.Join(sLineBreak, AOptions.Steps)
  else
    LText := DefaultAutoFlow;
  AFlow := ParseFlow(LText);
  if Length(AFlow.Errors) > 0 then
  begin
    AError := 'the steps cannot be read: ' + string.Join('; ', AFlow.Errors);
    Exit(False);
  end;
  for I := 0 to High(AFlow.Steps) do
    if not IsHeadlessVerb(AFlow.Steps[I].Verb) then
    begin
      LStepName := AFlow.Steps[I].Verb;
      AError := 'the step "' + LStepName + '" is not an analysis step (see nl_describe)';
      Exit(False);
    end;
  LKept := nil;
  for I := 0 to High(AFlow.Steps) do
  begin
    if AFlow.Steps[I].Verb = 'yara' then
    begin
      // the default steps run YARA only when asked for; a step of the caller without a folder gets the folder of the call
      if (not LCustom) and (AOptions.YaraRules = '') then
        Continue;
      if (AFlow.Steps[I].Arg = '') and (AOptions.YaraRules <> '') then
        AFlow.Steps[I].Arg := AOptions.YaraRules;
    end;
    LKept := LKept + [AFlow.Steps[I]];
  end;
  AFlow.Steps := LKept;
  Result := True;
end;

function NlAnalyzeFile(const APath, AOptionsJson: string): string;
var
  LOptions: TNlOptions;
  LError: string;
  LFlow: TFlow;
  LResult: TAutoFileResult;
  LNames, LTexts, LLog: TList<string>;
  LRoot, LOutput: TJSONObject;
  LOutputs: TJSONArray;
  I: Integer;
  LSize: Int64;
  LOutDir: string;
begin
  try
    if not ParseOptions(AOptionsJson, LOptions, LError) then
      Exit(ErrorJson(NlErrBadOptions, LError, APath));
    if APath = '' then
      Exit(ErrorJson(NlErrFileNotFound, 'no file given', APath));
    if not TFile.Exists(APath) then
      Exit(ErrorJson(NlErrFileNotFound, 'the file does not exist or is not a file', APath));
    LSize := TFile.GetSize(APath);
    if LSize > Int64(LOptions.MaxFileMB) * 1024 * 1024 then
      Exit(ErrorJson(NlErrFileTooLarge, Format('the file is larger than %d MB (option max_file_mb)', [LOptions.MaxFileMB]), APath));
    if not BuildFlow(LOptions, LFlow, LError) then
      Exit(ErrorJson(NlErrBadSteps, LError, APath));
    LNames := TList<string>.Create;
    LTexts := TList<string>.Create;
    LLog := TList<string>.Create;
    try
      GLock.Enter;
      try
        if LOptions.ResetYara then
          AutoReset;
        if LOptions.OutputDir = '' then
        begin
          LOutDir := '';
          SetAutoSink(
            procedure(const AName, AText: string)
            begin
              LNames.Add(AName);
              LTexts.Add(AText);
            end);
        end
        else
          LOutDir := LOptions.OutputDir;
        try
          LResult := RunFlowOnFile(LFlow, APath, LOutDir,
            procedure(const AText: string)
            begin
              LLog.Add(AText);
            end);
        finally
          SetAutoSink(nil);
        end;
      finally
        GLock.Leave;
      end;
      LRoot := NewRoot;
      try
        LRoot.AddPair('ok', TJSONBool.Create(LResult.Ok));
        LRoot.AddPair('file', APath);
        LRoot.AddPair('size', TJSONNumber.Create(LSize));
        LRoot.AddPair('kind', LResult.Kind);
        LRoot.AddPair('tags', StringArray(LResult.Tags));
        LRoot.AddPair('details', StringArray(LResult.Details));
        if LResult.Imphash <> '' then
          LRoot.AddPair('imphash', LResult.Imphash);
        if LResult.Sha256 <> '' then
          LRoot.AddPair('sha256', LResult.Sha256);
        LRoot.AddPair('steps_run', TJSONNumber.Create(LResult.StepsRun));
        LRoot.AddPair('steps_skipped', TJSONNumber.Create(LResult.StepsSkipped));
        LRoot.AddPair('failed', StringArray(LResult.Failed));
        LOutputs := TJSONArray.Create;
        if LOptions.OutputDir = '' then
          for I := 0 to LNames.Count - 1 do
          begin
            LOutput := TJSONObject.Create;
            LOutput.AddPair('name', LNames[I]);
            LOutput.AddPair('chars', TJSONNumber.Create(Length(LTexts[I])));
            if LOptions.IncludeOutputs then
              LOutput.AddPair('text', LTexts[I]);
            LOutputs.AddElement(LOutput);
          end
        else
        begin
          LRoot.AddPair('written', StringArray(LResult.Written));
        end;
        LRoot.AddPair('outputs', LOutputs);
        if LOptions.IncludeLog then
          LRoot.AddPair('log', StringArray(LLog.ToArray));
        Result := LRoot.ToJSON;
      finally
        LRoot.Free;
      end;
    finally
      LNames.Free;
      LTexts.Free;
      LLog.Free;
    end;
  except
    on E: Exception do
      Result := ErrorJson(NlErrInternal, E.ClassName + ': ' + E.Message, APath);
  end;
end;

procedure NlReset;
begin
  GLock.Enter;
  try
    AutoReset;
  finally
    GLock.Leave;
  end;
end;

function Step(const AVerb, ADescription: string; const AOptions: array of string): TJSONObject;
var
  LOptions: TJSONArray;
  LOption: string;
begin
  Result := TJSONObject.Create;
  Result.AddPair('step', AVerb);
  Result.AddPair('description', ADescription);
  LOptions := TJSONArray.Create;
  for LOption in AOptions do
    LOptions.Add(LOption);
  Result.AddPair('options', LOptions);
end;

function Option(const AName, AType, ADefault, ADescription: string): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('name', AName);
  Result.AddPair('type', AType);
  Result.AddPair('default', ADefault);
  Result.AddPair('description', ADescription);
end;

function ErrorCodeItem(const ACode: Integer): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('code', TJSONNumber.Create(ACode));
  Result.AddPair('name', ErrorName(ACode));
end;

function NlDescribe: string;
var
  LRoot: TJSONObject;
  LSteps, LOptions, LCodes: TJSONArray;
begin
  LRoot := NewRoot;
  try
    LRoot.AddPair('version', NlVersion);
    LSteps := TJSONArray.Create;
    LSteps.AddElement(Step('kind', 'the kind and the tags of the file (Delphi, .NET, packed, x64 ...)', []));
    LSteps.AddElement(Step('pe-json', 'the PE analysis as JSON (output: <name>.json)', ['--no-tree', '--sig', '--strings', '--functions']));
    LSteps.AddElement(Step('pe-report', 'the readable report: "pe-report html" or "pe-report md" (output: <name>.report.html|md)', []));
    LSteps.AddElement(Step('delphi', 'the Delphi analysis: classes, methods, forms, handlers (output: <name>.delphi.txt)', []));
    LSteps.AddElement(Step('net', 'the .NET analysis as JSON (output: <name>.net.json)', []));
    LSteps.AddElement(Step('embedded', 'PE files inside the file: kind, size, SHA-256 (output: <name>.embedded.txt; with --extract the PE files are written as .bin in <name>.embedded and the flow runs on each)', ['--extract']));
    LSteps.AddElement(Step('unwrap', 'a program that a wrapper keeps in pieces: its header inside a section, its sections in the file moved by the same amount; put back together from the bytes (output: <name>.unwrap.txt; with --extract the program is written as .bin and read like a part of the file)', ['--extract']));
    LSteps.AddElement(Step('unpack', 'a packed program: its loader is carried out by the interpreter on a made-up machine (nothing is run on the processor) until it jumps into the unpacked code; the memory is written as a PE file with a real import directory, never to be started (output: <name>.unpack.txt; with --extract the file is written as .bin in <name>.unpacked and the flow runs on it)', ['--extract']));
    LSteps.AddElement(Step('emulate', 'a 64 bit loader started in the interpreter on a made-up machine (nothing is run on the processor): the PE files that it builds in its own memory, as they were before it wiped them (output: <name>.emulate.txt; with --extract the programs are written as .bin and read like parts of the file; only for a file with an encoded or encrypted part of 64 KB or more, --force skips that test)', ['--extract', '--force']));
    LSteps.AddElement(Step('blobs', 'text blocks that are an encoding of bytes (base64, base85, hex): where they lie, how they decode, how random the decoded bytes look and what they are (output: <name>.blobs.txt; with --extract the decoded bytes are written as .bin in <name>.blobs)', ['--extract']));
    LSteps.AddElement(Step('decrypt-strings', 'texts that the program keeps encrypted and decrypts one by one (a routine called from many places that gets the address of an encrypted text): found by trying XOR with a key in the data and one-byte ways; nothing is run (output: <name>.strings.txt)', []));
    LSteps.AddElement(Step('decrypt-data', 'the resources and the overlay read as they are and as hex, base64 or base85 text, tried with XOR, RC4, AES, DES, 3DES, RC2, TEA, XTEA, XXTEA and Blowfish and the texts of the file as keys (with MD5 and SHA-1 of them); the work is divided among the processors; nothing is run (output: <name>.decrypt.txt, <name>.decrypt.decoded.txt; with --extract the decoded bytes in <name>.decrypt)', ['--extract', '--threads', '--key', '--digits', '--max-keys', '--seconds']));
    LSteps.AddElement(Step('installer', 'installers and self-extracting archives (NSIS, Inno Setup, WiX Burn, InstallShield, 7-Zip/RAR/ZIP SFX, IExpress): the family, where the stub ends and the payload starts (output: <name>.installer.txt; with --extract the stub, the payload and the pieces are written as .bin in <name>.installer, the programs inside are taken out with 7z.exe or innoextract.exe, and the flow runs on the stub and on each program)', ['--extract']));
    LSteps.AddElement(Step('nsis', 'the header of an NSIS installer unpacked in memory: the texts of the script (addresses, files, plugin calls, commands) (output: <name>.nsis.txt; with --extract the programs and scripts of the installer are written as .bin in <name>.nsis and the flow runs on each; 7z.exe is the fallback)', ['--extract']));
    LSteps.AddElement(Step('autoit', 'the script of a compiled AutoIt program (output: <name>.au3 and <name>.autoit.txt)', []));
    LSteps.AddElement(Step('matlab', 'the archive of a MATLAB Compiler program (output: <name>.matlab.txt)', []));
    LSteps.AddElement(Step('yara', 'YARA rules of a folder: "yara <folder>" or the option yara_rules (output: <name>.yara.txt)', []));
    LSteps.AddElement(Step('pseudo', 'the routines as Pascal-like text, a reading of the machine code (output: <name>.pseudo.pas)', ['--rva <hex>', '--max <n>', '--named', '--skip-thunks', '--app', '--addresses', '--catalogs <folder>', '--ai', '--exact', '--kb <file.nlkb|off>', '--kb-profile <name>']));
    LSteps.AddElement(Step('ai-bundle', 'one entry text for an outside reader (a person or a language model): the PE report, the hypotheses, the imports by use and the reading of the code in one order (output: <name>.ai\AI-REPORT.md; needs the steps pe-report md, hypotheses and pseudo --ai before it)', []));
    LSteps.AddElement(Step('attack', 'the MITRE ATT&CK techniques that the capability hints of the file point to; a hint is not a verdict (output: <name>.attack.md and <name>.attack.json, a layer for the ATT&CK Navigator)', []));
    LSteps.AddElement(Step('document', 'a file that is not a program: a script (PowerShell, VBScript, JScript, batch, HTA), an Office document (macros are read), RTF, PDF, a shortcut or a ZIP archive; encoded parts are made readable (output: <name>.document.md and <name>.document.decoded.txt)', []));
    LSteps.AddElement(Step('shellcode', 'code without a PE header (shellcode, a decoded payload): signs of position independent code, function names by hash, text built on the stack; written only when the signs are clear (output: <name>.shellcode.md)', []));
    LSteps.AddElement(Step('yara-suggest', 'a YARA rule from the rare strings of the file, for any kind of program; with --clean <folder> (or paths.cleanFolder of settings.json) the strings that the clean programs of the folder carry are dropped. A suggestion for a person to test, not a finished rule (output: <name>.suggested.yar)', ['--clean <folder>']));
    LSteps.AddElement(Step('transform', 'the transformation chain of the hex editor on the bytes of the file: "transform xor 5a | unbase64 | zlib" (steps: xor, add, sub, rol, ror, not, neg, reverse, bswap16, bswap32, base64, unbase64, hex, unhex, inflate, zlib, gunzip, rc4, slice, skip, take, utf16, toutf16, urldecode, rot13, upper, lower, xorinc, addinc, strings) (output: <name>.transformed.bin)', []));
    LSteps.AddElement(Step('stats', 'entropy, the shares of zero and printable bytes, a guess of a repeating xor key and the parts with an entropy near 8 (output: <name>.stats.txt)', []));
    LSteps.AddElement(Step('struct', 'a structure laid over the bytes: "struct IMAGE_FILE_HEADER at 0x80" (built-in: PE headers, ZIP, PNG, BMP, ELF; "defs <file>" adds your own; without a name the structure is guessed) (output: <name>.struct.txt)', ['at <offset>', 'defs <file>']));
    LSteps.AddElement(Step('regions', 'the named parts of the file (headers, sections, data directories, entry point, overlay, files inside, parts with an entropy near 8) as JSON for the hex editor and other tools (output: <name>.regions.json)', []));
    LSteps.AddElement(Step('ioc', 'indicators that the file carries as text: URLs, IP addresses, domains, e-mail addresses, registry keys, paths, user agents, PDB paths, hashes (output: <name>.ioc.csv, <name>.ioc.txt and <name>.ioc.misp.json, a MISP event; nothing is marked for detection)', []));
    LSteps.AddElement(Step('hypotheses', 'statements to check with the evidence for and against and what is missing (output: <name>.hypotheses.json and <name>.hypotheses.txt)', ['--no-states', '--code']));
    LRoot.AddPair('steps', LSteps);
    LOptions := TJSONArray.Create;
    LOptions.AddElement(Option('steps', 'array of strings', 'the default steps', 'the steps to run, one per entry; with "if <tag>: " in front they run only for files with the tag'));
    LOptions.AddElement(Option('flow', 'string', '', 'the steps as the text of a flow file; wins over "steps"'));
    LOptions.AddElement(Option('yara_rules', 'string', '', 'folder with *.yar / *.yara files; the default steps run YARA only when it is given'));
    LOptions.AddElement(Option('include_outputs', 'boolean', 'true', 'the texts of the steps in the result; false: names and sizes only'));
    LOptions.AddElement(Option('include_log', 'boolean', 'false', 'the progress lines of the run in the result'));
    LOptions.AddElement(Option('output_dir', 'string', '', 'write the files to this folder like NativeLens.Auto does'));
    LOptions.AddElement(Option('reset_yara', 'boolean', 'false', 'compile the YARA rules again for this call'));
    LOptions.AddElement(Option('max_file_mb', 'integer', '96', 'refuse larger files (at most 96)'));
    LRoot.AddPair('options', LOptions);
    LCodes := TJSONArray.Create;
    LCodes.AddElement(ErrorCodeItem(NlErrBadOptions));
    LCodes.AddElement(ErrorCodeItem(NlErrFileNotFound));
    LCodes.AddElement(ErrorCodeItem(NlErrFileTooLarge));
    LCodes.AddElement(ErrorCodeItem(NlErrBadSteps));
    LCodes.AddElement(ErrorCodeItem(NlErrInternal));
    LRoot.AddPair('error_codes', LCodes);
    LRoot.AddPair('default_steps', DefaultAutoFlow);
    Result := LRoot.ToJSON;
  finally
    LRoot.Free;
  end;
end;

initialization
  GLock := TCriticalSection.Create;

finalization
  GLock.Free;

end.
