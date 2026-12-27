// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Components;

// The optional parts that NativeLens does not ship: files and programs of other projects (Detect It Easy, Capstone, capa ...) and the knowledge base.
// For each part: what it adds, whether it was found, where it comes from (page, license) and where it has to be put. The GUI shows the list in a window
// (with a download for the files that may be downloaded directly), NativeLens.Auto prints the missing parts at the start of a run.

interface

type
  TLensComponentId = (ciYara, ciDie, ciCapstone, ciSigTxt, ciUserDb, ciKb, ciCapa, ciFloss, ciExifTool, ciSevenZip);

  TLensComponent = record
    Id: TLensComponentId;
    Name: string;
    // what the part adds
    Purpose: string;
    // the page of the project (download or source)
    Url: string;
    LicenseName: string;
    LicenseUrl: string;
    // where the part has to be put (text for a person)
    Where: string;
    // a file that is fetched directly by the download button; '' when the part comes as an archive or a program (then only the page is offered)
    DownloadUrl: string;
    // the name of the downloaded file in the folder of ComponentFolder
    DownloadFile: string;
    // what has to be accepted before the download
    Terms: string;
    Found: Boolean;
    FoundPath: string;
  end;

  TLensComponents = TArray<TLensComponent>;

// Looks on the disk now; every call checks again.
function LensComponents: TLensComponents;

// The data folder (NativeLens.Config.DataFolder: "data" next to the program unless settings.json says otherwise): the folder where downloaded files are put (every program of NativeLens looks there).
function ComponentFolder: string;

// Fetches the file of a component with a DownloadUrl into ComponentFolder. The terms must have been accepted by the caller.
function DownloadComponent(const AComponent: TLensComponent; out AMessage: string): Boolean;

// The lines for a console: the missing parts (AOnlyMissing) or all of them, each with its page and its place.
function ComponentLines(const AOnlyMissing: Boolean): TArray<string>;

implementation

uses
  System.SysUtils, System.Classes, System.IOUtils, System.Net.HttpClient, System.Net.URLClient,
  NativeLens.AppPath, NativeLens.Config, NativeLens.Die, NativeLens.ExternalTool, NativeLens.KbPath, NativeLens.PeSignatures, NativeLens.SevenZip, NativeLens.Settings;

const
  SigUrl = 'https://raw.githubusercontent.com/hasherezade/pe-bear/main/SIG.txt';
  MinSigBytes = 100000;

function ComponentFolder: string;
begin
  Result := DataFolder;
end;

function FirstExisting(const ANames: array of string): string;
var
  LName: string;
begin
  for LName in ANames do
    if FileExists(LName) then
      Exit(LName);
  Result := '';
end;

function FindInDataFolders(const AFileName: string): string;
var
  LDir: string;
begin
  LDir := ModuleDir;
  Result := FirstExisting([TPath.Combine(LDir, AFileName), TPath.Combine(TPath.Combine(LDir, 'data'), AFileName),
    TPath.GetFullPath(TPath.Combine(LDir, '..\..\..\data\' + AFileName)), TPath.Combine(ComponentFolder, AFileName)]);
end;

function FindCapstone: string;
var
  LDir: string;
begin
  LDir := ModuleDir;
  Result := FirstExisting([LDir + 'capstone.dll', LDir + 'lib\capstone\capstone.dll', TPath.GetFullPath(LDir + '..\..\..\lib\capstone\capstone.dll'),
    TPath.GetFullPath(LDir + '..\..\lib\capstone\capstone.dll')]);
end;

function FindKb: string;
var
  LSource: TKbSource;
  LWarning: string;
begin
  Result := ResolveKbFile('', TLensSettings.Load.KbFile, LSource, LWarning);
end;

function Make(const AId: TLensComponentId; const AName, APurpose, AUrl, ALicense, ALicenseUrl, AWhere: string): TLensComponent;
begin
  Result := Default(TLensComponent);
  Result.Id := AId;
  Result.Name := AName;
  Result.Purpose := APurpose;
  Result.Url := AUrl;
  Result.LicenseName := ALicense;
  Result.LicenseUrl := ALicenseUrl;
  Result.Where := AWhere;
end;

function LensComponents: TLensComponents;
var
  LList: TLensComponents;
  LItem: TLensComponent;
  LPath: string;
  LDie, LDiePath: string;

  procedure Add(const AItem: TLensComponent; const APath: string);
  begin
    LItem := AItem;
    LItem.FoundPath := APath;
    LItem.Found := APath <> '';
    SetLength(LList, Length(LList) + 1);
    LList[High(LList)] := LItem;
  end;

begin
  SetLength(LList, 0);
  LPath := FirstExisting([ModuleDir + 'libyara.dll']);
  Add(Make(ciYara, 'libyara.dll (DelphiYara)', 'YARA scans with your own rules: the steps yara and the rules folder',
    'https://github.com/habanda/DelphiYara/releases', 'BSD 3-Clause (YARA), Apache 2.0 (OpenSSL), MIT (DelphiYara)', 'https://github.com/habanda/DelphiYara/blob/main/LICENSES.txt',
    'next to the program (the DLL of the same bitness: Win64 or Win32)'), LPath);
  LDie := DieFolder;
  LDiePath := '';
  if LDie <> '' then
    LDiePath := TPath.Combine(LDie, 'die.dll');
  Add(Make(ciDie, 'Detect It Easy (die.dll and db)', 'names of packers, protectors, compilers and installers',
    'https://github.com/horsicq/Detect-It-Easy', 'MIT', 'https://github.com/horsicq/Detect-It-Easy/blob/master/LICENSE',
    'the folder "die" (with die.dll, the Qt files and the folder db) next to the program, in data\die'),
    LDiePath);
  Add(Make(ciCapstone, 'Capstone (capstone.dll)', 'disassembly of ARM and ARM64 code',
    'https://www.capstone-engine.org/download.html', 'BSD 3-Clause', 'https://github.com/capstone-engine/capstone/blob/next/LICENSE.TXT',
    'next to the program or in lib\capstone (64 bit DLL)'), FindCapstone);
  LItem := Make(ciSigTxt, 'SIG.txt of PE-bear', 'more packer names by byte signatures (the file of NativeLens, data\packers.json, is built in)',
    'https://github.com/hasherezade/pe-bear', 'GPL v2 (PE-bear); the signatures come from the PEiD user database', 'https://github.com/hasherezade/pe-bear/blob/main/LICENSE',
    'next to the program or in its folder data');
  LItem.DownloadUrl := SigUrl;
  LItem.DownloadFile := 'SIG.txt';
  LItem.Terms := 'SIG.txt is a file of the PE-bear project (https://github.com/hasherezade/pe-bear, license GPL v2). Its signatures come from the PEiD user database ' +
    '(converted by crashish); the authors of those signatures are not known and the file has no license of its own. NativeLens does not contain the file. ' +
    'The download saves a copy for your own use in the folder data next to the program.' + sLineBreak + sLineBreak + 'Do you accept the license of PE-bear (GPL v2) and these terms?';
  Add(LItem, FindSignatureFile);
  Add(Make(ciUserDb, 'userdb.txt (PEiD)', 'more packer names by byte signatures in the format of PEiD',
    'http://www.softpedia.com/get/Programming/Packers-Crypters-Protectors/PEiD-updated.shtml', 'no license text; check the terms of the page you get it from', '',
    'next to the program or in its folder data'), FindInDataFolders('userdb.txt'));
  Add(Make(ciKb, 'Knowledge base (.nlkb)', 'names of library routines for the Pascal view (the step pseudo with --kb)',
    '', 'made from your own Delphi installation; not distributed', '',
    'the folder kb next to the program, the option knowledgeBase.file (Options, General) or --kb <file>; made with kb\engine (see kb\README.md)'), FindKb);
  Add(Make(ciCapa, 'capa', 'the step capa: rules of capabilities from Mandiant',
    'https://github.com/mandiant/capa/releases', 'Apache 2.0', 'https://github.com/mandiant/capa/blob/master/LICENSE.txt',
    'tools folder next to the program, on the PATH or named in paths.capa of settings.json'), FindExternalTool(etCapa));
  Add(Make(ciFloss, 'FLOSS', 'the step floss: decoded and stack strings',
    'https://github.com/mandiant/flare-floss/releases', 'Apache 2.0', 'https://github.com/mandiant/flare-floss/blob/master/LICENSE.txt',
    'tools folder next to the program, on the PATH or named in paths.floss of settings.json'), FindExternalTool(etFloss));
  Add(Make(ciExifTool, 'ExifTool', 'the step exiftool: metadata of documents and images',
    'https://exiftool.org', 'Perl Artistic License or GPL', 'https://exiftool.org/#license',
    'tools folder next to the program, on the PATH or named in paths.exiftool of settings.json'), FindExternalTool(etExifTool));
  Add(Make(ciSevenZip, '7-Zip (7z.exe)', 'archives and installers that NativeLens cannot unpack itself',
    'https://www.7-zip.org', 'GNU LGPL (and unRAR restriction)', 'https://www.7-zip.org/license.txt',
    'Program Files, the folder of the program, on the PATH or named in paths.sevenZip of settings.json'), FindSevenZip);
  Result := LList;
end;

function DownloadComponent(const AComponent: TLensComponent; out AMessage: string): Boolean;
var
  LClient: THTTPClient;
  LStream: TMemoryStream;
  LResponse: IHTTPResponse;
  LFolder, LTarget, LTemp: string;
  LText: TBytes;
  LBlocks, I: Integer;
begin
  Result := False;
  AMessage := '';
  if AComponent.DownloadUrl = '' then
  begin
    AMessage := 'This part has no direct download; open its page.';
    Exit;
  end;
  LClient := THTTPClient.Create;
  LStream := TMemoryStream.Create;
  try
    try
      LClient.ConnectionTimeout := 15000;
      LClient.ResponseTimeout := 60000;
      LResponse := LClient.Get(AComponent.DownloadUrl, LStream);
      if LResponse.StatusCode <> 200 then
      begin
        AMessage := 'The server answered ' + IntToStr(LResponse.StatusCode) + ' ' + LResponse.StatusText;
        Exit;
      end;
      if LStream.Size < MinSigBytes then
      begin
        AMessage := 'The file is too small (' + IntToStr(LStream.Size) + ' bytes); not saved.';
        Exit;
      end;
      // SIG.txt: blocks of a name line, a byte count and the bytes, separated by empty lines
      SetLength(LText, LStream.Size);
      LStream.Position := 0;
      LStream.ReadBuffer(LText[0], LStream.Size);
      LBlocks := 0;
      for I := 0 to Length(LText) - 3 do
        if (LText[I] = 10) and ((LText[I + 1] = 10) or ((LText[I + 1] = 13) and (LText[I + 2] = 10))) then
          Inc(LBlocks);
      if LBlocks < 100 then
      begin
        AMessage := 'The file does not look like SIG.txt; not saved.';
        Exit;
      end;
      LFolder := ComponentFolder;
      ForceDirectories(LFolder);
      LTarget := TPath.Combine(LFolder, AComponent.DownloadFile);
      LTemp := LTarget + '.download';
      LStream.SaveToFile(LTemp);
      if FileExists(LTarget) then
        TFile.Delete(LTarget);
      TFile.Move(LTemp, LTarget);
      AMessage := 'Saved to ' + LTarget;
      Result := True;
    except
      on E: Exception do
        AMessage := 'The download failed: ' + E.Message;
    end;
  finally
    LStream.Free;
    LClient.Free;
  end;
end;

function ComponentLines(const AOnlyMissing: Boolean): TArray<string>;
var
  LItem: TLensComponent;
  LList: TArray<string>;
begin
  SetLength(LList, 0);
  for LItem in LensComponents do
    if LItem.Found and AOnlyMissing then
      Continue
    else
    begin
      SetLength(LList, Length(LList) + 1);
      if LItem.Found then
        LList[High(LList)] := '  [x] ' + LItem.Name + '  ' + LItem.FoundPath
      else
      begin
        LList[High(LList)] := '  [ ] ' + LItem.Name + ': ' + LItem.Purpose;
        if LItem.Url <> '' then
          LList[High(LList)] := LList[High(LList)] + sLineBreak + '        from: ' + LItem.Url + '  (' + LItem.LicenseName + ')';
        LList[High(LList)] := LList[High(LList)] + sLineBreak + '        put it: ' + LItem.Where;
      end;
    end;
  Result := LList;
end;

end.
