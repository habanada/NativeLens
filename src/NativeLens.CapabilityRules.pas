// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.CapabilityRules;

// Capability rules from files, in addition to the built-in ones of NativeLens.PeCapabilities. Every file capability-rules*.json in a folder "behavior" of the data
// folder, of the folder data next to the program or of a folder data above it is read, once, before the first matching. The format:
//
//   { "capabilities": [ { "category": "Credentials", "name": "Reads stored credentials", "level": 2,
//                         "needs": "CryptUnprotectData|s:login data + s:sqlite", "note": "" } ] }
//
// needs: requirements separated by " + ", alternatives by "|". "s:" is a text (case does not matter), "n:" a part of the name of a routine, anything else an
// imported function or a function that the code names to look it up. level: 0 information, 1 notable, 2 suspicious in combination. A rule with the category
// and name of another one is a second way to the same capability.

interface

// the files that could not be read, one line each ('' when all were fine); filled when the rules are loaded
var
  CapabilityRuleErrors: string;

implementation

uses
  System.SysUtils, System.IOUtils, System.JSON, System.Generics.Collections, NativeLens.AppPath, NativeLens.Config, NativeLens.PeCapabilities;

procedure LoadFile(const AFile: string);
var
  LRoot, LItem: TJSONValue;
  LList: TJSONArray;
  LObject: TJSONObject;
  LCategory, LName, LNeeds, LNote: string;
  LLevel: Integer;
begin
  try
    LRoot := TJSONObject.ParseJSONValue(TFile.ReadAllText(AFile, TEncoding.UTF8));
    try
      if not ((LRoot is TJSONObject) and TJSONObject(LRoot).TryGetValue<TJSONArray>('capabilities', LList)) then
        raise EConvertError.Create('no list "capabilities"');
      for LItem in LList do
        if LItem is TJSONObject then
        begin
          LObject := TJSONObject(LItem);
          if not (LObject.TryGetValue<string>('category', LCategory) and LObject.TryGetValue<string>('name', LName) and LObject.TryGetValue<string>('needs', LNeeds)) then
            Continue;
          if not LObject.TryGetValue<Integer>('level', LLevel) then LLevel := 0;
          if not LObject.TryGetValue<string>('note', LNote) then LNote := '';
          if (Trim(LNeeds) <> '') and (LLevel >= 0) and (LLevel <= 2) then
            AddCapabilityRule(LCategory, LName, LLevel, LNeeds, LNote);
        end;
    finally
      LRoot.Free;
    end;
  except
    on E: Exception do
      CapabilityRuleErrors := CapabilityRuleErrors + AFile + ': ' + E.Message + sLineBreak;
  end;
end;

procedure LoadRules;
var
  LFolders: TList<string>;
  LFolder, LFile, LUp: string;
  I: Integer;

  procedure Add(const APath: string);
  var
    LFull: string;
  begin
    LFull := IncludeTrailingPathDelimiter(TPath.GetFullPath(APath));
    for var LHave in LFolders do
      if SameText(LHave, LFull) then Exit;
    LFolders.Add(LFull);
  end;

begin
  LFolders := TList<string>.Create;
  try
    Add(TPath.Combine(DataFolder, 'behavior'));
    LUp := IncludeTrailingPathDelimiter(ModuleDir);
    // next to the program, and up to the folder of the repository when the program was built there (bin\Win64\Release)
    for I := 0 to 3 do
    begin
      Add(LUp + 'data\behavior');
      LUp := ExtractFilePath(ExcludeTrailingPathDelimiter(LUp));
      if LUp = '' then Break;
    end;
    for LFolder in LFolders do
      if TDirectory.Exists(LFolder) then
      begin
        for LFile in TDirectory.GetFiles(LFolder, 'capability-rules*.json') do
          LoadFile(LFile);
        // only the first folder that has files counts, so that the same rules are not read twice
        if Length(TDirectory.GetFiles(LFolder, 'capability-rules*.json')) > 0 then Break;
      end;
  finally
    LFolders.Free;
  end;
end;

initialization
  ExtraRulesLoader := LoadRules;

end.
