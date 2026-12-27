// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ConfigTest;

// Checks NativeLens.Config: the file settings.json next to the program (it is written by this program next to its exe), nested entries, escapes, other sections, relative paths,
// the folders for data and temporary files and the values of a single run.
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform ConfigTest.pas   (run it from a folder that is allowed to hold a settings.json)
{$mode delphiunicode}
uses SysUtils, Classes, NativeLens.Config;
var
  GFailed: Integer;

procedure Check(const AName: string; ACondition: Boolean);
begin
  if not ACondition then
  begin
    Inc(GFailed);
    WriteLn('FAIL ', AName);
  end;
end;

procedure WriteConfig(const AText: string);
var
  LList: TStringList;
begin
  LList := TStringList.Create;
  try
    LList.Text := AText;
    LList.SaveToFile(ConfigFileName, TEncoding.UTF8);
  finally
    LList.Free;
  end;
  // the check of the file is by time and size: make the change visible
  Sleep(30);
end;

begin
  WriteConfig('{"general":{"theme":"Dark","refreshMs":1000},"paths":{"temp":"scratch\\tmp","sevenZip":"C:\\Tools\\7z.exe","capaRules":"nonexistent"},' +
    '"emulation":{"runSeconds":33,"stepsMillion":"7","inProcess":true,"engine":"Advanced"},"list":[1,{"a":2},"x"],"scan":{"peLimits":"rows=5,x=\u0041"},"debug":{"diag":false}}');
  Check('text', ConfigText('paths.sevenZip') = 'C:\Tools\7z.exe');
  Check('key case', ConfigText('PATHS.SevenZip') = 'C:\Tools\7z.exe');
  Check('unicode escape', ConfigText('scan.peLimits') = 'rows=5,x=A');
  Check('number', ConfigInt('emulation.runSeconds', 20, 1, 86400) = 33);
  Check('number as text', ConfigInt('emulation.stepsMillion', 250, 1, 1000000) = 7);
  Check('number default', ConfigInt('emulation.memoryMb', 768, 128, 3072) = 768);
  Check('number range', ConfigInt('emulation.runSeconds', 20, 40, 50) = 40);
  Check('flag true', ConfigFlag('emulation.inProcess'));
  Check('flag false', not ConfigFlag('debug.diag'));
  Check('flag missing', not ConfigFlag('debug.nothing'));
  Check('after an array', ConfigText('debug.diag') = 'false');
  Check('default text', ConfigText('paths.floss', 'x') = 'x');
  Check('file that is not there', ConfigFile('paths.sevenZip') = '');
  Check('folder that is not there', ConfigFolder('paths.capaRules') = '');
  // relative temp folder is made next to the program
  Check('temp folder', SameText(TempFolder, ExcludeTrailingPathDelimiter(AppFolder) + '\scratch\tmp'));
  Check('temp folder exists', DirectoryExists(TempFolder));
  // change of the file is seen
  WriteConfig('{"paths":{"temp":""},"emulation":{"runSeconds":5}}');
  Check('changed value', ConfigInt('emulation.runSeconds', 20, 1, 86400) = 5);
  Check('removed value', ConfigText('paths.sevenZip') = '');
  Check('temp folder of Windows', (TempFolder <> '') and DirectoryExists(TempFolder));
  // override of one run
  SetConfigOverride('emulation.runSeconds', '9');
  Check('override', ConfigInt('emulation.runSeconds', 20, 1, 86400) = 9);
  // data folder: next to the program
  Check('data folder', SameText(DataFolder, ExcludeTrailingPathDelimiter(AppFolder) + '\data'));
  Check('data folder exists', DirectoryExists(DataFolder));
  // a damaged file keeps the entries before the damage and does not stop anything
  WriteConfig('{"emulation":{"memoryMb":900},"paths":{"temp":"ab" "x"}');
  Check('damaged: before', ConfigInt('emulation.memoryMb', 768, 128, 3072) = 900);
  WriteConfig('this is not json');
  Check('not json', ConfigText('paths.temp') = '');
  DeleteFile(ConfigFileName);
  Sleep(30);
  Check('no file', ConfigInt('emulation.memoryMb', 768, 128, 3072) = 768);
  if GFailed = 0 then
    WriteLn('ConfigTest: all checks passed')
  else
    WriteLn('ConfigTest: ', GFailed, ' failed');
  Halt(Ord(GFailed > 0));
end.
