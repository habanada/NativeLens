// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensHex;

{$R 'NativeLens.Hex.res'}

// The hex editor as a program of its own: the window of NativeLens.GUI.HexWindow (the same code as in NativeLens.GUI), one window for a file or for a part of it, as many windows
// as you like (several monitors). Further files on the command line open as windows of their own.

{$APPTYPE GUI}

uses
  Winapi.Windows,
  System.Classes,
  System.SysUtils,
  System.Win.Registry,
  Vcl.Forms,
  NimbusForms.Controls.TabControl,
  NimbusForms.Theming.Manager,
  NativeLens.AppPath in '..\..\src\NativeLens.AppPath.pas',
  NativeLens.CommandLine in '..\..\src\NativeLens.CommandLine.pas',
  NativeLens.Settings in '..\..\src\NativeLens.Settings.pas',
  NativeLens.Log in '..\..\src\NativeLens.Log.pas',
  NativeLens.GUI.AppLog in '..\NativeLens.GUI\NativeLens.GUI.AppLog.pas',
  NativeLens.Layout in '..\..\src\NativeLens.Layout.pas',
  NativeLens.Refs in '..\..\src\NativeLens.Refs.pas',
  NativeLens.HexSource in '..\..\src\NativeLens.HexSource.pas',
  NativeLens.HexQuery in '..\..\src\NativeLens.HexQuery.pas',
  NativeLens.Flow in '..\..\src\NativeLens.Flow.pas',
  NativeLens.Disasm in '..\..\src\NativeLens.Disasm.pas',
  NativeLens.DisasmNotes in '..\..\src\NativeLens.DisasmNotes.pas',
  NativeLens.Disasm.Capstone in '..\..\src\NativeLens.Disasm.Capstone.pas',
  NativeLens.Disasm.NativeAsm in '..\..\src\NativeLens.Disasm.NativeAsm.pas',
  NativeLens.PeExtras in '..\..\src\pe\NativeLens.PeExtras.pas',
  NativeLens.ListSearch in '..\..\src\NativeLens.ListSearch.pas',
  NativeLens.GUI.SearchBar in '..\NativeLens.GUI\NativeLens.GUI.SearchBar.pas',
  NativeLens.GUI.ListCopy in '..\NativeLens.GUI\NativeLens.GUI.ListCopy.pas',
  NativeLens.GUI.Follow in '..\NativeLens.GUI\NativeLens.GUI.Follow.pas',
  NativeLens.GUI.DisasmView in '..\NativeLens.GUI\NativeLens.GUI.DisasmView.pas',
  NativeLens.PeTree in '..\..\src\pe\NativeLens.PeTree.pas',
  NativeLens.PeSectionNames in '..\..\src\pe\NativeLens.PeSectionNames.pas',
  NativeLens.Inflate in '..\..\src\transform\NativeLens.Inflate.pas',
  NativeLens.Transform in '..\..\src\transform\NativeLens.Transform.pas',
  NativeLens.TransformCrypto in '..\..\src\transform\NativeLens.TransformCrypto.pas',
  NativeLens.Sosemanuk in '..\..\src\transform\NativeLens.Sosemanuk.pas',
  NativeLens.Blowfish in '..\..\src\transform\NativeLens.Blowfish.pas',
  NativeLens.TransformPack in '..\..\src\transform\NativeLens.TransformPack.pas',
  NativeLens.GUI.IconUtil in '..\NativeLens.GUI\NativeLens.GUI.IconUtil.pas',
  NativeLens.GUI.Commands in '..\NativeLens.GUI\NativeLens.GUI.Commands.pas',
  NativeLens.PeCarve in '..\..\src\pe\NativeLens.PeCarve.pas',
  NativeLens.HexStruct in '..\..\src\NativeLens.HexStruct.pas',
  NativeLens.HexStats in '..\..\src\NativeLens.HexStats.pas',
  NativeLens.HexDiff in '..\..\src\NativeLens.HexDiff.pas',
  NativeLens.HexRegions in '..\..\src\NativeLens.HexRegions.pas',
  NativeLens.FolderSearch in '..\..\src\NativeLens.FolderSearch.pas',
  NativeLens.HexExport in '..\..\src\NativeLens.HexExport.pas',
  NativeLens.HexValues in '..\..\src\NativeLens.HexValues.pas',
  NativeLens.HexHash in '..\..\src\NativeLens.HexHash.pas',
  NativeLens.HexTlsh in '..\..\src\NativeLens.HexTlsh.pas',
  NativeLens.WinHash in '..\..\src\NativeLens.WinHash.pas',
  NativeLens.HexShift in '..\..\src\NativeLens.HexShift.pas',
  NativeLens.HexViz in '..\..\src\NativeLens.HexViz.pas',
  NativeLens.HexText in '..\..\src\NativeLens.HexText.pas',
  NativeLens.HexCode in '..\..\src\NativeLens.HexCode.pas',
  NativeLens.HexImport in '..\..\src\NativeLens.HexImport.pas',
  NativeLens.HexAnomalies in '..\..\src\NativeLens.HexAnomalies.pas',
  NativeLens.YaraScan in '..\..\src\NativeLens.YaraScan.pas',
  NativeLens.GUI.HexMap in '..\NativeLens.GUI\NativeLens.GUI.HexMap.pas',
  NativeLens.GUI.About in '..\NativeLens.GUI\NativeLens.GUI.About.pas' {AboutForm},
  NativeLens.GUI.Shortcuts in '..\NativeLens.GUI\NativeLens.GUI.Shortcuts.pas' {ShortcutForm},
  NativeLens.GUI.Snapshot in '..\NativeLens.GUI\NativeLens.GUI.Snapshot.pas',
  NativeLens.GUI.StateJson in '..\NativeLens.GUI\NativeLens.GUI.StateJson.pas',
  NativeLens.GUI.Progress in '..\NativeLens.GUI\NativeLens.GUI.Progress.pas',
  NativeLens.GUI.Dialogs in '..\NativeLens.GUI\NativeLens.GUI.Dialogs.pas',
  NativeLens.GUI.FileDialogs in '..\NativeLens.GUI\NativeLens.GUI.FileDialogs.pas',
  NativeLens.GUI.ScrollView in '..\NativeLens.GUI\NativeLens.GUI.ScrollView.pas',
  NativeLens.GUI.HexWindow in '..\NativeLens.GUI\NativeLens.GUI.HexWindow.pas' {frmHex};

const
  HexOptions =
    '/goto:<place>   go to an offset or expression (0x1F40, +20) as soon as the file is loaded' + sLineBreak +
    '/base:<hex>     the address shown for the first byte (a part of a larger file, a recorded code region)' + sLineBreak +
    '/regions:<file> named parts of the file as JSON (written by NativeLens Auto, step regions): they show in the colour map' + sLineBreak +
    '/project:<file> open a project (.nlhex: the file with its bookmarks, names, pictures and view)' + sLineBreak +
    '/register       add "Open with NativeLens Hex" to the Explorer menu of every file (for your user)' + sLineBreak +
    '/unregister     take it away again' + sLineBreak +
    '/x86            read the code as 32 bit in the disassembly (64 bit is the default)';

// "Open with NativeLens Hex" in the Explorer menu of every file: a key of the user (HKCU), nothing for the machine; the program is not started for it
procedure RegisterShell(const AEnable: Boolean);
const
  KeyPath = 'Software\Classes\*\shell\NativeLensHex';
var
  LReg: TRegistry;
begin
  LReg := TRegistry.Create(KEY_WRITE);
  try
    LReg.RootKey := HKEY_CURRENT_USER;
    if AEnable then
    begin
      if LReg.OpenKey(KeyPath, True) then
      begin
        LReg.WriteString('', 'Open with NativeLens Hex');
        LReg.WriteString('Icon', '"' + ParamStr(0) + '"');
        LReg.CloseKey;
      end;
      if LReg.OpenKey(KeyPath + '\command', True) then
      begin
        LReg.WriteString('', '"' + ParamStr(0) + '" "%1"');
        LReg.CloseKey;
      end;
      MessageBox(0, 'Added: right click on a file > Open with NativeLens Hex.', 'NativeLens Hex', MB_OK or MB_ICONINFORMATION);
    end
    else
    begin
      LReg.DeleteKey(KeyPath + '\command');
      LReg.DeleteKey(KeyPath);
      MessageBox(0, 'Removed from the Explorer menu.', 'NativeLens Hex', MB_OK or MB_ICONINFORMATION);
    end;
  finally
    LReg.Free;
  end;
end;

var
  I: Integer;
  Cmd: TLensCommandLine;
  Win: TfrmHex;
  LText, LTheme: string;
  LBase: UInt64;
  LIs64: Boolean;

begin
  RegisterClass(TThemedTabControl);
  Application.Initialize;
  InstallAppLogging('NativeLens.Hex');
  Application.MainFormOnTaskbar := True;
  Application.Title := 'NativeLens Hex';
  Cmd := ParseCommandLine(CurrentArguments, ['goto', 'base', 'regions', 'project', 'register', 'unregister', 'x86']);
  LogSetVerbose(Cmd.Has('log'));
  if Cmd.Help or (Length(Cmd.Unknown) > 0) then
  begin
    LText := CommandLineHelp('NativeLens.Hex', HexOptions);
    if Length(Cmd.Unknown) > 0 then
      LText := 'Unknown option: ' + Cmd.Unknown[0] + sLineBreak + sLineBreak + LText;
    MessageBox(0, PChar(LText), 'NativeLens Hex', MB_OK or MB_ICONINFORMATION);
    Exit;
  end;
  if Cmd.Has('register') or Cmd.Has('unregister') then
  begin
    RegisterShell(Cmd.Has('register'));
    Exit;
  end;
  LTheme := Cmd.Value('theme', TLensSettings.Load.ThemeName);
  ThemeManager.SetThemeByName(LTheme);
  LBase := 0;
  if Cmd.Value('base') <> '' then
    LBase := StrToUInt64Def('$' + StringReplace(Cmd.Value('base'), '0x', '', [rfIgnoreCase]), 0);
  LIs64 := not Cmd.Has('x86');
  // the first file (or none) is the main window; further files open as windows of their own
  if Length(Cmd.Files) > 0 then
    Win := CreateHexMainWindow(Cmd.Files[0], LBase, LIs64)
  else
    Win := CreateHexMainWindow('', LBase, LIs64);
  for I := 1 to High(Cmd.Files) do
    ShowHexFileWindow(Cmd.Files[I], LBase, LIs64);
  if (Cmd.Value('project') <> '') and not Win.LoadProjectFile(Cmd.Value('project')) then
    MessageBox(0, PChar('Cannot open the project ' + Cmd.Value('project')), 'NativeLens Hex', MB_OK or MB_ICONWARNING);
  if (Cmd.Value('regions') <> '') and not Win.LoadRegionsFile(Cmd.Value('regions')) then
    MessageBox(0, PChar('Cannot read the parts from ' + Cmd.Value('regions')), 'NativeLens Hex', MB_OK or MB_ICONWARNING);
  // /goto, /run, /flow, /delay and /quit: done by the window with a timer (the commands of a flow are in Cmd.Runs)
  if (Length(Cmd.Runs) > 0) or (Cmd.Value('goto') <> '') or Cmd.Quit then
    Win.ScheduleCommands(Cmd.Runs, Cmd.Value('goto'), Cmd.IntValue('delay', 0), Cmd.Quit);
  Application.Run;
end.
