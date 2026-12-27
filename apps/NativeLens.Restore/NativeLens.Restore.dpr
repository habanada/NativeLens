// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensRestore;

{$R 'NativeLens.Restore.res'}

{$APPTYPE GUI}

uses
  Winapi.Windows,
  System.SysUtils,
  Vcl.Forms,
  NimbusForms.Theming.Manager,
  NativeLens.CommandLine in '..\..\src\NativeLens.CommandLine.pas',
  NativeLens.Settings in '..\..\src\NativeLens.Settings.pas',
  NativeLens.GUI.AppLog in '..\NativeLens.GUI\NativeLens.GUI.AppLog.pas',
  NativeLens.GUI.Dialogs in '..\NativeLens.GUI\NativeLens.GUI.Dialogs.pas',
  NativeLens.GUI.Commands in '..\NativeLens.GUI\NativeLens.GUI.Commands.pas',
  NativeLens.Restore.Pe in '..\..\src\NativeLens.Restore.Pe.pas',
  NativeLens.Restore in '..\..\src\NativeLens.Restore.pas',
  NativeLens.GUI.FileDialogs in '..\NativeLens.GUI\NativeLens.GUI.FileDialogs.pas',
  NativeLens.GUI.RestoreModernize in '..\NativeLens.GUI\NativeLens.GUI.RestoreModernize.pas',
  NativeLens.GUI.RestoreWorkbench in '..\NativeLens.GUI\NativeLens.GUI.RestoreWorkbench.pas',
  NativeLens.GUI.RestoreShim in '..\NativeLens.GUI\NativeLens.GUI.RestoreShim.pas',
  NativeLens.GUI.Shortcuts in '..\NativeLens.GUI\NativeLens.GUI.Shortcuts.pas' {ShortcutForm},
  NativeLens.GUI.About in '..\NativeLens.GUI\NativeLens.GUI.About.pas' {AboutForm},
  NativeLens.GUI.RestoreWindow in '..\NativeLens.GUI\NativeLens.GUI.RestoreWindow.pas';

const
  RestoreOptions =
    '/search:<folder>      additional DLL candidate folder' + sLineBreak +
    '/descriptor:<index>   select a root import descriptor (zero-based)' + sLineBreak +
    '/replacement:<name>   replacement DLL basename' + sLineBreak +
    '/output:<file>        new PE file' + sLineBreak +
    '/plan:<file>          plan JSON file' + sLineBreak +
    '/report:<file>        new report JSON file' + sLineBreak +
    '/automation           enable the local Restore control endpoint (test sessions only)' + sLineBreak +
    'Commands: restore.open, restore.analyze, restore.replace, restore.headers, restore.checksum, restore.undo, restore.reset,' + sLineBreak +
    'restore.save_image, restore.save_plan, restore.load_plan, restore.report, restore.close';

var
  Cmd: TLensCommandLine;
  Win: TfrmRestore;
  LTheme, LText: string;

begin
  Application.Initialize;
  InstallAppLogging('NativeLens.Restore');
  Application.MainFormOnTaskbar := True;
  Application.Title := 'NativeLens Restore';
  Cmd := ParseCommandLine(CurrentArguments, ['search', 'descriptor', 'replacement', 'output', 'plan', 'report', 'automation']);
  LTheme := Cmd.Value('theme', TLensSettings.Load.ThemeName);
  ThemeManager.SetThemeByName(LTheme);
  IconThemeName := LTheme;
  if Cmd.Help or (Length(Cmd.Unknown) > 0) or (Length(Cmd.Files) > 1) then
  begin
    LText := CommandLineHelp('NativeLens.Restore', RestoreOptions);
    if Length(Cmd.Unknown) > 0 then LText := 'Unknown option: ' + Cmd.Unknown[0] + sLineBreak + LText;
    if Length(Cmd.Files) > 1 then LText := 'Open one source image per workspace.' + sLineBreak + LText;
    if not Cmd.Quit then LensShowMessage(LText);
    if not Cmd.Help or (Length(Cmd.Unknown) > 0) or (Length(Cmd.Files) > 1) then System.ExitCode := 2;
    Exit;
  end;
  Application.CreateForm(TfrmRestore, Win);
  Win.Configure(Cmd);
  Application.Run;
end.
