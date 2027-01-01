// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NativeLensPE;

{$R 'NativeLens.PE.res'}

{$APPTYPE GUI}

uses
  Winapi.Windows,
  System.Classes,
  System.SysUtils,
  Vcl.Forms,
  NimbusForms.Controls.TabControl,
  NimbusForms.Theming.Manager,
  NativeLens.CommandLine in '..\..\src\NativeLens.CommandLine.pas',
  NativeLens.Jobs in '..\..\src\NativeLens.Jobs.pas',
  NativeLens.Modules in '..\..\src\NativeLens.Modules.pas',
  NativeLens.VclThunks in '..\..\src\NativeLens.VclThunks.pas',
  NativeLens.Memory in '..\..\src\NativeLens.Memory.pas',
  NativeLens.PeInfo in '..\..\src\pe\NativeLens.PeInfo.pas',
  NativeLens.PeSideload in '..\..\src\pe\NativeLens.PeSideload.pas',
  NativeLens.HexSource in '..\..\src\NativeLens.HexSource.pas',
  NativeLens.Heuristics in '..\..\src\NativeLens.Heuristics.pas',
  NativeLens.Disasm in '..\..\src\NativeLens.Disasm.pas',
  NativeLens.DisasmNotes in '..\..\src\NativeLens.DisasmNotes.pas',
  NativeLens.Disasm.Capstone in '..\..\src\NativeLens.Disasm.Capstone.pas',
  NativeLens.Disasm.NativeAsm in '..\..\src\NativeLens.Disasm.NativeAsm.pas',
  NativeLens.Settings in '..\..\src\NativeLens.Settings.pas',
  NativeLens.PeTree in '..\..\src\pe\NativeLens.PeTree.pas',
  NativeLens.PeSectionNames in '..\..\src\pe\NativeLens.PeSectionNames.pas',
  NativeLens.PeSignatures in '..\..\src\pe\NativeLens.PeSignatures.pas',
  NativeLens.PeCompare in '..\..\src\pe\NativeLens.PeCompare.pas',
  NativeLens.PeAuthenticode in '..\..\src\pe\NativeLens.PeAuthenticode.pas',
  NativeLens.WinImageCheck in '..\..\src\NativeLens.WinImageCheck.pas',
  NativeLens.PeSecurity in '..\..\src\pe\NativeLens.PeSecurity.pas',
  NativeLens.PeExtras in '..\..\src\pe\NativeLens.PeExtras.pas',
  NativeLens.Evidence in '..\..\src\NativeLens.Evidence.pas',
  NativeLens.Privileges in '..\..\src\NativeLens.Privileges.pas',
  NativeLens.ProcInfo in '..\..\src\NativeLens.ProcInfo.pas',
  NativeLens.Trust in '..\..\src\NativeLens.Trust.pas',
  NativeLens.Layout in '..\..\src\NativeLens.Layout.pas',
  NativeLens.GUI.DisasmView in '..\NativeLens.GUI\NativeLens.GUI.DisasmView.pas',
  NativeLens.GUI.ListCopy in '..\NativeLens.GUI\NativeLens.GUI.ListCopy.pas',
  NativeLens.GUI.SearchBar in '..\NativeLens.GUI\NativeLens.GUI.SearchBar.pas',
  NativeLens.ListSearch in '..\..\src\NativeLens.ListSearch.pas',
  NativeLens.GUI.Commands in '..\NativeLens.GUI\NativeLens.GUI.Commands.pas',
  NativeLens.GUI.Follow in '..\NativeLens.GUI\NativeLens.GUI.Follow.pas',
  NativeLens.GUI.IconUtil in '..\NativeLens.GUI\NativeLens.GUI.IconUtil.pas',
  NativeLens.PeKind in '..\..\src\pe\NativeLens.PeKind.pas',
  NativeLens.PeKindDeep in '..\..\src\pe\NativeLens.PeKindDeep.pas',
  NativeLens.AutoIt in '..\..\src\NativeLens.AutoIt.pas',
  NativeLens.Matlab in '..\..\src\NativeLens.Matlab.pas',
  NativeLens.RustInfo in '..\..\src\NativeLens.RustInfo.pas',
  NativeLens.YaraScan in '..\..\src\NativeLens.YaraScan.pas',
  NativeLens.HexQuery in '..\..\src\NativeLens.HexQuery.pas',
  NativeLens.Log in '..\..\src\NativeLens.Log.pas',
  NativeLens.GUI.AppLog in '..\NativeLens.GUI\NativeLens.GUI.AppLog.pas',
  NativeLens.Refs in '..\..\src\NativeLens.Refs.pas',
  NativeLens.PeImports in '..\..\src\pe\NativeLens.PeImports.pas',
  NativeLens.PeSections in '..\..\src\pe\NativeLens.PeSections.pas',
  NativeLens.Changes in '..\..\src\NativeLens.Changes.pas',
  NativeLens.PeImportEdit in '..\..\src\pe\NativeLens.PeImportEdit.pas',
  NativeLens.PeImportRedirect in '..\..\src\pe\NativeLens.PeImportRedirect.pas',
  NativeLens.PeReport in '..\..\src\pe\NativeLens.PeReport.pas',
  NativeLens.PeJson in '..\..\src\pe\NativeLens.PeJson.pas',
  NativeLens.DataView in '..\..\src\NativeLens.DataView.pas',
  NativeLens.Tags in '..\..\src\NativeLens.Tags.pas',
  NativeLens.PeOrdinals in '..\..\src\pe\NativeLens.PeOrdinals.pas',
  NativeLens.PeCarve in '..\..\src\pe\NativeLens.PeCarve.pas',
  NativeLens.PeInstallers in '..\..\src\pe\NativeLens.PeInstallers.pas',
  NativeLens.PeLayout in '..\..\src\pe\NativeLens.PeLayout.pas',
  NativeLens.PeCaves in '..\..\src\pe\NativeLens.PeCaves.pas',
  NativeLens.PeRepair in '..\..\src\pe\NativeLens.PeRepair.pas',
  NativeLens.PeRepairExtra in '..\..\src\pe\NativeLens.PeRepairExtra.pas',
  NativeLens.Restore.ResourceDelete in '..\..\src\NativeLens.Restore.ResourceDelete.pas',
  NativeLens.ShellIntegration in '..\..\src\NativeLens.ShellIntegration.pas',
  NativeLens.Reconstruct in '..\..\src\NativeLens.Reconstruct.pas',
  NativeLens.Die in '..\..\src\NativeLens.Die.pas',
  NativeLens.DisasmExport in '..\..\src\NativeLens.DisasmExport.pas',
  NativeLens.MiniAsm in '..\..\src\NativeLens.MiniAsm.pas',
  NativeLens.GUI.PeImage in '..\NativeLens.GUI\NativeLens.GUI.PeImage.pas',
  NativeLens.GUI.CompareView in '..\NativeLens.GUI\NativeLens.GUI.CompareView.pas' {frmCompare},
  NativeLens.GUI.ImportAdd in '..\NativeLens.GUI\NativeLens.GUI.ImportAdd.pas' {frmImportAdd},
  NativeLens.CodeCorrelate in '..\..\src\NativeLens.CodeCorrelate.pas',
  NativeLens.PeCapabilities in '..\..\src\pe\NativeLens.PeCapabilities.pas',
  NativeLens.LoaderScan in '..\..\src\NativeLens.LoaderScan.pas',
  NativeLens.PeStringIntel in '..\..\src\pe\NativeLens.PeStringIntel.pas',
  NativeLens.PeFuzzy in '..\..\src\pe\NativeLens.PeFuzzy.pas',
  NativeLens.PeTimeline in '..\..\src\pe\NativeLens.PeTimeline.pas',
  NativeLens.PeXrefs in '..\..\src\pe\NativeLens.PeXrefs.pas',
  NativeLens.GUI.PeInsights in '..\NativeLens.GUI\NativeLens.GUI.PeInsights.pas',
  NativeLens.GUI.TextWindow in '..\NativeLens.GUI\NativeLens.GUI.TextWindow.pas',
  NativeLens.GUI.PeCharts in '..\NativeLens.GUI\NativeLens.GUI.PeCharts.pas',
  NativeLens.NetAnalysis in '..\..\src\NativeLens.NetAnalysis.pas',
  NativeLens.GUI.NetWindow in '..\NativeLens.GUI\NativeLens.GUI.NetWindow.pas' {frmNet},
  NativeLens.GUI.DelphiWindow in '..\NativeLens.GUI\NativeLens.GUI.DelphiWindow.pas' {frmDelphi},
  NativeLens.GUI.AutoItWindow in '..\NativeLens.GUI\NativeLens.GUI.AutoItWindow.pas' {frmAutoIt},
  NativeLens.GUI.YaraWindow in '..\NativeLens.GUI\NativeLens.GUI.YaraWindow.pas' {frmYara},
  NativeLens.Restore.Pe in '..\..\src\NativeLens.Restore.Pe.pas',
  NativeLens.Restore in '..\..\src\NativeLens.Restore.pas',
  NativeLens.GUI.RestoreModernize in '..\NativeLens.GUI\NativeLens.GUI.RestoreModernize.pas',
  NativeLens.GUI.RestoreWorkbench in '..\NativeLens.GUI\NativeLens.GUI.RestoreWorkbench.pas',
  NativeLens.GUI.RestoreShim in '..\NativeLens.GUI\NativeLens.GUI.RestoreShim.pas',
  NativeLens.GUI.RestoreWindow in '..\NativeLens.GUI\NativeLens.GUI.RestoreWindow.pas',
  NativeLens.GUI.PseudoWindow in '..\NativeLens.GUI\NativeLens.GUI.PseudoWindow.pas' {frmPseudo},
  NativeLens.AnalysisFolder in '..\..\src\NativeLens.AnalysisFolder.pas',
  NativeLens.GUI.AnalysisWindow in '..\NativeLens.GUI\NativeLens.GUI.AnalysisWindow.pas' {frmAnalysis},
  NativeLens.GUI.CodeView in '..\NativeLens.GUI\NativeLens.GUI.CodeView.pas',
  NativeLens.GUI.ExportAll in '..\NativeLens.GUI\NativeLens.GUI.ExportAll.pas',
  NativeLens.Inflate in '..\..\src\transform\NativeLens.Inflate.pas',
  NativeLens.Transform in '..\..\src\transform\NativeLens.Transform.pas',
  NativeLens.TransformCrypto in '..\..\src\transform\NativeLens.TransformCrypto.pas',
  NativeLens.Sosemanuk in '..\..\src\transform\NativeLens.Sosemanuk.pas',
  NativeLens.Blowfish in '..\..\src\transform\NativeLens.Blowfish.pas',
  NativeLens.TransformPack in '..\..\src\transform\NativeLens.TransformPack.pas',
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
  NativeLens.GUI.HexMap in '..\NativeLens.GUI\NativeLens.GUI.HexMap.pas',
  NativeLens.GUI.About in '..\NativeLens.GUI\NativeLens.GUI.About.pas' {AboutForm},
  NativeLens.GUI.Shortcuts in '..\NativeLens.GUI\NativeLens.GUI.Shortcuts.pas' {ShortcutForm},
  NativeLens.GUI.Snapshot in '..\NativeLens.GUI\NativeLens.GUI.Snapshot.pas',
  NativeLens.GUI.StateJson in '..\NativeLens.GUI\NativeLens.GUI.StateJson.pas',
  NativeLens.GUI.Progress in '..\NativeLens.GUI\NativeLens.GUI.Progress.pas',
  NativeLens.GUI.Dialogs in '..\NativeLens.GUI\NativeLens.GUI.Dialogs.pas',
  NativeLens.GUI.FileDialogs in '..\NativeLens.GUI\NativeLens.GUI.FileDialogs.pas',
  NativeLens.GUI.ScrollView in '..\NativeLens.GUI\NativeLens.GUI.ScrollView.pas',
  NativeLens.GUI.HexWindow in '..\NativeLens.GUI\NativeLens.GUI.HexWindow.pas' {frmHex},
  NativeLens.GUI.PeWindow in '..\NativeLens.GUI\NativeLens.GUI.PeWindow.pas' {frmPe};

const
  PeOptions = '/goto:<place>   go to an offset, r:<RVA> or v:<VA> as soon as the file is loaded';

var
  I: Integer;
  Cmd: TLensCommandLine;
  Win: TfrmPe;
  LText, LTheme: string;

begin
  RegisterClass(TThemedTabControl);
  Application.Initialize;
  InstallAppLogging('NativeLens.PE');
  Application.MainFormOnTaskbar := True;
  Application.Title := 'NativeLens PE';
  Cmd := ParseCommandLine(CurrentArguments, ['goto']);
  LogSetVerbose(Cmd.Has('log'));
  if Cmd.Help or (Length(Cmd.Unknown) > 0) then
  begin
    LText := CommandLineHelp('NativeLens.PE', PeOptions);
    if Length(Cmd.Unknown) > 0 then
      LText := 'Unknown option: ' + Cmd.Unknown[0] + sLineBreak + sLineBreak + LText;
    MessageBox(0, PChar(LText), 'NativeLens PE', MB_OK or MB_ICONINFORMATION);
    Exit;
  end;
  // the icons of the commands are looked for when the window is made
  if Cmd.Value('icons') <> '' then
    IconFolderOverride := Cmd.Value('icons');
  LTheme := Cmd.Value('theme', TLensSettings.Load.ThemeName);
  ThemeManager.SetThemeByName(LTheme);
  IconThemeName := LTheme;
  // the first file (or none) opens in the window; further files open as tabs of the same window
  if Length(Cmd.Files) > 0 then
    Win := CreatePeMainWindow(Cmd.Files[0])
  else
    Win := CreatePeMainWindow('');
  for I := 1 to High(Cmd.Files) do
    ShowPeWindow(Cmd.Files[I]);
  if Cmd.Has('commands') then
    Win.SaveCommandTable(Cmd.Value('commands'));
  if (Length(Cmd.Runs) > 0) or Cmd.Has('goto') or Cmd.Quit then
    Win.ScheduleCommands(Cmd.Runs, Cmd.Value('goto'), Cmd.IntValue('delay', 0), Cmd.Quit);
  Application.Run;
end.
