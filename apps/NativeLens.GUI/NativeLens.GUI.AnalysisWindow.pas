// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.AnalysisWindow;

// The explorer for the folder that an analysis wrote: a tree of what the analysis found (the files by subject and category; the programs that were unpacked or found inside as
// nodes of their own with their own result files below them), a bar of the bytes by category, and a viewer for the selected file. An extracted program opens in a new PE window.
// The buttons "Ask Claude / Ask Codex / Ask local agent" start an agent in the folder after the person confirmed (never by themselves: a run costs time and tokens). The agent is told in
// CLAUDE.md / AGENTS.md / the skill never to start a program of the folder and to write AIAnalysis.md; the window reads its verdict lines back. Nothing in the folder is run by this window.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, Winapi.ShellAPI, System.SysUtils, System.Classes, System.IOUtils, System.UITypes, System.StrUtils, System.Math,
  Vcl.Forms, Vcl.Controls, Vcl.Dialogs, Vcl.Graphics, Vcl.ComCtrls, Vcl.ExtCtrls, Vcl.Menus,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.Button, NimbusForms.Controls.TextBox,
  NimbusForms.Controls.TreeView, NimbusForms.Controls.Splitter, NimbusForms.Controls.CodeEditor, NimbusForms.Charts.Types, NimbusForms.Controls.FinancialBusinessChart,
  NativeLens.Layout, NativeLens.AnalysisFolder, NativeLens.Log;

type
  TfrmAnalysis = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    RefreshButton: TThemedButton;
    FolderButton: TThemedButton;
    ExplorerButton: TThemedButton;
    PeButton: TThemedButton;
    ClaudeButton: TThemedButton;
    CodexButton: TThemedButton;
    LocalButton: TThemedButton;
    InfoLabel: TThemedLabel;
    TreePanel: TThemedPanel;
    FileTree: TThemedTreeView;
    TreeSplitter: TThemedSplitter;
    ChartPanel: TThemedPanel;
    ViewerBox: TThemedTextBox;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
  private
    FFolder: string;
    FItems: TArray<TAnalysisItem>;
    FChart: TThemedFinancialBusinessChart;
    FCode: TThemedCodeEditor;
    FTimer: TTimer;
    FVerdictStamp: TDateTime;
    procedure RefreshClick(Sender: TObject);
    procedure FolderClick(Sender: TObject);
    procedure ExplorerClick(Sender: TObject);
    procedure PeClick(Sender: TObject);
    procedure ClaudeClick(Sender: TObject);
    procedure CodexClick(Sender: TObject);
    procedure LocalClick(Sender: TObject);
    procedure TreeChange(Sender: TObject; Node: TTreeNode);
    procedure TreeDblClick(Sender: TObject);
    procedure TimerTick(Sender: TObject);
    procedure CloseCommand(Sender: TObject);
    procedure FocusTreeCommand(Sender: TObject);
    procedure FocusViewerCommand(Sender: TObject);
    procedure SetupCommands;
    procedure LoadFolder(const AFolder: string);
    procedure BuildTree;
    procedure FillChart;
    procedure ShowVerdict;
    procedure ShowItem(const AIndex: Integer);
    procedure SetViewerText(const AText, ALanguage: string);
    function SelectedIndex: Integer;
    function IsProgramFile(const AIndex: Integer): Boolean;
    procedure StartAgent(const AKind: TAgentKind; const AName: string);
  end;

// Opens the explorer for a folder that an analysis wrote. False with the reason in AMessage when the folder is not there.
function ShowAnalysisWindow(const AFolder: string; out AMessage: string): Boolean;

// The folder in which the PE window keeps the analysis of a file: <data folder>\analysis\<name>_<first 8 characters of the hash>
function AnalysisFolderFor(const AFileName, AHash: string): string;

implementation

uses
  NativeLens.GUI.Commands, NativeLens.GUI.PeWindow, NativeLens.GUI.CodeView, NativeLens.Config;

{$R *.dfm}

const
  MaxViewBytes = 2 * 1024 * 1024;

function AnalysisFolderFor(const AFileName, AHash: string): string;
begin
  Result := TPath.Combine(TPath.Combine(DataFolder, 'analysis'),
    ChangeFileExt(ExtractFileName(AFileName), '') + '_' + Copy(LowerCase(AHash), 1, 8));
end;

function LocalAgentFile: string;
begin
  Result := TPath.Combine(DataFolder, 'local-agent.txt');
end;

function RememberedLocalAgent: string;
begin
  Result := '';
  try
    if TFile.Exists(LocalAgentFile) then
      Result := Trim(TFile.ReadAllText(LocalAgentFile, TEncoding.UTF8));
  except
    Result := '';
  end;
end;

function ShowAnalysisWindow(const AFolder: string; out AMessage: string): Boolean;
var
  LForm: TfrmAnalysis;
begin
  Result := False;
  AMessage := '';
  if not DirectoryExists(AFolder) then
  begin
    AMessage := 'The analysis folder is not there: ' + AFolder;
    Exit;
  end;
  LForm := TfrmAnalysis.Create(Application);
  try
    LForm.FFolder := ExcludeTrailingPathDelimiter(AFolder);
    LForm.Caption := 'Analysis explorer - ' + ExtractFileName(LForm.FFolder);
    LForm.RefreshButton.OnClick := LForm.RefreshClick;
    LForm.FolderButton.OnClick := LForm.FolderClick;
    LForm.ExplorerButton.OnClick := LForm.ExplorerClick;
    LForm.PeButton.OnClick := LForm.PeClick;
    LForm.ClaudeButton.OnClick := LForm.ClaudeClick;
    LForm.CodexButton.OnClick := LForm.CodexClick;
    LForm.LocalButton.OnClick := LForm.LocalClick;
    LForm.FileTree.OnChange := LForm.TreeChange;
    LForm.FileTree.OnDblClick := LForm.TreeDblClick;
    LForm.FChart := TThemedFinancialBusinessChart.Create(LForm);
    LForm.FChart.Parent := LForm.ChartPanel;
    LForm.FChart.Align := alClient;
    LForm.FChart.ChartType := nctBusinessStackedHorizontalBar;
    // the control starts with the title 'Financial Chart' and the subtitle 'Price, volume and technical analysis'
    LForm.FChart.Title := '';
    LForm.FChart.Subtitle := '';
    LForm.FChart.ShowLegend := True;
    LForm.FTimer := TTimer.Create(LForm);
    LForm.FTimer.Interval := 3000;
    LForm.FTimer.OnTimer := LForm.TimerTick;
    LForm.LoadFolder(LForm.FFolder);
    LForm.Show;
    Result := True;
  except
    on E: Exception do
    begin
      LForm.Free;
      AMessage := 'The analysis explorer failed: ' + E.Message;
      LogError('Analysis explorer ' + AFolder + ': ' + E.ClassName + ': ' + E.Message);
    end;
  end;
end;

procedure TfrmAnalysis.FormShow(Sender: TObject);
begin
  InstallLensCommands(Self);
  with ButtonHelper do
  begin
    IconButton(RefreshButton, ['pe.reparse'], 'Refresh', 'Reads the folder again');
    IconButton(FolderButton, ['pe.open'], 'Open folder', 'Opens another analysis folder');
    IconButton(ExplorerButton, [], 'Show in Explorer', 'Opens the folder in Windows Explorer');
    IconButton(PeButton, [], 'Open as PE file', 'Opens the selected extracted program in a new PE window (it is only read, never started)');
    IconButton(ClaudeButton, [], 'Ask Claude', 'Starts Claude Code in this folder after you confirm; it writes AIAnalysis.md (costs tokens)');
    IconButton(CodexButton, [], 'Ask Codex', 'Starts Codex in this folder after you confirm; it writes AIAnalysis.md (costs tokens)');
    IconButton(LocalButton, [], 'Ask local agent', 'Starts a command of your own (for example a local model) in this folder after you confirm');
  end;
  SetupCommands;
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'AnalysisExplorer', [], False);
  if FileTree.CanFocus then
    FileTree.SetFocus;
end;

procedure TfrmAnalysis.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  FTimer.Enabled := False;
  SaveWindowLayout(Self, 'AnalysisExplorer', []);
  Action := caFree;
end;

// Every command is in the palette (Ctrl+Shift+K) and has a key, so that the window can be driven from outside (_dev\gui\drive.ps1) and the snapshot (Ctrl+Shift+F12) shows the tree and the text
procedure TfrmAnalysis.SetupCommands;
var
  C: TLensCommands;
begin
  C := InstallLensCommands(Self);
  C.Add('Analysis', 'analysis.refresh', 'Read the folder again', 'Reads the analysis folder again', ShortCut(VK_F5, []), RefreshClick);
  C.Add('Analysis', 'analysis.folder', 'Open another analysis folder...', 'Opens a different analysis folder', ShortCut(Ord('O'), [ssCtrl]), FolderClick);
  C.Add('Analysis', 'analysis.show_folder', 'Show the folder in Windows Explorer', 'Opens the folder in Windows Explorer', ShortCut(Ord('E'), [ssCtrl, ssShift]), ExplorerClick);
  C.Add('Analysis', 'analysis.open_pe', 'Open the selected program in a PE window', 'The selected extracted program opens in a new PE window (only read, never started)', ShortCut(VK_RETURN, [ssCtrl]), PeClick);
  C.Add('AI', 'analysis.ask_claude', 'Ask Claude Code', 'Starts Claude Code in the folder after a confirmation; it writes AIAnalysis.md (costs tokens)', ShortCut(Ord('C'), [ssCtrl, ssAlt]), ClaudeClick);
  C.Add('AI', 'analysis.ask_codex', 'Ask Codex', 'Starts Codex in the folder after a confirmation; it writes AIAnalysis.md (costs tokens)', ShortCut(Ord('X'), [ssCtrl, ssAlt]), CodexClick);
  C.Add('AI', 'analysis.ask_local', 'Ask a local agent...', 'Starts a command of your own in the folder after a confirmation', ShortCut(Ord('L'), [ssCtrl, ssAlt]), LocalClick);
  C.Add('View', 'analysis.focus_tree', 'Go to the tree', 'Puts the keyboard focus on the tree of files (the arrow keys then show the files)', ShortCut(Ord('T'), [ssCtrl]), FocusTreeCommand);
  C.Add('View', 'analysis.focus_viewer', 'Go to the viewer', 'Puts the keyboard focus on the text of the selected file', ShortCut(Ord('V'), [ssCtrl, ssShift]), FocusViewerCommand);
  C.Add('File', 'analysis.close', 'Close window', 'Close this window', ShortCut(Ord('W'), [ssCtrl]), CloseCommand);
end;

procedure TfrmAnalysis.CloseCommand(Sender: TObject);
begin
  Close;
end;

procedure TfrmAnalysis.FocusTreeCommand(Sender: TObject);
begin
  if FileTree.CanFocus then
    FileTree.SetFocus;
end;

procedure TfrmAnalysis.FocusViewerCommand(Sender: TObject);
begin
  if (FCode <> nil) and FCode.CanFocus then
    FCode.SetFocus;
end;

procedure TfrmAnalysis.LoadFolder(const AFolder: string);
begin
  FFolder := ExcludeTrailingPathDelimiter(AFolder);
  Caption := 'Analysis explorer - ' + ExtractFileName(FFolder);
  FItems := ScanAnalysisFolder(FFolder);
  BuildTree;
  FillChart;
  ShowVerdict;
end;

procedure TfrmAnalysis.BuildTree;
type
  TSubjectNode = record
    Subject: string;
    Node: TTreeNode;
  end;
var
  LSubjects: TArray<TSubjectNode>;
  LCategories: TArray<TTreeNode>;
  LCategoryKeys: TArray<string>;
  LRoot, LNode, LParent: TTreeNode;
  LProgramNodes: TArray<TTreeNode>;
  LProgramNames: TArray<string>;
  I, J, K, LSub: Integer;
  LKey: string;
  LMain: string;
  LFound: Boolean;

  function CategoryNode(const ASubjectIndex: Integer; const ACategory: string): TTreeNode;
  var
    N: Integer;
    LKeyHere: string;
  begin
    LKeyHere := IntToStr(ASubjectIndex) + '|' + ACategory;
    for N := 0 to High(LCategoryKeys) do
      if LCategoryKeys[N] = LKeyHere then
        Exit(LCategories[N]);
    Result := FileTree.Items.AddChild(LSubjects[ASubjectIndex].Node, ACategory);
    Result.Data := Pointer(-1);
    SetLength(LCategoryKeys, Length(LCategoryKeys) + 1);
    SetLength(LCategories, Length(LCategories) + 1);
    LCategoryKeys[High(LCategoryKeys)] := LKeyHere;
    LCategories[High(LCategories)] := Result;
  end;

begin
  FileTree.Items.BeginUpdate;
  try
    FileTree.Items.Clear;
    LMain := MainSubject(FItems);
    LRoot := FileTree.Items.Add(nil, ExtractFileName(FFolder) + '  (' + IntToStr(Length(FItems)) + ' files)');
    LRoot.Data := Pointer(-1);
    // one node per subject: the main one first
    SetLength(LSubjects, 0);
    for I := -1 to High(FItems) do
    begin
      if I = -1 then
        LKey := LMain
      else
        LKey := FItems[I].Subject;
      if LKey = '' then
        Continue;
      LFound := False;
      for J := 0 to High(LSubjects) do
        if SameText(LSubjects[J].Subject, LKey) then
        begin
          LFound := True;
          Break;
        end;
      if LFound then
        Continue;
      SetLength(LSubjects, Length(LSubjects) + 1);
      LSubjects[High(LSubjects)].Subject := LKey;
      LSubjects[High(LSubjects)].Node := FileTree.Items.AddChild(LRoot, LKey);
      LSubjects[High(LSubjects)].Node.Data := Pointer(-1);
    end;
    // the folder-wide files first (no subject), then the files of the subjects
    for I := 0 to High(FItems) do
      if FItems[I].Subject = '' then
      begin
        LNode := FileTree.Items.AddChild(LRoot, FItems[I].Rel + '  [' + FItems[I].Category + ']');
        LNode.Data := Pointer(NativeInt(I + 1));
      end;
    SetLength(LProgramNodes, 0);
    SetLength(LProgramNames, 0);
    for I := 0 to High(FItems) do
      if FItems[I].Subject <> '' then
      begin
        LSub := -1;
        for J := 0 to High(LSubjects) do
          if SameText(LSubjects[J].Subject, FItems[I].Subject) then
          begin
            LSub := J;
            Break;
          end;
        if LSub < 0 then
          Continue;
        LParent := CategoryNode(LSub, FItems[I].Category);
        LNode := FileTree.Items.AddChild(LParent, ExtractFileName(FItems[I].Path) + '  (' + FormatFloat('#,##0', FItems[I].Size) + ' bytes)');
        LNode.Data := Pointer(NativeInt(I + 1));
        if FItems[I].IsProgram then
        begin
          SetLength(LProgramNodes, Length(LProgramNodes) + 1);
          SetLength(LProgramNames, Length(LProgramNames) + 1);
          LProgramNodes[High(LProgramNodes)] := LNode;
          LProgramNames[High(LProgramNames)] := ExtractFileName(FItems[I].Path);
        end;
      end;
    // the result files of an extracted program hang below the program (its subject carries the name of the .bin)
    for J := 0 to High(LSubjects) do
      for K := 0 to High(LProgramNames) do
        if SameText(LSubjects[J].Subject, LProgramNames[K]) and (LProgramNodes[K].Parent <> LSubjects[J].Node) then
        begin
          LSubjects[J].Node.MoveTo(LProgramNodes[K], naAddChild);
          Break;
        end;
    LRoot.Expand(False);
    for J := 0 to High(LSubjects) do
      if SameText(LSubjects[J].Subject, LMain) then
        LSubjects[J].Node.Expand(False);
    // the entry: the AI report when there is one, else the PE report
    for I := 0 to High(FItems) do
      if SameText(ExtractFileName(FItems[I].Path), 'AI-REPORT.md') or (FItems[I].Category = 'AI analysis') then
      begin
        ShowItem(I);
        Break;
      end;
  finally
    FileTree.Items.EndUpdate;
  end;
end;

procedure TfrmAnalysis.FillChart;
const
  Palette: array[0..9] of TColor = ($B46E46, $3C8CDC, $50A050, $2850C8, $A05AA0, $50A0C8, $787878, $C8A03C, $3CA0A0, $643CC8);
var
  LCategories: TArray<TAnalysisCategory>;
  LSeries: TNimbusChartSeries;
  LPoint: TNimbusChartPoint;
  I: Integer;
begin
  LCategories := SummarizeAnalysis(FItems);
  FChart.BeginUpdate;
  try
    FChart.Model.ClearSeries;
    FChart.Title := 'Bytes written by category';
    for I := 0 to High(LCategories) do
    begin
      LSeries := FChart.Model.AddSeries(LCategories[I].Name);
      LSeries.Color := Palette[I mod Length(Palette)];
      LPoint := LSeries.Points.Add(0, Max(Int64(1), LCategories[I].Bytes), 'Analysis');
      LPoint.Color := Palette[I mod Length(Palette)];
      LPoint.ToolTipText := LCategories[I].Name + sLineBreak + IntToStr(LCategories[I].Count) + ' file(s), ' + FormatFloat('#,##0', LCategories[I].Bytes) + ' bytes';
    end;
  finally
    FChart.EndUpdate;
  end;
end;

procedure TfrmAnalysis.ShowVerdict;
var
  LVerdict: TAiVerdict;
  LPath: string;
begin
  LPath := TPath.Combine(FFolder, AiAnalysisFile);
  if TFile.Exists(LPath) then
    FVerdictStamp := TFile.GetLastWriteTime(LPath)
  else
    FVerdictStamp := 0;
  LVerdict := ReadAiVerdict(FFolder);
  if LVerdict.Present then
    InfoLabel.Caption := 'AI verdict: ' + LVerdict.Verdict + IfThen(LVerdict.Confidence <> '', ' (' + LVerdict.Confidence + ')', '') +
      IfThen(LVerdict.Family <> '', ' - ' + LVerdict.Family, '') + IfThen(LVerdict.Summary <> '', ' - ' + LVerdict.Summary, '') + '   [a language model wrote this: check it]'
  else
    InfoLabel.Caption := 'No AI verdict yet. "Ask Claude / Codex / local agent" starts an agent in this folder (manual; it costs time and tokens). The analysis itself needs no AI.';
end;

function TfrmAnalysis.SelectedIndex: Integer;
begin
  Result := -1;
  if (FileTree.Selected <> nil) and (NativeInt(FileTree.Selected.Data) > 0) then
    Result := NativeInt(FileTree.Selected.Data) - 1;
end;

function TfrmAnalysis.IsProgramFile(const AIndex: Integer): Boolean;
var
  LExt: string;
begin
  Result := False;
  if (AIndex < 0) or (AIndex > High(FItems)) then
    Exit;
  LExt := LowerCase(ExtractFileExt(FItems[AIndex].Path));
  Result := FItems[AIndex].IsProgram or (LExt = '.bin') or (LExt = '.dll') or (LExt = '.exe');
end;

// The viewer is the code editor of NimbusForms (colours by file type, any kind of line break)
procedure TfrmAnalysis.SetViewerText(const AText, ALanguage: string);
begin
  if FCode = nil then
    FCode := AttachCodeView(ViewerBox, '');
  SetCodeLanguage(FCode, ALanguage);
  FCode.Text := AText;
end;

procedure TfrmAnalysis.ShowItem(const AIndex: Integer);
var
  LPath: string;
  LStream: TFileStream;
  LBytes: TBytes;
  LSize: Integer;
  LText: string;
begin
  if (AIndex < 0) or (AIndex > High(FItems)) then
    Exit;
  LPath := FItems[AIndex].Path;
  if IsProgramFile(AIndex) then
  begin
    SetViewerText('A program file (' + FormatFloat('#,##0', FItems[AIndex].Size) + ' bytes): ' + LPath + sLineBreak + sLineBreak +
      'Double click or "Open as PE file" opens it in a PE window. It is only read; nothing is started.', '');
    Exit;
  end;
  if SameText(ExtractFileExt(LPath), '.html') then
  begin
    SetViewerText('An HTML report: ' + LPath + sLineBreak + sLineBreak + 'Double click opens it in the browser.', '');
    Exit;
  end;
  try
    LStream := TFileStream.Create(LPath, fmOpenRead or fmShareDenyNone);
    try
      LSize := Integer(Min(LStream.Size, Int64(MaxViewBytes)));
      SetLength(LBytes, LSize);
      if LSize > 0 then
        LStream.ReadBuffer(LBytes[0], LSize);
      LText := TEncoding.UTF8.GetString(LBytes);
      if LStream.Size > MaxViewBytes then
        LText := LText + sLineBreak + sLineBreak + '... (the file is longer: ' + FormatFloat('#,##0', LStream.Size) + ' bytes; the first 2 MB are shown)';
    finally
      LStream.Free;
    end;
    SetViewerText(LText, CodeLanguageOfFile(LPath));
  except
    on E: Exception do
      SetViewerText('The file could not be read: ' + E.Message, '');
  end;
end;

procedure TfrmAnalysis.TreeChange(Sender: TObject; Node: TTreeNode);
var
  LIndex: Integer;
begin
  LIndex := SelectedIndex;
  if LIndex >= 0 then
    ShowItem(LIndex);
end;

procedure TfrmAnalysis.TreeDblClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := SelectedIndex;
  if LIndex < 0 then
    Exit;
  if IsProgramFile(LIndex) then
    PeClick(Sender)
  else if SameText(ExtractFileExt(FItems[LIndex].Path), '.html') then
    ShellExecute(0, 'open', PChar(FItems[LIndex].Path), nil, nil, SW_SHOWNORMAL);
end;

procedure TfrmAnalysis.PeClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := SelectedIndex;
  if not IsProgramFile(LIndex) then
  begin
    InfoLabel.Caption := 'Select an extracted program (.bin) in the tree first';
    Exit;
  end;
  ShowPeWindow(FItems[LIndex].Path);
end;

procedure TfrmAnalysis.RefreshClick(Sender: TObject);
begin
  LoadFolder(FFolder);
end;

procedure TfrmAnalysis.FolderClick(Sender: TObject);
var
  LDialog: TFileOpenDialog;
begin
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Options := [fdoPickFolders, fdoPathMustExist, fdoForceFileSystem];
    LDialog.Title := 'An analysis folder (written by NativeLens.Auto or "Export the analysis")';
    if DirectoryExists(FFolder) then
      LDialog.DefaultFolder := FFolder;
    if LDialog.Execute then
      LoadFolder(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmAnalysis.ExplorerClick(Sender: TObject);
begin
  ShellExecute(0, 'open', PChar(FFolder), nil, nil, SW_SHOWNORMAL);
end;

// The timer only looks at the time stamp of AIAnalysis.md, so that the verdict of a running agent appears by itself
procedure TfrmAnalysis.TimerTick(Sender: TObject);
var
  LPath: string;
  LStamp: TDateTime;
begin
  LPath := TPath.Combine(FFolder, AiAnalysisFile);
  if TFile.Exists(LPath) then
    LStamp := TFile.GetLastWriteTime(LPath)
  else
    LStamp := 0;
  if LStamp <> FVerdictStamp then
    LoadFolder(FFolder);
end;

procedure TfrmAnalysis.StartAgent(const AKind: TAgentKind; const AName: string);
var
  LProgram, LArguments, LLocal, LMain, LText: string;
begin
  LLocal := '';
  if AKind = akLocal then
  begin
    LLocal := RememberedLocalAgent;
    if not InputQuery('Local agent', 'The command that starts your agent in the console (the prompt is added as the last argument), for example: aider --message', LLocal) then
      Exit;
    LLocal := Trim(LLocal);
    if LLocal = '' then
      Exit;
    try
      TDirectory.CreateDirectory(ExtractFilePath(LocalAgentFile));
      TFile.WriteAllText(LocalAgentFile, LLocal, TEncoding.UTF8);
    except
      // the command is only remembered for the next time
    end;
  end;
  LText := AName + ' will be started in a console window with this folder as its working directory:' + sLineBreak + FFolder + sLineBreak + sLineBreak +
    'It reads the analysis files and writes ' + AiAnalysisFile + '. The instruction files (CLAUDE.md, AGENTS.md, a skill) tell it never to start a program of the folder.' + sLineBreak +
    'This uses your account of that tool: it takes minutes and can use many tokens. Nothing is sent by NativeLens itself.' + sLineBreak + sLineBreak + 'Start it?';
  if MessageDlg(LText, mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  LMain := MainSubject(FItems);
  try
    WriteAgentFiles(FFolder, LMain, False);
    AgentCommand(AKind, FFolder, LMain, LLocal, LProgram, LArguments);
    if ShellExecute(0, 'open', PChar(LProgram), PChar(LArguments), PChar(FFolder), SW_SHOWNORMAL) <= 32 then
      InfoLabel.Caption := 'The console could not be started'
    else
      InfoLabel.Caption := AName + ' was started; AIAnalysis.md appears here when the agent has written it';
  except
    on E: Exception do
    begin
      InfoLabel.Caption := 'The agent could not be started: ' + E.Message;
      LogError('Agent start in ' + FFolder + ': ' + E.ClassName + ': ' + E.Message);
    end;
  end;
end;

procedure TfrmAnalysis.ClaudeClick(Sender: TObject);
begin
  StartAgent(akClaude, 'Claude Code');
end;

procedure TfrmAnalysis.CodexClick(Sender: TObject);
begin
  StartAgent(akCodex, 'Codex');
end;

procedure TfrmAnalysis.LocalClick(Sender: TObject);
begin
  StartAgent(akLocal, 'Your local agent');
end;

end.
