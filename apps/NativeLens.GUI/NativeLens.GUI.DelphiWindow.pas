// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.DelphiWindow;

// The Delphi analysis of a file in its own window: forms, event handlers, classes, methods, interface tables, the unit init table, clues,
// hidden payload files (saved as .bin only) and the fingerprint with a YARA suggestion. The file is read as data (it is never loaded or run);
// the analysis runs in a background thread (NativeLens.Delphi.*, the tables are made by NativeLens.Delphi.View).
// A double click on a row with an address asks the PE window to show it.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.StrUtils, System.UITypes, System.IOUtils, System.Generics.Collections, System.SyncObjs,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.Dialogs, Vcl.ComCtrls, Vcl.ExtCtrls,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.Button, NimbusForms.Controls.TabControl, NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor,
  NativeLens.Layout, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow, NativeLens.GUI.SearchBar, NativeLens.Log,
  NativeLens.Delphi, NativeLens.Delphi.Deep, NativeLens.Delphi.View, NativeLens.Delphi.Payloads, NativeLens.Delphi.Snapshot, NativeLens.Delphi.LiveProcess, NativeLens.Delphi.LiveForms,
  Winapi.Messages, Vcl.Menus, Vcl.StdCtrls, NimbusForms.Controls.MenuBar, NimbusForms.Controls.ToolBar, NimbusForms.Controls.Types, NativeLens.GUI.Commands, NativeLens.GUI.PseudoWindow, NativeLens.GUI.ExportAll, NimbusForms.Menus.PopupMenu;

type
  // AOffset is a file offset, ARva a relative address; -1 where there is none
  TDelphiGotoEvent = procedure(const AOffset, ARva: Int64) of object;

  TfrmDelphi = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    ReloadButton: TThemedButton;
    SaveBinButton: TThemedButton;
    SaveYaraButton: TThemedButton;
    LiveButton: TThemedButton;
    InfoLabel: TThemedLabel;
    DelphiTabs: TThemedTabControl;
    SaveDialog: TLensSaveDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormDestroy(Sender: TObject);
  private
    FPath: string;
    FGoto: TDelphiGotoEvent;
    FView: TDelphiView;
    FAnalysis: TDelphiAnalysis;
    FHasView: Boolean;
    FBusy: Boolean;
    FClosing: Boolean;
    FLists: TList<TThemedVirtualList>;
    FSummaryBox, FIdentityBox: TThemedCodeEditor;
    FCommands: TLensCommands;
    FMenuBar: TThemedMenuBar;
    FToolBar: TThemedToolBar;
    FSearch: TListSearchBar;
    FDetail: TDictionary<TThemedVirtualList, TThemedTextBox>;
    procedure CmdFind(Sender: TObject);
    procedure CmdFindNext(Sender: TObject);
    procedure CmdFindPrev(Sender: TObject);
    procedure TabChanged(Sender: TObject);
    procedure ListSelectionChanged(Sender: TObject);
    procedure ReloadClick(Sender: TObject);
    procedure SaveBinClick(Sender: TObject);
    procedure SaveIdentityClick(Sender: TObject);
    procedure LiveClick(Sender: TObject);
    procedure PseudoClick(Sender: TObject);
    procedure ExportClick(Sender: TObject);
    procedure SetupCommands;
    procedure DelphiShortCut(var Msg: TWMKey; var Handled: Boolean);
    procedure CmdClose(Sender: TObject);
    procedure ShowLive(const AReport: TLiveFormReport; const AInfo: TLiveProcessInfo; const AError: string);
    procedure CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure RowActivate(Sender: TObject; AIndex: Integer);
    procedure StartAnalysis;
    procedure ShowResult(const AView: TDelphiView; const AAnalysis: TDelphiAnalysis; const AError: string);
    procedure ClearTabs;
    function AddSheet(const ACaption: string): TTabSheet;
    function AddTextBox(const ASheet: TTabSheet; const AText: string): TThemedCodeEditor;
    function AddList(const ASheet: TTabSheet; const ATabIndex: Integer; const ATab: TDelphiViewTab): TThemedVirtualList;
    function SelectedPayload: Integer;
  end;

// Opens the window for a file and starts the analysis in the background. AGoto may be nil.
function ShowDelphiWindow(const APath: string; const AGoto: TDelphiGotoEvent): TfrmDelphi;
// True while an analysis of a Delphi window is running or its result has not been shown yet
function DelphiAnalysisBusy: Boolean;

implementation

uses
  NativeLens.GUI.Dialogs, NativeLens.GUI.StateJson;


{$R *.dfm}

var
  // the windows that exist and the threads that run for them: a result that arrives after its window is gone (the program is closed while an analysis runs)
  // is dropped, and the program waits briefly for the threads at its end
  GLive: TList<TObject>;
  GRunning: Integer;
  GWait: Integer;

function DelphiAnalysisBusy: Boolean;
begin
  Result := TInterlocked.CompareExchange(GRunning, 0, 0) > 0;
end;

function ShowDelphiWindow(const APath: string; const AGoto: TDelphiGotoEvent): TfrmDelphi;
begin
  // a window that opens while the program ends crashes in the VCL (it lists the windows that are being destroyed)
  if Application.Terminated then
    Exit(nil);
  Log('open Delphi analysis: ' + APath);
  Result := TfrmDelphi.Create(Application);
  GLive.Add(Result);
  Result.FPath := APath;
  Result.FGoto := AGoto;
  Result.Caption := 'Delphi analysis - ' + ExtractFileName(APath);
  Result.Show;
  Result.StartAnalysis;
end;

procedure TfrmDelphi.FormCreate(Sender: TObject);
begin
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  SaveDialog := TLensSaveDialog.Create(Self);
  SaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  FLists := TList<TThemedVirtualList>.Create;
  FDetail := TDictionary<TThemedVirtualList, TThemedTextBox>.Create;
  ReloadButton.OnClick := ReloadClick;
  SaveBinButton.OnClick := SaveBinClick;
  SaveYaraButton.OnClick := SaveIdentityClick;
  LiveButton.OnClick := LiveClick;
  LiveButton.Enabled := False;
  SaveBinButton.Enabled := False;
  SaveYaraButton.Enabled := False;
  SetupCommands;
end;

procedure TfrmDelphi.DelphiShortCut(var Msg: TWMKey; var Handled: Boolean);
begin
  if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

procedure TfrmDelphi.CmdClose(Sender: TObject);
begin
  Close;
end;

// the legacy buttons keep the state (enabled or not) and are not shown; the menus and the tool bar use the commands
procedure TfrmDelphi.SetupCommands;
var
  C: TLensCommands;
begin
  FCommands := TLensCommands.Create(Self);
  C := FCommands;
  C.Add('Analysis', 'delphi.reload', 'Analyze again', 'Analyze the file again', ShortCut(VK_F5, []), ReloadClick,
    function: Boolean begin Result := ReloadButton.Enabled; end);
  C.Add('Analysis', 'delphi.live', 'Read the forms of a running process...', 'Read the forms and objects of a running copy of this program (read only)', ShortCut(Ord('L'), [ssCtrl]), LiveClick,
    function: Boolean begin Result := LiveButton.Enabled; end);
  C.Add('Analysis', 'delphi.pseudo', 'Show as Pascal...', 'The selected routine (Methods, Functions, Handlers) or all methods of the selected form or class (Forms, Classes) as Pascal-like text: a reading of the machine code, not source (read only; nothing is run)', ShortCut(Ord('P'), [ssCtrl]), PseudoClick,
    function: Boolean begin Result := FHasView; end);
  C.Add('File', 'delphi.export', 'Export everything to a folder...', 'The analysis, the hypotheses, the YARA matches and the Pascal reading of all routines as text files in a folder (read only; the file is not copied or run)', 0, ExportClick,
    function: Boolean begin Result := FHasView; end);
  C.Add('File', 'delphi.save_payload', 'Save selected payload (.bin)...', 'Save the selected embedded payload as a file', ShortCut(Ord('S'), [ssCtrl]), SaveBinClick,
    function: Boolean begin Result := SaveBinButton.Enabled; end);
  C.Add('File', 'delphi.save_identity', 'Save identity text...', 'Save the identity text (for the signature) as a file', ShortCut(Ord('S'), [ssCtrl, ssShift]), SaveIdentityClick,
    function: Boolean begin Result := SaveYaraButton.Enabled; end);
  C.Add('File', 'delphi.close', 'Close window', 'Close this window', ShortCut(Ord('W'), [ssCtrl]), CmdClose);
  C.Add('Edit', 'delphi.find', 'Search in the shown list', 'Go to the search field above the list', ShortCut(Ord('F'), [ssCtrl]), CmdFind);
  C.Add('Edit', 'delphi.find_next', 'Next match', 'Go to the next row that matches the search', ShortCut(VK_F3, []), CmdFindNext);
  C.Add('Edit', 'delphi.find_prev', 'Previous match', 'Go to the previous row that matches the search', ShortCut(VK_F3, [ssShift]), CmdFindPrev);
  C.LoadIcons(DefaultIconFolder);
  C.IconButton(ReloadButton, ['delphi.reload'], 'Analyze again', 'Reads the file again and makes the lists new');
  C.IconButton(SaveBinButton, ['delphi.save_payload'], 'Save the selected payload', 'Saves the selected payload as a .bin file');
  C.IconButton(SaveYaraButton, ['delphi.save_identity'], 'Save the identity text', 'Saves the identity of the program as text (for a YARA rule)');
  C.IconButton(LiveButton, ['delphi.live'], 'Read the forms of a running process', 'Reads the forms of a program that runs now');
  FMenuBar := TThemedMenuBar.Create(Self);
  FMenuBar.Parent := Self;
  FMenuBar.Align := alTop;
  FMenuBar.AutoSize := False;
  FMenuBar.StyleMode := stCompact;
  FMenuBar.Height := 22;
  FMenuBar.ItemHeight := 20;
  FMenuBar.Images := C.Images;
  C.AddMenu(FMenuBar, 'File', ['delphi.export', 'delphi.save_payload', 'delphi.save_identity', '-', 'delphi.close']);
  C.AddMenu(FMenuBar, 'Edit', ['delphi.find', 'delphi.find_next', 'delphi.find_prev']);
  C.AddMenu(FMenuBar, 'Analysis', ['delphi.reload', 'delphi.live', 'delphi.pseudo']);
  FToolBar := TThemedToolBar.Create(Self);
  FToolBar.Parent := Self;
  FToolBar.Align := alTop;
  FToolBar.ShowGrip := False;
  FToolBar.ShowBorder := False;
  C.AddToolButtons(FToolBar, ['delphi.reload', 'delphi.live', 'delphi.pseudo', '-', 'delphi.export', 'delphi.save_payload', 'delphi.save_identity']);
  TopPanel.Visible := False;
  FMenuBar.Top := 0;
  FToolBar.Top := FMenuBar.Height;
  // the search bar of the shown list sits under the tool bar, above the line with the summary
  FSearch := TListSearchBar.Create(Self, Self);
  FSearch.Panel.Top := FToolBar.Top + FToolBar.Height;
  OnShortCut := DelphiShortCut;
end;

procedure TfrmDelphi.CmdFind(Sender: TObject);
begin
  FSearch.FocusEdit;
end;

procedure TfrmDelphi.CmdFindNext(Sender: TObject);
begin
  FSearch.Step(True);
end;

procedure TfrmDelphi.CmdFindPrev(Sender: TObject);
begin
  FSearch.Step(False);
end;

// The search bar looks at the list of the tab that is shown (the text tabs have none).
procedure TfrmDelphi.TabChanged(Sender: TObject);
var
  I: Integer;
  LTarget: TThemedVirtualList;
begin
  LTarget := nil;
  if (FLists <> nil) and (DelphiTabs.ActivePage <> nil) then
    for I := 0 to FLists.Count - 1 do
      if FLists[I].Parent = DelphiTabs.ActivePage then
      begin
        LTarget := FLists[I];
        Break;
      end;
  FSearch.SetTarget(LTarget);
end;

// The box under a list shows every cell of the selected row in full, one per line (long values do not fit in a column).
procedure TfrmDelphi.ListSelectionChanged(Sender: TObject);
var
  LList: TThemedVirtualList;
  LBox: TThemedTextBox;
  LRow, I: Integer;
  LText, LCell: string;
begin
  if (FDetail = nil) or not (Sender is TThemedVirtualList) then
    Exit;
  LList := TThemedVirtualList(Sender);
  if not FDetail.TryGetValue(LList, LBox) then
    Exit;
  LRow := LList.SelectedIndex;
  LText := '';
  if (LRow >= 0) and Assigned(LList.OnGetCellText) then
    for I := 0 to LList.Columns.Count - 1 do
    begin
      LCell := '';
      LList.OnGetCellText(LList, LRow, LList.Columns[I], LCell);
      if LCell <> '' then
        LText := LText + LList.Columns[I].HeaderText + ': ' + LCell + sLineBreak;
    end;
  LBox.Text := LText;
end;

procedure TfrmDelphi.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmDelphi.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  FClosing := True;
  // while the background analysis runs the window stays alive (hidden) and frees itself when the result arrives
  if FBusy then
    Action := caHide
  else
    Action := caFree;
end;

procedure TfrmDelphi.FormDestroy(Sender: TObject);
begin
  if GLive <> nil then
    GLive.Remove(Self);
  FreeAndNil(FDetail);
  FreeAndNil(FLists);
end;

procedure TfrmDelphi.ReloadClick(Sender: TObject);
begin
  StartAnalysis;
end;

// The analysis reads the file as bytes in a thread: a big file takes seconds. The result is handed over to the window thread.
procedure TfrmDelphi.StartAnalysis;
var
  LPath: string;
begin
  if FBusy or (FPath = '') then
    Exit;
  FBusy := True;
  ReloadButton.Enabled := False;
  InfoLabel.Caption := 'Analysing ' + ExtractFileName(FPath) + ' ... (the file is read as data, nothing is run)';
  LPath := FPath;
  TInterlocked.Increment(GRunning);
  TThread.CreateAnonymousThread(
    procedure
    var
      LBytes, LImage: TBytes;
      LAnalysis: TDelphiAnalysis;
      LView: TDelphiView;
      LError, LNote: string;
    begin
      LError := '';
      LView := Default(TDelphiView);
      LAnalysis := Default(TDelphiAnalysis);
      Log('Delphi analysis starts: ' + LPath);
      try
        LBytes := TFile.ReadAllBytes(LPath);
        // a file that UPX, MPRESS or Petite packed is unpacked in memory first (nothing is run)
        LAnalysis := AnalyzeDelphiDeep(LBytes, LImage, LNote);
        Log('Delphi analysis: parsed, building the view' + IfThen(LNote <> '', ' (' + LNote + ')', ''));
        LView := BuildDelphiView(LImage, LAnalysis);
        if LNote <> '' then
          LView.Summary := LNote + sLineBreak + LView.Summary;
        Log('Delphi analysis done: ' + LPath);
      except
        on E: Exception do
        begin
          LError := E.Message;
          LogException('Delphi analysis of ' + LPath, E);
        end;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if not Application.Terminated and (GLive <> nil) and (GLive.IndexOf(Self) >= 0) then
            ShowResult(LView, LAnalysis, LError);
        end);
      TInterlocked.Decrement(GRunning);
    end).Start;
end;

procedure TfrmDelphi.ClearTabs;
begin
  FSearch.Detach;
  FDetail.Clear;
  FLists.Clear;
  FSummaryBox := nil;
  FIdentityBox := nil;
  while DelphiTabs.PageCount > 0 do
    DelphiTabs.Pages[0].Free;
end;

function TfrmDelphi.AddSheet(const ACaption: string): TTabSheet;
begin
  Result := TTabSheet.Create(DelphiTabs);
  Result.PageControl := DelphiTabs;
  Result.Caption := ACaption;
end;

function TfrmDelphi.AddTextBox(const ASheet: TTabSheet; const AText: string): TThemedCodeEditor;
begin
  Result := TThemedCodeEditor.Create(ASheet);
  Result.Parent := ASheet;
  Result.Align := alClient;
  Result.Font.Name := 'Consolas';
  Result.Font.Size := 9;
  Result.ReadOnly := True;
  Result.Text := AText;
end;

function TfrmDelphi.AddList(const ASheet: TTabSheet; const ATabIndex: Integer; const ATab: TDelphiViewTab): TThemedVirtualList;
var
  I: Integer;
  LColumn: TThemedVirtualListColumn;
  LDetail: TThemedTextBox;
begin
  // the box for the selected row sits at the bottom, the list fills the rest
  LDetail := TThemedTextBox.Create(ASheet);
  LDetail.Parent := ASheet;
  LDetail.Align := alBottom;
  LDetail.Height := 120;
  LDetail.Font.Name := 'Consolas';
  LDetail.Font.Size := 9;
  LDetail.Multiline := True;
  LDetail.ReadOnly := True;
  LDetail.ScrollBars := TScrollStyle.ssVertical;
  Result := TThemedVirtualList.Create(ASheet);
  Result.Parent := ASheet;
  Result.Align := alClient;
  Result.Tag := ATabIndex;
  Result.OnSelectionChanged := ListSelectionChanged;
  FDetail.Add(Result, LDetail);
  for I := 0 to High(ATab.Columns) do
  begin
    LColumn := Result.Columns.Add;
    LColumn.HeaderText := ATab.Columns[I];
    LColumn.Width := ATab.Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  Result.OnGetCellText := CellText;
  Result.OnItemActivate := RowActivate;
  Result.ItemCount := Length(ATab.Rows);
  FLists.Add(Result);
end;

procedure TfrmDelphi.ShowResult(const AView: TDelphiView; const AAnalysis: TDelphiAnalysis; const AError: string);
var
  I: Integer;
  LSheet: TTabSheet;
  LBoxes: array of TThemedVirtualList;
  LPascalMenu: TThemedPopupMenu;
  LPascalItem: TMenuItem;
begin
  FBusy := False;
  if FClosing then
  begin
    Release;
    Exit;
  end;
  ReloadButton.Enabled := True;
  ClearTabs;
  FHasView := False;
  SaveBinButton.Enabled := False;
  SaveYaraButton.Enabled := False;
  if AError <> '' then
  begin
    InfoLabel.Caption := 'This file cannot be read as a Delphi program: ' + AError;
    StateMessage('error', InfoLabel.Caption, Caption);
    Exit;
  end;
  FView := AView;
  FAnalysis := AAnalysis;
  FHasView := True;
  InfoLabel.Caption := Format('%d bit, %d forms, %d classes, %d interface tables, %d init entries, %d hidden payload file(s)',
    [FAnalysis.PointerSize * 8, Length(FAnalysis.Forms), Length(FAnalysis.Types.Classes), Length(FAnalysis.Interfaces.Tables),
     Length(FAnalysis.InitTable.Entries), Length(FAnalysis.Payloads.Findings)]);
  LSheet := AddSheet('Overview');
  FSummaryBox := AddTextBox(LSheet, FView.Summary);
  for I := 0 to High(FView.Tabs) do
  begin
    LSheet := AddSheet(FView.Tabs[I].Title);
    AddList(LSheet, I, FView.Tabs[I]);
  end;
  LSheet := AddSheet('Fingerprint / YARA');
  FIdentityBox := AddTextBox(LSheet, FView.Identity);
  SetLength(LBoxes, FLists.Count);
  for I := 0 to FLists.Count - 1 do
    LBoxes[I] := FLists[I];
  // the right-click menu of the lists: "Show as Pascal..." first, the items for copying and searching follow behind it (they are added by the helper)
  LPascalMenu := TThemedPopupMenu.Create(Self);
  LPascalItem := TMenuItem.Create(LPascalMenu);
  LPascalItem.Caption := 'Show as Pascal...';
  LPascalItem.OnClick := PseudoClick;
  LPascalMenu.Items.Add(LPascalItem);
  LPascalItem := TMenuItem.Create(LPascalMenu);
  LPascalItem.Caption := 'Export everything to a folder...';
  LPascalItem.OnClick := ExportClick;
  LPascalMenu.Items.Add(LPascalItem);
  for I := 0 to High(LBoxes) do
    LBoxes[I].PopupMenu := LPascalMenu;
  TListCopyHelper.Create(Self, LBoxes).SetHandlers(PathFollowHandlers);
  SaveBinButton.Enabled := Length(FAnalysis.Payloads.Findings) > 0;
  SaveYaraButton.Enabled := True;
  LiveButton.Enabled := True;
  DelphiTabs.OnChange := TabChanged;
  DelphiTabs.ActivePage := DelphiTabs.Pages[0];
  TabChanged(nil);
  ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmDelphi.CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LTab: Integer;
begin
  if not FHasView then
    Exit;
  LTab := (Sender as TThemedVirtualList).Tag;
  if (LTab < 0) or (LTab > High(FView.Tabs)) then
    Exit;
  // with the filter of the search bar the list shows fewer rows: the bar knows which row of the data a shown row is
  ARowIndex := FSearch.MapRow(Sender as TThemedVirtualList, ARowIndex);
  if (ARowIndex < 0) or (ARowIndex > High(FView.Tabs[LTab].Rows)) then
    Exit;
  if (AColumn.Tag >= 0) and (AColumn.Tag <= High(FView.Tabs[LTab].Rows[ARowIndex].Cells)) then
    AText := FView.Tabs[LTab].Rows[ARowIndex].Cells[AColumn.Tag];
end;

procedure TfrmDelphi.RowActivate(Sender: TObject; AIndex: Integer);
var
  LTab: Integer;
  LRow: TDelphiViewRow;
begin
  if not FHasView or not Assigned(FGoto) then
    Exit;
  LTab := (Sender as TThemedVirtualList).Tag;
  AIndex := FSearch.MapRow(Sender as TThemedVirtualList, AIndex);
  if (LTab < 0) or (LTab > High(FView.Tabs)) or (AIndex < 0) or (AIndex > High(FView.Tabs[LTab].Rows)) then
    Exit;
  LRow := FView.Tabs[LTab].Rows[AIndex];
  if (LRow.RVA >= 0) or (LRow.Offset >= 0) then
    FGoto(LRow.Offset, LRow.RVA);
end;

// The row of the payload tab that is selected (index in the payload findings), -1 if there is none
function TfrmDelphi.SelectedPayload: Integer;
var
  I, LRow: Integer;
begin
  Result := -1;
  if not FHasView then
    Exit;
  for I := 0 to FLists.Count - 1 do
    if (FLists[I].Tag >= 0) and (FLists[I].Tag <= High(FView.Tabs)) and (Pos('Payloads', FView.Tabs[FLists[I].Tag].Title) = 1) then
    begin
      LRow := FSearch.MapRow(FLists[I], FLists[I].SelectedIndex);
      if (LRow >= 0) and (LRow <= High(FView.Tabs[FLists[I].Tag].Rows)) then
        Result := FView.Tabs[FLists[I].Tag].Rows[LRow].PayloadIndex;
      Exit;
    end;
end;

// Only the bytes of the hidden file are written, as .bin, never as an executable name.
procedure TfrmDelphi.SaveBinClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if not FHasView then
    Exit;
  LIndex := SelectedPayload;
  if LIndex < 0 then
  begin
    if Length(FAnalysis.Payloads.Findings) = 1 then
      LIndex := 0
    else
    begin
      InfoLabel.Caption := 'Select a row in the Payloads tab first';
      Exit;
    end;
  end;
  SaveDialog.Filter := 'Payload data (*.bin)|*.bin';
  SaveDialog.DefaultExt := 'bin';
  SaveDialog.FileName := Copy(FAnalysis.Payloads.Findings[LIndex].Sha256, 1, 16) + '.bin';
  if SaveDialog.Execute then
  begin
    TFile.WriteAllBytes(ChangeFileExt(SaveDialog.FileName, '.bin'), FAnalysis.Payloads.Findings[LIndex].Data);
    InfoLabel.Caption := 'Saved ' + ChangeFileExt(SaveDialog.FileName, '.bin') + ' (' + IntToStr(Length(FAnalysis.Payloads.Findings[LIndex].Data)) + ' bytes)';
    StateMessage('success', InfoLabel.Caption, Caption);
  end;
end;

// The live forms of a running program: its memory is copied twice through a handle that can only read (nothing is written, the process is not
// stopped and no code runs in it), the program file of this window gives the classes. The copy takes a moment, so it runs in a thread.
procedure TfrmDelphi.LiveClick(Sender: TObject);
var
  LText: string;
  LPid: Integer;
  LAnalysis: TDelphiAnalysis;
begin
  if not FHasView then
    Exit;
  LText := '';
  if not LensInputQuery('Forms of a running process', 'Process ID of a running ' + ExtractFileName(FPath) + ' (it is only read):', LText) then
    Exit;
  LPid := StrToIntDef(Trim(LText), 0);
  if LPid <= 0 then
  begin
    InfoLabel.Caption := 'That is not a process ID';
    Exit;
  end;
  LAnalysis := FAnalysis;
  LiveButton.Enabled := False;
  InfoLabel.Caption := 'Reading the memory of process ' + IntToStr(LPid) + ' (read only) ...';
  TInterlocked.Increment(GRunning);
  TThread.CreateAnonymousThread(
    procedure
    var
      LFirst, LSecond: TArray<TDelphiMemoryRegion>;
      LInfo, LInfo2: TLiveProcessInfo;
      LReport: TLiveFormReport;
      LError: string;
      LShow: TThreadProcedure;
    begin
      LError := '';
      LReport := Default(TLiveFormReport);
      LInfo := Default(TLiveProcessInfo);
      try
        if not ReadProcessRegions(LPid, DefaultLiveBytes, LFirst, LInfo) then
          LError := LInfo.ErrorText
        else
        begin
          Sleep(300);
          if not ReadProcessRegions(LPid, DefaultLiveBytes, LSecond, LInfo2) then
            LError := LInfo2.ErrorText
          else
            LReport := BuildLiveForms(LAnalysis, LFirst, LSecond, LInfo.Missing, LInfo.ModuleBase);
        end;
      except
        on E: Exception do
          LError := E.Message;
      end;
      LShow := procedure
        begin
          if not Application.Terminated and (GLive <> nil) and (GLive.IndexOf(Self) >= 0) then
            ShowLive(LReport, LInfo, LError);
        end;
      TThread.Queue(nil, LShow);
      TInterlocked.Decrement(GRunning);
    end).Start;
end;

procedure TfrmDelphi.ShowLive(const AReport: TLiveFormReport; const AInfo: TLiveProcessInfo; const AError: string);
var
  LSheet: TTabSheet;
  LTab: TDelphiViewTab;
  I, LIndex: Integer;
begin
  if FClosing then
  begin
    Release;
    Exit;
  end;
  LiveButton.Enabled := True;
  if AError <> '' then
  begin
    InfoLabel.Caption := 'The process cannot be read: ' + AError;
    StateMessage('error', InfoLabel.Caption, Caption);
    Exit;
  end;
  // the table goes behind the others, once: a new read replaces the old tab
  for I := DelphiTabs.PageCount - 1 downto 0 do
    if Pos('Live objects', DelphiTabs.Pages[I].Caption) = 1 then
      DelphiTabs.Pages[I].Free;
  LTab := BuildLiveFormsTab(AReport);
  LIndex := Length(FView.Tabs);
  SetLength(FView.Tabs, LIndex + 1);
  FView.Tabs[LIndex] := LTab;
  LSheet := AddSheet(LTab.Title);
  AddList(LSheet, LIndex, LTab);
  DelphiTabs.ActivePage := LSheet;
  TabChanged(nil);
  InfoLabel.Caption := Format('Process %d: %d live form(s), %d objects of components, %d that nothing points to (freed), %d fields point to nothing; %d unreadable page(s). Values that changed between the two copies are marked.',
    [AInfo.ProcessID, Length(AReport.Forms), Length(AReport.Objects), AReport.Unreferenced, Length(AReport.Dangling), AReport.MissingPages]);
  ThemeManager.ApplyCurrent(Self);
end;

// Shows the selected row as Pascal-like text (read only; nothing is run): a row with a code address (Methods, Functions, Handlers) gives that routine; a row of the
// Forms tab gives all methods of its form (the object tree is indented, the form is the row above that is not), a row of the Classes tab all methods of that class.
procedure TfrmDelphi.PseudoClick(Sender: TObject);
var
  I, LTab, LRow: Integer;
  LList: TThemedVirtualList;
  LRowData: TDelphiViewRow;
  LMessage, LClass, LTitle: string;
  LRva: Cardinal;
begin
  if not FHasView then
    Exit;
  LList := nil;
  for I := 0 to FLists.Count - 1 do
    if FLists[I].Parent = DelphiTabs.ActivePage then
      LList := FLists[I];
  if LList = nil then
  begin
    InfoLabel.Caption := 'Select a row in a list first (Methods, Functions, Handlers, Forms or Classes)';
    Exit;
  end;
  LTab := LList.Tag;
  LRow := FSearch.MapRow(LList, LList.SelectedIndex);
  if (LTab < 0) or (LTab > High(FView.Tabs)) or (LRow < 0) or (LRow > High(FView.Tabs[LTab].Rows)) then
  begin
    InfoLabel.Caption := 'Select a row first';
    Exit;
  end;
  LTitle := FView.Tabs[LTab].Title;
  LRowData := FView.Tabs[LTab].Rows[LRow];
  LRva := 0;
  LClass := '';
  if (LRowData.RVA > 0) and (LRowData.RVA <= High(Cardinal)) then
    LRva := Cardinal(LRowData.RVA)
  else if (Pos('Forms', LTitle) = 1) and (Length(FView.Tabs[LTab].Rows[LRow].Cells) > 1) then
  begin
    // the form that holds the selected object: the nearest row above (or this one) whose name is not indented
    while (LRow > 0) and (Length(FView.Tabs[LTab].Rows[LRow].Cells[0]) > 0) and (FView.Tabs[LTab].Rows[LRow].Cells[0][1] = ' ') do
      Dec(LRow);
    LClass := Trim(FView.Tabs[LTab].Rows[LRow].Cells[1]);
  end
  else if (Pos('Classes', LTitle) = 1) and (Length(LRowData.Cells) > 1) then
    LClass := Trim(LRowData.Cells[1]);
  if (LRva = 0) and (LClass = '') then
  begin
    InfoLabel.Caption := 'This row has no code address; use a row of Methods, Functions or Handlers, or of Forms or Classes (all methods of the class)';
    Exit;
  end;
  if not ShowPseudoWindow(FPath, LRva, LMessage, LClass) then
    InfoLabel.Caption := LMessage;
end;

// Writes everything that NativeLens finds in the file as text into a folder (the same steps as the headless NativeLens.Auto): the analysis, the hypotheses, the YARA matches
// and the Pascal reading of all routines. The work runs in a thread; the file is only read, never copied or run.
procedure TfrmDelphi.ExportClick(Sender: TObject);
var
  LFolder: string;
  LSelf: TObject;
begin
  if not FHasView or (FPath = '') then
    Exit;
  if not ChooseExportFolder(Self, ExtractFilePath(FPath), LFolder) then
    Exit;
  InfoLabel.Caption := 'Exporting to ' + LFolder + ' (in the background; a large program takes a minute)...';
  LSelf := Self;
  StartExportAnalysis(FPath, LFolder,
    procedure(const AOk: Boolean; const AText: string)
    begin
      // the Log tab gets the result also when the window is gone by then
      StateMessage(IfThen(AOk, 'success', 'error'), AText, 'Delphi export');
      // the window may be gone when the thread is done
      if (GLive <> nil) and (GLive.IndexOf(LSelf) >= 0) and not TfrmDelphi(LSelf).FClosing then
        TfrmDelphi(LSelf).InfoLabel.Caption := AText;
    end);
end;

procedure TfrmDelphi.SaveIdentityClick(Sender: TObject);
begin
  if not FHasView then
    Exit;
  SaveDialog.Filter := 'Text (*.txt)|*.txt';
  SaveDialog.DefaultExt := 'txt';
  SaveDialog.FileName := ChangeFileExt(ExtractFileName(FPath), '') + '-identity.txt';
  if SaveDialog.Execute then
    TFile.WriteAllText(SaveDialog.FileName, FView.Summary + sLineBreak + FView.Identity, TEncoding.UTF8);
end;

initialization
  GLive := TList<TObject>.Create;

finalization
  for GWait := 1 to 300 do
    if TInterlocked.CompareExchange(GRunning, 0, 0) > 0 then
      Sleep(10);
  FreeAndNil(GLive);

end.
