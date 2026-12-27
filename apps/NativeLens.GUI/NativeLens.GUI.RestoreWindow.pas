// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.RestoreWindow;

// Restore: repairs the dependencies of a program as data. It opens the program, shows its imports and where every library is found (the
// Dependency Doctor), and stages changes in memory: one library replaced by another, the fixable header fields, the checksum. Nothing is
// loaded or run, and the original is never written: the result is saved to a new file, or as a plan bound to the SHA-256 of the original.
// The window is a NativeLens window (menu, tool bar, command palette, snapshot) that the PE window opens; NativeLens.Restore.exe shows the same window alone.

{$B-}

interface

uses
  Winapi.Windows, Winapi.Messages, System.Classes, System.SysUtils, System.JSON, System.Generics.Collections, System.UITypes,
  Vcl.Forms, Vcl.Controls, Vcl.ExtCtrls, Vcl.ComCtrls, Vcl.Menus, Vcl.StdCtrls,
  NimbusForms.Theming.Form, NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel,
  NimbusForms.Controls.TextBox, NimbusForms.Controls.Button, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.MenuBar, NimbusForms.Controls.ToolBar, NimbusForms.Controls.Splitter, NimbusForms.Controls.TabControl,
  NimbusForms.Controls.NotificationBar, NimbusForms.Controls.NotificationBar.Types, NimbusForms.Menus.PopupMenu,
  NativeLens.GUI.Commands, NativeLens.GUI.FileDialogs, NativeLens.CommandLine, NativeLens.Restore, NativeLens.Restore.Pe, NativeLens.Restore.Edits, NativeLens.Restore.Resources, NativeLens.Restore.Environment, NativeLens.Restore.Runtime,
  NativeLens.PeImportEdit, NativeLens.GUI.RestoreWorkbench, NativeLens.GUI.Shortcuts, NativeLens.GUI.About;

type
  // shows a file in the PE window (nil in NativeLens.Restore.exe, which has no PE window)
  TRestoreOpenPe = reference to procedure(const APath: string);
  // stages the replacement: '' when it worked, else the reason
  TRestoreStageFunc = reference to function(const AName, AFolder: string): string;
  // builds the step for the text of the resource editor (or for a file chosen before: the text is then ignored)
  TRestoreTextStep = reference to function(const AText: string): TRestoreStep;
  // one line of the Runtime tab: an error event of an imported ProcMon CSV, a module of a snapshot, or an import that the snapshot lacks
  TRestoreRuntimeRow = record
    Kind, Name, Path, Status, Detail: string;
  end;
  // one proposal of the core: what it is, the command that deals with it, the import it concerns (-1: none)
  TRestoreSuggestionRow = record
    Severity, Kind, Action, Detail: string;
    Descriptor: Integer;
  end;

  TfrmRestore = class(TThemedModernForm)
  private
    FSession: TRestoreSession;
    FCommands: TLensCommands;
    FActionIds: TDictionary<TObject, string>;
    FMenuBar: TThemedMenuBar;
    FToolBar: TThemedToolBar;
    FPathBox: TThemedTextBox;
    FFolderPanel: TThemedPanel;
    FFolderLabel: TThemedLabel;
    FFolderBox: TThemedTextBox;
    FFolderButton: TThemedButton;
    FNoteBar: TThemedIdeNotificationBar;
    FSummary: TThemedLabel;
    FStatusLine: TThemedLabel;
    FLeftPanel: TThemedPanel;
    FImportsHeading, FFunctionsHeading: TThemedLabel;
    FImports, FFunctions, FFindings, FPlan, FResources, FEnvironment, FRuntime, FSuggestions: TThemedVirtualList;
    FImportsSplitter, FLeftSplitter, FDetailSplitter: TThemedSplitter;
    FTabs: TThemedTabControl;
    FDoctorSheet, FPlanSheet, FResSheet, FEnvSheet, FRunSheet, FSugSheet, FWorkbenchSheet: TTabSheet;
    FWorkbench: TRestoreWorkbenchView;
    FDetail: TThemedTextBox;
    FOpenDialog: TLensOpenDialog;
    FSaveDialog: TLensSaveDialog;
    FFolderDialog: TLensFolderDialog;
    FOpenPe: TRestoreOpenPe;
    FRedo: TArray<TRestoreStep>;
    FReplacementName, FOutputPath, FPlanPath, FReportPath, FLastOutput: string;
    FSymbolName, FTargetLibrary, FCallSites, FResourceFile: string;
    FResRows: TArray<TRestoreResource>;
    FEnvRows: TArray<TRestoreEnvironmentHint>;
    FNewPath, FEvidenceFile, FProcName, FProcId: string;
    FRunRows: TArray<TRestoreRuntimeRow>;
    FSugRows: TArray<TRestoreSuggestionRow>;
    FShimFolder: string;
    FAutomationWindow: HWND;
    FBusy, FLastOK, FUpdating, FOpenFromPath: Boolean;
    FScripted: Integer;
    FLastError, FLastCommand, FPersistedHash: string;
    FRevision: Int64;
    FStartup: TLensCommandLine;
    FTimer: TTimer;
    FLastTop: TControl;
    procedure MakeControls;
    procedure SetupCommands;
    procedure AddCommand(const AGroup, AId, ACaption, AHint: string; AShortCut: TShortCut; const AProbe: TLensProbe);
    function AddTop(AControl: TControl): TControl;
    function MakeList(AParent: TWinControl; const AName, AEmpty: string; const AColumns: array of string; const AWidths: array of Integer): TThemedVirtualList;
    function MakeHeading(AParent: TWinControl; const AName, AText: string): TThemedLabel;
    function MakeMenu(const AList: TThemedVirtualList): TThemedPopupMenu;
    procedure AddMenuItem(AMenu: TThemedPopupMenu; const ACaption: string; const AClick: TNotifyEvent);
    procedure FormShown(Sender: TObject);
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
    procedure FormClosed(Sender: TObject; var Action: TCloseAction);
    procedure Shortcuts(var Msg: TWMKey; var Handled: Boolean);
    procedure StartupTick(Sender: TObject);
    procedure CommandClick(Sender: TObject);
    procedure CommandNotPossible(const AId, ACaption: string);
    procedure PathEnter(Sender: TObject);
    procedure FolderEnter(Sender: TObject);
    procedure FolderBrowseClick(Sender: TObject);
    procedure NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
    procedure Say(const AText: string; AOK: Boolean; ANote: Boolean = False);
    procedure RefreshView;
    procedure RefreshSummary;
    procedure WorkspaceTabChanged(Sender: TObject);
    procedure WorkbenchChanged(Sender: TObject);
    procedure SelectionChanged(Sender: TObject);
    procedure ImportActivate(Sender: TObject; AIndex: Integer);
    procedure FindingActivate(Sender: TObject; AIndex: Integer);
    procedure ReplaceFindingClick(Sender: TObject);
    procedure ShowFindingsClick(Sender: TObject);
    procedure CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure DescribeJson(AState: TJSONObject);
    function DescribeText: string;
    function ControlState(AControl: TControl; AFirst, ACount: Integer): TJSONObject;
    function StateObject: TJSONObject;
    function HandleRequest(const ARequest: string): string;
    procedure AutomationWndProc(var AMessage: TMessage);
    procedure StartAutomation;
    function Interactive: Boolean;
    function Ready: Boolean;
    function HasImage: Boolean;
    function HasChanges: Boolean;
    function HasUnsaved: Boolean;
    function HasSelection: Boolean;
    function ConfirmDiscard(const AWhat: string): Boolean;
    function RootFinding(const ADll: string; out AFinding: TRestoreFinding): Boolean;
    function ReplacedFrom(ADescriptor: Integer): string;
    function ImportOfFinding(AIndex: Integer): Integer;
    function StepText(const AStep: TRestoreStep): string;
    function StepWhere(const AStep: TRestoreStep): string;
    function StepBefore(const AStep: TRestoreStep): string;
    function StepAfter(const AStep: TRestoreStep): string;
    function StepDetail(AIndex: Integer; const AStep: TRestoreStep): string;
    function FreshPath(const APath: string): string;
    function AskSavePath(const ATitle, AFilter, ADefault: string; out APath: string): Boolean;
    function ShowReplaceDialog(ADescriptor: Integer): Boolean;
    function ShowSymbolDialog(ADescriptor, AThunk: Integer; ARedirect: Boolean): Boolean;
    function SelectedThunk: Integer;
    function SelectedResource: Integer;
    function HasResource: Boolean;
    procedure RefreshResources;
    function ResourceDetail(const ARow: TRestoreResource): string;
    function ResourceEditText(const ARow: TRestoreResource; out AInfo: string): string;
    function ResourceEditStep(const ARow: TRestoreResource; const AText: string): TRestoreStep;
    function StageFromDialog(const AStep: TRestoreStep): string;
    function EditStaged(const ACaption, AInfo, AText: string; AEditable: Boolean; const AMake: TRestoreTextStep): Boolean;
    procedure ResourceActivate(Sender: TObject; AIndex: Integer);
    function SelectedHint: Integer;
    function HasPathHint: Boolean;
    function HasProbeHint: Boolean;
    procedure RefreshEnvironment;
    function EnvironmentDetail(const ARow: TRestoreEnvironmentHint): string;
    function EnvironmentProbe(const ARow: TRestoreEnvironmentHint): string;
    procedure EnvironmentActivate(Sender: TObject; AIndex: Integer);
    procedure SetRuntimeRows(const ARows: TArray<TRestoreRuntimeRow>);
    procedure RefreshSuggestions;
    procedure SuggestionActivate(Sender: TObject; AIndex: Integer);
    function SuggestionAction(const AAction: string): string;
    function ValidationText(AJson: TJSONObject): string;
    function RuntimeRowsFromEvidence(const AEvidence: TRestoreRuntimeEvidence): TArray<TRestoreRuntimeRow>;
    function RuntimeRowsFromModules(AJson: TJSONObject): TArray<TRestoreRuntimeRow>;
    function HasSymbol: Boolean;
    function TryStage(ADescriptor: Integer; const AName, AFolder: string): string;
    procedure StageStep(const AStep: TRestoreStep);
    procedure ApplyFolder(const AFolder: string);
    procedure SelectImport(AIndex: Integer);
    function NamedControl(const AName: string): TControl;
    function ListControl(const AName: string): TThemedVirtualList;
    function TextControl(const AName: string): TThemedTextBox;
    function SetInput(const AName, AText: string): Boolean;
    procedure RunRestore(const AId: string);
  protected
    procedure CreateWnd; override;
    procedure WMDropFiles(var AMessage: TWMDropFiles); message WM_DROPFILES;
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
    // the options of NativeLens.Restore.exe (/search, /descriptor, /replacement, /output, /plan, /report, /automation, /run, /quit)
    procedure Configure(const ACmd: TLensCommandLine);
    procedure OpenFile(const APath: string);
    // the Open dialog, as Ctrl+O
    procedure ChooseFile;
    property OpenPe: TRestoreOpenPe read FOpenPe write FOpenPe;
  end;

// Opens a Restore window for a file (APath may be empty: the window asks). AOpenPe shows a file in the PE window; it may be nil.
function ShowRestoreWindow(const APath: string; const AOpenPe: TRestoreOpenPe): TfrmRestore;

implementation

uses
  System.Math, System.Types, System.IOUtils, System.StrUtils, Winapi.ShellAPI, Vcl.Dialogs,
  NimbusForms.Theming.Manager, NimbusForms.Controls.Types,
  NativeLens.Restore.Dialogs, NativeLens.Restore.Abi, NativeLens.GUI.RestoreShim, NativeLens.GUI.Dialogs, NativeLens.GUI.StateJson, NativeLens.GUI.Snapshot, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow;

const
  AutomationMagic = $4E4C5253; // NLRS
  MaxRequestBytes = 65536;
  VirtualInputs: array[0..12] of string = ('ReplacementName', 'OutputPath', 'PlanPath', 'ReportPath', 'SymbolName', 'TargetLibrary', 'CallSites', 'ResourceFile', 'NewPath', 'EvidenceFile', 'ProcessName', 'ProcessId', 'ShimFolder');
  ImageFilter = 'Programs and libraries (*.exe;*.dll;*.ocx;*.bpl;*.drv;*.sys;*.scr)|*.exe;*.dll;*.ocx;*.bpl;*.drv;*.sys;*.scr|All files (*.*)|*.*';
  PlanFilter = 'Restore plan (*.json)|*.json|All files (*.*)|*.*';
  LibraryFilter = 'Libraries (*.dll;*.bpl;*.ocx;*.drv)|*.dll;*.bpl;*.ocx;*.drv|All files (*.*)|*.*';

type
  TListAccess = class(TCustomThemedVirtualList);

  // The choice of the new library for one import: the libraries of the program folder and the extra folder, the ones that export every
  // symbol first. A row or the name box picks the library; Replace stages it and the dialog stays open when that fails (the reason shows).
  TfrmRestoreReplace = class(TForm)
  private
    FCandidates: TArray<TRestoreCandidate>;
    FStage: TRestoreStageFunc;
    FList: TThemedVirtualList;
    FInfo, FMessage, FNameLabel: TThemedLabel;
    FDetail, FNameBox: TThemedTextBox;
    FBottom: TThemedPanel;
    FBrowse, FReplace, FCancel: TThemedButton;
    FFolder, FAppFolder: string;
    procedure CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure RowChanged(Sender: TObject);
    procedure RowActivate(Sender: TObject; AIndex: Integer);
    procedure BrowseClick(Sender: TObject);
    procedure ReplaceClick(Sender: TObject);
    procedure CancelClick(Sender: TObject);
    procedure NameEnter(Sender: TObject);
    procedure NameChanged(Sender: TObject);
    procedure DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure DialogShow(Sender: TObject);
  public
    constructor CreateDialog(AOwner: TComponent; const AOld: string; ASymbols: Integer; const AAppFolder: string;
      const ACandidates: TArray<TRestoreCandidate>; const AName: string; const AStage: TRestoreStageFunc);
  end;

  TRestoreStepStage = reference to function(const AStep: TRestoreStep): string;

  // Change the selected import symbol (same library) or redirect reviewed calls of it to a symbol of another library. Preview shows
  // what the step changes; Stage adds exactly the previewed step and is only possible while the inputs are the previewed ones.
  TfrmRestoreSymbol = class(TForm)
  private
    FSession: TRestoreSession;
    FDescriptor, FThunk: Integer;
    FRedirect: Boolean;
    FStage: TRestoreStepStage;
    FSites: TArray<TRestoreCallSite>;
    FSitesError: string;
    FPreviewed: TRestoreStep;
    FPreviewKey: string;
    FInfo, FMessage, FLibraryLabel, FSymbolLabel, FSitesLabel: TThemedLabel;
    FLibraryBox, FSymbolBox, FDetail: TThemedTextBox;
    FFields, FBottom: TThemedPanel;
    FList: TThemedVirtualList;
    FAbiButton, FPreviewButton, FStageButton, FCancel: TThemedButton;
    function InputKey: string;
    function SelectedSites: TArray<Cardinal>;
    function MakeStep: TRestoreStep;
    procedure InputChanged(Sender: TObject);
    procedure CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure AbiClick(Sender: TObject);
    procedure PreviewClick(Sender: TObject);
    procedure StageClick(Sender: TObject);
    procedure CancelClick(Sender: TObject);
    procedure SymbolEnter(Sender: TObject);
    procedure DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure DialogShow(Sender: TObject);
  public
    constructor CreateDialog(AOwner: TComponent; ASession: TRestoreSession; ADescriptor, AThunk: Integer; ARedirect: Boolean;
      const ALibrary, ASymbol: string; const AStage: TRestoreStepStage);
  end;

  // The editor for one resource step: the text is edited, Preview shows the step (nothing changes), Stage takes exactly the previewed step.
  TfrmRestoreResource = class(TForm)
  private
    FSession: TRestoreSession;
    FMake: TRestoreTextStep;
    FStage: TRestoreStepStage;
    FPreviewed: TRestoreStep;
    FPreviewKey: string;
    FHavePreview: Boolean;
    FInfo, FMessage: TThemedLabel;
    FEditor, FDetail: TThemedTextBox;
    FBottom: TThemedPanel;
    FPreviewButton, FStageButton, FCancel: TThemedButton;
    procedure EditorChanged(Sender: TObject);
    procedure PreviewClick(Sender: TObject);
    procedure StageClick(Sender: TObject);
    procedure CancelClick(Sender: TObject);
    procedure DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure DialogShow(Sender: TObject);
  public
    constructor CreateDialog(AOwner: TComponent; ASession: TRestoreSession; const ACaption, AInfo, AText: string; AEditable: Boolean;
      const AMake: TRestoreTextStep; const AStage: TRestoreStepStage);
  end;

function JsonString(AObject: TJSONObject; const AKey: string): string;
var
  LValue: TJSONValue;
begin
  LValue := AObject.GetValue(AKey);
  if not (LValue is TJSONString) then raise ERestore.Create('Expected string: ' + AKey);
  Result := LValue.Value;
end;

function JsonInt(AObject: TJSONObject; const AKey: string): Integer;
var
  LValue: TJSONValue;
begin
  LValue := AObject.GetValue(AKey);
  if not (LValue is TJSONNumber) then raise ERestore.Create('Expected integer: ' + AKey);
  if not TryStrToInt(LValue.Value, Result) then raise ERestore.Create('Invalid integer: ' + AKey);
end;

function ShortHash(const AHash: string): string;
begin
  if Length(AHash) > 16 then Result := Copy(AHash, 1, 16) + '...' else Result := AHash;
end;

{ TfrmRestoreReplace }

constructor TfrmRestoreReplace.CreateDialog(AOwner: TComponent; const AOld: string; ASymbols: Integer; const AAppFolder: string;
  const ACandidates: TArray<TRestoreCandidate>; const AName: string; const AStage: TRestoreStageFunc);
var
  LColumn: TThemedVirtualListColumn;
  I, LUsable: Integer;
  LCaptions: TArray<string>;
  LWidths: TArray<Integer>;
begin
  inherited CreateNew(AOwner);
  FCandidates := ACandidates;
  FStage := AStage;
  FAppFolder := AAppFolder;
  Caption := 'Replace library - ' + AOld;
  BorderStyle := bsSizeable;
  BorderIcons := [biSystemMenu];
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  ClientWidth := 760;
  ClientHeight := 450;
  Constraints.MinWidth := 560;
  Constraints.MinHeight := 320;
  KeyPreview := True;
  OnKeyDown := DialogKeyDown;
  OnShow := DialogShow;
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    PopupMode := pmExplicit;
    PopupParent := Screen.ActiveForm;
  end;
  LUsable := 0;
  for I := 0 to High(ACandidates) do
    if ACandidates[I].Usable then Inc(LUsable);

  FInfo := TThemedLabel.Create(Self);
  FInfo.Parent := Self;
  FInfo.Align := alTop;
  FInfo.AlignWithMargins := True;
  FInfo.Margins.SetBounds(10, 8, 10, 4);
  FInfo.AutoSize := False;
  FInfo.WordWrap := True;
  FInfo.Height := 36;
  FInfo.Caption := Format('The import of %s (%d symbols) will name another library. Every symbol is then looked up there. ' +
    'Libraries of the program folder and the extra folder: %d, %d of them export every symbol.', [AOld, ASymbols, Length(ACandidates), LUsable]);

  FBottom := TThemedPanel.Create(Self);
  FBottom.Parent := Self;
  FBottom.Align := alBottom;
  FBottom.Height := 70;

  FMessage := TThemedLabel.Create(Self);
  FMessage.Parent := FBottom;
  FMessage.AutoSize := False;
  FMessage.SetBounds(10, 4, 740, 20);
  FMessage.Anchors := [akLeft, akTop, akRight];
  FMessage.Caption := '';

  FNameLabel := TThemedLabel.Create(Self);
  FNameLabel.Parent := FBottom;
  FNameLabel.AutoSize := False;
  FNameLabel.Layout := tlCenter;
  FNameLabel.SetBounds(10, 34, 90, 24);
  FNameLabel.Caption := 'New library';

  FNameBox := TThemedTextBox.Create(Self);
  FNameBox.Parent := FBottom;
  FNameBox.StyleMode := stCompact;
  FNameBox.SetBounds(100, 34, 380, 24);
  FNameBox.Anchors := [akLeft, akTop, akRight];
  FNameBox.PlaceholderText := 'file name, e.g. compat.dll';
  FNameBox.Text := AName;
  FNameBox.OnEnterPressed := NameEnter;
  FNameBox.OnChange := NameChanged;

  FBrowse := TThemedButton.Create(Self);
  FBrowse.Parent := FBottom;
  FBrowse.StyleMode := stCompact;
  FBrowse.Caption := 'Browse...';
  FBrowse.SetBounds(488, 34, 84, 24);
  FBrowse.Anchors := [akTop, akRight];
  FBrowse.OnClick := BrowseClick;

  FReplace := TThemedButton.Create(Self);
  FReplace.Parent := FBottom;
  FReplace.StyleMode := stCompact;
  FReplace.Caption := 'Replace';
  FReplace.SetBounds(580, 34, 84, 24);
  FReplace.Anchors := [akTop, akRight];
  FReplace.OnClick := ReplaceClick;

  FCancel := TThemedButton.Create(Self);
  FCancel.Parent := FBottom;
  FCancel.StyleMode := stCompact;
  FCancel.Caption := 'Cancel';
  FCancel.SetBounds(670, 34, 84, 24);
  FCancel.Anchors := [akTop, akRight];
  FCancel.OnClick := CancelClick;

  FDetail := TThemedTextBox.Create(Self);
  FDetail.Parent := Self;
  FDetail.Align := alBottom;
  FDetail.AlignWithMargins := True;
  FDetail.Margins.SetBounds(10, 4, 10, 0);
  FDetail.Height := 64;
  FDetail.StyleMode := stCompact;
  FDetail.Multiline := True;
  FDetail.ReadOnly := True;
  FDetail.ScrollBars := System.UITypes.TScrollStyle.ssVertical;

  FList := TThemedVirtualList.Create(Self);
  FList.Parent := Self;
  FList.Align := alClient;
  FList.AlignWithMargins := True;
  FList.Margins.SetBounds(10, 4, 10, 0);
  FList.StyleMode := stCompact;
  FList.MultiSelect := False;
  FList.EmptyText := 'No DLL in the program folder or the extra folder. Type a name or use Browse...';
  LCaptions := ['Library', 'Status', 'Missing', 'Forwarded', 'Folder'];
  LWidths := [180, 130, 65, 75, 290];
  for I := 0 to High(LCaptions) do
  begin
    LColumn := FList.Columns.Add;
    LColumn.HeaderText := LCaptions[I];
    LColumn.Width := LWidths[I];
    LColumn.Tag := I;
    LColumn.Sortable := False;
  end;
  FList.OnGetCellText := CellText;
  FList.OnSelectionChanged := RowChanged;
  FList.OnItemActivate := RowActivate;
  FList.ItemCount := Length(FCandidates);
  FBottom.Top := ClientHeight;
  FDetail.Top := FBottom.Top - FDetail.Height - 1;
  TListCopyHelper.Create(Self, [FList]);
  FList.TabOrder := 0;
  FDetail.TabOrder := 1;
  FBottom.TabOrder := 2;
  NameChanged(nil);
  ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmRestoreReplace.DialogShow(Sender: TObject);
var
  I: Integer;
begin
  for I := 0 to High(FCandidates) do
    if SameText(FCandidates[I].Name, FNameBox.Text) then
    begin
      FList.SelectedIndex := I;
      Break;
    end;
  if (FList.SelectedIndex < 0) and (FNameBox.Text = '') and (Length(FCandidates) > 0) and FCandidates[0].Usable then
    FList.SelectedIndex := 0;
  if FList.ItemCount > 0 then ActiveControl := FList else ActiveControl := FNameBox;
end;

procedure TfrmRestoreReplace.CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: TRestoreCandidate;
begin
  AText := '';
  if (ARowIndex < 0) or (ARowIndex > High(FCandidates)) then Exit;
  LRow := FCandidates[ARowIndex];
  case AColumn.Tag of
    0: AText := LRow.Name;
    1: AText := LRow.Status;
    2: if LRow.Missing > 0 then AText := IntToStr(LRow.Missing);
    3: if LRow.Forwarded > 0 then AText := IntToStr(LRow.Forwarded);
    4: AText := ExtractFileDir(LRow.Path);
  end;
end;

procedure TfrmRestoreReplace.RowChanged(Sender: TObject);
var
  I: Integer;
  LRow: TRestoreCandidate;
begin
  I := FList.SelectedIndex;
  if (I < 0) or (I > High(FCandidates)) then Exit;
  LRow := FCandidates[I];
  FDetail.Text := LRow.Name + ': ' + LRow.Status + sLineBreak + LRow.Detail + sLineBreak + LRow.Path;
  FNameBox.OnChange := nil;
  try
    FNameBox.Text := LRow.Name;
  finally
    FNameBox.OnChange := NameChanged;
  end;
  if SameText(ExtractFileDir(LRow.Path), FAppFolder) then FFolder := '' else FFolder := ExtractFileDir(LRow.Path);
  NameChanged(nil);
end;

procedure TfrmRestoreReplace.RowActivate(Sender: TObject; AIndex: Integer);
begin
  ReplaceClick(nil);
end;

procedure TfrmRestoreReplace.NameChanged(Sender: TObject);
begin
  if Sender = FNameBox then FFolder := '';
  FReplace.Enabled := Trim(FNameBox.Text) <> '';
  if Sender <> nil then FMessage.Caption := '';
end;

procedure TfrmRestoreReplace.NameEnter(Sender: TObject);
begin
  ReplaceClick(nil);
end;

procedure TfrmRestoreReplace.BrowseClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Choose the new library';
    LDialog.Filter := LibraryFilter;
    LDialog.InitialDir := FAppFolder;
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofHideReadOnly, ofEnableSizing];
    if not LDialog.Execute(Handle) then Exit;
    FNameBox.OnChange := nil;
    try
      FNameBox.Text := ExtractFileName(LDialog.FileName);
    finally
      FNameBox.OnChange := NameChanged;
    end;
    if SameText(ExtractFileDir(LDialog.FileName), FAppFolder) then FFolder := '' else FFolder := ExtractFileDir(LDialog.FileName);
    NameChanged(nil);
    if FFolder <> '' then
      FMessage.Caption := 'The folder ' + FFolder + ' becomes the extra DLL folder (it is only searched; nothing is copied).'
    else
      FMessage.Caption := '';
    FNameBox.SetFocus;
  finally
    LDialog.Free;
  end;
end;

procedure TfrmRestoreReplace.ReplaceClick(Sender: TObject);
var
  LError: string;
begin
  if Trim(FNameBox.Text) = '' then
  begin
    FMessage.Caption := 'Choose a library in the list or type its file name.';
    Exit;
  end;
  Screen.Cursor := crHourGlass;
  try
    LError := FStage(Trim(FNameBox.Text), FFolder);
  finally
    Screen.Cursor := crDefault;
  end;
  if LError = '' then
    ModalResult := mrOk
  else
    FMessage.Caption := 'Not staged: ' + LError;
end;

procedure TfrmRestoreReplace.CancelClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

procedure TfrmRestoreReplace.DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    ModalResult := mrCancel;
  end;
end;

// Readable lines of a JSON result (preview, ABI preflight): one key per line, nested objects indented.
function RestoreJsonLines(AValue: TJSONValue; const AIndent: string): string;
var
  LPair: TJSONPair;
  LItem: TJSONValue;
  LText: string;
begin
  Result := '';
  if AValue is TJSONObject then
  begin
    for LPair in TJSONObject(AValue) do
    begin
      if LPair.JsonValue is TJSONObject then
        Result := Result + AIndent + LPair.JsonString.Value + ':' + sLineBreak + RestoreJsonLines(LPair.JsonValue, AIndent + '  ')
      else
        Result := Result + AIndent + LPair.JsonString.Value + ': ' + RestoreJsonLines(LPair.JsonValue, '') + sLineBreak;
    end;
  end
  else if AValue is TJSONArray then
  begin
    LText := '';
    for LItem in TJSONArray(AValue) do
    begin
      if LText <> '' then LText := LText + ', ';
      if LItem is TJSONObject then LText := LText + LItem.ToJSON else LText := LText + LItem.Value;
    end;
    Result := LText;
  end
  else if AValue <> nil then
    Result := AValue.Value;
end;

{ TfrmRestoreSymbol }

constructor TfrmRestoreSymbol.CreateDialog(AOwner: TComponent; ASession: TRestoreSession; ADescriptor, AThunk: Integer; ARedirect: Boolean;
  const ALibrary, ASymbol: string; const AStage: TRestoreStepStage);
var
  LColumn: TThemedVirtualListColumn;
  LImport: TImportEntry;
  I: Integer;
  LCaptions: TArray<string>;
  LWidths: TArray<Integer>;
begin
  inherited CreateNew(AOwner);
  FSession := ASession;
  FDescriptor := ADescriptor;
  FThunk := AThunk;
  FRedirect := ARedirect;
  FStage := AStage;
  LImport := ASession.Imports[ADescriptor];
  if ARedirect then Caption := 'Redirect calls - ' + LImport.Dll + '!' + LImport.Functions[AThunk]
  else Caption := 'Change symbol - ' + LImport.Dll + '!' + LImport.Functions[AThunk];
  BorderStyle := bsSizeable;
  BorderIcons := [biSystemMenu];
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  ClientWidth := 760;
  if ARedirect then ClientHeight := 520 else ClientHeight := 400;
  Constraints.MinWidth := 560;
  Constraints.MinHeight := 320;
  KeyPreview := True;
  OnKeyDown := DialogKeyDown;
  OnShow := DialogShow;
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    PopupMode := pmExplicit;
    PopupParent := Screen.ActiveForm;
  end;
  if ARedirect then
  begin
    try
      FSites := ASession.CallSites(ADescriptor, AThunk);
    except
      on E: Exception do
      begin
        FSites := nil;
        FSitesError := E.Message;
      end;
    end;
  end;

  FInfo := TThemedLabel.Create(Self);
  FInfo.Parent := Self;
  FInfo.Align := alTop;
  FInfo.AlignWithMargins := True;
  FInfo.Margins.SetBounds(10, 8, 10, 4);
  FInfo.AutoSize := False;
  FInfo.WordWrap := True;
  FInfo.Height := 36;
  if ARedirect then
    FInfo.Caption := Format('Import #%d, symbol %d: %s!%s. The selected calls then use the IAT slot of the new symbol; the old import stays, ' +
      'so its library must still load. Only calls you have checked belong in the plan.', [ADescriptor, AThunk, LImport.Dll, LImport.Functions[AThunk]])
  else
    FInfo.Caption := Format('Import #%d, symbol %d: %s!%s. The import then asks %s for another name (or #ordinal); every call of the symbol ' +
      'gets it. Matching names do not prove a matching ABI.', [ADescriptor, AThunk, LImport.Dll, LImport.Functions[AThunk], LImport.Dll]);

  FFields := TThemedPanel.Create(Self);
  FFields.Parent := Self;
  FFields.Align := alTop;
  FFields.Height := 62;
  FFields.Top := FInfo.Top + FInfo.Height + 1;

  FLibraryLabel := TThemedLabel.Create(Self);
  FLibraryLabel.Parent := FFields;
  FLibraryLabel.AutoSize := False;
  FLibraryLabel.Layout := tlCenter;
  FLibraryLabel.SetBounds(10, 4, 90, 24);
  FLibraryLabel.Caption := 'Library';

  FLibraryBox := TThemedTextBox.Create(Self);
  FLibraryBox.Parent := FFields;
  FLibraryBox.StyleMode := stCompact;
  FLibraryBox.SetBounds(100, 4, 650, 24);
  FLibraryBox.Anchors := [akLeft, akTop, akRight];
  FLibraryBox.PlaceholderText := 'file name of the library with the new symbol, e.g. compat.dll';
  if ARedirect then FLibraryBox.Text := ALibrary else FLibraryBox.Text := LImport.Dll;
  FLibraryBox.ReadOnly := not ARedirect;
  FLibraryBox.TabStop := ARedirect;
  FLibraryBox.OnChange := InputChanged;

  FSymbolLabel := TThemedLabel.Create(Self);
  FSymbolLabel.Parent := FFields;
  FSymbolLabel.AutoSize := False;
  FSymbolLabel.Layout := tlCenter;
  FSymbolLabel.SetBounds(10, 34, 90, 24);
  FSymbolLabel.Caption := 'New symbol';

  FSymbolBox := TThemedTextBox.Create(Self);
  FSymbolBox.Parent := FFields;
  FSymbolBox.StyleMode := stCompact;
  FSymbolBox.SetBounds(100, 34, 650, 24);
  FSymbolBox.Anchors := [akLeft, akTop, akRight];
  FSymbolBox.PlaceholderText := 'export name, or #ordinal (e.g. #7)';
  FSymbolBox.Text := ASymbol;
  FSymbolBox.OnChange := InputChanged;
  FSymbolBox.OnEnterPressed := SymbolEnter;

  FBottom := TThemedPanel.Create(Self);
  FBottom.Parent := Self;
  FBottom.Align := alBottom;
  FBottom.Height := 62;

  FMessage := TThemedLabel.Create(Self);
  FMessage.Parent := FBottom;
  FMessage.AutoSize := False;
  FMessage.SetBounds(10, 4, 740, 20);
  FMessage.Anchors := [akLeft, akTop, akRight];
  FMessage.Caption := '';

  FAbiButton := TThemedButton.Create(Self);
  FAbiButton.Parent := FBottom;
  FAbiButton.StyleMode := stCompact;
  FAbiButton.Caption := 'Check ABI';
  FAbiButton.SetBounds(10, 30, 96, 24);
  FAbiButton.OnClick := AbiClick;

  FPreviewButton := TThemedButton.Create(Self);
  FPreviewButton.Parent := FBottom;
  FPreviewButton.StyleMode := stCompact;
  FPreviewButton.Caption := 'Preview';
  FPreviewButton.SetBounds(488, 30, 84, 24);
  FPreviewButton.Anchors := [akTop, akRight];
  FPreviewButton.OnClick := PreviewClick;

  FStageButton := TThemedButton.Create(Self);
  FStageButton.Parent := FBottom;
  FStageButton.StyleMode := stCompact;
  FStageButton.Caption := 'Stage';
  FStageButton.SetBounds(580, 30, 84, 24);
  FStageButton.Anchors := [akTop, akRight];
  FStageButton.OnClick := StageClick;

  FCancel := TThemedButton.Create(Self);
  FCancel.Parent := FBottom;
  FCancel.StyleMode := stCompact;
  FCancel.Caption := 'Cancel';
  FCancel.SetBounds(670, 30, 84, 24);
  FCancel.Anchors := [akTop, akRight];
  FCancel.OnClick := CancelClick;

  FDetail := TThemedTextBox.Create(Self);
  FDetail.Parent := Self;
  FDetail.AlignWithMargins := True;
  FDetail.Margins.SetBounds(10, 4, 10, 0);
  FDetail.StyleMode := stCompact;
  FDetail.Multiline := True;
  FDetail.ReadOnly := True;
  FDetail.ScrollBars := System.UITypes.TScrollStyle.ssVertical;
  FDetail.Text := 'Preview shows the step before it is staged: hashes before and after, size and the number of changed bytes.';

  if ARedirect then
  begin
    FBottom.Top := ClientHeight;
    FDetail.Align := alBottom;
    FDetail.Height := 130;
    FDetail.Top := FBottom.Top - FDetail.Height - 1;

    FSitesLabel := TThemedLabel.Create(Self);
    FSitesLabel.Parent := Self;
    FSitesLabel.Align := alTop;
    FSitesLabel.AlignWithMargins := True;
    FSitesLabel.Margins.SetBounds(10, 6, 10, 2);
    FSitesLabel.AutoSize := False;
    FSitesLabel.Height := 18;
    FSitesLabel.Top := FFields.Top + FFields.Height + 1;
    if FSitesError <> '' then
      FSitesLabel.Caption := 'No call sites: ' + FSitesError
    else
      FSitesLabel.Caption := Format('Calls of this symbol (%d found by their bytes). Select the ones you checked (Ctrl/Shift+click, Ctrl+A); ' +
        'a match can lie inside another instruction.', [Length(FSites)]);

    FList := TThemedVirtualList.Create(Self);
    FList.Parent := Self;
    FList.Align := alClient;
    FList.AlignWithMargins := True;
    FList.Margins.SetBounds(10, 2, 10, 0);
    FList.StyleMode := stCompact;
    FList.MultiSelect := True;
    FList.EmptyText := 'No FF15/FF25 call or jump to this IAT slot was found';
    LCaptions := ['RVA', 'File offset', 'Instruction', 'Bytes', 'x86 relocation'];
    LWidths := [100, 100, 110, 200, 110];
    for I := 0 to High(LCaptions) do
    begin
      LColumn := FList.Columns.Add;
      LColumn.HeaderText := LCaptions[I];
      LColumn.Width := LWidths[I];
      LColumn.Tag := I;
      LColumn.Sortable := False;
    end;
    FList.OnGetCellText := CellText;
    FList.OnSelectionChanged := InputChanged;
    FList.ItemCount := Length(FSites);
    TListCopyHelper.Create(Self, [FList]);
  end
  else
    FDetail.Align := alClient;
  InputChanged(nil);
  ThemeManager.ApplyCurrent(Self);
  TidyTabOrder(Self);
end;

procedure TfrmRestoreSymbol.DialogShow(Sender: TObject);
begin
  if FRedirect and (Trim(FLibraryBox.Text) = '') then ActiveControl := FLibraryBox
  else ActiveControl := FSymbolBox;
end;

function TfrmRestoreSymbol.SelectedSites: TArray<Cardinal>;
var
  LIndex: Integer;
begin
  Result := nil;
  if FList = nil then Exit;
  for LIndex in FList.SelectedIndices do
    if (LIndex >= 0) and (LIndex <= High(FSites)) then Result := Result + [FSites[LIndex].Rva];
end;

function TfrmRestoreSymbol.InputKey: string;
var
  LSite: Cardinal;
begin
  Result := Trim(FLibraryBox.Text) + '|' + Trim(FSymbolBox.Text);
  for LSite in SelectedSites do Result := Result + '|' + IntToHex(LSite, 8);
end;

function TfrmRestoreSymbol.MakeStep: TRestoreStep;
begin
  if FRedirect then
    Result := FSession.MakeRedirectStep(FDescriptor, FThunk, Trim(FLibraryBox.Text), Trim(FSymbolBox.Text), SelectedSites)
  else
    Result := FSession.MakeSymbolStep(FDescriptor, FThunk, Trim(FSymbolBox.Text));
end;

procedure TfrmRestoreSymbol.InputChanged(Sender: TObject);
var
  LReady: Boolean;
begin
  LReady := Trim(FSymbolBox.Text) <> '';
  if FRedirect then LReady := LReady and (Trim(FLibraryBox.Text) <> '') and (FList.SelectedCount > 0);
  FPreviewButton.Enabled := LReady;
  FAbiButton.Enabled := (Trim(FSymbolBox.Text) <> '') and (Trim(FLibraryBox.Text) <> '');
  FStageButton.Enabled := (FPreviewKey <> '') and (FPreviewKey = InputKey);
  if (Sender <> nil) and (FPreviewKey <> '') and (FPreviewKey <> InputKey) then
    FMessage.Caption := 'The inputs changed: preview again before staging.';
end;

procedure TfrmRestoreSymbol.CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LSite: TRestoreCallSite;
  LByte: Byte;
begin
  AText := '';
  if (ARowIndex < 0) or (ARowIndex > High(FSites)) then Exit;
  LSite := FSites[ARowIndex];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LSite.Rva, 8);
    1: AText := '0x' + IntToHex(LSite.Offset, 8);
    2: AText := LSite.Instruction;
    3: for LByte in LSite.Bytes do AText := AText + IntToHex(LByte, 2) + ' ';
    4: if LSite.RelocationPresent then AText := 'present';
  end;
  AText := TrimRight(AText);
end;

procedure TfrmRestoreSymbol.AbiClick(Sender: TObject);
var
  LJson: TJSONObject;
begin
  Screen.Cursor := crHourGlass;
  try
    try
      LJson := FSession.AbiPreflight(FDescriptor, FThunk, Trim(FLibraryBox.Text), Trim(FSymbolBox.Text));
      try
        FDetail.Text := 'ABI preflight (export, decoration and forwarder only; not a proof of a matching ABI):' + sLineBreak +
          RestoreJsonLines(LJson, '  ');
      finally
        LJson.Free;
      end;
      FMessage.Caption := '';
    except
      on E: Exception do FMessage.Caption := 'ABI check not possible: ' + E.Message;
    end;
  finally
    Screen.Cursor := crDefault;
  end;
end;

procedure TfrmRestoreSymbol.PreviewClick(Sender: TObject);
var
  LStep: TRestoreStep;
  LJson: TJSONObject;
  LText: string;
begin
  if not FPreviewButton.Enabled then
  begin
    if FRedirect then FMessage.Caption := 'Type the library and the symbol and select at least one checked call.'
    else FMessage.Caption := 'Type the new symbol name or #ordinal.';
    Exit;
  end;
  Screen.Cursor := crHourGlass;
  try
    try
      LStep := MakeStep;
      LJson := FSession.PreviewStep(LStep);
      try
        LText := RestoreJsonLines(LJson, '');
      finally
        LJson.Free;
      end;
    except
      on E: Exception do
      begin
        FPreviewKey := '';
        FMessage.Caption := 'Not possible: ' + E.Message;
        InputChanged(nil);
        Exit;
      end;
    end;
  finally
    Screen.Cursor := crDefault;
  end;
  FPreviewed := LStep;
  FPreviewKey := InputKey;
  FDetail.Text := 'Preview (nothing is changed yet):' + sLineBreak + LText;
  FMessage.Caption := 'Check the preview. Stage adds exactly this step to the plan.';
  InputChanged(nil);
  if FStageButton.CanFocus then FStageButton.SetFocus;
end;

procedure TfrmRestoreSymbol.StageClick(Sender: TObject);
var
  LError: string;
begin
  if (FPreviewKey = '') or (FPreviewKey <> InputKey) then
  begin
    FMessage.Caption := 'Preview first: Stage takes only the step that the preview showed.';
    Exit;
  end;
  Screen.Cursor := crHourGlass;
  try
    LError := FStage(FPreviewed);
  finally
    Screen.Cursor := crDefault;
  end;
  if LError = '' then ModalResult := mrOk
  else
  begin
    FPreviewKey := '';
    InputChanged(nil);
    FMessage.Caption := 'Not staged: ' + LError;
  end;
end;

procedure TfrmRestoreSymbol.CancelClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

procedure TfrmRestoreSymbol.SymbolEnter(Sender: TObject);
begin
  if FStageButton.Enabled then StageClick(nil) else PreviewClick(nil);
end;

{ TfrmRestoreResource }

constructor TfrmRestoreResource.CreateDialog(AOwner: TComponent; ASession: TRestoreSession; const ACaption, AInfo, AText: string;
  AEditable: Boolean; const AMake: TRestoreTextStep; const AStage: TRestoreStepStage);
begin
  inherited CreateNew(AOwner);
  FSession := ASession;
  FMake := AMake;
  FStage := AStage;
  Caption := ACaption;
  BorderStyle := bsSizeable;
  BorderIcons := [biSystemMenu];
  Position := poOwnerFormCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  ClientWidth := 780;
  ClientHeight := 600;
  Constraints.MinWidth := 560;
  Constraints.MinHeight := 380;
  KeyPreview := True;
  OnKeyDown := DialogKeyDown;
  OnShow := DialogShow;
  if (Screen.ActiveForm <> nil) and Screen.ActiveForm.Visible then
  begin
    PopupMode := pmExplicit;
    PopupParent := Screen.ActiveForm;
  end;

  FInfo := TThemedLabel.Create(Self);
  FInfo.Parent := Self;
  FInfo.Align := alTop;
  FInfo.AlignWithMargins := True;
  FInfo.Margins.SetBounds(10, 8, 10, 4);
  FInfo.AutoSize := False;
  FInfo.WordWrap := True;
  FInfo.Height := 52;
  FInfo.Caption := AInfo;

  FBottom := TThemedPanel.Create(Self);
  FBottom.Parent := Self;
  FBottom.Align := alBottom;
  FBottom.Height := 62;

  FMessage := TThemedLabel.Create(Self);
  FMessage.Parent := FBottom;
  FMessage.AutoSize := False;
  FMessage.SetBounds(10, 4, 760, 20);
  FMessage.Anchors := [akLeft, akTop, akRight];

  FPreviewButton := TThemedButton.Create(Self);
  FPreviewButton.Parent := FBottom;
  FPreviewButton.StyleMode := stCompact;
  FPreviewButton.Caption := 'Preview';
  FPreviewButton.SetBounds(508, 30, 84, 24);
  FPreviewButton.Anchors := [akTop, akRight];
  FPreviewButton.OnClick := PreviewClick;

  FStageButton := TThemedButton.Create(Self);
  FStageButton.Parent := FBottom;
  FStageButton.StyleMode := stCompact;
  FStageButton.Caption := 'Stage';
  FStageButton.SetBounds(600, 30, 84, 24);
  FStageButton.Anchors := [akTop, akRight];
  FStageButton.OnClick := StageClick;

  FCancel := TThemedButton.Create(Self);
  FCancel.Parent := FBottom;
  FCancel.StyleMode := stCompact;
  FCancel.Caption := 'Cancel';
  FCancel.SetBounds(690, 30, 84, 24);
  FCancel.Anchors := [akTop, akRight];
  FCancel.OnClick := CancelClick;

  FBottom.Top := ClientHeight;
  FDetail := TThemedTextBox.Create(Self);
  FDetail.Parent := Self;
  FDetail.Align := alBottom;
  FDetail.Height := 150;
  FDetail.Top := FBottom.Top - FDetail.Height - 1;
  FDetail.AlignWithMargins := True;
  FDetail.Margins.SetBounds(10, 4, 10, 0);
  FDetail.StyleMode := stCompact;
  FDetail.Multiline := True;
  FDetail.ReadOnly := True;
  FDetail.ScrollBars := System.UITypes.TScrollStyle.ssVertical;
  FDetail.Text := 'Preview shows the step before it is staged: hashes before and after, size and the number of changed bytes.';

  FEditor := TThemedTextBox.Create(Self);
  FEditor.Parent := Self;
  FEditor.Align := alClient;
  FEditor.AlignWithMargins := True;
  FEditor.Margins.SetBounds(10, 2, 10, 0);
  FEditor.StyleMode := stCompact;
  FEditor.Multiline := True;
  FEditor.ScrollBars := System.UITypes.TScrollStyle.ssBoth;
  FEditor.Text := AText;
  FEditor.ReadOnly := not AEditable;
  FEditor.OnChange := EditorChanged;
  EditorChanged(nil);
  ThemeManager.ApplyCurrent(Self);
  TidyTabOrder(Self);
end;

procedure TfrmRestoreResource.DialogShow(Sender: TObject);
begin
  if not FEditor.ReadOnly then ActiveControl := FEditor else ActiveControl := FPreviewButton;
end;

procedure TfrmRestoreResource.EditorChanged(Sender: TObject);
begin
  FStageButton.Enabled := FHavePreview and (FPreviewKey = FEditor.Text);
  if (Sender <> nil) and FHavePreview and (FPreviewKey <> FEditor.Text) then
    FMessage.Caption := 'The text changed: preview again before staging.';
end;

procedure TfrmRestoreResource.PreviewClick(Sender: TObject);
var
  LStep: TRestoreStep;
  LJson: TJSONObject;
  LText: string;
begin
  Screen.Cursor := crHourGlass;
  try
    try
      LStep := FMake(FEditor.Text);
      LJson := FSession.PreviewStep(LStep);
      try
        LText := RestoreJsonLines(LJson, '');
      finally
        LJson.Free;
      end;
    except
      on E: Exception do
      begin
        FHavePreview := False;
        FMessage.Caption := 'Not possible: ' + E.Message;
        EditorChanged(nil);
        Exit;
      end;
    end;
  finally
    Screen.Cursor := crDefault;
  end;
  FPreviewed := LStep;
  FPreviewKey := FEditor.Text;
  FHavePreview := True;
  FDetail.Text := 'Preview (nothing is changed yet):' + sLineBreak + LText;
  FMessage.Caption := 'Check the preview. Stage adds exactly this step to the plan.';
  EditorChanged(nil);
  if FStageButton.CanFocus then FStageButton.SetFocus;
end;

procedure TfrmRestoreResource.StageClick(Sender: TObject);
var
  LError: string;
begin
  if not FHavePreview or (FPreviewKey <> FEditor.Text) then
  begin
    FMessage.Caption := 'Preview first: Stage takes only the step that the preview showed.';
    Exit;
  end;
  Screen.Cursor := crHourGlass;
  try
    LError := FStage(FPreviewed);
  finally
    Screen.Cursor := crDefault;
  end;
  if LError = '' then ModalResult := mrOk
  else
  begin
    FHavePreview := False;
    EditorChanged(nil);
    FMessage.Caption := 'Not staged: ' + LError;
  end;
end;

procedure TfrmRestoreResource.CancelClick(Sender: TObject);
begin
  ModalResult := mrCancel;
end;

procedure TfrmRestoreResource.DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    ModalResult := mrCancel;
  end
  else if (Key = VK_RETURN) and (Shift = [ssCtrl]) then
  begin
    Key := 0;
    if FStageButton.Enabled then StageClick(nil) else PreviewClick(nil);
  end;
end;

procedure TfrmRestoreSymbol.DialogKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_ESCAPE) and (Shift = []) then
  begin
    Key := 0;
    ModalResult := mrCancel;
  end
  else if (Key = Ord('A')) and (Shift = [ssCtrl]) and (FList <> nil) and (ActiveControl = FList) then
  begin
    Key := 0;
    FList.SelectAll;
    InputChanged(FList);
  end;
end;

{ TfrmRestore }

function ShowRestoreWindow(const APath: string; const AOpenPe: TRestoreOpenPe): TfrmRestore;
begin
  if Application.Terminated then Exit(nil);
  Result := TfrmRestore.Create(Application);
  Result.OpenPe := AOpenPe;
  Result.Show;
  if APath <> '' then Result.OpenFile(APath);
end;

constructor TfrmRestore.Create(AOwner: TComponent);
begin
  inherited CreateNew(AOwner);
  Name := 'frmRestore';
  Caption := 'NativeLens Restore';
  Position := poScreenCenter;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  ClientWidth := 1180;
  ClientHeight := 780;
  Constraints.MinWidth := 820;
  Constraints.MinHeight := 520;
  FSession := TRestoreSession.Create;
  FActionIds := TDictionary<TObject, string>.Create;
  FOpenDialog := TLensOpenDialog.Create(Self);
  FOpenDialog.Options := [ofFileMustExist, ofPathMustExist, ofHideReadOnly, ofEnableSizing];
  FSaveDialog := TLensSaveDialog.Create(Self);
  FSaveDialog.Options := [ofPathMustExist, ofHideReadOnly, ofEnableSizing];
  FFolderDialog := TLensFolderDialog.Create(Self);
  FFolderDialog.Title := 'Extra folder with candidate DLLs';
  SetupCommands;
  MakeControls;
  OnShortCut := Shortcuts;
  OnShow := FormShown;
  OnCloseQuery := FormCloseQuery;
  OnClose := FormClosed;
  FLastOK := True;
  Say('Open a program (Ctrl+O, or drop it on the window). Changes are staged in memory; the original is never written.', True);
  RefreshView;
end;

destructor TfrmRestore.Destroy;
begin
  FBusy := True;
  FUpdating := True;
  if FTimer <> nil then FTimer.Enabled := False;
  if FAutomationWindow <> 0 then DeallocateHWnd(FAutomationWindow);
  inherited;
  FActionIds.Free;
  FSession.Free;
end;

procedure TfrmRestore.CreateWnd;
begin
  inherited;
  DragAcceptFiles(Handle, True);
end;

procedure TfrmRestore.WMDropFiles(var AMessage: TWMDropFiles);
var
  LBuffer: array[0..MAX_PATH] of Char;
  LPath: string;
begin
  LPath := '';
  if DragQueryFile(AMessage.Drop, $FFFFFFFF, nil, 0) > 0 then
  begin
    DragQueryFile(AMessage.Drop, 0, LBuffer, Length(LBuffer));
    LPath := LBuffer;
  end;
  DragFinish(AMessage.Drop);
  AMessage.Result := 0;
  if FileExists(LPath) then OpenFile(LPath)
  else if DirectoryExists(LPath) then ApplyFolder(LPath);
end;

procedure TfrmRestore.AddCommand(const AGroup, AId, ACaption, AHint: string; AShortCut: TShortCut; const AProbe: TLensProbe);
begin
  FActionIds.Add(FCommands.Add(AGroup, AId, ACaption, AHint, AShortCut, CommandClick, AProbe), AId);
end;

procedure TfrmRestore.SetupCommands;
begin
  FCommands := TLensCommands.Create(Self);
  FCommands.OnState := DescribeJson;
  FCommands.OnDescribe := DescribeText;
  FCommands.OnNotPossible :=
    procedure(AId, ACaption: string)
    begin
      CommandNotPossible(AId, ACaption);
    end;
  AddCommand('File', 'restore.open', 'Open program...', 'Choose the program or library whose dependencies are repaired (it is read as data, never run)',
    ShortCut(Ord('O'), [ssCtrl]), function: Boolean begin Result := Ready; end);
  AddCommand('File', 'restore.folder', 'Extra DLL folder...', 'A folder that is searched for libraries besides the program folder and Windows (nothing is loaded or copied)',
    0, function: Boolean begin Result := Ready; end);
  AddCommand('File', 'restore.save_image', 'Save repaired file as...', 'Check the staged image and write it to a new file (the original is never overwritten)',
    ShortCut(Ord('S'), [ssCtrl]), function: Boolean begin Result := HasChanges and not FSession.HasShim; end);
  AddCommand('File', 'restore.save_plan', 'Save plan as...', 'Write the staged steps as JSON, bound to the SHA-256 of the original',
    ShortCut(Ord('S'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('File', 'restore.load_plan', 'Load plan...', 'Replay a saved plan against the open original (its SHA-256 must match)',
    ShortCut(Ord('L'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('File', 'restore.report', 'Export report...', 'Analyze and write the findings as a JSON report to a new file',
    ShortCut(Ord('E'), [ssCtrl]), function: Boolean begin Result := HasImage; end);
  AddCommand('File', 'restore.open_output', 'Open the saved file in the PE window', 'Show the last saved repaired file in the PE window',
    0, function: Boolean begin Result := Ready and Assigned(FOpenPe) and (FLastOutput <> '') and FileExists(FLastOutput); end);
  AddCommand('File', 'restore.show_output', 'Show the saved file in Explorer', 'Open the folder of the last saved file with the file selected',
    0, function: Boolean begin Result := Ready and (FLastOutput <> '') and FileExists(FLastOutput); end);
  AddCommand('File', 'restore.open_source_pe', 'Show the original in the PE window', 'Open the original program in the PE window',
    0, function: Boolean begin Result := HasImage and Assigned(FOpenPe); end);
  AddCommand('File', 'restore.close', 'Close window', 'Close this window (asks when staged changes are not saved)',
    ShortCut(Ord('W'), [ssCtrl]), function: Boolean begin Result := Ready; end);
  AddCommand('Edit', 'restore.undo', 'Undo', 'Remove the last staged step',
    ShortCut(Ord('Z'), [ssCtrl]), function: Boolean begin Result := HasChanges; end);
  AddCommand('Edit', 'restore.redo', 'Redo', 'Stage the step that was undone again',
    ShortCut(Ord('Y'), [ssCtrl]), function: Boolean begin Result := HasImage and (Length(FRedo) > 0); end);
  AddCommand('Edit', 'restore.reset', 'Discard all staged changes', 'Go back to the bytes of the original (asks first)',
    0, function: Boolean begin Result := HasChanges; end);
  AddCommand('Repair', 'restore.replace', 'Replace library...', 'Let the selected import name another library; the list shows which libraries export every symbol',
    ShortCut(Ord('R'), [ssCtrl]), function: Boolean begin Result := HasSelection; end);
  AddCommand('Repair', 'restore.symbol', 'Change symbol...', 'Let the selected symbol ask its library for another name or #ordinal (preview, then stage)',
    ShortCut(VK_F2, []), function: Boolean begin Result := HasSymbol; end);
  AddCommand('Repair', 'restore.redirect', 'Redirect calls...', 'Let checked calls of the selected symbol use a symbol of another library (preview, then stage)',
    ShortCut(Ord('R'), [ssCtrl, ssShift]), function: Boolean begin Result := HasSymbol; end);
  AddCommand('Repair', 'restore.abi', 'Check ABI of a replacement...', 'Compare the selected symbol with an export of another library: export, decoration and forwarder only, not a proof',
    ShortCut(Ord('B'), [ssCtrl]), function: Boolean begin Result := HasSymbol; end);
  AddCommand('Repair', 'restore.manifest', 'Manifest...', 'Edit the manifest of the program, or add one from a compatibility template (preview, then stage)',
    ShortCut(Ord('M'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.resource_edit', 'Edit resource...', 'Edit the selected resource as text: manifest, string table, or one text of a dialog (preview, then stage)',
    ShortCut(VK_F4, []), function: Boolean begin Result := HasResource; end);
  AddCommand('Repair', 'restore.resource_file', 'Replace resource from file...', 'Replace the bytes of the selected resource with the content of a file (preview, then stage)',
    ShortCut(Ord('F'), [ssCtrl, ssShift]), function: Boolean begin Result := HasResource; end);
  AddCommand('Repair', 'restore.path', 'Change path...', 'Change the text of the selected Environment entry in place (not longer than the old text; preview, then stage)',
    ShortCut(Ord('P'), [ssCtrl, ssShift]), function: Boolean begin Result := HasPathHint; end);
  AddCommand('Repair', 'restore.probe', 'Check in the registry...', 'Look the selected registry key or CLSID up (read only: nothing is written, nothing is started)',
    ShortCut(Ord('T'), [ssCtrl, ssShift]), function: Boolean begin Result := HasProbeHint; end);
  AddCommand('Evidence', 'restore.runtime_csv', 'Import ProcMon CSV...', 'Read the load errors of one process from a recorded ProcMon CSV (offline; nothing is started or attached)',
    ShortCut(Ord('O'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Evidence', 'restore.runtime_modules', 'Snapshot modules of a running process...', 'List the modules of a process you name, if it runs this program (read only; no debugger, no injection)',
    ShortCut(Ord('J'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.compatibility_shim', 'Compatibility Shim...', 'Analyze supported API groups, edit rules, preview, stage and export a complete shim package',
    ShortCut(Ord('U'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.shim', 'Forwarder DLL sources...', 'Write the sources of a DLL that forwards every symbol of the selected library to another library (nothing is built or installed)',
    ShortCut(Ord('D'), [ssCtrl, ssShift]), function: Boolean begin Result := HasSelection; end);
  AddCommand('Repair', 'restore.validate', 'Validate the staged image', 'Check the image as it would be saved: structure, signature, what is not proven (static; nothing is run)',
    ShortCut(Ord('V'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.headers', 'Repair headers', 'Stage the fixable header problems that the Dependency Doctor lists as proposals',
    ShortCut(Ord('H'), [ssCtrl, ssShift]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.checksum', 'Fix checksum', 'Stage the recalculated PE checksum',
    ShortCut(Ord('K'), [ssCtrl]), function: Boolean begin Result := HasImage; end);
  AddCommand('Repair', 'restore.analyze', 'Analyze again', 'Search the libraries again (after files changed in the folders)',
    ShortCut(VK_F5, []), function: Boolean begin Result := HasImage; end);
  AddCommand('View', 'restore.view_workbench', 'PE Workbench', 'Inspect and edit headers, sections, directories and bytes in the working copy',
    ShortCut(Ord('7'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_doctor', 'Dependency Doctor', 'Show the findings: where every library is found and what is missing',
    ShortCut(Ord('1'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_plan', 'Staged plan', 'Show the staged steps',
    ShortCut(Ord('2'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_resources', 'Resources', 'Show the resources: manifest, string tables, dialogs and the rest',
    ShortCut(Ord('3'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_environment', 'Environment', 'Show the paths, registry keys, CLSIDs and system APIs the program names',
    ShortCut(Ord('4'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_runtime', 'Runtime evidence', 'Show the imported ProcMon errors or the module snapshot',
    ShortCut(Ord('5'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.view_suggestions', 'Suggestions', 'Show what the core proposes next; Enter does the step (every change still has a preview)',
    ShortCut(Ord('6'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.focus_imports', 'Go to the imports', 'Put the keyboard into the list of imported libraries',
    ShortCut(Ord('I'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('View', 'restore.focus_path', 'Go to the path', 'Put the keyboard into the path box (Enter opens the file)',
    ShortCut(Ord('L'), [ssCtrl]), function: Boolean begin Result := True; end);
  AddCommand('Help', 'restore.shortcuts', 'Keyboard shortcuts', 'The shortcuts of all commands',
    ShortCut(VK_F1, []), function: Boolean begin Result := True; end);
  AddCommand('Help', 'restore.about', 'About NativeLens...', 'Version, author, license and the thanks to the work of others',
    0, function: Boolean begin Result := True; end);
  FCommands.LoadIcons(DefaultIconFolder);
end;

function TfrmRestore.AddTop(AControl: TControl): TControl;
begin
  if FLastTop <> nil then
    AControl.Top := FLastTop.Top + FLastTop.Height + 1
  else
    AControl.Top := 0;
  FLastTop := AControl;
  Result := AControl;
end;

function TfrmRestore.MakeHeading(AParent: TWinControl; const AName, AText: string): TThemedLabel;
begin
  Result := TThemedLabel.Create(Self);
  Result.Parent := AParent;
  Result.Name := AName;
  Result.AutoSize := False;
  Result.Align := alTop;
  Result.AlignWithMargins := True;
  Result.Margins.SetBounds(4, 4, 4, 2);
  Result.Height := 18;
  Result.Caption := AText;
end;

function TfrmRestore.MakeList(AParent: TWinControl; const AName, AEmpty: string; const AColumns: array of string; const AWidths: array of Integer): TThemedVirtualList;
var
  I: Integer;
  LColumn: TThemedVirtualListColumn;
begin
  Result := TThemedVirtualList.Create(Self);
  Result.Parent := AParent;
  Result.Name := AName;
  Result.TabStop := True;
  Result.StyleMode := stCompact;
  Result.MultiSelect := False;
  Result.EmptyText := AEmpty;
  Result.OnGetCellText := CellText;
  Result.OnSelectionChanged := SelectionChanged;
  for I := 0 to High(AColumns) do
  begin
    LColumn := Result.Columns.Add;
    LColumn.HeaderText := AColumns[I];
    LColumn.Width := AWidths[I];
    LColumn.Tag := I;
    LColumn.Sortable := False;
  end;
end;

function TfrmRestore.MakeMenu(const AList: TThemedVirtualList): TThemedPopupMenu;
begin
  Result := TThemedPopupMenu.Create(Self);
  Result.Images := FCommands.Images;
  AList.PopupMenu := Result;
end;

procedure TfrmRestore.AddMenuItem(AMenu: TThemedPopupMenu; const ACaption: string; const AClick: TNotifyEvent);
var
  LItem: TMenuItem;
begin
  LItem := TMenuItem.Create(AMenu);
  LItem.Caption := ACaption;
  LItem.OnClick := AClick;
  AMenu.Items.Add(LItem);
end;

procedure TfrmRestore.MakeControls;
var
  C: TLensCommands;
  LMenu: TThemedPopupMenu;
  LLists: TArray<TThemedVirtualList>;
begin
  C := FCommands;
  FMenuBar := TThemedMenuBar.Create(Self);
  FMenuBar.Parent := Self;
  FMenuBar.Align := alTop;
  FMenuBar.AutoSize := False;
  FMenuBar.StyleMode := stCompact;
  FMenuBar.Height := 22;
  FMenuBar.ItemHeight := 20;
  FMenuBar.Images := C.Images;
  C.AddMenu(FMenuBar, 'File', ['restore.open', 'restore.folder', '-', 'restore.save_image', 'restore.save_plan', 'restore.load_plan', 'restore.report', '-',
    'restore.open_output', 'restore.show_output', 'restore.open_source_pe', '-', 'restore.close']);
  C.AddMenu(FMenuBar, 'Edit', ['restore.undo', 'restore.redo', '-', 'restore.reset']);
  C.AddMenu(FMenuBar, 'Repair', ['restore.replace', 'restore.symbol', 'restore.redirect', 'restore.abi', '-', 'restore.manifest', 'restore.resource_edit', 'restore.resource_file', '-', 'restore.path', 'restore.probe', '-', 'restore.compatibility_shim', 'restore.shim', 'restore.validate', '-', 'restore.headers', 'restore.checksum', '-', 'restore.analyze']);
  C.AddMenu(FMenuBar, 'Evidence', ['restore.runtime_csv', 'restore.runtime_modules']);
  C.AddMenu(FMenuBar, 'View', ['restore.view_workbench', 'restore.view_doctor', 'restore.view_plan', 'restore.view_resources', 'restore.view_environment', 'restore.view_runtime', 'restore.view_suggestions', '-', 'restore.focus_imports', 'restore.focus_path']);
  C.AddMenu(FMenuBar, 'Help', ['app.palette', 'app.next_pane', 'restore.shortcuts', 'app.snapshot', '-', 'restore.about']);
  AddMenuMnemonics(FMenuBar);
  AddTop(FMenuBar);

  FToolBar := TThemedToolBar.Create(Self);
  FToolBar.Parent := Self;
  FToolBar.Align := alTop;
  FToolBar.ShowGrip := False;
  FToolBar.ShowBorder := False;
  C.AddToolButtons(FToolBar, ['restore.open', 'restore.save_image', 'restore.view_workbench', '-', 'restore.undo', 'restore.redo', '-', 'restore.replace', 'restore.headers',
    'restore.checksum', 'restore.analyze', '-', 'restore.save_plan', 'restore.load_plan', 'restore.report', '-']);
  FPathBox := TThemedTextBox.Create(Self);
  FPathBox.Parent := FToolBar;
  FPathBox.Name := 'SourcePath';
  FPathBox.Text := '';
  FPathBox.StyleMode := stCompact;
  FPathBox.Width := 420;
  FPathBox.PlaceholderText := 'Path of the program (Enter opens it)';
  FPathBox.OnEnterPressed := PathEnter;
  AddTop(FToolBar);

  FFolderPanel := TThemedPanel.Create(Self);
  FFolderPanel.Parent := Self;
  FFolderPanel.Name := 'FolderPanel';
  FFolderPanel.Align := alTop;
  FFolderPanel.Height := 30;
  FFolderLabel := TThemedLabel.Create(Self);
  FFolderLabel.Parent := FFolderPanel;
  FFolderLabel.Name := 'SearchFolderLabel';
  FFolderLabel.AutoSize := False;
  FFolderLabel.Layout := tlCenter;
  FFolderLabel.Align := alLeft;
  FFolderLabel.AlignWithMargins := True;
  FFolderLabel.Margins.SetBounds(8, 3, 4, 3);
  FFolderLabel.Width := 104;
  FFolderLabel.Caption := 'Extra DLL folder';
  FFolderButton := TThemedButton.Create(Self);
  FFolderButton.Parent := FFolderPanel;
  FFolderButton.Name := 'SearchFolderButton';
  FFolderButton.StyleMode := stCompact;
  FFolderButton.Align := alRight;
  FFolderButton.AlignWithMargins := True;
  FFolderButton.Margins.SetBounds(4, 3, 8, 3);
  FFolderButton.Width := 84;
  FFolderButton.Caption := 'Browse...';
  FFolderButton.OnClick := FolderBrowseClick;
  FFolderBox := TThemedTextBox.Create(Self);
  FFolderBox.Parent := FFolderPanel;
  FFolderBox.Name := 'SearchFolder';
  FFolderBox.Text := '';
  FFolderBox.StyleMode := stCompact;
  FFolderBox.Align := alClient;
  FFolderBox.AlignWithMargins := True;
  FFolderBox.Margins.SetBounds(0, 3, 0, 3);
  FFolderBox.PlaceholderText := 'Optional: another folder with candidate DLLs (only searched; Enter applies it, an empty box removes it)';
  FFolderBox.OnEnterPressed := FolderEnter;
  AddTop(FFolderPanel);

  FSummary := TThemedLabel.Create(Self);
  FSummary.Parent := Self;
  FSummary.Name := 'SummaryLabel';
  FSummary.AutoSize := False;
  FSummary.Align := alTop;
  FSummary.AlignWithMargins := True;
  FSummary.Margins.SetBounds(8, 2, 8, 2);
  FSummary.Layout := tlCenter;
  FSummary.Height := 20;
  AddTop(FSummary);

  FNoteBar := TThemedIdeNotificationBar.Create(Self);
  FNoteBar.Parent := Self;
  FNoteBar.Name := 'NoteBar';
  FNoteBar.CompactMode := True;
  FNoteBar.MaxStackItems := 3;
  FNoteBar.ShowCountdown := True;
  FNoteBar.Visible := False;
  FNoteBar.OnDismissed := NoteGone;
  FNoteBar.OnExpired := NoteGone;

  FStatusLine := TThemedLabel.Create(Self);
  FStatusLine.Parent := Self;
  FStatusLine.Name := 'StatusText';
  FStatusLine.AutoSize := False;
  FStatusLine.Align := alBottom;
  FStatusLine.AlignWithMargins := True;
  FStatusLine.Margins.SetBounds(8, 2, 8, 3);
  FStatusLine.Layout := tlCenter;
  FStatusLine.Height := 20;
  FStatusLine.Top := ClientHeight - FStatusLine.Height;

  FDetail := TThemedTextBox.Create(Self);
  FDetail.Parent := Self;
  FDetail.Name := 'DetailText';
  FDetail.Text := '';
  FDetail.Align := alBottom;
  FDetail.Height := 110;
  FDetail.StyleMode := stCompact;
  FDetail.Multiline := True;
  FDetail.ReadOnly := True;
  FDetail.TabStop := True;
  FDetail.ScrollBars := System.UITypes.TScrollStyle.ssVertical;
  FDetail.Font.Name := 'Consolas';
  FDetail.Font.Size := 9;
  FDetail.Top := FStatusLine.Top - FDetail.Height - 1;
  FDetailSplitter := TThemedSplitter.Create(Self);
  FDetailSplitter.Parent := Self;
  FDetailSplitter.Name := 'DetailSplitter';
  FDetailSplitter.Align := alBottom;
  FDetailSplitter.Height := 5;
  FDetailSplitter.ResizeControl := FDetail;
  FDetailSplitter.MinSize := 40;
  FDetailSplitter.MinRemainingSize := 160;
  FDetailSplitter.Top := FDetail.Top - FDetailSplitter.Height - 1;

  FLeftPanel := TThemedPanel.Create(Self);
  FLeftPanel.Parent := Self;
  FLeftPanel.Name := 'ImportsPanel';
  FLeftPanel.Align := alLeft;
  FLeftPanel.Width := 420;
  FImportsHeading := MakeHeading(FLeftPanel, 'ImportsHeading', 'Imported libraries (Enter or double click: replace)');
  FImportsHeading.Top := 0;
  FImports := MakeList(FLeftPanel, 'ImportsList', 'Open a program (Ctrl+O) or drop it here',
    ['#', 'Library', 'Symbols', 'Found', 'Replaces'], [34, 160, 58, 110, 120]);
  FImports.Align := alTop;
  FImports.Height := 300;
  FImports.Top := 30;
  FImports.OnItemActivate := ImportActivate;
  FImportsSplitter := TThemedSplitter.Create(Self);
  FImportsSplitter.Parent := FLeftPanel;
  FImportsSplitter.Name := 'ImportsSplitter';
  FImportsSplitter.Align := alTop;
  FImportsSplitter.Height := 5;
  FImportsSplitter.ResizeControl := FImports;
  FImportsSplitter.MinSize := 60;
  FImportsSplitter.MinRemainingSize := 60;
  FImportsSplitter.Top := 340;
  FFunctionsHeading := MakeHeading(FLeftPanel, 'FunctionsHeading', 'Symbols of the selected library');
  FFunctionsHeading.Top := 350;
  FFunctions := MakeList(FLeftPanel, 'FunctionsList', 'Select a library', ['#', 'Name / ordinal'], [44, 330]);
  FFunctions.Align := alClient;
  FLeftSplitter := TThemedSplitter.Create(Self);
  FLeftSplitter.Parent := Self;
  FLeftSplitter.Name := 'ImportsPanelSplitter';
  FLeftSplitter.Align := alLeft;
  FLeftSplitter.Width := 5;
  FLeftSplitter.ResizeControl := FLeftPanel;
  FLeftSplitter.MinSize := 220;
  FLeftSplitter.MinRemainingSize := 300;
  FLeftSplitter.Left := FLeftPanel.Left + FLeftPanel.Width + 1;

  FTabs := TThemedTabControl.Create(Self);
  FTabs.Parent := Self;
  FTabs.Align := alClient;
  FTabs.Name := 'RestoreTabs';
  FTabs.CloseButtonMode := tcbmNone;
  FTabs.CloseOnMiddleClick := False;
  FTabs.AllowTabReorder := False;
  FWorkbenchSheet := TTabSheet.Create(FTabs);
  FWorkbenchSheet.PageControl := FTabs;
  FWorkbenchSheet.Name := 'PeWorkbenchSheet';
  FWorkbenchSheet.Caption := 'PE Workbench';
  FWorkbench := TRestoreWorkbenchView.CreateView(Self, FWorkbenchSheet, FSession,
    function(const AStep: TRestoreStep): string
    begin Result := StageFromDialog(AStep); end, WorkbenchChanged);
  FDoctorSheet := TTabSheet.Create(FTabs);
  FDoctorSheet.PageControl := FTabs;
  FDoctorSheet.Name := 'DoctorSheet';
  FDoctorSheet.Caption := 'Dependency Doctor';
  FPlanSheet := TTabSheet.Create(FTabs);
  FPlanSheet.PageControl := FTabs;
  FPlanSheet.Name := 'PlanSheet';
  FPlanSheet.Caption := 'Staged plan';
  FSugSheet := TTabSheet.Create(FTabs);
  FSugSheet.PageControl := FTabs;
  FSugSheet.Name := 'SuggestionsSheet';
  FSugSheet.Caption := 'Suggestions';
  FResSheet := TTabSheet.Create(FTabs);
  FResSheet.PageControl := FTabs;
  FResSheet.Name := 'ResourcesSheet';
  FResSheet.Caption := 'Resources';
  FEnvSheet := TTabSheet.Create(FTabs);
  FEnvSheet.PageControl := FTabs;
  FEnvSheet.Name := 'EnvironmentSheet';
  FEnvSheet.Caption := 'Environment';
  FRunSheet := TTabSheet.Create(FTabs);
  FRunSheet.PageControl := FTabs;
  FRunSheet.Name := 'RuntimeSheet';
  FRunSheet.Caption := 'Runtime';
  FFindings := MakeList(FDoctorSheet, 'FindingsList', 'Open a program to see where its libraries are found',
    ['Depth', 'Library', 'Status', 'Missing', 'Fwd', 'Found at', 'Needed by', 'Detail'], [44, 150, 120, 56, 40, 240, 130, 380]);
  FFindings.Align := alClient;
  FFindings.OnItemActivate := FindingActivate;
  FPlan := MakeList(FPlanSheet, 'PlanList', 'Nothing staged. Select a library and press Ctrl+R to replace it.',
    ['#', 'Step', 'Where', 'Before', 'After'], [34, 130, 200, 240, 260]);
  FPlan.Align := alClient;
  FResources := MakeList(FResSheet, 'ResourcesList', 'Open a program to see its resources',
    ['Type', 'Name', 'Language', 'Code page', 'Size', 'SHA-256'], [150, 150, 80, 80, 80, 520]);
  FResources.Align := alClient;
  FResources.OnItemActivate := ResourceActivate;
  FEnvironment := MakeList(FEnvSheet, 'EnvironmentList', 'Open a program to see the paths, keys and APIs it names',
    ['Kind', 'Text', 'Where', 'Encoding', 'Detail'], [110, 420, 90, 70, 480]);
  FEnvironment.Align := alClient;
  FEnvironment.OnItemActivate := EnvironmentActivate;
  FRuntime := MakeList(FRunSheet, 'RuntimeList', 'Import a ProcMon CSV or take a module snapshot (Evidence menu)',
    ['Kind', 'Name', 'Path', 'Result', 'Detail'], [110, 150, 420, 150, 420]);
  FRuntime.Align := alClient;
  FSuggestions := MakeList(FSugSheet, 'SuggestionsList', 'Open a program to see what is proposed',
    ['Severity', 'Kind', 'Next step', 'Detail'], [80, 100, 170, 700]);
  FSuggestions.Align := alClient;
  FSuggestions.OnItemActivate := SuggestionActivate;
  FTabs.ActivePage := FDoctorSheet;
  FTabs.OnChange := WorkspaceTabChanged;
  WorkspaceTabChanged(FTabs);

  LMenu := MakeMenu(FImports);
  C.AddItem(LMenu, 'restore.replace');
  AddMenuItem(LMenu, 'Show its findings', ShowFindingsClick);
  LMenu := MakeMenu(FFunctions);
  C.AddItem(LMenu, 'restore.symbol');
  C.AddItem(LMenu, 'restore.redirect');
  C.AddItem(LMenu, 'restore.abi');
  LMenu := MakeMenu(FFindings);
  AddMenuItem(LMenu, 'Replace this library...', ReplaceFindingClick);
  C.AddItem(LMenu, 'restore.headers');
  C.AddItem(LMenu, 'restore.analyze');
  LMenu := MakeMenu(FPlan);
  C.AddItem(LMenu, 'restore.undo');
  C.AddItem(LMenu, 'restore.redo');
  C.AddItem(LMenu, 'restore.reset');
  LMenu := MakeMenu(FResources);
  C.AddItem(LMenu, 'restore.resource_edit');
  C.AddItem(LMenu, 'restore.resource_file');
  C.AddItem(LMenu, 'restore.manifest');
  LMenu := MakeMenu(FEnvironment);
  C.AddItem(LMenu, 'restore.path');
  C.AddItem(LMenu, 'restore.probe');
  LLists := [FImports, FFunctions, FFindings, FPlan, FResources, FEnvironment, FRuntime, FSuggestions];
  TListCopyHelper.Create(Self, LLists).SetHandlers(PathFollowHandlers);
end;

procedure TfrmRestore.FormShown(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  TidyTabOrder(Self);
  if (FTabs.ActivePage = FWorkbenchSheet) and HasImage then FWorkbench.Focus
  else if FImports.CanFocus and HasImage then ActiveControl := FImports
  else if FPathBox.CanFocus then ActiveControl := FPathBox;
  if FTimer <> nil then FTimer.Enabled := True;
end;

function TfrmRestore.Interactive: Boolean;
begin
  Result := (FScripted = 0) and not FCommands.Replaying;
end;

function TfrmRestore.Ready: Boolean;
begin
  Result := not FBusy;
end;

function TfrmRestore.HasImage: Boolean;
begin
  Result := Ready and (FSession <> nil) and FSession.Loaded;
end;

function TfrmRestore.HasChanges: Boolean;
begin
  Result := HasImage and (Length(FSession.Steps) > 0);
end;

function TfrmRestore.HasUnsaved: Boolean;
begin
  Result := (FSession <> nil) and FSession.Loaded and (Length(FSession.Steps) > 0) and (FPersistedHash <> FSession.WorkingHash);
end;

function TfrmRestore.HasSelection: Boolean;
begin
  Result := HasImage and (FImports <> nil) and (FImports.SelectedIndex >= 0) and (FImports.SelectedIndex < Length(FSession.Imports));
end;

function TfrmRestore.SelectedThunk: Integer;
begin
  Result := -1;
  if not HasSelection or (FFunctions = nil) then Exit;
  if (FFunctions.SelectedIndex >= 0) and (FFunctions.SelectedIndex < Length(FSession.Imports[FImports.SelectedIndex].Functions)) then
    Result := FFunctions.SelectedIndex;
end;

function TfrmRestore.HasSymbol: Boolean;
begin
  Result := SelectedThunk >= 0;
end;

function TfrmRestore.ConfirmDiscard(const AWhat: string): Boolean;
begin
  Result := not HasUnsaved;
  if Result then Exit;
  if not Interactive then
    raise ERestore.Create('Save the staged image/plan or reset before ' + AWhat);
  Result := LensMessageDlg('The staged changes are not saved (neither as a file nor as a plan).' + sLineBreak +
    'Discard them and continue with ' + AWhat + '?', mtConfirmation, [mbYes, mbNo], 0, mbNo) = mrYes;
end;

procedure TfrmRestore.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
var
  LAnswer: Integer;
  LPath: string;
begin
  CanClose := not FBusy;
  if not CanClose or not HasUnsaved then Exit;
  if not Interactive or (FAutomationWindow <> 0) then
  begin
    CanClose := False;
    Say('Save the staged image/plan or reset the plan before closing.', False);
    Exit;
  end;
  LAnswer := LensMessageDlg('The staged changes are not saved. Save them as a plan before closing?' + sLineBreak +
    'Yes: save the plan, No: close without saving, Cancel: stay.', mtConfirmation, [mbYes, mbNo, mbCancel], 0, mbYes);
  if LAnswer = mrNo then Exit;
  CanClose := False;
  if (LAnswer = mrYes) and AskSavePath('Save plan as', PlanFilter, FPlanPath, LPath) then
  begin
    try
      FSession.SavePlan(LPath);
      FPlanPath := LPath;
      FPersistedHash := FSession.WorkingHash;
      CanClose := True;
    except
      on E: Exception do Say(E.Message, False, True);
    end;
  end;
end;

procedure TfrmRestore.FormClosed(Sender: TObject; var Action: TCloseAction);
begin
  Action := caFree;
end;

procedure TfrmRestore.Shortcuts(var Msg: TWMKey; var Handled: Boolean);
begin
  if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

procedure TfrmRestore.Configure(const ACmd: TLensCommandLine);
var
  LRun: Boolean;
begin
  FStartup := ACmd;
  if Length(ACmd.Files) > 0 then FPathBox.Text := ACmd.Files[0];
  FFolderBox.Text := ACmd.Value('search');
  FReplacementName := ACmd.Value('replacement');
  FOutputPath := ACmd.Value('output');
  FPlanPath := ACmd.Value('plan');
  FReportPath := ACmd.Value('report');
  if ACmd.Value('icons') <> '' then FCommands.LoadIcons(ACmd.Value('icons'));
  if ACmd.Has('automation') then StartAutomation;
  LRun := (FPathBox.Text <> '') or (Length(ACmd.Runs) > 0) or (ACmd.Value('commands') <> '') or ACmd.Quit;
  if not LRun then Exit;
  FTimer := TTimer.Create(Self);
  FTimer.Enabled := False;
  FTimer.Interval := EnsureRange(ACmd.IntValue('delay', 0), 1, 60000);
  FTimer.OnTimer := StartupTick;
  if Showing then FTimer.Enabled := True;
end;

procedure TfrmRestore.StartupTick(Sender: TObject);
var
  LId: string;
  LIndex: Integer;
begin
  FTimer.Enabled := False;
  Inc(FScripted);
  try
    try
      if FStartup.Value('commands') <> '' then
        WriteRestoreNew(FStartup.Value('commands'), TEncoding.UTF8.GetBytes(FCommands.Table));
      if FPathBox.Text <> '' then RunRestore('restore.open');
      if FStartup.Has('descriptor') and FLastOK then
      begin
        LIndex := FStartup.IntValue('descriptor', -1);
        if (LIndex < 0) or (LIndex >= FImports.ItemCount) then raise ERestore.Create('Invalid /descriptor index');
        SelectImport(LIndex);
      end;
      for LId in FStartup.Runs do
      begin
        if not FLastOK then Break;
        if not FCommands.Run(LId) then Say('Command unavailable: ' + LId, False);
      end;
    except
      on E: Exception do Say(E.Message, False);
    end;
  finally
    Dec(FScripted);
  end;
  if FStartup.Quit then
  begin
    if FLastOK then System.ExitCode := 0 else System.ExitCode := 1;
    Application.Terminate;
  end;
end;

procedure TfrmRestore.CommandNotPossible(const AId, ACaption: string);
begin
  FLastCommand := AId;
  if not HasImage and (AId <> 'restore.open') then
    Say(StripHotkey(ACaption) + ': open a program first (Ctrl+O).', False, Interactive)
  else if (AId = 'restore.replace') or (AId = 'restore.shim') then
    Say(StripHotkey(ACaption) + ': select a library in the list of imports first.', False, Interactive)
  else if (AId = 'restore.symbol') or (AId = 'restore.redirect') or (AId = 'restore.abi') then
    Say(StripHotkey(ACaption) + ': select a library and then one of its symbols first.', False, Interactive)
  else if (AId = 'restore.path') or (AId = 'restore.probe') then
    Say(StripHotkey(ACaption) + ': select a text entry in the Environment tab first (Ctrl+4); registry keys and GUIDs can be checked, paths changed.', False, Interactive)
  else if (AId = 'restore.resource_edit') or (AId = 'restore.resource_file') then
    Say(StripHotkey(ACaption) + ': select a resource in the Resources tab first (Ctrl+3).', False, Interactive)
  else if (AId = 'restore.undo') or (AId = 'restore.save_image') then
    Say(StripHotkey(ACaption) + ': nothing is staged yet.', False, Interactive)
  else
    Say('Command unavailable: ' + StripHotkey(ACaption), False, Interactive);
end;

procedure TfrmRestore.CommandClick(Sender: TObject);
var
  LId: string;
begin
  if FActionIds.TryGetValue(Sender, LId) then RunRestore(LId);
end;

procedure TfrmRestore.PathEnter(Sender: TObject);
begin
  if Trim(FPathBox.Text) <> '' then OpenFile(Trim(FPathBox.Text));
end;

procedure TfrmRestore.FolderEnter(Sender: TObject);
begin
  ApplyFolder(Trim(FFolderBox.Text));
end;

procedure TfrmRestore.FolderBrowseClick(Sender: TObject);
begin
  RunRestore('restore.folder');
end;

procedure TfrmRestore.OpenFile(const APath: string);
begin
  FPathBox.Text := APath;
  FOpenFromPath := True;
  try
    RunRestore('restore.open');
  finally
    FOpenFromPath := False;
  end;
end;

procedure TfrmRestore.ChooseFile;
begin
  RunRestore('restore.open');
end;

procedure TfrmRestore.ApplyFolder(const AFolder: string);
begin
  FFolderBox.Text := AFolder;
  if HasImage then RunRestore('restore.analyze')
  else if (AFolder <> '') and not DirectoryExists(AFolder) then Say('The extra DLL folder does not exist: ' + AFolder, False, True)
  else Say('Extra DLL folder set; it is searched when a program is opened.', True);
end;

procedure TfrmRestore.NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
begin
  FNoteBar.Visible := FNoteBar.Messages.Count > 0;
end;

procedure TfrmRestore.Say(const AText: string; AOK: Boolean; ANote: Boolean);
begin
  FLastOK := AOK;
  if AOK then FLastError := '' else FLastError := AText;
  if FStatusLine <> nil then FStatusLine.Caption := AText;
  if AOK then StateMessage('info', AText, Caption) else StateMessage('warning', AText, Caption);
  if (FNoteBar = nil) or not (ANote or not AOK) or not Showing then Exit;
  FloatNoteBar(FNoteBar, FTabs);
  FNoteBar.Visible := True;
  if AOK then
    FNoteBar.ShowNotification(AText, nnsSuccess, False, 5000)
  else
    FNoteBar.ShowNotification(AText, nnsWarning, False, 9000);
end;

function TfrmRestore.FreshPath(const APath: string): string;
var
  LBase, LExt: string;
  I: Integer;
begin
  Result := APath;
  if not FileExists(Result) and not DirectoryExists(Result) then Exit;
  LExt := ExtractFileExt(APath);
  LBase := Copy(APath, 1, Length(APath) - Length(LExt));
  for I := 2 to 999 do
  begin
    Result := Format('%s (%d)%s', [LBase, I, LExt]);
    if not FileExists(Result) and not DirectoryExists(Result) then Exit;
  end;
end;

function TfrmRestore.AskSavePath(const ATitle, AFilter, ADefault: string; out APath: string): Boolean;
begin
  APath := '';
  FSaveDialog.Title := ATitle;
  FSaveDialog.Filter := AFilter;
  FSaveDialog.FilterIndex := 1;
  FSaveDialog.DefaultExt := TrimLeft(StringReplace(ExtractFileExt(ADefault), '.', '', []));
  FSaveDialog.FileName := FreshPath(ADefault);
  FSaveDialog.InitialDir := ExtractFileDir(ADefault);
  Result := FSaveDialog.Execute(Handle);
  if not Result then Exit;
  APath := FSaveDialog.FileName;
  if FileExists(APath) or DirectoryExists(APath) then
  begin
    Say('Restore never overwrites a file: ' + APath + ' exists. Choose a new name.', False, True);
    Result := False;
  end;
end;

function TfrmRestore.RootFinding(const ADll: string; out AFinding: TRestoreFinding): Boolean;
var
  LRow: TRestoreFinding;
begin
  for LRow in FSession.Findings do
    if (LRow.Depth = 0) and (LRow.Dll <> '') and SameText(LRow.Dll, ADll) then
    begin
      AFinding := LRow;
      Exit(True);
    end;
  AFinding := Default(TRestoreFinding);
  Result := False;
end;

function TfrmRestore.ReplacedFrom(ADescriptor: Integer): string;
var
  LStep: TRestoreStep;
  LImports: TArray<TImportEntry>;
begin
  Result := '';
  for LStep in FSession.Steps do
    if (LStep.Kind = 'replace') and (LStep.Descriptor = ADescriptor) then
    begin
      Result := LStep.OldName;
      Break;
    end;
  LImports := FSession.Imports;
  if (Result <> '') and (ADescriptor < Length(LImports)) and SameText(LImports[ADescriptor].Dll, Result) then Result := '';
end;

function TfrmRestore.ImportOfFinding(AIndex: Integer): Integer;
var
  LFindings: TArray<TRestoreFinding>;
  LImports: TArray<TImportEntry>;
  I: Integer;
begin
  Result := -1;
  LFindings := FSession.Findings;
  if (AIndex < 0) or (AIndex >= Length(LFindings)) or (LFindings[AIndex].Depth <> 0) or (LFindings[AIndex].Dll = '') then Exit;
  LImports := FSession.Imports;
  for I := 0 to High(LImports) do
    if SameText(LImports[I].Dll, LFindings[AIndex].Dll) then Exit(I);
end;

function TfrmRestore.StepText(const AStep: TRestoreStep): string;
begin
  if AStep.Kind = 'shim' then Result := 'Apply Compatibility Shim'
  else if AStep.Kind = 'replace' then Result := 'Replace library'
  else if AStep.Kind = 'headers' then Result := 'Repair headers'
  else if AStep.Kind = 'checksum' then Result := 'Fix checksum'
  else if AStep.Kind = 'symbol' then Result := 'Change symbol'
  else if AStep.Kind = 'redirect' then Result := 'Redirect calls'
  else if (AStep.Kind = 'resource') and (AStep.OldName = '') then Result := 'Add resource'
  else if AStep.Kind = 'resource' then Result := 'Replace resource'
  else if AStep.Kind = 'path' then Result := 'Change path'
  else if AStep.Kind = 'pe.field' then Result := 'Edit PE header'
  else if AStep.Kind = 'pe.section' then Result := 'Edit section metadata'
  else if AStep.Kind = 'pe.section-data' then Result := 'Replace section bytes'
  else if AStep.Kind = 'pe.directory' then Result := 'Edit data directory'
  else if AStep.Kind = 'pe.addsection' then Result := 'Add section'
  else if AStep.Kind = 'pe.patch' then Result := 'Patch file bytes'
  else if AStep.Kind = 'pe.overlay' then Result := 'Replace/remove overlay'
  else if AStep.Kind = 'pe.rebase' then Result := 'Rebase PE image'
  else if AStep.Kind = 'pe.realign' then Result := 'Realign PE sections'
  else if AStep.Kind = 'pe.header-space' then Result := 'Reserve section headers'
  else if AStep.Kind = 'pe.resize-section' then Result := 'Resize section'
  else if AStep.Kind = 'pe.bss-section' then Result := 'Add zero-fill BSS section'
  else if AStep.Kind = 'pe.remove-empty-section' then Result := 'Remove zero-filled section'
  else if AStep.Kind = 'pe.sort-sections' then Result := 'Sort section headers'
  else if AStep.Kind = 'pe.fill' then Result := 'Fill byte range'
  else if AStep.Kind = 'pe.copy-range' then Result := 'Copy byte range'
  else if AStep.Kind = 'pe.replace-matches' then Result := 'Replace pattern matches'
  else if AStep.Kind = 'pe.text' then Result := 'Edit fixed-capacity text'
  else if AStep.Kind = 'pe.append-overlay' then Result := 'Append overlay bytes'
  else if AStep.Kind = 'pe.exports' then Result := 'Rebuild export table'
  else if AStep.Kind = 'pe.relocations' then Result := 'Rebuild base relocations'
  else if AStep.Kind = 'pe.debug-path' then Result := 'Edit PDB path'
  else if AStep.Kind = 'pe.debug-age' then Result := 'Edit PDB age'
  else if AStep.Kind = 'pe.debug-guid' then Result := 'Edit PDB GUID'
  else if AStep.Kind = 'pe.debug-timestamp' then Result := 'Edit debug timestamps'
  else if AStep.Kind = 'pe.modernize' then Result := 'Modernize EXE metadata / opt-ins'
  else if AStep.Kind = 'pe.modern-icon' then Result := 'Replace icon group'
  else Result := AStep.Kind;
end;

function RestoreResourceTypeText(const AType: string): string;
begin
  if AType = '#24' then Result := 'Manifest'
  else if AType = '#6' then Result := 'String table'
  else if AType = '#5' then Result := 'Dialog'
  else if AType = '#16' then Result := 'Version'
  else if AType = '#3' then Result := 'Icon'
  else if AType = '#4' then Result := 'Menu'
  else if AType = '#10' then Result := 'RCDATA'
  else Result := AType;
end;

function RestoreShortHash(const AHash: string): string;
begin
  if Length(AHash) > 12 then Result := Copy(AHash, 1, 12) + '...' else Result := AHash;
end;

function EscapeResLine(const AText: string): string;
var
  LChar: Char;
begin
  Result := '';
  for LChar in AText do
    case LChar of
      '\': Result := Result + '\\';
      #13: Result := Result + '\r';
      #10: Result := Result + '\n';
      #9: Result := Result + '\t';
    else
      Result := Result + LChar;
    end;
end;

function UnescapeResLine(const AText: string): string;
var
  I: Integer;
begin
  Result := '';
  I := 1;
  while I <= Length(AText) do
  begin
    if AText[I] = '\' then
    begin
      if I = Length(AText) then raise ERestore.Create('A line must not end with a single backslash (write \\ for one)');
      Inc(I);
      case AText[I] of
        'n': Result := Result + #10;
        'r': Result := Result + #13;
        't': Result := Result + #9;
        '\': Result := Result + '\';
      else
        raise ERestore.Create('Unknown escape \' + AText[I] + ' (use \n, \r, \t or \\)');
      end;
    end
    else
      Result := Result + AText[I];
    Inc(I);
  end;
end;

function SplitResLines(const AText: string): TArray<string>;
begin
  Result := StringReplace(StringReplace(AText, #13#10, #10, [rfReplaceAll]), #13, #10, [rfReplaceAll]).Split([#10]);
end;

function ResourceKeyId(const AKey: string): Integer;
begin
  if not (AKey.StartsWith('#') and TryStrToInt(Copy(AKey, 2, MaxInt), Result) and (Result >= 0) and (Result <= High(Word))) then
    raise ERestore.Create('This resource has a name, not a number (' + AKey + '); the text editor needs a numeric id. Use Replace resource from file.');
end;

function ResourceText(const AData: TBytes): string;
begin
  if (Length(AData) >= 3) and (AData[0] = $EF) and (AData[1] = $BB) and (AData[2] = $BF) then
    Result := TEncoding.UTF8.GetString(AData, 3, Length(AData) - 3)
  else if (Length(AData) >= 2) and (AData[0] = $FF) and (AData[1] = $FE) then
    Result := TEncoding.Unicode.GetString(AData, 2, Length(AData) - 2)
  else
    Result := TEncoding.UTF8.GetString(AData);
end;

function TfrmRestore.SelectedResource: Integer;
begin
  Result := -1;
  if (FResources <> nil) and (FResources.SelectedIndex >= 0) and (FResources.SelectedIndex <= High(FResRows)) then
    Result := FResources.SelectedIndex;
end;

function TfrmRestore.HasResource: Boolean;
begin
  Result := HasImage and (SelectedResource >= 0);
end;

procedure TfrmRestore.RefreshResources;
var
  LOld: Integer;
begin
  LOld := FResources.SelectedIndex;
  FResRows := nil;
  if FSession.Loaded then
  try
    FResRows := FSession.ResourceRows;
  except
    FResRows := nil;
  end;
  FResources.ItemCount := Length(FResRows);
  if (LOld >= 0) and (LOld <= High(FResRows)) then FResources.SelectedIndex := LOld;
  FResources.RefreshData;
  FResSheet.Caption := Format('Resources (%d)', [Length(FResRows)]);
end;

function TfrmRestore.ResourceDetail(const ARow: TRestoreResource): string;
var
  LJson: TJSONObject;
  LStrings: TArray<string>;
  LDialog: TRestoreDialog;
  I: Integer;
begin
  Result := Format('%s (%s), name %s, language %d, code page %d, %d bytes' + sLineBreak + 'SHA-256 %s, at RVA 0x%x',
    [RestoreResourceTypeText(ARow.TypeKey), ARow.TypeKey, ARow.NameKey, ARow.Language, ARow.CodePage, Length(ARow.Data), ARow.Hash, ARow.Rva]);
  try
    if ARow.TypeKey = '#24' then
    begin
      LJson := ManifestDetails(ARow.Data);
      try
        Result := Result + sLineBreak + RestoreJsonLines(LJson, '');
      finally
        LJson.Free;
      end;
    end
    else if ARow.TypeKey = '#6' then
    begin
      LStrings := DecodeStringTable(ARow.Data);
      for I := 0 to High(LStrings) do
        if LStrings[I] <> '' then Result := Result + sLineBreak + Format('%d: %s', [(ResourceKeyId(ARow.NameKey) - 1) * 16 + I, EscapeResLine(LStrings[I])]);
    end
    else if ARow.TypeKey = '#5' then
    begin
      LDialog := DecodeRestoreDialog(ARow.Data);
      LJson := LDialog.ToJson;
      try
        Result := Result + sLineBreak + RestoreJsonLines(LJson, '');
      finally
        LJson.Free;
      end;
    end;
  except
    on E: Exception do Result := Result + sLineBreak + 'Not readable as ' + RestoreResourceTypeText(ARow.TypeKey) + ': ' + E.Message;
  end;
  if (ARow.TypeKey = '#24') or (ARow.TypeKey = '#6') or (ARow.TypeKey = '#5') then
    Result := Result + sLineBreak + 'F4 or Enter edits it as text (preview first); Ctrl+Shift+F replaces its bytes from a file.'
  else
    Result := Result + sLineBreak + 'Ctrl+Shift+F replaces its bytes from a file (preview first).';
end;

function TfrmRestore.ResourceEditText(const ARow: TRestoreResource; out AInfo: string): string;
var
  LStrings: TArray<string>;
  LDialog: TRestoreDialog;
  I: Integer;
begin
  Result := '';
  if ARow.TypeKey = '#24' then
  begin
    AInfo := Format('Manifest %s, language %d. Edit the XML; the existing text stays as it is unless you change it. It is checked as XML (no DTD, ' +
      'nothing is loaded) and stored as UTF-8.', [ARow.NameKey, ARow.Language]);
    Result := ResourceText(ARow.Data);
  end
  else if ARow.TypeKey = '#6' then
  begin
    LStrings := DecodeStringTable(ARow.Data);
    AInfo := Format('String table block %s (string ids %d to %d), language %d: exactly 16 lines, one per string. \n is a line break, \t a tab, \\ a backslash.',
      [ARow.NameKey, (ResourceKeyId(ARow.NameKey) - 1) * 16, (ResourceKeyId(ARow.NameKey) - 1) * 16 + 15, ARow.Language]);
    for I := 0 to High(LStrings) do
    begin
      if I > 0 then Result := Result + sLineBreak;
      Result := Result + EscapeResLine(LStrings[I]);
    end;
  end
  else if ARow.TypeKey = '#5' then
  begin
    LDialog := DecodeRestoreDialog(ARow.Data);
    AInfo := Format('Dialog %s, language %d. One line per text: item number (-1 is the caption), a tab, the text. Change one text per step; ' +
      'the size and position of the controls stay. Longer texts can overflow the control.', [ARow.NameKey, ARow.Language]);
    Result := '-1' + #9 + EscapeResLine(LDialog.Caption);
    for I := 0 to High(LDialog.Items) do
      if LDialog.Items[I].TextEditable then
        Result := Result + sLineBreak + IntToStr(I) + #9 + EscapeResLine(LDialog.Items[I].Text);
  end
  else
    raise ERestore.Create('No text editor for ' + RestoreResourceTypeText(ARow.TypeKey) + ' resources. Use Replace resource from file (Ctrl+Shift+F).');
end;

function TfrmRestore.ResourceEditStep(const ARow: TRestoreResource; const AText: string): TRestoreStep;
var
  LLines, LStrings: TArray<string>;
  LDialog: TRestoreDialog;
  LEdit: TRestoreDialogEdit;
  LLine, LNew, LOld: string;
  P, LIndex, LChanged, I: Integer;
begin
  if ARow.TypeKey = '#24' then
    Result := FSession.MakeResourceStep('#24', ARow.NameKey, ARow.Language, 65001, ManifestBytes(AText))
  else if ARow.TypeKey = '#6' then
  begin
    LLines := SplitResLines(AText);
    if (Length(LLines) = 17) and (LLines[16] = '') then SetLength(LLines, 16);
    if Length(LLines) <> 16 then raise ERestore.Create(Format('A string table block has exactly 16 lines (now %d)', [Length(LLines)]));
    SetLength(LStrings, 16);
    for I := 0 to 15 do LStrings[I] := UnescapeResLine(LLines[I]);
    Result := FSession.MakeStringTableStep(ResourceKeyId(ARow.NameKey), ARow.Language, LStrings);
  end
  else if ARow.TypeKey = '#5' then
  begin
    LDialog := DecodeRestoreDialog(ARow.Data);
    LEdit := Default(TRestoreDialogEdit);
    LChanged := 0;
    for LLine in SplitResLines(AText) do
    begin
      if LLine = '' then Continue;
      P := Pos(#9, LLine);
      if P = 0 then raise ERestore.Create('Each line is: item number, a tab, the text');
      if not TryStrToInt(Copy(LLine, 1, P - 1), LIndex) or (LIndex < -1) or (LIndex > High(LDialog.Items)) then
        raise ERestore.Create('Unknown item number: ' + Copy(LLine, 1, P - 1));
      if LIndex = -1 then LOld := LDialog.Caption
      else
      begin
        if not LDialog.Items[LIndex].TextEditable then raise ERestore.Create('Item ' + IntToStr(LIndex) + ' has no text that can be changed');
        LOld := LDialog.Items[LIndex].Text;
      end;
      LNew := UnescapeResLine(Copy(LLine, P + 1, MaxInt));
      if LNew <> LOld then
      begin
        Inc(LChanged);
        LEdit.Index := LIndex;
        LEdit.ChangeText := True;
        LEdit.Text := LNew;
      end;
    end;
    if LChanged <> 1 then raise ERestore.Create(Format('Change exactly one text per step (now %d changed)', [LChanged]));
    Result := FSession.MakeDialogStep(ARow.NameKey, ARow.Language, LEdit);
  end
  else
    raise ERestore.Create('No text editor for ' + RestoreResourceTypeText(ARow.TypeKey) + ' resources');
end;

function TfrmRestore.StageFromDialog(const AStep: TRestoreStep): string;
begin
  Result := '';
  try
    FSession.StageStep(AStep);
    FRedo := nil;
  except
    on E: Exception do Result := E.Message;
  end;
end;

// Interactive: the editor dialog (preview, then stage). Through the control protocol: the text comes from the file in the input ResourceFile
// (or the proposed text), and the step is staged at once like every other protocol command.
function TfrmRestore.EditStaged(const ACaption, AInfo, AText: string; AEditable: Boolean; const AMake: TRestoreTextStep): Boolean;
var
  LDialog: TfrmRestoreResource;
  LText: string;
begin
  if Interactive then
  begin
    Screen.Cursor := crDefault;
    LDialog := TfrmRestoreResource.CreateDialog(Self, FSession, ACaption, AInfo, AText, AEditable, AMake,
      function(const AStep: TRestoreStep): string
      begin
        Result := StageFromDialog(AStep);
      end);
    try
      Result := LDialog.ShowModal = mrOk;
    finally
      LDialog.Free;
    end;
  end
  else
  begin
    LText := AText;
    if AEditable and (FResourceFile <> '') then LText := ResourceText(ReadRestoreFile(FResourceFile, RestoreMaxResource));
    FSession.StageStep(AMake(LText));
    FRedo := nil;
    Result := True;
  end;
end;

procedure TfrmRestore.ResourceActivate(Sender: TObject; AIndex: Integer);
begin
  RunRestore('restore.resource_edit');
end;

function TfrmRestore.SelectedHint: Integer;
begin
  Result := -1;
  if (FEnvironment <> nil) and (FEnvironment.SelectedIndex >= 0) and (FEnvironment.SelectedIndex <= High(FEnvRows)) then
    Result := FEnvironment.SelectedIndex;
end;

function TfrmRestore.HasPathHint: Boolean;
var
  I: Integer;
begin
  I := SelectedHint;
  Result := HasImage and (I >= 0) and (FEnvRows[I].Offset >= 0);
end;

function TfrmRestore.HasProbeHint: Boolean;
var
  I: Integer;
begin
  I := SelectedHint;
  Result := HasImage and (I >= 0) and ((FEnvRows[I].Kind = 'registry-key') or (FEnvRows[I].Kind = 'guid'));
end;

procedure TfrmRestore.RefreshEnvironment;
var
  LOld: Integer;
begin
  LOld := FEnvironment.SelectedIndex;
  FEnvRows := nil;
  if FSession.Loaded then
  try
    FEnvRows := FSession.EnvironmentRows;
  except
    FEnvRows := nil;
  end;
  FEnvironment.ItemCount := Length(FEnvRows);
  if (LOld >= 0) and (LOld <= High(FEnvRows)) then FEnvironment.SelectedIndex := LOld;
  FEnvironment.RefreshData;
  FEnvSheet.Caption := Format('Environment (%d)', [Length(FEnvRows)]);
end;

function TfrmRestore.EnvironmentDetail(const ARow: TRestoreEnvironmentHint): string;
begin
  Result := ARow.Kind;
  if ARow.Text <> '' then Result := Result + ': ' + ARow.Text;
  if ARow.Offset >= 0 then
    Result := Result + sLineBreak + Format('Stored at file offset 0x%x as %s text', [ARow.Offset, IfThen(ARow.Unicode, 'UTF-16', 'ASCII')])
  else if ARow.Kind <> 'scope' then
    Result := Result + sLineBreak + 'Named by the import table, not a text in the file';
  Result := Result + sLineBreak + ARow.Detail;
  if ARow.Offset >= 0 then Result := Result + sLineBreak + 'Ctrl+Shift+P changes this text in place (not longer than the old one; preview first).';
  if (ARow.Kind = 'registry-key') or (ARow.Kind = 'guid') then
    Result := Result + sLineBreak + 'Ctrl+Shift+T looks it up in the registry (read only; nothing is written or started).';
end;

function TfrmRestore.EnvironmentProbe(const ARow: TRestoreEnvironmentHint): string;
var
  LIs64: Boolean;
  LText, LRoot, LKey: string;
  LProbe: TRestoreRegistryProbe;
  LJson: TJSONObject;
  LRows: TJSONArray;
  LItem: TJSONValue;
  LRoots: TArray<string>;

  procedure Probe(const ARootName, AKeyName: string);
  begin
    LProbe := ProbeRegistry(ARootName, AKeyName, LIs64, True);
    LJson := LProbe.ToJson;
    try
      Result := Result + ARootName + '\' + AKeyName + ':' + sLineBreak + RestoreJsonLines(LJson, '  ');
    finally
      LJson.Free;
    end;
  end;

begin
  Result := '';
  LIs64 := FSession.Machine <> 'x86';
  LText := ARow.Text;
  if ARow.Kind = 'guid' then
  begin
    LRows := ProbeComRegistration(LText, LIs64);
    try
      for LItem in LRows do Result := Result + RestoreJsonLines(LItem, '  ') + sLineBreak;
    finally
      LRows.Free;
    end;
    Result := Result + 'A GUID can be a CLSID, an interface id or something else; only CLSID registrations are looked up.';
  end
  else if ARow.Kind = 'registry-key' then
  begin
    LRoot := '';
    if StartsText('HKEY_LOCAL_MACHINE\', LText) then begin LRoot := 'HKLM'; LKey := Copy(LText, 20, MaxInt); end
    else if StartsText('HKEY_CURRENT_USER\', LText) then begin LRoot := 'HKCU'; LKey := Copy(LText, 19, MaxInt); end
    else if StartsText('HKLM\', LText) then begin LRoot := 'HKLM'; LKey := Copy(LText, 6, MaxInt); end
    else if StartsText('HKCU\', LText) then begin LRoot := 'HKCU'; LKey := Copy(LText, 6, MaxInt); end
    else LKey := LText;
    if LRoot <> '' then LRoots := [LRoot] else LRoots := ['HKLM', 'HKCU'];
    if LRoot = '' then Result := 'The text names no hive; both HKLM and HKCU are looked at.' + sLineBreak;
    for LRoot in LRoots do Probe(LRoot, LKey);
  end
  else
    raise ERestore.Create('Only registry keys and GUIDs can be looked up');
end;

procedure TfrmRestore.EnvironmentActivate(Sender: TObject; AIndex: Integer);
begin
  if HasPathHint then RunRestore('restore.path')
  else if HasProbeHint then RunRestore('restore.probe');
end;

procedure TfrmRestore.SetRuntimeRows(const ARows: TArray<TRestoreRuntimeRow>);
begin
  FRunRows := ARows;
  FRuntime.ItemCount := Length(FRunRows);
  FRuntime.SelectedIndex := -1;
  FRuntime.RefreshData;
  FRunSheet.Caption := Format('Runtime (%d)', [Length(FRunRows)]);
end;

function TfrmRestore.RuntimeRowsFromEvidence(const AEvidence: TRestoreRuntimeEvidence): TArray<TRestoreRuntimeRow>;
var
  LEvent: TRestoreRuntimeEvent;
  LRow: TRestoreRuntimeRow;
  LImport: TImportEntry;
  LImports: TArray<TImportEntry>;
  LBase: string;
begin
  Result := nil;
  LImports := FSession.Imports;
  for LEvent in AEvidence.Events do
  begin
    LRow := Default(TRestoreRuntimeRow);
    LRow.Kind := LEvent.Category;
    LRow.Name := LEvent.Operation;
    LRow.Path := LEvent.Path;
    LRow.Status := LEvent.Status;
    LRow.Detail := LEvent.Time + ', ' + LEvent.ProcessName + ' PID ' + UIntToStr(LEvent.Pid);
    if LEvent.Detail <> '' then LRow.Detail := LRow.Detail + ', ' + LEvent.Detail;
    LBase := ExtractFileName(LEvent.Path);
    for LImport in LImports do
      if SameText(LImport.Dll, LBase) then
      begin
        LRow.Detail := 'Names an import of this program. ' + LRow.Detail;
        Break;
      end;
    Result := Result + [LRow];
  end;
end;

function TfrmRestore.RuntimeRowsFromModules(AJson: TJSONObject): TArray<TRestoreRuntimeRow>;
var
  LModules: TJSONArray;
  LItem: TJSONValue;
  LObject: TJSONObject;
  LRow: TRestoreRuntimeRow;
  LImport: TImportEntry;
  LImports: TArray<TImportEntry>;
  LNames: TStringList;
  LSize: TJSONValue;
begin
  Result := nil;
  if not (AJson.GetValue('modules') is TJSONArray) then raise ERestore.Create('The snapshot has no module list');
  LModules := TJSONArray(AJson.GetValue('modules'));
  LImports := FSession.Imports;
  LNames := TStringList.Create;
  try
    LNames.CaseSensitive := False;
    for LItem in LModules do
    begin
      if not (LItem is TJSONObject) then Continue;
      LObject := TJSONObject(LItem);
      LRow := Default(TRestoreRuntimeRow);
      LRow.Kind := 'module';
      LRow.Name := JsonString(LObject, 'name');
      LRow.Path := JsonString(LObject, 'path');
      LRow.Status := 'base ' + JsonString(LObject, 'base');
      LSize := LObject.GetValue('size');
      if LSize <> nil then LRow.Detail := 'size ' + LSize.Value + ' bytes';
      LNames.Add(LRow.Name);
      Result := Result + [LRow];
    end;
    for LImport in LImports do
      if LNames.IndexOf(LImport.Dll) < 0 then
      begin
        LRow := Default(TRestoreRuntimeRow);
        LRow.Kind := 'import';
        LRow.Name := LImport.Dll;
        LRow.Status := 'not in the module list';
        LRow.Detail := 'The program imports it, but it is not loaded at the time of the snapshot (delay load, not needed yet, or a different program).';
        Result := Result + [LRow];
      end;
  finally
    LNames.Free;
  end;
end;

function TfrmRestore.SuggestionAction(const AAction: string): string;
begin
  if AAction = 'restore.replace' then Result := 'Replace library'
  else if AAction = 'restore.abi' then Result := 'Check ABI'
  else if AAction = 'restore.headers' then Result := 'Repair headers'
  else if AAction = 'restore.checksum' then Result := 'Fix checksum'
  else if AAction = 'restore.manifest' then Result := 'Manifest'
  else if AAction = 'restore.environment' then Result := 'Environment tab'
  else if AAction = 'restore.analyze' then Result := 'Analyze'
  else if AAction = 'restore.inspect_dependency' then Result := 'Dependency Doctor'
  else Result := AAction;
end;

procedure TfrmRestore.RefreshSuggestions;
var
  LJson: TJSONArray;
  LItem: TJSONValue;
  LObject: TJSONObject;
  LRow: TRestoreSuggestionRow;
  LValue: TJSONValue;
  LOld: Integer;
begin
  LOld := FSuggestions.SelectedIndex;
  FSugRows := nil;
  if FSession.Loaded then
  try
    LJson := FSession.SuggestionsJson;
    try
      for LItem in LJson do
      begin
        if not (LItem is TJSONObject) then Continue;
        LObject := TJSONObject(LItem);
        LRow := Default(TRestoreSuggestionRow);
        LRow.Severity := JsonString(LObject, 'severity');
        LRow.Kind := JsonString(LObject, 'kind');
        LRow.Action := JsonString(LObject, 'action');
        LRow.Detail := JsonString(LObject, 'detail');
        LValue := LObject.GetValue('descriptor');
        if LValue <> nil then LRow.Descriptor := StrToIntDef(LValue.Value, -1) else LRow.Descriptor := -1;
        FSugRows := FSugRows + [LRow];
      end;
    finally
      LJson.Free;
    end;
  except
    FSugRows := nil;
  end;
  FSuggestions.ItemCount := Length(FSugRows);
  if (LOld >= 0) and (LOld <= High(FSugRows)) then FSuggestions.SelectedIndex := LOld;
  FSuggestions.RefreshData;
  FSugSheet.Caption := Format('Suggestions (%d)', [Length(FSugRows)]);
end;

procedure TfrmRestore.SuggestionActivate(Sender: TObject; AIndex: Integer);
var
  LRow: TRestoreSuggestionRow;
  LId: string;
begin
  if (AIndex < 0) or (AIndex > High(FSugRows)) or not HasImage then Exit;
  LRow := FSugRows[AIndex];
  LId := LRow.Action;
  if LId = 'restore.environment' then LId := 'restore.view_environment'
  else if LId = 'restore.inspect_dependency' then LId := 'restore.view_doctor';
  if (LRow.Descriptor >= 0) and (LRow.Descriptor < FImports.ItemCount) and ((LId = 'restore.replace') or (LId = 'restore.abi')) then
  begin
    FImports.SelectedIndex := LRow.Descriptor;
    SelectionChanged(FImports);
  end;
  if LId = 'restore.abi' then
  begin
    FTabs.ActivePage := FDoctorSheet;
    if FFunctions.CanFocus then FFunctions.SetFocus;
    Say('Select the symbol to compare in the list of symbols, then press Ctrl+B.', True, False);
    Exit;
  end;
  FCommands.Run(LId);
end;

function TfrmRestore.ValidationText(AJson: TJSONObject): string;
var
  LPair: TJSONPair;
  LItem: TJSONValue;
  LObject: TJSONObject;
begin
  Result := 'Validation of the working image (static; the program is not run, the ABI and the loading are not tested):' + sLineBreak;
  for LPair in AJson do
    if not (LPair.JsonValue is TJSONArray) then Result := Result + '  ' + LPair.JsonString.Value + ': ' + LPair.JsonValue.Value + sLineBreak;
  if AJson.GetValue('findings') is TJSONArray then
  begin
    if TJSONArray(AJson.GetValue('findings')).Count = 0 then Result := Result + 'No findings.'
    else
      for LItem in TJSONArray(AJson.GetValue('findings')) do
        if LItem is TJSONObject then
        begin
          LObject := TJSONObject(LItem);
          Result := Result + JsonString(LObject, 'severity') + ': ' + JsonString(LObject, 'detail') + sLineBreak;
        end;
  end;
end;

function TfrmRestore.StepWhere(const AStep: TRestoreStep): string;
begin
  if AStep.Kind = 'shim' then Result := IntToStr(Length(AStep.ShimTargets)) + ' import(s)'
  else if AStep.Kind = 'replace' then Result := 'import #' + IntToStr(AStep.Descriptor)
  else if (AStep.Kind = 'symbol') or (AStep.Kind = 'redirect') then
    Result := Format('import #%d, symbol %d', [AStep.Descriptor, AStep.Thunk])
  else if AStep.Kind = 'resource' then
    Result := Format('%s %s, language %d', [RestoreResourceTypeText(AStep.ResourceType), AStep.ResourceName, AStep.Language])
  else if (AStep.Kind = 'path') or (AStep.Kind = 'pe.patch') or (AStep.Kind = 'pe.fill') or
    (AStep.Kind = 'pe.copy-range') or (AStep.Kind = 'pe.replace-matches') or (AStep.Kind = 'pe.text') then Result := Format('file offset 0x%x', [AStep.Offset])
  else if AStep.Kind = 'pe.field' then Result := AStep.WorkbenchTarget
  else if (AStep.Kind = 'pe.section') or (AStep.Kind = 'pe.section-data') or
    (AStep.Kind = 'pe.resize-section') or (AStep.Kind = 'pe.remove-empty-section') then Result := 'section #' + IntToStr(AStep.WorkbenchIndex)
  else if AStep.Kind = 'pe.directory' then Result := 'directory #' + IntToStr(AStep.WorkbenchIndex)
  else if AStep.Kind = 'pe.addsection' then Result := AStep.WorkbenchTarget
  else if AStep.Kind = 'pe.rebase' then Result := 'ImageBase + base relocations'
  else if AStep.Kind = 'pe.realign' then Result := 'Raw file layout'
  else if (AStep.Kind = 'pe.overlay') or (AStep.Kind = 'pe.append-overlay') then Result := 'File overlay'
  else if (AStep.Kind = 'pe.header-space') or (AStep.Kind = 'pe.sort-sections') then Result := 'PE section table'
  else if AStep.Kind = 'pe.bss-section' then Result := AStep.WorkbenchTarget
  else if AStep.Kind = 'pe.exports' then Result := AStep.WorkbenchTarget + ' exports'
  else if AStep.Kind = 'pe.relocations' then Result := 'Base relocation directory'
  else if StartsText('pe.debug-', AStep.Kind) then Result := 'debug record #' + IntToStr(AStep.WorkbenchIndex)
  else if AStep.Kind = 'pe.modernize' then Result := 'Selected manifests, version resources and headers'
  else if AStep.Kind = 'pe.modern-icon' then Result := AStep.WorkbenchTarget + ', language ' + UIntToStr(AStep.WorkbenchValue)
  else Result := '';
end;

function TfrmRestore.StepBefore(const AStep: TRestoreStep): string;
begin
  if AStep.Kind = 'resource' then
  begin
    if AStep.OldName = '' then Result := '(none)' else Result := 'SHA-256 ' + RestoreShortHash(AStep.OldName);
  end
  else Result := AStep.OldName;
end;

function TfrmRestore.StepAfter(const AStep: TRestoreStep): string;
begin
  if AStep.Kind = 'resource' then Result := Format('%d bytes, SHA-256 %s', [Length(AStep.Data), RestoreShortHash(AStep.NewName)])
  else if AStep.Kind = 'redirect' then Result := AStep.TargetDll + '!' + AStep.NewName
  else if (AStep.Kind = 'pe.field') or (AStep.Kind = 'pe.rebase') or (AStep.Kind = 'pe.realign') then
    Result := '0x' + IntToHex(AStep.WorkbenchValue, 1)
  else if AStep.Kind = 'pe.directory' then
    Result := '0x' + IntToHex(AStep.WorkbenchValue, 8) + ', size 0x' + IntToHex(AStep.WorkbenchAuxValue, 1)
  else if AStep.Kind = 'pe.resize-section' then
    Result := 'raw 0x' + IntToHex(AStep.WorkbenchValue, 1) + ', virtual 0x' + IntToHex(AStep.WorkbenchAuxValue, 1)
  else if AStep.Kind = 'pe.copy-range' then
    Result := UIntToStr(AStep.WorkbenchAuxValue) + ' bytes from 0x' + IntToHex(AStep.WorkbenchValue, 1)
  else if AStep.Kind = 'pe.section' then
    Result := AStep.WorkbenchTarget + ', flags 0x' + IntToHex(AStep.WorkbenchValue, 8)
  else Result := AStep.NewName;
end;

function TfrmRestore.StepDetail(AIndex: Integer; const AStep: TRestoreStep): string;
var
  LSite: Cardinal;
  LSites: string;
begin
  Result := Format('Step %d: %s', [AIndex + 1, StepText(AStep)]);
  if AStep.Kind = 'shim' then
    Result := Result + Format(', %d import(s) redirected to %s', [Length(AStep.ShimTargets), AStep.NewName]) +
      sLineBreak + 'Imports: ' + string.Join(', ', AStep.ShimTargets) +
      sLineBreak + 'Rules: ' + IntToStr(Length(AStep.Data)) + ' bytes; DLL: ' + AStep.ShimRuntimePath +
      sLineBreak + 'DLL SHA-256: ' + AStep.CandidateHash +
      sLineBreak + 'The application must be exported using a complete shim package. Dynamic APIs are not covered.'
  else if AStep.Kind = 'replace' then
    Result := Result + Format(', import #%d: %s -> %s', [AStep.Descriptor, AStep.OldName, AStep.NewName])
  else if AStep.Kind = 'symbol' then
    Result := Result + Format(', import #%d (%s), symbol %d: %s -> %s', [AStep.Descriptor, AStep.TargetDll, AStep.Thunk, AStep.OldName, AStep.NewName])
  else if AStep.Kind = 'redirect' then
  begin
    LSites := '';
    for LSite in AStep.Sites do
    begin
      if LSites <> '' then LSites := LSites + ', ';
      LSites := LSites + '0x' + IntToHex(LSite, 8);
    end;
    Result := Result + Format(', import #%d, symbol %d: %s -> %s!%s', [AStep.Descriptor, AStep.Thunk, AStep.OldName, AStep.TargetDll, AStep.NewName]) +
      sLineBreak + 'Reviewed call sites (RVA): ' + LSites +
      sLineBreak + 'The old import stays in the file; if its library is missing, the program can still fail to load.';
  end
  else if AStep.Kind = 'resource' then
  begin
    Result := Result + sLineBreak + Format('Type %s (%s), name %s, language %d, code page %d', [RestoreResourceTypeText(AStep.ResourceType),
      AStep.ResourceType, AStep.ResourceName, AStep.Language, AStep.CodePage]) +
      sLineBreak + Format('New data: %d bytes, SHA-256 %s', [Length(AStep.Data), AStep.NewName]);
    if AStep.OldName <> '' then Result := Result + sLineBreak + 'Old data SHA-256 ' + AStep.OldName
    else Result := Result + sLineBreak + 'The resource is added (it did not exist).';
  end
  else if AStep.Kind = 'path' then
  begin
    if AStep.Unicode then Result := Result + ', UTF-16LE' else Result := Result + ', ASCII';
    Result := Result + Format(' at file offset 0x%x', [AStep.Offset]) +
      sLineBreak + 'Before: ' + AStep.OldName + sLineBreak + 'After: ' + AStep.NewName;
  end;
  if StartsText('pe.', AStep.Kind) then
    Result := Result + sLineBreak + 'Where: ' + StepWhere(AStep) + sLineBreak +
      'Target: ' + AStep.WorkbenchTarget + sLineBreak + 'Before: ' + StepBefore(AStep) + sLineBreak +
      'After: ' + StepAfter(AStep) + sLineBreak +
      'Value: 0x' + IntToHex(AStep.WorkbenchValue, 1) + ', auxiliary value: 0x' + IntToHex(AStep.WorkbenchAuxValue, 1) +
      sLineBreak + Format('Embedded payload: %d bytes. Hash-bound replay; original file is not modified.', [Length(AStep.Data)]);
  if AStep.PreHash <> '' then Result := Result + sLineBreak + 'Image before this step: SHA-256 ' + AStep.PreHash;
  if AStep.CandidateHash <> '' then Result := Result + sLineBreak + 'Library evidence: SHA-256 ' + AStep.CandidateHash;
end;

procedure TfrmRestore.SelectImport(AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= FImports.ItemCount) then Exit;
  FImports.SelectedIndex := AIndex;
  SelectionChanged(FImports);
end;

procedure TfrmRestore.ImportActivate(Sender: TObject; AIndex: Integer);
begin
  if AIndex >= 0 then SelectImport(AIndex);
  RunRestore('restore.replace');
end;

procedure TfrmRestore.FindingActivate(Sender: TObject; AIndex: Integer);
var
  LImport: Integer;
begin
  LImport := ImportOfFinding(AIndex);
  if LImport < 0 then Exit;
  SelectImport(LImport);
  if FSession.Findings[AIndex].Status = 'Exports present' then
  begin
    if FImports.CanFocus then FImports.SetFocus;
  end
  else
    RunRestore('restore.replace');
end;

procedure TfrmRestore.ReplaceFindingClick(Sender: TObject);
var
  LImport: Integer;
begin
  LImport := ImportOfFinding(FFindings.SelectedIndex);
  if LImport < 0 then
  begin
    Say('Only a library that the program imports itself (depth 0) can be replaced here.', False, True);
    Exit;
  end;
  SelectImport(LImport);
  RunRestore('restore.replace');
end;

procedure TfrmRestore.ShowFindingsClick(Sender: TObject);
var
  I: Integer;
  LFindings: TArray<TRestoreFinding>;
begin
  if not HasSelection then Exit;
  LFindings := FSession.Findings;
  FTabs.ActivePage := FDoctorSheet;
  for I := 0 to High(LFindings) do
    if (LFindings[I].Depth = 0) and SameText(LFindings[I].Dll, FSession.Imports[FImports.SelectedIndex].Dll) then
    begin
      FFindings.SelectedIndex := I;
      SelectionChanged(FFindings);
      if FFindings.CanFocus then FFindings.SetFocus;
      Exit;
    end;
  Say('No finding for this library yet; press F5 to analyze.', False, True);
end;

function TfrmRestore.TryStage(ADescriptor: Integer; const AName, AFolder: string): string;
var
  LOldFolder: string;
begin
  Result := '';
  LOldFolder := FFolderBox.Text;
  try
    if (AFolder <> '') and not SameText(ExcludeTrailingPathDelimiter(AFolder), ExcludeTrailingPathDelimiter(FSession.Extra)) then
    begin
      FSession.SetExtra(AFolder);
      FFolderBox.Text := AFolder;
    end;
    FSession.StageReplacement(ADescriptor, AName);
    FReplacementName := AName;
    FRedo := nil;
  except
    on E: Exception do
    begin
      Result := E.Message;
      if FFolderBox.Text <> LOldFolder then
      begin
        FFolderBox.Text := LOldFolder;
        try
          FSession.SetExtra(LOldFolder);
        except
          FFolderBox.Text := '';
          FSession.SetExtra('');
        end;
      end;
    end;
  end;
end;

function TfrmRestore.ShowReplaceDialog(ADescriptor: Integer): Boolean;
var
  LImport: TImportEntry;
  LCandidates: TArray<TRestoreCandidate>;
  LDialog: TfrmRestoreReplace;
begin
  LImport := FSession.Imports[ADescriptor];
  Screen.Cursor := crHourGlass;
  try
    LCandidates := FSession.Candidates(ADescriptor);
  finally
    Screen.Cursor := crDefault;
  end;
  LDialog := TfrmRestoreReplace.CreateDialog(Self, LImport.Dll, Length(LImport.Functions), ExtractFileDir(FSession.Source), LCandidates, FReplacementName,
    function(const AName, AFolder: string): string
    begin
      Result := TryStage(ADescriptor, AName, AFolder);
    end);
  try
    Result := LDialog.ShowModal = mrOk;
  finally
    LDialog.Free;
  end;
end;

function TfrmRestore.ShowSymbolDialog(ADescriptor, AThunk: Integer; ARedirect: Boolean): Boolean;
var
  LDialog: TfrmRestoreSymbol;
  LSymbol: string;
begin
  LSymbol := FSymbolName;
  if LSymbol = '' then LSymbol := FSession.Imports[ADescriptor].Functions[AThunk];
  LDialog := TfrmRestoreSymbol.CreateDialog(Self, FSession, ADescriptor, AThunk, ARedirect, FTargetLibrary, LSymbol,
    function(const AStep: TRestoreStep): string
    begin
      Result := '';
      try
        FSession.StageStep(AStep);
        FRedo := nil;
        FSymbolName := AStep.NewName;
        if AStep.Kind = 'redirect' then FTargetLibrary := AStep.TargetDll;
      except
        on E: Exception do Result := E.Message;
      end;
    end);
  try
    Result := LDialog.ShowModal = mrOk;
  finally
    LDialog.Free;
  end;
end;

// "0x1010, 1020" -> RVAs (hex with or without 0x; for the automation input CallSites).
function ParseCallSites(const AText: string): TArray<Cardinal>;
var
  LPart, LText: string;
  LValue: Int64;
begin
  Result := nil;
  for LPart in AText.Split([',', ';', ' '], TStringSplitOptions.ExcludeEmpty) do
  begin
    LText := Trim(LPart);
    if StartsText('0x', LText) then LText := Copy(LText, 3, MaxInt);
    if not TryStrToInt64('$' + LText, LValue) or (LValue < 0) or (LValue > High(Cardinal)) then
      raise ERestore.Create('Invalid call site RVA: ' + LPart);
    Result := Result + [Cardinal(LValue)];
  end;
end;

procedure TfrmRestore.StageStep(const AStep: TRestoreStep);
begin
  if AStep.Kind = 'replace' then FSession.StageReplacement(AStep.Descriptor, AStep.NewName)
  else if AStep.Kind = 'headers' then FSession.StageHeaderRepairs
  else if AStep.Kind = 'checksum' then FSession.StageChecksum
  else if (AStep.Kind = 'symbol') or (AStep.Kind = 'redirect') or (AStep.Kind = 'resource') or (AStep.Kind = 'path') or (AStep.Kind = 'shim') or StartsText('pe.', AStep.Kind) then
    FSession.StageStep(AStep)
  else raise ERestore.Create('Unknown step: ' + AStep.Kind);
end;

procedure TfrmRestore.RunRestore(const AId: string);
var
  LMessage, LPath, LOld, LFolder, LSkipped, LDetail: string;
  LSelected, LThunk: Integer;
  LValues: array[0..1] of string;
  LJson: TJSONObject;
  LScan, LNote, LOpened: Boolean;
  LStep: TRestoreStep;
  LResource, LHint: Integer;
  LPid: Cardinal;
  LName: string;
  LEvidence: TRestoreRuntimeEvidence;
  LPe: TRestorePe;
  LForwards: TArray<TRestoreForward>;
  LShim: TRestoreShimSource;
  LTargetPath, LTargetName, LSym: string;
  LMachine: Word;
  LHintRow: TRestoreEnvironmentHint;
  LRow: TRestoreResource;
  LRows: TArray<TRestoreResource>;
  LBytes: TBytes;
  LText, LInfo, LBeforeShimHash: string;
  LDialog: TLensOpenDialog;
  LOs: TArray<string>;
  I: Integer;
begin
  FLastCommand := AId;
  if AId = 'restore.view_workbench' then begin FTabs.ActivePage := FWorkbenchSheet; WorkspaceTabChanged(FTabs); FWorkbench.Focus; Exit; end;
  if StartsText('restore.view_', AId) or (AId = 'restore.focus_imports') then
  begin
    // Programmatic PageControl selection need not fire OnChange. Restore the legacy panes first.
    FLeftPanel.Visible := True; FLeftSplitter.Visible := True;
    FDetail.Visible := True; FDetailSplitter.Visible := True;
  end;
  if AId = 'restore.view_doctor' then begin FTabs.ActivePage := FDoctorSheet; if FFindings.CanFocus then FFindings.SetFocus; Exit; end;
  if AId = 'restore.view_resources' then begin FTabs.ActivePage := FResSheet; if FResources.CanFocus then FResources.SetFocus; Exit; end;
  if AId = 'restore.view_environment' then begin FTabs.ActivePage := FEnvSheet; if FEnvironment.CanFocus then FEnvironment.SetFocus; Exit; end;
  if AId = 'restore.view_runtime' then begin FTabs.ActivePage := FRunSheet; if FRuntime.CanFocus then FRuntime.SetFocus; Exit; end;
  if AId = 'restore.view_suggestions' then begin FTabs.ActivePage := FSugSheet; if FSuggestions.CanFocus then FSuggestions.SetFocus; Exit; end;
  if AId = 'restore.view_plan' then begin FTabs.ActivePage := FPlanSheet; if FPlan.CanFocus then FPlan.SetFocus; Exit; end;
  if AId = 'restore.focus_imports' then begin FTabs.ActivePage := FDoctorSheet; if FImports.CanFocus then FImports.SetFocus; Exit; end;
  if AId = 'restore.shortcuts' then begin ShowShortcutWindow(FCommands, 'Keyboard shortcuts - Restore window'); Exit; end;
  if AId = 'restore.about' then begin ShowAboutWindow; Exit; end;
  if AId = 'restore.focus_path' then begin if FPathBox.CanFocus then begin FPathBox.SetFocus; FPathBox.Select(0, Length(FPathBox.Text)); end; Exit; end;
  if FBusy then begin Say('Another command is active', False); Exit; end;
  if AId = 'restore.close' then
  begin
    if not Interactive and HasUnsaved then Say('Save the staged image/plan or reset before closing.', False)
    else begin FLastOK := True; PostMessage(Handle, WM_CLOSE, 0, 0); end;
    Exit;
  end;
  LThunk := SelectedThunk;
  LResource := SelectedResource;
  LHint := SelectedHint;
  LDetail := '';
  FBusy := True;
  LScan := False;
  LNote := False;
  LOpened := False;
  LMessage := '';
  LSelected := FImports.SelectedIndex;
  Screen.Cursor := crHourGlass;
  try
    try
      if AId = 'restore.open' then
      begin
        if Interactive then
        begin
          FBusy := False;
          try
            if not ConfirmDiscard('opening another file') then Exit;
          finally
            FBusy := True;
          end;
        end
        else if HasUnsaved then
          raise ERestore.Create('Save the staged image/plan or reset before opening another file');
        if Interactive and not FOpenFromPath then
        begin
          FOpenDialog.Title := 'Open the program to repair';
          FOpenDialog.Filter := ImageFilter;
          FOpenDialog.FileName := FSession.Source;
          Screen.Cursor := crDefault;
          if not FOpenDialog.Execute(Handle) then Exit;
          Screen.Cursor := crHourGlass;
          LPath := FOpenDialog.FileName;
        end
        else
          LPath := Trim(FPathBox.Text);
        LOld := FSession.Source;
        LFolder := Trim(FFolderBox.Text);
        LSkipped := '';
        if (LFolder <> '') and not DirectoryExists(ExpandFileName(LFolder)) then
        begin
          LSkipped := LFolder;
          LFolder := '';
        end;
        FSession.Open(LPath, LFolder);
        FPersistedHash := '';
        FRedo := nil;
        FLastOutput := '';
        FPathBox.Text := FSession.Source;
        if not SameText(LOld, FSession.Source) and (LOld <> '') then
        begin
          FOutputPath := '';
          FPlanPath := '';
          FReportPath := '';
        end;
        if FOutputPath = '' then FOutputPath := ChangeFileExt(FSession.Source, '.restored' + ExtractFileExt(FSession.Source));
        if FPlanPath = '' then FPlanPath := FSession.Source + '.nlrestore.json';
        if FReportPath = '' then FReportPath := FSession.Source + '.restore-report.json';
        LSelected := 0;
        LOpened := True;
        LMessage := 'Opened ' + ExtractFileName(FSession.Source) + ' (' + FSession.Machine + ')';
        if LSkipped <> '' then
        begin
          LMessage := LMessage + '; the extra DLL folder does not exist and was not searched: ' + LSkipped;
          LNote := True;
        end;
        LScan := True;
      end
      else if AId = 'restore.folder' then
      begin
        if Interactive then
        begin
          FFolderDialog.FileName := FFolderBox.Text;
          if FFolderBox.Text = '' then FFolderDialog.FileName := ExtractFileDir(FSession.Source);
          Screen.Cursor := crDefault;
          if not FFolderDialog.Execute(Handle) then Exit;
          Screen.Cursor := crHourGlass;
          FFolderBox.Text := FFolderDialog.FileName;
        end;
        if FSession.Loaded then
        begin
          FSession.SetExtra(FFolderBox.Text);
          LScan := True;
        end;
        if Trim(FFolderBox.Text) = '' then LMessage := 'No extra DLL folder' else LMessage := 'Extra DLL folder: ' + FFolderBox.Text;
      end
      else
      begin
        if not FSession.Loaded then raise ERestore.Create('Open a program first (Ctrl+O)');
        if (AId = 'restore.analyze') or (AId = 'restore.replace') or (AId = 'restore.save_image') or
          (AId = 'restore.symbol') or (AId = 'restore.redirect') or (AId = 'restore.abi') or
          (AId = 'restore.load_plan') or (AId = 'restore.report') then FSession.SetExtra(FFolderBox.Text);
        if AId = 'restore.analyze' then begin LScan := True; LMessage := 'Analysis done'; end
        else if AId = 'restore.compatibility_shim' then
        begin
          if not Interactive then raise ERestore.Create('Compatibility Shim editor requires the interactive Restore window');
          Screen.Cursor := crDefault;
          LBeforeShimHash := FSession.WorkingHash;
          if ShowRestoreShim(Self, FSession, LPath) then
          begin
            if LPath <> '' then
            begin
              FPersistedHash := FSession.WorkingHash;
              FLastOutput := TPath.Combine(LPath, ExtractFileName(FSession.Source));
            end;
            if LBeforeShimHash <> FSession.WorkingHash then FRedo := nil;
            LScan := True;
            if LPath <> '' then LMessage := 'Compatibility Shim package exported: ' + LPath
            else LMessage := 'Compatibility Shim session updated; export the complete package for deployment';
          end
          else LMessage := 'Compatibility Shim analysis closed without staged changes';
        end
        else if AId = 'restore.replace' then
        begin
          if (LSelected < 0) or (LSelected >= Length(FSession.Imports)) then raise ERestore.Create('Select a library in the list of imports first');
          LOld := FSession.Imports[LSelected].Dll;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            if not ShowReplaceDialog(LSelected) then Exit;
          end
          else
          begin
            FSession.StageReplacement(LSelected, Trim(FReplacementName));
            FRedo := nil;
          end;
          LScan := True;
          LMessage := 'Staged: ' + LOld + ' -> ' + FSession.Imports[LSelected].Dll + ' (names and machine verified; ABI unknown)';
        end
        else if (AId = 'restore.symbol') or (AId = 'restore.redirect') then
        begin
          if LThunk < 0 then raise ERestore.Create('Select a library and then one of its symbols first');
          LOld := FSession.Imports[LSelected].Dll + '!' + FSession.Imports[LSelected].Functions[LThunk];
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            if not ShowSymbolDialog(LSelected, LThunk, AId = 'restore.redirect') then Exit;
          end
          else
          begin
            if AId = 'restore.symbol' then
              LStep := FSession.MakeSymbolStep(LSelected, LThunk, Trim(FSymbolName))
            else
              LStep := FSession.MakeRedirectStep(LSelected, LThunk, Trim(FTargetLibrary), Trim(FSymbolName), ParseCallSites(FCallSites));
            FSession.StageStep(LStep);
            FRedo := nil;
          end;
          LScan := True;
          LStep := FSession.Steps[High(FSession.Steps)];
          LMessage := 'Staged: ' + StepText(LStep) + ', ' + LOld + ' -> ' + StepAfter(LStep) + ' (ABI not verified)';
        end
        else if (AId = 'restore.resource_edit') or (AId = 'restore.manifest') then
        begin
          if AId = 'restore.resource_edit' then
          begin
            if LResource < 0 then raise ERestore.Create('Select a resource in the Resources tab first');
            LRow := FResRows[LResource];
            LText := ResourceEditText(LRow, LInfo);
          end
          else
          begin
            LRows := FSession.ResourceRows;
            LResource := -1;
            for I := 0 to High(LRows) do
              if LRows[I].TypeKey = '#24' then begin LResource := I; Break; end;
            if LResource >= 0 then
            begin
              LRow := LRows[LResource];
              LText := ResourceEditText(LRow, LInfo);
            end
            else
            begin
              LRow := Default(TRestoreResource);
              LRow.TypeKey := '#24';
              LRow.NameKey := '#1';
              LRow.CodePage := 65001;
              LPath := ChangeFileExt(ExtractFileName(FSession.Source), '');
              LText := '';
              for I := 1 to Length(LPath) do
                if CharInSet(LPath[I], ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-']) then LText := LText + LPath[I] else LText := LText + '_';
              if LText = '' then LText := 'Program';
              LOs := ['{35138b9a-5d96-4fbd-8e2d-a2440225f93a}', '{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}',
                '{1f676c76-80e1-4239-95bb-83d0f6d0da78}', '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}'];
              LText := ResourceText(NewCompatibilityManifest(LText, '', False, False, LOs));
              LInfo := 'The program has no manifest. This text is a template with the supported systems Windows 7 to 10 and no other setting; ' +
                'change it as you need. Without a manifest Windows treats the program as built for an old system.';
            end;
          end;
          if not EditStaged('Manifest', LInfo, LText, True,
            function(const AText: string): TRestoreStep
            begin
              Result := ResourceEditStep(LRow, AText);
            end) then Exit;
          LScan := False;
          LStep := FSession.Steps[High(FSession.Steps)];
          LMessage := 'Staged: ' + StepText(LStep) + ', ' + StepWhere(LStep);
        end
        else if AId = 'restore.validate' then
        begin
          LJson := FSession.ValidationJson;
          try
            LDetail := ValidationText(LJson);
            LMessage := 'Validation: ' + IfThen((LJson.GetValue('structuralErrors') is TJSONBool) and TJSONBool(LJson.GetValue('structuralErrors')).AsBoolean,
              'structural errors (details below)', 'no structural errors (details below; the ABI and the loading are not tested)');
          finally
            LJson.Free;
          end;
          Say(LMessage, True, False);
          Exit;
        end
        else if AId = 'restore.shim' then
        begin
          LTargetName := FTargetLibrary;
          LPath := FShimFolder;
          if Interactive then
          begin
            LValues[0] := LTargetName;
            if LPath = '' then LPath := TPath.Combine(ExtractFilePath(FSession.Source), ChangeFileExt(FSession.Imports[LSelected].Dll, '') + '-forwarder');
            LValues[1] := LPath;
            Screen.Cursor := crDefault;
            if not LensInputQuery('Forwarder for ' + FSession.Imports[LSelected].Dll, ['Library to forward to (file name)', 'New folder for the sources'], LValues) then Exit;
            Screen.Cursor := crHourGlass;
            LTargetName := Trim(LValues[0]);
            LPath := Trim(LValues[1]);
            FTargetLibrary := LTargetName;
            FShimFolder := LPath;
          end;
          if (LTargetName = '') or (LPath = '') then raise ERestore.Create('Set TargetLibrary (the library to forward to) and ShimFolder (a new folder)');
          LTargetPath := TPath.Combine(ExtractFilePath(FSession.Source), LTargetName);
          if not FileExists(LTargetPath) and (FSession.Extra <> '') then LTargetPath := TPath.Combine(FSession.Extra, LTargetName);
          if not FileExists(LTargetPath) then raise ERestore.Create(LTargetName + ' is not in the program folder or the extra DLL folder');
          LBytes := ReadRestoreFile(LTargetPath);
          LPe := TRestorePe.Create(LBytes);
          try
            LMachine := LPe.Machine;
          finally
            LPe.Free;
          end;
          if RestoreMachineName(LMachine) <> FSession.Machine then raise ERestore.Create('The library is ' + RestoreMachineName(LMachine) + ', the program is ' + FSession.Machine);
          LForwards := nil;
          for LSym in FSession.Imports[LSelected].Functions do
          begin
            SetLength(LForwards, Length(LForwards) + 1);
            LForwards[High(LForwards)].ExportName := LSym;
            LForwards[High(LForwards)].TargetName := LSym;
            if LSym.StartsWith('#') then LForwards[High(LForwards)].Ordinal := StrToIntDef(Copy(LSym, 2, MaxInt), 0);
          end;
          LShim := BuildForwarderSource(FSession.Imports[LSelected].Dll, LTargetName, LMachine, LBytes, LForwards);
          if DirectoryExists(LPath) and (Length(TDirectory.GetFileSystemEntries(LPath)) > 0) then
            raise ERestore.Create('The folder exists and is not empty; choose a new one: ' + LPath);
          ForceDirectories(LPath);
          WriteRestoreNew(TPath.Combine(LPath, 'shim.def'), TEncoding.UTF8.GetBytes(LShim.DefText));
          WriteRestoreNew(TPath.Combine(LPath, 'anchor.c'), TEncoding.UTF8.GetBytes(LShim.CText));
          WriteRestoreNew(TPath.Combine(LPath, 'BUILD.txt'), TEncoding.UTF8.GetBytes(LShim.BuildInstructions + sLineBreak + 'Target SHA-256: ' + LShim.TargetSha256 + sLineBreak));
          LDetail := 'Forwarder sources for ' + FSession.Imports[LSelected].Dll + ' -> ' + LTargetName + ' written to ' + LPath + ' (shim.def, anchor.c, BUILD.txt).' +
            sLineBreak + LShim.BuildInstructions + sLineBreak + 'Target SHA-256: ' + LShim.TargetSha256;
          LMessage := 'Forwarder sources written to ' + LPath + ' (nothing was built or installed)';
        end
        else if AId = 'restore.runtime_csv' then
        begin
          LPath := FEvidenceFile;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            LDialog := TLensOpenDialog.Create(Self);
            try
              LDialog.Title := 'Choose the recorded ProcMon CSV';
              LDialog.Filter := 'ProcMon CSV (*.csv)|*.csv|All files (*.*)|*.*';
              LDialog.Options := [ofFileMustExist, ofPathMustExist, ofHideReadOnly, ofEnableSizing];
              if not LDialog.Execute(Handle) then Exit;
              LPath := LDialog.FileName;
            finally
              LDialog.Free;
            end;
            LValues[0] := FProcName;
            if LValues[0] = '' then LValues[0] := ExtractFileName(FSession.Source);
            LValues[1] := FProcId;
            if not LensInputQuery('ProcMon evidence: which process?', ['Image name (as in the CSV)', 'PID'], LValues) then Exit;
            Screen.Cursor := crHourGlass;
            FEvidenceFile := LPath;
            FProcName := Trim(LValues[0]);
            FProcId := Trim(LValues[1]);
          end;
          if LPath = '' then raise ERestore.Create('Set the input EvidenceFile to the ProcMon CSV');
          LName := FProcName;
          if LName = '' then LName := ExtractFileName(FSession.Source);
          if not TryStrToUInt(Trim(FProcId), LPid) or (LPid = 0) then raise ERestore.Create('Set the input ProcessId to the PID of the process in the CSV');
          LEvidence := ReadProcMonCsv(LPath, LName, LPid);
          SetRuntimeRows(RuntimeRowsFromEvidence(LEvidence));
          LDetail := Format('ProcMon CSV %s: %d rows read, %d of process %s (PID %d), %d shown as errors%s.' + sLineBreak +
            'Only the rows with a missing path, access, image format or sharing result are listed. The CSV says nothing about whether this PID ran this file.',
            [LPath, LEvidence.TotalRead, LEvidence.TotalMatching, LName, LPid, Length(LEvidence.Events), IfThen(LEvidence.Truncated, ' (list cut off)', '')]);
          FTabs.ActivePage := FRunSheet;
          LMessage := Format('ProcMon evidence: %d error rows of %d for this process', [Length(LEvidence.Events), LEvidence.TotalMatching]);
        end
        else if AId = 'restore.runtime_modules' then
        begin
          LPath := FSession.Source;
          if Interactive then
          begin
            LValues[0] := FProcId;
            LValues[1] := FSession.Source;
            Screen.Cursor := crDefault;
            if not LensInputQuery('Module snapshot of a running process', ['PID', 'Path of the program it runs'], LValues) then Exit;
            Screen.Cursor := crHourGlass;
            FProcId := Trim(LValues[0]);
            LPath := Trim(LValues[1]);
          end;
          if not TryStrToUInt(Trim(FProcId), LPid) or (LPid = 0) then raise ERestore.Create('Set the input ProcessId to the PID of the running process');
          LJson := SnapshotModules(LPid, LPath);
          try
            SetRuntimeRows(RuntimeRowsFromModules(LJson));
            LDetail := Format('Module snapshot of PID %d (%s). It lists what is loaded at this moment; it shows no load failure and says nothing about launchability or ABI.' + sLineBreak +
              'Imports of the program that are not in the list are shown as their own rows.', [LPid, LPath]);
            LMessage := Format('Module snapshot: %d rows', [Length(FRunRows)]);
          finally
            LJson.Free;
          end;
          FTabs.ActivePage := FRunSheet;
        end
        else if AId = 'restore.path' then
        begin
          if LHint < 0 then raise ERestore.Create('Select a text in the Environment tab first');
          LHintRow := FEnvRows[LHint];
          if LHintRow.Offset < 0 then raise ERestore.Create('This entry is an imported function, not a text in the file; there is nothing to change');
          if Interactive then
          begin
            LInfo := Format('The %s text at file offset 0x%x. The new text replaces it in place and may not be longer than the old one. ' +
              'Only this one text changes; other places that name the same path stay as they are.', [IfThen(LHintRow.Unicode, 'UTF-16', 'ASCII'), LHintRow.Offset]);
            if not EditStaged('Change path', LInfo, LHintRow.Text, True,
              function(const AText: string): TRestoreStep
              begin
                Result := FSession.MakePathStep(LHintRow.Offset, LHintRow.Unicode, LHintRow.Text, Trim(AText));
              end) then Exit;
          end
          else
          begin
            FSession.StageStep(FSession.MakePathStep(LHintRow.Offset, LHintRow.Unicode, LHintRow.Text, Trim(FNewPath)));
            FRedo := nil;
          end;
          LScan := False;
          LStep := FSession.Steps[High(FSession.Steps)];
          LMessage := 'Staged: ' + StepText(LStep) + ', ' + StepWhere(LStep);
        end
        else if AId = 'restore.probe' then
        begin
          if LHint < 0 then raise ERestore.Create('Select a registry key or a GUID in the Environment tab first');
          LHintRow := FEnvRows[LHint];
          LDetail := LHintRow.Kind + ' ' + LHintRow.Text + ' (read only):' + sLineBreak + EnvironmentProbe(LHintRow);
          Say('Checked in the registry (read only): ' + LHintRow.Text + ' (result below)', True, False);
          Exit;
        end
        else if AId = 'restore.resource_file' then
        begin
          if LResource < 0 then raise ERestore.Create('Select a resource in the Resources tab first');
          LRow := FResRows[LResource];
          LPath := FResourceFile;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            LDialog := TLensOpenDialog.Create(Self);
            try
              LDialog.Title := 'Choose the file with the new bytes of the resource';
              LDialog.Filter := 'All files (*.*)|*.*';
              LDialog.Options := [ofFileMustExist, ofPathMustExist, ofHideReadOnly, ofEnableSizing];
              if not LDialog.Execute(Handle) then Exit;
              LPath := LDialog.FileName;
            finally
              LDialog.Free;
            end;
            Screen.Cursor := crHourGlass;
            FResourceFile := LPath;
          end;
          if LPath = '' then raise ERestore.Create('Set the input ResourceFile to the file with the new bytes');
          LBytes := ReadRestoreFile(LPath, RestoreMaxResource);
          LInfo := Format('The %s resource %s (language %d, %d bytes now) gets the %d bytes of this file. The bytes are taken as they are; ' +
            'nothing checks that the program can use them.', [RestoreResourceTypeText(LRow.TypeKey), LRow.NameKey, LRow.Language, Length(LRow.Data), Length(LBytes)]);
          LText := 'File: ' + LPath + sLineBreak + Format('%d bytes, SHA-256 %s', [Length(LBytes), RestoreHash(LBytes)]);
          if not EditStaged('Replace resource from file', LInfo, LText, False,
            function(const AText: string): TRestoreStep
            begin
              Result := FSession.MakeResourceStep(LRow.TypeKey, LRow.NameKey, LRow.Language, LRow.CodePage, LBytes);
            end) then Exit;
          LScan := False;
          LStep := FSession.Steps[High(FSession.Steps)];
          LMessage := 'Staged: ' + StepText(LStep) + ', ' + StepWhere(LStep);
        end
        else if AId = 'restore.abi' then
        begin
          if LThunk < 0 then raise ERestore.Create('Select a library and then one of its symbols first');
          if Interactive then
          begin
            LValues[0] := FTargetLibrary;
            if LValues[0] = '' then LValues[0] := FSession.Imports[LSelected].Dll;
            LValues[1] := FSymbolName;
            if LValues[1] = '' then LValues[1] := FSession.Imports[LSelected].Functions[LThunk];
            Screen.Cursor := crDefault;
            if not LensInputQuery('Check ABI of a replacement', ['Library', 'Symbol'], LValues) then Exit;
            Screen.Cursor := crHourGlass;
            FTargetLibrary := Trim(LValues[0]);
            FSymbolName := Trim(LValues[1]);
          end;
          LJson := FSession.AbiPreflight(LSelected, LThunk, Trim(FTargetLibrary), Trim(FSymbolName));
          try
            LDetail := Format('ABI preflight %s!%s -> %s!%s (export, decoration and forwarder only; not a proof of a matching ABI):',
              [FSession.Imports[LSelected].Dll, FSession.Imports[LSelected].Functions[LThunk], Trim(FTargetLibrary), Trim(FSymbolName)]) +
              sLineBreak + RestoreJsonLines(LJson, '  ');
            LMessage := 'ABI preflight: ' + RestoreJsonLines(LJson.GetValue('status'), '') + ' (details below; not a proof)';
          finally
            LJson.Free;
          end;
          Say(LMessage, True, False);
          Exit;
        end
        else if AId = 'restore.headers' then begin FSession.StageHeaderRepairs; FRedo := nil; LScan := True; LMessage := 'Header repairs staged'; end
        else if AId = 'restore.checksum' then begin FSession.StageChecksum; FRedo := nil; LScan := True; LMessage := 'Checksum staged'; end
        else if AId = 'restore.undo' then
        begin
          if Length(FSession.Steps) = 0 then raise ERestore.Create('Nothing is staged');
          LStep := FSession.Steps[High(FSession.Steps)];
          FSession.Undo;
          FRedo := FRedo + [LStep];
          LScan := True;
          LMessage := 'Undone: ' + StepText(LStep);
        end
        else if AId = 'restore.redo' then
        begin
          if Length(FRedo) = 0 then raise ERestore.Create('Nothing to redo');
          LStep := FRedo[High(FRedo)];
          StageStep(LStep);
          SetLength(FRedo, Length(FRedo) - 1);
          LScan := True;
          LMessage := 'Redone: ' + StepText(LStep);
        end
        else if AId = 'restore.reset' then
        begin
          if Interactive and (LensMessageDlg('Discard all ' + IntToStr(Length(FSession.Steps)) + ' staged steps and go back to the original bytes?',
            mtConfirmation, [mbYes, mbNo], 0, mbNo) <> mrYes) then Exit;
          FSession.Reset;
          FRedo := nil;
          LScan := True;
          LMessage := 'All staged changes discarded';
        end
        else if AId = 'restore.save_image' then
        begin
          LPath := FOutputPath;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            if not AskSavePath('Save the repaired file as', ImageFilter, FOutputPath, LPath) then Exit;
            Screen.Cursor := crHourGlass;
          end;
          FSession.SaveImage(LPath);
          FOutputPath := LPath;
          FLastOutput := LPath;
          FPersistedHash := FSession.WorkingHash;
          LNote := Interactive;
          LMessage := 'Written: ' + LPath + '. Test it in an isolated copy of the environment; the ABI is not verified.';
          if FSession.SignedImage then LMessage := LMessage + ' The Authenticode signature of the original is no longer valid.';
        end
        else if AId = 'restore.save_plan' then
        begin
          LPath := FPlanPath;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            if not AskSavePath('Save plan as', PlanFilter, FPlanPath, LPath) then Exit;
            Screen.Cursor := crHourGlass;
          end;
          FSession.SavePlan(LPath);
          FPlanPath := LPath;
          FPersistedHash := FSession.WorkingHash;
          LNote := Interactive;
          LMessage := 'Plan saved: ' + LPath;
        end
        else if AId = 'restore.load_plan' then
        begin
          LPath := FPlanPath;
          if Interactive then
          begin
            FBusy := False;
            try
              if not ConfirmDiscard('loading a plan') then Exit;
            finally
              FBusy := True;
            end;
            FOpenDialog.Title := 'Load a Restore plan';
            FOpenDialog.Filter := PlanFilter;
            FOpenDialog.FileName := FPlanPath;
            Screen.Cursor := crDefault;
            if not FOpenDialog.Execute(Handle) then Exit;
            Screen.Cursor := crHourGlass;
            LPath := FOpenDialog.FileName;
          end
          else if HasUnsaved then raise ERestore.Create('Save or reset the current staged plan before loading another');
          FSession.LoadPlan(LPath);
          FPlanPath := LPath;
          FPersistedHash := FSession.WorkingHash;
          FRedo := nil;
          LScan := True;
          LMessage := 'Plan replayed and working hash verified: ' + ExtractFileName(LPath);
        end
        else if AId = 'restore.report' then
        begin
          LPath := FReportPath;
          if Interactive then
          begin
            Screen.Cursor := crDefault;
            if not AskSavePath('Export the report as', PlanFilter, FReportPath, LPath) then Exit;
            Screen.Cursor := crHourGlass;
          end;
          FSession.Analyze;
          FSession.SaveReport(LPath);
          FReportPath := LPath;
          LNote := Interactive;
          LMessage := 'Report written: ' + LPath;
        end
        else if AId = 'restore.open_output' then
        begin
          if not Assigned(FOpenPe) or not FileExists(FLastOutput) then raise ERestore.Create('No saved file to show');
          FOpenPe(FLastOutput);
          LMessage := 'Opened in the PE window: ' + FLastOutput;
        end
        else if AId = 'restore.open_source_pe' then
        begin
          if not Assigned(FOpenPe) then raise ERestore.Create('The PE window is not available here');
          FOpenPe(FSession.Source);
          LMessage := 'Opened in the PE window: ' + FSession.Source;
        end
        else if AId = 'restore.show_output' then
        begin
          if not FileExists(FLastOutput) then raise ERestore.Create('No saved file to show');
          ShellExecute(0, 'open', 'explorer.exe', PChar('/select,"' + FLastOutput + '"'), nil, SW_SHOWNORMAL);
          LMessage := 'Shown in Explorer: ' + FLastOutput;
        end
        else raise ERestore.Create('Unknown restoration command: ' + AId);
      end;
      Inc(FRevision);
      if LScan and FSession.Loaded then
      begin
        try
          FSession.Analyze;
        except
          on E: Exception do
          begin
            Say(LMessage + ' | analysis failed: ' + E.Message, False);
            Exit;
          end;
        end;
      end;
      Say(LMessage, True, LNote);
    except
      on E: Exception do
        Say(E.Message, False, Interactive);
    end;
  finally
    Screen.Cursor := crDefault;
    FBusy := False;
    RefreshView;
    if (LSelected >= 0) and (LSelected < FImports.ItemCount) then FImports.SelectedIndex := LSelected;
    SelectionChanged(FImports);
    if not LOpened and (LThunk >= 0) and (LThunk < FFunctions.ItemCount) then FFunctions.SelectedIndex := LThunk;
    if LDetail <> '' then FDetail.Text := LDetail;
    if LOpened then SetRuntimeRows(nil);
    if LOpened and FImports.CanFocus then FImports.SetFocus;
  end;
end;

procedure TfrmRestore.RefreshSummary;
var
  LRow: TRestoreFinding;
  LNotFound, LMissing, LMismatch: Integer;
  LText: string;
begin
  if not FSession.Loaded then
  begin
    FSummary.Caption := 'No program open';
    Caption := 'NativeLens Restore';
    Exit;
  end;
  LNotFound := 0;
  LMissing := 0;
  LMismatch := 0;
  for LRow in FSession.Findings do
    if LRow.Status = 'Not found' then Inc(LNotFound)
    else if (LRow.Status = 'Missing exports') or (LRow.Status = 'Forwarded exports') then Inc(LMissing)
    else if LRow.Status = 'Image mismatch' then Inc(LMismatch);
  LText := Format('%s  |  %s  |  SHA-256 %s  |  %d imported libraries  |  not found: %d, missing exports: %d, wrong machine: %d  |  %d staged',
    [ExtractFileName(FSession.Source), FSession.Machine, ShortHash(FSession.SourceHash), Length(FSession.Imports), LNotFound, LMissing, LMismatch,
     Length(FSession.Steps)]);
  if HasUnsaved then LText := LText + ' (not saved)';
  if FSession.SignedImage then LText := LText + '  |  signed: edits break the signature';
  if FSession.Extra <> '' then LText := LText + '  |  extra folder: ' + FSession.Extra;
  FSummary.Caption := LText;
  Caption := 'NativeLens Restore - ' + ExtractFileName(FSession.Source) + IfThen(HasUnsaved, ' *', '');
end;

procedure TfrmRestore.WorkspaceTabChanged(Sender: TObject);
var WorkbenchActive: Boolean;
begin
  WorkbenchActive := FTabs.ActivePage = FWorkbenchSheet;
  FLeftPanel.Visible := not WorkbenchActive; FLeftSplitter.Visible := not WorkbenchActive;
  FDetail.Visible := not WorkbenchActive; FDetailSplitter.Visible := not WorkbenchActive;
end;

procedure TfrmRestore.WorkbenchChanged(Sender: TObject);
begin
  Inc(FRevision);
  FLastCommand := 'restore.workbench_stage';
  RefreshView;
  Say('PE Workbench edit staged. Undo, redo, save image and save plan use this same working copy.', True);
end;

procedure TfrmRestore.RefreshView;
begin
  FUpdating := True;
  try
    FImports.ItemCount := Length(FSession.Imports);
    FFindings.ItemCount := Length(FSession.Findings);
    FPlan.ItemCount := Length(FSession.Steps);
    FImports.RefreshData;
    FFindings.RefreshData;
    FPlan.RefreshData;
    RefreshResources;
    RefreshEnvironment;
    RefreshSuggestions;
    FDoctorSheet.Caption := Format('Dependency Doctor (%d)', [Length(FSession.Findings)]);
    FPlanSheet.Caption := Format('Staged plan (%d)', [Length(FSession.Steps)]);
    if FWorkbench <> nil then FWorkbench.Refresh;
    WorkspaceTabChanged(FTabs);
  finally
    FUpdating := False;
  end;
  RefreshSummary;
end;

procedure TfrmRestore.SelectionChanged(Sender: TObject);
var
  I: Integer;
  LImports: TArray<TImportEntry>;
  LFindings: TArray<TRestoreFinding>;
  LSteps: TArray<TRestoreStep>;
  LRow: TRestoreFinding;
  LStep: TRestoreStep;
  LText, LWas: string;
begin
  if FUpdating or (FSession = nil) or (FDetail = nil) then Exit;
  if Sender = FImports then
  begin
    I := FImports.SelectedIndex;
    LImports := FSession.Imports;
    FUpdating := True;
    try
      if (I >= 0) and (I < Length(LImports)) then
      begin
        FFunctions.ItemCount := Length(LImports[I].Functions);
        FFunctionsHeading.Caption := Format('Symbols of %s (%d)', [LImports[I].Dll, Length(LImports[I].Functions)]);
        LText := Format('Import #%d: %s, %d symbols', [I, LImports[I].Dll, Length(LImports[I].Functions)]);
        LWas := ReplacedFrom(I);
        if LWas <> '' then LText := LText + sLineBreak + 'Staged: replaces ' + LWas;
        if RootFinding(LImports[I].Dll, LRow) then
        begin
          LText := LText + sLineBreak + 'Found: ' + LRow.Status;
          if LRow.Candidate <> '' then LText := LText + ' at ' + LRow.Candidate;
          if LRow.Detail <> '' then LText := LText + sLineBreak + LRow.Detail;
        end;
        LText := LText + sLineBreak + 'Ctrl+R replaces this library: the import then names another library, and all its symbols are looked up there.';
        FDetail.Text := LText;
      end
      else
      begin
        FFunctions.ItemCount := 0;
        FFunctionsHeading.Caption := 'Symbols of the selected library';
      end;
      FFunctions.SelectedIndex := -1;
      FFunctions.RefreshData;
    finally
      FUpdating := False;
    end;
  end
  else if Sender = FFunctions then
  begin
    I := FImports.SelectedIndex;
    LImports := FSession.Imports;
    if (I >= 0) and (I < Length(LImports)) and (FFunctions.SelectedIndex >= 0) and
      (FFunctions.SelectedIndex < Length(LImports[I].Functions)) then
      FDetail.Text := LImports[I].Dll + '!' + LImports[I].Functions[FFunctions.SelectedIndex];
  end
  else if Sender = FFindings then
  begin
    I := FFindings.SelectedIndex;
    LFindings := FSession.Findings;
    if (I >= 0) and (I < Length(LFindings)) then
    begin
      LRow := LFindings[I];
      LText := LRow.Status;
      if LRow.Dll <> '' then LText := LText + ': ' + LRow.Dll + Format(' (depth %d)', [LRow.Depth]);
      if LRow.Detail <> '' then LText := LText + sLineBreak + LRow.Detail;
      if LRow.Candidate <> '' then LText := LText + sLineBreak + 'Found at: ' + LRow.Candidate;
      if LRow.Parent <> '' then LText := LText + sLineBreak + 'Needed by: ' + LRow.Parent;
      if ImportOfFinding(I) >= 0 then LText := LText + sLineBreak + 'Enter or double click: select it in the imports and replace it.';
      FDetail.Text := LText;
    end;
  end
  else if Sender = FPlan then
  begin
    I := FPlan.SelectedIndex;
    LSteps := FSession.Steps;
    if (I >= 0) and (I < Length(LSteps)) then
    begin
      LStep := LSteps[I];
      FDetail.Text := StepDetail(I, LStep);
    end;
  end
  else if Sender = FResources then
  begin
    I := FResources.SelectedIndex;
    if (I >= 0) and (I <= High(FResRows)) then FDetail.Text := ResourceDetail(FResRows[I]);
  end
  else if Sender = FEnvironment then
  begin
    I := FEnvironment.SelectedIndex;
    if (I >= 0) and (I <= High(FEnvRows)) then FDetail.Text := EnvironmentDetail(FEnvRows[I]);
  end
  else if Sender = FSuggestions then
  begin
    I := FSuggestions.SelectedIndex;
    if (I >= 0) and (I <= High(FSugRows)) then
      FDetail.Text := FSugRows[I].Kind + ' (' + FSugRows[I].Severity + '): ' + FSugRows[I].Detail + sLineBreak +
        'Next step: ' + SuggestionAction(FSugRows[I].Action) + '. Enter or double click starts it; a change still shows its preview first.';
  end
  else if Sender = FRuntime then
  begin
    I := FRuntime.SelectedIndex;
    if (I >= 0) and (I <= High(FRunRows)) then
      FDetail.Text := FRunRows[I].Kind + ': ' + FRunRows[I].Name + sLineBreak + FRunRows[I].Path + sLineBreak + FRunRows[I].Status + sLineBreak + FRunRows[I].Detail;
  end;
end;

procedure TfrmRestore.CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LImports: TArray<TImportEntry>;
  LFindings: TArray<TRestoreFinding>;
  LSteps: TArray<TRestoreStep>;
  I: Integer;
  LRow: TRestoreFinding;
  LStep: TRestoreStep;
  LRes: TRestoreResource;
  LEnv: TRestoreEnvironmentHint;
  LRun: TRestoreRuntimeRow;
  LSug: TRestoreSuggestionRow;
begin
  AText := '';
  if (FSession = nil) or (ARowIndex < 0) then Exit;
  if Sender = FImports then
  begin
    LImports := FSession.Imports;
    if ARowIndex >= Length(LImports) then Exit;
    case AColumn.Tag of
      0: AText := IntToStr(ARowIndex);
      1: AText := LImports[ARowIndex].Dll;
      2: AText := IntToStr(Length(LImports[ARowIndex].Functions));
      3: if RootFinding(LImports[ARowIndex].Dll, LRow) then AText := LRow.Status;
      4: AText := ReplacedFrom(ARowIndex);
    end;
  end
  else if Sender = FFunctions then
  begin
    I := FImports.SelectedIndex;
    LImports := FSession.Imports;
    if (I < 0) or (I >= Length(LImports)) or (ARowIndex >= Length(LImports[I].Functions)) then Exit;
    if AColumn.Tag = 0 then AText := IntToStr(ARowIndex) else AText := LImports[I].Functions[ARowIndex];
  end
  else if Sender = FFindings then
  begin
    LFindings := FSession.Findings;
    if ARowIndex >= Length(LFindings) then Exit;
    LRow := LFindings[ARowIndex];
    case AColumn.Tag of
      0: AText := IntToStr(LRow.Depth);
      1: AText := LRow.Dll;
      2: AText := LRow.Status;
      3: if LRow.Missing > 0 then AText := IntToStr(LRow.Missing);
      4: if LRow.Forwarded > 0 then AText := IntToStr(LRow.Forwarded);
      5: AText := LRow.Candidate;
      6: AText := ExtractFileName(LRow.Parent);
      7: AText := LRow.Detail;
    end;
  end
  else if Sender = FPlan then
  begin
    LSteps := FSession.Steps;
    if ARowIndex >= Length(LSteps) then Exit;
    LStep := LSteps[ARowIndex];
    case AColumn.Tag of
      0: AText := IntToStr(ARowIndex + 1);
      1: AText := StepText(LStep);
      2: AText := StepWhere(LStep);
      3: AText := StepBefore(LStep);
      4: AText := StepAfter(LStep);
    end;
  end
  else if Sender = FResources then
  begin
    if ARowIndex > High(FResRows) then Exit;
    LRes := FResRows[ARowIndex];
    case AColumn.Tag of
      0: AText := RestoreResourceTypeText(LRes.TypeKey);
      1: if LRes.NameKey.StartsWith('name:') then AText := Copy(LRes.NameKey, 6, MaxInt) else AText := LRes.NameKey;
      2: AText := IntToStr(LRes.Language);
      3: AText := IntToStr(LRes.CodePage);
      4: AText := IntToStr(Length(LRes.Data));
      5: AText := LRes.Hash;
    end;
  end
  else if Sender = FEnvironment then
  begin
    if ARowIndex > High(FEnvRows) then Exit;
    LEnv := FEnvRows[ARowIndex];
    case AColumn.Tag of
      0: AText := LEnv.Kind;
      1: AText := LEnv.Text;
      2: if LEnv.Offset >= 0 then AText := '0x' + IntToHex(LEnv.Offset, 8) else AText := 'import';
      3: if LEnv.Offset >= 0 then begin if LEnv.Unicode then AText := 'UTF-16' else AText := 'ASCII'; end;
      4: AText := LEnv.Detail;
    end;
  end
  else if Sender = FSuggestions then
  begin
    if ARowIndex > High(FSugRows) then Exit;
    LSug := FSugRows[ARowIndex];
    case AColumn.Tag of
      0: AText := LSug.Severity;
      1: AText := LSug.Kind;
      2: AText := SuggestionAction(LSug.Action);
      3: AText := LSug.Detail;
    end;
  end
  else if Sender = FRuntime then
  begin
    if ARowIndex > High(FRunRows) then Exit;
    LRun := FRunRows[ARowIndex];
    case AColumn.Tag of
      0: AText := LRun.Kind;
      1: AText := LRun.Name;
      2: AText := LRun.Path;
      3: AText := LRun.Status;
      4: AText := LRun.Detail;
    end;
  end;
end;

procedure TfrmRestore.DescribeJson(AState: TJSONObject);
var
  LInputs: TJSONObject;
begin
  AState.AddPair('source', FSession.Source);
  AState.AddPair('sourceSha256', FSession.SourceHash);
  AState.AddPair('workingSha256', FSession.WorkingHash);
  AState.AddPair('machine', FSession.Machine);
  AState.AddPair('loaded', TJSONBool.Create(FSession.Loaded));
  AState.AddPair('busy', TJSONBool.Create(FBusy));
  AState.AddPair('revision', TJSONNumber.Create(FRevision));
  AState.AddPair('steps', TJSONNumber.Create(Length(FSession.Steps)));
  AState.AddPair('redo', TJSONNumber.Create(Length(FRedo)));
  AState.AddPair('findings', TJSONNumber.Create(Length(FSession.Findings)));
  AState.AddPair('unsaved', TJSONBool.Create(HasUnsaved));
  AState.AddPair('lastOK', TJSONBool.Create(FLastOK));
  AState.AddPair('lastError', FLastError);
  AState.AddPair('lastCommand', FLastCommand);
  AState.AddPair('lastOutput', FLastOutput);
  AState.AddPair('sourceCertificateTablePresent', TJSONBool.Create(FSession.SignedImage));
  AState.AddPair('abiVerified', TJSONBool.Create(False));
  AState.AddPair('automation', TJSONBool.Create(FAutomationWindow <> 0));
  if FWorkbench <> nil then AState.AddPair('peWorkbench', FWorkbench.DescribeJson);
  LInputs := TJSONObject.Create;
  AState.AddPair('inputs', LInputs);
  LInputs.AddPair('SourcePath', FPathBox.Text);
  LInputs.AddPair('SearchFolder', FFolderBox.Text);
  LInputs.AddPair('ReplacementName', FReplacementName);
  LInputs.AddPair('OutputPath', FOutputPath);
  LInputs.AddPair('PlanPath', FPlanPath);
  LInputs.AddPair('ReportPath', FReportPath);
  LInputs.AddPair('SymbolName', FSymbolName);
  LInputs.AddPair('TargetLibrary', FTargetLibrary);
  LInputs.AddPair('CallSites', FCallSites);
  LInputs.AddPair('ResourceFile', FResourceFile);
  LInputs.AddPair('NewPath', FNewPath);
  LInputs.AddPair('EvidenceFile', FEvidenceFile);
  LInputs.AddPair('ProcessName', FProcName);
  LInputs.AddPair('ProcessId', FProcId);
  LInputs.AddPair('ShimFolder', FShimFolder);
end;

function TfrmRestore.DescribeText: string;
var
  LState: TJSONObject;
begin
  LState := TJSONObject.Create;
  try
    DescribeJson(LState);
    Result := LState.ToJSON;
  finally
    LState.Free;
  end;
end;

function TfrmRestore.NamedControl(const AName: string): TControl;
var
  LComponent: TComponent;
begin
  LComponent := FindComponent(AName);
  if LComponent is TControl then Exit(TControl(LComponent));
  if FWorkbench <> nil then
  begin
    Result := FWorkbench.FindControl(AName);
    if Result <> nil then Exit;
  end;
  raise ERestore.Create('Unknown workspace control: ' + AName);
end;

function TfrmRestore.TextControl(const AName: string): TThemedTextBox;
var
  LControl: TControl;
begin
  LControl := NamedControl(AName);
  if not (LControl is TThemedTextBox) then raise ERestore.Create('Not a text box: ' + AName);
  Result := TThemedTextBox(LControl);
end;

function TfrmRestore.ListControl(const AName: string): TThemedVirtualList;
var
  LControl: TControl;
begin
  LControl := NamedControl(AName);
  if not (LControl is TThemedVirtualList) then raise ERestore.Create('Not a list: ' + AName);
  Result := TThemedVirtualList(LControl);
end;

function TfrmRestore.SetInput(const AName, AText: string): Boolean;
begin
  Result := True;
  if AName = 'ReplacementName' then FReplacementName := AText
  else if AName = 'OutputPath' then FOutputPath := AText
  else if AName = 'PlanPath' then FPlanPath := AText
  else if AName = 'ReportPath' then FReportPath := AText
  else if AName = 'SymbolName' then FSymbolName := AText
  else if AName = 'TargetLibrary' then FTargetLibrary := AText
  else if AName = 'CallSites' then FCallSites := AText
  else if AName = 'ResourceFile' then FResourceFile := AText
  else if AName = 'NewPath' then FNewPath := AText
  else if AName = 'EvidenceFile' then FEvidenceFile := AText
  else if AName = 'ProcessName' then FProcName := AText
  else if AName = 'ProcessId' then FProcId := AText
  else if AName = 'ShimFolder' then FShimFolder := AText
  else Result := False;
end;

function TfrmRestore.ControlState(AControl: TControl; AFirst, ACount: Integer): TJSONObject;
var
  LRect, LRows, LColumns, LRow, LSelected: TJSONArray;
  LEntry: TJSONObject;
  LText: TThemedTextBox;
  LList: TThemedVirtualList;
  LPoint: TPoint;
  I, J, LLast: Integer;
  LCell: string;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('name', AControl.Name);
    Result.AddPair('class', AControl.ClassName);
    Result.AddPair('visible', TJSONBool.Create(AControl.Visible));
    Result.AddPair('showing', TJSONBool.Create((AControl is TWinControl) and TWinControl(AControl).Showing));
    Result.AddPair('enabled', TJSONBool.Create(AControl.Enabled));
    LRect := TJSONArray.Create;
    Result.AddPair('rect', LRect);
    if (AControl.Parent <> nil) and AControl.Parent.HandleAllocated and HandleAllocated then
    begin
      LPoint := ScreenToClient(AControl.ClientToScreen(Point(0, 0)));
      LRect.Add(LPoint.X); LRect.Add(LPoint.Y);
    end
    else
    begin
      LRect.Add(AControl.Left); LRect.Add(AControl.Top);
    end;
    LRect.Add(AControl.Width); LRect.Add(AControl.Height);
    if AControl is TWinControl then
    begin
      Result.AddPair('focus', TJSONBool.Create(TWinControl(AControl).Focused or (ActiveControl = AControl) or ((ActiveControl <> nil) and TWinControl(AControl).ContainsControl(ActiveControl))));
      Result.AddPair('tabOrder', TJSONNumber.Create(TWinControl(AControl).TabOrder));
      Result.AddPair('tabStop', TJSONBool.Create(TWinControl(AControl).TabStop));
    end;
    if AControl is TThemedTextBox then
    begin
      LText := TThemedTextBox(AControl);
      Result.AddPair('text', LText.Text);
      Result.AddPair('readOnly', TJSONBool.Create(LText.ReadOnly));
      Result.AddPair('selectionStart', TJSONNumber.Create(LText.SelectionStart));
      Result.AddPair('selectionLength', TJSONNumber.Create(LText.SelectionLength));
      Result.AddPair('selectedText', LText.SelectedText);
      Result.AddPair('editorFocus', TJSONBool.Create(LText.Editor.Focused));
    end
    else if AControl is TThemedLabel then Result.AddPair('text', TThemedLabel(AControl).Caption)
    else if AControl is TThemedButton then Result.AddPair('text', TThemedButton(AControl).Caption)
    else if AControl is TTabSheet then Result.AddPair('text', TTabSheet(AControl).Caption)
    else if AControl is TThemedVirtualList then
    begin
      LList := TThemedVirtualList(AControl);
      Result.AddPair('rows', TJSONNumber.Create(LList.ItemCount));
      Result.AddPair('selected', TJSONNumber.Create(LList.SelectedIndex));
      Result.AddPair('top', TJSONNumber.Create(LList.TopIndex));
      Result.AddPair('visibleRows', TJSONNumber.Create(LList.VisibleItemCount));
      Result.AddPair('hscroll', TJSONNumber.Create(TListAccess(LList).HorizontalOffset));
      LSelected := TJSONArray.Create;
      Result.AddPair('selectedIndices', LSelected);
      for I in LList.SelectedIndices do LSelected.Add(I);
      LColumns := TJSONArray.Create;
      Result.AddPair('columns', LColumns);
      for J := 0 to LList.Columns.Count - 1 do
      begin
        LEntry := TJSONObject.Create;
        LColumns.AddElement(LEntry);
        LEntry.AddPair('header', LList.Columns[J].HeaderText);
        LEntry.AddPair('width', TJSONNumber.Create(LList.Columns[J].Width));
        LEntry.AddPair('visible', TJSONBool.Create(LList.Columns[J].Visible));
      end;
      if AFirst < 0 then begin AFirst := Max(0, LList.TopIndex); ACount := Min(100, Max(LList.VisibleItemCount, 1)); end;
      AFirst := EnsureRange(AFirst, 0, LList.ItemCount);
      LLast := Min(LList.ItemCount, AFirst + EnsureRange(ACount, 0, 500)) - 1;
      Result.AddPair('dataFrom', TJSONNumber.Create(AFirst));
      LRows := TJSONArray.Create;
      Result.AddPair('data', LRows);
      for I := AFirst to LLast do
      begin
        LRow := TJSONArray.Create;
        LRows.AddElement(LRow);
        for J := 0 to LList.Columns.Count - 1 do
        begin
          LCell := '';
          if Assigned(LList.OnGetCellText) then LList.OnGetCellText(LList, I, LList.Columns[J], LCell);
          LRow.Add(LCell);
        end;
      end;
    end;
  except
    Result.Free;
    raise;
  end;
end;

function TfrmRestore.StateObject: TJSONObject;
var
  LControls, LCommands: TJSONArray;
  LEntry: TJSONObject;
  LInfo: TLensCommandInfo;
  I: Integer;
begin
  Result := TJSONObject.Create;
  try
    DescribeJson(Result);
    Result.AddPair('pid', TJSONNumber.Create(GetCurrentProcessId));
    Result.AddPair('title', Caption);
    Result.AddPair('width', TJSONNumber.Create(Width));
    Result.AddPair('height', TJSONNumber.Create(Height));
    Result.AddPair('windowState', TJSONNumber.Create(Ord(WindowState)));
    if FTabs.ActivePage <> nil then Result.AddPair('activeTab', FTabs.ActivePage.Name);
    LControls := TJSONArray.Create;
    Result.AddPair('controls', LControls);
    for I := 0 to ComponentCount - 1 do
      if (Components[I] is TControl) and (Components[I].Name <> '') then
        LControls.AddElement(ControlState(TControl(Components[I]), -1, 0));
    LCommands := TJSONArray.Create;
    Result.AddPair('commands', LCommands);
    for I := 0 to FCommands.Count - 1 do
    begin
      LInfo := FCommands.Info(I);
      LEntry := TJSONObject.Create;
      LCommands.AddElement(LEntry);
      LEntry.AddPair('id', LInfo.Id);
      LEntry.AddPair('caption', LInfo.Caption);
      LEntry.AddPair('shortcut', ShortCutToText(LInfo.ShortCut));
      LEntry.AddPair('enabled', TJSONBool.Create(FCommands.Find(LInfo.Id).Enabled));
    end;
  except
    Result.Free;
    raise;
  end;
end;

procedure TfrmRestore.StartAutomation;
begin
  if FAutomationWindow <> 0 then Exit;
  FAutomationWindow := AllocateHWnd(AutomationWndProc);
  SetWindowText(FAutomationWindow, PChar('NativeLensRestore.' + IntToStr(GetCurrentProcessId)));
end;

function TfrmRestore.HandleRequest(const ARequest: string): string;
var
  LValue: TJSONValue;
  LRequest, LAnswer, LEntry: TJSONObject;
  LId, LOp, LName, LText: string;
  LBox: TThemedTextBox;
  LList: TThemedVirtualList;
  LControl: TControl;
  LIndex, LStart, LLength: Integer;
  LOK: Boolean;
begin
  LValue := nil;
  LAnswer := TJSONObject.Create;
  try
    try
      ValidateRestoreJson(ARequest);
      LValue := TJSONObject.ParseJSONValue(ARequest);
      if not (LValue is TJSONObject) then raise ERestore.Create('Invalid request JSON');
      LRequest := TJSONObject(LValue);
      LId := JsonString(LRequest, 'id');
      if (Length(LId) = 0) or (Length(LId) > 128) then raise ERestore.Create('Invalid request id');
      LAnswer.AddPair('id', LId);
      LOp := JsonString(LRequest, 'op');
      LOK := True;
      if LOp = 'state' then LAnswer.AddPair('state', StateObject)
      else if LOp = 'control' then LAnswer.AddPair('control', ControlState(NamedControl(JsonString(LRequest, 'control')), -1, 0))
      else if LOp = 'list' then
      begin
        LList := ListControl(JsonString(LRequest, 'control'));
        LStart := JsonInt(LRequest, 'first');
        LLength := JsonInt(LRequest, 'count');
        if (LStart < 0) or (LLength < 1) or (LLength > 500) then raise ERestore.Create('Invalid list page');
        LAnswer.AddPair('control', ControlState(LList, LStart, LLength));
      end
      else
      begin
        if FBusy or ((Screen.ActiveForm <> nil) and (Screen.ActiveForm <> Self) and (fsModal in Screen.ActiveForm.FormState)) then
          raise ERestore.Create('Workspace is busy or a dialog is open');
        if LOp = 'set' then
        begin
          LName := JsonString(LRequest, 'control');
          LText := JsonString(LRequest, 'text');
          if (Length(LText) > 32767) or (Pos(#0, LText) <> 0) or (Pos(#13, LText) <> 0) or (Pos(#10, LText) <> 0) then raise ERestore.Create('Invalid input text');
          if SetInput(LName, LText) then
          begin
            LEntry := TJSONObject.Create;
            LAnswer.AddPair('input', LEntry);
            LEntry.AddPair('name', LName);
            LEntry.AddPair('text', LText);
          end
          else
          begin
            LBox := TextControl(LName);
            if LBox.ReadOnly or not LBox.Enabled then raise ERestore.Create('Text box is not editable');
            LBox.Text := LText;
            LAnswer.AddPair('control', ControlState(LBox, -1, 0));
          end;
        end
        else if LOp = 'textSelection' then
        begin
          LBox := TextControl(JsonString(LRequest, 'control'));
          LStart := JsonInt(LRequest, 'start');
          LLength := JsonInt(LRequest, 'length');
          if (LStart < 0) or (LLength < 0) or (LStart > Length(LBox.Text)) or (LLength > Length(LBox.Text) - LStart) then raise ERestore.Create('Selection outside text');
          LBox.Select(LStart, LLength);
          LAnswer.AddPair('control', ControlState(LBox, -1, 0));
        end
        else if LOp = 'select' then
        begin
          LList := ListControl(JsonString(LRequest, 'control'));
          LIndex := JsonInt(LRequest, 'index');
          if (LIndex < -1) or (LIndex >= LList.ItemCount) then raise ERestore.Create('Selection outside list');
          LList.SelectedIndex := LIndex;
          SelectionChanged(LList);
          LAnswer.AddPair('control', ControlState(LList, -1, 0));
        end
        else if LOp = 'scroll' then
        begin
          LList := ListControl(JsonString(LRequest, 'control'));
          LIndex := JsonInt(LRequest, 'top');
          if (LIndex < 0) or (LIndex >= LList.ItemCount) then raise ERestore.Create('Scroll outside list');
          LList.TopIndex := LIndex;
          LAnswer.AddPair('control', ControlState(LList, -1, 0));
        end
        else if LOp = 'hscroll' then
        begin
          LList := ListControl(JsonString(LRequest, 'control'));
          LIndex := JsonInt(LRequest, 'offset');
          if (LIndex < 0) or (LIndex > 100000) then raise ERestore.Create('Horizontal scroll outside range');
          TListAccess(LList).HorizontalOffset := LIndex;
          LAnswer.AddPair('control', ControlState(LList, -1, 0));
        end
        else if LOp = 'focus' then
        begin
          LControl := NamedControl(JsonString(LRequest, 'control'));
          if not (LControl is TWinControl) or not TWinControl(LControl).TabStop or not TWinControl(LControl).CanFocus then raise ERestore.Create('Control cannot receive focus');
          ActiveControl := TWinControl(LControl);
          if Active then TWinControl(LControl).SetFocus;
          LAnswer.AddPair('control', ControlState(LControl, -1, 0));
        end
        else if LOp = 'run' then
        begin
          LName := JsonString(LRequest, 'command');
          if not LName.StartsWith('restore.') then raise ERestore.Create('Only restoration commands are accepted');
          Inc(FScripted);
          try
            if not FCommands.Run(LName) then raise ERestore.Create('Command unavailable: ' + LName);
          finally
            Dec(FScripted);
          end;
          LOK := FLastOK;
          if not LOK then LAnswer.AddPair('error', FLastError);
          LAnswer.AddPair('state', StateObject);
        end
        else raise ERestore.Create('Unknown operation: ' + LOp);
      end;
      LAnswer.AddPair('ok', TJSONBool.Create(LOK));
    except
      on E: Exception do
      begin
        LAnswer.AddPair('ok', TJSONBool.Create(False));
        LAnswer.AddPair('error', E.Message);
      end;
    end;
    Result := LAnswer.ToJSON;
  finally
    LValue.Free;
    LAnswer.Free;
  end;
end;

procedure TfrmRestore.AutomationWndProc(var AMessage: TMessage);
var
  LData: PCopyDataStruct;
  LRequest, LAnswer: string;
begin
  if AMessage.Msg <> WM_COPYDATA then
  begin
    AMessage.Result := DefWindowProc(FAutomationWindow, AMessage.Msg, AMessage.WParam, AMessage.LParam);
    Exit;
  end;
  AMessage.Result := 0;
  LData := PCopyDataStruct(AMessage.LParam);
  if (LData = nil) or (LData.dwData <> AutomationMagic) or (LData.lpData = nil) or (LData.cbData = 0) or
    (LData.cbData > MaxRequestBytes) or ((LData.cbData mod SizeOf(Char)) <> 0) then Exit;
  try
    SetString(LRequest, PChar(LData.lpData), LData.cbData div SizeOf(Char));
    LAnswer := HandleRequest(LRequest);
    ForceDirectories(SnapshotFolder);
    TFile.WriteAllText(SnapshotFolder + 'restore-' + IntToStr(GetCurrentProcessId) + '.json', LAnswer, TEncoding.UTF8);
    AMessage.Result := 1;
  except
    // no exception may cross a window procedure
  end;
end;

end.
