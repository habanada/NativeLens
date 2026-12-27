// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Inspector;

// One window per process: identity, the reasons behind its risk score, modules,
// memory map, threads and ETW events, plus the actions that apply to a process.

interface

uses
  Winapi.Windows, Winapi.ShellAPI, System.SysUtils, System.Classes, System.Types, System.Math, System.StrUtils,
  System.Generics.Collections, System.UITypes,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.ComCtrls, Vcl.Clipbrd, Vcl.Menus,
  NimbusForms.Theming.Form, NativeLens.Refs, NativeLens.GUI.Follow, NativeLens.PeKind, NativeLens.GUI.KindCache,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.TextBox, NimbusForms.Controls.Button,
  NimbusForms.Controls.ComboBox, NimbusForms.Menus.PopupMenu, NimbusForms.Theming.Manager,
  NativeProcesses.Processes, NativeProcesses.Snapshots, NativeProcesses.Monitoring.Images,
  NativeProcesses.Monitoring.ImageSnapshots,
  NativeLens.Jobs, NativeLens.Modules, NativeLens.Memory, NativeLens.Heuristics,
  NativeLens.ProcInfo, NativeLens.Privileges, NativeLens.HexSource, NativeLens.PeExtras,
  NativeLens.Layout, NativeLens.Evidence, NativeLens.GUI.HexWindow, NativeLens.GUI.PeWindow,
  NativeLens.GUI.ListCopy;

type
  TInspectorData = record
    Info: TNativeProcessInfo;
    ImagePath: string;
    Details: TProcessDetails;
    Trust: TFileTrustInfo;
    Trusted: Boolean;
    Score: Integer;
    Findings: TArray<THeuristicFinding>;
    // Root first, ending with the parent of the process.
    Parents: TArray<string>;
  end;

  TInspectorActions = record
    Scan: TProc;
    OpenPe: TProc;
    Compare: TProc;
    // Live data owned by the main window, fetched when the inspector needs it.
    Descendants: TFunc<TArray<TNativeProcessIdentity>>;
    Threads: TFunc<TArray<TNativeThreadInfo>>;
    EtwLines: TFunc<TArray<string>>;
  end;

  TMapSummary = record
    Name: string;
    Regions: Integer;
    Bytes: UInt64;
    Note: string;
  end;

  TProcessString = record
    Address: UInt64;
    RegionBase: UInt64;
    RegionSize: UInt64;
    Protect: Cardinal;
    Unicode: Boolean;
    Text: string;
  end;

  TSearchHit = record
    Address: UInt64;
    RegionBase: UInt64;
    RegionSize: UInt64;
    Protect: Cardinal;
    Preview: string;
  end;

  TfrmInspector = class(TThemedModernForm)
    HeaderBox: TThemedTextBox;
    ActionPanel: TThemedPanel;
    ScanButton: TThemedButton;
    SuspendButton: TThemedButton;
    ResumeButton: TThemedButton;
    EndButton: TThemedButton;
    EndTreeButton: TThemedButton;
    PeButton: TThemedButton;
    CompareButton: TThemedButton;
    RefreshButton: TThemedButton;
    CopyButton: TThemedButton;
    StringsButton: TThemedButton;
    StatusLabel: TThemedLabel;
    InspectorTabs: TThemedTabControl;
    EvidenceSheet: TTabSheet;
    EvidenceList: TThemedVirtualList;
    ModulesSheet: TTabSheet;
    ModuleList: TThemedVirtualList;
    MemorySheet: TTabSheet;
    MemoryList: TThemedVirtualList;
    ThreadsSheet: TTabSheet;
    ThreadList: TThemedVirtualList;
    EtwSheet: TTabSheet;
    EtwList: TThemedVirtualList;
    SummarySheet: TTabSheet;
    SummaryList: TThemedVirtualList;
    StringsSheet: TTabSheet;
    StringList: TThemedVirtualList;
    SearchSheet: TTabSheet;
    SearchPanel: TThemedPanel;
    SearchBox: TThemedTextBox;
    SearchModeCombo: TThemedComboBox;
    ScopeCombo: TThemedComboBox;
    SearchRunButton: TThemedButton;
    SearchStatusLabel: TThemedLabel;
    SearchList: TThemedVirtualList;
    ModuleMenu: TThemedPopupMenu;
    MemoryMenu: TThemedPopupMenu;
    ThreadMenu: TThemedPopupMenu;
    StringMenu: TThemedPopupMenu;
    procedure FormCreate(Sender: TObject);
    procedure TabCommand(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormDestroy(Sender: TObject);
    procedure MemHexItemClick(Sender: TObject);
    procedure MemPeItemClick(Sender: TObject);
    procedure MemCopyItemClick(Sender: TObject);
    procedure ModHexItemClick(Sender: TObject);
    procedure ModCompareItemClick(Sender: TObject);
    procedure ModPeItemClick(Sender: TObject);
    procedure ModLocationItemClick(Sender: TObject);
    procedure ModCopyItemClick(Sender: TObject);
    procedure ThrHexItemClick(Sender: TObject);
    procedure ThrCopyItemClick(Sender: TObject);
    procedure StrHexItemClick(Sender: TObject);
    procedure StrCopyItemClick(Sender: TObject);
  private
    FHits: TArray<TSearchHit>;
    FSearchRunning: Boolean;
    FData: TInspectorData;
    FActions: TInspectorActions;
    FAlive: IAliveFlag;
    FModules: TModuleList;
    FMemory: TMemoryList;
    FThreads: TArray<TNativeThreadInfo>;
    FEtw: TArray<string>;
    FModuleView: TList<Integer>;
    FMemoryView: TList<Integer>;
    FModuleFilter: string;
    FMemoryFilter: string;
    FSummary: TArray<TMapSummary>;
    FStrings: TArray<TProcessString>;
    FStringView: TList<Integer>;
    FStringFilter: string;
    FStringsRunning: Boolean;
    procedure SetStatus(const AText: string);
    // a double click or Enter on a row takes you to what the row is about
    procedure EvidenceActivate(Sender: TObject; AIndex: Integer);
    procedure ModuleActivate(Sender: TObject; AIndex: Integer);
    procedure MemoryActivate(Sender: TObject; AIndex: Integer);
    procedure ThreadActivate(Sender: TObject; AIndex: Integer);
    procedure EtwActivate(Sender: TObject; AIndex: Integer);
    procedure FollowText(const AText: string; const APaths: array of string);
    function FollowHandlers: TFollowHandlers;
    function FindModuleRow(const AName: string): Integer;
    function BuildHeader: string;
    procedure LoadLive;
    procedure LiveLoaded(const AModules: TModuleList; const AModulesOk: Boolean; const AMemory: TMemoryList;
      const AMemoryOk: Boolean);
    procedure RebuildModules;
    procedure RebuildMemory;
    procedure PlainItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure MemoryItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure EvidenceItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure EvidenceText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure ModuleText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure MemoryText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure ThreadText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure EtwText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure ModuleFilter(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
    procedure MemoryFilter(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
    function StartModule(const AAddress: UInt64): string;
    procedure ScanClick(Sender: TObject);
    procedure SuspendClick(Sender: TObject);
    procedure ResumeClick(Sender: TObject);
    procedure EndClick(Sender: TObject);
    procedure EndTreeClick(Sender: TObject);
    procedure PeClick(Sender: TObject);
    procedure CompareClick(Sender: TObject);
    procedure RefreshClick(Sender: TObject);
    procedure CopyClick(Sender: TObject);
    procedure StringsClick(Sender: TObject);
    procedure SearchClick(Sender: TObject);
    procedure SearchDone(const AHits: TArray<TSearchHit>; const ABytes: UInt64; const ATruncated: Boolean);
    procedure SearchText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure SearchActivate(Sender: TObject; AIndex: Integer);
    function BuildPattern(const AText: string; const AMode: Integer; out APattern: TBytes;
      out AMask: TArray<Boolean>): Boolean;
    function RegionAround(const AAddress: UInt64; out ABase: UInt64; out ASize: Int64): Boolean;
    procedure OpenHexAt(const AAddress: UInt64; const ADisassemble: Boolean);
    procedure StringsDone(const AStrings: TArray<TProcessString>; const ATruncated: Boolean);
    procedure RebuildStringView;
    procedure BuildSummary;
    procedure SummaryItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure SummaryText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure StringText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure StringActivate(Sender: TObject; AIndex: Integer);
    procedure StringFilterRequested(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
  public
    procedure Setup(const AData: TInspectorData; const AActions: TInspectorActions);
  end;

function ShowInspector(const AData: TInspectorData; const AActions: TInspectorActions): TfrmInspector;

implementation

uses
  Vcl.ActnList, NativeLens.GUI.Commands,
  NativeLens.GUI.Dialogs;


{$R *.dfm}

const
  ThreadStates: array[0..9] of string = ('Initialized', 'Ready', 'Running', 'Standby', 'Terminated',
    'Waiting', 'Transition', 'DeferredReady', 'GateWait', 'WaitingForProcessInSwap');

function ShowInspector(const AData: TInspectorData; const AActions: TInspectorActions): TfrmInspector;
begin
  Result := TfrmInspector.Create(Application);
  Result.Setup(AData, AActions);
  Result.Show;
end;

function FileTimeText(const AFileTime: Int64): string;
var
  LFileTime, LLocal: TFileTime;
  LSystem: TSystemTime;
begin
  Result := '';
  if AFileTime = 0 then
    Exit;
  LFileTime.dwLowDateTime := Cardinal(AFileTime and $FFFFFFFF);
  LFileTime.dwHighDateTime := Cardinal(AFileTime shr 32);
  if FileTimeToLocalFileTime(LFileTime, LLocal) and FileTimeToSystemTime(LLocal, LSystem) then
    Result := Format('%.4d-%.2d-%.2d %.2d:%.2d:%.2d', [LSystem.wYear, LSystem.wMonth, LSystem.wDay,
      LSystem.wHour, LSystem.wMinute, LSystem.wSecond]);
end;

// a command of the tab: the tab whose title is the caption of the command (the titles of some tabs carry a count: "Threads (5)")
procedure TfrmInspector.TabCommand(Sender: TObject);
var
  I: Integer;
  LName: string;
begin
  LName := (Sender as TAction).Caption;
  for I := 0 to InspectorTabs.PageCount - 1 do
    if (InspectorTabs.Pages[I].Caption = LName) or StartsText(LName + ' (', InspectorTabs.Pages[I].Caption) then
    begin
      InspectorTabs.ActivePage := InspectorTabs.Pages[I];
      Exit;
    end;
end;

procedure TfrmInspector.FormCreate(Sender: TObject);
begin
  // the tabs by command, so that a keyboard and a test script can reach every tab (Ctrl+1 to Ctrl+8, and by name in the command list)
  with InstallLensCommands(Self) do
  begin
    Add('View', 'insp.tab_evidence', 'Evidence', 'Show the evidence tab', ShortCut(Ord('1'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_modules', 'Modules', 'Show the modules tab', ShortCut(Ord('2'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_memory', 'Memory', 'Show the memory tab', ShortCut(Ord('3'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_threads', 'Threads', 'Show the threads tab', ShortCut(Ord('4'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_etw', 'ETW', 'Show the ETW tab', ShortCut(Ord('5'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_summary', 'Map summary', 'Show the map summary tab', ShortCut(Ord('6'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_strings', 'Strings', 'Show the strings tab', ShortCut(Ord('7'), [ssCtrl]), TabCommand);
    Add('View', 'insp.tab_search', 'Memory search', 'Show the memory search tab', ShortCut(Ord('8'), [ssCtrl]), TabCommand);
  end;
  TListCopyHelper.Create(Self, [EvidenceList, ModuleList, MemoryList, ThreadList, EtwList, SummaryList,
    StringList, SearchList]).SetHandlers(FollowHandlers);
  FAlive := TAliveFlag.Create;
  FModuleView := TList<Integer>.Create;
  FMemoryView := TList<Integer>.Create;
  FStringView := TList<Integer>.Create;
  ScanButton.OnClick := ScanClick;
  StringsButton.OnClick := StringsClick;
  SummaryList.OnGetItem := SummaryItem;
  SummaryList.OnGetCellText := SummaryText;
  StringList.OnGetItem := PlainItem;
  StringList.OnGetCellText := StringText;
  StringList.OnItemActivate := StringActivate;
  StringList.OnFilterRequested := StringFilterRequested;
  SearchRunButton.OnClick := SearchClick;
  SearchBox.OnEnterPressed := SearchClick;
  SearchList.OnGetItem := PlainItem;
  SearchList.OnGetCellText := SearchText;
  SearchList.OnItemActivate := SearchActivate;

  SuspendButton.OnClick := SuspendClick;
  ResumeButton.OnClick := ResumeClick;
  EndButton.OnClick := EndClick;
  EndTreeButton.OnClick := EndTreeClick;
  PeButton.OnClick := PeClick;
  CompareButton.OnClick := CompareClick;
  RefreshButton.OnClick := RefreshClick;
  CopyButton.OnClick := CopyClick;
  EvidenceList.OnGetItem := EvidenceItem;
  EvidenceList.OnItemActivate := EvidenceActivate;
  ModuleList.OnItemActivate := ModuleActivate;
  MemoryList.OnItemActivate := MemoryActivate;
  ThreadList.OnItemActivate := ThreadActivate;
  EtwList.OnItemActivate := EtwActivate;
  EvidenceList.OnGetCellText := EvidenceText;
  ModuleList.OnGetItem := PlainItem;
  ModuleList.OnGetCellText := ModuleText;
  ModuleList.OnFilterRequested := ModuleFilter;
  MemoryList.OnGetItem := MemoryItem;
  MemoryList.OnGetCellText := MemoryText;
  MemoryList.OnFilterRequested := MemoryFilter;
  ThreadList.OnGetItem := PlainItem;
  ThreadList.OnGetCellText := ThreadText;
  EtwList.OnGetItem := PlainItem;
  EtwList.OnGetCellText := EtwText;
end;

procedure TfrmInspector.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Inspector', [EvidenceList, ModuleList, MemoryList, ThreadList, EtwList,
    SummaryList, StringList, SearchList], False);
end;

procedure TfrmInspector.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Inspector', [EvidenceList, ModuleList, MemoryList, ThreadList, EtwList,
    SummaryList, StringList, SearchList]);
  Action := caFree;
end;

procedure TfrmInspector.FormDestroy(Sender: TObject);
begin
  if FAlive <> nil then
    FAlive.Clear;
  FStringView.Free;
  FMemoryView.Free;
  FModuleView.Free;
end;

procedure TfrmInspector.SetStatus(const AText: string);
begin
  StatusLabel.Caption := AText;
end;

function TfrmInspector.BuildHeader: string;
var
  LLines: TStringList;
  LRisk, LParents: string;
  LKind: TPeKindInfo;
begin
  LLines := TStringList.Create;
  try
    LRisk := Format('risk %d %s', [FData.Score, HeuristicSeverityText(HeuristicScoreSeverity(FData.Score))]);
    LLines.Add(Format('%s   PID %d   %s%s', [FData.Info.ImageName, FData.Info.ProcessId, LRisk,
      IfThen(FData.Trusted, '   (trusted file)', '')]));
    LLines.Add('Image:     ' + IfThen(FData.ImagePath = '', '(not accessible)', FData.ImagePath));
    if (FData.ImagePath <> '') and FileExists(FData.ImagePath) then
    begin
      if not CachedKind(FData.ImagePath, LKind) then
        LKind := ComputeKind(FData.ImagePath);
      if LKind.Valid then
        LLines.Add('Kind:      ' + PeKindText(LKind) + IfThen(LKind.Evidence <> '', '   (' + LKind.Evidence + ')', ''));
    end;
    LLines.Add('Command:   ' + IfThen(FData.Details.CommandLine = '', '(not accessible)',
      FData.Details.CommandLine));
    LLines.Add(Format('User:      %s   integrity %s   elevated %s   session %d   started %s',
      [IfThen(FData.Details.UserName = '', '?', FData.Details.UserName),
       IfThen(FData.Details.Integrity = '', '?', FData.Details.Integrity),
       IfThen(FData.Details.Elevated, 'yes', 'no'), FData.Info.SessionId,
       FileTimeText(FData.Info.CreateTime)]));
    if FData.Trust.Checked then
      LLines.Add('Signature: ' + IfThen(FData.Trust.Signer = '', FData.Trust.Verdict,
        FData.Trust.Signer + ' (' + FData.Trust.Verdict + ')'))
    else
      LLines.Add('Signature: checking...');
    LLines.Add('SHA-256:   ' + IfThen(FData.Trust.Sha256 = '', '(not computed)', FData.Trust.Sha256));
    LParents := '';
    if Length(FData.Parents) > 0 then
      LParents := string.Join('  >  ', FData.Parents) + '  >  ';
    LLines.Add('Chain:     ' + LParents + FData.Info.ImageName);
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

procedure TfrmInspector.Setup(const AData: TInspectorData; const AActions: TInspectorActions);
begin
  FData := AData;
  FActions := AActions;
  Caption := Format('%s (PID %d)', [FData.Info.ImageName, FData.Info.ProcessId]);
  HeaderBox.Text := BuildHeader;
  EvidenceList.ItemCount := Length(FData.Findings);
  EvidenceList.RefreshData;
  EvidenceSheet.Caption := Format('Evidence (%d)', [Length(FData.Findings)]);
  if Assigned(FActions.Threads) then
    FThreads := FActions.Threads();
  ThreadList.ItemCount := Length(FThreads);
  ThreadList.RefreshData;
  ThreadsSheet.Caption := Format('Threads (%d)', [Length(FThreads)]);
  if Assigned(FActions.EtwLines) then
    FEtw := FActions.EtwLines();
  EtwList.ItemCount := Length(FEtw);
  EtwList.RefreshData;
  EtwSheet.Caption := Format('ETW (%d)', [Length(FEtw)]);
  LoadLive;
end;

// Modules and the memory map are read on a worker thread; the window may be gone
// by the time they arrive, which the alive flag takes care of.
procedure TfrmInspector.LoadLive;
var
  LAlive: IAliveFlag;
  LIdentity: TNativeProcessIdentity;
begin
  SetStatus('Reading modules and memory...');
  LAlive := FAlive;
  LIdentity.ProcessId := FData.Info.ProcessId;
  LIdentity.CreateTime := FData.Info.CreateTime;
  TThread.CreateAnonymousThread(
    procedure
    var
      LSource: INativeImageSnapshotSource;
      LModules: TModuleList;
      LMemory: TMemoryList;
      LMessage: string;
      LModulesOk, LMemoryOk: Boolean;
    begin
      LModules := nil;
      LMemory := nil;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        LModulesOk := LSource.TryCaptureProcess(LIdentity, LModules);
      except
        LModulesOk := False;
      end;
      try
        LMemoryOk := CaptureMemoryMap(LIdentity, nil, LMemory, LMessage);
      except
        LMemoryOk := False;
      end;
      System.Classes.TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            LiveLoaded(LModules, LModulesOk, LMemory, LMemoryOk);
        end);
    end).Start;
end;

procedure TfrmInspector.LiveLoaded(const AModules: TModuleList; const AModulesOk: Boolean;
  const AMemory: TMemoryList; const AMemoryOk: Boolean);
begin
  if AModulesOk then
    FModules := AModules
  else
    FModules := nil;
  if AMemoryOk then
    FMemory := AMemory
  else
    FMemory := nil;
  RebuildModules;
  RebuildMemory;
  ThreadList.RefreshData;
  SetStatus(IfThen(AModulesOk and AMemoryOk, '', 'Some data is not accessible (run as administrator?)'));
end;

procedure TfrmInspector.RebuildModules;
var
  I: Integer;
begin
  FModuleView.Clear;
  for I := 0 to High(FModules) do
    if (FModuleFilter = '') or ContainsText(FModules[I].ImageName, FModuleFilter) or
      ContainsText(IntToHex(FModules[I].BaseAddress, 1), FModuleFilter) then
      FModuleView.Add(I);
  ModuleList.ItemCount := FModuleView.Count;
  ModuleList.RefreshData;
  ModulesSheet.Caption := Format('Modules (%d)', [Length(FModules)]);
end;

procedure TfrmInspector.RebuildMemory;
var
  I, LFlagged: Integer;
begin
  FMemoryView.Clear;
  LFlagged := 0;
  for I := 0 to High(FMemory) do
  begin
    if FMemory[I].Flag <> mfNone then
      Inc(LFlagged);
    if (FMemoryFilter = '') or ContainsText(FMemory[I].MappedName, FMemoryFilter) or
      ContainsText(IntToHex(FMemory[I].BaseAddress, 1), FMemoryFilter) or
      ContainsText(MemoryProtectText(FMemory[I].Protect), FMemoryFilter) or
      ContainsText(MemoryRowFlagText(FMemory[I]), FMemoryFilter) then
      FMemoryView.Add(I);
  end;
  MemoryList.ItemCount := FMemoryView.Count;
  MemoryList.RefreshData;
  MemorySheet.Caption := Format('Memory (%d, %d flagged)', [Length(FMemory), LFlagged]);
  BuildSummary;
end;

// Groups the committed regions by what they are; reserved space is listed apart.
procedure TfrmInspector.BuildSummary;
const
  MemCommit = $1000;
  MemReserve = $2000;
  MemPrivate = $20000;
  MemMapped = $40000;
  MemImage = $1000000;
  Names: array[0..8] of string = ('Image, executable', 'Image, data', 'Mapped file', 'Mapped, no file',
    'Private, read/write', 'Private, executable', 'Private, read/write/execute', 'Other committed',
    'Reserved (not committed)');
  Notes: array[0..8] of string = ('Code of loaded modules', 'Data sections of loaded modules',
    'Memory-mapped files', 'Executable mapped memory without a file is a typical implant shape',
    'Heaps and stacks', 'Executable private memory: JIT code or injected code',
    'RWX private memory is rare in normal programs', '', '');
var
  LRow: TMemoryRow;
  LSlot: Integer;
begin
  SetLength(FSummary, Length(Names));
  for LSlot := 0 to High(Names) do
  begin
    FSummary[LSlot].Name := Names[LSlot];
    FSummary[LSlot].Note := Notes[LSlot];
    FSummary[LSlot].Regions := 0;
    FSummary[LSlot].Bytes := 0;
  end;
  for LRow in FMemory do
  begin
    if LRow.State = MemReserve then
      LSlot := 8
    else if LRow.State <> MemCommit then
      Continue
    else if LRow.MemType = MemImage then
      LSlot := IfThen((LRow.Protect and $F0) <> 0, 0, 1)
    else if LRow.MemType = MemMapped then
      LSlot := IfThen(LRow.MappedName <> '', 2, 3)
    else if LRow.MemType = MemPrivate then
    begin
      if (LRow.Protect and $FF) = $40 then
        LSlot := 6
      else if (LRow.Protect and $F0) <> 0 then
        LSlot := 5
      else
        LSlot := 4;
    end
    else
      LSlot := 7;
    Inc(FSummary[LSlot].Regions);
    Inc(FSummary[LSlot].Bytes, LRow.RegionSize);
  end;
  SummaryList.ItemCount := Length(FSummary);
  SummaryList.RefreshData;
end;

procedure TfrmInspector.SummaryItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  PlainItem(Sender, AIndex, AItem);
  if (AIndex in [3, 6]) and (AIndex < Length(FSummary)) and (FSummary[AIndex].Regions > 0) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end;
end;

procedure TfrmInspector.SummaryText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FSummary)) then
    Exit;
  case AColumn.Tag of
    0: AText := FSummary[ARowIndex].Name;
    1: AText := IntToStr(FSummary[ARowIndex].Regions);
    2: AText := Format('%.1f MB', [FSummary[ARowIndex].Bytes / (1024 * 1024)]);
    3: AText := FSummary[ARowIndex].Note;
  end;
end;

// Strings of private and unnamed mapped memory: where injected payloads, URLs
// and commands show up. Read on a worker, capped so a huge process stays responsive.
procedure TfrmInspector.StringsClick(Sender: TObject);
const
  MaxTotal = 128 * 1024 * 1024;
  MaxRegion = 16 * 1024 * 1024;
  MaxResults = 50000;
var
  LRegions: TMemoryList;
  LAlive: IAliveFlag;
  LPid: Cardinal;
begin
  if FStringsRunning then
    Exit;
  if Length(FMemory) = 0 then
  begin
    SetStatus('The memory map is not loaded');
    Exit;
  end;
  FStringsRunning := True;
  SetStatus('Reading strings from private memory...');
  LRegions := FMemory;
  LAlive := FAlive;
  LPid := Cardinal(FData.Info.ProcessId);
  TThread.CreateAnonymousThread(
    procedure
    var
      LList: TList<TProcessString>;
      LRegion: TMemoryRow;
      LBuffer: TBytes;
      LFound: TArray<TFoundString>;
      LItem: TProcessString;
      LSource: TProcessMemorySource;
      LTotal: UInt64;
      LTruncated: Boolean;
      I: Integer;
    begin
      LList := TList<TProcessString>.Create;
      LTotal := 0;
      LTruncated := False;
      try
        for LRegion in LRegions do
        begin
          if not LAlive.IsAlive then
            Break;
          if (LRegion.State <> $1000) or ((LRegion.Protect and $101) <> 0) or (LRegion.Protect = 0) then
            Continue;
          if not ((LRegion.MemType = $20000) or ((LRegion.MemType = $40000) and (LRegion.MappedName = ''))) then
            Continue;
          if (LRegion.RegionSize = 0) or (LRegion.RegionSize > MaxRegion) then
            Continue;
          if LTotal + LRegion.RegionSize > MaxTotal then
          begin
            LTruncated := True;
            Break;
          end;
          Inc(LTotal, LRegion.RegionSize);
          try
            LSource := TProcessMemorySource.Create(LPid, LRegion.BaseAddress, Int64(LRegion.RegionSize));
            try
              SetLength(LBuffer, Integer(LRegion.RegionSize));
              LSource.Read(0, LBuffer, Integer(LRegion.RegionSize));
            finally
              LSource.Free;
            end;
          except
            Continue;
          end;
          LFound := ExtractStrings(LBuffer, 6, 2000);
          for I := 0 to High(LFound) do
          begin
            LItem.Address := LRegion.BaseAddress + UInt64(LFound[I].Offset);
            LItem.RegionBase := LRegion.BaseAddress;
            LItem.RegionSize := LRegion.RegionSize;
            LItem.Protect := LRegion.Protect;
            LItem.Unicode := LFound[I].Unicode;
            LItem.Text := LFound[I].Text;
            LList.Add(LItem);
          end;
          if LList.Count >= MaxResults then
          begin
            LTruncated := True;
            Break;
          end;
        end;
        System.Classes.TThread.Queue(nil,
          procedure
          begin
            if LAlive.IsAlive then
              StringsDone(LList.ToArray, LTruncated);
          end);
      finally
        LList.Free;
      end;
    end).Start;
end;

procedure TfrmInspector.StringsDone(const AStrings: TArray<TProcessString>; const ATruncated: Boolean);
begin
  FStringsRunning := False;
  FStrings := AStrings;
  RebuildStringView;
  InspectorTabs.ActivePage := StringsSheet;
  SetStatus(Format('%d strings%s', [Length(FStrings), IfThen(ATruncated, ' (limit reached)', '')]));
end;

procedure TfrmInspector.RebuildStringView;
var
  I: Integer;
begin
  FStringView.Clear;
  for I := 0 to High(FStrings) do
    if (FStringFilter = '') or ContainsText(FStrings[I].Text, FStringFilter) then
      FStringView.Add(I);
  StringList.ItemCount := FStringView.Count;
  StringList.RefreshData;
  StringsSheet.Caption := Format('Strings (%d)', [Length(FStrings)]);
end;

procedure TfrmInspector.StringFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FStringFilter := Trim(AFilterText);
  RebuildStringView;
  AItemCount := FStringView.Count;
end;

procedure TfrmInspector.StringText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
var
  LString: TProcessString;
begin
  if (ARowIndex < 0) or (ARowIndex >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LString.Address, 16);
    1: AText := IfThen(LString.Unicode, 'UTF-16', 'ASCII');
    2: AText := MemoryProtectText(LString.Protect);
    3: AText := LString.Text;
  end;
end;

procedure TfrmInspector.StringActivate(Sender: TObject; AIndex: Integer);
var
  LString: TProcessString;
begin
  if (AIndex < 0) or (AIndex >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[AIndex]];
  ShowHexMemoryWindow(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime, LString.RegionBase,
    Int64(LString.RegionSize), Format('%s (PID %d) region 0x%s', [FData.Info.ImageName,
    FData.Info.ProcessId, IntToHex(LString.RegionBase, 1)]), Int64(LString.Address - LString.RegionBase));
end;

{ ---------------------------------------------------------------- memory search }

function TfrmInspector.BuildPattern(const AText: string; const AMode: Integer; out APattern: TBytes;
  out AMask: TArray<Boolean>): Boolean;
var
  LTokens: TArray<string>;
  LToken: string;
  LValue, I: Integer;
begin
  Result := False;
  APattern := nil;
  AMask := nil;
  if AText = '' then
    Exit;
  case AMode of
    0: APattern := TEncoding.ANSI.GetBytes(AText);
    1: APattern := TEncoding.Unicode.GetBytes(AText);
  else
    begin
      LTokens := Trim(AText).Split([' '], TStringSplitOptions.ExcludeEmpty);
      SetLength(APattern, Length(LTokens));
      SetLength(AMask, Length(LTokens));
      for I := 0 to High(LTokens) do
      begin
        LToken := LTokens[I];
        if (LToken = '?') or (LToken = '??') then
          AMask[I] := False
        else if (Length(LToken) = 2) and TryStrToInt('$' + LToken, LValue) then
        begin
          APattern[I] := Byte(LValue);
          AMask[I] := True;
        end
        else
          Exit;
      end;
    end;
  end;
  if AMode in [0, 1] then
  begin
    SetLength(AMask, Length(APattern));
    for I := 0 to High(AMask) do
      AMask[I] := True;
  end;
  Result := (Length(APattern) > 0) and (Length(APattern) <= 4096);
end;

// Reads every readable region of the chosen scope on a worker and looks for the pattern.
procedure TfrmInspector.SearchClick(Sender: TObject);
const
  Chunk = 4 * 1024 * 1024;
  MaxHits = 5000;
var
  LPattern: TBytes;
  LMask: TArray<Boolean>;
  LRegions: TMemoryList;
  LAlive: IAliveFlag;
  LPid: Cardinal;
  LScope: Integer;
begin
  if FSearchRunning then
    Exit;
  if Length(FMemory) = 0 then
  begin
    SearchStatusLabel.Caption := 'The memory map is not loaded yet';
    Exit;
  end;
  if not BuildPattern(Trim(SearchBox.Text), SearchModeCombo.ItemIndex, LPattern, LMask) then
  begin
    SearchStatusLabel.Caption := 'Enter text or hex bytes (use ?? for any byte)';
    Exit;
  end;
  FSearchRunning := True;
  SearchStatusLabel.Caption := 'Searching...';
  LRegions := FMemory;
  LAlive := FAlive;
  LPid := Cardinal(FData.Info.ProcessId);
  LScope := ScopeCombo.ItemIndex;
  TThread.CreateAnonymousThread(
    procedure
    var
      LList: TList<TSearchHit>;
      LRegion: TMemoryRow;
      LSource: TProcessMemorySource;
      LBuffer: TBytes;
      LHit: TSearchHit;
      LPos: Int64;
      LRead, I, J, LLast, LPreview: Integer;
      LTotal: UInt64;
      LTruncated, LOk: Boolean;
      LText: string;
    begin
      LList := TList<TSearchHit>.Create;
      LTotal := 0;
      LTruncated := False;
      try
        for LRegion in LRegions do
        begin
          if not LAlive.IsAlive then
            Break;
          if (LRegion.State <> $1000) or ((LRegion.Protect and $101) <> 0) or (LRegion.Protect = 0) then
            Continue;
          if (LScope = 0) and not ((LRegion.MemType = $20000) or
            ((LRegion.MemType = $40000) and (LRegion.MappedName = ''))) then
            Continue;
          if LRegion.RegionSize = 0 then
            Continue;
          try
            LSource := TProcessMemorySource.Create(LPid, LRegion.BaseAddress, Int64(LRegion.RegionSize));
          except
            Continue;
          end;
          try
            LPos := 0;
            while LPos < Int64(LRegion.RegionSize) do
            begin
              LRead := Integer(Min(Int64(Chunk) + Length(LPattern) - 1, Int64(LRegion.RegionSize) - LPos));
              SetLength(LBuffer, LRead);
              LSource.Read(LPos, LBuffer, LRead);
              Inc(LTotal, UInt64(LRead));
              LLast := LRead - Length(LPattern);
              for I := 0 to LLast do
              begin
                if (I >= Chunk) then
                  Break;
                if LMask[0] and (LBuffer[I] <> LPattern[0]) then
                  Continue;
                LOk := True;
                for J := 1 to High(LPattern) do
                  if LMask[J] and (LBuffer[I + J] <> LPattern[J]) then
                  begin
                    LOk := False;
                    Break;
                  end;
                if not LOk then
                  Continue;
                LHit.Address := LRegion.BaseAddress + UInt64(LPos + I);
                LHit.RegionBase := LRegion.BaseAddress;
                LHit.RegionSize := LRegion.RegionSize;
                LHit.Protect := LRegion.Protect;
                LPreview := Min(24, LRead - I);
                LText := '';
                for J := 0 to LPreview - 1 do
                  LText := LText + IntToHex(LBuffer[I + J], 2) + ' ';
                LText := LText + ' ';
                for J := 0 to LPreview - 1 do
                  if (LBuffer[I + J] >= $20) and (LBuffer[I + J] <= $7E) then
                    LText := LText + Char(LBuffer[I + J])
                  else
                    LText := LText + '.';
                LHit.Preview := LText;
                LList.Add(LHit);
                if LList.Count >= MaxHits then
                begin
                  LTruncated := True;
                  Break;
                end;
              end;
              if LTruncated then
                Break;
              Inc(LPos, Chunk);
            end;
          finally
            LSource.Free;
          end;
          if LTruncated then
            Break;
        end;
        System.Classes.TThread.Queue(nil,
          procedure
          begin
            if LAlive.IsAlive then
              SearchDone(LList.ToArray, LTotal, LTruncated);
          end);
      finally
        LList.Free;
      end;
    end).Start;
end;

procedure TfrmInspector.SearchDone(const AHits: TArray<TSearchHit>; const ABytes: UInt64;
  const ATruncated: Boolean);
begin
  FSearchRunning := False;
  FHits := AHits;
  SearchList.ItemCount := Length(FHits);
  SearchList.RefreshData;
  SearchSheet.Caption := Format('Memory search (%d)', [Length(FHits)]);
  SearchStatusLabel.Caption := Format('%d match(es) in %.0f MB%s', [Length(FHits), ABytes / (1024 * 1024),
    IfThen(ATruncated, ' (limit reached)', '')]);
end;

procedure TfrmInspector.SearchText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FHits)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FHits[ARowIndex].Address, 16);
    1: AText := MemoryProtectText(FHits[ARowIndex].Protect);
    2: AText := FHits[ARowIndex].Preview;
  end;
end;

procedure TfrmInspector.SearchActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FHits)) then
    ShowHexMemoryWindow(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime, FHits[AIndex].RegionBase,
      Int64(FHits[AIndex].RegionSize), Format('%s (PID %d) region 0x%s', [FData.Info.ImageName,
      FData.Info.ProcessId, IntToHex(FHits[AIndex].RegionBase, 1)]),
      Int64(FHits[AIndex].Address - FHits[AIndex].RegionBase));
end;

{ ---------------------------------------------------------------- context menu actions }

function TfrmInspector.RegionAround(const AAddress: UInt64; out ABase: UInt64; out ASize: Int64): Boolean;
var
  LProcess: THandle;
  LInfo: TMemoryBasicInformation;
begin
  Result := False;
  LProcess := OpenProcess(PROCESS_QUERY_INFORMATION, False, Cardinal(FData.Info.ProcessId));
  if LProcess = 0 then
    Exit;
  try
    if (VirtualQueryEx(LProcess, Pointer(NativeUInt(AAddress)), LInfo, SizeOf(LInfo)) <> 0) and
      (LInfo.State = $1000) then
    begin
      ABase := UInt64(NativeUInt(LInfo.BaseAddress));
      ASize := Int64(LInfo.RegionSize);
      Result := True;
    end;
  finally
    CloseHandle(LProcess);
  end;
end;

procedure TfrmInspector.OpenHexAt(const AAddress: UInt64; const ADisassemble: Boolean);
var
  LBase: UInt64;
  LSize: Int64;
  LWindow: TfrmHex;
begin
  if not RegionAround(AAddress, LBase, LSize) then
  begin
    SetStatus('That address is not in committed memory');
    Exit;
  end;
  LWindow := ShowHexMemoryWindow(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime, LBase, LSize,
    Format('%s (PID %d) 0x%s', [FData.Info.ImageName, FData.Info.ProcessId, IntToHex(AAddress, 1)]),
    Int64(AAddress - LBase));
  if (LWindow <> nil) and ADisassemble then
    LWindow.DisassembleAtCursor;
end;

procedure TfrmInspector.MemHexItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := MemoryList.SelectedIndex;
  if (LRow < 0) or (LRow >= FMemoryView.Count) then
    Exit;
  ShowHexMemoryWindow(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime,
    FMemory[FMemoryView[LRow]].BaseAddress, Int64(FMemory[FMemoryView[LRow]].RegionSize),
    Format('%s (PID %d) region 0x%s', [FData.Info.ImageName, FData.Info.ProcessId,
    IntToHex(FMemory[FMemoryView[LRow]].BaseAddress, 1)]));
end;

procedure TfrmInspector.MemPeItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := MemoryList.SelectedIndex;
  if (LRow < 0) or (LRow >= FMemoryView.Count) then
    Exit;
  ShowPeMemoryWindow(Cardinal(FData.Info.ProcessId), FMemory[FMemoryView[LRow]].BaseAddress, '',
    Format('region 0x%s (PID %d)', [IntToHex(FMemory[FMemoryView[LRow]].BaseAddress, 1), FData.Info.ProcessId]),
    MakeEvidenceKey(FData.Info.ProcessId, FData.Info.CreateTime));
end;

procedure TfrmInspector.MemCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := MemoryList.SelectedIndex;
  if (LRow >= 0) and (LRow < FMemoryView.Count) then
    Clipboard.AsText := '0x' + IntToHex(FMemory[FMemoryView[LRow]].BaseAddress, 16);
end;

procedure TfrmInspector.ModHexItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  if (LRow < 0) or (LRow >= FModuleView.Count) then
    Exit;
  ShowHexMemoryWindow(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime,
    UInt64(FModules[FModuleView[LRow]].BaseAddress), Int64(FModules[FModuleView[LRow]].ImageSize),
    ExtractFileName(FModules[FModuleView[LRow]].ImageName));
end;

procedure TfrmInspector.ModCompareItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  if (LRow < 0) or (LRow >= FModuleView.Count) then
    Exit;
  ShowPeMemoryWindow(Cardinal(FData.Info.ProcessId), UInt64(FModules[FModuleView[LRow]].BaseAddress),
    FModules[FModuleView[LRow]].ImageName, Format('%s (PID %d)',
    [ExtractFileName(FModules[FModuleView[LRow]].ImageName), FData.Info.ProcessId]),
    MakeEvidenceKey(FData.Info.ProcessId, FData.Info.CreateTime));
end;

procedure TfrmInspector.ModPeItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  if (LRow >= 0) and (LRow < FModuleView.Count) then
    ShowPeWindow(FModules[FModuleView[LRow]].ImageName);
end;

procedure TfrmInspector.ModLocationItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  if (LRow >= 0) and (LRow < FModuleView.Count) then
    ShellExecute(0, 'open', 'explorer.exe', PChar('/select,"' + FModules[FModuleView[LRow]].ImageName + '"'),
      nil, SW_SHOWNORMAL);
end;

procedure TfrmInspector.ModCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  if (LRow >= 0) and (LRow < FModuleView.Count) then
    Clipboard.AsText := FModules[FModuleView[LRow]].ImageName;
end;

procedure TfrmInspector.ThrHexItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ThreadList.SelectedIndex;
  if (LRow >= 0) and (LRow < Length(FThreads)) then
    OpenHexAt(UInt64(FThreads[LRow].StartAddress), (Sender is TMenuItem) and (TMenuItem(Sender).Tag = 2));
end;

procedure TfrmInspector.ThrCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ThreadList.SelectedIndex;
  if (LRow >= 0) and (LRow < Length(FThreads)) then
    Clipboard.AsText := '0x' + IntToHex(UInt64(FThreads[LRow].StartAddress), 16);
end;

procedure TfrmInspector.StrHexItemClick(Sender: TObject);
begin
  StringActivate(Sender, StringList.SelectedIndex);
end;

procedure TfrmInspector.StrCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := StringList.SelectedIndex;
  if (LRow < 0) or (LRow >= FStringView.Count) or not (Sender is TMenuItem) then
    Exit;
  if TMenuItem(Sender).Tag = 1 then
    Clipboard.AsText := FStrings[FStringView[LRow]].Text
  else
    Clipboard.AsText := '0x' + IntToHex(FStrings[FStringView[LRow]].Address, 16);
end;

procedure TfrmInspector.ModuleFilter(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
begin
  FModuleFilter := Trim(AFilterText);
  RebuildModules;
  AItemCount := FModuleView.Count;
end;

procedure TfrmInspector.MemoryFilter(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
begin
  FMemoryFilter := Trim(AFilterText);
  RebuildMemory;
  AItemCount := FMemoryView.Count;
end;

procedure TfrmInspector.PlainItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmInspector.MemoryItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  PlainItem(Sender, AIndex, AItem);
  if (AIndex >= 0) and (AIndex < FMemoryView.Count) and
    IsSuspiciousRegion(FMemory[FMemoryView[AIndex]]) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end;
end;

function TfrmInspector.FindModuleRow(const AName: string): Integer;
var
  I: Integer;
begin
  for I := 0 to FModuleView.Count - 1 do
    if SameText(ExtractFileName(FModules[FModuleView[I]].ImageName), ExtractFileName(AName)) then
      Exit(I);
  Result := -1;
end;

// what the places in a text mean here: an address is in the memory of this process, a file opens in the PE window, a module is shown in the module list
function TfrmInspector.FollowHandlers: TFollowHandlers;
begin
  Result := Default(TFollowHandlers);
  Result.OnAddress := procedure(AAddress: UInt64; ADisassemble: Boolean)
    begin
      OpenHexAt(AAddress, ADisassemble);
    end;
  Result.OnPath := procedure(const APath: string)
    begin
      if FileExists(APath) then
        ShowPeWindow(APath)
      else
        SetStatus('That file does not exist (any more): ' + APath);
    end;
  Result.OnModule := procedure(const AName: string)
    var
      LRow: Integer;
    begin
      LRow := FindModuleRow(AName);
      if LRow < 0 then
        SetStatus('That module is not loaded in this process: ' + AName)
      else
      begin
        InspectorTabs.ActivePage := ModulesSheet;
        ModuleList.SelectedIndex := LRow;
      end;
    end;
end;

procedure TfrmInspector.FollowText(const AText: string; const APaths: array of string);
begin
  if FollowReferences(Self, AText, APaths, FollowHandlers) = 0 then
    SetStatus('There is nothing in this row to open');
end;

procedure TfrmInspector.EvidenceActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= Length(FData.Findings)) then
    Exit;
  // the scan findings of a process are in the Scans tab of the main window
  if StartsText('scan-', FData.Findings[AIndex].RuleId) and Assigned(ShowScanForProcess) and
     (Length(ExtractRefs(FData.Findings[AIndex].Text)) = 0) and (Length(FData.Findings[AIndex].Paths) = 0) then
  begin
    ShowScanForProcess(Cardinal(FData.Info.ProcessId), FData.Info.CreateTime);
    Exit;
  end;
  FollowText(FData.Findings[AIndex].Text, FData.Findings[AIndex].Paths);
end;

procedure TfrmInspector.ModuleActivate(Sender: TObject; AIndex: Integer);
begin
  // the module in the PE window (the file), or its memory when there is no file
  if (AIndex < 0) or (AIndex >= FModuleView.Count) then
    Exit;
  if FileExists(FModules[FModuleView[AIndex]].ImageName) and (GetKeyState(VK_SHIFT) >= 0) then
    ModPeItemClick(nil)
  else
    ModHexItemClick(nil);
end;

procedure TfrmInspector.MemoryActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < FMemoryView.Count) then
    MemHexItemClick(nil);
end;

procedure TfrmInspector.ThreadActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FThreads)) then
    OpenHexAt(UInt64(FThreads[AIndex].StartAddress), GetKeyState(VK_SHIFT) < 0);
end;

procedure TfrmInspector.EtwActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FEtw)) then
    FollowText(FEtw[AIndex], []);
end;

procedure TfrmInspector.EvidenceItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  PlainItem(Sender, AIndex, AItem);
  if (AIndex >= 0) and (AIndex < Length(FData.Findings)) then
    case FData.Findings[AIndex].Severity of
      hsHigh:
        begin
          AItem.StatusColor := TColor($003C3CE0);
          AItem.AccentColor := TColor($003C3CE0);
        end;
      hsMedium:
        begin
          AItem.StatusColor := TColor($0000A5FF);
          AItem.AccentColor := TColor($0000A5FF);
        end;
    end;
end;

procedure TfrmInspector.EvidenceText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FData.Findings)) then
    Exit;
  case AColumn.Tag of
    0: AText := HeuristicSeverityText(FData.Findings[ARowIndex].Severity);
    1: AText := IntToStr(FData.Findings[ARowIndex].Score);
    2: AText := FData.Findings[ARowIndex].RuleId;
    3: AText := FData.Findings[ARowIndex].Text;
  end;
end;

procedure TfrmInspector.ModuleText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= FModuleView.Count) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FModules[FModuleView[ARowIndex]].BaseAddress, 16);
    1: AText := UIntToStr(FModules[FModuleView[ARowIndex]].ImageSize);
    2: AText := FModules[FModuleView[ARowIndex]].ImageName;
  end;
end;

procedure TfrmInspector.MemoryText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: TMemoryRow;
begin
  if (ARowIndex < 0) or (ARowIndex >= FMemoryView.Count) then
    Exit;
  LRow := FMemory[FMemoryView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LRow.BaseAddress, 16);
    1: AText := UIntToStr(LRow.RegionSize);
    2: AText := MemoryStateText(LRow.State);
    3: AText := MemoryTypeText(LRow.MemType);
    4: AText := MemoryProtectText(LRow.Protect);
    5: AText := LRow.MappedName;
    6: AText := MemoryRowFlagText(LRow);
  end;
end;

function TfrmInspector.StartModule(const AAddress: UInt64): string;
var
  I: Integer;
begin
  for I := 0 to High(FModules) do
    if (AAddress >= UInt64(FModules[I].BaseAddress)) and
      (AAddress < UInt64(FModules[I].BaseAddress) + UInt64(FModules[I].ImageSize)) then
      Exit(Format('%s+0x%x', [ExtractFileName(FModules[I].ImageName),
        AAddress - UInt64(FModules[I].BaseAddress)]));
  if Length(FModules) = 0 then
    Result := ''
  else if AAddress = 0 then
    Result := '(start address not available)'
  else
    Result := '(no module - unbacked)';
end;

procedure TfrmInspector.ThreadText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FThreads)) then
    Exit;
  case AColumn.Tag of
    0: AText := UIntToStr(FThreads[ARowIndex].ThreadId);
    1: AText := '0x' + IntToHex(UInt64(FThreads[ARowIndex].StartAddress), 16);
    2: AText := StartModule(UInt64(FThreads[ARowIndex].StartAddress));
    3:
      if FThreads[ARowIndex].State <= High(ThreadStates) then
        AText := ThreadStates[FThreads[ARowIndex].State]
      else
        AText := IntToStr(FThreads[ARowIndex].State);
  end;
end;

procedure TfrmInspector.EtwText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex >= 0) and (ARowIndex < Length(FEtw)) then
    AText := FEtw[ARowIndex];
end;

{ ---------------------------------------------------------------- actions }

procedure TfrmInspector.ScanClick(Sender: TObject);
begin
  if Assigned(FActions.Scan) then
  begin
    FActions.Scan();
    SetStatus('Scan queued; the result appears in the evidence and in the Scans tab');
  end;
end;

procedure TfrmInspector.SuspendClick(Sender: TObject);
var
  LError: string;
begin
  if SuspendProcessById(FData.Info.ProcessId, FData.Info.CreateTime, LError) then
    SetStatus('Process suspended')
  else
    SetStatus('Suspend failed: ' + LError);
end;

procedure TfrmInspector.ResumeClick(Sender: TObject);
var
  LError: string;
begin
  if ResumeProcessById(FData.Info.ProcessId, FData.Info.CreateTime, LError) then
    SetStatus('Process resumed')
  else
    SetStatus('Resume failed: ' + LError);
end;

procedure TfrmInspector.EndClick(Sender: TObject);
var
  LError: string;
begin
  if (FData.Info.ProcessId <= 4) or (FData.Info.ProcessId = GetCurrentProcessId) then
  begin
    SetStatus('This process cannot be ended from here');
    Exit;
  end;
  if LensMessageBox(Handle, PChar(Format('End %s (PID %d)?'#13#10'Unsaved data in that process is lost.',
    [FData.Info.ImageName, FData.Info.ProcessId])), 'NativeLens', MB_YESNO or MB_ICONWARNING or
    MB_DEFBUTTON2) <> IDYES then
    Exit;
  if TerminateProcessById(FData.Info.ProcessId, FData.Info.CreateTime, LError) then
    SetStatus('Process ended')
  else
    SetStatus('End failed: ' + LError);
end;

procedure TfrmInspector.EndTreeClick(Sender: TObject);
var
  LChildren: TArray<TNativeProcessIdentity>;
  LError: string;
  I, LEnded: Integer;
begin
  if (FData.Info.ProcessId <= 4) or (FData.Info.ProcessId = GetCurrentProcessId) then
  begin
    SetStatus('This process cannot be ended from here');
    Exit;
  end;
  if Assigned(FActions.Descendants) then
    LChildren := FActions.Descendants();
  if LensMessageBox(Handle, PChar(Format('End %s (PID %d) and its %d descendant process(es)?'#13#10 +
    'Unsaved data in these processes is lost.', [FData.Info.ImageName, FData.Info.ProcessId,
    Length(LChildren)])), 'NativeLens', MB_YESNO or MB_ICONWARNING or MB_DEFBUTTON2) <> IDYES then
    Exit;
  LEnded := 0;
  // Descendants come parent first; end the deepest ones first.
  for I := High(LChildren) downto 0 do
    if TerminateProcessById(LChildren[I].ProcessId, LChildren[I].CreateTime, LError) then
      Inc(LEnded);
  if TerminateProcessById(FData.Info.ProcessId, FData.Info.CreateTime, LError) then
    Inc(LEnded);
  SetStatus(Format('%d process(es) ended', [LEnded]));
end;

procedure TfrmInspector.PeClick(Sender: TObject);
begin
  if Assigned(FActions.OpenPe) then
    FActions.OpenPe();
end;

procedure TfrmInspector.CompareClick(Sender: TObject);
begin
  if Assigned(FActions.Compare) then
    FActions.Compare();
end;

procedure TfrmInspector.RefreshClick(Sender: TObject);
begin
  LoadLive;
end;

procedure TfrmInspector.CopyClick(Sender: TObject);
begin
  Clipboard.AsText := BuildHeader;
  SetStatus('Details copied');
end;

end.
