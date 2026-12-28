// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Main;

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, Winapi.ShellAPI, System.SysUtils, System.Classes, System.DateUtils,
  System.StrUtils, System.Math, System.Generics.Collections, System.Generics.Defaults,
  System.TypInfo, System.SyncObjs, System.IOUtils,
  Vcl.Forms, Vcl.Controls, Vcl.ExtCtrls, Vcl.ComCtrls, Vcl.Menus, Vcl.Clipbrd,
  Vcl.Graphics, Vcl.Dialogs,
  NimbusForms.HexEditor.Bookmarks, NimbusForms.Theming.Types,
  NimbusForms.Theming.Form,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.Panel,
  NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.MenuBar, NimbusForms.Controls.ComboBox,
  NimbusForms.Controls.TextBox, NimbusForms.Controls.CodeEditor, NimbusForms.Controls.CheckBox,
  NimbusForms.Controls.Button, NimbusForms.Menus.PopupMenu,
  NimbusForms.Controls.ProgressBar, NimbusForms.Controls.Splitter,
  NimbusForms.Controls.TreeView, NimbusForms.Controls.LogViewer, NimbusForms.Controls.LogViewer.Types,
  NimbusForms.Controls.LogViewer.Model, NimbusForms.Controls.LogViewer.Links, NimbusForms.Controls.NotificationBar, NimbusForms.Controls.NotificationBar.Types, NimbusForms.Controls.IDEScrollBar,
  NimbusForms.Rendering.Canvas, NimbusForms.Rendering.Types,
  NimbusForms.HexEditor.Control, NimbusForms.HexEditor.DataSource,
  NimbusForms.HexEditor.FileDataSource,
  NativeProcesses.Processes, NativeProcesses.Snapshots, NativeProcesses.Network,
  NativeProcesses.Monitoring.Images, NativeProcesses.Monitoring.ImageSnapshots, NativeProcesses.Monitoring.Observations,
  NativeLens.Jobs, NativeLens.Sampler, NativeLens.Modules, NativeLens.EtwMonitor,
  NativeLens.Handles, NativeLens.Memory, NativeLens.Scanner, NativeLens.PeInfo, NativeLens.PeTree, NativeLens.HexSource,
  NativeLens.Heuristics, NativeLens.Capture, NativeLens.Die, NativeLens.Evidence, NativeLens.Privileges, NativeLens.ProcInfo,
  NativeLens.Trust, NativeLens.GUI.ListCopy, NativeLens.GUI.LogWindow, NativeLens.GUI.Inspector, NativeLens.GUI.HexWindow, NativeLens.GUI.Recorder, NativeLens.Layout, NativeLens.Snapshot, NativeLens.Disasm, NativeLens.DisasmNotes,
  NativeLens.Settings, NativeLens.GUI.Options, NativeLens.GUI.PeWindow, NativeLens.GUI.RestoreWindow, NativeLens.Reconstruct,
  NimbusForms.Theming.Manager, Vcl.StdCtrls, NimbusForms.Controls.Base, NimbusForms.Controls.ToolBar, NimbusForms.Controls.Types, Winapi.Messages, NativeLens.GUI.Commands, NativeLens.CommandLine, NativeLens.Refs, NativeLens.GUI.Follow, NativeLens.PeKind, NativeLens.GUI.KindCache, NativeLens.Log, NativeLens.GUI.DelphiWindow, NativeLens.GUI.NetWindow, NativeLens.GUI.About, NativeLens.GUI.Shortcuts, NativeLens.GUI.ComponentsWindow, NativeLens.Delphi.EmuSettings;

type
  TEtwRow = record
    Received: TDateTime;
    Observation: TNativeProcessObservation;
  end;

  TScanBadgeState = (sbQueued, sbScanning, sbClean, sbSuspicious, sbError, sbCancelled);

  TScanBadge = record
    State: TScanBadgeState;
    Findings: Cardinal;
  end;

  TAlertRow = record
    Time: TDateTime;
    Severity: THeuristicSeverity;
    Source: string;
    ProcessName: string;
    ProcessId: NativeUInt;
    Key: string;
    Text: string;
  end;

  TfrmNativeLens = class(TThemedModernForm)
    MainMenuBar: TThemedMenuBar;
    ElevationBar: TThemedPanel;
    ElevationLabel: TThemedLabel;
    ElevationButton: TThemedButton;
    ScanBarPanel: TThemedPanel;
    ScanProgress: TThemedProgressBar;
    ScanActivityLabel: TThemedLabel;
    ScanStopButton: TThemedButton;
    StatusPanel: TThemedPanel;
    StatusLabel: TThemedLabel;
    NoteBar: TThemedIdeNotificationBar;
    CountLabel: TThemedLabel;
    MainTabs: TThemedTabControl;
    OverviewTab: TTabSheet;
    OverviewInfoLabel: TThemedLabel;
    TopRiskList: TThemedVirtualList;
    AlertList: TThemedVirtualList;
    ProcessesTab: TTabSheet;
    ProcessList: TThemedVirtualList;
    ModulesTab: TTabSheet;
    ModulesInfoLabel: TThemedLabel;
    ModuleList: TThemedVirtualList;
    ThreadsTab: TTabSheet;
    ThreadsInfoLabel: TThemedLabel;
    ThreadList: TThemedVirtualList;
    MemoryTab: TTabSheet;
    MemoryInfoLabel: TThemedLabel;
    MemoryFilterPanel: TThemedPanel;
    MemoryFlaggedCheck: TThemedCheckBox;
    MemoryHexButton: TThemedButton;
    MemoryDumpButton: TThemedButton;
    MemoryList: TThemedVirtualList;
    HexTab: TTabSheet;
    HexInfoLabel: TThemedLabel;
    HexPanel: TThemedPanel;
    HexGotoBox: TThemedTextBox;
    HexGotoButton: TThemedButton;
    HexFindButton: TThemedButton;
    HexReloadButton: TThemedButton;
    HexImageButton: TThemedButton;
    HexRegionsButton: TThemedButton;
    HexDisasmButton: TThemedButton;
    HexDisasm32Check: TThemedCheckBox;
    HexPopButton: TThemedButton;
    DisasmList: TThemedVirtualList;
    DisasmSplitter: TThemedSplitter;
    HexEditor: TThemedHexEditor;
    HandlesTab: TTabSheet;
    HandlesInfoLabel: TThemedLabel;
    HandleFilterPanel: TThemedPanel;
    HandleFilterBox: TThemedTextBox;
    HandleList: TThemedVirtualList;
    NetworkTab: TTabSheet;
    NetworkList: TThemedVirtualList;
    EtwTab: TTabSheet;
    EtwInfoLabel: TThemedLabel;
    EtwFilterPanel: TThemedPanel;
    EtwKindCombo: TThemedComboBox;
    EtwFilterBox: TThemedTextBox;
    EtwSelectedCheck: TThemedCheckBox;
    EtwList: TThemedVirtualList;
    ScansTab: TTabSheet;
    ScansInfoLabel: TThemedLabel;
    ScanDetailPanel: TThemedPanel;
    ScanFindingList: TThemedVirtualList;
    ScanDetailBox: TThemedTextBox;
    ScanList: TThemedVirtualList;
    HeurTab: TTabSheet;
    ActivityTab: TTabSheet;
    ActivityLog: TThemedLogViewer;
    HeurInfoLabel: TThemedLabel;
    HeurList: TThemedVirtualList;
    PeTab: TTabSheet;
    PePanel: TThemedPanel;
    PePathBox: TThemedTextBox;
    PeAnalyzeButton: TThemedButton;
    PeVerifyCheck: TThemedCheckBox;
    PeReportBox: TThemedTextBox;
    FPeReportCode: TThemedCodeEditor;
    FileMenu: TThemedPopupMenu;
    RefreshItem: TMenuItem;
    OpenReportsItem: TMenuItem;
    ExitItem: TMenuItem;
    ViewMenu: TThemedPopupMenu;
    PauseItem: TMenuItem;
    AutoScrollItem: TMenuItem;
    ClearEventsItem: TMenuItem;
    ProcessMenu: TThemedPopupMenu;
    EndProcessItem: TMenuItem;
    OpenLocationItem: TMenuItem;
    CopyPidItem: TMenuItem;
    AnalyzeImageItem: TMenuItem;
    ProcessKindItem: TMenuItem;
    DelphiImageItem: TMenuItem;
    NetImageItem: TMenuItem;
    ScanMenu: TThemedPopupMenu;
    ScanSelectedItem: TMenuItem;
    ScanAllItem: TMenuItem;
    CancelScansItem: TMenuItem;
    AutoScanItem: TMenuItem;
    HooksItem: TMenuItem;
    ShellcodeItem: TMenuItem;
    IatItem: TMenuItem;
    ThreadScanItem: TMenuItem;
    DataScanItem: TMenuItem;
    SaveReportsItem: TMenuItem;
    TreeModeItem: TMenuItem;
    ClearScansItem: TMenuItem;
    ProcessContextMenu: TThemedPopupMenu;
    ModuleContextMenu: TThemedPopupMenu;
    DumpSaveDialog: TLensSaveDialog;
    RepairSaveDialog: TLensSaveDialog;
    ExportSaveDialog: TLensSaveDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure SetupCommands;
    // a double click or Enter on a row takes you to what the row is about
    procedure ScanActivate(Sender: TObject; AIndex: Integer);
    procedure ScanFindingActivate(Sender: TObject; AIndex: Integer);
    procedure HeurActivate(Sender: TObject; AIndex: Integer);
    procedure EtwActivate(Sender: TObject; AIndex: Integer);
    procedure NetworkActivate(Sender: TObject; AIndex: Integer);
    procedure OpenMemoryAt(const AIdentity: TNativeProcessIdentity; AAddress: UInt64; ADisassemble: Boolean);
    function MainFollowHandlers(AIdentity: TNativeProcessIdentity; AOpenInspectorIndex: Integer): TFollowHandlers;
    procedure ShowScanOfProcess(APid: Cardinal; ACreateTime: Int64);
    function ContextProcessIndex: Integer;
    function ListFollowHandlers: TFollowHandlers;
    procedure MainShortCut(var Msg: TWMKey; var Handled: Boolean);
    procedure StartupTick(Sender: TObject);
    // the parameters of the command line (files, /tab, /run ...), applied once the window exists
    procedure ApplyCommandLine(const ACmd: TLensCommandLine);
    procedure RefreshItemClick(Sender: TObject);
    procedure OpenReportsItemClick(Sender: TObject);
    procedure ExitItemClick(Sender: TObject);
    procedure PauseItemClick(Sender: TObject);
    procedure ToggleItemClick(Sender: TObject);
    procedure ClearEventsItemClick(Sender: TObject);
    procedure EndProcessItemClick(Sender: TObject);
    procedure OpenLocationItemClick(Sender: TObject);
    procedure CopyPidItemClick(Sender: TObject);
    procedure AnalyzeImageItemClick(Sender: TObject);
    procedure DelphiImageItemClick(Sender: TObject);
    procedure NetImageItemClick(Sender: TObject);
    procedure ProcessMenuPopup(Sender: TObject);
    function SelectedImageFile(out APath: string): Boolean;
    procedure AnalyzeModuleItemClick(Sender: TObject);
    procedure OpenModuleLocationItemClick(Sender: TObject);
    procedure ScanSelectedItemClick(Sender: TObject);
    procedure ScanAllItemClick(Sender: TObject);
    procedure CancelScansItemClick(Sender: TObject);
    procedure ClearScansItemClick(Sender: TObject);
    procedure HexRegionItemClick(Sender: TObject);
    procedure DumpRegionItemClick(Sender: TObject);
    procedure HexFindingItemClick(Sender: TObject);
    procedure HexModuleMemoryItemClick(Sender: TObject);
    procedure HexModuleFileItemClick(Sender: TObject);
    procedure DumpModuleItemClick(Sender: TObject);
    procedure HexProcessImageItemClick(Sender: TObject);
    procedure RecordCodeItemClick(Sender: TObject);
    procedure DumpProcessImageItemClick(Sender: TObject);
    procedure DumpRepairedItemClick(Sender: TObject);
    procedure PropertiesItemClick(Sender: TObject);
    procedure CopyNameItemClick(Sender: TObject);
    procedure CopyPathItemClick(Sender: TObject);
    procedure ShowTabItemClick(Sender: TObject);
    procedure CopyRegionAddressItemClick(Sender: TObject);
    procedure CopyModuleNameItemClick(Sender: TObject);
    procedure CopyModulePathItemClick(Sender: TObject);
    procedure ShowScanResultItemClick(Sender: TObject);
    procedure OptionsItemClick(Sender: TObject);
    procedure OpenPeItemClick(Sender: TObject);
    procedure OpenRestoreClick(Sender: TObject);
    procedure OpenLogItemClick(Sender: TObject);
    procedure OpenCaptureItemClick(Sender: TObject);
    procedure CaptureProcessItemClick(Sender: TObject);
    procedure StartCapture(const AIndex: Integer; const ATrigger, ARuleId, ASeverity, AReason: string;
      const AScore: Integer; const AMemory: TMemoryList; const AThreads: TArray<TNativeThreadInfo>;
      const AModulePaths: TArray<string>; const AManual: Boolean);
    procedure CaptureDone(const AKey, AName: string; const APid: UInt64; const AManual: Boolean;
      const AResult: TCaptureResult);
    procedure MaybeCapture(const AIndex: Integer; const AContext: THeuristicContext;
      const AResult: THeuristicResult);
    procedure CaptureNowItemClick(AIndex: Integer);
    procedure LogActivity(const AText: string; const ALevel: TNimbusLogLevel = nllInfo);
    procedure Notify(const AText: string; const ASeverity: TNimbusNotificationSeverity; const ASeconds: Integer;
      const AKey: string = ''; const AWithScan: Boolean = False);
    procedure NoteClick(Sender: TObject; AMessage: TThemedIdeNotificationMessage);
    procedure NoteAction(Sender: TObject; AMessage: TThemedIdeNotificationMessage; AAction: TThemedIdeNotificationAction);
    procedure NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
    function ActivityLogFile: string;
    procedure ProcessActionClick(Sender: TObject);
    procedure AlertCopyItemClick(Sender: TObject);
    procedure NetworkCopyItemClick(Sender: TObject);
    procedure CopyRowItemClick(Sender: TObject);
    procedure OpenScanReportItemClick(Sender: TObject);
    procedure ThreadHexItemClick(Sender: TObject);
    procedure ThreadCopyItemClick(Sender: TObject);
    procedure SaveSnapshotItemClick(Sender: TObject);
    procedure CompareSnapshotItemClick(Sender: TObject);
    procedure HexWindowRegionItemClick(Sender: TObject);
    procedure HexWindowModuleItemClick(Sender: TObject);
    procedure HexWindowImageItemClick(Sender: TObject);
    procedure HexWindowFileItemClick(Sender: TObject);
    procedure InspectItemClick(Sender: TObject);
    procedure TrustFileItemClick(Sender: TObject);
    procedure TrustSignerItemClick(Sender: TObject);
    procedure UntrustItemClick(Sender: TObject);
    procedure ExportListItemClick(Sender: TObject);
    procedure ExportReportItemClick(Sender: TObject);
    procedure TreeModeItemClick(Sender: TObject);
    procedure OpenScanDumpsItemClick(Sender: TObject);
    procedure CompareImageItemClick(Sender: TObject);
    procedure CompareModuleItemClick(Sender: TObject);
    procedure MemoryPeItemClick(Sender: TObject);
  private
    FPool: TJobPool;
    FCommands: TLensCommands;
    FToolBar: TThemedToolBar;
    FStartupTimer: TTimer;
    FStartup: TLensCommandLine;
    FCommandLinePe: TfrmPe;
    FSampler: TProcessSampler;
    FProcesses: TProcessSnapshot;
    FStats: TArray<TProcessStats>;
    FThreads: TThreadSnapshot;
    FCpuPercent: Double;
    FView: TArray<Integer>;
    FNameByPid: TDictionary<Cardinal, string>;
    FModuleLoader: TModuleLoader;
    FModules: TModuleList;
    FModulesFor: TNativeProcessIdentity;
    FModulesRequested: Boolean;
    FModulesOk: Boolean;
    FThreadRows: TList<TNativeThreadInfo>;
    FMemoryLoader: TMemoryLoader;
    FMemory: TMemoryList;
    FMemoryView: TList<Integer>;
    FMemoryFor: TNativeProcessIdentity;
    FMemoryRequested: Boolean;
    FHandleLoader: THandleLoader;
    FHandles: THandleList;
    FHandleView: TList<Integer>;
    FHandlesFor: TNativeProcessIdentity;
    FHandlesRequested: Boolean;
    FConnections: TNetworkSnapshot;
    FEtwMonitor: TEtwMonitor;
    FEtwRows: TList<TEtwRow>;
    FEtwView: TList<Integer>;
    FEtwState: string;
    FScanner: TScanEngine;
    FScanResults: TList<TScanResult>;
    FBadges: TDictionary<string, TScanBadge>;
    FSeen: TDictionary<string, Boolean>;
    FSeenReady: Boolean;
    FSuspiciousTotal: Integer;
    FAutoSkipped: Integer;
    FPeGeneration: Integer;
    FHexIdentity: TNativeProcessIdentity;
    FHexBase: UInt64;
    FHexLength: Int64;
    FHexTitle: string;
    FHexFile: string;
    FHexIsMemory: Boolean;
    FShownResult: Integer;
    FFilterText: string;
    FModuleView: TList<Integer>;
    FModuleFilter: string;
    FThreadFilter: string;
    FMemoryFilter: string;
    FNetworkView: TList<Integer>;
    FNetworkFilter: string;
    FScanView: TList<Integer>;
    FScanFilter: string;
    FSettings: TLensSettings;
    FScanName: string;
    FScanPid: NativeUInt;
    FScanTick: UInt64;
    FDisasmLines: TArray<TDisasmLine>;
    FDisasmNotes: TArray<TDisasmNote>;
    FDepths: TArray<Integer>;
    FContextKey: string;
    FDetails: TDictionary<string, TProcessDetails>;
    FDetailPending: TDictionary<string, Boolean>;
    FFileTrust: TDictionary<string, TFileTrustInfo>;
    FTrustPending: TDictionary<string, Boolean>;
    FDetailPool: TJobPool;
    FDiePool: TJobPool;
    FDiePending: TDictionary<string, Boolean>;
    FKindPending: TDictionary<string, Boolean>;
    FUnreadable: TDictionary<string, Boolean>;
    FAlerts: TList<TAlertRow>;
    FAlerted: TDictionary<string, Boolean>;
    FTopRisk: TList<Integer>;
    FDeepPool: TJobPool;
    FCapturePool: TJobPool;
    FCaptureStamp: TDictionary<string, UInt64>;
    FDeepStamp: TDictionary<string, UInt64>;
    FDeepPending: TDictionary<string, Boolean>;
    FEtwLast: TDictionary<string, UInt64>;
    FEtwJobs: Integer;
    FSweepTicks: Integer;
    // one round of the background check: when it began, how many processes were read and how many refused
    FSweepRoundStart: UInt64;
    FSweepRoundRead: Integer;
    FSweepRoundRefused: Integer;
    FSweepRoundsDone: Integer;
    // the context menu of the Log tab and what the clicked line names
    FLogMenu: TThemedPopupMenu;
    FLogLine: string;
    FLogPath: string;
    FLogFile: string; // the file to read: the path itself, or the captured PE image in an evidence folder
    FLogPid: Cardinal;
    FHeuristics: THeuristicEngine;
    FHeur: TArray<THeuristicResult>;
    FHeurDeep: TDictionary<string, THeuristicResult>;
    FPathCache: TDictionary<string, string>;
    FHeurRows: TList<THeuristicFinding>;
    FNoteKeys: TDictionary<string, string>;
    FSortTag: Integer;
    FSortDirection: TThemedVirtualListSortDirection;
    FStatusNote: string;
    FNoteUntil: UInt64;
    procedure SetStatus(const AMessage: string);
    procedure UpdateStatus;
    function SelectedProcess(out AIndex: Integer): Boolean;
    function SelectedIdentity(out AIdentity: TNativeProcessIdentity): Boolean;
    procedure RebuildNameMap;
    // processes
    function IdentityKey(const AInfo: TNativeProcessInfo): string;
    function BadgeRank(const AInfo: TNativeProcessInfo): Integer;
    function CompareProcesses(const ALeft, ARight: Integer): Integer;
    procedure RebuildView;
    procedure ApplySample(const ASample: TSystemSample);
    procedure ReportSamplerError(const AMessage: string);
    procedure ReportJobError(const AMessage: string);
    procedure ProcessListGetItem(Sender: TObject; AIndex: Integer;
      var AItem: TThemedVirtualListItemData);
    procedure ProcessListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ProcessListSortRequested(Sender: TObject;
      AColumn: TThemedVirtualListColumn; ADirection: TThemedVirtualListSortDirection;
      AMultiColumn: Boolean);
    procedure ProcessListFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    procedure ProcessListSelectionChanged(Sender: TObject);
    procedure MainTabsChange(Sender: TObject);
    function ProcessNameOf(const APid: Cardinal): string;
    // modules
    procedure RequestModulesForSelection;
    procedure ModulesLoaded(const AIdentity: TNativeProcessIdentity;
      const AModules: TModuleList; const ASuccess: Boolean);
    procedure PlainItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure ModuleListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    function ModuleOfAddress(const AAddress: UInt64): string;
    procedure RebuildModuleView;
    function SelectedModuleIndex(out AIndex: Integer): Boolean;
    function SelectedImagePath(out APath: string): Boolean;
    procedure ModuleFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    procedure ModuleItemActivate(Sender: TObject; AIndex: Integer);
    // threads
    procedure RebuildThreadRows;
    function ThreadMatches(const AThread: TNativeThreadInfo): Boolean;
    procedure ThreadFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    procedure ThreadListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // memory
    procedure RequestMemory(const AForce: Boolean);
    procedure MemoryLoaded(const AIdentity: TNativeProcessIdentity;
      const ARows: TMemoryList; const ASuccess: Boolean; const AMessage: string);
    procedure RebuildMemoryView;
    procedure MemoryFilterChanged(Sender: TObject);
    function MemoryRowMatches(const ARow: TMemoryRow): Boolean;
    procedure MemoryFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    procedure MemoryItemActivate(Sender: TObject; AIndex: Integer);
    procedure MemoryListGetItem(Sender: TObject; AIndex: Integer;
      var AItem: TThemedVirtualListItemData);
    procedure MemoryListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // handles
    procedure RequestHandles(const AForce: Boolean);
    procedure HandlesLoaded(const AIdentity: TNativeProcessIdentity;
      const ARows: THandleList; const ASuccess: Boolean; const AMessage: string);
    procedure RebuildHandleView;
    procedure HandleFilterChanged(Sender: TObject);
    procedure HandleListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // network
    procedure ApplyNetwork(const ASnapshot: TNetworkSnapshot);
    procedure RebuildNetworkView;
    function ConnectionMatches(const AConnection: TNativeNetworkConnection): Boolean;
    procedure NetworkFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    procedure NetworkListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // etw
    procedure ApplyEtwObservations(const AObservations: TObservationList;
      const AHealth: TEtwHealth);
    function EtwRowMatches(const ARow: TEtwRow): Boolean;
    procedure RebuildEtwView;
    procedure ApplyEtwState(const AMessage: string);
    procedure EtwFilterChanged(Sender: TObject);
    procedure EtwListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // scans
    function CurrentScanOptions: TLensScanOptions;
    function IsScanCandidate(const AInfo: TNativeProcessInfo): Boolean;
    function EnqueueScan(const AInfo: TNativeProcessInfo; const ATrigger: TScanTrigger): Boolean;
    procedure SetBadge(const AKey: string; const AState: TScanBadgeState; const AFindings: Cardinal);
    procedure AutoScanNewProcesses;
    procedure ScanStarted(const AIdentity: TNativeProcessIdentity; const AProcessName: string);
    procedure ScanFinished(const AResult: TScanResult);
    procedure UpdateScanInfo;
    function CollectSettings: TLensSettings;
    procedure ApplySettings(const ASettings: TLensSettings);
    procedure UpdateScanActivity;
    procedure RebuildScanView;
    procedure ScanFilterRequested(Sender: TObject; const AFilterText: string;
      var AItemCount: Integer);
    function ScanDetailText(const AResult: TScanResult; const ASelected: Integer): string;
    procedure ScanListGetItem(Sender: TObject; AIndex: Integer;
      var AItem: TThemedVirtualListItemData);
    procedure ScanListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ScanListSelectionChanged(Sender: TObject);
    // heuristics
    function CachedImagePath(const AIndex: Integer): string;
    procedure RunProcessHeuristics;
    function RiskScore(const AIndex: Integer): Integer;
    procedure UpdateDeepHeuristics;
    procedure EvaluateDeepFor(const AIndex: Integer; const AModules: TModuleList;
      const AMemory: TMemoryList);
    function FindProcessIndex(const AIdentity: TNativeProcessIdentity): Integer;
    procedure SweepDeep;
    procedure SweepDetails;
    procedure QueueDetails(const AKey: string; const APid: Cardinal);
    procedure QueueTrust(const APath, APathKey: string);
    procedure QueueDie(const APath, APathKey: string);
    procedure QueueKind(const APath, APathKey: string);
    procedure DetailsDone(const AKey: string; const ADetails: TProcessDetails);
    procedure TrustDone(const APathKey: string; const AInfo: TFileTrustInfo);
    function DetailsOf(const AIndex: Integer; out ADetails: TProcessDetails): Boolean;
    function TrustOf(const AIndex: Integer; out AInfo: TFileTrustInfo): Boolean;
    function IsTrustedIndex(const AIndex: Integer): Boolean;
    function ExtraText(const AIndex, ATag: Integer): string;
    function CollectFindings(const AIndex: Integer): TArray<THeuristicFinding>;
    function TopReason(const AIndex: Integer): string;
    procedure UpdateElevationBar;
    procedure ElevationClick(Sender: TObject);
    procedure AboutClick(Sender: TObject);
    procedure ShortcutsClick(Sender: TObject);
    procedure ComponentsClick(Sender: TObject);
    procedure IconizeButtons;
    procedure RebuildOverview;
    procedure AddAlert(const AKey, ASource, AText: string; const ASeverity: THeuristicSeverity);
    procedure EvidenceAdded(const AKey: string; const AFinding: THeuristicFinding);
    procedure OverviewItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure TopRiskText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure AlertText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure TopRiskActivate(Sender: TObject; AIndex: Integer);
    procedure AlertActivate(Sender: TObject; AIndex: Integer);
    procedure ProcessActivate(Sender: TObject; AIndex: Integer);
    procedure OpenInspector(const AIndex: Integer);
    procedure ListContextPopup(Sender: TObject; MousePos: TPoint; var Handled: Boolean);
    // the Log tab: a click on a path opens its folder; the context menu offers what the line names (folder, file, process)
    procedure LogContextPopup(Sender: TObject; MousePos: TPoint; var Handled: Boolean);
    procedure LogInteractiveClick(Sender: TObject; ALine: TNimbusLogLine; ARun: TNimbusLogInteractiveRun;
      const ASourceIndex, AVisibleIndex: Int64);
    procedure LogAddItem(const ACaption: string; const AHandler: TNotifyEvent; const AEnabled: Boolean = True);
    procedure LogOpenFolderClick(Sender: TObject);
    procedure LogCopyPathClick(Sender: TObject);
    procedure LogAnalyzeFileClick(Sender: TObject);
    procedure LogHexFileClick(Sender: TObject);
    procedure LogShowProcessClick(Sender: TObject);
    procedure LogShowHeuristicsClick(Sender: TObject);
    procedure LogInspectorClick(Sender: TObject);
    procedure LogAnalyzeImageClick(Sender: TObject);
    procedure LogCopyLineClick(Sender: TObject);
    function LogProcessIndex: Integer;
    function RowProcessIndex: Integer;
    function ProcessIndexOfPid(const APid: NativeUInt): Integer;
    function ProcessIndexOfKey(const AKey: string): Integer;
    function ImageRangeOf(const AIndex: Integer; out ABase: UInt64; out ASize: Int64): Boolean;
    function RegionOfAddress(const AIdentity: TNativeProcessIdentity; const AAddress: UInt64;
      out ABase: UInt64; out ASize: Int64): Boolean;
    procedure SelectInProcessList(const AIndex: Integer);
    function ActiveList: TThemedVirtualList;
    function ListRowText(const AList: TThemedVirtualList; const ARow: Integer): string;
    procedure EnqueueDeep(const AIndex: Integer);
    procedure DeepSweepDone(const AIdentity: TNativeProcessIdentity; const AModules: TModuleList;
      const AMemory: TMemoryList; const AOk: Boolean);
    procedure PruneDead;
    procedure BuildTreeView(const ASorted: TList<Integer>);
    procedure AddScanEvidence(const AResult: TScanResult);
    procedure ReactToDetection(const AResult: TScanResult);
    function CurrentSnapshot: TArray<TSnapshotEntry>;
    procedure HandleEtwTrigger(const AObservation: TNativeProcessObservation);
    procedure CheckThreadStart(const AIndex: Integer; const AAddress: UInt64);
    procedure RebuildHeurView;
    procedure HeurListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    // hex view and dumps
    function ProcessMatches(const AIdentity: TNativeProcessIdentity): Boolean;
    function MarkUnreadableMemory(const AIdentity: TNativeProcessIdentity; const ABase: UInt64; const ASize: Int64): string;
    procedure ShowHexMemory(const AIdentity: TNativeProcessIdentity; const ABase: UInt64;
      const ASize: Int64; const ATitle: string);
    procedure ShowHexFile(const APath: string);
    procedure DumpRange(const AIdentity: TNativeProcessIdentity; const ABase: UInt64;
      const ASize: Int64; const AName: string);
    function SelectedRegion(out ARow: TMemoryRow): Boolean;
    function SelectedFinding(out AResult: TScanResult; out AFinding: TScanFinding): Boolean;
    function ProcessImageRange(out ABase: UInt64; out ASize: Int64; out AName: string): Boolean;
    procedure HexCursorChanged(Sender: TObject);
    procedure HexGotoClick(Sender: TObject);
    procedure HexFindClick(Sender: TObject);
    procedure HexReloadClick(Sender: TObject);
    procedure HexRegionsButtonClick(Sender: TObject);
    procedure HexDisasmClick(Sender: TObject);
    procedure HexPopClick(Sender: TObject);
    function HexModuleOf(const AAddress: UInt64): string;
    procedure DisasmListGetItem(Sender: TObject; AIndex: Integer;
      var AItem: TThemedVirtualListItemData);
    procedure DisasmListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    procedure DisasmListRenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas;
      const ABounds: TRect; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      const AItem: TThemedVirtualListItemData; const AState: TThemedVirtualListCellRenderState;
      var AHandled: Boolean);
    procedure DisasmItemActivate(Sender: TObject; AIndex: Integer);
    procedure AddBookmark(const AOffset: Int64; const AName: string);
    function AddFindingBookmarks(const AFinding: TScanFinding; const ASize: Int64): Integer;
    procedure SelectScanResult(const AResultIndex: Integer);
    procedure ScanFindingListGetCellText(Sender: TObject; ARowIndex: Integer;
      AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ScanFindingSelectionChanged(Sender: TObject);
    // pe analysis
    procedure StartPeAnalysis(const APath: string);
    procedure PeAnalyzeClick(Sender: TObject);
  end;

var
  frmNativeLens: TfrmNativeLens;

implementation

uses
  NativeLens.GUI.Dialogs, NativeLens.GUI.StateJson, NativeLens.GUI.CodeView;


{$R *.dfm}

const
  ProcessQueryLimitedInformation = $1000;
  MaxEtwRows = 20000;
  EtwTrimRows = 2000;
  MaxScanResults = 2000;
  AutoScanDelayMs = 1500;
  NoteDurationMs = 8000;

function QueryFullImagePath(hProcess: THandle; dwFlags: DWORD; lpExeName: PWideChar;
  var lpdwSize: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'QueryFullProcessImageNameW';

function FileTimeToText(const AFileTime: Int64): string;
var
  LUtc, LLocal: TFileTime;
  LSystem: TSystemTime;
begin
  Result := '-';
  if AFileTime <= 0 then
    Exit;
  LUtc.dwLowDateTime := Cardinal(AFileTime and $FFFFFFFF);
  LUtc.dwHighDateTime := Cardinal(AFileTime shr 32);
  if FileTimeToLocalFileTime(LUtc, LLocal) and FileTimeToSystemTime(LLocal, LSystem) then
    Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', SystemTimeToDateTime(LSystem));
end;

function FormatBytes(const AValue: UInt64): string;
begin
  if AValue < 1024 then
    Result := IntToStr(AValue) + ' B'
  else if AValue < 1024 * 1024 then
    Result := Format('%.1f KB', [AValue / 1024])
  else if AValue < 1024 * 1024 * 1024 then
    Result := Format('%.1f MB', [AValue / (1024 * 1024)])
  else
    Result := Format('%.2f GB', [AValue / (1024.0 * 1024 * 1024)]);
end;

// Idle processes show an empty cell so the active ones stand out.
function FormatRate(const ABytesPerSecond: Double): string;
begin
  if ABytesPerSecond < 1 then
    Result := ''
  else
    Result := FormatBytes(UInt64(Round(ABytesPerSecond))) + '/s';
end;

function ProcessImagePath(const APid: NativeUInt): string;
var
  LHandle: THandle;
  LBuffer: array[0..32767] of WideChar;
  LSize: DWORD;
begin
  Result := '';
  LHandle := OpenProcess(ProcessQueryLimitedInformation, False, Cardinal(APid));
  if LHandle = 0 then
    Exit;
  try
    LSize := Length(LBuffer);
    if QueryFullImagePath(LHandle, 0, @LBuffer[0], LSize) then
      SetString(Result, PWideChar(@LBuffer[0]), LSize);
  finally
    CloseHandle(LHandle);
  end;
end;

function HandleCreateTime(const AHandle: THandle): Int64;
var
  LCreate, LExit, LKernel, LUser: TFileTime;
begin
  Result := 0;
  if GetProcessTimes(AHandle, LCreate, LExit, LKernel, LUser) then
    Result := Int64(LCreate.dwLowDateTime) or (Int64(LCreate.dwHighDateTime) shl 32);
end;

function ContainsAny(const AFilter: string; const AValues: array of string): Boolean;
var
  I: Integer;
begin
  Result := AFilter = '';
  if Result then
    Exit;
  for I := 0 to High(AValues) do
    if ContainsText(AValues[I], AFilter) then
      Exit(True);
end;

procedure OpenShellPath(const AParameters: string; const AFile: string);
begin
  ShellExecute(0, 'open', PChar(AFile), PChar(AParameters), nil, SW_SHOWNORMAL);
end;

{ ---------------------------------------------------------------- lifetime }

procedure TfrmNativeLens.FormCreate(Sender: TObject);
var
  I: Integer;
begin
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  ExportSaveDialog := TLensSaveDialog.Create(Self);
  ExportSaveDialog.DefaultExt := 'csv';
  ExportSaveDialog.Filter := 'CSV file (*.csv)|*.csv|All files (*.*)|*.*';
  ExportSaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  ExportSaveDialog.Title := 'Export';
  RepairSaveDialog := TLensSaveDialog.Create(Self);
  RepairSaveDialog.DefaultExt := 'exe';
  RepairSaveDialog.Filter := 'Executable (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All files (*.*)' + '|*.*';
  RepairSaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  RepairSaveDialog.Title := 'Save repaired image';
  DumpSaveDialog := TLensSaveDialog.Create(Self);
  DumpSaveDialog.DefaultExt := 'bin';
  DumpSaveDialog.Filter := 'Binary dump (*.bin)|*.bin|All files (*.*)|*.*';
  DumpSaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  DumpSaveDialog.Title := 'Save memory dump';
  FNameByPid := TDictionary<Cardinal, string>.Create;
  FThreadRows := TList<TNativeThreadInfo>.Create;
  FMemoryView := TList<Integer>.Create;
  FHandleView := TList<Integer>.Create;
  FEtwRows := TList<TEtwRow>.Create;
  FEtwView := TList<Integer>.Create;
  FScanResults := TList<TScanResult>.Create;
  FBadges := TDictionary<string, TScanBadge>.Create;
  FSeen := TDictionary<string, Boolean>.Create;
  FModuleView := TList<Integer>.Create;
  FNetworkView := TList<Integer>.Create;
  FScanView := TList<Integer>.Create;
  FHeuristics := THeuristicEngine.Create;
  FDeepStamp := TDictionary<string, UInt64>.Create;
  FDeepPending := TDictionary<string, Boolean>.Create;
  FEtwLast := TDictionary<string, UInt64>.Create;
  FDeepPool := TJobPool.Create(1, ReportJobError);
  FCapturePool := TJobPool.Create(1, ReportJobError);
  FCaptureStamp := TDictionary<string, UInt64>.Create;
  FDetailPool := TJobPool.Create(2, ReportJobError);
  FDiePool := TJobPool.Create(1, ReportJobError);
  FDiePending := TDictionary<string, Boolean>.Create;
  FKindPending := TDictionary<string, Boolean>.Create;
  FDetails := TDictionary<string, TProcessDetails>.Create;
  FDetailPending := TDictionary<string, Boolean>.Create;
  FFileTrust := TDictionary<string, TFileTrustInfo>.Create;
  FTrustPending := TDictionary<string, Boolean>.Create;
  FUnreadable := TDictionary<string, Boolean>.Create;
  FAlerts := TList<TAlertRow>.Create;
  FAlerted := TDictionary<string, Boolean>.Create;
  NoteBar.Align := alNone;
  NoteBar.OnAction := NoteAction;
  NoteBar.OnMessageClick := NoteClick;
  NoteBar.OnDismissed := NoteGone;
  NoteBar.OnExpired := NoteGone;
  FTopRisk := TList<Integer>.Create;
  EnableDebugPrivilege;
  EvidenceStore.OnAdded := EvidenceAdded;
  FHeurDeep := TDictionary<string, THeuristicResult>.Create;
  FPathCache := TDictionary<string, string>.Create;
  FHeurRows := TList<THeuristicFinding>.Create;
  FNoteKeys := TDictionary<string, string>.Create;

  ProcessList.OnGetItem := ProcessListGetItem;
  ProcessList.OnGetCellText := ProcessListGetCellText;
  ProcessList.OnSortRequested := ProcessListSortRequested;
  ProcessList.OnFilterRequested := ProcessListFilterRequested;
  ProcessList.OnSelectionChanged := ProcessListSelectionChanged;
  ModuleList.OnGetItem := PlainItem;
  ModuleList.OnGetCellText := ModuleListGetCellText;
  ThreadList.OnGetItem := PlainItem;
  ThreadList.OnGetCellText := ThreadListGetCellText;
  MemoryList.OnGetItem := MemoryListGetItem;
  MemoryList.OnGetCellText := MemoryListGetCellText;
  HandleList.OnGetItem := PlainItem;
  HandleList.OnGetCellText := HandleListGetCellText;
  NetworkList.OnGetItem := PlainItem;
  NetworkList.OnGetCellText := NetworkListGetCellText;
  EtwList.OnGetItem := PlainItem;
  EtwList.OnGetCellText := EtwListGetCellText;
  ScanList.OnGetItem := ScanListGetItem;
  ScanList.OnGetCellText := ScanListGetCellText;
  ScanList.OnSelectionChanged := ScanListSelectionChanged;
  EtwKindCombo.OnChange := EtwFilterChanged;
  EtwFilterBox.OnChange := EtwFilterChanged;
  EtwSelectedCheck.OnCheckedChanged := EtwFilterChanged;
  MemoryFlaggedCheck.OnCheckedChanged := MemoryFilterChanged;
  HandleFilterBox.OnChange := HandleFilterChanged;
  PeAnalyzeButton.OnClick := PeAnalyzeClick;
  HexGotoButton.OnClick := HexGotoClick;
  HexGotoBox.OnEnterPressed := HexGotoClick;
  HexFindButton.OnClick := HexFindClick;
  HexReloadButton.OnClick := HexReloadClick;
  HexEditor.OnCursorChange := HexCursorChanged;
  ScanFindingList.OnGetItem := PlainItem;
  ScanFindingList.OnGetCellText := ScanFindingListGetCellText;
  ScanFindingList.OnSelectionChanged := ScanFindingSelectionChanged;
  FShownResult := -1;
  PePathBox.OnEnterPressed := PeAnalyzeClick;
  MainTabs.OnChange := MainTabsChange;
  HeurList.OnGetItem := PlainItem;
  ProcessList.OnItemActivate := ProcessActivate;
  TopRiskList.OnContextPopup := ListContextPopup;
  AlertList.OnContextPopup := ListContextPopup;
  NetworkList.OnContextPopup := ListContextPopup;
  EtwList.OnContextPopup := ListContextPopup;
  ScanList.OnContextPopup := ListContextPopup;
  ThreadList.OnContextPopup := ListContextPopup;
  HandleList.OnContextPopup := ListContextPopup;
  HeurList.OnContextPopup := ListContextPopup;
  FLogMenu := TThemedPopupMenu.Create(Self);
  ActivityLog.PopupMenu := FLogMenu;
  ActivityLog.OnContextPopup := LogContextPopup;
  ActivityLog.OnInteractiveClick := LogInteractiveClick;
  ProcessMenu.OnPopup := ProcessMenuPopup;
  // copy, find, CSV and "follow reference" in the context menu of every list; a double click follows a reference where a list has no action of its own
  TListCopyHelper.Create(Self, [ProcessList, ModuleList, ThreadList, MemoryList, HandleList, NetworkList, EtwList, ScanList, ScanFindingList, HeurList,
    TopRiskList, AlertList]).SetHandlers(ListFollowHandlers);
  TopRiskList.OnGetItem := OverviewItem;
  TopRiskList.OnGetCellText := TopRiskText;
  TopRiskList.OnItemActivate := TopRiskActivate;
  AlertList.OnGetItem := PlainItem;
  AlertList.OnGetCellText := AlertText;
  AlertList.OnItemActivate := AlertActivate;
  ElevationButton.OnClick := ElevationClick;
  ElevationBar.Visible := not IsElevated;
  HeurList.OnGetCellText := HeurListGetCellText;
  HeurList.OnItemActivate := HeurActivate;
  ScanList.OnItemActivate := ScanActivate;
  ScanFindingList.OnItemActivate := ScanFindingActivate;
  EtwList.OnItemActivate := EtwActivate;
  NetworkList.OnItemActivate := NetworkActivate;
  ShowScanForProcess := ShowScanOfProcess;
  ModuleList.OnFilterRequested := ModuleFilterRequested;
  ModuleList.OnItemActivate := ModuleItemActivate;
  ThreadList.OnFilterRequested := ThreadFilterRequested;
  MemoryList.OnFilterRequested := MemoryFilterRequested;
  MemoryList.OnItemActivate := MemoryItemActivate;
  NetworkList.OnFilterRequested := NetworkFilterRequested;
  ScanList.OnFilterRequested := ScanFilterRequested;
  MemoryHexButton.OnClick := HexRegionItemClick;
  MemoryDumpButton.OnClick := DumpRegionItemClick;
  HexImageButton.OnClick := HexProcessImageItemClick;
  HexRegionsButton.OnClick := HexRegionsButtonClick;
  HexDisasmButton.OnClick := HexDisasmClick;
  HexPopButton.OnClick := HexPopClick;
  DisasmList.OnGetItem := DisasmListGetItem;
  DisasmList.OnGetCellText := DisasmListGetCellText;
  DisasmList.OnRenderCell := DisasmListRenderCell;
  DisasmList.OnItemActivate := DisasmItemActivate;
  ScanStopButton.OnClick := CancelScansItemClick;

  FSortTag := 1;
  FSortDirection := vlsdAscending;
  ProcessList.Columns[FSortTag].SortDirection := FSortDirection;

  // Shared workers for handle, memory and PE jobs; scans have their own engine.
  FPool := TJobPool.Create(3, ReportJobError);
  FModuleLoader := TModuleLoader.Create(ModulesLoaded);
  FHandleLoader := THandleLoader.Create(FPool, HandlesLoaded);
  FMemoryLoader := TMemoryLoader.Create(FPool, MemoryLoaded);
  FScanner := TScanEngine.Create(ScanFinished, ScanStarted);
  FEtwMonitor := TEtwMonitor.Create([esProcess, esFile, esNetwork], ApplyEtwObservations,
    ApplyEtwState);
  FSampler := TProcessSampler.Create(ApplySample, ApplyNetwork, ReportSamplerError);
  ApplySettings(TLensSettings.Load);
  LoadWindowLayout(Self, 'Main', [ProcessList, ModuleList, ThreadList, MemoryList, HandleList, NetworkList,
    EtwList, ScanList, ScanFindingList, HeurList, TopRiskList, AlertList], True);
  I := ReadLayoutInt('Main', 'Tab', MainTabs.ActivePageIndex);
  if (I >= 0) and (I < MainTabs.PageCount) then
    MainTabs.ActivePageIndex := I;
  UpdateScanInfo;
  SetupCommands;
end;

// The theme is first applied in FormCreate, before the window has a handle, so the
// caption bar stays at its default colour. Applying it again once the window is
// shown colours the caption bar from the start.
procedure TfrmNativeLens.FormShow(Sender: TObject);
begin
  // the keyboard starts in the list of the processes (not in the menu bar): when the window is shown
  TThread.ForceQueue(nil,
    procedure
    begin
      if Visible and ProcessList.CanFocus then
        ActiveControl := ProcessList;
    end);
  // what the other windows say (PE, hex, .NET, Delphi: saved to ..., written to ..., warnings) goes to the Log tab too
  GMessageSink := procedure(ASource, ASeverity, AText: string)
    var
      LLevel: TNimbusLogLevel;
    begin
      if SameText(ASeverity, 'error') then
        LLevel := nllError
      else if SameText(ASeverity, 'warning') then
        LLevel := nllWarning
      else if SameText(ASeverity, 'success') then
        LLevel := nllSuccess
      else
        LLevel := nllInfo;
      if ASource <> '' then
        LogActivity('[' + ASource + '] ' + AText, LLevel)
      else
        LogActivity(AText, LLevel);
    end;
  LogActivity(Format('NativeLens started (%s, backend %s)', [IfThen(IsElevated, 'elevated', 'not elevated'),
    FSampler.BackendName]), nllInfo);
  if not ThemeManager.SetThemeByName(FSettings.ThemeName) then
    ThemeManager.ApplyCurrent(Self);
end;

procedure TfrmNativeLens.FormDestroy(Sender: TObject);
begin
  GMessageSink := nil;
  CollectSettings.Save;
  SaveWindowLayout(Self, 'Main', [ProcessList, ModuleList, ThreadList, MemoryList, HandleList, NetworkList,
    EtwList, ScanList, ScanFindingList, HeurList, TopRiskList, AlertList]);
  WriteLayoutInt('Main', 'Tab', MainTabs.ActivePageIndex);
  // Producers stop first so nothing queues work for a form that is going away.
  FSampler.Free;
  FEtwMonitor.Free;
  FScanner.Free;
  FModuleLoader.Free;
  FHandleLoader.Free;
  FMemoryLoader.Free;
  EvidenceStore.OnAdded := nil;
  FDetailPool.Free;
  FDiePool.Free;
  FDiePending.Free;
  FKindPending.Free;
  FDeepPool.Free;
  FCapturePool.Free;
  FCaptureStamp.Free;
  FPool.Free;
  FTopRisk.Free;
  FAlerted.Free;
  FAlerts.Free;
  FUnreadable.Free;
  FTrustPending.Free;
  FFileTrust.Free;
  FDetailPending.Free;
  FDetails.Free;
  FEtwLast.Free;
  FDeepPending.Free;
  FDeepStamp.Free;
  FHeurRows.Free;
  FNoteKeys.Free;
  FPathCache.Free;
  FHeurDeep.Free;
  FHeuristics.Free;
  FScanView.Free;
  FNetworkView.Free;
  FModuleView.Free;
  FSeen.Free;
  FBadges.Free;
  FScanResults.Free;
  FEtwView.Free;
  FEtwRows.Free;
  FHandleView.Free;
  FMemoryView.Free;
  FThreadRows.Free;
  FNameByPid.Free;
end;

{ ---------------------------------------------------------------- helpers }

// Writes to the Activity tab and to activity.log (kept between runs of the program, openable
// with File > Open log file).
procedure TfrmNativeLens.LogActivity(const AText: string; const ALevel: TNimbusLogLevel);
const
  LevelNames: array[TNimbusLogLevel] of string = ('', 'TRACE', 'DEBUG', 'INFO', 'OK', 'WARN', 'ERROR', 'FATAL');
var
  LLine: string;
begin
  LLine := Format('%s %-5s %s', [FormatDateTime('yyyy-mm-dd hh:nn:ss', Now), LevelNames[ALevel], AText]);
  if ActivityLog <> nil then
    ActivityLog.AppendLog(LLine, ALevel);
  // warnings and errors of the activity also go to the common log file
  if ALevel in [nllError, nllFatal] then
    NativeLens.Log.LogError(AText)
  else if ALevel = nllWarning then
    NativeLens.Log.Log(AText, llWarning);
  try
    ForceDirectories(ExtractFilePath(ActivityLogFile));
    if FileExists(ActivityLogFile) and (TFile.GetSize(ActivityLogFile) > 4 * 1024 * 1024) then
      TFile.Delete(ActivityLogFile);
    TFile.AppendAllText(ActivityLogFile, LLine + sLineBreak, TEncoding.UTF8);
  except
    // The log file is a convenience only.
  end;
end;

// Short-lived notification for events that matter (also in the activity log, which the caller writes).
// A message about a process (AKey = its identity key) gets the buttons "Open in analyzer" (the inspector of the process) and, for a scan,
// "Show scan" (the scan result in the Scans tab).
procedure TfrmNativeLens.Notify(const AText: string; const ASeverity: TNimbusNotificationSeverity; const ASeconds: Integer;
  const AKey: string; const AWithScan: Boolean);
var
  LMessage: TThemedIdeNotificationMessage;
  LAction: TThemedIdeNotificationAction;
begin
  // floats over the page under the tab row: the tabs and the rows do not move when a note appears
  if MainTabs.ActivePage <> nil then
    FloatNoteBar(NoteBar, MainTabs.ActivePage)
  else
    FloatNoteBar(NoteBar, MainTabs);
  NoteBar.Visible := True;
  LMessage := NoteBar.ShowNotification(AText, ASeverity, False, ASeconds * 1000);
  if (AKey = '') or (LMessage = nil) then
    Exit;
  FNoteKeys.AddOrSetValue(LMessage.ID, AKey);
  LAction := LMessage.Actions.Add;
  LAction.Text := 'Open in analyzer';
  LAction.Style := nnasCompactButton;
  if AWithScan then
  begin
    LAction := LMessage.Actions.Add;
    LAction.Text := 'Show scan';
    LAction.Style := nnasCompactButton;
  end;
end;

// a click on the text of the message opens the process in the analyzer
procedure TfrmNativeLens.NoteClick(Sender: TObject; AMessage: TThemedIdeNotificationMessage);
var
  LKey: string;
  LIndex: Integer;
begin
  if not FNoteKeys.TryGetValue(AMessage.ID, LKey) then
    Exit;
  LIndex := ProcessIndexOfKey(LKey);
  if LIndex >= 0 then
    OpenInspector(LIndex)
  else
    SetStatus('That process has ended');
end;

procedure TfrmNativeLens.NoteAction(Sender: TObject; AMessage: TThemedIdeNotificationMessage; AAction: TThemedIdeNotificationAction);
var
  LKey: string;
  LIndex, I: Integer;
begin
  if not FNoteKeys.TryGetValue(AMessage.ID, LKey) then
    Exit;
  LIndex := ProcessIndexOfKey(LKey);
  if AAction.Index = 0 then
  begin
    if LIndex >= 0 then
      OpenInspector(LIndex)
    else
      SetStatus('That process has ended');
  end
  else
    for I := FScanResults.Count - 1 downto 0 do
      if MakeEvidenceKey(FScanResults[I].Identity.ProcessId, FScanResults[I].Identity.CreateTime) = LKey then
      begin
        SelectScanResult(I);
        Break;
      end;
end;

procedure TfrmNativeLens.NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
begin
  FNoteKeys.Remove(AID);
  NoteBar.Visible := NoteBar.Messages.Count > 0;
end;

function TfrmNativeLens.ActivityLogFile: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'activity.log';
end;

// Saves memory and files of a suspicious process right away; the work runs on the capture worker.
procedure TfrmNativeLens.StartCapture(const AIndex: Integer; const ATrigger, ARuleId, ASeverity, AReason: string;
  const AScore: Integer; const AMemory: TMemoryList; const AThreads: TArray<TNativeThreadInfo>;
  const AModulePaths: TArray<string>; const AManual: Boolean);
var
  LRequest: TCaptureRequest;
  LInfo: TNativeProcessInfo;
  LDetails: TProcessDetails;
  LKey, LName: string;
  LPid: UInt64;
  LAlive: IAliveFlag;
  I: Integer;
begin
  LInfo := FProcesses[AIndex];
  LKey := IdentityKey(LInfo);
  LRequest := Default(TCaptureRequest);
  LRequest.Identity.ProcessId := LInfo.ProcessId;
  LRequest.Identity.CreateTime := LInfo.CreateTime;
  LRequest.ImageName := LInfo.ImageName;
  LRequest.ImagePath := CachedImagePath(AIndex);
  LRequest.ParentPid := LInfo.ParentProcessId;
  for I := 0 to High(FProcesses) do
    if (FProcesses[I].ProcessId = LInfo.ParentProcessId) and (FProcesses[I].CreateTime <= LInfo.CreateTime) then
    begin
      LRequest.ParentName := FProcesses[I].ImageName;
      Break;
    end;
  if DetailsOf(AIndex, LDetails) then
    LRequest.CommandLine := LDetails.CommandLine;
  LRequest.Trigger := ATrigger;
  LRequest.RuleId := ARuleId;
  LRequest.Severity := ASeverity;
  LRequest.Score := AScore;
  LRequest.Reason := AReason;
  LRequest.Memory := AMemory;
  LRequest.Threads := AThreads;
  LRequest.ModulePaths := AModulePaths;
  LRequest.ScanForImages := True;
  if AManual then
    LRequest.MaxBytes := 256 * 1024 * 1024;
  FCaptureStamp.AddOrSetValue(LKey, GetTickCount64);
  LName := LInfo.ImageName;
  LPid := LInfo.ProcessId;
  LAlive := FCapturePool.Alive;
  FCapturePool.Submit(
    procedure
    var
      LResult: TCaptureResult;
    begin
      try
        LResult := CaptureEvidence(LRequest);
      except
        on E: Exception do
        begin
          LResult := Default(TCaptureResult);
          LResult.Message := E.Message;
        end;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            CaptureDone(LKey, LName, LPid, AManual, LResult);
        end);
    end);
end;

procedure TfrmNativeLens.CaptureDone(const AKey, AName: string; const APid: UInt64; const AManual: Boolean;
  const AResult: TCaptureResult);
var
  LText: string;
begin
  if not AResult.Saved then
  begin
    LogActivity(Format('Capture of %s (PID %d) saved nothing: %s', [AName, APid, AResult.Message]), nllDebug);
    if AManual then
      Notify(Format('Nothing was saved for %s (PID %d): %s', [AName, APid, AResult.Message]), nnsWarning, 9);
    Exit;
  end;
  LText := Format('Evidence saved for %s (PID %d): %d item(s), %d KB, %d PE image(s) without a file%s - %s',
    [AName, APid, AResult.Items, AResult.Bytes div 1024, AResult.PeImages,
     IfThen(AResult.DotNetImages > 0, Format(' (%d .NET)', [AResult.DotNetImages]), ''), AResult.Folder]);
  LogActivity(LText, nllWarning);
  if AResult.PeImages > 0 then
  begin
    AddAlert(AKey, 'capture', Format('%d PE image(s) found in memory without a backing file%s; saved to %s',
      [AResult.PeImages, IfThen(AResult.DotNetImages > 0, Format(' (%d .NET)', [AResult.DotNetImages]), ''),
       AResult.Folder]), hsHigh);
    Notify(LText, nnsError, 20);
  end
  else
    Notify(LText, nnsWarning, 12);
end;

// Decides whether the deep result of a process justifies saving evidence now.
procedure TfrmNativeLens.MaybeCapture(const AIndex: Integer; const AContext: THeuristicContext;
  const AResult: THeuristicResult);
var
  LFinding, LTop: THeuristicFinding;
  LPaths: TList<string>;
  LPath, LKey: string;
  LFound, LHigh: Boolean;
  LStamp: UInt64;
  LTrust: TFileTrustInfo;
begin
  if not FSettings.AutoCapture then
    Exit;
  if (AIndex < 0) or (AIndex >= Length(FProcesses)) or (FProcesses[AIndex].ProcessId <= 4) or
    (FProcesses[AIndex].ProcessId = GetCurrentProcessId) then
    Exit;
  // JIT runtimes make the memory rules noisy; a foreign DLL in such a process is still worth the capture
  if IsJitContext(AContext) then
  begin
    LFound := False;
    for LFinding in AResult.Findings do
      if (LFinding.Score >= 15) and (SameText(LFinding.RuleId, 'sideload') or SameText(LFinding.RuleId, 'dll-duplicate')) then
        LFound := True;
    if not LFound then
      Exit;
  end;
  LKey := IdentityKey(FProcesses[AIndex]);
  if FCaptureStamp.TryGetValue(LKey, LStamp) and (GetTickCount64 - LStamp < 120000) then
    Exit;
  LFound := False;
  LHigh := False;
  LTop := Default(THeuristicFinding);
  LPaths := TList<string>.Create;
  try
    for LFinding in AResult.Findings do
    begin
      if LFinding.Score < 15 then
        Continue;
      if (not LFound) or (LFinding.Score > LTop.Score) then
        LTop := LFinding;
      LFound := True;
      if LFinding.Severity = hsHigh then
        LHigh := True;
      for LPath in LFinding.Paths do
        LPaths.Add(LPath);
    end;
    if not LFound then
      Exit;
    // a file the user trusts or with a valid signature is only captured for the strongest findings
    if (IsTrustedIndex(AIndex) or (TrustOf(AIndex, LTrust) and SameText(LTrust.Verdict, 'Trusted'))) and not LHigh then
      Exit;
    StartCapture(AIndex, 'auto', LTop.RuleId, HeuristicSeverityText(LTop.Severity), LTop.Text, AResult.Score,
      AContext.Memory, AContext.Threads, LPaths.ToArray, False);
  finally
    LPaths.Free;
  end;
end;

// Menu command: capture everything of the chosen process, also for JIT runtimes.
procedure TfrmNativeLens.CaptureNowItemClick(AIndex: Integer);
var
  LThreads: TList<TNativeThreadInfo>;
  LArray: TArray<TNativeThreadInfo>;
  I: Integer;
begin
  if (AIndex < 0) or (AIndex >= Length(FProcesses)) then
    Exit;
  if FProcesses[AIndex].ProcessId <= 4 then
  begin
    SetStatus('This process cannot be captured');
    Exit;
  end;
  LThreads := TList<TNativeThreadInfo>.Create;
  try
    for I := 0 to High(FThreads) do
      if (FThreads[I].Identity.ProcessId = FProcesses[AIndex].ProcessId) and
        (FThreads[I].Identity.CreateTime = FProcesses[AIndex].CreateTime) then
        LThreads.Add(FThreads[I]);
    LArray := LThreads.ToArray;
    ResolveThreadStarts(LArray);
    StartCapture(AIndex, 'manual', 'manual', 'Info', 'Captured on request', 0, nil, LArray, nil, True);
  finally
    LThreads.Free;
  end;
  SetStatus(Format('Capturing %s (PID %d)...', [FProcesses[AIndex].ImageName, FProcesses[AIndex].ProcessId]));
end;

procedure TfrmNativeLens.CaptureProcessItemClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if SelectedProcess(LIndex) then
    CaptureNowItemClick(LIndex)
  else
    SetStatus('Select a process first');
end;

procedure TfrmNativeLens.OpenCaptureItemClick(Sender: TObject);
begin
  ForceDirectories(CaptureRoot);
  ShellExecute(0, 'open', PChar(CaptureRoot), nil, nil, SW_SHOWNORMAL);
end;

procedure TfrmNativeLens.OpenLogItemClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Filter := 'Log files (*.log;*.txt;*.json;*.csv)|*.log;*.txt;*.json;*.csv|All files (*.*)|*.*';
    LDialog.InitialDir := ExtractFilePath(ActivityLogFile);
    LDialog.FileName := ActivityLogFile;
    LDialog.Options := LDialog.Options + [ofFileMustExist];
    if LDialog.Execute then
      ShowLogWindow(LDialog.FileName, False);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmNativeLens.SetStatus(const AMessage: string);
begin
  FStatusNote := AMessage;
  FNoteUntil := GetTickCount64 + NoteDurationMs;
  StatusLabel.Caption := AMessage;
  LogActivity(AMessage, nllInfo);
end;

procedure TfrmNativeLens.UpdateStatus;
var
  LMemory: TMemoryStatusEx;
  LMemoryText: string;
begin
  if (FStatusNote <> '') and (GetTickCount64 > FNoteUntil) then
    FStatusNote := '';
  if FStatusNote <> '' then
    StatusLabel.Caption := FStatusNote
  else
    StatusLabel.Caption := 'Backend: ' + FSampler.BackendName;
  LMemoryText := '';
  LMemory.dwLength := SizeOf(LMemory);
  if GlobalMemoryStatusEx(LMemory) then
    LMemoryText := Format('   Memory %d%% (%s of %s)', [LMemory.dwMemoryLoad,
      FormatBytes(LMemory.ullTotalPhys - LMemory.ullAvailPhys), FormatBytes(LMemory.ullTotalPhys)]);
  CountLabel.Caption := Format('%d of %d processes   CPU %.0f%%%s',
    [Length(FView), Length(FProcesses), FCpuPercent, LMemoryText]);
end;

function TfrmNativeLens.SelectedProcess(out AIndex: Integer): Boolean;
var
  LRow: Integer;
begin
  LRow := ProcessList.SelectedIndex;
  Result := (LRow >= 0) and (LRow < Length(FView));
  if Result then
    AIndex := FView[LRow]
  else
    AIndex := -1;
end;

function TfrmNativeLens.SelectedIdentity(out AIdentity: TNativeProcessIdentity): Boolean;
var
  LIndex: Integer;
begin
  Result := SelectedProcess(LIndex);
  if Result then
  begin
    AIdentity.ProcessId := FProcesses[LIndex].ProcessId;
    AIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  end;
end;

procedure TfrmNativeLens.RebuildNameMap;
var
  I: Integer;
begin
  FNameByPid.Clear;
  for I := 0 to High(FProcesses) do
    FNameByPid.AddOrSetValue(Cardinal(FProcesses[I].ProcessId), FProcesses[I].ImageName);
end;

function TfrmNativeLens.ProcessNameOf(const APid: Cardinal): string;
begin
  if not FNameByPid.TryGetValue(APid, Result) then
    Result := '';
end;

procedure TfrmNativeLens.ReportSamplerError(const AMessage: string);
begin
  SetStatus('Refresh failed: ' + AMessage);
end;

procedure TfrmNativeLens.ReportJobError(const AMessage: string);
begin
  SetStatus('Background job failed: ' + AMessage);
end;

procedure TfrmNativeLens.PlainItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

{ ---------------------------------------------------------------- processes }

function TfrmNativeLens.IdentityKey(const AInfo: TNativeProcessInfo): string;
begin
  Result := UIntToStr(AInfo.ProcessId) + ':' + IntToStr(AInfo.CreateTime);
end;

function TfrmNativeLens.BadgeRank(const AInfo: TNativeProcessInfo): Integer;
var
  LBadge: TScanBadge;
begin
  if FBadges.TryGetValue(IdentityKey(AInfo), LBadge) then
    Result := Ord(LBadge.State) + 1
  else
    Result := 0;
end;

function TfrmNativeLens.CompareProcesses(const ALeft, ARight: Integer): Integer;
var
  LLeft, LRight: TNativeProcessInfo;
begin
  LLeft := FProcesses[ALeft];
  LRight := FProcesses[ARight];
  case FSortTag of
    0: Result := CompareText(LLeft.ImageName, LRight.ImageName);
    1: Result := TComparer<NativeUInt>.Default.Compare(LLeft.ProcessId, LRight.ProcessId);
    2: Result := TComparer<NativeUInt>.Default.Compare(LLeft.ParentProcessId, LRight.ParentProcessId);
    3: Result := TComparer<Double>.Default.Compare(FStats[ALeft].CpuPercent, FStats[ARight].CpuPercent);
    4: Result := TComparer<UInt64>.Default.Compare(FStats[ALeft].WorkingSetBytes, FStats[ARight].WorkingSetBytes);
    5: Result := TComparer<UInt64>.Default.Compare(FStats[ALeft].PrivateBytes, FStats[ARight].PrivateBytes);
    6: Result := TComparer<Cardinal>.Default.Compare(LLeft.ThreadCount, LRight.ThreadCount);
    7: Result := TComparer<Cardinal>.Default.Compare(LLeft.HandleCount, LRight.HandleCount);
    8: Result := TComparer<Double>.Default.Compare(FStats[ALeft].ReadRate, FStats[ARight].ReadRate);
    9: Result := TComparer<Double>.Default.Compare(FStats[ALeft].WriteRate, FStats[ARight].WriteRate);
    10: Result := TComparer<Cardinal>.Default.Compare(LLeft.SessionId, LRight.SessionId);
    11: Result := TComparer<Integer>.Default.Compare(BadgeRank(LLeft), BadgeRank(LRight));
    12: Result := TComparer<Int64>.Default.Compare(LLeft.CreateTime, LRight.CreateTime);
    13: Result := TComparer<Integer>.Default.Compare(RiskScore(ALeft), RiskScore(ARight));
    14..18: Result := CompareText(ExtraText(ALeft, FSortTag), ExtraText(ARight, FSortTag));
  else
    Result := 0;
  end;
  if Result = 0 then
    Result := TComparer<NativeUInt>.Default.Compare(LLeft.ProcessId, LRight.ProcessId);
  if FSortDirection = vlsdDescending then
    Result := -Result;
end;

procedure TfrmNativeLens.RebuildView;
var
  LIndices: TList<Integer>;
  I: Integer;
  LInfo: TNativeProcessInfo;
begin
  LIndices := TList<Integer>.Create;
  try
    for I := 0 to High(FProcesses) do
    begin
      LInfo := FProcesses[I];
      if (FFilterText = '') or ContainsText(LInfo.ImageName, FFilterText) or
        (UIntToStr(LInfo.ProcessId) = FFilterText) then
        LIndices.Add(I);
    end;
    if FSortDirection <> vlsdNone then
      LIndices.Sort(TComparer<Integer>.Construct(
        function(const ALeft, ARight: Integer): Integer
        begin
          Result := CompareProcesses(ALeft, ARight);
        end));
    if TreeModeItem.Checked and (FFilterText = '') then
      BuildTreeView(LIndices)
    else
    begin
      FView := LIndices.ToArray;
      FDepths := nil;
    end;
  finally
    LIndices.Free;
  end;
end;

// Parents before children, siblings in the current sort order. A parent id only
// counts when that process was already running when the child started.
procedure TfrmNativeLens.BuildTreeView(const ASorted: TList<Integer>);
var
  LPidToIndex: TDictionary<NativeUInt, Integer>;
  LChildren: TObjectDictionary<Integer, TList<Integer>>;
  LRoots, LOrder, LDepth: TList<Integer>;
  LVisited: TArray<Boolean>;
  LKids: TList<Integer>;
  I, LParent: Integer;

  procedure Visit(const AIndex, ADepthValue: Integer);
  var
    LKid: Integer;
    LList: TList<Integer>;
  begin
    if LVisited[AIndex] then
      Exit;
    LVisited[AIndex] := True;
    LOrder.Add(AIndex);
    LDepth.Add(ADepthValue);
    if LChildren.TryGetValue(AIndex, LList) then
      for LKid in LList do
        Visit(LKid, ADepthValue + 1);
  end;

begin
  LPidToIndex := TDictionary<NativeUInt, Integer>.Create;
  LChildren := TObjectDictionary<Integer, TList<Integer>>.Create([doOwnsValues]);
  LRoots := TList<Integer>.Create;
  LOrder := TList<Integer>.Create;
  LDepth := TList<Integer>.Create;
  try
    SetLength(LVisited, Length(FProcesses));
    for I := 0 to High(FProcesses) do
      LPidToIndex.AddOrSetValue(FProcesses[I].ProcessId, I);
    for I in ASorted do
    begin
      if LPidToIndex.TryGetValue(FProcesses[I].ParentProcessId, LParent) and (LParent <> I) and
        (FProcesses[LParent].CreateTime <= FProcesses[I].CreateTime) then
      begin
        if not LChildren.TryGetValue(LParent, LKids) then
        begin
          LKids := TList<Integer>.Create;
          LChildren.Add(LParent, LKids);
        end;
        LKids.Add(I);
      end
      else
        LRoots.Add(I);
    end;
    for I in LRoots do
      Visit(I, 0);
    for I in ASorted do
      Visit(I, 0);
    FView := LOrder.ToArray;
    FDepths := LDepth.ToArray;
  finally
    LDepth.Free;
    LOrder.Free;
    LRoots.Free;
    LChildren.Free;
    LPidToIndex.Free;
  end;
end;

procedure TfrmNativeLens.TreeModeItemClick(Sender: TObject);
var
  LSelected: TNativeProcessIdentity;
  LHad: Boolean;
  I: Integer;
begin
  LHad := SelectedIdentity(LSelected);
  TreeModeItem.Checked := not TreeModeItem.Checked;
  RebuildView;
  ProcessList.ItemCount := Length(FView);
  ProcessList.RefreshData;
  if LHad then
    for I := 0 to High(FView) do
      if (FProcesses[FView[I]].ProcessId = LSelected.ProcessId) and
        (FProcesses[FView[I]].CreateTime = LSelected.CreateTime) then
      begin
        ProcessList.SelectedIndex := I;
        ProcessList.ScrollToIndex(I);
        Break;
      end;
end;

procedure TfrmNativeLens.OpenScanDumpsItemClick(Sender: TObject);
begin
  ForceDirectories(ScanDumpDirectory);
  OpenShellPath('', ScanDumpDirectory);
end;

procedure TfrmNativeLens.ApplySample(const ASample: TSystemSample);
var
  LSelected: TNativeProcessIdentity;
  LHadSelection: Boolean;
  LRow, I: Integer;
begin
  // Selection is tracked by PID plus CreateTime so a reused PID is not mistaken
  // for the previously selected process.
  LHadSelection := SelectedIdentity(LSelected);
  FProcesses := ASample.Processes;
  FStats := ASample.Stats;
  FThreads := ASample.Threads;
  FCpuPercent := ASample.CpuPercent;
  RebuildNameMap;
  AutoScanNewProcesses;
  RunProcessHeuristics;
  SweepDeep;
  SweepDetails;
  RebuildView;
  ProcessList.ItemCount := Length(FView);
  ProcessList.RefreshData;
  if LHadSelection then
    for I := 0 to High(FView) do
    begin
      LRow := FView[I];
      if (FProcesses[LRow].ProcessId = LSelected.ProcessId) and
        (FProcesses[LRow].CreateTime = LSelected.CreateTime) then
      begin
        ProcessList.SelectedIndex := I;
        Break;
      end;
    end;
  RebuildThreadRows;
  if MainTabs.ActivePage = HeurTab then
    UpdateDeepHeuristics;
  if MainTabs.ActivePage = OverviewTab then
    RebuildOverview;
  UpdateElevationBar;
  UpdateScanActivity;
  UpdateStatus;
end;

procedure TfrmNativeLens.ProcessListGetItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
var
  LBadge: TScanBadge;
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex < 0) or (AIndex >= Length(FView)) then
    Exit;
  if FBadges.TryGetValue(IdentityKey(FProcesses[FView[AIndex]]), LBadge) and
    (LBadge.State = sbSuspicious) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end
  else if RiskScore(FView[AIndex]) >= 40 then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmNativeLens.ProcessListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LIndex: Integer;
  LInfo: TNativeProcessInfo;
  LBadge: TScanBadge;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FView)) then
    Exit;
  LIndex := FView[ARowIndex];
  LInfo := FProcesses[LIndex];
  case AColumn.Tag of
    0:
      if (ARowIndex < Length(FDepths)) and (FDepths[ARowIndex] > 0) then
        AText := StringOfChar(' ', (FDepths[ARowIndex] - 1) * 3) + Char($2514) + Char($2500) + ' ' +
          LInfo.ImageName
      else
        AText := LInfo.ImageName;
    1: AText := UIntToStr(LInfo.ProcessId);
    2: AText := UIntToStr(LInfo.ParentProcessId);
    3: AText := Format('%.1f', [FStats[LIndex].CpuPercent]);
    4: AText := FormatBytes(FStats[LIndex].WorkingSetBytes);
    5: AText := FormatBytes(FStats[LIndex].PrivateBytes);
    6: AText := IntToStr(LInfo.ThreadCount);
    7: AText := IntToStr(LInfo.HandleCount);
    8: AText := FormatRate(FStats[LIndex].ReadRate);
    9: AText := FormatRate(FStats[LIndex].WriteRate);
    10: AText := IntToStr(LInfo.SessionId);
    11:
      if FBadges.TryGetValue(IdentityKey(LInfo), LBadge) then
        case LBadge.State of
          sbQueued: AText := 'Queued';
          sbScanning: AText := 'Scanning...';
          sbClean: AText := 'Clean';
          sbSuspicious: AText := Format('SUSPICIOUS (%d)', [LBadge.Findings]);
          sbError: AText := 'Scan failed';
          sbCancelled: AText := 'Cancelled';
        end
      else
        AText := '';
    12: AText := FileTimeToText(LInfo.CreateTime);
    13: AText := HeuristicScoreText(RiskScore(LIndex));
    14..18: AText := ExtraText(LIndex, AColumn.Tag);
  end;
end;

procedure TfrmNativeLens.ProcessListSortRequested(Sender: TObject;
  AColumn: TThemedVirtualListColumn; ADirection: TThemedVirtualListSortDirection;
  AMultiColumn: Boolean);
begin
  FSortTag := AColumn.Tag;
  FSortDirection := ADirection;
  RebuildView;
  ProcessList.RefreshData;
end;

procedure TfrmNativeLens.ProcessListFilterRequested(Sender: TObject;
  const AFilterText: string; var AItemCount: Integer);
begin
  FFilterText := Trim(AFilterText);
  RebuildView;
  AItemCount := Length(FView);
  UpdateStatus;
end;

procedure TfrmNativeLens.ProcessListSelectionChanged(Sender: TObject);
begin
  RequestModulesForSelection;
  RebuildThreadRows;
  if MainTabs.ActivePage = MemoryTab then
    RequestMemory(False)
  else if MainTabs.ActivePage = HeurTab then
  begin
    RequestMemory(False);
    UpdateDeepHeuristics;
  end
  else if MainTabs.ActivePage = HandlesTab then
    RequestHandles(False);
  if EtwSelectedCheck.Checked then
    RebuildEtwView;
end;

procedure TfrmNativeLens.MainTabsChange(Sender: TObject);
begin
  if MainTabs.ActivePage = MemoryTab then
    RequestMemory(False)
  else if MainTabs.ActivePage = HeurTab then
  begin
    RequestMemory(False);
    UpdateDeepHeuristics;
  end
  else if MainTabs.ActivePage = HandlesTab then
    RequestHandles(False)
  else if MainTabs.ActivePage = OverviewTab then
    RebuildOverview
  else if MainTabs.ActivePage = ThreadsTab then
    RebuildThreadRows
  else if (MainTabs.ActivePage = HexTab) and (not FHexIsMemory) and (FHexFile = '') then
    HexProcessImageItemClick(nil);
end;

{ ---------------------------------------------------------------- modules }

procedure TfrmNativeLens.RequestModulesForSelection;
var
  LIndex: Integer;
  LIdentity: TNativeProcessIdentity;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  // The periodic refresh re-selects the same process; only a different
  // process (PID plus CreateTime) starts a new capture.
  if FModulesRequested and (FModulesFor.ProcessId = LIdentity.ProcessId) and
    (FModulesFor.CreateTime = LIdentity.CreateTime) then
    Exit;
  FModulesRequested := True;
  FModulesOk := False;
  FModulesFor := LIdentity;
  FModules := nil;
  RebuildModuleView;
  ModulesInfoLabel.Caption := Format('Loading modules of %s (PID %d)...',
    [FProcesses[LIndex].ImageName, LIdentity.ProcessId]);
  FModuleLoader.Request(LIdentity);
end;

procedure TfrmNativeLens.ModulesLoaded(const AIdentity: TNativeProcessIdentity;
  const AModules: TModuleList; const ASuccess: Boolean);
begin
  if (AIdentity.ProcessId <> FModulesFor.ProcessId) or
    (AIdentity.CreateTime <> FModulesFor.CreateTime) then
    Exit;
  FModulesOk := ASuccess;
  if ASuccess then
  begin
    FModules := AModules;
    ModulesInfoLabel.Caption := Format('PID %d: %d modules', [AIdentity.ProcessId, Length(AModules)]);
  end
  else
  begin
    FModules := nil;
    ModulesInfoLabel.Caption := Format('PID %d: module snapshot unavailable (access denied or process exited)',
      [AIdentity.ProcessId]);
  end;
  RebuildModuleView;
  RebuildThreadRows;
  UpdateDeepHeuristics;
end;

procedure TfrmNativeLens.ModuleListGetCellText(Sender: TObject; ARowIndex: Integer;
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

procedure TfrmNativeLens.RebuildModuleView;
var
  I: Integer;
begin
  FModuleView.Clear;
  for I := 0 to High(FModules) do
    if ContainsAny(FModuleFilter, ['0x' + IntToHex(FModules[I].BaseAddress, 16),
      FModules[I].ImageName]) then
      FModuleView.Add(I);
  ModuleList.ItemCount := FModuleView.Count;
  ModuleList.RefreshData;
end;

procedure TfrmNativeLens.ModuleFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FModuleFilter := Trim(AFilterText);
  RebuildModuleView;
  AItemCount := FModuleView.Count;
end;

procedure TfrmNativeLens.ModuleItemActivate(Sender: TObject; AIndex: Integer);
begin
  HexModuleMemoryItemClick(Sender);
end;

function TfrmNativeLens.SelectedModuleIndex(out AIndex: Integer): Boolean;
var
  LRow: Integer;
begin
  LRow := ModuleList.SelectedIndex;
  Result := (LRow >= 0) and (LRow < FModuleView.Count) and (FModuleView[LRow] < Length(FModules));
  if Result then
    AIndex := FModuleView[LRow];
end;

function TfrmNativeLens.SelectedImagePath(out APath: string): Boolean;
var
  LIndex: Integer;
begin
  Result := False;
  if not SelectedProcess(LIndex) then
    Exit;
  APath := ProcessImagePath(FProcesses[LIndex].ProcessId);
  if (APath = '') and FModulesOk and (Length(FModules) > 0) and
    (FModulesFor.ProcessId = FProcesses[LIndex].ProcessId) then
    APath := FModules[0].ImageName;
  Result := APath <> '';
end;

function TfrmNativeLens.ModuleOfAddress(const AAddress: UInt64): string;
var
  I: Integer;
begin
  Result := '';
  if not FModulesOk then
    Exit;
  for I := 0 to High(FModules) do
    if (AAddress >= FModules[I].BaseAddress) and
      (AAddress < FModules[I].BaseAddress + FModules[I].ImageSize) then
      Exit(Format('%s+0x%x', [ExtractFileName(FModules[I].ImageName),
        AAddress - FModules[I].BaseAddress]));
  if AAddress = 0 then
    Exit('(start address not available)');
  Result := '(no module - unbacked)';
end;

{ ---------------------------------------------------------------- threads }

procedure TfrmNativeLens.RebuildThreadRows;
var
  LIndex, I: Integer;
  LThread: TNativeThreadInfo;
begin
  FThreadRows.Clear;
  if SelectedProcess(LIndex) then
  begin
    for I := 0 to High(FThreads) do
      if (FThreads[I].Identity.ProcessId = FProcesses[LIndex].ProcessId) and
        (FThreads[I].Identity.CreateTime = FProcesses[LIndex].CreateTime) and
        ThreadMatches(FThreads[I]) then
        FThreadRows.Add(FThreads[I]);
    FThreadRows.Sort(TComparer<TNativeThreadInfo>.Construct(
      function(const ALeft, ARight: TNativeThreadInfo): Integer
      begin
        Result := TComparer<NativeUInt>.Default.Compare(ALeft.ThreadId, ARight.ThreadId);
      end));
    // the snapshot has 0 as start address without administrator rights: the threads of the shown process are asked themselves
    for I := 0 to FThreadRows.Count - 1 do
      if FThreadRows[I].StartAddress = 0 then
      begin
        LThread := FThreadRows[I];
        LThread.StartAddress := NativeUInt(ThreadStartOf(LThread.ThreadId));
        FThreadRows[I] := LThread;
      end;
    ThreadsInfoLabel.Caption := Format('%s (PID %d): %d threads',
      [FProcesses[LIndex].ImageName, FProcesses[LIndex].ProcessId, FThreadRows.Count]);
  end
  else
    ThreadsInfoLabel.Caption := 'Select a process in the Processes tab';
  ThreadList.ItemCount := FThreadRows.Count;
  ThreadList.RefreshData;
end;

function TfrmNativeLens.ThreadMatches(const AThread: TNativeThreadInfo): Boolean;
begin
  Result := (FThreadFilter = '') or
    ContainsAny(FThreadFilter, [UIntToStr(AThread.ThreadId), IntToHex(AThread.StartAddress, 1),
      ModuleOfAddress(AThread.StartAddress)]);
end;

procedure TfrmNativeLens.ThreadFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FThreadFilter := Trim(AFilterText);
  RebuildThreadRows;
  AItemCount := FThreadRows.Count;
end;

procedure TfrmNativeLens.ThreadListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
const
  States: array[0..9] of string = ('Initialized', 'Ready', 'Running', 'Standby', 'Terminated',
    'Waiting', 'Transition', 'DeferredReady', 'GateWait', 'WaitingForProcessInSwap');
  WaitReasons: array[0..20] of string = ('Executive', 'FreePage', 'PageIn', 'PoolAllocation',
    'DelayExecution', 'Suspended', 'UserRequest', 'WrExecutive', 'WrFreePage', 'WrPageIn',
    'WrPoolAllocation', 'WrDelayExecution', 'WrSuspended', 'WrUserRequest', 'WrEventPair',
    'WrQueue', 'WrLpcReceive', 'WrLpcReply', 'WrVirtualMemory', 'WrPageOut', 'WrRendezvous');
var
  LThread: TNativeThreadInfo;
begin
  if (ARowIndex < 0) or (ARowIndex >= FThreadRows.Count) then
    Exit;
  LThread := FThreadRows[ARowIndex];
  case AColumn.Tag of
    0: AText := UIntToStr(LThread.ThreadId);
    1: AText := '0x' + IntToHex(LThread.StartAddress, 16);
    2: AText := ModuleOfAddress(LThread.StartAddress);
    3:
      if LThread.State <= High(States) then
        AText := States[LThread.State]
      else
        AText := IntToStr(LThread.State);
    4:
      if LThread.State <> 5 then
        AText := ''
      else if LThread.WaitReason <= High(WaitReasons) then
        AText := WaitReasons[LThread.WaitReason]
      else
        AText := IntToStr(LThread.WaitReason);
    5: AText := IntToStr(LThread.Priority);
    6: AText := IntToStr(LThread.BasePriority);
    7: AText := IntToStr(LThread.ContextSwitches);
    8: AText := UIntToStr(UInt64(LThread.KernelTime) div 10000);
    9: AText := UIntToStr(UInt64(LThread.UserTime) div 10000);
    10: AText := FileTimeToText(LThread.CreateTime);
  end;
end;

{ ---------------------------------------------------------------- memory }

procedure TfrmNativeLens.RequestMemory(const AForce: Boolean);
var
  LIdentity: TNativeProcessIdentity;
  LIndex: Integer;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  if (not AForce) and FMemoryRequested and (FMemoryFor.ProcessId = LIdentity.ProcessId) and
    (FMemoryFor.CreateTime = LIdentity.CreateTime) then
    Exit;
  // the rows of the process shown before must not be read as those of this one while its map is loading: the deep checks would judge it, and save evidence, with
  // foreign memory. A forced reload of the same process keeps its rows until the new ones are there.
  if not FMemoryRequested or (FMemoryFor.ProcessId <> LIdentity.ProcessId) or (FMemoryFor.CreateTime <> LIdentity.CreateTime) then
  begin
    FMemory := nil;
    RebuildMemoryView;
  end;
  FMemoryRequested := True;
  FMemoryFor := LIdentity;
  FMemoryLoader.Request(LIdentity);
  MemoryInfoLabel.Caption := Format('Walking the address space of %s (PID %d)...',
    [FProcesses[LIndex].ImageName, LIdentity.ProcessId]);
end;

procedure TfrmNativeLens.MemoryLoaded(const AIdentity: TNativeProcessIdentity;
  const ARows: TMemoryList; const ASuccess: Boolean; const AMessage: string);
begin
  if (AIdentity.ProcessId <> FMemoryFor.ProcessId) or
    (AIdentity.CreateTime <> FMemoryFor.CreateTime) then
    Exit;
  if not ASuccess then
  begin
    FMemory := nil;
    RebuildMemoryView;
    MemoryInfoLabel.Caption := Format('PID %d: memory map unavailable (%s)',
      [AIdentity.ProcessId, AMessage]);
    Exit;
  end;
  FMemory := ARows;
  RebuildMemoryView;
  UpdateDeepHeuristics;
end;

procedure TfrmNativeLens.RebuildMemoryView;
var
  I, LFlagged: Integer;
  LPrivate: UInt64;
begin
  FMemoryView.Clear;
  LFlagged := 0;
  LPrivate := 0;
  for I := 0 to High(FMemory) do
  begin
    if FMemory[I].Flag <> mfNone then
      Inc(LFlagged);
    if (FMemory[I].State = $1000) and (FMemory[I].MemType = $20000) then
      Inc(LPrivate, FMemory[I].RegionSize);
    if ((not MemoryFlaggedCheck.Checked) or (FMemory[I].Flag <> mfNone)) and
      MemoryRowMatches(FMemory[I]) then
      FMemoryView.Add(I);
  end;
  MemoryList.ItemCount := FMemoryView.Count;
  MemoryList.RefreshData;
  if FMemoryRequested and (Length(FMemory) > 0) then
    MemoryInfoLabel.Caption := Format('PID %d: %d regions, %d flagged, %s private committed',
      [FMemoryFor.ProcessId, Length(FMemory), LFlagged, FormatBytes(LPrivate)]);
end;

procedure TfrmNativeLens.MemoryFilterChanged(Sender: TObject);
begin
  RebuildMemoryView;
end;

function TfrmNativeLens.MemoryRowMatches(const ARow: TMemoryRow): Boolean;
begin
  Result := (FMemoryFilter = '') or
    ContainsAny(FMemoryFilter, ['0x' + IntToHex(ARow.BaseAddress, 16), IntToHex(ARow.BaseAddress, 1),
      MemoryStateText(ARow.State), MemoryTypeText(ARow.MemType), MemoryProtectText(ARow.Protect),
      ARow.MappedName, MemoryRowFlagText(ARow)]);
end;

procedure TfrmNativeLens.MemoryFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FMemoryFilter := Trim(AFilterText);
  RebuildMemoryView;
  AItemCount := FMemoryView.Count;
end;

procedure TfrmNativeLens.MemoryItemActivate(Sender: TObject; AIndex: Integer);
begin
  HexRegionItemClick(Sender);
end;

procedure TfrmNativeLens.MemoryListGetItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < FMemoryView.Count) and
    IsSuspiciousRegion(FMemory[FMemoryView[AIndex]]) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end;
end;

procedure TfrmNativeLens.MemoryListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: TMemoryRow;
begin
  if (ARowIndex < 0) or (ARowIndex >= FMemoryView.Count) then
    Exit;
  LRow := FMemory[FMemoryView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LRow.BaseAddress, 16);
    1: AText := FormatBytes(LRow.RegionSize);
    2: AText := MemoryStateText(LRow.State);
    3: AText := MemoryTypeText(LRow.MemType);
    4: AText := MemoryProtectText(LRow.Protect);
    5:
      if LRow.AllocationBase <> 0 then
        AText := '0x' + IntToHex(LRow.AllocationBase, 16);
    6: AText := LRow.MappedName;
    7: AText := MemoryRowFlagText(LRow);
  end;
end;

{ ---------------------------------------------------------------- handles }

procedure TfrmNativeLens.RequestHandles(const AForce: Boolean);
var
  LIdentity: TNativeProcessIdentity;
  LIndex: Integer;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  if (not AForce) and FHandlesRequested and (FHandlesFor.ProcessId = LIdentity.ProcessId) and
    (FHandlesFor.CreateTime = LIdentity.CreateTime) then
    Exit;
  FHandlesRequested := True;
  FHandlesFor := LIdentity;
  FHandleLoader.Request(LIdentity);
  HandlesInfoLabel.Caption := Format('Reading handles of %s (PID %d)...',
    [FProcesses[LIndex].ImageName, LIdentity.ProcessId]);
end;

procedure TfrmNativeLens.HandlesLoaded(const AIdentity: TNativeProcessIdentity;
  const ARows: THandleList; const ASuccess: Boolean; const AMessage: string);
begin
  if (AIdentity.ProcessId <> FHandlesFor.ProcessId) or
    (AIdentity.CreateTime <> FHandlesFor.CreateTime) then
    Exit;
  if not ASuccess then
  begin
    FHandles := nil;
    RebuildHandleView;
    HandlesInfoLabel.Caption := Format('PID %d: handle table unavailable (%s)',
      [AIdentity.ProcessId, AMessage]);
    Exit;
  end;
  FHandles := ARows;
  RebuildHandleView;
end;

procedure TfrmNativeLens.RebuildHandleView;
var
  I: Integer;
  LText: string;
begin
  LText := Trim(HandleFilterBox.Text);
  FHandleView.Clear;
  for I := 0 to High(FHandles) do
    if (LText = '') or ContainsText(FHandles[I].TypeName, LText) or
      ContainsText(IntToHex(FHandles[I].HandleValue, 1), LText) or
      ContainsText(IntToHex(FHandles[I].GrantedAccess, 1), LText) then
      FHandleView.Add(I);
  HandleList.ItemCount := FHandleView.Count;
  HandleList.RefreshData;
  if FHandlesRequested and (Length(FHandles) > 0) then
    HandlesInfoLabel.Caption := Format('PID %d: %d handles (%d shown)',
      [FHandlesFor.ProcessId, Length(FHandles), FHandleView.Count]);
end;

procedure TfrmNativeLens.HandleFilterChanged(Sender: TObject);
begin
  RebuildHandleView;
end;

procedure TfrmNativeLens.HandleListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: THandleRow;
begin
  if (ARowIndex < 0) or (ARowIndex >= FHandleView.Count) then
    Exit;
  LRow := FHandles[FHandleView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LRow.HandleValue, 4);
    1: AText := LRow.TypeName;
    2: AText := '0x' + IntToHex(LRow.GrantedAccess, 8);
    3: AText := AttributesText(LRow.Attributes);
  end;
end;

{ ---------------------------------------------------------------- network }

procedure TfrmNativeLens.ApplyNetwork(const ASnapshot: TNetworkSnapshot);
begin
  FConnections := ASnapshot;
  RebuildNetworkView;
end;

function TfrmNativeLens.ConnectionMatches(const AConnection: TNativeNetworkConnection): Boolean;
begin
  Result := (FNetworkFilter = '') or
    ContainsAny(FNetworkFilter, [
      AConnection.LocalEndpoint.Address + ':' + IntToStr(AConnection.LocalEndpoint.Port),
      AConnection.RemoteEndpoint.Address + ':' + IntToStr(AConnection.RemoteEndpoint.Port),
      IntToStr(AConnection.ProcessId), ProcessNameOf(AConnection.ProcessId),
      IfThen(AConnection.Protocol = nnpTcp, 'TCP', 'UDP')]);
end;

procedure TfrmNativeLens.RebuildNetworkView;
var
  I: Integer;
begin
  FNetworkView.Clear;
  for I := 0 to High(FConnections) do
    if ConnectionMatches(FConnections[I]) then
      FNetworkView.Add(I);
  NetworkList.ItemCount := FNetworkView.Count;
  NetworkList.RefreshData;
end;

procedure TfrmNativeLens.NetworkFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FNetworkFilter := Trim(AFilterText);
  RebuildNetworkView;
  AItemCount := FNetworkView.Count;
end;

procedure TfrmNativeLens.NetworkListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
const
  TcpStates: array[1..12] of string = ('CLOSED', 'LISTEN', 'SYN_SENT', 'SYN_RCVD',
    'ESTABLISHED', 'FIN_WAIT1', 'FIN_WAIT2', 'CLOSE_WAIT', 'CLOSING', 'LAST_ACK',
    'TIME_WAIT', 'DELETE_TCB');
var
  LConnection: TNativeNetworkConnection;
begin
  if (ARowIndex < 0) or (ARowIndex >= FNetworkView.Count) then
    Exit;
  LConnection := FConnections[FNetworkView[ARowIndex]];
  case AColumn.Tag of
    0:
      begin
        if LConnection.Protocol = nnpTcp then AText := 'TCP' else AText := 'UDP';
        if LConnection.Family = nnfIPv4 then AText := AText + '4' else AText := AText + '6';
      end;
    1: AText := LConnection.LocalEndpoint.Address + ':' + IntToStr(LConnection.LocalEndpoint.Port);
    2:
      if LConnection.Protocol = nnpTcp then
        AText := LConnection.RemoteEndpoint.Address + ':' + IntToStr(LConnection.RemoteEndpoint.Port)
      else
        AText := '-';
    3:
      if (LConnection.Protocol = nnpTcp) and (LConnection.TcpState >= 1) and
        (LConnection.TcpState <= 12) then
        AText := TcpStates[LConnection.TcpState]
      else
        AText := '-';
    4: AText := IntToStr(LConnection.ProcessId);
    5: AText := ProcessNameOf(LConnection.ProcessId);
  end;
end;

{ ---------------------------------------------------------------- etw }

procedure TfrmNativeLens.ApplyEtwState(const AMessage: string);
begin
  FEtwState := AMessage;
  EtwInfoLabel.Caption := AMessage;
end;

function TfrmNativeLens.EtwRowMatches(const ARow: TEtwRow): Boolean;
var
  LKind: TNativeObservationKind;
  LText: string;
  LIndex: Integer;
begin
  LKind := ARow.Observation.Kind;
  case EtwKindCombo.ItemIndex of
    1: Result := LKind in [TNativeObservationKind.ThreadStart, TNativeObservationKind.ThreadStop];
    2: Result := LKind in [TNativeObservationKind.ImageLoad, TNativeObservationKind.ImageUnload];
    3: Result := LKind in [TNativeObservationKind.FileRead, TNativeObservationKind.FileWrite];
    4: Result := LKind in [TNativeObservationKind.NetworkSend, TNativeObservationKind.NetworkReceive,
         TNativeObservationKind.NetworkConnect, TNativeObservationKind.NetworkDisconnect,
         TNativeObservationKind.NetworkAccept, TNativeObservationKind.NetworkReconnect,
         TNativeObservationKind.NetworkRetransmit];
    5: Result := LKind = TNativeObservationKind.RegistryOperation;
    6: Result := LKind in [TNativeObservationKind.HardFault, TNativeObservationKind.CpuSample,
         TNativeObservationKind.VirtualAlloc, TNativeObservationKind.VirtualFree];
  else
    Result := True;
  end;
  if not Result then
    Exit;
  if EtwSelectedCheck.Checked then
  begin
    if (not SelectedProcess(LIndex)) or
      (FProcesses[LIndex].ProcessId <> ARow.Observation.Identity.ProcessId) then
      Exit(False);
  end;
  LText := Trim(EtwFilterBox.Text);
  if LText <> '' then
    Result := ContainsText(ARow.Observation.Description, LText) or
      ContainsText(ProcessNameOf(Cardinal(ARow.Observation.Identity.ProcessId)), LText) or
      (UIntToStr(ARow.Observation.Identity.ProcessId) = LText);
end;

procedure TfrmNativeLens.RebuildEtwView;
var
  I: Integer;
begin
  FEtwView.Clear;
  for I := 0 to FEtwRows.Count - 1 do
    if EtwRowMatches(FEtwRows[I]) then
      FEtwView.Add(I);
  EtwList.ItemCount := FEtwView.Count;
  EtwList.RefreshData;
  if AutoScrollItem.Checked and (FEtwView.Count > 0) then
    EtwList.ScrollToIndex(FEtwView.Count - 1);
end;

procedure TfrmNativeLens.EtwFilterChanged(Sender: TObject);
begin
  RebuildEtwView;
end;

// Live triggers: an image loaded from a temporary or download folder, or a thread
// that starts outside every module, adds evidence and queues a scan.
procedure TfrmNativeLens.HandleEtwTrigger(const AObservation: TNativeProcessObservation);
var
  LIndex: Integer;
  LKey: string;
  LInfo: TNativeProcessInfo;
  LAgeSeconds: Int64;
  LNow: TFileTime;
  LNowValue: Int64;
begin
  case AObservation.Kind of
    TNativeObservationKind.ImageLoad:
      begin
        if (AObservation.Description = '') or not IsUserWritablePath(AObservation.Description) then
          Exit;
        LIndex := FindProcessIndex(AObservation.Identity);
        if LIndex < 0 then
          Exit;
        LInfo := FProcesses[LIndex];
        if EvidenceStore.Add(IdentityKey(LInfo), 'etw-image', hsMedium, 20,
          'ETW: loaded ' + AObservation.Description) then
        begin
          SetStatus(Format('ETW: %s (PID %d) loaded %s', [LInfo.ImageName, LInfo.ProcessId,
            AObservation.Description]));
          if AutoScanItem.Checked and IsScanCandidate(LInfo) then
            EnqueueScan(LInfo, stAuto);
        end;
      end;
    TNativeObservationKind.ThreadStart:
      begin
        if AObservation.Address = 0 then
          Exit;
        LIndex := FindProcessIndex(AObservation.Identity);
        if LIndex < 0 then
          Exit;
        // Threads of a starting process are expected; only later ones are checked.
        GetSystemTimeAsFileTime(LNow);
        LNowValue := Int64(LNow.dwLowDateTime) or (Int64(LNow.dwHighDateTime) shl 32);
        LAgeSeconds := (LNowValue - FProcesses[LIndex].CreateTime) div 10000000;
        if LAgeSeconds < 10 then
          Exit;
        LKey := IdentityKey(FProcesses[LIndex]);
        CheckThreadStart(LIndex, AObservation.Address);
      end;
  end;
end;

procedure TfrmNativeLens.CheckThreadStart(const AIndex: Integer; const AAddress: UInt64);
const
  MaxJobs = 6;
  MinGapMs = 4000;
var
  LKey: string;
  LLast, LNow: UInt64;
  LInfo: TNativeProcessInfo;
  LIdentity: TNativeProcessIdentity;
  LAlive: IAliveFlag;
begin
  LInfo := FProcesses[AIndex];
  LKey := IdentityKey(LInfo);
  LNow := GetTickCount64;
  if FEtwLast.TryGetValue(LKey, LLast) and (LNow - LLast < MinGapMs) then
    Exit;
  if FEtwJobs >= MaxJobs then
    Exit;
  FEtwLast.AddOrSetValue(LKey, LNow);
  Inc(FEtwJobs);
  LIdentity.ProcessId := LInfo.ProcessId;
  LIdentity.CreateTime := LInfo.CreateTime;
  LAlive := FPool.Alive;
  FPool.Submit(
    procedure
    var
      LSource: INativeImageSnapshotSource;
      LModules: TModuleList;
      LOk, LInside: Boolean;
      LModule: TNativeImageInfo;
    begin
      LModules := nil;
      LInside := True;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        LOk := LSource.TryCaptureProcess(LIdentity, LModules);
      except
        LOk := False;
      end;
      if LOk then
      begin
        LInside := False;
        for LModule in LModules do
          if (AAddress >= UInt64(LModule.BaseAddress)) and
            (AAddress < UInt64(LModule.BaseAddress) + UInt64(LModule.ImageSize)) then
          begin
            LInside := True;
            Break;
          end;
      end;
      TThread.Queue(nil,
        procedure
        var
          LCurrent: Integer;
        begin
          if not LAlive.IsAlive then
            Exit;
          Dec(FEtwJobs);
          if LInside then
            Exit;
          LCurrent := FindProcessIndex(LIdentity);
          if LCurrent < 0 then
            Exit;
          if EvidenceStore.Add(IdentityKey(FProcesses[LCurrent]), 'etw-thread', hsMedium, 25,
            Format('ETW: a thread started at 0x%s outside every module', [IntToHex(AAddress, 16)])) then
          begin
            SetStatus(Format('ETW: thread start outside every module in %s (PID %d)',
              [FProcesses[LCurrent].ImageName, FProcesses[LCurrent].ProcessId]));
            if AutoScanItem.Checked and IsScanCandidate(FProcesses[LCurrent]) then
              EnqueueScan(FProcesses[LCurrent], stAuto);
          end;
        end);
    end);
end;

procedure TfrmNativeLens.ApplyEtwObservations(const AObservations: TObservationList;
  const AHealth: TEtwHealth);
var
  LRow: TEtwRow;
  I: Integer;
begin
  LRow.Received := Now;
  for I := 0 to High(AObservations) do
  begin
    if FSettings.EtwTriggers then
      HandleEtwTrigger(AObservations[I]);
    LRow.Observation := AObservations[I];
    FEtwRows.Add(LRow);
    if EtwRowMatches(LRow) then
      FEtwView.Add(FEtwRows.Count - 1);
  end;
  if FEtwRows.Count > MaxEtwRows + EtwTrimRows then
  begin
    FEtwRows.DeleteRange(0, FEtwRows.Count - MaxEtwRows);
    // View entries are indexes into FEtwRows, so they are rebuilt after a trim.
    RebuildEtwView;
  end
  else if Length(AObservations) > 0 then
  begin
    EtwList.ItemCount := FEtwView.Count;
    EtwList.RefreshData;
    if AutoScrollItem.Checked and (FEtwView.Count > 0) then
      EtwList.ScrollToIndex(FEtwView.Count - 1);
  end;
  EtwInfoLabel.Caption := Format(
    'ETW running  gen %d  restarts %d  etw lost %d  queue dropped %d  observations dropped %d (pending %d)  dispatch dropped %d  rows %d/%d',
    [AHealth.Generation, AHealth.Restarts, AHealth.EtwEventsLost, AHealth.TraceQueueDropped,
     AHealth.ObservationsDropped, AHealth.ObservationsPending, AHealth.DispatchDropped,
     FEtwView.Count, FEtwRows.Count]);
end;

procedure TfrmNativeLens.EtwListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: TEtwRow;
begin
  if (ARowIndex < 0) or (ARowIndex >= FEtwView.Count) then
    Exit;
  LRow := FEtwRows[FEtwView[ARowIndex]];
  case AColumn.Tag of
    0: AText := FormatDateTime('hh:nn:ss', LRow.Received);
    1: AText := GetEnumName(TypeInfo(TNativeObservationKind), Ord(LRow.Observation.Kind));
    2: AText := UIntToStr(LRow.Observation.Identity.ProcessId);
    3: AText := ProcessNameOf(Cardinal(LRow.Observation.Identity.ProcessId));
    4: AText := IntToStr(LRow.Observation.ThreadId);
    5:
      begin
        AText := LRow.Observation.Description;
        if LRow.Observation.Address <> 0 then
          AText := Trim('0x' + IntToHex(LRow.Observation.Address, 16) + ' ' + AText);
      end;
  end;
end;

{ ---------------------------------------------------------------- scans }

function TfrmNativeLens.CurrentScanOptions: TLensScanOptions;
begin
  Result.ScanHooks := HooksItem.Checked;
  Result.ScanIat := IatItem.Checked;
  Result.ScanShellcode := ShellcodeItem.Checked;
  Result.ScanThreads := ThreadScanItem.Checked;
  Result.ScanData := DataScanItem.Checked;
  Result.SaveReports := SaveReportsItem.Checked;
  Result.IatMode := FSettings.IatMode;
  Result.ShellcodeMode := FSettings.ShellcodeMode;
  Result.DataMode := FSettings.DataMode;
  Result.ObfuscationMode := FSettings.ObfuscationMode;
  Result.DotNetPolicy := FSettings.DotNetPolicy;
  Result.UseReflection := FSettings.UseReflection;
  Result.IgnoredModules := FSettings.IgnoredModules;
  Result.DumpSuspicious := FSettings.DumpSuspicious;
  Result.DumpMode := FSettings.DumpMode;
  Result.ImportRecovery := FSettings.ImportRecovery;
  Result.MiniDump := FSettings.MiniDump;
end;

function TfrmNativeLens.IsScanCandidate(const AInfo: TNativeProcessInfo): Boolean;
begin
  Result := (AInfo.ProcessId > 4) and (AInfo.ProcessId <> GetCurrentProcessId) and
    (AInfo.CreateTime > 0) and
    not SameText(AInfo.ImageName, 'Memory Compression') and
    not SameText(AInfo.ImageName, 'Registry') and
    not SameText(AInfo.ImageName, 'Secure System');
end;

procedure TfrmNativeLens.SetBadge(const AKey: string; const AState: TScanBadgeState;
  const AFindings: Cardinal);
var
  LBadge: TScanBadge;
begin
  LBadge.State := AState;
  LBadge.Findings := AFindings;
  FBadges.AddOrSetValue(AKey, LBadge);
end;

function TfrmNativeLens.EnqueueScan(const AInfo: TNativeProcessInfo;
  const ATrigger: TScanTrigger): Boolean;
var
  LRequest: TScanRequest;
begin
  LRequest.Identity.ProcessId := AInfo.ProcessId;
  LRequest.Identity.CreateTime := AInfo.CreateTime;
  LRequest.ProcessName := AInfo.ImageName;
  LRequest.Trigger := ATrigger;
  if ATrigger = stAuto then
    LRequest.DelayMs := AutoScanDelayMs
  else
    LRequest.DelayMs := 0;
  LRequest.Options := CurrentScanOptions;
  Result := FScanner.Enqueue(LRequest);
  if Result then
    SetBadge(IdentityKey(AInfo), sbQueued, 0);
end;

// New processes are identified by PID plus CreateTime against the previous
// sample; the first sample only establishes the baseline.
procedure TfrmNativeLens.AutoScanNewProcesses;
var
  LCurrent: TDictionary<string, Boolean>;
  LKey: string;
  I: Integer;
begin
  LCurrent := TDictionary<string, Boolean>.Create;
  try
    for I := 0 to High(FProcesses) do
    begin
      LKey := IdentityKey(FProcesses[I]);
      LCurrent.AddOrSetValue(LKey, True);
      if FSeenReady and AutoScanItem.Checked and not FSeen.ContainsKey(LKey) and
        IsScanCandidate(FProcesses[I]) then
        EnqueueScan(FProcesses[I], stAuto);
    end;
    // Badges of processes that no longer exist are dropped; the Scans tab keeps
    // the history.
    for LKey in FBadges.Keys.ToArray do
      if not LCurrent.ContainsKey(LKey) then
        FBadges.Remove(LKey);
    FSeen.Free;
    FSeen := LCurrent;
    LCurrent := nil;
  finally
    LCurrent.Free;
  end;
  FSeenReady := True;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.ScanStarted(const AIdentity: TNativeProcessIdentity;
  const AProcessName: string);
begin
  FScanName := AProcessName;
  FScanPid := AIdentity.ProcessId;
  FScanTick := GetTickCount64;
  LogActivity(Format('Scan started: %s (PID %d)', [AProcessName, AIdentity.ProcessId]), nllDebug);
  SetBadge(UIntToStr(AIdentity.ProcessId) + ':' + IntToStr(AIdentity.CreateTime), sbScanning, 0);
  ProcessList.RefreshData;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.ScanFinished(const AResult: TScanResult);
var
  LKey: string;
  LState: TScanBadgeState;
begin
  LKey := UIntToStr(AResult.Identity.ProcessId) + ':' + IntToStr(AResult.Identity.CreateTime);
  case AResult.Verdict of
    svClean: LState := sbClean;
    svSuspicious: LState := sbSuspicious;
    svCancelled: LState := sbCancelled;
  else
    LState := sbError;
  end;
  SetBadge(LKey, LState, AResult.Suspicious);
  case AResult.Verdict of
    svClean: LogActivity(Format('Scan clean: %s (PID %d)', [AResult.ProcessName, AResult.Identity.ProcessId]), nllSuccess);
    svCancelled: LogActivity(Format('Scan cancelled: %s (PID %d)', [AResult.ProcessName, AResult.Identity.ProcessId]), nllWarning);
    svSuspicious:
      begin
        LogActivity(Format('Scan suspicious: %s (PID %d), patched %d, IAT %d, replaced %d, implants %d',
          [AResult.ProcessName, AResult.Identity.ProcessId, AResult.Patched, AResult.IatHooked, AResult.Replaced,
           AResult.ImplantedPe + AResult.ImplantedShellcode]), nllError);
        Notify(Format('Suspicious: %s (PID %d) - patched code %d, IAT hooks %d, replaced %d, implants %d',
          [AResult.ProcessName, AResult.Identity.ProcessId, AResult.Patched, AResult.IatHooked, AResult.Replaced,
           AResult.ImplantedPe + AResult.ImplantedShellcode]), nnsError, 20,
          MakeEvidenceKey(AResult.Identity.ProcessId, AResult.Identity.CreateTime), True);
      end;
  else
    // Background scans of processes that cannot be opened are routine, a manual scan that fails is not.
    if AResult.Trigger = stManual then
    begin
      LogActivity(Format('Scan failed: %s (PID %d): %s', [AResult.ProcessName, AResult.Identity.ProcessId,
        AResult.ErrorText]), nllWarning);
      Notify(Format('Scan failed: %s (PID %d): %s', [AResult.ProcessName, AResult.Identity.ProcessId,
        AResult.ErrorText]), nnsWarning, 9, MakeEvidenceKey(AResult.Identity.ProcessId, AResult.Identity.CreateTime), True);
    end
    else
      LogActivity(Format('Scan failed: %s (PID %d): %s', [AResult.ProcessName, AResult.Identity.ProcessId,
        AResult.ErrorText]), nllDebug);
  end;
  AddScanEvidence(AResult);
  ReactToDetection(AResult);
  // Background scans of processes that cannot be opened would only add noise.
  if (AResult.Trigger = stAuto) and (AResult.Verdict = svError) then
    Inc(FAutoSkipped)
  else
  begin
    FScanResults.Add(AResult);
    if FScanResults.Count > MaxScanResults then
      FScanResults.DeleteRange(0, FScanResults.Count - MaxScanResults);
    RebuildScanView;
    if AResult.Trigger = stManual then
      SelectScanResult(FScanResults.Count - 1);
  end;
  if AResult.Verdict = svSuspicious then
  begin
    Inc(FSuspiciousTotal);
    Caption := Format('NativeLens - %d suspicious', [FSuspiciousTotal]);
    SetStatus(Format('Suspicious: %s (PID %d) - patched %d, IAT %d, replaced %d, implants %d',
      [AResult.ProcessName, AResult.Identity.ProcessId, AResult.Patched, AResult.IatHooked,
       AResult.Replaced, AResult.ImplantedPe + AResult.ImplantedShellcode]));
    FlashWindow(Handle, True);
  end
  else if (AResult.Verdict = svError) and (AResult.Trigger = stManual) then
    SetStatus(Format('Scan of %s (PID %d) failed: %s',
      [AResult.ProcessName, AResult.Identity.ProcessId, AResult.ErrorText]));
  ProcessList.RefreshData;
  UpdateScanInfo;
end;

// Scan findings feed the risk score; a newer scan of the same process replaces the old ones.
procedure TfrmNativeLens.AddScanEvidence(const AResult: TScanResult);
const
  Rules: array[0..9] of string = ('scan-hooks', 'scan-replaced', 'scan-header', 'scan-implant',
    'scan-iat', 'scan-unreachable', 'scan-implant-data', 'scan-implant-jit', 'scan-hooks-runtime', 'scan-iat-signed');
var
  LKey, LRule: string;
  LJit: Boolean;
  LRwx, LRest, LRestPe: Integer;
begin
  if AResult.Verdict in [svError, svCancelled] then
    Exit;
  LKey := MakeEvidenceKey(AResult.Identity.ProcessId, AResult.Identity.CreateTime);
  for LRule in Rules do
    EvidenceStore.ClearRule(LKey, LRule);
  // patches and import hooks of a signed component are listed as information; the signature is that of the file, checked by the scan worker (see ClassifyTrustedChanges)
  if Integer(AResult.Patched) - Integer(AResult.PatchedTrustedRuntime) > 0 then
    EvidenceStore.Add(LKey, 'scan-hooks', hsHigh, 40,
      Format('Scan: %d module(s) with patched or hooked code', [Integer(AResult.Patched) - Integer(AResult.PatchedTrustedRuntime)]));
  if AResult.PatchedTrustedRuntime > 0 then
    EvidenceStore.Add(LKey, 'scan-hooks-runtime', hsInfo, 0,
      Format('Scan: the .NET runtime patched its own code (%s, file with a valid signature); normal while .NET runs', [AResult.PatchedTrustedText]));
  if AResult.Replaced > 0 then
    EvidenceStore.Add(LKey, 'scan-replaced', hsHigh, 60,
      Format('Scan: %d module(s) replaced in memory (hollowing indicator)', [AResult.Replaced]));
  if AResult.HeaderModified > 0 then
    EvidenceStore.Add(LKey, 'scan-header', hsHigh, 45,
      Format('Scan: %d module header(s) modified', [AResult.HeaderModified]));
  // the implants are weighed by where they are: only the ones in executable memory count high. A region that is not executable (the data scan finds them) holds
  // data that looks like code or a PE and cannot run as it is; private RWX code in a program that generates code at run time (.NET, a script host, a browser) is what
  // a JIT runtime makes. Both are listed, with a low weight, so that the numbers stay visible.
  LJit := AResult.IsManaged or IsJitHost(AResult.ProcessName);
  LRwx := IfThen(LJit, Integer(AResult.ImplantedRwxCode), 0);
  LRest := Max(0, Integer(AResult.ImplantedPe + AResult.ImplantedShellcode) - Integer(AResult.ImplantedNonExec) - LRwx);
  LRestPe := Max(0, Integer(AResult.ImplantedPe) - Integer(AResult.ImplantedNonExecPe));
  if LRest > 0 then
    EvidenceStore.Add(LKey, 'scan-implant', hsHigh, 55,
      Format('Scan: %d implanted PE(s), %d implanted shellcode region(s) in executable memory',
        [Min(LRestPe, LRest), LRest - Min(LRestPe, LRest)]));
  if AResult.ImplantedNonExecPe > 0 then
    EvidenceStore.Add(LKey, 'scan-implant-data', hsLow, 10,
      Format('Scan: %d region(s) in memory that is not executable look like shellcode or a PE (%d PE); found by the data scan, nothing there runs as it is',
        [AResult.ImplantedNonExec, AResult.ImplantedNonExecPe]))
  else if AResult.ImplantedNonExec > 0 then
    EvidenceStore.Add(LKey, 'scan-implant-data', hsInfo, 0,
      Format('Scan: %d region(s) in memory that is not executable look like shellcode; found by the data scan (data often matches the patterns), nothing there runs as it is',
        [AResult.ImplantedNonExec]));
  if LRwx > 0 then
    EvidenceStore.Add(LKey, 'scan-implant-jit', hsInfo, 0,
      Format('Scan: %d private read-write-execute region(s) with code patterns in a program that generates code at run time%s; normal for a JIT runtime',
        [LRwx, IfThen(AResult.IsManaged, ' (.NET)', '')]));
  if Integer(AResult.IatHooked) - Integer(AResult.IatHookedTrusted) > 0 then
    EvidenceStore.Add(LKey, 'scan-iat', hsHigh, 35,
      Format('Scan: %d module(s) with hooked imports', [Integer(AResult.IatHooked) - Integer(AResult.IatHookedTrusted)]));
  if AResult.IatHookedTrusted > 0 then
    EvidenceStore.Add(LKey, 'scan-iat-signed', hsInfo, 0,
      Format('Scan: import hooks that lead into a module with a valid signature, in a module with a valid signature (%s)', [AResult.IatTrustedText]));
  if AResult.UnreachableFile > 0 then
    EvidenceStore.Add(LKey, 'scan-unreachable', hsMedium, 15,
      Format('Scan: %d module file(s) could not be read', [AResult.UnreachableFile]));
end;

// Optional reaction to a suspicious scan (hollows_hunter style). Critical system
// processes are never suspended.
procedure TfrmNativeLens.ReactToDetection(const AResult: TScanResult);
const
  Critical: array[0..9] of string = ('system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe',
    'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe', 'dwm.exe');
var
  LError: string;
  I: Integer;
begin
  if (AResult.Verdict <> svSuspicious) or (FSettings.OnDetection = 0) then
    Exit;
  if (AResult.Identity.ProcessId <= 4) or (AResult.Identity.ProcessId = GetCurrentProcessId) then
    Exit;
  for I := 0 to High(Critical) do
    if SameText(AResult.ProcessName, Critical[I]) then
    begin
      SetStatus(Format('Suspicious: %s (PID %d) is a critical system process and is not suspended',
        [AResult.ProcessName, AResult.Identity.ProcessId]));
      Exit;
    end;
  if FSettings.OnDetection = 1 then
    if LensMessageBox(Handle, PChar(Format('%s (PID %d) looks suspicious.'#13#10'Suspend it so it cannot continue?',
      [AResult.ProcessName, AResult.Identity.ProcessId])), 'NativeLens',
      MB_YESNO or MB_ICONWARNING or MB_DEFBUTTON2) <> IDYES then
      Exit;
  if SuspendProcessById(Cardinal(AResult.Identity.ProcessId), AResult.Identity.CreateTime, LError) then
  begin
    SetStatus(Format('Suspended %s (PID %d); resume it from the inspector', [AResult.ProcessName,
      AResult.Identity.ProcessId]));
    AddAlert(MakeEvidenceKey(AResult.Identity.ProcessId, AResult.Identity.CreateTime), 'response',
      'The process was suspended after a suspicious scan', hsHigh);
  end
  else
    SetStatus('Suspend failed: ' + LError);
end;

procedure TfrmNativeLens.UpdateScanInfo;
var
  LText: string;
begin
  LText := Format('%d results, %d suspicious   queued %d', [FScanResults.Count,
    FSuspiciousTotal, FScanner.PendingCount]);
  if FScanner.Busy then
    LText := LText + '   scanning...';
  if FAutoSkipped > 0 then
    LText := LText + Format('   %d background scans skipped (no access)', [FAutoSkipped]);
  if not AutoScanItem.Checked then
    LText := LText + '   auto-scan off';
  ScansInfoLabel.Caption := LText;
  UpdateScanActivity;
end;

// The bar is only visible while a scan runs or waits; the position cycles on every
// refresh so it is clear that the scanner is alive.
procedure TfrmNativeLens.UpdateScanActivity;
var
  LBusy: Boolean;
  LSeconds: UInt64;
  LText: string;
begin
  LBusy := FScanner.Busy or (FScanner.PendingCount > 0);
  if ScanBarPanel.Visible <> LBusy then
    ScanBarPanel.Visible := LBusy;
  if not LBusy then
    Exit;
  ScanProgress.Position := (ScanProgress.Position + 12) mod 100;
  if FScanner.Busy then
  begin
    LSeconds := (GetTickCount64 - FScanTick) div 1000;
    LText := Format('Scanning %s (PID %d)   %d:%.2d', [FScanName, FScanPid, LSeconds div 60,
      LSeconds mod 60]);
  end
  else
    LText := 'Waiting for the scanner';
  if FScanner.PendingCount > 0 then
    LText := LText + Format('   %d queued', [FScanner.PendingCount]);
  ScanActivityLabel.Caption := LText;
end;

function TfrmNativeLens.ScanDetailText(const AResult: TScanResult; const ASelected: Integer): string;
var
  LLines: TStringList;
  LFinding: TScanFinding;
  I, J: Integer;
begin
  LLines := TStringList.Create;
  try
    LLines.Add(Format('Process:   %s (PID %d)%s%s', [AResult.ProcessName,
      AResult.Identity.ProcessId, IfThen(AResult.Is64Bit, '  64-bit', '  32-bit'),
      IfThen(AResult.IsManaged, '  .NET', '')]));
    if AResult.MainImage <> '' then
      LLines.Add('Image:     ' + AResult.MainImage);
    LLines.Add(Format('Trigger:   %s   started %s   took %d ms',
      [IfThen(AResult.Trigger = stManual, 'Manual', 'Automatic'),
       FormatDateTime('yyyy-mm-dd hh:nn:ss', AResult.Started), AResult.DurationMs]));
    LLines.Add('Verdict:   ' + VerdictText(AResult.Verdict));
    if AResult.ErrorText <> '' then
      LLines.Add('Error:     ' + AResult.ErrorText);
    if not (AResult.Verdict in [svError, svCancelled]) then
    begin
      LLines.Add(Format('Scanned %d modules/regions, skipped %d, errors %d',
        [AResult.Scanned, AResult.Skipped, AResult.Errors]));
      LLines.Add(Format('Suspicious %d: patched %d, IAT hooked %d, replaced %d, header modified %d, ' +
        'implanted PE %d, implanted shellcode %d, unreachable file %d, other %d',
        [AResult.Suspicious, AResult.Patched, AResult.IatHooked, AResult.Replaced,
         AResult.HeaderModified, AResult.ImplantedPe, AResult.ImplantedShellcode,
         AResult.UnreachableFile, AResult.Other]));
      if AResult.ImplantedNonExec + AResult.ImplantedRwxCode > 0 then
        LLines.Add(Format('Implants by memory: %d not executable (data scan; %d of them a PE), %d private read-write-execute code without a PE (what a JIT makes), ' +
          '%d other', [AResult.ImplantedNonExec, AResult.ImplantedNonExecPe, AResult.ImplantedRwxCode,
           Max(0, Integer(AResult.ImplantedPe + AResult.ImplantedShellcode) - Integer(AResult.ImplantedNonExec + AResult.ImplantedRwxCode))]));
    end;
    // a program that makes code at run time (PowerShell, .NET, a browser ...) has memory that looks like shellcode: said, so that the verdict is not taken for more than it is
    if (AResult.Verdict = svSuspicious) and (AResult.ImplantedShellcode > 0) and (AResult.ImplantedPe = 0) and (AResult.Patched = 0) and (AResult.IatHooked = 0) and
      (AResult.Replaced = 0) and (AResult.HeaderModified = 0) and (AResult.IsManaged or IsJitHost(AResult.ProcessName)) then
      LLines.Add('Note:      only memory areas and threads were flagged, in a program that generates code at run time (.NET, script host, browser): this is often normal for such a program; check the findings before you call it a compromise.');
    if AResult.ReportFile <> '' then
      LLines.Add('Report:    ' + AResult.ReportFile);
    if AResult.DumpDirectory <> '' then
      LLines.Add('Dumps:     ' + AResult.DumpDirectory + ' (modified modules and implants)');
    if Length(AResult.Findings) > 0 then
    begin
      LLines.Add('');
      LLines.Add('Findings');
      for I := 0 to High(AResult.Findings) do
      begin
        if (ASelected >= 0) and (I <> ASelected) then
          Continue;
        LFinding := AResult.Findings[I];
        LLines.Add(Format('  [%s] status %d  module %s  size %s  %s',
          [LFinding.Category, LFinding.Status, LFinding.ModuleBase, LFinding.ModuleSize,
           LFinding.ModuleFile]));
        if Length(LFinding.Ranges) = 0 then
          LLines.Add('      ' + LFinding.Detail)
        else
          for J := 0 to High(LFinding.Ranges) do
            LLines.Add(Format('      +0x%x  %d bytes  %s', [LFinding.Ranges[J].Rva,
              LFinding.Ranges[J].Size, LFinding.Ranges[J].Info]));
      end;
    end;
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

procedure TfrmNativeLens.RebuildScanView;
var
  I: Integer;
begin
  // Newest result first.
  FScanView.Clear;
  for I := FScanResults.Count - 1 downto 0 do
    if ContainsAny(FScanFilter, [FScanResults[I].ProcessName,
      UIntToStr(FScanResults[I].Identity.ProcessId), VerdictText(FScanResults[I].Verdict)]) then
      FScanView.Add(I);
  ScanList.ItemCount := FScanView.Count;
  ScanList.RefreshData;
end;

procedure TfrmNativeLens.SelectScanResult(const AResultIndex: Integer);
var
  LRow: Integer;
begin
  LRow := FScanView.IndexOf(AResultIndex);
  if LRow < 0 then
    Exit;
  ScanList.SelectedIndex := LRow;
  ScanListSelectionChanged(nil);
  MainTabs.ActivePage := ScansTab;
end;

procedure TfrmNativeLens.ScanFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FScanFilter := Trim(AFilterText);
  RebuildScanView;
  AItemCount := FScanView.Count;
end;

procedure TfrmNativeLens.ScanListGetItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < FScanView.Count) and
    (FScanResults[FScanView[AIndex]].Verdict = svSuspicious) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end;
end;

// Newest result first.
procedure TfrmNativeLens.ScanListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LResult: TScanResult;
begin
  if (ARowIndex < 0) or (ARowIndex >= FScanView.Count) then
    Exit;
  LResult := FScanResults[FScanView[ARowIndex]];
  case AColumn.Tag of
    0: AText := FormatDateTime('hh:nn:ss', LResult.Started);
    1: AText := LResult.ProcessName;
    2: AText := UIntToStr(LResult.Identity.ProcessId);
    3: AText := IfThen(LResult.Trigger = stManual, 'Manual', 'Auto');
    4: AText := VerdictText(LResult.Verdict);
    5: AText := IntToStr(LResult.Scanned);
    6: AText := IntToStr(LResult.Suspicious);
    7: AText := IntToStr(LResult.Patched);
    8: AText := IntToStr(LResult.IatHooked);
    9: AText := IntToStr(LResult.Replaced);
    10: AText := IntToStr(LResult.HeaderModified);
    11: AText := IntToStr(LResult.ImplantedPe + LResult.ImplantedShellcode);
    12: AText := IntToStr(LResult.DurationMs);
  end;
end;

procedure TfrmNativeLens.ScanListSelectionChanged(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ScanList.SelectedIndex;
  if (LRow < 0) or (LRow >= FScanView.Count) then
  begin
    FShownResult := -1;
    ScanFindingList.ItemCount := 0;
    ScanFindingList.RefreshData;
    ScanDetailBox.Text := '';
    Exit;
  end;
  FShownResult := FScanView[LRow];
  ScanFindingList.ItemCount := Length(FScanResults[FShownResult].Findings);
  ScanFindingList.RefreshData;
  ScanDetailBox.Text := ScanDetailText(FScanResults[FShownResult], -1);
end;

procedure TfrmNativeLens.ScanFindingListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LFinding: TScanFinding;
begin
  if (FShownResult < 0) or (FShownResult >= FScanResults.Count) or (ARowIndex < 0) or
    (ARowIndex >= Length(FScanResults[FShownResult].Findings)) then
    Exit;
  LFinding := FScanResults[FShownResult].Findings[ARowIndex];
  case AColumn.Tag of
    0: AText := LFinding.Category;
    1: AText := LFinding.ModuleBase;
    2: AText := LFinding.ModuleSize;
    3: AText := LFinding.ModuleFile;
  end;
end;

procedure TfrmNativeLens.ScanFindingSelectionChanged(Sender: TObject);
begin
  if (FShownResult < 0) or (FShownResult >= FScanResults.Count) then
    Exit;
  ScanDetailBox.Text := ScanDetailText(FScanResults[FShownResult], ScanFindingList.SelectedIndex);
end;

procedure TfrmNativeLens.ScanSelectedItemClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if not SelectedProcess(LIndex) then
  begin
    SetStatus('Select a process first');
    Exit;
  end;
  if not IsScanCandidate(FProcesses[LIndex]) then
    SetStatus('This process cannot be scanned')
  else if EnqueueScan(FProcesses[LIndex], stManual) then
    SetStatus(Format('Scan queued: %s (PID %d)', [FProcesses[LIndex].ImageName,
      FProcesses[LIndex].ProcessId]))
  else
    SetStatus('This process is already queued or being scanned');
  ProcessList.RefreshData;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.ScanAllItemClick(Sender: TObject);
var
  I, LQueued: Integer;
begin
  LQueued := 0;
  for I := 0 to High(FProcesses) do
    if IsScanCandidate(FProcesses[I]) and EnqueueScan(FProcesses[I], stManual) then
      Inc(LQueued);
  SetStatus(Format('%d processes queued for scanning', [LQueued]));
  ProcessList.RefreshData;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.CancelScansItemClick(Sender: TObject);
var
  LKey: string;
  LBadge: TScanBadge;
begin
  FScanner.CancelPending;
  FScanner.CancelRunning;
  for LKey in FBadges.Keys.ToArray do
    if FBadges.TryGetValue(LKey, LBadge) and (LBadge.State = sbQueued) then
      FBadges.Remove(LKey);
  SetStatus('Scans stopped: pending scans removed, the running scan ends at the next module');
  ProcessList.RefreshData;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.ClearScansItemClick(Sender: TObject);
begin
  FScanResults.Clear;
  FSuspiciousTotal := 0;
  FAutoSkipped := 0;
  Caption := 'NativeLens';
  RebuildScanView;
  FShownResult := -1;
  ScanFindingList.ItemCount := 0;
  ScanFindingList.RefreshData;
  ScanDetailBox.Text := '';
  UpdateScanInfo;
end;

{ ---------------------------------------------------------------- heuristics }

function TfrmNativeLens.CachedImagePath(const AIndex: Integer): string;
var
  LKey: string;
begin
  LKey := IdentityKey(FProcesses[AIndex]);
  if FPathCache.TryGetValue(LKey, Result) then
    Exit;
  if FProcesses[AIndex].ProcessId <= 4 then
    Result := ''
  else
    Result := ProcessImagePath(FProcesses[AIndex].ProcessId);
  FPathCache.Add(LKey, Result);
end;

procedure TfrmNativeLens.RunProcessHeuristics;
var
  I: Integer;
begin
  if FPathCache.Count > 5000 then
    FPathCache.Clear;
  FHeur := FHeuristics.EvaluateProcesses(FProcesses,
    function(AIndex: Integer): string
    begin
      Result := CachedImagePath(AIndex);
    end);
  for I := 0 to High(FHeur) do
    if (FHeur[I].Score >= 40) and not FAlerted.ContainsKey('r:' + IdentityKey(FProcesses[I])) then
    begin
      FAlerted.Add('r:' + IdentityKey(FProcesses[I]), True);
      AddAlert(IdentityKey(FProcesses[I]), 'rule', TopReason(I), hsHigh);
    end;
end;

function TfrmNativeLens.RiskScore(const AIndex: Integer): Integer;
var
  LDeep: THeuristicResult;
  LFinding: THeuristicFinding;
  LKey: string;
  LLoaded: Integer;
begin
  Result := 0;
  if (AIndex < 0) or (AIndex >= Length(FHeur)) or (AIndex >= Length(FProcesses)) then
    Exit;
  Result := FHeur[AIndex].Score;
  LKey := IdentityKey(FProcesses[AIndex]);
  LLoaded := 0;
  if (FHeurDeep.Count > 0) and FHeurDeep.TryGetValue(LKey, LDeep) then
  begin
    Inc(Result, LDeep.Score);
    // foreign DLLs loaded by a signed program: the signature of the program is part of that pattern, so it lowers nothing
    for LFinding in LDeep.Findings do
      if SameText(LFinding.RuleId, 'sideload') or SameText(LFinding.RuleId, 'dll-duplicate') then
        Inc(LLoaded, LFinding.Score);
    Dec(Result, LLoaded);
  end;
  // A trusted file lowers the static rules only; evidence from scans and ETW stays.
  if (Result > 10) and IsTrustedIndex(AIndex) then
    Result := 10;
  Inc(Result, LLoaded);
  Inc(Result, EvidenceStore.Score(LKey));
  Result := Min(100, Result);
end;

// Deep rules need the module list, the memory map and the threads of one process.
// They run for the selected process as soon as that data is loaded, and for every
// other process from the background sweep.
procedure TfrmNativeLens.EvaluateDeepFor(const AIndex: Integer; const AModules: TModuleList;
  const AMemory: TMemoryList);
var
  LContext: THeuristicContext;
  LThreads: TList<TNativeThreadInfo>;
  I: Integer;
begin
  LContext := FHeuristics.BuildContext(FProcesses, AIndex, CachedImagePath(AIndex));
  LThreads := TList<TNativeThreadInfo>.Create;
  try
    for I := 0 to High(FThreads) do
      if (FThreads[I].Identity.ProcessId = FProcesses[AIndex].ProcessId) and
        (FThreads[I].Identity.CreateTime = FProcesses[AIndex].CreateTime) then
        LThreads.Add(FThreads[I]);
    LContext.Threads := LThreads.ToArray;
    // without administrator rights the snapshot has no start addresses: each thread is asked itself (the heuristics look at where threads start)
    ResolveThreadStarts(LContext.Threads);
  finally
    LThreads.Free;
  end;
  LContext.Modules := AModules;
  LContext.HasModules := True;
  LContext.Memory := AMemory;
  LContext.HasMemory := True;
  FHeurDeep.AddOrSetValue(IdentityKey(FProcesses[AIndex]), FHeuristics.Evaluate(LContext, hlDeep));
  MaybeCapture(AIndex, LContext, FHeurDeep[IdentityKey(FProcesses[AIndex])]);
  if (FHeurDeep[IdentityKey(FProcesses[AIndex])].Score >= 40) and
    not FAlerted.ContainsKey('d:' + IdentityKey(FProcesses[AIndex])) then
  begin
    FAlerted.Add('d:' + IdentityKey(FProcesses[AIndex]), True);
    if Length(FHeurDeep[IdentityKey(FProcesses[AIndex])].Findings) > 0 then
      AddAlert(IdentityKey(FProcesses[AIndex]), 'deep check',
        FHeurDeep[IdentityKey(FProcesses[AIndex])].Findings[0].Text,
        HeuristicScoreSeverity(FHeurDeep[IdentityKey(FProcesses[AIndex])].Score));
  end;
end;

procedure TfrmNativeLens.UpdateDeepHeuristics;
var
  LIndex: Integer;
begin
  if SelectedProcess(LIndex) and (LIndex < Length(FHeur)) and FModulesOk and
    FMemoryRequested and (Length(FMemory) > 0) and
    (FModulesFor.ProcessId = FProcesses[LIndex].ProcessId) and
    (FModulesFor.CreateTime = FProcesses[LIndex].CreateTime) and
    (FMemoryFor.ProcessId = FProcesses[LIndex].ProcessId) and
    (FMemoryFor.CreateTime = FProcesses[LIndex].CreateTime) then
  begin
    EvaluateDeepFor(LIndex, FModules, FMemory);
    FDeepStamp.AddOrSetValue(IdentityKey(FProcesses[LIndex]), GetTickCount64);
    ProcessList.RefreshData;
  end;
  if MainTabs.ActivePage = HeurTab then
    RebuildHeurView;
end;

function TfrmNativeLens.FindProcessIndex(const AIdentity: TNativeProcessIdentity): Integer;
var
  I: Integer;
begin
  for I := 0 to High(FProcesses) do
    if (FProcesses[I].ProcessId = AIdentity.ProcessId) and
      (FProcesses[I].CreateTime = AIdentity.CreateTime) then
      Exit(I);
  Result := -1;
end;

// Deep checks for every process, two new ones per refresh so the machine is never
// flooded. Results older than DeepRefreshMs are refreshed.
procedure TfrmNativeLens.SweepDeep;
const
  DeepRefreshMs = 10 * 60 * 1000;
  PerTick = 2;
var
  I, LQueued: Integer;
  LKey: string;
  LStamp, LNow: UInt64;
begin
  Inc(FSweepTicks);
  if (FSweepTicks mod 30) = 0 then
    PruneDead;
  if not FSettings.DeepSweep then
    Exit;
  LNow := GetTickCount64;
  LQueued := 0;
  for I := 0 to High(FProcesses) do
  begin
    if not IsScanCandidate(FProcesses[I]) then
      Continue;
    LKey := IdentityKey(FProcesses[I]);
    if FDeepPending.ContainsKey(LKey) then
      Continue;
    if FDeepStamp.TryGetValue(LKey, LStamp) and (LNow - LStamp < DeepRefreshMs) then
      Continue;
    if FSweepRoundStart = 0 then
    begin
      FSweepRoundStart := LNow;
      FSweepRoundRead := 0;
      FSweepRoundRefused := 0;
      // only the first round says that it starts; later rounds are the refresh or a few new processes
      if FSweepRoundsDone = 0 then
        LogActivity(Format('Background check started: the memory of the processes is read, %d at a time (findings appear here)',
        [PerTick]), nllInfo);
    end;
    EnqueueDeep(I);
    Inc(LQueued);
    if LQueued >= PerTick then
      Break;
  end;
  // nothing left to queue and nothing pending: the round is done
  if (LQueued = 0) and (FDeepPending.Count = 0) and (FSweepRoundStart <> 0) then
  begin
    // a new process or two (a console, a helper) make a round of their own: not worth a line
    if (FSweepRoundsDone = 0) or (FSweepRoundRead + FSweepRoundRefused >= 10) then
      LogActivity(Format('Background check done in %d s: %d process(es) read, %d could not be read%s',
      [(LNow - FSweepRoundStart) div 1000, FSweepRoundRead, FSweepRoundRefused,
       IfThen((FSweepRoundRefused > 0) and not IsElevated, ' (not elevated)', '')]), nllInfo);
    FSweepRoundStart := 0;
    Inc(FSweepRoundsDone);
  end;
end;

// Command line, user and integrity of every process, and hash and signature of
// every image, gathered on two workers a few at a time.
procedure TfrmNativeLens.SweepDetails;
const
  DetailsPerTick = 25;
  TrustPerTick = 1;
  DiePerTick = 2;
var
  I, LDetails, LTrust, LDieCount, LKindCount: Integer;
  LKindKnown: TPeKindInfo;
  LKey, LPath, LPathKey: string;
  LDieKnown: TDieResult;
  LDieOn: Boolean;
begin
  LDetails := 0;
  LTrust := 0;
  LDieCount := 0;
  LKindCount := 0;
  LDieOn := DieAvailable;
  for I := 0 to High(FProcesses) do
  begin
    if FProcesses[I].ProcessId = 0 then
      Continue;
    LKey := IdentityKey(FProcesses[I]);
    if (LDetails < DetailsPerTick) and not FDetails.ContainsKey(LKey) and
      not FDetailPending.ContainsKey(LKey) then
    begin
      FDetailPending.Add(LKey, True);
      Inc(LDetails);
      QueueDetails(LKey, Cardinal(FProcesses[I].ProcessId));
    end;
    if LTrust < TrustPerTick then
    begin
      LPath := CachedImagePath(I);
      LPathKey := LowerCase(LPath);
      if (LPath <> '') and not FFileTrust.ContainsKey(LPathKey) and
        not FTrustPending.ContainsKey(LPathKey) then
      begin
        FTrustPending.Add(LPathKey, True);
        Inc(LTrust);
        QueueTrust(LPath, LPathKey);
      end;
    end;
    // the kind of the program (Delphi, .NET, ...) of the image, a few per tick
    if LKindCount < DiePerTick then
    begin
      LPath := CachedImagePath(I);
      LPathKey := LowerCase(LPath);
      if (LPath <> '') and not FKindPending.ContainsKey(LPathKey) and not CachedKind(LPath, LKindKnown) then
      begin
        FKindPending.Add(LPathKey, True);
        Inc(LKindCount);
        QueueKind(LPath, LPathKey);
      end;
    end;
    // packer and compiler of the image, a few per tick on the worker of the engine
    if LDieOn and (LDieCount < DiePerTick) then
    begin
      LPath := CachedImagePath(I);
      LPathKey := LowerCase(LPath);
      if (LPath <> '') and not FDiePending.ContainsKey(LPathKey) and not DieCachedFile(LPath, LDieKnown) then
      begin
        FDiePending.Add(LPathKey, True);
        Inc(LDieCount);
        QueueDie(LPath, LPathKey);
      end;
    end;
  end;
end;

procedure TfrmNativeLens.QueueKind(const APath, APathKey: string);
var
  LAlive: IAliveFlag;
begin
  LAlive := FDiePool.Alive;
  FDiePool.Submit(
    procedure
    begin
      ComputeKind(APath);
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
          begin
            FKindPending.Remove(APathKey);
            ProcessList.RefreshData;
          end;
        end);
    end);
end;

procedure TfrmNativeLens.QueueDie(const APath, APathKey: string);
var
  LAlive: IAliveFlag;
begin
  LAlive := FDiePool.Alive;
  FDiePool.Submit(
    procedure
    begin
      DieScanFile(APath);
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            FDiePending.Remove(APathKey);
        end);
    end);
end;

// The queue methods take their values as parameters: an anonymous method captures
// variables, not values, so a loop variable would be shared by every queued job.
procedure TfrmNativeLens.QueueDetails(const AKey: string; const APid: Cardinal);
var
  LAlive: IAliveFlag;
begin
  LAlive := FDetailPool.Alive;
  FDetailPool.Submit(
    procedure
    var
      LResult: TProcessDetails;
    begin
      LResult := QueryProcessDetails(APid);
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            DetailsDone(AKey, LResult);
        end);
    end);
end;

procedure TfrmNativeLens.QueueTrust(const APath, APathKey: string);
var
  LAlive: IAliveFlag;
begin
  LAlive := FDetailPool.Alive;
  FDetailPool.Submit(
    procedure
    var
      LInfo: TFileTrustInfo;
    begin
      LInfo := QueryFileTrust(APath);
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            TrustDone(APathKey, LInfo);
        end);
    end);
end;

procedure TfrmNativeLens.DetailsDone(const AKey: string; const ADetails: TProcessDetails);
begin
  FDetailPending.Remove(AKey);
  FDetails.AddOrSetValue(AKey, ADetails);
end;

procedure TfrmNativeLens.TrustDone(const APathKey: string; const AInfo: TFileTrustInfo);
begin
  FTrustPending.Remove(APathKey);
  FFileTrust.AddOrSetValue(APathKey, AInfo);
end;

function TfrmNativeLens.DetailsOf(const AIndex: Integer; out ADetails: TProcessDetails): Boolean;
begin
  Result := (AIndex >= 0) and (AIndex < Length(FProcesses)) and
    FDetails.TryGetValue(IdentityKey(FProcesses[AIndex]), ADetails);
end;

function TfrmNativeLens.TrustOf(const AIndex: Integer; out AInfo: TFileTrustInfo): Boolean;
var
  LPath: string;
begin
  Result := False;
  if (AIndex < 0) or (AIndex >= Length(FProcesses)) then
    Exit;
  LPath := CachedImagePath(AIndex);
  Result := (LPath <> '') and FFileTrust.TryGetValue(LowerCase(LPath), AInfo);
end;

function TfrmNativeLens.IsTrustedIndex(const AIndex: Integer): Boolean;
var
  LInfo: TFileTrustInfo;
begin
  Result := False;
  if not TrustOf(AIndex, LInfo) then
    Exit;
  if TrustStore.IsTrusted(LInfo.Sha256, LInfo.Signer, LInfo.Verdict) then
    Exit(True);
  // Files signed by Microsoft (verified signature) count as trusted unless switched off.
  Result := FSettings.TrustMicrosoft and SameText(LInfo.Verdict, 'Trusted') and
    StartsText('Microsoft', SubjectCommonName(LInfo.Signer));
end;

function TfrmNativeLens.ExtraText(const AIndex, ATag: Integer): string;
var
  LDetails: TProcessDetails;
  LInfo: TFileTrustInfo;
  LDie: TDieResult;
  LKind: TPeKindInfo;
  LPath: string;
begin
  Result := '';
  case ATag of
    14:
      if DetailsOf(AIndex, LDetails) then
        Result := LDetails.UserName;
    15:
      if DetailsOf(AIndex, LDetails) then
        Result := LDetails.Integrity + IfThen(LDetails.Elevated, ' (elevated)', '');
    16:
      if TrustOf(AIndex, LInfo) then
      begin
        Result := SignerText(LInfo);
        if IsTrustedIndex(AIndex) then
          Result := Result + ' [trusted]';
      end;
    17:
      if DetailsOf(AIndex, LDetails) then
        Result := LDetails.CommandLine;
    18:
      begin
        LPath := CachedImagePath(AIndex);
        if (LPath <> '') and DieCachedFile(LPath, LDie) then
          Result := DieShortText(LDie);
        if (Result = '') and (LPath <> '') and CachedKind(LPath, LKind) then
          Result := PeKindText(LKind);
      end;
  end;
end;

// Rule findings, deep findings and evidence of one process, highest score first.
function TfrmNativeLens.CollectFindings(const AIndex: Integer): TArray<THeuristicFinding>;
var
  LList: TList<THeuristicFinding>;
  LDeep: THeuristicResult;
  LKey: string;
begin
  LList := TList<THeuristicFinding>.Create;
  try
    if (AIndex >= 0) and (AIndex < Length(FHeur)) then
    begin
      LKey := IdentityKey(FProcesses[AIndex]);
      LList.AddRange(FHeur[AIndex].Findings);
      if FHeurDeep.TryGetValue(LKey, LDeep) then
        LList.AddRange(LDeep.Findings);
      LList.AddRange(EvidenceStore.Findings(LKey));
    end;
    LList.Sort(TComparer<THeuristicFinding>.Construct(
      function(const ALeft, ARight: THeuristicFinding): Integer
      begin
        Result := ARight.Score - ALeft.Score;
      end));
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

function TfrmNativeLens.TopReason(const AIndex: Integer): string;
var
  LFindings: TArray<THeuristicFinding>;
begin
  LFindings := CollectFindings(AIndex);
  if Length(LFindings) = 0 then
    Result := ''
  else
    Result := LFindings[0].Text;
end;

procedure TfrmNativeLens.UpdateElevationBar;
begin
  if not ElevationBar.Visible then
    Exit;
  ElevationLabel.Caption := Format(
    'Not running as administrator: %d process(es) could not be inspected. Scans and memory reads need elevation.',
    [FUnreadable.Count]);
end;

procedure TfrmNativeLens.ComponentsClick(Sender: TObject);
begin
  ShowComponentsWindow;
end;

procedure TfrmNativeLens.AboutClick(Sender: TObject);
begin
  ShowAboutWindow;
end;

procedure TfrmNativeLens.ShortcutsClick(Sender: TObject);
begin
  ShowShortcutWindow(FCommands, 'Keyboard shortcuts - main window');
end;

// the buttons of the tabs show pictures (the text is in the tip); a button whose picture file is missing keeps its text
procedure TfrmNativeLens.IconizeButtons;
var
  C: TLensCommands;
begin
  C := FCommands;
  C.IconButton(ScanStopButton, ['main.scan_stop'], 'Stop the scans', 'Stops all running scans of processes');
  C.IconButton(MemoryHexButton, ['main.open_hex', 'main.hex_image'], 'View in hex', 'Opens the selected memory region in a hex window');
  C.IconButton(MemoryDumpButton, ['main.dump_image'], 'Dump to file', 'Saves the selected memory region to a file');
  C.IconButton(HexGotoButton, ['btn.goto', 'pe.goto'], 'Go to', 'Shows the bytes at the address of the box');
  C.IconButton(HexFindButton, ['btn.find', 'pe.find'], 'Find', 'Searches the memory for bytes or text');
  C.IconButton(HexReloadButton, ['btn.reload', 'main.refresh'], 'Reload', 'Reads the memory again');
  C.IconButton(HexImageButton, ['btn.process_image', 'main.hex_image'], 'Process image', 'Goes to the main image of the process');
  C.IconButton(HexRegionsButton, ['btn.regions'], 'Regions', 'The memory regions of the process');
  C.IconButton(HexDisasmButton, ['btn.disasm', 'pe.disasm'], 'Disassemble', 'Disassembles from the selected address');
  C.IconButton(HexPopButton, ['btn.new_window', 'main.open_hex'], 'New window', 'Opens this memory in a hex window of its own');
  C.IconButton(PeAnalyzeButton, ['btn.analyze', 'main.analyze_image'], 'Analyze', 'Reads the file and opens it in a PE window');
end;

procedure TfrmNativeLens.ElevationClick(Sender: TObject);
begin
  if RestartElevated then
    Close
  else
    SetStatus('The elevation request was declined');
end;

procedure TfrmNativeLens.AddAlert(const AKey, ASource, AText: string;
  const ASeverity: THeuristicSeverity);
var
  LRow: TAlertRow;
  I: Integer;
  LLevel: TNimbusLogLevel;
begin
  LRow.Time := Now;
  LRow.Severity := ASeverity;
  LRow.Source := ASource;
  LRow.Key := AKey;
  LRow.Text := AText;
  LRow.ProcessName := '';
  LRow.ProcessId := 0;
  for I := 0 to High(FProcesses) do
    if IdentityKey(FProcesses[I]) = AKey then
    begin
      LRow.ProcessName := FProcesses[I].ImageName;
      LRow.ProcessId := FProcesses[I].ProcessId;
      Break;
    end;
  FAlerts.Add(LRow);
  if ASeverity = hsHigh then
    Notify(Format('%s %s: %s', [ASource, LRow.ProcessName, AText]), nnsError, 15, AKey);
  case ASeverity of
    hsHigh: LLevel := nllError;
    hsMedium: LLevel := nllWarning;
    hsLow: LLevel := nllInfo;
  else
    LLevel := nllDebug;
  end;
  LogActivity(Format('%s %s%s: %s', [ASource, LRow.ProcessName,
    IfThen(LRow.ProcessId <> 0, Format(' (PID %d)', [LRow.ProcessId]), ''), AText]), LLevel);
  if FAlerts.Count > 3000 then
    FAlerts.DeleteRange(0, 500);
  if MainTabs.ActivePage = OverviewTab then
  begin
    AlertList.ItemCount := FAlerts.Count;
    AlertList.RefreshData;
  end;
end;

procedure TfrmNativeLens.EvidenceAdded(const AKey: string; const AFinding: THeuristicFinding);
begin
  AddAlert(AKey, AFinding.RuleId, AFinding.Text, AFinding.Severity);
end;

procedure TfrmNativeLens.RebuildOverview;
var
  I, LHigh, LPending: Integer;
  LScores: TDictionary<Integer, Integer>;
begin
  LScores := TDictionary<Integer, Integer>.Create;
  try
    FTopRisk.Clear;
    LHigh := 0;
    for I := 0 to High(FProcesses) do
    begin
      LScores.Add(I, RiskScore(I));
      if LScores[I] >= 40 then
        Inc(LHigh);
      if LScores[I] > 0 then
        FTopRisk.Add(I);
    end;
    FTopRisk.Sort(TComparer<Integer>.Construct(
      function(const ALeft, ARight: Integer): Integer
      begin
        Result := LScores[ARight] - LScores[ALeft];
        if Result = 0 then
          Result := CompareText(FProcesses[ALeft].ImageName, FProcesses[ARight].ImageName);
      end));
    if FTopRisk.Count > 100 then
      FTopRisk.DeleteRange(100, FTopRisk.Count - 100);
  finally
    LScores.Free;
  end;
  LPending := Max(0, Length(FProcesses) - FDeepStamp.Count);
  OverviewInfoLabel.Caption := Format(
    '%d processes   %d with risk 40 or more   %d alerts   scans %d queued   deep checks pending for %d   ETW rows %d%s',
    [Length(FProcesses), LHigh, FAlerts.Count, FScanner.PendingCount, LPending, FEtwRows.Count,
     IfThen(IsElevated, '', '   NOT ELEVATED')]) +
    Format('   details pending %d', [FDetailPending.Count + FTrustPending.Count]);
  TopRiskList.ItemCount := FTopRisk.Count;
  TopRiskList.RefreshData;
  AlertList.ItemCount := FAlerts.Count;
  AlertList.RefreshData;
end;

procedure TfrmNativeLens.OverviewItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < FTopRisk.Count) and (RiskScore(FTopRisk[AIndex]) >= 40) then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmNativeLens.TopRiskText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LIndex: Integer;
begin
  if (ARowIndex < 0) or (ARowIndex >= FTopRisk.Count) then
    Exit;
  LIndex := FTopRisk[ARowIndex];
  if LIndex >= Length(FProcesses) then
    Exit;
  case AColumn.Tag of
    0: AText := HeuristicScoreText(RiskScore(LIndex));
    1: AText := FProcesses[LIndex].ImageName;
    2: AText := UIntToStr(FProcesses[LIndex].ProcessId);
    3: AText := TopReason(LIndex);
  end;
end;

procedure TfrmNativeLens.AlertText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: TAlertRow;
begin
  if (ARowIndex < 0) or (ARowIndex >= FAlerts.Count) then
    Exit;
  LRow := FAlerts[FAlerts.Count - 1 - ARowIndex];
  case AColumn.Tag of
    0: AText := FormatDateTime('hh:nn:ss', LRow.Time);
    1: AText := HeuristicSeverityText(LRow.Severity);
    2: AText := LRow.Source;
    3:
      if LRow.ProcessName <> '' then
        AText := Format('%s (%d)', [LRow.ProcessName, LRow.ProcessId]);
    4: AText := LRow.Text;
  end;
end;

procedure TfrmNativeLens.TopRiskActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < FTopRisk.Count) then
    OpenInspector(FTopRisk[AIndex]);
end;

procedure TfrmNativeLens.AlertActivate(Sender: TObject; AIndex: Integer);
var
  I: Integer;
  LKey: string;
begin
  if (AIndex < 0) or (AIndex >= FAlerts.Count) then
    Exit;
  LKey := FAlerts[FAlerts.Count - 1 - AIndex].Key;
  for I := 0 to High(FProcesses) do
    if IdentityKey(FProcesses[I]) = LKey then
    begin
      OpenInspector(I);
      Exit;
    end;
  SetStatus('That process has ended');
end;

procedure TfrmNativeLens.ProcessActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FView)) then
    OpenInspector(FView[AIndex]);
end;

procedure TfrmNativeLens.InspectItemClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if SelectedProcess(LIndex) then
    OpenInspector(LIndex)
  else
    SetStatus('Select a process first');
end;

procedure TfrmNativeLens.OpenInspector(const AIndex: Integer);
var
  LData: TInspectorData;
  LActions: TInspectorActions;
  LIdentity: TNativeProcessIdentity;
  LInfo: TNativeProcessInfo;
  LParents: TList<string>;
  LPidToIndex: TDictionary<NativeUInt, Integer>;
  LCurrent, LParent, LDepth, I: Integer;
begin
  if (AIndex < 0) or (AIndex >= Length(FProcesses)) then
    Exit;
  LInfo := FProcesses[AIndex];
  LIdentity.ProcessId := LInfo.ProcessId;
  LIdentity.CreateTime := LInfo.CreateTime;
  LData := Default(TInspectorData);
  LData.Info := LInfo;
  LData.ImagePath := CachedImagePath(AIndex);
  DetailsOf(AIndex, LData.Details);
  TrustOf(AIndex, LData.Trust);
  LData.Trusted := IsTrustedIndex(AIndex);
  LData.Score := RiskScore(AIndex);
  LData.Findings := CollectFindings(AIndex);
  // Parent chain, root first; a parent only counts if it started earlier.
  LParents := TList<string>.Create;
  LPidToIndex := TDictionary<NativeUInt, Integer>.Create;
  try
    for I := 0 to High(FProcesses) do
      LPidToIndex.AddOrSetValue(FProcesses[I].ProcessId, I);
    LCurrent := AIndex;
    for LDepth := 1 to 8 do
    begin
      if not LPidToIndex.TryGetValue(FProcesses[LCurrent].ParentProcessId, LParent) then
        Break;
      if (LParent = LCurrent) or (FProcesses[LParent].CreateTime > FProcesses[LCurrent].CreateTime) then
        Break;
      LParents.Insert(0, Format('%s (%d)', [FProcesses[LParent].ImageName, FProcesses[LParent].ProcessId]));
      LCurrent := LParent;
    end;
    LData.Parents := LParents.ToArray;
  finally
    LPidToIndex.Free;
    LParents.Free;
  end;
  LActions.Scan :=
    procedure
    var
      LNow: Integer;
    begin
      LNow := FindProcessIndex(LIdentity);
      if (LNow >= 0) and IsScanCandidate(FProcesses[LNow]) then
        EnqueueScan(FProcesses[LNow], stManual)
      else
        SetStatus('This process cannot be scanned');
    end;
  LActions.OpenPe :=
    procedure
    begin
      if LData.ImagePath <> '' then
        ShowPeWindow(LData.ImagePath)
      else
        SetStatus('The image path of this process is not accessible');
    end;
  LActions.Compare :=
    procedure
    var
      LSource: INativeImageSnapshotSource;
      LModules: TModuleList;
    begin
      LModules := nil;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        if LSource.TryCaptureProcess(LIdentity, LModules) and (Length(LModules) > 0) then
          ShowPeMemoryWindow(Cardinal(LIdentity.ProcessId), LModules[0].BaseAddress, LData.ImagePath,
            Format('%s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]),
            MakeEvidenceKey(LIdentity.ProcessId, LIdentity.CreateTime))
        else
          SetStatus('The modules of this process are not accessible');
      except
        SetStatus('The modules of this process are not accessible');
      end;
    end;
  LActions.Descendants :=
    function: TArray<TNativeProcessIdentity>
    var
      LList: TList<TNativeProcessIdentity>;
      LVisited: TDictionary<NativeUInt, Boolean>;

      procedure Walk(const AParentPid: NativeUInt; const AParentTime: Int64);
      var
        K: Integer;
        LChild: TNativeProcessIdentity;
      begin
        for K := 0 to High(FProcesses) do
          if (FProcesses[K].ParentProcessId = AParentPid) and (FProcesses[K].CreateTime >= AParentTime) and
            (FProcesses[K].ProcessId <> AParentPid) and not LVisited.ContainsKey(FProcesses[K].ProcessId) then
          begin
            LVisited.Add(FProcesses[K].ProcessId, True);
            LChild.ProcessId := FProcesses[K].ProcessId;
            LChild.CreateTime := FProcesses[K].CreateTime;
            LList.Add(LChild);
            Walk(LChild.ProcessId, LChild.CreateTime);
          end;
      end;

    begin
      LList := TList<TNativeProcessIdentity>.Create;
      LVisited := TDictionary<NativeUInt, Boolean>.Create;
      try
        LVisited.Add(LIdentity.ProcessId, True);
        Walk(LIdentity.ProcessId, LIdentity.CreateTime);
        Result := LList.ToArray;
      finally
        LVisited.Free;
        LList.Free;
      end;
    end;
  LActions.Threads :=
    function: TArray<TNativeThreadInfo>
    var
      LList: TList<TNativeThreadInfo>;
      K: Integer;
    begin
      LList := TList<TNativeThreadInfo>.Create;
      try
        for K := 0 to High(FThreads) do
          if (FThreads[K].Identity.ProcessId = LIdentity.ProcessId) and
            (FThreads[K].Identity.CreateTime = LIdentity.CreateTime) then
            LList.Add(FThreads[K]);
        Result := LList.ToArray;
        ResolveThreadStarts(Result);
      finally
        LList.Free;
      end;
    end;
  LActions.EtwLines :=
    function: TArray<string>
    var
      LList: TList<string>;
      K: Integer;
      LRow: TEtwRow;
    begin
      LList := TList<string>.Create;
      try
        for K := Max(0, FEtwRows.Count - 20000) to FEtwRows.Count - 1 do
        begin
          LRow := FEtwRows[K];
          if (LRow.Observation.Identity.ProcessId = LIdentity.ProcessId) and
            (LRow.Observation.Identity.CreateTime = LIdentity.CreateTime) then
            LList.Add(Format('%s  %-12s  %s', [FormatDateTime('hh:nn:ss.zzz', LRow.Received),
              GetEnumName(TypeInfo(TNativeObservationKind), Ord(LRow.Observation.Kind)),
              IfThen(LRow.Observation.Description <> '', LRow.Observation.Description,
                '0x' + IntToHex(LRow.Observation.Address, 1))]));
        end;
        if LList.Count > 500 then
          LList.DeleteRange(0, LList.Count - 500);
        Result := LList.ToArray;
      finally
        LList.Free;
      end;
    end;
  ShowInspector(LData, LActions);
end;

// ---- trust
procedure TfrmNativeLens.TrustFileItemClick(Sender: TObject);
var
  LIndex: Integer;
  LInfo: TFileTrustInfo;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  if not TrustOf(LIndex, LInfo) or (LInfo.Sha256 = '') then
  begin
    SetStatus('The hash of this image is not available yet');
    Exit;
  end;
  if TrustStore.Add(tkSha256, LInfo.Sha256, FProcesses[LIndex].ImageName) then
    SetStatus('Trusted this file: ' + FProcesses[LIndex].ImageName)
  else
    SetStatus('This file is already trusted');
  ProcessList.RefreshData;
end;

procedure TfrmNativeLens.TrustSignerItemClick(Sender: TObject);
var
  LIndex: Integer;
  LInfo: TFileTrustInfo;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  if not TrustOf(LIndex, LInfo) or (LInfo.Signer = '') or not SameText(LInfo.Verdict, 'Trusted') then
  begin
    SetStatus('Only a verified signature can be trusted');
    Exit;
  end;
  if TrustStore.Add(tkSigner, LInfo.Signer, SubjectCommonName(LInfo.Signer)) then
    SetStatus('Trusted signer: ' + SubjectCommonName(LInfo.Signer))
  else
    SetStatus('This signer is already trusted');
  ProcessList.RefreshData;
end;

procedure TfrmNativeLens.UntrustItemClick(Sender: TObject);
var
  LIndex: Integer;
  LInfo: TFileTrustInfo;
begin
  if not SelectedProcess(LIndex) or not TrustOf(LIndex, LInfo) then
    Exit;
  TrustStore.Remove(tkSha256, LInfo.Sha256);
  TrustStore.Remove(tkSigner, LInfo.Signer);
  SetStatus('Trust removed for this file and its signer');
  ProcessList.RefreshData;
end;

// ---- lists: copy and export
function TfrmNativeLens.ActiveList: TThemedVirtualList;
var
  LPage: TTabSheet;
begin
  LPage := MainTabs.ActivePage;
  if LPage = OverviewTab then Result := TopRiskList
  else if LPage = ProcessesTab then Result := ProcessList
  else if LPage = ModulesTab then Result := ModuleList
  else if LPage = ThreadsTab then Result := ThreadList
  else if LPage = MemoryTab then Result := MemoryList
  else if LPage = HandlesTab then Result := HandleList
  else if LPage = NetworkTab then Result := NetworkList
  else if LPage = EtwTab then Result := EtwList
  else if LPage = ScansTab then Result := ScanList
  else if LPage = HeurTab then Result := HeurList
  else Result := nil;
end;

function TfrmNativeLens.ListRowText(const AList: TThemedVirtualList; const ARow: Integer): string;
var
  I: Integer;
  LText: string;
begin
  Result := '';
  for I := 0 to AList.Columns.Count - 1 do
  begin
    LText := '';
    if Assigned(AList.OnGetCellText) then
      AList.OnGetCellText(AList, ARow, AList.Columns[I], LText);
    Result := Result + IfThen(I = 0, '', #9) + LText;
  end;
end;

procedure TfrmNativeLens.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
var
  LCount: Integer;
begin
  if (Key = Ord('C')) and (ssCtrl in Shift) and (ActiveControl is TThemedVirtualList) then
  begin
    LCount := CopyListRows(TThemedVirtualList(ActiveControl), ssShift in Shift, False);
    if LCount > 0 then
      SetStatus(Format('%d row(s) copied', [LCount]));
    Key := 0;
  end
  else if (Key = Ord('A')) and (ssCtrl in Shift) and (ActiveControl is TThemedVirtualList) then
  begin
    SelectEveryRow(TThemedVirtualList(ActiveControl));
    Key := 0;
  end;
end;

procedure TfrmNativeLens.OpenMemoryAt(const AIdentity: TNativeProcessIdentity; AAddress: UInt64; ADisassemble: Boolean);
var
  LBase: UInt64;
  LWindow: TfrmHex;
begin
  LBase := AAddress and not UInt64($FFF);
  LWindow := ShowHexMemoryWindow(Cardinal(AIdentity.ProcessId), AIdentity.CreateTime, LBase, $4000,
    Format('PID %d 0x%s', [AIdentity.ProcessId, IntToHex(AAddress, 1)]), Int64(AAddress - LBase));
  if (LWindow <> nil) and ADisassemble then
    LWindow.DisassembleAtCursor;
end;

// what the places in a text mean for a process: an address is in its memory, a file opens in the PE window, a module or a process opens the inspector
function TfrmNativeLens.MainFollowHandlers(AIdentity: TNativeProcessIdentity; AOpenInspectorIndex: Integer): TFollowHandlers;
begin
  Result := Default(TFollowHandlers);
  Result.OnAddress := procedure(AAddress: UInt64; ADisassemble: Boolean)
    begin
      OpenMemoryAt(AIdentity, AAddress, ADisassemble);
    end;
  Result.OnPath := procedure(const APath: string)
    begin
      if FileExists(APath) then
        ShowPeWindow(APath)
      else
        SetStatus('That file does not exist (any more): ' + APath);
    end;
  Result.OnModule := procedure(const AName: string)
    begin
      OpenInspector(AOpenInspectorIndex);
    end;
  Result.OnPid := procedure(APid: Cardinal)
    var
      LIndex: Integer;
    begin
      LIndex := ProcessIndexOfPid(APid);
      if LIndex >= 0 then
        OpenInspector(LIndex)
      else
        SetStatus('That process is not running');
    end;
end;

// The process that a row belongs to: the selected process for the lists of the selected process, else the process of the row under the context menu
function TfrmNativeLens.RowProcessIndex: Integer;
begin
  Result := -1;
  if (ActiveControl = ThreadList) or (ActiveControl = HandleList) or (ActiveControl = ModuleList) or (ActiveControl = MemoryList) or (FContextKey = '') then
  begin
    if not SelectedProcess(Result) then
      Result := -1;
    Exit;
  end;
  Result := ProcessIndexOfKey(FContextKey);
  if (Result < 0) and not SelectedProcess(Result) then
    Result := -1;
end;

// what a place in a row means in the main window: an address is in the memory of the process of the row, a file opens in the PE window,
// a module or a process opens the inspector
function TfrmNativeLens.ListFollowHandlers: TFollowHandlers;
begin
  Result := Default(TFollowHandlers);
  Result.OnAddress := procedure(AAddress: UInt64; ADisassemble: Boolean)
    var
      LIndex: Integer;
      LIdentity: TNativeProcessIdentity;
    begin
      LIndex := RowProcessIndex;
      if LIndex < 0 then
      begin
        SetStatus('That row has no process to read the address from');
        Exit;
      end;
      LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
      LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
      OpenMemoryAt(LIdentity, AAddress, ADisassemble);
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
      LIndex: Integer;
    begin
      LIndex := RowProcessIndex;
      if LIndex >= 0 then
        OpenInspector(LIndex)
      else
        SetStatus('That row has no process');
    end;
  Result.OnPid := procedure(APid: Cardinal)
    var
      LIndex: Integer;
    begin
      LIndex := ProcessIndexOfPid(APid);
      if LIndex >= 0 then
        OpenInspector(LIndex)
      else
        SetStatus('That process is not running');
    end;
end;

procedure TfrmNativeLens.ShowScanOfProcess(APid: Cardinal; ACreateTime: Int64);
var
  I: Integer;
begin
  for I := FScanResults.Count - 1 downto 0 do
    if (FScanResults[I].Identity.ProcessId = APid) and (FScanResults[I].Identity.CreateTime = ACreateTime) then
    begin
      SelectScanResult(I);
      Exit;
    end;
  SetStatus('This process has no scan result yet (use Scan process)');
end;

procedure TfrmNativeLens.ScanActivate(Sender: TObject; AIndex: Integer);
var
  LIndex: Integer;
begin
  if (AIndex < 0) or (AIndex >= FScanView.Count) then
    Exit;
  LIndex := FindProcessIndex(FScanResults[FScanView[AIndex]].Identity);
  if LIndex >= 0 then
    OpenInspector(LIndex)
  else
    SetStatus('That process has ended');
end;

procedure TfrmNativeLens.ScanFindingActivate(Sender: TObject; AIndex: Integer);
begin
  // the finding in the memory of the process: the module that was changed, with the flagged ranges bookmarked
  HexFindingItemClick(nil);
end;

procedure TfrmNativeLens.HeurActivate(Sender: TObject; AIndex: Integer);
var
  LIndex: Integer;
  LIdentity: TNativeProcessIdentity;
  LFinding: THeuristicFinding;
begin
  if (AIndex < 0) or (AIndex >= FHeurRows.Count) or not SelectedProcess(LIndex) then
    Exit;
  LFinding := FHeurRows[AIndex];
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  // a summary of a scan: the scan result behind it
  if StartsText('scan-', LFinding.RuleId) and (Length(ExtractRefs(LFinding.Text)) = 0) and (Length(LFinding.Paths) = 0) then
  begin
    ShowScanOfProcess(Cardinal(LIdentity.ProcessId), LIdentity.CreateTime);
    Exit;
  end;
  if FollowReferences(Self, LFinding.Text, LFinding.Paths, MainFollowHandlers(LIdentity, LIndex)) = 0 then
    OpenInspector(LIndex);
end;

procedure TfrmNativeLens.EtwActivate(Sender: TObject; AIndex: Integer);
var
  LRow: TEtwRow;
  LIndex: Integer;
begin
  if (AIndex < 0) or (AIndex >= FEtwView.Count) then
    Exit;
  LRow := FEtwRows[FEtwView[AIndex]];
  LIndex := FindProcessIndex(LRow.Observation.Identity);
  // an event with an address: that place in the memory of the process
  if LRow.Observation.Address <> 0 then
  begin
    OpenMemoryAt(LRow.Observation.Identity, LRow.Observation.Address, False);
    Exit;
  end;
  if FollowReferences(Self, LRow.Observation.Description, [], MainFollowHandlers(LRow.Observation.Identity, LIndex)) = 0 then
    if LIndex >= 0 then
      OpenInspector(LIndex)
    else
      SetStatus('That process has ended');
end;

procedure TfrmNativeLens.NetworkActivate(Sender: TObject; AIndex: Integer);
var
  LIndex: Integer;
begin
  if (AIndex < 0) or (AIndex >= FNetworkView.Count) then
    Exit;
  LIndex := ProcessIndexOfPid(FConnections[FNetworkView[AIndex]].ProcessId);
  if LIndex >= 0 then
    OpenInspector(LIndex)
  else
    SetStatus('The process of this connection is not running');
end;

procedure TfrmNativeLens.MainShortCut(var Msg: TWMKey; var Handled: Boolean);
begin
  // a text input keeps the editing keys (copy, paste, undo ...) for itself; the other shortcuts are those of the menu items
  if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  else if FCommands <> nil then
  begin
    Handled := FCommands.HandleAppShortCut(Msg);
    // the shortcuts of the menu items too (F6, Ctrl+R ...): the menu did not get all of them (B-014, B-036)
    if not Handled then
      Handled := FCommands.HandleItemShortCut(Msg, ActiveControl);
  end;
end;

procedure TfrmNativeLens.SetupCommands;
var
  C: TLensCommands;
  LRestoreItem: TMenuItem;

  // most items are in the form file only (they have no field in the class)
  function Item(const AName: string): TMenuItem;
  begin
    Result := FindComponent(AName) as TMenuItem;
    if Result = nil then
      raise Exception.CreateFmt('Menu item %s not found', [AName]);
  end;

begin
  FCommands := TLensCommands.Create(Self);
  C := FCommands;
  // the menu items stay as they are (with their shortcuts); the commands make them available to the tool bar, to the icons and to /run
  C.AddForItem('File', 'main.refresh', 'Read the process list again', Item('RefreshItem'));
  C.AddForItem('File', 'main.open_reports', 'Open the folder with the reports', Item('OpenReportsItem'));
  C.AddForItem('File', 'main.open_pe', 'Open a PE file in the PE window', Item('OpenPeItem'));
  // Restore has no item in the form file: it is made here, under "Open PE file..."
  LRestoreItem := TMenuItem.Create(Self);
  LRestoreItem.Name := 'OpenRestoreItem';
  LRestoreItem.Caption := 'Repair dependencies (Restore)...';
  LRestoreItem.OnClick := OpenRestoreClick;
  Item('OpenPeItem').Parent.Insert(Item('OpenPeItem').MenuIndex + 1, LRestoreItem);
  C.AddForItem('File', 'main.restore', 'Open a program in Restore: where its libraries are found, replace one by another, save to a new file', LRestoreItem);
  C.AddForItem('File', 'main.open_hex', 'Open a file in the hex window', Item('OpenHexFileItem'));
  C.AddForItem('File', 'main.open_log', 'Open a log file', Item('OpenLogItem'));
  C.AddForItem('File', 'main.open_capture', 'Open the folder with the captures', Item('OpenCaptureItem'));
  C.AddForItem('File', 'main.snapshot_save', 'Save the state of the system as a baseline', Item('SaveSnapshotItem'));
  C.AddForItem('File', 'main.snapshot_compare', 'Compare the system with the saved baseline', Item('CompareSnapshotItem'));
  C.AddForItem('File', 'main.export_list', 'Save the current list as CSV', Item('ExportListItem'));
  C.AddForItem('File', 'main.export_report', 'Save a report as HTML', Item('ExportReportItem'));
  C.AddForItem('File', 'main.options', 'The options of the program', Item('OptionsItem'));
  C.AddForItem('File', 'main.exit', 'Close the program', Item('ExitItem'));
  C.AddForItem('View', 'main.tree_mode', 'Show the processes as a tree', Item('TreeModeItem'));
  C.AddForItem('View', 'main.pause', 'Stop and continue the live update', Item('PauseItem'));
  C.AddForItem('View', 'main.autoscroll', 'Scroll the ETW events as they come', Item('AutoScrollItem'));
  C.AddForItem('View', 'main.clear_events', 'Clear the ETW events', Item('ClearEventsItem'));
  C.AddForItem('Process', 'main.end_process', 'End the selected process', Item('EndProcessItem'));
  C.AddForItem('Process', 'main.open_location', 'Show the file of the process in the Explorer', Item('OpenLocationItem'));
  C.AddForItem('Process', 'main.copy_pid', 'Copy the process ID', Item('CopyPidItem'));
  C.AddForItem('Process', 'main.analyze_image', 'Analyse the image of the process in the PE window', Item('AnalyzeImageItem'));
  C.AddForItem('Process', 'main.analyze_delphi', 'Analyse the image of the process as a Delphi program', Item('DelphiImageItem'));
  C.AddForItem('Process', 'main.analyze_net', 'Analyse the image of the process as a .NET assembly', Item('NetImageItem'));
  C.AddForItem('Process', 'main.compare_image', 'Compare the image in memory with the file', Item('CompareImageItem'));
  C.AddForItem('Process', 'main.hex_image', 'View the image of the process in memory as hex', Item('HexImageItem'));
  C.AddForItem('Process', 'main.record_code', 'Record the executable memory of the process', Item('RecordCodeItem'));
  C.AddForItem('Process', 'main.dump_image', 'Write the image of the process from memory to a file', Item('DumpImageItem'));
  C.AddForItem('Process', 'main.dump_repaired', 'Dump the image, repair it and open it', Item('DumpRepairedItem'));
  C.AddForItem('Process', 'main.properties', 'The properties of the file of the process', Item('PropertiesItem'));
  C.AddForItem('Process', 'main.copy_name', 'Copy the file name', Item('CopyNameItem'));
  C.AddForItem('Process', 'main.copy_path', 'Copy the full path', Item('CopyPathItem'));
  C.AddForItem('Scan', 'main.scan_selected', 'Scan the selected process', Item('ScanSelectedItem'));
  C.AddForItem('Scan', 'main.scan_all', 'Scan all processes', Item('ScanAllItem'));
  C.AddForItem('Scan', 'main.scan_stop', 'Stop all scans', Item('CancelScansItem'));
  C.AddForItem('Scan', 'main.scan_auto', 'Scan new processes by themselves', Item('AutoScanItem'));
  C.AddForItem('Scan', 'main.scan_hooks', 'Scan for hooks and patches', Item('HooksItem'));
  C.AddForItem('Scan', 'main.scan_shellcode', 'Scan for shellcode', Item('ShellcodeItem'));
  C.AddForItem('Scan', 'main.scan_iat', 'Scan for IAT hooks', Item('IatItem'));
  C.AddForItem('Scan', 'main.scan_threads', 'Scan the thread contexts', Item('ThreadScanItem'));
  C.AddForItem('Scan', 'main.scan_data', 'Scan the memory that is not executable', Item('DataScanItem'));
  C.AddForItem('Scan', 'main.scan_savereports', 'Save reports of suspicious scans', Item('SaveReportsItem'));
  C.AddForItem('Scan', 'main.scan_dumps', 'Open the folder with the scan dumps', Item('OpenScanDumpsItem'));
  C.AddForItem('Scan', 'main.scan_clear', 'Clear the scan results', Item('ClearScansItem'));
  if IconThemeName = '' then
    IconThemeName := TLensSettings.Load.ThemeName;
  C.Add('Help', 'main.shortcuts', 'Keyboard shortcuts', 'The shortcuts of all commands', ShortCut(VK_F1, []), ShortcutsClick);
  C.Add('Help', 'main.components', 'Optional components...', 'Shows which optional files and programs of other projects were found and where to get the missing ones', 0, ComponentsClick);
  C.Add('Help', 'main.about', 'About NativeLens...', 'Version, author, license and the thanks to the work of others', 0, AboutClick);
  C.AddMenu(MainMenuBar, 'Help', ['app.palette', 'app.next_pane', 'app.snapshot', '-', 'main.shortcuts', 'main.components', 'main.about']);
  // the other items of this bar have the width of their text (set in the form file); the default width is too small for "Help" (it showed as "H...")
  MainMenuBar.LeftItems[MainMenuBar.LeftItems.Count - 1].Width := 46;
  C.LoadIcons(DefaultIconFolder);
  IconizeButtons;
  FileMenu.Images := C.Images;
  ViewMenu.Images := C.Images;
  ProcessMenu.Images := C.Images;
  ScanMenu.Images := C.Images;
  FToolBar := TThemedToolBar.Create(Self);
  FToolBar.Parent := Self;
  FToolBar.Align := alTop;
  FToolBar.ShowGrip := False;
  FToolBar.ShowBorder := False;
  C.AddToolButtons(FToolBar, ['main.refresh', 'main.pause', '-', 'main.scan_selected', 'main.scan_all', 'main.scan_stop', '-', 'main.analyze_image', 'main.hex_image',
    'main.dump_image', '-', 'main.open_pe', 'main.options']);
  C.RegisterFlowCommands('main');
  C.AddItem(FileMenu, '-');
  C.AddItem(FileMenu, 'main.flow_run');
  C.AddItem(FileMenu, 'main.flow_save');
  C.AddItem(FileMenu, 'main.flow_clear');
  // Exit stays the last item
  FileMenu.Items.Remove(ExitItem);
  FileMenu.Items.Add(ExitItem);
  FToolBar.Top := MainMenuBar.Height;
  ElevationBar.Top := MainMenuBar.Height + 1;
  OnShortCut := MainShortCut;
  AddMenuMnemonics(MainMenuBar);
end;

procedure TfrmNativeLens.ApplyCommandLine(const ACmd: TLensCommandLine);
var
  I, LNumber: Integer;
  LTab, LFile: string;
begin
  FStartup := ACmd;
  if ACmd.Has('commands') then
    FCommands.SaveTable(ACmd.Value('commands'));
  LTab := ACmd.Value('tab');
  if LTab <> '' then
  begin
    LNumber := StrToIntDef(LTab, 0);
    if (LNumber >= 1) and (LNumber <= MainTabs.PageCount) then
      MainTabs.ActivePageIndex := LNumber - 1
    else
      for I := 0 to MainTabs.PageCount - 1 do
        if SameText(MainTabs.Pages[I].Caption, LTab) then
          MainTabs.ActivePageIndex := I;
  end;
  // files on the command line open as PE windows
  FCommandLinePe := nil;
  for LFile in ACmd.Files do
    FCommandLinePe := ShowPeWindow(LFile);
  if (Length(ACmd.Runs) > 0) or ACmd.Quit then
  begin
    FStartupTimer := TTimer.Create(Self);
    FStartupTimer.Interval := ACmd.IntValue('delay', 0) + 1500;
    FStartupTimer.OnTimer := StartupTick;
  end;
end;

procedure TfrmNativeLens.StartupTick(Sender: TObject);
var
  LId: string;
  LPeRuns: TArray<string>;
begin
  FStartupTimer.Enabled := False;
  LPeRuns := nil;
  for LId in FStartup.Runs do
    if StartsText('pe.', LId) then
    begin
      SetLength(LPeRuns, Length(LPeRuns) + 1);
      LPeRuns[High(LPeRuns)] := LId;
    end
    else
      FCommands.Run(LId);
  // the commands of the PE window wait for their file; the program is closed from there if /quit was given
  if (Length(LPeRuns) > 0) and (FCommandLinePe <> nil) then
    FCommandLinePe.ScheduleCommands(LPeRuns, FStartup.Value('goto'), 0, FStartup.Quit)
  else if FStartup.Quit then
    Application.Terminate;
end;

procedure TfrmNativeLens.ExportListItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
  LLines: TStringList;
  I, J: Integer;
  LCells: TArray<string>;

  function Quote(const AText: string): string;
  begin
    Result := '"' + StringReplace(AText, '"', '""', [rfReplaceAll]) + '"';
  end;

begin
  LList := ActiveList;
  if LList = nil then
  begin
    SetStatus('This tab has no list to export');
    Exit;
  end;
  ExportSaveDialog.Filter := 'CSV file (*.csv)|*.csv|All files (*.*)|*.*';
  ExportSaveDialog.DefaultExt := 'csv';
  ExportSaveDialog.FileName := MainTabs.ActivePage.Caption + '.csv';
  if not ExportSaveDialog.Execute then
    Exit;
  LLines := TStringList.Create;
  try
    SetLength(LCells, LList.Columns.Count);
    for J := 0 to LList.Columns.Count - 1 do
      LCells[J] := Quote(LList.Columns[J].HeaderText);
    LLines.Add(string.Join(',', LCells));
    for I := 0 to LList.ItemCount - 1 do
    begin
      LCells := ListRowText(LList, I).Split([#9]);
      for J := 0 to High(LCells) do
        LCells[J] := Quote(LCells[J]);
      LLines.Add(string.Join(',', LCells));
    end;
    LLines.SaveToFile(ExportSaveDialog.FileName, TEncoding.UTF8);
    SetStatus(Format('Exported %d rows to %s', [LList.ItemCount, ExportSaveDialog.FileName]));
  finally
    LLines.Free;
  end;
end;

// ---- report
procedure TfrmNativeLens.ExportReportItemClick(Sender: TObject);
var
  LHtml: TStringList;
  LOrder: TList<Integer>;
  LScores: TDictionary<Integer, Integer>;
  LFindings: TArray<THeuristicFinding>;
  LInfo: TFileTrustInfo;
  LDetails: TProcessDetails;
  I, J: Integer;
  LReasons: string;

  function Esc(const AText: string): string;
  begin
    Result := StringReplace(StringReplace(StringReplace(AText, '&', '&amp;', [rfReplaceAll]),
      '<', '&lt;', [rfReplaceAll]), '>', '&gt;', [rfReplaceAll]);
  end;

begin
  ExportSaveDialog.Filter := 'HTML report (*.html)|*.html|All files (*.*)|*.*';
  ExportSaveDialog.DefaultExt := 'html';
  ExportSaveDialog.FileName := 'NativeLens-report-' + FormatDateTime('yyyymmdd-hhnnss', Now) + '.html';
  if not ExportSaveDialog.Execute then
    Exit;
  LHtml := TStringList.Create;
  LOrder := TList<Integer>.Create;
  LScores := TDictionary<Integer, Integer>.Create;
  try
    for I := 0 to High(FProcesses) do
    begin
      LScores.Add(I, RiskScore(I));
      if LScores[I] >= 20 then
        LOrder.Add(I);
    end;
    LOrder.Sort(TComparer<Integer>.Construct(
      function(const ALeft, ARight: Integer): Integer
      begin
        Result := LScores[ARight] - LScores[ALeft];
      end));
    LHtml.Add('<!doctype html><html><head><meta charset="utf-8"><title>NativeLens report</title>');
    LHtml.Add('<style>body{font-family:Segoe UI,sans-serif;margin:24px}table{border-collapse:collapse;width:100%}' +
      'td,th{border:1px solid #bbb;padding:4px 8px;vertical-align:top;font-size:13px}th{background:#eee;text-align:left}' +
      '.high{background:#fde0e0}.medium{background:#fff1d6}code{font-family:Consolas,monospace}</style></head><body>');
    LHtml.Add('<h1>NativeLens report</h1>');
    LHtml.Add(Format('<p>%s on %s, %s. %d processes, %d with a risk of 20 or more.</p>',
      [FormatDateTime('yyyy-mm-dd hh:nn:ss', Now), Esc(GetEnvironmentVariable('COMPUTERNAME')),
       IfThen(IsElevated, 'elevated', 'not elevated'), Length(FProcesses), LOrder.Count]));
    LHtml.Add('<h2>Processes by risk</h2><table><tr><th>Risk</th><th>Process</th><th>PID</th><th>Image</th>' +
      '<th>Signature</th><th>User</th><th>Reasons</th></tr>');
    for I in LOrder do
    begin
      LFindings := CollectFindings(I);
      LReasons := '';
      for J := 0 to Min(High(LFindings), 7) do
        LReasons := LReasons + '<li>' + Esc(LFindings[J].Text) + '</li>';
      LInfo := Default(TFileTrustInfo);
      TrustOf(I, LInfo);
      LDetails := Default(TProcessDetails);
      DetailsOf(I, LDetails);
      LHtml.Add(Format('<tr class="%s"><td>%d</td><td>%s</td><td>%d</td><td><code>%s</code></td><td>%s</td><td>%s</td><td><ul>%s</ul></td></tr>',
        [IfThen(LScores[I] >= 40, 'high', 'medium'), LScores[I], Esc(FProcesses[I].ImageName),
         FProcesses[I].ProcessId, Esc(CachedImagePath(I)), Esc(SignerText(LInfo)), Esc(LDetails.UserName),
         LReasons]));
    end;
    LHtml.Add('</table><h2>Suspicious scans</h2><table><tr><th>Time</th><th>Process</th><th>PID</th>' +
      '<th>Patched</th><th>IAT</th><th>Replaced</th><th>Header</th><th>Implants</th></tr>');
    for I := FScanResults.Count - 1 downto 0 do
      if FScanResults[I].Verdict = svSuspicious then
        LHtml.Add(Format('<tr><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>',
          [FormatDateTime('hh:nn:ss', FScanResults[I].Started), Esc(FScanResults[I].ProcessName),
           FScanResults[I].Identity.ProcessId, FScanResults[I].Patched, FScanResults[I].IatHooked,
           FScanResults[I].Replaced, FScanResults[I].HeaderModified,
           FScanResults[I].ImplantedPe + FScanResults[I].ImplantedShellcode]));
    LHtml.Add('</table><h2>Alerts</h2><table><tr><th>Time</th><th>Severity</th><th>Source</th><th>Process</th><th>Text</th></tr>');
    for I := FAlerts.Count - 1 downto Max(0, FAlerts.Count - 300) do
      LHtml.Add(Format('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s (%d)</td><td>%s</td></tr>',
        [FormatDateTime('hh:nn:ss', FAlerts[I].Time), HeuristicSeverityText(FAlerts[I].Severity),
         Esc(FAlerts[I].Source), Esc(FAlerts[I].ProcessName), FAlerts[I].ProcessId, Esc(FAlerts[I].Text)]));
    LHtml.Add('</table></body></html>');
    LHtml.SaveToFile(ExportSaveDialog.FileName, TEncoding.UTF8);
    SetStatus('Report written to ' + ExportSaveDialog.FileName);
  finally
    LScores.Free;
    LOrder.Free;
    LHtml.Free;
  end;
end;

procedure TfrmNativeLens.EnqueueDeep(const AIndex: Integer);
var
  LIdentity: TNativeProcessIdentity;
  LAlive: IAliveFlag;
begin
  LIdentity.ProcessId := FProcesses[AIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[AIndex].CreateTime;
  FDeepPending.AddOrSetValue(IdentityKey(FProcesses[AIndex]), True);
  LAlive := FDeepPool.Alive;
  FDeepPool.Submit(
    procedure
    var
      LSource: INativeImageSnapshotSource;
      LModules: TModuleList;
      LMemory: TMemoryList;
      LMessage: string;
      LOk: Boolean;
    begin
      LModules := nil;
      LMemory := nil;
      try
        LSource := TNativeToolhelpImageSnapshotSource.Create;
        LOk := LSource.TryCaptureProcess(LIdentity, LModules);
        if LOk then
          LOk := CaptureMemoryMap(LIdentity,
            function: Boolean
            begin
              Result := not FDeepPool.Stopping;
            end, LMemory, LMessage);
      except
        LOk := False;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            DeepSweepDone(LIdentity, LModules, LMemory, LOk);
        end);
    end);
end;

procedure TfrmNativeLens.DeepSweepDone(const AIdentity: TNativeProcessIdentity;
  const AModules: TModuleList; const AMemory: TMemoryList; const AOk: Boolean);
var
  LIndex: Integer;
  LKey: string;
begin
  LKey := MakeEvidenceKey(AIdentity.ProcessId, AIdentity.CreateTime);
  FDeepPending.Remove(LKey);
  // Failures (access denied, exited) are retried after the refresh interval.
  FDeepStamp.AddOrSetValue(LKey, GetTickCount64);
  if not AOk then
  begin
    Inc(FSweepRoundRefused);
    FUnreadable.AddOrSetValue(LKey, True);
    Exit;
  end;
  Inc(FSweepRoundRead);
  FUnreadable.Remove(LKey);
  LIndex := FindProcessIndex(AIdentity);
  if LIndex < 0 then
    Exit;
  EvaluateDeepFor(LIndex, AModules, AMemory);
  if MainTabs.ActivePage = HeurTab then
    RebuildHeurView;
end;

// Forgets state of processes that no longer exist.
procedure TfrmNativeLens.PruneDead;
var
  LAlive: TDictionary<string, Boolean>;
  LKey: string;
  I: Integer;
begin
  LAlive := TDictionary<string, Boolean>.Create;
  try
    for I := 0 to High(FProcesses) do
      LAlive.AddOrSetValue(IdentityKey(FProcesses[I]), True);
    for LKey in FHeurDeep.Keys.ToArray do
      if not LAlive.ContainsKey(LKey) then
        FHeurDeep.Remove(LKey);
    for LKey in FDeepStamp.Keys.ToArray do
      if not LAlive.ContainsKey(LKey) then
        FDeepStamp.Remove(LKey);
    for LKey in FEtwLast.Keys.ToArray do
      if not LAlive.ContainsKey(LKey) then
        FEtwLast.Remove(LKey);
    for LKey in FDetails.Keys.ToArray do
      if not LAlive.ContainsKey(LKey) then
        FDetails.Remove(LKey);
    for LKey in FUnreadable.Keys.ToArray do
      if not LAlive.ContainsKey(LKey) then
        FUnreadable.Remove(LKey);
    EvidenceStore.Prune(LAlive);
  finally
    LAlive.Free;
  end;
end;

procedure TfrmNativeLens.RebuildHeurView;
var
  LIndex, I: Integer;
  LResult, LDeep, LEvidence: THeuristicResult;
  LHasDeep: Boolean;
begin
  FHeurRows.Clear;
  if SelectedProcess(LIndex) and (LIndex < Length(FHeur)) then
  begin
    LResult := FHeur[LIndex];
    LHasDeep := FHeurDeep.TryGetValue(IdentityKey(FProcesses[LIndex]), LDeep);
    if LHasDeep then
      LResult := CombineHeuristics(LResult, LDeep);
    LEvidence.Score := EvidenceStore.Score(IdentityKey(FProcesses[LIndex]));
    LEvidence.Findings := EvidenceStore.Findings(IdentityKey(FProcesses[LIndex]));
    LResult := CombineHeuristics(LResult, LEvidence);
    for I := 0 to High(LResult.Findings) do
      FHeurRows.Add(LResult.Findings[I]);
    FHeurRows.Sort(TComparer<THeuristicFinding>.Construct(
      function(const ALeft, ARight: THeuristicFinding): Integer
      begin
        Result := ARight.Score - ALeft.Score;
      end));
    HeurInfoLabel.Caption := Format('%s (PID %d): risk %d, %d findings, %s',
      [FProcesses[LIndex].ImageName, FProcesses[LIndex].ProcessId, LResult.Score,
       Length(LResult.Findings), IfThen(LHasDeep, 'deep checks done',
         'deep checks pending (they need the module list and the memory map)')]);
  end
  else
    HeurInfoLabel.Caption := 'Select a process in the Processes tab';
  HeurList.ItemCount := FHeurRows.Count;
  HeurList.RefreshData;
end;

procedure TfrmNativeLens.HeurListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LFinding: THeuristicFinding;
begin
  if (ARowIndex < 0) or (ARowIndex >= FHeurRows.Count) then
    Exit;
  LFinding := FHeurRows[ARowIndex];
  case AColumn.Tag of
    0: AText := HeuristicSeverityText(LFinding.Severity);
    1: AText := IntToStr(LFinding.Score);
    2: AText := LFinding.RuleId;
    3: AText := LFinding.Text;
  end;
end;

{ ---------------------------------------------------------------- hex view and dumps }

function ParseHexValue(const AText: string; out AValue: UInt64): Boolean;
var
  LText: string;
begin
  LText := Trim(AText);
  if StartsText('0x', LText) then
    Delete(LText, 1, 2);
  LText := StringReplace(LText, '`', '', [rfReplaceAll]);
  Result := (LText <> '') and TryStrToUInt64('$' + LText, AValue);
end;

function TfrmNativeLens.ProcessMatches(const AIdentity: TNativeProcessIdentity): Boolean;
var
  LHandle: THandle;
begin
  LHandle := OpenProcess(ProcessQueryLimitedInformation, False, Cardinal(AIdentity.ProcessId));
  if LHandle = 0 then
    Exit(False);
  try
    Result := HandleCreateTime(LHandle) = AIdentity.CreateTime;
  finally
    CloseHandle(LHandle);
  end;
end;

procedure TfrmNativeLens.ShowHexMemory(const AIdentity: TNativeProcessIdentity;
  const ABase: UInt64; const ASize: Int64; const ATitle: string);
begin
  if (ASize <= 0) or not ProcessMatches(AIdentity) then
  begin
    SetStatus('The process is gone or not accessible; cannot open the hex view');
    Exit;
  end;
  try
    HexEditor.LoadFromDataSource(TProcessMemorySource.Create(Cardinal(AIdentity.ProcessId),
      ABase, ASize));
  except
    on E: Exception do
    begin
      SetStatus('Hex view failed: ' + E.Message);
      Exit;
    end;
  end;
  HexEditor.Bookmarks.Clear;
  FHexIdentity := AIdentity;
  FHexBase := ABase;
  FHexLength := ASize;
  FHexFile := '';
  FHexIsMemory := True;
  FHexTitle := Format('%s   base 0x%s   size %s', [ATitle, IntToHex(ABase, 16), FormatBytes(ASize)]);
  FHexTitle := FHexTitle + MarkUnreadableMemory(AIdentity, ABase, ASize);
  HexInfoLabel.Caption := FHexTitle;
  MainTabs.ActivePage := HexTab;
end;

// Memory that cannot be read is shown as zero bytes: every such place gets a red bookmark, and the title says how much it is. Returns the text for the title ('' when all is readable).
function TfrmNativeLens.MarkUnreadableMemory(const AIdentity: TNativeProcessIdentity; const ABase: UInt64; const ASize: Int64): string;
var
  LSource: TProcessMemorySource;
  LRef: IHexDataSource;
  LHoles: TArray<TMemoryHole>;
  I: Integer;
  LTotal: Int64;
begin
  Result := '';
  try
    LSource := TProcessMemorySource.Create(Cardinal(AIdentity.ProcessId), ABase, ASize);
    LRef := LSource;
    LHoles := LSource.Holes;
  except
    Exit;
  end;
  LTotal := 0;
  for I := 0 to High(LHoles) do
  begin
    Inc(LTotal, LHoles[I].Length);
    if I < 200 then
      AddBookmark(LHoles[I].Start, Format('NOT READABLE (%s): %s, shown as zero bytes - not real zeros', [LHoles[I].Reason, FormatBytes(LHoles[I].Length)]));
  end;
  if LTotal > 0 then
  begin
    Result := Format('   NOT READABLE: %s in %d place(s) is shown as zero bytes, they are NOT real zeros (bookmarked)', [FormatBytes(LTotal), Length(LHoles)]);
    HexEditor.Invalidate;
  end;
end;

procedure TfrmNativeLens.ShowHexFile(const APath: string);
begin
  if not FileExists(APath) then
  begin
    SetStatus('File not found: ' + APath);
    Exit;
  end;
  try
    HexEditor.LoadFromDataSource(TFileHexDataSource.Create(APath));
  except
    on E: Exception do
    begin
      SetStatus('Hex view failed: ' + E.Message);
      Exit;
    end;
  end;
  HexEditor.Bookmarks.Clear;
  FHexFile := APath;
  FHexIsMemory := False;
  FHexBase := 0;
  FHexTitle := 'File on disk: ' + APath;
  HexInfoLabel.Caption := FHexTitle;
  MainTabs.ActivePage := HexTab;
end;

procedure TfrmNativeLens.HexCursorChanged(Sender: TObject);
begin
  if FHexIsMemory then
    HexInfoLabel.Caption := Format('%s   cursor 0x%s (+0x%x)', [FHexTitle,
      IntToHex(FHexBase + UInt64(HexEditor.CursorPosition), 16), HexEditor.CursorPosition])
  else if FHexTitle <> '' then
    HexInfoLabel.Caption := Format('%s   cursor +0x%x', [FHexTitle, HexEditor.CursorPosition]);
end;

procedure TfrmNativeLens.HexGotoClick(Sender: TObject);
var
  LValue: UInt64;
begin
  if not ParseHexValue(HexGotoBox.Text, LValue) then
  begin
    SetStatus('Enter a hexadecimal address or offset');
    Exit;
  end;
  if FHexIsMemory and (LValue >= FHexBase) and (LValue - FHexBase < UInt64(FHexLength)) then
    LValue := LValue - FHexBase;
  if LValue >= UInt64(HexEditor.DataLength) then
    SetStatus('Address is outside the loaded range')
  else
    HexEditor.GotoOffset(Int64(LValue));
end;

procedure TfrmNativeLens.HexFindClick(Sender: TObject);
begin
  HexEditor.ShowFindDialog;
end;

procedure TfrmNativeLens.HexRegionsButtonClick(Sender: TObject);
begin
  MainTabs.ActivePage := MemoryTab;
  RequestMemory(False);
end;

procedure TfrmNativeLens.HexReloadClick(Sender: TObject);
begin
  if FHexIsMemory then
    ShowHexMemory(FHexIdentity, FHexBase, FHexLength, 'Reloaded')
  else if FHexFile <> '' then
    ShowHexFile(FHexFile);
end;

function TfrmNativeLens.SelectedRegion(out ARow: TMemoryRow): Boolean;
var
  LRow: Integer;
begin
  LRow := MemoryList.SelectedIndex;
  Result := (LRow >= 0) and (LRow < FMemoryView.Count);
  if Result then
    ARow := FMemory[FMemoryView[LRow]];
end;

function TfrmNativeLens.SelectedFinding(out AResult: TScanResult;
  out AFinding: TScanFinding): Boolean;
var
  LRow: Integer;
begin
  Result := False;
  LRow := ScanFindingList.SelectedIndex;
  if (FShownResult < 0) or (FShownResult >= FScanResults.Count) then
    Exit;
  AResult := FScanResults[FShownResult];
  if (LRow < 0) or (LRow >= Length(AResult.Findings)) then
  begin
    // Without an explicit choice the first finding is used.
    if Length(AResult.Findings) = 0 then
      Exit;
    LRow := 0;
  end;
  AFinding := AResult.Findings[LRow];
  Result := True;
end;

function TfrmNativeLens.ProcessImageRange(out ABase: UInt64; out ASize: Int64;
  out AName: string): Boolean;
var
  LIndex: Integer;
begin
  Result := False;
  if not SelectedProcess(LIndex) then
    Exit;
  if (not FModulesOk) or (Length(FModules) = 0) or
    (FModulesFor.ProcessId <> FProcesses[LIndex].ProcessId) or
    (FModulesFor.CreateTime <> FProcesses[LIndex].CreateTime) then
  begin
    SetStatus('Module list of this process is not loaded (see the Modules tab)');
    Exit;
  end;
  ABase := FModules[0].BaseAddress;
  ASize := Int64(FModules[0].ImageSize);
  AName := FProcesses[LIndex].ImageName;
  Result := True;
end;

procedure TfrmNativeLens.DumpRange(const AIdentity: TNativeProcessIdentity; const ABase: UInt64;
  const ASize: Int64; const AName: string);
var
  LAlive: IAliveFlag;
  LFile: string;
begin
  if (ASize <= 0) or not ProcessMatches(AIdentity) then
  begin
    SetStatus('The process is gone or not accessible; nothing dumped');
    Exit;
  end;
  LAlive := FPool.Alive;
  ForceDirectories(DumpDirectory);
  DumpSaveDialog.InitialDir := DumpDirectory;
  DumpSaveDialog.FileName := Format('%s_%d_%s_%x.bin', [ChangeFileExt(AName, ''),
    AIdentity.ProcessId, IntToHex(ABase, 1), ASize]);
  if not DumpSaveDialog.Execute then
    Exit;
  LFile := DumpSaveDialog.FileName;
  SetStatus('Dumping ' + FormatBytes(ASize) + ' ...');
  FPool.Submit(
    procedure
    var
      LSource: TProcessMemorySource;
      LMissing: Int64;
      LMessage: string;
    begin
      try
        LSource := TProcessMemorySource.Create(Cardinal(AIdentity.ProcessId), ABase, ASize);
        try
          LMissing := LSource.DumpToFile(LFile);
        finally
          LSource.Free;
        end;
        LMessage := Format('Dumped %s to %s (%s unreadable, written as zeros)',
          [FormatBytes(ASize), LFile, FormatBytes(LMissing)]);
      except
        on E: Exception do
          LMessage := 'Dump failed: ' + E.Message;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive then
            SetStatus(LMessage);
        end);
    end);
end;

procedure TfrmNativeLens.HexRegionItemClick(Sender: TObject);
var
  LRow: TMemoryRow;
begin
  if not SelectedRegion(LRow) then
  begin
    SetStatus('Select a memory region first');
    Exit;
  end;
  ShowHexMemory(FMemoryFor, LRow.BaseAddress, Int64(LRow.RegionSize),
    'Region ' + MemoryTypeText(LRow.MemType) + ' ' + MemoryProtectText(LRow.Protect));
end;

procedure TfrmNativeLens.DumpRegionItemClick(Sender: TObject);
var
  LRow: TMemoryRow;
begin
  if not SelectedRegion(LRow) then
  begin
    SetStatus('Select a memory region first');
    Exit;
  end;
  DumpRange(FMemoryFor, LRow.BaseAddress, Int64(LRow.RegionSize), 'region');
end;

procedure TfrmNativeLens.HexFindingItemClick(Sender: TObject);
var
  LResult: TScanResult;
  LFinding: TScanFinding;
  LBase, LSize: UInt64;
  LMarked: Integer;
begin
  if not SelectedFinding(LResult, LFinding) then
  begin
    SetStatus('Select a scan result with findings first');
    Exit;
  end;
  if not ParseHexValue(LFinding.ModuleBase, LBase) then
  begin
    SetStatus('This finding has no module address');
    Exit;
  end;
  if (not ParseHexValue(LFinding.ModuleSize, LSize)) or (LSize = 0) then
    LSize := 4096;
  ShowHexMemory(LResult.Identity, LBase, Int64(LSize),
    Format('%s (PID %d) finding [%s]', [LResult.ProcessName, LResult.Identity.ProcessId,
      LFinding.Category]));
  if FHexIsMemory and (FHexBase = LBase) then
  begin
    LMarked := AddFindingBookmarks(LFinding, Int64(LSize));
    FHexTitle := FHexTitle + Format('   %d flagged range(s) bookmarked', [LMarked]);
    HexInfoLabel.Caption := FHexTitle;
  end;
end;

procedure TfrmNativeLens.AddBookmark(const AOffset: Int64; const AName: string);
var
  LBookmark: THexBookmark;
begin
  if (AOffset < 0) or (AOffset >= HexEditor.DataLength) then
    Exit;
  LBookmark := THexBookmark.Create;
  LBookmark.Offset := AOffset;
  LBookmark.Name := AName;
  LBookmark.Color := ThemeColor(255, 224, 60, 60);
  LBookmark.HasColor := True;
  HexEditor.Bookmarks.Add(LBookmark);
end;

// Marks the begin and end of every flagged range of a finding. Findings without
// range data mark the whole module. Returns the number of ranges.
function TfrmNativeLens.AddFindingBookmarks(const AFinding: TScanFinding;
  const ASize: Int64): Integer;
var
  I: Integer;
  LRange: TFindingRange;
  LEnd: Int64;
begin
  if Length(AFinding.Ranges) = 0 then
  begin
    AddBookmark(0, Format('[begin] %s: whole module', [AFinding.Category]));
    AddBookmark(ASize - 1, Format('[end] %s: whole module', [AFinding.Category]));
    HexEditor.Invalidate;
    Exit(1);
  end;
  for I := 0 to High(AFinding.Ranges) do
  begin
    LRange := AFinding.Ranges[I];
    LEnd := Int64(LRange.Rva) + Int64(LRange.Size) - 1;
    if LEnd <= Int64(LRange.Rva) then
      AddBookmark(Int64(LRange.Rva), Format('[range %d] %s', [I + 1, LRange.Info]))
    else
    begin
      AddBookmark(Int64(LRange.Rva), Format('[begin %d] %s (%d bytes)', [I + 1, LRange.Info, LRange.Size]));
      AddBookmark(LEnd, Format('[end %d] %s', [I + 1, LRange.Info]));
    end;
  end;
  LRange := AFinding.Ranges[0];
  HexEditor.GotoOffset(Int64(LRange.Rva));
  HexEditor.SelectRange(Int64(LRange.Rva), Int64(LRange.Size));
  HexEditor.Invalidate;
  Result := Length(AFinding.Ranges);
end;

procedure TfrmNativeLens.HexModuleMemoryItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
    LRow := -1;
  if LRow < 0 then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  ShowHexMemory(FModulesFor, FModules[LRow].BaseAddress, Int64(FModules[LRow].ImageSize),
    'Module ' + ExtractFileName(FModules[LRow].ImageName));
end;

procedure TfrmNativeLens.HexModuleFileItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
    LRow := -1;
  if LRow < 0 then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  ShowHexFile(FModules[LRow].ImageName);
end;

procedure TfrmNativeLens.DumpModuleItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
    LRow := -1;
  if LRow < 0 then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  DumpRange(FModulesFor, FModules[LRow].BaseAddress, Int64(FModules[LRow].ImageSize),
    ExtractFileName(FModules[LRow].ImageName));
end;

procedure TfrmNativeLens.HexProcessImageItemClick(Sender: TObject);
var
  LBase: UInt64;
  LSize: Int64;
  LName: string;
begin
  if ProcessImageRange(LBase, LSize, LName) then
    ShowHexMemory(FModulesFor, LBase, LSize, 'Image of ' + LName);
end;

// Opens the code recorder for the selected process (sampling mode, read only).
procedure TfrmNativeLens.RecordCodeItemClick(Sender: TObject);
var
  LIndex: Integer;
  LIdentity: TNativeProcessIdentity;
begin
  if not SelectedProcess(LIndex) then
  begin
    SetStatus('Select a process first');
    Exit;
  end;
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  ShowRecorderWindow(LIdentity, FProcesses[LIndex].ImageName);
end;

procedure TfrmNativeLens.DumpProcessImageItemClick(Sender: TObject);
var
  LBase: UInt64;
  LSize: Int64;
  LName: string;
begin
  if ProcessImageRange(LBase, LSize, LName) then
    DumpRange(FModulesFor, LBase, LSize, LName);
end;

// Reads the image out of the process, repairs it (sections back at their raw positions, image base, imports rebuilt from
// the modules loaded in the process, .NET entry point) with NativePe, saves it and opens it in the PE window.
procedure TfrmNativeLens.DumpRepairedItemClick(Sender: TObject);
const
  MaxImage = 512 * 1024 * 1024;
  MaxModule = 32 * 1024 * 1024;
  MaxModulesTotal = 256 * 1024 * 1024;
var
  LBase: UInt64;
  LSize: Int64;
  LName, LFile, LExt: string;
  LIdentity: TNativeProcessIdentity;
  LModules: TModuleList;
  LAlive: IAliveFlag;
begin
  if not ProcessImageRange(LBase, LSize, LName) then
    Exit;
  LIdentity := FModulesFor;
  if (LSize < $200) or (LSize > MaxImage) or not ProcessMatches(LIdentity) then
  begin
    SetStatus('The process is gone or not accessible, or its image has an unusable size; nothing dumped');
    Exit;
  end;
  LExt := ExtractFileExt(LName);
  if LExt = '' then
    LExt := '.exe';
  LModules := Copy(FModules);
  ForceDirectories(DumpDirectory);
  RepairSaveDialog.InitialDir := DumpDirectory;
  RepairSaveDialog.FileName := Format('%s_%d_%s_repaired%s', [ChangeFileExt(LName, ''), LIdentity.ProcessId,
    IntToHex(LBase, 1), LExt]);
  if not RepairSaveDialog.Execute then
    Exit;
  LFile := RepairSaveDialog.FileName;
  LAlive := FPool.Alive;
  SetStatus('Reading and repairing ' + FormatBytes(LSize) + ' ...');
  FPool.Submit(
    procedure
    var
      LSource: TProcessMemorySource;
      LImage: TBytes;
      LMods: TArray<TReconstructModule>;
      LLog: TStringList;
      LMode, LMessage: string;
      LOk: Boolean;
      LTotal: Int64;
      I: Integer;
    begin
      LOk := False;
      LLog := TStringList.Create;
      try
        try
          LSource := TProcessMemorySource.Create(Cardinal(LIdentity.ProcessId), LBase, LSize);
          try
            SetLength(LImage, LSize);
            LSource.Read(0, LImage, Integer(LSize));
          finally
            LSource.Free;
          end;
          // the exports of the other modules decide which function a thunk of the dumped image stands for
          LTotal := 0;
          for I := 0 to High(LModules) do
            if (LModules[I].BaseAddress <> LBase) and (LModules[I].ImageSize >= $200) and
              (LModules[I].ImageSize <= MaxModule) and (LTotal + Int64(LModules[I].ImageSize) <= MaxModulesTotal) then
              try
                LSource := TProcessMemorySource.Create(Cardinal(LIdentity.ProcessId), LModules[I].BaseAddress,
                  Int64(LModules[I].ImageSize));
                try
                  SetLength(LMods, Length(LMods) + 1);
                  LMods[High(LMods)].Name := ExtractFileName(LModules[I].ImageName);
                  LMods[High(LMods)].Base := LModules[I].BaseAddress;
                  SetLength(LMods[High(LMods)].Image, Int64(LModules[I].ImageSize));
                  LSource.Read(0, LMods[High(LMods)].Image, Integer(LModules[I].ImageSize));
                  Inc(LTotal, Int64(LModules[I].ImageSize));
                finally
                  LSource.Free;
                end;
              except
                // a module that cannot be read only means fewer imports can be named
              end;
          LOk := ReconstructImage(LImage, LBase, rmAuto, LMods, LFile, LMode, LLog);
          if LOk then
            LMessage := Format('Repaired image saved to %s: %s, %d modules used for the imports', [LFile, LMode,
              Length(LMods)])
          else if LLog.Count > 0 then
            LMessage := 'NativePe could not repair this image: ' + LLog[LLog.Count - 1]
          else
            LMessage := 'NativePe could not repair this image';
        except
          on E: Exception do
            LMessage := 'Repair failed: ' + E.Message;
        end;
      finally
        LLog.Free;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if not LAlive.IsAlive then
            Exit;
          SetStatus(LMessage);
          if LOk and FileExists(LFile) then
            ShowPeWindow(LFile);
        end);
    end);
end;

{ ---------------------------------------------------------------- pe analysis }

procedure TfrmNativeLens.StartPeAnalysis(const APath: string);
var
  LGeneration: Integer;
  LAlive: IAliveFlag;
  LVerify: Boolean;
  LPath: string;
begin
  LPath := Trim(APath);
  if LPath = '' then
  begin
    ShowCodeText(PeReportBox, FPeReportCode, 'Enter the full path of a PE file.', '');
    Exit;
  end;
  if not FileExists(LPath) then
  begin
    ShowCodeText(PeReportBox, FPeReportCode, 'File not found: ' + LPath, '');
    Exit;
  end;
  LGeneration := TInterlocked.Increment(FPeGeneration);
  LAlive := FPool.Alive;
  LVerify := PeVerifyCheck.Checked;
  ShowCodeText(PeReportBox, FPeReportCode, 'Analyzing ' + LPath + ' ...', '');
  FPool.Submit(
    procedure
    var
      LAnalysis: TPeAnalysis;
      LText: string;
      LWarnings: Integer;
    begin
      LAnalysis := AnalyzePeFile(LPath, LVerify);
      LText := FormatPeAnalysis(LAnalysis);
      LWarnings := Length(LAnalysis.Warnings);
      TThread.Queue(nil,
        procedure
        begin
          if LAlive.IsAlive and (TInterlocked.CompareExchange(FPeGeneration, 0, 0) = LGeneration) then
          begin
            ShowCodeText(PeReportBox, FPeReportCode, LText, '');
            SetStatus(Format('PE analysis finished: %d findings', [LWarnings]));
          end;
        end);
    end);
end;

procedure TfrmNativeLens.PeAnalyzeClick(Sender: TObject);
begin
  StartPeAnalysis(PePathBox.Text);
end;

{ ---------------------------------------------------------------- menu actions }

procedure TfrmNativeLens.RefreshItemClick(Sender: TObject);
begin
  FSampler.RequestRefresh;
  FModulesRequested := False;
  RequestModulesForSelection;
  if MainTabs.ActivePage = MemoryTab then
    RequestMemory(True)
  else if MainTabs.ActivePage = HandlesTab then
    RequestHandles(True);
end;

procedure TfrmNativeLens.OpenReportsItemClick(Sender: TObject);
begin
  ForceDirectories(ReportDirectory);
  OpenShellPath('', ReportDirectory);
end;

procedure TfrmNativeLens.ExitItemClick(Sender: TObject);
begin
  Close;
end;

procedure TfrmNativeLens.PauseItemClick(Sender: TObject);
begin
  PauseItem.Checked := not PauseItem.Checked;
  FSampler.Paused := PauseItem.Checked;
end;

procedure TfrmNativeLens.ToggleItemClick(Sender: TObject);
begin
  if Sender is TMenuItem then
    TMenuItem(Sender).Checked := not TMenuItem(Sender).Checked;
  UpdateScanInfo;
end;

procedure TfrmNativeLens.ClearEventsItemClick(Sender: TObject);
begin
  FEtwRows.Clear;
  FEtwView.Clear;
  EtwList.ItemCount := 0;
  EtwList.RefreshData;
end;

procedure TfrmNativeLens.EndProcessItemClick(Sender: TObject);
var
  LIndex: Integer;
  LInfo: TNativeProcessInfo;
  LHandle: THandle;
begin
  if not SelectedProcess(LIndex) then
  begin
    SetStatus('Select a process first');
    Exit;
  end;
  LInfo := FProcesses[LIndex];
  if (LInfo.ProcessId <= 4) or (LInfo.ProcessId = GetCurrentProcessId) then
  begin
    SetStatus('This process cannot be ended from here');
    Exit;
  end;
  if LensMessageBox(Handle, PChar(Format('End %s (PID %d)?'#13#10'Unsaved data in that process is lost.',
    [LInfo.ImageName, LInfo.ProcessId])), 'NativeLens',
    MB_YESNO or MB_ICONWARNING or MB_DEFBUTTON2) <> IDYES then
    Exit;
  LHandle := OpenProcess(PROCESS_TERMINATE or ProcessQueryLimitedInformation, False,
    Cardinal(LInfo.ProcessId));
  if LHandle = 0 then
  begin
    SetStatus(Format('Cannot open %s (PID %d): error %d', [LInfo.ImageName, LInfo.ProcessId,
      GetLastError]));
    Exit;
  end;
  try
    if HandleCreateTime(LHandle) <> LInfo.CreateTime then
      SetStatus('The PID now belongs to a different process; nothing was ended')
    else if TerminateProcess(LHandle, 1) then
      SetStatus(Format('Ended %s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
    else
      SetStatus(Format('Could not end %s (PID %d): error %d', [LInfo.ImageName,
        LInfo.ProcessId, GetLastError]));
  finally
    CloseHandle(LHandle);
  end;
  FSampler.RequestRefresh;
end;

procedure TfrmNativeLens.OpenLocationItemClick(Sender: TObject);
var
  LIndex: Integer;
  LPath: string;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  LPath := ProcessImagePath(FProcesses[LIndex].ProcessId);
  if LPath = '' then
    SetStatus('The image path of this process is not accessible')
  else
    OpenShellPath('/select,"' + LPath + '"', 'explorer.exe');
end;

procedure TfrmNativeLens.CopyPidItemClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if SelectedProcess(LIndex) then
  begin
    Clipboard.AsText := UIntToStr(FProcesses[LIndex].ProcessId);
    SetStatus('PID copied');
  end;
end;

procedure TfrmNativeLens.AnalyzeImageItemClick(Sender: TObject);
var
  LIndex: Integer;
  LPath: string;
begin
  if not SelectedProcess(LIndex) then
    Exit;
  LPath := ProcessImagePath(FProcesses[LIndex].ProcessId);
  if (LPath = '') and FModulesOk and (Length(FModules) > 0) and
    (FModulesFor.ProcessId = FProcesses[LIndex].ProcessId) then
    LPath := FModules[0].ImageName;
  if LPath = '' then
  begin
    SetStatus('The image path of this process is not accessible');
    Exit;
  end;
  ShowPeWindow(LPath);
end;

procedure TfrmNativeLens.AnalyzeModuleItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
    LRow := -1;
  if LRow < 0 then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  ShowPeWindow(FModules[LRow].ImageName);
end;

procedure TfrmNativeLens.OpenModuleLocationItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if SelectedModuleIndex(LRow) then
    OpenShellPath('/select,"' + FModules[LRow].ImageName + '"', 'explorer.exe');
end;

procedure TfrmNativeLens.HexDisasmClick(Sender: TObject);
const
  DefaultBytes = 1024;
  MaxSelectionBytes = 4096;
  MaxInstructions = 400;
var
  LDisassembler: IDisassembler;
  LOffset, LCount: Int64;
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
  LBase: UInt64;
  LSource: TProcessMemorySource;
  LStream: TFileStream;
begin
  if HexEditor.DataLength <= 0 then
  begin
    SetStatus('Nothing is loaded in the hex view');
    Exit;
  end;
  LDisassembler := CreateDisassembler;
  if LDisassembler = nil then
  begin
    SetStatus('No disassembler backend is registered');
    Exit;
  end;
  LOffset := HexEditor.CursorPosition;
  LCount := DefaultBytes;
  if HexEditor.SelectionLength > 1 then
  begin
    LOffset := HexEditor.SelectionStart;
    LCount := Min(HexEditor.SelectionLength, MaxSelectionBytes);
  end;
  LCount := Min(LCount, HexEditor.DataLength - LOffset);
  if LCount <= 0 then
    Exit;
  SetLength(LBytes, LCount);
  try
    if FHexIsMemory then
    begin
      LSource := TProcessMemorySource.Create(Cardinal(FHexIdentity.ProcessId), FHexBase, FHexLength);
      try
        LSource.Read(LOffset, LBytes, Integer(LCount));
      finally
        LSource.Free;
      end;
      LBase := FHexBase + UInt64(LOffset);
    end
    else
    begin
      LStream := TFileStream.Create(FHexFile, fmOpenRead or fmShareDenyNone);
      try
        LStream.Position := LOffset;
        LStream.ReadBuffer(LBytes[0], LCount);
      finally
        LStream.Free;
      end;
      LBase := UInt64(LOffset);
    end;
  except
    on E: Exception do
    begin
      SetStatus('Disassembly failed: ' + E.Message);
      Exit;
    end;
  end;
  LLines := LDisassembler.Disassemble(LBytes, LBase, not HexDisasm32Check.Checked, MaxInstructions);
  FDisasmLines := LLines;
  FDisasmNotes := AnnotateDisasm(LLines,
    function(const AAddress: UInt64): string
    begin
      Result := HexModuleOf(AAddress);
    end);
  DisasmList.ItemCount := Length(FDisasmLines);
  DisasmList.RefreshData;
  DisasmList.Visible := True;
  DisasmSplitter.Visible := True;
  SetStatus(Format('%s: %d instructions from offset 0x%x', [LDisassembler.Name,
    Length(LLines), LOffset]));
end;

function TfrmNativeLens.HexModuleOf(const AAddress: UInt64): string;
begin
  Result := '';
  if FHexIsMemory and (FModulesFor.ProcessId = FHexIdentity.ProcessId) and
    (FModulesFor.CreateTime = FHexIdentity.CreateTime) then
    Result := ModuleOfAddress(AAddress);
end;

procedure TfrmNativeLens.DisasmListGetItem(Sender: TObject; AIndex: Integer;
  var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FDisasmNotes)) and FDisasmNotes[AIndex].Important then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmNativeLens.DisasmListGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  I: Integer;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FDisasmLines)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FDisasmLines[ARowIndex].Address, 16);
    1:
      begin
        AText := '';
        for I := 0 to High(FDisasmLines[ARowIndex].Bytes) do
          AText := AText + IntToHex(FDisasmLines[ARowIndex].Bytes[I], 2) + ' ';
        AText := TrimRight(AText);
      end;
    2: AText := FDisasmLines[ARowIndex].Text;
    3:
      if ARowIndex < Length(FDisasmNotes) then
        AText := FDisasmNotes[ARowIndex].Text;
  end;
end;

// Instruction column: calls, jumps, returns and syscalls get their own colour.
procedure TfrmNativeLens.DisasmListRenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas;
  const ABounds: TRect; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  const AItem: TThemedVirtualListItemData; const AState: TThemedVirtualListCellRenderState;
  var AHandled: Boolean);
var
  LColor: TThemeColor;
  LBounds: TRect;
begin
  if (AColumn.Tag <> 2) or (ARowIndex < 0) or (ARowIndex >= Length(FDisasmNotes)) or
    (ARowIndex >= Length(FDisasmLines)) then
    Exit;
  case FDisasmNotes[ARowIndex].Kind of
    dkCall: LColor := ThemeColor(255, 60, 140, 235);
    dkJump, dkCondJump: LColor := ThemeColor(255, 215, 130, 20);
    dkReturn: LColor := ThemeColor(255, 70, 170, 90);
    dkSyscall, dkTrampoline: LColor := ThemeColor(255, 225, 60, 60);
    dkIndirect: LColor := ThemeColor(255, 190, 90, 210);
    dkPadding, dkData: LColor := ThemeColor(255, 140, 140, 140);
  else
    Exit;
  end;
  LBounds := ABounds;
  Inc(LBounds.Left, 6);
  ACanvas.DrawText(FDisasmLines[ARowIndex].Text, DisasmList.Font, LColor, LBounds,
    [ntfSingleLine, ntfVCenter, ntfNoPrefix, ntfEndEllipsis]);
  AHandled := True;
end;

// Double click on a branch follows it inside the hex view when the target is loaded.
procedure TfrmNativeLens.DisasmItemActivate(Sender: TObject; AIndex: Integer);
var
  LTarget: UInt64;
begin
  if (AIndex < 0) or (AIndex >= Length(FDisasmLines)) or not FDisasmLines[AIndex].HasTarget then
    Exit;
  LTarget := FDisasmLines[AIndex].Target;
  if FHexIsMemory and (LTarget >= FHexBase) and (LTarget - FHexBase < UInt64(FHexLength)) then
    HexEditor.GotoOffset(Int64(LTarget - FHexBase))
  else
    SetStatus(Format('Target 0x%s is outside the loaded range', [IntToHex(LTarget, 16)]));
end;

// Reads the live state of the scan menu and the sampler back into a settings record.
function TfrmNativeLens.CollectSettings: TLensSettings;
begin
  Result := FSettings;
  Result.RefreshMs := FSampler.IntervalMs;
  Result.AutoScan := AutoScanItem.Checked;
  Result.ScanHooks := HooksItem.Checked;
  Result.ScanShellcode := ShellcodeItem.Checked;
  Result.ScanIat := IatItem.Checked;
  Result.ScanThreads := ThreadScanItem.Checked;
  Result.ScanData := DataScanItem.Checked;
  Result.SaveReports := SaveReportsItem.Checked;
  Result.ProcessTree := TreeModeItem.Checked;
end;

procedure TfrmNativeLens.ApplySettings(const ASettings: TLensSettings);
begin
  FSettings := ASettings;
  // the interpreter for the loaders of packed programs (Options > Advanced): the choice of the window beats the entry emulation.engine of settings.json
  case ASettings.EmuEngine of
    1: EmuEngineOverride := 'basic';
    2: EmuEngineOverride := 'advanced';
  else
    EmuEngineOverride := 'auto';
  end;
  // limits of the PE parsers (Options > Advanced); the defaults and scan.peLimits of settings.json first, then the entries of the options
  ResetPeTreeLimits;
  SetPeTreeLimits(ASettings.PeLimits);
  FSampler.IntervalMs := ASettings.RefreshMs;
  AutoScanItem.Checked := ASettings.AutoScan;
  HooksItem.Checked := ASettings.ScanHooks;
  ShellcodeItem.Checked := ASettings.ScanShellcode;
  IatItem.Checked := ASettings.ScanIat;
  ThreadScanItem.Checked := ASettings.ScanThreads;
  DataScanItem.Checked := ASettings.ScanData;
  SaveReportsItem.Checked := ASettings.SaveReports;
  if TreeModeItem.Checked <> ASettings.ProcessTree then
  begin
    TreeModeItem.Checked := ASettings.ProcessTree;
    RebuildView;
    ProcessList.ItemCount := Length(FView);
    ProcessList.RefreshData;
  end;
  if ThemeManager.SetThemeByName(ASettings.ThemeName) then
    ThemeManager.ApplyCurrent(Self);
  UpdateScanInfo;
end;

procedure TfrmNativeLens.CompareImageItemClick(Sender: TObject);
var
  LBase: UInt64;
  LSize: Int64;
  LName, LPath: string;
begin
  if not ProcessImageRange(LBase, LSize, LName) then
    Exit;
  if not SelectedImagePath(LPath) then
    LPath := '';
  ShowPeMemoryWindow(Cardinal(FModulesFor.ProcessId), LBase, LPath,
    Format('%s (PID %d)', [LName, FModulesFor.ProcessId]),
    MakeEvidenceKey(FModulesFor.ProcessId, FModulesFor.CreateTime));
end;

procedure TfrmNativeLens.CompareModuleItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  ShowPeMemoryWindow(Cardinal(FModulesFor.ProcessId), FModules[LRow].BaseAddress,
    FModules[LRow].ImageName, Format('%s (PID %d)', [ExtractFileName(FModules[LRow].ImageName),
    FModulesFor.ProcessId]), MakeEvidenceKey(FModulesFor.ProcessId, FModulesFor.CreateTime));
end;

procedure TfrmNativeLens.MemoryPeItemClick(Sender: TObject);
var
  LRow: TMemoryRow;
begin
  if not SelectedRegion(LRow) then
  begin
    SetStatus('Select a memory region first');
    Exit;
  end;
  ShowPeMemoryWindow(Cardinal(FMemoryFor.ProcessId), LRow.BaseAddress, '',
    Format('region 0x%s (PID %d)', [IntToHex(LRow.BaseAddress, 1), FMemoryFor.ProcessId]),
    MakeEvidenceKey(FMemoryFor.ProcessId, FMemoryFor.CreateTime));
end;

// The hex tab keeps one range at a time; this moves it into a window of its own.
procedure TfrmNativeLens.HexPopClick(Sender: TObject);
begin
  if FHexIsMemory then
    ShowHexMemoryWindow(Cardinal(FHexIdentity.ProcessId), FHexIdentity.CreateTime, FHexBase, FHexLength,
      FHexTitle)
  else if FHexFile <> '' then
    ShowHexFileWindow(FHexFile)
  else
    SetStatus('Nothing is loaded in the hex view yet');
end;

procedure TfrmNativeLens.HexWindowRegionItemClick(Sender: TObject);
var
  LRow: TMemoryRow;
begin
  if not SelectedRegion(LRow) then
  begin
    SetStatus('Select a memory region first');
    Exit;
  end;
  if not ProcessMatches(FMemoryFor) then
  begin
    SetStatus('The process is gone or not accessible');
    Exit;
  end;
  ShowHexMemoryWindow(Cardinal(FMemoryFor.ProcessId), FMemoryFor.CreateTime, LRow.BaseAddress,
    Int64(LRow.RegionSize), Format('region 0x%s (PID %d)', [IntToHex(LRow.BaseAddress, 1),
    FMemoryFor.ProcessId]));
end;

procedure TfrmNativeLens.HexWindowModuleItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if not SelectedModuleIndex(LRow) then
  begin
    SetStatus('Select a module first');
    Exit;
  end;
  if not ProcessMatches(FModulesFor) then
  begin
    SetStatus('The process is gone or not accessible');
    Exit;
  end;
  ShowHexMemoryWindow(Cardinal(FModulesFor.ProcessId), FModulesFor.CreateTime, FModules[LRow].BaseAddress,
    Int64(FModules[LRow].ImageSize), ExtractFileName(FModules[LRow].ImageName));
end;

procedure TfrmNativeLens.HexWindowImageItemClick(Sender: TObject);
var
  LBase: UInt64;
  LSize: Int64;
  LName: string;
begin
  if ProcessImageRange(LBase, LSize, LName) then
    ShowHexMemoryWindow(Cardinal(FModulesFor.ProcessId), FModulesFor.CreateTime, LBase, LSize,
      Format('%s (PID %d)', [LName, FModulesFor.ProcessId]));
end;

procedure TfrmNativeLens.HexWindowFileItemClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(nil);
  try
    LDialog.Filter := 'All files (*.*)|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      ShowHexFileWindow(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

function TfrmNativeLens.CurrentSnapshot: TArray<TSnapshotEntry>;
var
  LList: TList<TSnapshotEntry>;
  LEntry: TSnapshotEntry;
  LInfo: TFileTrustInfo;
  I: Integer;
begin
  LList := TList<TSnapshotEntry>.Create;
  try
    for I := 0 to High(FProcesses) do
    begin
      LEntry.Path := CachedImagePath(I);
      if LEntry.Path = '' then
        Continue;
      LEntry.Name := FProcesses[I].ImageName;
      LEntry.Sha256 := '';
      LEntry.Signer := '';
      if TrustOf(I, LInfo) then
      begin
        LEntry.Sha256 := LInfo.Sha256;
        LEntry.Signer := SubjectCommonName(LInfo.Signer);
      end;
      LList.Add(LEntry);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

procedure TfrmNativeLens.SaveSnapshotItemClick(Sender: TObject);
var
  LEntries: TArray<TSnapshotEntry>;
  LMissing, I: Integer;
begin
  ExportSaveDialog.Filter := 'Baseline snapshot (*.txt)|*.txt|All files (*.*)|*.*';
  ExportSaveDialog.DefaultExt := 'txt';
  ExportSaveDialog.FileName := 'NativeLens-baseline-' + FormatDateTime('yyyymmdd-hhnnss', Now) + '.txt';
  if not ExportSaveDialog.Execute then
    Exit;
  LEntries := CurrentSnapshot;
  LMissing := 0;
  for I := 0 to High(LEntries) do
    if LEntries[I].Sha256 = '' then
      Inc(LMissing);
  SaveSnapshot(ExportSaveDialog.FileName, LEntries);
  SetStatus(Format('Baseline saved: %d programs%s', [Length(LEntries),
    IfThen(LMissing > 0, Format(' (%d without a hash yet, wait a moment and save again for a complete baseline)',
      [LMissing]), '')]));
end;

procedure TfrmNativeLens.CompareSnapshotItemClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LBaseline: TArray<TSnapshotEntry>;
  LDifferences: TArray<TSnapshotDifference>;
  LDiff: TSnapshotDifference;
  LKey: string;
  I: Integer;
begin
  LDialog := TLensOpenDialog.Create(nil);
  try
    LDialog.Filter := 'Baseline snapshot (*.txt)|*.txt|All files (*.*)|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    if not LoadSnapshot(LDialog.FileName, LBaseline) then
    begin
      SetStatus('The baseline file could not be read');
      Exit;
    end;
  finally
    LDialog.Free;
  end;
  LDifferences := CompareSnapshot(LBaseline, CurrentSnapshot);
  for LDiff in LDifferences do
  begin
    LKey := '';
    for I := 0 to High(FProcesses) do
      if SameText(CachedImagePath(I), LDiff.Entry.Path) then
      begin
        LKey := IdentityKey(FProcesses[I]);
        Break;
      end;
    if LDiff.Kind = sdChanged then
      AddAlert(LKey, 'baseline', LDiff.Text, hsHigh)
    else
      AddAlert(LKey, 'baseline', LDiff.Text, hsMedium);
  end;
  MainTabs.ActivePage := OverviewTab;
  SetStatus(Format('Baseline compared: %d difference(s)', [Length(LDifferences)]));
end;

{ ---------------------------------------------------------------- context menus }

function TfrmNativeLens.ProcessIndexOfPid(const APid: NativeUInt): Integer;
var
  I: Integer;
begin
  for I := 0 to High(FProcesses) do
    if FProcesses[I].ProcessId = APid then
      Exit(I);
  Result := -1;
end;

function TfrmNativeLens.ProcessIndexOfKey(const AKey: string): Integer;
var
  I: Integer;
begin
  Result := -1;
  if AKey = '' then
    Exit;
  for I := 0 to High(FProcesses) do
    if IdentityKey(FProcesses[I]) = AKey then
      Exit(I);
end;

function TfrmNativeLens.ContextProcessIndex: Integer;
begin
  Result := ProcessIndexOfKey(FContextKey);
end;

// Finds the process behind the right-clicked row of any list and remembers it for
// the shared process actions. Lists without a process of their own use the
// process selected in the Processes tab.
{ ---------------------------------------------------------------- Log tab: actions of a line }

// The first path of a line that exists: from a drive letter to the end of the line, cut back word by word (paths have spaces,
// the text after them too). A folder or a file.
function FindLogPath(const AText: string): string;
var
  I, P: Integer;
  LText: string;
begin
  Result := '';
  P := 0;
  for I := 1 to Length(AText) - 2 do
    if CharInSet(AText[I], ['A'..'Z', 'a'..'z']) and (AText[I + 1] = ':') and CharInSet(AText[I + 2], ['\', '/']) and
      ((I = 1) or not CharInSet(AText[I - 1], ['A'..'Z', 'a'..'z', '0'..'9'])) then
    begin
      P := I;
      Break;
    end;
  if P = 0 then
    Exit;
  LText := Copy(AText, P, MaxInt);
  while LText <> '' do
  begin
    LText := TrimRight(LText);
    while (LText <> '') and CharInSet(LText[Length(LText)], ['.', ',', ';', ')', '"', '''', ']', '\']) do
      SetLength(LText, Length(LText) - 1);
    if (Length(LText) >= 3) and (DirectoryExists(LText) or FileExists(LText)) then
      Exit(LText);
    I := LastDelimiter(' ', LText);
    if I = 0 then
      Break;
    SetLength(LText, I - 1);
  end;
end;

// The PID a line names ("PID 1234"), 0 when none.
function FindLogPid(const AText: string): Cardinal;
var
  P, I: Integer;
  LDigits: string;
begin
  Result := 0;
  P := Pos('PID ', AText);
  if P = 0 then
    Exit;
  I := P + 4;
  LDigits := '';
  while (I <= Length(AText)) and CharInSet(AText[I], ['0'..'9']) do
  begin
    LDigits := LDigits + AText[I];
    Inc(I);
  end;
  Result := StrToIntDef(LDigits, 0);
end;

// Opens the folder of a path in Explorer: a folder itself, a file selected in its folder. A file is never opened (it may be a dump of malware).
procedure OpenLogFolder(const APath: string);
begin
  if DirectoryExists(APath) then
    OpenShellPath('"' + APath + '"', 'explorer.exe')
  else if FileExists(APath) then
    OpenShellPath('/select,"' + APath + '"', 'explorer.exe');
end;

// The PE image an evidence folder holds (pe_<address>.bin, written by the capture), the first by name; '' for none.
function FirstCapturedImage(const AFolder: string): string;
var
  LSearch: TSearchRec;
begin
  Result := '';
  if not DirectoryExists(AFolder) then
    Exit;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + 'pe_*.bin', faAnyFile and not faDirectory, LSearch) = 0 then
  try
    repeat
      if (Result = '') or (CompareText(LSearch.Name, ExtractFileName(Result)) < 0) then
        Result := IncludeTrailingPathDelimiter(AFolder) + LSearch.Name;
    until FindNext(LSearch) <> 0;
  finally
    FindClose(LSearch);
  end;
end;

procedure TfrmNativeLens.LogInteractiveClick(Sender: TObject; ALine: TNimbusLogLine; ARun: TNimbusLogInteractiveRun;
  const ASourceIndex, AVisibleIndex: Int64);
var
  LPath: string;
begin
  if ARun = nil then
    Exit;
  case ARun.Kind of
    nlikFilePath, nlikSourceLocation:
      begin
        LPath := FindLogPath(ARun.FilePath);
        if (LPath = '') and (ALine <> nil) then
          LPath := FindLogPath(ALine.Text);
        if LPath = '' then
          SetStatus('The path is not there (any more): ' + ARun.FilePath)
        else
          OpenLogFolder(LPath);
      end;
    nlikURL:
      begin
        // a URL in the log can come from a file that is analysed: it is copied, not opened
        Clipboard.AsText := ARun.Target;
        SetStatus('URL copied (not opened): ' + ARun.Target);
      end;
  end;
end;

procedure TfrmNativeLens.LogAddItem(const ACaption: string; const AHandler: TNotifyEvent; const AEnabled: Boolean);
var
  LItem: TMenuItem;
begin
  LItem := TMenuItem.Create(FLogMenu);
  LItem.Caption := ACaption;
  LItem.OnClick := AHandler;
  LItem.Enabled := AEnabled;
  FLogMenu.Items.Add(LItem);
end;

// The menu is built here, before it opens (the themed menu hooks its items when it pops up, after this event).
procedure TfrmNativeLens.LogContextPopup(Sender: TObject; MousePos: TPoint; var Handled: Boolean);
var
  LIndex: Integer;
  LName: string;
begin
  FLogMenu.Items.Clear;
  FLogLine := ActivityLog.SelectedLineText;
  if FLogLine = '' then
  begin
    Handled := True;
    Exit;
  end;
  FLogPath := FindLogPath(FLogLine);
  FLogPid := FindLogPid(FLogLine);
  FLogFile := '';
  if FLogPath <> '' then
  begin
    LName := ExtractFileName(ExcludeTrailingPathDelimiter(FLogPath));
    LogAddItem('Open folder' + IfThen(FileExists(FLogPath), ' of ' + LName, ': ' + LName), LogOpenFolderClick);
    if FileExists(FLogPath) then
      FLogFile := FLogPath
    else
      FLogFile := FirstCapturedImage(FLogPath);
    if FLogFile <> '' then
    begin
      LName := ExtractFileName(FLogFile);
      LogAddItem('Analyze ' + LName + ' (PE window)', LogAnalyzeFileClick);
      LogAddItem('View ' + LName + ' (hex)', LogHexFileClick);
    end;
    LogAddItem('Copy path', LogCopyPathClick);
  end;
  if FLogPid <> 0 then
  begin
    if FLogMenu.Items.Count > 0 then
      LogAddItem('-', nil);
    LIndex := LogProcessIndex;
    if LIndex < 0 then
      LogAddItem(Format('PID %d has ended', [FLogPid]), nil, False)
    else
    begin
      LName := FProcesses[LIndex].ImageName;
      LogAddItem(Format('Show %s (PID %d) in the process list', [LName, FLogPid]), LogShowProcessClick);
      LogAddItem('Show its heuristics', LogShowHeuristicsClick);
      LogAddItem('Open the inspector', LogInspectorClick);
      LogAddItem('Analyze its image (PE window)', LogAnalyzeImageClick);
    end;
  end;
  if FLogMenu.Items.Count > 0 then
    LogAddItem('-', nil);
  LogAddItem('Copy line', LogCopyLineClick);
end;

function TfrmNativeLens.LogProcessIndex: Integer;
begin
  Result := -1;
  if FLogPid <> 0 then
    Result := ProcessIndexOfPid(FLogPid);
end;

procedure TfrmNativeLens.LogOpenFolderClick(Sender: TObject);
begin
  OpenLogFolder(FLogPath);
end;

procedure TfrmNativeLens.LogCopyPathClick(Sender: TObject);
begin
  Clipboard.AsText := FLogPath;
  SetStatus('Path copied');
end;

procedure TfrmNativeLens.LogAnalyzeFileClick(Sender: TObject);
begin
  // read as data, nothing of the file runs
  if FileExists(FLogFile) then
    ShowPeWindow(FLogFile);
end;

procedure TfrmNativeLens.LogHexFileClick(Sender: TObject);
begin
  if FileExists(FLogFile) then
  begin
    MainTabs.ActivePage := HexTab;
    ShowHexFile(FLogFile);
  end;
end;

procedure TfrmNativeLens.LogShowProcessClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := LogProcessIndex;
  if LIndex < 0 then
  begin
    SetStatus(Format('PID %d has ended', [FLogPid]));
    Exit;
  end;
  MainTabs.ActivePage := ProcessesTab;
  SelectInProcessList(LIndex);
end;

procedure TfrmNativeLens.LogShowHeuristicsClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := LogProcessIndex;
  if LIndex < 0 then
  begin
    SetStatus(Format('PID %d has ended', [FLogPid]));
    Exit;
  end;
  SelectInProcessList(LIndex);
  MainTabs.ActivePage := HeurTab;
  RebuildHeurView;
end;

procedure TfrmNativeLens.LogInspectorClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := LogProcessIndex;
  if LIndex < 0 then
    SetStatus(Format('PID %d has ended', [FLogPid]))
  else
    OpenInspector(LIndex);
end;

procedure TfrmNativeLens.LogAnalyzeImageClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := LogProcessIndex;
  if LIndex < 0 then
  begin
    SetStatus(Format('PID %d has ended', [FLogPid]));
    Exit;
  end;
  SelectInProcessList(LIndex);
  AnalyzeImageItemClick(nil);
end;

procedure TfrmNativeLens.LogCopyLineClick(Sender: TObject);
begin
  Clipboard.AsText := FLogLine;
  SetStatus('Line copied');
end;

procedure TfrmNativeLens.ListContextPopup(Sender: TObject; MousePos: TPoint; var Handled: Boolean);
var
  LList: TThemedVirtualList;
  LRow, LIndex: Integer;
begin
  LList := Sender as TThemedVirtualList;
  LRow := LList.ItemAtPos(MousePos);
  if LRow < 0 then
    LRow := LList.SelectedIndex;
  if (LRow < 0) or (LRow >= LList.ItemCount) then
  begin
    Handled := True;
    Exit;
  end;
  LList.SelectedIndex := LRow;
  LIndex := -1;
  if LList = TopRiskList then
  begin
    if LRow < FTopRisk.Count then
      LIndex := FTopRisk[LRow];
  end
  else if LList = AlertList then
  begin
    if LRow < FAlerts.Count then
      LIndex := ProcessIndexOfKey(FAlerts[FAlerts.Count - 1 - LRow].Key);
  end
  else if LList = NetworkList then
  begin
    if LRow < FNetworkView.Count then
      LIndex := ProcessIndexOfPid(FConnections[FNetworkView[LRow]].ProcessId);
  end
  else if LList = EtwList then
  begin
    if LRow < FEtwView.Count then
      LIndex := FindProcessIndex(FEtwRows[FEtwView[LRow]].Observation.Identity);
  end
  else if LList = ScanList then
  begin
    if LRow < FScanView.Count then
      LIndex := FindProcessIndex(FScanResults[FScanView[LRow]].Identity);
  end
  else if not SelectedProcess(LIndex) then
    LIndex := -1;
  if LIndex < 0 then
  begin
    SetStatus('That process has ended');
    Handled := True;
    Exit;
  end;
  FContextKey := IdentityKey(FProcesses[LIndex]);
end;

procedure TfrmNativeLens.SelectInProcessList(const AIndex: Integer);
var
  I: Integer;
begin
  for I := 0 to High(FView) do
    if FView[I] = AIndex then
    begin
      ProcessList.SelectedIndex := I;
      ProcessList.ScrollToIndex(I);
      Exit;
    end;
  SetStatus('The process is hidden by the filter of the Processes tab');
end;

// The executable's own module is the first one the module snapshot returns.
function TfrmNativeLens.ImageRangeOf(const AIndex: Integer; out ABase: UInt64; out ASize: Int64): Boolean;
var
  LSource: INativeImageSnapshotSource;
  LModules: TModuleList;
  LIdentity: TNativeProcessIdentity;
begin
  Result := False;
  LIdentity.ProcessId := FProcesses[AIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[AIndex].CreateTime;
  LModules := nil;
  try
    LSource := TNativeToolhelpImageSnapshotSource.Create;
    if LSource.TryCaptureProcess(LIdentity, LModules) and (Length(LModules) > 0) then
    begin
      ABase := UInt64(LModules[0].BaseAddress);
      ASize := Int64(LModules[0].ImageSize);
      Result := True;
    end;
  except
    Result := False;
  end;
end;

function TfrmNativeLens.RegionOfAddress(const AIdentity: TNativeProcessIdentity; const AAddress: UInt64;
  out ABase: UInt64; out ASize: Int64): Boolean;
var
  LProcess: THandle;
  LInfo: TMemoryBasicInformation;
begin
  Result := False;
  LProcess := OpenProcess(PROCESS_QUERY_INFORMATION, False, Cardinal(AIdentity.ProcessId));
  if LProcess = 0 then
    Exit;
  try
    if (HandleCreateTime(LProcess) = AIdentity.CreateTime) and
      (VirtualQueryEx(LProcess, Pointer(NativeUInt(AAddress)), LInfo, SizeOf(LInfo)) <> 0) and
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

// One handler for the process actions that every list offers; the menu item's Tag
// selects the action.
procedure TfrmNativeLens.ProcessActionClick(Sender: TObject);
var
  LIndex: Integer;
  LInfo: TNativeProcessInfo;
  LPath, LError: string;
  LBase: UInt64;
  LSize: Int64;
  LTrust: TFileTrustInfo;
  LDetails: TProcessDetails;
begin
  if not (Sender is TMenuItem) then
    Exit;
  LIndex := ContextProcessIndex;
  if LIndex < 0 then
  begin
    SetStatus('That process has ended');
    Exit;
  end;
  LInfo := FProcesses[LIndex];
  LPath := CachedImagePath(LIndex);
  case TMenuItem(Sender).Tag of
    1: OpenInspector(LIndex);
    2:
      begin
        MainTabs.ActivePage := ProcessesTab;
        SelectInProcessList(LIndex);
      end;
    3:
      if not IsScanCandidate(LInfo) then
        SetStatus('This process cannot be scanned')
      else if EnqueueScan(LInfo, stManual) then
        SetStatus(Format('Scan queued: %s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
      else
        SetStatus('This process is already queued or being scanned');
    4:
      if LPath <> '' then ShowPeWindow(LPath) else SetStatus('The image path of this process is not accessible');
    5:
      if ImageRangeOf(LIndex, LBase, LSize) then
        ShowPeMemoryWindow(Cardinal(LInfo.ProcessId), LBase, LPath, Format('%s (PID %d)', [LInfo.ImageName,
          LInfo.ProcessId]), IdentityKey(LInfo))
      else
        SetStatus('The modules of this process are not accessible');
    6:
      if ImageRangeOf(LIndex, LBase, LSize) then
        ShowHexMemoryWindow(Cardinal(LInfo.ProcessId), LInfo.CreateTime, LBase, LSize,
          Format('%s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
      else
        SetStatus('The modules of this process are not accessible');
    7:
      if LPath <> '' then ShowHexFileWindow(LPath) else SetStatus('The image path of this process is not accessible');
    8:
      if LPath <> '' then OpenShellPath('/select,"' + LPath + '"', 'explorer.exe')
      else SetStatus('The image path of this process is not accessible');
    10: begin Clipboard.AsText := LInfo.ImageName; SetStatus('File name copied'); end;
    11: begin Clipboard.AsText := LPath; SetStatus('Full path copied'); end;
    12: begin Clipboard.AsText := UIntToStr(LInfo.ProcessId); SetStatus('PID copied'); end;
    13:
      if DetailsOf(LIndex, LDetails) and (LDetails.CommandLine <> '') then
      begin
        Clipboard.AsText := LDetails.CommandLine;
        SetStatus('Command line copied');
      end
      else
        SetStatus('The command line is not available');
    14:
      if TrustOf(LIndex, LTrust) and (LTrust.Sha256 <> '') then
      begin
        Clipboard.AsText := LTrust.Sha256;
        SetStatus('SHA-256 copied');
      end
      else
        SetStatus('The hash is not available yet');
    15:
      begin
        SelectInProcessList(LIndex);
        TrustFileItemClick(nil);
      end;
    16:
      begin
        SelectInProcessList(LIndex);
        TrustSignerItemClick(nil);
      end;
    17:
      if SuspendProcessById(Cardinal(LInfo.ProcessId), LInfo.CreateTime, LError) then
        SetStatus(Format('Suspended %s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
      else
        SetStatus('Suspend failed: ' + LError);
    18:
      if ResumeProcessById(Cardinal(LInfo.ProcessId), LInfo.CreateTime, LError) then
        SetStatus(Format('Resumed %s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
      else
        SetStatus('Resume failed: ' + LError);
    20: CaptureNowItemClick(LIndex);
    19:
      begin
        if (LInfo.ProcessId <= 4) or (LInfo.ProcessId = GetCurrentProcessId) then
        begin
          SetStatus('This process cannot be ended from here');
          Exit;
        end;
        if LensMessageBox(Handle, PChar(Format('End %s (PID %d)?'#13#10'Unsaved data in that process is lost.',
          [LInfo.ImageName, LInfo.ProcessId])), 'NativeLens', MB_YESNO or MB_ICONWARNING or
          MB_DEFBUTTON2) <> IDYES then
          Exit;
        if TerminateProcessById(Cardinal(LInfo.ProcessId), LInfo.CreateTime, LError) then
          SetStatus(Format('Ended %s (PID %d)', [LInfo.ImageName, LInfo.ProcessId]))
        else
          SetStatus('End failed: ' + LError);
      end;
  end;
end;

procedure TfrmNativeLens.AlertCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := AlertList.SelectedIndex;
  if (LRow >= 0) and (LRow < FAlerts.Count) then
  begin
    Clipboard.AsText := FAlerts[FAlerts.Count - 1 - LRow].Text;
    SetStatus('Alert text copied');
  end;
end;

procedure TfrmNativeLens.NetworkCopyItemClick(Sender: TObject);
var
  LRow: Integer;
  LConnection: TNativeNetworkConnection;
begin
  LRow := NetworkList.SelectedIndex;
  if (LRow < 0) or (LRow >= FNetworkView.Count) or not (Sender is TMenuItem) then
    Exit;
  LConnection := FConnections[FNetworkView[LRow]];
  if TMenuItem(Sender).Tag = 1 then
    Clipboard.AsText := LConnection.LocalEndpoint.Address + ':' + IntToStr(LConnection.LocalEndpoint.Port)
  else
    Clipboard.AsText := LConnection.RemoteEndpoint.Address + ':' + IntToStr(LConnection.RemoteEndpoint.Port);
  SetStatus('Address copied');
end;

procedure TfrmNativeLens.CopyRowItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
begin
  LList := ActiveList;
  if (LList <> nil) and (LList.SelectedIndex >= 0) then
  begin
    Clipboard.AsText := ListRowText(LList, LList.SelectedIndex);
    SetStatus('Row copied');
  end;
end;

procedure TfrmNativeLens.OpenScanReportItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ScanList.SelectedIndex;
  if (LRow < 0) or (LRow >= FScanView.Count) then
    Exit;
  if FScanResults[FScanView[LRow]].ReportFile = '' then
    SetStatus('This scan has no saved report (only suspicious scans are saved)')
  else
    OpenShellPath('', FScanResults[FScanView[LRow]].ReportFile);
end;

// Opens the memory around a thread's start address in a hex window; Tag 2 also
// disassembles there.
procedure TfrmNativeLens.ThreadHexItemClick(Sender: TObject);
var
  LRow, LIndex: Integer;
  LBase: UInt64;
  LSize: Int64;
  LIdentity: TNativeProcessIdentity;
  LWindow: TfrmHex;
  LAddress: UInt64;
begin
  LRow := ThreadList.SelectedIndex;
  if (LRow < 0) or (LRow >= FThreadRows.Count) or not SelectedProcess(LIndex) then
    Exit;
  LIdentity.ProcessId := FProcesses[LIndex].ProcessId;
  LIdentity.CreateTime := FProcesses[LIndex].CreateTime;
  LAddress := UInt64(FThreadRows[LRow].StartAddress);
  if not RegionOfAddress(LIdentity, LAddress, LBase, LSize) then
  begin
    SetStatus('The start address is not in committed memory');
    Exit;
  end;
  LWindow := ShowHexMemoryWindow(Cardinal(LIdentity.ProcessId), LIdentity.CreateTime, LBase, LSize,
    Format('%s (PID %d) thread %d', [FProcesses[LIndex].ImageName, LIdentity.ProcessId,
    FThreadRows[LRow].ThreadId]), Int64(LAddress - LBase));
  if (LWindow <> nil) and (TMenuItem(Sender).Tag = 2) then
    LWindow.DisassembleAtCursor;
end;

procedure TfrmNativeLens.ThreadCopyItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ThreadList.SelectedIndex;
  if (LRow >= 0) and (LRow < FThreadRows.Count) then
  begin
    Clipboard.AsText := '0x' + IntToHex(UInt64(FThreadRows[LRow].StartAddress), 16);
    SetStatus('Start address copied');
  end;
end;

function TfrmNativeLens.SelectedImageFile(out APath: string): Boolean;
var
  LIndex: Integer;
begin
  APath := '';
  Result := SelectedProcess(LIndex);
  if Result then
    APath := CachedImagePath(LIndex);
  Result := (APath <> '') and FileExists(APath);
end;

// The kind of the selected process at the top of the menu, and the analysis that fits marked
procedure TfrmNativeLens.ProcessMenuPopup(Sender: TObject);
var
  LPath: string;
  LKind: TPeKindInfo;
  LKnown: Boolean;
begin
  LKnown := False;
  LKind := Default(TPeKindInfo);
  if SelectedImageFile(LPath) then
  begin
    LKnown := CachedKind(LPath, LKind);
    if not LKnown then
    begin
      LKind := ComputeKind(LPath);
      LKnown := True;
    end;
  end;
  if LKnown and LKind.Valid then
    ProcessKindItem.Caption := 'Kind: ' + PeKindText(LKind)
  else if LPath = '' then
    ProcessKindItem.Caption := 'Kind: (image not accessible)'
  else
    ProcessKindItem.Caption := 'Kind: (not a PE file)';
  DelphiImageItem.Caption := 'Analyze as Delphi program' + IfThen(LKnown and LKind.IsDelphi, '  [this program]', '');
  NetImageItem.Caption := 'Analyze as .NET assembly' + IfThen(LKnown and LKind.IsDotNet, '  [this program]', '');
  DelphiImageItem.Enabled := LPath <> '';
  NetImageItem.Enabled := LPath <> '';
end;

procedure TfrmNativeLens.DelphiImageItemClick(Sender: TObject);
var
  LPath: string;
begin
  if SelectedImageFile(LPath) then
    ShowDelphiWindow(LPath, PeGotoEventFor(LPath))
  else
    SetStatus('The image of the selected process is not accessible');
end;

procedure TfrmNativeLens.NetImageItemClick(Sender: TObject);
var
  LPath: string;
begin
  if SelectedImageFile(LPath) then
    ShowNetWindow(LPath)
  else
    SetStatus('The image of the selected process is not accessible');
end;

procedure TfrmNativeLens.OpenPeItemClick(Sender: TObject);
begin
  BrowsePeWindow;
end;

procedure TfrmNativeLens.OpenRestoreClick(Sender: TObject);
var
  LWindow: TfrmRestore;
begin
  LWindow := ShowRestoreWindow('',
    procedure(const APath: string)
    begin
      ShowPeWindow(APath);
    end);
  if LWindow <> nil then
    LWindow.ChooseFile;
end;

procedure TfrmNativeLens.OptionsItemClick(Sender: TObject);
var
  LForm: TfrmOptions;
  LSettings: TLensSettings;
begin
  LSettings := CollectSettings;
  LForm := TfrmOptions.Create(Self);
  try
    LForm.LoadFrom(LSettings);
    if LForm.ShowModal = mrOk then
    begin
      LForm.SaveTo(LSettings);
      ApplySettings(LSettings);
      LSettings.Save;
    end;
  finally
    LForm.Free;
  end;
end;

procedure TfrmNativeLens.ShowScanResultItemClick(Sender: TObject);
var
  LIdentity: TNativeProcessIdentity;
  I: Integer;
begin
  if not SelectedIdentity(LIdentity) then
  begin
    SetStatus('Select a process first');
    Exit;
  end;
  for I := FScanResults.Count - 1 downto 0 do
    if (FScanResults[I].Identity.ProcessId = LIdentity.ProcessId) and
      (FScanResults[I].Identity.CreateTime = LIdentity.CreateTime) then
    begin
      SelectScanResult(I);
      Exit;
    end;
  SetStatus('This process has no scan result yet (use Scan process)');
end;

procedure TfrmNativeLens.PropertiesItemClick(Sender: TObject);
var
  LPath: string;
  LInfo: TShellExecuteInfo;
begin
  if not SelectedImagePath(LPath) then
  begin
    SetStatus('The image path of this process is not accessible');
    Exit;
  end;
  FillChar(LInfo, SizeOf(LInfo), 0);
  LInfo.cbSize := SizeOf(LInfo);
  LInfo.fMask := SEE_MASK_INVOKEIDLIST;
  LInfo.Wnd := Handle;
  LInfo.lpVerb := 'properties';
  LInfo.lpFile := PChar(LPath);
  LInfo.nShow := SW_SHOWNORMAL;
  if not ShellExecuteEx(@LInfo) then
    SetStatus('Could not open the file properties');
end;

procedure TfrmNativeLens.CopyNameItemClick(Sender: TObject);
var
  LIndex: Integer;
begin
  if SelectedProcess(LIndex) then
  begin
    Clipboard.AsText := FProcesses[LIndex].ImageName;
    SetStatus('File name copied');
  end;
end;

procedure TfrmNativeLens.CopyPathItemClick(Sender: TObject);
var
  LPath: string;
begin
  if SelectedImagePath(LPath) then
  begin
    Clipboard.AsText := LPath;
    SetStatus('Full path copied');
  end
  else
    SetStatus('The image path of this process is not accessible');
end;

procedure TfrmNativeLens.ShowTabItemClick(Sender: TObject);
begin
  if not (Sender is TMenuItem) then
    Exit;
  case TMenuItem(Sender).Tag of
    1: MainTabs.ActivePage := ModulesTab;
    2: MainTabs.ActivePage := ThreadsTab;
    3: MainTabs.ActivePage := MemoryTab;
    4: MainTabs.ActivePage := HandlesTab;
  end;
  MainTabsChange(nil);
end;

procedure TfrmNativeLens.CopyRegionAddressItemClick(Sender: TObject);
var
  LRow: TMemoryRow;
begin
  if SelectedRegion(LRow) then
  begin
    Clipboard.AsText := '0x' + IntToHex(LRow.BaseAddress, 16);
    SetStatus('Base address copied');
  end;
end;

procedure TfrmNativeLens.CopyModuleNameItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if SelectedModuleIndex(LRow) then
  begin
    Clipboard.AsText := ExtractFileName(FModules[LRow].ImageName);
    SetStatus('Module name copied');
  end;
end;

procedure TfrmNativeLens.CopyModulePathItemClick(Sender: TObject);
var
  LRow: Integer;
begin
  if SelectedModuleIndex(LRow) then
  begin
    Clipboard.AsText := FModules[LRow].ImageName;
    SetStatus('Module path copied');
  end;
end;

initialization
  RegisterClasses([TThemedTreeView, TThemedProgressBar, TThemedSplitter, TThemedMenuBar, TThemedPanel, TThemedLabel, TThemedVirtualList,
    TThemedPopupMenu, TThemedComboBox, TThemedTextBox, TThemedCheckBox, TThemedButton, TThemedHexEditor, TThemedLogViewer, TThemedIdeNotificationBar, TThemedIDEScrollBar]);

end.
