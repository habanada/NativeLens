// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.PeWindow;

// PE explorer in its own window: structure tree, field table, hex view of the
// file and disassembly of the entry point.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, Winapi.Messages, Winapi.ShellAPI, System.SysUtils, System.Classes, System.Types, System.Math,
  System.Generics.Collections, System.UITypes, System.StrUtils, System.IniFiles,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.ExtCtrls, Vcl.Dialogs, Vcl.ComCtrls, Vcl.Clipbrd, Vcl.Menus,
  NimbusForms.Theming.Form,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.TextBox, NimbusForms.Controls.Button,
  NimbusForms.Controls.TreeView, NimbusForms.Controls.Splitter, NimbusForms.Menus.PopupMenu,
  NimbusForms.HexEditor.Control, NimbusForms.HexEditor.DataSource,
  NimbusForms.HexEditor.FileDataSource, NimbusForms.Theming.Manager,
  NimbusForms.HexEditor.Bookmarks, NimbusForms.HexEditor.Document, NimbusForms.Theming.Types, NimbusForms.Rendering.Canvas, NimbusForms.Rendering.Types,
  NativeLens.Layout, NativeLens.PeCompare, NativeLens.PeExtras, NativeLens.HexSource, NativeLens.Evidence,
  NativeLens.Heuristics,
  NativeLens.PeTree, NativeLens.PeSecurity, NativeLens.PeSignatures, NativeLens.Disasm, NativeLens.DisasmNotes,
  NativeLens.GUI.DisasmView, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow, NativeLens.PeKind, NativeLens.PeKindDeep, Vcl.ActnList, NativeLens.Log, NativeLens.GUI.ImportAdd, NativeLens.PeImports, NativeLens.GUI.PeImage, NativeLens.PeSections, NativeLens.PeRepair, NativeLens.PeRepairExtra, NativeLens.Restore.ResourceTree, NativeLens.Restore.ResourceDelete, NativeLens.PeLayout, NativeLens.ShellIntegration, NativeLens.MiniAsm, NativeLens.GUI.PeCharts, NativeLens.GUI.PeInsights, NativeLens.GUI.TextWindow, NativeLens.Tags, NativeLens.PeImportEdit, NativeLens.PeImportRedirect, NativeLens.PeCarve, NativeLens.PeJson, NativeLens.PeReport, NativeLens.DataView, System.Hash, System.IOUtils,
  NimbusForms.Controls.NotificationBar, NimbusForms.Controls.NotificationBar.Types,
  NimbusForms.Controls.ComboBox, NimbusForms.Controls.CheckBox, System.JSON,
  NimbusForms.HexEditor.Patch, NativeLens.Changes,
  NimbusForms.Controls.IDEScrollBar, NimbusForms.Rendering.IDEScrollBar, NativeLens.GUI.CompareView,
  NativeLens.PatchCheck, NativeLens.PeSaveCheck, NativeLens.PeProvenance, NativeLens.GUI.NetWindow, NativeLens.GUI.DelphiWindow, NativeLens.GUI.AutoItWindow, NativeLens.GUI.YaraWindow, NativeLens.GUI.RestoreWindow, NativeLens.GUI.PseudoWindow, NativeLens.GUI.ExportAll,
  NativeLens.Die, NativeLens.Jobs, NativeLens.DisasmExport, System.SyncObjs, System.RegularExpressions, System.Generics.Defaults,
  NimbusForms.Controls.ProgressBar, NimbusForms.Controls.MenuBar, NimbusForms.Controls.ToolBar, NimbusForms.Controls.Types, Vcl.StdCtrls, NativeLens.GUI.Commands, NativeLens.GUI.About, NativeLens.GUI.Shortcuts,
  NativeLens.GUI.HexWindow;

const
  // posted by the worker that identified a file
  WM_IDENTDONE = WM_APP + 41;

const
  // messages of a background job (progress, finished)
  WM_JOBPROGRESS = WM_APP + 42;
  WM_JOBDONE = WM_APP + 43;

type
  // A background job of the window (export of the code): the worker reports through this object, the window reads
  // the result after WM_JOBDONE. Reference counted, so it outlives the window when the worker is still running.
  TPeJob = class(TInterfacedObject, IJobControl)
  private
    FWindow: HWND;
    FPercent: Integer;
    FCancel: Integer;
  public
    Kind: string;
    Target: string;
    ResultOk, ResultCancelled, ResultLimited: Boolean;
    ResultCount: Integer;
    ResultMessage: string;
    constructor Create(const AWindow: HWND; const AKind, ATarget: string);
    procedure Report(const APercent: Integer);
    function Cancelled: Boolean;
    procedure RequestCancel;
    property Percent: Integer read FPercent;
  end;

  TCommentRow = record
    Offset: Int64;
    Text: string;
  end;

type
  // One open file of the window: everything the window keeps for it while another tab is shown.
  TPeSession = class
  public
    Id: Integer;
    Path, BaseCaption: string;
    Model, Disk: TPeModel;
    Document: THexDocument;
    DocumentRef: IHexDataSource;
    Diffs: TPeCompareResult;
    Strings: TArray<TFoundString>;
    Comments: TDictionary<Int64, string>;
    AddrMode: Integer;
    // the place the Disassembly tab shows (-1: none)
    DisasmRva: Int64;
    // the file on disk when the session was loaded or last asked about (reload on change)
    DiskStamp: TDateTime;
    DiskSize: Int64;
    destructor Destroy; override;
  end;

  TfrmPe = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    PePathBox: TThemedTextBox;
    OpenButton: TThemedButton;
    EntryButton: TThemedButton;
    DisasmButton: TThemedButton;
    UndoButton: TThemedButton;
    RedoButton: TThemedButton;
    SaveAsButton: TThemedButton;
    ChecksumButton: TThemedButton;
    CompareFileButton: TThemedButton;
    ReparseButton: TThemedButton;
    FileTabs: TThemedTabControl;
    NoteBar: TThemedIdeNotificationBar;
    TreeMenu: TThemedPopupMenu;
    GotoBox: TThemedTextBox;
    AddrButton: TThemedButton;
    ImportsButton: TThemedButton;
    FieldMenu: TThemedPopupMenu;
    HexMenu: TThemedPopupMenu;
    PeSaveDialog: TLensSaveDialog;
    SummaryLabel: TThemedLabel;
    // opens the whole kind and summary text in a window (the line is cut at the width of the window)
    KindButton: TThemedButton;
    TreePanel: TThemedPanel;
    TreeFilterBox: TThemedTextBox;
    StructureTree: TThemedTreeView;
    TreeSplitter: TThemedSplitter;
    RightPanel: TThemedPanel;
    FieldList: TThemedVirtualList;
    FieldSplitter: TThemedSplitter;
    BottomTabs: TThemedTabControl;
    HexSheet: TTabSheet;
    HexEditor: TThemedHexEditor;
    HexMap: TThemedIDEScrollBar;
    DisasmSheet: TTabSheet;
    DisasmList: TThemedVirtualList;
    DiffSheet: TTabSheet;
    DiffList: TThemedVirtualList;
    DiffBar: TThemedPanel;
    DiffPrevButton: TThemedButton;
    DiffNextButton: TThemedButton;
    DiffCopyButton: TThemedButton;
    DiffSaveButton: TThemedButton;
    DiffFilterCombo: TThemedComboBox;
    DiffNoiseCheck: TThemedCheckBox;
    DiffInfoLabel: TThemedLabel;
    DiffSideButton: TThemedButton;
    IdentSheet: TTabSheet;
    IdentInfoLabel: TThemedLabel;
    IdentList: TThemedVirtualList;
    DisasmBar: TThemedPanel;
    ArchLabel: TThemedLabel;
    ArchCombo: TThemedComboBox;
    InsightSheet: TTabSheet;
    InsightBar: TThemedPanel;
    InsightCombo: TThemedComboBox;
    InsightInfoLabel: TThemedLabel;
    InsightList: TThemedVirtualList;
    HexBar: TThemedPanel;
    HexFindButton: TThemedButton;
    HexReplaceButton: TThemedButton;
    HexFindNextButton: TThemedButton;
    HexFindPrevButton: TThemedButton;
    HexFillButton: TThemedButton;
    HexNopButton: TThemedButton;
    ExportPanel: TThemedPanel;
    ExportProgress: TThemedProgressBar;
    ExportLabel: TThemedLabel;
    ExportCancelButton: TThemedButton;
    StringBar: TThemedPanel;
    StringCaseCheck: TThemedCheckBox;
    StringRegexCheck: TThemedCheckBox;
    StringTypeCombo: TThemedComboBox;
    StringInfoLabel: TThemedLabel;
    CommentsSheet: TTabSheet;
    CommentBar: TThemedPanel;
    CommentRemoveButton: TThemedButton;
    CommentCopyButton: TThemedButton;
    CommentSaveButton: TThemedButton;
    CommentLoadButton: TThemedButton;
    CommentInfoLabel: TThemedLabel;
    CommentList: TThemedVirtualList;
    HexHintLabel: TThemedLabel;
    ChangesSheet: TTabSheet;
    ChangeBar: TThemedPanel;
    ChangeRevertButton: TThemedButton;
    ChangeCopyButton: TThemedButton;
    ChangeSaveListButton: TThemedButton;
    ChangeSavePatchButton: TThemedButton;
    ChangeLoadPatchButton: TThemedButton;
    ChangeInfoLabel: TThemedLabel;
    ChangeList: TThemedVirtualList;
    StringsSheet: TTabSheet;
    StringList: TThemedVirtualList;
    SectionsSheet: TTabSheet;
    SectionList: TThemedVirtualList;
    EntropySheet: TTabSheet;
    EntropyImage: TImage;
    PreviewSheet: TTabSheet;
    PreviewBox: TThemedTextBox;
    PreviewImagePanel: TThemedPanel;
    PreviewImage: TImage;
    PeOpenDialog: TLensOpenDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
    procedure FormDestroy(Sender: TObject);
    procedure FollowItemClick(Sender: TObject);
    procedure EditValueItemClick(Sender: TObject);
    procedure CommentItemClick(Sender: TObject);
    procedure CopyValueItemClick(Sender: TObject);
    procedure CopyRowItemClick(Sender: TObject);
    procedure SaveNodeItemClick(Sender: TObject);
    procedure CopyNodeItemClick(Sender: TObject);
    procedure ClearRichItemClick(Sender: TObject);
    procedure RemoveOverlayItemClick(Sender: TObject);
    procedure AutoStepClick(Sender: TObject);
    procedure AutoPartsClick(Sender: TObject);
    procedure TreeMenuPopup(Sender: TObject);
    procedure BuildTreeMenu;
    procedure DisasmFieldItemClick(Sender: TObject);
  protected
    procedure CreateWnd; override;
    procedure WMDropFiles(var Message: TWMDropFiles); message WM_DROPFILES;
    procedure WMIdentDone(var Message: TMessage); message WM_IDENTDONE;
    procedure WMJobProgress(var Message: TMessage); message WM_JOBPROGRESS;
    procedure WMJobDone(var Message: TMessage); message WM_JOBDONE;
  private
    FDocument: THexDocument;
    FDocumentRef: IHexDataSource;
    FBaseCaption: string;
    FModel: TPeModel;
    FDisk: TPeModel;
    FDiffs: TPeCompareResult;
    FStrings: TArray<TFoundString>;
    FStringView: TList<Integer>;
    FStringFilter: string;
    FNode: TPeNode;
    FRows: TList<Integer>;
    FFilter: string;
    FBinder: TDisasmListBinder;
    FSignatures: TPackerSignatures;
    FSignaturesLoaded: Boolean;
    FComments: TDictionary<Int64, string>;
    FEmptyComments: TDictionary<Int64, string>;
    FDiffView: TList<Integer>;
    FChanges: TArray<TChange>;
    FChangeWhere: TArray<string>;
    FChangesMore: Boolean;
    FMapBusy: Boolean;
    FSectionBars: TPeSectionBars;
    FWatch: TTimer;
    FCharts: TPeChartTabs;
    FWatchBusy: Boolean;
    FJob: TPeJob;
    FJobRef: IJobControl;
    FCommentRows: TArray<TCommentRow>;
    FIdent: TArray<TDieItem>;
    FInsights: TInsightsView;
    FDisasmRva: Int64;
    FIdentBuilt: string;
    FAlive: IAliveFlag;
    FAutoParts: Boolean;                      // the Auto steps also read the parts that the extracting steps write (slow)
    FPartsItem: TMenuItem;
    FAutoFlows: TArray<string>;   // the flow text of the "Auto steps" items of the tree menu (Tag - 1 is the index)
    FAddrMode: Integer;
    FCommands: TLensCommands;
    // the kind and the summary as text for the window that the Details button opens
    FKindDetails: string;
    FPendingRuns: TArray<string>;
    FPendingGoto: string;
    FPendingQuit: Boolean;
    FQuitting: Boolean;
    FPendingTimer: TTimer;
    FPendingFrom: UInt64;
    FPendingDelay: Integer;
    FMenuBar: TThemedMenuBar;
    FToolBar: TThemedToolBar;
    FSessions: TObjectList<TPeSession>;
    FActive: Integer;
    FNextSessionId: Integer;
    FSwitching: Boolean;
    procedure StashSession;
    procedure ApplySession(const ASession: TPeSession; const ANew: Boolean);
    procedure ShowSessionCode(const ASession: TPeSession; const ANew: Boolean);
    procedure SelectSession(const AIndex: Integer);
    function SessionOfPage(const APage: TTabSheet): Integer;
    procedure TabSelecting(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; var ACancel: Boolean);
    procedure BottomTabSelecting(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; var ACancel: Boolean);
    procedure InsightsRefresh;
    procedure InsightGoto(const AOffset, ARva: Int64);
    procedure ShowKind;
    procedure KindDetailsClick(Sender: TObject);
    procedure FindReferencesClick(Sender: TObject);
    procedure TabClosing(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; AReason: TThemedTabCloseReason;
      var ACancel: Boolean);
    procedure TabClosed(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; AReason: TThemedTabCloseReason);
    procedure AddrClick(Sender: TObject);
    procedure Say(const AText: string);
    procedure NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
    procedure SaveBytes(const AOffset, ASize: Int64; const ADefaultName: string);
    procedure SetEntryHereClick(Sender: TObject);
    procedure SectionFlagsClick(Sender: TObject);
    procedure SaveSectionClick(Sender: TObject);
    procedure RebaseClick(Sender: TObject);
    procedure RealignClick(Sender: TObject);
    procedure ImportsClick(Sender: TObject);
    // the instruction set the Disassembly tab and the export use: the choice in the combo box, or the file's own
    function DisasmArch: TDisasmArch;
    // The tab shows data (structured) and not instructions: chosen by hand, or automatic for a section without code flags.
    function UseDataView(const ARva: Cardinal): Boolean;
    procedure ArchChanged(Sender: TObject);
    procedure ImportsDialog(const AInitialText, ACaption: string);
    procedure AddLibraryClick(Sender: TObject);
    procedure AddFunctionClick(Sender: TObject);
    function SelectedImportDll: string;
    function SelectedImportIndex(out ADescriptor: Integer): Boolean;
    procedure RenameLibraryClick(Sender: TObject);
    procedure RenameFunctionClick(Sender: TObject);
    procedure RedirectFunctionClick(Sender: TObject);
    function ApplyImportEdit(const AEdit: TImportEdit; const AOldDll: string; const AFunctions: TArray<string>): Boolean;
    function ApplyImage(const AOld, ANew: TBytes): Boolean;
    procedure AddSectionClick(Sender: TObject);
    procedure DeleteSectionClick(Sender: TObject);
    procedure GotoEnter(Sender: TObject);
    function CommentFile: string;
    procedure LoadComments;
    procedure SaveComments;
    procedure OpenClick(Sender: TObject);
    procedure BrowseClick(Sender: TObject);
    procedure EntryClick(Sender: TObject);
    procedure TreeChange(Sender: TObject; Node: TTreeNode);
    procedure TreeFilterChanged(Sender: TObject);
    procedure FieldGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure FieldGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure FieldSelectionChanged(Sender: TObject);
    procedure FieldFilterRequested(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
    procedure RebuildRows;
    procedure PopulateTree(const ANode: TPeNode; const AParent: TTreeNode);
    procedure ShowRange(const AOffset, ASize: Int64);
    procedure ShowSummary;
    procedure AddStructurePackers(const AModel: TPeModel);
    function IdentPath: string;
    procedure IdentShow(const AResult: TDieResult);
    procedure IdentRefresh;
    procedure IdentGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure IdentGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure DisassembleAtRva(const ARva: Cardinal);
    function OffsetToRva(const AOffset: Int64; out ARva: Cardinal): Boolean;
    procedure DisasmClick(Sender: TObject);
    procedure FieldActivate(Sender: TObject; AIndex: Integer);
    procedure Follow(const ATarget: UInt64);
    function ListFollowHandlers: TFollowHandlers;
    procedure ReleaseModel;
    function SelectedField(out AField: TPeField): Boolean;
    function WriteBytesAt(const AOffset: Int64; const ABytes: TBytes): Boolean;
    function ApplyImageEdits(const AOld, ANew: TBytes): Boolean;
    procedure ModifiedChanged(Sender: TObject);
    procedure UndoClick(Sender: TObject);
    procedure RedoClick(Sender: TObject);
    procedure SaveAsClick(Sender: TObject);
    procedure ChecksumClick(Sender: TObject);
    procedure CompareFileClick(Sender: TObject);
    procedure ReparseClick(Sender: TObject);
    procedure WatchTick(Sender: TObject);
    procedure ReloadFromDisk;
    procedure RememberDiskState(const ASession: TPeSession);
    procedure RebuildTree;
    procedure RebuildStrings;
    procedure FillDiffs;
    procedure AddBookmark(const AOffset: Int64; const AName: string; const ASeverity: TPeSeverity);
    procedure DiffGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure DiffGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure DiffSelectionChanged(Sender: TObject);
    procedure StringGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure StringGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure StringSelectionChanged(Sender: TObject);
    procedure StringFilterRequested(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
    procedure ShowPreview;
    procedure FillSections;
    procedure MapRefresh;
    procedure MapFollow(Sender: TObject);
    procedure ByteTooltip(Sender: TObject; const AOffset: Int64; const AValue: Byte; var AText: string; var ACancel: Boolean);
    procedure MapMoved(Sender: TObject);
    procedure MapMarkerClick(Sender: TObject; AMarker: TThemedIDEScrollBarMarker; AFirst, ALast: Integer);
    function DiffIsNoise(const ADiff: TPeDiff): Boolean;
    procedure DiffRefilter;
    procedure DiffFilterChanged(Sender: TObject);
    procedure DiffStep(const ADirection: Integer);
    procedure DiffPrevClick(Sender: TObject);
    procedure DiffNextClick(Sender: TObject);
    function DiffListText(const AJson: Boolean): string;
    procedure DiffCopyClick(Sender: TObject);
    procedure DiffSaveClick(Sender: TObject);
    function WhereText(const AOffset: Int64): string;
    procedure ChangesRefresh;
    procedure UndoStateChanged(Sender: TObject);
    procedure ChangeGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure ChangeGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure ChangeSelectionChanged(Sender: TObject);
    procedure ChangeRevertClick(Sender: TObject);
    function ChangesText(const AJson: Boolean): string;
    procedure ChangeCopyClick(Sender: TObject);
    procedure ChangeSaveListClick(Sender: TObject);
    procedure ChangeSavePatchClick(Sender: TObject);
    procedure ChangeLoadPatchClick(Sender: TObject);
    function ChooseFolder(const ATitle: string): string;
    procedure SaveAllSectionsClick(Sender: TObject);
    procedure SaveEmbeddedClick(Sender: TObject);
    procedure ReportClick(Sender: TObject);
    procedure ExportDisasmClick(Sender: TObject);
    procedure ExportStringsClick(Sender: TObject);
    procedure SaveCertificateClick(Sender: TObject);
    procedure SaveResourceClick(Sender: TObject);
    procedure DeleteResourceClick(Sender: TObject);
    procedure SearchSignaturesClick(Sender: TObject);
    procedure ShellIntegrationClick(Sender: TObject);
    procedure TagCodeClick(Sender: TObject);
    procedure SetBusy(const ABusy: Boolean; const AText: string);
    function IsBusy: Boolean;
    procedure ExportCancelClick(Sender: TObject);
    procedure FillSelection(const AValue: Byte; const AText: string);
    procedure HexFillClick(Sender: TObject);
    // hex view menu: follow the selected bytes (a little-endian value) as file offset, RVA or virtual address
    procedure HexFollow(const AMode: Integer);
    procedure HexFollowOffsetClick(Sender: TObject);
    procedure HexFollowRvaClick(Sender: TObject);
    procedure HexFollowVaClick(Sender: TObject);
    procedure HexPasteClick(Sender: TObject);
    procedure HexCopyHexClick(Sender: TObject);
    procedure HexProvenanceClick(Sender: TObject);
    procedure NetAnalysisClick(Sender: TObject);
    procedure DelphiAnalysisClick(Sender: TObject);
    procedure RestoreClick(Sender: TObject);
    procedure AutoItScriptClick(Sender: TObject);
    procedure AutoItCopyClick(Sender: TObject);
    procedure AutoItChatClick(Sender: TObject);
    procedure YaraClick(Sender: TObject);
    procedure PseudoClick(Sender: TObject);
    procedure ExportAnalysisClick(Sender: TObject);
    procedure AnalysisExplorerClick(Sender: TObject);
    procedure AnalysisOpenClick(Sender: TObject);
    procedure UnpackClick(Sender: TObject);
    procedure HashCopyClick(Sender: TObject);
    procedure VirusTotalClick(Sender: TObject);
    procedure HexNopClick(Sender: TObject);
    procedure ApplyResize(const AOld, ANew: TBytes; const AMessage, AFailed: string);
    procedure ResizeFileClick(Sender: TObject);
    procedure FitFileClick(Sender: TObject);
    procedure VirtualRawClick(Sender: TObject);
    procedure UnbindImportsClick(Sender: TObject);
    procedure RepairHeadersClick(Sender: TObject);
    procedure ExtendLastSectionClick(Sender: TObject);
    function OffsetToRvaText(const AOffset: Int64): string;
    procedure CommentsRefresh;
    procedure CommentGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure CommentGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure CommentSelectionChanged(Sender: TObject);
    procedure CommentRemoveClick(Sender: TObject);
    function CommentsText: string;
    procedure CommentCopyClick(Sender: TObject);
    procedure CommentSaveClick(Sender: TObject);
    procedure CommentLoadClick(Sender: TObject);
    function FileSha256: string;
    procedure StringOptionChanged(Sender: TObject);
    procedure ApplyStringFilter;
    procedure DiffSideClick(Sender: TObject);
    procedure HexFindClick(Sender: TObject);
    procedure HexReplaceClick(Sender: TObject);
    procedure HexFindNextClick(Sender: TObject);
    procedure HexFindPrevClick(Sender: TObject);
    procedure PeKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    // the commands: one table (NativeLens.GUI.Commands) gives the menus, the tool bar and the shortcuts
    procedure SetupCommands;
    procedure PeShortCut(var Msg: TWMKey; var Handled: Boolean);
    function HasFile: Boolean;
    procedure CmdFindNext(Sender: TObject);
    procedure CmdFindPrev(Sender: TObject);
    procedure CmdFocusGoto(Sender: TObject);
    procedure HexWindowFileClick(Sender: TObject);
    procedure HexWindowSectionClick(Sender: TObject);
    procedure HexWindowOverlayClick(Sender: TObject);
    procedure HexWindowSelectionClick(Sender: TObject);
    function OpenHexWindow(out AWindow: TfrmHex): Boolean;
    procedure CmdFocusPath(Sender: TObject);
    procedure CmdShortcuts(Sender: TObject);
    function DescribeState: string;
    procedure DescribeJson(AState: TJSONObject);
    procedure CmdAbout(Sender: TObject);
    procedure IconizeButtons;
    procedure CmdCloseWindow(Sender: TObject);
    procedure PendingTick(Sender: TObject);
    procedure DrawEntropy;
    procedure DrawSectionMap;
    procedure PatchCodeClick(Sender: TObject);
    procedure SectionGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure SectionGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure SectionRenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas; const ABounds: TRect;
      ARowIndex: Integer; AColumn: TThemedVirtualListColumn; const AItem: TThemedVirtualListItemData;
      const AState: TThemedVirtualListCellRenderState; var AHandled: Boolean);
    procedure SectionSelectionChanged(Sender: TObject);
  public
    // /run and /goto of the command line: wait until the file is loaded, then go to the place and run the commands (command identifiers of this window)
    procedure ScheduleCommands(const ARuns: TArray<string>; const AGoto: string; ADelayMs: Integer; AQuit: Boolean);
    // the table of all commands as a Markdown file
    procedure SaveCommandTable(const AFileName: string);
    function LoadFile(const AFileName: string): Boolean;
    // Shows the PE image that lives at ABase in a process. When the file on disk is
    // known it is compared with the image and the differences are bookmarked.
    function LoadMemoryImage(const APid: Cardinal; const ABase: UInt64; const ADiskPath,
      ATitle, AIdentityKey: string): Boolean;
  end;

// Opens a PE window for a file and shows it (the window frees itself on close).
function ShowPeWindow(const AFileName: string): TfrmPe;
// The same, and goes to a place: an RVA (shown as code) or else a file offset (shown as hex); -1 for none
function ShowPeWindowAt(const AFileName: string; const AOffset, ARva: Int64): TfrmPe;
// An event for the other analysis windows (Delphi, .NET): a place in the file of the path opens in a PE window
function PeGotoEventFor(const AFileName: string): TDelphiGotoEvent;
// Asks for a file first.
function BrowsePeWindow: TfrmPe;
// The PE window as the main form of the stand-alone program (closing it ends the program); AFileName may be empty.
function CreatePeMainWindow(const AFileName: string): TfrmPe;
function ShowPeMemoryWindow(const APid: Cardinal; const ABase: UInt64; const ADiskPath,
  ATitle, AIdentityKey: string): TfrmPe;

implementation

uses
  NativeLens.GUI.Dialogs,
  NativeLens.GUI.AnalysisWindow, NativeLens.Delphi.EmuUnpack, NativeLens.Flow,
  NativeLens.GUI.StateJson;

{$R *.dfm}

type
  TPeGotoTarget = class(TComponent)
  private
    FPath: string;
  public
    procedure GotoPlace(const AOffset, ARva: Int64);
  end;

procedure TPeGotoTarget.GotoPlace(const AOffset, ARva: Int64);
begin
  ShowPeWindowAt(FPath, AOffset, ARva);
end;

function PeGotoEventFor(const AFileName: string): TDelphiGotoEvent;
var
  LTarget: TPeGotoTarget;
begin
  LTarget := TPeGotoTarget.Create(Application);
  LTarget.FPath := AFileName;
  Result := LTarget.GotoPlace;
end;

function ShowPeWindowAt(const AFileName: string; const AOffset, ARva: Int64): TfrmPe;
begin
  Result := ShowPeWindow(AFileName);
  if Result <> nil then
    Result.InsightGoto(AOffset, ARva);
end;

type
  // gives access to the protected options of the hex editor
  TCrackHex = class(TThemedHexEditor);

{ TPeJob }

constructor TPeJob.Create(const AWindow: HWND; const AKind, ATarget: string);
begin
  inherited Create;
  FWindow := AWindow;
  Kind := AKind;
  Target := ATarget;
end;

procedure TPeJob.Report(const APercent: Integer);
begin
  TInterlocked.Exchange(FPercent, APercent);
  PostMessage(FWindow, WM_JOBPROGRESS, APercent, 0);
end;

function TPeJob.Cancelled: Boolean;
begin
  // CompareExchange with equal values reads the current value atomically (TInterlocked.Read takes Int64 only)
  Result := TInterlocked.CompareExchange(FCancel, 0, 0) <> 0;
end;

procedure TPeJob.RequestCancel;
begin
  TInterlocked.Exchange(FCancel, 1);
end;

function SafeFileName(const AText: string): string; forward;

var
  GFilePeWindow: TfrmPe;

function ShowPeWindow(const AFileName: string): TfrmPe;
begin
  Log('open PE window: ' + AFileName);
  // files open as tabs of one window
  if GFilePeWindow <> nil then
  begin
    if GFilePeWindow.LoadFile(AFileName) then
    begin
      GFilePeWindow.Show;
      GFilePeWindow.BringToFront;
      Exit(GFilePeWindow);
    end;
    Exit(nil);
  end;
  Result := TfrmPe.Create(Application);
  GFilePeWindow := Result;
  if Result.LoadFile(AFileName) then
    Result.Show
  else
  begin
    Result.Free;
    Result := nil;
  end;
end;

function CreatePeMainWindow(const AFileName: string): TfrmPe;
begin
  Application.CreateForm(TfrmPe, Result);
  GFilePeWindow := Result;
  if AFileName <> '' then
    Result.LoadFile(AFileName);
end;

function ShowPeMemoryWindow(const APid: Cardinal; const ABase: UInt64; const ADiskPath,
  ATitle, AIdentityKey: string): TfrmPe;
begin
  Result := TfrmPe.Create(Application);
  if Result.LoadMemoryImage(APid, ABase, ADiskPath, ATitle, AIdentityKey) then
    Result.Show
  else
  begin
    Result.Free;
    Result := nil;
  end;
end;

function BrowsePeWindow: TfrmPe;
var
  LDialog: TLensOpenDialog;
begin
  Result := nil;
  LDialog := TLensOpenDialog.Create(nil);
  try
    LDialog.Filter := 'PE files (*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi)|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files (*.*)|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      Result := ShowPeWindow(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

procedure SectionMenuItem(const AMenu: TThemedPopupMenu; const ACaption: string; const AClick: TNotifyEvent);
var
  LItem: TMenuItem;
begin
  LItem := TMenuItem.Create(AMenu);
  LItem.Caption := ACaption;
  LItem.OnClick := AClick;
  AMenu.Items.Insert(0, LItem);
end;

function SameClick(const A, B: TNotifyEvent): Boolean;
begin
  Result := (TMethod(A).Code = TMethod(B).Code) and (TMethod(A).Data = TMethod(B).Data);
end;

// The right-click menu of the tree in groups with a heading each (the headings are items that cannot be chosen). The items that the form and SectionMenuItem made are
// sorted into the groups; an item that no group names stays under "More", so a new item is never lost. The Auto steps are made from the list of NativeLens.Flow
// (AutoStepInfo), so a step that is added to NativeLens.Auto is in this menu too.
procedure TfrmPe.BuildTreeMenu;
var
  LOld: TArray<TMenuItem>;
  I, K: Integer;
  LGroup: string;
  LInfo: TAutoStepInfo;
  LGroupMenu, LChange, LImports: TMenuItem;

  procedure Header(const ACaption: string);
  var
    LItem: TMenuItem;
  begin
    if TreeMenu.Items.Count > 0 then
    begin
      LItem := TMenuItem.Create(TreeMenu);
      LItem.Caption := '-';
      TreeMenu.Items.Add(LItem);
    end;
    LItem := TMenuItem.Create(TreeMenu);
    LItem.Caption := ACaption;
    LItem.Enabled := False;
    TreeMenu.Items.Add(LItem);
  end;

  procedure Take(const AClick: TNotifyEvent; const AParent: TMenuItem = nil);
  var
    J: Integer;
  begin
    for J := 0 to High(LOld) do
      if (LOld[J] <> nil) and SameClick(LOld[J].OnClick, AClick) then
      begin
        if AParent <> nil then
          AParent.Add(LOld[J])
        else
          TreeMenu.Items.Add(LOld[J]);
        LOld[J] := nil;
        Exit;
      end;
  end;

  procedure AddAuto(const AParent: TMenuItem; const ACaption, AHint, AFlow: string);
  var
    LItem: TMenuItem;
  begin
    SetLength(FAutoFlows, Length(FAutoFlows) + 1);
    FAutoFlows[High(FAutoFlows)] := AFlow;
    LItem := TMenuItem.Create(TreeMenu);
    LItem.Caption := StringReplace(ACaption, '&', '&&', [rfReplaceAll]);
    LItem.Hint := AHint;
    LItem.Tag := Length(FAutoFlows);
    LItem.OnClick := AutoStepClick;
    AParent.Add(LItem);
  end;

  // an item with a sub menu: the steps are added to it
  function AddGroup(const AName: string): TMenuItem;
  begin
    Result := TMenuItem.Create(TreeMenu);
    Result.Caption := AName;
    TreeMenu.Items.Add(Result);
  end;

begin
  SetLength(LOld, TreeMenu.Items.Count);
  for I := 0 to High(LOld) do
    LOld[I] := TreeMenu.Items[I];
  for I := High(LOld) downto 0 do
    TreeMenu.Items.Remove(LOld[I]);
  Header('This node');
  Take(SaveNodeItemClick);
  Take(CopyNodeItemClick);
  Take(SaveResourceClick);
  Take(SaveCertificateClick);
  Take(SaveEmbeddedClick);
  Header('Auto steps (the results open in the analysis explorer)');
  FPartsItem := TMenuItem.Create(TreeMenu);
  FPartsItem.OnClick := AutoPartsClick;
  TreeMenu.Items.Add(FPartsItem);
  AutoPartsClick(nil);
  for I := 0 to AutoBundleCount - 1 do
    AddAuto(TreeMenu.Items, AutoBundleInfo(I).Title, '', AutoBundleInfo(I).FlowText);
  LGroup := '';
  LGroupMenu := nil;
  for I := 0 to AutoStepCount - 1 do
  begin
    LInfo := AutoStepInfo(I);
    if LInfo.Group <> LGroup then
    begin
      LGroup := LInfo.Group;
      LGroupMenu := AddGroup('Step: ' + LGroup);
    end;
    AddAuto(LGroupMenu, LInfo.Title, LInfo.Hint, LInfo.FlowLine);
  end;
  Header('Open as');
  Take(NetAnalysisClick);
  Take(DelphiAnalysisClick);
  Take(SearchSignaturesClick);
  LChange := AddGroup('Change the file');
  Take(RealignClick, LChange);
  Take(RebaseClick, LChange);
  Take(ResizeFileClick, LChange);
  Take(FitFileClick, LChange);
  Take(VirtualRawClick, LChange);
  Take(RemoveOverlayItemClick, LChange);
  Take(ClearRichItemClick, LChange);
  Take(RepairHeadersClick, LChange);
  Take(DeleteResourceClick, LChange);
  LImports := AddGroup('Imports');
  Take(AddLibraryClick, LImports);
  Take(AddFunctionClick, LImports);
  Take(RenameLibraryClick, LImports);
  Take(RenameFunctionClick, LImports);
  Take(RedirectFunctionClick, LImports);
  Take(UnbindImportsClick, LImports);
  Header('Export');
  Take(ReportClick);
  Take(ShellIntegrationClick);
  K := 0;
  for I := 0 to High(LOld) do
    if LOld[I] <> nil then
    begin
      if K = 0 then
        Header('More');
      Inc(K);
      TreeMenu.Items.Add(LOld[I]);
    end;
  TreeMenu.OnPopup := TreeMenuPopup;
end;

procedure TfrmPe.TreeMenuPopup(Sender: TObject);

  // the Auto steps (Tag > 0) and the groups that change the file (their items have no Tag; the group is switched as a whole)
  procedure Switch(const AParent: TMenuItem; const ACan: Boolean);
  var
    I: Integer;
  begin
    for I := 0 to AParent.Count - 1 do
    begin
      if AParent[I].Tag > 0 then
        AParent[I].Enabled := ACan;
      Switch(AParent[I], ACan);
    end;
  end;

var
  LCan: Boolean;
begin
  LCan := HasFile and (FModel.FileName <> '') and FileExists(FModel.FileName);
  Switch(TreeMenu.Items, LCan);
end;

// The switch "with all extracted parts": the Auto steps then also run on the parts that the extracting steps write (embedded files, unpacked programs, programs of installers)
procedure TfrmPe.AutoPartsClick(Sender: TObject);
begin
  if Sender <> nil then
    FAutoParts := not FAutoParts;
  if FAutoParts then
    FPartsItem.Caption := 'With all extracted parts: ON (slow)  [click to switch off]'
  else
    FPartsItem.Caption := 'With all extracted parts: off  [click to switch on]';
end;

// A step or a group of steps of NativeLens.Auto on the open file: written into the analysis folder of the program (the same as "Analyse and open the explorer"; what
// is there stays), then the explorer opens. Nothing is run; the file is only read.
procedure TfrmPe.AutoStepClick(Sender: TObject);
var
  LIndex: Integer;
  LFolder, LFlowText, LSuffix: string;
  LAlive: IAliveFlag;
begin
  LIndex := (Sender as TMenuItem).Tag - 1;
  if (LIndex < 0) or (LIndex > High(FAutoFlows)) then
    Exit;
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  LFolder := AnalysisFolderFor(FModel.FileName, FileSha256);
  LFlowText := FAutoFlows[LIndex];
  LSuffix := '';
  if FAutoParts then
  begin
    LFlowText := AutoWithParts(LFlowText);
    LSuffix := ', with all extracted parts (this takes longer)';
  end;
  Say('Running ' + StringReplace(StringReplace(StringReplace(Trim((Sender as TMenuItem).Caption), '&&', #1, [rfReplaceAll]), '&', '', [rfReplaceAll]), #1, '&', [rfReplaceAll]) + ' into ' + LFolder + LSuffix + ' (in the background)...');
  LAlive := FAlive;
  StartFlowOnFile(FModel.FileName, LFolder, LFlowText,
    procedure(const AOk: Boolean; const AText: string)
    var
      LMessage: string;
    begin
      if not LAlive.IsAlive then
        Exit;
      Say(AText);
      if not ShowAnalysisWindow(LFolder, LMessage) then
        Say(LMessage);
    end);
end;

procedure TfrmPe.FormCreate(Sender: TObject);
begin
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  PeSaveDialog := TLensSaveDialog.Create(Self);
  PeSaveDialog.DefaultExt := 'exe';
  PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
  PeSaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  PeSaveDialog.Title := 'Save the edited file as';
  PeOpenDialog := TLensOpenDialog.Create(Self);
  PeOpenDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
  PeOpenDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
  TListCopyHelper.Create(Self, [FieldList, DisasmList, DiffList, StringList, SectionList, IdentList, InsightList, CommentList, ChangeList]).SetHandlers(ListFollowHandlers);
  SummaryLabel.AlignWithMargins := True;
  SummaryLabel.Margins.Right := 96;
  KindButton := TThemedButton.Create(Self);
  KindButton.Parent := Self;
  KindButton.Anchors := [akTop, akRight];
  KindButton.SetBounds(ClientWidth - 90, SummaryLabel.Top + 1, 84, 22);
  KindButton.Caption := 'Details...';
  KindButton.Enabled := False;
  KindButton.OnClick := KindDetailsClick;
  KindButton.BringToFront;
  FRows := TList<Integer>.Create;
  FStringView := TList<Integer>.Create;
  FAlive := TAliveFlag.Create;
  IdentList.OnGetItem := IdentGetItem;
  IdentList.OnGetCellText := IdentGetCellText;
  FInsights := TInsightsView.Create(InsightList, InsightCombo, InsightInfoLabel, InsightSheet,
    function: TPeModel
    begin
      Result := FModel;
    end, InsightGoto);
  FEmptyComments := TDictionary<Int64, string>.Create;
  FCharts := TPeChartTabs.Create(BottomTabs);
  FWatch := TTimer.Create(Self);
  FWatch.Interval := 1500;
  FWatch.OnTimer := WatchTick;
  // the raw and virtual layout of the sections, below the section list
  FSectionBars := TPeSectionBars.Create(SectionsSheet);
  FDiffView := TList<Integer>.Create;
  DiffFilterCombo.Items.Add('All differences');
  DiffFilterCombo.Items.Add('Headers and structure');
  DiffFilterCombo.Items.Add('Code');
  DiffFilterCombo.Items.Add('Read-only data');
  DiffFilterCombo.Items.Add('Writable data');
  DiffFilterCombo.Items.Add('Warnings only');
  DiffFilterCombo.ItemIndex := 0;
  DiffFilterCombo.OnChange := DiffFilterChanged;
  DiffNoiseCheck.OnClick := DiffFilterChanged;
  DiffPrevButton.OnClick := DiffPrevClick;
  DiffNextButton.OnClick := DiffNextClick;
  DiffCopyButton.OnClick := DiffCopyClick;
  DiffSaveButton.OnClick := DiffSaveClick;
  HexEditor.OnUndoRedoStateChange := UndoStateChanged;
  HexEditor.ShowVerticalScrollBar := False;
  HexEditor.OnScroll := MapFollow;
  HexEditor.OnByteTooltip := ByteTooltip;
  HexMap.OnValueChanged := MapMoved;
  HexMap.OnMarkerClick := MapMarkerClick;
  ChangeList.OnGetItem := ChangeGetItem;
  ChangeList.OnGetCellText := ChangeGetCellText;
  ChangeList.OnSelectionChanged := ChangeSelectionChanged;
  ChangeRevertButton.OnClick := ChangeRevertClick;
  ChangeCopyButton.OnClick := ChangeCopyClick;
  ChangeSaveListButton.OnClick := ChangeSaveListClick;
  ChangeSavePatchButton.OnClick := ChangeSavePatchClick;
  ChangeLoadPatchButton.OnClick := ChangeLoadPatchClick;
  DiffSideButton.OnClick := DiffSideClick;
  HexFindButton.OnClick := HexFindClick;
  HexReplaceButton.OnClick := HexReplaceClick;
  HexFindNextButton.OnClick := HexFindNextClick;
  HexFindPrevButton.OnClick := HexFindPrevClick;
  HexFillButton.OnClick := HexFillClick;
  HexNopButton.OnClick := HexNopClick;
  ExportCancelButton.OnClick := ExportCancelClick;
  StringTypeCombo.Items.Add('All types');
  StringTypeCombo.Items.Add('ASCII');
  StringTypeCombo.Items.Add('UTF-16');
  StringTypeCombo.ItemIndex := 0;
  StringTypeCombo.OnChange := StringOptionChanged;
  StringCaseCheck.OnClick := StringOptionChanged;
  StringRegexCheck.OnClick := StringOptionChanged;
  CommentList.OnGetItem := CommentGetItem;
  CommentList.OnGetCellText := CommentGetCellText;
  CommentList.OnSelectionChanged := CommentSelectionChanged;
  CommentRemoveButton.OnClick := CommentRemoveClick;
  CommentCopyButton.OnClick := CommentCopyClick;
  CommentSaveButton.OnClick := CommentSaveClick;
  CommentLoadButton.OnClick := CommentLoadClick;
  KeyPreview := True;
  OnKeyDown := PeKeyDown;
  FComments := FEmptyComments;
  FSessions := TObjectList<TPeSession>.Create(True);
  FActive := -1;
  FileTabs.OnTabSelectingEx := TabSelecting;
  BottomTabs.OnTabSelectingEx := BottomTabSelecting;
  FDisasmRva := -1;
  ArchCombo.Items.Clear;
  ArchCombo.Items.Add('Automatic (from the file)');
  ArchCombo.Items.Add('x86');
  ArchCombo.Items.Add('x64');
  ArchCombo.Items.Add('ARM (Thumb-2)');
  ArchCombo.Items.Add('ARM64');
  ArchCombo.Items.Add('Data (structured)');
  ArchCombo.ItemIndex := 0;
  ArchCombo.OnChange := ArchChanged;
  NoteBar.Align := alNone;
  NoteBar.OnDismissed := NoteGone;
  NoteBar.OnExpired := NoteGone;
  FileTabs.OnTabClosing := TabClosing;
  FileTabs.OnTabClosed := TabClosed;
  GotoBox.OnEnterPressed := GotoEnter;
  AddrButton.OnClick := AddrClick;
  ImportsButton.OnClick := ImportsClick;
  OpenButton.OnClick := BrowseClick;
  EntryButton.OnClick := EntryClick;
  DisasmButton.OnClick := DisasmClick;
  UndoButton.OnClick := UndoClick;
  RedoButton.OnClick := RedoClick;
  SaveAsButton.OnClick := SaveAsClick;
  ChecksumButton.OnClick := ChecksumClick;
  CompareFileButton.OnClick := CompareFileClick;
  ReparseButton.OnClick := ReparseClick;
  HexEditor.OnModifiedChange := ModifiedChanged;
  PePathBox.OnEnterPressed := OpenClick;
  StructureTree.OnChange := TreeChange;
  TreeFilterBox.OnChange := TreeFilterChanged;
  FieldList.OnGetItem := FieldGetItem;
  FieldList.OnGetCellText := FieldGetCellText;
  FieldList.OnSelectionChanged := FieldSelectionChanged;
  FieldList.OnItemActivate := FieldActivate;
  FieldList.OnFilterRequested := FieldFilterRequested;
  FBinder := TDisasmListBinder.Create(DisasmList, Follow);
  DiffList.OnGetItem := DiffGetItem;
  DiffList.OnGetCellText := DiffGetCellText;
  DiffList.OnSelectionChanged := DiffSelectionChanged;
  StringList.OnGetItem := StringGetItem;
  StringList.OnGetCellText := StringGetCellText;
  StringList.OnSelectionChanged := StringSelectionChanged;
  StringList.OnFilterRequested := StringFilterRequested;
  SectionList.OnGetItem := SectionGetItem;
  SectionList.OnGetCellText := SectionGetCellText;
  SectionList.OnRenderCell := SectionRenderCell;
  SectionList.OnSelectionChanged := SectionSelectionChanged;
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Patch code here...', PatchCodeClick);
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Set entry point here', SetEntryHereClick);
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Tag this address (bookmark)', TagCodeClick);
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Find references to this address', FindReferencesClick);
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Show this routine as Pascal...', PseudoClick);
  SectionMenuItem(TreeMenu, 'Change the file alignment...', RealignClick);
  SectionMenuItem(TreeMenu, 'Rebase the image...', RebaseClick);
  SectionMenuItem(TreeMenu, 'Add a library to the imports...', AddLibraryClick);
  SectionMenuItem(TreeMenu, 'Add a function to the selected library...', AddFunctionClick);
  SectionMenuItem(TreeMenu, 'Rename the selected library...', RenameLibraryClick);
  SectionMenuItem(TreeMenu, 'Rename the selected function...', RenameFunctionClick);
  SectionMenuItem(TreeMenu, 'Redirect the selected function to another library...', RedirectFunctionClick);
  SectionMenuItem(TreeMenu, 'Analyse as a .NET assembly (read only)...', NetAnalysisClick);
  SectionMenuItem(TreeMenu, 'Analyse as a Delphi program (read only)...', DelphiAnalysisClick);
  // the hex view menu (items are inserted at the top, so the last one added is the first one shown)
  SectionMenuItem(HexMenu, 'Where do the bytes at an RVA come from...', HexProvenanceClick);
  SectionMenuItem(HexMenu, 'Follow the selected bytes as virtual address', HexFollowVaClick);
  SectionMenuItem(HexMenu, 'Follow the selected bytes as RVA', HexFollowRvaClick);
  SectionMenuItem(HexMenu, 'Follow the selected bytes as file offset', HexFollowOffsetClick);
  SectionMenuItem(HexMenu, 'Paste to selected (hex text or text from the clipboard)', HexPasteClick);
  SectionMenuItem(HexMenu, 'Copy the selected bytes as hex text', HexCopyHexClick);
  SectionMenuItem(TreeMenu, 'Save the embedded files to a folder...', SaveEmbeddedClick);
  SectionMenuItem(TreeMenu, 'Export a report of this file (HTML, Markdown or JSON)...', ReportClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Save all sections to a folder...', SaveAllSectionsClick);
  SectionMenuItem(DisasmList.PopupMenu as TThemedPopupMenu, 'Export all code as text...', ExportDisasmClick);
  SectionMenuItem(StringList.PopupMenu as TThemedPopupMenu, 'Save the strings to a text file...', ExportStringsClick);
  SectionMenuItem(TreeMenu, 'Save the certificate...', SaveCertificateClick);
  SectionMenuItem(TreeMenu, 'Save the selected resource data...', SaveResourceClick);
  SectionMenuItem(TreeMenu, 'Search the packer signatures...', SearchSignaturesClick);
  SectionMenuItem(TreeMenu, 'Explorer context menu: add or remove "Open with NativeLens PE"', ShellIntegrationClick);
  SectionMenuItem(TreeMenu, 'Use the virtual layout as raw layout...', VirtualRawClick);
  SectionMenuItem(TreeMenu, 'Cut or extend the file to the end of its sections', FitFileClick);
  SectionMenuItem(TreeMenu, 'Change the file size...', ResizeFileClick);
  SectionMenuItem(TreeMenu, 'Unbind the imports', UnbindImportsClick);
  SectionMenuItem(TreeMenu, 'Check and repair the headers...', RepairHeadersClick);
  SectionMenuItem(TreeMenu, 'Delete the selected resource...', DeleteResourceClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Extend the last section...', ExtendLastSectionClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Save section data...', SaveSectionClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Edit rights...', SectionFlagsClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Add section...', AddSectionClick);
  SectionMenuItem(SectionList.PopupMenu as TThemedPopupMenu, 'Delete section...', DeleteSectionClick);
  BuildTreeMenu;
  SetupCommands;
end;

function TfrmPe.HasFile: Boolean;
begin
  Result := (FModel <> nil) and not IsBusy;
end;

procedure TfrmPe.PeShortCut(var Msg: TWMKey; var Handled: Boolean);
begin
  // a text input keeps the editing keys (copy, paste, undo ...) for itself; the commands of this window come first
  if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  // F3 in a list belongs to the search of that list (the list handles the key); the command of the window would look for the next match in the hex view
  // and answer that there is none
  else if (Msg.CharCode = VK_F3) and (ActiveControl is TThemedVirtualList) then
    Handled := False
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

// A hex window for the file on disk. The window reads the file as it is saved: changes that were made here and not saved are not in it.
function TfrmPe.OpenHexWindow(out AWindow: TfrmHex): Boolean;
begin
  AWindow := nil;
  Result := False;
  if (FModel = nil) or FModel.Mapped or not FileExists(FModel.FileName) then
  begin
    Say('Open a file first (a memory image has no file to show)');
    Exit;
  end;
  if (FDocument <> nil) and FDocument.IsDirty then
    Say('The hex window shows the saved file; the changes made here are not in it (save first with Ctrl+S)');
  AWindow := ShowHexFileWindow(FModel.FileName, 0, FModel.Is64);
  Result := AWindow <> nil;
  if not Result then
    Say('The hex window could not be opened');
end;

procedure TfrmPe.HexWindowFileClick(Sender: TObject);
var
  LWindow: TfrmHex;
begin
  if OpenHexWindow(LWindow) and (HexEditor.CursorPosition > 0) then
    LWindow.JumpTo(HexEditor.CursorPosition);
end;

procedure TfrmPe.HexWindowSelectionClick(Sender: TObject);
var
  LWindow: TfrmHex;
begin
  if not HexEditor.HasSelection then
  begin
    Say('Select bytes in the hex view first');
    Exit;
  end;
  if OpenHexWindow(LWindow) then
    LWindow.ShowRange(HexEditor.SelectionStart, HexEditor.SelectionLength);
end;

procedure TfrmPe.HexWindowSectionClick(Sender: TObject);
var
  LWindow: TfrmHex;
  LRow: Integer;
begin
  LRow := SectionList.SelectedIndex;
  if (FModel = nil) or (LRow < 0) or (LRow >= Length(FModel.Sections)) then
  begin
    Say('Select a section in the list first');
    Exit;
  end;
  if OpenHexWindow(LWindow) then
    LWindow.ShowRange(FModel.Sections[LRow].RawPointer, Max(1, FModel.Sections[LRow].RawSize));
end;

procedure TfrmPe.HexWindowOverlayClick(Sender: TObject);
var
  LWindow: TfrmHex;
  LEnd: Int64;
  I: Integer;
begin
  if FModel = nil then
    Exit;
  LEnd := FModel.SizeOfHeaders;
  for I := 0 to High(FModel.Sections) do
    LEnd := Max(LEnd, Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize);
  if LEnd >= HexEditor.DataLength then
  begin
    Say('The file has no overlay (nothing behind the last section)');
    Exit;
  end;
  if OpenHexWindow(LWindow) then
    LWindow.ShowRange(LEnd, HexEditor.DataLength - LEnd);
end;

procedure TfrmPe.CmdFindNext(Sender: TObject);
begin
  if BottomTabs.ActivePage = DiffSheet then
    DiffStep(1)
  else
    HexFindNextClick(nil);
end;

procedure TfrmPe.CmdFindPrev(Sender: TObject);
begin
  if BottomTabs.ActivePage = DiffSheet then
    DiffStep(-1)
  else
    HexFindPrevClick(nil);
end;

procedure TfrmPe.CmdFocusGoto(Sender: TObject);
var
  LText: string;
begin
  // the box counts as usable when it is shown completely on the bar (the bar keeps the controls that do not fit, they are not reachable): else a dialog (B-031)
  if GotoBox.Visible and (GotoBox.Left + GotoBox.Width <= FToolBar.ClientWidth) and GotoBox.CanFocus then
    try
      GotoBox.SetFocus;
      Exit;
    except
      on EInvalidOperation do
        ; // not a window that can take the focus: the dialog
    end;
  LText := GotoBox.Text;
  if LensInputQuery('Go to', 'An offset (hex), r:RVA or v:VA (hex):', LText) then
  begin
    GotoBox.Text := LText;
    GotoEnter(nil);
  end;
end;

procedure TfrmPe.CmdFocusPath(Sender: TObject);
begin
  if PePathBox.CanFocus then
    PePathBox.SetFocus;
end;

procedure TfrmPe.CmdAbout(Sender: TObject);
begin
  ShowAboutWindow;
end;

// the buttons above the file show pictures (the text is in the tip); a button whose picture file is missing keeps its text
procedure TfrmPe.IconizeButtons;
begin
  FCommands.IconButton(OpenButton, ['pe.open'], 'Open', 'Opens a PE file');
  FCommands.IconButton(EntryButton, ['pe.entry'], 'Entry point', 'Goes to the entry point of the program');
  FCommands.IconButton(DisasmButton, ['pe.disasm'], 'Disassemble', 'Disassembles from the selected place');
  FCommands.IconButton(UndoButton, ['pe.undo'], 'Undo', 'Takes back the last change');
  FCommands.IconButton(RedoButton, ['pe.redo'], 'Redo', 'Does the change again');
  FCommands.IconButton(SaveAsButton, ['pe.save_as'], 'Save as', 'Saves the file with the changes under a new name');
  FCommands.IconButton(ChecksumButton, ['pe.checksum'], 'Fix the checksum', 'Writes the right checksum into the header');
  FCommands.IconButton(CompareFileButton, ['pe.compare'], 'Compare', 'Compares with another file');
  FCommands.IconButton(ReparseButton, ['pe.reparse'], 'Read again', 'Parses the file again');
  FCommands.IconButton(ImportsButton, ['pe.imports'], 'Add imports', 'Adds functions to the import table');
  FCommands.IconButton(HexFindButton, ['pe.find'], 'Find', 'Searches the bytes');
  FCommands.IconButton(HexReplaceButton, ['pe.replace'], 'Replace', 'Replaces bytes');
  FCommands.IconButton(HexFindNextButton, ['pe.find_next'], 'Next', 'Goes to the next match');
  FCommands.IconButton(HexFindPrevButton, ['pe.find_prev'], 'Previous', 'Goes to the previous match');
  FCommands.IconButton(HexFillButton, ['pe.fill'], 'Fill', 'Fills the selection with a byte');
  FCommands.IconButton(HexNopButton, ['pe.nop'], 'NOP', 'Fills the selection with NOP instructions');
  FCommands.IconButton(ChangeSavePatchButton, ['pe.patch_save'], 'Save patch', 'Saves the changes as a patch file');
  FCommands.IconButton(ChangeLoadPatchButton, ['pe.patch_load'], 'Load patch', 'Applies a patch file');
  FCommands.IconButton(CommentSaveButton, ['pe.comment_save'], 'Export JSON', 'Saves the comments as a JSON file');
  FCommands.IconButton(CommentLoadButton, ['pe.comment_load'], 'Import JSON', 'Reads comments from a JSON file');
end;

// What the snapshot (Ctrl+Shift+F12) says about the bytes in the hex tab
procedure TfrmPe.DescribeJson(AState: TJSONObject);
var
  LFiles: TJSONArray;
  I: Integer;
begin
  LFiles := TJSONArray.Create;
  AState.AddPair('files', LFiles);
  for I := 0 to FSessions.Count - 1 do
    LFiles.Add(FSessions[I].Path);
  AState.AddPair('activeFile', TJSONNumber.Create(FActive));
  AState.AddPair('length', TJSONNumber.Create(HexEditor.DataLength));
  AState.AddPair('modified', TJSONBool.Create(HexEditor.Modified));
  AState.AddPair('addressMode', AddrButton.Caption);
  AState.AddPair('statusLine', SummaryLabel.Caption);
end;

function TfrmPe.DescribeState: string;
begin
  Result := Format('files: %d  length: %d  cursor: %d  selection: %d + %d  modified: %s', [FSessions.Count, HexEditor.DataLength, HexEditor.CursorPosition,
    HexEditor.SelectionStart, HexEditor.SelectionLength, BoolToStr(HexEditor.Modified, True)]);
end;

procedure TfrmPe.CmdShortcuts(Sender: TObject);
begin
  ShowShortcutWindow(FCommands, 'Keyboard shortcuts - PE window');
end;

procedure TfrmPe.ScheduleCommands(const ARuns: TArray<string>; const AGoto: string; ADelayMs: Integer; AQuit: Boolean);
begin
  FPendingRuns := ARuns;
  FPendingGoto := AGoto;
  FPendingQuit := AQuit;
  FPendingDelay := ADelayMs;
  FPendingFrom := GetTickCount64;
  if FPendingTimer = nil then
  begin
    FPendingTimer := TTimer.Create(Self);
    FPendingTimer.OnTimer := PendingTick;
  end;
  FPendingTimer.Interval := 300;
  FPendingTimer.Enabled := True;
end;

procedure TfrmPe.PendingTick(Sender: TObject);
var
  LId: string;
begin
  // the commands are done: the program ends when no analysis is running any more (a window that opens while the program ends crashes in the VCL)
  if FQuitting then
  begin
    if not DelphiAnalysisBusy and not NetAnalysisBusy then
      Application.Terminate;
    Exit;
  end;
  // the file is still loading, or the commands are waiting for /delay
  if not HasFile then
  begin
    // a file that does not load must not keep the program waiting for ever
    if GetTickCount64 - FPendingFrom > 180000 then
    begin
      FPendingTimer.Enabled := False;
      if FPendingQuit then Application.Terminate;
    end;
    Exit;
  end;
  if GetTickCount64 - FPendingFrom < UInt64(FPendingDelay) then
    Exit;
  FPendingTimer.Enabled := False;
  if FPendingGoto <> '' then
  begin
    GotoBox.Text := FPendingGoto;
    GotoEnter(nil);
  end;
  for LId in FPendingRuns do
    FCommands.Run(LId);
  if FPendingQuit then
  begin
    FQuitting := True;
    FPendingTimer.Interval := 600;
    FPendingTimer.Enabled := True;
  end;
end;

procedure TfrmPe.SaveCommandTable(const AFileName: string);
begin
  FCommands.SaveTable(AFileName);
end;

procedure TfrmPe.CmdCloseWindow(Sender: TObject);
begin
  Close;
end;

procedure TfrmPe.SetupCommands;
var
  C: TLensCommands;
begin
  FCommands := TLensCommands.Create(Self);
  C := FCommands;
  // file
  C.Add('File', 'pe.open', 'Open...', 'Open PE files (several files give one tab each)', ShortCut(Ord('O'), [ssCtrl]), BrowseClick);
  C.Add('File', 'pe.reparse', 'Re-parse', 'Read the headers again from the bytes in the editor', ShortCut(VK_F5, []), ReparseClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.save_as', 'Save as...', 'Save the file with the changes made here', ShortCut(Ord('S'), [ssCtrl]), SaveAsClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.report', 'Export report...', 'Report of this file as HTML, Markdown or JSON', ShortCut(Ord('R'), [ssCtrl, ssShift]), ReportClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.export_analysis', 'Export the analysis to a folder...', 'The report, the analysis of the file kind, the hypotheses and the Pascal reading of all routines as text files in a folder (read only; the file is not copied or run)', 0, ExportAnalysisClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.analysis_explorer', 'Analyse and open the explorer', 'Runs the analysis into a folder of the program (data\analysis next to the program) and opens the analysis explorer: tree, viewer, charts, extracted programs, and the buttons to ask an AI agent (manual)', 0, AnalysisExplorerClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.analysis_open', 'Open an analysis folder...', 'The analysis explorer for a folder that NativeLens.Auto or the export wrote', 0, AnalysisOpenClick,
    function: Boolean begin Result := True; end);
  C.Add('File', 'pe.save_sections', 'Save all sections to a folder...', 'Every section as its own file', 0, SaveAllSectionsClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.save_embedded', 'Save the embedded files to a folder...', 'Files found inside the program (resources, payloads)', 0, SaveEmbeddedClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('File', 'pe.shell', 'Explorer context menu...', 'Add or remove "Open with NativeLens PE" in the Explorer', 0, ShellIntegrationClick);
  C.Add('File', 'pe.close', 'Close window', 'Close this window', ShortCut(Ord('Q'), [ssCtrl]), CmdCloseWindow);
  // edit
  C.Add('Edit', 'pe.undo', 'Undo', 'Take back the last change', ShortCut(Ord('Z'), [ssCtrl]), UndoClick,
    function: Boolean begin Result := HasFile and HexEditor.CanUndo; end);
  C.Add('Edit', 'pe.redo', 'Redo', 'Do the change again', ShortCut(Ord('Y'), [ssCtrl]), RedoClick,
    function: Boolean begin Result := HasFile and HexEditor.CanRedo; end);
  C.Add('Edit', 'pe.find', 'Find bytes...', 'Search the file for bytes or text', ShortCut(Ord('F'), [ssCtrl]), HexFindClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.find_next', 'Find next', 'Next hit (the next difference on the Differences tab)', ShortCut(VK_F3, []), CmdFindNext,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.find_prev', 'Find previous', 'Previous hit (the previous difference on the Differences tab)', ShortCut(VK_F3, [ssShift]), CmdFindPrev,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.replace', 'Replace...', 'Replace bytes', ShortCut(Ord('H'), [ssCtrl]), HexReplaceClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.fill', 'Fill the selection...', 'Fill the selected bytes with a value', ShortCut(Ord('F'), [ssCtrl, ssShift]), HexFillClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.nop', 'NOP the selection', 'Overwrite the selected bytes with NOP (0x90)', ShortCut(Ord('O'), [ssCtrl, ssShift]), HexNopClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Edit', 'pe.goto', 'Go to...', 'Jump to an offset, RVA (r:) or virtual address (v:)', ShortCut(Ord('G'), [ssCtrl]), CmdFocusGoto);
  C.Add('Edit', 'pe.focus_path', 'Path box', 'Go to the box with the path of the file', ShortCut(Ord('L'), [ssCtrl]), CmdFocusPath);
  // view
  C.Add('View', 'pe.entry', 'Entry point', 'Show the entry point in the hex view and the disassembly', ShortCut(Ord('E'), [ssCtrl]), EntryClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('View', 'pe.disasm', 'Disassemble', 'Disassemble at the selected place', ShortCut(Ord('D'), [ssCtrl]), DisasmClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('View', 'pe.pseudo', 'Show as Pascal...', 'The routine at the selected place as Pascal-like text: a reading of the machine code, not source (read only; nothing is run)', 0, PseudoClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('View', 'pe.hexwindow', 'Open in a hex window', 'The file in a hex window of its own (data inspector, structures, search bar, comparison, transformations); drag it to another monitor', ShortCut(Ord('X'), [ssCtrl, ssShift]), HexWindowFileClick,
    function: Boolean begin Result := HasFile and not FModel.Mapped; end);
  C.Add('View', 'pe.hexwindow_selection', 'Open the selection in a hex window', 'The selected bytes in a hex window of their own', 0, HexWindowSelectionClick,
    function: Boolean begin Result := HasFile and HexEditor.HasSelection; end);
  C.Add('View', 'pe.hexwindow_section', 'Open the section in a hex window', 'The bytes of the selected section, marked, in a hex window', 0, HexWindowSectionClick,
    function: Boolean begin Result := HasFile and not FModel.Mapped and (SectionList.SelectedIndex >= 0); end);
  C.Add('View', 'pe.hexwindow_overlay', 'Open the overlay in a hex window', 'The bytes behind the last section, marked, in a hex window', 0, HexWindowOverlayClick,
    function: Boolean begin Result := HasFile and not FModel.Mapped; end);
  C.Add('View', 'pe.addrmode', 'Offsets: Raw', 'Change the offset column between file offset, RVA and virtual address', ShortCut(Ord('A'), [ssCtrl, ssShift]), AddrClick);
  // tools
  C.Add('Tools', 'pe.checksum', 'Fix checksum', 'Write the correct checksum into the header', ShortCut(Ord('K'), [ssCtrl]), ChecksumClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.compare', 'Compare with a file...', 'Compare this file with another one', ShortCut(Ord('M'), [ssCtrl]), CompareFileClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.imports', 'Add imports...', 'Add libraries and functions to the import table', ShortCut(Ord('I'), [ssCtrl]), ImportsClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.restore', 'Repair dependencies (Restore)...', 'Where every imported library is found, which exports are missing; replace a library by another one, saved to a new file (the file on disk is read as data)', 0, RestoreClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.delphi', 'Analyse as a Delphi program...', 'Classes, forms, RTTI and code of a Delphi program (read only)', ShortCut(Ord('D'), [ssCtrl, ssShift]), DelphiAnalysisClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.net', 'Analyse as a .NET assembly...', 'Metadata and code of a .NET assembly (read only)', ShortCut(Ord('N'), [ssCtrl, ssShift]), NetAnalysisClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.autoit', 'Read the AutoIt script...', 'The script of a program that AutoIt compiled, as text (read only)', 0, AutoItScriptClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.autoit_copy', 'Copy the AutoIt script to the clipboard', 'The script as text on the clipboard, without a window', 0, AutoItCopyClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.autoit_chat', 'Copy the AutoIt script for an AI chat', 'The script with a short introduction, ready to paste into a chat (nothing is sent; read it once first, it can hold names and passwords)', 0, AutoItChatClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.unpack', 'Unpack to a file...', 'A packed program: its loader is carried out by the interpreter of NativeLens on a made-up machine (nothing is run on the processor) and the unpacked program is saved as a PE file with a real import directory, for reading only', 0, UnpackClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.yara', 'Scan with YARA rules...', 'Apply the YARA rules of a folder to this file (read only; the engine is libyara.dll)', 0, YaraClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.hash_copy', 'Copy SHA-256', 'Put the SHA-256 of the file on the clipboard', 0, HashCopyClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.virustotal', 'Look up SHA-256 on VirusTotal...', 'Open the VirusTotal page of this file in the browser (only the hash is sent, not the file)', 0, VirusTotalClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.packers', 'Search the packer signatures...', 'Look for packers and protectors', ShortCut(Ord('S'), [ssCtrl, ssShift]), SearchSignaturesClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.repair', 'Check and repair the headers...', 'Find broken header fields and repair them', ShortCut(Ord('H'), [ssCtrl, ssShift]), RepairHeadersClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.realign', 'Change the file alignment...', 'Another file alignment', 0, RealignClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.rebase', 'Rebase the image...', 'Another preferred load address', 0, RebaseClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.resize', 'Change the file size...', 'Cut or extend the file', 0, ResizeFileClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.fit', 'Fit the file to its sections', 'Cut or extend the file to the end of its sections', 0, FitFileClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.virtualraw', 'Use the virtual layout as raw layout...', 'Make the file layout equal to the memory layout', 0, VirtualRawClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.unbind', 'Unbind the imports', 'Remove the bound addresses from the imports', 0, UnbindImportsClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.patch_save', 'Save the changes as a patch...', 'Write the changes to a patch file', ShortCut(Ord('P'), [ssCtrl, ssShift]), ChangeSavePatchClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.patch_load', 'Load a patch...', 'Apply a patch file', ShortCut(Ord('L'), [ssCtrl, ssShift]), ChangeLoadPatchClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.patch_list', 'Save the list of changes...', 'The changes as a text list', 0, ChangeSaveListClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.comment_save', 'Save the comments...', 'Your comments on the fields as a file', 0, CommentSaveClick,
    function: Boolean begin Result := HasFile; end);
  C.Add('Tools', 'pe.comment_load', 'Load comments...', 'Read comments from a file', 0, CommentLoadClick,
    function: Boolean begin Result := HasFile; end);
  // help
  C.Add('Help', 'pe.shortcuts', 'Keyboard shortcuts', 'The shortcuts of all commands', ShortCut(VK_F1, []), CmdShortcuts);
  C.Add('Help', 'pe.about', 'About NativeLens...', 'Version, author, license and the thanks to the work of others', 0, CmdAbout);
  C.LoadIcons(DefaultIconFolder);
  IconizeButtons;
  // the menu bar and the tool bar replace the row of buttons
  FMenuBar := TThemedMenuBar.Create(Self);
  FMenuBar.Parent := Self;
  FMenuBar.Align := alTop;
  FMenuBar.AutoSize := False;
  FMenuBar.StyleMode := stCompact;
  FMenuBar.Height := 22;
  FMenuBar.ItemHeight := 20;
  FMenuBar.Images := C.Images;
  C.RegisterFlowCommands('pe');
  C.AddMenu(FMenuBar, 'File', ['pe.open', 'pe.reparse', '-', 'pe.save_as', 'pe.report', 'pe.export_analysis', 'pe.analysis_explorer', 'pe.analysis_open', 'pe.save_sections', 'pe.save_embedded', '-', 'pe.shell', '-', 'pe.flow_run', 'pe.flow_save', 'pe.flow_clear', '-', 'pe.close']);
  C.AddMenu(FMenuBar, 'Edit', ['pe.undo', 'pe.redo', '-', 'pe.find', 'pe.find_next', 'pe.find_prev', 'pe.replace', '-', 'pe.fill', 'pe.nop', '-', 'pe.goto', 'pe.focus_path']);
  C.AddMenu(FMenuBar, 'View', ['pe.entry', 'pe.disasm', 'pe.pseudo', 'pe.addrmode', '-', 'pe.hexwindow', 'pe.hexwindow_selection', 'pe.hexwindow_section', 'pe.hexwindow_overlay']);
  C.AddMenu(FMenuBar, 'Tools', ['pe.checksum', 'pe.compare', 'pe.imports', 'pe.restore', '-', 'pe.delphi', 'pe.net', 'pe.autoit', 'pe.autoit_copy', 'pe.autoit_chat', 'pe.unpack', 'pe.yara', 'pe.hash_copy', 'pe.virustotal', 'pe.packers', '-', 'pe.repair', 'pe.realign', 'pe.rebase', 'pe.resize',
    'pe.fit', 'pe.virtualraw', 'pe.unbind', '-', 'pe.patch_save', 'pe.patch_load', 'pe.patch_list', '-', 'pe.comment_save', 'pe.comment_load']);
  C.AddMenu(FMenuBar, 'Help', ['app.palette', 'app.next_pane', 'pe.shortcuts', 'app.snapshot', '-', 'pe.about']);
  FToolBar := TThemedToolBar.Create(Self);
  FToolBar.Parent := Self;
  FToolBar.Align := alTop;
  FToolBar.ShowGrip := False;
  FToolBar.ShowBorder := False;
  C.AddToolButtons(FToolBar, ['pe.open', 'pe.save_as', '-', 'pe.undo', 'pe.redo', '-', 'pe.entry', 'pe.disasm', 'pe.find', '-', 'pe.checksum', 'pe.compare', 'pe.imports',
    'pe.reparse', '-']);
  // the path box and the go-to box sit on the tool bar; the old row of buttons stays as the holder of the state and is not shown
  PePathBox.Width := 360;
  GotoBox.Width := 170;
  PePathBox.Parent := FToolBar;
  GotoBox.Parent := FToolBar;
  TopPanel.Visible := False;
  FMenuBar.Top := 0;
  FToolBar.Top := FMenuBar.Height;
  OnShortCut := PeShortCut;
  FCommands.OnDescribe := DescribeState;
  FCommands.OnState := DescribeJson;
end;

procedure TfrmPe.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Pe', [FieldList, DisasmList, DiffList, StringList, SectionList], False);
  TidyTabOrder(Self);
  // the keyboard starts in the tree of the structure (not in the strip of the file tabs)
  if StructureTree.CanFocus then
    ActiveControl := StructureTree;
end;

// Changed bytes of any open file are not thrown away without asking (the window has no Save, only Save as: the person can still say no and save first)
procedure TfrmPe.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
var
  I: Integer;
  LNames: string;
  LDirty: Boolean;
begin
  LNames := '';
  for I := 0 to FSessions.Count - 1 do
  begin
    if I = FActive then
      LDirty := (HexEditor.GetModifiedCount > 0) or ((FDocument <> nil) and FDocument.IsDirty)
    else
      LDirty := (FSessions[I].Document <> nil) and FSessions[I].Document.IsDirty;
    if LDirty then
      LNames := LNames + IfThen(LNames <> '', ', ', '') + ExtractFileName(FSessions[I].Path);
  end;
  if (LNames <> '') and (LensMessageDlg('These files have changes that are not saved (use "Save as" first): ' + LNames + '. Close the window anyway?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
    CanClose := False;
end;

procedure TfrmPe.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Pe', [FieldList, DisasmList, DiffList, StringList, SectionList]);
  Action := caFree;
end;

procedure TfrmPe.FormDestroy(Sender: TObject);
begin
  if FJob <> nil then
    FJob.RequestCancel;
  FJob := nil;
  FJobRef := nil;
  FAlive.Clear;
  FBinder.Free;
  FreeAndNil(FInsights);
  if FSessions.Count > 0 then
  begin
    // the sessions own the objects of every tab
    StashSession;
    FModel := nil;
    FDisk := nil;
  end;
  if GFilePeWindow = Self then
    GFilePeWindow := nil;
  FDocument := nil;
  FDocumentRef := nil;
  ReleaseModel;
  FStringView.Free;
  FreeAndNil(FCharts);
  FreeAndNil(FSectionBars);
  FSessions.Free;
  FEmptyComments.Free;
  FDiffView.Free;
  FRows.Free;
end;

procedure TfrmPe.ReleaseModel;
begin
  FNode := nil;
  FDiffs := Default(TPeCompareResult);
  FStrings := nil;
  FreeAndNil(FDisk);
  FreeAndNil(FModel);
end;

// The Open button always asks for a file; Enter in the path box opens the typed path.
procedure TfrmPe.BrowseClick(Sender: TObject);
var
  LFiles: TStringList;
  LChosen: Boolean;
  I: Integer;
begin
  LFiles := nil;
  PeOpenDialog.Filter := 'PE files (*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi)|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files (*.*)|*.*';
  if (Trim(PePathBox.Text) <> '') and DirectoryExists(ExtractFilePath(Trim(PePathBox.Text))) then
    PeOpenDialog.InitialDir := ExtractFilePath(Trim(PePathBox.Text));
  // several files may be chosen at once; each one gets its own tab
  PeOpenDialog.Options := PeOpenDialog.Options + [ofAllowMultiSelect];
  try
    LChosen := PeOpenDialog.Execute;
    LFiles := TStringList.Create;
    LFiles.Assign(PeOpenDialog.Files);
  finally
    PeOpenDialog.Options := PeOpenDialog.Options - [ofAllowMultiSelect];
  end;
  try
    if not LChosen or (LFiles.Count = 0) then
      Exit;
    for I := 1 to LFiles.Count - 1 do
      LoadFile(LFiles[I]);
    PePathBox.Text := LFiles[0];
    OpenClick(nil);
  finally
    LFiles.Free;
  end;
end;

procedure TfrmPe.OpenClick(Sender: TObject);
var
  LPath: string;
begin
  LPath := Trim(PePathBox.Text);
  if (LPath = '') or not FileExists(LPath) then
  begin
    PeOpenDialog.Filter := 'PE files (*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi)|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files (*.*)|*.*';
    if not PeOpenDialog.Execute then
      Exit;
    LPath := PeOpenDialog.FileName;
  end;
  LoadFile(LPath);
end;

procedure TfrmPe.EntryClick(Sender: TObject);
begin
  if (FModel = nil) or (FModel.EntryPointOffset < 0) then
  begin
    Say('This file has no entry point inside its sections');
    Exit;
  end;
  DisassembleAtRva(FModel.EntryPointRva);
end;

function TfrmPe.LoadFile(const AFileName: string): Boolean;
var
  LModel: TPeModel;
  LDocument: THexDocument;
  LSession: TPeSession;
  LPage: TTabSheet;
  I: Integer;
begin
  Result := False;
  // an open file only gets its tab selected
  for I := 0 to FSessions.Count - 1 do
    if SameText(FSessions[I].Path, AFileName) then
    begin
      SelectSession(I);
      Exit(True);
    end;
  try
    LModel := LoadPeModel(AFileName);
  except
    on E: Exception do
    begin
      SummaryLabel.Caption := 'Cannot read the file: ' + E.Message;
      Exit;
    end;
  end;
  try
    AddSignatureDetails(LModel, AFileName);
  except
    // The signature check is optional detail.
  end;
  if not FSignaturesLoaded then
  begin
    FSignatures := LoadAllPackerSignatures;
    FSignaturesLoaded := True;
  end;
  if LModel.Valid then
    MatchPackers(FSignatures, LModel.Bytes, LModel.EntryPointOffset, LModel.Packers);
    AddStructurePackers(LModel);
  try
    LDocument := THexDocument.Create(AFileName);
  except
    on E: Exception do
    begin
      LModel.Free;
      SummaryLabel.Caption := 'Hex view failed: ' + E.Message;
      Exit;
    end;
  end;
  StashSession;
  Inc(FNextSessionId);
  LSession := TPeSession.Create;
  LSession.Id := FNextSessionId;
  LSession.Path := AFileName;
  LSession.BaseCaption := 'PE - ' + ExtractFileName(AFileName);
  LSession.Model := LModel;
  LSession.Document := LDocument;
  LSession.DocumentRef := LDocument;
  LSession.Comments := TDictionary<Int64, string>.Create;
  RememberDiskState(LSession);
  FSessions.Add(LSession);
  LPage := TTabSheet.Create(FileTabs);
  LPage.PageControl := FileTabs;
  LPage.Caption := ExtractFileName(AFileName);
  LPage.Tag := LSession.Id;
  FileTabs.SetTabClosable(LPage, True);
  FActive := FSessions.Count - 1;
  FSwitching := True;
  try
    FileTabs.ActivePage := LPage;
  finally
    FSwitching := False;
  end;
  ApplySession(LSession, True);
  Result := True;
end;

{ ---------------------------------------------------------------- file tabs }

destructor TPeSession.Destroy;
begin
  Disk.Free;
  Model.Free;
  Comments.Free;
  DocumentRef := nil;
  inherited;
end;

// Copies the state of the shown file back into its session.
procedure TfrmPe.StashSession;
var
  LSession: TPeSession;
begin
  if (FActive < 0) or (FActive >= FSessions.Count) then
    Exit;
  LSession := FSessions[FActive];
  LSession.Model := FModel;
  LSession.Disk := FDisk;
  LSession.Document := FDocument;
  LSession.DocumentRef := FDocumentRef;
  LSession.Diffs := FDiffs;
  LSession.Strings := FStrings;
  LSession.BaseCaption := FBaseCaption;
  LSession.AddrMode := FAddrMode;
  LSession.DisasmRva := FDisasmRva;
end;

// Shows a session: the window fields point at its objects and every view is rebuilt.
procedure TfrmPe.ApplySession(const ASession: TPeSession; const ANew: Boolean);
const
  Captions: array[0..2] of string = ('Raw', 'RVA', 'VA');
  Headers: array[0..2] of string = ('OFFSET', 'RVA', 'VA');
begin
  FModel := ASession.Model;
  FDisk := ASession.Disk;
  FDocument := ASession.Document;
  FDocumentRef := ASession.DocumentRef;
  FDiffs := ASession.Diffs;
  FStrings := ASession.Strings;
  FBaseCaption := ASession.BaseCaption;
  FAddrMode := ASession.AddrMode;
  FComments := ASession.Comments;
  FNode := nil;
  FFilter := '';
  PePathBox.Text := ASession.Path;
  Caption := FBaseCaption;
  AddrButton.Caption := Captions[FAddrMode];
  FieldList.Columns[1].HeaderText := Headers[FAddrMode];
  if ANew then
    LoadComments;
  try
    HexEditor.LoadDocument(ASession.Document);
  except
    on E: Exception do
      SummaryLabel.Caption := 'Hex view failed: ' + E.Message;
  end;
  RebuildTree;
  FStringFilter := '';
  RebuildStrings;
  FillSections;
  FillDiffs;
  ChangesRefresh;
  CommentsRefresh;
  ShowSummary;
  IdentRefresh;
  FDisasmRva := -1;
  InsightsRefresh;
  ModifiedChanged(nil);
  ShowSessionCode(ASession, ANew);
end;

// The Disassembly tab of a file that was just opened shows its entry point; a file that comes back shows the place it showed before.
// The summary line stays, and only a newly opened file brings the tab to the front.
procedure TfrmPe.ShowSessionCode(const ASession: TPeSession; const ANew: Boolean);
var
  LRva: Int64;
  LSummary: string;
  LPage: TTabSheet;
begin
  LRva := -1;
  if not ANew then
    LRva := ASession.DisasmRva
  else if (FModel <> nil) and (FModel.EntryPointRva <> 0) and (FModel.EntryPointOffset >= 0) then
    LRva := FModel.EntryPointRva;
  if (FModel = nil) or (LRva < 0) or (FModel.RvaToOffset(Cardinal(LRva)) < 0) then
  begin
    // nothing to show: the code of another file must not stay in the list
    FBinder.SetCode(nil, nil);
    Exit;
  end;
  LSummary := SummaryLabel.Caption;
  LPage := BottomTabs.ActivePage;
  try
    DisassembleAtRva(Cardinal(LRva));
  except
    on E: Exception do
      LSummary := 'Disassembly failed: ' + E.Message;
  end;
  SummaryLabel.Caption := LSummary;
  if not ANew then
    BottomTabs.ActivePage := LPage;
end;

procedure TfrmPe.SelectSession(const AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= FSessions.Count) then
    Exit;
  if AIndex <> FActive then
  begin
    StashSession;
    FActive := AIndex;
    ApplySession(FSessions[AIndex], False);
  end;
  FSwitching := True;
  try
    FileTabs.ActivePageIndex := AIndex;
  finally
    FSwitching := False;
  end;
end;

function TfrmPe.SessionOfPage(const APage: TTabSheet): Integer;
var
  I: Integer;
begin
  Result := -1;
  if APage = nil then
    Exit;
  for I := 0 to FSessions.Count - 1 do
    if FSessions[I].Id = APage.Tag then
      Exit(I);
end;

// A click on a tab header: the programmatic page change of the control raises no OnChange.
procedure TfrmPe.TabSelecting(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; var ACancel: Boolean);
var
  LIndex: Integer;
begin
  if FSwitching then
    Exit;
  LIndex := SessionOfPage(ATabPage);
  if (LIndex >= 0) and (LIndex <> FActive) then
    SelectSession(LIndex);
end;

procedure TfrmPe.BottomTabSelecting(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet; var ACancel: Boolean);
begin
  if (ATabPage = InsightSheet) and (FInsights <> nil) then
    FInsights.Shown;
end;

// A different file (or a re-parse) is shown: drop the Insights results; rebuilt at once when the tab is open.
procedure TfrmPe.InsightsRefresh;
begin
  if FInsights = nil then
    Exit;
  FInsights.Invalidate;
  if BottomTabs.ActivePage = InsightSheet then
    FInsights.Shown;
end;

procedure TfrmPe.InsightGoto(const AOffset, ARva: Int64);
begin
  if (ARva >= 0) and (FModel <> nil) and FModel.Valid then
    DisassembleAtRva(Cardinal(ARva))
  else if AOffset >= 0 then
  begin
    BottomTabs.ActivePage := HexSheet;
    ShowRange(AOffset, 1);
  end;
end;

// Who calls, jumps to or points at the selected instruction (list in the Insights tab).
procedure TfrmPe.FindReferencesClick(Sender: TObject);
var
  LRow: Integer;
  LLine: TDisasmLine;
begin
  if (FModel = nil) or not FModel.Valid or (FInsights = nil) then
    Exit;
  LRow := DisasmList.SelectedIndex;
  if (LRow < 0) or (LRow >= FBinder.LineCount) then
  begin
    Say('Select an instruction in the Disassembly tab first');
    Exit;
  end;
  LLine := FBinder.LineAt(LRow);
  if LLine.Address < FModel.ImageBase then
    Exit;
  FInsights.ShowReferencesTo(LLine.Address - FModel.ImageBase);
end;

procedure TfrmPe.TabClosing(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet;
  AReason: TThemedTabCloseReason; var ACancel: Boolean);
var
  LIndex: Integer;
  LDirty: Boolean;
begin
  LIndex := SessionOfPage(ATabPage);
  if LIndex < 0 then
    Exit;
  if LIndex = FActive then
    LDirty := (FDocument <> nil) and (FDocument.IsDirty)
  else
    LDirty := (FSessions[LIndex].Document <> nil) and FSessions[LIndex].Document.IsDirty;
  if LDirty and (LensMessageDlg(Format('%s has changes that are not saved. Close it anyway?',
    [ExtractFileName(FSessions[LIndex].Path)]), mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
    ACancel := True;
end;

procedure TfrmPe.TabClosed(Sender: TObject; ATabIndex: Integer; ATabPage: TTabSheet;
  AReason: TThemedTabCloseReason);
var
  LIndex, LNext: Integer;
begin
  LIndex := SessionOfPage(ATabPage);
  ATabPage.Free;
  if LIndex < 0 then
    Exit;
  if LIndex = FActive then
  begin
    // the shown file is going away: nothing may point at its objects any more
    StashSession;
    FModel := nil;
    FDisk := nil;
    FDocument := nil;
    FDocumentRef := nil;
    FDiffs := Default(TPeCompareResult);
    FStrings := nil;
    FNode := nil;
    FComments := FEmptyComments;
    FActive := -1;
  end
  else if LIndex < FActive then
    Dec(FActive);
  FSessions.Delete(LIndex);
  if FSessions.Count = 0 then
  begin
    FActive := -1;
    Close;
    Exit;
  end;
  if FActive < 0 then
  begin
    LNext := SessionOfPage(FileTabs.ActivePage);
    if LNext < 0 then
      LNext := Min(LIndex, FSessions.Count - 1);
    SelectSession(LNext);
  end;
end;

procedure TfrmPe.RebuildTree;
begin
  StructureTree.Items.BeginUpdate;
  try
    StructureTree.Items.Clear;
    PopulateTree(FModel.Root, nil);
    if StructureTree.Items.Count > 0 then
      StructureTree.Items[0].Expand(False);
  finally
    StructureTree.Items.EndUpdate;
  end;
  if StructureTree.Items.Count > 0 then
    StructureTree.Selected := StructureTree.Items[0];
end;

procedure TfrmPe.RebuildStrings;
begin
  FStrings := ExtractStrings(FModel.Bytes, 5, 20000);
  ApplyStringFilter;
end;

procedure TfrmPe.StringFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FStringFilter := Trim(AFilterText);
  ApplyStringFilter;
  AItemCount := FStringView.Count;
end;

procedure TfrmPe.StringGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmPe.StringGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LString: TFoundString;
begin
  if (ARowIndex < 0) or (ARowIndex >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(LString.Offset, 8);
    1: AText := IfThen(LString.Unicode, 'UTF-16', 'ASCII');
    2: AText := LString.Text;
  end;
end;

procedure TfrmPe.StringSelectionChanged(Sender: TObject);
var
  LRow: Integer;
  LString: TFoundString;
begin
  LRow := StringList.SelectedIndex;
  if (LRow < 0) or (LRow >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[LRow]];
  ShowRange(LString.Offset, Length(LString.Text) * IfThen(LString.Unicode, 2, 1));
end;

procedure TfrmPe.AddBookmark(const AOffset: Int64; const AName: string; const ASeverity: TPeSeverity);
var
  LBookmark: THexBookmark;
begin
  if (AOffset < 0) or (AOffset >= HexEditor.DataLength) then
    Exit;
  LBookmark := THexBookmark.Create;
  LBookmark.Offset := AOffset;
  LBookmark.Name := AName;
  if ASeverity = psSuspicious then
    LBookmark.Color := ThemeColor(255, 224, 60, 60)
  else
    LBookmark.Color := ThemeColor(255, 235, 165, 30);
  LBookmark.HasColor := True;
  HexEditor.Bookmarks.Add(LBookmark);
end;

// Differences of the current comparison, filtered by the bar above the list.
function TfrmPe.DiffIsNoise(const ADiff: TPeDiff): Boolean;
begin
  Result := ContainsText(ADiff.Text, 'TimeDateStamp') or ContainsText(ADiff.Text, 'CheckSum');
end;

procedure TfrmPe.DiffRefilter;
var
  I: Integer;
  LDiff: TPeDiff;
  LKeep: Boolean;
begin
  FDiffView.Clear;
  for I := 0 to High(FDiffs.Diffs) do
  begin
    LDiff := FDiffs.Diffs[I];
    if DiffNoiseCheck.Checked and DiffIsNoise(LDiff) then
      Continue;
    case DiffFilterCombo.ItemIndex of
      1: LKeep := LDiff.DiffClass = pdHeader;
      2: LKeep := LDiff.DiffClass = pdCode;
      3: LKeep := LDiff.DiffClass = pdReadOnlyData;
      4: LKeep := LDiff.DiffClass = pdWritableData;
      5: LKeep := LDiff.Severity in [psWarning, psSuspicious];
    else
      LKeep := True;
    end;
    if LKeep then
      FDiffView.Add(I);
  end;
  DiffList.ItemCount := FDiffView.Count;
  DiffList.RefreshData;
  if Length(FDiffs.Diffs) = 0 then
  begin
    DiffSheet.Caption := 'Differences';
    DiffInfoLabel.Caption := 'Nothing compared yet: use Compare... for a second file, or open a memory image to compare it with its file';
  end
  else
  begin
    DiffSheet.Caption := Format('Differences (%d of %d)', [FDiffView.Count, Length(FDiffs.Diffs)]);
    DiffInfoLabel.Caption := Format('%s   |   code %d, header %d, read-only data %d, writable data %d bytes%s',
      [FDiffs.Verdict, FDiffs.CodeBytes, FDiffs.HeaderBytes, FDiffs.ReadOnlyBytes, FDiffs.WritableBytes,
       IfThen(FDiffs.Truncated, '   |   list truncated', '')]);
  end;
end;

procedure TfrmPe.DiffFilterChanged(Sender: TObject);
begin
  DiffRefilter;
end;

procedure TfrmPe.DiffStep(const ADirection: Integer);
var
  LRow: Integer;
begin
  if FDiffView.Count = 0 then
  begin
    Say('There are no differences to step through');
    Exit;
  end;
  LRow := DiffList.SelectedIndex;
  if LRow < 0 then
    LRow := IfThen(ADirection > 0, -1, FDiffView.Count)
  else if (ADirection > 0) and (LRow >= FDiffView.Count - 1) then
    LRow := -1
  else if (ADirection < 0) and (LRow <= 0) then
    LRow := FDiffView.Count;
  LRow := LRow + ADirection;
  DiffList.SelectedIndex := LRow;
  DiffList.ScrollToIndex(LRow);
  DiffSelectionChanged(nil);
  Say(Format('Difference %d of %d', [LRow + 1, FDiffView.Count]));
end;

procedure TfrmPe.DiffPrevClick(Sender: TObject);
begin
  DiffStep(-1);
end;

procedure TfrmPe.DiffNextClick(Sender: TObject);
begin
  DiffStep(1);
end;

function TfrmPe.DiffListText(const AJson: Boolean): string;
var
  LBuilder: TStringBuilder;
  LArray: TJSONArray;
  LObject: TJSONObject;
  LDiff: TPeDiff;
  I: Integer;
  LClass: string;
begin
  if AJson then
  begin
    LArray := TJSONArray.Create;
    try
      for I := 0 to FDiffView.Count - 1 do
      begin
        LDiff := FDiffs.Diffs[FDiffView[I]];
        case LDiff.DiffClass of
          pdHeader: LClass := 'header';
          pdCode: LClass := 'code';
          pdReadOnlyData: LClass := 'read-only data';
        else
          LClass := 'writable data';
        end;
        LObject := TJSONObject.Create;
        LObject.AddPair('rva', '0x' + IntToHex(LDiff.Rva, 8));
        LObject.AddPair('size', TJSONNumber.Create(LDiff.Size));
        LObject.AddPair('section', LDiff.Section);
        LObject.AddPair('class', LClass);
        LObject.AddPair('text', LDiff.Text);
        LArray.AddElement(LObject);
      end;
      Result := LArray.Format(2);
    finally
      LArray.Free;
    end;
    Exit;
  end;
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.AppendLine(FDiffs.Verdict);
    for I := 0 to FDiffView.Count - 1 do
    begin
      LDiff := FDiffs.Diffs[FDiffView[I]];
      LBuilder.AppendLine(Format('0x%.8x'#9'%d'#9'%s'#9'%s', [LDiff.Rva, LDiff.Size, LDiff.Section, LDiff.Text]));
    end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

procedure TfrmPe.DiffCopyClick(Sender: TObject);
begin
  if FDiffView.Count = 0 then
  begin
    Say('There is nothing to copy');
    Exit;
  end;
  Clipboard.AsText := DiffListText(False);
  Say(Format('%d difference(s) copied', [FDiffView.Count]));
end;

procedure TfrmPe.DiffSaveClick(Sender: TObject);
begin
  if FDiffView.Count = 0 then
  begin
    Say('There is nothing to save');
    Exit;
  end;
  PeSaveDialog.FileName := 'differences.txt';
  PeSaveDialog.Filter := 'Text file|*.txt|JSON file|*.json|All files|*.*';
  PeSaveDialog.DefaultExt := 'txt';
  if not PeSaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllText(PeSaveDialog.FileName, DiffListText(SameText(ExtractFileExt(PeSaveDialog.FileName), '.json')),
      TEncoding.UTF8);
    Say(Format('%d difference(s) saved to %s', [FDiffView.Count, PeSaveDialog.FileName]));
  except
    on E: Exception do
      Say('The list could not be saved: ' + E.Message);
  end;
end;

// ---------------------------------------------------------------- changes list

// Names the structure field or section a file offset belongs to.
function TfrmPe.WhereText(const AOffset: Int64): string;
var
  LBest: string;

  procedure Walk(const ANode: TPeNode; const ADepth: Integer);
  var
    LField: TPeField;
    LChild: TPeNode;
  begin
    if (LBest <> '') or (ADepth > 8) then
      Exit;
    for LField in ANode.Fields do
      if (LField.Offset >= 0) and (AOffset >= LField.Offset) and (AOffset < LField.Offset + Max(1, LField.Size)) then
      begin
        LBest := ANode.Title + ' / ' + LField.Name;
        Exit;
      end;
    for LChild in ANode.Children do
      Walk(LChild, ADepth + 1);
  end;

var
  I: Integer;
begin
  Result := '';
  if (FModel = nil) or not FModel.Valid then
    Exit;
  LBest := '';
  Walk(FModel.Root, 0);
  if LBest <> '' then
    Exit(LBest);
  for I := 0 to High(FModel.Sections) do
    if (AOffset >= FModel.Sections[I].RawPointer) and
      (AOffset < Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize) then
      Exit('section ' + FModel.Sections[I].Name);
  if AOffset < FModel.SizeOfHeaders then
    Result := 'headers'
  else
    Result := 'behind the sections';
end;

procedure TfrmPe.ChangesRefresh;
var
  I: Integer;
  LOverwritten, LInserted, LRemoved: Int64;
  LOriginal: Int64;
begin
  if FDocument = nil then
  begin
    SetLength(FChanges, 0);
    SetLength(FChangeWhere, 0);
  end
  else
    FChanges := CollectChanges(FDocument, 500, FChangesMore, LOriginal);
  SetLength(FChangeWhere, Length(FChanges));
  LOverwritten := 0;
  LInserted := 0;
  LRemoved := 0;
  for I := 0 to High(FChanges) do
  begin
    FChangeWhere[I] := WhereText(FChanges[I].Offset);
    case FChanges[I].Kind of
      ckWrite: Inc(LOverwritten, Length(FChanges[I].New));
      ckInsert: Inc(LInserted, Length(FChanges[I].New));
      ckDelete: Inc(LRemoved, Length(FChanges[I].Old));
      ckReplace:
        begin
          Inc(LInserted, Length(FChanges[I].New));
          Inc(LRemoved, Length(FChanges[I].Old));
        end;
    end;
  end;
  ChangeList.ItemCount := Length(FChanges);
  ChangeList.RefreshData;
  if Length(FChanges) = 0 then
  begin
    ChangesSheet.Caption := 'Changes';
    ChangeInfoLabel.Caption := 'No changes yet. Everything you edit, patch or add here is listed with its old and new bytes.';
  end
  else
  begin
    ChangesSheet.Caption := Format('Changes (%d%s)', [Length(FChanges), IfThen(FChangesMore, '+', '')]);
    ChangeInfoLabel.Caption := Format('%d change(s): %d byte(s) overwritten, %d inserted, %d removed%s%s',
      [Length(FChanges), LOverwritten, LInserted, LRemoved,
       IfThen(FModel <> nil, '   |   checksum and signature are no longer valid', ''),
       IfThen(FChangesMore, '   |   list limited to the first 500', '')]);
  end;
  MapRefresh;
end;

procedure TfrmPe.UndoStateChanged(Sender: TObject);
begin
  ChangesRefresh;
end;

procedure TfrmPe.ChangeGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FChanges)) and (FChanges[AIndex].Kind <> ckWrite) then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmPe.ChangeGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
var
  LChange: TChange;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FChanges)) then
    Exit;
  LChange := FChanges[ARowIndex];
  case AColumn.Tag of
    0: AText := IntToStr(ARowIndex + 1);
    1: AText := '0x' + IntToHex(LChange.Offset, 8);
    2: AText := ChangeKindText(LChange.Kind);
    3: AText := IntToStr(Max(Length(LChange.Old), Length(LChange.New)));
    4: AText := FChangeWhere[ARowIndex];
    5: AText := BytesText(LChange.Old, 12);
    6: AText := BytesText(LChange.New, 12);
  end;
end;

procedure TfrmPe.ChangeSelectionChanged(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := ChangeList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FChanges)) then
    Exit;
  ShowRange(FChanges[LRow].Offset, Max(1, Length(FChanges[LRow].New)));
end;

// Puts the original bytes of one change back through the editor, so Undo still works.
procedure TfrmPe.ChangeRevertClick(Sender: TObject);
var
  LRow: Integer;
  LChange: TChange;
  LOk: Boolean;
begin
  LRow := ChangeList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FChanges)) then
  begin
    Say('Select a change in the list first');
    Exit;
  end;
  LChange := FChanges[LRow];
  if LChange.Truncated then
  begin
    Say('This change is too large to revert from the list; use Undo');
    Exit;
  end;
  case LChange.Kind of
    ckWrite: LOk := WriteBytesAt(LChange.Offset, LChange.Old);
    ckInsert: LOk := HexEditor.TryDeleteBytes(LChange.Offset, Length(LChange.New));
    ckDelete: LOk := HexEditor.TryInsertBytes(LChange.Offset, LChange.Old);
  else
    LOk := HexEditor.TryDeleteBytes(LChange.Offset, Length(LChange.New)) and
      HexEditor.TryInsertBytes(LChange.Offset, LChange.Old);
  end;
  if not LOk then
  begin
    Say('The change could not be reverted');
    Exit;
  end;
  ReparseClick(nil);
  ChangesRefresh;
  Say(Format('Change %d reverted (%s at 0x%x)', [LRow + 1, ChangeKindText(LChange.Kind), LChange.Offset]));
end;

function TfrmPe.ChangesText(const AJson: Boolean): string;
var
  LBuilder: TStringBuilder;
  LArray: TJSONArray;
  LObject: TJSONObject;
  I: Integer;
begin
  if AJson then
  begin
    LArray := TJSONArray.Create;
    try
      for I := 0 to High(FChanges) do
      begin
        LObject := TJSONObject.Create;
        LObject.AddPair('offset', '0x' + IntToHex(FChanges[I].Offset, 8));
        LObject.AddPair('kind', ChangeKindText(FChanges[I].Kind));
        LObject.AddPair('where', FChangeWhere[I]);
        LObject.AddPair('old_bytes', BytesText(FChanges[I].Old, MaxInt));
        LObject.AddPair('new_bytes', BytesText(FChanges[I].New, MaxInt));
        LArray.AddElement(LObject);
      end;
      Result := LArray.Format(2);
    finally
      LArray.Free;
    end;
    Exit;
  end;
  LBuilder := TStringBuilder.Create;
  try
    for I := 0 to High(FChanges) do
      LBuilder.AppendLine(Format('%d'#9'0x%.8x'#9'%s'#9'%s'#9'%s'#9'%s', [I + 1, FChanges[I].Offset,
        ChangeKindText(FChanges[I].Kind), FChangeWhere[I], BytesText(FChanges[I].Old, 64),
        BytesText(FChanges[I].New, 64)]));
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

procedure TfrmPe.ChangeCopyClick(Sender: TObject);
begin
  if Length(FChanges) = 0 then
  begin
    Say('There are no changes to copy');
    Exit;
  end;
  Clipboard.AsText := ChangesText(False);
  Say(Format('%d change(s) copied', [Length(FChanges)]));
end;

procedure TfrmPe.ChangeSaveListClick(Sender: TObject);
begin
  if Length(FChanges) = 0 then
  begin
    Say('There are no changes to save');
    Exit;
  end;
  PeSaveDialog.FileName := 'changes.txt';
  PeSaveDialog.Filter := 'Text file|*.txt|JSON file|*.json|All files|*.*';
  PeSaveDialog.DefaultExt := 'txt';
  if not PeSaveDialog.Execute then
    Exit;
  try
    TFile.WriteAllText(PeSaveDialog.FileName, ChangesText(SameText(ExtractFileExt(PeSaveDialog.FileName), '.json')),
      TEncoding.UTF8);
    Say(Format('%d change(s) saved to %s', [Length(FChanges), PeSaveDialog.FileName]));
  except
    on E: Exception do
      Say('The list could not be saved: ' + E.Message);
  end;
end;

// The patch file of the hex editor component (JSON with the insert and remove operations).
procedure TfrmPe.ChangeSavePatchClick(Sender: TObject);
var
  LPatch: THexPatchFile;
begin
  if (FDocument = nil) or (Length(FChanges) = 0) then
  begin
    Say('There are no changes to save as a patch');
    Exit;
  end;
  if (FActive >= 0) and (FActive < FSessions.Count) then
    PeSaveDialog.FileName := ChangeFileExt(ExtractFileName(FSessions[FActive].Path), '') + '.patch.json'
  else
    PeSaveDialog.FileName := 'image.patch.json';
  PeSaveDialog.Filter := 'Patch file|*.json|All files|*.*';
  PeSaveDialog.DefaultExt := 'json';
  if not PeSaveDialog.Execute then
    Exit;
  LPatch := FDocument.CreatePatch;
  try
    try
      // the file on disk is the base of the patch: its hash and the bytes every delete removes are saved with it
      if (FModel <> nil) and FileExists(FModel.FileName) then
        TFile.WriteAllText(PeSaveDialog.FileName,
          PatchJsonWithCheckData(LPatch, TFile.ReadAllBytes(FModel.FileName)), TEncoding.UTF8)
      else
        THexPatchSerializer.Save(PeSaveDialog.FileName, LPatch);
      Say('Patch saved to ' + PeSaveDialog.FileName);
    except
      on E: Exception do
        Say('The patch could not be saved: ' + E.Message);
    end;
  finally
    LPatch.Free;
  end;
end;

// Opens the two files of the last comparison next to each other.
procedure TfrmPe.DiffSideClick(Sender: TObject);
var
  LLeft: string;
begin
  if (FModel = nil) or (FDisk = nil) or (HexEditor.DataLength = 0) then
  begin
    Say('Compare with a second file first (Compare...), or open a memory image');
    Exit;
  end;
  if FModel.Mapped then
    LLeft := 'memory image'
  else
    LLeft := ExtractFileName(FModel.FileName);
  ShowCompareWindow(HexEditor.ReadAllBytes, FDisk.Bytes, LLeft, ExtractFileName(FDisk.FileName));
end;

procedure TfrmPe.HexFindClick(Sender: TObject);
begin
  HexEditor.ShowFindDialog;
end;

procedure TfrmPe.HexReplaceClick(Sender: TObject);
begin
  HexEditor.ShowReplaceDialog;
end;

procedure TfrmPe.HexFindNextClick(Sender: TObject);
begin
  if not HexEditor.FindReplaceNext then
    Say('No further match (use Find... first)');
end;

procedure TfrmPe.HexFindPrevClick(Sender: TObject);
begin
  if not HexEditor.FindReplacePrevious then
    Say('No earlier match (use Find... first)');
end;

// F3 and Shift+F3 step through the differences while that tab is shown (in the hex view F3 finds the next match).
procedure TfrmPe.PeKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_F3) and (BottomTabs.ActivePage = DiffSheet) then
  begin
    if ssShift in Shift then
      DiffStep(-1)
    else
      DiffStep(1);
    Key := 0;
  end;
end;

// ---------------------------------------------------------------- export commands

// A folder chosen in the system dialog ('' when cancelled).
function TfrmPe.ChooseFolder(const ATitle: string): string;
var
  LDialog: TFileOpenDialog;
begin
  Result := '';
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Title := ATitle;
    LDialog.Options := [fdoPickFolders, fdoPathMustExist];
    if LDialog.Execute then
      Result := LDialog.FileName;
  finally
    LDialog.Free;
  end;
end;

// A report of the whole analysis of the file: HTML (self-contained, light and dark), Markdown or the JSON itself.
procedure TfrmPe.ReportClick(Sender: TObject);
var
  LOptions: TPeJsonOptions;
  LJson: TJSONObject;
  LText: string;
  LName: string;
begin
  if (FModel = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  LName := ChangeFileExt(ExtractFileName(IfThen(FModel.FileName <> '', FModel.FileName, 'image')), '');
  PeSaveDialog.FileName := LName + '.report.html';
  PeSaveDialog.Filter := 'HTML report|*.html|Markdown report|*.md|JSON|*.json';
  PeSaveDialog.DefaultExt := 'html';
  try
    if not PeSaveDialog.Execute then
      Exit;
  finally
    LText := PeSaveDialog.FileName;
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
  LOptions := DefaultPeJsonOptions;
  LOptions.IncludeTree := SameText(ExtractFileExt(LText), '.json');
  LOptions.IncludeStrings := True;
  LOptions.VerifySignature := True;
  Screen.Cursor := crHourGlass;
  try
    LJson := PeModelToJson(FModel, LOptions);
    try
      if SameText(ExtractFileExt(LText), '.md') then
        TFile.WriteAllText(LText, BuildReport(LJson, rfMarkdown), TUTF8Encoding.Create(False))
      else if SameText(ExtractFileExt(LText), '.json') then
        TFile.WriteAllText(LText, PeJsonText(LJson), TUTF8Encoding.Create(False))
      else
        TFile.WriteAllText(LText, BuildReport(LJson, rfHtml), TUTF8Encoding.Create(False));
    finally
      LJson.Free;
    end;
  finally
    Screen.Cursor := crDefault;
  end;
  Say('Report saved to ' + LText);
end;

// Writes the files found inside this file (see the Packaging view) as data files: never with an executable name.
procedure TfrmPe.SaveEmbeddedClick(Sender: TObject);
const
  MaxUnknownSize = 256 * 1024 * 1024;
var
  LItems: TArray<TCarveItem>;
  LBytes, LPart: TBytes;
  LFolder, LBase, LName: string;
  I, LSaved: Integer;
  LSize: Int64;
begin
  if (FModel = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  LItems := FindEmbedded(LBytes, 1);
  if Length(LItems) = 0 then
  begin
    Say('No embedded files found');
    Exit;
  end;
  LFolder := ChooseFolder('Folder for the embedded files');
  if LFolder = '' then
    Exit;
  LBase := ChangeFileExt(ExtractFileName(IfThen(FModel.FileName <> '', FModel.FileName, 'image')), '');
  LSaved := 0;
  for I := 0 to High(LItems) do
  begin
    LSize := LItems[I].Size;
    if LSize <= 0 then
    begin
      // the format does not say where it ends: up to the next find, or the end of the file
      if I < High(LItems) then
        LSize := LItems[I + 1].Offset - LItems[I].Offset
      else
        LSize := Int64(Length(LBytes)) - LItems[I].Offset;
      LSize := Min(LSize, Int64(MaxUnknownSize));
    end;
    if (LSize <= 0) or (LItems[I].Offset + LSize > Length(LBytes)) then
      Continue;
    SetLength(LPart, LSize);
    Move(LBytes[LItems[I].Offset], LPart[0], LSize);
    LName := Format('%s_%.8x.%s', [LBase, LItems[I].Offset, CarveFileSuffix(LItems[I].Kind)]);
    try
      TFile.WriteAllBytes(TPath.Combine(LFolder, LName), LPart);
      Inc(LSaved);
    except
      on E: Exception do
      begin
        Say('Stopped at ' + LName + ': ' + E.Message);
        Exit;
      end;
    end;
  end;
  Say(Format('%d embedded file(s) saved to %s (as data files, nothing was run)', [LSaved, LFolder]));
end;

procedure TfrmPe.SaveAllSectionsClick(Sender: TObject);
var
  LFolder, LName, LBase: string;
  I, LSaved: Integer;
  LOffset, LSize: Int64;
  LBytes: TBytes;
begin
  if (FModel = nil) or not FModel.Valid or (Length(FModel.Sections) = 0) then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  LFolder := ChooseFolder('Folder for the section files');
  if LFolder = '' then
    Exit;
  LBase := ChangeFileExt(ExtractFileName(IfThen(FModel.FileName <> '', FModel.FileName, 'image')), '');
  LSaved := 0;
  for I := 0 to High(FModel.Sections) do
  begin
    if FModel.Mapped then
    begin
      LOffset := FModel.Sections[I].VirtualAddress;
      LSize := FModel.Sections[I].VirtualSize;
    end
    else
    begin
      LOffset := FModel.Sections[I].RawPointer;
      LSize := FModel.Sections[I].RawSize;
    end;
    if (LSize <= 0) or (LOffset < 0) or (LOffset + LSize > HexEditor.DataLength) then
      Continue;
    LBytes := HexEditor.ReadBytes(LOffset, Integer(LSize));
    LName := Format('%s_%.2d_%s.bin', [LBase, I, SafeFileName(FModel.Sections[I].Name)]);
    try
      TFile.WriteAllBytes(TPath.Combine(LFolder, LName), LBytes);
      Inc(LSaved);
    except
      on E: Exception do
      begin
        Say('Stopped at ' + LName + ': ' + E.Message);
        Exit;
      end;
    end;
  end;
  Say(Format('%d section(s) saved to %s', [LSaved, LFolder]));
end;

// Linear disassembly of every executable section into a text file. A worker thread does it on a copy of the bytes
// while the window shows a progress bar and refuses changes of the data.
procedure TfrmPe.ExportDisasmClick(Sender: TObject);
const
  CodeLimit = 16 * 1024 * 1024;
var
  LSections: TArray<TExportSection>;
  LSection: TExportSection;
  LBytes: TBytes;
  LJob: TPeJob;
  LRef: IJobControl;
  LBase: UInt64;
  LArch: TDisasmArch;
  LTarget: string;
  LHandle: HWND;
  I: Integer;
begin
  if (FModel = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  if FJob <> nil then
  begin
    Say('Another export is still running');
    Exit;
  end;
  PeSaveDialog.FileName := ChangeFileExt(ExtractFileName(IfThen(FModel.FileName <> '', FModel.FileName, 'image')), '') + '.asm.txt';
  PeSaveDialog.Filter := 'Text file|*.txt|All files|*.*';
  PeSaveDialog.DefaultExt := 'txt';
  try
    if not PeSaveDialog.Execute then
      Exit;
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
  LTarget := PeSaveDialog.FileName;
  SetLength(LSections, 0);
  for I := 0 to High(FModel.Sections) do
    if (FModel.Sections[I].Characteristics and $20000000) <> 0 then
    begin
      LSection.Name := FModel.Sections[I].Name;
      LSection.Rva := FModel.Sections[I].VirtualAddress;
      if FModel.Mapped then
      begin
        LSection.Start := FModel.Sections[I].VirtualAddress;
        LSection.Count := FModel.Sections[I].VirtualSize;
      end
      else
      begin
        LSection.Start := FModel.Sections[I].RawPointer;
        LSection.Count := FModel.Sections[I].RawSize;
      end;
      SetLength(LSections, Length(LSections) + 1);
      LSections[High(LSections)] := LSection;
    end;
  if Length(LSections) = 0 then
  begin
    Say('This file has no executable section');
    Exit;
  end;
  LBytes := Copy(FModel.Bytes);
  LBase := FModel.ImageBase;
  LArch := DisasmArch;
  LHandle := Handle;
  LJob := TPeJob.Create(LHandle, 'code', LTarget);
  LRef := LJob;
  FJob := LJob;
  FJobRef := LRef;
  SetBusy(True, 'Exporting the code to ' + ExtractFileName(LTarget) + '...');
  TThread.CreateAnonymousThread(
    procedure
    var
      LCount: Integer;
      LLimited, LCancelled, LOk: Boolean;
      LMessage: string;
    begin
      LCount := 0;
      LLimited := False;
      LCancelled := False;
      LMessage := '';
      try
        LOk := ExportDisassembly(LBytes, LSections, LBase, LArch, LTarget, LRef, CodeLimit, LCount, LLimited,
          LCancelled, LMessage);
      except
        on E: Exception do
        begin
          LOk := False;
          LMessage := E.Message;
        end;
      end;
      LJob.ResultOk := LOk;
      LJob.ResultCount := LCount;
      LJob.ResultLimited := LLimited;
      LJob.ResultCancelled := LCancelled;
      LJob.ResultMessage := LMessage;
      PostMessage(LHandle, WM_JOBDONE, 0, 0);
    end).Start;
end;

procedure TfrmPe.SetBusy(const ABusy: Boolean; const AText: string);
begin
  ExportPanel.Visible := ABusy;
  if ABusy then
  begin
    ExportProgress.Position := 0;
    ExportLabel.Caption := AText;
  end;
  // no typing into the hex view while a job works on a copy of its data
  TCrackHex(HexEditor).Options.ReadOnly := ABusy;
end;

// True (with a message) while a background job runs: the data must not change meanwhile.
function TfrmPe.IsBusy: Boolean;
begin
  Result := FJob <> nil;
  if Result then
    Say('The data cannot be changed while an export is running; wait for it or cancel it');
end;

procedure TfrmPe.ExportCancelClick(Sender: TObject);
begin
  if FJob <> nil then
  begin
    FJob.RequestCancel;
    ExportLabel.Caption := 'Cancelling...';
  end;
end;

procedure TfrmPe.WMJobProgress(var Message: TMessage);
begin
  if FJob <> nil then
  begin
    ExportProgress.Position := Integer(Message.WParam);
    ExportLabel.Caption := Format('Exporting the code to %s... %d%%', [ExtractFileName(FJob.Target), Message.WParam]);
  end;
end;

procedure TfrmPe.WMJobDone(var Message: TMessage);
var
  LOk, LCancelled, LLimited: Boolean;
  LCount: Integer;
  LMessage, LTarget: string;
begin
  if FJob = nil then
    Exit;
  // the results are read before the job is released: the worker may be gone by then
  LOk := FJob.ResultOk;
  LCancelled := FJob.ResultCancelled;
  LLimited := FJob.ResultLimited;
  LCount := FJob.ResultCount;
  LMessage := FJob.ResultMessage;
  LTarget := FJob.Target;
  FJob := nil;
  FJobRef := nil;
  SetBusy(False, '');
  if LCancelled then
    Say('The export was cancelled (the file holds what was written so far)')
  else if not LOk then
    Say('The export failed: ' + LMessage)
  else
    Say(Format('%d instructions written to %s%s%s', [LCount, LTarget,
      IfThen(LLimited, ' (limited to the first 16 MB of code)', ''),
      IfThen(LMessage <> '', '; ' + LMessage, '')]));
end;

// The strings of the list (with its filter) as text: offset, type, text.
procedure TfrmPe.ExportStringsClick(Sender: TObject);
var
  LWriter: TStreamWriter;
  I: Integer;
  LString: TFoundString;
  LName: string;
begin
  if FStringView.Count = 0 then
  begin
    Say('There are no strings to save');
    Exit;
  end;
  LName := 'image';
  if FModel <> nil then
    LName := FModel.FileName;
  PeSaveDialog.FileName := ChangeFileExt(ExtractFileName(LName), '') + '.strings.txt';
  PeSaveDialog.Filter := 'Text file|*.txt|All files|*.*';
  PeSaveDialog.DefaultExt := 'txt';
  try
    if not PeSaveDialog.Execute then
      Exit;
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
  try
    LWriter := TStreamWriter.Create(PeSaveDialog.FileName, False, TEncoding.UTF8);
    try
      for I := 0 to FStringView.Count - 1 do
      begin
        LString := FStrings[FStringView[I]];
        LWriter.WriteLine(Format('0x%.8x'#9'%s'#9'%s', [LString.Offset, IfThen(LString.Unicode, 'UTF-16', 'ASCII'),
          LString.Text]));
      end;
    finally
      LWriter.Free;
    end;
    Say(Format('%d string(s) saved to %s', [FStringView.Count, PeSaveDialog.FileName]));
  except
    on E: Exception do
      Say('The strings could not be saved: ' + E.Message);
  end;
end;

// The certificate data of the Security directory (without the WIN_CERTIFICATE header).
// Adds or removes "Open with NativeLens PE" in the Explorer context menu of PE files (current user only).
procedure TfrmPe.ShellIntegrationClick(Sender: TObject);
var
  LProgram: string;
begin
  if ShellIntegrationInstalled then
  begin
    if RemoveShellIntegration then
      Say('Removed "Open with NativeLens PE" from the Explorer context menu')
    else
      Say('Could not remove all entries from the registry');
    Exit;
  end;
  if SameText(ExtractFileName(ParamStr(0)), 'NativeLens.PE.exe') then
    LProgram := ParamStr(0)
  else
    LProgram := ExtractFilePath(ParamStr(0)) + 'NativeLens.PE.exe';
  if not FileExists(LProgram) then
  begin
    Say('NativeLens.PE.exe was not found next to this program');
    Exit;
  end;
  if InstallShellIntegration(LProgram) then
    Say('Added "Open with NativeLens PE" to the Explorer context menu of exe, dll, sys, ocx, scr, efi, cpl, drv and mui files')
  else
    Say('Could not write the registry entries');
end;

procedure TfrmPe.SaveCertificateClick(Sender: TObject);
var
  LOffset, LSize: Int64;
  LBytes: TBytes;
begin
  if (FModel = nil) or not FModel.Valid or FModel.Mapped or (FModel.DirCount <= 4) or (FModel.DirRva[4] = 0) then
  begin
    Say('This file has no certificate (Security directory is empty)');
    Exit;
  end;
  LOffset := FModel.DirRva[4];
  LSize := FModel.DirSize[4];
  if (LSize <= 8) or (LOffset + LSize > HexEditor.DataLength) then
  begin
    Say('The certificate table lies outside the file');
    Exit;
  end;
  LBytes := HexEditor.ReadBytes(LOffset + 8, Integer(LSize - 8));
  PeSaveDialog.FileName := ChangeFileExt(ExtractFileName(FModel.FileName), '') + '.cert.p7b';
  PeSaveDialog.Filter := 'PKCS#7 certificate data|*.p7b;*.der|All files|*.*';
  PeSaveDialog.DefaultExt := 'p7b';
  try
    if not PeSaveDialog.Execute then
      Exit;
    TFile.WriteAllBytes(PeSaveDialog.FileName, LBytes);
    Say(Format('%d bytes of certificate data saved to %s', [Length(LBytes), PeSaveDialog.FileName]));
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
end;

// Removes the selected resource leaf from the file (an ordinary edit: undo works, nothing is saved yet).
procedure TfrmPe.DeleteResourceClick(Sender: TObject);
var
  LBytes, LResult: TBytes;
  LResource: TModernResource;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a PE file first (memory images are not changed)');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  try
    if (FNode = nil) or not FindResourceAt(LBytes, FNode.RangeOffset, FNode.RangeSize, LResource) then
    begin
      Say('Select one resource entry first (a language leaf below Resources)');
      Exit;
    end;
    if LensMessageDlg(Format('Delete this resource (%d bytes)?' + sLineBreak + sLineBreak + 'Type: %s' + sLineBreak +
      'Name: %s' + sLineBreak + 'Language: %d', [Length(LResource.Data), ResourceKeyText(LResource.TypeKey),
      ResourceKeyText(LResource.NameKey), LResource.Language]), mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
      Exit;
    LResult := DeleteResource(LBytes, LResource.TypeKey, LResource.NameKey, LResource.Language);
  except
    on E: Exception do
    begin
      Say('Resource not deleted: ' + E.Message);
      Exit;
    end;
  end;
  ApplyResize(LBytes, LResult, 'Resource deleted (not saved yet; its old bytes can still be in the file)',
    'The resource could not be deleted');
end;

// Saves the bytes of the selected resource leaf of the Resources branch.
procedure TfrmPe.SaveResourceClick(Sender: TObject);
var
  LData: TBytes;
begin
  if (FModel = nil) or (FNode = nil) or (FNode.Kind = 0) then
  begin
    Say('Select a resource entry first (a leaf below Resources)');
    Exit;
  end;
  if not FModel.FindResource(FNode.Kind, FNode.ResId, LData) or (Length(LData) = 0) then
  begin
    Say('This resource has no data in the file');
    Exit;
  end;
  PeSaveDialog.FileName := Format('%s_type%d_id%d.bin', [ChangeFileExt(ExtractFileName(FModel.FileName), ''),
    FNode.Kind, FNode.ResId]);
  PeSaveDialog.Filter := 'Binary file|*.bin|All files|*.*';
  PeSaveDialog.DefaultExt := 'bin';
  try
    if not PeSaveDialog.Execute then
      Exit;
    TFile.WriteAllBytes(PeSaveDialog.FileName, LData);
    Say(Format('%d bytes of resource data saved to %s', [Length(LData), PeSaveDialog.FileName]));
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
end;

// Lists the packer signatures whose name contains a text (the database is loaded automatically).
procedure TfrmPe.SearchSignaturesClick(Sender: TObject);
const
  MaxShown = 40;
var
  LText, LList: string;
  LSignature: TPackerSignature;
  LTotal, LShown, I, LFixed: Integer;
begin
  if not FSignaturesLoaded then
  begin
    FSignatures := LoadAllPackerSignatures;
    FSignaturesLoaded := True;
  end;
  LText := '';
  if not LensInputQuery('Packer signatures', Format('%d signatures are loaded. Part of a name (empty: count only):',
    [Length(FSignatures)]), LText) then
    Exit;
  LText := Trim(LText);
  if LText = '' then
  begin
    Say(Format('%d packer signatures are loaded', [Length(FSignatures)]));
    Exit;
  end;
  LTotal := 0;
  LShown := 0;
  LList := '';
  for LSignature in FSignatures do
    if ContainsText(LSignature.Name, LText) then
    begin
      Inc(LTotal);
      if LShown < MaxShown then
      begin
        LFixed := 0;
        for I := 0 to High(LSignature.Pattern) do
          if not LSignature.Wildcard[I] then
            Inc(LFixed);
        LList := LList + Format('%s   (%d fixed bytes, %s)', [LSignature.Name, LFixed,
          IfThen(LSignature.EpOnly, 'at the entry point', 'near the entry point')]) + sLineBreak;
        Inc(LShown);
      end;
    end;
  if LTotal = 0 then
    Say('No signature matches "' + LText + '"')
  else
    LensMessageDlg(Format('%d signature(s) match "%s"%s:', [LTotal, LText,
      IfThen(LTotal > LShown, Format(', the first %d are shown', [LShown]), '')]) + sLineBreak + sLineBreak + LList,
      mtInformation, [mbOK], 0);
end;

// Files dropped onto the window open as tabs.
procedure TfrmPe.CreateWnd;
begin
  inherited;
  DragAcceptFiles(Handle, True);
end;

procedure TfrmPe.WMDropFiles(var Message: TWMDropFiles);
var
  LCount, I: Integer;
  LBuffer: array[0..MAX_PATH] of Char;
  LPaths: TArray<string>;
  LPath: string;
begin
  LCount := DragQueryFile(Message.Drop, $FFFFFFFF, nil, 0);
  SetLength(LPaths, LCount);
  for I := 0 to LCount - 1 do
  begin
    DragQueryFile(Message.Drop, I, LBuffer, Length(LBuffer));
    LPaths[I] := LBuffer;
  end;
  DragFinish(Message.Drop);
  Message.Result := 0;
  for LPath in LPaths do
    if FileExists(LPath) then
      ShowPeWindow(LPath);
end;

// ---------------------------------------------------------------- fill, resize, comments, strings

// Sets every selected byte of the hex view to one value (through the editor, so Undo works).
procedure TfrmPe.FillSelection(const AValue: Byte; const AText: string);
const
  MaxFill = 16 * 1024 * 1024;
var
  LStart, LCount: Int64;
  LBytes: TBytes;
begin
  if IsBusy then
    Exit;
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a file first (memory images cannot be edited)');
    Exit;
  end;
  if not HexEditor.HasSelection then
  begin
    Say('Select a range in the hex view first');
    Exit;
  end;
  LStart := HexEditor.SelectionStart;
  LCount := HexEditor.SelectionLength;
  if (LCount <= 0) or (LStart < 0) or (LStart + LCount > HexEditor.DataLength) then
    Exit;
  if LCount > MaxFill then
  begin
    Say('The selection is larger than 16 MB');
    Exit;
  end;
  SetLength(LBytes, LCount);
  FillChar(LBytes[0], LCount, AValue);
  if not WriteBytesAt(LStart, LBytes) then
  begin
    Say('The bytes could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(Format('%d byte(s) at 0x%x set to %s', [LCount, LStart, AText]));
end;

// The selected bytes (1 to 8) read as a little-endian number and followed as file offset (0), RVA (1) or VA (2).
procedure TfrmPe.HexFollow(const AMode: Integer);
var
  LCount, I: Integer;
  LBytes: TBytes;
  LValue: UInt64;
  LOffset: Int64;
  LKind: string;
begin
  if (FModel = nil) or not HexEditor.HasSelection then
  begin
    Say('Select 1 to 8 bytes in the hex view first');
    Exit;
  end;
  LCount := Integer(HexEditor.SelectionLength);
  if (LCount < 1) or (LCount > 8) then
  begin
    Say('Select 1 to 8 bytes: they are read as one little-endian value');
    Exit;
  end;
  LBytes := HexEditor.ReadBytes(HexEditor.SelectionStart, LCount);
  LValue := 0;
  for I := High(LBytes) downto 0 do
    LValue := (LValue shl 8) or LBytes[I];
  case AMode of
    0:
      begin
        LOffset := Int64(LValue);
        LKind := 'file offset';
      end;
    1:
      begin
        LOffset := FModel.RvaToOffset(LValue);
        LKind := 'RVA';
      end;
  else
    if LValue < FModel.ImageBase then
    begin
      Say(Format('0x%s is below the image base 0x%s', [IntToHex(LValue, 1), IntToHex(FModel.ImageBase, 1)]));
      Exit;
    end;
    LOffset := FModel.RvaToOffset(LValue - FModel.ImageBase);
    LKind := 'virtual address';
  end;
  if (LOffset < 0) or (LOffset >= HexEditor.DataLength) then
  begin
    Say(Format('0x%s as %s is not backed by data in this file', [IntToHex(LValue, 1), LKind]));
    Exit;
  end;
  BottomTabs.ActivePage := HexSheet;
  ShowRange(LOffset, 1);
  Say(Format('Followed 0x%s as %s to file offset 0x%x', [IntToHex(LValue, 1), LKind, LOffset]));
end;

// The .NET analysis runs in its own tool on the file on disk (it reads the file as data and never loads or runs it).
procedure TfrmPe.NetAnalysisClick(Sender: TObject);
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  ShowNetWindow(FModel.FileName);
end;

// Restore reads the file on disk (changes made here and not saved are not in it) and stages its own changes; it writes only new files.
procedure TfrmPe.RestoreClick(Sender: TObject);
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  if (FDocument <> nil) and FDocument.IsDirty then
    Say('Restore reads the file as it is on disk: the changes made here are not saved yet and are not in it');
  ShowRestoreWindow(FModel.FileName,
    procedure(const APath: string)
    begin
      ShowPeWindow(APath);
    end);
end;

// The Delphi analysis reads the file on disk as data (it never loads or runs it). A double click on a row with an address shows that address here.
procedure TfrmPe.DelphiAnalysisClick(Sender: TObject);
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  ShowDelphiWindow(FModel.FileName, InsightGoto);
end;

// Reads the script of a program that AutoIt compiled and shows it in a window of its own (read only; nothing is run).
procedure TfrmPe.AutoItScriptClick(Sender: TObject);
var
  LReason: string;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  if not ShowAutoItWindow(FModel.FileName, LReason) then
    Say(LReason);
end;

// Shows the routine at the selected place as Pascal-like text in a window of its own (read only; nothing is run). The place is the selected instruction of the
// Disassembly tab, otherwise the address that was disassembled last, otherwise the hex cursor; the window reads the file on the disk, so changes that are not
// saved yet are not in it.
procedure TfrmPe.PseudoClick(Sender: TObject);
var
  LMessage: string;
  LRow: Integer;
  LRva: Cardinal;
  LLine: TDisasmLine;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  LRva := 0;
  LRow := DisasmList.SelectedIndex;
  if (BottomTabs.ActivePage = DisasmSheet) and (LRow >= 0) and (LRow < FBinder.LineCount) then
  begin
    LLine := FBinder.LineAt(LRow);
    if (not LLine.IsData) and (LLine.Address >= FModel.ImageBase) and (LLine.Address - FModel.ImageBase <= High(Cardinal)) then
      LRva := Cardinal(LLine.Address - FModel.ImageBase);
  end;
  if (LRva = 0) and (FDisasmRva > 0) then
    LRva := Cardinal(FDisasmRva);
  if (LRva = 0) and not OffsetToRva(HexEditor.CursorPosition, LRva) then
    LRva := 0;
  if not ShowPseudoWindow(FModel.FileName, LRva, LMessage) then
    Say(LMessage);
end;

// Writes everything that NativeLens finds in the file as text into a folder, with the same steps as the headless NativeLens.Auto (the PE report, the Delphi analysis, the
// YARA rules, the hypotheses and the Pascal reading of all routines). The work runs in a thread; the file is only read.
procedure TfrmPe.ExportAnalysisClick(Sender: TObject);
var
  LFolder: string;
  LAlive: IAliveFlag;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  if not ChooseExportFolder(Self, ExtractFilePath(FModel.FileName), LFolder) then
    Exit;
  Say('Exporting the analysis to ' + LFolder + ' (in the background; a large program takes a minute)...');
  LAlive := FAlive;
  StartExportAnalysis(FModel.FileName, LFolder,
    procedure(const AOk: Boolean; const AText: string)
    var
      LMessage: string;
    begin
      if LAlive.IsAlive then
      begin
        Say(AText);
        if AOk and not ShowAnalysisWindow(LFolder, LMessage) then
          Say(LMessage);
      end;
    end);
end;

// The analysis into the folder of the program under the data folder and then the explorer for it. The analysis is the same as "Export the analysis" (no AI is started here).
procedure TfrmPe.AnalysisExplorerClick(Sender: TObject);
var
  LFolder: string;
  LAlive: IAliveFlag;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  LFolder := AnalysisFolderFor(FModel.FileName, FileSha256);
  Say('Analysing into ' + LFolder + ' (in the background; a large program takes a minute)...');
  LAlive := FAlive;
  StartExportAnalysis(FModel.FileName, LFolder,
    procedure(const AOk: Boolean; const AText: string)
    var
      LMessage: string;
    begin
      if not LAlive.IsAlive then
        Exit;
      Say(AText);
      if not ShowAnalysisWindow(LFolder, LMessage) then
        Say(LMessage);
    end);
end;

procedure TfrmPe.AnalysisOpenClick(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LMessage: string;
begin
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Options := [fdoPickFolders, fdoPathMustExist, fdoForceFileSystem];
    LDialog.Title := 'An analysis folder (written by NativeLens.Auto or "Export the analysis")';
    if not LDialog.Execute then
      Exit;
    if not ShowAnalysisWindow(LDialog.FileName, LMessage) then
      Say(LMessage);
  finally
    LDialog.Free;
  end;
end;

// The unpacked program as a file: the loader is interpreted (a made-up machine; nothing runs on the processor) in a thread, the result is saved where the person says and opens in a new PE window.
procedure TfrmPe.UnpackClick(Sender: TObject);
var
  LBytes: TBytes;
  LName: string;
  LAlive: IAliveFlag;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  LBytes := TFile.ReadAllBytes(FModel.FileName);
  LName := ChangeFileExt(FModel.FileName, '') + '.unpacked.bin';
  LAlive := FAlive;
  Say('Unpacking in the interpreter (in the background; nothing is started)...');
  TThread.CreateAnonymousThread(
    procedure
    var
      LPe: TBytes;
      LNote: string;
      LOk: Boolean;
    begin
      LOk := False;
      try
        LOk := EmuUnpackToFile(LBytes, LPe, LNote);
      except
        on E: Exception do
          LNote := E.ClassName + ': ' + E.Message;
      end;
      TThread.Queue(nil,
        procedure
        var
          LDialog: TLensSaveDialog;
        begin
          if not LAlive.IsAlive then
            Exit;
          if not LOk then
          begin
            Say('Not unpacked: ' + LNote);
            Exit;
          end;
          LDialog := TLensSaveDialog.Create(Self);
          try
            LDialog.Filter := 'Program file (*.bin)|*.bin|All files|*.*';
            LDialog.DefaultExt := 'bin';
            LDialog.FileName := ExtractFileName(LName);
            LDialog.InitialDir := ExtractFilePath(LName);
            LDialog.Options := LDialog.Options + [ofOverwritePrompt];
            if not LDialog.Execute then
            begin
              Say('Unpacked, not saved: ' + LNote);
              Exit;
            end;
            TFile.WriteAllBytes(LDialog.FileName, LPe);
            Say('Saved ' + LDialog.FileName + ': ' + LNote);
            ShowPeWindow(LDialog.FileName);
          finally
            LDialog.Free;
          end;
        end);
    end).Start;
end;

// Puts the SHA-256 of the file on the clipboard.
procedure TfrmPe.HashCopyClick(Sender: TObject);
var
  LHash: string;
begin
  LHash := FileSha256;
  if LHash = '' then
  begin
    Say('Open a file first');
    Exit;
  end;
  Clipboard.AsText := LHash;
  Say('SHA-256 copied: ' + LHash);
end;

// Opens the page of VirusTotal for the SHA-256 of the file in the browser. Only the hash is in the address; the file is not sent, and nothing happens until this command is used.
procedure TfrmPe.VirusTotalClick(Sender: TObject);
var
  LHash: string;
begin
  LHash := LowerCase(FileSha256);
  if LHash = '' then
  begin
    Say('Open a file first');
    Exit;
  end;
  ShellExecute(0, 'open', PChar('https://www.virustotal.com/gui/file/' + LHash), nil, nil, SW_SHOWNORMAL);
  Say('VirusTotal opened for ' + LHash + ' (only the hash is sent; the page says "not found" when nobody has uploaded the file)');
end;

// Scans the file with the YARA rules of a folder (libyara.dll) and shows the rules that matched; the file is only read.
procedure TfrmPe.YaraClick(Sender: TObject);
var
  LMessage: string;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  if not ShowYaraWindow(FModel.FileName, LMessage) then
    Say(LMessage);
end;

// Puts the script of an AutoIt program on the clipboard without a window.
procedure TfrmPe.AutoItCopyClick(Sender: TObject);
var
  LMessage: string;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  CopyAutoItScript(FModel.FileName, False, LMessage);
  Say(LMessage);
end;

// The same with a short introduction and a code block, ready to paste into an AI chat. Nothing is sent: the text only goes to the clipboard.
procedure TfrmPe.AutoItChatClick(Sender: TObject);
var
  LMessage: string;
begin
  if (FModel = nil) or (FModel.FileName = '') or not FileExists(FModel.FileName) then
  begin
    Say('Open a file from disk first');
    Exit;
  end;
  CopyAutoItScript(FModel.FileName, True, LMessage);
  Say(LMessage);
end;

// Asks for an RVA (the selected bytes are the suggestion) and says whether its bytes come from the headers, the raw
// data of a section, a zero filled tail or nowhere; overlapping sections are listed as ambiguous.
procedure TfrmPe.HexProvenanceClick(Sender: TObject);
var
  LText: string;
  LRva: UInt64;
  LProvenance: TProvenance;
  LBytes: TBytes;
  I: Integer;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a PE file first');
    Exit;
  end;
  LText := '0x1000';
  if HexEditor.HasSelection and (HexEditor.SelectionLength >= 1) and (HexEditor.SelectionLength <= 8) then
  begin
    LBytes := HexEditor.ReadBytes(HexEditor.SelectionStart, Integer(HexEditor.SelectionLength));
    LRva := 0;
    for I := High(LBytes) downto 0 do
      LRva := (LRva shl 8) or LBytes[I];
    LText := '0x' + IntToHex(LRva, 1);
  end;
  if not LensInputQuery('Origin of the bytes', 'RVA (hex or decimal):', LText) then
    Exit;
  LText := Trim(LText);
  if SameText(Copy(LText, 1, 2), '0x') then
    LText := '$' + Copy(LText, 3, MaxInt);
  if not TryStrToUInt64(LText, LRva) then
  begin
    Say('That is not a number');
    Exit;
  end;
  if not ExplainRva(HexEditor.ReadAllBytes, LRva, LProvenance) then
  begin
    Say('The bytes in the editor are not a PE file');
    Exit;
  end;
  if LProvenance.FileOffset >= 0 then
  begin
    BottomTabs.ActivePage := HexSheet;
    ShowRange(LProvenance.FileOffset, 1);
  end;
  LensMessageDlg(LProvenance.Text, mtInformation, [mbOK], 0);
end;

procedure TfrmPe.HexFollowOffsetClick(Sender: TObject);
begin
  HexFollow(0);
end;

procedure TfrmPe.HexFollowRvaClick(Sender: TObject);
begin
  HexFollow(1);
end;

procedure TfrmPe.HexFollowVaClick(Sender: TObject);
begin
  HexFollow(2);
end;

// Writes the clipboard over the selection (from its first byte): hex bytes like "48 83 EC 28" (also 0x and commas),
// otherwise the text as it is.
procedure TfrmPe.HexPasteClick(Sender: TObject);
const
  MaxPaste = 16 * 1024 * 1024;
var
  LText, LClean: string;
  LBytes: TBytes;
  LHex: Boolean;
  I: Integer;
begin
  if IsBusy then
    Exit;
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a file first (memory images cannot be edited)');
    Exit;
  end;
  if not HexEditor.HasSelection then
  begin
    Say('Select where the bytes go in the hex view first');
    Exit;
  end;
  if not Clipboard.HasFormat(CF_UNICODETEXT) then
  begin
    Say('The clipboard holds no text');
    Exit;
  end;
  LText := Clipboard.AsText;
  LClean := StringReplace(StringReplace(StringReplace(LText, '0x', '', [rfReplaceAll, rfIgnoreCase]), ',', ' ', [rfReplaceAll]),
    #9, ' ', [rfReplaceAll]);
  LClean := StringReplace(StringReplace(StringReplace(LClean, ' ', '', [rfReplaceAll]), #13, '', [rfReplaceAll]), #10, '', [rfReplaceAll]);
  LHex := (LClean <> '') and (Length(LClean) mod 2 = 0);
  for I := 1 to Length(LClean) do
    if not CharInSet(LClean[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
    begin
      LHex := False;
      Break;
    end;
  if LHex then
  begin
    SetLength(LBytes, Length(LClean) div 2);
    for I := 0 to High(LBytes) do
      LBytes[I] := StrToInt('$' + Copy(LClean, I * 2 + 1, 2));
  end
  else
    LBytes := TEncoding.ANSI.GetBytes(LText);
  if (Length(LBytes) = 0) or (Length(LBytes) > MaxPaste) then
  begin
    Say('Nothing to paste (or more than 16 MB)');
    Exit;
  end;
  if HexEditor.SelectionStart + Length(LBytes) > HexEditor.DataLength then
  begin
    Say('The pasted bytes would reach beyond the end of the file');
    Exit;
  end;
  if not WriteBytesAt(HexEditor.SelectionStart, LBytes) then
  begin
    Say('The bytes could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(Format('%d byte(s) pasted at 0x%x (%s)', [Length(LBytes), HexEditor.SelectionStart, IfThen(LHex, 'as hex bytes', 'as text')]));
end;

procedure TfrmPe.HexCopyHexClick(Sender: TObject);
const
  MaxCopy = 1024 * 1024;
var
  LBytes: TBytes;
  LText: TStringBuilder;
  I: Integer;
begin
  if not HexEditor.HasSelection then
  begin
    Say('Select a range in the hex view first');
    Exit;
  end;
  if HexEditor.SelectionLength > MaxCopy then
  begin
    Say('The selection is larger than 1 MB');
    Exit;
  end;
  LBytes := HexEditor.ReadBytes(HexEditor.SelectionStart, Integer(HexEditor.SelectionLength));
  LText := TStringBuilder.Create;
  try
    for I := 0 to High(LBytes) do
      LText.Append(IfThen(I > 0, ' ', '')).Append(IntToHex(LBytes[I], 2));
    Clipboard.AsText := LText.ToString;
  finally
    LText.Free;
  end;
  Say(Format('%d byte(s) copied as hex text', [Length(LBytes)]));
end;

procedure TfrmPe.HexFillClick(Sender: TObject);
var
  LText: string;
  LValue: Integer;
begin
  if not HexEditor.HasSelection then
  begin
    Say('Select a range in the hex view first');
    Exit;
  end;
  LText := '00';
  if not LensInputQuery('Fill the selection', Format('Byte value (hex) for the %d selected byte(s):',
    [HexEditor.SelectionLength]), LText) then
    Exit;
  if not TryStrToInt('$' + StringReplace(Trim(LText), '0x', '', [rfIgnoreCase]), LValue) or (LValue < 0) or (LValue > 255) then
  begin
    Say('Enter a hexadecimal value between 00 and FF');
    Exit;
  end;
  FillSelection(Byte(LValue), '0x' + IntToHex(LValue, 2));
end;

procedure TfrmPe.HexNopClick(Sender: TObject);
begin
  FillSelection($90, 'NOP (0x90)');
end;

// A number typed as decimal, 0x... or $... (-1 when it is none).
function ParseNumber(const AText: string): Int64;
var
  LText: string;
begin
  LText := Trim(AText);
  if StartsText('0x', LText) then
    LText := '$' + Copy(LText, 3, MaxInt);
  if not TryStrToInt64(LText, Result) then
    Result := -1;
end;

procedure TfrmPe.ApplyResize(const AOld, ANew: TBytes; const AMessage, AFailed: string);
begin
  if IsBusy then
    Exit;
  if not ApplyImage(AOld, ANew) then
  begin
    Say(AFailed);
    Exit;
  end;
  ReparseClick(nil);
  Say(AMessage);
end;

procedure TfrmPe.ResizeFileClick(Sender: TObject);
var
  LText: string;
  LSize: Int64;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be resized)');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  LText := IntToStr(Length(LBytes));
  if not LensInputQuery('File size', Format('New size in bytes (decimal, or hex like 0x1F000). The file has %d bytes (0x%x):',
    [Length(LBytes), Length(LBytes)]), LText) then
    Exit;
  LSize := ParseNumber(LText);
  if LSize < 0 then
  begin
    Say('That is not a number');
    Exit;
  end;
  if not ResizeImageFile(LBytes, LSize, LResult, LMessage) then
  begin
    Say('Not resized: ' + LMessage);
    Exit;
  end;
  if (LSize < Length(LBytes)) and (LensMessageDlg(Format('Cut %d byte(s) off the end of the file?', [Length(LBytes) - LSize]),
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
    Exit;
  ApplyResize(LBytes, LResult, LMessage, 'The new size could not be applied');
end;

procedure TfrmPe.FitFileClick(Sender: TObject);
var
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be resized)');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not FitImageToSections(LBytes, LResult, LMessage) then
  begin
    Say('Not resized: ' + LMessage);
    Exit;
  end;
  ApplyResize(LBytes, LResult, LMessage, 'The new size could not be applied');
end;

procedure TfrmPe.VirtualRawClick(Sender: TObject);
var
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  if LensMessageDlg('Use the virtual section layout as the raw layout? This only fits a file that is a dump in the ' +
    'mapped format. Changing the layout may corrupt any other file.', mtWarning, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  LBytes := HexEditor.ReadAllBytes;
  if not VirtualLayoutAsRaw(LBytes, LResult, LMessage) then
  begin
    Say('Not changed: ' + LMessage);
    Exit;
  end;
  ApplyResize(LBytes, LResult, LMessage, 'The new layout could not be applied');
end;

procedure TfrmPe.UnbindImportsClick(Sender: TObject);
var
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not UnbindImportsInImage(LBytes, LResult, LMessage) then
  begin
    Say('Not unbound: ' + LMessage);
    Exit;
  end;
  ApplyResize(LBytes, LResult, LMessage, 'The change could not be applied');
end;

// Lists what looks wrong in the headers; the fixable values are written as ordinary edits (undo and the Changes tab
// work as usual), the rest is only reported.
procedure TfrmPe.RepairHeadersClick(Sender: TObject);
var
  LBytes: TBytes;
  LFindings: TArray<TRepairFinding>;
  LFinding: TRepairFinding;
  LText: string;
  LFixable, LApplied: Integer;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a PE file first (memory images are not checked)');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  LFindings := FindHeaderProblems(LBytes) + FindExtraProblems(LBytes);
  if Length(LFindings) = 0 then
  begin
    Say('The headers look fine: nothing to repair');
    Exit;
  end;
  LFixable := 0;
  for LFinding in LFindings do
  begin
    if LFinding.Fixable then
    begin
      Inc(LFixable);
      LText := LText + 'fix:   ' + LFinding.Text + sLineBreak;
    end
    else
      LText := LText + 'note:  ' + LFinding.Text + sLineBreak;
  end;
  if LFixable = 0 then
  begin
    LensMessageDlg('Nothing can be repaired safely, but these things look wrong:' + sLineBreak + sLineBreak + LText,
      mtInformation, [mbOK], 0);
    Exit;
  end;
  if LensMessageDlg(Format('%d value(s) can be repaired:', [LFixable]) + sLineBreak + sLineBreak + LText + sLineBreak +
    'Write the fixes (they are not saved to the file yet and can be undone)?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  LApplied := 0;
  HexEditor.BeginUndoGroup;
  try
    for LFinding in LFindings do
      if LFinding.Fixable and WriteBytesAt(LFinding.Offset, LFinding.Bytes) then
        Inc(LApplied);
  finally
    HexEditor.EndUndoGroup;
  end;
  ReparseClick(nil);
  Say(Format('%d value(s) repaired (not saved yet)', [LApplied]));
end;

procedure TfrmPe.ExtendLastSectionClick(Sender: TObject);
var
  LText: string;
  LSize: Int64;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first');
    Exit;
  end;
  LText := '1000';
  if not LensInputQuery('Extend the last section', 'Bytes to add (decimal, or hex like 0x1000; rounded up to the file alignment):',
    LText) then
    Exit;
  LSize := ParseNumber(LText);
  if (LSize <= 0) or (LSize > $40000000) then
  begin
    Say('Enter a number of bytes between 1 and 1 GB');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not ExtendLastSectionInImage(LBytes, Cardinal(LSize), LResult, LMessage) then
  begin
    Say('Not extended: ' + LMessage);
    Exit;
  end;
  ApplyResize(LBytes, LResult, LMessage, 'The change could not be applied');
end;

// ---- comments tab

// the tooltip of a byte in the hex pane: offset, value, RVA/VA/section and the comment of the place
procedure TfrmPe.ByteTooltip(Sender: TObject; const AOffset: Int64; const AValue: Byte; var AText: string; var ACancel: Boolean);
var
  LRva: Cardinal;
  LSection, LComment: string;
  I, K: Integer;
  LBits: string;
begin
  LBits := '';
  for K := 7 downto 0 do
    LBits := LBits + IntToStr((AValue shr K) and 1);
  AText := Format('0x%s (%d)   byte 0x%.2X = %d = %s b', [IntToHex(AOffset, 8), AOffset, AValue, AValue, LBits]);
  if (AValue >= 32) and (AValue <= 126) then
    AText := AText + '   char "' + Char(AValue) + '"';
  if (FModel <> nil) and OffsetToRva(AOffset, LRva) then
  begin
    LSection := 'headers';
    for I := 0 to High(FModel.Sections) do
      if (AOffset >= FModel.Sections[I].RawPointer) and (AOffset < Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize) then
        LSection := FModel.Sections[I].Name;
    AText := AText + sLineBreak + Format('RVA 0x%x   VA 0x%x   %s', [LRva, FModel.ImageBase + LRva, LSection]);
  end;
  if (FComments <> nil) and FComments.TryGetValue(AOffset, LComment) then
    AText := AText + sLineBreak + 'Comment: ' + LComment;
end;

function TfrmPe.OffsetToRvaText(const AOffset: Int64): string;
var
  I: Integer;
begin
  Result := '';
  if FModel = nil then
    Exit;
  for I := 0 to High(FModel.Sections) do
    if (AOffset >= FModel.Sections[I].RawPointer) and
      (AOffset < Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize) then
      Exit('0x' + IntToHex(Int64(FModel.Sections[I].VirtualAddress) + AOffset - FModel.Sections[I].RawPointer, 8));
  if AOffset < FModel.SizeOfHeaders then
    Result := '0x' + IntToHex(AOffset, 8);
end;

procedure TfrmPe.CommentsRefresh;
var
  LPair: TPair<Int64, string>;
  LList: TList<TCommentRow>;
  LRow: TCommentRow;
begin
  LList := TList<TCommentRow>.Create;
  try
    for LPair in FComments do
    begin
      LRow.Offset := LPair.Key;
      LRow.Text := LPair.Value;
      LList.Add(LRow);
    end;
    LList.Sort(TComparer<TCommentRow>.Construct(
      function(const A, B: TCommentRow): Integer
      begin
        Result := TComparer<Int64>.Default.Compare(A.Offset, B.Offset);
      end));
    FCommentRows := LList.ToArray;
  finally
    LList.Free;
  end;
  CommentList.ItemCount := Length(FCommentRows);
  CommentList.RefreshData;
  if Length(FCommentRows) = 0 then
  begin
    CommentsSheet.Caption := 'Comments';
    CommentInfoLabel.Caption := 'No comments yet. Right-click a field in the structure list and choose Comment...';
  end
  else
  begin
    CommentsSheet.Caption := Format('Comments (%d)', [Length(FCommentRows)]);
    CommentInfoLabel.Caption := Format('%d comment(s), stored per file in pe-comments.ini', [Length(FCommentRows)]);
  end;
end;

procedure TfrmPe.CommentGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FCommentRows)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FCommentRows[ARowIndex].Offset, 8);
    1: AText := OffsetToRvaText(FCommentRows[ARowIndex].Offset);
    2: AText := WhereText(FCommentRows[ARowIndex].Offset);
    3: AText := FCommentRows[ARowIndex].Text;
  end;
end;

procedure TfrmPe.CommentGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmPe.CommentSelectionChanged(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := CommentList.SelectedIndex;
  if (LRow >= 0) and (LRow < Length(FCommentRows)) then
    ShowRange(FCommentRows[LRow].Offset, 1);
end;

procedure TfrmPe.CommentRemoveClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := CommentList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FCommentRows)) then
  begin
    Say('Select a comment in the list first');
    Exit;
  end;
  FComments.Remove(FCommentRows[LRow].Offset);
  SaveComments;
  CommentsRefresh;
  FieldList.RefreshData;
  Say('Comment removed');
end;

function TfrmPe.CommentsText: string;
var
  LBuilder: TStringBuilder;
  I: Integer;
begin
  LBuilder := TStringBuilder.Create;
  try
    for I := 0 to High(FCommentRows) do
      LBuilder.AppendLine(Format('0x%.8x'#9'%s'#9'%s'#9'%s', [FCommentRows[I].Offset,
        OffsetToRvaText(FCommentRows[I].Offset), WhereText(FCommentRows[I].Offset), FCommentRows[I].Text]));
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

procedure TfrmPe.CommentCopyClick(Sender: TObject);
begin
  if Length(FCommentRows) = 0 then
  begin
    Say('There are no comments to copy');
    Exit;
  end;
  Clipboard.AsText := CommentsText;
  Say(Format('%d comment(s) copied', [Length(FCommentRows)]));
end;

function TfrmPe.FileSha256: string;
var
  LHash: THashSHA2;
begin
  Result := '';
  if (FModel = nil) or (Length(FModel.Bytes) = 0) then
    Exit;
  LHash := THashSHA2.Create(SHA256);
  LHash.Update(FModel.Bytes, Length(FModel.Bytes));
  Result := LHash.HashAsString;
end;

// Comments and the bookmarks you set (not the temporary ones of the Differences tab) as a JSON file.
procedure TfrmPe.CommentSaveClick(Sender: TObject);
var
  LTags: TTagSet;
  LItem: TTagItem;
  LBookmark: THexBookmark;
  I: Integer;
  LRva: Cardinal;
begin
  if FModel = nil then
    Exit;
  LTags := Default(TTagSet);
  LTags.FileName := ExtractFileName(FModel.FileName);
  LTags.Sha256 := FileSha256;
  for I := 0 to High(FCommentRows) do
  begin
    LItem.Offset := FCommentRows[I].Offset;
    if OffsetToRva(LItem.Offset, LRva) then
      LItem.Rva := LRva
    else
      LItem.Rva := -1;
    LItem.Text := FCommentRows[I].Text;
    LTags.Comments := LTags.Comments + [LItem];
  end;
  for LBookmark in HexEditor.Bookmarks.Values do
  begin
    if LBookmark.Name.StartsWith('[') then
      Continue;
    LItem.Offset := LBookmark.Offset;
    if OffsetToRva(LItem.Offset, LRva) then
      LItem.Rva := LRva
    else
      LItem.Rva := -1;
    LItem.Text := LBookmark.Name;
    LTags.Bookmarks := LTags.Bookmarks + [LItem];
  end;
  if (Length(LTags.Comments) = 0) and (Length(LTags.Bookmarks) = 0) then
  begin
    Say('There are no comments or bookmarks to export');
    Exit;
  end;
  PeSaveDialog.FileName := ChangeFileExt(ExtractFileName(FModel.FileName), '') + '.tags.json';
  PeSaveDialog.Filter := 'JSON file|*.json|All files|*.*';
  PeSaveDialog.DefaultExt := 'json';
  try
    if not PeSaveDialog.Execute then
      Exit;
    TFile.WriteAllText(PeSaveDialog.FileName, TagsToJson(LTags), TUTF8Encoding.Create(False));
    Say(Format('%d comment(s) and %d bookmark(s) saved to %s', [Length(LTags.Comments), Length(LTags.Bookmarks),
      PeSaveDialog.FileName]));
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
end;

// Loads a tags file: the same file by offset, another build of it by RVA (items that do not map are skipped).
procedure TfrmPe.CommentLoadClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LTags: TTagSet;
  LError: string;
  LSame: Boolean;
  LItem: TTagItem;
  LOffset: Int64;
  LComments, LBookmarks, LSkipped: Integer;

  function Resolve(const AItem: TTagItem; out AOffset: Int64): Boolean;
  begin
    if LSame then
    begin
      AOffset := AItem.Offset;
      Exit(AOffset < Length(FModel.Bytes));
    end;
    AOffset := -1;
    if AItem.Rva >= 0 then
      AOffset := FModel.RvaToOffset(AItem.Rva);
    Result := AOffset >= 0;
  end;

begin
  if (FModel = nil) or FModel.Mapped or not FModel.Valid then
  begin
    Say('Open a PE file first');
    Exit;
  end;
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Filter := 'JSON file|*.json|All files|*.*';
    LDialog.Title := 'Load comments and bookmarks';
    if not LDialog.Execute then
      Exit;
    if not TagsFromJson(TFile.ReadAllText(LDialog.FileName, TEncoding.UTF8), LTags, LError) then
    begin
      Say(LError);
      Exit;
    end;
  finally
    LDialog.Free;
  end;
  LSame := (LTags.Sha256 = '') or SameText(LTags.Sha256, FileSha256);
  LComments := 0;
  LBookmarks := 0;
  LSkipped := 0;
  for LItem in LTags.Comments do
    if Resolve(LItem, LOffset) then
    begin
      FComments.AddOrSetValue(LOffset, LItem.Text);
      Inc(LComments);
    end
    else
      Inc(LSkipped);
  for LItem in LTags.Bookmarks do
    if Resolve(LItem, LOffset) then
    begin
      AddBookmark(LOffset, LItem.Text, psInfo);
      Inc(LBookmarks);
    end
    else
      Inc(LSkipped);
  SaveComments;
  CommentsRefresh;
  Say(Format('%d comment(s) and %d bookmark(s) loaded%s%s', [LComments, LBookmarks,
    IfThen(LSame, '', ' (another build of the file: matched by RVA)'),
    IfThen(LSkipped > 0, Format(', %d skipped (not inside this file)', [LSkipped]), '')]));
end;

procedure TfrmPe.StringOptionChanged(Sender: TObject);
begin
  ApplyStringFilter;
end;

// Applies the text filter, the case and expression switches and the type to the strings found in the file.
procedure TfrmPe.ApplyStringFilter;
var
  I: Integer;
  LRegex: TRegEx;
  LUseRegex, LBad, LMatch: Boolean;
  LOptions: TRegExOptions;
begin
  FStringView.Clear;
  LUseRegex := StringRegexCheck.Checked and (FStringFilter <> '');
  LBad := False;
  if LUseRegex then
    try
      LOptions := [];
      if not StringCaseCheck.Checked then
        LOptions := [roIgnoreCase];
      LRegex := TRegEx.Create(FStringFilter, LOptions);
      LRegex.IsMatch('');
    except
      LBad := True;
      LUseRegex := False;
    end;
  for I := 0 to High(FStrings) do
  begin
    case StringTypeCombo.ItemIndex of
      1: if FStrings[I].Unicode then Continue;
      2: if not FStrings[I].Unicode then Continue;
    end;
    if (FStringFilter = '') or LBad then
      LMatch := True
    else if LUseRegex then
    begin
      try
        LMatch := LRegex.IsMatch(FStrings[I].Text);
      except
        LMatch := False;
      end;
    end
    else if StringCaseCheck.Checked then
      LMatch := Pos(FStringFilter, FStrings[I].Text) > 0
    else
      LMatch := ContainsText(FStrings[I].Text, FStringFilter);
    if LMatch then
      FStringView.Add(I);
  end;
  StringList.ItemCount := FStringView.Count;
  StringList.RefreshData;
  StringsSheet.Caption := Format('Strings (%d)', [Length(FStrings)]);
  if LBad then
    StringInfoLabel.Caption := 'The regular expression is not valid; all strings are shown'
  else
    StringInfoLabel.Caption := Format('%d of %d string(s) shown', [FStringView.Count, Length(FStrings)]);
end;

// Applies a patch file saved with 'Save patch...' through the editor, so Undo and the Changes list work.
procedure TfrmPe.ChangeLoadPatchClick(Sender: TObject);
var
  LPatch: THexPatchFile;
  LCount: Integer;
  LFilter, LJson, LAsk: string;
  LChosen: Boolean;
  LDisk: TBytes;
  LPreview: TPatchPreview;
  LType: TMsgDlgType;
  LDefault: TMsgDlgBtn;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) then
  begin
    Say('Open a PE file first (memory images cannot be patched)');
    Exit;
  end;
  LFilter := PeOpenDialog.Filter;
  PeOpenDialog.Filter := 'Patch file|*.json|All files|*.*';
  try
    LChosen := PeOpenDialog.Execute;
  finally
    PeOpenDialog.Filter := LFilter;
  end;
  if not LChosen then
    Exit;
  try
    LJson := TFile.ReadAllText(PeOpenDialog.FileName, TEncoding.UTF8);
    LPatch := THexPatchSerializer.FromJson(LJson);
  except
    on E: Exception do
    begin
      Say('That is not a patch file: ' + E.Message);
      Exit;
    end;
  end;
  try
    LCount := LPatch.Operations.Count;
    // the file the patch is meant for is the one on disk; the bytes it is applied to are those in the editor
    if FileExists(FModel.FileName) then
      LDisk := TFile.ReadAllBytes(FModel.FileName)
    else
      LDisk := HexEditor.ReadAllBytes;
    LPreview := PreviewPatch(LJson, LPatch, LDisk, HexEditor.ReadAllBytes);
    if LPreview.Fits then
    begin
      LAsk := LPreview.Text + sLineBreak + sLineBreak + 'Apply the patch?';
      LType := mtConfirmation;
      LDefault := mbYes;
    end
    else
    begin
      LAsk := LPreview.Text + sLineBreak + sLineBreak + 'Apply it anyway?';
      LType := mtWarning;
      LDefault := mbNo;
    end;
    if LensMessageDlg(LAsk, LType, [mbYes, mbNo], 0, LDefault) <> mrYes then
      Exit;
    HexEditor.ApplyPatch(LPatch);
  finally
    LPatch.Free;
  end;
  ReparseClick(nil);
  ChangesRefresh;
  Say(Format('Patch applied (%d operation(s))', [LCount]));
end;

// Lists the differences between the image in memory and the file on disk and marks
// the start and end of every range in the hex view.
procedure TfrmPe.FillDiffs;
var
  I: Integer;
  LDiff: TPeDiff;
begin
  DiffRefilter;
  HexEditor.Bookmarks.Clear;
  for I := 0 to Min(High(FDiffs.Diffs), 299) do
  begin
    LDiff := FDiffs.Diffs[I];
    if LDiff.DiffClass = pdWritableData then
      Continue;
    AddBookmark(LDiff.Rva, Format('[begin %d] %s: %s', [I + 1, LDiff.Section, LDiff.Text]), LDiff.Severity);
    if LDiff.Size > 1 then
      AddBookmark(Int64(LDiff.Rva) + LDiff.Size - 1, Format('[end %d] %d bytes', [I + 1, LDiff.Size]),
        LDiff.Severity);
  end;
  HexEditor.Invalidate;
  MapRefresh;
end;

procedure TfrmPe.DiffGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < FDiffView.Count) then
    case FDiffs.Diffs[FDiffView[AIndex]].Severity of
      psSuspicious:
        begin
          AItem.StatusColor := TColor($003C3CE0);
          AItem.AccentColor := TColor($003C3CE0);
        end;
      psWarning:
        begin
          AItem.StatusColor := TColor($0000A5FF);
          AItem.AccentColor := TColor($0000A5FF);
        end;
    end;
end;

procedure TfrmPe.DiffGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= FDiffView.Count) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FDiffs.Diffs[FDiffView[ARowIndex]].Rva, 8);
    1: AText := IntToStr(FDiffs.Diffs[FDiffView[ARowIndex]].Size);
    2: AText := FDiffs.Diffs[FDiffView[ARowIndex]].Section;
    3: AText := FDiffs.Diffs[FDiffView[ARowIndex]].Text;
  end;
end;

procedure TfrmPe.DiffSelectionChanged(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := DiffList.SelectedIndex;
  if (LRow < 0) or (LRow >= FDiffView.Count) then
    Exit;
  ShowRange(FDiffs.Diffs[FDiffView[LRow]].Rva, FDiffs.Diffs[FDiffView[LRow]].Size);
end;

procedure TfrmPe.ShowPreview;
var
  LData: TBytes;
begin
  if (FNode <> nil) and (FNode.Kind <> 0) and (FNode.RangeOffset >= 0) and (FNode.RangeSize > 0) and
    (FNode.RangeOffset + FNode.RangeSize <= Length(FModel.Bytes)) then
  begin
    SetLength(LData, FNode.RangeSize);
    Move(FModel.Bytes[FNode.RangeOffset], LData[0], FNode.RangeSize);
    PreviewBox.Text := BuildResourcePreview(FNode.Kind, LData);
    PreviewImagePanel.Visible := (FNode.Kind in [2, 3, 14]) and LoadResourcePicture(FModel, FNode.Kind, LData,
      PreviewImage.Picture);
    if PreviewImagePanel.Visible then
      PreviewImage.Stretch := (PreviewImage.Picture.Width > PreviewImage.Width) or
        (PreviewImage.Picture.Height > PreviewImage.Height);
    BottomTabs.ActivePage := PreviewSheet;
  end
  else if BottomTabs.ActivePage = PreviewSheet then
    BottomTabs.ActivePage := HexSheet;
end;

function TfrmPe.LoadMemoryImage(const APid: Cardinal; const ABase: UInt64; const ADiskPath,
  ATitle, AIdentityKey: string): Boolean;
const
  MaxImage = 512 * 1024 * 1024;
var
  LHeaderSource, LSource: TProcessMemorySource;
  LHead, LBytes: TBytes;
  LPe: Cardinal;
  LSize: Int64;
  LModel: TPeModel;
begin
  Result := False;
  try
    SetLength(LHead, 4096);
    LHeaderSource := TProcessMemorySource.Create(APid, ABase, 4096);
    try
      LHeaderSource.Read(0, LHead, 4096);
    finally
      LHeaderSource.Free;
    end;
    if PWord(@LHead[0])^ <> $5A4D then
    begin
      SummaryLabel.Caption := 'There is no PE header at this address';
      Exit;
    end;
    LPe := PCardinal(@LHead[60])^;
    if LPe + 24 + 60 > 4096 then
    begin
      SummaryLabel.Caption := 'The PE header lies outside the first page';
      Exit;
    end;
    LSize := PCardinal(@LHead[LPe + 24 + 56])^;
    if (LSize < 4096) or (LSize > MaxImage) then
    begin
      SummaryLabel.Caption := 'The image size in the header is not plausible';
      Exit;
    end;
    SetLength(LBytes, LSize);
    LSource := TProcessMemorySource.Create(APid, ABase, LSize);
    try
      LSource.Read(0, LBytes, Integer(LSize));
    finally
      LSource.Free;
    end;
    HexEditor.LoadFromDataSource(TProcessMemorySource.Create(APid, ABase, LSize));
  except
    on E: Exception do
    begin
      SummaryLabel.Caption := 'Cannot read the process memory: ' + E.Message;
      Exit;
    end;
  end;
  LModel := ParsePeModel(LBytes, True, ATitle);
  ReleaseModel;
  FileTabs.Visible := False;
  FModel := LModel;
  if not FSignaturesLoaded then
  begin
    FSignatures := LoadAllPackerSignatures;
    FSignaturesLoaded := True;
  end;
  if FModel.Valid then
    MatchPackers(FSignatures, FModel.Bytes, FModel.EntryPointRva, FModel.Packers);
    AddStructurePackers(FModel);
  PePathBox.Text := ADiskPath;
  FDocument := nil;
  FDocumentRef := nil;
  FBaseCaption := 'PE (memory) - ' + ATitle;
  Caption := FBaseCaption;
  if (ADiskPath <> '') and FileExists(ADiskPath) then
    try
      FDisk := LoadPeModel(ADiskPath);
      FDiffs := ComparePeImages(FDisk, FModel);
      if (AIdentityKey <> '') and (FDiffs.VerdictSeverity = psSuspicious) then
        EvidenceStore.Add(AIdentityKey, 'image-diff', hsHigh, 50, 'Image compare: ' + FDiffs.Verdict);
    except
      on E: Exception do
        FDiffs.Verdict := 'The file on disk could not be compared: ' + E.Message;
    end
  else
    FDiffs.Verdict := 'No file on disk to compare with';
  RebuildTree;
  RebuildStrings;
  FillDiffs;
  ShowSummary;
  if FDiffs.Verdict <> '' then
    SummaryLabel.Caption := FDiffs.Verdict;
  if Length(FDiffs.Diffs) > 0 then
    BottomTabs.ActivePage := DiffSheet;
  Result := True;
end;

procedure TfrmPe.PopulateTree(const ANode: TPeNode; const AParent: TTreeNode);
var
  LTreeNode: TTreeNode;
  LChild: TPeNode;
begin
  LTreeNode := StructureTree.Items.AddChildObject(AParent, ANode.Title + IfThen(ANode.Alias <> '', '   = ' + ANode.Alias, ''), ANode);
  if LTreeNode is TThemedTreeNode then
    case ANode.Severity of
      psWarning: TThemedTreeNode(LTreeNode).StatusColor := TColor($0000A5FF);
      psSuspicious: TThemedTreeNode(LTreeNode).StatusColor := TColor($003C3CE0);
      psInfo: TThemedTreeNode(LTreeNode).StatusColor := TColor($00C89650);
    end;
  for LChild in ANode.Children do
    PopulateTree(LChild, LTreeNode);
end;

// Adds packers known by their section names (before the signature matches, which are less specific).
procedure TfrmPe.AddStructurePackers(const AModel: TPeModel);
var
  LNames: TArray<string>;
  LFound: TArray<string>;
  I: Integer;
  LEngine: TDieResult;
  LItem: TDieItem;
begin
  if (AModel = nil) or not AModel.Valid then
    Exit;
  SetLength(LNames, Length(AModel.Sections));
  for I := 0 to High(AModel.Sections) do
    LNames[I] := AModel.Sections[I].Name;
  LFound := DetectPackersByStructure(LNames, AModel.Bytes);
  for I := High(LFound) downto 0 do
    if AModel.Packers.IndexOf(LFound[I]) < 0 then
      AModel.Packers.Insert(0, LFound[I]);
  // packers the engine already found for this file (after a re-parse the model starts empty)
  if (not AModel.Mapped) and DieCachedFile(AModel.FileName, LEngine) and LEngine.Ok then
    for LItem in LEngine.Items do
      if DieIsPackerKind(LItem.Kind) and (AModel.Packers.IndexOf(Trim(LItem.Name + ' ' + LItem.Version)) < 0) then
        AModel.Packers.Insert(0, Trim(LItem.Name + ' ' + LItem.Version));
end;

// ---------------------------------------------------------------- Detect It Easy

// Path of the file the identification is about: the file itself, or the disk file of a memory image.
function TfrmPe.IdentPath: string;
begin
  Result := '';
  if FModel = nil then
    Exit;
  if not FModel.Mapped then
    Result := FModel.FileName
  else if FDisk <> nil then
    Result := FDisk.FileName;
  if (Result <> '') and not FileExists(Result) then
    Result := '';
end;

procedure TfrmPe.IdentShow(const AResult: TDieResult);
var
  LItem: TDieItem;
  I: Integer;
begin
  FIdent := AResult.Items;
  IdentList.ItemCount := Length(FIdent);
  IdentList.RefreshData;
  IdentSheet.Caption := Format('Identify (%d)', [Length(FIdent)]);
  IdentInfoLabel.Caption := IfThen(DieShortText(AResult) <> '', DieShortText(AResult),
    'The engine found nothing it knows');
  // packers go to the summary line, the compiler to 'Built with'
  FIdentBuilt := '';
  for LItem in FIdent do
  begin
    if DieIsPackerKind(LItem.Kind) and (FModel <> nil) and (FModel.Packers.IndexOf(Trim(LItem.Name + ' ' + LItem.Version)) < 0) then
    begin
      // the engine's name is more exact than a name from the section names ('UPX' -> 'UPX 5.30')
      for I := FModel.Packers.Count - 1 downto 0 do
        if SameText(FModel.Packers[I], LItem.Name) then
          FModel.Packers.Delete(I);
      FModel.Packers.Insert(0, Trim(LItem.Name + ' ' + LItem.Version));
    end
    else if (FIdentBuilt = '') and (SameText(LItem.Kind, 'compiler') or SameText(LItem.Kind, 'language')) then
      FIdentBuilt := Trim(LItem.Name + ' ' + LItem.Version);
  end;
  if FIdentBuilt = '' then
    for LItem in FIdent do
      if SameText(LItem.Kind, 'library') or SameText(LItem.Kind, 'linker') then
      begin
        FIdentBuilt := Trim(LItem.Name + ' ' + LItem.Version);
        Break;
      end;
  if FModel <> nil then
    ShowSummary;
end;

procedure TfrmPe.IdentRefresh;
var
  LPath: string;
  LResult: TDieResult;
  LHandle: HWND;
begin
  SetLength(FIdent, 0);
  FIdentBuilt := '';
  IdentList.ItemCount := 0;
  IdentList.RefreshData;
  IdentSheet.Caption := 'Identify';
  if not DieAvailable then
  begin
    IdentInfoLabel.Caption := 'Detect It Easy is not installed: put die.dll, its Qt5 DLLs and the db folder into ' +
      'the folder die next to the program (or data\die)';
    Exit;
  end;
  LPath := IdentPath;
  if LPath = '' then
  begin
    IdentInfoLabel.Caption := 'No file on disk to identify';
    Exit;
  end;
  if DieCachedFile(LPath, LResult) then
  begin
    if LResult.Ok then
      IdentShow(LResult)
    else
      IdentInfoLabel.Caption := 'Not identified: ' + LResult.Error;
    Exit;
  end;
  IdentInfoLabel.Caption := 'Identifying...';
  LHandle := Handle;
  // the scan runs on a worker; the result comes back as a message (harmless when the window is gone by then)
  TThread.CreateAnonymousThread(
    procedure
    begin
      DieScanFile(LPath);
      PostMessage(LHandle, WM_IDENTDONE, 0, 0);
    end).Start;
end;

procedure TfrmPe.WMIdentDone(var Message: TMessage);
begin
  IdentRefresh;
end;

procedure TfrmPe.IdentGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FIdent)) then
    Exit;
  case AColumn.Tag of
    0: AText := FIdent[ARowIndex].Kind;
    1: AText := FIdent[ARowIndex].Name;
    2: AText := FIdent[ARowIndex].Version;
    3: AText := FIdent[ARowIndex].Info;
    4: AText := FIdent[ARowIndex].Text;
  end;
end;

procedure TfrmPe.IdentGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FIdent)) and DieIsPackerKind(FIdent[AIndex].Kind) then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmPe.ShowSummary;
var
  LText, LMachineText: string;
  LPackers, LBuilt: TStringList;
  I: Integer;
begin
  if not FModel.Valid then
  begin
    SummaryLabel.Caption := 'Not a valid PE file (see the tree)';
    Exit;
  end;
  case FModel.Machine of
    $014C: LMachineText := 'x86';
    $8664: LMachineText := 'x64';
    $01C0, $01C2, $01C4: LMachineText := 'ARM';
    $AA64: LMachineText := 'ARM64';
    $0200: LMachineText := 'IA-64';
  else
    LMachineText := Format('machine 0x%x', [FModel.Machine]);
  end;
  LText := Format('%s %s   %d sections   entry %s', [IfThen(FModel.Is64, 'PE32+', 'PE32'), LMachineText,
    Length(FModel.Sections), IfThen(FModel.EntryPointRva = 0, 'none',
      '0x' + IntToHex(FModel.EntryPointRva, 8) + ' (' + FModel.SectionNameOfRva(FModel.EntryPointRva) + ')')]);
  LPackers := TStringList.Create;
  LBuilt := TStringList.Create;
  try
    for I := 0 to FModel.Packers.Count - 1 do
      if IsCompilerName(FModel.Packers[I]) then
        LBuilt.Add(FModel.Packers[I])
      else
        LPackers.Add(FModel.Packers[I]);
    if LPackers.Count > 0 then
      LText := LText + '   Packer: ' + LPackers[0] + IfThen(LPackers.Count > 1,
        Format(' (+%d)', [LPackers.Count - 1]), '');
    if FIdentBuilt <> '' then
      LText := LText + '   Built with: ' + FIdentBuilt
    else if LBuilt.Count > 0 then
      LText := LText + '   Built with: ' + LBuilt[0] + IfThen(LBuilt.Count > 1,
        Format(' (+%d)', [LBuilt.Count - 1]), '');
  finally
    LBuilt.Free;
    LPackers.Free;
  end;
  if FModel.Warnings.Count > 0 then
    LText := LText + Format('   %d findings', [FModel.Warnings.Count]);
  if FModel.ParserNotes.Count > 0 then
    LText := LText + Format('   %d parser notes (tree: Parser notes)', [FModel.ParserNotes.Count]);
  SummaryLabel.Caption := LText;
  ShowKind;
end;

// The kind for the tooltip of the summary line (markup of the NimbusForms tooltip): what it is, what that rests on, and the remarks, each part of a remark on a line of
// its own (the reason why a packer was not undone is a chain of parts: the stop of the interpreter, where, what that means)
function KindTipText(const AKind: TPeKindInfo): string;

  // a part cut out of "a (b; c)" keeps half a bracket: "a (b" becomes "a: b", "c)" becomes "c" (round and square brackets)
  function BalancedPair(const AText: string; const AOpenChar, ACloseChar: Char): string;
  var
    LOpen, LClose, I, P: Integer;
  begin
    Result := Trim(AText);
    LOpen := 0;
    LClose := 0;
    for I := 1 to Length(Result) do
      if Result[I] = AOpenChar then Inc(LOpen) else if Result[I] = ACloseChar then Inc(LClose);
    while (LClose > LOpen) and Result.EndsWith(ACloseChar) do
    begin
      SetLength(Result, Length(Result) - 1);
      Dec(LClose);
    end;
    while LOpen > LClose do
    begin
      P := Result.LastIndexOf(' ' + AOpenChar);
      if P < 0 then Break;
      // P is the 0-based place of the blank before the bracket: keep what is before it, drop " ("
      Result := Copy(Result, 1, P) + ': ' + Copy(Result, P + 3, MaxInt);
      Dec(LOpen);
    end;
  end;

  function Balanced(const AText: string): string;
  begin
    Result := BalancedPair(BalancedPair(AText, '(', ')'), '[', ']');
  end;

  function Lines(const AText: string): string;
  var
    LPart: string;
  begin
    Result := '';
    for LPart in AText.Split(['; ']) do
      if Trim(LPart) <> '' then
        Result := Result + '<br/>' + Char($2022) + ' ' + Balanced(LPart);
  end;

var
  LNote, LReason: string;
  P: Integer;
begin
  Result := '<b>Kind:</b> ' + PeKindText(AKind);
  if AKind.Evidence <> '' then
    Result := Result + '<br/><b>What it rests on:</b>' + Lines(AKind.Evidence);
  LNote := AKind.Note;
  LReason := '';
  P := Pos('not unpacked: ', LNote);
  if P > 0 then
  begin
    LReason := Copy(LNote, P + Length('not unpacked: '), MaxInt);
    LNote := Trim(Copy(LNote, 1, P - 1));
    if LNote.EndsWith(';') then
      SetLength(LNote, Length(LNote) - 1);
  end;
  if LNote <> '' then
    Result := Result + '<br/><b>Note:</b>' + Lines(LNote);
  if LReason <> '' then
    Result := Result + '<br/><b>Why it stays packed:</b>' + Lines(LReason);
end;

// The kind, what it rests on, the notes and the lines of the summary as plain text for a window of its own (the markup of the tooltip taken out, one fact per line)
function KindDetailsText(const AKind: TPeKindInfo; const ASummary: string): string;
var
  LTip, LPart: string;
  I: Integer;
  LInTag: Boolean;
begin
  LTip := StringReplace(KindTipText(AKind), '<br/>', #13#10, [rfReplaceAll]);
  Result := '';
  LInTag := False;
  for I := 1 to Length(LTip) do
    if LTip[I] = '<' then
      LInTag := True
    else if LTip[I] = '>' then
      LInTag := False
    else if not LInTag then
      Result := Result + LTip[I];
  Result := Result + #13#10#13#10 + 'File:';
  for LPart in ASummary.Split(['   ']) do
    if Trim(LPart) <> '' then
      Result := Result + #13#10 + Char($2022) + ' ' + Trim(LPart);
end;

// What kind of program the file is (Delphi, .NET, C++ ...): in front of the summary, and the analysis that fits is marked in the Tools menu
procedure TfrmPe.KindDetailsClick(Sender: TObject);
begin
  if FKindDetails = '' then
    Exit;
  if (FActive >= 0) and (FActive < FSessions.Count) then
    ShowTextWindow('Kind and summary - ' + ExtractFileName(FSessions[FActive].Path), FKindDetails, 'PeKind')
  else
    ShowTextWindow('Kind and summary', FKindDetails, 'PeKind');
end;

procedure TfrmPe.ShowKind;
var
  LKind: TPeKindInfo;
  LAction: TAction;
  LText: string;
begin
  if (FModel = nil) or not FModel.Valid then
    Exit;
  LKind := ClassifyPeDeep(FModel.Bytes);
  if not LKind.Valid then
    Exit;
  LText := PeKindText(LKind);
  if LKind.Evidence <> '' then
    LText := LText + ' (' + LKind.Evidence + ')';
  if LKind.Note <> '' then
    LText := LText + ' - ' + LKind.Note;
  FKindDetails := KindDetailsText(LKind, SummaryLabel.Caption);
  KindButton.Enabled := True;
  SummaryLabel.Caption := 'Kind: ' + LText + '   ' + SummaryLabel.Caption;
  // the line is cut at the width of the window: the whole of it, ordered, in the tooltip
  FCommands.SetTip(SummaryLabel, 'Kind of this file', KindTipText(LKind));
  FCommands.SetTip(KindButton, 'Kind and summary of this file', 'Opens the whole text in a window: the line is cut at the width of the window');
  LAction := FCommands.Find('pe.delphi');
  if LAction <> nil then
    LAction.Caption := 'Analyse as a Delphi program...' + IfThen(LKind.IsDelphi, '  [this file]', '');
  LAction := FCommands.Find('pe.net');
  if LAction <> nil then
    LAction.Caption := 'Analyse as a .NET assembly...' + IfThen(LKind.IsDotNet, '  [this file]', '');
  LAction := FCommands.Find('pe.autoit');
  if LAction <> nil then
    LAction.Caption := 'Read the AutoIt script...' + IfThen(LKind.Language = 'AutoIt', '  [this file]', '');
end;

procedure TfrmPe.TreeChange(Sender: TObject; Node: TTreeNode);
begin
  if (Node = nil) or (Node.Data = nil) then
    Exit;
  FNode := TPeNode(Node.Data);
  RebuildRows;
  if (FNode.RangeOffset >= 0) and (FNode.RangeSize > 0) then
    ShowRange(FNode.RangeOffset, FNode.RangeSize);
  ShowPreview;
end;

procedure TfrmPe.TreeFilterChanged(Sender: TObject);
begin
  StructureTree.FilterText := Trim(TreeFilterBox.Text);
end;

procedure TfrmPe.ShowRange(const AOffset, ASize: Int64);
var
  LSize: Int64;
begin
  if (AOffset < 0) or (AOffset >= HexEditor.DataLength) then
    Exit;
  LSize := Max(1, Min(ASize, HexEditor.DataLength - AOffset));
  HexEditor.GotoOffset(AOffset);
  HexEditor.SelectRange(AOffset, LSize);
end;

procedure TfrmPe.RebuildRows;
var
  I: Integer;
  LField: TPeField;
begin
  FRows.Clear;
  if FNode <> nil then
    for I := 0 to FNode.Fields.Count - 1 do
    begin
      LField := FNode.Fields[I];
      if (FFilter = '') or (Pos(LowerCase(FFilter), LowerCase(LField.Name + ' ' + LField.Value + ' ' +
        LField.Meaning)) > 0) then
        FRows.Add(I);
    end;
  FieldList.ItemCount := FRows.Count;
  FieldList.RefreshData;
end;

procedure TfrmPe.FieldFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FFilter := Trim(AFilterText);
  RebuildRows;
  AItemCount := FRows.Count;
end;

procedure TfrmPe.FieldGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (FNode <> nil) and (FNode.Severity = psSuspicious) then
  begin
    AItem.StatusColor := TColor($003C3CE0);
    AItem.AccentColor := TColor($003C3CE0);
  end
  else if (FNode <> nil) and (FNode.Severity = psWarning) then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmPe.FieldGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LField: TPeField;
  LComment: string;
  LRva: Cardinal;
begin
  if (FNode = nil) or (ARowIndex < 0) or (ARowIndex >= FRows.Count) then
    Exit;
  LField := FNode.Fields[FRows[ARowIndex]];
  case AColumn.Tag of
    0: AText := LField.Name;
    1:
      if LField.Offset >= 0 then
        case FAddrMode of
          1:
            if OffsetToRva(LField.Offset, LRva) then
              AText := '0x' + IntToHex(LRva, 8);
          2:
            if (FModel <> nil) and OffsetToRva(LField.Offset, LRva) then
              AText := '0x' + IntToHex(FModel.ImageBase + LRva, IfThen(FModel.Is64, 16, 8));
        else
          AText := '0x' + IntToHex(LField.Offset, 8);
        end;
    2:
      if LField.Size > 0 then
        AText := IntToStr(LField.Size);
    3: AText := LField.Value;
    4:
      begin
        AText := LField.Meaning;
        if (AText = '') and (LField.FollowKind <> 0) and (FModel <> nil) then
          AText := FModel.FollowText(LField.FollowKind, LField.FollowValue) + '   (double-click to follow)';
        if (LField.Offset >= 0) and FComments.TryGetValue(LField.Offset, LComment) then
          AText := Trim(AText + '   // ' + LComment);
      end;
  end;
end;

procedure TfrmPe.FieldSelectionChanged(Sender: TObject);
var
  LRow: Integer;
  LField: TPeField;
begin
  LRow := FieldList.SelectedIndex;
  if (FNode = nil) or (LRow < 0) or (LRow >= FRows.Count) then
    Exit;
  LField := FNode.Fields[FRows[LRow]];
  if LField.Offset >= 0 then
    ShowRange(LField.Offset, Max(1, LField.Size));
end;

function TfrmPe.OffsetToRva(const AOffset: Int64; out ARva: Cardinal): Boolean;
var
  I: Integer;
begin
  Result := False;
  if (FModel = nil) or (AOffset < 0) then
    Exit;
  if FModel.Mapped then
  begin
    ARva := Cardinal(AOffset);
    Exit(True);
  end;
  if AOffset < FModel.SizeOfHeaders then
  begin
    ARva := Cardinal(AOffset);
    Exit(True);
  end;
  for I := 0 to High(FModel.Sections) do
    if (AOffset >= FModel.Sections[I].RawPointer) and
      (AOffset < Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize) then
    begin
      ARva := FModel.Sections[I].VirtualAddress + Cardinal(AOffset - FModel.Sections[I].RawPointer);
      Exit(True);
    end;
end;

function TfrmPe.DisasmArch: TDisasmArch;
begin
  case ArchCombo.ItemIndex of
    1: Exit(daX86);
    2: Exit(daX64);
    3: Exit(daArm);
    4: Exit(daArm64);
  end;
  Result := daX86;
  if FModel = nil then
    Exit;
  Result := ArchOfMachine(FModel.Machine);
  // x86 and x64 follow the optional header (as before), only the ARM machines come from the machine field
  if not (Result in [daArm, daArm64]) then
    if FModel.Is64 then
      Result := daX64
    else
      Result := daX86;
end;

function TfrmPe.UseDataView(const ARva: Cardinal): Boolean;
begin
  case ArchCombo.ItemIndex of
    5: Result := True;
    0: Result := (FModel <> nil) and not IsCodeRva(FModel, ARva);
  else
    Result := False;
  end;
end;

// The instruction set was chosen by hand: decode the code that is shown again.
procedure TfrmPe.ArchChanged(Sender: TObject);
begin
  if (FModel <> nil) and (FDisasmRva >= 0) then
    DisassembleAtRva(Cardinal(FDisasmRva));
end;

// Disassembles the bytes behind an RVA and shows them in the Disassembly tab.
procedure TfrmPe.DisassembleAtRva(const ARva: Cardinal);
const
  Bytes = 1024;
  MaxInstructions = 300;
var
  LDisassembler: IDisassembler;
  LCode: TBytes;
  LLines: TArray<TDisasmLine>;
  LCount: Integer;
  LOffset: Int64;
  LArch: TDisasmArch;
  LRva: Cardinal;
  LTitle: string;
  LNotes: TArray<TDisasmNote>;
  K: Integer;
begin
  if FModel = nil then
    Exit;
  LArch := DisasmArch;
  FDisasmRva := ARva;
  // an address of Thumb code has bit 0 set; the instructions start at the even address
  LRva := ARva;
  if LArch = daArm then
    LRva := ARva and not Cardinal(1);
  LOffset := FModel.RvaToOffset(LRva);
  if LOffset < 0 then
  begin
    SummaryLabel.Caption := Format('RVA 0x%s is not backed by data in this image', [IntToHex(ARva, 8)]);
    Exit;
  end;
  // bytes that are data (a section without code flags) are shown as data; choosing an instruction set disassembles anyway
  if UseDataView(LRva) then
  begin
    LLines := BuildDataLines(FModel, LRva, 400, LTitle);
    if Length(LLines) = 0 then
    begin
      SummaryLabel.Caption := Format('RVA 0x%s is not backed by data in this image', [IntToHex(ARva, 8)]);
      Exit;
    end;
    // no notes: the lines are data on purpose (the notes of the listing would call every one "undecodable")
    SetLength(LNotes, Length(LLines));
    for K := 0 to High(LNotes) do
    begin
      LNotes[K] := Default(TDisasmNote);
      LNotes[K].Kind := dkData;
    end;
    FBinder.SetCode(LLines, LNotes);
    ShowRange(LOffset, 16);
    BottomTabs.ActivePage := DisasmSheet;
    SummaryLabel.Caption := Format('%s at RVA 0x%s. This is data, not code; pick an instruction set above to disassemble it anyway.',
      [LTitle, IntToHex(LRva, 8)]);
    Exit;
  end;
  LDisassembler := CreateDisassemblerFor(LArch);
  if LDisassembler = nil then
  begin
    SummaryLabel.Caption := Format('No disassembler can decode %s code (ARM needs capstone.dll in lib\capstone)', [ArchName(LArch)]);
    Exit;
  end;
  LCount := Integer(Min(Int64(Bytes), Int64(Length(FModel.Bytes)) - LOffset));
  if LCount <= 0 then
    Exit;
  SetLength(LCode, LCount);
  Move(FModel.Bytes[LOffset], LCode[0], LCount);
  LLines := LDisassembler.DisassembleArch(LCode, FModel.ImageBase + LRva, LArch, MaxInstructions);
  FBinder.SetCode(LLines, AnnotateDisasm(LLines, nil));
  ShowRange(LOffset, 16);
  BottomTabs.ActivePage := DisasmSheet;
  SummaryLabel.Caption := Format('%d %s instructions from RVA 0x%s (%s)', [Length(LLines), ArchName(LArch),
    IntToHex(LRva, 8), FModel.SectionNameOfRva(LRva)]);
end;

// Disassembles the selected field or node when it points at code, otherwise the
// bytes at the hex cursor.
procedure TfrmPe.DisasmClick(Sender: TObject);
var
  LRow: Integer;
  LRva: Cardinal;
  LOffset: Int64;
begin
  if FModel = nil then
    Exit;
  LRow := FieldList.SelectedIndex;
  if (FNode <> nil) and (LRow >= 0) and (LRow < FRows.Count) and
    (FNode.Fields[FRows[LRow]].TargetRva >= 0) then
  begin
    DisassembleAtRva(Cardinal(FNode.Fields[FRows[LRow]].TargetRva));
    Exit;
  end;
  if (FNode <> nil) and (FNode.TargetRva >= 0) then
  begin
    DisassembleAtRva(Cardinal(FNode.TargetRva));
    Exit;
  end;
  if HexEditor.SelectionLength > 0 then
    LOffset := HexEditor.SelectionStart
  else
    LOffset := HexEditor.CursorPosition;
  if OffsetToRva(LOffset, LRva) then
    DisassembleAtRva(LRva)
  else
    Say('The hex cursor is not inside a section');
end;

procedure TfrmPe.FieldActivate(Sender: TObject; AIndex: Integer);
var
  LField: TPeField;
begin
  if SelectedField(LField) and (LField.TargetRva < 0) and (LField.FollowKind <> 0) then
    FollowItemClick(Sender)
  else
    DisasmClick(Sender);
end;

function TfrmPe.SelectedField(out AField: TPeField): Boolean;
var
  LRow: Integer;
begin
  LRow := FieldList.SelectedIndex;
  Result := (FNode <> nil) and (LRow >= 0) and (LRow < FRows.Count);
  if Result then
    AField := FNode.Fields[FRows[LRow]];
end;

// Jumps to the bytes an RVA, file offset or address field points at.
procedure TfrmPe.FollowItemClick(Sender: TObject);
var
  LField: TPeField;
  LOffset: Int64;
begin
  if (FModel = nil) or not SelectedField(LField) then
    Exit;
  if LField.FollowKind = 0 then
  begin
    Say('This value does not lead anywhere');
    Exit;
  end;
  if not FModel.FollowToOffset(LField.FollowKind, LField.FollowValue, LOffset) then
  begin
    Say('The target is not backed by data in this image');
    Exit;
  end;
  ShowRange(LOffset, 16);
  BottomTabs.ActivePage := HexSheet;
  Say(Format('%s -> %s', [LField.Name, FModel.FollowText(LField.FollowKind, LField.FollowValue)]));
end;

procedure TfrmPe.DisasmFieldItemClick(Sender: TObject);
begin
  DisasmClick(Sender);
end;

procedure TfrmPe.CopyValueItemClick(Sender: TObject);
var
  LField: TPeField;
begin
  if SelectedField(LField) then
    Clipboard.AsText := LField.Value;
end;

procedure TfrmPe.CopyRowItemClick(Sender: TObject);
var
  LField: TPeField;
begin
  if SelectedField(LField) then
    Clipboard.AsText := Format('%s'#9'0x%x'#9'%d'#9'%s'#9'%s', [LField.Name, LField.Offset, LField.Size,
      LField.Value, LField.Meaning]);
end;

{ ---------------------------------------------------------------- sections diagram }

function SectionFlags(const ACharacteristics: Cardinal): string;
begin
  Result := '';
  if ACharacteristics and $40000000 <> 0 then
    Result := Result + 'R';
  if ACharacteristics and $80000000 <> 0 then
    Result := Result + 'W';
  if ACharacteristics and $20000000 <> 0 then
    Result := Result + 'X';
  if ACharacteristics and $20 <> 0 then
    Result := Result + ' code';
  if ACharacteristics and $80 <> 0 then
    Result := Result + ' bss';
  Result := Trim(Result);
end;

// ---------------------------------------------------------------- overview bar next to the hex view

// The bar counts in rows of 16 bytes; its markers show headers, sections, the overlay, changes and
// differences. It replaces the scroll bar of the hex editor: it follows the first visible row and a
// click or drag on it scrolls the editor.
procedure TfrmPe.MapRefresh;
const
  Row = 16;

  procedure Mark(const AFrom, ASize: Int64; const ALane: TNimbusIDEMarkerLane; const AShape: TNimbusIDEMarkerShape;
    const ATone: TNimbusIDEMarkerTone; const AHint: string);
  var
    LMarker: TThemedIDEScrollBarMarker;
  begin
    if (ASize <= 0) or (AFrom < 0) then
      Exit;
    LMarker := HexMap.AddMarker(Integer(AFrom div Row), Integer((AFrom + ASize - 1) div Row), AShape, ALane, ATone);
    LMarker.Hint := AHint;
    LMarker.Tag := NativeInt(AFrom);
  end;

var
  I, LDiff: Integer;
  LLength, LEnd: Int64;
  LTone: TNimbusIDEMarkerTone;
begin
  if HexMap = nil then
    Exit;
  FMapBusy := True;
  try
    HexMap.ClearMarkers;
    LLength := HexEditor.DataLength;
    if LLength <= 0 then
    begin
      HexMap.Maximum := 1;
      Exit;
    end;
    HexMap.Maximum := Integer(Max(1, (LLength - 1) div Row));
    if (FModel <> nil) and FModel.Valid and not FModel.Mapped then
    begin
      Mark(0, FModel.SizeOfHeaders, imlLeft, imsBar, imtMuted, 'Headers');
      LEnd := FModel.SizeOfHeaders;
      for I := 0 to High(FModel.Sections) do
      begin
        if FModel.Sections[I].Entropy > 7.2 then
          LTone := imtError
        else if (FModel.Sections[I].Characteristics and $20000000) <> 0 then
          LTone := imtAccent
        else if (FModel.Sections[I].Characteristics and $80000000) <> 0 then
          LTone := imtWarning
        else
          LTone := imtSuccess;
        Mark(FModel.Sections[I].RawPointer, FModel.Sections[I].RawSize, imlLeft, imsBar, LTone,
          Format('%s (entropy %.1f)', [FModel.Sections[I].Name, FModel.Sections[I].Entropy]));
        LEnd := Max(LEnd, Int64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize);
      end;
      if LEnd < LLength then
        Mark(LEnd, LLength - LEnd, imlLeft, imsBar, imtInfo, 'Overlay');
    end;
    for I := 0 to High(FChanges) do
      Mark(FChanges[I].Offset, Max(1, Length(FChanges[I].New)), imlRight, imsRectangle, imtWarning,
        Format('Change %d: %s', [I + 1, ChangeKindText(FChanges[I].Kind)]));
    if (FModel <> nil) and not FModel.Mapped then
      for I := 0 to Min(FDiffView.Count, 300) - 1 do
      begin
        LDiff := FDiffView[I];
        Mark(FDiffs.Diffs[LDiff].Rva, Max(1, FDiffs.Diffs[LDiff].Size), imlRight, imsRectangle, imtError,
          'Difference: ' + FDiffs.Diffs[LDiff].Text);
      end;
  finally
    FMapBusy := False;
  end;
  MapFollow(nil);
end;

procedure TfrmPe.MapFollow(Sender: TObject);
begin
  if FMapBusy or (HexMap = nil) then
    Exit;
  FMapBusy := True;
  try
    HexMap.Value := Integer(Min(Int64(HexMap.Maximum), HexEditor.TopOffset div 16));
  finally
    FMapBusy := False;
  end;
end;

procedure TfrmPe.MapMoved(Sender: TObject);
begin
  if FMapBusy or (HexEditor.DataLength <= 0) then
    Exit;
  FMapBusy := True;
  try
    HexEditor.ScrollToOffset(Min(HexEditor.DataLength - 1, Int64(HexMap.Value) * 16));
  finally
    FMapBusy := False;
  end;
end;

procedure TfrmPe.MapMarkerClick(Sender: TObject; AMarker: TThemedIDEScrollBarMarker; AFirst, ALast: Integer);
begin
  ShowRange(Int64(AMarker.Tag), Max(1, (Int64(ALast) - AFirst + 1) * 16));
  MapFollow(nil);
end;

procedure TfrmPe.FillSections;
begin
  if FModel <> nil then
    SectionList.ItemCount := Length(FModel.Sections)
  else
    SectionList.ItemCount := 0;
  SectionList.RefreshData;
  if (FModel <> nil) and (Length(FModel.Sections) > 0) then
    SectionsSheet.Caption := Format('Sections (%d)', [Length(FModel.Sections)])
  else
    SectionsSheet.Caption := 'Sections';
  DrawEntropy;
  DrawSectionMap;
  if FCharts <> nil then
    FCharts.Fill(FModel);
  MapRefresh;
end;

// Raw (file) and virtual (memory) layout of the sections as two bars, like PE-bear's section view:
// headers, sections coloured by their rights (red: entropy above 7.2), overlay and the entry point.
procedure TfrmPe.DrawSectionMap;
begin
  if FSectionBars <> nil then
    FSectionBars.Fill(FModel);
end;

// Entropy over the file (or the image): one column per slice, coloured like the section bars,
// with the section borders and the 7.2 threshold for packed or encrypted data.
procedure TfrmPe.DrawEntropy;
const
  GraphWidth = 1200;
  GraphHeight = 320;
  MaxBytes = 96 * 1024 * 1024;
  LeftMargin = 34;
  RightMargin = 8;
  TopMargin = 10;
  BottomMargin = 24;
var
  LBitmap: TBitmap;
  LPlotWidth, LPlotHeight, LX, LY, LFrom, LTo, I: Integer;
  LSize: Int64;
  LEntropy: Double;
  LName: string;
  LLastLabel: Integer;
begin
  LLastLabel := -1000;
  if (FModel = nil) or (Length(FModel.Bytes) = 0) or (Length(FModel.Bytes) > MaxBytes) then
  begin
    EntropyImage.Picture := nil;
    Exit;
  end;
  LSize := Length(FModel.Bytes);
  LPlotWidth := GraphWidth - LeftMargin - RightMargin;
  LPlotHeight := GraphHeight - TopMargin - BottomMargin;
  LBitmap := TBitmap.Create;
  try
    LBitmap.SetSize(GraphWidth, GraphHeight);
    LBitmap.Canvas.Brush.Color := TColor($001E1E1E);
    LBitmap.Canvas.FillRect(Rect(0, 0, GraphWidth, GraphHeight));
    LBitmap.Canvas.Font.Name := 'Segoe UI';
    LBitmap.Canvas.Font.Size := 8;
    LBitmap.Canvas.Font.Color := TColor($00A0A0A0);
    LBitmap.Canvas.Brush.Style := bsClear;
    // grid
    for I := 0 to 4 do
    begin
      LY := TopMargin + LPlotHeight - (I * 2 * LPlotHeight) div 8;
      LBitmap.Canvas.Pen.Color := TColor($00404040);
      LBitmap.Canvas.MoveTo(LeftMargin, LY);
      LBitmap.Canvas.LineTo(GraphWidth - RightMargin, LY);
      LBitmap.Canvas.TextOut(8, LY - 7, IntToStr(I * 2));
    end;
    LBitmap.Canvas.Brush.Style := bsSolid;
    for LX := 0 to LPlotWidth - 1 do
    begin
      LFrom := Integer((Int64(LX) * LSize) div LPlotWidth);
      LTo := Integer((Int64(LX + 1) * LSize) div LPlotWidth);
      if LTo <= LFrom then
        Continue;
      LEntropy := ShannonEntropy(FModel.Bytes, LFrom, LTo - LFrom);
      if LEntropy > 7.2 then
        LBitmap.Canvas.Brush.Color := TColor($003C3CE1)
      else if LEntropy > 6.0 then
        LBitmap.Canvas.Brush.Color := TColor($0028A0D7)
      else
        LBitmap.Canvas.Brush.Color := TColor($005AAA46);
      LY := Round(LEntropy / 8 * LPlotHeight);
      LBitmap.Canvas.FillRect(Rect(LeftMargin + LX, TopMargin + LPlotHeight - LY, LeftMargin + LX + 1,
        TopMargin + LPlotHeight));
    end;
    // threshold and section borders
    LBitmap.Canvas.Brush.Style := bsClear;
    LBitmap.Canvas.Pen.Color := TColor($003C3CE1);
    LBitmap.Canvas.Pen.Style := psDot;
    LY := TopMargin + LPlotHeight - Round(7.2 / 8 * LPlotHeight);
    LBitmap.Canvas.MoveTo(LeftMargin, LY);
    LBitmap.Canvas.LineTo(GraphWidth - RightMargin, LY);
    LBitmap.Canvas.Pen.Color := TColor($00C0C0C0);
    for I := 0 to High(FModel.Sections) do
    begin
      if FModel.Mapped then
        LFrom := Integer(FModel.Sections[I].VirtualAddress)
      else
        LFrom := Integer(FModel.Sections[I].RawPointer);
      if (LFrom <= 0) or (LFrom >= LSize) then
        Continue;
      LX := LeftMargin + Integer((Int64(LFrom) * LPlotWidth) div LSize);
      LBitmap.Canvas.MoveTo(LX, TopMargin);
      LBitmap.Canvas.LineTo(LX, TopMargin + LPlotHeight);
      LName := FModel.Sections[I].Name;
      // names that would run into the previous one are left out
      if LX - LLastLabel >= 58 then
      begin
        LBitmap.Canvas.TextOut(LX + 3, TopMargin + LPlotHeight + 4, LName);
        LLastLabel := LX;
      end;
    end;
    LBitmap.Canvas.Pen.Style := psSolid;
    EntropyImage.Picture.Assign(LBitmap);
  finally
    LBitmap.Free;
  end;
end;

// Replaces the instructions at the selected disassembly line by assembled text or hex bytes;
// the rest of the last overwritten instruction is filled with nops.
procedure TfrmPe.PatchCodeClick(Sender: TObject);
var
  LRow, I, LCovered: Integer;
  LLine: TDisasmLine;
  LText, LError: string;
  LPatch: TBytes;
  LOffset: Int64;
  LRva: Cardinal;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := DisasmList.SelectedIndex;
  if (LRow < 0) or (LRow >= FBinder.LineCount) then
  begin
    Say('Select an instruction in the Disassembly tab first');
    Exit;
  end;
  LLine := FBinder.LineAt(LRow);
  LText := 'nop';
  if not LensInputQuery(Format('Patch code at 0x%s', [IntToHex(LLine.Address, 8)]),
    'Instructions separated by ; (nop, int3, ret, jmp/call target, mov/xor reg, push/pop) or hex bytes:', LText) then
    Exit;
  if not AssemblePatch(LText, LLine.Address, FModel.ImageBase, FModel.Is64, LPatch, LError) then
  begin
    Say('Not assembled: ' + LError);
    Exit;
  end;
  LCovered := 0;
  I := LRow;
  while (LCovered < Length(LPatch)) and (I < FBinder.LineCount) do
  begin
    Inc(LCovered, FBinder.LineAt(I).Size);
    Inc(I);
  end;
  if LCovered > Length(LPatch) then
  begin
    I := Length(LPatch);
    SetLength(LPatch, LCovered);
    FillChar(LPatch[I], LCovered - I, $90);
  end;
  if LLine.Address < FModel.ImageBase then
    Exit;
  LRva := Cardinal(LLine.Address - FModel.ImageBase);
  LOffset := FModel.RvaToOffset(LRva);
  if (LOffset < 0) or not WriteBytesAt(LOffset, LPatch) then
  begin
    Say('The patch could not be written');
    Exit;
  end;
  ReparseClick(nil);
  DisassembleAtRva(LRva);
  Say(Format('Patched %d byte(s) at RVA 0x%s (not saved yet; use Save as...)', [Length(LPatch),
    IntToHex(LRva, 8)]));
end;

procedure TfrmPe.SectionGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (FModel <> nil) and (AIndex >= 0) and (AIndex < Length(FModel.Sections)) then
    if FModel.Sections[AIndex].Entropy > 7.2 then
    begin
      AItem.StatusColor := TColor($003C3CE0);
      AItem.AccentColor := TColor($003C3CE0);
    end
    else if (FModel.Sections[AIndex].Characteristics and $A0000000) = $A0000000 then
    begin
      AItem.StatusColor := TColor($0000A5FF);
      AItem.AccentColor := TColor($0000A5FF);
    end;
end;

procedure TfrmPe.SectionGetCellText(Sender: TObject; ARowIndex: Integer;
  AColumn: TThemedVirtualListColumn; var AText: string);
var
  LSection: TPeSection;
  LSize: Cardinal;
begin
  if (FModel = nil) or (ARowIndex < 0) or (ARowIndex >= Length(FModel.Sections)) then
    Exit;
  LSection := FModel.Sections[ARowIndex];
  LSize := Max(LSection.VirtualSize, LSection.RawSize);
  case AColumn.Tag of
    0: AText := LSection.Name;
    1: AText := Format('0x%x-0x%x', [LSection.VirtualAddress, UInt64(LSection.VirtualAddress) + LSize]);
    2: AText := Format('0x%x', [LSection.VirtualSize]);
    3: AText := Format('0x%x-0x%x', [LSection.RawPointer, UInt64(LSection.RawPointer) + LSection.RawSize]);
    4: AText := Format('0x%x', [LSection.RawSize]);
    5: AText := FormatFloat('0.00', LSection.Entropy);
    6: AText := SectionFlags(LSection.Characteristics);
  end;
end;

// The two bars show where the section lies in the loaded image and in the file; the
// colour follows the entropy (green plain, orange dense, red packed or encrypted).
procedure TfrmPe.SectionRenderCell(Sender: TObject; const ACanvas: INimbusRenderCanvas;
  const ABounds: TRect; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  const AItem: TThemedVirtualListItemData; const AState: TThemedVirtualListCellRenderState;
  var AHandled: Boolean);
var
  LSection: TPeSection;
  LImage, LFile: UInt64;
  I: Integer;
  LColor, LTrack: TThemeColor;
  LTrackRect, LBar: TRect;
  LHalf, LWidth: Integer;

  function Segment(const AStart, ASize, ATotal: UInt64; const ATop, ABottom: Integer): TRect;
  begin
    Result.Top := ATop;
    Result.Bottom := ABottom;
    Result.Left := LTrackRect.Left + Integer((UInt64(LWidth) * AStart) div ATotal);
    Result.Right := Max(Result.Left + 2, LTrackRect.Left + Integer((UInt64(LWidth) * (AStart + ASize)) div ATotal));
  end;

begin
  if (AColumn.Tag <> 7) or (FModel = nil) or (ARowIndex < 0) or (ARowIndex >= Length(FModel.Sections)) then
    Exit;
  LSection := FModel.Sections[ARowIndex];
  LImage := 1;
  LFile := 1;
  for I := 0 to High(FModel.Sections) do
  begin
    LImage := Max(LImage, UInt64(FModel.Sections[I].VirtualAddress) + Max(FModel.Sections[I].VirtualSize,
      FModel.Sections[I].RawSize));
    LFile := Max(LFile, UInt64(FModel.Sections[I].RawPointer) + FModel.Sections[I].RawSize);
  end;
  if LSection.Entropy > 7.2 then
    LColor := ThemeColor(255, 225, 60, 60)
  else if LSection.Entropy > 6.0 then
    LColor := ThemeColor(255, 215, 160, 40)
  else
    LColor := ThemeColor(255, 70, 170, 90);
  LTrack := ThemeColor(255, 70, 70, 74);
  LTrackRect := ABounds;
  Inc(LTrackRect.Left, 6);
  Dec(LTrackRect.Right, 6);
  LWidth := LTrackRect.Right - LTrackRect.Left;
  if LWidth < 20 then
    Exit;
  LHalf := (ABounds.Top + ABounds.Bottom) div 2;
  ACanvas.FillRectangle(LTrack, Rect(LTrackRect.Left, ABounds.Top + 3, LTrackRect.Right, LHalf - 1));
  ACanvas.FillRectangle(LTrack, Rect(LTrackRect.Left, LHalf + 1, LTrackRect.Right, ABounds.Bottom - 3));
  LBar := Segment(LSection.VirtualAddress, Max(LSection.VirtualSize, 1), LImage, ABounds.Top + 3, LHalf - 1);
  ACanvas.FillRectangle(LColor, LBar);
  if LSection.RawSize > 0 then
  begin
    LBar := Segment(LSection.RawPointer, LSection.RawSize, LFile, LHalf + 1, ABounds.Bottom - 3);
    ACanvas.FillRectangle(LColor, LBar);
  end;
  AHandled := True;
end;

procedure TfrmPe.SectionSelectionChanged(Sender: TObject);
var
  LRow: Integer;
  LSection: TPeSection;
begin
  LRow := SectionList.SelectedIndex;
  if (FModel = nil) or (LRow < 0) or (LRow >= Length(FModel.Sections)) then
    Exit;
  LSection := FModel.Sections[LRow];
  if FModel.Mapped then
    ShowRange(LSection.VirtualAddress, Max(1, LSection.VirtualSize))
  else
    ShowRange(LSection.RawPointer, Max(1, LSection.RawSize));
end;

{ ---------------------------------------------------------------- notifications and more commands }

// Shows a result in the summary line and as a notification that disappears by itself.
procedure TfrmPe.Say(const AText: string);
const
  Bad: array[0..9] of string = ('not ', 'cannot', 'could not', 'failed', 'only ', 'select ', 'open a ', 'no ',
    'use the form', 'that is not');
var
  LSeverity: TNimbusNotificationSeverity;
  LLower, LWord: string;
  LBad: Boolean;
begin
  SummaryLabel.Caption := AText;
  LLower := LowerCase(AText);
  LBad := False;
  for LWord in Bad do
    if (Pos(LWord, LLower) > 0) and (Pos('not saved yet', LLower) = 0) and (Pos('no longer valid', LLower) = 0) then
      LBad := True;
  if LBad then
    LSeverity := nnsWarning
  else
    LSeverity := nnsSuccess;
  // also into the Log tab of the main window (GMessageSink)
  StateMessage(IfThen(LBad, 'warning', 'info'), AText, Caption);
  // a result that went well is in the summary line only; only a warning pops up
  if not LBad then
    Exit;
  // floats over the content: the file tabs, the tree and the hex view do not move when a note appears
  FloatNoteBar(NoteBar, RightPanel);
  NoteBar.Visible := True;
  NoteBar.ShowNotification(AText, LSeverity, False, IfThen(LBad, 9000, 5000));
end;

procedure TfrmPe.NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
begin
  NoteBar.Visible := NoteBar.Messages.Count > 0;
end;

procedure TfrmPe.SaveBytes(const AOffset, ASize: Int64; const ADefaultName: string);
var
  LBytes: TBytes;
begin
  if (FModel = nil) or (AOffset < 0) or (ASize <= 0) or (AOffset + ASize > HexEditor.DataLength) then
  begin
    Say('This node has no bytes to save');
    Exit;
  end;
  PeSaveDialog.FileName := ADefaultName;
  PeSaveDialog.Filter := 'Binary data|*.bin|All files|*.*';
  PeSaveDialog.DefaultExt := 'bin';
  try
    if not PeSaveDialog.Execute then
      Exit;
    LBytes := HexEditor.ReadBytes(AOffset, Integer(ASize));
    TFile.WriteAllBytes(PeSaveDialog.FileName, LBytes);
    Say(Format('%d bytes saved to %s', [Length(LBytes), PeSaveDialog.FileName]));
  finally
    PeSaveDialog.Filter := 'PE files|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files|*.*';
    PeSaveDialog.DefaultExt := 'exe';
  end;
end;

function SafeFileName(const AText: string): string;
var
  C: Char;
begin
  Result := '';
  for C in AText do
    if CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_', '-', '.']) then
      Result := Result + C
    else
      Result := Result + '_';
end;

procedure TfrmPe.SaveNodeItemClick(Sender: TObject);
begin
  if FNode = nil then
  begin
    Say('Select a node first');
    Exit;
  end;
  SaveBytes(FNode.RangeOffset, FNode.RangeSize, SafeFileName(FNode.Title) + '.bin');
end;

procedure TfrmPe.CopyNodeItemClick(Sender: TObject);
begin
  if FNode <> nil then
    Clipboard.AsText := FNode.Title;
end;

procedure TfrmPe.ClearRichItemClick(Sender: TObject);
var
  LZero: TBytes;
begin
  if (FNode = nil) or (Pos('Rich', FNode.Title) <> 1) or (FNode.RangeSize <= 0) or (FModel = nil) or FModel.Mapped then
  begin
    Say('Select the Rich Header node of a file first');
    Exit;
  end;
  SetLength(LZero, FNode.RangeSize);
  FillChar(LZero[0], Length(LZero), 0);
  if WriteBytesAt(FNode.RangeOffset, LZero) then
  begin
    ReparseClick(nil);
    Say('Rich header cleared (not saved yet; use Save as...)');
  end
  else
    Say('The Rich header could not be cleared');
end;

// Cuts everything behind the last section; a certificate table inside it is cleared as well.
procedure TfrmPe.RemoveOverlayItemClick(Sender: TObject);
var
  LBytes, LNew: TBytes;
  LStart, LSecEntry: Int64;
  LDirBase: Int64;
begin
  if (FNode = nil) or (Pos('Overlay', FNode.Title) <> 1) or (FNode.RangeSize <= 0) or (FModel = nil) or
    FModel.Mapped or (FDocument = nil) then
  begin
    Say('Select the Overlay node of a file first');
    Exit;
  end;
  LStart := FNode.RangeOffset;
  LBytes := HexEditor.ReadAllBytes;
  LNew := Copy(LBytes, 0, LStart);
  LDirBase := FModel.PeOffset + 24 + IfThen(FModel.Is64, 112, 96);
  LSecEntry := LDirBase + 4 * 8;
  if (LSecEntry + 8 <= Length(LNew)) and (PCardinal(@LNew[LSecEntry])^ >= LStart) then
    FillChar(LNew[LSecEntry], 8, 0);
  if not ApplyImage(LBytes, LNew) then
  begin
    Say('The overlay could not be removed');
    Exit;
  end;
  ReparseClick(nil);
  Say(Format('Overlay of %d bytes removed (not saved yet; use Save as...)', [Length(LBytes) - Length(LNew)]));
end;

procedure TfrmPe.SetEntryHereClick(Sender: TObject);
var
  LRow: Integer;
  LLine: TDisasmLine;
  LRva: Cardinal;
  LBytes: TBytes;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := DisasmList.SelectedIndex;
  if (LRow < 0) or (LRow >= FBinder.LineCount) then
  begin
    Say('Select an instruction in the Disassembly tab first');
    Exit;
  end;
  LLine := FBinder.LineAt(LRow);
  if LLine.Address < FModel.ImageBase then
    Exit;
  LRva := Cardinal(LLine.Address - FModel.ImageBase);
  SetLength(LBytes, 4);
  Move(LRva, LBytes[0], 4);
  if WriteBytesAt(FModel.PeOffset + 24 + 16, LBytes) then
  begin
    ReparseClick(nil);
    Say(Format('Entry point set to RVA 0x%s (not saved yet; use Save as...)', [IntToHex(LRva, 8)]));
  end
  else
    Say('The entry point could not be written');
end;

// Marks the selected instruction in the hex view (a bookmark) so it can be found again.
procedure TfrmPe.TagCodeClick(Sender: TObject);
var
  LRow: Integer;
  LLine: TDisasmLine;
  LOffset: Int64;
begin
  if (FModel = nil) or not FModel.Valid or (FDocument = nil) then
    Exit;
  LRow := DisasmList.SelectedIndex;
  if (LRow < 0) or (LRow >= FBinder.LineCount) then
  begin
    Say('Select an instruction in the Disassembly tab first');
    Exit;
  end;
  LLine := FBinder.LineAt(LRow);
  if LLine.Address < FModel.ImageBase then
    Exit;
  if FModel.Mapped then
    LOffset := Int64(LLine.Address - FModel.ImageBase)
  else
    LOffset := LayoutRvaToOffset(FModel.Layout, LLine.Address - FModel.ImageBase);
  if (LOffset < 0) or (LOffset >= HexEditor.DataLength) then
  begin
    Say('This address has no bytes in the file');
    Exit;
  end;
  AddBookmark(LOffset, Format('Tag 0x%s', [IntToHex(LLine.Address - FModel.ImageBase, 8)]), psInfo);
  Say(Format('Tagged 0x%s (bookmark in the hex view)', [IntToHex(LLine.Address - FModel.ImageBase, 8)]));
end;

procedure TfrmPe.SectionFlagsClick(Sender: TObject);
var
  LRow: Integer;
  LText: string;
  LValue: Cardinal;
  LBytes: TBytes;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := SectionList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FModel.Sections)) then
  begin
    Say('Select a section in the Sections tab first');
    Exit;
  end;
  LText := SectionFlags(FModel.Sections[LRow].Characteristics);
  if not LensInputQuery('Section rights', Format('Rights of %s (R W X, "0x..." for raw flags):', [FModel.Sections[LRow].Name]), LText) then
    Exit;
  LText := Trim(LText);
  if StartsText('0x', LText) then
  begin
    if not TryStrToUInt('$' + Copy(LText, 3, MaxInt), LValue) then
    begin
      Say('That is not a hexadecimal number');
      Exit;
    end;
  end
  else
    LValue := SectionFlagsFromText(LText);
  SetLength(LBytes, 4);
  Move(LValue, LBytes[0], 4);
  if WriteBytesAt(FModel.Sections[LRow].HeaderOffset + 36, LBytes) then
  begin
    ReparseClick(nil);
    Say(Format('Characteristics set to 0x%s (not saved yet; use Save as...)', [IntToHex(LValue, 8)]));
  end
  else
    Say('The flags could not be written');
end;

procedure TfrmPe.SaveSectionClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := SectionList.SelectedIndex;
  if (FModel = nil) or (LRow < 0) or (LRow >= Length(FModel.Sections)) then
  begin
    Say('Select a section in the Sections tab first');
    Exit;
  end;
  if FModel.Mapped then
    SaveBytes(FModel.Sections[LRow].VirtualAddress, FModel.Sections[LRow].VirtualSize,
      SafeFileName(FModel.Sections[LRow].Name) + '.bin')
  else
    SaveBytes(FModel.Sections[LRow].RawPointer, FModel.Sections[LRow].RawSize,
      SafeFileName(FModel.Sections[LRow].Name) + '.bin');
end;

{ ---------------------------------------------------------------- go to and comments }

// The OFFSET column of the field table shows the file offset, the RVA or the virtual address.
procedure TfrmPe.AddrClick(Sender: TObject);
const
  Captions: array[0..2] of string = ('Raw', 'RVA', 'VA');
  Headers: array[0..2] of string = ('OFFSET', 'RVA', 'VA');
begin
  FAddrMode := (FAddrMode + 1) mod 3;
  AddrButton.Caption := Captions[FAddrMode];
  if (FCommands <> nil) and (FCommands.Find('pe.addrmode') <> nil) then
    FCommands.Find('pe.addrmode').Caption := 'Offsets: ' + Captions[FAddrMode];
  FieldList.Columns[1].HeaderText := Headers[FAddrMode];
  FieldList.RefreshData;
end;

// Offset (default), r:RVA or v:VA, all hexadecimal.
procedure TfrmPe.GotoEnter(Sender: TObject);
var
  LText: string;
  LValue: UInt64;
  LOffset: Int64;
begin
  if FModel = nil then
    Exit;
  LText := LowerCase(Trim(GotoBox.Text));
  if LText = '' then
    Exit;
  LOffset := -1;
  if StartsStr('r:', LText) or StartsStr('v:', LText) then
  begin
    if not TryStrToUInt64('$' + StringReplace(Copy(LText, 3, MaxInt), '0x', '', []), LValue) then
    begin
      Say('That is not a hexadecimal number');
      Exit;
    end;
    if LText[1] = 'v' then
    begin
      if LValue < FModel.ImageBase then
      begin
        Say('That address is below the image base');
        Exit;
      end;
      LValue := LValue - FModel.ImageBase;
    end;
    LOffset := FModel.RvaToOffset(LValue);
  end
  else if TryStrToUInt64('$' + StringReplace(LText, '0x', '', []), LValue) then
    LOffset := Int64(LValue)
  else
  begin
    Say('That is not a hexadecimal number');
    Exit;
  end;
  if (LOffset < 0) or (LOffset >= HexEditor.DataLength) then
  begin
    Say('That address is not backed by data in this image');
    Exit;
  end;
  ShowRange(LOffset, 1);
  BottomTabs.ActivePage := HexSheet;
  Say(Format('Offset 0x%s', [IntToHex(LOffset, 8)]));
end;

function TfrmPe.CommentFile: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'pe-comments.ini';
end;

procedure TfrmPe.LoadComments;
var
  LIni: TIniFile;
  LKeys: TStringList;
  I: Integer;
  LOffset: Int64;
  LSection: string;
begin
  FComments.Clear;
  if (FModel = nil) or FModel.Mapped or not FileExists(CommentFile) then
    Exit;
  LSection := LowerCase(FModel.FileName);
  try
    LIni := TIniFile.Create(CommentFile);
    LKeys := TStringList.Create;
    try
      LIni.ReadSection(LSection, LKeys);
      for I := 0 to LKeys.Count - 1 do
        if TryStrToInt64('$' + LKeys[I], LOffset) then
          FComments.AddOrSetValue(LOffset, LIni.ReadString(LSection, LKeys[I], ''));
    finally
      LKeys.Free;
      LIni.Free;
    end;
  except
    // Comments are a convenience only.
  end;
end;

procedure TfrmPe.SaveComments;
var
  LIni: TIniFile;
  LPair: TPair<Int64, string>;
  LSection: string;
begin
  if (FModel = nil) or FModel.Mapped then
    Exit;
  try
    ForceDirectories(ExtractFilePath(CommentFile));
    LIni := TIniFile.Create(CommentFile);
    try
      LSection := LowerCase(FModel.FileName);
      LIni.EraseSection(LSection);
      for LPair in FComments do
        LIni.WriteString(LSection, IntToHex(LPair.Key, 8), LPair.Value);
    finally
      LIni.Free;
    end;
  except
    // Comments are a convenience only.
  end;
end;

procedure TfrmPe.CommentItemClick(Sender: TObject);
var
  LField: TPeField;
  LText: string;
begin
  if (FModel = nil) or FModel.Mapped then
  begin
    Say('Comments are kept for files, not for memory images');
    Exit;
  end;
  if not SelectedField(LField) then
    Exit;
  if LField.Offset < 0 then
  begin
    Say('Only fields with an offset can carry a comment');
    Exit;
  end;
  FComments.TryGetValue(LField.Offset, LText);
  if not LensInputQuery('Comment', Format('%s at 0x%s (empty removes the comment):', [LField.Name,
    IntToHex(LField.Offset, 8)]), LText) then
    Exit;
  LText := Trim(LText);
  if LText = '' then
    FComments.Remove(LField.Offset)
  else
    FComments.AddOrSetValue(LField.Offset, LText);
  SaveComments;
  CommentsRefresh;
  FieldList.RefreshData;
end;

{ ---------------------------------------------------------------- editing }

procedure TfrmPe.ModifiedChanged(Sender: TObject);
var
  LChanged: Boolean;
  I: Integer;
begin
  LChanged := (HexEditor.GetModifiedCount > 0) or ((FDocument <> nil) and FDocument.IsDirty);
  if LChanged then
    Caption := FBaseCaption + ' *'
  else
    Caption := FBaseCaption;
  // the tab of the shown file: while switching, the active page can still be the old one
  if (FActive >= 0) and (FActive < FSessions.Count) then
    for I := 0 to FileTabs.PageCount - 1 do
      if FileTabs.Pages[I].Tag = FSessions[FActive].Id then
        FileTabs.Pages[I].Caption := ExtractFileName(FSessions[FActive].Path) + IfThen(LChanged, ' *', '');
end;

// Replaces bytes through the editor so the change can be undone.
function TfrmPe.WriteBytesAt(const AOffset: Int64; const ABytes: TBytes): Boolean;
begin
  if FJob <> nil then
    Exit(False);
  HexEditor.BeginUndoGroup;
  try
    Result := (FDocument <> nil) and (Length(ABytes) > 0) and
      HexEditor.TryDeleteBytes(AOffset, Length(ABytes)) and HexEditor.TryInsertBytes(AOffset, ABytes);
  finally
    HexEditor.EndUndoGroup;
  end;
end;

procedure TfrmPe.EditValueItemClick(Sender: TObject);
var
  LField: TPeField;
  LCurrent, LBytes: TBytes;
  LValue: UInt64;
  LText: string;
  I: Integer;
begin
  if (FModel = nil) or (FDocument = nil) then
  begin
    Say('Only files can be edited; a memory image is read-only');
    Exit;
  end;
  if not SelectedField(LField) then
    Exit;
  if (LField.Offset < 0) or not (LField.Size in [1, 2, 4, 8]) then
  begin
    Say('Only numeric fields with an offset can be edited');
    Exit;
  end;
  LCurrent := HexEditor.ReadBytes(LField.Offset, LField.Size);
  LValue := 0;
  for I := High(LCurrent) downto 0 do
    LValue := (LValue shl 8) or LCurrent[I];
  LText := IntToHex(LValue, LField.Size * 2);
  if not LensInputQuery('Edit value', Format('%s (hex, %d byte(s), little endian in the file):', [LField.Name,
    LField.Size]), LText) then
    Exit;
  if not TryStrToUInt64('$' + Trim(StringReplace(LText, '0x', '', [rfIgnoreCase])), LValue) then
  begin
    Say('That is not a hexadecimal number');
    Exit;
  end;
  SetLength(LBytes, LField.Size);
  for I := 0 to LField.Size - 1 do
    LBytes[I] := Byte((LValue shr (8 * I)) and $FF);
  if WriteBytesAt(LField.Offset, LBytes) then
  begin
    ReparseClick(nil);
    Say(Format('%s set to 0x%s (not saved yet; use Save as...)', [LField.Name, LText]));
  end
  else
    Say('The value could not be written');
end;

procedure TfrmPe.UndoClick(Sender: TObject);
begin
  if IsBusy then
    Exit;
  if HexEditor.CanUndo then
  begin
    HexEditor.Undo;
    ReparseClick(nil);
  end;
end;

procedure TfrmPe.RedoClick(Sender: TObject);
begin
  if IsBusy then
    Exit;
  if HexEditor.CanRedo then
  begin
    HexEditor.Redo;
    ReparseClick(nil);
  end;
end;

// Parses the bytes as they are in the editor, after edits, undo or redo.
procedure TfrmPe.RememberDiskState(const ASession: TPeSession);
begin
  ASession.DiskStamp := 0;
  ASession.DiskSize := -1;
  if (ASession.Path <> '') and FileExists(ASession.Path) then
    try
      ASession.DiskStamp := TFile.GetLastWriteTime(ASession.Path);
      ASession.DiskSize := TFile.GetSize(ASession.Path);
    except
      // a file that cannot be asked is not watched
    end;
end;

// Looks at the file of the shown tab: when it changed on disk the user can reload it.
procedure TfrmPe.WatchTick(Sender: TObject);
var
  LSession: TPeSession;
  LStamp: TDateTime;
  LSize: Int64;
  LDisk, LEditor: TBytes;
  LDirty: Boolean;
  LText: string;
begin
  // asked only while the program is in front: no dialog pops up behind other windows
  if FWatchBusy or not Application.Active or (FJob <> nil) or (FActive < 0) or (FActive >= FSessions.Count) or (FModel = nil) or
    FModel.Mapped or (FDocument = nil) then
    Exit;
  LSession := FSessions[FActive];
  if (LSession.Path = '') or (LSession.DiskSize < 0) or not FileExists(LSession.Path) then
    Exit;
  try
    LStamp := TFile.GetLastWriteTime(LSession.Path);
    LSize := TFile.GetSize(LSession.Path);
  except
    Exit;
  end;
  if (LStamp = LSession.DiskStamp) and (LSize = LSession.DiskSize) then
    Exit;
  FWatchBusy := True;
  try
    // a change that only repeats what the editor already shows (the own Save) is no news
    try
      LDisk := TFile.ReadAllBytes(LSession.Path);
      LEditor := HexEditor.ReadAllBytes;
      if (Length(LDisk) = Length(LEditor)) and
        ((Length(LDisk) = 0) or CompareMem(@LDisk[0], @LEditor[0], Length(LDisk))) then
      begin
        RememberDiskState(LSession);
        Exit;
      end;
    except
      // the file is still being written: ask again with the next tick
      Exit;
    end;
    LDirty := (HexEditor.GetModifiedCount > 0) or FDocument.IsDirty;
    LText := Format('%s was changed on disk.', [ExtractFileName(LSession.Path)]);
    if LDirty then
      LText := LText + ' Reloading discards your unsaved changes.';
    if LensMessageDlg(LText + ' Reload it?', mtConfirmation, [mbYes, mbNo], 0) = mrYes then
      ReloadFromDisk
    else
      RememberDiskState(LSession);
  finally
    FWatchBusy := False;
  end;
end;

// Replaces the shown file by what is on disk now (the tab, its comments and its position stay).
procedure TfrmPe.ReloadFromDisk;
var
  LSession: TPeSession;
  LModel: TPeModel;
  LDocument: THexDocument;
begin
  if (FActive < 0) or (FActive >= FSessions.Count) then
    Exit;
  StashSession;
  LSession := FSessions[FActive];
  try
    LModel := LoadPeModel(LSession.Path);
    LDocument := THexDocument.Create(LSession.Path);
  except
    on E: Exception do
    begin
      Say('Cannot reload: ' + E.Message);
      RememberDiskState(LSession);
      Exit;
    end;
  end;
  if LModel.Valid then
    MatchPackers(FSignatures, LModel.Bytes, LModel.EntryPointOffset, LModel.Packers);
  AddStructurePackers(LModel);
  FNode := nil;
  FDiffs := Default(TPeCompareResult);
  LSession.Diffs := Default(TPeCompareResult);
  LSession.Strings := nil;
  FStrings := nil;
  FreeAndNil(LSession.Model);
  FModel := nil;
  LSession.Model := LModel;
  LSession.Document := LDocument;
  LSession.DocumentRef := LDocument;
  RememberDiskState(LSession);
  ApplySession(LSession, False);
  Say('Reloaded ' + ExtractFileName(LSession.Path));
end;

procedure TfrmPe.ReparseClick(Sender: TObject);
var
  LModel: TPeModel;
begin
  if (FModel = nil) or FModel.Mapped then
    Exit;
  LModel := ParsePeModel(HexEditor.ReadAllBytes, False, FModel.FileName);
  FNode := nil;
  FreeAndNil(FModel);
  FModel := LModel;
  if FModel.Valid then
  begin
    MatchPackers(FSignatures, FModel.Bytes, FModel.EntryPointOffset, FModel.Packers);
    AddStructurePackers(FModel);
  end;
  InsightsRefresh;
  RebuildTree;
  RebuildStrings;
  FillSections;
  ShowSummary;
end;

// Adds imports like PE-bear's Imports Autoadder; the result replaces the editor content as
// several edits, so Undo steps back through them.
procedure TfrmPe.ImportsClick(Sender: TObject);
begin
  ImportsDialog('', '');
end;

// The library name of the import node that is selected in the tree (the node of the DLL or its function
// list); empty when something else is selected.
function TfrmPe.SelectedImportDll: string;
var
  LImports, LDll: TPeNode;
  LPos: Integer;
begin
  Result := '';
  if (FModel = nil) or (FModel.Root = nil) or (FNode = nil) then
    Exit;
  for LImports in FModel.Root.Children do
    if Pos('Imports', LImports.Title) = 1 then
      for LDll in LImports.Children do
        if (LDll = FNode) or (LDll.Children.IndexOf(FNode) >= 0) then
        begin
          // the title is "KERNEL32.dll (286)"
          LPos := Pos(' (', LDll.Title);
          if LPos > 1 then
            Result := Copy(LDll.Title, 1, LPos - 1)
          else
            Result := LDll.Title;
          Exit;
        end;
end;

// The position of the selected library in the import directory (the tree lists the descriptors in that order).
function TfrmPe.SelectedImportIndex(out ADescriptor: Integer): Boolean;
var
  LImports: TPeNode;
  K: Integer;
begin
  Result := False;
  ADescriptor := -1;
  if (FModel = nil) or (FModel.Root = nil) or (FNode = nil) then
    Exit;
  for LImports in FModel.Root.Children do
    if Pos('Imports', LImports.Title) = 1 then
      for K := 0 to LImports.Children.Count - 1 do
        if (LImports.Children[K] = FNode) or (LImports.Children[K].Children.IndexOf(FNode) >= 0) then
        begin
          ADescriptor := K;
          Exit(True);
        end;
end;

// Applies one import change; a new library or function that the real DLL does not have is reported first.
function TfrmPe.ApplyImportEdit(const AEdit: TImportEdit; const AOldDll: string;
  const AFunctions: TArray<string>): Boolean;
var
  LRequests: TArray<TImportRequest>;
  LProblems: TArray<string>;
  LBytes, LResult: TBytes;
  LMessage, LText: string;
  I: Integer;
begin
  Result := False;
  SetLength(LRequests, 1);
  if AEdit.Thunk < 0 then
  begin
    LRequests[0].Dll := AEdit.NewText;
    LRequests[0].Functions := AFunctions;
  end
  else
  begin
    LRequests[0].Dll := AOldDll;
    LRequests[0].Functions := [AEdit.NewText];
  end;
  LProblems := CheckImports(LRequests, ExtractFilePath(FModel.FileName), FModel.Is64);
  if Length(LProblems) > 0 then
  begin
    LText := '';
    for I := 0 to Min(7, High(LProblems)) do
      LText := LText + LProblems[I] + sLineBreak;
    if Length(LProblems) > 8 then
      LText := LText + Format('... and %d more', [Length(LProblems) - 8]) + sLineBreak;
    if LensMessageDlg('The program would not find everything it needs:' + sLineBreak + sLineBreak + LText + sLineBreak +
      'Change the import anyway?', mtWarning, [mbYes, mbNo], 0) <> mrYes then
      Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not EditImports(LBytes, [AEdit], LResult, LMessage) then
  begin
    Say('Import not changed: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The change could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
  Result := True;
end;

// Gives the selected library another name (a library of this system, or one of your own).
procedure TfrmPe.RenameLibraryClick(Sender: TObject);
var
  LIndex: Integer;
  LImports: TArray<TImportEntry>;
  LText: string;
  LEdit: TImportEdit;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  if not SelectedImportIndex(LIndex) then
  begin
    Say('Select a library under Imports in the tree first');
    Exit;
  end;
  LImports := ReadImports(HexEditor.ReadAllBytes);
  if (LIndex < 0) or (LIndex >= Length(LImports)) then
  begin
    Say('That library is not in the import table');
    Exit;
  end;
  LText := LImports[LIndex].Dll;
  if not LensInputQuery('Rename library', Format('New name for %s (all its %d function(s) are then taken from it):',
    [LImports[LIndex].Dll, Length(LImports[LIndex].Functions)]), LText) then
    Exit;
  LEdit.Descriptor := LIndex;
  LEdit.Thunk := -1;
  LEdit.NewText := Trim(LText);
  ApplyImportEdit(LEdit, LImports[LIndex].Dll, LImports[LIndex].Functions);
end;

// Gives the selected function (row of the Functions list of a library) another name, or an ordinal (#123).
procedure TfrmPe.RenameFunctionClick(Sender: TObject);
var
  LIndex, LRow: Integer;
  LImports: TArray<TImportEntry>;
  LText: string;
  LEdit: TImportEdit;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := FieldList.SelectedIndex;
  if not SelectedImportIndex(LIndex) or (FNode = nil) or (FNode.Title <> 'Functions') or (LRow < 0) or
    (LRow >= FRows.Count) then
  begin
    Say('Select a function: open the Functions node of a library and pick a row in the list');
    Exit;
  end;
  LRow := FRows[LRow];
  LImports := ReadImports(HexEditor.ReadAllBytes);
  if (LIndex >= Length(LImports)) or (LRow >= Length(LImports[LIndex].Functions)) then
  begin
    Say('That function is not in the import table');
    Exit;
  end;
  LText := LImports[LIndex].Functions[LRow];
  if not LensInputQuery('Rename function', Format('New name for %s!%s (or #ordinal):',
    [LImports[LIndex].Dll, LImports[LIndex].Functions[LRow]]), LText) then
    Exit;
  LEdit.Descriptor := LIndex;
  LEdit.Thunk := LRow;
  LEdit.NewText := Trim(LText);
  ApplyImportEdit(LEdit, LImports[LIndex].Dll, nil);
end;

// Adds an import of your own and bends every call/jump through the old import address table slot of the selected
// function to it, so just that one function is taken from your library instead; the rest of its old DLL stays as
// it is (NativeLens.PeImportRedirect). A byte scan, not a disassembly: check the result before you trust it.
procedure TfrmPe.RedirectFunctionClick(Sender: TObject);
var
  LIndex, LRow: Integer;
  LImports: TArray<TImportEntry>;
  LValues: TArray<string>;
  LOldDll, LOldFunc: string;
  LProblems: TArray<string>;
  LRequests: TArray<TImportRequest>;
  LText: string;
  I: Integer;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := FieldList.SelectedIndex;
  if not SelectedImportIndex(LIndex) or (FNode = nil) or (FNode.Title <> 'Functions') or (LRow < 0) or
    (LRow >= FRows.Count) then
  begin
    Say('Select a function: open the Functions node of a library and pick a row in the list');
    Exit;
  end;
  LRow := FRows[LRow];
  LImports := ReadImports(HexEditor.ReadAllBytes);
  if (LIndex >= Length(LImports)) or (LRow >= Length(LImports[LIndex].Functions)) then
  begin
    Say('That function is not in the import table');
    Exit;
  end;
  LOldDll := LImports[LIndex].Dll;
  LOldFunc := LImports[LIndex].Functions[LRow];
  LValues := ['', LOldFunc];
  if not LensInputQuery(Format('Redirect %s!%s', [LOldDll, LOldFunc]),
    ['Your own library (name only, e.g. MyHook.dll):', 'Function it exports (or #ordinal), usually the same name:'],
    LValues) then
    Exit;
  LValues[0] := Trim(LValues[0]);
  LValues[1] := Trim(LValues[1]);
  if (LValues[0] = '') or (LValues[1] = '') then
    Exit;
  SetLength(LRequests, 1);
  LRequests[0].Dll := LValues[0];
  LRequests[0].Functions := [LValues[1]];
  LProblems := CheckImports(LRequests, ExtractFilePath(FModel.FileName), FModel.Is64);
  if Length(LProblems) > 0 then
  begin
    LText := '';
    for I := 0 to Min(7, High(LProblems)) do
      LText := LText + LProblems[I] + sLineBreak;
    if Length(LProblems) > 8 then
      LText := LText + Format('... and %d more', [Length(LProblems) - 8]) + sLineBreak;
    if LensMessageDlg('The program would not find everything it needs:' + sLineBreak + sLineBreak + LText + sLineBreak +
      'Redirect it anyway?', mtWarning, [mbYes, mbNo], 0) <> mrYes then
      Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not RedirectImport(LBytes, LIndex, LRow, LValues[0], LValues[1], LResult, LMessage) then
  begin
    Say('Not redirected: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The patch could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

procedure TfrmPe.AddLibraryClick(Sender: TObject);
begin
  ImportsDialog('', 'Add a library');
end;

// A function goes into a descriptor of its own that names the same DLL: the existing import address table cannot
// grow (code points into it), and the loader accepts several descriptors for one library.
procedure TfrmPe.AddFunctionClick(Sender: TObject);
var
  LDll: string;
begin
  LDll := SelectedImportDll;
  if LDll = '' then
  begin
    Say('Select a library under Imports in the tree first');
    Exit;
  end;
  ImportsDialog(LDll + '!', 'Add a function to ' + LDll);
end;

procedure TfrmPe.ImportsDialog(const AInitialText, ACaption: string);
var
  LForm: TfrmImportAdd;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LForm := TfrmImportAdd.Create(Self);
  LForm.FFileDir := ExtractFilePath(FModel.FileName);
  LForm.FIs64 := FModel.Is64;
  LForm.FInitialText := AInitialText;
  LForm.FCaptionText := ACaption;
  try
    if LForm.ShowModal <> mrOk then
      Exit;
    LBytes := HexEditor.ReadAllBytes;
    if not AddImports(LBytes, LForm.FRequests, LForm.FOptions, LResult, LMessage) then
    begin
      Say('Imports not added: ' + LMessage);
      Exit;
    end;
  finally
    LForm.Free;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The patch could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

// Replaces the editor content by AResult as several edits that form one Undo step:
// changed bytes inside the common length are patched, a longer result is appended to,
// a shorter one is cut.
function TfrmPe.ApplyImage(const AOld, ANew: TBytes): Boolean;
begin
  Result := False;
  if FJob <> nil then
    Exit;
  // all the edits of this operation are undone (and redone) with one Undo
  HexEditor.BeginUndoGroup;
  try
    Result := ApplyImageEdits(AOld, ANew);
  finally
    HexEditor.EndUndoGroup;
  end;
end;

function TfrmPe.ApplyImageEdits(const AOld, ANew: TBytes): Boolean;
var
  LStart, LEnd, LLimit: Int64;
begin
  Result := False;
  LLimit := Min(Length(AOld), Length(ANew));
  LStart := 0;
  while LStart < LLimit do
  begin
    if AOld[LStart] = ANew[LStart] then
    begin
      Inc(LStart);
      Continue;
    end;
    LEnd := LStart;
    while (LEnd < LLimit) and ((AOld[LEnd] <> ANew[LEnd]) or
      ((LEnd + 1 < LLimit) and (AOld[LEnd + 1] <> ANew[LEnd + 1])) or
      ((LEnd + 2 < LLimit) and (AOld[LEnd + 2] <> ANew[LEnd + 2]))) do
      Inc(LEnd);
    if not WriteBytesAt(LStart, Copy(ANew, LStart, LEnd - LStart)) then
      Exit;
    LStart := LEnd;
  end;
  if Length(ANew) > LLimit then
    if not HexEditor.TryInsertBytes(LLimit, Copy(ANew, LLimit, Length(ANew) - LLimit)) then
      Exit;
  if Length(AOld) > LLimit then
    if not HexEditor.TryDeleteBytes(LLimit, Length(AOld) - LLimit) then
      Exit;
  Result := True;
end;

// Adds an empty section (name, size and rights are asked in one line).
procedure TfrmPe.RebaseClick(Sender: TObject);
var
  LText: string;
  LBase: UInt64;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LText := '0x' + IntToHex(FModel.ImageBase, 1);
  if not LensInputQuery('Rebase image', 'New image base (hex, multiple of 0x10000):', LText) then
    Exit;
  if not TryStrToUInt64('$' + StringReplace(Trim(LText), '0x', '', [rfIgnoreCase]), LBase) then
  begin
    Say('That is not a hexadecimal number');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not RebaseImage(LBytes, LBase, LResult, LMessage) then
  begin
    Say('Not rebased: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The rebased image could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

procedure TfrmPe.RealignClick(Sender: TObject);
var
  LText: string;
  LAlign: Cardinal;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LText := '0x200';
  if not LensInputQuery('Change file alignment', 'New file alignment (hex, power of two, 200 to 10000):', LText) then
    Exit;
  if not TryStrToUInt('$' + StringReplace(Trim(LText), '0x', '', [rfIgnoreCase]), LAlign) then
  begin
    Say('That is not a hexadecimal number');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not RealignImage(LBytes, LAlign, LResult, LMessage) then
  begin
    Say('Not realigned: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The realigned image could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

procedure TfrmPe.AddSectionClick(Sender: TObject);
const
  MaxSectionFile = 256 * 1024 * 1024;
var
  LDialog: TLensOpenDialog;
  LText: string;
  LParts: TArray<string>;
  LRequest: TSectionRequest;
  LSize: Cardinal;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LText := '.new, 1000, RW';
  if not LensInputQuery('Add section', 'Name, size (hex; 0 = the size of the file you pick next) and rights (R W X):', LText) then
    Exit;
  LParts := LText.Split([',']);
  if (Length(LParts) <> 3) or not TryStrToUInt('$' + StringReplace(Trim(LParts[1]), '0x', '', [rfIgnoreCase]), LSize) then
  begin
    Say('Use the form name, size, rights  (for example .new, 1000, RW)');
    Exit;
  end;
  LRequest.Name := Trim(LParts[0]);
  LRequest.VirtualSize := LSize;
  LRequest.Characteristics := SectionFlagsFromText(LParts[2]);
  LRequest.Data := nil;
  // the content can come from a file (the section is at least as large as the file)
  if LensMessageDlg('Take the content of the new section from a file?', mtConfirmation, [mbYes, mbNo], 0) = mrYes then
  begin
    LDialog := TLensOpenDialog.Create(Self);
    try
      LDialog.Title := 'Content of the new section';
      if not LDialog.Execute then
        Exit;
      if TFile.GetSize(LDialog.FileName) > MaxSectionFile then
      begin
        Say(Format('The file is larger than %d MB', [MaxSectionFile div (1024 * 1024)]));
        Exit;
      end;
      LRequest.Data := TFile.ReadAllBytes(LDialog.FileName);
    finally
      LDialog.Free;
    end;
  end;
  LBytes := HexEditor.ReadAllBytes;
  if not AddSectionToImage(LBytes, LRequest, LResult, LMessage) then
  begin
    Say('Section not added: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The new section could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

procedure TfrmPe.DeleteSectionClick(Sender: TObject);
var
  LRow: Integer;
  LBytes, LResult: TBytes;
  LMessage: string;
begin
  if (FModel = nil) or FModel.Mapped or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Open a valid PE file first (memory images cannot be patched)');
    Exit;
  end;
  LRow := SectionList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FModel.Sections)) then
  begin
    Say('Select a section in the Sections tab first');
    Exit;
  end;
  if LensMessageDlg(Format('Delete section %s with its data from the file?', [FModel.Sections[LRow].Name]),
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  LBytes := HexEditor.ReadAllBytes;
  if not DeleteSectionFromImage(LBytes, LRow, LResult, LMessage) then
  begin
    Say('Section not deleted: ' + LMessage);
    Exit;
  end;
  if not ApplyImage(LBytes, LResult) then
  begin
    Say('The change could not be written');
    Exit;
  end;
  ReparseClick(nil);
  Say(LMessage);
end;

procedure TfrmPe.ChecksumClick(Sender: TObject);
var
  LBytes: TBytes;
  LChecksum: Cardinal;
  LOffset: Int64;
  LPatch: TBytes;
begin
  if (FModel = nil) or (FDocument = nil) or not FModel.Valid then
  begin
    Say('Only a valid PE file can get a new checksum');
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  LChecksum := ComputePeChecksum(LBytes, FModel.PeOffset);
  LOffset := FModel.PeOffset + 24 + 64;
  SetLength(LPatch, 4);
  Move(LChecksum, LPatch[0], 4);
  if WriteBytesAt(LOffset, LPatch) then
  begin
    ReparseClick(nil);
    Say(Format('Checksum set to 0x%s (not saved yet)', [IntToHex(LChecksum, 8)]));
  end;
end;

procedure TfrmPe.SaveAsClick(Sender: TObject);
var
  LFindings: TArray<TSaveFinding>;
  LChanged: Boolean;
  LNote: string;
begin
  if FDocument = nil then
  begin
    Say('Only files can be saved; use the hex window to dump memory');
    Exit;
  end;
  PeSaveDialog.FileName := ExtractFileName(FModel.FileName);
  if not PeSaveDialog.Execute then
    Exit;
  // check the bytes that are about to be written, before anything is written
  LChanged := (HexEditor.GetModifiedCount > 0) or FDocument.IsDirty;
  LFindings := CheckImageBeforeSave(HexEditor.ReadAllBytes, LChanged);
  LNote := '';
  if WorstSeverity(LFindings) >= ssWarning then
  begin
    if LensMessageDlg('The file has problems:' + sLineBreak + sLineBreak + SaveFindingsText(LFindings) + sLineBreak +
      sLineBreak + 'Save it anyway?', mtWarning, [mbYes, mbNo], 0, mbNo) <> mrYes then
    begin
      Say('Not saved: ' + IntToStr(Length(LFindings)) + ' finding(s) in the file');
      Exit;
    end;
    LNote := Format(' (%d finding(s) ignored)', [Length(LFindings)]);
  end;
  try
    FDocument.SaveAs(PeSaveDialog.FileName);
    Say('Saved to ' + PeSaveDialog.FileName + LNote);
  except
    on E: Exception do
      Say('Save failed: ' + E.Message);
  end;
end;

// Compares this file with a second one: differing fields and section bytes.
procedure TfrmPe.CompareFileClick(Sender: TObject);
var
  LOther: TPeModel;
begin
  if (FModel = nil) or FModel.Mapped then
  begin
    Say('Open a file first');
    Exit;
  end;
  if not PeOpenDialog.Execute then
    Exit;
  try
    LOther := LoadPeModel(PeOpenDialog.FileName);
  except
    on E: Exception do
    begin
      Say('Cannot read the second file: ' + E.Message);
      Exit;
    end;
  end;
  FreeAndNil(FDisk);
  FDisk := LOther;
  FDiffs := ComparePeFiles(FModel, FDisk);
  FillDiffs;
  BottomTabs.ActivePage := DiffSheet;
  Say(Format('%s  (compared with %s)', [FDiffs.Verdict, ExtractFileName(FDisk.FileName)]));
end;

// A branch target inside the file image is shown in the hex view.
// What a place in the text of a row means here: an address is a virtual address of the image (or else a file offset) and opens in the hex view, as code
// with Shift; a file or a module next to this file opens in its own PE window.
function TfrmPe.ListFollowHandlers: TFollowHandlers;
begin
  Result := Default(TFollowHandlers);
  Result.OnAddress := procedure(AAddress: UInt64; ADisassemble: Boolean)
    begin
      if (FModel <> nil) and FModel.Valid and (AAddress >= FModel.ImageBase) and (AAddress - FModel.ImageBase <= High(Cardinal)) then
      begin
        if ADisassemble then
          DisassembleAtRva(Cardinal(AAddress - FModel.ImageBase))
        else
          Follow(AAddress);
      end
      else if AAddress < UInt64(High(Int64)) then
      begin
        BottomTabs.ActivePage := HexSheet;
        ShowRange(Int64(AAddress), 16);
      end;
    end;
  Result.OnPath := procedure(const APath: string)
    begin
      if FileExists(APath) then
        ShowPeWindow(APath)
      else
        Say('That file does not exist (any more): ' + APath);
    end;
  Result.OnModule := procedure(const AName: string)
    var
      LPath: string;
    begin
      LPath := '';
      if (FModel <> nil) and (FModel.FileName <> '') then
        LPath := IncludeTrailingPathDelimiter(ExtractFilePath(FModel.FileName)) + AName;
      if (LPath = '') or not FileExists(LPath) then
        LPath := IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot')) + 'System32\' + AName;
      if FileExists(LPath) then
        ShowPeWindow(LPath)
      else
        Say('The module ' + AName + ' was not found next to this file or in System32');
    end;
end;

procedure TfrmPe.Follow(const ATarget: UInt64);
var
  LOffset: Int64;
begin
  if (FModel = nil) or (ATarget < FModel.ImageBase) then
    Exit;
  LOffset := FModel.RvaToOffset(ATarget - FModel.ImageBase);
  if LOffset >= 0 then
  begin
    ShowRange(LOffset, 16);
    BottomTabs.ActivePage := HexSheet;
  end
  else
    SummaryLabel.Caption := Format('Target 0x%s is not backed by file data', [IntToHex(ATarget, 16)]);
end;

initialization
  OpenPeFile := procedure(const APath: string)
    begin
      if FileExists(APath) then
        ShowPeWindow(APath);
    end;

end.
