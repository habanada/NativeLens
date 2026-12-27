// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.HexWindow;

// Hex view in its own window: process memory or a file, address expressions,
// history, bookmarks with names, disassembly and strings of the loaded range.

interface

uses
  NativeLens.GUI.FileDialogs,
  Winapi.Windows, System.SysUtils, System.Classes, System.Types, System.Math, System.StrUtils,
  System.Generics.Collections, System.Generics.Defaults, System.UITypes, System.IniFiles,
  Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.ComCtrls, Vcl.Dialogs, Vcl.Clipbrd,
  NimbusForms.Theming.Form,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.TextBox, NimbusForms.Controls.Button,
  NimbusForms.Controls.Splitter, NimbusForms.HexEditor.Control, NimbusForms.HexEditor.DataSource,
  NimbusForms.HexEditor.FileDataSource, NimbusForms.HexEditor.Document, NimbusForms.HexEditor.Bookmarks, NimbusForms.Theming.Types,
  NimbusForms.Theming.Manager,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Images, NativeProcesses.Monitoring.ImageSnapshots,
  NativeLens.HexSource, NativeLens.Disasm, NativeLens.DisasmNotes, NativeLens.PeExtras,
  NimbusForms.HexEditor.SearchService, NimbusForms.HexEditor.Search, NativePattern, NativePattern.Core,
  NativeLens.Layout, NativeLens.GUI.DisasmView, NativeLens.GUI.ListCopy, NativeLens.GUI.Follow, NativeLens.HexQuery, NativeLens.GUI.HexMap, NativeLens.PeTree, NativeLens.Transform,
  NimbusForms.HexEditor.InspectorControl, Winapi.Messages, System.Hash, Vcl.Menus,
  NimbusForms.Controls.MenuBar, NimbusForms.Controls.ToolBar, NimbusForms.Controls.NotificationBar, NimbusForms.Controls.NotificationBar.Types,
  NimbusForms.Controls.Types, NativeLens.GUI.Commands, NimbusForms.HexEditor.Session, NimbusForms.HexEditor.Clipboard, NimbusForms.HexEditor.TextColumn, NimbusForms.HexEditor.Undo, NimbusForms.HexEditor.Types, NimbusForms.HexEditor.Numeric, NimbusForms.HexEditor.SearchProviders, NativeLens.GUI.Progress, NativeLens.GUI.StateJson, NativeLens.WinHash, System.Threading, NimbusForms.HexEditor.Pattern, NimbusForms.HexEditor.PatternParser, NimbusForms.HexEditor.PatternSearch, NativeLens.HexShift, NativeLens.GUI.About, NativeLens.GUI.Shortcuts, NimbusForms.Controls.ToolTip, NimbusForms.HexEditor.RenderContext, NativeLens.HexStruct, Winapi.ShellAPI, NimbusForms.Rendering.IDEScrollBar, System.RegularExpressions, System.IOUtils, NativeLens.HexStats, NativeLens.HexDiff, NativeLens.FolderSearch, NativeLens.HexRegions, NativeLens.HexExport, NativeLens.HexValues, NativeLens.HexHash, NativeLens.HexTlsh, NativeLens.HexViz, NativeLens.HexText, NativeLens.HexCode, NativeLens.HexImport, NativeLens.HexAnomalies, NativeLens.YaraScan, Yara, System.JSON, Vcl.Printers, NimbusForms.HexEditor.Options, NimbusForms.Controls.ComboBox, NimbusForms.Controls.CheckBox, NativeLens.TransformSolve, NativeLens.SolveParallel, NativeLens.HexScriptExamples,
  Vcl.ExtCtrls, NimbusForms.Menus.PopupMenu, NativeLens.GUI.ScrollView;

type
  // what a pixel of a picture stands for (the same for the pane and for the window of its own)
  TVizMap = record
    Mode: Integer;
    Base, Length: Int64;
    BitmapWidth, BytesPerPixel, PixelW, PixelH: Integer;
  end;

  // One picture of the Visual tab: the pictures stand side by side
  TVizPane = class
  public
    Panel: TThemedPanel;
    ModeBox: TThemedComboBox;
    WidthBox: TThemedComboBox;
    Scroll: TLensScrollView;
    Image: TImage;
    Pixels: TPixelImage;
    // the place in the file that the first byte of the picture stands for, and how many bytes it shows
    Base, Length: Int64;
    UsedMode, BytesPerPixel, BitmapWidth: Integer;
    Fit: Boolean;
    Map: TVizMap;
    MaxButton, WindowButton: TThemedButton;
  end;

  // The folder search runs in a thread; the job is shared by the window and the thread (interface: it lives as long as one of them holds it). Alive is set to False when the window is gone.
  TFolderJob = class(TInterfacedObject)
  public
    Alive: Boolean;
    Cancel: Boolean;
    Running: Boolean;
    constructor Create;
    // asked by a search that runs in the background: True when it is to stop (stopped, or the window is gone)
    function Stopped: Boolean;
  end;

  THexHit = record
    Offset: Int64;
    Length: Integer;
    Kind: string;
  end;

  TfrmHex = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    BackButton: TThemedButton;
    ForwardButton: TThemedButton;
    GotoBox: TThemedTextBox;
    GotoButton: TThemedButton;
    FindButton: TThemedButton;
    BookmarkButton: TThemedButton;
    RemoveButton: TThemedButton;
    DisasmButton: TThemedButton;
    SaveButton: TThemedButton;
    InfoLabel: TThemedLabel;
    BottomTabs: TThemedTabControl;
    DisasmSheet: TTabSheet;
    DisasmList: TThemedVirtualList;
    BookmarkSheet: TTabSheet;
    BookmarkList: TThemedVirtualList;
    StringsSheet: TTabSheet;
    StringList: TThemedVirtualList;
    HexSplitter: TThemedSplitter;
    HexEditor: TThemedHexEditor;
    SaveDialog: TLensSaveDialog;
    procedure FormCreate(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormDestroy(Sender: TObject);
  public
    procedure JumpTo(const AOffset: Int64);
    procedure DisassembleAtCursor;
    // Opens a file in this window (the stand-alone program: the first file is the main window, more files open as windows of their own)
    function OpenFile(const APath: string): Boolean;
    // An offset or an expression as the box "go to" takes it (0x1F40, +20, module+offset in memory); False if the text cannot be read
    function GotoText(const AText: string): Boolean;
    // The commands of the command line (/run, /flow, /goto, /delay, /quit): done by a timer after the window is there; with AQuit the program ends when they are done and nothing
    // is running any more (B-039: the options were accepted and then ignored)
    procedure ScheduleCommands(const ARuns: TArray<string>; const AGoto: string; ADelayMs: Integer; AQuit: Boolean);
    // Shows a part of the file: the bytes are selected and the view goes there (the sections, the overlay and the embedded files of the PE window)
    procedure ShowRange(const AOffset, ALength: Int64);
    // Named parts of the file for the colour map next to the editor (from the analysis: YARA hits, embedded files, strings ...); they come in addition to the parts that the PE parser
    // finds by itself (headers, sections, overlay)
    procedure SetRegions(const ARegions: THexRegions);
    // the parts from a JSON file (Auto, step `regions`; /regions:<file> of NativeLens.Hex)
    function LoadRegionsFile(const APath: string): Boolean;
    // a project (file, bookmarks, names, pictures, view) of NativeLens Hex
    function LoadProjectFile(const APath: string): Boolean;
  protected
    procedure CreateWnd; override;
    procedure WMDropFiles(var AMessage: TWMDropFiles); message WM_DROPFILES;
  private
    FMap: THexMapBinder;
    FAutoRegions: THexRegions;
    FExtraRegions: THexRegions;
    // bytes that are not a file (a transformation result): the window keeps them
    FIsBytes: Boolean;
    FData: TBytes;
    // the document of a file (the editor of the PE window works on the same kind: pieces, undo, Save and SaveAs); FDocKeep keeps it alive
    FDocument: THexDocument;
    FDocKeep: IHexDataSource;
    // the data inspector (NimbusForms): the value under the cursor as integers, floats, times, text ...
    FInspector: TThemedVirtualList;
    // the data inspector: the rows for the bytes at the cursor
    FValueRows: THexValueRows;
    FValueBig: Boolean;
    FValuePointer: UInt64;
    FValuePointerRow: Integer;
    // the pictures of the bytes (tab Visual)
    FVizSheet: TTabSheet;
    FVizHost: TThemedPanel;
    FVizPanes: TObjectList<TVizPane>;
    FVizSelection: TThemedCheckBox;
    FVizAdd, FVizRemove, FVizRedraw, FVizMax: TThemedButton;
    FVizLegend: TThemedCheckBox;
    FVizSolo: Integer;
    FVizMaxed: Boolean;
    FVizBottomHeight: Integer;
    // the width of the bytes per row was chosen by "fit to window"
    FBytesAuto: Boolean;
    // The count of the changes of the bytes. What was found out from the bytes (the PE structure, the parts, the strings, the functions, the references, the anomalies, the
    // pictures) belongs to a count; when the count has moved on, it is made again before it is shown or used.
    FRevision: Integer;
    // the count of the changes when the Statistics tab was filled, and where the disassembly on its tab starts (made again after a change)
    FStatMadeAt: Integer;
    FDisasmFrom: Int64;
    FDisasmCount: Int64;
    FAnalysisRevision: Integer;
    FRefreshTimer: TTimer;
    FPendingRuns: TArray<string>;
    FPendingGoto: string;
    FPendingDelay: Integer;
    FPendingFrom: UInt64;
    FPendingQuit, FPendingDone: Boolean;
    FPendingTimer: TTimer;
    FScriptRunning: Boolean;
    // a long job with the progress window runs (search, statistics, hashes, comparison): the keys are not used and the window is not closed
    FSearching: Boolean;
    // the other file while it is compared
    FDiffStream: TFileStream;
    // how the last script ended (for the snapshot): the job, the process, the time, the way it ended
    FScriptNote: string;
    FUnreadable: TArray<TMemoryHole>;
    // the structure that was laid over the bytes (kept so that it is read again after a change)
    FStructAppliedName: string;
    FStructAppliedOffset: Int64;
    FVizSaved: array[0..5] of Boolean;
    FVizBottomAlign: TAlign;
    FHexMenu: TThemedPopupMenu;
    FFollowHandlers: TFollowHandlers;
    // the text viewer (tab Text), the last change
    FTextSheet: TTabSheet;
    FTextCodec: TThemedComboBox;
    FTextList: TThemedVirtualList;
    FTextLines: TStringList;
    FLastEdit: Int64;
    // settings of the view
    FReadOnly, FFullScreen: Boolean;
    // the bytes of the parts are tinted (False = tinted)
    FNoTint: Boolean;
    // the widths of the two lists at the sides: the ones that the person chose, and the ones that FitDocks set last
    FWantLeft, FWantRight: Integer;
    FFitLeft, FFitRight: Integer;
    // every message is a pop-up with a timer (False: only warnings and errors pop up, the rest is written in the status line)
    FNoteAll: Boolean;
    FSavedBounds: TRect;
    FSavedBorder: TFormBorderStyle;
    FSavedState: TWindowState;
    FHiddenKinds: TStringList;
    FRecentMenu: TThemedPopupMenu;
    FBytesPerRow: Integer;
    // the anomalies of a PE file
    FAnomalySheet: TTabSheet;
    // the history of the changes (what the editor can take back), the text column and its menu
    FHistorySheet: TTabSheet;
    FHistoryList: TThemedVirtualList;
    FHistoryRows: TArray<THexUndoInfo>;
    FEncodingMenu: TThemedPopupMenu;
    FTextColumnName: string;
    // the file of an own character table for the text column ('' for a built-in encoding), the colours by the kind of a byte, the menu of the number formats
    FTextTableFile: string;
    FByteClasses: Boolean;
    FDataMenu: TThemedPopupMenu;
    FAnomalyList: TThemedVirtualList;
    FAnomalies: THexAnomalies;
    // references to a place
    FXrefSheet: TTabSheet;
    FXrefList: TThemedVirtualList;
    FXrefs: THexXrefs;
    FXrefTarget: Int64;
    // YARA, scripts
    FYara: TYaraSession;
    FYaraFolder: string;
    FLastScript: string;
    FScriptGroup: TMenuItem;
    // the places where functions probably start (a guess, see NativeLens.HexCode)
    FFuncStarts: TArray<Int64>;
    FFuncReady: Boolean;
    FRightSplitter: TThemedSplitter;
    // the commands, the menu bar, the tool bar and the timed notes (the same parts as the PE window)
    FCommands: TLensCommands;
    // the tip of a byte (the themed tip with bold, code and line breaks)
    FByteTip: TThemedToolTip;
    FMenuBar: TThemedMenuBar;
    FToolBar: TThemedToolBar;
    FNoteBar: TThemedIdeNotificationBar;
    // the find bar over the hex view (Ctrl+F)
    FFindPanel: TThemedPanel;
    FFindBox: TThemedTextBox;
    FFindPrevButton: TThemedButton;
    FFindNextButton: TThemedButton;
    FFindAllButton: TThemedButton;
    FFindCloseButton: TThemedButton;
    FFindCount: TThemedLabel;
    FLastQuery: string;
    // the left side: the parts of the file (headers, sections, overlay, hits of the analysis)
    // the structure tab: a structure laid over the bytes at the cursor (NativeLens.HexStruct)
    FStructSheet: TTabSheet;
    FStructBox: TThemedTextBox;
    FStructApply: TThemedButton;
    FStructTypes: TThemedButton;
    FStructParts: TThemedButton;
    FStructEdit: TThemedButton;
    FStructList: TThemedVirtualList;
    FStructDefs: THexStructDefs;
    FStructFields: THexFieldValues;
    FStructNames: TStringList;
    FStructShowsNames: Boolean;
    // the parts that the person made (notes on the selection), kept in hex-notes.ini like the bookmarks
    FUserRegions: THexRegions;
    // the PE model of the file (nil for a file that is no PE file): RVA, virtual address and section of the cursor, go to r:/v:, the entry point
    FPeModel: TPeModel;
    // the statistics tab (entropy, histogram figures, a guess of a xor key) and the comparison with another file
    // the search in the files of a folder (Ctrl+Shift+G), in a thread
    FFolderSheet: TTabSheet;
    FFolderList: TThemedVirtualList;
    FFolderHits: TFolderHits;
    FFolderJob: TFolderJob;
    FFolderRef: IInterface;
    FFolderQuery: string;
    FStatSheet: TTabSheet;
    FStatList: TThemedVirtualList;
    FStatLines: TStringList;
    FDiff: THexDiffResult;
    FDiffFile: string;
    FLeftDock: TThemedPanel;
    FLeftSplitter: TThemedSplitter;
    FRegionList: TThemedVirtualList;
    FRegionBox: TThemedTextBox;
    FRegionView: TList<Integer>;
    FAllRegions: THexRegions;
    // the transformation tab: a chain such as `xor 5a | unbase64 | inflate` on the selection (or the whole file); the result opens in a window of its own
    FTransformSheet: TTabSheet;
    FChainBox: TThemedTextBox;
    FChainButton: TThemedButton;
    FChainHelpButton: TThemedButton;
    FChainLog: TThemedVirtualList;
    FChainLines: TStringList;
    // "Try": the selection tried with the methods of the chain (all or one) and with keys (the texts of the list, the texts of the file); the hits are listed, a double click
    // opens the result
    FTryPanel: TThemedPanel;
    FTryMethod: TThemedComboBox;
    FTryKeys: TThemedTextBox;
    FTryFileKeys: TThemedCheckBox;
    FTryButton: TThemedButton;
    FTryList: TThemedVirtualList;
    FTryHits: TSolveHits;
    FTryJob: TFolderJob;
    FTryRef: IInterface;
    FIsMemory: Boolean;
    FPid: Cardinal;
    FBase: UInt64;
    FLength: Int64;
    FTitle: string;
    FFile: string;
    FFileBase: UInt64;
    FIs64: Boolean;
    FReader: TProcessMemorySource;
    FModules: TArray<TNativeImageInfo>;
    FHistory: TList<Int64>;
    FHistoryPos: Integer;
    FBinder: TDisasmListBinder;
    FBookmarks: TArray<THexBookmark>;
    FLoadingBookmarks: Boolean;
    FStrings: TArray<TFoundString>;
    FStringView: TList<Integer>;
    FStringFilter: string;
    FStringsLimited: Boolean;
    // set by a piece callback of ReadPieces: no more pieces are needed
    FPiecesStop: Boolean;
    // the search tab: all places of a text or of bytes with wildcards in the loaded range (NativePattern), with a jump to each
    FSearchSheet: TTabSheet;
    FSearchBox: TThemedTextBox;
    FSearchButton: TThemedButton;
    FSearchList: TThemedVirtualList;
    FHits: TArray<THexHit>;
    procedure BuildSearchTab;
    procedure SearchAllClick(Sender: TObject);
    procedure HitItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure HitText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure HitActivate(Sender: TObject; AIndex: Integer);
    procedure HexFormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    function LoadMemory(const APid: Cardinal; const ACreateTime: Int64; const ABase: UInt64;
      const ALength: Int64; const ATitle: string): Boolean;
    function LoadFile(const APath: string): Boolean;
    procedure AfterLoad;
    function ReadBytes(const AOffset: Int64; const ACount: Integer): TBytes;
    function AddressOf(const AOffset: Int64): UInt64;
    function ModuleOfAddress(const AAddress: UInt64): string;
    function ResolveExpression(const AText: string; out AOffset: Int64): Boolean;
    procedure NavigateTo(const AOffset: Int64; const ASelectLength: Int64; const ARecord: Boolean);
    procedure CursorChanged(Sender: TObject);
    procedure GotoClick(Sender: TObject);
    procedure FindClick(Sender: TObject);
    procedure BackClick(Sender: TObject);
    procedure ForwardClick(Sender: TObject);
    procedure BookmarkClick(Sender: TObject);
    procedure RemoveClick(Sender: TObject);
    procedure DisasmClick(Sender: TObject);
    procedure SaveClick(Sender: TObject);
    procedure FollowTarget(const ATarget: UInt64);
    procedure RefreshBookmarks;
    function BookmarkFile: string;
    procedure LoadBookmarks;
    procedure SaveBookmarks;
    procedure BookmarksChanged(Sender: TObject);
    procedure BookmarkItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure BookmarkText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure BookmarkActivate(Sender: TObject; AIndex: Integer);
    procedure RebuildStrings;
    procedure RefilterStrings;
    procedure StringItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure StringText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure StringActivate(Sender: TObject; AIndex: Integer);
    procedure StringFilterRequested(Sender: TObject; const AFilterText: string; var AItemCount: Integer);
    procedure ApplyRegions;
    procedure RegionClicked(Sender: TObject; const ARegion: THexRegion);
    procedure BuildInspectorTab;
    procedure BuildTransformTab;
    procedure BuildChrome;
    procedure SetupCommands;
    procedure Notify(const AText: string; const ASeverity: TNimbusNotificationSeverity = nnsInfo; const AMilliseconds: Integer = 4000);
    procedure NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
    procedure HexShortCut(var Msg: TWMKey; var Handled: Boolean);
    function HasData: Boolean;
    function HasSelection: Boolean;
    function CanEditData: Boolean;
    function NoChangeReason(const AWhat: string): string;
    function NotPossibleReason(const AId: string): string;
    procedure BuildFindBar;
    procedure FindStep(const AForward: Boolean);
    procedure FindBoxEnter(Sender: TObject);
    procedure FindPrevClick(Sender: TObject);
    procedure FindNextClick(Sender: TObject);
    procedure FindAllButtonClick(Sender: TObject);
    procedure FindCloseClick(Sender: TObject);
    procedure BuildLeftDock;
    procedure RefreshRegionList;
    procedure RegionFilterChanged(Sender: TObject);
    procedure RegionItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure RegionText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure RegionActivate(Sender: TObject; AIndex: Integer);
    procedure CmdOpen(Sender: TObject);
    procedure CmdShowFolder(Sender: TObject);
    procedure CmdCopyPath(Sender: TObject);
    procedure CmdCopyName(Sender: TObject);
    procedure CmdReload(Sender: TObject);
    procedure CmdFileProperties(Sender: TObject);
    procedure CmdRecent(Sender: TObject);
    procedure RecentClick(Sender: TObject);
    procedure NoteRecent(const APath: string);
    function RecentFiles: TArray<string>;
    procedure CmdOpenNew(Sender: TObject);
    procedure CmdSave(Sender: TObject);
    procedure CmdSaveAs(Sender: TObject);
    procedure CmdSaveSelection(Sender: TObject);
    procedure CmdNewWindow(Sender: TObject);
    procedure CmdCloseWindow(Sender: TObject);
    procedure CmdUndo(Sender: TObject);
    procedure CmdRedo(Sender: TObject);
    procedure CmdCopyHex(Sender: TObject);
    procedure CmdCopyAscii(Sender: TObject);
    procedure CmdCopyCSharp(Sender: TObject);
    procedure CmdCopyDump(Sender: TObject);
    procedure CmdCopyHtml(Sender: TObject);
    procedure CmdCopyJson(Sender: TObject);
    procedure CmdCopyBase64(Sender: TObject);
    procedure CmdCopySql(Sender: TObject);
    procedure CmdPasteInsert(Sender: TObject);
    procedure CmdPasteOverwrite(Sender: TObject);
    procedure CmdSelectAll(Sender: TObject);
    procedure CmdFill(Sender: TObject);
    procedure CmdNop(Sender: TObject);
    procedure CmdDeleteSelection(Sender: TObject);
    procedure CmdBookmark(Sender: TObject);
    procedure CmdNextBookmark(Sender: TObject);
    procedure CmdPrevBookmark(Sender: TObject);
    procedure CmdFind(Sender: TObject);
    procedure CmdFindNext(Sender: TObject);
    procedure CmdFindPrev(Sender: TObject);
    procedure CmdFindAll(Sender: TObject);
    procedure CmdReplace(Sender: TObject);
    procedure CmdGoto(Sender: TObject);
    procedure CmdBack(Sender: TObject);
    procedure CmdForward(Sender: TObject);
    procedure CmdStart(Sender: TObject);
    procedure CmdEnd(Sender: TObject);
    procedure CmdNextRegion(Sender: TObject);
    procedure CmdPrevRegion(Sender: TObject);
    procedure CmdToggleInspector(Sender: TObject);
    procedure CmdToggleRegions(Sender: TObject);
    procedure CmdToggleBottom(Sender: TObject);
    procedure CmdDisasm(Sender: TObject);
    procedure CmdTransformTab(Sender: TObject);
    procedure CmdStringsTab(Sender: TObject);
    procedure CmdOpenSelection(Sender: TObject);
    procedure CmdHash(Sender: TObject);
    procedure CmdBigEndian(Sender: TObject);
    procedure CmdShortcuts(Sender: TObject);
    procedure CmdAbout(Sender: TObject);
    procedure IconizeButtons;
    procedure BuildStructTab;
    function StructFile: string;
    procedure LoadStructDefs;
    function GuessStruct: string;
    procedure StructApplyClick(Sender: TObject);
    procedure StructTypesClick(Sender: TObject);
    procedure StructPartsClick(Sender: TObject);
    procedure StructEditClick(Sender: TObject);
    procedure StructItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure StructText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure StructActivate(Sender: TObject; AIndex: Integer);
    procedure CmdStruct(Sender: TObject);
    function NotesFile: string;
    procedure LoadNotes;
    procedure SaveNotes;
    procedure CmdAnnotate(Sender: TObject);
    procedure CmdAnnotateRemove(Sender: TObject);
    procedure CmdEntry(Sender: TObject);
    function OffsetToRva(const AOffset: Int64; out ARva: UInt64; out ASection: string): Boolean;
    procedure BuildStatTab;
    procedure StatItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure StatText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure StatMapClick(Sender: TObject);
    procedure StatUpdateClick(Sender: TObject);
    procedure ReplaceExtra(const AKind: string; const ANew: THexRegions);
    procedure CmdStats(Sender: TObject);
    procedure CmdEntropyMap(Sender: TObject);
    procedure CmdCompare(Sender: TObject);
    procedure CmdCompareClear(Sender: TObject);
    procedure CmdDiffNext(Sender: TObject);
    procedure CmdDiffPrev(Sender: TObject);
    procedure BuildFolderTab;
    procedure FolderItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure FolderText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure FolderActivate(Sender: TObject; AIndex: Integer);
    procedure FolderDone(const AHits: TFolderHits; const AStats: TFolderSearchStats);
    procedure CmdFolderSearch(Sender: TObject);
    procedure CmdFolderCancel(Sender: TObject);
    procedure ByteTooltip(Sender: TObject; const AOffset: Int64; const AValue: Byte; var AText: string; var ACancel: Boolean);
    procedure ByteTipShow(Sender: TObject; const AText: string; const AScreenPos: TPoint; var AHandled: Boolean);
    procedure ByteTipHide(Sender: TObject);
    procedure CmdCopyAs_delphi(Sender: TObject);
    procedure CmdCopyAs_c(Sender: TObject);
    procedure CmdCopyAs_python(Sender: TObject);
    procedure CmdCopyAs_rust(Sender: TObject);
    procedure CmdCopyAs_go(Sender: TObject);
    procedure CmdCopyAs_yara(Sender: TObject);
    procedure CmdCopyAs_markdown(Sender: TObject);
    procedure CmdCopyAs_csv(Sender: TObject);
    procedure CmdEdit_zero(Sender: TObject);
    procedure CmdEdit_not(Sender: TObject);
    procedure CmdEdit_xor(Sender: TObject);
    procedure CmdEdit_and(Sender: TObject);
    procedure CmdEdit_or(Sender: TObject);
    procedure CmdEdit_swap16(Sender: TObject);
    procedure CmdEdit_swap32(Sender: TObject);
    procedure CmdEdit_swap64(Sender: TObject);
    procedure CmdEdit_random(Sender: TObject);
    procedure CmdEdit_pattern(Sender: TObject);
    procedure EditSelection(const AOp: THexEditOp; const ATitle: string; const ANeedValue: Boolean);
    procedure CmdExportIps(Sender: TObject);
    procedure CmdCopyChecklist(Sender: TObject);
    procedure ValueItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure ValueText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ValueActivate(Sender: TObject; AIndex: Integer);
    function PointerNote(const AValue: UInt64): string;
    procedure UpdateValues;
    procedure UpdateValuesNow;
    function ValueEditText(const ARow: Integer): string;
    procedure EditValueRow(const ARow: Integer);
    function SelectedValueRow: Integer;
    procedure ValueMenuEdit(Sender: TObject);
    procedure ValueMenuFollow(Sender: TObject);
    procedure ValueMenuCopyBytes(Sender: TObject);
    procedure ValueMenuSelect(Sender: TObject);
    function MenuEntry(const AParent: TMenuItem; const AId: string): TMenuItem;
    function MenuGroup(const AParent: TMenuItem; const ACaption: string; const AIds: array of string): TMenuItem;
    procedure BuildHexMenu;
    procedure HexMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    procedure SelectUnderCursor;
    function ListMenu(const AList: TThemedVirtualList): TThemedPopupMenu;
    procedure AddListItem(const AList: TThemedVirtualList; const ACaption: string; const AClick: TNotifyEvent);
    procedure BuildListMenus;
    procedure RegionMenuSelect(Sender: TObject);
    procedure RegionMenuOpen(Sender: TObject);
    procedure BookmarkMenuGoto(Sender: TObject);
    procedure BookmarkMenuRemove(Sender: TObject);
    procedure FolderMenuOpen(Sender: TObject);
    procedure FolderMenuExplorer(Sender: TObject);
    procedure StructMenuSelect(Sender: TObject);
    procedure StructMenuPart(Sender: TObject);
    procedure HitMenuSelect(Sender: TObject);
    procedure CmdFindSelection(Sender: TObject);
    procedure CmdFollowValue(Sender: TObject);
    procedure CmdAlignPad(Sender: TObject);
    procedure CmdRegionsSave(Sender: TObject);
    procedure CmdRegionsLoad(Sender: TObject);
    procedure CmdStructImport(Sender: TObject);
    procedure CmdStructExport(Sender: TObject);
    procedure BuildVisualTab;
    function AddVizPane(const AMode: Integer): TVizPane;
    procedure VizArrange;
    procedure VizPaneChanged(Sender: TObject);
    procedure VizAddClick(Sender: TObject);
    procedure VizRemoveClick(Sender: TObject);
    procedure VizRedrawClick(Sender: TObject);
    procedure VizSheetResize(Sender: TObject);
    procedure VizDraw(const AOnly: TVizPane = nil);
    procedure VizRender(const APane: TVizPane; const ABytes: TBytes; const ABase, ALength: Int64);
    function VizCells(const AMode: Integer; const ABytes: TBytes): TBytes;
    function VizKindRanges(const AKind: string): THeatRanges;
    procedure VizImageDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    procedure VizImageMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
    function VizPixelAt(const APane: TVizPane; const X, Y: Integer; out PX, PY: Integer): Boolean;
    procedure VizSoloClick(Sender: TObject);
    procedure VizPopoutClick(Sender: TObject);
    procedure CmdVisualMax(Sender: TObject);
    procedure CmdVisual(Sender: TObject);
    procedure CmdVizSave(Sender: TObject);
    procedure CmdCopyAs_utf8(Sender: TObject);
    procedure CmdCopyAs_utf16le(Sender: TObject);
    procedure CmdCopyAs_utf16be(Sender: TObject);
    procedure CmdCopyAs_reversehex(Sender: TObject);
    procedure CmdCopyAs_yarahex(Sender: TObject);
    procedure CmdCopyAs_yaratext(Sender: TObject);
    procedure CmdNext_embedded(Sender: TObject);
    procedure CmdPrev_embedded(Sender: TObject);
    procedure CmdNext_yara(Sender: TObject);
    procedure CmdPrev_yara(Sender: TObject);
    procedure CmdNext_user(Sender: TObject);
    procedure CmdPrev_user(Sender: TObject);
    procedure CmdCut(Sender: TObject);
    procedure CmdCopyOffsetHex(Sender: TObject);
    procedure CmdCopyOffsetDec(Sender: TObject);
    procedure CmdSelectRange(Sender: TObject);
    procedure CmdBytesPerRow(Sender: TObject);
    procedure CmdToggleAscii(Sender: TObject);
    procedure CmdByteLabels(Sender: TObject);
    procedure CmdDataFormat(Sender: TObject);
    procedure DataFormatClick(Sender: TObject);
    procedure ApplyDataFormat(const AFormat: THexDataFormat);
    procedure CmdByteClasses(Sender: TObject);
    procedure ApplyByteClasses;
    procedure TextTableClick(Sender: TObject);
    function LoadTextTable(const APath: string; const ANotify: Boolean): Boolean;
    procedure CmdFindNumber(Sender: TObject);
    function ReadPieces(const ATitle: string; const AStart, ALength: Int64; const APiece: TProc<TBytes>): Boolean;
    function DiffReadOwn(const AOffset: Int64; const ACount: Integer): TBytes;
    function DiffReadOther(const AOffset: Int64; const ACount: Integer): TBytes;
    function SearchBlocks(const ATitle: string; const AQuery: THexSearchQuery; const ALongest: Integer; const AHits: TList<THexHit>; const AName: TFunc<THexSearchMatch, string>): Boolean;
    procedure FitDocks;
    procedure PendingTick(Sender: TObject);
    procedure FormResizeFit(Sender: TObject);
    procedure CmdScreenshot(Sender: TObject);
    procedure CmdTextView(Sender: TObject);
    procedure CmdLastEdit(Sender: TObject);
    procedure CmdNextString(Sender: TObject);
    procedure CmdPrevString(Sender: TObject);
    procedure GotoKind(const AKind, ATitle: string; const AForward: Boolean);
    procedure FindFunctions;
    procedure CmdFindFunctions(Sender: TObject);
    procedure CmdNextFunction(Sender: TObject);
    procedure CmdPrevFunction(Sender: TObject);
    procedure CmdSelectFunction(Sender: TObject);
    procedure GotoBlock(const AForward: Boolean);
    procedure CmdNextBlock(Sender: TObject);
    procedure CmdPrevBlock(Sender: TObject);
    procedure ApplyBytesPerRow(const AValue: Integer);
    procedure CmdBytes16(Sender: TObject);
    procedure CmdBytes32(Sender: TObject);
    procedure CmdBytes64(Sender: TObject);
    procedure CmdBytesAuto(Sender: TObject);
    procedure CmdReadOnly(Sender: TObject);
    procedure CmdTintBytes(Sender: TObject);
    procedure CmdCode32(Sender: TObject);
    procedure CmdNoteAll(Sender: TObject);
    procedure ApplyTint;
    procedure CmdNewFile(Sender: TObject);
    procedure CmdPrint(Sender: TObject);
    procedure CmdFullScreen(Sender: TObject);
    function DescribeState: string;
    procedure DescribeJson(AState: TJSONObject);
    procedure CmdPartsKinds(Sender: TObject);
    procedure ImportText(const AText, ATitle: string);
    procedure CmdImportFile(Sender: TObject);
    procedure CmdImportClipboard(Sender: TObject);
    function PeFacts(out AFacts: THexPeFacts): Boolean;
    procedure BuildAnomalyTab;
    procedure BuildHistoryTab;
    procedure HistoryItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure HistoryText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure HistoryActivate(Sender: TObject; AIndex: Integer);
    procedure RefreshHistory;
    procedure BottomTabsChanged(Sender: TObject);
    procedure CmdHistory(Sender: TObject);
    procedure CmdTextEncoding(Sender: TObject);
    procedure EncodingMenuClick(Sender: TObject);
    procedure ApplyTextColumn(const AName: string; const ANotify: Boolean);
    procedure CmdCopyRaw(Sender: TObject);
    procedure CmdFindSimilar(Sender: TObject);
    procedure CmdSessionSave(Sender: TObject);
    procedure CmdSessionOpen(Sender: TObject);
    function LoadSessionFile(const APath: string): Boolean;
    function ClipboardRawBytes(out ABytes: TBytes): Boolean;
    procedure AnomalyItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure AnomalyText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure AnomalyActivate(Sender: TObject; AIndex: Integer);
    procedure CmdAnomalies(Sender: TObject);
    procedure CmdNextAnomaly(Sender: TObject);
    procedure CmdPrevAnomaly(Sender: TObject);
    procedure BuildXrefTab;
    procedure XrefItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure XrefText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure XrefActivate(Sender: TObject; AIndex: Integer);
    function PartNameAt(const AOffset: Int64): string;
    procedure ShowXrefsTo(const AOffset: Int64);
    procedure CmdXrefs(Sender: TObject);
    procedure StringMenuXrefs(Sender: TObject);
    procedure BookmarkMenuXrefs(Sender: TObject);
    function EnsureYara(out ANote: string): Boolean;
    procedure CmdYaraFolderSet(Sender: TObject);
    procedure CmdYaraScan(Sender: TObject);
    procedure CmdYaraCorpus(Sender: TObject);
    procedure CmdSearchWindows(Sender: TObject);
    procedure CmdOpenFolder(Sender: TObject);
    function ProjectJson: string;
    procedure CmdProjectSave(Sender: TObject);
    procedure CmdProjectLoad(Sender: TObject);
    function ScriptsFolder: string;
    function ScriptTitle(const APath: string): string;
    function ScriptList: TArray<string>;
    procedure RunScript(const APath: string);
    procedure CmdScriptRun(Sender: TObject);
    procedure CmdScriptAgain(Sender: TObject);
    procedure CmdScriptFolder(Sender: TObject);
    procedure CmdScriptExamples(Sender: TObject);
    function WriteScriptExamples: Integer;
    procedure HexMenuPopup(Sender: TObject);
    procedure ScriptMenuClick(Sender: TObject);
    procedure ModifiedChangedHex(Sender: TObject);
    function DisasmCopyText(const AHtml: Boolean; out ACount: Integer): string;
    procedure CmdCopyDisasm(Sender: TObject);
    procedure CmdCopyDisasmHtml(Sender: TObject);
    procedure BuildTextTab;
    procedure TextRefresh;
    procedure TextChanged(Sender: TObject);
    procedure TextItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure TextCell(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure SelectionChangedText(Sender: TObject);
    function DecodeText(const ABytes: TBytes; const ACodec: string): string;
    procedure StatActivate(Sender: TObject; AIndex: Integer);
    procedure ChainActivate(Sender: TObject; AIndex: Integer);
    function FollowRowRefs(const AList: TThemedVirtualList; const ARow: Integer): Boolean;
    function PartAtCursor(out ARegion: THexRegion): Boolean;
    procedure SavePartOf(const ARegion: THexRegion);
    procedure LoadPartInto(const ARegion: THexRegion);
    procedure CmdPartSave(Sender: TObject);
    procedure CmdPartLoad(Sender: TObject);
    procedure CmdLoadOver(Sender: TObject);
    procedure RegionMenuSave(Sender: TObject);
    procedure RegionMenuLoad(Sender: TObject);
    procedure LoadDockState;
    procedure DocumentChanged;
    procedure RedoDisasm;
    procedure RangeChanged(Sender: TObject; const AOffset, ADelta: Int64);
    procedure RefreshTick(Sender: TObject);
    procedure EnsureAnalysis;
    procedure BuildAnalysis;
    procedure FormCloseQuery(Sender: TObject; var CanClose: Boolean);
    procedure FixDockOrder;
    procedure RegisterChecks;
    procedure SaveDockState;
    function IsModified: Boolean;
    function SelectionBytes: TBytes;
    function WriteAt(const AOffset: Int64; const AData: TBytes): Boolean;
    function FormatBytes(const AKind: string; const AData: TBytes; const AStart: Int64): string;
    function CopyKind(const AKind, AName: string): Boolean;
    procedure ChainRunClick(Sender: TObject);
    procedure TryClick(Sender: TObject);
    procedure TryDone(const AJob: TFolderJob; const AHits: TSolveHits; const AStats: TSolveStats; AProcesses: Integer; const ASource: string);
    procedure TryListText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure TryActivate(Sender: TObject; AIndex: Integer);
    procedure ChainHelpClick(Sender: TObject);
    procedure ChainLogText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ChainLogItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    function LoadBytesData(const AData: TBytes; const ATitle: string): Boolean;
  end;

// Opens a range of process memory in a new window.
function ShowHexMemoryWindow(const APid: Cardinal; const ACreateTime: Int64; const ABase: UInt64;
  const ALength: Int64; const ATitle: string; const AGotoOffset: Int64 = -1): TfrmHex;
// Opens a file in a new window. ABase is the address shown for the first byte (a recorded code region),
// AIs64 chooses the instruction set of the disassembly.
function ShowHexFileWindow(const APath: string; const ABase: UInt64 = 0; const AIs64: Boolean = True): TfrmHex;
// The hex window as the main form of the stand-alone program NativeLens.Hex (closing it ends the program); APath may be empty.
function CreateHexMainWindow(const APath: string; const ABase: UInt64 = 0; const AIs64: Boolean = True): TfrmHex;
// Opens bytes that are not a file (the result of a transformation, a part that was cut out) in a new window; ABase is the address shown for the first byte.
function ShowHexBytesWindow(const AData: TBytes; const ATitle: string; const ABase: UInt64 = 0; const AIs64: Boolean = True): TfrmHex;

implementation

uses
  NativeLens.GUI.Dialogs, NativeLens.Config;


{$R *.dfm}

const
  // the strings: up to this many are listed; a file up to StringsDirectBytes long is read at once, a longer one piece by piece with the progress window
  MaxStrings = 20000;
  // the analysis of a file (PE structure, files inside) copies the file once: longer files are shown without it
  AnalysisMaxBytes = 256 * 1024 * 1024;
  StringsDirectBytes = 16 * 1024 * 1024;

function ShowHexMemoryWindow(const APid: Cardinal; const ACreateTime: Int64; const ABase: UInt64;
  const ALength: Int64; const ATitle: string; const AGotoOffset: Int64): TfrmHex;
begin
  Result := TfrmHex.Create(Application);
  if Result.LoadMemory(APid, ACreateTime, ABase, ALength, ATitle) then
  begin
    Result.Show;
    if AGotoOffset >= 0 then
      Result.JumpTo(AGotoOffset);
  end
  else
  begin
    Result.Free;
    Result := nil;
  end;
end;

function ShowHexFileWindow(const APath: string; const ABase: UInt64; const AIs64: Boolean): TfrmHex;
begin
  Result := TfrmHex.Create(Application);
  Result.FFileBase := ABase;
  Result.FIs64 := AIs64;
  if Result.LoadFile(APath) then
    Result.Show
  else
  begin
    Result.Free;
    Result := nil;
  end;
end;

function CreateHexMainWindow(const APath: string; const ABase: UInt64; const AIs64: Boolean): TfrmHex;
begin
  Application.CreateForm(TfrmHex, Result);
  Result.FFileBase := ABase;
  Result.FIs64 := AIs64;
  if APath <> '' then
    Result.LoadFile(APath);
end;

function ShowHexBytesWindow(const AData: TBytes; const ATitle: string; const ABase: UInt64; const AIs64: Boolean): TfrmHex;
begin
  Result := TfrmHex.Create(Application);
  Result.FFileBase := ABase;
  Result.FIs64 := AIs64;
  if Result.LoadBytesData(AData, ATitle) then
    Result.Show
  else
  begin
    Result.Free;
    Result := nil;
  end;
end;

function TfrmHex.LoadBytesData(const AData: TBytes; const ATitle: string): Boolean;
begin
  FData := Copy(AData);
  FIsBytes := True;
  FDocument := nil;
  FDocKeep := nil;
  FIsMemory := False;
  FUnreadable := nil;
  FFile := '';
  FTitle := ATitle;
  HexEditor.LoadBytes(FData);
  FLength := HexEditor.DataLength;
  Caption := 'Hex - ' + FTitle;
  AfterLoad;
  Result := True;
end;

function TfrmHex.OpenFile(const APath: string): Boolean;
begin
  Result := LoadFile(APath);
end;

procedure TfrmHex.ShowRange(const AOffset, ALength: Int64);
begin
  NavigateTo(AOffset, ALength, True);
end;

procedure TfrmHex.ScheduleCommands(const ARuns: TArray<string>; const AGoto: string; ADelayMs: Integer; AQuit: Boolean);
begin
  FPendingRuns := ARuns;
  FPendingGoto := AGoto;
  FPendingQuit := AQuit;
  FPendingDelay := ADelayMs;
  FPendingDone := False;
  FPendingFrom := GetTickCount64;
  if FPendingTimer = nil then
  begin
    FPendingTimer := TTimer.Create(Self);
    FPendingTimer.OnTimer := PendingTick;
  end;
  FPendingTimer.Interval := 300;
  FPendingTimer.Enabled := True;
end;

procedure TfrmHex.PendingTick(Sender: TObject);
var
  LId: string;
begin
  // a job that is running (search, hashes, script) is waited for, the commands come after /delay
  if FSearching or FScriptRunning then
    Exit;
  if not FPendingDone then
  begin
    if GetTickCount64 - FPendingFrom < UInt64(FPendingDelay) then
      Exit;
    FPendingDone := True;
    if FPendingGoto <> '' then
      GotoText(FPendingGoto);
    for LId in FPendingRuns do
      if not FCommands.Run(LId) then
        Notify('The command "' + LId + '" does not exist or cannot be used now', nnsWarning, 6000);
    // a command may have started a job: it is looked at with the next tick
    Exit;
  end;
  FPendingTimer.Enabled := False;
  if FPendingQuit then
    Application.Terminate;
end;

function TfrmHex.GotoText(const AText: string): Boolean;
var
  LOffset: Int64;
begin
  Result := ResolveExpression(Trim(AText), LOffset);
  if Result then
    NavigateTo(LOffset, 16, True);
end;

procedure TfrmHex.DisassembleAtCursor;
begin
  DisasmClick(nil);
end;

procedure TfrmHex.JumpTo(const AOffset: Int64);
begin
  NavigateTo(AOffset, 16, True);
end;

procedure TfrmHex.FormCreate(Sender: TObject);
var
  LHandlers: TFollowHandlers;
begin
  // the file dialogs are made here, not in the form file (the form designer does not know them)
  SaveDialog := TLensSaveDialog.Create(Self);
  SaveDialog.DefaultExt := 'bin';
  SaveDialog.Filter := 'Binary file (*.bin)|*.bin|All files (*.*)|*.*';
  SaveDialog.Options := [ofOverwritePrompt, ofHideReadOnly, ofPathMustExist, ofEnableSizing];
  SaveDialog.Title := 'Save bytes';
  // what the tabs and the menus use must exist before they are built (an error in a Build... stops the rest: no menu, no tool bar)
  FLastEdit := -1;
  FBytesPerRow := 16;
  FHiddenKinds := TStringList.Create;
  FTextLines := TStringList.Create;
  FVizPanes := TObjectList<TVizPane>.Create(True);
  BuildSearchTab;
  KeyPreview := True;
  OnKeyDown := HexFormKeyDown;
  LHandlers := PathFollowHandlers;
  // an address in a row: the place in this view (as code with Shift)
  LHandlers.OnAddress := procedure(AAddress: UInt64; ADisassemble: Boolean)
    begin
      FollowTarget(AAddress);
      if ADisassemble then
        DisassembleAtCursor;
    end;
  FIs64 := True;
  FHistory := TList<Int64>.Create;
  FHistoryPos := -1;
  FStringView := TList<Integer>.Create;
  BackButton.OnClick := BackClick;
  ForwardButton.OnClick := ForwardClick;
  GotoButton.OnClick := GotoClick;
  GotoBox.OnEnterPressed := GotoClick;
  FindButton.OnClick := FindClick;
  BookmarkButton.OnClick := BookmarkClick;
  RemoveButton.OnClick := RemoveClick;
  DisasmButton.OnClick := DisasmClick;
  SaveButton.OnClick := SaveClick;
  HexEditor.OnCursorChange := CursorChanged;
  HexEditor.OnByteTooltip := ByteTooltip;
  FByteTip := TThemedToolTip.Create(Self);
  FByteTip.MaxWidth := 520;
  FByteTip.InitialDelay := 0;
  HexEditor.OnTooltipShow := ByteTipShow;
  HexEditor.OnTooltipHide := ByteTipHide;
  HexEditor.OnModifiedChange := ModifiedChangedHex;
  HexEditor.OnRangeChange := RangeChanged;
  FRefreshTimer := TTimer.Create(Self);
  FRefreshTimer.Enabled := False;
  FRefreshTimer.Interval := 700;
  FRefreshTimer.OnTimer := RefreshTick;
  OnCloseQuery := FormCloseQuery;
  HexEditor.OnBookmarksChange := BookmarksChanged;
  BookmarkList.OnGetItem := BookmarkItem;
  BookmarkList.OnGetCellText := BookmarkText;
  BookmarkList.OnItemActivate := BookmarkActivate;
  StringList.OnGetItem := StringItem;
  StringList.OnGetCellText := StringText;
  StringList.OnItemActivate := StringActivate;
  StringList.OnFilterRequested := StringFilterRequested;
  FBinder := TDisasmListBinder.Create(DisasmList, FollowTarget);
  FRegionView := TList<Integer>.Create;
  // right side first (inspector), then the left side, then the colour map (it must sit next to the editor)
  BuildInspectorTab;
  BuildLeftDock;
  // the colour map (the scroll bar of the PE window): one marker per part of the file
  FMap := THexMapBinder.Create(Self, HexEditor);
  FMap.OnRegionClick := RegionClicked;
  BuildTransformTab;
  BuildStructTab;
  BuildStatTab;
  BuildFolderTab;
  BuildVisualTab;
  BuildTextTab;
  BuildAnomalyTab;
  BuildXrefTab;
  BuildHistoryTab;
  BottomTabs.OnChange := BottomTabsChanged;
  BuildChrome;
  // the menus on the right mouse button: the hex view, then every list (copy, find, save as CSV and the commands of the list itself)
  FFollowHandlers := LHandlers;
  BuildHexMenu;
  TListCopyHelper.Create(Self, [DisasmList, BookmarkList, StringList, FSearchList, FRegionList, FStructList, FStatList, FFolderList, FChainLog, FInspector]).SetHandlers(LHandlers);
  BuildListMenus;
  FStatList.OnItemActivate := StatActivate;
  FChainLog.OnItemActivate := ChainActivate;
end;

// files from the Explorer: the first into an empty window, the others (and every file for a window with a file) as windows of their own; a .json file with parts is loaded as parts
procedure TfrmHex.CreateWnd;
begin
  inherited;
  DragAcceptFiles(Handle, True);
end;

procedure TfrmHex.WMDropFiles(var AMessage: TWMDropFiles);
var
  I, LCount: Integer;
  LPath: array[0..MAX_PATH] of Char;
  LName: string;
begin
  try
    LCount := DragQueryFile(AMessage.Drop, $FFFFFFFF, nil, 0);
    for I := 0 to LCount - 1 do
    begin
      if DragQueryFile(AMessage.Drop, I, LPath, MAX_PATH) = 0 then
        Continue;
      LName := LPath;
      if not FileExists(LName) then
        Continue;
      if (HexEditor.DataLength = 0) and not FIsMemory then
      begin
        if not OpenFile(LName) then
          Notify('Cannot open ' + LName, nnsError, 6000);
      end
      else if SameText(ExtractFileExt(LName), '.json') and (HexEditor.DataLength > 0) and LoadRegionsFile(LName) then
        Continue
      else if ShowHexFileWindow(LName, 0, FIs64) = nil then
        Notify('Cannot open ' + LName, nnsError, 6000);
    end;
  finally
    DragFinish(AMessage.Drop);
  end;
  AMessage.Result := 0;
end;

function TfrmHex.LoadRegionsFile(const APath: string): Boolean;
var
  LRegions: TLensRegions;
  LError: string;
  LText: string;
begin
  Result := False;
  try
    // a file of parts is small; a large file is no list of parts
    if TFile.GetSize(APath) > 64 * 1024 * 1024 then
      Exit;
    LText := TFile.ReadAllText(APath, TEncoding.UTF8);
  except
    Exit;
  end;
  if not LensRegionsFromJson(LText, LRegions, LError) or (Length(LRegions) = 0) then
  begin
    Notify(IfThen(LError <> '', LError, 'no parts in ' + ExtractFileName(APath)), nnsWarning, 6000);
    Exit;
  end;
  SetRegions(LensToHexRegions(LRegions));
  Notify(Format('%d parts loaded from %s', [Length(LRegions), ExtractFileName(APath)]), nnsSuccess, 5000);
  Result := True;
end;

procedure TfrmHex.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Hex', [DisasmList, BookmarkList, StringList], False);
  LoadDockState;
  FixDockOrder;
  // the bytes have the keyboard from the start (not a tab control that happens to be first)
  TidyTabOrder(Self);
  OnResize := FormResizeFit;
  FitDocks;
  if HexEditor.CanFocus then
    ActiveControl := HexEditor;
end;

procedure TfrmHex.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Hex', [DisasmList, BookmarkList, StringList]);
  SaveDockState;
  Action := caFree;
end;

procedure TfrmHex.FormDestroy(Sender: TObject);
begin
  // a search that still runs does not touch the window any more
  if FFolderJob <> nil then
  begin
    FFolderJob.Alive := False;
    FFolderJob.Cancel := True;
  end;
  FPeModel.Free;
  FStatLines.Free;
  FStructNames.Free;
  FRegionView.Free;
  FTextLines.Free;
  FHiddenKinds.Free;
  FYara.Free;
  FVizPanes.Free;
  if FTryJob <> nil then
  begin
    FTryJob.Alive := False;
    FTryJob.Cancel := True;
  end;
  FChainLines.Free;
  FMap.Free;
  FBinder.Free;
  FReader.Free;
  FStringView.Free;
  FHistory.Free;
end;

{ ---------------------------------------------------------------- loading }

function TfrmHex.LoadMemory(const APid: Cardinal; const ACreateTime: Int64; const ABase: UInt64;
  const ALength: Int64; const ATitle: string): Boolean;
var
  LSource: INativeImageSnapshotSource;
  LIdentity: TNativeProcessIdentity;
  LModules: TArray<TNativeImageInfo>;
begin
  Result := False;
  try
    HexEditor.LoadFromDataSource(TProcessMemorySource.Create(APid, ABase, ALength));
    FReader := TProcessMemorySource.Create(APid, ABase, ALength);
  except
    on E: Exception do
    begin
      InfoLabel.Caption := 'Cannot open the process memory: ' + E.Message;
      Exit;
    end;
  end;
  FIsMemory := True;
  FPid := APid;
  FBase := ABase;
  FLength := ALength;
  FTitle := ATitle;
  LIdentity.ProcessId := APid;
  LIdentity.CreateTime := ACreateTime;
  try
    LSource := TNativeToolhelpImageSnapshotSource.Create;
    if LSource.TryCaptureProcess(LIdentity, LModules) then
      FModules := LModules;
  except
    FModules := nil;
  end;
  Caption := 'Hex - ' + ATitle;
  try
    FUnreadable := FReader.Holes;
  except
    FUnreadable := nil;
  end;
  AfterLoad;
  Result := True;
end;

function TfrmHex.LoadFile(const APath: string): Boolean;
begin
  Result := False;
  if not FileExists(APath) then
  begin
    InfoLabel.Caption := 'File not found: ' + APath;
    Exit;
  end;
  try
    FDocument := THexDocument.Create(APath);
    FDocKeep := FDocument;
    HexEditor.LoadDocument(FDocument);
  except
    on E: Exception do
    begin
      InfoLabel.Caption := 'Cannot open the file: ' + E.Message;
      Exit;
    end;
  end;
  FIsMemory := False;
  FUnreadable := nil;
  FStructAppliedName := '';
  FFile := APath;
  FTitle := ExtractFileName(APath);
  FLength := HexEditor.DataLength;
  Caption := 'Hex - ' + FTitle;
  AfterLoad;
  NoteRecent(APath);
  Result := True;
end;

// What is found out from the bytes in the editor (as they are now): the PE structure, the parts of the file (headers, sections, overlay, files inside), the memory that cannot be
// read. Made when a document is loaded and again after the bytes were changed.
procedure TfrmHex.BuildAnalysis;
var
  LModel: TPeModel;
  LEmbedded: THexRegions;
  LBytes: TBytes;
  I: Integer;
begin
  FAutoRegions := nil;
  FreeAndNil(FPeModel);
  // the analysis works on a copy of the bytes: a file of more than AnalysisMaxBytes (the 600 MB case) is not copied into memory for it (B-002)
  if (HexEditor.DataLength >= 64) and (HexEditor.DataLength <= Int64(AnalysisMaxBytes)) and (not FIsMemory) then
  try
    LBytes := HexEditor.ReadAllBytes;
    LModel := ParsePeModel(LBytes, False, FFile);
    if (LModel <> nil) and LModel.Valid and not LModel.Mapped then
    begin
      FPeModel := LModel;
      // the code is 32 or 64 bit as the file says (the stand-alone hex editor starts with 64 bit)
      FIs64 := FPeModel.Is64;
    end
    else
      LModel.Free;
    FAutoRegions := PeRegions(FPeModel, HexEditor.DataLength);
    // files inside the file (an installer, a dropped payload, a document in an overlay); a file of more than 256 MB is not searched
    if HexEditor.DataLength <= Int64(256) * 1024 * 1024 then
    begin
      LEmbedded := EmbeddedRegions(LBytes);
      for I := 0 to High(LEmbedded) do
      begin
        SetLength(FAutoRegions, Length(FAutoRegions) + 1);
        FAutoRegions[High(FAutoRegions)] := LEmbedded[I];
      end;
    end;
  except
    on Exception do
      FAutoRegions := nil;
  end;
  // memory of a process: the places that cannot be read are shown as zero bytes; they are marked so that nobody takes them for real zeros
  for I := 0 to High(FUnreadable) do
  begin
    SetLength(FAutoRegions, Length(FAutoRegions) + 1);
    FAutoRegions[High(FAutoRegions)] := MakeRegion(FUnreadable[I].Start, FUnreadable[I].Length, 'not readable', 'unreadable', imtError, imlLeft, imsRectangle,
      'This memory cannot be read (' + FUnreadable[I].Reason + '): the view shows zero bytes here, they are NOT real zeros');
  end;
  FAnalysisRevision := FRevision;
end;

procedure TfrmHex.AfterLoad;
begin
  // the protection is kept from the last window: said at the start, so that nobody wonders why nothing can be changed
  if FReadOnly then
    Notify('Protect: read only is ON (kept from your last window): the bytes cannot be changed. View > Protect: read only switches it off.', nnsWarning, 8000);
  FLoadingBookmarks := True;
  try
    HexEditor.Bookmarks.Clear;
    LoadBookmarks;
  finally
    FLoadingBookmarks := False;
  end;
  RefreshBookmarks;
  RebuildStrings;
  CursorChanged(nil);
  // the parts of a PE file (headers, sections by entropy and rights, overlay) from the PE parser
  BuildAnalysis;
  LoadNotes;
  ApplyRegions;
end;

procedure TfrmHex.SetRegions(const ARegions: THexRegions);
begin
  FExtraRegions := ARegions;
  ApplyRegions;
end;

procedure TfrmHex.ApplyRegions;
var
  LAll: THexRegions;
  I, N: Integer;
begin
  SetLength(LAll, Length(FAutoRegions) + Length(FExtraRegions) + Length(FUserRegions));
  N := 0;
  for I := 0 to High(FUserRegions) do
  begin
    LAll[N] := FUserRegions[I];
    Inc(N);
  end;
  for I := 0 to High(FAutoRegions) do
  begin
    LAll[N] := FAutoRegions[I];
    Inc(N);
  end;
  for I := 0 to High(FExtraRegions) do
  begin
    LAll[N] := FExtraRegions[I];
    Inc(N);
  end;
  // the kinds that were hidden are not shown
  if FHiddenKinds.Count > 0 then
  begin
    I := 0;
    for N := 0 to High(LAll) do
      if FHiddenKinds.IndexOf(LowerCase(LAll[N].Kind)) < 0 then
      begin
        LAll[I] := LAll[N];
        Inc(I);
      end;
    SetLength(LAll, I);
  end;
  FMap.SetRegions(LAll);
  FAllRegions := LAll;
  ApplyTint;
  RefreshRegionList;
end;

procedure TfrmHex.RegionClicked(Sender: TObject; const ARegion: THexRegion);
begin
  NavigateTo(ARegion.Start, ARegion.Length, True);
end;

function TfrmHex.AddressOf(const AOffset: Int64): UInt64;
begin
  if FIsMemory then
    Result := FBase + UInt64(AOffset)
  else
    Result := FFileBase + UInt64(AOffset);
end;

// The bytes as they are NOW (with the changes that were not saved): every analysis reads the state of the document in the editor. What the file or the process holds is only
// read when the document is loaded.
function TfrmHex.ReadBytes(const AOffset: Int64; const ACount: Integer): TBytes;
var
  LCount: Integer;
begin
  Result := nil;
  if (AOffset < 0) or (ACount <= 0) or (AOffset >= HexEditor.DataLength) then
    Exit;
  LCount := Integer(Min(Int64(ACount), HexEditor.DataLength - AOffset));
  Result := HexEditor.ReadBytes(AOffset, LCount);
end;

function TfrmHex.ModuleOfAddress(const AAddress: UInt64): string;
var
  I: Integer;
begin
  Result := '';
  if not FIsMemory then
    Exit;
  for I := 0 to High(FModules) do
    if (AAddress >= UInt64(FModules[I].BaseAddress)) and
      (AAddress < UInt64(FModules[I].BaseAddress) + UInt64(FModules[I].ImageSize)) then
      Exit(Format('%s+0x%x', [ExtractFileName(FModules[I].ImageName),
        AAddress - UInt64(FModules[I].BaseAddress)]));
end;

{ ---------------------------------------------------------------- navigation }

// Expressions: numbers (hex, 0x optional), module names, "base", "cursor", "end",
// and + or - between them, evaluated left to right. Examples: ntdll+0x1230,
// cursor-10, 0x7ff6a0001000.
function TfrmHex.ResolveExpression(const AText: string; out AOffset: Int64): Boolean;
var
  LText: string;
  I, LStart: Integer;
  LToken: string;
  LValue, LTotal, LTermValue: UInt64;
  LOperator: Char;
  LRelative: Boolean;
  LKind: Integer;

  function ModuleBase(const AName: string; out ABase: UInt64): Boolean;
  var
    K: Integer;
    LModule: string;
  begin
    for K := 0 to High(FModules) do
    begin
      LModule := LowerCase(ExtractFileName(FModules[K].ImageName));
      if (LModule = LowerCase(AName)) or (ChangeFileExt(LModule, '') = LowerCase(AName)) then
      begin
        ABase := UInt64(FModules[K].BaseAddress);
        Exit(True);
      end;
    end;
    Result := False;
  end;

  function Term(const AToken: string; out AResult: UInt64): Boolean;
  var
    LLower: string;
    LNumber: string;
  begin
    LLower := LowerCase(AToken);
    if LLower = 'base' then
    begin
      AResult := AddressOf(0);
      Exit(True);
    end;
    if LLower = 'cursor' then
    begin
      AResult := AddressOf(HexEditor.CursorPosition);
      Exit(True);
    end;
    if LLower = 'end' then
    begin
      AResult := AddressOf(FLength);
      Exit(True);
    end;
    LNumber := LLower;
    if StartsText('0x', LNumber) then
      Delete(LNumber, 1, 2);
    if (LNumber <> '') and TryStrToUInt64('$' + LNumber, AResult) then
      Exit(True);
    Result := ModuleBase(AToken, AResult);
  end;

begin
  Result := False;
  AOffset := 0;
  LText := StringReplace(Trim(AText), ' ', '', [rfReplaceAll]);
  LText := StringReplace(LText, '`', '', [rfReplaceAll]);
  if LText = '' then
    Exit;
  // a PE file: r:<RVA>, v:<virtual address>, o:<file offset> (the forms of the PE window)
  if (FPeModel <> nil) and (Length(LText) > 2) and (LText[2] = ':') and CharInSet(UpCase(LText[1]), ['R', 'V', 'O']) then
  begin
    if not TryStrToUInt64('$' + StringReplace(Copy(LText, 3, MaxInt), '0x', '', [rfIgnoreCase]), LValue) then
      Exit;
    case UpCase(LText[1]) of
      'R': LKind := 1;
      'V': LKind := 3;
    else
      LKind := 2;
    end;
    Result := FPeModel.FollowToOffset(LKind, LValue, AOffset) and (AOffset < FLength);
    Exit;
  end;
  LRelative := (LText[1] = '+') or (LText[1] = '-');
  LTotal := 0;
  LOperator := '+';
  if LRelative then
    LTotal := AddressOf(HexEditor.CursorPosition);
  I := 1;
  while I <= Length(LText) do
  begin
    if CharInSet(LText[I], ['+', '-']) then
    begin
      LOperator := LText[I];
      Inc(I);
      Continue;
    end;
    LStart := I;
    while (I <= Length(LText)) and not CharInSet(LText[I], ['+', '-']) do
      Inc(I);
    LToken := Copy(LText, LStart, I - LStart);
    if not Term(LToken, LTermValue) then
      Exit;
    LValue := LTermValue;
    if LOperator = '+' then
      LTotal := LTotal + LValue
    else
      LTotal := LTotal - LValue;
  end;
  if FIsMemory then
  begin
    if (LTotal < FBase) or (LTotal - FBase >= UInt64(FLength)) then
      Exit;
    AOffset := Int64(LTotal - FBase);
  end
  else
  begin
    if LTotal >= UInt64(FLength) then
      Exit;
    AOffset := Int64(LTotal);
  end;
  Result := True;
end;

procedure TfrmHex.NavigateTo(const AOffset: Int64; const ASelectLength: Int64; const ARecord: Boolean);
begin
  if (AOffset < 0) or (AOffset >= HexEditor.DataLength) then
  begin
    // not silent: the target is outside the bytes of this window
    Notify(Format('0x%s is outside the bytes of this window (0 to 0x%s)', [IntToHex(AOffset, 1), IntToHex(Max(Int64(0), HexEditor.DataLength - 1), 1)]), nnsWarning, 4000);
    Exit;
  end;
  if ARecord then
  begin
    // Forward history is dropped when a new jump is made.
    while FHistory.Count > FHistoryPos + 1 do
      FHistory.Delete(FHistory.Count - 1);
    if (FHistory.Count = 0) or (FHistory[FHistory.Count - 1] <> HexEditor.CursorPosition) then
      FHistory.Add(HexEditor.CursorPosition);
    FHistory.Add(AOffset);
    FHistoryPos := FHistory.Count - 1;
  end;
  HexEditor.GotoOffset(AOffset);
  if ASelectLength > 0 then
    HexEditor.SelectRange(AOffset, Min(ASelectLength, HexEditor.DataLength - AOffset));
end;

procedure TfrmHex.CursorChanged(Sender: TObject);
var
  LBytes: TBytes;
  LText, LModule, LSection: string;
  LAddress, LRva: UInt64;
begin
  // no cursor yet (before the first click): only the title, not an address derived from -1
  if HexEditor.CursorPosition < 0 then
  begin
    InfoLabel.Caption := FTitle;
    UpdateValues;
    Exit;
  end;
  UpdateValues;
  LAddress := AddressOf(HexEditor.CursorPosition);
  LText := Format('%s   0x%s   +0x%x', [FTitle, IntToHex(LAddress, IfThen(FIsMemory, 16, 8)),
    HexEditor.CursorPosition]);
  LModule := ModuleOfAddress(LAddress);
  if LModule <> '' then
    LText := LText + '   ' + LModule;
  if (FPeModel <> nil) and OffsetToRva(HexEditor.CursorPosition, LRva, LSection) then
    LText := LText + Format('   RVA 0x%x   VA 0x%x   %s', [LRva, FPeModel.ImageBase + LRva, LSection]);
  try
    LBytes := ReadBytes(HexEditor.CursorPosition, 8);
  except
    LBytes := nil;
  end;
  if Length(LBytes) >= 4 then
    LText := LText + Format('   dword 0x%x', [PCardinal(@LBytes[0])^]);
  if Length(LBytes) >= 8 then
    LText := LText + Format('   qword 0x%x', [PUInt64(@LBytes[0])^]);
  InfoLabel.Caption := LText;
end;

procedure TfrmHex.GotoClick(Sender: TObject);
var
  LOffset: Int64;
begin
  if ResolveExpression(GotoBox.Text, LOffset) then
    NavigateTo(LOffset, 0, True)
  else
    InfoLabel.Caption := 'Cannot resolve "' + GotoBox.Text + '" inside the loaded range';
end;

procedure TfrmHex.BuildSearchTab;
var
  LTop: TThemedPanel;
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..3] of string = ('Address', 'Offset', 'Type', 'Bytes');
  Widths: array[0..3] of Integer = (150, 90, 110, 420);
begin
  FSearchSheet := TTabSheet.Create(BottomTabs);
  FSearchSheet.PageControl := BottomTabs;
  FSearchSheet.Caption := 'Search';
  LTop := TThemedPanel.Create(FSearchSheet);
  LTop.Parent := FSearchSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  FSearchButton := TThemedButton.Create(LTop);
  FSearchButton.Parent := LTop;
  FSearchButton.Align := alRight;
  FSearchButton.Width := 110;
  FSearchButton.Caption := 'Find all';
  FSearchButton.OnClick := SearchAllClick;
  FSearchBox := TThemedTextBox.Create(LTop);
  FSearchBox.Parent := LTop;
  FSearchBox.Align := alClient;
  FSearchBox.Hint := 'Bytes with wildcards: 48 8B ?? 05    Text (ASCII and UTF-16): hello    a:ascii   w:utf16   x:bytes   p:pattern';
  FSearchBox.ShowHint := True;
  FSearchBox.OnEnterPressed := SearchAllClick;
  FSearchList := TThemedVirtualList.Create(FSearchSheet);
  FSearchList.Parent := FSearchSheet;
  FSearchList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FSearchList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FSearchList.OnGetItem := HitItem;
  FSearchList.OnGetCellText := HitText;
  FSearchList.OnItemActivate := HitActivate;
end;

procedure TfrmHex.BuildTransformTab;
var
  LTop: TThemedPanel;
  LColumn: TThemedVirtualListColumn;
  LMethod, LColumnName: string;
begin
  FChainLines := TStringList.Create;
  FTransformSheet := TTabSheet.Create(BottomTabs);
  FTransformSheet.PageControl := BottomTabs;
  FTransformSheet.Caption := 'Transform';
  LTop := TThemedPanel.Create(FTransformSheet);
  LTop.Parent := FTransformSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  FChainHelpButton := TThemedButton.Create(LTop);
  FChainHelpButton.Parent := LTop;
  FChainHelpButton.Align := alRight;
  FChainHelpButton.Width := 70;
  FChainHelpButton.Caption := 'Steps';
  FChainHelpButton.OnClick := ChainHelpClick;
  FChainButton := TThemedButton.Create(LTop);
  FChainButton.Parent := LTop;
  FChainButton.Align := alRight;
  FChainButton.Width := 150;
  FChainButton.Caption := 'Run on selection';
  FChainButton.OnClick := ChainRunClick;
  FChainBox := TThemedTextBox.Create(LTop);
  FChainBox.Parent := LTop;
  FChainBox.Align := alClient;
  FChainBox.Text := 'xor 5a | unbase64 | inflate';
  FChainBox.Hint := 'Steps divided by |, for example  xor 5a | unbase64 | zlib | slice 16   (the selection, or the whole file if nothing is selected; the result opens in a new window)';
  FChainBox.ShowHint := True;
  FChainBox.OnEnterPressed := ChainRunClick;
  FTryPanel := TThemedPanel.Create(FTransformSheet);
  FTryPanel.Parent := FTransformSheet;
  FTryPanel.Align := alTop;
  FTryPanel.Top := LTop.Height;
  FTryPanel.Height := 74;
  FTryButton := TThemedButton.Create(FTryPanel);
  FTryButton.Parent := FTryPanel;
  FTryButton.Align := alRight;
  FTryButton.Width := 150;
  FTryButton.Caption := 'Try (all or chosen)';
  FTryButton.Hint := 'Tries the methods chosen on the left on the selection (or the whole file) with the keys of the list and the texts of the file as keys, one-byte keys, repeating XOR keys and keys that sit in the data itself; the hits are listed below';
  FTryButton.ShowHint := True;
  FTryButton.OnClick := TryClick;
  FTryMethod := TThemedComboBox.Create(FTryPanel);
  FTryMethod.Parent := FTryPanel;
  FTryMethod.Align := alLeft;
  FTryMethod.Width := 170;
  FTryMethod.Items.Add('All methods');
  for LMethod in ['xor', 'add', 'rol', 'xorstr', 'xorinc', 'xorprev', 'rc4', 'aes', 'des', '3des', 'rc2', 'tea', 'xtea', 'xxtea', 'blowfish', 'chacha20', 'salsa20'] do
    FTryMethod.Items.Add(LMethod);
  FTryMethod.ItemIndex := 0;
  FTryMethod.Hint := 'The method to try (all of them, or one)';
  FTryMethod.ShowHint := True;
  FTryFileKeys := TThemedCheckBox.Create(FTryPanel);
  FTryFileKeys.Parent := FTryPanel;
  FTryFileKeys.Align := alLeft;
  FTryFileKeys.Width := 190;
  FTryFileKeys.Caption := 'Keys from the file';
  FTryFileKeys.Checked := True;
  FTryFileKeys.Hint := 'Also use the texts of the whole file as keys (strings, with their MD5 and SHA-1, text with a number behind it); takes longer';
  FTryFileKeys.ShowHint := True;
  FTryKeys := TThemedTextBox.Create(FTryPanel);
  FTryKeys.Parent := FTryPanel;
  FTryKeys.Align := alClient;
  FTryKeys.Multiline := True;
  FTryKeys.Hint := 'Keys, one text per line (each is also tried as MD5 and SHA-1 of the text); they are tried first. Empty: only the keys of the file and the keys without text';
  FTryKeys.ShowHint := True;
  FTryList := TThemedVirtualList.Create(FTransformSheet);
  FTryList.Parent := FTransformSheet;
  FTryList.Align := alBottom;
  FTryList.Height := 150;
  for LColumnName in ['Chain', 'Method', 'Key', 'Kind', 'Readable'] do
  begin
    LColumn := FTryList.Columns.Add;
    LColumn.HeaderText := LColumnName;
    LColumn.Width := IfThen(LColumnName = 'Chain', 360, IfThen(LColumnName = 'Key', 300, 120));
    LColumn.Sortable := False;
  end;
  FTryList.OnGetItem := ChainLogItem;
  FTryList.OnGetCellText := TryListText;
  FTryList.OnItemActivate := TryActivate;
  FChainLog := TThemedVirtualList.Create(FTransformSheet);
  FChainLog.Parent := FTransformSheet;
  FChainLog.Align := alClient;
  LColumn := FChainLog.Columns.Add;
  LColumn.HeaderText := 'Result of the last run';
  LColumn.Width := 900;
  LColumn.Sortable := False;
  FChainLog.OnGetItem := ChainLogItem;
  FChainLog.OnGetCellText := ChainLogText;
end;

procedure TfrmHex.ChainLogItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.ChainLogText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex >= 0) and (ARowIndex < FChainLines.Count) then
    AText := FChainLines[ARowIndex];
end;

procedure TfrmHex.ChainHelpClick(Sender: TObject);
begin
  FChainLines.Text := TransformHelp;
  FChainLog.ItemCount := FChainLines.Count;
  FChainLog.RefreshData;
end;

procedure TfrmHex.ChainRunClick(Sender: TObject);
var
  LSteps: TTransformSteps;
  LInput, LOutput: TBytes;
  LError, LLog, LSource: string;
  LOffset, LCount: Int64;
begin
  if not ParseTransformChain(FChainBox.Text, LSteps, LError) then
  begin
    FChainLines.Text := LError;
    FChainLog.ItemCount := FChainLines.Count;
    FChainLog.RefreshData;
    Exit;
  end;
  if HexEditor.SelectionLength > 0 then
  begin
    LOffset := HexEditor.SelectionStart;
    LCount := HexEditor.SelectionLength;
    LSource := Format('the selection 0x%x (%d bytes)', [LOffset, LCount]);
  end
  else
  begin
    LOffset := 0;
    LCount := FLength;
    LSource := 'the whole file';
  end;
  // the transformation reads at most 256 MB of input
  if LCount > MaxTransformBytes then
    LCount := MaxTransformBytes;
  LInput := ReadBytes(LOffset, Integer(Min(LCount, Int64(High(Integer)))));
  if not ApplyTransformChain(LInput, LSteps, LOutput, LError, LLog) then
  begin
    FChainLines.Text := 'Input: ' + LSource + sLineBreak + LLog;
    FChainLog.ItemCount := FChainLines.Count;
    FChainLog.RefreshData;
    Exit;
  end;
  FChainLines.Text := 'Input: ' + LSource + sLineBreak + LLog + 'Result: ' + IntToStr(Length(LOutput)) + ' bytes';
  FChainLog.ItemCount := FChainLines.Count;
  FChainLog.RefreshData;
  ShowHexBytesWindow(LOutput, FTitle + ' | ' + FChainBox.Text, 0, FIs64);
end;

procedure TfrmHex.TryListText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LHit: TSolveHit;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FTryHits)) then
    Exit;
  LHit := FTryHits[ARowIndex];
  case AColumn.Index of
    0: AText := LHit.Chain;
    1: AText := LHit.Method;
    2: AText := LHit.KeyText;
    3: AText := LHit.Kind;
    4: AText := Format('%d %%', [Round(LHit.Score * 100)]);
  end;
end;

// A double click on a hit: the result opens in a window of its own, and the chain goes into the chain box (it can be run again or changed)
procedure TfrmHex.TryActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= Length(FTryHits)) then
    Exit;
  FChainBox.Text := FTryHits[AIndex].Chain;
  ShowHexBytesWindow(FTryHits[AIndex].Output, FTitle + ' | ' + FTryHits[AIndex].Chain, 0, FIs64);
end;

procedure TfrmHex.TryClick(Sender: TObject);
var
  LJob: TFolderJob;
  LRef: IInterface;
  LData, LImage: TBytes;
  LOffset, LCount: Int64;
  LSource: string;
  LOptions: TSolveOptions;
  LKeys: TStringList;
  I: Integer;
begin
  if (FTryJob <> nil) and FTryJob.Running then
  begin
    FTryJob.Cancel := True;
    FTryButton.Caption := 'Stopping ...';
    Exit;
  end;
  if FLength = 0 then
    Exit;
  if HexEditor.SelectionLength > 0 then
  begin
    LOffset := HexEditor.SelectionStart;
    LCount := HexEditor.SelectionLength;
    LSource := Format('the selection 0x%x (%d bytes)', [LOffset, LCount]);
  end
  else
  begin
    LOffset := 0;
    LCount := FLength;
    LSource := 'the whole file';
  end;
  if LCount > 32 * 1024 * 1024 then
  begin
    FChainLines.Text := 'The input is larger than 32 MB; select a smaller part';
    FChainLog.ItemCount := FChainLines.Count;
    FChainLog.RefreshData;
    Exit;
  end;
  if LCount < 16 then
  begin
    FChainLines.Text := 'Select at least 16 bytes';
    FChainLog.ItemCount := FChainLines.Count;
    FChainLog.RefreshData;
    Exit;
  end;
  LData := ReadBytes(LOffset, Integer(LCount));
  SetLength(LImage, 0);
  if FTryFileKeys.Checked and (FLength <= 64 * 1024 * 1024) then
    LImage := ReadBytes(0, Integer(FLength));
  LOptions := DefaultSolveOptions;
  LOptions.Threads := Max(2, SolveProcessorCount - 1);
  LOptions.MaxSeconds := 120;
  if FTryMethod.ItemIndex > 0 then
  begin
    SetLength(LOptions.Methods, 1);
    LOptions.Methods[0] := FTryMethod.Items[FTryMethod.ItemIndex];
  end;
  LKeys := TStringList.Create;
  try
    LKeys.Text := FTryKeys.Text;
    for I := 0 to LKeys.Count - 1 do
      if Trim(LKeys[I]) <> '' then
      begin
        SetLength(LOptions.ExtraKeys, Length(LOptions.ExtraKeys) + 1);
        LOptions.ExtraKeys[High(LOptions.ExtraKeys)] := LKeys[I];
      end;
  finally
    LKeys.Free;
  end;
  LJob := TFolderJob.Create;
  LRef := LJob;
  FTryJob := LJob;
  FTryRef := LRef;
  LJob.Alive := True;
  LJob.Running := True;
  FTryButton.Caption := 'Stop';
  SetLength(FTryHits, 0);
  FTryList.ItemCount := 0;
  FTryList.RefreshData;
  FChainLines.Text := 'Input: ' + LSource + sLineBreak + 'Trying ...';
  FChainLog.ItemCount := FChainLines.Count;
  FChainLog.RefreshData;
  LOptions.Cancel := LJob.Stopped;
  TThread.CreateAnonymousThread(
    procedure
    var
      LHits: TSolveHits;
      LStats: TSolveStats;
      LProcesses: Integer;
      LFinish: TThreadProcedure;
    begin
      SetLength(LHits, 0);
      try
        LHits := SolveDataParallel(LData, LImage, LOptions, LStats, LProcesses);
      except
        LProcesses := -1;
      end;
      LFinish := procedure
        begin
          LJob.Running := False;
          if LJob.Alive then
            TryDone(LJob, LHits, LStats, LProcesses, LSource);
          // LRef keeps the job alive until here
          if LRef <> nil then
            LRef := nil;
        end;
      TThread.Queue(nil, LFinish);
    end).Start;
end;

procedure TfrmHex.TryDone(const AJob: TFolderJob; const AHits: TSolveHits; const AStats: TSolveStats; AProcesses: Integer; const ASource: string);
var
  LText: string;
begin
  FTryButton.Caption := 'Try (all or chosen)';
  FTryHits := AHits;
  FTryList.ItemCount := Length(FTryHits);
  FTryList.RefreshData;
  if AProcesses < 0 then
    LText := 'The search failed'
  else
    LText := Format('%d keys, %d tries, %.1f s, %s: %d hit(s)%s', [AStats.Keys, AStats.Tries, AStats.Seconds,
      IfThen(AProcesses > 0, IntToStr(AProcesses) + ' processes', 'in this program'), Length(FTryHits),
      IfThen(AJob.Cancel, ' (stopped)', '')]);
  FChainLines.Text := 'Input: ' + ASource + sLineBreak + LText + IfThen(Length(FTryHits) > 0, sLineBreak + 'Double click a hit: the result opens in a window and the chain goes into the chain box', '');
  FChainLog.ItemCount := FChainLines.Count;
  FChainLog.RefreshData;
end;


{ ---------------------------------------------------------------- the window: commands, menus, tool bar, find bar, docks }

function TfrmHex.HasData: Boolean;
begin
  Result := HexEditor.DataLength > 0;
end;

function TfrmHex.HasSelection: Boolean;
begin
  Result := HexEditor.SelectionLength > 0;
end;

function TfrmHex.CanEditData: Boolean;
begin
  Result := HasData and not FIsMemory and not FReadOnly;
end;

// Why the bytes cannot be changed (for a note): the real reason, not one guess for all cases
function TfrmHex.NoChangeReason(const AWhat: string): string;
begin
  Result := AWhat + ': ' + NotPossibleReason('');
end;

// Why a command cannot be used now; AId may be '' (a change of the bytes)
function TfrmHex.NotPossibleReason(const AId: string): string;
begin
  if HexEditor.DataSource = nil then
    Result := 'no file is open'
  else if FIsMemory then
    Result := 'the memory of a process is shown read only (it can be saved or copied)'
  else if FReadOnly then
    Result := 'the bytes are protected (View > Protect: read only is on; the setting is kept from the last window)'
  else if (Pos('diff', AId) > 0) or (Pos('compare', AId) > 0) then
    Result := 'no comparison is open (Analysis > Compare with a file)'
  else if Pos('last_change', AId) > 0 then
    Result := 'no change has been made yet'
  else if not HasData then
    Result := 'the file is empty'
  else if (AId <> '') and not HasSelection then
    Result := 'select bytes first (or there is nothing for it to work on yet)'
  else
    Result := 'it has nothing to work on now';
end;

// A short note that goes away by itself (the same kind of note as in the PE window); the line at the bottom keeps the last one.
procedure TfrmHex.Notify(const AText: string; const ASeverity: TNimbusNotificationSeverity; const AMilliseconds: Integer);
const
  Names: array[TNimbusNotificationSeverity] of string = ('info', 'success', 'warning', 'error', 'custom');
begin
  // the Log tab gets results (saved, written, copied), warnings and errors; the hints while working (info) stay out of it
  StateMessage(Names[ASeverity], AText, IfThen(ASeverity = nnsInfo, '', Caption));
  InfoLabel.Caption := AText;
  // information and success go to the status line only (a pop-up for every selection and every copy is a nuisance); warnings and errors pop up
  if (FNoteBar = nil) or (not FNoteAll and not (ASeverity in [nnsWarning, nnsError])) then
    Exit;
  // floats over the content (the client-aligned part under the tool bar and the find bar): nothing moves when a note appears
  FloatNoteBar(FNoteBar);
  FNoteBar.Visible := True;
  FNoteBar.ShowNotification(AText, ASeverity, False, AMilliseconds);
end;

procedure TfrmHex.NoteGone(Sender: TObject; const AID: string; const AReason: TNimbusNotificationDismissReason);
begin
  FNoteBar.Visible := FNoteBar.Messages.Count > 0;
end;

procedure TfrmHex.HexShortCut(var Msg: TWMKey; var Handled: Boolean);
begin
  // while a script runs the window is locked: the keys are not used (the message loop of the wait still hands them over)
  if FScriptRunning or FSearching then
    Handled := True
  // a text input keeps the editing keys (copy, paste, undo ...); then the commands of this window
  else if PassEditingKey(Msg, ActiveControl) then
    Handled := True
  else if (Msg.CharCode = VK_ESCAPE) and (FFindPanel <> nil) and FFindPanel.Visible then
  begin
    FindCloseClick(nil);
    Handled := True;
  end
  else if (Msg.CharCode = VK_F3) and (ActiveControl is TThemedVirtualList) then
    Handled := False
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

procedure TfrmHex.SetupCommands;
var
  C: TLensCommands;
begin
  FCommands := TLensCommands.Create(Self);
  C := FCommands;
  // a command that cannot be used now says why (by its key, from the command list, in a flow): nothing happens in silence
  FCommands.OnNotPossible := procedure(AId, ACaption: string)
    begin
      Notify(Format('"%s" is not possible now: %s', [ACaption, NotPossibleReason(AId)]), nnsWarning, 5000);
    end;
  // file
  C.Add('File', 'hex.open', 'Open...', 'Open a file (in this window when it is empty, else in a new one)', ShortCut(Ord('O'), [ssCtrl]), CmdOpen);
  C.Add('File', 'hex.recent', 'Recent files...', 'The files that were opened last (a click opens one)', 0, CmdRecent);
  C.Add('File', 'hex.reload', 'Reload from disk', 'Read the file again (changes that were not saved are asked about first)', ShortCut(Ord('R'), [ssCtrl]), CmdReload,
    function: Boolean begin Result := (FFile <> '') and not FIsBytes and not FIsMemory; end);
  C.Add('File', 'hex.show_folder', 'Show in the folder', 'Open the folder of the file in Explorer with the file selected', 0, CmdShowFolder,
    function: Boolean begin Result := (FFile <> '') and FileExists(FFile); end);
  C.Add('File', 'hex.copy_path', 'Copy the path', 'The full path of the file to the clipboard', 0, CmdCopyPath,
    function: Boolean begin Result := FFile <> ''; end);
  C.Add('File', 'hex.copy_name', 'Copy the file name', 'The name of the file to the clipboard', 0, CmdCopyName,
    function: Boolean begin Result := FFile <> ''; end);
  C.Add('File', 'hex.file_props', 'File properties...', 'The Windows properties of the file (size, dates, signatures, details)', 0, CmdFileProperties,
    function: Boolean begin Result := (FFile <> '') and FileExists(FFile); end);
  C.Add('File', 'hex.open_new', 'Open in a new window...', 'Open a file in a window of its own (for another monitor)', ShortCut(Ord('O'), [ssCtrl, ssShift]), CmdOpenNew);
  C.Add('File', 'hex.new_window', 'New window of this file', 'The same file once more in a window of its own', ShortCut(Ord('N'), [ssCtrl]), CmdNewWindow,
    function: Boolean begin Result := (FFile <> '') and not FIsBytes; end);
  C.Add('File', 'hex.save', 'Save', 'Save the changes into the file', ShortCut(Ord('S'), [ssCtrl]), CmdSave,
    function: Boolean begin Result := CanEditData and IsModified and (FFile <> ''); end);
  C.Add('File', 'hex.save_as', 'Save as...', 'Save the file with the changes under another name', ShortCut(Ord('S'), [ssCtrl, ssShift]), CmdSaveAs,
    function: Boolean begin Result := CanEditData; end);
  C.Add('File', 'hex.save_selection', 'Save the selection...', 'The selected bytes (or all bytes) as a file', ShortCut(Ord('E'), [ssCtrl, ssShift]), CmdSaveSelection,
    function: Boolean begin Result := HasData; end);
  C.Add('File', 'hex.close', 'Close window', 'Close this window', ShortCut(Ord('W'), [ssCtrl]), CmdCloseWindow);
  // edit
  C.Add('Edit', 'hex.undo', 'Undo', 'Take back the last change', ShortCut(Ord('Z'), [ssCtrl]), CmdUndo,
    function: Boolean begin Result := CanEditData and HexEditor.CanUndo; end);
  C.Add('Edit', 'hex.redo', 'Redo', 'Do the change again', ShortCut(Ord('Y'), [ssCtrl]), CmdRedo,
    function: Boolean begin Result := CanEditData and HexEditor.CanRedo; end);
  C.Add('Edit', 'hex.select_all', 'Select all', 'Select all bytes', ShortCut(Ord('A'), [ssCtrl]), CmdSelectAll,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.copy_hex', 'Copy as hex text', 'The selected bytes as hex digits (48 8B 05 ...)', ShortCut(Ord('C'), [ssCtrl, ssShift]), CmdCopyHex,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_ascii', 'Copy as text', 'The selected bytes as ASCII text', 0, CmdCopyAscii,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_csharp', 'Copy as C# array', 'The selected bytes as a byte[] initializer', 0, CmdCopyCSharp,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_dump', 'Copy as hex dump', 'Offset, hex and text, as in the window', 0, CmdCopyDump,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_html', 'Copy as HTML table', 'The selected bytes as an HTML table', 0, CmdCopyHtml,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_json', 'Copy as JSON array', 'The selected bytes as a JSON array of numbers', 0, CmdCopyJson,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_base64', 'Copy as Base64', 'The selected bytes as Base64 text', 0, CmdCopyBase64,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_sql', 'Copy as SQL binary', 'The selected bytes as 0x... for SQL Server', 0, CmdCopySql,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_delphi', 'Copy as Delphi array', 'The selected bytes as a Delphi array', 0, CmdCopyAs_delphi,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_c', 'Copy as C / C++ array', 'The selected bytes as a C array', 0, CmdCopyAs_c,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_python', 'Copy as Python bytes', 'The selected bytes as Python bytes', 0, CmdCopyAs_python,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_rust', 'Copy as Rust array', 'The selected bytes as a Rust array', 0, CmdCopyAs_rust,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_go', 'Copy as Go byte slice', 'The selected bytes as a Go slice', 0, CmdCopyAs_go,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_yara', 'Copy as YARA hex string', 'The selected bytes as a YARA hex string', 0, CmdCopyAs_yara,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_markdown', 'Copy as Markdown table', 'The selected bytes as a Markdown table', 0, CmdCopyAs_markdown,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_csv', 'Copy as CSV', 'The selected bytes as CSV', 0, CmdCopyAs_csv,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.edit_zero', 'Zero the selection', 'Overwrite the selected bytes with 00', 0, CmdEdit_zero,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_not', 'Bitwise NOT', 'Invert every bit of the selected bytes', 0, CmdEdit_not,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_xor', 'XOR with a value...', 'XOR the selected bytes with a value (several bytes are repeated)', 0, CmdEdit_xor,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_and', 'AND with a value...', 'AND the selected bytes with a value', 0, CmdEdit_and,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_or', 'OR with a value...', 'OR the selected bytes with a value', 0, CmdEdit_or,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_swap16', 'Swap bytes (16 bit)', 'Reverse the byte order of every 2 bytes', 0, CmdEdit_swap16,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_swap32', 'Swap bytes (32 bit)', 'Reverse the byte order of every 4 bytes', 0, CmdEdit_swap32,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_swap64', 'Swap bytes (64 bit)', 'Reverse the byte order of every 8 bytes', 0, CmdEdit_swap64,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_random', 'Random bytes', 'Fill the selection with random bytes', 0, CmdEdit_random,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.edit_pattern', 'Repeat a pattern...', 'Repeat a pattern of bytes over the selection', 0, CmdEdit_pattern,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('File', 'hex.export_ips', 'Export the changes as an IPS patch...', 'The differences between the file on disk and the bytes in the window as an .ips patch', 0, CmdExportIps,
    function: Boolean begin Result := IsModified; end);
  C.Add('Edit', 'hex.copy_checklist', 'Copy the list of functions as Markdown', 'All commands of the hex editor as a Markdown table', 0, CmdCopyChecklist);
  C.Add('Edit', 'hex.paste_insert', 'Paste (insert)', 'Insert the bytes of the clipboard at the cursor', ShortCut(Ord('V'), [ssCtrl, ssShift]), CmdPasteInsert,
    // also in an empty file (bytes can be put in where there are none yet)
    function: Boolean begin Result := (HexEditor.DataSource <> nil) and not FIsMemory and not FReadOnly; end);
  C.Add('Edit', 'hex.paste_over', 'Paste (overwrite)', 'Write the bytes of the clipboard over the bytes at the cursor', 0, CmdPasteOverwrite,
    function: Boolean begin Result := CanEditData; end);
  C.Add('Edit', 'hex.fill', 'Fill the selection...', 'Fill the selected bytes with a value (a pattern of several bytes is repeated)', ShortCut(Ord('F'), [ssCtrl, ssShift]), CmdFill,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.nop', 'NOP the selection', 'Overwrite the selected bytes with NOP (0x90)', ShortCut(Ord('N'), [ssCtrl, ssShift]), CmdNop,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.delete', 'Delete the selection', 'Remove the selected bytes (the file gets shorter)', ShortCut(VK_DELETE, [ssCtrl]), CmdDeleteSelection,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.bookmark', 'Bookmark here', 'Set or remove a bookmark at the cursor', ShortCut(Ord('B'), [ssCtrl]), CmdBookmark,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.bookmark_next', 'Next bookmark', 'Go to the next bookmark', ShortCut(VK_F2, []), CmdNextBookmark,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.bookmark_prev', 'Previous bookmark', 'Go to the previous bookmark', ShortCut(VK_F2, [ssShift]), CmdPrevBookmark,
    function: Boolean begin Result := HasData; end);
  // search
  C.Add('Search', 'hex.find', 'Find...', 'Search bar over the hex view: bytes with wildcards (48 8B ?? 05), text (ASCII and UTF-16), a:, w:, x:, p:', ShortCut(Ord('F'), [ssCtrl]), CmdFind,
    function: Boolean begin Result := HasData; end);
  C.Add('Search', 'hex.find_next', 'Find next', 'The next place', ShortCut(VK_F3, []), CmdFindNext,
    function: Boolean begin Result := HasData; end);
  C.Add('Search', 'hex.find_prev', 'Find previous', 'The previous place', ShortCut(VK_F3, [ssShift]), CmdFindPrev,
    function: Boolean begin Result := HasData; end);
  C.Add('Search', 'hex.find_all', 'Find all', 'All places in the list of the Search tab', ShortCut(Ord('F'), [ssCtrl, ssAlt]), CmdFindAll,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.copy_raw', 'Copy as raw bytes', 'The selected bytes as they are, for the hex editor of another window or program (it pastes them without any conversion); the text on the clipboard is the hex text', 0, CmdCopyRaw,
    function: Boolean begin Result := HexEditor.HasSelection; end);
  C.Add('Search', 'hex.find_similar', 'Find similar bytes...', 'Places that hold the same bytes as the selection (or as hex bytes that you type) except for a few bytes: the number of bytes that may be different is asked', 0, CmdFindSimilar);
  C.Add('View', 'hex.data_format', 'Bytes shown as...', 'Hex (the usual), HexII, binary, decimal, or 32 and 64 bit floating point numbers; the bytes stay the same', 0, CmdDataFormat);
  C.Add('View', 'hex.byte_classes', 'Colour bytes by kind', 'Zero bytes grey, control bytes orange, text green, bytes from 128 on blue, FF red', 0, CmdByteClasses);
  C.Add('Search', 'hex.find_number', 'Find numbers in a range...', 'Places that hold a number of a type (8 to 64 bit, floating point) between two values, at any offset or only at aligned ones', 0, CmdFindNumber);
  C.Add('View', 'hex.text_encoding', 'Text column...', 'What the text column shows: ASCII, UTF-8, UTF-16 or a code page (Windows-1252, DOS 437, KOI8-R ...); it is remembered', 0, CmdTextEncoding);
  C.Add('Analysis', 'hex.history', 'History of the changes', 'What was changed in these bytes, in order (the changes that were taken back are grey); a double click goes to the place', 0, CmdHistory);
  C.Add('File', 'hex.session_save', 'Save the session...', 'The work as it is: the file with the changes that are not saved, the undo history, bookmarks, selection and view; open it later to go on where you stopped', 0, CmdSessionSave,
    function: Boolean begin Result := (FDocument <> nil) and (FFile <> ''); end);
  C.Add('File', 'hex.session_open', 'Open a session...', 'Go on with the work of a session file (the file, the changes that were not saved, the undo history, bookmarks and view)', 0, CmdSessionOpen);
  C.Add('Search', 'hex.replace', 'Replace...', 'Replace bytes (the dialog of the hex control)', ShortCut(Ord('H'), [ssCtrl]), CmdReplace,
    function: Boolean begin Result := CanEditData; end);
  // go
  C.Add('Go', 'hex.goto', 'Go to...', 'Jump to an offset or an expression (0x1000, cursor+20, module+0x1230)', ShortCut(Ord('G'), [ssCtrl]), CmdGoto,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.back', 'Back', 'The place before the last jump', ShortCut(VK_LEFT, [ssAlt]), CmdBack,
    function: Boolean begin Result := FHistoryPos > 0; end);
  C.Add('Go', 'hex.forward', 'Forward', 'The place after going back', ShortCut(VK_RIGHT, [ssAlt]), CmdForward,
    function: Boolean begin Result := FHistoryPos < FHistory.Count - 1; end);
  C.Add('Go', 'hex.start', 'Start of the file', 'Go to the first byte', ShortCut(VK_HOME, [ssCtrl]), CmdStart,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.end', 'End of the file', 'Go to the last byte', ShortCut(VK_END, [ssCtrl]), CmdEnd,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.entry', 'Entry point', 'Go to the entry point of the program (PE files)', ShortCut(Ord('E'), [ssCtrl]), CmdEntry,
    function: Boolean begin Result := (FPeModel <> nil) and (FPeModel.EntryPointOffset >= 0); end);
  C.Add('Go', 'hex.region_next', 'Next part', 'The next part of the file (section, overlay, hit of the analysis)', ShortCut(VK_NEXT, [ssCtrl]), CmdNextRegion,
    function: Boolean begin Result := Length(FAllRegions) > 0; end);
  C.Add('Go', 'hex.region_prev', 'Previous part', 'The previous part of the file', ShortCut(VK_PRIOR, [ssCtrl]), CmdPrevRegion,
    function: Boolean begin Result := Length(FAllRegions) > 0; end);
  // view
  C.Add('View', 'hex.view_inspector', 'Data inspector', 'Show or hide the data inspector at the right side', ShortCut(VK_F9, []), CmdToggleInspector);
  C.Add('View', 'hex.view_regions', 'Parts of the file', 'Show or hide the list of the parts of the file at the left side', ShortCut(VK_F10, []), CmdToggleRegions);
  C.Add('View', 'hex.view_bottom', 'Tabs at the bottom', 'Show or hide the tabs (disassembly, bookmarks, strings, search, transform)', ShortCut(VK_F11, []), CmdToggleBottom);
  C.Add('View', 'hex.bigendian', 'Inspector: big endian', 'Show the numbers of the inspector with the most significant byte first', 0, CmdBigEndian);
  // analysis
  C.Add('Analysis', 'hex.disasm', 'Disassemble at the cursor', 'Disassemble the code at the cursor in the Disassembly tab', ShortCut(Ord('D'), [ssCtrl]), CmdDisasm,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.strings', 'Strings', 'The texts of the file in the Strings tab', ShortCut(Ord('T'), [ssCtrl, ssShift]), CmdStringsTab,
    function: Boolean begin Result := HasData; end);
  C.Add('Search', 'hex.folder_search', 'Search in the files of a folder...', 'The text of the find bar (bytes with ??, text, numbers) in every file of a folder and its subfolders; the places go to the Folder tab', ShortCut(Ord('G'), [ssCtrl, ssShift]), CmdFolderSearch);
  C.Add('Search', 'hex.folder_cancel', 'Stop the search in the folder', 'Stop the search that runs', 0, CmdFolderCancel,
    function: Boolean begin Result := (FFolderJob <> nil) and FFolderJob.Running; end);
  C.Add('Search', 'hex.find_selection', 'Search for the selected bytes', 'Look for the next place with the same bytes as the selection', ShortCut(VK_F3, [ssCtrl]), CmdFindSelection,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Go', 'hex.follow_value', 'Follow the pointer at the cursor', 'Take the number at the cursor (8 bytes, 4 in a 32 bit view) as an address and go there', ShortCut(VK_F4, []), CmdFollowValue,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.align_pad', 'Pad to an alignment...', 'Insert zero bytes at the cursor so that what follows starts at a multiple of 16, 0x200, 0x1000 ...', 0, CmdAlignPad,
    function: Boolean begin Result := CanEditData; end);
  C.Add('Analysis', 'hex.visual', 'Pictures of the bytes', 'Byte plot, byte chart, the bytes as a bitmap (grey, RGB, bits) and heat maps of the parts, the changes and the YARA hits', ShortCut(VK_F8, []), CmdVisual,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.visual_max', 'Pictures over the whole window', 'Hide the hex view and the docks and give all the room to the pictures (and back)', ShortCut(VK_F8, [ssShift]), CmdVisualMax,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.visual_save', 'Save the picture...', 'Save the picture of the Visual tab as a bitmap file', 0, CmdVizSave,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.regions_save', 'Save all parts as JSON...', 'The parts of the colour map as a JSON file (the form that NativeLens Auto writes)', 0, CmdRegionsSave,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.regions_load', 'Load parts from JSON...', 'Add the parts of a JSON file (from NativeLens Auto, step regions) to the colour map', 0, CmdRegionsLoad,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.struct_import', 'Import structures...', 'Structures from a C header, a Delphi unit with records or a JSON file, added to the own structures', 0, CmdStructImport);
  C.Add('Analysis', 'hex.struct_export', 'Export structures as JSON...', 'All structures (the built-in and the own ones) as a JSON file', 0, CmdStructExport);
  C.Add('File', 'hex.part_save', 'Save the part under the cursor...', 'The bytes of the section, overlay, directory ... that holds the cursor as a file', 0, CmdPartSave,
    function: Boolean begin Result := HasData; end);
  C.Add('File', 'hex.part_load', 'Replace the part under the cursor with a file...', 'Write the content of a file over the part that holds the cursor', 0, CmdPartLoad,
    function: Boolean begin Result := CanEditData; end);
  C.Add('File', 'hex.load_over', 'Write a file over the selection...', 'Write the content of a file over the selected bytes (or from the cursor on)', 0, CmdLoadOver,
    function: Boolean begin Result := CanEditData; end);
  C.Add('Edit', 'hex.copy_utf8', 'Copy as UTF-8 text', 'The selected bytes read as UTF-8 text', 0, CmdCopyAs_utf8,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_utf16le', 'Copy as UTF-16 LE text', 'The selected bytes read as UTF-16 little endian text', 0, CmdCopyAs_utf16le,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_utf16be', 'Copy as UTF-16 BE text', 'The selected bytes read as UTF-16 big endian text', 0, CmdCopyAs_utf16be,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_reversehex', 'Copy as hex in reverse order', 'The hex bytes in the opposite order (a little endian number as it is written)', 0, CmdCopyAs_reversehex,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_yarahex', 'Make a YARA rule from the selection (hex)', 'A YARA rule with the selected bytes as a hex string', 0, CmdCopyAs_yarahex,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_yaratext', 'Make a YARA rule from the selection (text)', 'A YARA rule with the selected bytes as a text string (ascii or wide), hex if they are no text', 0, CmdCopyAs_yaratext,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Go', 'hex.next_embedded', 'Next embedded file', 'Go to the next / previous file inside the file (carved)', 0, CmdNext_embedded,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_embedded', 'Previous embedded file', 'Go to the next / previous file inside the file (carved)', 0, CmdPrev_embedded,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.next_yara', 'Next YARA hit', 'Go to the next / previous part that a YARA rule found', 0, CmdNext_yara,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_yara', 'Previous YARA hit', 'Go to the next / previous part that a YARA rule found', 0, CmdPrev_yara,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.next_user', 'Next own mark', 'Go to the next / previous part that you named', 0, CmdNext_user,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_user', 'Previous own mark', 'Go to the next / previous part that you named', 0, CmdPrev_user,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.cut', 'Cut', 'Copy the selected bytes as hex text and remove them (the file gets shorter)', 0, CmdCut,
    function: Boolean begin Result := CanEditData and HasSelection; end);
  C.Add('Edit', 'hex.copy_offset_hex', 'Copy the offset as hex', 'The offset of the selection (or the cursor) as 0x...', 0, CmdCopyOffsetHex,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.copy_offset_dec', 'Copy the offset as a decimal number', 'The offset of the selection (or the cursor) as a decimal number', 0, CmdCopyOffsetDec,
    function: Boolean begin Result := HasData; end);
  C.Add('Edit', 'hex.select_range', 'Select a range...', 'Select from an offset to another offset (0x100-0x1FF) or from an offset for a length (0x100+0x40)', ShortCut(Ord('R'), [ssCtrl, ssShift]), CmdSelectRange,
    function: Boolean begin Result := HasData; end);
  C.Add('View', 'hex.bytes_per_row', 'Bytes per row...', 'How many bytes a row of the hex view shows (1 to 64)', 0, CmdBytesPerRow);
  C.Add('View', 'hex.toggle_ascii', 'Text column', 'Show or hide the text column at the right of the bytes', 0, CmdToggleAscii);
  C.Add('View', 'hex.byte_labels', 'Names for special bytes', 'The text column shows 0, CR, LF ... for bytes without a character (in wider cells) instead of a dot', 0, CmdByteLabels);
  C.Add('View', 'hex.screenshot', 'Picture of the hex view', 'The hex view as a picture on the clipboard', 0, CmdScreenshot);
  C.Add('Analysis', 'hex.text_view', 'Text viewer', 'The selected bytes (or the bytes at the cursor) as text in a code page or UTF-8/16 (the encoding can be found automatically)', ShortCut(VK_F6, []), CmdTextView,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.last_edit', 'Last change', 'Go to the place that was changed last', 0, CmdLastEdit,
    function: Boolean begin Result := FLastEdit >= 0; end);
  C.Add('Go', 'hex.next_string', 'Next string', 'Go to the next string of the string list', 0, CmdNextString,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_string', 'Previous string', 'Go to the previous string of the string list', 0, CmdPrevString,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.functions_find', 'Find functions (a guess)', 'Look for the places where functions start (targets of calls and the usual prologues) and show them as parts', 0, CmdFindFunctions,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.select_function', 'Select the function', 'Select the function that holds the cursor (from its start to the next start)', 0, CmdSelectFunction,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.next_function', 'Next function', 'Go to the next place where a function probably starts', ShortCut(VK_NEXT, [ssAlt]), CmdNextFunction,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_function', 'Previous function', 'Go to the previous place where a function probably starts', ShortCut(VK_PRIOR, [ssAlt]), CmdPrevFunction,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.next_block', 'Next basic block', 'Disassemble from the start of the function and go to the next basic block (and select it)', ShortCut(VK_DOWN, [ssAlt]), CmdNextBlock,
    function: Boolean begin Result := HasData; end);
  C.Add('Go', 'hex.prev_block', 'Previous basic block', 'Go to the previous basic block (and select it)', ShortCut(VK_UP, [ssAlt]), CmdPrevBlock,
    function: Boolean begin Result := HasData; end);
  C.Add('View', 'hex.bytes_16', '16 bytes per row', 'The usual row', 0, CmdBytes16);
  C.Add('View', 'hex.bytes_32', '32 bytes per row', 'A wide row (a wide window)', 0, CmdBytes32);
  C.Add('View', 'hex.bytes_64', '64 bytes per row', 'The widest row', 0, CmdBytes64);
  C.Add('View', 'hex.bytes_auto', 'Bytes per row to fit the window', 'As many bytes per row as the width of the window allows (8, 16, 24 ... 64)', ShortCut(Ord('W'), [ssCtrl, ssShift]), CmdBytesAuto);
  C.Add('Analysis', 'hex.code32', 'Code is 32 bit', 'Disassemble and look for functions as 32 bit code (a PE file says it itself; other bytes are taken as 64 bit code until you switch)', 0, CmdCode32);
  C.Add('View', 'hex.tint_bytes', 'Colour the bytes by parts', 'Tints the bytes of the named parts and the fields of the structure in the colour of their marks at the right', 0, CmdTintBytes);
  C.Add('View', 'hex.note_all', 'Pop-ups for every message', 'Show every message as a pop-up with a timer (off: only warnings and errors pop up, the rest is written in the status line)', 0, CmdNoteAll);
  C.Add('View', 'hex.readonly', 'Protect: read only', 'Switch the changes of the bytes off or on (the setting is kept for the next windows)', 0, CmdReadOnly);
  C.Add('View', 'hex.fullscreen', 'Full screen', 'The window over the whole screen without a frame, and back', ShortCut(VK_F12, []), CmdFullScreen);
  C.Add('View', 'hex.parts_kinds', 'Hide kinds of parts...', 'Leave some kinds of parts (entropy, function, note ...) out of the colour map and the list', 0, CmdPartsKinds);
  C.Add('File', 'hex.new_file', 'New file...', 'A new file of zero bytes of the size that you say, in a window of its own (Save as writes it)', ShortCut(Ord('N'), [ssCtrl]), CmdNewFile);
  C.Add('File', 'hex.print', 'Print...', 'The selection (or the first 4 MB) as a hex dump on paper', ShortCut(Ord('P'), [ssCtrl]), CmdPrint,
    function: Boolean begin Result := HasData; end);
  C.Add('File', 'hex.import_file', 'Open Intel HEX, S-records or hex text...', 'A firmware file (Intel HEX, Motorola S-records) or a text of hex bytes as bytes in a window of its own', 0, CmdImportFile);
  C.Add('File', 'hex.import_clipboard', 'New file from the clipboard text', 'The text on the clipboard (hex bytes, a hex dump, Intel HEX, S-records) as bytes in a window of its own', 0, CmdImportClipboard);
  C.Add('Analysis', 'hex.anomalies', 'Anomalies of the PE file', 'Entry point, sections, checksum, time stamp, overlay ...: what is odd about this file (hints, not a verdict)', 0, CmdAnomalies,
    function: Boolean begin Result := FPeModel <> nil; end);
  C.Add('Go', 'hex.next_anomaly', 'Next anomaly', 'Go to the next anomaly of the PE file', 0, CmdNextAnomaly,
    function: Boolean begin Result := FPeModel <> nil; end);
  C.Add('Go', 'hex.prev_anomaly', 'Previous anomaly', 'Go to the previous anomaly of the PE file', 0, CmdPrevAnomaly,
    function: Boolean begin Result := FPeModel <> nil; end);
  C.Add('Analysis', 'hex.xrefs', 'References to the cursor', 'Who refers to this place: calls, jumps, rip-relative operands and pointers (candidates)', ShortCut(Ord('X'), [ssCtrl, ssShift]), CmdXrefs,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.yara_scan', 'Scan with YARA rules', 'The YARA rules of the rules folder on the selection (or the file); the matching strings become parts of the colour map', 0, CmdYaraScan,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.yara_corpus', 'Scan a folder with YARA rules...', 'Every file of a folder against the YARA rules (in a thread); the files with a match are listed in the Folder tab', 0, CmdYaraCorpus);
  C.Add('Analysis', 'hex.yara_rules', 'YARA rules folder...', 'Choose the folder with the rule files (*.yar, *.yara); the default is the rules folder next to the program', 0, CmdYaraFolderSet);
  C.Add('Search', 'hex.search_windows', 'Search in the open windows', 'The text of the find bar in the bytes of every open hex window; the places are listed in the Folder tab', 0, CmdSearchWindows);
  C.Add('File', 'hex.open_folder', 'Open a folder...', 'List the files of a folder (with its subfolders) in the Folder tab: a double click opens one', 0, CmdOpenFolder);
  C.Add('File', 'hex.project_save', 'Save the project...', 'The file, bookmarks, names, pictures and the view in a .nlhex file', 0, CmdProjectSave,
    function: Boolean begin Result := FFile <> ''; end);
  C.Add('File', 'hex.project_load', 'Open a project...', 'A .nlhex file: opens its file with the bookmarks, names, pictures and the view', 0, CmdProjectLoad);
  C.Add('Scripts', 'hex.script_run', 'Run a script...', 'A script (Python, PowerShell, batch) gets the selection as a file and writes a result file that opens as bytes', 0, CmdScriptRun,
    function: Boolean begin Result := HasData; end);
  C.Add('Scripts', 'hex.script_again', 'Run the last script again', 'The script that ran last, on the selection that is there now', ShortCut(VK_F5, []), CmdScriptAgain,
    function: Boolean begin Result := HasData; end);
  C.Add('Scripts', 'hex.script_examples', 'Add the example scripts', 'Writes the example scripts (LZMA, bzip2, AES with PBKDF2, AES-GCM, Remcos settings, Base32, Base58) into the scripts folder; scripts that are there are kept', 0, CmdScriptExamples);
  C.Add('Scripts', 'hex.script_folder', 'Scripts folder', 'The folder with the scripts (an example is made when it is empty); the scripts are also in the right mouse menu', 0, CmdScriptFolder);
  C.Add('Edit', 'hex.copy_disasm', 'Copy as hexdump with disassembly', 'The selected bytes as lines: address, bytes and the instruction', 0, CmdCopyDisasm,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Edit', 'hex.copy_disasm_html', 'Copy as HTML disassembly', 'The selected bytes as an HTML page with the disassembly (address, bytes, instruction, jump targets as links)', 0, CmdCopyDisasmHtml,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Analysis', 'hex.stats', 'Statistics...', 'Entropy, byte values and a guess of a repeating xor key for the selection (or the whole file)', ShortCut(Ord('I'), [ssCtrl, ssShift]), CmdStats,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.entropy_map', 'Entropy map', 'Mark the parts with an entropy near 8 (packed, encrypted) and the empty ones in the colour map', ShortCut(Ord('E'), [ssCtrl, ssAlt]), CmdEntropyMap,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.compare', 'Compare with a file...', 'Mark the bytes that differ from another file (after inserted or deleted bytes it finds the way back) in the colour map and the list of the parts', ShortCut(Ord('D'), [ssCtrl, ssShift]), CmdCompare,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.compare_clear', 'Clear the comparison', 'Remove the marks of the comparison', 0, CmdCompareClear,
    function: Boolean begin Result := Length(FDiff.Runs) > 0; end);
  C.Add('Go', 'hex.diff_next', 'Next difference', 'The next place that differs from the compared file', ShortCut(VK_F7, []), CmdDiffNext,
    function: Boolean begin Result := Length(FDiff.Runs) > 0; end);
  C.Add('Go', 'hex.diff_prev', 'Previous difference', 'The previous place that differs from the compared file', ShortCut(VK_F7, [ssShift]), CmdDiffPrev,
    function: Boolean begin Result := Length(FDiff.Runs) > 0; end);
  C.Add('Analysis', 'hex.struct', 'Structure at the cursor...', 'Lay a structure (PE headers, ZIP, PNG, ELF ... or your own in hex-structs.txt) over the bytes at the cursor', ShortCut(Ord('K'), [ssCtrl]), CmdStruct,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.annotate', 'Name the selection...', 'Give the selected bytes a name and a place in the list of the parts (kept for the next time)', ShortCut(Ord('M'), [ssCtrl]), CmdAnnotate,
    function: Boolean begin Result := HasSelection and (FFile <> ''); end);
  C.Add('Analysis', 'hex.annotate_remove', 'Remove the names here', 'Remove the names that you gave to the parts at the cursor', ShortCut(Ord('M'), [ssCtrl, ssShift]), CmdAnnotateRemove,
    function: Boolean begin Result := Length(FUserRegions) > 0; end);
  C.Add('Analysis', 'hex.transform', 'Transformation chain...', 'Decode the selection (xor, base64, zlib, rc4 ...) and open the result in a new window', ShortCut(Ord('T'), [ssCtrl]), CmdTransformTab,
    function: Boolean begin Result := HasData; end);
  C.Add('Analysis', 'hex.open_selection', 'Open the selection in a new window', 'The selected bytes as a file of their own in a new window', ShortCut(Ord('J'), [ssCtrl]), CmdOpenSelection,
    function: Boolean begin Result := HasSelection; end);
  C.Add('Analysis', 'hex.hash', 'Hashes of the selection', 'MD5, SHA-1 and SHA-256 of the selected bytes (or of all bytes); SHA-256 goes to the clipboard', ShortCut(Ord('H'), [ssCtrl, ssShift]), CmdHash,
    function: Boolean begin Result := HasData; end);
  // help
  C.Add('Help', 'hex.shortcuts', 'Keyboard shortcuts', 'The shortcuts of all commands', ShortCut(VK_F1, []), CmdShortcuts);
  C.Add('Help', 'hex.about', 'About NativeLens...', 'Version, author, license and the thanks to the work of others', 0, CmdAbout);
  C.LoadIcons(DefaultIconFolder);
  IconizeButtons;
  RegisterChecks;
end;

procedure TfrmHex.BuildChrome;
var
  C: TLensCommands;
begin
  SetupCommands;
  C := FCommands;
  // the timed notes
  FNoteBar := TThemedIdeNotificationBar.Create(Self);
  FNoteBar.Parent := Self;
  FNoteBar.Align := alNone;
  FNoteBar.CompactMode := True;
  FNoteBar.Visible := False;
  FNoteBar.ShowCountdown := True;
  FNoteBar.MaxStackItems := 3;
  FNoteBar.OnDismissed := NoteGone;
  FNoteBar.OnExpired := NoteGone;
  // the menus
  FMenuBar := TThemedMenuBar.Create(Self);
  FMenuBar.Parent := Self;
  FMenuBar.Align := alTop;
  FMenuBar.AutoSize := False;
  FMenuBar.StyleMode := stCompact;
  FMenuBar.Height := 22;
  FMenuBar.ItemHeight := 20;
  FMenuBar.Images := C.Images;
  C.AddMenu(FMenuBar, 'File', ['hex.new_file', 'hex.open', 'hex.open_new', 'hex.new_window', 'hex.import_file', 'hex.import_clipboard', 'hex.recent', 'hex.reload', '-', 'hex.show_folder', 'hex.copy_path', 'hex.copy_name', 'hex.file_props', '-', 'hex.save', 'hex.save_as', 'hex.save_selection', 'hex.part_save', '-', 'hex.part_load', 'hex.load_over', '-', 'hex.print', '-', 'hex.open_folder', 'hex.project_load', 'hex.project_save', 'hex.session_open', 'hex.session_save', '-', 'hex.close']);
  C.AddMenu(FMenuBar, 'Edit', ['hex.undo', 'hex.redo', '-', 'hex.cut', 'hex.select_all', 'hex.copy_hex', 'hex.copy_ascii', 'hex.copy_raw', '-', 'hex.paste_insert', 'hex.paste_over', '-', 'hex.delete', 'hex.align_pad', '-',
    'hex.bookmark', 'hex.bookmark_next', 'hex.bookmark_prev']);
  C.AddMenu(FMenuBar, 'Copy as', ['hex.copy_csharp', 'hex.copy_delphi', 'hex.copy_c', 'hex.copy_python', 'hex.copy_rust', 'hex.copy_go', 'hex.copy_json', 'hex.copy_base64', 'hex.copy_sql',
    'hex.copy_yara', 'hex.copy_yarahex', 'hex.copy_yaratext', '-', 'hex.copy_utf8', 'hex.copy_utf16le', 'hex.copy_utf16be', 'hex.copy_reversehex', '-', 'hex.copy_offset_hex', 'hex.copy_offset_dec', '-', 'hex.copy_dump', 'hex.copy_disasm', 'hex.copy_disasm_html', 'hex.copy_html', 'hex.copy_markdown', 'hex.copy_csv', '-', 'hex.copy_checklist']);
  C.AddMenu(FMenuBar, 'Bytes', ['hex.edit_zero', 'hex.edit_not', 'hex.edit_xor', 'hex.edit_and', 'hex.edit_or', '-', 'hex.edit_swap16', 'hex.edit_swap32', 'hex.edit_swap64', '-', 'hex.edit_random',
    'hex.edit_pattern', 'hex.fill', 'hex.nop', '-', 'hex.export_ips']);
  C.AddMenu(FMenuBar, 'Search', ['hex.find', 'hex.find_next', 'hex.find_prev', 'hex.find_selection', 'hex.find_all', 'hex.find_similar', 'hex.find_number', '-', 'hex.replace', '-', 'hex.folder_search', 'hex.search_windows', 'hex.folder_cancel']);
  C.AddMenu(FMenuBar, 'Go', ['hex.goto', 'hex.select_range', 'hex.entry', 'hex.follow_value', 'hex.last_edit', '-', 'hex.back', 'hex.forward', '-', 'hex.start', 'hex.end', '-', 'hex.region_next', 'hex.region_prev', 'hex.next_function', 'hex.prev_function', 'hex.next_block', 'hex.prev_block', 'hex.next_anomaly', 'hex.prev_anomaly', 'hex.next_string', 'hex.prev_string', 'hex.next_embedded', 'hex.prev_embedded', 'hex.next_yara', 'hex.prev_yara', 'hex.next_user', 'hex.prev_user', '-', 'hex.diff_next', 'hex.diff_prev']);
  C.AddMenu(FMenuBar, 'View', ['hex.view_inspector', 'hex.view_regions', 'hex.view_bottom', '-', 'hex.bytes_per_row', 'hex.bytes_16', 'hex.bytes_32', 'hex.bytes_64', 'hex.bytes_auto', 'hex.toggle_ascii', 'hex.text_encoding', 'hex.byte_labels', 'hex.data_format', 'hex.byte_classes', 'hex.screenshot', 'hex.parts_kinds', 'hex.tint_bytes', 'hex.note_all', '-', 'hex.readonly', 'hex.fullscreen', 'hex.bigendian']);
  C.AddMenu(FMenuBar, 'Analysis', ['hex.disasm', 'hex.strings', 'hex.struct', 'hex.transform', '-', 'hex.code32', 'hex.stats', 'hex.entropy_map', '-', 'hex.compare', 'hex.compare_clear', '-', 'hex.annotate', 'hex.annotate_remove', '-', 'hex.history',
    'hex.open_selection', 'hex.hash', '-', 'hex.text_view', 'hex.anomalies', 'hex.xrefs', 'hex.yara_scan', 'hex.yara_corpus', 'hex.yara_rules', 'hex.functions_find', 'hex.select_function', 'hex.visual', 'hex.visual_max', 'hex.visual_save', '-', 'hex.regions_save', 'hex.regions_load', '-', 'hex.struct_import', 'hex.struct_export']);
  C.AddMenu(FMenuBar, 'Scripts', ['hex.script_run', 'hex.script_again', 'hex.script_examples', 'hex.script_folder']);
  C.AddMenu(FMenuBar, 'Help', ['app.palette', 'app.next_pane', 'hex.shortcuts', 'app.snapshot', '-', 'hex.about']);
  // the tool bar; the go-to box sits on it
  FToolBar := TThemedToolBar.Create(Self);
  FToolBar.Parent := Self;
  FToolBar.Align := alTop;
  FToolBar.ShowGrip := False;
  FToolBar.ShowBorder := False;
  C.AddToolButtons(FToolBar, ['hex.open', 'hex.save', '-', 'hex.undo', 'hex.redo', '-', 'hex.back', 'hex.forward', '-', 'hex.find', 'hex.disasm', 'hex.struct', 'hex.transform', '-', 'hex.bookmark',
    'hex.hash', '-']);
  GotoBox.Width := 260;
  GotoBox.PlaceholderText := 'Go to: 0x1000, +20, r:RVA, v:VA, o:offset';
  GotoBox.Parent := FToolBar;
  // the old row of buttons stays as the holder of the handlers and is not shown; the line with the position goes to the bottom
  TopPanel.Visible := False;
  InfoLabel.Align := alBottom;
  InfoLabel.Top := 100000;
  FMenuBar.Top := 0;
  FToolBar.Top := FMenuBar.Height;
  FNoteBar.Top := FMenuBar.Height + FToolBar.Height;
  BuildFindBar;
  OnShortCut := HexShortCut;
  FCommands.OnDescribe := DescribeState;
  FCommands.OnState := DescribeJson;
end;

{ ---------------------------------------------------------------- the find bar over the hex view }

procedure TfrmHex.BuildFindBar;
begin
  FFindPanel := TThemedPanel.Create(Self);
  FFindPanel.Parent := Self;
  FFindPanel.Align := alTop;
  FFindPanel.Height := 34;
  FFindPanel.ShowBorder := False;
  FFindPanel.Visible := False;
  FFindCloseButton := TThemedButton.Create(FFindPanel);
  FFindCloseButton.Parent := FFindPanel;
  FFindCloseButton.Align := alRight;
  FFindCloseButton.Width := 34;
  FFindCloseButton.Caption := 'X';
  FFindCloseButton.Hint := 'Close the search bar (Esc)';
  FFindCloseButton.ShowHint := True;
  FFindCloseButton.OnClick := FindCloseClick;
  FFindAllButton := TThemedButton.Create(FFindPanel);
  FFindAllButton.Parent := FFindPanel;
  FFindAllButton.Align := alRight;
  FFindAllButton.Width := 60;
  FFindAllButton.Caption := 'All';
  FFindAllButton.Hint := 'All places in the list of the Search tab';
  FFindAllButton.ShowHint := True;
  FFindAllButton.OnClick := FindAllButtonClick;
  FFindNextButton := TThemedButton.Create(FFindPanel);
  FFindNextButton.Parent := FFindPanel;
  FFindNextButton.Align := alRight;
  FFindNextButton.Width := 70;
  FFindNextButton.Caption := 'Next';
  FFindNextButton.Hint := 'The next place (Enter, F3)';
  FFindNextButton.ShowHint := True;
  FFindNextButton.OnClick := FindNextClick;
  FFindPrevButton := TThemedButton.Create(FFindPanel);
  FFindPrevButton.Parent := FFindPanel;
  FFindPrevButton.Align := alRight;
  FFindPrevButton.Width := 70;
  FFindPrevButton.Caption := 'Previous';
  FFindPrevButton.Hint := 'The previous place (Shift+F3)';
  FFindPrevButton.ShowHint := True;
  FFindPrevButton.OnClick := FindPrevClick;
  FFindCount := TThemedLabel.Create(FFindPanel);
  FFindCount.Parent := FFindPanel;
  FFindCount.Align := alRight;
  FFindCount.Width := 110;
  FFindCount.AutoSize := False;
  FFindCount.Caption := '';
  FFindBox := TThemedTextBox.Create(FFindPanel);
  FFindBox.Parent := FFindPanel;
  FFindBox.Align := alClient;
  FFindBox.PlaceholderText := 'Find: 48 8B ?? 05 (bytes)   hello (text)   i:any case   r:regex   n:1234  u32:0x1F40  f32:1.5  (numbers)   a: w: x: p:';
  FFindBox.ShowClearButton := True;
  FFindBox.Hint := 'Bytes with wildcards: 48 8B ?? 05    Text: hello (ASCII and UTF-16)    a:ascii   w:utf16   i:ascii any case   x:bytes   p:pattern   r:regular expression   n:1234 (a number in every width, both byte orders)   u32:0x1F40  i16be:-5  f64:3.14 (one type; be = big endian)';
  FFindBox.ShowHint := True;
  FFindBox.OnEnterPressed := FindBoxEnter;
  FFindPanel.Top := 200;
end;

procedure TfrmHex.FindBoxEnter(Sender: TObject);
begin
  // Shift+Enter goes backwards
  FindStep(GetKeyState(VK_SHIFT) >= 0);
end;

procedure TfrmHex.FindPrevClick(Sender: TObject);
begin
  FindStep(False);
end;

procedure TfrmHex.FindNextClick(Sender: TObject);
begin
  FindStep(True);
end;

procedure TfrmHex.FindAllButtonClick(Sender: TObject);
begin
  FSearchBox.Text := FFindBox.Text;
  FLastQuery := FFindBox.Text;
  SearchAllClick(nil);
  FFindCount.Caption := Format('%d places', [Length(FHits)]);
end;

procedure TfrmHex.FindCloseClick(Sender: TObject);
begin
  FFindPanel.Visible := False;
  HexEditor.SetFocus;
end;

// The next or the previous place of the text in the find bar, counted from the cursor; the places are looked for again when the text changed.
procedure TfrmHex.FindStep(const AForward: Boolean);
var
  I, LPick: Integer;
  LCursor: Int64;
begin
  if Trim(FFindBox.Text) = '' then
  begin
    Notify('Type what to look for: bytes (48 8B ?? 05) or a text (hello)', nnsInfo, 4000);
    Exit;
  end;
  if (FFindBox.Text <> FLastQuery) or (Length(FHits) = 0) then
  begin
    FSearchBox.Text := FFindBox.Text;
    FLastQuery := FFindBox.Text;
    SearchAllClick(nil);
    if Length(FHits) = 0 then
    begin
      FFindCount.Caption := 'nothing found';
      Notify('Nothing found for "' + FFindBox.Text + '"', nnsWarning, 5000);
      Exit;
    end;
  end;
  LCursor := HexEditor.CursorPosition;
  LPick := -1;
  if AForward then
  begin
    for I := 0 to High(FHits) do
      if FHits[I].Offset > LCursor then
      begin
        LPick := I;
        Break;
      end;
    if LPick < 0 then
    begin
      LPick := 0;
      Notify('Wrapped to the first place', nnsInfo, 2500);
    end;
  end
  else
  begin
    for I := High(FHits) downto 0 do
      if FHits[I].Offset < LCursor then
      begin
        LPick := I;
        Break;
      end;
    if LPick < 0 then
    begin
      LPick := High(FHits);
      Notify('Wrapped to the last place', nnsInfo, 2500);
    end;
  end;
  FSearchList.SelectedIndex := LPick;
  HitActivate(FSearchList, LPick);
  FFindCount.Caption := Format('%d / %d', [LPick + 1, Length(FHits)]);
end;

{ ---------------------------------------------------------------- the left side: the parts of the file }

procedure TfrmHex.BuildLeftDock;
var
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..3] of string = ('Part', 'Start', 'Size', 'Kind');
  Widths: array[0..3] of Integer = (110, 80, 70, 70);
begin
  FLeftDock := TThemedPanel.Create(Self);
  FLeftDock.Parent := Self;
  FLeftDock.Align := alLeft;
  FLeftDock.Width := 340;
  FLeftDock.ShowBorder := False;
  FLeftSplitter := TThemedSplitter.Create(Self);
  FLeftSplitter.Parent := Self;
  FLeftSplitter.Align := alLeft;
  FLeftSplitter.Width := 6;
  FLeftSplitter.ResizeControl := FLeftDock;
  FLeftSplitter.MinSize := 160;
  FLeftSplitter.MinRemainingSize := 400;
  FRegionBox := TThemedTextBox.Create(FLeftDock);
  FRegionBox.Parent := FLeftDock;
  FRegionBox.Align := alTop;
  FRegionBox.PlaceholderText := 'Filter the parts (section, overlay, yara ...)';
  FRegionBox.ShowClearButton := True;
  FRegionBox.OnChange := RegionFilterChanged;
  FRegionList := TThemedVirtualList.Create(FLeftDock);
  FRegionList.Parent := FLeftDock;
  FRegionList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FRegionList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FRegionList.OnGetItem := RegionItem;
  FRegionList.OnGetCellText := RegionText;
  FRegionList.OnItemActivate := RegionActivate;
end;

procedure TfrmHex.RefreshRegionList;
var
  I: Integer;
  LFilter: string;
begin
  if FRegionList = nil then
    Exit;
  LFilter := LowerCase(Trim(FRegionBox.Text));
  FRegionView.Clear;
  for I := 0 to High(FAllRegions) do
    if (LFilter = '') or (Pos(LFilter, LowerCase(FAllRegions[I].Name + ' ' + FAllRegions[I].Kind + ' ' + FAllRegions[I].Hint)) > 0) then
      FRegionView.Add(I);
  FRegionList.ItemCount := FRegionView.Count;
  FRegionList.RefreshData;
end;

procedure TfrmHex.RegionFilterChanged(Sender: TObject);
begin
  RefreshRegionList;
end;

procedure TfrmHex.RegionItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.RegionText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRegion: THexRegion;
begin
  if (ARowIndex < 0) or (ARowIndex >= FRegionView.Count) then
    Exit;
  LRegion := FAllRegions[FRegionView[ARowIndex]];
  case AColumn.Tag of
    0: AText := LRegion.Name;
    1: AText := '0x' + IntToHex(LRegion.Start, 1);
    2: AText := '0x' + IntToHex(LRegion.Length, 1);
    3: AText := LRegion.Kind;
  end;
end;

procedure TfrmHex.RegionActivate(Sender: TObject; AIndex: Integer);
begin
  // a double click (or Enter) on a part: the part is selected in the hex view, the view goes there and gets the focus
  if (AIndex >= 0) and (AIndex < FRegionView.Count) then
  begin
    RegionClicked(Self, FAllRegions[FRegionView[AIndex]]);
    with FAllRegions[FRegionView[AIndex]] do
      Notify(Format('%s: 0x%x, %d bytes (%s)', [Name, Start, Length, Kind]), nnsInfo, 3000);
    if HexEditor.CanFocus then
      HexEditor.SetFocus;
  end;
end;

{ ---------------------------------------------------------------- the commands }

procedure TfrmHex.CmdOpen(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Open a file';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    // an empty window takes the file, else it gets a window of its own
    if (HexEditor.DataLength = 0) and not FIsMemory then
    begin
      if OpenFile(LDialog.FileName) then
        Notify('Opened ' + LDialog.FileName, nnsSuccess, 3000)
      else
        Notify('Cannot open ' + LDialog.FileName, nnsError, 6000);
    end
    else if ShowHexFileWindow(LDialog.FileName, 0, FIs64) = nil then
      Notify('Cannot open ' + LDialog.FileName, nnsError, 6000);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdOpenNew(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Open a file in a new window';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing, ofAllowMultiSelect];
    if not LDialog.Execute then
      Exit;
    ShowHexFileWindow(LDialog.FileName, 0, FIs64);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdNewWindow(Sender: TObject);
begin
  if FFile <> '' then
    ShowHexFileWindow(FFile, FFileBase, FIs64);
end;

procedure TfrmHex.CmdSave(Sender: TObject);
begin
  if FDocument = nil then
  begin
    Notify('Only files can be saved here', nnsWarning, 5000);
    Exit;
  end;
  try
    FDocument.Save;
    Notify('Saved ' + FFile, nnsSuccess, 3000);
  except
    on E: Exception do
      Notify('Cannot save: ' + E.Message, nnsError, 9000);
  end;
end;

procedure TfrmHex.CmdSaveAs(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save the file as';
    LDialog.FileName := FTitle;
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    try
      if FDocument = nil then
        raise Exception.Create('only files can be saved here (use "Save the selection" for the bytes of a window)');
      FDocument.SaveAs(LDialog.FileName);
      // the window is now the window of the new file: title, path and the notes that name it (B-007)
      FFile := FDocument.FilePath;
      FTitle := ExtractFileName(FFile);
      Caption := 'Hex - ' + FTitle;
      NoteRecent(FFile);
      Notify('Saved as ' + LDialog.FileName, nnsSuccess, 4000);
    except
      on E: Exception do
        Notify('Cannot save: ' + E.Message, nnsError, 9000);
    end;
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdSaveSelection(Sender: TObject);
begin
  SaveClick(nil);
end;

procedure TfrmHex.CmdCloseWindow(Sender: TObject);
begin
  Close;
end;

procedure TfrmHex.CmdUndo(Sender: TObject);
begin
  HexEditor.Undo;
end;

procedure TfrmHex.CmdRedo(Sender: TObject);
begin
  HexEditor.Redo;
end;

function TfrmHex.IsModified: Boolean;
begin
  Result := (FDocument <> nil) and FDocument.IsDirty;
end;

// the selected bytes (at most 256 MB)
function TfrmHex.SelectionBytes: TBytes;
begin
  Result := nil;
  if HexEditor.SelectionLength <= 0 then
    Exit;
  if HexEditor.SelectionLength > Int64(256) * 1024 * 1024 then
    Notify(Format('The selection has %d bytes; only the first 256 MB are used', [HexEditor.SelectionLength]), nnsWarning, 7000);
  Result := HexEditor.ReadBytes(HexEditor.SelectionStart, Integer(Min(HexEditor.SelectionLength, Int64(256) * 1024 * 1024)));
end;

// Overwrites bytes (the size stays) as ONE step that undo takes back at once. The editor does it in place: when it cannot be done nothing was changed (it is not a delete that is
// followed by an insert, which could leave a hole when the second part fails).
function TfrmHex.WriteAt(const AOffset: Int64; const AData: TBytes): Boolean;
begin
  Result := (Length(AData) > 0) and (AOffset >= 0) and (AOffset + Length(AData) <= HexEditor.DataLength) and HexEditor.TryOverwriteBytes(AOffset, AData);
  if Result then
    FLastEdit := AOffset;
end;

// The bytes as text in one of the forms of the Copy commands.
function TfrmHex.FormatBytes(const AKind: string; const AData: TBytes; const AStart: Int64): string;
var
  I, J, N: Integer;
  LText: TStringBuilder;
  LStep: TTransformStep;
  LOut: TBytes;
  LError, LNote: string;
  LLine: string;
begin
  N := Length(AData);
  for I := 0 to High(ExportKinds) do
    if ExportKinds[I] = AKind then
      Exit(ExportBytes(AKind, AData, AStart, 'data'));
  LText := TStringBuilder.Create;
  try
    if AKind = 'hex' then
    begin
      for I := 0 to N - 1 do
      begin
        if I > 0 then
          LText.Append(' ');
        LText.Append(IntToHex(AData[I], 2));
      end;
    end
    else if AKind = 'ascii' then
    begin
      for I := 0 to N - 1 do
        if (AData[I] >= 32) and (AData[I] < 127) then
          LText.Append(Char(AData[I]))
        else
          LText.Append('.');
    end
    else if AKind = 'csharp' then
    begin
      LText.Append('new byte[] { ');
      for I := 0 to N - 1 do
      begin
        if I > 0 then
          LText.Append(', ');
        LText.Append('0x').Append(IntToHex(AData[I], 2));
      end;
      LText.Append(' };');
    end
    else if AKind = 'dump' then
    begin
      I := 0;
      while I < N do
      begin
        LLine := IntToHex(AStart + I, 8) + '  ';
        for J := 0 to 15 do
          if I + J < N then
            LLine := LLine + IntToHex(AData[I + J], 2) + ' '
          else
            LLine := LLine + '   ';
        LLine := LLine + ' ';
        for J := 0 to 15 do
          if I + J < N then
            if (AData[I + J] >= 32) and (AData[I + J] < 127) then
              LLine := LLine + Char(AData[I + J])
            else
              LLine := LLine + '.';
        LText.AppendLine(TrimRight(LLine));
        Inc(I, 16);
      end;
    end
    else if AKind = 'html' then
    begin
      LText.AppendLine('<table>');
      I := 0;
      while I < N do
      begin
        LText.Append('<tr><td>').Append(IntToHex(AStart + I, 8)).Append('</td>');
        for J := 0 to 15 do
          if I + J < N then
            LText.Append('<td>').Append(IntToHex(AData[I + J], 2)).Append('</td>');
        LText.AppendLine('</tr>');
        Inc(I, 16);
      end;
      LText.Append('</table>');
    end
    else if AKind = 'json' then
    begin
      LText.Append('[');
      for I := 0 to N - 1 do
      begin
        if I > 0 then
          LText.Append(', ');
        LText.Append(IntToStr(AData[I]));
      end;
      LText.Append(']');
    end
    else if AKind = 'base64' then
    begin
      LStep.Name := 'base64';
      SetLength(LStep.Args, 0);
      if ApplyTransformStep(AData, LStep, LOut, LError, LNote) then
        LText.Append(StringOf(LOut));
    end
    else if AKind = 'sql' then
    begin
      LText.Append('0x');
      for I := 0 to N - 1 do
        LText.Append(IntToHex(AData[I], 2));
    end;
    Result := LText.ToString;
  finally
    LText.Free;
  end;
end;

// One copy command: the text goes to the clipboard and a note tells how many bytes were copied
// (False: nothing was copied, and the note says why: Cut must not remove bytes then)
function TfrmHex.CopyKind(const AKind, AName: string): Boolean;
var
  LBytes: TBytes;
begin
  Result := False;
  if HexEditor.SelectionLength <= 0 then
  begin
    Notify('Select bytes first', nnsWarning, 3000);
    Exit;
  end;
  // before anything is read: a long selection is neither read nor turned into text (the text is several times larger than the bytes)
  if HexEditor.SelectionLength > MaxClipboardBytes then
  begin
    Notify(Format('Nothing was copied: the selection has %d bytes, at most %d MB can be copied as text. Select less, or use "Save the selection".',
      [HexEditor.SelectionLength, MaxClipboardBytes div (1024 * 1024)]), nnsWarning, 9000);
    Exit;
  end;
  LBytes := SelectionBytes;
  if Length(LBytes) = 0 then
  begin
    Notify('Select bytes first', nnsWarning, 3000);
    Exit;
  end;
  try
    Clipboard.AsText := FormatBytes(AKind, LBytes, HexEditor.SelectionStart);
  except
    on E: Exception do
    begin
      Notify('Nothing was copied: ' + E.Message, nnsWarning, 9000);
      Exit;
    end;
  end;
  Notify(Format('%d bytes copied as %s', [Length(LBytes), AName]), nnsSuccess, 3000);
  Result := True;
end;

procedure TfrmHex.CmdCopyHex(Sender: TObject);
begin
  CopyKind('hex', 'hex text');
end;

procedure TfrmHex.CmdCopyAscii(Sender: TObject);
begin
  CopyKind('ascii', 'text');
end;

procedure TfrmHex.CmdCopyCSharp(Sender: TObject);
begin
  CopyKind('csharp', 'a C# array');
end;

procedure TfrmHex.CmdCopyDump(Sender: TObject);
begin
  CopyKind('dump', 'a hex dump');
end;

procedure TfrmHex.CmdCopyHtml(Sender: TObject);
begin
  CopyKind('html', 'an HTML table');
end;

procedure TfrmHex.CmdCopyJson(Sender: TObject);
begin
  CopyKind('json', 'a JSON array');
end;

procedure TfrmHex.CmdCopyBase64(Sender: TObject);
begin
  CopyKind('base64', 'Base64');
end;

procedure TfrmHex.CmdCopySql(Sender: TObject);
begin
  CopyKind('sql', 'SQL binary');
end;

// raw bytes that another hex editor (or this one: Copy as raw bytes) put on the clipboard; False when there are none
function TfrmHex.ClipboardRawBytes(out ABytes: TBytes): Boolean;
begin
  ABytes := nil;
  try
    Result := THexClipboard.TryReadBytes(ABytes) and (Length(ABytes) > 0);
  except
    on Exception do
      Result := False;
  end;
end;

procedure TfrmHex.CmdCopyRaw(Sender: TObject);
begin
  if not HexEditor.HasSelection then
    Exit;
  try
    HexEditor.CopyRawSelection;
    Notify(Format('%d bytes are on the clipboard as raw bytes (and as hex text)', [HexEditor.SelectionLength]), nnsInfo, 2500);
  except
    on E: Exception do
      Notify('The bytes could not be put on the clipboard: ' + E.Message, nnsWarning, 5000);
  end;
end;

procedure TfrmHex.CmdPasteInsert(Sender: TObject);
var
  LBytes: TBytes;
  LOffset: Int64;
begin
  if not ClipboardRawBytes(LBytes) and not BytesOfHexText(Clipboard.AsText, LBytes) then
  begin
    Notify('The clipboard holds no hex bytes (for example 48 8B 05)', nnsWarning, 5000);
    Exit;
  end;
  // an empty file has no cursor position (-1): the bytes go to offset 0
  LOffset := Max(Int64(0), HexEditor.CursorPosition);
  if HexEditor.TryInsertBytes(LOffset, LBytes) then
    Notify(Format('%d bytes inserted at 0x%x', [Length(LBytes), LOffset]), nnsSuccess, 3000)
  else
    Notify(NoChangeReason('The bytes could not be inserted'), nnsWarning, 5000);
end;

procedure TfrmHex.CmdPasteOverwrite(Sender: TObject);
var
  LBytes: TBytes;
begin
  if not ClipboardRawBytes(LBytes) and not BytesOfHexText(Clipboard.AsText, LBytes) then
  begin
    Notify('The clipboard holds no hex bytes (for example 48 8B 05)', nnsWarning, 5000);
    Exit;
  end;
  if WriteAt(HexEditor.CursorPosition, LBytes) then
    Notify(Format('%d bytes written at 0x%x', [Length(LBytes), HexEditor.CursorPosition]), nnsSuccess, 3000)
  else
    Notify('The bytes do not fit before the end of the file', nnsWarning, 5000);
end;

procedure TfrmHex.CmdSelectAll(Sender: TObject);
begin
  HexEditor.SelectRange(0, HexEditor.DataLength);
end;

procedure TfrmHex.CmdFill(Sender: TObject);
var
  LText: string;
  LPattern, LData: TBytes;
  I: Integer;
  LStart, LCount: Int64;
begin
  LText := '00';
  if not LensInputQuery('Fill the selection', 'Value (hex; several bytes are repeated):', LText) then
    Exit;
  if not BytesOfHexText(LText, LPattern) then
  begin
    Notify('"' + LText + '" is not a hex value (for example 00 or 90 90 CC)', nnsWarning, 6000);
    Exit;
  end;
  LStart := HexEditor.SelectionStart;
  LCount := HexEditor.SelectionLength;
  if LCount > 64 * 1024 * 1024 then
  begin
    Notify('The selection is too long to fill (64 MB at most)', nnsWarning, 6000);
    Exit;
  end;
  SetLength(LData, Integer(LCount));
  for I := 0 to High(LData) do
    LData[I] := LPattern[I mod Length(LPattern)];
  if WriteAt(LStart, LData) then
    Notify(Format('%d bytes filled with %s', [LCount, Trim(LText)]), nnsSuccess, 3000)
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

procedure TfrmHex.CmdNop(Sender: TObject);
var
  LData: TBytes;
  I: Integer;
  LCount: Int64;
begin
  LCount := HexEditor.SelectionLength;
  if LCount > 64 * 1024 * 1024 then
  begin
    Notify('The selection is too long (64 MB at most)', nnsWarning, 6000);
    Exit;
  end;
  SetLength(LData, Integer(LCount));
  for I := 0 to High(LData) do
    LData[I] := $90;
  if WriteAt(HexEditor.SelectionStart, LData) then
    Notify(Format('%d bytes set to NOP (0x90)', [LCount]), nnsSuccess, 3000)
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

procedure TfrmHex.CmdDeleteSelection(Sender: TObject);
begin
  if HexEditor.TryDeleteBytes(HexEditor.SelectionStart, HexEditor.SelectionLength) then
    Notify('The selected bytes were removed', nnsSuccess, 3000);
end;

procedure TfrmHex.CmdBookmark(Sender: TObject);
begin
  BookmarkClick(nil);
end;

procedure TfrmHex.CmdNextBookmark(Sender: TObject);
var
  LList: TArray<THexBookmark>;
  I, LPick: Integer;
begin
  LList := HexEditor.Bookmarks.Values;
  LPick := -1;
  for I := 0 to High(LList) do
    if (LList[I].Offset > HexEditor.CursorPosition) and ((LPick < 0) or (LList[I].Offset < LList[LPick].Offset)) then
      LPick := I;
  if LPick < 0 then
    Notify('There is no bookmark behind the cursor', nnsInfo, 3000)
  else
    NavigateTo(LList[LPick].Offset, 0, True);
end;

procedure TfrmHex.CmdPrevBookmark(Sender: TObject);
var
  LList: TArray<THexBookmark>;
  I, LPick: Integer;
begin
  LList := HexEditor.Bookmarks.Values;
  LPick := -1;
  for I := 0 to High(LList) do
    if (LList[I].Offset < HexEditor.CursorPosition) and ((LPick < 0) or (LList[I].Offset > LList[LPick].Offset)) then
      LPick := I;
  if LPick < 0 then
    Notify('There is no bookmark in front of the cursor', nnsInfo, 3000)
  else
    NavigateTo(LList[LPick].Offset, 0, True);
end;

procedure TfrmHex.CmdFind(Sender: TObject);
var
  LText: string;
  LBytes: TBytes;
  I: Integer;
begin
  FFindPanel.Visible := True;
  // the selection (a short one) becomes the text to look for, as hex digits
  if (HexEditor.SelectionLength >= 1) and (HexEditor.SelectionLength <= 64) then
  begin
    LBytes := SelectionBytes;
    LText := '';
    for I := 0 to High(LBytes) do
      LText := LText + IntToHex(LBytes[I], 2) + ' ';
    FFindBox.Text := Trim(LText);
  end;
  FFindBox.SetFocus;
end;

procedure TfrmHex.CmdFindNext(Sender: TObject);
begin
  if (FFindPanel <> nil) and (Trim(FFindBox.Text) = '') and not FFindPanel.Visible then
    CmdFind(nil)
  else
    FindStep(True);
end;

procedure TfrmHex.CmdFindPrev(Sender: TObject);
begin
  if (FFindPanel <> nil) and (Trim(FFindBox.Text) = '') and not FFindPanel.Visible then
    CmdFind(nil)
  else
    FindStep(False);
end;

procedure TfrmHex.CmdFindAll(Sender: TObject);
begin
  if not FFindPanel.Visible then
    CmdFind(nil);
  FindAllButtonClick(nil);
end;

procedure TfrmHex.CmdReplace(Sender: TObject);
begin
  HexEditor.ShowReplaceDialog;
end;

// The box is on the tool bar; when the window is too narrow for the whole bar it is moved into the overflow menu and cannot take the focus. Then the same input comes as a dialog.
procedure TfrmHex.CmdGoto(Sender: TObject);
var
  LText: string;
begin
  // the box counts as usable when it is shown completely on the bar (the bar keeps the controls that do not fit, they are not reachable)
  if GotoBox.Visible and (GotoBox.Left + GotoBox.Width <= FToolBar.ClientWidth) and GotoBox.CanFocus then
    try
      GotoBox.SetFocus;
      Exit;
    except
      on EInvalidOperation do
        ; // not a window that can take the focus: the dialog
    end;
  LText := GotoBox.Text;
  if LensInputQuery('Go to', 'An offset or an expression (0x1000, +20, r:RVA, v:VA, o:offset):', LText) then
  begin
    GotoBox.Text := LText;
    GotoClick(nil);
  end;
end;

procedure TfrmHex.CmdBack(Sender: TObject);
begin
  BackClick(nil);
end;

procedure TfrmHex.CmdForward(Sender: TObject);
begin
  ForwardClick(nil);
end;

procedure TfrmHex.CmdStart(Sender: TObject);
begin
  NavigateTo(0, 0, True);
end;

procedure TfrmHex.CmdEnd(Sender: TObject);
begin
  NavigateTo(HexEditor.DataLength - 1, 0, True);
end;

procedure TfrmHex.CmdNextRegion(Sender: TObject);
var
  I, LPick: Integer;
  LCursor: Int64;
begin
  LCursor := HexEditor.CursorPosition;
  LPick := -1;
  for I := 0 to High(FAllRegions) do
    if (FAllRegions[I].Start > LCursor) and ((LPick < 0) or (FAllRegions[I].Start < FAllRegions[LPick].Start)) then
      LPick := I;
  if LPick < 0 then
    Notify('No part behind the cursor', nnsInfo, 3000)
  else
    RegionClicked(Self, FAllRegions[LPick]);
end;

procedure TfrmHex.CmdPrevRegion(Sender: TObject);
var
  I, LPick: Integer;
  LCursor: Int64;
begin
  LCursor := HexEditor.CursorPosition;
  LPick := -1;
  for I := 0 to High(FAllRegions) do
    if (FAllRegions[I].Start < LCursor) and ((LPick < 0) or (FAllRegions[I].Start > FAllRegions[LPick].Start)) then
      LPick := I;
  if LPick < 0 then
    Notify('No part in front of the cursor', nnsInfo, 3000)
  else
    RegionClicked(Self, FAllRegions[LPick]);
end;

procedure TfrmHex.CmdToggleInspector(Sender: TObject);
begin
  FInspector.Visible := not FInspector.Visible;
  FRightSplitter.Visible := FInspector.Visible;
  FitDocks;
  SaveDockState;
end;

procedure TfrmHex.CmdToggleRegions(Sender: TObject);
begin
  FLeftDock.Visible := not FLeftDock.Visible;
  FLeftSplitter.Visible := FLeftDock.Visible;
  FixDockOrder;
  FitDocks;
  SaveDockState;
end;

procedure TfrmHex.CmdToggleBottom(Sender: TObject);
begin
  BottomTabs.Visible := not BottomTabs.Visible;
  HexSplitter.Visible := BottomTabs.Visible;
  SaveDockState;
end;

procedure TfrmHex.CmdDisasm(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  DisasmClick(nil);
end;

procedure TfrmHex.CmdTransformTab(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FTransformSheet;
  FChainBox.SetFocus;
end;

procedure TfrmHex.CmdStringsTab(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := StringsSheet;
end;

procedure TfrmHex.CmdOpenSelection(Sender: TObject);
begin
  if ShowHexBytesWindow(SelectionBytes, Format('%s [0x%x, %d bytes]', [FTitle, HexEditor.SelectionStart, HexEditor.SelectionLength]), 0, FIs64) = nil then
    Notify('The selection could not be opened', nnsError, 5000);
end;

procedure TfrmHex.CmdBigEndian(Sender: TObject);
begin
  FValueBig := not FValueBig;
  HexEditor.Options.DisplayBigEndian := FValueBig;
  UpdateValues;
  Notify(IfThen(FValueBig, 'The inspector shows big endian numbers', 'The inspector shows little endian numbers'), nnsInfo, 2500);
end;

procedure TfrmHex.CmdAbout(Sender: TObject);
begin
  ShowAboutWindow;
end;

// the buttons of the bar above the bytes show pictures (the text is in the tip); a button whose picture file is missing keeps its text
procedure TfrmHex.IconizeButtons;
begin
  FCommands.IconButton(BackButton, ['btn.back'], 'Back', 'Goes back to the place before the last jump');
  FCommands.IconButton(ForwardButton, ['btn.forward'], 'Forward', 'Goes forward again');
  FCommands.IconButton(GotoButton, ['btn.goto', 'pe.goto'], 'Go to', 'Goes to an offset: 0x1F40, +20 or r:/v:/o: and an expression');
  FCommands.IconButton(FindButton, ['btn.find', 'pe.find'], 'Find', 'Searches for bytes, text, numbers or a pattern');
  FCommands.IconButton(BookmarkButton, ['btn.bookmark'], 'Bookmark', 'Sets a bookmark at the cursor');
  FCommands.IconButton(RemoveButton, ['btn.remove'], 'Remove', 'Removes the selected bookmark');
  FCommands.IconButton(DisasmButton, ['btn.disasm', 'pe.disasm'], 'Disassemble', 'Disassembles from the cursor');
  FCommands.IconButton(SaveButton, ['btn.save', 'pe.save_as'], 'Save', 'Saves the selected bytes or the file');
end;

procedure TfrmHex.CmdShortcuts(Sender: TObject);
begin
  ShowShortcutWindow(FCommands, 'Keyboard shortcuts - hex editor');
end;

{ ---------------------------------------------------------------- structures and notes }

function TfrmHex.StructFile: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'hex-structs.txt';
end;

function TfrmHex.NotesFile: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'hex-notes.ini';
end;

procedure TfrmHex.BuildStructTab;
var
  LTop: TThemedPanel;
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..4] of string = ('Offset', 'Size', 'Field', 'Type', 'Value');
  Widths: array[0..4] of Integer = (90, 60, 220, 90, 420);
begin
  FStructNames := TStringList.Create;
  FStructSheet := TTabSheet.Create(BottomTabs);
  FStructSheet.PageControl := BottomTabs;
  FStructSheet.Caption := 'Structure';
  LTop := TThemedPanel.Create(FStructSheet);
  LTop.Parent := FStructSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  FStructEdit := TThemedButton.Create(LTop);
  FStructEdit.Parent := LTop;
  FStructEdit.Align := alRight;
  FStructEdit.Width := 120;
  FStructEdit.Caption := 'Own structures';
  FStructEdit.Hint := 'Open hex-structs.txt: your own structures (struct Name { u32 a; char b[8]; })';
  FStructEdit.ShowHint := True;
  FStructEdit.OnClick := StructEditClick;
  FStructParts := TThemedButton.Create(LTop);
  FStructParts.Parent := LTop;
  FStructParts.Align := alRight;
  FStructParts.Width := 130;
  FStructParts.Caption := 'Show as parts';
  FStructParts.Hint := 'Every field becomes a part in the list at the left and in the colour map';
  FStructParts.ShowHint := True;
  FStructParts.OnClick := StructPartsClick;
  FStructTypes := TThemedButton.Create(LTop);
  FStructTypes.Parent := LTop;
  FStructTypes.Align := alRight;
  FStructTypes.Width := 80;
  FStructTypes.Caption := 'Types';
  FStructTypes.Hint := 'The structures that are known (a double click takes one)';
  FStructTypes.ShowHint := True;
  FStructTypes.OnClick := StructTypesClick;
  FStructApply := TThemedButton.Create(LTop);
  FStructApply.Parent := LTop;
  FStructApply.Align := alRight;
  FStructApply.Width := 140;
  FStructApply.Caption := 'Apply at cursor';
  FStructApply.OnClick := StructApplyClick;
  FStructBox := TThemedTextBox.Create(LTop);
  FStructBox.Parent := LTop;
  FStructBox.Align := alClient;
  FStructBox.PlaceholderText := 'Structure (empty: by the bytes at the cursor): IMAGE_FILE_HEADER, ZIP_LOCAL_FILE_HEADER, PNG_IHDR ...';
  FStructBox.ShowClearButton := True;
  FStructBox.OnEnterPressed := StructApplyClick;
  FStructList := TThemedVirtualList.Create(FStructSheet);
  FStructList.Parent := FStructSheet;
  FStructList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FStructList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FStructList.OnGetItem := StructItem;
  FStructList.OnGetCellText := StructText;
  FStructList.OnItemActivate := StructActivate;
end;

procedure TfrmHex.LoadStructDefs;
var
  LText, LOwn, LError: string;
  LFile: TStringList;
begin
  LText := BuiltInStructText;
  if FileExists(StructFile) then
  begin
    LFile := TStringList.Create;
    try
      try
        LFile.LoadFromFile(StructFile);
        LOwn := LFile.Text;
      except
        LOwn := '';
      end;
    finally
      LFile.Free;
    end;
    LText := LText + sLineBreak + LOwn;
  end;
  if not ParseStructDefs(LText, FStructDefs, LError) then
  begin
    // an error in the own file: the built-in structures are still there
    if not ParseStructDefs(BuiltInStructText, FStructDefs, LError) then
      FStructDefs := nil
    else
      Notify('hex-structs.txt: ' + LError, nnsWarning, 9000);
    if Length(FStructDefs) = 0 then
      Notify('The structures could not be read: ' + LError, nnsError, 9000);
  end;
end;

// the structure that fits the bytes at the cursor ('' if none)
function TfrmHex.GuessStruct: string;
var
  LBytes: TBytes;
begin
  Result := '';
  LBytes := ReadBytes(HexEditor.CursorPosition, 8);
  if Length(LBytes) < 4 then
    Exit;
  if (LBytes[0] = Ord('M')) and (LBytes[1] = Ord('Z')) then
    Result := 'IMAGE_DOS_HEADER'
  else if (LBytes[0] = Ord('P')) and (LBytes[1] = Ord('E')) and (LBytes[2] = 0) and (LBytes[3] = 0) then
    Result := 'IMAGE_FILE_HEADER'
  else if (LBytes[0] = Ord('P')) and (LBytes[1] = Ord('K')) and (LBytes[2] = 3) and (LBytes[3] = 4) then
    Result := 'ZIP_LOCAL_FILE_HEADER'
  else if (LBytes[0] = Ord('P')) and (LBytes[1] = Ord('K')) and (LBytes[2] = 5) and (LBytes[3] = 6) then
    Result := 'ZIP_END_OF_CENTRAL_DIRECTORY'
  else if (LBytes[0] = $89) and (LBytes[1] = Ord('P')) and (LBytes[2] = Ord('N')) and (LBytes[3] = Ord('G')) then
    Result := 'PNG_IHDR'
  else if (LBytes[0] = Ord('B')) and (LBytes[1] = Ord('M')) then
    Result := 'BMP_HEADER'
  else if (LBytes[0] = $7F) and (LBytes[1] = Ord('E')) and (LBytes[2] = Ord('L')) and (LBytes[3] = Ord('F')) then
    Result := 'ELF64_HEADER'
  else if (LBytes[0] = $0B) and (LBytes[1] = $01) then
    Result := 'IMAGE_OPTIONAL_HEADER32'
  else if (LBytes[0] = $0B) and (LBytes[1] = $02) then
    Result := 'IMAGE_OPTIONAL_HEADER64';
end;

procedure TfrmHex.StructApplyClick(Sender: TObject);
var
  LName, LError: string;
  LBytes: TBytes;
  LSize: Integer;
begin
  LoadStructDefs;
  LName := Trim(FStructBox.Text);
  if LName = '' then
    LName := GuessStruct;
  if LName = '' then
  begin
    Notify('Name a structure (the box), or put the cursor on a header that is known; "Types" lists them', nnsInfo, 6000);
    Exit;
  end;
  FStructBox.Text := LName;
  LSize := StructSize(FStructDefs, LName);
  if LSize <= 0 then
  begin
    Notify('The structure "' + LName + '" is not defined (see "Types")', nnsWarning, 6000);
    Exit;
  end;
  LBytes := ReadBytes(HexEditor.CursorPosition, Min(LSize, 1024 * 1024));
  if not ApplyStruct(FStructDefs, LName, LBytes, 0, HexEditor.CursorPosition, FStructFields, LError) then
  begin
    Notify('Cannot lay ' + LName + ' here: ' + LError, nnsWarning, 6000);
    Exit;
  end;
  FStructShowsNames := False;
  FStructAppliedName := LName;
  FStructAppliedOffset := HexEditor.CursorPosition;
  FStructList.ItemCount := Length(FStructFields);
  FStructList.RefreshData;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FStructSheet;
  Notify(Format('%s at 0x%x: %d fields, %d bytes', [LName, HexEditor.CursorPosition, Length(FStructFields), LSize]), nnsSuccess, 4000);
end;

procedure TfrmHex.StructTypesClick(Sender: TObject);
var
  I: Integer;
begin
  LoadStructDefs;
  FStructNames.Clear;
  for I := 0 to High(FStructDefs) do
    // the enums and flags are no structures to lay over bytes
    if FStructDefs[I].EnumKind = 0 then
      FStructNames.Add(FStructDefs[I].Name);
  FStructShowsNames := True;
  FStructList.ItemCount := FStructNames.Count;
  FStructList.RefreshData;
end;

procedure TfrmHex.StructPartsClick(Sender: TObject);
var
  I, N: Integer;
  LNew: THexRegions;
  LTones: array[0..3] of TNimbusIDEMarkerTone;
begin
  if Length(FStructFields) = 0 then
  begin
    Notify('Lay a structure over the bytes first ("Apply at cursor")', nnsInfo, 4000);
    Exit;
  end;
  LTones[0] := imtAccent;
  LTones[1] := imtSuccess;
  LTones[2] := imtWarning;
  LTones[3] := imtInfo;
  // the earlier fields go; the extra parts of other sources stay
  SetLength(LNew, 0);
  for I := 0 to High(FExtraRegions) do
    if FExtraRegions[I].Kind <> 'field' then
    begin
      SetLength(LNew, Length(LNew) + 1);
      LNew[High(LNew)] := FExtraRegions[I];
    end;
  N := Length(LNew);
  SetLength(LNew, N + Length(FStructFields));
  for I := 0 to High(FStructFields) do
    LNew[N + I] := MakeRegion(FStructFields[I].Offset, Max(1, FStructFields[I].Size), FStructFields[I].Name, 'field', LTones[I mod 4], imlRight, imsRectangle,
      FStructFields[I].Name + ' = ' + FStructFields[I].ValueText);
  SetRegions(LNew);
  Notify(Format('%d fields are parts now (list at the left, colour map)', [Length(FStructFields)]), nnsSuccess, 4000);
end;

procedure TfrmHex.StructEditClick(Sender: TObject);
var
  LFile: TStringList;
begin
  if not FileExists(StructFile) then
  begin
    LFile := TStringList.Create;
    try
      LFile.Add('// Your own structures. Types: u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 char guid filetime, or the name of another structure; name[N] is an array; "endian be;" makes it big endian.');
      LFile.Add('// Example:');
      LFile.Add('// struct MyHeader {');
      LFile.Add('//   char magic[4];      // a comment');
      LFile.Add('//   u32 version;');
      LFile.Add('//   u32 size;');
      LFile.Add('// }');
      ForceDirectories(ExtractFilePath(StructFile));
      LFile.SaveToFile(StructFile, TEncoding.UTF8);
    finally
      LFile.Free;
    end;
  end;
  ShellExecute(0, 'open', PChar(StructFile), nil, nil, SW_SHOWNORMAL);
  Notify('hex-structs.txt is open in your editor; "Apply at cursor" reads it again', nnsInfo, 6000);
end;

procedure TfrmHex.StructItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.StructText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if FStructShowsNames then
  begin
    if (ARowIndex >= 0) and (ARowIndex < FStructNames.Count) then
      case AColumn.Tag of
        2: AText := FStructNames[ARowIndex];
        1: AText := IntToStr(StructSize(FStructDefs, FStructNames[ARowIndex]));
      end;
    Exit;
  end;
  if (ARowIndex < 0) or (ARowIndex >= Length(FStructFields)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FStructFields[ARowIndex].Offset, 1);
    1: AText := IntToStr(FStructFields[ARowIndex].Size);
    2: AText := FStructFields[ARowIndex].Name;
    3: AText := FStructFields[ARowIndex].TypeText;
    4: AText := FStructFields[ARowIndex].ValueText + IfThen(FStructFields[ARowIndex].Comment <> '', '   // ' + FStructFields[ARowIndex].Comment, '');
  end;
end;

procedure TfrmHex.StructActivate(Sender: TObject; AIndex: Integer);
begin
  if FStructShowsNames then
  begin
    if (AIndex >= 0) and (AIndex < FStructNames.Count) then
    begin
      FStructBox.Text := FStructNames[AIndex];
      StructApplyClick(nil);
    end;
    Exit;
  end;
  if (AIndex >= 0) and (AIndex < Length(FStructFields)) then
    NavigateTo(FStructFields[AIndex].Offset, Max(1, FStructFields[AIndex].Size), True);
end;

procedure TfrmHex.CmdStruct(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FStructSheet;
  StructApplyClick(nil);
end;

// the parts that the person named: [<file>] <start>-<length> = name
procedure TfrmHex.LoadNotes;
var
  LIni: TIniFile;
  LKeys: TStringList;
  I, P: Integer;
  LSection, LKey, LValue: string;
  LStart, LLength: Int64;
begin
  SetLength(FUserRegions, 0);
  if FIsMemory or (FFile = '') or not FileExists(NotesFile) then
    Exit;
  LSection := LowerCase(FFile);
  try
    LIni := TIniFile.Create(NotesFile);
    LKeys := TStringList.Create;
    try
      LIni.ReadSection(LSection, LKeys);
      for I := 0 to LKeys.Count - 1 do
      begin
        LKey := LKeys[I];
        P := Pos('-', LKey);
        if (P > 1) and TryStrToInt64('$' + Copy(LKey, 1, P - 1), LStart) and TryStrToInt64('$' + Copy(LKey, P + 1, MaxInt), LLength) and
          (LStart >= 0) and (LLength > 0) and (LStart < HexEditor.DataLength) then
        begin
          LValue := LIni.ReadString(LSection, LKey, '');
          SetLength(FUserRegions, Length(FUserRegions) + 1);
          FUserRegions[High(FUserRegions)] := MakeRegion(LStart, LLength, LValue, 'note', imtSuccess, imlRight, imsRectangle, 'Note: ' + LValue);
        end;
      end;
    finally
      LKeys.Free;
      LIni.Free;
    end;
  except
    // notes are a convenience only
  end;
end;

procedure TfrmHex.SaveNotes;
var
  LIni: TIniFile;
  LSection: string;
  I: Integer;
begin
  if FIsMemory or (FFile = '') then
    Exit;
  LSection := LowerCase(FFile);
  try
    ForceDirectories(ExtractFilePath(NotesFile));
    LIni := TIniFile.Create(NotesFile);
    try
      LIni.EraseSection(LSection);
      for I := 0 to High(FUserRegions) do
        LIni.WriteString(LSection, IntToHex(FUserRegions[I].Start, 1) + '-' + IntToHex(FUserRegions[I].Length, 1), FUserRegions[I].Name);
    finally
      LIni.Free;
    end;
  except
    // notes are a convenience only
  end;
end;

procedure TfrmHex.CmdAnnotate(Sender: TObject);
var
  LName: string;
begin
  LName := 'Note';
  if not LensInputQuery('Name the selection', Format('A name for the %d bytes at 0x%x (\n starts a new line in the tooltip):', [HexEditor.SelectionLength, HexEditor.SelectionStart]), LName) then
    Exit;
  LName := Trim(LName);
  if LName = '' then
    Exit;
  SetLength(FUserRegions, Length(FUserRegions) + 1);
  FUserRegions[High(FUserRegions)] := MakeRegion(HexEditor.SelectionStart, HexEditor.SelectionLength, LName, 'note', imtSuccess, imlRight, imsRectangle, 'Note: ' + LName);
  SaveNotes;
  ApplyRegions;
  Notify('"' + LName + '" is a part now (list at the left, colour map)', nnsSuccess, 4000);
end;

procedure TfrmHex.CmdAnnotateRemove(Sender: TObject);
var
  I, N: Integer;
  LKeep: THexRegions;
begin
  SetLength(LKeep, 0);
  for I := 0 to High(FUserRegions) do
    if (HexEditor.CursorPosition < FUserRegions[I].Start) or (HexEditor.CursorPosition >= FUserRegions[I].Start + FUserRegions[I].Length) then
    begin
      SetLength(LKeep, Length(LKeep) + 1);
      LKeep[High(LKeep)] := FUserRegions[I];
    end;
  N := Length(FUserRegions) - Length(LKeep);
  FUserRegions := LKeep;
  SaveNotes;
  ApplyRegions;
  if N > 0 then
    Notify(Format('%d names removed', [N]), nnsSuccess, 3000)
  else
    Notify('There is no name at the cursor', nnsInfo, 3000);
end;

{ ---------------------------------------------------------------- statistics, entropy map, comparison }

procedure TfrmHex.BuildStatTab;
var
  LTop: TThemedPanel;
  LColumn: TThemedVirtualListColumn;
  LUpdate, LMap: TThemedButton;
begin
  FStatLines := TStringList.Create;
  FStatSheet := TTabSheet.Create(BottomTabs);
  FStatSheet.PageControl := BottomTabs;
  FStatSheet.Caption := 'Statistics';
  LTop := TThemedPanel.Create(FStatSheet);
  LTop.Parent := FStatSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  LMap := TThemedButton.Create(LTop);
  LMap.Parent := LTop;
  LMap.Align := alRight;
  LMap.Width := 150;
  LMap.Caption := 'Entropy map';
  LMap.Hint := 'Mark the parts with an entropy near 8 and the empty parts in the colour map';
  LMap.ShowHint := True;
  LMap.OnClick := StatMapClick;
  LUpdate := TThemedButton.Create(LTop);
  LUpdate.Parent := LTop;
  LUpdate.Align := alRight;
  LUpdate.Width := 220;
  LUpdate.Caption := 'Statistics of the selection';
  LUpdate.Hint := 'Of the selected bytes, or of the whole file when nothing is selected';
  LUpdate.ShowHint := True;
  LUpdate.OnClick := StatUpdateClick;
  FStatList := TThemedVirtualList.Create(FStatSheet);
  FStatList.Parent := FStatSheet;
  FStatList.Align := alClient;
  LColumn := FStatList.Columns.Add;
  LColumn.HeaderText := 'Figure';
  LColumn.Width := 300;
  LColumn.Sortable := False;
  LColumn.Tag := 0;
  LColumn := FStatList.Columns.Add;
  LColumn.HeaderText := 'Value';
  LColumn.Width := 700;
  LColumn.Sortable := False;
  LColumn.Tag := 1;
  FStatList.OnGetItem := StatItem;
  FStatList.OnGetCellText := StatText;
end;

procedure TfrmHex.StatItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.StatText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LLine: string;
  P: Integer;
begin
  if (ARowIndex < 0) or (ARowIndex >= FStatLines.Count) then
    Exit;
  LLine := FStatLines[ARowIndex];
  P := Pos(#9, LLine);
  if P = 0 then
  begin
    if AColumn.Tag = 0 then
      AText := LLine;
    Exit;
  end;
  if AColumn.Tag = 0 then
    AText := Copy(LLine, 1, P - 1)
  else
    AText := Copy(LLine, P + 1, MaxInt);
end;

procedure TfrmHex.StatUpdateClick(Sender: TObject);
begin
  CmdStats(nil);
end;

procedure TfrmHex.StatMapClick(Sender: TObject);
begin
  CmdEntropyMap(nil);
end;

// the extra parts of one kind are replaced (the others stay)
procedure TfrmHex.ReplaceExtra(const AKind: string; const ANew: THexRegions);
var
  I: Integer;
  LAll: THexRegions;
begin
  SetLength(LAll, 0);
  for I := 0 to High(FExtraRegions) do
    if FExtraRegions[I].Kind <> AKind then
    begin
      SetLength(LAll, Length(LAll) + 1);
      LAll[High(LAll)] := FExtraRegions[I];
    end;
  for I := 0 to High(ANew) do
  begin
    SetLength(LAll, Length(LAll) + 1);
    LAll[High(LAll)] := ANew[I];
  end;
  SetRegions(LAll);
end;

procedure TfrmHex.CmdStats(Sender: TObject);
const
  // the guess of a xor key looks at the start only
  Sample = 4 * 1024 * 1024;
var
  LBytes: TBytes;
  LStats: THexStats;
  LGuess: THexXorGuess;
  LWhat, LKeyZero, LKeyBlank: string;
  LStart, LLength: Int64;
  I: Integer;
begin
  if FSearching then
    Exit;
  if HasSelection then
  begin
    LStart := HexEditor.SelectionStart;
    LLength := HexEditor.SelectionLength;
    LWhat := Format('the selection at 0x%x', [LStart]);
  end
  else
  begin
    LStart := 0;
    LLength := HexEditor.DataLength;
    LWhat := 'the whole file';
  end;
  LStats := Default(THexStats);
  LBytes := nil;
  if not ReadPieces('Statistics of ' + LWhat, LStart, LLength,
    procedure(APiece: TBytes)
    begin
      StatsAdd(LStats, APiece);
      if LBytes = nil then
        LBytes := Copy(APiece, 0, Sample);
    end) then
  begin
    Notify('The statistics were stopped', nnsInfo, 3000);
    Exit;
  end;
  StatsFinish(LStats);
  FStatLines.Text := 'Of' + #9 + LWhat + sLineBreak + StatsLines(LStats);
  // a repeating xor key: the length and the bytes (for plain bytes 00 and for text with blanks)
  LGuess := GuessXorKey(LBytes);
  if LGuess.KeyLength > 0 then
  begin
    LKeyZero := '';
    LKeyBlank := '';
    for I := 0 to LGuess.KeyLength - 1 do
    begin
      LKeyZero := LKeyZero + IntToHex(LGuess.KeyIfZero[I], 2) + ' ';
      LKeyBlank := LKeyBlank + IntToHex(LGuess.KeyIfBlank[I], 2) + ' ';
    end;
    FStatLines.Add('Repeating xor key?' + #9 + Format('length %d (coincidence %.3f)%s', [LGuess.KeyLength, LGuess.Coincidence, IfThen(LLength > Sample, ', from the first 4 MB', '')]));
    FStatLines.Add('  key if the plain bytes are 00' + #9 + Trim(LKeyZero));
    FStatLines.Add('  key if the plain text has blanks' + #9 + Trim(LKeyBlank) + '   (use: xor <key> in the Transform tab)');
  end
  else
    FStatLines.Add('Repeating xor key?' + #9 + 'no repeating key found' + IfThen(LLength > Sample, ' in the first 4 MB', ''));
  FStatList.ItemCount := FStatLines.Count;
  FStatList.RefreshData;
  FStatMadeAt := FRevision;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FStatSheet;
  Notify(Format('Entropy %.2f bits per byte for %s', [LStats.Entropy, LWhat]), nnsInfo, 5000);
end;

// The entropy of blocks as parts of the colour map: near 8 (packed, encrypted) red, 6.5 and more yellow, very low (padding, empty) grey; neighbouring blocks of the same class are one part.
procedure TfrmHex.CmdEntropyMap(Sender: TObject);
var
  LBytes: TBytes;
  LEntropy: TArray<Double>;
  LBlock, I, LClass, LRunClass: Integer;
  LNew: THexRegions;
  LRunStart: Int64;

  function ClassOf(const AValue: Double): Integer;
  begin
    if AValue > 7.2 then
      Result := 2
    else if AValue > 6.5 then
      Result := 1
    else if AValue < 0.5 then
      Result := 3
    else
      Result := 0;
  end;

  procedure Close(const AEndBlock: Integer);
  var
    LTone: TNimbusIDEMarkerTone;
    LName: string;
  begin
    if (LRunClass <= 0) or (LRunStart < 0) then
      Exit;
    case LRunClass of
      2: begin LTone := imtError; LName := 'High entropy'; end;
      1: begin LTone := imtWarning; LName := 'Raised entropy'; end;
    else
      begin LTone := imtMuted; LName := 'Empty'; end;
    end;
    SetLength(LNew, Length(LNew) + 1);
    LNew[High(LNew)] := MakeRegion(LRunStart, Min(Int64(AEndBlock) * LBlock, HexEditor.DataLength) - LRunStart, LName, 'entropy', LTone, imlRight, imsBar,
      Format('%s (blocks of %d bytes)', [LName, LBlock]));
  end;

begin
  if HexEditor.DataLength > Int64(256) * 1024 * 1024 then
  begin
    Notify('The file is too long for the entropy map (256 MB at most)', nnsWarning, 6000);
    Exit;
  end;
  LBytes := HexEditor.ReadAllBytes;
  // at most about 3000 blocks, none smaller than 256 bytes
  LBlock := 256;
  while (Length(LBytes) div LBlock) > 3000 do
    LBlock := LBlock * 2;
  LEntropy := BlockEntropy(LBytes, LBlock);
  SetLength(LNew, 0);
  LRunClass := 0;
  LRunStart := -1;
  for I := 0 to High(LEntropy) do
  begin
    LClass := ClassOf(LEntropy[I]);
    if LClass <> LRunClass then
    begin
      Close(I);
      LRunClass := LClass;
      LRunStart := Int64(I) * LBlock;
    end;
  end;
  Close(Length(LEntropy));
  ReplaceExtra('entropy', LNew);
  if Length(LNew) = 0 then
    Notify('No part with a very high or very low entropy', nnsInfo, 4000)
  else
    Notify(Format('%d parts marked (red: entropy over 7.2, yellow: over 6.5, grey: empty)', [Length(LNew)]), nnsSuccess, 6000);
end;

procedure TfrmHex.CmdCompare(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LProgress: TLensProgress;
  LStopped: Int64;
  LRegions: THexRegions;
  LRun: THexDiffRun;
  LText: string;
  I: Integer;
begin
  if FSearching then
    Exit;
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Compare with a file (inserted and deleted bytes are found)';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    FDiffFile := LDialog.FileName;
  finally
    LDialog.Free;
  end;
  try
    FDiffStream := TFileStream.Create(FDiffFile, fmOpenRead or fmShareDenyNone);
  except
    on E: Exception do
    begin
      Notify('Cannot read the file: ' + E.Message, nnsError, 7000);
      Exit;
    end;
  end;
  try
    LProgress := TLensProgress.Create(Self, 'Comparing with ' + ExtractFileName(FDiffFile), HexEditor.DataLength);
    FSearching := True;
    try
      try
        FDiff := DiffLong(DiffReadOwn, HexEditor.DataLength, DiffReadOther, FDiffStream.Size, LProgress.Step, LStopped, 8, 20000);
      except
        on E: Exception do
        begin
          Notify('The comparison failed: ' + E.Message, nnsError, 7000);
          Exit;
        end;
      end;
    finally
      FSearching := False;
      LProgress.Free;
    end;
  finally
    FreeAndNil(FDiffStream);
  end;
  SetLength(LRegions, Length(FDiff.Runs));
  for I := 0 to High(FDiff.Runs) do
  begin
    LRun := FDiff.Runs[I];
    if LRun.Length = 0 then
      LText := Format('%d bytes are only in %s here (they were put in there)', [LRun.OtherLength, ExtractFileName(FDiffFile)])
    else if LRun.OtherLength = 0 then
      LText := Format('%d bytes are only in this file here (not in %s)', [LRun.Length, ExtractFileName(FDiffFile)])
    else if LRun.Length = LRun.OtherLength then
      LText := Format('%d of %d bytes differ from %s', [LRun.Different, LRun.Length, ExtractFileName(FDiffFile)])
    else
      LText := Format('%d bytes here are %d bytes in %s', [LRun.Length, LRun.OtherLength, ExtractFileName(FDiffFile)]);
    // a place where bytes are missing here has no byte of its own: the byte behind it is marked
    LRegions[I] := MakeRegion(LRun.Offset, Max(Int64(1), LRun.Length), 'Difference ' + IntToStr(I + 1), 'diff', imtError, imlRight, imsRectangle, LText);
  end;
  ReplaceExtra('diff', LRegions);
  if LStopped >= 0 then
    Notify(Format('The comparison was stopped at 0x%x: %d places differ up to there', [LStopped, Length(FDiff.Runs)]), nnsWarning, 12000)
  else if Length(FDiff.Runs) = 0 then
    Notify('The files are equal (' + IntToStr(HexEditor.DataLength) + ' bytes)', nnsSuccess, 5000)
  else
    Notify(Format('%d places differ (%d bytes)%s%s; F7 goes to the next', [Length(FDiff.Runs), FDiff.TotalDifferent,
      IfThen(FDiff.LengthA <> FDiff.LengthB, Format(', the lengths are %d and %d', [FDiff.LengthA, FDiff.LengthB]), ''),
      IfThen(FDiff.Truncated, ', only the first 20000 are marked', '')]), nnsWarning, 12000);
  if Length(FDiff.Runs) > 0 then
    CmdDiffNext(nil);
end;

procedure TfrmHex.CmdCompareClear(Sender: TObject);
begin
  FDiff := Default(THexDiffResult);
  ReplaceExtra('diff', nil);
  Notify('The marks of the comparison are removed', nnsInfo, 3000);
end;

procedure TfrmHex.CmdDiffNext(Sender: TObject);
var
  I, LPick: Integer;
begin
  LPick := -1;
  for I := 0 to High(FDiff.Runs) do
    if FDiff.Runs[I].Offset > HexEditor.CursorPosition then
    begin
      LPick := I;
      Break;
    end;
  if LPick < 0 then
  begin
    LPick := 0;
    Notify('Wrapped to the first difference', nnsInfo, 2500);
  end;
  if Length(FDiff.Runs) > 0 then
    NavigateTo(FDiff.Runs[LPick].Offset, FDiff.Runs[LPick].Length, True);
end;

procedure TfrmHex.CmdDiffPrev(Sender: TObject);
var
  I, LPick: Integer;
begin
  LPick := -1;
  for I := High(FDiff.Runs) downto 0 do
    if FDiff.Runs[I].Offset < HexEditor.CursorPosition then
    begin
      LPick := I;
      Break;
    end;
  if LPick < 0 then
  begin
    LPick := High(FDiff.Runs);
    Notify('Wrapped to the last difference', nnsInfo, 2500);
  end;
  if Length(FDiff.Runs) > 0 then
    NavigateTo(FDiff.Runs[LPick].Offset, FDiff.Runs[LPick].Length, True);
end;

// The RVA and the section of a place in the file (a PE file; False for a place outside the headers and the sections)
function TfrmHex.OffsetToRva(const AOffset: Int64; out ARva: UInt64; out ASection: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  EnsureAnalysis;
  ARva := 0;
  ASection := '';
  if (FPeModel = nil) or (AOffset < 0) then
    Exit;
  if AOffset < FPeModel.SizeOfHeaders then
  begin
    ARva := UInt64(AOffset);
    ASection := 'headers';
    Exit(True);
  end;
  for I := 0 to High(FPeModel.Sections) do
    if (AOffset >= FPeModel.Sections[I].RawPointer) and (AOffset < Int64(FPeModel.Sections[I].RawPointer) + FPeModel.Sections[I].RawSize) then
    begin
      ARva := FPeModel.Sections[I].VirtualAddress + UInt64(AOffset - FPeModel.Sections[I].RawPointer);
      ASection := FPeModel.Sections[I].Name;
      Exit(True);
    end;
end;

procedure TfrmHex.CmdEntry(Sender: TObject);
begin
  if (FPeModel = nil) or (FPeModel.EntryPointOffset < 0) then
  begin
    Notify('This file has no entry point that the file holds', nnsInfo, 4000);
    Exit;
  end;
  NavigateTo(FPeModel.EntryPointOffset, 16, True);
  Notify(Format('Entry point: RVA 0x%x, file offset 0x%x', [FPeModel.EntryPointRva, FPeModel.EntryPointOffset]), nnsInfo, 4000);
end;

{ ---------------------------------------------------------------- search in the files of a folder }

function TFolderJob.Stopped: Boolean;
begin
  Result := Cancel or not Alive;
end;

constructor TFolderJob.Create;
begin
  inherited Create;
  Alive := True;
end;

procedure TfrmHex.BuildFolderTab;
var
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..2] of string = ('File', 'Offset', 'Found as');
  Widths: array[0..2] of Integer = (700, 120, 160);
begin
  FFolderSheet := TTabSheet.Create(BottomTabs);
  FFolderSheet.PageControl := BottomTabs;
  FFolderSheet.Caption := 'Folder';
  FFolderList := TThemedVirtualList.Create(FFolderSheet);
  FFolderList.Parent := FFolderSheet;
  FFolderList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FFolderList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FFolderList.OnGetItem := FolderItem;
  FFolderList.OnGetCellText := FolderText;
  FFolderList.OnItemActivate := FolderActivate;
end;

procedure TfrmHex.FolderItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.FolderText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FFolderHits)) then
    Exit;
  case AColumn.Tag of
    0:
      if Copy(FFolderHits[ARowIndex].FileName, 1, 7) = 'window:' then
        AText := '(open window) ' + Copy(FFolderHits[ARowIndex].FileName, Pos(':', Copy(FFolderHits[ARowIndex].FileName, 8, MaxInt)) + 8, MaxInt)
      else
        AText := FFolderHits[ARowIndex].FileName;
    1: AText := '0x' + IntToHex(FFolderHits[ARowIndex].Offset, 1);
    2: AText := FFolderHits[ARowIndex].Name;
  end;
end;

// a hit opens the file in a hex window of its own, at the place
procedure TfrmHex.FolderActivate(Sender: TObject; AIndex: Integer);
var
  LWindow: TfrmHex;
  LHandle: Int64;
  LForm: Integer;
begin
  if (AIndex < 0) or (AIndex >= Length(FFolderHits)) then
    Exit;
  // a hit in a window that is open: the window comes to the front at the place
  if Copy(FFolderHits[AIndex].FileName, 1, 7) = 'window:' then
  begin
    LHandle := StrToInt64Def(Copy(FFolderHits[AIndex].FileName, 8, Pos(':', Copy(FFolderHits[AIndex].FileName, 8, MaxInt)) - 1), 0);
    for LForm := 0 to Screen.FormCount - 1 do
      if (Screen.Forms[LForm] is TfrmHex) and (Int64(Screen.Forms[LForm].Handle) = LHandle) then
      begin
        TfrmHex(Screen.Forms[LForm]).JumpTo(FFolderHits[AIndex].Offset);
        Screen.Forms[LForm].BringToFront;
        Exit;
      end;
    Notify('The window is closed', nnsInfo, 3000);
    Exit;
  end;
  LWindow := ShowHexFileWindow(FFolderHits[AIndex].FileName, 0, FIs64);
  if LWindow <> nil then
  begin
    LWindow.FFindBox.Text := FFolderQuery;
    LWindow.JumpTo(FFolderHits[AIndex].Offset);
  end
  else
    Notify('Cannot open ' + FFolderHits[AIndex].FileName, nnsError, 6000);
end;

procedure TfrmHex.FolderDone(const AHits: TFolderHits; const AStats: TFolderSearchStats);
var
  LSeverity: TNimbusNotificationSeverity;
begin
  FFolderHits := AHits;
  FFolderList.ItemCount := Length(FFolderHits);
  FFolderList.RefreshData;
  FFolderSheet.Caption := Format('Folder (%d)', [Length(FFolderHits)]);
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FFolderSheet;
  if Length(FFolderHits) > 0 then
    LSeverity := nnsSuccess
  else
    LSeverity := nnsInfo;
  Notify(Format('%d places in %d files (%s)%s%s%s', [Length(FFolderHits), AStats.FilesSearched, FormatFloat('#,##0', AStats.BytesSearched / (1024 * 1024)) + ' MB',
    IfThen(AStats.FilesSkipped > 0, Format(', %d files could not be read or were too large', [AStats.FilesSkipped]), ''),
    IfThen(AStats.Truncated, ', the list is cut at 20000 places', ''), IfThen(AStats.Cancelled, ', stopped', '')]), LSeverity, 9000);
end;

procedure TfrmHex.CmdFolderCancel(Sender: TObject);
begin
  if FFolderJob <> nil then
    FFolderJob.Cancel := True;
end;

procedure TfrmHex.CmdFolderSearch(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LFolder, LError: string;
  LMasks: TByteMasks;
  LJob: TFolderJob;
  LRef: IInterface;
begin
  if (FFolderJob <> nil) and FFolderJob.Running then
  begin
    Notify('A search in a folder is still running (Search > Stop the search in the folder)', nnsWarning, 5000);
    Exit;
  end;
  FFolderQuery := Trim(FFindBox.Text);
  if FFolderQuery = '' then
  begin
    FFindPanel.Visible := True;
    FFindBox.SetFocus;
    Notify('Type what to look for in the find bar first, then choose the folder', nnsInfo, 5000);
    Exit;
  end;
  if not QueryMasks(FFolderQuery, LMasks, LError) then
  begin
    Notify(LError, nnsWarning, 8000);
    Exit;
  end;
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Title := 'The folder to search (with its subfolders)';
    LDialog.Options := [fdoPickFolders, fdoPathMustExist];
    if not LDialog.Execute then
      Exit;
    LFolder := LDialog.FileName;
  finally
    LDialog.Free;
  end;
  LJob := TFolderJob.Create;
  LRef := LJob;
  FFolderJob := LJob;
  FFolderRef := LRef;
  LJob.Running := True;
  Notify('Searching ' + LFolder + ' ...', nnsInfo, 4000);
  TThread.CreateAnonymousThread(
    procedure
    var
      LHits: TFolderHits;
      LStats: TFolderSearchStats;
      LFinish: TThreadProcedure;
    begin
      LStats := SearchFolder(LFolder, LMasks, True, Int64(512) * 1024 * 1024, 20000, LHits,
        function(const AFileName: string; const AIndex: Integer): Boolean
        var
          LShowProgress: TThreadProcedure;
        begin
          Result := LJob.Cancel or not LJob.Alive;
          if (AIndex mod 200 = 0) and (AIndex > 0) then
          begin
            LShowProgress := procedure
              begin
                if LJob.Alive then
                  InfoLabel.Caption := Format('Searching: %d files, now %s', [AIndex, AFileName]);
              end;
            TThread.Queue(nil, LShowProgress);
          end;
        end);
      LFinish := procedure
        begin
          LJob.Running := False;
          if LJob.Alive then
            FolderDone(LHits, LStats);
          // LRef keeps the job alive until here
          if LRef <> nil then
            LRef := nil;
        end;
      TThread.Queue(nil, LFinish);
    end).Start;
end;

// The tooltip of a byte: what the analysis knows about the place (the parts that hold it, the field of the structure on the Structure tab, RVA and section, the difference to the
// compared file, a bookmark or a note).
// the tip of a byte in the themed tip (the editor waits 500 ms before it asks for it)
procedure TfrmHex.ByteTipShow(Sender: TObject; const AText: string; const AScreenPos: TPoint; var AHandled: Boolean);
var
  LPoint: TPoint;
begin
  LPoint := HexEditor.ScreenToClient(AScreenPos);
  FByteTip.ShowTextForControl(HexEditor, AText, Rect(LPoint.X - 16, LPoint.Y - 16, LPoint.X - 15, LPoint.Y - 15));
  AHandled := True;
end;

procedure TfrmHex.ByteTipHide(Sender: TObject);
begin
  if FByteTip <> nil then
    FByteTip.HideHint;
end;

// Escapes a text for the tip: the characters < of the data are shown as they are (a tag is only <b>, <i>, <u>, <code>, <br/>)
function TipText(const AText: string): string;
begin
  Result := StringReplace(AText, '<', '<' + #$200B, [rfReplaceAll]);
end;

procedure TfrmHex.ByteTooltip(Sender: TObject; const AOffset: Int64; const AValue: Byte; var AText: string; var ACancel: Boolean);
var
  I, K, LShown: Integer;
  LText, LBits: string;
  LRva: UInt64;
  LSection: string;
  LPart: THexRegion;
  LUsed: TArray<Boolean>;
begin
  SetLength(LUsed, Length(FAllRegions));
  LBits := '';
  for K := 7 downto 0 do
    LBits := LBits + IntToStr((AValue shr K) and 1);
  LText := Format('<b>0x%s</b> (%d)<br/>byte <code>0x%.2X</code> = %d = <code>%s</code>', [IntToHex(AOffset, 8), AOffset, AValue, AValue, LBits]);
  if (AValue >= 32) and (AValue <= 126) then
    LText := LText + '   char <code>' + TipText(Char(AValue)) + '</code>';
  if (FPeModel <> nil) and OffsetToRva(AOffset, LRva, LSection) then
    LText := LText + '<br/>' + Format('RVA <code>0x%x</code>   VA <code>0x%x</code>   <i>%s</i>', [LRva, FPeModel.ImageBase + LRva, TipText(LSection)]);
  // the parts that hold the byte, the smallest first (up to four)
  LShown := 0;
  while LShown < 4 do
  begin
    LPart := Default(THexRegion);
    K := -1;
    for I := 0 to High(FAllRegions) do
      if (AOffset >= FAllRegions[I].Start) and (AOffset < FAllRegions[I].Start + FAllRegions[I].Length) and
        ((K < 0) or (FAllRegions[I].Length < LPart.Length)) and not LUsed[I] then
      begin
        K := I;
        LPart := FAllRegions[I];
      end;
    if K < 0 then
      Break;
    LText := LText + '<br/><b>' + TipText(LPart.Kind) + '</b>: ' + StringReplace(TipText(LPart.Hint), Chr(92) + 'n', '<br/>· ', [rfReplaceAll]) +
      Format(' <i>(0x%x, %d bytes)</i>', [LPart.Start, LPart.Length]);
    LUsed[K] := True;
    Inc(LShown);
  end;
  for I := 0 to High(FStructFields) do
    if (AOffset >= FStructFields[I].Offset) and (AOffset < FStructFields[I].Offset + FStructFields[I].Size) then
    begin
      LText := LText + '<br/><b>Structure</b>: ' + TipText(FStructFields[I].Name) + ' (' + TipText(FStructFields[I].TypeText) + ') = <code>' + TipText(FStructFields[I].ValueText) + '</code>';
      Break;
    end;
  AText := LText;
end;

procedure TfrmHex.CmdCopyAs_delphi(Sender: TObject);
begin
  CopyKind('delphi', ExportKindTitle('delphi'));
end;

procedure TfrmHex.CmdCopyAs_c(Sender: TObject);
begin
  CopyKind('c', ExportKindTitle('c'));
end;

procedure TfrmHex.CmdCopyAs_python(Sender: TObject);
begin
  CopyKind('python', ExportKindTitle('python'));
end;

procedure TfrmHex.CmdCopyAs_rust(Sender: TObject);
begin
  CopyKind('rust', ExportKindTitle('rust'));
end;

procedure TfrmHex.CmdCopyAs_go(Sender: TObject);
begin
  CopyKind('go', ExportKindTitle('go'));
end;

procedure TfrmHex.CmdCopyAs_yara(Sender: TObject);
begin
  CopyKind('yara', ExportKindTitle('yara'));
end;

procedure TfrmHex.CmdCopyAs_markdown(Sender: TObject);
begin
  CopyKind('markdown', ExportKindTitle('markdown'));
end;

procedure TfrmHex.CmdCopyAs_csv(Sender: TObject);
begin
  CopyKind('csv', ExportKindTitle('csv'));
end;

procedure TfrmHex.CmdEdit_zero(Sender: TObject);
begin
  EditSelection(heZero, 'Zero the selection', False);
end;

procedure TfrmHex.CmdEdit_not(Sender: TObject);
begin
  EditSelection(heNot, 'Bitwise NOT', False);
end;

procedure TfrmHex.CmdEdit_xor(Sender: TObject);
begin
  EditSelection(heXor, 'XOR with a value', True);
end;

procedure TfrmHex.CmdEdit_and(Sender: TObject);
begin
  EditSelection(heAnd, 'AND with a value', True);
end;

procedure TfrmHex.CmdEdit_or(Sender: TObject);
begin
  EditSelection(heOr, 'OR with a value', True);
end;

procedure TfrmHex.CmdEdit_swap16(Sender: TObject);
begin
  EditSelection(heSwap16, 'Swap bytes (16 bit)', False);
end;

procedure TfrmHex.CmdEdit_swap32(Sender: TObject);
begin
  EditSelection(heSwap32, 'Swap bytes (32 bit)', False);
end;

procedure TfrmHex.CmdEdit_swap64(Sender: TObject);
begin
  EditSelection(heSwap64, 'Swap bytes (64 bit)', False);
end;

procedure TfrmHex.CmdEdit_random(Sender: TObject);
begin
  EditSelection(heRandom, 'Random bytes', False);
end;

procedure TfrmHex.CmdEdit_pattern(Sender: TObject);
begin
  EditSelection(hePattern, 'Repeat a pattern', True);
end;

// An edit of the selected bytes (NativeLens.HexExport.EditBytes), written as one undo step
procedure TfrmHex.EditSelection(const AOp: THexEditOp; const ATitle: string; const ANeedValue: Boolean);
var
  LBytes, LOperand, LResult: TBytes;
  LText, LError: string;
begin
  LBytes := SelectionBytes;
  if Length(LBytes) = 0 then
  begin
    Notify('Select bytes first', nnsWarning, 3000);
    Exit;
  end;
  if Length(LBytes) > 64 * 1024 * 1024 then
  begin
    Notify('The selection is too long (64 MB at most)', nnsWarning, 6000);
    Exit;
  end;
  if ANeedValue then
  begin
    LText := '';
    if not LensInputQuery(ATitle, 'Value (hex bytes, several bytes are repeated):', LText) then
      Exit;
    if not BytesOfHexText(LText, LOperand) or (Length(LOperand) = 0) then
    begin
      Notify('"' + LText + '" is not a hex value (for example 5A or 12 34)', nnsWarning, 6000);
      Exit;
    end;
  end;
  if not EditBytes(AOp, LBytes, LOperand, GetTickCount, LResult, LError) then
  begin
    Notify(LError, nnsWarning, 6000);
    Exit;
  end;
  if WriteAt(HexEditor.SelectionStart, LResult) then
    Notify(Format('%s: %d bytes changed', [ATitle, Length(LResult)]), nnsSuccess, 3000)
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

// The differences between the file on disk and the window as an IPS patch (for patchers and emulators that read .ips)
procedure TfrmHex.CmdExportIps(Sender: TObject);
var
  LDialog: TLensSaveDialog;
  LOriginal, LCurrent, LPatch: TBytes;
  LChanged: Integer;
  LError: string;
begin
  if (FFile = '') or not FileExists(FFile) then
  begin
    Notify('The file on disk is needed as the original', nnsWarning, 5000);
    Exit;
  end;
  if (HexEditor.DataLength > Int64(512) * 1024 * 1024) or (TFile.GetSize(FFile) > Int64(512) * 1024 * 1024) then
  begin
    Notify('The files are too long for a patch (512 MB at most)', nnsWarning, 6000);
    Exit;
  end;
  try
    LOriginal := TFile.ReadAllBytes(FFile);
  except
    on E: Exception do
    begin
      Notify('Cannot read ' + FFile + ': ' + E.Message, nnsError, 6000);
      Exit;
    end;
  end;
  LCurrent := HexEditor.ReadAllBytes;
  if not IpsPatch(LOriginal, LCurrent, LPatch, LChanged, LError) then
  begin
    Notify(LError, nnsWarning, 8000);
    Exit;
  end;
  if LChanged = 0 then
  begin
    Notify('No byte differs from the file on disk', nnsInfo, 4000);
    Exit;
  end;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save the IPS patch';
    LDialog.Filter := 'IPS patch (*.ips)|*.ips';
    LDialog.DefaultExt := 'ips';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFile), '.ips');
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    TFile.WriteAllBytes(LDialog.FileName, LPatch);
    Notify(Format('%d changed bytes written to %s', [LChanged, LDialog.FileName]), nnsSuccess, 5000);
  finally
    LDialog.Free;
  end;
end;

// The functions of the hex editor as a Markdown table (every command of this window is a function that exists)
procedure TfrmHex.CmdCopyChecklist(Sender: TObject);
begin
  Clipboard.AsText := '# NativeLens hex editor: functions' + sLineBreak + sLineBreak + FCommands.Table;
  Notify(Format('%d functions copied as a Markdown table', [FCommands.Count]), nnsSuccess, 3000);
end;

{ ---------------------------------------------------------------- the data inspector (own list) }

procedure TfrmHex.BuildInspectorTab;
var
  LColumn: TThemedVirtualListColumn;
begin
  // the data inspector sits at the right side of the hex view (View > Data inspector, F9); the splitter in front of it changes its width
  FInspector := TThemedVirtualList.Create(Self);
  FInspector.Parent := Self;
  FInspector.Align := alRight;
  FInspector.Width := 340;
  FInspector.Font.Name := 'Consolas';
  LColumn := FInspector.Columns.Add;
  LColumn.HeaderText := 'Type';
  LColumn.Width := 120;
  LColumn.Sortable := False;
  LColumn.Tag := 0;
  LColumn := FInspector.Columns.Add;
  LColumn.HeaderText := 'Value (double click: change it)';
  LColumn.Width := 210;
  LColumn.Sortable := False;
  LColumn.Tag := 1;
  FInspector.OnGetItem := ValueItem;
  FInspector.OnGetCellText := ValueText;
  FInspector.OnItemActivate := ValueActivate;
  FValuePointerRow := -1;
  FRightSplitter := TThemedSplitter.Create(Self);
  FRightSplitter.Parent := Self;
  FRightSplitter.Align := alRight;
  FRightSplitter.Width := 6;
  FRightSplitter.ResizeControl := FInspector;
  FRightSplitter.MinSize := 200;
  FRightSplitter.MinRemainingSize := 300;
end;

procedure TfrmHex.ValueItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.ValueText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FValueRows)) then
    Exit;
  if AColumn.Tag = 0 then
    AText := FValueRows[ARowIndex].Name
  else
    AText := FValueRows[ARowIndex].Text;
end;

// where a pointer value leads: the section and the place in the file of a PE file, the place in the loaded range of memory, an offset of a plain file
function TfrmHex.PointerNote(const AValue: UInt64): string;
var
  LOffset: Int64;
  LRva: UInt64;
  LSection: string;
begin
  Result := '';
  if AValue = 0 then
    Exit('null');
  if FPeModel <> nil then
  begin
    if (AValue >= FPeModel.ImageBase) and (AValue - FPeModel.ImageBase <= High(Cardinal)) then
    begin
      LOffset := FPeModel.RvaToOffset(AValue - FPeModel.ImageBase);
      if (LOffset >= 0) and (LOffset < FLength) and OffsetToRva(LOffset, LRva, LSection) then
        Result := Format('-> %s, file offset 0x%x', [LSection, LOffset])
      else
        Result := '-> RVA 0x' + IntToHex(AValue - FPeModel.ImageBase, 1) + ' (not in the file)';
    end
    else if AValue < UInt64(FLength) then
      Result := '-> file offset 0x' + IntToHex(AValue, 1);
  end
  else if FIsMemory then
  begin
    if (AValue >= FBase) and (AValue - FBase < UInt64(FLength)) then
      Result := Format('-> this view +0x%x', [AValue - FBase]);
  end
  else if AValue < UInt64(FLength) then
    Result := '-> file offset 0x' + IntToHex(AValue, 1);
end;

procedure TfrmHex.UpdateValues;
begin
  try
    UpdateValuesNow;
  except
    on E: Exception do
    begin
      // the inspector must never stop a jump or a selection
      SetLength(FValueRows, 0);
      FValuePointerRow := -1;
      if FInspector <> nil then
        FInspector.ItemCount := 0;
    end;
  end;
end;

procedure TfrmHex.UpdateValuesNow;
var
  LBytes: TBytes;
  LCount, I: Integer;
  LNote: string;
begin
  if FInspector = nil then
    Exit;
  SetLength(FValueRows, 0);
  FValuePointerRow := -1;
  if (HexEditor.CursorPosition >= 0) and (HexEditor.DataLength > 0) then
  begin
    LCount := Integer(Min(Int64(16), HexEditor.DataLength - HexEditor.CursorPosition));
    if LCount > 0 then
    begin
      try
        LBytes := ReadBytes(HexEditor.CursorPosition, LCount);
      except
        LBytes := nil;
      end;
      FValueRows := HexValueRows(LBytes, FValueBig, IfThen(FIs64, 8, 4));
      for I := 0 to High(FValueRows) do
        if ((FValueRows[I].Kind = 'ptr4') or (FValueRows[I].Kind = 'ptr8')) and (FValueRows[I].Text <> '-') then
        begin
          FValuePointerRow := I;
          FValuePointer := StrToUInt64Def('$' + Copy(FValueRows[I].Text, 3, MaxInt), 0);
          LNote := PointerNote(FValuePointer);
          if LNote <> '' then
            FValueRows[I].Text := FValueRows[I].Text + '   ' + LNote;
        end;
    end;
  end;
  FInspector.ItemCount := Length(FValueRows);
  FInspector.RefreshData;
end;

// the text of a row without the note behind a pointer
function TfrmHex.ValueEditText(const ARow: Integer): string;
var
  P: Integer;
begin
  Result := FValueRows[ARow].Text;
  if (FValueRows[ARow].Kind = 'ptr4') or (FValueRows[ARow].Kind = 'ptr8') then
  begin
    P := Pos(' ', Result);
    if P > 0 then
      Result := Copy(Result, 1, P - 1);
  end;
end;

// changes the bytes at the cursor to the value that the person types for the row
procedure TfrmHex.EditValueRow(const ARow: Integer);
var
  LText, LError: string;
  LBytes: TBytes;
begin
  if (ARow < 0) or (ARow >= Length(FValueRows)) then
    Exit;
  if not FValueRows[ARow].Editable then
  begin
    Clipboard.AsText := FValueRows[ARow].Text;
    Notify(FValueRows[ARow].Name + ' cannot be changed here; its value was copied', nnsInfo, 3000);
    Exit;
  end;
  if not CanEditData then
  begin
    Notify('These bytes cannot be changed: ' + NotPossibleReason(''), nnsWarning, 5000);
    Exit;
  end;
  LText := ValueEditText(ARow);
  if not LensInputQuery('Change ' + FValueRows[ARow].Name, 'New value:', LText) then
    Exit;
  if not ParseHexValue(FValueRows[ARow].Kind, LText, FValueBig, LBytes, LError) then
  begin
    Notify(LError, nnsWarning, 6000);
    Exit;
  end;
  if WriteAt(HexEditor.CursorPosition, LBytes) then
  begin
    UpdateValues;
    Notify(Format('%s changed (%d bytes at 0x%x)', [FValueRows[ARow].Name, Length(LBytes), HexEditor.CursorPosition]), nnsSuccess, 3000);
  end
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

// a double click on a pointer follows it, on another value changes it
procedure TfrmHex.ValueActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= Length(FValueRows)) then
    Exit;
  if AIndex = FValuePointerRow then
    CmdFollowValue(nil)
  else
    EditValueRow(AIndex);
end;

function TfrmHex.SelectedValueRow: Integer;
begin
  Result := FInspector.SelectedIndex;
end;

procedure TfrmHex.ValueMenuEdit(Sender: TObject);
begin
  EditValueRow(SelectedValueRow);
end;

procedure TfrmHex.ValueMenuFollow(Sender: TObject);
begin
  CmdFollowValue(nil);
end;

procedure TfrmHex.ValueMenuCopyBytes(Sender: TObject);
var
  I: Integer;
  LBytes: TBytes;
  LText: string;
  LRow: Integer;
begin
  LRow := SelectedValueRow;
  if (LRow < 0) or (LRow >= Length(FValueRows)) or (FValueRows[LRow].Size <= 0) then
    Exit;
  LBytes := ReadBytes(HexEditor.CursorPosition, Min(FValueRows[LRow].Size, Integer(HexEditor.DataLength - HexEditor.CursorPosition)));
  LText := '';
  for I := 0 to High(LBytes) do
    LText := LText + IntToHex(LBytes[I], 2) + ' ';
  Clipboard.AsText := Trim(LText);
  Notify('The bytes of ' + FValueRows[LRow].Name + ' were copied as hex', nnsSuccess, 2500);
end;

procedure TfrmHex.ValueMenuSelect(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := SelectedValueRow;
  if (LRow < 0) or (LRow >= Length(FValueRows)) or (FValueRows[LRow].Size <= 0) then
    Exit;
  HexEditor.SelectRange(HexEditor.CursorPosition, Min(FValueRows[LRow].Size, Integer(HexEditor.DataLength - HexEditor.CursorPosition)));
end;

{ ---------------------------------------------------------------- the menu of the hex view, mouse }

function TfrmHex.MenuEntry(const AParent: TMenuItem; const AId: string): TMenuItem;
begin
  Result := TMenuItem.Create(FHexMenu);
  if AId = '-' then
    Result.Caption := '-'
  else
    Result.Action := FCommands.Find(AId);
  AParent.Add(Result);
end;

function TfrmHex.MenuGroup(const AParent: TMenuItem; const ACaption: string; const AIds: array of string): TMenuItem;
var
  I: Integer;
begin
  Result := TMenuItem.Create(FHexMenu);
  Result.Caption := ACaption;
  AParent.Add(Result);
  for I := 0 to High(AIds) do
    MenuEntry(Result, AIds[I]);
end;

procedure TfrmHex.BuildHexMenu;
var
  LRoot: TMenuItem;
begin
  FHexMenu := TThemedPopupMenu.Create(Self);
  LRoot := FHexMenu.Items;
  begin
    MenuEntry(LRoot, 'hex.copy_hex');
    MenuEntry(LRoot, 'hex.copy_ascii');
    MenuGroup(LRoot, 'Copy as', ['hex.copy_offset_hex', 'hex.copy_offset_dec', 'hex.copy_utf8', 'hex.copy_utf16le', 'hex.copy_utf16be', 'hex.copy_reversehex', 'hex.copy_yarahex', 'hex.copy_yaratext', 'hex.copy_disasm', 'hex.copy_disasm_html', 'hex.copy_csharp', 'hex.copy_delphi', 'hex.copy_c', 'hex.copy_python', 'hex.copy_rust', 'hex.copy_go', 'hex.copy_json', 'hex.copy_base64', 'hex.copy_sql',
      'hex.copy_yara', 'hex.copy_dump', 'hex.copy_html', 'hex.copy_markdown', 'hex.copy_csv']);
    MenuGroup(LRoot, 'Paste', ['hex.paste_insert', 'hex.paste_over']);
    MenuEntry(LRoot, '-');
    MenuEntry(LRoot, 'hex.find_selection');
    MenuEntry(LRoot, 'hex.follow_value');
    MenuEntry(LRoot, 'hex.goto');
    MenuEntry(LRoot, '-');
    MenuEntry(LRoot, 'hex.text_view');
    MenuEntry(LRoot, 'hex.select_function');
    MenuEntry(LRoot, 'hex.disasm');
    MenuEntry(LRoot, 'hex.struct');
    MenuEntry(LRoot, 'hex.transform');
    MenuEntry(LRoot, 'hex.hash');
    MenuEntry(LRoot, 'hex.visual');
    MenuEntry(LRoot, '-');
    MenuEntry(LRoot, 'hex.bookmark');
    MenuEntry(LRoot, 'hex.annotate');
    MenuEntry(LRoot, 'hex.annotate_remove');
    MenuGroup(LRoot, 'Bytes', ['hex.edit_zero', 'hex.edit_not', 'hex.edit_xor', 'hex.edit_and', 'hex.edit_or', '-', 'hex.edit_swap16', 'hex.edit_swap32', 'hex.edit_swap64', '-',
      'hex.edit_random', 'hex.edit_pattern', 'hex.fill', 'hex.nop', 'hex.align_pad']);
    MenuEntry(LRoot, 'hex.delete');
    MenuEntry(LRoot, '-');
    MenuEntry(LRoot, 'hex.xrefs');
    MenuEntry(LRoot, 'hex.yara_scan');
    FScriptGroup := MenuGroup(LRoot, 'Scripts', []);
    MenuEntry(LRoot, '-');
    MenuEntry(LRoot, 'hex.open_selection');
    MenuEntry(LRoot, 'hex.save_selection');
    MenuEntry(LRoot, 'hex.part_save');
    MenuEntry(LRoot, 'hex.part_load');
    MenuEntry(LRoot, 'hex.load_over');
  end;
  FHexMenu.OnPopup := HexMenuPopup;
  HexEditor.PopupMenu := FHexMenu;
  HexEditor.OnMouseDown := HexMouseDown;
end;

procedure TfrmHex.HexMouseDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  // a click with the right button on a byte moves the cursor there, unless a selection is there (the menu works on the selection)
  if (Button = mbRight) and not HexEditor.HasSelection then
  begin
    HexEditor.Perform(WM_LBUTTONDOWN, 0, MakeLong(X, Y));
    HexEditor.Perform(WM_LBUTTONUP, 0, MakeLong(X, Y));
  end
  else if (Button = mbLeft) and (ssDouble in Shift) then
    // the cursor is moved by the click that follows this event: look at it afterwards
    TThread.ForceQueue(nil, SelectUnderCursor);
end;

// A double click selects what is under the cursor: a run of readable characters (an ASCII string) or, on other bytes, the 4 bytes around the cursor.
procedure TfrmHex.SelectUnderCursor;
var
  LCursor, LFrom, LTo, LStart, LLen: Int64;
  LBytes: TBytes;
  LIndex: Integer;

  function Readable(const AByte: Byte): Boolean;
  begin
    Result := ((AByte >= 32) and (AByte < 127)) or (AByte = 9);
  end;

begin
  LCursor := HexEditor.CursorPosition;
  if (LCursor < 0) or (HexEditor.DataLength = 0) then
    Exit;
  LFrom := Max(Int64(0), LCursor - 512);
  LTo := Min(HexEditor.DataLength, LCursor + 512);
  try
    LBytes := ReadBytes(LFrom, Integer(LTo - LFrom));
  except
    Exit;
  end;
  LIndex := Integer(LCursor - LFrom);
  if (LIndex < Length(LBytes)) and Readable(LBytes[LIndex]) then
  begin
    LStart := LIndex;
    while (LStart > 0) and Readable(LBytes[LStart - 1]) do
      Dec(LStart);
    LLen := LIndex;
    while (LLen + 1 < Length(LBytes)) and Readable(LBytes[LLen + 1]) do
      Inc(LLen);
    if LLen - LStart + 1 >= 3 then
    begin
      HexEditor.SelectRange(LFrom + LStart, LLen - LStart + 1);
      Exit;
    end;
  end;
  LStart := LCursor - (LCursor mod 4);
  HexEditor.SelectRange(LStart, Min(Int64(4), HexEditor.DataLength - LStart));
end;

{ ---------------------------------------------------------------- menus of the lists }

function TfrmHex.ListMenu(const AList: TThemedVirtualList): TThemedPopupMenu;
begin
  Result := nil;
  if (AList <> nil) and (AList.PopupMenu is TThemedPopupMenu) then
    Result := TThemedPopupMenu(AList.PopupMenu);
end;

procedure TfrmHex.AddListItem(const AList: TThemedVirtualList; const ACaption: string; const AClick: TNotifyEvent);
var
  LMenu: TThemedPopupMenu;
  LItem: TMenuItem;
begin
  LMenu := ListMenu(AList);
  if LMenu = nil then
    Exit;
  if LMenu.Items.Count > 0 then
    if LMenu.Items[LMenu.Items.Count - 1].Caption <> '-' then
    begin
      LItem := TMenuItem.Create(LMenu);
      LItem.Caption := '-';
      LMenu.Items.Add(LItem);
    end;
  LItem := TMenuItem.Create(LMenu);
  LItem.Caption := ACaption;
  LItem.OnClick := AClick;
  LMenu.Items.Add(LItem);
end;

procedure TfrmHex.BuildListMenus;
begin
  // the data inspector
  AddListItem(FInspector, 'Change the value...', ValueMenuEdit);
  AddListItem(FInspector, 'Follow the pointer', ValueMenuFollow);
  AddListItem(FInspector, 'Select the bytes of the value', ValueMenuSelect);
  AddListItem(FInspector, 'Copy the bytes as hex', ValueMenuCopyBytes);
  AddListItem(FInspector, 'Big endian numbers', CmdBigEndian);
  // the parts of the file
  AddListItem(FRegionList, 'Select this part', RegionMenuSelect);
  AddListItem(FRegionList, 'Open this part in a new window', RegionMenuOpen);
  AddListItem(FRegionList, 'Save this part as a file...', RegionMenuSave);
  AddListItem(FRegionList, 'Replace this part with a file...', RegionMenuLoad);
  AddListItem(FRegionList, 'Save all parts as JSON...', CmdRegionsSave);
  AddListItem(FRegionList, 'Load parts from JSON...', CmdRegionsLoad);
  // bookmarks
  AddListItem(BookmarkList, 'Go to', BookmarkMenuGoto);
  AddListItem(BookmarkList, 'Remove this bookmark', BookmarkMenuRemove);
  AddListItem(BookmarkList, 'References to this place', BookmarkMenuXrefs);
  AddListItem(StringList, 'References to this string', StringMenuXrefs);
  // the hits of the search in folders
  AddListItem(FFolderList, 'Open the file in a new window', FolderMenuOpen);
  AddListItem(FFolderList, 'Show the file in the Explorer', FolderMenuExplorer);
  // the fields of a structure
  AddListItem(FStructList, 'Select the bytes of the field', StructMenuSelect);
  AddListItem(FStructList, 'Name the field as a part', StructMenuPart);
  // the hits of the search
  AddListItem(FSearchList, 'Select the hit', HitMenuSelect);
end;

procedure TfrmHex.RegionMenuSelect(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := FRegionList.SelectedIndex;
  if (LRow >= 0) and (LRow < FRegionView.Count) then
    with FAllRegions[FRegionView[LRow]] do
      HexEditor.SelectRange(Start, Length);
end;

procedure TfrmHex.RegionMenuOpen(Sender: TObject);
var
  LRow: Integer;
  LWindow: TfrmHex;
begin
  LRow := FRegionList.SelectedIndex;
  if (LRow < 0) or (LRow >= FRegionView.Count) then
    Exit;
  LWindow := ShowHexBytesWindow(ReadBytes(FAllRegions[FRegionView[LRow]].Start, Integer(Min(FAllRegions[FRegionView[LRow]].Length, Int64(256) * 1024 * 1024))),
    Format('%s [%s]', [FTitle, FAllRegions[FRegionView[LRow]].Name]), FAllRegions[FRegionView[LRow]].Start, FIs64);
  if LWindow = nil then
    Notify('The part could not be opened', nnsWarning, 4000);
end;

procedure TfrmHex.BookmarkMenuGoto(Sender: TObject);
begin
  BookmarkActivate(Sender, BookmarkList.SelectedIndex);
end;

procedure TfrmHex.BookmarkMenuRemove(Sender: TObject);
begin
  RemoveClick(Sender);
end;

procedure TfrmHex.FolderMenuOpen(Sender: TObject);
begin
  FolderActivate(Sender, FFolderList.SelectedIndex);
end;

procedure TfrmHex.FolderMenuExplorer(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := FFolderList.SelectedIndex;
  if (LRow >= 0) and (LRow < Length(FFolderHits)) then
    ShellExecute(0, 'open', 'explorer.exe', PChar('/select,"' + FFolderHits[LRow].FileName + '"'), nil, SW_SHOWNORMAL);
end;

procedure TfrmHex.StructMenuSelect(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := FStructList.SelectedIndex;
  if (not FStructShowsNames) and (LRow >= 0) and (LRow < Length(FStructFields)) and (FStructFields[LRow].Size > 0) then
    HexEditor.SelectRange(FStructFields[LRow].Offset, FStructFields[LRow].Size);
end;

procedure TfrmHex.StructMenuPart(Sender: TObject);
var
  LRow: Integer;
  LNew: THexRegions;
  LRegion: THexRegion;
begin
  LRow := FStructList.SelectedIndex;
  if FStructShowsNames or (LRow < 0) or (LRow >= Length(FStructFields)) or (FStructFields[LRow].Size <= 0) then
    Exit;
  LRegion := MakeRegion(FStructFields[LRow].Offset, FStructFields[LRow].Size, FStructFields[LRow].Name, 'note', imtAccent, imlRight, imsRectangle, FStructFields[LRow].ValueText);
  SetLength(LNew, Length(FUserRegions) + 1);
  if Length(FUserRegions) > 0 then
    Move(FUserRegions[0], LNew[0], Length(FUserRegions) * SizeOf(THexRegion));
  LNew[High(LNew)] := LRegion;
  FUserRegions := LNew;
  SetRegions(FExtraRegions);
  Notify('The field was named as a part: ' + LRegion.Name, nnsSuccess, 3000);
end;

procedure TfrmHex.HitMenuSelect(Sender: TObject);
begin
  HitActivate(Sender, FSearchList.SelectedIndex);
end;

{ ---------------------------------------------------------------- more commands }

// Search for the selected bytes, the next place
procedure TfrmHex.CmdFindSelection(Sender: TObject);
var
  LBytes: TBytes;
  LText: string;
  I: Integer;
begin
  if (HexEditor.SelectionLength < 1) or (HexEditor.SelectionLength > 64) then
  begin
    Notify('Select 1 to 64 bytes first', nnsWarning, 3000);
    Exit;
  end;
  LBytes := SelectionBytes;
  LText := '';
  for I := 0 to High(LBytes) do
    LText := LText + IntToHex(LBytes[I], 2) + ' ';
  FFindPanel.Visible := True;
  FFindBox.Text := Trim(LText);
  FindStep(True);
end;

// the number at the cursor as an address: the place that it points to. The width is the pointer size of the view; when that does not lead anywhere in the file, the number of
// 4 bytes at the cursor is tried (an offset or a 32 bit address in a 64 bit view, like e_lfanew at 0x3C: B-024)
procedure TfrmHex.CmdFollowValue(Sender: TObject);
var
  LSize, LNarrow: Integer;
  LValue: UInt64;

  function ValueAt(const ASize: Integer; out AValue: UInt64): Boolean;
  var
    LBytes: TBytes;
    I: Integer;
  begin
    Result := HexEditor.CursorPosition + ASize <= HexEditor.DataLength;
    if not Result then
      Exit;
    LBytes := ReadBytes(HexEditor.CursorPosition, ASize);
    AValue := 0;
    for I := ASize - 1 downto 0 do
      if FValueBig then
        AValue := AValue or (UInt64(LBytes[ASize - 1 - I]) shl (8 * I))
      else
        AValue := (AValue shl 8) or LBytes[I];
  end;

begin
  if HexEditor.CursorPosition < 0 then
    Exit;
  if FIs64 then
    LSize := 8
  else
    LSize := 4;
  if not ValueAt(LSize, LValue) then
  begin
    Notify('The pointer is not complete (the bytes end)', nnsWarning, 3000);
    Exit;
  end;
  if FIsMemory then
  begin
    FollowTarget(LValue);
    Exit;
  end;
  if FPeModel <> nil then
  begin
    if GotoText('v:' + IntToHex(LValue, 1)) then
      Exit;
    // not an address of the image: the 4 bytes as an address, then as an offset in the file
    LNarrow := 4;
    if (LSize > LNarrow) and ValueAt(LNarrow, LValue) then
    begin
      if GotoText('v:' + IntToHex(LValue, 1)) then
        Exit;
      if LValue < UInt64(FLength) then
      begin
        NavigateTo(Int64(LValue), 16, True);
        Notify(Format('The 4 bytes at the cursor, 0x%s, taken as an offset in the file', [IntToHex(LValue, 1)]), nnsInfo, 4000);
        Exit;
      end;
    end
    else if LValue < UInt64(FLength) then
    begin
      NavigateTo(Int64(LValue), 16, True);
      Notify(Format('0x%s taken as an offset in the file', [IntToHex(LValue, 1)]), nnsInfo, 4000);
      Exit;
    end;
    ValueAt(LSize, LValue);
    Notify(Format('0x%s does not lead into the file (as 4 bytes: not either)', [IntToHex(LValue, 1)]), nnsWarning, 4000);
  end
  else if LValue < UInt64(FLength) then
    NavigateTo(Int64(LValue), 16, True)
  else if (LSize > 4) and ValueAt(4, LValue) and (LValue < UInt64(FLength)) then
  begin
    NavigateTo(Int64(LValue), 16, True);
    Notify(Format('The 4 bytes at the cursor, 0x%s, taken as an offset (the 8 bytes lead outside the file)', [IntToHex(LValue, 1)]), nnsInfo, 4000);
  end
  else
  begin
    ValueAt(LSize, LValue);
    Notify(Format('0x%s is outside the file', [IntToHex(LValue, 1)]), nnsWarning, 4000);
  end;
end;

// inserts bytes at the cursor so that what follows starts at a multiple of the alignment
procedure TfrmHex.CmdAlignPad(Sender: TObject);
var
  LText: string;
  LAlign: Int64;
  LPad: Int64;
  LData: TBytes;
begin
  LText := '0x1000';
  if not LensInputQuery('Pad to an alignment', 'Alignment (for example 16, 0x200, 0x1000); the padding bytes are 00 and are inserted at the cursor:', LText) then
    Exit;
  if not TryStrToInt64(StringReplace(Trim(LText), '0x', '$', [rfIgnoreCase]), LAlign) or (LAlign < 2) or (LAlign > 1024 * 1024) then
  begin
    Notify('"' + LText + '" is no alignment between 2 and 1048576', nnsWarning, 5000);
    Exit;
  end;
  LPad := (LAlign - (HexEditor.CursorPosition mod LAlign)) mod LAlign;
  if LPad = 0 then
  begin
    Notify('The cursor is at a multiple of ' + IntToStr(LAlign) + ' already', nnsInfo, 3000);
    Exit;
  end;
  SetLength(LData, LPad);
  FillChar(LData[0], LPad, 0);
  if HexEditor.TryInsertBytes(HexEditor.CursorPosition, LData) then
    Notify(Format('%d bytes inserted: the next byte is at 0x%x', [LPad, HexEditor.CursorPosition + LPad]), nnsSuccess, 4000)
  else
    Notify('The bytes could not be inserted', nnsError, 5000);
end;

// the parts of the colour map as a JSON file (Auto step regions writes the same form) and back
procedure TfrmHex.CmdRegionsSave(Sender: TObject);
var
  LDialog: TLensSaveDialog;
  LJson: string;
begin
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save all parts as JSON';
    LDialog.Filter := 'JSON (*.json)|*.json';
    LDialog.DefaultExt := 'json';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFile), '') + '.regions.json';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    LJson := LensRegionsJson(HexToLensRegions(FAllRegions), FFile, FLength);
    TFile.WriteAllText(LDialog.FileName, LJson, TEncoding.UTF8);
    Notify(Format('%d parts written to %s', [Length(FAllRegions), LDialog.FileName]), nnsSuccess, 4000);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdRegionsLoad(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Load parts from JSON';
    LDialog.Filter := 'JSON (*.json)|*.json|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      LoadRegionsFile(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

// structures from a file (C header, Delphi records, a text file, a JSON file) into the file of the own structures
procedure TfrmHex.CmdStructImport(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LText, LError: string;
  LDefs: THexStructDefs;
  LOld: TStringList;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Import structures (C header, Delphi unit, JSON)';
    LDialog.Filter := 'Structure files (*.h;*.hpp;*.pas;*.txt;*.json;*.struct)|*.h;*.hpp;*.pas;*.txt;*.json;*.struct|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    try
      if TFile.GetSize(LDialog.FileName) > 8 * 1024 * 1024 then
      begin
        Notify('The file is too large for structure definitions (8 MB at most)', nnsWarning, 5000);
        Exit;
      end;
      LText := TFile.ReadAllText(LDialog.FileName);
    except
      on E: Exception do
      begin
        Notify('Cannot read the file: ' + E.Message, nnsError, 6000);
        Exit;
      end;
    end;
    if SameText(ExtractFileExt(LDialog.FileName), '.json') then
    begin
      if not StructsFromJson(LText, LDefs, LError) then
      begin
        Notify(LError, nnsWarning, 8000);
        Exit;
      end;
      LText := StructDefsToText(LDefs);
    end
    else if not ParseStructDefs(LText, LDefs, LError) then
    begin
      Notify(LError, nnsWarning, 8000);
      Exit;
    end
    else
      LText := StructDefsToText(LDefs);
    // the structures are added to the file of the own structures (as text of this program)
    LOld := TStringList.Create;
    try
      if FileExists(StructFile) then
        LOld.LoadFromFile(StructFile);
      LOld.Add('');
      LOld.Add('// imported from ' + ExtractFileName(LDialog.FileName));
      LOld.Add(LText);
      ForceDirectories(ExtractFilePath(StructFile));
      LOld.SaveToFile(StructFile, TEncoding.UTF8);
    finally
      LOld.Free;
    end;
    LoadStructDefs;
    StructTypesClick(nil);
    Notify(Format('%d structures imported (hex-structs.txt)', [Length(LDefs)]), nnsSuccess, 5000);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdStructExport(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  LoadStructDefs;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Export all structures as JSON';
    LDialog.Filter := 'JSON (*.json)|*.json';
    LDialog.DefaultExt := 'json';
    LDialog.FileName := 'structures.json';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    TFile.WriteAllText(LDialog.FileName, StructsToJson(FStructDefs), TEncoding.UTF8);
    Notify(Format('%d structures written to %s', [Length(FStructDefs), LDialog.FileName]), nnsSuccess, 4000);
  finally
    LDialog.Free;
  end;
end;

{ ---------------------------------------------------------------- hashes }

// Checksums, hashes and the fuzzy hash of the selection (or of the whole file) on the Statistics tab; the SHA-256 goes to the clipboard
procedure TfrmHex.CmdHash(Sender: TObject);
const
  // the fuzzy hash needs all bytes in memory at once
  FuzzyMost = 256 * 1024 * 1024;
var
  LSample: TBytes;
  LMd5, LSha1, LSha256, LSha512: TWinHash;
  LSha256Text: string;
  LCrc32, LAdler: Cardinal;
  LCrc16: Word;
  LTlsh: TTlshState;
  LWhat, LTypeName, LTypeExt, LText: string;
  LStart, LLength: Int64;
  LPeriod: Integer;
begin
  if FSearching then
    Exit;
  if HasSelection then
  begin
    LStart := HexEditor.SelectionStart;
    LLength := HexEditor.SelectionLength;
    LWhat := Format('the selection at 0x%x', [LStart]);
  end
  else
  begin
    LStart := 0;
    LLength := HexEditor.DataLength;
    LWhat := 'the whole file';
  end;
  LMd5 := nil;
  LSha1 := nil;
  LSha256 := nil;
  LSha512 := nil;
  try
    LMd5 := TWinHash.Create('MD5');
    LSha1 := TWinHash.Create('SHA1');
    LSha256 := TWinHash.Create('SHA256');
    LSha512 := TWinHash.Create('SHA512');
    LCrc32 := 0;
    LAdler := 1;
    LCrc16 := $FFFF;
    LTlsh.Reset;
    LSample := nil;
    LTypeName := '';
    LTypeExt := '';
    if not ReadPieces('Hashes of ' + LWhat, LStart, LLength,
      procedure(APiece: TBytes)
      begin
        if LSample = nil then
        begin
          LTypeName := DetectFileType(APiece, LTypeExt);
          LSample := Copy(APiece, 0, 1024 * 1024);
        end;
        // every sum on its own core: each task writes only its own value
        TTask.WaitForAll([
          TTask.Run(procedure begin LMd5.Add(APiece) end),
          TTask.Run(procedure begin LSha1.Add(APiece) end),
          TTask.Run(procedure begin LSha256.Add(APiece) end),
          TTask.Run(procedure begin LSha512.Add(APiece) end),
          TTask.Run(procedure begin LCrc32 := Crc32Update(LCrc32, APiece) end),
          TTask.Run(procedure begin LAdler := Adler32Update(LAdler, APiece) end),
          TTask.Run(procedure begin LCrc16 := Crc16Update(LCrc16, APiece) end),
          // TLSH is not defined beyond this length, so no time is spent on it then
          TTask.Run(procedure begin if LLength <= Int64(4224281216) then LTlsh.Add(APiece, 0, Length(APiece)) end)]);
      end) then
    begin
      Notify('The hashes were stopped', nnsInfo, 3000);
      Exit;
    end;
    FStatLines.Clear;
    FStatLines.Add('Hashes of' + #9 + LWhat);
    FStatLines.Add('Length' + #9 + Format('%d bytes (0x%x)', [LLength, LLength]));
    if LTypeName <> '' then
      FStatLines.Add('File type' + #9 + LTypeName + ' (.' + LTypeExt + ')');
    FStatLines.Add('CRC-16 (CCITT)' + #9 + IntToHex(LCrc16, 4));
    FStatLines.Add('CRC-32' + #9 + IntToHex(LCrc32, 8));
    FStatLines.Add('Adler-32' + #9 + IntToHex(LAdler, 8));
    FStatLines.Add('MD5' + #9 + LMd5.Hex);
    FStatLines.Add('SHA-1' + #9 + LSha1.Hex);
    LSha256Text := LSha256.Hex;
    FStatLines.Add('SHA-256' + #9 + LSha256Text);
    FStatLines.Add('SHA-512' + #9 + LSha512.Hex);
    if LLength <= FuzzyMost then
      FStatLines.Add('Fuzzy hash (ssdeep form)' + #9 + FuzzyHash(HexEditor.ReadBytes(LStart, Integer(LLength))))
    else
      FStatLines.Add('Fuzzy hash (ssdeep form)' + #9 + '(not made for more than 256 MB)');
    LText := LTlsh.Hash;
    if LText = '' then
    begin
      if LLength < TlshMinLength then
        LText := '(fewer than 50 bytes)'
      else if LLength > Int64(4224281216) then
        LText := '(TLSH is not defined for more than about 4 GB)'
      else
        LText := '(the bytes vary too little for a hash)';
    end;
    FStatLines.Add('TLSH' + #9 + LText);
    // a repeating pattern in the first megabyte
    LPeriod := RepeatPeriod(LSample);
    if LPeriod = 1 then
      FStatLines.Add('Repeating pattern' + #9 + 'one byte value only')
    else if LPeriod > 1 then
      FStatLines.Add('Repeating pattern' + #9 + Format('every %d bytes (95 percent equal)', [LPeriod]))
    else
      FStatLines.Add('Repeating pattern' + #9 + 'none found');
  finally
    LMd5.Free;
    LSha1.Free;
    LSha256.Free;
    LSha512.Free;
  end;
  FStatList.ItemCount := FStatLines.Count;
  FStatList.RefreshData;
  FStatMadeAt := FRevision;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FStatSheet;
  Clipboard.AsText := LSha256Text;
  Notify(Format('Hashes of %s on the Statistics tab (SHA-256 copied)', [LWhat]), nnsSuccess, 5000);
end;

{ ---------------------------------------------------------------- pictures of the bytes }

function PixelsToBitmap(const AImage: TPixelImage): TBitmap;
var
  Y: Integer;
begin
  Result := TBitmap.Create;
  if (AImage.Width < 1) or (AImage.Height < 1) then
    Exit;
  Result.PixelFormat := pf32bit;
  Result.SetSize(AImage.Width, AImage.Height);
  for Y := 0 to AImage.Height - 1 do
    Move(AImage.Pixels[Int64(Y) * AImage.Width * 4], Result.ScanLine[Y]^, AImage.Width * 4);
end;

const
  VizModeNames: array[0..19] of string = ('Entropy chart (along the file)', 'Composition chart (zero / text / high / control bytes)', 'Position plot (byte values along the file)',
    'Hilbert map (byte classes)', 'Byte plot (which byte follows which)', 'Byte chart (how often each value)', 'Bitmap: grey, 1 byte per pixel', 'Bitmap: RGB, 3 bytes per pixel',
    'Bitmap: BGR, 3 bytes per pixel', 'Bitmap: bits, 1 bit per pixel', 'Heat map: entropy', 'Heat map: zero bytes', 'Heat map: readable text', 'Heat map: changed bytes (disk or comparison)',
    'Heat map: all parts', 'Heat map: overlapping parts', 'Heat map: data directories', 'Heat map: embedded files', 'Heat map: YARA hits', 'Heat map: functions (a guess)');
  VizWidths: array[0..6] of string = ('64', '128', '256', '512', '1024', '2048', 'auto');
  // the heat maps: 128 x 64 cells of 6 pixels
  HeatCols = 128;
  HeatRows = 64;
  HeatScale = 6;

{ ---------------------------------------------------------------- pictures: the place of a pixel, legends, a window of their own }

// where a pixel of a picture leads: the offset in the file and a text for the status line (AOffset -1: nothing to go to)
function VizOffsetOf(const AMap: TVizMap; const PX, PY: Integer; out AOffset: Int64; out AInfo: string): Boolean;
var
  LCell: Integer;
  LBytesPerLine: Int64;
begin
  Result := False;
  AOffset := -1;
  AInfo := '';
  if (PX < 0) or (PY < 0) or (PX >= AMap.PixelW) or (PY >= AMap.PixelH) or (AMap.PixelW = 0) then
    Exit;
  case AMap.Mode of
    0, 1, 2:
      AOffset := AMap.Base + (Int64(PX) * AMap.Length) div AMap.PixelW;
    3:
      AOffset := AMap.Base + (HilbertIndex(PX, PY, AMap.PixelW) * AMap.Length) div (Int64(AMap.PixelW) * AMap.PixelW);
    4:
      begin
        AInfo := Format('byte %.2X followed by %.2X', [PX, 255 - PY]);
        Exit(True);
      end;
    5:
      begin
        AInfo := Format('byte value %.2X', [PX div 2]);
        Exit(True);
      end;
    6, 7, 8:
      AOffset := AMap.Base + Int64(PY) * AMap.BitmapWidth * AMap.BytesPerPixel + Int64(PX) * AMap.BytesPerPixel;
    9:
      begin
        LBytesPerLine := (AMap.BitmapWidth + 7) div 8;
        AOffset := AMap.Base + Int64(PY) * LBytesPerLine + PX div 8;
      end;
  else
    begin
      // a heat map: HeatScale pixels per cell, the scale at the right is no cell
      if PX div HeatScale >= HeatCols then
        Exit;
      LCell := (PY div HeatScale) * HeatCols + PX div HeatScale;
      AOffset := AMap.Base + (Int64(LCell) * AMap.Length) div (HeatCols * HeatRows);
    end;
  end;
  if AOffset < 0 then
    Exit;
  AInfo := Format('offset 0x%x (%d)', [AOffset, AOffset]);
  Result := True;
end;

// the picture with a strip of colour boxes and their meaning under it
procedure AddLegendStrip(const ABitmap: TBitmap; const AColors: array of TColor; const ANames: array of string);
var
  LNew: TBitmap;
  I, LX: Integer;
begin
  LNew := TBitmap.Create;
  try
    LNew.PixelFormat := pf32bit;
    LNew.SetSize(Max(ABitmap.Width, 360), ABitmap.Height + 24);
    LNew.Canvas.Brush.Color := clBlack;
    LNew.Canvas.FillRect(Rect(0, 0, LNew.Width, LNew.Height));
    LNew.Canvas.Draw(0, 0, ABitmap);
    LNew.Canvas.Font.Name := 'Segoe UI';
    LNew.Canvas.Font.Size := 8;
    LNew.Canvas.Font.Color := clWhite;
    LNew.Canvas.Brush.Style := bsClear;
    LX := 6;
    for I := 0 to High(AColors) do
    begin
      LNew.Canvas.Brush.Style := bsSolid;
      LNew.Canvas.Brush.Color := AColors[I];
      LNew.Canvas.FillRect(Rect(LX, ABitmap.Height + 6, LX + 12, ABitmap.Height + 18));
      LNew.Canvas.Brush.Style := bsClear;
      LNew.Canvas.TextOut(LX + 16, ABitmap.Height + 4, ANames[I]);
      Inc(LX, 16 + LNew.Canvas.TextWidth(ANames[I]) + 14);
    end;
    ABitmap.Assign(LNew);
  finally
    LNew.Free;
  end;
end;

type
  // a picture in a window of its own (a big one for a second screen); a click goes to the place in the hex window that it came from
  TVizPopout = class(TForm)
  private
    FSource: TfrmHex;
    FMap: TVizMap;
    FImage: TImage;
    procedure ImageMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
    procedure ImageDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
    function PixelAt(const X, Y: Integer; out PX, PY: Integer): Boolean;
    procedure PopClose(Sender: TObject; var Action: TCloseAction);
  protected
    procedure Notification(AComponent: TComponent; Operation: TOperation); override;
  public
    constructor CreatePopout(AOwner: TComponent; ASource: TfrmHex; const ABitmap: TBitmap; const AMap: TVizMap; const ATitle: string);
  end;

constructor TVizPopout.CreatePopout(AOwner: TComponent; ASource: TfrmHex; const ABitmap: TBitmap; const AMap: TVizMap; const ATitle: string);
begin
  inherited CreateNew(AOwner);
  FSource := ASource;
  FMap := AMap;
  Caption := ATitle;
  Position := poScreenCenter;
  Width := Min(1400, Max(520, ABitmap.Width + 40));
  Height := Min(900, Max(420, ABitmap.Height + 60));
  Color := clBlack;
  FImage := TImage.Create(Self);
  FImage.Parent := Self;
  FImage.Align := alClient;
  FImage.Stretch := True;
  FImage.Proportional := True;
  FImage.Center := True;
  FImage.Picture.Bitmap.Assign(ABitmap);
  FImage.Cursor := crCross;
  FImage.OnMouseMove := ImageMove;
  FImage.OnMouseDown := ImageDown;
  // the window is freed when it is closed
  OnClose := PopClose;
  FSource.FreeNotification(Self);
end;

procedure TVizPopout.PopClose(Sender: TObject; var Action: TCloseAction);
begin
  Action := caFree;
end;

procedure TVizPopout.Notification(AComponent: TComponent; Operation: TOperation);
begin
  inherited;
  // the hex window is gone: nothing to jump to any more
  if (Operation = opRemove) and (AComponent = FSource) then
    FSource := nil;
end;

function TVizPopout.PixelAt(const X, Y: Integer; out PX, PY: Integer): Boolean;
var
  LScale, LOffX, LOffY: Double;
begin
  Result := False;
  if (FImage.Picture.Width = 0) or (FImage.Picture.Height = 0) then
    Exit;
  LScale := Min(FImage.ClientWidth / FImage.Picture.Width, FImage.ClientHeight / FImage.Picture.Height);
  if LScale <= 0 then
    Exit;
  LOffX := (FImage.ClientWidth - FImage.Picture.Width * LScale) / 2;
  LOffY := (FImage.ClientHeight - FImage.Picture.Height * LScale) / 2;
  PX := Trunc((X - LOffX) / LScale);
  PY := Trunc((Y - LOffY) / LScale);
  Result := True;
end;

procedure TVizPopout.ImageMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
var
  PX, PY: Integer;
  LOffset: Int64;
  LInfo: string;
begin
  if (FSource <> nil) and PixelAt(X, Y, PX, PY) and VizOffsetOf(FMap, PX, PY, LOffset, LInfo) then
    Caption := FSource.Caption + ' - ' + LInfo
end;

procedure TVizPopout.ImageDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
var
  PX, PY: Integer;
  LOffset: Int64;
  LInfo: string;
begin
  if (FSource <> nil) and (Button = mbLeft) and PixelAt(X, Y, PX, PY) and VizOffsetOf(FMap, PX, PY, LOffset, LInfo) and (LOffset >= 0) then
  begin
    FSource.JumpTo(LOffset);
    FSource.BringToFront;
  end;
end;

procedure TfrmHex.BuildVisualTab;
var
  LTop: TThemedPanel;
begin
  FVizSheet := TTabSheet.Create(BottomTabs);
  FVizSheet.PageControl := BottomTabs;
  FVizSheet.Caption := 'Visual';
  LTop := TThemedPanel.Create(FVizSheet);
  LTop.Parent := FVizSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  FVizAdd := TThemedButton.Create(LTop);
  FVizAdd.Parent := LTop;
  FVizAdd.SetBounds(8, 5, 110, 26);
  FVizAdd.Caption := '+ Picture';
  FVizAdd.OnClick := VizAddClick;
  FVizRemove := TThemedButton.Create(LTop);
  FVizRemove.Parent := LTop;
  FVizRemove.SetBounds(124, 5, 110, 26);
  FVizRemove.Caption := '- Picture';
  FVizRemove.OnClick := VizRemoveClick;
  FVizRedraw := TThemedButton.Create(LTop);
  FVizRedraw.Parent := LTop;
  FVizRedraw.SetBounds(240, 5, 90, 26);
  FVizRedraw.Caption := 'Redraw';
  FVizRedraw.OnClick := VizRedrawClick;
  FVizSelection := TThemedCheckBox.Create(LTop);
  FVizSelection.Parent := LTop;
  FVizSelection.SetBounds(342, 6, 220, 24);
  FVizSelection.Caption := 'Selection only (byte pictures)';
  FVizSelection.OnClick := VizRedrawClick;
  FVizLegend := TThemedCheckBox.Create(LTop);
  FVizLegend.Parent := LTop;
  FVizLegend.SetBounds(570, 6, 100, 24);
  FVizLegend.Caption := 'Legends';
  FVizLegend.Checked := True;
  FVizLegend.OnClick := VizRedrawClick;
  FVizMax := TThemedButton.Create(LTop);
  FVizMax.Parent := LTop;
  FVizMax.SetBounds(680, 5, 150, 26);
  FVizMax.Caption := 'Use the whole window';
  FVizMax.OnClick := CmdVisualMax;
  FVizSolo := -1;
  FVizHost := TThemedPanel.Create(FVizSheet);
  FVizHost.Parent := FVizSheet;
  FVizHost.Align := alClient;
  FVizHost.ShowBorder := False;
  FVizSheet.OnResize := VizSheetResize;
  // three pictures side by side at the start (a Full HD screen has room for four to five)
  AddVizPane(0);
  AddVizPane(3);
  AddVizPane(10);
end;

function TfrmHex.AddVizPane(const AMode: Integer): TVizPane;
var
  I: Integer;
begin
  Result := TVizPane.Create;
  Result.Panel := TThemedPanel.Create(FVizHost);
  Result.Panel.Parent := FVizHost;
  Result.Panel.ShowBorder := True;
  Result.ModeBox := TThemedComboBox.Create(Result.Panel);
  Result.ModeBox.Parent := Result.Panel;
  for I := 0 to High(VizModeNames) do
    Result.ModeBox.Items.Add(VizModeNames[I]);
  Result.ModeBox.ItemIndex := AMode;
  Result.ModeBox.OnChange := VizPaneChanged;
  Result.WidthBox := TThemedComboBox.Create(Result.Panel);
  Result.WidthBox.Parent := Result.Panel;
  for I := 0 to High(VizWidths) do
    Result.WidthBox.Items.Add(VizWidths[I]);
  Result.WidthBox.ItemIndex := 2;
  Result.WidthBox.OnChange := VizPaneChanged;
  Result.MaxButton := TThemedButton.Create(Result.Panel);
  Result.MaxButton.Parent := Result.Panel;
  Result.MaxButton.Caption := 'Big';
  Result.MaxButton.OnClick := VizSoloClick;
  Result.WindowButton := TThemedButton.Create(Result.Panel);
  Result.WindowButton.Parent := Result.Panel;
  Result.WindowButton.Caption := 'Window';
  Result.WindowButton.OnClick := VizPopoutClick;
  // the scroll bars are those of NimbusForms (the VCL scroll box has the grey system ones)
  Result.Scroll := TLensScrollView.Create(Result.Panel);
  Result.Scroll.Parent := Result.Panel;
  Result.Image := TImage.Create(Result.Scroll);
  Result.Image.Parent := Result.Scroll;
  Result.Scroll.Content := Result.Image;
  Result.Image.OnMouseDown := VizImageDown;
  Result.Image.OnMouseMove := VizImageMove;
  Result.Image.ShowHint := True;
  Result.Image.Cursor := crCross;
  FVizPanes.Add(Result);
  // the controls find their pane by the number
  for I := 0 to FVizPanes.Count - 1 do
  begin
    FVizPanes[I].ModeBox.Tag := I;
    FVizPanes[I].WidthBox.Tag := I;
    FVizPanes[I].Image.Tag := I;
    FVizPanes[I].MaxButton.Tag := I;
    FVizPanes[I].WindowButton.Tag := I;
  end;
  VizArrange;
end;

// the panes share the width of the tab; the picture of a chart fills its pane (and keeps its proportions), a bitmap of the bytes has its own size and scrolls; one pane can have it all
procedure TfrmHex.VizArrange;
var
  I, LWidth, LHeight, LVisible, LSlot: Integer;
  P: TVizPane;
begin
  if (FVizHost = nil) or (FVizPanes.Count = 0) then
    Exit;
  if FVizSolo >= FVizPanes.Count then
    FVizSolo := -1;
  if FVizSolo >= 0 then
    LVisible := 1
  else
    LVisible := FVizPanes.Count;
  LWidth := FVizHost.ClientWidth div LVisible;
  LHeight := FVizHost.ClientHeight;
  LSlot := 0;
  for I := 0 to FVizPanes.Count - 1 do
  begin
    P := FVizPanes[I];
    P.Panel.Visible := (FVizSolo < 0) or (FVizSolo = I);
    if not P.Panel.Visible then
      Continue;
    P.Panel.SetBounds(LSlot * LWidth, 0, LWidth, LHeight);
    Inc(LSlot);
    P.ModeBox.SetBounds(4, 4, Max(60, LWidth - 8 - 70 - 40 - 66 - 12), 24);
    P.WidthBox.SetBounds(Max(64, LWidth - 70 - 40 - 66 - 8), 4, 66, 24);
    P.MaxButton.SetBounds(Max(130, LWidth - 70 - 40 - 2), 4, 36, 24);
    P.WindowButton.SetBounds(Max(170, LWidth - 70), 4, 66, 24);
    P.Scroll.SetBounds(2, 32, Max(10, LWidth - 4), Max(10, LHeight - 34));
    P.Fit := not (P.ModeBox.ItemIndex in [6..9]);
    P.WidthBox.Enabled := P.ModeBox.ItemIndex in [6..9];
    if P.Fit then
    begin
      P.Image.Align := alClient;
      P.Image.AutoSize := False;
      P.Image.Stretch := True;
      P.Image.Proportional := True;
      P.Image.Center := True;
    end
    else
    begin
      P.Image.Align := alNone;
      P.Image.Stretch := False;
      P.Image.Proportional := False;
      P.Image.AutoSize := True;
    end;
    P.Scroll.UpdateBars;
  end;
end;

procedure TfrmHex.VizSoloClick(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := (Sender as TComponent).Tag;
  if FVizSolo = LIndex then
    FVizSolo := -1
  else
    FVizSolo := LIndex;
  VizArrange;
end;

// a picture in a window of its own
procedure TfrmHex.VizPopoutClick(Sender: TObject);
var
  LIndex: Integer;
  P: TVizPane;
begin
  LIndex := (Sender as TComponent).Tag;
  if (LIndex < 0) or (LIndex >= FVizPanes.Count) then
    Exit;
  P := FVizPanes[LIndex];
  if P.Image.Picture.Width = 0 then
    VizDraw(P);
  if P.Image.Picture.Width = 0 then
    Exit;
  TVizPopout.CreatePopout(Application, Self, P.Image.Picture.Bitmap, P.Map, Caption + ' - ' + P.ModeBox.Text).Show;
end;

// the Visual tab over the whole window (the hex view, the docks and the splitters are hidden), and back
procedure TfrmHex.CmdVisualMax(Sender: TObject);
begin
  if not FVizMaxed then
  begin
    FVizSaved[0] := HexEditor.Visible;
    FVizSaved[1] := FLeftDock.Visible;
    FVizSaved[2] := FLeftSplitter.Visible;
    FVizSaved[3] := FInspector.Visible;
    FVizSaved[4] := FRightSplitter.Visible;
    FVizSaved[5] := HexSplitter.Visible;
    FVizBottomAlign := BottomTabs.Align;
    FVizBottomHeight := BottomTabs.Height;
    FLeftDock.Visible := False;
    FLeftSplitter.Visible := False;
    FInspector.Visible := False;
    FRightSplitter.Visible := False;
    HexSplitter.Visible := False;
    HexEditor.Visible := False;
    BottomTabs.Align := alClient;
    BottomTabs.Visible := True;
    BottomTabs.ActivePage := FVizSheet;
    FVizMaxed := True;
    FVizMax.Caption := 'Back to the hex view';
  end
  else
  begin
    // the tabs get their old height back (as alClient they were as high as the whole window; as alBottom they would keep that height and cover the hex view)
    BottomTabs.Align := alNone;
    BottomTabs.Height := Max(120, Min(FVizBottomHeight, ClientHeight div 2));
    BottomTabs.Top := ClientHeight;
    BottomTabs.Align := FVizBottomAlign;
    HexEditor.Visible := FVizSaved[0];
    FLeftDock.Visible := FVizSaved[1];
    FLeftSplitter.Visible := FVizSaved[2];
    FInspector.Visible := FVizSaved[3];
    FRightSplitter.Visible := FVizSaved[4];
    HexSplitter.Visible := FVizSaved[5];
    FVizMaxed := False;
    FVizMax.Caption := 'Use the whole window';
  end;
  VizArrange;
end;

procedure TfrmHex.VizSheetResize(Sender: TObject);
begin
  VizArrange;
end;

procedure TfrmHex.VizPaneChanged(Sender: TObject);
var
  LIndex: Integer;
begin
  LIndex := (Sender as TComponent).Tag;
  VizArrange;
  if (LIndex >= 0) and (LIndex < FVizPanes.Count) then
    VizDraw(FVizPanes[LIndex]);
end;

procedure TfrmHex.VizAddClick(Sender: TObject);
begin
  if FVizPanes.Count >= 6 then
  begin
    Notify('Six pictures at most side by side', nnsInfo, 3000);
    Exit;
  end;
  VizDraw(AddVizPane(4));
end;

procedure TfrmHex.VizRemoveClick(Sender: TObject);
begin
  if FVizPanes.Count <= 1 then
    Exit;
  FVizPanes[FVizPanes.Count - 1].Panel.Free;
  FVizPanes.Delete(FVizPanes.Count - 1);
  VizArrange;
end;

procedure TfrmHex.VizRedrawClick(Sender: TObject);
begin
  VizDraw;
end;

// the parts of one kind as ranges
function TfrmHex.VizKindRanges(const AKind: string): THeatRanges;
var
  I, N: Integer;
begin
  N := 0;
  SetLength(Result, Length(FAllRegions));
  for I := 0 to High(FAllRegions) do
    if (AKind = '*') or SameText(FAllRegions[I].Kind, AKind) then
    begin
      Result[N].Start := FAllRegions[I].Start;
      Result[N].Length := FAllRegions[I].Length;
      Result[N].Strength := 255;
      Inc(N);
    end;
  SetLength(Result, N);
end;

// the cells of a heat map (HeatCols * HeatRows values)
function TfrmHex.VizCells(const AMode: Integer; const ABytes: TBytes): TBytes;
var
  LDisk, LNow: TBytes;
  LRanges: THeatRanges;
  I, N: Integer;
begin
  SetLength(Result, 0);
  case AMode of
    10: Result := EntropyCells(ABytes, HeatCols * HeatRows);
    11: Result := ByteClassCells(ABytes, HeatCols * HeatRows, False);
    12: Result := ByteClassCells(ABytes, HeatCols * HeatRows, True);
    13:
      begin
        if IsModified and (FFile <> '') and FileExists(FFile) and (HexEditor.DataLength <= 256 * 1024 * 1024) then
        begin
          // the window against the file on disk
          try
            LDisk := TFile.ReadAllBytes(FFile);
            LNow := HexEditor.ReadAllBytes;
            Result := ChangeCells(LDisk, LNow, HeatCols * HeatRows);
          except
            SetLength(Result, 0);
          end;
        end
        else if Length(FDiff.Runs) > 0 then
        begin
          // the result of the comparison with another file
          SetLength(LRanges, Length(FDiff.Runs));
          N := 0;
          for I := 0 to High(FDiff.Runs) do
          begin
            LRanges[N].Start := FDiff.Runs[I].Offset;
            LRanges[N].Length := FDiff.Runs[I].Length;
            LRanges[N].Strength := 255;
            Inc(N);
          end;
          Result := CoverageCells(LRanges, HexEditor.DataLength, HeatCols * HeatRows, False);
        end;
      end;
    14: Result := CoverageCells(VizKindRanges('*'), HexEditor.DataLength, HeatCols * HeatRows, False);
    15: Result := CoverageCells(VizKindRanges('*'), HexEditor.DataLength, HeatCols * HeatRows, True);
    16: Result := CoverageCells(VizKindRanges('directory'), HexEditor.DataLength, HeatCols * HeatRows, False);
    17: Result := CoverageCells(VizKindRanges('embedded'), HexEditor.DataLength, HeatCols * HeatRows, False);
    18: Result := CoverageCells(VizKindRanges('yara'), HexEditor.DataLength, HeatCols * HeatRows, False);
    19: Result := CoverageCells(VizKindRanges('function'), HexEditor.DataLength, HeatCols * HeatRows, False);
  end;
  if Length(Result) = 0 then
    SetLength(Result, HeatCols * HeatRows);
end;

procedure TfrmHex.VizRender(const APane: TVizPane; const ABytes: TBytes; const ABase, ALength: Int64);
var
  LMode, LWidth: Integer;
  LImage: TPixelImage;
  LBitmap: TBitmap;
begin
  LMode := APane.ModeBox.ItemIndex;
  if LMode < 0 then
    Exit;
  APane.UsedMode := LMode;
  APane.Base := ABase;
  APane.Length := ALength;
  APane.BytesPerPixel := 1;
  LWidth := StrToIntDef(APane.WidthBox.Text, 0);
  if LWidth = 0 then
    LWidth := Max(16, Min(2048, Round(Sqrt(ALength / IfThen(LMode = 7, 3, 1)))));
  APane.BitmapWidth := LWidth;
  case LMode of
    0: LImage := EntropyChartImage(ABytes, 1024, 256);
    1: LImage := CompositionChartImage(ABytes, 1024, 256);
    2: LImage := PositionPlotImage(ABytes, 1024);
    3: LImage := HilbertImage(ABytes, 256);
    4: LImage := BytePlotImage(ABytes);
    5: LImage := HistogramImage(ABytes, 256);
    6: LImage := BitmapImage(ABytes, LWidth, hbGray8);
    7:
      begin
        LImage := BitmapImage(ABytes, LWidth, hbRgb24);
        APane.BytesPerPixel := 3;
      end;
    8:
      begin
        LImage := BitmapImage(ABytes, LWidth, hbBgr24);
        APane.BytesPerPixel := 3;
      end;
    9:
      begin
        LImage := BitmapImage(ABytes, LWidth, hbBits1);
        APane.BytesPerPixel := 0;
      end;
  else
    begin
      // the heat maps of the parts and the changes show the whole file
      if LMode >= 13 then
      begin
        APane.Base := 0;
        APane.Length := HexEditor.DataLength;
      end;
      LImage := HeatCellsImage(VizCells(LMode, ABytes), HeatCols, HeatRows, HeatScale, True);
    end;
  end;
  APane.Pixels := LImage;
  APane.Map.Mode := LMode;
  APane.Map.Base := APane.Base;
  APane.Map.Length := APane.Length;
  APane.Map.BitmapWidth := APane.BitmapWidth;
  APane.Map.BytesPerPixel := APane.BytesPerPixel;
  APane.Map.PixelW := LImage.Width;
  APane.Map.PixelH := LImage.Height;
  LBitmap := PixelsToBitmap(LImage);
  try
    // the colours of the picture explained under it
    if FVizLegend.Checked then
      case LMode of
        1: AddLegendStrip(LBitmap, [RGB(60, 140, 220), RGB(80, 200, 100), RGB(150, 150, 150), RGB(240, 80, 70)], ['zero bytes', 'text', 'other control', 'bytes of 80 and more']);
        3: AddLegendStrip(LBitmap, [RGB(6, 6, 8), RGB(110, 200, 90), RGB(255, 255, 255), RGB(120, 60, 140), RGB(250, 140, 10)], ['00', 'text', 'FF', 'other bytes (low)', 'other bytes (high)']);
        5: AddLegendStrip(LBitmap, [RGB(255, 120, 80), RGB(100, 200, 80), RGB(170, 170, 170), RGB(80, 120, 255)], ['FF', 'text', 'other', '00']);
      end;
    APane.Image.Picture.Bitmap.Assign(LBitmap);
    APane.Scroll.UpdateBars;
  finally
    LBitmap.Free;
  end;
  case LMode of
    0: APane.Image.Hint := 'entropy along the file, 0 at the bottom, 8 bits at the top; the blue line is 7.2 bits (packed or encrypted); click: go there';
    1: APane.Image.Hint := 'what the file is made of: blue zero bytes, green text, red bytes of 80 and more, grey other control bytes; click: go there';
    2: APane.Image.Hint := 'x: the place in the file, y: the byte value (FF at the top); click: go there';
    3: APane.Image.Hint := 'the file along a Hilbert curve (neighbours in the file stay neighbours): dark 00, green text, white FF; click: go there';
    4: APane.Image.Hint := 'x: a byte, y: the byte after it; brighter = more often';
    5: APane.Image.Hint := 'one column per byte value 00..FF: blue 00, green text, red FF';
    10..19: APane.Image.Hint := 'the whole file in 128 x 64 cells, dark = none, bright = much (scale at the right); click: go there';
  else
    APane.Image.Hint := 'click: go to the byte under the pointer';
  end;
end;

// all pictures (or one): the bytes are read once for all of them
procedure TfrmHex.VizDraw(const AOnly: TVizPane);
var
  I: Integer;
  LBytes: TBytes;
  LBase, LLength: Int64;
  LNeedBytes, LHaveBytes: Boolean;
  LNote: string;
begin
  if (FVizPanes = nil) or (HexEditor.DataLength = 0) then
    Exit;
  LBase := 0;
  LLength := HexEditor.DataLength;
  if FVizSelection.Checked and HexEditor.HasSelection then
  begin
    LBase := HexEditor.SelectionStart;
    LLength := HexEditor.SelectionLength;
  end;
  LNote := '';
  // at most 64 MB: a picture of more says little more
  if LLength > Int64(64) * 1024 * 1024 then
  begin
    LLength := Int64(64) * 1024 * 1024;
    LNote := ' (the first 64 MB)';
  end;
  LHaveBytes := False;
  VizArrange;
  for I := 0 to FVizPanes.Count - 1 do
  begin
    if (AOnly <> nil) and (FVizPanes[I] <> AOnly) then
      Continue;
    LNeedBytes := not (FVizPanes[I].ModeBox.ItemIndex in [13..19]);
    if LNeedBytes and not LHaveBytes then
    begin
      try
        LBytes := ReadBytes(LBase, Integer(LLength));
      except
        Exit;
      end;
      LHaveBytes := True;
    end;
    VizRender(FVizPanes[I], LBytes, LBase, LLength);
  end;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FVizSheet;
  Notify(Format('%d pictures%s', [FVizPanes.Count, LNote]), nnsInfo, 2500);
end;

// a click on a picture goes to the place in the file that the pixel stands for
// the pixel of the picture under the pointer (the picture is scaled to its pane when it is a chart)
function TfrmHex.VizPixelAt(const APane: TVizPane; const X, Y: Integer; out PX, PY: Integer): Boolean;
var
  LScale, LOffX, LOffY: Double;
begin
  Result := False;
  if (APane.Image.Picture.Width = 0) or (APane.Image.Picture.Height = 0) then
    Exit;
  if APane.Fit then
  begin
    LScale := Min(APane.Image.ClientWidth / APane.Image.Picture.Width, APane.Image.ClientHeight / APane.Image.Picture.Height);
    if LScale <= 0 then
      Exit;
    LOffX := (APane.Image.ClientWidth - APane.Image.Picture.Width * LScale) / 2;
    LOffY := (APane.Image.ClientHeight - APane.Image.Picture.Height * LScale) / 2;
    PX := Trunc((X - LOffX) / LScale);
    PY := Trunc((Y - LOffY) / LScale);
  end
  else
  begin
    PX := X;
    PY := Y;
  end;
  Result := True;
end;

// the place under the pointer in the status line
procedure TfrmHex.VizImageMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
var
  P: TVizPane;
  PX, PY: Integer;
  LOffset: Int64;
  LInfo: string;
begin
  if not (Sender is TComponent) or ((Sender as TComponent).Tag < 0) or ((Sender as TComponent).Tag >= FVizPanes.Count) then
    Exit;
  P := FVizPanes[(Sender as TComponent).Tag];
  if VizPixelAt(P, X, Y, PX, PY) and VizOffsetOf(P.Map, PX, PY, LOffset, LInfo) then
    InfoLabel.Caption := FTitle + '   ' + LInfo;
end;

// a click on a picture goes to the place in the file that the pixel stands for
procedure TfrmHex.VizImageDown(Sender: TObject; Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
var
  P: TVizPane;
  PX, PY: Integer;
  LOffset: Int64;
  LInfo: string;
begin
  if (Button <> mbLeft) or not (Sender is TComponent) then
    Exit;
  if ((Sender as TComponent).Tag < 0) or ((Sender as TComponent).Tag >= FVizPanes.Count) then
    Exit;
  P := FVizPanes[(Sender as TComponent).Tag];
  if not VizPixelAt(P, X, Y, PX, PY) or not VizOffsetOf(P.Map, PX, PY, LOffset, LInfo) then
    Exit;
  if LOffset < 0 then
    Notify(LInfo, nnsInfo, 3000)
  else
    NavigateTo(Min(LOffset, HexEditor.DataLength - 1), 0, True);
end;

procedure TfrmHex.CmdVisual(Sender: TObject);
begin
  VizDraw;
end;

// every picture as a bitmap file (name.1.bmp, name.2.bmp ...)
procedure TfrmHex.CmdVizSave(Sender: TObject);
var
  LDialog: TLensSaveDialog;
  I, LCount: Integer;
  LBase: string;
begin
  VizDraw;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save the pictures (the number of the picture is added to the name)';
    LDialog.Filter := 'Bitmap (*.bmp)|*.bmp';
    LDialog.DefaultExt := 'bmp';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFile), '') + '.visual.bmp';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    LBase := ChangeFileExt(LDialog.FileName, '');
    LCount := 0;
    for I := 0 to FVizPanes.Count - 1 do
      if FVizPanes[I].Pixels.Width > 0 then
      begin
        TFile.WriteAllBytes(LBase + '.' + IntToStr(I + 1) + '.bmp', WriteBmp(FVizPanes[I].Pixels));
        Inc(LCount);
      end;
    Notify(Format('%d pictures written (%s.1.bmp ...)', [LCount, LBase]), nnsSuccess, 4000);
  finally
    LDialog.Free;
  end;
end;

// a double click on a line of the statistics (or the hashes) copies its value
procedure TfrmHex.StatActivate(Sender: TObject; AIndex: Integer);
var
  LLine: string;
  P: Integer;
begin
  if (AIndex < 0) or (AIndex >= FStatLines.Count) then
    Exit;
  // an address, a file or a module in the line is followed (as in the menu of the list); a line without one gives its value to the clipboard
  if FollowRowRefs(FStatList, AIndex) then
    Exit;
  LLine := FStatLines[AIndex];
  P := Pos(#9, LLine);
  if P > 0 then
    LLine := Trim(Copy(LLine, P + 1, MaxInt));
  Clipboard.AsText := LLine;
  Notify('Copied: ' + IfThen(Length(LLine) > 80, Copy(LLine, 1, 77) + '...', LLine), nnsSuccess, 2500);
end;

// Follows what the row of a list refers to (an address in the file, a file, a module ...), the same as "Follow reference" in the menu of the list; True if there was something
function TfrmHex.FollowRowRefs(const AList: TThemedVirtualList; const ARow: Integer): Boolean;
begin
  Result := False;
  if (AList = nil) or (ARow < 0) or (ARow >= AList.ItemCount) then
    Exit;
  Result := FollowReferences(Self, ListRowText(AList, ARow, ' '), [], FFollowHandlers) > 0;
end;

// a double click on a line of the transformation log: follow a reference in it, else copy the line
procedure TfrmHex.ChainActivate(Sender: TObject; AIndex: Integer);
begin
  if FollowRowRefs(FChainLog, AIndex) then
    Exit;
  if (AIndex >= 0) and (AIndex < FChainLog.ItemCount) then
  begin
    Clipboard.AsText := ListRowText(FChainLog, AIndex);
    Notify('The line was copied', nnsInfo, 2000);
  end;
end;

{ ---------------------------------------------------------------- parts: save to a file, load from a file }

// the smallest part that holds the cursor (the entry point marker of one byte is no part to save)
function TfrmHex.PartAtCursor(out ARegion: THexRegion): Boolean;
var
  I: Integer;
  LCursor: Int64;
begin
  Result := False;
  LCursor := HexEditor.CursorPosition;
  if LCursor < 0 then
    Exit;
  for I := 0 to High(FAllRegions) do
    if (LCursor >= FAllRegions[I].Start) and (LCursor < FAllRegions[I].Start + FAllRegions[I].Length) and (FAllRegions[I].Length > 1) and
      (not Result or (FAllRegions[I].Length < ARegion.Length)) then
    begin
      ARegion := FAllRegions[I];
      Result := True;
    end;
end;

function SafeFileName(const AName: string): string;
var
  I: Integer;
begin
  Result := AName;
  for I := 1 to Length(Result) do
    if CharInSet(Result[I], ['\', '/', ':', '*', '?', '"', '<', '>', '|', #0..#31]) then
      Result[I] := '_';
  Result := Trim(Result);
  if Result = '' then
    Result := 'part';
end;

// the bytes of a part as a file
procedure TfrmHex.SavePartOf(const ARegion: THexRegion);
var
  LDialog: TLensSaveDialog;
  LBytes: TBytes;
begin
  if ARegion.Length > Int64(512) * 1024 * 1024 then
  begin
    Notify('The part is too long to save in one piece (512 MB at most)', nnsWarning, 5000);
    Exit;
  end;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := Format('Save the part %s (0x%x, %d bytes)', [ARegion.Name, ARegion.Start, ARegion.Length]);
    LDialog.Filter := 'All files|*.*';
    LDialog.FileName := SafeFileName(ChangeFileExt(ExtractFileName(FFile), '') + '.' + ARegion.Name) + '.bin';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    LBytes := ReadBytes(ARegion.Start, Integer(ARegion.Length));
    TFile.WriteAllBytes(LDialog.FileName, LBytes);
    Notify(Format('%s: %d bytes written to %s', [ARegion.Name, Length(LBytes), LDialog.FileName]), nnsSuccess, 5000);
  finally
    LDialog.Free;
  end;
end;

// the bytes of a part replaced by the content of a file: a file of the same size or a smaller one (the rest of the part stays) or a larger one (only what fits)
procedure TfrmHex.LoadPartInto(const ARegion: THexRegion);
var
  LDialog: TLensOpenDialog;
  LBytes: TBytes;
  LText, LSource: string;
begin
  if not CanEditData then
  begin
    Notify('These bytes cannot be changed: ' + NotPossibleReason(''), nnsWarning, 5000);
    Exit;
  end;
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := Format('Replace the part %s (0x%x, %d bytes) with a file', [ARegion.Name, ARegion.Start, ARegion.Length]);
    LDialog.Filter := 'All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    if TFile.GetSize(LDialog.FileName) > Int64(512) * 1024 * 1024 then
    begin
      Notify('The file is too long (512 MB at most)', nnsWarning, 5000);
      Exit;
    end;
    LBytes := TFile.ReadAllBytes(LDialog.FileName);
    LSource := ExtractFileName(LDialog.FileName);
  finally
    LDialog.Free;
  end;
  if Length(LBytes) = 0 then
  begin
    Notify('The file is empty', nnsWarning, 4000);
    Exit;
  end;
  if Length(LBytes) <> ARegion.Length then
  begin
    if Length(LBytes) > ARegion.Length then
      LText := Format('The file has %d bytes, the part %d. Only the first %d bytes of the file are written. Continue?', [Length(LBytes), ARegion.Length, ARegion.Length])
    else
      LText := Format('The file has %d bytes, the part %d. The first %d bytes of the part are replaced, the rest stays. Continue?', [Length(LBytes), ARegion.Length, Length(LBytes)]);
    if LensMessageDlg(LText, mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
      Exit;
    if Int64(Length(LBytes)) > ARegion.Length then
      SetLength(LBytes, Integer(ARegion.Length));
  end;
  if WriteAt(ARegion.Start, LBytes) then
    Notify(Format('%s: %d bytes replaced from %s', [ARegion.Name, Length(LBytes), LSource]), nnsSuccess, 4000)
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

procedure TfrmHex.CmdPartSave(Sender: TObject);
var
  LPart: THexRegion;
begin
  if PartAtCursor(LPart) then
    SavePartOf(LPart)
  else
    Notify('The cursor is in no named part (see the list of parts at the left)', nnsInfo, 4000);
end;

procedure TfrmHex.CmdPartLoad(Sender: TObject);
var
  LPart: THexRegion;
begin
  if PartAtCursor(LPart) then
    LoadPartInto(LPart)
  else
    Notify('The cursor is in no named part (see the list of parts at the left)', nnsInfo, 4000);
end;

procedure TfrmHex.RegionMenuSave(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := FRegionList.SelectedIndex;
  if (LRow >= 0) and (LRow < FRegionView.Count) then
    SavePartOf(FAllRegions[FRegionView[LRow]]);
end;

procedure TfrmHex.RegionMenuLoad(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := FRegionList.SelectedIndex;
  if (LRow >= 0) and (LRow < FRegionView.Count) then
    LoadPartInto(FAllRegions[FRegionView[LRow]]);
end;

// a file written over the selection (or from the cursor on when nothing is selected), as long as it fits into the bytes
procedure TfrmHex.CmdLoadOver(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LBytes: TBytes;
  LAt: Int64;
  LSource: string;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Write a file over the bytes at the cursor or the selection';
    LDialog.Filter := 'All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    if TFile.GetSize(LDialog.FileName) > Int64(512) * 1024 * 1024 then
    begin
      Notify('The file is too long (512 MB at most)', nnsWarning, 5000);
      Exit;
    end;
    LBytes := TFile.ReadAllBytes(LDialog.FileName);
    // the name is kept: the dialog is gone when the note is made
    LSource := ExtractFileName(LDialog.FileName);
  finally
    LDialog.Free;
  end;
  if HexEditor.HasSelection then
    LAt := HexEditor.SelectionStart
  else
    LAt := Max(Int64(0), HexEditor.CursorPosition);
  if LAt + Length(LBytes) > HexEditor.DataLength then
  begin
    Notify(Format('The file (%d bytes) does not fit behind 0x%x (the bytes end at 0x%x)', [Length(LBytes), LAt, HexEditor.DataLength]), nnsWarning, 6000);
    Exit;
  end;
  if WriteAt(LAt, LBytes) then
    Notify(Format('%d bytes written at 0x%x from %s', [Length(LBytes), LAt, LSource]), nnsSuccess, 4000)
  else
    Notify('The bytes could not be written', nnsError, 5000);
end;

{ ---------------------------------------------------------------- more copy forms, navigation, view }

procedure TfrmHex.CmdCopyAs_utf8(Sender: TObject);
begin
  CopyKind('utf8', ExportKindTitle('utf8'));
end;

procedure TfrmHex.CmdCopyAs_utf16le(Sender: TObject);
begin
  CopyKind('utf16le', ExportKindTitle('utf16le'));
end;

procedure TfrmHex.CmdCopyAs_utf16be(Sender: TObject);
begin
  CopyKind('utf16be', ExportKindTitle('utf16be'));
end;

procedure TfrmHex.CmdCopyAs_reversehex(Sender: TObject);
begin
  CopyKind('reversehex', ExportKindTitle('reversehex'));
end;

procedure TfrmHex.CmdCopyAs_yarahex(Sender: TObject);
begin
  CopyKind('yarahex', ExportKindTitle('yarahex'));
end;

procedure TfrmHex.CmdCopyAs_yaratext(Sender: TObject);
begin
  CopyKind('yaratext', ExportKindTitle('yaratext'));
end;

procedure TfrmHex.CmdNext_embedded(Sender: TObject);
begin
  GotoKind('embedded', 'embedded file', True);
end;

procedure TfrmHex.CmdPrev_embedded(Sender: TObject);
begin
  GotoKind('embedded', 'embedded file', False);
end;

procedure TfrmHex.CmdNext_yara(Sender: TObject);
begin
  GotoKind('yara', 'YARA hit', True);
end;

procedure TfrmHex.CmdPrev_yara(Sender: TObject);
begin
  GotoKind('yara', 'YARA hit', False);
end;

procedure TfrmHex.CmdNext_user(Sender: TObject);
begin
  GotoKind('note', 'own mark', True);
end;

procedure TfrmHex.CmdPrev_user(Sender: TObject);
begin
  GotoKind('note', 'own mark', False);
end;

// the next (or previous) part of one kind behind (before) the cursor: embedded files, YARA hits, the parts that you named ...
procedure TfrmHex.GotoKind(const AKind, ATitle: string; const AForward: Boolean);
var
  I, LPick: Integer;
  LCursor: Int64;
begin
  LCursor := Max(Int64(0), HexEditor.CursorPosition);
  LPick := -1;
  for I := 0 to High(FAllRegions) do
    if SameText(FAllRegions[I].Kind, AKind) then
      if AForward then
      begin
        if (FAllRegions[I].Start > LCursor) and ((LPick < 0) or (FAllRegions[I].Start < FAllRegions[LPick].Start)) then
          LPick := I;
      end
      else if (FAllRegions[I].Start < LCursor) and ((LPick < 0) or (FAllRegions[I].Start > FAllRegions[LPick].Start)) then
        LPick := I;
  if LPick < 0 then
  begin
    Notify(Format('There is no %s %s the cursor', [ATitle, IfThen(AForward, 'behind', 'before')]), nnsInfo, 3000);
    Exit;
  end;
  RegionClicked(Self, FAllRegions[LPick]);
end;

procedure TfrmHex.CmdNextString(Sender: TObject);
var
  I: Integer;
begin
  if Length(FStrings) = 0 then
    RebuildStrings;
  for I := 0 to High(FStrings) do
    if FStrings[I].Offset > HexEditor.CursorPosition then
    begin
      NavigateTo(FStrings[I].Offset, Length(FStrings[I].Text) * IfThen(FStrings[I].Unicode, 2, 1), True);
      Exit;
    end;
  Notify('There is no string behind the cursor', nnsInfo, 3000);
end;

procedure TfrmHex.CmdPrevString(Sender: TObject);
var
  I: Integer;
begin
  if Length(FStrings) = 0 then
    RebuildStrings;
  for I := High(FStrings) downto 0 do
    if FStrings[I].Offset < HexEditor.CursorPosition then
    begin
      NavigateTo(FStrings[I].Offset, Length(FStrings[I].Text) * IfThen(FStrings[I].Unicode, 2, 1), True);
      Exit;
    end;
  Notify('There is no string before the cursor', nnsInfo, 3000);
end;

procedure TfrmHex.CmdLastEdit(Sender: TObject);
begin
  if FLastEdit < 0 then
    Notify('Nothing was changed in this window yet', nnsInfo, 3000)
  else
    NavigateTo(Min(FLastEdit, HexEditor.DataLength - 1), 0, True);
end;

// the selected bytes copied as hex text and removed
procedure TfrmHex.CmdCut(Sender: TObject);
begin
  if HexEditor.SelectionLength < 1 then
    Exit;
  // the bytes are removed only when they are on the clipboard
  if not CopyKind('hex', 'hex text') then
    Exit;
  if HexEditor.TryDeleteBytes(HexEditor.SelectionStart, HexEditor.SelectionLength) then
    Notify('The selected bytes were cut', nnsSuccess, 3000);
end;

procedure TfrmHex.CmdCopyOffsetHex(Sender: TObject);
var
  LOffset: Int64;
begin
  if HexEditor.HasSelection then
    LOffset := HexEditor.SelectionStart
  else
    LOffset := Max(Int64(0), HexEditor.CursorPosition);
  Clipboard.AsText := '0x' + IntToHex(LOffset, 1);
  Notify('Offset 0x' + IntToHex(LOffset, 1) + ' copied', nnsSuccess, 2000);
end;

procedure TfrmHex.CmdCopyOffsetDec(Sender: TObject);
var
  LOffset: Int64;
begin
  if HexEditor.HasSelection then
    LOffset := HexEditor.SelectionStart
  else
    LOffset := Max(Int64(0), HexEditor.CursorPosition);
  Clipboard.AsText := IntToStr(LOffset);
  Notify('Offset ' + IntToStr(LOffset) + ' copied', nnsSuccess, 2000);
end;

// "0x100-0x1FF" (from an offset to an offset, the last byte included) or "0x100+0x40" (from an offset, this many bytes)
procedure TfrmHex.CmdSelectRange(Sender: TObject);
var
  LText, LFrom, LTo: string;
  LStart, LEnd, LLength: Int64;
  P: Integer;
  LPlus: Boolean;

  function Number(const AText: string; out AValue: Int64): Boolean;
  begin
    Result := TryStrToInt64(StringReplace(Trim(AText), '0x', '$', [rfIgnoreCase]), AValue);
  end;

begin
  LText := '';
  if HexEditor.HasSelection then
    LText := Format('0x%x+0x%x', [HexEditor.SelectionStart, HexEditor.SelectionLength]);
  if not LensInputQuery('Select a range', 'From-to (0x100-0x1FF) or from+length (0x100+0x40):', LText) then
    Exit;
  LPlus := Pos('+', LText) > 0;
  if LPlus then
    P := Pos('+', LText)
  else
    P := Pos('-', LText);
  if P < 2 then
  begin
    Notify('"' + LText + '" is no range: use 0x100-0x1FF or 0x100+0x40', nnsWarning, 5000);
    Exit;
  end;
  LFrom := Copy(LText, 1, P - 1);
  LTo := Copy(LText, P + 1, MaxInt);
  if not Number(LFrom, LStart) or not Number(LTo, LEnd) or (LStart < 0) then
  begin
    Notify('"' + LText + '" is no range: use 0x100-0x1FF or 0x100+0x40', nnsWarning, 5000);
    Exit;
  end;
  if LPlus then
    LLength := LEnd
  else
    LLength := LEnd - LStart + 1;
  if (LLength < 1) or (LStart >= HexEditor.DataLength) then
  begin
    Notify('The range is empty or outside the bytes (0 to 0x' + IntToHex(HexEditor.DataLength - 1, 1) + ')', nnsWarning, 5000);
    Exit;
  end;
  NavigateTo(LStart, Min(LLength, HexEditor.DataLength - LStart), True);
  Notify(Format('0x%x to 0x%x selected (%d bytes)', [LStart, LStart + Min(LLength, HexEditor.DataLength - LStart) - 1, Min(LLength, HexEditor.DataLength - LStart)]), nnsInfo, 3000);
end;

// the check marks of the View menu: asked whenever the menu opens
procedure TfrmHex.RegisterChecks;
begin
  FCommands.SetCheck('hex.view_inspector', function: Boolean begin Result := FInspector.Visible; end);
  FCommands.SetCheck('hex.view_regions', function: Boolean begin Result := FLeftDock.Visible; end);
  FCommands.SetCheck('hex.view_bottom', function: Boolean begin Result := BottomTabs.Visible; end);
  FCommands.SetCheck('hex.toggle_ascii', function: Boolean begin Result := HexEditor.Options.ShowAscii; end);
  FCommands.SetCheck('hex.byte_labels', function: Boolean begin Result := HexEditor.Options.ShowSpecialByteLabels; end);
  FCommands.SetCheck('hex.byte_classes', function: Boolean begin Result := FByteClasses; end);
  FCommands.SetCheck('hex.readonly', function: Boolean begin Result := FReadOnly; end);
  FCommands.SetCheck('hex.code32', function: Boolean begin Result := not FIs64; end);
  FCommands.SetCheck('hex.tint_bytes', function: Boolean begin Result := not FNoTint; end);
  FCommands.SetCheck('hex.note_all', function: Boolean begin Result := FNoteAll; end);
  FCommands.SetCheck('hex.bigendian', function: Boolean begin Result := FValueBig; end);
  FCommands.SetCheck('hex.fullscreen', function: Boolean begin Result := FFullScreen; end);
  FCommands.SetCheck('hex.visual_max', function: Boolean begin Result := FVizMaxed; end);
  FCommands.SetCheck('hex.bytes_16', function: Boolean begin Result := (FBytesPerRow = 16) and not FBytesAuto; end);
  FCommands.SetCheck('hex.bytes_32', function: Boolean begin Result := (FBytesPerRow = 32) and not FBytesAuto; end);
  FCommands.SetCheck('hex.bytes_64', function: Boolean begin Result := (FBytesPerRow = 64) and not FBytesAuto; end);
  FCommands.SetCheck('hex.bytes_auto', function: Boolean begin Result := FBytesAuto; end);
end;

procedure TfrmHex.CmdBytesPerRow(Sender: TObject);
var
  LText: string;
  LValue: Integer;
begin
  LText := IntToStr(FBytesPerRow);
  if not LensInputQuery('Bytes per row', 'How many bytes in a row (1 to 64; 16 is the usual):', LText) then
    Exit;
  if not TryStrToInt(Trim(LText), LValue) or (LValue < 1) or (LValue > 64) then
  begin
    Notify('"' + LText + '" is no number between 1 and 64', nnsWarning, 4000);
    Exit;
  end;
  ApplyBytesPerRow(LValue);
  Notify(Format('%d bytes per row', [LValue]), nnsInfo, 2500);
end;

procedure TfrmHex.CmdToggleAscii(Sender: TObject);
begin
  with HexEditor.Options do
    ShowAscii := not ShowAscii;
  HexEditor.Invalidate;
  FitDocks;
end;

procedure TfrmHex.CmdByteLabels(Sender: TObject);
begin
  with HexEditor.Options do
    ShowSpecialByteLabels := not ShowSpecialByteLabels;
  // the cells of the text column have another width
  HexEditor.RefreshLayout;
  FitDocks;
end;

// the hex view as a picture on the clipboard
procedure TfrmHex.CmdScreenshot(Sender: TObject);
var
  LBitmap: TBitmap;
begin
  LBitmap := TBitmap.Create;
  try
    LBitmap.SetSize(HexEditor.Width, HexEditor.Height);
    HexEditor.PaintTo(LBitmap.Canvas, 0, 0);
    Clipboard.Assign(LBitmap);
    Notify('The hex view is on the clipboard as a picture', nnsSuccess, 3000);
  finally
    LBitmap.Free;
  end;
end;

{ ---------------------------------------------------------------- functions and basic blocks }

// the bytes of the code that are searched: the executable sections of a PE file (file offsets), else all bytes
procedure TfrmHex.FindFunctions;
var
  I, K: Integer;
  LCode: TBytes;
  LStarts: TArray<Integer>;
  LList: TList<Int64>;
  LFrom, LSize: Int64;
  LAny: Boolean;
begin
  LList := TList<Int64>.Create;
  try
    LAny := False;
    if FPeModel <> nil then
    begin
      for I := 0 to High(FPeModel.Sections) do
        if (FPeModel.Sections[I].Characteristics and ($20000000 or $00000020)) <> 0 then
        begin
          LFrom := FPeModel.Sections[I].RawPointer;
          LSize := Min(Int64(FPeModel.Sections[I].RawSize), HexEditor.DataLength - LFrom);
          if (LSize < 8) or (LSize > Int64(256) * 1024 * 1024) then
            Continue;
          LCode := ReadBytes(LFrom, Integer(LSize));
          LStarts := GuessFunctionStarts(LCode, FIs64);
          for K := 0 to High(LStarts) do
            LList.Add(LFrom + LStarts[K]);
          LAny := True;
        end;
      if FPeModel.EntryPointOffset > 0 then
        LList.Add(FPeModel.EntryPointOffset);
    end;
    if not LAny then
    begin
      // no sections: the bytes are code (shellcode, a dump)
      LSize := Min(HexEditor.DataLength, Int64(256) * 1024 * 1024);
      LCode := ReadBytes(0, Integer(LSize));
      LStarts := GuessFunctionStarts(LCode, FIs64);
      for K := 0 to High(LStarts) do
        LList.Add(LStarts[K]);
    end;
    LList.Sort;
    SetLength(FFuncStarts, 0);
    for I := 0 to LList.Count - 1 do
      if (I = 0) or (LList[I] <> LList[I - 1]) then
      begin
        SetLength(FFuncStarts, Length(FFuncStarts) + 1);
        FFuncStarts[High(FFuncStarts)] := LList[I];
      end;
  finally
    LList.Free;
  end;
  FFuncReady := True;
end;

procedure TfrmHex.CmdFindFunctions(Sender: TObject);
var
  I, N: Integer;
  LParts: THexRegions;
  LEnd: Int64;
  LSeverity: TNimbusNotificationSeverity;
begin
  FindFunctions;
  // the functions as parts of the colour map (the first 20000), each up to the next start (at most 64 KB)
  N := Min(Length(FFuncStarts), 20000);
  SetLength(LParts, N);
  for I := 0 to N - 1 do
  begin
    if I + 1 < Length(FFuncStarts) then
      LEnd := FFuncStarts[I + 1]
    else
      LEnd := Min(HexEditor.DataLength, FFuncStarts[I] + 4096);
    LEnd := Min(LEnd, FFuncStarts[I] + 65536);
    LParts[I] := MakeRegion(FFuncStarts[I], Max(Int64(1), LEnd - FFuncStarts[I]), 'fn_' + IntToHex(FFuncStarts[I], 1), 'function', imtInfo, imlRight, imsBar,
      'a function start (a guess from calls and prologues), ' + IntToStr(LEnd - FFuncStarts[I]) + ' bytes up to the next start');
  end;
  ReplaceExtra('function', LParts);
  if Length(FFuncStarts) > 0 then
    LSeverity := nnsSuccess
  else
    LSeverity := nnsInfo;
  Notify(Format('%d places look like the start of a function (a guess: call targets and prologues)%s', [Length(FFuncStarts), IfThen(Length(FFuncStarts) > N, ', 20000 shown as parts', '')]),
    LSeverity, 6000);
end;

procedure TfrmHex.CmdNextFunction(Sender: TObject);
var
  I: Integer;
begin
  if not FFuncReady then
    FindFunctions;
  for I := 0 to High(FFuncStarts) do
    if FFuncStarts[I] > HexEditor.CursorPosition then
    begin
      NavigateTo(FFuncStarts[I], 0, True);
      Exit;
    end;
  Notify('There is no function start behind the cursor (a guess; "Find functions" shows them)', nnsInfo, 3000);
end;

procedure TfrmHex.CmdPrevFunction(Sender: TObject);
var
  I: Integer;
begin
  if not FFuncReady then
    FindFunctions;
  for I := High(FFuncStarts) downto 0 do
    if FFuncStarts[I] < HexEditor.CursorPosition then
    begin
      NavigateTo(FFuncStarts[I], 0, True);
      Exit;
    end;
  Notify('There is no function start before the cursor', nnsInfo, 3000);
end;

procedure TfrmHex.CmdSelectFunction(Sender: TObject);
var
  I, LPick: Integer;
  LEnd: Int64;
begin
  if not FFuncReady then
    FindFunctions;
  LPick := -1;
  for I := 0 to High(FFuncStarts) do
    if FFuncStarts[I] <= HexEditor.CursorPosition then
      LPick := I
    else
      Break;
  if LPick < 0 then
  begin
    Notify('The cursor is before the first function start', nnsInfo, 3000);
    Exit;
  end;
  if LPick + 1 < Length(FFuncStarts) then
    LEnd := FFuncStarts[LPick + 1]
  else
    LEnd := Min(HexEditor.DataLength, FFuncStarts[LPick] + 4096);
  NavigateTo(FFuncStarts[LPick], Max(Int64(1), LEnd - FFuncStarts[LPick]), True);
  Notify(Format('Function at 0x%x, %d bytes (a guess)', [FFuncStarts[LPick], LEnd - FFuncStarts[LPick]]), nnsInfo, 3000);
end;

// The basic block behind (before) the cursor: the code from the start of the function that holds the cursor is disassembled and cut into blocks
procedure TfrmHex.GotoBlock(const AForward: Boolean);
var
  I, LPick, LCount: Integer;
  LStart, LEnd: Int64;
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
  LInsns: THexInsns;
  LBlocks: THexBlocks;
  LDisasm: IDisassembler;
  LNames: string;
begin
  if not FFuncReady then
    FindFunctions;
  LStart := Max(Int64(0), HexEditor.CursorPosition);
  LPick := -1;
  for I := 0 to High(FFuncStarts) do
    if FFuncStarts[I] <= HexEditor.CursorPosition then
      LPick := I
    else
      Break;
  if LPick >= 0 then
    LStart := FFuncStarts[LPick];
  // up to the next function start, at most 16 KB
  if (LPick >= 0) and (LPick + 1 < Length(FFuncStarts)) then
    LEnd := FFuncStarts[LPick + 1]
  else
    LEnd := LStart + 16384;
  LEnd := Min(Min(LEnd, LStart + 16384), HexEditor.DataLength);
  if LEnd - LStart < 2 then
    Exit;
  try
    LDisasm := CreateDisassembler;
    LBytes := ReadBytes(LStart, Integer(LEnd - LStart));
    LLines := LDisasm.Disassemble(LBytes, UInt64(LStart), FIs64, 4000);
  except
    on E: Exception do
    begin
      Notify('The disassembler is not available: ' + E.Message, nnsWarning, 5000);
      Exit;
    end;
  end;
  SetLength(LInsns, Length(LLines));
  LCount := 0;
  for I := 0 to High(LLines) do
    if not LLines[I].IsData then
    begin
      LInsns[LCount].Address := LLines[I].Address;
      LInsns[LCount].Size := LLines[I].Size;
      LInsns[LCount].Text := LLines[I].Text;
      LInsns[LCount].HasTarget := LLines[I].HasTarget;
      LInsns[LCount].Target := LLines[I].Target;
      Inc(LCount);
    end;
  SetLength(LInsns, LCount);
  LBlocks := SplitBlocks(LInsns);
  LPick := -1;
  for I := 0 to High(LBlocks) do
    if AForward then
    begin
      if Int64(LBlocks[I].Start) > HexEditor.CursorPosition then
      begin
        LPick := I;
        Break;
      end;
    end
    else if Int64(LBlocks[I].Start) < HexEditor.CursorPosition then
      LPick := I;
  if LPick < 0 then
  begin
    Notify(Format('There is no basic block %s the cursor in this function (%d blocks from 0x%x)', [IfThen(AForward, 'behind', 'before'), Length(LBlocks), LStart]), nnsInfo, 4000);
    Exit;
  end;
  LNames := '';
  case LBlocks[LPick].EndKind of
    ckJump: LNames := 'ends with a jump';
    ckCondJump: LNames := 'ends with a conditional jump';
    ckReturn: LNames := 'ends with a return';
    ckStop: LNames := 'ends the flow';
  else
    LNames := 'runs into the next block';
  end;
  NavigateTo(Int64(LBlocks[LPick].Start), Int64(LBlocks[LPick].Finish - LBlocks[LPick].Start), True);
  Notify(Format('Block %d of %d: 0x%x, %d bytes, %s', [LPick + 1, Length(LBlocks), LBlocks[LPick].Start, LBlocks[LPick].Finish - LBlocks[LPick].Start, LNames]), nnsInfo, 4000);
end;

procedure TfrmHex.CmdNextBlock(Sender: TObject);
begin
  GotoBlock(True);
end;

procedure TfrmHex.CmdPrevBlock(Sender: TObject);
begin
  GotoBlock(False);
end;

{ ---------------------------------------------------------------- settings of the view: bytes per row, read only, full screen }

procedure TfrmHex.ApplyBytesPerRow(const AValue: Integer);
var
  LOptions: THexEditorOptions;
begin
  if (AValue < 1) or (AValue > 64) then
    Exit;
  FBytesAuto := False;
  LOptions := HexEditor.Options;
  LOptions.BytesPerRow := AValue;
  LOptions.ByteGroupSize := Min(4, AValue);
  FBytesPerRow := AValue;
  if FMap <> nil then
    FMap.RowBytes := AValue;
  HexEditor.Invalidate;
  FitDocks;
end;

procedure TfrmHex.CmdBytes16(Sender: TObject);
begin
  ApplyBytesPerRow(16);
  Notify('16 bytes per row', nnsInfo, 2000);
end;

procedure TfrmHex.CmdBytes32(Sender: TObject);
begin
  ApplyBytesPerRow(32);
  Notify('32 bytes per row', nnsInfo, 2000);
end;

procedure TfrmHex.CmdBytes64(Sender: TObject);
begin
  ApplyBytesPerRow(64);
  Notify('64 bytes per row', nnsInfo, 2000);
end;

// as many bytes per row as the width of the window allows (a multiple of 8: offset column, 3 characters per byte, 1 for the text)
procedure TfrmHex.CmdBytesAuto(Sender: TObject);
var
  LChar, LChars, N: Integer;
  LBmp: TBitmap;
begin
  LBmp := TBitmap.Create;
  try
    LBmp.Canvas.Font.Assign(HexEditor.Font);
    LChar := LBmp.Canvas.TextWidth('0');
  finally
    LBmp.Free;
  end;
  if LChar <= 0 then
    LChar := 8;
  LChars := (HexEditor.ClientWidth - 60) div LChar;
  N := ((LChars - 14) div 4) div 8 * 8;
  if N < 8 then
    N := 8;
  if N > 64 then
    N := 64;
  ApplyBytesPerRow(N);
  FBytesAuto := True;
  Notify(Format('%d bytes per row fit the window', [N]), nnsInfo, 2500);
end;

// the file is protected: the bytes cannot be changed in this window (and in the windows that are opened after it)
// the colours of the marks (accent, success, warning, error, info, muted) as the tint of the bytes
procedure TfrmHex.ApplyTint;
var
  LRanges: TArray<THexColorRange>;
  I, N: Integer;
  LTone: TNimbusIDEMarkerTone;
begin
  if FNoTint then
  begin
    HexEditor.SetColorRanges(nil);
    Exit;
  end;
  SetLength(LRanges, Length(FAllRegions));
  N := 0;
  for I := 0 to High(FAllRegions) do
  begin
    if FAllRegions[I].Length <= 0 then
      Continue;
    LRanges[N].Start := FAllRegions[I].Start;
    LRanges[N].Length := FAllRegions[I].Length;
    LTone := FAllRegions[I].Tone;
    case LTone of
      imtAccent: LRanges[N].Color := ThemeColor(255, 79, 140, 255);
      imtSuccess: LRanges[N].Color := ThemeColor(255, 70, 200, 120);
      imtWarning: LRanges[N].Color := ThemeColor(255, 240, 180, 50);
      imtError: LRanges[N].Color := ThemeColor(255, 235, 80, 80);
      imtInfo: LRanges[N].Color := ThemeColor(255, 80, 200, 220);
    else
      LRanges[N].Color := ThemeColor(255, 150, 150, 160);
    end;
    Inc(N);
  end;
  SetLength(LRanges, N);
  HexEditor.SetColorRanges(LRanges);
end;

procedure TfrmHex.CmdNoteAll(Sender: TObject);
begin
  FNoteAll := not FNoteAll;
  Notify(IfThen(FNoteAll, 'Every message pops up for a few seconds', 'Only warnings and errors pop up; the rest is in the status line'), nnsWarning, 3500);
end;

procedure TfrmHex.CmdCode32(Sender: TObject);
begin
  FIs64 := not FIs64;
  // the functions that were guessed for the other kind of code are dropped
  FFuncReady := False;
  SetLength(FXrefs, 0);
  Notify(IfThen(FIs64, 'The bytes are taken as 64 bit code', 'The bytes are taken as 32 bit code'), nnsInfo, 2500);
end;

procedure TfrmHex.CmdTintBytes(Sender: TObject);
begin
  FNoTint := not FNoTint;
  ApplyTint;
  Notify(IfThen(FNoTint, 'The bytes are not tinted', 'The bytes of the parts are tinted'), nnsInfo, 2500);
end;

{ ---------------------------------------------------------------- the file: folder, path, reload, properties, recent files }

procedure TfrmHex.CmdShowFolder(Sender: TObject);
begin
  if FFile = '' then
    Exit;
  ShellExecute(0, 'open', 'explorer.exe', PChar('/select,"' + FFile + '"'), nil, SW_SHOWNORMAL);
end;

procedure TfrmHex.CmdCopyPath(Sender: TObject);
begin
  Clipboard.AsText := FFile;
  Notify('The path is on the clipboard', nnsInfo, 2000);
end;

procedure TfrmHex.CmdCopyName(Sender: TObject);
begin
  Clipboard.AsText := ExtractFileName(FFile);
  Notify('The file name is on the clipboard', nnsInfo, 2000);
end;

// the file is read again; the cursor stays where it was
procedure TfrmHex.CmdReload(Sender: TObject);
var
  LCursor: Int64;
begin
  if FFile = '' then
    Exit;
  if IsModified and (LensMessageDlg('The bytes were changed and not saved. Read the file again and drop the changes?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
    Exit;
  LCursor := HexEditor.CursorPosition;
  if LoadFile(FFile) then
  begin
    if LCursor < HexEditor.DataLength then
      NavigateTo(LCursor, 1, False);
    Notify('Read again from the disk', nnsInfo, 2000);
  end;
end;

procedure TfrmHex.CmdFileProperties(Sender: TObject);
var
  LInfo: TShellExecuteInfo;
begin
  if FFile = '' then
    Exit;
  FillChar(LInfo, SizeOf(LInfo), 0);
  LInfo.cbSize := SizeOf(LInfo);
  LInfo.fMask := SEE_MASK_NOCLOSEPROCESS or SEE_MASK_INVOKEIDLIST or SEE_MASK_FLAG_NO_UI;
  LInfo.Wnd := Handle;
  LInfo.lpVerb := 'properties';
  LInfo.lpFile := PChar(FFile);
  LInfo.nShow := SW_SHOW;
  ShellExecuteEx(@LInfo);
end;

function TfrmHex.RecentFiles: TArray<string>;
var
  LIni: TIniFile;
  I: Integer;
  LName: string;
begin
  Result := nil;
  try
    if not FileExists(ExtractFilePath(LayoutFileName) + 'hex-window.ini') then
      Exit;
    LIni := TIniFile.Create(ExtractFilePath(LayoutFileName) + 'hex-window.ini');
    try
      for I := 0 to 11 do
      begin
        LName := LIni.ReadString('Recent', 'File' + IntToStr(I), '');
        if (LName <> '') and FileExists(LName) then
        begin
          SetLength(Result, Length(Result) + 1);
          Result[High(Result)] := LName;
        end;
      end;
    finally
      LIni.Free;
    end;
  except
    Result := nil;
  end;
end;

// the file goes to the top of the list of the last twelve
procedure TfrmHex.NoteRecent(const APath: string);
var
  LList: TStringList;
  LOld: TArray<string>;
  LIni: TIniFile;
  I: Integer;
begin
  if APath = '' then
    Exit;
  try
    LList := TStringList.Create;
    try
      LList.Add(APath);
      LOld := RecentFiles;
      for I := 0 to High(LOld) do
        if (not SameText(LOld[I], APath)) and (LList.Count < 12) then
          LList.Add(LOld[I]);
      ForceDirectories(ExtractFilePath(LayoutFileName));
      LIni := TIniFile.Create(ExtractFilePath(LayoutFileName) + 'hex-window.ini');
      try
        LIni.EraseSection('Recent');
        for I := 0 to LList.Count - 1 do
          LIni.WriteString('Recent', 'File' + IntToStr(I), LList[I]);
      finally
        LIni.Free;
      end;
    finally
      LList.Free;
    end;
  except
    // a convenience only
  end;
end;

procedure TfrmHex.CmdRecent(Sender: TObject);
var
  LFiles: TArray<string>;
  LItem: TMenuItem;
  I: Integer;
begin
  LFiles := RecentFiles;
  if Length(LFiles) = 0 then
  begin
    Notify('No file was opened yet', nnsInfo, 2500);
    Exit;
  end;
  if FRecentMenu = nil then
    FRecentMenu := TThemedPopupMenu.Create(Self);
  FRecentMenu.Items.Clear;
  for I := 0 to High(LFiles) do
  begin
    LItem := TMenuItem.Create(FRecentMenu);
    LItem.Caption := ExtractFileName(LFiles[I]) + '    ' + ExtractFilePath(LFiles[I]);
    LItem.Tag := I;
    LItem.Hint := LFiles[I];
    LItem.OnClick := RecentClick;
    FRecentMenu.Items.Add(LItem);
  end;
  FRecentMenu.Popup(Mouse.CursorPos.X, Mouse.CursorPos.Y);
end;

// a recent file opens in this window when it is empty, else in a new one (as Open does)
procedure TfrmHex.RecentClick(Sender: TObject);
var
  LFiles: TArray<string>;
  LIndex: Integer;
begin
  LFiles := RecentFiles;
  LIndex := (Sender as TMenuItem).Tag;
  if (LIndex < 0) or (LIndex > High(LFiles)) then
    Exit;
  if (HexEditor.DataLength = 0) and not FIsMemory then
    LoadFile(LFiles[LIndex])
  else
    ShowHexFileWindow(LFiles[LIndex], 0, FIs64);
end;

procedure TfrmHex.CmdReadOnly(Sender: TObject);
begin
  FReadOnly := not FReadOnly;
  HexEditor.Options.ReadOnly := FReadOnly;
  Notify(IfThen(FReadOnly, 'Read only: the bytes cannot be changed', 'The bytes can be changed again'), nnsInfo, 3000);
end;

// an empty file of the size that you say (zero bytes), in a window of its own; Save as writes it
procedure TfrmHex.CmdNewFile(Sender: TObject);
var
  LText: string;
  LSize: Int64;
  LData: TBytes;
begin
  LText := '256';
  if not LensInputQuery('New file', 'Size in bytes (1 to 64 MB; 0x100 also works):', LText) then
    Exit;
  if not TryStrToInt64(StringReplace(Trim(LText), '0x', '$', [rfIgnoreCase]), LSize) or (LSize < 1) or (LSize > Int64(64) * 1024 * 1024) then
  begin
    Notify('"' + LText + '" is no size between 1 and 67108864', nnsWarning, 4000);
    Exit;
  end;
  SetLength(LData, LSize);
  FillChar(LData[0], LSize, 0);
  if ShowHexBytesWindow(LData, 'New file', 0, FIs64) = nil then
    Notify('The window could not be opened', nnsError, 4000);
end;

// the whole selection (or the first 4 MB of the file) on paper as a hex dump
procedure TfrmHex.CmdPrint(Sender: TObject);
var
  LDialog: TPrintDialog;
  LBytes: TBytes;
  LStart: Int64;
  LRow, I, LY, LHeight, LMargin: Integer;
  LLine, LAscii: string;
begin
  if HexEditor.HasSelection then
  begin
    LStart := HexEditor.SelectionStart;
    LBytes := SelectionBytes;
  end
  else
  begin
    LStart := 0;
    LBytes := ReadBytes(0, Integer(Min(HexEditor.DataLength, Int64(4) * 1024 * 1024)));
  end;
  if Length(LBytes) = 0 then
    Exit;
  LDialog := TPrintDialog.Create(Self);
  try
    if not LDialog.Execute then
      Exit;
  finally
    LDialog.Free;
  end;
  try
    Printer.Title := 'NativeLens hex ' + FTitle;
    Printer.BeginDoc;
    try
      Printer.Canvas.Font.Name := 'Courier New';
      Printer.Canvas.Font.Size := 8;
      LHeight := Printer.Canvas.TextHeight('X') + 3;
      LMargin := Printer.Canvas.TextWidth('X') * 6;
      LY := LMargin;
      Printer.Canvas.TextOut(LMargin, LY, Format('%s   0x%x - 0x%x (%d bytes)', [FTitle, LStart, LStart + Length(LBytes) - 1, Length(LBytes)]));
      Inc(LY, LHeight * 2);
      LRow := 0;
      while LRow < Length(LBytes) do
      begin
        LLine := Format('%.8X  ', [LStart + LRow]);
        LAscii := '';
        for I := 0 to 15 do
          if LRow + I < Length(LBytes) then
          begin
            LLine := LLine + IntToHex(LBytes[LRow + I], 2) + ' ';
            if (LBytes[LRow + I] >= 32) and (LBytes[LRow + I] < 127) then
              LAscii := LAscii + Char(LBytes[LRow + I])
            else
              LAscii := LAscii + '.';
          end
          else
            LLine := LLine + '   ';
        if LY + LHeight > Printer.PageHeight - LMargin then
        begin
          Printer.NewPage;
          LY := LMargin;
        end;
        Printer.Canvas.TextOut(LMargin, LY, LLine + ' ' + LAscii);
        Inc(LY, LHeight);
        Inc(LRow, 16);
      end;
    finally
      Printer.EndDoc;
    end;
    Notify('Sent to the printer', nnsSuccess, 3000);
  except
    on E: Exception do
      Notify('Printing failed: ' + E.Message, nnsError, 6000);
  end;
end;

procedure TfrmHex.CmdFullScreen(Sender: TObject);
begin
  if not FFullScreen then
  begin
    FSavedBounds := BoundsRect;
    FSavedBorder := BorderStyle;
    FSavedState := WindowState;
    BorderStyle := bsNone;
    WindowState := wsMaximized;
    FFullScreen := True;
  end
  else
  begin
    WindowState := wsNormal;
    BorderStyle := FSavedBorder;
    BoundsRect := FSavedBounds;
    WindowState := FSavedState;
    FFullScreen := False;
  end;
end;

// What the snapshot (Ctrl+Alt+F12) says about the bytes: the file, the length, the cursor, the selection, the revision, the parts
procedure TfrmHex.DescribeJson(AState: TJSONObject);
begin
  AState.AddPair('file', FFile);
  AState.AddPair('length', TJSONNumber.Create(HexEditor.DataLength));
  AState.AddPair('modified', TJSONBool.Create(IsModified));
  AState.AddPair('revision', TJSONNumber.Create(FRevision));
  AState.AddPair('analysisRevision', TJSONNumber.Create(FAnalysisRevision));
  AState.AddPair('code64', TJSONBool.Create(FIs64));
  AState.AddPair('busy', TJSONBool.Create(FSearching or FScriptRunning));
  AState.AddPair('partsAutomatic', TJSONNumber.Create(Length(FAutoRegions)));
  AState.AddPair('partsOwn', TJSONNumber.Create(Length(FUserRegions)));
  AState.AddPair('bookmarks', TJSONNumber.Create(HexEditor.Bookmarks.Count));
  AState.AddPair('searchHits', TJSONNumber.Create(Length(FHits)));
  AState.AddPair('statusLine', InfoLabel.Caption);
end;

function TfrmHex.DescribeState: string;
var
  LText: TStringList;
  LMarks: TArray<THexBookmark>;
  LLine: string;
  I: Integer;
begin
  LMarks := HexEditor.Bookmarks.Values;
  LText := TStringList.Create;
  try
    LText.Add('file: ' + FFile + '  title: ' + FTitle);
    LText.Add(Format('length: %d  cursor: %d  selection: %d + %d', [HexEditor.DataLength, HexEditor.CursorPosition, HexEditor.SelectionStart, HexEditor.SelectionLength]));
    LText.Add(Format('modified: %s  revision: %d  analysis revision: %d  code is 64 bit: %s', [BoolToStr(IsModified, True), FRevision, FAnalysisRevision, BoolToStr(FIs64, True)]));
    LText.Add(Format('parts: %d automatic, %d from outside, %d own; bookmarks: %d', [Length(FAutoRegions), Length(FExtraRegions), Length(FUserRegions), HexEditor.Bookmarks.Count]));
    // where the things that follow their bytes are now (for the tests of inserts and deletes)
    LLine := '';
    for I := 0 to High(LMarks) do
      LLine := LLine + Format('%d(%s) ', [LMarks[I].Offset, LMarks[I].Name]);
    LText.Add('bookmarks at: ' + LLine);
    LLine := '';
    for I := 0 to High(FUserRegions) do
      LLine := LLine + Format('%d+%d(%s) ', [FUserRegions[I].Start, FUserRegions[I].Length, FUserRegions[I].Name]);
    LText.Add('own parts at: ' + LLine);
    LText.Add(Format('last change: %d  disassembly from: %d  statistics made at revision: %d', [FLastEdit, FDisasmFrom, FStatMadeAt]));
    LText.Add('script running: ' + BoolToStr(FScriptRunning, True) + '  last script: ' + FScriptNote);
    Result := TrimRight(LText.Text);
  finally
    LText.Free;
  end;
end;

// kinds of parts that are not shown in the colour map and the list (entropy, function, note ...)
procedure TfrmHex.CmdPartsKinds(Sender: TObject);
var
  LKinds, LText: string;
  I: Integer;
  LList: TStringList;
begin
  LList := TStringList.Create;
  try
    LList.Sorted := True;
    LList.Duplicates := dupIgnore;
    for I := 0 to High(FAutoRegions) do
      LList.Add(LowerCase(FAutoRegions[I].Kind));
    for I := 0 to High(FExtraRegions) do
      LList.Add(LowerCase(FExtraRegions[I].Kind));
    for I := 0 to High(FUserRegions) do
      LList.Add(LowerCase(FUserRegions[I].Kind));
    for I := 0 to FHiddenKinds.Count - 1 do
      LList.Add(FHiddenKinds[I]);
    LKinds := StringReplace(LList.CommaText, ',', ', ', [rfReplaceAll]);
  finally
    LList.Free;
  end;
  LText := StringReplace(FHiddenKinds.CommaText, ',', ',', [rfReplaceAll]);
  if not LensInputQuery('Hide kinds of parts', 'The kinds that are hidden (comma separated, empty shows all). There are: ' + LKinds, LText) then
    Exit;
  FHiddenKinds.Clear;
  LList := TStringList.Create;
  try
    LList.CommaText := LowerCase(StringReplace(LText, ' ', '', [rfReplaceAll]));
    for I := 0 to LList.Count - 1 do
      if LList[I] <> '' then
        FHiddenKinds.Add(LList[I]);
  finally
    LList.Free;
  end;
  ApplyRegions;
  Notify(IfThen(FHiddenKinds.Count = 0, 'All parts are shown', Format('Hidden: %s', [FHiddenKinds.CommaText])), nnsInfo, 3000);
end;

{ ---------------------------------------------------------------- text as bytes, the type of a file, anomalies }

// Intel HEX, S-records or a hex dump as bytes in a window of its own
procedure TfrmHex.ImportText(const AText, ATitle: string);
var
  LData: TBytes;
  LBase: UInt64;
  LError, LKind: string;
  LOk: Boolean;
begin
  LBase := 0;
  LOk := False;
  case DetectHexText(AText) of
    htIntelHex:
      begin
        LOk := ParseIntelHex(AText, LData, LBase, LError);
        LKind := 'Intel HEX';
      end;
    htSRecord:
      begin
        LOk := ParseSRecord(AText, LData, LBase, LError);
        LKind := 'S-record';
      end;
    htHexDump:
      begin
        LOk := ParseHexDumpText(AText, LData, LError);
        LKind := 'hex dump';
      end;
  else
    LError := 'the text is neither Intel HEX, S-records nor hex bytes';
  end;
  if not LOk then
  begin
    Notify(LError, nnsWarning, 8000);
    Exit;
  end;
  if ShowHexBytesWindow(LData, ATitle, LBase, FIs64) <> nil then
    Notify(Format('%s: %d bytes from 0x%x', [LKind, Length(LData), LBase]), nnsSuccess, 5000);
end;

procedure TfrmHex.CmdImportFile(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LText: string;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Open Intel HEX, S-records or a hex dump as bytes';
    LDialog.Filter := 'Hex files (*.hex;*.ihex;*.s19;*.s28;*.s37;*.srec;*.mot;*.txt)|*.hex;*.ihex;*.s19;*.s28;*.s37;*.srec;*.mot;*.txt|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    if TFile.GetSize(LDialog.FileName) > Int64(256) * 1024 * 1024 then
    begin
      Notify('The text file is too large (256 MB at most)', nnsWarning, 5000);
      Exit;
    end;
    LText := TFile.ReadAllText(LDialog.FileName);
    ImportText(LText, ExtractFileName(LDialog.FileName));
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdImportClipboard(Sender: TObject);
begin
  if not Clipboard.HasFormat(CF_TEXT) and not Clipboard.HasFormat(CF_UNICODETEXT) then
  begin
    Notify('The clipboard holds no text', nnsInfo, 3000);
    Exit;
  end;
  ImportText(Clipboard.AsText, 'Clipboard');
end;

// the facts that the anomaly rules need, read from the PE model and its bytes
function TfrmHex.PeFacts(out AFacts: THexPeFacts): Boolean;
var
  LOpt: Int64;
  I: Integer;
  LRawEnd, LEnd: Int64;

  function U32(const AOffset: Int64): Cardinal;
  begin
    if (AOffset < 0) or (AOffset + 4 > Length(FPeModel.Bytes)) then
      Exit(0);
    Result := Cardinal(FPeModel.Bytes[AOffset]) or (Cardinal(FPeModel.Bytes[AOffset + 1]) shl 8) or (Cardinal(FPeModel.Bytes[AOffset + 2]) shl 16) or
      (Cardinal(FPeModel.Bytes[AOffset + 3]) shl 24);
  end;

  function U16(const AOffset: Int64): Cardinal;
  begin
    if (AOffset < 0) or (AOffset + 2 > Length(FPeModel.Bytes)) then
      Exit(0);
    Result := Cardinal(FPeModel.Bytes[AOffset]) or (Cardinal(FPeModel.Bytes[AOffset + 1]) shl 8);
  end;

begin
  Result := False;
  AFacts := Default(THexPeFacts);
  if (FPeModel = nil) or not FPeModel.Valid then
    Exit;
  LOpt := FPeModel.PeOffset + 24;
  AFacts.FileLength := Length(FPeModel.Bytes);
  AFacts.SizeOfHeaders := FPeModel.SizeOfHeaders;
  AFacts.EntryPointRva := FPeModel.EntryPointRva;
  AFacts.EntryPointOffset := FPeModel.EntryPointOffset;
  AFacts.EntryFieldOffset := LOpt + 16;
  AFacts.CheckSumFieldOffset := LOpt + 64;
  AFacts.TimeStampFieldOffset := FPeModel.PeOffset + 8;
  AFacts.TimeDateStamp := U32(FPeModel.PeOffset + 8);
  AFacts.CheckSum := U32(LOpt + 64);
  AFacts.ComputedCheckSum := PeCheckSum(FPeModel.Bytes, LOpt + 64);
  AFacts.SectionAlignment := U32(LOpt + 32);
  AFacts.FileAlignment := U32(LOpt + 36);
  AFacts.IsDll := (U16(FPeModel.PeOffset + 22) and $2000) <> 0;
  AFacts.ImportCount := -1;
  AFacts.Now := Round((System.SysUtils.Now - 25569) * 86400);
  SetLength(AFacts.Sections, Length(FPeModel.Sections));
  LRawEnd := 0;
  for I := 0 to High(FPeModel.Sections) do
  begin
    AFacts.Sections[I].Name := FPeModel.Sections[I].Name;
    AFacts.Sections[I].VirtualSize := FPeModel.Sections[I].VirtualSize;
    AFacts.Sections[I].VirtualAddress := FPeModel.Sections[I].VirtualAddress;
    AFacts.Sections[I].RawSize := FPeModel.Sections[I].RawSize;
    AFacts.Sections[I].RawPointer := FPeModel.Sections[I].RawPointer;
    AFacts.Sections[I].Characteristics := FPeModel.Sections[I].Characteristics;
    AFacts.Sections[I].Entropy := FPeModel.Sections[I].Entropy;
    AFacts.Sections[I].HeaderOffset := FPeModel.Sections[I].HeaderOffset;
    LEnd := Int64(FPeModel.Sections[I].RawPointer) + FPeModel.Sections[I].RawSize;
    if LEnd > LRawEnd then
      LRawEnd := LEnd;
  end;
  AFacts.OverlayOffset := LRawEnd;
  if (LRawEnd > 0) and (LRawEnd < AFacts.FileLength) then
    AFacts.OverlayLength := AFacts.FileLength - LRawEnd;
  Result := True;
end;

procedure TfrmHex.BuildAnomalyTab;
var
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..2] of string = ('Severity', 'Offset', 'What');
  Widths: array[0..2] of Integer = (100, 100, 900);
begin
  FAnomalySheet := TTabSheet.Create(BottomTabs);
  FAnomalySheet.PageControl := BottomTabs;
  FAnomalySheet.Caption := 'Anomalies';
  FAnomalyList := TThemedVirtualList.Create(FAnomalySheet);
  FAnomalyList.Parent := FAnomalySheet;
  FAnomalyList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FAnomalyList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FAnomalyList.OnGetItem := AnomalyItem;
  FAnomalyList.OnGetCellText := AnomalyText;
  FAnomalyList.OnItemActivate := AnomalyActivate;
end;

procedure TfrmHex.AnomalyItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.AnomalyText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FAnomalies)) then
    Exit;
  case AColumn.Tag of
    0: AText := AnomalySeverityName(FAnomalies[ARowIndex].Severity);
    1: if FAnomalies[ARowIndex].Offset >= 0 then
         AText := '0x' + IntToHex(FAnomalies[ARowIndex].Offset, 1);
    2: AText := FAnomalies[ARowIndex].Text;
  end;
end;

procedure TfrmHex.AnomalyActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FAnomalies)) and (FAnomalies[AIndex].Offset >= 0) then
    NavigateTo(FAnomalies[AIndex].Offset, 4, True);
end;

// the oddities of the PE file (see NativeLens.HexAnomalies); the places go into the colour map as parts
procedure TfrmHex.CmdAnomalies(Sender: TObject);
var
  LFacts: THexPeFacts;
  I, N: Integer;
  LParts: THexRegions;
  LTone: TNimbusIDEMarkerTone;
begin
  if not PeFacts(LFacts) then
  begin
    Notify('The anomalies are looked for in PE files; this is none (or the headers are damaged)', nnsInfo, 5000);
    Exit;
  end;
  FAnomalies := FindPeAnomalies(LFacts);
  FAnomalyList.ItemCount := Length(FAnomalies);
  FAnomalyList.RefreshData;
  N := 0;
  SetLength(LParts, Length(FAnomalies));
  for I := 0 to High(FAnomalies) do
    if (FAnomalies[I].Offset >= 0) and (FAnomalies[I].Offset < HexEditor.DataLength) then
    begin
      case FAnomalies[I].Severity of
        asSuspicious: LTone := imtError;
        asWarning: LTone := imtWarning;
      else
        LTone := imtInfo;
      end;
      LParts[N] := MakeRegion(FAnomalies[I].Offset, Min(Int64(4), HexEditor.DataLength - FAnomalies[I].Offset), 'anomaly ' + IntToStr(I + 1), 'anomaly', LTone, imlRight, imsRectangle,
        AnomalySeverityName(FAnomalies[I].Severity) + ': ' + FAnomalies[I].Text);
      Inc(N);
    end;
  SetLength(LParts, N);
  ReplaceExtra('anomaly', LParts);
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FAnomalySheet;
  Notify(Format('%d anomalies (hints, not a verdict)', [Length(FAnomalies)]), nnsInfo, 4000);
end;

procedure TfrmHex.CmdNextAnomaly(Sender: TObject);
begin
  if Length(FAnomalies) = 0 then
    CmdAnomalies(nil);
  GotoKind('anomaly', 'anomaly', True);
end;

procedure TfrmHex.CmdPrevAnomaly(Sender: TObject);
begin
  if Length(FAnomalies) = 0 then
    CmdAnomalies(nil);
  GotoKind('anomaly', 'anomaly', False);
end;

{ ---------------------------------------------------------------- cross references }

procedure TfrmHex.BuildXrefTab;
var
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..3] of string = ('Offset', 'Kind', 'In', 'Value');
  Widths: array[0..3] of Integer = (110, 130, 260, 600);
begin
  FXrefSheet := TTabSheet.Create(BottomTabs);
  FXrefSheet.PageControl := BottomTabs;
  FXrefSheet.Caption := 'References';
  FXrefList := TThemedVirtualList.Create(FXrefSheet);
  FXrefList.Parent := FXrefSheet;
  FXrefList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FXrefList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FXrefList.OnGetItem := XrefItem;
  FXrefList.OnGetCellText := XrefText;
  FXrefList.OnItemActivate := XrefActivate;
end;

procedure TfrmHex.XrefItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

// the smallest named part that holds an offset ('' when none)
function TfrmHex.PartNameAt(const AOffset: Int64): string;
var
  I, LBest: Integer;
begin
  LBest := -1;
  for I := 0 to High(FAllRegions) do
    if (AOffset >= FAllRegions[I].Start) and (AOffset < FAllRegions[I].Start + FAllRegions[I].Length) and (FAllRegions[I].Length > 1) and
      ((FAllRegions[I].Kind = 'section') or (FAllRegions[I].Kind = 'function') or (FAllRegions[I].Kind = 'overlay') or (FAllRegions[I].Kind = 'directory')) then
      if (LBest < 0) or (FAllRegions[I].Length < FAllRegions[LBest].Length) then
        LBest := I;
  if LBest >= 0 then
    Result := FAllRegions[LBest].Name
  else
    Result := '';
end;

procedure TfrmHex.XrefText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LBytes: TBytes;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FXrefs)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(FXrefs[ARowIndex].Offset, 1);
    1:
      case FXrefs[ARowIndex].Kind of
        xkCall: AText := 'call';
        xkJump: AText := 'jump';
        xkCondJump: AText := 'conditional jump';
        xkRipRelative: AText := 'rip-relative operand';
      else
        AText := 'pointer';
      end;
    2: AText := PartNameAt(FXrefs[ARowIndex].Offset);
    3:
      begin
        // the bytes at the reference
        try
          LBytes := ReadBytes(FXrefs[ARowIndex].Offset, 8);
        except
          LBytes := nil;
        end;
        AText := FormatBytes('hex', LBytes, FXrefs[ARowIndex].Offset);
      end;
  end;
end;

procedure TfrmHex.XrefActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FXrefs)) then
    NavigateTo(FXrefs[AIndex].Offset, 4, True);
end;

// who refers to a place: calls, jumps, rip-relative operands in the code, pointers to its address anywhere (candidates: bytes that look like references)
procedure TfrmHex.ShowXrefsTo(const AOffset: Int64);
var
  LData: TBytes;
  LSpans: THexSpans;
  I, N: Integer;
  LVa: UInt64;
  LRva: UInt64;
  LSection: string;
  LParts: THexRegions;
begin
  if (AOffset < 0) or (AOffset >= HexEditor.DataLength) then
    Exit;
  if HexEditor.DataLength > Int64(256) * 1024 * 1024 then
  begin
    Notify('The file is too long for the search of references (256 MB at most)', nnsWarning, 5000);
    Exit;
  end;
  LData := HexEditor.ReadAllBytes;
  SetLength(LSpans, 0);
  LVa := 0;
  if FPeModel <> nil then
  begin
    for I := 0 to High(FPeModel.Sections) do
      if (FPeModel.Sections[I].Characteristics and ($20000000 or $00000020)) <> 0 then
      begin
        SetLength(LSpans, Length(LSpans) + 1);
        LSpans[High(LSpans)].Start := FPeModel.Sections[I].RawPointer;
        LSpans[High(LSpans)].Length := FPeModel.Sections[I].RawSize;
      end;
    if OffsetToRva(AOffset, LRva, LSection) then
      LVa := FPeModel.ImageBase + LRva;
  end
  else
  begin
    SetLength(LSpans, 1);
    LSpans[0].Start := 0;
    LSpans[0].Length := Length(LData);
    if FIsMemory then
      LVa := AddressOf(AOffset);
  end;
  FXrefTarget := AOffset;
  FXrefs := FindXrefs(LData, AOffset, LVa, FIs64, LSpans, 5000);
  FXrefList.ItemCount := Length(FXrefs);
  FXrefList.RefreshData;
  N := Min(Length(FXrefs), 500);
  SetLength(LParts, N);
  for I := 0 to N - 1 do
    LParts[I] := MakeRegion(FXrefs[I].Offset, Min(Int64(5), HexEditor.DataLength - FXrefs[I].Offset), 'ref to 0x' + IntToHex(AOffset, 1), 'xref', imtAccent, imlRight, imsRectangle,
      'a reference to 0x' + IntToHex(AOffset, 1));
  ReplaceExtra('xref', LParts);
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FXrefSheet;
  Notify(Format('%d places may refer to 0x%x%s', [Length(FXrefs), AOffset, IfThen(LVa <> 0, Format(' (address 0x%x)', [LVa]), '')]), nnsInfo, 5000);
end;

procedure TfrmHex.CmdXrefs(Sender: TObject);
begin
  if HexEditor.HasSelection then
    ShowXrefsTo(HexEditor.SelectionStart)
  else
    ShowXrefsTo(Max(Int64(0), HexEditor.CursorPosition));
end;

procedure TfrmHex.StringMenuXrefs(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := StringList.SelectedIndex;
  if (LRow >= 0) and (LRow < FStringView.Count) then
    ShowXrefsTo(FStrings[FStringView[LRow]].Offset);
end;

procedure TfrmHex.BookmarkMenuXrefs(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := BookmarkList.SelectedIndex;
  if (LRow >= 0) and (LRow < Length(FBookmarks)) then
    ShowXrefsTo(FBookmarks[LRow].Offset);
end;

{ ---------------------------------------------------------------- YARA }

function TfrmHex.EnsureYara(out ANote: string): Boolean;
begin
  ANote := '';
  if FYara = nil then
    FYara := TYaraSession.Create;
  if FYara.Loaded then
    Exit(True);
  if FYaraFolder = '' then
    FYaraFolder := DefaultYaraFolder;
  Result := FYara.Load(FYaraFolder, ANote);
end;

procedure TfrmHex.CmdYaraFolderSet(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LNote: string;
begin
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Title := 'The folder with the YARA rules (*.yar, *.yara)';
    LDialog.Options := [fdoPickFolders, fdoPathMustExist];
    if FYaraFolder <> '' then
      LDialog.DefaultFolder := FYaraFolder;
    if not LDialog.Execute then
      Exit;
    FYaraFolder := LDialog.FileName;
  finally
    LDialog.Free;
  end;
  if FYara = nil then
    FYara := TYaraSession.Create;
  if FYara.Load(FYaraFolder, LNote) then
    Notify(Format('%d rule files loaded from %s%s', [FYara.FilesLoaded, FYaraFolder, IfThen(FYara.FilesSkipped > 0, Format(' (%d with errors skipped)', [FYara.FilesSkipped]), '')]), nnsSuccess, 5000)
  else
    Notify(LNote, nnsWarning, 8000);
end;

// The rules of the YARA folder on the selection (or on the whole file): the matching strings become parts of the colour map, the report is on the Statistics tab
procedure TfrmHex.CmdYaraScan(Sender: TObject);
var
  LNote, LWhat: string;
  LBytes: TBytes;
  LBase: Int64;
  LMatches: TArray<TYaraMatch>;
  I, K, N: Integer;
  LParts: THexRegions;
  LNames: string;
begin
  if not EnsureYara(LNote) then
  begin
    Notify(LNote, nnsWarning, 8000);
    Exit;
  end;
  if HasSelection then
  begin
    LBytes := SelectionBytes;
    LBase := HexEditor.SelectionStart;
    LWhat := 'the selection';
  end
  else
  begin
    if HexEditor.DataLength > Int64(512) * 1024 * 1024 then
    begin
      Notify('The file is too long for a scan (512 MB at most); select a part', nnsWarning, 6000);
      Exit;
    end;
    LBytes := HexEditor.ReadAllBytes;
    LBase := 0;
    LWhat := 'the file';
  end;
  try
    LMatches := FYara.Scan(LBytes);
  except
    on E: Exception do
    begin
      Notify('The scan failed: ' + E.Message, nnsError, 8000);
      Exit;
    end;
  end;
  N := 0;
  for I := 0 to High(LMatches) do
    Inc(N, Length(LMatches[I].Strings));
  SetLength(LParts, Min(N, 5000));
  N := 0;
  LNames := '';
  for I := 0 to High(LMatches) do
  begin
    if I < 5 then
      LNames := LNames + IfThen(LNames <> '', ', ', '') + LMatches[I].RuleName;
    for K := 0 to High(LMatches[I].Strings) do
      if N < Length(LParts) then
      begin
        LParts[N] := MakeRegion(LBase + LMatches[I].Strings[K].Offset, Max(1, LMatches[I].Strings[K].Length), LMatches[I].RuleName + ' ' + LMatches[I].Strings[K].Identifier, 'yara',
          imtError, imlRight, imsRectangle, 'YARA rule ' + LMatches[I].RuleName + ', string ' + LMatches[I].Strings[K].Identifier);
        Inc(N);
      end;
  end;
  ReplaceExtra('yara', LParts);
  FStatLines.Text := YaraReportText(FTitle, LMatches, FYara.FilesLoaded);
  FStatList.ItemCount := FStatLines.Count;
  FStatList.RefreshData;
  FStatMadeAt := FRevision;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FStatSheet;
  if Length(LMatches) = 0 then
    Notify(Format('No rule matches %s (%d rule files)', [LWhat, FYara.FilesLoaded]), nnsInfo, 5000)
  else
    Notify(Format('%d rules match %s: %s%s (the strings are parts of the colour map)', [Length(LMatches), LWhat, LNames, IfThen(Length(LMatches) > 5, ' ...', '')]), nnsWarning, 9000);
end;

// every file of a folder against the rules (in a thread); the files with a match are the hits, the names of the rules are what they were found as
procedure TfrmHex.CmdYaraCorpus(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LFolder, LNote: string;
  LJob: TFolderJob;
  LRef: IInterface;
  LSession: TYaraSession;
begin
  if (FFolderJob <> nil) and FFolderJob.Running then
  begin
    Notify('A search in a folder is still running (Search > Stop the search in the folder)', nnsWarning, 5000);
    Exit;
  end;
  if not EnsureYara(LNote) then
  begin
    Notify(LNote, nnsWarning, 8000);
    Exit;
  end;
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Title := 'The folder to scan with the YARA rules (with its subfolders)';
    LDialog.Options := [fdoPickFolders, fdoPathMustExist];
    if not LDialog.Execute then
      Exit;
    LFolder := LDialog.FileName;
  finally
    LDialog.Free;
  end;
  LSession := FYara;
  FFolderQuery := 'YARA';
  LJob := TFolderJob.Create;
  LRef := LJob;
  FFolderJob := LJob;
  FFolderRef := LRef;
  LJob.Running := True;
  Notify('Scanning ' + LFolder + ' with ' + IntToStr(FYara.FilesLoaded) + ' rule files ...', nnsInfo, 4000);
  TThread.CreateAnonymousThread(
    procedure
    var
      LFiles: TArray<string>;
      LHits: TFolderHits;
      LStats: TFolderSearchStats;
      LBytes: TBytes;
      LMatches: TArray<TYaraMatch>;
      LFinish, LProgress: TThreadProcedure;
      I, K, LIndex: Integer;
      LNames: string;
      LFirst: Int64;
      LShown: string;
    begin
      LStats := Default(TFolderSearchStats);
      SetLength(LHits, 0);
      try
        LFiles := TDirectory.GetFiles(LFolder, '*', TSearchOption.soAllDirectories);
      except
        SetLength(LFiles, 0);
      end;
      for I := 0 to High(LFiles) do
      begin
        if LJob.Cancel or not LJob.Alive then
        begin
          LStats.Cancelled := True;
          Break;
        end;
        if (I mod 100 = 0) and (I > 0) then
        begin
          LShown := LFiles[I];
          LIndex := I;
          LProgress := procedure
            begin
              if LJob.Alive then
                InfoLabel.Caption := Format('YARA: %d files, now %s', [LIndex, LShown]);
            end;
          TThread.Queue(nil, LProgress);
        end;
        try
          if TFile.GetSize(LFiles[I]) > Int64(256) * 1024 * 1024 then
          begin
            Inc(LStats.FilesSkipped);
            Continue;
          end;
          LBytes := TFile.ReadAllBytes(LFiles[I]);
          LMatches := LSession.Scan(LBytes);
          Inc(LStats.FilesSearched);
          Inc(LStats.BytesSearched, Length(LBytes));
          if Length(LMatches) > 0 then
          begin
            LNames := '';
            for K := 0 to High(LMatches) do
              LNames := LNames + IfThen(LNames <> '', ', ', '') + LMatches[K].RuleName;
            LFirst := 0;
            if (Length(LMatches[0].Strings) > 0) then
              LFirst := LMatches[0].Strings[0].Offset;
            if Length(LHits) >= 20000 then
            begin
              LStats.Truncated := True;
              Break;
            end;
            SetLength(LHits, Length(LHits) + 1);
            LHits[High(LHits)].FileName := LFiles[I];
            LHits[High(LHits)].Offset := LFirst;
            LHits[High(LHits)].Name := LNames;
          end;
        except
          Inc(LStats.FilesSkipped);
        end;
      end;
      LStats.HitsFound := Length(LHits);
      LFinish := procedure
        begin
          LJob.Running := False;
          if LJob.Alive then
            FolderDone(LHits, LStats);
          if LRef <> nil then
            LRef := nil;
        end;
      TThread.Queue(nil, LFinish);
    end).Start;
end;

{ ---------------------------------------------------------------- search in the open windows, a folder as a list of files }

procedure TfrmHex.CmdSearchWindows(Sender: TObject);
var
  LMasks: TByteMasks;
  LError: string;
  LHits: TFolderHits;
  LStats: TFolderSearchStats;
  I, LWindows: Integer;
  LForm: TfrmHex;
  LBytes: TBytes;
begin
  FFolderQuery := Trim(FFindBox.Text);
  if FFolderQuery = '' then
  begin
    FFindPanel.Visible := True;
    FFindBox.SetFocus;
    Notify('Type what to look for in the find bar first', nnsInfo, 4000);
    Exit;
  end;
  if not QueryMasks(FFolderQuery, LMasks, LError) then
  begin
    Notify(LError, nnsWarning, 8000);
    Exit;
  end;
  LStats := Default(TFolderSearchStats);
  SetLength(LHits, 0);
  LWindows := 0;
  for I := 0 to Screen.FormCount - 1 do
    if Screen.Forms[I] is TfrmHex then
    begin
      LForm := TfrmHex(Screen.Forms[I]);
      if (LForm.HexEditor.DataLength = 0) or (LForm.HexEditor.DataLength > Int64(256) * 1024 * 1024) then
        Continue;
      LBytes := LForm.HexEditor.ReadAllBytes;
      Inc(LWindows);
      // the name carries the handle of the window, so that a double click finds it
      if not SearchBytesForMasks(LBytes, LMasks, 20000, 'window:' + IntToStr(LForm.Handle) + ':' + LForm.FTitle, LHits, LStats) then
        Break;
    end;
  FolderDone(LHits, LStats);
  Notify(Format('%d places in %d open windows', [Length(LHits), LWindows]), nnsInfo, 5000);
end;

// all files of a folder (with the subfolders) as a list in the Folder tab: a double click opens one
procedure TfrmHex.CmdOpenFolder(Sender: TObject);
var
  LDialog: TFileOpenDialog;
  LFiles: TArray<string>;
  LHits: TFolderHits;
  LStats: TFolderSearchStats;
  I, N: Integer;
begin
  LDialog := TFileOpenDialog.Create(Self);
  try
    LDialog.Title := 'A folder: its files are listed in the Folder tab';
    LDialog.Options := [fdoPickFolders, fdoPathMustExist];
    if not LDialog.Execute then
      Exit;
    try
      LFiles := TDirectory.GetFiles(LDialog.FileName, '*', TSearchOption.soAllDirectories);
    except
      on E: Exception do
      begin
        Notify('The folder cannot be read: ' + E.Message, nnsError, 6000);
        Exit;
      end;
    end;
  finally
    LDialog.Free;
  end;
  TArray.Sort<string>(LFiles);
  N := Min(Length(LFiles), 20000);
  SetLength(LHits, N);
  for I := 0 to N - 1 do
  begin
    LHits[I].FileName := LFiles[I];
    LHits[I].Offset := 0;
    try
      LHits[I].Name := Format('%s bytes', [FormatFloat('#,##0', TFile.GetSize(LFiles[I]))]);
    except
      LHits[I].Name := '?';
    end;
  end;
  FFolderQuery := '';
  LStats := Default(TFolderSearchStats);
  LStats.FilesSearched := N;
  LStats.Truncated := Length(LFiles) > N;
  LStats.HitsFound := N;
  FolderDone(LHits, LStats);
end;

{ ---------------------------------------------------------------- projects }

function TfrmHex.ProjectJson: string;
var
  LRoot, LItem: TJSONObject;
  LMarks, LPanes, LHidden: TJSONArray;
  LBookmarks: TArray<THexBookmark>;
  I: Integer;
begin
  LRoot := TJSONObject.Create;
  try
    LRoot.AddPair('format', 'nativelens-hex-project');
    LRoot.AddPair('version', TJSONNumber.Create(1));
    LRoot.AddPair('file', FFile);
    LRoot.AddPair('cursor', TJSONNumber.Create(Max(Int64(0), HexEditor.CursorPosition)));
    LRoot.AddPair('bytesPerRow', TJSONNumber.Create(FBytesPerRow));
    LRoot.AddPair('bigEndian', TJSONBool.Create(FValueBig));
    LRoot.AddPair('readOnly', TJSONBool.Create(FReadOnly));
    LMarks := TJSONArray.Create;
    LBookmarks := HexEditor.Bookmarks.Values;
    for I := 0 to High(LBookmarks) do
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('offset', TJSONNumber.Create(LBookmarks[I].Offset));
      LItem.AddPair('name', LBookmarks[I].Name);
      LMarks.AddElement(LItem);
    end;
    LRoot.AddPair('bookmarks', LMarks);
    // the parts that were named (as the JSON of the parts)
    LRoot.AddPair('notes', LensRegionsJson(HexToLensRegions(FUserRegions), FFile, FLength));
    LPanes := TJSONArray.Create;
    for I := 0 to FVizPanes.Count - 1 do
      LPanes.Add(FVizPanes[I].ModeBox.ItemIndex);
    LRoot.AddPair('pictures', LPanes);
    LHidden := TJSONArray.Create;
    for I := 0 to FHiddenKinds.Count - 1 do
      LHidden.Add(FHiddenKinds[I]);
    LRoot.AddPair('hiddenKinds', LHidden);
    Result := LRoot.Format(2);
  finally
    LRoot.Free;
  end;
end;

procedure TfrmHex.CmdProjectSave(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  if FFile = '' then
  begin
    Notify('A project belongs to a file: save the bytes as a file first', nnsInfo, 5000);
    Exit;
  end;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save the project (file, bookmarks, names, pictures, view)';
    LDialog.Filter := 'NativeLens hex project (*.nlhex)|*.nlhex';
    LDialog.DefaultExt := 'nlhex';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFile), '') + '.nlhex';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    TFile.WriteAllText(LDialog.FileName, ProjectJson, TEncoding.UTF8);
    Notify('Project written to ' + LDialog.FileName, nnsSuccess, 4000);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdProjectLoad(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Open a project';
    LDialog.Filter := 'NativeLens hex project (*.nlhex)|*.nlhex|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      LoadProjectFile(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

// The file of the project is opened here (when the window is empty) or in a window of its own; bookmarks, names, pictures and the view come back
function TfrmHex.LoadProjectFile(const APath: string): Boolean;
var
  LRoot: TJSONValue;
  LTarget: TfrmHex;
  LFile, LNotes, LError: string;
  LArray: TJSONArray;
  LItem: TJSONValue;
  LBookmark: THexBookmark;
  LRegions: TLensRegions;
  LCursor: Int64;
  LNumber: Integer;
  LName: string;
  LOffset: Int64;
  I: Integer;
begin
  Result := False;
  try
    if TFile.GetSize(APath) > 32 * 1024 * 1024 then
    begin
      Notify('A project is no file of this size', nnsWarning, 5000);
      Exit;
    end;
    LRoot := TJSONObject.ParseJSONValue(TFile.ReadAllText(APath, TEncoding.UTF8));
  except
    on E: Exception do
    begin
      Notify('Cannot read the project: ' + E.Message, nnsError, 6000);
      Exit;
    end;
  end;
  try
    if (LRoot = nil) or not LRoot.TryGetValue<string>('file', LFile) or (LFile = '') then
    begin
      Notify('This is no hex project (no file in it)', nnsWarning, 5000);
      Exit;
    end;
    if not FileExists(LFile) then
    begin
      Notify('The file of the project is gone: ' + LFile, nnsWarning, 8000);
      Exit;
    end;
    if (HexEditor.DataLength = 0) and not FIsMemory then
    begin
      if not OpenFile(LFile) then
      begin
        Notify('Cannot open ' + LFile, nnsError, 6000);
        Exit;
      end;
      LTarget := Self;
    end
    else
      LTarget := ShowHexFileWindow(LFile, 0, FIs64);
    if LTarget = nil then
      Exit;
    if LRoot.TryGetValue<Integer>('bytesPerRow', LNumber) then
      LTarget.ApplyBytesPerRow(LNumber);
    LRoot.TryGetValue<Boolean>('bigEndian', LTarget.FValueBig);
    if LRoot.TryGetValue<TJSONArray>('bookmarks', LArray) then
      for LItem in LArray do
        if LItem.TryGetValue<Int64>('offset', LOffset) and LItem.TryGetValue<string>('name', LName) and (LOffset >= 0) and (LOffset < LTarget.HexEditor.DataLength) then
        begin
          LBookmark := THexBookmark.Create;
          LBookmark.Offset := LOffset;
          LBookmark.Name := LName;
          LBookmark.Color := ThemeColor(255, 60, 140, 235);
          LBookmark.HasColor := True;
          LTarget.HexEditor.Bookmarks.Add(LBookmark);
        end;
    LTarget.RefreshBookmarks;
    if LRoot.TryGetValue<string>('notes', LNotes) and LensRegionsFromJson(LNotes, LRegions, LError) and (Length(LRegions) > 0) then
    begin
      LTarget.FUserRegions := LensToHexRegions(LRegions);
      LTarget.ApplyRegions;
    end;
    if LRoot.TryGetValue<TJSONArray>('hiddenKinds', LArray) then
    begin
      LTarget.FHiddenKinds.Clear;
      for LItem in LArray do
        LTarget.FHiddenKinds.Add(LItem.Value);
      LTarget.ApplyRegions;
    end;
    if LRoot.TryGetValue<TJSONArray>('pictures', LArray) then
      for I := 0 to Min(LArray.Count, LTarget.FVizPanes.Count) - 1 do
        if LArray.Items[I].TryGetValue<Integer>(LNumber) and (LNumber >= 0) and (LNumber <= High(VizModeNames)) then
          LTarget.FVizPanes[I].ModeBox.ItemIndex := LNumber;
    if LRoot.TryGetValue<Int64>('cursor', LCursor) then
      LTarget.NavigateTo(LCursor, 0, False);
    LTarget.Notify('Project ' + ExtractFileName(APath) + ' opened', nnsSuccess, 3000);
    Result := True;
  finally
    LRoot.Free;
  end;
end;

{ ---------------------------------------------------------------- scripts }

function TfrmHex.ScriptsFolder: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'scripts' + PathDelim;
end;

// the title of a script: "# NL: Title" or "// NL: Title" in its first lines, else the name of the file
function TfrmHex.ScriptTitle(const APath: string): string;
var
  LLines: TStringList;
  I, P: Integer;
begin
  Result := ChangeFileExt(ExtractFileName(APath), '');
  LLines := TStringList.Create;
  try
    try
      LLines.LoadFromFile(APath);
    except
      Exit;
    end;
    for I := 0 to Min(5, LLines.Count - 1) do
    begin
      P := Pos('NL:', LLines[I]);
      if P > 0 then
        Exit(Trim(Copy(LLines[I], P + 3, MaxInt)));
    end;
  finally
    LLines.Free;
  end;
end;

// Where the files of a script run go: paths.temp of settings.json, else the temporary folder of Windows
function ScriptTempFolder: string;
begin
  Result := TempFolder;
end;

function TfrmHex.ScriptList: TArray<string>;
var
  LFiles: TArray<string>;
  I, N: Integer;
begin
  SetLength(Result, 0);
  if not DirectoryExists(ScriptsFolder) then
    Exit;
  try
    LFiles := TDirectory.GetFiles(ScriptsFolder, '*');
  except
    Exit;
  end;
  SetLength(Result, Length(LFiles));
  N := 0;
  for I := 0 to High(LFiles) do
    if MatchText(LowerCase(ExtractFileExt(LFiles[I])), ['.py', '.ps1', '.bat', '.cmd']) then
    begin
      Result[N] := LFiles[I];
      Inc(N);
    end;
  SetLength(Result, N);
  TArray.Sort<string>(Result);
end;

// A script gets the selection (or all bytes) as a file and writes a file with the result: it runs as you with your rights, so it asks before it runs. The arguments are the input file and
// the output file; the environment says NL_OFFSET, NL_LENGTH, NL_FILE and NL_CURSOR. What the script prints is shown, the output file opens as bytes.
type
  // the records of the Windows API for a job that kills its processes when the job is closed (written out here, so that they do not depend on the version of the units)
  TNlJobBasicLimits = record
    PerProcessUserTimeLimit: Int64;
    PerJobUserTimeLimit: Int64;
    LimitFlags: Cardinal;
    MinimumWorkingSetSize: NativeUInt;
    MaximumWorkingSetSize: NativeUInt;
    ActiveProcessLimit: Cardinal;
    Affinity: NativeUInt;
    PriorityClass: Cardinal;
    SchedulingClass: Cardinal;
  end;
  TNlIoCounters = record
    Counts: array[0..5] of UInt64;
  end;
  TNlJobExtendedLimits = record
    Basic: TNlJobBasicLimits;
    Io: TNlIoCounters;
    ProcessMemoryLimit: NativeUInt;
    JobMemoryLimit: NativeUInt;
    PeakProcessMemoryUsed: NativeUInt;
    PeakJobMemoryUsed: NativeUInt;
  end;

function NlSetJobInformation(AJob: THandle; AInfoClass: Cardinal; AInfo: Pointer; ASize: Cardinal): LongBool; stdcall; external 'kernel32.dll' name 'SetInformationJobObject';

// a job object that ends all its processes when its handle is closed; 0 if there is none
function NlCreateKillJob: THandle;
var
  LLimits: TNlJobExtendedLimits;
begin
  Result := CreateJobObject(nil, nil);
  if Result = 0 then
    Exit;
  FillChar(LLimits, SizeOf(LLimits), 0);
  LLimits.Basic.LimitFlags := $2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
  if not NlSetJobInformation(Result, 9, @LLimits, SizeOf(LLimits)) then // JobObjectExtendedLimitInformation
  begin
    CloseHandle(Result);
    Result := 0;
  end;
end;

procedure TfrmHex.RunScript(const APath: string);
var
  LBytes: TBytes;
  LBase: Int64;
  LDir, LIn, LOut, LLog, LExt, LCommand, LParameters, LLogText: string;
  LInfo: TShellExecuteInfo;
  LWait, LStartTick: Cardinal;
  LResult: TBytes;
  LJob: THandle;
  LJobOk: Boolean;
  LProcessId: Cardinal;
  LKill: TShellExecuteInfo;
  LStream: TFileStream;
  LLogBytes: TBytes;
  LPollTick: Cardinal;
begin
  if FScriptRunning then
  begin
    Notify('A script is already running', nnsWarning, 3000);
    Exit;
  end;
  if not FileExists(APath) then
  begin
    Notify('The script is gone: ' + APath, nnsWarning, 5000);
    Exit;
  end;
  if HexEditor.HasSelection then
  begin
    LBytes := SelectionBytes;
    LBase := HexEditor.SelectionStart;
  end
  else
  begin
    if HexEditor.DataLength > Int64(64) * 1024 * 1024 then
    begin
      Notify('Select a part: a script gets 64 MB at most', nnsWarning, 5000);
      Exit;
    end;
    LBytes := HexEditor.ReadAllBytes;
    LBase := 0;
  end;
  if LensMessageDlg(Format('Run the script %s on %d bytes?' + sLineBreak + sLineBreak + 'It runs as you, with your rights.', [ExtractFileName(APath), Length(LBytes)]), mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  LDir := IncludeTrailingPathDelimiter(ScriptTempFolder) + 'nativelens-script-' + IntToStr(GetTickCount) + PathDelim;
  ForceDirectories(LDir);
  LIn := LDir + 'in.bin';
  LOut := LDir + 'out.bin';
  LLog := LDir + 'log.txt';
  try
    TFile.WriteAllBytes(LIn, LBytes);
    SetEnvironmentVariable('NL_INPUT', PChar(LIn));
    SetEnvironmentVariable('NL_OUTPUT', PChar(LOut));
    SetEnvironmentVariable('NL_OFFSET', PChar(IntToStr(LBase)));
    SetEnvironmentVariable('NL_LENGTH', PChar(IntToStr(Length(LBytes))));
    SetEnvironmentVariable('NL_FILE', PChar(FFile));
    SetEnvironmentVariable('NL_CURSOR', PChar(IntToStr(Max(Int64(0), HexEditor.CursorPosition))));
    LExt := LowerCase(ExtractFileExt(APath));
    if LExt = '.py' then
      LParameters := Format('/c ""python" "%s" "%s" "%s" > "%s" 2>&1"', [APath, LIn, LOut, LLog])
    else if LExt = '.ps1' then
      LParameters := Format('/c "powershell -NoProfile -ExecutionPolicy Bypass -File "%s" "%s" "%s" > "%s" 2>&1"', [APath, LIn, LOut, LLog])
    else
      LParameters := Format('/c ""%s" "%s" "%s" > "%s" 2>&1"', [APath, LIn, LOut, LLog]);
    LCommand := 'cmd.exe';
    FillChar(LInfo, SizeOf(LInfo), 0);
    LInfo.cbSize := SizeOf(LInfo);
    LInfo.fMask := SEE_MASK_NOCLOSEPROCESS;
    LInfo.lpFile := PChar(LCommand);
    LInfo.lpParameters := PChar(LParameters);
    LInfo.nShow := SW_HIDE;
    if not ShellExecuteEx(@LInfo) then
    begin
      Notify('The script could not be started', nnsError, 5000);
      Exit;
    end;
    // the script and everything it starts end together (when the window is closed or the time is over): a job that kills its processes with it
    LJob := NlCreateKillJob;
    LJobOk := (LJob <> 0) and AssignProcessToJobObject(LJob, LInfo.hProcess);
    LProcessId := GetProcessId(LInfo.hProcess);
    Notify('Running ' + ExtractFileName(APath) + ' ...', nnsInfo, 3000);
    LStartTick := GetTickCount;
    // While the script runs the window cannot be used (no key, no click can start anything in the middle of the run); the messages are only handled so that the window
    // is drawn and does not look dead.
    FScriptRunning := True;
    Enabled := False;
    Screen.Cursor := crHourGlass;
    try
      repeat
        LWait := WaitForSingleObject(LInfo.hProcess, 100);
        LPollTick := GetTickCount;
        Application.ProcessMessages;
      until (LWait <> WAIT_TIMEOUT) or (LPollTick - LStartTick > 120000);
    finally
      Screen.Cursor := crDefault;
      Enabled := True;
      FScriptRunning := False;
    end;
    FScriptNote := Format('process %d, job %s, wait result %d, after %d ms', [LProcessId, BoolToStr(LJobOk, True), LWait, GetTickCount - LStartTick]);
    if LWait = WAIT_TIMEOUT then
    begin
      // The tree below the process is ended first by the system tool (while the parents are still alive it finds the children; programs that start through an app alias, like
      // the Python of the store, are not in the job of their parent), then the job and the process itself
      FillChar(LKill, SizeOf(LKill), 0);
      LKill.cbSize := SizeOf(LKill);
      LKill.fMask := SEE_MASK_NOCLOSEPROCESS;
      LKill.lpFile := 'taskkill.exe';
      LKill.lpParameters := PChar('/PID ' + IntToStr(LProcessId) + ' /T /F');
      LKill.nShow := SW_HIDE;
      if ShellExecuteEx(@LKill) then
      begin
        WaitForSingleObject(LKill.hProcess, 8000);
        CloseHandle(LKill.hProcess);
      end;
      if LJobOk then
        TerminateJobObject(LJob, 1);
      TerminateProcess(LInfo.hProcess, 1);
      Notify('The script ran longer than 2 minutes and was stopped', nnsWarning, 6000);
    end;
    CloseHandle(LInfo.hProcess);
    if LJob <> 0 then
      CloseHandle(LJob);
    LLogText := '';
    if FileExists(LLog) then
      try
        // only the start of the log is read (a script may write a lot)
        LStream := TFileStream.Create(LLog, fmOpenRead or fmShareDenyNone);
        try
          SetLength(LLogBytes, Min(LStream.Size, Int64(1000)));
          if Length(LLogBytes) > 0 then
            LStream.ReadBuffer(LLogBytes[0], Length(LLogBytes));
        finally
          LStream.Free;
        end;
        LLogText := Trim(TEncoding.UTF8.GetString(LLogBytes));
        if Length(LLogText) > 400 then
          LLogText := Copy(LLogText, 1, 400) + ' ...';
      except
        LLogText := '';
      end;
    if FileExists(LOut) and (TFile.GetSize(LOut) > Int64(256) * 1024 * 1024) then
    begin
      Notify(Format('%s wrote %d bytes: a result of more than 256 MB is not loaded', [ExtractFileName(APath), TFile.GetSize(LOut)]), nnsWarning, 9000);
      FLastScript := APath;
    end
    else if FileExists(LOut) and (TFile.GetSize(LOut) > 0) then
    begin
      LResult := TFile.ReadAllBytes(LOut);
      ShowHexBytesWindow(LResult, 'Result of ' + ExtractFileName(APath), 0, FIs64);
      Notify(Format('%s: %d bytes%s', [ExtractFileName(APath), Length(LResult), IfThen(LLogText <> '', ' - ' + LLogText, '')]), nnsSuccess, 6000);
    end
    else
      Notify(Format('%s wrote no output file%s', [ExtractFileName(APath), IfThen(LLogText <> '', ': ' + LLogText, '')]), nnsInfo, 9000);
    FLastScript := APath;
  finally
    SetEnvironmentVariable('NL_INPUT', nil);
    SetEnvironmentVariable('NL_OUTPUT', nil);
    SetEnvironmentVariable('NL_OFFSET', nil);
    SetEnvironmentVariable('NL_LENGTH', nil);
    SetEnvironmentVariable('NL_FILE', nil);
    SetEnvironmentVariable('NL_CURSOR', nil);
    try
      TDirectory.Delete(LDir, True);
    except
      // the temporary folder stays when it is in use
    end;
  end;
end;

procedure TfrmHex.CmdScriptRun(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  ForceDirectories(ScriptsFolder);
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Run a script on the selection (or on all bytes)';
    LDialog.InitialDir := ScriptsFolder;
    LDialog.Filter := 'Scripts (*.py;*.ps1;*.bat;*.cmd)|*.py;*.ps1;*.bat;*.cmd|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      RunScript(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdScriptAgain(Sender: TObject);
begin
  if FLastScript = '' then
    CmdScriptRun(nil)
  else
    RunScript(FLastScript);
end;

// Writes the example scripts that are not in the folder yet (a script that is there is never replaced); returns how many were written
function TfrmHex.WriteScriptExamples: Integer;
var
  LExample: TScriptExample;
  LName: string;
begin
  Result := 0;
  ForceDirectories(ScriptsFolder);
  for LExample in ScriptExamples do
  begin
    LName := ScriptsFolder + LExample.FileName;
    if FileExists(LName) then
      Continue;
    TFile.WriteAllText(LName, LExample.Text, TEncoding.UTF8);
    Inc(Result);
  end;
end;

procedure TfrmHex.CmdScriptFolder(Sender: TObject);
begin
  ForceDirectories(ScriptsFolder);
  // examples when the folder has no script yet
  if Length(ScriptList) = 0 then
    WriteScriptExamples;
  ShellExecute(0, 'open', PChar(ScriptsFolder), nil, nil, SW_SHOWNORMAL);
end;

procedure TfrmHex.CmdScriptExamples(Sender: TObject);
var
  LCount: Integer;
begin
  LCount := WriteScriptExamples;
  Notify(Format('%d example script(s) added to %s (scripts that are there are kept)', [LCount, ScriptsFolder]), nnsInfo, 5000);
end;

// the scripts of the folder are items of the context menu (filled when the menu opens)
procedure TfrmHex.HexMenuPopup(Sender: TObject);
var
  LScripts: TArray<string>;
  LItem: TMenuItem;
  I: Integer;
begin
  if FScriptGroup = nil then
    Exit;
  FScriptGroup.Clear;
  LScripts := ScriptList;
  for I := 0 to High(LScripts) do
  begin
    LItem := TMenuItem.Create(FHexMenu);
    LItem.Caption := ScriptTitle(LScripts[I]);
    LItem.Hint := LScripts[I];
    LItem.OnClick := ScriptMenuClick;
    FScriptGroup.Add(LItem);
  end;
  if Length(LScripts) > 0 then
  begin
    LItem := TMenuItem.Create(FHexMenu);
    LItem.Caption := '-';
    FScriptGroup.Add(LItem);
  end;
  LItem := TMenuItem.Create(FHexMenu);
  LItem.Caption := 'Open the scripts folder';
  LItem.OnClick := CmdScriptFolder;
  FScriptGroup.Add(LItem);
end;

procedure TfrmHex.ScriptMenuClick(Sender: TObject);
begin
  RunScript((Sender as TMenuItem).Hint);
end;

// bytes were changed: what was found from the old bytes (functions, references, anomalies) is old; the next use looks again
procedure TfrmHex.ModifiedChangedHex(Sender: TObject);
begin
  DocumentChanged;
end;

// The bytes changed (an edit, a paste, a delete, an undo or a redo): the count goes up, and what was found out from the old bytes is dropped at once or made again soon. The
// PE structure, the parts, the strings and the picture are made again when nobody types for a moment (or at once when something asks for them: EnsureAnalysis).
procedure TfrmHex.DocumentChanged;
begin
  Inc(FRevision);
  FLength := HexEditor.DataLength;
  FFuncReady := False;
  SetLength(FFuncStarts, 0);
  SetLength(FXrefs, 0);
  SetLength(FAnomalies, 0);
  SetLength(FHits, 0);
  if FXrefList <> nil then
  begin
    FXrefList.ItemCount := 0;
    FXrefList.RefreshData;
  end;
  if FAnomalyList <> nil then
  begin
    FAnomalyList.ItemCount := 0;
    FAnomalyList.RefreshData;
  end;
  if FRefreshTimer <> nil then
  begin
    FRefreshTimer.Enabled := False;
    FRefreshTimer.Enabled := True;
  end;
end;

// Bytes were put in or taken out: what is kept at offsets (the bookmarks, the notes, the parts, the last change, the structure) follows its bytes.
procedure TfrmHex.RangeChanged(Sender: TObject; const AOffset, ADelta: Int64);
var
  LMarks: TArray<THexBookmark>;
  LNew: THexBookmark;
  LPlace: Int64;
  I, N: Integer;

  procedure ShiftList(var AList: THexRegions);
  var
    K, M: Integer;
    LOut: THexRegions;
  begin
    M := 0;
    SetLength(LOut, Length(AList));
    for K := 0 to High(AList) do
      if ShiftRange(AList[K].Start, AList[K].Length, AOffset, ADelta) then
      begin
        LOut[M] := AList[K];
        Inc(M);
      end;
    SetLength(LOut, M);
    AList := LOut;
  end;

begin
  ShiftList(FUserRegions);
  ShiftList(FExtraRegions);
  if FLastEdit >= 0 then
    if not ShiftPlace(FLastEdit, AOffset, ADelta) then
      FLastEdit := -1;
  if FStructAppliedName <> '' then
    if not ShiftPlace(FStructAppliedOffset, AOffset, ADelta) then
      FStructAppliedName := '';
  // the bookmarks are re-made at their new places (the manager is keyed by the offset)
  if HexEditor.Bookmarks.Count > 0 then
  begin
    LMarks := HexEditor.Bookmarks.Values;
    FLoadingBookmarks := True;
    try
      N := Length(LMarks);
      // copies first: Clear frees the old ones
      SetLength(LMarks, N);
      for I := 0 to N - 1 do
      begin
        LNew := THexBookmark.Create;
        LNew.Offset := LMarks[I].Offset;
        LNew.Name := LMarks[I].Name;
        LNew.Color := LMarks[I].Color;
        LNew.HasColor := LMarks[I].HasColor;
        LMarks[I] := LNew;
      end;
      HexEditor.Bookmarks.Clear;
      for I := 0 to N - 1 do
      begin
        LPlace := LMarks[I].Offset;
        if ShiftPlace(LPlace, AOffset, ADelta) then
        begin
          LMarks[I].Offset := LPlace;
          HexEditor.Bookmarks.Add(LMarks[I]);
        end
        else
          LMarks[I].Free;
      end;
    finally
      FLoadingBookmarks := False;
    end;
    RefreshBookmarks;
  end;
end;

procedure TfrmHex.RefreshTick(Sender: TObject);
begin
  FRefreshTimer.Enabled := False;
  EnsureAnalysis;
end;

// The analysis is made again for the bytes as they are now, when the count of the changes has moved on
procedure TfrmHex.EnsureAnalysis;
var
  I, N: Integer;
  LKeep: THexRegions;
  LBytes: TBytes;
  LError: string;
begin
  if FAnalysisRevision = FRevision then
    Exit;
  if FRefreshTimer <> nil then
    FRefreshTimer.Enabled := False;
  BuildAnalysis;
  // the parts that were made from the old bytes are dropped (functions, anomalies, references, YARA hits, entropy, differences); the parts that come from outside stay
  N := 0;
  SetLength(LKeep, Length(FExtraRegions));
  for I := 0 to High(FExtraRegions) do
    if (FExtraRegions[I].Kind <> 'function') and (FExtraRegions[I].Kind <> 'anomaly') and (FExtraRegions[I].Kind <> 'xref') and (FExtraRegions[I].Kind <> 'yara') and
      (FExtraRegions[I].Kind <> 'entropy') and (FExtraRegions[I].Kind <> 'diff') then
    begin
      LKeep[N] := FExtraRegions[I];
      Inc(N);
    end;
  SetLength(LKeep, N);
  FExtraRegions := LKeep;
  ApplyRegions;
  RebuildStrings;
  // the structure that was laid over the bytes is read again at its place
  if (FStructAppliedName <> '') and (FStructAppliedOffset >= 0) and (FStructAppliedOffset < HexEditor.DataLength) then
  begin
    LBytes := ReadBytes(FStructAppliedOffset, Min(StructSize(FStructDefs, FStructAppliedName), 1024 * 1024));
    if ApplyStruct(FStructDefs, FStructAppliedName, LBytes, 0, FStructAppliedOffset, FStructFields, LError) then
    begin
      FStructList.ItemCount := Length(FStructFields);
      FStructList.RefreshData;
    end;
  end;
  UpdateValues;
  RedoDisasm;
  if (FHistorySheet <> nil) and (BottomTabs.ActivePage = FHistorySheet) then
    RefreshHistory;
  // the statistics and the hashes were made from the old bytes: a first line says so (the command has to be run again: it may be for a selection that is gone)
  if (FStatLines.Count > 0) and (FStatMadeAt < FRevision) and (Pos('OUTDATED', FStatLines[0]) <> 1) then
  begin
    FStatLines.Insert(0, 'OUTDATED' + #9 + 'the bytes were changed after this was made: run the command again');
    FStatList.ItemCount := FStatLines.Count;
    FStatList.RefreshData;
  end;
  // the pictures are drawn again when they are in view
  if BottomTabs.Visible and (BottomTabs.ActivePage = FVizSheet) and (FVizPanes.Count > 0) then
    VizRedrawClick(nil);
  FAnalysisRevision := FRevision;
end;

// A script runs: the window may not be closed meanwhile
procedure TfrmHex.FormCloseQuery(Sender: TObject; var CanClose: Boolean);
begin
  if FSearching then
  begin
    CanClose := False;
    Exit;
  end;
  if FScriptRunning then
  begin
    CanClose := False;
    Notify('A script is running: wait for it', nnsWarning, 3000);
    Exit;
  end;
  // changed bytes are not thrown away without asking
  if IsModified then
  begin
    case LensMessageDlg(Format('The bytes of %s were changed and not saved. Save them before the window is closed?', [IfThen(FFile <> '', ExtractFileName(FFile), FTitle)]),
      mtConfirmation, [mbYes, mbNo, mbCancel], 0) of
      mrYes:
        try
          FDocument.Save;
        except
          on E: Exception do
          begin
            CanClose := False;
            Notify('Cannot save: ' + E.Message + ' - the window stays open', nnsError, 9000);
          end;
        end;
      mrNo:
        ;
    else
      CanClose := False;
    end;
  end;
end;

{ ---------------------------------------------------------------- history of the changes, text column, similar bytes, sessions }

procedure TfrmHex.BuildHistoryTab;
var
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Titles: array[0..4] of string = ('#', 'What', 'Offset (when it was made)', 'Bytes', 'State');
  Widths: array[0..4] of Integer = (60, 160, 200, 220, 160);
begin
  FHistorySheet := TTabSheet.Create(BottomTabs);
  FHistorySheet.PageControl := BottomTabs;
  FHistorySheet.Caption := 'History';
  FHistoryList := TThemedVirtualList.Create(FHistorySheet);
  FHistoryList.Parent := FHistorySheet;
  FHistoryList.Align := alClient;
  for I := 0 to High(Titles) do
  begin
    LColumn := FHistoryList.Columns.Add;
    LColumn.HeaderText := Titles[I];
    LColumn.Width := Widths[I];
    LColumn.Sortable := False;
    LColumn.Tag := I;
  end;
  FHistoryList.OnGetItem := HistoryItem;
  FHistoryList.OnGetCellText := HistoryText;
  FHistoryList.OnItemActivate := HistoryActivate;
end;

procedure TfrmHex.HistoryItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.ImageIndex := -1;
  // what was taken back is grey
  AItem.Enabled := (AIndex < 0) or (AIndex >= Length(FHistoryRows)) or not FHistoryRows[AIndex].Undone;
end;

procedure TfrmHex.HistoryText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LRow: THexUndoInfo;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FHistoryRows)) then
    Exit;
  LRow := FHistoryRows[ARowIndex];
  case AColumn.Tag of
    0: AText := IntToStr(ARowIndex + 1);
    1:
      begin
        case LRow.Kind of
          ekOverwrite: AText := 'Overwritten';
          ekInsert: AText := 'Inserted';
          ekDelete: AText := 'Deleted';
          ekReplace: AText := 'Replaced';
        end;
        if LRow.GroupId <> 0 then
          AText := AText + ' (group ' + IntToStr(LRow.GroupId) + ')';
      end;
    2: AText := '0x' + IntToHex(LRow.Offset, 1);
    3:
      case LRow.Kind of
        ekInsert: AText := IntToStr(LRow.NewLength);
        ekDelete: AText := IntToStr(LRow.OldLength);
        ekOverwrite: AText := IntToStr(LRow.NewLength);
      else
        AText := IntToStr(LRow.OldLength) + ' became ' + IntToStr(LRow.NewLength);
      end;
    4: if LRow.Undone then AText := 'taken back' else AText := 'done';
  end;
end;

procedure TfrmHex.HistoryActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= Length(FHistoryRows)) then
    Exit;
  // the offset is the one of the time of the change: later changes before it may have moved the bytes
  NavigateTo(Min(FHistoryRows[AIndex].Offset, Max(Int64(0), HexEditor.DataLength - 1)), Max(Int64(1), Max(FHistoryRows[AIndex].NewLength, FHistoryRows[AIndex].OldLength)), True);
end;

procedure TfrmHex.RefreshHistory;
begin
  FHistoryRows := HexEditor.UndoSummary;
  FHistoryList.ItemCount := Length(FHistoryRows);
  FHistoryList.RefreshData;
  FHistorySheet.Caption := Format('History (%d)', [Length(FHistoryRows)]);
end;

// the history is read when its tab comes up (and again after every change while it is up)
procedure TfrmHex.BottomTabsChanged(Sender: TObject);
begin
  if BottomTabs.ActivePage = FHistorySheet then
    RefreshHistory;
end;

procedure TfrmHex.CmdHistory(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FHistorySheet;
  RefreshHistory;
end;

// the text column: a menu of the encodings, the chosen one is ticked and remembered
procedure TfrmHex.ApplyTextColumn(const AName: string; const ANotify: Boolean);
begin
  HexEditor.TextColumnEncoding := AName;
  FTextColumnName := HexEditor.TextColumnEncoding;
  FTextTableFile := '';
  FitDocks;
  if ANotify then
    Notify('The text column shows ' + HexTextColumnTitle(FTextColumnName), nnsInfo, 2500);
end;

procedure TfrmHex.CmdTextEncoding(Sender: TObject);
var
  LNames: TArray<string>;
  LItem: TMenuItem;
  I: Integer;
begin
  if FEncodingMenu = nil then
    FEncodingMenu := TThemedPopupMenu.Create(Self);
  FEncodingMenu.Items.Clear;
  LNames := HexTextColumnNames;
  for I := 0 to High(LNames) do
  begin
    LItem := TMenuItem.Create(FEncodingMenu);
    LItem.Caption := HexTextColumnTitle(LNames[I]);
    LItem.Tag := I;
    LItem.Checked := (FTextTableFile = '') and SameText(LNames[I], FTextColumnName);
    LItem.OnClick := EncodingMenuClick;
    FEncodingMenu.Items.Add(LItem);
  end;
  LItem := TMenuItem.Create(FEncodingMenu);
  LItem.Caption := '-';
  FEncodingMenu.Items.Add(LItem);
  LItem := TMenuItem.Create(FEncodingMenu);
  if FTextTableFile = '' then
    LItem.Caption := 'Table from a file...'
  else
    LItem.Caption := 'Table: ' + ExtractFileName(FTextTableFile) + ' (another one...)';
  LItem.Checked := FTextTableFile <> '';
  LItem.OnClick := TextTableClick;
  FEncodingMenu.Items.Add(LItem);
  FEncodingMenu.Popup(Mouse.CursorPos.X, Mouse.CursorPos.Y);
end;

procedure TfrmHex.EncodingMenuClick(Sender: TObject);
var
  LNames: TArray<string>;
  LIndex: Integer;
begin
  LNames := HexTextColumnNames;
  LIndex := (Sender as TMenuItem).Tag;
  if (LIndex >= 0) and (LIndex <= High(LNames)) then
    ApplyTextColumn(LNames[LIndex], True);
end;

// The bytes from AStart on, one piece after the other, with the progress window. False: the person stopped it.
function TfrmHex.ReadPieces(const ATitle: string; const AStart, ALength: Int64; const APiece: TProc<TBytes>): Boolean;
const
  Piece = 4 * 1024 * 1024;
var
  LProgress: TLensProgress;
  LDone: Int64;
  LData: TBytes;
begin
  Result := True;
  LProgress := TLensProgress.Create(Self, ATitle, ALength);
  FSearching := True;
  FPiecesStop := False;
  try
    LDone := 0;
    while LDone < ALength do
    begin
      LData := HexEditor.ReadBytes(AStart + LDone, Integer(Min(Int64(Piece), ALength - LDone)));
      if Length(LData) = 0 then
        raise EReadError.CreateFmt('The bytes at 0x%x cannot be read', [AStart + LDone]);
      APiece(LData);
      if FPiecesStop then
      begin
        FPiecesStop := False;
        Exit(True);
      end;
      Inc(LDone, Length(LData));
      if not LProgress.Step(LDone, -1) then
        Exit(False);
    end;
  finally
    FSearching := False;
    LProgress.Free;
  end;
end;

function TfrmHex.DiffReadOwn(const AOffset: Int64; const ACount: Integer): TBytes;
begin
  Result := nil;
  if AOffset < HexEditor.DataLength then
    Result := HexEditor.ReadBytes(AOffset, Integer(Min(Int64(ACount), HexEditor.DataLength - AOffset)));
end;

function TfrmHex.DiffReadOther(const AOffset: Int64; const ACount: Integer): TBytes;
begin
  Result := nil;
  if AOffset >= FDiffStream.Size then
    Exit;
  SetLength(Result, Integer(Min(Int64(ACount), FDiffStream.Size - AOffset)));
  FDiffStream.Position := AOffset;
  FDiffStream.ReadBuffer(Result[0], Length(Result));
end;

// A search of the editor over all bytes, one block after the other, with the progress window. A place belongs to the block that it starts in. False: stopped by the person
// (AHits then has what was found up to there). A search that cannot be run shows why and returns True with no places.
function TfrmHex.SearchBlocks(const ATitle: string; const AQuery: THexSearchQuery; const ALongest: Integer; const AHits: TList<THexHit>; const AName: TFunc<THexSearchMatch, string>): Boolean;
const
  Block = 4 * 1024 * 1024;
  MaxHits = 20000;
var
  LProgress: TLensProgress;
  LResults: TObjectList<THexSearchMatch>;
  LPos, LLength: Int64;
  LHit: THexHit;
  I: Integer;
begin
  Result := True;
  if FSearching then
    Exit;
  LLength := HexEditor.DataLength;
  LProgress := TLensProgress.Create(Self, ATitle, LLength);
  FSearching := True;
  try
    LPos := 0;
    while (LPos < LLength) and (AHits.Count < MaxHits) do
    begin
      AQuery.StartOffset := LPos;
      AQuery.EndOffset := Min(LLength, LPos + Block + ALongest - 1);
      try
        LResults := HexEditor.SearchWithProvider('Native', AQuery);
      except
        on E: Exception do
        begin
          Notify('The search cannot be run: ' + E.Message, nnsWarning, 6000);
          Exit;
        end;
      end;
      try
        for I := 0 to LResults.Count - 1 do
          if (AHits.Count < MaxHits) and (LResults[I].Offset < LPos + Block) then
          begin
            LHit.Offset := LResults[I].Offset;
            LHit.Length := LResults[I].Length;
            LHit.Kind := AName(LResults[I]);
            AHits.Add(LHit);
          end;
      finally
        LResults.Free;
      end;
      Inc(LPos, Block);
      if not LProgress.Step(Min(LPos, LLength), AHits.Count) then
        Exit(False);
    end;
  finally
    FSearching := False;
    LProgress.Free;
  end;
end;

// Places that hold the bytes of the selection (or of the hex bytes that are typed) except for a few bytes. The results come into the list of the Search tab like the
// results of a search.
procedure TfrmHex.CmdFindSimilar(Sender: TObject);
const
  MaxHits = 20000;
var
  LPattern: TBytes;
  LText, LDistance: string;
  LMax: Integer;
  LQuery: THexSearchQuery;
  LHits: TList<THexHit>;
begin
  if HexEditor.HasSelection and (HexEditor.SelectionLength >= 2) and (HexEditor.SelectionLength <= 4096) then
    LPattern := SelectionBytes
  else
  begin
    LText := '';
    if not LensInputQuery('Find similar bytes', 'The bytes to look for (hex, for example 48 8B 05 10 20), or select them in the view first:', LText) then
      Exit;
    if not BytesOfHexText(LText, LPattern) or (Length(LPattern) < 2) then
    begin
      Notify('At least two hex bytes are needed (for example 48 8B)', nnsWarning, 5000);
      Exit;
    end;
  end;
  LDistance := '2';
  if not LensInputQuery('Find similar bytes', Format('How many of the %d bytes may be different (0 to %d)?', [Length(LPattern), Max(1, Length(LPattern) div 2)]), LDistance) then
    Exit;
  LMax := StrToIntDef(Trim(LDistance), -1);
  if (LMax < 0) or (LMax > Length(LPattern)) then
  begin
    Notify('Type a number from 0 to ' + IntToStr(Length(LPattern)), nnsWarning, 4000);
    Exit;
  end;
  LQuery := THexSearchQuery.Create;
  LHits := TList<THexHit>.Create;
  try
    LQuery.Mode := hsmApproximate;
    LQuery.RawBytes := LPattern;
    LQuery.MaxHammingDistance := LMax;
    LQuery.MaxResults := 0;
    if not SearchBlocks('Searching for similar bytes', LQuery, Length(LPattern), LHits,
      function(AMatch: THexSearchMatch): string
      begin
        Result := Format('similar (%d different)', [AMatch.HammingDistance]);
      end) then
      Notify('The search was stopped: the list has what was found up to there', nnsInfo, 4000);
    FHits := LHits.ToArray;
  finally
    LHits.Free;
    LQuery.Free;
  end;
  FSearchList.ItemCount := Length(FHits);
  FSearchList.RefreshData;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FSearchSheet;
  FSearchSheet.Caption := Format('Search (%d)', [Length(FHits)]);
  if Length(FHits) = 0 then
    Notify(Format('No place with at most %d different bytes', [LMax]), nnsInfo, 4000)
  else
  begin
    Notify(Format('%d places with at most %d different bytes%s', [Length(FHits), LMax, IfThen(Length(FHits) >= MaxHits, ' (the first 20000)', '')]), nnsSuccess, 5000);
    FSearchList.SelectedIndex := 0;
    HitActivate(FSearchList, 0);
  end;
end;

// How the bytes are shown (the editor keeps working on bytes in every form)
const
  DataFormatTitles: array[THexDataFormat] of string = ('Hex', 'HexII (zero blank, text as .A)', 'Binary', 'Decimal', '32 bit floating point', '64 bit floating point');

procedure TfrmHex.ApplyDataFormat(const AFormat: THexDataFormat);
begin
  HexEditor.Options.DataFormat := AFormat;
  FitDocks;
end;

procedure TfrmHex.CmdDataFormat(Sender: TObject);
var
  LFormat: THexDataFormat;
  LItem: TMenuItem;
begin
  if FDataMenu = nil then
    FDataMenu := TThemedPopupMenu.Create(Self);
  FDataMenu.Items.Clear;
  for LFormat := Low(THexDataFormat) to High(THexDataFormat) do
  begin
    LItem := TMenuItem.Create(FDataMenu);
    LItem.Caption := DataFormatTitles[LFormat];
    LItem.Tag := Ord(LFormat);
    LItem.Checked := HexEditor.Options.DataFormat = LFormat;
    LItem.OnClick := DataFormatClick;
    FDataMenu.Items.Add(LItem);
  end;
  FDataMenu.Popup(Mouse.CursorPos.X, Mouse.CursorPos.Y);
end;

procedure TfrmHex.DataFormatClick(Sender: TObject);
begin
  ApplyDataFormat(THexDataFormat((Sender as TMenuItem).Tag));
  Notify('The bytes are shown as ' + DataFormatTitles[HexEditor.Options.DataFormat], nnsInfo, 2500);
end;

// Rules of the editor that colour the digits and the text by the kind of the byte
procedure TfrmHex.ApplyByteClasses;

  procedure Add(const AMinimum, AMaximum: Byte; const AColor: Cardinal);
  var
    LRule: THexByteColorRule;
  begin
    LRule := HexEditor.Options.ColorRules.Add;
    LRule.Minimum := AMinimum;
    LRule.Maximum := AMaximum;
    LRule.Foreground := AColor;
    LRule.UseForeground := True;
    LRule.Apply;
  end;

begin
  HexEditor.Options.ColorRules.Clear;
  if not FByteClasses then
    Exit;
  Add($00, $00, $FF808080);
  Add($01, $1F, $FFE0904A);
  Add($20, $7E, $FF78C878);
  Add($7F, $FE, $FF68A0E8);
  Add($FF, $FF, $FFE86868);
end;

procedure TfrmHex.CmdByteClasses(Sender: TObject);
begin
  FByteClasses := not FByteClasses;
  ApplyByteClasses;
end;

// An own character table: a text file with lines like 41=X (the byte in hex, then what the text column shows)
function TfrmHex.LoadTextTable(const APath: string; const ANotify: Boolean): Boolean;
var
  LColumn: THexTextColumn;
begin
  Result := False;
  try
    LColumn := HexTextTableFromText(ChangeFileExt(ExtractFileName(APath), ''), TFile.ReadAllText(APath, TEncoding.UTF8));
    HexEditor.SetCustomTextTable(LColumn.Name, LColumn.Table);
  except
    on E: Exception do
    begin
      Notify('The table cannot be used: ' + E.Message, nnsWarning, 7000);
      Exit;
    end;
  end;
  FTextColumnName := LColumn.Name;
  FTextTableFile := APath;
  FitDocks;
  if ANotify then
    Notify('The text column shows the table ' + ExtractFileName(APath), nnsInfo, 3000);
  Result := True;
end;

procedure TfrmHex.TextTableClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'A character table (lines like 41=X)';
    LDialog.Filter := 'Table files (*.tbl;*.txt)|*.tbl;*.txt|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      LoadTextTable(LDialog.FileName, True);
  finally
    LDialog.Free;
  end;
end;

// Numbers in a range: the search of the editor reads every place as the type and compares
procedure TfrmHex.CmdFindNumber(Sender: TObject);
const
  // in the order of THexNumericType
  ShortNames: array[THexNumericType] of string = ('i8', 'u8', 'i16', 'u16', 'i24', 'u24', 'i32', 'u32', 'i48', 'u48', 'i64', 'u64', 'f32', 'f64');
  MaxHits = 20000;
var
  LValues: array[0..4] of string;
  LType, LEach: THexNumericType;
  LKnown, LBig: Boolean;
  LQuery: THexSearchQuery;
  LHits: TList<THexHit>;
  LAlign: Integer;
begin
  LValues[0] := 'u32';
  LValues[1] := '0';
  LValues[2] := '100';
  LValues[3] := '1';
  if FValueBig then
    LValues[4] := 'big'
  else
    LValues[4] := 'little';
  if not LensInputQuery('Find numbers in a range', ['Type: i8 u8 i16 u16 i24 u24 i32 u32 i48 u48 i64 u64 f32 f64', 'From', 'To', 'Only at offsets that are a multiple of', 'Byte order: little or big'], LValues) then
    Exit;
  LKnown := False;
  LType := hntUInt32;
  for LEach := Low(THexNumericType) to High(THexNumericType) do
    if SameText(Trim(LValues[0]), ShortNames[LEach]) or SameText(Trim(LValues[0]), HexNumericName(LEach)) then
    begin
      LType := LEach;
      LKnown := True;
    end;
  LAlign := StrToIntDef(Trim(LValues[3]), 0);
  if not LKnown or (LAlign < 1) then
  begin
    Notify('Check the type (for example u32 or f64) and the multiple (1 or more)', nnsWarning, 5000);
    Exit;
  end;
  LBig := SameText(Trim(LValues[4]), 'big');
  LHits := TList<THexHit>.Create;
  LQuery := THexSearchQuery.Create;
  try
    LQuery.Mode := hsmNumericRange;
    LQuery.NumericType := LType;
    LQuery.MinimumValue := Trim(LValues[1]);
    LQuery.MaximumValue := Trim(LValues[2]);
    LQuery.BigEndian := LBig;
    LQuery.Alignment := LAlign;
    LQuery.MaxResults := MaxHits;
    if not SearchBlocks('Searching for numbers', LQuery, HexNumericSize(LType), LHits,
      function(AMatch: THexSearchMatch): string
      var
        LNumber: THexNumericValue;
      begin
        Result := HexNumericName(LType);
        if HexReadNumber(HexEditor.DataSource, AMatch.Offset, LType, LBig, LNumber) then
          Result := Result + ' = ' + HexNumberText(LNumber, LType);
      end) then
      Notify('The search was stopped: the list has what was found up to there', nnsInfo, 4000);
    FHits := LHits.ToArray;
  finally
    LQuery.Free;
    LHits.Free;
  end;
  FSearchList.ItemCount := Length(FHits);
  FSearchList.RefreshData;
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FSearchSheet;
  FSearchSheet.Caption := Format('Search (%d)', [Length(FHits)]);
  if Length(FHits) = 0 then
    Notify('No number in this range', nnsInfo, 4000)
  else
  begin
    Notify(Format('%d numbers found%s', [Length(FHits), IfThen(Length(FHits) >= MaxHits, ' (the first 20000)', '')]), nnsSuccess, 5000);
    FSearchList.SelectedIndex := 0;
    HitActivate(FSearchList, 0);
  end;
end;

// The session: the file with the changes that are not saved, the undo history, the bookmarks, the selection and the view, in one file (the project of NativeLens keeps the
// names and the pictures, but not the changes)
procedure TfrmHex.CmdSessionSave(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  if (FDocument = nil) or (FFile = '') then
  begin
    Notify('A session belongs to a file: open a file first', nnsInfo, 5000);
    Exit;
  end;
  LDialog := TLensSaveDialog.Create(Self);
  try
    LDialog.Title := 'Save the session (the file with the changes, the undo history, bookmarks and view)';
    LDialog.Filter := 'Hex session (*.nlsession)|*.nlsession';
    LDialog.DefaultExt := 'nlsession';
    LDialog.FileName := ChangeFileExt(ExtractFileName(FFile), '') + '.nlsession';
    LDialog.Options := [ofOverwritePrompt, ofPathMustExist, ofEnableSizing];
    if not LDialog.Execute then
      Exit;
    try
      HexEditor.SaveSession(LDialog.FileName);
      Notify('Session written to ' + LDialog.FileName, nnsSuccess, 4000);
    except
      on E: Exception do
        Notify('The session could not be written: ' + E.Message, nnsError, 7000);
    end;
  finally
    LDialog.Free;
  end;
end;

procedure TfrmHex.CmdSessionOpen(Sender: TObject);
var
  LDialog: TLensOpenDialog;
begin
  LDialog := TLensOpenDialog.Create(Self);
  try
    LDialog.Title := 'Open a session';
    LDialog.Filter := 'Hex session (*.nlsession)|*.nlsession|All files|*.*';
    LDialog.Options := [ofFileMustExist, ofPathMustExist, ofEnableSizing];
    if LDialog.Execute then
      LoadSessionFile(LDialog.FileName);
  finally
    LDialog.Free;
  end;
end;

// The session comes into this window (the changes of the window that were not saved are asked about first); the view is the view of the session, the names and parts that
// belong to the file are read as when the file is opened.
function TfrmHex.LoadSessionFile(const APath: string): Boolean;
var
  LSession: THexSessionData;
  LMarks: TArray<THexSessionBookmark>;
  LBookmark: THexBookmark;
  LObject: TObject;
  I: Integer;
  LFileState: TSessionFileState;
  LReason: string;
begin
  Result := False;
  try
    LSession := THexSessionSerializer.FromJson(TFile.ReadAllText(APath, TEncoding.UTF8));
  except
    on E: Exception do
    begin
      Notify('This is not a session file: ' + E.Message, nnsError, 7000);
      Exit;
    end;
  end;
  try
    if (LSession.OriginalFilePath = '') or not FileExists(LSession.OriginalFilePath) then
    begin
      Notify('The file of the session is not there: ' + LSession.OriginalFilePath, nnsWarning, 7000);
      Exit;
    end;
    if IsModified and (LensMessageDlg('The bytes were changed and not saved. Open the session and drop these changes?', mtConfirmation, [mbYes, mbNo], 0) <> mrYes) then
      Exit;
    // the changes of the session lie on the bytes of the file as it was: on other bytes they would give a mixture that must not be saved by mistake
    LFileState := LSession.CheckOriginalFile(LReason);
    if (LFileState = sfChanged) and (LensMessageDlg(Format('%s was changed after the session was written: %s.' + sLineBreak + sLineBreak +
      'The changes of the session would be laid over other bytes, and saving would write a mixture of old and new content.' + sLineBreak + sLineBreak + 'Open the session anyway?',
      [ExtractFileName(LSession.OriginalFilePath), LReason]), mtWarning, [mbYes, mbNo], 0, mbNo) <> mrYes) then
    begin
      Notify('The session was not opened: the file is not the one it was made for', nnsWarning, 7000);
      Exit;
    end;
    LMarks := Copy(LSession.Bookmarks);
    try
      HexEditor.RestoreSessionData(LSession);
    except
      on E: Exception do
      begin
        Notify('The session cannot be used: ' + E.Message, nnsError, 8000);
        Exit;
      end;
    end;
    LObject := HexEditor.DataSource as TObject;
    if LObject is THexDocument then
      FDocument := THexDocument(LObject);
    FDocKeep := HexEditor.DataSource;
    FIsMemory := False;
    FUnreadable := nil;
    FStructAppliedName := '';
    FFile := LSession.OriginalFilePath;
    FTitle := ExtractFileName(FFile);
    FLength := HexEditor.DataLength;
    Caption := 'Hex - ' + FTitle;
    AfterLoad;
    // the bookmarks of the session are the ones that count
    FLoadingBookmarks := True;
    try
      HexEditor.Bookmarks.Clear;
      for I := 0 to High(LMarks) do
      begin
        LBookmark := THexBookmark.Create;
        LBookmark.Offset := LMarks[I].Offset;
        LBookmark.Name := LMarks[I].Name;
        LBookmark.Color := LMarks[I].Color;
        LBookmark.HasColor := LMarks[I].HasColor;
        HexEditor.Bookmarks.Add(LBookmark);
      end;
    finally
      FLoadingBookmarks := False;
    end;
    RefreshBookmarks;
    NoteRecent(FFile);
    if BottomTabs.ActivePage = FHistorySheet then
      RefreshHistory;
    if LFileState = sfChanged then
      Notify('Session opened on a CHANGED file (' + LReason + '): do not save before you have checked the bytes', nnsWarning, 12000)
    else if (LFileState = sfUnknown) and IsModified then
      Notify('Session opened (with the changes that were not saved); it has no fingerprint of the file, so it was not checked that the file is the same', nnsWarning, 9000)
    else
      Notify('Session opened: ' + ExtractFileName(FFile) + IfThen(IsModified, ' (with the changes that were not saved)', ''), nnsSuccess, 5000);
    Result := True;
  finally
    LSession.Free;
  end;
end;

{ ---------------------------------------------------------------- hexdump with disassembly }

function HtmlEscape(const AText: string): string;
begin
  Result := StringReplace(StringReplace(StringReplace(AText, '&', '&amp;', [rfReplaceAll]), '<', '&lt;', [rfReplaceAll]), '>', '&gt;', [rfReplaceAll]);
end;

// The selected bytes disassembled as lines (address, bytes, instruction), as plain text or as an HTML page; the addresses are the addresses of this view (a PE file: file offsets plus the
// base of the window). ACount: the number of instructions.
function TfrmHex.DisasmCopyText(const AHtml: Boolean; out ACount: Integer): string;
var
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
  LDisasm: IDisassembler;
  LBase: UInt64;
  B: TStringBuilder;
  I, J: Integer;
  LHex, LText, LMnemonic, LRest: string;
  P: Integer;
begin
  Result := '';
  ACount := 0;
  LBytes := SelectionBytes;
  if Length(LBytes) = 0 then
    Exit;
  if Length(LBytes) > 256 * 1024 then
  begin
    SetLength(LBytes, 256 * 1024);
    Notify('Only the first 256 KB of the selection are disassembled', nnsInfo, 3000);
  end;
  LBase := AddressOf(HexEditor.SelectionStart);
  LDisasm := CreateDisassembler;
  LLines := LDisasm.Disassemble(LBytes, LBase, FIs64, 20000);
  ACount := Length(LLines);
  B := TStringBuilder.Create;
  try
    if AHtml then
    begin
      B.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>').Append(HtmlEscape(FTitle)).Append('</title><style>');
      B.Append('body{background:#14161a;color:#d8dde6;font:13px Consolas,monospace}pre{margin:12px}.a{color:#7f8aa0}.b{color:#6f7a90}.m{color:#8ec1ff;font-weight:bold}.d{color:#ffb86b}');
      B.Append('a{color:#ffb86b;text-decoration:none}</style></head><body><pre>').AppendLine;
    end;
    for I := 0 to High(LLines) do
    begin
      LHex := '';
      for J := 0 to High(LLines[I].Bytes) do
        LHex := LHex + IntToHex(LLines[I].Bytes[J], 2) + ' ';
      LText := LLines[I].Text;
      if not AHtml then
        B.Append(Format('%.8X  %-30s  %s', [LLines[I].Address, Trim(LHex), LText])).AppendLine
      else
      begin
        // the instruction: the word first, then what follows (a jump target becomes a link to its line)
        P := Pos(' ', LText);
        if P > 0 then
        begin
          LMnemonic := Copy(LText, 1, P - 1);
          LRest := Copy(LText, P + 1, MaxInt);
        end
        else
        begin
          LMnemonic := LText;
          LRest := '';
        end;
        B.Append('<span class="a" id="a').Append(IntToHex(LLines[I].Address, 1)).Append('">').Append(IntToHex(LLines[I].Address, 8)).Append('</span>  ');
        B.Append('<span class="b">').Append(HtmlEscape(Format('%-30s', [Trim(LHex)]))).Append('</span>  ');
        B.Append('<span class="m">').Append(HtmlEscape(LMnemonic)).Append('</span> ');
        if LLines[I].HasTarget then
          B.Append('<a href="#a').Append(IntToHex(LLines[I].Target, 1)).Append('">').Append(HtmlEscape(LRest)).Append('</a>')
        else
          B.Append(HtmlEscape(LRest));
        B.AppendLine;
      end;
    end;
    if AHtml then
      B.Append('</pre></body></html>');
    Result := B.ToString;
  finally
    B.Free;
  end;
end;

procedure TfrmHex.CmdCopyDisasm(Sender: TObject);
var
  LCount: Integer;
  LText: string;
begin
  try
    LText := DisasmCopyText(False, LCount);
  except
    on E: Exception do
    begin
      Notify('The disassembler is not available: ' + E.Message, nnsWarning, 6000);
      Exit;
    end;
  end;
  if LText = '' then
    Exit;
  Clipboard.AsText := LText;
  Notify(Format('%d instructions copied (address, bytes, instruction)', [LCount]), nnsSuccess, 3000);
end;

procedure TfrmHex.CmdCopyDisasmHtml(Sender: TObject);
var
  LCount: Integer;
  LText: string;
begin
  try
    LText := DisasmCopyText(True, LCount);
  except
    on E: Exception do
    begin
      Notify('The disassembler is not available: ' + E.Message, nnsWarning, 6000);
      Exit;
    end;
  end;
  if LText = '' then
    Exit;
  Clipboard.AsText := LText;
  Notify(Format('%d instructions copied as an HTML page (paste it into a .html file)', [LCount]), nnsSuccess, 4000);
end;

{ ---------------------------------------------------------------- the text viewer }

procedure TfrmHex.BuildTextTab;
var
  LTop: TThemedPanel;
  LColumn: TThemedVirtualListColumn;
  I: Integer;
const
  Codecs: array[0..9] of string = ('Auto (find it)', 'ASCII', 'UTF-8', 'UTF-16 LE', 'UTF-16 BE', 'IBM CP437', 'CP850', 'CP866', 'Windows-1252', 'Latin-1 (ISO 8859-1)');
begin
  FTextSheet := TTabSheet.Create(BottomTabs);
  FTextSheet.PageControl := BottomTabs;
  FTextSheet.Caption := 'Text';
  LTop := TThemedPanel.Create(FTextSheet);
  LTop.Parent := FTextSheet;
  LTop.Align := alTop;
  LTop.Height := 36;
  FTextCodec := TThemedComboBox.Create(LTop);
  FTextCodec.Parent := LTop;
  FTextCodec.SetBounds(8, 6, 220, 24);
  for I := 0 to High(Codecs) do
    FTextCodec.Items.Add(Codecs[I]);
  FTextCodec.ItemIndex := 0;
  FTextCodec.OnChange := TextChanged;
  FTextList := TThemedVirtualList.Create(FTextSheet);
  FTextList.Parent := FTextSheet;
  FTextList.Align := alClient;
  FTextList.Font.Name := 'Consolas';
  LColumn := FTextList.Columns.Add;
  LColumn.HeaderText := 'The selection (or 64 KB from the cursor) as text';
  LColumn.Width := 900;
  LColumn.Sortable := False;
  LColumn.Tag := 0;
  FTextList.OnGetItem := TextItem;
  FTextList.OnGetCellText := TextCell;
  HexEditor.OnSelectionChange := SelectionChangedText;
end;

procedure TfrmHex.TextItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.TextCell(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
begin
  if (ARowIndex >= 0) and (ARowIndex < FTextLines.Count) then
    AText := FTextLines[ARowIndex];
end;

procedure TfrmHex.TextChanged(Sender: TObject);
begin
  TextRefresh;
end;

procedure TfrmHex.SelectionChangedText(Sender: TObject);
begin
  if (BottomTabs <> nil) and BottomTabs.Visible and (BottomTabs.ActivePage = FTextSheet) then
    TextRefresh;
end;

function TfrmHex.DecodeText(const ABytes: TBytes; const ACodec: string): string;
var
  LEncoding: TEncoding;
  I: Integer;
begin
  if ACodec = 'ASCII' then
  begin
    SetLength(Result, Length(ABytes));
    for I := 0 to High(ABytes) do
      if ABytes[I] < 128 then
        Result[I + 1] := Char(ABytes[I])
      else
        Result[I + 1] := '?';
    Exit;
  end;
  LEncoding := nil;
  try
    if ACodec = 'UTF-8' then
      Result := TEncoding.UTF8.GetString(ABytes)
    else if ACodec = 'UTF-16 LE' then
      Result := TEncoding.Unicode.GetString(ABytes)
    else if ACodec = 'UTF-16 BE' then
      Result := TEncoding.BigEndianUnicode.GetString(ABytes)
    else
    begin
      if ACodec = 'IBM CP437' then
        LEncoding := TEncoding.GetEncoding(437)
      else if ACodec = 'CP850' then
        LEncoding := TEncoding.GetEncoding(850)
      else if ACodec = 'CP866' then
        LEncoding := TEncoding.GetEncoding(866)
      else if ACodec = 'Windows-1252' then
        LEncoding := TEncoding.GetEncoding(1252)
      else
        LEncoding := TEncoding.GetEncoding(28591);
      try
        Result := LEncoding.GetString(ABytes);
      finally
        LEncoding.Free;
      end;
    end;
  except
    on E: Exception do
      Result := '(this code page is not available: ' + E.Message + ')';
  end;
end;

procedure TfrmHex.TextRefresh;
var
  LBytes: TBytes;
  LCodec, LText, LFound: string;
  LBom: Boolean;
  LWhat: string;
  I: Integer;
begin
  if (FTextCodec = nil) or (HexEditor.DataLength = 0) then
    Exit;
  if HexEditor.HasSelection then
  begin
    LBytes := ReadBytes(HexEditor.SelectionStart, Integer(Min(HexEditor.SelectionLength, Int64(1024 * 1024))));
    LWhat := Format('the selection at 0x%x', [HexEditor.SelectionStart]);
  end
  else
  begin
    LBytes := ReadBytes(Max(Int64(0), HexEditor.CursorPosition), 64 * 1024);
    LWhat := Format('64 KB from 0x%x', [Max(Int64(0), HexEditor.CursorPosition)]);
  end;
  LCodec := FTextCodec.Text;
  LFound := '';
  if (FTextCodec.ItemIndex <= 0) then
  begin
    LFound := DetectTextEncoding(LBytes, LBom);
    LCodec := LFound;
    if LCodec = TextBinary then
      LCodec := 'Windows-1252';
    if LCodec = TextAnsi then
      LCodec := 'Windows-1252';
  end;
  LText := DecodeText(LBytes, LCodec);
  // no zero bytes in the lines (they cut text), the line breaks of the bytes divide the lines
  for I := 1 to Length(LText) do
    if LText[I] = #0 then
      LText[I] := '.';
  LText := StringReplace(LText, #13#10, #10, [rfReplaceAll]);
  LText := StringReplace(LText, #13, #10, [rfReplaceAll]);
  FTextLines.Text := StringReplace(LText, #10, sLineBreak, [rfReplaceAll]);
  if (FTextLines.Count > 100000) then
    while FTextLines.Count > 100000 do
      FTextLines.Delete(FTextLines.Count - 1);
  FTextList.ItemCount := FTextLines.Count;
  FTextList.RefreshData;
  FTextSheet.Caption := 'Text';
  if LFound <> '' then
    Notify(Format('%s: %s%s', [LWhat, LFound, IfThen(LBom, ' (byte order mark)', '')]), nnsInfo, 3000);
end;

procedure TfrmHex.CmdTextView(Sender: TObject);
begin
  BottomTabs.Visible := True;
  HexSplitter.Visible := True;
  BottomTabs.ActivePage := FTextSheet;
  TextRefresh;
end;

// The docks (inspector at the right, parts at the left, tabs at the bottom): shown or not and how wide, kept for the next window (hex-window.ini next to the layout file)
// The splitters sit between the docks and the hex view: a splitter next to a dock is placed by its Left, and a new control starts at 0 (the splitter of the parts was then
// at the far left, in front of the dock)
procedure TfrmHex.FixDockOrder;
begin
  FLeftDock.Left := 0;
  FLeftSplitter.Left := FLeftDock.Width + 1;
  FInspector.Left := ClientWidth - FInspector.Width;
  FRightSplitter.Left := FInspector.Left - 1;
  HexEditor.Left := FLeftSplitter.Left + FLeftSplitter.Width;
end;

// In a narrow window the lists at the sides give way, so that a whole row of bytes with its text column is in view. They get their width back when there is room again; a
// width that was set with a splitter is the new wish.
procedure TfrmHex.FitDocks;
const
  MinLeft = 140;
  MinRight = 190;
var
  LNeed, LOther, LShort, LLeft, LRight, LRoomLeft, LRoomRight, LTake, LTakeLeft: Integer;
begin
  if (FLeftDock = nil) or (FInspector = nil) or (HexEditor.DataLength = 0) or FBytesAuto or not HexEditor.HandleAllocated then
    Exit;
  if (FWantLeft = 0) or (FLeftDock.Width <> FFitLeft) then
    FWantLeft := FLeftDock.Width;
  if (FWantRight = 0) or (FInspector.Width <> FFitRight) then
    FWantRight := FInspector.Width;
  // what else stands in the row of the bytes (splitters, scroll bar)
  LOther := ClientWidth - HexEditor.Width;
  if FLeftDock.Visible then
    Dec(LOther, FLeftDock.Width);
  if FInspector.Visible then
    Dec(LOther, FInspector.Width);
  LNeed := HexEditor.ContentWidth + 8;
  LLeft := FWantLeft;
  LRight := FWantRight;
  LRoomLeft := 0;
  LRoomRight := 0;
  LShort := LNeed + LOther - ClientWidth;
  if FLeftDock.Visible then
  begin
    Inc(LShort, LLeft);
    LRoomLeft := Max(0, LLeft - MinLeft);
  end;
  if FInspector.Visible then
  begin
    Inc(LShort, LRight);
    LRoomRight := Max(0, LRight - MinRight);
  end;
  if (LShort > 0) and (LRoomLeft + LRoomRight > 0) then
  begin
    LTake := Min(LShort, LRoomLeft + LRoomRight);
    LTakeLeft := MulDiv(LTake, LRoomLeft, LRoomLeft + LRoomRight);
    Dec(LLeft, LTakeLeft);
    Dec(LRight, LTake - LTakeLeft);
  end;
  FFitLeft := LLeft;
  FFitRight := LRight;
  if (FLeftDock.Width <> LLeft) or (FInspector.Width <> LRight) then
  begin
    FLeftDock.Width := LLeft;
    FInspector.Width := LRight;
    FixDockOrder;
  end;
end;

procedure TfrmHex.FormResizeFit(Sender: TObject);
const
  MinHexHeight = 120;
var
  LRoom: Integer;
begin
  // the tabs at the bottom keep their height when the window gets smaller (alBottom): the bytes get what is left, down to 12 pixels (B-040); the tabs give way
  if BottomTabs.Visible and HexEditor.HandleAllocated and (HexEditor.Height < MinHexHeight) then
  begin
    LRoom := BottomTabs.Height - (MinHexHeight - HexEditor.Height);
    if LRoom < 80 then
      LRoom := 80;
    if LRoom < BottomTabs.Height then
      BottomTabs.Height := LRoom;
  end;
  FitDocks;
end;

procedure TfrmHex.LoadDockState;
var
  LIni: TIniFile;
  LWidth: Integer;
  LKnown: Boolean;
begin
  try
    if not FileExists(ExtractFilePath(LayoutFileName) + 'hex-window.ini') then
      Exit;
    LIni := TIniFile.Create(ExtractFilePath(LayoutFileName) + 'hex-window.ini');
    try
      LWidth := LIni.ReadInteger('Docks', 'InspectorWidth', FInspector.Width);
      if (LWidth >= 160) and (LWidth <= 800) then
        FInspector.Width := LWidth;
      LWidth := LIni.ReadInteger('Docks', 'LeftWidth', FLeftDock.Width);
      if (LWidth >= 120) and (LWidth <= 900) then
        FLeftDock.Width := LWidth;
      LWidth := LIni.ReadInteger('Docks', 'BottomHeight', BottomTabs.Height);
      if (LWidth >= 80) and (LWidth <= 900) then
        BottomTabs.Height := LWidth;
      // a file of an older version may have been saved while the pictures covered the window (everything hidden): then all three are shown
      LKnown := LIni.ReadInteger('Docks', 'Version', 1) >= 2;
      FInspector.Visible := LIni.ReadBool('Docks', 'InspectorVisible', True) or not LKnown;
      FRightSplitter.Visible := FInspector.Visible;
      FLeftDock.Visible := LIni.ReadBool('Docks', 'LeftVisible', True) or not LKnown;
      FLeftSplitter.Visible := FLeftDock.Visible;
      BottomTabs.Visible := LIni.ReadBool('Docks', 'BottomVisible', True) or not LKnown;
      HexSplitter.Visible := BottomTabs.Visible;
      FValueBig := LIni.ReadBool('Docks', 'BigEndian', False);
      FYaraFolder := LIni.ReadString('Yara', 'Folder', '');
      ApplyBytesPerRow(LIni.ReadInteger('View', 'BytesPerRow', 16));
      FReadOnly := LIni.ReadBool('View', 'ReadOnly', False);
      FNoTint := LIni.ReadBool('View', 'NoTint', False);
      FNoteAll := LIni.ReadBool('View', 'NoteAll', False);
      HexEditor.Options.ShowSpecialByteLabels := LIni.ReadBool('View', 'ByteLabels', False);
      ApplyTextColumn(LIni.ReadString('View', 'TextColumn', 'ASCII'), False);
      if FileExists(LIni.ReadString('View', 'TextTable', '')) then
        LoadTextTable(LIni.ReadString('View', 'TextTable', ''), False);
      HexEditor.Options.DisplayBigEndian := FValueBig;
      ApplyDataFormat(THexDataFormat(EnsureRange(LIni.ReadInteger('View', 'DataFormat', 0), 0, Ord(High(THexDataFormat)))));
      FByteClasses := LIni.ReadBool('View', 'ByteClasses', False);
      ApplyByteClasses;
      HexEditor.Options.ReadOnly := FReadOnly;
    finally
      LIni.Free;
    end;
  except
    // the docks keep their size when the file cannot be read
  end;
end;

procedure TfrmHex.SaveDockState;
var
  LIni: TIniFile;
begin
  try
    ForceDirectories(ExtractFilePath(LayoutFileName));
    LIni := TIniFile.Create(ExtractFilePath(LayoutFileName) + 'hex-window.ini');
    try
      // the widths that were chosen, not the ones that a narrow window made smaller
      if (FWantRight > 0) and (FInspector.Width = FFitRight) then
        LIni.WriteInteger('Docks', 'InspectorWidth', FWantRight)
      else
        LIni.WriteInteger('Docks', 'InspectorWidth', FInspector.Width);
      if (FWantLeft > 0) and (FLeftDock.Width = FFitLeft) then
        LIni.WriteInteger('Docks', 'LeftWidth', FWantLeft)
      else
        LIni.WriteInteger('Docks', 'LeftWidth', FLeftDock.Width);
      LIni.WriteInteger('Docks', 'Version', 2);
      if FVizMaxed then
      begin
        // the pictures cover the window: what was shown before is kept
        LIni.WriteInteger('Docks', 'BottomHeight', FVizBottomHeight);
        LIni.WriteBool('Docks', 'InspectorVisible', FVizSaved[3]);
        LIni.WriteBool('Docks', 'LeftVisible', FVizSaved[1]);
        LIni.WriteBool('Docks', 'BottomVisible', True);
      end
      else
      begin
        LIni.WriteInteger('Docks', 'BottomHeight', BottomTabs.Height);
        LIni.WriteBool('Docks', 'InspectorVisible', FInspector.Visible);
        LIni.WriteBool('Docks', 'LeftVisible', FLeftDock.Visible);
        LIni.WriteBool('Docks', 'BottomVisible', BottomTabs.Visible);
      end;
      LIni.WriteBool('Docks', 'BigEndian', FValueBig);
      LIni.WriteString('Yara', 'Folder', FYaraFolder);
      LIni.WriteInteger('View', 'BytesPerRow', FBytesPerRow);
      LIni.WriteBool('View', 'ReadOnly', FReadOnly);
      LIni.WriteBool('View', 'NoTint', FNoTint);
      LIni.WriteBool('View', 'NoteAll', FNoteAll);
      LIni.WriteBool('View', 'ByteLabels', HexEditor.Options.ShowSpecialByteLabels);
      LIni.WriteString('View', 'TextColumn', FTextColumnName);
      LIni.WriteString('View', 'TextTable', FTextTableFile);
      LIni.WriteInteger('View', 'DataFormat', Ord(HexEditor.Options.DataFormat));
      LIni.WriteBool('View', 'ByteClasses', FByteClasses);
    finally
      LIni.Free;
    end;
  except
    // a convenience only
  end;
end;

procedure TfrmHex.HitItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
end;

procedure TfrmHex.HitText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LBytes: TBytes;
  I: Integer;
  LAddress: UInt64;
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FHits)) then
    Exit;
  case AColumn.Tag of
    0:
      begin
        LAddress := AddressOf(FHits[ARowIndex].Offset);
        if LAddress > $FFFFFFFF then
          AText := '0x' + IntToHex(LAddress, 16)
        else
          AText := '0x' + IntToHex(LAddress, 8);
      end;
    1: AText := IntToHex(FHits[ARowIndex].Offset, 8);
    2: AText := FHits[ARowIndex].Kind;
    3:
      begin
        LBytes := ReadBytes(FHits[ARowIndex].Offset, Min(FHits[ARowIndex].Length, 24));
        AText := '';
        for I := 0 to High(LBytes) do
          AText := AText + IntToHex(LBytes[I], 2) + ' ';
        AText := Trim(AText);
        if FHits[ARowIndex].Length > 24 then
          AText := AText + ' ...';
      end;
  end;
end;

procedure TfrmHex.HitActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FHits)) then
    NavigateTo(FHits[AIndex].Offset, FHits[AIndex].Length, True);
end;

// Ctrl+Shift+F: to the search tab (the bytes that are selected in the hex view become the text to look for)
procedure TfrmHex.HexFormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = Ord('F')) and (ssCtrl in Shift) and (ssShift in Shift) then
  begin
    BottomTabs.ActivePage := FSearchSheet;
    FSearchBox.SetFocus;
    Key := 0;
  end;
end;

procedure TfrmHex.SearchAllClick(Sender: TObject);
const
  MaxHits = 20000;
  // the searches read the bytes in blocks of this size, so that a file of any length can be searched and the progress window stays lively
  Block = 4 * 1024 * 1024;
var
  LKind: THexQueryKind;
  LBody: string;
  LData: TBytes;
  LHits: TList<THexHit>;
  LHit: THexHit;
  LNumbers: TArray<TBytes>;
  LNumberNames: TArray<string>;
  LNumberError: string;
  LLatin1: TEncoding;
  LText: string;
  LRegexMatch: TMatch;
  LK, LM, LLongest: Integer;
  LPos, LLength: Int64;
  LPatterns: TArray<TBytes>;
  LPatternNames: TArray<string>;
  LSignature: TBytePattern;
  LRich: THexSearchPattern;
  LRichMatches: TObjectList<THexSearchMatch>;
  LFound: TPatternMatches;
  LProgress: TLensProgress;
  LStopped: Int64;

  procedure AddPattern(const APattern: TBytes; const AName: string);
  begin
    if Length(APattern) = 0 then
      Exit;
    LPatterns := LPatterns + [APattern];
    LPatternNames := LPatternNames + [AName];
    LLongest := Max(LLongest, Length(APattern));
  end;

  // a place that starts behind the block is found again in the next one
  procedure AddHit(const AInBlock: Int64; const ALength: Integer; const AName: string);
  begin
    if (LHits.Count >= MaxHits) or (AInBlock >= Block) then
      Exit;
    LHit.Offset := LPos + AInBlock;
    LHit.Length := ALength;
    LHit.Kind := AName;
    LHits.Add(LHit);
  end;

begin
  if FSearching then
    Exit;
  LKind := ClassifyHexQuery(FSearchBox.Text, LBody);
  if LKind = hqInvalid then
  begin
    InfoLabel.Caption := 'Type what to look for: bytes (48 8B ?? 05) or a text (hello); a: ASCII, w: UTF-16, i: any case, x: bytes, p: pattern, r: regex, n:1234 or u32:0x1F40 a number';
    Exit;
  end;
  LStopped := -1;
  LRich := nil;
  LHits := TList<THexHit>.Create;
  try
    try
      LLength := HexEditor.DataLength;
      if LKind = hqRegex then
      begin
        // the bytes are read as Latin-1 text (one character for each byte), so that the position of a match is the offset
        if LLength > 64 * 1024 * 1024 then
          raise Exception.Create('regular expressions work on files up to 64 MB');
        LData := THexSearchService.ReadAll(HexEditor.DataSource);
        LLatin1 := TEncoding.GetEncoding(28591);
        try
          LText := LLatin1.GetString(LData);
        finally
          LLatin1.Free;
        end;
        for LRegexMatch in TRegEx.Matches(LText, LBody, [roSingleLine]) do
          if LHits.Count < MaxHits then
          begin
            LHit.Offset := LRegexMatch.Index - 1;
            LHit.Length := LRegexMatch.Length;
            LHit.Kind := 'regex';
            LHits.Add(LHit);
          end;
      end
      else
      begin
        LPatterns := nil;
        LPatternNames := nil;
        LLongest := 0;
        case LKind of
          hqSignature:
            begin
              LSignature := TBytePattern.Parse(LBody);
              LLongest := Integer(LSignature.GetLength);
            end;
          hqPattern:
            begin
              LRich := THexPatternParser.Parse(LBody);
              LLongest := Max(1, LRich.MaxLength);
            end;
          hqNumber:
            begin
              if not NumberQueryPatterns(LBody, LNumbers, LNumberNames, LNumberError) then
                raise Exception.Create(LNumberError);
              for LK := 0 to High(LNumbers) do
                AddPattern(LNumbers[LK], LNumberNames[LK]);
            end;
        else
          begin
            if LKind in [hqAscii, hqBoth] then
              AddPattern(TEncoding.ANSI.GetBytes(LBody), 'ASCII');
            if LKind in [hqUtf16, hqBoth] then
              AddPattern(TEncoding.Unicode.GetBytes(LBody), 'UTF-16');
            if LKind = hqAsciiNoCase then
              AddPattern(TEncoding.ANSI.GetBytes(LowerCase(LBody)), 'ASCII, any case');
          end;
        end;
        if LLongest > 0 then
        begin
          LProgress := TLensProgress.Create(Self, 'Searching for "' + FSearchBox.Text + '"', LLength);
          FSearching := True;
          try
            LPos := 0;
            while (LPos < LLength) and (LHits.Count < MaxHits) do
            begin
              if LRich <> nil then
              begin
                LRichMatches := THexPatternSearch.Search(HexEditor.DataSource, LRich, LPos, Min(LLength, LPos + Block + LLongest - 1), 0);
                try
                  for LM := 0 to LRichMatches.Count - 1 do
                    AddHit(LRichMatches[LM].Offset - LPos, LRichMatches[LM].Length, HexQueryKindName(LKind));
                finally
                  LRichMatches.Free;
                end;
              end
              else
              begin
                LData := HexEditor.ReadBytes(LPos, Block + LLongest - 1);
                if Length(LData) = 0 then
                  Break;
                if LKind = hqSignature then
                begin
                  LFound := TPatternSearch.FindAll(LData, LSignature);
                  for LM := 0 to High(LFound) do
                    AddHit(LFound[LM].Offset, Integer(LFound[LM].MatchLength), HexQueryKindName(LKind));
                end
                else
                begin
                  // upper and lower case letters are the same: both the bytes and the pattern are made lower case
                  if LKind = hqAsciiNoCase then
                    for LK := 0 to High(LData) do
                      if (LData[LK] >= 65) and (LData[LK] <= 90) then
                        Inc(LData[LK], 32);
                  for LK := 0 to High(LPatterns) do
                  begin
                    LFound := TPatternSearch.FindAll(LData, LPatterns[LK]);
                    for LM := 0 to High(LFound) do
                      AddHit(LFound[LM].Offset, Integer(LFound[LM].MatchLength), LPatternNames[LK]);
                  end;
                end;
              end;
              Inc(LPos, Block);
              if not LProgress.Step(Min(LPos, LLength), LHits.Count) then
              begin
                LStopped := Min(LPos, LLength);
                Break;
              end;
            end;
          finally
            FSearching := False;
            LProgress.Free;
          end;
        end;
      end;
    except
      on E: Exception do
      begin
        InfoLabel.Caption := 'The search failed: ' + E.Message;
        StateMessage('error', 'The search failed: ' + E.Message, Caption);
        Exit;
      end;
    end;
    LHits.Sort(TComparer<THexHit>.Construct(
      function(const ALeft, ARight: THexHit): Integer
      begin
        if ALeft.Offset < ARight.Offset then Result := -1
        else if ALeft.Offset > ARight.Offset then Result := 1
        else Result := 0;
      end));
    FHits := LHits.ToArray;
  finally
    LRich.Free;
    LHits.Free;
  end;
  FSearchList.ItemCount := Length(FHits);
  FSearchList.RefreshData;
  BottomTabs.ActivePage := FSearchSheet;
  FSearchSheet.Caption := Format('Search (%d%s)', [Length(FHits), IfThen(Length(FHits) >= MaxHits, '+', '')]);
  if Length(FHits) = 0 then
    InfoLabel.Caption := 'Nothing found for "' + FSearchBox.Text + '" (' + HexQueryKindName(LKind) + ')'
  else
  begin
    InfoLabel.Caption := Format('%d places found for "%s" (%s)%s', [Length(FHits), FSearchBox.Text, HexQueryKindName(LKind),
      IfThen(Length(FHits) >= MaxHits, ', the first 20000 are shown', '')]);
    FSearchList.SelectedIndex := 0;
    HitActivate(FSearchList, 0);
  end;
  if LStopped >= 0 then
    InfoLabel.Caption := Format('Stopped at 0x%x: %d places found up to there', [LStopped, Length(FHits)]);
  // the note about the limit as a note of its own: going to the first place changes the line at the bottom (B-022)
  if Length(FHits) >= MaxHits then
    Notify(Format('Only the first %d places are listed; there are more. Search for something more exact to see them all.', [MaxHits]), nnsWarning, 9000);
end;

procedure TfrmHex.FindClick(Sender: TObject);
begin
  HexEditor.ShowFindDialog;
end;

procedure TfrmHex.BackClick(Sender: TObject);
begin
  if FHistoryPos > 0 then
  begin
    Dec(FHistoryPos);
    NavigateTo(FHistory[FHistoryPos], 0, False);
  end;
end;

procedure TfrmHex.ForwardClick(Sender: TObject);
begin
  if FHistoryPos < FHistory.Count - 1 then
  begin
    Inc(FHistoryPos);
    NavigateTo(FHistory[FHistoryPos], 0, False);
  end;
end;

{ ---------------------------------------------------------------- bookmarks }

procedure TfrmHex.RefreshBookmarks;
begin
  FBookmarks := HexEditor.Bookmarks.Values;
  TArray.Sort<THexBookmark>(FBookmarks, TComparer<THexBookmark>.Construct(
    function(const ALeft, ARight: THexBookmark): Integer
    begin
      if ALeft.Offset < ARight.Offset then Result := -1
      else if ALeft.Offset > ARight.Offset then Result := 1
      else Result := 0;
    end));
  BookmarkList.ItemCount := Length(FBookmarks);
  BookmarkList.RefreshData;
  BookmarkSheet.Caption := Format('Bookmarks (%d)', [Length(FBookmarks)]);
  if not FLoadingBookmarks then
    SaveBookmarks;
end;

// Bookmarks of files (not of process memory) are remembered by file path and offset.
function TfrmHex.BookmarkFile: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'hex-bookmarks.ini';
end;

procedure TfrmHex.LoadBookmarks;
var
  LIni: TIniFile;
  LKeys: TStringList;
  LBookmark: THexBookmark;
  LSection: string;
  LOffset: Int64;
  I: Integer;
begin
  if FIsMemory or (FFile = '') or not FileExists(BookmarkFile) then
    Exit;
  LSection := LowerCase(FFile);
  try
    LIni := TIniFile.Create(BookmarkFile);
    LKeys := TStringList.Create;
    try
      LIni.ReadSection(LSection, LKeys);
      for I := 0 to LKeys.Count - 1 do
        if TryStrToInt64('$' + LKeys[I], LOffset) and (LOffset >= 0) and (LOffset < HexEditor.DataLength) then
        begin
          LBookmark := THexBookmark.Create;
          LBookmark.Offset := LOffset;
          LBookmark.Name := LIni.ReadString(LSection, LKeys[I], '');
          LBookmark.Color := ThemeColor(255, 60, 140, 235);
          LBookmark.HasColor := True;
          HexEditor.Bookmarks.Add(LBookmark);
        end;
    finally
      LKeys.Free;
      LIni.Free;
    end;
  except
    // Bookmarks are a convenience only.
  end;
end;

procedure TfrmHex.SaveBookmarks;
var
  LIni: TIniFile;
  LSection: string;
  I: Integer;
begin
  if FIsMemory or (FFile = '') then
    Exit;
  LSection := LowerCase(FFile);
  try
    ForceDirectories(ExtractFilePath(BookmarkFile));
    LIni := TIniFile.Create(BookmarkFile);
    try
      LIni.EraseSection(LSection);
      for I := 0 to High(FBookmarks) do
        LIni.WriteString(LSection, IntToHex(FBookmarks[I].Offset, 8), FBookmarks[I].Name);
    finally
      LIni.Free;
    end;
  except
    // Bookmarks are a convenience only.
  end;
end;

procedure TfrmHex.BookmarksChanged(Sender: TObject);
begin
  RefreshBookmarks;
end;

procedure TfrmHex.BookmarkClick(Sender: TObject);
var
  LName: string;
  LBookmark: THexBookmark;
  LOffset: Int64;
begin
  // a bookmark belongs to a byte: with no cursor yet (-1, a fresh window or an empty file) the person is asked to choose one (B-009)
  LOffset := HexEditor.CursorPosition;
  if (LOffset < 0) or (LOffset >= HexEditor.DataLength) then
  begin
    Notify('Choose a byte first (click it or move the cursor onto it); a bookmark belongs to a byte', nnsWarning, 5000);
    Exit;
  end;
  LName := Format('Bookmark at 0x%s', [IntToHex(AddressOf(LOffset), 1)]);
  if not LensInputQuery('Add bookmark', 'Name or note:', LName) then
    Exit;
  LBookmark := THexBookmark.Create;
  LBookmark.Offset := LOffset;
  LBookmark.Name := LName;
  LBookmark.Color := ThemeColor(255, 60, 140, 235);
  LBookmark.HasColor := True;
  HexEditor.Bookmarks.Add(LBookmark);
  HexEditor.Invalidate;
  RefreshBookmarks;
  BottomTabs.ActivePage := BookmarkSheet;
end;

procedure TfrmHex.RemoveClick(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := BookmarkList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FBookmarks)) then
  begin
    InfoLabel.Caption := 'Select a bookmark in the Bookmarks tab first';
    Exit;
  end;
  HexEditor.Bookmarks.Remove(FBookmarks[LRow].Offset);
  HexEditor.Invalidate;
  RefreshBookmarks;
end;

procedure TfrmHex.BookmarkItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmHex.BookmarkText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FBookmarks)) then
    Exit;
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(AddressOf(FBookmarks[ARowIndex].Offset), IfThen(FIsMemory, 16, 8));
    1: AText := '+0x' + IntToHex(FBookmarks[ARowIndex].Offset, 1);
    2: AText := ModuleOfAddress(AddressOf(FBookmarks[ARowIndex].Offset));
    3: AText := FBookmarks[ARowIndex].Name;
  end;
end;

procedure TfrmHex.BookmarkActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex >= 0) and (AIndex < Length(FBookmarks)) then
    NavigateTo(FBookmarks[AIndex].Offset, 0, True);
end;

{ ---------------------------------------------------------------- disassembly }

procedure TfrmHex.DisasmClick(Sender: TObject);
const
  DefaultBytes = 1024;
  MaxSelection = 4096;
  MaxInstructions = 400;
var
  LDisassembler: IDisassembler;
  LOffset, LCount: Int64;
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
begin
  LDisassembler := CreateDisassembler;
  if LDisassembler = nil then
  begin
    InfoLabel.Caption := 'No disassembler backend is registered';
    Exit;
  end;
  // a file that was just opened has no cursor yet (-1): the disassembly starts at the beginning then
  LOffset := Max(Int64(0), HexEditor.CursorPosition);
  LCount := DefaultBytes;
  if HexEditor.SelectionLength > 1 then
  begin
    LOffset := HexEditor.SelectionStart;
    LCount := Min(HexEditor.SelectionLength, MaxSelection);
  end;
  try
    LBytes := ReadBytes(LOffset, Integer(LCount));
  except
    on E: Exception do
    begin
      InfoLabel.Caption := 'Disassembly failed: ' + E.Message;
      StateMessage('error', 'Disassembly failed: ' + E.Message, Caption);
      Exit;
    end;
  end;
  if Length(LBytes) = 0 then
    Exit;
  FDisasmFrom := LOffset;
  FDisasmCount := LCount;
  LLines := LDisassembler.Disassemble(LBytes, AddressOf(LOffset), FIs64, MaxInstructions);
  FBinder.SetCode(LLines, AnnotateDisasm(LLines,
    function(const AAddress: UInt64): string
    begin
      Result := ModuleOfAddress(AAddress);
    end));
  BottomTabs.ActivePage := DisasmSheet;
end;

// The disassembly on its tab is made again from the same place for the bytes as they are now (the tab is not shown, the cursor is not used)
procedure TfrmHex.RedoDisasm;
var
  LDisassembler: IDisassembler;
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
begin
  if FDisasmCount <= 0 then
    Exit;
  LDisassembler := CreateDisassembler;
  if LDisassembler = nil then
    Exit;
  if FDisasmFrom >= HexEditor.DataLength then
    FDisasmFrom := Max(Int64(0), HexEditor.DataLength - 1);
  try
    LBytes := ReadBytes(FDisasmFrom, Integer(FDisasmCount));
  except
    Exit;
  end;
  if Length(LBytes) = 0 then
    Exit;
  LLines := LDisassembler.Disassemble(LBytes, AddressOf(FDisasmFrom), FIs64, 400);
  FBinder.SetCode(LLines, AnnotateDisasm(LLines,
    function(const AAddress: UInt64): string
    begin
      Result := ModuleOfAddress(AAddress);
    end));
end;

procedure TfrmHex.FollowTarget(const ATarget: UInt64);
begin
  if FIsMemory then
  begin
    if (ATarget >= FBase) and (ATarget - FBase < UInt64(FLength)) then
      NavigateTo(Int64(ATarget - FBase), 16, True)
    else
      InfoLabel.Caption := Format('Target 0x%s is outside the loaded range', [IntToHex(ATarget, 16)]);
  end
  else if ATarget < UInt64(FLength) then
    NavigateTo(Int64(ATarget), 16, True);
end;

{ ---------------------------------------------------------------- strings }

// All strings of the file (the first MaxStrings of them), piece by piece for a long file: nothing of the file is left out without saying so
procedure TfrmHex.RebuildStrings;
var
  LScanner: TStringScanner;
  LCancelled: Boolean;
  LBytes: TBytes;
  LLast: Int64;
begin
  FStrings := nil;
  FStringsLimited := False;
  LCancelled := False;
  LScanner := TStringScanner.Create(5, MaxStrings);
  try
    try
      if FLength <= Int64(StringsDirectBytes) then
      begin
        LBytes := ReadBytes(0, Integer(FLength));
        LScanner.Feed(LBytes);
      end
      else
        LCancelled := not ReadPieces('Looking for strings', 0, FLength,
          procedure(AData: TBytes)
          begin
            LScanner.Feed(AData);
            // enough found: the rest is not needed
            if LScanner.Full then
              FPiecesStop := True;
          end);
      LScanner.Finish;
      FStrings := LScanner.Strings;
      FStringsLimited := LScanner.Full or LCancelled;
    except
      FStrings := nil;
    end;
  finally
    LScanner.Free;
  end;
  RefilterStrings;
  if Length(FStrings) > 0 then
    LLast := FStrings[High(FStrings)].Offset
  else
    LLast := 0;
  if LCancelled then
    Notify(Format('The search for strings was stopped: only the strings before 0x%x are listed', [LLast]), nnsWarning, 9000)
  else if FStringsLimited then
    Notify(Format('Only the first %d strings are listed (up to offset 0x%x); the rest of the file was not searched', [MaxStrings, LLast]), nnsWarning, 9000);
end;

procedure TfrmHex.RefilterStrings;
var
  I: Integer;
begin
  FStringView.Clear;
  for I := 0 to High(FStrings) do
    if (FStringFilter = '') or ContainsText(FStrings[I].Text, FStringFilter) then
      FStringView.Add(I);
  StringList.ItemCount := FStringView.Count;
  StringList.RefreshData;
  StringsSheet.Caption := Format('Strings (%d%s)', [Length(FStrings), IfThen(FStringsLimited, '+', '')]);
end;

procedure TfrmHex.StringFilterRequested(Sender: TObject; const AFilterText: string;
  var AItemCount: Integer);
begin
  FStringFilter := Trim(AFilterText);
  RefilterStrings;
  AItemCount := FStringView.Count;
end;

procedure TfrmHex.StringItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TfrmHex.StringText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
var
  LString: TFoundString;
begin
  if (ARowIndex < 0) or (ARowIndex >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[ARowIndex]];
  case AColumn.Tag of
    0: AText := '0x' + IntToHex(AddressOf(LString.Offset), IfThen(FIsMemory, 16, 8));
    1: AText := IfThen(LString.Unicode, 'UTF-16', 'ASCII');
    2: AText := LString.Text;
  end;
end;

procedure TfrmHex.StringActivate(Sender: TObject; AIndex: Integer);
var
  LString: TFoundString;
begin
  if (AIndex < 0) or (AIndex >= FStringView.Count) then
    Exit;
  LString := FStrings[FStringView[AIndex]];
  NavigateTo(LString.Offset, Length(LString.Text) * IfThen(LString.Unicode, 2, 1), True);
end;

{ ---------------------------------------------------------------- save }

// Saves the selection, or the whole loaded range when nothing is selected.
procedure TfrmHex.SaveClick(Sender: TObject);
var
  LOffset, LCount, LDone: Int64;
  LChunk: TBytes;
  LStream: TFileStream;
  LStep: Integer;
begin
  if HexEditor.SelectionLength > 0 then
  begin
    LOffset := HexEditor.SelectionStart;
    LCount := HexEditor.SelectionLength;
  end
  else
  begin
    LOffset := 0;
    LCount := FLength;
  end;
  SaveDialog.FileName := Format('%s_%s_%x.bin', [ChangeFileExt(FTitle, ''),
    IntToHex(AddressOf(LOffset), 1), LCount]);
  if not SaveDialog.Execute then
    Exit;
  try
    LStream := TFileStream.Create(SaveDialog.FileName, fmCreate);
    try
      LDone := 0;
      while LDone < LCount do
      begin
        LStep := Integer(Min(Int64(1024 * 1024), LCount - LDone));
        LChunk := ReadBytes(LOffset + LDone, LStep);
        if Length(LChunk) = 0 then
          Break;
        LStream.WriteBuffer(LChunk[0], Length(LChunk));
        Inc(LDone, Length(LChunk));
      end;
    finally
      LStream.Free;
    end;
    InfoLabel.Caption := Format('Saved %d bytes to %s', [LDone, SaveDialog.FileName]);
  except
    on E: Exception do
      begin
        InfoLabel.Caption := 'Save failed: ' + E.Message;
        StateMessage('error', 'Save failed: ' + E.Message, Caption);
      end;
  end;
end;

end.
