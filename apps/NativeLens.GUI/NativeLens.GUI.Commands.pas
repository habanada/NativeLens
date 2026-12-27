// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Commands;

// The commands of a window in one place: every command is an action with an identifier (for example 'pe.open'), a caption, a hint, a shortcut and a handler.
// The menus and the tool bar of the window are made from the identifiers, so a shortcut is written once and shows in every menu that offers the command
// (the themed menus draw the shortcut of the menu item). The icons come later: LoadIcons reads <folder>\<identifier>.png (or .ico, .bmp) and gives every command
// that has such a file its picture, so a picture is added by putting a file with the right name into the folder; the program does not have to be built again.
// The same identifiers are what the command line (/run:<identifier>) and later the automation call.

interface

uses
  NativeLens.GUI.FileDialogs,
  System.JSON,
  Winapi.Messages, System.Classes, System.SysUtils, System.Generics.Collections, System.UITypes,
  Vcl.ActnList, Vcl.Menus, Vcl.Controls, Vcl.Graphics, Vcl.ImgList, Vcl.Forms, Vcl.StdCtrls, Vcl.ExtCtrls, Vcl.Dialogs,
  NimbusForms.Menus.PopupMenu, NimbusForms.Controls.MenuBar, NimbusForms.Controls.ToolBar, NimbusForms.Controls.Button, NimbusForms.Controls.ToolTip;

type
  // decides whether the command can be used right now (the menu item and the button are disabled otherwise)
  TLensProbe = reference to function: Boolean;

  TLensCommandInfo = record
    Group: string;
    Id: string;
    Caption: string;
    Hint: string;
    ShortCut: TShortCut;
    HasIcon: Boolean;
  end;

  TLensCommands = class;

  // runs the click of a menu item that already exists (the window keeps its menu, the command list only knows it)
  TLensItemRunner = class(TComponent)
  private
    FItem: TMenuItem;
    FOriginal: TNotifyEvent;
    FCommands: TLensCommands;
    FId: string;
    procedure Clicked(Sender: TObject);
  public
    constructor Create(AOwner: TComponent; AItem: TMenuItem); reintroduce;
    // the click of the item is noted in the steps of the window
    procedure Hook(ACommands: TLensCommands; const AId: string);
    procedure Execute(Sender: TObject);
  end;

  TLensCommands = class(TComponent)
  private
    FActions: TActionList;
    FImages: TImageList;
    FById: TDictionary<string, TAction>;
    FOrder: TList<TAction>;
    FGroups: TDictionary<TAction, string>;
    FIds: TDictionary<TAction, string>;
    FProbes: TDictionary<TAction, TLensProbe>;
    FChecks: TDictionary<TAction, TLensProbe>;
    FKeys: TDictionary<TAction, TShortCut>;
    FIconFolder: string;
    FToolTip: TThemedToolTip;
    FOnDescribe: TFunc<string>;
    FOnState: TProc<TJSONObject>;
    FOnNotPossible: TProc<string, string>;
    // the steps of the person (the commands they chose, in order) and the steps of a flow that is run
    FHistory: TList<string>;
    FFlowSteps: TList<string>;
    FFlowTimer: TTimer;
    FReplaying: Boolean;
    procedure ActionUpdate(Action: TBasicAction; var Handled: Boolean);
    procedure ActionExecuted(Action: TBasicAction; var Handled: Boolean);
    procedure FlowTick(Sender: TObject);
    procedure FlowRunClick(Sender: TObject);
    procedure FlowSaveClick(Sender: TObject);
    procedure FlowClearClick(Sender: TObject);
    function FlowFolder: string;
    function IconFile(const AId: string): string;
    procedure TipForAction(AControl: TControl; AAction: TAction);
    function LoadPicture(const AFileName: string; ABitmap: TBitmap): Boolean;
    function GetCount: Integer;
    procedure CmdPalette(Sender: TObject);
    procedure CmdSnapshot(Sender: TObject);
    procedure CmdNextPane(Sender: TObject);
    procedure CmdPrevPane(Sender: TObject);
    procedure PaneStep(const AForward: Boolean);
    procedure TabStep(const AForward: Boolean);
    procedure CmdNextTab(Sender: TObject);
    procedure CmdPrevTab(Sender: TObject);
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
    // AShortCut 0 = none. AExecute is called when the command is chosen in a menu, on the tool bar or by its shortcut.
    function Add(const AGroup, AId, ACaption, AHint: string; AShortCut: TShortCut; const AExecute: TNotifyEvent; const AProbe: TLensProbe = nil): TAction;
    function Find(const AId: string): TAction;
    // The menu item of the command shows a check mark while AProbe is True (the state is asked whenever the menu is opened)
    procedure SetCheck(const AId: string; const AProbe: TLensProbe);
    // The steps: every command that the person chooses is noted (in a menu, on the tool bar or by its shortcut), so that the steps can be saved as a flow and run again
    procedure NoteStep(const AId: string);
    function HistoryCount: Integer;
    procedure ClearHistory;
    // the noted steps as a flow file
    function SaveFlow(const AFileName: string): Boolean;
    // runs the commands of a flow file one after the other (delay steps wait); the file is read at once, the commands run in the background of the window
    function StartFlow(const AFileName: string; out AMessage: string): Boolean;
    property Replaying: Boolean read FReplaying;
    // Called (id, caption) when a command is chosen by its key or by Run (palette, /run, flows) and cannot be used now: the window says why, so that nothing happens in silence
    property OnNotPossible: TProc<string, string> read FOnNotPossible write FOnNotPossible;
    // the commands <prefix>.flow_run, <prefix>.flow_save and <prefix>.flow_clear
    procedure RegisterFlowCommands(const APrefix: string);
    // a command for a menu item that is already there (the item keeps its own shortcut and click; the command makes it available to the tool bar, the icons, /run)
    function AddForItem(const AGroup, AId, AHint: string; const AItem: TMenuItem): TAction;
    // writes the table of the commands (Markdown, UTF-8)
    procedure SaveTable(const AFileName: string);
    // runs the command (for the command line and the automation); False if it does not exist or cannot be used now
    function Run(const AId: string): Boolean;
    // For the OnShortCut of the window: runs the command of this window that has the key (True: the key is used, whether the command could run or not). The window
    // handles its own commands first, so that with several windows open the key does not reach another window's command.
    function HandleShortCut(var AMsg: TWMKey): Boolean;
    // the same for the commands that every window has (app.*: the palette, the snapshot, the panes) only: for a window whose own commands are the items of its menu
    function HandleAppShortCut(var AMsg: TWMKey): Boolean;
    // the same for the commands that were made for the items of a menu (AddForItem; the key is the shortcut of the item): the window asks for them before the menu does, so that the
    // key works wherever the focus is (not in a text input, for a key without Ctrl or Alt: the input keeps Delete, the arrows ...)
    function HandleItemShortCut(var AMsg: TWMKey; AFocus: TControl): Boolean;
    // an item for the command at the end of the menu; the identifier '-' makes a separator line
    function AddItem(const AMenu: TPopupMenu; const AId: string): TMenuItem;
    // a drop-down menu with the commands, as one more entry in the menu bar
    function AddMenu(const ABar: TThemedMenuBar; const ACaption: string; const AIds: array of string): TThemedPopupMenu;
    // buttons for the commands on the tool bar; the identifier '-' makes a separator
    procedure AddToolButtons(const ABar: TThemedToolBar; const AIds: array of string);
    // the pictures: returns how many commands got one
    function LoadIcons(const AFolder: string): Integer;
    // A text button becomes a picture button: the first of AIconNames that exists as a file in the icon folder (icons\<theme>\<name>.png) is drawn, the caption goes, the
    // buttons to its right move left. A tip with a bold title and the text appears on hovering (the same tip as the tool bar buttons). Without a picture the button keeps its text.
    // True if the picture was used.
    function IconButton(AButton: TThemedButton; const AIconNames: array of string; const ATitle, AText: string): Boolean;
    // the tip of a control (title bold, then the text; the tags <b>, <i>, <code>, <br/> and <color=...> are understood)
    procedure SetTip(AControl: TControl; const ATitle, AText: string);
    function Info(AIndex: Integer): TLensCommandInfo;
    // the commands as a Markdown table (identifier, caption, shortcut, name of the icon file, whether the icon exists)
    function Table: string;
    // the commands and their shortcuts as plain text, by group
    function ShortcutList: string;
    property Count: Integer read GetCount;
    // what the window says about its own state in the snapshot (Ctrl+Alt+F12): the cursor, the selection, the file ...
    property OnDescribe: TFunc<string> read FOnDescribe write FOnDescribe;
    // what the window says about itself in the JSON of NativeLens.GUI.StateJson
    property OnState: TProc<TJSONObject> read FOnState write FOnState;
    property Images: TImageList read FImages;
    property IconFolder: string read FIconFolder;
  end;

// A command list for the windows that have no commands of their own (they only want picture buttons with a tip): made at the first call, with the icons of the theme in use
function ButtonHelper: TLensCommands;

// the folder next to the program where the icons are looked for (/icons:<folder> sets another one)
function DefaultIconFolder: string;

var
  IconFolderOverride: string;
  // the name of the colour theme in use (Dark, Light, Pine, Rose, Amber, CRT, Slate, Mono Dark, Mono Light): the icons of this theme are taken; if it is
  // empty or the theme has no icons, those of a dark or a light theme, by the colour theme in use
  IconThemeName: string;

// True if the key combination is one that a text input uses for editing
function IsEditingKey(AKey: Word; AShift: TShiftState): Boolean;

// For the OnShortCut of the window: when a text input has the focus, copy, cut, paste, undo and select all are done by the input itself (a shortcut of the menu
// must not take them away). True if the key was such a key for a text input; the window then reports the key as handled.
function PassEditingKey(var AMsg: TWMKey; AControl: TControl): Boolean;

// Gives a window the command set that every window has (the command list Ctrl+Shift+K, the snapshot Ctrl+Shift+F12, the panes Ctrl+F6, the tabs Ctrl+Alt+PgDn/PgUp) and
// lets the window handle these keys itself; without it the keys fall to the main window behind (B-015). Does nothing if the window has the set already. The result is
// the set, to add commands of the window to it.
function InstallLensCommands(const AForm: TCustomForm): TLensCommands;

// The Tab key goes through the window in reading order (from the left to the right, from the top to the bottom, also inside the panels), and does not stop at splitters and
// scroll bars. The order of the controls follows the order in which they were made, which is not the order on the screen.
procedure TidyTabOrder(AParent: TWinControl);

// An Alt letter for every item of a menu bar that has none (the first letter that no other item uses)
procedure AddMenuMnemonics(const ABar: TThemedMenuBar);

implementation

uses
  NativeLens.GUI.Dialogs,
  Vcl.ComCtrls, System.StrUtils, System.Generics.Defaults, NativeLens.GUI.Shortcuts, NativeLens.GUI.Snapshot, NativeLens.GUI.StateJson, NativeLens.Flow, NativeLens.Log, NativeLens.GUI.IconUtil, NimbusForms.Controls.ToolButton, NimbusForms.Controls.Separator, NimbusForms.Controls.Types,
  NimbusForms.Theming.Manager, NimbusForms.Theming.Palette;

function YesNoText(AValue: Boolean): string;
begin
  if AValue then Result := 'yes' else Result := 'no';
end;

constructor TLensItemRunner.Create(AOwner: TComponent; AItem: TMenuItem);
begin
  inherited Create(AOwner);
  FItem := AItem;
end;

procedure TLensItemRunner.Hook(ACommands: TLensCommands; const AId: string);
begin
  FCommands := ACommands;
  FId := AId;
  if FItem <> nil then
  begin
    FOriginal := FItem.OnClick;
    FItem.OnClick := Clicked;
  end;
end;

procedure TLensItemRunner.Clicked(Sender: TObject);
begin
  if FCommands <> nil then
    FCommands.NoteStep(FId);
  if Assigned(FOriginal) then
    FOriginal(Sender);
end;

procedure TLensItemRunner.Execute(Sender: TObject);
begin
  // the command that is run from a flow or the tool bar is noted by the action, not here
  if Assigned(FOriginal) then
    FOriginal(FItem)
  else if FItem <> nil then
    FItem.Click;
end;

function DefaultIconFolder: string;
var
  LProject: string;
begin
  if IconFolderOverride <> '' then
    Exit(ExcludeTrailingPathDelimiter(IconFolderOverride));
  Result := IncludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0))) + 'icons';
  // run from the build folder (bin\Win64\Release): the icons of the project are used if there are none next to the program
  if not DirectoryExists(Result) then
  begin
    LProject := ExpandFileName(IncludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0))) + '..\..\..\apps\NativeLens.GUI\icons');
    if DirectoryExists(LProject) then
      Result := LProject;
  end;
end;

function IsEditingKey(AKey: Word; AShift: TShiftState): Boolean;
begin
  Result := (ssCtrl in AShift) and not (ssAlt in AShift) and
    ((AKey = Ord('A')) or (AKey = Ord('C')) or (AKey = Ord('V')) or (AKey = Ord('X')) or (AKey = Ord('Z')) or (AKey = Ord('Y')));
end;

function PassEditingKey(var AMsg: TWMKey; AControl: TControl): Boolean;
begin
  Result := False;
  if not (AControl is TCustomEdit) then
    Exit;
  if not IsEditingKey(AMsg.CharCode, KeyDataToShiftState(AMsg.KeyData)) then
    Exit;
  case AMsg.CharCode of
    Ord('C'): TCustomEdit(AControl).CopyToClipboard;
    Ord('X'): TCustomEdit(AControl).CutToClipboard;
    Ord('V'): TCustomEdit(AControl).PasteFromClipboard;
    Ord('Z'): TCustomEdit(AControl).Undo;
    Ord('A'): TCustomEdit(AControl).SelectAll;
  end;
  Result := True;
end;

type
  TLensKeyHook = class(TComponent)
  private
    FCommands: TLensCommands;
    FForm: TCustomForm;
    procedure Key(var Msg: TWMKey; var Handled: Boolean);
  end;

procedure TLensKeyHook.Key(var Msg: TWMKey; var Handled: Boolean);
begin
  if PassEditingKey(Msg, FForm.ActiveControl) then
    Handled := True
  else
    Handled := FCommands.HandleShortCut(Msg);
end;

function InstallLensCommands(const AForm: TCustomForm): TLensCommands;
var
  I: Integer;
  LHook: TLensKeyHook;
begin
  for I := 0 to AForm.ComponentCount - 1 do
    if AForm.Components[I] is TLensCommands then
      Exit(TLensCommands(AForm.Components[I]));
  Result := TLensCommands.Create(AForm);
  if (AForm is TForm) and not Assigned(TForm(AForm).OnShortCut) then
  begin
    LHook := TLensKeyHook.Create(AForm);
    LHook.FCommands := Result;
    LHook.FForm := AForm;
    TForm(AForm).OnShortCut := LHook.Key;
  end;
end;

constructor TLensCommands.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  EnsureStateServer;
  FActions := TActionList.Create(Self);
  FActions.OnUpdate := ActionUpdate;
  FActions.OnExecute := ActionExecuted;
  FHistory := TList<string>.Create;
  FFlowSteps := TList<string>.Create;
  FImages := TImageList.Create(Self);
  FImages.ColorDepth := cd32Bit;
  FImages.Width := 16;
  FImages.Height := 16;
  FById := TDictionary<string, TAction>.Create;
  FOrder := TList<TAction>.Create;
  FGroups := TDictionary<TAction, string>.Create;
  FIds := TDictionary<TAction, string>.Create;
  FProbes := TDictionary<TAction, TLensProbe>.Create;
  FChecks := TDictionary<TAction, TLensProbe>.Create;
  FKeys := TDictionary<TAction, TShortCut>.Create;
  FActions.Images := FImages;
  FToolTip := TThemedToolTip.Create(Self);
  FToolTip.MaxWidth := 360;
  // every window (not the helper of the dialogs) can be used with the keyboard alone: all its commands are found by name in the palette, and the snapshot writes a picture
  // and the state of the window to files, so that the window can be driven and looked at from outside
  if AOwner is TCustomForm then
  begin
    Add('Help', 'app.palette', 'Find a command...', 'Look for a command by a part of its name and run it (every command of the window can be found here)',
      ShortCut(Ord('K'), [ssCtrl, ssShift]), CmdPalette);
    Add('Help', 'app.snapshot', 'Save a picture and the state of the window', 'Writes last.png and last.txt to the folder nativelens-gui in the temp folder (or to the folder of paths.guiFolder in settings.json)',
      ShortCut($7B, [ssCtrl, ssShift]), CmdSnapshot);
    Add('Help', 'app.next_pane', 'Next part of the window', 'The focus goes to the next part of the window (the lists, the tabs, the bytes)', ShortCut($75, [ssCtrl]), CmdNextPane);
    Add('Help', 'app.next_tab', 'Next tab', 'The next tab of the tabs that hold the focus (or of the biggest tabs of the window)', ShortCut($22, [ssCtrl, ssAlt]), CmdNextTab);
    Add('Help', 'app.prev_tab', 'Previous tab', 'The previous tab', ShortCut($21, [ssCtrl, ssAlt]), CmdPrevTab);
    Add('Help', 'app.prev_pane', 'Previous part of the window', 'The focus goes to the previous part of the window', ShortCut($75, [ssCtrl, ssShift]), CmdPrevPane);
  end;
end;

type
  TCrackWinControl = class(TWinControl);

// A control that is a part of the window to work in (not a splitter, a scroll bar, a menu bar, a tool bar or a notification bar)
function IsContentControl(AControl: TControl): Boolean;
var
  LName: string;
begin
  LName := LowerCase(AControl.ClassName);
  Result := (Pos('splitter', LName) = 0) and (Pos('scrollbar', LName) = 0) and (Pos('menubar', LName) = 0) and (Pos('toolbar', LName) = 0) and
    (Pos('toolbutton', LName) = 0) and (Pos('separator', LName) = 0) and (Pos('notificationbar', LName) = 0) and (Pos('label', LName) = 0);
end;

procedure TidyTabOrder(AParent: TWinControl);
var
  LList: TList<TWinControl>;
  I: Integer;
begin
  LList := TList<TWinControl>.Create;
  try
    for I := 0 to AParent.ControlCount - 1 do
      if AParent.Controls[I] is TWinControl then
      begin
        if not IsContentControl(AParent.Controls[I]) then
          TWinControl(AParent.Controls[I]).TabStop := False
        else
        begin
          LList.Add(TWinControl(AParent.Controls[I]));
          if (AParent.Controls[I].ClassName <> 'TTabSheet') and (TWinControl(AParent.Controls[I]).ControlCount > 0) then
            TidyTabOrder(TWinControl(AParent.Controls[I]));
        end;
      end;
    LList.Sort(TComparer<TWinControl>.Construct(
      function(const A, B: TWinControl): Integer
      begin
        if A.Top <> B.Top then
          Result := A.Top - B.Top
        else
          Result := A.Left - B.Left;
      end));
    for I := 0 to LList.Count - 1 do
      LList[I].TabOrder := I;
  finally
    LList.Free;
  end;
end;

// A control that is a view to work in: a list, a tree, the bytes, a text, a text box
function IsViewControl(AControl: TControl): Boolean;
var
  LName: string;
begin
  LName := LowerCase(AControl.ClassName);
  Result := (Pos('virtuallist', LName) > 0) or (Pos('treeview', LName) > 0) or (Pos('hexeditor', LName) > 0) or (Pos('richedit', LName) > 0) or
    (Pos('memo', LName) > 0) or (Pos('textbox', LName) > 0) or (Pos('listbox', LName) > 0) or (LName = 'tedit') or (Pos('logviewer', LName) > 0);
end;

// The views of a window in reading order (the same order as the Tab key): the controls of a parent from the top to the bottom and from the left to the right, each one
// with what it holds; of tabs only the page that is shown
procedure CollectViews(AParent: TWinControl; AViews: TList<TWinControl>);
var
  LChildren: TList<TWinControl>;
  I: Integer;
begin
  LChildren := TList<TWinControl>.Create;
  try
    for I := 0 to AParent.ControlCount - 1 do
      if (AParent.Controls[I] is TWinControl) and AParent.Controls[I].Visible and AParent.Controls[I].Enabled and IsContentControl(AParent.Controls[I]) then
        LChildren.Add(TWinControl(AParent.Controls[I]));
    LChildren.Sort(TComparer<TWinControl>.Construct(
      function(const A, B: TWinControl): Integer
      begin
        if A.Top <> B.Top then
          Result := A.Top - B.Top
        else
          Result := A.Left - B.Left;
      end));
    for I := 0 to LChildren.Count - 1 do
      if IsViewControl(LChildren[I]) then
      begin
        if LChildren[I].CanFocus then
          AViews.Add(LChildren[I]);
        // a view that holds other views (a list with its search box) is entered itself only
      end
      else if (LChildren[I] is TPageControl) and (TPageControl(LChildren[I]).ActivePage <> nil) then
        CollectViews(TPageControl(LChildren[I]).ActivePage, AViews)
      else
        CollectViews(LChildren[I], AViews);
  finally
    LChildren.Free;
  end;
end;

// The focus goes to the next view of the window (the lists, the tree, the bytes, the text boxes); Tab goes control by control
procedure TLensCommands.PaneStep(const AForward: Boolean);
var
  LForm: TCustomForm;
  LViews: TList<TWinControl>;
  I, LCurrent, LStep: Integer;
begin
  if not (Owner is TCustomForm) then
    Exit;
  LForm := TCustomForm(Owner);
  LViews := TList<TWinControl>.Create;
  try
    CollectViews(LForm, LViews);
    if LViews.Count = 0 then
      Exit;
    LCurrent := -1;
    if LForm.ActiveControl <> nil then
      for I := 0 to LViews.Count - 1 do
        if (LViews[I] = LForm.ActiveControl) or LViews[I].ContainsControl(LForm.ActiveControl) then
        begin
          LCurrent := I;
          Break;
        end;
    if AForward then
      LStep := 1
    else
      LStep := -1;
    if LCurrent < 0 then
    begin
      if AForward then
        LCurrent := LViews.Count - 1
      else
        LCurrent := 0;
    end;
    LViews[(LCurrent + LStep + LViews.Count) mod LViews.Count].SetFocus;
  finally
    LViews.Free;
  end;
end;

// The tab control that holds the focus; when the focus is outside of all tabs, the biggest tab control that is shown
function FindPageControl(AForm: TCustomForm): TPageControl;
var
  LBest: TPageControl;
  LBestArea: Int64;

  procedure Walk(AParent: TWinControl);
  var
    I: Integer;
    LArea: Int64;
  begin
    for I := 0 to AParent.ControlCount - 1 do
      if AParent.Controls[I].Visible and (AParent.Controls[I] is TWinControl) then
      begin
        if AParent.Controls[I] is TPageControl then
        begin
          LArea := Int64(AParent.Controls[I].Width) * AParent.Controls[I].Height;
          if LArea > LBestArea then
          begin
            LBestArea := LArea;
            LBest := TPageControl(AParent.Controls[I]);
          end;
        end;
        Walk(TWinControl(AParent.Controls[I]));
      end;
  end;

var
  LControl: TWinControl;
begin
  LControl := AForm.ActiveControl;
  while LControl <> nil do
  begin
    if LControl is TPageControl then
      Exit(TPageControl(LControl));
    LControl := LControl.Parent;
  end;
  LBest := nil;
  LBestArea := 0;
  Walk(AForm);
  Result := LBest;
end;

procedure TLensCommands.TabStep(const AForward: Boolean);
var
  LTabs: TPageControl;
begin
  if not (Owner is TCustomForm) then
    Exit;
  LTabs := FindPageControl(TCustomForm(Owner));
  if (LTabs <> nil) and (LTabs.PageCount > 1) then
    LTabs.SelectNextPage(AForward, True);
end;

procedure TLensCommands.CmdNextTab(Sender: TObject);
begin
  TabStep(True);
end;

procedure TLensCommands.CmdPrevTab(Sender: TObject);
begin
  TabStep(False);
end;

procedure TLensCommands.CmdNextPane(Sender: TObject);
begin
  PaneStep(True);
end;

procedure TLensCommands.CmdPrevPane(Sender: TObject);
begin
  PaneStep(False);
end;

procedure TLensCommands.CmdPalette(Sender: TObject);
begin
  if Owner is TCustomForm then
    ShowShortcutWindow(Self, 'Commands - ' + TCustomForm(Owner).Caption, True);
end;

procedure TLensCommands.CmdSnapshot(Sender: TObject);
var
  LExtra: string;
begin
  LExtra := '';
  if Assigned(FOnDescribe) then
    LExtra := FOnDescribe();
  if Owner is TCustomForm then
    SaveSnapshot(TCustomForm(Owner), LExtra);
end;

destructor TLensCommands.Destroy;
begin
  FFlowSteps.Free;
  FHistory.Free;
  FKeys.Free;
  FChecks.Free;
  FProbes.Free;
  FIds.Free;
  FGroups.Free;
  FOrder.Free;
  FById.Free;
  inherited Destroy;
end;

function TLensCommands.GetCount: Integer;
begin
  Result := FOrder.Count;
end;

function TLensCommands.Add(const AGroup, AId, ACaption, AHint: string; AShortCut: TShortCut; const AExecute: TNotifyEvent; const AProbe: TLensProbe): TAction;
begin
  Result := TAction.Create(Self);
  Result.ActionList := FActions;
  Result.Caption := ACaption;
  Result.ShortCut := AShortCut;
  if AShortCut <> 0 then
    Result.Hint := AHint + ' (' + ShortCutToText(AShortCut) + ')'
  else
    Result.Hint := AHint;
  Result.ImageIndex := -1;
  Result.OnExecute := AExecute;
  FById.AddOrSetValue(LowerCase(AId), Result);
  FOrder.Add(Result);
  FGroups.AddOrSetValue(Result, AGroup);
  FIds.AddOrSetValue(Result, LowerCase(AId));
  FKeys.AddOrSetValue(Result, AShortCut);
  Result.Tag := FOrder.Count - 1;
  if Assigned(AProbe) then
    FProbes.AddOrSetValue(Result, AProbe);
end;

function TLensCommands.Find(const AId: string): TAction;
begin
  if not FById.TryGetValue(LowerCase(AId), Result) then
    Result := nil;
end;

function TLensCommands.FlowFolder: string;
begin
  Result := IncludeTrailingPathDelimiter(ExtractFilePath(ParamStr(0))) + 'flows';
end;

// the commands that are not steps of a work: they end or open the steps themselves
function NotAStep(const AId: string): Boolean;
begin
  Result := (Pos('.flow_', AId) > 0) or (Copy(AId, Length(AId) - 4, 5) = '.exit') or (Copy(AId, Length(AId) - 5, 6) = '.close');
end;

procedure TLensCommands.NoteStep(const AId: string);
begin
  if FReplaying or NotAStep(AId) then
    Exit;
  FHistory.Add(AId);
  if FHistory.Count > 500 then
    FHistory.Delete(0);
end;

procedure TLensCommands.ActionExecuted(Action: TBasicAction; var Handled: Boolean);
var
  LId: string;
begin
  Handled := False;
  if (Action is TAction) and FIds.TryGetValue(TAction(Action), LId) then
    NoteStep(LId);
end;

function TLensCommands.HistoryCount: Integer;
begin
  Result := FHistory.Count;
end;

procedure TLensCommands.ClearHistory;
begin
  FHistory.Clear;
end;

function TLensCommands.SaveFlow(const AFileName: string): Boolean;
var
  LLines: TStringList;
  I: Integer;
begin
  LLines := TStringList.Create;
  try
    LLines.Add('# a flow of NativeLens: the commands of one work, run again with /flow:<file> or from the File menu');
    LLines.Add('# recorded ' + FormatDateTime('yyyy-mm-dd hh:nn', Now));
    for I := 0 to FHistory.Count - 1 do
      LLines.Add('run ' + FHistory[I]);
    try
      LLines.SaveToFile(AFileName, TEncoding.UTF8);
      Result := True;
    except
      on Exception do
        Result := False;
    end;
  finally
    LLines.Free;
  end;
end;

function TLensCommands.StartFlow(const AFileName: string; out AMessage: string): Boolean;
var
  LLines: TStringList;
  LFlow: TFlow;
  LStep: TFlowStep;
  I: Integer;
begin
  Result := False;
  AMessage := '';
  if FFlowSteps.Count > 0 then
  begin
    AMessage := 'A flow is still running';
    Exit;
  end;
  LLines := TStringList.Create;
  try
    try
      LLines.LoadFromFile(AFileName);
    except
      on E: Exception do
      begin
        AMessage := 'The file cannot be read: ' + E.Message;
        Exit;
      end;
    end;
    LFlow := ParseFlow(LLines.Text);
  finally
    LLines.Free;
  end;
  if Length(LFlow.Errors) > 0 then
  begin
    AMessage := LFlow.Errors[0];
    Exit;
  end;
  for I := 0 to High(LFlow.Steps) do
  begin
    LStep := LFlow.Steps[I];
    if (LStep.Verb = 'run') and (LStep.Arg <> '') then
      FFlowSteps.Add('run ' + LStep.Arg)
    else if (LStep.Verb = 'delay') and (StrToIntDef(LStep.Arg, 0) > 0) then
      FFlowSteps.Add('delay ' + LStep.Arg)
    else if (Pos('.', LStep.Verb) > 1) and (LStep.Arg = '') then
      FFlowSteps.Add('run ' + LStep.Verb);
  end;
  if FFlowSteps.Count = 0 then
  begin
    AMessage := 'The flow has no commands';
    Exit;
  end;
  if FFlowTimer = nil then
  begin
    FFlowTimer := TTimer.Create(Self);
    FFlowTimer.OnTimer := FlowTick;
  end;
  FFlowTimer.Interval := 200;
  FFlowTimer.Enabled := True;
  Result := True;
end;

procedure TLensCommands.FlowTick(Sender: TObject);
var
  LStep: string;
begin
  if FFlowSteps.Count = 0 then
  begin
    FFlowTimer.Enabled := False;
    Exit;
  end;
  LStep := FFlowSteps[0];
  FFlowSteps.Delete(0);
  FFlowTimer.Interval := 400;
  if Copy(LStep, 1, 6) = 'delay ' then
    FFlowTimer.Interval := StrToIntDef(Copy(LStep, 7, MaxInt), 400)
  else if Copy(LStep, 1, 4) = 'run ' then
  begin
    FReplaying := True;
    try
      Run(Copy(LStep, 5, MaxInt));
    finally
      FReplaying := False;
    end;
  end;
end;

procedure TLensCommands.FlowRunClick(Sender: TObject);
var
  LDialog: TLensOpenDialog;
  LMessage: string;
begin
  LDialog := TLensOpenDialog.Create(nil);
  try
    ForceDirectories(FlowFolder);
    LDialog.InitialDir := FlowFolder;
    LDialog.Filter := 'Flow files (*.flow)|*.flow|Text files (*.txt)|*.txt|All files|*.*';
    LDialog.Title := 'Run a flow';
    if LDialog.Execute and not StartFlow(LDialog.FileName, LMessage) then
      LensMessageDlg(LMessage, mtWarning, [mbOK], 0);
  finally
    LDialog.Free;
  end;
end;

procedure TLensCommands.FlowSaveClick(Sender: TObject);
var
  LDialog: TLensSaveDialog;
begin
  if FHistory.Count = 0 then
  begin
    LensMessageDlg('No steps have been noted yet: choose the commands of your work first, then save them as a flow.', mtInformation, [mbOK], 0);
    Exit;
  end;
  LDialog := TLensSaveDialog.Create(nil);
  try
    ForceDirectories(FlowFolder);
    LDialog.InitialDir := FlowFolder;
    LDialog.Filter := 'Flow files (*.flow)|*.flow|All files|*.*';
    LDialog.DefaultExt := 'flow';
    if FHistory.Count = 1 then
      LDialog.Title := 'Save the 1 step as a flow'
    else
      LDialog.Title := Format('Save the %d steps as a flow', [FHistory.Count]);
    LDialog.Options := LDialog.Options + [ofOverwritePrompt];
    if LDialog.Execute and not SaveFlow(LDialog.FileName) then
      LensMessageDlg('The file could not be written: ' + LDialog.FileName, mtError, [mbOK], 0);
  finally
    LDialog.Free;
  end;
end;

procedure TLensCommands.FlowClearClick(Sender: TObject);
begin
  ClearHistory;
end;

procedure TLensCommands.RegisterFlowCommands(const APrefix: string);
begin
  Add('File', APrefix + '.flow_run', 'Run a flow...', 'Run the steps of a flow file one after the other', 0, FlowRunClick);
  Add('File', APrefix + '.flow_save', 'Save the steps as a flow...', 'Save the commands you chose so far as a flow file', 0, FlowSaveClick);
  Add('File', APrefix + '.flow_clear', 'Forget the noted steps', 'Start noting the steps again from here', 0, FlowClearClick);
end;

function TLensCommands.AddForItem(const AGroup, AId, AHint: string; const AItem: TMenuItem): TAction;
var
  LRunner: TLensItemRunner;
  LCaption: string;
begin
  LRunner := TLensItemRunner.Create(Self, AItem);
  LCaption := StringReplace(AItem.Caption, '&', '', [rfReplaceAll]);
  // the shortcut stays with the menu item; the action gets none, so that the key is not handled twice
  Result := Add(AGroup, AId, LCaption, AHint, 0, LRunner.Execute,
    function: Boolean
    begin
      Result := AItem.Enabled and AItem.Visible;
    end);
  LRunner.Hook(Self, LowerCase(AId));
  FKeys.AddOrSetValue(Result, AItem.ShortCut);
  if AItem.ShortCut <> 0 then
    Result.Hint := AHint + ' (' + ShortCutToText(AItem.ShortCut) + ')';
end;

procedure TLensCommands.SaveTable(const AFileName: string);
var
  LText: TStringList;
begin
  LText := TStringList.Create;
  try
    LText.Text := Table;
    LText.SaveToFile(AFileName, TEncoding.UTF8);
  finally
    LText.Free;
  end;
end;

function TLensCommands.HandleShortCut(var AMsg: TWMKey): Boolean;
var
  LKey: TShortCut;
  LAction: TAction;
  LProbe: TLensProbe;
  LId: string;
begin
  Result := False;
  LKey := ShortCut(AMsg.CharCode, KeyDataToShiftState(AMsg.KeyData));
  if LKey = 0 then
    Exit;
  for LAction in FOrder do
    if LAction.ShortCut = LKey then
    begin
      if FProbes.TryGetValue(LAction, LProbe) then
        LAction.Enabled := LProbe();
      if LAction.Enabled and Assigned(LAction.OnExecute) then
        LAction.Execute
      else if Assigned(FOnNotPossible) and FIds.TryGetValue(LAction, LId) then
        FOnNotPossible(LId, LAction.Caption);
      Exit(True);
    end;
end;

function TLensCommands.HandleAppShortCut(var AMsg: TWMKey): Boolean;
var
  LKey: TShortCut;
  LAction: TAction;
  LId: string;
begin
  Result := False;
  LKey := ShortCut(AMsg.CharCode, KeyDataToShiftState(AMsg.KeyData));
  if LKey = 0 then
    Exit;
  for LAction in FOrder do
    if (LAction.ShortCut = LKey) and FIds.TryGetValue(LAction, LId) and (Copy(LId, 1, 4) = 'app.') then
    begin
      LAction.Execute;
      Exit(True);
    end;
end;

function TLensCommands.HandleItemShortCut(var AMsg: TWMKey; AFocus: TControl): Boolean;
var
  LKey: TShortCut;
  LShift: TShiftState;
  LAction: TAction;
  LId: string;
  LShortCut: TShortCut;
  LProbe: TLensProbe;
begin
  Result := False;
  LShift := KeyDataToShiftState(AMsg.KeyData);
  LKey := ShortCut(AMsg.CharCode, LShift);
  if LKey = 0 then
    Exit;
  // a text input keeps the keys without Ctrl and Alt for its own editing
  if (AFocus is TCustomEdit) and not (ssCtrl in LShift) and not (ssAlt in LShift) then
    Exit;
  if (AFocus <> nil) and ((Pos('Editor', AFocus.ClassName) > 0) or (Pos('TextBox', AFocus.ClassName) > 0)) and not (ssCtrl in LShift) and not (ssAlt in LShift) then
    Exit;
  for LAction in FOrder do
    if FIds.TryGetValue(LAction, LId) and (Copy(LId, 1, 4) <> 'app.') and FKeys.TryGetValue(LAction, LShortCut) and (LShortCut = LKey) then
    begin
      if FProbes.TryGetValue(LAction, LProbe) then
        LAction.Enabled := LProbe();
      if LAction.Enabled and Assigned(LAction.OnExecute) then
        LAction.Execute
      else if Assigned(FOnNotPossible) then
        FOnNotPossible(LId, LAction.Caption);
      Exit(True);
    end;
end;

function TLensCommands.Run(const AId: string): Boolean;
var
  LAction: TAction;
  LProbe: TLensProbe;
begin
  LAction := Find(AId);
  // whether the command can be used is asked now (the state of the action is only kept up to date when the program is idle)
  if (LAction <> nil) and FProbes.TryGetValue(LAction, LProbe) then
    LAction.Enabled := LProbe();
  Result := (LAction <> nil) and LAction.Enabled and Assigned(LAction.OnExecute);
  LogDebug('command ' + AId + IfThen(Result, '', ' (not possible now)'));
  if Result then
    LAction.Execute
  else if (LAction <> nil) and Assigned(FOnNotPossible) then
    FOnNotPossible(LowerCase(AId), LAction.Caption);
end;

procedure TLensCommands.ActionUpdate(Action: TBasicAction; var Handled: Boolean);
var
  LProbe: TLensProbe;
begin
  if (Action is TAction) and FChecks.TryGetValue(TAction(Action), LProbe) then
    TAction(Action).Checked := LProbe();
  if (Action is TAction) and FProbes.TryGetValue(TAction(Action), LProbe) then
  begin
    TAction(Action).Enabled := LProbe();
    Handled := True;
  end;
end;

procedure TLensCommands.SetCheck(const AId: string; const AProbe: TLensProbe);
var
  LAction: TAction;
begin
  LAction := Find(AId);
  if LAction <> nil then
  begin
    FChecks.AddOrSetValue(LAction, AProbe);
  end;
end;

function TLensCommands.AddItem(const AMenu: TPopupMenu; const AId: string): TMenuItem;
var
  LAction: TAction;
begin
  Result := TMenuItem.Create(AMenu);
  if AId = '-' then
    Result.Caption := '-'
  else
  begin
    LAction := Find(AId);
    if LAction = nil then
    begin
      Result.Free;
      raise Exception.CreateFmt('Unknown command: %s', [AId]);
    end;
    Result.Action := LAction;
  end;
  AMenu.Items.Add(Result);
end;

// The caption with the letter for Alt: the first letter that no other menu of the bar uses (the caption of an item that has one already is kept)
function MnemonicCaption(const ABar: TThemedMenuBar; const ACaption: string): string;
var
  I, J: Integer;
  LUsed: string;
  LCaption: string;
begin
  Result := ACaption;
  if Pos('&', ACaption) > 0 then
    Exit;
  LUsed := '';
  for I := 0 to ABar.LeftItems.Count - 1 do
  begin
    LCaption := ABar.LeftItems[I].Caption;
    J := Pos('&', LCaption);
    if (J > 0) and (J < Length(LCaption)) then
      LUsed := LUsed + UpperCase(LCaption[J + 1]);
  end;
  for I := 1 to Length(ACaption) do
    if CharInSet(ACaption[I], ['A'..'Z', 'a'..'z']) and (Pos(UpperCase(ACaption[I]), LUsed) = 0) then
      Exit(Copy(ACaption, 1, I - 1) + '&' + Copy(ACaption, I, MaxInt));
end;

procedure AddMenuMnemonics(const ABar: TThemedMenuBar);
var
  I: Integer;
begin
  for I := 0 to ABar.LeftItems.Count - 1 do
    ABar.LeftItems[I].Caption := MnemonicCaption(ABar, ABar.LeftItems[I].Caption);
end;

function TLensCommands.AddMenu(const ABar: TThemedMenuBar; const ACaption: string; const AIds: array of string): TThemedPopupMenu;
var
  LItem: TThemedMenuBarItem;
  I: Integer;
begin
  Result := TThemedPopupMenu.Create(ABar.Owner);
  Result.Images := FImages;
  for I := 0 to High(AIds) do
    AddItem(Result, AIds[I]);
  LItem := ABar.LeftItems.Add;
  LItem.Caption := MnemonicCaption(ABar, ACaption);
  LItem.DropDownMenu := Result;
end;

procedure TLensCommands.AddToolButtons(const ABar: TThemedToolBar; const AIds: array of string);
var
  LButton: TThemedToolButton;
  LSeparator: TThemedSeparator;
  LAction: TAction;
  I: Integer;
begin
  ABar.BeginUpdate;
  try
    for I := 0 to High(AIds) do
      if AIds[I] = '-' then
      begin
        LSeparator := TThemedSeparator.Create(ABar);
        LSeparator.Parent := ABar;
        LSeparator.Orientation := tsoVertical;
      end
      else
      begin
        LAction := Find(AIds[I]);
        if LAction = nil then
          raise Exception.CreateFmt('Unknown command: %s', [AIds[I]]);
        LButton := TThemedToolButton.Create(ABar);
        LButton.Parent := ABar;
        LButton.Images := FImages;
        LButton.ImageSize := FImages.Width;
        LButton.ImageIndex := LAction.ImageIndex;
        LButton.Action := LAction;
        LButton.ShowHint := True;
        LButton.AutoSize := True;
        TipForAction(LButton, LAction);
      end;
  finally
    ABar.EndUpdate;
  end;
end;

// the tip of a tool button: the name of the command in bold, its hint and the shortcut as code
procedure TLensCommands.TipForAction(AControl: TControl; AAction: TAction);
var
  LTitle, LText, LKey: string;
  P: Integer;
begin
  LTitle := StringReplace(AAction.Caption, '&', '', [rfReplaceAll]);
  if LTitle.EndsWith('...') then
    SetLength(LTitle, Length(LTitle) - 3);
  LText := AAction.Hint;
  LKey := '';
  if LText.EndsWith(')') then
  begin
    P := LText.LastDelimiter('(') + 1;
    if (P > 0) and (TextToShortCut(Copy(LText, P + 1, Length(LText) - P - 1)) <> 0) then
    begin
      LKey := Copy(LText, P + 1, Length(LText) - P - 1);
      LText := Trim(Copy(LText, 1, P - 1));
    end;
  end;
  if LKey <> '' then
    LText := LText + '<br/><code>' + LKey + '</code>';
  SetTip(AControl, LTitle, LText);
end;

procedure TLensCommands.SetTip(AControl: TControl; const ATitle, AText: string);
begin
  AControl.ShowHint := True;
  FToolTip.SetToolTip(AControl, '<b>' + ATitle + '</b><br/>' + AText);
end;

function TLensCommands.IconButton(AButton: TThemedButton; const AIconNames: array of string; const ATitle, AText: string): Boolean;
var
  LFile: string;
  LIcon: TIcon;
  LSibling: TControl;
  I, LDelta, LNewWidth: Integer;
begin
  Result := False;
  SetTip(AButton, ATitle, AText);
  // done before (a window that is shown again): the picture is there
  if (AButton.Images = FImages) and (AButton.ImageIndex >= 0) then
    Exit(True);
  LFile := '';
  for I := 0 to High(AIconNames) do
  begin
    LFile := IconFile(AIconNames[I]);
    if (LFile <> '') and SameText(ExtractFileExt(LFile), '.png') then
      Break;
    LFile := '';
  end;
  if LFile = '' then
    Exit;
  LIcon := PngFileToIcon(LFile, FImages.Width);
  if LIcon = nil then
    Exit;
  try
    AButton.Images := FImages;
    AButton.ImageSize := FImages.Width;
    AButton.ImageIndex := FImages.AddIcon(LIcon);
  finally
    LIcon.Free;
  end;
  AButton.Caption := '';
  LNewWidth := AButton.Height;
  if LNewWidth < FImages.Width + 14 then
    LNewWidth := FImages.Width + 14;
  LDelta := AButton.Width - LNewWidth;
  if (LDelta > 0) and (AButton.Parent <> nil) then
  begin
    // the buttons to the right on the same line move left
    for I := 0 to AButton.Parent.ControlCount - 1 do
    begin
      LSibling := AButton.Parent.Controls[I];
      if (LSibling <> AButton) and (LSibling.Align = alNone) and (LSibling.Left > AButton.Left) and not (akRight in LSibling.Anchors) and
        (LSibling.Top < AButton.Top + AButton.Height) and (LSibling.Top + LSibling.Height > AButton.Top) then
        LSibling.Left := LSibling.Left - LDelta;
    end;
    AButton.Width := LNewWidth;
  end;
  Result := True;
end;

// the icon that stands for a command until it has a file of its own (a command of the hex window takes the picture of a similar command of another window)
function IconAlias(const AId: string): string;
const
  Pairs: array[0..123] of array[0..1] of string = (
    ('hex.anomalies', 'pe.checksum'),
    ('hex.back', 'btn.back'),
    ('hex.bookmark', 'btn.bookmark'),
    ('hex.bookmark_next', 'pe.find_next'),
    ('hex.bookmark_prev', 'pe.find_prev'),
    ('hex.close', 'pe.close'),
    ('hex.compare', 'pe.compare'),
    ('hex.compare_clear', 'main.scan_clear'),
    ('hex.copy_ascii', 'main.copy_path'),
    ('hex.copy_base64', 'main.copy_path'),
    ('hex.copy_c', 'main.copy_path'),
    ('hex.copy_checklist', 'main.copy_path'),
    ('hex.copy_csharp', 'main.copy_path'),
    ('hex.copy_csv', 'main.copy_path'),
    ('hex.copy_delphi', 'main.copy_path'),
    ('hex.copy_disasm', 'main.copy_path'),
    ('hex.copy_disasm_html', 'main.copy_path'),
    ('hex.copy_dump', 'main.copy_path'),
    ('hex.copy_go', 'main.copy_path'),
    ('hex.copy_hex', 'main.copy_path'),
    ('hex.copy_html', 'main.copy_path'),
    ('hex.copy_json', 'main.copy_path'),
    ('hex.copy_markdown', 'main.copy_path'),
    ('hex.copy_offset_dec', 'main.copy_path'),
    ('hex.copy_offset_hex', 'main.copy_path'),
    ('hex.copy_python', 'main.copy_path'),
    ('hex.copy_reversehex', 'main.copy_path'),
    ('hex.copy_rust', 'main.copy_path'),
    ('hex.copy_sql', 'main.copy_path'),
    ('hex.copy_utf16be', 'main.copy_path'),
    ('hex.copy_utf16le', 'main.copy_path'),
    ('hex.copy_utf8', 'main.copy_path'),
    ('hex.copy_yara', 'pe.yara'),
    ('hex.copy_yarahex', 'main.copy_path'),
    ('hex.copy_yaratext', 'main.copy_path'),
    ('hex.delete', 'btn.remove'),
    ('hex.diff_next', 'pe.find_next'),
    ('hex.diff_prev', 'pe.find_prev'),
    ('hex.disasm', 'btn.disasm'),
    ('hex.entropy_map', 'main.analyze_image'),
    ('hex.entry', 'pe.entry'),
    ('hex.fill', 'pe.fill'),
    ('hex.find', 'pe.find'),
    ('hex.find_all', 'pe.find'),
    ('hex.find_next', 'pe.find_next'),
    ('hex.find_prev', 'pe.find_prev'),
    ('hex.find_selection', 'pe.find'),
    ('hex.folder_search', 'main.open_location'),
    ('hex.forward', 'btn.forward'),
    ('hex.functions_find', 'pe.find'),
    ('hex.goto', 'btn.goto'),
    ('hex.hash', 'pe.hash_copy'),
    ('hex.import_file', 'pe.open'),
    ('hex.new_window', 'btn.new_window'),
    ('hex.next_anomaly', 'pe.find_next'),
    ('hex.next_block', 'pe.find_next'),
    ('hex.next_embedded', 'pe.find_next'),
    ('hex.next_function', 'pe.find_next'),
    ('hex.next_string', 'pe.find_next'),
    ('hex.next_user', 'pe.find_next'),
    ('hex.next_yara', 'pe.find_next'),
    ('hex.nop', 'pe.nop'),
    ('hex.open', 'pe.open'),
    ('hex.open_folder', 'main.open_location'),
    ('hex.open_new', 'pe.open'),
    ('app.palette', 'pe.find'),
    ('app.snapshot', 'pe.report'),
    ('app.next_pane', 'pe.find_next'),
    ('app.next_tab', 'pe.find_next'),
    ('app.prev_tab', 'pe.find_prev'),
    ('app.prev_pane', 'pe.find_prev'),
    ('hex.part_save', 'pe.save_sections'),
    ('hex.prev_anomaly', 'pe.find_prev'),
    ('hex.prev_block', 'pe.find_prev'),
    ('hex.prev_embedded', 'pe.find_prev'),
    ('hex.prev_function', 'pe.find_prev'),
    ('hex.prev_string', 'pe.find_prev'),
    ('hex.prev_user', 'pe.find_prev'),
    ('hex.prev_yara', 'pe.find_prev'),
    ('hex.project_load', 'main.open_capture'),
    ('hex.project_save', 'main.snapshot_save'),
    ('hex.redo', 'pe.redo'),
    ('hex.region_next', 'pe.find_next'),
    ('hex.region_prev', 'pe.find_prev'),
    ('hex.regions_load', 'main.open_reports'),
    ('hex.regions_save', 'main.export_list'),
    ('hex.replace', 'pe.replace'),
    ('hex.save', 'btn.save'),
    ('hex.save_as', 'pe.save_as'),
    ('hex.save_selection', 'pe.save_sections'),
    ('hex.screenshot', 'main.export_report'),
    ('hex.script_again', 'main.refresh'),
    ('hex.script_folder', 'main.open_location'),
    ('hex.script_run', 'main.flow_run'),
    ('hex.shortcuts', 'pe.shortcuts'),
    ('hex.stats', 'pe.report'),
    ('hex.strings', 'main.open_log'),
    ('hex.struct', 'main.tree_mode'),
    ('hex.text_view', 'main.open_log'),
    ('hex.transform', 'pe.realign'),
    ('hex.undo', 'pe.undo'),
    ('hex.visual', 'main.analyze_image'),
    ('hex.xrefs', 'pe.find'),
    ('hex.yara_corpus', 'pe.yara'),
    ('hex.yara_rules', 'pe.yara'),
    ('hex.yara_scan', 'pe.yara'),
    ('restore.open', 'pe.open'),
    ('restore.folder', 'main.open_location'),
    ('restore.analyze', 'main.refresh'),
    ('restore.replace', 'pe.imports'),
    ('restore.headers', 'pe.repair'),
    ('restore.checksum', 'pe.checksum'),
    ('restore.undo', 'pe.undo'),
    ('restore.redo', 'pe.redo'),
    ('restore.reset', 'main.scan_clear'),
    ('restore.save_image', 'pe.save_as'),
    ('restore.save_plan', 'pe.patch_save'),
    ('restore.load_plan', 'pe.patch_load'),
    ('restore.report', 'pe.report'),
    ('restore.close', 'pe.close'),
    ('restore.open_output', 'main.open_pe'),
    ('restore.show_output', 'main.open_location'),
    ('restore.open_source_pe', 'main.open_pe'),
    ('pe.restore', 'pe.imports')
  );
var
  I: Integer;
begin
  for I := 0 to High(Pairs) do
    if Pairs[I][0] = AId then
      Exit(Pairs[I][1]);
  Result := '';
end;

function TLensCommands.IconFile(const AId: string): string;
const
  Extensions: array[0..2] of string = ('.png', '.ico', '.bmp');
var
  I: Integer;
  LName: string;
begin
  LName := AId;
  while LName <> '' do
  begin
    for I := 0 to High(Extensions) do
    begin
      Result := IncludeTrailingPathDelimiter(FIconFolder) + LName + Extensions[I];
      if FileExists(Result) then
        Exit;
    end;
    // no file of its own: the picture of the alias
    if LName = AId then
      LName := IconAlias(AId)
    else
      LName := '';
  end;
  Result := '';
end;

function TLensCommands.LoadPicture(const AFileName: string; ABitmap: TBitmap): Boolean;
var
  LSource: TBitmap;
  LIcon: TIcon;
begin
  Result := False;
  ABitmap.PixelFormat := pf32bit;
  ABitmap.SetSize(FImages.Width, FImages.Height);
  ABitmap.AlphaFormat := afIgnored;
  ABitmap.Canvas.Brush.Color := clBlack;
  ABitmap.Canvas.FillRect(Rect(0, 0, ABitmap.Width, ABitmap.Height));
  try
    if SameText(ExtractFileExt(AFileName), '.ico') then
    begin
      LIcon := TIcon.Create;
      try
        LIcon.LoadFromFile(AFileName);
        ABitmap.Canvas.Draw(0, 0, LIcon);
        Result := True;
      finally
        LIcon.Free;
      end;
    end
    else
    begin
      LSource := TBitmap.Create;
      try
        LSource.LoadFromFile(AFileName);
        ABitmap.Canvas.StretchDraw(Rect(0, 0, ABitmap.Width, ABitmap.Height), LSource);
        Result := True;
      finally
        LSource.Free;
      end;
    end;
  except
    on Exception do
      Result := False;
  end;
end;

var
  GButtonHelper: TLensCommands;

function ButtonHelper: TLensCommands;
begin
  if GButtonHelper = nil then
  begin
    GButtonHelper := TLensCommands.Create(Application);
    GButtonHelper.LoadIcons(DefaultIconFolder);
  end;
  Result := GButtonHelper;
end;

// <folder>\<theme>\<size> if it exists, then <folder>\dark or light by the colour theme in use, then <folder> itself (the flat default)
function ResolveIconFolder(const ABase: string; ASize: Integer): string;
var
  LName: string;
  LDark: Boolean;
begin
  LName := LowerCase(StringReplace(Trim(IconThemeName), ' ', '-', [rfReplaceAll]));
  if LName <> '' then
  begin
    Result := IncludeTrailingPathDelimiter(ABase) + LName + '\' + IntToStr(ASize);
    if DirectoryExists(Result) then
      Exit;
  end;
  LDark := True;
  if (ThemeManager <> nil) and (ThemeManager.CurrentTheme <> nil) then
    LDark := ThemeManager.CurrentTheme.IsDark;
  if LDark then LName := 'dark' else LName := 'light';
  Result := IncludeTrailingPathDelimiter(ABase) + LName + '\' + IntToStr(ASize);
  if DirectoryExists(Result) then
    Exit;
  Result := ABase;
end;

function TLensCommands.LoadIcons(const AFolder: string): Integer;
var
  LAction: TAction;
  LFile, LId: string;
  LBitmap: TBitmap;
  LIcon: TIcon;
  LPair: TPair<string, TAction>;
begin
  Result := 0;
  FIconFolder := ResolveIconFolder(AFolder, FImages.Width);
  FImages.Clear;
  for LAction in FOrder do
    LAction.ImageIndex := -1;
  if not DirectoryExists(FIconFolder) then
    Exit;
  for LPair in FById do
  begin
    LAction := LPair.Value;
    LId := LPair.Key;
    LFile := IconFile(LId);
    if LFile = '' then
      Continue;
    if SameText(ExtractFileExt(LFile), '.png') then
    begin
      // a PNG becomes an icon with its alpha channel (the themed controls draw the icon of the image list)
      LIcon := PngFileToIcon(LFile, FImages.Width);
      if LIcon <> nil then
        try
          LAction.ImageIndex := FImages.AddIcon(LIcon);
          Inc(Result);
        finally
          LIcon.Free;
        end;
      Continue;
    end;
    LBitmap := TBitmap.Create;
    try
      if LoadPicture(LFile, LBitmap) then
      begin
        LAction.ImageIndex := FImages.Add(LBitmap, nil);
        Inc(Result);
      end;
    finally
      LBitmap.Free;
    end;
  end;
end;

function TLensCommands.Info(AIndex: Integer): TLensCommandInfo;
var
  LAction: TAction;
begin
  LAction := FOrder[AIndex];
  Result.Group := '';
  FGroups.TryGetValue(LAction, Result.Group);
  Result.Id := '';
  FIds.TryGetValue(LAction, Result.Id);
  Result.Caption := LAction.Caption;
  if not FKeys.TryGetValue(LAction, Result.ShortCut) then
    Result.ShortCut := LAction.ShortCut;
  Result.Hint := LAction.Hint;
  Result.HasIcon := LAction.ImageIndex >= 0;
end;

function TLensCommands.ShortcutList: string;
var
  I: Integer;
  LInfo: TLensCommandInfo;
  LGroup: string;
begin
  Result := '';
  LGroup := '';
  for I := 0 to FOrder.Count - 1 do
  begin
    LInfo := Info(I);
    if LInfo.ShortCut = 0 then
      Continue;
    if LInfo.Group <> LGroup then
    begin
      if Result <> '' then Result := Result + sLineBreak;
      Result := Result + LInfo.Group + sLineBreak;
      LGroup := LInfo.Group;
    end;
    Result := Result + '  ' + ShortCutToText(LInfo.ShortCut) + '   ' + StringReplace(LInfo.Caption, '&', '', [rfReplaceAll]) + sLineBreak;
  end;
end;

function TLensCommands.Table: string;
var
  I: Integer;
  LInfo: TLensCommandInfo;
  LKeys: string;
begin
  Result := '| Group | Command (icon file name) | Caption | Shortcut | Icon present |' + sLineBreak + '|---|---|---|---|---|' + sLineBreak;
  for I := 0 to FOrder.Count - 1 do
  begin
    LInfo := Info(I);
    if LInfo.ShortCut <> 0 then LKeys := ShortCutToText(LInfo.ShortCut) else LKeys := '';
    Result := Result + Format('| %s | %s.png | %s | %s | %s |', [LInfo.Group, LInfo.Id, StringReplace(LInfo.Caption, '|', '/', [rfReplaceAll]), LKeys, YesNoText(LInfo.HasIcon)]) + sLineBreak;
  end;
end;

end.
