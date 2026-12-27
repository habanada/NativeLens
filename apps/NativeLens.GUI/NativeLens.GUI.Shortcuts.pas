// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.Shortcuts;

// The window "Keyboard shortcuts": every command of a window with its shortcut, its group and what it does, with a search box that filters while you type. Enter or a double
// click on a row runs the command. It replaces the message box with a long text.

interface

uses
  NativeLens.GUI.Commands;

// Shows the window (modal); the command that was chosen (Enter, double click) is run after the window is closed
procedure ShowShortcutWindow(const ACommands: TLensCommands; const ATitle: string; const APalette: Boolean = False);

implementation

{$R *.dfm}

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Generics.Collections, System.UITypes, Vcl.Forms, Vcl.Controls, Vcl.Menus, Vcl.Graphics,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager, NimbusForms.Controls.Panel, NimbusForms.Controls.TextBox, NimbusForms.Controls.CheckBox,
  NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList, NativeLens.Layout, NativeLens.GUI.Snapshot;

type
  TShortcutForm = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    SearchBox: TThemedTextBox;
    AllCheck: TThemedCheckBox;
    CountLabel: TThemedLabel;
    ShortcutList: TThemedVirtualList;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure SearchChanged(Sender: TObject);
    procedure SearchEnter(Sender: TObject);
    procedure AllChanged(Sender: TObject);
    procedure ListItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure ListText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure ListActivate(Sender: TObject; AIndex: Integer);
  private
    FCommands: TLensCommands;
    FRows: TList<Integer>;
    FChosen: string;
    FName: string;
    FPalette: Boolean;
    procedure Rebuild;
  public
    destructor Destroy; override;
  end;

// the shortcut as text; '' if the command has none
function KeyText(const AInfo: TLensCommandInfo): string;
begin
  if AInfo.ShortCut = 0 then
    Result := ''
  else
    Result := ShortCutToText(AInfo.ShortCut);
end;

procedure TShortcutForm.Rebuild;
var
  I: Integer;
  LInfo: TLensCommandInfo;
  LQuery: string;
begin
  if FRows = nil then
    Exit;
  LQuery := LowerCase(Trim(SearchBox.Text));
  FRows.Clear;
  for I := 0 to FCommands.Count - 1 do
  begin
    LInfo := FCommands.Info(I);
    if (LInfo.ShortCut = 0) and not AllCheck.Checked and (LQuery = '') then
      Continue;
    if LQuery <> '' then
      if (Pos(LQuery, LowerCase(StringReplace(LInfo.Caption, '&', '', [rfReplaceAll]))) = 0) and (Pos(LQuery, LowerCase(LInfo.Hint)) = 0) and
        (Pos(LQuery, LowerCase(LInfo.Group)) = 0) and (Pos(LQuery, LowerCase(KeyText(LInfo))) = 0) and (Pos(LQuery, LowerCase(LInfo.Id)) = 0) then
        Continue;
    FRows.Add(I);
  end;
  ShortcutList.ItemCount := FRows.Count;
  ShortcutList.RefreshData;
  CountLabel.Caption := Format('%d of %d commands', [FRows.Count, FCommands.Count]);
end;

procedure TShortcutForm.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, FName, [ShortcutList], False);
  ShortcutList.OnGetItem := ListItem;
  ShortcutList.OnGetCellText := ListText;
  ShortcutList.OnItemActivate := ListActivate;
  SearchBox.OnChange := SearchChanged;
  SearchBox.OnEnterPressed := SearchEnter;
  AllCheck.OnCheckedChanged := AllChanged;
  if FPalette then
  begin
    // the command palette: every command, found by a part of its name
    AllCheck.Checked := True;
    AllCheck.Visible := False;
    SearchBox.PlaceholderText := 'A part of the name of a command (Enter runs the first one, Down goes into the list)';
  end;
  Rebuild;
  // The text box passes the focus to its editor when it gets it; at this time the form is not shown yet and the editor cannot take it. So the editor gets the focus
  // itself, once the form is shown (typing starts at once, also when the program is used from the keyboard alone).
  TThread.ForceQueue(nil,
    procedure
    var
      I: Integer;
    begin
      if not Visible then
        Exit;
      for I := 0 to SearchBox.ControlCount - 1 do
        if (SearchBox.Controls[I] is TWinControl) and TWinControl(SearchBox.Controls[I]).CanFocus then
        begin
          TWinControl(SearchBox.Controls[I]).SetFocus;
          Exit;
        end;
      SearchBox.SetFocus;
    end);
end;

procedure TShortcutForm.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, FName, [ShortcutList]);
end;

procedure TShortcutForm.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if (Key = VK_F12) and (Shift = [ssCtrl, ssShift]) then
  begin
    Key := 0;
    SaveSnapshot(Self, 'palette: ' + BoolToStr(FPalette, True) + ', commands shown: ' + IntToStr(FRows.Count));
  end
  else if Key = VK_ESCAPE then
  begin
    Key := 0;
    ModalResult := mrCancel;
  end
  // the focus is in the editor inside the text box, not in the box itself (B-023)
  else if (Key = VK_DOWN) and (ActiveControl <> nil) and ((ActiveControl = SearchBox) or SearchBox.ContainsControl(ActiveControl)) then
  begin
    // from the search box into the list
    Key := 0;
    ShortcutList.SetFocus;
    if ShortcutList.SelectedIndex < 0 then
      ShortcutList.SelectedIndex := 0;
  end;
end;

procedure TShortcutForm.SearchChanged(Sender: TObject);
begin
  Rebuild;
end;

// Enter in the search box runs the first command that matches
procedure TShortcutForm.SearchEnter(Sender: TObject);
begin
  if FRows.Count > 0 then
    ListActivate(ShortcutList, 0);
end;

procedure TShortcutForm.AllChanged(Sender: TObject);
begin
  Rebuild;
end;

procedure TShortcutForm.ListItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
end;

procedure TShortcutForm.ListText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var
  LInfo: TLensCommandInfo;
begin
  if (ARowIndex < 0) or (ARowIndex >= FRows.Count) then
    Exit;
  LInfo := FCommands.Info(FRows[ARowIndex]);
  case AColumn.Tag of
    0: AText := KeyText(LInfo);
    1: AText := StringReplace(LInfo.Caption, '&', '', [rfReplaceAll]);
    2: AText := LInfo.Group;
    3: AText := LInfo.Hint;
  end;
end;

procedure TShortcutForm.ListActivate(Sender: TObject; AIndex: Integer);
begin
  if (AIndex < 0) or (AIndex >= FRows.Count) then
    Exit;
  FChosen := FCommands.Info(FRows[AIndex]).Id;
  // The window is closed when the key or the click is done with: the search box still handles the Enter key (it takes the focus again), which fails in a window that is
  // being closed ("a disabled or invisible window cannot take the focus").
  TThread.ForceQueue(nil,
    procedure
    begin
      ModalResult := mrOk;
    end);
end;

destructor TShortcutForm.Destroy;
begin
  FRows.Free;
  inherited;
end;

procedure ShowShortcutWindow(const ACommands: TLensCommands; const ATitle: string; const APalette: Boolean);
var
  LForm: TShortcutForm;
  LChosen: string;
begin
  LForm := TShortcutForm.Create(Application);
  try
    LForm.FCommands := ACommands;
    LForm.FRows := TList<Integer>.Create;
    LForm.FPalette := APalette;
    if APalette then
      LForm.FName := 'Palette'
    else
      LForm.FName := 'Shortcuts';
    LForm.Caption := ATitle;
    LForm.ShowModal;
    LChosen := LForm.FChosen;
  finally
    LForm.Free;
  end;
  if LChosen <> '' then
    ACommands.Run(LChosen);
end;

initialization
  RegisterClasses([TThemedPanel, TThemedTextBox, TThemedCheckBox, TThemedLabel, TThemedVirtualList]);

end.
