// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.ListCopy;

// What every list view of the programs can do, the same everywhere: Ctrl+C copies the selected rows (tab separated), Ctrl+Shift+C adds the column headers,
// Ctrl+A selects every row. The context menu of each list gets: follow a reference of the row (an address, a file, a module, a process: what the
// form says it means), copy the cell under the mouse, the rows, the rows with the headers, all rows, select all, find in the list (Ctrl+Alt+F, then F3 and
// Shift+F3), save the list as a CSV file. A double click or Enter on a row follows its reference if the list has no action of its own.

interface

uses
  NativeLens.GUI.FileDialogs,
  System.Classes, System.Generics.Collections, Vcl.Menus, NimbusForms.Controls.VirtualList, NimbusForms.Menus.PopupMenu,
  NativeLens.GUI.Follow;

// Rows are the selected ones (all rows when AAll); returns the number of rows copied.
function CopyListRows(const AList: TThemedVirtualList; const AWithHeader, AAll: Boolean): Integer;

// Selects every row (some lists keep only the current row with the built-in command).
procedure SelectEveryRow(const AList: TThemedVirtualList);

// The text of the cells of a row, one after the other
function ListRowText(const AList: TThemedVirtualList; const ARow: Integer; const ASeparator: string = #9): string;

// All rows with the headers as a CSV file (UTF-8, the list separator of the system); returns the number of rows, -1 if the file cannot be written
function SaveListAsCsv(const AList: TThemedVirtualList; const AFileName: string): Integer;

// The next row after ARow (before it when not AForward) with the text in any cell, wrapping around; -1 if there is none
function FindListRow(const AList: TThemedVirtualList; const AText: string; const ARow: Integer; const AForward: Boolean): Integer;

type
  TListCopyHelper = class(TComponent)
  private
    FLists: TArray<TThemedVirtualList>;
    FMenus: TList<TThemedPopupMenu>;
    FPrevPopup: TDictionary<TThemedPopupMenu, TNotifyEvent>;
    FQueries: TDictionary<TThemedVirtualList, string>;
    FHandlers: TFollowHandlers;
    FPopupList: TThemedVirtualList;
    FPopupRow, FPopupColumn: Integer;
    function ListOfMenu(const AItem: TMenuItem): TThemedVirtualList;
    function CurrentRow(const AList: TThemedVirtualList): Integer;
    procedure ListKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
    procedure MenuPopup(Sender: TObject);
    procedure UpdateMenu(const AMenu: TThemedPopupMenu);
    procedure ListActivate(Sender: TObject; AIndex: Integer);
    procedure FollowRow(const AList: TThemedVirtualList; const ARow: Integer);
    procedure FindIn(const AList: TThemedVirtualList; const AForward, AAsk: Boolean);
    procedure FollowItemClick(Sender: TObject);
    procedure CopyCellItemClick(Sender: TObject);
    procedure CopyItemClick(Sender: TObject);
    procedure CopyHeaderItemClick(Sender: TObject);
    procedure CopyAllItemClick(Sender: TObject);
    procedure SelectAllItemClick(Sender: TObject);
    procedure FindItemClick(Sender: TObject);
    procedure FindNextItemClick(Sender: TObject);
    procedure FindPrevItemClick(Sender: TObject);
    procedure SaveCsvItemClick(Sender: TObject);
    function AddItem(const AMenu: TThemedPopupMenu; const ACaption: string; const AClick: TNotifyEvent;
      const AShortCut: string = ''; const ATag: Integer = 0): TMenuItem;
  public
    // Hooks the lists of one form; lists without a context menu get one.
    constructor Create(const AOwner: TComponent; const ALists: array of TThemedVirtualList); reintroduce;
    destructor Destroy; override;
    // What an address, a file, a module and a process in a row mean in this form (an action that is nil is not offered)
    procedure SetHandlers(const AHandlers: TFollowHandlers);
  end;

implementation

uses
  NativeLens.GUI.Dialogs,
  System.SysUtils, System.Types, System.StrUtils, Winapi.Windows, Vcl.Clipbrd, Vcl.Controls, Vcl.Dialogs, Vcl.Forms, NativeLens.Refs;

const
  TagFollow = 9101;
  TagCell = 9102;

procedure SelectEveryRow(const AList: TThemedVirtualList);
var
  I: Integer;
begin
  AList.SelectAll;
  if (AList.ItemCount > 1) and (AList.SelectedCount < AList.ItemCount) then
    for I := 0 to AList.ItemCount - 1 do
      AList.Selected[I] := True;
end;

function CellText(const AList: TThemedVirtualList; const ARow, AColumn: Integer): string;
begin
  Result := '';
  if Assigned(AList.OnGetCellText) then
    AList.OnGetCellText(AList, ARow, AList.Columns[AColumn], Result);
end;

function ListRowText(const AList: TThemedVirtualList; const ARow: Integer; const ASeparator: string): string;
var
  J: Integer;
begin
  Result := '';
  for J := 0 to AList.Columns.Count - 1 do
  begin
    if J > 0 then
      Result := Result + ASeparator;
    Result := Result + CellText(AList, ARow, J);
  end;
end;

function CopyListRows(const AList: TThemedVirtualList; const AWithHeader, AAll: Boolean): Integer;
var
  LBuilder: TStringBuilder;
  LRows: TArray<Integer>;
  I, J: Integer;
begin
  Result := 0;
  if (AList = nil) or (AList.Columns.Count = 0) then
    Exit;
  if AAll then
  begin
    SetLength(LRows, AList.ItemCount);
    for I := 0 to High(LRows) do
      LRows[I] := I;
  end
  else
  begin
    LRows := TArray<Integer>(AList.SelectedIndices);
    if (Length(LRows) = 0) and (AList.SelectedIndex >= 0) then
      LRows := [AList.SelectedIndex];
  end;
  if Length(LRows) = 0 then
    Exit;
  LBuilder := TStringBuilder.Create;
  try
    if AWithHeader then
    begin
      for J := 0 to AList.Columns.Count - 1 do
      begin
        if J > 0 then
          LBuilder.Append(#9);
        LBuilder.Append(AList.Columns[J].HeaderText);
      end;
      LBuilder.Append(#13#10);
    end;
    for I := 0 to High(LRows) do
    begin
      LBuilder.Append(ListRowText(AList, LRows[I]));
      if I < High(LRows) then
        LBuilder.Append(#13#10);
    end;
    Clipboard.AsText := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
  Result := Length(LRows);
end;

function CsvField(const AText, ASeparator: string): string;
begin
  if (Pos(ASeparator, AText) > 0) or (Pos('"', AText) > 0) or (Pos(#13, AText) > 0) or (Pos(#10, AText) > 0) then
    Result := '"' + StringReplace(AText, '"', '""', [rfReplaceAll]) + '"'
  else
    Result := AText;
end;

function SaveListAsCsv(const AList: TThemedVirtualList; const AFileName: string): Integer;
var
  LWriter: TStreamWriter;
  LSeparator: string;
  I, J: Integer;
  LLine: string;
begin
  Result := -1;
  if (AList = nil) or (AList.Columns.Count = 0) then
    Exit;
  LSeparator := FormatSettings.ListSeparator;
  try
    LWriter := TStreamWriter.Create(AFileName, False, TEncoding.UTF8);
    try
      LLine := '';
      for J := 0 to AList.Columns.Count - 1 do
        LLine := LLine + IfThen(J = 0, '', LSeparator) + CsvField(AList.Columns[J].HeaderText, LSeparator);
      LWriter.WriteLine(LLine);
      for I := 0 to AList.ItemCount - 1 do
      begin
        LLine := '';
        for J := 0 to AList.Columns.Count - 1 do
          LLine := LLine + IfThen(J = 0, '', LSeparator) + CsvField(CellText(AList, I, J), LSeparator);
        LWriter.WriteLine(LLine);
      end;
    finally
      LWriter.Free;
    end;
    Result := AList.ItemCount;
  except
    on Exception do
      Result := -1;
  end;
end;

function FindListRow(const AList: TThemedVirtualList; const AText: string; const ARow: Integer; const AForward: Boolean): Integer;
var
  I, LIndex, LCount, LStep: Integer;
begin
  Result := -1;
  LCount := AList.ItemCount;
  if (LCount = 0) or (AText = '') then
    Exit;
  if AForward then LStep := 1 else LStep := -1;
  for I := 1 to LCount do
  begin
    LIndex := ((ARow + LStep * I) mod LCount + LCount) mod LCount;
    if ContainsText(ListRowText(AList, LIndex, ' '), AText) then
      Exit(LIndex);
  end;
end;

constructor TListCopyHelper.Create(const AOwner: TComponent; const ALists: array of TThemedVirtualList);
var
  I: Integer;
  LMenu: TThemedPopupMenu;
begin
  inherited Create(AOwner);
  FMenus := TList<TThemedPopupMenu>.Create;
  FPrevPopup := TDictionary<TThemedPopupMenu, TNotifyEvent>.Create;
  FQueries := TDictionary<TThemedVirtualList, string>.Create;
  SetLength(FLists, Length(ALists));
  for I := 0 to High(ALists) do
  begin
    FLists[I] := ALists[I];
    ALists[I].OnKeyDown := ListKeyDown;
    if not Assigned(ALists[I].OnItemActivate) then
      ALists[I].OnItemActivate := ListActivate;
    if ALists[I].PopupMenu is TThemedPopupMenu then
      LMenu := TThemedPopupMenu(ALists[I].PopupMenu)
    else
    begin
      LMenu := TThemedPopupMenu.Create(Self);
      ALists[I].PopupMenu := LMenu;
    end;
    // a menu that several lists share gets its items once
    if FMenus.IndexOf(LMenu) >= 0 then
      Continue;
    FMenus.Add(LMenu);
    if Assigned(LMenu.OnPopup) then
      FPrevPopup.Add(LMenu, LMenu.OnPopup);
    LMenu.OnPopup := MenuPopup;
    if LMenu.Items.Count > 0 then
      AddItem(LMenu, '-', nil);
    AddItem(LMenu, 'Follow reference', FollowItemClick, '', TagFollow);
    AddItem(LMenu, '-', nil);
    AddItem(LMenu, 'Copy cell', CopyCellItemClick, '', TagCell);
    AddItem(LMenu, 'Copy rows', CopyItemClick, 'Ctrl+C');
    AddItem(LMenu, 'Copy rows with header', CopyHeaderItemClick);
    AddItem(LMenu, 'Copy all rows', CopyAllItemClick);
    AddItem(LMenu, 'Select all', SelectAllItemClick, 'Ctrl+A');
    AddItem(LMenu, '-', nil);
    AddItem(LMenu, 'Find in list...', FindItemClick, 'Ctrl+Alt+F');
    AddItem(LMenu, 'Find next', FindNextItemClick, 'F3');
    AddItem(LMenu, 'Find previous', FindPrevItemClick, 'Shift+F3');
    AddItem(LMenu, 'Save list as CSV...', SaveCsvItemClick);
  end;
end;

destructor TListCopyHelper.Destroy;
begin
  FQueries.Free;
  FPrevPopup.Free;
  FMenus.Free;
  inherited;
end;

procedure TListCopyHelper.SetHandlers(const AHandlers: TFollowHandlers);
begin
  FHandlers := AHandlers;
end;

function TListCopyHelper.AddItem(const AMenu: TThemedPopupMenu; const ACaption: string; const AClick: TNotifyEvent;
  const AShortCut: string; const ATag: Integer): TMenuItem;
begin
  Result := TMenuItem.Create(AMenu);
  Result.Caption := ACaption;
  Result.OnClick := AClick;
  Result.Tag := ATag;
  if AShortCut <> '' then
    Result.ShortCut := TextToShortCut(AShortCut);
  AMenu.Items.Add(Result);
end;

function TListCopyHelper.ListOfMenu(const AItem: TMenuItem): TThemedVirtualList;
var
  LMenu: TMenu;
begin
  Result := nil;
  LMenu := AItem.GetParentMenu;
  if (LMenu is TPopupMenu) and (TPopupMenu(LMenu).PopupComponent is TThemedVirtualList) then
    Result := TThemedVirtualList(TPopupMenu(LMenu).PopupComponent);
  if Result = nil then
    Result := FPopupList;
end;

// the row under the mouse when the menu was opened, else the selected row
function TListCopyHelper.CurrentRow(const AList: TThemedVirtualList): Integer;
begin
  if (AList = FPopupList) and (FPopupRow >= 0) and (FPopupRow < AList.ItemCount) then
    Result := FPopupRow
  else
    Result := AList.SelectedIndex;
end;

procedure TListCopyHelper.MenuPopup(Sender: TObject);
var
  LMenu: TThemedPopupMenu;
  LPrev: TNotifyEvent;
  LPoint: TPoint;
begin
  LMenu := Sender as TThemedPopupMenu;
  if FPrevPopup.TryGetValue(LMenu, LPrev) then
    LPrev(Sender);
  FPopupList := nil;
  FPopupRow := -1;
  FPopupColumn := -1;
  if LMenu.PopupComponent is TThemedVirtualList then
  begin
    FPopupList := TThemedVirtualList(LMenu.PopupComponent);
    LPoint := FPopupList.ScreenToClient(Mouse.CursorPos);
    FPopupRow := FPopupList.ItemAtPos(LPoint);
    FPopupColumn := FPopupList.ColumnAtPos(LPoint);
    if (FPopupRow >= 0) and not FPopupList.Selected[FPopupRow] then
      FPopupList.SelectedIndex := FPopupRow;
  end;
  UpdateMenu(LMenu);
end;

procedure TListCopyHelper.UpdateMenu(const AMenu: TThemedPopupMenu);
var
  I, LRow: Integer;
  LRefs: TArray<TTextRef>;
  LItem: TMenuItem;
begin
  LRow := -1;
  if FPopupList <> nil then
    LRow := CurrentRow(FPopupList);
  LRefs := nil;
  if (FPopupList <> nil) and (LRow >= 0) then
    LRefs := FollowableRefs(ListRowText(FPopupList, LRow, ' '), FHandlers);
  for I := 0 to AMenu.Items.Count - 1 do
  begin
    LItem := AMenu.Items[I];
    case LItem.Tag of
      TagFollow:
        begin
          LItem.Enabled := Length(LRefs) > 0;
          if Length(LRefs) = 1 then
            LItem.Caption := 'Open ' + RefMenuText(LRefs[0])
          else if Length(LRefs) > 1 then
            LItem.Caption := Format('Follow reference (%d places)...', [Length(LRefs)])
          else
            LItem.Caption := 'Follow reference';
        end;
      TagCell:
        LItem.Enabled := (FPopupList <> nil) and (LRow >= 0) and (FPopupColumn >= 0);
    end;
  end;
end;

procedure TListCopyHelper.FollowRow(const AList: TThemedVirtualList; const ARow: Integer);
begin
  if (AList = nil) or (ARow < 0) or (ARow >= AList.ItemCount) then
    Exit;
  FollowReferences(Self, ListRowText(AList, ARow, ' '), [], FHandlers);
end;

procedure TListCopyHelper.ListActivate(Sender: TObject; AIndex: Integer);
begin
  if Sender is TThemedVirtualList then
    FollowRow(TThemedVirtualList(Sender), AIndex);
end;

procedure TListCopyHelper.FindIn(const AList: TThemedVirtualList; const AForward, AAsk: Boolean);
var
  LQuery: string;
  LRow: Integer;
begin
  if AList = nil then
    Exit;
  FQueries.TryGetValue(AList, LQuery);
  if AAsk or (LQuery = '') then
  begin
    if not LensInputQuery('Find in list', 'Text in any column of a row:', LQuery) then
      Exit;
    FQueries.AddOrSetValue(AList, LQuery);
  end;
  LRow := FindListRow(AList, LQuery, AList.SelectedIndex, AForward);
  if LRow < 0 then
    MessageBeep(MB_ICONASTERISK)
  else
  begin
    AList.SelectedIndex := LRow;
    AList.MakeVisible(LRow);
  end;
end;

procedure TListCopyHelper.ListKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
var
  LList: TThemedVirtualList;
begin
  if not (Sender is TThemedVirtualList) then
    Exit;
  LList := TThemedVirtualList(Sender);
  if (ssCtrl in Shift) and (ssAlt in Shift) and (Key = Ord('F')) then
  begin
    FindIn(LList, True, True);
    Key := 0;
  end
  else if (Key = VK_F3) and not (ssCtrl in Shift) and not (ssAlt in Shift) then
  begin
    FindIn(LList, not (ssShift in Shift), False);
    Key := 0;
  end
  else if not (ssCtrl in Shift) or (ssAlt in Shift) then
    Exit
  else if Key = Ord('C') then
  begin
    CopyListRows(LList, ssShift in Shift, False);
    Key := 0;
  end
  else if Key = Ord('A') then
  begin
    SelectEveryRow(LList);
    Key := 0;
  end;
end;

procedure TListCopyHelper.FollowItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
begin
  LList := ListOfMenu(Sender as TMenuItem);
  if LList <> nil then
    FollowRow(LList, CurrentRow(LList));
end;

procedure TListCopyHelper.CopyCellItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
  LRow: Integer;
begin
  LList := ListOfMenu(Sender as TMenuItem);
  if LList = nil then
    Exit;
  LRow := CurrentRow(LList);
  if (LRow >= 0) and (FPopupColumn >= 0) and (FPopupColumn < LList.Columns.Count) then
    Clipboard.AsText := CellText(LList, LRow, FPopupColumn);
end;

procedure TListCopyHelper.CopyItemClick(Sender: TObject);
begin
  CopyListRows(ListOfMenu(Sender as TMenuItem), False, False);
end;

procedure TListCopyHelper.CopyHeaderItemClick(Sender: TObject);
begin
  CopyListRows(ListOfMenu(Sender as TMenuItem), True, False);
end;

procedure TListCopyHelper.CopyAllItemClick(Sender: TObject);
begin
  CopyListRows(ListOfMenu(Sender as TMenuItem), True, True);
end;

procedure TListCopyHelper.SelectAllItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
begin
  LList := ListOfMenu(Sender as TMenuItem);
  if LList <> nil then
    SelectEveryRow(LList);
end;

procedure TListCopyHelper.FindItemClick(Sender: TObject);
begin
  FindIn(ListOfMenu(Sender as TMenuItem), True, True);
end;

procedure TListCopyHelper.FindNextItemClick(Sender: TObject);
begin
  FindIn(ListOfMenu(Sender as TMenuItem), True, False);
end;

procedure TListCopyHelper.FindPrevItemClick(Sender: TObject);
begin
  FindIn(ListOfMenu(Sender as TMenuItem), False, False);
end;

procedure TListCopyHelper.SaveCsvItemClick(Sender: TObject);
var
  LList: TThemedVirtualList;
  LDialog: TLensSaveDialog;
begin
  LList := ListOfMenu(Sender as TMenuItem);
  if (LList = nil) or (LList.Columns.Count = 0) then
    Exit;
  LDialog := TLensSaveDialog.Create(nil);
  try
    LDialog.Filter := 'CSV file (*.csv)|*.csv|All files|*.*';
    LDialog.DefaultExt := 'csv';
    LDialog.Options := LDialog.Options + [ofOverwritePrompt];
    if LDialog.Execute and (SaveListAsCsv(LList, LDialog.FileName) < 0) then
      LensMessageDlg('The file could not be written: ' + LDialog.FileName, mtError, [mbOK], 0);
  finally
    LDialog.Free;
  end;
end;

end.
