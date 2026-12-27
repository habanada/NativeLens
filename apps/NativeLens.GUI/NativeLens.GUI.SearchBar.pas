// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.SearchBar;

// A search bar for the list of the shown tab: a field that is always there, the way to search (contains, whole word, starts with, wildcards, regular
// expression, similar), match case, "only matching rows" (the list shows just the rows that match) and previous / next. The bar searches the cells of the
// list that is its target (the window sets it when the tab changes). With the filter on the list gets fewer rows: the window asks MapRow for the row of its
// data that a shown row stands for.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Generics.Collections, Vcl.Controls, Vcl.ExtCtrls,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.TextBox, NimbusForms.Controls.ComboBox,
  NimbusForms.Controls.CheckBox, NimbusForms.Controls.Button, NimbusForms.Controls.VirtualList,
  NativeLens.ListSearch;

type
  TListSearchBar = class(TComponent)
  private
    FPanel: TThemedPanel;
    FLabel: TThemedLabel;
    FEdit: TThemedTextBox;
    FMode: TThemedComboBox;
    FCase: TThemedCheckBox;
    FFilter: TThemedCheckBox;
    FPrev: TThemedButton;
    FNext: TThemedButton;
    FInfo: TThemedLabel;
    FTimer: TTimer;
    FList: TThemedVirtualList;
    FSourceCount: Integer;
    FMap: TArray<Integer>;
    FMatches: TArray<Integer>;
    FFiltered: Boolean;
    FScanning: Boolean;
    procedure EditChanged(Sender: TObject);
    procedure EditEnter(Sender: TObject);
    procedure OptionChanged(Sender: TObject);
    procedure TimerTick(Sender: TObject);
    procedure PrevClick(Sender: TObject);
    procedure NextClick(Sender: TObject);
    procedure RestoreList;
    procedure Apply;
    procedure SelectRow(const ARow: Integer);
  public
    constructor Create(AOwner: TComponent; AParent: TWinControl); reintroduce;
    // The list that the bar searches (the list of the shown tab, nil for a tab without a list); the list that was searched before shows all its rows again.
    procedure SetTarget(const AList: TThemedVirtualList);
    // The window is about to free its lists: the bar forgets the list without touching it.
    procedure Detach;
    // The row of the data of the window for a row of the list as it is shown (the same row when nothing is filtered).
    function MapRow(const AList: TThemedVirtualList; const ARow: Integer): Integer;
    procedure FocusEdit;
    // To the next (previous) matching row of the list
    procedure Step(const AForward: Boolean);
    property Panel: TThemedPanel read FPanel;
  end;

implementation

uses
  System.Math;

const
  BarHeight = 34;

constructor TListSearchBar.Create(AOwner: TComponent; AParent: TWinControl);
var
  M: TSearchMode;
begin
  inherited Create(AOwner);
  FPanel := TThemedPanel.Create(Self);
  FPanel.Parent := AParent;
  FPanel.Align := alTop;
  FPanel.Height := BarHeight;
  FPanel.ShowBorder := False;
  FLabel := TThemedLabel.Create(Self);
  FLabel.Parent := FPanel;
  FLabel.SetBounds(8, 8, 50, 18);
  FLabel.Caption := 'Search:';
  FEdit := TThemedTextBox.Create(Self);
  FEdit.Parent := FPanel;
  FEdit.SetBounds(62, 3, 230, 28);
  FEdit.PlaceholderText := 'Text to find in the shown list';
  FEdit.ShowClearButton := True;
  FEdit.OnChange := EditChanged;
  FEdit.OnEnterPressed := EditEnter;
  FMode := TThemedComboBox.Create(Self);
  FMode.Parent := FPanel;
  FMode.SetBounds(298, 3, 180, 28);
  for M := Low(TSearchMode) to High(TSearchMode) do
    FMode.Items.Add(SearchModeName(M));
  FMode.ItemIndex := 0;
  FMode.OnChange := OptionChanged;
  FCase := TThemedCheckBox.Create(Self);
  FCase.Parent := FPanel;
  FCase.SetBounds(484, 6, 84, 22);
  FCase.Caption := 'Case';
  FCase.OnCheckedChanged := OptionChanged;
  FFilter := TThemedCheckBox.Create(Self);
  FFilter.Parent := FPanel;
  FFilter.SetBounds(572, 6, 118, 22);
  FFilter.Caption := 'Only matches';
  FFilter.Checked := True;
  FFilter.OnCheckedChanged := OptionChanged;
  FPrev := TThemedButton.Create(Self);
  FPrev.Parent := FPanel;
  FPrev.SetBounds(694, 3, 50, 28);
  FPrev.Caption := 'Prev';
  FPrev.OnClick := PrevClick;
  FNext := TThemedButton.Create(Self);
  FNext.Parent := FPanel;
  FNext.SetBounds(748, 3, 50, 28);
  FNext.Caption := 'Next';
  FNext.OnClick := NextClick;
  FInfo := TThemedLabel.Create(Self);
  FInfo.Parent := FPanel;
  FInfo.AutoSize := False;
  // the text about the result takes the room that is left of the bar and grows with the window
  FInfo.SetBounds(806, 8, Max(60, AParent.Width - 814), 18);
  FInfo.Anchors := [akLeft, akTop, akRight];
  FTimer := TTimer.Create(Self);
  FTimer.Enabled := False;
  FTimer.Interval := 220;
  FTimer.OnTimer := TimerTick;
end;

procedure TListSearchBar.FocusEdit;
begin
  if FEdit.CanFocus then
    FEdit.SetFocus;
end;

function TListSearchBar.MapRow(const AList: TThemedVirtualList; const ARow: Integer): Integer;
begin
  Result := ARow;
  if FFiltered and not FScanning and (AList = FList) and (ARow >= 0) and (ARow <= High(FMap)) then
    Result := FMap[ARow];
end;

procedure TListSearchBar.Detach;
begin
  FTimer.Enabled := False;
  FList := nil;
  FFiltered := False;
  FMap := nil;
  FMatches := nil;
  FSourceCount := 0;
  FInfo.Caption := '';
end;

procedure TListSearchBar.RestoreList;
begin
  if (FList <> nil) and FFiltered then
  begin
    FFiltered := False;
    FMap := nil;
    FList.ItemCount := FSourceCount;
    FList.RefreshData;
  end;
  FFiltered := False;
  FMap := nil;
end;

procedure TListSearchBar.SetTarget(const AList: TThemedVirtualList);
begin
  if AList = FList then
    Exit;
  FTimer.Enabled := False;
  RestoreList;
  FList := AList;
  FMatches := nil;
  if FList <> nil then
    FSourceCount := FList.ItemCount
  else
    FSourceCount := 0;
  FInfo.Caption := '';
  if (FList <> nil) and (FEdit.Text <> '') then
    Apply;
end;

procedure TListSearchBar.SelectRow(const ARow: Integer);
begin
  if (FList = nil) or (ARow < 0) or (ARow >= FList.ItemCount) then
    Exit;
  FList.SelectedIndex := ARow;
  FList.MakeVisible(ARow);
end;

procedure TListSearchBar.Apply;
var
  LMatcher: TQueryMatcher;
  LHits: TList<Integer>;
  R, C, LStart, I: Integer;
  LText: string;
begin
  FTimer.Enabled := False;
  if FList = nil then
    Exit;
  RestoreList;
  FMatches := nil;
  FInfo.Caption := '';
  if FEdit.Text = '' then
    Exit;
  LMatcher := TQueryMatcher.Create(FEdit.Text, TSearchMode(Max(FMode.ItemIndex, 0)), FCase.Checked);
  try
    if LMatcher.Error <> '' then
    begin
      FInfo.Caption := 'This is not a valid expression';
      Exit;
    end;
    LHits := TList<Integer>.Create;
    try
      // the cells of every row of the data of the window (not of the rows that are shown)
      FScanning := True;
      try
        if Assigned(FList.OnGetCellText) then
          for R := 0 to FSourceCount - 1 do
            for C := 0 to FList.Columns.Count - 1 do
            begin
              LText := '';
              FList.OnGetCellText(FList, R, FList.Columns[C], LText);
              if LMatcher.Matches(LText) then
              begin
                LHits.Add(R);
                Break;
              end;
            end;
      finally
        FScanning := False;
      end;
      FMatches := LHits.ToArray;
    finally
      LHits.Free;
    end;
  finally
    LMatcher.Free;
  end;
  if FFilter.Checked then
  begin
    FMap := Copy(FMatches, 0, Length(FMatches));
    FFiltered := True;
    FList.ItemCount := Length(FMap);
    FList.RefreshData;
    if Length(FMap) > 0 then
      SelectRow(0);
  end
  else if Length(FMatches) > 0 then
  begin
    // the first match from the selected row on (the first one when there is none behind it)
    LStart := FMatches[0];
    for I := 0 to High(FMatches) do
      if FMatches[I] >= Max(FList.SelectedIndex, 0) then
      begin
        LStart := FMatches[I];
        Break;
      end;
    SelectRow(LStart);
  end;
  FInfo.Caption := Format('%d of %d rows match', [Length(FMatches), FSourceCount]);
end;

procedure TListSearchBar.Step(const AForward: Boolean);
var
  I, LCurrent, LTarget, LCount: Integer;
begin
  if FList = nil then
    Exit;
  if FTimer.Enabled then
    Apply;
  if FEdit.Text = '' then
  begin
    FocusEdit;
    Exit;
  end;
  if Length(FMatches) = 0 then
  begin
    MessageBeep(MB_ICONASTERISK);
    Exit;
  end;
  if FFiltered then
  begin
    LCount := FList.ItemCount;
    if LCount = 0 then
      Exit;
    if AForward then
      LTarget := (Max(FList.SelectedIndex, -1) + 1) mod LCount
    else
      LTarget := ((Max(FList.SelectedIndex, 0) - 1) + LCount) mod LCount;
    SelectRow(LTarget);
    Exit;
  end;
  LCurrent := FList.SelectedIndex;
  LTarget := -1;
  if AForward then
  begin
    for I := 0 to High(FMatches) do
      if FMatches[I] > LCurrent then
      begin
        LTarget := FMatches[I];
        Break;
      end;
    if LTarget < 0 then
      LTarget := FMatches[0];
  end
  else
  begin
    for I := High(FMatches) downto 0 do
      if FMatches[I] < LCurrent then
      begin
        LTarget := FMatches[I];
        Break;
      end;
    if LTarget < 0 then
      LTarget := FMatches[High(FMatches)];
  end;
  SelectRow(LTarget);
end;

procedure TListSearchBar.EditChanged(Sender: TObject);
begin
  // the search runs when the typing pauses
  FTimer.Enabled := False;
  FTimer.Enabled := True;
end;

procedure TListSearchBar.EditEnter(Sender: TObject);
begin
  if FTimer.Enabled then
    Apply
  else
    Step(True);
end;

procedure TListSearchBar.OptionChanged(Sender: TObject);
begin
  FEdit.Hint := SearchModeHint(TSearchMode(Max(FMode.ItemIndex, 0)));
  Apply;
end;

procedure TListSearchBar.TimerTick(Sender: TObject);
begin
  Apply;
end;

procedure TListSearchBar.PrevClick(Sender: TObject);
begin
  Step(False);
end;

procedure TListSearchBar.NextClick(Sender: TObject);
begin
  Step(True);
end;

end.
