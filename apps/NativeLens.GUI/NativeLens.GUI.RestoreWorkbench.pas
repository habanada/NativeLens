// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.RestoreWorkbench;

{$B-}

interface

uses
  System.SysUtils, System.Classes, System.JSON, System.UITypes,
  Vcl.Controls, Vcl.Forms, Vcl.ComCtrls, Vcl.StdCtrls,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel,
  NimbusForms.Controls.TextBox, NimbusForms.Controls.Button, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.Splitter, NimbusForms.Controls.ComboBox,
  NimbusForms.Controls.ToolBar, NimbusForms.Controls.ToolButton, NimbusForms.Controls.Separator,
  NimbusForms.Menus.PopupMenu, NimbusForms.Controls.Types, Vcl.Menus,
  NativeLens.Restore, NativeLens.Restore.Workbench, NativeLens.GUI.RestoreModernize;

type
  TRestoreWorkbenchStage = TModernStage;

  TRestoreWorkbenchView = class(TComponent)
  private
    FSession: TRestoreSession;
    FStage: TRestoreWorkbenchStage;
    FChanged: TNotifyEvent;
    FRoot, FSearchBar, FAddressBar: TThemedPanel;
    FToolBar: TThemedToolBar;
    FMoreMenu: TThemedPopupMenu;
    FStatus: TThemedLabel;
    FTabs: TThemedTabControl;
    FHeadersPage, FSectionsPage, FDirsPage, FExportsPage, FHexPage, FHitsPage, FDiffPage: TTabSheet;
    FHeaders, FSections, FDirs, FExports, FHits, FDiffList: TThemedVirtualList;
    FHex, FDetail, FAddress, FSearch: TThemedTextBox;
    FSearchMode: TThemedComboBox;
    FDebugPage, FRelocsPage, FModernPage: TTabSheet;
    FModernText: TThemedTextBox;
    FDebugList, FRelocsList: TThemedVirtualList;
    FDebugRows: TArray<TWorkbenchDebug>;
    FRelocRows: TArray<TWorkbenchRelocation>;
    FImage: TWorkbenchImage;
    FFields: TArray<TWorkbenchField>;
    FSectionRows: TArray<TWorkbenchSection>;
    FDirectoryRows: TArray<TWorkbenchDirectory>;
    FExportRows: TArray<TWorkbenchExport>;
    FHitRows: TArray<TWorkbenchHit>;
    FDiff: TWorkbenchDiff;
    FCacheKey: string;
    FHexOffset: Int64;
    FUpdating: Boolean;
    function Button(AParent: TWinControl; const ACaption: string; ALeft, ATop, AWidth, ATag: Integer): TThemedButton;
    function Tool(const ACaption, AHint: string; ATag: Integer): TThemedToolButton;
    procedure ToolSeparator;
    procedure MoreEditClick(Sender: TObject);
    procedure Dock(AButton: TThemedButton; ALeft: Integer);
    function Page(const AName, ACaption: string): TTabSheet;
    function List(AParent: TWinControl; const AName: string; const ACaptions: array of string;
      const AWidths: array of Integer): TThemedVirtualList;
    procedure Build;
    procedure ActionClick(Sender: TObject);
    procedure SelectionChanged(Sender: TObject);
    procedure Activate(Sender: TObject; AIndex: Integer);
    procedure CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
    procedure AddressEnter(Sender: TObject);
    procedure SearchEnter(Sender: TObject);
    procedure Navigate(AOffset: Int64);
    procedure Edit(const AEdit: TWorkbenchEdit; const ACaption, AExplanation: string);
    procedure EditSelected;
    procedure AdvancedEdit(AAction: Integer);
    procedure SelectedSpan(out AOffset, ASize: Int64);
    procedure ExportSpan(AOffset, ASize: Int64; const ASuffix: string);
    procedure ShowStatus(const AText: string);
    function ActiveList: TThemedVirtualList;
  public
    constructor CreateView(AOwner: TComponent; AParent: TWinControl; ASession: TRestoreSession;
      const AStage: TRestoreWorkbenchStage; const AChanged: TNotifyEvent);
    destructor Destroy; override;
    procedure Refresh(AForce: Boolean = False);
    procedure Focus;
    function DescribeJson: TJSONObject;
    function FindControl(const AName: string): TControl;
  end;

implementation

uses
  System.Math, System.StrUtils, Vcl.Dialogs, Vcl.Clipbrd,
  NimbusForms.Theming.Manager,
  NativeLens.Restore.Pe, NativeLens.GUI.FileDialogs, NativeLens.GUI.ListCopy, NativeLens.GUI.Dialogs,
  NativeLens.Restore.Modernize.Core;

type
  TWorkbenchEditDialog = class(TForm)
  private
    FSession: TRestoreSession;
    FStage: TRestoreWorkbenchStage;
    FEdit: TWorkbenchEdit;
    FPrepared: TRestoreStep;
    FTarget, FValue, FAux, FOffset, FData, FPreview: TThemedTextBox;
    FTextData: TMemo;
    FMessage: TThemedLabel;
    FStageButton: TThemedButton;
    FPayload: TBytes;
    FLoadedPayload, FHavePreview: Boolean;
    FRevision, FPreviewRevision: Integer;
    procedure Changed(Sender: TObject);
    procedure PreviewClick(Sender: TObject);
    procedure StageClick(Sender: TObject);
    procedure CancelClick(Sender: TObject);
    procedure LoadClick(Sender: TObject);
    procedure HexClick(Sender: TObject);
    function MakeEdit: TWorkbenchEdit;
  public
    constructor CreateEditor(AOwner: TComponent; ASession: TRestoreSession;
      const AStage: TRestoreWorkbenchStage; const AEdit: TWorkbenchEdit; const ACaption, AExplanation: string);
  end;

function Box(AOwner: TComponent; AParent: TWinControl; ATop: Integer; const AName, ACaption, AText: string): TThemedTextBox;
var L: TThemedLabel;
begin
  L := TThemedLabel.Create(AOwner); L.Parent := AParent;
  L.AutoSize := False; L.SetBounds(12, ATop + 3, 150, 22); L.Caption := ACaption;
  Result := TThemedTextBox.Create(AOwner); Result.Parent := AParent;
  Result.Name := AName; Result.SetBounds(168, ATop, AParent.ClientWidth - 180, 26);
  Result.Anchors := [akLeft, akTop, akRight]; Result.StyleMode := stCompact; Result.Text := AText;
end;

constructor TWorkbenchEditDialog.CreateEditor(AOwner: TComponent; ASession: TRestoreSession;
  const AStage: TRestoreWorkbenchStage; const AEdit: TWorkbenchEdit; const ACaption, AExplanation: string);
var Inputs, Bottom: TThemedPanel; Info: TThemedLabel; B: TThemedButton; Y: Integer; HasData: Boolean;
  procedure AddInput(var ABox: TThemedTextBox; const AName, ALabel, AText: string);
  begin ABox := Box(Self, Inputs, Y, AName, ALabel, AText); ABox.OnChange := Changed; Inc(Y, 32); end;
  procedure AddButton(const ACaption: string; ALeft, AWidth: Integer; const AClick: TNotifyEvent);
  begin
    B := TThemedButton.Create(Self); B.Parent := Bottom; B.StyleMode := stCompact;
    B.SetBounds(ALeft, 30, AWidth, 26); B.Caption := ACaption; B.OnClick := AClick;
  end;
begin
  inherited CreateNew(AOwner);
  FSession := ASession; FStage := AStage; FEdit := AEdit; FEdit.Data := Copy(AEdit.Data);
  Caption := ACaption; Position := poOwnerFormCenter;
  ClientWidth := 860; ClientHeight := 660; Constraints.MinWidth := 740; Constraints.MinHeight := 540;
  Font.Name := 'Segoe UI'; Font.Size := 9;
  Inputs := TThemedPanel.Create(Self); Inputs.Parent := Self; Inputs.Align := alTop; Inputs.Height := 100;
  Info := TThemedLabel.Create(Self); Info.Parent := Inputs; Info.AutoSize := False;
  Info.WordWrap := True; Info.SetBounds(12, 8, 830, 52); Info.Anchors := [akLeft, akTop, akRight];
  Info.Caption := AExplanation + ' Preview first; Stage changes the working copy only.';
  Y := 66;
  if (AEdit.Kind = 'field') or (AEdit.Kind = 'section') or (AEdit.Kind = 'addsection') or (AEdit.Kind = 'bss-section') then
  begin
    AddInput(FTarget, 'WorkbenchEditTarget', 'Field / section name', AEdit.Target);
    FTarget.ReadOnly := AEdit.Kind = 'field';
  end;
  if (AEdit.Kind = 'field') or (AEdit.Kind = 'rebase') or (AEdit.Kind = 'realign') then
    AddInput(FValue, 'WorkbenchEditValue', 'New value', '0x' + IntToHex(AEdit.Value, 1));
  if (AEdit.Kind = 'section') or (AEdit.Kind = 'addsection') or (AEdit.Kind = 'bss-section') then
    AddInput(FValue, 'WorkbenchEditFlags', 'Characteristics', '0x' + IntToHex(AEdit.Value, 8));
  if AEdit.Kind = 'directory' then
  begin
    AddInput(FValue, 'WorkbenchEditAddress', 'RVA / certificate offset', '0x' + IntToHex(AEdit.Value, 8));
    AddInput(FAux, 'WorkbenchEditSize', 'Directory size', '0x' + IntToHex(AEdit.AuxValue, 1));
  end;
  if (AEdit.Kind = 'addsection') or (AEdit.Kind = 'bss-section') then
    AddInput(FAux, 'WorkbenchEditVirtualSize', 'Virtual size', '0x' + IntToHex(AEdit.AuxValue, 1));
  if (AEdit.Kind = 'patch') or (AEdit.Kind = 'fill') or (AEdit.Kind = 'copy-range') or
    (AEdit.Kind = 'replace-matches') or (AEdit.Kind = 'text') then
    AddInput(FOffset, 'WorkbenchEditOffset', 'File offset', '0x' + IntToHex(AEdit.Offset, 8));
  if AEdit.Kind = 'header-space' then AddInput(FValue, 'WorkbenchEditCapacity', 'Total section capacity', UIntToStr(AEdit.Value));
  if AEdit.Kind = 'resize-section' then
  begin
    AddInput(FValue, 'WorkbenchEditRawSize', 'Raw size (aligned)', '0x' + IntToHex(AEdit.Value, 1));
    AddInput(FAux, 'WorkbenchEditVirtualSize', 'Virtual size', '0x' + IntToHex(AEdit.AuxValue, 1));
  end;
  if AEdit.Kind = 'exports' then
  begin
    AddInput(FTarget, 'WorkbenchEditExportDll', 'Export DLL name', AEdit.Target);
    AddInput(FValue, 'WorkbenchEditExportBase', 'Ordinal base', UIntToStr(AEdit.Value));
    AddInput(FAux, 'WorkbenchEditExportTime', 'Export timestamp', UIntToStr(AEdit.AuxValue));
  end;
  if AEdit.Kind = 'fill' then AddInput(FValue, 'WorkbenchEditFillCount', 'Byte count', UIntToStr(AEdit.Value));
  if AEdit.Kind = 'copy-range' then
  begin
    AddInput(FValue, 'WorkbenchEditCopySource', 'Source file offset', '0x' + IntToHex(AEdit.Value, 8));
    AddInput(FAux, 'WorkbenchEditCopySize', 'Bytes to copy', UIntToStr(AEdit.AuxValue));
  end;
  if AEdit.Kind = 'replace-matches' then
  begin
    AddInput(FTarget, 'WorkbenchEditPattern', 'Search hex / wildcards', AEdit.Target);
    AddInput(FValue, 'WorkbenchEditExpectedHits', 'Exact expected matches', UIntToStr(AEdit.Value));
  end;
  if AEdit.Kind = 'text' then
  begin
    AddInput(FTarget, 'WorkbenchEditEncoding', 'ascii / utf8 / utf16le', AEdit.Target);
    AddInput(FValue, 'WorkbenchEditTextCapacity', 'Byte capacity incl. null', UIntToStr(AEdit.Value));
  end;
  if AEdit.Kind = 'debug-path' then AddInput(FTarget, 'WorkbenchEditPdbPath', 'PDB path (UTF-8)', AEdit.Target);
  if AEdit.Kind = 'debug-guid' then AddInput(FTarget, 'WorkbenchEditPdbGuid', 'PDB GUID with braces', AEdit.Target);
  if AEdit.Kind = 'debug-age' then AddInput(FValue, 'WorkbenchEditPdbAge', 'PDB age', UIntToStr(AEdit.Value));
  if AEdit.Kind = 'debug-timestamp' then AddInput(FValue, 'WorkbenchEditDebugTime', 'Debug timestamp', UIntToStr(AEdit.Value));
  if (AEdit.Kind = 'exports') or (AEdit.Kind = 'relocations') or (AEdit.Kind = 'text') then
  begin
    FTextData := TMemo.Create(Self); FTextData.Parent := Inputs; FTextData.Name := 'WorkbenchEditTextPayload';
    FTextData.SetBounds(12, Y, 832, 160); FTextData.Anchors := [akLeft, akTop, akRight];
    FTextData.Font.Name := 'Consolas'; FTextData.Font.Size := 10; FTextData.WordWrap := False;
    FTextData.ScrollBars := System.UITypes.TScrollStyle.ssBoth; FTextData.WantTabs := True; FTextData.MaxLength := WorkbenchMaxPayload;
    FTextData.Text := WorkbenchUtf8Text(AEdit.Data); FTextData.OnChange := Changed; Inc(Y, 166);
  end;
  HasData := (AEdit.Kind = 'patch') or (AEdit.Kind = 'section-data') or
    (AEdit.Kind = 'addsection') or (AEdit.Kind = 'overlay') or (AEdit.Kind = 'append-overlay') or
    (AEdit.Kind = 'fill') or (AEdit.Kind = 'replace-matches');
  if HasData then
  begin
    AddInput(FData, 'WorkbenchEditHex', 'Payload: hex bytes', WorkbenchHex(AEdit.Data));
    FData.Multiline := True; FData.Height := 72; FData.ScrollBars := System.UITypes.TScrollStyle.ssBoth;
    FData.Font.Name := 'Consolas'; Inc(Y, 50);
  end;
  Inputs.Height := Y + 6;
  Bottom := TThemedPanel.Create(Self); Bottom.Parent := Self; Bottom.Align := alBottom; Bottom.Height := 64;
  FMessage := TThemedLabel.Create(Self); FMessage.Parent := Bottom; FMessage.AutoSize := False;
  FMessage.SetBounds(12, 4, 832, 22); FMessage.Anchors := [akLeft, akTop, akRight];
  if HasData then
  begin AddButton('Load payload...', 12, 120, LoadClick); AddButton('Enter hex / empty', 140, 134, HexClick); end
  else if FTextData <> nil then AddButton('Load UTF-8 text...', 12, 150, LoadClick);
  AddButton('Preview', 500, 100, PreviewClick); B.Anchors := [akRight, akTop];
  AddButton('Stage', 610, 100, StageClick); FStageButton := B; B.Anchors := [akRight, akTop]; B.Enabled := False;
  AddButton('Cancel', 720, 124, CancelClick); B.Anchors := [akRight, akTop];
  FPreview := TThemedTextBox.Create(Self); FPreview.Parent := Self; FPreview.Align := alClient;
  FPreview.AlignWithMargins := True; FPreview.Margins.SetBounds(12, 4, 12, 4);
  FPreview.Multiline := True; FPreview.ReadOnly := True; FPreview.StyleMode := stCompact;
  FPreview.ScrollBars := System.UITypes.TScrollStyle.ssBoth; FPreview.Font.Name := 'Consolas';
  FPreview.Text := 'Preview shows byte ranges, validation findings and the before/after hashes. No file is written.';
  ThemeManager.ApplyCurrent(Self);
end;

procedure TWorkbenchEditDialog.Changed(Sender: TObject);
begin
  Inc(FRevision); FHavePreview := False;
  if FStageButton <> nil then FStageButton.Enabled := False;
  if FMessage <> nil then FMessage.Caption := 'Inputs changed. Preview this exact edit before staging.';
end;

function TWorkbenchEditDialog.MakeEdit: TWorkbenchEdit;
var OffsetValue: UInt64;
begin
  Result := FEdit; Result.Data := Copy(FEdit.Data);
  if FTarget <> nil then Result.Target := FTarget.Text;
  if FValue <> nil then Result.Value := WorkbenchUnsigned(FValue.Text);
  if FAux <> nil then Result.AuxValue := WorkbenchUnsigned(FAux.Text);
  if FOffset <> nil then
  begin
    OffsetValue := WorkbenchUnsigned(FOffset.Text);
    if OffsetValue > RestoreMaxImage then raise ERestore.Create('Offset exceeds image limit');
    Result.Offset := Int64(OffsetValue);
  end;
  if FData <> nil then
  begin
    if FLoadedPayload then Result.Data := Copy(FPayload)
    else if Trim(FData.Text) = '' then Result.Data := nil
    else Result.Data := WorkbenchParseHex(FData.Text);
  end;
  if FTextData <> nil then Result.Data := TEncoding.UTF8.GetBytes(FTextData.Text);
  if Result.Kind = 'debug-guid' then begin Result.Data := WorkbenchGuidBytes(FTarget.Text); Result.Target := ''; end;
end;

procedure TWorkbenchEditDialog.PreviewClick(Sender: TObject);
var J: TJSONObject; S: TRestoreStep;
begin
  FHavePreview := False; FStageButton.Enabled := False; Screen.Cursor := crHourGlass;
  try
    try
      S := FSession.MakeWorkbenchStep(MakeEdit); J := FSession.PreviewStep(S);
      try FPreview.Text := J.Format(2); finally J.Free; end;
      FPrepared := S; FPreviewRevision := FRevision; FHavePreview := True; FStageButton.Enabled := True;
      FMessage.Caption := 'Review the byte changes and warnings. Stage applies exactly this preview.';
    except on E: Exception do begin FMessage.Caption := E.Message; FPreview.Text := 'Edit rejected: ' + E.Message; end; end;
  finally Screen.Cursor := crDefault; end;
end;

procedure TWorkbenchEditDialog.StageClick(Sender: TObject);
var ErrorText: string;
begin
  if not FHavePreview or (FRevision <> FPreviewRevision) or (FPrepared.PreHash <> FSession.WorkingHash) then
  begin Changed(nil); FMessage.Caption := 'Preview is stale. Review the current image again.'; Exit; end;
  Screen.Cursor := crHourGlass;
  try
    try
      ErrorText := FStage(FPrepared);
      if ErrorText <> '' then raise ERestore.Create(ErrorText);
      ModalResult := mrOk;
    except on E: Exception do begin FHavePreview := False; FStageButton.Enabled := False; FMessage.Caption := E.Message; end; end;
  finally Screen.Cursor := crDefault; end;
end;

procedure TWorkbenchEditDialog.CancelClick(Sender: TObject);
begin ModalResult := mrCancel; end;

procedure TWorkbenchEditDialog.LoadClick(Sender: TObject);
var D: TLensOpenDialog; Bytes: TBytes;
begin
  D := TLensOpenDialog.Create(Self);
  try
    D.Title := 'Load replacement bytes (maximum 4 MiB)'; D.Filter := 'All files (*.*)|*.*';
    D.Options := [ofFileMustExist, ofPathMustExist, ofHideReadOnly, ofEnableSizing];
    if not D.Execute(Handle) then Exit;
    try
      Bytes := ReadRestoreFile(D.FileName, WorkbenchMaxPayload);
      if FTextData <> nil then FTextData.Text := WorkbenchUtf8Text(Bytes)
      else
      begin
        FPayload := Bytes; FLoadedPayload := True; FData.ReadOnly := True;
        FData.Text := Format('%d bytes from %s; SHA-256 %s', [Length(Bytes), D.FileName, RestoreHash(Bytes)]);
      end;
      Changed(nil);
    except on E: Exception do FMessage.Caption := E.Message; end;
  finally D.Free; end;
end;

procedure TWorkbenchEditDialog.HexClick(Sender: TObject);
begin
  FPayload := nil; FLoadedPayload := False; FData.ReadOnly := False; FData.Text := ''; Changed(nil);
end;

constructor TRestoreWorkbenchView.CreateView(AOwner: TComponent; AParent: TWinControl; ASession: TRestoreSession;
  const AStage: TRestoreWorkbenchStage; const AChanged: TNotifyEvent);
begin
  inherited Create(AOwner); FSession := ASession; FStage := AStage; FChanged := AChanged;
  FRoot := TThemedPanel.Create(Self); FRoot.Parent := AParent; FRoot.Align := alClient; FRoot.Name := 'WorkbenchWorkspace';
  Build;
end;

destructor TRestoreWorkbenchView.Destroy;
begin
  FUpdating := True; FStage := nil; FImage.Free; inherited;
end;

function TRestoreWorkbenchView.Button(AParent: TWinControl; const ACaption: string; ALeft, ATop, AWidth, ATag: Integer): TThemedButton;
begin
  Result := TThemedButton.Create(Self); Result.Parent := AParent; Result.StyleMode := stCompact;
  if AParent = FAddressBar then Result.Name := 'WorkbenchHexAction' + IntToStr(ATag)
  else Result.Name := 'WorkbenchAction' + IntToStr(ATag);
  Result.SetBounds(ALeft, ATop, AWidth, 26); Result.Caption := ACaption; Result.Tag := ATag; Result.OnClick := ActionClick;
end;

function TRestoreWorkbenchView.Tool(const ACaption, AHint: string; ATag: Integer): TThemedToolButton;
begin
  Result := TThemedToolButton.Create(Self); Result.Parent := FToolBar;
  Result.Name := 'WorkbenchAction' + IntToStr(ATag); Result.Caption := ACaption; Result.Tag := ATag;
  Result.Hint := AHint; Result.ShowHint := True; Result.AutoSize := True; Result.OnClick := ActionClick;
end;

procedure TRestoreWorkbenchView.ToolSeparator;
var S: TThemedSeparator;
begin
  S := TThemedSeparator.Create(Self); S.Parent := FToolBar; S.Orientation := tsoVertical;
end;

procedure TRestoreWorkbenchView.Dock(AButton: TThemedButton; ALeft: Integer);
begin
  AButton.Align := alRight; AButton.AlignWithMargins := True; AButton.Margins.SetBounds(2, 4, 2, 4); AButton.Left := ALeft;
end;

procedure TRestoreWorkbenchView.MoreEditClick(Sender: TObject);
begin
  try
    if FImage = nil then raise ERestore.Create('Open a PE image first');
    AdvancedEdit((Sender as TComponent).Tag);
  except on Ex: Exception do ShowStatus(Ex.Message); end;
end;

function TRestoreWorkbenchView.Page(const AName, ACaption: string): TTabSheet;
begin
  Result := TTabSheet.Create(FTabs); Result.PageControl := FTabs; Result.Name := AName; Result.Caption := ACaption;
end;

function TRestoreWorkbenchView.List(AParent: TWinControl; const AName: string; const ACaptions: array of string;
  const AWidths: array of Integer): TThemedVirtualList;
var I: Integer; C: TThemedVirtualListColumn;
begin
  Result := TThemedVirtualList.Create(Self); Result.Parent := AParent; Result.Align := alClient;
  Result.Name := AName; Result.StyleMode := stCompact; Result.MultiSelect := False; Result.TabStop := True;
  Result.EmptyText := 'Open a PE image or select an analysis action';
  Result.OnGetCellText := CellText; Result.OnSelectionChanged := SelectionChanged; Result.OnItemActivate := Activate;
  for I := 0 to High(ACaptions) do
  begin C := Result.Columns.Add; C.HeaderText := ACaptions[I]; C.Width := AWidths[I]; C.Tag := I; C.Sortable := False; end;
end;

procedure TRestoreWorkbenchView.Build;
const EditTitles: array[0..19] of string = (
  'Sections: reserve more section-header space', 'Sections: resize raw / virtual size',
  'Sections: add zero-fill BSS (no raw payload)', 'Sections: remove a zero-filled section',
  'Sections: sort header records by RVA', 'Exports: rebuild / add / rename / aliases / forwarders',
  'Relocations: edit targets and rebuild blocks', 'Bytes: fill a range with a repeated pattern',
  'Bytes: copy a range (overlap-safe)', 'Bytes: replace all matches with exact count',
  'Strings: edit null-terminated ASCII / UTF-8 / UTF-16LE', 'Overlay: append bytes',
  'Debug: edit PDB path', 'Debug: edit PDB age', 'Debug: edit RSDS GUID',
  'Debug: edit selected timestamp', 'Debug: set all debug timestamps',
  'Sections: read-only permissions', 'Sections: read/write permissions', 'Sections: read/execute permissions');
var Split: TThemedSplitter; I: Integer; Bar: TThemedPanel; M: TMenuItem;
begin
  FToolBar := TThemedToolBar.Create(Self); FToolBar.Parent := FRoot; FToolBar.Align := alTop;
  FToolBar.Name := 'WorkbenchToolBar'; FToolBar.ShowGrip := False; FToolBar.ShowBorder := False; FToolBar.Top := 0;
  FToolBar.BeginUpdate;
  try
    Tool('Edit selected', 'Edit the selected header field, section or directory', 1);
    Tool('Section bytes', 'Replace the bytes of the selected section', 2);
    Tool('Add section', 'Add a new section', 3);
    Tool('Patch bytes', 'Patch bytes at a file offset', 12);
    FMoreMenu := TThemedPopupMenu.Create(Self);
    for I := Low(EditTitles) to High(EditTitles) do
    begin
      M := TMenuItem.Create(FMoreMenu); M.Caption := EditTitles[I]; M.Tag := I; M.OnClick := MoreEditClick;
      FMoreMenu.Items.Add(M);
    end;
    with Tool('More edits', 'Section layout, exports, relocations, byte ranges, strings, overlay and debug editors', 20) do
    begin DropDownMode := ttbddArrow; DropDownMenu := FMoreMenu; OnClick := nil; end;
    ToolSeparator;
    Tool('Rebase', 'Rebase the image and its relocations', 4);
    Tool('Realign', 'Change file or section alignment', 5);
    Tool('Overlay', 'Replace or remove the overlay', 11);
    ToolSeparator;
    Tool('Go to bytes', 'Show the bytes of the selected item on the Hex tab', 8);
    Tool('Export bytes', 'Save the bytes of the selected item to a file', 9);
    Tool('Export overlay', 'Save the overlay to a file', 10);
    ToolSeparator;
    Tool('Validate', 'Validate the working copy', 6);
    Tool('Refresh', 'Re-read the working copy', 13);
    Tool('Report', 'Write the Workbench report', 7);
    Tool('Copy details', 'Copy the detail text to the clipboard', 14);
  finally FToolBar.EndUpdate; end;
  FSearchBar := TThemedPanel.Create(Self); FSearchBar.Parent := FRoot; FSearchBar.Align := alTop;
  FSearchBar.Height := 34; FSearchBar.Top := 100;
  Dock(Button(FSearchBar, 'Scan strings', 0, 4, 116, 16), 2000);
  Dock(Button(FSearchBar, 'Search', 0, 4, 90, 15), 1900);
  FSearchMode := TThemedComboBox.Create(Self); FSearchMode.Parent := FSearchBar;
  FSearchMode.Name := 'WorkbenchSearchMode'; FSearchMode.Width := 108; FSearchMode.Align := alLeft;
  FSearchMode.AlignWithMargins := True; FSearchMode.Margins.SetBounds(8, 4, 2, 4);
  FSearchMode.Items.Add('Hex pattern'); FSearchMode.Items.Add('ASCII text'); FSearchMode.Items.Add('UTF-16LE text'); FSearchMode.ItemIndex := 0;
  FSearch := TThemedTextBox.Create(Self); FSearch.Parent := FSearchBar; FSearch.Name := 'WorkbenchSearch';
  FSearch.StyleMode := stCompact; FSearch.Align := alClient; FSearch.AlignWithMargins := True; FSearch.Margins.SetBounds(2, 4, 2, 4);
  FSearch.PlaceholderText := '48 8B ?? or text; searching never executes the image'; FSearch.OnEnterPressed := SearchEnter;
  FStatus := TThemedLabel.Create(Self); FStatus.Parent := FRoot; FStatus.Align := alBottom;
  FStatus.AutoSize := False; FStatus.Height := 24; FStatus.Top := 2000;
  FStatus.Caption := 'PE Workbench: all changes use the Restore working copy, preview and plan.';
  FDetail := TThemedTextBox.Create(Self); FDetail.Parent := FRoot; FDetail.Align := alBottom;
  FDetail.Name := 'WorkbenchDetails'; FDetail.Height := 126; FDetail.Top := 1500;
  FDetail.Multiline := True; FDetail.ReadOnly := True; FDetail.StyleMode := stCompact;
  FDetail.ScrollBars := System.UITypes.TScrollStyle.ssBoth; FDetail.Font.Name := 'Consolas';
  Split := TThemedSplitter.Create(Self); Split.Parent := FRoot; Split.Align := alBottom;
  Split.Height := 5; Split.Top := 1490; Split.ResizeControl := FDetail; Split.MinSize := 60; Split.MinRemainingSize := 100;
  FTabs := TThemedTabControl.Create(Self); FTabs.Parent := FRoot; FTabs.Align := alClient; FTabs.Name := 'WorkbenchTabs';
  FTabs.CloseButtonMode := tcbmNone; FTabs.CloseOnMiddleClick := False; FTabs.AllowTabReorder := False;
  FHeadersPage := Page('WorkbenchHeadersPage', 'Headers'); FSectionsPage := Page('WorkbenchSectionsPage', 'Sections');
  FDirsPage := Page('WorkbenchDirectoriesPage', 'Directories'); FExportsPage := Page('WorkbenchExportsPage', 'Exports');
  FDebugPage := Page('WorkbenchDebugPage', 'Debug / PDB'); FRelocsPage := Page('WorkbenchRelocationsPage', 'Relocations');
  FModernPage := Page('WorkbenchModernPage', 'Modernization');
  Bar := TThemedPanel.Create(Self); Bar.Parent := FModernPage; Bar.Align := alTop; Bar.Height := 38;
  Button(Bar, 'Modernize EXE / icons...', 8, 5, 200, 24);
  FModernText := TThemedTextBox.Create(Self); FModernText.Parent := FModernPage; FModernText.Align := alClient;
  FModernText.Name := 'WorkbenchModernInventory'; FModernText.StyleMode := stCompact; FModernText.Multiline := True; FModernText.ReadOnly := True;
  FModernText.Font.Name := 'Consolas'; FModernText.Font.Size := 10; FModernText.ScrollBars := System.UITypes.TScrollStyle.ssBoth;
  FHexPage := Page('WorkbenchHexPage', 'Hex'); FHitsPage := Page('WorkbenchHitsPage', 'Search / strings'); FDiffPage := Page('WorkbenchDiffPage', 'Changes');
  FHeaders := List(FHeadersPage, 'WorkbenchHeadersList', ['Group', 'Field', 'Offset', 'Size', 'Value', 'Access'], [80, 250, 110, 50, 180, 90]);
  FSections := List(FSectionsPage, 'WorkbenchSectionsList', ['#', 'Name', 'RVA', 'Virtual size', 'Raw offset', 'Raw size', 'Flags', 'R/W/X', 'Entropy'],
    [36, 90, 110, 110, 110, 110, 110, 65, 75]);
  FDirs := List(FDirsPage, 'WorkbenchDirectoriesList', ['#', 'Directory', 'Address', 'Size', 'File offset', 'Status'], [36, 170, 110, 110, 110, 300]);
  FExports := List(FExportsPage, 'WorkbenchExportsList', ['Ordinal', 'Name', 'RVA', 'File offset', 'Forwarder'], [80, 300, 110, 110, 240]);
  FDebugList := List(FDebugPage, 'WorkbenchDebugList', ['#', 'Type', 'Data offset', 'Size', 'CodeView', 'Age', 'PDB path'], [36, 64, 110, 80, 90, 60, 400]);
  FRelocsList := List(FRelocsPage, 'WorkbenchRelocationsList', ['RVA', 'Type', 'Width', 'Target offset', 'Table offset'], [120, 110, 65, 130, 130]);
  Bar := TThemedPanel.Create(Self); Bar.Parent := FExportsPage; Bar.Align := alTop; Bar.Height := 34;
  Button(Bar, 'Edit export table...', 8, 4, 170, 21);
  Bar := TThemedPanel.Create(Self); Bar.Parent := FRelocsPage; Bar.Align := alTop; Bar.Height := 34;
  Button(Bar, 'Edit relocations...', 8, 4, 170, 22);
  Bar := TThemedPanel.Create(Self); Bar.Parent := FDebugPage; Bar.Align := alTop; Bar.Height := 34;
  Button(Bar, 'Edit PDB path...', 8, 4, 170, 23);
  FHits := List(FHitsPage, 'WorkbenchHitsList', ['Offset', 'Size', 'Encoding', 'Content'], [110, 80, 170, 620]);
  FDiffList := List(FDiffPage, 'WorkbenchDiffList', ['Offset', 'Size', 'Kind', 'Original bytes', 'Working bytes'], [110, 80, 80, 380, 380]);
  FAddressBar := TThemedPanel.Create(Self); FAddressBar.Parent := FHexPage; FAddressBar.Align := alTop; FAddressBar.Height := 34;
  Dock(Button(FAddressBar, 'Patch here...', 0, 4, 116, 12), 2000);
  Dock(Button(FAddressBar, 'Next', 0, 4, 80, 19), 1900);
  Dock(Button(FAddressBar, 'Previous', 0, 4, 90, 18), 1800);
  Dock(Button(FAddressBar, 'Go', 0, 4, 70, 17), 1700);
  FAddress := TThemedTextBox.Create(Self); FAddress.Parent := FAddressBar; FAddress.Name := 'WorkbenchAddress';
  FAddress.StyleMode := stCompact; FAddress.Align := alClient; FAddress.AlignWithMargins := True; FAddress.Margins.SetBounds(8, 4, 2, 4);
  FAddress.Text := 'offset:0x0';
  FAddress.PlaceholderText := 'offset:0x200, rva:0x1000 or va:0x140001000'; FAddress.OnEnterPressed := AddressEnter;
  FHex := TThemedTextBox.Create(Self); FHex.Parent := FHexPage; FHex.Align := alClient; FHex.Name := 'WorkbenchHex';
  FHex.StyleMode := stCompact; FHex.Multiline := True; FHex.ReadOnly := True;
  FHex.Font.Name := 'Consolas'; FHex.Font.Size := 10; FHex.ScrollBars := System.UITypes.TScrollStyle.ssBoth;
  FTabs.ActivePage := FHeadersPage;
  TListCopyHelper.Create(Self, [FHeaders, FSections, FDirs, FExports, FDebugList, FRelocsList, FHits, FDiffList]);
end;

procedure TRestoreWorkbenchView.ShowStatus(const AText: string);
begin FStatus.Caption := AText; end;

procedure TRestoreWorkbenchView.Refresh(AForce: Boolean);
var Key, ExportError: string;
begin
  if FUpdating then Exit;
  Key := FSession.Source + '|' + FSession.WorkingHash;
  if not AForce and (Key = FCacheKey) then Exit;
  FUpdating := True;
  try
    FCacheKey := ''; FreeAndNil(FImage);
    FFields := nil; FSectionRows := nil; FDirectoryRows := nil; FExportRows := nil; FHitRows := nil; FDebugRows := nil; FRelocRows := nil;
    FDiff := Default(TWorkbenchDiff); FHex.Text := ''; FDetail.Text := ''; FModernText.Text := ''; ExportError := '';
    try
      if FSession.Loaded then
      begin
        FImage := FSession.WorkbenchImage; FFields := FImage.Fields; FSectionRows := FImage.Sections;
        FDirectoryRows := FImage.Directories;
        try FModernText.Text := ModernAuditText(FSession.WorkingImage);
        except on E: Exception do FModernText.Text := E.Message; end;
        try FExportRows := FImage.ExportRows; except on E: ERestoreWorkbench do ExportError := ' | Export inventory: ' + E.Message; end;
        try FDebugRows := FImage.DebugRows; except on E: ERestoreWorkbench do ExportError := ExportError + ' | Debug: ' + E.Message; end;
        try FRelocRows := FImage.Relocations; except on E: ERestoreWorkbench do ExportError := ExportError + ' | Relocations: ' + E.Message; end;
        FDiff := FSession.Difference;
        FHexOffset := Min(FHexOffset, Max(Int64(0), FDiff.AfterSize - 1));
        FHex.Text := FImage.HexView(FHexOffset);
        ShowStatus(Format('%d sections | %d exports | %d changed byte positions | %d overlay bytes%s',
          [Length(FSectionRows), Length(FExportRows), FDiff.ChangedBytes, FDiff.AfterSize - FImage.OverlayOffset, ExportError]));
        if FDiff.Truncated then ShowStatus(FStatus.Caption + ' | diff rows capped; changed-byte total is complete');
        FCacheKey := Key;
      end;
    except on E: Exception do ShowStatus('Workbench inventory: ' + E.Message); end;
    FHeaders.ItemCount := Length(FFields); FSections.ItemCount := Length(FSectionRows);
    FDirs.ItemCount := Length(FDirectoryRows); FExports.ItemCount := Length(FExportRows);
    FDebugList.ItemCount := Length(FDebugRows); FRelocsList.ItemCount := Length(FRelocRows);
    FDebugList.RefreshData; FRelocsList.RefreshData;
    FDebugPage.Caption := Format('Debug / PDB (%d)', [Length(FDebugRows)]);
    FRelocsPage.Caption := Format('Relocations (%d)', [Length(FRelocRows)]);
    FHits.ItemCount := 0; FDiffList.ItemCount := Length(FDiff.Ranges);
    FHeaders.RefreshData; FSections.RefreshData; FDirs.RefreshData; FExports.RefreshData; FHits.RefreshData; FDiffList.RefreshData;
    FSectionsPage.Caption := Format('Sections (%d)', [Length(FSectionRows)]);
    FExportsPage.Caption := Format('Exports (%d)', [Length(FExportRows)]);
    FDiffPage.Caption := Format('Changes (%d)', [Length(FDiff.Ranges)]);
    FHitsPage.Caption := 'Search / strings';
  finally FUpdating := False; end;
end;

function TRestoreWorkbenchView.ActiveList: TThemedVirtualList;
begin
  Result := nil;
  if FTabs.ActivePage = FHeadersPage then Result := FHeaders
  else if FTabs.ActivePage = FSectionsPage then Result := FSections
  else if FTabs.ActivePage = FDirsPage then Result := FDirs
  else if FTabs.ActivePage = FExportsPage then Result := FExports
  else if FTabs.ActivePage = FDebugPage then Result := FDebugList
  else if FTabs.ActivePage = FRelocsPage then Result := FRelocsList
  else if FTabs.ActivePage = FHitsPage then Result := FHits
  else if FTabs.ActivePage = FDiffPage then Result := FDiffList;
end;

procedure TRestoreWorkbenchView.Focus;
var L: TThemedVirtualList;
begin
  L := ActiveList;
  if (L <> nil) and L.CanFocus then L.SetFocus
  else if (FTabs.ActivePage = FHexPage) and FAddress.CanFocus then FAddress.SetFocus;
end;

procedure TRestoreWorkbenchView.SelectedSpan(out AOffset, ASize: Int64);
var L: TThemedVirtualList; I: Integer;
begin
  AOffset := -1; ASize := 0;
  if FImage = nil then raise ERestore.Create('Open a PE image first');
  if FTabs.ActivePage = FHexPage then
  begin AOffset := FHexOffset; ASize := Min(Int64(512), FDiff.AfterSize - FHexOffset); Exit; end;
  L := ActiveList; if L = nil then raise ERestore.Create('Select a file-backed row');
  I := L.SelectedIndex; if (I < 0) or (I >= L.ItemCount) then raise ERestore.Create('Select a row first');
  if L = FHeaders then begin AOffset := FFields[I].Offset; ASize := FFields[I].Width; end
  else if L = FSections then begin AOffset := FSectionRows[I].RawOffset; ASize := FSectionRows[I].RawSize; end
  else if L = FDirs then begin AOffset := FDirectoryRows[I].Offset; ASize := FDirectoryRows[I].Size; end
  else if L = FExports then begin AOffset := FExportRows[I].Offset; ASize := 1; end
  else if L = FDebugList then
  begin
    if FDebugRows[I].DataOffset >= 0 then begin AOffset := FDebugRows[I].DataOffset; ASize := FDebugRows[I].Size; end
    else begin AOffset := FDebugRows[I].EntryOffset; ASize := 28; end;
  end
  else if L = FRelocsList then begin AOffset := FRelocRows[I].TargetOffset; ASize := FRelocRows[I].Width; end
  else if L = FHits then begin AOffset := FHitRows[I].Offset; ASize := FHitRows[I].Size; end
  else if L = FDiffList then begin AOffset := FDiff.Ranges[I].Offset; ASize := FDiff.Ranges[I].Size; end;
  if (AOffset < 0) or (ASize = 0) or (AOffset >= FDiff.AfterSize) then raise ERestore.Create('This row has no bytes in the working file');
  ASize := Min(ASize, FDiff.AfterSize - AOffset);
end;

procedure TRestoreWorkbenchView.SelectionChanged(Sender: TObject);
var P, N: Int64; I: Integer; Text: string;
begin
  if FUpdating or (FImage = nil) then Exit;
  try
    Text := ''; I := -1; if Sender is TThemedVirtualList then I := TThemedVirtualList(Sender).SelectedIndex;
    if (Sender = FHeaders) and (I >= 0) and (I < Length(FFields)) then
      Text := FFields[I].Key + ' = ' + UIntToStr(FFields[I].Value) + sLineBreak + FFields[I].Detail + sLineBreak;
    if (Sender = FDiffList) and (I >= 0) and (I < Length(FDiff.Ranges)) then
      Text := FDiff.Ranges[I].Kind + sLineBreak + 'Original: ' + FDiff.Ranges[I].BeforeHex + sLineBreak +
        'Working:  ' + FDiff.Ranges[I].AfterHex + sLineBreak;
    if (Sender = FDirs) and (I >= 0) and (I < Length(FDirectoryRows)) then
      Text := FDirectoryRows[I].Name + ': ' + FDirectoryRows[I].Detail + sLineBreak;
    if (Sender = FDebugList) and (I >= 0) and (I < Length(FDebugRows)) then
      Text := FDebugRows[I].Signature + ' | GUID ' + FDebugRows[I].Guid + ' | age ' + UIntToStr(FDebugRows[I].Age) +
        sLineBreak + FDebugRows[I].PdbPath + sLineBreak;
    FDetail.Text := Text;
    SelectedSpan(P, N); FDetail.Text := Text + FImage.HexView(P, Integer(Min(N, Int64(256))));
  except on E: Exception do ShowStatus(E.Message); end;
end;

procedure TRestoreWorkbenchView.Activate(Sender: TObject; AIndex: Integer);
var P, N: Int64;
begin
  try
    if (Sender = FHeaders) or (Sender = FSections) or (Sender = FDirs) or
      (Sender = FExports) or (Sender = FDebugList) or (Sender = FRelocsList) then EditSelected
    else begin SelectedSpan(P, N); Navigate(P); end;
  except on E: Exception do ShowStatus(E.Message); end;
end;

procedure TRestoreWorkbenchView.Edit(const AEdit: TWorkbenchEdit; const ACaption, AExplanation: string);
var D: TWorkbenchEditDialog;
begin
  D := TWorkbenchEditDialog.CreateEditor(FRoot, FSession, FStage, AEdit, ACaption, AExplanation);
  try
    if D.ShowModal = mrOk then
    begin
      if Assigned(FChanged) then FChanged(Self);
      Refresh; ShowStatus('Change staged. Undo, Redo, Save image and Save plan are available in the main window.');
    end;
  finally D.Free; end;
end;

procedure TRestoreWorkbenchView.EditSelected;
var E: TWorkbenchEdit; L: TThemedVirtualList; I: Integer;
begin
  if FImage = nil then raise ERestore.Create('Open a PE image first');
  L := ActiveList;
  if L = nil then raise ERestore.Create('Select a header, section or directory row');
  I := L.SelectedIndex;
  if (I < 0) or (I >= L.ItemCount) then raise ERestore.Create('Select a row first');
  E := Default(TWorkbenchEdit); E.Index := I;
  if L = FHeaders then
  begin
    if not FFields[I].Editable then raise ERestore.Create('This field is read-only. ' + FFields[I].Detail);
    E.Kind := 'field'; E.Target := FFields[I].Key; E.Value := FFields[I].Value;
    Edit(E, 'Edit PE header: ' + FFields[I].Name, FFields[I].Detail);
  end
  else if L = FSections then
  begin
    E.Kind := 'section'; E.Target := FSectionRows[I].Name; E.Value := FSectionRows[I].Characteristics;
    Edit(E, 'Edit section metadata', 'Name and flags only. Virtual addresses and raw file offsets remain fixed.');
  end
  else if L = FDirs then
  begin
    E.Kind := 'directory'; E.Value := FDirectoryRows[I].Address; E.AuxValue := FDirectoryRows[I].Size;
    Edit(E, 'Edit directory: ' + FDirectoryRows[I].Name,
      'Directory pointers are RVAs, except Certificate which uses a file offset. This does not rebuild the referenced table.');
  end
  else if L = FExports then AdvancedEdit(5)
  else if L = FRelocsList then AdvancedEdit(6)
  else if L = FDebugList then AdvancedEdit(12)
  else if L = FHits then AdvancedEdit(10)
  else raise ERestore.Create('Use Go to bytes or Patch bytes for this row');
end;

procedure TRestoreWorkbenchView.AdvancedEdit(AAction: Integer);
var E: TWorkbenchEdit; Info: TWorkbenchExportInfo; I, Width: Integer; P, N: Int64;
  B: TBytes; Text: string; L: TThemedVirtualList;
  procedure SectionSelected;
  begin
    I := FSections.SelectedIndex;
    if (I < 0) or (I >= Length(FSectionRows)) then raise ERestore.Create('Select a section on the Sections tab first');
    E.Index := I;
  end;
  procedure DebugSelected;
  begin
    I := FDebugList.SelectedIndex;
    if (I < 0) or (I >= Length(FDebugRows)) then raise ERestore.Create('Select a debug record on the Debug / PDB tab first');
    E.Index := I;
  end;
  procedure ByteSpan;
  begin
    L := ActiveList;
    if (L <> nil) and (L.SelectedIndex < 0) then begin P := FHexOffset; N := Min(Int64(16), FDiff.AfterSize - P); end
    else SelectedSpan(P, N);
    E.Offset := P;
  end;
begin
  if FImage = nil then raise ERestore.Create('Open a PE image first');
  E := Default(TWorkbenchEdit); E.Index := -1;
  case AAction of
    0:
      begin
        E.Kind := 'header-space'; E.Value := Min(96, Length(FSectionRows) + 8);
        Edit(E, 'Reserve PE section-header capacity', 'Inserts aligned space before raw data. Existing RVAs stay fixed; known COFF, debug and certificate file pointers are updated. The first section RVA limits growth.');
      end;
    1:
      begin
        SectionSelected; E.Kind := 'resize-section'; E.Value := FSectionRows[I].RawSize; E.AuxValue := FSectionRows[I].VirtualSize;
        Edit(E, 'Resize section ' + FSectionRows[I].Name, 'Raw size must be file-aligned. Growth zero-fills bytes; shrink rejects nonzero data and intersecting known file references. Application-specific references still require review.');
      end;
    2:
      begin
        E.Kind := 'bss-section'; E.Target := '.bssnew'; E.Value := $C0000080; E.AuxValue := $1000;
        Edit(E, 'Add a zero-fill BSS section', 'Adds virtual uninitialized data without a raw payload. Reserves additional section-header space when possible. This does not insert code or change the entry point.');
      end;
    3:
      begin
        SectionSelected; E.Kind := 'remove-empty-section';
        Edit(E, 'Remove zero-filled section ' + FSectionRows[I].Name,
          'Destructive: zero-filled does not mean unused. Known directory, export, relocation and TLS references are checked, but arbitrary code/data references cannot be proven absent. Review the complete byte diff.');
      end;
    4:
      begin
        E.Kind := 'sort-sections';
        Edit(E, 'Sort section headers by RVA', 'Reorders header records only; section addresses and raw data remain unchanged. COFF symbol section indices prevent this operation.');
      end;
    5:
      begin
        Info := FImage.ExportInfo; E.Kind := 'exports'; E.Target := Info.DllName;
        E.Value := Info.BaseOrdinal; E.AuxValue := Info.TimeDateStamp; E.Data := TEncoding.UTF8.GetBytes(FImage.ExportDefinition);
        Edit(E, 'Edit and rebuild export table',
          'Columns: ordinal, RVA, name, forwarder (TAB separated). Add/delete rows, rename symbols or repeat an ordinal for aliases. Forwarders use RVA 0; blank name means ordinal-only. Empty slots are 0 / blank / blank.');
      end;
    6:
      begin
        E.Kind := 'relocations'; E.Data := TEncoding.UTF8.GetBytes(FImage.RelocationDefinition);
        Edit(E, 'Edit and rebuild base relocations',
          'One RVA and type per line, separated by TAB. x86 uses type 3; x64 uses type 10. Add/remove targets. Blocks, sorting and padding are rebuilt. Duplicates, overlaps and empty rebuilds are rejected.');
      end;
    7:
      begin
        ByteSpan; E.Kind := 'fill'; E.Value := UInt64(N); SetLength(E.Data, 1); E.Data[0] := 0;
        Edit(E, 'Fill byte range', 'The 1..256 byte payload is repeated over exactly the requested byte count. The final repetition may be partial. PE validation still applies.');
      end;
    8:
      begin
        ByteSpan; E.Kind := 'copy-range'; E.Value := UInt64(P); E.AuxValue := UInt64(N);
        Edit(E, 'Copy bytes within the working image', 'File offset is the destination. Source bytes come from the unchanged input snapshot, including overlapping copies. No bytes are inserted and file size stays fixed.');
      end;
    9:
      begin
        E.Kind := 'replace-matches'; E.Offset := 0; E.Value := 1;
        if FSearchMode.ItemIndex = 0 then E.Target := FSearch.Text
        else if FSearchMode.ItemIndex = 1 then E.Target := WorkbenchHex(TEncoding.ASCII.GetBytes(FSearch.Text))
        else E.Target := WorkbenchHex(TEncoding.Unicode.GetBytes(FSearch.Text));
        Edit(E, 'Replace pattern matches', 'Search may use nibble wildcards. Replacement bytes must have exactly the pattern length. The complete match count must equal your expectation; overlapping or truncated matches reject the whole edit.');
      end;
    10:
      begin
        ByteSpan; E.Kind := 'text'; E.Target := 'ascii'; E.Value := UInt64(Min(N, Int64(WorkbenchMaxPayload))); Text := '';
        I := FHits.SelectedIndex;
        if (FTabs.ActivePage = FHitsPage) and (I >= 0) and (I < Length(FHitRows)) and (FHitRows[I].Encoding <> 'hex') then
        begin
          Width := 1; if StartsText('UTF-16LE', FHitRows[I].Encoding) then begin Width := 2; E.Target := 'utf16le'; end;
          if (N > WorkbenchMaxPayload - Width) or (P + N + Width > FDiff.AfterSize) then raise ERestore.Create('String and terminator exceed the supported byte span');
          B := FImage.Slice(P + N, Width);
          if (B[0] <> 0) or ((Width = 2) and (B[1] <> 0)) then raise ERestore.Create('Selected string is not null-terminated. Use an explicit byte patch instead.');
          B := FImage.Slice(P, N); E.Value := UInt64(N + Width);
          if Width = 2 then Text := TEncoding.Unicode.GetString(B) else Text := TEncoding.ASCII.GetString(B);
        end;
        E.Data := TEncoding.UTF8.GetBytes(Text);
        Edit(E, 'Edit fixed-capacity text', 'Text is converted to the chosen encoding. Byte capacity includes its null terminator; remaining bytes are zero-filled. Shorter text is allowed, but overlong text is never silently truncated.');
      end;
    11:
      begin
        E.Kind := 'append-overlay';
        Edit(E, 'Append overlay bytes', 'Appends bytes after the complete existing file, preserving current overlay and certificate bytes. This does not preserve a digital signature or prove application-specific overlay compatibility.');
      end;
    12:
      begin
        DebugSelected; E.Kind := 'debug-path'; E.Target := FDebugRows[I].PdbPath;
        Edit(E, 'Edit CodeView PDB path', 'The UTF-8 path must fit the current RSDS/NB10 allocation including its null terminator. Other CodeView fields are retained. The PDB file itself is not modified.');
      end;
    13:
      begin
        DebugSelected; E.Kind := 'debug-age'; E.Value := FDebugRows[I].Age;
        Edit(E, 'Edit CodeView PDB age', 'Changes the stored age only. The matching PDB must have the same age; no symbol compatibility is inferred.');
      end;
    14:
      begin
        DebugSelected; E.Kind := 'debug-guid'; E.Target := FDebugRows[I].Guid;
        Edit(E, 'Edit RSDS PDB GUID', 'Only RSDS supports a GUID. Enter the canonical GUID with braces; byte ordering is encoded from the GUID fields, not guessed from displayed hex.');
      end;
    15, 16:
      begin
        E.Kind := 'debug-timestamp';
        if AAction = 15 then begin DebugSelected; E.Value := FDebugRows[I].TimeDateStamp; end;
        Edit(E, 'Edit debug timestamps', 'Changes only IMAGE_DEBUG_DIRECTORY timestamps. Index -1 addresses every debug entry. Reproducible-build records may not encode a wall-clock time; inspect their meaning before changing.');
      end;
    17, 18, 19:
      begin
        SectionSelected; E.Kind := 'section'; E.Target := FSectionRows[I].Name;
        E.Value := FSectionRows[I].Characteristics and $1FFFFFFF;
        case AAction of 17: E.Value := E.Value or $40000000; 18: E.Value := E.Value or $C0000000; 19: E.Value := E.Value or $60000000; end;
        Edit(E, 'Section memory permission preset', 'Only read/write/execute bits are preset. Other characteristics are retained and remain editable. Review actual code and data usage before changing memory permissions.');
      end;
  else raise ERestore.Create('Select a PE editor action'); end;
end;

procedure TRestoreWorkbenchView.Navigate(AOffset: Int64);
var A: TWorkbenchAddress; Text: string;
begin
  if FImage = nil then raise ERestore.Create('Open a PE image first');
  if AOffset < 0 then raise ERestore.Create('The requested address has no file bytes');
  A := FImage.Resolve('offset', UInt64(AOffset)); FHexOffset := AOffset;
  FAddress.Text := 'offset:0x' + IntToHex(AOffset, 8); FHex.Text := FImage.HexView(AOffset); FTabs.ActivePage := FHexPage;
  Text := FAddress.Text;
  if A.HasRva then Text := Text + ' | RVA 0x' + IntToHex(A.Rva, 8) else Text := Text + ' | no virtual mapping';
  if A.HasVa then Text := Text + ' | VA 0x' + IntToHex(A.Va, 16);
  if A.Section >= 0 then Text := Text + ' | section ' + IntToStr(A.Section);
  ShowStatus(Text);
end;

procedure TRestoreWorkbenchView.AddressEnter(Sender: TObject);
var S, Kind: string; P: Integer; A: TWorkbenchAddress;
begin
  try
    if FImage = nil then raise ERestore.Create('Open a PE image first');
    S := Trim(FAddress.Text); P := Pos(':', S); Kind := 'offset';
    if P > 0 then begin Kind := Trim(Copy(S, 1, P - 1)); S := Trim(Copy(S, P + 1, MaxInt)); end;
    A := FImage.Resolve(Kind, WorkbenchUnsigned(S)); Navigate(A.Offset);
  except on E: Exception do ShowStatus(E.Message); end;
end;

procedure TRestoreWorkbenchView.SearchEnter(Sender: TObject);
var P: TWorkbenchPattern; C: Char; I: Integer; Truncated: Boolean;
begin
  if FImage = nil then begin ShowStatus('Open a PE image first'); Exit; end;
  Screen.Cursor := crHourGlass;
  try
    try
      if FSearchMode.ItemIndex = 0 then P := WorkbenchParsePattern(FSearch.Text)
      else
      begin
        P := Default(TWorkbenchPattern);
        if FSearchMode.ItemIndex = 1 then
        begin
          for C in FSearch.Text do if Ord(C) > 127 then raise ERestore.Create('ASCII search cannot encode this character');
          P.Bytes := TEncoding.ASCII.GetBytes(FSearch.Text);
        end
        else P.Bytes := TEncoding.Unicode.GetBytes(FSearch.Text);
        SetLength(P.Masks, Length(P.Bytes)); for I := 0 to High(P.Masks) do P.Masks[I] := $FF;
      end;
      FHitRows := FImage.Search(P, 0, WorkbenchMaxRows, Truncated);
      FHits.ItemCount := Length(FHitRows); FHits.RefreshData; FTabs.ActivePage := FHitsPage;
      FHitsPage.Caption := Format('Search (%d)', [Length(FHitRows)]);
      ShowStatus(Format('%d matches%s', [Length(FHitRows), IfThen(Truncated, ' | more matches exist; result limit reached', '')]));
    except on E: Exception do ShowStatus(E.Message); end;
  finally Screen.Cursor := crDefault; end;
end;

procedure TRestoreWorkbenchView.ExportSpan(AOffset, ASize: Int64; const ASuffix: string);
var D: TLensSaveDialog;
begin
  if FImage = nil then raise ERestore.Create('Open a PE image first');
  D := TLensSaveDialog.Create(Self);
  try
    D.Title := 'Export working-copy bytes to a new file'; D.Filter := 'Binary data (*.bin)|*.bin|All files (*.*)|*.*';
    D.FileName := FSession.Source + ASuffix + '.bin';
    if not D.Execute then Exit;
    WriteRestoreNew(D.FileName, FImage.Slice(AOffset, ASize)); ShowStatus('Exported: ' + D.FileName);
  finally D.Free; end;
end;

procedure TRestoreWorkbenchView.ActionClick(Sender: TObject);
var E: TWorkbenchEdit; P, N: Int64; I: Integer; J: TJSONObject; D: TLensSaveDialog; Truncated: Boolean;
  Values: array[0..1] of string; U, V: UInt64; L: TThemedVirtualList;
begin
  try
    if not (Sender is TComponent) then Exit;
    I := TComponent(Sender).Tag;
    if I = 13 then begin Refresh(True); Exit; end;
    if I = 14 then begin FDetail.Select(0, Length(FDetail.Text)); Clipboard.AsText := FDetail.Text; Exit; end;
    if FImage = nil then raise ERestore.Create('Open a PE image first');
    E := Default(TWorkbenchEdit); E.Index := -1;
    case I of
      1: EditSelected;
      2:
        begin
          I := FSections.SelectedIndex;
          if (I < 0) or (I >= Length(FSectionRows)) then raise ERestore.Create('Select a section on the Sections tab first');
          E.Kind := 'section-data'; E.Index := I;
          Edit(E, 'Replace bytes of ' + FSectionRows[I].Name,
            'Replacement must fit the current raw size. The remaining bytes are zero-filled. An empty payload clears the section.');
        end;
      3:
        begin
          E.Kind := 'addsection'; E.Target := '.extra'; E.Value := $40000040; E.AuxValue := $1000;
          Edit(E, 'Add a PE section', 'A new section is appended after all existing bytes; an empty payload creates zero bytes. Requires a free section-header slot.');
        end;
      4:
        begin E.Kind := 'rebase'; E.Value := FImage.ImageBase;
          Edit(E, 'Rebase PE image', 'Applies every supported base relocation. Unsupported, overlapping or unmapped relocation targets abort the complete operation.'); end;
      5:
        begin E.Kind := 'realign'; E.Value := $200;
          Edit(E, 'Realign raw PE sections', 'Repacks file-backed sections, retains the overlay and updates certificate/debug file pointers. Nonzero gap data is never discarded silently.'); end;
      6:
        begin J := FSession.ValidationJson; try FDetail.Text := J.Format(2); finally J.Free; end; ShowStatus('Static validation only; loader compatibility and ABI are not proven.'); end;
      7:
        begin
          D := TLensSaveDialog.Create(Self);
          try
            D.Title := 'Export PE Workbench inventory, changes and validation'; D.Filter := 'JSON report (*.json)|*.json';
            D.FileName := FSession.Source + '.workbench.json';
            if D.Execute then begin FSession.SaveWorkbenchReport(D.FileName); ShowStatus('Report written: ' + D.FileName); end;
          finally D.Free; end;
        end;
      8: begin SelectedSpan(P, N); Navigate(P); end;
      9:
        begin
          L := ActiveList;
          if (L <> nil) and (L.SelectedIndex < 0) then begin P := FHexOffset; N := 512; end
          else SelectedSpan(P, N);
          Values[0] := '0x' + IntToHex(P, 8); Values[1] := UIntToStr(UInt64(N));
          if not LensInputQuery('Export a byte range (function lengths are not inferred)',
            ['File offset (decimal or hex)', 'Byte count (decimal or hex)'], Values) then Exit;
          U := WorkbenchUnsigned(Values[0]); V := WorkbenchUnsigned(Values[1]);
          if (U > UInt64(FDiff.AfterSize)) or (V > UInt64(FDiff.AfterSize) - U) or (V = 0) then
            raise ERestore.Create('The requested range must contain bytes within the working file');
          P := Int64(U); N := Int64(V); ExportSpan(P, N, '.range-' + IntToHex(P, 1));
        end;
      10: begin P := FImage.OverlayOffset; N := FDiff.AfterSize - P; if N = 0 then raise ERestore.Create('No overlay'); ExportSpan(P, N, '.overlay'); end;
      11:
        begin E.Kind := 'overlay';
          Edit(E, 'Replace or remove overlay', 'Load replacement bytes, or leave the payload empty to remove the overlay. Referenced PE data is protected; application-specific overlay use cannot be inferred.'); end;
      12:
        begin
          L := ActiveList;
          if (L <> nil) and (L.SelectedIndex < 0) then
          begin P := FHexOffset; N := Min(Int64(16), FDiff.AfterSize - P); end
          else SelectedSpan(P, N);
          E.Kind := 'patch'; E.Offset := P; E.Data := FImage.Slice(P, Min(N, Int64(16)));
          Edit(E, 'Patch working-copy bytes', 'Fixed-length replacement only. Raw patches must still pass Restore PE/import validation; nothing is assembled or executed.');
        end;
      15: SearchEnter(nil);
      16:
        begin
          Screen.Cursor := crHourGlass;
          try FHitRows := FImage.Strings(5, WorkbenchMaxRows, Truncated); finally Screen.Cursor := crDefault; end;
          FHits.ItemCount := Length(FHitRows); FHits.RefreshData; FTabs.ActivePage := FHitsPage;
          FHitsPage.Caption := Format('Strings (%d)', [Length(FHitRows)]);
          ShowStatus(Format('%d ASCII / UTF-16LE ASCII-range strings, minimum 5 characters%s',
            [Length(FHitRows), IfThen(Truncated, ' | result limit reached', '')]));
        end;
      17: AddressEnter(nil);
      18: Navigate(Max(Int64(0), FHexOffset - 512));
      19: Navigate(Min(Max(Int64(0), FDiff.AfterSize - 1), FHexOffset + 512));
      21: AdvancedEdit(5);
      22: AdvancedEdit(6);
      23: AdvancedEdit(12);
      24:
        if ShowModernizeEditor(FRoot, FSession, FStage) then
        begin
          Refresh(True);
          if Assigned(FChanged) then FChanged(Self);
        end;
    end;
  except on Ex: Exception do ShowStatus(Ex.Message); end;
end;

procedure TRestoreWorkbenchView.CellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn; var AText: string);
var F: TWorkbenchField; S: TWorkbenchSection; D: TWorkbenchDirectory; E: TWorkbenchExport; H: TWorkbenchHit; R: TWorkbenchDiffRange; Debug: TWorkbenchDebug; Rel: TWorkbenchRelocation;
begin
  AText := ''; if ARowIndex < 0 then Exit;
  if (Sender = FHeaders) and (ARowIndex < Length(FFields)) then
  begin
    F := FFields[ARowIndex];
    case AColumn.Tag of
      0: AText := F.Group; 1: AText := F.Name; 2: AText := '0x' + IntToHex(F.Offset, 8);
      3: AText := IntToStr(F.Width); 4: AText := '0x' + IntToHex(F.Value, F.Width * 2); 5: AText := IfThen(F.Editable, 'Editable', 'Structural');
    end;
  end
  else if (Sender = FSections) and (ARowIndex < Length(FSectionRows)) then
  begin
    S := FSectionRows[ARowIndex];
    case AColumn.Tag of
      0: AText := IntToStr(S.Index); 1: AText := S.Name; 2: AText := '0x' + IntToHex(S.Rva, 8);
      3: AText := '0x' + IntToHex(S.VirtualSize, 8); 4: AText := '0x' + IntToHex(S.RawOffset, 8);
      5: AText := '0x' + IntToHex(S.RawSize, 8); 6: AText := '0x' + IntToHex(S.Characteristics, 8);
      7: AText := WorkbenchPermissions(S.Characteristics);
      8: if S.Entropy < 0 then AText := 'n/a' else AText := FormatFloat('0.000', S.Entropy, TFormatSettings.Invariant);
    end;
  end
  else if (Sender = FDirs) and (ARowIndex < Length(FDirectoryRows)) then
  begin
    D := FDirectoryRows[ARowIndex];
    case AColumn.Tag of
      0: AText := IntToStr(D.Index); 1: AText := D.Name; 2: AText := '0x' + IntToHex(D.Address, 8);
      3: AText := '0x' + IntToHex(D.Size, 8); 4: if D.Offset >= 0 then AText := '0x' + IntToHex(D.Offset, 8) else AText := '-';
      5: AText := D.Detail;
    end;
  end
  else if (Sender = FExports) and (ARowIndex < Length(FExportRows)) then
  begin
    E := FExportRows[ARowIndex];
    case AColumn.Tag of
      0: AText := UIntToStr(E.Ordinal); 1: AText := E.Name; 2: AText := '0x' + IntToHex(E.Rva, 8);
      3: if E.Offset >= 0 then AText := '0x' + IntToHex(E.Offset, 8) else AText := '-'; 4: AText := E.Forwarder;
    end;
  end
  else if (Sender = FDebugList) and (ARowIndex < Length(FDebugRows)) then
  begin
    Debug := FDebugRows[ARowIndex];
    case AColumn.Tag of
      0: AText := IntToStr(Debug.Index); 1: AText := UIntToStr(Debug.Kind);
      2: if Debug.DataOffset >= 0 then AText := '0x' + IntToHex(Debug.DataOffset, 8) else AText := '-';
      3: AText := UIntToStr(Debug.Size); 4: AText := Debug.Signature; 5: AText := UIntToStr(Debug.Age); 6: AText := Debug.PdbPath;
    end;
  end
  else if (Sender = FRelocsList) and (ARowIndex < Length(FRelocRows)) then
  begin
    Rel := FRelocRows[ARowIndex];
    case AColumn.Tag of
      0: AText := '0x' + IntToHex(Rel.Rva, 8); 1: if Rel.Kind = 3 then AText := 'HIGHLOW' else AText := 'DIR64';
      2: AText := IntToStr(Rel.Width); 3: AText := '0x' + IntToHex(Rel.TargetOffset, 8); 4: AText := '0x' + IntToHex(Rel.EntryOffset, 8);
    end;
  end
  else if (Sender = FHits) and (ARowIndex < Length(FHitRows)) then
  begin
    H := FHitRows[ARowIndex];
    case AColumn.Tag of 0: AText := '0x' + IntToHex(H.Offset, 8); 1: AText := IntToStr(H.Size); 2: AText := H.Encoding; 3: AText := H.Text; end;
  end
  else if (Sender = FDiffList) and (ARowIndex < Length(FDiff.Ranges)) then
  begin
    R := FDiff.Ranges[ARowIndex];
    case AColumn.Tag of 0: AText := '0x' + IntToHex(R.Offset, 8); 1: AText := IntToStr(R.Size); 2: AText := R.Kind;
      3: AText := R.BeforeHex; 4: AText := R.AfterHex; end;
  end;
end;

function TRestoreWorkbenchView.DescribeJson: TJSONObject;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('available', TJSONBool.Create(FImage <> nil));
    Result.AddPair('headers', TJSONNumber.Create(Length(FFields))); Result.AddPair('sections', TJSONNumber.Create(Length(FSectionRows)));
    Result.AddPair('directories', TJSONNumber.Create(Length(FDirectoryRows))); Result.AddPair('exports', TJSONNumber.Create(Length(FExportRows)));
    Result.AddPair('debugRecords', TJSONNumber.Create(Length(FDebugRows)));
    Result.AddPair('relocations', TJSONNumber.Create(Length(FRelocRows)));
    Result.AddPair('hits', TJSONNumber.Create(Length(FHitRows))); Result.AddPair('differentBytePositions', TJSONNumber.Create(FDiff.ChangedBytes));
    Result.AddPair('diffTruncated', TJSONBool.Create(FDiff.Truncated)); Result.AddPair('hexOffset', TJSONNumber.Create(FHexOffset));
    Result.AddPair('status', FStatus.Caption);
    if FTabs.ActivePage <> nil then Result.AddPair('activeTab', FTabs.ActivePage.Name);
  except Result.Free; raise; end;
end;

function TRestoreWorkbenchView.FindControl(const AName: string): TControl;
var C: TComponent;
begin
  C := FindComponent(AName); if C is TControl then Result := TControl(C) else Result := nil;
end;

end.
