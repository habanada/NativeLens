// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.CompareView;

// Two files side by side: two hex views that scroll together, a list of every range of bytes that differs
// (merged when they are close), and Prev/Next to step through them. The bytes are compared at the same file
// offsets, like a plain binary compare.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Math, System.StrUtils, System.Types,
  System.Generics.Collections,
  System.UITypes, Vcl.Forms, Vcl.Controls, Vcl.Graphics, Vcl.Clipbrd,
  NimbusForms.Theming.Form, NimbusForms.Theming.Manager, NimbusForms.Theming.Types,
  NimbusForms.Controls.Panel, NimbusForms.Controls.ThemedLabel, NimbusForms.Controls.VirtualList,
  NimbusForms.Controls.Button, NimbusForms.Controls.Splitter,
  NimbusForms.HexEditor.Control, NimbusForms.HexEditor.Bookmarks,
  NativeLens.Layout, NativeLens.GUI.ListCopy;

type
  TByteDiff = record
    Offset: Int64;
    Size: Int64;
    // True when the range lies behind the end of the shorter file.
    OnlyOneSide: Boolean;
  end;

  TfrmCompare = class(TThemedModernForm)
    TopPanel: TThemedPanel;
    PrevButton: TThemedButton;
    NextButton: TThemedButton;
    CopyButton: TThemedButton;
    InfoLabel: TThemedLabel;
    DiffList: TThemedVirtualList;
    ListSplitter: TThemedSplitter;
    LeftPanel: TThemedPanel;
    LeftTitle: TThemedLabel;
    LeftEditor: TThemedHexEditor;
    PaneSplitter: TThemedSplitter;
    RightPanel: TThemedPanel;
    RightTitle: TThemedLabel;
    RightEditor: TThemedHexEditor;
    procedure FormShow(Sender: TObject);
    procedure FormClose(Sender: TObject; var Action: TCloseAction);
    procedure FormCreate(Sender: TObject);
    procedure FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
  private
    FDiffs: TArray<TByteDiff>;
    FLeft, FRight: TBytes;
    FSyncing: Boolean;
    procedure LeftScrolled(Sender: TObject);
    procedure RightScrolled(Sender: TObject);
    procedure PrevClick(Sender: TObject);
    procedure NextClick(Sender: TObject);
    procedure CopyClick(Sender: TObject);
    procedure Step(const ADirection: Integer);
    procedure DiffGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
    procedure DiffGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
      var AText: string);
    procedure DiffSelected(Sender: TObject);
    procedure Mark(const AEditor: TThemedHexEditor; const AOffset: Int64; const AName: string);
    function BytesAt(const ABytes: TBytes; const AOffset: Int64; const ACount: Integer): string;
  public
    procedure Setup(const ALeft, ARight: TBytes; const ALeftName, ARightName: string);
  end;

// Compares two byte arrays; ranges closer than AGap bytes are merged (at most AMax ranges).
function ComputeByteDiffs(const ALeft, ARight: TBytes; const AGap, AMax: Integer; out ATruncated: Boolean): TArray<TByteDiff>;
function ShowCompareWindow(const ALeft, ARight: TBytes; const ALeftName, ARightName: string): TfrmCompare;

implementation

uses
  NativeLens.GUI.Commands;


{$R *.dfm}

function ComputeByteDiffs(const ALeft, ARight: TBytes; const AGap, AMax: Integer; out ATruncated: Boolean): TArray<TByteDiff>;
var
  LList: TList<TByteDiff>;
  LCommon, I, LStart, LLast: Int64;
  LDiff: TByteDiff;
begin
  ATruncated := False;
  LList := TList<TByteDiff>.Create;
  try
    LCommon := Min(Length(ALeft), Length(ARight));
    I := 0;
    LStart := -1;
    LLast := -1;
    while I < LCommon do
    begin
      if ALeft[I] <> ARight[I] then
      begin
        if (LStart >= 0) and (I - LLast > AGap) then
        begin
          LDiff.Offset := LStart;
          LDiff.Size := LLast - LStart + 1;
          LDiff.OnlyOneSide := False;
          LList.Add(LDiff);
          LStart := -1;
          if LList.Count >= AMax then
          begin
            ATruncated := True;
            Break;
          end;
        end;
        if LStart < 0 then
          LStart := I;
        LLast := I;
      end;
      Inc(I);
    end;
    if (not ATruncated) and (LStart >= 0) then
    begin
      LDiff.Offset := LStart;
      LDiff.Size := LLast - LStart + 1;
      LDiff.OnlyOneSide := False;
      LList.Add(LDiff);
    end;
    if (not ATruncated) and (Length(ALeft) <> Length(ARight)) then
    begin
      LDiff.Offset := LCommon;
      LDiff.Size := Abs(Int64(Length(ALeft)) - Length(ARight));
      LDiff.OnlyOneSide := True;
      LList.Add(LDiff);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

function ShowCompareWindow(const ALeft, ARight: TBytes; const ALeftName, ARightName: string): TfrmCompare;
begin
  Result := TfrmCompare.Create(Application);
  try
    Result.Setup(ALeft, ARight, ALeftName, ARightName);
    Result.Show;
  except
    Result.Free;
    raise;
  end;
end;

procedure TfrmCompare.FormCreate(Sender: TObject);
begin
  InstallLensCommands(Self);
  KeyPreview := True;
  OnKeyDown := FormKeyDown;
  PrevButton.OnClick := PrevClick;
  NextButton.OnClick := NextClick;
  CopyButton.OnClick := CopyClick;
  LeftEditor.OnScroll := LeftScrolled;
  RightEditor.OnScroll := RightScrolled;
  TListCopyHelper.Create(Self, [DiffList]);
  DiffList.OnGetItem := DiffGetItem;
  DiffList.OnGetCellText := DiffGetCellText;
  DiffList.OnSelectionChanged := DiffSelected;
end;

procedure TfrmCompare.FormShow(Sender: TObject);
begin
  ThemeManager.ApplyCurrent(Self);
  LoadWindowLayout(Self, 'Compare', [DiffList], False);
end;

procedure TfrmCompare.FormClose(Sender: TObject; var Action: TCloseAction);
begin
  SaveWindowLayout(Self, 'Compare', [DiffList]);
  Action := caFree;
end;

procedure TfrmCompare.FormKeyDown(Sender: TObject; var Key: Word; Shift: TShiftState);
begin
  if Key = VK_F3 then
  begin
    if ssShift in Shift then
      Step(-1)
    else
      Step(1);
    Key := 0;
  end;
end;

procedure TfrmCompare.Mark(const AEditor: TThemedHexEditor; const AOffset: Int64; const AName: string);
var
  LBookmark: THexBookmark;
begin
  if (AOffset < 0) or (AOffset >= AEditor.DataLength) then
    Exit;
  LBookmark := THexBookmark.Create;
  LBookmark.Offset := AOffset;
  LBookmark.Name := AName;
  LBookmark.Color := ThemeColor(255, 235, 165, 30);
  LBookmark.HasColor := True;
  AEditor.Bookmarks.Add(LBookmark);
end;

procedure TfrmCompare.Setup(const ALeft, ARight: TBytes; const ALeftName, ARightName: string);
var
  I: Integer;
  LTruncated: Boolean;
begin
  FLeft := ALeft;
  FRight := ARight;
  Caption := Format('Compare - %s and %s', [ALeftName, ARightName]);
  LeftTitle.Caption := Format('%s  (%d bytes)', [ALeftName, Length(ALeft)]);
  RightTitle.Caption := Format('%s  (%d bytes)', [ARightName, Length(ARight)]);
  LeftEditor.LoadBytes(ALeft);
  RightEditor.LoadBytes(ARight);
  FDiffs := ComputeByteDiffs(ALeft, ARight, 16, 5000, LTruncated);
  for I := 0 to Min(High(FDiffs), 299) do
  begin
    Mark(LeftEditor, FDiffs[I].Offset, Format('Difference %d', [I + 1]));
    Mark(RightEditor, FDiffs[I].Offset, Format('Difference %d', [I + 1]));
  end;
  DiffList.ItemCount := Length(FDiffs);
  DiffList.RefreshData;
  if Length(FDiffs) = 0 then
    InfoLabel.Caption := 'The two files are identical'
  else
    InfoLabel.Caption := Format('%d range(s) differ%s%s   |   F3 and Shift+F3 step through them', [Length(FDiffs),
      IfThen(LTruncated, ' (list limited to the first 5000)', ''),
      IfThen(Length(ALeft) <> Length(ARight), Format(', sizes differ by %d bytes', [Abs(Length(ALeft) - Length(ARight))]), '')]);
end;

procedure TfrmCompare.LeftScrolled(Sender: TObject);
begin
  if FSyncing then
    Exit;
  FSyncing := True;
  try
    RightEditor.ScrollToOffset(LeftEditor.TopOffset);
  finally
    FSyncing := False;
  end;
end;

procedure TfrmCompare.RightScrolled(Sender: TObject);
begin
  if FSyncing then
    Exit;
  FSyncing := True;
  try
    LeftEditor.ScrollToOffset(RightEditor.TopOffset);
  finally
    FSyncing := False;
  end;
end;

procedure TfrmCompare.Step(const ADirection: Integer);
var
  LRow: Integer;
begin
  if Length(FDiffs) = 0 then
    Exit;
  LRow := DiffList.SelectedIndex;
  if LRow < 0 then
    LRow := IfThen(ADirection > 0, -1, Length(FDiffs))
  else if (ADirection > 0) and (LRow >= High(FDiffs)) then
    LRow := -1
  else if (ADirection < 0) and (LRow <= 0) then
    LRow := Length(FDiffs);
  LRow := LRow + ADirection;
  DiffList.SelectedIndex := LRow;
  DiffList.ScrollToIndex(LRow);
  DiffSelected(nil);
end;

procedure TfrmCompare.PrevClick(Sender: TObject);
begin
  Step(-1);
end;

procedure TfrmCompare.NextClick(Sender: TObject);
begin
  Step(1);
end;

function TfrmCompare.BytesAt(const ABytes: TBytes; const AOffset: Int64; const ACount: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to ACount - 1 do
    if AOffset + I < Length(ABytes) then
      Result := Result + IfThen(I > 0, ' ', '') + IntToHex(ABytes[AOffset + I], 2);
  if Result = '' then
    Result := '(end of file)';
end;

procedure TfrmCompare.CopyClick(Sender: TObject);
var
  LBuilder: TStringBuilder;
  I: Integer;
begin
  if Length(FDiffs) = 0 then
    Exit;
  LBuilder := TStringBuilder.Create;
  try
    for I := 0 to High(FDiffs) do
      LBuilder.AppendLine(Format('0x%.8x'#9'%d'#9'%s'#9'%s', [FDiffs[I].Offset, FDiffs[I].Size,
        BytesAt(FLeft, FDiffs[I].Offset, Min(16, Integer(FDiffs[I].Size))),
        BytesAt(FRight, FDiffs[I].Offset, Min(16, Integer(FDiffs[I].Size)))]));
    Clipboard.AsText := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
  InfoLabel.Caption := Format('%d range(s) copied', [Length(FDiffs)]);
end;

procedure TfrmCompare.DiffGetItem(Sender: TObject; AIndex: Integer; var AItem: TThemedVirtualListItemData);
begin
  AItem := Default(TThemedVirtualListItemData);
  AItem.Enabled := True;
  AItem.ImageIndex := -1;
  if (AIndex >= 0) and (AIndex < Length(FDiffs)) and FDiffs[AIndex].OnlyOneSide then
  begin
    AItem.StatusColor := TColor($0000A5FF);
    AItem.AccentColor := TColor($0000A5FF);
  end;
end;

procedure TfrmCompare.DiffGetCellText(Sender: TObject; ARowIndex: Integer; AColumn: TThemedVirtualListColumn;
  var AText: string);
begin
  if (ARowIndex < 0) or (ARowIndex >= Length(FDiffs)) then
    Exit;
  case AColumn.Tag of
    0: AText := IntToStr(ARowIndex + 1);
    1: AText := '0x' + IntToHex(FDiffs[ARowIndex].Offset, 8);
    2: AText := IntToStr(FDiffs[ARowIndex].Size);
    3: AText := BytesAt(FLeft, FDiffs[ARowIndex].Offset, Min(12, Integer(FDiffs[ARowIndex].Size)));
    4: AText := BytesAt(FRight, FDiffs[ARowIndex].Offset, Min(12, Integer(FDiffs[ARowIndex].Size)));
    5: AText := IfThen(FDiffs[ARowIndex].OnlyOneSide, 'only in the longer file', 'bytes differ');
  end;
end;

procedure TfrmCompare.DiffSelected(Sender: TObject);
var
  LRow: Integer;
begin
  LRow := DiffList.SelectedIndex;
  if (LRow < 0) or (LRow >= Length(FDiffs)) then
    Exit;
  FSyncing := True;
  try
    LeftEditor.GotoOffset(FDiffs[LRow].Offset);
    RightEditor.GotoOffset(FDiffs[LRow].Offset);
    LeftEditor.SelectRange(FDiffs[LRow].Offset, Max(1, FDiffs[LRow].Size));
    RightEditor.SelectRange(FDiffs[LRow].Offset, Max(1, FDiffs[LRow].Size));
    RightEditor.ScrollToOffset(LeftEditor.TopOffset);
  finally
    FSyncing := False;
  end;
end;

end.
