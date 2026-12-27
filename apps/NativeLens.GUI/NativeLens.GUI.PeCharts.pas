// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.PeCharts;

// Chart views of a PE file as extra tabs of the PE window: a treemap of what the file contains,
// a sunburst of the imports by library and a ridgeline of the entropy inside every section.

interface

uses
  System.SysUtils, System.Classes, System.Math, System.Types, System.Generics.Collections,
  Vcl.Controls, Vcl.ComCtrls, Vcl.Graphics,
  NimbusForms.Controls.TabControl, NimbusForms.Controls.ListBox,
  NimbusForms.Controls.ThemedLabel, NimbusForms.Charts.Types, NimbusForms.Charts.Treemap.Types,
  NimbusForms.Charts.Sunburst.Types, NimbusForms.Controls.Chart,
  NimbusForms.Controls.Treemap, NimbusForms.Controls.Sunburst, NimbusForms.Controls.Ridgeline, NimbusForms.Controls.FinancialBusinessChart,
  NativeLens.PeTree;

type
  TPeChartTabs = class
  private
    FTreemap: TThemedTreemapChart;
    FSunburst: TThemedSunburstChart;
    FRidgeline: TThemedRidgelineChart;
    FLibraries: TThemedListBox;
    FMapInfo, FImportInfo: TThemedLabel;
    function AddInfo(const ASheet: TTabSheet): TThemedLabel;
    procedure TileHovered(Sender: TObject; const Tile: TNimbusTreemapTileInfo; const Location: TPointF);
    procedure SegmentHovered(Sender: TObject; const Segment: TNimbusSunburstSegmentInfo; const Location: TPointF);
    procedure LibraryClick(Sender: TObject);
    function AddSheet(const ATabs: TThemedTabControl; const ACaption: string): TTabSheet;
    procedure FillTreemap(const AModel: TPeModel);
    procedure FillSunburst(const AModel: TPeModel);
    procedure FillRidgeline(const AModel: TPeModel);
  public
    constructor Create(const ATabs: TThemedTabControl);
    // Rebuilds the three charts for a file (nil empties them).
    procedure Fill(const AModel: TPeModel);
  end;

  // The Sections tab: the file and the memory image as two stacked bars, one segment per section.
  TPeSectionBars = class
  private
    FChart: TThemedFinancialBusinessChart;
  public
    constructor Create(const AParent: TWinControl);
    procedure Fill(const AModel: TPeModel);
  end;

implementation

const
  MaxImportPoints = 600;
  MaxPerLibrary = 150;
  MaxRidgeSections = 12;
  RidgeBlocks = 48;
  RidgeBlockSample = 65536;
  RidgeMinSection = 128;

function Rgb(const R, G, B: Byte): TColor;
begin
  Result := TColor(R or (G shl 8) or (B shl 16));
end;

// The chart text is white on a dark fill and the theme colour on a light one (light in a dark theme),
// so every fill is dark enough for white text.
function KindColor(const AGroup: string): TColor;
begin
  if AGroup = 'Headers' then
    Result := Rgb(70, 110, 180)
  else if AGroup = 'Code' then
    Result := Rgb(30, 140, 120)
  else if AGroup = 'Read-only data' then
    Result := Rgb(150, 120, 40)
  else if AGroup = 'Writable data' then
    Result := Rgb(150, 70, 150)
  else if AGroup = 'Only in memory' then
    Result := Rgb(190, 70, 70)
  else
    Result := Rgb(200, 100, 30);
end;

function LibraryColor(const AIndex: Integer): TColor;
const
  Palette: array[0..11] of TColor = (
    $B46E46, $788C1E, $963C96, $463CBE, $1E64C8, $3C8C3C,
    $8C5A28, $5A5AB4, $0A8CA0, $A03C64, $647828, $3C78B4);
begin
  Result := Palette[AIndex mod Length(Palette)];
end;

// Sections of one kind get different shades so that neighbours (.rdata next to .pdata) stay apart.
function TileColor(const AGroup, AName: string): TColor;
const
  Known: array[0..9] of string = ('.text', '.rdata', '.pdata', '.xdata', '.data', '.rsrc', '.reloc',
    '.idata', '.tls', '.bss');
  KnownColors: array[0..9] of TColor = ($788C1E, $2878A0, $A03C64, $8C5A28, $463CBE, $3C8C3C,
    $5A5AB4, $647828, $0A8CA0, $1E64C8);
var
  I, LHash: Integer;
begin
  for I := Low(Known) to High(Known) do
    if SameText(Known[I], AName) then
      Exit(KnownColors[I]);
  Result := KindColor(AGroup);
  if AGroup = 'Headers' then
    Exit;
  LHash := 0;
  for I := 1 to Length(AName) do
    LHash := (LHash * 31 + Ord(AName[I])) and $FFFF;
  Result := LibraryColor(LHash);
end;

// A tile or ring path uses '/' as the separator: names must not contain one.
function PathPart(const AName: string): string;
begin
  Result := Trim(StringReplace(AName, '/', '_', [rfReplaceAll]));
  if Result = '' then
    Result := '(no name)';
end;

function TPeChartTabs.AddSheet(const ATabs: TThemedTabControl; const ACaption: string): TTabSheet;
begin
  Result := TTabSheet.Create(ATabs);
  Result.PageControl := ATabs;
  Result.Caption := ACaption;
end;

// The line under a chart names what the mouse is over: thin slices carry no label.
function TPeChartTabs.AddInfo(const ASheet: TTabSheet): TThemedLabel;
begin
  Result := TThemedLabel.Create(ASheet);
  Result.Parent := ASheet;
  Result.Align := alBottom;
  Result.AutoSize := False;
  Result.Height := 22;
  Result.AlignWithMargins := True;
  Result.Margins.SetBounds(8, 0, 8, 4);
  Result.Caption := 'Move the mouse over the chart to see the name.';
end;

procedure TPeChartTabs.TileHovered(Sender: TObject; const Tile: TNimbusTreemapTileInfo; const Location: TPointF);
begin
  FMapInfo.Caption := Tile.Path + '   ' + FormatFloat('#,##0', Tile.Value) + ' bytes';
end;

procedure TPeChartTabs.SegmentHovered(Sender: TObject; const Segment: TNimbusSunburstSegmentInfo;
  const Location: TPointF);
begin
  FImportInfo.Caption := StringReplace(Segment.Path, '/', '  >  ', [rfReplaceAll]) + '   (' +
    FormatFloat('#,##0', Segment.Value) + ')';
end;

constructor TPeChartTabs.Create(const ATabs: TThemedTabControl);
var
  LSheet: TTabSheet;
begin
  inherited Create;
  LSheet := AddSheet(ATabs, 'Map');
  FMapInfo := AddInfo(LSheet);
  FTreemap := TThemedTreemapChart.Create(LSheet);
  FTreemap.Parent := LSheet;
  FTreemap.Align := alClient;
  FTreemap.AlignWithMargins := True;
  FTreemap.Margins.SetBounds(6, 6, 6, 6);
  FTreemap.ChartType := nctTreemap;
  FTreemap.OnTreemapTileHovered := TileHovered;
  FTreemap.TreemapOptions.LayoutMode := ntlSliceAndDice;
  FTreemap.TreemapOptions.LabelMode := nttNameValueAndPercent;
  FTreemap.Title := 'What the file contains (bytes on disk, grouped by kind)';
  LSheet := AddSheet(ATabs, 'Import map');
  FImportInfo := AddInfo(LSheet);
  FLibraries := TThemedListBox.Create(LSheet);
  FLibraries.Parent := LSheet;
  FLibraries.Align := alRight;
  FLibraries.Width := 240;
  FLibraries.AlignWithMargins := True;
  FLibraries.Margins.SetBounds(0, 6, 6, 6);
  FLibraries.OnClick := LibraryClick;
  FSunburst := TThemedSunburstChart.Create(LSheet);
  FSunburst.Parent := LSheet;
  FSunburst.Align := alClient;
  FSunburst.AlignWithMargins := True;
  FSunburst.Margins.SetBounds(6, 6, 6, 6);
  FSunburst.ChartType := nctSunburst;
  FSunburst.OnSunburstSegmentHovered := SegmentHovered;
  FSunburst.Title := 'Imports';
  FSunburst.EnableSunburstRichToolTip := True;
  FSunburst.SunburstOptions.ShowPercentages := False;
  FSunburst.SunburstOptions.MinimumSweepForLabel := 5;
  FSunburst.SunburstOptions.MaximumDepth := 2;
  LSheet := AddSheet(ATabs, 'Entropy map');
  FRidgeline := TThemedRidgelineChart.Create(LSheet);
  FRidgeline.Parent := LSheet;
  FRidgeline.Align := alClient;
  FRidgeline.AlignWithMargins := True;
  FRidgeline.Margins.SetBounds(6, 6, 6, 6);
  FRidgeline.ChartType := nctRidgeline;
  FRidgeline.Title := 'Entropy along every section (0 = uniform, 8 = random)';
end;

// The list names every library, also the ones whose slice is too thin to carry a label; a click zooms in.
procedure TPeChartTabs.LibraryClick(Sender: TObject);
var
  LName: string;
  LPos: Integer;
begin
  if FLibraries.ItemIndex <= 0 then
    FSunburst.SunburstOptions.ZoomPath := ''
  else
  begin
    LName := FLibraries.Items[FLibraries.ItemIndex];
    LPos := LastDelimiter('(', LName);
    if LPos > 1 then
      LName := Trim(Copy(LName, 1, LPos - 1));
    FSunburst.SunburstOptions.ZoomPath := PathPart(LName);
  end;
end;

procedure TPeChartTabs.Fill(const AModel: TPeModel);
begin
  FillTreemap(AModel);
  FillSunburst(AModel);
  FillRidgeline(AModel);
end;

procedure TPeChartTabs.FillTreemap(const AModel: TPeModel);
var
  LSeen: TDictionary<string, Integer>;
  LSeries: TDictionary<string, TNimbusChartSeries>;
  I, LCount: Integer;
  LName, LGroup: string;
  LEnd, LRaw: Int64;
  LSize: Double;

  procedure AddTile(const AGroup, AText: string; const ASize: Double);
  var
    LText: string;
    LGroupSeries: TNimbusChartSeries;
    LPoint: TNimbusChartPoint;
  begin
    if ASize <= 0 then
      Exit;
    LText := PathPart(AText);
    if LSeen.TryGetValue(AGroup + '/' + LText, LCount) then
    begin
      Inc(LCount);
      LSeen[AGroup + '/' + LText] := LCount;
      LText := LText + ' (' + IntToStr(LCount) + ')';
    end
    else
      LSeen.Add(AGroup + '/' + LText, 1);
    // one series per kind: every kind gets its own colour
    if not LSeries.TryGetValue(AGroup, LGroupSeries) then
    begin
      LGroupSeries := FTreemap.Model.AddSeries(AGroup);
      LGroupSeries.Color := KindColor(AGroup);
      LSeries.Add(AGroup, LGroupSeries);
    end;
    LPoint := LGroupSeries.Points.Add(LGroupSeries.Points.Count + 1, ASize, AGroup + '/' + LText);
    LPoint.Color := TileColor(AGroup, AText);
    LPoint.ToolTipText := AText + sLineBreak + AGroup + ', ' + FormatFloat('#,##0', ASize) + ' bytes';
  end;

begin
  FTreemap.BeginUpdate;
  try
    FTreemap.Model.ClearSeries;
    if (AModel = nil) or not AModel.Valid then
      Exit;
    LSeen := TDictionary<string, Integer>.Create;
    LSeries := TDictionary<string, TNimbusChartSeries>.Create;
    try
      AddTile('Headers', 'Headers', AModel.SizeOfHeaders);
      LEnd := AModel.SizeOfHeaders;
      for I := 0 to High(AModel.Sections) do
      begin
        LName := AModel.Sections[I].Name;
        if (AModel.Sections[I].Characteristics and $20000000) <> 0 then
          LGroup := 'Code'
        else if (AModel.Sections[I].Characteristics and $80000000) <> 0 then
          LGroup := 'Writable data'
        else
          LGroup := 'Read-only data';
        LRaw := AModel.Sections[I].RawSize;
        if LRaw > 0 then
        begin
          AddTile(LGroup, LName, LRaw);
          LEnd := Max(LEnd, Int64(AModel.Sections[I].RawPointer) + LRaw);
        end
        else
        begin
          // nothing on disk: its size in memory shows where an unpacker will write
          LSize := AModel.Sections[I].VirtualSize;
          AddTile('Only in memory', LName, LSize);
        end;
      end;
      if (not AModel.Mapped) and (Length(AModel.Bytes) > LEnd) then
        AddTile('Overlay', 'Appended data', Length(AModel.Bytes) - LEnd);
    finally
      LSeries.Free;
      LSeen.Free;
    end;
  finally
    FTreemap.EndUpdate;
  end;
end;

procedure TPeChartTabs.FillSunburst(const AModel: TPeModel);
var
  LSeries: TNimbusChartSeries;
  LImports, LDll, LFunctions: TPeNode;
  LNode: TPeNode;
  LTotal, LShown, LIndex, LCount, I, J: Integer;
  LLibrary, LText: string;
  LColor: TColor;
  LPoint: TNimbusChartPoint;

  // The tree title of a library is 'name (count)'.
  function LibraryOf(const ATitle: string): string;
  var
    LPos: Integer;
  begin
    Result := ATitle;
    LPos := LastDelimiter('(', Result);
    if (LPos > 1) and (Result[Length(Result)] = ')') then
      Result := Trim(Copy(Result, 1, LPos - 1));
  end;

begin
  FSunburst.BeginUpdate;
  try
    FSunburst.SunburstOptions.ZoomPath := '';
    FSunburst.Model.ClearSeries;
    FLibraries.Items.Clear;
    FLibraries.Items.Add('All libraries');
    FLibraries.ItemIndex := 0;
    if (AModel = nil) or (AModel.Root = nil) then
      Exit;
    LImports := nil;
    for LNode in AModel.Root.Children do
      if LNode.Title = 'Imports' then
      begin
        LImports := LNode;
        Break;
      end;
    if LImports = nil then
      Exit;
    LSeries := FSunburst.Model.AddSeries('Imports');
    LTotal := 0;
    LIndex := 0;
    for LDll in LImports.Children do
    begin
      LLibrary := PathPart(LibraryOf(LDll.Title));
      LFunctions := nil;
      for LNode in LDll.Children do
        if LNode.Title = 'Functions' then
          LFunctions := LNode;
      if LFunctions = nil then
        LCount := 0
      else
        LCount := LFunctions.Fields.Count;
      FLibraries.Items.Add(LLibrary + ' (' + IntToStr(LCount) + ')');
      LColor := LibraryColor(LIndex);
      Inc(LIndex);
      if LTotal >= MaxImportPoints then
        Continue;
      if LCount = 0 then
      begin
        LSeries.Points.Add(LTotal + 1, 1, LLibrary + '/(none)').Color := LColor;
        Inc(LTotal);
        Continue;
      end;
      LShown := Min(LCount, MaxPerLibrary);
      for I := 0 to LShown - 1 do
      begin
        LText := LFunctions.Fields[I].Name;
        if LText = '(ordinal)' then
          LText := 'ordinal ' + LFunctions.Fields[I].Value;
        LPoint := LSeries.Points.Add(LTotal + 1, 1, LLibrary + '/' + PathPart(LText));
        LPoint.Color := LColor;
        LPoint.ToolTipText := LLibrary + sLineBreak + LText;
        Inc(LTotal);
      end;
      J := LCount - LShown;
      if J > 0 then
      begin
        LSeries.Points.Add(LTotal + 1, J, LLibrary + '/' + IntToStr(J) + ' more').Color := LColor;
        Inc(LTotal);
      end;
    end;
  finally
    FSunburst.EndUpdate;
  end;
end;

procedure TPeChartTabs.FillRidgeline(const AModel: TPeModel);
var
  LSeries: TNimbusChartSeries;
  I, J, LBlocks, LUsed: Integer;
  LStart, LRaw, LBlockLen: Int64;
begin
  FRidgeline.BeginUpdate;
  try
    FRidgeline.Model.ClearSeries;
    if (AModel = nil) or not AModel.Valid then
      Exit;
    LUsed := 0;
    for I := 0 to High(AModel.Sections) do
    begin
      if LUsed >= MaxRidgeSections then
        Break;
      LStart := AModel.Sections[I].RawPointer;
      LRaw := AModel.Sections[I].RawSize;
      if (LRaw < RidgeMinSection) or (LStart < 0) or (LStart + LRaw > Length(AModel.Bytes)) then
        Continue;
      LBlocks := Integer(Min(Int64(RidgeBlocks), LRaw div 64));
      if LBlocks < 2 then
        Continue;
      LBlockLen := LRaw div LBlocks;
      LSeries := FRidgeline.Model.AddSeries(PathPart(AModel.Sections[I].Name));
      for J := 0 to LBlocks - 1 do
        LSeries.Points.Add(J, ShannonEntropy(AModel.Bytes, LStart + J * LBlockLen,
          Min(LBlockLen, Int64(RidgeBlockSample))), 'block ' + IntToStr(J + 1));
      Inc(LUsed);
    end;
  finally
    FRidgeline.EndUpdate;
  end;
end;

constructor TPeSectionBars.Create(const AParent: TWinControl);
begin
  inherited Create;
  FChart := TThemedFinancialBusinessChart.Create(AParent);
  FChart.Parent := AParent;
  FChart.Align := alBottom;
  FChart.Height := 190;
  FChart.ChartType := nctBusinessStackedHorizontalBar;
  // the control starts with the title 'Financial Chart' and the subtitle 'Price, volume and technical analysis'
  FChart.Title := '';
  FChart.Subtitle := '';
  FChart.ShowLegend := True;
end;

procedure TPeSectionBars.Fill(const AModel: TPeModel);
var
  LFile, LImage, LFileUsed, LImageUsed, LRaw, LVirtual: Int64;
  LRows, I: Integer;
  LEntry: string;
  LSeries: TNimbusChartSeries;

  procedure AddPart(const AName, AGroup: string; const AColor: TColor; const AFile, AMemory: Int64;
    const ANote: string);
  var
    LPoint: TNimbusChartPoint;
  begin
    LSeries := FChart.Model.AddSeries(AName);
    LSeries.Color := AColor;
    if LRows = 2 then
    begin
      LPoint := LSeries.Points.Add(0, AFile, 'File, ' + FormatFloat('#,##0', LFile) + ' bytes');
      LPoint.Color := AColor;
      LPoint.ToolTipText := AName + ' on disk' + sLineBreak + FormatFloat('#,##0', AFile) + ' bytes' + ANote;
    end;
    LPoint := LSeries.Points.Add(LRows - 1, AMemory, 'Memory image, ' + FormatFloat('#,##0', LImage) + ' bytes');
    LPoint.Color := AColor;
    LPoint.ToolTipText := AName + ' in memory' + sLineBreak + FormatFloat('#,##0', AMemory) + ' bytes' + ANote;
  end;

begin
  FChart.BeginUpdate;
  try
    FChart.Model.ClearSeries;
    FChart.Title := '';
    if (AModel = nil) or not AModel.Valid or (Length(AModel.Bytes) = 0) then
      Exit;
    LFile := Length(AModel.Bytes);
    LImage := AModel.Layout.SizeOfImage;
    for I := 0 to High(AModel.Sections) do
      LImage := Max(LImage, Int64(AModel.Sections[I].VirtualAddress) + Max(Int64(AModel.Sections[I].VirtualSize), Int64(1)));
    if AModel.Mapped then
      LImage := Max(LImage, LFile);
    LRows := 2;
    if AModel.Mapped then
      LRows := 1;
    LFileUsed := AModel.SizeOfHeaders;
    LImageUsed := AModel.SizeOfHeaders;
    AddPart('Headers', 'Headers', Rgb(70, 110, 180), AModel.SizeOfHeaders, AModel.SizeOfHeaders, '');
    LEntry := '';
    for I := 0 to High(AModel.Sections) do
    begin
      LRaw := 0;
      if (AModel.Sections[I].RawPointer <> 0) and (AModel.Sections[I].RawSize <> 0) and not AModel.Mapped then
        LRaw := Min(Int64(AModel.Sections[I].RawSize), Max(Int64(0), LFile - AModel.Sections[I].RawPointer));
      LVirtual := Max(Int64(AModel.Sections[I].VirtualSize), Int64(1));
      Inc(LFileUsed, LRaw);
      Inc(LImageUsed, LVirtual);
      if AModel.Sections[I].Entropy > 7.2 then
        AddPart(AModel.Sections[I].Name, '', Rgb(190, 50, 50), LRaw, LVirtual,
          sLineBreak + 'entropy ' + FormatFloat('0.00', AModel.Sections[I].Entropy) + ' (packed or encrypted?)')
      else if (AModel.Sections[I].Characteristics and $20000000) <> 0 then
        AddPart(AModel.Sections[I].Name, 'Code', TileColor('Code', AModel.Sections[I].Name), LRaw, LVirtual,
          sLineBreak + 'entropy ' + FormatFloat('0.00', AModel.Sections[I].Entropy))
      else
        AddPart(AModel.Sections[I].Name, 'Data', TileColor('Data', AModel.Sections[I].Name), LRaw, LVirtual,
          sLineBreak + 'entropy ' + FormatFloat('0.00', AModel.Sections[I].Entropy));
      if (AModel.EntryPointRva >= AModel.Sections[I].VirtualAddress) and
        (AModel.EntryPointRva < Int64(AModel.Sections[I].VirtualAddress) + LVirtual) then
        LEntry := ' in ' + AModel.Sections[I].Name;
    end;
    if (LFile > LFileUsed) or (LImage > LImageUsed) then
      AddPart('Overlay / gaps', 'Gaps', Rgb(110, 110, 110), Max(Int64(0), LFile - LFileUsed),
        Max(Int64(0), LImage - LImageUsed), sLineBreak + 'not covered by a section');
    FChart.Title := 'File and memory image by section (bars share one scale)';
    if AModel.EntryPointRva <> 0 then
      FChart.Title := FChart.Title + ' - entry point 0x' + IntToHex(AModel.EntryPointRva, 1) + LEntry;
  finally
    FChart.EndUpdate;
  end;
end;

end.
