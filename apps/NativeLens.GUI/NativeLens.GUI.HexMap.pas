// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.HexMap;

// The colour map next to a hex editor: the scroll bar of NimbusForms with markers (TThemedIDEScrollBar), one marker per region of the file (headers, sections, overlay, changes,
// hits ...). The same code for every window with a hex editor (NativeLens.GUI.HexWindow, the stand-alone NativeLens.Hex, the PE window): the regions come from the analysis
// (the PE parser, Auto, YARA ...) and a click on a marker goes to the place.

interface

uses
  System.SysUtils, System.Classes, System.Math, System.StrUtils, Vcl.Controls,
  NimbusForms.Controls.IDEScrollBar, NimbusForms.Rendering.IDEScrollBar,
  NimbusForms.HexEditor.Control, NativeLens.PeTree, NativeLens.HexRegions;

type
  // A named part of the file. Tone: the colour (accent, success, warning, error, info, muted); Lane: left or right of the track; Kind: what it is ('section', 'overlay',
  // 'header', 'yara', 'embedded' ...), for the list of regions and the filter.
  THexRegion = record
    Start: Int64;
    Length: Int64;
    Name: string;
    Hint: string;
    Kind: string;
    Tone: TNimbusIDEMarkerTone;
    Lane: TNimbusIDEMarkerLane;
    Shape: TNimbusIDEMarkerShape;
  end;
  THexRegions = TArray<THexRegion>;

  THexRegionEvent = procedure(Sender: TObject; const ARegion: THexRegion) of object;

  // Binds a hex editor and a colour map: the map follows the editor and moves it, the regions are its markers.
  THexMapBinder = class
  private
    FEditor: TThemedHexEditor;
    FMap: TThemedIDEScrollBar;
    FRegions: THexRegions;
    FBusy: Boolean;
    FRowBytes: Integer;
    FOnRegionClick: THexRegionEvent;
    procedure MapMoved(Sender: TObject);
    procedure MapMarkerClick(Sender: TObject; AMarker: TThemedIDEScrollBarMarker; AFirst, ALast: Integer);
    procedure EditorScrolled(Sender: TObject);
    procedure SetRowBytes(const AValue: Integer);
  public
    // AHost: the control that holds the editor (the map is put at its right side); the editor loses its own vertical scroll bar
    constructor Create(AHost: TWinControl; AEditor: TThemedHexEditor; const ARowBytes: Integer = 16);
    destructor Destroy; override;
    // all markers new: call after the data of the editor changed (loaded, resized) and when the regions changed
    procedure SetRegions(const ARegions: THexRegions);
    procedure Rebuild;
    // the region that holds the offset (the smallest one), False if none
    function RegionAt(const AOffset: Int64; out ARegion: THexRegion): Boolean;
    // the bytes per row of the editor (the map counts in rows)
    property RowBytes: Integer read FRowBytes write SetRowBytes;
    property Map: TThemedIDEScrollBar read FMap;
    property Regions: THexRegions read FRegions;
    property OnRegionClick: THexRegionEvent read FOnRegionClick write FOnRegionClick;
  end;

function MakeRegion(const AStart, ALength: Int64; const AName, AKind: string; const ATone: TNimbusIDEMarkerTone;
  const ALane: TNimbusIDEMarkerLane = imlLeft; const AShape: TNimbusIDEMarkerShape = imsBar; const AHint: string = ''): THexRegion;

// The regions that the PE parser knows of a file: the headers (DOS header, PE headers, section table), every section (colour by entropy and rights), the data directories
// (imports, exports, resources, relocations, debug, TLS, certificate ...), the entry point and the overlay. AFileLength: the length of the file.
function PeRegions(const AModel: TPeModel; const AFileLength: Int64): THexRegions;

// The files that lie inside the file (PE files, ZIP, CAB, 7-Zip, RAR, gzip, OLE, PDF, RTF, ELF: NativeLens.PeCarve); the bytes of the whole file, at most AMaxItems.
function EmbeddedRegions(const ABytes: TBytes; const AMaxItems: Integer = 200): THexRegions;

// the regions of NativeLens.HexRegions (no window code there: Auto uses them too) as the regions of the colour map
function LensToHexRegions(const AItems: TLensRegions): THexRegions;
// and back, for files (JSON) and for Auto
function HexToLensRegions(const AItems: THexRegions): TLensRegions;

implementation

function MakeRegion(const AStart, ALength: Int64; const AName, AKind: string; const ATone: TNimbusIDEMarkerTone;
  const ALane: TNimbusIDEMarkerLane; const AShape: TNimbusIDEMarkerShape; const AHint: string): THexRegion;
begin
  Result.Start := AStart;
  Result.Length := ALength;
  Result.Name := AName;
  Result.Kind := AKind;
  Result.Tone := ATone;
  Result.Lane := ALane;
  Result.Shape := AShape;
  if AHint <> '' then
    Result.Hint := AHint
  else
    Result.Hint := AName;
end;

function ToneOf(const AText: string): TNimbusIDEMarkerTone;
begin
  if AText = 'accent' then Result := imtAccent
  else if AText = 'success' then Result := imtSuccess
  else if AText = 'warning' then Result := imtWarning
  else if AText = 'error' then Result := imtError
  else if AText = 'info' then Result := imtInfo
  else Result := imtMuted;
end;

function LensToHexRegions(const AItems: TLensRegions): THexRegions;
var
  I: Integer;
  LLane: TNimbusIDEMarkerLane;
  LShape: TNimbusIDEMarkerShape;
begin
  SetLength(Result, Length(AItems));
  for I := 0 to High(AItems) do
  begin
    if AItems[I].Lane = 'right' then LLane := imlRight else LLane := imlLeft;
    if AItems[I].Shape = 'line' then LShape := imsLine
    else if AItems[I].Shape = 'rectangle' then LShape := imsRectangle
    else if AItems[I].Shape = 'circle' then LShape := imsCircle
    else LShape := imsBar;
    Result[I] := MakeRegion(AItems[I].Start, AItems[I].Length, AItems[I].Name, AItems[I].Kind, ToneOf(AItems[I].Tone), LLane, LShape, AItems[I].Hint);
  end;
end;

function HexToLensRegions(const AItems: THexRegions): TLensRegions;
const
  Tones: array[TNimbusIDEMarkerTone] of string = ('accent', 'success', 'warning', 'error', 'info', 'muted');
  Lanes: array[TNimbusIDEMarkerLane] of string = ('left', 'right');
  Shapes: array[TNimbusIDEMarkerShape] of string = ('bar', 'line', 'rectangle', 'circle');
var
  I: Integer;
begin
  SetLength(Result, Length(AItems));
  for I := 0 to High(AItems) do
    Result[I] := MakeLensRegion(AItems[I].Start, AItems[I].Length, AItems[I].Name, AItems[I].Kind, Tones[AItems[I].Tone], Lanes[AItems[I].Lane], Shapes[AItems[I].Shape], AItems[I].Hint);
end;

function PeRegions(const AModel: TPeModel; const AFileLength: Int64): THexRegions;
begin
  Result := LensToHexRegions(PeLensRegions(AModel, AFileLength));
end;

function EmbeddedRegions(const ABytes: TBytes; const AMaxItems: Integer): THexRegions;
begin
  Result := LensToHexRegions(EmbeddedLensRegions(ABytes, AMaxItems));
end;

constructor THexMapBinder.Create(AHost: TWinControl; AEditor: TThemedHexEditor; const ARowBytes: Integer);
begin
  inherited Create;
  FEditor := AEditor;
  FRowBytes := ARowBytes;
  FMap := TThemedIDEScrollBar.Create(AHost);
  FMap.Parent := AHost;
  FMap.Align := alRight;
  FMap.Width := 26;
  FMap.ShowHint := True;
  FMap.MarkerWidth := 9;
  FMap.Minimum := 0;
  FMap.Maximum := 100;
  FMap.LargeChange := 24;
  FMap.OnValueChanged := MapMoved;
  FMap.OnMarkerClick := MapMarkerClick;
  FEditor.ShowVerticalScrollBar := False;
  FEditor.OnScroll := EditorScrolled;
end;

destructor THexMapBinder.Destroy;
begin
  // the map belongs to its host and is freed with it; the editor does not call us any more
  if FEditor <> nil then
    FEditor.OnScroll := nil;
  inherited;
end;

procedure THexMapBinder.SetRegions(const ARegions: THexRegions);
begin
  FRegions := ARegions;
  Rebuild;
end;

procedure THexMapBinder.SetRowBytes(const AValue: Integer);
begin
  if (AValue < 1) or (AValue = FRowBytes) then
    Exit;
  FRowBytes := AValue;
  Rebuild;
end;

procedure THexMapBinder.Rebuild;
var
  I: Integer;
  LLength: Int64;
  LMarker: TThemedIDEScrollBarMarker;
begin
  FBusy := True;
  try
    FMap.ClearMarkers;
    LLength := FEditor.DataLength;
    if LLength <= 0 then
    begin
      FMap.Maximum := 1;
      Exit;
    end;
    FMap.Maximum := Integer(Max(1, (LLength - 1) div FRowBytes));
    for I := 0 to High(FRegions) do
    begin
      if (FRegions[I].Length <= 0) or (FRegions[I].Start < 0) or (FRegions[I].Start >= LLength) then
        Continue;
      LMarker := FMap.AddMarker(Integer(FRegions[I].Start div FRowBytes), Integer((FRegions[I].Start + FRegions[I].Length - 1) div FRowBytes),
        FRegions[I].Shape, FRegions[I].Lane, FRegions[I].Tone);
      LMarker.Hint := FRegions[I].Hint;
      // the number of the region: a click finds it again
      LMarker.Tag := I;
    end;
  finally
    FBusy := False;
  end;
  EditorScrolled(nil);
end;

procedure THexMapBinder.EditorScrolled(Sender: TObject);
begin
  if FBusy or (FMap = nil) then
    Exit;
  FBusy := True;
  try
    FMap.Value := Integer(Min(Int64(FMap.Maximum), FEditor.TopOffset div FRowBytes));
  finally
    FBusy := False;
  end;
end;

procedure THexMapBinder.MapMoved(Sender: TObject);
begin
  if FBusy or (FEditor.DataLength <= 0) then
    Exit;
  FBusy := True;
  try
    FEditor.ScrollToOffset(Min(FEditor.DataLength - 1, Int64(FMap.Value) * FRowBytes));
  finally
    FBusy := False;
  end;
end;

procedure THexMapBinder.MapMarkerClick(Sender: TObject; AMarker: TThemedIDEScrollBarMarker; AFirst, ALast: Integer);
begin
  if (AMarker <> nil) and (AMarker.Tag >= 0) and (AMarker.Tag <= High(FRegions)) and Assigned(FOnRegionClick) then
    FOnRegionClick(Self, FRegions[AMarker.Tag]);
end;

function THexMapBinder.RegionAt(const AOffset: Int64; out ARegion: THexRegion): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(FRegions) do
    if (AOffset >= FRegions[I].Start) and (AOffset < FRegions[I].Start + FRegions[I].Length) then
      if (not Result) or (FRegions[I].Length < ARegion.Length) then
      begin
        ARegion := FRegions[I];
        Result := True;
      end;
end;

end.
