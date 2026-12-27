// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexViz;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Pictures of bytes for the hex editor, Auto and the DLL: the byte plot (how often a byte follows another), the bytes as a bitmap (grey, RGB, bits), the chart of byte frequencies and
// a heat map of ranges (patches, YARA hits, imports ...). The pictures are lists of pixels (B, G, R, A in a row, the first line on top); the window turns them into a bitmap, WriteBmp
// writes a file. No window code.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TPixelImage = record
    Width, Height: Integer;
    // Width * Height * 4 bytes: B, G, R, A
    Pixels: TBytes;
  end;

  THexBitmapMode = (hbGray8, hbRgb24, hbBgr24, hbBits1);

  THeatRange = record
    Start, Length: Int64;
    // 0..255: how strong the colour is
    Strength: Byte;
  end;
  THeatRanges = TArray<THeatRange>;

// 65536 counts: [first byte * 256 + second byte] = how often the second follows the first
function BytePlotCounts(const AData: TBytes): TArray<Cardinal>;
// 256 x 256 pixels; x = the byte, y = the byte after it (255 at the top), brighter = more often (logarithmic)
function BytePlotImage(const AData: TBytes): TPixelImage;

// The bytes as pixels: AWidth pixels per line; hbGray8 one byte per pixel, hbRgb24 / hbBgr24 three bytes, hbBits1 one bit per pixel (the high bit first). Lines after the end of the
// data are black. Height = as many lines as the data needs (at most AMaxHeight lines).
function BitmapImage(const AData: TBytes; const AWidth: Integer; const AMode: THexBitmapMode; const AMaxHeight: Integer = 4096): TPixelImage;

// the chart of how often each byte value occurs (256 columns of 2 pixels, ADataHeight lines high, linear to the most frequent byte)
function HistogramImage(const AData: TBytes; const AHeight: Integer = 200): TPixelImage;

// A heat map of a file: the file is cut into ACols * ARows cells (in lines), a cell takes the strongest Strength of the ranges that touch it. The cell values (0..255) are returned in
// ACells (ACols * ARows values), the picture draws them in AScale pixels per cell.
function RangeHeatImage(const ARanges: THeatRanges; const AFileLength: Int64; const ACols, ARows, AScale: Integer; out ACells: TBytes): TPixelImage;

// the colour of a heat value (0 dark blue ... 255 white-yellow)
function HeatColor(const AValue: Byte): Cardinal;

// ---- cells and charts (the file is cut into cells or columns; each value is 0..255 and drawn with the heat palette)

// per cell the entropy of its bytes (8 bits = 255)
function EntropyCells(const AData: TBytes; const ACells: Integer): TBytes;
// per cell the share of zero bytes (AText False) or of readable text bytes (32..126, tab, CR, LF; AText True), 100 percent = 255
function ByteClassCells(const AData: TBytes; const ACells: Integer; const AText: Boolean): TBytes;
// per cell the share of bytes that differ between A and B (the bytes of the longer one behind the shorter count as different); the square root is taken so that few changes are seen
function ChangeCells(const A, B: TBytes; const ACells: Integer): TBytes;
// per cell the share that the ranges cover (the union; 100 percent = 255), or with AOverlap the number of ranges that touch the cell (64 per range, at most 255)
function CoverageCells(const ARanges: THeatRanges; const AFileLength: Int64; const ACells: Integer; const AOverlap: Boolean): TBytes;
// the cells in lines of ACols (ARows lines), AScale pixels per cell, with the scale of the palette at the right when ALegend; cells that are not in ACells (a short list) stay black
function HeatCellsImage(const ACells: TBytes; const ACols, ARows, AScale: Integer; const ALegend: Boolean): TPixelImage;

type
  // the shares of one column of the composition chart, together 255
  THexComposition = record
    Zero, Text, High, Other: Byte;
  end;
  THexCompositions = TArray<THexComposition>;

// per column: zero bytes, readable text, bytes of 80 and more, other control bytes
function CompositionColumns(const AData: TBytes; const AColumns: Integer): THexCompositions;
// the chart of the compositions as stacked columns (zero blue, text green, high red, other grey)
function CompositionChartImage(const AData: TBytes; const AWidth, AHeight: Integer): TPixelImage;
// the entropy along the file as a filled line chart with grid lines at 2, 4, 6 and 8 bits and the line of 7.2 (packed or encrypted)
function EntropyChartImage(const AData: TBytes; const AWidth, AHeight: Integer): TPixelImage;
// counts [column * 256 + byte value]: how often a byte value occurs in each of ACols slices of the file
function PositionCounts(const AData: TBytes; const ACols: Integer): TArray<Cardinal>;
// the position plot: x = place in the file, y = byte value (255 at the top), logarithmic brightness
function PositionPlotImage(const AData: TBytes; const ACols: Integer): TPixelImage;
// the point of the Hilbert curve for a distance (ASide: a power of two); neighbours on the curve are neighbours in the picture
procedure HilbertPoint(const ADistance: Int64; const ASide: Integer; out AX, AY: Integer);
// the distance of a point on the Hilbert curve (the other way)
function HilbertIndex(const AX, AY, ASide: Integer): Int64;
// the bytes along the Hilbert curve in a ASide x ASide picture (a power of two): 00 black, readable text green, FF white, other bytes by their value from blue to red
function HilbertImage(const AData: TBytes; const ASide: Integer): TPixelImage;

// the picture as the bytes of a BMP file (32 bit)
function WriteBmp(const AImage: TPixelImage): TBytes;

implementation

function NewImage(const AWidth, AHeight: Integer): TPixelImage;
begin
  Result.Width := AWidth;
  Result.Height := AHeight;
  SetLength(Result.Pixels, Int64(AWidth) * AHeight * 4);
  FillChar(Result.Pixels[0], Length(Result.Pixels), 0);
end;

procedure SetPixel(var AImage: TPixelImage; const AX, AY: Integer; const ABlue, AGreen, ARed: Byte);
var
  P: Int64;
begin
  if (AX < 0) or (AY < 0) or (AX >= AImage.Width) or (AY >= AImage.Height) then
    Exit;
  P := (Int64(AY) * AImage.Width + AX) * 4;
  AImage.Pixels[P] := ABlue;
  AImage.Pixels[P + 1] := AGreen;
  AImage.Pixels[P + 2] := ARed;
  AImage.Pixels[P + 3] := 255;
end;

function HeatColor(const AValue: Byte): Cardinal;
const
  // black-purple, purple, red, orange, pale yellow (the "inferno" scale: it grows in brightness, so it can be read in grey too)
  Stops: array[0..4, 0..2] of Integer = ((0, 0, 4), (87, 16, 110), (188, 55, 84), (249, 142, 9), (252, 255, 164));
var
  LPos, LFrac: Integer;
  R, G, B: Integer;
begin
  // 4 parts of 64 steps
  LPos := AValue div 64;
  LFrac := AValue mod 64;
  if LPos >= 4 then
  begin
    LPos := 3;
    LFrac := 64;
  end;
  R := Stops[LPos, 0] + (Stops[LPos + 1, 0] - Stops[LPos, 0]) * LFrac div 64;
  G := Stops[LPos, 1] + (Stops[LPos + 1, 1] - Stops[LPos, 1]) * LFrac div 64;
  B := Stops[LPos, 2] + (Stops[LPos + 1, 2] - Stops[LPos, 2]) * LFrac div 64;
  Result := Cardinal(R) shl 16 or Cardinal(G) shl 8 or Cardinal(B);
end;

procedure SetHeat(var AImage: TPixelImage; const AX, AY: Integer; const AValue: Byte);
var
  C: Cardinal;
begin
  C := HeatColor(AValue);
  SetPixel(AImage, AX, AY, Byte(C), Byte(C shr 8), Byte(C shr 16));
end;

function Min64(const A, B: Int64): Int64;
begin
  if A < B then
    Result := A
  else
    Result := B;
end;

function Max64(const A, B: Int64): Int64;
begin
  if A > B then
    Result := A
  else
    Result := B;
end;

// a square of ASize pixels in the heat colour; with a size of 4 and more a dark line separates the cells
procedure SetHeatBlock(var AImage: TPixelImage; const AX, AY, ASize: Integer; const AValue: Byte);
var
  I, J, LInner: Integer;
  LColor: Cardinal;
begin
  LColor := HeatColor(AValue);
  LInner := ASize;
  if ASize >= 4 then
    LInner := ASize - 1;
  for J := 0 to LInner - 1 do
    for I := 0 to LInner - 1 do
      SetPixel(AImage, AX + I, AY + J, Byte(LColor), Byte(LColor shr 8), Byte(LColor shr 16));
end;

function BytePlotCounts(const AData: TBytes): TArray<Cardinal>;
var
  I: Integer;
begin
  SetLength(Result, 65536);
  for I := 0 to High(Result) do
    Result[I] := 0;
  for I := 0 to Length(AData) - 2 do
    Inc(Result[AData[I] * 256 + AData[I + 1]]);
end;

function BytePlotImage(const AData: TBytes): TPixelImage;
var
  LCounts: TArray<Cardinal>;
  LMax: Cardinal;
  I, X, Y, LValue: Integer;
  LLogMax: Double;
begin
  Result := NewImage(256, 256);
  LCounts := BytePlotCounts(AData);
  LMax := 0;
  for I := 0 to High(LCounts) do
    if LCounts[I] > LMax then
      LMax := LCounts[I];
  if LMax = 0 then
    Exit;
  LLogMax := Ln(LMax + 1.0);
  for X := 0 to 255 do
    for Y := 0 to 255 do
      if LCounts[X * 256 + Y] > 0 then
      begin
        LValue := 1 + Round(Ln(LCounts[X * 256 + Y] + 1.0) / LLogMax * 254);
        if LValue > 255 then
          LValue := 255;
        SetHeat(Result, X, 255 - Y, Byte(LValue));
      end;
end;

function BitmapImage(const AData: TBytes; const AWidth: Integer; const AMode: THexBitmapMode; const AMaxHeight: Integer): TPixelImage;
var
  LBytesPerLine, LHeight, X, Y: Integer;
  LPos: Int64;
  LBits: Int64;
  V: Byte;
begin
  if AWidth < 1 then
    Exit(NewImage(0, 0));
  case AMode of
    hbGray8: LBytesPerLine := AWidth;
    hbRgb24, hbBgr24: LBytesPerLine := AWidth * 3;
  else
    LBytesPerLine := (AWidth + 7) div 8;
  end;
  LHeight := (Length(AData) + LBytesPerLine - 1) div LBytesPerLine;
  if LHeight < 1 then
    LHeight := 1;
  if LHeight > AMaxHeight then
    LHeight := AMaxHeight;
  Result := NewImage(AWidth, LHeight);
  for Y := 0 to LHeight - 1 do
    for X := 0 to AWidth - 1 do
      case AMode of
        hbGray8:
          begin
            LPos := Int64(Y) * LBytesPerLine + X;
            if LPos < Length(AData) then
              SetPixel(Result, X, Y, AData[LPos], AData[LPos], AData[LPos]);
          end;
        hbRgb24, hbBgr24:
          begin
            LPos := Int64(Y) * LBytesPerLine + X * 3;
            if LPos + 2 < Length(AData) then
              if AMode = hbRgb24 then
                SetPixel(Result, X, Y, AData[LPos + 2], AData[LPos + 1], AData[LPos])
              else
                SetPixel(Result, X, Y, AData[LPos], AData[LPos + 1], AData[LPos + 2]);
          end;
      else
        begin
          // the bits of a line start at its first byte; bit 7 is the first pixel
          LBits := Int64(Y) * LBytesPerLine + X div 8;
          if LBits < Length(AData) then
          begin
            if (AData[LBits] shr (7 - X mod 8)) and 1 <> 0 then
              V := 255
            else
              V := 0;
            SetPixel(Result, X, Y, V, V, V);
          end;
        end;
      end;
end;

function HistogramImage(const AData: TBytes; const AHeight: Integer): TPixelImage;
var
  LCounts: array[0..255] of Int64;
  LMax: Int64;
  I, X, LBar, Y: Integer;
  LRed, LGreen, LBlue: Byte;
begin
  Result := NewImage(512, AHeight);
  for I := 0 to 255 do
    LCounts[I] := 0;
  for I := 0 to High(AData) do
    Inc(LCounts[AData[I]]);
  LMax := 0;
  for I := 0 to 255 do
    if LCounts[I] > LMax then
      LMax := LCounts[I];
  if LMax = 0 then
    Exit;
  for I := 0 to 255 do
  begin
    // colour by the kind of byte: 00 blue, text green, FF red, the rest grey
    if I = 0 then
    begin
      LRed := 80; LGreen := 120; LBlue := 255;
    end
    else if (I >= 32) and (I < 127) then
    begin
      LRed := 80; LGreen := 200; LBlue := 100;
    end
    else if I = 255 then
    begin
      LRed := 255; LGreen := 100; LBlue := 80;
    end
    else
    begin
      LRed := 170; LGreen := 170; LBlue := 170;
    end;
    LBar := Integer((LCounts[I] * AHeight) div LMax);
    if (LCounts[I] > 0) and (LBar = 0) then
      LBar := 1;
    for Y := 0 to LBar - 1 do
      for X := I * 2 to I * 2 + 1 do
        SetPixel(Result, X, AHeight - 1 - Y, LBlue, LGreen, LRed);
  end;
end;

function RangeHeatImage(const ARanges: THeatRanges; const AFileLength: Int64; const ACols, ARows, AScale: Integer; out ACells: TBytes): TPixelImage;
var
  LCells: Int64;
  I, X, Y, LScale: Integer;
  LFirst, LLast, C: Int64;
  LValue: Byte;
begin
  SetLength(ACells, 0);
  if (ACols < 1) or (ARows < 1) or (AFileLength < 1) then
    Exit(NewImage(0, 0));
  LScale := AScale;
  if LScale < 1 then
    LScale := 1;
  LCells := Int64(ACols) * ARows;
  SetLength(ACells, LCells);
  FillChar(ACells[0], LCells, 0);
  for I := 0 to High(ARanges) do
  begin
    if (ARanges[I].Length <= 0) or (ARanges[I].Start >= AFileLength) or (ARanges[I].Start + ARanges[I].Length <= 0) then
      Continue;
    LFirst := ARanges[I].Start;
    if LFirst < 0 then
      LFirst := 0;
    LLast := ARanges[I].Start + ARanges[I].Length - 1;
    if LLast >= AFileLength then
      LLast := AFileLength - 1;
    // the cells that the range touches: cell = offset * cells div length
    for C := (LFirst * LCells) div AFileLength to (LLast * LCells) div AFileLength do
      if (C >= 0) and (C < LCells) and (ACells[C] < ARanges[I].Strength) then
        ACells[C] := ARanges[I].Strength;
  end;
  Result := NewImage(ACols * LScale, ARows * LScale);
  for Y := 0 to ARows - 1 do
    for X := 0 to ACols - 1 do
    begin
      LValue := ACells[Int64(Y) * ACols + X];
      SetHeat(Result, X * LScale, Y * LScale, LValue);
      if LScale > 1 then
      begin
        for I := 0 to LScale * LScale - 1 do
          SetHeat(Result, X * LScale + I mod LScale, Y * LScale + I div LScale, LValue);
      end;
    end;
end;


{ ---------------------------------------------------------------- cells and charts }

// the cell of an offset: offset * cells div length
function CellOf(const AOffset, ALength: Int64; const ACells: Integer): Int64;
begin
  Result := (AOffset * ACells) div ALength;
end;

function EntropyCells(const AData: TBytes; const ACells: Integer): TBytes;
var
  C, I: Integer;
  LFrom, LTo: Int64;
  LCounts: array[0..255] of Integer;
  LTotal: Integer;
  LEntropy, LP: Double;
begin
  SetLength(Result, 0);
  if (ACells < 1) or (Length(AData) = 0) then
    Exit;
  SetLength(Result, ACells);
  for C := 0 to ACells - 1 do
  begin
    // the bytes of the cell: from C * length div cells up to the start of the next cell
    LFrom := (Int64(C) * Length(AData) + ACells - 1) div ACells;
    LTo := (Int64(C + 1) * Length(AData) + ACells - 1) div ACells;
    FillChar(LCounts, SizeOf(LCounts), 0);
    for I := Integer(LFrom) to Integer(LTo) - 1 do
      Inc(LCounts[AData[I]]);
    LTotal := Integer(LTo - LFrom);
    if LTotal <= 0 then
    begin
      Result[C] := 0;
      Continue;
    end;
    LEntropy := 0;
    for I := 0 to 255 do
      if LCounts[I] > 0 then
      begin
        LP := LCounts[I] / LTotal;
        LEntropy := LEntropy - LP * (Ln(LP) / Ln(2.0));
      end;
    Result[C] := Byte(Round(LEntropy / 8.0 * 255));
  end;
end;

function ByteClassCells(const AData: TBytes; const ACells: Integer; const AText: Boolean): TBytes;
var
  C, I, LHit, LTotal: Integer;
  LFrom, LTo: Int64;
begin
  SetLength(Result, 0);
  if (ACells < 1) or (Length(AData) = 0) then
    Exit;
  SetLength(Result, ACells);
  for C := 0 to ACells - 1 do
  begin
    LFrom := (Int64(C) * Length(AData) + ACells - 1) div ACells;
    LTo := (Int64(C + 1) * Length(AData) + ACells - 1) div ACells;
    LHit := 0;
    for I := Integer(LFrom) to Integer(LTo) - 1 do
      if AText then
      begin
        if ((AData[I] >= 32) and (AData[I] < 127)) or (AData[I] = 9) or (AData[I] = 10) or (AData[I] = 13) then
          Inc(LHit);
      end
      else if AData[I] = 0 then
        Inc(LHit);
    LTotal := Integer(LTo - LFrom);
    if LTotal > 0 then
      Result[C] := Byte((Int64(LHit) * 255) div LTotal)
    else
      Result[C] := 0;
  end;
end;

function ChangeCells(const A, B: TBytes; const ACells: Integer): TBytes;
var
  LLength: Int64;
  C, I, LHit, LTotal: Integer;
  LFrom, LTo: Int64;
  LShare: Double;
begin
  SetLength(Result, 0);
  LLength := Length(A);
  if Length(B) > LLength then
    LLength := Length(B);
  if (ACells < 1) or (LLength = 0) then
    Exit;
  SetLength(Result, ACells);
  for C := 0 to ACells - 1 do
  begin
    LFrom := (Int64(C) * LLength + ACells - 1) div ACells;
    LTo := (Int64(C + 1) * LLength + ACells - 1) div ACells;
    LHit := 0;
    for I := Integer(LFrom) to Integer(LTo) - 1 do
      if (I >= Length(A)) or (I >= Length(B)) or (A[I] <> B[I]) then
        Inc(LHit);
    LTotal := Integer(LTo - LFrom);
    if (LTotal <= 0) or (LHit = 0) then
      Result[C] := 0
    else
    begin
      LShare := LHit / LTotal;
      Result[C] := Byte(Round(Sqrt(LShare) * 255));
      // a single changed byte must be seen
      if Result[C] = 0 then
        Result[C] := 1;
    end;
  end;
end;

function CoverageCells(const ARanges: THeatRanges; const AFileLength: Int64; const ACells: Integer; const AOverlap: Boolean): TBytes;
var
  LCover: TArray<Int64>;
  LTouch: TArray<Integer>;
  I, C, J, K: Integer;
  LStart, LEnd, LCellFrom, LCellTo, LFrom, LTo: Int64;
  LSize: Int64;
  LSorted: TArray<THeatRange>;
  LTmp: THeatRange;
begin
  SetLength(Result, 0);
  if (ACells < 1) or (AFileLength < 1) then
    Exit;
  SetLength(Result, ACells);
  SetLength(LCover, ACells);
  SetLength(LTouch, ACells);
  for C := 0 to ACells - 1 do
  begin
    LCover[C] := 0;
    LTouch[C] := 0;
  end;
  // the coverage is counted per range and cell; a byte covered by two ranges counts twice unless the union is wanted: the union is made from a sorted list of the covered parts
  if AOverlap then
  begin
    for I := 0 to High(ARanges) do
    begin
      if (ARanges[I].Length <= 0) or (ARanges[I].Start >= AFileLength) or (ARanges[I].Start + ARanges[I].Length <= 0) then
        Continue;
      LStart := ARanges[I].Start;
      if LStart < 0 then
        LStart := 0;
      LEnd := ARanges[I].Start + ARanges[I].Length - 1;
      if LEnd >= AFileLength then
        LEnd := AFileLength - 1;
      for C := Integer(CellOf(LStart, AFileLength, ACells)) to Integer(CellOf(LEnd, AFileLength, ACells)) do
        if (C >= 0) and (C < ACells) then
          Inc(LTouch[C]);
    end;
    for C := 0 to ACells - 1 do
      if LTouch[C] * 64 > 255 then
        Result[C] := 255
      else
        Result[C] := Byte(LTouch[C] * 64);
    Exit;
  end;
  // the union: the ranges sorted by start, overlapping ones merged, then the covered bytes per cell
  begin
    SetLength(LSorted, Length(ARanges));
    for I := 0 to High(ARanges) do
      LSorted[I] := ARanges[I];
    // insertion sort is enough for a few hundred parts; for many a simple shell sort
    J := Length(LSorted) div 2;
    while J > 0 do
    begin
      for I := J to High(LSorted) do
      begin
        LTmp := LSorted[I];
        K := I;
        while (K >= J) and (LSorted[K - J].Start > LTmp.Start) do
        begin
          LSorted[K] := LSorted[K - J];
          Dec(K, J);
        end;
        LSorted[K] := LTmp;
      end;
      J := J div 2;
    end;
    LFrom := -1;
    LTo := -1;
    for I := 0 to High(LSorted) + 1 do
    begin
      if (I <= High(LSorted)) and (LSorted[I].Length > 0) and (LSorted[I].Start < AFileLength) then
      begin
        LStart := Max64(0, LSorted[I].Start);
        LEnd := Min64(AFileLength - 1, LSorted[I].Start + LSorted[I].Length - 1);
        if LEnd < LStart then
          Continue;
        if (LTo >= 0) and (LStart <= LTo + 1) then
        begin
          if LEnd > LTo then
            LTo := LEnd;
          Continue;
        end;
      end
      else if I <= High(LSorted) then
        Continue
      else
      begin
        LStart := -1;
        LEnd := -1;
      end;
      // the finished part LFrom..LTo is spread over the cells
      if LTo >= 0 then
        for C := Integer(CellOf(LFrom, AFileLength, ACells)) to Integer(CellOf(LTo, AFileLength, ACells)) do
        begin
          LCellFrom := (Int64(C) * AFileLength + ACells - 1) div ACells;
          LCellTo := (Int64(C + 1) * AFileLength + ACells - 1) div ACells - 1;
          if LCellFrom < LFrom then
            LCellFrom := LFrom;
          if LCellTo > LTo then
            LCellTo := LTo;
          if LCellTo >= LCellFrom then
            Inc(LCover[C], LCellTo - LCellFrom + 1);
        end;
      LFrom := LStart;
      LTo := LEnd;
    end;
    for C := 0 to ACells - 1 do
    begin
      LSize := (Int64(C + 1) * AFileLength + ACells - 1) div ACells - (Int64(C) * AFileLength + ACells - 1) div ACells;
      if LSize <= 0 then
        Result[C] := 0
      else
        Result[C] := Byte(Min64(255, (LCover[C] * 255) div LSize));
    end;
  end;
end;

function HeatCellsImage(const ACells: TBytes; const ACols, ARows, AScale: Integer; const ALegend: Boolean): TPixelImage;
var
  X, Y, I, LScale, LLegendX, LWidth: Integer;
  LValue: Byte;
begin
  LScale := AScale;
  if LScale < 1 then
    LScale := 1;
  if (ACols < 1) or (ARows < 1) then
    Exit(NewImage(0, 0));
  LWidth := ACols * LScale;
  if ALegend then
    Inc(LWidth, 34);
  Result := NewImage(LWidth, ARows * LScale);
  for Y := 0 to ARows - 1 do
    for X := 0 to ACols - 1 do
    begin
      I := Y * ACols + X;
      if I < Length(ACells) then
        LValue := ACells[I]
      else
        LValue := 0;
      SetHeatBlock(Result, X * LScale, Y * LScale, LScale, LValue);
    end;
  if ALegend then
  begin
    // the scale: dark at the bottom, bright at the top
    LLegendX := ACols * LScale + 12;
    for Y := 0 to Result.Height - 1 do
    begin
      LValue := Byte(255 - (Int64(Y) * 255) div Max64(1, Result.Height - 1));
      for X := 0 to 15 do
        SetHeat(Result, LLegendX + X, Y, LValue);
    end;
  end;
end;

function CompositionColumns(const AData: TBytes; const AColumns: Integer): THexCompositions;
var
  C, I, LZero, LText, LHigh, LOther, LTotal: Integer;
  LFrom, LTo: Int64;
  LSum: Integer;
begin
  SetLength(Result, 0);
  if (AColumns < 1) or (Length(AData) = 0) then
    Exit;
  SetLength(Result, AColumns);
  for C := 0 to AColumns - 1 do
  begin
    LFrom := (Int64(C) * Length(AData) + AColumns - 1) div AColumns;
    LTo := (Int64(C + 1) * Length(AData) + AColumns - 1) div AColumns;
    LZero := 0;
    LText := 0;
    LHigh := 0;
    LOther := 0;
    for I := Integer(LFrom) to Integer(LTo) - 1 do
      if AData[I] = 0 then
        Inc(LZero)
      else if ((AData[I] >= 32) and (AData[I] < 127)) or (AData[I] = 9) or (AData[I] = 10) or (AData[I] = 13) then
        Inc(LText)
      else if AData[I] >= 128 then
        Inc(LHigh)
      else
        Inc(LOther);
    LTotal := LZero + LText + LHigh + LOther;
    Result[C] := Default(THexComposition);
    if LTotal = 0 then
      Continue;
    // the shares in 255 steps; what the rounding leaves goes to the biggest share, so that the column is full
    Result[C].Zero := Byte((Int64(LZero) * 255) div LTotal);
    Result[C].Text := Byte((Int64(LText) * 255) div LTotal);
    Result[C].High := Byte((Int64(LHigh) * 255) div LTotal);
    Result[C].Other := Byte((Int64(LOther) * 255) div LTotal);
    LSum := Result[C].Zero + Result[C].Text + Result[C].High + Result[C].Other;
    if LSum < 255 then
    begin
      if (LZero >= LText) and (LZero >= LHigh) and (LZero >= LOther) then
        Inc(Result[C].Zero, 255 - LSum)
      else if (LText >= LHigh) and (LText >= LOther) then
        Inc(Result[C].Text, 255 - LSum)
      else if LHigh >= LOther then
        Inc(Result[C].High, 255 - LSum)
      else
        Inc(Result[C].Other, 255 - LSum);
    end;
  end;
end;

// the frame of a chart: dark background and grid lines at the given heights (0..1 from the bottom)
procedure ChartBackground(var AImage: TPixelImage; const AGrid: array of Double);
var
  X, Y, I: Integer;
begin
  for Y := 0 to AImage.Height - 1 do
    for X := 0 to AImage.Width - 1 do
      SetPixel(AImage, X, Y, 24, 20, 20);
  for I := 0 to High(AGrid) do
  begin
    Y := AImage.Height - 1 - Round(AGrid[I] * (AImage.Height - 1));
    for X := 0 to AImage.Width - 1 do
      SetPixel(AImage, X, Y, 64, 58, 58);
  end;
end;

function CompositionChartImage(const AData: TBytes; const AWidth, AHeight: Integer): TPixelImage;
var
  LColumns: THexCompositions;
  X, Y, LTop: Integer;
  LAcc: Integer;
  procedure Band(const AShare: Byte; const ABlue, AGreen, ARed: Byte);
  var
    LHeight, K: Integer;
  begin
    LHeight := Round(AShare / 255 * AHeight);
    for K := 0 to LHeight - 1 do
    begin
      Y := AHeight - 1 - LTop - K;
      SetPixel(Result, X, Y, ABlue, AGreen, ARed);
    end;
    Inc(LTop, LHeight);
  end;
begin
  Result := NewImage(AWidth, AHeight);
  if (AWidth < 1) or (AHeight < 1) then
    Exit;
  ChartBackground(Result, [0.25, 0.5, 0.75]);
  LColumns := CompositionColumns(AData, AWidth);
  LAcc := 0;
  for X := 0 to High(LColumns) do
  begin
    LTop := 0;
    Band(LColumns[X].Zero, 220, 140, 60);
    Band(LColumns[X].Text, 100, 200, 80);
    Band(LColumns[X].Other, 150, 150, 150);
    Band(LColumns[X].High, 70, 80, 240);
    Inc(LAcc);
  end;
end;

function EntropyChartImage(const AData: TBytes; const AWidth, AHeight: Integer): TPixelImage;
var
  LCells: TBytes;
  X, K, LHeight, LThreshold: Integer;
  LColor: Cardinal;
begin
  Result := NewImage(AWidth, AHeight);
  if (AWidth < 1) or (AHeight < 1) then
    Exit;
  ChartBackground(Result, [0.25, 0.5, 0.75, 1.0]);
  LCells := EntropyCells(AData, AWidth);
  for X := 0 to High(LCells) do
  begin
    LHeight := Round(LCells[X] / 255 * (AHeight - 1));
    LColor := HeatColor(LCells[X]);
    for K := 0 to LHeight do
      SetPixel(Result, X, AHeight - 1 - K, Byte(LColor), Byte(LColor shr 8), Byte(LColor shr 16));
  end;
  // the line at 7.2 bits: from there data is packed or encrypted
  LThreshold := AHeight - 1 - Round(7.2 / 8.0 * (AHeight - 1));
  for X := 0 to AWidth - 1 do
    if (X div 4) mod 2 = 0 then
      SetPixel(Result, X, LThreshold, 60, 60, 255);
end;

function PositionCounts(const AData: TBytes; const ACols: Integer): TArray<Cardinal>;
var
  I: Integer;
  LCol: Int64;
begin
  SetLength(Result, 0);
  if (ACols < 1) or (Length(AData) = 0) then
    Exit;
  SetLength(Result, ACols * 256);
  for I := 0 to High(Result) do
    Result[I] := 0;
  for I := 0 to High(AData) do
  begin
    LCol := (Int64(I) * ACols) div Length(AData);
    Inc(Result[LCol * 256 + AData[I]]);
  end;
end;

function PositionPlotImage(const AData: TBytes; const ACols: Integer): TPixelImage;
var
  LCounts: TArray<Cardinal>;
  LMax: Cardinal;
  X, Y, LValue: Integer;
  LLogMax: Double;
begin
  Result := NewImage(ACols, 256);
  LCounts := PositionCounts(AData, ACols);
  if Length(LCounts) = 0 then
    Exit;
  LMax := 0;
  for X := 0 to High(LCounts) do
    if LCounts[X] > LMax then
      LMax := LCounts[X];
  if LMax = 0 then
    Exit;
  LLogMax := Ln(LMax + 1.0);
  for X := 0 to ACols - 1 do
    for Y := 0 to 255 do
      if LCounts[X * 256 + Y] > 0 then
      begin
        LValue := 1 + Round(Ln(LCounts[X * 256 + Y] + 1.0) / LLogMax * 254);
        SetHeat(Result, X, 255 - Y, Byte(Min64(255, LValue)));
      end;
end;

procedure HilbertPoint(const ADistance: Int64; const ASide: Integer; out AX, AY: Integer);
var
  LS, LRx, LRy, LTemp: Integer;
  T: Int64;
begin
  AX := 0;
  AY := 0;
  T := ADistance;
  LS := 1;
  while LS < ASide do
  begin
    LRx := Integer(1 and (T div 2));
    LRy := Integer(1 and (T xor LRx));
    // rotate
    if LRy = 0 then
    begin
      if LRx = 1 then
      begin
        AX := LS - 1 - AX;
        AY := LS - 1 - AY;
      end;
      LTemp := AX;
      AX := AY;
      AY := LTemp;
    end;
    AX := AX + LS * LRx;
    AY := AY + LS * LRy;
    T := T div 4;
    LS := LS * 2;
  end;
end;

function HilbertIndex(const AX, AY, ASide: Integer): Int64;
var
  LS, LRx, LRy, LX, LY, LTemp: Integer;
begin
  Result := 0;
  LX := AX;
  LY := AY;
  LS := ASide div 2;
  while LS > 0 do
  begin
    if (LX and LS) > 0 then
      LRx := 1
    else
      LRx := 0;
    if (LY and LS) > 0 then
      LRy := 1
    else
      LRy := 0;
    Result := Result + Int64(LS) * LS * ((3 * LRx) xor LRy);
    if LRy = 0 then
    begin
      if LRx = 1 then
      begin
        LX := ASide - 1 - LX;
        LY := ASide - 1 - LY;
      end;
      LTemp := LX;
      LX := LY;
      LY := LTemp;
    end;
    LS := LS div 2;
  end;
end;

function HilbertImage(const AData: TBytes; const ASide: Integer): TPixelImage;
var
  I: Integer;
  X, Y: Integer;
  LColor: Cardinal;
  V: Byte;
  LCount: Int64;
begin
  Result := NewImage(ASide, ASide);
  if (ASide < 2) or (Length(AData) = 0) then
    Exit;
  LCount := Int64(ASide) * ASide;
  // every pixel is a stretch of the file when the picture is smaller than the data: the first byte of the stretch tells the colour; the stretch is the bytes it stands for
  for I := 0 to Integer(Min64(LCount, High(Integer))) - 1 do
  begin
    HilbertPoint(I, ASide, X, Y);
    V := AData[(Int64(I) * Length(AData)) div LCount];
    if V = 0 then
      SetPixel(Result, X, Y, 8, 6, 6)
    else if V = 255 then
      SetPixel(Result, X, Y, 255, 255, 255)
    else if (V >= 32) and (V < 127) then
      SetPixel(Result, X, Y, 90, 200, 110)
    else
    begin
      LColor := HeatColor(V);
      SetPixel(Result, X, Y, Byte(LColor), Byte(LColor shr 8), Byte(LColor shr 16));
    end;
  end;
end;

function WriteBmp(const AImage: TPixelImage): TBytes;
var
  LSize, LOffset: Int64;
  I, Y: Integer;

  procedure Put32(const AValue: Cardinal);
  begin
    Result[LOffset] := Byte(AValue);
    Result[LOffset + 1] := Byte(AValue shr 8);
    Result[LOffset + 2] := Byte(AValue shr 16);
    Result[LOffset + 3] := Byte(AValue shr 24);
    Inc(LOffset, 4);
  end;

  procedure Put16(const AValue: Word);
  begin
    Result[LOffset] := Byte(AValue);
    Result[LOffset + 1] := Byte(AValue shr 8);
    Inc(LOffset, 2);
  end;

begin
  LSize := 54 + Int64(AImage.Width) * AImage.Height * 4;
  SetLength(Result, LSize);
  FillChar(Result[0], LSize, 0);
  LOffset := 0;
  Put16($4D42);
  Put32(Cardinal(LSize));
  Put32(0);
  Put32(54);
  Put32(40);
  Put32(Cardinal(AImage.Width));
  Put32(Cardinal(AImage.Height));
  Put16(1);
  Put16(32);
  Put32(0);
  Put32(Cardinal(Int64(AImage.Width) * AImage.Height * 4));
  Put32(2835);
  Put32(2835);
  Put32(0);
  Put32(0);
  // the lines of a BMP run from the bottom to the top
  for Y := 0 to AImage.Height - 1 do
  begin
    I := (AImage.Height - 1 - Y) * AImage.Width * 4;
    if AImage.Width > 0 then
      Move(AImage.Pixels[I], Result[54 + Int64(Y) * AImage.Width * 4], AImage.Width * 4);
  end;
end;

end.
