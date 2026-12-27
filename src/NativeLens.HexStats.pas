// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexStats;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Statistics of bytes for the hex editor (and Auto, the DLL): the histogram, the entropy, the share of zero, printable and high bytes, the chi-square against equal distribution,
// the entropy of blocks (for a map of the file: packed and encrypted parts have an entropy near 8) and a guess of the length and the bytes of a repeating xor key (the index
// of coincidence of the columns). Nothing is run; the same code runs under Delphi and Free Pascal.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THexStats = record
    Count: Int64;
    Histogram: array[0..255] of Int64;
    Distinct: Integer;
    // bits per byte, 0..8
    Entropy: Double;
    ZeroPercent: Double;
    PrintablePercent: Double;
    HighPercent: Double;
    // chi-square against equal distribution (about 255 for random bytes; much more for text and code)
    ChiSquare: Double;
    MostFrequent: Byte;
    MostFrequentCount: Int64;
  end;

  THexXorGuess = record
    // 0 when nothing repeating was found
    KeyLength: Integer;
    // the mean index of coincidence of the columns (about 0.004 for random bytes, 0.06 or more when the columns are text or have few values)
    Coincidence: Double;
    // the most frequent byte of every column xor 00 (the plain bytes are zero: a key in a padded block) and xor 20 (the plain bytes are blanks: text)
    KeyIfZero: TBytes;
    KeyIfBlank: TBytes;
  end;

function ComputeStats(const AData: TBytes; const AStart, ALength: Int64): THexStats;

// The same for bytes that come in pieces: AStats := Default(THexStats), StatsAdd for every piece, then StatsFinish once.
procedure StatsAdd(var AStats: THexStats; const AData: TBytes);
procedure StatsFinish(var AStats: THexStats);

// The entropy of consecutive blocks of ABlock bytes (the last one may be shorter, blocks of fewer than 16 bytes are given the value of the one before).
function BlockEntropy(const AData: TBytes; const ABlock: Integer): TArray<Double>;

// The most likely length (1..AMaxLength) of a repeating xor key in AData and the key bytes for the two usual plain bytes. A length is only taken when its coincidence is clearly
// higher than that of the other lengths.
function GuessXorKey(const AData: TBytes; const AMaxLength: Integer = 32): THexXorGuess;

// The statistics as lines of text (name TAB value)
function StatsLines(const AStats: THexStats): string;

implementation

uses
  {$IFDEF FPC}Math{$ELSE}System.Math{$ENDIF};

function EntropyOfCounts(const ACounts: array of Int64; const ATotal: Int64): Double;
var
  I: Integer;
  P: Double;
begin
  Result := 0;
  if ATotal <= 0 then
    Exit;
  for I := 0 to High(ACounts) do
    if ACounts[I] > 0 then
    begin
      P := ACounts[I] / ATotal;
      Result := Result - P * Ln(P) / Ln(2);
    end;
end;

procedure StatsFinish(var AStats: THexStats);
var
  LExpected, LDiff: Double;
  J: Integer;
  LPrintable, LHigh: Int64;
begin
  if AStats.Count <= 0 then
    Exit;
  LPrintable := 0;
  LHigh := 0;
  for J := 0 to 255 do
  begin
    if AStats.Histogram[J] > 0 then
      Inc(AStats.Distinct);
    if AStats.Histogram[J] > AStats.MostFrequentCount then
    begin
      AStats.MostFrequentCount := AStats.Histogram[J];
      AStats.MostFrequent := Byte(J);
    end;
    if ((J >= 32) and (J < 127)) or (J = 9) or (J = 10) or (J = 13) then
      Inc(LPrintable, AStats.Histogram[J]);
    if J >= 128 then
      Inc(LHigh, AStats.Histogram[J]);
  end;
  AStats.Entropy := EntropyOfCounts(AStats.Histogram, AStats.Count);
  AStats.ZeroPercent := 100 * AStats.Histogram[0] / AStats.Count;
  AStats.PrintablePercent := 100 * LPrintable / AStats.Count;
  AStats.HighPercent := 100 * LHigh / AStats.Count;
  LExpected := AStats.Count / 256;
  for J := 0 to 255 do
  begin
    LDiff := AStats.Histogram[J] - LExpected;
    AStats.ChiSquare := AStats.ChiSquare + LDiff * LDiff / LExpected;
  end;
end;

procedure StatsAdd(var AStats: THexStats; const AData: TBytes);
var
  I: Integer;
begin
  for I := 0 to High(AData) do
    Inc(AStats.Histogram[AData[I]]);
  Inc(AStats.Count, Length(AData));
end;

function ComputeStats(const AData: TBytes; const AStart, ALength: Int64): THexStats;
var
  I: Int64;
  LEnd: Int64;
begin
  Result := Default(THexStats);
  LEnd := AStart + ALength;
  if LEnd > Length(AData) then
    LEnd := Length(AData);
  if (AStart < 0) or (LEnd <= AStart) then
    Exit;
  for I := AStart to LEnd - 1 do
    Inc(Result.Histogram[AData[I]]);
  Result.Count := LEnd - AStart;
  StatsFinish(Result);
end;

function BlockEntropy(const AData: TBytes; const ABlock: Integer): TArray<Double>;
var
  LBlocks, B, I, LStart, LCount: Integer;
  LHistogram: array[0..255] of Int64;
begin
  SetLength(Result, 0);
  if (ABlock < 16) or (Length(AData) = 0) then
    Exit;
  LBlocks := (Length(AData) + ABlock - 1) div ABlock;
  SetLength(Result, LBlocks);
  for B := 0 to LBlocks - 1 do
  begin
    LStart := B * ABlock;
    LCount := Min(ABlock, Length(AData) - LStart);
    if (LCount < 16) and (B > 0) then
    begin
      Result[B] := Result[B - 1];
      Continue;
    end;
    FillChar(LHistogram, SizeOf(LHistogram), 0);
    for I := LStart to LStart + LCount - 1 do
      Inc(LHistogram[AData[I]]);
    Result[B] := EntropyOfCounts(LHistogram, LCount);
  end;
end;

function GuessXorKey(const AData: TBytes; const AMaxLength: Integer): THexXorGuess;
var
  LLength, LColumn, I, J, LBest: Integer;
  LCounts: array[0..255] of Int64;
  LColumnTotal: Int64;
  LSum, LCoincidence, LBestValue, LSecondValue: Double;
  LValues: array of Double;
  LMax: Integer;
  LLimit: Integer;
begin
  Result := Default(THexXorGuess);
  if (Length(AData) < 64) or (AMaxLength < 2) then
    Exit;
  LMax := Min(AMaxLength, 64);
  // at most 1 MB is looked at
  LLimit := Min(Length(AData), 1024 * 1024);
  SetLength(LValues, LMax + 1);
  LBest := 0;
  for LLength := 1 to LMax do
  begin
    LCoincidence := 0;
    for LColumn := 0 to LLength - 1 do
    begin
      FillChar(LCounts, SizeOf(LCounts), 0);
      LColumnTotal := 0;
      I := LColumn;
      while I < LLimit do
      begin
        Inc(LCounts[AData[I]]);
        Inc(LColumnTotal);
        Inc(I, LLength);
      end;
      if LColumnTotal < 2 then
        Continue;
      LSum := 0;
      for J := 0 to 255 do
        LSum := LSum + LCounts[J] * (LCounts[J] - 1);
      LCoincidence := LCoincidence + LSum / (LColumnTotal * (LColumnTotal - 1));
    end;
    LValues[LLength] := LCoincidence / LLength;
  end;
  // the best length; a multiple of the true length is as good, so the smallest length that is nearly as good as the best is taken
  LBestValue := 0;
  for LLength := 1 to LMax do
    if LValues[LLength] > LBestValue then
    begin
      LBestValue := LValues[LLength];
      LBest := LLength;
    end;
  // no byte value repeats in any column (for example the bytes 0, 1, 2 ... 255 once each): there is nothing that points to a key
  if LBest = 0 then
    Exit;
  for LLength := 1 to LBest do
    if (LValues[LLength] >= LBestValue * 0.92) and (LBest mod LLength = 0) then
    begin
      LBest := LLength;
      Break;
    end;
  // the others (not the multiples of the best length) must be clearly lower, or the bytes are not xored with a repeating key
  LSecondValue := 0;
  for LLength := 1 to LMax do
    if (LLength mod LBest <> 0) and (LValues[LLength] > LSecondValue) then
      LSecondValue := LValues[LLength];
  if (LBestValue < 0.012) or ((LSecondValue > 0) and (LBestValue < LSecondValue * 1.4)) then
    Exit;
  Result.KeyLength := LBest;
  Result.Coincidence := LValues[LBest];
  SetLength(Result.KeyIfZero, LBest);
  SetLength(Result.KeyIfBlank, LBest);
  for LColumn := 0 to LBest - 1 do
  begin
    FillChar(LCounts, SizeOf(LCounts), 0);
    I := LColumn;
    while I < LLimit do
    begin
      Inc(LCounts[AData[I]]);
      Inc(I, LBest);
    end;
    J := 0;
    for I := 1 to 255 do
      if LCounts[I] > LCounts[J] then
        J := I;
    Result.KeyIfZero[LColumn] := Byte(J);
    Result.KeyIfBlank[LColumn] := Byte(J) xor $20;
  end;
end;

function StatsLines(const AStats: THexStats): string;
var
  I, J, K: Integer;
  LTop: array[0..4] of Integer;
  LUsed: array[0..255] of Boolean;
  LLine: string;
  LRandom: string;
begin
  if AStats.Count <= 0 then
    Exit('Bytes' + #9 + '0');
  if AStats.Entropy > 7.9 then
    LRandom := 'random or encrypted (or compressed)'
  else if AStats.Entropy > 7.2 then
    LRandom := 'compressed or packed'
  else if AStats.Entropy > 5.5 then
    LRandom := 'code or mixed data'
  else if AStats.Entropy > 3.0 then
    LRandom := 'text or structured data'
  else
    LRandom := 'very regular (padding, tables)';
  Result := 'Bytes' + #9 + IntToStr(AStats.Count) + sLineBreak +
    'Different byte values' + #9 + IntToStr(AStats.Distinct) + ' of 256' + sLineBreak +
    'Entropy' + #9 + Format('%.3f bits per byte: %s', [AStats.Entropy, LRandom]) + sLineBreak +
    'Chi-square' + #9 + Format('%.0f (about 255 for random bytes)', [AStats.ChiSquare]) + sLineBreak +
    'Zero bytes' + #9 + Format('%.1f %%', [AStats.ZeroPercent]) + sLineBreak +
    'Printable (ASCII, tab, line breaks)' + #9 + Format('%.1f %%', [AStats.PrintablePercent]) + sLineBreak +
    'Bytes of 0x80 and more' + #9 + Format('%.1f %%', [AStats.HighPercent]) + sLineBreak;
  FillChar(LUsed, SizeOf(LUsed), 0);
  for K := 0 to 4 do
  begin
    LTop[K] := -1;
    for I := 0 to 255 do
      if (not LUsed[I]) and (AStats.Histogram[I] > 0) and ((LTop[K] < 0) or (AStats.Histogram[I] > AStats.Histogram[LTop[K]])) then
        LTop[K] := I;
    if LTop[K] >= 0 then
      LUsed[LTop[K]] := True;
  end;
  LLine := '';
  for K := 0 to 4 do
    if LTop[K] >= 0 then
    begin
      J := LTop[K];
      if LLine <> '' then
        LLine := LLine + '   ';
      LLine := LLine + Format('%.2X (%.1f %%)', [J, 100 * AStats.Histogram[J] / AStats.Count]);
    end;
  Result := Result + 'Most frequent bytes' + #9 + LLine + sLineBreak;
end;

end.
