// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Artifacts;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image;

type
  TDelphiStringFormat = (dsUnicodeEra, dsLegacyAnsi, dsWideBSTR);
  TDelphiString = record
    Format: TDelphiStringFormat;
    Header, Data: TDelphiSpan;
    RVA, CharacterCount: Cardinal;
    CodePage, ElementSize: Word;
  end;

  TDelphiGraphicKind = (dgUnknown, dgPNG, dgJPEG, dgBMP, dgIcon, dgCursor, dgIconDIB, dgBitmapDIB);
  TDelphiGraphic = record
    Kind: TDelphiGraphicKind;
    Container, Payload, Prefix, Trailing: TDelphiSpan;
    Width, Height: Cardinal;
    BitsPerPixel, BitsPerSample: Word;
    PixelData: TDelphiSpan;
    Stride: NativeInt;
    BottomUp, HasBytePixels: Boolean;
  end;

  TDelphiPixelOrder = (dpRGB, dpBGR, dpRed, dpGreen, dpBlue, dpAlpha);
  TDelphiPixelFinding = record
    Order: TDelphiPixelOrder;
    Skip: Integer;
    Kind: string;
  end;

function TryReadDelphiString(Image: TDelphiImage; RVA: Cardinal; Format: TDelphiStringFormat;
  MaxCharacters: Cardinal; out Value: TDelphiString): Boolean;
function ProbeDelphiGraphic(const Bytes: TBytes; Data: TDelphiSpan; PrefixLimit, StepLimit: Integer;
  IconResource: Boolean; out Graphic: TDelphiGraphic; BitmapResource: Boolean = False): Boolean;
function InspectBitmapPixels(const Bytes: TBytes; const Graphic: TDelphiGraphic): TArray<TDelphiPixelFinding>;

implementation

function TryReadDelphiString(Image: TDelphiImage; RVA: Cardinal; Format: TDelphiStringFormat;
  MaxCharacters: Cardinal; out Value: TDelphiString): Boolean;
var
  HeaderBytes: Integer;
  Bytes: TBytes;
  S: TDelphiSpan;
  RefCount, N, CountBytes: UInt64;
  Candidate: TDelphiString;
begin
  Result := False;
  Value := Default(TDelphiString);
  Candidate := Default(TDelphiString);
  Candidate.Format := Format;
  Candidate.RVA := RVA;
  Candidate.ElementSize := 1;
  case Format of
    dsUnicodeEra: HeaderBytes := 12;
    dsLegacyAnsi: HeaderBytes := 8;
    dsWideBSTR: HeaderBytes := 4;
  else
    Exit;
  end;
  if (RVA < Cardinal(HeaderBytes)) or not Image.Tail(RVA - Cardinal(HeaderBytes), S) or
    (S.Size < HeaderBytes) then Exit;
  Bytes := Image.Bytes;
  N := ReadLE(Bytes, S.Offset + HeaderBytes - 4, 4);
  if Format = dsUnicodeEra then
  begin
    Candidate.CodePage := Word(ReadLE(Bytes, S.Offset, 2));
    Candidate.ElementSize := Word(ReadLE(Bytes, S.Offset + 2, 2));
    if (Candidate.ElementSize = 2) and (Candidate.CodePage <> 1200) then Exit;
    if (Candidate.ElementSize <> 1) and (Candidate.ElementSize <> 2) then Exit;
  end;
  if Format = dsWideBSTR then
  begin
    if Odd(N) then Exit;
    N := N div 2;
    Candidate.ElementSize := 2;
    Candidate.CodePage := 1200;
  end
  else
  begin
    RefCount := ReadLE(Bytes, S.Offset + HeaderBytes - 8, 4);
    if RefCount <> High(Cardinal) then Exit;
  end;
  if (N = 0) or (N > MaxCharacters) then Exit;
  CountBytes := N * Candidate.ElementSize;
  if CountBytes + Candidate.ElementSize > UInt64(S.Size - HeaderBytes) then Exit;
  if ReadLE(Bytes, S.Offset + HeaderBytes + NativeInt(CountBytes), Candidate.ElementSize) <> 0 then Exit;
  Candidate.Header := TDelphiSpan.At(S.Offset, HeaderBytes);
  Candidate.Data := TDelphiSpan.At(S.Offset + HeaderBytes, NativeInt(CountBytes));
  Candidate.CharacterCount := Cardinal(N);
  Value := Candidate;
  Result := True;
end;

function ProbeDelphiGraphic(const Bytes: TBytes; Data: TDelphiSpan; PrefixLimit, StepLimit: Integer;
  IconResource: Boolean; out Graphic: TDelphiGraphic; BitmapResource: Boolean): Boolean;
var
  Base, Limit, P, Q: NativeInt;
  G: TDelphiGraphic;
  Steps: Integer;

  function LE(Off: NativeInt; Width: Integer): UInt64;
  begin
    Result := ReadLE(Bytes, Base + Off, Width);
  end;

  function BE(Off: NativeInt; Width: Integer): UInt64;
  var
    K: Integer;
  begin
    Result := 0;
    for K := 0 to Width - 1 do
      Result := (Result shl 8) or Bytes[Base + Off + K];
  end;

  function Finish(Kind: TDelphiGraphicKind; Count: NativeInt): Boolean;
  begin
    G.Kind := Kind;
    G.Payload := TDelphiSpan.At(Base, Count);
    G.Prefix := TDelphiSpan.At(Data.Offset, Base - Data.Offset);
    G.Trailing := TDelphiSpan.At(Base + Count, Limit - Count);
    Result := True;
  end;

  function PNG: Boolean;
  var
    At, Size, Kind: UInt64;
    FoundData: Boolean;
  begin
    Result := False;
    if (Limit < 33) or (BE(8, 4) <> 13) or (BE(12, 4) <> $49484452) then Exit;
    G.Width := Cardinal(BE(16, 4));
    G.Height := Cardinal(BE(20, 4));
    G.BitsPerSample := Word(BE(24, 1));
    if (G.Width = 0) or (G.Height = 0) or (G.Width > $7FFFFFFF) or (G.Height > $7FFFFFFF) then Exit;
    At := 8;
    FoundData := False;
    while (At + 12 <= UInt64(Limit)) and (Steps > 0) do
    begin
      Dec(Steps);
      Size := BE(NativeInt(At), 4);
      Kind := BE(NativeInt(At) + 4, 4);
      if Size > UInt64(Limit) - At - 12 then Exit;
      Inc(At, Size + 12);
      FoundData := FoundData or (Kind = $49444154);
      if Kind = $49454E44 then
        Exit((Size = 0) and FoundData and Finish(dgPNG, NativeInt(At)));
    end;
  end;

  function JPEG: Boolean;
  var
    At: NativeInt;
    Marker: Byte;
    LengthField: Integer;
    Entropy, SawScan: Boolean;
  begin
    Result := False;
    At := 2;
    Entropy := False;
    SawScan := False;
    while (At < Limit) and (Steps > 0) do
    begin
      Dec(Steps);
      if Bytes[Base + At] <> $FF then
      begin
        if not Entropy then Exit;
        Inc(At);
        Continue;
      end;
      Inc(At);
      while (At < Limit) and (Bytes[Base + At] = $FF) and (Steps > 0) do
      begin
        Dec(Steps);
        Inc(At);
      end;
      if (At >= Limit) or (Steps = 0) then Exit;
      Marker := Bytes[Base + At];
      Inc(At);
      if Entropy and ((Marker = 0) or (Marker in [$D0..$D7])) then Continue;
      Entropy := False;
      if Marker = $D9 then
        Exit((G.Width > 0) and SawScan and Finish(dgJPEG, At));
      if (Marker < $C0) or (Marker = $D8) or (Marker in [$D0..$D7]) or (Limit - At < 2) then Exit;
      LengthField := Integer(BE(At, 2));
      if (LengthField < 2) or (LengthField > Limit - At) then Exit;
      if Marker in [$C0..$C3, $C5..$C7, $C9..$CB, $CD..$CF] then
      begin
        if LengthField < 11 then Exit;
        G.BitsPerSample := Word(BE(At + 2, 1));
        G.Height := Cardinal(BE(At + 3, 2));
        G.Width := Cardinal(BE(At + 5, 2));
      end;
      if Marker = $DA then
      begin
        Entropy := True;
        SawScan := True;
      end;
      Inc(At, LengthField);
    end;
  end;

  function Bitmap(IsDIB, IsIcon: Boolean): Boolean;
  var
    DibAt: Integer;
    HeaderSize, PixelAt, Total, Compression, RowBytes, Pixels, Colors: UInt64;
    X, Y: Int64;
  begin
    Result := False;
    DibAt := 0;
    Total := UInt64(Limit);
    PixelAt := 0;
    if not IsDIB then
    begin
      if Limit < 18 then Exit;
      DibAt := 14;
      Total := LE(2, 4);
      PixelAt := LE(10, 4);
      if (Total > UInt64(Limit)) or (Total < 26) then Exit;
    end;
    if Total < UInt64(DibAt + 12) then Exit;
    HeaderSize := LE(DibAt, 4);
    if HeaderSize > Total - UInt64(DibAt) then Exit;
    Compression := 0;
    Colors := 0;
    if HeaderSize = 12 then
    begin
      X := Int64(LE(DibAt + 4, 2));
      Y := Int64(LE(DibAt + 6, 2));
      if LE(DibAt + 8, 2) <> 1 then Exit;
      G.BitsPerPixel := Word(LE(DibAt + 10, 2));
    end
    else
    begin
      if HeaderSize < 40 then Exit;
      X := Int64(LE(DibAt + 4, 4));
      Y := Int64(LE(DibAt + 8, 4));
      if Y > High(Int32) then Dec(Y, $100000000);
      if LE(DibAt + 12, 2) <> 1 then Exit;
      G.BitsPerPixel := Word(LE(DibAt + 14, 2));
      Compression := LE(DibAt + 16, 4);
      Colors := LE(DibAt + 32, 4);
    end;
    if (X <= 0) or (X > High(Int32)) or (Y = 0) or (Abs(Y) > High(Int32)) or
      not (G.BitsPerPixel in [1, 2, 4, 8, 16, 24, 32]) then Exit;
    G.Width := Cardinal(X);
    G.Height := Cardinal(Abs(Y));
    G.BottomUp := Y > 0;
    if IsIcon then
    begin
      if not G.BottomUp or Odd(G.Height) then Exit;
      G.Height := G.Height div 2;
      Exit(Finish(dgIconDIB, Limit));
    end;
    if IsDIB then
    begin
      PixelAt := HeaderSize;
      if (HeaderSize = 40) and (Compression = 3) then Inc(PixelAt, 12);
      if (HeaderSize = 40) and (Compression = 6) then Inc(PixelAt, 16);
      if (Colors = 0) and (G.BitsPerPixel <= 8) then
        Colors := UInt64(1) shl G.BitsPerPixel;
      if HeaderSize = 12 then Inc(PixelAt, Colors * 3)
      else Inc(PixelAt, Colors * 4);
    end;
    if (PixelAt < UInt64(DibAt) + HeaderSize) or (PixelAt >= Total) then Exit;
    if Compression = 0 then
    begin
      RowBytes := ((UInt64(G.Width) * G.BitsPerPixel + 31) div 32) * 4;
      if RowBytes > (Total - PixelAt) div G.Height then Exit;
      Pixels := RowBytes * G.Height;
      if G.BitsPerPixel in [24, 32] then
      begin
        G.HasBytePixels := True;
        G.Stride := NativeInt(RowBytes);
        G.PixelData := TDelphiSpan.At(Base + NativeInt(PixelAt), NativeInt(Pixels));
      end;
    end;
    if IsDIB then Result := Finish(dgBitmapDIB, NativeInt(Total))
    else Result := Finish(dgBMP, NativeInt(Total));
  end;

  function Icon: Boolean;
  var
    N, I, PEntry: Integer;
    HeaderEnd, Off, NBytes, MaxEnd: UInt64;
    Kind: TDelphiGraphicKind;
  begin
    Result := False;
    if Limit < 6 then Exit;
    N := Integer(LE(4, 2));
    if (N = 0) or (N > Steps) or (N > (Limit - 6) div 16) then Exit;
    HeaderEnd := UInt64(6 + N * 16);
    MaxEnd := HeaderEnd;
    for I := 0 to N - 1 do
    begin
      Dec(Steps);
      PEntry := 6 + I * 16;
      NBytes := LE(PEntry + 8, 4);
      Off := LE(PEntry + 12, 4);
      if (NBytes = 0) or (Off < HeaderEnd) or (Off > UInt64(Limit)) or
        (NBytes > UInt64(Limit) - Off) then Exit;
      if Off + NBytes > MaxEnd then MaxEnd := Off + NBytes;
    end;
    if LE(2, 2) = 1 then Kind := dgIcon else Kind := dgCursor;
    Result := Finish(Kind, NativeInt(MaxEnd));
  end;

begin
  Graphic := Default(TDelphiGraphic);
  if (PrefixLimit < 0) or (StepLimit < 1) then
    raise EArgumentException.Create('Invalid graphic probe limits');
  if not Fits(Data.Offset, Data.Size, Length(Bytes)) or (Data.Size < 4) then Exit(False);
  Q := Data.Size - 4;
  if Q > PrefixLimit then Q := PrefixLimit;
  Steps := StepLimit;
  for P := 0 to Q do
  begin
    if Steps <= 0 then Break;
    Dec(Steps);
    Base := Data.Offset + P;
    Limit := Data.Size - P;
    G := Default(TDelphiGraphic);
    G.Container := Data;
    if ((Limit >= 8) and (BE(0, 8) = UInt64($89504E470D0A1A0A)) and PNG) or
      ((BE(0, 3) = $FFD8FF) and JPEG) or
      ((BE(0, 2) = $424D) and Bitmap(False, False)) or
      (((LE(0, 4) = $00010000) or (LE(0, 4) = $00020000)) and Icon) or
      (IconResource and (P = 0) and Bitmap(True, True)) or
      (BitmapResource and (P = 0) and Bitmap(True, False)) then
    begin
      Graphic := G;
      Exit(True);
    end;
  end;
  Result := False;
end;

function InspectBitmapPixels(const Bytes: TBytes; const Graphic: TDelphiGraphic): TArray<TDelphiPixelFinding>;
const
  Skips: array[0..2] of Integer = (0, 4, 8);
var
  Order: TDelphiPixelOrder;
  SkipIndex, Skip, Channels, PixelSize, Hits: Integer;
  Total: UInt64;
  Finding: TDelphiPixelFinding;

  function At(Index: UInt64): Byte;
  var
    Pixel, X, Y: UInt64;
    Channel: Integer;
  begin
    Pixel := Index div UInt64(Channels);
    X := Pixel mod Graphic.Width;
    Y := Pixel div Graphic.Width;
    if Graphic.BottomUp then Y := Graphic.Height - 1 - Y;
    Channel := Integer(Index mod UInt64(Channels));
    case Order of
      dpRGB: Channel := 2 - Channel;
      dpRed: Channel := 2;
      dpGreen: Channel := 1;
      dpBlue: Channel := 0;
      dpAlpha: Channel := 3;
    end;
    Result := Bytes[Graphic.PixelData.Offset +
      NativeInt(Y * UInt64(Graphic.Stride) + X * UInt64(PixelSize) + UInt64(Channel))];
  end;

  function StreamLE(Index: UInt64; Width: Integer): UInt64;
  var
    J: Integer;
  begin
    Result := 0;
    for J := Width - 1 downto 0 do
      Result := (Result shl 8) or At(Index + UInt64(J));
  end;

  function Signature(Start: UInt64): string;
  var
    PE, TableEnd: UInt64;
    Sections, OptionalSize: UInt64;
  begin
    Result := '';
    if Total - Start < 4 then Exit;
    case StreamLE(Start, 4) of
      $04034B50:
        if (Total - Start >= 30) and (StreamLE(Start + 26, 2) > 0) and
          (30 + StreamLE(Start + 26, 2) + StreamLE(Start + 28, 2) <= Total - Start) then
          Result := 'ZIP local header';
      $464C457F:
        if (Total - Start >= 64) and (At(Start + 4) in [1, 2]) and
          (At(Start + 5) in [1, 2]) and (At(Start + 6) = 1) then
          Result := 'ELF header';
    else
      if (StreamLE(Start, 2) <> $5A4D) or (Total - Start < 64) then Exit;
      PE := StreamLE(Start + $3C, 4);
      if (PE < 64) or (PE > Total - Start - 24) then Exit;
      Inc(PE, Start);
      if StreamLE(PE, 4) <> $4550 then Exit;
      Sections := StreamLE(PE + 6, 2);
      OptionalSize := StreamLE(PE + 20, 2);
      TableEnd := PE + 24 + OptionalSize + Sections * 40;
      if (Sections < 1) or (Sections > 96) or (OptionalSize < 2) or (TableEnd > Total) then Exit;
      if (StreamLE(PE + 24, 2) = $10B) or (StreamLE(PE + 24, 2) = $20B) then
        Result := 'PE headers';
    end;
  end;

begin
  Result := nil;
  if not Graphic.HasBytePixels or not (Graphic.BitsPerPixel in [24, 32]) or
    (Graphic.Width = 0) or (Graphic.Height = 0) or (Graphic.Stride <= 0) or
    not Fits(Graphic.PixelData.Offset, Graphic.PixelData.Size, Length(Bytes)) then Exit;
  PixelSize := Graphic.BitsPerPixel div 8;
  if (UInt64(Graphic.Width) * UInt64(PixelSize) > UInt64(Graphic.Stride)) or
    (UInt64(Graphic.Height) > UInt64(Graphic.PixelData.Size div Graphic.Stride)) then Exit;
  Hits := 0;
  for Order := Low(TDelphiPixelOrder) to High(TDelphiPixelOrder) do
  begin
    if (Order = dpAlpha) and (PixelSize <> 4) then Continue;
    Channels := 1;
    if Order in [dpRGB, dpBGR] then Channels := 3;
    Total := UInt64(Graphic.Width) * Graphic.Height * UInt64(Channels);
    for SkipIndex := Low(Skips) to High(Skips) do
    begin
      Skip := Skips[SkipIndex];
      if UInt64(Skip) >= Total then Continue;
      Finding.Kind := Signature(UInt64(Skip));
      if Finding.Kind = '' then Continue;
      Finding.Order := Order;
      Finding.Skip := Skip;
      Inc(Hits);
      SetLength(Result, Hits);
      Result[Hits - 1] := Finding;
    end;
  end;
end;

end.
