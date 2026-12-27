// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Icons;

{$B-}

interface

uses System.SysUtils, NativeLens.Restore.ResourceTree;

function ModernIconSummary(const AData: TBytes): string;
procedure ModernReplaceIcon(var ARows: TModernResourceList; const AGroup: string;
  ALanguage: Word; const AIco: TBytes);

implementation

uses System.Classes;

type
  TIconFrame = record
    Entry, Data: TBytes;
    Width, Height, Bits: Integer;
    IsPng: Boolean;
  end;

function PngBits(const Data: TBytes; W, H: Integer): Integer;
var P, I, J, Count, Depth, ColorType, Channels: Integer; N, Crc, Expected: Cardinal;
  Kind: string; HaveHeader, HavePalette, HaveData, EndData, HaveEnd: Boolean;
  function BE(Q: Integer): Cardinal;
  begin
    ModernRead(Data, Q, 4);
    Result := (Cardinal(Data[Q]) shl 24) or (Cardinal(Data[Q + 1]) shl 16) or (Cardinal(Data[Q + 2]) shl 8) or Data[Q + 3];
  end;
begin
  P := 8; Count := 0; HaveHeader := False; HavePalette := False; HaveData := False; EndData := False; HaveEnd := False;
  Depth := 0; ColorType := 0; Channels := 0;
  while P < Length(Data) do
  begin
    ModernNeed((Length(Data) - P >= 12) and (Count < 8192), 'Truncated or excessive PNG chunks'); Inc(Count);
    N := BE(P); ModernNeed(N <= Cardinal(Length(Data) - P - 12), 'PNG chunk exceeds frame');
    Kind := ''; for I := 0 to 3 do Kind := Kind + Char(Data[P + 4 + I]);
    Crc := $FFFFFFFF;
    for I := P + 4 to P + 7 + Integer(N) do
    begin
      Crc := Crc xor Data[I];
      for J := 0 to 7 do if Crc and 1 <> 0 then Crc := (Crc shr 1) xor $EDB88320 else Crc := Crc shr 1;
    end;
    Expected := BE(P + 8 + Integer(N)); ModernNeed((not Crc) = Expected, 'PNG chunk CRC mismatch');
    if not HaveHeader then ModernNeed(Kind = 'IHDR', 'PNG IHDR must be first');
    if Kind = 'IHDR' then
    begin
      ModernNeed(not HaveHeader and (N = 13), 'Duplicate or invalid PNG IHDR'); HaveHeader := True;
      ModernNeed((BE(P + 8) = Cardinal(W)) and (BE(P + 12) = Cardinal(H)), 'PNG dimensions differ from ICO');
      Depth := Data[P + 16]; ColorType := Data[P + 17];
      case ColorType of 0,3: Channels := 1; 2: Channels := 3; 4: Channels := 2; 6: Channels := 4; else Channels := 0; end;
      ModernNeed((Channels > 0) and ((Depth = 1) or (Depth = 2) or (Depth = 4) or (Depth = 8) or (Depth = 16)), 'Unsupported PNG sample format');
      if ColorType = 3 then ModernNeed(Depth <= 8, 'Invalid palette PNG depth')
      else if ColorType <> 0 then ModernNeed((Depth = 8) or (Depth = 16), 'Invalid truecolor PNG depth');
      ModernNeed((Data[P + 18] = 0) and (Data[P + 19] = 0) and (Data[P + 20] <= 1), 'Unsupported PNG compression/filter/interlace');
    end
    else if Kind = 'PLTE' then
    begin
      ModernNeed(not HavePalette and not HaveData and (N > 0) and (N mod 3 = 0) and (N <= 768), 'Invalid PNG palette');
      ModernNeed((ColorType <> 0) and (ColorType <> 4), 'Unexpected PNG palette');
      if ColorType = 3 then ModernNeed(N div 3 <= Cardinal(1 shl Depth), 'PNG palette exceeds bit depth');
      HavePalette := True;
    end
    else if Kind = 'IDAT' then
    begin
      ModernNeed(not EndData and ((ColorType <> 3) or HavePalette), 'PNG image data order or palette invalid'); HaveData := True;
    end
    else if Kind = 'IEND' then
    begin
      ModernNeed((N = 0) and HaveData and (P + 12 = Length(Data)), 'Invalid PNG IEND or trailing data'); HaveEnd := True;
    end
    else
    begin
      ModernNeed((Data[P + 4] and $20) <> 0, 'Unknown critical PNG chunk');
      if HaveData then EndData := True;
    end;
    Inc(P, Integer(N) + 12);
  end;
  ModernNeed(HaveEnd, 'Missing PNG end chunk'); Result := Depth * Channels;
end;

function IconFrames(const B: TBytes): TArray<TIconFrame>;
var Count, I, J, P, W, H, Bits: Integer; Off, Size, Header, Colors, PixelAt, XorBytes, AndBytes: UInt64; Row: TIconFrame;
  function BE32(Q: Integer): Cardinal;
  begin
    ModernRead(B, Q, 4);
    Result := (Cardinal(B[Q]) shl 24) or (Cardinal(B[Q + 1]) shl 16) or (Cardinal(B[Q + 2]) shl 8) or B[Q + 3];
  end;
begin
  ModernNeed((Length(B) >= 22) and (Length(B) <= 4 * 1024 * 1024), 'ICO size outside budget');
  ModernNeed((ModernRead(B, 0, 2) = 0) and (ModernRead(B, 2, 2) = 1), 'Expected ICO, not CUR');
  Count := Integer(ModernRead(B, 4, 2)); ModernNeed((Count >= 1) and (Count <= 256) and (6 + Count * 16 <= Length(B)), 'Invalid ICO image count');
  SetLength(Result, Count);
  for I := 0 to Count - 1 do
  begin
    P := 6 + I * 16; W := B[P]; H := B[P + 1]; if W = 0 then W := 256; if H = 0 then H := 256;
    Size := ModernRead(B, P + 8, 4); Off := ModernRead(B, P + 12, 4);
    ModernNeed((B[P + 3] = 0) and (Size >= 40) and (Off >= UInt64(6 + Count * 16)) and
      (Off <= UInt64(Length(B))) and (Size <= UInt64(Length(B)) - Off), 'Invalid ICO frame span');
    for J := 0 to I - 1 do
    begin
      ModernNeed((Off + Size <= ModernRead(B, 6 + J * 16 + 12, 4)) or
        (ModernRead(B, 6 + J * 16 + 12, 4) + ModernRead(B, 6 + J * 16 + 8, 4) <= Off), 'Aliased ICO frames');
    end;
    Row := Default(TIconFrame); Row.Width := W; Row.Height := H;
    Row.Entry := Copy(B, P, 12); Row.Data := Copy(B, Integer(Off), Integer(Size));
    Row.IsPng := (ModernRead(B, Off, 4) = $474E5089) and (ModernRead(B, Off + 4, 4) = $0A1A0A0D);
    if Row.IsPng then
    begin
      ModernNeed((BE32(Integer(Off) + 8) = 13) and (ModernRead(B, Off + 12, 4) = $52444849) and
        (BE32(Integer(Off) + 16) = Cardinal(W)) and (BE32(Integer(Off) + 20) = Cardinal(H)), 'ICO PNG dimensions differ from directory');
      Bits := PngBits(Row.Data, W, H);
    end
    else
    begin
      ModernNeed((ModernRead(B, Off, 4) >= 40) and (ModernRead(B, Off, 4) <= Size) and
        (ModernRead(B, Off + 4, 4) = UInt64(W)) and (ModernRead(B, Off + 8, 4) = UInt64(H * 2)) and
        (ModernRead(B, Off + 12, 2) = 1), 'Unsupported ICO DIB header');
      Bits := Integer(ModernRead(B, Off + 14, 2));
      ModernNeed((Bits = 1) or (Bits = 4) or (Bits = 8) or (Bits = 16) or (Bits = 24) or (Bits = 32), 'Unsupported ICO bit depth');
      ModernNeed((ModernRead(B, Off + 16, 4) = 0) or (ModernRead(B, Off + 16, 4) = 3), 'Unsupported ICO compression');
      Header := ModernRead(B, Off, 4); Colors := ModernRead(B, Off + 32, 4);
      if Bits <= 8 then
      begin
        if Colors = 0 then Colors := UInt64(1) shl Bits;
        ModernNeed(Colors <= UInt64(1) shl Bits, 'ICO palette exceeds bit depth');
      end
      else ModernNeed(Colors <= 256, 'ICO optimization palette exceeds budget');
      PixelAt := Header + Colors * 4;
      if ModernRead(B, Off + 16, 4) = 3 then
      begin
        ModernNeed((Bits = 16) or (Bits = 32), 'ICO bitfields require 16/32-bit pixels');
        if Header = 40 then Inc(PixelAt, 12) else ModernNeed(Header >= 52, 'ICO masks exceed header');
      end;
      XorBytes := ((UInt64(W) * Cardinal(Bits) + 31) div 32) * 4 * Cardinal(H);
      AndBytes := ((UInt64(W) + 31) div 32) * 4 * Cardinal(H);
      ModernNeed((PixelAt <= Size) and (XorBytes <= Size - PixelAt), 'Truncated ICO pixel data');
      ModernNeed(((Bits = 32) and (PixelAt + XorBytes = Size)) or (AndBytes <= Size - PixelAt - XorBytes), 'Truncated ICO AND mask');
    end;
    ModernStore(Row.Entry, 4, 2, 1); ModernStore(Row.Entry, 6, 2, Bits); Row.Bits := Bits; Result[I] := Row;
  end;
end;

function ModernIconSummary(const AData: TBytes): string;
var Rows: TArray<TIconFrame>; R: TIconFrame; S: TStringList; Kind: string;
begin
  Rows := IconFrames(AData); S := TStringList.Create;
  try
    for R in Rows do
    begin if R.IsPng then Kind := 'PNG' else Kind := 'DIB'; S.Add(Format('%dx%d %d-bit %s, %d bytes', [R.Width, R.Height, R.Bits, Kind, Length(R.Data)])); end;
    Result := S.Text;
  finally S.Free; end;
end;

procedure ModernReplaceIcon(var ARows: TModernResourceList; const AGroup: string;
  ALanguage: Word; const AIco: TBytes);
var Frames: TArray<TIconFrame>; Group: TBytes; Used: TArray<Boolean>; R: TModernResource;
  I, Id, N, P, ReuseId: Integer;
begin
  Frames := IconFrames(AIco); SetLength(Used, 65536);
  for R in ARows do
    if (R.TypeKey = '#3') and (Copy(R.NameKey, 1, 1) = '#') and TryStrToInt(Copy(R.NameKey, 2, MaxInt), N) and
      (N >= 0) and (N <= 65535) then Used[N] := True;
  SetLength(Group, 6 + Length(Frames) * 14); ModernStore(Group, 2, 2, 1); ModernStore(Group, 4, 2, Length(Frames)); Id := 1;
  for I := 0 to High(Frames) do
  begin
    ReuseId := -1;
    for R in ARows do
      if (R.TypeKey = '#3') and (R.Language = ALanguage) and (Copy(R.NameKey, 1, 1) = '#') and
        TryStrToInt(Copy(R.NameKey, 2, MaxInt), N) and (N >= 1) and (N <= 65535) and ModernBytesEqual(R.Data, Frames[I].Data) then
      begin ReuseId := N; Break; end;
    if ReuseId < 0 then
    begin
      while (Id < Length(Used)) and Used[Id] do Inc(Id);
      ModernNeed(Id <= 65535, 'No unused icon resource ID'); Used[Id] := True; ReuseId := Id;
      ModernPutResource(ARows, '#3', '#' + IntToStr(Id), ALanguage, 0, Frames[I].Data);
    end;
    P := 6 + I * 14; Move(Frames[I].Entry[0], Group[P], 12); ModernStore(Group, P + 12, 2, ReuseId);
  end;
  // Shared and old icon images are not deleted: other groups may reference them.
  ModernPutResource(ARows, '#14', AGroup, ALanguage, 0, Group);
end;

end.
