// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Packers;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
interface
uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary,
  NativeLens.Delphi.Image;

type
  TPackerFamily = (pfUPX, pfPetite, pfASPack, pfMPRESS, pfPECompact);
  TPackerMarker = record
    Family: TPackerFamily;
    Name: string;
    Source: TDelphiSpan;
  end;
  TUPXState = (usNoHeader, usUnsupportedHeader, usInvalidHeader, usOverBudget, usReady);
  TPackerReport = record
    Markers: TArray<TPackerMarker>;
    // Section-header evidence independent of section names. Zero size means absent.
    FirstExecutableVirtualOnly, WritableExecutableEntry: TDelphiSpan;
    UPXState: TUPXState;
    Header: TDelphiSpan;
    CompressedSize, ExpandedSize, OriginalSize: Cardinal;
  end;
function InspectPackers(Image: TDelphiImage; MaxOutput: Cardinal): TPackerReport;
// Makes a private input copy for a stock UPX decoder. Caller owns output.
// Validates metadata and ranges again on the actual input.
function PrepareUPX(Image: TDelphiImage; MaxOutput: Cardinal; out Bytes: TBytes): TPackerReport;

implementation
function InspectPackers(Image: TDelphiImage; MaxOutput: Cardinal): TPackerReport;
var
  B: TBytes;
  PE, TableAt, P, H: NativeInt;
  Count, I, K, N: Integer;
  Flags, RVA, VirtualSize: Cardinal;
  Raw, RawSize, Entry: Cardinal;
  Sum: Integer;
  Family: TPackerFamily;
  Name: string;
begin
  Result := Default(TPackerReport);
  // the packer checks read the PE header: nothing to say about other containers
  if Image.Container <> dcPE then Exit;
  B := Image.Bytes;
  PE := ReadLE(B, $3C, 4);
  TableAt := PE + 24 + Integer(ReadLE(B, PE + 20, 2));
  Count := ReadLE(B, PE + 6, 2);
  SetLength(Result.Markers, Count);
  Entry := ReadLE(B, PE + 40, 4);
  N := 0;
  for I := 0 to Count - 1 do
  begin
    P := TableAt + 40 * I;
    Flags := ReadLE(B, P + 36, 4);
    RVA := ReadLE(B, P + 12, 4);
    VirtualSize := ReadLE(B, P + 8, 4);
    if not Image.MappedLayout and (Result.FirstExecutableVirtualOnly.Size = 0) and
      ((Flags and $20000000) <> 0) and (VirtualSize > 0) and (ReadLE(B, P+16, 4) = 0) then
      Result.FirstExecutableVirtualOnly := TDelphiSpan.At(P, 40);
    if ((Flags and $A0000000) = $A0000000) and (Entry >= RVA) and
      (UInt64(Entry) < UInt64(RVA) + VirtualSize) and Image.IsCode(Entry) then
      Result.WritableExecutableEntry := TDelphiSpan.At(P, 40);
    K := 0;
    while (K < 8) and (B[P + K] <> 0) do Inc(K);
    Name := LowerCase(ByteText(B, TDelphiSpan.At(P, K)));
    if (Name = 'upx0') or (Name = 'upx1') or (Name = 'upx2') then Family := pfUPX
    else if (Name = '.petite') or (Name = 'petite') then Family := pfPetite
    else if Name = '.aspack' then Family := pfASPack
    else if (Name = '.mpress1') or (Name = '.mpress2') then Family := pfMPRESS
    else if (Name = '.pec1') or (Name = '.pec2') then Family := pfPECompact
    else Continue;
    Result.Markers[N].Name := Name;
    Result.Markers[N].Family := Family;
    Result.Markers[N].Source := TDelphiSpan.At(P, K);
    Inc(N);
  end;
  SetLength(Result.Markers, N);
  if Image.MappedLayout or (Count < 2) then Exit;
  P := TableAt + 40;
  Raw := ReadLE(B, P + 20, 4);
  RawSize := ReadLE(B, P + 16, 4);
  if (Raw < 32) or (UInt64(Raw) > UInt64(Length(B))) then Exit;
  H := NativeInt(Raw - 32);
  if ReadLE(B, H, 4) <> $21585055 then Exit;
  Result.Header := TDelphiSpan.At(H, 32);
  Result.UPXState := usUnsupportedHeader;
  if (B[H+4] <> 13) or ((Image.Width = 4) and (B[H+5] <> 9)) or
    ((Image.Width = 8) and (B[H+5] <> 36)) then Exit;
  Result.UPXState := usInvalidHeader;
  Sum := 0;
  for I := 4 to 30 do Inc(Sum, B[H+I]);
  Entry := ReadLE(B, PE + 40, 4);
  if (Sum mod 251 <> B[H+31]) or (H < TableAt + 40 * Count) or
    (Image.OverlapOffset >= 0) or (ReadLE(B, TableAt+16, 4) <> 0) or
    (UInt64(Raw) + RawSize > UInt64(Length(B))) or not Image.IsCode(Entry) or
    (Entry < ReadLE(B, P+12, 4)) or
    (UInt64(Entry) >= ReadLE(B, P+12, 4) + UInt64(RawSize)) then Exit;
  Result.ExpandedSize := ReadLE(B, H+16, 4);
  Result.CompressedSize := ReadLE(B, H+20, 4);
  Result.OriginalSize := ReadLE(B, H+24, 4);
  if (Result.CompressedSize = 0) or (Result.CompressedSize > RawSize) or
    (Result.ExpandedSize <= Result.CompressedSize) or (Result.OriginalSize = 0) then Exit;
  if (Result.ExpandedSize > MaxOutput) or (Result.OriginalSize > MaxOutput) then
    Result.UPXState := usOverBudget
  else Result.UPXState := usReady;
end;

function PrepareUPX(Image: TDelphiImage; MaxOutput: Cardinal; out Bytes: TBytes): TPackerReport;
var
  PE, TableAt: NativeInt;
  I: Integer;
begin
  Bytes := nil;
  Result := InspectPackers(Image, MaxOutput);
  if Result.UPXState <> usReady then Exit;
  Bytes := Copy(Image.Bytes);
  PE := ReadLE(Bytes, $3C, 4);
  TableAt := PE + 24 + Integer(ReadLE(Bytes, PE + 20, 2));
  for I := 0 to 1 do
  begin
    FillChar(Bytes[TableAt], 8, 0);
    Bytes[TableAt] := Ord('U');
    Bytes[TableAt+1] := Ord('P');
    Bytes[TableAt+2] := Ord('X');
    Bytes[TableAt+3] := Ord('0') + I;
    Inc(TableAt, 40);
  end;
end;
end.
