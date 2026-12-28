// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.GoTexts;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The texts of a Go program. Go stores texts without a terminating zero, one directly behind the other; the length is a number beside the address: in the code (an
// instruction that loads the address, followed by one that loads the length) or in a string header in the data (pointer, length). Both places are collected here, so that
// the reading of the code can show exactly the text that is meant. The bytes are only read; nothing is run.
//
// The scan looks at byte patterns, not at decoded instructions, and accepts a pair only when the bytes of that length are readable text. A text that is built at run time
// is not found.

interface

uses
  {$IFDEF FPC}SysUtils, Generics.Collections{$ELSE}System.SysUtils, System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Pseudo.GoCut;

type
  // address of the first byte -> length in bytes
  TGoStringMap = TDictionary<UInt64, Integer>;

// The texts that the code and the data of the image refer to; the caller frees the result.
function FindGoStrings(AImage: TDelphiImage): TGoStringMap;
// The text of ALength bytes at AAddress (UTF-8); False when the bytes are not there or are not text.
function GoStringAt(AImage: TDelphiImage; const AAddress: UInt64; const ALength: Integer; out AText: string): Boolean;

type
  // where the known texts of a Go program lie in the file: a search that ran over the joined texts can cut its find at the end of the one it starts in
  TGoTextEnds = record
    Starts, Ends: TArray<NativeInt>;
    // the number of bytes from AOffset to the end of the text that holds it; -1 when no known text does
    function Remaining(const AOffset: Int64): Integer;
  end;

// Empty for a file that is no Go program.
function GoTextEndsOf(const ABytes: TBytes): TGoTextEnds;

// The address of a web address or a path, cut at the end of its Go text; '' when nothing but the scheme is left.
function CutAtGoText(const AEnds: TGoTextEnds; const AValue: string; const AOffset: Int64): string;

implementation

const
  MinLength = 2;
  MaxLength = 4096;
  // the longest text that the code can name (encoded data kept as a text)
  MaxCodeLength = 16 * 1024 * 1024;
  // how far behind the instruction with the address the one with the length may start
  Window = 24;

function IsTextAt(const ABytes: TBytes; const AOffset: NativeInt; const ALength: Integer): Boolean;
var
  I, LFollow: Integer;
  LByte: Byte;
begin
  Result := False;
  I := 0;
  while I < ALength do
  begin
    LByte := ABytes[AOffset + I];
    if LByte < $80 then
    begin
      if (LByte < $20) and not (LByte in [9, 10, 13]) then Exit;
      if LByte = $7F then Exit;
      LFollow := 0;
    end
    else if (LByte and $E0) = $C0 then LFollow := 1
    else if (LByte and $F0) = $E0 then LFollow := 2
    else if (LByte and $F8) = $F0 then LFollow := 3
    else Exit;
    // a length that ends inside a character still belongs to a text only if the text is cut there, which Go does not do
    if I + LFollow >= ALength then Exit;
    Inc(I);
    while LFollow > 0 do
    begin
      if (ABytes[AOffset + I] and $C0) <> $80 then Exit;
      Inc(I);
      Dec(LFollow);
    end;
  end;
  Result := True;
end;

// The place in the file of a text of ALength bytes at AAddress; False when the address is in code, outside the image or the bytes are no text.
function TextPlace(AImage: TDelphiImage; const AAddress: UInt64; const ALength: Integer; out AOffset: NativeInt): Boolean;
var
  LRva: Cardinal;
  LSpan: TDelphiSpan;
begin
  Result := False;
  AOffset := 0;
  if (ALength < 1) or (ALength > MaxCodeLength) then Exit;
  if not AImage.VAToRVA(AAddress, LRva) then Exit;
  if AImage.IsCode(LRva) or not AImage.Map(LRva, ALength, LSpan) then Exit;
  AOffset := LSpan.Offset;
  Result := IsTextAt(AImage.Bytes, AOffset, ALength);
end;

function GoStringAt(AImage: TDelphiImage; const AAddress: UInt64; const ALength: Integer; out AText: string): Boolean;
var
  LOffset: NativeInt;
  LPart: TBytes;
begin
  AText := '';
  Result := TextPlace(AImage, AAddress, ALength, LOffset);
  if not Result then Exit;
  LPart := Copy(AImage.Bytes, LOffset, ALength);
  try
    AText := TEncoding.UTF8.GetString(LPart);
  except
    on EEncodingError do
      AText := '';
  end;
  Result := AText <> '';
end;

function U32At(const ABytes: TBytes; const AAt: NativeInt): Cardinal; inline;
begin
  Result := Cardinal(ABytes[AAt]) or (Cardinal(ABytes[AAt + 1]) shl 8) or (Cardinal(ABytes[AAt + 2]) shl 16) or (Cardinal(ABytes[AAt + 3]) shl 24);
end;

// The number that the instruction at AAt stores or loads (the forms that the Go compiler uses for the length of a text); False when it is none of them.
function LengthAt(const ABytes: TBytes; AAt: NativeInt; const AEnd: NativeInt; out AValue: Cardinal): Boolean;
var
  LByte, LModRM: Byte;
  LImm: NativeInt;
begin
  Result := False;
  AValue := 0;
  if AAt + 5 > AEnd then Exit;
  LByte := ABytes[AAt];
  // REX prefix
  if (LByte in [$41, $48, $49]) and (AAt + 6 <= AEnd) then
  begin
    Inc(AAt);
    LByte := ABytes[AAt];
  end;
  LImm := -1;
  if LByte in [$B8..$BF] then
    LImm := AAt + 1
  else if LByte = $C7 then
  begin
    LModRM := ABytes[AAt + 1];
    if (LModRM = $44) and (ABytes[AAt + 2] = $24) then LImm := AAt + 4      // [esp+disp8]
    else if (LModRM = $04) and (ABytes[AAt + 2] = $24) then LImm := AAt + 3 // [esp]
    else if LModRM in [$40..$43, $45..$47] then LImm := AAt + 3;            // [reg+disp8]
  end;
  if (LImm < 0) or (LImm + 4 > AEnd) then Exit;
  AValue := U32At(ABytes, LImm);
  Result := True;
end;

// The length can come first: a string header is filled with `mov [base+d+w], length`, `lea reg, [text]`, `mov [base+d], reg` (w is the width of a pointer).
// ALea is the place of the lea, ASize its length; False when the three do not fit together.
function LengthBefore(const ABytes: TBytes; const ALea, ASize, ABegin, AEnd: NativeInt; const AWidth: Integer; out AValue: Cardinal): Boolean;
var
  LAt, LStore: NativeInt;
  LReg, LModRM, LBase, LDisp, LBack: Integer;
begin
  Result := False;
  AValue := 0;
  LReg := (ABytes[ALea + ASize - 5] shr 3) and 7;
  LStore := ALea + ASize;
  if LStore + 6 > AEnd then Exit;
  if AWidth = 8 then
  begin
    if not (ABytes[LStore] in [$48, $4C]) then Exit;
    Inc(LStore);
  end;
  if ABytes[LStore] <> $89 then Exit;
  LModRM := ABytes[LStore + 1];
  if ((LModRM shr 3) and 7 <> LReg) or (LModRM shr 6 > 1) then Exit;
  LBase := LModRM and 7;
  LAt := LStore + 2;
  if LBase = 4 then
  begin
    if ABytes[LAt] <> $24 then Exit;
    Inc(LAt);
  end;
  LDisp := 0;
  if LModRM shr 6 = 1 then
    LDisp := ShortInt(ABytes[LAt])
  else if LBase = 5 then
    Exit;
  // the store of the length directly before the lea: C7 modrm [24] disp8 imm32, with the displacement of the header's second half
  for LBack := 7 to 8 do
  begin
    LAt := ALea - LBack - Ord(AWidth = 8) + 1;
    if LAt < ABegin then Continue;
    if AWidth = 8 then
    begin
      if not (ABytes[LAt] in [$48, $49]) then Continue;
      Inc(LAt);
    end;
    if (ABytes[LAt] <> $C7) or (ABytes[LAt + 1] <> $40 or LBase) then Continue;
    Inc(LAt, 2);
    if LBase = 4 then
    begin
      if ABytes[LAt] <> $24 then Continue;
      Inc(LAt);
    end;
    if (LAt + 5 <> ALea) or (ShortInt(ABytes[LAt]) <> LDisp + AWidth) then Continue;
    AValue := U32At(ABytes, LAt + 1);
    Exit(True);
  end;
end;

procedure ScanCode(AImage: TDelphiImage; const ASection: TDelphiSection; const AMap: TGoStringMap);
var
  LBytes: TBytes;
  I, J, LEnd, LStop: NativeInt;
  LAddress: UInt64;
  LValue: Cardinal;
  LOffset: NativeInt;
  LSize: Integer;
begin
  LBytes := AImage.Bytes;
  LEnd := ASection.Raw.Offset + ASection.Raw.Size;
  if LEnd > Length(LBytes) then LEnd := Length(LBytes);
  I := ASection.Raw.Offset;
  while I + 7 <= LEnd do
  begin
    LSize := 0;
    LAddress := 0;
    if AImage.Width = 8 then
    begin
      // lea r64, [rip + rel32]
      if (LBytes[I] in [$48, $4C]) and (LBytes[I + 1] = $8D) and ((LBytes[I + 2] and $C7) = $05) then
      begin
        LSize := 7;
        LAddress := AImage.ImageBase + ASection.RVA + UInt64(I - ASection.Raw.Offset) + 7;
        LAddress := UInt64(Int64(LAddress) + Int32(U32At(LBytes, I + 3)));
      end;
    end
    else if (LBytes[I] = $8D) and ((LBytes[I + 1] and $C7) = $05) then
    begin
      // lea r32, [address]
      LSize := 6;
      LAddress := U32At(LBytes, I + 2);
    end
    else if LBytes[I] in [$B8..$BF] then
    begin
      // mov r32, address
      LSize := 5;
      LAddress := U32At(LBytes, I + 1);
    end;
    if (LSize > 0) and (LAddress > AImage.ImageBase) then
    begin
      LStop := I + LSize + Window;
      if LStop > LEnd then LStop := LEnd;
      if (LBytes[I] <> $B8) and (LSize >= 6) and LengthBefore(LBytes, I, LSize, ASection.Raw.Offset, LEnd, AImage.Width, LValue) and (LValue >= MinLength) and
        (LValue <= MaxCodeLength) and TextPlace(AImage, LAddress, Integer(LValue), LOffset) then
      begin
        if not AMap.ContainsKey(LAddress) then AMap.Add(LAddress, Integer(LValue));
      end
      else
      for J := I + LSize to LStop - 1 do
        if LengthAt(LBytes, J, LEnd, LValue) and (LValue >= MinLength) and (LValue <= MaxCodeLength) and TextPlace(AImage, LAddress, Integer(LValue), LOffset) then
        begin
          if not AMap.ContainsKey(LAddress) then AMap.Add(LAddress, Integer(LValue));
          Break;
        end;
    end;
    Inc(I);
  end;
end;

// String headers in the data: a pointer into the image and a length, each of the width of a pointer.
procedure ScanData(AImage: TDelphiImage; const ASection: TDelphiSection; const AMap: TGoStringMap);
var
  LBytes: TBytes;
  I, LEnd, LOffset: NativeInt;
  LWidth: Integer;
  LAddress, LValue: UInt64;
begin
  LBytes := AImage.Bytes;
  LWidth := AImage.Width;
  LEnd := ASection.Raw.Offset + ASection.Raw.Size;
  if LEnd > Length(LBytes) then LEnd := Length(LBytes);
  I := ASection.Raw.Offset;
  while I + 2 * LWidth <= LEnd do
  begin
    LAddress := U32At(LBytes, I);
    LValue := U32At(LBytes, I + LWidth);
    if LWidth = 8 then
    begin
      LAddress := LAddress or (UInt64(U32At(LBytes, I + 4)) shl 32);
      LValue := LValue or (UInt64(U32At(LBytes, I + 12)) shl 32);
    end;
    if (LAddress > AImage.ImageBase) and (LValue >= MinLength) and (LValue <= MaxLength) and TextPlace(AImage, LAddress, Integer(LValue), LOffset) then
      if not AMap.ContainsKey(LAddress) then AMap.Add(LAddress, Integer(LValue));
    Inc(I, LWidth);
  end;
end;

function TGoTextEnds.Remaining(const AOffset: Int64): Integer;
var
  L, R, M: Integer;
begin
  Result := -1;
  L := 0;
  R := High(Starts);
  while L <= R do
  begin
    M := L + (R - L) div 2;
    if Starts[M] <= AOffset then L := M + 1 else R := M - 1;
  end;
  if (R >= 0) and (AOffset < Ends[R]) then
    Result := Integer(Ends[R] - AOffset);
end;

function GoTextEndsOf(const ABytes: TBytes): TGoTextEnds;
var
  LImage: TDelphiImage;
  LMap: TGoStringMap;
  LPair: TPair<UInt64, Integer>;
  LOffset: NativeInt;
  LByPlace: TDictionary<NativeInt, Integer>;
  LPlaces: TList<NativeInt>;
  I: Integer;
begin
  Result := Default(TGoTextEnds);
  try
    LImage := TDelphiImage.Create(ABytes);
    try
      if not LooksLikeGo(LImage) then Exit;
      LMap := FindGoStrings(LImage);
      LByPlace := TDictionary<NativeInt, Integer>.Create;
      LPlaces := TList<NativeInt>.Create;
      try
        for LPair in LMap do
          if TextPlace(LImage, LPair.Key, LPair.Value, LOffset) and not LByPlace.ContainsKey(LOffset) then
          begin
            LByPlace.Add(LOffset, LPair.Value);
            LPlaces.Add(LOffset);
          end;
        LPlaces.Sort;
        SetLength(Result.Starts, LPlaces.Count);
        SetLength(Result.Ends, LPlaces.Count);
        for I := 0 to LPlaces.Count - 1 do
        begin
          Result.Starts[I] := LPlaces[I];
          Result.Ends[I] := LPlaces[I] + LByPlace[LPlaces[I]];
        end;
      finally
        LPlaces.Free;
        LByPlace.Free;
        LMap.Free;
      end;
    finally
      LImage.Free;
    end;
  except
    on Exception do
      Result := Default(TGoTextEnds);
  end;
end;

function CutAtGoText(const AEnds: TGoTextEnds; const AValue: string; const AOffset: Int64): string;
var
  LLeft, P: Integer;
begin
  Result := AValue;
  if AOffset < 0 then Exit;
  LLeft := AEnds.Remaining(AOffset);
  if (LLeft < 0) or (LLeft >= Length(AValue)) then Exit;
  Result := Copy(AValue, 1, LLeft);
  P := Pos('://', Result);
  if (P > 0) and (Length(Result) < P + 5) then
    Result := '';
end;

function FindGoStrings(AImage: TDelphiImage): TGoStringMap;
var
  I: Integer;
  LSection: TDelphiSection;
begin
  Result := TGoStringMap.Create;
  if (AImage = nil) or not (AImage.Width in [4, 8]) then Exit;
  // the code first: it names the exact text of a place, a header in the data can describe a longer one that starts there
  for I := 0 to AImage.SectionCount - 1 do
  begin
    LSection := AImage.Sections[I];
    if (LSection.Flags and $20000000) <> 0 then ScanCode(AImage, LSection, Result);
  end;
  for I := 0 to AImage.SectionCount - 1 do
  begin
    LSection := AImage.Sections[I];
    if (LSection.Flags and $20000000) = 0 then ScanData(AImage, LSection, Result);
  end;
end;

end.
