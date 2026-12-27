// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.EncodedBlobs;

// Text blocks inside a file that are an encoding of bytes: base64, base85 (the alphabet of git and of Python's b85encode) and hex text. A program that keeps a
// payload as text in its data (a long line of letters and signs, often cut into pieces of 2 to 3 KB) shows them here: where they lie, how they decode, how random
// the decoded bytes look, and what they are when they have a known form (a PE file, a ZIP, gzip ...). The file is only read; nothing is run. Decoded bytes that look
// like machine code are only said to look so (the disassembler reads them as data, nothing more).
//
// Base85 has to be found at the right place: a run of its letters is cut in groups of five and a wrong start gives groups that do not fit in 32 bits, so the
// start (0 to 4 characters in) is the one where no group overflows; a run that is shorter than 100 groups cannot tell the starts apart and is not taken.

interface

uses
  System.SysUtils, NativeLens.SolveBlocks;

type
  TEncodedKind = (ekBase64, ekBase85, ekHex);

  TEncodedBlob = record
    // the file offset of the first character of the run and its length in characters
    Offset: Int64;
    Chars: Int64;
    Kind: TEncodedKind;
    // base85: the characters at the start of the run that belong to the text before it
    Shift: Integer;
    Decoded: TBytes;
    Entropy: Double;
    // what the decoded bytes are or look like
    Content: string;
  end;

function EncodedKindName(const AKind: TEncodedKind): string;

// Shannon entropy of the bytes in bits per byte (0 to 8).
function ByteEntropy(const ABytes: TBytes): Double;

// The runs that decode. AMinChars is the shortest run (base85 needs at least 500 so that its start can be told). At most AMaxBlobs; the decoded bytes of a run
// bigger than 16 MB are not kept (only counted).
function FindEncodedBlobs(const ABytes: TBytes; const AIs64: Boolean = True; const AMinChars: Integer = 400; const AMaxBlobs: Integer = 3000): TArray<TEncodedBlob>;

// The decoded bytes of the text blocks as blocks for the search for a cipher (NativeLens.TransformSolve), added to ABlocks. A text block that lies inside a block that is in the
// list already (a resource that holds hex text) is left out. At most AMax blocks of 32 bytes to 8 MB.
procedure AddBlobBlocks(const AImage: TBytes; const AIs64: Boolean; const AMax: Integer; var ABlocks: TSolveBlocks);

// The result as text for a report: counts by kind, the sum, the list of the biggest runs.
function EncodedBlobsText(const ABlobs: TArray<TEncodedBlob>): string;

implementation

uses
  System.Math, System.Classes, System.StrUtils, NativeLens.Base85, NativeLens.PeCarve, NativeLens.Disasm;

const
  MaxKeptBytes = 16 * 1024 * 1024;

var
  GB85: array[0..255] of Integer;
  GB85Ready: Boolean = False;

procedure PrepareTables;
var
  I: Integer;
begin
  if GB85Ready then
    Exit;
  for I := 0 to 255 do
    GB85[I] := -1;
  for I := 1 to Length(Base85Alphabet) do
    GB85[Ord(Base85Alphabet[I])] := I - 1;
  GB85Ready := True;
end;

function EncodedKindName(const AKind: TEncodedKind): string;
begin
  case AKind of
    ekBase64: Result := 'base64';
    ekBase85: Result := 'base85';
  else
    Result := 'hex';
  end;
end;

function ByteEntropy(const ABytes: TBytes): Double;
var
  LCount: array[0..255] of Int64;
  I: Integer;
  P: Double;
begin
  Result := 0;
  if Length(ABytes) = 0 then
    Exit;
  for I := 0 to 255 do
    LCount[I] := 0;
  for I := 0 to High(ABytes) do
    Inc(LCount[ABytes[I]]);
  for I := 0 to 255 do
    if LCount[I] > 0 then
    begin
      P := LCount[I] / Length(ABytes);
      Result := Result - P * Log2(P);
    end;
end;

function IsB64Char(const B: Byte): Boolean;
begin
  Result := ((B >= Ord('A')) and (B <= Ord('Z'))) or ((B >= Ord('a')) and (B <= Ord('z'))) or ((B >= Ord('0')) and (B <= Ord('9'))) or (B = Ord('+')) or (B = Ord('/'));
end;

function IsHexChar(const B: Byte): Boolean;
begin
  Result := ((B >= Ord('0')) and (B <= Ord('9'))) or ((B >= Ord('a')) and (B <= Ord('f'))) or ((B >= Ord('A')) and (B <= Ord('F')));
end;

function HexValue(const B: Byte): Integer;
begin
  if (B >= Ord('0')) and (B <= Ord('9')) then
    Result := B - Ord('0')
  else if (B >= Ord('a')) and (B <= Ord('f')) then
    Result := B - Ord('a') + 10
  else
    Result := B - Ord('A') + 10;
end;

function B64Value(const B: Byte): Integer;
begin
  if (B >= Ord('A')) and (B <= Ord('Z')) then
    Result := B - Ord('A')
  else if (B >= Ord('a')) and (B <= Ord('z')) then
    Result := B - Ord('a') + 26
  else if (B >= Ord('0')) and (B <= Ord('9')) then
    Result := B - Ord('0') + 52
  else if B = Ord('+') then
    Result := 62
  else
    Result := 63;
end;

// the entropy of the characters of a run (bits per character); random base64 is near 6, random hex near 4, words and identifiers lower
function CharEntropy(const ABytes: TBytes; const AStart, ACount: Integer): Double;
var
  LCount: array[0..255] of Integer;
  I: Integer;
  P: Double;
begin
  Result := 0;
  if ACount <= 0 then
    Exit;
  for I := 0 to 255 do
    LCount[I] := 0;
  for I := AStart to AStart + ACount - 1 do
    Inc(LCount[ABytes[I]]);
  for I := 0 to 255 do
    if LCount[I] > 0 then
    begin
      P := LCount[I] / ACount;
      Result := Result - P * Log2(P);
    end;
end;

// what the decoded bytes are: a known file form, text, machine code or data
function DescribeBytes(const ABytes: TBytes; const AEntropy: Double; const AIs64: Boolean): string;
var
  LItems: TArray<TCarveItem>;
  LSlice: TBytes;
  LPrintable, LDataLines, LFlow, I, N: Integer;
  LDisasm: IDisassembler;
  LLines: TArray<TDisasmLine>;
  LName: string;
begin
  if Length(ABytes) < 16 then
    Exit('too short to tell');
  LItems := FindEmbedded(ABytes, 0, 1);
  if (Length(LItems) > 0) and (LItems[0].Offset = 0) then
    Exit(CarveKindName(LItems[0].Kind) + ' (' + LItems[0].Info + ')');
  if (ABytes[0] = $78) and (ABytes[1] in [$01, $5E, $9C, $DA]) and (((Integer(ABytes[0]) shl 8) or ABytes[1]) mod 31 = 0) then
    Exit('starts like zlib data (78 ' + IntToHex(ABytes[1], 2) + ')');
  N := Min(Length(ABytes), 4096);
  LPrintable := 0;
  for I := 0 to N - 1 do
    if (ABytes[I] in [9, 10, 13]) or ((ABytes[I] >= 32) and (ABytes[I] < 127)) then
      Inc(LPrintable);
  if LPrintable * 100 >= N * 92 then
    Exit('text');
  if AEntropy >= 7.5 then
    Exit('random-looking (entropy ' + FormatFloat('0.000', AEntropy) + '): encrypted or compressed, no known header');
  // machine code has a lower entropy than that; the disassembler only says that the bytes read as instructions, which many bytes do
  LDisasm := CreateDisassembler;
  if LDisasm <> nil then
  begin
    SetLength(LSlice, Min(Length(ABytes), 2048));
    Move(ABytes[0], LSlice[0], Length(LSlice));
    LLines := LDisasm.Disassemble(LSlice, 0, AIs64, 400);
    LDataLines := 0;
    LFlow := 0;
    for I := 0 to High(LLines) do
    begin
      if LLines[I].IsData then
        Inc(LDataLines)
      else
      begin
        LName := LowerCase(Copy(LLines[I].Text, 1, 4));
        if (Pos('call', LName) = 1) or (Pos('ret', LName) = 1) or (Pos('push', LName) = 1) or (Pos('pop', LName) = 1) then
          Inc(LFlow);
      end;
    end;
    if (Length(LLines) >= 50) and (LDataLines * 10 <= Length(LLines)) and (LFlow * 100 >= Length(LLines) * 12) then
      Exit('binary, reads as ' + IfThen(AIs64, 'x64', 'x86') + ' instructions (' + IntToStr(Length(LLines) - LDataLines) + ' of the first ' + IntToStr(Length(LLines)) +
        ', ' + IntToStr(LFlow) + ' calls, returns, pushes or pops); a reading, not a proof');
  end;
  Result := 'binary data (entropy ' + FormatFloat('0.000', AEntropy) + ')';
end;

procedure AddBlob(var ABlobs: TArray<TEncodedBlob>; var ACount: Integer; const AOffset, AChars: Int64; const AKind: TEncodedKind; const AShift: Integer;
  const ADecoded: TBytes; const AIs64: Boolean);
var
  LBlob: TEncodedBlob;
begin
  LBlob.Offset := AOffset;
  LBlob.Chars := AChars;
  LBlob.Kind := AKind;
  LBlob.Shift := AShift;
  LBlob.Entropy := ByteEntropy(ADecoded);
  LBlob.Content := DescribeBytes(ADecoded, LBlob.Entropy, AIs64);
  if Length(ADecoded) <= MaxKeptBytes then
    LBlob.Decoded := ADecoded
  else
    SetLength(LBlob.Decoded, 0);
  if ACount >= Length(ABlobs) then
    SetLength(ABlobs, Max(16, Length(ABlobs) * 2));
  ABlobs[ACount] := LBlob;
  Inc(ACount);
end;

function FindEncodedBlobs(const ABytes: TBytes; const AIs64: Boolean; const AMinChars: Integer; const AMaxBlobs: Integer): TArray<TEncodedBlob>;
var
  LCount: Integer;
  LPos, LStart, LLen, LOutside, I, LShift, LBad, LGoodShift, LGoodCount, LUsable, LAcc, LBits, LOut, V: Integer;
  LDecoded: TBytes;
  LAllHex, LUpper, LLower, LDigit: Boolean;
  LEntropy: Double;
begin
  PrepareTables;
  SetLength(Result, 0);
  LCount := 0;

  // base85 (and base64, which is found in the same runs): a run of the letters of base85
  LPos := 0;
  while (LPos < Length(ABytes)) and (LCount < AMaxBlobs) do
  begin
    if GB85[ABytes[LPos]] < 0 then
    begin
      Inc(LPos);
      Continue;
    end;
    LStart := LPos;
    LOutside := 0;
    while (LPos < Length(ABytes)) and (GB85[ABytes[LPos]] >= 0) do
    begin
      if not IsB64Char(ABytes[LPos]) then
        Inc(LOutside);
      Inc(LPos);
    end;
    LLen := LPos - LStart;
    if LLen < AMinChars then
      Continue;
    // base85 data has about a quarter of its letters outside base64; text and base64 runs have almost none
    if (LOutside * 20 >= LLen) and (LLen >= 500) then
    begin
      LGoodShift := -1;
      LGoodCount := 0;
      for LShift := 0 to 4 do
      begin
        DecodeBase85(ABytes, LStart + LShift, ((LLen - LShift) div 5) * 5, LBad);
        if LBad = 0 then
        begin
          if LGoodShift < 0 then
            LGoodShift := LShift;
          Inc(LGoodCount);
        end;
      end;
      if (LGoodShift >= 0) and (LGoodCount = 1) then
      begin
        LDecoded := DecodeBase85(ABytes, LStart + LGoodShift, ((LLen - LGoodShift) div 5) * 5, LBad);
        AddBlob(Result, LCount, LStart, LLen, ekBase85, LGoodShift, LDecoded, AIs64);
      end;
    end;
  end;

  // base64: a run of its letters (the padding = may follow), with all three kinds of characters and the entropy of random text
  LPos := 0;
  while (LPos < Length(ABytes)) and (LCount < AMaxBlobs) do
  begin
    if not IsB64Char(ABytes[LPos]) then
    begin
      Inc(LPos);
      Continue;
    end;
    LStart := LPos;
    LAllHex := True;
    LUpper := False;
    LLower := False;
    LDigit := False;
    while (LPos < Length(ABytes)) and IsB64Char(ABytes[LPos]) do
    begin
      if not IsHexChar(ABytes[LPos]) then
        LAllHex := False;
      if (ABytes[LPos] >= Ord('A')) and (ABytes[LPos] <= Ord('Z')) then
        LUpper := True
      else if (ABytes[LPos] >= Ord('a')) and (ABytes[LPos] <= Ord('z')) then
        LLower := True
      else if (ABytes[LPos] >= Ord('0')) and (ABytes[LPos] <= Ord('9')) then
        LDigit := True;
      Inc(LPos);
    end;
    LLen := LPos - LStart;
    while (LPos < Length(ABytes)) and (LPos - LStart - LLen < 2) and (ABytes[LPos] = Ord('=')) do
      Inc(LPos);
    if LLen < AMinChars then
      Continue;
    if LAllHex or not (LUpper and LLower and LDigit) then
      Continue;
    LEntropy := CharEntropy(ABytes, LStart, LLen);
    if LEntropy < 5.0 then
      Continue;
    // decode: 6 bits per character, the last incomplete group is left out
    SetLength(LDecoded, LLen * 3 div 4 + 3);
    LAcc := 0;
    LBits := 0;
    LOut := 0;
    for I := LStart to LStart + LLen - 1 do
    begin
      V := B64Value(ABytes[I]);
      LAcc := (LAcc shl 6) or V;
      Inc(LBits, 6);
      if LBits >= 8 then
      begin
        Dec(LBits, 8);
        LDecoded[LOut] := Byte((LAcc shr LBits) and $FF);
        Inc(LOut);
        LAcc := LAcc and ((1 shl LBits) - 1);
      end;
    end;
    SetLength(LDecoded, LOut);
    AddBlob(Result, LCount, LStart, LLen, ekBase64, 0, LDecoded, AIs64);
  end;

  // hex text: only hex digits, an even number of them
  LPos := 0;
  while (LPos < Length(ABytes)) and (LCount < AMaxBlobs) do
  begin
    if not IsHexChar(ABytes[LPos]) then
    begin
      Inc(LPos);
      Continue;
    end;
    LStart := LPos;
    while (LPos < Length(ABytes)) and IsHexChar(ABytes[LPos]) do
      Inc(LPos);
    LLen := LPos - LStart;
    if LLen < AMinChars then
      Continue;
    LUsable := (LLen div 2) * 2;
    LEntropy := CharEntropy(ABytes, LStart, LUsable);
    // random bytes as hex give about 4 bits per character; a run of one digit or of decimal numbers gives much less
    if LEntropy < 3.5 then
      Continue;
    SetLength(LDecoded, LUsable div 2);
    for I := 0 to High(LDecoded) do
      LDecoded[I] := Byte(HexValue(ABytes[LStart + I * 2]) * 16 + HexValue(ABytes[LStart + I * 2 + 1]));
    AddBlob(Result, LCount, LStart, LLen, ekHex, 0, LDecoded, AIs64);
  end;
  SetLength(Result, LCount);
end;

function EncodedBlobsText(const ABlobs: TArray<TEncodedBlob>): string;
var
  LList: TStringList;
  LKind: TEncodedKind;
  LRuns, LShown, I, J, LBest: Integer;
  LChars, LBytes: Int64;
  LUsed: array of Boolean;
begin
  if Length(ABlobs) = 0 then
    Exit('No block of base64, base85 or hex text was found.');
  LList := TStringList.Create;
  try
    for LKind := Low(TEncodedKind) to High(TEncodedKind) do
    begin
      LRuns := 0;
      LChars := 0;
      LBytes := 0;
      for I := 0 to High(ABlobs) do
        if ABlobs[I].Kind = LKind then
        begin
          Inc(LRuns);
          Inc(LChars, ABlobs[I].Chars);
          if Length(ABlobs[I].Decoded) > 0 then
            Inc(LBytes, Length(ABlobs[I].Decoded))
          else
            Inc(LBytes, ABlobs[I].Chars * 3 div 4);
        end;
      if LRuns > 0 then
        LList.Add(Format('%s: %d block(s), %d characters, about %d bytes decoded', [EncodedKindName(LKind), LRuns, LChars, LBytes]));
    end;
    LList.Add('');
    LList.Add('The biggest blocks (offset in the file, kind, characters, decoded bytes, entropy of the decoded bytes, what they are):');
    SetLength(LUsed, Length(ABlobs));
    LShown := 0;
    while LShown < Min(30, Length(ABlobs)) do
    begin
      LBest := -1;
      for J := 0 to High(ABlobs) do
        if (not LUsed[J]) and ((LBest < 0) or (ABlobs[J].Chars > ABlobs[LBest].Chars)) then
          LBest := J;
      if LBest < 0 then
        Break;
      LUsed[LBest] := True;
      with ABlobs[LBest] do
        LList.Add(Format('0x%s  %s  %d chars  %d bytes  %s  %s%s', [IntToHex(Offset, 1), EncodedKindName(Kind), Chars, Length(Decoded), FormatFloat('0.000', Entropy), Content,
          IfThen(Kind = ekBase85, ' (start +' + IntToStr(Shift) + ')', '')]));
      Inc(LShown);
    end;
    if Length(ABlobs) > LShown then
      LList.Add('... and ' + IntToStr(Length(ABlobs) - LShown) + ' smaller block(s)');
    Result := LList.Text;
  finally
    LList.Free;
  end;
end;

procedure AddBlobBlocks(const AImage: TBytes; const AIs64: Boolean; const AMax: Integer; var ABlocks: TSolveBlocks);
var
  LBlobs: TArray<TEncodedBlob>;
  I, J, LAdded: Integer;
  LInside: Boolean;
  LBlock: TSolveBlock;
begin
  LBlobs := FindEncodedBlobs(AImage, AIs64, 400, 300);
  LAdded := 0;
  for I := 0 to High(LBlobs) do
  begin
    if LAdded >= AMax then
      Break;
    if (Length(LBlobs[I].Decoded) < 32) or (Length(LBlobs[I].Decoded) > 8 * 1024 * 1024) then
      Continue;
    LInside := False;
    for J := 0 to High(ABlocks) do
      if (LBlobs[I].Offset >= ABlocks[J].Offset) and (LBlobs[I].Offset < ABlocks[J].Offset + Length(ABlocks[J].Data)) then
      begin
        LInside := True;
        Break;
      end;
    if LInside then
      Continue;
    LBlock.Name := EncodedKindName(LBlobs[I].Kind) + ' text at 0x' + IntToHex(LBlobs[I].Offset, 1);
    LBlock.Offset := LBlobs[I].Offset;
    LBlock.Data := LBlobs[I].Decoded;
    SetLength(ABlocks, Length(ABlocks) + 1);
    ABlocks[High(ABlocks)] := LBlock;
    Inc(LAdded);
  end;
end;

end.
