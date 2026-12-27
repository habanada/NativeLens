// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.StringDecrypt;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Texts that a program keeps encrypted and decrypts one by one when it needs them (API names, commands, addresses), found without running anything.
//
// The shape that is looked for does not depend on a name: a routine that is called from many places, and at each call a constant address of the data is loaded just before
// (the encrypted text). The routine decrypts that text into a buffer. What is tried on the texts behind those addresses:
//   - XOR with a key that repeats (the key is in the data; its address is one of the addresses that the routine itself loads; the length is tried from 1 to 64),
//   - one byte as a key: XOR, ADD, SUB with a constant, and XOR with a constant plus the position.
// A way is believed only when most of the texts it gives are readable text (printable characters up to a 0 byte) and the same texts were NOT readable before decrypting
// (a routine like printf that gets plain texts is not a decryptor). Other ways of encrypting (RC4, AES, a key that is made in the code, stack strings) are not found.
// The routine itself is not read and not run: only the bytes of the texts and of the key are used.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image;

type
  TDecryptedText = record
    Address: UInt64;         // where the encrypted text is (virtual address)
    Text: string;
  end;

  TStringDecryption = record
    Routine: UInt64;         // the routine that is called to decrypt (virtual address)
    CallSites: Integer;      // how many calls to it were found
    Scheme: string;          // 'XOR with a key of 17 bytes', 'XOR with one byte', ...
    KeyAt: UInt64;           // where the key is (0: the key is a constant)
    KeyHex: string;
    Candidates: Integer;     // the addresses that were tried
    Texts: TArray<TDecryptedText>;
  end;

// All routines of the image whose texts could be decrypted this way (best first). Empty when there is none.
function FindDecryptedStrings(AImage: TDelphiImage): TArray<TStringDecryption>;

// The findings as a readable text for a file (decryptors, keys, the texts)
function DecryptedStringsText(const AFindings: TArray<TStringDecryption>): string;

implementation

uses
  {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  MinCallSites = 12;
  MaxRoutines = 8;
  MaxBlobs = 6000;
  MaxKeyLength = 64;
  MaxTextLength = 2048;
  LookBack = 56;
  RoutineWindow = 320;

type
  TAddressList = TArray<UInt64>;

function InSection(AImage: TDelphiImage; const AVa: UInt64; out AOffset: Int64; out AAvail: Int64): Boolean;
var
  LSpan: TDelphiSpan;
  LRva: UInt64;
begin
  Result := False;
  AOffset := 0;
  AAvail := 0;
  if AVa < AImage.ImageBase then
    Exit;
  LRva := AVa - AImage.ImageBase;
  if LRva > $7FFFFFFF then
    Exit;
  if not AImage.Map(Cardinal(LRva), 1, LSpan) then
    Exit;
  AOffset := LSpan.Offset;
  AAvail := Length(AImage.Bytes) - AOffset;
  Result := True;
end;

procedure AddUnique(var AList: TAddressList; const AValue: UInt64);
var
  I: Integer;
begin
  for I := 0 to High(AList) do
    if AList[I] = AValue then
      Exit;
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AValue;
end;

// printable text up to a 0 byte (letters, digits, signs, white space)
function ReadablePrefix(const ABytes: TBytes; const AOffset: Int64; const AMax: Integer; out ALength: Integer): Boolean;
var
  I: Integer;
  C: Byte;
begin
  ALength := 0;
  Result := False;
  for I := 0 to AMax - 1 do
  begin
    if AOffset + I >= Length(ABytes) then
      Exit;
    C := ABytes[AOffset + I];
    if C = 0 then
    begin
      ALength := I;
      Exit(I >= 2);
    end;
    if not ((C >= 32) and (C < 127)) and (C <> 9) and (C <> 10) and (C <> 13) then
      Exit;
  end;
end;

// a text that is readable already: the first six bytes are printable (a text of Rust or C that is not encrypted; Rust texts have no 0 byte at the end), or a short readable text
// that ends in a 0 byte. What is encrypted well is not readable in the first six bytes (the chance is 1 in 400); an encrypted text that stays readable (a small ADD or XOR) is not told
// from plain text and is not found.
function LooksPlain(const ABytes: TBytes; const AOffset: Int64): Boolean;
var
  I: Integer;
  C: Byte;
  LWide: Boolean;
begin
  Result := False;
  // UTF-16 text: a printable character and a 0 byte, four times
  if AOffset + 8 <= Length(ABytes) then
  begin
    LWide := True;
    for I := 0 to 3 do
      if (ABytes[AOffset + 2 * I + 1] <> 0) or not ((ABytes[AOffset + 2 * I] >= 32) and (ABytes[AOffset + 2 * I] < 127)) then
        LWide := False;
    if LWide then
      Exit(True);
  end;
  for I := 0 to 5 do
  begin
    if AOffset + I >= Length(ABytes) then
      Exit;
    C := ABytes[AOffset + I];
    if C = 0 then
      Exit(I >= 3);
    if not ((C >= 32) and (C < 127)) and (C <> 9) and (C <> 10) and (C <> 13) then
      Exit;
  end;
  Result := True;
end;

// A text that is a text and not a table that happened to stay printable (a table of zeros becomes "OOOO" with a XOR of 4F, an ascending table becomes "*+++,,,,"): at least
// three different characters, no character for more than half of the text, half of the characters are letters (or a third, with a sign of a path or of a format: . / \ : % =)
function TextLooksReal(const AText: string): Boolean;
var
  I, J, LLetters, LMost, LCount, LDistinct: Integer;
  C: Char;
  LSigns: Boolean;
  LSeen: array[0..255] of Integer;
begin
  Result := False;
  if Length(AText) < 3 then
    Exit;
  for I := 0 to 255 do
    LSeen[I] := 0;
  LLetters := 0;
  LSigns := False;
  for I := 1 to Length(AText) do
  begin
    C := AText[I];
    if CharInSet(C, ['A'..'Z', 'a'..'z']) then
      Inc(LLetters);
    if CharInSet(C, ['.', '/', #92, ':', '%', '=']) then
      LSigns := True;
    if Ord(C) < 256 then
      Inc(LSeen[Ord(C)]);
  end;
  LMost := 0;
  LDistinct := 0;
  for J := 0 to 255 do
  begin
    if LSeen[J] > 0 then
      Inc(LDistinct);
    if LSeen[J] > LMost then
      LMost := LSeen[J];
  end;
  LCount := Length(AText);
  if (LDistinct < 3) or (LMost * 2 > LCount) then
    Exit;
  Result := (LLetters * 2 >= LCount) or (LSigns and (LLetters * 3 >= LCount));
end;

// ---- the shapes in the code: calls and the addresses loaded in front of them

type
  TCallCount = record
    Target: UInt64;
    Count: Integer;
  end;

// the virtual address of the first byte of a section with code and its end, by index
function CodeRange(AImage: TDelphiImage; const AIndex: Integer; out AFrom, ATo: Int64; out AVaFrom: UInt64): Boolean;
var
  LSection: TDelphiSection;
begin
  Result := False;
  if (AIndex < 0) or (AIndex >= AImage.SectionCount) then
    Exit;
  LSection := AImage.Sections[AIndex];
  if not AImage.IsCode(LSection.RVA) then
    Exit;
  AFrom := LSection.Raw.Offset;
  ATo := LSection.Raw.Offset + LSection.Raw.Size;
  if ATo > Length(AImage.Bytes) then
    ATo := Length(AImage.Bytes);
  AVaFrom := AImage.ImageBase + LSection.RVA;
  Result := ATo > AFrom;
end;

function I32(const ABytes: TBytes; const AAt: Int64): Integer;
begin
  Result := Integer(Cardinal(ABytes[AAt]) or (Cardinal(ABytes[AAt + 1]) shl 8) or (Cardinal(ABytes[AAt + 2]) shl 16) or (Cardinal(ABytes[AAt + 3]) shl 24));
end;

// the addresses of data that are loaded in the AWindow bytes in front of AAt: x64 lea reg, [rip + x]; x86 push imm32 and mov reg, imm32
procedure LoadedAddresses(AImage: TDelphiImage; const AFrom, AAt: Int64; const AVaOfFrom: UInt64; const AIs64: Boolean; var AOut: TAddressList);
var
  Q, LStart: Int64;
  LVa, LAddress: UInt64;
  LOff, LAvail: Int64;
  LB: Byte;
begin
  LStart := AAt - LookBack;
  if LStart < AFrom then
    LStart := AFrom;
  Q := LStart;
  while Q + 5 <= AAt do
  begin
    LB := AImage.Bytes[Q];
    if AIs64 then
    begin
      // REX.W (48 or 4C) 8D /r with mod 00 and r/m 101: lea reg, [rip + disp32]
      if ((LB = $48) or (LB = $4C)) and (Q + 7 <= AAt) and (AImage.Bytes[Q + 1] = $8D) and ((AImage.Bytes[Q + 2] and $C7) = $05) then
      begin
        LVa := AVaOfFrom + UInt64(Q - AFrom);
        LAddress := UInt64(Int64(LVa) + 7 + I32(AImage.Bytes, Q + 3));
        if InSection(AImage, LAddress, LOff, LAvail) and not AImage.IsCode(Cardinal(LAddress - AImage.ImageBase)) then
          AddUnique(AOut, LAddress);
      end;
    end
    else
    begin
      if (LB = $68) or ((LB >= $B8) and (LB <= $BF)) then
      begin
        LAddress := Cardinal(I32(AImage.Bytes, Q + 1));
        if InSection(AImage, LAddress, LOff, LAvail) and not AImage.IsCode(Cardinal(LAddress - AImage.ImageBase)) then
          AddUnique(AOut, LAddress);
      end;
    end;
    Inc(Q);
  end;
end;

// the addresses of data that the routine at AOffset loads in its first AWindow bytes (the key can be one of them)
procedure RoutineAddresses(AImage: TDelphiImage; const AOffset: Int64; const AVa: UInt64; const AIs64: Boolean; var AOut: TAddressList);
var
  Q, LEnd: Int64;
  LAddress: UInt64;
  LOff, LAvail: Int64;
begin
  LEnd := AOffset + RoutineWindow;
  if LEnd > Length(AImage.Bytes) then
    LEnd := Length(AImage.Bytes);
  Q := AOffset;
  while Q + 7 <= LEnd do
  begin
    if AIs64 then
    begin
      // any instruction with a [rip + disp32] operand: the modrm byte has mod 00 and r/m 101; REX prefixes 48, 4C, 44, 4D
      if ((AImage.Bytes[Q + 1] = $8D) or (AImage.Bytes[Q + 1] = $8B) or (AImage.Bytes[Q + 1] = $0F)) and ((AImage.Bytes[Q] and $F0) = $40) and ((AImage.Bytes[Q + 2] and $C7) = $05) then
      begin
        LAddress := UInt64(Int64(AVa) + (Q - AOffset) + 7 + I32(AImage.Bytes, Q + 3));
        if InSection(AImage, LAddress, LOff, LAvail) and not AImage.IsCode(Cardinal(LAddress - AImage.ImageBase)) then
          AddUnique(AOut, LAddress);
      end;
      // movzx / movsx reg, byte ptr [rip + disp32]: 0F B6 / 0F BE, modrm, disp32 (with or without a prefix in front)
      if (AImage.Bytes[Q] = $0F) and ((AImage.Bytes[Q + 1] = $B6) or (AImage.Bytes[Q + 1] = $BE)) and ((AImage.Bytes[Q + 2] and $C7) = $05) then
      begin
        LAddress := UInt64(Int64(AVa) + (Q - AOffset) + 7 + I32(AImage.Bytes, Q + 3));
        if InSection(AImage, LAddress, LOff, LAvail) and not AImage.IsCode(Cardinal(LAddress - AImage.ImageBase)) then
          AddUnique(AOut, LAddress);
      end;
    end
    else
    begin
      LAddress := Cardinal(I32(AImage.Bytes, Q));
      if (LAddress >= AImage.ImageBase) and InSection(AImage, LAddress, LOff, LAvail) and not AImage.IsCode(Cardinal(LAddress - AImage.ImageBase)) then
        AddUnique(AOut, LAddress);
    end;
    Inc(Q);
    if Length(AOut) > 96 then
      Break;
  end;
end;

// ---- the ways of decrypting

type
  TWay = (wayXorKey, wayXorByte, wayAddByte, waySubByte, wayXorPosition);

// the texts in the order of their addresses without the ones that lie inside the bytes of the text before (the same text loaded at an offset) and without the same text twice
function DropOverlapping(const ATexts: TArray<TDecryptedText>): TArray<TDecryptedText>;
var
  LSorted: TArray<TDecryptedText>;
  I, J: Integer;
  LTemp: TDecryptedText;
  LLast: UInt64;
  LHave: Boolean;
  LDuplicate: Boolean;
begin
  LSorted := Copy(ATexts, 0, Length(ATexts));
  for I := 0 to High(LSorted) - 1 do
    for J := I + 1 to High(LSorted) do
      if LSorted[J].Address < LSorted[I].Address then
      begin
        LTemp := LSorted[I];
        LSorted[I] := LSorted[J];
        LSorted[J] := LTemp;
      end;
  Result := nil;
  LHave := False;
  LLast := 0;
  for I := 0 to High(LSorted) do
  begin
    if LHave and (LSorted[I].Address <= LLast) then
      Continue;
    LDuplicate := False;
    for J := 0 to High(Result) do
      if Result[J].Text = LSorted[I].Text then
      begin
        LDuplicate := True;
        Break;
      end;
    if LDuplicate then
      Continue;
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := LSorted[I];
    LLast := LSorted[I].Address + UInt64(Length(LSorted[I].Text));
    LHave := True;
  end;
end;

// The texts of a way that is wrong are alike: when a key that is itself a readable text (a file name, a word) is applied to other readable texts, what comes out are short words that
// end the same way ("Dvleo", "tvleo", "Bvlef"). Texts of fewer than 4 characters do not count, and a way is dropped when more than half of its texts end in the same two characters.
function KeepRealTexts(const ATexts: TArray<TDecryptedText>): TArray<TDecryptedText>;
var
  I, J, LMost, LSame: Integer;
  LEnding: string;
begin
  Result := nil;
  for I := 0 to High(ATexts) do
    if Length(ATexts[I].Text) >= 4 then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := ATexts[I];
    end;
  LMost := 0;
  for I := 0 to High(Result) do
  begin
    LEnding := Copy(Result[I].Text, Length(Result[I].Text) - 1, 2);
    LSame := 0;
    for J := 0 to High(Result) do
      if Copy(Result[J].Text, Length(Result[J].Text) - 1, 2) = LEnding then
        Inc(LSame);
    if LSame > LMost then
      LMost := LSame;
  end;
  if (Length(Result) >= 6) and (LMost * 2 > Length(Result)) then
    Result := nil;
end;

// how much of the texts is the key itself, in thousandths: the characters that equal the key byte at the same place
function AgreementWithKey(const ATexts: TArray<TDecryptedText>; const AKey: TBytes): Integer;
var
  I, J, LSame, LAll: Integer;
begin
  LSame := 0;
  LAll := 0;
  for I := 0 to High(ATexts) do
    for J := 1 to Length(ATexts[I].Text) do
    begin
      Inc(LAll);
      if Ord(ATexts[I].Text[J]) = AKey[(J - 1) mod Length(AKey)] then
        Inc(LSame);
    end;
  if LAll = 0 then
    Result := 0
  else
    Result := (LSame * 1000) div LAll;
end;

// one text of the blob at AOffset decrypted with a way; AKey: the bytes of the key (XOR with a key) or the one byte; the result is the text (up to a 0 byte)
function DecryptOne(const ABytes: TBytes; const AOffset: Int64; const AWay: TWay; const AKey: TBytes; out AText: string): Boolean;
var
  I: Integer;
  C: Byte;
  LLength: Integer;
  LBuilder: string;
begin
  Result := False;
  AText := '';
  LBuilder := '';
  LLength := Length(AKey);
  for I := 0 to MaxTextLength - 1 do
  begin
    if AOffset + I >= Length(ABytes) then
      Exit;
    C := ABytes[AOffset + I];
    case AWay of
      wayXorKey: C := C xor AKey[I mod LLength];
      wayXorByte: C := C xor AKey[0];
      wayAddByte: C := Byte(C + AKey[0]);
      waySubByte: C := Byte(C - AKey[0]);
      wayXorPosition: C := C xor Byte(AKey[0] + I);
    end;
    if C = 0 then
    begin
      AText := LBuilder;
      Exit(I >= 2);
    end;
    if not ((C >= 32) and (C < 127)) and (C <> 9) and (C <> 10) and (C <> 13) then
      Exit;
    LBuilder := LBuilder + Char(C);
  end;
end;

function KeyHexOf(const AKey: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(AKey) do
    Result := Result + IntToHex(AKey[I], 2);
end;

// the best way for the blobs: the number of texts that become readable, how many blobs were readable before (those do not count)
procedure TryWays(AImage: TDelphiImage; const ABlobs: TAddressList; const AKeyAddresses: TAddressList; var ABest: TStringDecryption; var ABestCount: Integer; var ABestLength: Integer);
var
  LOffsets: TArray<Int64>;
  LPlain: TArray<Boolean>;
  I, K, L, LGood, LLen, LBlobCount: Integer;
  LOff, LAvail: Int64;
  LKey: TBytes;
  LText: string;
  LWay: TWay;
  LKeyAt: UInt64;
  LKeyOff: Int64;

  procedure Score(const AWay: TWay; const AKeyBytes: TBytes; const AKeyAt: UInt64; const ANote: string);
  var
    J: Integer;
    LTexts: TArray<TDecryptedText>;
    LCount, LTotal: Integer;
  begin
    LCount := 0;
    LTotal := 0;
    LTexts := nil;
    for J := 0 to LBlobCount - 1 do
    begin
      if LPlain[J] then
        Continue;
      if DecryptOne(AImage.Bytes, LOffsets[J], AWay, AKeyBytes, LText) and TextLooksReal(LText) then
      begin
        Inc(LCount);
        Inc(LTotal, Length(LText));
        SetLength(LTexts, Length(LTexts) + 1);
        LTexts[High(LTexts)].Address := ABlobs[J];
        LTexts[High(LTexts)].Text := LText;
      end;
    end;
    LTexts := DropOverlapping(LTexts);
    LTexts := KeepRealTexts(LTexts);
    // a key that is a readable text applied to texts that are alike (the strings of the run time of C++: "Unknown exception", "string too long" with a few characters changed) gives
    // texts that are the key again: when the texts agree with the key at a third of the places, nothing was decrypted
    if (AWay = wayXorKey) and (Length(LTexts) >= 6) and (AgreementWithKey(LTexts, AKeyBytes) * 3 > 1000) then
      LTexts := nil;
    LCount := Length(LTexts);
    LTotal := 0;
    for J := 0 to High(LTexts) do
      Inc(LTotal, Length(LTexts[J].Text));
    // the way with more texts wins; with the same number the one that gives longer texts (a wrong key often ends a text early at a 0 byte)
    if (LCount > ABestCount) or ((LCount = ABestCount) and (LCount > 0) and (LTotal > ABestLength)) then
    begin
      ABestCount := LCount;
      ABestLength := LTotal;
      ABest.Scheme := ANote;
      ABest.KeyAt := AKeyAt;
      ABest.KeyHex := KeyHexOf(AKeyBytes);
      ABest.Texts := LTexts;
    end;
  end;

begin
  LBlobCount := Length(ABlobs);
  SetLength(LOffsets, LBlobCount);
  SetLength(LPlain, LBlobCount);
  for I := 0 to LBlobCount - 1 do
  begin
    if not InSection(AImage, ABlobs[I], LOff, LAvail) then
      LOffsets[I] := -1
    else
      LOffsets[I] := LOff;
    // a blob that is readable text already is not encrypted (a routine that gets plain texts is no decryptor); not counted
    LPlain[I] := (LOffsets[I] < 0) or LooksPlain(AImage.Bytes, LOffsets[I]);
  end;
  // XOR with a key of the data
  for K := 0 to High(AKeyAddresses) do
  begin
    LKeyAt := AKeyAddresses[K];
    if not InSection(AImage, LKeyAt, LKeyOff, LAvail) then
      Continue;
    for L := 1 to MaxKeyLength do
    begin
      if LKeyOff + L > Length(AImage.Bytes) then
        Break;
      SetLength(LKey, L);
      Move(AImage.Bytes[LKeyOff], LKey[0], L);
      LGood := 0;
      for I := 0 to LBlobCount - 1 do
        if (not LPlain[I]) and (LOffsets[I] >= 0) then
          Inc(LGood);
      if LGood = 0 then
        Break;
      // all bytes of the key 0: the same as no key
      LWay := wayXorKey;
      LGood := 0;
      for I := 0 to L - 1 do
        if LKey[I] <> 0 then
          Inc(LGood);
      if LGood = 0 then
        Continue;
      Score(LWay, LKey, LKeyAt, 'XOR with a key of ' + IntToStr(L) + ' bytes that repeats');
    end;
  end;
  // one byte
  SetLength(LKey, 1);
  for K := 1 to 255 do
  begin
    // 20 changes only the case of letters: that is no encryption
    if K = $20 then
      Continue;
    LKey[0] := Byte(K);
    Score(wayXorByte, LKey, 0, 'XOR with the byte ' + IntToHex(K, 2));
    Score(wayAddByte, LKey, 0, 'ADD of the byte ' + IntToHex(K, 2));
    Score(waySubByte, LKey, 0, 'SUB of the byte ' + IntToHex(K, 2));
    Score(wayXorPosition, LKey, 0, 'XOR with the byte ' + IntToHex(K, 2) + ' plus the position');
  end;
end;

function SortFindings(const AList: TArray<TStringDecryption>): TArray<TStringDecryption>;
var
  I, J: Integer;
  LTemp: TStringDecryption;
begin
  Result := Copy(AList, 0, Length(AList));
  for I := 0 to High(Result) - 1 do
    for J := I + 1 to High(Result) do
      if Length(Result[J].Texts) > Length(Result[I].Texts) then
      begin
        LTemp := Result[I];
        Result[I] := Result[J];
        Result[J] := LTemp;
      end;
end;

function FindDecryptedStrings(AImage: TDelphiImage): TArray<TStringDecryption>;
var
  LIs64: Boolean;
  LSection, LCount, I, J, LBestCount: Integer;
  LFrom, LTo, Q, LRoutineOff, LAvail: Int64;
  LVaFrom, LTarget: UInt64;
  LCounts: TArray<TCallCount>;
  LTable: TDictionary<UInt64, Integer>;
  LPair: TPair<UInt64, Integer>;
  LKey: UInt64;
  LTargets: TArray<TCallCount>;
  LBlobs, LKeys: TAddressList;
  LBest: TStringDecryption;
  LBestLength: Integer;
  LFound: TArray<TStringDecryption>;

  procedure CountCall(const ATo: UInt64);
  var
    LNumber: Integer;
  begin
    if LTable.TryGetValue(ATo, LNumber) then
      LTable[ATo] := LNumber + 1
    else
      LTable.Add(ATo, 1);
  end;

begin
  Result := nil;
  if (AImage = nil) or (AImage.Container <> dcPE) or (Length(AImage.Bytes) = 0) then
    Exit;
  LIs64 := AImage.Width = 8;
  // 1. the calls (E8 rel32) in the code sections and how often each target is called
  LCounts := nil;
  LTable := TDictionary<UInt64, Integer>.Create;
  try
  for LSection := 0 to AImage.SectionCount - 1 do
    if CodeRange(AImage, LSection, LFrom, LTo, LVaFrom) then
    begin
      Q := LFrom;
      while Q + 5 <= LTo do
      begin
        if AImage.Bytes[Q] = $E8 then
        begin
          LTarget := UInt64(Int64(LVaFrom) + (Q - LFrom) + 5 + I32(AImage.Bytes, Q + 1));
          if (LTarget >= LVaFrom) and (LTarget < LVaFrom + UInt64(LTo - LFrom)) then
            CountCall(LTarget);
        end;
        Inc(Q);
      end;
    end;
  for LPair in LTable do
    if LPair.Value >= MinCallSites then
    begin
      SetLength(LCounts, Length(LCounts) + 1);
      LCounts[High(LCounts)].Target := LPair.Key;
      LCounts[High(LCounts)].Count := LPair.Value;
    end;
  finally
    LTable.Free;
  end;
  // 2. the targets called at least MinCallSites times, the most called first
  LTargets := nil;
  for I := 0 to High(LCounts) do
    if LCounts[I].Count >= MinCallSites then
    begin
      SetLength(LTargets, Length(LTargets) + 1);
      LTargets[High(LTargets)] := LCounts[I];
    end;
  for I := 0 to High(LTargets) - 1 do
    for J := I + 1 to High(LTargets) do
      if LTargets[J].Count > LTargets[I].Count then
      begin
        LBest.Routine := LTargets[I].Target;
        LCount := LTargets[I].Count;
        LTargets[I] := LTargets[J];
        LTargets[J].Target := LBest.Routine;
        LTargets[J].Count := LCount;
      end;
  if Length(LTargets) > MaxRoutines * 4 then
    SetLength(LTargets, MaxRoutines * 4);
  // 3. for every such routine: the addresses that are loaded in front of its calls, the addresses it loads itself, the ways
  for I := 0 to High(LTargets) do
  begin
    LBlobs := nil;
    for LSection := 0 to AImage.SectionCount - 1 do
      if CodeRange(AImage, LSection, LFrom, LTo, LVaFrom) then
      begin
        Q := LFrom;
        while Q + 5 <= LTo do
        begin
          if AImage.Bytes[Q] = $E8 then
          begin
            LKey := UInt64(Int64(LVaFrom) + (Q - LFrom) + 5 + I32(AImage.Bytes, Q + 1));
            if LKey = LTargets[I].Target then
              LoadedAddresses(AImage, LFrom, Q, LVaFrom, LIs64, LBlobs);
          end;
          Inc(Q);
          if Length(LBlobs) > MaxBlobs then
            Break;
        end;
      end;
    if Length(LBlobs) < 8 then
      Continue;
    LKeys := nil;
    if InSection(AImage, LTargets[I].Target, LRoutineOff, LAvail) then
      RoutineAddresses(AImage, LRoutineOff, LTargets[I].Target, LIs64, LKeys);
    LBest := Default(TStringDecryption);
    LBestCount := 0;
    LBestLength := 0;
    TryWays(AImage, LBlobs, LKeys, LBest, LBestCount, LBestLength);
    // believed: at least 8 texts and at least a fifth of the addresses (the others are not texts, or other data that is loaded before the call). A key of 1 to 3 bytes (also one
    // byte) can give readable text by chance more easily: 12 texts and two fifths of the addresses.
    if (LBestCount >= 8) and (LBestCount * 5 >= Length(LBlobs)) and ((Length(LBest.KeyHex) > 6) or ((LBestCount >= 12) and (LBestCount * 5 >= Length(LBlobs) * 2))) then
    begin
      LBest.Routine := LTargets[I].Target;
      LBest.CallSites := LTargets[I].Count;
      LBest.Candidates := Length(LBlobs);
      SetLength(LFound, Length(LFound) + 1);
      LFound[High(LFound)] := LBest;
      if Length(LFound) >= MaxRoutines then
        Break;
    end;
  end;
  Result := SortFindings(LFound);
end;

function DecryptedStringsText(const AFindings: TArray<TStringDecryption>): string;
var
  I, J: Integer;
  LBuilder: TStringBuilder;
begin
  LBuilder := TStringBuilder.Create;
  try
    LBuilder.AppendLine('# Texts that the program keeps encrypted, decrypted from the bytes of the file (nothing was run). A routine that is called from many places gets the address of an');
    LBuilder.AppendLine('# encrypted text each time; the way of decrypting was found by trying: it is believed when most of the texts become readable and were not readable before.');
    LBuilder.AppendLine('# Not found: RC4, AES, keys that the code makes, stack strings. A text that is here is a text that the program holds; it is not proof that it uses it.');
    for I := 0 to High(AFindings) do
    begin
      LBuilder.AppendLine;
      LBuilder.AppendLine('## The routine at 0x' + IntToHex(AFindings[I].Routine, 1) + ' (' + IntToStr(AFindings[I].CallSites) + ' calls): ' + AFindings[I].Scheme);
      if AFindings[I].KeyAt <> 0 then
        LBuilder.AppendLine('key at 0x' + IntToHex(AFindings[I].KeyAt, 1) + ': ' + AFindings[I].KeyHex)
      else
        LBuilder.AppendLine('key: ' + AFindings[I].KeyHex);
      LBuilder.AppendLine(IntToStr(Length(AFindings[I].Texts)) + ' texts of ' + IntToStr(AFindings[I].Candidates) + ' addresses that were loaded before the calls:');
      for J := 0 to High(AFindings[I].Texts) do
        LBuilder.AppendLine('0x' + IntToHex(AFindings[I].Texts[J].Address, 1) + #9 + StringReplace(StringReplace(AFindings[I].Texts[J].Text, #13, '\r', [rfReplaceAll]), #10, '\n', [rfReplaceAll]));
    end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

end.
