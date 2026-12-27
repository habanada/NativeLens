// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Nsis;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The header of an NSIS installer (Nullsoft Scriptable Install System), read from the bytes of the file; nothing is run and nothing is written to the disk.
//
// An NSIS installer carries its script in the header behind the "first header" (DEADBEEF NullsoftInst): the header lists the commands of the script as a table of
// entries and a table of texts (names of files, registry keys, plugin calls such as System::Call, download addresses, command lines). The header is compressed
// (LZMA, zlib or bzip2) and is the first block of the data. Here the header is unpacked and its texts are read; the table of entries is not decoded (it changes with
// every version of NSIS), so the commands are not given in order, only the texts that they use.
//
// Read: LZMA (first byte 5D), zlib (raw deflate), bzip2 (the variant of NSIS, first byte 31), not compressed, and the solid forms. The files that the installer carries (the
// data blocks behind the header) are not unpacked.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  // a file that the script of the installer writes (EXTRACTFILE): the name as the script has it (codes of NSIS as $V and so on) and where its data lies
  TNsisFile = record
    Name: string;
    DataOffset: Cardinal;
  end;

  // a file taken out of the installer
  TNsisFileData = record
    Name: string;
    Data: TBytes;
  end;

  TNsisInfo = record
    Found: Boolean;              // the first header was found
    Offset: Int64;               // where the first header (DEADBEEF) is in the file
    Flags: Cardinal;
    HeaderSize: Cardinal;        // the size of the header when it is unpacked (from the first header)
    ArchiveSize: Cardinal;       // the size of all that follows (from the first header)
    Method: string;              // 'LZMA', 'LZMA (solid)', 'zlib', 'bzip2', 'none'
    Unicode: Boolean;            // the texts are UTF-16 (NSIS 3 Unicode), else one byte per character
    Header: TBytes;              // the unpacked header; empty when it could not be unpacked
    Texts: TArray<string>;       // the texts of the header (at least 4 characters), each once, in the order of the header
    Note: string;                // why the header could not be read, or what is not done
    DataStart: Int64;            // where the data of the files starts in the file (not solid), else 0
    SolidAt: Int64;              // solid archive: where its stream starts in the file, else -1
    Files: TArray<TNsisFile>;    // the files of the script, each data offset once
  end;

// True when the first header of an NSIS installer is in the bytes. The header is unpacked and its texts read when that is possible (Note says it when not).
function NsisRead(const AData: TBytes; out AInfo: TNsisInfo): Boolean;

// The programs and scripts that the installer carries (MZ files and .bat .cmd .ps1 .vbs .js ...), unpacked in memory; nothing is written and nothing is run. AMaxBytes
// limits what is taken together. ANote says how many files there were and what was left. False when no file could be taken.
function NsisExtract(const AData: TBytes; const AInfo: TNsisInfo; const AMaxBytes: Int64; out AFiles: TArray<TNsisFileData>; out ANote: string): Boolean;

// A name of a file of the script as a name of a file for the disk: only the part behind the last backslash or slash, letters, digits and . _ - + ( ) and space, at most 80
// characters, never empty and never starting with a dot
function NsisSafeFileName(const AName: string): string;

// The facts, the texts that matter (addresses, files, plugin calls, commands, registry) and all texts, as a readable text
function NsisReportText(const AInfo: TNsisInfo): string;

implementation

uses
  {$IFDEF FPC}Classes, zstream, Generics.Collections{$ELSE}System.Classes, System.ZLib, System.Generics.Collections{$ENDIF},
  NativeLens.Delphi.StaticUnpack;

const
  FirstHeader: array[0..15] of Byte = ($EF, $BE, $AD, $DE, Ord('N'), Ord('u'), Ord('l'), Ord('l'), Ord('s'), Ord('o'), Ord('f'), Ord('t'), Ord('I'), Ord('n'), Ord('s'), Ord('t'));
  MaxTexts = 6000;
  MaxTextLength = 400;
  MaxHeaderBytes = 64 * 1024 * 1024;

function MinOf(const A, B: Integer): Integer;
begin
  if A < B then
    Result := A
  else
    Result := B;
end;

function IfThenStr(const ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then
    Result := AYes
  else
    Result := ANo;
end;

function U32At(const AData: TBytes; const AAt: Int64): Cardinal;
begin
  Result := Cardinal(AData[AAt]) or (Cardinal(AData[AAt + 1]) shl 8) or (Cardinal(AData[AAt + 2]) shl 16) or (Cardinal(AData[AAt + 3]) shl 24);
end;

// The first header of an installer, not a copy of its signature (a program that reads NSIS installers, like 7z.dll, has the 16 bytes as a constant): behind the signature
// are the size of the header and the size of all that follows, and what follows must fit in the file.
function FindFirstHeader(const AData: TBytes): Int64;
var
  I: Int64;
  J: Integer;
  LHeader, LFollowing: Cardinal;
begin
  Result := -1;
  I := 4;
  while I + 24 <= Length(AData) do
  begin
    if AData[I] = FirstHeader[0] then
    begin
      J := 1;
      while (J < Length(FirstHeader)) and (AData[I + J] = FirstHeader[J]) do
        Inc(J);
      if J = Length(FirstHeader) then
      begin
        LHeader := U32At(AData, I + 16);
        LFollowing := U32At(AData, I + 20);
        if (LHeader > 0) and (LHeader <= MaxHeaderBytes) and (Int64(LFollowing) >= 4) and (Int64(LFollowing) <= Length(AData) - (I - 4)) then
          Exit(I);
      end;
    end;
    Inc(I);
  end;
end;

// raw deflate (zlib without its header) of AData[AFrom .. AFrom + ACount - 1], at most ALimit bytes
function InflateRaw(const AData: TBytes; const AFrom, ACount: Int64; const ALimit: Integer; out AOut: TBytes): Boolean;
var
  LSource: TMemoryStream;
  LStream: TStream;
  LBuffer: TBytes;
  LRead, LTotal: Integer;
begin
  Result := False;
  AOut := nil;
  LTotal := 0;
  LSource := TMemoryStream.Create;
  try
    LSource.WriteBuffer(AData[AFrom], ACount);
    LSource.Position := 0;
    try
      {$IFDEF FPC}
      LStream := TDecompressionStream.Create(LSource, True);
      {$ELSE}
      LStream := TZDecompressionStream.Create(LSource, -15);
      {$ENDIF}
      try
        SetLength(LBuffer, ALimit);
        LTotal := 0;
        repeat
          LRead := LStream.Read(LBuffer[LTotal], ALimit - LTotal);
          Inc(LTotal, LRead);
        until (LRead <= 0) or (LTotal >= ALimit);
        SetLength(LBuffer, LTotal);
        AOut := LBuffer;
        Result := LTotal > 0;
      finally
        LStream.Free;
      end;
    except
      on Exception do
        Result := LTotal > 0;
    end;
  finally
    LSource.Free;
  end;
end;

function LzmaBlock(const AData: TBytes; const AFrom, ACount: Int64; const ALimit: Integer; out AOut: TBytes): Boolean;
var
  LProps, LLc, LLp, LPb, LConsumed, LDone: Integer;
begin
  Result := False;
  AOut := nil;
  if ACount < 6 then
    Exit;
  // the first byte holds lc, lp and pb; four bytes of the size of the dictionary follow; then the stream
  LProps := AData[AFrom];
  if LProps >= 9 * 5 * 5 then
    Exit;
  LLc := LProps mod 9;
  LProps := LProps div 9;
  LLp := LProps mod 5;
  LPb := LProps div 5;
  LDone := LzmaDecodeRaw(AData, Integer(AFrom + 5), Integer(ACount - 5), LLc, LLp, LPb, ALimit, AOut, LConsumed);
  Result := LDone > 0;
  if Result then
    SetLength(AOut, LDone);
end;

// ---- bzip2 as NSIS writes it: bit stream; per block the byte 31, the position of the original in 24 bits (origPtr), then the parts of bzip2 (map of the used bytes,
// selectors, Huffman tables, symbols); no magic numbers, no checksums, no bit "randomised"; the byte 17 ends the stream. Checked against an installer made with zlib
// and one made with bzip2 from the same script (header of 4289 bytes: 5 bytes differ, the places of the data blocks).

type
  TBitReader = record
    Data: TBytes;
    Bit: Int64;          // the next bit
    LastBit: Int64;      // behind the last bit
    Failed: Boolean;
  end;

function GetBits(var AReader: TBitReader; const ACount: Integer): Cardinal;
var
  I: Integer;
  LByte: Byte;
begin
  Result := 0;
  for I := 1 to ACount do
  begin
    if AReader.Bit >= AReader.LastBit then
    begin
      AReader.Failed := True;
      Exit;
    end;
    LByte := AReader.Data[AReader.Bit shr 3];
    Result := (Result shl 1) or ((LByte shr (7 - Integer(AReader.Bit and 7))) and 1);
    Inc(AReader.Bit);
  end;
end;

const
  BzMaxBlock = 900000;
  BzMaxCodeLength = 20;

// One block (the byte 31 is read already). Appends the bytes to AOut (AUsed: bytes in it). False: damaged data.
function BzBlock(var AReader: TBitReader; var AOut: TBytes; var AUsed: Integer; const ALimit: Integer): Boolean;
var
  LOrig, LUsed16, LMask: Cardinal;
  LInUse: array[0..255] of Byte;
  LNInUse, LAlpha, LGroups, LSelectors, I, J, K, LCode, LLength: Integer;
  LSelMtf, LSel: TArray<Byte>;
  LPos: array[0..5] of Byte;
  LLens: array[0..5, 0..257] of Byte;
  LMin, LMax: array[0..5] of Integer;
  LLimit, LBase: array[0..5, 0..BzMaxCodeLength + 1] of Integer;
  LPermSym: array[0..5, 0..257] of Integer;
  LMtf: array[0..255] of Byte;
  LBlock: TBytes;
  LCount, LRun, LRunBit, LGroupIndex, LLeft, LSymbol, LTable, LValue, LZn, LVec: Integer;
  LCounts, LStart: array[0..256] of Integer;
  LTT: TArray<Integer>;
  LP: Integer;
  LByte, LLast: Integer;
  LSame: Integer;
  LEob: Integer;
  LFill: Integer;
  LTemp: Byte;
begin
  Result := False;
  LOrig := GetBits(AReader, 24);
  LUsed16 := GetBits(AReader, 16);
  LNInUse := 0;
  for I := 0 to 15 do
    if (LUsed16 and (Cardinal($8000) shr I)) <> 0 then
    begin
      LMask := GetBits(AReader, 16);
      for J := 0 to 15 do
        if (LMask and (Cardinal($8000) shr J)) <> 0 then
        begin
          LInUse[LNInUse] := I * 16 + J;
          Inc(LNInUse);
        end;
    end;
  if AReader.Failed or (LNInUse = 0) then
    Exit;
  LAlpha := LNInUse + 2;
  LEob := LNInUse + 1;
  LGroups := GetBits(AReader, 3);
  LSelectors := GetBits(AReader, 15);
  if AReader.Failed or (LGroups < 2) or (LGroups > 6) or (LSelectors < 1) then
    Exit;
  SetLength(LSelMtf, LSelectors);
  for I := 0 to LSelectors - 1 do
  begin
    J := 0;
    while GetBits(AReader, 1) = 1 do
    begin
      Inc(J);
      if (J >= LGroups) or AReader.Failed then
        Exit;
    end;
    if AReader.Failed then
      Exit;
    LSelMtf[I] := J;
  end;
  for I := 0 to LGroups - 1 do
    LPos[I] := I;
  SetLength(LSel, LSelectors);
  for I := 0 to LSelectors - 1 do
  begin
    J := LSelMtf[I];
    LTemp := LPos[J];
    while J > 0 do
    begin
      LPos[J] := LPos[J - 1];
      Dec(J);
    end;
    LPos[0] := LTemp;
    LSel[I] := LTemp;
  end;
  // the lengths of the codes (delta coded)
  for I := 0 to LGroups - 1 do
  begin
    LLength := GetBits(AReader, 5);
    for J := 0 to LAlpha - 1 do
    begin
      while True do
      begin
        if AReader.Failed or (LLength < 1) or (LLength > BzMaxCodeLength) then
          Exit;
        if GetBits(AReader, 1) = 0 then
          Break;
        if GetBits(AReader, 1) = 0 then
          Inc(LLength)
        else
          Dec(LLength);
      end;
      LLens[I, J] := LLength;
    end;
  end;
  // decoding tables of canonical codes
  for I := 0 to LGroups - 1 do
  begin
    LMin[I] := 32;
    LMax[I] := 0;
    for J := 0 to LAlpha - 1 do
    begin
      if LLens[I, J] > LMax[I] then
        LMax[I] := LLens[I, J];
      if LLens[I, J] < LMin[I] then
        LMin[I] := LLens[I, J];
    end;
    K := 0;
    for J := LMin[I] to LMax[I] do
      for LCode := 0 to LAlpha - 1 do
        if LLens[I, LCode] = J then
        begin
          LPermSym[I, K] := LCode;
          Inc(K);
        end;
    for J := 0 to BzMaxCodeLength + 1 do
    begin
      LBase[I, J] := 0;
      LLimit[I, J] := 0;
    end;
    for J := 0 to LAlpha - 1 do
      Inc(LBase[I, LLens[I, J] + 1]);
    for J := 1 to BzMaxCodeLength + 1 do
      Inc(LBase[I, J], LBase[I, J - 1]);
    LValue := 0;
    for J := LMin[I] to LMax[I] do
    begin
      Inc(LValue, LBase[I, J + 1] - LBase[I, J]);
      LLimit[I, J] := LValue - 1;
      LValue := LValue shl 1;
    end;
    for J := LMin[I] + 1 to LMax[I] do
      LBase[I, J] := ((LLimit[I, J - 1] + 1) shl 1) - LBase[I, J];
  end;
  // the symbols: runs of the first byte (RUNA, RUNB), moves to the front, the end of the block
  for I := 0 to LNInUse - 1 do
    LMtf[I] := I;
  SetLength(LBlock, BzMaxBlock);
  LCount := 0;
  LRun := 0;
  LRunBit := 1;
  LGroupIndex := 0;
  LLeft := 0;
  LTable := 0;
  for I := 0 to 256 do
    LCounts[I] := 0;
  while True do
  begin
    if LLeft = 0 then
    begin
      if LGroupIndex >= LSelectors then
        Exit;
      LTable := LSel[LGroupIndex];
      Inc(LGroupIndex);
      LLeft := 50;
    end;
    Dec(LLeft);
    LZn := LMin[LTable];
    LVec := GetBits(AReader, LZn);
    while LVec > LLimit[LTable, LZn] do
    begin
      Inc(LZn);
      if (LZn > LMax[LTable]) or AReader.Failed then
        Exit;
      LVec := (LVec shl 1) or Integer(GetBits(AReader, 1));
    end;
    if AReader.Failed then
      Exit;
    K := LVec - LBase[LTable, LZn];
    if (K < 0) or (K >= LAlpha) then
      Exit;
    LSymbol := LPermSym[LTable, K];
    if LSymbol <= 1 then
    begin
      Inc(LRun, LRunBit shl LSymbol);
      LRunBit := LRunBit shl 1;
      if LRun > BzMaxBlock then
        Exit;
      Continue;
    end;
    if LRun > 0 then
    begin
      if LCount + LRun > BzMaxBlock then
        Exit;
      LByte := LInUse[LMtf[0]];
      for I := 1 to LRun do
      begin
        LBlock[LCount] := LByte;
        Inc(LCount);
      end;
      Inc(LCounts[LByte], LRun);
      LRun := 0;
      LRunBit := 1;
    end;
    if LSymbol = LEob then
      Break;
    if LCount >= BzMaxBlock then
      Exit;
    J := LSymbol - 1;
    LTemp := LMtf[J];
    while J > 0 do
    begin
      LMtf[J] := LMtf[J - 1];
      Dec(J);
    end;
    LMtf[0] := LTemp;
    LByte := LInUse[LTemp];
    LBlock[LCount] := LByte;
    Inc(LCount);
    Inc(LCounts[LByte]);
  end;
  if (LCount = 0) or (LOrig >= Cardinal(LCount)) then
    Exit;
  // the original order (inverse Burrows-Wheeler transform)
  LFill := 0;
  for I := 0 to 255 do
  begin
    LStart[I] := LFill;
    Inc(LFill, LCounts[I]);
  end;
  SetLength(LTT, LCount);
  for I := 0 to LCount - 1 do
  begin
    LTT[LStart[LBlock[I]]] := I;
    Inc(LStart[LBlock[I]]);
  end;
  // and the run length coding of the start: four equal bytes are followed by the number of more of them
  LP := LTT[LOrig];
  LSame := 0;
  LLast := -1;
  for I := 1 to LCount do
  begin
    LByte := LBlock[LP];
    LP := LTT[LP];
    if LSame = 4 then
    begin
      for J := 1 to LByte do
        if AUsed < ALimit then
        begin
          AOut[AUsed] := LLast;
          Inc(AUsed);
        end;
      LSame := 0;
      LLast := -1;
      Continue;
    end;
    if LByte = LLast then
      Inc(LSame)
    else
    begin
      LSame := 1;
      LLast := LByte;
    end;
    if AUsed < ALimit then
    begin
      AOut[AUsed] := LByte;
      Inc(AUsed);
    end;
  end;
  Result := True;
end;

// the whole stream: blocks until the byte 17 or until ALimit bytes are there. False if not even one block could be read.
function BzNsis(const AData: TBytes; const AFrom, ACount: Int64; const ALimit: Integer; out AOut: TBytes): Boolean;
var
  LReader: TBitReader;
  LMarker: Cardinal;
  LUsed: Integer;
begin
  Result := False;
  AOut := nil;
  if (ACount < 8) or (ALimit <= 0) then
    Exit;
  LReader.Data := AData;
  LReader.Bit := AFrom * 8;
  LReader.LastBit := (AFrom + ACount) * 8;
  LReader.Failed := False;
  SetLength(AOut, ALimit);
  LUsed := 0;
  while (LUsed < ALimit) and not LReader.Failed do
  begin
    LMarker := GetBits(LReader, 8);
    if LReader.Failed or (LMarker <> $31) then
      Break;
    if not BzBlock(LReader, AOut, LUsed, ALimit) then
      Break;
    Result := True;
  end;
  SetLength(AOut, LUsed);
  Result := Result and (LUsed > 0);
end;

// the texts of one byte per character (printable ASCII, at least 4)
function AsciiTexts(const AHeader: TBytes): TArray<string>;
var
  I, J, LStart: Integer;
  LText: string;
begin
  Result := nil;
  I := 0;
  while I < Length(AHeader) do
  begin
    LStart := I;
    while (I < Length(AHeader)) and (AHeader[I] >= $20) and (AHeader[I] < $7F) do
      Inc(I);
    if (I - LStart >= 4) and (Length(Result) < MaxTexts) then
    begin
      SetLength(LText, MinOf(I - LStart, MaxTextLength));
      for J := 1 to Length(LText) do
        LText[J] := Char(AHeader[LStart + J - 1]);
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := LText;
    end;
    Inc(I);
  end;
end;

// the texts in UTF-16 (a character is a byte of 20..7E, or a line break, and a zero byte; at least 4); AParity: the texts begin at an even (0) or an odd (1) place
function WideTexts(const AHeader: TBytes; const AParity: Integer): TArray<string>;
var
  I, J, LCount, LStart: Integer;
  LText: string;
begin
  Result := nil;
  I := AParity;
  while I + 1 < Length(AHeader) do
  begin
    LStart := I;
    LCount := 0;
    while (I + 1 < Length(AHeader)) and (AHeader[I + 1] = 0) and (((AHeader[I] >= $20) and (AHeader[I] < $7F)) or (AHeader[I] = 10) or (AHeader[I] = 13)) do
    begin
      Inc(LCount);
      Inc(I, 2);
    end;
    if (LCount >= 4) and (Length(Result) < MaxTexts) then
    begin
      SetLength(LText, MinOf(LCount, MaxTextLength));
      for J := 1 to Length(LText) do
        LText[J] := Char(AHeader[LStart + 2 * (J - 1)]);
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := LText;
    end;
    if LCount = 0 then
      Inc(I, 2);
  end;
end;

function TotalLength(const AList: TArray<string>): Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(AList) do
    Inc(Result, Length(AList[I]));
end;

procedure CollectTexts(var AInfo: TNsisInfo);
var
  LSeen: TDictionary<string, Boolean>;
  LList, LAscii, LEven, LOdd: TArray<string>;
  I: Integer;
begin
  LAscii := AsciiTexts(AInfo.Header);
  LEven := WideTexts(AInfo.Header, 0);
  LOdd := WideTexts(AInfo.Header, 1);
  if TotalLength(LOdd) > TotalLength(LEven) then
    LEven := LOdd;
  // the characters of NSIS 3 Unicode are two bytes; the other versions have one byte. The kind with more text is the one of the installer.
  AInfo.Unicode := TotalLength(LEven) > TotalLength(LAscii);
  if AInfo.Unicode then
    LList := LEven
  else
    LList := LAscii;
  LSeen := TDictionary<string, Boolean>.Create;
  try
    AInfo.Texts := nil;
    for I := 0 to High(LList) do
      if not LSeen.ContainsKey(LList[I]) then
      begin
        LSeen.Add(LList[I], True);
        SetLength(AInfo.Texts, Length(AInfo.Texts) + 1);
        AInfo.Texts[High(AInfo.Texts)] := LList[I];
      end;
  finally
    LSeen.Free;
  end;
end;

// ---- the files of the installer. The header has a table of entries (7 integers each: the opcode and 6 parameters) and a table of texts. The opcode 20 is "extract a
// file": parameter 2 is the name (an offset in the table of texts: bytes, or characters in Unicode NSIS), parameter 3 is where the data of the file lies (in the data
// area behind the header, or in the stream of a solid archive behind the header). The data item is the size of the data (the top bit says: compressed) and the data
// (LZMA, zlib or bzip2; in a solid archive it is not compressed again). The same file is in the table several times when several branches of the script write it:
// every data offset is taken once. Checked: all 25 programs of a real installer were byte for byte the files that 7-Zip extracts.

const
  NsisBlockEntries = 2;
  NsisBlockStrings = 3;
  NsisEntrySize = 28;
  NsisOpExtractFile = 20;
  MaxNsisEntries = 200000;
  MaxItemBytes = 1 shl 30;

function I32At(const AData: TBytes; const AAt: Int64): Integer;
begin
  Result := Integer(U32At(AData, AAt));
end;

// the text at an offset of the table of texts; the codes of NSIS (1 language, 2 shell folder, 3 variable, 4 skip) are written as $L $S $V $K and their argument is left out
function NsisTextAt(const AInfo: TNsisInfo; const ATableAt: Int64; const AOffset: Integer): string;
var
  LAt: Int64;
  LCode: Cardinal;
  LStep: Integer;
begin
  Result := '';
  if AInfo.Unicode then
    LStep := 2
  else
    LStep := 1;
  LAt := ATableAt + Int64(AOffset) * LStep;
  while (LAt >= 0) and (LAt + LStep <= Length(AInfo.Header)) and (Length(Result) < MaxTextLength) do
  begin
    if AInfo.Unicode then
      LCode := Cardinal(AInfo.Header[LAt]) or (Cardinal(AInfo.Header[LAt + 1]) shl 8)
    else
      LCode := AInfo.Header[LAt];
    if LCode = 0 then
      Break;
    Inc(LAt, LStep);
    if LCode <= 4 then
    begin
      Result := Result + '$' + 'LSVK'[LCode];
      // the argument: one character in Unicode, two bytes otherwise
      if AInfo.Unicode then
        Inc(LAt, 2)
      else
        Inc(LAt, 2);
    end
    else if LCode < $10000 then
      Result := Result + Char(LCode);
  end;
end;

procedure ReadFileTable(var AInfo: TNsisInfo);
var
  LEntriesAt, LEntryCount, LStringsAt: Int64;
  I, J: Integer;
  LAt: Int64;
  LOffset: Cardinal;
  LName: string;
  LSeen: TDictionary<Cardinal, Boolean>;
begin
  AInfo.Files := nil;
  if Length(AInfo.Header) < 4 + 8 * 8 then
    Exit;
  LEntriesAt := U32At(AInfo.Header, 4 + 8 * NsisBlockEntries);
  LEntryCount := U32At(AInfo.Header, 4 + 8 * NsisBlockEntries + 4);
  LStringsAt := U32At(AInfo.Header, 4 + 8 * NsisBlockStrings);
  if (LEntryCount = 0) or (LEntryCount > MaxNsisEntries) or (LEntriesAt + LEntryCount * NsisEntrySize > Length(AInfo.Header)) or (LStringsAt >= Length(AInfo.Header)) then
    Exit;
  LSeen := TDictionary<Cardinal, Boolean>.Create;
  try
    for I := 0 to Integer(LEntryCount) - 1 do
    begin
      LAt := LEntriesAt + Int64(I) * NsisEntrySize;
      if I32At(AInfo.Header, LAt) <> NsisOpExtractFile then
        Continue;
      LOffset := U32At(AInfo.Header, LAt + 4 * 3);
      if LSeen.ContainsKey(LOffset) then
        Continue;
      LSeen.Add(LOffset, True);
      LName := NsisTextAt(AInfo, LStringsAt, I32At(AInfo.Header, LAt + 4 * 2));
      J := Length(AInfo.Files);
      SetLength(AInfo.Files, J + 1);
      AInfo.Files[J].Name := LName;
      AInfo.Files[J].DataOffset := LOffset;
    end;
  finally
    LSeen.Free;
  end;
end;

// one method of compression and a growing buffer: the data items do not say how big the file is
function GrowDecode(const AData: TBytes; const AFrom, ACount: Int64; const AMode: Integer; const AStartLimit: Int64; out AOut: TBytes): Boolean;
var
  LLimit: Int64;
  LOk: Boolean;
begin
  Result := False;
  LLimit := AStartLimit;
  if LLimit < 65536 then
    LLimit := 65536;
  repeat
    if LLimit > MaxItemBytes then
      LLimit := MaxItemBytes;
    case AMode of
      0: LOk := LzmaBlock(AData, AFrom, ACount, Integer(LLimit), AOut);
      1: LOk := InflateRaw(AData, AFrom, ACount, Integer(LLimit), AOut);
    else
      LOk := BzNsis(AData, AFrom, ACount, Integer(LLimit), AOut);
    end;
    if not LOk then
      Exit;
    // shorter than the limit: the stream was done. Else the limit was too small.
    if (Int64(Length(AOut)) < LLimit) or (LLimit >= MaxItemBytes) then
      Exit(True);
    LLimit := LLimit * 2;
  until False;
end;

// the data of one item at AAt in AStream: the size, then the data (compressed when the top bit of the size is set)
function ReadItem(const AStream: TBytes; const AAt: Int64; const ASolid: Boolean; out AOut: TBytes): Boolean;
var
  LWord: Cardinal;
  LSize: Int64;
  LMode: Integer;
begin
  Result := False;
  AOut := nil;
  if (AAt < 0) or (AAt + 4 > Length(AStream)) then
    Exit;
  LWord := U32At(AStream, AAt);
  LSize := LWord and $7FFFFFFF;
  if AAt + 4 + LSize > Length(AStream) then
    Exit;
  if (LWord and $80000000) = 0 then
  begin
    // not compressed (always so in a solid archive)
    SetLength(AOut, LSize);
    if LSize > 0 then
      Move(AStream[AAt + 4], AOut[0], LSize);
    Exit(True);
  end;
  if ASolid or (LSize < 2) then
    Exit;
  if AStream[AAt + 4] = $5D then
    LMode := 0
  else if (AStream[AAt + 4] = $31) and (AStream[AAt + 5] < 14) then
    LMode := 2
  else
    LMode := 1;
  Result := GrowDecode(AStream, AAt + 4, LSize, LMode, LSize * 6, AOut);
end;

function IsScriptName(const AName: string): Boolean;
var
  LExt: string;
begin
  LExt := LowerCase(ExtractFileExt(AName));
  Result := (LExt = '.bat') or (LExt = '.cmd') or (LExt = '.ps1') or (LExt = '.vbs') or (LExt = '.vbe') or (LExt = '.js') or (LExt = '.jse') or (LExt = '.hta') or (LExt = '.wsf');
end;

function NsisSafeFileName(const AName: string): string;
var
  I, LFrom: Integer;
  LChar: Char;
begin
  LFrom := 1;
  for I := 1 to Length(AName) do
    if (AName[I] = Char(92)) or (AName[I] = '/') then
      LFrom := I + 1;
  Result := '';
  for I := LFrom to Length(AName) do
  begin
    LChar := AName[I];
    if CharInSet(LChar, ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-', '+', '(', ')', ' ']) then
      Result := Result + LChar
    else
      Result := Result + '_';
    if Length(Result) >= 80 then
      Break;
  end;
  while (Result <> '') and (Result[1] = '.') do
    Delete(Result, 1, 1);
  Result := Trim(Result);
  if Result = '' then
    Result := 'file';
end;

function NsisExtract(const AData: TBytes; const AInfo: TNsisInfo; const AMaxBytes: Int64; out AFiles: TArray<TNsisFileData>; out ANote: string): Boolean;
var
  LStream: TBytes;
  LSolid: Boolean;
  LBase: Int64;
  I, LFailed, LSkipped, LMode: Integer;
  LItem: TBytes;
  LTotal: Int64;
  LName: string;
  LCut: Integer;
begin
  Result := False;
  AFiles := nil;
  ANote := '';
  if (not AInfo.Found) or (Length(AInfo.Header) = 0) then
  begin
    ANote := 'the header of the installer was not read';
    Exit;
  end;
  if Length(AInfo.Files) = 0 then
  begin
    ANote := 'the table of the header lists no files (the opcode of the entries may differ in this version of NSIS)';
    Exit;
  end;
  LSolid := AInfo.SolidAt >= 0;
  if LSolid then
  begin
    // the whole archive after the first header is one stream: unpack it (the size is not known: the buffer grows)
    if Pos('bzip2', AInfo.Method) > 0 then
      LMode := 2
    else
      LMode := 0;
    if not GrowDecode(AData, AInfo.SolidAt, Length(AData) - AInfo.SolidAt, LMode, (Int64(Length(AData)) - AInfo.SolidAt) * 4, LStream) then
    begin
      ANote := 'the solid archive could not be unpacked';
      Exit;
    end;
    LBase := 4 + Int64(Length(AInfo.Header));
  end
  else
  begin
    if AInfo.DataStart <= 0 then
    begin
      ANote := 'the place of the data is not known';
      Exit;
    end;
    LStream := AData;
    LBase := AInfo.DataStart;
  end;
  LFailed := 0;
  LSkipped := 0;
  LTotal := 0;
  for I := 0 to High(AInfo.Files) do
  begin
    if not ReadItem(LStream, LBase + AInfo.Files[I].DataOffset, LSolid, LItem) then
    begin
      Inc(LFailed);
      Continue;
    end;
    // programs and scripts only: a program starts with MZ
    LName := AInfo.Files[I].Name;
    if not (((Length(LItem) > 64) and (LItem[0] = Ord('M')) and (LItem[1] = Ord('Z'))) or IsScriptName(LName)) then
    begin
      Inc(LSkipped);
      Continue;
    end;
    if LTotal + Length(LItem) > AMaxBytes then
    begin
      ANote := 'stopped: the files are more than ' + IntToStr(AMaxBytes div (1024 * 1024)) + ' MB together; ';
      Break;
    end;
    Inc(LTotal, Length(LItem));
    LCut := Length(AFiles);
    SetLength(AFiles, LCut + 1);
    AFiles[LCut].Name := LName;
    AFiles[LCut].Data := LItem;
  end;
  ANote := ANote + IntToStr(Length(AInfo.Files)) + ' files in the installer, ' + IntToStr(Length(AFiles)) + ' programs and scripts taken, ' + IntToStr(LSkipped) +
    ' others left, ' + IntToStr(LFailed) + ' could not be unpacked';
  Result := Length(AFiles) > 0;
end;

function NsisRead(const AData: TBytes; out AInfo: TNsisInfo): Boolean;
var
  LDataStart: Int64;
  LAt, LBlock: Int64;
  LWord: Cardinal;
  LSize, LLimit: Int64;
  LOut: TBytes;
  LOk: Boolean;
begin
  AInfo := Default(TNsisInfo);
  AInfo.Method := 'none';
  AInfo.SolidAt := -1;
  LDataStart := 0;
  LAt := FindFirstHeader(AData);
  if LAt < 0 then
    Exit(False);
  Result := True;
  AInfo.Found := True;
  AInfo.Offset := LAt;
  AInfo.Flags := U32At(AData, LAt - 4);
  AInfo.HeaderSize := U32At(AData, LAt + 16);
  AInfo.ArchiveSize := U32At(AData, LAt + 20);
  if LAt + 28 > Length(AData) then
  begin
    AInfo.Note := 'the file ends behind the first header';
    Exit;
  end;
  if (AInfo.HeaderSize = 0) or (AInfo.HeaderSize > MaxHeaderBytes) then
  begin
    AInfo.Note := 'the size of the header in the first header is not believable (' + IntToStr(AInfo.HeaderSize) + ')';
    Exit;
  end;
  LWord := U32At(AData, LAt + 24);
  LBlock := LAt + 28;
  LOk := False;
  // 1. a compressed block: its size (with the top bit set), then the stream
  if (LWord and $80000000) <> 0 then
  begin
    LSize := LWord and $7FFFFFFF;
    if LBlock + LSize > Length(AData) then
      LSize := Length(AData) - LBlock;
    LDataStart := LBlock + LSize;
    if LSize >= 2 then
    begin
      if AData[LBlock] = $5D then
      begin
        AInfo.Method := 'LZMA';
        LOk := LzmaBlock(AData, LBlock, LSize, Integer(AInfo.HeaderSize), LOut);
      end
      else if (AData[LBlock] = $31) and (AData[LBlock + 1] < 14) then
      begin
        AInfo.Method := 'bzip2';
        LOk := BzNsis(AData, LBlock, LSize, Integer(AInfo.HeaderSize), LOut);
      end
      else
      begin
        AInfo.Method := 'zlib';
        LOk := InflateRaw(AData, LBlock, LSize, Integer(AInfo.HeaderSize), LOut);
      end;
    end;
  end;
  // 2. solid: the whole archive is one LZMA stream (properties byte 5D, the size of the dictionary, the stream); its first four bytes are the size of the header. The
  // properties 5D and a dictionary of 8 MB look like a block size with the top bit set (5D 00 00 80), so this is tried when the block did not unpack.
  if (not LOk) and (AData[LAt + 24] = $5D) then
  begin
    AInfo.Method := 'LZMA (solid)';
    AInfo.SolidAt := LAt + 24;
    LDataStart := 0;
    LLimit := Int64(AInfo.HeaderSize) + 4;
    LOk := LzmaBlock(AData, LAt + 24, Length(AData) - (LAt + 24), Integer(LLimit), LOut);
    if LOk then
    begin
      if Length(LOut) > 4 then
      begin
        Move(LOut[4], LOut[0], Length(LOut) - 4);
        SetLength(LOut, Length(LOut) - 4);
      end
      else
        LOk := False;
    end;
  end;
  // 3. not compressed: the size of the header, then the header
  if (not LOk) and (LWord = AInfo.HeaderSize) then
  begin
    AInfo.Method := 'none';
    LLimit := LWord;
    if LBlock + LLimit > Length(AData) then
      LLimit := Length(AData) - LBlock;
    LDataStart := LBlock + LLimit;
    SetLength(LOut, LLimit);
    if LLimit > 0 then
      Move(AData[LBlock], LOut[0], LLimit);
    LOk := LLimit > 0;
  end;
  // solid bzip2: the whole archive is one stream (first byte 31, the next below 14); the first four bytes of the output are the size of the header
  if (not LOk) and (AData[LAt + 24] = $31) and (AData[LAt + 25] < 14) then
  begin
    AInfo.Method := 'bzip2 (solid)';
    AInfo.SolidAt := LAt + 24;
    LDataStart := 0;
    LLimit := Int64(AInfo.HeaderSize) + 4;
    LOk := BzNsis(AData, LAt + 24, Length(AData) - (LAt + 24), Integer(LLimit), LOut);
    if LOk then
    begin
      if Length(LOut) > 4 then
      begin
        Move(LOut[4], LOut[0], Length(LOut) - 4);
        SetLength(LOut, Length(LOut) - 4);
      end
      else
        LOk := False;
    end;
  end;
  if not LOk then
  begin
    AInfo.Note := 'the header could not be unpacked (' + AInfo.Method + ')';
    Exit;
  end;
  AInfo.Header := LOut;
  AInfo.DataStart := LDataStart;
  if Cardinal(Length(LOut)) <> AInfo.HeaderSize then
    AInfo.Note := 'the unpacked header has ' + IntToStr(Length(LOut)) + ' bytes, the first header says ' + IntToStr(AInfo.HeaderSize);
  CollectTexts(AInfo);
  ReadFileTable(AInfo);
end;

function ContainsAny(const AText: string; const AWords: array of string): Boolean;
var
  I: Integer;
  LLower: string;
begin
  LLower := LowerCase(AText);
  for I := Low(AWords) to High(AWords) do
    if Pos(AWords[I], LLower) > 0 then
      Exit(True);
  Result := False;
end;

function NsisReportText(const AInfo: TNsisInfo): string;
var
  I, LCount: Integer;
  LLines: TStringBuilder;
begin
  LLines := TStringBuilder.Create;
  try
    LLines.AppendLine('# The header of an NSIS installer, read from the bytes (nothing was run). A reading of the texts of the script, not the script: the commands are not given in order.');
    LLines.AppendLine('first header at offset ' + IntToStr(AInfo.Offset) + ' (0x' + IntToHex(AInfo.Offset, 1) + '), flags 0x' + IntToHex(AInfo.Flags, 1) +
      ', the header has ' + IntToStr(AInfo.HeaderSize) + ' bytes when unpacked, all that follows is ' + IntToStr(AInfo.ArchiveSize) + ' bytes');
    LLines.AppendLine('compression of the header: ' + AInfo.Method + IfThenStr(Length(AInfo.Header) > 0, '; unpacked ' + IntToStr(Length(AInfo.Header)) + ' bytes, texts in ' +
      IfThenStr(AInfo.Unicode, 'UTF-16 (Unicode NSIS)', 'one byte per character') + ', ' + IntToStr(Length(AInfo.Texts)) + ' different texts', ''));
    if AInfo.Note <> '' then
      LLines.AppendLine('note: ' + AInfo.Note);
    LLines.AppendLine;
    LLines.AppendLine('## Texts that matter (addresses, files, plugin calls, commands, registry, switches)');
    LCount := 0;
    for I := 0 to High(AInfo.Texts) do
      if ContainsAny(AInfo.Texts[I], ['://', 'http', '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.tmp', '.sys', '.lnk', '.reg', 'system::', '::', 'host:', 'software\',
        'hkey', 'run\', 'runas', 'powershell', 'cmd /c', 'schtasks', 'regsvr', 'rundll', 'shellexecute', 'createprocess', 'virtualalloc', ' /', '|']) and
        (Pos('GNU', AInfo.Texts[I]) = 0) then
      begin
        LLines.AppendLine(AInfo.Texts[I]);
        Inc(LCount);
      end;
    if LCount = 0 then
      LLines.AppendLine('(none)');
    LLines.AppendLine;
    LLines.AppendLine('## All texts of the header (each once, in the order of the header)');
    for I := 0 to High(AInfo.Texts) do
      LLines.AppendLine(StringReplace(StringReplace(AInfo.Texts[I], #13, '\r', [rfReplaceAll]), #10, '\n', [rfReplaceAll]));
    Result := LLines.ToString;
  finally
    LLines.Free;
  end;
end;

end.
