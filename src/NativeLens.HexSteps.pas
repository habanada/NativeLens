// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexSteps;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The functions of the hex editor as steps for Auto and the DLL (no window needed): a transformation chain, the statistics of a file and a structure laid over bytes. The text
// that they make is what the hex window shows in its tabs. The same code runs under Delphi and Free Pascal.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

// `xor 5a | unbase64 | zlib`: the chain on the bytes (see NativeLens.Transform); ALog has one line per step
function TransformStep(const ABytes: TBytes; const AChain: string; out AOutput: TBytes; out ALog: string): Boolean;

// the statistics of the bytes, the guess of a repeating xor key and the parts with an entropy near 8 (blocks of AMaxBlocks at most), as text for a person
function StatsStep(const ABytes: TBytes): string;

// A structure laid over the bytes. AArg: `<name> [at <offset>] [defs <file>]` (the name of a built-in structure or one from the file with the definitions, an offset as
// decimal or 0x..; without a name the structure is guessed from the first bytes). AText: one line per field (offset, size, name, type, value).
function StructStep(const ABytes: TBytes; const AArg: string; out AText: string): Boolean;

implementation

uses
  NativeLens.Transform, NativeLens.HexStats, NativeLens.HexStruct, NativeLens.HexHash, NativeLens.HexTlsh;

function TransformStep(const ABytes: TBytes; const AChain: string; out AOutput: TBytes; out ALog: string): Boolean;
var
  LSteps: TTransformSteps;
  LError: string;
begin
  SetLength(AOutput, 0);
  ALog := '';
  if not ParseTransformChain(AChain, LSteps, LError) then
  begin
    ALog := LError;
    Exit(False);
  end;
  Result := ApplyTransformChain(ABytes, LSteps, AOutput, LError, ALog);
end;

function StatsStep(const ABytes: TBytes): string;
var
  LStats: THexStats;
  LGuess: THexXorGuess;
  LEntropy: TArray<Double>;
  LBlock, I, LRunStart, LPeriod: Integer;
  LKeyZero, LKeyBlank: string;
  LRuns: string;
  LInRun: Boolean;
begin
  if Length(ABytes) = 0 then
    Exit('(no bytes)');
  LStats := ComputeStats(ABytes, 0, Length(ABytes));
  Result := StatsLines(LStats);
  // checksums, the fuzzy hash and a repeating pattern (the same engine as the hex window)
  Result := Result + 'CRC-32' + #9 + IntToHex(Crc32Of(ABytes), 8) + sLineBreak + 'Adler-32' + #9 + IntToHex(Adler32Of(ABytes), 8) + sLineBreak +
    'Fuzzy hash (ssdeep form)' + #9 + FuzzyHash(ABytes) + sLineBreak + 'TLSH' + #9 + TlshText(ABytes) + sLineBreak;
  LPeriod := RepeatPeriod(Copy(ABytes, 0, 1024 * 1024));
  if LPeriod > 0 then
    Result := Result + 'Repeating pattern' + #9 + 'every ' + IntToStr(LPeriod) + ' bytes' + sLineBreak;
  LGuess := GuessXorKey(ABytes);
  if LGuess.KeyLength > 0 then
  begin
    LKeyZero := '';
    LKeyBlank := '';
    for I := 0 to LGuess.KeyLength - 1 do
    begin
      LKeyZero := LKeyZero + IntToHex(LGuess.KeyIfZero[I], 2) + ' ';
      LKeyBlank := LKeyBlank + IntToHex(LGuess.KeyIfBlank[I], 2) + ' ';
    end;
    Result := Result + 'Repeating xor key?' + #9 + Format('length %d (coincidence %.3f)', [LGuess.KeyLength, LGuess.Coincidence]) + sLineBreak +
      '  key if the plain bytes are 00' + #9 + Trim(LKeyZero) + sLineBreak +
      '  key if the plain text has blanks' + #9 + Trim(LKeyBlank) + sLineBreak;
  end
  else
    Result := Result + 'Repeating xor key?' + #9 + 'no repeating key found' + sLineBreak;
  // the parts with an entropy over 7.2, as offsets
  LBlock := 256;
  while (Length(ABytes) div LBlock) > 3000 do
    LBlock := LBlock * 2;
  LEntropy := BlockEntropy(ABytes, LBlock);
  LRuns := '';
  LInRun := False;
  LRunStart := 0;
  for I := 0 to Length(LEntropy) do
  begin
    if (I < Length(LEntropy)) and (LEntropy[I] > 7.2) then
    begin
      if not LInRun then
      begin
        LInRun := True;
        LRunStart := I;
      end;
    end
    else if LInRun then
    begin
      LInRun := False;
      if LRuns <> '' then
        LRuns := LRuns + ', ';
      LRuns := LRuns + '0x' + IntToHex(Int64(LRunStart) * LBlock, 1) + '-0x' + IntToHex(Int64(I) * LBlock, 1);
    end;
  end;
  if LRuns = '' then
    LRuns := 'none'
  else if Length(LRuns) > 600 then
    LRuns := Copy(LRuns, 1, 600) + ' ...';
  Result := Result + Format('Parts with entropy over 7.2 (blocks of %d bytes)', [LBlock]) + #9 + LRuns + sLineBreak;
end;

function StructStep(const ABytes: TBytes; const AArg: string; out AText: string): Boolean;
var
  LWords: TStringList;
  LName, LDefsFile, LDefsText, LError: string;
  LOffset: Int64;
  LDefs: THexStructDefs;
  LFields: THexFieldValues;
  LFile: TStringList;
  I: Integer;

  function Guess: string;
  begin
    Result := '';
    if Length(ABytes) < LOffset + 4 then
      Exit;
    if (ABytes[LOffset] = Ord('M')) and (ABytes[LOffset + 1] = Ord('Z')) then Result := 'IMAGE_DOS_HEADER'
    else if (ABytes[LOffset] = Ord('P')) and (ABytes[LOffset + 1] = Ord('E')) and (ABytes[LOffset + 2] = 0) then Result := 'IMAGE_FILE_HEADER'
    else if (ABytes[LOffset] = Ord('P')) and (ABytes[LOffset + 1] = Ord('K')) and (ABytes[LOffset + 2] = 3) then Result := 'ZIP_LOCAL_FILE_HEADER'
    else if (ABytes[LOffset] = $89) and (ABytes[LOffset + 1] = Ord('P')) and (ABytes[LOffset + 2] = Ord('N')) then Result := 'PNG_IHDR'
    else if (ABytes[LOffset] = Ord('B')) and (ABytes[LOffset + 1] = Ord('M')) then Result := 'BMP_HEADER'
    else if (ABytes[LOffset] = $7F) and (ABytes[LOffset + 1] = Ord('E')) and (ABytes[LOffset + 2] = Ord('L')) then Result := 'ELF64_HEADER';
  end;

begin
  AText := '';
  LName := '';
  LDefsFile := '';
  LOffset := 0;
  LWords := TStringList.Create;
  try
    LWords.Delimiter := ' ';
    LWords.StrictDelimiter := True;
    LWords.DelimitedText := Trim(AArg);
    I := 0;
    while I < LWords.Count do
    begin
      if SameText(LWords[I], 'at') and (I + 1 < LWords.Count) then
      begin
        if not TryStrToInt64(StringReplace(LWords[I + 1], '0x', '$', [rfIgnoreCase]), LOffset) or (LOffset < 0) then
        begin
          AText := '"' + LWords[I + 1] + '" is not an offset';
          Exit(False);
        end;
        Inc(I, 2);
      end
      else if SameText(LWords[I], 'defs') and (I + 1 < LWords.Count) then
      begin
        LDefsFile := LWords[I + 1];
        Inc(I, 2);
      end
      else
      begin
        if LName = '' then
          LName := LWords[I];
        Inc(I);
      end;
    end;
  finally
    LWords.Free;
  end;
  LDefsText := BuiltInStructText;
  if LDefsFile <> '' then
  begin
    LFile := TStringList.Create;
    try
      try
        LFile.LoadFromFile(LDefsFile);
      except
        on E: Exception do
        begin
          AText := 'the file with the definitions cannot be read: ' + E.Message;
          Exit(False);
        end;
      end;
      LDefsText := LDefsText + sLineBreak + LFile.Text;
    finally
      LFile.Free;
    end;
  end;
  if not ParseStructDefs(LDefsText, LDefs, LError) then
  begin
    AText := 'the definitions cannot be read: ' + LError;
    Exit(False);
  end;
  if LName = '' then
    LName := Guess;
  if LName = '' then
  begin
    AText := 'no structure named and none fits the bytes at the offset';
    Exit(False);
  end;
  if LOffset > Length(ABytes) then
  begin
    AText := 'the offset is behind the end of the bytes';
    Exit(False);
  end;
  if not ApplyStruct(LDefs, LName, ABytes, Integer(LOffset), 0, LFields, LError) then
  begin
    AText := LError;
    Exit(False);
  end;
  AText := LName + ' at 0x' + IntToHex(LOffset, 1) + ' (' + IntToStr(StructSize(LDefs, LName)) + ' bytes)' + sLineBreak;
  for I := 0 to High(LFields) do
    AText := AText + IntToHex(LFields[I].Offset, 8) + #9 + IntToStr(LFields[I].Size) + #9 + LFields[I].Name + #9 + LFields[I].TypeText + #9 + LFields[I].ValueText + sLineBreak;
  Result := True;
end;

end.
