// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexExport;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Bytes as source code and as text for other tools (Delphi, C, Python, Rust, Go, YARA, Markdown, CSV), edits of a selection (zero, NOT, AND/OR/XOR, byte swap, random, repeat a
// pattern) and a patch file in the IPS format. No window code: the hex window, Auto and the DLL use the same functions.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  THexEditOp = (heZero, heNot, heAnd, heOr, heXor, heSwap16, heSwap32, heSwap64, heRandom, hePattern);

const
  ExportKinds: array[0..13] of string = ('delphi', 'c', 'python', 'rust', 'go', 'yara', 'markdown', 'csv', 'utf8', 'utf16le', 'utf16be', 'reversehex', 'yarahex', 'yaratext');

// utf8, utf16le, utf16be: the bytes read as text in that encoding; reversehex: the hex bytes in the opposite order (for little endian numbers); yarahex / yaratext: a YARA rule
// with the bytes as a hex string, or as a text string when the bytes are printable ASCII (ascii) or UTF-16 text (wide).
// the bytes in the form of one of ExportKinds; AName names the array in source code (letters, digits, _)
function ExportBytes(const AKind: string; const AData: TBytes; const AStart: Int64; const AName: string = 'data'): string;

// An edit of the bytes. AOperand: the bytes of AND/OR/XOR/pattern (repeated over the selection), ASeed: random (the same seed gives the same bytes). False with a message
// when the operation does not fit (an operand is missing, a length is not a multiple of the swap width).
function EditBytes(const AOp: THexEditOp; const AData, AOperand: TBytes; const ASeed: Cardinal; out AResult: TBytes; out AError: string): Boolean;

// An IPS patch that turns AOriginal into AModified (same length; IPS cannot cut or reach beyond 16 MB). AChanged: the number of bytes that differ.
function IpsPatch(const AOriginal, AModified: TBytes; out APatch: TBytes; out AChanged: Integer; out AError: string): Boolean;

// the patch applied to bytes (to test it, and for patches that other tools wrote); False when the patch is damaged
function ApplyIps(const AData, APatch: TBytes; out AResult: TBytes; out AError: string): Boolean;

// the words that belong to a kind, for messages ("a C array")
function ExportKindTitle(const AKind: string): string;

implementation

function SafeName(const AName: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(AName) do
    if CharInSet(AName[I], ['A'..'Z', 'a'..'z', '0'..'9', '_']) then
      Result := Result + AName[I]
    else
      Result := Result + '_';
  if (Result = '') or CharInSet(Result[1], ['0'..'9']) then
    Result := 'data' + Result;
end;

function ExportKindTitle(const AKind: string): string;
begin
  if AKind = 'delphi' then Result := 'a Delphi array'
  else if AKind = 'c' then Result := 'a C array'
  else if AKind = 'python' then Result := 'Python bytes'
  else if AKind = 'rust' then Result := 'a Rust array'
  else if AKind = 'go' then Result := 'a Go slice'
  else if AKind = 'yara' then Result := 'a YARA hex string'
  else if AKind = 'markdown' then Result := 'a Markdown table'
  else if AKind = 'csv' then Result := 'CSV'
  else if AKind = 'utf8' then Result := 'UTF-8 text'
  else if AKind = 'utf16le' then Result := 'UTF-16 LE text'
  else if AKind = 'utf16be' then Result := 'UTF-16 BE text'
  else if AKind = 'reversehex' then Result := 'hex in reverse order'
  else if AKind = 'yarahex' then Result := 'a YARA rule (hex)'
  else if AKind = 'yaratext' then Result := 'a YARA rule (text)'
  else Result := AKind;
end;

// "0x41, 0x42, ..." in lines of 16 bytes; APrefix is put before every value ($ or 0x)
function ValueLines(const AData: TBytes; const APrefix, AIndent: string): string;
var
  I: Integer;
  B: TStringBuilder;
begin
  B := TStringBuilder.Create;
  try
    for I := 0 to High(AData) do
    begin
      if I mod 16 = 0 then
      begin
        if I > 0 then
          B.AppendLine;
        B.Append(AIndent);
      end;
      B.Append(APrefix).Append(IntToHex(AData[I], 2));
      if I < High(AData) then
        B.Append(',');
      if (I mod 16 <> 15) and (I < High(AData)) then
        B.Append(' ');
    end;
    Result := B.ToString;
  finally
    B.Free;
  end;
end;

// printable ASCII text of the bytes with the characters of a quoted string escaped; '' when the bytes are no such text
function YaraAsciiText(const AData: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  if Length(AData) = 0 then
    Exit;
  for I := 0 to High(AData) do
  begin
    if (AData[I] < 32) or (AData[I] > 126) then
      Exit('');
    if (AData[I] = Ord('"')) or (AData[I] = Ord(Chr(92))) then
      Result := Result + Chr(92) + Char(AData[I])
    else
      Result := Result + Char(AData[I]);
  end;
end;

// the text of UTF-16 LE bytes that are ASCII letters (every second byte 0); '' otherwise
function YaraWideText(const AData: TBytes): string;
var
  I: Integer;
  LBytes: TBytes;
begin
  Result := '';
  if (Length(AData) < 4) or (Length(AData) mod 2 <> 0) then
    Exit;
  SetLength(LBytes, Length(AData) div 2);
  for I := 0 to High(LBytes) do
  begin
    if AData[I * 2 + 1] <> 0 then
      Exit('');
    LBytes[I] := AData[I * 2];
  end;
  Result := YaraAsciiText(LBytes);
end;

// Text from bytes is read strictly: bytes that are no text in the encoding are said so, they are not turned into replacement characters or into an error of the system
// (B-012, B-013).
procedure CheckUtf8(const AData: TBytes);
var
  I, N, LNeed, K: Integer;
  B, B2: Byte;
begin
  N := Length(AData);
  I := 0;
  while I < N do
  begin
    B := AData[I];
    if B < $80 then
      LNeed := 0
    else if (B >= $C2) and (B <= $DF) then
      LNeed := 1
    else if (B >= $E0) and (B <= $EF) then
      LNeed := 2
    else if (B >= $F0) and (B <= $F4) then
      LNeed := 3
    else
      raise Exception.CreateFmt('The selected bytes are not UTF-8 text: the byte 0x%s at position %d cannot start a character', [IntToHex(B, 2), I]);
    if I + LNeed >= N then
      if LNeed > 0 then
        raise Exception.CreateFmt('The selected bytes are not UTF-8 text: the character at position %d is cut off by the end of the selection', [I]);
    for K := 1 to LNeed do
    begin
      B2 := AData[I + K];
      if (B2 and $C0) <> $80 then
        raise Exception.CreateFmt('The selected bytes are not UTF-8 text: the byte 0x%s at position %d does not continue the character that starts at %d', [IntToHex(B2, 2), I + K, I]);
    end;
    // overlong forms, surrogates and values beyond U+10FFFF are no UTF-8
    if LNeed >= 2 then
    begin
      B2 := AData[I + 1];
      if ((B = $E0) and (B2 < $A0)) or ((B = $ED) and (B2 > $9F)) or ((B = $F0) and (B2 < $90)) or ((B = $F4) and (B2 > $8F)) then
        raise Exception.CreateFmt('The selected bytes are not UTF-8 text: the character at position %d is not allowed in UTF-8 (overlong or surrogate)', [I]);
    end;
    Inc(I, LNeed + 1);
  end;
end;

procedure CheckUtf16(const AData: TBytes; const ABigEndian: Boolean);
var
  I, N: Integer;
  U, U2: Word;

  function UnitAt(const AIndex: Integer): Word;
  begin
    if ABigEndian then
      Result := (Word(AData[AIndex]) shl 8) or AData[AIndex + 1]
    else
      Result := (Word(AData[AIndex + 1]) shl 8) or AData[AIndex];
  end;

begin
  N := Length(AData);
  if N mod 2 <> 0 then
    raise Exception.CreateFmt('UTF-16 text needs an even number of bytes: the selection has %d, the last byte (0x%s) has no partner', [N, IntToHex(AData[N - 1], 2)]);
  I := 0;
  while I < N do
  begin
    U := UnitAt(I);
    if (U >= $D800) and (U <= $DBFF) then
    begin
      if I + 3 >= N then
        raise Exception.CreateFmt('The selected bytes are not UTF-16 text: the high surrogate at position %d has no low surrogate after it', [I]);
      U2 := UnitAt(I + 2);
      if (U2 < $DC00) or (U2 > $DFFF) then
        raise Exception.CreateFmt('The selected bytes are not UTF-16 text: the high surrogate at position %d is not followed by a low surrogate', [I]);
      Inc(I, 4);
    end
    else if (U >= $DC00) and (U <= $DFFF) then
      raise Exception.CreateFmt('The selected bytes are not UTF-16 text: the low surrogate at position %d has no high surrogate before it', [I])
    else
      Inc(I, 2);
  end;
end;

function ExportBytes(const AKind: string; const AData: TBytes; const AStart: Int64; const AName: string): string;
var
  LText: string;
  I, J, N: Integer;
  LName: string;
  B: TStringBuilder;
begin
  N := Length(AData);
  LName := SafeName(AName);
  B := TStringBuilder.Create;
  try
    if AKind = 'delphi' then
    begin
      B.Append('const').AppendLine;
      B.Append('  ').Append(LName).Append(': array[0..').Append(N - 1).Append('] of Byte = (').AppendLine;
      B.Append(ValueLines(AData, '$', '    ')).AppendLine.Append('  );');
    end
    else if AKind = 'c' then
    begin
      B.Append('unsigned char ').Append(LName).Append('[').Append(N).Append('] = {').AppendLine;
      B.Append(ValueLines(AData, '0x', '  ')).AppendLine.Append('};');
    end
    else if AKind = 'rust' then
    begin
      B.Append('const ').Append(UpperCase(LName)).Append(': [u8; ').Append(N).Append('] = [').AppendLine;
      B.Append(ValueLines(AData, '0x', '    ')).AppendLine.Append('];');
    end
    else if AKind = 'go' then
    begin
      B.Append('var ').Append(LName).Append(' = []byte{').AppendLine;
      B.Append(ValueLines(AData, '0x', #9)).AppendLine.Append('}');
    end
    else if AKind = 'python' then
    begin
      B.Append(LName).Append(' = b"');
      for I := 0 to N - 1 do
        B.Append('\x').Append(LowerCase(IntToHex(AData[I], 2)));
      B.Append('"');
    end
    else if AKind = 'yara' then
    begin
      B.Append('{ ');
      for I := 0 to N - 1 do
      begin
        if I > 0 then
          B.Append(' ');
        B.Append(IntToHex(AData[I], 2));
      end;
      B.Append(' }');
    end
    else if AKind = 'markdown' then
    begin
      B.Append('| Offset |');
      for J := 0 to 15 do
        B.Append(' ').Append(IntToHex(J, 2)).Append(' |');
      B.AppendLine;
      B.Append('| --- |');
      for J := 0 to 15 do
        B.Append(' --- |');
      B.AppendLine;
      I := 0;
      while I < N do
      begin
        B.Append('| ').Append(IntToHex(AStart + I, 8)).Append(' |');
        for J := 0 to 15 do
          if I + J < N then
            B.Append(' ').Append(IntToHex(AData[I + J], 2)).Append(' |')
          else
            B.Append('  |');
        B.AppendLine;
        Inc(I, 16);
      end;
    end
    else if AKind = 'utf8' then
    begin
      CheckUtf8(AData);
      B.Append(TEncoding.UTF8.GetString(AData));
    end
    else if AKind = 'utf16le' then
    begin
      CheckUtf16(AData, False);
      B.Append(TEncoding.Unicode.GetString(AData));
    end
    else if AKind = 'utf16be' then
    begin
      CheckUtf16(AData, True);
      B.Append(TEncoding.BigEndianUnicode.GetString(AData));
    end
    else if AKind = 'reversehex' then
    begin
      for I := N - 1 downto 0 do
      begin
        B.Append(IntToHex(AData[I], 2));
        if I > 0 then
          B.Append(' ');
      end;
    end
    else if (AKind = 'yarahex') or (AKind = 'yaratext') then
    begin
      B.Append('rule ').Append(LName).AppendLine;
      B.Append('{').AppendLine;
      B.Append('    strings:').AppendLine;
      LText := '';
      if AKind = 'yaratext' then
      begin
        LText := YaraAsciiText(AData);
        if LText <> '' then
          B.Append('        $text = "').Append(LText).Append('" ascii').AppendLine
        else
        begin
          LText := YaraWideText(AData);
          if LText <> '' then
            B.Append('        $text = "').Append(LText).Append('" wide').AppendLine;
        end;
      end;
      if LText = '' then
      begin
        B.Append('        $bytes = { ');
        for I := 0 to N - 1 do
        begin
          if I > 0 then
            B.Append(' ');
          B.Append(IntToHex(AData[I], 2));
        end;
        B.Append(' }').AppendLine;
        LText := '$bytes';
      end
      else
        LText := '$text';
      B.Append('    condition:').AppendLine;
      B.Append('        ').Append(LText).AppendLine;
      B.Append('}');
    end
    else if AKind = 'csv' then
    begin
      B.Append('offset,hex,decimal,char').AppendLine;
      for I := 0 to N - 1 do
      begin
        B.Append(IntToStr(AStart + I)).Append(',').Append(IntToHex(AData[I], 2)).Append(',').Append(IntToStr(AData[I])).Append(',');
        if (AData[I] >= 32) and (AData[I] < 127) and (AData[I] <> Ord('"')) and (AData[I] <> Ord(',')) then
          B.Append(string(Char(AData[I])));
        B.AppendLine;
      end;
    end;
    Result := B.ToString;
  finally
    B.Free;
  end;
end;

function EditBytes(const AOp: THexEditOp; const AData, AOperand: TBytes; const ASeed: Cardinal; out AResult: TBytes; out AError: string): Boolean;
var
  I, J, W: Integer;
  LState: Cardinal;
begin
  AError := '';
  SetLength(AResult, Length(AData));
  Result := False;
  case AOp of
    heZero:
      for I := 0 to High(AData) do
        AResult[I] := 0;
    heNot:
      for I := 0 to High(AData) do
        AResult[I] := not AData[I];
    heAnd, heOr, heXor, hePattern:
      begin
        if Length(AOperand) = 0 then
        begin
          AError := 'a value is needed (hex bytes, for example 5A or 12 34)';
          Exit;
        end;
        for I := 0 to High(AData) do
          case AOp of
            heAnd: AResult[I] := AData[I] and AOperand[I mod Length(AOperand)];
            heOr: AResult[I] := AData[I] or AOperand[I mod Length(AOperand)];
            heXor: AResult[I] := AData[I] xor AOperand[I mod Length(AOperand)];
          else
            AResult[I] := AOperand[I mod Length(AOperand)];
          end;
      end;
    heSwap16, heSwap32, heSwap64:
      begin
        case AOp of
          heSwap16: W := 2;
          heSwap32: W := 4;
        else
          W := 8;
        end;
        if (Length(AData) = 0) or (Length(AData) mod W <> 0) then
        begin
          AError := 'the selection must be a multiple of ' + IntToStr(W) + ' bytes for this swap (it has ' + IntToStr(Length(AData)) + ')';
          Exit;
        end;
        I := 0;
        while I < Length(AData) do
        begin
          for J := 0 to W - 1 do
            AResult[I + J] := AData[I + W - 1 - J];
          Inc(I, W);
        end;
      end;
    heRandom:
      begin
        // xorshift: the same seed, the same bytes (an edit can be repeated)
        LState := ASeed;
        if LState = 0 then
          LState := $9E3779B9;
        for I := 0 to High(AData) do
        begin
          LState := LState xor (LState shl 13);
          LState := LState xor (LState shr 17);
          LState := LState xor (LState shl 5);
          AResult[I] := Byte(LState shr 8);
        end;
      end;
  end;
  Result := True;
end;

const
  // "EOF" as an offset would end the file: a record there starts one byte earlier
  IpsEof = $454F46;

function IpsPatch(const AOriginal, AModified: TBytes; out APatch: TBytes; out AChanged: Integer; out AError: string): Boolean;
var
  LOut: TBytes;
  LLen: Integer;
  I, LStart, LEnd, LSize, K: Integer;
  LMagic: string;

  procedure Put(const AByte: Byte);
  begin
    if LLen >= Length(LOut) then
      SetLength(LOut, Length(LOut) * 2 + 64);
    LOut[LLen] := AByte;
    Inc(LLen);
  end;

begin
  SetLength(APatch, 0);
  AChanged := 0;
  AError := '';
  Result := False;
  if Length(AOriginal) <> Length(AModified) then
  begin
    AError := 'IPS cannot cut or extend: the two files must have the same length';
    Exit;
  end;
  if Length(AModified) > $1000000 then
  begin
    AError := 'IPS reaches 16 MB at most';
    Exit;
  end;
  SetLength(LOut, 64);
  LLen := 0;
  LMagic := 'PATCH';
  for K := 1 to 5 do
    Put(Ord(LMagic[K]));
  I := 0;
  while I < Length(AModified) do
  begin
    if AOriginal[I] = AModified[I] then
    begin
      Inc(I);
      Continue;
    end;
    LStart := I;
    LEnd := I;
    // changed bytes with a gap of up to 5 equal bytes stay in one record (a record costs 5 bytes)
    while I < Length(AModified) do
    begin
      if AOriginal[I] <> AModified[I] then
        LEnd := I
      else if I - LEnd > 5 then
        Break;
      Inc(I);
    end;
    while LStart <= LEnd do
    begin
      // a record that would start at "EOF" starts one byte earlier (that byte is written again with its own value)
      if LStart = IpsEof then
        Dec(LStart);
      LSize := LEnd - LStart + 1;
      if LSize > $FFFF then
        LSize := $FFFF;
      Put(Byte(LStart shr 16));
      Put(Byte(LStart shr 8));
      Put(Byte(LStart));
      Put(Byte(LSize shr 8));
      Put(Byte(LSize));
      for K := 0 to LSize - 1 do
        Put(AModified[LStart + K]);
      Inc(LStart, LSize);
    end;
  end;
  Put(Ord('E'));
  Put(Ord('O'));
  Put(Ord('F'));
  SetLength(LOut, LLen);
  APatch := LOut;
  for I := 0 to High(AModified) do
    if AOriginal[I] <> AModified[I] then
      Inc(AChanged);
  Result := True;
end;

function ApplyIps(const AData, APatch: TBytes; out AResult: TBytes; out AError: string): Boolean;
var
  P, LOffset, LSize, K: Integer;
begin
  AResult := Copy(AData, 0, Length(AData));
  AError := '';
  Result := False;
  if (Length(APatch) < 8) or (APatch[0] <> Ord('P')) or (APatch[1] <> Ord('A')) or (APatch[2] <> Ord('T')) or (APatch[3] <> Ord('C')) or (APatch[4] <> Ord('H')) then
  begin
    AError := 'no IPS patch';
    Exit;
  end;
  P := 5;
  while True do
  begin
    if P + 3 > Length(APatch) then
    begin
      AError := 'the patch ends without EOF';
      Exit;
    end;
    if (APatch[P] = Ord('E')) and (APatch[P + 1] = Ord('O')) and (APatch[P + 2] = Ord('F')) then
      Break;
    if P + 5 > Length(APatch) then
    begin
      AError := 'damaged patch';
      Exit;
    end;
    LOffset := (APatch[P] shl 16) or (APatch[P + 1] shl 8) or APatch[P + 2];
    LSize := (APatch[P + 3] shl 8) or APatch[P + 4];
    Inc(P, 5);
    if LSize = 0 then
    begin
      // a run: its length (2 bytes) and the value
      if P + 3 > Length(APatch) then
      begin
        AError := 'damaged patch';
        Exit;
      end;
      LSize := (APatch[P] shl 8) or APatch[P + 1];
      if LOffset + LSize > Length(AResult) then
        SetLength(AResult, LOffset + LSize);
      for K := 0 to LSize - 1 do
        AResult[LOffset + K] := APatch[P + 2];
      Inc(P, 3);
    end
    else
    begin
      if P + LSize > Length(APatch) then
      begin
        AError := 'damaged patch';
        Exit;
      end;
      if LOffset + LSize > Length(AResult) then
        SetLength(AResult, LOffset + LSize);
      for K := 0 to LSize - 1 do
        AResult[LOffset + K] := APatch[P + K];
      Inc(P, LSize);
    end;
  end;
  Result := True;
end;

end.
