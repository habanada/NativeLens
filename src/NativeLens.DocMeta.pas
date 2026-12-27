// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.DocMeta;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The metadata that documents carry about their maker: author, last editor, company, program and version, times (Office files in the old compound format and the new
// ZIP format, PDF, shortcut files). A shortcut also keeps the name of the computer where it was made, the serial number of the drive and the network card address of that
// computer. Every function reads bytes or text that it is given and returns lines "Name: value"; nothing is opened or run. Runs under FPC and Delphi.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// FILETIME (100 ns since 1601) as "2024-01-15 10:30:00 UTC"; '' for 0 or a value that is no date
function MetaFileTime(const AValue: UInt64): string;
// A property set stream of an old Office file: the stream "SummaryInformation" (ADocumentSummary = False) or "DocumentSummaryInformation" (True)
function OleMetaLines(const AStream: TBytes; const ADocumentSummary: Boolean): TArray<string>;
// docProps/core.xml and docProps/app.xml of a new Office file (either may be '')
function OoxmlMetaLines(const ACoreXml, AAppXml: string): TArray<string>;
// The Info entries of a PDF in the text of the file (Title, Author, Creator, Producer, dates)
function PdfMetaLines(const AText: string): TArray<string>;
// The header of a shortcut (times of the target), the drive of the target and the tracker block (computer name, drive and file identity, the network card address in it)
function LnkMetaLines(const ABytes: TBytes): TArray<string>;
// Two dates in the form "yyyy-mm-dd hh:nn:ss" : True when the first is later than the second (both must have that form)
function MetaLater(const AFirst, ASecond: string): Boolean;

implementation

uses
  {$IFDEF FPC}StrUtils{$ELSE}System.StrUtils{$ENDIF};

function U16(const B: TBytes; P: Integer): Cardinal;
begin
  Result := 0;
  if (P >= 0) and (P + 2 <= Length(B)) then
    Result := B[P] or (Cardinal(B[P + 1]) shl 8);
end;

function U32(const B: TBytes; P: Integer): Cardinal;
begin
  Result := 0;
  if (P >= 0) and (P + 4 <= Length(B)) then
    Result := B[P] or (Cardinal(B[P + 1]) shl 8) or (Cardinal(B[P + 2]) shl 16) or (Cardinal(B[P + 3]) shl 24);
end;

function U64(const B: TBytes; P: Integer): UInt64;
begin
  Result := U32(B, P) or (UInt64(U32(B, P + 4)) shl 32);
end;

procedure Add(var AList: TArray<string>; const AKey, AValue: string);
var
  LValue: string;
begin
  LValue := Trim(AValue);
  if LValue = '' then
    Exit;
  if Length(LValue) > 500 then
    LValue := Copy(LValue, 1, 500) + '...';
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AKey + ': ' + LValue;
end;

function MetaFileTime(const AValue: UInt64): string;
const
  MaxTicks = 2650467743990000000;   // the year 9999
begin
  Result := '';
  if (AValue = 0) or (AValue > MaxTicks) then
    Exit;
  Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', EncodeDate(1601, 1, 1) + AValue / 864000000000.0) + ' UTC';
end;

function MetaLater(const AFirst, ASecond: string): Boolean;
begin
  Result := (Length(AFirst) >= 19) and (Length(ASecond) >= 19) and (Copy(AFirst, 1, 19) > Copy(ASecond, 1, 19));
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// old Office files: property sets

function PropertyText(const B: TBytes; AOffset: Integer): string;
var
  LType: Cardinal;
  LLength, I: Integer;
begin
  Result := '';
  if AOffset + 8 > Length(B) then
    Exit;
  LType := U16(B, AOffset) and $FFF;
  case LType of
    $1E:
      begin
        LLength := Integer(U32(B, AOffset + 4));
        if (LLength > 0) and (LLength < 4096) and (AOffset + 8 + LLength <= Length(B)) then
          for I := 0 to LLength - 1 do
            if B[AOffset + 8 + I] <> 0 then
              Result := Result + Char(B[AOffset + 8 + I]);
      end;
    $1F:
      begin
        LLength := Integer(U32(B, AOffset + 4));
        if (LLength > 0) and (LLength < 4096) and (AOffset + 8 + LLength * 2 <= Length(B)) then
          for I := 0 to LLength - 1 do
            if U16(B, AOffset + 8 + I * 2) <> 0 then
              Result := Result + Char(U16(B, AOffset + 8 + I * 2));
      end;
    $40:
      Result := MetaFileTime(U64(B, AOffset + 4));
    $03:
      Result := IntToStr(Integer(U32(B, AOffset + 4)));
  end;
end;

function OleMetaLines(const AStream: TBytes; const ADocumentSummary: Boolean): TArray<string>;
var
  LSet, LCount, I: Integer;
  LId, LOffset, LType: Cardinal;
  LText, LKey: string;
begin
  Result := nil;
  // header 28 bytes, then the list of sets (identifier 16 bytes, offset 4 bytes); the first set is the one that matters
  if Length(AStream) < 48 then
    Exit;
  LSet := Integer(U32(AStream, 44));
  if (LSet < 48) or (LSet + 8 > Length(AStream)) then
    Exit;
  LCount := Integer(U32(AStream, LSet + 4));
  if (LCount <= 0) or (LCount > 200) then
    Exit;
  for I := 0 to LCount - 1 do
  begin
    LId := U32(AStream, LSet + 8 + I * 8);
    LOffset := U32(AStream, LSet + 12 + I * 8);
    if LSet + Integer(LOffset) + 8 > Length(AStream) then
      Continue;
    LKey := '';
    if ADocumentSummary then
      case LId of
        2: LKey := 'Category';
        14: LKey := 'Manager';
        15: LKey := 'Company';
      end
    else
      case LId of
        2: LKey := 'Title';
        3: LKey := 'Subject';
        4: LKey := 'Author';
        5: LKey := 'Keywords';
        6: LKey := 'Comments';
        7: LKey := 'Template';
        8: LKey := 'Last saved by';
        9: LKey := 'Revision';
        11: LKey := 'Last printed';
        12: LKey := 'Created';
        13: LKey := 'Last saved';
        18: LKey := 'Program';
      end;
    if LKey = '' then
      Continue;
    LType := U16(AStream, LSet + Integer(LOffset)) and $FFF;
    if (LId = 10) and (LType = $40) then
      Continue;
    LText := PropertyText(AStream, LSet + Integer(LOffset));
    Add(Result, LKey, LText);
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// new Office files: XML

function XmlDecode(const AText: string): string;
begin
  Result := StringReplace(AText, '&lt;', '<', [rfReplaceAll]);
  Result := StringReplace(Result, '&gt;', '>', [rfReplaceAll]);
  Result := StringReplace(Result, '&quot;', '"', [rfReplaceAll]);
  Result := StringReplace(Result, '&apos;', '''', [rfReplaceAll]);
  Result := StringReplace(Result, '&amp;', '&', [rfReplaceAll]);
end;

// the text inside the first element with this name (prefix included: "dc:creator"); '' when there is none or it is empty
function XmlTagText(const AXml, ATag: string): string;
var
  P, Q, LEnd: Integer;
  LNext: Char;
begin
  Result := '';
  P := Pos('<' + ATag, AXml);
  while P > 0 do
  begin
    if P + 1 + Length(ATag) <= Length(AXml) then
    begin
      LNext := AXml[P + 1 + Length(ATag)];
      if (LNext = '>') or (LNext = ' ') or (LNext = '/') then
        Break;
    end;
    P := PosEx('<' + ATag, AXml, P + 1);
  end;
  if P = 0 then
    Exit;
  Q := PosEx('>', AXml, P);
  if (Q = 0) or (AXml[Q - 1] = '/') then
    Exit;
  LEnd := PosEx('</' + ATag + '>', AXml, Q);
  if LEnd = 0 then
    Exit;
  Result := XmlDecode(Copy(AXml, Q + 1, LEnd - Q - 1));
end;

function OoxmlMetaLines(const ACoreXml, AAppXml: string): TArray<string>;
const
  Core: array[0..9, 0..1] of string = (('dc:title', 'Title'), ('dc:subject', 'Subject'), ('dc:creator', 'Author'), ('cp:keywords', 'Keywords'),
    ('dc:description', 'Comments'), ('cp:lastModifiedBy', 'Last saved by'), ('cp:revision', 'Revision'), ('dcterms:created', 'Created'),
    ('dcterms:modified', 'Last saved'), ('cp:category', 'Category'));
  App: array[0..5, 0..1] of string = (('Application', 'Program'), ('AppVersion', 'Program version'), ('Company', 'Company'), ('Manager', 'Manager'),
    ('Template', 'Template'), ('TotalTime', 'Editing time (minutes)'));
var
  I: Integer;
  LValue: string;
begin
  Result := nil;
  for I := 0 to High(Core) do
  begin
    LValue := XmlTagText(ACoreXml, Core[I, 0]);
    if Pos('T', LValue) = 11 then
      LValue := StringReplace(StringReplace(LValue, 'T', ' ', []), 'Z', ' UTC', []);
    Add(Result, Core[I, 1], LValue);
  end;
  for I := 0 to High(App) do
    Add(Result, App[I, 1], XmlTagText(AAppXml, App[I, 0]));
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// PDF

function PdfStringAt(const AText: string; var P: Integer): string;
var
  LDepth, I: Integer;
  LHex: string;
  C: Char;
  LByte: Integer;
begin
  Result := '';
  if (P > Length(AText)) then
    Exit;
  if AText[P] = '(' then
  begin
    LDepth := 1;
    Inc(P);
    while (P <= Length(AText)) and (LDepth > 0) and (Length(Result) < 600) do
    begin
      C := AText[P];
      if C = '\' then
      begin
        Inc(P);
        if P <= Length(AText) then
          case AText[P] of
            'n': Result := Result + ' ';
            'r': Result := Result + ' ';
            't': Result := Result + ' ';
            '0'..'7':
              begin
                LByte := Ord(AText[P]) - 48;
                if (P + 1 <= Length(AText)) and CharInSet(AText[P + 1], ['0'..'7']) then
                begin
                  Inc(P);
                  LByte := LByte * 8 + Ord(AText[P]) - 48;
                  if (P + 1 <= Length(AText)) and CharInSet(AText[P + 1], ['0'..'7']) then
                  begin
                    Inc(P);
                    LByte := LByte * 8 + Ord(AText[P]) - 48;
                  end;
                end;
                Result := Result + Char(LByte and $FF);
              end;
          else
            Result := Result + AText[P];
          end;
      end
      else if C = '(' then
      begin
        Inc(LDepth);
        Result := Result + C;
      end
      else if C = ')' then
      begin
        Dec(LDepth);
        if LDepth > 0 then
          Result := Result + C;
      end
      else
        Result := Result + C;
      Inc(P);
    end;
  end
  else if AText[P] = '<' then
  begin
    Inc(P);
    LHex := '';
    while (P <= Length(AText)) and (AText[P] <> '>') and (Length(LHex) < 1200) do
    begin
      if CharInSet(AText[P], ['0'..'9', 'a'..'f', 'A'..'F']) then
        LHex := LHex + AText[P];
      Inc(P);
    end;
    I := 1;
    // UTF-16 with a byte order mark (FEFF) or plain bytes
    if Copy(UpperCase(LHex), 1, 4) = 'FEFF' then
    begin
      I := 5;
      while I + 3 <= Length(LHex) do
      begin
        LByte := StrToIntDef('$' + Copy(LHex, I, 4), 63);
        if LByte <> 0 then
          Result := Result + Char(LByte);
        Inc(I, 4);
      end;
    end
    else
      while I + 1 <= Length(LHex) do
      begin
        LByte := StrToIntDef('$' + Copy(LHex, I, 2), 63);
        if LByte <> 0 then
          Result := Result + Char(LByte);
        Inc(I, 2);
      end;
  end;
  // a text in UTF-16 (byte order mark FE FF) as bytes: drop the zero bytes
  if (Length(Result) >= 2) and (Result[1] = #$FE) and (Result[2] = #$FF) then
  begin
    LHex := '';
    for I := 3 to Length(Result) do
      if Result[I] <> #0 then
        LHex := LHex + Result[I];
    Result := LHex;
  end;
end;

// "D:20240115103000+01'00'" as "2024-01-15 10:30:00 +01'00'"
function PdfDate(const AValue: string): string;
var
  LDigits: string;
begin
  Result := AValue;
  LDigits := AValue;
  if Copy(LDigits, 1, 2) = 'D:' then
    Delete(LDigits, 1, 2);
  if (Length(LDigits) >= 8) and (StrToIntDef(Copy(LDigits, 1, 8), -1) > 0) then
  begin
    Result := Copy(LDigits, 1, 4) + '-' + Copy(LDigits, 5, 2) + '-' + Copy(LDigits, 7, 2);
    if (Length(LDigits) >= 14) and (StrToIntDef(Copy(LDigits, 9, 6), -1) >= 0) then
      Result := Result + ' ' + Copy(LDigits, 9, 2) + ':' + Copy(LDigits, 11, 2) + ':' + Copy(LDigits, 13, 2) + Copy(LDigits, 15, 20);
  end;
end;

function PdfMetaLines(const AText: string): TArray<string>;
const
  Keys: array[0..7] of string = ('Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer', 'CreationDate', 'ModDate');
  Names: array[0..7] of string = ('Title', 'Author', 'Subject', 'Keywords', 'Creator (program)', 'Producer (program)', 'Created', 'Last saved');
var
  I, P, Q: Integer;
  LValue: string;
begin
  Result := nil;
  for I := 0 to High(Keys) do
  begin
    P := Pos('/' + Keys[I], AText);
    while P > 0 do
    begin
      Q := P + 1 + Length(Keys[I]);
      while (Q <= Length(AText)) and CharInSet(AText[Q], [' ', #9, #10, #13]) do
        Inc(Q);
      if (Q <= Length(AText)) and ((AText[Q] = '(') or ((AText[Q] = '<') and (Q < Length(AText)) and (AText[Q + 1] <> '<'))) then
      begin
        LValue := PdfStringAt(AText, Q);
        if (I >= 6) then
          LValue := PdfDate(LValue);
        Add(Result, Names[I], LValue);
        Break;
      end;
      P := PosEx('/' + Keys[I], AText, P + 1);
    end;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// shortcut

function GuidV1Time(const B: TBytes; P: Integer): string;
var
  LTicks: UInt64;
  LVersion: Cardinal;
begin
  Result := '';
  LVersion := U16(B, P + 6) shr 12;
  if LVersion <> 1 then
    Exit;
  LTicks := U32(B, P) or (UInt64(U16(B, P + 4)) shl 32) or (UInt64(U16(B, P + 6) and $FFF) shl 48);
  // 100 ns steps since 1582-10-15
  if (LTicks = 0) or (LTicks > 3300000000000000000) then
    Exit;
  Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', EncodeDate(1582, 10, 15) + LTicks / 864000000000.0) + ' UTC';
end;

function GuidNode(const B: TBytes; P: Integer): string;
var
  I: Integer;
begin
  Result := '';
  if (P + 16 > Length(B)) or ((U16(B, P + 6) shr 12) <> 1) then
    Exit;
  for I := 10 to 15 do
  begin
    if Result <> '' then
      Result := Result + ':';
    Result := Result + IntToHex(B[P + I], 2);
  end;
  // a set low bit in the first byte means a random number, not the address of a card
  if (B[P + 10] and 1) <> 0 then
    Result := Result + ' (random number, not a card address)';
end;

function LnkMetaLines(const ABytes: TBytes): TArray<string>;
var
  LFlags: Cardinal;
  P, LInfo, LInfoSize, LVolume, LLabel, I, LSize, LSignature, LGuard: Integer;
  LMachine, LLabelText, LDriveType: string;
  LUnicode: Boolean;
  LCount: Integer;
begin
  Result := nil;
  if (Length(ABytes) < 76) or (U32(ABytes, 0) <> $4C) then
    Exit;
  LFlags := U32(ABytes, $14);
  LUnicode := (LFlags and $80) <> 0;
  Add(Result, 'Target created', MetaFileTime(U64(ABytes, $1C)));
  Add(Result, 'Target last used', MetaFileTime(U64(ABytes, $24)));
  Add(Result, 'Target last changed', MetaFileTime(U64(ABytes, $2C)));
  if U32(ABytes, $34) > 0 then
    Add(Result, 'Target size (bytes)', IntToStr(U32(ABytes, $34)));
  P := 76;
  if (LFlags and 1) <> 0 then
    Inc(P, 2 + Integer(U16(ABytes, P)));
  if (LFlags and 2) <> 0 then
  begin
    LInfo := P;
    LInfoSize := Integer(U32(ABytes, LInfo));
    if (LInfoSize >= 28) and (LInfo + LInfoSize <= Length(ABytes)) then
    begin
      if (U32(ABytes, LInfo + 8) and 1) <> 0 then
      begin
        LVolume := LInfo + Integer(U32(ABytes, LInfo + 12));
        if (LVolume + 16 <= LInfo + LInfoSize) and (LVolume > LInfo) then
        begin
          case U32(ABytes, LVolume + 4) of
            2: LDriveType := 'removable';
            3: LDriveType := 'fixed disk';
            4: LDriveType := 'network';
            5: LDriveType := 'CD-ROM';
            6: LDriveType := 'RAM disk';
          else
            LDriveType := '';
          end;
          Add(Result, 'Drive of the target (serial number)', IntToHex(U32(ABytes, LVolume + 8), 8) + IfThen(LDriveType <> '', ' (' + LDriveType + ')', ''));
          LLabel := LVolume + Integer(U32(ABytes, LVolume + 12));
          LLabelText := '';
          if (LLabel > LVolume) and (LLabel < LInfo + LInfoSize) and (U32(ABytes, LVolume + 12) <> $14) then
            while (LLabel < LInfo + LInfoSize) and (ABytes[LLabel] <> 0) and (Length(LLabelText) < 40) do
            begin
              LLabelText := LLabelText + Char(ABytes[LLabel]);
              Inc(LLabel);
            end;
          Add(Result, 'Drive label', LLabelText);
        end;
      end;
    end;
    if (LInfoSize <= 0) or (LInfo + LInfoSize > Length(ABytes)) then
      Exit;
    Inc(P, LInfoSize);
  end;
  // the strings (description, relative path, working folder, arguments, icon): skipped; the extra blocks follow them
  for I := 2 to 6 do
    if (LFlags and (Cardinal(1) shl I)) <> 0 then
    begin
      if P + 2 > Length(ABytes) then
        Exit;
      LCount := Integer(U16(ABytes, P));
      if LUnicode then
        Inc(P, 2 + LCount * 2)
      else
        Inc(P, 2 + LCount);
    end;
  LGuard := 0;
  while (P + 8 <= Length(ABytes)) and (LGuard < 64) do
  begin
    Inc(LGuard);
    LSize := Integer(U32(ABytes, P));
    LSignature := Integer(U32(ABytes, P + 4));
    if LSize < 4 then
      Break;
    // the tracker block: computer name and the identities of the drive and the file, made by the system that created the link
    if (LSignature = Integer($A0000003)) and (LSize >= $60) and (P + $60 <= Length(ABytes)) then
    begin
      LMachine := '';
      for I := 0 to 15 do
      begin
        if ABytes[P + 16 + I] = 0 then
          Break;
        LMachine := LMachine + Char(ABytes[P + 16 + I]);
      end;
      Add(Result, 'Computer where the shortcut was made', LMachine);
      Add(Result, 'Network card address in the file identity', GuidNode(ABytes, P + 48));
      Add(Result, 'Time in the file identity (when the target was created there)', GuidV1Time(ABytes, P + 48));
      Add(Result, 'Network card address in the first file identity', GuidNode(ABytes, P + 80));
      Add(Result, 'Time in the first file identity', GuidV1Time(ABytes, P + 80));
    end;
    Inc(P, LSize);
  end;
end;

end.
