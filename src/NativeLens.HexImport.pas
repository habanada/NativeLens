// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexImport;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Text forms of firmware and data that the hex editor opens as bytes: Intel HEX and Motorola S-records (with their checksums), a hex text (what is pasted from a dump: with or without
// addresses) and the type of a file by its first bytes (magic numbers). No window code.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  THexTextKind = (htNone, htIntelHex, htSRecord, htHexDump);

// Intel HEX or S-record or a hex dump, from the first lines
function DetectHexText(const AText: string): THexTextKind;

// The bytes of an Intel HEX file from the lowest to the highest address (the gaps are FF, as in an erased flash), ABase = the lowest address. Every checksum is tested. At most
// 64 MB between the lowest and the highest address.
function ParseIntelHex(const AText: string; out AData: TBytes; out ABase: UInt64; out AError: string): Boolean;
// the same for Motorola S-records (S1, S2, S3 data; the checksum is the ones complement of the sum)
function ParseSRecord(const AText: string; out AData: TBytes; out ABase: UInt64; out AError: string): Boolean;
// A hex dump: bytes as hex digits ("48 8B 05", "488B05", "0x48, 0x8B"), with or without an address column in front ("00000010:", "0x10  ") and with a text column behind (two or
// more spaces, or | | ) that is left out. At most 256 MB.
function ParseHexDumpText(const AText: string; out AData: TBytes; out AError: string): Boolean;

// what the first bytes say a file is: a name like "PNG image" and the usual extension; '' when nothing is known
function DetectFileType(const AData: TBytes; out AExtension: string): string;

implementation

function HexDigit(const C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - Ord('0');
    'a'..'f': Result := Ord(C) - Ord('a') + 10;
    'A'..'F': Result := Ord(C) - Ord('A') + 10;
  else
    Result := -1;
  end;
end;

// the bytes of a run of hex digits; False when it is not an even number of digits
function HexRun(const AText: string; out ABytes: TBytes): Boolean;
var
  I: Integer;
begin
  SetLength(ABytes, 0);
  if (Length(AText) = 0) or (Length(AText) mod 2 <> 0) then
    Exit(False);
  SetLength(ABytes, Length(AText) div 2);
  for I := 0 to High(ABytes) do
  begin
    if (HexDigit(AText[I * 2 + 1]) < 0) or (HexDigit(AText[I * 2 + 2]) < 0) then
      Exit(False);
    ABytes[I] := Byte(HexDigit(AText[I * 2 + 1]) * 16 + HexDigit(AText[I * 2 + 2]));
  end;
  Result := True;
end;

function DetectHexText(const AText: string): THexTextKind;
var
  LLines: TStringList;
  I, LIntel, LS, LOther: Integer;
  LLine: string;
begin
  Result := htNone;
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    LIntel := 0;
    LS := 0;
    LOther := 0;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := Trim(LLines[I]);
      if LLine = '' then
        Continue;
      if LIntel + LS + LOther >= 6 then
        Break;
      if (LLine[1] = ':') and (Length(LLine) >= 11) then
        Inc(LIntel)
      else if (UpCase(LLine[1]) = 'S') and (Length(LLine) >= 10) and CharInSet(LLine[2], ['0'..'9']) then
        Inc(LS)
      else
        Inc(LOther);
    end;
    if (LIntel > 0) and (LOther = 0) and (LS = 0) then
      Exit(htIntelHex);
    if (LS > 0) and (LOther = 0) and (LIntel = 0) then
      Exit(htSRecord);
    if LIntel + LS + LOther > 0 then
      Result := htHexDump;
  finally
    LLines.Free;
  end;
end;

// the bytes are put at their addresses: AAddress, AValues; AMin/AMax: the covered range
type
  TPlaced = record
    Address: Int64;
    Data: TBytes;
  end;

function Assemble(const APlaced: TArray<TPlaced>; out AData: TBytes; out ABase: UInt64; out AError: string): Boolean;
var
  I, J: Integer;
  LMin, LMax: Int64;
begin
  Result := False;
  SetLength(AData, 0);
  ABase := 0;
  if Length(APlaced) = 0 then
  begin
    AError := 'no data records';
    Exit;
  end;
  LMin := High(Int64);
  LMax := -1;
  for I := 0 to High(APlaced) do
    if Length(APlaced[I].Data) > 0 then
    begin
      if APlaced[I].Address < LMin then
        LMin := APlaced[I].Address;
      if APlaced[I].Address + Length(APlaced[I].Data) - 1 > LMax then
        LMax := APlaced[I].Address + Length(APlaced[I].Data) - 1;
    end;
  if LMax < 0 then
  begin
    AError := 'no data records';
    Exit;
  end;
  if LMax - LMin + 1 > Int64(64) * 1024 * 1024 then
  begin
    AError := 'the addresses reach over more than 64 MB';
    Exit;
  end;
  SetLength(AData, LMax - LMin + 1);
  for I := 0 to High(AData) do
    AData[I] := $FF;
  for I := 0 to High(APlaced) do
    for J := 0 to High(APlaced[I].Data) do
      AData[APlaced[I].Address - LMin + J] := APlaced[I].Data[J];
  ABase := UInt64(LMin);
  Result := True;
end;

function ParseIntelHex(const AText: string; out AData: TBytes; out ABase: UInt64; out AError: string): Boolean;
var
  LLines: TStringList;
  LPlaced: TArray<TPlaced>;
  I, J, LCount, LSum: Integer;
  LLine: string;
  LRec: TBytes;
  LExt: Int64;
  LType: Integer;
begin
  Result := False;
  SetLength(AData, 0);
  ABase := 0;
  AError := '';
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    LExt := 0;
    LCount := 0;
    SetLength(LPlaced, 0);
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := Trim(LLines[I]);
      if LLine = '' then
        Continue;
      if LLine[1] <> ':' then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': a record starts with a colon';
        Exit;
      end;
      if not HexRun(Copy(LLine, 2, MaxInt), LRec) or (Length(LRec) < 5) then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the record is no hex digits or too short';
        Exit;
      end;
      if Length(LRec) <> LRec[0] + 5 then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the length of the record does not fit its byte count';
        Exit;
      end;
      LSum := 0;
      for J := 0 to High(LRec) do
        LSum := (LSum + LRec[J]) and $FF;
      if LSum <> 0 then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the checksum is wrong';
        Exit;
      end;
      LType := LRec[3];
      case LType of
        0:
          begin
            SetLength(LPlaced, Length(LPlaced) + 1);
            LPlaced[High(LPlaced)].Address := LExt + (Integer(LRec[1]) shl 8) + LRec[2];
            LPlaced[High(LPlaced)].Data := Copy(LRec, 4, LRec[0]);
            Inc(LCount);
          end;
        1: Break;
        2: LExt := ((Int64(LRec[4]) shl 8) + LRec[5]) * 16;
        4: LExt := ((Int64(LRec[4]) shl 8) + LRec[5]) shl 16;
        3, 5: ;
      else
        AError := 'line ' + IntToStr(I + 1) + ': the record type ' + IntToStr(LType) + ' is not known';
        Exit;
      end;
    end;
  finally
    LLines.Free;
  end;
  Result := Assemble(LPlaced, AData, ABase, AError);
end;

function ParseSRecord(const AText: string; out AData: TBytes; out ABase: UInt64; out AError: string): Boolean;
var
  LLines: TStringList;
  LPlaced: TArray<TPlaced>;
  I, J, LSum, LAddrLen: Integer;
  LLine: string;
  LRec: TBytes;
  LAddr: Int64;
begin
  Result := False;
  SetLength(AData, 0);
  ABase := 0;
  AError := '';
  LLines := TStringList.Create;
  try
    LLines.Text := AText;
    SetLength(LPlaced, 0);
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := Trim(LLines[I]);
      if LLine = '' then
        Continue;
      if (UpCase(LLine[1]) <> 'S') or (Length(LLine) < 10) or not CharInSet(LLine[2], ['0'..'9']) then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': an S-record starts with S and a digit';
        Exit;
      end;
      if not HexRun(Copy(LLine, 3, MaxInt), LRec) or (Length(LRec) < 4) then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the record is no hex digits or too short';
        Exit;
      end;
      if Length(LRec) <> LRec[0] + 1 then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the length of the record does not fit its byte count';
        Exit;
      end;
      // the checksum: the ones complement of the sum of count, address and data
      LSum := 0;
      for J := 0 to High(LRec) - 1 do
        LSum := (LSum + LRec[J]) and $FF;
      if (not LSum and $FF) <> LRec[High(LRec)] then
      begin
        AError := 'line ' + IntToStr(I + 1) + ': the checksum is wrong';
        Exit;
      end;
      case LLine[2] of
        '1': LAddrLen := 2;
        '2': LAddrLen := 3;
        '3': LAddrLen := 4;
      else
        LAddrLen := 0;
      end;
      if LAddrLen > 0 then
      begin
        LAddr := 0;
        for J := 1 to LAddrLen do
          LAddr := (LAddr shl 8) or LRec[J];
        SetLength(LPlaced, Length(LPlaced) + 1);
        LPlaced[High(LPlaced)].Address := LAddr;
        LPlaced[High(LPlaced)].Data := Copy(LRec, 1 + LAddrLen, LRec[0] - 1 - LAddrLen);
      end;
    end;
  finally
    LLines.Free;
  end;
  Result := Assemble(LPlaced, AData, ABase, AError);
end;

function ParseHexDumpText(const AText: string; out AData: TBytes; out AError: string): Boolean;
var
  LLines: TStringList;
  I, J, K, LPos, LCount: Integer;
  LLine, LToken: string;
  LTokens: TStringList;
  LBytes: TBytes;
  LFirst: Boolean;
  LCut: Integer;
  LAllShort: Boolean;
begin
  Result := False;
  SetLength(AData, 0);
  AError := '';
  LLines := TStringList.Create;
  LTokens := TStringList.Create;
  try
    LLines.Text := AText;
    LCount := 0;
    SetLength(AData, 0);
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      // the text column behind: after a | or after 3 blanks following the bytes
      LCut := Pos('|', LLine);
      if LCut > 0 then
        LLine := Copy(LLine, 1, LCut - 1);
      LLine := StringReplace(StringReplace(StringReplace(LLine, ',', ' ', [rfReplaceAll]), #9, ' ', [rfReplaceAll]), '0x', ' ', [rfReplaceAll, rfIgnoreCase]);
      LTokens.Clear;
      LTokens.Delimiter := ' ';
      LTokens.StrictDelimiter := True;
      LTokens.DelimitedText := Trim(LLine);
      LFirst := True;
      for J := 0 to LTokens.Count - 1 do
      begin
        LToken := Trim(LTokens[J]);
        if LToken = '' then
          Continue;
        // an address in front: a token with a colon ("00000010:"), or a first token of 6 to 16 digits followed by tokens of two digits only (hexdump -C, "00000010  48 8B ...")
        if LFirst then
        begin
          LFirst := False;
          if LToken[Length(LToken)] = ':' then
            Continue;
          if (Length(LToken) >= 6) and (Length(LToken) <= 16) and (LTokens.Count >= 3) then
          begin
            LAllShort := True;
            for K := J + 1 to LTokens.Count - 1 do
              if (Trim(LTokens[K]) <> '') and (Length(Trim(LTokens[K])) <> 2) then
              begin
                LAllShort := False;
                Break;
              end;
            if LAllShort then
              Continue;
          end;
        end;
        if (Length(LToken) = 2) or ((Length(LToken) > 2) and (Length(LToken) mod 2 = 0)) then
        begin
          if not HexRun(LToken, LBytes) then
            // not hex: the text column starts here
            Break;
          if LCount + Length(LBytes) > 256 * 1024 * 1024 then
          begin
            AError := 'more than 256 MB';
            Exit;
          end;
          if LCount + Length(LBytes) > Length(AData) then
            SetLength(AData, (LCount + Length(LBytes)) * 2 + 64);
          for K := 0 to High(LBytes) do
            AData[LCount + K] := LBytes[K];
          Inc(LCount, Length(LBytes));
        end
        else
          // a token that is no byte: the text column
          Break;
      end;
    end;
    SetLength(AData, LCount);
    LPos := LCount;
    Result := LPos > 0;
    if not Result then
      AError := 'no hex bytes found in the text';
  finally
    LTokens.Free;
    LLines.Free;
  end;
end;

type
  TMagic = record
    Offset: Integer;
    Bytes: string;
    Name: string;
    Ext: string;
  end;

const
  Magics: array[0..46] of TMagic = (
    (Offset: 0; Bytes: '4D5A'; Name: 'DOS / Windows executable (MZ)'; Ext: 'exe'),
    (Offset: 0; Bytes: '7F454C46'; Name: 'ELF executable'; Ext: 'elf'),
    (Offset: 0; Bytes: '89504E470D0A1A0A'; Name: 'PNG image'; Ext: 'png'),
    (Offset: 0; Bytes: 'FFD8FF'; Name: 'JPEG image'; Ext: 'jpg'),
    (Offset: 0; Bytes: '47494638'; Name: 'GIF image'; Ext: 'gif'),
    (Offset: 0; Bytes: '504B0304'; Name: 'ZIP archive (also docx, xlsx, jar, apk)'; Ext: 'zip'),
    (Offset: 0; Bytes: '504B0506'; Name: 'ZIP archive (empty)'; Ext: 'zip'),
    (Offset: 0; Bytes: '526172211A0700'; Name: 'RAR archive'; Ext: 'rar'),
    (Offset: 0; Bytes: '526172211A070100'; Name: 'RAR 5 archive'; Ext: 'rar'),
    (Offset: 0; Bytes: '377ABCAF271C'; Name: '7-Zip archive'; Ext: '7z'),
    (Offset: 0; Bytes: '1F8B08'; Name: 'gzip data'; Ext: 'gz'),
    (Offset: 0; Bytes: '425A68'; Name: 'bzip2 data'; Ext: 'bz2'),
    (Offset: 0; Bytes: 'FD377A585A00'; Name: 'xz data'; Ext: 'xz'),
    (Offset: 0; Bytes: '28B52FFD'; Name: 'Zstandard data'; Ext: 'zst'),
    (Offset: 0; Bytes: '255044462D'; Name: 'PDF document'; Ext: 'pdf'),
    (Offset: 0; Bytes: 'D0CF11E0A1B11AE1'; Name: 'OLE2 compound file (old Office, msi)'; Ext: 'doc'),
    (Offset: 0; Bytes: '53514C69746520666F726D6174203300'; Name: 'SQLite database'; Ext: 'db'),
    (Offset: 0; Bytes: 'CAFEBABE'; Name: 'Java class or Mach-O fat binary'; Ext: 'class'),
    (Offset: 0; Bytes: 'FEEDFACE'; Name: 'Mach-O executable (32 bit)'; Ext: 'macho'),
    (Offset: 0; Bytes: 'FEEDFACF'; Name: 'Mach-O executable (64 bit)'; Ext: 'macho'),
    (Offset: 0; Bytes: 'CFFAEDFE'; Name: 'Mach-O executable (64 bit, little endian)'; Ext: 'macho'),
    (Offset: 0; Bytes: '0061736D'; Name: 'WebAssembly module'; Ext: 'wasm'),
    (Offset: 0; Bytes: '424D'; Name: 'BMP image'; Ext: 'bmp'),
    (Offset: 0; Bytes: '00000100'; Name: 'Windows icon'; Ext: 'ico'),
    (Offset: 0; Bytes: '49492A00'; Name: 'TIFF image (little endian)'; Ext: 'tif'),
    (Offset: 0; Bytes: '4D4D002A'; Name: 'TIFF image (big endian)'; Ext: 'tif'),
    (Offset: 0; Bytes: '52494646'; Name: 'RIFF container (wav, avi, webp)'; Ext: 'riff'),
    (Offset: 0; Bytes: '494433'; Name: 'MP3 audio (ID3)'; Ext: 'mp3'),
    (Offset: 0; Bytes: '4F676753'; Name: 'Ogg container'; Ext: 'ogg'),
    (Offset: 0; Bytes: '664C6143'; Name: 'FLAC audio'; Ext: 'flac'),
    (Offset: 4; Bytes: '66747970'; Name: 'MP4 / MOV container'; Ext: 'mp4'),
    (Offset: 257; Bytes: '7573746172'; Name: 'tar archive'; Ext: 'tar'),
    (Offset: 0; Bytes: 'D4C3B2A1'; Name: 'pcap capture (little endian)'; Ext: 'pcap'),
    (Offset: 0; Bytes: 'A1B2C3D4'; Name: 'pcap capture (big endian)'; Ext: 'pcap'),
    (Offset: 0; Bytes: '0A0D0D0A'; Name: 'pcapng capture'; Ext: 'pcapng'),
    (Offset: 0; Bytes: '4C0000000114020000000000C000000000000046'; Name: 'Windows shortcut (.lnk)'; Ext: 'lnk'),
    (Offset: 0; Bytes: '6465780A'; Name: 'Android dex'; Ext: 'dex'),
    (Offset: 0; Bytes: '456C6646696C6500'; Name: 'Windows event log (evtx)'; Ext: 'evtx'),
    (Offset: 0; Bytes: '72656766'; Name: 'Windows registry hive'; Ext: 'hiv'),
    (Offset: 0; Bytes: '4D534346'; Name: 'Cabinet archive'; Ext: 'cab'),
    (Offset: 0; Bytes: '7B5C72746631'; Name: 'RTF document'; Ext: 'rtf'),
    (Offset: 0; Bytes: '3C3F786D6C'; Name: 'XML text'; Ext: 'xml'),
    (Offset: 0; Bytes: '23212F'; Name: 'script with a #! line'; Ext: 'sh'),
    (Offset: 0; Bytes: '4D5A90000300000004000000FFFF0000'; Name: 'DOS / Windows executable (MZ, usual header)'; Ext: 'exe'),
    (Offset: 0; Bytes: '55505821'; Name: 'UPX packed data'; Ext: 'upx'),
    (Offset: 0; Bytes: '4D5341'; Name: 'MS compressed file'; Ext: 'cmp'),
    (Offset: 0; Bytes: '434F4D4D'; Name: 'unknown COMM data'; Ext: 'bin'));

function DetectFileType(const AData: TBytes; out AExtension: string): string;
var
  I, J, LLen, LBest: Integer;
  LBytes: TBytes;
  LOk: Boolean;
begin
  Result := '';
  AExtension := '';
  LBest := 0;
  for I := 0 to High(Magics) do
  begin
    if not HexRun(Magics[I].Bytes, LBytes) then
      Continue;
    LLen := Length(LBytes);
    if Magics[I].Offset + LLen > Length(AData) then
      Continue;
    LOk := True;
    for J := 0 to LLen - 1 do
      if AData[Magics[I].Offset + J] <> LBytes[J] then
      begin
        LOk := False;
        Break;
      end;
    // the longest magic wins (a usual MZ header is more than just MZ)
    if LOk and (LLen > LBest) then
    begin
      LBest := LLen;
      Result := Magics[I].Name;
      AExtension := Magics[I].Ext;
    end;
  end;
end;

end.
