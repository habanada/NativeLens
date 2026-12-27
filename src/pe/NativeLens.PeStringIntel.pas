// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeStringIntel;

// Strings of a PE file sorted by how interesting they are ("FLOSS-lite"):
// plain ASCII/UTF-16 strings are classified (URL, IP, path, registry key, ...),
// and two kinds of hidden strings are recovered: single-byte XOR encoded text
// and stack strings (text built byte by byte with mov [rsp+x], imm8).
// Own code; the rules are heuristics and meant to rank, not to decide.

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, System.Generics.Defaults;

type
  TStringKind = (skPlain, skUrl, skIpAddress, skDomain, skEmail, skFilePath, skRegistry,
    skCommand, skApiName, skBase64, skGuid, skUserAgent, skPrivilege, skPdbPath);

  TStringSource = (ssPlain, ssUtf16, ssXor, ssStack);

  TIntelString = record
    Offset: Int64;
    Text: string;
    Kind: TStringKind;
    Source: TStringSource;
    // XOR key for ssXor
    Key: Byte;
    // 0..100, higher = more interesting
    Score: Integer;
    Note: string;
  end;

  TStringIntel = TArray<TIntelString>;

function KindName(const AKind: TStringKind): string;
function SourceName(const ASource: TStringSource): string;
// Kind of one string (skPlain when it looks like nothing special) and its score.
function ClassifyString(const AText: string; out AScore: Integer; out ANote: string): TStringKind;
// Every string of the image, classified. ABytes is the whole file; ADecodeLimit caps the bytes
// searched for XOR text (0 = default 1 MB).
function AnalyzeStrings(const ABytes: TBytes; const AMinLength: Integer = 5;
  const ADecodeLimit: Integer = 0): TStringIntel;

implementation

uses
  System.Math, System.StrUtils, NativeLens.PeExtras;

const
  MaxStrings = 60000;
  DefaultDecodeLimit = 16 * 1024 * 1024;
  MinHiddenLength = 6;
  MinXorLength = 8;

var
  GApiHints: TDictionary<string, Boolean>;

function KindName(const AKind: TStringKind): string;
begin
  case AKind of
    skPlain: Result := 'string';
    skUrl: Result := 'URL';
    skIpAddress: Result := 'IP address';
    skDomain: Result := 'domain';
    skEmail: Result := 'e-mail';
    skFilePath: Result := 'file path';
    skRegistry: Result := 'registry key';
    skCommand: Result := 'command';
    skApiName: Result := 'API name';
    skBase64: Result := 'base64';
    skGuid: Result := 'GUID';
    skUserAgent: Result := 'user agent';
    skPrivilege: Result := 'privilege';
    skPdbPath: Result := 'PDB path';
  else
    Result := '';
  end;
end;

function SourceName(const ASource: TStringSource): string;
begin
  case ASource of
    ssPlain: Result := 'ASCII';
    ssUtf16: Result := 'UTF-16';
    ssXor: Result := 'XOR';
    ssStack: Result := 'stack';
  else
    Result := '';
  end;
end;

function IsHexChar(const C: Char): Boolean;
begin
  Result := CharInSet(C, ['0'..'9', 'a'..'f', 'A'..'F']);
end;

function LooksLikeIp(const AText: string): Boolean;
var
  LParts: TArray<string>;
  LPart: string;
  LValue: Integer;
begin
  Result := False;
  LParts := AText.Split(['.']);
  if Length(LParts) <> 4 then
    Exit;
  for LPart in LParts do
  begin
    if (LPart = '') or (Length(LPart) > 3) then
      Exit;
    if not TryStrToInt(LPart, LValue) then
      Exit;
    if (LValue < 0) or (LValue > 255) then
      Exit;
  end;
  // version numbers such as 1.0.0.0 or 6.1.0.0 are not addresses
  Result := StrToInt(LParts[0]) >= 1;
  if Result and (LParts[2] = '0') and (LParts[3] = '0') and (StrToInt(LParts[0]) <= 20) then
    Result := False;
end;

function LooksLikeDomain(const AText: string): Boolean;
const
  Tlds: array[0..23] of string = ('com', 'net', 'org', 'info', 'biz', 'ru', 'cn', 'de', 'uk',
    'io', 'xyz', 'top', 'tk', 'cc', 'to', 'me', 'onion', 'pw', 'su', 'ws', 'club', 'online',
    'site', 'live');
var
  LDot: Integer;
  LTld, LHost: string;
  C: Char;
  I: Integer;
begin
  Result := False;
  if (Length(AText) < 6) or (Length(AText) > 80) then
    Exit;
  LDot := LastDelimiter('.', AText);
  if LDot < 3 then
    Exit;
  LTld := LowerCase(Copy(AText, LDot + 1, MaxInt));
  LHost := Copy(AText, 1, LDot - 1);
  for I := 0 to High(Tlds) do
    if Tlds[I] = LTld then
    begin
      Result := True;
      Break;
    end;
  if not Result then
    Exit;
  for C in LHost do
    if not (CharInSet(C, ['a'..'z', 'A'..'Z', '0'..'9', '-', '.', '_'])) then
      Exit(False);
end;

function LooksLikeEmail(const AText: string): Boolean;
var
  LAt: Integer;
begin
  LAt := Pos('@', AText);
  Result := (LAt > 1) and (LAt < Length(AText) - 3) and (Pos('.', AText, LAt) > LAt + 1) and
    (Pos(' ', AText) = 0) and LooksLikeDomain(Copy(AText, LAt + 1, MaxInt));
end;

function LooksLikeGuid(const AText: string): Boolean;
var
  LText: string;
  I: Integer;
begin
  LText := AText;
  if (Length(LText) = 38) and (LText[1] = '{') and (LText[38] = '}') then
    LText := Copy(LText, 2, 36);
  Result := Length(LText) = 36;
  if not Result then
    Exit;
  for I := 1 to 36 do
    if (I in [9, 14, 19, 24]) then
    begin
      if LText[I] <> '-' then
        Exit(False);
    end
    else if not IsHexChar(LText[I]) then
      Exit(False);
end;

function LooksLikeBase64(const AText: string): Boolean;
var
  C: Char;
  LUpper, LLower, LDigit: Integer;
begin
  Result := False;
  if (Length(AText) < 24) or (Length(AText) mod 4 <> 0) then
    Exit;
  LUpper := 0;
  LLower := 0;
  LDigit := 0;
  for C in AText do
  begin
    if CharInSet(C, ['A'..'Z']) then
      Inc(LUpper)
    else if CharInSet(C, ['a'..'z']) then
      Inc(LLower)
    else if CharInSet(C, ['0'..'9']) then
      Inc(LDigit)
    else if not CharInSet(C, ['+', '/', '=']) then
      Exit;
  end;
  // all three classes present: a plain word or a hex string is not base64
  Result := (LUpper > 2) and (LLower > 2) and (LDigit > 0);
end;

function LooksLikeFilePath(const AText: string): Boolean;
begin
  Result := (Length(AText) > 6) and
    (((AText[2] = ':') and (AText[3] = '\') and CharInSet(AText[1], ['a'..'z', 'A'..'Z'])) or
     AText.StartsWith('\\') or AText.StartsWith('\??\') or
     (ContainsText(AText, '%appdata%') or ContainsText(AText, '%temp%') or
      ContainsText(AText, '%windir%') or ContainsText(AText, '%systemroot%') or
      ContainsText(AText, '%programdata%') or ContainsText(AText, '%userprofile%')));
end;

function LooksLikeRegistry(const AText: string): Boolean;
begin
  Result := AText.StartsWith('HKEY_', True) or AText.StartsWith('HKLM\', True) or
    AText.StartsWith('HKCU\', True) or AText.StartsWith('\Registry\', True) or
    ContainsText(AText, 'SOFTWARE\Microsoft\Windows\CurrentVersion') or
    ContainsText(AText, 'SYSTEM\CurrentControlSet');
end;

function LooksLikeCommand(const AText: string): Boolean;
var
  LLower: string;
begin
  LLower := LowerCase(AText);
  Result := ContainsText(LLower, 'cmd.exe') or ContainsText(LLower, 'powershell') or
    ContainsText(LLower, 'wscript') or ContainsText(LLower, 'mshta') or
    ContainsText(LLower, 'rundll32') or ContainsText(LLower, 'regsvr32') or
    ContainsText(LLower, 'schtasks') or ContainsText(LLower, 'certutil') or
    ContainsText(LLower, 'bitsadmin') or ContainsText(LLower, 'vssadmin') or
    ContainsText(LLower, 'wmic ') or ContainsText(LLower, 'net user') or
    ContainsText(LLower, 'netsh ') or ContainsText(LLower, 'taskkill') or
    ContainsText(LLower, ' -enc') or ContainsText(LLower, 'frombase64string') or
    ContainsText(LLower, 'invoke-expression') or ContainsText(LLower, 'downloadstring');
end;

function LooksLikeApiName(const AText: string): Boolean;
var
  C: Char;
begin
  Result := False;
  if (Length(AText) < 6) or (Length(AText) > 48) then
    Exit;
  if not CharInSet(AText[1], ['A'..'Z']) then
    Exit;
  for C in AText do
    if not CharInSet(C, ['a'..'z', 'A'..'Z', '0'..'9', '_']) then
      Exit;
  // mixed case without spaces, and a known verb/prefix or name
  Result := GApiHints.ContainsKey(LowerCase(AText));
end;

procedure InitApiHints;
const
  Names: array[0..59] of string = ('virtualalloc', 'virtualallocex', 'virtualprotect',
    'virtualprotectex', 'writeprocessmemory', 'readprocessmemory', 'createremotethread',
    'openprocess', 'loadlibrarya', 'loadlibraryw', 'getprocaddress', 'createprocessa',
    'createprocessw', 'winexec', 'shellexecutea', 'shellexecutew', 'urldownloadtofilea',
    'urldownloadtofilew', 'internetopena', 'internetopenurla', 'internetreadfile',
    'ntallocatevirtualmemory', 'ntprotectvirtualmemory', 'ntwritevirtualmemory',
    'ntcreatethreadex', 'ntunmapviewofsection', 'queueuserapc', 'setthreadcontext',
    'resumethread', 'suspendthread', 'createtoolhelp32snapshot', 'regsetvaluea',
    'regsetvalueexa', 'regsetvalueexw', 'regcreatekeyexa', 'createservicea', 'createservicew',
    'adjusttokenprivileges', 'isdebuggerpresent', 'checkremotedebuggerpresent',
    'setwindowshookexa', 'setwindowshookexw', 'getasynckeystate', 'cryptencrypt', 'cryptdecrypt',
    'cryptunprotectdata', 'minidumpwritedump', 'amsiscanbuffer', 'etweventwrite',
    'createfilemappinga', 'mapviewoffile', 'createmutexa', 'createmutexw', 'findfirstfilea',
    'deletefilea', 'movefileexa', 'wsastartup', 'connect', 'send', 'recv');
var
  I: Integer;
begin
  for I := 0 to High(Names) do
    GApiHints.AddOrSetValue(Names[I], True);
end;

function ClassifyString(const AText: string; out AScore: Integer; out ANote: string): TStringKind;
var
  LLower: string;
begin
  AScore := 0;
  ANote := '';
  Result := skPlain;
  if AText = '' then
    Exit;
  LLower := LowerCase(AText);
  if LLower.StartsWith('http://') or LLower.StartsWith('https://') or LLower.StartsWith('ftp://') or
    LLower.StartsWith('tcp://') or LLower.StartsWith('ws://') or LLower.StartsWith('wss://') then
  begin
    AScore := 80;
    // well-known vendor URLs are mostly licence or schema references
    if ContainsText(LLower, 'microsoft.com') or ContainsText(LLower, 'w3.org') or
      ContainsText(LLower, 'schemas.') or ContainsText(LLower, 'verisign') or
      ContainsText(LLower, 'digicert') or ContainsText(LLower, 'symantec') or
      ContainsText(LLower, 'globalsign') or ContainsText(LLower, 'sectigo') then
    begin
      AScore := 20;
      ANote := 'schema, certificate or vendor URL';
    end;
    Exit(skUrl);
  end;
  if LLower.StartsWith('mozilla/') or ContainsText(LLower, 'user-agent:') then
  begin
    AScore := 60;
    Exit(skUserAgent);
  end;
  if LooksLikeIp(AText) then
  begin
    AScore := 70;
    Exit(skIpAddress);
  end;
  if LooksLikeEmail(AText) then
  begin
    AScore := 40;
    Exit(skEmail);
  end;
  if LooksLikeRegistry(AText) then
  begin
    AScore := 60;
    if ContainsText(LLower, '\run') or ContainsText(LLower, 'winlogon') or
      ContainsText(LLower, 'image file execution') then
    begin
      AScore := 85;
      ANote := 'autorun location';
    end;
    Exit(skRegistry);
  end;
  if LooksLikeCommand(AText) then
  begin
    AScore := 75;
    Exit(skCommand);
  end;
  if AText.StartsWith('Se') and AText.EndsWith('Privilege') then
  begin
    AScore := 55;
    Exit(skPrivilege);
  end;
  if ContainsText(LLower, '.pdb') and (LooksLikeFilePath(AText) or ContainsText(AText, '\')) then
  begin
    AScore := 35;
    ANote := 'build machine path';
    Exit(skPdbPath);
  end;
  if LooksLikeFilePath(AText) then
  begin
    AScore := 45;
    if ContainsText(LLower, '\temp\') or ContainsText(LLower, '%temp%') or
      ContainsText(LLower, '\appdata\') or ContainsText(LLower, '%appdata%') or
      ContainsText(LLower, '\users\public') or ContainsText(LLower, '\programdata\') then
    begin
      AScore := 65;
      ANote := 'user-writable location';
    end;
    Exit(skFilePath);
  end;
  if LooksLikeGuid(AText) then
  begin
    AScore := 15;
    Exit(skGuid);
  end;
  if LooksLikeDomain(AText) then
  begin
    AScore := 65;
    Exit(skDomain);
  end;
  if LooksLikeApiName(AText) then
  begin
    AScore := 30;
    Exit(skApiName);
  end;
  if LooksLikeBase64(AText) then
  begin
    AScore := 40;
    Exit(skBase64);
  end;
  // long plain strings carry a little information, short ones none
  AScore := Min(10, Length(AText) div 8);
end;

procedure AddClassified(const AList: TList<TIntelString>; const AText: string; const AOffset: Int64;
  const ASource: TStringSource; const AKey: Byte);
var
  LItem: TIntelString;
begin
  LItem.Offset := AOffset;
  LItem.Text := AText;
  LItem.Source := ASource;
  LItem.Key := AKey;
  LItem.Kind := ClassifyString(AText, LItem.Score, LItem.Note);
  // hidden strings are rare: even a plain looking one deserves attention
  if ASource in [ssXor, ssStack] then
    LItem.Score := Min(100, LItem.Score + 25);
  AList.Add(LItem);
end;

function IsPrintableByte(const B: Byte): Boolean;
begin
  Result := (B >= 32) and (B < 127);
end;

// XOR encoded text, found the way XORSearch does it: not by decoding everything with every key (that
// turns padding and random data into "text"), but by looking for text that is known to occur in malware.
// The difference between two neighbouring bytes does not depend on the key, so one pass per known text
// finds every key at once; the key follows from the first byte, the match is verified, and the printable
// text around it is decoded and classified.
const
  XorCribs: array[0..39] of AnsiString = (
    'http://', 'https://', 'ftp://', 'HKEY_', 'HKLM\', 'HKCU\', 'SOFTWARE\', 'Software\Microsoft',
    '\Windows\', '\System32\', '\AppData\', '%APPDATA%', '%TEMP%', 'cmd.exe', 'cmd /c', 'powershell',
    'rundll32', 'regsvr32', 'schtasks', 'wscript', 'User-Agent', 'Mozilla/', 'This program', 'kernel32',
    'LoadLibrary', 'GetProcAddress', 'VirtualAlloc', 'CreateProcess', 'WriteProcessMemory',
    'URLDownloadToFile', 'WinExec', 'ShellExecute', 'Content-Type', 'POST /', 'GET /', 'password',
    'Password', '.onion', 'bitcoin', 'Bitcoin');
  MaxXorText = 512;

procedure FindXorStrings(const ABytes: TBytes; const ALimit: Integer; const AList: TList<TIntelString>);
var
  LEnd, LCrib, I, J, LLength, LFrom, LTo, LKey: Integer;
  LMatch: Boolean;
  LDiff: array of Byte;
  LText: string;
  LSeen: TDictionary<string, Boolean>;
  LBuilder: TStringBuilder;
begin
  LEnd := Min(Length(ABytes), ALimit);
  if LEnd < MinHiddenLength then
    Exit;
  LSeen := TDictionary<string, Boolean>.Create;
  LBuilder := TStringBuilder.Create;
  try
    for LCrib := 0 to High(XorCribs) do
    begin
      LLength := Length(XorCribs[LCrib]);
      SetLength(LDiff, LLength - 1);
      for J := 0 to LLength - 2 do
        LDiff[J] := Byte(XorCribs[LCrib][J + 1]) xor Byte(XorCribs[LCrib][J + 2]);
      for I := 0 to LEnd - LLength do
      begin
        if (ABytes[I] xor ABytes[I + 1]) <> LDiff[0] then
          Continue;
        LKey := ABytes[I] xor Byte(XorCribs[LCrib][1]);
        // key 0 is the plain text, which the ordinary string search has already found
        if LKey = 0 then
          Continue;
        LMatch := True;
        for J := 1 to LLength - 1 do
          if (ABytes[I + J] xor LKey) <> Byte(XorCribs[LCrib][J + 1]) then
          begin
            LMatch := False;
            Break;
          end;
        if not LMatch then
          Continue;
        // the printable text around the match; a zero byte (padding, terminator) ends it
        LFrom := I;
        while (LFrom > 0) and (I - LFrom < MaxXorText) and (ABytes[LFrom - 1] <> 0) and
          IsPrintableByte(ABytes[LFrom - 1] xor LKey) do
          Dec(LFrom);
        LTo := I + LLength;
        while (LTo < LEnd) and (LTo - I < MaxXorText) and (ABytes[LTo] <> 0) and
          IsPrintableByte(ABytes[LTo] xor LKey) do
          Inc(LTo);
        LBuilder.Clear;
        for J := LFrom to LTo - 1 do
          LBuilder.Append(Char(ABytes[J] xor LKey));
        LText := LBuilder.ToString;
        if LSeen.ContainsKey(LText) then
          Continue;
        LSeen.Add(LText, True);
        AddClassified(AList, LText, LFrom, ssXor, Byte(LKey));
      end;
    end;
  finally
    LBuilder.Free;
    LSeen.Free;
  end;
end;

// Stack strings: runs of "mov byte ptr [rsp/rbp+disp8], imm8" (C6 44 24 xx ib / C6 45 xx ib) and the
// dword form (C7 44 24 xx imm32 / C7 45 xx imm32) whose immediates are printable text.
procedure FindStackStrings(const ABytes: TBytes; const AList: TList<TIntelString>);
var
  I, LLength, LStep: Integer;
  LBuilder: TStringBuilder;
  LStart: Integer;
  LValue: Cardinal;
  J: Integer;
  LMatched: Boolean;
  LText: string;

  procedure Flush;
  begin
    LText := LBuilder.ToString;
    if Length(LText) >= MinHiddenLength then
      AddClassified(AList, LText, LStart, ssStack, 0);
    LBuilder.Clear;
    LStart := -1;
  end;

begin
  LLength := Length(ABytes);
  LBuilder := TStringBuilder.Create;
  try
    LStart := -1;
    I := 0;
    while I < LLength - 5 do
    begin
      LMatched := False;
      LStep := 0;
      if (ABytes[I] = $C6) and (ABytes[I + 1] = $44) and (ABytes[I + 2] = $24) and IsPrintableByte(ABytes[I + 4]) then
      begin
        LStep := 5;
        if LStart < 0 then
          LStart := I;
        LBuilder.Append(Char(ABytes[I + 4]));
        LMatched := True;
      end
      else if (ABytes[I] = $C6) and (ABytes[I + 1] = $45) and IsPrintableByte(ABytes[I + 3]) then
      begin
        LStep := 4;
        if LStart < 0 then
          LStart := I;
        LBuilder.Append(Char(ABytes[I + 3]));
        LMatched := True;
      end
      else if (ABytes[I] = $C7) and (ABytes[I + 1] = $44) and (ABytes[I + 2] = $24) and (I + 8 < LLength) then
      begin
        LValue := PCardinal(@ABytes[I + 4])^;
        if IsPrintableByte(Byte(LValue)) and IsPrintableByte(Byte(LValue shr 8)) and
          IsPrintableByte(Byte(LValue shr 16)) and IsPrintableByte(Byte(LValue shr 24)) then
        begin
          LStep := 8;
          if LStart < 0 then
            LStart := I;
          for J := 0 to 3 do
            LBuilder.Append(Char(Byte(LValue shr (8 * J))));
          LMatched := True;
        end;
      end;
      if LMatched then
        Inc(I, LStep)
      else
      begin
        if LStart >= 0 then
          Flush;
        Inc(I);
      end;
    end;
    if LStart >= 0 then
      Flush;
  finally
    LBuilder.Free;
  end;
end;

function AnalyzeStrings(const ABytes: TBytes; const AMinLength: Integer; const ADecodeLimit: Integer): TStringIntel;
var
  LList: TList<TIntelString>;
  LFound: TArray<TFoundString>;
  LItem: TFoundString;
  LSource: TStringSource;
  LLimit: Integer;
begin
  LList := TList<TIntelString>.Create;
  try
    LFound := ExtractStrings(ABytes, AMinLength, MaxStrings);
    for LItem in LFound do
    begin
      if LItem.Unicode then
        LSource := ssUtf16
      else
        LSource := ssPlain;
      AddClassified(LList, LItem.Text, LItem.Offset, LSource, 0);
    end;
    LLimit := ADecodeLimit;
    if LLimit <= 0 then
      LLimit := DefaultDecodeLimit;
    FindXorStrings(ABytes, LLimit, LList);
    FindStackStrings(ABytes, LList);
    LList.Sort(TComparer<TIntelString>.Construct(
      function(const ALeft, ARight: TIntelString): Integer
      begin
        Result := ARight.Score - ALeft.Score;
        if Result = 0 then
          Result := CompareValue(ALeft.Offset, ARight.Offset);
      end));
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

initialization
  GApiHints := TDictionary<string, Boolean>.Create;
  InitApiHints;

finalization
  GApiHints.Free;

end.
