// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Ioc;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Indicators of compromise that a program carries as text: URLs, IP addresses, domain names, e-mail addresses, registry keys, file paths,
// user agents, PDB paths and candidates for crypto wallet addresses, found in the ASCII and UTF-16 strings of the file bytes (and in extra text, for example
// strings that an earlier step decrypted). Nothing is run and nothing is resolved or contacted.
// A hit is a text that LOOKS like an indicator, not a proof that the program uses it: a text in a library or in a certificate looks the same. Hosts that
// every signed Windows program carries (schema and certificate servers) are marked "common" and a list can be filtered by it. None of the hits is marked
// as "to_ids" in the MISP output on purpose: a person decides which ones go to a detection system.
// Output: a CSV (kind, value, source, offset, common), plain text for reading and a MISP event (JSON) that MISP imports.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Pseudo.GoTexts;

type
  TIocItem = record
    Kind: string;       // url, ip, domain, email, regkey, path, user-agent, pdb, btc, sha256, sha1, md5, imphash
    Value: string;
    Source: string;     // ascii, utf16, extra, file
    Offset: Int64;      // -1 when it has none
    Common: Boolean;    // a host that every signed program carries (certificate and schema servers)
  end;
  TIocItems = array of TIocItem;

  TIocInput = record
    FileName: string;
    Bytes: TBytes;
    Sha256, Sha1, Md5, Imphash: string;   // as the caller has them; empty ones are left out
    ExtraText: string;                    // more text to read, lines separated; source "extra"
    TextEnds: TGoTextEnds;                // a Go program: where its texts end (they have no terminating zero)
  end;

// every indicator of the input, each kind at most 500 times, same value only once; order: hashes first, then by kind and offset
function FindIocs(const AInput: TIocInput): TIocItems;

function IocCsv(const AItems: TIocItems): string;
function IocText(const AFileName: string; const AItems: TIocItems): string;
// a MISP event: {"Event": {"info": ..., "Attribute": [...]}}
function IocMispJson(const AFileName: string; const AItems: TIocItems): string;

// pieces that the tests use
function IocIsIPv4(const AText: string; out ANormalized: string): Boolean;
function IocIsDomain(const AText: string): Boolean;
function IocIsCommonHost(const AHost: string): Boolean;

implementation

uses
  {$IFDEF FPC}Classes, StrUtils{$ELSE}System.Classes, System.StrUtils{$ENDIF}, NativeLens.Shellcode;

const
  MaxPerKind = 500;
  MaxText = 400;
  MinString = 5;

  // top level domains that are accepted for a bare name; a short list on purpose, so that file names (kernel32.dll) are not read as hosts
  Tlds: array[0..59] of string = (
    'com', 'net', 'org', 'info', 'biz', 'edu', 'gov', 'int', 'mil', 'io', 'co', 'me', 'tv', 'cc', 'ws', 'xyz', 'top', 'site', 'online', 'club',
    'ru', 'su', 'cn', 'de', 'uk', 'us', 'fr', 'it', 'nl', 'pl', 'br', 'in', 'jp', 'kr', 'ir', 'ua', 'tr', 'es', 'cz', 'ch',
    'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'to', 'ly', 'sh', 'vn', 'id', 'pk', 'ro', 'bg', 'hu', 'eu', 'onion', 'bit', 'ink', 'icu');

  // hosts of certificate authorities, schemas and the like that nearly every signed or XML-using program carries
  CommonHosts: array[0..37] of string = (
    'microsoft.com', 'windows.com', 'windowsupdate.com', 'msocsp.com', 'live.com', 'w3.org', 'xml.org', 'purl.org', 'openxmlformats.org', 'digicert.com',
    'verisign.com', 'symantec.com', 'thawte.com', 'globalsign.com', 'globalsign.net', 'sectigo.com', 'comodoca.com', 'usertrust.com', 'entrust.net', 'godaddy.com',
    'letsencrypt.org', 'adobe.com', 'mozilla.org', 'openssl.org', 'gnu.org', 'apache.org', 'oracle.com', 'sun.com', 'embarcadero.com', 'borland.com',
    'codegear.com', 'mono-project.com', 'omniroot.com', 'startssl.com', 'wosign.com', 'certum.pl', 'identrust.com', 'sf.net');

  FileExtensions: array[0..21] of string = (
    '.exe', '.dll', '.sys', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.ps1', '.lnk', '.scr', '.tmp', '.dat', '.cfg', '.ini', '.log', '.txt', '.zip', '.rar', '.hta', '.jar', '.doc');

function LowerStr(const S: string): string;
begin
  Result := LowerCase(S);
end;

function IsAlnum(C: Char): Boolean;
begin
  Result := ((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9'));
end;

function IocIsIPv4(const AText: string; out ANormalized: string): Boolean;
var
  LParts: TStringList;
  I, V, LPort: Integer;
  LText, LPortText: string;
  P: Integer;
begin
  Result := False;
  ANormalized := '';
  LText := AText;
  LPort := 0;
  P := Pos(':', LText);
  if P > 0 then
  begin
    LPortText := Copy(LText, P + 1, MaxInt);
    LText := Copy(LText, 1, P - 1);
    if (LPortText = '') or (Length(LPortText) > 5) or not TryStrToInt(LPortText, LPort) or (LPort < 1) or (LPort > 65535) then
      Exit;
  end;
  LParts := TStringList.Create;
  try
    LParts.Delimiter := '.';
    LParts.StrictDelimiter := True;
    LParts.DelimitedText := LText;
    if LParts.Count <> 4 then Exit;
    for I := 0 to 3 do
    begin
      if (LParts[I] = '') or (Length(LParts[I]) > 3) then Exit;
      // no leading zeros: "010.1.1.1" is a version or a date, not an address that anybody writes
      if (Length(LParts[I]) > 1) and (LParts[I][1] = '0') then Exit;
      if not TryStrToInt(LParts[I], V) or (V < 0) or (V > 255) then Exit;
      if I = 0 then
      begin
        // 0.x.x.x is not a host, 224 and up are multicast and reserved; 127.x is kept (a program that names its own loop back is noted as common)
        if (V < 1) or (V > 223) then Exit;
      end;
    end;
    ANormalized := LParts[0] + '.' + LParts[1] + '.' + LParts[2] + '.' + LParts[3];
    Result := True;
  finally
    LParts.Free;
  end;
end;

function IocIsDomain(const AText: string): Boolean;
var
  LParts: TStringList;
  I, J: Integer;
  LText, LTld: string;
  LKnown: Boolean;
begin
  Result := False;
  LText := LowerStr(AText);
  if (Length(LText) < 4) or (Length(LText) > 253) then Exit;
  LParts := TStringList.Create;
  try
    LParts.Delimiter := '.';
    LParts.StrictDelimiter := True;
    LParts.DelimitedText := LText;
    if LParts.Count < 2 then Exit;
    for I := 0 to LParts.Count - 1 do
    begin
      if (LParts[I] = '') or (Length(LParts[I]) > 63) then Exit;
      if (LParts[I][1] = '-') or (LParts[I][Length(LParts[I])] = '-') then Exit;
      for J := 1 to Length(LParts[I]) do
        if not (IsAlnum(LParts[I][J]) or (LParts[I][J] = '-')) then Exit;
    end;
    LTld := LParts[LParts.Count - 1];
    LKnown := False;
    for I := Low(Tlds) to High(Tlds) do
      if Tlds[I] = LTld then
      begin
        LKnown := True;
        Break;
      end;
    if not LKnown then Exit;
    // the name before the tld needs a letter (a bare "1.2.com" or "3.5.in" is a number, not a host)
    LKnown := False;
    for J := 1 to Length(LParts[LParts.Count - 2]) do
      if (LParts[LParts.Count - 2][J] >= 'a') and (LParts[LParts.Count - 2][J] <= 'z') then
        LKnown := True;
    Result := LKnown;
  finally
    LParts.Free;
  end;
end;

function IocIsCommonHost(const AHost: string): Boolean;
var
  I: Integer;
  LHost, LCommon: string;
begin
  Result := False;
  LHost := LowerStr(AHost);
  if (LHost = '127.0.0.1') or (LHost = '0.0.0.0') then Exit(True);
  for I := Low(CommonHosts) to High(CommonHosts) do
  begin
    LCommon := CommonHosts[I];
    if (LHost = LCommon) or ((Length(LHost) > Length(LCommon)) and (Copy(LHost, Length(LHost) - Length(LCommon), Length(LCommon) + 1) = '.' + LCommon)) then
      Exit(True);
  end;
end;

type
  TCollector = class
    Items: TIocItems;
    Count: Integer;
    Keys: TStringList;
    PerKind: TStringList;     // kind=count
    constructor Create;
    destructor Destroy; override;
    procedure Add(const AKind, AValue, ASource: string; AOffset: Int64; ACommon: Boolean);
  end;

constructor TCollector.Create;
begin
  inherited Create;
  Keys := TStringList.Create;
  Keys.Sorted := True;
  Keys.Duplicates := dupIgnore;
  Keys.CaseSensitive := True;
  PerKind := TStringList.Create;
end;

destructor TCollector.Destroy;
begin
  Keys.Free;
  PerKind.Free;
  inherited;
end;

procedure TCollector.Add(const AKind, AValue, ASource: string; AOffset: Int64; ACommon: Boolean);
var
  LKey: string;
  LIndex, LCount: Integer;
begin
  if AValue = '' then Exit;
  LKey := AKind + '|' + AValue;
  if Keys.Find(LKey, LIndex) then Exit;
  LIndex := PerKind.IndexOfName(AKind);
  if LIndex >= 0 then LCount := StrToIntDef(PerKind.ValueFromIndex[LIndex], 0) else LCount := 0;
  if LCount >= MaxPerKind then Exit;
  if LIndex >= 0 then PerKind.ValueFromIndex[LIndex] := IntToStr(LCount + 1) else PerKind.Add(AKind + '=1');
  Keys.Add(LKey);
  if Count >= Length(Items) then
    SetLength(Items, Length(Items) * 2 + 64);
  Items[Count].Kind := AKind;
  Items[Count].Value := AValue;
  Items[Count].Source := ASource;
  Items[Count].Offset := AOffset;
  Items[Count].Common := ACommon;
  Inc(Count);
end;

function IsTokenEnd(C: Char): Boolean;
begin
  Result := (C <= ' ') or (C = '"') or (C = '''') or (C = '<') or (C = '>') or (C = '(') or (C = ')') or (C = '[') or (C = ']') or (C = '{') or (C = '}') or
    (C = ',') or (C = ';') or (C = '=') or (C = '|') or (C = '`') or (C = '^');
end;

function StripEdge(const S: string): string;
var
  A, B: Integer;
begin
  A := 1;
  B := Length(S);
  while (B >= A) and (CharInSet(S[B], ['.', ',', ':', ';', '!', '?', '\', '/', '-'])) do Dec(B);
  while (A <= B) and (CharInSet(S[A], ['.', ':', '-'])) do Inc(A);
  Result := Copy(S, A, B - A + 1);
end;

// The URLs of a certificate are followed by a length or tag byte of the ASN.1 data that is printable by chance ("http://ocsp.example.com0",
// "...crl0s"): what follows a certificate extension, or a digit behind a bare host name, is cut
function TrimCertificateJunk(const AUrl: string): string;
const
  Exts: array[0..4] of string = ('.crl', '.crt', '.cer', '.p7c', '.pem');
var
  I, P, LStart, Q: Integer;
  LLower, LHost, LRest: string;
begin
  Result := AUrl;
  LLower := LowerStr(Result);
  for I := Low(Exts) to High(Exts) do
  begin
    P := Pos(Exts[I], LLower);
    if (P > 0) and (Length(Result) - (P + 3) <= 3) then
    begin
      Result := Copy(Result, 1, P + 3);
      Exit;
    end;
  end;
  P := Pos('://', Result);
  LStart := P + 3;
  Q := PosEx('/', Result, LStart);
  if Q = 0 then
  begin
    // a bare host followed by digits that are no part of the name
    LHost := Copy(Result, LStart, MaxInt);
    LRest := LHost;
    Q := 0;
    while (LRest <> '') and (Q < 3) and not IocIsDomain(LRest) do
    begin
      SetLength(LRest, Length(LRest) - 1);
      Inc(Q);
    end;
    if (LRest <> LHost) and IocIsDomain(LRest) then
      Result := Copy(Result, 1, LStart - 1) + LRest;
  end
  else if (Length(Result) - Q <= 6) and (Pos('/CPS', UpperCase(Copy(Result, Q, 4))) = 1) then
    Result := Copy(Result, 1, Q + 3);
end;

function StartsWithText(const S, APrefix: string): Boolean;
begin
  Result := (Length(S) >= Length(APrefix)) and SameText(Copy(S, 1, Length(APrefix)), APrefix);
end;

function HasKnownExtension(const S: string): Boolean;
var
  I: Integer;
  LLower: string;
begin
  LLower := LowerStr(S);
  for I := Low(FileExtensions) to High(FileExtensions) do
    if (Length(LLower) > Length(FileExtensions[I])) and (Copy(LLower, Length(LLower) - Length(FileExtensions[I]) + 1, Length(FileExtensions[I])) = FileExtensions[I]) then
      Exit(True);
  Result := False;
end;

function IsBase58(const S: string): Boolean;
var
  I: Integer;
begin
  Result := S <> '';
  for I := 1 to Length(S) do
    if not (IsAlnum(S[I]) and (S[I] <> '0') and (S[I] <> 'O') and (S[I] <> 'I') and (S[I] <> 'l')) then
      Exit(False);
end;

function LooksLikeBtc(const S: string): Boolean;
var
  I: Integer;
  LUpper, LLower, LDigit: Boolean;
begin
  Result := False;
  if (Length(S) < 26) or (Length(S) > 35) then Exit;
  if not CharInSet(S[1], ['1', '3']) then Exit;
  if not IsBase58(S) then Exit;
  LUpper := False; LLower := False; LDigit := False;
  for I := 1 to Length(S) do
  begin
    if (S[I] >= 'A') and (S[I] <= 'Z') then LUpper := True
    else if (S[I] >= 'a') and (S[I] <= 'z') then LLower := True
    else LDigit := True;
  end;
  // an address mixes upper and lower case letters and digits; a word or a hash in base 58 rarely does all three
  Result := LUpper and LLower and LDigit;
end;

// a bare name in a string (not inside a URL) is a host more often when its main label is not tiny and it is not a .NET namespace such as System.IO
function BareHostPlausible(const AName: string): Boolean;
const
  Namespaces: array[0..6] of string = ('system.io', 'system.net', 'system.data', 'system.xml', 'system.web', 'microsoft.net', 'system.tv');
var
  LLower, LLabel: string;
  I, P, Q: Integer;
begin
  // Delphi and .NET property paths (SlideBounds.Top, Font.Name) look like names under .top or .id: a host that is not in a URL is written in lower case
  if AName <> LowerStr(AName) then Exit(False);
  LLower := LowerStr(AName);
  for I := Low(Namespaces) to High(Namespaces) do
    if (LLower = Namespaces[I]) or (Copy(LLower, 1, Length(Namespaces[I]) + 1) = Namespaces[I] + '.') then Exit(False);
  Q := Length(LLower);
  while (Q > 0) and (LLower[Q] <> '.') do Dec(Q);
  P := Q - 1;
  while (P > 0) and (LLower[P] <> '.') do Dec(P);
  LLabel := Copy(LLower, P + 1, Q - P - 1);
  Result := Length(LLabel) >= 3;
end;

procedure AddHost(AColl: TCollector; const AHost, ASource: string; AOffset: Int64);
var
  LHost, LIp: string;
begin
  LHost := LowerStr(AHost);
  if IocIsIPv4(LHost, LIp) then
    AColl.Add('ip', LIp, ASource, AOffset, IocIsCommonHost(LIp))
  else if IocIsDomain(LHost) then
    AColl.Add('domain', LHost, ASource, AOffset, IocIsCommonHost(LHost));
end;

procedure ScanUrls(AColl: TCollector; const S, ASource: string; AOffset: Int64);
const
  Schemes: array[0..4] of string = ('http://', 'https://', 'ftp://', 'ftps://', 'tcp://');
var
  I, P, E, Q: Integer;
  LUrl, LRest, LHost: string;
  LLower: string;
begin
  LLower := LowerStr(S);
  for I := Low(Schemes) to High(Schemes) do
  begin
    P := PosEx(Schemes[I], LLower, 1);
    while P > 0 do
    begin
      E := P;
      while (E <= Length(S)) and not IsTokenEnd(S[E]) do Inc(E);
      LUrl := TrimCertificateJunk(StripEdge(Copy(S, P, E - P)));
      // "http://" alone or with a lone slash is the start of a format string, not an address
      LRest := Copy(LUrl, Length(Schemes[I]) + 1, MaxInt);
      if (Length(LRest) >= 3) and (Pos('%', Copy(LRest, 1, 3)) = 0) then
      begin
        AColl.Add('url', LUrl, ASource, AOffset + P - 1, IocIsCommonHost(Copy(LRest, 1, Pos('/', LRest + '/') - 1)));
        Q := Pos('/', LRest + '/');
        LHost := Copy(LRest, 1, Q - 1);
        // user:pass@host and host:port
        if Pos('@', LHost) > 0 then LHost := Copy(LHost, Pos('@', LHost) + 1, MaxInt);
        if Pos(':', LHost) > 0 then LHost := Copy(LHost, 1, Pos(':', LHost) - 1);
        AddHost(AColl, LHost, ASource, AOffset + P - 1);
      end;
      P := PosEx(Schemes[I], LLower, E);
    end;
  end;
end;

procedure ScanTokens(AColl: TCollector; const S, ASource: string; AOffset: Int64);
var
  I, J, A: Integer;
  LToken, LIp, LLocal, LHost: string;
  LAt: Integer;
begin
  I := 1;
  while I <= Length(S) do
  begin
    while (I <= Length(S)) and IsTokenEnd(S[I]) do Inc(I);
    J := I;
    while (J <= Length(S)) and not IsTokenEnd(S[J]) do Inc(J);
    if J > I then
    begin
      LToken := StripEdge(Copy(S, I, J - I));
      if (Pos('://', LToken) = 0) and (Length(LToken) >= 4) then
      begin
        LAt := Pos('@', LToken);
        if LAt > 1 then
        begin
          LLocal := Copy(LToken, 1, LAt - 1);
          LHost := LowerStr(Copy(LToken, LAt + 1, MaxInt));
          if (Length(LLocal) >= 1) and (Length(LLocal) <= 64) and IocIsDomain(LHost) then
          begin
            // the local part: letters, digits and a few signs
            A := 1;
            while (A <= Length(LLocal)) and (IsAlnum(LLocal[A]) or CharInSet(LLocal[A], ['.', '_', '-', '+'])) do Inc(A);
            if A > Length(LLocal) then
              AColl.Add('email', LowerStr(LLocal) + '@' + LHost, ASource, AOffset + I - 1, IocIsCommonHost(LHost));
          end;
        end
        else if IocIsIPv4(LToken, LIp) then
        begin
          // only a token that stands alone: a version number looks the same inside a longer text, so the whole string must be the address; and a
          // bare address needs a first number from 20 up or a port, because "2.0.1.7" and "12.3.0.0" are version numbers far more often than hosts
          if (I = 1) and (J > Length(S)) and ((Pos(':', LToken) > 0) or (StrToIntDef(Copy(LIp, 1, Pos('.', LIp) - 1), 0) >= 20)) then
            AColl.Add('ip', LIp, ASource, AOffset + I - 1, IocIsCommonHost(LIp));
        end
        else if IocIsDomain(LToken) and (Pos('\', LToken) = 0) and (Pos('/', LToken) = 0) and BareHostPlausible(LToken) then
        begin
          // the same rule as for the address: the string is the host or the host is the last word of a sentence-like text; a bare name in the middle of
          // a long text is more often a file name or a word
          if (I = 1) and (J > Length(S)) then
            AColl.Add('domain', LowerStr(LToken), ASource, AOffset + I - 1, IocIsCommonHost(LToken))
          else if (Length(S) <= 80) then
            AColl.Add('domain', LowerStr(LToken), ASource, AOffset + I - 1, IocIsCommonHost(LToken));
        end
        else if LooksLikeBtc(LToken) and (I = 1) and (J > Length(S)) then
          AColl.Add('btc', LToken, ASource, AOffset + I - 1, False);
      end;
    end;
    I := J + 1;
  end;
end;

procedure ScanString(AColl: TCollector; const AText, ASource: string; AOffset: Int64);
var
  S, LLower: string;
  P: Integer;
begin
  S := AText;
  if Length(S) > MaxText * 4 then SetLength(S, MaxText * 4);
  LLower := LowerStr(S);
  if Pos('://', S) > 0 then
    ScanUrls(AColl, S, ASource, AOffset);
  // registry keys with spaces: the whole string; a key is an indicator when it names a hive or is a place that programs use to start themselves,
  // the plain version keys of the libraries (SOFTWARE\Microsoft\NET Framework Setup) are not
  if StartsWithText(S, 'HKEY_') or StartsWithText(S, 'HKLM\') or StartsWithText(S, 'HKCU\') or StartsWithText(S, 'HKCR\') or StartsWithText(S, 'HKU\') or
     (Pos('\currentversion\run', LLower) > 0) or (Pos('\currentversion\winlogon', LLower) > 0) or (Pos('\currentcontrolset\services\', LLower) > 0) or
     (Pos('image file execution options', LLower) > 0) or (Pos('\currentversion\policies\', LLower) > 0) or (Pos('\windows\appinit_dlls', LLower) > 0) then
    AColl.Add('regkey', Copy(S, 1, MaxText), ASource, AOffset, False)
  else if ((Length(S) > 3) and (S[2] = ':') and (S[3] = '\') and IsAlnum(S[1])) or
          (StartsWithText(S, '%') and (Pos('%\', S) > 1)) or (StartsWithText(S, '\\')) then
  begin
    // a path with a file at the end that a program drops, runs or reads; a bare folder is too common to say anything
    if HasKnownExtension(S) and (Length(S) <= 260) then
    begin
      if LowerStr(Copy(S, Length(S) - 3, 4)) = '.pdb' then
        AColl.Add('pdb', S, ASource, AOffset, False)
      else
        AColl.Add('path', S, ASource, AOffset, (Pos('\windows\system32\', LLower) > 0) or (Pos('\windows\syswow64\', LLower) > 0) or (Pos('\windows\winsxs\', LLower) > 0));
    end;
  end;
  if (Length(S) > 4) and (LowerStr(Copy(S, Length(S) - 3, 4)) = '.pdb') and (Pos('\', S) > 0) and (Pos(':', S) <> 2) then
    AColl.Add('pdb', S, ASource, AOffset, False);
  P := Pos('Mozilla/', S);
  if P > 0 then
    AColl.Add('user-agent', Copy(S, P, MaxText), ASource, AOffset + P - 1, False);
  ScanTokens(AColl, S, ASource, AOffset);
end;

// Texts that are hidden in the simplest ways, found by their shape and then read like any other string:
// - "http" or "https" followed by "://" under a one byte xor key (the key is found from the first byte; a plain text does not take this path)
// - base64 and hex text of a length that is no word, when the decoded bytes are mostly printable
// - a text that is written backwards ("exe.daolnwod/moc.elpmaxe//:ptth")
// - texts that the code builds on the stack from pushes and byte moves
function Base64Char(C: Char): Integer;
begin
  case C of
    'A'..'Z': Result := Ord(C) - 65;
    'a'..'z': Result := Ord(C) - 97 + 26;
    '0'..'9': Result := Ord(C) - 48 + 52;
    '+': Result := 62;
    '/': Result := 63;
  else
    Result := -1;
  end;
end;

function HexChar(C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - 48;
    'a'..'f': Result := Ord(C) - 87;
    'A'..'F': Result := Ord(C) - 55;
  else
    Result := -1;
  end;
end;

function MostlyPrintable(const AText: string): Boolean;
var
  I, LGood: Integer;
begin
  if Length(AText) < 6 then Exit(False);
  LGood := 0;
  for I := 1 to Length(AText) do
    if ((AText[I] >= ' ') and (AText[I] < #127)) or (AText[I] = #9) or (AText[I] = #10) or (AText[I] = #13) then Inc(LGood);
  Result := LGood * 100 >= Length(AText) * 92;
end;

procedure ScanDerived(AColl: TCollector; const S, ASource: string; AOffset: Int64);
var
  I, J, K, LBits, LAcc, V, LCount, LRun, LSource: Integer;
  LToken, LDecoded, LReversed: string;
  LAllBase64, LAllHex, LLetterCase: Boolean;
  LHasUpper, LHasLower, LHasOther: Boolean;
begin
  if Length(S) < 8 then Exit;
  // backwards
  if (Pos('//:', S) > 0) or (Pos('exe.', LowerStr(S)) = 1) then
  begin
    SetLength(LReversed, Length(S));
    for I := 1 to Length(S) do LReversed[I] := S[Length(S) - I + 1];
    if (Pos('://', LReversed) > 0) then
      ScanString(AColl, LReversed, 'reversed', AOffset);
  end;
  I := 1;
  while I <= Length(S) do
  begin
    while (I <= Length(S)) and IsTokenEnd(S[I]) do Inc(I);
    J := I;
    while (J <= Length(S)) and not IsTokenEnd(S[J]) do Inc(J);
    LToken := Copy(S, I, J - I);
    if Length(LToken) >= 24 then
    begin
      LAllBase64 := True;
      LAllHex := (Length(LToken) mod 2 = 0);
      LHasUpper := False; LHasLower := False; LHasOther := False;
      for K := 1 to Length(LToken) do
      begin
        if (Base64Char(LToken[K]) < 0) and (LToken[K] <> '=') then LAllBase64 := False;
        if HexChar(LToken[K]) < 0 then LAllHex := False;
        if (LToken[K] >= 'A') and (LToken[K] <= 'Z') then LHasUpper := True
        else if (LToken[K] >= 'a') and (LToken[K] <= 'z') then LHasLower := True
        else LHasOther := True;
      end;
      LLetterCase := LHasUpper and LHasLower;
      if LAllHex and (Length(LToken) >= 32) then
      begin
        LDecoded := '';
        K := 1;
        while K < Length(LToken) do
        begin
          LDecoded := LDecoded + Char(HexChar(LToken[K]) * 16 + HexChar(LToken[K + 1]));
          Inc(K, 2);
        end;
        if MostlyPrintable(LDecoded) then
          ScanString(AColl, LDecoded, 'hex', AOffset + I - 1);
      end
      else if LAllBase64 and (LLetterCase or LHasOther) then
      begin
        LDecoded := '';
        LAcc := 0;
        LBits := 0;
        LCount := 0;
        for K := 1 to Length(LToken) do
        begin
          if LToken[K] = '=' then Break;
          V := Base64Char(LToken[K]);
          LAcc := (LAcc shl 6) or V;
          Inc(LBits, 6);
          if LBits >= 8 then
          begin
            Dec(LBits, 8);
            LDecoded := LDecoded + Char((LAcc shr LBits) and $FF);
            LAcc := LAcc and ((1 shl LBits) - 1);
          end;
        end;
        if MostlyPrintable(LDecoded) then
          ScanString(AColl, LDecoded, 'base64', AOffset + I - 1)
        else if (Length(LDecoded) >= 12) and (LDecoded[2] = #0) and (LDecoded[4] = #0) then
        begin
          // UTF-16 text (the PowerShell encoded command)
          LSource := 1;
          LRun := 0;
          LReversed := '';
          while LSource + 1 <= Length(LDecoded) do
          begin
            if LDecoded[LSource + 1] = #0 then LReversed := LReversed + LDecoded[LSource] else Break;
            Inc(LSource, 2);
            Inc(LRun);
          end;
          if MostlyPrintable(LReversed) then
            ScanString(AColl, LReversed, 'base64', AOffset + I - 1);
        end;
      end;
    end;
    I := J + 1;
  end;
end;

procedure ScanXorUrls(AColl: TCollector; const B: TBytes);
var
  I, N, J, LEnd: Integer;
  K, C: Byte;
  LText: string;
  LDecodedOk: Boolean;
begin
  N := Length(B);
  I := 0;
  while I + 12 <= N do
  begin
    // "ht" "tt" "tp": the differences of the bytes are those of the plain text, whatever the key is
    if (B[I + 1] = B[I + 2]) and ((B[I] xor B[I + 1]) = $1C) and ((B[I + 2] xor B[I + 3]) = $04) and (B[I] <> $68) then
    begin
      K := B[I] xor $68;
      // then "://" or "s://"
      LDecodedOk := ((B[I + 4] xor K) = Ord(':')) and ((B[I + 5] xor K) = Ord('/')) and ((B[I + 6] xor K) = Ord('/'));
      if not LDecodedOk then
        LDecodedOk := ((B[I + 4] xor K) = Ord('s')) and ((B[I + 5] xor K) = Ord(':')) and ((B[I + 6] xor K) = Ord('/')) and ((B[I + 7] xor K) = Ord('/'));
      if LDecodedOk then
      begin
        LEnd := I;
        LText := '';
        while (LEnd < N) and (LEnd - I < 400) do
        begin
          // a plain zero byte ends the text (the end mark of a string that was not encoded with the rest)
          if B[LEnd] = 0 then Break;
          C := B[LEnd] xor K;
          if (C < 33) or (C > 126) then Break;
          LText := LText + Char(C);
          Inc(LEnd);
        end;
        if Length(LText) > 10 then
          ScanString(AColl, LText, 'xor 0x' + IntToHex(K, 2), I);
        I := LEnd;
        Continue;
      end;
    end;
    Inc(I);
  end;
end;

procedure ScanBytes(AColl: TCollector; const ABytes: TBytes);
var
  N, I, LStart: Integer;
  S: string;
  B: Byte;
  LAnsi: AnsiString;
begin
  N := Length(ABytes);
  // ASCII runs
  I := 0;
  while I < N do
  begin
    B := ABytes[I];
    if (B >= 32) and (B < 127) then
    begin
      LStart := I;
      while (I < N) and (ABytes[I] >= 32) and (ABytes[I] < 127) do Inc(I);
      if I - LStart >= MinString then
      begin
        SetLength(LAnsi, I - LStart);
        Move(ABytes[LStart], LAnsi[1], I - LStart);
        S := string(LAnsi);
        ScanString(AColl, S, 'ascii', LStart);
        ScanDerived(AColl, S, 'ascii', LStart);
      end;
    end
    else
      Inc(I);
  end;
  // UTF-16 little endian runs: printable ASCII with a zero high byte
  I := 0;
  while I + 1 < N do
  begin
    if (ABytes[I] >= 32) and (ABytes[I] < 127) and (ABytes[I + 1] = 0) then
    begin
      LStart := I;
      S := '';
      while (I + 1 < N) and (ABytes[I] >= 32) and (ABytes[I] < 127) and (ABytes[I + 1] = 0) do
      begin
        S := S + Char(ABytes[I]);
        Inc(I, 2);
      end;
      if Length(S) >= MinString then
        ScanString(AColl, S, 'utf16', LStart);
        ScanDerived(AColl, S, 'utf16', LStart);
    end
    else
      Inc(I);
  end;
end;

function KindOrder(const AKind: string): Integer;
const
  Order: array[0..12] of string = ('sha256', 'sha1', 'md5', 'imphash', 'url', 'ip', 'domain', 'email', 'regkey', 'path', 'user-agent', 'pdb', 'btc');
var
  I: Integer;
begin
  for I := Low(Order) to High(Order) do
    if Order[I] = AKind then Exit(I);
  Result := 99;
end;

// A Go program: a web address or a path that was read over the end of its text is cut there; what is then empty or there already is left out.
procedure CutGoItems(var AItems: TIocItems; const AEnds: TGoTextEnds);
var
  I, J, LCount: Integer;
  LValue: string;
  LHave: Boolean;
begin
  if Length(AEnds.Starts) = 0 then Exit;
  LCount := 0;
  for I := 0 to High(AItems) do
  begin
    if (AItems[I].Kind = 'url') or (AItems[I].Kind = 'path') then
    begin
      LValue := CutAtGoText(AEnds, AItems[I].Value, AItems[I].Offset);
      if LValue = '' then Continue;
      LHave := False;
      for J := 0 to LCount - 1 do
        if (AItems[J].Kind = AItems[I].Kind) and (AItems[J].Value = LValue) then
        begin
          LHave := True;
          Break;
        end;
      if LHave then Continue;
      AItems[I].Value := LValue;
    end;
    AItems[LCount] := AItems[I];
    Inc(LCount);
  end;
  SetLength(AItems, LCount);
end;

function FindIocs(const AInput: TIocInput): TIocItems;
var
  LColl: TCollector;
  LLines: TStringList;
  I, J: Integer;
  LTemp: TIocItem;
  LStack: string;
begin
  LColl := TCollector.Create;
  try
    if AInput.Sha256 <> '' then LColl.Add('sha256', LowerStr(AInput.Sha256), 'file', -1, False);
    if AInput.Sha1 <> '' then LColl.Add('sha1', LowerStr(AInput.Sha1), 'file', -1, False);
    if AInput.Md5 <> '' then LColl.Add('md5', LowerStr(AInput.Md5), 'file', -1, False);
    if AInput.Imphash <> '' then LColl.Add('imphash', LowerStr(AInput.Imphash), 'file', -1, False);
    ScanBytes(LColl, AInput.Bytes);
    ScanXorUrls(LColl, AInput.Bytes);
    for LStack in ShellStackStrings(AInput.Bytes, 0) do
      ScanString(LColl, LStack, 'stack', -1);
    if AInput.ExtraText <> '' then
    begin
      LLines := TStringList.Create;
      try
        LLines.Text := AInput.ExtraText;
        for I := 0 to LLines.Count - 1 do
          if Length(LLines[I]) >= MinString then
            ScanString(LColl, LLines[I], 'extra', -1);
      finally
        LLines.Free;
      end;
    end;
    SetLength(LColl.Items, LColl.Count);
    Result := LColl.Items;
    CutGoItems(Result, AInput.TextEnds);
  finally
    LColl.Free;
  end;
  // order: kind (hashes first), then the position in the file; a stable pass that keeps the order of finding for equal keys
  for I := 1 to High(Result) do
  begin
    LTemp := Result[I];
    J := I - 1;
    while (J >= 0) and ((KindOrder(Result[J].Kind) > KindOrder(LTemp.Kind)) or
      ((KindOrder(Result[J].Kind) = KindOrder(LTemp.Kind)) and (Result[J].Offset > LTemp.Offset))) do
    begin
      Result[J + 1] := Result[J];
      Dec(J);
    end;
    Result[J + 1] := LTemp;
  end;
end;

function CommonText(ACommon: Boolean): string;
begin
  if ACommon then Result := 'common' else Result := '';
end;

function OffsetText(AOffset: Int64): string;
begin
  if AOffset >= 0 then Result := ' at 0x' + IntToHex(AOffset, 1) else Result := '';
end;

function CsvCell(const S: string): string;
begin
  if (Pos(',', S) > 0) or (Pos('"', S) > 0) or (Pos(#10, S) > 0) then
    Result := '"' + StringReplace(S, '"', '""', [rfReplaceAll]) + '"'
  else
    Result := S;
  // a cell that starts with = + - @ is read as a formula by spreadsheet programs: a leading apostrophe keeps it text
  if (Result <> '') and CharInSet(Result[1], ['=', '+', '@']) then
    Result := '''' + Result;
end;

function IocCsv(const AItems: TIocItems): string;
var
  I: Integer;
  LOffset: string;
begin
  Result := 'kind,value,source,offset,common' + sLineBreak;
  for I := 0 to High(AItems) do
  begin
    if AItems[I].Offset >= 0 then LOffset := '0x' + IntToHex(AItems[I].Offset, 1) else LOffset := '';
    Result := Result + AItems[I].Kind + ',' + CsvCell(AItems[I].Value) + ',' + AItems[I].Source + ',' + LOffset + ',' + CommonText(AItems[I].Common) + sLineBreak;
  end;
end;

function IocText(const AFileName: string; const AItems: TIocItems): string;
var
  I: Integer;
  LKind, LTail: string;
begin
  Result := 'Indicators found in ' + AFileName + sLineBreak +
    'Texts that look like indicators; a text in a library or a certificate looks the same, so a person decides. "common" marks hosts that nearly every signed program carries.' + sLineBreak;
  LKind := '';
  for I := 0 to High(AItems) do
  begin
    if AItems[I].Kind <> LKind then
    begin
      LKind := AItems[I].Kind;
      Result := Result + sLineBreak + '[' + LKind + ']' + sLineBreak;
    end;
    LTail := '';
    if AItems[I].Source <> 'file' then LTail := '  (' + AItems[I].Source + OffsetText(AItems[I].Offset) + ')';
    if AItems[I].Common then LTail := LTail + '  common';
    Result := Result + '  ' + AItems[I].Value + LTail + sLineBreak;
  end;
  if Length(AItems) = 0 then
    Result := Result + sLineBreak + 'Nothing found.' + sLineBreak;
end;

function JsonStr(const S: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(S) do
    case S[I] of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #13: ;
      #10: Result := Result + '\n';
    else
      if S[I] < ' ' then Result := Result + ' ' else Result := Result + S[I];
    end;
end;

function IocMispJson(const AFileName: string; const AItems: TIocItems): string;
var
  I: Integer;
  LType, LCategory, LComment: string;
  LFirst: Boolean;
begin
  Result := '{"Event": {' + sLineBreak +
    '  "info": "NativeLens: indicators found in ' + JsonStr(AFileName) + ' (static, a person decides what goes to detection)",' + sLineBreak +
    '  "analysis": "0",' + sLineBreak +
    '  "threat_level_id": "4",' + sLineBreak +
    '  "distribution": "0",' + sLineBreak +
    '  "Attribute": [';
  LFirst := True;
  for I := 0 to High(AItems) do
  begin
    LCategory := 'Network activity';
    if AItems[I].Kind = 'url' then LType := 'url'
    else if AItems[I].Kind = 'ip' then LType := 'ip-dst'
    else if AItems[I].Kind = 'domain' then LType := 'domain'
    else if AItems[I].Kind = 'email' then LType := 'email-src'
    else if AItems[I].Kind = 'regkey' then begin LType := 'regkey'; LCategory := 'Persistence mechanism'; end
    else if AItems[I].Kind = 'path' then begin LType := 'filename'; LCategory := 'Artifacts dropped'; end
    else if AItems[I].Kind = 'user-agent' then LType := 'user-agent'
    else if AItems[I].Kind = 'pdb' then begin LType := 'pdb'; LCategory := 'Artifacts dropped'; end
    else if AItems[I].Kind = 'btc' then begin LType := 'btc'; LCategory := 'Financial fraud'; end
    else if AItems[I].Kind = 'sha256' then begin LType := 'sha256'; LCategory := 'Payload delivery'; end
    else if AItems[I].Kind = 'sha1' then begin LType := 'sha1'; LCategory := 'Payload delivery'; end
    else if AItems[I].Kind = 'md5' then begin LType := 'md5'; LCategory := 'Payload delivery'; end
    else if AItems[I].Kind = 'imphash' then begin LType := 'imphash'; LCategory := 'Payload delivery'; end
    else Continue;
    LComment := 'from ' + AItems[I].Source;
    if AItems[I].Common then LComment := LComment + '; common in legitimate files';
    if not LFirst then Result := Result + ',';
    LFirst := False;
    Result := Result + sLineBreak + '    {"type": "' + LType + '", "category": "' + LCategory + '", "to_ids": false, "value": "' + JsonStr(AItems[I].Value) +
      '", "comment": "' + JsonStr(LComment) + '"}';
  end;
  Result := Result + sLineBreak + '  ]' + sLineBreak + '}}' + sLineBreak;
end;

end.
