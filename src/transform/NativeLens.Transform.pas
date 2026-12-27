// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Transform;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The transformation chain of the hex editor (and of Auto and the DLL): a text such as `xor 5a | unbase64 | inflate | slice 16` turns bytes into other bytes, one step after the other.
// The steps are the ones that decoders of malware are made of (xor with a key, add and subtract, rotate, base64, hex, deflate, zlib, gzip, RC4, byte order, UTF-16 to text ...).
// Untrusted data: the output of a step is limited (MaxTransformBytes), a damaged input ends the step with what was decoded, and nothing reads outside the input.
// The same code runs under Delphi and Free Pascal (tests: FPC).

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

const
  // no step makes more than this many bytes
  MaxTransformBytes = 256 * 1024 * 1024;

type
  TTransformStep = record
    Name: string;
    Args: TArray<string>;
  end;
  TTransformSteps = TArray<TTransformStep>;

// `xor 5a | unbase64 | inflate`: the steps divided by |; the arguments divided by blanks or commas. False with the reason in AError when a step is not known or lacks an argument.
function ParseTransformChain(const AText: string; out ASteps: TTransformSteps; out AError: string): Boolean;

// One step. AError is '' when it worked. A step whose input is damaged gives what was decoded and a note in ANote.
function ApplyTransformStep(const AInput: TBytes; const AStep: TTransformStep; out AOutput: TBytes; out AError, ANote: string): Boolean;

// The whole chain. ALog: one line per step (name, size in, size out, note). The result is the bytes after the last step that worked; False if a step failed (AError names it).
function ApplyTransformChain(const AInput: TBytes; const ASteps: TTransformSteps; out AOutput: TBytes; out AError, ALog: string): Boolean;

// The text of the chain and the steps that exist, one line each, for the help of the dialog and /?
function TransformHelp: string;

// the bytes of a hex text ('5a 7B', '0x5a,0x7b', '\x5a\x7b', '5A7B'); False if it is not hex
function BytesOfHexText(const AText: string; out ABytes: TBytes): Boolean;

implementation

uses
  NativeLens.Inflate, NativeLens.Base85, NativeLens.TransformCrypto, NativeLens.TransformPack, NativeLens.TransformHash;

type
  TStepSpec = record
    Name: string;
    MinArgs: Integer;
    Help: string;
  end;

const
  Specs: array[0..77] of TStepSpec = (
    (Name: 'md5'; MinArgs: 0; Help: 'md5|sha1|sha256|sha512      the hash of the data (raw bytes; add hex to see it as text)'),
    (Name: 'sha1'; MinArgs: 0; Help: ''),
    (Name: 'sha256'; MinArgs: 0; Help: ''),
    (Name: 'sha512'; MinArgs: 0; Help: ''),
    (Name: 'hmac'; MinArgs: 2; Help: 'hmac <md5|sha1|sha256|sha512> <key>   HMAC of the data (key: hex bytes or @text); a key argument of aes, des, 3des, rc2, tea, xtea, blowfish and rc4 may also be sha256:@text, md5:<hex> or pbkdf2:@password:<hex salt>:<iterations>:<length>[:sha1|sha256|sha512]'),
    (Name: 'xor'; MinArgs: 1; Help: 'xor <hex key>             every byte with the key, repeated (xor 5a, xor 0102AB)'),
    (Name: 'add'; MinArgs: 1; Help: 'add <n>                   n added to every byte (modulo 256)'),
    (Name: 'sub'; MinArgs: 1; Help: 'sub <n>                   n subtracted from every byte'),
    (Name: 'rol'; MinArgs: 1; Help: 'rol <bits>                every byte rotated left'),
    (Name: 'ror'; MinArgs: 1; Help: 'ror <bits>                every byte rotated right'),
    (Name: 'not'; MinArgs: 0; Help: 'not                       every byte inverted'),
    (Name: 'neg'; MinArgs: 0; Help: 'neg                       every byte negated (0 - b)'),
    (Name: 'reverse'; MinArgs: 0; Help: 'reverse                   the bytes in the other order'),
    (Name: 'bswap16'; MinArgs: 0; Help: 'bswap16                   the two bytes of every word exchanged'),
    (Name: 'bswap32'; MinArgs: 0; Help: 'bswap32                   the four bytes of every double word reversed'),
    (Name: 'base64'; MinArgs: 0; Help: 'base64 [alphabet [pad]]   encode as base64 text (alphabet: 64 characters of another variant)'),
    (Name: 'unbase64'; MinArgs: 0; Help: 'unbase64 [alphabet [pad]] (base64d)  decode base64 text (blanks, line breaks and the url form are taken; alphabet: 64 characters of another variant)'),
    (Name: 'base64d'; MinArgs: 0; Help: ''),
    (Name: 'hex'; MinArgs: 0; Help: 'hex                       encode as hex text'),
    (Name: 'unhex'; MinArgs: 0; Help: 'unhex                     decode hex text (blanks, 0x, \x are taken)'),
    (Name: 'unbase85'; MinArgs: 0; Help: 'unbase85 (b85d)          decode base85 text with the alphabet of git and Python b85encode (blanks are left out)'),
    (Name: 'b85d'; MinArgs: 0; Help: ''),
    (Name: 'unz85'; MinArgs: 0; Help: 'unz85                     decode Z85 text (ZeroMQ alphabet)'),
    (Name: 'unascii85'; MinArgs: 0; Help: 'unascii85 (a85d)          decode Ascii85 text (! to u, z = four zero bytes, <~ ~> allowed)'),
    (Name: 'a85d'; MinArgs: 0; Help: ''),
    (Name: 'inflate'; MinArgs: 0; Help: 'inflate                   raw deflate data'),
    (Name: 'zlib'; MinArgs: 0; Help: 'zlib                      zlib data (78 01 / 9C / DA)'),
    (Name: 'gunzip'; MinArgs: 0; Help: 'gunzip                    gzip data (1F 8B)'),
    (Name: 'rc4'; MinArgs: 1; Help: 'rc4 <hex key>             RC4 (the same step encrypts and decrypts)'),
    (Name: 'slice'; MinArgs: 1; Help: 'slice <start> [length]    a part of the bytes (decimal or 0x..); a negative start counts from the end'),
    (Name: 'skip'; MinArgs: 1; Help: 'skip <n>                  without the first n bytes'),
    (Name: 'take'; MinArgs: 1; Help: 'take <n>                  only the first n bytes'),
    (Name: 'utf16'; MinArgs: 0; Help: 'utf16                     UTF-16 little endian text as bytes of a UTF-8 text'),
    (Name: 'toutf16'; MinArgs: 0; Help: 'toutf16                   the bytes as a text (Latin-1) made into UTF-16 little endian'),
    (Name: 'urldecode'; MinArgs: 0; Help: 'urldecode                %41 and + as in a url'),
    (Name: 'rot13'; MinArgs: 0; Help: 'rot13                     the letters moved by 13'),
    (Name: 'upper'; MinArgs: 0; Help: 'upper                     ASCII letters to upper case'),
    (Name: 'lower'; MinArgs: 0; Help: 'lower                     ASCII letters to lower case'),
    (Name: 'xorinc'; MinArgs: 0; Help: 'xorinc [start [step]]    xor with a key that counts up (start 0, step 1): b xor (start + i * step)'),
    (Name: 'addinc'; MinArgs: 0; Help: 'addinc [start [step]]    add a number that counts up'),
    (Name: 'strings'; MinArgs: 0; Help: 'strings [min]            only the texts of at least min (4) printable characters, one per line'),
    (Name: 'xor16'; MinArgs: 1; Help: 'xor16|xor32|xor64 <hex>   xor of every word of 16, 32 or 64 bits (little endian) with the value (xor32 deadbeef)'),
    (Name: 'xor32'; MinArgs: 1; Help: ''),
    (Name: 'xor64'; MinArgs: 1; Help: ''),
    (Name: 'add16'; MinArgs: 1; Help: 'add16|add32|add64 <n>    add n to every word (also sub16 .. sub64)'),
    (Name: 'add32'; MinArgs: 1; Help: ''),
    (Name: 'add64'; MinArgs: 1; Help: ''),
    (Name: 'sub16'; MinArgs: 1; Help: ''),
    (Name: 'sub32'; MinArgs: 1; Help: ''),
    (Name: 'sub64'; MinArgs: 1; Help: ''),
    (Name: 'mul'; MinArgs: 1; Help: 'mul <n>                   every byte multiplied by n (modulo 256); mul16, mul32, mul64 for words'),
    (Name: 'mul16'; MinArgs: 1; Help: ''),
    (Name: 'mul32'; MinArgs: 1; Help: ''),
    (Name: 'mul64'; MinArgs: 1; Help: ''),
    (Name: 'rol16'; MinArgs: 1; Help: 'rol16|rol32|rol64 <bits>  every word rotated left (also ror16 .. ror64)'),
    (Name: 'rol32'; MinArgs: 1; Help: ''),
    (Name: 'rol64'; MinArgs: 1; Help: ''),
    (Name: 'ror16'; MinArgs: 1; Help: ''),
    (Name: 'ror32'; MinArgs: 1; Help: ''),
    (Name: 'ror64'; MinArgs: 1; Help: ''),
    (Name: 'xorstr'; MinArgs: 1; Help: 'xorstr <text>            xor with the text as the key'),
    (Name: 'aes'; MinArgs: 1; Help: 'aes <hex key> [hex iv] [enc] [ecb|cbc|ctr] [nopad]   AES 128, 192 or 256; decrypts (enc: encrypts); with an IV CBC, without ECB; ctr: counter mode with the IV as the first counter block; PKCS7 padding is removed when it is there'),
    (Name: 'des'; MinArgs: 1; Help: 'des <hex key> [hex iv] [enc] [ecb|cbc] [nopad]   DES (8 byte key)'),
    (Name: '3des'; MinArgs: 1; Help: '3des <hex key> [hex iv] ...                      triple DES (16 or 24 byte key)'),
    (Name: 'rc2'; MinArgs: 1; Help: 'rc2 <hex key> [hex iv] [bits=n] ...               RC2 (effective key bits: n, else the bits of the key)'),
    (Name: 'tea'; MinArgs: 1; Help: 'tea <hex key> [hex iv] [rounds=n] [be] ...        TEA (16 byte key, words little endian, be: big endian)'),
    (Name: 'xtea'; MinArgs: 1; Help: 'xtea <hex key> [hex iv] [rounds=n] [be] ...      XTEA'),
    (Name: 'chacha20'; MinArgs: 2; Help: 'chacha20 <hex key> <hex nonce> [counter]   ChaCha20 (key 16 or 32 bytes, nonce 8 or 12 bytes); the same step encrypts and decrypts'),
    (Name: 'salsa20'; MinArgs: 2; Help: 'salsa20 <hex key> <hex nonce> [counter]    Salsa20 (key 16 or 32 bytes, nonce 8 bytes)'),
    (Name: 'sosemanuk'; MinArgs: 1; Help: 'sosemanuk <hex key> [hex iv]                  Sosemanuk (key 1 to 32 bytes, IV up to 16 bytes, default zero)'),
    (Name: 'subst'; MinArgs: 1; Help: 'subst <256 byte table> [inv]  or  subst <from bytes> <to bytes> [inv]   simple substitution (inv: reverse; bytes not listed stay)'),
    (Name: 'blowfish'; MinArgs: 1; Help: 'blowfish <hex key> [hex iv] [le] ...          Blowfish (key 1 to 56 bytes, words big endian, le: little endian); options as aes'),
    (Name: 'xxtea'; MinArgs: 1; Help: 'xxtea <hex key> [enc] [be]                 XXTEA over the whole data (key 16 bytes, words little endian)'),
    (Name: 'xorprev'; MinArgs: 0; Help: 'xorprev [first byte] [chain]              xor with the previous byte (chain: with the previous output byte)'),
    (Name: 'aplib'; MinArgs: 0; Help: 'aplib [size=n]                           decompress aPLib data'),
    (Name: 'lznt1'; MinArgs: 0; Help: 'lznt1 [size=n]                           decompress LZNT1 (RtlDecompressBuffer)'),
    (Name: 'xpress'; MinArgs: 0; Help: 'xpress [size=n]                          decompress Xpress (plain LZ77 of MS-XCA)'),
    (Name: 'xpresshuff'; MinArgs: 0; Help: 'xpresshuff [size=n]                      decompress Xpress with Huffman coding (chunks of 64 KB); size=n gives the exact end')
  );

function FindSpec(const AName: string): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(Specs) do
    if Specs[I].Name = AName then
      Exit(I);
end;

function TransformHelp: string;
var
  I: Integer;
begin
  Result := 'A chain is steps divided by |, for example:  xor 5a | unbase64 | inflate | slice 16' + sLineBreak;
  for I := 0 to High(Specs) do
    if Specs[I].Help <> '' then
      Result := Result + '  ' + Specs[I].Help + sLineBreak;
end;

function HexDigit(C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - Ord('0');
    'a'..'f': Result := Ord(C) - Ord('a') + 10;
    'A'..'F': Result := Ord(C) - Ord('A') + 10;
  else
    Result := -1;
  end;
end;

function BytesOfHexText(const AText: string; out ABytes: TBytes): Boolean;
var
  I, V, LHigh, N: Integer;
  LText: string;
begin
  SetLength(ABytes, 0);
  LText := StringReplace(StringReplace(StringReplace(AText, '0x', '', [rfReplaceAll, rfIgnoreCase]), '\x', '', [rfReplaceAll, rfIgnoreCase]), '$', '', [rfReplaceAll]);
  SetLength(ABytes, Length(LText) div 2 + 1);
  N := 0;
  LHigh := -1;
  for I := 1 to Length(LText) do
  begin
    if CharInSet(LText[I], [' ', ',', ';', ':', '-', #9, #13, #10]) then
    begin
      // a lone digit before a separator is a whole byte (5 a -> 05 0a)
      if LHigh >= 0 then
      begin
        ABytes[N] := Byte(LHigh);
        Inc(N);
        LHigh := -1;
      end;
      Continue;
    end;
    V := HexDigit(LText[I]);
    if V < 0 then
    begin
      SetLength(ABytes, 0);
      Exit(False);
    end;
    if LHigh < 0 then
      LHigh := V
    else
    begin
      ABytes[N] := Byte(LHigh * 16 + V);
      Inc(N);
      LHigh := -1;
    end;
  end;
  if LHigh >= 0 then
  begin
    ABytes[N] := Byte(LHigh);
    Inc(N);
  end;
  SetLength(ABytes, N);
  Result := N > 0;
end;

// a number: decimal, 0x.. or $.. hex, negative allowed
function NumberOf(const AText: string; out AValue: Int64): Boolean;
var
  LText: string;
  LNegative: Boolean;
  I, V: Integer;
begin
  Result := False;
  AValue := 0;
  LText := Trim(AText);
  LNegative := (LText <> '') and (LText[1] = '-');
  if LNegative then
    Delete(LText, 1, 1);
  if LText = '' then
    Exit;
  if (Copy(LText, 1, 2) = '0x') or (Copy(LText, 1, 2) = '0X') or (LText[1] = '$') then
  begin
    if LText[1] = '$' then
      Delete(LText, 1, 1)
    else
      Delete(LText, 1, 2);
    if (LText = '') or (Length(LText) > 16) then
      Exit;
    for I := 1 to Length(LText) do
    begin
      V := HexDigit(LText[I]);
      if V < 0 then
        Exit;
      AValue := AValue * 16 + V;
    end;
  end
  else
  begin
    if Length(LText) > 18 then
      Exit;
    for I := 1 to Length(LText) do
    begin
      if not CharInSet(LText[I], ['0'..'9']) then
        Exit;
      AValue := AValue * 10 + (Ord(LText[I]) - Ord('0'));
    end;
  end;
  if LNegative then
    AValue := -AValue;
  Result := True;
end;

function ParseTransformChain(const AText: string; out ASteps: TTransformSteps; out AError: string): Boolean;
var
  LParts: TStringList;
  LWords: TStringList;
  I, K, LSpec: Integer;
  LStep: TTransformStep;
  LPart: string;
begin
  SetLength(ASteps, 0);
  AError := '';
  Result := False;
  if Trim(AText) = '' then
  begin
    AError := 'the chain is empty';
    Exit;
  end;
  LParts := TStringList.Create;
  LWords := TStringList.Create;
  try
    LParts.Delimiter := '|';
    LParts.StrictDelimiter := True;
    LParts.DelimitedText := AText;
    for I := 0 to LParts.Count - 1 do
    begin
      LPart := Trim(LParts[I]);
      if LPart = '' then
        Continue;
      LWords.Clear;
      LWords.Delimiter := ' ';
      LWords.StrictDelimiter := True;
      LWords.DelimitedText := StringReplace(LPart, ',', ' ', [rfReplaceAll]);
      // empty words come from double blanks
      for K := LWords.Count - 1 downto 0 do
        if Trim(LWords[K]) = '' then
          LWords.Delete(K);
      if LWords.Count = 0 then
        Continue;
      LStep.Name := LowerCase(LWords[0]);
      if LStep.Name = 'base64d' then
        LStep.Name := 'unbase64';
      LSpec := FindSpec(LStep.Name);
      if LSpec < 0 then
      begin
        AError := 'step ' + IntToStr(I + 1) + ': "' + LWords[0] + '" is not a step (see the help)';
        Exit;
      end;
      SetLength(LStep.Args, LWords.Count - 1);
      for K := 1 to LWords.Count - 1 do
        LStep.Args[K - 1] := LWords[K];
      if Length(LStep.Args) < Specs[LSpec].MinArgs then
      begin
        AError := 'step ' + IntToStr(I + 1) + ': "' + LStep.Name + '" needs an argument';
        Exit;
      end;
      SetLength(ASteps, Length(ASteps) + 1);
      ASteps[High(ASteps)] := LStep;
    end;
  finally
    LWords.Free;
    LParts.Free;
  end;
  Result := Length(ASteps) > 0;
  if not Result then
    AError := 'the chain is empty';
end;

const
  B64: AnsiString = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function Base64Value(B: Byte): Integer;
begin
  case B of
    Ord('A')..Ord('Z'): Result := B - Ord('A');
    Ord('a')..Ord('z'): Result := B - Ord('a') + 26;
    Ord('0')..Ord('9'): Result := B - Ord('0') + 52;
    Ord('+'), Ord('-'): Result := 62;
    Ord('/'), Ord('_'): Result := 63;
  else
    Result := -1;
  end;
end;

function DoBase64Encode(const AInput: TBytes): TBytes;
var
  I, N, V: Integer;
  LText: AnsiString;
begin
  N := Length(AInput);
  SetLength(LText, ((N + 2) div 3) * 4);
  I := 0;
  V := 1;
  while I < N do
  begin
    LText[V] := B64[(AInput[I] shr 2) + 1];
    if I + 1 < N then
      LText[V + 1] := B64[(((AInput[I] and 3) shl 4) or (AInput[I + 1] shr 4)) + 1]
    else
      LText[V + 1] := B64[((AInput[I] and 3) shl 4) + 1];
    if I + 2 < N then
    begin
      LText[V + 2] := B64[(((AInput[I + 1] and 15) shl 2) or (AInput[I + 2] shr 6)) + 1];
      LText[V + 3] := B64[(AInput[I + 2] and 63) + 1];
    end
    else if I + 1 < N then
    begin
      LText[V + 2] := B64[((AInput[I + 1] and 15) shl 2) + 1];
      LText[V + 3] := '=';
    end
    else
    begin
      LText[V + 2] := '=';
      LText[V + 3] := '=';
    end;
    Inc(I, 3);
    Inc(V, 4);
  end;
  SetLength(Result, Length(LText));
  if Length(LText) > 0 then
    Move(LText[1], Result[0], Length(LText));
end;

const
  Base64Standard = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';

// the alphabet of a base64 variant: 64 characters, optionally followed by the padding character (as the same argument or as a second one)
function CustomAlphabet(const AArgs: TArray<string>; out AAlphabet, AError: string): Boolean;
var
  I, J: Integer;
begin
  Result := False;
  AAlphabet := AArgs[0];
  if Length(AArgs) > 1 then
    AAlphabet := AAlphabet + AArgs[1];
  if (Length(AAlphabet) <> 64) and (Length(AAlphabet) <> 65) then
  begin
    AError := 'base64: the alphabet has 64 characters (and optionally the padding character); ' + IntToStr(Length(AAlphabet)) + ' given';
    Exit;
  end;
  if Length(AAlphabet) = 64 then
    AAlphabet := AAlphabet + '=';
  for I := 1 to 65 do
    for J := I + 1 to 65 do
      if AAlphabet[I] = AAlphabet[J] then
      begin
        AError := 'base64: the alphabet has the character "' + AAlphabet[I] + '" twice';
        Exit;
      end;
  for I := 1 to 65 do
    if Ord(AAlphabet[I]) > 255 then
    begin
      AError := 'base64: the alphabet has a character above 255';
      Exit;
    end;
  Result := True;
end;

// every character of AFrom (65 characters: the 64 and the padding) becomes the one of ATo at the same place; blanks and line breaks stay, others become "!" (not base64)
function TranslateBase64(const AInput: TBytes; const AFrom, ATo: string): TBytes;
var
  LMap: array[0..255] of Byte;
  I: Integer;
begin
  for I := 0 to 255 do
    LMap[I] := Ord('!');
  LMap[9] := 9;
  LMap[10] := 10;
  LMap[13] := 13;
  LMap[32] := 32;
  for I := 1 to 65 do
    LMap[Ord(AFrom[I])] := Ord(ATo[I]);
  SetLength(Result, Length(AInput));
  for I := 0 to High(AInput) do
    Result[I] := LMap[AInput[I]];
end;

function DoBase64Decode(const AInput: TBytes; out ANote: string): TBytes;
var
  I, N, LBits, LAcc, V: Integer;
  LBad: Integer;
begin
  SetLength(Result, Length(AInput) * 3 div 4 + 3);
  N := 0;
  LBits := 0;
  LAcc := 0;
  LBad := 0;
  for I := 0 to High(AInput) do
  begin
    if AInput[I] = Ord('=') then
      Break;
    if AInput[I] in [9, 10, 13, 32] then
      Continue;
    V := Base64Value(AInput[I]);
    if V < 0 then
    begin
      Inc(LBad);
      Continue;
    end;
    LAcc := (LAcc shl 6) or V;
    Inc(LBits, 6);
    if LBits >= 8 then
    begin
      Dec(LBits, 8);
      Result[N] := Byte((LAcc shr LBits) and $FF);
      Inc(N);
      LAcc := LAcc and ((1 shl LBits) - 1);
    end;
  end;
  SetLength(Result, N);
  if LBad > 0 then
    ANote := IntToStr(LBad) + ' characters are not base64 and were left out';
end;

function DoRc4(const AInput, AKey: TBytes): TBytes;
var
  S: array[0..255] of Byte;
  I, J, K, N: Integer;
  T: Byte;
begin
  SetLength(Result, Length(AInput));
  if Length(AKey) = 0 then
  begin
    if Length(AInput) > 0 then
      Move(AInput[0], Result[0], Length(AInput));
    Exit;
  end;
  for I := 0 to 255 do
    S[I] := Byte(I);
  J := 0;
  for I := 0 to 255 do
  begin
    J := (J + S[I] + AKey[I mod Length(AKey)]) and $FF;
    T := S[I]; S[I] := S[J]; S[J] := T;
  end;
  I := 0;
  J := 0;
  for N := 0 to High(AInput) do
  begin
    I := (I + 1) and $FF;
    J := (J + S[I]) and $FF;
    T := S[I]; S[I] := S[J]; S[J] := T;
    K := (S[I] + S[J]) and $FF;
    Result[N] := AInput[N] xor S[K];
  end;
end;

function Rol8(B: Byte; N: Integer): Byte;
begin
  N := N and 7;
  Result := Byte(((B shl N) or (B shr (8 - N))) and $FF);
end;

function ApplyTransformStep(const AInput: TBytes; const AStep: TTransformStep; out AOutput: TBytes; out AError, ANote: string): Boolean;
var
  I, N, LKeyIndex, LBadChars: Integer;
  LKey, LTmp: TBytes;
  LSpecError: string;
  LAlphabet: string;
  LNumber, LNumber2: Int64;
  LComplete: Boolean;
  LText: AnsiString;
  LStart, LLength: Int64;
  LInRun: Boolean;
  LRun: Integer;
  LMin: Int64;
  LOutText: AnsiString;
  LStep: Int64;

  // the key of xor and rc4 may be written in several words: xor 01 02 ab
  function KeyText: string;
  var
    K: Integer;
  begin
    Result := '';
    for K := 0 to High(AStep.Args) do
      Result := Result + AStep.Args[K] + ' ';
  end;

  procedure Need(const AIndex: Integer; out AValue: Int64; const ADefault: Int64);
  begin
    AValue := ADefault;
    if AIndex <= High(AStep.Args) then
      if not NumberOf(AStep.Args[AIndex], AValue) then
      begin
        AError := AStep.Name + ': "' + AStep.Args[AIndex] + '" is not a number';
        AValue := ADefault;
      end;
  end;

begin
  AError := '';
  ANote := '';
  SetLength(AOutput, 0);
  Result := False;
  N := Length(AInput);
  if IsCryptoStep(AStep.Name) then
    Exit(ApplyCryptoStep(AInput, AStep.Name, AStep.Args, AOutput, AError, ANote));
  if IsPackStep(AStep.Name) then
    Exit(ApplyPackStep(AInput, AStep.Name, AStep.Args, AOutput, AError, ANote));
  if IsHashStep(AStep.Name) then
    Exit(ApplyHashStep(AInput, AStep.Name, AStep.Args, AOutput, AError));
  if AStep.Name = 'xor' then
  begin
    if not BytesOfHexText(KeyText, LKey) then
    begin
      AError := 'xor: "' + KeyText + '" is not a hex key';
      Exit;
    end;
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := AInput[I] xor LKey[I mod Length(LKey)];
  end
  else if (AStep.Name = 'add') or (AStep.Name = 'sub') then
  begin
    Need(0, LNumber, 0);
    if AError <> '' then
      Exit;
    if AStep.Name = 'sub' then
      LNumber := -LNumber;
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := Byte((Int64(AInput[I]) + LNumber) and $FF);
  end
  else if (AStep.Name = 'rol') or (AStep.Name = 'ror') then
  begin
    Need(0, LNumber, 0);
    if AError <> '' then
      Exit;
    if AStep.Name = 'ror' then
      LNumber := 8 - (LNumber and 7);
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := Rol8(AInput[I], Integer(LNumber));
  end
  else if AStep.Name = 'not' then
  begin
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := not AInput[I];
  end
  else if AStep.Name = 'neg' then
  begin
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := Byte((256 - AInput[I]) and $FF);
  end
  else if AStep.Name = 'reverse' then
  begin
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      AOutput[I] := AInput[N - 1 - I];
  end
  else if AStep.Name = 'bswap16' then
  begin
    SetLength(AOutput, N);
    I := 0;
    while I + 1 < N do
    begin
      AOutput[I] := AInput[I + 1];
      AOutput[I + 1] := AInput[I];
      Inc(I, 2);
    end;
    if I < N then
      AOutput[I] := AInput[I];
  end
  else if AStep.Name = 'bswap32' then
  begin
    SetLength(AOutput, N);
    I := 0;
    while I + 3 < N do
    begin
      AOutput[I] := AInput[I + 3];
      AOutput[I + 1] := AInput[I + 2];
      AOutput[I + 2] := AInput[I + 1];
      AOutput[I + 3] := AInput[I];
      Inc(I, 4);
    end;
    while I < N do
    begin
      AOutput[I] := AInput[I];
      Inc(I);
    end;
  end
  else if AStep.Name = 'base64' then
  begin
    if Length(AStep.Args) > 0 then
    begin
      if not CustomAlphabet(AStep.Args, LAlphabet, AError) then
        Exit;
      AOutput := TranslateBase64(DoBase64Encode(AInput), Base64Standard, LAlphabet);
    end
    else
      AOutput := DoBase64Encode(AInput);
  end
  else if AStep.Name = 'unbase64' then
  begin
    if Length(AStep.Args) > 0 then
    begin
      if not CustomAlphabet(AStep.Args, LAlphabet, AError) then
        Exit;
      AOutput := DoBase64Decode(TranslateBase64(AInput, LAlphabet, Base64Standard), ANote);
    end
    else
      AOutput := DoBase64Decode(AInput, ANote);
  end
  else if AStep.Name = 'hex' then
  begin
    SetLength(AOutput, N * 2);
    for I := 0 to N - 1 do
    begin
      AOutput[I * 2] := Ord(AnsiString('0123456789abcdef')[(AInput[I] shr 4) + 1]);
      AOutput[I * 2 + 1] := Ord(AnsiString('0123456789abcdef')[(AInput[I] and 15) + 1]);
    end;
  end
  else if (AStep.Name = 'unbase85') or (AStep.Name = 'b85d') or (AStep.Name = 'unz85') or (AStep.Name = 'unascii85') or (AStep.Name = 'a85d') then
  begin
    if AStep.Name = 'unz85' then
      AOutput := DecodeBase85Variant(AInput, 'z85', LBadChars)
    else if (AStep.Name = 'unascii85') or (AStep.Name = 'a85d') then
      AOutput := DecodeBase85Variant(AInput, 'a85', LBadChars)
    else
      AOutput := DecodeBase85Variant(AInput, 'b85', LBadChars);
    if LBadChars > 0 then
      ANote := IntToStr(LBadChars) + ' characters or groups do not fit this base85 form (wrong alphabet or wrong start?)';
  end
  else if AStep.Name = 'unhex' then
  begin
    SetLength(LText, N);
    if N > 0 then
      Move(AInput[0], LText[1], N);
    if not BytesOfHexText(string(LText), AOutput) then
    begin
      AError := 'unhex: the bytes are not hex text';
      Exit;
    end;
  end
  else if AStep.Name = 'inflate' then
  begin
    AOutput := InflateRaw(AInput, 0, MaxTransformBytes, LComplete);
    if not LComplete then
      ANote := 'the deflate data is damaged or cut: the bytes decoded so far';
    if Length(AOutput) = 0 then
    begin
      AError := 'inflate: no data could be decoded';
      Exit;
    end;
  end
  else if AStep.Name = 'zlib' then
  begin
    AOutput := InflateZlib(AInput, 0, MaxTransformBytes, LComplete);
    if not LComplete then
      ANote := 'the zlib data is damaged or cut: the bytes decoded so far';
    if Length(AOutput) = 0 then
    begin
      AError := 'zlib: no data could be decoded';
      Exit;
    end;
  end
  else if AStep.Name = 'gunzip' then
  begin
    AOutput := InflateGzip(AInput, MaxTransformBytes, LComplete);
    if not LComplete then
      ANote := 'the gzip data is damaged or cut: the bytes decoded so far';
    if Length(AOutput) = 0 then
    begin
      AError := 'gunzip: no data could be decoded';
      Exit;
    end;
  end
  else if AStep.Name = 'rc4' then
  begin
    if TryKeySpec(Trim(KeyText), LKey, LSpecError) then
      LSpecError := ''
    else if LSpecError <> '' then
    begin
      AError := LSpecError;
      Exit;
    end
    else if not BytesOfHexText(KeyText, LKey) then
    begin
      AError := 'rc4: "' + KeyText + '" is not a hex key';
      Exit;
    end;
    AOutput := DoRc4(AInput, LKey);
  end
  else if (AStep.Name = 'slice') or (AStep.Name = 'skip') or (AStep.Name = 'take') then
  begin
    if AStep.Name = 'take' then
    begin
      LStart := 0;
      Need(0, LLength, 0);
    end
    else if AStep.Name = 'skip' then
    begin
      Need(0, LStart, 0);
      LLength := N;
    end
    else
    begin
      Need(0, LStart, 0);
      Need(1, LLength, N);
    end;
    if AError <> '' then
      Exit;
    if LStart < 0 then
      LStart := N + LStart;
    if LStart < 0 then
      LStart := 0;
    if LStart > N then
      LStart := N;
    if (LLength < 0) or (LStart + LLength > N) then
      LLength := N - LStart;
    SetLength(AOutput, Integer(LLength));
    if LLength > 0 then
      Move(AInput[Integer(LStart)], AOutput[0], Integer(LLength));
  end
  else if AStep.Name = 'utf16' then
  begin
    // UTF-16LE to UTF-8; a character outside the plane 0 is taken as one code (surrogates are put together)
    SetLength(LOutText, 0);
    I := 0;
    while I + 1 < N do
    begin
      LNumber := AInput[I] or (Integer(AInput[I + 1]) shl 8);
      Inc(I, 2);
      if (LNumber >= $D800) and (LNumber <= $DBFF) and (I + 1 < N) then
      begin
        LNumber2 := AInput[I] or (Integer(AInput[I + 1]) shl 8);
        if (LNumber2 >= $DC00) and (LNumber2 <= $DFFF) then
        begin
          LNumber := $10000 + ((LNumber - $D800) shl 10) + (LNumber2 - $DC00);
          Inc(I, 2);
        end;
      end;
      if LNumber < $80 then
        LOutText := LOutText + AnsiChar(LNumber)
      else if LNumber < $800 then
        LOutText := LOutText + AnsiChar($C0 or (LNumber shr 6)) + AnsiChar($80 or (LNumber and $3F))
      else if LNumber < $10000 then
        LOutText := LOutText + AnsiChar($E0 or (LNumber shr 12)) + AnsiChar($80 or ((LNumber shr 6) and $3F)) + AnsiChar($80 or (LNumber and $3F))
      else
        LOutText := LOutText + AnsiChar($F0 or (LNumber shr 18)) + AnsiChar($80 or ((LNumber shr 12) and $3F)) + AnsiChar($80 or ((LNumber shr 6) and $3F)) + AnsiChar($80 or (LNumber and $3F));
      if Length(LOutText) > MaxTransformBytes then
        Break;
    end;
    SetLength(AOutput, Length(LOutText));
    if Length(LOutText) > 0 then
      Move(LOutText[1], AOutput[0], Length(LOutText));
  end
  else if AStep.Name = 'toutf16' then
  begin
    SetLength(AOutput, N * 2);
    for I := 0 to N - 1 do
    begin
      AOutput[I * 2] := AInput[I];
      AOutput[I * 2 + 1] := 0;
    end;
  end
  else if AStep.Name = 'urldecode' then
  begin
    SetLength(AOutput, N);
    LKeyIndex := 0;
    I := 0;
    while I < N do
    begin
      if (AInput[I] = Ord('%')) and (I + 2 < N + 0) and (HexDigit(Char(AInput[I + 1])) >= 0) and (HexDigit(Char(AInput[I + 2])) >= 0) then
      begin
        AOutput[LKeyIndex] := Byte(HexDigit(Char(AInput[I + 1])) * 16 + HexDigit(Char(AInput[I + 2])));
        Inc(I, 3);
      end
      else if AInput[I] = Ord('+') then
      begin
        AOutput[LKeyIndex] := 32;
        Inc(I);
      end
      else
      begin
        AOutput[LKeyIndex] := AInput[I];
        Inc(I);
      end;
      Inc(LKeyIndex);
    end;
    SetLength(AOutput, LKeyIndex);
  end
  else if AStep.Name = 'rot13' then
  begin
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      if AInput[I] in [Ord('a')..Ord('z')] then
        AOutput[I] := Byte((AInput[I] - Ord('a') + 13) mod 26 + Ord('a'))
      else if AInput[I] in [Ord('A')..Ord('Z')] then
        AOutput[I] := Byte((AInput[I] - Ord('A') + 13) mod 26 + Ord('A'))
      else
        AOutput[I] := AInput[I];
  end
  else if (AStep.Name = 'upper') or (AStep.Name = 'lower') then
  begin
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      if (AStep.Name = 'upper') and (AInput[I] in [Ord('a')..Ord('z')]) then
        AOutput[I] := AInput[I] - 32
      else if (AStep.Name = 'lower') and (AInput[I] in [Ord('A')..Ord('Z')]) then
        AOutput[I] := AInput[I] + 32
      else
        AOutput[I] := AInput[I];
  end
  else if (AStep.Name = 'xorinc') or (AStep.Name = 'addinc') then
  begin
    Need(0, LNumber, 0);
    Need(1, LStep, 1);
    if AError <> '' then
      Exit;
    SetLength(AOutput, N);
    for I := 0 to N - 1 do
      if AStep.Name = 'xorinc' then
        AOutput[I] := AInput[I] xor Byte((LNumber + Int64(I) * LStep) and $FF)
      else
        AOutput[I] := Byte((Int64(AInput[I]) + LNumber + Int64(I) * LStep) and $FF);
  end
  else if AStep.Name = 'strings' then
  begin
    Need(0, LMin, 4);
    if AError <> '' then
      Exit;
    SetLength(LOutText, 0);
    LRun := 0;
    LInRun := False;
    for I := 0 to N do
    begin
      if (I < N) and (AInput[I] >= 32) and (AInput[I] < 127) then
      begin
        Inc(LRun);
        LInRun := True;
      end
      else
      begin
        if LInRun and (LRun >= LMin) then
        begin
          SetLength(LText, LRun);
          Move(AInput[I - LRun], LText[1], LRun);
          LOutText := LOutText + LText + #10;
        end;
        LRun := 0;
        LInRun := False;
      end;
      if Length(LOutText) > MaxTransformBytes then
        Break;
    end;
    SetLength(AOutput, Length(LOutText));
    if Length(LOutText) > 0 then
      Move(LOutText[1], AOutput[0], Length(LOutText));
  end
  else
  begin
    AError := '"' + AStep.Name + '" is not a step';
    Exit;
  end;
  if Length(AOutput) > MaxTransformBytes then
  begin
    SetLength(AOutput, MaxTransformBytes);
    ANote := 'the result was cut at the limit';
  end;
  Result := True;
end;

function ApplyTransformChain(const AInput: TBytes; const ASteps: TTransformSteps; out AOutput: TBytes; out AError, ALog: string): Boolean;
var
  I: Integer;
  LCurrent, LNext: TBytes;
  LStepError, LNote: string;
begin
  AError := '';
  ALog := '';
  LCurrent := AInput;
  AOutput := AInput;
  Result := True;
  for I := 0 to High(ASteps) do
  begin
    if not ApplyTransformStep(LCurrent, ASteps[I], LNext, LStepError, LNote) then
    begin
      AError := 'step ' + IntToStr(I + 1) + ' (' + ASteps[I].Name + '): ' + LStepError;
      ALog := ALog + AError + sLineBreak;
      Exit(False);
    end;
    ALog := ALog + IntToStr(I + 1) + '. ' + ASteps[I].Name + ': ' + IntToStr(Length(LCurrent)) + ' -> ' + IntToStr(Length(LNext)) + ' bytes';
    if LNote <> '' then
      ALog := ALog + ' (' + LNote + ')';
    ALog := ALog + sLineBreak;
    LCurrent := LNext;
    AOutput := LCurrent;
  end;
end;

end.
