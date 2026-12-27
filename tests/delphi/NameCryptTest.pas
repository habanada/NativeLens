// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NameCryptTest;
{$MODE DELPHIUNICODE}
// Build: fpc -Mdelphiunicode -Fu../../src -Fu../../src/transform -Fu../../src/pe NameCryptTest.pas      Run: NameCryptTest [imports-called.txt of an analysis]
uses SysUtils, Classes, NativeLens.NameCrypt;
var
  Dict, Pick: TArray<string>;
  Fail: Integer;

function Pre(const S: string; M: Integer): string;
var I: Integer;
begin
  Result := '';
  case M of
    0: Result := S;
    1: for I := Length(S) downto 1 do Result := Result + S[I];
    2: for I := 1 to Length(S) do Result := Result + LowerCase(IntToHex(Ord(S[I]), 2));
  end;
end;

function Enc(const S: string; Op: Integer; const K: array of Byte): string;
var I: Integer; C: Byte;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    C := Ord(S[I]);
    case Op of
      0: C := C xor K[(I - 1) mod Length(K)];
      1: C := Byte(C - K[(I - 1) mod Length(K)]);
      2: C := Byte(C + K[(I - 1) mod Length(K)]);
      3: C := Byte(K[(I - 1) mod Length(K)] - C);
    end;
    Result := Result + WideChar(C);
  end;
end;

procedure Case_(const AName: string; PreM, Op: Integer; const K: array of Byte; AExpectFound: Boolean);
var
  C: TArray<string>;
  I, Ok, Hit: Integer;
  R: TNameCipher;
  Done: Boolean;
  D: string;
begin
  SetLength(C, Length(Pick));
  for I := 0 to High(Pick) do
    if PreM = 1 then C[I] := Pre(Enc(Pick[I], Op, K), 1)
    else if PreM = 2 then C[I] := Pre(Enc(Pick[I], Op, K), 2)
    else C[I] := Enc(Pick[I], Op, K);
  if not FindNameCipher(C, Dict, R) then
  begin
    if AExpectFound then begin WriteLn('FAIL ', AName, ': not found'); Inc(Fail); end else WriteLn('ok   ', AName, ': not found (expected)');
    Exit;
  end;
  if not AExpectFound then begin WriteLn('FAIL ', AName, ': found but should not'); Inc(Fail); Exit; end;
  Ok := 0;
  for I := 0 to High(Pick) do
  begin
    D := DecodeName(R, C[I], Done);
    if Done and (D = Pick[I]) then Inc(Ok);
  end;
  if Ok * 10 >= Length(Pick) * 9 then WriteLn('ok   ', AName, ': ', Ok, '/', Length(Pick), '  ', R.Describe)
  else begin WriteLn('FAIL ', AName, ': only ', Ok, '/', Length(Pick), ' decoded  ', R.Describe); Inc(Fail); end;
end;

var
  I, N: Integer;
  L: TStringList;
  Raw, Dec: TArray<string>;
  R: TNameCipher;
  Done: Boolean;
begin
  Fail := 0;
  Dict := SystemApiNames;
  WriteLn('dictionary: ', Length(Dict), ' names');
  if Length(Dict) < 1000 then begin WriteLn('FAIL: dictionary too small'); Halt(1); end;
  // 70 names in the manner of an import table: a few libraries and many functions
  SetLength(Pick, 0);
  N := 0;
  I := 7;
  while N < 70 do
  begin
    I := (I * 7919 + 13) mod Length(Dict);
    if (Length(Dict[I]) >= 5) and (Length(Dict[I]) <= 40) then
    begin
      SetLength(Pick, N + 1);
      Pick[N] := Dict[I];
      Inc(N);
    end;
  end;
  SetLength(Pick, N + 3);
  Pick[N] := 'kernel32.dll'; Pick[N + 1] := 'user32.dll'; Pick[N + 2] := 'advapi32.dll';
  Case_('single byte XOR', 0, 0, [$5A], True);
  Case_('repeating XOR key of 5', 0, 0, [3, 9, 1, 7, 5], True);
  Case_('key stream XOR (3,1,5,1,8,4,8,4,4,5,3,8,9,6,3,6,4,1,2,2,0)', 0, 0, [3, 1, 5, 1, 8, 4, 8, 4, 4, 5, 3, 8, 9, 6, 3, 6, 4, 1, 2, 2, 0, 7, 7, 1, 3, 5, 9, 2, 6, 4, 8, 1, 0, 3, 2, 7, 5, 6, 1, 9, 4, 8, 2, 3, 3, 1, 4], True);
  Case_('ROT by 3 (ADD)', 0, 1, [3], True);
  Case_('SUB with key stream', 0, 2, [1, 2, 3, 4, 5, 6, 7], True);
  Case_('reverse SUB (key - byte)', 0, 3, [200, 201, 202], True);
  Case_('reversed text then XOR 0x21', 1, 0, [$21], True);
  Case_('hex text of XOR 0x13', 2, 0, [$13], True);
  // names that are not hidden at all must not be "found" as a cipher with a key other than the identity: the identity (XOR 0) is a valid answer, so check that it decodes to itself
  if ParamCount >= 1 then
  begin
    L := TStringList.Create;
    L.LoadFromFile(ParamStr(1));
    SetLength(Raw, 0);
    for I := 0 to L.Count - 1 do
      if (L[I] <> '') and (L[I][1] <> '#') then
      begin
        SetLength(Raw, Length(Raw) + 1);
        Raw[High(Raw)] := Copy(L[I], 1, Pos(#9, L[I]) - 1);
      end;
    // "lib.func": the first '.' separates the library from the function (an encrypted '.' of the library is not a '.')
    SetLength(Dec, 0);
    for I := 0 to High(Raw) do
    begin
      SetLength(Dec, Length(Dec) + 2);
      Dec[High(Dec) - 1] := Copy(Raw[I], 1, Pos('.', Raw[I]) - 1);
      Dec[High(Dec)] := Copy(Raw[I], Pos('.', Raw[I]) + 1, MaxInt);
    end;
    WriteLn('real list: ', Length(Dec), ' strings; hidden? ', NamesLookHidden(Dec, Dict));
    if FindNameCipher(Dec, Dict, R) then
    begin
      WriteLn('FOUND: ', R.Describe);
      for I := 0 to 11 do
        WriteLn('   ', Dec[I], '  ->  ', DecodeName(R, Dec[I], Done), '  complete=', Done);
    end
    else WriteLn('not found in the real list');
  end;
  if Fail = 0 then WriteLn('all passed') else Halt(1);
end.
