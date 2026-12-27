// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.NameCrypt;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Finds how the names of a program's imports were hidden (a packer or loader that keeps "kernel32.dll", "GetProcAddress" ... encrypted in its import table) and undoes it.
// Nothing about one family is built in. A set of methods is tried one by one and in combination:
//   first step (no key):  none, the name reversed, the name as hex text, the name as base64 text
//   second step (a key):  XOR, ADD, SUB, reverse SUB (key - byte), each with ONE KEY BYTE PER POSITION of the name, restarting at every name
//                         (this covers a single-byte key, a repeating key of any length, a rotation by n, and a stream such as 3,1,5,1,8,...)
// The key is not guessed from one pair of texts: for every position the key byte is chosen that makes the bytes at that position look most like the bytes that real API names
// have at that position (the letters of a list of known names, ADict), over all names at once; then every name whose known part matches exactly one known name of the same
// length gives the key bytes of the positions that were still open, and the loop runs again. A method counts as found only when most of the decoded names are known
// names (not when they merely look like text). What is NOT covered: a key that continues from name to name, a key that depends on the length of the name, two different
// keyed steps in a row that do not collapse into one of the four, and ciphers with a state (RC4, a block cipher): the result then says "not found" and the names stay as they are.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TNameCipher = record
    Found: Boolean;
    Pre: Integer;              // 0 none, 1 reversed, 2 hex text, 3 base64 text
    Op: Integer;               // 0 XOR, 1 ADD (plain = cipher + key), 2 SUB (plain = cipher - key), 3 RSUB (plain = key - cipher)
    Key: TBytes;               // one byte per position
    Known: TArray<Boolean>;    // which positions of Key were determined
    Hits, Total: Integer;      // names that decode to a known name / names
    Describe: string;          // a sentence for the report
  end;

// ACipher: the names as they are in the file (every character is one byte, code 0..255). ADict: the known names (API names and library names). False: no method found.
function FindNameCipher(const ACipher: TArray<string>; const ADict: TArray<string>; out ARes: TNameCipher): Boolean;

// One name decoded; positions of the key that are not known show as '?'. AComplete: every position was known.
function DecodeName(const ARes: TNameCipher; const AText: string; out AComplete: Boolean): string;

// The names that the system libraries export (read from the files of the system folder as data; nothing is loaded) plus the common library names: the dictionary for FindNameCipher.
// Empty array when the system folder cannot be read.
function SystemApiNames: TArray<string>;

// SystemApiNames once per process (it reads a few dozen files), shared by all threads
function CachedSystemApiNames: TArray<string>;

// A quick test that needs no dictionary: True when most of the library names are not of the form name.dll (.drv, .ocx, .sys ...). Only then the dictionary is worth loading.
function ModulesLookHidden(const AModules: TArray<string>): Boolean;

// True when most of the names are not in the dictionary (so a cipher is worth looking for) and are not plain text names either
function NamesLookHidden(const ACipher: TArray<string>; const ADict: TArray<string>): Boolean;

const
  PreNames: array[0..3] of string = ('plain', 'reversed', 'hex text', 'base64 text');
  OpNames: array[0..3] of string = ('XOR', 'ADD', 'SUB', 'reverse SUB');

implementation

uses {$IFDEF FPC}Classes, SyncObjs{$ELSE}System.Classes, System.SyncObjs{$ENDIF};

var
  GLock: TCriticalSection;
  GNames: TArray<string>;
  GNamesDone: Boolean;

const
  MaxLen = 128;

type
  TDictIndex = record
    Words: TArray<string>;                  // upper/lower case kept
    Lens: TArray<Integer>;
    Freq: array[0..MaxLen - 1, 0..255] of Integer;
    PosTotal: array[0..MaxLen - 1] of Integer;
    Exact: TStringList;                     // sorted, case sensitive
  end;

function ByteOp(AOp: Integer; C, K: Byte): Byte;
begin
  case AOp of
    0: Result := C xor K;
    1: Result := Byte(C + K);
    2: Result := Byte(C - K);
  else
    Result := Byte(K - C);
  end;
end;

// the key byte that turns cipher C into plain P for the operation
function KeyFor(AOp: Integer; C, P: Byte): Byte;
begin
  case AOp of
    0: Result := C xor P;
    1: Result := Byte(P - C);
    2: Result := Byte(C - P);
  else
    Result := Byte(C + P);
  end;
end;

function HexVal(C: Byte): Integer;
begin
  if (C >= 48) and (C <= 57) then Result := C - 48
  else if (C >= 65) and (C <= 70) then Result := C - 55
  else if (C >= 97) and (C <= 102) then Result := C - 87
  else Result := -1;
end;

function B64Val(C: Byte): Integer;
begin
  if (C >= 65) and (C <= 90) then Result := C - 65
  else if (C >= 97) and (C <= 122) then Result := C - 71
  else if (C >= 48) and (C <= 57) then Result := C + 4
  else if (C = 43) or (C = 45) then Result := 62
  else if (C = 47) or (C = 95) then Result := 63
  else Result := -1;
end;

function StrBytes(const S: string): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I - 1] := Byte(Ord(S[I]) and $FF);
end;

// the first step; False when the text is not valid for it
function PreStep(APre: Integer; const S: string; out ABytes: TBytes): Boolean;
var
  B: TBytes;
  I, N, V, Acc, Bits: Integer;
  T: Byte;
begin
  Result := False;
  ABytes := nil;
  B := StrBytes(S);
  case APre of
    0: ABytes := B;
    1:
      begin
        SetLength(ABytes, Length(B));
        for I := 0 to High(B) do
          ABytes[High(B) - I] := B[I];
      end;
    2:
      begin
        if (Length(B) < 2) or Odd(Length(B)) then Exit;
        SetLength(ABytes, Length(B) div 2);
        for I := 0 to High(ABytes) do
        begin
          V := HexVal(B[2 * I]);
          N := HexVal(B[2 * I + 1]);
          if (V < 0) or (N < 0) then Exit;
          ABytes[I] := Byte(V * 16 + N);
        end;
      end;
    3:
      begin
        N := Length(B);
        while (N > 0) and (B[N - 1] = Ord('=')) do Dec(N);
        if N < 4 then Exit;
        SetLength(ABytes, 0);
        Acc := 0;
        Bits := 0;
        for I := 0 to N - 1 do
        begin
          V := B64Val(B[I]);
          if V < 0 then Exit;
          Acc := (Acc shl 6) or V;
          Inc(Bits, 6);
          if Bits >= 8 then
          begin
            Dec(Bits, 8);
            T := Byte((Acc shr Bits) and $FF);
            SetLength(ABytes, Length(ABytes) + 1);
            ABytes[High(ABytes)] := T;
            Acc := Acc and ((1 shl Bits) - 1);
          end;
        end;
      end;
  end;
  Result := Length(ABytes) > 0;
end;

procedure BuildIndex(const ADict: TArray<string>; var AIdx: TDictIndex);
var
  I, J: Integer;
  S: string;
begin
  AIdx.Exact := TStringList.Create;
  AIdx.Exact.Sorted := True;
  AIdx.Exact.Duplicates := dupIgnore;
  AIdx.Exact.CaseSensitive := True;
  FillChar(AIdx.Freq, SizeOf(AIdx.Freq), 0);
  FillChar(AIdx.PosTotal, SizeOf(AIdx.PosTotal), 0);
  SetLength(AIdx.Words, 0);
  for I := 0 to High(ADict) do
  begin
    S := ADict[I];
    if (Length(S) < 2) or (Length(S) > MaxLen) then Continue;
    if AIdx.Exact.IndexOf(S) >= 0 then Continue;
    AIdx.Exact.Add(S);
    SetLength(AIdx.Words, Length(AIdx.Words) + 1);
    AIdx.Words[High(AIdx.Words)] := S;
    for J := 1 to Length(S) do
    begin
      Inc(AIdx.Freq[J - 1, Ord(S[J]) and $FF]);
      Inc(AIdx.PosTotal[J - 1]);
    end;
  end;
end;

type
  TTry = record
    Key: TBytes;
    Known: TArray<Boolean>;
    Hits: Integer;
  end;

function DecodeBytes(AOp: Integer; const ABytes, AKey: TBytes; const AKnown: TArray<Boolean>; out AComplete: Boolean): string;
var
  I: Integer;
begin
  Result := '';
  AComplete := True;
  for I := 0 to High(ABytes) do
    if (I < Length(AKey)) and AKnown[I] then
      Result := Result + WideChar(ByteOp(AOp, ABytes[I], AKey[I]))
    else
    begin
      Result := Result + '?';
      AComplete := False;
    end;
end;

function TryMethod(APre, AOp: Integer; const ACipher: TArray<string>; var AIdx: TDictIndex; out ATry: TTry): Boolean;
var
  Items: array of TBytes;
  Valid: Integer;
  I, J, K, Pass, Best, Support, Cnt, L, Cand: Integer;
  Score, BestScore: Double;
  F: Double;
  Plain: string;
  Complete, Known: Boolean;
  Longest: Integer;
  W: string;
  Matches, MatchAt, KnownCount: Integer;
  Ok: Boolean;
begin
  Result := False;
  Valid := 0;
  Longest := 0;
  SetLength(Items, Length(ACipher));
  for I := 0 to High(ACipher) do
  begin
    if not PreStep(APre, ACipher[I], Items[I]) then
      SetLength(Items[I], 0)
    else
    begin
      Inc(Valid);
      if Length(Items[I]) > Longest then Longest := Length(Items[I]);
    end;
  end;
  if (Valid < 5) or (Valid * 2 < Length(ACipher)) then Exit;
  if Longest > MaxLen then Longest := MaxLen;
  SetLength(ATry.Key, Longest);
  SetLength(ATry.Known, Longest);
  // the key byte per position: the one whose plain bytes are the most likely at that position
  for J := 0 to Longest - 1 do
  begin
    Support := 0;
    for I := 0 to High(Items) do
      if Length(Items[I]) > J then Inc(Support);
    ATry.Known[J] := False;
    if (Support < 3) or (AIdx.PosTotal[J] = 0) then Continue;
    BestScore := -1E30;
    Best := 0;
    for K := 0 to 255 do
    begin
      Score := 0;
      for I := 0 to High(Items) do
        if Length(Items[I]) > J then
        begin
          F := (AIdx.Freq[J, ByteOp(AOp, Items[I][J], Byte(K))] + 0.05) / (AIdx.PosTotal[J] + 12.8);
          Score := Score + Ln(F);
        end;
      if Score > BestScore then
      begin
        BestScore := Score;
        Best := K;
      end;
    end;
    ATry.Key[J] := Byte(Best);
    ATry.Known[J] := True;
  end;
  // names whose known part fits exactly one known name give the open positions (and correct the weak ones); three rounds
  for Pass := 1 to 3 do
    for I := 0 to High(Items) do
    begin
      L := Length(Items[I]);
      if (L < 3) or (L > MaxLen) then Continue;
      Matches := 0;
      MatchAt := -1;
      KnownCount := 0;
      for J := 0 to L - 1 do
        if (J < Length(ATry.Key)) and ATry.Known[J] then Inc(KnownCount);
      for Cand := 0 to High(AIdx.Words) do
      begin
        W := AIdx.Words[Cand];
        if Length(W) <> L then Continue;
        Ok := True;
        Cnt := 0;
        for J := 0 to L - 1 do
          if (J < Length(ATry.Key)) and ATry.Known[J] then
          begin
            if WideChar(ByteOp(AOp, Items[I][J], ATry.Key[J])) <> W[J + 1] then
            begin
              Inc(Cnt);
              if Cnt > 1 then
              begin
                Ok := False;
                Break;
              end;
            end;
          end;
        if Ok then
        begin
          Inc(Matches);
          MatchAt := Cand;
          if Matches > 1 then Break;
        end;
      end;
      // exactly one known name of this length agrees with the decoded part (one position may differ: a weak key byte): it fixes the open positions and that one
      if (Matches = 1) and (KnownCount >= 4) then
      begin
        W := AIdx.Words[MatchAt];
        for J := 0 to L - 1 do
          if (J < Length(ATry.Key)) and ((not ATry.Known[J]) or (WideChar(ByteOp(AOp, Items[I][J], ATry.Key[J])) <> W[J + 1])) then
          begin
            ATry.Key[J] := KeyFor(AOp, Items[I][J], Byte(Ord(W[J + 1]) and $FF));
            ATry.Known[J] := True;
          end;
      end;
    end;
  // the result: how many names are known names now
  ATry.Hits := 0;
  for I := 0 to High(Items) do
    if Length(Items[I]) > 0 then
    begin
      Plain := DecodeBytes(AOp, Items[I], ATry.Key, ATry.Known, Complete);
      if Complete and (AIdx.Exact.IndexOf(Plain) >= 0) then Inc(ATry.Hits);
    end;
  Known := (ATry.Hits >= 5) and (ATry.Hits * 2 >= Length(ACipher));
  Result := Known;
end;

function KeyText(const AKey: TBytes; const AKnown: TArray<Boolean>): string;
var
  I, N: Integer;
begin
  Result := '';
  N := Length(AKey);
  if N > 24 then N := 24;
  for I := 0 to N - 1 do
  begin
    if I > 0 then Result := Result + ' ';
    if AKnown[I] then Result := Result + IntToStr(AKey[I]) else Result := Result + '?';
  end;
  if Length(AKey) > N then Result := Result + ' ...';
end;

function KeyShape(const AKey: TBytes; const AKnown: TArray<Boolean>): string;
var
  I, P, N: Integer;
  AllSame, Per: Boolean;
begin
  N := 0;
  while (N < Length(AKey)) and AKnown[N] do Inc(N);
  if N < 2 then Exit('');
  AllSame := True;
  for I := 1 to N - 1 do
    if AKey[I] <> AKey[0] then AllSame := False;
  if AllSame then Exit('a single byte (' + IntToStr(AKey[0]) + ')');
  for P := 2 to N div 2 do
  begin
    Per := True;
    for I := P to N - 1 do
      if AKey[I] <> AKey[I - P] then
      begin
        Per := False;
        Break;
      end;
    if Per then Exit('a repeating key of ' + IntToStr(P) + ' bytes');
  end;
  Result := 'a key stream without a short period';
end;

function FindNameCipher(const ACipher: TArray<string>; const ADict: TArray<string>; out ARes: TNameCipher): Boolean;
var
  Idx: TDictIndex;
  Pre, Op: Integer;
  T, BestT: TTry;
  Have, Whole: Boolean;
  BestPre, BestOp, I, Changed: Integer;
begin
  ARes := Default(TNameCipher);
  ARes.Total := Length(ACipher);
  Result := False;
  if (Length(ACipher) < 5) or (Length(ADict) < 50) then Exit;
  BuildIndex(ADict, Idx);
  try
    Have := False;
    BestPre := 0;
    BestOp := 0;
    for Pre := 0 to 3 do
      for Op := 0 to 3 do
        if TryMethod(Pre, Op, ACipher, Idx, T) then
          if (not Have) or (T.Hits > BestT.Hits) then
          begin
            BestT := T;
            BestPre := Pre;
            BestOp := Op;
            Have := True;
          end;
    if not Have then Exit;
    ARes.Found := True;
    ARes.Pre := BestPre;
    ARes.Op := BestOp;
    ARes.Key := BestT.Key;
    ARes.Known := BestT.Known;
    ARes.Hits := BestT.Hits;
    ARes.Describe := Format('%s, then %s with one key byte per position (%s); key: %s; %d of %d names are known names after decoding',
      [PreNames[BestPre], OpNames[BestOp], KeyShape(BestT.Key, BestT.Known), KeyText(BestT.Key, BestT.Known), BestT.Hits, Length(ACipher)]);
    // a key that changes (almost) no name is no cipher: the names are plain (a table with only some garbage module names must not be reported as hidden)
    Changed := 0;
    for I := 0 to High(ACipher) do
      if DecodeName(ARes, ACipher[I], Whole) <> ACipher[I] then
        Inc(Changed);
    if Changed * 2 < Length(ACipher) then
    begin
      ARes := Default(TNameCipher);
      ARes.Total := Length(ACipher);
      Exit(False);
    end;
    Result := True;
  finally
    Idx.Exact.Free;
  end;
end;

function DecodeName(const ARes: TNameCipher; const AText: string; out AComplete: Boolean): string;
var
  B: TBytes;
begin
  AComplete := False;
  Result := AText;
  if not ARes.Found then Exit;
  if not PreStep(ARes.Pre, AText, B) then Exit;
  Result := DecodeBytes(ARes.Op, B, ARes.Key, ARes.Known, AComplete);
end;

function NamesLookHidden(const ACipher: TArray<string>; const ADict: TArray<string>): Boolean;
var
  Set_: TStringList;
  I, Known: Integer;
begin
  Result := False;
  if (Length(ACipher) < 5) or (Length(ADict) < 50) then Exit;
  Set_ := TStringList.Create;
  try
    Set_.Sorted := True;
    Set_.Duplicates := dupIgnore;
    Set_.CaseSensitive := False;
    for I := 0 to High(ADict) do
      Set_.Add(ADict[I]);
    Known := 0;
    for I := 0 to High(ACipher) do
      if Set_.IndexOf(ACipher[I]) >= 0 then Inc(Known);
    Result := Known * 3 < Length(ACipher);
  finally
    Set_.Free;
  end;
end;

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

procedure ReadExportNames(const APath: string; AList: TStringList);
var
  S: TFileStream;
  B: TBytes;
  PE, Opt, Nsec, I, DirOff, ExpRva, FileOff, NumNames, NamesRva, J, P, Q: Integer;
  Is64: Boolean;
  Name_: string;
  J2: Integer;

  function ToRaw(R: Cardinal): Integer;
  var
    K: Integer;
    Va, Vs, Raw: Cardinal;
  begin
    Result := -1;
    for K := 0 to Nsec - 1 do
    begin
      Va := LE32(B, PE + 24 + LE16(B, PE + 20) + K * 40 + 12);
      Vs := LE32(B, PE + 24 + LE16(B, PE + 20) + K * 40 + 8);
      Raw := LE32(B, PE + 24 + LE16(B, PE + 20) + K * 40 + 20);
      if (R >= Va) and (R < Va + Vs) then Exit(Integer(R - Va + Raw));
    end;
  end;

begin
  try
    S := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      if S.Size > 64 * 1024 * 1024 then Exit;
      SetLength(B, S.Size);
      if S.Size > 0 then S.ReadBuffer(B[0], S.Size);
    finally
      S.Free;
    end;
  except
    Exit;
  end;
  if (Length(B) < $200) or (LE16(B, 0) <> $5A4D) then Exit;
  PE := Integer(LE32(B, $3C));
  if (PE < 0) or (PE + 120 > Length(B)) or (LE32(B, PE) <> $4550) then Exit;
  Opt := PE + 24;
  Is64 := LE16(B, Opt) = $20B;
  Nsec := Integer(LE16(B, PE + 6));
  if Is64 then DirOff := Opt + 112 else DirOff := Opt + 96;
  ExpRva := Integer(LE32(B, DirOff));
  if ExpRva = 0 then Exit;
  FileOff := ToRaw(Cardinal(ExpRva));
  if FileOff < 0 then Exit;
  NumNames := Integer(LE32(B, FileOff + 24));
  NamesRva := Integer(LE32(B, FileOff + 32));
  P := ToRaw(Cardinal(NamesRva));
  if (P < 0) or (NumNames <= 0) or (NumNames > 100000) then Exit;
  for J := 0 to NumNames - 1 do
  begin
    Q := ToRaw(LE32(B, P + J * 4));
    if (Q < 0) or (Q >= Length(B)) then Continue;
    I := Q;
    while (I < Length(B)) and (B[I] <> 0) and (I - Q < 120) do Inc(I);
    if I > Q then
      begin
        Name_ := '';
        for J2 := Q to I - 1 do
          Name_ := Name_ + WideChar(B[J2]);
        AList.Add(Name_);
      end;
  end;
end;

function SystemApiNames: TArray<string>;
const
  Libs: array[0..21] of string = ('kernel32', 'kernelbase', 'ntdll', 'user32', 'advapi32', 'ws2_32', 'wininet', 'winhttp', 'shell32', 'ole32', 'oleaut32', 'ucrtbase', 'msvcrt',
    'crypt32', 'shlwapi', 'gdi32', 'bcrypt', 'psapi', 'urlmon', 'iphlpapi', 'netapi32', 'version');
  DllNames: array[0..23] of string = ('kernel32.dll', 'kernelbase.dll', 'ntdll.dll', 'user32.dll', 'advapi32.dll', 'ws2_32.dll', 'wininet.dll', 'winhttp.dll', 'shell32.dll',
    'ole32.dll', 'oleaut32.dll', 'ucrtbase.dll', 'msvcrt.dll', 'crypt32.dll', 'shlwapi.dll', 'gdi32.dll', 'bcrypt.dll', 'psapi.dll', 'urlmon.dll', 'iphlpapi.dll', 'netapi32.dll',
    'version.dll', 'comctl32.dll', 'wsock32.dll');
var
  List: TStringList;
  Dir: string;
  I: Integer;
begin
  Result := nil;
  List := TStringList.Create;
  try
    List.Sorted := True;
    List.Duplicates := dupIgnore;
    List.CaseSensitive := True;
    Dir := GetEnvironmentVariable('SystemRoot');
    if Dir = '' then Dir := 'C:\Windows';
    Dir := IncludeTrailingPathDelimiter(Dir) + 'System32\';
    for I := 0 to High(Libs) do
      ReadExportNames(Dir + Libs[I] + '.dll', List);
    if List.Count = 0 then Exit;
    for I := 0 to High(DllNames) do
      List.Add(DllNames[I]);
    SetLength(Result, List.Count);
    for I := 0 to List.Count - 1 do
      Result[I] := List[I];
  finally
    List.Free;
  end;
end;

function CachedSystemApiNames: TArray<string>;
begin
  GLock.Enter;
  try
    if not GNamesDone then
    begin
      GNames := SystemApiNames;
      GNamesDone := True;
    end;
    Result := GNames;
  finally
    GLock.Leave;
  end;
end;

function ModulesLookHidden(const AModules: TArray<string>): Boolean;
var
  I, Bad, N: Integer;
  S, Ext: string;
  J: Integer;
  Ok: Boolean;
begin
  Result := False;
  N := 0;
  Bad := 0;
  for I := 0 to High(AModules) do
  begin
    S := LowerCase(AModules[I]);
    if S = '' then Continue;
    Inc(N);
    Ok := False;
    J := Length(S);
    while (J > 0) and (S[J] <> '.') do Dec(J);
    if (J > 1) and (J < Length(S)) then
    begin
      Ext := Copy(S, J + 1, MaxInt);
      Ok := (Ext = 'dll') or (Ext = 'drv') or (Ext = 'ocx') or (Ext = 'sys') or (Ext = 'exe') or (Ext = 'cpl') or (Ext = 'tlb');
    end;
    // a name that is only letters, digits, '_', '-', '.' (and '+' in api-ms names) is a plain library name
    if Ok then
      for J := 1 to Length(S) do
        if not CharInSet(S[J], ['a'..'z', '0'..'9', '_', '-', '.', '+', '~']) then
        begin
          Ok := False;
          Break;
        end;
    if not Ok then Inc(Bad);
  end;
  Result := (N >= 1) and (Bad * 2 > N);
end;

initialization
  GLock := TCriticalSection.Create;

finalization
  GLock.Free;

end.
