// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.AutoIt;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R-}{$Q-}

// Reads the script out of a program that AutoIt compiled (AU3!EA06, AutoIt 3.2 and later): the container is found by its signature, every entry is decrypted,
// decompressed and checked against its Adler-32 sum, and the script (kept as tokens) is turned back into text. The file is only read as bytes, nothing is run.
// Files that the script carries (FileInstall) are listed with their data in the result; what to do with them is up to the caller.

interface

uses {$IFDEF FPC}SysUtils, Generics.Collections{$ELSE}System.SysUtils, System.Generics.Collections{$ENDIF};

type
  TAutoItItem = record
    // the type of the entry, for example '>>>AUTOIT SCRIPT<<<' (tokens), '>AUTOIT UNICODE SCRIPT<' or '>AUTOIT SCRIPT<' (plain text), or the path of a file
    Tag: string;
    // the path on the machine of the author (for the script it names the temporary file of the compiler)
    Path: string;
    Data: TBytes;
    Compressed, CrcOk, Skipped: Boolean;
    PackedSize, Size: Cardinal;
  end;

  TAutoItItems = TArray<TAutoItItem>;

// the offset of the signature of the container, -1 if the file has none
function AutoItFind(const Bytes: TBytes): Integer;
// every entry of the container; False when there is no container or no entry could be read (Note then says why)
function AutoItExtract(const Bytes: TBytes; out Items: TAutoItItems; out Note: string): Boolean;
// the text of an entry that is the script (tokens or plain text); False for every other entry
function AutoItScriptText(const Item: TAutoItItem; out Text: string; out Note: string): Boolean;
// the first entry that is a script, -1 if there is none
function AutoItScriptIndex(const Items: TAutoItItems): Integer;

implementation

{$I NativeLens.AutoIt.Tables.inc}

const
  MaxEntries = 4096;
  MaxData = 256 * 1024 * 1024;
  Magic: array[0..19] of Byte = ($A3, $48, $4B, $BE, $98, $6C, $4A, $A9, $99, $4C, $53, $0A, $86, $D6, $48, $7D, $41, $55, $33, $21);

type
  TLame = record
    G: array[0..16] of Cardinal;
    C0, C1: Integer;
  end;

function Rol32(X: Cardinal; Y: Integer): Cardinal;
begin
  Y := Y and 31;
  if Y = 0 then
    Result := X
  else
    Result := Cardinal((X shl Y) or (X shr (32 - Y)));
end;

// the generator of AutoIt: one step gives a 32 bit value; as a double between 0 and 1 it is that value divided by 2^32, so a byte of the key stream is its top byte
function LameStep(var L: TLame): Cardinal;
begin
  Result := Cardinal(Int64(Rol32(L.G[L.C0], 9)) + Int64(Rol32(L.G[L.C1], 13)));
  L.G[L.C0] := Result;
  if L.C0 = 0 then L.C0 := 16 else Dec(L.C0);
  if L.C1 = 0 then L.C1 := 16 else Dec(L.C1);
end;

procedure LameSeed(var L: TLame; Seed: Cardinal);
var
  I: Integer;
begin
  for I := 0 to 16 do
  begin
    Seed := Cardinal((Int64(1) - Int64(Seed) * Int64($53A9B4FB)) and $FFFFFFFF);
    L.G[I] := Seed;
  end;
  L.C0 := 0;
  L.C1 := 10;
  for I := 1 to 9 do LameStep(L);
end;

procedure Decrypt(var Data: TBytes; Offset, Count: NativeInt; Seed: Cardinal);
var
  L: TLame;
  I: NativeInt;
  R: Cardinal;
begin
  LameSeed(L, Seed);
  for I := Offset to Offset + Count - 1 do
  begin
    LameStep(L);
    R := LameStep(L);
    Data[I] := Data[I] xor Byte(R shr 24);
  end;
end;

function Adler32(const Data: TBytes): Cardinal;
var
  A, B: Cardinal;
  I: NativeInt;
begin
  A := 1;
  B := 0;
  for I := 0 to High(Data) do
  begin
    A := (A + Data[I]) mod 65521;
    B := (B + A) mod 65521;
  end;
  Result := (B shl 16) or A;
end;

function U32At(const B: TBytes; At: NativeInt): Cardinal;
begin
  Result := Cardinal(B[At]) or (Cardinal(B[At + 1]) shl 8) or (Cardinal(B[At + 2]) shl 16) or (Cardinal(B[At + 3]) shl 24);
end;

function Decompress(const Blob: TBytes; out Data: TBytes): Boolean;
var
  Size: Cardinal;
  Pos, Total, Filled: NativeInt;
  Buffer: TBytes;

  function GetBits(N: Integer): Cardinal;
  var
    K: Integer;
    Byt: Cardinal;
  begin
    Result := 0;
    for K := 1 to N do
    begin
      if (Pos shr 3) < Total then Byt := Blob[8 + (Pos shr 3)] else Byt := 0;
      Result := (Result shl 1) or ((Byt shr (7 - (Pos and 7))) and 1);
      Inc(Pos);
    end;
  end;

  function MatchLength: Cardinal;
  const
    Base: array[0..4] of Cardinal = (3, 6, 13, 44, 299);
    Bits: array[0..4] of Integer = (2, 3, 5, 8, 8);
    More: array[0..4] of Cardinal = (3, 7, 31, 255, 255);
  var
    T: Integer;
    Len, Add: Cardinal;
  begin
    Len := 0;
    Add := 0;
    for T := 0 to 4 do
    begin
      Len := Base[T];
      Add := GetBits(Bits[T]);
      if Add <> More[T] then Exit(Len + Add);
    end;
    // the last step repeats while the value is the largest one
    repeat
      Len := Len + More[4];
      Add := GetBits(8);
      if Pos > (Total shl 3) + 64 then Exit(Len + Add);
    until Add <> More[4];
    Result := Len + Add;
  end;

var
  Offset, Length_, I: Cardinal;
begin
  Result := False;
  Data := nil;
  if (Length(Blob) < 8) or (Blob[0] <> Ord('E')) or (Blob[1] <> Ord('A')) or (Blob[2] <> Ord('0')) or (Blob[3] <> Ord('6')) then
    Exit;
  Size := (Cardinal(Blob[4]) shl 24) or (Cardinal(Blob[5]) shl 16) or (Cardinal(Blob[6]) shl 8) or Cardinal(Blob[7]);
  if Size > MaxData then Exit;
  Total := Length(Blob) - 8;
  SetLength(Buffer, Size);
  Filled := 0;
  Pos := 0;
  while Filled < NativeInt(Size) do
  begin
    // reading beyond the data means the stream is broken
    if Pos > (Total shl 3) + 8 then Exit;
    if GetBits(1) = 1 then
    begin
      Buffer[Filled] := Byte(GetBits(8));
      Inc(Filled);
    end
    else
    begin
      Offset := GetBits(15);
      Length_ := MatchLength;
      if (Offset = 0) or (NativeInt(Offset) > Filled) then Exit;
      for I := 1 to Length_ do
      begin
        if Filled >= NativeInt(Size) then Break;
        Buffer[Filled] := Buffer[Filled - NativeInt(Offset)];
        Inc(Filled);
      end;
    end;
  end;
  Data := Buffer;
  Result := True;
end;

function ReadText(const B: TBytes; var P: NativeInt; K1, K2: Cardinal; out S: string): Boolean;
var
  N: Cardinal;
  Raw: TBytes;
  I: Integer;
begin
  Result := False;
  S := '';
  if P + 4 > Length(B) then Exit;
  N := U32At(B, P) xor K1;
  Inc(P, 4);
  if (N > 4096) or (P + NativeInt(N) * 2 > Length(B)) then Exit;
  SetLength(Raw, N * 2);
  if N > 0 then
  begin
    Move(B[P], Raw[0], N * 2);
    Decrypt(Raw, 0, N * 2, N + K2);
  end;
  SetLength(S, N);
  for I := 0 to Integer(N) - 1 do
    S[I + 1] := Char(Raw[I * 2] or (Raw[I * 2 + 1] shl 8));
  Inc(P, NativeInt(N) * 2);
  Result := True;
end;

function IsPrintable(B: Byte): Boolean;
begin
  Result := (B >= 32) and (B < 127);
end;

// the four bytes after the GUID or after "AU3!" as text (the version of the format: EA06 and so on)
function TagText(const Bytes: TBytes; At: NativeInt): string;
var
  I: Integer;
begin
  Result := '';
  if At + 4 > Length(Bytes) then Exit;
  for I := 0 to 3 do
    if IsPrintable(Bytes[At + I]) then Result := Result + Chr(Bytes[At + I]) else Result := Result + '?';
end;

function MagicAt(const Bytes: TBytes; At: NativeInt; Count: Integer): Boolean;
var
  J: Integer;
begin
  Result := False;
  if At + Count > Length(Bytes) then Exit;
  for J := 0 to Count - 1 do
    if Bytes[At + J] <> Magic[J] then Exit;
  Result := True;
end;

function AutoItFind(const Bytes: TBytes): Integer;
var
  I: NativeInt;
begin
  Result := -1;
  for I := 0 to Length(Bytes) - 24 do
    // the GUID of the container (the four bytes behind it are the text "AU3!" in every file that is known), else "AU3!" and a version
    if (Bytes[I] = Magic[0]) and MagicAt(Bytes, I, 16) then Exit(Integer(I))
    else if (Bytes[I] = Ord('A')) and (Bytes[I + 1] = Ord('U')) and (Bytes[I + 2] = Ord('3')) and (Bytes[I + 3] = Ord('!')) and
      (Bytes[I + 4] = Ord('E')) and (Bytes[I + 5] = Ord('A')) then Exit(Integer(I));
end;

// reads the entries that start at P: FILE, the type, the path, the sizes and the data of every entry
function ParseEntries(const Bytes: TBytes; P: NativeInt; var List: TList<TAutoItItem>; var Note: string): Boolean;
var
  Item: TAutoItItem;
  Tag4: TBytes;
  CrcValue, Skip: Cardinal;
  IsCompressed: Byte;
  Plain: TBytes;
begin
  Result := False;
  while (P >= 0) and (P + 4 <= Length(Bytes)) and (List.Count < MaxEntries) do
  begin
    SetLength(Tag4, 4);
    Move(Bytes[P], Tag4[0], 4);
    Decrypt(Tag4, 0, 4, $18EE);
    if (Tag4[0] <> Ord('F')) or (Tag4[1] <> Ord('I')) or (Tag4[2] <> Ord('L')) or (Tag4[3] <> Ord('E')) then Break;
    Inc(P, 4);
    Item := Default(TAutoItItem);
    if not ReadText(Bytes, P, $ADBC, $B33F, Item.Tag) then Break;
    if not ReadText(Bytes, P, $F820, $F479, Item.Path) then Break;
    if Item.Tag = '>>>AUTOIT NO CMDEXECUTE<<<' then
    begin
      if P + 5 > Length(Bytes) then Break;
      Inc(P);
      Skip := (U32At(Bytes, P) xor $87BC) + $18;
      Inc(P, 4);
      if P + NativeInt(Skip) > Length(Bytes) then Break;
      Inc(P, NativeInt(Skip));
      Item.Skipped := True;
      List.Add(Item);
      Continue;
    end;
    if P + 1 + 12 + 16 > Length(Bytes) then Break;
    IsCompressed := Bytes[P];
    Inc(P);
    Item.PackedSize := U32At(Bytes, P) xor $87BC;
    Item.Size := U32At(Bytes, P + 4) xor $87BC;
    CrcValue := U32At(Bytes, P + 8) xor $A685;
    Inc(P, 12 + 16);
    if (Item.PackedSize > MaxData) or (P + NativeInt(Item.PackedSize) > Length(Bytes)) then
    begin
      Note := 'an entry reaches beyond the end of the file';
      Break;
    end;
    SetLength(Plain, Item.PackedSize);
    if Item.PackedSize > 0 then
    begin
      Move(Bytes[P], Plain[0], Item.PackedSize);
      Decrypt(Plain, 0, Item.PackedSize, $2477);
    end;
    Inc(P, NativeInt(Item.PackedSize));
    Item.CrcOk := Adler32(Plain) = CrcValue;
    Item.Compressed := IsCompressed = 1;
    if Item.Compressed then
    begin
      if not Decompress(Plain, Item.Data) then Item.Data := nil;
    end
    else
      Item.Data := Plain;
    List.Add(Item);
  end;
  Result := List.Count > 0;
end;

function AnyCrcOk(List: TList<TAutoItItem>): Boolean;
var
  I: Integer;
begin
  for I := 0 to List.Count - 1 do
    if List[I].CrcOk then Exit(True);
  Result := False;
end;

// how the container was found, as a note for the caller; Tag is the version text behind the signature
function Describe(const How, Tag: string): string;
begin
  Result := How;
  if (Tag <> '') and (Tag <> 'EA06') then
    Result := Result + '; the version text is "' + Tag + '" (only the layout of EA06 is read, it is read like that)';
end;

function AutoItExtract(const Bytes: TBytes; out Items: TAutoItItems; out Note: string): Boolean;
var
  List: TList<TAutoItItem>;
  I: NativeInt;
  Tried: TList<NativeInt>;
  Pattern: TBytes;
  Tag, SeenTag: string;
  Start: NativeInt;
begin
  Items := nil;
  Note := '';
  Result := False;
  SeenTag := '';
  List := TList<TAutoItItem>.Create;
  Tried := TList<NativeInt>.Create;
  try
    // 1. the GUID of the container: the text behind it is not looked at (the layout is the same for any version text)
    for I := 0 to Length(Bytes) - 44 do
      if (Bytes[I] = Magic[0]) and MagicAt(Bytes, I, 16) then
      begin
        Tag := TagText(Bytes, I + 16 + 4);
        if SeenTag = '' then SeenTag := Tag;
        Start := I + 40;
        Tried.Add(Start);
        List.Clear;
        if ParseEntries(Bytes, Start, List, Note) then
        begin
          Items := List.ToArray;
          Note := Describe('', Tag);
          Exit(True);
        end;
      end;
    // 2. the text "AU3!" and a version text, when the GUID is changed or missing: the 16 bytes behind the version text are skipped as before
    for I := 0 to Length(Bytes) - 28 do
      if (Bytes[I] = Ord('A')) and (Bytes[I + 1] = Ord('U')) and (Bytes[I + 2] = Ord('3')) and (Bytes[I + 3] = Ord('!')) and
        IsPrintable(Bytes[I + 4]) and IsPrintable(Bytes[I + 5]) and IsPrintable(Bytes[I + 6]) and IsPrintable(Bytes[I + 7]) then
      begin
        Tag := TagText(Bytes, I + 4);
        if SeenTag = '' then SeenTag := Tag;
        Start := I + 8 + 16;
        if Tried.IndexOf(Start) >= 0 then Continue;
        Tried.Add(Start);
        List.Clear;
        if ParseEntries(Bytes, Start, List, Note) then
        begin
          Items := List.ToArray;
          Note := Describe('the GUID of the container is missing or changed, found by the text "AU3!"', Tag);
          Exit(True);
        end;
      end;
    // 3. no signature at all: the first entry starts with FILE, encrypted with a fixed key, so it is the same four bytes in every file
    SetLength(Pattern, 4);
    Pattern[0] := Ord('F'); Pattern[1] := Ord('I'); Pattern[2] := Ord('L'); Pattern[3] := Ord('E');
    Decrypt(Pattern, 0, 4, $18EE);
    for I := 0 to Length(Bytes) - 8 do
      if (Bytes[I] = Pattern[0]) and (Bytes[I + 1] = Pattern[1]) and (Bytes[I + 2] = Pattern[2]) and (Bytes[I + 3] = Pattern[3]) then
      begin
        if Tried.IndexOf(I) >= 0 then Continue;
        List.Clear;
        // a pattern of four bytes can occur by chance: the entry must read cleanly and its checksum must be right
        if ParseEntries(Bytes, I, List, Note) and AnyCrcOk(List) then
        begin
          Items := List.ToArray;
          Note := 'no signature in the file, found by the pattern of the first entry';
          Exit(True);
        end;
      end;
    List.Clear;
    if SeenTag <> '' then
    begin
      if Copy(SeenTag, 1, 2) = 'EA' then
        Note := 'a container with the version text "' + SeenTag + '" was found, but its entries cannot be read (only the layout of EA06 is read)'
      else
        Note := 'a container with the version text "' + SeenTag + '" was found, but its entries cannot be read';
    end
    else
      Note := 'no AutoIt container in the file';
  finally
    Tried.Free;
    List.Free;
  end;
end;

function AutoItScriptIndex(const Items: TAutoItItems): Integer;
var
  I: Integer;
begin
  for I := 0 to High(Items) do
    if not Items[I].Skipped and (Length(Items[I].Data) > 0) and
      ((Items[I].Tag = '>>>AUTOIT SCRIPT<<<') or (Items[I].Tag = '>AUTOIT UNICODE SCRIPT<') or (Items[I].Tag = '>AUTOIT SCRIPT<')) then
      Exit(I);
  Result := -1;
end;

var
  GKeywords, GFunctions, GMacros: TDictionary<string, string>;

procedure LoadMaps;
var
  I: Integer;
begin
  if GKeywords <> nil then Exit;
  GKeywords := TDictionary<string, string>.Create;
  GFunctions := TDictionary<string, string>.Create;
  GMacros := TDictionary<string, string>.Create;
  for I := 0 to High(AutoItKeywords) do GKeywords.AddOrSetValue(UpperCase(AutoItKeywords[I]), AutoItKeywords[I]);
  for I := 0 to High(AutoItFunctions) do GFunctions.AddOrSetValue(UpperCase(AutoItFunctions[I]), AutoItFunctions[I]);
  for I := 0 to High(AutoItMacros) do GMacros.AddOrSetValue(UpperCase(AutoItMacros[I]), AutoItMacros[I]);
end;

function Deassemble(const D: TBytes; out Text: string; out Note: string): Boolean;
var
  P: NativeInt;
  Lines, Cur: Cardinal;
  Indent, NextIndent: Integer;
  Out_: string;
  OutLen: NativeInt;
  Items: TList<string>;
  FS: TFormatSettings;

  procedure Put(const S: string);
  begin
    if OutLen + Length(S) > Length(Out_) then
      SetLength(Out_, (OutLen + Length(S)) * 2 + 1024);
    if Length(S) > 0 then Move(S[1], Out_[OutLen + 1], Length(S) * SizeOf(Char));
    Inc(OutLen, Length(S));
  end;

  function U8: Byte;
  begin
    if P >= Length(D) then raise Exception.Create('the token stream ends early');
    Result := D[P];
    Inc(P);
  end;

  function U32: Cardinal;
  begin
    if P + 4 > Length(D) then raise Exception.Create('the token stream ends early');
    Result := U32At(D, P);
    Inc(P, 4);
  end;

  function U64: UInt64;
  begin
    Result := UInt64(U32);
    Result := Result or (UInt64(U32) shl 32);
  end;

  function Xored: string;
  var
    K: Cardinal;
    I: Integer;
    C: Cardinal;
  begin
    K := U32;
    if (K > Cardinal(Length(D))) or (P + NativeInt(K) * 2 > Length(D)) then raise Exception.Create('a string reaches beyond the data');
    SetLength(Result, K);
    for I := 0 to Integer(K) - 1 do
    begin
      C := (Cardinal(D[P]) or (Cardinal(D[P + 1]) shl 8)) xor K;
      Result[I + 1] := Char(C and $FFFF);
      Inc(P, 2);
    end;
  end;

  function Keyword(const W: string): string;
  begin
    Result := W;
    if (W = 'While') or (W = 'Do') or (W = 'For') or (W = 'Select') or (W = 'Switch') or (W = 'Func') or (W = 'If') then Inc(NextIndent);
    if (W = 'Case') or (W = 'Else') or (W = 'ElseIf') then Dec(Indent);
    if (W = 'WEnd') or (W = 'Until') or (W = 'Next') or (W = 'EndSelect') or (W = 'EndSwitch') or (W = 'EndFunc') or (W = 'EndIf') then
    begin
      Dec(NextIndent);
      Dec(Indent);
    end;
    if (W = 'Then') and (P < Length(D)) and (D[P] <> $7F) then Dec(NextIndent);
    if W = 'EndFunc' then NextIndent := 0;
  end;

  function Lookup(Map: TDictionary<string, string>; const S: string): string;
  begin
    if not Map.TryGetValue(S, Result) then Result := S;
  end;

  // whether a token ends an operand (a variable, a number, a string, a macro or a closing bracket): a plus behind it is a binary one
  function IsOperand(const S: string): Boolean;
  begin
    Result := (S <> '') and ((S[Length(S)] = ')') or (S[Length(S)] = ']') or (S[1] = '$') or (S[1] = '"') or (S[1] = '@') or CharInSet(S[1], ['0'..'9']));
  end;

  function Operator_(Op: Byte): string;
  const
    Names: array[$40..$58] of string = (',', '=', '>', '<', '<>', '>=', '<=', '(', ')', '+', '-', '/', '*', '&', '[', ']', '==', '^', '+=', '-=', '/=', '*=', '&=', '?', ':');
  begin
    Result := Names[Op];
  end;

  procedure EndLine;
  var
    I: Integer;
  begin
    if Indent < 0 then Indent := 0;
    for I := 1 to Indent do Put(#9);
    for I := 0 to Items.Count - 1 do
    begin
      if I > 0 then Put(' ');
      Put(Items[I]);
    end;
    Put(#13#10);
    Items.Clear;
    Indent := NextIndent;
  end;

var
  Op: Byte;
  Index: Integer;
  Txt, Tmp: string;
  Dbl, Back: Double;
  Bits: UInt64;
  Precision: Integer;
  Num: Cardinal;
begin
  Result := False;
  Text := '';
  Note := '';
  LoadMaps;
  FS := FormatSettings;
  FS.DecimalSeparator := '.';
  Items := TList<string>.Create;
  try
    P := 0;
    Indent := 0;
    NextIndent := 0;
    Cur := 0;
    OutLen := 0;
    Out_ := '';
    try
      Lines := U32;
      while Cur < Lines do
      begin
        Op := U8;
        case Op of
          $00:
            begin
              Index := Integer(U32);
              if (Index < 0) or (Index > High(AutoItKeywords)) then raise Exception.Create('a keyword number is out of range');
              Items.Add(Keyword(AutoItKeywords[Index]));
            end;
          $01:
            begin
              Index := Integer(U32);
              if (Index < 0) or (Index > High(AutoItFunctions)) then raise Exception.Create('a function number is out of range');
              Items.Add(AutoItFunctions[Index]);
            end;
          $05:
            begin
              Num := U32;
              // a negative number is stored as an unsigned 32 bit number behind a plus: "x + 4294967295" is "x - 1", "= + 4294967295" is "= -1"
              if (Num >= $80000000) and (Items.Count > 0) and (Items[Items.Count - 1] = '+') then
              begin
                if (Items.Count >= 2) and IsOperand(Items[Items.Count - 2]) then
                begin
                  Items[Items.Count - 1] := '-';
                  Items.Add(IntToStr(Int64($100000000) - Int64(Num)));
                end
                else
                  Items[Items.Count - 1] := '-' + IntToStr(Int64($100000000) - Int64(Num));
              end
              else
                Items.Add(IntToStr(Num));
            end;
          $10: Items.Add(UIntToStr(U64));
          $20:
            begin
              Bits := U64;
              Move(Bits, Dbl, SizeOf(Dbl));
              // the shortest text that gives the same number again
              Txt := '';
              if (Abs(Dbl) >= 1E-5) and (Abs(Dbl) < 1E15) then
              begin
                for Precision := 1 to 17 do
                begin
                  Txt := '';
                  Str(Dbl:0:Precision, Txt);
                  Back := StrToFloatDef(Txt, 1.0 / 3.0, FS);
                  if Back = Dbl then Break;
                end;
              end
              else if Dbl = 0 then
                Txt := '0.0'
              else
                Txt := FloatToStrF(Dbl, ffGeneral, 17, 0, FS);
              // the token is a float literal: keep the decimal point (0.0, 3.0)
              if (Pos('.', Txt) = 0) and (Pos('E', UpperCase(Txt)) = 0) and (Txt <> '') and CharInSet(Txt[Length(Txt)], ['0'..'9']) then Txt := Txt + '.0';
              Items.Add(Txt);
            end;
          $30:
            begin
              Txt := Xored;
              if GKeywords.TryGetValue(Txt, Tmp) then Items.Add(Keyword(Tmp)) else Items.Add(Txt);
            end;
          $31: Items.Add(Lookup(GFunctions, Xored));
          $32: Items.Add('@' + Lookup(GMacros, Xored));
          $33: Items.Add('$' + Xored);
          $34: Items.Add(Xored);
          $35: Items.Add('.' + Xored);
          $36: Items.Add('"' + StringReplace(Xored, '"', '""', [rfReplaceAll]) + '"');
          $37: Items.Add(Xored);
          $40..$58: Items.Add(Operator_(Op));
          $7F:
            begin
              Inc(Cur);
              EndLine;
            end;
        else
          raise Exception.Create('unknown token ' + IntToHex(Op, 2));
        end;
      end;
      Result := True;
    except
      on E: Exception do
      begin
        Note := E.Message + ' (after ' + IntToStr(Cur) + ' of the lines)';
        Result := Cur > 0;
      end;
    end;
    SetLength(Out_, OutLen);
    Text := Out_;
  finally
    Items.Free;
  end;
end;

function AutoItScriptText(const Item: TAutoItItem; out Text: string; out Note: string): Boolean;
var
  I, N: Integer;
begin
  Result := False;
  Text := '';
  Note := '';
  if Item.Skipped or (Length(Item.Data) = 0) then Exit;
  if Item.Tag = '>>>AUTOIT SCRIPT<<<' then
    Exit(Deassemble(Item.Data, Text, Note));
  if Item.Tag = '>AUTOIT UNICODE SCRIPT<' then
  begin
    N := Length(Item.Data) div 2;
    SetLength(Text, N);
    for I := 0 to N - 1 do Text[I + 1] := Char(Item.Data[I * 2] or (Item.Data[I * 2 + 1] shl 8));
    Exit(True);
  end;
  if Item.Tag = '>AUTOIT SCRIPT<' then
  begin
    SetLength(Text, Length(Item.Data));
    for I := 0 to High(Item.Data) do Text[I + 1] := Char(Item.Data[I]);
    Exit(True);
  end;
end;

end.
