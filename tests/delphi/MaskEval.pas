// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MaskEval;
{$MODE DELPHIUNICODE}
// MaskEval <imageA> <mapA> <imageB> <mapB> [prefix bytes]
// A catalog of 24 byte prefixes (name per routine) is made from build A (every public of segment 0001 in its MAP) and applied to build B. The routines of B
// are known from its MAP. For the routines that have the same name in both builds, how many are found (exactly, and with the address-dependent bytes masked)?
// Also what the masking does to routines that are NOT in A: wrong names count against it.
uses SysUtils, Classes, Generics.Collections, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.CodeMask;

type
  TPub = record
    RVA: Cardinal;
    Name: string;
  end;

var
  Count: Integer = 24;

function LoadImage(const Path: string): TDelphiImage;
var
  F: TFileStream;
  B: TBytes;
begin
  F := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(B, F.Size);
    F.ReadBuffer(B[0], F.Size);
  finally
    F.Free;
  end;
  Result := TDelphiImage.Create(B);
end;

function ParseMap(Image: TDelphiImage; const Path: string): TArray<TPub>;
var
  L: TStringList;
  I, P: Integer;
  S, Off, Name: string;
  Inside: Boolean;
  TextRVA: Int64;
  List: TList<TPub>;
  Item: TPub;
  V: Int64;
begin
  L := TStringList.Create;
  List := TList<TPub>.Create;
  try
    L.LoadFromFile(Path);
    TextRVA := 0;
    Inside := False;
    for I := 0 to L.Count - 1 do
    begin
      S := L[I];
      // the start of segment 0001: " 0001:00401000 001F854CH .text  CODE"
      if (TextRVA = 0) and (Pos(' 0001:', S) = 1) and (Pos('CODE', S) > 0) then
      begin
        Off := Copy(S, 7, 8);
        if Length(Trim(Copy(S, 7, 16))) > 8 then Off := Trim(Copy(S, 7, 16));
        P := Pos(' ', Trim(Copy(S, 7, 32)));
        if P > 0 then Off := Copy(Trim(Copy(S, 7, 32)), 1, P - 1) else Off := Trim(Copy(S, 7, 32));
        if TryStrToInt64('$' + Off, V) then
          if V >= Int64(Image.ImageBase) then TextRVA := V - Int64(Image.ImageBase) else TextRVA := Image.Sections[0].RVA + V;
        Continue;
      end;
      if Pos('Publics by Value', S) > 0 then
      begin
        Inside := True;
        Continue;
      end;
      if not Inside then Continue;
      if (Pos(' 0001:', S) = 1) and (Length(S) > 15) then
      begin
        Off := Copy(S, 7, 8);
        Name := Trim(Copy(S, 15, MaxInt));
        if TryStrToInt64('$' + Off, V) and (Name <> '') then
        begin
          Item.RVA := Cardinal(TextRVA + V);
          Item.Name := Name;
          List.Add(Item);
        end;
      end;
    end;
    Result := List.ToArray;
  finally
    List.Free;
    L.Free;
  end;
end;

function Hex(const B: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(B) do Result := Result + IntToHex(B[I], 2);
end;

// the exact key and the masked key of the routine at RVA
function Keys(Image: TDelphiImage; RVA: Cardinal; out Exact, Masked: string; out MaskedBytes: Integer): Boolean;
var
  Span: TDelphiSpan;
  M, K: TBytes;
  Limit: NativeInt;
begin
  Result := False;
  if not Image.IsCode(RVA) or not Image.Map(RVA, Count, Span) then Exit;
  // the bytes behind the prefix are read for the last instruction
  Limit := Span.Offset + Count + 16;
  if Limit > Length(Image.Bytes) then Limit := Length(Image.Bytes);
  MaskedBytes := MaskCode(Image.Bytes, Span.Offset, Count, Limit, Image.Width, M, K);
  Exact := Hex(Copy(Image.Bytes, Span.Offset, Count));
  Masked := Hex(M) + '/' + Hex(K);
  Result := True;
end;

type
  TSet = TDictionary<string, string>;

procedure Add(D: TSet; const Key, Name: string);
var
  Old: string;
begin
  if D.TryGetValue(Key, Old) then
  begin
    if Pos('|' + Name + '|', '|' + Old + '|') = 0 then D[Key] := Old + '|' + Name;
  end
  else D.Add(Key, Name);
end;

var
  A, B: TDelphiImage;
  PubsA, PubsB: TArray<TPub>;
  NamesA: TDictionary<string, Boolean>;
  ExactA, MaskA: TSet;
  I, MBytes: Integer;
  E, M, Found: string;
  InBoth, TotalB: Integer;
  Cex, Wex, Aex, Uex, Cm, Wm, Am, Um: Integer;
  OnlyB_WrongEx, OnlyB_WrongM: Integer;
  MaskedTotal, Routines: Int64;
  Both: Boolean;
  AexHit, AmHit, AmCand: Integer;
begin
  AexHit := 0; AmHit := 0; AmCand := 0;
  if ParamCount < 4 then Halt(2);
  if ParamCount >= 5 then Count := StrToInt(ParamStr(5));
  A := LoadImage(ParamStr(1));
  B := LoadImage(ParamStr(3));
  PubsA := ParseMap(A, ParamStr(2));
  PubsB := ParseMap(B, ParamStr(4));
  WriteLn('publics: A ', Length(PubsA), ', B ', Length(PubsB), '; widths ', A.Width, '/', B.Width);
  NamesA := TDictionary<string, Boolean>.Create;
  ExactA := TSet.Create;
  MaskA := TSet.Create;
  MaskedTotal := 0;
  Routines := 0;
  for I := 0 to High(PubsA) do
  begin
    NamesA.AddOrSetValue(PubsA[I].Name, True);
    if Keys(A, PubsA[I].RVA, E, M, MBytes) then
    begin
      Add(ExactA, E, PubsA[I].Name);
      Add(MaskA, M, PubsA[I].Name);
      Inc(MaskedTotal, MBytes);
      Inc(Routines);
    end;
  end;
  WriteLn('catalog from A: ', Routines, ' routines, ', ExactA.Count, ' exact keys, ', MaskA.Count, ' masked keys; masked bytes per routine ', Format('%.2f', [MaskedTotal / Routines]));
  Cex := 0; Wex := 0; Aex := 0; Uex := 0; Cm := 0; Wm := 0; Am := 0; Um := 0;
  OnlyB_WrongEx := 0; OnlyB_WrongM := 0; InBoth := 0; TotalB := 0;
  for I := 0 to High(PubsB) do
    if Keys(B, PubsB[I].RVA, E, M, MBytes) then
    begin
      Inc(TotalB);
      Both := NamesA.ContainsKey(PubsB[I].Name);
      if Both then Inc(InBoth);
      // exact
      if not ExactA.TryGetValue(E, Found) then Found := '?'
      else if Pos('|', Found) > 0 then
      begin
        if Both then
        begin
          Inc(Aex);
          if Pos('|' + PubsB[I].Name + '|', '|' + Found + '|') > 0 then Inc(AexHit);
        end;
        Found := '#';
      end;
      if Both then
      begin
        if Found = PubsB[I].Name then Inc(Cex) else if Found = '?' then Inc(Uex) else if Found <> '#' then Inc(Wex);
      end
      else if (Found <> '?') and (Found <> '#') then Inc(OnlyB_WrongEx);
      // masked
      if not MaskA.TryGetValue(M, Found) then Found := '?'
      else if Pos('|', Found) > 0 then
      begin
        if Both then
        begin
          Inc(Am);
          if Pos('|' + PubsB[I].Name + '|', '|' + Found + '|') > 0 then Inc(AmHit);
          Inc(AmCand, Length(Found) - Length(StringReplace(Found, '|', '', [rfReplaceAll])) + 1);
        end;
        Found := '#';
      end;
      if Both then
      begin
        if Found = PubsB[I].Name then Inc(Cm) else if Found = '?' then Inc(Um) else if Found <> '#' then Inc(Wm);
      end
      else if (Found <> '?') and (Found <> '#') then Inc(OnlyB_WrongM);
    end;
  WriteLn('routines of B with a prefix: ', TotalB, '; with a name that A has too: ', InBoth);
  WriteLn('exact : correct ', Cex, '  wrong ', Wex, '  ambiguous ', Aex, '  unknown ', Uex, '  (wrong names for routines A does not have: ', OnlyB_WrongEx, ')');
  WriteLn('masked: correct ', Cm, '  wrong ', Wm, '  ambiguous ', Am, '  unknown ', Um, '  (wrong names for routines A does not have: ', OnlyB_WrongM, ')');
  WriteLn('ambiguous with the right name among the candidates: exact ', AexHit, ' of ', Aex, ', masked ', AmHit, ' of ', Am, ' (on average ', Format('%.1f', [AmCand / (Am + 0.0001)]), ' candidates)');
end.
