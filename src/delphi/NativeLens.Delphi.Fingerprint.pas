// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Fingerprint;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// A versioned fingerprint of a Delphi program for comparing programs and finding relatives, built from canonical names:
//   units      the program's own units from PACKAGEINFO (not library units, not default names such as unit1)
//   libraries  the library units that are linked (they say which compiler and which libraries; the same program built with another Delphi differs here)
//   classes    classes of non-library units from the class tables (default names left out)
//   forms      form and component names that are not the IDE defaults (Button1 is no information, btnSendMail is)
//   resources  names of the non-standard resources, and the payload files found in them (by hash)
// Every part has an exact digest (SHA-256 of the sorted canonical items) and a set of item hashes. Two programs with the same digest are exactly
// equal in that part; the similarity (Jaccard of the item sets) says how much they share. The two are reported separately, never mixed.
// The text form keeps the digest, the count and a MinHash signature, so that fingerprints can be compared without the item sets (an estimate).

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Resources, NativeLens.Delphi.Forms,
  NativeLens.Delphi.Payloads, NativeLens.Delphi.Libraries, NativeLens.Delphi;

const
  FingerprintVersion = 1;
  SignatureSlots = 32;

type
  TFingerprintPartKind = (fkUnits, fkLibraries, fkClasses, fkForms, fkResources);

  TFingerprintPart = record
    Count: Integer;
    Exact: string;                 // first 32 hex characters of the SHA-256 over "nlfp1:<part>" and the sorted items; empty if there are no items
    Items: TArray<Cardinal>;       // sorted, unique item hashes (empty after FingerprintFromText)
    Signature: TArray<Cardinal>;   // MinHash with SignatureSlots slots (empty if there are no items)
  end;

  TDelphiFingerprint = record
    Version: Integer;
    Parts: array[TFingerprintPartKind] of TFingerprintPart;
  end;

  TFingerprintComparison = record
    ExactEqual: array[TFingerprintPartKind] of Boolean;
    // Jaccard of the item sets; -1 when a side has no items in that part. An estimate from the signatures if an item set is missing.
    Similarity: array[TFingerprintPartKind] of Double;
    Estimated: array[TFingerprintPartKind] of Boolean;
    // How many items both share (-1 where only the signatures were compared). A similarity without shared items behind it says nothing.
    Shared: array[TFingerprintPartKind] of Integer;
  end;

  // frIdentical: the program's own parts are exactly equal. frRelated: they are similar and enough items are shared.
  // frSameToolchain: only the linked library units are alike: the same compiler and libraries, NOT a relationship (clean programs look like this too).
  TFingerprintRelation = (frNone, frSameToolchain, frRelated, frIdentical);

function BuildDelphiFingerprint(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiFingerprint;
function FingerprintPartName(Kind: TFingerprintPartKind): string;
function FingerprintToText(const Fingerprint: TDelphiFingerprint): string;
function FingerprintFromText(const Text: string; out Fingerprint: TDelphiFingerprint): Boolean;
function CompareFingerprints(const A, B: TDelphiFingerprint): TFingerprintComparison;
// Similarity of the program's own parts (units, classes, forms, resources, weighted 35/25/25/15 over the parts both have); -1 if no such part is shared by both.
function ApplicationSimilarity(const Comparison: TFingerprintComparison): Double;
// The rules, measured on the Delphi corpus and on 168 own clean programs (see tests/fingerprint_eval.py):
// related = application similarity >= 0.5 with at least 3 shared items (90% of the answers had the right family, none of the clean programs was related).
function FingerprintRelation(const Comparison: TFingerprintComparison): TFingerprintRelation;
function FingerprintRelationText(Relation: TFingerprintRelation): string;

implementation

uses {$IFDEF FPC}Generics.Collections, Classes{$ELSE}System.Generics.Collections, System.Classes{$ENDIF};

function FingerprintPartName(Kind: TFingerprintPartKind): string;
begin
  case Kind of
    fkUnits: Result := 'units';
    fkLibraries: Result := 'libraries';
    fkClasses: Result := 'classes';
    fkForms: Result := 'forms';
  else
    Result := 'resources';
  end;
end;

// UTF-8 of a string that may hold broken surrogate pairs (names read from a file): TEncoding.UTF8.GetBytes raises for them, this writes '?' instead.
// Valid text gives the same bytes as TEncoding.UTF8.
function SafeUtf8(const S: string): TBytes;
var
  I, N, C, D: Integer;

  procedure Put(B: Integer);
  begin
    Result[N] := Byte(B);
    Inc(N);
  end;

begin
  SetLength(Result, Length(S) * 4);
  N := 0;
  I := 1;
  while I <= Length(S) do
  begin
    C := Ord(S[I]);
    Inc(I);
    if (C >= $D800) and (C <= $DBFF) and (I <= Length(S)) and (Ord(S[I]) >= $DC00) and (Ord(S[I]) <= $DFFF) then
    begin
      D := Ord(S[I]);
      Inc(I);
      C := $10000 + ((C - $D800) shl 10) + (D - $DC00);
    end
    else if (C >= $D800) and (C <= $DFFF) then
      C := Ord('?');
    if C < $80 then Put(C)
    else if C < $800 then
    begin
      Put($C0 or (C shr 6));
      Put($80 or (C and $3F));
    end
    else if C < $10000 then
    begin
      Put($E0 or (C shr 12));
      Put($80 or ((C shr 6) and $3F));
      Put($80 or (C and $3F));
    end
    else
    begin
      Put($F0 or (C shr 18));
      Put($80 or ((C shr 12) and $3F));
      Put($80 or ((C shr 6) and $3F));
      Put($80 or (C and $3F));
    end;
  end;
  SetLength(Result, N);
end;

function Fnv1a(const S: string): Cardinal;
var
  U: TBytes;
  I: Integer;
begin
  U := SafeUtf8(S);
  Result := $811C9DC5;
  for I := 0 to High(U) do Result := (Result xor U[I]) * 16777619;
end;

function Mix(X: Cardinal; Slot: Integer): Cardinal;
begin
  Result := X xor (Cardinal(Slot) * $9E3779B9 + $7F4A7C15);
  Result := Result * $85EBCA6B;
  Result := Result xor (Result shr 13);
  Result := Result * $C2B2AE35;
  Result := Result xor (Result shr 16);
end;

function IsDefaultComponentName(const Name, ClassName: string): Boolean;
var
  Base, Digits: string;
  I: Integer;
begin
  Result := False;
  Base := LowerCase(ClassName);
  if (Base <> '') and (Base[1] = 't') then Delete(Base, 1, 1);
  if Copy(LowerCase(Name), 1, Length(Base)) <> Base then Exit;
  Digits := Copy(Name, Length(Base) + 1, MaxInt);
  for I := 1 to Length(Digits) do
    if not (Digits[I] in ['0'..'9']) then Exit;
  Result := True;
end;

procedure FillPart(var Part: TFingerprintPart; Kind: TFingerprintPartKind; Items: TStringList);
var
  Hashes: TList<Cardinal>;
  I, S: Integer;
  Last, H, Min: Cardinal;
  Text: string;
  Bytes: TBytes;
begin
  Part := Default(TFingerprintPart);
  Items.Sorted := False;
  Items.Sort;
  // unique, sorted
  I := Items.Count - 1;
  while I > 0 do
  begin
    if Items[I] = Items[I - 1] then Items.Delete(I);
    Dec(I);
  end;
  Part.Count := Items.Count;
  if Items.Count = 0 then Exit;
  Text := 'nlfp' + IntToStr(FingerprintVersion) + ':' + FingerprintPartName(Kind) + #10;
  for I := 0 to Items.Count - 1 do Text := Text + Items[I] + #10;
  Bytes := SafeUtf8(Text);
  Part.Exact := Copy(Sha256Hex(Bytes), 1, 32);
  Hashes := TList<Cardinal>.Create;
  try
    for I := 0 to Items.Count - 1 do Hashes.Add(Fnv1a(Items[I]));
    Hashes.Sort;
    SetLength(Part.Items, 0);
    Last := 0;
    for I := 0 to Hashes.Count - 1 do
      if (I = 0) or (Hashes[I] <> Last) then
      begin
        SetLength(Part.Items, Length(Part.Items) + 1);
        Part.Items[High(Part.Items)] := Hashes[I];
        Last := Hashes[I];
      end;
  finally
    Hashes.Free;
  end;
  SetLength(Part.Signature, SignatureSlots);
  for S := 0 to SignatureSlots - 1 do
  begin
    Min := High(Cardinal);
    for I := 0 to High(Part.Items) do
    begin
      H := Mix(Part.Items[I], S);
      if H < Min then Min := H;
    end;
    Part.Signature[S] := Min;
  end;
end;

function BuildDelphiFingerprint(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiFingerprint;
var
  Lists: array[TFingerprintPartKind] of TStringList;
  K: TFingerprintPartKind;
  I, J, N: Integer;
  Name, Group, ClassName, UnitName, CompName, CompClass, RootClass, ResName: string;
  Origin: TDelphiUnitOrigin;
  Node: TDelphiFormNode;
  Entry: TDelphiResource;
  Pkg: TDelphiPackageResource;
  IsForm: Boolean;
begin
  Result := Default(TDelphiFingerprint);
  Result.Version := FingerprintVersion;
  for K := Low(K) to High(K) do
  begin
    Lists[K] := TStringList.Create;
    Lists[K].CaseSensitive := True;
  end;
  try
    // units: the program's own units and the library units, separately
    for I := 0 to High(Analysis.Packages) do
    begin
      Pkg := Analysis.Packages[I];
      for J := 0 to High(Pkg.Info.Units) do
      begin
        Name := ByteText(Bytes, Pkg.Info.Units[J].Name);
        Origin := DelphiUnitOrigin(Name, Group);
        case Origin of
          uoLibrary: Lists[fkLibraries].Add(LastUnitSegment(Name));
          uoThirdParty, uoUnknown: Lists[fkUnits].Add(CanonicalUnitName(Name));
        end;
      end;
    end;
    // classes of non-library units
    for I := 0 to High(Analysis.Types.Classes) do
    begin
      UnitName := Analysis.Types.Classes[I].UnitName;
      if UnitName = '' then Continue;
      Origin := DelphiUnitOrigin(UnitName, Group);
      if Origin in [uoLibrary, uoDefaultName] then Continue;
      ClassName := LowerCase(Analysis.Types.Classes[I].Name);
      if (Copy(ClassName, 1, 5) = 'tform') and (Length(ClassName) > 5) and (ClassName[6] in ['0'..'9']) then Continue;
      Lists[fkClasses].Add(CanonicalUnitName(UnitName) + '.' + ClassName);
    end;
    // forms: names that are not the IDE defaults
    for I := 0 to High(Analysis.Forms) do
    begin
      N := Length(Analysis.Forms[I].Form.Nodes);
      if N = 0 then Continue;
      RootClass := LowerCase(DelphiName(Bytes, Analysis.Forms[I].Form.Nodes[0].Data));
      if not ((Copy(RootClass, 1, 5) = 'tform') and (Length(RootClass) > 5) and (RootClass[6] in ['0'..'9'])) then
        Lists[fkForms].Add('form:' + RootClass);
      for J := 1 to N - 1 do
      begin
        Node := Analysis.Forms[I].Form.Nodes[J];
        if Node.Kind <> fnObject then Continue;
        CompClass := DelphiName(Bytes, Node.Data);
        CompName := DelphiName(Bytes, Node.Name);
        if (CompName = '') or IsDefaultComponentName(CompName, CompClass) then Continue;
        Lists[fkForms].Add(RootClass + '/' + LowerCase(CompName) + ':' + LowerCase(CompClass));
      end;
    end;
    // resources: the non-standard ones by name, and the payloads by content
    for I := 0 to High(Analysis.Resources.Entries) do
    begin
      Entry := Analysis.Resources.Entries[I];
      if (not Entry.ResourceType.Named) and (Entry.ResourceType.ID in [1, 2, 3, 4, 5, 6, 9, 12, 14, 16, 24]) then Continue;
      if Entry.Name.Named then ResName := Entry.Name.Name else ResName := '#' + IntToStr(Entry.Name.ID);
      if SameDelphiName(ResName, 'PACKAGEINFO') or SameDelphiName(ResName, 'DVCLAL') then Continue;
      IsForm := (not Entry.ResourceType.Named) and (Entry.ResourceType.ID = 10) and IsBinaryForm(Bytes, Entry.Data);
      if IsForm then Continue;
      if Entry.ResourceType.Named then Name := Entry.ResourceType.Name else Name := '#' + IntToStr(Entry.ResourceType.ID);
      Lists[fkResources].Add('r:' + LowerCase(Name) + '/' + LowerCase(ResName));
    end;
    for I := 0 to High(Analysis.Payloads.Findings) do
      Lists[fkResources].Add('p:' + Copy(Analysis.Payloads.Findings[I].Sha256, 1, 32));
    for K := Low(K) to High(K) do FillPart(Result.Parts[K], K, Lists[K]);
  finally
    for K := Low(K) to High(K) do Lists[K].Free;
  end;
end;

function HexOf(const Values: TArray<Cardinal>): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(Values) do Result := Result + LowerCase(IntToHex(Values[I], 8));
end;

function FingerprintToText(const Fingerprint: TDelphiFingerprint): string;
var
  K: TFingerprintPartKind;
begin
  Result := 'nlfp' + IntToStr(Fingerprint.Version);
  for K := Low(K) to High(K) do
    Result := Result + ';' + FingerprintPartName(K) + '=' + Fingerprint.Parts[K].Exact + ':' + IntToStr(Fingerprint.Parts[K].Count) + ':' +
      HexOf(Fingerprint.Parts[K].Signature);
end;

function FingerprintFromText(const Text: string; out Fingerprint: TDelphiFingerprint): Boolean;
var
  Fields: TStringList;
  K: TFingerprintPartKind;
  I, P, Q, J: Integer;
  Item, Name, Exact, CountText, Sig: string;
  Count: Integer;
begin
  Result := False;
  Fingerprint := Default(TDelphiFingerprint);
  Fields := TStringList.Create;
  try
    Fields.StrictDelimiter := True;
    Fields.Delimiter := ';';
    Fields.DelimitedText := Text;
    if (Fields.Count <> Ord(High(TFingerprintPartKind)) + 2) or (Fields[0] <> 'nlfp' + IntToStr(FingerprintVersion)) then Exit;
    Fingerprint.Version := FingerprintVersion;
    for I := 1 to Fields.Count - 1 do
    begin
      Item := Fields[I];
      P := Pos('=', Item);
      if P = 0 then Exit;
      Name := Copy(Item, 1, P - 1);
      K := Low(K);
      while (K < High(K)) and (FingerprintPartName(K) <> Name) do Inc(K);
      if FingerprintPartName(K) <> Name then Exit;
      Item := Copy(Item, P + 1, MaxInt);
      P := Pos(':', Item);
      Exact := Copy(Item, 1, P - 1);
      Item := Copy(Item, P + 1, MaxInt);
      Q := Pos(':', Item);
      if (P = 0) or (Q = 0) then Exit;
      CountText := Copy(Item, 1, Q - 1);
      Sig := Copy(Item, Q + 1, MaxInt);
      if not TryStrToInt(CountText, Count) then Exit;
      Fingerprint.Parts[K].Exact := Exact;
      Fingerprint.Parts[K].Count := Count;
      if Sig <> '' then
      begin
        if Length(Sig) <> SignatureSlots * 8 then Exit;
        SetLength(Fingerprint.Parts[K].Signature, SignatureSlots);
        for J := 0 to SignatureSlots - 1 do
          Fingerprint.Parts[K].Signature[J] := Cardinal(StrToUInt64('$' + Copy(Sig, J * 8 + 1, 8)));
      end;
    end;
    Result := True;
  finally
    Fields.Free;
  end;
end;

function CompareFingerprints(const A, B: TDelphiFingerprint): TFingerprintComparison;
var
  K: TFingerprintPartKind;
  I, J, Both, Same: Integer;
begin
  Result := Default(TFingerprintComparison);
  for K := Low(K) to High(K) do
  begin
    Result.Similarity[K] := -1;
    Result.Shared[K] := -1;
    if (A.Parts[K].Count = 0) or (B.Parts[K].Count = 0) then Continue;
    Result.ExactEqual[K] := (A.Parts[K].Exact <> '') and (A.Parts[K].Exact = B.Parts[K].Exact);
    if (Length(A.Parts[K].Items) > 0) and (Length(B.Parts[K].Items) > 0) then
    begin
      // both sorted: the size of the intersection by a merge
      I := 0;
      J := 0;
      Both := 0;
      while (I < Length(A.Parts[K].Items)) and (J < Length(B.Parts[K].Items)) do
        if A.Parts[K].Items[I] = B.Parts[K].Items[J] then
        begin
          Inc(Both);
          Inc(I);
          Inc(J);
        end
        else if A.Parts[K].Items[I] < B.Parts[K].Items[J] then Inc(I)
        else Inc(J);
      Result.Similarity[K] := Both / (Length(A.Parts[K].Items) + Length(B.Parts[K].Items) - Both);
      Result.Shared[K] := Both;
    end
    else if (Length(A.Parts[K].Signature) = SignatureSlots) and (Length(B.Parts[K].Signature) = SignatureSlots) then
    begin
      Same := 0;
      for I := 0 to SignatureSlots - 1 do
        if A.Parts[K].Signature[I] = B.Parts[K].Signature[I] then Inc(Same);
      Result.Similarity[K] := Same / SignatureSlots;
      Result.Estimated[K] := True;
    end;
  end;
end;

function ApplicationSimilarity(const Comparison: TFingerprintComparison): Double;
const
  Weights: array[TFingerprintPartKind] of Double = (0.35, 0, 0.25, 0.25, 0.15);
var
  K: TFingerprintPartKind;
  Sum, Total: Double;
begin
  Sum := 0;
  Total := 0;
  for K := Low(K) to High(K) do
    if (Weights[K] > 0) and (Comparison.Similarity[K] >= 0) then
    begin
      Sum := Sum + Weights[K] * Comparison.Similarity[K];
      Total := Total + Weights[K];
    end;
  if Total = 0 then Result := -1 else Result := Sum / Total;
end;

function FingerprintRelation(const Comparison: TFingerprintComparison): TFingerprintRelation;
var
  K: TFingerprintPartKind;
  Sim: Double;
  SharedTotal, Defined, Equal: Integer;
begin
  SharedTotal := 0;
  Defined := 0;
  Equal := 0;
  for K := Low(K) to High(K) do
    if (K <> fkLibraries) and (Comparison.Similarity[K] >= 0) then
    begin
      Inc(Defined);
      if Comparison.ExactEqual[K] then Inc(Equal);
      if Comparison.Shared[K] > 0 then Inc(SharedTotal, Comparison.Shared[K]);
    end;
  Sim := ApplicationSimilarity(Comparison);
  if (Defined > 0) and (Equal = Defined) and (SharedTotal >= 3) then Exit(frIdentical);
  if (Sim >= 0.5) and (SharedTotal >= 3) then Exit(frRelated);
  if (Comparison.Similarity[fkLibraries] >= 0.8) and (Comparison.Shared[fkLibraries] >= 3) then Exit(frSameToolchain);
  Result := frNone;
end;

function FingerprintRelationText(Relation: TFingerprintRelation): string;
begin
  case Relation of
    frIdentical: Result := 'identical in the program''s own parts';
    frRelated: Result := 'related (similar own parts, enough shared items)';
    frSameToolchain: Result := 'same compiler and libraries only: no relationship';
  else
    Result := 'no relationship found';
  end;
end;

end.
