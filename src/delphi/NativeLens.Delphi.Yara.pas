// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Yara;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// YARA rule suggestions from rare features that can be found in the file bytes. A feature is a name the program carries itself (unit, class, component or
// resource name), is not a library name and not an IDE default, is at least MinLength characters long, and is not in the Common list (strings seen in clean programs).
// Each feature is searched in the bytes, so every one has a file offset; one that is not found in the bytes is not used. The rule says "N of them":
// a suggestion for a human to check, no proof. Measured in tests/yara_eval.pas on the Delphi corpus and on clean programs of this project.

interface

uses {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Delphi;

const
  MinFeatureLength = 6;
  MaxFeatures = 8;

type
  TYaraFeature = record
    Text: string;
    Kind: string;       // unit, class, component, resource
    Offset: Int64;      // first occurrence of the text as ASCII in the file
  end;

  TYaraSuggestion = record
    Available: Boolean;           // at least two features found
    Features: TArray<TYaraFeature>;
    Required: Integer;            // "N of them"
    RuleText: string;
    Reason: string;               // why there is no suggestion
  end;

// Common: lower-case strings that are too common to be rare (may be nil)
function SuggestYaraRule(const Bytes: TBytes; const Analysis: TDelphiAnalysis; const RuleName: string; Common: TStrings): TYaraSuggestion;
// the features only (all candidates with offsets, longest first), for the frequency count over many files
function YaraCandidates(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TYaraFeature>;
function FindAscii(const Bytes: TBytes; const Text: string; Start: Int64 = 0): Int64;

implementation

uses NativeLens.Delphi.Binary, NativeLens.Delphi.Resources, NativeLens.Delphi.Forms, NativeLens.Delphi.Libraries;

function FindAscii(const Bytes: TBytes; const Text: string; Start: Int64): Int64;
var
  Needle: TBytes;
  I, J, L: Integer;
begin
  Result := -1;
  // one byte per character (the code page of the system is not asked: a name with a character outside it, found in a file that is read as data, must not stop the analysis)
  SetLength(Needle, Length(Text));
  for I := 1 to Length(Text) do
  begin
    if Ord(Text[I]) > 255 then Exit;
    Needle[I - 1] := Byte(Ord(Text[I]));
  end;
  L := Length(Needle);
  if (L = 0) or (Start < 0) then Exit;
  for I := Integer(Start) to Length(Bytes) - L do
  begin
    if Bytes[I] <> Needle[0] then Continue;
    J := 1;
    while (J < L) and (Bytes[I + J] = Needle[J]) do Inc(J);
    if J = L then Exit(I);
  end;
end;

function IsAsciiName(const S: string): Boolean;
var
  I: Integer;
begin
  Result := S <> '';
  for I := 1 to Length(S) do
    if not (S[I] in [#33..#126]) or (S[I] in ['"', '\']) then Exit(False);
end;

function IsIdeDefault(const S: string): Boolean;
var
  L: string;
  I, P: Integer;
begin
  L := LowerCase(S);
  Result := False;
  for P := 0 to 5 do
  begin
    case P of
      0: I := 4 + 1; // unit
      1: I := 7 + 1; // project
      2: I := 4 + 1; // form
      3: I := 10 + 1; // datamodule
      4: I := 5 + 1; // tform
    else
      I := 0;
    end;
    if I = 0 then Continue;
    if ((P = 0) and (Copy(L, 1, 4) = 'unit')) or ((P = 1) and (Copy(L, 1, 7) = 'project')) or ((P = 2) and (Copy(L, 1, 4) = 'form')) or
       ((P = 3) and (Copy(L, 1, 10) = 'datamodule')) or ((P = 4) and (Copy(L, 1, 5) = 'tform')) then
      if (Length(L) < I) or (L[I] in ['0'..'9']) then Exit(True);
  end;
end;

function YaraCandidates(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TYaraFeature>;
var
  Seen: TStringList;
  List: TArray<TYaraFeature>;
  Count: Integer;

  procedure Add(const Text, Kind: string);
  var
    F: TYaraFeature;
    Off: Int64;
  begin
    if (Length(Text) < MinFeatureLength) or (not IsAsciiName(Text)) or IsIdeDefault(Text) then Exit;
    if Seen.IndexOf(LowerCase(Text)) >= 0 then Exit;
    Off := FindAscii(Bytes, Text);
    if Off < 0 then Exit;
    Seen.Add(LowerCase(Text));
    F.Text := Text;
    F.Kind := Kind;
    F.Offset := Off;
    if Count = Length(List) then SetLength(List, Count * 2 + 16);
    List[Count] := F;
    Inc(Count);
  end;

var
  I, J, A, B: Integer;
  Group, Name, CompClass, CompName: string;
  Origin: TDelphiUnitOrigin;
  Node: TDelphiFormNode;
  Entry: TDelphiResource;
  T: TYaraFeature;
begin
  Seen := TStringList.Create;
  try
    Count := 0;
    for I := 0 to High(Analysis.Packages) do
      for J := 0 to High(Analysis.Packages[I].Info.Units) do
      begin
        Name := ByteText(Bytes, Analysis.Packages[I].Info.Units[J].Name);
        Origin := DelphiUnitOrigin(Name, Group);
        if Origin in [uoUnknown, uoThirdParty] then Add(Name, 'unit');
      end;
    for I := 0 to High(Analysis.Types.Classes) do
    begin
      Name := Analysis.Types.Classes[I].UnitName;
      // a class whose unit is not known cannot be told from a library class: not used
      if (Name = '') or (DelphiUnitOrigin(Name, Group) in [uoLibrary, uoDefaultName]) then Continue;
      Add(Analysis.Types.Classes[I].Name, 'class');
    end;
    for I := 0 to High(Analysis.Forms) do
      for J := 1 to High(Analysis.Forms[I].Form.Nodes) do
      begin
        Node := Analysis.Forms[I].Form.Nodes[J];
        if Node.Kind <> fnObject then Continue;
        CompClass := DelphiName(Bytes, Node.Data);
        CompName := DelphiName(Bytes, Node.Name);
        Add(CompName, 'component');
      end;
    for I := 0 to High(Analysis.Resources.Entries) do
    begin
      Entry := Analysis.Resources.Entries[I];
      if Entry.Name.Named and (not Entry.ResourceType.Named) and (Entry.ResourceType.ID in [10, 23, 14, 3, 4, 5, 6, 16, 24]) then Continue;
      if Entry.Name.Named then
      begin
        if SameDelphiName(Entry.Name.Name, 'PACKAGEINFO') or SameDelphiName(Entry.Name.Name, 'DVCLAL') then Continue;
        Add(Entry.Name.Name, 'resource');
      end;
    end;
    SetLength(List, Count);
    // longest first (the longer a name, the rarer), then by offset
    for A := 0 to Count - 2 do
      for B := A + 1 to Count - 1 do
        if (Length(List[B].Text) > Length(List[A].Text)) or
           ((Length(List[B].Text) = Length(List[A].Text)) and (List[B].Offset < List[A].Offset)) then
        begin
          T := List[A];
          List[A] := List[B];
          List[B] := T;
        end;
    Result := List;
  finally
    Seen.Free;
  end;
end;

function SuggestYaraRule(const Bytes: TBytes; const Analysis: TDelphiAnalysis; const RuleName: string; Common: TStrings): TYaraSuggestion;
var
  All: TArray<TYaraFeature>;
  I, N: Integer;
  Safe: string;
  Lines: TStringList;
begin
  Result := Default(TYaraSuggestion);
  All := YaraCandidates(Bytes, Analysis);
  SetLength(Result.Features, 0);
  for I := 0 to High(All) do
  begin
    if (Common <> nil) and (Common.IndexOf(LowerCase(All[I].Text)) >= 0) then Continue;
    if Length(Result.Features) = MaxFeatures then Break;
    SetLength(Result.Features, Length(Result.Features) + 1);
    Result.Features[High(Result.Features)] := All[I];
  end;
  N := Length(Result.Features);
  if N < 2 then
  begin
    Result.Reason := Format('only %d rare feature(s) found in the bytes (unit, class, component and resource names that are not library or default names, common in clean programs, or shorter than %d)',
      [N, MinFeatureLength]);
    Exit;
  end;
  Result.Available := True;
  if N >= 4 then Result.Required := (N * 3 + 3) div 4 else Result.Required := N;
  Safe := '';
  for I := 1 to Length(RuleName) do
    if CharInSet(RuleName[I], ['A'..'Z', 'a'..'z', '0'..'9', '_']) then Safe := Safe + RuleName[I] else Safe := Safe + '_';
  if (Safe = '') or CharInSet(Safe[1], ['0'..'9']) then Safe := 'nl_' + Safe;
  Lines := TStringList.Create;
  try
    Lines.Add('rule ' + Safe);
    Lines.Add('{');
    Lines.Add('    meta:');
    Lines.Add('        description = "NativeLens suggestion from the unit, class and resource names; check before use"');
    Lines.Add('    strings:');
    for I := 0 to N - 1 do
      Lines.Add(Format('        $s%d = "%s" ascii // %s, offset 0x%x', [I + 1, Result.Features[I].Text, Result.Features[I].Kind, Result.Features[I].Offset]));
    Lines.Add('    condition:');
    if Result.Required = N then
      Lines.Add('        uint16(0) == 0x5A4D and all of them')
    else
      Lines.Add(Format('        uint16(0) == 0x5A4D and %d of them', [Result.Required]));
    Lines.Add('}');
    Result.RuleText := Lines.Text;
  finally
    Lines.Free;
  end;
end;

end.
