// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.KbHints;

// The knowledge base (kb\engine, NLKB snapshot) as a source of hints for the routines of NativeLens.Pseudo.Run.
// Only built with the define NL_KB (see kb\README.md). A hint is a candidate: a name from the library that the bytes of the routine match, with the kind of the match.
// It is written into the header of the routine and is never used as the name, the type or the calling convention of the routine.
// The bytes must be exactly the routine (the reach of the flow): the engine only matches whole routines, so a wrong extent gives no hint and never a wrong one.

{$B-}

interface

uses
  System.SysUtils, System.Classes, System.Generics.Collections, NativeLens.KB.Types, NativeLens.KB.Service;

type
  TKbHints = class
  private
    FService: TKBService;
    FProfile: string;
    // the candidates for the bytes of a routine: the ends that are possible are tried, the smallest end that matches wins
    function Find(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer; out AResult: TKBResult): Boolean;
  public
    // AFile: a snapshot made by NativeLensKB; AProfile: the exact profile name of the build ('D13-Win64-Release'), '' for every profile
    constructor Create(const AFile, AProfile: string);
    destructor Destroy; override;
    // '' when nothing matches; matches TPseudoKbLookup of NativeLens.Pseudo.Run
    // ALibrary: the bytes are evidence that the routine is code of the library and not of the program: at most MaxNamed names, or the same method of generic instances;
    // many names of one method spread over unrelated units (a constructor that every class has) say nothing, and so do few fixed bytes
    // The name of a routine for the places that call it: the library name ("system.@Copy") when all candidates have the same name and the match is not ambiguous or cut off;
    // '' otherwise. Advisory like Hint; the caller shows it as a candidate, never as the name of the routine.
    function NameOf(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer): string;
    function Hint(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer; out ALibrary: Boolean): string;
  end;

implementation

const
  MaxNamed = 3;
  MinLibraryFixed = 24;

constructor TKbHints.Create(const AFile, AProfile: string);
begin
  inherited Create;
  FProfile := AProfile;
  FService := TKBService.Create(AFile);
end;

destructor TKbHints.Destroy;
begin
  FService.Free;
  inherited;
end;

function KindText(const AKind: TKBMatchKind): string;
begin
  case AKind of
    mkExact: Result := 'exact bytes';
    mkMasked: Result := 'bytes with the linked addresses left out';
    mkMapPrefix: Result := 'first 24 bytes (map catalog)';
  else
    Result := 'same instructions';
  end;
end;

function OneLine(const AText: string): string;
begin
  Result := StringReplace(StringReplace(AText, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]);
end;

// The last part of the name after the last dot that is not inside <...> or {...}: "TList<T>.SetCapacity" -> "SetCapacity"
function TailName(const ASymbol: string): string;
var
  I, LDepth: Integer;
begin
  LDepth := 0;
  Result := ASymbol;
  for I := Length(ASymbol) downto 1 do
  begin
    case ASymbol[I] of
      '>', '}': Inc(LDepth);
      '<', '{': Dec(LDepth);
      '.':
        if LDepth = 0 then
        begin
          Result := Copy(ASymbol, I + 1, MaxInt);
          Exit;
        end;
    end;
  end;
end;

function UnitPart(const ASymbol: string): string;
var
  P: Integer;
begin
  P := ASymbol.LastDelimiter('.');
  if P < 0 then Result := '' else Result := Copy(ASymbol, 1, P);
end;

// The routines of the units System and SysInit: "System._LStrCmp", "System.TObject.Free", "SysInit._InitExe".
// Not the units of the namespace System (System.SysUtils.TStringHelper.Format, System.Classes.TList.Get), which exist only in newer versions:
// after the unit name come a routine, or a class (a T and a capital letter) with a method.
function IsRtlSymbol(const ASymbol: string): Boolean;
var
  LRest: string;
  P: Integer;
begin
  if ASymbol.StartsWith('System.', True) then
    LRest := Copy(ASymbol, 8, MaxInt)
  else if ASymbol.StartsWith('SysInit.', True) then
    LRest := Copy(ASymbol, 9, MaxInt)
  else
    Exit(False);
  P := Pos('.', LRest);
  if P = 0 then Exit(LRest <> '');
  Result := (P > 2) and (LRest[1] = 'T') and CharInSet(LRest[2], ['A'..'Z']) and (Pos('.', Copy(LRest, P + 1, MaxInt)) = 0);
end;

function TKbHints.Find(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer; out AResult: TKBResult): Boolean;
var
  LLength, LFirst: Integer;
  LTry: Boolean;
  I: Integer;
begin
  Result := False;
  AResult := Default(TKBResult);
  if (Length(ACode) < KBMinFixed) or (Length(ACode) > KBMaxCode) or not ((AWidth = 4) or (AWidth = 8)) then
    Exit;
  // the engine matches a whole routine of exactly the length of the library entry. The ends that are possible: the code that the flow reached, the places behind a
  // return (C3, C2 nn nn), and the next routine with and without the padding in front of it. The smallest end that matches wins.
  LFirst := AMinLength;
  if LFirst < KBMinFixed then
    LFirst := KBMinFixed;
  if LFirst > Length(ACode) then
    LFirst := Length(ACode);
  for LLength := LFirst to Length(ACode) do
  begin
    LTry := (LLength = LFirst) or (LLength = ANextStart) or (ACode[LLength - 1] = $C3) or ((LLength >= 3) and (ACode[LLength - 3] = $C2) and (ACode[LLength - 1] = 0));
    if (not LTry) and (ANextStart > LLength) and (ANextStart <= LLength + 15) and (ANextStart <= Length(ACode)) then
    begin
      // padding in front of the next routine: the library entry ends where the filler begins
      LTry := True;
      for I := LLength to ANextStart - 1 do
        if not (ACode[I] in [$00, $CC, $90, $66, $0F, $1F, $2E, $8D, $40, $44, $84, $80]) then
        begin
          LTry := False;
          Break;
        end;
    end;
    if not LTry then
      Continue;
    try
      AResult := FService.Match(Copy(ACode, 0, LLength), AWidth, FProfile);
    except
      on E: EKBError do
        Exit;
    end;
    if Length(AResult.Candidates) > 0 then
      Break;
  end;
  Result := Length(AResult.Candidates) > 0;
end;

function TKbHints.NameOf(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer): string;
var
  LResult: TKBResult;
  LNames: TStringList;
  I: Integer;
  LSymbol, LUnit: string;
begin
  Result := '';
  if not Find(ACode, AWidth, AMinLength, ANextStart, LResult) then Exit;
  if LResult.Truncated then Exit;
  LNames := TStringList.Create;
  try
    LNames.CaseSensitive := False;
    for I := 0 to High(LResult.Candidates) do
    begin
      LSymbol := OneLine(LResult.Candidates[I].Symbol);
      // the same bytes in the instances of a generic type: the name of one instance says nothing about the others
      if (Pos('<', LSymbol) > 0) or (Pos('{', LSymbol) > 0) then Exit;
      // a routine of less than 24 fixed bytes is also found in code that was not built from this library: such names are only used for the units System and SysInit
      if (LResult.Candidates[I].FixedBytes < 24) and not IsRtlSymbol(LSymbol) then Exit;
      if LNames.IndexOf(LSymbol) < 0 then LNames.Add(LSymbol);
    end;
    if (LNames.Count = 0) or (LNames.Count > 3) then Exit;
    if LNames.Count = 1 then
    begin
      if LResult.Ambiguous then Exit;
      Result := LNames[0];
      Exit;
    end;
    // a few names with the same bytes (@UStrClr and @LStrClr are the same code): all are shown, but only when they come from one unit
    LUnit := UnitPart(LNames[0]);
    for I := 1 to LNames.Count - 1 do
      if not SameText(UnitPart(LNames[I]), LUnit) then Exit;
    Result := LNames[0];
    for I := 1 to LNames.Count - 1 do
      Result := Result + ' | ' + LNames[I];
  finally
    LNames.Free;
  end;
end;

function TKbHints.Hint(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer; out ALibrary: Boolean): string;
var
  LResult: TKBResult;
  LLength, LFirst: Integer;
  LTry: Boolean;
  LGenerics: Integer;
  I, LCount, LNumber, LBestCount: Integer;
  LTails: TDictionary<string, Integer>;
  LTail, LBest: string;
begin
  Result := '';
  ALibrary := False;
  if not Find(ACode, AWidth, AMinLength, ANextStart, LResult) then
    Exit;
  LCount := Length(LResult.Candidates);
  ALibrary := LResult.Candidates[0].FixedBytes >= MinLibraryFixed;
  // many candidates with one method name: the code of a generic or shared method (the same bytes in every instance); say the method, not an instance
  if LCount > MaxNamed then
  begin
    LTails := TDictionary<string, Integer>.Create;
    try
      LBest := '';
      LBestCount := 0;
      for I := 0 to LCount - 1 do
      begin
        LTail := TailName(LResult.Candidates[I].Symbol);
        if LTails.TryGetValue(LTail, LNumber) then
          Inc(LNumber)
        else
          LNumber := 1;
        LTails.AddOrSetValue(LTail, LNumber);
        if LNumber > LBestCount then
        begin
          LBest := LTail;
          LBestCount := LNumber;
        end;
      end;
      if LBestCount * 10 >= LCount * 9 then
      begin
        LGenerics := 0;
        for I := 0 to LCount - 1 do
          if (Pos('<', LResult.Candidates[I].Symbol) > 0) or (Pos('{', LResult.Candidates[I].Symbol) > 0) then
            Inc(LGenerics);
        ALibrary := ALibrary and (LGenerics * 10 >= LCount * 9);
        Result := 'kb candidate (advisory, not verified): the body of a method called ' + OneLine(LBest) + ', the same bytes in ' + IntToStr(LCount) +
          ' routines of the library (instances of a generic or shared code; for example ' + OneLine(LResult.Candidates[0].Symbol) + ', ' + OneLine(LResult.Candidates[0].Source.Profile) + ')';
        if LResult.Truncated then
          Result := Result + '; more candidates than the limit';
        Exit;
      end;
    finally
      LTails.Free;
    end;
  end;
  // many names that are not instances of one method: nothing that tells the library from the program
  if LCount > MaxNamed then
    ALibrary := False;
  Result := 'kb candidate (advisory, not verified): ';
  for I := 0 to LCount - 1 do
  begin
    if I >= MaxNamed then
      Break;
    if I > 0 then
      Result := Result + ' | ';
    Result := Result + OneLine(LResult.Candidates[I].Symbol) + ' (' + KindText(LResult.Candidates[I].Kind) + ', ' + IntToStr(LResult.Candidates[I].FixedBytes) +
      ' fixed bytes, ' + OneLine(LResult.Candidates[I].Source.Profile) + ')';
  end;
  if LCount > MaxNamed then
    Result := Result + ' | and ' + IntToStr(LCount - MaxNamed) + ' more';
  if LResult.Ambiguous then
    Result := Result + '; several names or a class match: ambiguous';
  if LResult.Truncated then
    Result := Result + '; more candidates than the limit';
end;

end.
