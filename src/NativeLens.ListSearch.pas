// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.ListSearch;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R-}{$Q-}

// The ways to search the text of a list: contains, whole word, starts with, wildcards (* and ?), regular expression, and similar (a few typing errors allowed).
// A query is compiled once (TQueryMatcher) and then asked about each cell. The similar search uses NativePattern (Myers, Levenshtein) in the program; the
// tests with Free Pascal use an own routine with the same meaning (the number of errors that the text may have).

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TSearchMode = (smContains, smWholeWord, smStartsWith, smWildcard, smRegex, smSimilar);

  TQueryMatcher = class
  private
    FQuery: string;
    FLowered: string;
    FMode: TSearchMode;
    FCaseSensitive: Boolean;
    FError: string;
    FDistance: Integer;
    FSearcher: TObject;
    FRegex: TObject;
    procedure Compile;
  public
    constructor Create(const AQuery: string; const AMode: TSearchMode; const ACaseSensitive: Boolean);
    destructor Destroy; override;
    // True when the text matches the query (never when the query is empty or invalid)
    function Matches(const AText: string): Boolean;
    // not empty when the query cannot be used (a regular expression that does not compile)
    property Error: string read FError;
    // for the similar search: how many typing errors the text may have
    property Distance: Integer read FDistance;
  end;

function SearchModeName(const AMode: TSearchMode): string;
function SearchModeHint(const AMode: TSearchMode): string;
// how many errors the similar search allows for a query of this length
function SimilarDistance(const ALength: Integer): Integer;
// wildcards * (any characters) and ? (one character) in Pattern, matched against the whole of Text
function WildcardMatch(const APattern, AText: string): Boolean;

implementation

uses {$IFDEF FPC}StrUtils, RegExpr{$ELSE}System.StrUtils, System.RegularExpressions, NativePattern, NativePattern.Core{$ENDIF};

{$IFNDEF FPC}
type
  // the compiled expression (TRegEx is a record, the matcher keeps its parts as objects)
  TRegexHolder = class
  private
    FRegex: TRegEx;
  public
    constructor Create(const APattern: string; const ACaseSensitive: Boolean);
    function IsMatch(const AText: string): Boolean;
  end;

constructor TRegexHolder.Create(const APattern: string; const ACaseSensitive: Boolean);
begin
  inherited Create;
  if ACaseSensitive then
    FRegex := TRegEx.Create(APattern)
  else
    FRegex := TRegEx.Create(APattern, [roIgnoreCase]);
  // a pattern that does not compile raises here
  FRegex.IsMatch('');
end;

function TRegexHolder.IsMatch(const AText: string): Boolean;
begin
  Result := FRegex.IsMatch(AText);
end;
{$ENDIF}

function IsWordChar(const C: Char): Boolean;
begin
  Result := (C = '_') or ((C >= '0') and (C <= '9')) or ((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or (C > #127);
end;

function SearchModeName(const AMode: TSearchMode): string;
begin
  case AMode of
    smContains: Result := 'Contains';
    smWholeWord: Result := 'Whole word';
    smStartsWith: Result := 'Starts with';
    smWildcard: Result := 'Wildcards (* ?)';
    smRegex: Result := 'Regular expression';
    smSimilar: Result := 'Similar (typos allowed)';
  end;
end;

function SearchModeHint(const AMode: TSearchMode): string;
begin
  case AMode of
    smContains: Result := 'The text is somewhere in a cell';
    smWholeWord: Result := 'The text is a whole word (not part of a longer name)';
    smStartsWith: Result := 'A cell starts with the text';
    smWildcard: Result := '* stands for any characters, ? for one character; matches anywhere in a cell';
    smRegex: Result := 'A regular expression, tested on each cell';
    smSimilar: Result := 'A cell has the text, or something that differs by a few letters (the number of typos grows with the length)';
  end;
end;

function SimilarDistance(const ALength: Integer): Integer;
begin
  if ALength <= 3 then Result := 0
  else if ALength <= 6 then Result := 1
  else if ALength <= 10 then Result := 2
  else Result := 3;
end;

function WildcardMatch(const APattern, AText: string): Boolean;
var
  P, T, StarP, StarT: Integer;
begin
  P := 1;
  T := 1;
  StarP := 0;
  StarT := 0;
  while T <= Length(AText) do
  begin
    if (P <= Length(APattern)) and ((APattern[P] = '?') or (APattern[P] = AText[T])) then
    begin
      Inc(P);
      Inc(T);
    end
    else if (P <= Length(APattern)) and (APattern[P] = '*') then
    begin
      StarP := P;
      StarT := T;
      Inc(P);
    end
    else if StarP > 0 then
    begin
      P := StarP + 1;
      Inc(StarT);
      T := StarT;
    end
    else
      Exit(False);
  end;
  while (P <= Length(APattern)) and (APattern[P] = '*') do Inc(P);
  Result := P > Length(APattern);
end;

{$IFDEF FPC}
// Sellers: the smallest number of errors with which the pattern occurs somewhere in the text
function ApproximateContains(const APattern, AText: string; const AMax: Integer): Boolean;
var
  Prev, Cur: array of Integer;
  I, J, Cost: Integer;
begin
  Result := False;
  if APattern = '' then Exit;
  SetLength(Prev, Length(APattern) + 1);
  SetLength(Cur, Length(APattern) + 1);
  for I := 0 to Length(APattern) do Prev[I] := I;
  for J := 1 to Length(AText) do
  begin
    Cur[0] := 0;
    for I := 1 to Length(APattern) do
    begin
      if APattern[I] = AText[J] then Cost := 0 else Cost := 1;
      Cur[I] := Prev[I - 1] + Cost;
      if Prev[I] + 1 < Cur[I] then Cur[I] := Prev[I] + 1;
      if Cur[I - 1] + 1 < Cur[I] then Cur[I] := Cur[I - 1] + 1;
    end;
    if Cur[Length(APattern)] <= AMax then Exit(True);
    Prev := Copy(Cur, 0, Length(Cur));
  end;
end;
{$ENDIF}

constructor TQueryMatcher.Create(const AQuery: string; const AMode: TSearchMode; const ACaseSensitive: Boolean);
begin
  inherited Create;
  FQuery := AQuery;
  FMode := AMode;
  FCaseSensitive := ACaseSensitive;
  if ACaseSensitive then FLowered := AQuery else FLowered := LowerCase(AQuery);
  Compile;
end;

destructor TQueryMatcher.Destroy;
begin
  FSearcher.Free;
  FRegex.Free;
  inherited Destroy;
end;

procedure TQueryMatcher.Compile;
begin
  if FQuery = '' then Exit;
  try
    case FMode of
      smRegex:
        begin
{$IFDEF FPC}
          FRegex := TRegExpr.Create;
          TRegExpr(FRegex).Expression := FQuery;
          TRegExpr(FRegex).ModifierI := not FCaseSensitive;
          TRegExpr(FRegex).Compile;
{$ELSE}
          // the object that holds the expression is a small class of its own, because TRegEx is a record
          FRegex := TRegexHolder.Create(FQuery, FCaseSensitive);
{$ENDIF}
        end;
      smSimilar:
        begin
          FDistance := SimilarDistance(Length(FQuery));
{$IFNDEF FPC}
          if (FDistance > 0) and (FDistance < Length(FQuery)) then
            FSearcher := TPatternSearch.Compile(FLowered, saAuto, FDistance);
{$ENDIF}
        end;
    end;
  except
    on E: Exception do
    begin
      FError := E.Message;
      FreeAndNil(FRegex);
      FreeAndNil(FSearcher);
    end;
  end;
end;

function TQueryMatcher.Matches(const AText: string): Boolean;
var
  LText: string;
  P, After: Integer;
begin
  Result := False;
  if (FQuery = '') or (FError <> '') or (AText = '') then Exit;
  if (FMode = smRegex) then
  begin
{$IFDEF FPC}
    Exit(TRegExpr(FRegex).Exec(AText));
{$ELSE}
    Exit(TRegexHolder(FRegex).IsMatch(AText));
{$ENDIF}
  end;
  if FCaseSensitive then LText := AText else LText := LowerCase(AText);
  case FMode of
    smContains:
      Result := Pos(FLowered, LText) > 0;
    smStartsWith:
      Result := Copy(LText, 1, Length(FLowered)) = FLowered;
    smWholeWord:
      begin
        P := Pos(FLowered, LText);
        while P > 0 do
        begin
          After := P + Length(FLowered);
          if ((P = 1) or not IsWordChar(LText[P - 1])) and ((After > Length(LText)) or not IsWordChar(LText[After])) then
            Exit(True);
          P := PosEx(FLowered, LText, P + 1);
        end;
      end;
    smWildcard:
      Result := WildcardMatch('*' + FLowered + '*', LText);
    smSimilar:
      begin
        if FDistance = 0 then
          Result := Pos(FLowered, LText) > 0
        else
{$IFDEF FPC}
          Result := ApproximateContains(FLowered, LText, FDistance);
{$ELSE}
          if FSearcher <> nil then
            Result := TSinglePatternSearcher(FSearcher).FindFirst(LText).Found
          else
            Result := Pos(FLowered, LText) > 0;
{$ENDIF}
      end;
  end;
end;

end.
