// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Visibility;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// How much the tool could see of a file. A report that says "no hypothesis" can mean two different things: the file is plain, or the tool saw too little to say anything (few
// imports, texts that are encrypted, calls through pointers that have no name). The two must not be mixed up. This unit rates what was seen from numbers that the other steps
// produced; it says nothing about the file itself.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TVisibilityInput = record
    // the first lines of facts.txt of the code export ("reading: 470 of 953 routines are the program (...); 404 call targets have no name; ..."), '' if the code was not read
    FactsText: string;
    // the PE report (Markdown), for the table of sections and their entropy
    PeReportMd: string;
    // the text of the hypotheses
    HypothesesText: string;
    // telling-strings.txt of the code export
    TellingText: string;
    ImportFunctions: Integer;
    // the texts that the step decrypt-strings made readable
    DecryptedTexts: Integer;
    // how many rules of YARA matched
    YaraMatches: Integer;
  end;

  TVisibilityRow = record
    Measure: string;
    Rating: string;
    Basis: string;
  end;

  TVisibility = record
    Rows: TArray<TVisibilityRow>;
    Hypotheses: Integer;
    Facts: Integer;
    // True when something is rated low or insufficient: "no hypothesis" must not be read as "harmless"
    NeedsMore: Boolean;
    Summary: string;
  end;

function AnalysisVisibility(const AInput: TVisibilityInput): TVisibility;
// The rows and the summary as text lines
function VisibilityText(const AVisibility: TVisibility): string;

implementation

function IfThenText(const ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then
    Result := AYes
  else
    Result := ANo;
end;

// the lines of a text, without carriage returns
function LinesOf(const AText: string): TArray<string>;
var
  I, LStart: Integer;
  LText: string;
begin
  Result := nil;
  LText := StringReplace(AText, #13, '', [rfReplaceAll]);
  LStart := 1;
  for I := 1 to Length(LText) + 1 do
    if (I > Length(LText)) or (LText[I] = #10) then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Copy(LText, LStart, I - LStart);
      LStart := I + 1;
    end;
end;

// the cells of a table line "| a | b |": the text between the bars
function CellsOf(const ALine: string): TArray<string>;
var
  I, LStart: Integer;
begin
  Result := nil;
  LStart := 1;
  for I := 1 to Length(ALine) + 1 do
    if (I > Length(ALine)) or (ALine[I] = '|') then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Copy(ALine, LStart, I - LStart);
      LStart := I + 1;
    end;
end;

// a number with a point ("6.447") whatever the setting of the computer says about the decimal sign
function DecimalOf(const AText: string; out AValue: Double): Boolean;
var
  P: Integer;
  LWhole, LFraction: Integer;
  LDigits: string;
begin
  Result := False;
  AValue := 0;
  P := Pos('.', AText);
  if P = 0 then
  begin
    LWhole := StrToIntDef(AText, -1);
    if LWhole < 0 then
      Exit;
    AValue := LWhole;
    Exit(True);
  end;
  LWhole := StrToIntDef(Copy(AText, 1, P - 1), -1);
  LDigits := Copy(AText, P + 1, 3);
  LFraction := StrToIntDef(LDigits, -1);
  if (LWhole < 0) or (LFraction < 0) then
    Exit;
  while Length(LDigits) < 3 do
    LDigits := LDigits + '0';
  AValue := LWhole + StrToInt(LDigits) / 1000;
  Result := True;
end;

// the digits at the start of a text
function LeadingNumber(const AText: string): Integer;
var
  Q: Integer;
begin
  Q := 1;
  while (Q <= Length(AText)) and CharInSet(AText[Q], ['0'..'9']) do
    Inc(Q);
  if Q = 1 then
    Result := -1
  else
    Result := StrToIntDef(Copy(AText, 1, Q - 1), -1);
end;

function NumberAfter(const AText, ALead: string; const AAfter: Integer = 0): Integer;
var
  P, Q: Integer;
begin
  Result := -1;
  P := Pos(ALead, AText);
  if P = 0 then
    Exit;
  Q := P + Length(ALead);
  while (Q <= Length(AText)) and (AText[Q] = ' ') do
    Inc(Q);
  P := Q;
  while (Q <= Length(AText)) and CharInSet(AText[Q], ['0'..'9']) do
    Inc(Q);
  if Q > P then
    Result := StrToIntDef(Copy(AText, P, Q - P), -1);
end;

// "reading: 470 of 953 routines are the program": the numbers 470 and 953
procedure ReadRoutineNumbers(const AFacts: string; out AProgram, ATotal, AUnnamed: Integer);
var
  P, Q: Integer;
  LLine: string;
begin
  AProgram := -1;
  ATotal := -1;
  AUnnamed := -1;
  P := Pos('reading:', AFacts);
  if P = 0 then
    Exit;
  Q := Pos(#10, Copy(AFacts, P, MaxInt) + #10);
  LLine := Copy(AFacts, P, Q - 1);
  AProgram := NumberAfter(LLine, 'reading:');
  ATotal := NumberAfter(LLine, ' of ');
  Q := Pos(' call targets have no name', LLine);
  if Q > 0 then
  begin
    P := Q - 1;
    while (P > 0) and CharInSet(LLine[P], ['0'..'9']) do
      Dec(P);
    AUnnamed := StrToIntDef(Copy(LLine, P + 1, Q - P - 1), -1);
  end;
end;

function HexValue(const AText: string): Int64;
begin
  Result := StrToInt64Def('$' + StringReplace(Trim(AText), '0x', '', []), 0);
end;

// the share of the bytes of the sections that are not code and have an entropy of 7.0 or more (plain text and code stay below 6.8; encrypted and compressed data are above 7.2), from the table "| .rdata | va | vsize | raw | rawsize | entropy | rights |"
procedure ReadEntropy(const AMarkdown: string; out ARawData, AHigh: Int64);
var
  LLines: TArray<string>;
  LLine: string;
  LParts: TArray<string>;
  LSize: Int64;
  I: Integer;
  LEntropy: Double;
begin
  ARawData := 0;
  AHigh := 0;
  LLines := LinesOf(AMarkdown);
  for I := 0 to High(LLines) do
  begin
    LLine := LLines[I];
    if (Copy(LLine, 1, 1) <> '|') or (Pos('code', LLine) > 0) then
      Continue;
    LParts := CellsOf(LLine);
    if Length(LParts) < 8 then
      Continue;
    if Pos('0x', LParts[5]) = 0 then
      Continue;
    LSize := HexValue(LParts[5]);
    if not DecimalOf(Trim(LParts[6]), LEntropy) then
      Continue;
    Inc(ARawData, LSize);
    if LEntropy >= 7.0 then
      Inc(AHigh, LSize);
  end;
end;

function CountLines(const AText: string; const AFirstIsComment: Boolean): Integer;
var
  LLines: TArray<string>;
  I: Integer;
begin
  Result := 0;
  LLines := LinesOf(AText);
  for I := 0 to High(LLines) do
    if (Trim(LLines[I]) <> '') and (Copy(LLines[I], 1, 1) <> '#') then
      Inc(Result);
end;

procedure AddRow(var AResult: TVisibility; const AMeasure, ARating, ABasis: string);
begin
  SetLength(AResult.Rows, Length(AResult.Rows) + 1);
  AResult.Rows[High(AResult.Rows)].Measure := AMeasure;
  AResult.Rows[High(AResult.Rows)].Rating := ARating;
  AResult.Rows[High(AResult.Rows)].Basis := ABasis;
end;

function AnalysisVisibility(const AInput: TVisibilityInput): TVisibility;
var
  LProgram, LTotal, LUnnamed, LStrings: Integer;
  LRaw, LHigh: Int64;
  LApi, LStr: Boolean;
  LHypo: Integer;
  LFacts: Integer;
  LShare: Integer;
  LRating: string;
begin
  Result := Default(TVisibility);
  ReadRoutineNumbers(AInput.FactsText, LProgram, LTotal, LUnnamed);
  ReadEntropy(AInput.PeReportMd, LRaw, LHigh);
  LStrings := CountLines(AInput.TellingText, True);
  LHypo := 0;
  LFacts := 0;
  if Pos('No hypothesis', AInput.HypothesesText) > 0 then
  begin
    LHypo := 0;
    LFacts := NumberAfter(AInput.HypothesesText, '(');
    if LFacts < 0 then
      LFacts := 0;
  end
  else
  begin
    LHypo := LeadingNumber(Trim(AInput.HypothesesText));
    if LHypo < 0 then
      LHypo := 0;
    LFacts := NumberAfter(AInput.HypothesesText, ' from ');
  end;
  Result.Hypotheses := LHypo;
  Result.Facts := LFacts;
  // the structure of the file: the PE report was made
  if AInput.PeReportMd <> '' then
    AddRow(Result, 'Structure of the PE file', 'good', 'headers, sections and directories were read')
  else
    AddRow(Result, 'Structure of the PE file', 'not rated', 'there was no PE report in this run');
  // the code
  if LTotal < 0 then
    AddRow(Result, 'Reconstruction of the code', 'none', 'the code was not read in this run')
  else if LProgram >= 50 then
    AddRow(Result, 'Reconstruction of the code', 'wide', IntToStr(LProgram) + ' of ' + IntToStr(LTotal) + ' routines were read as the program')
  else if LProgram > 0 then
    AddRow(Result, 'Reconstruction of the code', 'small', IntToStr(LProgram) + ' of ' + IntToStr(LTotal) + ' routines were read as the program')
  else
    AddRow(Result, 'Reconstruction of the code', 'none', 'no routine of the program was read');
  // what the code calls: imports, and calls without a name
  LApi := False;
  if (AInput.ImportFunctions < 15) and ((LUnnamed >= 30) or ((LTotal > 0) and (LUnnamed * 4 >= LTotal))) then
  begin
    LApi := True;
    LRating := 'low';
  end
  else if AInput.ImportFunctions >= 40 then
    LRating := 'good'
  else
    LRating := 'medium';
  AddRow(Result, 'Visibility of the meaning of the API calls', LRating, IntToStr(AInput.ImportFunctions) + ' imported functions' + IfThenText(LUnnamed >= 0, ', ' + IntToStr(LUnnamed) + ' call targets without a name', '') +
    IfThenText(LApi, ' (the program probably looks up its functions at run time)', ''));
  // texts
  if LRaw > 0 then
    LShare := Integer((LHigh * 100) div LRaw)
  else
    LShare := 0;
  LStr := False;
  if AInput.DecryptedTexts >= 8 then
  begin
    LRating := 'recovered';
    AddRow(Result, 'Visibility of the texts in the first report', 'low', IntToStr(LStrings) + ' telling texts; ' + IntToStr(LShare) + ' % of the data sections have a high entropy');
    AddRow(Result, 'Texts after decrypting', LRating, IntToStr(AInput.DecryptedTexts) + ' texts were decrypted by the step decrypt-strings (see the file strings.txt)');
    LStr := True;
  end
  else if (LStrings < 5) and (LShare >= 25) then
  begin
    AddRow(Result, 'Visibility of the texts', 'low', IntToStr(LStrings) + ' telling texts and ' + IntToStr(LShare) + ' % of the data sections with a high entropy (encrypted or compressed texts are possible)');
    LStr := True;
  end
  else if LStrings < 5 then
    AddRow(Result, 'Visibility of the texts', 'low', IntToStr(LStrings) + ' telling texts')
  else
    AddRow(Result, 'Visibility of the texts', 'medium', IntToStr(LStrings) + ' telling texts');
  if LStrings < 5 then
    LStr := True;
  // the automatic classification
  if LHypo > 0 then
    AddRow(Result, 'Automatic classification', 'there is a result', IntToStr(LHypo) + ' hypotheses from ' + IntToStr(LFacts) + ' facts (statements to check, not verdicts)')
  else if LApi or LStr then
    AddRow(Result, 'Automatic classification', 'insufficient', 'no hypothesis from ' + IntToStr(LFacts) + ' facts, but too little was visible to say that the file is plain')
  else
    AddRow(Result, 'Automatic classification', 'none found', 'no hypothesis from ' + IntToStr(LFacts) + ' facts, and the imports and texts were visible');
  Result.NeedsMore := LApi or (LStr and (AInput.DecryptedTexts < 8));
  if (LApi or LStr) and (AInput.DecryptedTexts < 8) then
    AddRow(Result, 'Further static assessment', 'required', 'the code and the data must be read for what the file does; the report alone does not carry it')
  else if LApi or LStr then
    AddRow(Result, 'Further static assessment', 'advisable', 'the calls without a name are still open');
  if LHypo = 0 then
  begin
    if Result.NeedsMore and (AInput.DecryptedTexts >= 8) then
      Result.Summary := 'No hypothesis was made, but this must not be read as "harmless": the calls of the program have no names, and the decrypted texts have to be read (the hypotheses did not use them).'
    else if Result.NeedsMore then
      Result.Summary := 'No hypothesis was made, but this must not be read as "harmless": the tool saw too little (see the rows rated low or insufficient).'
    else
      Result.Summary := 'No hypothesis was made, and the imports and texts were visible: nothing in the facts carries a statement.';
  end
  else
    Result.Summary := 'Hypotheses were made; the rows below say how much of the file was visible for them.';
end;

function VisibilityText(const AVisibility: TVisibility): string;
var
  I: Integer;
begin
  Result := AVisibility.Summary + #10;
  for I := 0 to High(AVisibility.Rows) do
    Result := Result + '- ' + AVisibility.Rows[I].Measure + ': ' + AVisibility.Rows[I].Rating + ' (' + AVisibility.Rows[I].Basis + ')' + #10;
end;

end.
