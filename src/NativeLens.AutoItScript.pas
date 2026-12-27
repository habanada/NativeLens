// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.AutoItScript;

// Reads an AutoIt script (text) that hides its own words: a function of the script decrypts the texts (XOR with a key that grows by a step per character) and every
// call "Decrypt ( "ab" & "cd" )" stands for a readable text (the name of an API, a file name). The function is found by its shape and applied to the calls; nothing is run.
// The decoded script shows what the script really calls, and the pattern "put data into memory, make it executable, jump into it" can be told.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TAutoItScriptReading = record
    // the name of the decrypting function ('' = none found)
    FunctionName: string;
    Key, Step: Integer;
    // how many calls were replaced by their text
    Replaced: Integer;
    // how many calls through an alias of Execute were replaced by the function name
    Aliased: Integer;
    // how many texts kept as hex (BinaryToString of a literal) were written out
    Folded: Integer;
    // '' or a note: the script hides code that is not read here
    Hidden: string;
    // the script with the decrypted texts in place of the calls
    Decoded: string;
    // '' or the evidence of a shellcode loader in the decoded script
    ShellcodeLoader: string;
  end;

function ReadAutoItScript(const AScript: string): TAutoItScriptReading;
// a data file that the script runs through its function: True and the bytes when the result is a program or hex text of one (see the implementation)
function DecryptAutoItFile(const ABytes: TBytes; const AKey, AStep: Integer; out AResult: TBytes): Boolean;

implementation

function IsIdentChar(const C: Char): Boolean;
begin
  Result := CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_']);
end;

// the text without blanks, lower case: the shapes of the function are searched in it
function Compact(const AText: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(AText) do
    if not CharInSet(AText[I], [' ', #9, #13, #10]) then
      Result := Result + LowerCase(AText[I]);
end;

function ReadNumber(const AText: string; var APos: Integer; out AValue: Integer): Boolean;
var
  LStart: Integer;
begin
  LStart := APos;
  while (APos <= Length(AText)) and CharInSet(AText[APos], ['0'..'9']) do
    Inc(APos);
  Result := (APos > LStart) and (APos - LStart <= 5);
  if Result then
    AValue := StrToInt(Copy(AText, LStart, APos - LStart))
  else
    AValue := 0;
end;

// the key and the step of a function body (compact text): "local$k=55 ... mod($k+13,256)"
function ReadKey(const ACompact: string; out AKey, AStep: Integer): Boolean;
var
  P, Q: Integer;
  LName: string;
begin
  Result := False;
  AKey := 0;
  AStep := 0;
  P := Pos('mod($', ACompact);
  if P = 0 then
    Exit;
  Inc(P, 5);
  Q := P;
  while (Q <= Length(ACompact)) and IsIdentChar(ACompact[Q]) do
    Inc(Q);
  LName := Copy(ACompact, P, Q - P);
  if LName = '' then
    Exit;
  if (Q > Length(ACompact)) or (ACompact[Q] <> '+') then
    Exit;
  Inc(Q);
  if not ReadNumber(ACompact, Q, AStep) then
    Exit;
  P := Pos('local$' + LName + '=', ACompact);
  if P = 0 then
    Exit;
  Q := P + Length('local$' + LName + '=');
  Result := ReadNumber(ACompact, Q, AKey);
end;

// the script was read as Windows-1252: a character above 255 is one of the 32 that sit at $80..$9F there
function ByteOfChar(const C: Char): Integer;
const
  Cp1252: array[0..31] of Word = ($20AC, $81, $201A, $0192, $201E, $2026, $2020, $2021, $02C6, $2030, $0160, $2039, $0152, $8D, $017D, $8F,
    $90, $2018, $2019, $201C, $201D, $2022, $2013, $2014, $02DC, $2122, $0161, $203A, $0153, $9D, $017E, $0178);
var
  I: Integer;
begin
  Result := Ord(C);
  if Result > 255 then
    for I := 0 to 31 do
      if Cp1252[I] = Result then
        Exit($80 + I);
  Result := Result and $FF;
end;

function DecryptText(const AText: string; const AKey, AStep: Integer): string;
var
  I, K: Integer;
begin
  K := AKey;
  SetLength(Result, Length(AText));
  for I := 1 to Length(AText) do
  begin
    Result[I] := Char(ByteOfChar(AText[I]) xor (K and $FF));
    K := (K + AStep) mod 256;
  end;
end;

// the function that decrypts: its name, key and step
function FindDecryptor(const AScript: string; out AName: string; out AKey, AStep: Integer): Boolean;
var
  LLower: string;
  P, Q, E, N: Integer;
  LBody: string;
begin
  Result := False;
  LLower := LowerCase(AScript);
  P := 1;
  while True do
  begin
    N := Pos('func ', Copy(LLower, P, MaxInt));
    if N = 0 then
      Exit;
    P := P + N - 1;
    // "Func" must start a line (not a part of "EndFunc")
    if (P > 1) and not CharInSet(LLower[P - 1], [#10, #13, ' ', #9]) then
    begin
      Inc(P, 5);
      Continue;
    end;
    Q := P + 5;
    while (Q <= Length(LLower)) and CharInSet(LLower[Q], [' ', #9]) do
      Inc(Q);
    E := Q;
    while (E <= Length(LLower)) and IsIdentChar(LLower[E]) do
      Inc(E);
    AName := Copy(AScript, Q, E - Q);
    N := Pos('endfunc', Copy(LLower, E, MaxInt));
    if N = 0 then
      Exit;
    LBody := Compact(Copy(AScript, E, N - 1));
    if (Pos('chr(bitxor(', LBody) > 0) and (Pos('asc(stringmid(', LBody) > 0) and ReadKey(LBody, AKey, AStep) and (AName <> '') then
      Exit(True);
    P := E + N;
  end;
end;

// one string literal at APos ("..." or '...'); the text without the quotes
function ReadLiteral(const AScript: string; var APos: Integer; out AText: string): Boolean;
var
  LQuote: Char;
begin
  Result := False;
  AText := '';
  if (APos > Length(AScript)) or not CharInSet(AScript[APos], ['"', '''']) then
    Exit;
  LQuote := AScript[APos];
  Inc(APos);
  while APos <= Length(AScript) do
  begin
    if AScript[APos] = LQuote then
    begin
      if (APos < Length(AScript)) and (AScript[APos + 1] = LQuote) then
      begin
        AText := AText + LQuote;
        Inc(APos, 2);
        Continue;
      end;
      Inc(APos);
      Exit(True);
    end;
    if CharInSet(AScript[APos], [#10, #13]) then
      Exit;
    AText := AText + AScript[APos];
    Inc(APos);
  end;
end;

procedure SkipBlanks(const AScript: string; var APos: Integer);
begin
  while (APos <= Length(AScript)) and CharInSet(AScript[APos], [' ', #9]) do
    Inc(APos);
end;

function AutoItLiteral(const AText: string): string;
begin
  Result := '"' + StringReplace(AText, '"', '""', [rfReplaceAll]) + '"';
end;

// A file that the script reads as text and runs through its function: FileRead gives one character per UTF-8 sequence (the script wrote Chr values up to 255), so the bytes are
// read as UTF-8 first (a character above 255 is one of the Windows-1252 ones), then the key is applied per character. The result counts when it is text of hex digits ("0x558B...",
// written as the bytes) or starts with MZ; a file that the script never decrypts (data for the shellcode) gives noise and is not kept.
function DecryptAutoItFile(const ABytes: TBytes; const AKey, AStep: Integer; out AResult: TBytes): Boolean;
var
  LChars: array of Integer;
  I, J, K, LCount, LValue, LLen: Integer;
  LText: string;
  C: Integer;
  LDigits: Integer;
begin
  Result := False;
  SetLength(AResult, 0);
  SetLength(LChars, Length(ABytes));
  LCount := 0;
  I := 0;
  if (Length(ABytes) >= 3) and (ABytes[0] = $EF) and (ABytes[1] = $BB) and (ABytes[2] = $BF) then
    I := 3;
  while I < Length(ABytes) do
  begin
    C := ABytes[I];
    LLen := 1;
    LValue := C;
    if (C >= $C2) and (C <= $DF) and (I + 1 < Length(ABytes)) and ((ABytes[I + 1] and $C0) = $80) then
    begin
      LValue := ((C and $1F) shl 6) or (ABytes[I + 1] and $3F);
      LLen := 2;
    end
    else if (C >= $E0) and (C <= $EF) and (I + 2 < Length(ABytes)) and ((ABytes[I + 1] and $C0) = $80) and ((ABytes[I + 2] and $C0) = $80) then
    begin
      LValue := ((C and $0F) shl 12) or ((ABytes[I + 1] and $3F) shl 6) or (ABytes[I + 2] and $3F);
      LLen := 3;
    end;
    if LValue > 255 then
      LValue := ByteOfChar(Char(LValue));
    LChars[LCount] := LValue;
    Inc(LCount);
    Inc(I, LLen);
  end;
  K := AKey;
  SetLength(LText, LCount);
  for I := 0 to LCount - 1 do
  begin
    LText[I + 1] := Char((LChars[I] xor (K and $FF)) and $FF);
    K := (K + AStep) mod 256;
  end;
  if (LCount > 2) and (LText[1] = '0') and (LText[2] = 'x') then
  begin
    LDigits := 0;
    for I := 3 to Length(LText) do
      if CharInSet(LText[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
        Inc(LDigits);
    if (LDigits = Length(LText) - 2) and (LDigits mod 2 = 0) and (LDigits > 0) then
    begin
      SetLength(AResult, LDigits div 2);
      for I := 0 to High(AResult) do
        AResult[I] := StrToInt('$' + Copy(LText, 3 + I * 2, 2));
      Exit(True);
    end;
  end;
  if (LCount > 1) and (LText[1] = 'M') and (LText[2] = 'Z') then
  begin
    SetLength(AResult, LCount);
    for J := 0 to LCount - 1 do
      AResult[J] := Ord(LText[J + 1]);
    Result := True;
  end;
end;

function Has(const ALower, APart: string): Boolean;
begin
  Result := Pos(APart, ALower) > 0;
end;

// the position of the first API name AName at or after AFrom (0 = none)
function PosFrom(const AText, APart: string; const AFrom: Integer): Integer;
var
  N: Integer;
begin
  N := Pos(APart, Copy(AText, AFrom, MaxInt));
  if N = 0 then
    Result := 0
  else
    Result := AFrom + N - 1;
end;

// "VirtualProtect/VirtualAlloc", then a call that enters the memory (CallWindowProc, EnumWindows ...) within a short stretch, with DllStructGetPtr or the pointer of the
// struct just before: the calls that a loader does one after the other
function FindLoaderShape(const ALower: string): string;
const
  Protects: array[0..1] of string = ('virtualprotect', 'virtualalloc');
  Jumps: array[0..6] of string = ('callwindowproc', 'enumwindows', 'enumchildwindows', 'createthread', 'queueuserapc', 'enumsystemlocales', 'enumdesktops');
  Window = 700;
var
  A, B, P, J, Q, StartAt: Integer;
begin
  Result := '';
  for A := 0 to High(Protects) do
  begin
    StartAt := 1;
    while True do
    begin
      P := PosFrom(ALower, Protects[A], StartAt);
      if P = 0 then
        Break;
      for B := 0 to High(Jumps) do
      begin
        J := PosFrom(ALower, Jumps[B], P);
        if (J > 0) and (J - P < Window) then
        begin
          // the pointer of the struct is taken near the two calls
          Q := P - Window;
          if Q < 1 then
            Q := 1;
          if Pos('dllstructgetptr', Copy(ALower, Q, J - Q + Window)) > 0 then
            Exit('DllStructCreate and DllStructSetData put data into memory, ' + Protects[A] + ' makes it executable, ' + Jumps[B] + ' enters it');
        end;
      end;
      StartAt := P + 1;
    end;
  end;
end;

// "0x41424344" -> "ABCD" (printable text only: code and names; other bytes are no sign of a text)
function HexToText(const AHex: string; out AText: string): Boolean;
var
  I, V: Integer;
begin
  AText := '';
  Result := False;
  if (Length(AHex) < 4) or (Length(AHex) mod 2 <> 0) or (Copy(AHex, 1, 2) <> '0x') then
    Exit;
  for I := 0 to (Length(AHex) - 2) div 2 - 1 do
  begin
    if not CharInSet(AHex[3 + I * 2], ['0'..'9', 'a'..'f', 'A'..'F']) or not CharInSet(AHex[4 + I * 2], ['0'..'9', 'a'..'f', 'A'..'F']) then
      Exit;
    V := StrToInt('$' + Copy(AHex, 3 + I * 2, 2));
    if not ((V in [9, 10, 13]) or ((V >= 32) and (V < 127))) then
      Exit;
    AText := AText + Char(V);
  end;
  Result := True;
end;

// a text that can stand in the script in place of a call "alias ( "text" )": a name of a function or a macro
function IsPlainName(const AText: string): Boolean;
var
  I: Integer;
begin
  Result := AText <> '';
  for I := 1 to Length(AText) do
    if not (IsIdentChar(AText[I]) or ((I = 1) and (AText[I] = '@'))) then
      Exit(False);
end;

// Every call "AName ( "ab" & "cd" )" in the script is replaced: by the decrypted text as a literal (ADecrypt), or by the text itself where it is a plain name
// (the alias that holds Execute: alias ( "StringRight" ) is the function StringRight). AMode: 0 the name, 1 decrypted, 2 hex text (BinaryToString ( "0x4142" ) is "AB").
function ReplaceCalls(const AScript, AName: string; const AMode: Integer; const AKey, AStep: Integer; var ACount: Integer): string;
var
  LLower, LNameLower, LText, LPiece, LResult, LHexText: string;
  P, Q, LAt: Integer;
  LOk: Boolean;
begin
  LLower := LowerCase(AScript);
  LNameLower := LowerCase(AName);
  LResult := '';
  P := 1;
  while P <= Length(AScript) do
  begin
    LAt := Pos(LNameLower, Copy(LLower, P, MaxInt));
    if LAt = 0 then
      Break;
    LAt := P + LAt - 1;
    Q := LAt + Length(AName);
    // a whole word
    if ((LAt > 1) and IsIdentChar(AScript[LAt - 1])) or ((Q <= Length(AScript)) and IsIdentChar(AScript[Q])) then
    begin
      LResult := LResult + Copy(AScript, P, Q - P);
      P := Q;
      Continue;
    end;
    SkipBlanks(AScript, Q);
    LOk := (Q <= Length(AScript)) and (AScript[Q] = '(');
    if LOk then
    begin
      Inc(Q);
      SkipBlanks(AScript, Q);
      LText := '';
      LOk := ReadLiteral(AScript, Q, LPiece);
      while LOk do
      begin
        LText := LText + LPiece;
        SkipBlanks(AScript, Q);
        if (Q <= Length(AScript)) and (AScript[Q] = '&') then
        begin
          Inc(Q);
          SkipBlanks(AScript, Q);
          LOk := ReadLiteral(AScript, Q, LPiece);
          if not LOk then
            Break;
          Continue;
        end;
        Break;
      end;
      if LOk then
      begin
        SkipBlanks(AScript, Q);
        LOk := (Q <= Length(AScript)) and (AScript[Q] = ')');
      end;
      if LOk and (AMode = 2) then
      begin
        LOk := HexToText(LText, LHexText);
        LText := LHexText;
      end;
    end;
    if LOk then
    begin
      if AMode = 2 then
        LResult := LResult + Copy(AScript, P, LAt - P) + AutoItLiteral(LText)
      else if AMode = 1 then
        LResult := LResult + Copy(AScript, P, LAt - P) + AutoItLiteral(DecryptText(LText, AKey, AStep))
      else if IsPlainName(LText) then
        LResult := LResult + Copy(AScript, P, LAt - P) + LText
      else
        LResult := LResult + Copy(AScript, P, LAt - P) + AutoItLiteral(LText);
      Inc(Q);
      P := Q;
      Inc(ACount);
    end
    else
    begin
      LResult := LResult + Copy(AScript, P, Q - P);
      P := Q;
    end;
  end;
  Result := LResult + Copy(AScript, P, MaxInt);
end;

// "$name ( ... )" becomes "target ( ... )" (the variable holds the name of a function)
function ReplaceVariableCalls(const AScript, AVariable, ATarget: string; var ACount: Integer): string;
var
  LLower, LNameLower, LResult: string;
  P, Q, LAt, R: Integer;
begin
  LLower := LowerCase(AScript);
  LNameLower := LowerCase(AVariable);
  LResult := '';
  P := 1;
  while P <= Length(AScript) do
  begin
    LAt := Pos(LNameLower, Copy(LLower, P, MaxInt));
    if LAt = 0 then
      Break;
    LAt := P + LAt - 1;
    Q := LAt + Length(AVariable);
    R := Q;
    SkipBlanks(AScript, R);
    if ((Q <= Length(AScript)) and IsIdentChar(AScript[Q])) or (R > Length(AScript)) or (AScript[R] <> '(') then
    begin
      LResult := LResult + Copy(AScript, P, Q - P);
      P := Q;
      Continue;
    end;
    LResult := LResult + Copy(AScript, P, LAt - P) + ATarget;
    P := Q;
    Inc(ACount);
  end;
  Result := LResult + Copy(AScript, P, MaxInt);
end;

// the variable that a line sets ("Global $A = ..."): its name with the dollar sign, and where the rest starts; '' when the line sets none
function SetVariable(const ALine: string; out ARest: string): string;
var
  P: Integer;
  LStart: string;
begin
  Result := '';
  ARest := '';
  P := 1;
  LStart := LowerCase(Copy(ALine, 1, 7));
  if Copy(LStart, 1, 7) = 'global ' then P := 8
  else if Copy(LStart, 1, 6) = 'local ' then P := 7
  else if Copy(LStart, 1, 4) = 'dim ' then P := 5
  else if Copy(LStart, 1, 7) = 'static ' then P := 8;
  if (P > Length(ALine)) or (ALine[P] <> '$') then
    Exit;
  Result := '$';
  Inc(P);
  while (P <= Length(ALine)) and IsIdentChar(ALine[P]) do
  begin
    Result := Result + ALine[P];
    Inc(P);
  end;
  if Length(Result) < 2 then
    Result := ''
  else
    ARest := Trim(Copy(ALine, P, MaxInt));
end;

// The functions that the script reaches through an alias of Execute:
//   Global $A = Execute ( "execute" )        $A ( "StringRight" ) is the function StringRight
//   Dim $B = $A ( "StringRight" )            (then) $B ( ... ) is StringRight ( ... ), when $B is set only once
function ResolveAliases(const AScript: string; out ACount: Integer): string;
var
  LLines, LAliases, LNames, LTargets: TStringList;
  I, P: Integer;
  LVar, LRest, LCompact: string;
begin
  ACount := 0;
  Result := AScript;
  LLines := TStringList.Create;
  LAliases := TStringList.Create;
  LNames := TStringList.Create;
  LTargets := TStringList.Create;
  try
    LLines.Text := AScript;
    for I := 0 to LLines.Count - 1 do
    begin
      LVar := SetVariable(Trim(LLines[I]), LRest);
      if (LVar <> '') and ((Compact(LRest) = '=execute("execute")') or (Compact(LRest) = '=execute')) then
        LAliases.Add(LVar);
    end;
    if LAliases.Count = 0 then
      Exit;
    for I := 0 to LAliases.Count - 1 do
      Result := ReplaceCalls(Result, LAliases[I], 0, 0, 0, ACount);
    LLines.Text := Result;
    LCompact := Compact(Result);
    for I := 0 to LLines.Count - 1 do
    begin
      LVar := SetVariable(Trim(LLines[I]), LRest);
      if (LVar = '') or (Length(LRest) < 2) or (LRest[1] <> '=') then
        Continue;
      LRest := Trim(Copy(LRest, 2, MaxInt));
      if not IsPlainName(LRest) or CharInSet(LRest[1], ['@', '0'..'9']) then
        Continue;
      // set once: "$name=" stands once in the text without blanks
      P := Pos(LowerCase(LVar) + '=', LCompact);
      if (P > 0) and (Pos(LowerCase(LVar) + '=', Copy(LCompact, P + 1, MaxInt)) = 0) then
      begin
        LNames.Add(LVar);
        LTargets.Add(LRest);
      end;
    end;
    for I := 0 to LNames.Count - 1 do
      Result := ReplaceVariableCalls(Result, LNames[I], LTargets[I], ACount);
  finally
    LTargets.Free;
    LNames.Free;
    LAliases.Free;
    LLines.Free;
  end;
end;

function ReadAutoItScript(const AScript: string): TAutoItScriptReading;
var
  LName, LLower: string;
  LKey, LStep, LAliasCount: Integer;
begin
  Result.FunctionName := '';
  Result.Key := 0;
  Result.Step := 0;
  Result.Replaced := 0;
  Result.Aliased := 0;
  Result.Folded := 0;
  Result.Hidden := '';
  Result.Decoded := AScript;
  Result.ShellcodeLoader := '';
  if FindDecryptor(AScript, LName, LKey, LStep) then
  begin
    Result.FunctionName := LName;
    Result.Key := LKey;
    Result.Step := LStep;
    Result.Decoded := ReplaceCalls(AScript, LName, 1, LKey, LStep, Result.Replaced);
  end;
  Result.Decoded := ResolveAliases(Result.Decoded, LAliasCount);
  Result.Aliased := LAliasCount;
  // a text kept as hex and turned back by BinaryToString: the code that it holds can be read (this does not run it)
  if LAliasCount > 0 then
    Result.Decoded := ReplaceCalls(Result.Decoded, 'BinaryToString', 2, 0, 0, Result.Folded);
  // code kept as hex text and run with Execute: not resolved here (the text is built by a function of the script)
  if (Result.Aliased > 0) and (Result.Folded > 0) then
    Result.Hidden := 'The script runs its own code as hex text through Execute (written out in the resolved script, ' + IntToStr(Result.Folded) + ' texts); the texts that its functions decrypt from hex and a key are not read here';
  // data in memory made executable and entered: the API names are read in the decoded script (the plain script has them in clear text anyway). The calls must
  // stand close together (a loader does them one after the other); the same API names far apart are the include files of AutoIt (memory and API helpers) that many
  // ordinary programs carry
  LLower := LowerCase(Result.Decoded);
  if Has(LLower, 'dllstructcreate') and Has(LLower, 'dllstructsetdata') then
    Result.ShellcodeLoader := FindLoaderShape(LLower);
end;

end.
