// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Refs;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What a line of text refers to: the places in it that a person could want to jump to. The findings, alerts and events of the programs are texts
// ("Scan: 2 modules patched ... at 0x00007FF6A1B2C3D4 in C:\Windows\System32\foo.dll (PID 4120)"); the windows offer to follow the references in them:
// an address (in the memory of a process, or an offset or RVA of a file), a file, a module name, a process.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TRefKind = (rkAddress, rkPath, rkModule, rkPid);

  TTextRef = record
    Kind: TRefKind;
    Text: string;             // as it stands in the text (an address without the 0x, a path, a module name, the number of the process)
    Address: UInt64;          // rkAddress: the value; rkPid: the process number
    Start, Length: Integer;   // where it is in the text (1 based)
  end;

// All references in the text, in the order in which they stand; every place only once. A path and the module name that ends it are one reference (the path).
function ExtractRefs(const AText: string): TArray<TTextRef>;

// A short text for a menu: "address 0x00007FF6A1B2C3D4", "file C:\...\foo.dll", "module foo.dll", "process 4120"
function RefMenuText(const ARef: TTextRef): string;

implementation

const
  ModuleExtensions: array[0..6] of string = ('.dll', '.exe', '.sys', '.ocx', '.drv', '.scr', '.cpl');

function IsHexChar(C: Char): Boolean;
begin
  Result := ((C >= '0') and (C <= '9')) or ((C >= 'a') and (C <= 'f')) or ((C >= 'A') and (C <= 'F'));
end;

function IsWordChar(C: Char): Boolean;
begin
  Result := ((C >= '0') and (C <= '9')) or ((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or (C = '_');
end;

function IsPathChar(C: Char): Boolean;
begin
  Result := IsWordChar(C) or (C = '\') or (C = '.') or (C = '-') or (C = ' ') or (C = '$') or (C = '~') or (C = '(') or (C = ')') or (C = '+') or (C = '#') or
    (C = '@') or (C = '{') or (C = '}') or (C = '!') or (C = '=');
end;

procedure Add(var AList: TArray<TTextRef>; const ARef: TTextRef);
var
  I: Integer;
begin
  // a place that overlaps an earlier one is not added again
  for I := 0 to High(AList) do
    if (ARef.Start < AList[I].Start + AList[I].Length) and (AList[I].Start < ARef.Start + ARef.Length) then
      Exit;
  SetLength(AList, System.Length(AList) + 1);
  AList[High(AList)] := ARef;
end;

function HasModuleExtension(const AText: string): Boolean;
var
  I: Integer;
  LLower: string;
begin
  LLower := LowerCase(AText);
  for I := 0 to High(ModuleExtensions) do
    if (System.Length(LLower) > System.Length(ModuleExtensions[I])) and
       (Copy(LLower, System.Length(LLower) - System.Length(ModuleExtensions[I]) + 1, MaxInt) = ModuleExtensions[I]) then
      Exit(True);
  Result := False;
end;

function ExtractRefs(const AText: string): TArray<TTextRef>;
var
  I, J, N, Digits, EndAt: Integer;
  Ref: TTextRef;
  Value: UInt64;
  HasLetter, HasDigit, Prefixed: Boolean;
  Token: string;
begin
  Result := nil;
  N := System.Length(AText);
  // 1. paths: a drive letter, a colon, a backslash, then path characters; the path ends at the last character that can end a file name
  I := 1;
  while I <= N - 2 do
  begin
    if ((AText[I] >= 'A') and (AText[I] <= 'Z') or (AText[I] >= 'a') and (AText[I] <= 'z')) and (AText[I + 1] = ':') and (AText[I + 2] = '\') and
       ((I = 1) or not IsWordChar(AText[I - 1])) then
    begin
      J := I + 3;
      while (J <= N) and IsPathChar(AText[J]) do Inc(J);
      EndAt := J - 1;
      // trailing blanks, dots and commas belong to the sentence
      while (EndAt > I + 2) and ((AText[EndAt] = ' ') or (AText[EndAt] = '.') or (AText[EndAt] = ',') or (AText[EndAt] = '(') or (AText[EndAt] = '=')) do Dec(EndAt);
      // a path with blanks in it is cut at the last blank that follows a file extension
      Token := Copy(AText, I, EndAt - I + 1);
      if Pos(' ', Token) > 0 then
      begin
        // keep up to the first extension that ends a word
        J := 0;
        EndAt := I + System.Length(Token) - 1;
        for J := 1 to System.Length(Token) do
          if (Token[J] = ' ') and (J > 4) and (Token[J - 1] <> '\') then
          begin
            // if the text in front of the blank ends in an extension, stop here
            if (Pos('.', Copy(Token, 1, J - 1)) > 0) and (J - LastDelimiter('.', Copy(Token, 1, J - 1)) <= 5) then
            begin
              EndAt := I + J - 2;
              Break;
            end;
          end;
        Token := Copy(AText, I, EndAt - I + 1);
      end;
      if System.Length(Token) > 3 then
      begin
        Ref.Kind := rkPath;
        Ref.Text := Token;
        Ref.Address := 0;
        Ref.Start := I;
        Ref.Length := System.Length(Token);
        Add(Result, Ref);
      end;
      I := I + System.Length(Token);
      if System.Length(Token) = 0 then Inc(I);
    end
    else
      Inc(I);
  end;
  // 2. addresses: 0x followed by 4 to 16 hex digits, or 8, 12 or 16 hex digits that are not part of a longer word and contain a letter or are written with 16 digits
  I := 1;
  while I <= N do
  begin
    if not IsHexChar(AText[I]) or ((I > 1) and IsWordChar(AText[I - 1]) and not ((AText[I - 1] = 'x') or (AText[I - 1] = 'X'))) then
    begin
      Inc(I);
      Continue;
    end;
    Prefixed := (I > 2) and ((AText[I - 1] = 'x') or (AText[I - 1] = 'X')) and (AText[I - 2] = '0');
    J := I;
    HasLetter := False;
    HasDigit := False;
    while (J <= N) and IsHexChar(AText[J]) do
    begin
      if ((AText[J] >= 'a') and (AText[J] <= 'f')) or ((AText[J] >= 'A') and (AText[J] <= 'F')) then HasLetter := True else HasDigit := True;
      Inc(J);
    end;
    Digits := J - I;
    // the hex digits must end the word
    if (J <= N) and IsWordChar(AText[J]) then
    begin
      I := J;
      Continue;
    end;
    if (Prefixed and (Digits >= 4) and (Digits <= 16)) or
       ((not Prefixed) and ((Digits = 16) or (((Digits = 8) or (Digits = 12)) and HasLetter and HasDigit))) then
    begin
      Token := Copy(AText, I, Digits);
      Value := 0;
      for N := 1 to Digits do
      begin
        if (Token[N] >= '0') and (Token[N] <= '9') then Value := (Value shl 4) or UInt64(Ord(Token[N]) - Ord('0'))
        else Value := (Value shl 4) or UInt64((Ord(UpCase(Token[N])) - Ord('A')) + 10);
      end;
      N := System.Length(AText);
      Ref.Kind := rkAddress;
      Ref.Text := Token;
      Ref.Address := Value;
      if Prefixed then Ref.Start := I - 2 else Ref.Start := I;
      Ref.Length := J - Ref.Start;
      Add(Result, Ref);
    end;
    I := J;
  end;
  // 3. processes: "PID 4120", "pid=4120", "process 4120"
  I := 1;
  while I <= N - 3 do
  begin
    if ((I = 1) or not IsWordChar(AText[I - 1])) and
       ((LowerCase(Copy(AText, I, 3)) = 'pid') or ((LowerCase(Copy(AText, I, 7)) = 'process') and (I + 7 <= N) and (AText[I + 7] = ' '))) then
    begin
      if LowerCase(Copy(AText, I, 3)) = 'pid' then J := I + 3 else J := I + 7;
      while (J <= N) and ((AText[J] = ' ') or (AText[J] = '=') or (AText[J] = ':')) do Inc(J);
      EndAt := J;
      while (EndAt <= N) and (AText[EndAt] >= '0') and (AText[EndAt] <= '9') do Inc(EndAt);
      if (EndAt > J) and (EndAt - J <= 10) then
      begin
        Ref.Kind := rkPid;
        Ref.Text := Copy(AText, J, EndAt - J);
        Ref.Address := StrToUInt64Def(Ref.Text, 0);
        Ref.Start := J;
        Ref.Length := EndAt - J;
        Add(Result, Ref);
        I := EndAt;
        Continue;
      end;
    end;
    Inc(I);
  end;
  // 4. module names: a word with an extension of a loadable file that is not already part of a path
  I := 1;
  while I <= N do
  begin
    if IsPathChar(AText[I]) and (AText[I] <> ' ') and (AText[I] <> '\') and ((I = 1) or not (IsPathChar(AText[I - 1]) and (AText[I - 1] <> ' '))) then
    begin
      J := I;
      while (J <= N) and IsPathChar(AText[J]) and (AText[J] <> ' ') and (AText[J] <> '\') do Inc(J);
      EndAt := J - 1;
      while (EndAt > I) and ((AText[EndAt] = '.') or (AText[EndAt] = ',')) do Dec(EndAt);
      Token := Copy(AText, I, EndAt - I + 1);
      if HasModuleExtension(Token) and (Pos('..', Token) = 0) then
      begin
        Ref.Kind := rkModule;
        Ref.Text := Token;
        Ref.Address := 0;
        Ref.Start := I;
        Ref.Length := System.Length(Token);
        Add(Result, Ref);
      end;
      I := J;
    end
    else
      Inc(I);
  end;
end;

function RefMenuText(const ARef: TTextRef): string;
begin
  case ARef.Kind of
    rkAddress: Result := 'address 0x' + UpperCase(ARef.Text);
    rkPath: Result := 'file ' + ARef.Text;
    rkModule: Result := 'module ' + ARef.Text;
    rkPid: Result := 'process ' + ARef.Text;
  else
    Result := ARef.Text;
  end;
end;

end.
