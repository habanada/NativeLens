// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.RoutineDiff;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Which routines of a program are the same, changed, new or gone in a second version or variant of it. The two programs are not compared byte for byte (an
// address that moves by one byte would change everything): the reading of the code that the run of --auto writes (<name>.ai\routines-NN.pas, the pseudo
// Pascal of every routine of the program) is compared, after the addresses and the numbered names of unknown routines (Sub_00401234) have been taken out.
// A routine is matched in three rounds: by its name (when the program carries names: Delphi, symbols), by identical text (a routine that moved or was
// renamed), and by the share of lines that two routines have in common (a changed routine). What is left is new (only in the second program) or gone
// (only in the first). Nothing is run; this reads text files.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TDiffRoutine = record
    Name: string;           // '' for a routine without a name
    Address: string;
    Lines: TArray<string>;  // the normalized body
    Hash: Cardinal;         // of all normalized lines
    LineHashes: TArray<Cardinal>;   // sorted, one entry per distinct line
  end;
  TDiffRoutines = array of TDiffRoutine;

  TDiffKind = (dkSame, dkSameMoved, dkChanged, dkNew, dkGone);

  TDiffEntry = record
    Kind: TDiffKind;
    OldName, OldAddress: string;
    NewName, NewAddress: string;
    Similarity: Integer;    // percent, for changed routines
    Lines: Integer;         // size of the routine (the longer one)
  end;
  TDiffEntries = array of TDiffEntry;

  TDiffResult = record
    OldCount, NewCount: Integer;
    Same, SameMoved, Changed, New, Gone: Integer;
    Entries: TDiffEntries;
    Note: string;
  end;

// the routines of the folder <name>.ai (all routines-NN.pas files); AMax limits the number read
function LoadRoutines(const AFolder: string; AMax: Integer; out ANote: string): TDiffRoutines;

// the routines of one text (for the tests)
function ParseRoutines(const AText: string): TDiffRoutines;

function DiffRoutines(const AOld, ANew: TDiffRoutines): TDiffResult;

function DiffReportMd(const AOldName, ANewName: string; const AResult: TDiffResult; AMaxLines: Integer): string;
function DiffReportCsv(const AResult: TDiffResult): string;

implementation

uses
  {$IFDEF FPC}Math, StrUtils{$ELSE}System.Math, System.StrUtils{$ENDIF};

{$IFNDEF FPC}
type
  PtrInt = NativeInt;
{$ENDIF}

function IfThenS(ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then Result := AYes else Result := ANo;
end;

const
  MaxRoutines = 60000;
  SimilarityLimit = 60;       // percent of the lines that two routines share to be called "the same routine, changed"
  CommonLine = 40;            // a line that is in more routines than this says nothing about which routine is which

function Fnv(const S: string): Cardinal;
var
  I: Integer;
  H: UInt64;
begin
  H := $811C9DC5;
  for I := 1 to Length(S) do
  begin
    H := H xor UInt64(Ord(S[I]) and $FFFF);
    H := (H * $01000193) and $FFFFFFFF;
  end;
  Result := Cardinal(H);
end;

function IsHexDigit(C: Char): Boolean;
begin
  Result := CharInSet(C, ['0'..'9', 'a'..'f', 'A'..'F']);
end;

// a line without comments, addresses and the numbers of unknown routines; '' if nothing is left
function NormalizeLine(const ALine: string): string;
var
  S, LOut: string;
  I, J, P: Integer;
begin
  S := Trim(ALine);
  if S = '' then Exit('');
  if Copy(S, 1, 2) = '//' then Exit('');
  // a comment at the end: "...;  // 0046365D"; a // inside a string literal is not taken for one
  P := 0;
  J := 0;
  for I := 1 to Length(S) do
  begin
    if S[I] = '''' then J := 1 - J;
    if (J = 0) and (I < Length(S)) and (S[I] = '/') and (S[I + 1] = '/') then
    begin
      P := I;
      Break;
    end;
  end;
  if P > 0 then S := Trim(Copy(S, 1, P - 1));
  LOut := '';
  I := 1;
  while I <= Length(S) do
  begin
    // Sub_00401234 -> Sub_
    if (Copy(S, I, 4) = 'Sub_') and (I + 4 <= Length(S)) and IsHexDigit(S[I + 4]) then
    begin
      J := I + 4;
      while (J <= Length(S)) and IsHexDigit(S[J]) do Inc(J);
      if J - (I + 4) >= 6 then
      begin
        LOut := LOut + 'Sub_';
        I := J;
        Continue;
      end;
    end;
    // $0045C784 or 0x45C784 -> $A (a number of five or more hex digits is an address)
    if (S[I] = '$') or ((S[I] = '0') and (I < Length(S)) and ((S[I + 1] = 'x') or (S[I + 1] = 'X'))) then
    begin
      if S[I] = '$' then J := I + 1 else J := I + 2;
      P := J;
      while (J <= Length(S)) and IsHexDigit(S[J]) do Inc(J);
      if J - P >= 5 then
      begin
        LOut := LOut + '$A';
        I := J;
        Continue;
      end;
    end;
    // blanks in a row are one
    if (S[I] = ' ') and (LOut <> '') and (LOut[Length(LOut)] = ' ') then
    begin
      Inc(I);
      Continue;
    end;
    LOut := LOut + S[I];
    Inc(I);
  end;
  Result := LOut;
end;

procedure SortCardinals(var A: TArray<Cardinal>; L, R: Integer);
var
  I, J: Integer;
  P, T: Cardinal;
begin
  I := L;
  J := R;
  P := A[(L + R) div 2];
  repeat
    while A[I] < P do Inc(I);
    while A[J] > P do Dec(J);
    if I <= J then
    begin
      T := A[I];
      A[I] := A[J];
      A[J] := T;
      Inc(I);
      Dec(J);
    end;
  until I > J;
  if L < J then SortCardinals(A, L, J);
  if I < R then SortCardinals(A, I, R);
end;

procedure Finish(var R: TDiffRoutine; const ALines: TStringList);
var
  I, N: Integer;
  H: UInt64;
  LHashes: TArray<Cardinal>;
begin
  SetLength(R.Lines, ALines.Count);
  SetLength(LHashes, ALines.Count);
  H := 0;
  N := 0;
  for I := 0 to ALines.Count - 1 do
  begin
    R.Lines[I] := ALines[I];
    LHashes[I] := Fnv(ALines[I]);
    H := (H * 31 + LHashes[I]) and $FFFFFFFF;
  end;
  R.Hash := Cardinal(H);
  if Length(LHashes) > 1 then SortCardinals(LHashes, 0, High(LHashes));
  // distinct
  SetLength(R.LineHashes, Length(LHashes));
  for I := 0 to High(LHashes) do
    if (I = 0) or (LHashes[I] <> LHashes[I - 1]) then
    begin
      R.LineHashes[N] := LHashes[I];
      Inc(N);
    end;
  SetLength(R.LineHashes, N);
end;

function IsUnnamed(const AName: string): Boolean;
begin
  Result := (AName = '') or ((SameText(Copy(AName, 1, 4), 'Sub_')) and (Length(AName) >= 10)) or (SameText(Copy(AName, 1, 4), 'loc_'));
end;

function ParseRoutines(const AText: string): TDiffRoutines;
var
  LLines, LBody: TStringList;
  I, P, Q, LCount: Integer;
  LLine, LName, LAddr, LNorm: string;
  LCurrent: TDiffRoutine;
  LOpen: Boolean;

  procedure Close;
  begin
    if not LOpen then Exit;
    Finish(LCurrent, LBody);
    if LCount >= Length(Result) then SetLength(Result, Length(Result) * 2 + 64);
    Result[LCount] := LCurrent;
    Inc(LCount);
    LOpen := False;
    LBody.Clear;
  end;

begin
  Result := nil;
  LCount := 0;
  LOpen := False;
  LLines := TStringList.Create;
  LBody := TStringList.Create;
  try
    LLines.Text := AText;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      if Copy(LLine, 1, 8) = '// =====' then
      begin
        Close;
        // "// ===== TForm1.btn1Click  0x463604 .. 0x463720  confidence: low  callers: ..."
        LName := Trim(Copy(LLine, 9, MaxInt));
        P := Pos('  0x', LName);
        LAddr := '';
        if P > 0 then
        begin
          Q := PosEx(' ', LName, P + 4);
          if Q = 0 then Q := Length(LName) + 1;
          LAddr := Copy(LName, P + 2, Q - P - 2);
          LName := Trim(Copy(LName, 1, P - 1));
        end;
        LCurrent := Default(TDiffRoutine);
        if IsUnnamed(LName) then LCurrent.Name := '' else LCurrent.Name := LName;
        LCurrent.Address := LAddr;
        LOpen := True;
        Continue;
      end;
      if LOpen then
      begin
        LNorm := NormalizeLine(LLine);
        if LNorm <> '' then LBody.Add(LNorm);
      end;
    end;
    Close;
  finally
    LLines.Free;
    LBody.Free;
  end;
  SetLength(Result, LCount);
end;

function LoadRoutines(const AFolder: string; AMax: Integer; out ANote: string): TDiffRoutines;
var
  SR: TSearchRec;
  LFiles: TStringList;
  I: Integer;
  LText: TStringList;
  LPart: TDiffRoutines;
  J, LCount: Integer;
begin
  Result := nil;
  ANote := '';
  LCount := 0;
  LFiles := TStringList.Create;
  LText := TStringList.Create;
  try
    if FindFirst(IncludeTrailingPathDelimiter(AFolder) + 'routines-*.pas', faAnyFile, SR) = 0 then
    begin
      repeat
        LFiles.Add(SR.Name);
      until FindNext(SR) <> 0;
      FindClose(SR);
    end;
    LFiles.Sort;
    if LFiles.Count = 0 then
    begin
      ANote := 'no routines-NN.pas in ' + AFolder + ' (the run of --auto needs the step "pseudo --ai" before)';
      Exit;
    end;
    for I := 0 to LFiles.Count - 1 do
    begin
      LText.LoadFromFile(IncludeTrailingPathDelimiter(AFolder) + LFiles[I]);
      LPart := ParseRoutines(LText.Text);
      for J := 0 to High(LPart) do
      begin
        if LCount >= AMax then
        begin
          ANote := 'only the first ' + IntToStr(AMax) + ' routines were read';
          SetLength(Result, LCount);
          Exit;
        end;
        if LCount >= Length(Result) then SetLength(Result, Length(Result) * 2 + 256);
        Result[LCount] := LPart[J];
        Inc(LCount);
      end;
    end;
    SetLength(Result, LCount);
  finally
    LFiles.Free;
    LText.Free;
  end;
end;

function SameLines(const A, B: TDiffRoutine): Boolean;
var
  I: Integer;
begin
  if (A.Hash <> B.Hash) or (Length(A.Lines) <> Length(B.Lines)) then Exit(False);
  for I := 0 to High(A.Lines) do
    if A.Lines[I] <> B.Lines[I] then Exit(False);
  Result := True;
end;

// the share of the lines that two routines have in common, in percent (distinct lines, both sorted)
function Similarity(const A, B: TDiffRoutine): Integer;
var
  I, J, LShared, LTotal: Integer;
begin
  I := 0;
  J := 0;
  LShared := 0;
  while (I < Length(A.LineHashes)) and (J < Length(B.LineHashes)) do
    if A.LineHashes[I] = B.LineHashes[J] then begin Inc(LShared); Inc(I); Inc(J); end
    else if A.LineHashes[I] < B.LineHashes[J] then Inc(I)
    else Inc(J);
  LTotal := Length(A.LineHashes) + Length(B.LineHashes) - LShared;
  if LTotal = 0 then Exit(100);
  Result := LShared * 100 div LTotal;
end;

procedure AddEntry(var R: TDiffResult; AKind: TDiffKind; const AOld, ANew: TDiffRoutine; ASim: Integer; AHasOld, AHasNew: Boolean);
begin
  SetLength(R.Entries, Length(R.Entries) + 1);
  with R.Entries[High(R.Entries)] do
  begin
    Kind := AKind;
    if AHasOld then begin OldName := AOld.Name; OldAddress := AOld.Address; end;
    if AHasNew then begin NewName := ANew.Name; NewAddress := ANew.Address; end;
    Similarity := ASim;
    Lines := Max(Length(AOld.Lines) * Ord(AHasOld), Length(ANew.Lines) * Ord(AHasNew));
  end;
  case AKind of
    dkSame: Inc(R.Same);
    dkSameMoved: Inc(R.SameMoved);
    dkChanged: Inc(R.Changed);
    dkNew: Inc(R.New);
    dkGone: Inc(R.Gone);
  end;
end;

function DiffRoutines(const AOld, ANew: TDiffRoutines): TDiffResult;
var
  LOldUsed, LNewUsed: array of Boolean;
  LNames, LHashes, LIndex: TStringList;
  I, J, K, LBest, LBestSim, LSim, LPos, LCount: Integer;
  LVotes: array of Integer;
  LTouched: TArray<Integer>;
  LVote: Integer;
  LKey: string;
  LNone: TDiffRoutine;
  LOrder: TStringList;
  LSorted: TDiffEntries;
begin
  Result := Default(TDiffResult);
  LNone := Default(TDiffRoutine);
  Result.OldCount := Length(AOld);
  Result.NewCount := Length(ANew);
  SetLength(LOldUsed, Length(AOld));
  SetLength(LNewUsed, Length(ANew));
  // round 1: by name (the second and later routines of the same name are matched in order)
  LNames := TStringList.Create;
  try
    LNames.CaseSensitive := True;
    for I := 0 to High(AOld) do
      if AOld[I].Name <> '' then
        LNames.AddObject(AOld[I].Name, TObject(PtrInt(I)));
    for J := 0 to High(ANew) do
      if ANew[J].Name <> '' then
      begin
        LPos := -1;
        for K := 0 to LNames.Count - 1 do
          if (LNames[K] = ANew[J].Name) and not LOldUsed[Integer(PtrInt(LNames.Objects[K]))] then
          begin
            LPos := K;
            Break;
          end;
        if LPos >= 0 then
        begin
          I := Integer(PtrInt(LNames.Objects[LPos]));
          LOldUsed[I] := True;
          LNewUsed[J] := True;
          if SameLines(AOld[I], ANew[J]) then
            AddEntry(Result, dkSame, AOld[I], ANew[J], 100, True, True)
          else
            AddEntry(Result, dkChanged, AOld[I], ANew[J], Similarity(AOld[I], ANew[J]), True, True);
        end;
      end;
  finally
    LNames.Free;
  end;
  // round 2: identical text (moved or renamed); the key is the hash and the number of lines
  LHashes := TStringList.Create;
  try
    LHashes.Sorted := True;
    LHashes.Duplicates := dupAccept;
    for I := 0 to High(AOld) do
      if not LOldUsed[I] and (Length(AOld[I].Lines) >= 2) then
        LHashes.AddObject(IntToHex(AOld[I].Hash, 8) + '/' + IntToStr(Length(AOld[I].Lines)), TObject(PtrInt(I)));
    for J := 0 to High(ANew) do
      if not LNewUsed[J] and (Length(ANew[J].Lines) >= 2) then
      begin
        LKey := IntToHex(ANew[J].Hash, 8) + '/' + IntToStr(Length(ANew[J].Lines));
        if LHashes.Find(LKey, LPos) then
        begin
          // the first unused routine with this key that really has the same lines
          K := LPos;
          while (K < LHashes.Count) and (LHashes[K] = LKey) do
          begin
            I := Integer(PtrInt(LHashes.Objects[K]));
            if not LOldUsed[I] and SameLines(AOld[I], ANew[J]) then
            begin
              LOldUsed[I] := True;
              LNewUsed[J] := True;
              AddEntry(Result, dkSameMoved, AOld[I], ANew[J], 100, True, True);
              Break;
            end;
            Inc(K);
          end;
        end;
      end;
  finally
    LHashes.Free;
  end;
  // round 3: the share of common lines. An index from each line (that is not everywhere) to the old routines that have it; every new routine counts the lines
  // it shares with each of them and compares the best few
  LIndex := TStringList.Create;
  try
    LIndex.Sorted := True;
    LIndex.Duplicates := dupAccept;
    for I := 0 to High(AOld) do
      if not LOldUsed[I] then
        for K := 0 to High(AOld[I].LineHashes) do
          LIndex.AddObject(IntToHex(AOld[I].LineHashes[K], 8), TObject(PtrInt(I)));
    SetLength(LVotes, Length(AOld));
    for J := 0 to High(ANew) do
    begin
      if LNewUsed[J] or (Length(ANew[J].LineHashes) = 0) then Continue;
      SetLength(LTouched, 0);
      for K := 0 to High(ANew[J].LineHashes) do
      begin
        LKey := IntToHex(ANew[J].LineHashes[K], 8);
        if not LIndex.Find(LKey, LPos) then Continue;
        // the number of routines that have the line
        LCount := 0;
        while (LPos + LCount < LIndex.Count) and (LIndex[LPos + LCount] = LKey) do Inc(LCount);
        if LCount > CommonLine then Continue;
        for I := 0 to LCount - 1 do
        begin
          LVote := Integer(PtrInt(LIndex.Objects[LPos + I]));
          if LVotes[LVote] = 0 then
          begin
            SetLength(LTouched, Length(LTouched) + 1);
            LTouched[High(LTouched)] := LVote;
          end;
          Inc(LVotes[LVote]);
        end;
      end;
      // the five best by votes
      LBest := -1;
      LBestSim := -1;
      for K := 0 to Min(High(LTouched), 4000) do
      begin
        I := LTouched[K];
        if not LOldUsed[I] and (LVotes[I] * 100 >= Max(Length(ANew[J].LineHashes), 1) * (SimilarityLimit div 2)) then
        begin
          LSim := Similarity(AOld[I], ANew[J]);
          if LSim > LBestSim then
          begin
            LBestSim := LSim;
            LBest := I;
          end;
        end;
      end;
      for K := 0 to High(LTouched) do LVotes[LTouched[K]] := 0;
      if (LBest >= 0) and (LBestSim >= SimilarityLimit) then
      begin
        LOldUsed[LBest] := True;
        LNewUsed[J] := True;
        AddEntry(Result, dkChanged, AOld[LBest], ANew[J], LBestSim, True, True);
      end;
    end;
  finally
    LIndex.Free;
  end;
  // what is left
  for I := 0 to High(AOld) do
    if not LOldUsed[I] then AddEntry(Result, dkGone, AOld[I], LNone, 0, True, False);
  for J := 0 to High(ANew) do
    if not LNewUsed[J] then AddEntry(Result, dkNew, LNone, ANew[J], 0, False, True);
  // the order of the report: by kind, the changed ones with the least in common first, then the bigger routines first
  LOrder := TStringList.Create;
  try
    for I := 0 to High(Result.Entries) do
      LOrder.AddObject(IntToStr(Ord(Result.Entries[I].Kind)) + IntToHex(Result.Entries[I].Similarity, 3) + IntToHex(999999 - Min(Result.Entries[I].Lines, 999999), 6) + IntToHex(I, 8), TObject(PtrInt(I)));
    LOrder.Sort;
    SetLength(LSorted, Length(Result.Entries));
    for I := 0 to LOrder.Count - 1 do
      LSorted[I] := Result.Entries[Integer(PtrInt(LOrder.Objects[I]))];
    Result.Entries := LSorted;
  finally
    LOrder.Free;
  end;
end;

function KindText(AKind: TDiffKind): string;
begin
  case AKind of
    dkSame: Result := 'same';
    dkSameMoved: Result := 'same, moved or renamed';
    dkChanged: Result := 'changed';
    dkNew: Result := 'new';
  else
    Result := 'gone';
  end;
end;

function Cell(const AName, AAddress: string): string;
begin
  if AName <> '' then Result := AName else Result := '(no name)';
  if AAddress <> '' then Result := Result + ' ' + AAddress;
end;

function DiffReportMd(const AOldName, ANewName: string; const AResult: TDiffResult; AMaxLines: Integer): string;
var
  I, LShown: Integer;
  LKinds: array[0..3] of TDiffKind;
  K: Integer;
  LTitles: array[0..3] of string;
begin
  Result := '# Routines: ' + AOldName + ' -> ' + ANewName + sLineBreak + sLineBreak +
    'Read from the pseudo Pascal of both programs (addresses and unnamed call targets taken out); nothing was run.' + sLineBreak + sLineBreak +
    '| | Routines |' + sLineBreak + '| --- | --- |' + sLineBreak +
    '| first program | ' + IntToStr(AResult.OldCount) + ' |' + sLineBreak +
    '| second program | ' + IntToStr(AResult.NewCount) + ' |' + sLineBreak +
    '| same | ' + IntToStr(AResult.Same) + ' |' + sLineBreak +
    '| same, moved or renamed | ' + IntToStr(AResult.SameMoved) + ' |' + sLineBreak +
    '| changed | ' + IntToStr(AResult.Changed) + ' |' + sLineBreak +
    '| new in the second | ' + IntToStr(AResult.New) + ' |' + sLineBreak +
    '| gone from the first | ' + IntToStr(AResult.Gone) + ' |' + sLineBreak + sLineBreak;
  if AResult.NewCount + AResult.OldCount > 0 then
    Result := Result + 'Share of the second program that is unchanged: ' +
      IntToStr((AResult.Same + AResult.SameMoved) * 100 div Max(AResult.NewCount, 1)) + ' % of its routines.' + sLineBreak + sLineBreak;
  LKinds[0] := dkChanged; LTitles[0] := 'Changed routines (most different first)';
  LKinds[1] := dkNew; LTitles[1] := 'New routines';
  LKinds[2] := dkGone; LTitles[2] := 'Gone routines';
  LKinds[3] := dkSameMoved; LTitles[3] := 'Same routines that moved or were renamed';
  for K := 0 to 3 do
  begin
    LShown := 0;
    Result := Result + '## ' + LTitles[K] + sLineBreak + sLineBreak + '| Before | After | Similarity | Lines |' + sLineBreak + '| --- | --- | --- | --- |' + sLineBreak;
    for I := 0 to High(AResult.Entries) do
      if AResult.Entries[I].Kind = LKinds[K] then
      begin
        if LShown >= AMaxLines then
        begin
          Result := Result + '| ... | ... | | |' + sLineBreak;
          Break;
        end;
        Result := Result + '| ' + StringReplace(Cell(AResult.Entries[I].OldName, AResult.Entries[I].OldAddress), '|', '/', [rfReplaceAll]) + ' | ' +
          StringReplace(Cell(AResult.Entries[I].NewName, AResult.Entries[I].NewAddress), '|', '/', [rfReplaceAll]) + ' | ' +
          IfThenS(LKinds[K] = dkChanged, IntToStr(AResult.Entries[I].Similarity) + ' %', '') + ' | ' + IntToStr(AResult.Entries[I].Lines) + ' |' + sLineBreak;
        Inc(LShown);
      end;
    Result := Result + sLineBreak;
  end;
end;

function DiffReportCsv(const AResult: TDiffResult): string;
var
  I: Integer;
  function Q(const S: string): string;
  begin
    Result := '"' + StringReplace(S, '"', '""', [rfReplaceAll]) + '"';
  end;
begin
  Result := 'kind,old_name,old_address,new_name,new_address,similarity,lines' + sLineBreak;
  for I := 0 to High(AResult.Entries) do
    with AResult.Entries[I] do
      Result := Result + KindText(Kind) + ',' + Q(OldName) + ',' + OldAddress + ',' + Q(NewName) + ',' + NewAddress + ',' + IntToStr(Similarity) + ',' + IntToStr(Lines) + sLineBreak;
end;

end.
