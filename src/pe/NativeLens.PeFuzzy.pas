// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeFuzzy;

{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

// Similarity hashes of a PE file: a context triggered piecewise hash (the
// ssdeep scheme: "blocksize:hash1:hash2", comparable with ssdeep output),
// per-section hashes and an export hash. Own implementation; two files are
// "similar" when FuzzyCompare gives a high score (0..100), not when the hashes
// are equal.

interface

uses
  System.SysUtils, NativeLens.PeTree;

// ssdeep style hash of ABytes[AOffset .. AOffset+ALength-1]; '' for empty input.
function FuzzyHash(const ABytes: TBytes; const AOffset: Int64 = 0; const ALength: Int64 = -1): string;
// 0..100; 0 when the hashes are not comparable (block sizes differ by more than a factor 2) or share no 7 characters.
function FuzzyCompare(const AFirst, ASecond: string): Integer;
// MD5 of the sorted, lower-case export names ("lib.name" without extension); '' when the file exports nothing.
function ExportHash(const AModel: TPeModel): string;

implementation

uses
  System.Classes, System.Math, System.Hash;

const
  SpamsumLength = 64;
  MinBlockSize = 3;
  RollingWindow = 7;
  HashPrime = $01000193;
  HashInit = $28021967;
  Base64Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

type
  TRoll = record
    H1, H2, H3: Cardinal;
    N: Cardinal;
    Window: array[0..RollingWindow - 1] of Byte;
    procedure Reset;
    function Next(const C: Byte): Cardinal;
  end;

procedure TRoll.Reset;
begin
  FillChar(Self, SizeOf(Self), 0);
end;

function TRoll.Next(const C: Byte): Cardinal;
begin
  H2 := H2 - H1;
  H2 := H2 + Cardinal(RollingWindow) * C;
  H1 := H1 + C;
  H1 := H1 - Window[N mod RollingWindow];
  Window[N mod RollingWindow] := C;
  Inc(N);
  H3 := H3 shl 5;
  H3 := H3 xor C;
  Result := H1 + H2 + H3;
end;

function FuzzyHash(const ABytes: TBytes; const AOffset: Int64; const ALength: Int64): string;
var
  LLength, LEnd, LBlock, I: Int64;
  LRoll: TRoll;
  LSum1, LSum2, LRolling: Cardinal;
  LFirst, LSecond: string;
  C: Byte;
begin
  Result := '';
  LLength := ALength;
  if LLength < 0 then
    LLength := Length(ABytes) - AOffset;
  if (AOffset < 0) or (AOffset >= Length(ABytes)) then
    Exit;
  if AOffset + LLength > Length(ABytes) then
    LLength := Length(ABytes) - AOffset;
  if LLength <= 0 then
    Exit;
  LEnd := AOffset + LLength;
  LBlock := MinBlockSize;
  while (LBlock * SpamsumLength < LLength) and (LBlock < High(Cardinal) div 2) do
    LBlock := LBlock * 2;
  repeat
    LFirst := '';
    LSecond := '';
    LRoll.Reset;
    LSum1 := HashInit;
    LSum2 := HashInit;
    LRolling := 0;
    I := AOffset;
    while I < LEnd do
    begin
      C := ABytes[I];
      LSum1 := (LSum1 * HashPrime) xor C;
      LSum2 := (LSum2 * HashPrime) xor C;
      LRolling := LRoll.Next(C);
      if LRolling mod Cardinal(LBlock) = Cardinal(LBlock) - 1 then
      begin
        if Length(LFirst) < SpamsumLength - 1 then
        begin
          LFirst := LFirst + Base64Chars[(LSum1 and 63) + 1];
          LSum1 := HashInit;
        end;
        if LRolling mod (Cardinal(LBlock) * 2) = Cardinal(LBlock) * 2 - 1 then
          if Length(LSecond) < SpamsumLength div 2 - 1 then
          begin
            LSecond := LSecond + Base64Chars[(LSum2 and 63) + 1];
            LSum2 := HashInit;
          end;
      end;
      Inc(I);
    end;
    if LRolling <> 0 then
    begin
      LFirst := LFirst + Base64Chars[(LSum1 and 63) + 1];
      LSecond := LSecond + Base64Chars[(LSum2 and 63) + 1];
    end;
    // too few pieces: the block size was too large, halve it and hash again
    if (LBlock > MinBlockSize) and (Length(LFirst) < SpamsumLength div 2) then
      LBlock := LBlock div 2
    else
      Break;
  until False;
  Result := IntToStr(LBlock) + ':' + LFirst + ':' + LSecond;
end;

// Runs of more than three equal characters count as three.
function Squeeze(const AText: string): string;
var
  I, LRun: Integer;
begin
  Result := '';
  LRun := 0;
  for I := 1 to Length(AText) do
  begin
    if (I > 1) and (AText[I] = AText[I - 1]) then
      Inc(LRun)
    else
      LRun := 1;
    if LRun <= 3 then
      Result := Result + AText[I];
  end;
end;

function HasCommonSubstring(const AFirst, ASecond: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if (Length(AFirst) < RollingWindow) or (Length(ASecond) < RollingWindow) then
    Exit;
  for I := 1 to Length(AFirst) - RollingWindow + 1 do
    if Pos(Copy(AFirst, I, RollingWindow), ASecond) > 0 then
      Exit(True);
end;

// insertions and deletions cost 1, a changed character costs 2
function EditDistance(const AFirst, ASecond: string): Integer;
var
  LPrevious, LCurrent: TArray<Integer>;
  I, J, LCost: Integer;
begin
  SetLength(LPrevious, Length(ASecond) + 1);
  SetLength(LCurrent, Length(ASecond) + 1);
  for J := 0 to Length(ASecond) do
    LPrevious[J] := J;
  for I := 1 to Length(AFirst) do
  begin
    LCurrent[0] := I;
    for J := 1 to Length(ASecond) do
    begin
      if AFirst[I] = ASecond[J] then
        LCost := 0
      else
        LCost := 2;
      LCurrent[J] := Min(Min(LPrevious[J] + 1, LCurrent[J - 1] + 1), LPrevious[J - 1] + LCost);
    end;
    LPrevious := Copy(LCurrent);
  end;
  Result := LPrevious[Length(ASecond)];
end;

function ScorePair(const AFirst, ASecond: string; const ABlock: Int64): Integer;
var
  LFirst, LSecond: string;
  LScore, LCap: Int64;
begin
  LFirst := Squeeze(AFirst);
  LSecond := Squeeze(ASecond);
  Result := 0;
  if (LFirst = '') or (LSecond = '') or not HasCommonSubstring(LFirst, LSecond) then
    Exit;
  LScore := EditDistance(LFirst, LSecond);
  LScore := LScore * SpamsumLength div (Length(LFirst) + Length(LSecond));
  LScore := 100 * LScore div SpamsumLength;
  if LScore > 100 then
    LScore := 100;
  LScore := 100 - LScore;
  // a small block size cannot prove a high similarity of short inputs
  LCap := ABlock div MinBlockSize * Min(Length(LFirst), Length(LSecond));
  if (ABlock < (99 + RollingWindow) div MinBlockSize) and (LScore > LCap) then
    LScore := LCap;
  Result := Integer(LScore);
end;

function SplitHash(const AHash: string; out ABlock: Int64; out AFirst, ASecond: string): Boolean;
var
  LParts: TArray<string>;
begin
  LParts := AHash.Split([':']);
  Result := (Length(LParts) >= 3) and TryStrToInt64(LParts[0], ABlock);
  if Result then
  begin
    AFirst := LParts[1];
    ASecond := LParts[2];
  end;
end;

function FuzzyCompare(const AFirst, ASecond: string): Integer;
var
  LBlock1, LBlock2: Int64;
  LA1, LA2, LB1, LB2: string;
begin
  Result := 0;
  if (AFirst = '') or (ASecond = '') then
    Exit;
  if not (SplitHash(AFirst, LBlock1, LA1, LA2) and SplitHash(ASecond, LBlock2, LB1, LB2)) then
    Exit;
  if LBlock1 = LBlock2 then
    Result := Max(ScorePair(LA1, LB1, LBlock1), ScorePair(LA2, LB2, LBlock1 * 2))
  else if LBlock1 = LBlock2 * 2 then
    Result := ScorePair(LA1, LB2, LBlock1)
  else if LBlock2 = LBlock1 * 2 then
    Result := ScorePair(LA2, LB1, LBlock2);
end;

function ExportHash(const AModel: TPeModel): string;
var
  LNode, LChild, LFunctions: TPeNode;
  LNames: TStringList;
  LField: TPeField;
begin
  Result := '';
  if (AModel = nil) or (AModel.Root = nil) then
    Exit;
  LFunctions := nil;
  for LNode in AModel.Root.Children do
    if LNode.Title = 'Exports' then
      for LChild in LNode.Children do
        if LChild.Title = 'Functions' then
          LFunctions := LChild;
  if LFunctions = nil then
    Exit;
  LNames := TStringList.Create;
  try
    LNames.Sorted := True;
    LNames.Duplicates := dupIgnore;
    for LField in LFunctions.Fields do
      if (LField.Name <> '') and (LField.Name[1] <> '(') then
        LNames.Add(LowerCase(LField.Name));
    if LNames.Count > 0 then
      Result := THashMD5.GetHashString(LNames.Text);
  finally
    LNames.Free;
  end;
end;

end.
