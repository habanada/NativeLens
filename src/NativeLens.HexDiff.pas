// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexDiff;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The differences of two byte strings at the same offsets (for the hex editor: a patched file against the original, two builds of a program). A run is a stretch of bytes
// that differ; runs with AMergeGap equal bytes or fewer between them are one run. When the lengths differ, the bytes of the longer one behind the end of the shorter one
// are the last run. DiffBytes moves nothing: a byte that was inserted shows as a difference from there to the end. DiffAligned finds the way back to the equal bytes after an
// insert, a delete or a change of the bytes (a run then says where its bytes are in the other string).
// The same code runs under Delphi and Free Pascal.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THexDiffRun = record
    Offset: Int64;
    Length: Int64;
    // how many bytes of the run really differ (the rest is merged equal bytes)
    Different: Int64;
    // the same place in the other string: DiffBytes has the same offset and length; DiffAligned the bytes that stand there instead (OtherLength 0: bytes were taken out,
    // Length 0: bytes were put in; the run is then a place between two bytes)
    OtherOffset: Int64;
    OtherLength: Int64;
  end;
  THexDiffRuns = TArray<THexDiffRun>;

  // up to ACount bytes from AOffset (fewer at the end, none behind it)
  THexDiffRead = function(const AOffset: Int64; const ACount: Integer): TBytes of object;
  // ADone bytes of the first string are compared, AFound runs were found; False stops
  THexDiffStep = function(const ADone: Int64; const AFound: Integer): Boolean of object;

  THexDiffResult = record
    Runs: THexDiffRuns;
    // the sum of the differing bytes (and of the bytes behind the end of the shorter one)
    TotalDifferent: Int64;
    // more runs than AMaxRuns: the list was cut
    Truncated: Boolean;
    LengthA, LengthB: Int64;
  end;

function DiffBytes(const A, B: TBytes; const AMergeGap: Integer = 8; const AMaxRuns: Integer = 100000): THexDiffResult;

// Replacing the bytes A[Offset, Length] with B[OtherOffset, OtherLength] for every run turns A into B. After a difference the next place is searched where AAnchor bytes are equal
// again (a change of the same size, bytes only in A, bytes only in B; the nearest one wins, AWindow bytes at most); when there is none the next 256 bytes count as changed.
function DiffAligned(const A, B: TBytes; const AMergeGap: Integer = 8; const AMaxRuns: Integer = 100000; const AWindow: Integer = 4096; const AAnchor: Integer = 16): THexDiffResult;

// DiffAligned for strings of any length: it compares one piece of ABlock bytes after the other and goes on from a place where both are equal again, so that bytes that were put
// in or taken out are followed through the whole strings. AStep may be nil; when it returns False the result has what was found so far and AStopped is the place in the first.
function DiffLong(const AReadA: THexDiffRead; const ALengthA: Int64; const AReadB: THexDiffRead; const ALengthB: Int64; const AStep: THexDiffStep; out AStopped: Int64;
  const AMergeGap: Integer = 8; const AMaxRuns: Integer = 100000; const ABlock: Integer = 8 * 1024 * 1024): THexDiffResult;

implementation

function Max64(const A, B: Int64): Int64;
begin
  if A > B then
    Result := A
  else
    Result := B;
end;

function DiffBytes(const A, B: TBytes; const AMergeGap: Integer; const AMaxRuns: Integer): THexDiffResult;
var
  LCommon, I, LRunStart, LLastDifferent: Int64;
  LCount, LDifferentInRun: Int64;

  procedure Close;
  begin
    if LRunStart < 0 then
      Exit;
    if Result.Truncated then
      Exit;
    if LCount >= AMaxRuns then
    begin
      Result.Truncated := True;
      LRunStart := -1;
      Exit;
    end;
    if LCount > High(Result.Runs) then
      SetLength(Result.Runs, Length(Result.Runs) * 2 + 64);
    Result.Runs[LCount].Offset := LRunStart;
    Result.Runs[LCount].Length := LLastDifferent - LRunStart + 1;
    Result.Runs[LCount].Different := LDifferentInRun;
    Result.Runs[LCount].OtherOffset := LRunStart;
    Result.Runs[LCount].OtherLength := Result.Runs[LCount].Length;
    Inc(LCount);
    LRunStart := -1;
  end;

begin
  Result := Default(THexDiffResult);
  Result.LengthA := Length(A);
  Result.LengthB := Length(B);
  LCommon := Length(A);
  if Length(B) < LCommon then
    LCommon := Length(B);
  LRunStart := -1;
  LLastDifferent := -1;
  LDifferentInRun := 0;
  LCount := 0;
  I := 0;
  while I < LCommon do
  begin
    if A[I] <> B[I] then
    begin
      // a run goes on when the next difference is within the gap
      if (LRunStart >= 0) and (I - LLastDifferent - 1 > AMergeGap) then
        Close;
      if LRunStart < 0 then
      begin
        LRunStart := I;
        LDifferentInRun := 0;
      end;
      LLastDifferent := I;
      Inc(LDifferentInRun);
      Inc(Result.TotalDifferent);
    end;
    Inc(I);
  end;
  Close;
  // the tail of the longer one
  if Length(A) <> Length(B) then
  begin
    if LCount >= AMaxRuns then
      Result.Truncated := True
    else
    begin
      if LCount > High(Result.Runs) then
        SetLength(Result.Runs, Length(Result.Runs) + 1);
      Result.Runs[LCount].Offset := LCommon;
      if Length(A) > Length(B) then
        Result.Runs[LCount].Length := Length(A) - LCommon
      else
        Result.Runs[LCount].Length := Length(B) - LCommon;
      Result.Runs[LCount].Different := Result.Runs[LCount].Length;
      Result.Runs[LCount].OtherOffset := LCommon;
      Result.Runs[LCount].OtherLength := Result.Runs[LCount].Length;
      Inc(Result.TotalDifferent, Result.Runs[LCount].Length);
      Inc(LCount);
    end;
  end;
  SetLength(Result.Runs, LCount);
end;

function DiffAligned(const A, B: TBytes; const AMergeGap: Integer; const AMaxRuns: Integer; const AWindow: Integer; const AAnchor: Integer): THexDiffResult;
var
  NA, NB, I, J, D, LFall: Int64;
  LCount: Int64;
  LOpen: Boolean;
  LAStart, LAEnd, LBStart, LBEnd, LDifferent: Int64;
  LFound: Boolean;

  // do the bytes from (AI, AJ) on match for the length of an anchor (or up to the end of both)?
  function Anchored(const AI, AJ: Int64): Boolean;
  var
    LLen, X: Int64;
  begin
    Result := False;
    if (AI >= NA) or (AJ >= NB) then
      Exit;
    LLen := NA - AI;
    if NB - AJ < LLen then
      LLen := NB - AJ;
    if LLen > AAnchor then
      LLen := AAnchor
    else if (LLen < AAnchor) and (NA - AI <> NB - AJ) then
      Exit;
    for X := 0 to LLen - 1 do
      if A[AI + X] <> B[AJ + X] then
        Exit;
    Result := True;
  end;

  procedure Close;
  begin
    if not LOpen then
      Exit;
    LOpen := False;
    if Result.Truncated then
      Exit;
    if LCount >= AMaxRuns then
    begin
      Result.Truncated := True;
      Exit;
    end;
    if LCount > High(Result.Runs) then
      SetLength(Result.Runs, Length(Result.Runs) * 2 + 64);
    Result.Runs[LCount].Offset := LAStart;
    Result.Runs[LCount].Length := LAEnd - LAStart;
    Result.Runs[LCount].OtherOffset := LBStart;
    Result.Runs[LCount].OtherLength := LBEnd - LBStart;
    Result.Runs[LCount].Different := LDifferent;
    Inc(Result.TotalDifferent, LDifferent);
    Inc(LCount);
  end;

  // a stretch of A and a stretch of B that do not match; stretches with AMergeGap or fewer equal bytes between them are one run
  procedure Hunk(const AAOff, AALen, ABOff, ABLen, ADifferent: Int64);
  begin
    if LOpen and (AAOff - LAEnd <= AMergeGap) then
    begin
      LAEnd := AAOff + AALen;
      LBEnd := ABOff + ABLen;
      Inc(LDifferent, ADifferent);
      Exit;
    end;
    Close;
    LOpen := True;
    LAStart := AAOff;
    LAEnd := AAOff + AALen;
    LBStart := ABOff;
    LBEnd := ABOff + ABLen;
    LDifferent := ADifferent;
  end;

  function CountDifferent(const AI, AJ, ALen: Int64): Int64;
  var
    X: Int64;
  begin
    Result := 0;
    for X := 0 to ALen - 1 do
      if A[AI + X] <> B[AJ + X] then
        Inc(Result);
  end;

begin
  Result := Default(THexDiffResult);
  NA := Length(A);
  NB := Length(B);
  Result.LengthA := NA;
  Result.LengthB := NB;
  LCount := 0;
  LOpen := False;
  I := 0;
  J := 0;
  while (I < NA) and (J < NB) and not Result.Truncated do
  begin
    if A[I] = B[J] then
    begin
      Inc(I);
      Inc(J);
      Continue;
    end;
    LFound := False;
    D := 1;
    while (D <= AWindow) and not LFound do
    begin
      if Anchored(I + D, J + D) then
      begin
        Hunk(I, D, J, D, CountDifferent(I, J, D));
        Inc(I, D);
        Inc(J, D);
        LFound := True;
      end
      else if Anchored(I + D, J) then
      begin
        Hunk(I, D, J, 0, D);
        Inc(I, D);
        LFound := True;
      end
      else if Anchored(I, J + D) then
      begin
        Hunk(I, 0, J, D, D);
        Inc(J, D);
        LFound := True;
      end;
      Inc(D);
    end;
    if not LFound then
    begin
      // no way back to equal bytes: the next bytes count as changed
      LFall := NA - I;
      if NB - J < LFall then
        LFall := NB - J;
      if LFall > 256 then
        LFall := 256;
      Hunk(I, LFall, J, LFall, CountDifferent(I, J, LFall));
      Inc(I, LFall);
      Inc(J, LFall);
    end;
  end;
  // the rest of the longer one
  if (not Result.Truncated) and ((I < NA) or (J < NB)) then
    Hunk(I, NA - I, J, NB - J, Max64(NA - I, NB - J));
  Close;
  SetLength(Result.Runs, LCount);
end;

function DiffLong(const AReadA: THexDiffRead; const ALengthA: Int64; const AReadB: THexDiffRead; const ALengthB: Int64; const AStep: THexDiffStep; out AStopped: Int64;
  const AMergeGap: Integer; const AMaxRuns: Integer; const ABlock: Integer): THexDiffResult;
var
  LPosA, LPosB, LCutA, LCutB, LDelta: Int64;
  LCount, I, LTaken, LMargin: Integer;
  LA, LB: TBytes;
  LPart: THexDiffResult;
  LLast: Boolean;

  // a run that goes on where the one before ends is the same run (it was cut by the end of a piece)
  procedure Add(const ARun: THexDiffRun);
  var
    LRun: THexDiffRun;
  begin
    LRun := ARun;
    Inc(LRun.Offset, LPosA);
    Inc(LRun.OtherOffset, LPosB);
    Inc(Result.TotalDifferent, LRun.Different);
    if (LCount > 0) and (LRun.Offset - (Result.Runs[LCount - 1].Offset + Result.Runs[LCount - 1].Length) <= AMergeGap) and
      (LRun.OtherOffset - (Result.Runs[LCount - 1].OtherOffset + Result.Runs[LCount - 1].OtherLength) <= AMergeGap) then
    begin
      Result.Runs[LCount - 1].Length := LRun.Offset + LRun.Length - Result.Runs[LCount - 1].Offset;
      Result.Runs[LCount - 1].OtherLength := LRun.OtherOffset + LRun.OtherLength - Result.Runs[LCount - 1].OtherOffset;
      Inc(Result.Runs[LCount - 1].Different, LRun.Different);
      Exit;
    end;
    if LCount >= AMaxRuns then
    begin
      Result.Truncated := True;
      Exit;
    end;
    if LCount > High(Result.Runs) then
      SetLength(Result.Runs, Length(Result.Runs) * 2 + 64);
    Result.Runs[LCount] := LRun;
    Inc(LCount);
  end;

begin
  Result := Default(THexDiffResult);
  Result.LengthA := ALengthA;
  Result.LengthB := ALengthB;
  AStopped := -1;
  LCount := 0;
  LPosA := 0;
  LPosB := 0;
  // a run that ends this near the end of a piece is looked at again with the next piece
  LMargin := ABlock div 8;
  if LMargin > 65536 then
    LMargin := 65536;
  while (LPosA < ALengthA) or (LPosB < ALengthB) do
  begin
    LA := AReadA(LPosA, ABlock);
    LB := AReadB(LPosB, ABlock);
    LLast := (LPosA + Length(LA) >= ALengthA) and (LPosB + Length(LB) >= ALengthB);
    LPart := DiffAligned(LA, LB, AMergeGap, AMaxRuns);
    if LLast then
    begin
      for I := 0 to High(LPart.Runs) do
        Add(LPart.Runs[I]);
      Result.Truncated := Result.Truncated or LPart.Truncated;
      Break;
    end;
    // the runs that end before the margin are taken; the next piece starts in the equal bytes behind them
    LTaken := 0;
    while (LTaken <= High(LPart.Runs)) and (LPart.Runs[LTaken].Offset + LPart.Runs[LTaken].Length <= Length(LA) - LMargin) and
      (LPart.Runs[LTaken].OtherOffset + LPart.Runs[LTaken].OtherLength <= Length(LB) - LMargin) do
      Inc(LTaken);
    LDelta := 0;
    if LTaken > 0 then
      LDelta := (LPart.Runs[LTaken - 1].OtherOffset + LPart.Runs[LTaken - 1].OtherLength) - (LPart.Runs[LTaken - 1].Offset + LPart.Runs[LTaken - 1].Length);
    LCutA := Length(LA) - LMargin;
    if LTaken <= High(LPart.Runs) then
    begin
      if LPart.Runs[LTaken].Offset < LCutA then
        LCutA := LPart.Runs[LTaken].Offset;
    end;
    if LCutA > Length(LB) - LMargin - LDelta then
      LCutA := Length(LB) - LMargin - LDelta;
    LCutB := LCutA + LDelta;
    if ((LCutA <= 0) and (LCutB <= 0)) or (LCutA < 0) or (LCutB < 0) then
    begin
      // one run is longer than the piece: it is taken whole, the next piece joins on
      if LTaken <= High(LPart.Runs) then
        Inc(LTaken);
      if LTaken = 0 then
      begin
        // nothing differs and nothing can be skipped: one of the strings has ended
        LCutA := Length(LA);
        LCutB := Length(LB);
      end
      else
      begin
        LCutA := LPart.Runs[LTaken - 1].Offset + LPart.Runs[LTaken - 1].Length;
        LCutB := LPart.Runs[LTaken - 1].OtherOffset + LPart.Runs[LTaken - 1].OtherLength;
      end;
    end;
    for I := 0 to LTaken - 1 do
      Add(LPart.Runs[I]);
    if Result.Truncated or ((LCutA <= 0) and (LCutB <= 0)) then
      Break;
    Inc(LPosA, LCutA);
    Inc(LPosB, LCutB);
    if Assigned(AStep) and not AStep(LPosA, LCount) then
    begin
      AStopped := LPosA;
      Break;
    end;
  end;
  SetLength(Result.Runs, LCount);
end;

end.
