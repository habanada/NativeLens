// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.CodeCorrelate;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Do the APIs of a capability rule belong together in the code? A rule of NativeLens.PeCapabilities matches when the file
// imports all of its APIs somewhere; this unit looks at the code (the bytes of the file, nothing is run) and says whether
// one routine calls them all, whether a routine reaches them all through the routines it calls (two levels), or whether
// they are only called apart.
//
// How: the import address table gives the slot of every imported function; the executable sections are scanned for the
// instructions that use a slot (call [slot], jmp [slot] in a thunk and the calls of that thunk, mov reg,[slot]) and for
// direct calls (E8). The routine of a place comes from the exception table on x64 (.pdata, chained entries go to their
// root); on x86 there is none, the routine starts are guessed from the targets of the calls (the text says so).
// The scan reads bytes, not a full disassembly: an instruction found inside data is possible, but it must hit an import
// slot exactly (or a routine start, for a call) to count. Calls through pointers that are set at run time are not seen.
// Levels: 0 not checked, 1 an API is imported but no use of it was found in the code, 2 every API is used but not
// together, 3 one routine reaches all through the routines it calls, 4 one routine calls all.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TCardArray = array of Cardinal;

  TCodeCorrelation = record
    Level: Integer;
    Text: string;
    // the routine that calls all of them (levels 3 and 4), else 0
    RoutineRva: Cardinal;
  end;

  TCorrelator = class
  private
    FBytes: TBytes;
    FMapped, FIs64, FValid, FApprox: Boolean;
    FImageBase: UInt64;
    FMessage: string;
    FScanned: Boolean;
    FSecVa, FSecVSize, FSecRaw, FSecRawSize, FSecFlags: TCardArray;
    FDirRva, FDirSize: array[0..15] of Cardinal;
    // import slots, sorted by RVA
    FSlotRva: TCardArray;
    FSlotName: array of string;
    // places that use a slot
    FUseSite, FUseSlot: TCardArray;
    // direct calls: site -> target
    FCallSite, FCallTarget: TCardArray;
    // routines: sorted by begin; root = the routine a range belongs to
    FFuncBegin, FFuncEnd, FFuncRoot: TCardArray;
    // edges between routines (caller root -> callee root), sorted by caller, and a copy sorted by callee
    FEdgeFrom, FEdgeTo, FBackFrom, FBackTo: TCardArray;
    function U8(const AOffset: Int64): Byte;
    function U16(const AOffset: Int64): Word;
    function U32(const AOffset: Int64): Cardinal;
    function U64(const AOffset: Int64): UInt64;
    function Inside(const AOffset, ASize: Int64): Boolean;
    function RvaToOffset(const ARva: Cardinal): Int64;
    function AsciiAt(const AOffset: Int64): string;
    procedure ParseHeaders;
    procedure ParseImports;
    procedure ParseDelayImports;
    procedure AddSlot(const ARva: Cardinal; const AName: string);
    procedure SortSlots;
    function SlotIndex(const ARva: Cardinal): Integer;
    procedure ScanCode;
    procedure BuildRoutines;
    procedure BuildEdges;
    function RoutineOf(const ARva: Cardinal): Int64;
    function IsRoutineStart(const ARva: Cardinal): Boolean;
  public
    constructor Create(const ABytes: TBytes; const AMapped: Boolean);
    // ANeeds in the syntax of the capability rules: requirements separated by ' + ', alternatives by '|', "s:" = a
    // string (skipped here)
    function Correlate(const ANeeds: string): TCodeCorrelation;
    property Valid: Boolean read FValid;
    property Message: string read FMessage;
  end;

// one call: builds the tables and correlates one rule
function CorrelateApis(const ABytes: TBytes; const AMapped: Boolean; const ANeeds: string): TCodeCorrelation;
function CodeLevelName(const ALevel: Integer): string;

implementation

const
  MaxCode = 48 * 1024 * 1024;
  MaxCandidates = 20000;

function CodeLevelName(const ALevel: Integer): string;
begin
  case ALevel of
    1: Result := 'imported, no call found in the code';
    2: Result := 'called apart';
    3: Result := 'one call chain';
    4: Result := 'one routine';
  else
    Result := 'not checked';
  end;
end;

// sorts A ascending and moves B along (B may be nil)
procedure SortPairs(var A, B: TCardArray);
  procedure Quick(L, R: Integer);
  var
    I, J: Integer;
    P, T: Cardinal;
  begin
    while L < R do
    begin
      I := L;
      J := R;
      P := A[(L + R) shr 1];
      repeat
        while A[I] < P do Inc(I);
        while A[J] > P do Dec(J);
        if I <= J then
        begin
          T := A[I]; A[I] := A[J]; A[J] := T;
          if B <> nil then begin T := B[I]; B[I] := B[J]; B[J] := T; end;
          Inc(I);
          Dec(J);
        end;
      until I > J;
      if J - L < R - I then
      begin
        if L < J then Quick(L, J);
        L := I;
      end
      else
      begin
        if I < R then Quick(I, R);
        R := J;
      end;
    end;
  end;
begin
  if Length(A) > 1 then
    Quick(0, High(A));
end;

// first index with A[i] >= AValue (A sorted)
function LowerBound(const A: TCardArray; const AValue: Cardinal): Integer;
var
  L, H, M: Integer;
begin
  L := 0;
  H := Length(A);
  while L < H do
  begin
    M := (L + H) shr 1;
    if A[M] < AValue then L := M + 1 else H := M;
  end;
  Result := L;
end;

procedure AddCard(var A: TCardArray; const AValue: Cardinal);
begin
  SetLength(A, Length(A) + 1);
  A[High(A)] := AValue;
end;

function HasCard(const A: TCardArray; const AValue: Cardinal): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(A) do
    if A[I] = AValue then
      Exit(True);
  Result := False;
end;

{ TCorrelator }

constructor TCorrelator.Create(const ABytes: TBytes; const AMapped: Boolean);
begin
  inherited Create;
  FBytes := ABytes;
  FMapped := AMapped;
  ParseHeaders;
  if not FValid then
    Exit;
  ParseImports;
  ParseDelayImports;
  SortSlots;
end;

procedure TCorrelator.SortSlots;
var
  I, J: Integer;
  LRva: Cardinal;
  LName: string;
begin
  // insertion sort: the slots come mostly in order already
  for I := 1 to High(FSlotRva) do
  begin
    LRva := FSlotRva[I];
    LName := FSlotName[I];
    J := I - 1;
    while (J >= 0) and (FSlotRva[J] > LRva) do
    begin
      FSlotRva[J + 1] := FSlotRva[J];
      FSlotName[J + 1] := FSlotName[J];
      Dec(J);
    end;
    FSlotRva[J + 1] := LRva;
    FSlotName[J + 1] := LName;
  end;
end;

function TCorrelator.U8(const AOffset: Int64): Byte;
begin
  if Inside(AOffset, 1) then Result := FBytes[AOffset] else Result := 0;
end;

function TCorrelator.U16(const AOffset: Int64): Word;
begin
  if Inside(AOffset, 2) then Result := FBytes[AOffset] or (Word(FBytes[AOffset + 1]) shl 8) else Result := 0;
end;

function TCorrelator.U32(const AOffset: Int64): Cardinal;
begin
  if Inside(AOffset, 4) then
    Result := Cardinal(FBytes[AOffset]) or (Cardinal(FBytes[AOffset + 1]) shl 8) or (Cardinal(FBytes[AOffset + 2]) shl 16) or
      (Cardinal(FBytes[AOffset + 3]) shl 24)
  else
    Result := 0;
end;

function TCorrelator.U64(const AOffset: Int64): UInt64;
begin
  Result := UInt64(U32(AOffset)) or (UInt64(U32(AOffset + 4)) shl 32);
end;

function TCorrelator.Inside(const AOffset, ASize: Int64): Boolean;
begin
  Result := (AOffset >= 0) and (ASize >= 0) and (AOffset + ASize <= Length(FBytes));
end;

function TCorrelator.RvaToOffset(const ARva: Cardinal): Int64;
var
  I: Integer;
  LSize: Cardinal;
begin
  if FMapped then
  begin
    if ARva < Cardinal(Length(FBytes)) then Exit(ARva);
    Exit(-1);
  end;
  for I := 0 to High(FSecVa) do
  begin
    LSize := FSecVSize[I];
    if FSecRawSize[I] > LSize then LSize := FSecRawSize[I];
    if (ARva >= FSecVa[I]) and (UInt64(ARva) < UInt64(FSecVa[I]) + LSize) then
    begin
      if ARva - FSecVa[I] >= FSecRawSize[I] then Exit(-1);
      Exit(Int64(FSecRaw[I]) + (ARva - FSecVa[I]));
    end;
  end;
  // the headers
  if (Length(FSecVa) > 0) and (ARva < FSecVa[0]) and (ARva < Cardinal(Length(FBytes))) then
    Exit(ARva);
  Result := -1;
end;

function TCorrelator.AsciiAt(const AOffset: Int64): string;
var
  I: Int64;
begin
  Result := '';
  if AOffset < 0 then Exit;
  I := AOffset;
  while Inside(I, 1) and (FBytes[I] <> 0) and (I - AOffset < 256) do
  begin
    if (FBytes[I] < 32) or (FBytes[I] > 126) then Exit('');
    Result := Result + Char(FBytes[I]);
    Inc(I);
  end;
end;

procedure TCorrelator.ParseHeaders;
var
  LPe, LOpt, LSec: Int64;
  LMachine, LCount, LOptSize, LMagic: Word;
  LDirCount, I: Cardinal;
begin
  FValid := False;
  if (U16(0) <> $5A4D) then begin FMessage := 'not a PE file'; Exit; end;
  LPe := U32($3C);
  if U32(LPe) <> $00004550 then begin FMessage := 'not a PE file'; Exit; end;
  LMachine := U16(LPe + 4);
  if (LMachine <> $14C) and (LMachine <> $8664) then
  begin
    FMessage := 'the code is checked for x86 and x64 files only';
    Exit;
  end;
  LCount := U16(LPe + 6);
  LOptSize := U16(LPe + 20);
  LOpt := LPe + 24;
  LMagic := U16(LOpt);
  FIs64 := LMagic = $20B;
  if FIs64 then
  begin
    FImageBase := U64(LOpt + 24);
    LDirCount := U32(LOpt + 108);
    for I := 0 to 15 do
      if I < LDirCount then
      begin
        FDirRva[I] := U32(LOpt + 112 + I * 8);
        FDirSize[I] := U32(LOpt + 116 + I * 8);
      end;
  end
  else
  begin
    FImageBase := U32(LOpt + 28);
    LDirCount := U32(LOpt + 92);
    for I := 0 to 15 do
      if I < LDirCount then
      begin
        FDirRva[I] := U32(LOpt + 96 + I * 8);
        FDirSize[I] := U32(LOpt + 100 + I * 8);
      end;
  end;
  LSec := LOpt + LOptSize;
  if LCount > 96 then LCount := 96;
  // the loop variable is a Cardinal: LCount - 1 would be -1 and raise a range error (the tiny PE files without sections)
  if LCount = 0 then begin FMessage := 'the file has no sections'; Exit; end;
  SetLength(FSecVa, LCount);
  SetLength(FSecVSize, LCount);
  SetLength(FSecRaw, LCount);
  SetLength(FSecRawSize, LCount);
  SetLength(FSecFlags, LCount);
  for I := 0 to LCount - 1 do
  begin
    FSecVSize[I] := U32(LSec + I * 40 + 8);
    FSecVa[I] := U32(LSec + I * 40 + 12);
    FSecRawSize[I] := U32(LSec + I * 40 + 16);
    FSecRaw[I] := U32(LSec + I * 40 + 20);
    FSecFlags[I] := U32(LSec + I * 40 + 36);
  end;
  FValid := LCount > 0;
  if not FValid then FMessage := 'the file has no sections';
end;

procedure TCorrelator.AddSlot(const ARva: Cardinal; const AName: string);
begin
  SetLength(FSlotRva, Length(FSlotRva) + 1);
  SetLength(FSlotName, Length(FSlotName) + 1);
  FSlotRva[High(FSlotRva)] := ARva;
  FSlotName[High(FSlotName)] := AName;
end;

procedure TCorrelator.ParseImports;
var
  LDesc, LEntry: Int64;
  LNames, LFirst: Cardinal;
  I, N, LStep: Integer;
  LRaw: UInt64;
  LOrdinal: UInt64;
  LName: string;
begin
  if FDirRva[1] = 0 then Exit;
  if FIs64 then begin LStep := 8; LOrdinal := UInt64($8000000000000000); end
  else begin LStep := 4; LOrdinal := $80000000; end;
  for I := 0 to 1023 do
  begin
    LDesc := RvaToOffset(FDirRva[1] + Cardinal(I) * 20);
    if not Inside(LDesc, 20) then Break;
    LNames := U32(LDesc);
    LFirst := U32(LDesc + 16);
    if (LNames = 0) and (LFirst = 0) and (U32(LDesc + 12) = 0) then Break;
    if LNames = 0 then LNames := LFirst;
    for N := 0 to 8191 do
    begin
      LEntry := RvaToOffset(LNames + Cardinal(N * LStep));
      if not Inside(LEntry, LStep) then Break;
      if FIs64 then LRaw := U64(LEntry) else LRaw := U32(LEntry);
      if LRaw = 0 then Break;
      if (LRaw and LOrdinal) <> 0 then Continue;
      LName := AsciiAt(RvaToOffset(Cardinal(LRaw and $7FFFFFFF)) + 2);
      if LName <> '' then
        AddSlot(LFirst + Cardinal(N * LStep), LName);
    end;
  end;
end;

procedure TCorrelator.ParseDelayImports;
var
  LDesc, LEntry: Int64;
  LAttributes, LIat, LInt: Cardinal;
  I, N, LStep: Integer;
  LRaw: UInt64;
  LOrdinal: UInt64;
  LName: string;
  LValue: UInt64;
begin
  if FDirRva[13] = 0 then Exit;
  if FIs64 then begin LStep := 8; LOrdinal := UInt64($8000000000000000); end
  else begin LStep := 4; LOrdinal := $80000000; end;
  for I := 0 to 255 do
  begin
    LDesc := RvaToOffset(FDirRva[13] + Cardinal(I) * 32);
    if not Inside(LDesc, 32) then Break;
    LAttributes := U32(LDesc);
    if (LAttributes = 0) and (U32(LDesc + 4) = 0) then Break;
    LIat := U32(LDesc + 12);
    LInt := U32(LDesc + 16);
    // the old form holds addresses instead of RVAs
    if (LAttributes and 1) = 0 then
    begin
      if (LIat >= FImageBase) then LIat := Cardinal(LIat - FImageBase);
      if (LInt >= FImageBase) then LInt := Cardinal(LInt - FImageBase);
    end;
    for N := 0 to 8191 do
    begin
      LEntry := RvaToOffset(LInt + Cardinal(N * LStep));
      if not Inside(LEntry, LStep) then Break;
      if FIs64 then LRaw := U64(LEntry) else LRaw := U32(LEntry);
      if LRaw = 0 then Break;
      if (LRaw and LOrdinal) <> 0 then Continue;
      LValue := LRaw and $7FFFFFFF;
      if ((LAttributes and 1) = 0) and (LValue >= FImageBase) then LValue := LValue - FImageBase;
      LName := AsciiAt(RvaToOffset(Cardinal(LValue)) + 2);
      if LName <> '' then
        AddSlot(LIat + Cardinal(N * LStep), LName);
    end;
  end;
end;

function TCorrelator.SlotIndex(const ARva: Cardinal): Integer;
var
  I: Integer;
begin
  I := LowerBound(FSlotRva, ARva);
  if (I < Length(FSlotRva)) and (FSlotRva[I] = ARva) then Result := I else Result := -1;
end;

procedure TCorrelator.ScanCode;
var
  S, LSlot: Integer;
  LStart, LEnd, P, LTotal: Int64;
  LRva, LTarget: Cardinal;
  B0, B1, B2: Byte;
  LThunkRva, LThunkSlot: TCardArray;
  I, K: Integer;
  LSecEnd: TCardArray;

  function RvaOf(const AOffset: Int64): Cardinal;
  begin
    if FMapped then Result := Cardinal(AOffset)
    else Result := FSecVa[S] + Cardinal(AOffset - LStart);
  end;

  function InCode(const ARva: Cardinal): Boolean;
  var
    J: Integer;
  begin
    for J := 0 to High(FSecVa) do
      if ((FSecFlags[J] and $20000020) <> 0) and (ARva >= FSecVa[J]) and (ARva < LSecEnd[J]) then
        Exit(True);
    Result := False;
  end;

  procedure Use(const ASite, ASlotRva: Cardinal);
  begin
    if SlotIndex(ASlotRva) < 0 then Exit;
    AddCard(FUseSite, ASite);
    AddCard(FUseSlot, ASlotRva);
  end;

  function AbsToRva(const AAbs: UInt64; out ARva: Cardinal): Boolean;
  begin
    Result := (AAbs >= FImageBase) and (AAbs - FImageBase < $FFFFFFFF);
    if Result then ARva := Cardinal(AAbs - FImageBase);
  end;

begin
  LTotal := 0;
  SetLength(LSecEnd, Length(FSecVa));
  for S := 0 to High(FSecVa) do
  begin
    LSecEnd[S] := FSecVa[S] + FSecVSize[S];
    if FSecRawSize[S] > FSecVSize[S] then LSecEnd[S] := FSecVa[S] + FSecRawSize[S];
  end;
  for S := 0 to High(FSecVa) do
  begin
    // IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_CNT_CODE
    if (FSecFlags[S] and $20000020) = 0 then Continue;
    if FMapped then
    begin
      LStart := FSecVa[S];
      LEnd := LStart + FSecVSize[S];
    end
    else
    begin
      LStart := FSecRaw[S];
      LEnd := LStart + FSecRawSize[S];
      if FSecVSize[S] > 0 then
        if LEnd > LStart + FSecVSize[S] then LEnd := LStart + FSecVSize[S];
    end;
    if LEnd > Length(FBytes) then LEnd := Length(FBytes);
    P := LStart;
    while P + 6 <= LEnd do
    begin
      Inc(LTotal);
      if LTotal > MaxCode then Break;
      B0 := FBytes[P];
      B1 := FBytes[P + 1];
      if (B0 = $FF) and ((B1 = $15) or (B1 = $25)) then
      begin
        // call/jmp [mem]: rip-relative on x64, absolute on x86
        LRva := RvaOf(P);
        if FIs64 then
          LTarget := Cardinal(Int64(LRva) + 6 + Integer(U32(P + 2)))
        else if not AbsToRva(U32(P + 2), LTarget) then
        begin
          Inc(P);
          Continue;
        end;
        if SlotIndex(LTarget) >= 0 then
        begin
          if B1 = $15 then
            Use(LRva, LTarget)
          else
          begin
            AddCard(LThunkRva, LRva);
            AddCard(LThunkSlot, LTarget);
          end;
        end;
      end
      else if FIs64 and ((B0 = $48) or (B0 = $4C)) and (B1 = $8B) and (P + 7 <= LEnd) then
      begin
        // mov reg, [rip + disp32]
        B2 := FBytes[P + 2];
        if (B2 and $C7) = $05 then
        begin
          LRva := RvaOf(P);
          LTarget := Cardinal(Int64(LRva) + 7 + Integer(U32(P + 3)));
          Use(LRva, LTarget);
        end;
      end
      else if (not FIs64) and (B0 = $8B) and ((B1 and $C7) = $05) then
      begin
        // mov reg, [abs32]
        if AbsToRva(U32(P + 2), LTarget) then
          Use(RvaOf(P), LTarget);
      end
      else if (not FIs64) and (B0 = $A1) then
      begin
        // mov eax, [abs32]
        if AbsToRva(U32(P + 1), LTarget) then
          Use(RvaOf(P), LTarget);
      end
      else if B0 = $E8 then
      begin
        LRva := RvaOf(P);
        LTarget := Cardinal(Int64(LRva) + 5 + Integer(U32(P + 1)));
        if InCode(LTarget) then
        begin
          AddCard(FCallSite, LRva);
          AddCard(FCallTarget, LTarget);
        end;
      end;
      Inc(P);
    end;
  end;
  // the calls of a thunk (jmp [slot]) are uses of its slot
  if Length(LThunkRva) > 0 then
  begin
    SortPairs(LThunkRva, LThunkSlot);
    for I := 0 to High(FCallTarget) do
    begin
      K := LowerBound(LThunkRva, FCallTarget[I]);
      if (K < Length(LThunkRva)) and (LThunkRva[K] = FCallTarget[I]) then
      begin
        AddCard(FUseSite, FCallSite[I]);
        AddCard(FUseSlot, LThunkSlot[K]);
      end;
    end;
  end;

end;


procedure TCorrelator.BuildRoutines;
var
  LBase: Int64;
  I, N, LDepth: Integer;
  LBegin, LEnd, LUnwind, LRoot: Cardinal;
  LInfo: Int64;
  LFlags, LCodes: Byte;
  LTargets, LDummy: TCardArray;
  LStart: Cardinal;
  LCount: Integer;

  function StrongPrologue(const ARva: Cardinal): Boolean;
  var
    O: Int64;
  begin
    O := RvaToOffset(ARva);
    Result := False;
    if not Inside(O, 3) then Exit;
    // push ebp; mov ebp, esp  /  mov edi, edi; push ebp  /  push ebp; mov ebp, esp (89 E5)
    Result := ((FBytes[O] = $55) and (FBytes[O + 1] = $8B) and (FBytes[O + 2] = $EC)) or
      ((FBytes[O] = $8B) and (FBytes[O + 1] = $FF) and (FBytes[O + 2] = $55)) or
      ((FBytes[O] = $55) and (FBytes[O + 1] = $89) and (FBytes[O + 2] = $E5));
  end;

begin
  FApprox := False;
  if FIs64 and (FDirRva[3] <> 0) and (FDirSize[3] >= 12) then
  begin
    N := FDirSize[3] div 12;
    if N > 500000 then N := 500000;
    SetLength(FFuncBegin, N);
    SetLength(FFuncEnd, N);
    SetLength(FFuncRoot, N);
    LCount := 0;
    for I := 0 to N - 1 do
    begin
      LBase := RvaToOffset(FDirRva[3] + Cardinal(I) * 12);
      if not Inside(LBase, 12) then Break;
      LBegin := U32(LBase);
      LEnd := U32(LBase + 4);
      LUnwind := U32(LBase + 8);
      if (LBegin = 0) or (LEnd <= LBegin) then Continue;
      // a chained entry belongs to the routine of the entry it chains to
      LRoot := LBegin;
      LDepth := 0;
      while (LDepth < 8) and (LUnwind <> 0) do
      begin
        LInfo := RvaToOffset(LUnwind and not Cardinal(1));
        if not Inside(LInfo, 4) then Break;
        LFlags := FBytes[LInfo] shr 3;
        LCodes := FBytes[LInfo + 2];
        if (LFlags and 4) = 0 then Break;
        LInfo := LInfo + 4 + ((Int64(LCodes) + 1) and not Int64(1)) * 2;
        if not Inside(LInfo, 12) then Break;
        LRoot := U32(LInfo);
        LUnwind := U32(LInfo + 8);
        Inc(LDepth);
      end;
      FFuncBegin[LCount] := LBegin;
      FFuncEnd[LCount] := LEnd;
      FFuncRoot[LCount] := LRoot;
      Inc(LCount);
    end;
    SetLength(FFuncBegin, LCount);
    SetLength(FFuncEnd, LCount);
    SetLength(FFuncRoot, LCount);
    // sort by begin, keep end and root along (two passes with the same key order)
    LDummy := Copy(FFuncBegin);
    SortPairs(LDummy, FFuncEnd);
    LDummy := Copy(FFuncBegin);
    SortPairs(FFuncBegin, FFuncRoot);
    if LCount > 0 then Exit;
  end;
  // no exception table: the targets of direct calls that look like the start of a routine (called from two places, or a
  // frame prologue)
  FApprox := True;
  LTargets := Copy(FCallTarget);
  LDummy := nil;
  SortPairs(LTargets, LDummy);
  FFuncBegin := nil;
  I := 0;
  while I <= High(LTargets) do
  begin
    LStart := LTargets[I];
    N := I;
    while (N <= High(LTargets)) and (LTargets[N] = LStart) do Inc(N);
    if (N - I >= 2) or StrongPrologue(LStart) then
      AddCard(FFuncBegin, LStart);
    I := N;
  end;
  SetLength(FFuncEnd, Length(FFuncBegin));
  SetLength(FFuncRoot, Length(FFuncBegin));
  for I := 0 to High(FFuncBegin) do
  begin
    FFuncRoot[I] := FFuncBegin[I];
    // the next start ends it, at most 64 KB
    if I < High(FFuncBegin) then FFuncEnd[I] := FFuncBegin[I + 1] else FFuncEnd[I] := FFuncBegin[I] + $10000;
    if FFuncEnd[I] - FFuncBegin[I] > $10000 then FFuncEnd[I] := FFuncBegin[I] + $10000;
  end;
end;

function TCorrelator.RoutineOf(const ARva: Cardinal): Int64;
var
  I: Integer;
begin
  Result := -1;
  I := LowerBound(FFuncBegin, ARva);
  // LowerBound gives the first begin >= ARva; the routine starts at or before ARva
  if (I < Length(FFuncBegin)) and (FFuncBegin[I] = ARva) then
    Exit(FFuncRoot[I]);
  Dec(I);
  if (I >= 0) and (ARva < FFuncEnd[I]) then
    Result := FFuncRoot[I];
end;

function TCorrelator.IsRoutineStart(const ARva: Cardinal): Boolean;
var
  I: Integer;
begin
  I := LowerBound(FFuncBegin, ARva);
  Result := (I < Length(FFuncBegin)) and (FFuncBegin[I] = ARva);
end;

procedure TCorrelator.BuildEdges;
var
  I: Integer;
  LFrom: Int64;
begin
  FEdgeFrom := nil;
  FEdgeTo := nil;
  for I := 0 to High(FCallSite) do
    if IsRoutineStart(FCallTarget[I]) then
    begin
      LFrom := RoutineOf(FCallSite[I]);
      if LFrom < 0 then Continue;
      AddCard(FEdgeFrom, Cardinal(LFrom));
      AddCard(FEdgeTo, FCallTarget[I]);
    end;
  FBackFrom := Copy(FEdgeTo);
  FBackTo := Copy(FEdgeFrom);
  SortPairs(FEdgeFrom, FEdgeTo);
  SortPairs(FBackFrom, FBackTo);
end;

function MatchesApi(const AAlternative, AName: string): Boolean;
var
  A, N: string;
begin
  A := LowerCase(Trim(AAlternative));
  N := LowerCase(AName);
  Result := (N = A) or (N = A + 'a') or (N = A + 'w') or (N = A + 'ex') or (N = A + 'exa') or (N = A + 'exw');
  if not Result and (Length(A) > 2) and ((A[Length(A)] = 'a') or (A[Length(A)] = 'w')) then
    Result := N = Copy(A, 1, Length(A) - 1);
end;

function TCorrelator.Correlate(const ANeeds: string): TCodeCorrelation;
type
  TGroup = record
    Alternatives: array of string;
    Routines: TCardArray;
    Sites: TCardArray;
    Names: array of string;
  end;
var
  LGroups: array of TGroup;
  LParts, LAlts: TStringList;
  I, J, K, G, LIndex: Integer;
  LRoutine: Int64;
  LCandidates, LReach, LLevel1, LNext: TCardArray;
  LCand: Cardinal;
  LAll, LFound: Boolean;
  LText, LWhere: string;

  procedure Callees(const ARoutine: Cardinal; var AInto: TCardArray);
  var
    P: Integer;
  begin
    P := LowerBound(FEdgeFrom, ARoutine);
    while (P < Length(FEdgeFrom)) and (FEdgeFrom[P] = ARoutine) do
    begin
      if not HasCard(AInto, FEdgeTo[P]) then AddCard(AInto, FEdgeTo[P]);
      Inc(P);
    end;
  end;

  procedure Callers(const ARoutine: Cardinal; var AInto: TCardArray);
  var
    P: Integer;
  begin
    P := LowerBound(FBackFrom, ARoutine);
    while (P < Length(FBackFrom)) and (FBackFrom[P] = ARoutine) and (Length(AInto) < MaxCandidates) do
    begin
      if not HasCard(AInto, FBackTo[P]) then AddCard(AInto, FBackTo[P]);
      Inc(P);
    end;
  end;

  function FirstSiteIn(const AGroup: TGroup; const ARoutines: TCardArray; out ARoutineHit: Cardinal): Integer;
  var
    Q: Integer;
  begin
    for Q := 0 to High(AGroup.Sites) do
      if HasCard(ARoutines, AGroup.Routines[Q]) then
      begin
        ARoutineHit := AGroup.Routines[Q];
        Exit(Q);
      end;
    Result := -1;
  end;

begin
  Result.Level := 0;
  Result.Text := '';
  Result.RoutineRva := 0;
  if not FValid then
  begin
    Result.Text := FMessage;
    Exit;
  end;
  // the requirements that are imports
  LParts := TStringList.Create;
  LAlts := TStringList.Create;
  try
    LParts.Text := StringReplace(ANeeds, ' + ', #10, [rfReplaceAll]);
    for I := 0 to LParts.Count - 1 do
    begin
      LAlts.Text := StringReplace(LParts[I], '|', #10, [rfReplaceAll]);
      K := 0;
      for J := 0 to LAlts.Count - 1 do
        if (Trim(LAlts[J]) <> '') and (Copy(Trim(LAlts[J]), 1, 2) <> 's:') then Inc(K);
      if K = 0 then Continue;
      SetLength(LGroups, Length(LGroups) + 1);
      for J := 0 to LAlts.Count - 1 do
        if (Trim(LAlts[J]) <> '') and (Copy(Trim(LAlts[J]), 1, 2) <> 's:') then
        begin
          SetLength(LGroups[High(LGroups)].Alternatives, Length(LGroups[High(LGroups)].Alternatives) + 1);
          LGroups[High(LGroups)].Alternatives[High(LGroups[High(LGroups)].Alternatives)] := Trim(LAlts[J]);
        end;
    end;
  finally
    LAlts.Free;
    LParts.Free;
  end;
  if Length(LGroups) < 2 then
  begin
    Result.Text := 'the rule needs fewer than two imported functions: nothing to put together';
    Exit;
  end;
  if not FScanned then
  begin
    FScanned := True;
    ScanCode;
    BuildRoutines;
    BuildEdges;
  end;
  // a requirement that no import satisfies (an import by ordinal, or a rule that matched on other data)
  for G := 0 to High(LGroups) do
  begin
    LFound := False;
    for I := 0 to High(FSlotName) do
    begin
      for J := 0 to High(LGroups[G].Alternatives) do
        if MatchesApi(LGroups[G].Alternatives[J], FSlotName[I]) then
        begin
          LFound := True;
          Break;
        end;
      if LFound then Break;
    end;
    if not LFound then
    begin
      Result.Text := LGroups[G].Alternatives[0] + ' is not in the import table by name: nothing to look for in the code';
      Exit;
    end;
  end;
  // the places of each requirement and their routines
  for G := 0 to High(LGroups) do
  begin
    for I := 0 to High(FUseSite) do
    begin
      LIndex := SlotIndex(FUseSlot[I]);
      if LIndex < 0 then Continue;
      for J := 0 to High(LGroups[G].Alternatives) do
        if MatchesApi(LGroups[G].Alternatives[J], FSlotName[LIndex]) then
        begin
          LRoutine := RoutineOf(FUseSite[I]);
          AddCard(LGroups[G].Sites, FUseSite[I]);
          if LRoutine < 0 then AddCard(LGroups[G].Routines, $FFFFFFFF) else AddCard(LGroups[G].Routines, Cardinal(LRoutine));
          SetLength(LGroups[G].Names, Length(LGroups[G].Names) + 1);
          LGroups[G].Names[High(LGroups[G].Names)] := FSlotName[LIndex];
          Break;
        end;
    end;
    if Length(LGroups[G].Sites) = 0 then
    begin
      Result.Level := 1;
      Result.Text := 'no use of ' + LGroups[G].Alternatives[0];
      if Length(LGroups[G].Alternatives) > 1 then Result.Text := Result.Text + ' (or ' + IntToStr(Length(LGroups[G].Alternatives) - 1) + ' alternatives)';
      Result.Text := Result.Text + ' was found in the code: it may be called through a pointer that is set at run time, or not at all';
      Exit;
    end;
  end;
  // one routine that calls all
  for I := 0 to High(LGroups[0].Routines) do
  begin
    LCand := LGroups[0].Routines[I];
    if LCand = $FFFFFFFF then Continue;
    LAll := True;
    for G := 1 to High(LGroups) do
      if not HasCard(LGroups[G].Routines, LCand) then
      begin
        LAll := False;
        Break;
      end;
    if LAll then
    begin
      Result.Level := 4;
      Result.RoutineRva := LCand;
      LText := '';
      for G := 0 to High(LGroups) do
      begin
        SetLength(LReach, 1);
        LReach[0] := LCand;
        J := FirstSiteIn(LGroups[G], LReach, LCand);
        if LText <> '' then LText := LText + ', ';
        LText := LText + LGroups[G].Names[J] + ' at 0x' + IntToHex(LGroups[G].Sites[J], 1);
      end;
      Result.Text := 'one routine (RVA 0x' + IntToHex(Result.RoutineRva, 1) + ') calls ' + LText;
      if FApprox then Result.Text := Result.Text + ' (routine bounds guessed from the call targets: the file has no exception table)';
      Exit;
    end;
  end;
  // a routine that reaches all through the routines it calls (two levels); candidates: the routines of the places and
  // their callers up to two levels
  LCandidates := nil;
  for G := 0 to High(LGroups) do
    for I := 0 to High(LGroups[G].Routines) do
      if (LGroups[G].Routines[I] <> $FFFFFFFF) and not HasCard(LCandidates, LGroups[G].Routines[I]) then
        AddCard(LCandidates, LGroups[G].Routines[I]);
  LLevel1 := Copy(LCandidates);
  for I := 0 to High(LLevel1) do
    Callers(LLevel1[I], LCandidates);
  LNext := Copy(LCandidates);
  for I := 0 to High(LNext) do
    if Length(LCandidates) < MaxCandidates then
      Callers(LNext[I], LCandidates);
  for I := 0 to High(LCandidates) do
  begin
    LCand := LCandidates[I];
    LReach := nil;
    AddCard(LReach, LCand);
    Callees(LCand, LReach);
    LLevel1 := Copy(LReach);
    for J := 1 to High(LLevel1) do
      Callees(LLevel1[J], LReach);
    LAll := True;
    LWhere := '';
    for G := 0 to High(LGroups) do
    begin
      K := FirstSiteIn(LGroups[G], LReach, LCand);
      LFound := K >= 0;
      if not LFound then
      begin
        LAll := False;
        Break;
      end;
      if LWhere <> '' then LWhere := LWhere + ', ';
      LWhere := LWhere + LGroups[G].Names[K] + ' in 0x' + IntToHex(LGroups[G].Routines[K], 1);
      LCand := LCandidates[I];
    end;
    if LAll then
    begin
      Result.Level := 3;
      Result.RoutineRva := LCandidates[I];
      Result.Text := 'routine 0x' + IntToHex(Result.RoutineRva, 1) + ' reaches all of them through the routines it calls (two levels): ' + LWhere;
      if FApprox then Result.Text := Result.Text + ' (routine bounds guessed from the call targets: the file has no exception table)';
      Exit;
    end;
  end;
  Result.Level := 2;
  Result.Text := 'every function is called, but no routine calls them together (also not through the routines it calls, two levels deep)';
  if FApprox then Result.Text := Result.Text + ' (routine bounds guessed from the call targets: the file has no exception table)';
end;

function CorrelateApis(const ABytes: TBytes; const AMapped: Boolean; const ANeeds: string): TCodeCorrelation;
var
  LCorrelator: TCorrelator;
begin
  LCorrelator := TCorrelator.Create(ABytes, AMapped);
  try
    Result := LCorrelator.Correlate(ANeeds);
  finally
    LCorrelator.Free;
  end;
end;

end.
