// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexCode;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Code in the hex editor without a full analysis: where functions probably start (call targets and the usual prologues after padding), and the basic blocks of a stretch of
// disassembled instructions. The functions are a GUESS (the program says so): a start is taken when a call points to it and it looks like a start, or when it looks like a start
// after padding or a return. No window code, no disassembler here (the window gives the instructions): the same code works in Auto and the DLL.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  THexCodeKind = (ckOther, ckCall, ckJump, ckCondJump, ckReturn, ckStop);

  // an instruction as the window knows it from its disassembler
  THexInsn = record
    Address: UInt64;
    Size: Integer;
    Text: string;
    HasTarget: Boolean;
    Target: UInt64;
  end;
  THexInsns = TArray<THexInsn>;

  THexBlock = record
    Start: UInt64;
    // the address behind the last byte of the block
    Finish: UInt64;
    // how the block ends: the kind of its last instruction (ckOther when it runs into the next block)
    EndKind: THexCodeKind;
  end;
  THexBlocks = TArray<THexBlock>;

// call, jmp, a conditional jump, a return or an instruction that ends the flow (ud2, int3, hlt) from the text of an instruction ("lock ", "rep " ... in front are skipped)
function ClassifyInsn(const AText: string): THexCodeKind;

// the basic blocks of the instructions (in address order): a block starts at the first instruction, at a target of a jump or conditional jump that lies in the list, and behind a
// jump, a conditional jump, a return or a stop
function SplitBlocks(const AInsns: THexInsns): THexBlocks;

// The places in ACode (a code section; offsets from 0) where a function probably starts: the target of a call (E8) that lies in ACode and looks like a start (prologue, or behind
// padding or a return), or a prologue behind padding or a return. AIs64: the prologues of 64 bit code are looked for as well. Sorted, no doubles.
function GuessFunctionStarts(const ACode: TBytes; const AIs64: Boolean): TArray<Integer>;

type
  THexXrefKind = (xkCall, xkJump, xkCondJump, xkRipRelative, xkPointer);

  THexXref = record
    // where the reference is (the offset of its first byte)
    Offset: Int64;
    Kind: THexXrefKind;
  end;
  THexXrefs = TArray<THexXref>;

  // a stretch of the bytes (offset and length): the code sections
  THexSpan = record
    Start, Length: Int64;
  end;
  THexSpans = TArray<THexSpan>;

// Who refers to a place (ATarget: an offset in AData)? In the code spans: calls (E8), jumps (E9, 0F 8x) and rip-relative operands (48 8D 05 ..., FF 15 ...) whose target is the offset;
// in all of the bytes: a pointer (4 or 8 bytes, little endian) that holds AVa, the virtual address of the place (0 = unknown, no pointers are looked for). At most AMax results,
// sorted by offset. A reference that sits in data and looks like code is found as well: it is a list of candidates.
function FindXrefs(const AData: TBytes; const ATarget: Int64; const AVa: UInt64; const AIs64: Boolean; const ACode: THexSpans; const AMax: Integer): THexXrefs;

implementation

function StartsWith(const AText, APrefix: string): Boolean;
begin
  Result := Copy(AText, 1, Length(APrefix)) = APrefix;
end;

function ClassifyInsn(const AText: string): THexCodeKind;
var
  LText, LWord: string;
  P: Integer;
begin
  LText := LowerCase(Trim(AText));
  // prefixes
  repeat
    P := Pos(' ', LText);
    if P = 0 then
      Break;
    LWord := Copy(LText, 1, P - 1);
    if (LWord = 'lock') or (LWord = 'rep') or (LWord = 'repe') or (LWord = 'repz') or (LWord = 'repne') or (LWord = 'repnz') or (LWord = 'bnd') or (LWord = 'notrack') or
      (LWord = 'cs') or (LWord = 'ds') then
      LText := Trim(Copy(LText, P + 1, MaxInt))
    else
      Break;
  until False;
  P := Pos(' ', LText);
  if P > 0 then
    LWord := Copy(LText, 1, P - 1)
  else
    LWord := LText;
  if LWord = 'call' then
    Exit(ckCall);
  if LWord = 'jmp' then
    Exit(ckJump);
  if (LWord = 'ret') or (LWord = 'retn') or (LWord = 'retf') or (LWord = 'iret') or (LWord = 'iretd') or (LWord = 'iretq') or (LWord = 'sysret') then
    Exit(ckReturn);
  if (LWord = 'ud2') or (LWord = 'int3') or (LWord = 'hlt') then
    Exit(ckStop);
  if (LWord = 'jcxz') or (LWord = 'jecxz') or (LWord = 'jrcxz') or StartsWith(LWord, 'loop') then
    Exit(ckCondJump);
  // jo jno jb jnb jc jnc jae ja jbe jz je jnz jne js jns jp jpe jnp jpo jl jge jle jg ... (jmp is above)
  if (Length(LWord) >= 2) and (LWord[1] = 'j') then
    Exit(ckCondJump);
  Result := ckOther;
end;

function SplitBlocks(const AInsns: THexInsns): THexBlocks;
var
  LLeader: array of Boolean;
  I, J, LCount, LBlockStart: Integer;
  LKind: THexCodeKind;
  LFirst, LEnd: UInt64;
  LKinds: array of THexCodeKind;
begin
  SetLength(Result, 0);
  LCount := Length(AInsns);
  if LCount = 0 then
    Exit;
  SetLength(LLeader, LCount);
  SetLength(LKinds, LCount);
  for I := 0 to LCount - 1 do
    LLeader[I] := False;
  LLeader[0] := True;
  LFirst := AInsns[0].Address;
  LEnd := AInsns[LCount - 1].Address + UInt64(AInsns[LCount - 1].Size);
  for I := 0 to LCount - 1 do
  begin
    LKind := ClassifyInsn(AInsns[I].Text);
    LKinds[I] := LKind;
    if LKind in [ckJump, ckCondJump, ckReturn, ckStop] then
    begin
      // the instruction behind starts a block
      if I + 1 < LCount then
        LLeader[I + 1] := True;
      // a target inside the list starts a block
      if (LKind in [ckJump, ckCondJump]) and AInsns[I].HasTarget and (AInsns[I].Target >= LFirst) and (AInsns[I].Target < LEnd) then
        for J := 0 to LCount - 1 do
          if AInsns[J].Address = AInsns[I].Target then
          begin
            LLeader[J] := True;
            Break;
          end;
    end;
  end;
  LBlockStart := 0;
  for I := 1 to LCount do
    if (I = LCount) or LLeader[I] then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)].Start := AInsns[LBlockStart].Address;
      Result[High(Result)].Finish := AInsns[I - 1].Address + UInt64(AInsns[I - 1].Size);
      if LKinds[I - 1] in [ckJump, ckCondJump, ckReturn, ckStop] then
        Result[High(Result)].EndKind := LKinds[I - 1]
      else
        Result[High(Result)].EndKind := ckOther;
      LBlockStart := I;
    end;
end;

// padding or the end of the code before: CC, 90, 00, or a return (C3, C2 xx xx) right before
function BehindPadding(const ACode: TBytes; const APos: Integer): Boolean;
begin
  if APos = 0 then
    Exit(True);
  if ACode[APos - 1] in [$CC, $90, $00, $C3] then
    Exit(True);
  Result := (APos >= 3) and (ACode[APos - 3] = $C2);
end;

function LooksLikeStart(const ACode: TBytes; const APos: Integer; const AIs64: Boolean): Boolean;
var
  N: Integer;
  function At(const AOffset: Integer): Integer;
  begin
    if APos + AOffset < N then
      Result := ACode[APos + AOffset]
    else
      Result := -1;
  end;
begin
  N := Length(ACode);
  Result := False;
  // 32 bit: push ebp; mov ebp, esp   (55 8B EC, 55 89 E5) and the hot patch form (8B FF 55 8B EC)
  if (At(0) = $55) and (((At(1) = $8B) and (At(2) = $EC)) or ((At(1) = $89) and (At(2) = $E5))) then
    Exit(True);
  if (At(0) = $8B) and (At(1) = $FF) and (At(2) = $55) and (At(3) = $8B) and (At(4) = $EC) then
    Exit(True);
  if not AIs64 then
    Exit;
  // 64 bit: mov [rsp+x], rbx / rbp (48 89 5C 24, 48 89 6C 24), sub rsp, x (48 83 EC, 48 81 EC), push rbx with a rex (40 53), push rbp (40 55), mov rax, rsp (48 8B C4), mov r11, rsp
  // (4C 8B DC), push r12..r15 (41 54..41 57), push rdi / rsi (57 56 and 40 57 40 56)
  if (At(0) = $48) and (At(1) = $89) and ((At(2) = $5C) or (At(2) = $6C) or (At(2) = $74)) and (At(3) = $24) then
    Exit(True);
  if (At(0) = $48) and ((At(1) = $83) or (At(1) = $81)) and (At(2) = $EC) then
    Exit(True);
  if (At(0) = $40) and ((At(1) = $53) or (At(1) = $55) or (At(1) = $56) or (At(1) = $57)) then
    Exit(True);
  if (At(0) = $48) and (At(1) = $8B) and (At(2) = $C4) then
    Exit(True);
  if (At(0) = $4C) and (At(1) = $8B) and (At(2) = $DC) then
    Exit(True);
  if (At(0) = $41) and (At(1) >= $54) and (At(1) <= $57) then
    Exit(True);
  // push rbx / rsi / rdi followed by sub rsp
  if ((At(0) = $53) or (At(0) = $56) or (At(0) = $57)) and (At(1) = $48) and (At(2) = $83) and (At(3) = $EC) then
    Exit(True);
end;

function GuessFunctionStarts(const ACode: TBytes; const AIs64: Boolean): TArray<Integer>;
var
  LCalled: array of Boolean;
  LMark: array of Boolean;
  I, LTarget, LRel, N, LCount: Integer;
begin
  SetLength(Result, 0);
  N := Length(ACode);
  if N < 8 then
    Exit;
  SetLength(LCalled, N);
  SetLength(LMark, N);
  for I := 0 to N - 1 do
  begin
    LCalled[I] := False;
    LMark[I] := False;
  end;
  // the targets of calls (E8 rel32) inside the code
  for I := 0 to N - 6 do
    if ACode[I] = $E8 then
    begin
      LRel := Integer(Cardinal(ACode[I + 1]) or (Cardinal(ACode[I + 2]) shl 8) or (Cardinal(ACode[I + 3]) shl 16) or (Cardinal(ACode[I + 4]) shl 24));
      LTarget := I + 5 + LRel;
      if (LTarget >= 0) and (LTarget < N) then
        LCalled[LTarget] := True;
    end;
  LCount := 0;
  for I := 0 to N - 1 do
    // a called place that looks like a start, or a start that stands behind padding or a return
    if LooksLikeStart(ACode, I, AIs64) and (LCalled[I] or BehindPadding(ACode, I)) then
    begin
      LMark[I] := True;
      Inc(LCount);
    end
    else if LCalled[I] and BehindPadding(ACode, I) and (I > 0) and (ACode[I - 1] in [$CC, $C3]) then
    begin
      // a called place right behind int3 padding or a return, even without a known prologue (functions that start with other code)
      LMark[I] := True;
      Inc(LCount);
    end;
  SetLength(Result, LCount);
  LCount := 0;
  for I := 0 to N - 1 do
    if LMark[I] then
    begin
      Result[LCount] := I;
      Inc(LCount);
    end;
end;

function FindXrefs(const AData: TBytes; const ATarget: Int64; const AVa: UInt64; const AIs64: Boolean; const ACode: THexSpans; const AMax: Integer): THexXrefs;
var
  LList: TArray<THexXref>;
  LCount: Integer;
  I, K: Integer;
  LFrom, LTo, LPos, LTarget, LLen: Int64;
  LRel: Integer;
  LVa32: Cardinal;
  LTmp: THexXref;

  procedure Add(const AOffset: Int64; const AKind: THexXrefKind);
  begin
    if LCount >= AMax then
      Exit;
    if LCount >= Length(LList) then
      SetLength(LList, Length(LList) * 2 + 16);
    LList[LCount].Offset := AOffset;
    LList[LCount].Kind := AKind;
    Inc(LCount);
  end;

  function Rel32(const AAt: Int64): Integer;
  begin
    Result := Integer(Cardinal(AData[AAt]) or (Cardinal(AData[AAt + 1]) shl 8) or (Cardinal(AData[AAt + 2]) shl 16) or (Cardinal(AData[AAt + 3]) shl 24));
  end;

begin
  SetLength(Result, 0);
  LCount := 0;
  if (AMax < 1) or (Length(AData) = 0) then
    Exit;
  SetLength(LList, 0);
  for K := 0 to High(ACode) do
  begin
    LFrom := ACode[K].Start;
    if LFrom < 0 then
      LFrom := 0;
    LTo := ACode[K].Start + ACode[K].Length;
    if LTo > Length(AData) then
      LTo := Length(AData);
    LPos := LFrom;
    while LPos < LTo do
    begin
      // E8 call and E9 jmp with a 32 bit distance
      if ((AData[LPos] = $E8) or (AData[LPos] = $E9)) and (LPos + 5 <= LTo) then
      begin
        LTarget := LPos + 5 + Rel32(LPos + 1);
        if LTarget = ATarget then
        begin
          if AData[LPos] = $E8 then
            Add(LPos, xkCall)
          else
            Add(LPos, xkJump);
        end;
      end
      // 0F 80..8F: a conditional jump with a 32 bit distance
      else if (AData[LPos] = $0F) and (LPos + 6 <= LTo) and (AData[LPos + 1] >= $80) and (AData[LPos + 1] <= $8F) then
      begin
        LTarget := LPos + 6 + Rel32(LPos + 2);
        if LTarget = ATarget then
          Add(LPos, xkCondJump);
      end
      // FF 15 / FF 25 (call / jmp [rip + x]) and the operands of rip-relative mov, lea, cmp ... (REX, opcode, ModRM with mod 0 and r/m 5)
      else if AIs64 and (AData[LPos] = $FF) and (LPos + 6 <= LTo) and ((AData[LPos + 1] = $15) or (AData[LPos + 1] = $25)) then
      begin
        LTarget := LPos + 6 + Rel32(LPos + 2);
        if LTarget = ATarget then
          Add(LPos, xkRipRelative);
      end
      else if AIs64 and (AData[LPos] >= $48) and (AData[LPos] <= $4F) and (LPos + 7 <= LTo) and
        (AData[LPos + 1] in [$8B, $8D, $89, $3B, $39, $03, $2B, $0B, $33, $23, $85, $63, $13, $1B]) and ((AData[LPos + 2] and $C7) = $05) then
      begin
        LTarget := LPos + 7 + Rel32(LPos + 3);
        if LTarget = ATarget then
          Add(LPos, xkRipRelative);
      end;
      Inc(LPos);
    end;
  end;
  // pointers: the virtual address as 4 bytes (32 bit) or 8 bytes (64 bit) anywhere
  if AVa <> 0 then
  begin
    if AIs64 then
      LLen := 8
    else
      LLen := 4;
    LVa32 := Cardinal(AVa);
    for I := 0 to Length(AData) - Integer(LLen) do
      if AData[I] = Byte(AVa) then
      begin
        if AIs64 then
        begin
          if (AData[I + 1] = Byte(AVa shr 8)) and (AData[I + 2] = Byte(AVa shr 16)) and (AData[I + 3] = Byte(AVa shr 24)) and (AData[I + 4] = Byte(AVa shr 32)) and
            (AData[I + 5] = Byte(AVa shr 40)) and (AData[I + 6] = Byte(AVa shr 48)) and (AData[I + 7] = Byte(AVa shr 56)) then
            Add(I, xkPointer);
        end
        else if (AData[I + 1] = Byte(LVa32 shr 8)) and (AData[I + 2] = Byte(LVa32 shr 16)) and (AData[I + 3] = Byte(LVa32 shr 24)) then
          Add(I, xkPointer);
      end;
  end;
  SetLength(LList, LCount);
  // sort by offset (insertion sort: the list is nearly sorted, the code references come first and the pointers after)
  for I := 1 to LCount - 1 do
  begin
    LTmp := LList[I];
    K := I;
    while (K > 0) and (LList[K - 1].Offset > LTmp.Offset) do
    begin
      LList[K] := LList[K - 1];
      Dec(K);
    end;
    LList[K] := LTmp;
  end;
  Result := LList;
end;

end.
