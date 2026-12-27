// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Cfg;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The control flow graph of one routine, built from its instructions (a linear range, as the disassembler gives it), and what the lifter needs to know about the
// code around it: which instructions only build the stack frame, which belong to the exception frame of a try/finally, which registers an instruction reads and
// writes, and which registers are alive where.
//
// The Delphi compilers (Delphi 6 to 12, 32 bit) build an exception frame in a fixed way:
//
//   frame set       xor eax,eax / push ebp / push <handler> / push fs:[eax] / mov fs:[eax],esp
//   frame pop       xor eax,eax / pop edx / pop ecx / pop ecx / mov fs:[eax],edx
//   finally push    push <continue>       the code of the finally part follows, and ends with   ret   (Delphi 6)   or   pop eax / jmp eax   (Delphi 12)
//   handler         <handler>: jmp @HandleFinally / jmp <start of the finally part>
//
// ReadFrames recognizes this and records it as a TFrame; the instructions of the frame are marked, the handler stub is cut out of the flow and the "return" of the
// finally part becomes a jump to <continue>. Whatever does not fit the pattern stays plain code (and shows up as asm comments in the output).

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Contnrs{$ELSE}System.SysUtils, System.Classes, System.Contnrs{$ENDIF}, NativeLens.Pseudo.Insn;

type
  TInsnRole = (irNormal, irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irFinallyReturn, irHandlerStub);

  TBlockKind = (bkFall, bkJump, bkCond, bkRet, bkIndirect, bkEnd);

  TBlock = class
  public
    Id: Integer;
    // the instructions First .. Last (indices into the instruction list of the routine)
    First, Last: Integer;
    Start: UInt64;
    Kind: TBlockKind;
    // successor block ids: bkCond: [0] the jump target (condition true), [1] the next block; bkJump/bkFall: [0]
    Succ: TArray<Integer>;
    Pred: TArray<Integer>;
    // a jump that leaves the routine (a tail call): address, 0 if none
    ExitTarget: UInt64;
    Reachable: Boolean;
    // registers read before they are written in the block, registers written, alive at the start / at the end
    UseMask, DefMask, LiveIn, LiveOut: Cardinal;
    // the exception frame this block starts (index into Frames) or -1
    FrameStart: Integer;
    // reverse post order number (-1: not reachable)
    Order: Integer;
    // bkIndirect through a table that is known: the block that each index of the table leads to (a block can be named more than once)
    CaseTargets: TArray<Integer>;
  end;

  TFrame = record
    // instruction indices
    SetFirst, SetLast: Integer;
    PopFirst, PopLast: Integer;
    // the push of the address where the code continues after the finally part (-1: no finally frame)
    PushIndex: Integer;
    // the instruction that ends the finally part: ret, or the jmp of pop/jmp (-1: not found)
    ReturnIndex: Integer;
    HandlerAddr: UInt64;
    ContinueAddr: UInt64;
    // the address of the first instruction of the finally part, as the handler stub jumps to it (0: the handler is not a finally stub)
    FinallyAddr: UInt64;
    // blocks: the one after the frame set (the body starts there), the one that pops the frame, the first of the finally part, the one at the continue address
    BodyBlock, PopBlock, FinallyBlock, ContinueBlock: Integer;
    // nesting level, 0 outermost
    Level: Integer;
    IsExcept: Boolean;
    HandlerEnd: Integer;
    PendingNotes: TArray<string>;
  end;

  // For a jump through a table ("jmp [reg*4 + table]"): the addresses that the table holds, one per index; False when the table is not known
  TJumpTableFunc = function(const AInsns: TAsmInsns; const AIndex: Integer; out ATargets: TArray<UInt64>): Boolean of object;

  // For a call: the registers that carry its arguments (a bit per register), when the lifter knows the callee; False when it does not
  TCallReadsFunc = function(const AInsn: TAsmInsn; out AMask: Cardinal): Boolean of object;
  TExceptionNameFunc = function(const AInsn: TAsmInsn): string of object;
  TJumpTableProofFunc = function(const AIndex: Integer; out AFirst: Integer): Boolean of object;

  TCfg = class
  private
    FCallReads: TCallReadsFunc;
    FExceptionName: TExceptionNameFunc;
    FHasExceptionHandlers: Boolean;
    FJumpTable: TJumpTableFunc;
    FJumpTableProof: TJumpTableProofFunc;
    // the jumps through tables: the index of the instruction and the addresses of the table
    FSwitchInsn: TArray<Integer>;
    FSwitchTargets: TArray<TArray<UInt64>>;
    FInsns: TAsmInsns;
    FRoles: TArray<TInsnRole>;
    FBlocks: TObjectList;
    FFrames: TArray<TFrame>;
    FIs64: Boolean;
    FStart, FEnd: UInt64;
    FNotes: TStringList;
    FOrder: TArray<Integer>;
    FReturnsValue: Boolean;
    FHasFrame: Boolean;
    FLowReturn: Boolean;
    FFrameSize: Int64;
    FSavedRegs: Integer;
    FOutsideBlocks: TArray<Integer>;
    FOutsideAll: TArray<UInt64>;
    FOutsideTargets: TArray<UInt64>;
    FOutsideConditional: TArray<Boolean>;
    FFallsOffEnd: Boolean;
    FKeepExtent: Boolean;
    FReachedEnd: UInt64;
    procedure ComputeExtent;
    function GetBlock(const AIndex: Integer): TBlock;
    function GetBlockCount: Integer;
    function GetRole(const AIndex: Integer): TInsnRole;
    procedure MarkRoles;
    procedure MarkFrames;
    procedure RemoveFrame(const AIndex: Integer; const AKeepScaffolding: Boolean = True);
    procedure BuildBlocks;
    procedure LinkBlocks;
    procedure ComputeOrder;
    procedure ComputeReturnsValue;
    procedure ComputeLiveness;
  public
    // what an instruction reads and writes, as the analysis of the routine sees it (a ret reads the returned value; the write of al only is not a read of eax)
    procedure EffectsAt(const AIndex: Integer; out AReads, AWrites: Cardinal);
    procedure ApplyReturnContract(const AHasValue: Boolean);
    constructor Create(const AInsns: TAsmInsns; const AStart, AEnd: UInt64; const AIs64: Boolean; const ACallReads: TCallReadsFunc = nil;
      const AJumpTable: TJumpTableFunc = nil; const AExceptionName: TExceptionNameFunc = nil; const AJumpTableProof: TJumpTableProofFunc = nil);
    destructor Destroy; override;
    function IndexOfAddress(const AAddress: UInt64): Integer;
    function BlockAt(const AAddress: UInt64): Integer;
    property Insns: TAsmInsns read FInsns;
    property BlockCount: Integer read GetBlockCount;
    property Blocks[const AIndex: Integer]: TBlock read GetBlock; default;
    property Role[const AIndex: Integer]: TInsnRole read GetRole;
    property Frames: TArray<TFrame> read FFrames;
    property Notes: TStringList read FNotes;
    property Is64: Boolean read FIs64;
    property StartAddress: UInt64 read FStart;
    property EndAddress: UInt64 read FEnd;
    // the blocks in reverse post order (reachable ones only)
    property Order: TArray<Integer> read FOrder;
    // the routine seems to return a value in eax: on some path to a ret the last write to eax is not a call (a call result is taken as discarded: the callee may be a
    // procedure, and the type of the result is not in the code)
    property ReturnsValue: Boolean read FReturnsValue;
    property LowReturn: Boolean read FLowReturn;
    // the routine sets up ebp as the frame pointer (push ebp / mov ebp, esp); without it the locals are addressed from esp
    property HasFrame: Boolean read FHasFrame;
    property HasExceptionHandlers: Boolean read FHasExceptionHandlers;
    // from the prologue: the bytes that "sub rsp" (or "add esp, -n") reserves and the number of registers pushed
    property FrameSize: Int64 read FFrameSize;
    // The extent of the code that the entry reaches. The range that the cfg was made from is a guess of the caller (the next known start): when the flow falls off its end, or a
    // branch that is not a tail call goes beyond it, the range was too short.
    property FallsOffEnd: Boolean read FFallsOffEnd;
    // the targets (outside the range) of the jumps that the entry reaches, and whether the jump was conditional (a conditional jump out of a routine is no tail call)
    property OutsideTargets: TArray<UInt64> read FOutsideTargets;
    property OutsideConditional: TArray<Boolean> read FOutsideConditional;
    // the end (exclusive) of the last instruction that the entry reaches
    property ReachedEnd: UInt64 read FReachedEnd;
    property SavedRegs: Integer read FSavedRegs;
  end;

// The registers that carry arguments of a call whose callee is not known: the ones written since the last call or the start of the block (the arguments are set up
// right before the call). AFresh: the registers written so far.
function UnknownCallArgs(const AFresh: Cardinal; const AIs64: Boolean; const AInsn: TAsmInsn): Cardinal;

// The registers (bit per register, 0..15) that an instruction reads and writes. Memory operands read their base and index registers.
procedure InsnRegEffects(const AInsn: TAsmInsn; const AIs64: Boolean; out AReads, AWrites: Cardinal);

implementation

const
  RegBit0 = 1;

function Bit(const AReg: Integer): Cardinal;
begin
  // the stack pointer and the frame pointer are not tracked: they only address the stack
  if (AReg >= 0) and (AReg <= 15) and (AReg <> RegEsp) and (AReg <> RegEbp) then
    Result := RegBit0 shl AReg
  else
    Result := 0;
end;

function UnknownCallArgs(const AFresh: Cardinal; const AIs64: Boolean; const AInsn: TAsmInsn): Cardinal;
var
  LOwn: Cardinal;
begin
  if AIs64 then
    Result := AFresh and ((Cardinal(1) shl RegEcx) or (Cardinal(1) shl RegEdx) or (Cardinal(1) shl 8) or (Cardinal(1) shl 9))
  else
    Result := AFresh and ((Cardinal(1) shl RegEax) or (Cardinal(1) shl RegEcx) or (Cardinal(1) shl RegEdx));
  // the registers that make the address of the call (the table of virtual methods, the target) are not arguments
  LOwn := 0;
  if AInsn.OpCount >= 1 then
    case AInsn.Ops[0].Kind of
      okReg: LOwn := Bit(AInsn.Ops[0].Reg);
      okMem: LOwn := Bit(AInsn.Ops[0].Base) or Bit(AInsn.Ops[0].Index);
    end;
  Result := Result and not LOwn;
end;

function IsPush(const AInsn: TAsmInsn): Boolean;
begin
  Result := (AInsn.Mnemonic = 'push') and (AInsn.OpCount = 1);
end;

function IsReg(const AOp: TOperand; const AReg: Integer): Boolean;
begin
  Result := (AOp.Kind = okReg) and (AOp.Reg = AReg);
end;

function SameReg(const A, B: TOperand): Boolean;
begin
  Result := (A.Kind = okReg) and (B.Kind = okReg) and (A.Reg = B.Reg) and (A.Reg >= 0);
end;

procedure MemRegs(const AOp: TOperand; var AReads: Cardinal);
begin
  if AOp.Kind = okMem then
  begin
    AReads := AReads or Bit(AOp.Base) or Bit(AOp.Index);
  end;
end;

procedure InsnRegEffects(const AInsn: TAsmInsn; const AIs64: Boolean; out AReads, AWrites: Cardinal);
var
  LMn: string;
  I: Integer;
  LDestPartial: Boolean;
  LCond: string;
  LFill: UInt64;

  // the destination register is written (and read when the write is partial or the instruction also reads it)
  procedure WriteDest(const AOp: TOperand; const AAlsoRead: Boolean);
  begin
    if AOp.Kind = okReg then
    begin
      AWrites := AWrites or Bit(AOp.Reg);
      if AAlsoRead or (AOp.Bits = 8) or (AOp.Bits = 16) then
        AReads := AReads or Bit(AOp.Reg);
    end
    else
      MemRegs(AOp, AReads);
  end;

  procedure ReadOp(const AOp: TOperand);
  begin
    if AOp.Kind = okReg then
      AReads := AReads or Bit(AOp.Reg)
    else
      MemRegs(AOp, AReads);
  end;

begin
  AReads := 0;
  AWrites := 0;
  LMn := AInsn.Mnemonic;
  LDestPartial := False;
  if LMn = 'nop' then
    Exit;
  // the status word of the FPU goes through ax to the flags (fnstsw ax / sahf): no value of the program, so it must not look like a result that is returned
  if (LMn = 'fnstsw') or (LMn = 'fstsw') or (LMn = 'sahf') then
    Exit;
  if (LMn = 'mov') or (LMn = 'movzx') or (LMn = 'movsx') or (LMn = 'movsxd') or (LMn = 'lea') or (LMn = 'movabs') or (LMn = 'movbe') or (LMn = 'movd') or
    (LMn = 'movq') or (LMn = 'cvttss2si') or (LMn = 'cvttsd2si') or (LMn = 'cvtss2si') or (LMn = 'cvtsd2si') then
  begin
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], False);
    for I := 1 to AInsn.OpCount - 1 do
      ReadOp(AInsn.Ops[I]);
    // a store to memory reads the registers of the address, which WriteDest did
    Exit;
  end;
  if LogicalImmediateFill(AInsn, LFill) then
  begin
    WriteDest(AInsn.Ops[0], False);
    Exit;
  end;
  if (LMn = 'add') or (LMn = 'sub') or (LMn = 'adc') or (LMn = 'sbb') or (LMn = 'and') or (LMn = 'or') or (LMn = 'xor') or (LMn = 'shl') or (LMn = 'shr') or
    (LMn = 'sar') or (LMn = 'sal') or (LMn = 'rol') or (LMn = 'ror') or (LMn = 'rcl') or (LMn = 'rcr') or (LMn = 'shld') or (LMn = 'shrd') or (LMn = 'bts') or
    (LMn = 'btr') or (LMn = 'btc') then
  begin
    // xor r, r and sub r, r write a constant
    if ((LMn = 'xor') or (LMn = 'sub')) and (AInsn.OpCount = 2) and SameReg(AInsn.Ops[0], AInsn.Ops[1]) then
    begin
      AWrites := AWrites or Bit(AInsn.Ops[0].Reg);
      if (AInsn.Ops[0].Bits = 8) or (AInsn.Ops[0].Bits = 16) then
        AReads := AReads or Bit(AInsn.Ops[0].Reg);
      Exit;
    end;
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], True);
    for I := 1 to AInsn.OpCount - 1 do
      ReadOp(AInsn.Ops[I]);
    // shifts by cl read ecx: it is an operand ("cl")
    Exit;
  end;
  if (LMn = 'inc') or (LMn = 'dec') or (LMn = 'neg') or (LMn = 'not') or (LMn = 'bswap') then
  begin
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], True);
    Exit;
  end;
  if (LMn = 'cmp') or (LMn = 'test') or (LMn = 'bt') or (LMn = 'ucomiss') or (LMn = 'ucomisd') or (LMn = 'comiss') or (LMn = 'comisd') then
  begin
    for I := 0 to AInsn.OpCount - 1 do
      ReadOp(AInsn.Ops[I]);
    Exit;
  end;
  if LMn = 'push' then
  begin
    if AInsn.OpCount >= 1 then
      ReadOp(AInsn.Ops[0]);
    Exit;
  end;
  if LMn = 'pop' then
  begin
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], False);
    Exit;
  end;
  if (LMn = 'imul') then
  begin
    if AInsn.OpCount = 1 then
    begin
      ReadOp(AInsn.Ops[0]);
      AReads := AReads or Bit(RegEax);
      AWrites := AWrites or Bit(RegEax) or Bit(RegEdx);
    end
    else if AInsn.OpCount = 2 then
    begin
      WriteDest(AInsn.Ops[0], True);
      ReadOp(AInsn.Ops[1]);
    end
    else if AInsn.OpCount = 3 then
    begin
      WriteDest(AInsn.Ops[0], False);
      ReadOp(AInsn.Ops[1]);
      ReadOp(AInsn.Ops[2]);
    end;
    Exit;
  end;
  if (LMn = 'mul') or (LMn = 'div') or (LMn = 'idiv') then
  begin
    if AInsn.OpCount >= 1 then
      ReadOp(AInsn.Ops[0]);
    AReads := AReads or Bit(RegEax);
    if (LMn <> 'mul') then
      AReads := AReads or Bit(RegEdx);
    AWrites := AWrites or Bit(RegEax) or Bit(RegEdx);
    Exit;
  end;
  if (LMn = 'cdq') or (LMn = 'cqo') or (LMn = 'cwd') then
  begin
    AReads := Bit(RegEax);
    AWrites := Bit(RegEdx);
    Exit;
  end;
  if (LMn = 'cwde') or (LMn = 'cdqe') or (LMn = 'cbw') then
  begin
    AReads := Bit(RegEax);
    AWrites := Bit(RegEax);
    Exit;
  end;
  if (LMn = 'xchg') then
  begin
    for I := 0 to AInsn.OpCount - 1 do
      WriteDest(AInsn.Ops[I], True);
    Exit;
  end;
  LCond := CondOf(LMn);
  if (Copy(LMn, 1, 3) = 'set') and (LCond <> '') then
  begin
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], True);
    Exit;
  end;
  if (Copy(LMn, 1, 4) = 'cmov') and (LCond <> '') then
  begin
    if AInsn.OpCount >= 1 then
      WriteDest(AInsn.Ops[0], True);
    if AInsn.OpCount >= 2 then
      ReadOp(AInsn.Ops[1]);
    Exit;
  end;
  if LMn = 'call' then
  begin
    if AInsn.OpCount >= 1 then
      ReadOp(AInsn.Ops[0]);
    // the arguments in registers are not counted here (TCfg decides which ones a call reads); the volatile registers are written
    if AIs64 then
      AWrites := AWrites or Bit(RegEax) or Bit(RegEcx) or Bit(RegEdx) or Bit(8) or Bit(9) or Bit(10) or Bit(11)
    else
      AWrites := AWrites or Bit(RegEax) or Bit(RegEcx) or Bit(RegEdx);
    Exit;
  end;
  if (LMn = 'jmp') or (LCond <> '') and (LMn[1] = 'j') then
  begin
    if AInsn.OpCount >= 1 then
      ReadOp(AInsn.Ops[0]);
    Exit;
  end;
  if (LMn = 'ret') or (LMn = 'retn') then
    Exit;
  if LMn = 'leave' then
  begin
    AReads := Bit(RegEbp);
    AWrites := Bit(RegEbp);
    Exit;
  end;
  if (LMn = 'movsb') or (LMn = 'movsw') or (LMn = 'movsd') or (LMn = 'movsq') or (LMn = 'stosb') or (LMn = 'stosw') or (LMn = 'stosd') or (LMn = 'stosq') or
    (LMn = 'cmpsb') or (LMn = 'cmpsw') or (LMn = 'cmpsd') or (LMn = 'scasb') or (LMn = 'scasw') or (LMn = 'scasd') or (LMn = 'lodsb') or (LMn = 'lodsw') or
    (LMn = 'lodsd') then
  begin
    // string instructions: edi / esi / ecx (with a prefix) / eax
    AReads := Bit(RegEdi) or Bit(RegEsi) or Bit(RegEax);
    AWrites := Bit(RegEdi) or Bit(RegEsi);
    if AInsn.Prefix <> '' then
    begin
      AReads := AReads or Bit(RegEcx);
      AWrites := AWrites or Bit(RegEcx);
    end;
    if Copy(LMn, 1, 4) = 'scas' then
      AWrites := AWrites and not Bit(RegEsi);
    if Copy(LMn, 1, 4) = 'lods' then
      AWrites := AWrites or Bit(RegEax);
    Exit;
  end;
  if (LMn = 'int3') or (LMn = 'int') or (LMn = 'hlt') or (LMn = 'ud2') then
    Exit;
  // not known: every register operand counts as read, and the first one as written
  for I := 0 to AInsn.OpCount - 1 do
    ReadOp(AInsn.Ops[I]);
  if (AInsn.OpCount >= 1) and (AInsn.Ops[0].Kind = okReg) then
    AWrites := AWrites or Bit(AInsn.Ops[0].Reg);
  if LDestPartial then
    AReads := AReads or AWrites;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------

constructor TCfg.Create(const AInsns: TAsmInsns; const AStart, AEnd: UInt64; const AIs64: Boolean; const ACallReads: TCallReadsFunc; const AJumpTable: TJumpTableFunc; const AExceptionName: TExceptionNameFunc; const AJumpTableProof: TJumpTableProofFunc);
begin
  inherited Create;
  FCallReads := ACallReads;
  FExceptionName := AExceptionName;
  FJumpTable := AJumpTable;
  FJumpTableProof := AJumpTableProof;
  FInsns := AInsns;
  FStart := AStart;
  FEnd := AEnd;
  FIs64 := AIs64;
  FBlocks := TObjectList.Create(True);
  FNotes := TStringList.Create;
  SetLength(FRoles, Length(FInsns));
  MarkRoles;
  MarkFrames;
  BuildBlocks;
  LinkBlocks;
  ComputeOrder;
  ComputeExtent;
  ComputeReturnsValue;
  ComputeLiveness;
end;

destructor TCfg.Destroy;
begin
  FBlocks.Free;
  FNotes.Free;
  inherited;
end;

function TCfg.GetBlock(const AIndex: Integer): TBlock;
begin
  Result := TBlock(FBlocks[AIndex]);
end;

function TCfg.GetBlockCount: Integer;
begin
  Result := FBlocks.Count;
end;

function TCfg.GetRole(const AIndex: Integer): TInsnRole;
begin
  Result := FRoles[AIndex];
end;

function TCfg.IndexOfAddress(const AAddress: UInt64): Integer;
var
  L, H, M: Integer;
begin
  L := 0;
  H := High(FInsns);
  while L <= H do
  begin
    M := (L + H) div 2;
    if FInsns[M].Address = AAddress then
      Exit(M);
    if FInsns[M].Address < AAddress then
      L := M + 1
    else
      H := M - 1;
  end;
  Result := -1;
end;

function TCfg.BlockAt(const AAddress: UInt64): Integer;
var
  LIndex, L, H, M: Integer;
  LBlock: TBlock;
begin
  LIndex := IndexOfAddress(AAddress);
  if LIndex < 0 then
    Exit(-1);
  L := 0;
  H := FBlocks.Count - 1;
  while L <= H do
  begin
    M := L + (H - L) div 2;
    LBlock := Blocks[M];
    if LIndex < LBlock.First then
      H := M - 1
    else if LIndex > LBlock.Last then
      L := M + 1
    else
      Exit(M);
  end;
  Result := -1;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// roles

function IsPrologueInsn(const AInsn: TAsmInsn): Boolean;
begin
  Result := False;
  if (AInsn.Mnemonic = 'push') and (AInsn.OpCount = 1) then
  begin
    if AInsn.Ops[0].Kind = okReg then
      Exit((AInsn.Ops[0].Reg in [RegEbx, RegEsi, RegEdi, RegEbp, RegEcx]) or ((AInsn.Ops[0].Reg >= 12) and (AInsn.Ops[0].Reg <= 15)));
    if AInsn.Ops[0].Kind = okImm then
      Exit(AInsn.Ops[0].Imm = 0);
    Exit;
  end;
  if (AInsn.Mnemonic = 'mov') and (AInsn.OpCount = 2) and IsReg(AInsn.Ops[0], RegEbp) and IsReg(AInsn.Ops[1], RegEsp) then
    Exit(True);
  if ((AInsn.Mnemonic = 'sub') or (AInsn.Mnemonic = 'add')) and (AInsn.OpCount = 2) and IsReg(AInsn.Ops[0], RegEsp) and (AInsn.Ops[1].Kind = okImm) then
    Exit(True);
end;

function IsEpilogueInsn(const AInsn: TAsmInsn): Boolean;
begin
  Result := False;
  if (AInsn.Mnemonic = 'pop') and (AInsn.OpCount = 1) and (AInsn.Ops[0].Kind = okReg) then
    Exit((AInsn.Ops[0].Reg in [RegEbx, RegEsi, RegEdi, RegEbp, RegEcx, RegEdx]) or ((AInsn.Ops[0].Reg >= 12) and (AInsn.Ops[0].Reg <= 15)));
  if (AInsn.Mnemonic = 'mov') and (AInsn.OpCount = 2) and IsReg(AInsn.Ops[0], RegEsp) and IsReg(AInsn.Ops[1], RegEbp) then
    Exit(True);
  // lea rsp, [rbp + n]
  if (AInsn.Mnemonic = 'lea') and (AInsn.OpCount = 2) and IsReg(AInsn.Ops[0], RegEsp) and (AInsn.Ops[1].Kind = okMem) and (AInsn.Ops[1].Base = RegEbp) then
    Exit(True);
  if AInsn.Mnemonic = 'leave' then
    Exit(True);
  if ((AInsn.Mnemonic = 'add') or (AInsn.Mnemonic = 'sub')) and (AInsn.OpCount = 2) and IsReg(AInsn.Ops[0], RegEsp) and (AInsn.Ops[1].Kind = okImm) then
    Exit(True);
end;

procedure TCfg.MarkRoles;
var
  I, J: Integer;
begin
  // prologue: from the start
  FFrameSize := 0;
  FSavedRegs := 0;
  FHasFrame := False;
  for I := 0 to Length(FInsns) - 2 do
    if (FInsns[I].Mnemonic = 'mov') and (FInsns[I].OpCount = 2) and IsReg(FInsns[I].Ops[0], RegEbp) and IsReg(FInsns[I].Ops[1], RegEsp) then
    begin
      FHasFrame := True;
      Break;
    end;
  I := 0;
  while (I <= High(FInsns)) and IsPrologueInsn(FInsns[I]) do
  begin
    FRoles[I] := irPrologue;
    if (FInsns[I].Mnemonic = 'push') and (FInsns[I].Ops[0].Kind = okReg) then
      Inc(FSavedRegs)
    else if (FInsns[I].Mnemonic = 'sub') and (FInsns[I].Ops[0].Reg = RegEsp) and (FInsns[I].Ops[1].Kind = okImm) then
      FFrameSize := FInsns[I].Ops[1].Imm
    else if (FInsns[I].Mnemonic = 'add') and (FInsns[I].Ops[0].Reg = RegEsp) and (FInsns[I].Ops[1].Kind = okImm) and (FInsns[I].Ops[1].Imm < 0) then
      FFrameSize := -FInsns[I].Ops[1].Imm;
    Inc(I);
  end;
  // epilogue: backwards from every ret
  for I := 0 to High(FInsns) do
    if (FInsns[I].Mnemonic = 'ret') or (FInsns[I].Mnemonic = 'retn') then
    begin
      J := I - 1;
      while (J >= 0) and (FRoles[J] = irNormal) and IsEpilogueInsn(FInsns[J]) do
      begin
        FRoles[J] := irEpilogue;
        Dec(J);
      end;
    end;
end;

function InRange(const ACfg: TCfg; const AAddress: UInt64): Boolean;
begin
  Result := (AAddress >= ACfg.StartAddress) and (AAddress < ACfg.EndAddress);
end;

procedure TCfg.RemoveFrame(const AIndex: Integer; const AKeepScaffolding: Boolean);
var
  F: TFrame;
  I, K: Integer;
begin
  F := FFrames[AIndex];
  FKeepExtent := True;
  if AKeepScaffolding then
  begin
    if FRoles[F.SetFirst] = irFrameSet then FRoles[F.SetFirst] := irNormal;
    if (F.PopFirst >= 0) and (FRoles[F.PopFirst] = irFramePop) then FRoles[F.PopFirst] := irNormal;
  end
  else
  begin
    for I := F.SetFirst to F.SetLast do
      if FRoles[I] = irFrameSet then FRoles[I] := irNormal;
    if F.PopFirst >= 0 then
      for I := F.PopFirst to F.PopLast do
        if FRoles[I] = irFramePop then FRoles[I] := irNormal;
    if F.PushIndex >= 0 then FRoles[F.PushIndex] := irNormal;
  end;
  if F.ReturnIndex >= 0 then
  begin
    FRoles[F.ReturnIndex] := irNormal;
    if (F.ReturnIndex > 0) and (FRoles[F.ReturnIndex - 1] = irFinallyReturn) then FRoles[F.ReturnIndex - 1] := irNormal;
  end;
  if F.IsExcept and (F.HandlerEnd >= 0) then FRoles[F.HandlerEnd] := irNormal;
  K := IndexOfAddress(F.HandlerAddr);
  if (K >= 0) and (FRoles[K] = irHandlerStub) then
  begin
    FRoles[K] := irNormal;
    if (K < High(FInsns)) and (FRoles[K + 1] = irHandlerStub) then FRoles[K + 1] := irNormal;
  end;
  for I := AIndex to High(FFrames) - 1 do FFrames[I] := FFrames[I + 1];
  SetLength(FFrames, Length(FFrames) - 1);
  FHasExceptionHandlers := False;
  for I := 0 to High(FFrames) do
    if FFrames[I].IsExcept then FHasExceptionHandlers := True;
end;

procedure TCfg.MarkFrames;
var
  I, J, K, P, LPair: Integer;
  LReg: Integer;
  LFrame: TFrame;
  LOpen: array of Integer;
  LStack: array of Integer;
  LInsn: TAsmInsn;
  LHandler, LContinue, LDone, X, LTarget: Integer;
  LValid: Boolean;
  LReason: string;
  LReject: TArray<string>;

  procedure RejectCandidate(const AFirst: Integer; const AReason: string);
  begin
    FNotes.Add('SEH frame at 0x' + IntToHex(FInsns[AFirst].Address, 1) + ': ' + AReason + '; frame handling is not proven');
  end;

  function RuntimeName(const AIndex: Integer): string;
  var
    P: Integer;
  begin
    Result := '';
    if not Assigned(FExceptionName) then Exit;
    Result := LowerCase(FExceptionName(FInsns[AIndex]));
    P := LastDelimiter('.', Result);
    if P > 0 then Delete(Result, 1, P);
    while (Result <> '') and ((Result[1] = '@') or (Result[1] = '_')) do Delete(Result, 1, 1);
  end;

  function KnownStackPop(const AName: string): Integer;
  var LName: string;
  begin
    LName := StringReplace(AName, '.dll!', '.', [rfReplaceAll]);
    Result := -1;
    if (LName = 'kernel32.seterrormode') or (LName = 'kernel32.closehandle') or (LName = 'kernel32.findclose') or
      (LName = 'kernel32.globalunlock') or (LName = 'user32.destroymenu') or (LName = 'user32.destroywindow') or
      (LName = 'ole32.releasestgmedium') or (LName = 'oleaut32.sysfreestring') then Result := 4
    else if LName = 'user32.releasedc' then Result := 8;
  end;

  function IsRaiseExit(const AIndex: Integer): Boolean;
  var LName: string;
  begin
    Result := False;
    if not Assigned(FExceptionName) or (FInsns[AIndex].Mnemonic <> 'jmp') or (FInsns[AIndex].OpCount <> 1) or
      (FInsns[AIndex].Ops[0].Kind <> okRel) or (IndexOfAddress(FInsns[AIndex].Ops[0].Target) >= 0) then Exit;
    LName := LowerCase(FExceptionName(FInsns[AIndex]));
    Result := (LName = 'system.@raiseexcept') or (LName = 'system._raiseexcept') or (LName = 'system.raiseexcept');
  end;

  function ZeroBefore(const AIndex, AReg: Integer): Boolean;
  var
    Op: TAsmInsn;
  begin
    Result := False;
    if AIndex < 1 then Exit;
    Op := FInsns[AIndex - 1];
    if (Op.OpCount <> 2) or (Op.Ops[0].Kind <> okReg) or (Op.Ops[0].Reg <> AReg) or (Op.Ops[0].Bits <> 32) then Exit;
    Result := (((Op.Mnemonic = 'xor') or (Op.Mnemonic = 'sub')) and SameReg(Op.Ops[0], Op.Ops[1])) or
      ((Op.Mnemonic = 'mov') and (Op.Ops[1].Kind = okImm) and (Op.Ops[1].Imm = 0));
  end;

  function FinallyBalancePass(const AFrame: TFrame; const AAllowAssumptions: Boolean; out ANotes: TArray<string>; out AReason: string): Boolean;
  var
    LDepths, LQueue, LAssumed: TArray<Integer>;
    LIncoming: TArray<Boolean>;
    N, D, Q, LHead, LTail, LFirst, LLast, LNext, LFrameId, LPop: Integer;
    LGood, LReached: Boolean;
    LName, LNote, LUnprovenCall: string;
    Op: TAsmInsn;

    function Fail(const AText: string): Boolean;
    begin
      AReason := AText;
      if LUnprovenCall <> '' then AReason := AReason + '; ' + LUnprovenCall;
      Result := False;
    end;

    function FreshCallBytes(const AIndex: Integer): Integer;
    var
      P, T: Integer;
      Item: TAsmInsn;
      LBarrier: Boolean;
    begin
      Result := 0;
      P := AIndex - 1;
      while P >= LFirst do
      begin
        if LIncoming[P + 1] or (FRoles[P] <> irNormal) then Break;
        Item := FInsns[P];
        if (Item.Prefix <> '') or (Item.Mnemonic = 'call') or (Item.Mnemonic = 'jmp') or IsCondJump(Item.Mnemonic) or
          (Copy(Item.Mnemonic, 1, 4) = 'loop') or (Item.Mnemonic = 'ret') or (Item.Mnemonic = 'retn') then Break;
        if Item.Mnemonic = 'push' then
        begin
          if (Item.OpCount <> 1) or not (Item.Ops[0].Kind in [okReg, okImm, okMem]) or not (Item.Ops[0].Bits in [0, 32]) then Break;
          if (Item.Ops[0].Kind = okMem) and (not (Item.Ops[0].MemBits in [0, 32]) or (Item.Ops[0].Seg <> '') or
            (Item.Ops[0].Base = RegEsp) or (Item.Ops[0].Index = RegEsp)) then Break;
          if IsReg(Item.Ops[0], RegEsp) then Break;
          Inc(Result, 4);
        end
        else
        begin
          if (Item.Mnemonic = 'pop') or (Item.Mnemonic = 'leave') or (Item.Mnemonic = 'enter') or
            (Copy(Item.Mnemonic, 1, 4) = 'push') or (Copy(Item.Mnemonic, 1, 3) = 'pop') or (Copy(Item.Mnemonic, 1, 4) = 'iret') then Break;
          LBarrier := False;
          for T := 0 to Item.OpCount - 1 do
            if IsReg(Item.Ops[T], RegEsp) or ((Item.Ops[T].Kind = okMem) and
              ((Item.Ops[T].Base = RegEsp) or (Item.Ops[T].Index = RegEsp))) then LBarrier := True;
          if LBarrier then Break;
        end;
        Dec(P);
      end;
    end;

    procedure Enqueue(const AIndex, ADepth: Integer);
    var
      P: Integer;
    begin
      if (AIndex < LFirst) or (AIndex > LLast) then
      begin
        LGood := Fail('cleanup flow leaves its cleanup at 0x' + IntToHex(FInsns[N].Address, 1));
        Exit;
      end;
      if (ADepth < -4) or (ADepth > 65536) then
      begin
        LGood := Fail('cleanup stack depth is outside the supported range at 0x' + IntToHex(FInsns[AIndex].Address, 1));
        Exit;
      end;
      P := AIndex - LFirst;
      if LDepths[P] = Low(Integer) then
      begin
        LDepths[P] := ADepth;
        LQueue[LTail] := AIndex;
        Inc(LTail);
      end
      else if LDepths[P] <> ADepth then LGood := Fail('different stack depths (' + IntToStr(LDepths[P]) + ' and ' +
        IntToStr(ADepth) + ' bytes) reach 0x' + IntToHex(FInsns[AIndex].Address, 1));
    end;

  begin
    Result := False;
    SetLength(ANotes, 0);
    AReason := '';
    LUnprovenCall := '';
    LFirst := AFrame.PushIndex + 1;
    LLast := AFrame.ReturnIndex;
    if (LFirst < 0) or (LLast < LFirst) or (LLast - LFirst > 20000) then Exit(Fail('cleanup instruction bounds are not proven'));
    SetLength(LDepths, LLast - LFirst + 1);
    SetLength(LQueue, Length(LDepths));
    SetLength(LIncoming, Length(FInsns));
    SetLength(LAssumed, Length(FInsns));
    for N := 0 to High(FInsns) do
      if (FInsns[N].OpCount = 1) and (FInsns[N].Ops[0].Kind = okRel) and
        ((FInsns[N].Mnemonic = 'jmp') or IsCondJump(FInsns[N].Mnemonic) or (Copy(FInsns[N].Mnemonic, 1, 4) = 'loop')) then
      begin
        Q := IndexOfAddress(FInsns[N].Ops[0].Target);
        if Q >= 0 then LIncoming[Q] := True;
      end;
    for N := 0 to High(LDepths) do LDepths[N] := Low(Integer);
    LHead := 0;
    LTail := 0;
    LGood := True;
    LReached := False;
    N := LFirst;
    Enqueue(LFirst, 0);
    while (LHead < LTail) and LGood do
    begin
      N := LQueue[LHead];
      Inc(LHead);
      D := LDepths[N - LFirst];
      Op := FInsns[N];
      if N = LLast then
      begin
        if (Op.Mnemonic = 'ret') or (Op.Mnemonic = 'retn') then
          LGood := (D = 0) and ((Op.OpCount = 0) or ((Op.Ops[0].Kind = okImm) and (Op.Ops[0].Imm = 0)))
        else LGood := (Op.Mnemonic = 'jmp') and (Op.OpCount = 1) and (Op.Ops[0].Kind = okReg) and (D = -4);
        if not LGood then LGood := Fail('cleanup return at 0x' + IntToHex(Op.Address, 1) + ' has stack depth ' + IntToStr(D) + ' bytes');
        LReached := LGood;
        Continue;
      end;
      if (Op.Mnemonic = 'ret') or (Op.Mnemonic = 'retn') or ((Op.Mnemonic = 'jmp') and (FRoles[N] = irFinallyReturn)) then
      begin
        LFrameId := -1;
        for Q := 0 to High(FFrames) do
          if FFrames[Q].ReturnIndex = N then LFrameId := Q;
        if LFrameId < 0 then Exit(Fail('unclaimed return inside cleanup at 0x' + IntToHex(Op.Address, 1)));
        if Op.Mnemonic <> 'jmp' then Dec(D, 4);
        Enqueue(IndexOfAddress(FFrames[LFrameId].ContinueAddr), D);
        Continue;
      end;
      if Op.Mnemonic = 'push' then
      begin
        if (Op.OpCount <> 1) or not (Op.Ops[0].Bits in [0, 32]) or
          ((Op.Ops[0].Kind = okMem) and not (Op.Ops[0].MemBits in [0, 32])) then
          Exit(Fail('unsupported push in cleanup at 0x' + IntToHex(Op.Address, 1)));
        Inc(D, 4);
      end
      else if Op.Mnemonic = 'pop' then
      begin
        if (Op.OpCount <> 1) or not (Op.Ops[0].Bits in [0, 32]) or
          ((Op.Ops[0].Kind = okMem) and not (Op.Ops[0].MemBits in [0, 32])) or IsReg(Op.Ops[0], RegEsp) then
          Exit(Fail('unsupported pop in cleanup at 0x' + IntToHex(Op.Address, 1)));
        Dec(D, 4);
      end
      else if (Op.OpCount = 2) and IsReg(Op.Ops[0], RegEsp) then
      begin
        if Op.Ops[0].Bits <> 32 then Exit(Fail('non-32-bit stack adjustment in cleanup at 0x' + IntToHex(Op.Address, 1)));
        if (Op.Ops[1].Kind = okImm) and (Op.Ops[1].Imm >= -65536) and (Op.Ops[1].Imm <= 65536) and (Op.Mnemonic = 'add') then Dec(D, Op.Ops[1].Imm)
        else if (Op.Ops[1].Kind = okImm) and (Op.Ops[1].Imm >= -65536) and (Op.Ops[1].Imm <= 65536) and (Op.Mnemonic = 'sub') then Inc(D, Op.Ops[1].Imm)
        else Exit(Fail('unsupported stack-pointer write in cleanup at 0x' + IntToHex(Op.Address, 1)));
      end
      else
      begin
        if (Op.Mnemonic = 'leave') or (Op.Mnemonic = 'enter') or (Op.Mnemonic = 'pushad') or (Op.Mnemonic = 'popad') or
          (Op.Mnemonic = 'pusha') or (Op.Mnemonic = 'popa') or (Copy(Op.Mnemonic, 1, 5) = 'pushf') or
          (Copy(Op.Mnemonic, 1, 4) = 'popf') or (Copy(Op.Mnemonic, 1, 4) = 'iret') then
          Exit(Fail('unsupported stack instruction in cleanup at 0x' + IntToHex(Op.Address, 1)));
        for Q := 0 to Op.OpCount - 1 do
          if IsReg(Op.Ops[Q], RegEsp) and not ((Op.Mnemonic = 'mov') and (Q = 1)) and
            not ((Op.Mnemonic = 'cmp') or (Op.Mnemonic = 'test')) then
            Exit(Fail('unsupported stack-pointer use in cleanup at 0x' + IntToHex(Op.Address, 1)));
        if Op.Mnemonic = 'call' then
        begin
          LName := '';
          if Assigned(FExceptionName) then LName := LowerCase(FExceptionName(Op));
          LPop := KnownStackPop(LName);
          if LPop < 0 then LPop := 0;
          if AAllowAssumptions and (LName = '') then
          begin
            LPop := FreshCallBytes(N);
            if (LPop > 0) and (LPop <= D) then LAssumed[N] := LPop;
          end;
          if (LPop = 0) and (D > 0) then
          begin
            LUnprovenCall := 'stack cleanup of call at 0x' + IntToHex(Op.Address, 1);
            if LName <> '' then LUnprovenCall := LUnprovenCall + ' (' + LName + ')';
            LUnprovenCall := LUnprovenCall + ' is not proven';
          end;
          if LPop > D then Exit(Fail('call at 0x' + IntToHex(Op.Address, 1) + ' removes ' + IntToStr(LPop) +
            ' stack bytes but only ' + IntToStr(D) + ' bytes are available'));
          Dec(D, LPop);
        end;
      end;
      if (D < 0) and not ((N = LLast - 1) and (Op.Mnemonic = 'pop') and (FInsns[LLast].Mnemonic = 'jmp')) then
        Exit(Fail('negative cleanup stack depth at 0x' + IntToHex(Op.Address, 1)));
      if (Op.Mnemonic = 'jmp') or IsCondJump(Op.Mnemonic) or (Copy(Op.Mnemonic, 1, 4) = 'loop') then
      begin
        if (Op.OpCount <> 1) or (Op.Ops[0].Kind <> okRel) then
          Exit(Fail('unresolved branch inside cleanup at 0x' + IntToHex(Op.Address, 1)));
        LNext := IndexOfAddress(Op.Ops[0].Target);
        Enqueue(LNext, D);
        if Op.Mnemonic = 'jmp' then Continue;
      end;
      Enqueue(N + 1, D);
    end;
    Result := LGood and LReached;
    if not Result and (AReason = '') then AReason := 'cleanup return is not reachable with a proven stack depth';
    if Result then
      for N := 0 to High(LAssumed) do
        if LAssumed[N] > 0 then
        begin
          LNote := 'SEH call at 0x' + IntToHex(FInsns[N].Address, 1) + ': Delphi callee-cleanup assumed for ' +
            IntToStr(LAssumed[N]) + ' bytes of fresh stack arguments; ABI is not proven';
          SetLength(ANotes, Length(ANotes) + 1);
          ANotes[High(ANotes)] := LNote;
        end;
  end;

  function FinallyBalanced(const AFrame: TFrame; out ANotes: TArray<string>; out AReason: string): Boolean;
  begin
    Result := FinallyBalancePass(AFrame, False, ANotes, AReason);
    if not Result then Result := FinallyBalancePass(AFrame, True, ANotes, AReason);
  end;

  function HasInteriorEntry(const AFirst, ALast: Integer): Boolean;
  var
    N, T: Integer;
  begin
    Result := False;
    for N := 0 to High(FInsns) do
      if ((N < AFirst) or (N > ALast)) and (FInsns[N].OpCount = 1) and (FInsns[N].Ops[0].Kind = okRel) and
        ((FInsns[N].Mnemonic = 'jmp') or IsCondJump(FInsns[N].Mnemonic) or (Copy(FInsns[N].Mnemonic, 1, 4) = 'loop')) then
      begin
        T := IndexOfAddress(FInsns[N].Ops[0].Target);
        if (T > AFirst) and (T <= ALast) then Exit(True);
      end;
  end;

  function FrameRestoreAt(const ALast: Integer): Boolean;
  var
    N: Integer;
    Op: TAsmInsn;
  begin
    Result := False;
    if (ALast < 4) or (ALast > High(FInsns)) then Exit;
    Op := FInsns[ALast];
    if (Op.Mnemonic <> 'mov') or (Op.OpCount <> 2) or (Op.Ops[0].Kind <> okMem) or (Op.Ops[0].Seg <> 'fs') or
      (Op.Ops[0].Base < 0) or (Op.Ops[0].Index >= 0) or (Op.Ops[0].Disp <> 0) or (Op.Ops[1].Kind <> okReg) or (Op.Ops[1].Bits <> 32) then Exit;
    if (Op.Ops[0].Base in [RegEsp, RegEbp]) or (Op.Ops[0].Base > 7) or not (Op.Ops[0].MemBits in [0, 32]) then Exit;
    if not ZeroBefore(ALast - 3, Op.Ops[0].Base) or not IsReg(FInsns[ALast - 3].Ops[0], Op.Ops[1].Reg) then Exit;
    for N := ALast - 3 to ALast - 1 do
      if (FInsns[N].Mnemonic <> 'pop') or (FInsns[N].OpCount <> 1) or (FInsns[N].Ops[0].Kind <> okReg) or
        (FInsns[N].Ops[0].Bits <> 32) or IsReg(FInsns[N].Ops[0], RegEsp) or IsReg(FInsns[N].Ops[0], Op.Ops[0].Base) or
        ((N > ALast - 3) and IsReg(FInsns[N].Ops[0], Op.Ops[1].Reg)) then Exit;
    Result := not HasInteriorEntry(ALast - 4, ALast);
  end;

  function DirectFrameRestoreAt(const ALast: Integer): Boolean;
  var Op: TAsmInsn;
  begin
    Result := False;
    if (ALast < 1) or (ALast > High(FInsns)) then Exit;
    Op := FInsns[ALast];
    if (Op.Prefix <> '') or (Op.Mnemonic <> 'add') or (Op.OpCount <> 2) or not IsReg(Op.Ops[0], RegEsp) or
      (Op.Ops[0].Bits <> 32) or (Op.Ops[1].Kind <> okImm) or (Op.Ops[1].Imm <> 8) then Exit;
    Op := FInsns[ALast - 1];
    Result := (Op.Prefix = '') and (Op.Mnemonic = 'pop') and (Op.OpCount = 1) and (Op.Ops[0].Kind = okMem) and
      (Op.Ops[0].Seg = 'fs') and (Op.Ops[0].Base < 0) and (Op.Ops[0].Index < 0) and (Op.Ops[0].Disp = 0) and
      (Op.Ops[0].MemBits in [0, 32]) and not HasInteriorEntry(ALast - 1, ALast);
  end;

  function IsUnwindExit(const AIndex: Integer; const AFrame: TFrame): Boolean;
  var
    N, F, T, LDirect, LReturn: Integer;
    LMatch, LOuter: Boolean;
    Op: TAsmInsn;
    function EpilogueInsn32(const AInsn: TAsmInsn): Boolean;
    begin
      Result := False;
      if AInsn.Prefix <> '' then Exit;
      if (AInsn.Mnemonic = 'pop') and (AInsn.OpCount = 1) and (AInsn.Ops[0].Kind = okReg) and
        (AInsn.Ops[0].Bits = 32) and (AInsn.Ops[0].Reg in [RegEbx, RegEsi, RegEdi, RegEbp, RegEcx, RegEdx]) then Exit(True);
      if (AInsn.Mnemonic = 'leave') and (AInsn.OpCount = 0) then Exit(FHasFrame);
      if (AInsn.OpCount <> 2) or not IsReg(AInsn.Ops[0], RegEsp) or (AInsn.Ops[0].Bits <> 32) then Exit;
      if (AInsn.Mnemonic = 'mov') and IsReg(AInsn.Ops[1], RegEbp) and (AInsn.Ops[1].Bits = 32) then Exit(FHasFrame);
      Result := (AInsn.Mnemonic = 'add') and (AInsn.Ops[1].Kind = okImm) and (AInsn.Ops[1].Imm > 0) and
        (AInsn.Ops[1].Imm <= 65536) and ((AInsn.Ops[1].Imm mod 4) = 0);
    end;
  begin
    Result := False;
    if (FInsns[AIndex].Mnemonic <> 'jmp') or (FInsns[AIndex].OpCount <> 1) or (FInsns[AIndex].Ops[0].Kind <> okRel) then Exit;
    T := IndexOfAddress(FInsns[AIndex].Ops[0].Target);
    if T < 0 then Exit;
    LMatch := (AFrame.ContinueAddr <> 0) and (FInsns[AIndex].Ops[0].Target = AFrame.ContinueAddr);
    LOuter := False;
    for F := 0 to High(FFrames) do
      if (FFrames[F].SetFirst < AFrame.SetFirst) and (FFrames[F].PopFirst > AFrame.PopFirst) then
      begin
        LOuter := True;
        if (T = FFrames[F].PopFirst) or ((FFrames[F].ContinueAddr <> 0) and
          (FInsns[AIndex].Ops[0].Target = FFrames[F].ContinueAddr)) then LMatch := True;
      end;
    if not LMatch and not LOuter and (IndexOfAddress(AFrame.ContinueAddr) >= 0) and (T >= IndexOfAddress(AFrame.ContinueAddr)) then
    begin
      LReturn := T;
      Op := FInsns[LReturn];
      if (Op.Prefix = '') and (Op.Mnemonic = 'mov') and (Op.OpCount = 2) and IsReg(Op.Ops[0], RegEax) and
        (Op.Ops[0].Bits = 32) and (Op.Ops[1].Kind = okReg) and (Op.Ops[1].Bits = 32) then Inc(LReturn);
      while (LReturn <= High(FInsns)) and (FRoles[LReturn] = irEpilogue) and EpilogueInsn32(FInsns[LReturn]) do Inc(LReturn);
      LMatch := (LReturn <= High(FInsns)) and (LReturn > T) and (FInsns[LReturn].Prefix = '') and
        ((FInsns[LReturn].Mnemonic = 'ret') or (FInsns[LReturn].Mnemonic = 'retn')) and
        ((FInsns[LReturn].OpCount = 0) or ((FInsns[LReturn].OpCount = 1) and (FInsns[LReturn].Ops[0].Kind = okImm) and
        (FInsns[LReturn].Ops[0].Imm >= 0) and (FInsns[LReturn].Ops[0].Imm <= 65535) and ((FInsns[LReturn].Ops[0].Imm mod 4) = 0)));
    end;
    if not LMatch then Exit;
    N := AIndex - 1;
    LDirect := -1;
    while N > AFrame.SetLast do
      if FrameRestoreAt(N) then Dec(N, 5)
      else if DirectFrameRestoreAt(N) then
      begin
        if LDirect >= 0 then Exit;
        LDirect := N - 1;
        Dec(N, 2);
      end
      else Break;
    Result := (N > AFrame.SetLast) and (FInsns[N].Mnemonic = 'call') and (RuntimeName(N) = 'tryfinallyexit') and
      not HasInteriorEntry(N, AIndex);
    if Result and (LDirect >= 0) then
    begin
      FRoles[LDirect] := irFramePop;
      FRoles[LDirect + 1] := irFramePop;
    end;
  end;

  function ProtectedFlowValid(const AFrame: TFrame; var ANotes: TArray<string>; out AReason: string): Boolean;
  var
    LQueue, LOpaque: TArray<Integer>;
    LSeen: TArray<Boolean>;
    N, F, LHead, LTail, LNext: Integer;
    LGood: Boolean;
    Op: TAsmInsn;
    LTargets: TArray<UInt64>;
    function Fail(const AText: string): Boolean;
    begin
      AReason := AText;
      Result := False;
    end;
    procedure Enqueue(const AIndex: Integer);
    begin
      if (AIndex <= AFrame.SetLast) or (AIndex > AFrame.PopFirst) then
      begin
        AReason := 'protected flow at 0x' + IntToHex(FInsns[N].Address, 1);
        if (FInsns[N].OpCount = 1) and (FInsns[N].Ops[0].Kind = okRel) then
          AReason := AReason + ' jumps to 0x' + IntToHex(FInsns[N].Ops[0].Target, 1);
        LGood := Fail(AReason + ' outside the frame without a proven unwind');
        Exit;
      end;
      if LSeen[AIndex] then Exit;
      LSeen[AIndex] := True;
      LQueue[LTail] := AIndex;
      Inc(LTail);
    end;
  begin
    Result := False;
    AReason := '';
    if AFrame.PopFirst <= AFrame.SetLast then Exit(Fail('protected region bounds are not proven'));
    SetLength(LQueue, Length(FInsns));
    SetLength(LSeen, Length(FInsns));
    LHead := 0; LTail := 0; LGood := True;
    N := AFrame.SetLast + 1;
    Enqueue(N);
    while (LHead < LTail) and LGood do
    begin
      N := LQueue[LHead]; Inc(LHead);
      if N = AFrame.PopFirst then Continue;
      Op := FInsns[N];
      if FRoles[N] = irFinallyReturn then
      begin
        LNext := -1;
        for F := 0 to High(FFrames) do
          if FFrames[F].ReturnIndex = N then LNext := IndexOfAddress(FFrames[F].ContinueAddr);
        if Op.Mnemonic = 'pop' then Enqueue(N + 1) else Enqueue(LNext);
        Continue;
      end;
      if (Op.Mnemonic = 'ret') or (Op.Mnemonic = 'retn') then
        Exit(Fail('return at 0x' + IntToHex(Op.Address, 1) + ' occurs before the protected frame is restored'));
      if FRoles[N] = irHandlerStub then Exit(Fail('normal flow reaches handler stub at 0x' + IntToHex(Op.Address, 1)));
      if (Op.Mnemonic = 'jmp') or IsCondJump(Op.Mnemonic) or (Copy(Op.Mnemonic, 1, 4) = 'loop') then
      begin
        if Op.OpCount <> 1 then Exit(Fail('unsupported protected branch at 0x' + IntToHex(Op.Address, 1)));
        if Op.Ops[0].Kind = okRel then
        begin
          if not IsUnwindExit(N, AFrame) and not IsRaiseExit(N) then Enqueue(IndexOfAddress(Op.Ops[0].Target));
        end
        else if (Op.Mnemonic = 'jmp') and (Op.Ops[0].Kind in [okMem, okReg]) and Assigned(FJumpTable) and FJumpTable(FInsns, N, LTargets) then
        begin
          if Length(LTargets) = 0 then Exit(Fail('jump table at 0x' + IntToHex(Op.Address, 1) + ' has no proven targets'));
          for F := 0 to High(LTargets) do Enqueue(IndexOfAddress(LTargets[F]));
        end
        else if (Op.Mnemonic = 'jmp') and (Op.Ops[0].Kind in [okMem, okReg]) and not AFrame.IsExcept and
          (AFrame.PushIndex > AFrame.PopLast) and (AFrame.ReturnIndex > AFrame.PushIndex) and
          (AFrame.FinallyAddr = FInsns[AFrame.PushIndex + 1].Address) and (IndexOfAddress(AFrame.ContinueAddr) >= 0) then
        begin
          FKeepExtent := True;
          SetLength(LOpaque, Length(LOpaque) + 1);
          LOpaque[High(LOpaque)] := N;
        end
        else Exit(Fail('unresolved protected jump at 0x' + IntToHex(Op.Address, 1)));
        if Op.Mnemonic = 'jmp' then Continue;
      end;
      Enqueue(N + 1);
    end;
    Result := LGood;
    if Result then
      for N := 0 to High(LOpaque) do
      begin
        SetLength(ANotes, Length(ANotes) + 1);
        ANotes[High(ANotes)] := 'SEH region contains an opaque indirect jump at 0x' + IntToHex(FInsns[LOpaque[N]].Address, 1) +
          ': targets are unresolved; no case arms or successor edges are inferred';
      end;
  end;

begin
  SetLength(FFrames, 0);
  if FIs64 then Exit;
  // frame set, anchored at "push dword ptr fs:[R]"
  for I := 3 to High(FInsns) do
  begin
    LInsn := FInsns[I];
    if not ((LInsn.Mnemonic = 'push') and (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okMem) and (LInsn.Ops[0].Seg = 'fs') and (LInsn.Ops[0].Base >= 0) and
      (LInsn.Ops[0].Disp = 0)) then
      Continue;
    if not (IsPush(FInsns[I - 1]) and (FInsns[I - 1].Ops[0].Kind = okImm) and
      IsPush(FInsns[I - 2]) and IsReg(FInsns[I - 2].Ops[0], RegEbp)) then Continue;
    if I = High(FInsns) then
    begin
      RejectCandidate(I - 3, 'frame setup ends before its FS link write');
      Continue;
    end;
    LReg := LInsn.Ops[0].Base;
    if (LReg in [RegEsp, RegEbp]) or (LReg > 7) or not (LInsn.Ops[0].MemBits in [0, 32]) or
      (LInsn.Ops[0].Index >= 0) or not ZeroBefore(I - 2, LReg) then
    begin
      RejectCandidate(I - 3, 'zero FS base and 32-bit frame setup are not proven');
      Continue;
    end;
    if not ((FInsns[I + 1].Mnemonic = 'mov') and (FInsns[I + 1].OpCount = 2) and (FInsns[I + 1].Ops[0].Kind = okMem) and (FInsns[I + 1].Ops[0].Seg = 'fs') and
      (FInsns[I + 1].Ops[0].Base = LReg) and (FInsns[I + 1].Ops[0].Index < 0) and (FInsns[I + 1].Ops[0].Disp = 0) and IsReg(FInsns[I + 1].Ops[1], RegEsp)) then
    begin
      RejectCandidate(I - 3, 'FS link write at 0x' + IntToHex(FInsns[I + 1].Address, 1) + ' does not match the frame setup');
      Continue;
    end;
    if not (FInsns[I + 1].Ops[0].MemBits in [0, 32]) or (FInsns[I + 1].Ops[1].Bits <> 32) then
    begin
      RejectCandidate(I - 3, 'FS link write is not 32-bit');
      Continue;
    end;
    LFrame := Default(TFrame);
    LFrame.SetFirst := I - 3;
    LFrame.SetLast := I + 1;
    if HasInteriorEntry(LFrame.SetFirst, LFrame.SetLast) then
    begin
      RejectCandidate(LFrame.SetFirst, 'a branch enters the interior of the frame setup');
      Continue;
    end;
    LFrame.HandlerAddr := UInt64(FInsns[I - 1].Ops[0].Imm);
    LFrame.HandlerEnd := -1;
    LFrame.PopFirst := -1;
    LFrame.PopLast := -1;
    LFrame.PushIndex := -1;
    LFrame.ReturnIndex := -1;
    LFrame.BodyBlock := -1;
    LFrame.PopBlock := -1;
    LFrame.FinallyBlock := -1;
    LFrame.ContinueBlock := -1;
    SetLength(FFrames, Length(FFrames) + 1);
    FFrames[High(FFrames)] := LFrame;
    for K := LFrame.SetFirst + 1 to LFrame.SetLast do
      FRoles[K] := irFrameSet;
  end;
  SetLength(LReject, Length(FFrames));
  for J := 0 to High(FFrames) do
  begin
    K := IndexOfAddress(FFrames[J].HandlerAddr);
    if (K < 1) or (K + 1 > High(FInsns)) then Continue;
    if (FInsns[K].Mnemonic = 'jmp') and (FInsns[K].OpCount = 1) and (FInsns[K].Ops[0].Kind = okRel) and
      (FInsns[K + 1].Mnemonic = 'jmp') and (FInsns[K + 1].OpCount = 1) and (FInsns[K + 1].Ops[0].Kind = okRel) then
    begin
      P := IndexOfAddress(FInsns[K + 1].Ops[0].Target) - 1;
      if (P > FFrames[J].SetLast + 4) and (P < K) and IsPush(FInsns[P]) and (FInsns[P].Ops[0].Kind = okImm) and
        (IndexOfAddress(UInt64(FInsns[P].Ops[0].Imm)) > K + 1) and FrameRestoreAt(P - 1) then
      begin
        FFrames[J].PopFirst := P - 5;
        FFrames[J].PopLast := P - 1;
        FFrames[J].PushIndex := P;
        FFrames[J].ContinueAddr := UInt64(FInsns[P].Ops[0].Imm);
        FFrames[J].FinallyAddr := FInsns[P + 1].Address;
      end;
    end;
    if (FFrames[J].PopLast < 0) and (K > FFrames[J].SetLast + 5) and (FInsns[K - 1].Mnemonic = 'jmp') and
      (FInsns[K - 1].OpCount = 1) and (FInsns[K - 1].Ops[0].Kind = okRel) and
      (IndexOfAddress(FInsns[K - 1].Ops[0].Target) > K) and FrameRestoreAt(K - 2) then
    begin
      FFrames[J].PopFirst := K - 6;
      FFrames[J].PopLast := K - 2;
      FFrames[J].ContinueAddr := FInsns[K - 1].Ops[0].Target;
    end;
  end;
  SetLength(LOpen, 0);
  I := 0;
  while I <= High(FInsns) do
  begin
    // an open frame: the frame set that ends at I
    for J := 0 to High(FFrames) do
      if FFrames[J].SetLast = I then
      begin
        SetLength(LOpen, Length(LOpen) + 1);
        LOpen[High(LOpen)] := J;
        FFrames[J].Level := Length(LOpen) - 1;
      end;
    if (Length(LOpen) > 0) and FrameRestoreAt(I) then
    begin
      LPair := -1;
      for P := High(LOpen) downto 0 do
        if FFrames[LOpen[P]].PopLast = I then LPair := P;
      if LPair < 0 then
        for P := High(LOpen) downto 0 do
          if (LPair < 0) and (FFrames[LOpen[P]].PopLast < 0) then LPair := P;
      for K := I - 3 to I do FRoles[K] := irFramePop;
      if LPair >= 0 then
      begin
        LHandler := LOpen[LPair];
        for P := LPair to High(LOpen) - 1 do LOpen[P] := LOpen[P + 1];
        SetLength(LOpen, Length(LOpen) - 1);
        FFrames[LHandler].PopFirst := I - 4;
        FFrames[LHandler].PopLast := I;
        if (I + 1 <= High(FInsns)) and IsPush(FInsns[I + 1]) and (FInsns[I + 1].Ops[0].Kind = okImm) and
          (UInt64(FInsns[I + 1].Ops[0].Imm) > FInsns[I + 1].Address) then
        begin
          FFrames[LHandler].PushIndex := I + 1;
          FFrames[LHandler].ContinueAddr := UInt64(FInsns[I + 1].Ops[0].Imm);
          FRoles[I + 1] := irFinallyPush;
        end;
      end;
    end;
    Inc(I);
  end;
  // the end of each finally part: the first "ret" or "pop R / jmp R" after its push that no inner frame claims (inner frames close first)
  SetLength(LStack, 0);
  for I := 0 to High(FInsns) do
  begin
    if FRoles[I] = irFinallyPush then
    begin
      for J := 0 to High(FFrames) do
        if FFrames[J].PushIndex = I then
        begin
          SetLength(LStack, Length(LStack) + 1);
          LStack[High(LStack)] := J;
        end;
      Continue;
    end;
    if Length(LStack) = 0 then
      Continue;
    if (FRoles[I] = irNormal) and ((FInsns[I].Mnemonic = 'ret') or (FInsns[I].Mnemonic = 'retn')) then
    begin
      J := LStack[High(LStack)];
      SetLength(LStack, Length(LStack) - 1);
      FFrames[J].ReturnIndex := I;
      FRoles[I] := irFinallyReturn;
    end
    else if (FRoles[I] = irNormal) and (FInsns[I].Mnemonic = 'jmp') and (FInsns[I].OpCount = 1) and (FInsns[I].Ops[0].Kind = okReg) and (I > 0) and
      (FInsns[I].Ops[0].Bits = 32) and (FInsns[I - 1].Mnemonic = 'pop') and (FInsns[I - 1].OpCount = 1) and
      (FInsns[I - 1].Ops[0].Bits = 32) and IsReg(FInsns[I - 1].Ops[0], FInsns[I].Ops[0].Reg) then
    begin
      J := LStack[High(LStack)];
      SetLength(LStack, Length(LStack) - 1);
      FFrames[J].ReturnIndex := I;
      FRoles[I] := irFinallyReturn;
      FRoles[I - 1] := irFinallyReturn;
    end;
  end;
  // the handler stubs: at the handler address "jmp x" and then "jmp <start of the finally part>"
  for J := 0 to High(FFrames) do
  begin
    K := IndexOfAddress(FFrames[J].HandlerAddr);
    if (K >= 0) and (K + 1 <= High(FInsns)) and (FInsns[K].Mnemonic = 'jmp') and (FInsns[K + 1].Mnemonic = 'jmp') and (FInsns[K + 1].OpCount = 1) and
      (FInsns[K + 1].Ops[0].Kind = okRel) and (FFrames[J].PushIndex >= 0) then
    begin
      FFrames[J].FinallyAddr := FInsns[K + 1].Ops[0].Target;
      FRoles[K] := irHandlerStub;
      FRoles[K + 1] := irHandlerStub;
    end;
  end;
  for J := 0 to High(FFrames) do
  begin
    if (FFrames[J].PushIndex >= 0) or (FFrames[J].PopLast < 0) then Continue;
    K := IndexOfAddress(FFrames[J].HandlerAddr);
    I := FFrames[J].PopLast + 1;
    if (K < I) or (K + 1 > High(FInsns)) or (I > High(FInsns)) then
    begin
      LReject[J] := 'handler at 0x' + IntToHex(FFrames[J].HandlerAddr, 1) + ' is outside its expected instruction range';
      Continue;
    end;
    if (FInsns[I].Mnemonic <> 'jmp') or (FInsns[I].OpCount <> 1) or (FInsns[I].Ops[0].Kind <> okRel) then
    begin
      LReject[J] := 'normal flow does not skip the handler after restore at 0x' + IntToHex(FInsns[FFrames[J].PopLast].Address, 1);
      Continue;
    end;
    LContinue := IndexOfAddress(FInsns[I].Ops[0].Target);
    if (LContinue <= K + 1) or not ((FInsns[K].Mnemonic = 'jmp') or (FInsns[K].Mnemonic = 'call')) then
    begin
      LReject[J] := 'handler dispatch or continuation at 0x' + IntToHex(FFrames[J].HandlerAddr, 1) + ' is not proven';
      Continue;
    end;
    if RuntimeName(K) <> 'handleanyexception' then
    begin
      LReject[J] := 'handler at 0x' + IntToHex(FFrames[J].HandlerAddr, 1);
      if (FInsns[K].OpCount = 1) and (FInsns[K].Ops[0].Kind = okRel) then
        LReject[J] := LReject[J] + ' targets 0x' + IntToHex(FInsns[K].Ops[0].Target, 1);
      LReject[J] := LReject[J] + ' without a resolved HandleAnyException contract';
      Continue;
    end;
    LDone := -1;
    for X := K + 1 to LContinue - 1 do
      if (FInsns[X].Mnemonic = 'call') and (RuntimeName(X) = 'doneexcept') then
      begin
        if LDone >= 0 then
        begin
          LDone := -1;
          Break;
        end;
        LDone := X;
      end;
    if LDone < 0 then
    begin
      LReject[J] := 'handler at 0x' + IntToHex(FFrames[J].HandlerAddr, 1) + ' has no unique resolved DoneExcept exit';
      Continue;
    end;
    LValid := True;
    for X := LDone + 1 to LContinue - 1 do
      if not ((FInsns[X].Mnemonic = 'nop') or ((FInsns[X].Mnemonic = 'jmp') and (FInsns[X].OpCount = 1) and
        (FInsns[X].Ops[0].Kind = okRel) and (FInsns[X].Ops[0].Target = FInsns[LContinue].Address))) then LValid := False;
    for X := K + 1 to LDone do
    begin
      if (FInsns[X].Mnemonic = 'ret') or (FInsns[X].Mnemonic = 'retn') then LValid := False;
      if (FInsns[X].Mnemonic = 'jmp') or IsCondJump(FInsns[X].Mnemonic) then
      begin
        if (FInsns[X].OpCount <> 1) or (FInsns[X].Ops[0].Kind <> okRel) then LValid := False
        else
        begin
          LTarget := IndexOfAddress(FInsns[X].Ops[0].Target);
          if (LTarget <= K) or (LTarget > LDone) then LValid := False;
        end;
      end;
    end;
    for X := 0 to High(FInsns) do
      if ((X < K) or (X > LDone)) and (FInsns[X].OpCount = 1) and (FInsns[X].Ops[0].Kind = okRel) and
        ((FInsns[X].Mnemonic = 'jmp') or IsCondJump(FInsns[X].Mnemonic)) then
      begin
        LTarget := IndexOfAddress(FInsns[X].Ops[0].Target);
        if (LTarget >= K) and (LTarget <= LDone) then LValid := False;
      end;
    if not LValid then
    begin
      LReject[J] := 'handler flow at 0x' + IntToHex(FFrames[J].HandlerAddr, 1) + ' crosses its validated exception region';
      Continue;
    end;
    FFrames[J].IsExcept := True;
    FFrames[J].HandlerEnd := LDone;
    FFrames[J].FinallyAddr := FInsns[K + 1].Address;
    FFrames[J].ContinueAddr := FInsns[LContinue].Address;
    FRoles[K] := irHandlerStub;
    FRoles[LDone] := irFramePop;
    FHasExceptionHandlers := True;
  end;
  J := High(FFrames);
  while J >= 0 do
  begin
    LFrame := FFrames[J];
    LReason := LReject[J];
    LValid := LFrame.IsExcept;
    if not LValid then
    begin
      if LFrame.PopFirst < 0 then LReason := 'no atomic frame restore was found for handler at 0x' + IntToHex(LFrame.HandlerAddr, 1)
      else if LFrame.PushIndex < 0 then
      begin
        if LReason = '' then LReason := 'handler at 0x' + IntToHex(LFrame.HandlerAddr, 1) + ' has no proven cleanup continuation';
      end
      else if LFrame.ReturnIndex <= LFrame.PushIndex then LReason := 'cleanup return is missing after 0x' + IntToHex(FInsns[LFrame.PushIndex].Address, 1)
      else if LFrame.FinallyAddr <> FInsns[LFrame.PushIndex + 1].Address then
        LReason := 'handler at 0x' + IntToHex(LFrame.HandlerAddr, 1) + ' does not identify the cleanup entry at 0x' + IntToHex(FInsns[LFrame.PushIndex + 1].Address, 1)
      else if IndexOfAddress(LFrame.ContinueAddr) < 0 then
        LReason := 'cleanup continuation 0x' + IntToHex(LFrame.ContinueAddr, 1) + ' is not an instruction boundary in the listing'
      else LValid := FinallyBalanced(LFrame, FFrames[J].PendingNotes, LReason);
    end;
    if LValid and HasInteriorEntry(LFrame.SetFirst, LFrame.SetLast) then
    begin
      LValid := False;
      LReason := 'a branch enters the interior of the frame setup';
    end;
    if LValid and HasInteriorEntry(LFrame.PopFirst, LFrame.PopLast) then
    begin
      LValid := False;
      LReason := 'a branch enters the interior of the frame restore at 0x' + IntToHex(FInsns[LFrame.PopFirst].Address, 1);
    end;
    if LValid then LValid := ProtectedFlowValid(LFrame, FFrames[J].PendingNotes, LReason);
    if not LValid then
    begin
      RejectCandidate(LFrame.SetFirst, LReason);
      RemoveFrame(J);
    end;
    Dec(J);
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// blocks

// An instruction that ends the routine for good: ud2, and "int 0x29" (the fast fail of the Microsoft compiler, which does not return)
function IsTrap(const AInsn: TAsmInsn): Boolean;
begin
  Result := (AInsn.Prefix = '') and ((AInsn.Mnemonic = 'ud2') or ((AInsn.Mnemonic = 'int') and (AInsn.OpCount = 1) and (AInsn.Ops[0].Kind = okImm) and (AInsn.Ops[0].Imm = $29)));
end;

procedure TCfg.BuildBlocks;
var
  LLeader: array of Boolean;
  I, J, K, LTarget, LGuard, X, Y: Integer;
  LBlock: TBlock;
  LInsn: TAsmInsn;
  LTargets: TArray<UInt64>;
  LOk, LAtomic: Boolean;
  LInvalid: TArray<Boolean>;
begin
  SetLength(LLeader, Length(FInsns) + 1);
  if Length(FInsns) = 0 then
    Exit;
  LLeader[0] := True;
  for I := 0 to High(FInsns) do
  begin
    LInsn := FInsns[I];
    // a handler stub is a block of its own
    if (FRoles[I] = irHandlerStub) and ((I = 0) or (FRoles[I - 1] <> irHandlerStub)) then
      LLeader[I] := True;
    if (I > 0) and (FRoles[I - 1] = irHandlerStub) and (FRoles[I] <> irHandlerStub) then
      LLeader[I] := True;
    if IsTrap(LInsn) then
      LLeader[I + 1] := True;
    if (LInsn.Mnemonic = 'jmp') or IsCondJump(LInsn.Mnemonic) or (LInsn.Mnemonic = 'ret') or (LInsn.Mnemonic = 'retn') or (Copy(LInsn.Mnemonic, 1, 4) = 'loop') then
    begin
      LLeader[I + 1] := True;
      // a jump through a table: every address of the table starts a block (only addresses of this routine)
      if (LInsn.Mnemonic = 'jmp') and Assigned(FJumpTable) and (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind in [okMem, okReg]) and FJumpTable(FInsns, I, LTargets) then
      begin
        LOk := True;
        for J := 0 to High(LTargets) do
          if IndexOfAddress(LTargets[J]) < 0 then
            LOk := False;
        if LOk and (Length(LTargets) > 0) then
        begin
          SetLength(FSwitchInsn, Length(FSwitchInsn) + 1);
          FSwitchInsn[High(FSwitchInsn)] := I;
          SetLength(FSwitchTargets, Length(FSwitchTargets) + 1);
          FSwitchTargets[High(FSwitchTargets)] := LTargets;
          for J := 0 to High(LTargets) do
            LLeader[IndexOfAddress(LTargets[J])] := True;
        end;
      end;
      if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okRel) then
      begin
        LTarget := IndexOfAddress(LInsn.Ops[0].Target);
        if LTarget >= 0 then
          LLeader[LTarget] := True;
      end;
    end;
  end;
  SetLength(LInvalid, Length(FSwitchInsn));
  for I := 0 to High(FSwitchInsn) do
  begin
    LGuard := -1;
    if Assigned(FJumpTableProof) then
    begin
      if not FJumpTableProof(FSwitchInsn[I], LGuard) or (LGuard < 0) or (LGuard > FSwitchInsn[I]) then
      begin
        LInvalid[I] := True;
        Continue;
      end;
    end
    else
    begin
      K := FSwitchInsn[I] - 1;
      while (K > 0) and (K >= FSwitchInsn[I] - 24) do
      begin
        if ((FInsns[K].Mnemonic = 'ja') or (FInsns[K].Mnemonic = 'jae') or (FInsns[K].Mnemonic = 'jnbe') or (FInsns[K].Mnemonic = 'jnb') or (FInsns[K].Mnemonic = 'jnc')) and
          (FInsns[K - 1].Mnemonic = 'cmp') then
        begin
          LGuard := K;
          Break;
        end;
        Dec(K);
      end;
    end;
    if LGuard < 0 then Continue;
    for X := 0 to High(FSwitchTargets) do
      for Y := 0 to High(FSwitchTargets[X]) do
        if (FSwitchTargets[X][Y] > FInsns[LGuard].Address) and (FSwitchTargets[X][Y] <= FInsns[FSwitchInsn[I]].Address) then LInvalid[I] := True;
  end;
  for I := High(FSwitchInsn) downto 0 do
    if LInvalid[I] then
    begin
      FNotes.Add('case table at 0x' + IntToHex(FInsns[FSwitchInsn[I]].Address, 1) + ': another indirect edge bypasses its range guard');
      for J := I to High(FSwitchInsn) - 1 do
      begin
        FSwitchInsn[J] := FSwitchInsn[J + 1];
        FSwitchTargets[J] := FSwitchTargets[J + 1];
      end;
      SetLength(FSwitchInsn, Length(FSwitchInsn) - 1);
      SetLength(FSwitchTargets, Length(FSwitchTargets) - 1);
    end;
  for I := High(FFrames) downto 0 do
  begin
    LOk := True;
    LAtomic := True;
    for X := FFrames[I].SetLast + 1 to FFrames[I].PopFirst - 1 do
      if (FInsns[X].Mnemonic = 'jmp') and (FInsns[X].OpCount = 1) and (FInsns[X].Ops[0].Kind in [okMem, okReg]) and
        not (FRoles[X] in [irHandlerStub, irFinallyReturn]) then
      begin
        K := -1;
        for Y := 0 to High(FSwitchInsn) do
          if FSwitchInsn[Y] = X then K := Y;
        if K < 0 then
        begin
          SetLength(LTargets, 0);
          if (Assigned(FJumpTable) and FJumpTable(FInsns, X, LTargets)) or FFrames[I].IsExcept or
            (FFrames[I].PushIndex <= FFrames[I].PopLast) or (FFrames[I].ReturnIndex <= FFrames[I].PushIndex) or
            (FFrames[I].FinallyAddr <> FInsns[FFrames[I].PushIndex + 1].Address) or (IndexOfAddress(FFrames[I].ContinueAddr) < 0) then LOk := False
          else FKeepExtent := True;
        end;
      end;
    for X := 0 to High(FSwitchTargets) do
      for Y := 0 to High(FSwitchTargets[X]) do
      begin
        K := IndexOfAddress(FSwitchTargets[X][Y]);
        if ((K > FFrames[I].SetFirst) and (K <= FFrames[I].SetLast)) or
          ((K > FFrames[I].PopFirst) and (K <= FFrames[I].PopLast)) then
        begin
          LOk := False;
          LAtomic := False;
        end;
        if FFrames[I].IsExcept and (K >= IndexOfAddress(FFrames[I].HandlerAddr)) and (K <= FFrames[I].HandlerEnd) then LOk := False;
        if (FSwitchInsn[X] > FFrames[I].SetLast) and (FSwitchInsn[X] < FFrames[I].PopFirst) and
          ((K <= FFrames[I].SetLast) or (K > FFrames[I].PopFirst)) then LOk := False;
      end;
    if not LOk then
    begin
      FNotes.Add('SEH frame at 0x' + IntToHex(FInsns[FFrames[I].SetFirst].Address, 1) + ': indirect flow crosses its protected region');
      RemoveFrame(I, LAtomic);
    end;
  end;
  // the exception frame: the body starts after the frame set, the pop and the finally part start blocks
  for J := 0 to High(FFrames) do
  begin
    for K := 0 to High(FFrames[J].PendingNotes) do
      if FNotes.IndexOf(FFrames[J].PendingNotes[K]) < 0 then FNotes.Add(FFrames[J].PendingNotes[K]);
    if FFrames[J].SetLast + 1 <= High(FInsns) then
      LLeader[FFrames[J].SetLast + 1] := True;
    if FFrames[J].PopFirst >= 0 then
      LLeader[FFrames[J].PopFirst] := True;
    if (FFrames[J].PushIndex >= 0) or FFrames[J].IsExcept then
    begin
      if (FFrames[J].PushIndex >= 0) and (FFrames[J].PushIndex + 1 <= High(FInsns)) then
        LLeader[FFrames[J].PushIndex + 1] := True;
      K := IndexOfAddress(FFrames[J].ContinueAddr);
      if K >= 0 then
        LLeader[K] := True;
    end;
    K := IndexOfAddress(FFrames[J].FinallyAddr);
    if (FFrames[J].FinallyAddr <> 0) and (K >= 0) then
      LLeader[K] := True;
  end;
  I := 0;
  while I <= High(FInsns) do
  begin
    J := I;
    while (J < High(FInsns)) and not LLeader[J + 1] do
      Inc(J);
    LBlock := TBlock.Create;
    LBlock.Id := FBlocks.Count;
    LBlock.First := I;
    LBlock.Last := J;
    LBlock.Start := FInsns[I].Address;
    LBlock.FrameStart := -1;
    LBlock.Order := -1;
    FBlocks.Add(LBlock);
    I := J + 1;
  end;
end;

procedure AddSucc(const ABlock: TBlock; const AId: Integer);
begin
  SetLength(ABlock.Succ, Length(ABlock.Succ) + 1);
  ABlock.Succ[High(ABlock.Succ)] := AId;
end;

procedure TCfg.LinkBlocks;
var
  I, J, K, LTarget, LNext: Integer;
  LBlock, LOther: TBlock;
  LLast: TAsmInsn;
  LMissing: Boolean;
begin
  for I := 0 to FBlocks.Count - 1 do
  begin
    LBlock := Blocks[I];
    LLast := FInsns[LBlock.Last];
    LNext := I + 1;
    if FRoles[LBlock.Last] = irHandlerStub then
    begin
      // the handler is entered by the system, not by the code
      LBlock.Kind := bkRet;
      Continue;
    end;
    if FRoles[LBlock.Last] = irFinallyReturn then
    begin
      LBlock.Kind := bkJump;
      for J := 0 to High(FFrames) do
        if FFrames[J].ReturnIndex = LBlock.Last then
        begin
          LTarget := BlockAt(FFrames[J].ContinueAddr);
          if LTarget >= 0 then
            AddSucc(LBlock, LTarget)
          else
            LBlock.Kind := bkRet;
        end;
      Continue;
    end;
    if (LLast.Mnemonic = 'ret') or (LLast.Mnemonic = 'retn') or IsTrap(LLast) then
    begin
      LBlock.Kind := bkRet;
      Continue;
    end;
    if (LLast.Mnemonic = 'jmp') then
    begin
      if (LLast.OpCount = 1) and (LLast.Ops[0].Kind = okRel) then
      begin
        LTarget := BlockAt(LLast.Ops[0].Target);
        if LTarget >= 0 then
        begin
          LBlock.Kind := bkJump;
          AddSucc(LBlock, LTarget);
        end
        else
        begin
          // a jump out of the routine: a tail call
          LBlock.Kind := bkRet;
          LBlock.ExitTarget := LLast.Ops[0].Target;
          SetLength(FOutsideBlocks, Length(FOutsideBlocks) + 1);
          FOutsideBlocks[High(FOutsideBlocks)] := I;
          SetLength(FOutsideAll, Length(FOutsideAll) + 1);
          FOutsideAll[High(FOutsideAll)] := LLast.Ops[0].Target;
        end;
      end
      else
      begin
        LBlock.Kind := bkIndirect;
        // a table that is known: the blocks of its addresses follow (each once in the flow graph, in the order of the table in CaseTargets)
        for J := 0 to High(FSwitchInsn) do
          if FSwitchInsn[J] = LBlock.Last then
          begin
            SetLength(LBlock.CaseTargets, Length(FSwitchTargets[J]));
            for K := 0 to High(FSwitchTargets[J]) do
            begin
              LTarget := BlockAt(FSwitchTargets[J][K]);
              LBlock.CaseTargets[K] := LTarget;
              if LTarget >= 0 then
              begin
                LMissing := False;
                for LNext := 0 to High(LBlock.Succ) do
                  if LBlock.Succ[LNext] = LTarget then
                    LMissing := True;
                if not LMissing then
                  AddSucc(LBlock, LTarget);
              end;
            end;
          end;
      end;
      Continue;
    end;
    if IsCondJump(LLast.Mnemonic) or (Copy(LLast.Mnemonic, 1, 4) = 'loop') then
    begin
      LMissing := False;
      LTarget := -1;
      if (LLast.OpCount = 1) and (LLast.Ops[0].Kind = okRel) then
        LTarget := BlockAt(LLast.Ops[0].Target);
      if (LTarget < 0) or (LNext >= FBlocks.Count) then
        LMissing := True;
      if LMissing then
      begin
        LBlock.Kind := bkRet;
        if (LLast.OpCount = 1) and (LLast.Ops[0].Kind = okRel) then
          LBlock.ExitTarget := LLast.Ops[0].Target;
        FNotes.Add('conditional jump at 0x' + IntToHex(LLast.Address, 1) + ' leaves the routine');
        if (LLast.OpCount = 1) and (LLast.Ops[0].Kind = okRel) and (LTarget < 0) then
        begin
          SetLength(FOutsideBlocks, Length(FOutsideBlocks) + 1);
          FOutsideBlocks[High(FOutsideBlocks)] := I;
          SetLength(FOutsideAll, Length(FOutsideAll) + 1);
          FOutsideAll[High(FOutsideAll)] := LLast.Ops[0].Target;
        end;
        Continue;
      end;
      LBlock.Kind := bkCond;
      AddSucc(LBlock, LTarget);
      AddSucc(LBlock, LNext);
      Continue;
    end;
    // falls through
    if LNext < FBlocks.Count then
    begin
      LBlock.Kind := bkFall;
      AddSucc(LBlock, LNext);
    end
    else
      LBlock.Kind := bkEnd;
  end;
  for J := 0 to High(FFrames) do
    if FFrames[J].IsExcept then
    begin
      I := BlockAt(FInsns[FFrames[J].SetLast].Address);
      K := BlockAt(FFrames[J].FinallyAddr);
      if (I >= 0) and (K >= 0) then AddSucc(Blocks[I], K);
    end;
  for I := 0 to FBlocks.Count - 1 do
    for J := 0 to High(Blocks[I].Succ) do
    begin
      LOther := Blocks[Blocks[I].Succ[J]];
      SetLength(LOther.Pred, Length(LOther.Pred) + 1);
      LOther.Pred[High(LOther.Pred)] := I;
    end;
  // the blocks of the exception frames
  for J := 0 to High(FFrames) do
  begin
    FFrames[J].BodyBlock := BlockAt(FInsns[FFrames[J].SetLast].Address + UInt64(FInsns[FFrames[J].SetLast].Size));
    if FFrames[J].PopFirst >= 0 then
      FFrames[J].PopBlock := BlockAt(FInsns[FFrames[J].PopFirst].Address);
    if FFrames[J].PushIndex >= 0 then
    begin
      if FFrames[J].PushIndex + 1 <= High(FInsns) then
        FFrames[J].FinallyBlock := BlockAt(FInsns[FFrames[J].PushIndex + 1].Address);
      FFrames[J].ContinueBlock := BlockAt(FFrames[J].ContinueAddr);
    end
    else if FFrames[J].IsExcept then
    begin
      FFrames[J].FinallyBlock := BlockAt(FFrames[J].FinallyAddr);
      FFrames[J].ContinueBlock := BlockAt(FFrames[J].ContinueAddr);
    end;
  end;
end;

procedure TCfg.ComputeExtent;
var
  I, J: Integer;
  LEnd: UInt64;
  LConditional: Boolean;
begin
  FFallsOffEnd := False;
  FReachedEnd := FStart;
  SetLength(FOutsideTargets, 0);
  SetLength(FOutsideConditional, 0);
  for I := 0 to FBlocks.Count - 1 do
  begin
    if not Blocks[I].Reachable then
      Continue;
    LEnd := FInsns[Blocks[I].Last].Address + UInt64(FInsns[Blocks[I].Last].Size);
    if LEnd > FReachedEnd then
      FReachedEnd := LEnd;
    if Blocks[I].Kind = bkEnd then
      FFallsOffEnd := True;
  end;
  for J := 0 to High(FOutsideBlocks) do
    if Blocks[FOutsideBlocks[J]].Reachable then
    begin
      LConditional := IsCondJump(FInsns[Blocks[FOutsideBlocks[J]].Last].Mnemonic) or (Copy(FInsns[Blocks[FOutsideBlocks[J]].Last].Mnemonic, 1, 4) = 'loop');
      SetLength(FOutsideTargets, Length(FOutsideTargets) + 1);
      FOutsideTargets[High(FOutsideTargets)] := FOutsideAll[J];
      SetLength(FOutsideConditional, Length(FOutsideConditional) + 1);
      FOutsideConditional[High(FOutsideConditional)] := LConditional;
    end;
  if FKeepExtent and (FEnd > FReachedEnd) then FReachedEnd := FEnd;
end;

procedure TCfg.ComputeOrder;
var
  LVisited: array of Boolean;
  LStack, LNext, LPost: TArray<Integer>;
  I, LDepth, LCount, LId, LSucc: Integer;
  LBlock: TBlock;
begin
  if FBlocks.Count = 0 then
    Exit;
  SetLength(LVisited, FBlocks.Count);
  SetLength(LStack, FBlocks.Count);
  SetLength(LNext, FBlocks.Count);
  SetLength(LPost, FBlocks.Count);
  LDepth := 0;
  LCount := 0;
  LStack[0] := 0;
  LVisited[0] := True;
  // Keep the recursive DFS successor order without using the thread stack.
  while LDepth >= 0 do
  begin
    LId := LStack[LDepth];
    LBlock := Blocks[LId];
    if LNext[LDepth] < Length(LBlock.Succ) then
    begin
      LSucc := LBlock.Succ[LNext[LDepth]];
      Inc(LNext[LDepth]);
      if not LVisited[LSucc] then
      begin
        LVisited[LSucc] := True;
        Inc(LDepth);
        LStack[LDepth] := LSucc;
        LNext[LDepth] := 0;
      end;
    end
    else
    begin
      LPost[LCount] := LId;
      Inc(LCount);
      Dec(LDepth);
    end;
  end;
  SetLength(FOrder, LCount);
  for I := 0 to LCount - 1 do
  begin
    FOrder[LCount - 1 - I] := LPost[I];
    Blocks[LPost[I]].Reachable := True;
  end;
  for I := 0 to High(FOrder) do
    Blocks[FOrder[I]].Order := I;
end;

procedure TCfg.ComputeReturnsValue;
const
  WriteFull = 1;
  WriteLow = 2;
  WriteCall = 4;
  WriteEntry = 8;
var
  B, I, K, S, LTop, LResult, LNext: Integer;
  LReads, LWrites: Cardinal;
  LLocal, LOut, LStack: TArray<Integer>;
  LQueued: TArray<Boolean>;
  N: TAsmInsn;

  procedure Push(const ABlock: Integer);
  begin
    if LQueued[ABlock] then Exit;
    LQueued[ABlock] := True;
    LStack[LTop] := ABlock;
    Inc(LTop);
  end;

begin
  FReturnsValue := False;
  FLowReturn := False;
  if Length(FOrder) = 0 then Exit;
  SetLength(LLocal, FBlocks.Count);
  SetLength(LOut, FBlocks.Count);
  SetLength(LStack, FBlocks.Count);
  SetLength(LQueued, FBlocks.Count);
  LTop := 0;
  for I := 0 to High(FOrder) do
  begin
    B := FOrder[I];
    for K := Blocks[B].Last downto Blocks[B].First do
    begin
      if FRoles[K] in [irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irFinallyReturn, irHandlerStub] then Continue;
      N := FInsns[K];
      InsnRegEffects(N, FIs64, LReads, LWrites);
      if (LWrites and Bit(RegEax)) = 0 then Continue;
      if N.Mnemonic = 'call' then LLocal[B] := WriteCall
      else if ((N.Mnemonic = 'mov') or (Copy(N.Mnemonic, 1, 3) = 'set')) and (N.OpCount >= 1) and (N.Ops[0].Kind = okReg) and
        (N.Ops[0].Reg = RegEax) and not N.Ops[0].High8 and (N.Ops[0].Bits in [8, 16]) then LLocal[B] := WriteLow
      else LLocal[B] := WriteFull;
      Break;
    end;
    LOut[B] := LLocal[B];
    if (B = 0) and (LOut[B] = 0) then LOut[B] := WriteEntry;
    if LOut[B] <> 0 then Push(B);
  end;
  while LTop > 0 do
  begin
    Dec(LTop);
    B := LStack[LTop];
    LQueued[B] := False;
    for I := 0 to High(Blocks[B].Succ) do
    begin
      S := Blocks[B].Succ[I];
      if not Blocks[S].Reachable or (LLocal[S] <> 0) then Continue;
      LNext := LOut[S] or LOut[B];
      if LNext <> LOut[S] then
      begin
        LOut[S] := LNext;
        Push(S);
      end;
    end;
  end;
  LResult := 0;
  for I := 0 to High(FOrder) do
  begin
    B := FOrder[I];
    K := Blocks[B].Last;
    if (FRoles[K] = irNormal) and ((FInsns[K].Mnemonic = 'ret') or (FInsns[K].Mnemonic = 'retn')) then
      LResult := LResult or LOut[B];
  end;
  FReturnsValue := (LResult and (WriteFull or WriteLow)) <> 0;
  FLowReturn := LResult = WriteLow;
end;

procedure TCfg.ApplyReturnContract(const AHasValue: Boolean);
begin
  if (FReturnsValue = AHasValue) and not FLowReturn then Exit;
  FReturnsValue := AHasValue;
  FLowReturn := False;
  ComputeLiveness;
end;

procedure TCfg.EffectsAt(const AIndex: Integer; out AReads, AWrites: Cardinal);
var
  LInsn: TAsmInsn;
begin
  LInsn := FInsns[AIndex];
  InsnRegEffects(LInsn, FIs64, AReads, AWrites);
  if ((LInsn.Mnemonic = 'ret') or (LInsn.Mnemonic = 'retn')) and FReturnsValue then
    AReads := AReads or Bit(RegEax);
  if FLowReturn and ((LInsn.Mnemonic = 'mov') or (Copy(LInsn.Mnemonic, 1, 3) = 'set')) and (LInsn.OpCount >= 1) and (LInsn.Ops[0].Kind = okReg) and
    (LInsn.Ops[0].Reg = RegEax) and not LInsn.Ops[0].High8 and ((LInsn.Ops[0].Bits = 8) or (LInsn.Ops[0].Bits = 16)) then
    AReads := AReads and not Bit(RegEax);
end;

procedure TCfg.ComputeLiveness;
var
  I, J, K: Integer;
  LReads, LWrites, LUse, LDef, LNew, LFresh, LArgs: Cardinal;
  LChanged: Boolean;
  LBlock: TBlock;
  LOut: Cardinal;
begin
  for I := 0 to FBlocks.Count - 1 do
  begin
    LBlock := Blocks[I];
    LUse := 0;
    LDef := 0;
    LFresh := 0;
    for K := LBlock.First to LBlock.Last do
    begin
      if FRoles[K] in [irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irHandlerStub] then
        Continue;
      EffectsAt(K, LReads, LWrites);
      if FInsns[K].Mnemonic = 'call' then
      begin
        LArgs := 0;
        if not (Assigned(FCallReads) and FCallReads(FInsns[K], LArgs)) then
          LArgs := LArgs or UnknownCallArgs(LFresh, FIs64, FInsns[K]);
        LReads := LReads or LArgs;
        LFresh := 0;
      end
      else
        LFresh := LFresh or LWrites;
      LUse := LUse or (LReads and not LDef);
      LDef := LDef or LWrites;
    end;
    LBlock.UseMask := LUse;
    LBlock.DefMask := LDef;
    LBlock.LiveIn := 0;
    LBlock.LiveOut := 0;
  end;
  repeat
    LChanged := False;
    for I := High(FOrder) downto 0 do
    begin
      LBlock := Blocks[FOrder[I]];
      LOut := 0;
      for J := 0 to High(LBlock.Succ) do
        LOut := LOut or Blocks[LBlock.Succ[J]].LiveIn;
      LNew := LBlock.UseMask or (LOut and not LBlock.DefMask);
      if (LNew <> LBlock.LiveIn) or (LOut <> LBlock.LiveOut) then
      begin
        LBlock.LiveIn := LNew;
        LBlock.LiveOut := LOut;
        LChanged := True;
      end;
    end;
  until not LChanged;
end;

end.
