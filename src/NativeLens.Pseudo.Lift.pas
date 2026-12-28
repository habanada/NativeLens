// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Lift;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The lifter: the instructions of one routine become statements of a Pascal-like language, block by block. Inside a block the registers hold expressions
// ("eax = ebx + 8"), so that "mov eax, ebx / add eax, 8 / mov [esi], eax" becomes one assignment. Across blocks the registers are variables, and only the ones that are
// alive at the end of a block are assigned (the liveness comes from NativeLens.Pseudo.Cfg).
//
// What the lifter knows about a routine it gets from a TPseudoContext (names of the callees, their calling convention and parameters, strings at addresses); without
// it, calls are shown with the arguments that the code sets up right before them (the registers written since the last call, the values pushed).
//
// What the lifter will not claim:
//   - an instruction that it cannot express stays a comment line (sAsm) and the registers it may have written become unknown ("<edx undefined>")
//   - a call result in eax counts as returned only when the code goes on to use it
//   - the type of everything is Integer (or a pointer type for an access of a given width); no type is guessed
//   - values of 8 and 16 bits are shown as the register part that they are ("eax and $FF")
//
// The result is one list of statements per block and, for a block that ends in a conditional jump, the condition under which the jump is taken. The structuring (if,
// while, try) is NativeLens.Pseudo.Structure.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Generics.Collections{$ELSE}System.SysUtils, System.Classes, System.Generics.Collections{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Flow, NativeLens.Pseudo.Memory, NativeLens.Pseudo.ProgramFlow, NativeLens.Pseudo.Known{$IFDEF FPC}, Math{$ELSE}, System.Math{$ENDIF};

type
  TCallConv = (ccUnknown, ccRegister, ccStdcall, ccCdecl, ccPascal, ccWin64, ccGo);

const
  // where the name of a routine comes from: nothing, the names that the scan of the code knows, the RTTI of a class (published method), the catalog of the run time library
  // (the first bytes of the routine), the import table
  NameNone = 0;
  NameScan = 1;
  NameRtti = 2;
  NameCatalog = 3;
  NameImport = 4;
  // a symbol file that belongs to the build (a linker MAP, a PDB): the names are the ones of the author
  NameMap = 5;
  // only the unit is known (the routine lies between two methods of the classes of that unit): the name is `Unit.Sub_<address>`, a place and not a name
  NameUnit = 6;
  // a Rust routine named after the place of a panic that it holds (file and line of the source): a place, not the name of the function
  NamePanic = 7;
  // a Go routine: the name is the one in the function table of the program (package.Func), the name of the author's source
  NameGo = 8;

type

  TRoutineInfo = record
    Known: Boolean;
    // the name as it is written in the output ('SysUtils.Format', 'kernel32.CloseHandle')
    Name: string;
    Conv: TCallConv;
    // the number of parameters, -1 if not known
    ParamCount: Integer;
    // 1 returns a value in eax, 0 does not, -1 not known
    Returns: Integer;
    // one of the Name... constants: how sure the name is (an import or a published method is read from the file, a catalog match is a guess from the first bytes)
    Source: Integer;
  end;

  // what a routine calls, for the index of the routines: Kind is direct (a call of an address), import (through a fixed address), virtual (through the table of an object)
  // or indirect (through a register or a memory operand)
  TLiftCall = record
    Target: UInt64;
    Name: string;
    Kind: string;
    NameSource: Integer;
  end;

  // What the analysis knows about the class of a method: the routine is a method of this class, so its first parameter is an instance of it ("Self"). Only names that the
  // RTTI of the class gives are here; a field or a virtual method that the RTTI does not name stays an address in the text.
  TSelfField = record
    Offset, Size: Cardinal;
    Name: string;
  end;

  TSelfSlot = record
    // from the class pointer (the standard virtual methods of TObject have negative offsets)
    Offset: Integer;
    Name: string;
  end;

  TSelfInfo = record
    ClassName: string;
    Fields: TArray<TSelfField>;
    Slots: TArray<TSelfSlot>;
  end;

  TPseudoContext = class
  private
    FProgramFlow: TProgramFlow;
    FRoutineSource: TFlowRoutineSource;
    FKbNames: TDictionary<UInt64, string>;
    function LoadScalarRoutine(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
  public
    // set by StringAt: the text that it found last is UTF-16 (a C wide string, L"..."), not 8 bit
    LastStringWide: Boolean;
    // a "lea" of a fixed address is asked for a text too (32 bit Go loads its texts that way)
    FixedLeaIsAddress: Boolean;
    destructor Destroy; override;
    procedure SetRoutineSource(const ASource: TFlowRoutineSource);
    // Library names that the knowledge base gives for routines without a name (address -> name, advisory; the map belongs to the caller and must outlive the context). A call of such a
    // routine is shown as Sub_xxxxxxxx {kb: name}; the name is never used as the name of the routine.
    procedure SetKbNames(const ANames: TDictionary<UInt64, string>);
    function KbNameAt(const AAddress: UInt64; out AName: string): Boolean;
    function HasRoutineSource: Boolean;
    // a new routine is lifted: the summaries of its callees get a fresh budget
    procedure BeginRoutine;
    function ScalarCallAt(const AAddress: UInt64; const AIs64: Boolean; out ASummary: TFlowCallSummary): Boolean;
    // the routine at ARoutine is an instance method of a class that the analysis knows: its first parameter is Self. False when it is not known to be one (a class method,
    // a routine of a unit, a routine without a name).
    function SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean; virtual;
    // The calling convention that a call of an address without a name has: a program that is not Delphi (C, C++) pushes its arguments (cdecl) in 32 bit and uses the Win64
    // registers in 64 bit; ccUnknown when nothing is known (Delphi passes the first arguments in registers, which the lifter then reads from what was written).
    function CallConvOf(const AAddress: UInt64): TCallConv; virtual;
    // The addresses of the first ACount entries of a table of code addresses (4 bytes each in 32 bit, the table is at ATable); False when the bytes are not known
    function JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean; virtual;
    function JumpTableEntries(const ATable: UInt64; const ACount, AEntryBytes: Integer; const ARelativeBase: UInt64; const ARelative: Boolean; out ATargets: TArray<UInt64>; const ARelativeSigned: Boolean = True): Boolean; virtual;
    // the routine that starts at AAddress (a MAP symbol, a catalog match, an import)
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; virtual;
    // the name of the data at AAddress (a variable, an import slot "kernel32.CloseHandle")
    function DataName(const AAddress: UInt64; out AName: string): Boolean; virtual;
    // a string constant at AAddress
    function StringAt(const AAddress: UInt64; out AText: string): Boolean; virtual;
  end;

  TLiftedBlock = record
    Stmts: TStmts;
    // bkCond blocks: the condition under which the jump is taken (Succ[0]); nil if it could not be built
    Cond: TExpr;
    // text for the jump that was not understood (the condition is nil then)
    CondNote: string;
    // a block that ends in a ret: the value that is returned (nil: nothing / not known)
    ReturnValue: TExpr;
  end;

  TLifter = class
  private type
    TCPUFlag = (cfCarry, cfZero, cfSign, cfOverflow, cfParity);
    TCPUFlags = set of TCPUFlag;
    TFlagSource = record
      Kind, Bits: Integer;
      A, B, Value: TExpr;
      Inverted: Boolean;
    end;
  private
    FArena: TPseudoArena;
    FCfg: TCfg;
    FCtx: TPseudoContext;
    FIs64: Boolean;
    FBits: Integer;
    FNotes: TStringList;
    FBlocks: TArray<TLiftedBlock>;
    FTableIndex, FTableLoad, FTableRequired: TArray<Integer>;
    FTableSelector: TArray<TExpr>;
    FVars, FMemoryWidths: TStringList;
    FArrayTypes: TStringList;
    FParams: TStringList;
    FHasParameterContract: Boolean;
    // per block
    FState: array[0..15] of TExpr;
    FEntryValue: array[0..15] of TExpr;
    FGlobalFlow: TScalarFlow;
    FMemoryOrigins: Boolean;
    FStateBits: array[0..15] of Integer;
    FFlags: array[TCPUFlag] of TFlagSource;
    FPending: TArray<TExpr>;
    FFresh: Cardinal;
    FLiveAfter: TArray<Cardinal>;
    FCurrent: Integer;
    FCurrentStmts: TStmts;
    FArgRegs: array of Integer;
    FLastCallPopped: Integer;
    FKeepUnsigned: Boolean;
    FCallMask: TArray<Cardinal>;
    // the width of the variable of each register: 64 when the code ever uses the register as a pointer or with 64 bits, else 32
    FRegBits: array[0..15] of Integer;
    // the stack arguments of the next call (x64: stored to [rsp + $20 + 8 n])
    FOutArgs: TArray<TExpr>;
    // the index of the current instruction inside its block
    FRel: Integer;
    // the address behind the instruction that is lifted (for the addresses relative to rip)
    FNextAddress: UInt64;
    // the routine is an instance method of a class that the context knows (32 bit only): its first parameter is called Self, and the names that hold nothing else than
    // Self (the parameter, a stable slot that it was saved to, a register that was copied from it at the start and never written again) are in FSelfAliases
    // what the code refers to, for the index of the routines
    FCalls: TArray<TLiftCall>;
    FStringRefs: TStringList;
    // the strings of FStringRefs that are UTF-16 texts of the program
    FWideRefs: TStringList;
    FDataRefs: TStringList;
    FHaveSelf: Boolean;
    FSelf: TSelfInfo;
    FSelfAliases: TStringList;
    // the routine sets the direction flag somewhere: the string instructions are then not read as going forward
    FHasStd: Boolean;
    // the x87 stack of the block that is lifted: st0 is FFpu[FFpuDepth - 1]; an empty stack gives placeholders (a result that a call left in st0)
    FFpu: array[0..7] of TExpr;
    FFpuDepth: Integer;
    FHasFldcw: Boolean;
    FFpuNoted: Boolean;
    // the SSE registers: the integer that a movd put into one (until the next instruction that is not SSE), and the ones written in this block
    FEspDepth: TArray<Integer>;
    FXmmSilent: TArray<Boolean>;
    // 64 bit: the deepest known stack depth (the stack pointer of the body, "rsp" in the text); a copy of rsp made earlier or later is written as rsp plus the difference
    FBodyDepth: Integer;
    FCurIndex: Integer;
    FXmmInt: array[0..15] of TExpr;
    FXmmIntAddress: array[0..15] of UInt64;
    // a 128 bit load that waits for the store right behind it (a copy of 16 bytes is one Move), and the registers that hold zero
    FNegResult, FNegOld: TExpr;
    FLoadReg: Integer;
    FLoadAddress: TExpr;
    FLoadInsn: TAsmInsn;
    FXmmZero: Cardinal;
    FXmmDirty: Cardinal;
    // the xmm registers that were read after their last write in this block (a value that is stored is not the result)
    FXmmUsed: Cardinal;
    FFloatResult: Boolean;
    // the call that was emitted last as a statement of its own: a float that it returns is in st0, and a store of st0 right behind it stores that result
    FLastCall: TStmt;
    // "push reg ... pop reg" inside a block, where everything pushed in between is taken by calls: the register is saved and restored, the value is not an argument of a
    // call and is not left on the stack. FSavePartner[i] is the index of the other half (-1: none); FSaveValue[push] the value that the register had.
    FSavePartner: TArray<Integer>;
    FSaveValue: TArray<TExpr>;
    procedure FindSavePairs;
    // the callee-saved xmm registers (xmm6 and up, 64 bit) that the prologue stores and the epilogue loads from the same place: neither is a statement
    procedure FindXmmSaves;
    // movs / stos / lods (with rep or without), going forward; False when the instruction is something else (cmps, scas, SSE movsd ...)
    function LiftStringOp(const AInsn: TAsmInsn): Boolean;
    // the x87 instructions that can be written as statements: loads, stores, arithmetic with a memory operand or with "...p st(i)", comparisons; False for the others
    function LiftFpu(const AInsn: TAsmInsn): Boolean;
    procedure FpuPush(const AExpr: TExpr);
    function FpuPop: TExpr;
    function FpuAt(const AIndex: Integer): TExpr;
    procedure FpuSet(const AIndex: Integer; const AExpr: TExpr);
    procedure FlushFpu(const AAddress: UInt64);
    function FloatOperand(const AOp: TOperand): TExpr;
    function StIndex(const AOp: TOperand): Integer;
    // SSE scalar floats (movsd, addsd, cvtsi2sd, ucomisd ...): every xmm register is a variable "xmmN" of type Double, each instruction a statement; what is not scalar is not
    // understood (False). A movd that is followed by cvtdq2pd on the same register is one conversion of an integer.
    function LiftSse(const AInsn: TAsmInsn): Boolean;
    function XmmName(const AOp: TOperand): string;
    // the integers that movd put into registers and nothing has used yet are written as statements now
    procedure FlushXmmInt;
    function XmmVar(const AName: string): TExpr;
    // a read of the register (notes that its value was used)
    function XmmRead(const AName: string): TExpr;
    function SseSource(const AOp: TOperand; const ABits: Integer): TExpr;
    function IsSseMnemonic(const AMn: string): Boolean;
    // the xmm register is not read again: the next instructions write it or a call comes (xmm0..5 are scratch), before any jump or the end of the routine
    function XmmDeadAfter(const AIndex, ARegister: Integer): Boolean;
    function Is128Move(const AInsn: TAsmInsn): Boolean;
    procedure FlushLoad;
    procedure FlushPendingInts;
    // the instructions from AIndex on are only pops of registers, "leave", "mov esp, ebp" and "add esp, n", then a ret: the registers are given back to the caller
    function IsReturnTail(const AIndex: Integer): Boolean;
    procedure AddCallFact(const ATarget: UInt64; const AInfo: TRoutineInfo; const AHaveInfo: Boolean; const AKind, AText: string);
    function AddRef(const AList: TStringList; const AText: string): Boolean;
    function IsSelf(const AExpr: TExpr): Boolean;
    // the registers that are a copy of Self for the whole routine
    procedure FindSelfCopies;
    // [Self + offset] as the field that the RTTI names there ("Self.FCount"); nil if the operand is no such access
    function SelfFieldRef(const AOp: TOperand; const ABits: Integer): TExpr;
    function CallReadsMask(const AInsn: TAsmInsn; out AMask: Cardinal): Boolean;
    function ExceptionNameOf(const AInsn: TAsmInsn): string;
    // the parameters of a routine that the table of known routines describes
    procedure Enrich(var AInfo: TRoutineInfo; out AKnown: TKnownRoutine; out AHave: Boolean);
    function RegVar(const AReg: Integer): TExpr;
    function GetReg(const AReg, ABits: Integer; const AHigh8: Boolean): TExpr;
    function SignExtend32(const AValue: TExpr): TExpr;
    procedure SetReg(const AReg, ABits: Integer; const AValue: TExpr; const AHigh8: Boolean = False);
    procedure Emit(const AStmt: TStmt);
    procedure MarkStringArg(const AArg: TExpr);
    procedure MarkStringRun(const AFirst: string; const ACount: Int64);
    procedure EmitAsm(const AInsn: TAsmInsn; const AClobber: Boolean);
    function SaveInTemp(const AValue: TExpr): TExpr;
    function SlotName(const ADisp: Int64): string;
    // a stack slot as a variable (the whole slot) or, for a narrower access, as the part of it that is read or written; nil if the operand is no slot
    procedure RecordStorageWidth(const AName: string; const AIndex, ABits: Integer);
    function SlotRef(const AOp: TOperand; const ABits: Integer): TExpr;
    function InstructionReachable(const AIndex: Integer): Boolean;
    function MakeCall(const AReceiver: TExpr; const AName: string; const AArgs: TArray<TExpr>): TExpr;
    procedure FindStableSlots;
    // the name of the stack slot that an operand addresses ('' if it is none)
    function SlotVarName(const AOp: TOperand): string;
    // Without a frame pointer (32 bit) the stack pointer moves with every push, pop and "sub / add esp": FEspDepth[i] is the number of bytes that the routine has pushed
    // before instruction i (-1: not known, for example after "mov esp, ebp"), so that [esp + d] is a place at the same distance from the entry for every instruction.
    procedure ComputeEspDepth;
    // "jmp [index*4 + table]" (32 bit) after the check "cmp x, N / ja default": the N + 1 addresses of the table
    function JumpTableOf(const AInsns: TAsmInsns; const AIndex: Integer; out ATargets: TArray<UInt64>): Boolean;
    function JumpTableProofOf(const AIndex: Integer; out AFirst: Integer): Boolean;
    // the address that a memory operand without registers names: [0x401000] as it is, [rip + d] counted from the end of the instruction
    function SlotAddress(const AOp: TOperand): UInt64;
    function MemAddress(const AOp: TOperand): TExpr;
    function ReadMem(const AOp: TOperand; const ABits: Integer): TExpr;
    function ReadOperand(const AOp: TOperand; const ABits: Integer): TExpr;
    function CodeConst(const AValue: Int64): TExpr;
    procedure WriteOperand(const AInsn: TAsmInsn; const AOp: TOperand; const AValue: TExpr; const ABits: Integer);
    procedure FlushVolatile(const AKeep: Cardinal);
    procedure Materialize(const AReg: Integer);
    procedure ClearFlags;
    procedure SetFlags(const AKind: Integer; const A, B: TExpr; const ABits: Integer = 0; const AValue: TExpr = nil);
    procedure SetFlag(const AFlag: TCPUFlag; const AKind: Integer; const A, B: TExpr; const ABits: Integer = 0);
    procedure SetShiftFlags(const AMn: string; const AOriginal, AValue: TExpr; const ABits, ACount: Integer; const AFolded: Boolean);
    function ConditionFromSource(const ASource: TFlagSource; const ACode: string; out AOk: Boolean): TExpr;
    function FlagPredicate(const AFlag: TCPUFlag): TExpr;
    function ConditionOf(const ACode: string; out AOk: Boolean): TExpr;
    procedure LiftInsn(const AIndex: Integer);
    procedure LiftCall(const AIndex: Integer);
    procedure LiftBlock(const ABlock: Integer);
    procedure FinishBlock(const ABlock: Integer);
    function FlowImmutable(const ANode, ADepth: Integer): TExpr;
    function FlowComputed(const ANode: Integer): TExpr;
    function FlowMemoryTree(const AInsn, ABits: Integer): TExpr;
    function FlowMemoryConditional(const AInsn, ABits: Integer): TExpr;
    procedure SeedFlowFlags(const ABlock: Integer);
    procedure InitState(const ABlock: Integer);
    function HandleHelper(const AName: string; const AArgs: TArray<TExpr>; const AAddress: UInt64; out AHandled: Boolean): TStmt;
    procedure InlineTemps;
  public
    constructor Create(const AInsns: TAsmInsns; const AStart, AEnd: UInt64; const AIs64: Boolean; const AContext: TPseudoContext);
    destructor Destroy; override;
    procedure Run;
    function StorageBits(const AName: string): Integer;
    function ArrayType(const AName: string): string;
    // the condition of the jump at the end of a block (the structuring joins the tests of "if a and b" and "if a or b" into one)
    procedure SetBlockCond(const ABlock: Integer; const ACond: TExpr);
    property Arena: TPseudoArena read FArena;
    property Cfg: TCfg read FCfg;
    property Blocks: TArray<TLiftedBlock> read FBlocks;
    property Notes: TStringList read FNotes;
    // the routine returns a Double in xmm0 (the last thing that a returning block did was to write xmm0, and eax was not written)
    property FloatResult: Boolean read FFloatResult;
    // the names of the variables that the statements use (registers, var_N, temporaries) and of the parameters
    property Vars: TStringList read FVars;
    property Params: TStringList read FParams;
    property HasParameterContract: Boolean read FHasParameterContract;
    // the calls, the strings and the named data that the code refers to (the strings and names without repeats, in the order of their first use)
    property Calls: TArray<TLiftCall> read FCalls;
    property StringRefs: TStringList read FStringRefs;
    property WideRefs: TStringList read FWideRefs;
    property DataRefs: TStringList read FDataRefs;
  end;

// The name of a helper without the unit in front: "System.@LStrAsg" -> "LStrAsg"; '' if the name has no "@"
function HelperKey(const AName: string): string;
procedure AddStmt(var AList: TStmts; const AStmt: TStmt);

implementation

const
  // the most nodes that an expression in a register may have before it is saved in a temporary
  MaxExpressionCost = 120;
  FlagNone = 0;
  FlagCmp = 1;
  FlagTest = 2;
  FlagResult = 3;
  // a compare that a helper did (strings)
  FlagText = 4;
  // fcom / fcomp and then fnstsw ax / sahf: the flags are the comparison of two floats (below = st0 < the other, equal, above)
  FlagFloat = 5;
  // after bt a, b: the carry flag is bit b of a
  FlagBt = 6;
  // Only ZF is known (BSF/BSR); the other arithmetic flags are undefined.
  FlagZero = 7;
  FlagLogical = 8;
  FlagAdd = 9;
  FlagDec = 10;
  FlagNeg = 11;
  FlagConstant = 12;
  FlagAddCarry = 13;
  FlagSubBorrow = 14;

function WidthMask(const ABits: Integer): UInt64;
begin
  if ABits = 64 then Result := High(UInt64)
  else Result := (UInt64(1) shl ABits) - 1;
end;

function PureExpr(const AExpr: TExpr): Boolean;
begin
  Result := (AExpr = nil) or (not AExpr.Volatile and not AExpr.SideEffect);
end;

function FlagNeutral(const AMn: string): Boolean;
begin
  Result := (AMn = 'mov') or (AMn = 'movzx') or (AMn = 'movsx') or (AMn = 'movsxd') or (AMn = 'lea') or
    (AMn = 'push') or (AMn = 'pop') or (AMn = 'xchg') or (AMn = 'not') or (AMn = 'bswap') or
    (AMn = 'nop') or (AMn = 'cld') or (AMn = 'std') or (AMn = 'pause') or (AMn = 'endbr32') or (AMn = 'endbr64') or
    (AMn = 'leave') or (AMn = 'cdq') or (AMn = 'cqo') or (AMn = 'cdqe') or (AMn = 'cwde') or
    (AMn = 'ret') or (AMn = 'retn') or (AMn = 'jmp') or (CondOf(AMn) <> '');
end;

procedure AddStmt(var AList: TStmts; const AStmt: TStmt);
begin
  SetLength(AList, Length(AList) + 1);
  AList[High(AList)] := AStmt;
end;

function HelperKey(const AName: string): string;
var P: Integer; N: string;
begin
  P := Pos('@', AName);
  if P > 0 then Exit(Copy(AName, P + 1, MaxInt));
  P := LastDelimiter('.', AName);
  N := Copy(AName, P + 1, MaxInt);
  if (N = '') or (N[1] <> '_') then Exit('');
  while (N <> '') and (N[1] = '_') do Delete(N, 1, 1);
  Result := N;
end;

destructor TPseudoContext.Destroy;
begin
  FProgramFlow.Free;
  inherited;
end;

procedure TPseudoContext.SetKbNames(const ANames: TDictionary<UInt64, string>);
begin
  FKbNames := ANames;
end;

function TPseudoContext.KbNameAt(const AAddress: UInt64; out AName: string): Boolean;
begin
  AName := '';
  Result := (FKbNames <> nil) and FKbNames.TryGetValue(AAddress, AName);
end;

procedure TPseudoContext.SetRoutineSource(const ASource: TFlowRoutineSource);
begin
  FreeAndNil(FProgramFlow);
  FRoutineSource := ASource;
  if Assigned(ASource) then FProgramFlow := TProgramFlow.Create(LoadScalarRoutine);
end;

procedure TPseudoContext.BeginRoutine;
begin
  if FProgramFlow <> nil then FProgramFlow.BeginRoutine;
end;

function TPseudoContext.HasRoutineSource: Boolean;
begin
  Result := FProgramFlow <> nil;
end;

function TPseudoContext.LoadScalarRoutine(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
var
  LInfo: TRoutineInfo;
  LKnown: TKnownRoutine;
begin
  Result := False;
  AInsns := nil;
  AEnd := 0;
  if not Assigned(FRoutineSource) then Exit;
  if RoutineAt(AAddress, LInfo) and LInfo.Known and ((LInfo.Source = NameImport) or (HelperKey(LInfo.Name) <> '') or LookupKnown(LInfo.Name, LKnown)) then Exit;
  Result := FRoutineSource(AAddress, AIs64, AInsns, AEnd);
end;

function TPseudoContext.ScalarCallAt(const AAddress: UInt64; const AIs64: Boolean; out ASummary: TFlowCallSummary): Boolean;
begin
  ASummary := Default(TFlowCallSummary);
  Result := (FProgramFlow <> nil) and FProgramFlow.Lookup(AAddress, AIs64, ASummary);
end;

function TPseudoContext.CallConvOf(const AAddress: UInt64): TCallConv;
begin
  Result := ccUnknown;
end;

function TPseudoContext.JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean;
begin
  ATargets := nil;
  Result := False;
end;

function TPseudoContext.JumpTableEntries(const ATable: UInt64; const ACount, AEntryBytes: Integer; const ARelativeBase: UInt64; const ARelative: Boolean; out ATargets: TArray<UInt64>; const ARelativeSigned: Boolean): Boolean;
begin
  ATargets := nil;
  if not ARelative and (AEntryBytes = 4) then Exit(JumpTable(ATable, ACount, ATargets));
  Result := False;
end;

function TPseudoContext.SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean;
begin
  AInfo := Default(TSelfInfo);
  Result := False;
end;

function TPseudoContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
begin
  AInfo := Default(TRoutineInfo);
  AInfo.ParamCount := -1;
  AInfo.Returns := -1;
  Result := False;
end;

function TPseudoContext.DataName(const AAddress: UInt64; out AName: string): Boolean;
begin
  AName := '';
  Result := False;
end;

function TPseudoContext.StringAt(const AAddress: UInt64; out AText: string): Boolean;
begin
  AText := '';
  Result := False;
end;

function IfBits(const A, B: Integer): Integer;
begin
  if A > 0 then
    Result := A
  else
    Result := B;
end;

function HexName(const AValue: UInt64): string;
begin
  Result := UpperCase(IntToHex(AValue, 1));
end;

constructor TLifter.Create(const AInsns: TAsmInsns; const AStart, AEnd: UInt64; const AIs64: Boolean; const AContext: TPseudoContext);
var
  I, J: Integer;
  LInfo: TRoutineInfo;
begin
  inherited Create;
  FArena := TPseudoArena.Create;
  FCtx := AContext;
  FIs64 := AIs64;
  if AIs64 then
    FBits := 64
  else
    FBits := 32;
  FNotes := TStringList.Create;
  FVars := TStringList.Create;
  FVars.Sorted := True;
  FVars.Duplicates := dupIgnore;
  FMemoryWidths := TStringList.Create;
  FMemoryWidths.Sorted := True;
  FMemoryWidths.Duplicates := dupIgnore;
  FParams := TStringList.Create;
  if AIs64 then
  begin
    SetLength(FArgRegs, 4);
    FArgRegs[0] := RegEcx;
    FArgRegs[1] := RegEdx;
    FArgRegs[2] := 8;
    FArgRegs[3] := 9;
  end
  else
  begin
    SetLength(FArgRegs, 3);
    FArgRegs[0] := RegEax;
    FArgRegs[1] := RegEdx;
    FArgRegs[2] := RegEcx;
  end;
  // a Go program (64 bit): the arguments are in RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11 (the register ABI of Go, ABIInternal, since Go 1.17)
  if AIs64 and (FCtx <> nil) and (FCtx.CallConvOf(AStart) = ccGo) then
  begin
    SetLength(FArgRegs, 9);
    FArgRegs[0] := RegEax;
    FArgRegs[1] := RegEbx;
    FArgRegs[2] := RegEcx;
    FArgRegs[3] := RegEdi;
    FArgRegs[4] := RegEsi;
    FArgRegs[5] := 8;
    FArgRegs[6] := 9;
    FArgRegs[7] := 10;
    FArgRegs[8] := 11;
  end;
  SetLength(FTableIndex, Length(AInsns));
  SetLength(FTableLoad, Length(AInsns));
  SetLength(FTableRequired, Length(AInsns));
  SetLength(FTableSelector, Length(AInsns));
  if not AIs64 and (FCtx <> nil) then
  begin
    if FCtx.RoutineAt(AStart, LInfo) and (LInfo.Conv in [ccStdcall, ccCdecl, ccPascal]) then SetLength(FArgRegs, 0)
    else if FCtx.CallConvOf(AStart) in [ccStdcall, ccCdecl, ccPascal] then SetLength(FArgRegs, 0);
  end;
  FCfg := TCfg.Create(AInsns, AStart, AEnd, AIs64, CallReadsMask, JumpTableOf, ExceptionNameOf, JumpTableProofOf);
  if (FCtx <> nil) and FCtx.RoutineAt(AStart, LInfo) and LInfo.Known then
  begin
    FHasParameterContract := LInfo.ParamCount >= 0;
    if (LInfo.Source in [NameMap, NameRtti]) and (LInfo.Returns in [0, 1]) then FCfg.ApplyReturnContract(LInfo.Returns = 1);
  end;
  FSelfAliases := TStringList.Create;
  FStringRefs := TStringList.Create;
  FWideRefs := TStringList.Create;
  FDataRefs := TStringList.Create;
  FHaveSelf := False;
  // a method of a class that the analysis knows: the first parameter is Self (32 bit; the 64 bit parameter slots are named p1 .. p4 in a second way and are not followed)
  if (AContext <> nil) and AContext.SelfInfo(AStart, FSelf) then
  begin
    FHaveSelf := True;
    FSelfAliases.Add('Self');
    FNotes.Add('the first parameter is Self of ' + FSelf.ClassName + ' (the routine is a method of this class in its RTTI); names of fields and of virtual methods are only those that the RTTI gives');
  end;
  // the width of the register variables
  for I := 0 to 15 do
    FRegBits[I] := 32;
  if AIs64 then
    for I := 0 to High(AInsns) do
      if (not (FCfg.Role[I] in [irPrologue, irEpilogue])) and InstructionReachable(I) then
      for J := 0 to AInsns[I].OpCount - 1 do
      begin
        if (AInsns[I].Ops[J].Kind = okReg) and (AInsns[I].Ops[J].Bits = 64) and (AInsns[I].Ops[J].Reg >= 0) and (AInsns[I].Ops[J].Reg <= 15) then
          FRegBits[AInsns[I].Ops[J].Reg] := 64;
        if AInsns[I].Ops[J].Kind = okMem then
        begin
          if (AInsns[I].Ops[J].Base >= 0) and (AInsns[I].Ops[J].Base <= 15) then
            FRegBits[AInsns[I].Ops[J].Base] := 64;
          if (AInsns[I].Ops[J].Index >= 0) and (AInsns[I].Ops[J].Index <= 15) then
            FRegBits[AInsns[I].Ops[J].Index] := 64;
        end;
      end;
end;

destructor TLifter.Destroy;
begin
  FSelfAliases.Free;
  FStringRefs.Free;
  FWideRefs.Free;
  FDataRefs.Free;
  FCfg.Free;
  FArena.Free;
  FNotes.Free;
  FVars.Free;
  FMemoryWidths.Free;
  FArrayTypes.Free;
  FParams.Free;
  inherited;
end;

function TLifter.IsReturnTail(const AIndex: Integer): Boolean;
var
  K: Integer;
  LNext: TAsmInsn;
  LReg: Integer;
  LReads, LWrites: Cardinal;
begin
  Result := False;
  if (FCfg.Insns[AIndex].OpCount <> 1) or (FCfg.Insns[AIndex].Ops[0].Kind <> okReg) then
    Exit;
  LReg := FCfg.Insns[AIndex].Ops[0].Reg;
  for K := AIndex + 1 to High(FCfg.Insns) do
  begin
    LNext := FCfg.Insns[K];
    if (LNext.Mnemonic = 'ret') or (LNext.Mnemonic = 'retn') or (LNext.Mnemonic = 'jmp') then
    begin
      // a jump out is a tail call: it may read the register (jmp ecx), so it only ends the scan when its operand is not the register
      if (LNext.Mnemonic = 'jmp') and (LNext.OpCount = 1) then
      begin
        InsnRegEffects(LNext, FIs64, LReads, LWrites);
        Exit((LReads and (Cardinal(1) shl LReg)) = 0);
      end;
      Exit(True);
    end;
    // straight code only: no call, no push, no conditional jump, and the register is not read again (it holds the caller's value now)
    if (LNext.Mnemonic = 'call') or (LNext.Mnemonic = 'push') or IsCondJump(LNext.Mnemonic) or (Copy(LNext.Mnemonic, 1, 4) = 'loop') then
      Exit(False);
    InsnRegEffects(LNext, FIs64, LReads, LWrites);
    if (LReads and (Cardinal(1) shl LReg)) <> 0 then
      Exit(False);
    if (LNext.Mnemonic <> 'pop') and (LNext.Mnemonic <> 'leave') and ((LWrites and (Cardinal(1) shl RegEsp)) <> 0) and not
      ((LNext.Mnemonic = 'mov') or (LNext.Mnemonic = 'add')) then
      Exit(False);
  end;
end;

// The string instructions that copy, fill and read: "rep movsd" copies ecx dwords from [esi] to [edi], "rep stosb" fills ecx bytes with al, a single one moves one item and
// steps esi / edi on. The direction is read as forward (cld, what the compilers write); a routine that has a "std" is left alone. "cmps" and "scas" are not done.
function TLifter.LiftStringOp(const AInsn: TAsmInsn): Boolean;
var
  LMn, LKind: string;
  LWidth, LBits, I: Integer;
  LRep: Boolean;
  LEsi, LEdi, LCount, LValue, LStep: TExpr;
  LStmt: TStmt;
begin
  Result := False;
  LMn := AInsn.Mnemonic;
  if FHasStd or ((AInsn.Prefix <> '') and (AInsn.Prefix <> 'rep')) or (Length(LMn) <> 5) then
    Exit;
  LKind := Copy(LMn, 1, 4);
  case LMn[5] of
    'b': LWidth := 1;
    'w': LWidth := 2;
    'd': LWidth := 4;
  else
    Exit;
  end;
  // the shape of the operands: none (the form of NativeAsm), or the two or one memory operands of the others; an SSE "movsd xmm0, ..." is no string instruction
  if (LKind = 'movs') and not ((AInsn.OpCount = 0) or ((AInsn.OpCount = 2) and (AInsn.Ops[0].Kind = okMem) and (AInsn.Ops[1].Kind = okMem))) then
    Exit;
  if (LKind = 'stos') and not ((AInsn.OpCount = 0) or ((AInsn.OpCount = 2) and (AInsn.Ops[0].Kind = okMem) and (AInsn.Ops[1].Kind = okReg))) then
    Exit;
  if (LKind = 'lods') and not ((AInsn.OpCount = 0) or ((AInsn.OpCount = 2) and (AInsn.Ops[0].Kind = okReg) and (AInsn.Ops[1].Kind = okMem))) then
    Exit;
  if (LKind <> 'movs') and (LKind <> 'stos') and (LKind <> 'lods') then
    Exit;
  LRep := AInsn.Prefix = 'rep';
  if LRep and (LKind = 'lods') then
    Exit;
  // a segment other than the default (es for the target, ds for the source) is a different memory
  for I := 0 to AInsn.OpCount - 1 do
    if (AInsn.Ops[I].Kind = okMem) and (AInsn.Ops[I].Seg <> '') and (AInsn.Ops[I].Seg <> 'es') and (AInsn.Ops[I].Seg <> 'ds') then
      Exit;
  LBits := LWidth * 8;
  LEsi := GetReg(RegEsi, FBits, False);
  LEdi := GetReg(RegEdi, FBits, False);
  if LRep then
  begin
    LCount := GetReg(RegEcx, FBits, False);
    if LWidth > 1 then
      LCount := FArena.Bin('*', LCount, FArena.Const_(LWidth, 32));
  end
  else
    LCount := FArena.Const_(LWidth, 32);
  FlushVolatile(0);
  if LKind = 'movs' then
  begin
    if LRep then
    begin
      LStmt := FArena.Stmt(sCall, AInsn.Address);
      LStmt.Value := FArena.Call('Move', [FArena.Deref(LEsi, 8), FArena.Deref(LEdi, 8), LCount]);
      Emit(LStmt);
    end
    else
      Emit(FArena.Assign(FArena.Deref(LEdi, LBits), FArena.Deref(LEsi, LBits), AInsn.Address));
    SetReg(RegEsi, FBits, FArena.Bin('+', LEsi, LCount));
    SetReg(RegEdi, FBits, FArena.Bin('+', LEdi, LCount));
  end
  else if LKind = 'stos' then
  begin
    LValue := GetReg(RegEax, LBits, False);
    if LRep then
    begin
      LStmt := FArena.Stmt(sCall, AInsn.Address);
      if LWidth = 1 then
        LStmt.Value := FArena.Call('FillChar', [FArena.Deref(LEdi, 8), LCount, LValue])
      else if LWidth = 2 then
        LStmt.Value := FArena.Call('FillWord', [FArena.Deref(LEdi, 16), GetReg(RegEcx, FBits, False), LValue])
      else
        LStmt.Value := FArena.Call('FillDWord', [FArena.Deref(LEdi, 32), GetReg(RegEcx, FBits, False), LValue]);
      Emit(LStmt);
    end
    else
      Emit(FArena.Assign(FArena.Deref(LEdi, LBits), LValue, AInsn.Address));
    SetReg(RegEdi, FBits, FArena.Bin('+', LEdi, LCount));
  end
  else
  begin
    // lods: eax (or al, ax) gets the item, esi steps on
    LStep := FArena.Const_(LWidth, 32);
    SetReg(RegEax, LBits, FArena.Deref(LEsi, LBits));
    SetReg(RegEsi, FBits, FArena.Bin('+', LEsi, LStep));
  end;
  if LRep then
    SetReg(RegEcx, FBits, FArena.Const_(0, 32));
  Result := True;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// the x87 stack

procedure TLifter.FpuPush(const AExpr: TExpr);
var
  I: Integer;
begin
  // a full stack (more than eight values) cannot be: the oldest value is dropped
  if FFpuDepth >= 8 then
  begin
    for I := 0 to 6 do
      FFpu[I] := FFpu[I + 1];
    FFpuDepth := 7;
  end;
  FFpu[FFpuDepth] := AExpr;
  Inc(FFpuDepth);
end;

function TLifter.FpuPop: TExpr;
var
  I: Integer;
begin
  if FFpuDepth = 0 then
  begin
    // right behind a call that stood alone: its result (the call is then part of the expression and no statement of its own)
    I := Length(FCurrentStmts) - 1;
    if (FLastCall <> nil) and (I >= 0) and (FCurrentStmts[I] = FLastCall) and (FLastCall.Value <> nil) then
    begin
      Result := FLastCall.Value;
      SetLength(FCurrentStmts, I);
      FLastCall := nil;
      Exit;
    end;
    Exit(FArena.Text_('<st0>'));
  end;
  Dec(FFpuDepth);
  Result := FFpu[FFpuDepth];
end;

// st(I): 0 is the top; below the bottom of what this block knows it is a placeholder
function TLifter.FpuAt(const AIndex: Integer): TExpr;
begin
  if (AIndex < 0) or (AIndex >= FFpuDepth) then
    Exit(FArena.Text_('<st' + IntToStr(AIndex) + '>'));
  Result := FFpu[FFpuDepth - 1 - AIndex];
end;

procedure TLifter.FpuSet(const AIndex: Integer; const AExpr: TExpr);
begin
  if (AIndex >= 0) and (AIndex < FFpuDepth) then
    FFpu[FFpuDepth - 1 - AIndex] := AExpr;
end;

// What is left on the x87 stack when a call comes or the block ends is not lost: it is said in a comment (the values can be the arguments or the result of what follows).
procedure TLifter.FlushFpu(const AAddress: UInt64);
var
  I: Integer;
  LText: string;
  LStmt: TStmt;
begin
  if FFpuDepth = 0 then
    Exit;
  LText := 'x87 stack:';
  for I := 0 to FFpuDepth - 1 do
    LText := LText + ' st' + IntToStr(I) + ' = ' + ExprText(FFpu[FFpuDepth - 1 - I]) + ';';
  LStmt := FArena.Stmt(sComment, AAddress);
  LStmt.Text := LText;
  Emit(LStmt);
  FFpuDepth := 0;
end;

function TLifter.XmmName(const AOp: TOperand): string;
var
  LText: string;
  I: Integer;
begin
  Result := '';
  if AOp.Kind <> okOther then
    Exit;
  LText := LowerCase(Trim(AOp.Text));
  if (Length(LText) < 4) or (Copy(LText, 1, 3) <> 'xmm') then
    Exit;
  for I := 4 to Length(LText) do
    if not CharInSet(LText[I], ['0'..'9']) then
      Exit;
  Result := LText;
end;

function TLifter.Is128Move(const AInsn: TAsmInsn): Boolean;
begin
  Result := (AInsn.Prefix = '') and (AInsn.OpCount = 2) and ((AInsn.Mnemonic = 'movups') or (AInsn.Mnemonic = 'movupd') or (AInsn.Mnemonic = 'movaps') or
    (AInsn.Mnemonic = 'movapd') or (AInsn.Mnemonic = 'movdqa') or (AInsn.Mnemonic = 'movdqu')) and
    (((XmmName(AInsn.Ops[0]) <> '') and (AInsn.Ops[1].Kind = okMem) and (AInsn.Ops[1].Seg = '')) or
    ((XmmName(AInsn.Ops[1]) <> '') and (AInsn.Ops[0].Kind = okMem) and (AInsn.Ops[0].Seg = ''))) and
    ((AInsn.Ops[0].Kind <> okMem) or (AInsn.Ops[0].MemBits = 0) or (AInsn.Ops[0].MemBits = 128)) and
    ((AInsn.Ops[1].Kind <> okMem) or (AInsn.Ops[1].MemBits = 0) or (AInsn.Ops[1].MemBits = 128));
end;

function TLifter.XmmDeadAfter(const AIndex, ARegister: Integer): Boolean;
var
  I, J: Integer;
  LInsn: TAsmInsn;
  LName, LMn: string;
begin
  Result := False;
  LName := 'xmm' + IntToStr(ARegister);
  for I := AIndex + 1 to High(FCfg.Insns) do
  begin
    if I > AIndex + 40 then
      Exit;
    LInsn := FCfg.Insns[I];
    LMn := LInsn.Mnemonic;
    if (LMn = 'ret') or (LMn = 'retn') then
      Exit(ARegister <> 0);
    if LMn = 'call' then
      Exit(ARegister <= 5);
    if (LMn = 'jmp') or (CondOf(LMn) <> '') or (Copy(LMn, 1, 4) = 'loop') or (LMn = 'int3') then
      Exit;
    for J := 0 to LInsn.OpCount - 1 do
      if XmmName(LInsn.Ops[J]) = LName then
      begin
        // written without being read: a move into it from memory or from another register, or its own xor
        if (J = 0) and ((LMn = 'movups') or (LMn = 'movaps') or (LMn = 'movdqa') or (LMn = 'movdqu') or (LMn = 'movupd') or (LMn = 'movapd')) and
          (XmmName(LInsn.Ops[1]) <> LName) then
          Exit(True);
        if (J = 0) and ((LMn = 'xorps') or (LMn = 'pxor') or (LMn = 'xorpd')) and (XmmName(LInsn.Ops[1]) = LName) then
          Exit(True);
        Exit;
      end;
  end;
end;

procedure TLifter.FlushLoad;
begin
  if FLoadReg < 0 then
    Exit;
  EmitAsm(FLoadInsn, False);
  FLoadReg := -1;
  FLoadAddress := nil;
end;

procedure TLifter.FlushXmmInt;
begin
  FlushLoad;
  FlushPendingInts;
end;

procedure TLifter.FlushPendingInts;
var
  N: Integer;
begin
  for N := 0 to 15 do
    if FXmmInt[N] <> nil then
    begin
      Emit(FArena.Assign(XmmVar('xmm' + IntToStr(N)), FXmmInt[N], FXmmIntAddress[N]));
      FXmmDirty := FXmmDirty or (Cardinal(1) shl N);
      FXmmInt[N] := nil;
    end;
end;

function TLifter.XmmRead(const AName: string): TExpr;
var
  N: Integer;
begin
  N := StrToIntDef(Copy(AName, 4, 10), -1);
  if (N >= 0) and (N <= 15) then
    FXmmUsed := FXmmUsed or (Cardinal(1) shl N);
  Result := XmmVar(AName);
end;

function TLifter.XmmVar(const AName: string): TExpr;
begin
  FVars.Add(AName);
  Result := FArena.Var_(AName);
end;

function TLifter.IsSseMnemonic(const AMn: string): Boolean;
begin
  Result := (AMn = 'movsd') or (AMn = 'movlpd') or (AMn = 'movss') or (AMn = 'movd') or (AMn = 'movq') or (AMn = 'movaps') or (AMn = 'movapd') or (AMn = 'movups') or (AMn = 'movupd') or
    (AMn = 'xorps') or (AMn = 'xorpd') or (AMn = 'pxor') or (AMn = 'addsd') or (AMn = 'subsd') or (AMn = 'mulsd') or (AMn = 'divsd') or (AMn = 'addss') or (AMn = 'subss') or
    (AMn = 'mulss') or (AMn = 'divss') or (AMn = 'sqrtsd') or (AMn = 'sqrtss') or (AMn = 'cvtsi2sd') or (AMn = 'cvtsi2ss') or (AMn = 'cvtdq2pd') or (AMn = 'cvttsd2si') or
    (AMn = 'cvtsd2si') or (AMn = 'cvttss2si') or (AMn = 'cvtss2sd') or (AMn = 'cvtsd2ss') or (AMn = 'ucomisd') or (AMn = 'comisd') or (AMn = 'ucomiss') or (AMn = 'comiss');
end;

// The second operand of an SSE instruction as a value: an xmm register is its variable, memory is a float of the width that the instruction says (ABits 32 or 64)
function TLifter.SseSource(const AOp: TOperand; const ABits: Integer): TExpr;
var
  LName: string;
  LOp: TOperand;
begin
  LName := XmmName(AOp);
  if LName <> '' then
    Exit(XmmRead(LName));
  if AOp.Kind = okMem then
  begin
    LOp := AOp;
    LOp.MemBits := ABits;
    Exit(FloatOperand(LOp));
  end;
  Result := nil;
end;

function TLifter.LiftSse(const AInsn: TAsmInsn): Boolean;
var
  LMn, LD, LS: string;
  LBits: Integer;
  LA, LB, LValue: TExpr;
  LNumber: Integer;
  LOp: string;
  LType: string;
  LStmtCall: TStmt;

  function Store(const AName: string; const AValue: TExpr): Boolean;
  begin
    Emit(FArena.Assign(XmmVar(AName), AValue, AInsn.Address));
    LNumber := StrToIntDef(Copy(AName, 4, 10), -1);
    if (LNumber >= 0) and (LNumber <= 15) then
    begin
      FXmmDirty := FXmmDirty or (Cardinal(1) shl LNumber);
      FXmmUsed := FXmmUsed and not (Cardinal(1) shl LNumber);
      FXmmZero := FXmmZero and not (Cardinal(1) shl LNumber);
      // a pending integer of this register is overwritten (it was never used)
      FXmmInt[LNumber] := nil;
    end;
    Result := True;
  end;

begin
  Result := False;
  LMn := AInsn.Mnemonic;
  if (AInsn.Prefix <> '') or (not IsSseMnemonic(LMn)) or (AInsn.OpCount < 2) then
    Exit;
  LD := XmmName(AInsn.Ops[0]);
  LS := XmmName(AInsn.Ops[1]);
  // the width: sd / sq is 64 bit, ss 32 bit
  if (Copy(LMn, Length(LMn) - 1, 2) = 'ss') or (LMn = 'cvtsi2ss') or (LMn = 'cvttss2si') then
    LBits := 32
  else
    LBits := 64;
  if LBits = 32 then
    LType := 'Single'
  else
    LType := 'Double';

  // zeroing: xorps x, x
  if ((LMn = 'xorps') or (LMn = 'xorpd') or (LMn = 'pxor')) then
  begin
    if (LD <> '') and (LD = LS) then
    begin
      Store(LD, FArena.Text_('0.0'));
      LNumber := StrToIntDef(Copy(LD, 4, 10), -1);
      if (LNumber >= 0) and (LNumber <= 15) then
        FXmmZero := FXmmZero or (Cardinal(1) shl LNumber);
      Exit(True);
    end;
    Exit;
  end;

  // 128 bit moves: a load that is stored right behind it is a copy of 16 bytes (Move); a store of a register that holds zero is FillChar; anything else stays asm
  if Is128Move(AInsn) then
  begin
    if LD <> '' then
    begin
      // a load: it waits for the next instruction
      LNumber := StrToIntDef(Copy(LD, 4, 10), -1);
      if (LNumber < 0) or (LNumber > 15) then
        Exit;
      FlushLoad;
      FLoadReg := LNumber;
      FLoadAddress := MemAddress(AInsn.Ops[1]);
      FLoadInsn := AInsn;
      // the register changes: what it held before is gone
      FXmmZero := FXmmZero and not (Cardinal(1) shl LNumber);
      FXmmDirty := FXmmDirty or (Cardinal(1) shl LNumber);
      FXmmUsed := FXmmUsed and not (Cardinal(1) shl LNumber);
      Exit(True);
    end;
    LNumber := StrToIntDef(Copy(LS, 4, 10), -1);
    if (LNumber >= 0) and (LNumber <= 15) then
    begin
      if (FLoadReg = LNumber) and XmmDeadAfter(FCurIndex, LNumber) then
      begin
        LA := MemAddress(AInsn.Ops[0]);
        FlushVolatile(0);
        LStmtCall := FArena.Stmt(sCall, AInsn.Address);
        LStmtCall.Value := FArena.Call('Move', [FArena.Deref(FLoadAddress, 8), FArena.Deref(LA, 8), FArena.Const_(16, 32)]);
        Emit(LStmtCall);
        FLoadReg := -1;
        FLoadAddress := nil;
        Exit(True);
      end;
      if (FXmmZero and (Cardinal(1) shl LNumber)) <> 0 then
      begin
        LA := MemAddress(AInsn.Ops[0]);
        LStmtCall := FArena.Stmt(sCall, AInsn.Address);
        LStmtCall.Value := FArena.Call('FillChar', [FArena.Deref(LA, 8), FArena.Const_(16, 32), FArena.Const_(0, 32)]);
        Emit(LStmtCall);
        Exit(True);
      end;
    end;
    FlushLoad;
    Exit;
  end;

  // moves
  if LMn = 'movlpd' then
    LMn := 'movsd';
  if (LMn = 'movsd') or (LMn = 'movss') or (LMn = 'movaps') or (LMn = 'movapd') or (LMn = 'movups') or (LMn = 'movupd') then
  begin
    if (LMn = 'movaps') or (LMn = 'movapd') or (LMn = 'movups') or (LMn = 'movupd') then
    begin
      // only the copy of a register: with memory the 128 bit are more than a scalar
      if (LD <> '') and (LS <> '') then
        Exit(Store(LD, XmmRead(LS)));
      Exit;
    end;
    if (LD <> '') and (LS <> '') then
      Exit(Store(LD, XmmRead(LS)));
    if (LD <> '') and (AInsn.Ops[1].Kind = okMem) and ((AInsn.Ops[1].MemBits = 0) or (AInsn.Ops[1].MemBits = LBits)) then
      Exit(Store(LD, SseSource(AInsn.Ops[1], LBits)));
    if (LS <> '') and (AInsn.Ops[0].Kind = okMem) and ((AInsn.Ops[0].MemBits = 0) or (AInsn.Ops[0].MemBits = LBits)) then
    begin
      LA := SseSource(AInsn.Ops[0], LBits);
      Emit(FArena.Assign(LA, XmmRead(LS), AInsn.Address));
      Exit(True);
    end;
    Exit;
  end;
  if (LMn = 'movd') or (LMn = 'movq') then
  begin
    // the integer waits: the next instruction is mostly the cvtdq2pd that converts it (one statement then); anything else writes it first
    if (LD <> '') and ((AInsn.Ops[1].Kind = okReg) or ((AInsn.Ops[1].Kind = okMem) and (AInsn.Ops[1].MemBits > 0))) then
    begin
      if AInsn.Ops[1].Kind = okReg then
        LValue := ReadOperand(AInsn.Ops[1], AInsn.Ops[1].Bits)
      else
        LValue := ReadOperand(AInsn.Ops[1], AInsn.Ops[1].MemBits);
      LNumber := StrToIntDef(Copy(LD, 4, 10), -1);
      if (LNumber < 0) or (LNumber > 15) then
        Exit;
      FXmmInt[LNumber] := LValue;
      FXmmIntAddress[LNumber] := AInsn.Address;
      Exit(True);
    end;
    if (LS <> '') and (AInsn.Ops[0].Kind = okReg) then
    begin
      SetReg(AInsn.Ops[0].Reg, AInsn.Ops[0].Bits, XmmRead(LS));
      Exit(True);
    end;
    Exit;
  end;

  // arithmetic on the low element: xmmD := xmmD op source
  LOp := '';
  if (Copy(LMn, 1, 3) = 'add') and ((LMn = 'addsd') or (LMn = 'addss')) then LOp := '+'
  else if (LMn = 'subsd') or (LMn = 'subss') then LOp := '-'
  else if (LMn = 'mulsd') or (LMn = 'mulss') then LOp := '*'
  else if (LMn = 'divsd') or (LMn = 'divss') then LOp := '/';
  if LOp <> '' then
  begin
    if LD = '' then
      Exit;
    LB := SseSource(AInsn.Ops[1], LBits);
    if LB = nil then
      Exit;
    Exit(Store(LD, FArena.Bin(LOp, XmmRead(LD), LB)));
  end;
  if (LMn = 'sqrtsd') or (LMn = 'sqrtss') then
  begin
    LB := SseSource(AInsn.Ops[1], LBits);
    if (LD = '') or (LB = nil) then
      Exit;
    Exit(Store(LD, FArena.Call('Sqrt', [LB])));
  end;

  // conversions
  if (LMn = 'cvtsi2sd') or (LMn = 'cvtsi2ss') then
  begin
    if LD = '' then
      Exit;
    if AInsn.Ops[1].Kind = okMem then
      LB := ReadOperand(AInsn.Ops[1], 32)
    else
      LB := ReadOperand(AInsn.Ops[1], AInsn.Ops[1].Bits);
    Exit(Store(LD, FArena.Call(LType, [LB])));
  end;
  if LMn = 'cvtdq2pd' then
  begin
    // the low integer of the source becomes a Double: after "movd xmm, r/m" that is the integer that was moved
    if (LD = '') or (LS = '') then
      Exit;
    LNumber := StrToIntDef(Copy(LS, 4, 10), -1);
    if (LNumber >= 0) and (LNumber <= 15) and (FXmmInt[LNumber] <> nil) then
    begin
      LValue := FXmmInt[LNumber];
      FXmmInt[LNumber] := nil;
    end
    else
      LValue := FArena.Call('Integer', [XmmRead(LS)]);
    Exit(Store(LD, FArena.Call('Double', [LValue])));
  end;
  if (LMn = 'cvttsd2si') or (LMn = 'cvtsd2si') or (LMn = 'cvttss2si') then
  begin
    LB := SseSource(AInsn.Ops[1], LBits);
    if (AInsn.Ops[0].Kind <> okReg) or (LB = nil) then
      Exit;
    if LMn = 'cvtsd2si' then
      LValue := FArena.Call('Round', [LB])
    else
      LValue := FArena.Call('Trunc', [LB]);
    SetReg(AInsn.Ops[0].Reg, AInsn.Ops[0].Bits, LValue);
    Exit(True);
  end;
  if (LMn = 'cvtss2sd') or (LMn = 'cvtsd2ss') then
  begin
    LB := SseSource(AInsn.Ops[1], LBits);
    if (LD = '') or (LB = nil) then
      Exit;
    if LMn = 'cvtss2sd' then
      Exit(Store(LD, FArena.Call('Double', [LB])))
    else
      Exit(Store(LD, FArena.Call('Single', [LB])));
  end;

  // comparison: the flags are those of two floats (the same as after fcomp / sahf)
  if (LMn = 'ucomisd') or (LMn = 'comisd') or (LMn = 'ucomiss') or (LMn = 'comiss') then
  begin
    if LD = '' then
      Exit;
    LB := SseSource(AInsn.Ops[1], LBits);
    if LB = nil then
      Exit;
    SetFlags(FlagFloat, XmmRead(LD), LB);
    Exit(True);
  end;
end;

// "st(2)" is 2, "st" is 0, anything else -1
function TLifter.StIndex(const AOp: TOperand): Integer;
var
  LText: string;
begin
  Result := -1;
  if AOp.Kind <> okOther then
    Exit;
  LText := LowerCase(Trim(AOp.Text));
  if LText = 'st' then
    Exit(0);
  if (Length(LText) = 5) and (Copy(LText, 1, 3) = 'st(') and (LText[5] = ')') and (LText[4] >= '0') and (LText[4] <= '7') then
    Result := Ord(LText[4]) - Ord('0');
end;

// A float in memory: a stack slot is written as a typecast of the variable (Double(var_10)), anything else as a pointer (PDouble(address)^)
function TLifter.FloatOperand(const AOp: TOperand): TExpr;
var
  LBits: Integer;
  LType, LSlot: string;
begin
  LBits := AOp.MemBits;
  if LBits = 32 then
    LType := 'Single'
  else if LBits = 64 then
    LType := 'Double'
  else
    LType := 'Extended';
  LSlot := SlotVarName(AOp);
  if (LSlot <> '') and (AOp.Seg = '') then
  begin
    FVars.Add(LSlot);
    Result := FArena.Call(LType, [FArena.Var_(LSlot)]);
  end
  else
    Result := FArena.Call('^P' + LType, [MemAddress(AOp)]);
  Result.Volatile := True;
end;

function TLifter.LiftFpu(const AInsn: TAsmInsn): Boolean;
var
  LMn, LBase: string;
  I, LIndex, LBits: Integer;
  LA, LB, LValue: TExpr;
  LStmt: TStmt;
  LRounding: string;
  LPop: Integer;

  // st0 := st0 op B
  function Arith(const AName: string; const AX, AY: TExpr): TExpr;
  begin
    if AName = 'add' then Result := FArena.Bin('+', AX, AY)
    else if AName = 'sub' then Result := FArena.Bin('-', AX, AY)
    else if AName = 'subr' then Result := FArena.Bin('-', AY, AX)
    else if AName = 'mul' then Result := FArena.Bin('*', AX, AY)
    else if AName = 'div' then Result := FArena.Bin('/', AX, AY)
    else Result := FArena.Bin('/', AY, AX);
  end;

begin
  Result := False;
  LMn := AInsn.Mnemonic;
  if AInsn.Prefix <> '' then
    Exit;
  // no statement: waiting for the unit, the control word (the rounding of fistp follows it), resetting
  if (LMn = 'wait') or (LMn = 'fwait') or (LMn = 'fnclex') or (LMn = 'fclex') or (LMn = 'fnop') then
    Exit(True);
  if (LMn = 'fnstcw') or (LMn = 'fstcw') or (LMn = 'fldcw') then
  begin
    if not FFpuNoted then
    begin
      FNotes.Add('the control word of the FPU is read or set (fnstcw / fldcw): the rounding of the float to integer conversions follows it');
      FFpuNoted := True;
    end;
    // setting it is a statement that the reader should see; reading it is not
    if LMn = 'fldcw' then
    begin
      LStmt := FArena.Stmt(sComment, AInsn.Address);
      LStmt.Text := AInsn.Text + '   (sets the control word of the FPU: rounding and precision)';
      Emit(LStmt);
    end;
    Exit(True);
  end;
  if (LMn = 'fninit') or (LMn = 'finit') then
  begin
    FFpuDepth := 0;
    Exit(True);
  end;
  // sahf after fnstsw ax: the flags stay the comparison of the floats
  if LMn = 'sahf' then
    Exit(FFlags[cfZero].Kind = FlagFloat);
  if (LMn = 'fnstsw') or (LMn = 'fstsw') then
  begin
    if (AInsn.OpCount = 1) and (AInsn.Ops[0].Kind = okReg) and (AInsn.Ops[0].Reg = RegEax) then
    begin
      SetReg(RegEax, 16, FArena.Text_('<status of the FPU>'));
      Exit(True);
    end;
    Exit;
  end;
  if (Length(LMn) < 2) or (LMn[1] <> 'f') then
    Exit;

  // loads
  if LMn = 'fldz' then begin FpuPush(FArena.Text_('0.0')); Exit(True); end;
  if LMn = 'fld1' then begin FpuPush(FArena.Text_('1.0')); Exit(True); end;
  if LMn = 'fldpi' then begin FpuPush(FArena.Text_('Pi')); Exit(True); end;
  if LMn = 'fld' then
  begin
    if AInsn.OpCount <> 1 then
      Exit;
    if AInsn.Ops[0].Kind = okMem then
    begin
      FpuPush(FloatOperand(AInsn.Ops[0]));
      Exit(True);
    end;
    LIndex := StIndex(AInsn.Ops[0]);
    if LIndex >= 0 then
    begin
      FpuPush(FpuAt(LIndex));
      Exit(True);
    end;
    Exit;
  end;
  if LMn = 'fild' then
  begin
    if (AInsn.OpCount <> 1) or (AInsn.Ops[0].Kind <> okMem) or ((AInsn.Ops[0].MemBits <> 16) and (AInsn.Ops[0].MemBits <> 32) and (AInsn.Ops[0].MemBits <> 64)) then
      Exit;
    FpuPush(ReadMem(AInsn.Ops[0], AInsn.Ops[0].MemBits));
    Exit(True);
  end;
  if LMn = 'fxch' then
  begin
    if AInsn.OpCount = 1 then
      LIndex := StIndex(AInsn.Ops[0])
    else
      LIndex := 1;
    if LIndex < 0 then
      Exit;
    LA := FpuAt(0);
    LB := FpuAt(LIndex);
    FpuSet(0, LB);
    FpuSet(LIndex, LA);
    Exit(True);
  end;

  // stores
  if (LMn = 'fst') or (LMn = 'fstp') then
  begin
    if AInsn.OpCount <> 1 then
      Exit;
    if AInsn.Ops[0].Kind = okMem then
    begin
      // "add esp, -8 / fstp qword ptr [esp]": a float that is handed to the next call on the stack (the compilers do it for a Double argument)
      if (not FIs64) and FCfg.HasFrame and (AInsn.Ops[0].Base = RegEsp) and (AInsn.Ops[0].Index < 0) and (AInsn.Ops[0].Disp = 0) and (AInsn.Ops[0].Seg = '') then
      begin
        SetLength(FPending, Length(FPending) + 1);
        // the result of the call right before (a function that returns a Double) is the value; for a store that keeps the value (fst) it stays a placeholder
        if (FFpuDepth = 0) and (LMn = 'fstp') then
          FPending[High(FPending)] := FpuPop
        else
        begin
          FPending[High(FPending)] := FpuAt(0);
          if LMn = 'fstp' then
            FpuPop;
        end;
        Exit(True);
      end;
      if (FFpuDepth = 0) and (LMn = 'fstp') then
        LValue := FpuPop
      else
        LValue := FpuAt(0);
      FlushVolatile(0);
      Emit(FArena.Assign(FloatOperand(AInsn.Ops[0]), LValue, AInsn.Address));
      if (LMn = 'fstp') and (FFpuDepth > 0) then
        FpuPop;
      Exit(True);
    end;
    LIndex := StIndex(AInsn.Ops[0]);
    if LIndex < 0 then
      Exit;
    // fstp st(0) drops the top; fst(p) st(i) copies it into the slot
    if LIndex > 0 then
      FpuSet(LIndex, FpuAt(0));
    if LMn = 'fstp' then
      FpuPop;
    Exit(True);
  end;
  if (LMn = 'fist') or (LMn = 'fistp') then
  begin
    if (AInsn.OpCount <> 1) or (AInsn.Ops[0].Kind <> okMem) or ((AInsn.Ops[0].MemBits <> 16) and (AInsn.Ops[0].MemBits <> 32) and (AInsn.Ops[0].MemBits <> 64)) then
      Exit;
    // the conversion follows the rounding of the control word: Round when nothing sets it, Trunc when the routine does (what the run time library does for Trunc)
    if FHasFldcw then
      LRounding := 'Trunc'
    else
      LRounding := 'Round';
    LValue := FArena.Call(LRounding, [FpuAt(0)]);
    WriteOperand(AInsn, AInsn.Ops[0], LValue, AInsn.Ops[0].MemBits);
    if LMn = 'fistp' then
      FpuPop;
    Exit(True);
  end;

  // arithmetic: with a memory operand (st0 := st0 op m), with an integer in memory (fiadd ...), with two registers, and the forms that pop (st(i) := st(i) op st0)
  LBase := LMn;
  LPop := 0;
  if (Length(LBase) > 1) and (LBase[Length(LBase)] = 'p') and (LBase <> 'fcomp') and (LBase <> 'fucomp') and (LBase <> 'fcompp') and (LBase <> 'fucompp') then
  begin
    LBase := Copy(LBase, 1, Length(LBase) - 1);
    LPop := 1;
  end;
  if (LBase = 'fadd') or (LBase = 'fsub') or (LBase = 'fsubr') or (LBase = 'fmul') or (LBase = 'fdiv') or (LBase = 'fdivr') or
    (LBase = 'fiadd') or (LBase = 'fisub') or (LBase = 'fisubr') or (LBase = 'fimul') or (LBase = 'fidiv') or (LBase = 'fidivr') then
  begin
    if (AInsn.OpCount >= 1) and (AInsn.Ops[0].Kind = okMem) and (LPop = 0) then
    begin
      if LBase[2] = 'i' then
      begin
        if (AInsn.Ops[0].MemBits <> 16) and (AInsn.Ops[0].MemBits <> 32) then
          Exit;
        LB := ReadMem(AInsn.Ops[0], AInsn.Ops[0].MemBits);
        LBase := 'f' + Copy(LBase, 3, MaxInt);
      end
      else
        LB := FloatOperand(AInsn.Ops[0]);
      FpuSet(0, Arith(Copy(LBase, 2, MaxInt), FpuAt(0), LB));
      Exit(True);
    end;
    if LBase[2] = 'i' then
      Exit;
    // the register forms: "fmulp st(1)" / "fmulp st(1), st" are st(1) := st(1) * st(0) and a pop; with two operands the first is the target
    if LPop = 1 then
    begin
      if AInsn.OpCount = 0 then
        LIndex := 1
      else
        LIndex := StIndex(AInsn.Ops[0]);
      if (LIndex < 1) or ((AInsn.OpCount = 2) and (StIndex(AInsn.Ops[1]) <> 0)) then
        Exit;
      FpuSet(LIndex, Arith(Copy(LBase, 2, MaxInt), FpuAt(LIndex), FpuAt(0)));
      FpuPop;
      Exit(True);
    end;
    if AInsn.OpCount = 2 then
    begin
      I := StIndex(AInsn.Ops[0]);
      LIndex := StIndex(AInsn.Ops[1]);
      if (I < 0) or (LIndex < 0) or ((I <> 0) and (LIndex <> 0)) then
        Exit;
      FpuSet(I, Arith(Copy(LBase, 2, MaxInt), FpuAt(I), FpuAt(LIndex)));
      Exit(True);
    end;
    // "fmul st(2)" alone: which register is the target depends on the opcode, which is not in the text
    Exit;
  end;

  // unary
  if LMn = 'fchs' then begin FpuSet(0, FArena.Un('neg', FpuAt(0))); Exit(True); end;
  if LMn = 'fabs' then begin FpuSet(0, FArena.Call('Abs', [FpuAt(0)])); Exit(True); end;
  if LMn = 'fsqrt' then begin FpuSet(0, FArena.Call('Sqrt', [FpuAt(0)])); Exit(True); end;
  if LMn = 'fsin' then begin FpuSet(0, FArena.Call('Sin', [FpuAt(0)])); Exit(True); end;
  if LMn = 'fcos' then begin FpuSet(0, FArena.Call('Cos', [FpuAt(0)])); Exit(True); end;

  // comparisons: the result is read with fnstsw ax / sahf and a jump
  if (LMn = 'fcom') or (LMn = 'fcomp') or (LMn = 'fcompp') or (LMn = 'fucom') or (LMn = 'fucomp') or (LMn = 'fucompp') or (LMn = 'ficom') or (LMn = 'ficomp') then
  begin
    LA := FpuAt(0);
    if (LMn = 'fcompp') or (LMn = 'fucompp') then
      LB := FpuAt(1)
    else if AInsn.OpCount = 0 then
      LB := FpuAt(1)
    else if AInsn.Ops[0].Kind = okMem then
    begin
      if Copy(LMn, 1, 2) = 'fi' then
      begin
        if (AInsn.Ops[0].MemBits <> 16) and (AInsn.Ops[0].MemBits <> 32) then
          Exit;
        LB := ReadMem(AInsn.Ops[0], AInsn.Ops[0].MemBits);
      end
      else
        LB := FloatOperand(AInsn.Ops[0]);
    end
    else
    begin
      LIndex := StIndex(AInsn.Ops[0]);
      if LIndex < 0 then
        Exit;
      LB := FpuAt(LIndex);
    end;
    SetFlags(FlagFloat, LA, LB);
    if (LMn = 'fcompp') or (LMn = 'fucompp') then
    begin
      FpuPop;
      FpuPop;
    end
    else if (LMn = 'fcomp') or (LMn = 'fucomp') or (LMn = 'ficomp') then
      FpuPop;
    Exit(True);
  end;
end;

// Finds the pairs "push reg" and "pop reg" of one block, as a stack: a pop that gives back the register of the last push belongs to it. A push that a call came after
// may have been taken by that call (an argument): when a pop does not fit the last push, such a push is dropped and the pop is tried against the one below it. Nothing is
// paired across a change of the stack pointer by hand (add / sub / mov esp), a ret or a jump. A pair is a register that is saved around calls: the value is not an
// argument and is not left on the stack.
procedure TLifter.FindXmmSaves;
var
  I, J, K, M, N: Integer;
  LStore, LLoad: TAsmInsn;
  LOk, LSawCall, LClean: Boolean;
begin
  SetLength(FXmmSilent, Length(FCfg.Insns));
  if not FIs64 then
    Exit;
  for I := 0 to High(FCfg.Insns) do
  begin
    LStore := FCfg.Insns[I];
    if not Is128Move(LStore) or (LStore.Ops[0].Kind <> okMem) or (LStore.Ops[0].Index >= 0) or ((LStore.Ops[0].Base <> RegEsp) and (LStore.Ops[0].Base <> RegEbp)) then
      Continue;
    N := StrToIntDef(Copy(XmmName(LStore.Ops[1]), 4, 10), -1);
    if N < 0 then
      Continue;
    for J := I + 1 to High(FCfg.Insns) do
    begin
      LLoad := FCfg.Insns[J];
      if Is128Move(LLoad) and (LLoad.Ops[1].Kind = okMem) and (XmmName(LLoad.Ops[0]) = XmmName(LStore.Ops[1])) and (LLoad.Ops[1].Base = LStore.Ops[0].Base) and
        (LLoad.Ops[1].Index < 0) and (LLoad.Ops[1].Disp = LStore.Ops[0].Disp) then
      begin
        LOk := N >= 6;
        if not LOk then
        begin
          // a scratch register (xmm0..5) that is kept in a stack slot around a call: the slot is not touched in between, and nobody takes its address
          LSawCall := False;
          LClean := True;
          for K := I + 1 to J - 1 do
          begin
            if FCfg.Insns[K].Mnemonic = 'call' then
              LSawCall := True;
            for M := 0 to FCfg.Insns[K].OpCount - 1 do
              if (FCfg.Insns[K].Ops[M].Kind = okMem) and (FCfg.Insns[K].Ops[M].Base = LStore.Ops[0].Base) and (Abs(FCfg.Insns[K].Ops[M].Disp - LStore.Ops[0].Disp) < 16) then
                LClean := False;
          end;
          LOk := LSawCall and LClean;
        end;
        if LOk then
        begin
          FXmmSilent[I] := True;
          FXmmSilent[J] := True;
        end;
        Break;
      end;
    end;
  end;
end;

procedure TLifter.FindSavePairs;
var
  B, P, I, LTop, LCalls: Integer;
  LInsn: TAsmInsn;
  LStack, LCallsAt: TArray<Integer>;

  function Skipped(const AIndex: Integer): Boolean;
  begin
    Result := FCfg.Role[AIndex] in [irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irFinallyReturn, irHandlerStub];
  end;

  procedure PushIndex(const AIndex: Integer);
  begin
    SetLength(LStack, Length(LStack) + 1);
    SetLength(LCallsAt, Length(LStack));
    LStack[High(LStack)] := AIndex;
    LCallsAt[High(LStack)] := LCalls;
  end;

  procedure PopIndex;
  begin
    SetLength(LStack, Length(LStack) - 1);
    SetLength(LCallsAt, Length(LStack));
  end;

begin
  SetLength(FSavePartner, Length(FCfg.Insns));
  SetLength(FSaveValue, Length(FCfg.Insns));
  for P := 0 to High(FSavePartner) do
    FSavePartner[P] := -1;
  for B := 0 to FCfg.BlockCount - 1 do
  begin
    if not FCfg.Blocks[B].Reachable then
      Continue;
    SetLength(LStack, 0);
    SetLength(LCallsAt, 0);
    LCalls := 0;
    for I := FCfg.Blocks[B].First to FCfg.Blocks[B].Last do
    begin
      if Skipped(I) then
        Continue;
      LInsn := FCfg.Insns[I];
      if LInsn.Mnemonic = 'push' then
      begin
        // a push of a whole register (not esp or ebp) can be a save; anything else is a value for a call and sits on the stack as a plain entry (-1)
        if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Bits = FBits) and not LInsn.Ops[0].High8 and (LInsn.Ops[0].Reg <> RegEsp) and
          (LInsn.Ops[0].Reg <> RegEbp) then
          PushIndex(I)
        else
          PushIndex(-1);
      end
      else if LInsn.Mnemonic = 'pop' then
      begin
        if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okMem) and (Length(LStack) > 0) and (LStack[High(LStack)] >= 0) and (LInsn.Ops[0].Seg = '') then
        begin
          // "push reg ... pop [memory]": the value of the register goes to the memory
          FSavePartner[LStack[High(LStack)]] := I;
          FSavePartner[I] := LStack[High(LStack)];
          PopIndex;
        end
        else if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Bits = FBits) and not LInsn.Ops[0].High8 then
        begin
          // the last push that fits; a push that a call came after may have been used up by the call
          while Length(LStack) > 0 do
          begin
            LTop := LStack[High(LStack)];
            if (LTop >= 0) and (FCfg.Insns[LTop].Ops[0].Reg = LInsn.Ops[0].Reg) then
            begin
              FSavePartner[LTop] := I;
              FSavePartner[I] := LTop;
              PopIndex;
              Break;
            end;
            if LCallsAt[High(LStack)] < LCalls then
              PopIndex
            else
            begin
              // the pop takes something else than the last push: the order is not that of a save
              SetLength(LStack, 0);
              SetLength(LCallsAt, 0);
              Break;
            end;
          end;
        end
        else if Length(LStack) > 0 then
          PopIndex;
      end
      else if LInsn.Mnemonic = 'call' then
        Inc(LCalls)
      else if (LInsn.Mnemonic = 'ret') or (LInsn.Mnemonic = 'retn') or (LInsn.Mnemonic = 'leave') or (LInsn.Mnemonic = 'jmp') then
      begin
        SetLength(LStack, 0);
        SetLength(LCallsAt, 0);
      end
      else if (LInsn.OpCount >= 1) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Reg = RegEsp) then
      begin
        // the stack is handled by hand
        SetLength(LStack, 0);
        SetLength(LCallsAt, 0);
      end;
    end;
  end;
end;

function TLifter.AddRef(const AList: TStringList; const AText: string): Boolean;
begin
  if (AText <> '') and (AList.Count < 400) and (AList.IndexOf(AText) < 0) then
    AList.Add(AText);
  // always True: it is used inside conditions that must go on
  Result := True;
end;

procedure TLifter.AddCallFact(const ATarget: UInt64; const AInfo: TRoutineInfo; const AHaveInfo: Boolean; const AKind, AText: string);
var
  LCall: TLiftCall;
  I: Integer;
begin
  LCall.Target := ATarget;
  LCall.Kind := AKind;
  LCall.Name := '';
  LCall.NameSource := NameNone;
  if AHaveInfo and AInfo.Known then
  begin
    LCall.Name := AInfo.Name;
    LCall.NameSource := AInfo.Source;
    if (AKind = 'slot') or (AInfo.Source = NameImport) then
      LCall.Kind := 'import';
  end
  else if AText <> '' then
    LCall.Name := AText;
  // the same call twice is one entry of the index
  for I := 0 to High(FCalls) do
    if (FCalls[I].Target = LCall.Target) and (FCalls[I].Name = LCall.Name) and (FCalls[I].Kind = LCall.Kind) then
      Exit;
  if Length(FCalls) < 1000 then
  begin
    SetLength(FCalls, Length(FCalls) + 1);
    FCalls[High(FCalls)] := LCall;
  end;
end;

function TLifter.IsSelf(const AExpr: TExpr): Boolean;
begin
  Result := FHaveSelf and (AExpr <> nil) and (AExpr.Kind = xVar) and (FSelfAliases.IndexOf(AExpr.Name) >= 0);
end;

// The registers that are a copy of Self for the whole routine: "mov ebx, eax" in the entry block while eax still holds Self, nothing reads the register before it, and
// nothing writes it anywhere else (the saves and restores of the prologue and epilogue do not count: they are not lifted). Delphi keeps ebx, esi and edi across calls.
procedure TLifter.FindSelfCopies;
var
  I, J, LCopy, LCandidate, LSelfReg: Integer;
  LInsn: TAsmInsn;
  LReads, LWrites, LBit: Cardinal;
  LEaxIntact, LRejected: Boolean;

  function Skipped(const AIndex: Integer): Boolean;
  begin
    Result := FCfg.Role[AIndex] in [irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irFinallyReturn, irHandlerStub];
  end;

  // "pop reg" in the last instructions before a ret (pop, leave, mov esp, ebp): the register is given back to the caller, nothing of this routine runs after it. The
  // epilogue behind a try/finally is not marked as an epilogue by the flow, so it is recognized here by its shape.
  function IsRestorePop(const AIndex, AReg: Integer): Boolean;
  var
    K: Integer;
    LNext: TAsmInsn;
  begin
    Result := False;
    if (FCfg.Insns[AIndex].Mnemonic <> 'pop') or (FCfg.Insns[AIndex].OpCount <> 1) or (FCfg.Insns[AIndex].Ops[0].Kind <> okReg) or (FCfg.Insns[AIndex].Ops[0].Reg <> AReg) then
      Exit;
    for K := AIndex + 1 to High(FCfg.Insns) do
    begin
      LNext := FCfg.Insns[K];
      if (LNext.Mnemonic = 'ret') or (LNext.Mnemonic = 'retn') then
        Exit(True);
      if LNext.Mnemonic = 'leave' then
        Continue;
      if (LNext.Mnemonic = 'pop') and (LNext.OpCount = 1) and (LNext.Ops[0].Kind = okReg) then
        Continue;
      if (LNext.Mnemonic = 'mov') and (LNext.OpCount = 2) and (LNext.Ops[0].Kind = okReg) and (LNext.Ops[0].Reg = RegEsp) and (LNext.Ops[1].Kind = okReg) and
        (LNext.Ops[1].Reg = RegEbp) then
        Continue;
      Exit(False);
    end;
  end;

begin
  if (not FHaveSelf) or (FCfg.BlockCount = 0) then
    Exit;
  LEaxIntact := True;
  if FIs64 then LSelfReg := RegEcx else LSelfReg := RegEax;
  for I := FCfg.Blocks[0].First to FCfg.Blocks[0].Last do
  begin
    if Skipped(I) then
      Continue;
    LInsn := FCfg.Insns[I];
    if LEaxIntact and (LInsn.Mnemonic = 'mov') and (LInsn.OpCount = 2) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Bits = FBits) and (LInsn.Ops[1].Kind = okReg) and
      (LInsn.Ops[1].Bits = FBits) and (LInsn.Ops[1].Reg = LSelfReg) and ((LInsn.Ops[0].Reg = RegEbx) or (LInsn.Ops[0].Reg = RegEsi) or (LInsn.Ops[0].Reg = RegEdi) or (FIs64 and (LInsn.Ops[0].Reg in [12..15]))) and
      not LInsn.Ops[0].High8 and not LInsn.Ops[1].High8 then
    begin
      LCandidate := LInsn.Ops[0].Reg;
      LBit := Cardinal(1) shl LCandidate;
      LRejected := False;
      LCopy := I;
      // nothing reads the register before the copy, and nothing writes it anywhere but at the copy
      for J := 0 to High(FCfg.Insns) do
      begin
        if (J = LCopy) or not InstructionReachable(J) or Skipped(J) then
          Continue;
        InsnRegEffects(FCfg.Insns[J], FIs64, LReads, LWrites);
        if (LWrites and LBit) <> 0 then
        begin
          if not IsRestorePop(J, LCandidate) then
            LRejected := True;
        end
        else if (J < LCopy) and ((LReads and LBit) <> 0) and not ((FCfg.Insns[J].Mnemonic = 'push') and (FCfg.Insns[J].OpCount = 1) and
          (FCfg.Insns[J].Ops[0].Kind = okReg) and (FCfg.Insns[J].Ops[0].Reg = LCandidate)) then
          LRejected := True;
      end;
      if not LRejected then
        FSelfAliases.Add(RegName(LCandidate, FRegBits[LCandidate]));
    end;
    InsnRegEffects(LInsn, FIs64, LReads, LWrites);
    if ((LWrites and (Cardinal(1) shl LSelfReg)) <> 0) or (LInsn.Mnemonic = 'call') then
      LEaxIntact := False;
  end;
end;

function TLifter.SelfFieldRef(const AOp: TOperand; const ABits: Integer): TExpr;
var
  I: Integer;
  LIsSelf: Boolean;
begin
  Result := nil;
  if (not FHaveSelf) or (AOp.Seg <> '') or (AOp.Index >= 0) or (AOp.Base < 0) or (AOp.Base > 15) or (AOp.Base = RegEsp) or (AOp.Base = RegEbp) or (AOp.Disp <= 0) then
    Exit;
  if FState[AOp.Base] <> nil then
    LIsSelf := IsSelf(FState[AOp.Base])
  else
    LIsSelf := FSelfAliases.IndexOf(RegName(AOp.Base, FRegBits[AOp.Base])) >= 0;
  if not LIsSelf then
    Exit;
  // the field that starts exactly here and is read or written with its own width
  for I := 0 to High(FSelf.Fields) do
    if (Int64(FSelf.Fields[I].Offset) = AOp.Disp) and (FSelf.Fields[I].Name <> '') and (Integer(FSelf.Fields[I].Size) * 8 = ABits) and (ABits in [8, 16, 32, 64]) then
    begin
      Result := FArena.Var_('Self.' + FSelf.Fields[I].Name);
      Result.Bits := ABits;
      // memory: a call or a store through another pointer can change it
      Result.Volatile := True;
      Exit;
    end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// registers and operands

function TLifter.RegVar(const AReg: Integer): TExpr;
begin
  Result := FArena.Var_(RegName(AReg, FRegBits[AReg]));
  Result.Bits := FRegBits[AReg];
  FVars.Add(Result.Name);
end;

function TLifter.GetReg(const AReg, ABits: Integer; const AHigh8: Boolean): TExpr;
var
  LFull: TExpr;
  LHave: Integer;
begin
  if (AReg < 0) or (AReg > 15) then
    Exit(FArena.Text_('<register ?>'));
  if FState[AReg] = nil then
  begin
    if FEntryValue[AReg] <> nil then
    begin
      LFull := FEntryValue[AReg];
      LHave := FBits;
    end
    else
    begin
      LFull := RegVar(AReg);
      LHave := FRegBits[AReg];
    end;
  end
  else
  begin
    LFull := FState[AReg];
    LHave := FStateBits[AReg];
  end;
  if AHigh8 then
    Exit(FArena.Bin('and', FArena.Bin('shr', LFull, FArena.Const_(8, 32)), FArena.Const_($FF, 32)));
  Result := LFull;
  // 64 bit: the stack pointer of the body is "rsp"; before the prologue is done and after the epilogue the real one differs by the difference of the depths
  if (AReg = RegEsp) and FIs64 and (FBodyDepth > 0) and (FCurIndex >= 0) and (FCurIndex <= High(FEspDepth)) and (FEspDepth[FCurIndex] >= 0) and
    (FEspDepth[FCurIndex] <> FBodyDepth) and (FState[AReg] = nil) then
    Exit(FArena.Bin('+', LFull, FArena.Const_(FBodyDepth - FEspDepth[FCurIndex], 32)));
  // a narrower part of a wider value
  if (ABits > 0) and (ABits < LHave) then
  begin
    if ABits in [8, 16, 32] then
      Result := FArena.Bin('and', LFull, FArena.Const_(Int64(WidthMask(ABits)), 32 + 32 * Ord(ABits = 32)));
  end;
end;

function TLifter.SignExtend32(const AValue: TExpr): TExpr;
var
  LValue: Int64;
  LSigned: TExpr;
begin
  if IsConst(AValue) then
  begin
    LValue := AValue.Value and $FFFFFFFF;
    if LValue >= $80000000 then
      LValue := LValue - $100000000;
    Exit(FArena.Const_(LValue, 64));
  end;
  LSigned := FArena.Call('Integer', [AValue]);
  LSigned.Bits := 32;
  LSigned.Volatile := AValue.Volatile;
  LSigned.SideEffect := AValue.SideEffect;
  Result := FArena.Call('Int64', [LSigned]);
  Result.Bits := 64;
  Result.Volatile := AValue.Volatile;
  Result.SideEffect := AValue.SideEffect;
end;

procedure TLifter.SetReg(const AReg, ABits: Integer; const AValue: TExpr; const AHigh8: Boolean);
var
  LOld, LNew, LPart: TExpr;
  LMask: Int64;
begin
  if (AReg < 0) or (AReg > 15) then
    Exit;
  if (AReg = RegEsp) or (AReg = RegEbp) then
    Exit;
  FFresh := FFresh or (Cardinal(1) shl AReg);
  LNew := AValue;
  // A dword register write in long mode clears the upper half. Keep folded
  // constants within that unsigned range, including arithmetic wraparound.
  if (not FIs64) and (ABits = 32) and IsConst(AValue) and ((AValue.Value < Low(Integer)) or (AValue.Value > High(Cardinal))) then
  begin
    LMask := AValue.Value and $FFFFFFFF;
    if LMask >= $80000000 then LMask := LMask - $100000000;
    LNew := FArena.Const_(LMask, 32);
  end
  else if FIs64 and (ABits = 32) and IsConst(AValue) and ((AValue.Value < 0) or (AValue.Value > $FFFFFFFF)) then
    LNew := FArena.Const_(AValue.Value and $FFFFFFFF, 32)
  else if FIs64 and (ABits = 32) and (FRegBits[AReg] = 64) and not IsConst(AValue) then
  begin
    // A symbolic dword result may overflow or be signed. Retain the zero
    // extension when this register is also used at qword width.
    if not ((AValue.Kind = xBin) and (AValue.Name = 'and') and IsConst(AValue.B) and (AValue.B.Value >= 0) and (AValue.B.Value <= $FFFFFFFF)) then
      LNew := FArena.Bin('and', AValue, FArena.Const_($FFFFFFFF, 64));
  end;
  if (ABits = 8) or (ABits = 16) then
  begin
    // the rest of the register keeps its value: (old and not mask) or new
    if FState[AReg] = nil then
      LOld := GetReg(AReg, FBits, False)
    else
      LOld := FState[AReg];
    LMask := Int64(WidthMask(ABits));
    if AHigh8 then
    begin
      // AH, CH, DH and BH occupy bits 8..15, not the low byte.
      // A previous 32-bit write in long mode cleared the upper half.
      if FIs64 and (FState[AReg] <> nil) and (FStateBits[AReg] = 32) then
        LOld := FArena.Bin('and', LOld, FArena.Const_($FFFFFFFF, 64));
      LPart := FArena.Bin('shl', FArena.Bin('and', AValue, FArena.Const_($FF, 32)), FArena.Const_(8, 32));
      LNew := FArena.Bin('or', FArena.Bin('and', LOld, FArena.Const_(not Int64($FF00), 64)), LPart);
    end
    else
      LNew := FArena.Bin('or', FArena.Bin('and', LOld, FArena.Const_(not LMask, 64)), FArena.Bin('and', AValue, FArena.Const_(LMask, 32)));
    FStateBits[AReg] := FBits;
  end
  else
    FStateBits[AReg] := ABits;
  // an expression that has grown too big (a chain of doublings, say) becomes a temporary: the tree would double with every step
  if LNew.Cost > MaxExpressionCost then
    LNew := SaveInTemp(LNew);
  FState[AReg] := LNew;
end;

// the value in a temporary of its own (an assignment before the current statement)
function TLifter.SaveInTemp(const AValue: TExpr): TExpr;
var
  LName: string;
begin
  LName := FArena.NewTemp;
  FVars.Add(LName);
  Result := FArena.Var_(LName);
  Emit(FArena.Assign(Result, AValue));
end;

function TLifter.SlotName(const ADisp: Int64): string;
begin
  if ADisp < 0 then
    Result := 'var_' + HexName(UInt64(-ADisp))
  else
    Result := 'arg_' + HexName(UInt64(ADisp));
end;

// The slots that are written once, in the first block, and never have their address taken: parameters that the routine copied to a slot.
procedure TLifter.FindStableSlots;
var
  LWrites, LNames: TStringList;
  I, J, P: Integer;
  LInsn: TAsmInsn;
  LName: string;
  LDestWritten: Boolean;
begin
  LWrites := TStringList.Create;
  try
    for I := 0 to High(FCfg.Insns) do
    begin
      if not InstructionReachable(I) then
        Continue;
      LInsn := FCfg.Insns[I];
      for J := 0 to LInsn.OpCount - 1 do
      begin
        if LInsn.Ops[J].Kind <> okMem then
          Continue;
        LName := SlotVarName(LInsn.Ops[J]);
        if LName = '' then
          Continue;
        // lea: the address is taken; a destination operand: written; else only read
        if LInsn.Mnemonic = 'lea' then
          LDestWritten := True
        else
          LDestWritten := (J = 0) and (LInsn.Mnemonic <> 'cmp') and (LInsn.Mnemonic <> 'test') and (LInsn.Mnemonic <> 'push') and (LInsn.Mnemonic <> 'call') and
            (LInsn.Mnemonic <> 'jmp') and (LInsn.Mnemonic <> 'bt');
        if not LDestWritten then
          Continue;
        // a write in the first block counts once; anything else (a second write, a write behind a branch, an address) makes the slot unstable
        P := LWrites.IndexOf(LName);
        if P < 0 then
        begin
          if (LInsn.Mnemonic = 'mov') and (J = 0) and (FCfg.BlockAt(LInsn.Address) = 0) then
            LWrites.AddObject(LName, TObject(1))
          else
            LWrites.AddObject(LName, TObject(99));
        end
        else
          LWrites.Objects[P] := TObject(99);
      end;
    end;
    for I := 0 to LWrites.Count - 1 do
      if NativeInt(LWrites.Objects[I]) = 1 then
        FArena.MarkStable(LWrites[I]);
  finally
    LWrites.Free;
  end;
  LNames := nil;
end;

function TLifter.MakeCall(const AReceiver: TExpr; const AName: string; const AArgs: TArray<TExpr>): TExpr;
begin
  if AReceiver <> nil then
    Result := FArena.CallOn(AReceiver, AName, AArgs)
  else
    Result := FArena.Call(AName, AArgs);
end;

function TLifter.InstructionReachable(const AIndex: Integer): Boolean;
var
  I: Integer;
begin
  for I := 0 to FCfg.BlockCount - 1 do
    if (FCfg.Blocks[I].First <= AIndex) and (AIndex <= FCfg.Blocks[I].Last) then
      Exit(FCfg.Blocks[I].Reachable);
  Result := False;
end;

function TLifter.JumpTableOf(const AInsns: TAsmInsns; const AIndex: Integer; out ATargets: TArray<UInt64>): Boolean;
var
  LMem: TOperand;
  LInsn, LCmp: TAsmInsn;
  I, J, LLoad, LAdd, LGuard, LRequired, LIndex, LTargetReg, LEntryBytes, LCount: Integer;
  LTable, LBase, LMaximum: UInt64;
  LReads, LWrites: Cardinal;
  LRelative, LSigned, LZeroExtended, LSelfMove: Boolean;

  function AddDisplacement(const ABase: UInt64; const ADisp: Int64; out AValue: UInt64): Boolean;
  var
    LDelta: UInt64;
  begin
    Result := False;
    if ADisp < 0 then
    begin
      LDelta := UInt64(-(ADisp + 1)) + 1;
      if ABase < LDelta then Exit;
      AValue := ABase - LDelta;
    end
    else
    begin
      if ABase > High(UInt64) - UInt64(ADisp) then Exit;
      AValue := ABase + UInt64(ADisp);
    end;
    Result := True;
  end;

  function ConstantRegister(const AReg, ABefore, ADepth: Integer; out AValue: UInt64): Boolean;
  var
    K: Integer;
    LDef: TAsmInsn;
    LR, LW: Cardinal;
    LV: UInt64;
  begin
    Result := False;
    AValue := 0;
    if (AReg < 0) or (AReg > 15) or (AReg = RegEsp) or (AReg = RegEbp) or (ADepth > 8) then Exit;
    for K := ABefore - 1 downto Max(0, AIndex - 32) do
    begin
      LDef := AInsns[K];
      if (LDef.Mnemonic = 'call') or (LDef.Mnemonic = 'ret') or (LDef.Mnemonic = 'retn') or (LDef.Mnemonic = 'jmp') then Exit;
      InsnRegEffects(LDef, FIs64, LR, LW);
      if (LW and (Cardinal(1) shl AReg)) = 0 then Continue;
      if (LDef.Prefix <> '') or (LDef.OpCount <> 2) or (LDef.Ops[0].Kind <> okReg) or (LDef.Ops[0].Reg <> AReg) or (LDef.Ops[0].Bits < 32) then Exit;
      if K < LRequired then LRequired := K;
      if ((LDef.Mnemonic = 'mov') or (LDef.Mnemonic = 'movabs')) and (LDef.Ops[1].Kind = okImm) and (LDef.Ops[1].Imm >= 0) then
        AValue := UInt64(LDef.Ops[1].Imm)
      else if (LDef.Mnemonic = 'mov') and (LDef.Ops[1].Kind = okReg) then
      begin
        if not ConstantRegister(LDef.Ops[1].Reg, K, ADepth + 1, AValue) then Exit;
      end
      else if (LDef.Mnemonic = 'lea') and (LDef.Ops[1].Kind = okMem) and (LDef.Ops[1].Index < 0) and (LDef.Ops[1].Seg = '') then
      begin
        if LDef.Ops[1].Base = RegRip then
        begin
          if (LDef.Size <= 0) or (LDef.Address > High(UInt64) - UInt64(LDef.Size)) then Exit;
          LV := LDef.Address + UInt64(LDef.Size);
        end
        else if LDef.Ops[1].Base < 0 then LV := 0
        else if not ConstantRegister(LDef.Ops[1].Base, K, ADepth + 1, LV) then Exit;
        if not AddDisplacement(LV, LDef.Ops[1].Disp, AValue) then Exit;
      end
      else Exit;
      if LDef.Ops[0].Bits = 32 then AValue := AValue and $FFFFFFFF;
      Exit(True);
    end;
  end;

begin
  Result := False;
  ATargets := nil;
  if (FCtx = nil) or (AIndex < 2) or (AIndex > High(AInsns)) then Exit;
  LInsn := AInsns[AIndex];
  if (LInsn.Mnemonic <> 'jmp') or (LInsn.Prefix <> '') or (LInsn.OpCount <> 1) then Exit;
  LRequired := AIndex;
  LLoad := AIndex;
  LAdd := -1;
  LRelative := False;
  LSigned := False;
  LBase := 0;
  LEntryBytes := FBits div 8;
  if LInsn.Ops[0].Kind = okMem then LMem := LInsn.Ops[0]
  else if (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Bits = FBits) then
  begin
    LTargetReg := LInsn.Ops[0].Reg;
    Dec(LLoad);
    if FIs64 and (AInsns[LLoad].Mnemonic = 'add') and (AInsns[LLoad].OpCount = 2) and (AInsns[LLoad].Ops[0].Kind = okReg) and
      (AInsns[LLoad].Ops[0].Reg = LTargetReg) and (AInsns[LLoad].Ops[0].Bits = 64) and (AInsns[LLoad].Ops[1].Kind = okReg) and (AInsns[LLoad].Ops[1].Bits = 64) then
    begin
      LAdd := LLoad;
      if not ConstantRegister(AInsns[LAdd].Ops[1].Reg, LAdd, 0, LBase) then Exit;
      LRelative := True;
      LEntryBytes := 4;
      Dec(LLoad);
    end;
    if LLoad < 0 then Exit;
    LInsn := AInsns[LLoad];
    if (LInsn.OpCount <> 2) or (LInsn.Ops[0].Kind <> okReg) or (LInsn.Ops[0].Reg <> LTargetReg) or (LInsn.Ops[1].Kind <> okMem) then Exit;
    if LRelative then
    begin
      LSigned := (LInsn.Mnemonic = 'movsxd') and (LInsn.Ops[0].Bits = 64);
      if not LSigned and not ((LInsn.Mnemonic = 'mov') and (LInsn.Ops[0].Bits = 32)) then Exit;
    end
    else if (LInsn.Mnemonic <> 'mov') or (LInsn.Ops[0].Bits <> FBits) then Exit;
    LMem := LInsn.Ops[1];
  end
  else Exit;
  LIndex := LMem.Index;
  if (LIndex < 0) or (LIndex > 15) or (LIndex = RegEsp) or (LIndex = RegEbp) or (LMem.Scale <> LEntryBytes) or (LMem.Seg <> '') or
    ((LMem.MemBits <> 0) and (LMem.MemBits <> LEntryBytes * 8)) then Exit;
  if LMem.Base = RegRip then Exit;
  if LMem.Base < 0 then LTable := 0
  else if not ConstantRegister(LMem.Base, LLoad, 0, LTable) then Exit;
  if not AddDisplacement(LTable, LMem.Disp, LTable) or (LTable = 0) then Exit;
  LGuard := -1;
  for I := LLoad - 1 downto Max(1, AIndex - 24) do
    if IsCondJump(AInsns[I].Mnemonic) then
    begin
      if (AInsns[I].Mnemonic <> 'ja') and (AInsns[I].Mnemonic <> 'jae') and (AInsns[I].Mnemonic <> 'jnbe') and (AInsns[I].Mnemonic <> 'jnb') and (AInsns[I].Mnemonic <> 'jnc') then Exit;
      LCmp := AInsns[I - 1];
      if (LCmp.Mnemonic <> 'cmp') or (LCmp.Prefix <> '') or (LCmp.OpCount <> 2) or (LCmp.Ops[0].Kind <> okReg) or (LCmp.Ops[0].Reg <> LIndex) or
        (LCmp.Ops[1].Kind <> okImm) or (LCmp.Ops[1].Imm < 0) or (LCmp.Ops[1].Imm > 256) or (LCmp.Ops[0].Bits < 32) or (LCmp.Ops[0].Bits > FBits) then Exit;
      if (AInsns[I].OpCount <> 1) or (AInsns[I].Ops[0].Kind <> okRel) then Exit;
      LMaximum := UInt64(LCmp.Ops[1].Imm);
      if (AInsns[I].Mnemonic <> 'ja') and (AInsns[I].Mnemonic <> 'jnbe') then
      begin
        if LMaximum = 0 then Exit;
        Dec(LMaximum);
      end;
      if LMaximum > 255 then Exit;
      LGuard := I;
      Break;
    end;
  if LGuard < 0 then Exit;
  if LGuard - 1 < LRequired then LRequired := LGuard - 1;
  LZeroExtended := not FIs64 or (LCmp.Ops[0].Bits = 64);
  for I := LGuard + 1 to LLoad - 1 do
  begin
    InsnRegEffects(AInsns[I], FIs64, LReads, LWrites);
    if (LWrites and (Cardinal(1) shl LIndex)) = 0 then Continue;
    LSelfMove := (AInsns[I].Mnemonic = 'mov') and (AInsns[I].OpCount = 2) and (AInsns[I].Ops[0].Kind = okReg) and (AInsns[I].Ops[1].Kind = okReg) and
      (AInsns[I].Ops[0].Reg = LIndex) and (AInsns[I].Ops[1].Reg = LIndex) and (AInsns[I].Ops[0].Bits = 32) and (AInsns[I].Ops[1].Bits = 32);
    if not LSelfMove then Exit;
    LZeroExtended := True;
  end;
  if not LZeroExtended then
    for I := LGuard - 2 downto Max(0, AIndex - 32) do
    begin
      if IsCondJump(AInsns[I].Mnemonic) or (AInsns[I].Mnemonic = 'jmp') or (AInsns[I].Mnemonic = 'call') or (AInsns[I].Mnemonic = 'ret') then Break;
      InsnRegEffects(AInsns[I], FIs64, LReads, LWrites);
      if (LWrites and (Cardinal(1) shl LIndex)) = 0 then Continue;
      LZeroExtended := (AInsns[I].OpCount > 0) and (AInsns[I].Ops[0].Kind = okReg) and (AInsns[I].Ops[0].Reg = LIndex) and (AInsns[I].Ops[0].Bits = 32) and
        ((AInsns[I].Mnemonic = 'mov') or (AInsns[I].Mnemonic = 'movzx') or (AInsns[I].Mnemonic = 'movsx') or (AInsns[I].Mnemonic = 'lea') or (AInsns[I].Mnemonic = 'and') or
         (AInsns[I].Mnemonic = 'sub') or (AInsns[I].Mnemonic = 'add') or (AInsns[I].Mnemonic = 'xor') or (AInsns[I].Mnemonic = 'or'));
      if LZeroExtended and (I < LRequired) then LRequired := I;
      Break;
    end;
  if not LZeroExtended then Exit;
  for I := LRequired to AIndex - 1 do
  begin
    if (AInsns[I].Prefix <> '') or (AInsns[I].Mnemonic = 'call') or (AInsns[I].Mnemonic = 'ret') or (AInsns[I].Mnemonic = 'retn') or (AInsns[I].Mnemonic = 'jmp') or
      (Copy(AInsns[I].Mnemonic, 1, 4) = 'loop') or (Copy(AInsns[I].Mnemonic, 1, 3) = 'int') or (AInsns[I].Mnemonic = 'syscall') or (AInsns[I].Mnemonic = 'sysenter') then Exit;
    if (I <> LGuard) and IsCondJump(AInsns[I].Mnemonic) then Exit;
  end;
  for I := 0 to High(AInsns) do
    if ((AInsns[I].Mnemonic = 'jmp') or IsCondJump(AInsns[I].Mnemonic) or (Copy(AInsns[I].Mnemonic, 1, 4) = 'loop')) and (AInsns[I].OpCount = 1) and (AInsns[I].Ops[0].Kind = okRel) then
      if (AInsns[I].Ops[0].Target > AInsns[LRequired].Address) and (AInsns[I].Ops[0].Target <= AInsns[AIndex].Address) then Exit;
  LCount := Integer(LMaximum) + 1;
  if not FCtx.JumpTableEntries(LTable, LCount, LEntryBytes, LBase, LRelative, ATargets, LSigned) or (Length(ATargets) <> LCount) then
  begin
    ATargets := nil;
    Exit;
  end;
  for I := 0 to High(ATargets) do
  begin
    if (ATargets[I] > AInsns[LRequired].Address) and (ATargets[I] <= AInsns[AIndex].Address) then begin ATargets := nil; Exit; end;
    J := 0;
    while (J <= High(AInsns)) and (AInsns[J].Address <> ATargets[I]) do Inc(J);
    if J > High(AInsns) then begin ATargets := nil; Exit; end;
  end;
  FTableIndex[AIndex] := LIndex + 1;
  FTableLoad[AIndex] := LLoad;
  FTableRequired[AIndex] := LRequired;
  Result := True;
end;

function TLifter.JumpTableProofOf(const AIndex: Integer; out AFirst: Integer): Boolean;
begin
  AFirst := -1;
  Result := (AIndex >= 0) and (AIndex < Length(FTableIndex)) and (FTableIndex[AIndex] > 0);
  if Result then AFirst := FTableRequired[AIndex];
end;

procedure TLifter.ComputeEspDepth;
var
  LWork: TArray<Integer>;
  LDepthIn: TArray<Integer>;
  LDone: TArray<Boolean>;
  LCount, B, I, J, LDepth, LNext: Integer;
  LInsn: TAsmInsn;
  LKnown: Boolean;
begin
  SetLength(FEspDepth, Length(FCfg.Insns));
  for I := 0 to High(FEspDepth) do
    FEspDepth[I] := -1;
  FBodyDepth := -1;
  if (FCfg.HasFrame and not FIs64) or (FCfg.BlockCount = 0) then
    Exit;
  SetLength(LDepthIn, FCfg.BlockCount);
  SetLength(LDone, FCfg.BlockCount);
  for B := 0 to High(LDepthIn) do
    LDepthIn[B] := -1;
  LDepthIn[0] := 0;
  SetLength(LWork, 1);
  LWork[0] := 0;
  LCount := 1;
  while LCount > 0 do
  begin
    Dec(LCount);
    B := LWork[LCount];
    if LDone[B] then
      Continue;
    LDone[B] := True;
    LDepth := LDepthIn[B];
    LKnown := LDepth >= 0;
    for I := FCfg.Blocks[B].First to FCfg.Blocks[B].Last do
    begin
      LInsn := FCfg.Insns[I];
      if LKnown then
        FEspDepth[I] := LDepth;
      if LInsn.Prefix <> '' then
        Continue;
      if LInsn.Mnemonic = 'push' then
        Inc(LDepth, FBits div 8)
      else if LInsn.Mnemonic = 'pop' then
      begin
        if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Reg = RegEsp) then
          LKnown := False
        else
          Dec(LDepth, FBits div 8);
      end
      else if (LInsn.OpCount = 2) and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[0].Reg = RegEsp) and (LInsn.Ops[0].Bits = FBits) then
      begin
        if (LInsn.Mnemonic = 'sub') and (LInsn.Ops[1].Kind = okImm) then
          Inc(LDepth, Integer(LInsn.Ops[1].Imm))
        else if (LInsn.Mnemonic = 'add') and (LInsn.Ops[1].Kind = okImm) then
          Dec(LDepth, Integer(LInsn.Ops[1].Imm))
        else
          LKnown := False;
      end
      else if LInsn.Mnemonic = 'leave' then
        LKnown := False;
      if LDepth < 0 then
        LKnown := False;
    end;
    if not LKnown then
      LNext := -1
    else
      LNext := LDepth;
    if FIs64 then
      for I := FCfg.Blocks[B].First to FCfg.Blocks[B].Last do
        if FEspDepth[I] > FBodyDepth then
          FBodyDepth := FEspDepth[I];
    for J := 0 to High(FCfg.Blocks[B].Succ) do
      if (FCfg.Blocks[B].Succ[J] >= 0) and not LDone[FCfg.Blocks[B].Succ[J]] then
      begin
        if LDepthIn[FCfg.Blocks[B].Succ[J]] < 0 then
          LDepthIn[FCfg.Blocks[B].Succ[J]] := LNext;
        if LCount >= Length(LWork) then
          SetLength(LWork, LCount + 8);
        LWork[LCount] := FCfg.Blocks[B].Succ[J];
        Inc(LCount);
      end;
  end;
end;

function TLifter.SlotVarName(const AOp: TOperand): string;
var
  LOffset: Int64;
begin
  Result := '';
  if (AOp.Seg <> '') or (AOp.Index >= 0) or (AOp.Kind <> okMem) then
    Exit;
  if (AOp.Base = RegEsp) and FIs64 and FCfg.HasFrame then
    // x64 with a frame: the arguments of calls are stored to [rsp + $20 ...]; they are not variables
    Exit;
  if (AOp.Base = RegEbp) and FIs64 then
  begin
    // x64: [rbp + d] is a local when d is inside the frame; behind the frame and the saved registers come the return address (8), then the places where the caller has
    // room for the register parameters ($20 bytes: p1 .. p4) and the parameters on the stack (p5 ...)
    LOffset := AOp.Disp - FCfg.FrameSize - 8 * FCfg.SavedRegs;
    if LOffset >= 8 then
      Result := 'p' + IntToStr((LOffset - 8) div 8 + 1)
    else if AOp.Disp >= 0 then
      Result := 'loc_' + HexName(UInt64(AOp.Disp))
    else
      Result := 'var_' + HexName(UInt64(-AOp.Disp));
  end
  else if AOp.Base = RegEbp then
    Result := SlotName(AOp.Disp)
  else if (AOp.Base = RegEsp) and not FCfg.HasFrame then
  begin
    // without a frame pointer the slots are counted from the stack pointer as it was at the entry (0 is the return address, 4 the first parameter, below it the
    // locals and the saved registers), whatever was pushed since then
    if (not FIs64) and (FCurIndex >= 0) and (FCurIndex <= High(FEspDepth)) and (FEspDepth[FCurIndex] >= 0) then
    begin
      LOffset := AOp.Disp - FEspDepth[FCurIndex];
      if LOffset >= 4 then
        Exit('arg_' + HexName(UInt64(LOffset + 4)));
      if LOffset < 0 then
        Exit('var_' + HexName(UInt64(-LOffset)));
    end;
    Result := 'loc_' + HexName(UInt64(AOp.Disp - 4 * Length(FPending)));
  end;
end;

procedure TLifter.RecordStorageWidth(const AName: string; const AIndex, ABits: Integer);
var
  B, O, I: Integer;
  LTag: NativeInt;
begin
  if FGlobalFlow = nil then Exit;
  B := FGlobalFlow.MemoryStorageWidth(AIndex, O);
  LTag := 0;
  if (B = ABits) and (B in [8, 16, 32, 64]) then LTag := NativeInt(O + StackWindow) * 128 + B;
  I := FMemoryWidths.IndexOf(AName);
  if I < 0 then FMemoryWidths.AddObject(AName, TObject(LTag))
  else if NativeInt(FMemoryWidths.Objects[I]) <> LTag then FMemoryWidths.Objects[I] := nil;
end;

function TLifter.StorageBits(const AName: string): Integer;
var I: Integer;
begin
  Result := 0;
  if FArena.IsString(AName) then Exit;
  I := FMemoryWidths.IndexOf(AName);
  if I >= 0 then Result := Integer(NativeInt(FMemoryWidths.Objects[I]) mod 128);
end;

function TLifter.ArrayType(const AName: string): string;
begin
  Result := '';
  if FArrayTypes <> nil then Result := FArrayTypes.Values[AName];
end;

function TLifter.SlotRef(const AOp: TOperand; const ABits: Integer): TExpr;
var
  LName, LType: string;
  LVar, LIndex: TExpr;
  LDisp, LElement: Integer;
  LArray: TMemoryArrayEvidence;
begin
  Result := nil;
  if FIs64 and not FCfg.HasFrame and not FHaveSelf and (Length(FPending) = 0) and (FGlobalFlow <> nil) and
    (AOp.Kind = okMem) and (AOp.Base = RegEsp) and (AOp.Seg = '') and (FCurIndex >= 0) and (FCurIndex < Length(FCfg.Insns)) and
    (((FCfg.Insns[FCurIndex].Ops[0].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[0].Text)) or
      ((FCfg.Insns[FCurIndex].Ops[1].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[1].Text))) and
    FGlobalFlow.MemoryAggregateSlot(FCurIndex, LArray, LDisp, LElement) and (LArray.ElementBits = ABits) then
  begin
    LName := 'arr_' + HexName(UInt64(LDisp));
    case ABits of
      8: LType := 'Byte';
      16: LType := 'Word';
      32: LType := 'Cardinal';
      64: LType := 'UInt64';
    else Exit;
    end;
    if FArrayTypes = nil then FArrayTypes := TStringList.Create;
    FArrayTypes.Values[LName] := 'array[0..' + IntToStr(LArray.AccessedElements - 1) + '] of ' + LType;
    FVars.Add(LName);
    if LElement >= 0 then LIndex := FArena.Const_(LElement, 32)
    else LIndex := GetReg(AOp.Index, FBits, False);
    Exit(FArena.Index(FArena.Var_(LName), LIndex, ABits));
  end;
  LName := SlotVarName(AOp);
  if (LName = '') and FIs64 and not FCfg.HasFrame and not FHaveSelf and (Length(FPending) = 0) and
    (AOp.Kind = okMem) and (AOp.Base = RegEsp) and (AOp.Index >= 0) and (AOp.Seg = '') and (FGlobalFlow <> nil) and
    (FCurIndex >= 0) and (FCurIndex < Length(FCfg.Insns)) and
    (((FCfg.Insns[FCurIndex].Ops[0].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[0].Text)) or
      ((FCfg.Insns[FCurIndex].Ops[1].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[1].Text))) and
    FGlobalFlow.MemorySlotDisplacement(FCurIndex, ABits, LDisp) then LName := 'loc_' + HexName(UInt64(LDisp));
  if LName = '' then
    Exit;
  FVars.Add(LName);
  RecordStorageWidth(LName, FCurIndex, ABits);
  LVar := FArena.Var_(LName);
  if (ABits = 0) or (ABits = 32) or (ABits = FBits) then
  begin
    LVar.Bits := FBits;
    Exit(LVar);
  end;
  Result := FArena.Deref(FArena.Addr(LVar), ABits);
end;

function TLifter.CodeConst(const AValue: Int64): TExpr;
var
  LText: string;
  LInfo: TRoutineInfo;
begin
  // a value below 64 KB is no address in the image (an image does not load that low): 0, 1, 0x100 are numbers, even when a symbol table has a symbol there
  if (FCtx <> nil) and (AValue >= $10000) then
  begin
    FCtx.LastStringWide := False;
    if FCtx.StringAt(UInt64(AValue), LText) and AddRef(FStringRefs, LText) then
    begin
      if FCtx.LastStringWide and (FWideRefs.IndexOf(LText) < 0) then
        FWideRefs.Add(LText);
      Exit(FArena.Text_('''' + StringReplace(LText, '''', '''''', [rfReplaceAll]) + ''''));
    end;
    if FCtx.RoutineAt(UInt64(AValue), LInfo) and LInfo.Known and AddRef(FDataRefs, '@' + LInfo.Name) then
      Exit(FArena.Text_('@' + LInfo.Name));
    if FCtx.DataName(UInt64(AValue), LText) and AddRef(FDataRefs, LText) then
      Exit(FArena.Addr(FArena.Var_(LText)));
  end;
  Result := FArena.Const_(AValue, FBits);
end;

function TLifter.SlotAddress(const AOp: TOperand): UInt64;
begin
  if AOp.Base = RegRip then
    Result := UInt64(Int64(FNextAddress) + AOp.Disp)
  else
    Result := UInt64(AOp.Disp);
end;

function TLifter.MemAddress(const AOp: TOperand): TExpr;
var
  LResult, LIndex: TExpr;
begin
  LResult := nil;
  if AOp.Base = RegRip then
    LResult := FArena.Const_(Int64(FNextAddress) + AOp.Disp, FBits)
  else if AOp.Base >= 0 then
    LResult := GetReg(AOp.Base, FBits, False);
  if AOp.Index >= 0 then
  begin
    LIndex := GetReg(AOp.Index, FBits, False);
    if AOp.Scale > 1 then
      LIndex := FArena.Bin('*', LIndex, FArena.Const_(AOp.Scale, 32));
    if LResult = nil then
      LResult := LIndex
    else
      LResult := FArena.Bin('+', LResult, LIndex);
  end;
  if LResult = nil then
    Exit(FArena.Const_(AOp.Disp, FBits));
  if AOp.Base <> RegRip then
    LResult := AddConst(FArena, LResult, AOp.Disp);
  // an address of something that the context knows (a string, a global): said by name
  if (AOp.Base = RegRip) and (FCtx <> nil) then
    LResult := CodeConst(LResult.Value);
  Result := LResult;
end;

function TLifter.ReadMem(const AOp: TOperand; const ABits: Integer): TExpr;
var
  LBits, N: Integer;
  LAddress: TExpr;
  LName: string;
  LValue: UInt64;
begin
  LBits := AOp.MemBits;
  if LBits = 0 then
    LBits := ABits;
  if AOp.Seg <> '' then
    Exit(FArena.Text_(AOp.Seg + ':[' + ExprText(MemAddress(AOp)) + ']'));
  if (FGlobalFlow <> nil) and (FCurIndex >= 0) and (FCurIndex < Length(FCfg.Insns)) and
    (((FCfg.Insns[FCurIndex].Ops[1].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[1].Text)) or
    (((FCfg.Insns[FCurIndex].Mnemonic = 'cmp') or (FCfg.Insns[FCurIndex].Mnemonic = 'test')) and
      (FCfg.Insns[FCurIndex].Ops[0].Kind = okMem) and (AOp.Text = FCfg.Insns[FCurIndex].Ops[0].Text))) then
  begin
    if FGlobalFlow.MemoryConstant(FCurIndex, LBits, LValue) then Exit(FArena.Const_(Int64(LValue), LBits));
    if not FHaveSelf then
    begin
      Result := FlowMemoryConditional(FCurIndex, LBits);
      if Result <> nil then Exit;
    end;
    if FMemoryOrigins and (LBits = FBits) then
    begin
      N := FGlobalFlow.MemoryLoadVersion(FCurIndex);
      if FGlobalFlow.ValueOf(N, LValue) = fvOrigin then
      begin
        Result := FlowImmutable(N, 0);
        if Result <> nil then Exit;
      end;
    end;
  end;
  // a slot of the frame
  Result := SlotRef(AOp, LBits);
  if Result <> nil then
    Exit;
  // a field of Self that the RTTI names
  Result := SelfFieldRef(AOp, LBits);
  if Result <> nil then
    Exit;
  LAddress := MemAddress(AOp);
  // a global at a fixed address
  if (AOp.Base < 0) and (AOp.Index < 0) and (FCtx <> nil) and FCtx.DataName(UInt64(AOp.Disp), LName) and AddRef(FDataRefs, LName) then
  begin
    Result := FArena.Var_(LName);
    Result.Bits := LBits;
    Exit;
  end;
  Result := FArena.Deref(LAddress, LBits);
end;

function TLifter.ReadOperand(const AOp: TOperand; const ABits: Integer): TExpr;
begin
  case AOp.Kind of
    okReg: Result := GetReg(AOp.Reg, AOp.Bits, AOp.High8);
    okImm:
      begin
        // the address of something that the context knows, else a number (32 bit values from $80000000 are negative numbers, except for the logical instructions)
        Result := CodeConst(AOp.Imm);
        if Result.Kind = xConst then
        begin
          if (not FKeepUnsigned) and (not FIs64) and (AOp.Imm >= $80000000) and (AOp.Imm <= $FFFFFFFF) then
            Result := FArena.Const_(AOp.Imm - $100000000, ABits)
          else
            Result := FArena.Const_(AOp.Imm, ABits);
        end;
      end;
    okMem: Result := ReadMem(AOp, ABits);
    okRel: Result := CodeConst(Int64(AOp.Target));
  else
    Result := FArena.Text_('<' + AOp.Text + '>');
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// statements

procedure TLifter.Emit(const AStmt: TStmt);
begin
  // a variable that is assigned a string literal holds a string
  if (AStmt.Kind = sAssign) and (AStmt.Target <> nil) and (AStmt.Target.Kind = xVar) and (AStmt.Value <> nil) and (AStmt.Value.Kind = xText) and
    (Copy(AStmt.Value.Name, 1, 1) = '''') then
    FArena.MarkString(AStmt.Target.Name);
  AddStmt(FCurrentStmts, AStmt);
end;

// the variable that an argument names (the variable itself or its address)
// ACount variables of the same size that follow AFirst in memory: var_14 and the next higher address var_10; loc_30 and loc_38 (a slot is 4 or 8 bytes)
procedure TLifter.MarkStringRun(const AFirst: string; const ACount: Int64);
var
  LNumber: Int64;
  I: Integer;
  LStep: Integer;
begin
  LStep := FBits div 8;
  LNumber := StrToInt64Def('$' + Copy(AFirst, 5, MaxInt), -1);
  if (LNumber < 0) or (ACount < 1) or (ACount > 64) then
    Exit;
  FArena.MarkString(AFirst);
  for I := 1 to Integer(ACount) - 1 do
    if Copy(AFirst, 1, 4) = 'var_' then
    begin
      // below the frame pointer: the next variable is at the higher address
      if LNumber - I * LStep > 0 then
        FArena.MarkString('var_' + HexName(UInt64(LNumber - I * LStep)));
    end
    else if Copy(AFirst, 1, 4) = 'loc_' then
      FArena.MarkString('loc_' + HexName(UInt64(LNumber + I * LStep)));
end;

procedure TLifter.MarkStringArg(const AArg: TExpr);
begin
  if AArg = nil then
    Exit;
  if AArg.Kind = xVar then
    FArena.MarkString(AArg.Name)
  else if (AArg.Kind = xAddr) and (AArg.A.Kind = xVar) then
    FArena.MarkString(AArg.A.Name);
end;

procedure TLifter.EmitAsm(const AInsn: TAsmInsn; const AClobber: Boolean);
var
  S: TStmt;
  I: Integer;
begin
  S := FArena.Stmt(sAsm, AInsn.Address);
  S.Text := 'asm: ' + IntToHex(AInsn.Address, 8) + '  ' + AInsn.Text;
  if AClobber then
    for I := 0 to AInsn.OpCount - 1 do
      if AInsn.Ops[I].Kind = okMem then
      begin
        FlushVolatile(0);
        Break;
      end;
  Emit(S);
  if AClobber then
    for I := 0 to AInsn.OpCount - 1 do
      if AInsn.Ops[I].Kind = okReg then
        SetReg(AInsn.Ops[I].Reg, FBits, FArena.Text_('<' + RegName(AInsn.Ops[I].Reg, FBits) + ' undefined>'));
end;

// Gives a register that holds an order-sensitive value (a memory read, a call result) its own temporary, so that a store or a call after it cannot change what it means.
procedure TLifter.Materialize(const AReg: Integer);
var
  LName: string;
  LVar: TExpr;
begin
  LName := FArena.NewTemp;
  FVars.Add(LName);
  LVar := FArena.Var_(LName);
  Emit(FArena.Assign(LVar, FState[AReg]));
  FState[AReg] := LVar;
  FStateBits[AReg] := FStateBits[AReg];
end;

procedure TLifter.FlushVolatile(const AKeep: Cardinal);
var
  R: Integer;
  F: TCPUFlag;

  procedure Snapshot(const AExpr: TExpr);
  var
    G: TCPUFlag;
    I: Integer;
    LVar, LOriginal: TExpr;
  begin
    if (AExpr = nil) or not AExpr.Volatile then Exit;
    LOriginal := AExpr;
    LVar := SaveInTemp(LOriginal);
    for G := Low(TCPUFlag) to High(TCPUFlag) do
    begin
      if FFlags[G].A = LOriginal then FFlags[G].A := LVar;
      if FFlags[G].B = LOriginal then FFlags[G].B := LVar;
      if FFlags[G].Value = LOriginal then FFlags[G].Value := LVar;
    end;
    for I := 0 to 15 do
      if FState[I] = LOriginal then FState[I] := LVar;
    if FNegOld = LOriginal then FNegOld := LVar;
    if FNegResult = LOriginal then FNegResult := LVar;
  end;

begin
  for F := Low(TCPUFlag) to High(TCPUFlag) do
    if FFlags[F].Kind <> FlagNone then
    begin
      Snapshot(FFlags[F].A);
      Snapshot(FFlags[F].B);
      Snapshot(FFlags[F].Value);
    end;
  for R := 0 to 15 do
    if (R <> RegEsp) and (R <> RegEbp) and (FState[R] <> nil) and FState[R].Volatile and ((FLiveAfter[FRel] and (Cardinal(1) shl R)) <> 0) and
      ((AKeep and (Cardinal(1) shl R)) = 0) then
      Materialize(R);
end;

procedure TLifter.WriteOperand(const AInsn: TAsmInsn; const AOp: TOperand; const AValue: TExpr; const ABits: Integer);
var
  LName: string;
  LTarget: TExpr;
  LAddress: TExpr;
  LStored: TExpr;
begin
  case AOp.Kind of
    okReg: SetReg(AOp.Reg, AOp.Bits, AValue, AOp.High8);
    okMem:
      begin
        // x64: a store to [rsp + $20 + 8 n] sets up the n-th stack argument of the next call; [rsp .. rsp + $1f] is the area that the callee may use
        if FIs64 and FCfg.HasFrame and (AOp.Base = RegEsp) and (AOp.Index < 0) and (AOp.Seg = '') then
        begin
          if AOp.Disp >= $20 then
          begin
            if Length(FOutArgs) <= (AOp.Disp - $20) div 8 then
              SetLength(FOutArgs, (AOp.Disp - $20) div 8 + 1);
            FOutArgs[(AOp.Disp - $20) div 8] := AValue;
          end;
          Exit;
        end;
        if AOp.Seg <> '' then
        begin
          EmitAsm(AInsn, False);
          Exit;
        end;
        LTarget := SlotRef(AOp, IfBits(AOp.MemBits, ABits));
        if LTarget = nil then
          LTarget := SelfFieldRef(AOp, IfBits(AOp.MemBits, ABits));
        if LTarget <> nil then
          // a slot, or a field of Self
        else if (AOp.Base < 0) and (AOp.Index < 0) and (FCtx <> nil) and FCtx.DataName(UInt64(AOp.Disp), LName) then
          LTarget := FArena.Var_(LName)
        else
        begin
          LAddress := MemAddress(AOp);
          if AOp.MemBits > 0 then
            LTarget := FArena.Deref(LAddress, AOp.MemBits)
          else
            LTarget := FArena.Deref(LAddress, ABits);
        end;
        // what a register holds is read before the store; the others that depend on memory must be saved first
        FlushVolatile(0);
        // a byte or word store takes the low part: "x and $FF" is x
        LStored := AValue;
        if (LTarget.Kind = xDeref) and (LTarget.Bits = 8) and (LStored.Kind = xBin) and (LStored.Name = 'and') and IsConst(LStored.B) and (LStored.B.Value = $FF) then
          LStored := LStored.A
        else if (LTarget.Kind = xDeref) and (LTarget.Bits = 16) and (LStored.Kind = xBin) and (LStored.Name = 'and') and IsConst(LStored.B) and (LStored.B.Value = $FFFF) then
          LStored := LStored.A;
        // Self saved in a slot that is written once, at the start: the slot is Self from then on
        if FHaveSelf and (LTarget.Kind = xVar) and IsSelf(LStored) and FArena.IsStable(LTarget.Name) and (FSelfAliases.IndexOf(LTarget.Name) < 0) then
          FSelfAliases.Add(LTarget.Name);
        // the store of a value into its own slot (a parameter that is saved where it came from) changes nothing
        if not SameExpr(LTarget, LStored) and not ((LTarget.Kind = xDeref) and (LTarget.A.Kind = xAddr) and SameExpr(LTarget.A.A, LStored)) then
          Emit(FArena.Assign(LTarget, LStored, AInsn.Address));
      end;
  else
    EmitAsm(AInsn, False);
  end;
end;

procedure TLifter.ClearFlags;
begin
  FillChar(FFlags, SizeOf(FFlags), 0);
end;

procedure TLifter.SetFlag(const AFlag: TCPUFlag; const AKind: Integer; const A, B: TExpr; const ABits: Integer);
begin
  FFlags[AFlag].Kind := AKind;
  FFlags[AFlag].Bits := ABits;
  FFlags[AFlag].A := A;
  FFlags[AFlag].B := B;
  FFlags[AFlag].Value := nil;
  FFlags[AFlag].Inverted := False;
end;

procedure TLifter.SetFlags(const AKind: Integer; const A, B: TExpr; const ABits: Integer; const AValue: TExpr);
var
  F: TCPUFlag;
  LFlags: TCPUFlags;
begin
  ClearFlags;
  case AKind of
    FlagCmp: LFlags := [cfCarry, cfZero, cfSign, cfOverflow];
    FlagTest, FlagLogical, FlagAdd, FlagDec, FlagNeg, FlagAddCarry, FlagSubBorrow: LFlags := [cfCarry, cfZero, cfSign, cfOverflow];
    FlagResult: LFlags := [cfZero, cfSign];
    FlagZero: LFlags := [cfZero];
    FlagBt: LFlags := [cfCarry];
    FlagFloat: LFlags := [cfCarry, cfZero];
  else LFlags := [];
  end;
  if (AKind in [FlagCmp, FlagTest, FlagLogical, FlagResult, FlagAdd, FlagDec, FlagNeg, FlagAddCarry, FlagSubBorrow]) and
    ((ABits in [8, 16, 32, 64]) or ((AKind in [FlagLogical, FlagResult]) and IsConst(A))) and
    PureExpr(A) and PureExpr(B) and PureExpr(AValue) then Include(LFlags, cfParity);
  for F := Low(TCPUFlag) to High(TCPUFlag) do
    if F in LFlags then
    begin
      SetFlag(F, AKind, A, B, ABits);
      FFlags[F].Value := AValue;
    end;
end;

procedure TLifter.SetShiftFlags(const AMn: string; const AOriginal, AValue: TExpr; const ABits, ACount: Integer; const AFolded: Boolean);
var
  LIndex: Integer;
  LSignMask: TExpr;
begin
  if AFolded then SetFlags(FlagResult, AValue, nil)
  else SetFlags(FlagResult, AValue, nil, ABits);
  if not PureExpr(AOriginal) or not PureExpr(AValue) then Exit;
  if (ACount < ABits) or (AMn = 'sar') then
  begin
    if (AMn = 'shl') or (AMn = 'sal') then LIndex := ABits - ACount
    else if ACount >= ABits then LIndex := ABits - 1
    else LIndex := ACount - 1;
    SetFlag(cfCarry, FlagBt, AOriginal, FArena.Const_(Int64(UInt64(1) shl LIndex), 64));
  end;
  if ACount = 1 then
  begin
    LSignMask := FArena.Const_(Int64(UInt64(1) shl (ABits - 1)), 64);
    if (AMn = 'shl') or (AMn = 'sal') then
      SetFlag(cfOverflow, FlagBt, FArena.Bin('xor', AOriginal, AValue), LSignMask)
    else if AMn = 'shr' then SetFlag(cfOverflow, FlagBt, AOriginal, LSignMask)
    else SetFlag(cfOverflow, FlagConstant, FArena.Const_(0, 32), nil);
  end;
end;

// The condition of jcc / setcc / cmovcc from what set the flags. AOk is False when the flags do not allow it.
function TLifter.ConditionFromSource(const ASource: TFlagSource; const ACode: string; out AOk: Boolean): TExpr;
var
  LOp: string;
  LUnsigned: Boolean;
  LZero, LValue: TExpr;
begin
  AOk := False;
  Result := nil;
  LZero := FArena.Const_(0, 32);
  if ASource.Kind = FlagNone then
    Exit;
  if (ASource.Kind in [FlagTest, FlagLogical]) and ((ACode = 'o') or (ACode = 'no')) then
  begin
    if ACode = 'o' then Result := FArena.Bin('<>', LZero, LZero)
    else Result := FArena.Bin('=', LZero, LZero);
    AOk := True;
    Exit;
  end;
  LUnsigned := False;
  LOp := '';
  if ACode = 'e' then LOp := '='
  else if ACode = 'ne' then LOp := '<>'
  else if ACode = 'l' then LOp := '<'
  else if ACode = 'ge' then LOp := '>='
  else if ACode = 'le' then LOp := '<='
  else if ACode = 'g' then LOp := '>'
  else if ACode = 'b' then begin LOp := '<'; LUnsigned := True; end
  else if ACode = 'ae' then begin LOp := '>='; LUnsigned := True; end
  else if ACode = 'be' then begin LOp := '<='; LUnsigned := True; end
  else if ACode = 'a' then begin LOp := '>'; LUnsigned := True; end
  else if ACode = 's' then begin LOp := '<'; end
  else if ACode = 'ns' then begin LOp := '>='; end;
  if LOp = '' then
    Exit;
  case ASource.Kind of
    FlagZero:
      begin
        if (ACode = 'e') or (ACode = 'ne') then
        begin
          Result := FArena.Bin(LOp, ASource.A, LZero);
          AOk := True;
        end;
      end;
    FlagBt:
      begin
        // the carry is the bit: below means set, above or equal means clear
        if (ACode = 'b') or (ACode = 'ae') then
        begin
          if ACode = 'b' then
            Result := FArena.Bin('<>', FArena.Bin('and', ASource.A, ASource.B), LZero)
          else
            Result := FArena.Bin('=', FArena.Bin('and', ASource.A, ASource.B), LZero);
          AOk := True;
        end;
      end;
    FlagFloat:
      begin
        // after the comparison of two floats and sahf: below is "st0 < the other", equal is "=", above is ">"; the signed conditions mean nothing here
        if (ACode = 'b') or (ACode = 'be') or (ACode = 'a') or (ACode = 'ae') or (ACode = 'e') or (ACode = 'ne') then
        begin
          Result := FArena.Bin(LOp, ASource.A, ASource.B);
          Result.Unsigned := False;
          AOk := True;
        end;
      end;
    FlagCmp:
      begin
        // after cmp a, b every condition is a comparison; s / ns need the sign of the difference
        if (ACode = 's') or (ACode = 'ns') then
          Result := FArena.Bin(LOp, FArena.Bin('-', ASource.A, ASource.B), LZero)
        else
        begin
          Result := FArena.Bin(LOp, ASource.A, ASource.B);
          Result.Unsigned := LUnsigned;
          if LUnsigned and (ASource.Bits in [8, 16, 64]) then
            Result.Bits := ASource.Bits
          else if not LUnsigned and ((ACode = 'l') or (ACode = 'le') or (ACode = 'g') or (ACode = 'ge')) and
            (ASource.Bits in [8, 16, 32, 64]) then
            Result.Bits := ASource.Bits;
        end;
        AOk := True;
      end;
    FlagTest, FlagLogical:
      begin
        // test a, b: the flags of a and b; with a = b a comparison with zero
        if (ASource.Kind = FlagLogical) or SameExpr(ASource.A, ASource.B) then
          Result := FArena.Bin(LOp, ASource.A, LZero)
        else
          Result := FArena.Bin(LOp, FArena.Bin('and', ASource.A, ASource.B), LZero);
        if LUnsigned then
        begin
          // unsigned conditions after test: carry is 0, so "below" never, "above or equal" always, "be" is zero, "a" is not zero
          if ACode = 'b' then begin Result := FArena.Const_(0, 32); Result := FArena.Bin('<>', Result, Result); end
          else if ACode = 'be' then Result := FArena.Bin('=', Result.A, Result.B)
          else if ACode = 'a' then Result := FArena.Bin('<>', Result.A, Result.B)
          else if ACode = 'ae' then Result := FArena.Bin('=', FArena.Const_(0, 32), FArena.Const_(0, 32));
        end;
        AOk := True;
      end;
    FlagResult, FlagAdd, FlagDec, FlagNeg, FlagAddCarry, FlagSubBorrow:
      begin
        // the result of an arithmetic instruction against zero: the zero and the sign flag; the other flags need the operands
        if (ACode = 'e') or (ACode = 'ne') or (ACode = 's') or (ACode = 'ns') then
        begin
          if ASource.Kind = FlagResult then LValue := ASource.A
          else LValue := ASource.Value;
          Result := FArena.Bin(LOp, LValue, LZero);
          AOk := True;
        end;
      end;
  end;
  // SF is the high bit of the result at the instruction's operand width,
  // not the sign of the (possibly widened) symbolic expression.
  if AOk and ((ACode = 's') or (ACode = 'ns')) and
    (ASource.Kind in [FlagCmp, FlagTest, FlagResult, FlagLogical, FlagAdd, FlagDec, FlagNeg, FlagAddCarry, FlagSubBorrow]) and
    (ASource.Bits in [8, 16, 32, 64]) then
    Result.Bits := ASource.Bits;
  if AOk and (ASource.Bits in [8, 16, 32, 64]) and
    (((ASource.Kind in [FlagCmp, FlagTest, FlagResult, FlagZero, FlagLogical, FlagAdd, FlagDec, FlagNeg, FlagAddCarry, FlagSubBorrow]) and ((ACode = 'e') or (ACode = 'ne'))) or
    ((ASource.Kind in [FlagTest, FlagLogical]) and ((ACode = 'be') or (ACode = 'a')))) then
    Result.Bits := ASource.Bits;
  if AOk and (ASource.Kind in [FlagTest, FlagLogical]) and (ASource.Bits in [8, 16, 32, 64]) and
    ((ACode = 'l') or (ACode = 'ge') or (ACode = 'le') or (ACode = 'g')) then
    Result.Bits := ASource.Bits;
  if AOk then Result := NormalizeCondition(FArena, Result);
end;

function TLifter.FlagPredicate(const AFlag: TCPUFlag): TExpr;
var
  LSource: TFlagSource;
  LCode: string;
  LOk: Boolean;
  LResult, LLeft, LRight, LZero: TExpr;
begin
  Result := nil;
  LSource := FFlags[AFlag];
  if LSource.Kind = FlagNone then Exit;
  LZero := FArena.Const_(0, 32);
  if LSource.Kind = FlagConstant then
  begin
    if LSource.A.Value <> 0 then Result := FArena.Bin('=', LZero, LZero)
    else Result := FArena.Bin('<>', LZero, LZero);
  end
  else if LSource.Kind = FlagBt then Result := ConditionFromSource(LSource, 'b', LOk)
  else if LSource.Kind = FlagZero then Result := ConditionFromSource(LSource, 'e', LOk)
  else
  begin
    case AFlag of
      cfCarry: LCode := 'b';
      cfZero: LCode := 'e';
      cfSign: LCode := 's';
      cfOverflow: LCode := 'o';
    else LCode := 'p';
    end;
    Result := ConditionFromSource(LSource, LCode, LOk);
    if not LOk then
    begin
      Result := nil;
      if not PureExpr(LSource.A) or not PureExpr(LSource.B) or not PureExpr(LSource.Value) then Exit;
      if LSource.Kind = FlagCmp then LResult := FArena.Bin('-', LSource.A, LSource.B)
      else if LSource.Kind = FlagTest then LResult := FArena.Bin('and', LSource.A, LSource.B)
      else if LSource.Kind in [FlagLogical, FlagResult] then LResult := LSource.A
      else LResult := LSource.Value;
      if AFlag = cfParity then
      begin
        if LResult = nil then Exit;
        LLeft := FArena.Call('PopCount', [FArena.Bin('and', LResult, FArena.Const_($FF, 32))]);
        LLeft.Volatile := False;
        LLeft.SideEffect := False;
        Result := FArena.Bin('=', FArena.Bin('and', LLeft, FArena.Const_(1, 32)), LZero);
      end
      else if AFlag = cfCarry then
      begin
        if LSource.Kind = FlagAdd then
        begin
          Result := FArena.Bin('<', LResult, LSource.A);
          Result.Unsigned := True;
          if LSource.Bits <> 32 then Result.Bits := LSource.Bits;
        end
        else if LSource.Kind = FlagNeg then
        begin
          Result := FArena.Bin('<>', LSource.A, LZero);
          Result.Bits := LSource.Bits;
        end
        else if LSource.Kind in [FlagAddCarry, FlagSubBorrow] then
        begin
          if LSource.Kind = FlagAddCarry then
          begin
            LLeft := LSource.A;
            LRight := FArena.Un('not', LResult);
          end
          else
          begin
            LLeft := FArena.Un('not', LSource.A);
            LRight := LResult;
          end;
          Result := FArena.Bin('<', FArena.Bin('or', FArena.Bin('and', LLeft, LSource.B),
            FArena.Bin('and', FArena.Bin('or', LLeft, LSource.B), LRight)), LZero);
          Result.Bits := LSource.Bits;
        end;
      end
      else if (AFlag = cfOverflow) and (LSource.Bits in [8, 16, 32, 64]) then
      begin
        if LSource.Kind = FlagNeg then
          Result := FArena.Bin('=', LSource.A, FArena.Const_(Int64(UInt64(1) shl (LSource.Bits - 1)), 64))
        else if LSource.Kind in [FlagAdd, FlagDec, FlagCmp, FlagAddCarry, FlagSubBorrow] then
        begin
          if LSource.Kind in [FlagAdd, FlagAddCarry] then LLeft := FArena.Bin('xor', LSource.B, LResult)
          else LLeft := FArena.Bin('xor', LSource.A, LSource.B);
          LRight := FArena.Bin('xor', LSource.A, LResult);
          Result := FArena.Bin('<', FArena.Bin('and', LLeft, LRight), LZero);
        end;
        if Result <> nil then Result.Bits := LSource.Bits;
      end;
    end;
  end;
  if (Result <> nil) and LSource.Inverted then Result := NegateCondition(FArena, Result);
end;

function TLifter.ConditionOf(const ACode: string; out AOk: Boolean): TExpr;
var
  F, LFirst: TCPUFlag;
  LNeeded: TCPUFlags;
  LSource, LOther: TFlagSource;
  LSame, LNegate: Boolean;
  LA, LB, LC: TExpr;
begin
  Result := nil;
  AOk := False;
  if (ACode = 'e') or (ACode = 'ne') then LNeeded := [cfZero]
  else if (ACode = 's') or (ACode = 'ns') then LNeeded := [cfSign]
  else if (ACode = 'b') or (ACode = 'ae') then LNeeded := [cfCarry]
  else if (ACode = 'be') or (ACode = 'a') then LNeeded := [cfCarry, cfZero]
  else if (ACode = 'l') or (ACode = 'ge') then LNeeded := [cfSign, cfOverflow]
  else if (ACode = 'le') or (ACode = 'g') then LNeeded := [cfSign, cfOverflow, cfZero]
  else if (ACode = 'o') or (ACode = 'no') then LNeeded := [cfOverflow]
  else if (ACode = 'p') or (ACode = 'np') then LNeeded := [cfParity]
  else Exit;
  LSame := True;
  LFirst := Low(TCPUFlag);
  for F := Low(TCPUFlag) to High(TCPUFlag) do
    if F in LNeeded then
    begin
      LFirst := F;
      Break;
    end;
  LSource := FFlags[LFirst];
  for F := Low(TCPUFlag) to High(TCPUFlag) do
    if F in LNeeded then
    begin
      LOther := FFlags[F];
      if LOther.Kind = FlagNone then Exit;
      LSame := LSame and not LOther.Inverted and (LOther.Kind = LSource.Kind) and (LOther.Bits = LSource.Bits) and
        (LOther.A = LSource.A) and (LOther.B = LSource.B) and (LOther.Value = LSource.Value);
    end;
  if LSame and (LSource.Kind <> FlagConstant) and ((LSource.Kind <> FlagBt) or (LNeeded = [cfCarry])) then
  begin
    Result := ConditionFromSource(LSource, ACode, AOk);
    if AOk then Exit;
  end;
  if not LSame then
    for F := Low(TCPUFlag) to High(TCPUFlag) do
      if F in LNeeded then
        if (FFlags[F].Kind = FlagFloat) or ((FFlags[F].Kind = FlagCmp) and (FFlags[F].Bits = 0)) then Exit;
  if (LNeeded = [cfCarry, cfZero]) then
  begin
    LA := FlagPredicate(cfCarry);
    LB := FlagPredicate(cfZero);
    if (LA <> nil) and (LB <> nil) and PureExpr(LA) and PureExpr(LB) then Result := FArena.Bin('or', LA, LB);
  end
  else if cfSign in LNeeded then
  begin
    if cfOverflow in LNeeded then
    begin
      LA := FlagPredicate(cfSign);
      LB := FlagPredicate(cfOverflow);
      if (LA <> nil) and (LB <> nil) and PureExpr(LA) and PureExpr(LB) then
      begin
        Result := FArena.Bin('<>', LA, LB);
        if cfZero in LNeeded then
        begin
          LC := FlagPredicate(cfZero);
          if (LC <> nil) and PureExpr(LC) then Result := FArena.Bin('or', Result, LC)
          else Result := nil;
        end;
      end;
    end
    else Result := FlagPredicate(cfSign);
  end
  else Result := FlagPredicate(LFirst);
  AOk := Result <> nil;
  if AOk then
  begin
    LNegate := (ACode = 'ne') or (ACode = 'ns') or (ACode = 'ae') or (ACode = 'a') or (ACode = 'ge') or (ACode = 'g') or (ACode = 'no') or (ACode = 'np');
    if LNegate then Result := NegateCondition(FArena, Result);
    Result := NormalizeCondition(FArena, Result);
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// calls

procedure TLifter.Enrich(var AInfo: TRoutineInfo; out AKnown: TKnownRoutine; out AHave: Boolean);
begin
  AHave := AInfo.Known and LookupKnown(AInfo.Name, AKnown);
  if AHave then
  begin
    AInfo.ParamCount := AKnown.Params;
    if AKnown.StringResult then
      Inc(AInfo.ParamCount);
    if AInfo.Conv = ccUnknown then
      if FIs64 then AInfo.Conv := ccWin64 else AInfo.Conv := ccRegister;
  end;
end;

function TLifter.ExceptionNameOf(const AInsn: TAsmInsn): string;
var LInfo: TRoutineInfo; LTarget: UInt64;
begin
  Result := '';
  if (FCtx = nil) or (AInsn.OpCount <> 1) then Exit;
  if AInsn.Ops[0].Kind = okRel then LTarget := AInsn.Ops[0].Target
  else if (AInsn.Ops[0].Kind = okMem) and (AInsn.Ops[0].Base < 0) and (AInsn.Ops[0].Index < 0) then
  begin
    if AInsn.Ops[0].Base = RegRip then LTarget := UInt64(Int64(AInsn.Address) + AInsn.Size + AInsn.Ops[0].Disp)
    else LTarget := UInt64(AInsn.Ops[0].Disp);
    if FCtx.DataName(LTarget, Result) then Exit;
  end
  else Exit;
  if FCtx.RoutineAt(LTarget, LInfo) and LInfo.Known then Result := LInfo.Name;
end;

function TLifter.CallReadsMask(const AInsn: TAsmInsn; out AMask: Cardinal): Boolean;
var
  LInfo: TRoutineInfo;
  LKnown: TKnownRoutine;
  LHave, LDirect: Boolean;
  LCount, I: Integer;
  LTarget: UInt64;
  LSummary: TFlowCallSummary;
  LConv: TCallConv;
begin
  AMask := 0;
  Result := False;
  if (FCtx = nil) or (AInsn.OpCount <> 1) then Exit;
  LDirect := AInsn.Ops[0].Kind = okRel;
  if LDirect then LTarget := AInsn.Ops[0].Target
  else if (AInsn.Ops[0].Kind = okMem) and (AInsn.Ops[0].Base < 0) and (AInsn.Ops[0].Index < 0) then
  begin
    if AInsn.Ops[0].Base = RegRip then LTarget := UInt64(Int64(AInsn.Address) + AInsn.Size + AInsn.Ops[0].Disp)
    else LTarget := UInt64(AInsn.Ops[0].Disp);
  end
  else Exit;
  LInfo := Default(TRoutineInfo);
  LInfo.ParamCount := -1;
  LHave := False;
  if FCtx.RoutineAt(LTarget, LInfo) and LInfo.Known then
  begin
    if LDirect then Enrich(LInfo, LKnown, LHave);
    if LInfo.ParamCount >= 0 then
    begin
      if (LInfo.Conv = ccRegister) or (FIs64 and (LInfo.Conv = ccWin64) and (LInfo.ParamCount <= 128)) then
      begin
        LCount := Min(LInfo.ParamCount, Length(FArgRegs));
        for I := 0 to LCount - 1 do AMask := AMask or (Cardinal(1) shl FArgRegs[I]);
        Exit(True);
      end;
      if LInfo.Conv in [ccStdcall, ccCdecl, ccPascal] then Exit(True);
    end;
    if not LDirect and (LInfo.Conv in [ccStdcall, ccCdecl]) then Exit(True);
  end;
  if not LDirect then Exit;
  LConv := LInfo.Conv;
  if LConv = ccUnknown then LConv := FCtx.CallConvOf(LTarget);
  if FCtx.ScalarCallAt(LTarget, FIs64, LSummary) then
  begin
    AMask := LSummary.InputMask and $FFCF;
    if LConv in [ccUnknown, ccRegister, ccWin64, ccGo] then
      for I := 0 to High(FArgRegs) do
        if (LSummary.InputMask and (Cardinal(1) shl FArgRegs[I])) <> 0 then
          for LCount := 0 to I do AMask := AMask or (Cardinal(1) shl FArgRegs[LCount]);
  end;
end;

function TLifter.HandleHelper(const AName: string; const AArgs: TArray<TExpr>; const AAddress: UInt64; out AHandled: Boolean): TStmt;
var
  LKey: string;
  LDest: TExpr;
begin
  Result := nil;
  AHandled := False;
  LKey := HelperKey(AName);
  if LKey = '' then
    Exit;
  if ((LKey = 'IntfCopy') or (LKey = 'IntfClear') or (LKey = 'IntfCast')) and
    (((LKey = 'IntfClear') and (Length(AArgs) = 1)) or ((LKey = 'IntfCopy') and (Length(AArgs) = 2)) or ((LKey = 'IntfCast') and (Length(AArgs) = 3))) then
  begin
    if AArgs[0].Kind = xAddr then LDest := AArgs[0].A else LDest := FArena.Deref(AArgs[0], FBits);
    if LDest.Kind = xVar then FArena.MarkInterface(LDest.Name);
    if (Length(AArgs) >= 2) and (AArgs[1].Kind = xVar) then FArena.MarkInterface(AArgs[1].Name);
    if LKey = 'IntfClear' then Result := FArena.Assign(LDest, FArena.Text_('nil'), AAddress)
    else if LKey = 'IntfCopy' then Result := FArena.Assign(LDest, AArgs[1], AAddress)
    else Result := FArena.Assign(LDest, FArena.Call('InterfaceCast', [AArgs[1], AArgs[2]]), AAddress);
    AHandled := True;
    Exit;
  end;
  if ((LKey = 'IntfAddRef') or (LKey = 'IntfRelease')) and (Length(AArgs) = 1) then
  begin
    if AArgs[0].Kind = xVar then FArena.MarkInterface(AArgs[0].Name);
    Result := FArena.Stmt(sCall, AAddress);
    if LKey = 'IntfAddRef' then Result.Value := FArena.CallOn(AArgs[0], '_AddRef', nil)
    else Result.Value := FArena.CallOn(AArgs[0], '_Release', nil);
    AHandled := True;
    Exit;
  end;
  if ((LKey = 'LStrAddRef') or (LKey = 'UStrAddRef')) and (Length(AArgs) = 1) then
  begin
    MarkStringArg(AArgs[0]);
    Result := FArena.Stmt(sCall, AAddress);
    Result.Value := FArena.Call('_' + LKey, AArgs);
    AHandled := True;
    Exit;
  end;
  // string assignment and clearing: the destination is the address of a variable
  if ((LKey = 'LStrAsg') or (LKey = 'UStrAsg') or (LKey = 'LStrLAsg') or (LKey = 'UStrLAsg') or (LKey = 'WStrAsg') or (LKey = 'WStrLAsg')) and (Length(AArgs) >= 2) then
  begin
    if AArgs[0].Kind = xAddr then
      LDest := AArgs[0].A
    else
      LDest := FArena.Deref(AArgs[0], FBits);
    Result := FArena.Assign(LDest, AArgs[1], AAddress);
    AHandled := True;
    Exit;
  end;
  if ((LKey = 'LStrClr') or (LKey = 'UStrClr') or (LKey = 'WStrClr')) and (Length(AArgs) >= 1) then
  begin
    if AArgs[0].Kind = xAddr then
      LDest := AArgs[0].A
    else
      LDest := FArena.Deref(AArgs[0], FBits);
    Result := FArena.Assign(LDest, FArena.Text_(''''''), AAddress);
    AHandled := True;
    Exit;
  end;
  if ((LKey = 'LStrCat') or (LKey = 'UStrCat') or (LKey = 'WStrCat')) and (Length(AArgs) >= 2) then
  begin
    if AArgs[0].Kind = xAddr then
      LDest := AArgs[0].A
    else
      LDest := FArena.Deref(AArgs[0], FBits);
    Result := FArena.Assign(LDest, FArena.Bin('+', LDest, AArgs[1]), AAddress);
    AHandled := True;
    Exit;
  end;
  if ((LKey = 'LStrCat3') or (LKey = 'UStrCat3') or (LKey = 'WStrCat3')) and (Length(AArgs) >= 3) then
  begin
    if AArgs[0].Kind = xAddr then
      LDest := AArgs[0].A
    else
      LDest := FArena.Deref(AArgs[0], FBits);
    Result := FArena.Assign(LDest, FArena.Bin('+', AArgs[1], AArgs[2]), AAddress);
    AHandled := True;
    Exit;
  end;
end;

// Is the value of the expression always 0 or 1 (a comparison, a flag, such a value masked or combined with 0 and 1)? Programs that are obfuscated build the target of a call
// as a routine start plus such a value: the 1 would land one byte inside the routine, so the call is a call of the routine.
function IsZeroOrOne(const AExpr: TExpr; const ADepth: Integer): Boolean;
begin
  Result := False;
  if (AExpr = nil) or (ADepth > 8) then
    Exit;
  case AExpr.Kind of
    xConst:
      Result := (AExpr.Value = 0) or (AExpr.Value = 1);
    xBin:
      if (AExpr.Name = '=') or (AExpr.Name = '<>') or (AExpr.Name = '<') or (AExpr.Name = '<=') or (AExpr.Name = '>') or (AExpr.Name = '>=') then
        Result := True
      else if AExpr.Name = 'and' then
        Result := IsZeroOrOne(AExpr.A, ADepth + 1) or IsZeroOrOne(AExpr.B, ADepth + 1)
      else if (AExpr.Name = 'or') or (AExpr.Name = 'xor') then
        Result := IsZeroOrOne(AExpr.A, ADepth + 1) and IsZeroOrOne(AExpr.B, ADepth + 1);
    xCall:
      if (AExpr.Name = 'IfThen') and (Length(AExpr.Args) = 3) then
        Result := IsZeroOrOne(AExpr.Args[1], ADepth + 1) and IsZeroOrOne(AExpr.Args[2], ADepth + 1)
      else if (Length(AExpr.Args) = 1) and ((AExpr.Name = 'Ord') or (AExpr.Name = 'Byte') or (AExpr.Name = 'Boolean') or (AExpr.Name = 'Word') or (AExpr.Name = 'Cardinal') or
        (AExpr.Name = 'Integer') or (AExpr.Name = 'UInt64') or (AExpr.Name = 'Int64')) then
        Result := IsZeroOrOne(AExpr.Args[0], ADepth + 1);
  end;
end;

// A call target of the form  constant + (a value that is 0 or 1)  with a constant that looks like a routine start (aligned to 16 bytes, not small): the routine is the constant.
function FlagSumTarget(const AExpr: TExpr; out ATarget: UInt64): Boolean;
begin
  Result := False;
  ATarget := 0;
  if (AExpr = nil) or (AExpr.Kind <> xBin) or (AExpr.Name <> '+') or (AExpr.A = nil) or (AExpr.B = nil) then
    Exit;
  if (AExpr.A.Kind = xConst) and IsZeroOrOne(AExpr.B, 0) then
    ATarget := UInt64(AExpr.A.Value)
  else if (AExpr.B.Kind = xConst) and IsZeroOrOne(AExpr.A, 0) then
    ATarget := UInt64(AExpr.B.Value)
  else
    Exit;
  Result := (ATarget >= $10000) and ((ATarget and 15) = 0);
  if not Result then
    ATarget := 0;
end;

// The same for a call through an import slot:  (a value that is 0 or 1) + the other part; AOther is the part that is no flag (the caller reads the name of the slot from its text).
function FlagSumOther(const AExpr: TExpr; out AOther: TExpr): Boolean;
begin
  Result := False;
  AOther := nil;
  if (AExpr = nil) or (AExpr.Kind <> xBin) or (AExpr.Name <> '+') or (AExpr.A = nil) or (AExpr.B = nil) then
    Exit;
  if IsZeroOrOne(AExpr.B, 0) and not IsZeroOrOne(AExpr.A, 0) then
    AOther := AExpr.A
  else if IsZeroOrOne(AExpr.A, 0) and not IsZeroOrOne(AExpr.B, 0) then
    AOther := AExpr.B
  else
    Exit;
  Result := AOther.Kind <> xConst;
end;

// 'PInt64(@kernel32.X)^' or 'PInt64(_kernel32.X)^' (a load from an import slot as the lifter writes it): the name of the import, else ''
function ImportNameOfSlotText(const AText: string): string;
var
  LInner: string;
begin
  Result := '';
  if (Copy(AText, 1, 7) <> 'PInt64(') or (Copy(AText, Length(AText) - 1, 2) <> ')^') then
    Exit;
  LInner := Copy(AText, 8, Length(AText) - 9);
  if (LInner <> '') and ((LInner[1] = '@') or (LInner[1] = '_')) then
    Delete(LInner, 1, 1);
  if (Pos('.', LInner) > 1) and (Pos('$', LInner) = 0) and (Pos(' ', LInner) = 0) and (Pos('(', LInner) = 0) and (Pos(')', LInner) = 0) then
    Result := LInner;
end;

procedure TLifter.LiftCall(const AIndex: Integer);
var
  LResolved: UInt64;
  LSlotName: string;
  LKbName: string;
  LSlotAddr: TExpr;
  LRegExpr: TExpr;
  LInsn: TAsmInsn;
  LInfo: TRoutineInfo;
  LName, LKey: string;
  LArgs: TArray<TExpr>;
  LObj: TExpr;
  LIsVirtual, LIsInterface, LHaveInfo, LHandled, LIsHelperFlags: Boolean;
  LRegArgs, I, J, LHigh, LStackCount, LPopped: Integer;
  LFresh, LKeep: Cardinal;
  LCall, LResultVar: TExpr;
  LStmt: TStmt;
  LSlot: Int64;
  LRegCount: Integer;
  LArgStack: TArray<TExpr>;
  LKnown: TKnownRoutine;
  LHaveKnown, LNoResult, LExactWin64: Boolean;
  LScalarResult: UInt64;
  LFlag: TCPUFlag;
  LDest, LReceiver: TExpr;
  LFloat: TExpr;
  LFpuHandled: Boolean;
  LConvAssumed: TCallConv;
begin
  LReceiver := nil;
  LHaveKnown := False;
  LNoResult := False;
  LDest := nil;
  LInsn := FCfg.Insns[AIndex];
  LInfo := Default(TRoutineInfo);
  LInfo.ParamCount := -1;
  LInfo.Returns := -1;
  LHaveInfo := False;
  LIsVirtual := False;
  LIsInterface := False;
  LObj := nil;
  LName := '';
  LSlot := 0;
  LResolved := 0;
  LSlotName := '';
  if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okRel) then
  begin
    if (FCtx <> nil) and FCtx.RoutineAt(LInsn.Ops[0].Target, LInfo) and LInfo.Known then
    begin
      LHaveInfo := True;
      LName := LInfo.Name;
      Enrich(LInfo, LKnown, LHaveKnown);
    end
    else
    begin
      LName := 'Sub_' + IntToHex(LInsn.Ops[0].Target, 8);
      if (FCtx <> nil) and FCtx.KbNameAt(LInsn.Ops[0].Target, LKbName) then LName := LName + ' {kb: ' + StringReplace(StringReplace(LKbName, '{', '(', [rfReplaceAll]), '}', ')', [rfReplaceAll]) + '}';
    end;
  end
  else if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okMem) then
  begin
    if (LInsn.Ops[0].Base < 0) and (LInsn.Ops[0].Index < 0) then
    begin
      // through a slot at a fixed address (an import)
      if (FCtx <> nil) and FCtx.RoutineAt(SlotAddress(LInsn.Ops[0]), LInfo) and LInfo.Known then
      begin
        LHaveInfo := True;
        LName := LInfo.Name;
      end
      else if (FCtx <> nil) and FCtx.DataName(SlotAddress(LInsn.Ops[0]), LName) then
        LName := LName
      else
        LName := 'Call_' + IntToHex(SlotAddress(LInsn.Ops[0]), 8);
    end
    else if (LInsn.Ops[0].Base >= 0) and (LInsn.Ops[0].Index < 0) and (FState[LInsn.Ops[0].Base] <> nil) and (FState[LInsn.Ops[0].Base].Kind = xDeref) and
      (FState[LInsn.Ops[0].Base].Bits = FBits) then
    begin
      // a virtual call: [reg + slot] with reg = [object]
      LIsVirtual := True;
      LObj := FState[LInsn.Ops[0].Base].A;
      LSlot := LInsn.Ops[0].Disp;
      LName := 'vmt_' + HexName(UInt64(LSlot));
      LIsInterface := (LObj.Kind = xVar) and FArena.IsInterface(LObj.Name) and (LSlot >= 0) and ((LSlot mod (FBits div 8)) = 0);
      if LIsInterface then
        case LSlot div (FBits div 8) of
          0: LName := 'QueryInterface';
          1: LName := '_AddRef';
          2: LName := '_Release';
        else LName := 'Method_' + IntToStr(LSlot div (FBits div 8));
        end;
      // a virtual method of Self that the RTTI of the class names (the slot is counted from the class pointer)
      if IsSelf(LObj) then
        for I := 0 to High(FSelf.Slots) do
          if (Int64(FSelf.Slots[I].Offset) = LSlot) and (FSelf.Slots[I].Name <> '') then
          begin
            LName := FSelf.Slots[I].Name;
            Break;
          end;
    end
    else
      LName := 'ICall(' + ExprText(ReadMem(LInsn.Ops[0], FBits)) + ')';
  end
  else if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okReg) then
  begin
    LRegExpr := GetReg(LInsn.Ops[0].Reg, FBits, False);
    if FlagSumTarget(LRegExpr, LResolved) then
    begin
      // routine start + a 0/1 value (obfuscated call): the call of the routine
      if (FCtx <> nil) and FCtx.RoutineAt(LResolved, LInfo) and LInfo.Known then
      begin
        LHaveInfo := True;
        LName := LInfo.Name;
        Enrich(LInfo, LKnown, LHaveKnown);
      end
      else
        LName := 'Sub_' + IntToHex(LResolved, 8);
    end
    else if FlagSumOther(LRegExpr, LSlotAddr) and (ImportNameOfSlotText(ExprText(LSlotAddr)) <> '') then
    begin
      // an import slot + a 0/1 value (obfuscated call through the import table)
      LSlotName := ImportNameOfSlotText(ExprText(LSlotAddr));
      LInfo.Known := True;
      LInfo.Name := LSlotName;
      LInfo.Source := NameImport;
      LHaveInfo := True;
      LName := LSlotName;
    end
    else
      LName := 'ICall(' + ExprText(LRegExpr) + ')';
  end
  else
    LName := 'ICall(?)';
  // for the index of the routines: what is called
  if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okRel) then
    AddCallFact(LInsn.Ops[0].Target, LInfo, LHaveInfo, 'direct', '')
  else if LResolved <> 0 then
    AddCallFact(LResolved, LInfo, LHaveInfo, 'direct', '')
  else if LSlotName <> '' then
    AddCallFact(0, LInfo, LHaveInfo, 'slot', LName)
  else if LIsInterface then
    AddCallFact(0, LInfo, False, 'interface', LName)
  else if LIsVirtual then
    AddCallFact(0, LInfo, False, 'virtual', LName)
  else if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okMem) and (LInsn.Ops[0].Base < 0) and (LInsn.Ops[0].Index < 0) then
    AddCallFact(SlotAddress(LInsn.Ops[0]), LInfo, LHaveInfo, 'slot', LName)
  else
    AddCallFact(0, LInfo, False, 'indirect', LName);
  // the convention of a callee that has no name or no convention: what the program (the compiler of the file) uses
  LConvAssumed := ccUnknown;
  if (FCtx <> nil) and ((not LHaveInfo) or (LInfo.Conv = ccUnknown)) then
  begin
    if (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind = okRel) then
      LConvAssumed := FCtx.CallConvOf(LInsn.Ops[0].Target)
    else if LResolved <> 0 then
      LConvAssumed := FCtx.CallConvOf(LResolved)
    else
      LConvAssumed := FCtx.CallConvOf(0);
  end;
  if LIsInterface then
  begin
    if FIs64 then LConvAssumed := ccWin64 else LConvAssumed := ccStdcall;
    if LSlot <= 2 * (FBits div 8) then
    begin
      LHaveInfo := True;
      LInfo.Known := True;
      LInfo.Name := LName;
      LInfo.Conv := LConvAssumed;
      if LSlot = 0 then LInfo.ParamCount := 3 else LInfo.ParamCount := 1;
      LInfo.Returns := 1;
    end;
  end;
  LExactWin64 := FIs64 and LHaveInfo and (LInfo.Conv in [ccWin64, ccRegister]) and (LInfo.ParamCount >= 0) and (LInfo.ParamCount <= 128);
  // the arguments in registers
  LFresh := FFresh;
  SetLength(LArgs, 0);
  LRegCount := 0;
  if LExactWin64 or (LHaveInfo and (LInfo.ParamCount >= 0) and (LInfo.Conv = ccRegister)) then
  begin
    LRegCount := LInfo.ParamCount;
    if LRegCount > Length(FArgRegs) then
      LRegCount := Length(FArgRegs);
  end
  else if LHaveInfo and (LInfo.ParamCount >= 0) and (LInfo.Conv in [ccStdcall, ccCdecl, ccPascal]) then
    LRegCount := 0
  else if ((LInfo.Conv in [ccStdcall, ccCdecl]) and LHaveInfo) or (LConvAssumed in [ccStdcall, ccCdecl]) then
    LRegCount := 0
  else
  begin
    // not known: the registers that were written since the last call, up to the highest
    LHigh := -1;
    for I := 0 to High(FArgRegs) do
      if (FCallMask[AIndex - FCfg.Blocks[FCurrent].First] and (Cardinal(1) shl FArgRegs[I])) <> 0 then
        LHigh := I;
    LRegCount := LHigh + 1;
  end;
  for I := 0 to LRegCount - 1 do
  begin
    SetLength(LArgs, Length(LArgs) + 1);
    LArgs[High(LArgs)] := GetReg(FArgRegs[I], FBits, False);
  end;
  // the arguments on the stack: pushed left to right for the register convention, right to left for stdcall and cdecl
  LStackCount := Length(FPending);
  if LExactWin64 then LStackCount := 0
  else if LHaveInfo and (LInfo.ParamCount >= 0) then
  begin
    if LInfo.Conv = ccRegister then
      LStackCount := LInfo.ParamCount - LRegCount
    else if LInfo.Conv <> ccUnknown then
      LStackCount := LInfo.ParamCount;
    if LStackCount < 0 then
      LStackCount := 0;
    if LStackCount > Length(FPending) then
      LStackCount := Length(FPending);
  end
  else if (not FIs64) and (AIndex < High(FCfg.Insns)) and ((LHaveInfo and (LInfo.Conv = ccCdecl)) or (LConvAssumed = ccCdecl)) and
    (FCfg.Insns[AIndex + 1].Mnemonic = 'add') and (FCfg.Insns[AIndex + 1].OpCount = 2) and (FCfg.Insns[AIndex + 1].Ops[0].Kind = okReg) and
    (FCfg.Insns[AIndex + 1].Ops[0].Reg = RegEsp) and (FCfg.Insns[AIndex + 1].Ops[1].Kind = okImm) and (FCfg.Insns[AIndex + 1].Ops[1].Imm > 0) then
  begin
    // a cdecl callee does not remove its arguments: the "add esp, N" behind the call says how many there were (N / 4); what was pushed before them belongs to calls
    // that are not made yet (f(a, g(b)) pushes the result of g, then its own arguments)
    LStackCount := Integer(FCfg.Insns[AIndex + 1].Ops[1].Imm div 4);
    if LStackCount > Length(FPending) then
      LStackCount := Length(FPending);
  end;
  // x64: what was stored to [rsp + $20 ...] since the last call (up to the declared number of parameters, if it is known)
  if LExactWin64 then
  begin
    for I := 0 to Max(LInfo.ParamCount - Length(FArgRegs), 0) - 1 do
    begin
      SetLength(LArgs, Length(LArgs) + 1);
      if (I < Length(FOutArgs)) and (FOutArgs[I] <> nil) then LArgs[High(LArgs)] := FOutArgs[I]
      else LArgs[High(LArgs)] := FArena.Text_('<arg_' + IntToStr(I + Length(FArgRegs) + 1) + ' unknown>');
    end;
    SetLength(FOutArgs, 0);
  end
  else if FIs64 and (Length(FOutArgs) > 0) then
  begin
    J := Length(FOutArgs);
    if LHaveInfo and (LInfo.ParamCount >= 0) then
      J := Min(J, Max(LInfo.ParamCount - Length(FArgRegs), 0));
    for I := 0 to J - 1 do
      if FOutArgs[I] <> nil then
      begin
        SetLength(LArgs, Length(LArgs) + 1);
        LArgs[High(LArgs)] := FOutArgs[I];
      end;
    SetLength(FOutArgs, 0);
  end;
  LPopped := LStackCount;
  SetLength(LArgStack, LStackCount);
  for I := 0 to LStackCount - 1 do
    LArgStack[I] := FPending[Length(FPending) - LStackCount + I];
  SetLength(FPending, Length(FPending) - LStackCount);
  if LHaveInfo and (LInfo.Conv in [ccStdcall, ccCdecl, ccPascal]) and (LInfo.Conv <> ccPascal) then
  begin
    // the last parameter was pushed first
    for I := 0 to LStackCount - 1 do
    begin
      SetLength(LArgs, Length(LArgs) + 1);
      LArgs[High(LArgs)] := LArgStack[LStackCount - 1 - I];
    end;
  end
  else if (not LHaveInfo) and (LRegCount = 0) then
  begin
    // an unknown callee with only pushed values: stdcall and cdecl push the last argument first
    for I := 0 to LStackCount - 1 do
    begin
      SetLength(LArgs, Length(LArgs) + 1);
      LArgs[High(LArgs)] := LArgStack[LStackCount - 1 - I];
    end;
  end
  else
    for I := 0 to LStackCount - 1 do
    begin
      SetLength(LArgs, Length(LArgs) + 1);
      LArgs[High(LArgs)] := LArgStack[I];
    end;
  FLastCallPopped := LPopped;
  // a virtual call has the object as its first argument
  LReceiver := nil;
  if LIsVirtual and (Length(LArgs) > 0) and SameExpr(LArgs[0], LObj) then
  begin
    LReceiver := LObj;
    for I := 1 to High(LArgs) do
      LArgs[I - 1] := LArgs[I];
    SetLength(LArgs, Length(LArgs) - 1);
  end
  else if LIsVirtual then
    LName := 'VMT(' + ExprText(LObj) + ')^[$' + HexName(UInt64(LSlot)) + ']';
  // a known routine: a string result comes back through the last argument, some arguments are not in the source, and what it is called in source
  if LHaveKnown then
  begin
    if LKnown.StringResult and (Length(LArgs) >= LKnown.Params + 1) then
    begin
      if FIs64 then
      begin
        // x64: the address of the result is the first argument
        LDest := LArgs[0];
        for I := 1 to High(LArgs) do
          LArgs[I - 1] := LArgs[I];
        SetLength(LArgs, Length(LArgs) - 1);
      end
      else
      begin
        LDest := LArgs[LKnown.Params];
        SetLength(LArgs, LKnown.Params);
      end;
    end;
    if (LKnown.DropLast > 0) and (Length(LArgs) >= LKnown.DropLast) then
      SetLength(LArgs, Length(LArgs) - LKnown.DropLast);
    LNoResult := (not LKnown.ValueResult) and (LDest = nil);
    // what the routine says about its arguments: these are strings
    for I := 0 to High(LArgs) do
      if (LKnown.StringArgs and (1 shl I)) <> 0 then
        MarkStringArg(LArgs[I]);
    if LDest <> nil then
      MarkStringArg(LDest);
    // the routines that finalize a run of string variables: the first and the count name all of them
    if (Length(LArgs) >= 2) and IsConst(LArgs[1]) and (LArgs[0].Kind = xAddr) and (LArgs[0].A.Kind = xVar) and
      ((KnownKey(LName) = 'finalize') or (KnownKey(LInfo.Name) = 'lstrarrayclr') or (KnownKey(LInfo.Name) = 'ustrarrayclr') or (KnownKey(LInfo.Name) = 'wstrarrayclr')) then
      MarkStringRun(LArgs[0].A.Name, LArgs[1].Value);
    if (LKnown.Display <> '') and CharInSet(LKnown.Display[1], ['A'..'Z', 'a'..'z']) and (LKnown.Display <> 'Finalize') then
      LName := LKnown.Display;
  end
  else if LHaveInfo and (Pos('@', LName) = 0) then
    LName := SourceName(LName);
  // the values of other registers that depend on memory must be saved before the call; the registers that the call overwrites are not needed afterwards
  LKeep := (Cardinal(1) shl RegEax) or (Cardinal(1) shl RegEcx) or (Cardinal(1) shl RegEdx);
  if FIs64 then
    LKeep := LKeep or (Cardinal(1) shl 8) or (Cardinal(1) shl 9) or (Cardinal(1) shl 10) or (Cardinal(1) shl 11);
  FlushVolatile(LKeep);
  // helpers that are statements of their own
  LHandled := False;
  LStmt := nil;
  LKey := HelperKey(LName);
  // the display name of a known routine ("CompareStr") has no "@": the helper is found by the name that the callee has in the file ("System.@LStrCmp")
  if (LKey = '') and LHaveInfo then
    LKey := HelperKey(LInfo.Name);
  LIsHelperFlags := (LKey = 'LStrCmp') or (LKey = 'UStrCmp') or (LKey = 'LStrEqual') or (LKey = 'UStrEqual') or (LKey = 'WStrCmp') or (LKey = 'WStrEqual');
  // In Delphi 6 and 7 the code of SysUtils.CompareStr is that of the helper _LStrCmp, so a catalog names the helper "CompareStr". A call of it that is followed at once by
  // a conditional jump (or a setcc) without a test of eax is the helper: the result is in the flags.
  if (not LIsHelperFlags) and LHaveInfo and (KnownKey(LInfo.Name) = 'comparestr') and (AIndex < High(FCfg.Insns)) and
    (IsCondJump(FCfg.Insns[AIndex + 1].Mnemonic) or (Copy(FCfg.Insns[AIndex + 1].Mnemonic, 1, 3) = 'set')) then
    LIsHelperFlags := True;
  // System.@TRUNC and @ROUND take the float in st0 and give the integer in eax (edx for 64 bit); for other routines the values on the stack of the FPU are said first
  LFpuHandled := False;
  if (FFpuDepth > 0) and ((UpperCase(LKey) = 'TRUNC') or (UpperCase(LKey) = 'ROUND')) then
  begin
    LFloat := FpuPop;
    if UpperCase(LKey) = 'TRUNC' then
      SetReg(RegEax, FBits, FArena.Call('Trunc', [LFloat]))
    else
      SetReg(RegEax, FBits, FArena.Call('Round', [LFloat]));
    LFpuHandled := True;
  end
  else if FFpuDepth > 0 then
    FlushFpu(LInsn.Address);
  if LFpuHandled then
    LHandled := True
  else if LIsHelperFlags and (Length(LArgs) >= 2) then
  begin
    // the helper compares two strings and leaves the result in the flags
    SetFlags(FlagCmp, LArgs[0], LArgs[1]);
    for I := 0 to High(FArgRegs) do
      FState[FArgRegs[I]] := nil;
    LHandled := True;
  end
  else
    if LHaveInfo and (LKey <> '') then LStmt := HandleHelper(LInfo.Name, LArgs, LInsn.Address, LHandled)
    else LStmt := HandleHelper(LName, LArgs, LInsn.Address, LHandled);
  if LHandled then
  begin
    if LStmt <> nil then
      Emit(LStmt);
  end
  else if LDest <> nil then
  begin
    // Result := Trim(S): the destination is the address of a variable, or a pointer
    LCall := MakeCall(LReceiver, LName, LArgs);
    if LDest.Kind = xAddr then
      LDest := LDest.A
    else
      LDest := FArena.Deref(LDest, FBits);
    Emit(FArena.Assign(LDest, LCall, LInsn.Address));
    FState[RegEax] := nil;
  end
  else
  begin
    LCall := MakeCall(LReceiver, LName, LArgs);
    if (not LNoResult) and ((FLiveAfter[FRel] and (Cardinal(1) shl RegEax)) <> 0) then
    begin
      // the result is used later
      LResultVar := FArena.Var_(FArena.NewTemp);
      FVars.Add(LResultVar.Name);
      Emit(FArena.Assign(LResultVar, LCall, LInsn.Address));
      FState[RegEax] := LResultVar;
      FStateBits[RegEax] := FBits;
    end
    else
    begin
      LStmt := FArena.Stmt(sCall, LInsn.Address);
      LStmt.Value := LCall;
      Emit(LStmt);
      FLastCall := LStmt;
      FState[RegEax] := nil;
    end;
  end;
  // what a call may change: the registers that the callee is free to use
  for J := 0 to 15 do
    if (J <> RegEsp) and (J <> RegEbp) and (J <> RegEax) then
      if (J = RegEcx) or (J = RegEdx) or (FIs64 and (J >= 8) and (J <= 11)) then
        FState[J] := FArena.Text_('<' + RegName(J, FBits) + ' undefined>');
  if FState[RegEax] = nil then
    FState[RegEax] := FArena.Text_('<' + RegName(RegEax, FBits) + ' undefined>');
  FFresh := 0;
  // the flags are what the call did not leave alone, except for the string compare: its result IS the flags (set above)
  if not (LIsHelperFlags and (Length(LArgs) >= 2) and (FFlags[cfZero].Kind = FlagCmp)) then
    ClearFlags;
  if (FGlobalFlow <> nil) and not LHandled and (LDest = nil) and not LHaveKnown and not LIsHelperFlags then
  begin
    for J := 0 to 15 do
      if ((LKeep and (Cardinal(1) shl J)) <> 0) and FGlobalFlow.CallConstant(AIndex, J, LScalarResult) then
      begin
        if not FIs64 and (LScalarResult >= $80000000) then FState[J] := FArena.Const_(Int64(LScalarResult) - $100000000, 32)
        else FState[J] := FArena.Const_(Int64(LScalarResult), FBits);
        FStateBits[J] := FBits;
        if J = RegEax then FLastCall := nil;
      end;
    for LFlag := Low(TCPUFlag) to High(TCPUFlag) do
      if FGlobalFlow.CallConstant(AIndex, FlowCF + Ord(LFlag), LScalarResult) then
        SetFlag(LFlag, FlagConstant, FArena.Const_(Int64(LScalarResult), 32), nil);
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// instructions

procedure TLifter.LiftInsn(const AIndex: Integer);
var
  I: TAsmInsn;
  LMn, LCode: string;
  LValue, LA, LB: TExpr;
  LBits: Integer;
  LOk: Boolean;
  LAmount: Int64;
  LShiftMask, LShiftValue, LSignBit, LFill: UInt64;
  LStmtTrap: TStmt;
  LName: string;
  LPreserved: TFlagSource;
begin
  I := FCfg.Insns[AIndex];
  LMn := I.Mnemonic;
  FCurIndex := AIndex;
  FNextAddress := I.Address + UInt64(I.Size);
  LBits := 32;
  if (I.OpCount >= 1) and (I.Ops[0].Kind = okReg) then
    LBits := I.Ops[0].Bits;
  if (I.OpCount >= 1) and (I.Ops[0].Kind = okMem) and (I.Ops[0].MemBits > 0) then
    LBits := I.Ops[0].MemBits;
  if LiftStringOp(I) then
    Exit;
  // a movd that nothing has converted yet is written before any other instruction
  if not ((LMn = 'cvtdq2pd') or (((LMn = 'movd') or (LMn = 'movq')) and (I.OpCount = 2) and (XmmName(I.Ops[0]) <> ''))) then
  begin
    if Is128Move(I) and (I.Ops[0].Kind = okMem) and (FLoadReg >= 0) then
      // the store right behind a 128 bit load: the pair is decided in LiftSse
      FlushPendingInts
    else
      FlushXmmInt;
  end;
  // the save and the restore of an xmm register around the body are no statements
  if (AIndex <= High(FXmmSilent)) and FXmmSilent[AIndex] then
    Exit;
  if LiftSse(I) then
    Exit;
  if ((Length(LMn) > 0) and (LMn[1] = 'f')) or (LMn = 'wait') or (LMn = 'sahf') then
    if LiftFpu(I) then
      Exit
    else if (Length(LMn) > 0) and (LMn[1] = 'f') then
      // an x87 instruction that is not understood: what is on the stack is not known any more
      FFpuDepth := 0;
  if I.Prefix <> '' then
  begin
    EmitAsm(I, True);
    ClearFlags;
    Exit;
  end;
  if (LMn = 'nop') or (Copy(LMn, 1, 4) = 'nop ') then
    Exit;
  // a breakpoint stays visible (between routines it is padding and unreachable, so it does not show there)
  if LMn = 'int3' then
  begin
    // behind a call it marks "the call does not return" (the compiler puts it there): nothing to say
    if (AIndex > 0) and (FCfg.Insns[AIndex - 1].Mnemonic = 'call') then
      Exit;
    EmitAsm(I, False);
    Exit;
  end;
  if (LMn = 'cdqe') and (I.OpCount = 0) then
  begin
    SetReg(RegEax, 64, SignExtend32(GetReg(RegEax, 32, False)));
    Exit;
  end;
  if (LMn = 'cwde') and (I.OpCount = 0) then
  begin
    LValue := FArena.Cast('SmallInt', GetReg(RegEax, 16, False));
    LValue.SideEffect := False;
    SetReg(RegEax, 32, LValue);
    Exit;
  end;
  FKeepUnsigned := (LMn = 'and') or (LMn = 'or') or (LMn = 'xor') or (LMn = 'test');
  // the stack pointer: "add esp, n" gives back pushed values; changes of it are not statements
  if (I.OpCount >= 1) and (I.Ops[0].Kind = okReg) and (I.Ops[0].Reg = RegEsp) then
  begin
    // behind a call it is the cleanup of that call (the call took its arguments); anything else gives back what was pushed
    if (LMn = 'add') and (I.OpCount = 2) and (I.Ops[1].Kind = okImm) and (I.Ops[1].Imm > 0) and not ((AIndex > 0) and (FCfg.Insns[AIndex - 1].Mnemonic = 'call')) then
    begin
      LAmount := I.Ops[1].Imm div (FBits div 8);
      while (LAmount > 0) and (Length(FPending) > 0) do
      begin
        SetLength(FPending, Length(FPending) - 1);
        Dec(LAmount);
      end;
    end;
    if not FlagNeutral(LMn) then ClearFlags;
    Exit;
  end;
  if LMn = 'mov' then
  begin
    // the frame pointer saved in the frame (for the exception handling) is no statement
    if (I.Ops[1].Kind = okReg) and ((I.Ops[1].Reg = RegEbp) or (I.Ops[1].Reg = RegEsp)) and (I.Ops[0].Kind = okMem) then
      Exit;
    LValue := ReadOperand(I.Ops[1], LBits);
    // a store keeps its place in the order; a register just takes the expression
    if (I.Ops[0].Kind = okReg) then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue, I.Ops[0].High8)
    else
      WriteOperand(I, I.Ops[0], LValue, LBits);
    Exit;
  end;
  if (LMn = 'movzx') or (LMn = 'movsx') or (LMn = 'movsxd') then
  begin
    // reading the narrow source gives the value; sign extension is a cast
    LValue := ReadOperand(I.Ops[1], 0);
    if (I.Ops[1].Kind = okMem) and (I.Ops[1].MemBits > 0) then
      LValue := ReadMem(I.Ops[1], I.Ops[1].MemBits);
    if (LMn = 'movsx') or (LMn = 'movsxd') then
    begin
      LBits := I.Ops[1].Bits;
      if I.Ops[1].Kind = okMem then
        LBits := I.Ops[1].MemBits;
      if (LBits = 8) or (LBits = 16) then
      begin
        if LBits = 8 then
          LValue := FArena.Cast('ShortInt', LValue)
        else
          LValue := FArena.Cast('SmallInt', LValue);
      end
      else if (LBits = 32) and (I.Ops[0].Bits = 64) then
        LValue := SignExtend32(LValue);
    end;
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue);
    Exit;
  end;
  if LMn = 'lea' then
  begin
    if SlotVarName(I.Ops[1]) <> '' then
    begin
      LA := FArena.Var_(SlotVarName(I.Ops[1]));
      FVars.Add(LA.Name);
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Addr(LA));
    end
    else if (FCtx <> nil) and FCtx.FixedLeaIsAddress and (I.Ops[1].Base < 0) and (I.Ops[1].Base <> RegRip) and (I.Ops[1].Index < 0) and (I.Ops[1].Seg = '') then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, CodeConst(I.Ops[1].Disp))
    else
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, MemAddress(I.Ops[1]));
    Exit;
  end;
  if (LMn = 'xor') and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) and (I.Ops[1].Kind = okReg) and (I.Ops[0].Reg = I.Ops[1].Reg) and (I.Ops[0].Bits >= 32) then
  begin
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Const_(0, 32));
    SetFlags(FlagLogical, FArena.Const_(0, 32), nil);
    Exit;
  end;
  if LogicalImmediateFill(I, LFill) and (LBits <= FBits) and ((LBits < 32) or PureExpr(FState[I.Ops[0].Reg])) then
  begin
    LValue := FArena.Const_(Int64(LFill), LBits);
    SetReg(I.Ops[0].Reg, LBits, LValue, I.Ops[0].High8);
    SetFlags(FlagLogical, LValue, nil, LBits);
    Exit;
  end;
  if (LMn = 'bswap') and (I.OpCount = 1) and (I.Ops[0].Kind = okReg) and (I.Ops[0].Reg in [0..15]) and
    not (I.Ops[0].Reg in [RegEsp, RegEbp]) and (LBits in [32, 64]) and (LBits <= FBits) then
  begin
    LA := GetReg(I.Ops[0].Reg, LBits, False);
    if IsConst(LA) then LValue := FArena.Const_(Int64(SwapBytes(UInt64(LA.Value), LBits)), LBits)
    else
    begin
      LValue := FArena.Call('ByteSwap', [LA, FArena.Const_(LBits, 32)]);
      LValue.Bits := LBits;
      LValue.Volatile := LA.Volatile;
      LValue.SideEffect := LA.SideEffect;
    end;
    SetReg(I.Ops[0].Reg, LBits, LValue);
    Exit;
  end;
  if (LMn = 'add') or (LMn = 'sub') or (LMn = 'and') or (LMn = 'or') or (LMn = 'xor') or ((LMn = 'imul') and (I.OpCount = 2)) then
  begin
    LA := ReadOperand(I.Ops[0], LBits);
    LB := ReadOperand(I.Ops[1], LBits);
    if LMn = 'add' then LValue := FArena.Bin('+', LA, LB)
    else if LMn = 'sub' then LValue := FArena.Bin('-', LA, LB)
    else if LMn = 'and' then LValue := FArena.Bin('and', LA, LB)
    else if LMn = 'or' then LValue := FArena.Bin('or', LA, LB)
    else if LMn = 'xor' then LValue := FArena.Bin('xor', LA, LB)
    else LValue := FArena.Bin('*', LA, LB);
    if I.Ops[0].Kind = okReg then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue, I.Ops[0].High8)
    else
      WriteOperand(I, I.Ops[0], LValue, LBits);
    if LMn = 'sub' then
      SetFlags(FlagCmp, LA, LB, LBits)
    else if LMn = 'imul' then
      ClearFlags
    else if (I.Ops[0].Kind = okReg) and ((I.Ops[1].Kind in [okReg, okImm]) or ((I.Ops[1].Kind = okMem) and IsConst(LB))) and
      ((LMn = 'and') or (LMn = 'or') or (LMn = 'xor')) then
      SetFlags(FlagLogical, LValue, nil, LBits)
    else if (LMn = 'add') and (I.Ops[0].Kind = okReg) and PureExpr(LA) and PureExpr(LB) and (LBits in [8, 16, 32, 64]) then
      SetFlags(FlagAdd, LA, LB, LBits, LValue)
    else if I.Ops[0].Kind = okReg then
      SetFlags(FlagResult, LValue, nil, LBits)
    else
      SetFlags(FlagResult, LValue, nil);
    Exit;
  end;
  if (LMn = 'inc') or (LMn = 'dec') then
  begin
    LPreserved := FFlags[cfCarry];
    LA := ReadOperand(I.Ops[0], LBits);
    LB := FArena.Const_(1, 32);
    if LMn = 'inc' then LValue := FArena.Bin('+', LA, LB)
    else LValue := FArena.Bin('-', LA, LB);
    if I.Ops[0].Kind = okReg then
    begin
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue, I.Ops[0].High8);
      if PureExpr(LA) and (LBits in [8, 16, 32, 64]) then
      begin
        if LMn = 'inc' then SetFlags(FlagAdd, LA, LB, LBits, LValue)
        else SetFlags(FlagDec, LA, LB, LBits, LValue);
      end
      else SetFlags(FlagResult, LValue, nil, LBits);
    end
    else
    begin
      WriteOperand(I, I.Ops[0], LValue, LBits);
      LPreserved := FFlags[cfCarry];
      SetFlags(FlagResult, ReadOperand(I.Ops[0], LBits), nil);
    end;
    FFlags[cfCarry] := LPreserved;
    Exit;
  end;
  if (LMn = 'neg') or (LMn = 'not') then
  begin
    if (LMn = 'neg') and (I.Ops[0].Kind = okReg) and (I.Ops[0].Reg in [0..15]) and (FState[I.Ops[0].Reg] <> nil) and not PureExpr(FState[I.Ops[0].Reg]) then
      Materialize(I.Ops[0].Reg);
    LA := ReadOperand(I.Ops[0], LBits);
    if (LMn = 'neg') and (I.Ops[0].Kind = okMem) and (I.Ops[0].Seg = '') and (LBits in [8, 16, 32, 64]) then
      LA := SaveInTemp(LA);
    if LMn = 'neg' then LValue := FArena.Un('neg', LA) else LValue := FArena.Un('not', LA);
    if I.Ops[0].Kind = okReg then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue, I.Ops[0].High8)
    else
      WriteOperand(I, I.Ops[0], LValue, LBits);
    if LMn = 'neg' then
    begin
      if ((I.Ops[0].Kind = okReg) or ((I.Ops[0].Kind = okMem) and (I.Ops[0].Seg = ''))) and PureExpr(LA) and (LBits in [8, 16, 32, 64]) then
        SetFlags(FlagNeg, LA, nil, LBits, LValue)
      else if I.Ops[0].Kind = okReg then SetFlags(FlagResult, LValue, nil, LBits)
      else SetFlags(FlagResult, LValue, nil);
      // "neg x" sets the carry when x was not 0: "sbb r, r" right behind it is 0 or -1 from that
      FNegResult := LValue;
      FNegOld := LA;
    end;
    Exit;
  end;
  if (LMn = 'shl') or (LMn = 'sal') or (LMn = 'shr') or (LMn = 'sar') then
  begin
    LA := ReadOperand(I.Ops[0], LBits);
    if I.OpCount >= 2 then
      LB := ReadOperand(I.Ops[1], 8)
    else
      LB := FArena.Const_(1, 32);
    LAmount := -1;
    if IsConst(LB) and (LBits in [8, 16, 32, 64]) then
    begin
      LAmount := LB.Value and $1F;
      if LBits = 64 then LAmount := LB.Value and $3F;
      if LAmount = 0 then
      begin
        if FIs64 and (LBits = 32) and (I.Ops[0].Kind = okReg) then SetReg(I.Ops[0].Reg, LBits, LA);
        Exit;
      end;
    end;
    // Fold only known register shifts here: the generic IR shifts do not have x86 count or operand-width semantics.
    if (I.Ops[0].Kind = okReg) and (LAmount > 0) and IsConst(LA) then
    begin
      LShiftMask := WidthMask(LBits);
      LShiftValue := UInt64(LA.Value) and LShiftMask;
      LSignBit := UInt64(1) shl (LBits - 1);
      if (LMn = 'shl') or (LMn = 'sal') then
        LShiftValue := (LShiftValue shl LAmount) and LShiftMask
      else if (LMn = 'sar') and ((LShiftValue and LSignBit) <> 0) then
        LShiftValue := (LShiftValue shr LAmount) or (LShiftMask xor (LShiftMask shr LAmount))
      else
        LShiftValue := LShiftValue shr LAmount;
      // Keep the signed interpretation for SF, independent of the zero-extended register value.
      if (LShiftValue and LSignBit) <> 0 then
        LValue := FArena.Const_(Int64(LShiftValue or not LShiftMask), LBits)
      else
        LValue := FArena.Const_(Int64(LShiftValue), LBits);
      SetShiftFlags(LMn, LA, LValue, LBits, Integer(LAmount), True);
      if (LBits <> 32) or FIs64 then
        LValue := FArena.Const_(Int64(LShiftValue), LBits);
      SetReg(I.Ops[0].Reg, LBits, LValue, I.Ops[0].High8);
      Exit;
    end;
    if LAmount > 0 then LB := FArena.Const_(LAmount, 32)
    else if LBits in [8, 16, 32, 64] then LB := FArena.Bin('and', LB, FArena.Const_(31 + 32 * Ord(LBits = 64), 32));
    if (LMn = 'shl') or (LMn = 'sal') then
      LValue := FArena.Bin('shl', LA, LB)
    else if LMn = 'shr' then
    begin
      LValue := LA;
      if LBits in [8, 16, 32] then LValue := FArena.Bin('and', LA, FArena.Const_(Int64(WidthMask(LBits)), 64));
      LValue := FArena.Bin('shr', LValue, LB);
    end
    else
    begin
      LValue := LA;
      if LBits in [8, 16, 32] then
      begin
        case LBits of
          8: LName := 'ShortInt';
          16: LName := 'SmallInt';
        else LName := 'Integer';
        end;
        LValue := FArena.Call(LName, [LA]);
        LValue.Volatile := LA.Volatile;
        LValue.SideEffect := LA.SideEffect;
      end;
      LValue := FArena.Bin('sar', LValue, LB);
    end;
    if I.Ops[0].Kind = okReg then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue, I.Ops[0].High8)
    else
      WriteOperand(I, I.Ops[0], LValue, LBits);
    if (LAmount > 0) and (I.Ops[0].Kind = okReg) then SetShiftFlags(LMn, LA, LValue, LBits, Integer(LAmount), False)
    else ClearFlags;
    Exit;
  end;
  if (LMn = 'clc') or (LMn = 'stc') or (LMn = 'cmc') then
  begin
    if LMn = 'cmc' then FFlags[cfCarry].Inverted := not FFlags[cfCarry].Inverted
    else SetFlag(cfCarry, FlagConstant, FArena.Const_(Ord(LMn = 'stc'), 32), nil);
    Exit;
  end;
  if ((LMn = 'bt') or (LMn = 'bts') or (LMn = 'btr') or (LMn = 'btc')) and (I.OpCount = 2) and (LBits in [16, 32, 64]) and
    (((I.Ops[0].Kind = okReg) and (I.Ops[1].Kind in [okReg, okImm])) or
    ((LMn = 'bt') and (I.Ops[0].Kind = okMem) and (I.Ops[1].Kind = okImm) and (I.Ops[1].Imm >= 0) and (I.Ops[1].Imm < LBits))) then
  begin
    LPreserved := FFlags[cfZero];
    LA := ReadOperand(I.Ops[0], LBits);
    if I.Ops[1].Kind = okImm then LB := FArena.Const_(Int64(UInt64(1) shl (I.Ops[1].Imm and (LBits - 1))), 64)
    else LB := FArena.Bin('shl', FArena.Const_(1, 64), FArena.Bin('and', ReadOperand(I.Ops[1], LBits), FArena.Const_(LBits - 1, 32)));
    if (LMn = 'bt') or (PureExpr(LA) and PureExpr(LB)) then
    begin
      if LMn = 'bts' then SetReg(I.Ops[0].Reg, LBits, FArena.Bin('or', LA, LB))
      else if LMn = 'btr' then SetReg(I.Ops[0].Reg, LBits, FArena.Bin('and', LA, FArena.Un('not', LB)))
      else if LMn = 'btc' then SetReg(I.Ops[0].Reg, LBits, FArena.Bin('xor', LA, LB));
      SetFlags(FlagBt, LA, LB);
      FFlags[cfZero] := LPreserved;
      Exit;
    end;
  end;
  if (LMn = 'cmp') or (LMn = 'test') then
  begin
    LA := ReadOperand(I.Ops[0], LBits);
    LB := ReadOperand(I.Ops[1], LBits);
    if LMn = 'cmp' then
      SetFlags(FlagCmp, LA, LB, LBits)
    else
      SetFlags(FlagTest, LA, LB, LBits);
    Exit;
  end;
  if LMn = 'push' then
  begin
    if (AIndex <= High(FSavePartner)) and (FSavePartner[AIndex] > AIndex) then
    begin
      // a register that is saved around calls: the value is kept for the pop that gives it back (a value that reads memory is written to a temporary now, because a
      // call may change the memory before the pop)
      LValue := ReadOperand(I.Ops[0], FBits);
      if LValue.Volatile or LValue.SideEffect then
        LValue := SaveInTemp(LValue);
      FSaveValue[AIndex] := LValue;
      Exit;
    end;
    SetLength(FPending, Length(FPending) + 1);
    FPending[High(FPending)] := ReadOperand(I.Ops[0], FBits);
    Exit;
  end;
  if LMn = 'pop' then
  begin
    if (AIndex <= High(FSavePartner)) and (FSavePartner[AIndex] >= 0) and (FSavePartner[AIndex] < AIndex) and (FSaveValue[FSavePartner[AIndex]] <> nil) then
    begin
      if I.Ops[0].Kind = okReg then
        SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FSaveValue[FSavePartner[AIndex]])
      else
        WriteOperand(I, I.Ops[0], FSaveValue[FSavePartner[AIndex]], FBits);
      Exit;
    end;
    if Length(FPending) > 0 then
    begin
      LValue := FPending[High(FPending)];
      SetLength(FPending, Length(FPending) - 1);
      WriteOperand(I, I.Ops[0], LValue, LBits);
    end
    else if (I.OpCount = 1) and (I.Ops[0].Kind = okReg) and (AIndex > 0) and (FCfg.Insns[AIndex - 1].Mnemonic = 'call') and (I.Ops[0].Bits = FBits) and
      ((I.Ops[0].Reg = RegEcx) or (I.Ops[0].Reg = RegEdx)) then
      // "call f / pop ecx": the caller of a cdecl routine removes the argument that the call took (the lifter has already given it to the call); the register is scratch
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Text_('<' + RegName(I.Ops[0].Reg, FBits) + ' undefined>'))
    else if (I.OpCount = 1) and (I.Ops[0].Kind = okReg) and (I.Ops[0].Reg <> RegEax) and (I.Ops[0].Reg <> RegEsp) and IsReturnTail(AIndex) then
      // the end of the routine gives the registers back (the saves were made in another block, or by the caller): nothing to say, and eax (the result) is not touched
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Text_('<' + RegName(I.Ops[0].Reg, FBits) + ' undefined>'))
    else
      EmitAsm(I, True);
    Exit;
  end;
  if LMn = 'call' then
  begin
    LiftCall(AIndex);
    Exit;
  end;
  LCode := CondOf(LMn);
  if (Copy(LMn, 1, 3) = 'set') and (LCode <> '') then
  begin
    LValue := ConditionOf(LCode, LOk);
    if LOk and (I.Ops[0].Kind = okReg) then
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Cast('Ord', LValue), I.Ops[0].High8)
    else if LOk and (I.Ops[0].Kind = okMem) and PureExpr(LValue) then
    begin
      LA := FArena.Cast('Ord', LValue);
      LA.Volatile := False;
      LA.SideEffect := False;
      WriteOperand(I, I.Ops[0], LA, 8);
    end
    else
      EmitAsm(I, True);
    Exit;
  end;
  if (Copy(LMn, 1, 4) = 'cmov') and (LCode <> '') and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) then
  begin
    // a conditional move: the register keeps its value unless the condition holds
    LValue := ConditionOf(LCode, LOk);
    if LOk then
    begin
      LA := ReadOperand(I.Ops[0], LBits);
      LB := ReadOperand(I.Ops[1], LBits);
      SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Select(LValue, LB, LA));
    end
    else
      EmitAsm(I, True);
    Exit;
  end;
  if ((LMn = 'adc') or (LMn = 'sbb')) and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) and
    ((I.Ops[1].Kind in [okReg, okImm]) or ((I.Ops[1].Kind = okMem) and (FGlobalFlow <> nil) and
      FGlobalFlow.MemoryConstant(AIndex, LBits, LFill))) and (LBits in [8, 16, 32, 64]) and
    (FFlags[cfCarry].Kind <> FlagFloat) and not ((FFlags[cfCarry].Kind = FlagCmp) and (FFlags[cfCarry].Bits = 0)) then
  begin
    LValue := ConditionOf('b', LOk);
    if LOk and PureExpr(LValue) then
    begin
      LA := ReadOperand(I.Ops[0], LBits);
      LB := ReadOperand(I.Ops[1], LBits);
      if PureExpr(LA) and PureExpr(LB) then
      begin
        if (LMn = 'sbb') and (I.Ops[1].Kind = okReg) and (I.Ops[0].Reg = I.Ops[1].Reg) and
          (I.Ops[0].Bits = I.Ops[1].Bits) and (I.Ops[0].High8 = I.Ops[1].High8) then
        begin
          LPreserved := FFlags[cfCarry];
          LValue := FArena.Select(LValue, FArena.Const_(-1, 32), FArena.Const_(0, 32));
          LValue.Volatile := False;
          LValue.SideEffect := False;
          SetReg(I.Ops[0].Reg, LBits, LValue, I.Ops[0].High8);
          SetFlags(FlagLogical, LValue, nil, LBits);
          FFlags[cfCarry] := LPreserved;
        end
        else
        begin
          LValue := FArena.Cast('Ord', LValue);
          LValue.Volatile := False;
          LValue.SideEffect := False;
          if LMn = 'adc' then
          begin
            LValue := FArena.Bin('+', FArena.Bin('+', LA, LB), LValue);
            SetFlags(FlagAddCarry, LA, LB, LBits, LValue);
          end
          else
          begin
            LValue := FArena.Bin('-', FArena.Bin('-', LA, LB), LValue);
            SetFlags(FlagSubBorrow, LA, LB, LBits, LValue);
          end;
          SetReg(I.Ops[0].Reg, LBits, LValue, I.Ops[0].High8);
        end;
        Exit;
      end;
    end;
  end;
  if (LMn = 'sbb') and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) and (I.Ops[1].Kind = okReg) and (I.Ops[0].Reg = I.Ops[1].Reg) and (I.Ops[0].Bits = I.Ops[1].Bits) and
    (I.Ops[0].High8 = I.Ops[1].High8) and (FNegResult <> nil) and (((FFlags[cfZero].Kind = FlagResult) and (FFlags[cfZero].A = FNegResult) and (AIndex > 0) and (FCfg.Insns[AIndex - 1].Mnemonic = 'neg')) or ((FFlags[cfCarry].Kind = FlagNeg) and (FFlags[cfCarry].Value = FNegResult) and not FFlags[cfCarry].Inverted)) then
  begin
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Select(FArena.Bin('<>', FNegOld, FArena.Const_(0, 32)), FArena.Const_(-1, 32), FArena.Const_(0, 32)), I.Ops[0].High8);
    ClearFlags;
    Exit;
  end;
  if (LMn = 'cdq') or (LMn = 'cqo') then
  begin
    // edx = the sign of eax: kept as a pair for idiv
    SetReg(RegEdx, FBits, FArena.Bin('sar', GetReg(RegEax, FBits, False), FArena.Const_(FBits - 1, 32)));
    Exit;
  end;
  if (LMn = 'idiv') or (LMn = 'div') then
  begin
    LB := ReadOperand(I.Ops[0], LBits);
    LA := GetReg(RegEax, FBits, False);
    // eax holds the quotient and edx the remainder; both are expressions of the same operands
    LValue := FArena.Bin('div', LA, LB);
    LA := FArena.Bin('mod', LA, LB);
    SetReg(RegEax, FBits, LValue);
    SetReg(RegEdx, FBits, LA);
    // DIV/IDIV leave all arithmetic flags undefined.
    ClearFlags;
    Exit;
  end;
  // the fast fail of the Microsoft compiler: it does not return
  if (LMn = 'int') and (I.OpCount = 1) and (I.Ops[0].Kind = okImm) and (I.Ops[0].Imm = $29) then
  begin
    LStmtTrap := FArena.Stmt(sCall, I.Address);
    LStmtTrap.Value := FArena.Call('__fastfail', [GetReg(RegEcx, FBits, False)]);
    Emit(LStmtTrap);
    Exit;
  end;
  // bit scans and counts: the result is a function of the source (bsr / bsf set the zero flag when the source is 0)
  if ((LMn = 'bsr') or (LMn = 'bsf') or (LMn = 'tzcnt') or (LMn = 'lzcnt') or (LMn = 'popcnt')) and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) then
  begin
    LA := ReadOperand(I.Ops[1], LBits);
    if LMn = 'bsr' then LName := 'BitScanReverse'
    else if LMn = 'bsf' then LName := 'BitScanForward'
    else if LMn = 'tzcnt' then LName := 'CountTrailingZeros'
    else if LMn = 'lzcnt' then LName := 'CountLeadingZeros'
    else LName := 'PopCount';
    if (LMn = 'popcnt') and (LBits in [16, 32]) then LB := FArena.Bin('and', LA, FArena.Const_(Int64(WidthMask(LBits)), 64))
    else LB := LA;
    if ((LMn = 'lzcnt') or (LMn = 'tzcnt')) and (LBits in [16, 32, 64]) then
      LValue := FArena.Call(LName, [LA, FArena.Const_(LBits, 32)])
    else LValue := FArena.Call(LName, [LB]);
    if ((LMn = 'popcnt') or (LMn = 'lzcnt') or (LMn = 'tzcnt')) and PureExpr(LB) then
    begin
      LValue.Volatile := False;
      LValue.SideEffect := False;
    end;
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue);
    if (LMn = 'bsr') or (LMn = 'bsf') then SetFlags(FlagZero, LA, nil, LBits)
    else if (LBits in [16, 32, 64]) and PureExpr(LA) then
    begin
      ClearFlags;
      if LMn = 'popcnt' then
      begin
        SetFlag(cfZero, FlagZero, LA, nil, LBits);
        LB := FArena.Const_(0, 32);
        SetFlag(cfCarry, FlagConstant, LB, nil);
        SetFlag(cfOverflow, FlagConstant, LB, nil);
        SetFlag(cfSign, FlagConstant, LB, nil);
        SetFlag(cfParity, FlagConstant, LB, nil);
      end
      else
      begin
        SetFlag(cfCarry, FlagZero, LA, nil, LBits);
        if LMn = 'lzcnt' then LB := FArena.Const_(Int64(UInt64(1) shl (LBits - 1)), 64)
        else LB := FArena.Const_(1, 32);
        SetFlag(cfZero, FlagBt, LA, LB);
      end;
    end
    else ClearFlags;
    Exit;
  end;
  // double shifts with a number: the bits that leave one register come in at the other end of the other
  if ((LMn = 'shld') or (LMn = 'shrd')) and (I.OpCount = 3) and (I.Ops[0].Kind = okReg) and (I.Ops[1].Kind = okReg) and (I.Ops[2].Kind = okImm) and (I.Ops[2].Imm > 0) and
    (I.Ops[2].Imm < I.Ops[0].Bits) and (I.Ops[0].Bits >= 32) then
  begin
    LA := GetReg(I.Ops[0].Reg, I.Ops[0].Bits, False);
    LB := GetReg(I.Ops[1].Reg, I.Ops[1].Bits, False);
    if LMn = 'shld' then
      LValue := FArena.Bin('or', FArena.Bin('shl', LA, FArena.Const_(I.Ops[2].Imm, 32)), FArena.Bin('shr', LB, FArena.Const_(I.Ops[0].Bits - I.Ops[2].Imm, 32)))
    else
      LValue := FArena.Bin('or', FArena.Bin('shr', LA, FArena.Const_(I.Ops[2].Imm, 32)), FArena.Bin('shl', LB, FArena.Const_(I.Ops[0].Bits - I.Ops[2].Imm, 32)));
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LValue);
    ClearFlags;
    Exit;
  end;
  // the one operand multiplication: the low half goes to eax / rax, the high half to edx / rdx
  if ((LMn = 'mul') or (LMn = 'imul')) and (I.OpCount = 1) and (LBits >= 32) then
  begin
    LA := GetReg(RegEax, LBits, False);
    LB := ReadOperand(I.Ops[0], LBits);
    if LMn = 'mul' then
      LName := 'MulHighUnsigned'
    else
      LName := 'MulHighSigned';
    LValue := FArena.Bin('*', LA, LB);
    LA := FArena.Call(LName, [LA, LB]);
    SetReg(RegEax, LBits, LValue);
    SetReg(RegEdx, LBits, LA);
    ClearFlags;
    Exit;
  end;
  if (LMn = 'imul') and (I.OpCount = 3) then
  begin
    LA := ReadOperand(I.Ops[1], LBits);
    LB := ReadOperand(I.Ops[2], LBits);
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, FArena.Bin('*', LA, LB));
    // IMUL defines CF/OF only; neither is modeled here. Never reuse the prior comparison.
    ClearFlags;
    Exit;
  end;
  if (LMn = 'xchg') and (I.OpCount = 2) and (I.Ops[0].Kind = okReg) and (I.Ops[1].Kind = okReg) then
  begin
    LA := GetReg(I.Ops[0].Reg, I.Ops[0].Bits, I.Ops[0].High8);
    LB := GetReg(I.Ops[1].Reg, I.Ops[1].Bits, I.Ops[1].High8);
    SetReg(I.Ops[0].Reg, I.Ops[0].Bits, LB, I.Ops[0].High8);
    SetReg(I.Ops[1].Reg, I.Ops[1].Bits, LA, I.Ops[1].High8);
    Exit;
  end;
  // jumps and returns are the business of the block
  if (LMn = 'jmp') or (LMn = 'ret') or (LMn = 'retn') or IsCondJump(LMn) then
    Exit;
  if ((LMn = 'bt') or (LMn = 'bts') or (LMn = 'btr') or (LMn = 'btc')) and (I.OpCount = 2) and (I.Ops[0].Kind = okMem) then
  begin
    FlushVolatile(0);
    LPreserved := FFlags[cfZero];
    EmitAsm(I, False);
    ClearFlags;
    FFlags[cfZero] := LPreserved;
    Exit;
  end;
  // anything else: kept as a comment, what it names is unknown afterwards
  EmitAsm(I, True);
  if not FlagNeutral(LMn) then
  begin
    LPreserved := FFlags[cfZero];
    ClearFlags;
    if (LMn = 'bt') or (LMn = 'btc') or (LMn = 'btr') or (LMn = 'bts') then FFlags[cfZero] := LPreserved;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// blocks

function TLifter.FlowImmutable(const ANode, ADepth: Integer): TExpr;
var
  V: UInt64;
  N, I, B: Integer;
  S: string;
begin
  Result := nil;
  if (ANode = 0) or (ADepth > 12) then Exit;
  case FGlobalFlow.ValueOf(ANode, V) of
    fvConstant: Exit(FArena.Const_(Int64(V), FBits));
    fvOrigin:
      begin
        for I := 0 to High(FArgRegs) do
          if FArgRegs[I] = Integer(V) then
          begin
            S := 'p' + IntToStr(I + 1);
            if FParams.IndexOf(S) >= 0 then Result := FArena.Var_(S);
            Break;
          end;
        Exit;
      end;
  end;
  N := FGlobalFlow.CanonicalVersion(ANode);
  if (N = 0) or not (FGlobalFlow.NodeKind(N) in [fkExtract, fkZeroExtend]) then Exit;
  B := FGlobalFlow.NodeBits(N);
  Result := FlowImmutable(FGlobalFlow.InputVersion(N, 0), ADepth + 1);
  if Result = nil then Exit;
  if FGlobalFlow.NodeOffset(N) <> 0 then Result := FArena.Bin('shr', Result, FArena.Const_(FGlobalFlow.NodeOffset(N), 32));
  if B in [8, 16, 32] then Result := FArena.Bin('and', Result, FArena.Const_(Int64(WidthMask(B)), 64));
end;

function TLifter.FlowComputed(const ANode: Integer): TExpr;
var LBudget: Integer;

  function CastValue(const AName: string; const AValue: TExpr): TExpr;
  begin
    Result := FArena.Cast(AName, AValue);
  end;

  function Clip(const AValue: TExpr; const ABits: Integer): TExpr;
  begin
    if ABits = 64 then Result := CastValue('UInt64', AValue)
    else Result := FArena.Bin('and', AValue, FArena.Const_(Int64(WidthMask(ABits)), 64));
  end;

  function SignedValue(const AValue: TExpr; const ABits: Integer): TExpr;
  begin
    case ABits of
      8: Result := CastValue('ShortInt', AValue);
      16: Result := CastValue('SmallInt', AValue);
      32: Result := CastValue('Integer', AValue);
    else Result := CastValue('Int64', AValue);
    end;
  end;

  function Build(const AVersion, ADepth: Integer): TExpr;
  var N, B, O, S, W, LOffset, LTrue, LFalse, LBits, LLeft, LRight: Integer;
    V: UInt64;
    K: TFlowKind;
    A, C, LCond: TExpr;
    LOp, LCode: string;
    LFlagOp: TFlowFlagOp;
    LSource: TFlagSource;
    LOk: Boolean;
  begin
    Result := nil;
    if (AVersion = 0) or (ADepth > 12) or (LBudget <= 0) then Exit;
    Dec(LBudget);
    if FGlobalFlow.ValueOf(AVersion, V) in [fvConstant, fvOrigin] then Exit(FlowImmutable(AVersion, 0));
    N := FGlobalFlow.CanonicalVersion(AVersion);
    if (N = 0) and (FGlobalFlow.NodeKind(AVersion) = fkPhi) then N := FGlobalFlow.ValueNumber(AVersion);
    if N = 0 then N := AVersion;
    K := FGlobalFlow.NodeKind(N);
    B := FGlobalFlow.NodeBits(N);
    O := FGlobalFlow.NodeOffset(N);
    if not (B in [8, 16, 32, 64]) then Exit;
    case K of
      fkPhi:
        begin
          if not FGlobalFlow.ScalarPhiInputs(N, LTrue, LFalse, LCode, LFlagOp, LBits, LLeft, LRight) then Exit;
          A := Build(LTrue, ADepth + 1);
          if (A = nil) or not PureExpr(A) then Exit;
          if LFalse = 0 then Exit(A);
          C := Build(LFalse, ADepth + 1);
          if (C = nil) or not PureExpr(C) then Exit;
          FillChar(LSource, SizeOf(LSource), 0);
          LSource.Kind := FlagCmp;
          if LFlagOp = foTest then LSource.Kind := FlagTest;
          LSource.Bits := LBits;
          LSource.A := Build(LLeft, ADepth + 1); LSource.B := Build(LRight, ADepth + 1);
          if (LSource.A = nil) or (LSource.B = nil) then Exit;
          LCond := ConditionFromSource(LSource, LCode, LOk);
          if not LOk or (LCond = nil) or not PureExpr(LCond) then Exit;
          Result := FArena.Select(LCond, A, C);
          Result.Bits := B;
          Result.Volatile := False;
          Result.SideEffect := False;
          Exit;
        end;
      fkExtract:
        begin
          S := FGlobalFlow.InputVersion(N, 0);
          W := FGlobalFlow.CanonicalVersion(S);
          if FGlobalFlow.NodeKind(W) = fkInsert then
          begin
            LOffset := FGlobalFlow.NodeOffset(W);
            if (O >= LOffset) and (O + B <= LOffset + FGlobalFlow.NodeBits(W)) then
            begin
              S := FGlobalFlow.InputVersion(W, 1);
              O := O - LOffset;
            end;
          end;
          A := Build(S, ADepth + 1);
          if A = nil then Exit;
          if O <> 0 then A := FArena.Bin('shr', Clip(A, 64), FArena.Const_(O, 32));
          Exit(Clip(A, B));
        end;
      fkZeroExtend, fkSignExtend, fkNeg, fkNot:
        begin
          A := Build(FGlobalFlow.InputVersion(N, 0), ADepth + 1);
          if A = nil then Exit;
          case K of
            fkZeroExtend: Exit(Clip(A, B));
            fkSignExtend:
              if O in [16, 32, 64] then Exit(Clip(SignedValue(A, B), O)) else Exit;
            fkNeg: Exit(Clip(FArena.Un('neg', A), B));
            fkNot: Exit(Clip(FArena.Un('not', A), B));
          end;
        end;
      fkAdd, fkSub, fkMul, fkAnd, fkOr, fkXor, fkShl, fkShr, fkSar:
        begin
          A := Build(FGlobalFlow.InputVersion(N, 0), ADepth + 1);
          C := Build(FGlobalFlow.InputVersion(N, 1), ADepth + 1);
          if (A = nil) or (C = nil) then Exit;
          case K of
            fkAdd: LOp := '+';
            fkSub: LOp := '-';
            fkMul: LOp := '*';
            fkAnd: LOp := 'and';
            fkOr: LOp := 'or';
            fkXor: LOp := 'xor';
            fkShl: LOp := 'shl';
            fkShr: LOp := 'shr';
          else LOp := 'sar';
          end;
          if K in [fkShl, fkShr, fkSar] then
          begin
            A := Clip(A, B);
            if K = fkSar then A := CastValue('Int64', SignedValue(A, B));
            C := FArena.Bin('and', C, FArena.Const_(31 + 32 * Ord(B = 64), 32));
          end;
          Exit(Clip(FArena.Bin(LOp, A, C), B));
        end;
    end;
  end;

begin
  Result := FlowImmutable(ANode, 0);
  if Result <> nil then Exit;
  LBudget := 96;
  Result := Build(ANode, 0);
end;

function TLifter.FlowMemoryTree(const AInsn, ABits: Integer): TExpr;
var LBudget: Integer;
  LHasBranch: Boolean;

  function SelectValue(const ACode: string; const AOp: TFlowFlagOp; const ABits, ALeft, ARight: Integer; const ATrue, AFalse: TExpr): TExpr;
  var LSource: TFlagSource;
    LCond: TExpr;
    LOk: Boolean;
  begin
    Result := nil;
    if (ATrue = nil) or (AFalse = nil) or not PureExpr(ATrue) or not PureExpr(AFalse) then Exit;
    FillChar(LSource, SizeOf(LSource), 0);
    LSource.Kind := FlagCmp;
    if AOp = foTest then LSource.Kind := FlagTest;
    LSource.Bits := ABits;
    LSource.A := FlowComputed(ALeft); LSource.B := FlowComputed(ARight);
    if (LSource.A = nil) or (LSource.B = nil) then Exit;
    LCond := ConditionFromSource(LSource, ACode, LOk);
    if not LOk or (LCond = nil) or not PureExpr(LCond) then Exit;
    Result := FArena.Select(LCond, ATrue, AFalse);
    Result.Volatile := False;
    Result.SideEffect := False;
    LHasBranch := True;
  end;

  function Bytes(const ABytes: TArray<Integer>; const ADepth: Integer): TExpr;
  var I, N, S, LSource, LBits, LLeft, LRight: Integer;
    V, LValue: UInt64;
    LCode: string;
    LOp: TFlowFlagOp;
    LTrue, LFalse: TArray<Integer>;
    A, B, E: TExpr;
    LWhole, LSplit, LConstant: Boolean;
  begin
    Result := nil;
    if (ADepth > 4) or (LBudget <= 0) or (Length(ABytes) = 0) or (Length(ABytes) > 8) then Exit;
    Dec(LBudget);
    LSource := 0;
    LWhole := True;
    LSplit := False;
    LConstant := True;
    LValue := 0;
    for I := 0 to High(ABytes) do
    begin
      N := FGlobalFlow.MemoryByteVersion(ABytes[I]);
      if N = 0 then Exit;
      if FGlobalFlow.ValueOf(N, V) = fvConstant then LValue := LValue or ((V and $FF) shl (I * 8))
      else
      begin
        LConstant := False;
        if FGlobalFlow.NodeKind(N) = fkPhi then LSplit := True;
      end;
      if FGlobalFlow.NodeKind(N) <> fkMemByte then LWhole := False
      else
      begin
        S := FGlobalFlow.InputVersion(N, 0);
        if I = 0 then LSource := S;
        if (S <> LSource) or (FGlobalFlow.NodeOffset(N) <> I) then LWhole := False;
      end;
    end;
    if LSplit then
    begin
      if not FGlobalFlow.MemoryByteBranches(ABytes, LTrue, LFalse, LCode, LOp, LBits, LLeft, LRight) then Exit;
      A := Bytes(LTrue, ADepth + 1); B := Bytes(LFalse, ADepth + 1);
      Result := SelectValue(LCode, LOp, LBits, LLeft, LRight, A, B);
      if Result <> nil then Result.Bits := Length(ABytes) * 8;
      Exit;
    end;
    if ADepth = 0 then Exit;
    if LConstant then Exit(FArena.Const_(Int64(LValue), Length(ABytes) * 8));
    if LWhole and (LSource <> 0) then
    begin
      E := FlowComputed(LSource);
      if E <> nil then
      begin
        if Length(ABytes) < 8 then E := FArena.Bin('and', E, FArena.Const_(Int64(WidthMask(Length(ABytes) * 8)), 64));
        Exit(E);
      end;
    end;
    for I := 0 to High(ABytes) do
    begin
      N := FGlobalFlow.MemoryByteVersion(ABytes[I]);
      if FGlobalFlow.ValueOf(N, V) = fvConstant then E := FArena.Const_(Int64(V and $FF), 64)
      else
      begin
        if FGlobalFlow.NodeKind(N) <> fkMemByte then Exit(nil);
        E := FlowComputed(FGlobalFlow.InputVersion(N, 0));
        if E = nil then Exit(nil);
        S := FGlobalFlow.NodeOffset(N);
        if S <> 0 then E := FArena.Bin('shr', E, FArena.Const_(S * 8, 32));
        E := FArena.Bin('and', E, FArena.Const_($FF, 64));
      end;
      if I <> 0 then E := FArena.Bin('shl', E, FArena.Const_(I * 8, 32));
      if Result = nil then Result := E else Result := FArena.Bin('or', Result, E);
    end;
  end;

  function Pack(const ANode, ADepth: Integer): TExpr;
  var I, LTrue, LFalse, LBits, LLeft, LRight, LIndex, LCount: Integer;
    LCode: string;
    LOp: TFlowFlagOp;
    LBytes: TArray<Integer>;
    A, B, LSelector, LCond: TExpr;
  begin
    Result := nil;
    if (ANode = 0) or (FGlobalFlow.NodeBits(ANode) <> ABits) then Exit;
    if FGlobalFlow.NodeKind(ANode) = fkMemChoice then
    begin
      if ADepth <> 0 then Exit;
      LIndex := FGlobalFlow.MemoryIndexVersion(AInsn);
      if LIndex <> 0 then
      begin
        LSelector := FlowComputed(LIndex);
        if (LSelector = nil) or not PureExpr(LSelector) then Exit;
        LCount := FGlobalFlow.InputCount(ANode);
        if not (LCount in [2, 4, 8]) then Exit;
        B := Pack(FGlobalFlow.InputVersion(ANode, LCount - 1), 1);
        if (B = nil) or not PureExpr(B) then Exit;
        for I := LCount - 2 downto 0 do
        begin
          A := Pack(FGlobalFlow.InputVersion(ANode, I), 1);
          if (A = nil) or not PureExpr(A) then Exit;
          LCond := FArena.Bin('=', LSelector, FArena.Const_(I, 32));
          B := FArena.Select(LCond, A, B);
          B.Bits := ABits;
          B.Volatile := False;
          B.SideEffect := False;
        end;
        LHasBranch := True;
        Exit(B);
      end;
      if (ADepth <> 0) or not FGlobalFlow.MemoryChoiceBranch(AInsn, ANode, LTrue, LFalse, LCode, LOp, LBits, LLeft, LRight) then Exit;
      A := Pack(LTrue, 1); B := Pack(LFalse, 1);
      Result := SelectValue(LCode, LOp, LBits, LLeft, LRight, A, B);
      if Result <> nil then Result.Bits := ABits;
    end
    else if (FGlobalFlow.NodeKind(ANode) = fkMemPack) and (FGlobalFlow.InputCount(ANode) = ABits div 8) then
    begin
      SetLength(LBytes, ABits div 8);
      for I := 0 to High(LBytes) do LBytes[I] := FGlobalFlow.InputVersion(ANode, I);
      Result := Bytes(LBytes, ADepth);
    end;
  end;

begin
  Result := nil;
  if not (ABits in [8, 16, 32, 64]) then Exit;
  LBudget := 31;
  LHasBranch := False;
  Result := Pack(FGlobalFlow.MemoryLoadVersion(AInsn), 0);
  if not LHasBranch then Result := nil;
end;

function TLifter.FlowMemoryConditional(const AInsn, ABits: Integer): TExpr;
var
  LCode: string;
  LOp: TFlowFlagOp;
  LBits, LLeft, LRight: Integer;
  LTrue, LFalse: UInt64;
  LSource: TFlagSource;
  LCond: TExpr;
  LOk: Boolean;
begin
  Result := nil;
  if not FGlobalFlow.MemoryConditional(AInsn, ABits, LCode, LOp, LBits, LLeft, LRight, LTrue, LFalse) then Exit(FlowMemoryTree(AInsn, ABits));
  FillChar(LSource, SizeOf(LSource), 0);
  LSource.Kind := FlagCmp;
  if LOp = foTest then LSource.Kind := FlagTest;
  LSource.Bits := LBits;
  LSource.A := FlowComputed(LLeft);
  LSource.B := FlowComputed(LRight);
  if (LSource.A = nil) or (LSource.B = nil) then Exit;
  LCond := ConditionFromSource(LSource, LCode, LOk);
  if not LOk or (LCond = nil) or not PureExpr(LCond) then Exit;
  Result := FArena.Select(LCond, FArena.Const_(Int64(LTrue), ABits), FArena.Const_(Int64(LFalse), ABits));
  Result.Bits := ABits;
  Result.Volatile := False;
  Result.SideEffect := False;
end;

procedure TLifter.SeedFlowFlags(const ABlock: Integer);
var
  F, P: TCPUFlag;
  V: UInt64;
  N, B, L, R, K: Integer;
  O: TFlowFlagOp;
  A, C: TExpr;
  Sources: array[TCPUFlag] of record
    Valid: Boolean;
    Op: TFlowFlagOp;
    Bits, Left, Right: Integer;
    A, B: TExpr;
  end;
begin
  FillChar(Sources, SizeOf(Sources), 0);
  for F := Low(TCPUFlag) to High(TCPUFlag) do
  begin
    N := FGlobalFlow.EntryVersion(ABlock, FlowCF + Ord(F));
    if FGlobalFlow.ValueOf(N, V) = fvConstant then
    begin
      SetFlag(F, FlagConstant, FArena.Const_(Int64(V), 32), nil);
      Continue;
    end;
    if not FGlobalFlow.AllScalar or FHaveSelf or not FGlobalFlow.ComparisonSource(N, O, B, L, R) then Continue;
    A := nil;
    C := nil;
    for P := Low(TCPUFlag) to High(TCPUFlag) do
      if Sources[P].Valid and (Sources[P].Op = O) and (Sources[P].Bits = B) and (Sources[P].Left = L) and (Sources[P].Right = R) then
      begin
        A := Sources[P].A;
        C := Sources[P].B;
        Break;
      end;
    if A = nil then
    begin
      A := FlowImmutable(L, 0);
      C := FlowImmutable(R, 0);
    end;
    if (A = nil) or (C = nil) then Continue;
    Sources[F].Valid := True;
    Sources[F].Op := O;
    Sources[F].Bits := B;
    Sources[F].Left := L;
    Sources[F].Right := R;
    Sources[F].A := A;
    Sources[F].B := C;
    K := FlagCmp;
    if O = foTest then K := FlagTest;
    SetFlag(F, K, A, C, B);
  end;
end;

procedure TLifter.InitState(const ABlock: Integer);
var
  R: Integer;
  LRegIndex, LOrigin: Integer;
  LValue: UInt64;
  LSigned: Int64;
  LName: string;
begin
  for R := 0 to 15 do
  begin
    FState[R] := nil;
    FEntryValue[R] := nil;
    FStateBits[R] := FBits;
  end;
  ClearFlags;
  FFpuDepth := 0;
  FNegResult := nil;
  FNegOld := nil;
  FXmmDirty := 0;
  FXmmUsed := 0;
  FXmmZero := 0;
  FLoadReg := -1;
  FLoadAddress := nil;
  FillChar(FXmmInt, SizeOf(FXmmInt), 0);
  FLastCall := nil;
  SetLength(FPending, 0);
  SetLength(FOutArgs, 0);
  FFresh := 0;
  // the entry block: the registers that carry parameters hold their parameter
  if ABlock = 0 then
    for LRegIndex := 0 to High(FArgRegs) do
      if (FCfg.Blocks[0].LiveIn and (Cardinal(1) shl FArgRegs[LRegIndex])) <> 0 then
      begin
        LName := 'p' + IntToStr(LRegIndex + 1);
        // the first parameter of an instance method is Self (it is not listed with the parameters: a method has it without writing it)
        if FHaveSelf and (LRegIndex = 0) then
          LName := 'Self'
        else
          FParams.Add(LName);
        FState[FArgRegs[LRegIndex]] := FArena.Var_(LName);
        FStateBits[FArgRegs[LRegIndex]] := FBits;
      end;
  if (FGlobalFlow <> nil) and FGlobalFlow.CanSeed(ABlock) then
    for R := 0 to 15 do
    begin
      if (R = RegEsp) or (R = RegEbp) or ((FCfg.Blocks[ABlock].LiveIn and (Cardinal(1) shl R)) = 0) then Continue;
      if FGlobalFlow.EntryConstant(ABlock, R, LValue) then
      begin
        LSigned := Int64(LValue);
        if (not FIs64) and (LValue >= $80000000) then LSigned := LSigned - $100000000;
        FEntryValue[R] := FArena.Const_(LSigned, FBits);
      end
      else if FGlobalFlow.AllScalar and not FHaveSelf and FGlobalFlow.EntryOrigin(ABlock, R, LOrigin) then
        for LRegIndex := 0 to High(FArgRegs) do
          if FArgRegs[LRegIndex] = LOrigin then
          begin
            LName := 'p' + IntToStr(LRegIndex + 1);
            if FParams.IndexOf(LName) >= 0 then FEntryValue[R] := FArena.Var_(LName);
            Break;
          end;
    end;
  if (FGlobalFlow <> nil) and FGlobalFlow.CanSeed(ABlock) then SeedFlowFlags(ABlock);
end;

procedure TLifter.LiftBlock(const ABlock: Integer);
var
  LBlock: TBlock;
  K: Integer;
  LReads, LWrites, LLive, LArgs, LFresh: Cardinal;
  LInsn: TAsmInsn;

  function Skipped(const AIndex: Integer): Boolean;
  begin
    Result := FCfg.Role[AIndex] in [irPrologue, irEpilogue, irFrameSet, irFramePop, irFinallyPush, irFinallyReturn, irHandlerStub];
  end;

begin
  LBlock := FCfg.Blocks[ABlock];
  FCurrent := ABlock;
  SetLength(FCurrentStmts, 0);
  InitState(ABlock);
  SetLength(FLiveAfter, LBlock.Last - LBlock.First + 2);
  SetLength(FCallMask, LBlock.Last - LBlock.First + 2);
  // forward: which registers carry the arguments of each call (the callee's, or the ones written since the previous call)
  LFresh := 0;
  for K := LBlock.First to LBlock.Last do
  begin
    FCallMask[K - LBlock.First] := 0;
    if Skipped(K) then
      Continue;
    LInsn := FCfg.Insns[K];
    InsnRegEffects(LInsn, FIs64, LReads, LWrites);
    if LInsn.Mnemonic = 'call' then
    begin
      if not CallReadsMask(LInsn, LArgs) then
        LArgs := LArgs or UnknownCallArgs(LFresh, FIs64, LInsn);
      FCallMask[K - LBlock.First] := LArgs;
      LFresh := 0;
    end
    else
      LFresh := LFresh or LWrites;
  end;
  // backwards: what is alive after each instruction
  LLive := LBlock.LiveOut;
  for K := LBlock.Last downto LBlock.First do
  begin
    FLiveAfter[K - LBlock.First] := LLive;
    if Skipped(K) then
      Continue;
    LInsn := FCfg.Insns[K];
    FCfg.EffectsAt(K, LReads, LWrites);
    if LInsn.Mnemonic = 'call' then
      LReads := LReads or FCallMask[K - LBlock.First];
    LLive := (LLive and not LWrites) or LReads;
  end;
  for K := LBlock.First to LBlock.Last do
  begin
    if Skipped(K) then
    begin
      if not FlagNeutral(FCfg.Insns[K].Mnemonic) then ClearFlags;
      Continue;
    end;
    FRel := K - LBlock.First;
    if (Length(LBlock.CaseTargets) > 0) and (FTableIndex[LBlock.Last] > 0) and (K = FTableLoad[LBlock.Last]) then
      FTableSelector[LBlock.Last] := SaveInTemp(GetReg(FTableIndex[LBlock.Last] - 1, FBits, False));
    LiftInsn(K);
  end;
  FinishBlock(ABlock);
end;

// (old and not $FF) or (x and $FF) -> x, the same for 16 bits
function LowPartOnly(const AExpr: TExpr): TExpr;
var
  LOld, LNew: TExpr;
begin
  Result := AExpr;
  if (AExpr.Kind <> xBin) or (AExpr.Name <> 'or') then
    Exit;
  LOld := AExpr.A;
  LNew := AExpr.B;
  if (LOld.Kind = xBin) and (LOld.Name = 'and') and IsConst(LOld.B) and (LNew.Kind = xBin) and (LNew.Name = 'and') and IsConst(LNew.B) then
  begin
    if ((LOld.B.Value = -256) or (LOld.B.Value = $FFFFFF00)) and (LNew.B.Value = $FF) then
      Result := LNew.A
    else if ((LOld.B.Value = -65536) or (LOld.B.Value = $FFFF0000)) and (LNew.B.Value = $FFFF) then
      Result := LNew.A;
  end;
end;

procedure TLifter.FinishBlock(const ABlock: Integer);
var
  LBlock: TBlock;
  LLast: TAsmInsn;
  R: Integer;
  LCode: string;
  LOk, LFree: Boolean;
  LResult, LCond, LMark, LTemp: TExpr;
  LTargets, LValues: TArray<TExpr>;
  LCount, K, J, LPick: Integer;
begin
  LBlock := FCfg.Blocks[ABlock];
  LLast := FCfg.Insns[LBlock.Last];
  FlushFpu(LLast.Address);
  FlushXmmInt;
  FBlocks[ABlock].Cond := nil;
  FBlocks[ABlock].CondNote := '';
  FBlocks[ABlock].ReturnValue := nil;
  // the condition of a conditional jump, from the flags of this block
  if (LBlock.Kind = bkCond) then
  begin
    LCode := CondOf(LLast.Mnemonic);
    if Copy(LLast.Mnemonic, 1, 4) = 'loop' then
    begin
      FBlocks[ABlock].CondNote := LLast.Text;
    end
    else if LCode = 'cxz' then
      FBlocks[ABlock].Cond := FArena.Bin('=', GetReg(RegEcx, FBits, False), FArena.Const_(0, 32))
    else
    begin
      FBlocks[ABlock].Cond := ConditionOf(LCode, LOk);
      if not LOk then
      begin
        FBlocks[ABlock].Cond := nil;
        FBlocks[ABlock].CondNote := LLast.Text + '   (the flags were not set in this block, or not by a comparison)';
      end;
    end;
  end;
  // a jump through a table: the index
  if (LBlock.Kind = bkIndirect) and (Length(LBlock.CaseTargets) > 0) then
    FBlocks[ABlock].Cond := FTableSelector[LBlock.Last];
  // a ret: what is returned (a Double: xmm0 was written in this block and eax was not)
  if (LBlock.Kind = bkRet) and ((LLast.Mnemonic = 'ret') or (LLast.Mnemonic = 'retn')) and ((FXmmDirty and 1) <> 0) and ((FXmmUsed and 1) = 0) and ((not FCfg.ReturnsValue) or (FState[RegEax] = nil)) then
  begin
    FBlocks[ABlock].ReturnValue := XmmVar('xmm0');
    FFloatResult := True;
  end
  else if (LBlock.Kind = bkRet) and ((LLast.Mnemonic = 'ret') or (LLast.Mnemonic = 'retn')) and FCfg.ReturnsValue then
  begin
    LResult := GetReg(RegEax, FBits, False);
    // only al (or ax) was written: a result of one byte (or two); the rest of eax is whatever it was
    if FCfg.LowReturn then
      LResult := LowPartOnly(LResult)
    else if FIs64 and (FStateBits[RegEax] = 32) and (LResult.Kind = xDeref) and (LResult.Bits = 32) then
      LResult := FArena.Bin('and', LResult, FArena.Const_($FFFFFFFF, 64));
    FBlocks[ABlock].ReturnValue := LResult;
  end;
  // The registers that are alive at the end and hold more than their own variable are assigned. The condition and the returned value were built from the values that
  // the registers hold; they are written in terms of the registers after the assignments, and a register that is still named by its old value is saved first.
  LCount := 0;
  for R := 0 to 15 do
  begin
    if (R = RegEsp) or (R = RegEbp) then
      Continue;
    if (FState[R] <> nil) and ((LBlock.LiveOut and (Cardinal(1) shl R)) <> 0) and not SameExpr(RegVar(R), FState[R]) then
    begin
      SetLength(LTargets, LCount + 1);
      SetLength(LValues, LCount + 1);
      LTargets[LCount] := RegVar(R);
      LValues[LCount] := FState[R];
      Inc(LCount);
    end;
  end;
  LCond := FBlocks[ABlock].Cond;
  LResult := FBlocks[ABlock].ReturnValue;
  // 1. a part that is the value of an assigned register becomes the register (marked, so that step 2 does not take it for the old value)
  for K := 0 to LCount - 1 do
    if LValues[K].Kind in [xBin, xUn, xDeref, xCall, xIndex] then
    begin
      LMark := FArena.Var_('<new>' + LTargets[K].Name);
      LCond := ReplaceExpr(FArena, LCond, LValues[K], LMark);
      LResult := ReplaceExpr(FArena, LResult, LValues[K], LMark);
    end;
  // 2. what still names a register that is assigned means its old value
  for K := 0 to LCount - 1 do
    if ExprHasVar(LCond, LTargets[K].Name) or ExprHasVar(LResult, LTargets[K].Name) then
    begin
      LTemp := FArena.Var_(FArena.NewTemp);
      FVars.Add(LTemp.Name);
      AddStmt(FCurrentStmts, FArena.Assign(LTemp, LTargets[K]));
      LCond := ReplaceExpr(FArena, LCond, LTargets[K], LTemp);
      LResult := ReplaceExpr(FArena, LResult, LTargets[K], LTemp);
    end;
  for K := 0 to LCount - 1 do
  begin
    LMark := FArena.Var_('<new>' + LTargets[K].Name);
    LCond := ReplaceExpr(FArena, LCond, LMark, LTargets[K]);
    LResult := ReplaceExpr(FArena, LResult, LMark, LTargets[K]);
  end;
  FBlocks[ABlock].Cond := LCond;
  FBlocks[ABlock].ReturnValue := LResult;
  // 3. the assignments in an order in which no assignment reads a register that an earlier one wrote
  while LCount > 0 do
  begin
    LPick := -1;
    for K := 0 to LCount - 1 do
    begin
      LFree := True;
      for J := 0 to LCount - 1 do
        if (J <> K) and ExprHasVar(LValues[J], LTargets[K].Name) then
          LFree := False;
      if LFree then
      begin
        LPick := K;
        Break;
      end;
    end;
    if LPick < 0 then
    begin
      // a cycle (a swap): the first register is saved in a temporary
      LTemp := FArena.Var_(FArena.NewTemp);
      FVars.Add(LTemp.Name);
      AddStmt(FCurrentStmts, FArena.Assign(LTemp, LTargets[0]));
      for J := 1 to LCount - 1 do
        LValues[J] := ReplaceExpr(FArena, LValues[J], LTargets[0], LTemp);
      LPick := 0;
    end;
    AddStmt(FCurrentStmts, FArena.Assign(LTargets[LPick], LValues[LPick]));
    for K := LPick to LCount - 2 do
    begin
      LTargets[K] := LTargets[K + 1];
      LValues[K] := LValues[K + 1];
    end;
    Dec(LCount);
  end;
  if Length(FPending) > 0 then
    FNotes.Add('block at 0x' + IntToHex(LBlock.Start, 1) + ': ' + IntToStr(Length(FPending)) + ' pushed value(s) are not used before the block ends');
  FBlocks[ABlock].Stmts := FCurrentStmts;
end;

procedure TLifter.SetBlockCond(const ABlock: Integer; const ACond: TExpr);
begin
  FBlocks[ABlock].Cond := ACond;
end;

procedure TLifter.Run;
var
  I, J: Integer;
  LHasDirectCall: Boolean;
begin
  if FCfg.BlockCount = 0 then
  begin
    FNotes.Add('the routine has no instructions');
    Exit;
  end;
  ComputeEspDepth;
  FindStableSlots;
  FindSelfCopies;
  FindSavePairs;
  FindXmmSaves;
  FHasStd := False;
  FHasFldcw := False;
  FFpuNoted := False;
  for I := 0 to High(FCfg.Insns) do
  begin
    if FCfg.Insns[I].Mnemonic = 'std' then
      FHasStd := True;
    if FCfg.Insns[I].Mnemonic = 'fldcw' then
      FHasFldcw := True;
  end;
  SetLength(FBlocks, FCfg.BlockCount);
  LHasDirectCall := False;
  if (FCtx <> nil) and FCtx.HasRoutineSource then
    for I := 0 to High(FCfg.Insns) do
      if (FCfg.Insns[I].Mnemonic = 'call') and (FCfg.Insns[I].OpCount = 1) and (FCfg.Insns[I].Ops[0].Kind = okRel) then
      begin
        LHasDirectCall := True;
        Break;
      end;
  if LHasDirectCall and not FCfg.HasExceptionHandlers then
  begin
    FCtx.BeginRoutine;
    FGlobalFlow := TScalarFlow.Create(FCfg, False, 250000, 1000000, FCtx.ScalarCallAt);
  end
  else if not FCfg.HasExceptionHandlers and ((FCfg.BlockCount > 1) or TStackMemoryLayout.Candidate(FCfg)) then FGlobalFlow := TScalarFlow.Create(FCfg, FCtx = nil);
  FMemoryOrigins := (FGlobalFlow <> nil) and FGlobalFlow.MemoryEvidenceComplete and not FHaveSelf;
  if FMemoryOrigins and FIs64 then
    for I := 0 to High(FCfg.Insns) do
      for J := 0 to FCfg.Insns[I].OpCount - 1 do
        if (FCfg.Insns[I].Ops[J].Kind = okMem) and (FCfg.Insns[I].Ops[J].Base = RegEbp) then FMemoryOrigins := False;
  try
    for I := 0 to FCfg.BlockCount - 1 do
      if FCfg.Blocks[I].Reachable then LiftBlock(I);
  finally
    FreeAndNil(FGlobalFlow);
  end;
  FNotes.AddStrings(FCfg.Notes);
  InlineTemps;
end;

// ---------------------------------------------------------------------------------------------------------------------------------------------
// temporaries that are used once, right after they are made

function CountUses(const AExpr: TExpr; const AName: string): Integer;
var
  I: Integer;
begin
  Result := 0;
  if AExpr = nil then
    Exit;
  if (AExpr.Kind = xVar) and (AExpr.Name = AName) then
    Exit(1);
  Result := CountUses(AExpr.A, AName) + CountUses(AExpr.B, AName);
  for I := 0 to High(AExpr.Args) do
    Inc(Result, CountUses(AExpr.Args[I], AName));
end;

function Substitute(const AArena: TPseudoArena; const AExpr: TExpr; const AName: string; const AWith: TExpr): TExpr;
var
  I: Integer;
  LArgs: TArray<TExpr>;
  LA, LB: TExpr;
begin
  if AExpr = nil then
    Exit(nil);
  if (AExpr.Kind = xVar) and (AExpr.Name = AName) then
    Exit(AWith);
  case AExpr.Kind of
    xAddr: Result := AArena.Addr(Substitute(AArena, AExpr.A, AName, AWith));
    xDeref: Result := AArena.Deref(Substitute(AArena, AExpr.A, AName, AWith), AExpr.Bits);
    xIndex: Result := AArena.Index(Substitute(AArena, AExpr.A, AName, AWith), Substitute(AArena, AExpr.B, AName, AWith), AExpr.Bits);
    xUn: Result := AArena.Un(AExpr.Name, Substitute(AArena, AExpr.A, AName, AWith));
    xBin:
      begin
        LA := Substitute(AArena, AExpr.A, AName, AWith);
        LB := Substitute(AArena, AExpr.B, AName, AWith);
        if (LA = AExpr.A) and (LB = AExpr.B) then
          Exit(AExpr);
        Result := AArena.Bin(AExpr.Name, LA, LB);
        Result.Unsigned := AExpr.Unsigned;
        Result.Bits := AExpr.Bits;
      end;
    xCall:
      begin
        SetLength(LArgs, Length(AExpr.Args));
        for I := 0 to High(AExpr.Args) do
          LArgs[I] := Substitute(AArena, AExpr.Args[I], AName, AWith);
        if AExpr.A <> nil then
          Result := AArena.CallOn(Substitute(AArena, AExpr.A, AName, AWith), AExpr.Name, LArgs)
        else
          Result := AArena.Call(AExpr.Name, LArgs);
      end;
  else
    Result := AExpr;
  end;
end;

procedure TLifter.InlineTemps;
var
  LUses: TStringList;
  B, K, I: Integer;
  S, LNext: TStmt;
  LName: string;
  LCount: Integer;
begin
  // the temporaries by name, then how often each one is used in all statements and conditions
  LUses := TStringList.Create;
  try
    for I := 0 to FVars.Count - 1 do
      if (Length(FVars[I]) > 1) and (FVars[I][1] = 't') and CharInSet(FVars[I][2], ['0'..'9']) then
        LUses.AddObject(FVars[I], TObject(0));
    for B := 0 to High(FBlocks) do
    begin
      for K := 0 to High(FBlocks[B].Stmts) do
      begin
        S := FBlocks[B].Stmts[K];
        for I := 0 to LUses.Count - 1 do
        begin
          LCount := CountUses(S.Value, LUses[I]);
          // a store through an expression reads the temporary in the address; the assignment to the temporary itself is not a use
          if (S.Target <> nil) and (S.Target.Kind <> xVar) then
            Inc(LCount, CountUses(S.Target, LUses[I]));
          LUses.Objects[I] := TObject(NativeInt(LUses.Objects[I]) + LCount);
        end;
      end;
      for I := 0 to LUses.Count - 1 do
        LUses.Objects[I] := TObject(NativeInt(LUses.Objects[I]) + CountUses(FBlocks[B].Cond, LUses[I]) + CountUses(FBlocks[B].ReturnValue, LUses[I]));
    end;
    // a temporary that is made by a statement and used once, in the statement or the condition right behind it, moves into that place
    for B := 0 to High(FBlocks) do
    begin
      K := 0;
      while K <= High(FBlocks[B].Stmts) do
      begin
        S := FBlocks[B].Stmts[K];
        if (S.Kind = sAssign) and (S.Target <> nil) and (S.Target.Kind = xVar) and (LUses.IndexOf(S.Target.Name) >= 0) and
          (NativeInt(LUses.Objects[LUses.IndexOf(S.Target.Name)]) = 1) then
        begin
          LName := S.Target.Name;
          if K < High(FBlocks[B].Stmts) then
          begin
            LNext := FBlocks[B].Stmts[K + 1];
            // the expression moves behind the statement that made it: nothing else in the statement may read memory or call something that the expression depends on
            // (the order of the parts of one expression is not fixed in Pascal), unless the expression is free of both
            if (CountUses(LNext.Value, LName) = 1) and (LNext.Kind in [sAssign, sCall]) and not ((LNext.Target <> nil) and (CountUses(LNext.Target, LName) > 0)) and
              ((not S.Value.Volatile and not S.Value.SideEffect) or ((CallCountOutside(LNext.Value, LName) = 0) and (CallCount(LNext.Target) = 0))) then
            begin
              LNext.Value := Substitute(FArena, LNext.Value, LName, S.Value);
              MergeOrigins(LNext, S);
              Delete(FBlocks[B].Stmts, K, 1);
              Continue;
            end;
          end
          else if (CountUses(FBlocks[B].Cond, LName) = 1) and ((not S.Value.Volatile and not S.Value.SideEffect) or (CallCountOutside(FBlocks[B].Cond, LName) = 0)) then
          begin
            FBlocks[B].Cond := Substitute(FArena, FBlocks[B].Cond, LName, S.Value);

            Delete(FBlocks[B].Stmts, K, 1);
            Continue;
          end
          else if (CountUses(FBlocks[B].ReturnValue, LName) = 1) and ((not S.Value.Volatile and not S.Value.SideEffect) or
            (CallCountOutside(FBlocks[B].ReturnValue, LName) = 0)) then
          begin
            FBlocks[B].ReturnValue := Substitute(FArena, FBlocks[B].ReturnValue, LName, S.Value);
            Delete(FBlocks[B].Stmts, K, 1);
            Continue;
          end;
        end;
        Inc(K);
      end;
    end;
  finally
    LUses.Free;
  end;
end;

end.
