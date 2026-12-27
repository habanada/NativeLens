// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Flow;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Memory;

const
  FlowCF = 16;
  FlowZF = 17;
  FlowSF = 18;
  FlowOF = 19;
  FlowPF = 20;
  FlowLastSlot = FlowPF;

type
  TFlowFlagOp = (foAdd, foSub, foAnd, foOr, foXor, foTest, foNeg, foShl, foShr, foSar, foBit,
    foPopCount, foLeadingZeros, foTrailingZeros, foScan, foCarryAdd, foCarrySub);
  TFlowCondition = (fcEqual, fcNotEqual, fcBelow, fcAboveEqual, fcBelowEqual, fcAbove, fcLess, fcGreaterEqual,
    fcLessEqual, fcGreater, fcSign, fcNotSign, fcOverflow, fcNotOverflow, fcParity, fcNotParity);
  TFlowKind = (fkInput, fkOpaque, fkConst, fkPhi, fkExtract, fkInsert, fkSignExtend, fkZeroExtend,
    fkAdd, fkSub, fkMul, fkAnd, fkOr, fkXor, fkNeg, fkNot, fkShl, fkShr, fkSar, fkSelect,
    fkBitSet, fkBitReset, fkBitFlip, fkPopCount, fkLeadingZeros, fkTrailingZeros, fkBitScanReverse, fkBitScanForward, fkByteSwap, fkFlag, fkFlagInvert, fkCondition, fkCarryAdd, fkCarrySub, fkConditional, fkObserve, fkMemPack, fkMemByte, fkMemChoice,
    fkMulHigh, fkSignedMulHigh, fkMulOverflow, fkRol, fkRor, fkRcl, fkRcr, fkRotateFlag, fkDivideFault, fkDivideQuotient, fkDivideRemainder);
  TFlowValue = (fvPending, fvConstant, fvOrigin, fvUnknown, fvOriginByte);
  TFlowState = array[0..FlowLastSlot] of Integer;
  TFlowDivisionPath = (fdpNormal, fdpFault);
  TFlowDivisionEffect = record
    Fault, Quotient, Remainder, Bits: Integer;
    Signed: Boolean;
  end;
  TFlowTrapEdgeKind = (fteNormal, fteBoundary, fteDivideFault, fteUnmodeledDivision, fteMemoryReadFault, fteMemoryWriteFault, fteUnmodeledInstruction);
  TFlowTrapEdge = record
    Kind: TFlowTrapEdgeKind;
    Target, Guard, Operation, AccessBits: Integer;
  end;
  TFlowTrapValue = record
    Kind: TFlowValue;
    Value: UInt64;
  end;
  TFlowMicroStore = record
    Active, Direct, Synthetic: Boolean;
    Bits: Integer;
    Kind: TFlowKind;
    Operand: TOperand;
  end;
  TFlowTypeUse = (tuAddressBase, tuAddressIndex, tuSignedCompare, tuUnsignedCompare, tuSignedExtend, tuUnsignedExtend,
    tuAccess8, tuAccess16, tuAccess32, tuAccess64);
  TFlowTypeUses = set of TFlowTypeUse;
  TFlowTypeEvidence = record
    Bits: Integer;
    Direct, Observed: TFlowTypeUses;
    MixedIntegerInterpretation: Boolean;
  end;
  TFlowTypeKind = (ftUnknown, ftSigned, ftUnsigned, ftMixedInteger, ftIndex, ftAddress, ftAmbiguous);
  TFlowTypeCandidate = record
    Bits: Integer;
    Kind: TFlowTypeKind;
    Observed: TFlowTypeUses;
  end;
  TFlowInduction = record
    Header, Latch, Reg, Bits, InitialNode, UpdateNode: Integer;
    Descending, InitialKnown, BoundKnown, TripCountKnown: Boolean;
    Condition: string;
    Initial, Step, Bound, TripCount, FinalValue: UInt64;
    PreTest, BoundInvariant, TripCountIsBound: Boolean;
    BoundNode: Integer;
  end;
  TFlowNode = record
    Kind: TFlowKind;
    Block, Insn, Reg, Bits, Offset: Integer;
    Inputs: TArray<Integer>;
    ValueKind: TFlowValue;
    Value: UInt64;
  end;
  TFlowEdge = record
    User, Next: Integer;
  end;

  TFlowCallSummary = record
    Width: Integer;
    InputMask: Cardinal;
    Nodes: TArray<TFlowNode>;
    Outputs: TFlowState;
    TypesIncluded: Boolean;
    TypeInputs: array[0..15, 0..4] of TFlowTypeUses;
    TypeReturn: TFlowTypeCandidate;
  end;
  TFlowCallLookup = function(const AAddress: UInt64; const AIs64: Boolean; out ASummary: TFlowCallSummary): Boolean of object;
  TFlowRoutineSource = function(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean of object;

  TScalarFlow = class
  private
    FCfg: TCfg;
    FCallLookup: TFlowCallLookup;
    FNodes: TArray<TFlowNode>;
    FHeads, FRoots, FValueNumbers: TArray<Integer>;
    FTypeDirect, FTypeUses, FTypeCommon, FCallTypeSeeds: TArray<TFlowTypeUses>;
    FTypesReady: Boolean;
    FTypedReturns: TArray<Boolean>;
    FInputSlices: array[0..15, 0..3] of TFlowTypeUses;
    FEdges: TArray<TFlowEdge>;
    FEntry, FExit, FBefore, FAfter: TArray<TFlowState>;
    FSeedable: TArray<Boolean>;
    FDivisions: TArray<TFlowDivisionEffect>;
    FAnalyzeDivision: Boolean;
    FTrapReady, FTrapMemory, FTrapValuesReady: Boolean;
    FTrapValues: TArray<TFlowTrapValue>;
    FTrapReachable: TArray<Boolean>;
    FTrapEdges: TArray<TArray<TFlowTrapEdge>>;
    FTrapPhiInputs: TArray<TArray<Boolean>>;
    FMemory: TStackMemoryLayout;
    FMemEntry, FMemExit: TArray<TArray<Integer>>;
    FMemCurrent, FMemLoads: TArray<Integer>;
    FMemUnknown: Integer;
    FCount, FEdgeCount, FWidth, FRegisters, FNodeLimit, FEdgeLimit: Integer;
    FReady, FAllowAddressConstants, FCompleteFlow, FAllScalar, FLowerable, FAllSummary, FSummarySafe: Boolean;
    FBlock, FInsn: Integer;
    function AddNode(const AKind: TFlowKind; const AReg, ABits, AOffset: Integer; const AInputs: array of Integer; const AValue: UInt64 = 0): Integer;
    function Constant(const AValue: UInt64; const ABits: Integer): Integer;
    function RegisterOperand(const AOp: TOperand): Boolean;
    function TrackedSlot(const ASlot: Integer): Boolean;
    function SlotBits(const ASlot: Integer): Integer;
    function OperandMask(const AOp: TOperand): Cardinal;
    procedure UnknownRegister(const AReg: Integer; var AState: TFlowState);
    function Source(const AOp: TOperand; const ABits: Integer; const AState: TFlowState): Integer;
    procedure WriteRegister(const AOp: TOperand; const ASource: Integer; var AState: TFlowState);
    procedure Observe(const AState: TFlowState; const AMask: Cardinal);
    procedure Opaque(var AState: TFlowState);
    procedure UnknownFlags(var AState: TFlowState; const AMask: Cardinal = $1F0000);
    function ConditionNode(const ACode: string; const AState: TFlowState): Integer;
    procedure TransferFlags(const AInsn: TAsmInsn; const ABefore: TFlowState; var AState: TFlowState);
    function EvaluateFlag(const ANode: Integer; out AValue: UInt64): TFlowValue;
    function EvaluateCondition(const ANode: Integer; out AValue: UInt64): TFlowValue;
    function ScalarLea(const ADest, AAddress: TOperand; var AState: TFlowState): Boolean;
    function TransferCall(const AInsn: TAsmInsn; var AState: TFlowState): Boolean;
    function Transfer(const AInsn: TAsmInsn; var AState: TFlowState): Boolean;
    function TransferMicro(const AInsn: TAsmInsn; var AState: TFlowState; out AStore: TFlowMicroStore): Boolean;
    function ReadStack(const AInsn: Integer): Integer;
    function MemoryBranch(const ABlock, APred, AQred: Integer; out ATrueFirst: Boolean; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
    procedure UpdateMemory(const AInsn: Integer; const ABefore: TFlowState; const ARecognized: Boolean; const AMicroStore: TFlowMicroStore);
    function ValidInstructionLayout: Boolean;
    procedure Build;
    procedure Solve;
    procedure ComputeRoots;
    procedure BuildValueNumbers;
    function TypeValueBits(const ANode: Integer): Integer;
    function TypeAddress(const AOp: TOperand): Boolean;
    procedure BuildTypeEvidence;
    procedure BuildTypeCandidates;
    procedure SeedCallType(const ANode: Integer; const AUses: TFlowTypeUses);
    function Evaluate(const ANode: Integer; out AValue: UInt64): TFlowValue;
    function BuildTrapFlowCore(const AIncludeMemory: Boolean): Boolean;
    procedure Reset;
    procedure Initialize(const ACfg: TCfg; const AAllowAddressConstants: Boolean; const ANodeLimit, AEdgeLimit: Integer; const ACallLookup: TFlowCallLookup);
  public
    constructor Create(const ACfg: TCfg; const AAllowAddressConstants: Boolean = True; const ANodeLimit: Integer = 250000; const AEdgeLimit: Integer = 1000000; const ACallLookup: TFlowCallLookup = nil);
    constructor CreateDivisionAnalysis(const ACfg: TCfg; const AAllowAddressConstants: Boolean = True; const ANodeLimit: Integer = 250000; const AEdgeLimit: Integer = 1000000);
    destructor Destroy; override;
    function DivisionEffect(const AInsn: Integer; out AEffect: TFlowDivisionEffect): Boolean;
    function DivisionState(const AInsn: Integer; const APath: TFlowDivisionPath; out AState: TFlowState): Boolean;
    function BuildTrapFlow: Boolean;
    function BuildMemoryTrapFlow: Boolean;
    function BuildTrapValues: Boolean;
    function TrapValueOf(const ANode: Integer; out AValue: UInt64): TFlowValue;
    function TrapReachable(const AInsn: Integer): Boolean;
    function TrapEdgeCount(const AInsn: Integer): Integer;
    function TrapEdge(const AInsn, AIndex: Integer; out AEdge: TFlowTrapEdge): Boolean;
    function TrapEdgeState(const AInsn, AIndex: Integer; out AState: TFlowState): Boolean;
    function TrapPhiInput(const ANode, AIndex: Integer; out AReachable: Boolean): Boolean;
    function TryCallSummary(out ASummary: TFlowCallSummary; const AIncludeTypes: Boolean = False): Boolean;
    function CallConstant(const AInsn, AReg: Integer; out AValue: UInt64): Boolean;
    function MemoryLoadVersion(const AInsn: Integer): Integer;
    function MemoryIndexVersion(const AInsn: Integer): Integer;
    function MemoryEntryVersion(const ABlock, AOffset: Integer): Integer;
    function MemoryConstant(const AInsn, ABits: Integer; out AValue: UInt64): Boolean;
    function MemoryConditional(const AInsn, ABits: Integer; out ACode: string; out AOp: TFlowFlagOp;
      out ACompareBits, ALeft, ARight: Integer; out ATrue, AFalse: UInt64): Boolean;
    function ScalarPhiInputs(const ANode: Integer; out ATrue, AFalse: Integer; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
    function MemoryByteVersion(const ANode: Integer): Integer;
    function MemoryByteBranches(const ABytes: TArray<Integer>; out ATrue, AFalse: TArray<Integer>; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
    function MemoryChoiceBranch(const AInsn, ANode: Integer; out ATrue, AFalse: Integer; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
    function MemoryStorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
    function MemoryArrayEvidence(const AInsn: Integer; out AArray: TMemoryArrayEvidence): Boolean;
    function MemoryAggregateSlot(const AInsn: Integer; out AArray: TMemoryArrayEvidence; out ADisp, AElement: Integer): Boolean;
    function MemorySlotDisplacement(const AInsn, ABits: Integer; out ADisp: Integer): Boolean;
    function MemoryEvidenceComplete: Boolean;
    function EntryVersion(const ABlock, AReg: Integer): Integer;
    function ExitVersion(const ABlock, AReg: Integer): Integer;
    function BeforeVersion(const AInsn, AReg: Integer): Integer;
    function AfterVersion(const AInsn, AReg: Integer): Integer;
    function NodeKind(const ANode: Integer): TFlowKind;
    function NodeBits(const ANode: Integer): Integer;
    function NodeOffset(const ANode: Integer): Integer;
    function CanonicalVersion(const ANode: Integer): Integer;
    function ValueNumber(const ANode: Integer): Integer;
    function ComparisonSource(const ANode: Integer; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
    function InputCount(const ANode: Integer): Integer;
    function InputVersion(const ANode, AIndex: Integer): Integer;
    function UserCount(const ANode: Integer): Integer;
    function FirstUse(const ANode: Integer): Integer;
    function NextUse(const AEdge: Integer): Integer;
    function UseNode(const AEdge: Integer): Integer;
    function DefinitionLocation(const ANode: Integer; out ABlock, AInsn, AReg: Integer): Boolean;
    function ValueOf(const ANode: Integer; out AValue: UInt64): TFlowValue;
    function TypeEvidenceAvailable: Boolean;
    function TypeEvidence(const ANode: Integer): TFlowTypeEvidence;
    function TypeCandidate(const ANode: Integer): TFlowTypeCandidate;
    function ReturnRegisterCandidate: TFlowTypeCandidate;
    function ReturnRegisterZeroUpper32: Boolean;
    function InputRegisterLow32Only(const AReg: Integer): Boolean;
    function Win64EntrySlotMask: Cardinal;
    function LoopInduction(const ABlock, AReg: Integer; out AInfo: TFlowInduction): Boolean;
    function CallReturnRegisterCandidate(const AInsn: Integer): TFlowTypeCandidate;
    function InputTypeEvidence(const AReg: Integer): TFlowTypeEvidence;
    function InputSliceTypeEvidence(const AReg, ABits, AOffset: Integer): TFlowTypeEvidence;
    function CanSeed(const ABlock: Integer): Boolean;
    function EntryConstant(const ABlock, AReg: Integer; out AValue: UInt64): Boolean;
    function EntryOrigin(const ABlock, AReg: Integer; out AOrigin: Integer): Boolean;
    property AllScalar: Boolean read FAllScalar;
    property Ready: Boolean read FReady;
    property NodeCount: Integer read FCount;
    property EdgeCount: Integer read FEdgeCount;
  end;

function ResolveTypeEvidence(const ABits: Integer; const AUses: TFlowTypeUses): TFlowTypeCandidate;

implementation

uses NativeLens.Pseudo.MicroIR, NativeLens.Pseudo.MicroEval;

type
  EFlowLimit = class(Exception);
  TFlowValueKey = record
    Kind: TFlowKind;
    Bits, Offset, Width, Left, Right: Integer;
    Value: UInt64;
  end;

function MaskOf(const ABits: Integer): UInt64;
begin
  if ABits = 64 then Result := High(UInt64)
  else Result := (UInt64(1) shl ABits) - 1;
end;

function ModularAdd(const A, B: UInt64): UInt64;
var
  LLow, LHigh: UInt64;
begin
  LLow := (A and $FFFFFFFF) + (B and $FFFFFFFF);
  LHigh := (A shr 32) + (B shr 32) + (LLow shr 32);
  Result := ((LHigh and $FFFFFFFF) shl 32) or (LLow and $FFFFFFFF);
end;

function ModularMul(const A, B: UInt64): UInt64;
var
  LA, LB, LLow, LHigh: UInt64;
begin
  LA := A and $FFFFFFFF;
  LB := B and $FFFFFFFF;
  LLow := LA * LB;
  LHigh := (LLow shr 32) + (((A shr 32) * LB) and $FFFFFFFF) + ((LA * (B shr 32)) and $FFFFFFFF);
  Result := ((LHigh and $FFFFFFFF) shl 32) or (LLow and $FFFFFFFF);
end;

function ModularMulHigh(A, B: UInt64; const Bits: Integer; const Signed: Boolean): UInt64;
var M, P0, P1, P2, P3, Carry: UInt64;
begin
  M := MaskOf(Bits); A := A and M; B := B and M;
  if Bits < 64 then Result := (A * B) shr Bits
  else
  begin
    P0 := (A and $FFFFFFFF) * (B and $FFFFFFFF);
    P1 := (A and $FFFFFFFF) * (B shr 32);
    P2 := (A shr 32) * (B and $FFFFFFFF);
    P3 := (A shr 32) * (B shr 32);
    Carry := (P0 shr 32) + (P1 and $FFFFFFFF) + (P2 and $FFFFFFFF);
    Result := ModularAdd(ModularAdd(P3, P1 shr 32), ModularAdd(P2 shr 32, Carry shr 32));
  end;
  if Signed then
  begin
    if (A shr (Bits - 1)) <> 0 then Result := ModularAdd(Result, ModularAdd(not B, 1));
    if (B shr (Bits - 1)) <> 0 then Result := ModularAdd(Result, ModularAdd(not A, 1));
  end;
  Result := Result and M;
end;

function FlowRotateCount(const K: TFlowKind; const Masked, Bits: Integer): Integer;
begin
  if K in [fkRcl, fkRcr] then Result := Masked mod (Bits + 1)
  else Result := Masked mod Bits;
end;

function TScalarFlow.ValidInstructionLayout: Boolean;
var
  I, K: Integer;
  B: TBlock;
  N: TAsmInsn;
  LNext: UInt64;
begin
  Result := False;
  if (Length(FCfg.Order) = 0) or (FCfg.Blocks[0].Start <> FCfg.StartAddress) then Exit;
  LNext := FCfg.StartAddress;
  for K := 0 to High(FCfg.Insns) do
  begin
    N := FCfg.Insns[K];
    if (N.Size < 1) or (N.Size > 15) or (N.Address < LNext) or (N.Address >= FCfg.EndAddress) or
      (UInt64(N.Size) > FCfg.EndAddress - N.Address) then Exit;
    LNext := N.Address + UInt64(N.Size);
  end;
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Blocks[FCfg.Order[I]];
    for K := B.First to B.Last - 1 do
      if FCfg.Insns[K + 1].Address <> FCfg.Insns[K].Address + UInt64(FCfg.Insns[K].Size) then Exit;
    N := FCfg.Insns[B.Last];
    LNext := N.Address + UInt64(N.Size);
    if B.Kind = bkFall then
    begin
      if (Length(B.Succ) <> 1) or (FCfg.Blocks[B.Succ[0]].Start <> LNext) then Exit;
    end
    else if B.Kind = bkCond then
    begin
      if (Length(B.Succ) <> 2) or (FCfg.Blocks[B.Succ[1]].Start <> LNext) then Exit;
    end
    else if IsCondJump(N.Mnemonic) then Exit;
  end;
  Result := True;
end;

constructor TScalarFlow.Create(const ACfg: TCfg; const AAllowAddressConstants: Boolean; const ANodeLimit, AEdgeLimit: Integer; const ACallLookup: TFlowCallLookup);
begin
  inherited Create;
  Initialize(ACfg, AAllowAddressConstants, ANodeLimit, AEdgeLimit, ACallLookup);
end;

constructor TScalarFlow.CreateDivisionAnalysis(const ACfg: TCfg; const AAllowAddressConstants: Boolean; const ANodeLimit, AEdgeLimit: Integer);
begin
  inherited Create;
  FAnalyzeDivision := True;
  Initialize(ACfg, AAllowAddressConstants, ANodeLimit, AEdgeLimit, nil);
end;

procedure TScalarFlow.Initialize(const ACfg: TCfg; const AAllowAddressConstants: Boolean; const ANodeLimit, AEdgeLimit: Integer; const ACallLookup: TFlowCallLookup);
begin
  FCfg := ACfg;
  FCallLookup := ACallLookup;
  FAllowAddressConstants := AAllowAddressConstants;
  FNodeLimit := ANodeLimit;
  if FNodeLimit > 250000 then FNodeLimit := 250000;
  FEdgeLimit := AEdgeLimit;
  if FEdgeLimit > 1000000 then FEdgeLimit := 1000000;
  if (FCfg = nil) or (FNodeLimit < 1) or (FEdgeLimit < 1) or (FCfg.BlockCount = 0) then Exit;
  FWidth := 32;
  FRegisters := 8;
  if FCfg.Is64 then
  begin
    FWidth := 64;
    FRegisters := 16;
  end;
  if (Length(FCfg.Insns) > FNodeLimit) or (Int64(Length(FCfg.Order)) * (FRegisters + 5) > FNodeLimit) then Exit;
  if not ValidInstructionLayout then Exit;
  if TStackMemoryLayout.Candidate(FCfg) then FMemory := TStackMemoryLayout.Create(FCfg);
  try
    try
      Build;
      Solve;
      ComputeRoots;
      FReady := True;
    except
      on E: EFlowLimit do
      begin
        Reset;
        if FMemory <> nil then
        begin
          FreeAndNil(FMemory);
          Build;
          Solve;
          ComputeRoots;
          FReady := True;
        end;
      end;
    end;
  except
    on E: EFlowLimit do Reset;
  end;
end;

destructor TScalarFlow.Destroy;
begin
  FMemory.Free;
  inherited;
end;

procedure TScalarFlow.Reset;
begin
  FReady := False;
  FAllScalar := False;
  FAllSummary := False;
  FCompleteFlow := False;
  FCount := 0;
  FEdgeCount := 0;
  FNodes := nil;
  FHeads := nil;
  FRoots := nil;
  FValueNumbers := nil;
  FTypeDirect := nil;
  FTypeUses := nil;
  FTypeCommon := nil;
  FCallTypeSeeds := nil;
  FTypedReturns := nil;
  FTypesReady := False;
  FillChar(FInputSlices, SizeOf(FInputSlices), 0);
  FEdges := nil;
  FEntry := nil;
  FExit := nil;
  FBefore := nil;
  FAfter := nil;
  FSeedable := nil;
  FDivisions := nil;
  FTrapReady := False;
  FTrapValuesReady := False;
  FTrapValues := nil;
  FTrapMemory := False;
  FTrapReachable := nil;
  FTrapEdges := nil;
  FTrapPhiInputs := nil;
  FMemEntry := nil;
  FMemExit := nil;
  FMemCurrent := nil;
  FMemLoads := nil;
  FMemUnknown := 0;
end;

function TScalarFlow.AddNode(const AKind: TFlowKind; const AReg, ABits, AOffset: Integer; const AInputs: array of Integer; const AValue: UInt64): Integer;
var
  I, LCapacity: Integer;
begin
  if FCount >= FNodeLimit then raise EFlowLimit.Create('scalar SSA node budget');
  if Length(AInputs) > FEdgeLimit - FEdgeCount then raise EFlowLimit.Create('scalar SSA edge budget');
  Inc(FEdgeCount, Length(AInputs));
  Inc(FCount);
  if FCount >= Length(FNodes) then
  begin
    LCapacity := Length(FNodes) * 2;
    if LCapacity < 64 then LCapacity := 64;
    if LCapacity > FNodeLimit + 1 then LCapacity := FNodeLimit + 1;
    SetLength(FNodes, LCapacity);
  end;
  Result := FCount;
  FNodes[Result].Kind := AKind;
  FNodes[Result].Block := FBlock;
  FNodes[Result].Insn := FInsn;
  FNodes[Result].Reg := AReg;
  FNodes[Result].Bits := ABits;
  FNodes[Result].Offset := AOffset;
  FNodes[Result].Value := AValue;
  SetLength(FNodes[Result].Inputs, Length(AInputs));
  for I := 0 to High(AInputs) do FNodes[Result].Inputs[I] := AInputs[I];
end;

function TScalarFlow.Constant(const AValue: UInt64; const ABits: Integer): Integer;
begin
  Result := AddNode(fkConst, -1, ABits, 0, [], AValue and MaskOf(ABits));
end;

function TScalarFlow.RegisterOperand(const AOp: TOperand): Boolean;
begin
  Result := (AOp.Kind = okReg) and (AOp.Reg >= 0) and (AOp.Reg < FRegisters) and
    (AOp.Bits in [8, 16, 32, 64]) and (AOp.Bits <= FWidth) and
    (not AOp.High8 or ((AOp.Bits = 8) and (AOp.Reg < 4)));
end;

function TScalarFlow.TrackedSlot(const ASlot: Integer): Boolean;
begin
  Result := (ASlot >= 0) and ((ASlot < FRegisters) or ((ASlot >= FlowCF) and (ASlot <= FlowLastSlot)));
end;

function TScalarFlow.SlotBits(const ASlot: Integer): Integer;
begin
  if ASlot >= FlowCF then Result := 1 else Result := FWidth;
end;

function TScalarFlow.OperandMask(const AOp: TOperand): Cardinal;
begin
  Result := 0;
  if RegisterOperand(AOp) then Result := Cardinal(1) shl AOp.Reg
  else if AOp.Kind = okMem then
  begin
    if (AOp.Base >= 0) and (AOp.Base < FRegisters) then Result := Result or (Cardinal(1) shl AOp.Base);
    if (AOp.Index >= 0) and (AOp.Index < FRegisters) then Result := Result or (Cardinal(1) shl AOp.Index);
  end;
end;

procedure TScalarFlow.UnknownRegister(const AReg: Integer; var AState: TFlowState);
begin
  AState[AReg] := AddNode(fkOpaque, AReg, SlotBits(AReg), 0, []);
end;

function TScalarFlow.Source(const AOp: TOperand; const ABits: Integer; const AState: TFlowState): Integer;
begin
  if RegisterOperand(AOp) then
  begin
    Result := AState[AOp.Reg];
    if AOp.Bits <> FWidth then Result := AddNode(fkExtract, -1, AOp.Bits, 8 * Ord(AOp.High8), [Result]);
  end
  else if (AOp.Kind = okImm) and (FAllowAddressConstants or (AOp.Imm < $10000)) then
    Result := Constant(UInt64(AOp.Imm), ABits)
  else
  begin
    Result := 0;
    if AOp.Kind = okMem then
    begin
      Result := ReadStack(FInsn);
      if (Result <> 0) and (FNodes[Result].Bits <> ABits) then Result := 0;
    end;
    if Result = 0 then Result := AddNode(fkOpaque, -1, ABits, 0, []);
  end;
end;

procedure TScalarFlow.WriteRegister(const AOp: TOperand; const ASource: Integer; var AState: TFlowState);
begin
  if (AOp.Reg = RegEsp) or (AOp.Reg = RegEbp) then
    AState[AOp.Reg] := AddNode(fkOpaque, AOp.Reg, FWidth, 0, [ASource])
  else if AOp.Bits < 32 then
    AState[AOp.Reg] := AddNode(fkInsert, AOp.Reg, AOp.Bits, 8 * Ord(AOp.High8), [AState[AOp.Reg], ASource])
  else
    AState[AOp.Reg] := AddNode(fkZeroExtend, AOp.Reg, AOp.Bits, 0, [ASource]);
end;

procedure TScalarFlow.Observe(const AState: TFlowState; const AMask: Cardinal);
var
  R, LCount: Integer;
  LInputs: array[0..FlowLastSlot] of Integer;
begin
  LCount := 0;
  for R := 0 to FlowLastSlot do
    if TrackedSlot(R) and ((AMask and (Cardinal(1) shl R)) <> 0) then
    begin
      LInputs[LCount] := AState[R];
      Inc(LCount);
    end;
  if LCount > 0 then AddNode(fkObserve, -1, FWidth, 0, Slice(LInputs, LCount));
end;

procedure TScalarFlow.Opaque(var AState: TFlowState);
var
  R: Integer;
begin
  Observe(AState, $1FFFFF);
  for R := 0 to FlowLastSlot do
    if TrackedSlot(R) then UnknownRegister(R, AState);
end;

function TScalarFlow.ScalarLea(const ADest, AAddress: TOperand; var AState: TFlowState): Boolean;
var
  LText, LTerm, LPrefix, LNumber: string;
  LRegs: array[0..1] of TOperand;
  LScales: array[0..1] of Integer;
  LOpen, P, Q, LStar, LReg, LBits, LCount, LWidth, I, LScale, LNode, LPart: Integer;
  LHigh, LNegative, LHaveDisp, LScaled: Boolean;
  LDisp: Int64;
begin
  Result := False;
  if (ADest.Reg in [RegEsp, RegEbp]) or (ADest.Bits = 8) or (AAddress.Kind <> okMem) or (AAddress.Seg <> '') then Exit;
  LText := LowerCase(Trim(AAddress.Text));
  LOpen := Pos('[', LText);
  if (LOpen = 0) or (LText[Length(LText)] <> ']') then Exit;
  LPrefix := Trim(Copy(LText, 1, LOpen - 1));
  if (LPrefix <> '') and (LPrefix <> 'word ptr') and (LPrefix <> 'dword ptr') and (LPrefix <> 'qword ptr') then Exit;
  LText := StringReplace(Copy(LText, LOpen + 1, Length(LText) - LOpen - 1), ' ', '', [rfReplaceAll]);
  LCount := 0;
  LWidth := 0;
  LDisp := 0;
  LHaveDisp := False;
  LScaled := False;
  P := 1;
  while P <= Length(LText) do
  begin
    LNegative := LText[P] = '-';
    if (LText[P] = '+') or LNegative then Inc(P);
    Q := P;
    while (Q <= Length(LText)) and (LText[Q] <> '+') and (LText[Q] <> '-') do Inc(Q);
    LTerm := Copy(LText, P, Q - P);
    if LTerm = '' then Exit;
    LStar := Pos('*', LTerm);
    LScale := 1;
    if LStar > 0 then
    begin
      if LScaled or not TryStrToInt(Copy(LTerm, LStar + 1, MaxInt), LScale) or not (LScale in [1, 2, 4, 8]) then Exit;
      LScaled := True;
      LTerm := Copy(LTerm, 1, LStar - 1);
    end;
    if RegFromName(LTerm, LReg, LBits, LHigh) then
    begin
      if LNegative or LHigh or (LCount = 2) or (LReg < 0) or (LReg >= FRegisters) or (LReg in [RegEsp, RegEbp]) or
        not (LBits in [32, 64]) or (LBits > FWidth) or ((LWidth <> 0) and (LWidth <> LBits)) then Exit;
      LWidth := LBits;
      LRegs[LCount] := Default(TOperand);
      LRegs[LCount].Kind := okReg;
      LRegs[LCount].Reg := LReg;
      LRegs[LCount].Bits := LBits;
      LScales[LCount] := LScale;
      Inc(LCount);
    end
    else
    begin
      if (LStar > 0) or LHaveDisp then Exit;
      LNumber := LTerm;
      if Copy(LNumber, 1, 2) = '0x' then LNumber := '$' + Copy(LNumber, 3, MaxInt);
      if not TryStrToInt64(LNumber, LDisp) or (LDisp < 0) or (LDisp > Int64(High(Integer)) + Ord(LNegative)) then Exit;
      if LNegative then LDisp := -LDisp;
      LHaveDisp := True;
    end;
    P := Q;
  end;
  if (LCount = 0) or ((not FAllowAddressConstants) and (LDisp >= $10000)) then Exit;
  LNode := 0;
  for I := 0 to LCount - 1 do
  begin
    LPart := Source(LRegs[I], LWidth, AState);
    if LScales[I] <> 1 then LPart := AddNode(fkMul, -1, LWidth, 0, [LPart, Constant(UInt64(LScales[I]), LWidth)]);
    if LNode = 0 then LNode := LPart
    else LNode := AddNode(fkAdd, -1, LWidth, 0, [LNode, LPart]);
  end;
  if LDisp <> 0 then LNode := AddNode(fkAdd, -1, LWidth, 0, [LNode, Constant(UInt64(LDisp), LWidth)]);
  WriteRegister(ADest, LNode, AState);
  FLowerable := True;
  FSummarySafe := True;
  Result := True;
end;

procedure TScalarFlow.SeedCallType(const ANode: Integer; const AUses: TFlowTypeUses);
begin
  if (ANode <= 0) or (AUses = []) then Exit;
  if ANode >= Length(FCallTypeSeeds) then SetLength(FCallTypeSeeds, ANode * 2 + 1);
  FCallTypeSeeds[ANode] := FCallTypeSeeds[ANode] + AUses;
end;

function TScalarFlow.TransferCall(const AInsn: TAsmInsn; var AState: TFlowState): Boolean;
var
  S: TFlowCallSummary;
  LMap: TArray<Integer>;
  LState: TFlowState;
  R, I, B, O, N: Integer;

  function ImportNode(const ANode, ADepth: Integer): Integer;
  var
    N: TFlowNode;
    LInputs: TArray<Integer>;
    I: Integer;
  begin
    if (ANode <= 0) or (ANode >= Length(S.Nodes)) or (ADepth > 256) then raise EFlowLimit.Create('call summary graph budget');
    if LMap[ANode] <> 0 then Exit(LMap[ANode]);
    N := S.Nodes[ANode];
    if N.Kind = fkInput then
      Result := LState[N.Reg]
    else
    begin
      SetLength(LInputs, Length(N.Inputs));
      for I := 0 to High(LInputs) do LInputs[I] := ImportNode(N.Inputs[I], ADepth + 1);
      Result := AddNode(N.Kind, N.Reg, N.Bits, N.Offset, LInputs, N.Value);
    end;
    LMap[ANode] := Result;
  end;

begin
  Result := False;
  if not Assigned(FCallLookup) or (AInsn.OpCount <> 1) or (AInsn.Ops[0].Kind <> okRel) then Exit;
  if not FCallLookup(AInsn.Ops[0].Target, FCfg.Is64, S) or (S.Width <> FWidth) then Exit;
  if (Length(S.Nodes) = 0) or (Length(S.Nodes) > 4096) then Exit;
  LState := AState;
  SetLength(LMap, Length(S.Nodes));
  Observe(AState, S.InputMask);
  if S.TypesIncluded then
    for R := 0 to FRegisters - 1 do
      for I := 0 to 4 do
        if S.TypeInputs[R, I] <> [] then
        begin
          N := LState[R];
          if N <= 0 then Continue;
          if I <> 4 then
          begin
            O := 0;
            case I of
              0: B := 8;
              1: begin B := 8; O := 8; end;
              2: B := 16;
            else B := 32;
            end;
            if B >= FWidth then Continue;
            N := AddNode(fkExtract, -1, B, O, [N]);
          end;
          SeedCallType(N, S.TypeInputs[R, I]);
        end;
  for R := 0 to FlowLastSlot do
    if TrackedSlot(R) and (R <> RegEsp) then AState[R] := ImportNode(S.Outputs[R], 0);
  if S.TypesIncluded and (S.TypeReturn.Bits = FWidth) then
  begin
    if Length(FTypedReturns) = 0 then SetLength(FTypedReturns, Length(FCfg.Insns));
    FTypedReturns[FInsn] := True;
    SeedCallType(AState[RegEax], S.TypeReturn.Observed);
  end;
  Result := True;
end;

function MicroOperand(const O: TMicroOp): TOperand;
begin
  Result := Default(TOperand);
  case O.Kind of
    miReadReg:
      begin Result.Kind := okReg; Result.Reg := O.Reg; Result.Bits := O.Bits; Result.High8 := O.Offset = 8; end;
    miLiteral:
      begin Result.Kind := okImm; Result.Imm := Int64(O.Value); end;
  end;
end;

function MicroFlowKind(const K: TMicroKind): TFlowKind;
begin
  case K of
    miAdd: Result := fkAdd;
    miSub: Result := fkSub;
    miMul: Result := fkMul;
    miMulHigh: Result := fkMulHigh;
    miSignedMulHigh: Result := fkSignedMulHigh;
    miRol: Result := fkRol;
    miRor: Result := fkRor;
    miRcl: Result := fkRcl;
    miRcr: Result := fkRcr;
    miAnd: Result := fkAnd;
    miOr: Result := fkOr;
    miXor: Result := fkXor;
    miNeg: Result := fkNeg;
    miNot: Result := fkNot;
    miShl: Result := fkShl;
    miShr: Result := fkShr;
    miSar: Result := fkSar;
    miCarryAdd: Result := fkCarryAdd;
    miCarrySub: Result := fkCarrySub;
    miBitSet: Result := fkBitSet;
    miBitReset: Result := fkBitReset;
    miBitFlip: Result := fkBitFlip;
    miPopCount: Result := fkPopCount;
    miLeadingZeros: Result := fkLeadingZeros;
    miTrailingZeros: Result := fkTrailingZeros;
    miBitScanForward: Result := fkBitScanForward;
    miBitScanReverse: Result := fkBitScanReverse;
    miByteSwap: Result := fkByteSwap;
  else
    raise EFlowLimit.Create('unsupported MicroIR operation');
  end;
end;

function TScalarFlow.TransferMicro(const AInsn: TAsmInsn; var AState: TFlowState; out AStore: TFlowMicroStore): Boolean;
const
  FlagFormulas: array[TMicroFlagFormula] of TFlowFlagOp = (foAdd, foSub, foAnd, foOr, foXor, foTest, foNeg, foShl, foShr, foSar,
    foBit, foPopCount, foLeadingZeros, foTrailingZeros, foScan, foCarryAdd, foCarrySub);
  Conditions: array[TMicroCondition] of TFlowCondition = (fcEqual, fcNotEqual, fcBelow, fcAboveEqual, fcBelowEqual, fcAbove, fcLess,
    fcGreaterEqual, fcLessEqual, fcGreater, fcSign, fcNotSign, fcOverflow, fcNotOverflow, fcParity, fcNotParity);
var
  P: TMicroProgram;
  O, W: TMicroOp;
  Dest: TOperand;
  Nodes: array[0..MicroOpLimit] of Integer;
  Before: TFlowState;
  I, L, R, Q, F, FlagLeft, FlagRight: Integer;
  K: TFlowKind;
  Division: TFlowDivisionEffect;

  function MemoryValue(const N: Integer): Integer;
  var A: TMicroOp;
  begin
    A := P.Ops[N];
    case A.Kind of
      miReadReg, miLiteral: Result := Source(MicroOperand(A), A.Bits, Before);
      miConst: Result := Constant(A.Value, A.Bits);
      miReadFlag: Result := Before[FlowCF + Ord(A.Flag)];
      miLoad:
        begin
          Result := ReadStack(FInsn);
          if (Result <> 0) and (FNodes[Result].Bits <> A.Bits) then Result := 0;
          if Result = 0 then Result := AddNode(fkOpaque, -1, A.Bits, 0, []);
        end;
    else
      raise EFlowLimit.Create('unsupported MicroIR memory value');
    end;
  end;

begin
  Result := False;
  AStore := Default(TFlowMicroStore);
  if not TryLiftMicroIR(AInsn, FWidth, P) or not ValidateMicroIR(P) then Exit;
  if P.ReferenceOnly then
  begin
    if not FAnalyzeDivision or not P.MayDivideFault or P.HasMemory then Exit;
    Division := Default(TFlowDivisionEffect);
    Before := AState;
    FLowerable := False; FSummarySafe := False;
    FillChar(Nodes, SizeOf(Nodes), 0);
    for I := 1 to P.Count do
    begin
      O := P.Ops[I];
      L := Nodes[O.Left]; R := Nodes[O.Right]; Q := Nodes[O.Third];
      case O.Kind of
        miReadReg:
          begin
            Nodes[I] := Before[O.Reg];
            if O.Bits <> FWidth then Nodes[I] := AddNode(fkExtract, -1, O.Bits, O.Offset, [Nodes[I]]);
          end;
        miDiv, miSignedDiv:
          begin
            Division.Bits := O.Bits; Division.Signed := O.Kind = miSignedDiv;
            Division.Fault := AddNode(fkDivideFault, -1, O.Bits, Ord(Division.Signed), [L, R, Q]);
            Division.Quotient := AddNode(fkDivideQuotient, -1, O.Bits, Ord(Division.Signed), [L, R, Q, Division.Fault]);
            Nodes[I] := Division.Quotient;
          end;
        miRem, miSignedRem:
          begin
            Division.Remainder := AddNode(fkDivideRemainder, -1, O.Bits, Ord(Division.Signed), [L, R, Q, Division.Fault]);
            Nodes[I] := Division.Remainder;
          end;
        miWriteReg:
          begin
            Dest := Default(TOperand); Dest.Kind := okReg; Dest.Reg := O.Reg; Dest.Bits := O.Bits; Dest.High8 := O.Offset = 8;
            WriteRegister(Dest, L, AState);
          end;
        miFlagUnknown: UnknownRegister(FlowCF + Ord(O.Flag), AState);
      else raise EFlowLimit.Create('invalid division effect');
      end;
    end;
    FDivisions[FInsn] := Division;
    Exit(True);
  end;
  Before := AState;
  if P.StackKind <> msNone then
  begin
    {$IFDEF NL_LEGACY_STACK}Exit;{$ENDIF}
    FLowerable := False; FSummarySafe := False;
    case P.StackKind of
      msPush:
        begin
          O := P.Ops[2];
          if O.Bits <> FWidth then Exit;
          Dest := MicroOperand(O);
          Observe(AState, (Cardinal(1) shl RegEsp) or OperandMask(Dest));
          UnknownRegister(RegEsp, AState);
          AStore.Active := True; AStore.Direct := True; AStore.Bits := O.Bits; AStore.Operand := Dest;
        end;
      msPop:
        begin
          W := P.Ops[P.Count];
          if W.Bits <> FWidth then Exit;
          Observe(AState, Cardinal(1) shl RegEsp);
          UnknownRegister(RegEsp, AState);
          if W.Reg <> RegEsp then
          begin
            L := ReadStack(FInsn);
            if L = 0 then L := AddNode(fkOpaque, -1, W.Bits, 0, []);
            Dest := Default(TOperand); Dest.Kind := okReg; Dest.Reg := W.Reg; Dest.Bits := W.Bits;
            WriteRegister(Dest, L, AState);
          end;
        end;
      msLeave:
        begin
          Observe(AState, Cardinal(1) shl RegEbp);
          UnknownRegister(RegEsp, AState); UnknownRegister(RegEbp, AState);
        end;
      msReturn:
        begin
          FLowerable := True; FSummarySafe := True;
          Observe(AState, (Cardinal(1) shl RegEax) or (Cardinal(1) shl RegEsp));
          UnknownRegister(RegEsp, AState);
        end;
      msCall:
        begin
          if P.Ops[P.Count].Left <> 0 then Exit;
          FLowerable := True; FSummarySafe := True;
          Exit(TransferCall(AInsn, AState));
        end;
    else Exit;
    end;
    Exit(True);
  end;
  if (P.Count > 0) and (P.Ops[1].Kind = miEffectiveAddress) then
  begin
    {$IFDEF NL_LEGACY_STACK}Exit;{$ENDIF}
    O := P.Ops[1]; W := P.Ops[2];
    if (W.Reg in [RegEsp, RegEbp]) or (O.Address.Base = RegRip) or (O.Address.Base in [RegEsp, RegEbp]) or
      (O.Address.Index in [RegEsp, RegEbp]) or ((O.Address.Base < 0) and (O.Address.Index < 0)) or
      (O.Address.Disp > High(Integer)) or ((not FAllowAddressConstants) and (O.Address.Disp >= $10000)) then Exit;
    Dest := Default(TOperand); Dest.Kind := okReg; Dest.Bits := O.Address.Bits;
    L := 0;
    for I := 0 to 1 do
    begin
      if (I = 0) <> O.Address.IndexFirst then begin Dest.Reg := O.Address.Base; Q := 1; end
      else begin Dest.Reg := O.Address.Index; Q := O.Address.Scale; end;
      if Dest.Reg < 0 then Continue;
      R := Source(Dest, O.Address.Bits, Before);
      if Q <> 1 then R := AddNode(fkMul, -1, O.Address.Bits, 0, [R, Constant(UInt64(Q), O.Address.Bits)]);
      if L = 0 then L := R else L := AddNode(fkAdd, -1, O.Address.Bits, 0, [L, R]);
    end;
    if O.Address.Disp <> 0 then L := AddNode(fkAdd, -1, O.Address.Bits, 0, [L, Constant(UInt64(O.Address.Disp), O.Address.Bits)]);
    Dest.Reg := W.Reg; Dest.Bits := W.Bits;
    WriteRegister(Dest, L, AState);
    FLowerable := True; FSummarySafe := True;
    Exit(True);
  end;
  if P.HasMemory then
  begin
    {$IFDEF NL_LEGACY_MEMORY}Exit;{$ENDIF}
    if not P.MemoryBridge then Exit;
    FLowerable := False; FSummarySafe := False;
    Observe(AState, Cardinal(P.Ops[2].Value));
    FlagLeft := 0; FlagRight := 0;
    for I := 3 to P.Count do
    begin
      W := P.Ops[I];
      case W.Kind of
        miStore:
          begin
            O := P.Ops[W.Right];
            AStore.Active := True; AStore.Bits := W.Bits;
            AStore.Direct := O.Kind in [miReadReg, miLiteral];
            if AStore.Direct then AStore.Operand := MicroOperand(O)
            else
            begin
              AStore.Kind := MicroFlowKind(O.Kind);
              if O.Right <> 0 then
              begin
                AStore.Synthetic := P.Ops[O.Right].Kind = miConst;
                AStore.Operand := MicroOperand(P.Ops[O.Right]);
              end;
            end;
          end;
        miWriteReg:
          begin
            O := P.Ops[W.Left];
            if O.Kind in [miLoad, miSignExtend, miZeroExtend] then
            begin
              L := ReadStack(FInsn);
              if L = 0 then L := AddNode(fkOpaque, -1, W.Bits, 0, [])
              else if O.Kind = miSignExtend then L := AddNode(fkSignExtend, -1, P.Ops[O.Left].Bits, W.Bits, [L]);
            end
            else
            begin
              L := MemoryValue(O.Left); R := MemoryValue(O.Right);
              K := MicroFlowKind(O.Kind);
              if O.Third <> 0 then L := AddNode(K, -1, O.Bits, 0, [L, R, MemoryValue(O.Third)])
              else L := AddNode(K, -1, O.Bits, 0, [L, R]);
            end;
            Dest := Default(TOperand); Dest.Kind := okReg; Dest.Reg := W.Reg; Dest.Bits := W.Bits; Dest.High8 := W.Offset = 8;
            WriteRegister(Dest, L, AState);
          end;
        miFlagCompute:
          begin
            if FlagLeft = 0 then
            begin
              FlagLeft := MemoryValue(W.Left); FlagRight := MemoryValue(W.Right);
            end;
            F := FlowCF + Ord(W.Flag);
            if W.Third <> 0 then AState[F] := AddNode(fkFlag, F, W.Bits, Ord(FlagFormulas[W.Formula]), [FlagLeft, FlagRight, MemoryValue(W.Third)])
            else AState[F] := AddNode(fkFlag, F, W.Bits, Ord(FlagFormulas[W.Formula]), [FlagLeft, FlagRight]);
          end;
      end;
    end;
    Exit(True);
  end;
  FillChar(Nodes, SizeOf(Nodes), 0);
  FLowerable := P.Lowerable;
  FSummarySafe := P.SummarySafe;
  for I := 1 to P.Count do
  begin
    O := P.Ops[I];
    L := Nodes[O.Left]; R := Nodes[O.Right]; Q := Nodes[O.Third];
    F := FlowCF + Ord(O.Flag);
    case O.Kind of
      miReadReg:
        begin
          Nodes[I] := Before[O.Reg];
          if O.Bits <> FWidth then Nodes[I] := AddNode(fkExtract, -1, O.Bits, O.Offset, [Nodes[I]]);
        end;
      miReadFlag: Nodes[I] := Before[F];
      miLiteral:
        if FAllowAddressConstants or (Int64(O.Value) < $10000) then Nodes[I] := Constant(O.Value, O.Bits)
        else Nodes[I] := AddNode(fkOpaque, -1, O.Bits, 0, []);
      miConst: Nodes[I] := Constant(O.Value, O.Bits);
      miZero: Nodes[I] := AddNode(fkConst, -1, O.Bits, 0, [L, R], 0);
      miSignExtend: Nodes[I] := AddNode(fkSignExtend, -1, P.Ops[O.Left].Bits, O.Bits, [L]);
      miZeroExtend: Nodes[I] := L;
      miCondition:
        if Q <> 0 then Nodes[I] := AddNode(fkCondition, -1, 1, Ord(Conditions[O.Condition]), [L, R, Q])
        else if R <> 0 then Nodes[I] := AddNode(fkCondition, -1, 1, Ord(Conditions[O.Condition]), [L, R])
        else Nodes[I] := AddNode(fkCondition, -1, 1, Ord(Conditions[O.Condition]), [L]);
      miJump, miBranch: ;
      miSelect: Nodes[I] := AddNode(fkConditional, -1, O.Bits, 0, [L, R, Q]);
      miWriteReg:
        if O.WriteMode = mwPreserve then AState[O.Reg] := AddNode(fkInsert, O.Reg, O.Bits, O.Offset, [AState[O.Reg], L])
        else AState[O.Reg] := AddNode(fkZeroExtend, O.Reg, O.Bits, 0, [L]);
      miObserve: Observe(Before, Cardinal(O.Value));
      miFlagConst: AState[F] := AddNode(fkConst, F, 1, 0, [], O.Value);
      miFlagInvert: AState[F] := AddNode(fkFlagInvert, F, 1, 0, [L]);
      miFlagUnknown: UnknownRegister(F, AState);
      miMulFlag: AState[F] := AddNode(fkMulOverflow, F, O.Bits, Integer(O.Value), [L, R]);
      miRotateFlags:
        begin
          W := P.Ops[O.Left]; K := MicroFlowKind(W.Kind);
          AState[FlowCF] := AddNode(fkRotateFlag, FlowCF, W.Bits, Ord(K), [Nodes[W.Left], Nodes[W.Right], Before[FlowCF], L]);
          AState[FlowOF] := AddNode(fkRotateFlag, FlowOF, W.Bits, Ord(K), [Nodes[W.Left], Nodes[W.Right], Before[FlowOF], L]);
        end;
      miFlagCompute:
        if Q <> 0 then AState[F] := AddNode(fkFlag, F, O.Bits, Ord(FlagFormulas[O.Formula]), [L, R, Q])
        else if R <> 0 then AState[F] := AddNode(fkFlag, F, O.Bits, Ord(FlagFormulas[O.Formula]), [L, R])
        else AState[F] := AddNode(fkFlag, F, O.Bits, Ord(FlagFormulas[O.Formula]), [L]);
    else
      K := MicroFlowKind(O.Kind);
      if Q <> 0 then Nodes[I] := AddNode(K, -1, O.Bits, 0, [L, R, Q])
      else if R <> 0 then Nodes[I] := AddNode(K, -1, O.Bits, 0, [L, R])
      else Nodes[I] := AddNode(K, -1, O.Bits, 0, [L]);
    end;
  end;
  Result := True;
end;

function TScalarFlow.Transfer(const AInsn: TAsmInsn; var AState: TFlowState): Boolean;
var
  M: string;
  D, S, T: TOperand;
  LKind: TFlowKind;
  LA, LB, LValue, LBits, I: Integer;
  LRead: Cardinal;
  LFill: UInt64;
begin
  Result := False;
  FLowerable := True;
  FSummarySafe := True;
  if (AInsn.Prefix <> '') or (AInsn.OpCount < 0) or (AInsn.OpCount > 3) then Exit;
  for I := 0 to AInsn.OpCount - 1 do
    if (AInsn.Ops[I].Kind = okMem) or ((AInsn.Ops[I].Kind = okReg) and (AInsn.Ops[I].Reg in [RegEsp, RegEbp])) then
    begin
      FLowerable := False;
      FSummarySafe := False;
    end;
  M := AInsn.Mnemonic;
  D := AInsn.Ops[0];
  S := AInsn.Ops[1];
  T := AInsn.Ops[2];
  if M = 'call' then Exit(TransferCall(AInsn, AState));
  if (M = 'nop') or ((M = 'jmp') and (AInsn.OpCount = 1) and (D.Kind in [okRel, okImm])) or
    (IsCondJump(M) and (AInsn.OpCount = 1) and (D.Kind in [okRel, okImm])) or (M = 'ret') or (M = 'retn') or
    (M = 'clc') or (M = 'stc') or (M = 'cmc') then
  begin
    if CondOf(M) = 'cxz' then Observe(AState, Cardinal(1) shl RegEcx)
    else if IsCondJump(M) then ConditionNode(CondOf(M), AState);
    if (M = 'ret') or (M = 'retn') then
    begin
      Observe(AState, (Cardinal(1) shl RegEax) or (Cardinal(1) shl RegEsp));
      UnknownRegister(RegEsp, AState);
    end;
    Exit(True);
  end;
  if (M = 'cmp') or (M = 'test') or (M = 'bt') then
  begin
    if (AInsn.OpCount <> 2) or not (RegisterOperand(D) or (D.Kind = okMem)) or
      not (RegisterOperand(S) or (S.Kind in [okMem, okImm])) or ((D.Kind = okMem) and (S.Kind = okMem)) then Exit;
    if RegisterOperand(D) and RegisterOperand(S) and (D.Bits <> S.Bits) then Exit;
    Observe(AState, OperandMask(D) or OperandMask(S));
    if M = 'bt' then FLowerable := False;
    Exit(True);
  end;
  if (M = 'push') or (M = 'pop') then
  begin
    if (AInsn.OpCount <> 1) or not (RegisterOperand(D) or (D.Kind = okMem) or ((M = 'push') and (D.Kind = okImm))) then Exit;
    LRead := Cardinal(1) shl RegEsp;
    if (M = 'push') or (D.Kind = okMem) then LRead := LRead or OperandMask(D);
    Observe(AState, LRead);
    UnknownRegister(RegEsp, AState);
    if (M = 'pop') and RegisterOperand(D) and (D.Reg <> RegEsp) then
    begin
      LValue := ReadStack(FInsn);
      if LValue = 0 then LValue := AddNode(fkOpaque, -1, D.Bits, 0, []);
      WriteRegister(D, LValue, AState);
    end;
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if (M = 'leave') and (AInsn.OpCount = 0) then
  begin
    Observe(AState, Cardinal(1) shl RegEbp);
    UnknownRegister(RegEsp, AState);
    UnknownRegister(RegEbp, AState);
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if ((M = 'pushf') or (M = 'pushfd') or (M = 'pushfq') or (M = 'popf') or (M = 'popfd') or (M = 'popfq')) and (AInsn.OpCount = 0) then
  begin
    Observe(AState, Cardinal(1) shl RegEsp);
    UnknownRegister(RegEsp, AState);
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if (M = 'cld') or (M = 'std') or (M = 'pause') or (M = 'endbr32') or (M = 'endbr64') or (M = 'sahf') then
  begin
    if AInsn.OpCount <> 0 then Exit;
    if M = 'sahf' then Observe(AState, Cardinal(1) shl RegEax);
    FLowerable := False;
    FSummarySafe := (M = 'pause') or ((M = 'endbr32') and not FCfg.Is64) or ((M = 'endbr64') and FCfg.Is64);
    Exit(True);
  end;
  if (M = 'lahf') and (AInsn.OpCount = 0) then
  begin
    UnknownRegister(RegEax, AState);
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if ((M = 'cdqe') or (M = 'cwde') or (M = 'cbw') or (M = 'cwd') or (M = 'cdq') or (M = 'cqo')) and (AInsn.OpCount = 0) then
  begin
    D := Default(TOperand);
    D.Kind := okReg;
    D.Reg := RegEax;
    if (M = 'cdqe') or (M = 'cdq') then D.Bits := 32
    else if (M = 'cwde') or (M = 'cwd') then D.Bits := 16
    else if M = 'cbw' then D.Bits := 8
    else D.Bits := 64;
    if D.Bits > FWidth then Exit;
    LA := Source(D, D.Bits, AState);
    if (M = 'cwd') or (M = 'cdq') or (M = 'cqo') then
    begin
      D.Reg := RegEdx;
      LB := Constant(UInt64(D.Bits - 1), D.Bits);
      LValue := AddNode(fkSar, -1, D.Bits, 0, [LA, LB]);
    end
    else
    begin
      LValue := AddNode(fkSignExtend, -1, D.Bits, D.Bits * 2, [LA]);
      D.Bits := D.Bits * 2;
      if D.Bits > FWidth then Exit;
    end;
    WriteRegister(D, LValue, AState);
    FLowerable := False;
    Exit(True);
  end;
  if ((M = 'mul') or (M = 'imul') or (M = 'div') or (M = 'idiv')) and (AInsn.OpCount = 1) then
  begin
    if not (RegisterOperand(D) or (D.Kind = okMem)) then Exit;
    LBits := D.Bits;
    if D.Kind = okMem then LBits := D.MemBits;
    if not (LBits in [8, 16, 32, 64]) or (LBits > FWidth) then Exit;
    LRead := OperandMask(D) or (Cardinal(1) shl RegEax);
    if (M = 'div') or (M = 'idiv') then LRead := LRead or (Cardinal(1) shl RegEdx);
    Observe(AState, LRead);
    UnknownRegister(RegEax, AState);
    if LBits <> 8 then UnknownRegister(RegEdx, AState);
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if (Copy(M, 1, 3) = 'set') and (CondOf(M) <> '') and (AInsn.OpCount = 1) then
  begin
    LValue := ConditionNode(CondOf(M), AState);
    if RegisterOperand(D) and (D.Bits = 8) then WriteRegister(D, LValue, AState)
    else if D.Kind = okMem then Observe(AState, OperandMask(D))
    else Exit;
    Exit(True);
  end;
  if (Copy(M, 1, 4) = 'cmov') and (CondOf(M) <> '') and (AInsn.OpCount = 2) then
  begin
    if not RegisterOperand(D) or (D.Bits = 8) or not (RegisterOperand(S) or (S.Kind = okMem)) then Exit;
    if RegisterOperand(S) and (S.Bits <> D.Bits) then Exit;
    if S.Kind = okMem then Observe(AState, OperandMask(S));
    LA := Source(D, D.Bits, AState);
    LB := Source(S, D.Bits, AState);
    LValue := ConditionNode(CondOf(M), AState);
    WriteRegister(D, AddNode(fkConditional, -1, D.Bits, 0, [LValue, LA, LB]), AState);
    Exit(True);
  end;
  if (M = 'xchg') and (AInsn.OpCount = 2) then
  begin
    if RegisterOperand(D) and RegisterOperand(S) and (D.Bits = S.Bits) then
    begin
      LA := Source(D, D.Bits, AState);
      LB := Source(S, S.Bits, AState);
      if FCfg.Is64 and (D.Reg = S.Reg) and (D.Bits = 32) then UnknownRegister(D.Reg, AState)
      else
      begin
        WriteRegister(D, LB, AState);
        WriteRegister(S, LA, AState);
      end;
    end
    else if (RegisterOperand(D) and (S.Kind = okMem)) or ((D.Kind = okMem) and RegisterOperand(S)) then
    begin
      Observe(AState, OperandMask(D) or OperandMask(S));
      if D.Kind = okMem then D := S;
      WriteRegister(D, AddNode(fkOpaque, -1, D.Bits, 0, []), AState);
    end
    else Exit;
    FLowerable := False;
    Exit(True);
  end;
  if (M = 'mov') or (M = 'movabs') or (M = 'movzx') or (M = 'movsx') or (M = 'movsxd') or (M = 'lea') then
  begin
    if AInsn.OpCount <> 2 then Exit;
    if (M = 'mov') and (D.Kind = okMem) and (RegisterOperand(S) or (S.Kind = okImm)) then
    begin
      Observe(AState, OperandMask(D) or OperandMask(S));
      Exit(True);
    end;
    if not RegisterOperand(D) then Exit;
    LBits := D.Bits;
    if M = 'lea' then
    begin
      if S.Kind <> okMem then Exit;
      if ScalarLea(D, S, AState) then Exit(True);
      Observe(AState, OperandMask(S));
      WriteRegister(D, AddNode(fkOpaque, -1, LBits, 0, []), AState);
      Exit(True);
    end;
    if S.Kind = okMem then
    begin
      Observe(AState, OperandMask(S));
      LValue := ReadStack(FInsn);
      if LValue = 0 then LValue := AddNode(fkOpaque, -1, LBits, 0, [])
      else if (M = 'movsx') or (M = 'movsxd') then
        LValue := AddNode(fkSignExtend, -1, S.MemBits, LBits, [LValue]);
      WriteRegister(D, LValue, AState);
      Exit(True);
    end;
    if not (RegisterOperand(S) or (((M = 'mov') or (M = 'movabs')) and (S.Kind = okImm))) then Exit;
    if RegisterOperand(S) and ((((M = 'mov') or (M = 'movabs')) and (S.Bits <> LBits)) or
      ((M <> 'mov') and (M <> 'movabs') and (S.Bits >= LBits))) then Exit;
    LValue := Source(S, LBits, AState);
    if (M = 'movsx') or (M = 'movsxd') then LValue := AddNode(fkSignExtend, -1, S.Bits, LBits, [LValue]);
    if M = 'movabs' then FLowerable := False;
    WriteRegister(D, LValue, AState);
    Exit(True);
  end;
  if (M = 'add') or (M = 'sub') or (M = 'adc') or (M = 'sbb') or (M = 'and') or (M = 'or') or (M = 'xor') or
    (M = 'inc') or (M = 'dec') or (M = 'neg') or (M = 'not') or (M = 'shl') or (M = 'sal') or (M = 'shr') or (M = 'sar') or
    (M = 'rol') or (M = 'ror') or (M = 'rcl') or (M = 'rcr') or (M = 'bts') or (M = 'btr') or (M = 'btc') or (M = 'shld') or (M = 'shrd') then
  begin
    if D.Kind = okMem then
    begin
      LRead := OperandMask(D);
      for I := 1 to AInsn.OpCount - 1 do LRead := LRead or OperandMask(AInsn.Ops[I]);
      Observe(AState, LRead);
      Exit(True);
    end;
  end;
  if not RegisterOperand(D) then Exit;
  LBits := D.Bits;
  if LogicalImmediateFill(AInsn, LFill) then
  begin
    WriteRegister(D, Constant(LFill, LBits), AState);
    Exit(True);
  end;
  if (M = 'popcnt') or (M = 'lzcnt') or (M = 'tzcnt') or (M = 'bsf') or (M = 'bsr') or (M = 'bswap') then
  begin
    if M = 'popcnt' then LKind := fkPopCount
    else if M = 'lzcnt' then LKind := fkLeadingZeros
    else if M = 'tzcnt' then LKind := fkTrailingZeros
    else if M = 'bsf' then LKind := fkBitScanForward
    else if M = 'bsr' then LKind := fkBitScanReverse
    else LKind := fkByteSwap;
    if M = 'bswap' then
    begin
      if (AInsn.OpCount <> 1) or not (LBits in [32, 64]) then Exit;
      LA := Source(D, LBits, AState);
    end
    else
    begin
      if (AInsn.OpCount <> 2) or (LBits = 8) or not (RegisterOperand(S) or (S.Kind = okMem)) then Exit;
      if RegisterOperand(S) and (S.Bits <> LBits) then Exit;
      if S.Kind = okMem then Observe(AState, OperandMask(S));
      LA := Source(S, LBits, AState);
    end;
    WriteRegister(D, AddNode(LKind, -1, LBits, 0, [LA]), AState);
    FLowerable := False;
    Exit(True);
  end;
  if (M = 'bts') or (M = 'btr') or (M = 'btc') then
  begin
    if (AInsn.OpCount <> 2) or (LBits = 8) or not (RegisterOperand(S) or (S.Kind = okImm)) then Exit;
    if RegisterOperand(S) and (S.Bits <> LBits) then Exit;
    if M = 'bts' then LKind := fkBitSet
    else if M = 'btr' then LKind := fkBitReset
    else LKind := fkBitFlip;
    LA := Source(D, LBits, AState);
    LB := Source(S, LBits, AState);
    WriteRegister(D, AddNode(LKind, -1, LBits, 0, [LA, LB]), AState);
    FLowerable := False;
    Exit(True);
  end;
  if (M = 'adc') or (M = 'sbb') then
  begin
    if (AInsn.OpCount <> 2) or not (RegisterOperand(S) or (S.Kind in [okMem, okImm])) then Exit;
    if RegisterOperand(S) and (S.Bits <> LBits) then Exit;
    if S.Kind = okMem then Observe(AState, OperandMask(S));
    LA := Source(D, LBits, AState);
    if RegisterOperand(S) and (D.Reg = S.Reg) and (D.Bits = S.Bits) and (D.High8 = S.High8) then LB := LA
    else LB := Source(S, LBits, AState);
    if M = 'adc' then LKind := fkCarryAdd else LKind := fkCarrySub;
    WriteRegister(D, AddNode(LKind, -1, LBits, 0, [LA, LB, AState[FlowCF]]), AState);
    Exit(True);
  end;
  if ((M = 'rol') or (M = 'ror') or (M = 'rcl') or (M = 'rcr') or (M = 'shld') or (M = 'shrd')) then
  begin
    LRead := OperandMask(D);
    for I := 1 to AInsn.OpCount - 1 do LRead := LRead or OperandMask(AInsn.Ops[I]);
    Observe(AState, LRead);
    WriteRegister(D, AddNode(fkOpaque, -1, LBits, 0, []), AState);
    FLowerable := False;
    FSummarySafe := False;
    Exit(True);
  end;
  if (M = 'imul') and (AInsn.OpCount = 3) then
  begin
    if not (RegisterOperand(S) or (S.Kind = okMem)) or (T.Kind <> okImm) or (LBits = 8) then Exit;
    if RegisterOperand(S) and (S.Bits <> LBits) then Exit;
    if S.Kind = okMem then Observe(AState, OperandMask(S));
    LA := Source(S, LBits, AState);
    LB := Source(T, LBits, AState);
    WriteRegister(D, AddNode(fkMul, -1, LBits, 0, [LA, LB]), AState);
    FLowerable := False;
    Exit(True);
  end;
  if M = 'add' then LKind := fkAdd
  else if M = 'sub' then LKind := fkSub
  else if M = 'imul' then LKind := fkMul
  else if M = 'and' then LKind := fkAnd
  else if M = 'or' then LKind := fkOr
  else if M = 'xor' then LKind := fkXor
  else if M = 'inc' then LKind := fkAdd
  else if M = 'dec' then LKind := fkSub
  else if M = 'neg' then LKind := fkNeg
  else if M = 'not' then LKind := fkNot
  else if (M = 'shl') or (M = 'sal') then LKind := fkShl
  else if M = 'shr' then LKind := fkShr
  else if M = 'sar' then LKind := fkSar
  else Exit;
  if (M = 'inc') or (M = 'dec') or (M = 'neg') or (M = 'not') then
  begin
    if AInsn.OpCount <> 1 then Exit;
    LA := Source(D, LBits, AState);
    if (M = 'neg') or (M = 'not') then LValue := AddNode(LKind, -1, LBits, 0, [LA])
    else LValue := AddNode(LKind, -1, LBits, 0, [LA, Constant(1, LBits)]);
  end
  else
  begin
    if LKind in [fkShl, fkShr, fkSar] then
    begin
      if (AInsn.OpCount <> 1) and ((AInsn.OpCount <> 2) or not ((S.Kind = okImm) or
        (RegisterOperand(S) and (S.Reg = RegEcx) and (S.Bits = 8) and not S.High8))) then Exit;
    end
    else
    begin
      if (AInsn.OpCount <> 2) or not (RegisterOperand(S) or (S.Kind in [okMem, okImm])) then Exit;
      if RegisterOperand(S) and (S.Bits <> LBits) then Exit;
      if S.Kind = okMem then Observe(AState, OperandMask(S));
    end;
    LA := Source(D, LBits, AState);
    if AInsn.OpCount = 1 then LB := Constant(1, 8)
    else LB := Source(S, LBits, AState);
    if (LKind in [fkSub, fkXor]) and RegisterOperand(S) and (D.Reg = S.Reg) and (D.Bits = S.Bits) and (D.High8 = S.High8) then
      LValue := AddNode(fkConst, -1, LBits, 0, [LA, LB], 0)
    else LValue := AddNode(LKind, -1, LBits, 0, [LA, LB]);
  end;
  WriteRegister(D, LValue, AState);
  Result := True;
end;

procedure TScalarFlow.UnknownFlags(var AState: TFlowState; const AMask: Cardinal);
var
  F: Integer;
begin
  for F := FlowCF to FlowPF do
    if (AMask and (Cardinal(1) shl F)) <> 0 then UnknownRegister(F, AState);
end;

function TScalarFlow.ConditionNode(const ACode: string; const AState: TFlowState): Integer;
var
  C: TFlowCondition;
  LInputs: array[0..2] of Integer;
  LCount: Integer;
begin
  LCount := 1;
  if (ACode = 'e') or (ACode = 'ne') then
  begin
    LInputs[0] := AState[FlowZF];
    if ACode = 'e' then C := fcEqual else C := fcNotEqual;
  end
  else if (ACode = 'b') or (ACode = 'ae') then
  begin
    LInputs[0] := AState[FlowCF];
    if ACode = 'b' then C := fcBelow else C := fcAboveEqual;
  end
  else if (ACode = 'be') or (ACode = 'a') then
  begin
    LInputs[0] := AState[FlowCF];
    LInputs[1] := AState[FlowZF];
    LCount := 2;
    if ACode = 'be' then C := fcBelowEqual else C := fcAbove;
  end
  else if (ACode = 'l') or (ACode = 'ge') or (ACode = 'le') or (ACode = 'g') then
  begin
    LInputs[0] := AState[FlowSF];
    LInputs[1] := AState[FlowOF];
    LCount := 2;
    if (ACode = 'le') or (ACode = 'g') then
    begin
      LInputs[2] := AState[FlowZF];
      LCount := 3;
      if ACode = 'le' then C := fcLessEqual else C := fcGreater;
    end
    else if ACode = 'l' then C := fcLess else C := fcGreaterEqual;
  end
  else if (ACode = 's') or (ACode = 'ns') then
  begin
    LInputs[0] := AState[FlowSF];
    if ACode = 's' then C := fcSign else C := fcNotSign;
  end
  else if (ACode = 'o') or (ACode = 'no') then
  begin
    LInputs[0] := AState[FlowOF];
    if ACode = 'o' then C := fcOverflow else C := fcNotOverflow;
  end
  else if (ACode = 'p') or (ACode = 'np') then
  begin
    LInputs[0] := AState[FlowPF];
    if ACode = 'p' then C := fcParity else C := fcNotParity;
  end
  else Exit(AddNode(fkOpaque, -1, 1, 0, []));
  Result := AddNode(fkCondition, -1, 1, Ord(C), Slice(LInputs, LCount));
end;

procedure TScalarFlow.TransferFlags(const AInsn: TAsmInsn; const ABefore: TFlowState; var AState: TFlowState);
var
  M: string;
  D, S: TOperand;
  LOp: TFlowFlagOp;
  LBits, LA, LB, F: Integer;
  LPreserveCarry: Boolean;
  LFill, LFlagValue: UInt64;
begin
  M := AInsn.Mnemonic;
  D := AInsn.Ops[0];
  S := AInsn.Ops[1];
  if (M = 'clc') or (M = 'stc') then
  begin
    AState[FlowCF] := AddNode(fkConst, FlowCF, 1, 0, [], UInt64(Ord(M = 'stc')));
    Exit;
  end;
  if M = 'cmc' then
  begin
    AState[FlowCF] := AddNode(fkFlagInvert, FlowCF, 1, 0, [ABefore[FlowCF]]);
    Exit;
  end;
  if (M = 'popf') or (M = 'popfd') or (M = 'popfq') then
  begin
    UnknownFlags(AState);
    Exit;
  end;
  if (M = 'pushf') or (M = 'pushfd') or (M = 'pushfq') or (M = 'lahf') then
  begin
    Observe(ABefore, $1F0000);
    Exit;
  end;
  if M = 'sahf' then
  begin
    UnknownFlags(AState, $170000);
    Exit;
  end;
  if (M = 'mul') or (M = 'imul') or (M = 'div') or (M = 'idiv') or (M = 'shld') or (M = 'shrd') then
  begin
    UnknownFlags(AState);
    Exit;
  end;
  if (M = 'rol') or (M = 'ror') or (M = 'rcl') or (M = 'rcr') then
  begin
    if (M = 'rcl') or (M = 'rcr') then Observe(ABefore, Cardinal(1) shl FlowCF);
    UnknownFlags(AState, (Cardinal(1) shl FlowCF) or (Cardinal(1) shl FlowOF));
    Exit;
  end;
  LBits := D.Bits;
  if D.Kind = okMem then LBits := D.MemBits;
  if RegisterOperand(D) and LogicalImmediateFill(AInsn, LFill) then
  begin
    for F := FlowCF to FlowPF do
    begin
      LFlagValue := 0;
      if F = FlowZF then LFlagValue := UInt64(Ord(LFill = 0))
      else if F = FlowSF then LFlagValue := UInt64(Ord(LFill <> 0))
      else if F = FlowPF then LFlagValue := 1;
      AState[F] := AddNode(fkConst, F, 1, 0, [], LFlagValue);
    end;
    Exit;
  end;
  if (M = 'bt') or (M = 'bts') or (M = 'btr') or (M = 'btc') then
  begin
    UnknownFlags(AState, (Cardinal(1) shl FlowSF) or (Cardinal(1) shl FlowOF) or (Cardinal(1) shl FlowPF));
    if RegisterOperand(D) and (LBits in [16, 32, 64]) then
    begin
      LA := Source(D, LBits, ABefore);
      LB := Source(S, LBits, ABefore);
      AState[FlowCF] := AddNode(fkFlag, FlowCF, LBits, Ord(foBit), [LA, LB]);
    end
    else UnknownRegister(FlowCF, AState);
    Exit;
  end;
  if (M = 'popcnt') or (M = 'lzcnt') or (M = 'tzcnt') or (M = 'bsf') or (M = 'bsr') then
  begin
    if M = 'popcnt' then LOp := foPopCount
    else if M = 'lzcnt' then LOp := foLeadingZeros
    else if M = 'tzcnt' then LOp := foTrailingZeros
    else LOp := foScan;
    LA := Source(S, LBits, ABefore);
    for F := FlowCF to FlowPF do AState[F] := AddNode(fkFlag, F, LBits, Ord(LOp), [LA]);
    Exit;
  end;
  if (M = 'add') or (M = 'inc') then LOp := foAdd
  else if (M = 'sub') or (M = 'cmp') or (M = 'dec') then LOp := foSub
  else if M = 'and' then LOp := foAnd
  else if M = 'or' then LOp := foOr
  else if M = 'xor' then LOp := foXor
  else if M = 'test' then LOp := foTest
  else if M = 'neg' then LOp := foNeg
  else if (M = 'shl') or (M = 'sal') then LOp := foShl
  else if M = 'shr' then LOp := foShr
  else if M = 'sar' then LOp := foSar
  else if M = 'adc' then LOp := foCarryAdd
  else if M = 'sbb' then LOp := foCarrySub
  else Exit;
  LPreserveCarry := (M = 'inc') or (M = 'dec');
  if not (LBits in [8, 16, 32, 64]) then
  begin
    if LPreserveCarry then UnknownFlags(AState, $1E0000) else UnknownFlags(AState);
    Exit;
  end;
  LA := Source(D, LBits, ABefore);
  if LOp = foNeg then LB := Constant(0, LBits)
  else if LPreserveCarry or (AInsn.OpCount = 1) then LB := Constant(1, LBits)
  else if RegisterOperand(D) and RegisterOperand(S) and (D.Reg = S.Reg) and (D.Bits = S.Bits) and (D.High8 = S.High8) then LB := LA
  else LB := Source(S, LBits, ABefore);
  for F := FlowCF to FlowPF do
  begin
    if (F = FlowCF) and LPreserveCarry then Continue;
    if LOp in [foShl, foShr, foSar] then AState[F] := AddNode(fkFlag, F, LBits, Ord(LOp), [LA, LB, ABefore[F]])
    else if LOp in [foCarryAdd, foCarrySub] then AState[F] := AddNode(fkFlag, F, LBits, Ord(LOp), [LA, LB, ABefore[FlowCF]])
    else AState[F] := AddNode(fkFlag, F, LBits, Ord(LOp), [LA, LB]);
  end;
end;

function TScalarFlow.EvaluateCondition(const ANode: Integer; out AValue: UInt64): TFlowValue;
var
  N: TFlowNode;
  I: Integer;
  A, B, C: Boolean;
begin
  AValue := 0;
  N := FNodes[ANode];
  for I := 0 to High(N.Inputs) do
    if FNodes[N.Inputs[I]].ValueKind = fvUnknown then Exit(fvUnknown);
  for I := 0 to High(N.Inputs) do
    if FNodes[N.Inputs[I]].ValueKind <> fvConstant then Exit(fvPending);
  A := FNodes[N.Inputs[0]].Value <> 0;
  B := (Length(N.Inputs) >= 2) and (FNodes[N.Inputs[1]].Value <> 0);
  C := (Length(N.Inputs) >= 3) and (FNodes[N.Inputs[2]].Value <> 0);
  case TFlowCondition(N.Offset) of
    fcEqual, fcBelow, fcSign, fcOverflow, fcParity: AValue := UInt64(Ord(A));
    fcNotEqual, fcAboveEqual, fcNotSign, fcNotOverflow, fcNotParity: AValue := UInt64(Ord(not A));
    fcBelowEqual: AValue := UInt64(Ord(A or B));
    fcAbove: AValue := UInt64(Ord(not (A or B)));
    fcLess: AValue := UInt64(Ord(A <> B));
    fcGreaterEqual: AValue := UInt64(Ord(A = B));
    fcLessEqual: AValue := UInt64(Ord((A <> B) or C));
    fcGreater: AValue := UInt64(Ord((A = B) and not C));
  end;
  Result := fvConstant;
end;

function TScalarFlow.EvaluateFlag(const ANode: Integer; out AValue: UInt64): TFlowValue;
var
  N: TFlowNode;
  LOp: TFlowFlagOp;
  A, B, R, LMask, LSign, LCarry, LFirst: UInt64;
  LCount, I, LIndex: Integer;
  LPending: Boolean;
begin
  AValue := 0;
  N := FNodes[ANode];
  LOp := TFlowFlagOp(N.Offset);
  LMask := MaskOf(N.Bits);
  LSign := UInt64(1) shl (N.Bits - 1);
  if (LOp in [foAnd, foOr, foXor, foTest]) and (N.Reg in [FlowCF, FlowOF]) then Exit(fvConstant);
  if (LOp = foPopCount) and (N.Reg <> FlowZF) then Exit(fvConstant);
  if (LOp in [foLeadingZeros, foTrailingZeros]) and not (N.Reg in [FlowCF, FlowZF]) then Exit(fvUnknown);
  if (LOp = foScan) and (N.Reg <> FlowZF) then Exit(fvUnknown);
  if (LOp in [foSub, foXor]) and (N.Inputs[0] = N.Inputs[1]) then
  begin
    AValue := UInt64(Ord(N.Reg in [FlowZF, FlowPF]));
    Exit(fvConstant);
  end;
  LCount := 0;
  if LOp in [foShl, foShr, foSar] then
  begin
    case FNodes[N.Inputs[1]].ValueKind of
      fvUnknown, fvOrigin: Exit(fvUnknown);
      fvPending: Exit(fvPending);
    end;
    LCount := Integer(FNodes[N.Inputs[1]].Value and (31 + 32 * Ord(N.Bits = 64)));
    if LCount = 0 then
    begin
      AValue := FNodes[N.Inputs[2]].Value;
      Exit(FNodes[N.Inputs[2]].ValueKind);
    end;
    if (N.Reg = FlowOF) and (LCount <> 1) then Exit(fvUnknown);
    if (N.Reg = FlowCF) and (LCount >= N.Bits) and (LOp <> foSar) then Exit(fvUnknown);
  end;
  LPending := False;
  for I := 0 to High(N.Inputs) do
  begin
    if (I = 2) and (LOp in [foShl, foShr, foSar]) then Continue;
    if (LOp = foCarrySub) and (N.Inputs[0] = N.Inputs[1]) and (I < 2) then Continue;
    case FNodes[N.Inputs[I]].ValueKind of
      fvUnknown, fvOrigin: Exit(fvUnknown);
      fvPending: LPending := True;
    end;
  end;
  if LPending then Exit(fvPending);
  A := FNodes[N.Inputs[0]].Value and LMask;
  B := 0;
  if Length(N.Inputs) >= 2 then B := FNodes[N.Inputs[1]].Value and LMask;
  LCarry := 0;
  if LOp in [foCarryAdd, foCarrySub] then LCarry := FNodes[N.Inputs[2]].Value and 1;
  if LOp in [foPopCount, foScan] then
  begin
    AValue := UInt64(Ord(A = 0));
    Exit(fvConstant);
  end;
  if LOp in [foLeadingZeros, foTrailingZeros] then
  begin
    if N.Reg = FlowCF then AValue := UInt64(Ord(A = 0))
    else if LOp = foLeadingZeros then AValue := UInt64(Ord((A and LSign) <> 0))
    else AValue := A and 1;
    Exit(fvConstant);
  end;
  if LOp = foBit then
  begin
    AValue := (A shr Integer(B and UInt64(N.Bits - 1))) and 1;
    Exit(fvConstant);
  end;
  if (LOp = foCarrySub) and (N.Inputs[0] = N.Inputs[1]) then
  begin
    R := 0;
    if LCarry <> 0 then R := LMask;
    if N.Reg = FlowCF then AValue := LCarry
    else if N.Reg = FlowOF then AValue := 0
    else if N.Reg = FlowZF then AValue := UInt64(Ord(R = 0))
    else if N.Reg = FlowSF then AValue := LCarry
    else AValue := 1;
    Exit(fvConstant);
  end;
  LFirst := 0;
  case LOp of
    foAdd, foCarryAdd:
      begin
        LFirst := ModularAdd(A, B) and LMask;
        R := ModularAdd(LFirst, LCarry) and LMask;
      end;
    foSub, foCarrySub: R := ModularAdd(ModularAdd(A, ModularAdd(not B, 1)), ModularAdd(not LCarry, 1)) and LMask;
    foAnd, foTest: R := A and B;
    foOr: R := A or B;
    foXor: R := A xor B;
    foNeg: R := ModularAdd(not A, 1) and LMask;
    foShl: R := (A shl LCount) and LMask;
    foShr: R := A shr LCount;
    foSar:
      begin
        R := A shr LCount;
        if (A and LSign) <> 0 then R := R or (LMask xor (LMask shr LCount));
      end;
  else Exit(fvUnknown);
  end;
  case N.Reg of
    FlowZF: AValue := UInt64(Ord(R = 0));
    FlowSF: AValue := UInt64(Ord((R and LSign) <> 0));
    FlowPF:
      begin
        R := R and $FF;
        AValue := 1;
        while R <> 0 do
        begin
          R := R and (R - 1);
          AValue := AValue xor 1;
        end;
      end;
    FlowCF:
      case LOp of
        foAdd, foCarryAdd: AValue := UInt64(Ord((LFirst < A) or ((LCarry <> 0) and (LFirst = LMask))));
        foSub, foCarrySub: AValue := UInt64(Ord((A < B) or ((A = B) and (LCarry <> 0))));
        foNeg: AValue := UInt64(Ord(A <> 0));
        foShl: AValue := (A shr (N.Bits - LCount)) and 1;
        foShr, foSar:
          begin
            LIndex := LCount - 1;
            if LIndex >= N.Bits then LIndex := N.Bits - 1;
            AValue := (A shr LIndex) and 1;
          end;
      else AValue := 0;
      end;
    FlowOF:
      case LOp of
        foAdd, foCarryAdd: AValue := UInt64(Ord(((not (A xor B)) and (A xor R) and LSign) <> 0));
        foSub, foCarrySub: AValue := UInt64(Ord(((A xor B) and (A xor R) and LSign) <> 0));
        foNeg: AValue := UInt64(Ord(A = LSign));
        foShl: AValue := UInt64(Ord(((A xor R) and LSign) <> 0));
        foShr: AValue := UInt64(Ord((A and LSign) <> 0));
      else AValue := 0;
      end;
  end;
  Result := fvConstant;
end;

function TScalarFlow.ReadStack(const AInsn: Integer): Integer;
var
  A: TMemoryAccess;
  I, J, B, P, LCount: Integer;
  LInputs, LChoices: array[0..7] of Integer;
  LAlternatives: TMemoryAlternatives;
  LEdges: TMemoryEdgeAccesses;
  LCorrelated: Boolean;
begin
  Result := 0;
  if Length(FMemCurrent) = 0 then Exit;
  if FMemLoads[AInsn] <> 0 then Exit(FMemLoads[AInsn]);
  A := FMemory.AccessAt(AInsn);
  if not (meRead in A.Evidence) then Exit;
  if A.Region <> mrStackLocal then
  begin
    LAlternatives := FMemory.AlternativesAt(AInsn);
    if Length(LAlternatives) = 0 then Exit;
    LEdges := FMemory.EdgeAccessesAt(AInsn);
    LCorrelated := Length(LEdges) > 1;
    for J := 0 to High(LEdges) do
      if Length(FMemExit[LEdges[J].Pred]) <> Length(FMemCurrent) then LCorrelated := False;
    if LCorrelated then LCount := Length(LEdges) else LCount := Length(LAlternatives);
    for J := 0 to LCount - 1 do
    begin
      if LCorrelated then
      begin A := LEdges[J].Access; P := LEdges[J].Pred; end
      else begin A := LAlternatives[J]; P := -1; end;
      for I := 0 to A.Bits div 8 - 1 do
      begin
        B := FMemory.ByteIndex(Integer(A.Offset) + I);
        if B < 0 then Exit;
        LInputs[I] := FMemCurrent[B];
        if (P >= 0) and (LInputs[I] = FMemEntry[FBlock][B]) then LInputs[I] := FMemExit[P][B];
      end;
      LChoices[J] := AddNode(fkMemPack, -1, A.Bits, Integer(A.Offset), Slice(LInputs, A.Bits div 8));
    end;
    Result := AddNode(fkMemChoice, -1, A.Bits, 0, Slice(LChoices, LCount));
    FMemLoads[AInsn] := Result;
    Exit;
  end;
  for I := 0 to A.Bits div 8 - 1 do
  begin
    B := FMemory.ByteIndex(Integer(A.Offset) + I);
    if B < 0 then Exit;
    LInputs[I] := FMemCurrent[B];
  end;
  Result := AddNode(fkMemPack, -1, A.Bits, Integer(A.Offset), Slice(LInputs, A.Bits div 8));
  FMemLoads[AInsn] := Result;
end;

procedure TScalarFlow.UpdateMemory(const AInsn: Integer; const ABefore: TFlowState; const ARecognized: Boolean; const AMicroStore: TFlowMicroStore);
var
  A: TMemoryAccess;
  N: TAsmInsn;
  I, B, J, LSource, LUnknown, LA, LB, LOffset: Integer;
  LPreserve, LStore, LDirect, LSynthetic: Boolean;
  LAlternatives: TMemoryAlternatives;
  LKind: TFlowKind;
  M: string;

  function Unknown: Integer;
  begin
    if LUnknown = 0 then LUnknown := AddNode(fkOpaque, -1, 8, 0, []);
    Result := LUnknown;
  end;

begin
  if Length(FMemCurrent) = 0 then Exit;
  N := FCfg.Insns[AInsn];
  A := FMemory.AccessAt(AInsn);
  LUnknown := 0;
  LStore := ARecognized and (A.Region = mrStackLocal) and (meWrite in A.Evidence);
  LPreserve := ARecognized and (LStore or FMemory.PreservesMemory(AInsn));
  if ARecognized and not LStore and (meWrite in A.Evidence) then
  begin
    LAlternatives := FMemory.AlternativesAt(AInsn);
    if Length(LAlternatives) > 0 then
    begin
      LPreserve := True;
      for I := 0 to High(FMemCurrent) do
      begin
        LOffset := FMemory.ByteOffset(I);
        for J := 0 to High(LAlternatives) do
          if (LOffset >= LAlternatives[J].Offset) and (LOffset < LAlternatives[J].Offset + LAlternatives[J].Bits div 8) then
          begin FMemCurrent[I] := Unknown; Break; end;
      end;
    end;
  end;
  if LStore then
  begin
    M := N.Mnemonic;
    LSource := 0;
    if M = 'push' then B := 0 else B := 1;
    LB := 0;
    if AMicroStore.Active then
    begin
      LDirect := AMicroStore.Direct;
      LSynthetic := AMicroStore.Synthetic;
      LKind := AMicroStore.Kind;
      if (AMicroStore.Bits = A.Bits) and (AMicroStore.Operand.Kind <> okNone) then LB := Source(AMicroStore.Operand, A.Bits, ABefore);
      if AMicroStore.Bits <> A.Bits then begin LDirect := True; LB := 0; end;
    end
    else
    begin
      if RegisterOperand(N.Ops[B]) or ((N.Ops[B].Kind = okImm) and
        ((A.Bits <> 64) or ((N.Ops[B].Imm >= Low(Integer)) and (N.Ops[B].Imm <= High(Integer))))) then
        LB := Source(N.Ops[B], A.Bits, ABefore);
      LDirect := (M = 'mov') or (M = 'push');
      LSynthetic := (M = 'inc') or (M = 'dec');
      if (M = 'add') or (M = 'inc') then LKind := fkAdd
      else if (M = 'sub') or (M = 'dec') then LKind := fkSub
      else if M = 'and' then LKind := fkAnd
      else if M = 'or' then LKind := fkOr
      else if M = 'xor' then LKind := fkXor
      else if M = 'adc' then LKind := fkCarryAdd
      else if M = 'sbb' then LKind := fkCarrySub
      else if M = 'neg' then LKind := fkNeg
      else if M = 'not' then LKind := fkNot
      else LKind := fkOpaque;
    end;
    if LDirect then LSource := LB
    else
    begin
      LA := ReadStack(AInsn);
      if LA <> 0 then
      begin
        if LSynthetic then LB := Constant(1, A.Bits);
        if LKind in [fkNeg, fkNot] then LSource := AddNode(LKind, -1, A.Bits, 0, [LA])
        else if (LB <> 0) and (LKind in [fkCarryAdd, fkCarrySub]) then LSource := AddNode(LKind, -1, A.Bits, 0, [LA, LB, ABefore[FlowCF]])
        else if (LB <> 0) and (LKind <> fkOpaque) then LSource := AddNode(LKind, -1, A.Bits, 0, [LA, LB]);
      end;
    end;
    for I := 0 to A.Bits div 8 - 1 do
    begin
      B := FMemory.ByteIndex(Integer(A.Offset) + I);
      if B < 0 then Continue;
      if LSource = 0 then FMemCurrent[B] := Unknown
      else FMemCurrent[B] := AddNode(fkMemByte, -1, 8, I, [LSource]);
    end;
  end;
  for I := 0 to High(FMemCurrent) do
    if not LPreserve or not FMemory.LiveAfter(AInsn, FMemory.ByteOffset(I)) then FMemCurrent[I] := Unknown;
end;

procedure TScalarFlow.Build;
var
  B, R, I, J, K, P, LNode, LCount, LEdge: Integer;
  LState, LInitial, LBefore: TFlowState;
  LBlock: TBlock;
  LInputs: TArray<Integer>;
  LRecognized, LMicro: Boolean;
  LMicroStore: TFlowMicroStore;
  LMemoryCount: Integer;
begin
  FCompleteFlow := Length(FCfg.Frames) = 0;
  FAllScalar := FCompleteFlow;
  FAllSummary := FCompleteFlow;
  SetLength(FEntry, FCfg.BlockCount);
  SetLength(FExit, FCfg.BlockCount);
  SetLength(FSeedable, FCfg.BlockCount);
  SetLength(FBefore, Length(FCfg.Insns));
  SetLength(FAfter, Length(FCfg.Insns));
  if FAnalyzeDivision then SetLength(FDivisions, Length(FCfg.Insns));
  FillChar(LInitial, SizeOf(LInitial), 0);
  FBlock := -1;
  FInsn := -1;
  LMemoryCount := 0;
  if FMemory <> nil then LMemoryCount := FMemory.ByteCount;
  if LMemoryCount > 0 then
  begin
    SetLength(FMemEntry, FCfg.BlockCount);
    SetLength(FMemExit, FCfg.BlockCount);
    SetLength(FMemLoads, Length(FCfg.Insns));
    FMemUnknown := AddNode(fkOpaque, -1, 8, 0, []);
  end;
  for R := 0 to FlowLastSlot do
    if TrackedSlot(R) then LInitial[R] := AddNode(fkInput, R, SlotBits(R), 0, []);
  for I := 0 to High(FCfg.Order) do
  begin
    FBlock := FCfg.Order[I];
    if LMemoryCount > 0 then
    begin
      SetLength(FMemEntry[FBlock], LMemoryCount);
      for R := 0 to LMemoryCount - 1 do
        FMemEntry[FBlock][R] := AddNode(fkPhi, -1, 8, FMemory.ByteOffset(R), []);
    end;
    for R := 0 to FlowLastSlot do
      if TrackedSlot(R) then FEntry[FBlock][R] := AddNode(fkPhi, R, SlotBits(R), 0, []);
  end;
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I];
    FBlock := B;
    LBlock := FCfg.Blocks[B];
    if LBlock.Kind = bkIndirect then FCompleteFlow := False;
    LState := FEntry[B];
    if LMemoryCount > 0 then FMemCurrent := Copy(FMemEntry[B], 0, LMemoryCount);
    FSeedable[B] := True;
    for K := LBlock.First to LBlock.Last do
    begin
      FInsn := K;
      if (Copy(FCfg.Insns[K].Mnemonic, 1, 4) = 'loop') or (Copy(FCfg.Insns[K].Mnemonic, 1, 4) = 'iret') or
        (FCfg.Insns[K].Mnemonic = 'retf') or (FCfg.Insns[K].Mnemonic = 'xbegin') or (FCfg.Insns[K].Mnemonic = 'xabort') or
        ((Copy(FCfg.Insns[K].Mnemonic, 1, 1) = 'j') and (FCfg.Insns[K].Mnemonic <> 'jmp') and not IsCondJump(FCfg.Insns[K].Mnemonic)) then FCompleteFlow := False;
      FBefore[K] := LState;
      LBefore := LState;
      LMicro := False;
      LMicroStore := Default(TFlowMicroStore);
      LRecognized := False;
      if FCfg.Role[K] in [irNormal, irPrologue, irEpilogue] then
      begin
        {$IFNDEF NL_LEGACY_SCALAR}
        LMicro := TransferMicro(FCfg.Insns[K], LState, LMicroStore);
        {$ENDIF}
        LRecognized := LMicro or Transfer(FCfg.Insns[K], LState);
      end;
      if LRecognized then
      begin
        if not LMicro then TransferFlags(FCfg.Insns[K], LBefore, LState);
        if (FCfg.Role[K] <> irNormal) or not FSummarySafe then FAllSummary := False;
        if (FCfg.Role[K] <> irNormal) or not FLowerable then
        begin
          FSeedable[B] := False;
          FAllScalar := False;
        end;
      end
      else
      begin
        Opaque(LState);
        FAllSummary := False;
        FSeedable[B] := False;
        FAllScalar := False;
      end;
      UpdateMemory(K, LBefore, LRecognized, LMicroStore);
      FAfter[K] := LState;
    end;
    FExit[B] := LState;
    if LMemoryCount > 0 then FMemExit[B] := FMemCurrent;
  end;
  FAllScalar := FAllScalar and FCompleteFlow;
  FAllSummary := FAllSummary and FCompleteFlow;
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I];
    LBlock := FCfg.Blocks[B];
    LCount := Ord(B = 0);
    for J := 0 to High(LBlock.Pred) do
      if FCfg.Blocks[LBlock.Pred[J]].Reachable then Inc(LCount);
    if Int64(LCount) * (FRegisters + 5 + LMemoryCount) > FEdgeLimit - FEdgeCount then raise EFlowLimit.Create('scalar SSA edge budget');
    Inc(FEdgeCount, LCount * (FRegisters + 5 + LMemoryCount));
    for R := 0 to LMemoryCount - 1 do
    begin
      SetLength(LInputs, LCount);
      K := 0;
      if B = 0 then
      begin
        LInputs[0] := FMemUnknown;
        K := 1;
      end;
      for J := 0 to High(LBlock.Pred) do
      begin
        P := LBlock.Pred[J];
        if not FCfg.Blocks[P].Reachable then Continue;
        LInputs[K] := FMemExit[P][R];
        Inc(K);
      end;
      FNodes[FMemEntry[B][R]].Inputs := Copy(LInputs, 0, LCount);
    end;
    for R := 0 to FlowLastSlot do
    begin
      if not TrackedSlot(R) then Continue;
      SetLength(LInputs, LCount);
      K := 0;
      if B = 0 then
      begin
        LInputs[0] := LInitial[R];
        K := 1;
      end;
      for J := 0 to High(LBlock.Pred) do
      begin
        P := LBlock.Pred[J];
        if not FCfg.Blocks[P].Reachable then Continue;
        LInputs[K] := FExit[P][R];
        Inc(K);
      end;
      FNodes[FEntry[B][R]].Inputs := Copy(LInputs, 0, LCount);
    end;
  end;
  SetLength(FNodes, FCount + 1);
  SetLength(FHeads, FCount + 1);
  SetLength(FEdges, FEdgeCount + 1);
  LEdge := 0;
  for I := 1 to FCount do
    for J := 0 to High(FNodes[I].Inputs) do
    begin
      LNode := FNodes[I].Inputs[J];
      Inc(LEdge);
      FEdges[LEdge].User := I;
      FEdges[LEdge].Next := FHeads[LNode];
      FHeads[LNode] := LEdge;
    end;
end;

function TScalarFlow.Evaluate(const ANode: Integer; out AValue: UInt64): TFlowValue;
var
  N: TFlowNode;
  I, LCount, LMasked: Integer;
  A, B, LMask, LBit, LCarry, LQuotient, LRemainder: UInt64;
  LPending, LOrigin: Boolean;
  LRotate: TFlowKind;
begin
  AValue := 0;
  N := FNodes[ANode];
  case N.Kind of
    fkMemChoice:
      begin
        Result := fvPending;
        LPending := False;
        for I := 0 to High(N.Inputs) do
        begin
          case FNodes[N.Inputs[I]].ValueKind of
            fvPending: LPending := True;
            fvConstant, fvOrigin:
              if Result = fvPending then
              begin Result := FNodes[N.Inputs[I]].ValueKind; AValue := FNodes[N.Inputs[I]].Value; end
              else if (Result <> FNodes[N.Inputs[I]].ValueKind) or (AValue <> FNodes[N.Inputs[I]].Value) then Exit(fvUnknown);
          else Exit(fvUnknown);
          end;
        end;
        if LPending then Result := fvPending;
        Exit;
      end;
    fkMemByte:
      begin
        Result := FNodes[N.Inputs[0]].ValueKind;
        A := FNodes[N.Inputs[0]].Value;
        if Result = fvConstant then AValue := (A shr (N.Offset * 8)) and $FF
        else if Result = fvOrigin then
        begin
          AValue := A * 8 + UInt64(N.Offset);
          Result := fvOriginByte;
        end
        else if Result <> fvPending then Result := fvUnknown;
        Exit;
      end;
    fkMemPack:
      begin
        LOrigin := False;
        LPending := False;
        for I := 0 to High(N.Inputs) do
        begin
          case FNodes[N.Inputs[I]].ValueKind of
            fvUnknown: Exit(fvUnknown);
            fvPending: LPending := True;
            fvOriginByte: LOrigin := True;
            fvConstant: ;
          else Exit(fvUnknown);
          end;
        end;
        if LPending then Exit(fvPending);
        if LOrigin then
        begin
          if N.Bits <> FWidth then Exit(fvUnknown);
          A := FNodes[N.Inputs[0]].Value;
          if (A mod 8 <> 0) or (A div 8 >= UInt64(FRegisters)) then Exit(fvUnknown);
          for I := 0 to High(N.Inputs) do
            if (FNodes[N.Inputs[I]].ValueKind <> fvOriginByte) or (FNodes[N.Inputs[I]].Value <> A + UInt64(I)) then Exit(fvUnknown);
          AValue := A div 8;
          Exit(fvOrigin);
        end;
        for I := 0 to High(N.Inputs) do AValue := AValue or ((FNodes[N.Inputs[I]].Value and $FF) shl (I * 8));
        Exit(fvConstant);
      end;
    fkOpaque, fkObserve: Exit(fvUnknown);
    fkInput:
      begin
        if N.Reg >= FlowCF then Exit(fvUnknown);
        AValue := UInt64(N.Reg);
        Exit(fvOrigin);
      end;
    fkConst: begin AValue := N.Value; Exit(fvConstant); end;
    fkFlag: Exit(EvaluateFlag(ANode, AValue));
    fkCondition: Exit(EvaluateCondition(ANode, AValue));
    fkDivideFault, fkDivideQuotient, fkDivideRemainder:
      begin
        if N.Kind = fkDivideFault then
        begin
          if (FNodes[N.Inputs[2]].ValueKind = fvConstant) and (FNodes[N.Inputs[2]].Value = 0) then
          begin AValue := 1; Exit(fvConstant); end;
          for I := 0 to 2 do if FNodes[N.Inputs[I]].ValueKind = fvPending then Exit(fvPending);
          for I := 0 to 2 do if FNodes[N.Inputs[I]].ValueKind <> fvConstant then Exit(fvUnknown);
          AValue := Ord(not TryDivideParts(FNodes[N.Inputs[0]].Value, FNodes[N.Inputs[1]].Value,
            FNodes[N.Inputs[2]].Value, N.Bits, N.Offset <> 0, LQuotient, LRemainder));
          Exit(fvConstant);
        end;
        Result := FNodes[N.Inputs[3]].ValueKind;
        if Result = fvPending then Exit;
        if (Result <> fvConstant) or (FNodes[N.Inputs[3]].Value <> 0) then Exit(fvUnknown);
        for I := 0 to 2 do if FNodes[N.Inputs[I]].ValueKind <> fvConstant then Exit(fvUnknown);
        if not TryDivideParts(FNodes[N.Inputs[0]].Value, FNodes[N.Inputs[1]].Value,
          FNodes[N.Inputs[2]].Value, N.Bits, N.Offset <> 0, LQuotient, LRemainder) then Exit(fvUnknown);
        if N.Kind = fkDivideQuotient then AValue := LQuotient else AValue := LRemainder;
        Exit(fvConstant);
      end;
    fkRol, fkRor, fkRcl, fkRcr, fkRotateFlag:
      begin
        Result := FNodes[N.Inputs[1]].ValueKind;
        if Result = fvPending then Exit;
        if Result <> fvConstant then Exit(fvUnknown);
        LMasked := Integer(FNodes[N.Inputs[1]].Value and UInt64(31 + 32 * Ord(N.Bits = 64)));
        if N.Kind = fkRotateFlag then LRotate := TFlowKind(N.Offset) else LRotate := N.Kind;
        LCount := FlowRotateCount(LRotate, LMasked, N.Bits);
        if N.Kind = fkRotateFlag then
        begin
          if (LMasked = 0) or ((N.Reg = FlowCF) and (LCount = 0) and (LRotate in [fkRcl, fkRcr])) then
          begin
            AValue := FNodes[N.Inputs[2]].Value;
            Exit(FNodes[N.Inputs[2]].ValueKind);
          end;
          if (N.Reg = FlowOF) and (LMasked <> 1) then Exit(fvUnknown);
          Result := FNodes[N.Inputs[0]].ValueKind;
          if Result = fvPending then Exit;
          if Result <> fvConstant then Exit(fvUnknown);
          A := FNodes[N.Inputs[0]].Value and MaskOf(N.Bits);
          if LRotate in [fkRol, fkRcl] then
          begin
            if LCount = 0 then LCarry := A and 1 else LCarry := (A shr (N.Bits - LCount)) and 1;
          end
          else
          begin
            if LCount = 0 then LCarry := A shr (N.Bits - 1) else LCarry := (A shr (LCount - 1)) and 1;
          end;
          if N.Reg = FlowCF then begin AValue := LCarry; Exit(fvConstant); end;
          Result := FNodes[N.Inputs[3]].ValueKind;
          if Result = fvPending then Exit;
          if Result <> fvConstant then Exit(fvUnknown);
          A := FNodes[N.Inputs[3]].Value;
          if LRotate in [fkRol, fkRcl] then AValue := (A shr (N.Bits - 1)) xor LCarry
          else AValue := (A shr (N.Bits - 1)) xor ((A shr (N.Bits - 2)) and 1);
          Exit(fvConstant);
        end;
        Result := FNodes[N.Inputs[0]].ValueKind;
        if Result = fvPending then Exit;
        if LCount = 0 then
        begin
          AValue := FNodes[N.Inputs[0]].Value;
          Exit(Result);
        end;
        if Result <> fvConstant then Exit(fvUnknown);
        LMask := MaskOf(N.Bits); A := FNodes[N.Inputs[0]].Value and LMask;
        if LRotate in [fkRol, fkRor] then
        begin
          if LRotate = fkRol then AValue := ((A shl LCount) or (A shr (N.Bits - LCount))) and LMask
          else AValue := ((A shr LCount) or (A shl (N.Bits - LCount))) and LMask;
          Exit(fvConstant);
        end;
        Result := FNodes[N.Inputs[2]].ValueKind;
        if Result = fvPending then Exit;
        if Result <> fvConstant then Exit(fvUnknown);
        LCarry := FNodes[N.Inputs[2]].Value and 1;
        for I := 1 to LCount do
        begin
          if LRotate = fkRcl then
          begin
            LBit := A shr (N.Bits - 1); A := ((A shl 1) or LCarry) and LMask;
          end
          else
          begin
            LBit := A and 1; A := (A shr 1) or (LCarry shl (N.Bits - 1));
          end;
          LCarry := LBit;
        end;
        AValue := A;
        Exit(fvConstant);
      end;
    fkConditional:
      begin
        if FNodes[N.Inputs[0]].ValueKind = fvConstant then
        begin
          I := 1 + Ord(FNodes[N.Inputs[0]].Value <> 0);
          AValue := FNodes[N.Inputs[I]].Value;
          Exit(FNodes[N.Inputs[I]].ValueKind);
        end;
        if (FNodes[N.Inputs[1]].ValueKind in [fvConstant, fvOrigin]) and (FNodes[N.Inputs[1]].ValueKind = FNodes[N.Inputs[2]].ValueKind) and
          (FNodes[N.Inputs[1]].Value = FNodes[N.Inputs[2]].Value) then
        begin
          AValue := FNodes[N.Inputs[1]].Value;
          Exit(FNodes[N.Inputs[1]].ValueKind);
        end;
        for I := 0 to 2 do
          if FNodes[N.Inputs[I]].ValueKind = fvPending then Exit(fvPending);
        Exit(fvUnknown);
      end;
  end;
  if (N.Kind = fkCarrySub) and (N.Inputs[0] = N.Inputs[1]) then
  begin
    Result := FNodes[N.Inputs[2]].ValueKind;
    if Result = fvConstant then
    begin
      if FNodes[N.Inputs[2]].Value <> 0 then AValue := MaskOf(N.Bits);
    end;
    if Result = fvOrigin then Result := fvUnknown;
    Exit;
  end;
  LPending := False;
  LOrigin := False;
  for I := 0 to High(N.Inputs) do
  begin
    if FNodes[N.Inputs[I]].ValueKind = fvUnknown then Exit(fvUnknown);
    if FNodes[N.Inputs[I]].ValueKind = fvPending then LPending := True;
    if FNodes[N.Inputs[I]].ValueKind = fvOrigin then LOrigin := True;
  end;
  if LPending then Exit(fvPending);
  if N.Kind = fkSelect then
  begin
    if (FNodes[N.Inputs[0]].ValueKind = FNodes[N.Inputs[1]].ValueKind) and (FNodes[N.Inputs[0]].Value = FNodes[N.Inputs[1]].Value) then
    begin
      AValue := FNodes[N.Inputs[0]].Value;
      Exit(FNodes[N.Inputs[0]].ValueKind);
    end;
    Exit(fvUnknown);
  end;
  if LOrigin then
  begin
    if (N.Kind = fkZeroExtend) and (N.Bits = FWidth) then
    begin
      AValue := FNodes[N.Inputs[0]].Value;
      Exit(fvOrigin);
    end;
    Exit(fvUnknown);
  end;
  A := FNodes[N.Inputs[0]].Value;
  B := 0;
  if Length(N.Inputs) > 1 then B := FNodes[N.Inputs[1]].Value;
  LMask := MaskOf(N.Bits);
  case N.Kind of
    fkExtract: AValue := (A shr N.Offset) and LMask;
    fkInsert: AValue := (A and not (LMask shl N.Offset)) or ((B and LMask) shl N.Offset);
    fkZeroExtend: AValue := A and LMask;
    fkSignExtend:
      begin
        AValue := A and LMask;
        if (AValue and (UInt64(1) shl (N.Bits - 1))) <> 0 then AValue := AValue or not LMask;
        AValue := AValue and MaskOf(N.Offset);
      end;
    fkAdd: AValue := ModularAdd(A, B) and LMask;
    fkSub: AValue := ModularAdd(A, ModularAdd(not B, 1)) and LMask;
    fkCarryAdd: AValue := ModularAdd(ModularAdd(A, B), FNodes[N.Inputs[2]].Value and 1) and LMask;
    fkCarrySub: AValue := ModularAdd(ModularAdd(A, ModularAdd(not B, 1)), ModularAdd(not (FNodes[N.Inputs[2]].Value and 1), 1)) and LMask;
    fkFlagInvert: AValue := A xor 1;
    fkMul: AValue := ModularMul(A, B) and LMask;
    fkMulHigh, fkSignedMulHigh: AValue := ModularMulHigh(A, B, N.Bits, N.Kind = fkSignedMulHigh);
    fkMulOverflow:
      if (N.Offset = 0) or ((A shr (N.Bits - 1)) = 0) then AValue := UInt64(Ord(B <> 0))
      else AValue := UInt64(Ord(B <> LMask));
    fkAnd: AValue := (A and B) and LMask;
    fkOr: AValue := (A or B) and LMask;
    fkXor: AValue := (A xor B) and LMask;
    fkNeg: AValue := ModularAdd(not A, 1) and LMask;
    fkNot: AValue := (not A) and LMask;
    fkBitSet, fkBitReset, fkBitFlip:
      begin
        LBit := UInt64(1) shl Integer(B and UInt64(N.Bits - 1));
        if N.Kind = fkBitSet then AValue := A or LBit
        else if N.Kind = fkBitReset then AValue := A and not LBit
        else AValue := A xor LBit;
        AValue := AValue and LMask;
      end;
    fkPopCount:
      begin
        A := A and LMask;
        while A <> 0 do
        begin
          A := A and (A - 1);
          Inc(AValue);
        end;
      end;
    fkLeadingZeros, fkBitScanReverse:
      begin
        A := A and LMask;
        if (A = 0) and (N.Kind = fkBitScanReverse) then Exit(fvUnknown);
        I := N.Bits - 1;
        while (I >= 0) and ((A and (UInt64(1) shl I)) = 0) do Dec(I);
        if N.Kind = fkBitScanReverse then AValue := UInt64(I)
        else AValue := UInt64(N.Bits - I - 1);
      end;
    fkTrailingZeros, fkBitScanForward:
      begin
        A := A and LMask;
        if (A = 0) and (N.Kind = fkBitScanForward) then Exit(fvUnknown);
        I := 0;
        while (I < N.Bits) and ((A and (UInt64(1) shl I)) = 0) do Inc(I);
        AValue := UInt64(I);
      end;
    fkByteSwap: AValue := SwapBytes(A, N.Bits);
    fkShl, fkShr, fkSar:
      begin
        LCount := Integer(B and (31 + 32 * Ord(N.Bits = 64)));
        A := A and LMask;
        if N.Kind = fkShl then AValue := (A shl LCount) and LMask
        else if (N.Kind = fkSar) and ((A and (UInt64(1) shl (N.Bits - 1))) <> 0) then
          AValue := (A shr LCount) or (LMask xor (LMask shr LCount))
        else AValue := A shr LCount;
      end;
  else Exit(fvUnknown);
  end;
  Result := fvConstant;
end;

procedure TScalarFlow.Solve;
var
  LQueue: TArray<Integer>;
  LQueued: TArray<Boolean>;
  LPhiKind: TArray<TFlowValue>;
  LPhiValue: TArray<UInt64>;
  LTop, I, U, E: Integer;
  LKind: TFlowValue;
  LValue: UInt64;

  procedure Push(const ANode: Integer);
  begin
    if LQueued[ANode] then Exit;
    LQueue[LTop] := ANode;
    Inc(LTop);
    LQueued[ANode] := True;
  end;

begin
  SetLength(LQueue, FCount);
  SetLength(LQueued, FCount + 1);
  SetLength(LPhiKind, FCount + 1);
  SetLength(LPhiValue, FCount + 1);
  LTop := 0;
  for I := FCount downto 1 do Push(I);
  while LTop > 0 do
  begin
    Dec(LTop);
    I := LQueue[LTop];
    LQueued[I] := False;
    if FNodes[I].ValueKind = fvUnknown then Continue;
    if FNodes[I].Kind = fkPhi then
    begin
      LKind := LPhiKind[I];
      LValue := LPhiValue[I];
    end
    else LKind := Evaluate(I, LValue);
    if LKind = fvPending then Continue;
    if FNodes[I].ValueKind <> fvPending then
    begin
      if (FNodes[I].ValueKind = LKind) and (FNodes[I].Value = LValue) then Continue;
      LKind := fvUnknown;
    end;
    FNodes[I].ValueKind := LKind;
    if LKind in [fvConstant, fvOrigin, fvOriginByte] then FNodes[I].Value := LValue;
    E := FHeads[I];
    while E <> 0 do
    begin
      U := FEdges[E].User;
      if FNodes[U].Kind = fkPhi then
      begin
        if LPhiKind[U] <> fvUnknown then
        begin
          if LPhiKind[U] = fvPending then
          begin
            LPhiKind[U] := LKind;
            LPhiValue[U] := LValue;
            Push(U);
          end
          else if (LPhiKind[U] <> LKind) or (LPhiValue[U] <> LValue) then
          begin
            LPhiKind[U] := fvUnknown;
            Push(U);
          end;
        end;
      end
      else Push(U);
      E := FEdges[E].Next;
    end;
  end;
end;

procedure TScalarFlow.ComputeRoots;
var
  LQueue: TArray<Integer>;
  LQueued: TArray<Boolean>;
  I, U, E, LTop, LRoot, LNew: Integer;

  procedure Push(const ANode: Integer);
  begin
    if LQueued[ANode] then Exit;
    LQueue[LTop] := ANode;
    Inc(LTop);
    LQueued[ANode] := True;
  end;

begin
  SetLength(FRoots, FCount + 1);
  SetLength(LQueue, FCount);
  SetLength(LQueued, FCount + 1);
  LTop := 0;
  for I := FCount downto 1 do
    if FNodes[I].Kind <> fkPhi then
    begin
      FRoots[I] := I;
      Push(I);
    end;
  while LTop > 0 do
  begin
    Dec(LTop);
    I := LQueue[LTop];
    LQueued[I] := False;
    LRoot := FRoots[I];
    E := FHeads[I];
    while E <> 0 do
    begin
      U := FEdges[E].User;
      if (FNodes[U].Kind = fkPhi) and (FRoots[U] <> -1) then
      begin
        LNew := LRoot;
        if (FRoots[U] <> 0) and (FRoots[U] <> LRoot) then LNew := -1;
        if FRoots[U] <> LNew then
        begin
          FRoots[U] := LNew;
          Push(U);
        end;
      end;
      E := FEdges[E].Next;
    end;
  end;
end;

procedure TScalarFlow.BuildValueNumbers;
var
  LPending, LQueue, LTable: TArray<Integer>;
  LKeys: TArray<TFlowValueKey>;
  I, J, U, E, LRead, LWrite, LSize, LSlot, LProbe, LNumber, LSwap, LInput: Integer;
  N: TFlowNode;
  K: TFlowValueKey;
  H: Cardinal;

  function Mix(const AHash, APart: Cardinal): Cardinal;
  begin
    Result := Cardinal((UInt64(AHash xor APart) * 16777619) and $FFFFFFFF);
  end;

  function SameKey(const A, B: TFlowValueKey): Boolean;
  begin
    Result := (A.Kind = B.Kind) and (A.Bits = B.Bits) and (A.Offset = B.Offset) and (A.Width = B.Width) and
      (A.Left = B.Left) and (A.Right = B.Right) and (A.Value = B.Value);
  end;

begin
  SetLength(FValueNumbers, FCount + 1);
  if not FCompleteFlow or (FCount = 0) then Exit;
  SetLength(LPending, FCount + 1);
  SetLength(LQueue, FCount);
  SetLength(LKeys, FCount + 1);
  LSize := 16;
  while LSize < FCount * 2 do LSize := LSize * 2;
  SetLength(LTable, LSize);
  LRead := 0;
  LWrite := 0;
  for I := 1 to FCount do
  begin
    N := FNodes[I];
    LPending[I] := -1;
    if N.Kind = fkInput then
    begin
      if (N.Reg < 0) or (N.Reg >= FRegisters) then Continue;
    end
    else if N.Kind = fkConst then
    begin
      if (N.Reg <> -1) or (Length(N.Inputs) <> 0) or (N.ValueKind <> fvConstant) then Continue;
    end
    else if N.Kind = fkPhi then
    begin
      if (N.Reg < 0) or (N.Reg >= FRegisters) or (Length(N.Inputs) = 0) then Continue;
    end
    else if not (N.Kind in [fkExtract, fkZeroExtend, fkSignExtend, fkAdd, fkSub, fkMul, fkAnd, fkOr, fkXor, fkNeg, fkNot]) then Continue;
    if not (N.Bits in [8, 16, 32, 64]) then Continue;
    LPending[I] := Length(N.Inputs);
    if LPending[I] = 0 then
    begin
      LQueue[LWrite] := I;
      Inc(LWrite);
    end;
  end;
  while LRead < LWrite do
  begin
    I := LQueue[LRead];
    Inc(LRead);
    N := FNodes[I];
    LNumber := I;
    if N.Kind = fkPhi then
    begin
      LNumber := FValueNumbers[N.Inputs[0]];
      for J := 1 to High(N.Inputs) do
        if FValueNumbers[N.Inputs[J]] <> LNumber then begin LNumber := 0; Break; end;
      if (LNumber = 0) or (TypeValueBits(LNumber) <> N.Bits) then Continue;
    end
    else if N.Kind <> fkInput then
    begin
      K := Default(TFlowValueKey);
      K.Kind := N.Kind;
      K.Bits := N.Bits;
      K.Offset := N.Offset;
      K.Width := TypeValueBits(I);
      if N.Kind = fkConst then K.Value := N.Value;
      if Length(N.Inputs) > 0 then K.Left := FValueNumbers[N.Inputs[0]];
      if Length(N.Inputs) > 1 then K.Right := FValueNumbers[N.Inputs[1]];
      if (N.Kind in [fkExtract, fkZeroExtend]) and (N.Offset = 0) and (K.Left > 0) and
        (K.Width = N.Bits) and (TypeValueBits(K.Left) = N.Bits) then LNumber := K.Left
      else if (N.Kind = fkExtract) and (N.Offset = 0) and (K.Left > 0) and (FNodes[K.Left].Kind = fkZeroExtend) and
        (FNodes[K.Left].Bits >= N.Bits) then
      begin
        LInput := FValueNumbers[FNodes[K.Left].Inputs[0]];
        if TypeValueBits(LInput) = N.Bits then LNumber := LInput;
      end;
      if (N.Kind in [fkAdd, fkMul, fkAnd, fkOr, fkXor]) and (K.Left > K.Right) then
      begin
        LSwap := K.Left; K.Left := K.Right; K.Right := LSwap;
      end;
      if LNumber = I then
      begin
        H := Mix(2166136261, Ord(K.Kind));
        H := Mix(Mix(Mix(H, Cardinal(K.Bits)), Cardinal(K.Offset)), Cardinal(K.Width));
        H := Mix(Mix(H, Cardinal(K.Left)), Cardinal(K.Right));
        H := Mix(Mix(H, Cardinal(K.Value and $FFFFFFFF)), Cardinal(K.Value shr 32));
        LSlot := Integer(H and Cardinal(LSize - 1));
        for LProbe := 0 to 63 do
        begin
          J := LTable[LSlot];
          if J = 0 then
          begin
            LKeys[I] := K;
            LTable[LSlot] := I;
            Break;
          end;
          if SameKey(K, LKeys[J]) then begin LNumber := J; Break; end;
          LSlot := (LSlot + 1) and (LSize - 1);
        end;
      end;
    end;
    FValueNumbers[I] := LNumber;
    E := FHeads[I];
    while E <> 0 do
    begin
      U := FEdges[E].User;
      if LPending[U] > 0 then
      begin
        Dec(LPending[U]);
        if LPending[U] = 0 then
        begin
          LQueue[LWrite] := U;
          Inc(LWrite);
        end;
      end;
      E := FEdges[E].Next;
    end;
  end;
end;

function TScalarFlow.ValueNumber(const ANode: Integer): Integer;
begin
  Result := 0;
  if not FReady or (ANode <= 0) or (ANode > FCount) then Exit;
  if Length(FValueNumbers) = 0 then BuildValueNumbers;
  Result := FValueNumbers[ANode];
end;

function TScalarFlow.TypeValueBits(const ANode: Integer): Integer;
begin
  Result := 0;
  if (ANode <= 0) or (ANode > FCount) then Exit;
  case FNodes[ANode].Kind of
    fkFlag, fkCondition, fkFlagInvert, fkMulOverflow, fkRotateFlag, fkDivideFault: Result := 1;
    fkSignExtend: Result := FNodes[ANode].Offset;
    fkInsert: Result := FWidth;
    fkZeroExtend:
      if FNodes[ANode].Reg >= 0 then Result := FWidth else Result := FNodes[ANode].Bits;
  else Result := FNodes[ANode].Bits;
  end;
end;

function TScalarFlow.TypeAddress(const AOp: TOperand): Boolean;
var
  S, T, LPrefix, LNumber: string;
  P, Q, LOpen, LStar, R, B, LBase, LIndex, LScale: Integer;
  LHigh, LNegative, LHaveDisp: Boolean;
  LDisp: Int64;
begin
  Result := False;
  if (AOp.Kind <> okMem) or (AOp.Seg <> '') then Exit;
  S := LowerCase(Trim(AOp.Text));
  LOpen := Pos('[', S);
  if (LOpen = 0) or (S[Length(S)] <> ']') then Exit;
  LPrefix := Trim(Copy(S, 1, LOpen - 1));
  if not (((LPrefix = '') and (AOp.MemBits = 0)) or ((LPrefix = 'byte ptr') and (AOp.MemBits = 8)) or
    ((LPrefix = 'word ptr') and (AOp.MemBits = 16)) or ((LPrefix = 'dword ptr') and (AOp.MemBits = 32)) or
    ((LPrefix = 'qword ptr') and (AOp.MemBits = 64))) then Exit;
  S := StringReplace(Copy(S, LOpen + 1, Length(S) - LOpen - 1), ' ', '', [rfReplaceAll]);
  LBase := -1; LIndex := -1; LScale := 1; LDisp := 0; LHaveDisp := False;
  P := 1;
  while P <= Length(S) do
  begin
    LNegative := S[P] = '-';
    if (S[P] = '+') or LNegative then Inc(P);
    Q := P;
    while (Q <= Length(S)) and (S[Q] <> '+') and (S[Q] <> '-') do Inc(Q);
    T := Copy(S, P, Q - P);
    if T = '' then Exit;
    LStar := Pos('*', T);
    if LStar <> 0 then
    begin
      if (LIndex <> -1) or not TryStrToInt(Copy(T, LStar + 1, MaxInt), LScale) or not (LScale in [1, 2, 4, 8]) then Exit;
      T := Copy(T, 1, LStar - 1);
    end;
    if RegFromName(T, R, B, LHigh) then
    begin
      if LNegative or LHigh or (B <> FWidth) or (R < 0) or (R >= FRegisters) then Exit;
      if LStar <> 0 then LIndex := R
      else if LBase = -1 then LBase := R
      else if LIndex = -1 then LIndex := R
      else Exit;
    end
    else
    begin
      if (LStar <> 0) or LHaveDisp then Exit;
      LNumber := T;
      if Copy(LNumber, 1, 2) = '0x' then LNumber := '$' + Copy(LNumber, 3, MaxInt);
      if not TryStrToInt64(LNumber, LDisp) or (LDisp < 0) or (LDisp > Int64(High(Integer)) + Ord(LNegative)) then Exit;
      if LNegative then LDisp := -LDisp;
      LHaveDisp := True;
    end;
    P := Q;
  end;
  Result := (LBase = AOp.Base) and (LIndex = AOp.Index) and (LScale = AOp.Scale) and (LDisp = AOp.Disp) and
    ((LBase >= 0) or (LIndex >= 0));
end;

procedure TScalarFlow.BuildTypeEvidence;
var
  I, J, K, N, L, R, B, LOther, ROther, BOther, LTop, LFirst, LLast: Integer;
  LOp, LOtherOp: TFlowFlagOp;
  LInsn: TAsmInsn;
  LMem, LReg: TOperand;
  LUse: TFlowTypeUses;
  LAccess: TFlowTypeUse;
  LQueue: TArray<Integer>;
  LQueued: TArray<Boolean>;
  LInitial: array[0..15] of Integer;
  LValid: Boolean;
  V: UInt64;

  procedure Seed(const ANode: Integer; const AUses: TFlowTypeUses);
  begin
    if (ANode > 0) and (ANode <= FCount) and (TypeValueBits(ANode) in [8, 16, 32, 64]) then
      FTypeDirect[ANode] := FTypeDirect[ANode] + AUses;
  end;

  procedure Push(const ANode: Integer);
  begin
    if LQueued[ANode] then Exit;
    LQueued[ANode] := True;
    LQueue[LTop] := ANode;
    Inc(LTop);
  end;

begin
  FTypeDirect := nil;
  FTypeUses := nil;
  FillChar(FInputSlices, SizeOf(FInputSlices), 0);
  FillChar(LInitial, SizeOf(LInitial), 0);
  SetLength(FTypeDirect, FCount + 1);
  for I := 1 to FCount do
  begin
    if FNodes[I].Block >= 0 then Break;
    if (FNodes[I].Kind = fkInput) and (FNodes[I].Reg in [0..15]) then LInitial[FNodes[I].Reg] := I;
  end;
  if FCompleteFlow then
  begin
    for I := 0 to High(FCfg.Insns) do
    begin
      LInsn := FCfg.Insns[I];
      if (LInsn.Prefix <> '') or (LInsn.OpCount <> 2) or (FCfg.Role[I] <> irNormal) or
        ((LInsn.Mnemonic <> 'mov') and (LInsn.Mnemonic <> 'movzx') and (LInsn.Mnemonic <> 'movsx') and (LInsn.Mnemonic <> 'movsxd')) then Continue;
      if LInsn.Ops[0].Kind = okMem then begin LMem := LInsn.Ops[0]; LReg := LInsn.Ops[1]; end
      else begin LMem := LInsn.Ops[1]; LReg := LInsn.Ops[0]; end;
      if not TypeAddress(LMem) then Continue;
      if LInsn.Mnemonic = 'mov' then
      begin
        if (LMem.MemBits = 0) and RegisterOperand(LReg) then LMem.MemBits := LReg.Bits;
        if not ((RegisterOperand(LReg) and (LReg.Bits = LMem.MemBits)) or
          ((LInsn.Ops[0].Kind = okMem) and (LReg.Kind = okImm))) then Continue;
      end
      else
      begin
        if (LInsn.Ops[1].Kind <> okMem) or not RegisterOperand(LReg) or (LMem.MemBits >= LReg.Bits) then Continue;
        if LInsn.Mnemonic = 'movsxd' then
        begin
          if (LMem.MemBits <> 32) or (LReg.Bits <> 64) then Continue;
        end
        else if not (LMem.MemBits in [8, 16]) then Continue;
      end;
      if not (LMem.MemBits in [8, 16, 32, 64]) or (LMem.MemBits > FWidth) then Continue;
      case LMem.MemBits of
        8: LAccess := tuAccess8;
        16: LAccess := tuAccess16;
        32: LAccess := tuAccess32;
      else LAccess := tuAccess64;
      end;
      if (LMem.Base >= 0) and not (LMem.Base in [RegEsp, RegEbp]) then
        Seed(BeforeVersion(I, LMem.Base), [tuAddressBase, LAccess]);
      if (LMem.Index >= 0) and not (LMem.Index in [RegEsp, RegEbp]) then
        Seed(BeforeVersion(I, LMem.Index), [tuAddressIndex]);
    end;
    for I := 1 to FCount do
    begin
      if FNodes[I].Kind = fkCondition then
      begin
        case TFlowCondition(FNodes[I].Offset) of
          fcLess, fcGreaterEqual, fcLessEqual, fcGreater: LUse := [tuSignedCompare];
          fcBelow, fcAboveEqual, fcBelowEqual, fcAbove: LUse := [tuUnsignedCompare];
        else Continue;
        end;
        if (Length(FNodes[I].Inputs) = 0) or not ComparisonSource(FNodes[I].Inputs[0], LOp, B, L, R) or (LOp <> foSub) then Continue;
        LValid := True;
        for J := 1 to High(FNodes[I].Inputs) do
          if not ComparisonSource(FNodes[I].Inputs[J], LOtherOp, BOther, LOther, ROther) or
            (LOtherOp <> LOp) or (BOther <> B) or (LOther <> L) or (ROther <> R) or
            (FNodes[CanonicalVersion(FNodes[I].Inputs[J])].Insn <> FNodes[CanonicalVersion(FNodes[I].Inputs[0])].Insn) then
          begin LValid := False; Break; end;
        if not LValid then Continue;
        if TypeValueBits(L) = B then Seed(L, LUse);
        if TypeValueBits(R) = B then Seed(R, LUse);
      end
      else if (FNodes[I].Kind = fkSignExtend) and (Length(FNodes[I].Inputs) = 1) then
      begin
        N := FNodes[I].Inputs[0];
        if TypeValueBits(N) = FNodes[I].Bits then Seed(N, [tuSignedExtend]);
      end
      else if (FNodes[I].Kind in [fkZeroExtend, fkInsert]) and (Length(FNodes[I].Inputs) > 0) and
        (FNodes[I].Insn >= 0) and (FNodes[I].Insn < Length(FCfg.Insns)) and (FCfg.Insns[FNodes[I].Insn].Mnemonic = 'movzx') then
      begin
        N := FNodes[I].Inputs[High(FNodes[I].Inputs)];
        if TypeValueBits(N) < FNodes[I].Bits then Seed(N, [tuUnsignedExtend]);
      end;
    end;
  end;
  for I := 1 to High(FCallTypeSeeds) do
    if FCallTypeSeeds[I] <> [] then Seed(I, FCallTypeSeeds[I]);
  FTypeUses := Copy(FTypeDirect, 0, FCount + 1);
  SetLength(LQueue, FCount);
  SetLength(LQueued, FCount + 1);
  LTop := 0;
  for I := 1 to FCount do if FTypeUses[I] <> [] then Push(I);
  while LTop > 0 do
  begin
    Dec(LTop);
    I := LQueue[LTop];
    LQueued[I] := False;
    B := TypeValueBits(I);
    LFirst := 0;
    LLast := High(FNodes[I].Inputs);
    case FNodes[I].Kind of
      fkPhi: if not (FNodes[I].Reg in [0..15]) then Continue;
      fkZeroExtend: if FNodes[I].Bits <> B then Continue;
      fkConditional: LFirst := 1;
      fkSelect, fkMemChoice: ;
      fkMemPack:
        begin
          if (B <> FWidth) or (ValueOf(I, V) <> fvOrigin) or (V >= UInt64(FRegisters)) then Continue;
          N := LInitial[Integer(V)];
          if N = 0 then Continue;
          LUse := FTypeUses[N] + FTypeUses[I];
          if LUse <> FTypeUses[N] then
          begin
            FTypeUses[N] := LUse;
            Push(N);
          end;
          Continue;
        end;
    else Continue;
    end;
    for K := LFirst to LLast do
    begin
      N := FNodes[I].Inputs[K];
      if (N <= 0) or (TypeValueBits(N) <> B) or (FNodes[N].Kind in [fkOpaque, fkConst]) then Continue;
      LUse := FTypeUses[N] + FTypeUses[I];
      if LUse = FTypeUses[N] then Continue;
      FTypeUses[N] := LUse;
      Push(N);
    end;
  end;
  for I := 1 to FCount do
    if (FNodes[I].Kind = fkExtract) and (FTypeUses[I] <> []) and (Length(FNodes[I].Inputs) = 1) then
    begin
      N := FNodes[I].Inputs[0];
      B := TypeValueBits(I);
      if (TypeValueBits(N) <> FWidth) or (B >= FWidth) or (ValueOf(N, V) <> fvOrigin) or (V >= UInt64(FRegisters)) then Continue;
      J := -1;
      if FNodes[I].Offset = 0 then
        case B of
          8: J := 0;
          16: J := 2;
          32: J := 3;
        end
      else if (B = 8) and (FNodes[I].Offset = 8) then J := 1;
      if J >= 0 then FInputSlices[Integer(V), J] := FInputSlices[Integer(V), J] + FTypeUses[I];
    end;
  FTypesReady := True;
end;

function ResolveTypeEvidence(const ABits: Integer; const AUses: TFlowTypeUses): TFlowTypeCandidate;
var S, U, P, I: Boolean;
begin
  Result := Default(TFlowTypeCandidate);
  if not (ABits in [8, 16, 32, 64]) then Exit;
  Result.Bits := ABits;
  Result.Observed := AUses;
  S := AUses * [tuSignedCompare, tuSignedExtend] <> [];
  U := AUses * [tuUnsignedCompare, tuUnsignedExtend] <> [];
  P := tuAddressBase in AUses;
  I := tuAddressIndex in AUses;
  if P and (S or U or I) then Result.Kind := ftAmbiguous
  else if P then Result.Kind := ftAddress
  else if S and U then Result.Kind := ftMixedInteger
  else if S then Result.Kind := ftSigned
  else if U then Result.Kind := ftUnsigned
  else if I then Result.Kind := ftIndex;
end;

procedure TScalarFlow.BuildTypeCandidates;
var
  Q: TArray<Integer>;
  Queued: TArray<Boolean>;
  I, J, N, E, Top, First, B: Integer;
  U, Common: TFlowTypeUses;

  procedure Push(const ANode: Integer);
  begin
    if Queued[ANode] then Exit;
    Queued[ANode] := True;
    Q[Top] := ANode;
    Inc(Top);
  end;

begin
  if not FTypesReady then BuildTypeEvidence;
  FTypeCommon := Copy(FTypeUses, 0, FCount + 1);
  SetLength(Q, FCount);
  SetLength(Queued, FCount + 1);
  Top := 0;
  for I := 1 to FCount do Push(I);
  while Top > 0 do
  begin
    Dec(Top);
    I := Q[Top];
    Queued[I] := False;
    B := TypeValueBits(I);
    if not (B in [8, 16, 32, 64]) then Continue;
    First := 0;
    case FNodes[I].Kind of
      fkPhi: if not (FNodes[I].Reg in [0..15]) then Continue;
      fkZeroExtend: if FNodes[I].Bits <> B then Continue;
      fkConditional: First := 1;
      fkSelect, fkMemChoice: ;
    else Continue;
    end;
    if First >= Length(FNodes[I].Inputs) then Continue;
    Common := [Low(TFlowTypeUse)..High(TFlowTypeUse)];
    for J := First to High(FNodes[I].Inputs) do
    begin
      N := FNodes[I].Inputs[J];
      if (N <= 0) or (TypeValueBits(N) <> B) or (FNodes[N].Kind in [fkOpaque, fkConst]) then
      begin
        Common := [];
        Break;
      end;
      Common := Common * FTypeCommon[N];
    end;
    U := FTypeCommon[I] + Common;
    if U = FTypeCommon[I] then Continue;
    FTypeCommon[I] := U;
    E := FirstUse(I);
    while E <> 0 do
    begin
      N := UseNode(E);
      if N > 0 then Push(N);
      E := NextUse(E);
    end;
  end;
end;

function TScalarFlow.TypeCandidate(const ANode: Integer): TFlowTypeCandidate;
begin
  Result := Default(TFlowTypeCandidate);
  if not TypeEvidenceAvailable or (ANode <= 0) or (ANode > FCount) then Exit;
  if Length(FTypeCommon) = 0 then BuildTypeCandidates;
  Result := ResolveTypeEvidence(TypeValueBits(ANode), FTypeCommon[ANode]);
end;

function TScalarFlow.ReturnRegisterCandidate: TFlowTypeCandidate;
var I, B, N, Count: Integer; C: TFlowTypeCandidate; U: TFlowTypeUses; V: UInt64;
begin
  Result := Default(TFlowTypeCandidate);
  if not TypeEvidenceAvailable or not FCfg.ReturnsValue or FCfg.LowReturn or FCfg.FallsOffEnd or (Length(FCfg.OutsideTargets) <> 0) then Exit;
  Count := 0;
  U := [Low(TFlowTypeUse)..High(TFlowTypeUse)];
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I];
    if FCfg.Blocks[B].Kind <> bkRet then Continue;
    N := BeforeVersion(FCfg.Blocks[B].Last, RegEax);
    if (N <= 0) or (NodeKind(N) = fkOpaque) or ((ValueOf(N, V) = fvOrigin) and (V = RegEax)) then Exit;
    C := TypeCandidate(N);
    if C.Bits <> FWidth then Exit;
    U := U * C.Observed;
    Inc(Count);
  end;
  if Count > 0 then Result := ResolveTypeEvidence(FWidth, U);
end;

function TScalarFlow.ReturnRegisterZeroUpper32: Boolean;
var I, B, K, Count, Head, Tail, J, First, Last, N: Integer; Seen: TArray<Boolean>; Queue: TArray<Integer>; V: TFlowNode;

  function Enqueue(const ANode: Integer): Boolean;
  begin
    Result := (ANode > 0) and (ANode <= FCount) and (TypeValueBits(ANode) = 64);
    if not Result or Seen[ANode] then Exit;
    Seen[ANode] := True;
    Queue[Tail] := ANode;
    Inc(Tail);
  end;

begin
  Result := False;
  if not TypeEvidenceAvailable or not FCfg.Is64 or not FCfg.ReturnsValue or FCfg.FallsOffEnd or (Length(FCfg.OutsideTargets) <> 0) then Exit;
  SetLength(Seen, FCount + 1);
  SetLength(Queue, FCount);
  Count := 0; Head := 0; Tail := 0;
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I];
    if FCfg.Blocks[B].Kind <> bkRet then Continue;
    K := FCfg.Blocks[B].Last;
    if (FCfg.Role[K] <> irNormal) or not ((FCfg.Insns[K].Mnemonic = 'ret') or (FCfg.Insns[K].Mnemonic = 'retn')) then Exit;
    if not Enqueue(BeforeVersion(K, RegEax)) then Exit;
    Inc(Count);
  end;
  if Count = 0 then Exit;
  while Head < Tail do
  begin
    N := Queue[Head]; Inc(Head);
    V := FNodes[N]; First := 0; Last := High(V.Inputs);
    case V.Kind of
      fkConst: if V.Value > High(Cardinal) then Exit;
      fkZeroExtend:
        begin
          if Length(V.Inputs) <> 1 then Exit;
          if (V.Reg >= 0) and (V.Bits = 32) then Last := -1
          else if V.Bits <> 64 then Exit;
          if (V.Bits = 64) and (TypeValueBits(V.Inputs[0]) in [8, 16, 32]) then Last := -1;
        end;
      fkInsert:
        begin
          if (Length(V.Inputs) <> 2) or not (V.Bits in [8, 16]) or (V.Offset < 0) or (V.Offset + V.Bits > 32) then Exit;
          Last := 0;
        end;
      fkPhi, fkSelect, fkMemChoice: if Last < 0 then Exit;
      fkConditional:
        begin
          if Last <> 2 then Exit;
          First := 1;
        end;
    else Exit;
    end;
    for J := First to Last do
      if not Enqueue(V.Inputs[J]) then Exit;
  end;
  Result := True;
end;

function TScalarFlow.InputRegisterLow32Only(const AReg: Integer): Boolean;
var I, N, U, E, Head, Tail: Integer; Seen: TArray<Boolean>; Queue: TArray<Integer>; V: TFlowNode; Narrow: Boolean;

  function NarrowObservation(const ANode: TFlowNode): Boolean;
  var Insn: TAsmInsn;
  begin
    Result := False;
    if (ANode.Insn < 0) or (ANode.Insn >= Length(FCfg.Insns)) then Exit;
    Insn := FCfg.Insns[ANode.Insn];
    Result := ((Insn.Mnemonic = 'cmp') or (Insn.Mnemonic = 'test')) and (Insn.OpCount = 2) and
      (Insn.Ops[0].Kind = okReg) and (Insn.Ops[0].Bits in [8, 16, 32]) and
      ((Insn.Ops[1].Kind = okImm) or ((Insn.Ops[1].Kind = okReg) and (Insn.Ops[1].Bits = Insn.Ops[0].Bits)));
  end;

begin
  Result := False;
  if not TypeEvidenceAvailable or not FAllScalar or not FCfg.Is64 or FCfg.FallsOffEnd or (Length(FCfg.OutsideTargets) <> 0) or
    not (AReg in [RegEcx, RegEdx, 8, 9]) then Exit;
  N := 0;
  for I := 1 to FCount do
    if (FNodes[I].Kind = fkInput) and (FNodes[I].Reg = AReg) then begin N := I; Break; end;
  if N = 0 then Exit;
  SetLength(Seen, FCount + 1); SetLength(Queue, FCount);
  Head := 0; Tail := 1; Queue[0] := N; Seen[N] := True; Narrow := False;
  while Head < Tail do
  begin
    N := Queue[Head]; Inc(Head);
    E := FirstUse(N);
    while E <> 0 do
    begin
      U := UseNode(E); V := FNodes[U];
      if (V.Kind = fkExtract) and (V.Offset >= 0) and (V.Bits in [8, 16, 32]) and (V.Offset + V.Bits <= 32) then Narrow := True
      else if (V.Kind = fkObserve) and NarrowObservation(V) then Narrow := True
      else if ((V.Kind = fkPhi) and (V.Bits = 64)) or ((V.Kind = fkZeroExtend) and (V.Bits = 64) and (Length(V.Inputs) = 1)) then
      begin
        if not Seen[U] then begin Seen[U] := True; Queue[Tail] := U; Inc(Tail); end;
      end
      else Exit;
      E := NextUse(E);
    end;
  end;
  Result := Narrow;
end;

function TScalarFlow.LoopInduction(const ABlock, AReg: Integer; out AInfo: TFlowInduction): Boolean;
var
  B: TBlock;
  P, I, Phi, Init, Update, Arithmetic, Base, Bits, K, FlagNode, Left, Right, CompareBits, Latch, Next, Depth, PredCount, CompareBlock, CompareValue, BodyEdge, Candidate, BoundReg, BoundEntry: Integer;
  Step, Start, Bound, Limit, Distance, Count, First: UInt64;
  Op: TFlowFlagOp;
  Code: string;
  Flags: set of 16..20;
  Descending, PreTest: Boolean;
  Cmp: TAsmInsn;

  function Follow(const ANode: Integer): Integer;
  var J: Integer;
  begin
    Result := ANode;
    for J := 1 to 32 do
    begin
      if (Result <= 0) or (FNodes[Result].Kind <> fkPhi) or (Length(FNodes[Result].Inputs) <> 1) then Exit;
      Result := FNodes[Result].Inputs[0];
    end;
  end;

  function IsLowValue(const ANode, AFull: Integer): Boolean;
  var N: Integer;
  begin
    N := Follow(ANode);
    Result := (N = AFull) and (Bits = FWidth);
    if not Result and (N > 0) then
      Result := (FNodes[N].Kind = fkExtract) and (FNodes[N].Bits = Bits) and
        (FNodes[N].Offset = 0) and (Length(FNodes[N].Inputs) = 1) and (Follow(FNodes[N].Inputs[0]) = AFull);
  end;

  function PreTestLatch(const AEdge: Integer): Integer;
  var Cur, Prev, J, D, N: Integer; Block: TBlock;
  begin
    Result := -1;
    Prev := ABlock;
    Cur := FCfg.Blocks[ABlock].Succ[AEdge];
    for D := 1 to 31 do
    begin
      if (Cur < 0) or (Cur = ABlock) or (Cur = FCfg.Blocks[ABlock].Succ[1 - AEdge]) then Exit;
      Block := FCfg.Blocks[Cur];
      N := 0;
      for J := 0 to High(Block.Pred) do
        if FCfg.Blocks[Block.Pred[J]].Reachable then
        begin
          if Block.Pred[J] <> Prev then Exit;
          Inc(N);
        end;
      if (N <> 1) or not (Block.Kind in [bkFall, bkJump]) or (Length(Block.Succ) <> 1) then Exit;
      if Block.Succ[0] = ABlock then Exit(Cur);
      Prev := Cur;
      Cur := Block.Succ[0];
    end;
  end;

begin
  AInfo := Default(TFlowInduction);
  Result := False;
  if not FReady or not FCompleteFlow or (ABlock <= 0) or (ABlock >= FCfg.BlockCount) or
    (AReg < 0) or (AReg >= FRegisters) or not TrackedSlot(AReg) then Exit;
  if not FCfg.Blocks[ABlock].Reachable or (Length(FNodes[EntryVersion(ABlock, AReg)].Inputs) <> 2) then Exit;
  Latch := ABlock;
  for Depth := 1 to 31 do
  begin
    B := FCfg.Blocks[Latch];
    if B.Kind = bkCond then Break;
    if not (B.Kind in [bkFall, bkJump]) or (Length(B.Succ) <> 1) then Exit;
    Next := B.Succ[0];
    if (Next < 0) or (Next = ABlock) or (Next = Latch) then Exit;
    PredCount := 0;
    for I := 0 to High(FCfg.Blocks[Next].Pred) do
      if FCfg.Blocks[FCfg.Blocks[Next].Pred[I]].Reachable then
      begin
        if FCfg.Blocks[Next].Pred[I] <> Latch then Exit;
        Inc(PredCount);
      end;
    if PredCount <> 1 then Exit;
    Latch := Next;
  end;
  B := FCfg.Blocks[Latch];
  PreTest := False;
  BodyEdge := 0;
  CompareBlock := Latch;
  if (B.Kind <> bkCond) or (Length(B.Succ) <> 2) or (B.Succ[0] <> ABlock) or (B.Succ[1] = ABlock) or (B.Succ[1] < 0) then
  begin
    B := FCfg.Blocks[ABlock];
    if (B.Kind <> bkCond) or (Length(B.Succ) <> 2) or (B.Succ[0] < 0) or (B.Succ[1] < 0) or (B.Succ[0] = B.Succ[1]) then Exit;
    Latch := PreTestLatch(0);
    Candidate := PreTestLatch(1);
    if (Latch >= 0) and (Candidate >= 0) then Exit;
    if Latch < 0 then
    begin
      Latch := Candidate;
      BodyEdge := 1;
    end;
    if Latch < 0 then Exit;
    PreTest := True;
    CompareBlock := ABlock;
  end;
  P := -1;
  for I := 0 to High(FCfg.Blocks[ABlock].Pred) do
    if FCfg.Blocks[FCfg.Blocks[ABlock].Pred[I]].Reachable and (FCfg.Blocks[ABlock].Pred[I] <> Latch) then
    begin
      if P >= 0 then Exit;
      P := FCfg.Blocks[ABlock].Pred[I];
    end;
  if P < 0 then Exit;
  Phi := EntryVersion(ABlock, AReg);
  Init := ExitVersion(P, AReg);
  Update := Follow(ExitVersion(Latch, AReg));
  if (Phi = 0) or (Init = 0) or (Update = 0) or (Length(FNodes[Phi].Inputs) <> 2) or
    (FNodes[Update].Kind <> fkZeroExtend) or (Length(FNodes[Update].Inputs) <> 1) then Exit;
  Bits := FNodes[Update].Bits;
  if not (Bits in [32, 64]) or (Bits > FWidth) then Exit;
  Arithmetic := FNodes[Update].Inputs[0];
  if not (FNodes[Arithmetic].Kind in [fkAdd, fkSub]) or (FNodes[Arithmetic].Bits <> Bits) or
    (Length(FNodes[Arithmetic].Inputs) <> 2) then Exit;
  Base := FNodes[Arithmetic].Inputs[0];
  if not IsLowValue(Base, Phi) or (ValueOf(FNodes[Arithmetic].Inputs[1], Step) <> fvConstant) or
    (Step = 0) or (Step > (MaskOf(Bits) shr 1)) then Exit;
  Descending := FNodes[Arithmetic].Kind = fkSub;
  if PreTest and (Follow(ExitVersion(ABlock, AReg)) <> Phi) then Exit;
  AInfo.PreTest := PreTest;
  AInfo.Header := ABlock;
  AInfo.Latch := Latch;
  AInfo.Reg := AReg;
  AInfo.Bits := Bits;
  AInfo.InitialNode := Init;
  AInfo.UpdateNode := Update;
  AInfo.Step := Step;
  AInfo.Descending := Descending;
  AInfo.InitialKnown := ValueOf(Init, Start) = fvConstant;
  if AInfo.InitialKnown then AInfo.Initial := Start and MaskOf(Bits);
  Result := True;
  B := FCfg.Blocks[CompareBlock];
  if PreTest then CompareValue := Phi else CompareValue := Update;
  if B.Last <= B.First then Exit;
  K := B.Last - 1;
  Cmp := FCfg.Insns[K];
  if (Cmp.Mnemonic <> 'cmp') or (Cmp.OpCount <> 2) or not RegisterOperand(Cmp.Ops[0]) or
    (Cmp.Ops[0].Reg <> AReg) or (Cmp.Ops[0].Bits <> Bits) or not ((Cmp.Ops[1].Kind = okImm) or RegisterOperand(Cmp.Ops[1])) or
    (Follow(BeforeVersion(K, AReg)) <> CompareValue) then Exit;
  Code := CondOf(FCfg.Insns[B.Last].Mnemonic);
  if (Code = 'e') or (Code = 'ne') then Flags := [FlowZF]
  else if (Code = 'b') or (Code = 'ae') then Flags := [FlowCF]
  else if (Code = 'be') or (Code = 'a') then Flags := [FlowCF, FlowZF]
  else if (Code = 'l') or (Code = 'ge') then Flags := [FlowSF, FlowOF]
  else if (Code = 'le') or (Code = 'g') then Flags := [FlowSF, FlowOF, FlowZF]
  else Exit;
  Bound := 0;
  BoundEntry := 0;
  AInfo.BoundKnown := False;
  for I := FlowCF to FlowPF do
    if I in Flags then
    begin
      FlagNode := BeforeVersion(B.Last, I);
      if not ComparisonSource(FlagNode, Op, CompareBits, Left, Right) or (Op <> foSub) or
        (CompareBits <> Bits) or (FNodes[CanonicalVersion(FlagNode)].Insn <> K) or
        not IsLowValue(Left, CompareValue) then Exit;
      if ValueOf(Right, Bound) <> fvConstant then
      begin
        if not RegisterOperand(Cmp.Ops[1]) or (Cmp.Ops[1].Bits <> Bits) then Exit;
        BoundReg := Cmp.Ops[1].Reg;
        BoundEntry := EntryVersion(ABlock, BoundReg);
        if (BoundReg = AReg) or (BoundEntry <= 0) or (Follow(BeforeVersion(K, BoundReg)) <> BoundEntry) or
          (Follow(ExitVersion(Latch, BoundReg)) <> BoundEntry) or not IsLowValue(Right, BoundEntry) then Exit;
      end;
    end;
  if PreTest and (BodyEdge = 1) then
  begin
    if Code = 'e' then Code := 'ne' else if Code = 'ne' then Code := 'e'
    else if Code = 'b' then Code := 'ae' else if Code = 'ae' then Code := 'b'
    else if Code = 'be' then Code := 'a' else if Code = 'a' then Code := 'be'
    else if Code = 'l' then Code := 'ge' else if Code = 'ge' then Code := 'l'
    else if Code = 'le' then Code := 'g' else if Code = 'g' then Code := 'le';
  end;
  AInfo.BoundInvariant := True;
  AInfo.BoundNode := Right;
  AInfo.Condition := Code;
  if BoundEntry <> 0 then
  begin
    AInfo.TripCountIsBound := PreTest and not Descending and (Step = 1) and AInfo.InitialKnown and
      (AInfo.Initial = 0) and ((Code = 'b') or (Code = 'ne'));
    Exit;
  end;
  AInfo.Bound := Bound;
  AInfo.BoundKnown := True;
  if not AInfo.InitialKnown then Exit;
  Limit := MaskOf(Bits);
  Start := AInfo.Initial;
  if (Code = 'l') or (Code = 'le') or (Code = 'g') or (Code = 'ge') then
  begin
    Start := Start xor (UInt64(1) shl (Bits - 1));
    Bound := Bound xor (UInt64(1) shl (Bits - 1));
  end;
  if Descending then
  begin
    Start := Limit - Start;
    Bound := Limit - Bound;
    if Code = 'a' then Code := 'b' else if Code = 'ae' then Code := 'be'
    else if Code = 'g' then Code := 'l' else if Code = 'ge' then Code := 'le'
    else if (Code <> 'e') and (Code <> 'ne') then Exit;
  end
  else if (Code = 'a') or (Code = 'ae') or (Code = 'g') or (Code = 'ge') then Exit;
  if PreTest then
  begin
    Count := 0;
    if Code = 'e' then
    begin
      if Start = Bound then Count := 1;
    end
    else if Code = 'ne' then
    begin
      if (Bound < Start) or (((Bound - Start) mod Step) <> 0) then Exit;
      Count := (Bound - Start) div Step;
    end
    else if (Code = 'b') or (Code = 'l') then
    begin
      if Start < Bound then
      begin
        Distance := Bound - Start;
        Count := Distance div Step + Ord((Distance mod Step) <> 0);
      end;
    end
    else if (Code = 'be') or (Code = 'le') then
    begin
      if Start <= Bound then
      begin
        Count := (Bound - Start) div Step;
        if Count = High(UInt64) then Exit;
        Inc(Count);
      end;
    end
    else Exit;
  end
  else
  begin
    if Step > Limit - Start then Exit;
    First := Start + Step;
    Count := 1;
    if Code = 'e' then
    begin
      if First = Bound then Count := 2;
    end
    else if Code = 'ne' then
    begin
      if (Bound < First) or (((Bound - Start) mod Step) <> 0) then Exit;
      Count := (Bound - Start) div Step;
    end
    else if (Code = 'b') or (Code = 'l') then
    begin
      if First < Bound then
      begin
        Distance := Bound - Start;
        Count := Distance div Step + Ord((Distance mod Step) <> 0);
      end;
    end
    else if (Code = 'be') or (Code = 'le') then
    begin
      if First <= Bound then
      begin
        Distance := Bound - Start;
        Count := Distance div Step;
        if Count = High(UInt64) then Exit;
        Inc(Count);
      end;
    end
    else Exit;
  end;
  if Count > (Limit - Start) div Step then Exit;
  AInfo.TripCount := Count;
  AInfo.TripCountKnown := True;
  Distance := ModularMul(Step, Count);
  if Descending then Distance := ModularAdd(not Distance, 1);
  AInfo.FinalValue := ModularAdd(AInfo.Initial, Distance) and MaskOf(Bits);
end;

function TScalarFlow.Win64EntrySlotMask: Cardinal;
const Regs: array[0..3] of Integer = (RegEcx, RegEdx, 8, 9);
var I: Integer; LMask: Cardinal;
begin
  Result := 0;
  if not TypeEvidenceAvailable or not FCfg.Is64 or (FCfg.BlockCount = 0) then Exit;
  LMask := FCfg.Blocks[0].LiveIn;
  for I := 0 to High(Regs) do
    if (LMask and (Cardinal(1) shl Regs[I])) <> 0 then Result := Result or (Cardinal(1) shl I);
end;

function TScalarFlow.CallReturnRegisterCandidate(const AInsn: Integer): TFlowTypeCandidate;
begin
  Result := Default(TFlowTypeCandidate);
  if not TypeEvidenceAvailable or (AInsn < 0) or (AInsn >= Length(FTypedReturns)) or not FTypedReturns[AInsn] then Exit;
  Result := TypeCandidate(AfterVersion(AInsn, RegEax));
end;

function TScalarFlow.TypeEvidenceAvailable: Boolean;
begin
  Result := FReady and FCompleteFlow;
end;

function TScalarFlow.TypeEvidence(const ANode: Integer): TFlowTypeEvidence;
begin
  Result := Default(TFlowTypeEvidence);
  if not TypeEvidenceAvailable or (ANode <= 0) or (ANode > FCount) then Exit;
  if not FTypesReady then BuildTypeEvidence;
  Result.Bits := TypeValueBits(ANode);
  Result.Direct := FTypeDirect[ANode];
  Result.Observed := FTypeUses[ANode];
  Result.MixedIntegerInterpretation := (Result.Observed * [tuSignedCompare, tuSignedExtend] <> []) and
    (Result.Observed * [tuUnsignedCompare, tuUnsignedExtend] <> []);
end;

function TScalarFlow.InputTypeEvidence(const AReg: Integer): TFlowTypeEvidence;
var I: Integer;
begin
  Result := Default(TFlowTypeEvidence);
  if not FReady or (AReg < 0) or (AReg >= FRegisters) then Exit;
  for I := 1 to FCount do
  begin
    if FNodes[I].Block >= 0 then Exit;
    if (FNodes[I].Kind = fkInput) and (FNodes[I].Reg = AReg) then Exit(TypeEvidence(I));
  end;
end;

function TScalarFlow.InputSliceTypeEvidence(const AReg, ABits, AOffset: Integer): TFlowTypeEvidence;
var I: Integer;
begin
  Result := Default(TFlowTypeEvidence);
  if not TypeEvidenceAvailable or (AReg < 0) or (AReg >= FRegisters) then Exit;
  if (ABits = FWidth) and (AOffset = 0) then Exit(InputTypeEvidence(AReg));
  if ABits >= FWidth then Exit;
  I := -1;
  if AOffset = 0 then
    case ABits of
      8: I := 0;
      16: I := 2;
      32: I := 3;
    end
  else if (ABits = 8) and (AOffset = 8) then I := 1;
  if I < 0 then Exit;
  if not FTypesReady then BuildTypeEvidence;
  Result.Bits := ABits;
  Result.Observed := FInputSlices[AReg, I];
  Result.MixedIntegerInterpretation := (Result.Observed * [tuSignedCompare, tuSignedExtend] <> []) and
    (Result.Observed * [tuUnsignedCompare, tuUnsignedExtend] <> []);
end;

function TScalarFlow.MemoryLoadVersion(const AInsn: Integer): Integer;
begin
  Result := 0;
  if FReady and FCompleteFlow and (AInsn >= 0) and (AInsn < Length(FMemLoads)) then Result := FMemLoads[AInsn];
end;

function TScalarFlow.MemoryIndexVersion(const AInsn: Integer): Integer;
var N, R: Integer;
begin
  Result := 0;
  N := MemoryLoadVersion(AInsn);
  if (N = 0) or (FNodes[N].Kind <> fkMemChoice) or (FMemory = nil) then Exit;
  R := FMemory.MaskedIndexAt(AInsn);
  if R >= 0 then Result := BeforeVersion(AInsn, R);
end;

function TScalarFlow.MemoryEntryVersion(const ABlock, AOffset: Integer): Integer;
var
  B: Integer;
begin
  Result := 0;
  if not FReady or not FCompleteFlow or (FMemory = nil) or (ABlock < 0) or (ABlock >= Length(FMemEntry)) then Exit;
  B := FMemory.ByteIndex(AOffset);
  if (B >= 0) and (B < Length(FMemEntry[ABlock])) then Result := FMemEntry[ABlock][B];
end;

function TScalarFlow.MemoryConstant(const AInsn, ABits: Integer; out AValue: UInt64): Boolean;
var
  N: Integer;
begin
  AValue := 0;
  N := MemoryLoadVersion(AInsn);
  Result := (N <> 0) and (FNodes[N].Bits = ABits) and (ValueOf(N, AValue) = fvConstant);
end;

function TScalarFlow.MemoryBranch(const ABlock, APred, AQred: Integer; out ATrueFirst: Boolean; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
var
  H, F, K, N, LBudget: Integer;
  LHead: TBlock;
  LFlags: Cardinal;

  function Diamond(const B: Integer; out AHead, ATruePred: Integer; const ADepth: Integer): Boolean; forward;

  function Arm(const ATail, AJoin: Integer; out AHead, AEntry: Integer; const ADepth: Integer): Boolean;
  var C, P, T: Integer;
    LBlock, LPrev: TBlock;
  begin
    Result := False;
    C := ATail;
    LBlock := FCfg.Blocks[C];
    if not LBlock.Reachable or (LBlock.Order >= FCfg.Blocks[AJoin].Order) or (Length(LBlock.Succ) <> 1) or (LBlock.Succ[0] <> AJoin) then Exit;
    while LBudget > 0 do
    begin
      Dec(LBudget);
      LBlock := FCfg.Blocks[C];
      if Length(LBlock.Pred) = 2 then
      begin
        if not Diamond(C, P, T, ADepth + 1) then Exit;
        C := P;
        Continue;
      end;
      if Length(LBlock.Pred) <> 1 then Exit;
      P := LBlock.Pred[0];
      LPrev := FCfg.Blocks[P];
      if not LPrev.Reachable or (LPrev.Order >= LBlock.Order) then Exit;
      if (LPrev.Kind = bkCond) and (Length(LPrev.Succ) = 2) then
      begin
        if (LPrev.Succ[0] <> C) and (LPrev.Succ[1] <> C) then Exit;
        AHead := P;
        AEntry := C;
        Exit(True);
      end;
      if (Length(LPrev.Succ) <> 1) or (LPrev.Succ[0] <> C) then Exit;
      C := P;
    end;
  end;

  function Diamond(const B: Integer; out AHead, ATruePred: Integer; const ADepth: Integer): Boolean;
  var P, Q, H1, H2, E1, E2: Integer;
    LBlock: TBlock;
  begin
    Result := False;
    if (ADepth > 4) or (B = 0) then Exit;
    LBlock := FCfg.Blocks[B];
    if Length(LBlock.Pred) <> 2 then Exit;
    P := LBlock.Pred[0]; Q := LBlock.Pred[1];
    if (P = Q) or not Arm(P, B, H1, E1, ADepth) or not Arm(Q, B, H2, E2, ADepth) then Exit;
    if (H1 <> H2) or (E1 = E2) then Exit;
    AHead := H1;
    if FCfg.Blocks[H1].Succ[0] = E1 then ATruePred := P else ATruePred := Q;
    Result := True;
  end;

begin
  Result := False;
  if not FReady or (ABlock <= 0) or (ABlock >= FCfg.BlockCount) then Exit;
  LBudget := 64;
  if not Diamond(ABlock, H, N, 0) then Exit;
  if not (((FCfg.Blocks[ABlock].Pred[0] = APred) and (FCfg.Blocks[ABlock].Pred[1] = AQred)) or
    ((FCfg.Blocks[ABlock].Pred[1] = APred) and (FCfg.Blocks[ABlock].Pred[0] = AQred))) then Exit;
  ATrueFirst := N = APred;
  LHead := FCfg.Blocks[H];
  ACode := CondOf(FCfg.Insns[LHead.Last].Mnemonic);
  if (ACode = 'e') or (ACode = 'ne') then LFlags := Cardinal(1) shl FlowZF
  else if (ACode = 'b') or (ACode = 'ae') then LFlags := Cardinal(1) shl FlowCF
  else if (ACode = 'be') or (ACode = 'a') then LFlags := (Cardinal(1) shl FlowCF) or (Cardinal(1) shl FlowZF)
  else if (ACode = 'l') or (ACode = 'ge') then LFlags := (Cardinal(1) shl FlowSF) or (Cardinal(1) shl FlowOF)
  else if (ACode = 'le') or (ACode = 'g') then LFlags := (Cardinal(1) shl FlowSF) or (Cardinal(1) shl FlowOF) or (Cardinal(1) shl FlowZF)
  else Exit;
  F := 0;
  for K := FlowCF to FlowOF do
    if (LFlags and (Cardinal(1) shl K)) <> 0 then
    begin
      N := CanonicalVersion(FExit[H][K]);
      if (N = 0) or (FNodes[N].Kind <> fkFlag) or (FNodes[N].Reg <> K) or (FNodes[N].Block <> H) or
        (FNodes[N].Insn < LHead.First) or (FNodes[N].Insn >= LHead.Last) or (Length(FNodes[N].Inputs) <> 2) or
        ((FCfg.Insns[FNodes[N].Insn].Mnemonic <> 'cmp') and (FCfg.Insns[FNodes[N].Insn].Mnemonic <> 'test')) then Exit;
      if F = 0 then F := N
      else if (FNodes[N].Insn <> FNodes[F].Insn) or (FNodes[N].Bits <> FNodes[F].Bits) or (FNodes[N].Offset <> FNodes[F].Offset) or
        (FNodes[N].Inputs[0] <> FNodes[F].Inputs[0]) or (FNodes[N].Inputs[1] <> FNodes[F].Inputs[1]) then Exit;
    end;
  if F = 0 then Exit;
  Result := ComparisonSource(F, AOp, ABits, ALeft, ARight);
end;

function TScalarFlow.ScalarPhiInputs(const ANode: Integer; out ATrue, AFalse: Integer; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
var B, P, Q, I: Integer;
  LTrueFirst: Boolean;
  LBlock: TBlock;
begin
  Result := False;
  ATrue := 0; AFalse := 0;
  if not FReady or not FCompleteFlow or (ANode <= 0) or (ANode > FCount) or (FNodes[ANode].Kind <> fkPhi) or
    (FNodes[ANode].Reg < 0) or (FNodes[ANode].Reg >= FRegisters) then Exit;
  B := FNodes[ANode].Block;
  if (B <= 0) or (B >= FCfg.BlockCount) then Exit;
  LBlock := FCfg.Blocks[B];
  if Length(FNodes[ANode].Inputs) = 1 then
  begin
    P := -1;
    for I := 0 to High(LBlock.Pred) do
      if FCfg.Blocks[LBlock.Pred[I]].Reachable then
      begin
        if P >= 0 then Exit;
        P := LBlock.Pred[I];
      end;
    if (P < 0) or (FCfg.Blocks[P].Order >= LBlock.Order) then Exit;
    ATrue := FNodes[ANode].Inputs[0];
    Exit(ATrue <> 0);
  end;
  if (Length(LBlock.Pred) <> 2) or (Length(FNodes[ANode].Inputs) <> 2) then Exit;
  P := LBlock.Pred[0]; Q := LBlock.Pred[1];
  if not MemoryBranch(B, P, Q, LTrueFirst, ACode, AOp, ABits, ALeft, ARight) then Exit;
  ATrue := FNodes[ANode].Inputs[Ord(not LTrueFirst)];
  AFalse := FNodes[ANode].Inputs[Ord(LTrueFirst)];
  Result := (ATrue <> 0) and (AFalse <> 0);
end;

function TScalarFlow.MemoryByteVersion(const ANode: Integer): Integer;
var I, N, B, P: Integer;
begin
  if not FReady then Exit(0);
  Result := ANode;
  for I := 0 to 15 do
  begin
    if (Result <= 0) or (Result > FCount) then Exit(0);
    N := CanonicalVersion(Result);
    if N <> 0 then Exit(N);
    if (FNodes[Result].Kind <> fkPhi) or (Length(FNodes[Result].Inputs) <> 1) then Exit;
    B := FNodes[Result].Block;
    if (B = 0) or (Length(FCfg.Blocks[B].Pred) <> 1) then Exit(0);
    P := FCfg.Blocks[B].Pred[0];
    if FCfg.Blocks[P].Order >= FCfg.Blocks[B].Order then Exit(0);
    Result := FNodes[Result].Inputs[0];
  end;
  Result := 0;
end;

function TScalarFlow.MemoryByteBranches(const ABytes: TArray<Integer>; out ATrue, AFalse: TArray<Integer>; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
var I, N, B, T, P, Q: Integer;
  LTrueFirst: Boolean;
  LBytes: TArray<Integer>;
  LBlock: TBlock;
  V: UInt64;
begin
  Result := False;
  if not FReady or (Length(ABytes) = 0) or (Length(ABytes) > 8) then Exit;
  B := -1;
  LBytes := Copy(ABytes);
  for I := 0 to High(LBytes) do
  begin
    N := MemoryByteVersion(LBytes[I]);
    if N = 0 then Exit;
    LBytes[I] := N;
    if (FNodes[N].Kind <> fkPhi) or (ValueOf(N, V) = fvConstant) then Continue;
    T := FNodes[N].Block;
    if (B < 0) or (FCfg.Blocks[T].Order > FCfg.Blocks[B].Order) then B := T;
  end;
  if B <= 0 then Exit;
  LBlock := FCfg.Blocks[B];
  if Length(LBlock.Pred) <> 2 then Exit;
  P := LBlock.Pred[0]; Q := LBlock.Pred[1];
  if not MemoryBranch(B, P, Q, LTrueFirst, ACode, AOp, ABits, ALeft, ARight) then Exit;
  ATrue := Copy(LBytes); AFalse := Copy(LBytes);
  T := Ord(not LTrueFirst);
  for I := 0 to High(LBytes) do
  begin
    N := LBytes[I];
    if (FNodes[N].Kind <> fkPhi) or (FNodes[N].Block <> B) or (ValueOf(N, V) = fvConstant) then Continue;
    if Length(FNodes[N].Inputs) <> 2 then Exit;
    ATrue[I] := FNodes[N].Inputs[T]; AFalse[I] := FNodes[N].Inputs[1 - T];
  end;
  Result := True;
end;

function TScalarFlow.MemoryChoiceBranch(const AInsn, ANode: Integer; out ATrue, AFalse: Integer; out ACode: string; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
var LEdges: TMemoryEdgeAccesses;
  LTrueFirst: Boolean;
  I, B: Integer;
begin
  Result := False;
  if (ANode = 0) or (ANode <> MemoryLoadVersion(AInsn)) or (FNodes[ANode].Kind <> fkMemChoice) or (Length(FNodes[ANode].Inputs) <> 2) then Exit;
  B := FNodes[ANode].Block;
  LEdges := FMemory.EdgeAccessesAt(AInsn);
  if Length(LEdges) <> 2 then Exit;
  if not MemoryBranch(B, LEdges[0].Pred, LEdges[1].Pred, LTrueFirst, ACode, AOp, ABits, ALeft, ARight) then Exit;
  I := Ord(not LTrueFirst);
  ATrue := FNodes[ANode].Inputs[I]; AFalse := FNodes[ANode].Inputs[1 - I];
  Result := True;
end;

function TScalarFlow.MemoryConditional(const AInsn, ABits: Integer; out ACode: string; out AOp: TFlowFlagOp;
  out ACompareBits, ALeft, ARight: Integer; out ATrue, AFalse: UInt64): Boolean;
var
  N, B, P, Q, H, I: Integer;
  LMerge: TBlock;
  LTrueFirst: Boolean;
  LEdges: TMemoryEdgeAccesses;

  function EdgeValue(const APred, AChoice: Integer; out AValue: UInt64): Boolean;
  var
    J, K, V: Integer;
    LByte: UInt64;
  begin
    if FNodes[N].Kind = fkMemChoice then Exit(ValueOf(FNodes[N].Inputs[AChoice], AValue) = fvConstant);
    Result := False;
    AValue := 0;
    if Length(FMemExit[APred]) <> Length(FMemEntry[B]) then Exit;
    for J := 0 to High(FNodes[N].Inputs) do
    begin
      K := FMemory.ByteIndex(FNodes[N].Offset + J);
      if K < 0 then Exit;
      V := FNodes[N].Inputs[J];
      if V = FMemEntry[B][K] then V := FMemExit[APred][K];
      if ValueOf(V, LByte) <> fvConstant then Exit;
      AValue := AValue or ((LByte and $FF) shl (J * 8));
    end;
    Result := True;
  end;

begin
  Result := False;
  N := MemoryLoadVersion(AInsn);
  if (N = 0) or not (FNodes[N].Kind in [fkMemChoice, fkMemPack]) or (FNodes[N].Bits <> ABits) then Exit;
  B := FNodes[N].Block;
  LMerge := FCfg.Blocks[B];
  if (B = 0) or (Length(LMerge.Pred) <> 2) then Exit;
  if FNodes[N].Kind = fkMemChoice then
  begin
    LEdges := FMemory.EdgeAccessesAt(AInsn);
    if (Length(LEdges) <> 2) or (Length(FNodes[N].Inputs) <> 2) then Exit;
    P := LEdges[0].Pred;
    Q := LEdges[1].Pred;
  end
  else
  begin
    if not (ABits in [8, 16, 32, 64]) or (Length(FNodes[N].Inputs) <> ABits div 8) then Exit;
    P := LMerge.Pred[0];
    Q := LMerge.Pred[1];
  end;
  if not MemoryBranch(B, P, Q, LTrueFirst, ACode, AOp, ACompareBits, ALeft, ARight) then Exit;
  I := Ord(not LTrueFirst);
  if I = 1 then
  begin
    H := P; P := Q; Q := H;
  end;
  if not EdgeValue(P, I, ATrue) or not EdgeValue(Q, 1 - I, AFalse) or (ATrue = AFalse) then Exit;
  Result := True;
end;

function TScalarFlow.MemoryArrayEvidence(const AInsn: Integer; out AArray: TMemoryArrayEvidence): Boolean;
begin
  AArray := Default(TMemoryArrayEvidence);
  Result := FReady and FCompleteFlow and (FMemory <> nil) and FMemory.ArrayEvidence(AInsn, AArray);
end;

function TScalarFlow.MemoryAggregateSlot(const AInsn: Integer; out AArray: TMemoryArrayEvidence; out ADisp, AElement: Integer): Boolean;
begin
  AArray := Default(TMemoryArrayEvidence);
  ADisp := 0; AElement := -2;
  Result := FReady and FCompleteFlow and (FMemory <> nil) and FMemory.AggregateSlot(AInsn, AArray, ADisp, AElement);
end;

function TScalarFlow.MemoryStorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
begin
  Result := 0;
  AOffset := 0;
  if FReady and FCompleteFlow and (FMemory <> nil) then Result := FMemory.StorageWidth(AInsn, AOffset);
end;

function TScalarFlow.MemorySlotDisplacement(const AInsn, ABits: Integer; out ADisp: Integer): Boolean;
begin
  ADisp := 0;
  Result := FReady and FCompleteFlow and (FMemory <> nil) and FMemory.SlotDisplacement(AInsn, ABits, ADisp);
end;

function TScalarFlow.MemoryEvidenceComplete: Boolean;
begin
  Result := FReady and FCompleteFlow and (FMemory <> nil) and FMemory.Ready and FMemory.CompleteEvidence;
end;

function TScalarFlow.EntryVersion(const ABlock, AReg: Integer): Integer;
begin
  Result := 0;
  if FReady and (ABlock >= 0) and (ABlock < Length(FEntry)) and TrackedSlot(AReg) then Result := FEntry[ABlock][AReg];
end;

function TScalarFlow.ExitVersion(const ABlock, AReg: Integer): Integer;
begin
  Result := 0;
  if FReady and (ABlock >= 0) and (ABlock < Length(FExit)) and TrackedSlot(AReg) then Result := FExit[ABlock][AReg];
end;

function TScalarFlow.BeforeVersion(const AInsn, AReg: Integer): Integer;
begin
  Result := 0;
  if FReady and (AInsn >= 0) and (AInsn < Length(FBefore)) and TrackedSlot(AReg) then Result := FBefore[AInsn][AReg];
end;

function TScalarFlow.AfterVersion(const AInsn, AReg: Integer): Integer;
begin
  Result := 0;
  if FReady and (AInsn >= 0) and (AInsn < Length(FAfter)) and TrackedSlot(AReg) then Result := FAfter[AInsn][AReg];
end;

function TScalarFlow.NodeKind(const ANode: Integer): TFlowKind;
begin
  Result := fkOpaque;
  if FReady and (ANode > 0) and (ANode <= FCount) then Result := FNodes[ANode].Kind;
end;

function TScalarFlow.NodeBits(const ANode: Integer): Integer;
begin
  Result := 0;
  if FReady and (ANode > 0) and (ANode <= FCount) then Result := FNodes[ANode].Bits;
end;

function TScalarFlow.NodeOffset(const ANode: Integer): Integer;
begin
  Result := 0;
  if FReady and (ANode > 0) and (ANode <= FCount) then Result := FNodes[ANode].Offset;
end;

function TScalarFlow.CanonicalVersion(const ANode: Integer): Integer;
begin
  Result := 0;
  if FReady and (ANode > 0) and (ANode <= FCount) and (FRoots[ANode] > 0) then Result := FRoots[ANode];
end;

function TScalarFlow.ComparisonSource(const ANode: Integer; out AOp: TFlowFlagOp; out ABits, ALeft, ARight: Integer): Boolean;
var
  N: Integer;
begin
  AOp := foSub;
  ABits := 0;
  ALeft := 0;
  ARight := 0;
  N := CanonicalVersion(ANode);
  Result := (N <> 0) and (FNodes[N].Kind = fkFlag) and (TFlowFlagOp(FNodes[N].Offset) in [foSub, foTest]);
  if not Result then Exit;
  AOp := TFlowFlagOp(FNodes[N].Offset);
  ABits := FNodes[N].Bits;
  ALeft := FNodes[N].Inputs[0];
  ARight := FNodes[N].Inputs[1];
end;

function TScalarFlow.InputCount(const ANode: Integer): Integer;
begin
  Result := 0;
  if FReady and (ANode > 0) and (ANode <= FCount) then Result := Length(FNodes[ANode].Inputs);
end;

function TScalarFlow.InputVersion(const ANode, AIndex: Integer): Integer;
begin
  Result := 0;
  if (AIndex >= 0) and (AIndex < InputCount(ANode)) then Result := FNodes[ANode].Inputs[AIndex];
end;

function TScalarFlow.UserCount(const ANode: Integer): Integer;
var
  E: Integer;
begin
  Result := 0;
  if not FReady or (ANode <= 0) or (ANode > FCount) then Exit;
  E := FHeads[ANode];
  while E <> 0 do
  begin
    Inc(Result);
    E := FEdges[E].Next;
  end;
end;

function TScalarFlow.FirstUse(const ANode: Integer): Integer;
begin
  Result := 0;
  if FReady and (ANode > 0) and (ANode <= FCount) then Result := FHeads[ANode];
end;

function TScalarFlow.NextUse(const AEdge: Integer): Integer;
begin
  Result := 0;
  if FReady and (AEdge > 0) and (AEdge <= FEdgeCount) then Result := FEdges[AEdge].Next;
end;

function TScalarFlow.UseNode(const AEdge: Integer): Integer;
begin
  Result := 0;
  if FReady and (AEdge > 0) and (AEdge <= FEdgeCount) then Result := FEdges[AEdge].User;
end;

function TScalarFlow.DefinitionLocation(const ANode: Integer; out ABlock, AInsn, AReg: Integer): Boolean;
begin
  ABlock := -1;
  AInsn := -1;
  AReg := -1;
  Result := FReady and (ANode > 0) and (ANode <= FCount);
  if not Result then Exit;
  ABlock := FNodes[ANode].Block;
  AInsn := FNodes[ANode].Insn;
  AReg := FNodes[ANode].Reg;
end;

function TScalarFlow.TryCallSummary(out ASummary: TFlowCallSummary; const AIncludeTypes: Boolean): Boolean;
const
  Volatile32 = $0007;
  Volatile64 = $0F07;
var
  B, R, I, J, K, N, LRetCount, LCount, LTop: Integer;
  LVolatile: Cardinal;
  LKind: TFlowValue;
  LSame: Boolean;
  LOther: UInt64;
  LBlock: TBlock;
  LRet: TArray<Integer>;
  LInputs, LWork: TArray<Integer>;
  LSeen: TArray<Boolean>;
  V, LNext: UInt64;
  LInsn: TAsmInsn;
  LSummary: TFlowCallSummary;

  procedure Push(const ANode: Integer);
  begin
    if (ANode <= 0) or LSeen[ANode] then Exit;
    LSeen[ANode] := True;
    LWork[LTop] := ANode;
    Inc(LTop);
  end;

begin
  Result := False;
  ASummary := Default(TFlowCallSummary);
  if FAnalyzeDivision or not FReady or not FAllSummary or FCfg.FallsOffEnd or (Length(FCfg.OutsideTargets) <> 0) or
    (Length(FCfg.Insns) > 128) or (Length(FCfg.Order) > 64) or (FCount > 4000) then Exit;
  if (Length(FCfg.Order) = 0) or (FCfg.Blocks[0].Start <> FCfg.StartAddress) then Exit;
  LVolatile := Volatile32;
  if FCfg.Is64 then LVolatile := Volatile64;
  SetLength(LRet, Length(FCfg.Order));
  LRetCount := 0;
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I];
    LBlock := FCfg.Blocks[B];
    for J := 0 to High(LBlock.Succ) do
      if FCfg.Blocks[LBlock.Succ[J]].Order <= I then Exit;
    for K := LBlock.First to LBlock.Last do
    begin
      LInsn := FCfg.Insns[K];
      if (LInsn.Size <= 0) or (LInsn.Size > 15) or (LInsn.Address >= FCfg.EndAddress) or
        (UInt64(LInsn.Size) > FCfg.EndAddress - LInsn.Address) then Exit;
      if (K < LBlock.Last) and (FCfg.Insns[K + 1].Address <> LInsn.Address + UInt64(LInsn.Size)) then Exit;
      if (LInsn.Mnemonic = 'ret') or (LInsn.Mnemonic = 'retn') then
        if (LInsn.OpCount <> 0) or (K <> LBlock.Last) then Exit;
    end;
    LInsn := FCfg.Insns[LBlock.Last];
    LNext := LInsn.Address + UInt64(LInsn.Size);
    case LBlock.Kind of
      bkRet:
        begin
          if not ((LInsn.Mnemonic = 'ret') or (LInsn.Mnemonic = 'retn')) or (LInsn.OpCount <> 0) or (Length(LBlock.Succ) <> 0) then Exit;
          LRet[LRetCount] := LBlock.Last;
          Inc(LRetCount);
        end;
      bkFall:
        if (Length(LBlock.Succ) <> 1) or (FCfg.Blocks[LBlock.Succ[0]].Start <> LNext) then Exit;
      bkJump:
        if (Length(LBlock.Succ) <> 1) or (LInsn.OpCount <> 1) or (LInsn.Ops[0].Kind <> okRel) or
          (FCfg.Blocks[LBlock.Succ[0]].Start <> LInsn.Ops[0].Target) then Exit;
      bkCond:
        if (Length(LBlock.Succ) <> 2) or (LInsn.OpCount <> 1) or (LInsn.Ops[0].Kind <> okRel) or
          (FCfg.Blocks[LBlock.Succ[0]].Start <> LInsn.Ops[0].Target) or (FCfg.Blocks[LBlock.Succ[1]].Start <> LNext) then Exit;
    else Exit;
    end;
  end;
  if LRetCount = 0 then Exit;
  for I := 0 to LRetCount - 1 do
    for R := 0 to FRegisters - 1 do
      if (R <> RegEsp) and ((LVolatile and (Cardinal(1) shl R)) = 0) and
        ((ValueOf(BeforeVersion(LRet[I], R), V) <> fvOrigin) or (V <> UInt64(R))) then Exit;
  LSummary := Default(TFlowCallSummary);
  LSummary.Width := FWidth;
  LSummary.Nodes := Copy(FNodes, 0, FCount + 1);
  LCount := FCount;
  SetLength(LSummary.Nodes, FCount + 1 + FlowLastSlot + 1);
  for R := 0 to FlowLastSlot do
  begin
    if not TrackedSlot(R) or (R = RegEsp) then Continue;
    SetLength(LInputs, LRetCount);
    for I := 0 to LRetCount - 1 do
    begin
      LInputs[I] := BeforeVersion(LRet[I], R);
      K := CanonicalVersion(LInputs[I]);
      if K <> 0 then LInputs[I] := K;
    end;
    N := LInputs[0];
    LKind := ValueOf(N, V);
    for I := 1 to High(LInputs) do
    begin
      LSame := LInputs[I] = N;
      if not LSame and (LKind in [fvConstant, fvOrigin]) then
        LSame := (ValueOf(LInputs[I], LOther) = LKind) and (LOther = V);
      if not LSame then
      begin
        Inc(LCount);
        LSummary.Nodes[LCount] := Default(TFlowNode);
        LSummary.Nodes[LCount].Kind := fkPhi;
        LSummary.Nodes[LCount].Reg := R;
        LSummary.Nodes[LCount].Bits := SlotBits(R);
        LSummary.Nodes[LCount].Inputs := Copy(LInputs, 0, LRetCount);
        N := LCount;
        Break;
      end;
    end;
    LSummary.Outputs[R] := N;
  end;
  SetLength(LSummary.Nodes, LCount + 1);
  SetLength(LSeen, LCount + 1);
  SetLength(LWork, LCount + 1);
  LTop := 0;
  for R := 0 to FlowLastSlot do
    if TrackedSlot(R) and (R <> RegEsp) then
    begin
      N := LSummary.Outputs[R];
      if (R < FRegisters) and (N <= FCount) and
        (ValueOf(N, V) = fvOrigin) and (V = UInt64(R)) then Continue;
      if (R < FRegisters) and (R <> RegEax) and ((LVolatile and (Cardinal(1) shl R)) = 0) then Continue;
      Push(N);
    end;
  for I := 1 to FCount do
    if (FNodes[I].Kind = fkCondition) or ((FNodes[I].Kind = fkObserve) and (FNodes[I].Insn >= 0) and
      not ((FCfg.Insns[FNodes[I].Insn].Mnemonic = 'ret') or (FCfg.Insns[FNodes[I].Insn].Mnemonic = 'retn'))) then Push(I);
  while LTop > 0 do
  begin
    Dec(LTop);
    N := LWork[LTop];
    if LSummary.Nodes[N].Kind = fkInput then
    begin
      R := LSummary.Nodes[N].Reg;
      if (R <> RegEsp) then LSummary.InputMask := LSummary.InputMask or (Cardinal(1) shl R);
    end
    else if LSummary.Nodes[N].ValueKind <> fvConstant then
      for I := 0 to High(LSummary.Nodes[N].Inputs) do Push(LSummary.Nodes[N].Inputs[I]);
  end;
  if AIncludeTypes then
  begin
    LSummary.TypesIncluded := True;
    LSummary.TypeReturn := ReturnRegisterCandidate;
    for R := 0 to FRegisters - 1 do
    begin
      LSummary.TypeInputs[R, 4] := InputTypeEvidence(R).Observed;
      LSummary.TypeInputs[R, 0] := InputSliceTypeEvidence(R, 8, 0).Observed;
      if R < 4 then LSummary.TypeInputs[R, 1] := InputSliceTypeEvidence(R, 8, 8).Observed;
      LSummary.TypeInputs[R, 2] := InputSliceTypeEvidence(R, 16, 0).Observed;
      if FWidth = 64 then LSummary.TypeInputs[R, 3] := InputSliceTypeEvidence(R, 32, 0).Observed;
    end;
  end;
  ASummary := LSummary;
  Result := True;
end;

function TScalarFlow.DivisionEffect(const AInsn: Integer; out AEffect: TFlowDivisionEffect): Boolean;
begin
  AEffect := Default(TFlowDivisionEffect);
  Result := FReady and FCompleteFlow and (AInsn >= 0) and (AInsn < Length(FDivisions)) and (FDivisions[AInsn].Fault <> 0);
  if Result then AEffect := FDivisions[AInsn];
end;

function TScalarFlow.DivisionState(const AInsn: Integer; const APath: TFlowDivisionPath; out AState: TFlowState): Boolean;
var E: TFlowDivisionEffect; V: UInt64;
begin
  AState := Default(TFlowState);
  Result := False;
  if not DivisionEffect(AInsn, E) then Exit;
  if (ValueOf(E.Fault, V) = fvConstant) and ((V = 0) <> (APath = fdpNormal)) then Exit;
  if APath = fdpNormal then AState := FAfter[AInsn] else AState := FBefore[AInsn];
  Result := True;
end;

function TScalarFlow.BuildTrapFlow: Boolean;
begin
  Result := BuildTrapFlowCore(False);
end;

function TScalarFlow.BuildMemoryTrapFlow: Boolean;
begin
  Result := BuildTrapFlowCore(True);
end;

function TScalarFlow.BuildTrapFlowCore(const AIncludeMemory: Boolean): Boolean;
var
  Owners, Queue: TArray<Integer>;
  Head, Tail, B, I, J, K, P, L, Guard, EdgeTotal: Integer;
  Block: TBlock;
  Effect: TFlowDivisionEffect;
  V: UInt64;
  Normal, Translated, DivisionHandled: Boolean;
  ProgramIR: TMicroProgram;
  OpIndex: Integer;

  procedure AddEdge(const Kind: TFlowTrapEdgeKind; const Target, AGuard: Integer; const AOperation: Integer = 0; const ABits: Integer = 0);
  var N: Integer;
  begin
    if EdgeTotal >= FEdgeLimit then raise EFlowLimit.Create('trap flow edge budget');
    Inc(EdgeTotal);
    N := Length(FTrapEdges[I]);
    SetLength(FTrapEdges[I], N + 1);
    FTrapEdges[I][N].Kind := Kind;
    FTrapEdges[I][N].Target := Target;
    FTrapEdges[I][N].Guard := AGuard;
    FTrapEdges[I][N].Operation := AOperation;
    FTrapEdges[I][N].AccessBits := ABits;
    if (Target >= 0) and not FTrapReachable[Target] then
    begin
      FTrapReachable[Target] := True;
      Queue[Tail] := Target;
      Inc(Tail);
    end;
  end;

  procedure AddDivision(const AOperation: Integer);
  var Fault: Boolean;
  begin
    DivisionHandled := True;
    if DivisionEffect(I, Effect) then
    begin
      Guard := Effect.Fault;
      Fault := True;
      if ValueOf(Guard, V) = fvConstant then
      begin
        Normal := V = 0;
        Fault := not Normal;
      end;
      if Fault then AddEdge(fteDivideFault, -1, Guard, AOperation);
    end
    else AddEdge(fteUnmodeledDivision, -1, 0, AOperation);
  end;

begin
  Result := FTrapReady and (FTrapMemory = AIncludeMemory);
  if Result then Exit;
  FTrapReady := False;
  FTrapValuesReady := False;
  FTrapValues := nil;
  FTrapMemory := AIncludeMemory;
  FTrapReachable := nil;
  FTrapEdges := nil;
  FTrapPhiInputs := nil;
  if not FReady or not FCompleteFlow or not FAnalyzeDivision or (Length(FCfg.Order) = 0) then Exit;
  SetLength(Owners, Length(FCfg.Insns));
  SetLength(Queue, Length(Owners));
  SetLength(FTrapReachable, Length(Owners));
  SetLength(FTrapEdges, Length(Owners));
  for J := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[J];
    Block := FCfg.Blocks[B];
    for K := Block.First to Block.Last do Owners[K] := B;
  end;
  Head := 0; Tail := 1; EdgeTotal := 0;
  Queue[0] := FCfg.Blocks[0].First;
  FTrapReachable[Queue[0]] := True;
  try
    while Head < Tail do
    begin
      I := Queue[Head];
      Inc(Head);
      Block := FCfg.Blocks[Owners[I]];
      Guard := 0;
      Normal := True;
      DivisionHandled := False;
      if AIncludeMemory then
      begin
        Translated := TryLiftMicroIR(FCfg.Insns[I], FWidth, ProgramIR) and ValidateMicroIR(ProgramIR);
        if Translated then
        begin
          for OpIndex := 1 to ProgramIR.Count do
          begin
            case ProgramIR.Ops[OpIndex].Kind of
              miLoad: AddEdge(fteMemoryReadFault, -1, 0, OpIndex, ProgramIR.Ops[OpIndex].Bits);
              miStore: AddEdge(fteMemoryWriteFault, -1, 0, OpIndex, ProgramIR.Ops[OpIndex].Bits);
              miDiv, miSignedDiv: if not DivisionHandled then AddDivision(OpIndex);
            end;
            if not Normal then Break;
          end;
        end
        else if (FCfg.Insns[I].Mnemonic <> 'div') and (FCfg.Insns[I].Mnemonic <> 'idiv') then
          AddEdge(fteUnmodeledInstruction, -1, 0);
      end;
      if not DivisionHandled and ((FCfg.Insns[I].Mnemonic = 'div') or (FCfg.Insns[I].Mnemonic = 'idiv')) then AddDivision(0);
      if not Normal then Continue;
      if I < Block.Last then AddEdge(fteNormal, I + 1, Guard)
      else if Length(Block.Succ) = 0 then AddEdge(fteBoundary, -1, Guard)
      else
        for J := 0 to High(Block.Succ) do AddEdge(fteNormal, FCfg.Blocks[Block.Succ[J]].First, Guard);
    end;
    SetLength(FTrapPhiInputs, FCfg.BlockCount);
    for I := 0 to High(FCfg.Order) do
    begin
      B := FCfg.Order[I];
      Block := FCfg.Blocks[B];
      SetLength(FTrapPhiInputs[B], Length(FNodes[FEntry[B][RegEax]].Inputs));
      K := Ord(B = 0);
      if K = 1 then FTrapPhiInputs[B][0] := True;
      for J := 0 to High(Block.Pred) do
      begin
        P := Block.Pred[J];
        if not FCfg.Blocks[P].Reachable then Continue;
        P := FCfg.Blocks[P].Last;
        for L := 0 to High(FTrapEdges[P]) do
          if (FTrapEdges[P][L].Kind = fteNormal) and (FTrapEdges[P][L].Target = Block.First) then
          begin
            FTrapPhiInputs[B][K] := True;
            Break;
          end;
        Inc(K);
      end;
    end;
    FTrapReady := True;
    Result := True;
  except
    on E: EFlowLimit do
    begin
      FTrapEdges := nil;
      FTrapReachable := nil;
      FTrapPhiInputs := nil;
    end;
  end;
end;

function TScalarFlow.TrapReachable(const AInsn: Integer): Boolean;
begin
  Result := FTrapReady and (AInsn >= 0) and (AInsn < Length(FTrapReachable)) and FTrapReachable[AInsn];
end;

function TScalarFlow.TrapEdgeCount(const AInsn: Integer): Integer;
begin
  Result := 0;
  if TrapReachable(AInsn) then Result := Length(FTrapEdges[AInsn]);
end;

function TScalarFlow.TrapEdge(const AInsn, AIndex: Integer; out AEdge: TFlowTrapEdge): Boolean;
begin
  AEdge := Default(TFlowTrapEdge);
  AEdge.Target := -1;
  Result := (AIndex >= 0) and (AIndex < TrapEdgeCount(AInsn));
  if Result then AEdge := FTrapEdges[AInsn][AIndex];
end;

function TScalarFlow.TrapEdgeState(const AInsn, AIndex: Integer; out AState: TFlowState): Boolean;
var E: TFlowTrapEdge;
begin
  AState := Default(TFlowState);
  Result := TrapEdge(AInsn, AIndex, E) and (E.Kind in [fteNormal, fteBoundary, fteDivideFault]);
  if not Result then Exit;
  if E.Kind = fteDivideFault then AState := FBefore[AInsn] else AState := FAfter[AInsn];
end;

function TScalarFlow.TrapPhiInput(const ANode, AIndex: Integer; out AReachable: Boolean): Boolean;
var B: Integer;
begin
  AReachable := False;
  Result := False;
  if not FTrapReady or (ANode <= 0) or (ANode > FCount) or (FNodes[ANode].Kind <> fkPhi) or
    (AIndex < 0) or (AIndex >= Length(FNodes[ANode].Inputs)) then Exit;
  B := FNodes[ANode].Block;
  if (B < 0) or (B >= Length(FTrapPhiInputs)) or (Length(FTrapPhiInputs[B]) <> Length(FNodes[ANode].Inputs)) then Exit;
  AReachable := FTrapPhiInputs[B][AIndex];
  Result := True;
end;

function TScalarFlow.BuildTrapValues: Boolean;
var
  Original: TArray<TFlowNode>;
  Queue: TArray<Integer>;
  Queued: TArray<Boolean>;
  Top, I, J, U, E: Integer;
  Budget: Int64;
  Kind: TFlowValue;
  V: UInt64;

  function LiveNode(const N: TFlowNode): Boolean;
  begin
    if N.Insn >= 0 then Exit(TrapReachable(N.Insn));
    if N.Block >= 0 then Exit(TrapReachable(FCfg.Blocks[N.Block].First));
    Result := True;
  end;

  procedure Push(const N: Integer);
  begin
    if Queued[N] or (FNodes[N].ValueKind = fvUnknown) then Exit;
    Queue[Top] := N;
    Inc(Top);
    Queued[N] := True;
  end;

  function EvaluatePhi(const N: Integer; out AValue: UInt64): TFlowValue;
  var K, Input: Integer; Reach, Pending, HaveInput: Boolean; LKind: TFlowValue;
  begin
    AValue := 0;
    Result := fvPending;
    Pending := False;
    HaveInput := False;
    for K := 0 to High(FNodes[N].Inputs) do
    begin
      if not TrapPhiInput(N, K, Reach) then Exit(fvUnknown);
      if not Reach then Continue;
      HaveInput := True;
      Input := FNodes[N].Inputs[K];
      LKind := FNodes[Input].ValueKind;
      if LKind = fvUnknown then Exit(fvUnknown);
      if LKind = fvPending then begin Pending := True; Continue; end;
      if Result = fvPending then
      begin
        Result := LKind;
        AValue := FNodes[Input].Value;
      end
      else if (Result <> LKind) or (AValue <> FNodes[Input].Value) then Exit(fvUnknown);
    end;
    if not HaveInput then Exit(fvUnknown);
    if Pending then Result := fvPending;
  end;

begin
  Result := FTrapValuesReady;
  if Result or not FTrapReady then Exit;
  Original := FNodes;
  FNodes := Copy(Original, 0, Length(Original));
  try
    SetLength(Queue, FCount);
    SetLength(Queued, FCount + 1);
    Top := 0;
    Budget := 16 * (Int64(FCount) + FEdgeCount);
    FNodes[0].ValueKind := fvUnknown;
    for I := FCount downto 1 do
    begin
      if not LiveNode(FNodes[I]) then FNodes[I].ValueKind := fvUnknown
      else FNodes[I].ValueKind := fvPending;
      if FNodes[I].Kind <> fkConst then FNodes[I].Value := 0;
      Push(I);
    end;
    while Top > 0 do
    begin
      Dec(Top);
      I := Queue[Top];
      Queued[I] := False;
      if FNodes[I].ValueKind = fvUnknown then Continue;
      Dec(Budget, 1 + Length(FNodes[I].Inputs));
      if Budget < 0 then Exit;
      if FNodes[I].Kind = fkPhi then Kind := EvaluatePhi(I, V) else Kind := Evaluate(I, V);
      if Kind = fvPending then Continue;
      if FNodes[I].ValueKind <> fvPending then
      begin
        if (FNodes[I].ValueKind = Kind) and (FNodes[I].Value = V) then Continue;
        Kind := fvUnknown;
      end;
      FNodes[I].ValueKind := Kind;
      if Kind in [fvConstant, fvOrigin, fvOriginByte] then FNodes[I].Value := V;
      E := FHeads[I];
      while E <> 0 do
      begin
        Dec(Budget);
        if Budget < 0 then Exit;
        U := FEdges[E].User;
        Push(U);
        E := FEdges[E].Next;
      end;
    end;
    for J := 1 to FCount do
      if (Original[J].ValueKind = fvConstant) and (FNodes[J].ValueKind = fvConstant) and
        (Original[J].Value <> FNodes[J].Value) then Exit;
    SetLength(FTrapValues, FCount + 1);
    for J := 1 to FCount do
    begin
      Kind := FNodes[J].ValueKind;
      if Kind = fvPending then Kind := fvUnknown;
      FTrapValues[J].Kind := Kind;
      if Kind in [fvConstant, fvOrigin, fvOriginByte] then FTrapValues[J].Value := FNodes[J].Value;
    end;
    FTrapValuesReady := True;
    Result := True;
  finally
    FNodes := Original;
  end;
end;

function TScalarFlow.TrapValueOf(const ANode: Integer; out AValue: UInt64): TFlowValue;
begin
  AValue := 0;
  Result := fvUnknown;
  if not FTrapValuesReady or (ANode <= 0) or (ANode > FCount) then Exit;
  Result := FTrapValues[ANode].Kind;
  AValue := FTrapValues[ANode].Value;
end;

function TScalarFlow.CallConstant(const AInsn, AReg: Integer; out AValue: UInt64): Boolean;
begin
  AValue := 0;
  Result := FReady and FCompleteFlow and (AInsn >= 0) and (AInsn < Length(FAfter)) and
    (FCfg.Insns[AInsn].Mnemonic = 'call') and (ValueOf(AfterVersion(AInsn, AReg), AValue) = fvConstant);
end;

function TScalarFlow.ValueOf(const ANode: Integer; out AValue: UInt64): TFlowValue;
begin
  AValue := 0;
  Result := fvUnknown;
  if not FReady or (ANode <= 0) or (ANode > FCount) then Exit;
  Result := FNodes[ANode].ValueKind;
  if Result in [fvConstant, fvOrigin, fvOriginByte] then AValue := FNodes[ANode].Value;
end;

function TScalarFlow.CanSeed(const ABlock: Integer): Boolean;
begin
  Result := FReady and (ABlock > 0) and (ABlock < Length(FSeedable)) and FSeedable[ABlock] and
    FCfg.Blocks[ABlock].Reachable and FCompleteFlow;
end;

function TScalarFlow.EntryConstant(const ABlock, AReg: Integer; out AValue: UInt64): Boolean;
begin
  Result := ValueOf(EntryVersion(ABlock, AReg), AValue) = fvConstant;
end;

function TScalarFlow.EntryOrigin(const ABlock, AReg: Integer; out AOrigin: Integer): Boolean;
var
  LValue: UInt64;
begin
  AOrigin := -1;
  Result := ValueOf(EntryVersion(ABlock, AReg), LValue) = fvOrigin;
  if Result then AOrigin := Integer(LValue);
end;

end.
