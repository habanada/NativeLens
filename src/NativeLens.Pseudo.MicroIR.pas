// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.MicroIR;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses NativeLens.Pseudo.Insn;

const
  MicroOpLimit = 32;

type
  TMicroFlag = (mfCarry, mfZero, mfSign, mfOverflow, mfParity);
  TMicroFlagFormula = (mffAdd, mffSub, mffAnd, mffOr, mffXor, mffTest, mffNeg, mffShl, mffShr, mffSar,
    mffBit, mffPopCount, mffLeadingZeros, mffTrailingZeros, mffScan, mffCarryAdd, mffCarrySub);
  TMicroCondition = (mcEqual, mcNotEqual, mcBelow, mcAboveEqual, mcBelowEqual, mcAbove, mcLess, mcGreaterEqual,
    mcLessEqual, mcGreater, mcSign, mcNotSign, mcOverflow, mcNotOverflow, mcParity, mcNotParity);
  TMicroWrite = (mwWhole, mwPreserve, mwZeroUpper);
  TMicroKind = (miReadReg, miReadFlag, miLiteral, miConst, miZero, miAdd, miSub, miMul, miAnd, miOr, miXor,
    miNeg, miNot, miShl, miShr, miSar, miCarryAdd, miCarrySub, miSignExtend, miZeroExtend, miBitSet, miBitReset,
    miBitFlip, miPopCount, miLeadingZeros, miTrailingZeros, miBitScanForward, miBitScanReverse, miByteSwap,
    miCondition, miSelect, miWriteReg, miObserve, miFlagConst, miFlagInvert, miFlagUnknown, miFlagCompute, miJump, miBranch,
    miAddress, miLoad, miStore, miEffectiveAddress, miStackAdjust, miCall, miReturn, miIndirectJump,
    miRol, miRor, miRcl, miRcr, miRotateFlags, miMulHigh, miSignedMulHigh, miMulFlag,
    miDiv, miRem, miSignedDiv, miSignedRem);
  TMicroStackKind = (msNone, msPush, msPop, msCall, msReturn, msLeave, msIndirectJump);
  TMicroAddress = record
    Base, Index, Scale, Bits: Integer;
    Disp: Int64;
    IndexFirst: Boolean;
  end;
  TMicroOp = record
    Kind: TMicroKind;
    Bits, Reg, Offset, Left, Right, Third: Integer;
    Flag: TMicroFlag;
    Formula: TMicroFlagFormula;
    Condition: TMicroCondition;
    WriteMode: TMicroWrite;
    Value: UInt64;
    Address: TMicroAddress;
  end;
  TMicroProgram = record
    Address: UInt64;
    Width, Size, Count: Integer;
    Lowerable, SummarySafe, HasMemory, MemoryBridge, ReferenceOnly, MayDivideFault: Boolean;
    StackKind: TMicroStackKind;
    Ops: array[1..MicroOpLimit] of TMicroOp;
  end;

const
  MicroConditions: array[TMicroCondition] of string = ('e', 'ne', 'b', 'ae', 'be', 'a', 'l', 'ge', 'le', 'g', 's', 'ns', 'o', 'no', 'p', 'np');

function TryLiftMicroIR(const AInsn: TAsmInsn; const AWidth: Integer; out AProgram: TMicroProgram): Boolean;
function ValidateMicroIR(const AProgram: TMicroProgram): Boolean;

implementation

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

function ValidAddress(const A: TMicroAddress; const AWidth: Integer): Boolean;
begin
  Result := (A.Bits in [32, 64]) and (A.Bits <= AWidth) and (A.Base >= RegRip) and (A.Base < AWidth div 4) and
    (A.Index >= -1) and (A.Index < AWidth div 4) and (A.Scale in [1, 2, 4, 8]) and
    ((A.Index <> -1) or (A.Scale = 1)) and ((A.Base <> RegRip) or ((A.Bits = 64) and (A.Index = -1))) and
    (A.Index <> RegEsp) and (not A.IndexFirst or (A.Index >= 0)) and (A.Disp >= Low(Integer)) and
    (((A.Bits = 64) and (A.Disp <= High(Integer))) or ((A.Bits = 32) and (A.Disp <= Int64(High(Cardinal)))));
end;

function NormalizeAddress(const O: TOperand; const AWidth: Integer; out A: TMicroAddress): Boolean;
var
  S, T, Prefix, Part: string;
  I, J, K, R, B, Scale, Base, Index, W: Integer;
  H, Negative, HaveDisp, IndexFirst: Boolean;
  V: UInt64;
  Disp: Int64;
begin
  Result := False;
  A := Default(TMicroAddress);
  if (O.Kind <> okMem) or (O.Seg <> '') then Exit;
  S := LowerCase(Trim(O.Text));
  I := Pos('[', S);
  if (I = 0) or (Pos(']', S) <> Length(S)) then Exit;
  Prefix := Trim(Copy(S, 1, I - 1));
  if (Prefix <> '') and (Prefix <> 'byte ptr') and (Prefix <> 'word ptr') and (Prefix <> 'dword ptr') and (Prefix <> 'qword ptr') then Exit;
  if ((Prefix = 'byte ptr') and (O.MemBits <> 8)) or ((Prefix = 'word ptr') and (O.MemBits <> 16)) or
    ((Prefix = 'dword ptr') and (O.MemBits <> 32)) or ((Prefix = 'qword ptr') and (O.MemBits <> 64)) then Exit;
  S := StringReplace(Copy(S, I + 1, Length(S) - I - 1), ' ', '', [rfReplaceAll]);
  Base := -1; Index := -1; Scale := 1; W := 0; Disp := 0; HaveDisp := False; IndexFirst := False; I := 1;
  if S = '' then Exit;
  while I <= Length(S) do
  begin
    Negative := S[I] = '-';
    if (S[I] = '+') or Negative then Inc(I);
    J := I;
    while (J <= Length(S)) and (S[J] <> '+') and (S[J] <> '-') do Inc(J);
    T := Copy(S, I, J - I);
    if T = '' then Exit;
    K := Pos('*', T);
    Part := T;
    if K > 0 then Part := Copy(T, 1, K - 1);
    if Part = 'rip' then begin R := RegRip; B := 64; H := False; end
    else if not RegFromName(Part, R, B, H) then R := -1;
    if R <> -1 then
    begin
      if Negative or H or not (B in [32, 64]) or (B > AWidth) or ((W <> 0) and (W <> B)) then Exit;
      W := B;
      if K > 0 then
      begin
        if (R = RegRip) or (Index <> -1) or not TryStrToInt(Copy(T, K + 1, MaxInt), Scale) or not (Scale in [1, 2, 4, 8]) then Exit;
        Index := R; IndexFirst := Base = -1;
      end
      else if Base = -1 then Base := R
      else if (Index = -1) and (R <> RegRip) then Index := R
      else Exit;
    end
    else
    begin
      if HaveDisp or (K > 0) then Exit;
      if Copy(T, 1, 2) = '0x' then T := '$' + Copy(T, 3, MaxInt);
      if not TryStrToUInt64(T, V) then Exit;
      if Negative then
      begin
        if V >= (UInt64(1) shl 63) then Exit;
        Disp := -Int64(V);
      end
      else Disp := Int64(V);
      HaveDisp := True;
    end;
    I := J;
  end;
  if W = 0 then
  begin
    if AWidth <> 32 then Exit;
    W := 32;
  end;
  if (Base <> O.Base) or (Index <> O.Index) or (Scale <> O.Scale) or (Disp <> O.Disp) then Exit;
  A.Base := Base; A.Index := Index; A.Scale := Scale; A.Bits := W; A.Disp := Disp; A.IndexFirst := IndexFirst;
  Result := ValidAddress(A, AWidth);
end;

function ValidPushImmediate(const AValue: Int64; const AWidth, ASize: Integer): Boolean;
var V: Int64;
begin
  Result := False;
  if not (ASize in [2, 5]) or (AValue < Low(Integer)) or
    ((AValue > High(Integer)) and ((AWidth <> 32) or (AValue > Int64(High(Cardinal))))) then Exit;
  V := AValue;
  if AWidth = 32 then V := Integer(Cardinal(AValue));
  Result := (ASize = 5) or ((V >= -128) and (V <= 127));
end;

function TryLiftMicroIR(const AInsn: TAsmInsn; const AWidth: Integer; out AProgram: TMicroProgram): Boolean;
var
  P: TMicroProgram;
  M: string;
  D, S, T: TOperand;
  K: TMicroKind;
  F: TMicroFlag;
  Formula: TMicroFlagFormula;
  C: TMicroCondition;
  A, B, V, W, I: Integer;
  LFill: UInt64;
  LFlags, LPreserveCarry, LUnary: Boolean;

  function IsGpr(const O: TOperand): Boolean;
  begin
    Result := (O.Kind = okReg) and (O.Reg >= 0) and (O.Reg < AWidth div 4) and
      (O.Bits in [8, 16, 32, 64]) and (O.Bits <= AWidth) and (not O.High8 or ((O.Bits = 8) and (O.Reg < 4))) and
      ((AWidth = 64) or (O.Bits <> 8) or (O.Reg < 4));
  end;

  function IsReg(const O: TOperand): Boolean;
  begin
    Result := IsGpr(O) and not (O.Reg in [RegEsp, RegEbp]);
  end;

  function Emit(const AKind: TMicroKind; const ABits: Integer = 0; const L: Integer = 0; const R: Integer = 0; const Q: Integer = 0): Integer;
  begin
    Inc(P.Count);
    Result := P.Count;
    P.Ops[Result].Kind := AKind;
    P.Ops[Result].Bits := ABits;
    P.Ops[Result].Left := L;
    P.Ops[Result].Right := R;
    P.Ops[Result].Third := Q;
  end;

  function Lit(const X: UInt64; const ABits: Integer; const AImmediate: Boolean = False): Integer;
  begin
    if AImmediate then Result := Emit(miLiteral, ABits) else Result := Emit(miConst, ABits);
    P.Ops[Result].Value := X;
  end;

  function ReadOp(const O: TOperand; const ABits: Integer): Integer;
  begin
    if O.Kind = okImm then Exit(Lit(UInt64(O.Imm), ABits, True));
    Result := Emit(miReadReg, O.Bits);
    P.Ops[Result].Reg := O.Reg;
    P.Ops[Result].Offset := 8 * Ord(O.High8);
  end;

  function ReadFlag(const AF: TMicroFlag): Integer;
  begin
    Result := Emit(miReadFlag, 1);
    P.Ops[Result].Flag := AF;
  end;

  procedure WriteReg(const O: TOperand; const N: Integer);
  var J: Integer;
  begin
    J := Emit(miWriteReg, O.Bits, N);
    P.Ops[J].Reg := O.Reg;
    P.Ops[J].Offset := 8 * Ord(O.High8);
    if O.Bits = AWidth then P.Ops[J].WriteMode := mwWhole
    else if O.Bits = 32 then P.Ops[J].WriteMode := mwZeroUpper
    else P.Ops[J].WriteMode := mwPreserve;
  end;

  function SameReg(const X, Y: TOperand): Boolean;
  begin
    Result := (X.Kind = okReg) and (Y.Kind = okReg) and (X.Reg = Y.Reg) and (X.Bits = Y.Bits) and (X.High8 = Y.High8);
  end;

  procedure Observe(const AMask: UInt64);
  begin
    P.Ops[Emit(miObserve)].Value := AMask;
  end;

  function RegMask(const O: TOperand): UInt64;
  begin
    if O.Kind = okReg then Result := UInt64(1) shl O.Reg else Result := 0;
  end;

  procedure SetFlag(const AF: TMicroFlag; const AValue: UInt64);
  var J: Integer;
  begin
    J := Emit(miFlagConst, 1);
    P.Ops[J].Flag := AF;
    P.Ops[J].Value := AValue;
  end;

  procedure UnknownFlag(const AF: TMicroFlag);
  begin
    P.Ops[Emit(miFlagUnknown, 1)].Flag := AF;
  end;

  procedure ComputeFlag(const AF: TMicroFlag; const AFormula: TMicroFlagFormula; const ABits, L, R: Integer);
  var J, Q: Integer;
  begin
    Q := 0;
    if AFormula in [mffShl, mffShr, mffSar] then Q := ReadFlag(AF)
    else if AFormula in [mffCarryAdd, mffCarrySub] then Q := ReadFlag(mfCarry);
    J := Emit(miFlagCompute, ABits, L, R, Q);
    P.Ops[J].Flag := AF;
    P.Ops[J].Formula := AFormula;
  end;

  function FindCondition: Boolean;
  var LCode: string; LCond: TMicroCondition;
  begin
    LCode := CondOf(M);
    for LCond := Low(TMicroCondition) to High(TMicroCondition) do
      if MicroConditions[LCond] = LCode then begin C := LCond; Exit(True); end;
    Result := False;
  end;

  function EmitCondition: Integer;
  var L, R, Q: Integer;
  begin
    R := 0; Q := 0;
    case C of
      mcEqual, mcNotEqual: L := ReadFlag(mfZero);
      mcBelow, mcAboveEqual: L := ReadFlag(mfCarry);
      mcBelowEqual, mcAbove: begin L := ReadFlag(mfCarry); R := ReadFlag(mfZero); end;
      mcLess, mcGreaterEqual, mcLessEqual, mcGreater:
        begin
          L := ReadFlag(mfSign); R := ReadFlag(mfOverflow);
          if C in [mcLessEqual, mcGreater] then Q := ReadFlag(mfZero);
        end;
      mcSign, mcNotSign: L := ReadFlag(mfSign);
      mcOverflow, mcNotOverflow: L := ReadFlag(mfOverflow);
    else L := ReadFlag(mfParity);
    end;
    Result := Emit(miCondition, 1, L, R, Q);
    P.Ops[Result].Condition := C;
  end;

  function MemoryProgram: Boolean;
  var
    Addr: TMicroAddress;
    Mem: TOperand;
    AddrId, X, Y, Z, Bits, Mask: Integer;
    IsDest, CompareOnly, Unary, PreserveCF, SetFlags: Boolean;
    OpKind: TMicroKind;
    FlagFormula: TMicroFlagFormula;
    AF: TMicroFlag;

    function EmitLoad: Integer;
    begin
      Result := Emit(miLoad, Bits, AddrId);
    end;

    procedure EmitStore(const N: Integer);
    begin
      Emit(miStore, Bits, AddrId, N);
    end;

  begin
    Result := False;
    if (D.Kind = okMem) = (S.Kind = okMem) then Exit;
    IsDest := D.Kind = okMem;
    if IsDest then Mem := D else Mem := S;
    if not NormalizeAddress(Mem, AWidth, Addr) then Exit;
    if ((D.High8 and (D.Kind = okReg)) or (S.High8 and (S.Kind = okReg))) and ((Addr.Base >= 8) or (Addr.Index >= 8)) then Exit;
    Bits := Mem.MemBits;
    if Bits = 0 then
    begin
      if IsDest and IsReg(S) then Bits := S.Bits
      else if not IsDest and IsReg(D) and (M = 'mov') then Bits := D.Bits;
    end;
    if not (Bits in [8, 16, 32, 64]) or (Bits > AWidth) then Exit;
    P.HasMemory := True; P.Lowerable := False; P.SummarySafe := False;
    Mask := 0;
    if Addr.Base >= 0 then Mask := Mask or (1 shl Addr.Base);
    if Addr.Index >= 0 then Mask := Mask or (1 shl Addr.Index);
    AddrId := Emit(miAddress, Addr.Bits);
    P.Ops[AddrId].Address := Addr;
    if (M = 'mov') or (M = 'movzx') or (M = 'movsx') or (M = 'movsxd') then
    begin
      if AInsn.OpCount <> 2 then Exit;
      if IsDest then
      begin
        if (M <> 'mov') or not ((IsReg(S) and (S.Bits = Bits)) or (S.Kind = okImm)) then Exit;
        if (S.Kind = okImm) and (Bits = 64) and ((S.Imm < Low(Integer)) or (S.Imm > High(Integer))) then Exit;
        Observe(UInt64(Mask) or RegMask(S));
        EmitStore(ReadOp(S, Bits));
      end
      else
      begin
        if not IsReg(D) then Exit;
        if M = 'mov' then begin if D.Bits <> Bits then Exit; end
        else if M = 'movsxd' then begin if (D.Bits <> 64) or (Bits <> 32) then Exit; end
        else if not (Bits in [8, 16]) or (Bits >= D.Bits) then Exit;
        Observe(UInt64(Mask));
        Z := EmitLoad;
        if M = 'movzx' then Z := Emit(miZeroExtend, D.Bits, Z)
        else if (M = 'movsx') or (M = 'movsxd') then Z := Emit(miSignExtend, D.Bits, Z);
        WriteReg(D, Z);
      end;
      P.MemoryBridge := Addr.Bits = AWidth;
      Exit(True);
    end;
    CompareOnly := (M = 'cmp') or (M = 'test');
    PreserveCF := (M = 'inc') or (M = 'dec');
    Unary := PreserveCF or (M = 'neg') or (M = 'not');
    SetFlags := M <> 'not';
    if (M = 'add') or (M = 'inc') then begin OpKind := miAdd; FlagFormula := mffAdd; end
    else if (M = 'sub') or (M = 'dec') or (M = 'cmp') then begin OpKind := miSub; FlagFormula := mffSub; end
    else if M = 'and' then begin OpKind := miAnd; FlagFormula := mffAnd; end
    else if M = 'or' then begin OpKind := miOr; FlagFormula := mffOr; end
    else if M = 'xor' then begin OpKind := miXor; FlagFormula := mffXor; end
    else if M = 'test' then begin OpKind := miAnd; FlagFormula := mffTest; end
    else if M = 'neg' then begin OpKind := miNeg; FlagFormula := mffNeg; end
    else if M = 'not' then begin OpKind := miNot; FlagFormula := mffAdd; end
    else if M = 'adc' then begin OpKind := miCarryAdd; FlagFormula := mffCarryAdd; end
    else if M = 'sbb' then begin OpKind := miCarrySub; FlagFormula := mffCarrySub; end
    else Exit;
    if Unary then begin if not IsDest or (AInsn.OpCount <> 1) then Exit; end
    else if (AInsn.OpCount <> 2) or (IsDest and not ((IsReg(S) and (S.Bits = Bits)) or (S.Kind = okImm))) or
      (not IsDest and not (IsReg(D) and (D.Bits = Bits))) then Exit;
    if IsDest and (S.Kind = okImm) and (Bits = 64) and ((S.Imm < Low(Integer)) or (S.Imm > High(Integer))) then Exit;
    if IsDest or CompareOnly then Observe(UInt64(Mask) or RegMask(D) or RegMask(S)) else Observe(UInt64(Mask));
    if IsDest then X := EmitLoad else X := ReadOp(D, Bits);
    if Unary then
    begin
      if OpKind = miNeg then Y := Lit(0, Bits)
      else if PreserveCF then Y := Lit(1, Bits)
      else Y := 0;
    end
    else if IsDest then Y := ReadOp(S, Bits) else Y := EmitLoad;
    if not CompareOnly then
    begin
      if OpKind in [miNeg, miNot] then Z := Emit(OpKind, Bits, X)
      else if OpKind in [miCarryAdd, miCarrySub] then Z := Emit(OpKind, Bits, X, Y, ReadFlag(mfCarry))
      else Z := Emit(OpKind, Bits, X, Y);
      if IsDest then EmitStore(Z) else WriteReg(D, Z);
    end;
    if SetFlags then
      for AF := Low(TMicroFlag) to High(TMicroFlag) do
        if (AF <> mfCarry) or not PreserveCF then ComputeFlag(AF, FlagFormula, Bits, X, Y);
    P.MemoryBridge := Addr.Bits = AWidth;
    Result := True;
  end;

  function StackProgram: Boolean;
  var
    Addr: TMicroAddress;
    N, X, Target, Bytes, J: Integer;
    Delta: Int64;
    Direct: Boolean;

    procedure Address(const ABase: Integer; const ADisp: Int64);
    begin
      Addr := Default(TMicroAddress);
      Addr.Base := ABase; Addr.Index := -1; Addr.Scale := 1; Addr.Bits := AWidth; Addr.Disp := ADisp;
      N := Emit(miAddress, AWidth); P.Ops[N].Address := Addr;
    end;

    procedure Adjust(const ABase: Integer; const ADelta: Int64);
    begin
      J := Emit(miStackAdjust, AWidth);
      P.Ops[J].Reg := ABase; P.Ops[J].Value := UInt64(ADelta);
    end;

  begin
    Result := False;
    P.Lowerable := False; P.SummarySafe := False;
    Bytes := AWidth div 8;
    Direct := (D.Kind = okRel) or (D.Kind = okImm);
    if (M = 'jmp') and (AInsn.OpCount = 1) and IsGpr(D) and (D.Bits = AWidth) then
    begin
      P.StackKind := msIndirectJump;
      X := ReadOp(D, AWidth); Emit(miIndirectJump, 0, X);
      Exit(True);
    end;
    P.HasMemory := True;
    if (M = 'push') or (M = 'pop') then
    begin
      if AInsn.OpCount <> 1 then Exit;
      if IsGpr(D) and ((D.Bits = 16) or (D.Bits = AWidth)) then Bytes := D.Bits div 8
      else if not ((M = 'push') and (D.Kind = okImm) and ValidPushImmediate(D.Imm, AWidth, AInsn.Size)) then Exit;
      if M = 'push' then
      begin
        P.StackKind := msPush;
        Address(RegEsp, -Bytes); X := ReadOp(D, Bytes * 8);
        Adjust(RegEsp, -Bytes); Emit(miStore, Bytes * 8, N, X);
      end
      else
      begin
        P.StackKind := msPop;
        Address(RegEsp, 0); X := Emit(miLoad, Bytes * 8, N);
        Adjust(RegEsp, Bytes); WriteReg(D, X);
      end;
      Exit(True);
    end;
    if M = 'call' then
    begin
      if (AInsn.OpCount <> 1) or not ((Direct and (AInsn.Size = 5)) or (IsGpr(D) and (D.Bits = AWidth))) then Exit;
      P.StackKind := msCall;
      Address(RegEsp, -Bytes);
      X := Lit(AInsn.Address + UInt64(AInsn.Size), AWidth);
      Target := 0;
      if not Direct then Target := ReadOp(D, AWidth);
      Adjust(RegEsp, -Bytes); Emit(miStore, AWidth, N, X);
      J := Emit(miCall, 0, Target);
      if Direct then
      begin
        if D.Kind = okRel then P.Ops[J].Value := D.Target else P.Ops[J].Value := UInt64(D.Imm);
        if (AWidth = 32) and (P.Ops[J].Value > High(Cardinal)) then Exit;
      end;
      Exit(True);
    end;
    if (M = 'ret') or (M = 'retn') then
    begin
      if not (((AInsn.OpCount = 0) and (AInsn.Size = 1)) or ((AInsn.OpCount = 1) and (AInsn.Size = 3) and
        (D.Kind = okImm) and (D.Imm >= 0) and (D.Imm <= High(Word)))) then Exit;
      P.StackKind := msReturn; Delta := Bytes;
      if AInsn.OpCount = 1 then Inc(Delta, D.Imm);
      Address(RegEsp, 0); X := Emit(miLoad, AWidth, N);
      Adjust(RegEsp, Delta); Emit(miReturn, 0, X);
      Exit(True);
    end;
    if (M = 'leave') and (AInsn.OpCount = 0) and (AInsn.Size = 1) then
    begin
      P.StackKind := msLeave;
      Address(RegEbp, 0); X := Emit(miLoad, AWidth, N);
      Adjust(RegEbp, Bytes);
      D := Default(TOperand); D.Kind := okReg; D.Reg := RegEbp; D.Bits := AWidth;
      WriteReg(D, X); Exit(True);
    end;
  end;

  function AddressProgram: Boolean;
  var Addr: TMicroAddress; N: Integer;
  begin
    Result := False;
    if (AInsn.OpCount <> 2) or not IsGpr(D) or not (D.Bits in [16, 32, 64]) or (S.MemBits = 8) or
      not NormalizeAddress(S, AWidth, Addr) then Exit;
    N := Emit(miEffectiveAddress, D.Bits); P.Ops[N].Address := Addr;
    WriteReg(D, N); P.Lowerable := False; P.SummarySafe := False;
    Result := True;
  end;

  procedure MultiplyFlags(const LowPart, HighPart, Bits: Integer; const Signed: Boolean);
  var AF: TMicroFlag; J: Integer;
  begin
    for AF := Low(TMicroFlag) to High(TMicroFlag) do
      if AF in [mfCarry, mfOverflow] then
      begin
        J := Emit(miMulFlag, Bits, LowPart, HighPart);
        P.Ops[J].Flag := AF; P.Ops[J].Value := Ord(Signed);
      end
      else UnknownFlag(AF);
  end;

  function IntegerProgram: Boolean;
  var LowReg, HighReg, Mem: TOperand; L, H, R, LoPart, HiPart, CarryId, Bits, AddrId, Mask: Integer;
    Signed, HasMem: Boolean; AF: TMicroFlag; Addr: TMicroAddress;

    function Input(const O: TOperand): Integer;
    begin
      if O.Kind = okMem then Result := Emit(miLoad, Bits, AddrId) else Result := ReadOp(O, Bits);
    end;

    procedure Output(const O: TOperand; const ValueId: Integer);
    begin
      if O.Kind = okMem then Emit(miStore, Bits, AddrId, ValueId) else WriteReg(O, ValueId);
    end;

  begin
    Result := False;
    HasMem := (D.Kind = okMem) or (S.Kind = okMem);
    if (D.Kind = okMem) and (S.Kind = okMem) then Exit;
    if D.Kind = okMem then Bits := D.MemBits
    else if IsReg(D) then Bits := D.Bits else Exit;
    if not (Bits in [8, 16, 32, 64]) or (Bits > AWidth) then Exit;
    P.MayDivideFault := (M = 'div') or (M = 'idiv');
    P.ReferenceOnly := HasMem or P.MayDivideFault; P.Lowerable := False; P.SummarySafe := False;
    AddrId := 0;
    if HasMem then
    begin
      if D.Kind = okMem then Mem := D else Mem := S;
      if not NormalizeAddress(Mem, AWidth, Addr) or ((Mem.MemBits <> 0) and (Mem.MemBits <> Bits)) then Exit;
      P.HasMemory := True; Mask := 0;
      if Addr.Base >= 0 then Mask := Mask or (1 shl Addr.Base);
      if Addr.Index >= 0 then Mask := Mask or (1 shl Addr.Index);
      AddrId := Emit(miAddress, Addr.Bits); P.Ops[AddrId].Address := Addr;
      Observe(UInt64(Mask) or RegMask(D) or RegMask(S));
    end;
    if M = 'rol' then K := miRol else if M = 'ror' then K := miRor
    else if M = 'rcl' then K := miRcl else if M = 'rcr' then K := miRcr else K := miObserve;
    if K <> miObserve then
    begin
      if (AInsn.OpCount <> 1) and ((AInsn.OpCount <> 2) or not ((S.Kind = okImm) or
        (IsReg(S) and (S.Reg = RegEcx) and (S.Bits = 8) and not S.High8))) then Exit;
      if (S.Kind = okImm) and ((S.Imm < 0) or (S.Imm > 255)) then Exit;
      L := Input(D);
      if AInsn.OpCount = 1 then R := Lit(1, 8) else R := ReadOp(S, 8);
      CarryId := 0;
      if K in [miRcl, miRcr] then CarryId := ReadFlag(mfCarry);
      LoPart := Emit(K, Bits, L, R, CarryId);
      Output(D, LoPart);
      Emit(miRotateFlags, 0, LoPart);
      Exit(True);
    end;
    if (M = 'imul') and IsReg(D) and (S.Kind = okMem) and (AInsn.OpCount in [2, 3]) then
    begin
      if (Bits = 8) or ((AInsn.OpCount = 3) and ((T.Kind <> okImm) or ((Bits = 64) and ((T.Imm < Low(Integer)) or (T.Imm > High(Integer)))))) then Exit;
      if AInsn.OpCount = 2 then begin L := ReadOp(D, Bits); R := Input(S); end
      else begin L := Input(S); R := ReadOp(T, Bits); end;
      LoPart := Emit(miMul, Bits, L, R); HiPart := Emit(miSignedMulHigh, Bits, L, R);
      WriteReg(D, LoPart); MultiplyFlags(LoPart, HiPart, Bits, True);
      Exit(True);
    end;
    if (AInsn.OpCount <> 1) or not ((M = 'mul') or (M = 'imul') or (M = 'div') or (M = 'idiv')) then Exit;
    LowReg := Default(TOperand); LowReg.Kind := okReg; LowReg.Reg := RegEax; LowReg.Bits := Bits;
    HighReg := LowReg;
    if Bits = 8 then HighReg.High8 := True else HighReg.Reg := RegEdx;
    L := ReadOp(LowReg, Bits); R := Input(D);
    Signed := (M = 'imul') or (M = 'idiv');
    if (M = 'mul') or (M = 'imul') then
    begin
      LoPart := Emit(miMul, Bits, L, R);
      if Signed then K := miSignedMulHigh else K := miMulHigh;
      HiPart := Emit(K, Bits, L, R);
      WriteReg(LowReg, LoPart); WriteReg(HighReg, HiPart);
      MultiplyFlags(LoPart, HiPart, Bits, Signed);
    end
    else
    begin
      H := ReadOp(HighReg, Bits);
      if Signed then K := miSignedDiv else K := miDiv;
      LoPart := Emit(K, Bits, L, H, R);
      if Signed then K := miSignedRem else K := miRem;
      HiPart := Emit(K, Bits, L, H, R);
      WriteReg(LowReg, LoPart); WriteReg(HighReg, HiPart);
      for AF := Low(TMicroFlag) to High(TMicroFlag) do UnknownFlag(AF);
    end;
    Result := True;
  end;

  function Finish: Boolean;
  begin
    AProgram := P;
    Result := True;
  end;

begin
  Result := False;
  AProgram := Default(TMicroProgram);
  P := Default(TMicroProgram);
  if not (AWidth in [32, 64]) or (AInsn.Prefix <> '') or not (AInsn.OpCount in [0..3]) or
    (AInsn.Size < 1) or (AInsn.Size > 15) or (AInsn.Address > High(UInt64) - UInt64(AInsn.Size)) then Exit;
  P.Address := AInsn.Address;
  P.Width := AWidth;
  P.Size := AInsn.Size;
  P.Lowerable := True;
  P.SummarySafe := True;
  M := AInsn.Mnemonic;
  D := AInsn.Ops[0]; S := AInsn.Ops[1]; T := AInsn.Ops[2];
  if ((M = 'jmp') or IsCondJump(M)) and (AInsn.OpCount = 1) and (D.Kind in [okRel, okImm]) then
  begin
    if M = 'jmp' then V := Emit(miJump)
    else
    begin
      if not FindCondition then Exit;
      A := EmitCondition; V := Emit(miBranch, 0, A);
    end;
    if D.Kind = okRel then P.Ops[V].Value := D.Target else P.Ops[V].Value := UInt64(D.Imm);
    Exit(Finish);
  end;
  if (M = 'push') or (M = 'pop') or (M = 'call') or (M = 'ret') or (M = 'retn') or (M = 'leave') or (M = 'jmp') then
  begin
    if StackProgram then Exit(Finish);
    Exit;
  end;
  if M = 'lea' then
  begin
    if AddressProgram then Exit(Finish);
    Exit;
  end;
  if (M = 'rol') or (M = 'ror') or (M = 'rcl') or (M = 'rcr') or (M = 'mul') or (M = 'div') or (M = 'idiv') or
    ((M = 'imul') and ((AInsn.OpCount = 1) or (S.Kind = okMem))) then
  begin
    if IntegerProgram then Exit(Finish);
    Exit;
  end;
  if (D.Kind = okMem) or (S.Kind = okMem) then
  begin
    if MemoryProgram then Exit(Finish);
    Exit;
  end;
  for I := 0 to AInsn.OpCount - 1 do
    if not (IsReg(AInsn.Ops[I]) or (AInsn.Ops[I].Kind = okImm)) then Exit;
  if (M = 'nop') and (AInsn.OpCount = 0) then Exit(Finish);
  if (M = 'clc') or (M = 'stc') or (M = 'cmc') then
  begin
    if AInsn.OpCount <> 0 then Exit;
    if M = 'cmc' then begin A := ReadFlag(mfCarry); V := Emit(miFlagInvert, 1, A); P.Ops[V].Flag := mfCarry; end
    else SetFlag(mfCarry, Ord(M = 'stc'));
    Exit(Finish);
  end;
  if ((M = 'cdqe') or (M = 'cwde') or (M = 'cbw') or (M = 'cwd') or (M = 'cdq') or (M = 'cqo')) and (AInsn.OpCount = 0) then
  begin
    D := Default(TOperand); D.Kind := okReg; D.Reg := RegEax;
    if (M = 'cdqe') or (M = 'cdq') then D.Bits := 32
    else if (M = 'cwde') or (M = 'cwd') then D.Bits := 16
    else if M = 'cbw' then D.Bits := 8 else D.Bits := 64;
    if D.Bits > AWidth then Exit;
    A := ReadOp(D, D.Bits);
    if (M = 'cwd') or (M = 'cdq') or (M = 'cqo') then
    begin
      D.Reg := RegEdx; B := Lit(UInt64(D.Bits - 1), D.Bits);
      V := Emit(miSar, D.Bits, A, B);
    end
    else
    begin
      D.Bits := D.Bits * 2;
      if D.Bits > AWidth then Exit;
      V := Emit(miSignExtend, D.Bits, A);
    end;
    WriteReg(D, V); P.Lowerable := False;
    Exit(Finish);
  end;
  if not IsReg(D) then Exit;
  W := D.Bits;
  if (Copy(M, 1, 3) = 'set') and (AInsn.OpCount = 1) and (W = 8) and FindCondition then
  begin
    A := EmitCondition; V := Emit(miZeroExtend, 8, A); WriteReg(D, V); Exit(Finish);
  end;
  if (Copy(M, 1, 4) = 'cmov') and (AInsn.OpCount = 2) and (W <> 8) and IsReg(S) and (S.Bits = W) and FindCondition then
  begin
    A := ReadOp(D, W); B := ReadOp(S, W); V := EmitCondition;
    V := Emit(miSelect, W, V, A, B); WriteReg(D, V); Exit(Finish);
  end;
  if M = 'xchg' then
  begin
    if (AInsn.OpCount <> 2) or not IsReg(S) or (W <> S.Bits) or ((AWidth = 64) and (D.Reg = S.Reg) and (W = 32)) then Exit;
    A := ReadOp(D, W); B := ReadOp(S, W); WriteReg(D, B); WriteReg(S, A);
    P.Lowerable := False; Exit(Finish);
  end;
  if (M = 'mov') or (M = 'movabs') or (M = 'movzx') or (M = 'movsx') or (M = 'movsxd') then
  begin
    if AInsn.OpCount <> 2 then Exit;
    if (M = 'mov') or (M = 'movabs') then
    begin
      if not ((IsReg(S) and (S.Bits = W)) or (S.Kind = okImm)) then Exit;
      V := ReadOp(S, W);
    end
    else
    begin
      if not IsReg(S) or (S.Bits >= W) then Exit;
      if M = 'movsxd' then begin if (W <> 64) or (S.Bits <> 32) then Exit; end
      else if not (S.Bits in [8, 16]) then Exit;
      V := ReadOp(S, S.Bits);
      if M = 'movzx' then V := Emit(miZeroExtend, W, V) else V := Emit(miSignExtend, W, V);
    end;
    WriteReg(D, V); P.Lowerable := M <> 'movabs'; Exit(Finish);
  end;
  if LogicalImmediateFill(AInsn, LFill) then
  begin
    V := Lit(LFill, W); WriteReg(D, V);
    for F := Low(TMicroFlag) to High(TMicroFlag) do
      SetFlag(F, Ord(((F = mfZero) and (LFill = 0)) or ((F = mfSign) and (LFill <> 0)) or (F = mfParity)));
    Exit(Finish);
  end;
  if (M = 'popcnt') or (M = 'lzcnt') or (M = 'tzcnt') or (M = 'bsf') or (M = 'bsr') or (M = 'bswap') then
  begin
    if M = 'popcnt' then begin K := miPopCount; Formula := mffPopCount; end
    else if M = 'lzcnt' then begin K := miLeadingZeros; Formula := mffLeadingZeros; end
    else if M = 'tzcnt' then begin K := miTrailingZeros; Formula := mffTrailingZeros; end
    else if M = 'bsf' then begin K := miBitScanForward; Formula := mffScan; end
    else if M = 'bsr' then begin K := miBitScanReverse; Formula := mffScan; end
    else begin K := miByteSwap; Formula := mffScan; end;
    if M = 'bswap' then
    begin
      if (AInsn.OpCount <> 1) or not (W in [32, 64]) then Exit;
      A := ReadOp(D, W);
    end
    else
    begin
      if (AInsn.OpCount <> 2) or (W = 8) or not IsReg(S) or (S.Bits <> W) then Exit;
      A := ReadOp(S, W);
    end;
    V := Emit(K, W, A); WriteReg(D, V); P.Lowerable := False;
    if M <> 'bswap' then
    begin
      A := ReadOp(S, W);
      for F := Low(TMicroFlag) to High(TMicroFlag) do ComputeFlag(F, Formula, W, A, 0);
    end;
    Exit(Finish);
  end;
  if (M = 'bt') or (M = 'bts') or (M = 'btr') or (M = 'btc') then
  begin
    if (AInsn.OpCount <> 2) or (W = 8) or not ((IsReg(S) and (S.Bits = W)) or (S.Kind = okImm)) then Exit;
    P.Lowerable := False;
    if M = 'bt' then Observe(RegMask(D) or RegMask(S))
    else
    begin
      if M = 'bts' then K := miBitSet else if M = 'btr' then K := miBitReset else K := miBitFlip;
      A := ReadOp(D, W); B := ReadOp(S, W); V := Emit(K, W, A, B); WriteReg(D, V);
    end;
    UnknownFlag(mfSign); UnknownFlag(mfOverflow); UnknownFlag(mfParity);
    A := ReadOp(D, W); B := ReadOp(S, W); ComputeFlag(mfCarry, mffBit, W, A, B);
    Exit(Finish);
  end;
  if (M = 'imul') and (AInsn.OpCount = 3) then
  begin
    if (W = 8) or not IsReg(S) or (S.Bits <> W) or (T.Kind <> okImm) then Exit;
    A := ReadOp(S, W); B := ReadOp(T, W); V := Emit(miMul, W, A, B); WriteReg(D, V);
    P.Lowerable := False;
    MultiplyFlags(V, Emit(miSignedMulHigh, W, A, B), W, True);
    Exit(Finish);
  end;
  LPreserveCarry := (M = 'inc') or (M = 'dec');
  LUnary := LPreserveCarry or (M = 'neg') or (M = 'not');
  LFlags := True;
  if (M = 'add') or (M = 'inc') then begin K := miAdd; Formula := mffAdd; end
  else if (M = 'sub') or (M = 'dec') or (M = 'cmp') then begin K := miSub; Formula := mffSub; end
  else if M = 'and' then begin K := miAnd; Formula := mffAnd; end
  else if M = 'or' then begin K := miOr; Formula := mffOr; end
  else if M = 'xor' then begin K := miXor; Formula := mffXor; end
  else if M = 'test' then begin K := miAnd; Formula := mffTest; end
  else if M = 'neg' then begin K := miNeg; Formula := mffNeg; end
  else if M = 'not' then begin K := miNot; Formula := mffAdd; LFlags := False; end
  else if M = 'imul' then begin K := miMul; Formula := mffAdd; LFlags := False; end
  else if (M = 'shl') or (M = 'sal') then begin K := miShl; Formula := mffShl; end
  else if M = 'shr' then begin K := miShr; Formula := mffShr; end
  else if M = 'sar' then begin K := miSar; Formula := mffSar; end
  else if M = 'adc' then begin K := miCarryAdd; Formula := mffCarryAdd; end
  else if M = 'sbb' then begin K := miCarrySub; Formula := mffCarrySub; end
  else Exit;
  if (M = 'imul') and ((W = 8) or not IsReg(S)) then Exit;
  if LUnary then
  begin
    if AInsn.OpCount <> 1 then Exit;
  end
  else if K in [miShl, miShr, miSar] then
  begin
    if (AInsn.OpCount <> 1) and ((AInsn.OpCount <> 2) or not ((S.Kind = okImm) or (IsReg(S) and (S.Reg = RegEcx) and (S.Bits = 8) and not S.High8))) then Exit;
  end
  else if (AInsn.OpCount <> 2) or not ((IsReg(S) and (S.Bits = W)) or (S.Kind = okImm)) then Exit;
  if (M = 'cmp') or (M = 'test') then Observe(RegMask(D) or RegMask(S))
  else
  begin
    A := ReadOp(D, W);
    if K in [miNeg, miNot] then V := Emit(K, W, A)
    else
    begin
      if LPreserveCarry then B := Lit(1, W)
      else if AInsn.OpCount = 1 then B := Lit(1, 8)
      else if (K in [miCarryAdd, miCarrySub]) and SameReg(D, S) then B := A
      else B := ReadOp(S, W);
      if K in [miCarryAdd, miCarrySub] then V := Emit(K, W, A, B, ReadFlag(mfCarry))
      else if (K in [miSub, miXor]) and SameReg(D, S) and not LPreserveCarry then V := Emit(miZero, W, A, B)
      else V := Emit(K, W, A, B);
    end;
    WriteReg(D, V);
  end;
  if M = 'imul' then
    MultiplyFlags(V, Emit(miSignedMulHigh, W, A, B), W, True)
  else if LFlags then
  begin
    A := ReadOp(D, W);
    if K = miNeg then B := Lit(0, W)
    else if LPreserveCarry or (AInsn.OpCount = 1) then B := Lit(1, W)
    else if SameReg(D, S) then B := A else B := ReadOp(S, W);
    for F := Low(TMicroFlag) to High(TMicroFlag) do
      if (F <> mfCarry) or not LPreserveCarry then ComputeFlag(F, Formula, W, A, B);
  end;
  Result := Finish;
end;

function ValidGprSlice(const O: TMicroOp; const AWidth: Integer): Boolean;
begin
  Result := (O.Reg >= 0) and (O.Reg < AWidth div 4) and (O.Offset = 0) and (O.Bits in [16, 32, 64]) and (O.Bits <= AWidth);
end;

function ValidGprWrite(const O: TMicroOp; const AWidth: Integer): Boolean;
begin
  Result := ValidGprSlice(O, AWidth) and (((O.Bits = AWidth) and (O.WriteMode = mwWhole)) or
    ((O.Bits = 32) and (AWidth = 64) and (O.WriteMode = mwZeroUpper)) or ((O.Bits = 16) and (O.WriteMode = mwPreserve)));
end;

function ValidateStackIR(const P: TMicroProgram): Boolean;
var I, Bytes, Source, Target: Integer; O: TMicroOp;

  function Take(const K: TMicroKind; const B, L, R: Integer): Boolean;
  begin
    Inc(I);
    if I > P.Count then Exit(False);
    O := P.Ops[I];
    Result := (O.Kind = K) and (O.Bits = B) and (O.Left = L) and (O.Right = R) and (O.Third = 0);
  end;

  function Address(const Base: Integer; const Disp: Int64): Boolean;
  begin
    Result := Take(miAddress, P.Width, 0, 0) and ValidAddress(O.Address, P.Width) and (O.Address.Base = Base) and
      (O.Address.Bits = P.Width) and (O.Address.Index = -1) and (O.Address.Disp = Disp);
  end;

  function Adjust(const Base: Integer; const Delta: Int64): Boolean;
  begin
    Result := Take(miStackAdjust, P.Width, 0, 0) and (O.Reg = Base) and (Int64(O.Value) = Delta);
  end;

  function ReadRegister(const B: Integer): Boolean;
  begin
    Result := Take(miReadReg, B, 0, 0) and ValidGprSlice(O, P.Width);
  end;

begin
  Result := False; I := 0; Bytes := P.Width div 8;
  if P.Lowerable or P.SummarySafe or P.MemoryBridge or (P.HasMemory <> (P.StackKind <> msIndirectJump)) then Exit;
  case P.StackKind of
    msPush:
      begin
        if P.Count <> 4 then Exit;
        if P.Ops[2].Bits = 16 then Bytes := 2;
        if not Address(RegEsp, -Bytes) then Exit;
        if P.Ops[2].Kind = miLiteral then
        begin
          if (Bytes <> P.Width div 8) or not Take(miLiteral, Bytes * 8, 0, 0) or
            not ValidPushImmediate(Int64(O.Value), P.Width, P.Size) then Exit;
        end
        else if not ReadRegister(Bytes * 8) then Exit;
        Source := I;
        if not Adjust(RegEsp, -Bytes) or not Take(miStore, Bytes * 8, 1, Source) then Exit;
      end;
    msPop:
      begin
        if P.Count <> 4 then Exit;
        if P.Ops[2].Bits = 16 then Bytes := 2;
        if not Address(RegEsp, 0) or not Take(miLoad, Bytes * 8, 1, 0) or not Adjust(RegEsp, Bytes) or
          not Take(miWriteReg, Bytes * 8, 2, 0) or not ValidGprWrite(O, P.Width) then Exit;
      end;
    msCall:
      begin
        if not (P.Count in [5, 6]) or not Address(RegEsp, -Bytes) or not Take(miConst, P.Width, 0, 0) or
          (O.Value <> P.Address + UInt64(P.Size)) then Exit;
        Target := 0;
        if P.Count = 6 then begin if not ReadRegister(P.Width) then Exit; Target := I; end
        else if P.Size <> 5 then Exit;
        if not Adjust(RegEsp, -Bytes) or not Take(miStore, P.Width, 1, 2) or not Take(miCall, 0, Target, 0) then Exit;
        if ((Target <> 0) and (O.Value <> 0)) or ((Target = 0) and (P.Width = 32) and (O.Value > High(Cardinal))) then Exit;
      end;
    msReturn:
      begin
        if (P.Count <> 4) or not Address(RegEsp, 0) or not Take(miLoad, P.Width, 1, 0) or
          not Take(miStackAdjust, P.Width, 0, 0) or (O.Reg <> RegEsp) or (O.Value < UInt64(Bytes)) or
          (O.Value > UInt64(Bytes) + High(Word)) or not (P.Size in [1, 3]) or
          ((P.Size = 1) and (O.Value <> UInt64(Bytes))) or not Take(miReturn, 0, 2, 0) then Exit;
      end;
    msLeave:
      if (P.Size <> 1) or not Address(RegEbp, 0) or not Take(miLoad, P.Width, 1, 0) or not Adjust(RegEbp, Bytes) or
        not Take(miWriteReg, P.Width, 2, 0) or not ValidGprWrite(O, P.Width) or (O.Reg <> RegEbp) then Exit;
    msIndirectJump:
      if not ReadRegister(P.Width) or not Take(miIndirectJump, 0, 1, 0) then Exit;
  else Exit;
  end;
  Result := I = P.Count;
end;

function ValidateMicroIR(const AProgram: TMicroProgram): Boolean;
var
  I: Integer;
  O: TMicroOp;
  Widths: array[0..MicroOpLimit] of Integer;
  W, AddressCount, LoadCount, StoreCount, LoadBits, StoreBits, WriteCount, FirstFlag: Integer;
  SeenFlags: set of TMicroFlag;
  DivideIndex, RemIndex: Integer;

  function Ref(const N: Integer): Boolean;
  begin
    Result := (N > 0) and (N < I) and (Widths[N] > 0) and (AProgram.Ops[N].Kind <> miAddress);
    if Result and not AProgram.ReferenceOnly and (AProgram.SummarySafe or AProgram.Lowerable or AProgram.HasMemory) and
      (AProgram.Ops[N].Kind = miSignedMulHigh) then
      Result := (O.Kind = miMulFlag) and (O.Right = N);
    if Result and (AProgram.Ops[N].Kind = miZeroExtend) then Result := (O.Kind = miWriteReg) and (O.Left = N) and (N = I - 1);
  end;

  function FlagRef(const N: Integer; const AF: TMicroFlag): Boolean;
  begin
    Result := Ref(N) and (AProgram.Ops[N].Kind = miReadFlag) and (AProgram.Ops[N].Flag = AF);
  end;

  function ConditionValid: Boolean;
  begin
    Result := False;
    case O.Condition of
      mcEqual, mcNotEqual: Result := FlagRef(O.Left, mfZero) and (O.Right = 0) and (O.Third = 0);
      mcBelow, mcAboveEqual: Result := FlagRef(O.Left, mfCarry) and (O.Right = 0) and (O.Third = 0);
      mcBelowEqual, mcAbove: Result := FlagRef(O.Left, mfCarry) and FlagRef(O.Right, mfZero) and (O.Third = 0);
      mcLess, mcGreaterEqual: Result := FlagRef(O.Left, mfSign) and FlagRef(O.Right, mfOverflow) and (O.Third = 0);
      mcLessEqual, mcGreater: Result := FlagRef(O.Left, mfSign) and FlagRef(O.Right, mfOverflow) and FlagRef(O.Third, mfZero);
      mcSign, mcNotSign: Result := FlagRef(O.Left, mfSign) and (O.Right = 0) and (O.Third = 0);
      mcOverflow, mcNotOverflow: Result := FlagRef(O.Left, mfOverflow) and (O.Right = 0) and (O.Third = 0);
      mcParity, mcNotParity: Result := FlagRef(O.Left, mfParity) and (O.Right = 0) and (O.Third = 0);
    end;
  end;

  function SliceValid: Boolean;
  begin
    Result := (O.Reg >= 0) and (O.Reg < AProgram.Width div 4) and not (O.Reg in [RegEsp, RegEbp]) and
      (O.Bits in [8, 16, 32, 64]) and (O.Bits <= AProgram.Width) and
      ((O.Offset = 0) or ((O.Offset = 8) and (O.Bits = 8) and (O.Reg < 4))) and
      ((AProgram.Width = 64) or (O.Bits <> 8) or (O.Reg < 4));
  end;

  function DivisionValid: Boolean;
  var Q, R, L, H, D, A, B, F: TMicroOp; J, N: Integer; Flags: set of TMicroFlag;
  begin
    Result := False;
    if not AProgram.MayDivideFault then Exit((DivideIndex = 0) and (RemIndex = 0));
    if not AProgram.ReferenceOnly or (DivideIndex = 0) or (RemIndex <> DivideIndex + 1) or
      (AProgram.Count <> RemIndex + 2 + Ord(High(TMicroFlag)) + 1) then Exit;
    N := 3 + 2 * Ord(AProgram.HasMemory);
    if DivideIndex <> N + 1 then Exit;
    Q := AProgram.Ops[DivideIndex]; R := AProgram.Ops[RemIndex];
    if (Q.Bits <> R.Bits) or (Q.Left <> N - 2) or (Q.Right <> N) or (Q.Third <> N - 1) or
      (Q.Left <> R.Left) or (Q.Right <> R.Right) or (Q.Third <> R.Third) or
      ((Q.Kind = miSignedDiv) <> (R.Kind = miSignedRem)) then Exit;
    L := AProgram.Ops[Q.Left]; H := AProgram.Ops[Q.Right]; D := AProgram.Ops[Q.Third];
    if (L.Kind <> miReadReg) or (L.Reg <> RegEax) or (L.Offset <> 0) or (H.Kind <> miReadReg) then Exit;
    if Q.Bits = 8 then
    begin
      if (H.Reg <> RegEax) or (H.Offset <> 8) then Exit;
    end
    else if (H.Reg <> RegEdx) or (H.Offset <> 0) then Exit;
    if AProgram.HasMemory then
    begin
      if (D.Kind <> miLoad) or (D.Left <> 1) or (AProgram.Ops[1].Kind <> miAddress) or (AProgram.Ops[2].Kind <> miObserve) then Exit;
    end
    else if D.Kind <> miReadReg then Exit;
    A := AProgram.Ops[RemIndex + 1]; B := AProgram.Ops[RemIndex + 2];
    if (A.Kind <> miWriteReg) or (A.Left <> DivideIndex) or (A.Reg <> L.Reg) or (A.Offset <> L.Offset) or
      (B.Kind <> miWriteReg) or (B.Left <> RemIndex) or (B.Reg <> H.Reg) or (B.Offset <> H.Offset) then Exit;
    Flags := [];
    for J := RemIndex + 3 to AProgram.Count do
    begin
      F := AProgram.Ops[J];
      if (F.Kind <> miFlagUnknown) or (F.Flag in Flags) then Exit;
      Include(Flags, F.Flag);
    end;
    Result := Flags = [Low(TMicroFlag)..High(TMicroFlag)];
  end;

begin
  Result := False;
  if not (AProgram.Width in [32, 64]) or (AProgram.Count < 0) or (AProgram.Count > MicroOpLimit) or
    (AProgram.Size < 1) or (AProgram.Size > 15) or (AProgram.Address > High(UInt64) - UInt64(AProgram.Size)) then Exit;
  if AProgram.ReferenceOnly and (AProgram.MemoryBridge or AProgram.Lowerable or AProgram.SummarySafe or (AProgram.StackKind <> msNone)) then Exit;
  if AProgram.MayDivideFault and not AProgram.ReferenceOnly then Exit;
  if AProgram.StackKind <> msNone then Exit(ValidateStackIR(AProgram));
  if (AProgram.Count > 0) and (AProgram.Ops[1].Kind = miEffectiveAddress) then
  begin
    O := AProgram.Ops[1];
    if AProgram.MayDivideFault or (AProgram.Count <> 2) or AProgram.HasMemory or AProgram.MemoryBridge or AProgram.Lowerable or AProgram.SummarySafe or
      not (O.Bits in [16, 32, 64]) or (O.Bits > AProgram.Width) or (O.Left <> 0) or (O.Right <> 0) or (O.Third <> 0) or
      not ValidAddress(O.Address, AProgram.Width) then Exit;
    W := O.Bits; O := AProgram.Ops[2];
    Exit((O.Kind = miWriteReg) and (O.Bits = W) and (O.Left = 1) and (O.Right = 0) and (O.Third = 0) and ValidGprWrite(O, AProgram.Width));
  end;
  FillChar(Widths, SizeOf(Widths), 0);
  AddressCount := 0; LoadCount := 0; StoreCount := 0;
  LoadBits := 0; StoreBits := 0; WriteCount := 0; FirstFlag := 0; SeenFlags := []; DivideIndex := 0; RemIndex := 0;
  for I := 1 to AProgram.Count do
  begin
    O := AProgram.Ops[I]; W := O.Bits;
    if O.Kind in [miEffectiveAddress, miStackAdjust, miCall, miReturn, miIndirectJump] then Exit;
    if not (W in [0, 1, 8, 16, 32, 64]) or (W > AProgram.Width) or
      (O.Left < 0) or (O.Left >= I) or (O.Right < 0) or (O.Right >= I) or (O.Third < 0) or (O.Third >= I) then Exit;
    if not (O.Kind in [miZero, miAdd, miSub, miMul, miAnd, miOr, miXor, miShl, miShr, miSar, miCarryAdd, miCarrySub,
      miBitSet, miBitReset, miBitFlip, miCondition, miSelect, miFlagCompute, miStore, miRol, miRor, miRcl, miRcr,
      miMulHigh, miSignedMulHigh, miMulFlag, miDiv, miRem, miSignedDiv, miSignedRem]) and (O.Right <> 0) then Exit;
    if not (O.Kind in [miCarryAdd, miCarrySub, miCondition, miSelect, miFlagCompute, miRcl, miRcr, miDiv, miRem, miSignedDiv, miSignedRem]) and (O.Third <> 0) then Exit;
    if (O.Kind in [miReadReg, miReadFlag, miLiteral, miConst, miObserve, miFlagConst, miFlagUnknown, miJump, miAddress]) and (O.Left <> 0) then Exit;
    case O.Kind of
      miAddress:
        begin
          Inc(AddressCount);
          if (AddressCount <> 1) or (I <> 1) or (W <> O.Address.Bits) or not ValidAddress(O.Address, AProgram.Width) then Exit;
        end;
      miLoad, miStore:
        begin
          if not (W in [8, 16, 32, 64]) or (O.Left <> 1) or (AProgram.Ops[1].Kind <> miAddress) then Exit;
          if O.Kind = miLoad then
          begin
            Inc(LoadCount); LoadBits := W;
            if (LoadCount <> 1) or (StoreCount <> 0) then Exit;
          end
          else
          begin
            Inc(StoreCount); StoreBits := W;
            if (StoreCount <> 1) or not Ref(O.Right) or (Widths[O.Right] <> W) then Exit;
            W := 0;
          end;
        end;
      miReadReg: if not SliceValid then Exit;
      miReadFlag: if W <> 1 then Exit;
      miCondition: if (W <> 1) or not ConditionValid then Exit;
      miConst, miLiteral: if W = 0 then Exit;
      miSignExtend, miZeroExtend:
        begin
          if not Ref(O.Left) or (Widths[O.Left] >= W) then Exit;
          if (O.Kind = miZeroExtend) and ((I = AProgram.Count) or (AProgram.Ops[I + 1].Kind <> miWriteReg) or (AProgram.Ops[I + 1].Left <> I)) then Exit;
        end;
      miNeg, miNot, miPopCount, miLeadingZeros, miTrailingZeros, miBitScanForward, miBitScanReverse, miByteSwap:
        if not Ref(O.Left) or (Widths[O.Left] <> W) then Exit;
      miAdd, miSub, miMul, miAnd, miOr, miXor, miZero, miBitSet, miBitReset, miBitFlip, miCarryAdd, miCarrySub, miShl, miShr, miSar:
        begin
          if not Ref(O.Left) or not Ref(O.Right) or (Widths[O.Left] <> W) then Exit;
          if (Widths[O.Right] <> W) and not ((O.Kind in [miShl, miShr, miSar]) and (Widths[O.Right] = 8)) then Exit;
          if (O.Kind in [miCarryAdd, miCarrySub]) and (not Ref(O.Third) or (Widths[O.Third] <> 1)) then Exit;
        end;
      miRol, miRor, miRcl, miRcr:
        begin
          if (not AProgram.ReferenceOnly and (AProgram.HasMemory or AProgram.Lowerable or AProgram.SummarySafe)) or
            not (W in [8, 16, 32, 64]) or not Ref(O.Left) or not Ref(O.Right) or
            (Widths[O.Left] <> W) or (Widths[O.Right] <> 8) then Exit;
          if (O.Kind in [miRcl, miRcr]) and not FlagRef(O.Third, mfCarry) then Exit;
        end;
      miRotateFlags:
        begin
          if (not AProgram.ReferenceOnly and (AProgram.HasMemory or AProgram.Lowerable or AProgram.SummarySafe)) or (W <> 0) or not Ref(O.Left) or
            not (AProgram.Ops[O.Left].Kind in [miRol, miRor, miRcl, miRcr]) then Exit;
        end;
      miMulHigh, miSignedMulHigh:
        if not (W in [8, 16, 32, 64]) or not Ref(O.Left) or not Ref(O.Right) or
          (Widths[O.Left] <> W) or (Widths[O.Right] <> W) or ((O.Kind = miMulHigh) and not AProgram.ReferenceOnly and (AProgram.HasMemory or AProgram.Lowerable or AProgram.SummarySafe)) then Exit;
      miMulFlag:
        begin
          if not (W in [8, 16, 32, 64]) or not (O.Flag in [mfCarry, mfOverflow]) or (O.Value > 1) or
            not Ref(O.Left) or not Ref(O.Right) or (Widths[O.Left] <> W) or (Widths[O.Right] <> W) or
            (AProgram.Ops[O.Left].Kind <> miMul) or not (AProgram.Ops[O.Right].Kind in [miMulHigh, miSignedMulHigh]) or
            (AProgram.Ops[O.Left].Left <> AProgram.Ops[O.Right].Left) or (AProgram.Ops[O.Left].Right <> AProgram.Ops[O.Right].Right) or
            ((O.Value = 1) <> (AProgram.Ops[O.Right].Kind = miSignedMulHigh)) then Exit;
          W := 0;
        end;
      miDiv, miRem, miSignedDiv, miSignedRem:
        begin
          if not AProgram.ReferenceOnly or not AProgram.MayDivideFault or not (W in [8, 16, 32, 64]) or not Ref(O.Left) or not Ref(O.Right) or not Ref(O.Third) or
            (Widths[O.Left] <> W) or (Widths[O.Right] <> W) or (Widths[O.Third] <> W) then Exit;
          if O.Kind in [miDiv, miSignedDiv] then
          begin
            if DivideIndex <> 0 then Exit;
            DivideIndex := I;
          end
          else
          begin
            if RemIndex <> 0 then Exit;
            RemIndex := I;
          end;
        end;
      miSelect:
        if not Ref(O.Left) or not Ref(O.Right) or not Ref(O.Third) or (Widths[O.Left] <> 1) or (Widths[O.Right] <> W) or (Widths[O.Third] <> W) then Exit;
      miWriteReg:
        begin
          Inc(WriteCount);
          if not SliceValid or not Ref(O.Left) or (Widths[O.Left] <> W) then Exit;
          if ((O.WriteMode = mwWhole) <> (W = AProgram.Width)) or ((O.WriteMode = mwZeroUpper) <> ((W = 32) and (AProgram.Width = 64))) then Exit;
          W := 0;
        end;
      miObserve:
        begin
          if (W <> 0) or (O.Value >= (UInt64(1) shl (AProgram.Width div 4))) then Exit;
          W := 0;
        end;
      miJump: if (W <> 0) or (I <> AProgram.Count) then Exit;
      miBranch: if (W <> 0) or (I <> AProgram.Count) or not Ref(O.Left) or (Widths[O.Left] <> 1) then Exit;
      miFlagConst:
        begin if (W <> 1) or (O.Value > 1) then Exit; W := 0; end;
      miFlagUnknown: begin if W <> 1 then Exit; W := 0; end;
      miFlagInvert: begin if (W <> 1) or not FlagRef(O.Left, O.Flag) then Exit; W := 0; end;
      miFlagCompute:
        begin
          if not Ref(O.Left) or (Widths[O.Left] <> W) then Exit;
          if not (O.Formula in [mffPopCount, mffLeadingZeros, mffTrailingZeros, mffScan]) then
          begin
            if not Ref(O.Right) then Exit;
            if (Widths[O.Right] <> W) and not ((O.Formula in [mffShl, mffShr, mffSar]) and (Widths[O.Right] = 8)) then Exit;
          end;
          if O.Formula in [mffPopCount, mffLeadingZeros, mffTrailingZeros, mffScan] then begin if O.Right <> 0 then Exit; end;
          if O.Formula in [mffShl, mffShr, mffSar] then begin if not FlagRef(O.Third, O.Flag) then Exit; end
          else if O.Formula in [mffCarryAdd, mffCarrySub] then begin if not FlagRef(O.Third, mfCarry) then Exit; end
          else if O.Third <> 0 then Exit;
          W := 0;
        end;
    end;
    Widths[I] := W;
  end;
  if not DivisionValid then Exit;
  if AProgram.HasMemory <> ((AddressCount = 1) and (LoadCount + StoreCount > 0)) then Exit;
  if (AddressCount <> 0) <> AProgram.HasMemory then Exit;
  if AProgram.HasMemory and (AProgram.Lowerable or AProgram.SummarySafe) then Exit;
  if AProgram.MemoryBridge and (not AProgram.HasMemory or (AProgram.Ops[1].Bits <> AProgram.Width)) then Exit;
  if AProgram.HasMemory and AProgram.ReferenceOnly then
  begin
    if (AProgram.Count < 4) or (AProgram.Ops[2].Kind <> miObserve) or (LoadCount <> 1) or (WriteCount > 2) or
      ((StoreCount = 1) and ((WriteCount <> 0) or (LoadBits <> StoreBits))) then Exit;
    for I := 3 to AProgram.Count do
    begin
      O := AProgram.Ops[I];
      if not (O.Kind in [miReadReg, miReadFlag, miLiteral, miConst, miLoad, miStore, miWriteReg, miMul, miMulHigh, miSignedMulHigh,
        miMulFlag, miFlagUnknown, miDiv, miRem, miSignedDiv, miSignedRem, miRol, miRor, miRcl, miRcr, miRotateFlags]) then Exit;
      if (O.Kind = miStore) and not (AProgram.Ops[O.Right].Kind in [miRol, miRor, miRcl, miRcr]) then Exit;
    end;
    Exit(True);
  end;
  if AProgram.HasMemory then
  begin
    if (AProgram.Count < 4) or (AProgram.Ops[2].Kind <> miObserve) or (WriteCount + StoreCount > 1) or
      ((LoadCount = 1) and (StoreCount = 1) and (LoadBits <> StoreBits)) then Exit;
    for I := 3 to AProgram.Count do
    begin
      O := AProgram.Ops[I];
      if not (O.Kind in [miReadReg, miReadFlag, miLiteral, miConst, miLoad, miStore, miWriteReg, miSignExtend, miZeroExtend,
        miAdd, miSub, miAnd, miOr, miXor, miNeg, miNot, miCarryAdd, miCarrySub, miFlagCompute]) then Exit;
      if O.Kind = miWriteReg then
      begin
        if not (AProgram.Ops[O.Left].Kind in [miLoad, miSignExtend, miZeroExtend, miAdd, miSub, miAnd, miOr, miXor, miCarryAdd, miCarrySub]) then Exit;
      end;
      if O.Kind = miStore then
      begin
        if not (AProgram.Ops[O.Right].Kind in [miReadReg, miLiteral, miAdd, miSub, miAnd, miOr, miXor, miNeg, miNot, miCarryAdd, miCarrySub]) then Exit;
      end;
      if (O.Kind in [miAdd, miSub, miAnd, miOr, miXor, miCarryAdd, miCarrySub, miFlagCompute]) and
        (not (AProgram.Ops[O.Left].Kind in [miReadReg, miLoad]) or (O.Right = 0) or
         not (AProgram.Ops[O.Right].Kind in [miReadReg, miLiteral, miConst, miLoad])) then Exit;
      if (O.Kind in [miNeg, miNot, miSignExtend, miZeroExtend]) and (AProgram.Ops[O.Left].Kind <> miLoad) then Exit;
      if O.Kind = miFlagCompute then
      begin
        if (O.Flag in SeenFlags) or not (O.Formula in [mffAdd, mffSub, mffAnd, mffOr, mffXor, mffTest, mffNeg, mffCarryAdd, mffCarrySub]) then Exit;
        Include(SeenFlags, O.Flag);
        if FirstFlag = 0 then FirstFlag := I
        else if (O.Formula <> AProgram.Ops[FirstFlag].Formula) or (O.Left <> AProgram.Ops[FirstFlag].Left) or (O.Right <> AProgram.Ops[FirstFlag].Right) then Exit;
      end;
    end;
    if (WriteCount + StoreCount = 0) and ((LoadCount <> 1) or (FirstFlag = 0) or
      not (AProgram.Ops[FirstFlag].Formula in [mffSub, mffTest])) then Exit;
  end;
  Result := True;
end;

end.
