// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.MicroEval;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Pseudo.MicroIR;

const
  MicroMemoryLimit = 1024 * 1024;

type
  TMicroFlags = set of TMicroFlag;
  TMicroEvalStatus = (meOk, meInvalidProgram, meInvalidState, meMemoryRange, meUnknownAddress, meUnknownStore, meUnknownControl, meDivideError, meUnknownDivision);
  TMicroTransfer = (mtNext, mtJump, mtBranch, mtCall, mtReturn);
  TMicroState = record
    Width: Integer;
    Registers, Known: array[0..15] of UInt64;
    Flags, KnownFlags: TMicroFlags;
    MemoryBase: UInt64;
    Memory: TBytes;
    IP: UInt64;
  end;
  TMicroMemoryEvent = record
    Write: Boolean;
    Address, Value: UInt64;
    Bits: Integer;
  end;
  TMicroTrace = record
    Count, FailedOp: Integer;
    Transfer: TMicroTransfer;
    Taken: Boolean;
    Events: array[1..MicroOpLimit] of TMicroMemoryEvent;
  end;

function TryDivideParts(Lo, Hi, Divisor: UInt64; const Bits: Integer; const Signed: Boolean; out Quotient, Remainder: UInt64): Boolean;
procedure InitMicroState(out S: TMicroState; const Width: Integer);
function EvaluateMicroIR(const P: TMicroProgram; var S: TMicroState; out Trace: TMicroTrace): TMicroEvalStatus;

implementation

uses NativeLens.Pseudo.Insn;

type
  TMicroValue = record
    Value: UInt64;
    Known: Boolean;
  end;

function BitMask(const Bits: Integer): UInt64;
begin
  if Bits >= 64 then Result := High(UInt64)
  else if Bits <= 0 then Result := 0
  else Result := (UInt64(1) shl Bits) - 1;
end;

{$IFOPT Q+}{$DEFINE MICRO_RESTORE_Q}{$ENDIF}
{$IFOPT R+}{$DEFINE MICRO_RESTORE_R}{$ENDIF}
{$Q-}{$R-}
function WrapAdd(const X, Y: UInt64): UInt64;
begin Result := X + Y; end;
function WrapSub(const X, Y: UInt64): UInt64;
begin Result := X - Y; end;
function WrapMul(const X, Y: UInt64): UInt64;
begin Result := X * Y; end;
function SignedPattern(const X: Int64): UInt64;
begin Result := UInt64(X); end;
{$IFDEF MICRO_RESTORE_Q}{$Q+}{$UNDEF MICRO_RESTORE_Q}{$ENDIF}
{$IFDEF MICRO_RESTORE_R}{$R+}{$UNDEF MICRO_RESTORE_R}{$ENDIF}

function ValueOf(const X: UInt64; const Known: Boolean = True): TMicroValue;
begin
  Result.Known := Known;
  if Known then Result.Value := X else Result.Value := 0;
end;

function ExtendSign(const X: UInt64; const Bits: Integer): UInt64;
begin
  Result := X and BitMask(Bits);
  if (Result and (UInt64(1) shl (Bits - 1))) <> 0 then Result := Result or not BitMask(Bits);
end;

function ShiftCount(const Y: UInt64; const Bits: Integer): Integer;
begin
  if Bits = 64 then Result := Integer(Y and 63) else Result := Integer(Y and 31);
end;

function ShiftValue(const K: TMicroKind; const X: UInt64; const Count, Bits: Integer): UInt64;
begin
  if Count = 0 then Exit(X);
  if Count >= Bits then
  begin
    if (K = miSar) and ((X and (UInt64(1) shl (Bits - 1))) <> 0) then Exit(BitMask(Bits));
    Exit(0);
  end;
  case K of
    miShl: Result := X shl Count;
    miShr: Result := X shr Count;
  else
    Result := X shr Count;
    if (X and (UInt64(1) shl (Bits - 1))) <> 0 then Result := Result or (BitMask(Bits) xor BitMask(Bits - Count));
  end;
  Result := Result and BitMask(Bits);
end;

function MultiplyHigh(const X, Y: UInt64; const Bits: Integer; const Signed: Boolean): UInt64;
var Lo, Hi, A, B, C, M: UInt64; I: Integer;
begin
  M := BitMask(Bits);
  Lo := 0; Hi := 0; A := X and M; B := 0;
  for I := 0 to Bits - 1 do
  begin
    if ((Y shr I) and 1) <> 0 then
    begin
      C := Ord(A > M - Lo);
      Lo := WrapAdd(Lo, A) and M;
      Hi := WrapAdd(WrapAdd(Hi, B), C) and M;
    end;
    B := ((B shl 1) or (A shr (Bits - 1))) and M;
    A := (A shl 1) and M;
  end;
  if Signed then
  begin
    if ((X shr (Bits - 1)) and 1) <> 0 then Hi := WrapSub(Hi, Y) and M;
    if ((Y shr (Bits - 1)) and 1) <> 0 then Hi := WrapSub(Hi, X) and M;
  end;
  Result := Hi;
end;

function TryDivideParts(Lo, Hi, Divisor: UInt64; const Bits: Integer; const Signed: Boolean; out Quotient, Remainder: UInt64): Boolean;
var M, SignBit, Carry: UInt64; I: Integer; Negative, DivisorNegative: Boolean;
begin
  Result := False; Quotient := 0; Remainder := 0;
  if not (Bits in [8, 16, 32, 64]) then Exit;
  M := BitMask(Bits); SignBit := UInt64(1) shl (Bits - 1);
  if ((Lo or Hi or Divisor) and not M <> 0) or (Divisor = 0) then Exit;
  Negative := Signed and ((Hi and SignBit) <> 0);
  DivisorNegative := Signed and ((Divisor and SignBit) <> 0);
  if Negative then
  begin
    Hi := (not Hi) and M;
    if Lo = 0 then Hi := WrapAdd(Hi, 1) and M;
    Lo := WrapSub(0, Lo) and M;
  end;
  if DivisorNegative then Divisor := WrapSub(0, Divisor) and M;
  if Hi >= Divisor then Exit;
  Remainder := Hi;
  for I := Bits - 1 downto 0 do
  begin
    Carry := Remainder and SignBit;
    Remainder := ((Remainder shl 1) or ((Lo shr I) and 1)) and M;
    if (Carry <> 0) or (Remainder >= Divisor) then
    begin
      Remainder := WrapSub(Remainder, Divisor) and M;
      Quotient := Quotient or (UInt64(1) shl I);
    end;
  end;
  if Signed then
  begin
    if Negative <> DivisorNegative then
    begin
      if Quotient > SignBit then begin Quotient := 0; Remainder := 0; Exit; end;
      Quotient := WrapSub(0, Quotient) and M;
    end
    else if Quotient >= SignBit then begin Quotient := 0; Remainder := 0; Exit; end;
    if Negative then Remainder := WrapSub(0, Remainder) and M;
  end;
  Result := True;
end;

function RotateCount(const K: TMicroKind; const Count: UInt64; const Bits: Integer): Integer;
begin
  Result := ShiftCount(Count, Bits);
  if K in [miRcl, miRcr] then Result := Result mod (Bits + 1)
  else Result := Result mod Bits;
end;

function RotateValue(const K: TMicroKind; const X, Y, Z: TMicroValue; const Bits: Integer; out Carry: TMicroValue): TMicroValue;
var N, I: Integer; M, A, C, NextCarry: UInt64;
begin
  Carry := ValueOf(0, False); Result := Carry;
  if not Y.Known then Exit;
  N := RotateCount(K, Y.Value, Bits);
  if N = 0 then Exit(X);
  if not X.Known or ((K in [miRcl, miRcr]) and not Z.Known) then Exit;
  M := BitMask(Bits); A := X.Value and M; C := Z.Value;
  for I := 1 to N do
  begin
    if K in [miRol, miRcl] then
    begin
      NextCarry := A shr (Bits - 1);
      if K = miRol then C := NextCarry;
      A := ((A shl 1) or C) and M;
    end
    else
    begin
      NextCarry := A and 1;
      if K = miRor then C := NextCarry;
      A := (A shr 1) or (C shl (Bits - 1));
    end;
    C := NextCarry;
  end;
  Carry := ValueOf(C); Result := ValueOf(A);
end;

function EvenParity(const X: UInt64): Boolean;
var Y: UInt64;
begin
  Y := X and 255;
  Y := Y xor (Y shr 4); Y := Y xor (Y shr 2); Y := Y xor (Y shr 1);
  Result := (Y and 1) = 0;
end;

function ComputeFlag(const O: TMicroOp; const X, Y, Z: TMicroValue): TMicroValue;
var A, B, C, R, Mask, SignBit: UInt64; N: Integer; CF, OFL: Boolean; K: TMicroKind;
begin
  Result := ValueOf(0, False);
  Mask := BitMask(O.Bits); SignBit := UInt64(1) shl (O.Bits - 1);
  A := X.Value and Mask; B := Y.Value and Mask; C := Z.Value and 1;
  case O.Formula of
    mffPopCount:
      begin
        if O.Flag = mfZero then Result := ValueOf(Ord(A = 0), X.Known) else Result := ValueOf(0);
        Exit;
      end;
    mffLeadingZeros, mffTrailingZeros:
      begin
        if O.Flag = mfCarry then Result := ValueOf(Ord(A = 0), X.Known)
        else if O.Flag = mfZero then
        begin
          if O.Formula = mffLeadingZeros then Result := ValueOf(Ord((A and SignBit) <> 0), X.Known)
          else Result := ValueOf(A and 1, X.Known);
        end;
        Exit;
      end;
    mffScan:
      begin if O.Flag = mfZero then Result := ValueOf(Ord(A = 0), X.Known); Exit; end;
    mffBit:
      begin
        if O.Flag = mfCarry then Result := ValueOf((A shr (B and UInt64(O.Bits - 1))) and 1, X.Known and Y.Known);
        Exit;
      end;
    mffShl, mffShr, mffSar:
      begin
        if not Y.Known then Exit;
        N := ShiftCount(Y.Value, O.Bits);
        if N = 0 then Exit(Z);
        if not X.Known then Exit;
        if O.Formula = mffShl then K := miShl else if O.Formula = mffShr then K := miShr else K := miSar;
        R := ShiftValue(K, A, N, O.Bits);
        case O.Flag of
          mfZero: Result := ValueOf(Ord(R = 0));
          mfSign: Result := ValueOf(Ord((R and SignBit) <> 0));
          mfParity: Result := ValueOf(Ord(EvenParity(R)));
          mfCarry:
            if N < O.Bits then
            begin
              if K = miShl then Result := ValueOf((A shr (O.Bits - N)) and 1)
              else Result := ValueOf((A shr (N - 1)) and 1);
            end
            else if K = miSar then Result := ValueOf(Ord((A and SignBit) <> 0));
          mfOverflow:
            if N = 1 then
            begin
              if K = miShl then Result := ValueOf(Ord(((R xor A) and SignBit) <> 0))
              else if K = miShr then Result := ValueOf(Ord((A and SignBit) <> 0))
              else Result := ValueOf(0);
            end;
        end;
        Exit;
      end;
  end;
  if (O.Formula in [mffAnd, mffOr, mffXor, mffTest]) and (O.Flag in [mfCarry, mfOverflow]) then Exit(ValueOf(0));
  if not X.Known or not Y.Known or ((O.Formula in [mffCarryAdd, mffCarrySub]) and not Z.Known) then Exit;
  CF := False; OFL := False;
  case O.Formula of
    mffAdd, mffCarryAdd:
      begin
        if O.Formula = mffAdd then C := 0;
        R := WrapAdd(WrapAdd(A, B), C) and Mask;
        CF := (B > Mask - A) or ((C <> 0) and (B = Mask - A));
        OFL := ((not (A xor B) and (A xor R)) and SignBit) <> 0;
      end;
    mffSub, mffCarrySub:
      begin
        if O.Formula = mffSub then C := 0;
        R := WrapSub(WrapSub(A, B), C) and Mask;
        CF := (A < B) or ((A = B) and (C <> 0));
        OFL := (((A xor B) and (A xor R)) and SignBit) <> 0;
      end;
    mffNeg:
      begin R := WrapSub(0, A) and Mask; CF := A <> 0; OFL := A = SignBit; end;
    mffAnd, mffTest: R := A and B;
    mffOr: R := A or B;
    mffXor: R := A xor B;
  else Exit;
  end;
  case O.Flag of
    mfCarry: Result := ValueOf(Ord(CF));
    mfOverflow: Result := ValueOf(Ord(OFL));
    mfZero: Result := ValueOf(Ord(R = 0));
    mfSign: Result := ValueOf(Ord((R and SignBit) <> 0));
    mfParity: Result := ValueOf(Ord(EvenParity(R)));
  end;
end;

procedure InitMicroState(out S: TMicroState; const Width: Integer);
var I: Integer;
begin
  S := Default(TMicroState);
  S.Width := Width;
  if not (Width in [32, 64]) then Exit;
  for I := 0 to Width div 4 - 1 do S.Known[I] := BitMask(Width);
  S.KnownFlags := [Low(TMicroFlag)..High(TMicroFlag)];
end;

function EvaluateMicroIR(const P: TMicroProgram; var S: TMicroState; out Trace: TMicroTrace): TMicroEvalStatus;
var
  Next: TMicroState;
  T: TMicroTrace;
  V: array[0..MicroOpLimit] of TMicroValue;
  O, Rotation: TMicroOp;
  X, Y, Z, R, Carry, Rotated: TMicroValue;
  I, J, N, Offset, Count: Integer;
  M, W, A, B, Quotient, Remainder: UInt64;
  Dirty, K: Boolean;

  function AddressValue(const D: TMicroAddress): TMicroValue;
  var Base, Index, AMask: UInt64;
  begin
    AMask := BitMask(D.Bits); Base := 0; Index := 0;
    if D.Base = RegRip then Base := P.Address + UInt64(P.Size)
    else if D.Base >= 0 then
    begin
      if (S.Known[D.Base] and AMask) <> AMask then Exit(ValueOf(0, False));
      Base := S.Registers[D.Base];
    end;
    if D.Index >= 0 then
    begin
      if (S.Known[D.Index] and AMask) <> AMask then Exit(ValueOf(0, False));
      Index := WrapMul(S.Registers[D.Index], UInt64(D.Scale));
    end;
    Result := ValueOf(WrapAdd(WrapAdd(Base, Index), SignedPattern(D.Disp)) and AMask);
  end;

  function Fail(const Status: TMicroEvalStatus): TMicroEvalStatus;
  begin
    Trace := Default(TMicroTrace); Trace.FailedOp := I;
    Result := Status;
  end;

  function MemoryOffset(const Address: UInt64; const Bytes: Integer; out Pos: Integer): Boolean;
  var Delta: UInt64;
  begin
    Result := False; Pos := 0;
    if (Address > W - UInt64(Bytes - 1)) or (Address < S.MemoryBase) or (Bytes > Length(S.Memory)) then Exit;
    Delta := Address - S.MemoryBase;
    if Delta > UInt64(Length(S.Memory) - Bytes) then Exit;
    Pos := Integer(Delta); Result := True;
  end;

  procedure Event(const IsWrite: Boolean; const Address, Data: UInt64);
  begin
    Inc(T.Count);
    T.Events[T.Count].Write := IsWrite;
    T.Events[T.Count].Address := Address;
    T.Events[T.Count].Value := Data;
    T.Events[T.Count].Bits := O.Bits;
  end;

  procedure SetFlag(const Flag: TMicroFlag; const Data: TMicroValue);
  begin
    if Data.Known then Include(Next.KnownFlags, Flag) else Exclude(Next.KnownFlags, Flag);
    if Data.Known and (Data.Value <> 0) then Include(Next.Flags, Flag) else Exclude(Next.Flags, Flag);
  end;

begin
  Trace := Default(TMicroTrace); I := 0;
  if not ValidateMicroIR(P) then Exit(meInvalidProgram);
  W := BitMask(P.Width);
  if (S.Width <> P.Width) or (S.IP <> P.Address) or (S.IP > W) or (S.MemoryBase > W) or (Length(S.Memory) > MicroMemoryLimit) or
    ((Length(S.Memory) > 0) and (UInt64(Length(S.Memory) - 1) > W - S.MemoryBase)) then Exit(meInvalidState);
  for I := 0 to P.Width div 4 - 1 do
    if ((S.Registers[I] or S.Known[I]) and not W) <> 0 then Exit(meInvalidState);
  Next := S; T := Default(TMicroTrace); FillChar(V, SizeOf(V), 0); V[0] := ValueOf(0); Dirty := False;
  Next.IP := (P.Address + UInt64(P.Size)) and W;
  for I := 1 to P.Count do
  begin
    O := P.Ops[I]; M := BitMask(O.Bits); X := V[O.Left]; Y := V[O.Right]; Z := V[O.Third];
    A := X.Value; B := Y.Value; R := ValueOf(0, False); K := X.Known and Y.Known and Z.Known;
    case O.Kind of
      miReadReg:
        R := ValueOf((S.Registers[O.Reg] shr O.Offset) and M, ((S.Known[O.Reg] shr O.Offset) and M) = M);
      miReadFlag: R := ValueOf(Ord(O.Flag in S.Flags), O.Flag in S.KnownFlags);
      miLiteral, miConst: R := ValueOf(O.Value and M);
      miZero: R := ValueOf(0);
      miAdd: R := ValueOf(WrapAdd(A, B) and M, K);
      miSub: R := ValueOf(WrapSub(A, B) and M, K);
      miMul: R := ValueOf(WrapMul(A, B) and M, K);
      miMulHigh, miSignedMulHigh: R := ValueOf(MultiplyHigh(A, B, O.Bits, O.Kind = miSignedMulHigh), K);
      miMulFlag:
        begin
          if X.Known and Y.Known then
          begin
            if O.Value = 0 then R := ValueOf(Ord(B <> 0))
            else if (A shr (O.Bits - 1)) = 0 then R := ValueOf(Ord(B <> 0)) else R := ValueOf(Ord(B <> M));
          end;
          SetFlag(O.Flag, R);
        end;
      miDiv, miRem, miSignedDiv, miSignedRem:
        begin
          if Z.Known and (Z.Value = 0) then Exit(Fail(meDivideError));
          if not K then Exit(Fail(meUnknownDivision));
          if not TryDivideParts(A, B, Z.Value, O.Bits, O.Kind in [miSignedDiv, miSignedRem], Quotient, Remainder) then Exit(Fail(meDivideError));
          if O.Kind in [miDiv, miSignedDiv] then R := ValueOf(Quotient) else R := ValueOf(Remainder);
        end;
      miRol, miRor, miRcl, miRcr: R := RotateValue(O.Kind, X, Y, Z, O.Bits, Carry);
      miRotateFlags:
        begin
          Rotation := P.Ops[O.Left];
          Y := V[Rotation.Right]; Z := V[Rotation.Third];
          if not Y.Known then
          begin
            SetFlag(mfCarry, R); SetFlag(mfOverflow, R);
          end
          else
          begin
            Count := ShiftCount(Y.Value, Rotation.Bits);
            N := RotateCount(Rotation.Kind, Y.Value, Rotation.Bits);
            if (Count <> 0) and ((N <> 0) or not (Rotation.Kind in [miRcl, miRcr])) then
            begin
              Rotated := RotateValue(Rotation.Kind, V[Rotation.Left], Y, Z, Rotation.Bits, Carry);
              if (N = 0) and Rotated.Known then
              begin
                if Rotation.Kind = miRol then Carry := ValueOf(Rotated.Value and 1)
                else Carry := ValueOf(Rotated.Value shr (Rotation.Bits - 1));
              end;
              SetFlag(mfCarry, Carry);
              if (Count = 1) and Rotated.Known and Carry.Known then
              begin
                B := Rotated.Value shr (Rotation.Bits - 1);
                if Rotation.Kind in [miRol, miRcl] then R := ValueOf(B xor Carry.Value)
                else R := ValueOf(B xor ((Rotated.Value shr (Rotation.Bits - 2)) and 1));
              end;
              SetFlag(mfOverflow, R);
            end
            else if Count <> 0 then SetFlag(mfOverflow, R);
          end;
        end;
      miAnd: R := ValueOf(A and B, K);
      miOr: R := ValueOf(A or B, K);
      miXor: R := ValueOf(A xor B, K);
      miNeg: R := ValueOf(WrapSub(0, A) and M, X.Known);
      miNot: R := ValueOf((not A) and M, X.Known);
      miCarryAdd: R := ValueOf(WrapAdd(WrapAdd(A, B), Z.Value) and M, K);
      miCarrySub: R := ValueOf(WrapSub(WrapSub(A, B), Z.Value) and M, K);
      miShl, miShr, miSar: R := ValueOf(ShiftValue(O.Kind, A, ShiftCount(B, O.Bits), O.Bits), K);
      miSignExtend: R := ValueOf(ExtendSign(A, P.Ops[O.Left].Bits) and M, X.Known);
      miZeroExtend: R := X;
      miBitSet, miBitReset, miBitFlip:
        begin
          B := UInt64(1) shl (B and UInt64(O.Bits - 1));
          if O.Kind = miBitSet then A := A or B else if O.Kind = miBitReset then A := A and not B else A := A xor B;
          R := ValueOf(A, K);
        end;
      miPopCount, miLeadingZeros, miTrailingZeros, miBitScanForward, miBitScanReverse:
        begin
          Count := 0;
          case O.Kind of
            miPopCount: for J := 0 to O.Bits - 1 do Inc(Count, Integer((A shr J) and 1));
            miLeadingZeros, miBitScanReverse:
              begin
                J := O.Bits - 1;
                while (J >= 0) and (((A shr J) and 1) = 0) do begin Inc(Count); Dec(J); end;
                if (O.Kind = miBitScanReverse) and (J >= 0) then Count := J;
              end;
          else
            while (Count < O.Bits) and (((A shr Count) and 1) = 0) do Inc(Count);
          end;
          R := ValueOf(UInt64(Count), X.Known and ((A <> 0) or not (O.Kind in [miBitScanForward, miBitScanReverse])));
        end;
      miByteSwap:
        begin
          B := 0;
          for J := 0 to O.Bits div 8 - 1 do B := (B shl 8) or ((A shr (J * 8)) and 255);
          R := ValueOf(B, X.Known);
        end;
      miCondition:
        begin
          case O.Condition of
            mcEqual, mcBelow, mcSign, mcOverflow, mcParity: K := A <> 0;
            mcNotEqual, mcAboveEqual, mcNotSign, mcNotOverflow, mcNotParity: K := A = 0;
            mcBelowEqual: K := (A or B) <> 0;
            mcAbove: K := (A or B) = 0;
            mcLess: K := A <> B;
            mcGreaterEqual: K := A = B;
            mcLessEqual: K := (A <> B) or (Z.Value <> 0);
          else K := (A = B) and (Z.Value = 0);
          end;
          R := ValueOf(Ord(K), X.Known and Y.Known and Z.Known);
        end;
      miSelect:
        if X.Known then begin if A <> 0 then R := Z else R := Y; end
        else if Y.Known and Z.Known and (B = Z.Value) then R := Y;
      miWriteReg:
        begin
          if O.WriteMode = mwPreserve then
          begin
            M := M shl O.Offset;
            Next.Registers[O.Reg] := (Next.Registers[O.Reg] and not M) or ((A shl O.Offset) and M);
            Next.Known[O.Reg] := Next.Known[O.Reg] and not M;
            if X.Known then Next.Known[O.Reg] := Next.Known[O.Reg] or M;
          end
          else
          begin
            Next.Registers[O.Reg] := A and M;
            if X.Known then Next.Known[O.Reg] := W
            else if P.Ops[O.Left].Kind in [miBitScanForward, miBitScanReverse] then Next.Known[O.Reg] := 0
            else Next.Known[O.Reg] := W xor M;
          end;
        end;
      miObserve: ;
      miFlagConst: SetFlag(O.Flag, ValueOf(O.Value));
      miFlagInvert: SetFlag(O.Flag, ValueOf(A xor 1, X.Known));
      miFlagUnknown: SetFlag(O.Flag, R);
      miFlagCompute: SetFlag(O.Flag, ComputeFlag(O, X, Y, Z));
      miAddress, miEffectiveAddress:
        begin R := AddressValue(O.Address); R.Value := R.Value and M; end;
      miLoad, miStore:
        begin
          if not X.Known then Exit(Fail(meUnknownAddress));
          N := O.Bits div 8;
          if not MemoryOffset(A, N, Offset) then Exit(Fail(meMemoryRange));
          if O.Kind = miLoad then
          begin
            B := 0;
            for J := 0 to N - 1 do B := B or (UInt64(Next.Memory[Offset + J]) shl (8 * J));
            R := ValueOf(B); Event(False, A, B);
          end
          else
          begin
            if not Y.Known then Exit(Fail(meUnknownStore));
            if not Dirty then begin Next.Memory := Copy(S.Memory, 0, Length(S.Memory)); Dirty := True; end;
            for J := 0 to N - 1 do Next.Memory[Offset + J] := Byte((B shr (8 * J)) and 255);
            Event(True, A, B and M);
          end;
        end;
      miStackAdjust:
        begin
          if (S.Known[O.Reg] and W) <> W then Exit(Fail(meUnknownAddress));
          Next.Registers[RegEsp] := WrapAdd(S.Registers[O.Reg], O.Value) and W;
          Next.Known[RegEsp] := W;
        end;
      miJump, miBranch, miCall, miReturn, miIndirectJump:
        begin
          if (O.Left <> 0) and not X.Known then Exit(Fail(meUnknownControl));
          T.Taken := (O.Kind <> miBranch) or (A <> 0);
          case O.Kind of
            miBranch: T.Transfer := mtBranch;
            miCall: T.Transfer := mtCall;
            miReturn: T.Transfer := mtReturn;
          else T.Transfer := mtJump;
          end;
          if T.Taken then
          begin
            if (O.Kind in [miReturn, miIndirectJump]) or ((O.Kind = miCall) and (O.Left <> 0)) then Next.IP := A and W
            else Next.IP := O.Value and W;
          end;
        end;
    end;
    V[I] := R;
  end;
  S := Next; Trace := T; Result := meOk;
end;

end.
