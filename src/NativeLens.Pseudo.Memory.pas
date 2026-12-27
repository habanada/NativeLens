// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Memory;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Cfg;

const
  StackWindow = 4096;
  StackByteLimit = 256;

type
  TMemoryRegion = (mrUnknown, mrStackLocal, mrStackIncoming, mrStaticAddress);
  TMemoryTypeEvidence = (meRead, meWrite, meSignedExtension, meZeroExtension, meImplicit);
  TMemoryTypeEvidenceSet = set of TMemoryTypeEvidence;
  TMemoryAccess = record
    Region: TMemoryRegion;
    Offset: Int64;
    Address: UInt64;
    Bits: Integer;
    Evidence: TMemoryTypeEvidenceSet;
  end;
  TMemoryAlternatives = TArray<TMemoryAccess>;
  TMemoryEdgeAccess = record
    Pred: Integer;
    Access: TMemoryAccess;
  end;
  TMemoryEdgeAccesses = TArray<TMemoryEdgeAccess>;
  TMemoryAlias = (maUnknown, maDisjoint, maOverlap, maExact);
  TMemoryObject = record
    Access: TMemoryAccess;
    ExactReads, ExactWrites, OverlappingAccesses: Integer;
    Evidence: TMemoryTypeEvidenceSet;
  end;
  TMemoryArrayEvidence = record
    Offset, ElementBits, AccessedElements: Integer;
    Evidence: TMemoryTypeEvidenceSet;
  end;
  TStackCoordinate = array[0..15] of Integer;
  TStackMemoryLayout = class
  private
    FCfg: TCfg;
    FWidth: Integer;
    FBefore, FAfter: TArray<TStackCoordinate>;
    FByteMap: array[1..StackWindow] of Integer;
    FOffsets: TArray<Integer>;
    FAccess: TArray<TMemoryAccess>;
    FAlternatives: TArray<TMemoryAlternatives>;
    FEdgeAccesses: TArray<TMemoryEdgeAccesses>;
    FMaskedIndex: TArray<Integer>;
    FAggregates: TArray<TMemoryArrayEvidence>;
    FAggregateSlots, FAggregateOwners: TArray<Integer>;
    FAggregateBase: Integer;
    FReady, FCompleteEvidence, FUniformSlots: Boolean;
    FSlotBase: Integer;
    procedure BuildAggregate;
    procedure Build;
    procedure Transfer(const AInsn: TAsmInsn; var ACoord: TStackCoordinate);
    function StackOffset(const AOp: TOperand; const ACoord: TStackCoordinate; out AOffset: Integer): Boolean;
    function Classify(const AInsn: TAsmInsn; const ACoord: TStackCoordinate): TMemoryAccess;
    function ExactStorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
  public
    constructor Create(const ACfg: TCfg);
    class function Candidate(const ACfg: TCfg): Boolean; static;
    function AccessAt(const AInsn: Integer): TMemoryAccess;
    function AlternativesAt(const AInsn: Integer): TMemoryAlternatives;
    function EdgeAccessesAt(const AInsn: Integer): TMemoryEdgeAccesses;
    function MaskedIndexAt(const AInsn: Integer): Integer;
    function ObjectAt(const AInsn: Integer): TMemoryObject;
    function ArrayEvidence(const AInsn: Integer; out AArray: TMemoryArrayEvidence): Boolean;
    function AggregateSlot(const AInsn: Integer; out AArray: TMemoryArrayEvidence; out ADisp, AElement: Integer): Boolean;
    class function AliasOf(const A, B: TMemoryAccess): TMemoryAlias; static;
    class function Win64StackSlot(const A: TMemoryAccess): Integer; static;
    function ByteIndex(const AOffset: Integer): Integer;
    function ByteOffset(const AIndex: Integer): Integer;
    function ByteCount: Integer;
    function LiveAfter(const AInsn, AOffset: Integer): Boolean;
    function PreservesMemory(const AInsn: Integer): Boolean;
    function StorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
    function SlotDisplacement(const AInsn, ABits: Integer; out ADisp: Integer): Boolean;
    property CompleteEvidence: Boolean read FCompleteEvidence;
    property Ready: Boolean read FReady;
  end;

implementation

const
  CoordUnknown = MaxInt;
  CoordPending = MaxInt - 1;
  CoordScalarBase = 2 * StackWindow + 1;

function FilledCoord(const AValue: Integer): TStackCoordinate;
var R: Integer;
begin
  for R := 0 to High(Result) do Result[R] := AValue;
end;

function ScalarCoordinate(const AValue: Int64; const ABits, AWidth: Integer): Integer;
var V: Int64;
begin
  Result := CoordUnknown;
  V := AValue;
  if ABits = 32 then
  begin
    V := V and $FFFFFFFF;
    if (AWidth = 32) and (V > High(Integer)) then V := V - $100000000;
  end;
  if (V >= -StackWindow) and (V <= StackWindow) then Result := CoordScalarBase + Integer(V);
end;

function CoordinateScalar(const ACoord: Integer; out AValue: Int64): Boolean;
begin
  Result := (ACoord >= CoordScalarBase - StackWindow) and (ACoord <= CoordScalarBase + StackWindow);
  AValue := 0;
  if Result then AValue := ACoord - CoordScalarBase;
end;

function SignExtendCoordinate32(const ACoord: Integer): Integer;
var V: Int64;
begin
  Result := CoordUnknown;
  if not CoordinateScalar(ACoord, V) then Exit;
  V := V and $FFFFFFFF;
  if V > High(Integer) then V := V - $100000000;
  Result := ScalarCoordinate(V, 64, 64);
end;

function AddCoordinate(const ABase: Integer; const ADisp: Int64): Integer;
begin
  Result := CoordUnknown;
  if (ABase < -StackWindow) or (ABase > 0) or (ADisp < -StackWindow) or (ADisp > StackWindow) then Exit;
  if (ABase + ADisp >= -StackWindow) and (ABase + ADisp <= 0) then Result := Integer(ABase + ADisp);
end;

function JoinCoordinate(const A, B: Integer): Integer;
begin
  if A = CoordPending then Exit(B);
  if B = CoordPending then Exit(A);
  if A = B then Exit(A);
  Result := CoordUnknown;
end;

function DisjointIncoming(const A: TMemoryAccess; const AWidth: Integer): Boolean;
begin
  Result := (A.Region = mrStackIncoming) and (A.Bits in [8, 16, 32, 64]) and (A.Evidence <> []) and
    (A.Offset >= AWidth div 8) and (A.Offset <= StackWindow - A.Bits div 8);
end;

function MoveMnemonic(const M: string): Boolean;
begin
  Result := (M = 'mov') or (M = 'movzx') or (M = 'movsx') or (M = 'movsxd');
end;

function MemoryArithmetic(const M: string): Boolean;
begin
  Result := (M = 'add') or (M = 'sub') or (M = 'and') or (M = 'or') or (M = 'xor') or (M = 'adc') or (M = 'sbb') or
    (M = 'inc') or (M = 'dec') or (M = 'neg') or (M = 'not');
end;

function IntegerMemoryRead(const N: TAsmInsn; out AIndex, ABits: Integer): Boolean;
var
  M: string;
  D, S: TOperand;
begin
  Result := False;
  AIndex := -1;
  ABits := 0;
  M := N.Mnemonic;
  D := N.Ops[0]; S := N.Ops[1];
  if ((M = 'cmp') or (M = 'test')) and (N.OpCount = 2) and (D.Kind = okMem) and (S.Kind in [okReg, okImm]) then
  begin
    AIndex := 0;
    ABits := D.MemBits;
    if S.Kind = okReg then
    begin
      if ABits = 0 then ABits := S.Bits;
      if ABits <> S.Bits then Exit;
    end
    else if (ABits = 64) and ((S.Imm < Low(Integer)) or (S.Imm > High(Integer))) then Exit;
  end
  else if (D.Kind = okReg) and (S.Kind = okMem) and
    (((N.OpCount = 2) and ((M = 'add') or (M = 'sub') or (M = 'and') or (M = 'or') or (M = 'xor') or
      (M = 'adc') or (M = 'sbb') or (M = 'cmp') or (M = 'test') or (M = 'imul') or (M = 'popcnt') or
      (M = 'lzcnt') or (M = 'tzcnt') or (M = 'bsf') or (M = 'bsr') or ((Copy(M, 1, 4) = 'cmov') and (CondOf(M) <> '')))) or
      ((N.OpCount = 3) and (M = 'imul') and (N.Ops[2].Kind = okImm))) then
  begin
    AIndex := 1;
    ABits := D.Bits;
    if (S.MemBits <> 0) and (S.MemBits <> ABits) then Exit;
    if (ABits = 8) and ((M = 'imul') or (M = 'popcnt') or (M = 'lzcnt') or (M = 'tzcnt') or (M = 'bsf') or (M = 'bsr') or (Copy(M, 1, 4) = 'cmov')) then Exit;
    if (N.OpCount = 3) and (ABits = 64) and ((N.Ops[2].Imm < Low(Integer)) or (N.Ops[2].Imm > High(Integer))) then Exit;
  end
  else Exit;
  Result := ABits in [8, 16, 32, 64];
end;

function SimpleMnemonic(const M: string): Boolean;
begin
  Result := MoveMnemonic(M) or (M = 'movabs') or (M = 'lea') or (M = 'nop') or (M = 'cmp') or (M = 'test') or
    (M = 'add') or (M = 'sub') or (M = 'adc') or (M = 'sbb') or (M = 'and') or (M = 'or') or (M = 'xor') or
    (M = 'inc') or (M = 'dec') or (M = 'neg') or (M = 'not') or (M = 'shl') or (M = 'sal') or (M = 'shr') or (M = 'sar') or
    (M = 'rol') or (M = 'ror') or (M = 'rcl') or (M = 'rcr') or (M = 'shld') or (M = 'shrd') or
    (M = 'imul') or (M = 'mul') or (M = 'div') or (M = 'idiv') or (M = 'xchg') or (M = 'bswap') or
    (M = 'bsf') or (M = 'bsr') or (M = 'popcnt') or (M = 'lzcnt') or (M = 'tzcnt') or
    (M = 'bt') or (M = 'bts') or (M = 'btr') or (M = 'btc') or (M = 'clc') or (M = 'stc') or (M = 'cmc') or
    (M = 'cld') or (M = 'std') or (M = 'cdqe') or (M = 'cwde') or (M = 'cbw') or (M = 'cwd') or (M = 'cdq') or (M = 'cqo') or
    (M = 'lahf') or (M = 'sahf') or (M = 'endbr32') or (M = 'endbr64') or
    (M = 'ret') or (M = 'retn') or (M = 'jmp') or IsCondJump(M) or
    ((CondOf(M) <> '') and ((Copy(M, 1, 3) = 'set') or (Copy(M, 1, 4) = 'cmov')));
end;

class function TStackMemoryLayout.Candidate(const ACfg: TCfg): Boolean;
var
  I, LIndex, LBits: Integer;
  LRead, LWrite, LStack: Boolean;
  N: TAsmInsn;
begin
  Result := False;
  LRead := False;
  LWrite := False;
  LStack := False;
  if ACfg = nil then Exit;
  for I := 0 to High(ACfg.Insns) do
  begin
    N := ACfg.Insns[I];
    if N.Prefix <> '' then Continue;
    if (N.Mnemonic = 'push') and (N.OpCount = 1) and (N.Ops[0].Kind in [okReg, okImm]) then
    begin LStack := True; LWrite := True; end;
    if ((N.Mnemonic = 'pop') and (N.OpCount = 1) and (N.Ops[0].Kind = okReg)) or (N.Mnemonic = 'leave') then
    begin LStack := True; LRead := True; end;
    if (N.OpCount > 0) and (N.Ops[0].Kind = okMem) and MemoryArithmetic(N.Mnemonic) then
    begin
      if N.Ops[0].Base in [RegEsp, RegEbp] then LStack := True;
      LRead := True; LWrite := True;
    end;
    if N.OpCount = 2 then
    begin
      if ((N.Ops[0].Kind = okMem) and (N.Ops[0].Base in [RegEsp, RegEbp])) or
        ((N.Ops[1].Kind = okMem) and (N.Ops[1].Base in [RegEsp, RegEbp])) or
        ((N.Ops[1].Kind = okReg) and (N.Ops[1].Reg in [RegEsp, RegEbp])) then LStack := True;
      if MoveMnemonic(N.Mnemonic) and (N.Ops[1].Kind = okMem) then LRead := True;
      if (N.Mnemonic = 'mov') and (N.Ops[0].Kind = okMem) then LWrite := True;
    end;
    if IntegerMemoryRead(N, LIndex, LBits) then
    begin
      LRead := True;
      if N.Ops[LIndex].Base in [RegEsp, RegEbp] then LStack := True;
    end;
    if LStack and LRead and LWrite then Exit(True);
  end;
end;

constructor TStackMemoryLayout.Create(const ACfg: TCfg);
begin
  inherited Create;
  FCfg := ACfg;
  if FCfg = nil then Exit;
  FWidth := 32 + 32 * Ord(FCfg.Is64);
  if Length(FCfg.Insns) > 50000 then Exit;
  Build;
end;

function TStackMemoryLayout.StackOffset(const AOp: TOperand; const ACoord: TStackCoordinate; out AOffset: Integer): Boolean;
var
  LText, LTerm: string;
  LOpen, LClose, P, Q, LStar, LReg, LBits, LScale, LBase, LIndex, LIndexScale, LCount, LCoord: Integer;
  LHigh, LNegative, LHaveDisp, LHaveStack: Boolean;
  LValue, LDisp, LTotal: Int64;
begin
  Result := False;
  AOffset := 0;
  if (AOp.Kind <> okMem) or (AOp.Seg <> '') or (AOp.Base = RegRip) then Exit;
  LText := LowerCase(StringReplace(AOp.Text, ' ', '', [rfReplaceAll]));
  LOpen := Pos('[', LText);
  LClose := Pos(']', LText);
  if (LOpen = 0) or (LClose <> Length(LText)) or (LClose <= LOpen) then Exit;
  LText := Copy(LText, LOpen + 1, LClose - LOpen - 1);
  LBase := -1; LIndex := -1; LIndexScale := 1; LCount := 0;
  LDisp := 0; LTotal := 0;
  LHaveDisp := False; LHaveStack := False;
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
      if not TryStrToInt(Copy(LTerm, LStar + 1, MaxInt), LScale) or not (LScale in [1, 2, 4, 8]) then Exit;
      LTerm := Copy(LTerm, 1, LStar - 1);
    end;
    if RegFromName(LTerm, LReg, LBits, LHigh) then
    begin
      if LNegative or LHigh or (LBits <> FWidth) or (LReg < 0) or (LReg >= 8 + 8 * Ord(FCfg.Is64)) or (LCount = 2) then Exit;
      Inc(LCount);
      if (LStar = 0) and (LBase < 0) then LBase := LReg
      else
      begin
        if LIndex >= 0 then Exit;
        LIndex := LReg; LIndexScale := LScale;
      end;
      LCoord := ACoord[LReg];
      if (LCoord >= -StackWindow) and (LCoord <= 0) then
      begin
        if LHaveStack or (LScale <> 1) then Exit;
        LHaveStack := True;
        Inc(LTotal, LCoord);
      end
      else
      begin
        if not CoordinateScalar(LCoord, LValue) then Exit;
        Inc(LTotal, LValue * LScale);
      end;
    end
    else
    begin
      if (LStar > 0) or LHaveDisp then Exit;
      LTerm := StringReplace(LTerm, '0x', '$', []);
      if not TryStrToInt64(LTerm, LValue) or (LValue < 0) or (LValue > StackWindow) then Exit;
      if LNegative then LValue := -LValue;
      LDisp := LValue;
      LHaveDisp := True;
    end;
    P := Q;
  end;
  if not LHaveStack or (LBase <> AOp.Base) or (LIndex <> AOp.Index) or (LIndexScale <> AOp.Scale) or (LDisp <> AOp.Disp) then Exit;
  AOffset := Integer(LTotal + LDisp);
  Result := True;
end;

procedure TStackMemoryLayout.Transfer(const AInsn: TAsmInsn; var ACoord: TStackCoordinate);
var
  M: string;
  D, S: TOperand;
  LCoord, I: Integer;
  A, B: Int64;
  LScalar, LSource: Boolean;
begin
  M := AInsn.Mnemonic;
  D := AInsn.Ops[0];
  S := AInsn.Ops[1];
  if AInsn.Prefix <> '' then begin ACoord := FilledCoord(CoordUnknown); Exit; end;
  if (M = 'push') or (M = 'pop') then
  begin
    if (AInsn.OpCount <> 1) or ((D.Kind = okReg) and (D.Bits <> FWidth)) or
      ((D.Kind = okMem) and (D.MemBits <> FWidth)) or not (D.Kind in [okReg, okMem, okImm]) then
    begin ACoord := FilledCoord(CoordUnknown); Exit; end;
    if M = 'push' then ACoord[RegEsp] := AddCoordinate(ACoord[RegEsp], -(FWidth div 8))
    else
    begin
      ACoord[RegEsp] := AddCoordinate(ACoord[RegEsp], FWidth div 8);
      if D.Kind = okReg then
      begin
        if (D.Reg >= 0) and (D.Reg <= High(ACoord)) then ACoord[D.Reg] := CoordUnknown;
      end;
    end;
    Exit;
  end;
  if (M = 'leave') and (AInsn.OpCount = 0) then
  begin
    ACoord[RegEsp] := AddCoordinate(ACoord[RegEbp], FWidth div 8);
    ACoord[RegEbp] := CoordUnknown;
    Exit;
  end;
  if not SimpleMnemonic(M) then begin ACoord := FilledCoord(CoordUnknown); Exit; end;
  if (M = 'cmp') or (M = 'test') or (M = 'bt') or (M = 'jmp') or IsCondJump(M) then Exit;
  if (M = 'mul') or (M = 'div') or (M = 'idiv') or ((M = 'imul') and (AInsn.OpCount = 1)) then
  begin
    ACoord[RegEax] := CoordUnknown;
    ACoord[RegEdx] := CoordUnknown;
    Exit;
  end;
  if (M = 'cdqe') and (FWidth = 64) and (AInsn.OpCount = 0) then
  begin
    ACoord[RegEax] := SignExtendCoordinate32(ACoord[RegEax]);
    Exit;
  end;
  if (M = 'cdqe') or (M = 'cwde') or (M = 'cbw') or (M = 'lahf') then ACoord[RegEax] := CoordUnknown;
  if (M = 'cwd') or (M = 'cdq') or (M = 'cqo') then ACoord[RegEdx] := CoordUnknown;
  if (M = 'xchg') and (AInsn.OpCount = 2) and (D.Kind = okReg) and (S.Kind = okReg) and (D.Bits = FWidth) and (S.Bits = FWidth) and
    (D.Reg >= 0) and (D.Reg < 8 + 8 * Ord(FCfg.Is64)) and (S.Reg >= 0) and (S.Reg < 8 + 8 * Ord(FCfg.Is64)) then
  begin
    LCoord := ACoord[D.Reg];
    ACoord[D.Reg] := ACoord[S.Reg];
    ACoord[S.Reg] := LCoord;
    Exit;
  end;
  if (AInsn.OpCount > 0) and (D.Kind = okReg) and (D.Reg >= 0) and (D.Reg < 8 + 8 * Ord(FCfg.Is64)) then
  begin
    LCoord := CoordUnknown;
    if (D.Bits in [32, 64]) and (D.Bits <= FWidth) then
    begin
      LScalar := CoordinateScalar(ACoord[D.Reg], A);
      LSource := False;
      B := 0;
      if AInsn.OpCount = 2 then
      begin
        if (M = 'movsxd') and (FWidth = 64) and (D.Bits = 64) and (S.Kind = okReg) and (S.Bits = 32) and (S.Reg >= 0) and (S.Reg < 16) then
          LCoord := SignExtendCoordinate32(ACoord[S.Reg])
        else if (S.Kind = okReg) and (S.Bits = D.Bits) and (S.Reg >= 0) and (S.Reg < 8 + 8 * Ord(FCfg.Is64)) then
        begin
          LSource := CoordinateScalar(ACoord[S.Reg], B);
          if M = 'mov' then
          begin
            if D.Bits = FWidth then LCoord := ACoord[S.Reg]
            else if LSource then LCoord := ScalarCoordinate(B, D.Bits, FWidth);
          end;
          if ((M = 'xor') or (M = 'sub')) and (D.Reg = S.Reg) then
          begin
            ACoord[D.Reg] := ScalarCoordinate(0, D.Bits, FWidth);
            Exit;
          end;
        end
        else if S.Kind = okImm then
        begin
          B := S.Imm;
          LSource := (B >= -StackWindow) and (B <= StackWindow);
          if (M = 'mov') or (M = 'movabs') then
            if (D.Bits = 64) or ((B >= Low(Integer)) and (B <= High(Cardinal))) then LCoord := ScalarCoordinate(B, D.Bits, FWidth);
        end;
        if (M = 'lea') and (D.Bits = FWidth) and StackOffset(S, ACoord, I) then LCoord := AddCoordinate(0, I)
        else if ((M = 'add') or (M = 'sub')) and LSource then
        begin
          if M = 'sub' then B := -B;
          if LScalar then LCoord := ScalarCoordinate(A + B, D.Bits, FWidth)
          else if D.Bits = FWidth then LCoord := AddCoordinate(ACoord[D.Reg], B);
        end
        else if ((M = 'shl') or (M = 'sal')) and LScalar and (S.Kind = okImm) and (B >= 0) and (B <= 12) then
          LCoord := ScalarCoordinate(A * (Int64(1) shl Integer(B)), D.Bits, FWidth);
      end
      else if (AInsn.OpCount = 1) and LScalar and ((M = 'inc') or (M = 'dec')) then
      begin
        if M = 'inc' then Inc(A) else Dec(A);
        LCoord := ScalarCoordinate(A, D.Bits, FWidth);
      end;
    end;
    ACoord[D.Reg] := LCoord;
  end;
  if (M = 'xchg') and (AInsn.OpCount = 2) and (S.Kind = okReg) and (S.Reg >= 0) and (S.Reg <= High(ACoord)) then ACoord[S.Reg] := CoordUnknown;
end;

function ExactStaticText(const O: TOperand; const ABase: string): Boolean;
var
  S: string;
  I, J: Integer;
  V: Int64;
begin
  Result := False;
  S := LowerCase(StringReplace(O.Text, ' ', '', [rfReplaceAll]));
  I := Pos('[', S); J := Pos(']', S);
  if (I = 0) or (J <> Length(S)) or (J <= I) then Exit;
  S := Copy(S, I + 1, J - I - 1);
  if ABase <> '' then
  begin
    if Copy(S, 1, Length(ABase)) <> ABase then Exit;
    S := Copy(S, Length(ABase) + 1, MaxInt);
    if S = '' then Exit(O.Disp = 0);
    if not (S[1] in ['+', '-']) then Exit;
  end;
  S := StringReplace(S, '0x', '$', []);
  Result := TryStrToInt64(S, V) and (V = O.Disp);
end;

function TStackMemoryLayout.Classify(const AInsn: TAsmInsn; const ACoord: TStackCoordinate): TMemoryAccess;
var
  M: string;
  D, S, O: TOperand;
  LOffset, LBits, LIndex: Integer;
  LNext: UInt64;
begin
  Result := Default(TMemoryAccess);
  M := AInsn.Mnemonic;
  if AInsn.Prefix <> '' then Exit;
  D := AInsn.Ops[0]; S := AInsn.Ops[1];
  if ((M = 'push') or (M = 'pop')) and (AInsn.OpCount = 1) and
    (((D.Kind = okReg) and (D.Reg >= 0) and (D.Reg < 8 + 8 * Ord(FCfg.Is64)) and (D.Bits = FWidth)) or ((M = 'push') and (D.Kind = okImm))) then
  begin
    LOffset := ACoord[RegEsp];
    if M = 'push' then LOffset := AddCoordinate(LOffset, -(FWidth div 8));
    if (LOffset < -StackWindow) or (LOffset > -(FWidth div 8)) then Exit;
    Result.Region := mrStackLocal;
    Result.Offset := LOffset;
    Result.Bits := FWidth;
    if M = 'push' then Result.Evidence := [meWrite, meImplicit] else Result.Evidence := [meRead, meImplicit];
    Exit;
  end;
  if (M = 'leave') and (AInsn.OpCount = 0) then
  begin
    LOffset := ACoord[RegEbp];
    if (ACoord[RegEsp] < -StackWindow) or (ACoord[RegEsp] > LOffset) or (LOffset < -StackWindow) or (LOffset > -(FWidth div 8)) then Exit;
    Result.Region := mrStackLocal;
    Result.Offset := LOffset;
    Result.Bits := FWidth;
    Result.Evidence := [meRead, meImplicit];
    Exit;
  end;
  if IntegerMemoryRead(AInsn, LIndex, LBits) then
  begin
    O := AInsn.Ops[LIndex];
    Result.Evidence := [meRead];
  end
  else if (D.Kind = okMem) and MemoryArithmetic(M) then
  begin
    if (M = 'inc') or (M = 'dec') or (M = 'neg') or (M = 'not') then
    begin
      if AInsn.OpCount <> 1 then Exit;
    end
    else if (AInsn.OpCount <> 2) or not (S.Kind in [okReg, okImm]) then Exit;
    O := D;
    Result.Evidence := [meRead, meWrite];
    LBits := D.MemBits;
    if (LBits = 0) and (S.Kind = okReg) then LBits := S.Bits;
    if (S.Kind = okReg) and (S.Bits <> LBits) then Exit;
    if (LBits = 64) and (S.Kind = okImm) and ((S.Imm < Low(Integer)) or (S.Imm > High(Integer))) then Exit;
  end
  else if (AInsn.OpCount <> 2) or not MoveMnemonic(M) then Exit
  else if (M = 'mov') and (D.Kind = okMem) and (S.Kind in [okReg, okImm]) then
  begin
    O := D;
    Result.Evidence := [meWrite];
    LBits := D.MemBits;
    if (LBits = 0) and (S.Kind = okReg) then LBits := S.Bits;
    if (S.Kind = okReg) and (S.Bits <> LBits) then Exit;
  end
  else if (D.Kind = okReg) and (D.Reg >= 0) and (S.Kind = okMem) then
  begin
    O := S;
    LBits := S.MemBits;
    if M = 'mov' then
    begin
      if LBits = 0 then LBits := D.Bits;
      if LBits <> D.Bits then Exit;
    end
    else if (LBits >= D.Bits) or (D.Bits > FWidth) then Exit;
    Result.Evidence := [meRead];
    if (M = 'movsx') or (M = 'movsxd') then Include(Result.Evidence, meSignedExtension);
    if M = 'movzx' then Include(Result.Evidence, meZeroExtension);
  end
  else Exit;
  if not (LBits in [8, 16, 32, 64]) or (LBits > FWidth) then Exit;
  Result.Bits := LBits;
  if StackOffset(O, ACoord, LOffset) then
  begin
    Result.Offset := LOffset;
    if LOffset >= 0 then Result.Region := mrStackIncoming
    else if (ACoord[RegEsp] >= -StackWindow) and (ACoord[RegEsp] <= LOffset) and (LOffset + LBits div 8 <= 0) then Result.Region := mrStackLocal;
  end
  else if (O.Seg = '') and (O.Index = -1) and (O.Base = -1) and (O.Disp >= 0) and ExactStaticText(O, '') then
  begin
    Result.Region := mrStaticAddress;
    Result.Address := UInt64(O.Disp);
  end
  else if (O.Seg = '') and (O.Index = -1) and (O.Base = RegRip) and FCfg.Is64 and ExactStaticText(O, 'rip') and (AInsn.Size > 0) and (AInsn.Address <= High(UInt64) - UInt64(AInsn.Size)) then
  begin
    LNext := AInsn.Address + UInt64(AInsn.Size);
    if (O.Disp >= 0) and (UInt64(O.Disp) <= High(UInt64) - LNext) then
    begin Result.Region := mrStaticAddress; Result.Address := LNext + UInt64(O.Disp); end
    else if (O.Disp < 0) and (O.Disp <> Low(Int64)) and (UInt64(-O.Disp) <= LNext) then
    begin Result.Region := mrStaticAddress; Result.Address := LNext - UInt64(-O.Disp); end;
  end;
end;

procedure TStackMemoryLayout.Build;
type
  TCoordinateSpill = record
    Offset, Bits, Coord: Integer;
  end;
  TCoordinateSpills = record
    Count: Integer;
    Items: array[0..31] of TCoordinateSpill;
  end;
var
  LExit: TArray<TStackCoordinate>;
  LCoord, LOld: TStackCoordinate;
  I, J, K, B, P, R, LRound, LOffset, N: Integer;
  LChanged, LEscaped: Boolean;
  LBlock: TBlock;
  LAccess: TMemoryAccess;
  LInsn: TAsmInsn;
  LRead, LWrite: array[1..StackWindow] of Boolean;
  LSpills: TCoordinateSpills;
  LSpillExit: TArray<TCoordinateSpills>;
  LSpillVisited: TArray<Boolean>;
  LFirstPred: Boolean;
  LPaths: array[0..7] of TStackCoordinate;
  LPreds: array[0..7] of Integer;
  LEdgeAccesses: TMemoryEdgeAccesses;
  LPathCount, LPath, LAlternative, LByte: Integer;
  LAlternatives: TMemoryAlternatives;
  LPathAccess: TMemoryAccess;
  LValid: Boolean;

  function FindIndexMask(const AIndex: Integer; const ABlock: TBlock; const AReg: Integer; out AMask: Integer): Boolean;
  var LBudget: Integer;

    function Scan(const ALast: Integer; const ACurrent: TBlock; out AMask: Integer): Boolean;
    var I, J, P, LMask: Integer;
      LPrev: TBlock;
      N: TAsmInsn;
      LReads, LWrites: Cardinal;
    begin
      Result := False;
      AMask := 0;
      I := ALast;
      while (I >= ACurrent.First) and (LBudget > 0) do
      begin
        Dec(LBudget);
        if not (FCfg.Role[I] in [irNormal, irPrologue, irEpilogue]) then Exit;
        N := FCfg.Insns[I];
        if N.Prefix <> '' then Exit;
        if (N.Mnemonic = 'and') and (N.OpCount = 2) and (N.Ops[0].Kind = okReg) and (N.Ops[0].Reg = AReg) then
        begin
          if not (N.Ops[0].Bits in [32, FWidth]) or (N.Ops[1].Kind <> okImm) or not (N.Ops[1].Imm in [1, 3, 7]) then Exit;
          AMask := Integer(N.Ops[1].Imm);
          Exit(True);
        end;
        if not ((N.Mnemonic = 'nop') or (N.Mnemonic = 'mov') or (N.Mnemonic = 'movzx') or (N.Mnemonic = 'movsx') or
          (N.Mnemonic = 'movsxd') or (N.Mnemonic = 'lea') or (N.Mnemonic = 'cmp') or (N.Mnemonic = 'test') or
          ((ACurrent.Id = ABlock.Id) and ((N.Mnemonic = 'add') or (N.Mnemonic = 'sub')) and (N.OpCount = 2) and
            (N.Ops[0].Kind = okReg) and (N.Ops[0].Reg <> AReg) and (N.Ops[1].Kind in [okReg, okImm])) or
          (N.Mnemonic = 'jmp') or ((ACurrent.Kind = bkCond) and (I = ACurrent.Last) and IsCondJump(N.Mnemonic))) then Exit;
        FCfg.EffectsAt(I, LReads, LWrites);
        if LWrites and (Cardinal(1) shl AReg) <> 0 then Exit;
        Dec(I);
      end;
      if (LBudget <= 0) or (ACurrent.Id = 0) then Exit;
      for J := 0 to High(ACurrent.Pred) do
      begin
        P := ACurrent.Pred[J];
        LPrev := FCfg.Blocks[P];
        if not LPrev.Reachable then Continue;
        if (LPrev.Order >= ACurrent.Order) or (LPrev.Last < LPrev.First) or not (LPrev.Kind in [bkFall, bkJump, bkCond]) then Exit;
        if not Scan(LPrev.Last, LPrev, LMask) then Exit;
        if AMask = 0 then AMask := LMask else if AMask <> LMask then Exit;
      end;
      Result := AMask <> 0;
    end;

  begin
    LBudget := 32;
    Result := Scan(AIndex - 1, ABlock, AMask);
  end;

  procedure MaskedAlternatives(const AIndex: Integer; const ABlock: TBlock; const AAccess: TMemoryAccess);
  var I, J, R, LMask: Integer;
    N: TAsmInsn;
    O: TOperand;
    C: TStackCoordinate;
    A: TMemoryAccess;
    LItems: TMemoryAlternatives;
  begin
    if (AAccess.Region <> mrUnknown) or not (AAccess.Bits in [8, 16, 32, 64]) or
      (AAccess.Evidence = []) or (meImplicit in AAccess.Evidence) or (Length(FAlternatives[AIndex]) <> 0) or
      not (FCfg.Role[AIndex] in [irNormal, irPrologue, irEpilogue]) then Exit;
    N := FCfg.Insns[AIndex];
    I := 0;
    while (I < N.OpCount) and (N.Ops[I].Kind <> okMem) do Inc(I);
    if I = N.OpCount then Exit;
    O := N.Ops[I];
    R := O.Index;
    if (R < 0) or (R >= 8 + 8 * Ord(FCfg.Is64)) or (R in [RegEsp, RegEbp]) or (O.Base = R) then Exit;
    if not FindIndexMask(AIndex, ABlock, R, LMask) then Exit;
    SetLength(LItems, LMask + 1);
    C := FBefore[AIndex];
    for I := 0 to LMask do
    begin
      C[R] := ScalarCoordinate(I, FWidth, FWidth);
      A := Classify(N, C);
      if (A.Region <> mrStackLocal) or (A.Bits <> AAccess.Bits) or (A.Evidence <> AAccess.Evidence) then Exit;
      LItems[I] := A;
    end;
    FAlternatives[AIndex] := LItems;
    FMaskedIndex[AIndex] := R + 1;
    for I := 0 to High(LItems) do
      for J := 0 to AAccess.Bits div 8 - 1 do
      begin
        R := -Integer(LItems[I].Offset) - J;
        if meRead in AAccess.Evidence then LRead[R] := True;
        if meWrite in AAccess.Evidence then LWrite[R] := True;
      end;
  end;

  function SameSpill(const A, B: TCoordinateSpill): Boolean;
  begin
    Result := (A.Offset = B.Offset) and (A.Bits = B.Bits) and (A.Coord = B.Coord);
  end;

  function SameSpills(const A, B: TCoordinateSpills): Boolean;
  var I: Integer;
  begin
    if A.Count <> B.Count then Exit(False);
    for I := 0 to A.Count - 1 do if not SameSpill(A.Items[I], B.Items[I]) then Exit(False);
    Result := True;
  end;

  procedure JoinSpills(var A: TCoordinateSpills; const B: TCoordinateSpills);
  var I, J, N: Integer;
  begin
    N := 0;
    for I := 0 to A.Count - 1 do
      for J := 0 to B.Count - 1 do
        if SameSpill(A.Items[I], B.Items[J]) then
        begin A.Items[N] := A.Items[I]; Inc(N); Break; end;
    A.Count := N;
  end;

  procedure TransferSpills(const AInsn: TAsmInsn; const ABefore: TStackCoordinate; var ACoord: TStackCoordinate);
  var A: TMemoryAccess; D, S: TOperand; I, J, C: Integer; V: Int64; LHasMem: Boolean;
  begin
    if (AInsn.Prefix <> '') or not SimpleMnemonic(AInsn.Mnemonic) then begin LSpills.Count := 0; Exit; end;
    LHasMem := False;
    for I := 0 to AInsn.OpCount - 1 do if AInsn.Ops[I].Kind = okMem then LHasMem := True;
    if LHasMem and (AInsn.Mnemonic <> 'lea') then
    begin
      A := Classify(AInsn, ABefore);
      if A.Region <> mrStackLocal then
      begin
        if not DisjointIncoming(A, FWidth) or (ACoord[RegEsp] < -StackWindow) or (ACoord[RegEsp] > 0) then LSpills.Count := 0;
        Exit;
      end;
      D := AInsn.Ops[0]; S := AInsn.Ops[1];
      if (AInsn.OpCount = 2) and (D.Kind = okReg) and (S.Kind = okMem) and (D.Reg >= 0) and (D.Reg < 8 + 8 * Ord(FCfg.Is64)) and
        (((AInsn.Mnemonic = 'mov') and (D.Bits in [32, 64]) and (D.Bits <= FWidth) and (A.Bits = D.Bits)) or
        ((AInsn.Mnemonic = 'movsxd') and (FWidth = 64) and (D.Bits = 64) and (A.Bits = 32))) then
        for I := 0 to LSpills.Count - 1 do
          if (LSpills.Items[I].Offset = A.Offset) and (LSpills.Items[I].Bits = A.Bits) then
          begin
            C := LSpills.Items[I].Coord;
            if AInsn.Mnemonic = 'movsxd' then ACoord[D.Reg] := SignExtendCoordinate32(C)
            else if D.Bits = FWidth then ACoord[D.Reg] := C
            else if CoordinateScalar(C, V) then ACoord[D.Reg] := ScalarCoordinate(V, D.Bits, FWidth);
            Break;
          end;
      if meWrite in A.Evidence then
      begin
        J := 0;
        for I := 0 to LSpills.Count - 1 do
          if (LSpills.Items[I].Offset + LSpills.Items[I].Bits div 8 <= A.Offset) or (A.Offset + A.Bits div 8 <= LSpills.Items[I].Offset) then
          begin LSpills.Items[J] := LSpills.Items[I]; Inc(J); end;
        LSpills.Count := J;
        if (AInsn.Mnemonic = 'mov') and (AInsn.OpCount = 2) and (D.Kind = okMem) and (A.Bits in [32, 64]) and (LSpills.Count < Length(LSpills.Items)) then
        begin
          C := CoordUnknown;
          if (S.Kind = okReg) and (S.Bits = A.Bits) and (S.Reg >= 0) and (S.Reg < 8 + 8 * Ord(FCfg.Is64)) then
          begin
            if S.Bits = FWidth then C := ABefore[S.Reg]
            else if CoordinateScalar(ABefore[S.Reg], V) then C := ScalarCoordinate(V, S.Bits, FWidth);
          end
          else if (S.Kind = okImm) and (S.Imm >= Low(Integer)) and ((S.Imm <= High(Integer)) or ((A.Bits = 32) and (S.Imm <= High(Cardinal)))) then
            C := ScalarCoordinate(S.Imm, A.Bits, FWidth);
          if C <> CoordUnknown then
          begin
            LSpills.Items[LSpills.Count].Offset := Integer(A.Offset);
            LSpills.Items[LSpills.Count].Bits := A.Bits;
            LSpills.Items[LSpills.Count].Coord := C;
            Inc(LSpills.Count);
          end;
        end;
      end;
    end;
    J := 0;
    if (ACoord[RegEsp] >= -StackWindow) and (ACoord[RegEsp] <= 0) then
      for I := 0 to LSpills.Count - 1 do
        if LSpills.Items[I].Offset >= ACoord[RegEsp] then begin LSpills.Items[J] := LSpills.Items[I]; Inc(J); end;
    LSpills.Count := J;
  end;

begin
  if (FCfg.BlockCount = 0) or (Length(FCfg.Frames) <> 0) then Exit;
  LSpills := Default(TCoordinateSpills);
  SetLength(LExit, FCfg.BlockCount);
  if Int64(FCfg.BlockCount) * Length(LSpills.Items) <= 65536 then
  begin
    SetLength(LSpillExit, FCfg.BlockCount);
    SetLength(LSpillVisited, FCfg.BlockCount);
  end;
  SetLength(FBefore, Length(FCfg.Insns));
  SetLength(FAfter, Length(FCfg.Insns));
  SetLength(FAccess, Length(FCfg.Insns));
  for I := 0 to High(LExit) do LExit[I] := FilledCoord(CoordPending);
  for I := 0 to High(FCfg.Order) do
    if FCfg.Blocks[FCfg.Order[I]].Kind = bkIndirect then Exit;
  for LRound := 1 to 64 do
  begin
    LChanged := False;
    for I := 0 to High(FCfg.Order) do
    begin
      B := FCfg.Order[I]; LBlock := FCfg.Blocks[B];
      LCoord := FilledCoord(CoordPending);
      LSpills.Count := 0;
      LFirstPred := B <> 0;
      if B = 0 then begin LCoord := FilledCoord(CoordUnknown); LCoord[RegEsp] := 0; end;
      for J := 0 to High(LBlock.Pred) do
      begin
        P := LBlock.Pred[J];
        if not FCfg.Blocks[P].Reachable then Continue;
        for R := 0 to High(LCoord) do LCoord[R] := JoinCoordinate(LCoord[R], LExit[P][R]);
        if (Length(LSpillExit) <> 0) and LSpillVisited[P] then
        begin
          if LFirstPred then LSpills := LSpillExit[P]
          else JoinSpills(LSpills, LSpillExit[P]);
          LFirstPred := False;
        end;
      end;
      for R := 0 to High(LCoord) do if LCoord[R] = CoordPending then LCoord[R] := CoordUnknown;
      if (LCoord[RegEsp] < -StackWindow) or (LCoord[RegEsp] > 0) then LSpills.Count := 0;
      for K := LBlock.First to LBlock.Last do
      begin
        FBefore[K] := LCoord;
        if FCfg.Role[K] in [irNormal, irPrologue, irEpilogue] then
        begin
          Transfer(FCfg.Insns[K], LCoord);
          TransferSpills(FCfg.Insns[K], FBefore[K], LCoord);
        end
        else begin LCoord := FilledCoord(CoordUnknown); LSpills.Count := 0; end;
        FAfter[K] := LCoord;
      end;
      LOld := LExit[B];
      LExit[B] := LCoord;
      if Length(LSpillExit) <> 0 then
      begin
        if not LSpillVisited[B] or not SameSpills(LSpillExit[B], LSpills) then LChanged := True;
        LSpillVisited[B] := True;
        LSpillExit[B] := LSpills;
      end;
      for R := 0 to High(LCoord) do if LOld[R] <> LCoord[R] then LChanged := True;
    end;
    if not LChanged then Break;
  end;
  if LChanged then Exit;
  FCompleteEvidence := True;
  FUniformSlots := True;
  FSlotBase := CoordUnknown;
  SetLength(FAlternatives, Length(FAccess));
  SetLength(FEdgeAccesses, Length(FAccess));
  SetLength(FMaskedIndex, Length(FAccess));
  LEscaped := False;
  FillChar(LRead, SizeOf(LRead), 0);
  FillChar(LWrite, SizeOf(LWrite), 0);
  for I := 0 to High(FCfg.Order) do
  begin
    B := FCfg.Order[I]; LBlock := FCfg.Blocks[B];
    LPathCount := 0;
    if B <> 0 then
      for J := 0 to High(LBlock.Pred) do
      begin
        P := LBlock.Pred[J];
        if not FCfg.Blocks[P].Reachable then Continue;
        if (LPathCount = Length(LPaths)) or (LExit[P][RegEsp] <> FBefore[LBlock.First][RegEsp]) or
          (LExit[P][RegEsp] < -StackWindow) or (LExit[P][RegEsp] > 0) then
        begin LPathCount := 0; Break; end;
        LPaths[LPathCount] := LExit[P];
        LPreds[LPathCount] := P;
        Inc(LPathCount);
      end;
    if LPathCount < 2 then LPathCount := 0;
    for K := LBlock.First to LBlock.Last do
    begin
      LInsn := FCfg.Insns[K];
      LAccess := Classify(LInsn, FBefore[K]);
      FAccess[K] := LAccess;
      if not (FCfg.Role[K] in [irNormal, irPrologue, irEpilogue]) then LPathCount := 0;
      if LPathCount > 0 then
      begin
        if (LAccess.Region = mrUnknown) and (LAccess.Bits in [8, 16, 32, 64]) and (LAccess.Evidence <> []) and
          not (meImplicit in LAccess.Evidence) then
        begin
          LValid := True;
          SetLength(LAlternatives, 0);
          SetLength(LEdgeAccesses, LPathCount);
          for LPath := 0 to LPathCount - 1 do
          begin
            LPathAccess := Classify(LInsn, LPaths[LPath]);
            if (LPathAccess.Region <> mrStackLocal) or (LPathAccess.Bits <> LAccess.Bits) or
              (LPathAccess.Evidence <> LAccess.Evidence) then begin LValid := False; Break; end;
            LEdgeAccesses[LPath].Pred := LPreds[LPath];
            LEdgeAccesses[LPath].Access := LPathAccess;
            LAlternative := 0;
            while (LAlternative < Length(LAlternatives)) and (LAlternatives[LAlternative].Offset <> LPathAccess.Offset) do Inc(LAlternative);
            if LAlternative = Length(LAlternatives) then
            begin
              SetLength(LAlternatives, LAlternative + 1);
              LAlternatives[LAlternative] := LPathAccess;
            end;
          end;
          if LValid and (Length(LAlternatives) > 1) then
          begin
            FAlternatives[K] := LAlternatives;
            FEdgeAccesses[K] := Copy(LEdgeAccesses);
            for LAlternative := 0 to High(LAlternatives) do
              for LByte := 0 to LAccess.Bits div 8 - 1 do
              begin
                LOffset := -Integer(LAlternatives[LAlternative].Offset) - LByte;
                if meRead in LAccess.Evidence then LRead[LOffset] := True;
                if meWrite in LAccess.Evidence then LWrite[LOffset] := True;
              end;
          end;
        end;
        for LPath := 0 to LPathCount - 1 do
        begin
          Transfer(LInsn, LPaths[LPath]);
          if (LPaths[LPath][RegEsp] <> FAfter[K][RegEsp]) or (LPaths[LPath][RegEsp] < -StackWindow) or (LPaths[LPath][RegEsp] > 0) then
          begin LPathCount := 0; Break; end;
        end;
      end;
      MaskedAlternatives(K, LBlock, LAccess);
      if (LInsn.Prefix <> '') or ((not SimpleMnemonic(LInsn.Mnemonic)) and not (meImplicit in LAccess.Evidence)) or
        (LInsn.Mnemonic = 'lea') or not (FCfg.Role[K] in [irNormal, irPrologue, irEpilogue]) then FCompleteEvidence := False;
      if (LInsn.Prefix <> '') or not SimpleMnemonic(LInsn.Mnemonic) or (meImplicit in LAccess.Evidence) or
        not (FCfg.Role[K] in [irNormal, irPrologue, irEpilogue]) then FUniformSlots := False;
      if (LInsn.Mnemonic = 'lea') and not (FCfg.Is64 and (LInsn.OpCount = 2) and (LInsn.Ops[0].Kind = okReg) and
        (LInsn.Ops[0].Bits = 32) and not (LInsn.Ops[0].Reg in [RegEsp, RegEbp])) then FUniformSlots := False;
      for J := 0 to LInsn.OpCount - 1 do
        if LInsn.Ops[J].Kind = okMem then
        begin
          if (LAccess.Region <> mrStackLocal) and (FMaskedIndex[K] = 0) then FCompleteEvidence := False;
          if LInsn.Mnemonic <> 'lea' then
          begin
            if (LAccess.Region <> mrStackLocal) or (LInsn.Ops[J].Base <> RegEsp) then FUniformSlots := False
            else if FSlotBase = CoordUnknown then FSlotBase := FBefore[K][RegEsp]
            else if FSlotBase <> FBefore[K][RegEsp] then FUniformSlots := False;
          end;
        end;
      if (LInsn.OpCount = 2) and (LInsn.Ops[1].Kind = okReg) and (LInsn.Ops[1].Reg >= 0) and (LInsn.Ops[1].Reg <= High(LCoord)) and
        (FBefore[K][LInsn.Ops[1].Reg] >= -StackWindow) and (FBefore[K][LInsn.Ops[1].Reg] <= 0) then
      begin
        if (LInsn.Ops[0].Kind = okMem) and (LAccess.Region <> mrStackLocal) and ((LInsn.Mnemonic = 'mov') or (LInsn.Mnemonic = 'xchg')) then LEscaped := True;
        if (LInsn.Mnemonic = 'mov') and (LInsn.Ops[0].Kind = okReg) and not (LInsn.Ops[0].Reg in [RegEsp, RegEbp]) then
        begin FCompleteEvidence := False; FUniformSlots := False; end;
      end;
      if (LInsn.Mnemonic = 'xchg') and (LInsn.Ops[0].Kind = okReg) and (LInsn.Ops[1].Kind = okMem) and (LInsn.Ops[0].Reg >= 0) and (LInsn.Ops[0].Reg <= High(LCoord)) and
        (FBefore[K][LInsn.Ops[0].Reg] >= -StackWindow) and (FBefore[K][LInsn.Ops[0].Reg] <= 0) then LEscaped := True;
      if LAccess.Region <> mrStackLocal then Continue;
      for J := 0 to LAccess.Bits div 8 - 1 do
      begin
        LOffset := -Integer(LAccess.Offset) - J;
        if meRead in LAccess.Evidence then LRead[LOffset] := True;
        if meWrite in LAccess.Evidence then LWrite[LOffset] := True;
      end;
    end;
  end;
  N := 0;
  for I := 1 to StackWindow do
    if LRead[I] and LWrite[I] then Inc(N);
  if LEscaped then begin FCompleteEvidence := False; FUniformSlots := False; end;
  if LEscaped or (N > StackByteLimit) or (Int64(N) * FCfg.BlockCount > 20000) then N := 0;
  SetLength(FOffsets, N);
  if N > 0 then
  begin
    J := 0;
    for I := 1 to StackWindow do
      if LRead[I] and LWrite[I] then
      begin
        FByteMap[I] := J + 1;
        FOffsets[J] := -I;
        Inc(J);
      end;
  end;
  FReady := True;
  BuildAggregate;
end;

class function TStackMemoryLayout.Win64StackSlot(const A: TMemoryAccess): Integer;
begin
  Result := 0;
  if (A.Region <> mrStackIncoming) or (A.Offset < 40) or (A.Offset > StackWindow) or
    not (A.Bits in [8, 16, 32, 64]) or (A.Evidence * [meRead, meWrite] = []) or
    (A.Offset + A.Bits div 8 > StackWindow) or ((A.Offset mod 8) + A.Bits div 8 > 8) then Exit;
  Result := Integer(A.Offset div 8);
end;

function TStackMemoryLayout.AccessAt(const AInsn: Integer): TMemoryAccess;
begin
  Result := Default(TMemoryAccess);
  if FReady and (AInsn >= 0) and (AInsn < Length(FAccess)) then Result := FAccess[AInsn];
end;

function TStackMemoryLayout.AlternativesAt(const AInsn: Integer): TMemoryAlternatives;
begin
  Result := nil;
  if FReady and (AInsn >= 0) and (AInsn < Length(FAlternatives)) then Result := Copy(FAlternatives[AInsn]);
end;

function TStackMemoryLayout.EdgeAccessesAt(const AInsn: Integer): TMemoryEdgeAccesses;
begin
  Result := nil;
  if FReady and (AInsn >= 0) and (AInsn < Length(FEdgeAccesses)) then Result := Copy(FEdgeAccesses[AInsn]);
end;

function TStackMemoryLayout.MaskedIndexAt(const AInsn: Integer): Integer;
begin
  Result := -1;
  if FReady and (AInsn >= 0) and (AInsn < Length(FMaskedIndex)) then Result := FMaskedIndex[AInsn] - 1;
end;

class function TStackMemoryLayout.AliasOf(const A, B: TMemoryAccess): TMemoryAlias;
var
  X, Y, W1, W2: UInt64;
begin
  Result := maUnknown;
  if (A.Region = mrUnknown) or (B.Region = mrUnknown) or not (A.Bits in [8, 16, 32, 64]) or not (B.Bits in [8, 16, 32, 64]) then Exit;
  if (A.Region in [mrStackLocal, mrStackIncoming]) and (B.Region in [mrStackLocal, mrStackIncoming]) then
  begin
    if (A.Offset < -2 * StackWindow) or (A.Offset > 2 * StackWindow) or (B.Offset < -2 * StackWindow) or (B.Offset > 2 * StackWindow) then Exit;
    X := UInt64(A.Offset + 2 * StackWindow); Y := UInt64(B.Offset + 2 * StackWindow);
  end
  else if (A.Region = mrStaticAddress) and (B.Region = mrStaticAddress) then
  begin X := A.Address; Y := B.Address; end
  else Exit;
  W1 := UInt64(A.Bits div 8); W2 := UInt64(B.Bits div 8);
  if (X > High(UInt64) - (W1 - 1)) or (Y > High(UInt64) - (W2 - 1)) then Exit;
  if (X = Y) and (W1 = W2) then Exit(maExact);
  if ((X <= Y) and (Y - X >= W1)) or ((Y < X) and (X - Y >= W2)) then Exit(maDisjoint);
  Result := maOverlap;
end;

function TStackMemoryLayout.ObjectAt(const AInsn: Integer): TMemoryObject;
var
  I: Integer;
  B: TMemoryAccess;
begin
  Result := Default(TMemoryObject);
  Result.Access := AccessAt(AInsn);
  if Result.Access.Region = mrUnknown then Exit;
  for I := 0 to High(FAccess) do
  begin
    B := FAccess[I];
    case AliasOf(Result.Access, B) of
      maExact:
        begin
          if meRead in B.Evidence then Inc(Result.ExactReads);
          if meWrite in B.Evidence then Inc(Result.ExactWrites);
          Result.Evidence := Result.Evidence + B.Evidence;
        end;
      maOverlap: Inc(Result.OverlappingAccesses);
    end;
  end;
end;

function TStackMemoryLayout.ArrayEvidence(const AInsn: Integer; out AArray: TMemoryArrayEvidence): Boolean;
var I, J, K, LBits, LCount, LOffset: Integer;
  LItems: TMemoryAlternatives;
  LAccess: TMemoryAccess;
  LEvidence: TMemoryTypeEvidenceSet;

  function Compatible(const A: TMemoryAccess): Boolean;
  var K: Integer;
  begin
    Result := True;
    for K := 0 to LCount - 1 do
      case AliasOf(LItems[K], A) of
        maOverlap: Exit(False);
        maExact:
          begin
            if meImplicit in A.Evidence then Exit(False);
            LEvidence := LEvidence + A.Evidence;
          end;
      end;
  end;

begin
  Result := False;
  AArray := Default(TMemoryArrayEvidence);
  if not FReady or not FCompleteEvidence or (Length(FAccess) > 1024) or (MaskedIndexAt(AInsn) < 0) then Exit;
  LItems := FAlternatives[AInsn];
  LCount := Length(LItems);
  if not (LCount in [2, 4, 8]) then Exit;
  LBits := LItems[0].Bits;
  LOffset := Integer(LItems[0].Offset);
  LEvidence := [];
  for K := 0 to LCount - 1 do
    if (LItems[K].Bits <> LBits) or (LItems[K].Offset <> LOffset + K * (LBits div 8)) then Exit;
  for I := 0 to High(FAccess) do
  begin
    LAccess := FAccess[I];
    if not Compatible(LAccess) then Exit;
    for J := 0 to High(FAlternatives[I]) do
      if not Compatible(FAlternatives[I][J]) then Exit;
  end;
  AArray.Offset := LOffset;
  AArray.ElementBits := LBits;
  AArray.AccessedElements := LCount;
  AArray.Evidence := LEvidence;
  Result := True;
end;

procedure TStackMemoryLayout.BuildAggregate;
var I, J, K, LStart, LLast, LBase, LBytes, LDisp, LElement, LOwner, LLoop: Integer;
  LArray, LOther: TMemoryArrayEvidence;
  LArrays: TArray<TMemoryArrayEvidence>;
  LSlots, LOwners: TArray<Integer>;
  LWritten: TArray<Byte>;
  LAccess: TMemoryAccess;
  N: TAsmInsn;
  O: TOperand;
  B, LHead: TBlock;
begin
  if not FReady or not FCompleteEvidence or not FCfg.Is64 or FCfg.HasFrame or (Length(FAccess) > 1024) then Exit;
  LLoop := -1;
  for I := 0 to FCfg.BlockCount - 1 do
  begin
    B := FCfg.Blocks[I];
    if not B.Reachable or (B.ExitTarget <> 0) or (B.Kind = bkIndirect) or ((B.Kind = bkCond) and (Length(B.Succ) <> 2)) or
      ((B.Kind = bkJump) and (Length(B.Succ) <> 1)) then Exit;
    for J := 0 to High(B.Succ) do
      if FCfg.Blocks[B.Succ[J]].First <= B.Last then
      begin
        if (LLoop >= 0) or (B.Succ[J] = 0) then Exit;
        LHead := FCfg.Blocks[B.Succ[J]];
        if Length(LHead.Pred) <> 2 then Exit;
        if LHead = B then
        begin
          if B.Kind <> bkCond then Exit;
        end
        else
        begin
          if (B.Kind <> bkJump) or (Length(B.Pred) <> 1) or (B.Pred[0] <> LHead.Id) or
            (LHead.Kind <> bkCond) or (Length(LHead.Succ) <> 2) then Exit;
          if LHead.Succ[0] = I then K := LHead.Succ[1]
          else if LHead.Succ[1] = I then K := LHead.Succ[0] else Exit;
          if (K < 0) or (FCfg.Blocks[K].First <= B.Last) then Exit;
        end;
        LLoop := LHead.Id;
      end;
  end;
  LBase := CoordUnknown;
  for I := 0 to High(FAccess) do
    if (MaskedIndexAt(I) >= 0) and (meWrite in FAccess[I].Evidence) then
    begin
      if not ArrayEvidence(I, LArray) then Exit;
      if LBase = CoordUnknown then LBase := FBefore[I][RegEsp];
      if (LBase < -StackWindow) or (LBase >= 0) or (FBefore[I][RegEsp] <> LBase) or (LArray.Offset < LBase) then Exit;
      LOwner := -1;
      for J := 0 to High(LArrays) do
      begin
        LOther := LArrays[J];
        if (LArray.Offset = LOther.Offset) and (LArray.ElementBits = LOther.ElementBits) and (LArray.AccessedElements = LOther.AccessedElements) then
        begin LOwner := J; Break; end;
        if (LArray.Offset < LOther.Offset + LOther.AccessedElements * (LOther.ElementBits div 8)) and
          (LOther.Offset < LArray.Offset + LArray.AccessedElements * (LArray.ElementBits div 8)) then Exit;
      end;
      if LOwner < 0 then
      begin
        SetLength(LArrays, Length(LArrays) + 1);
        LArrays[High(LArrays)] := LArray;
      end;
    end;
  if Length(LArrays) = 0 then Exit;
  SetLength(LSlots, Length(FAccess));
  SetLength(LOwners, Length(FAccess));
  SetLength(LWritten, Length(LArrays));
  for I := 0 to High(LSlots) do LSlots[I] := -2;
  LStart := -1; LLast := -1;
  for I := 0 to High(FAccess) do
  begin
    N := FCfg.Insns[I];
    J := 0;
    while (J < N.OpCount) and (N.Ops[J].Kind <> okMem) do Inc(J);
    LAccess := FAccess[I];
    if meImplicit in LAccess.Evidence then Exit;
    if J = N.OpCount then Continue;
    O := N.Ops[J];
    if (FCfg.Role[I] <> irNormal) or not MoveMnemonic(N.Mnemonic) or (N.OpCount <> 2) or (O.Base <> RegEsp) or (O.Seg <> '') or
      (FBefore[I][RegEsp] <> LBase) or (LAccess.Evidence = []) then Exit;
    if LStart < 0 then LStart := I;
    LLast := I;
    LOwner := -1;
    for J := 0 to High(LArrays) do
    begin
      LArray := LArrays[J];
      LBytes := LArray.ElementBits div 8;
      LDisp := LArray.Offset - LBase;
      if (LAccess.Bits <> LArray.ElementBits) then Continue;
      if MaskedIndexAt(I) >= 0 then
      begin
        if (O.Index <> MaskedIndexAt(I)) or (O.Scale <> LBytes) or (O.Disp <> LDisp) or
          (Length(FAlternatives[I]) <> LArray.AccessedElements) then Continue;
        for K := 0 to High(FAlternatives[I]) do
          if (FAlternatives[I][K].Region <> mrStackLocal) or (FAlternatives[I][K].Offset <> LArray.Offset + K * LBytes) then Exit;
        LElement := -1;
      end
      else
      begin
        if (O.Index >= 0) or (LAccess.Region <> mrStackLocal) or (LAccess.Offset < LArray.Offset) or
          (LAccess.Offset >= LArray.Offset + LArray.AccessedElements * LBytes) or ((LAccess.Offset - LArray.Offset) mod LBytes <> 0) then Continue;
        LElement := Integer(LAccess.Offset - LArray.Offset) div LBytes;
        if O.Disp <> LDisp + LElement * LBytes then Exit;
      end;
      LOwner := J;
      Break;
    end;
    if LOwner < 0 then Exit;
    LOwners[I] := LOwner;
    LSlots[I] := LElement;
    if (LElement >= 0) and (meWrite in LAccess.Evidence) and ((LLoop < 0) or (I <= FCfg.Blocks[0].Last)) then
      LWritten[LOwner] := LWritten[LOwner] or (1 shl LElement);
  end;
  if LStart < 0 then Exit;
  for I := 0 to High(LArrays) do if LWritten[I] <> (1 shl LArrays[I].AccessedElements) - 1 then Exit;
  for I := LStart to LLast do
    if (FBefore[I][RegEsp] <> LBase) or (FAfter[I][RegEsp] <> LBase) then Exit;
  FAggregates := LArrays;
  FAggregateBase := LBase;
  FAggregateSlots := LSlots;
  FAggregateOwners := LOwners;
end;

function TStackMemoryLayout.AggregateSlot(const AInsn: Integer; out AArray: TMemoryArrayEvidence; out ADisp, AElement: Integer): Boolean;
begin
  AArray := Default(TMemoryArrayEvidence);
  ADisp := 0; AElement := -2;
  Result := (AInsn >= 0) and (AInsn < Length(FAggregateSlots)) and (FAggregateSlots[AInsn] >= -1);
  if not Result then Exit;
  AArray := FAggregates[FAggregateOwners[AInsn]];
  ADisp := AArray.Offset - FAggregateBase;
  AElement := FAggregateSlots[AInsn];
end;

function TStackMemoryLayout.ByteIndex(const AOffset: Integer): Integer;
begin
  Result := -1;
  if (AOffset >= -StackWindow) and (AOffset < 0) then Result := FByteMap[-AOffset] - 1;
end;

function TStackMemoryLayout.ByteOffset(const AIndex: Integer): Integer;
begin
  Result := FOffsets[AIndex];
end;

function TStackMemoryLayout.ByteCount: Integer;
begin
  Result := Length(FOffsets);
end;

function TStackMemoryLayout.LiveAfter(const AInsn, AOffset: Integer): Boolean;
begin
  Result := (FAfter[AInsn][RegEsp] >= -StackWindow) and (FAfter[AInsn][RegEsp] <= AOffset) and (AOffset < 0);
end;

function TStackMemoryLayout.PreservesMemory(const AInsn: Integer): Boolean;
var
  N: TAsmInsn;
  I: Integer;
  M: string;
begin
  Result := False;
  N := FCfg.Insns[AInsn]; M := N.Mnemonic;
  if N.Prefix <> '' then Exit;
  if DisjointIncoming(FAccess[AInsn], FWidth) then Exit(True);
  if ((M = 'pop') or (M = 'leave')) and (meImplicit in FAccess[AInsn].Evidence) then Exit(True);
  if not SimpleMnemonic(M) then Exit;
  for I := 0 to N.OpCount - 1 do
    if N.Ops[I].Kind = okMem then
    begin
      if (M = 'lea') or (M = 'cmp') or (M = 'test') or (M = 'bt') then Continue;
      if (I > 0) and (M <> 'xchg') and (N.Ops[0].Kind = okReg) then Continue;
      Exit;
    end;
  Result := True;
end;

function TStackMemoryLayout.ExactStorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
var
  A, B: TMemoryAccess;
  I, J: Integer;
begin
  Result := 0;
  AOffset := 0;
  if not FReady or (Length(FAccess) > 1024) then Exit;
  A := AccessAt(AInsn);
  if (A.Region <> mrStackLocal) or (meImplicit in A.Evidence) then Exit;
  for I := 0 to High(FAccess) do
  begin
    B := FAccess[I];
    case AliasOf(A, B) of
      maOverlap: Exit;
      maExact: if meImplicit in B.Evidence then Exit;
    end;
    for J := 0 to High(FAlternatives[I]) do
      case AliasOf(A, FAlternatives[I][J]) of
        maOverlap: Exit;
        maExact: if meImplicit in FAlternatives[I][J].Evidence then Exit;
      end;
  end;
  AOffset := Integer(A.Offset);
  Result := A.Bits;
end;

function TStackMemoryLayout.StorageWidth(const AInsn: Integer; out AOffset: Integer): Integer;
begin
  AOffset := 0;
  if not FCompleteEvidence then Exit(0);
  Result := ExactStorageWidth(AInsn, AOffset);
end;

function TStackMemoryLayout.SlotDisplacement(const AInsn, ABits: Integer; out ADisp: Integer): Boolean;
var O: Integer;
begin
  ADisp := 0;
  Result := False;
  if not FUniformSlots or (FSlotBase = CoordUnknown) or not (ABits in [8, 16, 32, 64]) then Exit;
  if ExactStorageWidth(AInsn, O) <> ABits then Exit;
  ADisp := O - FSlotBase;
  Result := (ADisp >= 0) and (ADisp < StackWindow);
end;

end.
