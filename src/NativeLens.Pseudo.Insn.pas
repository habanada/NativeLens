// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Insn;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The instruction model of the pseudo-Pascal lifter and the reader for the Intel syntax text that disassemblers write ("mov dword ptr [ebp - 8], eax").
// The lifter works on TAsmInsn records only, so any disassembler can feed it: the structured operands of NativeAsm are converted by an adapter in the
// program, and the text of Capstone (the test data of the lifter) is read by ParseInsn here. The unit has no reference to the PE units.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  // general registers in the order of the instruction encoding: eax ecx edx ebx esp ebp esi edi, then r8 .. r15
  RegEax = 0;
  RegEcx = 1;
  RegEdx = 2;
  RegEbx = 3;
  RegEsp = 4;
  RegEbp = 5;
  RegEsi = 6;
  RegEdi = 7;
  RegRip = -2;

type
  TOperandKind = (okNone, okReg, okMem, okImm, okRel, okOther);

  TOperand = record
    Kind: TOperandKind;
    // okReg: the general register 0..15 (-1: another register, the name is in Text), its width in bits, ah/ch/dh/bh
    Reg: Integer;
    Bits: Integer;
    High8: Boolean;
    // okMem: segment ('' or 'fs', 'gs', 'es'...), base and index register (-1 none, RegRip), scale, displacement, bits accessed (0: not given, LEA)
    Seg: string;
    Base: Integer;
    Index: Integer;
    Scale: Integer;
    Disp: Int64;
    MemBits: Integer;
    // okImm: the value; okRel: the absolute target address
    Imm: Int64;
    Target: UInt64;
    // the operand as it was written (for comments)
    Text: string;
  end;

  TAsmInsn = record
    Address: UInt64;
    Size: Integer;
    Prefix: string;
    // lower case, without prefix
    Mnemonic: string;
    Ops: array[0..2] of TOperand;
    OpCount: Integer;
    // the instruction as text, for comments
    Text: string;
  end;

  TAsmInsns = TArray<TAsmInsn>;

// The name of a general register: 'eax', 'rax', 'ax', 'al', 'r8d' ... Returns False for anything else (segment, xmm, st).
function RegFromName(const AName: string; out AReg, ABits: Integer; out AHigh8: Boolean): Boolean;
// 'eax', 'rax' ... the name of register AReg in the width ABits (8, 16, 32, 64)
function RegName(const AReg, ABits: Integer): string;
// Reads one instruction in Intel syntax. AOperands may be empty. Returns False if the text could not be read at all (the instruction is then kept with Kind okOther).
function ParseInsn(const AAddress: UInt64; const ASize: Integer; const AMnemonicAndOperands: string; out AInsn: TAsmInsn): Boolean;
// True for jcc (all conditions), not jmp
function IsCondJump(const AMnemonic: string): Boolean;
// the condition code of jcc / setcc / cmovcc: 'e', 'ne', 'l', 'ge', 'le', 'g', 'b', 'ae', 'be', 'a', 's', 'ns', 'o', 'no', 'p', 'np', 'cxz'; '' if AMnemonic is none
function CondOf(const AMnemonic: string): string;
// Hex text of the kind the disassemblers write: 0x1f
function HexText(const AValue: UInt64): string;
function LogicalImmediateFill(const AInsn: TAsmInsn; out AValue: UInt64): Boolean;
function SwapBytes(const AValue: UInt64; const ABits: Integer): UInt64;

implementation

const
  Names32: array[0..7] of string = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi');
  Names64: array[0..7] of string = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi');
  Names16: array[0..7] of string = ('ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di');
  Names8: array[0..3] of string = ('al', 'cl', 'dl', 'bl');
  NamesHigh8: array[0..3] of string = ('ah', 'ch', 'dh', 'bh');
  Names8Rex: array[4..7] of string = ('spl', 'bpl', 'sil', 'dil');

function HexText(const AValue: UInt64): string;
begin
  Result := '0x' + LowerCase(IntToHex(AValue, 1));
end;

function LogicalImmediateFill(const AInsn: TAsmInsn; out AValue: UInt64): Boolean;
var
  LBits: Integer;
  LMask: UInt64;
begin
  AValue := 0;
  Result := False;
  if (AInsn.Prefix <> '') or (AInsn.OpCount <> 2) or (AInsn.Ops[0].Kind <> okReg) or (AInsn.Ops[1].Kind <> okImm) or
    not (AInsn.Ops[0].Reg in [0..15]) or (AInsn.Ops[0].Reg in [RegEsp, RegEbp]) then Exit;
  LBits := AInsn.Ops[0].Bits;
  if not (LBits in [8, 16, 32, 64]) then Exit;
  if (AInsn.Mnemonic = 'and') and (AInsn.Ops[1].Imm = 0) then Exit(True);
  if AInsn.Mnemonic <> 'or' then Exit;
  if LBits = 64 then LMask := High(UInt64) else LMask := (UInt64(1) shl LBits) - 1;
  if (AInsn.Ops[1].Imm = -1) or (UInt64(AInsn.Ops[1].Imm) = LMask) then
  begin
    AValue := LMask;
    Result := True;
  end;
end;

function SwapBytes(const AValue: UInt64; const ABits: Integer): UInt64;
var I: Integer;
begin
  Result := 0;
  for I := 0 to ABits div 8 - 1 do Result := (Result shl 8) or ((AValue shr (I * 8)) and $FF);
end;

function RegFromName(const AName: string; out AReg, ABits: Integer; out AHigh8: Boolean): Boolean;
var
  I, LNumber: Integer;
  LName, LRest: string;
begin
  Result := False;
  AReg := -1;
  ABits := 0;
  AHigh8 := False;
  LName := LowerCase(Trim(AName));
  for I := 0 to 7 do
  begin
    if LName = Names32[I] then begin AReg := I; ABits := 32; Exit(True); end;
    if LName = Names64[I] then begin AReg := I; ABits := 64; Exit(True); end;
    if LName = Names16[I] then begin AReg := I; ABits := 16; Exit(True); end;
  end;
  for I := 0 to 3 do
  begin
    if LName = Names8[I] then begin AReg := I; ABits := 8; Exit(True); end;
    if LName = NamesHigh8[I] then begin AReg := I; ABits := 8; AHigh8 := True; Exit(True); end;
  end;
  for I := 4 to 7 do
    if LName = Names8Rex[I] then begin AReg := I; ABits := 8; Exit(True); end;
  // r8 .. r15 with the suffixes d (32), w (16), b or l (8)
  if (Length(LName) >= 2) and (LName[1] = 'r') and CharInSet(LName[2], ['0'..'9']) then
  begin
    LRest := Copy(LName, 2, MaxInt);
    ABits := 64;
    if CharInSet(LRest[Length(LRest)], ['d', 'w', 'b', 'l']) then
    begin
      case LRest[Length(LRest)] of
        'd': ABits := 32;
        'w': ABits := 16;
      else
        ABits := 8;
      end;
      LRest := Copy(LRest, 1, Length(LRest) - 1);
    end;
    LNumber := StrToIntDef(LRest, -1);
    if (LNumber >= 8) and (LNumber <= 15) then
    begin
      AReg := LNumber;
      Exit(True);
    end;
    ABits := 0;
  end;
end;

function RegName(const AReg, ABits: Integer): string;
begin
  if AReg < 0 then
    Exit('?');
  if AReg < 8 then
    case ABits of
      64: Exit(Names64[AReg]);
      16: Exit(Names16[AReg]);
      8:
        if AReg < 4 then
          Exit(Names8[AReg])
        else
          Exit(Names8Rex[AReg]);
    else
      Exit(Names32[AReg]);
    end;
  Result := 'r' + IntToStr(AReg);
  case ABits of
    32: Result := Result + 'd';
    16: Result := Result + 'w';
    8: Result := Result + 'b';
  end;
end;

function IsCondJump(const AMnemonic: string): Boolean;
begin
  Result := (Length(AMnemonic) >= 2) and (AMnemonic[1] = 'j') and (AMnemonic <> 'jmp') and (CondOf(AMnemonic) <> '');
end;

function CondOf(const AMnemonic: string): string;
var
  LCode: string;
begin
  Result := '';
  if (Length(AMnemonic) > 1) and (AMnemonic[1] = 'j') then
    LCode := Copy(AMnemonic, 2, MaxInt)
  else if Copy(AMnemonic, 1, 3) = 'set' then
    LCode := Copy(AMnemonic, 4, MaxInt)
  else if Copy(AMnemonic, 1, 4) = 'cmov' then
    LCode := Copy(AMnemonic, 5, MaxInt)
  else
    Exit('');
  // the aliases map to one name each
  if (LCode = 'z') then LCode := 'e'
  else if LCode = 'nz' then LCode := 'ne'
  else if (LCode = 'c') or (LCode = 'nae') then LCode := 'b'
  else if (LCode = 'nc') or (LCode = 'nb') then LCode := 'ae'
  else if LCode = 'na' then LCode := 'be'
  else if LCode = 'nbe' then LCode := 'a'
  else if LCode = 'nge' then LCode := 'l'
  else if LCode = 'nl' then LCode := 'ge'
  else if LCode = 'ng' then LCode := 'le'
  else if LCode = 'nle' then LCode := 'g'
  else if LCode = 'pe' then LCode := 'p'
  else if LCode = 'po' then LCode := 'np'
  else if (LCode = 'ecxz') or (LCode = 'rcxz') or (LCode = 'cxz') then LCode := 'cxz';
  if (LCode = 'e') or (LCode = 'ne') or (LCode = 'l') or (LCode = 'ge') or (LCode = 'le') or (LCode = 'g') or (LCode = 'b') or (LCode = 'ae') or
    (LCode = 'be') or (LCode = 'a') or (LCode = 's') or (LCode = 'ns') or (LCode = 'o') or (LCode = 'no') or (LCode = 'p') or (LCode = 'np') or (LCode = 'cxz') then
    Result := LCode;
end;

// a number the way disassemblers write it: 0x1f, 1f (no), 12, -0x8
function ParseNumber(const AText: string; out AValue: Int64): Boolean;
var
  LText: string;
  LNegative: Boolean;
  LValue: UInt64;
  I: Integer;
  C: Char;
begin
  Result := False;
  LText := Trim(AText);
  LNegative := False;
  if (LText <> '') and (LText[1] = '-') then
  begin
    LNegative := True;
    LText := Trim(Copy(LText, 2, MaxInt));
  end;
  if LText = '' then
    Exit;
  LValue := 0;
  if ((Length(LText) > 2) and (LText[1] = '0') and ((LText[2] = 'x') or (LText[2] = 'X'))) or ((Length(LText) > 1) and (LText[1] = '$')) then
  begin
    // 0x1f (Capstone) or $1F (NativeAsm)
    if LText[1] = '$' then
      LText := '0x' + Copy(LText, 2, MaxInt);
    for I := 3 to Length(LText) do
    begin
      C := LText[I];
      if CharInSet(C, ['0'..'9']) then
        LValue := (LValue shl 4) or UInt64(Ord(C) - Ord('0'))
      else if CharInSet(C, ['a'..'f']) then
        LValue := (LValue shl 4) or UInt64(Ord(C) - Ord('a') + 10)
      else if CharInSet(C, ['A'..'F']) then
        LValue := (LValue shl 4) or UInt64(Ord(C) - Ord('A') + 10)
      else
        Exit;
    end;
  end
  else
    for I := 1 to Length(LText) do
    begin
      if not CharInSet(LText[I], ['0'..'9']) then
        Exit;
      LValue := LValue * 10 + UInt64(Ord(LText[I]) - Ord('0'));
    end;
  if LNegative then
    AValue := -Int64(LValue)
  else
    AValue := Int64(LValue);
  Result := True;
end;

function PtrBits(const AWord: string): Integer;
begin
  if AWord = 'byte' then Result := 8
  else if AWord = 'word' then Result := 16
  else if AWord = 'dword' then Result := 32
  else if AWord = 'qword' then Result := 64
  else if (AWord = 'tbyte') or (AWord = 'xword') then Result := 80
  else if AWord = 'xmmword' then Result := 128
  else if AWord = 'ymmword' then Result := 256
  else if AWord = 'fword' then Result := 48
  else Result := 0;
end;

// the text between the brackets: base + index*scale +- disp, or a number
procedure ParseMemoryBody(const ABody: string; var AOperand: TOperand);
var
  LText, LTerm: string;
  LTerms: TArray<string>;
  LNegative, LHasSign: Boolean;
  I, LStart, LStar, LReg, LBits: Integer;
  LHigh: Boolean;
  LNumber: Int64;
  LParts: string;
begin
  AOperand.Base := -1;
  AOperand.Index := -1;
  AOperand.Scale := 1;
  AOperand.Disp := 0;
  LText := LowerCase(StringReplace(ABody, ' ', '', [rfReplaceAll]));
  // split into signed terms
  SetLength(LTerms, 0);
  LStart := 1;
  for I := 2 to Length(LText) + 1 do
    if (I > Length(LText)) or (LText[I] = '+') or (LText[I] = '-') then
    begin
      LTerm := Copy(LText, LStart, I - LStart);
      if LTerm <> '' then
      begin
        SetLength(LTerms, Length(LTerms) + 1);
        LTerms[High(LTerms)] := LTerm;
      end;
      LStart := I;
    end;
  for I := 0 to High(LTerms) do
  begin
    LTerm := LTerms[I];
    LNegative := False;
    LHasSign := False;
    if (LTerm <> '') and (LTerm[1] = '+') then
    begin
      LTerm := Copy(LTerm, 2, MaxInt);
      LHasSign := True;
    end
    else if (LTerm <> '') and (LTerm[1] = '-') then
    begin
      LTerm := Copy(LTerm, 2, MaxInt);
      LNegative := True;
      LHasSign := True;
    end;
    if LHasSign and (LTerm = '') then
      Continue;
    LStar := Pos('*', LTerm);
    if LStar > 0 then
    begin
      LParts := Copy(LTerm, LStar + 1, MaxInt);
      if RegFromName(Copy(LTerm, 1, LStar - 1), LReg, LBits, LHigh) then
      begin
        AOperand.Index := LReg;
        AOperand.Scale := StrToIntDef(LParts, 1);
      end;
    end
    else if LTerm = 'rip' then
      AOperand.Base := RegRip
    else if RegFromName(LTerm, LReg, LBits, LHigh) then
    begin
      if AOperand.Base < 0 then
        AOperand.Base := LReg
      else
        AOperand.Index := LReg;
    end
    else if ParseNumber(LTerm, LNumber) then
    begin
      if LNegative then
        LNumber := -LNumber;
      AOperand.Disp := AOperand.Disp + LNumber;
    end;
  end;
end;

procedure ParseOperand(const AText: string; var AOperand: TOperand);
var
  LText, LWord: string;
  LOpen, LClose, LColon, LSpace: Integer;
  LValue: Int64;
  LBits: Integer;
  LHigh: Boolean;
  LReg: Integer;
begin
  AOperand := Default(TOperand);
  AOperand.Base := -1;
  AOperand.Index := -1;
  AOperand.Scale := 1;
  AOperand.Reg := -1;
  AOperand.Text := Trim(AText);
  LText := LowerCase(Trim(AText));
  if LText = '' then
  begin
    AOperand.Kind := okNone;
    Exit;
  end;
  LOpen := Pos('[', LText);
  if LOpen > 0 then
  begin
    AOperand.Kind := okMem;
    // "dword ptr fs:[eax]", "byte ptr [eax]", "[eax]", "fs:[eax]"
    LClose := Pos(']', LText);
    LColon := Pos(':', Copy(LText, 1, LOpen));
    if LColon > 0 then
      AOperand.Seg := Trim(Copy(LText, 1, LColon - 1));
    LSpace := Pos(' ', LText);
    if (LSpace > 0) and (LSpace < LOpen) then
    begin
      LWord := Copy(LText, 1, LSpace - 1);
      AOperand.MemBits := PtrBits(LWord);
      if AOperand.Seg <> '' then
      begin
        // "dword ptr fs:" : the segment is the last word before the bracket
        AOperand.Seg := Trim(Copy(LText, 1, LOpen - 1));
        LSpace := LastDelimiter(' ', AOperand.Seg);
        AOperand.Seg := Trim(Copy(AOperand.Seg, LSpace + 1, MaxInt));
        if (Length(AOperand.Seg) > 0) and (AOperand.Seg[Length(AOperand.Seg)] = ':') then
          AOperand.Seg := Copy(AOperand.Seg, 1, Length(AOperand.Seg) - 1);
      end;
    end;
    if LClose = 0 then
      LClose := Length(LText) + 1;
    ParseMemoryBody(Copy(LText, LOpen + 1, LClose - LOpen - 1), AOperand);
    Exit;
  end;
  if RegFromName(LText, LReg, LBits, LHigh) then
  begin
    AOperand.Kind := okReg;
    AOperand.Reg := LReg;
    AOperand.Bits := LBits;
    AOperand.High8 := LHigh;
    Exit;
  end;
  if ParseNumber(LText, LValue) then
  begin
    AOperand.Kind := okImm;
    AOperand.Imm := LValue;
    Exit;
  end;
  // another register (segment, xmm, st) or something that is not understood
  AOperand.Kind := okOther;
end;

function ParseInsn(const AAddress: UInt64; const ASize: Integer; const AMnemonicAndOperands: string; out AInsn: TAsmInsn): Boolean;
var
  LText, LMnemonic, LOperands, LPrefix: string;
  LSpace, I, LDepth, LStart: Integer;
  LParts: TArray<string>;
  LTarget: Int64;
begin
  AInsn := Default(TAsmInsn);
  AInsn.Address := AAddress;
  AInsn.Size := ASize;
  AInsn.Text := Trim(AMnemonicAndOperands);
  LText := Trim(AMnemonicAndOperands);
  Result := LText <> '';
  if not Result then
    Exit;
  LText := LowerCase(LText);
  // prefixes written as words in front of the mnemonic
  LPrefix := '';
  repeat
    LSpace := Pos(' ', LText);
    if LSpace = 0 then
      Break;
    LMnemonic := Copy(LText, 1, LSpace - 1);
    if (LMnemonic = 'rep') or (LMnemonic = 'repe') or (LMnemonic = 'repz') or (LMnemonic = 'repne') or (LMnemonic = 'repnz') or (LMnemonic = 'lock') or
      (LMnemonic = 'bnd') or (LMnemonic = 'notrack') then
    begin
      LPrefix := Trim(LPrefix + ' ' + LMnemonic);
      LText := Trim(Copy(LText, LSpace + 1, MaxInt));
    end
    else
      Break;
  until False;
  AInsn.Prefix := LPrefix;
  LSpace := Pos(' ', LText);
  if LSpace = 0 then
  begin
    AInsn.Mnemonic := LText;
    Exit;
  end;
  AInsn.Mnemonic := Copy(LText, 1, LSpace - 1);
  // the disassemblers write a mov with a 64 bit immediate as movabs
  if AInsn.Mnemonic = 'movabs' then
    AInsn.Mnemonic := 'mov';
  LOperands := Trim(Copy(LText, LSpace + 1, MaxInt));
  // split at commas outside brackets
  SetLength(LParts, 0);
  LDepth := 0;
  LStart := 1;
  for I := 1 to Length(LOperands) + 1 do
  begin
    if (I <= Length(LOperands)) and (LOperands[I] = '[') then
      Inc(LDepth)
    else if (I <= Length(LOperands)) and (LOperands[I] = ']') then
      Dec(LDepth);
    if (I > Length(LOperands)) or ((LOperands[I] = ',') and (LDepth = 0)) then
    begin
      SetLength(LParts, Length(LParts) + 1);
      LParts[High(LParts)] := Trim(Copy(LOperands, LStart, I - LStart));
      LStart := I + 1;
    end;
  end;
  AInsn.OpCount := Length(LParts);
  if AInsn.OpCount > 3 then
    AInsn.OpCount := 3;
  for I := 0 to AInsn.OpCount - 1 do
    ParseOperand(LParts[I], AInsn.Ops[I]);
  // branches and calls with a direct target: the number is the absolute address
  if (AInsn.OpCount = 1) and (AInsn.Ops[0].Kind = okImm) and ((AInsn.Mnemonic = 'call') or (AInsn.Mnemonic = 'jmp') or IsCondJump(AInsn.Mnemonic) or
    (Copy(AInsn.Mnemonic, 1, 4) = 'loop')) then
  begin
    LTarget := AInsn.Ops[0].Imm;
    AInsn.Ops[0].Kind := okRel;
    AInsn.Ops[0].Target := UInt64(LTarget);
  end;
end;

end.
