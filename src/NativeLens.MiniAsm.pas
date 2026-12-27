// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.MiniAsm;

// A small assembler for code patches: raw hex bytes and the handful of instructions that
// patches usually need (nop, int3, ret, jmp, call, mov/xor/push/pop of a register). Several
// instructions are separated by ';'. It is not a general assembler.

interface

uses
  System.SysUtils;

// AAddress is the address of the first byte (needed for relative jumps and calls); targets
// are hexadecimal addresses: values from AImageBase on are virtual addresses, smaller ones RVAs.
function AssemblePatch(const AText: string; const AAddress, AImageBase: UInt64; const AIs64: Boolean;
  out ABytes: TBytes; out AError: string): Boolean;

implementation

uses
  System.Classes, System.StrUtils, System.Math;

const
  Regs32: array[0..7] of string = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi');
  Regs64: array[0..7] of string = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi');

function RegIndex(const AName: string; out ARex: Boolean): Integer;
var
  I: Integer;
begin
  ARex := False;
  for I := 0 to 7 do
    if SameText(AName, Regs32[I]) then
      Exit(I);
  for I := 0 to 7 do
    if SameText(AName, Regs64[I]) then
    begin
      ARex := True;
      Exit(I);
    end;
  Result := -1;
end;

function ParseNumber(const AText: string; out AValue: UInt64): Boolean;
var
  LText: string;
begin
  LText := Trim(AText);
  if StartsText('0x', LText) then
    LText := Copy(LText, 3, MaxInt)
  else if EndsText('h', LText) then
    LText := Copy(LText, 1, Length(LText) - 1);
  Result := (LText <> '') and TryStrToUInt64('$' + LText, AValue);
end;

procedure Append(var ABytes: TBytes; const AData: array of Byte);
var
  I, LStart: Integer;
begin
  LStart := Length(ABytes);
  SetLength(ABytes, LStart + Length(AData));
  for I := 0 to High(AData) do
    ABytes[LStart + I] := AData[I];
end;

procedure AppendU32(var ABytes: TBytes; const AValue: Cardinal);
begin
  Append(ABytes, [Byte(AValue), Byte(AValue shr 8), Byte(AValue shr 16), Byte(AValue shr 24)]);
end;

function HexBytes(const AText: string; var ABytes: TBytes): Boolean;
var
  LText: string;
  I: Integer;
  LValue: Integer;
begin
  Result := False;
  LText := StringReplace(StringReplace(LowerCase(Trim(AText)), '0x', '', [rfReplaceAll]), ' ', '', [rfReplaceAll]);
  if (LText = '') or (Length(LText) mod 2 <> 0) then
    Exit;
  I := 1;
  while I < Length(LText) do
  begin
    if not TryStrToInt('$' + Copy(LText, I, 2), LValue) then
      Exit;
    Append(ABytes, [Byte(LValue)]);
    Inc(I, 2);
  end;
  Result := True;
end;

function LooksLikeHexBytes(const AText: string): Boolean;
var
  LText: string;
  C: Char;
begin
  LText := StringReplace(Trim(AText), ' ', '', [rfReplaceAll]);
  Result := LText <> '';
  for C in LowerCase(LText) do
    if not CharInSet(C, ['0'..'9', 'a'..'f', 'x']) then
      Exit(False);
  // 'add' or 'dec' style words are mnemonics, not bytes; a mnemonic never has only hex digits and pairs
  if Result and (Length(StringReplace(LText, '0x', '', [rfReplaceAll])) mod 2 <> 0) then
    Result := False;
end;

function AssembleOne(const ALine: string; const AAddress, AImageBase: UInt64; const AIs64: Boolean;
  var ABytes: TBytes; out AError: string): Boolean;
var
  LLine, LMnemonic, LOperands, LLeft, LRight: string;
  LSpace, LComma, LIndex, LIndex2, I, LCount: Integer;
  LRex, LRex2: Boolean;
  LValue, LTarget: UInt64;
  LRel: Int64;
  LStart: Integer;
begin
  Result := False;
  AError := '';
  LLine := Trim(ALine);
  if LLine = '' then
    Exit(True);
  LStart := Length(ABytes);
  LSpace := Pos(' ', LLine);
  if LSpace > 0 then
  begin
    LMnemonic := LowerCase(Copy(LLine, 1, LSpace - 1));
    LOperands := Trim(Copy(LLine, LSpace + 1, MaxInt));
  end
  else
  begin
    LMnemonic := LowerCase(LLine);
    LOperands := '';
  end;
  if LMnemonic = 'nop' then
  begin
    LCount := 1;
    if LOperands <> '' then
      if not TryStrToInt(LOperands, LCount) or (LCount < 1) or (LCount > 4096) then
      begin
        AError := 'nop takes a count from 1 to 4096';
        Exit;
      end;
    for I := 1 to LCount do
      Append(ABytes, [$90]);
  end
  else if LMnemonic = 'int3' then
    Append(ABytes, [$CC])
  else if LMnemonic = 'ret' then
  begin
    if LOperands = '' then
      Append(ABytes, [$C3])
    else if ParseNumber(LOperands, LValue) and (LValue <= $FFFF) then
      Append(ABytes, [$C2, Byte(LValue), Byte(LValue shr 8)])
    else
    begin
      AError := 'ret takes no operand or a 16-bit hexadecimal count';
      Exit;
    end;
  end
  else if LMnemonic = 'leave' then
    Append(ABytes, [$C9])
  else if LMnemonic = 'ud2' then
    Append(ABytes, [$0F, $0B])
  else if LMnemonic = 'syscall' then
    Append(ABytes, [$0F, $05])
  else if (LMnemonic = 'jmp') or (LMnemonic = 'call') then
  begin
    if not ParseNumber(LOperands, LTarget) then
    begin
      AError := LMnemonic + ' needs a hexadecimal target address';
      Exit;
    end;
    if LTarget < AImageBase then
      LTarget := LTarget + AImageBase;
    LRel := Int64(LTarget) - (Int64(AAddress) + LStart + 5);
    if (LRel < Low(Integer)) or (LRel > High(Integer)) then
    begin
      AError := 'The target is out of range of a 32-bit relative jump';
      Exit;
    end;
    Append(ABytes, [Byte(IfThen(LMnemonic = 'jmp', $E9, $E8))]);
    AppendU32(ABytes, Cardinal(Integer(LRel)));
  end
  else if (LMnemonic = 'push') or (LMnemonic = 'pop') then
  begin
    LIndex := RegIndex(LOperands, LRex);
    if LIndex >= 0 then
      Append(ABytes, [Byte(IfThen(LMnemonic = 'push', $50, $58) + LIndex)])
    else if (LMnemonic = 'push') and ParseNumber(LOperands, LValue) and (LValue <= $FFFFFFFF) then
    begin
      Append(ABytes, [$68]);
      AppendU32(ABytes, Cardinal(LValue));
    end
    else
    begin
      AError := LMnemonic + ' takes a register' + IfThen(LMnemonic = 'push', ' or a 32-bit value', '');
      Exit;
    end;
  end
  else if (LMnemonic = 'inc') or (LMnemonic = 'dec') then
  begin
    LIndex := RegIndex(LOperands, LRex);
    if LIndex < 0 then
    begin
      AError := LMnemonic + ' takes a register';
      Exit;
    end;
    if LRex then
      Append(ABytes, [$48]);
    Append(ABytes, [$FF, Byte(IfThen(LMnemonic = 'inc', $C0, $C8) + LIndex)]);
  end
  else if (LMnemonic = 'mov') or (LMnemonic = 'xor') then
  begin
    LComma := Pos(',', LOperands);
    if LComma < 2 then
    begin
      AError := LMnemonic + ' needs two operands';
      Exit;
    end;
    LLeft := Trim(Copy(LOperands, 1, LComma - 1));
    LRight := Trim(Copy(LOperands, LComma + 1, MaxInt));
    LIndex := RegIndex(LLeft, LRex);
    if LIndex < 0 then
    begin
      AError := 'The first operand must be a register';
      Exit;
    end;
    LIndex2 := RegIndex(LRight, LRex2);
    if LIndex2 >= 0 then
    begin
      if LRex <> LRex2 then
      begin
        AError := 'Both registers must have the same size';
        Exit;
      end;
      if LRex then
        Append(ABytes, [$48]);
      // mov r/m,r = 89, xor r/m,r = 31; ModRM 11 reg rm
      Append(ABytes, [Byte(IfThen(LMnemonic = 'mov', $89, $31)), Byte($C0 or (LIndex2 shl 3) or LIndex)]);
    end
    else if (LMnemonic = 'mov') and ParseNumber(LRight, LValue) then
    begin
      if LRex then
      begin
        if LValue <= $FFFFFFFF then
        begin
          // mov r64, imm32 (sign extended): REX.W C7 /0
          Append(ABytes, [$48, $C7, Byte($C0 + LIndex)]);
          AppendU32(ABytes, Cardinal(LValue));
        end
        else
        begin
          Append(ABytes, [$48, Byte($B8 + LIndex)]);
          AppendU32(ABytes, Cardinal(LValue));
          AppendU32(ABytes, Cardinal(LValue shr 32));
        end;
      end
      else
      begin
        if LValue > $FFFFFFFF then
        begin
          AError := 'The value does not fit a 32-bit register';
          Exit;
        end;
        Append(ABytes, [Byte($B8 + LIndex)]);
        AppendU32(ABytes, Cardinal(LValue));
      end;
    end
    else
    begin
      AError := 'The second operand must be a register' + IfThen(LMnemonic = 'mov', ' or a hexadecimal value', '');
      Exit;
    end;
  end
  else
  begin
    AError := 'Unknown instruction: ' + LMnemonic + ' (use hex bytes for anything else)';
    Exit;
  end;
  Result := Length(ABytes) > LStart;
end;

function AssemblePatch(const AText: string; const AAddress, AImageBase: UInt64; const AIs64: Boolean;
  out ABytes: TBytes; out AError: string): Boolean;
var
  LParts: TArray<string>;
  LPart: string;
  LBytes: TBytes;
begin
  Result := False;
  ABytes := nil;
  AError := '';
  if Trim(AText) = '' then
  begin
    AError := 'Nothing to assemble';
    Exit;
  end;
  if LooksLikeHexBytes(AText) then
  begin
    if not HexBytes(AText, ABytes) then
    begin
      AError := 'The hex bytes are not valid';
      Exit;
    end;
    Exit(Length(ABytes) > 0);
  end;
  LParts := AText.Replace(#13, ';').Replace(#10, ';').Split([';']);
  LBytes := nil;
  for LPart in LParts do
  begin
    if Trim(LPart) = '' then
      Continue;
    if not AssembleOne(LPart, AAddress, AImageBase, AIs64, LBytes, AError) then
      Exit;
  end;
  ABytes := LBytes;
  Result := Length(ABytes) > 0;
  if not Result and (AError = '') then
    AError := 'Nothing to assemble';
end;

end.
