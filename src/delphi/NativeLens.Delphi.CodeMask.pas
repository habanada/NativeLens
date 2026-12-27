// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.CodeMask;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Which bytes of a piece of code depend on where it was linked or loaded. Two builds of the same routine (another link layout, another Delphi project that uses the
// same RTL/VCL code, an image that was loaded at another address) differ exactly in these bytes: the distance of a call or jump (E8, E9, 0F 8x), an absolute
// address (32 bit: the displacement of [abs32], the immediate of MOV/PUSH/CMP with an address, MOV from or to an absolute address), and a RIP-relative displacement (64 bit).
// The instructions are cut apart with a small length decoder (no disassembler); an instruction that is not known ends the decoding, and the rest of the bytes stay
// as they are (so the result is cautious: a miss is possible, a false equality is not made).
// The test whether a 32 bit value is an address is the same for every image (a value from 0x00400000 up to 0x7FFFFFFF), so that a routine from one build and the
// same routine from another build are cut and masked in the same way, whatever the image bases are.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  // addresses of programs and DLLs on 32 bit Windows
  AddressLow32 = $00400000;
  AddressHigh32 = $80000000;

type
  TCodeMaskKind = (cmRelative, cmAbsolute, cmRipRelative);

  TCodeField = record
    Pos: Integer;          // offset of the first byte of the field in the code
    Size: Integer;         // 4 or 8
    Kind: TCodeMaskKind;
  end;

  TCodeInstruction = record
    Length: Integer;
    FieldCount: Integer;
    Fields: array[0..1] of TCodeField;
  end;

// Decodes one instruction at Code[Pos] (the bytes up to Code[Limit - 1] may be read). Width is 4 for 32 bit code and 8 for 64 bit code. False for an
// instruction that is not known (or cut off by the limit).
function DecodeCodeInstruction(const Code: TBytes; Pos, Limit, Width: Integer; out Insn: TCodeInstruction): Boolean;

// Masks the address-dependent bytes among Code[Start .. Start + Count - 1]: Masked has Count bytes (the masked ones are 0), Mask has Count bytes (1 = masked).
// The instructions are followed from Start, so Start must be the first byte of an instruction (the start of a routine). Returns the number of masked bytes.
function MaskCode(const Code: TBytes; Start, Count, Limit, Width: Integer; out Masked, Mask: TBytes): Integer;

implementation

function RD32(const C: TBytes; P: Integer): Cardinal;
begin
  Result := Cardinal(C[P]) or (Cardinal(C[P + 1]) shl 8) or (Cardinal(C[P + 2]) shl 16) or (Cardinal(C[P + 3]) shl 24);
end;

function DecodeCodeInstruction(const Code: TBytes; Pos, Limit, Width: Integer; out Insn: TCodeInstruction): Boolean;
var
  P, Start: Integer;
  B, Op2, Rex, ModRM, Sib, Mode, Rm, RegOp: Integer;
  OpSize16, RexW, HasModRM: Boolean;
  ImmSize, ImmAt: Integer;
  ImmIsAddress: Boolean;

  procedure AddField(At, Size: Integer; Kind: TCodeMaskKind);
  begin
    if Insn.FieldCount < 2 then
    begin
      Insn.Fields[Insn.FieldCount].Pos := At - Start;
      Insn.Fields[Insn.FieldCount].Size := Size;
      Insn.Fields[Insn.FieldCount].Kind := Kind;
      Inc(Insn.FieldCount);
    end;
  end;

  // the mod/rm byte with SIB and displacement; the displacement field is noted if it can hold an address
  function ReadModRM: Boolean;
  var
    Base: Integer;
  begin
    Result := False;
    if P >= Limit then Exit;
    ModRM := Code[P];
    Inc(P);
    Mode := ModRM shr 6;
    RegOp := (ModRM shr 3) and 7;
    Rm := ModRM and 7;
    if Mode = 3 then Exit(True);
    if Rm = 4 then
    begin
      if P >= Limit then Exit;
      Sib := Code[P];
      Inc(P);
      Base := Sib and 7;
      if (Mode = 0) and (Base = 5) then
      begin
        if P + 4 > Limit then Exit;
        // an absolute 32 bit address with an index: a global array
        if (Width = 4) and (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
        Inc(P, 4);
      end
      else if Mode = 1 then
      begin
        if P + 1 > Limit then Exit;
        Inc(P);
      end
      else if Mode = 2 then
      begin
        if P + 4 > Limit then Exit;
        // base register plus the address of a global (a table, a constant): the displacement is the address
        if (Width = 4) and (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
        Inc(P, 4);
      end;
    end
    else if (Mode = 0) and (Rm = 5) then
    begin
      if P + 4 > Limit then Exit;
      if Width = 8 then AddField(P, 4, cmRipRelative)
      else if (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
      Inc(P, 4);
    end
    else if Mode = 1 then
    begin
      if P + 1 > Limit then Exit;
      Inc(P);
    end
    else if Mode = 2 then
    begin
      if P + 4 > Limit then Exit;
      if (Width = 4) and (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
      Inc(P, 4);
    end;
    Result := True;
  end;

  // an immediate of Size bytes; a 32 bit value that looks like an address is noted
  function ReadImm(Size: Integer; MayBeAddress: Boolean): Boolean;
  begin
    Result := P + Size <= Limit;
    if not Result then Exit;
    if MayBeAddress and (Size = 4) and (Width = 4) and (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
    Inc(P, Size);
  end;

  function ImmZ: Integer;
  begin
    if OpSize16 and not RexW then Result := 2 else Result := 4;
  end;

begin
  Insn.Length := 0;
  Insn.FieldCount := 0;
  Result := False;
  Start := Pos;
  P := Pos;
  OpSize16 := False;
  RexW := False;
  Rex := 0;
  // prefixes (and REX in 64 bit code)
  while P < Limit do
  begin
    B := Code[P];
    if (B = $26) or (B = $2E) or (B = $36) or (B = $3E) or (B = $64) or (B = $65) or (B = $F0) or (B = $F2) or (B = $F3) then Inc(P)
    else if B = $66 then
    begin
      OpSize16 := True;
      Inc(P);
    end
    else if B = $67 then Exit
    else Break;
    if P - Start > 4 then Exit;
  end;
  if P >= Limit then Exit;
  if (Width = 8) and ((Code[P] and $F0) = $40) then
  begin
    Rex := Code[P];
    RexW := (Rex and 8) <> 0;
    Inc(P);
    if P >= Limit then Exit;
  end;
  B := Code[P];
  Inc(P);
  HasModRM := False;
  ImmSize := 0;
  ImmIsAddress := False;
  case B of
    $00..$3F:
      begin
        if B = $0F then
        begin
          if P >= Limit then Exit;
          Op2 := Code[P];
          Inc(P);
          case Op2 of
            $05, $06, $07, $08, $09, $0B, $30..$37, $77, $A0, $A1, $A2, $A8, $A9, $AA, $C8..$CF: ;
            $80..$8F:
              begin
                if P + 4 > Limit then Exit;
                AddField(P, 4, cmRelative);
                Inc(P, 4);
              end;
            $38:
              begin
                if P >= Limit then Exit;
                Inc(P);
                HasModRM := True;
              end;
            $3A:
              begin
                if P >= Limit then Exit;
                Inc(P);
                HasModRM := True;
                ImmSize := 1;
              end;
            $70..$73, $A4, $AC, $BA, $C2, $C4..$C6, $0F:
              begin
                HasModRM := True;
                ImmSize := 1;
              end;
          else
            HasModRM := True;
          end;
        end
        else
          case B and 7 of
            0..3: HasModRM := True;
            4: ImmSize := 1;
            5:
              begin
                ImmSize := ImmZ;
                ImmIsAddress := True;
              end;
          end;
      end;
    $40..$4F:
      if Width = 8 then Exit;
    $50..$5F: ;
    $60, $61: ;
    $62:
      if Width = 8 then Exit else HasModRM := True;
    $63: HasModRM := True;
    $68:
      begin
        ImmSize := ImmZ;
        ImmIsAddress := True;
      end;
    $69:
      begin
        HasModRM := True;
        ImmSize := ImmZ;
      end;
    $6A: ImmSize := 1;
    $6B:
      begin
        HasModRM := True;
        ImmSize := 1;
      end;
    $6C..$6F: ;
    $70..$7F: ImmSize := 1;
    $80, $82, $83:
      begin
        HasModRM := True;
        ImmSize := 1;
      end;
    $81:
      begin
        HasModRM := True;
        ImmSize := ImmZ;
        ImmIsAddress := True;
      end;
    $84..$8F: HasModRM := True;
    $90..$99: ;
    $9B..$9F: ;
    $A0..$A3:
      begin
        // a MOV from or to an absolute address
        if Width = 4 then
        begin
          if P + 4 > Limit then Exit;
          if (RD32(Code, P) >= AddressLow32) and (RD32(Code, P) < AddressHigh32) then AddField(P, 4, cmAbsolute);
          Inc(P, 4);
        end
        else
        begin
          if P + 8 > Limit then Exit;
          AddField(P, 8, cmAbsolute);
          Inc(P, 8);
        end;
      end;
    $A4..$A7: ;
    $A8: ImmSize := 1;
    $A9: ImmSize := ImmZ;
    $AA..$AF: ;
    $B0..$B7: ImmSize := 1;
    $B8..$BF:
      begin
        if RexW then
        begin
          if P + 8 > Limit then Exit;
          Inc(P, 8);
        end
        else
        begin
          ImmSize := ImmZ;
          ImmIsAddress := True;
        end;
      end;
    $C0, $C1, $C6:
      begin
        HasModRM := True;
        ImmSize := 1;
      end;
    $C2: ImmSize := 2;
    $C3: ;
    $C4, $C5:
      if Width = 8 then Exit else HasModRM := True;
    $C7:
      begin
        HasModRM := True;
        ImmSize := ImmZ;
        ImmIsAddress := True;
      end;
    $C8: ImmSize := 3;
    $C9: ;
    $CA: ImmSize := 2;
    $CB, $CC: ;
    $CD: ImmSize := 1;
    $CE, $CF: ;
    $D0..$D3: HasModRM := True;
    $D4, $D5: ImmSize := 1;
    $D6, $D7: ;
    $D8..$DF: HasModRM := True;
    $E0..$E7: ImmSize := 1;
    $E8, $E9:
      begin
        if P + 4 > Limit then Exit;
        AddField(P, 4, cmRelative);
        Inc(P, 4);
      end;
    $EB: ImmSize := 1;
    $EC..$EF: ;
    $F1, $F4, $F5: ;
    $F6, $F7: HasModRM := True;
    $F8..$FD: ;
    $FE, $FF: HasModRM := True;
  else
    Exit;
  end;
  if HasModRM then
  begin
    if not ReadModRM then Exit;
    // F6 and F7 have an immediate in the forms TEST (reg 0 and 1)
    if ((B = $F6) or (B = $F7)) and (RegOp < 2) then
    begin
      if B = $F6 then ImmSize := 1 else ImmSize := ImmZ;
    end;
  end;
  ImmAt := P;
  if ImmSize > 0 then
    if not ReadImm(ImmSize, ImmIsAddress) then Exit;
  Insn.Length := P - Start;
  Result := ImmAt >= 0;
end;

function MaskCode(const Code: TBytes; Start, Count, Limit, Width: Integer; out Masked, Mask: TBytes): Integer;
var
  Pos, I, K, At: Integer;
  Insn: TCodeInstruction;
begin
  Result := 0;
  SetLength(Masked, Count);
  SetLength(Mask, Count);
  if (Start < 0) or (Start + Count > Length(Code)) or (Count <= 0) then Exit;
  if Limit > Length(Code) then Limit := Length(Code);
  Move(Code[Start], Masked[0], Count);
  FillChar(Mask[0], Count, 0);
  Pos := Start;
  while Pos < Start + Count do
  begin
    if not DecodeCodeInstruction(Code, Pos, Limit, Width, Insn) then Break;
    for I := 0 to Insn.FieldCount - 1 do
      for K := 0 to Insn.Fields[I].Size - 1 do
      begin
        At := Pos + Insn.Fields[I].Pos + K - Start;
        if (At >= 0) and (At < Count) and (Mask[At] = 0) then
        begin
          Mask[At] := 1;
          Masked[At] := 0;
          Inc(Result);
        end;
      end;
    Inc(Pos, Insn.Length);
  end;
end;

end.
