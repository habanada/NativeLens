// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.CodeInfer;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What can be told from the machine code of a routine without a disassembler:
//  * the calling convention and the parameters of a routine that has no RTTI signature. Delphi passes the first three parameters in EAX, EDX and ECX (convention
//    "register"; 64 bit: RCX, RDX, R8 and R9 as in the Microsoft convention), the rest on the stack; a register that is read before it is written, in the first
//    instructions up to the first call, is a parameter; RET n tells how many bytes of parameters the routine removes from the stack.
//  * the fields of a class that RTTI does not name: in a method, the register that holds Self (EAX, 64 bit RCX) is followed through the first instructions
//    (copies into other registers included); [Self + offset] is a field, with the size of the access and whether it was written.
// A small decoder with the register effects of the common instructions; an instruction that it does not know ends the analysis of that routine.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Image, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti;

type
  TInsnKind = (ikOther, ikCall, ikRet, ikJmp, ikJcc);

  TInferInsn = record
    Len: Integer;
    Kind: TInsnKind;
    Reads, Writes: Cardinal;         // bit per register 0..15 (eax ecx edx ebx esp ebp esi edi, r8..r15)
    RetBytes: Integer;               // RET n
    HasMem: Boolean;
    MemBase, MemIndex: Integer;      // register or -1; -2 = RIP
    MemDisp: Int64;
    MemSize: Integer;                // bytes accessed; 0 = not known or only the address (LEA)
    MemWrite: Boolean;
    MovFrom, MovTo: Integer;         // a copy between registers, otherwise -1
    TargetKnown: Boolean;
  end;

  TCallInfo = record
    Valid: Boolean;                  // the first instructions could be read
    Convention: string;              // register, stdcall/pascal/safecall, cdecl or none, x64
    RegParams: Integer;              // parameters in registers (the highest of the parameter registers that is read first)
    RegMask: Cardinal;               // the parameter registers read first
    StackBytes: Integer;             // bytes removed by RET n (32 bit)
    StackParams: Integer;            // stack parameters read through EBP (32 bit, plain RET)
    Note: string;
    Why: string;                     // what stopped the analysis (for the diagnosis: set debug.diag in settings.json)
  end;

  TInferredField = record
    Offset: Cardinal;
    Size: Integer;                   // the biggest access; 0 if only the address was taken
    ReadCount, WriteCount: Integer;
    Methods: Integer;                // in how many methods
    FirstMethod: Cardinal;           // the RVA of the first method that touched it
  end;

function AnalyzeInsn(const Code: TBytes; Pos, Limit, Width: Integer; out Insn: TInferInsn): Boolean;

// The convention of the routine at RVA (Image.Width tells 32 or 64 bit). RoutineEnd is the RVA where the routine ends (the next start), or 0.
function InferCallInfo(Image: TDelphiImage; RVA, RoutineEnd: Cardinal): TCallInfo;

// The accesses [Self + offset] of the method at RVA, added to Fields (sorted by offset; Offset >= MinOffset only). IsMethodWithSelf: the first parameter is Self.
procedure CollectSelfFields(Image: TDelphiImage; RVA, RoutineEnd: Cardinal; MinOffset, MaxOffset: Cardinal; var Fields: TArray<TInferredField>);

function InferredSizeText(Size: Integer): string;

// the first routine start behind RVA (the starts are in ascending order), 0 if there is none
function NextRoutineStart(const Starts: TArray<Cardinal>; RVA: Cardinal): Cardinal;

// Fills the gaps that RTTI leaves in the layout of the classes with the fields that the code of their methods uses (the virtual slots that the class introduces or
// overrides, the methods of its extended RTTI). Starts: the starts of all routines (ascending), to find where a method ends. Returns the number of fields found.
function RefineLayoutFromCode(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; var Rtti: TDelphiRttiReport; const Starts: TArray<Cardinal>): Integer;

implementation

uses NativeLens.Delphi.Binary, {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  REG_EAX = 0; REG_ECX = 1; REG_EDX = 2; REG_EBX = 3; REG_ESP = 4; REG_EBP = 5; REG_ESI = 6; REG_EDI = 7;

function Bit(Reg: Integer): Cardinal;
begin
  if (Reg >= 0) and (Reg < 16) then Result := Cardinal(1) shl Reg else Result := 0;
end;

function AnalyzeInsn(const Code: TBytes; Pos, Limit, Width: Integer; out Insn: TInferInsn): Boolean;
var
  P, Start, B, Op2: Integer;
  OpSize16, RexW, HasRep: Boolean;
  Rex, ModRM, Mode, RegF, RmF: Integer;
  Sz: Integer;
  MemRead: Boolean;

  procedure R(Reg: Integer); begin Insn.Reads := Insn.Reads or Bit(Reg); end;
  procedure W(Reg: Integer); begin Insn.Writes := Insn.Writes or Bit(Reg); end;

  function ImmSize: Integer;
  begin
    if OpSize16 and not RexW then Result := 2 else Result := 4;
  end;

  function OperandSize(Byte: Boolean): Integer;
  begin
    if Byte then Result := 1
    else if RexW then Result := 8
    else if OpSize16 then Result := 2
    else Result := 4;
  end;

  // mod/rm: the registers of the address are read; Mem* describe the memory operand
  function ReadModRM: Boolean;
  var
    Sib, Base, Index, Scale: Integer;
    Disp: Int64;
  begin
    Result := False;
    if P >= Limit then Exit;
    ModRM := Code[P];
    Inc(P);
    Mode := ModRM shr 6;
    RegF := ((ModRM shr 3) and 7) or ((Rex and 4) shl 1);
    RmF := (ModRM and 7) or ((Rex and 1) shl 3);
    Insn.HasMem := False;
    if Mode = 3 then Exit(True);
    Insn.HasMem := True;
    Insn.MemBase := -1;
    Insn.MemIndex := -1;
    Disp := 0;
    if (ModRM and 7) = 4 then
    begin
      if P >= Limit then Exit;
      Sib := Code[P];
      Inc(P);
      Base := (Sib and 7) or ((Rex and 1) shl 3);
      Index := ((Sib shr 3) and 7) or ((Rex and 2) shl 2);
      Scale := Sib shr 6;
      if Index <> 4 then Insn.MemIndex := Index;
      if ((Sib and 7) = 5) and (Mode = 0) then
      begin
        if P + 4 > Limit then Exit;
        Disp := Int32(Cardinal(ReadLE(Code, P, 4)));
        Inc(P, 4);
      end
      else Insn.MemBase := Base;
    end
    else if (Mode = 0) and ((ModRM and 7) = 5) then
    begin
      if P + 4 > Limit then Exit;
      Disp := Int32(Cardinal(ReadLE(Code, P, 4)));
      Inc(P, 4);
      if Width = 8 then Insn.MemBase := -2;
    end
    else Insn.MemBase := RmF;
    if Mode = 1 then
    begin
      if P + 1 > Limit then Exit;
      Disp := ShortInt(Code[P]);
      Inc(P);
    end
    else if Mode = 2 then
    begin
      if P + 4 > Limit then Exit;
      Disp := Int32(Cardinal(ReadLE(Code, P, 4)));
      Inc(P, 4);
    end;
    Insn.MemDisp := Disp;
    if Insn.MemBase >= 0 then R(Insn.MemBase);
    if Insn.MemIndex >= 0 then R(Insn.MemIndex);
    Result := True;
  end;

  procedure RmRead(ASize: Integer);
  begin
    if Mode = 3 then R(RmF)
    else
    begin
      Insn.MemSize := ASize;
      MemRead := True;
    end;
  end;

  procedure RmWrite(ASize: Integer);
  begin
    if Mode = 3 then W(RmF)
    else
    begin
      Insn.MemSize := ASize;
      Insn.MemWrite := True;
    end;
  end;

  function Imm(Count: Integer): Boolean;
  begin
    Result := P + Count <= Limit;
    if Result then Inc(P, Count);
  end;

begin
  FillChar(Insn, SizeOf(Insn), 0);
  Insn.MemBase := -1;
  Insn.MemIndex := -1;
  Insn.MovFrom := -1;
  Insn.MovTo := -1;
  Result := False;
  Start := Pos;
  P := Pos;
  OpSize16 := False;
  RexW := False;
  HasRep := False;
  Rex := 0;
  MemRead := False;
  ModRM := 0;
  Mode := 0;
  RegF := 0;
  RmF := 0;
  Sz := 0;
  Op2 := 0;
  B := 0;
  while P < Limit do
  begin
    B := Code[P];
    if (B = $26) or (B = $2E) or (B = $36) or (B = $3E) or (B = $64) or (B = $65) or (B = $F0) or (B = $F2) then Inc(P)
    else if B = $F3 then
    begin
      HasRep := True;
      Inc(P);
    end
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
  Sz := OperandSize(False);
  case B of
    $00..$3F:
      begin
        if B = $0F then
        begin
          if P >= Limit then Exit;
          Op2 := Code[P];
          Inc(P);
          case Op2 of
            $1F, $18..$1E:
              if not ReadModRM then Exit;
            $0B: ;
            $31:
              begin
                W(REG_EAX);
                W(REG_EDX);
              end;
            $A2:
              begin
                R(REG_EAX); R(REG_ECX); W(REG_EAX); W(REG_EBX); W(REG_ECX); W(REG_EDX);
              end;
            $80..$8F:
              begin
                if P + 4 > Limit then Exit;
                Inc(P, 4);
                Insn.Kind := ikJcc;
              end;
            $90..$9F:
              begin
                if not ReadModRM then Exit;
                RmWrite(1);
              end;
            $40..$4F:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                R(RegF);
                W(RegF);
              end;
            $B6, $B7, $BE, $BF:
              begin
                if not ReadModRM then Exit;
                if (Op2 and 1) = 0 then RmRead(1) else RmRead(2);
                W(RegF);
              end;
            $AF:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                R(RegF);
                W(RegF);
              end;
            $A3, $AB, $B3, $BB:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                R(RegF);
                if Op2 <> $A3 then RmWrite(Sz);
              end;
            $BA:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                if RegF and 7 >= 5 then RmWrite(Sz);
                if not Imm(1) then Exit;
              end;
            $A4, $AC:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                RmWrite(Sz);
                R(RegF);
                if not Imm(1) then Exit;
              end;
            $A5, $AD:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                RmWrite(Sz);
                R(RegF);
                R(REG_ECX);
              end;
            $B0, $B1, $C0, $C1:
              begin
                if not ReadModRM then Exit;
                RmRead(Sz);
                RmWrite(Sz);
                R(RegF);
                W(RegF);
                if (Op2 = $B0) or (Op2 = $B1) then
                begin
                  R(REG_EAX);
                  W(REG_EAX);
                end;
              end;
            $C8..$CF: R(Op2 and 7);
            // SSE and friends: the memory operand is an access of a size that is not told here; the general registers that these use
            $2A:
              begin
                if not ReadModRM then Exit;
                if Mode = 3 then R(RmF) else RmRead(0);
              end;
            $2C, $2D:
              begin
                if not ReadModRM then Exit;
                if Mode <> 3 then RmRead(0);
                W(RegF);
              end;
            $50, $D7:
              begin
                if not ReadModRM then Exit;
                W(RegF);
              end;
            $6E:
              begin
                if not ReadModRM then Exit;
                RmRead(4);
              end;
            $7E:
              begin
                if not ReadModRM then Exit;
                if (Mode = 3) and (Rex = 0) and (not OpSize16) then
                else if Mode = 3 then W(RmF)
                else RmWrite(0);
              end;
            $10..$17, $28, $29, $2B, $2E, $2F, $51..$6D, $6F, $74..$7D, $7F, $C2, $C6, $D0..$D6, $D8..$FF:
              begin
                if not ReadModRM then Exit;
                if Mode <> 3 then
                begin
                  Insn.MemSize := 0;
                  // stores: MOVUPS/MOVAPS/MOVSS/MOVSD (0F 11), MOVAPS (0F 29), MOVNTPS, MOVQ (0F D6), MOVDQA/MOVDQU (0F 7F)
                  if (Op2 = $11) or (Op2 = $29) or (Op2 = $2B) or (Op2 = $D6) or (Op2 = $7F) or (Op2 = $13) or (Op2 = $17) then Insn.MemWrite := True
                  else MemRead := True;
                end;
                if (Op2 = $C2) or (Op2 = $C6) then
                  if not Imm(1) then Exit;
              end;
            $70..$73:
              begin
                if not ReadModRM then Exit;
                if not Imm(1) then Exit;
              end;
          else
            Exit;
          end;
        end
        else
          case B and 7 of
            0, 1, 2, 3:
              begin
                if not ReadModRM then Exit;
                // 0 and 1: [rm] op= reg; 2 and 3: reg op= [rm]; byte form when bit 0 is clear
                Sz := OperandSize((B and 1) = 0);
                if (B and 7) < 2 then
                begin
                  RmRead(Sz);
                  R(RegF);
                  if (B shr 3) <> 7 then RmWrite(Sz);
                  // XOR r,r and SUB r,r only write
                  if (Mode = 3) and (RmF = RegF) and (((B shr 3) = 6) or ((B shr 3) = 5)) then
                  begin
                    Insn.Reads := Insn.Reads and not Bit(RmF);
                  end;
                end
                else
                begin
                  RmRead(Sz);
                  R(RegF);
                  if (B shr 3) <> 7 then W(RegF);
                  if (Mode = 3) and (RmF = RegF) and (((B shr 3) = 6) or ((B shr 3) = 5)) then
                  begin
                    Insn.Reads := Insn.Reads and not Bit(RmF);
                  end;
                end;
              end;
            4:
              begin
                R(REG_EAX);
                if (B shr 3) <> 7 then W(REG_EAX);
                if not Imm(1) then Exit;
              end;
            5:
              begin
                R(REG_EAX);
                if (B shr 3) <> 7 then W(REG_EAX);
                if not Imm(ImmSize) then Exit;
              end;
          end;
      end;
    $40..$4F:
      if Width = 8 then Exit
      else
      begin
        R(B and 7);
        W(B and 7);
      end;
    $50..$57: R((B and 7) or ((Rex and 1) shl 3));
    $58..$5F: W((B and 7) or ((Rex and 1) shl 3));
    $60, $61: Exit;
    $63:
      begin
        if not ReadModRM then Exit;
        RmRead(4);
        W(RegF);
      end;
    $68:
      if not Imm(ImmSize) then Exit;
    $6A:
      if not Imm(1) then Exit;
    $69, $6B:
      begin
        if not ReadModRM then Exit;
        RmRead(Sz);
        W(RegF);
        if B = $6B then begin if not Imm(1) then Exit; end
        else if not Imm(ImmSize) then Exit;
      end;
    $70..$7F:
      begin
        if not Imm(1) then Exit;
        Insn.Kind := ikJcc;
      end;
    $80, $81, $83:
      begin
        if not ReadModRM then Exit;
        if B = $80 then Sz := 1;
        RmRead(Sz);
        if RegF and 7 <> 7 then RmWrite(Sz);
        if B = $81 then begin if not Imm(ImmSize) then Exit; end
        else if not Imm(1) then Exit;
      end;
    $84, $85:
      begin
        if not ReadModRM then Exit;
        if B = $84 then Sz := 1;
        RmRead(Sz);
        R(RegF);
      end;
    $86, $87:
      begin
        if not ReadModRM then Exit;
        if B = $86 then Sz := 1;
        RmRead(Sz);
        RmWrite(Sz);
        R(RegF);
        W(RegF);
      end;
    $88, $89:
      begin
        if not ReadModRM then Exit;
        if B = $88 then Sz := 1;
        R(RegF);
        RmWrite(Sz);
        if (Mode = 3) and (B = $89) then
        begin
          Insn.MovFrom := RegF;
          Insn.MovTo := RmF;
        end;
      end;
    $8A, $8B:
      begin
        if not ReadModRM then Exit;
        if B = $8A then Sz := 1;
        RmRead(Sz);
        W(RegF);
        if (Mode = 3) and (B = $8B) then
        begin
          Insn.MovFrom := RmF;
          Insn.MovTo := RegF;
        end;
      end;
    $8D:
      begin
        if not ReadModRM then Exit;
        if Mode = 3 then Exit;
        Insn.MemSize := 0;
        W(RegF);
      end;
    $90: ;
    $91..$97:
      begin
        R(REG_EAX); W(REG_EAX);
        R((B and 7) or ((Rex and 1) shl 3)); W((B and 7) or ((Rex and 1) shl 3));
      end;
    $98: begin R(REG_EAX); W(REG_EAX); end;
    $99: begin R(REG_EAX); W(REG_EDX); end;
    $9B: ;
    $A4, $A5:
      begin
        R(REG_ESI); R(REG_EDI); W(REG_ESI); W(REG_EDI);
        if HasRep then begin R(REG_ECX); W(REG_ECX); end;
      end;
    $AA, $AB:
      begin
        R(REG_EAX); R(REG_EDI); W(REG_EDI);
        if HasRep then begin R(REG_ECX); W(REG_ECX); end;
      end;
    $A8:
      begin
        R(REG_EAX);
        if not Imm(1) then Exit;
      end;
    $A9:
      begin
        R(REG_EAX);
        if not Imm(ImmSize) then Exit;
      end;
    $B0..$B7:
      begin
        W((B and 7) or ((Rex and 1) shl 3));
        if not Imm(1) then Exit;
      end;
    $B8..$BF:
      begin
        W((B and 7) or ((Rex and 1) shl 3));
        if RexW then begin if not Imm(8) then Exit; end
        else if not Imm(ImmSize) then Exit;
      end;
    $C0, $C1:
      begin
        if not ReadModRM then Exit;
        if B = $C0 then Sz := 1;
        RmRead(Sz);
        RmWrite(Sz);
        if not Imm(1) then Exit;
      end;
    $C2:
      begin
        if P + 2 > Limit then Exit;
        Insn.RetBytes := Code[P] or (Code[P + 1] shl 8);
        Inc(P, 2);
        Insn.Kind := ikRet;
      end;
    $C3: Insn.Kind := ikRet;
    $C6, $C7:
      begin
        if not ReadModRM then Exit;
        if RegF and 7 <> 0 then Exit;
        if B = $C6 then Sz := 1;
        RmWrite(Sz);
        if B = $C6 then begin if not Imm(1) then Exit; end
        else if not Imm(ImmSize) then Exit;
      end;
    $C9: begin R(REG_EBP); W(REG_ESP); W(REG_EBP); end;
    $CC: ;
    $D0, $D1, $D2, $D3:
      begin
        if not ReadModRM then Exit;
        if (B and 1) = 0 then Sz := 1;
        RmRead(Sz);
        RmWrite(Sz);
        if B >= $D2 then R(REG_ECX);
      end;
    $D8..$DF:
      begin
        if not ReadModRM then Exit;
        if Mode <> 3 then
        begin
          // the size and direction of a floating point memory operand
          case B of
            $D8: Insn.MemSize := 4;
            $DC: Insn.MemSize := 8;
            $DA: Insn.MemSize := 4;
            $DE: Insn.MemSize := 2;
            $D9:
              case RegF and 7 of
                0: Insn.MemSize := 4;
                2, 3: begin Insn.MemSize := 4; Insn.MemWrite := True; end;
                5: Insn.MemSize := 2;
                7: begin Insn.MemSize := 2; Insn.MemWrite := True; end;
              else Insn.MemSize := 0;
              end;
            $DB:
              case RegF and 7 of
                0: Insn.MemSize := 4;
                1, 2, 3: begin Insn.MemSize := 4; Insn.MemWrite := True; end;
                5: Insn.MemSize := 10;
                7: begin Insn.MemSize := 10; Insn.MemWrite := True; end;
              else Insn.MemSize := 0;
              end;
            $DD:
              case RegF and 7 of
                0: Insn.MemSize := 8;
                1, 2, 3: begin Insn.MemSize := 8; Insn.MemWrite := True; end;
              else Insn.MemSize := 0;
              end;
            $DF:
              case RegF and 7 of
                0: Insn.MemSize := 2;
                5: Insn.MemSize := 8;
                1, 2, 3: begin Insn.MemSize := 2; Insn.MemWrite := True; end;
                7: begin Insn.MemSize := 8; Insn.MemWrite := True; end;
              else Insn.MemSize := 0;
              end;
          end;
        end;
      end;
    $E8:
      begin
        if P + 4 > Limit then Exit;
        Inc(P, 4);
        Insn.Kind := ikCall;
      end;
    $E9:
      begin
        if P + 4 > Limit then Exit;
        Inc(P, 4);
        Insn.Kind := ikJmp;
      end;
    $EB:
      begin
        if not Imm(1) then Exit;
        Insn.Kind := ikJmp;
      end;
    $E0..$E3:
      begin
        if not Imm(1) then Exit;
        Insn.Kind := ikJcc;
        R(REG_ECX);
      end;
    $F6, $F7:
      begin
        if not ReadModRM then Exit;
        if B = $F6 then Sz := 1;
        case RegF and 7 of
          0, 1:
            begin
              RmRead(Sz);
              if B = $F6 then begin if not Imm(1) then Exit; end
              else if not Imm(ImmSize) then Exit;
            end;
          2, 3:
            begin
              RmRead(Sz);
              RmWrite(Sz);
            end;
          4, 5:
            begin
              RmRead(Sz);
              R(REG_EAX);
              W(REG_EAX);
              W(REG_EDX);
            end;
          6, 7:
            begin
              RmRead(Sz);
              R(REG_EAX);
              R(REG_EDX);
              W(REG_EAX);
              W(REG_EDX);
            end;
        end;
      end;
    $FE, $FF:
      begin
        if not ReadModRM then Exit;
        if B = $FE then Sz := 1;
        case RegF and 7 of
          0, 1:
            begin
              RmRead(Sz);
              RmWrite(Sz);
            end;
          2:
            begin
              if B = $FE then Exit;
              RmRead(Sz);
              Insn.Kind := ikCall;
            end;
          4:
            begin
              if B = $FE then Exit;
              RmRead(Sz);
              Insn.Kind := ikJmp;
            end;
          6:
            begin
              if B = $FE then Exit;
              RmRead(Sz);
            end;
        else
          Exit;
        end;
      end;
  else
    Exit;
  end;
  if MemRead then
  begin
    // a read of memory: noted as such (MemWrite stays False)
  end;
  Insn.Len := P - Start;
  Result := True;
end;

const
  // the registers that a call may change
  VolatileMask32 = $0007;                // eax ecx edx
  VolatileMask64 = $0F07;                // rax rcx rdx r8..r11

function BitCount(Mask: Cardinal): Integer;
begin
  Result := 0;
  while Mask <> 0 do
  begin
    Inc(Result, Integer(Mask and 1));
    Mask := Mask shr 1;
  end;
end;

function InferCallInfo(Image: TDelphiImage; RVA, RoutineEnd: Cardinal): TCallInfo;
var
  Span: TDelphiSpan;
  Insn: TInferInsn;
  Cur, Last, Limit, Room: NativeInt;
  Written, ReadFirst: Cardinal;
  ParamRegs: array[0..3] of Integer;
  ParamCount, I, Steps, MaxEbp: Integer;
  SawPrologue, GotRet, SawPlainRet: Boolean;
  RetN: Integer;
begin
  Result := Default(TCallInfo);
  Result.Convention := '';
  if not Image.IsCode(RVA) then
  begin
    Result.Why := 'IsCode false';
    Exit;
  end;
  Room := 4096;
  if (RoutineEnd > RVA) and (RoutineEnd - RVA < Room) then Room := RoutineEnd - RVA;
  if not Image.Map(RVA, Integer(Room), Span) then
  begin
    Room := 64;
    if not Image.Map(RVA, Integer(Room), Span) then
    begin
      Result.Why := 'Map failed, room ' + IntToStr(Room);
      Exit;
    end;
  end;
  Cur := Span.Offset;
  Last := Span.Offset + Span.Size;
  Limit := Last;
  if Image.Width = 4 then
  begin
    ParamRegs[0] := REG_EAX; ParamRegs[1] := REG_EDX; ParamRegs[2] := REG_ECX; ParamCount := 3;
  end
  else
  begin
    ParamRegs[0] := 1; ParamRegs[1] := 2; ParamRegs[2] := 8; ParamRegs[3] := 9; ParamCount := 4;
  end;
  Written := 0;
  ReadFirst := 0;
  Steps := 0;
  MaxEbp := 0;
  SawPrologue := False;
  GotRet := False;
  SawPlainRet := False;
  RetN := 0;
  // 1. the first instructions: up to the first call, jump or return
  while (Cur < Last) and (Steps < 60) do
  begin
    if not AnalyzeInsn(Image.Bytes, Cur, Limit, Image.Width, Insn) then
    begin
      if Steps = 0 then
        Result.Why := Format('no instruction at +0: %.2x %.2x %.2x %.2x, span %d..%d, room %d, width %d', [Image.Bytes[Cur], Image.Bytes[Cur + 1], Image.Bytes[Cur + 2], Image.Bytes[Cur + 3], Span.Offset, Last, Room, Image.Width]);
      Break;
    end;
    Inc(Steps);
    for I := 0 to ParamCount - 1 do
      if ((Insn.Reads and Bit(ParamRegs[I])) <> 0) and ((Written and Bit(ParamRegs[I])) = 0) then
        ReadFirst := ReadFirst or Bit(ParamRegs[I]);
    Written := Written or Insn.Writes;
    // a copy of EBP-relative stack parameters: [ebp + 8 + 4n]
    if Insn.HasMem and (Insn.MemBase = REG_EBP) and (Insn.MemDisp >= 8) and (Image.Width = 4) and SawPrologue then
      if (Insn.MemDisp - 8) div 4 + 1 > MaxEbp then MaxEbp := Integer((Insn.MemDisp - 8) div 4 + 1);
    if (Insn.Writes and Bit(REG_EBP)) <> 0 then SawPrologue := True;
    if Insn.Kind = ikCall then
    begin
      if Image.Width = 4 then Written := Written or VolatileMask32 else Written := Written or VolatileMask64;
      Break;
    end;
    if Insn.Kind in [ikRet, ikJmp] then Break;
    Inc(Cur, Insn.Len);
  end;
  Result.Valid := Steps > 0;
  if Result.Valid then Result.Why := ''
  else if Result.Why = '' then Result.Why := 'no step';
  Result.RegMask := ReadFirst;
  Result.RegParams := 0;
  for I := 0 to ParamCount - 1 do
    if (ReadFirst and Bit(ParamRegs[I])) <> 0 then Result.RegParams := I + 1;
  // 2. a RET n in the routine says how many bytes of parameters were on the stack (32 bit)
  if Image.Width = 4 then
  begin
    Cur := Span.Offset;
    Steps := 0;
    while (Cur < Last) and (Steps < 4000) do
    begin
      if not AnalyzeInsn(Image.Bytes, Cur, Limit, Image.Width, Insn) then Break;
      Inc(Steps);
      if Insn.Kind = ikRet then
      begin
        GotRet := True;
        if Insn.RetBytes > 0 then RetN := Insn.RetBytes else SawPlainRet := True;
        Break;
      end;
      Inc(Cur, Insn.Len);
    end;
  end;
  Result.StackBytes := RetN;
  Result.StackParams := MaxEbp;
  if Image.Width = 8 then
  begin
    Result.Convention := 'x64';
    Result.Note := Format('%d parameter register(s) read first', [Result.RegParams]);
  end
  else if not Result.Valid then Result.Convention := ''
  else if RetN > 0 then
  begin
    if Result.RegParams > 0 then
    begin
      Result.Convention := 'register';
      Result.Note := Format('%d in registers, %d on the stack', [Result.RegParams, RetN div 4]);
    end
    else
    begin
      Result.Convention := 'stdcall/pascal/safecall';
      Result.Note := Format('%d on the stack', [RetN div 4]);
    end;
  end
  else if Result.RegParams > 0 then
  begin
    Result.Convention := 'register';
    Result.Note := Format('%d in registers', [Result.RegParams]);
  end
  else if MaxEbp > 0 then
  begin
    Result.Convention := 'cdecl';
    Result.Note := Format('%d on the stack (caller removes them)', [MaxEbp]);
  end
  else
  begin
    Result.Convention := 'none';
    Result.Note := 'no parameter is read in the first instructions';
  end;
  if (not GotRet) and (Image.Width = 4) and (Result.Convention <> '') then
    Result.Note := Result.Note + '; the end of the routine was not reached';
  if SawPlainRet then Result.Note := Result.Note;
end;

function Max2(A, B: Integer): Integer;
begin
  if A > B then Result := A else Result := B;
end;

function NextRoutineStart(const Starts: TArray<Cardinal>; RVA: Cardinal): Cardinal;
var
  Lo, Hi, Mid: Integer;
begin
  Result := 0;
  Lo := 0;
  Hi := High(Starts);
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if Starts[Mid] <= RVA then Lo := Mid + 1
    else
    begin
      Result := Starts[Mid];
      Hi := Mid - 1;
    end;
  end;
end;

function RefineLayoutFromCode(Image: TDelphiImage; const Catalog: TDelphiClassCatalog; var Rtti: TDelphiRttiReport; const Starts: TArray<Cardinal>): Integer;
var
  I, J, K, Next: Integer;
  Fields: TArray<TInferredField>;
  Out: TList<TDelphiLayoutItem>;
  Item, Piece: TDelphiLayoutItem;
  InstanceSize, GapEnd, Cursor, Boundary: Cardinal;
  Done: TArray<Cardinal>;
  F: TInferredField;
  Slot: TDelphiVirtualSlot;
  Seen: Boolean;
begin
  Result := 0;
  if Length(Rtti.Classes) <> Length(Catalog.Classes) then Exit;
  for I := 0 to High(Rtti.Classes) do
  begin
    InstanceSize := Catalog.Classes[I].InstanceSize;
    if (InstanceSize = 0) or (InstanceSize > $100000) or (Length(Rtti.Classes[I].Layout) = 0) then Continue;
    Fields := nil;
    Done := nil;
    // the code of the class: the slots that it introduces or overrides, and the methods of the extended RTTI; every routine once
    for J := 0 to High(Rtti.Classes[I].Slots) do
    begin
      Slot := Rtti.Classes[I].Slots[J];
      if (Slot.CodeRVA = 0) or (Slot.Origin = soInherited) then Continue;
      CollectSelfFields(Image, Slot.CodeRVA, NextRoutineStart(Starts, Slot.CodeRVA), Cardinal(Image.Width), InstanceSize, Fields);
      SetLength(Done, Length(Done) + 1);
      Done[High(Done)] := Slot.CodeRVA;
    end;
    for J := 0 to High(Rtti.Classes[I].Methods) do
      if (Rtti.Classes[I].Methods[J].CodeRVA <> 0) and not Rtti.Classes[I].Methods[J].Abstract then
      begin
        Seen := False;
        for K := 0 to High(Done) do
          if Done[K] = Rtti.Classes[I].Methods[J].CodeRVA then Seen := True;
        if not Seen then
          CollectSelfFields(Image, Rtti.Classes[I].Methods[J].CodeRVA, NextRoutineStart(Starts, Rtti.Classes[I].Methods[J].CodeRVA), Cardinal(Image.Width), InstanceSize, Fields);
      end;
    if Length(Fields) = 0 then Continue;
    Out := TList<TDelphiLayoutItem>.Create;
    try
      for K := 0 to High(Rtti.Classes[I].Layout) do
      begin
        Item := Rtti.Classes[I].Layout[K];
        if Item.Kind <> lkUnknown then
        begin
          Out.Add(Item);
          Continue;
        end;
        // a gap: the fields that the code uses in it cut it into pieces
        GapEnd := Item.Offset + Item.Size;
        Cursor := Item.Offset;
        for J := 0 to High(Fields) do
        begin
          F := Fields[J];
          if (F.Offset < Cursor) or (F.Offset >= GapEnd) then Continue;
          if F.Offset > Cursor then
          begin
            Piece := Item;
            Piece.Offset := Cursor;
            Piece.Size := F.Offset - Cursor;
            Out.Add(Piece);
          end;
          // the field reaches to the next field or the end of the gap, but not further than the access
          Boundary := GapEnd;
          // accesses inside the bytes of this access (a word of a dword that was read whole) belong to it
          Next := J + 1;
          while (Next <= High(Fields)) and (Fields[Next].Offset < F.Offset + Cardinal(Max2(F.Size, 1))) do Inc(Next);
          if (Next <= High(Fields)) and (Fields[Next].Offset < Boundary) then Boundary := Fields[Next].Offset;
          Piece := Default(TDelphiLayoutItem);
          Piece.Offset := F.Offset;
          Piece.Kind := lkInferredField;
          Piece.Name := Format('field_%.2X', [F.Offset]);
          Piece.TypeName := InferredSizeText(F.Size);
          Piece.Natural := Cardinal(F.Size);
          if (F.Size > 0) and (F.Offset + Cardinal(F.Size) < Boundary) then Piece.Size := Cardinal(F.Size)
          else Piece.Size := Boundary - F.Offset;
          Piece.Note := Format('not in RTTI; read %d, written %d, in %d method(s)', [F.ReadCount, F.WriteCount, F.Methods]);
          Out.Add(Piece);
          Inc(Result);
          Cursor := F.Offset + Piece.Size;
        end;
        if Cursor < GapEnd then
        begin
          Piece := Item;
          Piece.Offset := Cursor;
          Piece.Size := GapEnd - Cursor;
          Out.Add(Piece);
        end;
      end;
      Rtti.Classes[I].Layout := Out.ToArray;
    finally
      Out.Free;
    end;
  end;
end;

function InferredSizeText(Size: Integer): string;
begin
  case Size of
    0: Result := '(address taken)';
    1: Result := 'byte';
    2: Result := 'word';
    4: Result := 'dword / pointer / Integer';
    8: Result := 'qword / Int64 / Double / pointer';
    10: Result := 'Extended';
    16: Result := '16 bytes (SSE)';
  else
    Result := IntToStr(Size) + ' bytes';
  end;
end;

procedure CollectSelfFields(Image: TDelphiImage; RVA, RoutineEnd: Cardinal; MinOffset, MaxOffset: Cardinal; var Fields: TArray<TInferredField>);
var
  Span: TDelphiSpan;
  Insn: TInferInsn;
  Cur, Last, Limit, Room: NativeInt;
  Alias: Cardinal;
  Steps, I, J, Found: Integer;
  SelfReg: Integer;
  Touched: TArray<Cardinal>;
  Off: Cardinal;
  Item: TInferredField;
  Volatile: Cardinal;
begin
  if not Image.IsCode(RVA) then Exit;
  Room := 2048;
  if (RoutineEnd > RVA) and (RoutineEnd - RVA < Room) then Room := RoutineEnd - RVA;
  if not Image.Map(RVA, Integer(Room), Span) then Exit;
  if Image.Width = 4 then
  begin
    SelfReg := REG_EAX;
    Volatile := VolatileMask32;
  end
  else
  begin
    SelfReg := 1;
    Volatile := VolatileMask64;
  end;
  Alias := Bit(SelfReg);
  Cur := Span.Offset;
  Last := Span.Offset + Span.Size;
  Limit := Last;
  Steps := 0;
  Touched := nil;
  while (Cur < Last) and (Steps < 300) and (Alias <> 0) do
  begin
    if not AnalyzeInsn(Image.Bytes, Cur, Limit, Image.Width, Insn) then Break;
    Inc(Steps);
    // an access through a register that holds Self, without an index
    if Insn.HasMem and (Insn.MemBase >= 0) and ((Alias and Bit(Insn.MemBase)) <> 0) and (Insn.MemIndex < 0) and
       (Insn.MemDisp >= Int64(MinOffset)) and (Insn.MemDisp < Int64(MaxOffset)) then
    begin
      Off := Cardinal(Insn.MemDisp);
      Found := -1;
      for I := 0 to High(Fields) do
        if Fields[I].Offset = Off then Found := I;
      if Found < 0 then
      begin
        Item := Default(TInferredField);
        Item.Offset := Off;
        Item.FirstMethod := RVA;
        J := Length(Fields);
        SetLength(Fields, J + 1);
        // sorted by offset
        while (J > 0) and (Fields[J - 1].Offset > Off) do
        begin
          Fields[J] := Fields[J - 1];
          Dec(J);
        end;
        Fields[J] := Item;
        Found := J;
      end;
      if Insn.MemSize > Fields[Found].Size then Fields[Found].Size := Insn.MemSize;
      if Insn.MemWrite then Inc(Fields[Found].WriteCount) else Inc(Fields[Found].ReadCount);
      // once per method
      J := 0;
      for I := 0 to High(Touched) do
        if Touched[I] = Off then J := 1;
      if J = 0 then
      begin
        SetLength(Touched, Length(Touched) + 1);
        Touched[High(Touched)] := Off;
        Inc(Fields[Found].Methods);
      end;
    end;
    // what holds Self now
    if Insn.MovTo >= 0 then
    begin
      if (Alias and Bit(Insn.MovFrom)) <> 0 then Alias := Alias or Bit(Insn.MovTo)
      else Alias := Alias and not Bit(Insn.MovTo);
    end
    else
      Alias := Alias and not Insn.Writes;
    if Insn.Kind = ikCall then Alias := Alias and not Volatile;
    if Insn.Kind in [ikRet, ikJmp] then Break;
    Inc(Cur, Insn.Len);
  end;
end;

end.
