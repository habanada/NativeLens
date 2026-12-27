// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.DisasmNotes;

// Backend-independent annotations for disassembled code: what kind of
// instruction it is, where branches go, who jumps here, and a few patterns that
// matter when looking for injected or hooked code.

interface

uses
  System.SysUtils, System.StrUtils, System.Generics.Collections,
  NativeLens.Disasm;

type
  TDisasmKind = (dkPlain, dkCall, dkJump, dkCondJump, dkReturn, dkPadding, dkSyscall,
    dkIndirect, dkTrampoline, dkData);

  TDisasmNote = record
    Kind: TDisasmKind;
    Text: string;
    Important: Boolean;
  end;

  TModuleLookup = reference to function(const AAddress: UInt64): string;

function MnemonicOf(const AText: string): string;
function AnnotateDisasm(const ALines: TArray<TDisasmLine>;
  const AModuleOf: TModuleLookup): TArray<TDisasmNote>;

implementation

const
  Prefixes: array[0..9] of string = ('lock', 'rep', 'repe', 'repz', 'repne', 'repnz', 'bnd',
    'notrack', 'xacquire', 'xrelease');

function IsPrefix(const AToken: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(Prefixes) do
    if SameText(AToken, Prefixes[I]) then
      Exit(True);
  Result := False;
end;

function SplitInstruction(const AText: string; out AMnemonic, AOperands: string): Boolean;
var
  LText: string;
  LSpace: Integer;
begin
  LText := Trim(AText);
  AMnemonic := '';
  AOperands := '';
  while LText <> '' do
  begin
    LSpace := Pos(' ', LText);
    if LSpace = 0 then
    begin
      AMnemonic := LowerCase(LText);
      Exit(True);
    end;
    AMnemonic := LowerCase(Copy(LText, 1, LSpace - 1));
    AOperands := Trim(Copy(LText, LSpace + 1, MaxInt));
    if not IsPrefix(AMnemonic) then
      Exit(True);
    LText := AOperands;
  end;
  Result := False;
end;

function MnemonicOf(const AText: string): string;
var
  LOperands: string;
begin
  SplitInstruction(AText, Result, LOperands);
end;

function TargetText(const ALine: TDisasmLine; const AModuleOf: TModuleLookup): string;
var
  LModule: string;
begin
  Result := Format('to 0x%s', [IntToHex(ALine.Target, 16)]);
  if Assigned(AModuleOf) then
  begin
    LModule := AModuleOf(ALine.Target);
    if LModule <> '' then
      Result := Result + ' (' + LModule + ')';
  end;
end;

function AnnotateDisasm(const ALines: TArray<TDisasmLine>;
  const AModuleOf: TModuleLookup): TArray<TDisasmNote>;
var
  LReferences: TDictionary<UInt64, UInt64>;
  I: Integer;
  LMnemonic, LOperands, LPrevMnemonic, LPrevOperands, LRegister, LSecond: string;
  LNote: TDisasmNote;
  LValid: Boolean;
begin
  SetLength(Result, Length(ALines));
  LReferences := TDictionary<UInt64, UInt64>.Create;
  try
    // First pass: who branches to which address inside this listing.
    for I := 0 to High(ALines) do
      if ALines[I].HasTarget and not ALines[I].IsData and
        not LReferences.ContainsKey(ALines[I].Target) then
        LReferences.Add(ALines[I].Target, ALines[I].Address);
    LPrevMnemonic := '';
    LPrevOperands := '';
    for I := 0 to High(ALines) do
    begin
      LNote := Default(TDisasmNote);
      LValid := SplitInstruction(ALines[I].Text, LMnemonic, LOperands);
      if ALines[I].IsData or not LValid then
        begin
          LNote.Kind := dkData;
          LNote.Text := 'data or undecodable byte';
        end
      else if LMnemonic = 'call' then
      begin
        LNote.Kind := dkCall;
        if ALines[I].HasTarget then
          LNote.Text := 'call ' + TargetText(ALines[I], AModuleOf)
        else if Pos('[', LOperands) > 0 then
        begin
          LNote.Kind := dkIndirect;
          LNote.Text := 'indirect call through memory (import or function pointer)';
        end
        else
        begin
          LNote.Kind := dkIndirect;
          LNote.Text := 'indirect call through a register';
        end;
      end
      else if LMnemonic = 'jmp' then
      begin
        LNote.Kind := dkJump;
        if ALines[I].HasTarget then
        begin
          LNote.Text := 'jump ' + TargetText(ALines[I], AModuleOf);
          if ALines[I].Target < ALines[I].Address then
            LNote.Text := LNote.Text + ', backward';
          if I = 0 then
          begin
            LNote.Text := LNote.Text + '. The first instruction is a jump: possible hook or thunk.';
            LNote.Important := True;
          end;
        end
        else if Pos('[', LOperands) > 0 then
        begin
          LNote.Kind := dkIndirect;
          LNote.Text := 'indirect jump through memory (import thunk or jump table)';
        end
        else
        begin
          LNote.Kind := dkIndirect;
          LNote.Text := 'indirect jump through a register';
        end;
      end
      else if (Length(LMnemonic) > 1) and (LMnemonic[1] = 'j') then
      begin
        LNote.Kind := dkCondJump;
        if ALines[I].HasTarget then
        begin
          LNote.Text := 'conditional ' + TargetText(ALines[I], AModuleOf);
          if ALines[I].Target < ALines[I].Address then
            LNote.Text := LNote.Text + ', backward (loop)';
        end;
      end
      else if (LMnemonic = 'ret') or (LMnemonic = 'retn') or (LMnemonic = 'retf') or
        (LMnemonic = 'iret') or (LMnemonic = 'iretq') then
      begin
        LNote.Kind := dkReturn;
        LNote.Text := 'return';
      end
      else if (LMnemonic = 'int3') or (LMnemonic = 'nop') then
      begin
        LNote.Kind := dkPadding;
        if LMnemonic = 'int3' then
          LNote.Text := 'breakpoint or padding';
      end
      else if (LMnemonic = 'syscall') or (LMnemonic = 'sysenter') or
        ((LMnemonic = 'int') and (SameText(LOperands, '0x2e') or SameText(LOperands, '2eh'))) then
      begin
        LNote.Kind := dkSyscall;
        LNote.Text := 'direct system call. Normally only ntdll does this; elsewhere it can bypass user-mode hooks.';
        LNote.Important := True;
      end
      else if (LMnemonic = 'cpuid') or (LMnemonic = 'rdtsc') or (LMnemonic = 'rdtscp') then
        LNote.Text := 'CPU query or timing read, also used for VM and debugger checks'
      else if LMnemonic = 'ud2' then
        LNote.Text := 'deliberately invalid instruction';

      // jmp reg or call reg right after loading an immediate: classic hook trampoline.
      if (LNote.Kind = dkIndirect) and (Pos('[', LOperands) = 0) and
        ((LPrevMnemonic = 'mov') or (LPrevMnemonic = 'movabs')) then
      begin
        LRegister := LowerCase(LOperands);
        if StartsText(LRegister + ',', LowerCase(LPrevOperands)) and
          ContainsText(LPrevOperands, '0x') then
        begin
          LNote.Kind := dkTrampoline;
          LNote.Important := True;
          LNote.Text := Format('loads %s and branches to it: typical inline-hook trampoline',
            [Trim(Copy(LPrevOperands, Pos(',', LPrevOperands) + 1, MaxInt))]);
        end;
      end;
      // push imm followed by ret is a jump in disguise.
      if (LMnemonic = 'ret') and (LPrevMnemonic = 'push') and ContainsText(LPrevOperands, '0x') then
      begin
        LNote.Kind := dkTrampoline;
        LNote.Important := True;
        LNote.Text := 'push and ret: a jump to ' + LPrevOperands + ' in disguise';
      end;

      Result[I] := LNote;
      LPrevMnemonic := LMnemonic;
      LPrevOperands := LOperands;
    end;
    // Second pass: mark branch targets.
    for I := 0 to High(ALines) do
      if LReferences.ContainsKey(ALines[I].Address) then
      begin
        LSecond := Format('referenced from 0x%s', [IntToHex(LReferences[ALines[I].Address], 16)]);
        if Result[I].Text = '' then
          Result[I].Text := LSecond
        else
          Result[I].Text := LSecond + '; ' + Result[I].Text;
      end;
  finally
    LReferences.Free;
  end;
end;

end.
