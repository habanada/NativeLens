// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Disasm.NativeAsm;

// NativeAsm backend of the disassembler adapter. Linking this unit registers it.

interface

implementation

uses
  System.SysUtils, System.Math,
  NativeAsm.Disassembler,
  NativeLens.Disasm;

type
  TNativeAsmBackend = class(TInterfacedObject, IDisassembler)
  public
    function Name: string;
    function Disassemble(const ACode: TBytes; const ABaseAddress: UInt64; const AIs64: Boolean;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
    function Supports(const AArch: TDisasmArch): Boolean;
    function DisassembleArch(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
  end;

function TNativeAsmBackend.Name: string;
begin
  Result := 'NativeAsm';
end;

function TNativeAsmBackend.Supports(const AArch: TDisasmArch): Boolean;
begin
  Result := AArch in [daX86, daX64];
end;

function TNativeAsmBackend.DisassembleArch(const ACode: TBytes; const ABaseAddress: UInt64;
  const AArch: TDisasmArch; const AMaxInstructions: Integer): TArray<TDisasmLine>;
begin
  if not Supports(AArch) then
    Exit(nil);
  Result := Disassemble(ACode, ABaseAddress, AArch = daX64, AMaxInstructions);
end;

function TNativeAsmBackend.Disassemble(const ACode: TBytes; const ABaseAddress: UInt64;
  const AIs64: Boolean; const AMaxInstructions: Integer): TArray<TDisasmLine>;
var
  LMode: TNativeAsmDisasmMode;
  LInfo: TNativeAsmDisasmInstruction;
  LLine: TDisasmLine;
  LOffset, LCount: Integer;
begin
  if AIs64 then
    LMode := dm64
  else
    LMode := dm32;
  SetLength(Result, 0);
  LOffset := 0;
  LCount := 0;
  while (LOffset < Length(ACode)) and (LCount < AMaxInstructions) do
  begin
    LLine := Default(TDisasmLine);
    if TNativeAsmDisassembler.DecodeOne(ACode, NativeUInt(ABaseAddress), LOffset, LInfo, LMode) and
      (LInfo.Size > 0) then
    begin
      LLine.Address := UInt64(LInfo.Address);
      LLine.Size := LInfo.Size;
      LLine.Bytes := LInfo.Bytes;
      LLine.Text := LInfo.Text;
      if LLine.Text = '' then
        LLine.Text := Trim(LInfo.Mnemonic + ' ' + LInfo.OperandText);
      LLine.HasTarget := LInfo.HasTarget;
      LLine.Target := UInt64(LInfo.TargetAddress);
      LLine.IsData := LInfo.IsData;
    end
    else
    begin
      // Undecodable byte: show it as data and resynchronise on the next byte.
      LLine.Address := ABaseAddress + UInt64(LOffset);
      LLine.Size := 1;
      SetLength(LLine.Bytes, 1);
      LLine.Bytes[0] := ACode[LOffset];
      LLine.Text := 'db 0x' + IntToHex(ACode[LOffset], 2);
      LLine.IsData := True;
    end;
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := LLine;
    Inc(LOffset, Max(1, LLine.Size));
    Inc(LCount);
  end;
end;

initialization
  RegisterDisassembler('NativeAsm',
    function: IDisassembler
    begin
      Result := TNativeAsmBackend.Create;
    end);

end.
