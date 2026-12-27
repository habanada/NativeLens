// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Disasm;

interface

uses
  System.SysUtils, System.Generics.Collections;

type
  TDisasmLine = record
    Address: UInt64;
    Size: Integer;
    Bytes: TBytes;
    Text: string;
    HasTarget: Boolean;
    Target: UInt64;
    IsData: Boolean;
  end;

  // Instruction sets the backends can decode. daArm is Thumb-2, the only 32 bit ARM code Windows runs.
  TDisasmArch = (daX86, daX64, daArm, daArm64);

  // Backend-neutral disassembler. NativeLens only talks to this interface, so a
  // different decoder can be plugged in by registering another factory.
  IDisassembler = interface
    ['{6E0F1B9A-3C4D-4B7E-9A55-0D2A71C8E4F3}']
    function Name: string;
    // x86 and x64 only (AIs64 picks the mode); other instruction sets go through DisassembleArch.
    function Disassemble(const ACode: TBytes; const ABaseAddress: UInt64; const AIs64: Boolean;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
    function Supports(const AArch: TDisasmArch): Boolean;
    function DisassembleArch(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
  end;

  TDisassemblerFactory = reference to function: IDisassembler;

procedure RegisterDisassembler(const AName: string; const AFactory: TDisassemblerFactory);
function DisassemblerNames: TArray<string>;
// Returns nil when no backend is registered. An empty name selects the first one.
function CreateDisassembler(const AName: string = ''): IDisassembler;
// The first backend that can decode the instruction set (nil when none can).
function CreateDisassemblerFor(const AArch: TDisasmArch): IDisassembler;
// Instruction set of a PE file from its machine field (IMAGE_FILE_MACHINE_*); daX64 for unknown values.
function ArchOfMachine(const AMachine: Word): TDisasmArch;
function ArchName(const AArch: TDisasmArch): string;
function FormatDisasmLine(const ALine: TDisasmLine): string;

implementation

type
  TBackend = record
    Name: string;
    Factory: TDisassemblerFactory;
  end;

var
  GBackends: TList<TBackend>;

procedure RegisterDisassembler(const AName: string; const AFactory: TDisassemblerFactory);
var
  LBackend: TBackend;
begin
  LBackend.Name := AName;
  LBackend.Factory := AFactory;
  GBackends.Add(LBackend);
end;

function DisassemblerNames: TArray<string>;
var
  I: Integer;
begin
  SetLength(Result, GBackends.Count);
  for I := 0 to GBackends.Count - 1 do
    Result[I] := GBackends[I].Name;
end;

function CreateDisassembler(const AName: string): IDisassembler;
var
  I: Integer;
  LCandidate: IDisassembler;
begin
  Result := nil;
  for I := 0 to GBackends.Count - 1 do
    if AName = '' then
    begin
      // the default is the first backend that decodes x64 (the order of registration does not matter)
      LCandidate := GBackends[I].Factory();
      if (LCandidate <> nil) and LCandidate.Supports(daX64) then
        Exit(LCandidate);
    end
    else if SameText(AName, GBackends[I].Name) then
      Exit(GBackends[I].Factory());
end;

function CreateDisassemblerFor(const AArch: TDisasmArch): IDisassembler;
var
  I: Integer;
  LCandidate: IDisassembler;
begin
  Result := nil;
  for I := 0 to GBackends.Count - 1 do
  begin
    LCandidate := GBackends[I].Factory();
    if (LCandidate <> nil) and LCandidate.Supports(AArch) then
      Exit(LCandidate);
  end;
end;

function ArchOfMachine(const AMachine: Word): TDisasmArch;
begin
  case AMachine of
    $014C: Result := daX86;
    $01C0, $01C2, $01C4: Result := daArm;
    $AA64: Result := daArm64;
  else
    Result := daX64;
  end;
end;

function ArchName(const AArch: TDisasmArch): string;
begin
  case AArch of
    daX86: Result := 'x86';
    daX64: Result := 'x64';
    daArm: Result := 'ARM (Thumb-2)';
    daArm64: Result := 'ARM64';
  else
    Result := '';
  end;
end;

function FormatDisasmLine(const ALine: TDisasmLine): string;
var
  LHex: string;
  I: Integer;
begin
  LHex := '';
  for I := 0 to High(ALine.Bytes) do
    LHex := LHex + IntToHex(ALine.Bytes[I], 2) + ' ';
  Result := Format('%s  %-30s %s', [IntToHex(ALine.Address, 16), LHex, ALine.Text]);
end;

initialization
  GBackends := TList<TBackend>.Create;

finalization
  GBackends.Free;

end.
