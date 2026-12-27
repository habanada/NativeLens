// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Disasm.Capstone;

// Capstone backend of the disassembler adapter, used for ARM (Thumb-2) and ARM64 until NativeAsm decodes
// them itself. capstone.dll (64 bit, BSD licence, lib\capstone) is loaded when it is first needed; without it
// the backend simply does not support any instruction set. The layout of cs_insn differs between the major
// versions, so the layout is found by decoding known bytes once. Linking this unit registers the backend.

interface

implementation

uses
  NativeLens.AppPath,
  Winapi.Windows, System.SysUtils, System.Math, System.Generics.Collections, NativeLens.Disasm;

const
  CsArchArm = 0;
  CsArchArm64 = 1;
  CsModeArm = 0;
  CsModeThumb = 16;
  // the C API of Capstone, which is the same in every version
  CsOk = 0;

type
  // Byte offsets inside cs_insn (the structure is returned by cs_disasm).
  TInsnLayout = record
    Address: Integer;
    Size: Integer;
    Bytes: Integer;
    Mnemonic: Integer;
    Operands: Integer;
  end;

  TCapstoneApi = class
  private
    FLibrary: HMODULE;
    FOpen: function(AArch: Integer; AMode: Cardinal; var AHandle: NativeUInt): Integer; cdecl;
    FClose: function(var AHandle: NativeUInt): Integer; cdecl;
    FDisasm: function(AHandle: NativeUInt; ACode: Pointer; ASize: NativeUInt; AAddress: UInt64;
      ACount: NativeUInt; var AInstructions: Pointer): NativeUInt; cdecl;
    FFree: procedure(AInstructions: Pointer; ACount: NativeUInt); cdecl;
    FVersion: function(AMajor, AMinor: PInteger): Cardinal; cdecl;
    FHandles: array[daArm..daArm64] of NativeUInt;
    FLayout: TInsnLayout;
    FReady: Boolean;
    FVersionText: string;
    function FindLibrary: string;
    function TrySelfTest(const ALayout: TInsnLayout): Boolean;
    function ReadText(const AData: PByte; const ALimit: Integer): string;
  public
    constructor Create;
    destructor Destroy; override;
    property Ready: Boolean read FReady;
    property VersionText: string read FVersionText;
    function Decode(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
  end;

  TCapstoneBackend = class(TInterfacedObject, IDisassembler)
  public
    function Name: string;
    function Disassemble(const ACode: TBytes; const ABaseAddress: UInt64; const AIs64: Boolean;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
    function Supports(const AArch: TDisasmArch): Boolean;
    function DisassembleArch(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
      const AMaxInstructions: Integer): TArray<TDisasmLine>;
  end;

var
  GApi: TCapstoneApi;
  GApiTried: Boolean;

function Api: TCapstoneApi;
begin
  if not GApiTried then
  begin
    GApiTried := True;
    GApi := TCapstoneApi.Create;
    if not GApi.Ready then
      FreeAndNil(GApi);
  end;
  Result := GApi;
end;

{ TCapstoneApi }

function TCapstoneApi.FindLibrary: string;
var
  LDir: string;
  LCandidates: TArray<string>;
  LPath: string;
begin
  Result := '';
  LDir := ModuleDir;
  // next to the program, then the library folder of the repository (the program runs in bin\Win64\<config>)
  LCandidates := [LDir + 'capstone.dll', LDir + 'lib\capstone\capstone.dll',
    LDir + '..\..\..\lib\capstone\capstone.dll', LDir + '..\..\lib\capstone\capstone.dll'];
  for LPath in LCandidates do
    if FileExists(LPath) then
      Exit(ExpandFileName(LPath));
end;

function TCapstoneApi.ReadText(const AData: PByte; const ALimit: Integer): string;
var
  I: Integer;
  LText: AnsiString;
begin
  I := 0;
  while (I < ALimit) and (PByte(NativeUInt(AData) + NativeUInt(I))^ <> 0) do
    Inc(I);
  SetString(LText, PAnsiChar(AData), I);
  Result := string(LText);
end;

// ARM64 "nop" (1F 20 03 D5) must give size 4 and the mnemonic nop with the given offsets.
function TCapstoneApi.TrySelfTest(const ALayout: TInsnLayout): Boolean;
var
  LCode: array[0..3] of Byte;
  LInstructions: Pointer;
  LCount: NativeUInt;
  LRaw: PByte;
begin
  Result := False;
  LCode[0] := $1F;
  LCode[1] := $20;
  LCode[2] := $03;
  LCode[3] := $D5;
  LInstructions := nil;
  LCount := FDisasm(FHandles[daArm64], @LCode[0], 4, $1000, 1, LInstructions);
  if (LCount = 0) or (LInstructions = nil) then
    Exit;
  try
    LRaw := PByte(LInstructions);
    Result := (PWord(NativeUInt(LRaw) + NativeUInt(ALayout.Size))^ = 4) and
      (PUInt64(NativeUInt(LRaw) + NativeUInt(ALayout.Address))^ = $1000) and
      SameText(ReadText(PByte(NativeUInt(LRaw) + NativeUInt(ALayout.Mnemonic)), 32), 'nop');
  finally
    FFree(LInstructions, LCount);
  end;
end;

constructor TCapstoneApi.Create;
const
  // Capstone 5.x: id, address, size, bytes[24], mnemonic[32], op_str[160], detail pointer
  Layout5: TInsnLayout = (Address: 8; Size: 16; Bytes: 18; Mnemonic: 42; Operands: 74);
  // Capstone 6.x (as measured by the NativeAsm oracle): size at 24, mnemonic at 50, op_str at 82
  Layout6: TInsnLayout = (Address: 8; Size: 24; Bytes: 26; Mnemonic: 50; Operands: 82);
var
  LPath: string;
  LMajor, LMinor: Integer;
begin
  inherited Create;
  LPath := FindLibrary;
  if LPath = '' then
    Exit;
  FLibrary := LoadLibrary(PChar(LPath));
  if FLibrary = 0 then
    Exit;
  @FOpen := GetProcAddress(FLibrary, 'cs_open');
  @FClose := GetProcAddress(FLibrary, 'cs_close');
  @FDisasm := GetProcAddress(FLibrary, 'cs_disasm');
  @FFree := GetProcAddress(FLibrary, 'cs_free');
  @FVersion := GetProcAddress(FLibrary, 'cs_version');
  if not (Assigned(FOpen) and Assigned(FClose) and Assigned(FDisasm) and Assigned(FFree) and Assigned(FVersion)) then
    Exit;
  LMajor := 0;
  LMinor := 0;
  FVersion(@LMajor, @LMinor);
  FVersionText := Format('%d.%d', [LMajor, LMinor]);
  if FOpen(CsArchArm, CsModeThumb, FHandles[daArm]) <> CsOk then
    Exit;
  if FOpen(CsArchArm64, CsModeArm, FHandles[daArm64]) <> CsOk then
  begin
    FClose(FHandles[daArm]);
    Exit;
  end;
  // the layout of the major version first, the other one as a fallback
  if LMajor >= 6 then
  begin
    if TrySelfTest(Layout6) then
      FLayout := Layout6
    else if TrySelfTest(Layout5) then
      FLayout := Layout5
    else
      Exit;
  end
  else
  begin
    if TrySelfTest(Layout5) then
      FLayout := Layout5
    else if TrySelfTest(Layout6) then
      FLayout := Layout6
    else
      Exit;
  end;
  FReady := True;
end;

destructor TCapstoneApi.Destroy;
var
  LArch: TDisasmArch;
begin
  if FLibrary <> 0 then
  begin
    for LArch := daArm to daArm64 do
      if FHandles[LArch] <> 0 then
        FClose(FHandles[LArch]);
    FreeLibrary(FLibrary);
  end;
  inherited Destroy;
end;

function IsDirectBranch(const AMnemonic: string): Boolean;
begin
  // b, bl, blx, b.cond (ARM64), beq/bne/... (Thumb) with an immediate, cbz, cbnz, tbz, tbnz
  Result := (AMnemonic = 'b') or (AMnemonic = 'bl') or (AMnemonic = 'blx') or (Pos('b.', AMnemonic) = 1) or
    (AMnemonic = 'cbz') or (AMnemonic = 'cbnz') or (AMnemonic = 'tbz') or (AMnemonic = 'tbnz') or
    ((Length(AMnemonic) in [3, 5]) and (AMnemonic[1] = 'b') and (AMnemonic <> 'bic') and (AMnemonic <> 'bfi') and
      (AMnemonic <> 'bfc') and (AMnemonic <> 'bkpt') and (AMnemonic <> 'bxj'));
end;

// The target of a direct branch: the last operand is "#0x1234".
function BranchTarget(const AMnemonic, AOperands: string; out ATarget: UInt64): Boolean;
var
  LPos: Integer;
  LText: string;
begin
  Result := False;
  if not IsDirectBranch(AMnemonic) then
    Exit;
  LPos := LastDelimiter('#', AOperands);
  if LPos = 0 then
    Exit;
  LText := Trim(Copy(AOperands, LPos + 1, MaxInt));
  if not LText.StartsWith('0x', True) then
    Exit;
  Result := TryStrToUInt64('$' + Copy(LText, 3, MaxInt), ATarget);
end;

function TCapstoneApi.Decode(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
  const AMaxInstructions: Integer): TArray<TDisasmLine>;
var
  LList: TList<TDisasmLine>;
  LLine: TDisasmLine;
  LInstruction: Pointer;
  LRaw: PByte;
  LOffset, LSize, LStep, LTaken: Integer;
  LMnemonic, LOperands: string;
  LTarget: UInt64;
begin
  if not (AArch in [daArm, daArm64]) then
    Exit(nil);
  if AArch = daArm then
    LStep := 2
  else
    LStep := 4;
  LList := TList<TDisasmLine>.Create;
  try
    LOffset := 0;
    while (LOffset < Length(ACode)) and (LList.Count < AMaxInstructions) do
    begin
      // one instruction per call: the size of cs_insn (the step inside an array) depends on the version
      LInstruction := nil;
      if (FDisasm(FHandles[AArch], @ACode[LOffset], NativeUInt(Length(ACode) - LOffset),
        ABaseAddress + UInt64(LOffset), 1, LInstruction) = 0) or (LInstruction = nil) then
      begin
        // not decodable: show the bytes as data and go on at the next possible instruction start
        LLine := Default(TDisasmLine);
        LTaken := Min(LStep, Length(ACode) - LOffset);
        LLine.Address := ABaseAddress + UInt64(LOffset);
        LLine.Size := LTaken;
        SetLength(LLine.Bytes, LTaken);
        Move(ACode[LOffset], LLine.Bytes[0], LTaken);
        if LTaken = 4 then
          LLine.Text := Format('dcd 0x%.8x', [PCardinal(@LLine.Bytes[0])^])
        else if LTaken = 2 then
          LLine.Text := Format('dcw 0x%.4x', [PWord(@LLine.Bytes[0])^])
        else
          LLine.Text := 'db 0x' + IntToHex(LLine.Bytes[0], 2);
        LLine.IsData := True;
        LList.Add(LLine);
        Inc(LOffset, LTaken);
        Continue;
      end;
      try
        LRaw := PByte(LInstruction);
        LSize := PWord(NativeUInt(LRaw) + NativeUInt(FLayout.Size))^;
        LLine := Default(TDisasmLine);
        LLine.Address := PUInt64(NativeUInt(LRaw) + NativeUInt(FLayout.Address))^;
        LLine.Size := LSize;
        SetLength(LLine.Bytes, LSize);
        if LSize > 0 then
          Move(PByte(NativeUInt(LRaw) + NativeUInt(FLayout.Bytes))^, LLine.Bytes[0], Min(LSize, 24));
        LMnemonic := LowerCase(ReadText(PByte(NativeUInt(LRaw) + NativeUInt(FLayout.Mnemonic)), 32));
        LOperands := ReadText(PByte(NativeUInt(LRaw) + NativeUInt(FLayout.Operands)), 160);
        LLine.Text := Trim(LMnemonic + ' ' + LOperands);
        if BranchTarget(LMnemonic, LOperands, LTarget) then
        begin
          LLine.HasTarget := True;
          LLine.Target := LTarget;
        end;
      finally
        FFree(LInstruction, 1);
      end;
      LList.Add(LLine);
      Inc(LOffset, Max(1, LSize));
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

{ TCapstoneBackend }

function TCapstoneBackend.Name: string;
begin
  Result := 'Capstone';
end;

function TCapstoneBackend.Supports(const AArch: TDisasmArch): Boolean;
begin
  Result := (AArch in [daArm, daArm64]) and (Api <> nil);
end;

function TCapstoneBackend.Disassemble(const ACode: TBytes; const ABaseAddress: UInt64; const AIs64: Boolean;
  const AMaxInstructions: Integer): TArray<TDisasmLine>;
begin
  // x86 and x64 stay with NativeAsm
  Result := nil;
end;

function TCapstoneBackend.DisassembleArch(const ACode: TBytes; const ABaseAddress: UInt64; const AArch: TDisasmArch;
  const AMaxInstructions: Integer): TArray<TDisasmLine>;
begin
  if Supports(AArch) then
    Result := Api.Decode(ACode, ABaseAddress, AArch, AMaxInstructions)
  else
    Result := nil;
end;

initialization
  RegisterDisassembler('Capstone',
    function: IDisassembler
    begin
      Result := TCapstoneBackend.Create;
    end);

finalization
  GApi.Free;

end.
