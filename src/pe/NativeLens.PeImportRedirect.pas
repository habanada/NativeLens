// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeImportRedirect;

// Redirects one imported function to a library of your own; the other functions it shares a DLL with are left as
// they are (NativeLens.PeImportEdit renames a whole import, which would take every function of that DLL with it).
// A new import is added for the new library and function (NativeLens.PeImports.AddImports), then every place in
// the code that calls or jumps through the import address table slot of the old function ("call/jmp [slot]" on
// x86 with an absolute address, "call/jmp [rip+x]" on x64) is rewritten to the new slot instead. This is a byte
// scan of the executable sections, not a disassembly: a data byte that happens to form the same six bytes would
// be changed by mistake, and a call built another way (through a register, a thunk copied elsewhere, an entry
// bound at load time) is not found. Check the result (the Disassemble view, or a comparison) before you trust it;
// when nothing is found the new import still exists, and the message gives both addresses to patch by hand.

interface

uses
  System.SysUtils;

function RedirectImport(const AImage: TBytes; const ADescriptor, AThunk: Integer; const ANewDll, ANewFunction: string;
  out AResult: TBytes; out AMessage: string): Boolean;

implementation

uses
  NativeLens.PeImportEdit, NativeLens.PeImports;

const
  ScnMemExecute = $20000000;

// Finds "FF 15 <imm32>" (call) and "FF 25 <imm32>" (jmp) with the ModRM byte for [disp32]-only addressing
// (mod=00, rm=101) in every executable section, where the 4 byte operand points at AOldRva, and rewrites it to
// point at ANewRva instead (x86: an absolute address, ImageBase + RVA; x64: RIP-relative, the end of the
// instruction + the signed operand). Returns how many sites were changed.
function PatchCodeReferences(var AImage: TBytes; const AOldRva, ANewRva: Cardinal; const AIs64: Boolean): Integer;
var
  LPe, LOpt, LSecTable: Int64;
  LNumSec, LOptSize, I: Integer;
  LImageBase: UInt64;
  LSecVa, LSecRaw, LSecRawSize, LSecChars: Cardinal;
  LOff, LEnd: Int64;
  LImm: Cardinal;
  LInstrRva, LTargetRva: Int64;
  LNewDisp: Int64;

  function U16(const AOffset: Int64): Word;
  begin
    Move(AImage[AOffset], Result, 2);
  end;

  function U32(const AOffset: Int64): Cardinal;
  begin
    Move(AImage[AOffset], Result, 4);
  end;

begin
  Result := 0;
  LPe := U32($3C);
  LOpt := LPe + 24;
  LOptSize := U16(LPe + 20);
  if AIs64 then
    LImageBase := UInt64(U32(LOpt + 24)) or (UInt64(U32(LOpt + 28)) shl 32)
  else
    LImageBase := U32(LOpt + 28);
  LNumSec := U16(LPe + 6);
  LSecTable := LOpt + LOptSize;
  for I := 0 to LNumSec - 1 do
  begin
    LSecChars := U32(LSecTable + I * 40 + 36);
    if LSecChars and ScnMemExecute = 0 then
      Continue;
    LSecVa := U32(LSecTable + I * 40 + 12);
    LSecRaw := U32(LSecTable + I * 40 + 20);
    LSecRawSize := U32(LSecTable + I * 40 + 16);
    if (LSecRaw = 0) or (LSecRawSize < 6) then
      Continue;
    LEnd := Int64(LSecRaw) + LSecRawSize - 6;
    if LEnd > Length(AImage) - 6 then
      LEnd := Length(AImage) - 6;
    LOff := LSecRaw;
    while LOff <= LEnd do
    begin
      if (AImage[LOff] = $FF) and ((AImage[LOff + 1] = $15) or (AImage[LOff + 1] = $25)) then
      begin
        LImm := U32(LOff + 2);
        if AIs64 then
        begin
          LInstrRva := Int64(LSecVa) + (LOff - Int64(LSecRaw)) + 6;
          LTargetRva := LInstrRva + Int64(Integer(LImm));
          if LTargetRva = Int64(AOldRva) then
          begin
            LNewDisp := Int64(ANewRva) - LInstrRva;
            if (LNewDisp < Low(Integer)) or (LNewDisp > High(Integer)) then
            begin
              Inc(LOff);
              Continue;
            end;
            LImm := Cardinal(Integer(LNewDisp));
            Move(LImm, AImage[LOff + 2], 4);
            Inc(Result);
            Inc(LOff, 6);
            Continue;
          end;
        end
        else if UInt64(LImm) = LImageBase + AOldRva then
        begin
          LImm := Cardinal(LImageBase + ANewRva);
          Move(LImm, AImage[LOff + 2], 4);
          Inc(Result);
          Inc(LOff, 6);
          Continue;
        end;
      end;
      Inc(LOff);
    end;
  end;
end;

function IsIs64(const AImage: TBytes): Boolean;
var
  LPe: Cardinal;
  LMagic: Word;
begin
  Move(AImage[$3C], LPe, 4);
  Move(AImage[LPe + 24], LMagic, 2);
  Result := LMagic = $20B;
end;

function RedirectImport(const AImage: TBytes; const ADescriptor, AThunk: Integer; const ANewDll, ANewFunction: string;
  out AResult: TBytes; out AMessage: string): Boolean;
var
  LOldRva, LNewRva: Cardinal;
  LRequests: TArray<TImportRequest>;
  LOptions: TImportAddOptions;
  LAfterAdd: TBytes;
  LAddMessage: string;
  LImports: TArray<TImportEntry>;
  LIs64: Boolean;
  LCount, I: Integer;
begin
  Result := False;
  AMessage := '';
  AResult := nil;
  try
    if (Length(AImage) < $200) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
      raise Exception.Create('This is not a PE file');
    LOldRva := ImportThunkIatRva(AImage, ADescriptor, AThunk);
    if LOldRva = 0 then
      raise Exception.Create('That function has no import address table slot (the imports may be bound: unbind them first)');
    SetLength(LRequests, 1);
    LRequests[0].Dll := ANewDll;
    LRequests[0].Functions := [ANewFunction];
    LOptions := Default(TImportAddOptions);
    if not AddImports(AImage, LRequests, LOptions, LAfterAdd, LAddMessage) then
      raise Exception.Create('The new import could not be added: ' + LAddMessage);
    LImports := ReadImports(LAfterAdd);
    LNewRva := 0;
    for I := High(LImports) downto 0 do
      if SameText(LImports[I].Dll, ANewDll) and (Length(LImports[I].Functions) = 1) and
        SameText(LImports[I].Functions[0], ANewFunction) then
      begin
        LNewRva := ImportThunkIatRva(LAfterAdd, I, 0);
        Break;
      end;
    if LNewRva = 0 then
      raise Exception.Create('The new import was added but its address table slot could not be found again');
    LIs64 := IsIs64(LAfterAdd);
    LCount := PatchCodeReferences(LAfterAdd, LOldRva, LNewRva, LIs64);
    AResult := LAfterAdd;
    if LCount = 0 then
      AMessage := Format('%s!%s added at RVA 0x%x. The byte scan found no call or jump through the old slot ' +
        '(RVA 0x%x): patch it to RVA 0x%x by hand, or the function is reached another way. ' +
        'The signature and checksum are no longer valid.', [ANewDll, ANewFunction, LNewRva, LOldRva, LNewRva])
    else
      AMessage := Format('%s!%s added at RVA 0x%x; %d call/jump site(s) through the old slot (RVA 0x%x) now use ' +
        'it instead. Check the result (Disassemble, or a comparison) before you trust it: this was a byte scan, ' +
        'not a disassembly. The signature and checksum are no longer valid.',
        [ANewDll, ANewFunction, LNewRva, LCount, LOldRva]);
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      AResult := nil;
      Result := False;
    end;
  end;
end;

end.
