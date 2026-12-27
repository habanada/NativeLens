// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Edits;

// Deliberately narrow binary writers. Import redirection requires an explicitly
// reviewed instruction RVA; a byte scan is not used as authorization to patch.
{$B-}

interface

uses System.SysUtils, System.JSON;

const
  RestoreMaxRedirectSites = 256;

type
  TRestoreCallSite = record
    Rva, IatRva: Cardinal;
    Offset: Int64;
    Instruction: string;
    Bytes: TBytes;
    RelocationPresent: Boolean;
  end;

function ValidRestoreSymbol(const AName: string): Boolean;
function InspectRestoreCall(const AImage: TBytes; ADescriptor, AThunk: Integer; ARva: Cardinal): TRestoreCallSite;
// Proposals for review: six-byte FF15/FF25 instructions in executable sections whose operand names the IAT slot of the
// symbol and that InspectRestoreCall accepts. A byte match can lie inside another instruction; the user decides.
function FindRestoreCallSites(const AImage: TBytes; ADescriptor, AThunk: Integer): TArray<TRestoreCallSite>;
function RewriteImportSymbol(const AImage: TBytes; ADescriptor, AThunk: Integer;
  const AOld, ANew: string): TBytes;
function RewriteRedirect(const AImage: TBytes; ADescriptor, AThunk: Integer;
  const AOld, ADll, ASymbol: string; const ASites: TArray<Cardinal>): TBytes;
function RewritePath(const AImage: TBytes; AOffset: Int64; AUnicode: Boolean;
  const AOld, ANew: string): TBytes;
function IsRestoreDosPath(const AText: string): Boolean;

implementation

uses System.Math, System.Generics.Collections, NativeLens.Restore.Layout, NativeLens.Restore.Pe, NativeLens.PeLayout,
  NativeLens.PeImportEdit, NativeLens.PeImports, NativeLens.Restore.Resources;

function ValidRestoreSymbol(const AName: string): Boolean;
var C: Char; I: Integer;
begin
  Result := False;
  if (AName = '') or (Length(AName) > 4096) then Exit;
  if AName.StartsWith('#') then
    Exit(TryStrToInt(Copy(AName, 2, MaxInt), I) and (I >= 0) and (I <= High(Word)) and (AName = '#' + IntToStr(I)));
  for C in AName do if (Ord(C) < 33) or (Ord(C) > 126) then Exit;
  Result := True;
end;

procedure CheckImport(const APe: TRestorePe; ADescriptor, AThunk: Integer; const AOld: string);
begin
  RestoreRequire(not APe.HasBound, 'Bound imports cannot be edited');
  RestoreRequire((ADescriptor >= 0) and (ADescriptor < Length(APe.Imports)), 'Invalid import descriptor');
  RestoreRequire((AThunk >= 0) and (AThunk < Length(APe.Imports[ADescriptor].Functions)), 'Invalid import symbol index');
  RestoreRequire(APe.Imports[ADescriptor].Functions[AThunk] = AOld, 'Import symbol precondition failed');
end;

// PE32 HIGHLOW relocation for the operand of an absolute indirect CALL/JMP.
function HasHighLow(const AImage: TBytes; const L: TRestoreLayout; ARva: Cardinal): Boolean;
var
  Base, Size, Page, BlockSize, P: Cardinal;
  Offset: Int64;
  I: Integer;
  Entry: Word;
begin
  Result := False;
  if not L.Directory(AImage, 5, Base, Size) then Exit;
  RestoreRequire((Size <= 16 * 1024 * 1024) and (UInt64(Base) + Size <= UInt64(High(Cardinal)) + 1), 'Relocation directory too large');
  P := 0;
  while P < Size do
  begin
    RestoreRequire(Size - P >= 8, 'Truncated relocation block');
    Offset := L.Offset(UInt64(Base) + P, 8);
    Page := Read32(AImage, Offset);
    BlockSize := Read32(AImage, Offset + 4);
    RestoreRequire((BlockSize >= 8) and (BlockSize <= Size - P) and ((BlockSize mod 2) = 0), 'Invalid relocation block');
    Offset := L.Offset(UInt64(Base) + P, BlockSize);
    for I := 0 to Integer((BlockSize - 8) div 2) - 1 do
    begin
      Entry := Read16(AImage, Offset + 8 + I * 2);
      if ((Entry shr 12) = 3) and (UInt64(Page) + (Entry and $FFF) = ARva) then Exit(True);
    end;
    Inc(P, BlockSize);
  end;
end;

function InspectRestoreCall(const AImage: TBytes; ADescriptor, AThunk: Integer; ARva: Cardinal): TRestoreCallSite;
var
  L: TRestoreLayout;
  Pe: TRestorePe;
  S: Integer;
  Operand: Cardinal;
  Disp: Integer;
  Target: Int64;
begin
  Result := Default(TRestoreCallSite);
  Pe := TRestorePe.Create(AImage);
  try
    RestoreRequire((ADescriptor >= 0) and (ADescriptor < Length(Pe.Imports)), 'Invalid descriptor');
    RestoreRequire((AThunk >= 0) and (AThunk < Length(Pe.Imports[ADescriptor].Functions)), 'Invalid thunk');
    RestoreRequire(not Pe.HasBound, 'Bound imports cannot be redirected');
    Result.IatRva := Pe.IatRva(ADescriptor, AThunk);
  finally Pe.Free; end;
  L := TRestoreLayout.Read(AImage);
  RestoreRequire((Read16(AImage, L.Opt + 70) and $4000) = 0, 'CFG image requires a specialized redirect writer');
  Result.Rva := ARva;
  RestoreRequire(Result.IatRva <> 0, 'No original IAT slot');
  Result.Offset := L.Offset(ARva, 6);
  S := LayoutSectionOfRva(L.Layout, ARva);
  RestoreRequire((L.SectionFlags(AImage, S) and $20000000) <> 0, 'Instruction must be in an executable section');
  RestoreRequire((AImage[Result.Offset] = $FF) and ((AImage[Result.Offset + 1] = $15) or
    (AImage[Result.Offset + 1] = $25)), 'Only six-byte FF15/FF25 indirect CALL/JMP is supported');
  Operand := Read32(AImage, Result.Offset + 2);
  if L.Is64 then
  begin
    Move(Operand, Disp, 4);
    Target := Int64(ARva) + 6 + Disp;
    RestoreRequire(Target = Result.IatRva, 'Instruction does not reference selected IAT slot');
  end
  else
  begin
    RestoreRequire(UInt64(Operand) = L.ImageBase + Result.IatRva, 'Instruction does not reference selected IAT slot');
    Result.RelocationPresent := HasHighLow(AImage, L, ARva + 2);
    // When relocation is absent only a genuinely fixed image is permitted.
    RestoreRequire(Result.RelocationPresent or (((Read16(AImage, L.Pe + 22) and 1) <> 0) and
      ((Read16(AImage, L.Opt + 70) and $40) = 0)), 'x86 operand has no HIGHLOW relocation and image is not fixed');
  end;
  Result.Bytes := Copy(AImage, Integer(Result.Offset), 6);
  if AImage[Result.Offset + 1] = $15 then Result.Instruction := 'call [IAT]'
  else Result.Instruction := 'jmp [IAT]';
end;

function FindRestoreCallSites(const AImage: TBytes; ADescriptor, AThunk: Integer): TArray<TRestoreCallSite>;
var
  L: TRestoreLayout;
  Pe: TRestorePe;
  IatRva, Rva, Operand: Cardinal;
  S: Integer;
  Disp: Integer;
  Start, Stop, P: Int64;
  Hit: Boolean;
  Rows: TList<TRestoreCallSite>;
begin
  Pe := TRestorePe.Create(AImage);
  try
    RestoreRequire((ADescriptor >= 0) and (ADescriptor < Length(Pe.Imports)), 'Invalid descriptor');
    RestoreRequire((AThunk >= 0) and (AThunk < Length(Pe.Imports[ADescriptor].Functions)), 'Invalid thunk');
    RestoreRequire(not Pe.HasBound, 'Bound imports cannot be redirected');
    IatRva := Pe.IatRva(ADescriptor, AThunk);
  finally Pe.Free; end;
  RestoreRequire(IatRva <> 0, 'No original IAT slot');
  L := TRestoreLayout.Read(AImage);
  RestoreRequire((Read16(AImage, L.Opt + 70) and $4000) = 0, 'CFG image requires a specialized redirect writer');
  Rows := TList<TRestoreCallSite>.Create;
  try
    for S := 0 to High(L.Layout.Sections) do
    begin
      if Rows.Count >= RestoreMaxRedirectSites then Break;
      if (L.SectionFlags(AImage, S) and $20000000) = 0 then Continue;
      if L.Layout.Sections[S].MappedRawPointer < 0 then Continue;
      Start := L.Layout.Sections[S].MappedRawPointer;
      Stop := Start + Int64(System.Math.Min(L.Layout.Sections[S].MappedRawSize, L.Layout.Sections[S].MappedVirtualSize)) - 6;
      Stop := System.Math.Min(Stop, Int64(Length(AImage)) - 6);
      P := Start;
      while (P <= Stop) and (Rows.Count < RestoreMaxRedirectSites) do
      begin
        if (AImage[P] = $FF) and ((AImage[P + 1] = $15) or (AImage[P + 1] = $25)) then
        begin
          Rva := Cardinal(Int64(L.Layout.Sections[S].VirtualAddress) + (P - Start));
          Operand := Read32(AImage, P + 2);
          if L.Is64 then
          begin
            Move(Operand, Disp, 4);
            Hit := Int64(Rva) + 6 + Disp = Int64(IatRva);
          end
          else
            Hit := UInt64(Operand) = L.ImageBase + IatRva;
          if Hit then
          try
            Rows.Add(InspectRestoreCall(AImage, ADescriptor, AThunk, Rva));
          except
            on ERestore do ;
          end;
        end;
        Inc(P);
      end;
    end;
    Result := Rows.ToArray;
  finally
    Rows.Free;
  end;
end;

function RewriteImportSymbol(const AImage: TBytes; ADescriptor, AThunk: Integer;
  const AOld, ANew: string): TBytes;
var Pe, After: TRestorePe; E: TImportEdit; Msg: string; I, J: Integer; Expected: string;
begin
  RestoreRequire(ValidRestoreSymbol(ANew) and (Length(ANew) <= 255) and (AOld <> ANew), 'Invalid or unchanged import symbol');
  Pe := TRestorePe.Create(AImage);
  try
    CheckImport(Pe, ADescriptor, AThunk, AOld);
    E.Descriptor := ADescriptor;
    E.Thunk := AThunk;
    E.NewText := ANew;
    if not EditImports(AImage, [E], Result, Msg) then raise ERestore.Create(Msg);
    After := TRestorePe.Create(Result);
    try
      RestoreRequire(Length(After.Imports) = Length(Pe.Imports), 'Import descriptor count changed');
      for I := 0 to High(Pe.Imports) do
      begin
        RestoreRequire((Pe.Imports[I].Dll = After.Imports[I].Dll) and
          (Length(Pe.Imports[I].Functions) = Length(After.Imports[I].Functions)), 'Unexpected import descriptor change');
        for J := 0 to High(Pe.Imports[I].Functions) do
        begin
          Expected := Pe.Imports[I].Functions[J];
          if (I = ADescriptor) and (J = AThunk) then Expected := ANew;
          RestoreRequire(After.Imports[I].Functions[J] = Expected, 'Unexpected import symbol change');
          RestoreRequire(Pe.IatRva(I, J) = After.IatRva(I, J), 'Existing IAT slot moved');
        end;
      end;
    finally After.Free; end;
  finally Pe.Free; end;
end;

function RewriteRedirect(const AImage: TBytes; ADescriptor, AThunk: Integer;
  const AOld, ADll, ASymbol: string; const ASites: TArray<Cardinal>): TBytes;
var
  Pe, After: TRestorePe;
  R: TImportRequest;
  Opt: TImportAddOptions;
  Sites: TArray<TRestoreCallSite>;
  L: TRestoreLayout;
  I, J, N: Integer;
  NewRva, Value: Cardinal;
  P, D: Int64;
  Disp: Integer;
  Msg: string;
begin
  RestoreRequire(ValidDllName(ADll) and ValidRestoreSymbol(ASymbol) and (Length(ASymbol) <= 255), 'Invalid replacement DLL or symbol');
  RestoreRequire((Length(ASites) > 0) and (Length(ASites) <= RestoreMaxRedirectSites), 'Supply reviewed instruction RVAs');
  Pe := TRestorePe.Create(AImage);
  try
    CheckImport(Pe, ADescriptor, AThunk, AOld);
    RestoreRequire(not (SameText(Pe.Imports[ADescriptor].Dll, ADll) and (AOld = ASymbol)), 'Redirection is unchanged');
    SetLength(Sites, Length(ASites));
    for I := 0 to High(ASites) do
    begin
      Sites[I] := InspectRestoreCall(AImage, ADescriptor, AThunk, ASites[I]);
      for J := 0 to I - 1 do RestoreRequire(Abs(Int64(ASites[I]) - ASites[J]) >= 6, 'Overlapping call sites');
    end;
    R.Dll := ADll;
    R.Functions := [ASymbol];
    Opt := Default(TImportAddOptions);
    Opt.NewSection := True;
    Opt.SeparateOft := True;
    if not AddImports(AImage, [R], Opt, Result, Msg) then raise ERestore.Create(Msg);
    After := TRestorePe.Create(Result);
    try
      N := Length(Pe.Imports);
      RestoreRequire(Length(After.Imports) = N + 1, 'Unexpected new import descriptor count');
      for I := 0 to N - 1 do
      begin
        RestoreRequire((Pe.Imports[I].Dll = After.Imports[I].Dll) and
          (Length(Pe.Imports[I].Functions) = Length(After.Imports[I].Functions)), 'Existing import changed');
        for J := 0 to High(Pe.Imports[I].Functions) do
        begin
          RestoreRequire(Pe.Imports[I].Functions[J] = After.Imports[I].Functions[J], 'Existing import symbol changed');
          RestoreRequire(Pe.IatRva(I, J) = After.IatRva(I, J), 'Existing IAT slot moved');
        end;
      end;
      RestoreRequire((After.Imports[N].Dll = ADll) and (Length(After.Imports[N].Functions) = 1) and
        (After.Imports[N].Functions[0] = ASymbol), 'Unexpected added import');
      NewRva := After.IatRva(N, 0);
      RestoreRequire(NewRva <> 0, 'No new IAT slot');
      L := TRestoreLayout.Read(Result);
      for I := 0 to High(Sites) do
      begin
        P := L.Offset(Sites[I].Rva, 6);
        RestoreRequire(BytesEqual(Copy(Result, Integer(P), 6), Sites[I].Bytes), 'Call site changed while adding import');
        if L.Is64 then
        begin
          D := Int64(NewRva) - (Int64(Sites[I].Rva) + 6);
          RestoreRequire((D >= Low(Integer)) and (D <= High(Integer)), 'New IAT slot outside RIP-relative reach');
          Disp := Integer(D);
          Move(Disp, Value, 4);
        end
        else
        begin
          RestoreRequire(L.ImageBase + NewRva <= High(Cardinal), 'New IAT address overflow');
          Value := Cardinal(L.ImageBase + NewRva);
        end;
        Put32(Result, P + 2, Value);
        InspectRestoreCall(Result, N, 0, Sites[I].Rva);
      end;
    finally After.Free; end;
  finally Pe.Free; end;
end;

function IsRestoreDosPath(const AText: string): Boolean;
var C: Char; Part: string; Parts: TArray<string>;
begin
  Result := False;
  if (Length(AText) < 4) or (Length(AText) > 1024) or not CharInSet(AText[1], ['A'..'Z', 'a'..'z']) or
    (Copy(AText, 2, 2) <> ':\') then Exit;
  for C in Copy(AText, 4, MaxInt) do
    if (Ord(C) < 32) or CharInSet(C, [':', '*', '?', '"', '<', '>', '|', '/']) then Exit;
  Parts := Copy(AText, 4, MaxInt).Split(['\']);
  for Part in Parts do if (Part = '') or (Part = '.') or (Part = '..') then Exit;
  Result := True;
end;

function RewritePath(const AImage: TBytes; AOffset: Int64; AUnicode: Boolean;
  const AOld, ANew: string): TBytes;
var
  L: TRestoreLayout;
  OldBytes, NewBytes: TBytes;
  Rows: TArray<TRestoreResource>;
  Row: TRestoreResource;
  S: TLayoutSection;
  I, J, Width, Index: Integer;
  Rva, D, Size: Cardinal;
  P: Int64;
  C: Char;
begin
  RestoreRequire(IsRestoreDosPath(AOld) and IsRestoreDosPath(ANew) and (AOld <> ANew), 'Use explicit absolute DOS file paths');
  if AUnicode then
  begin
    Width := 2;
    OldBytes := TEncoding.Unicode.GetBytes(AOld + #0);
    NewBytes := TEncoding.Unicode.GetBytes(ANew + #0);
  end
  else
  begin
    Width := 1;
    for C in AOld + ANew do RestoreRequire(Ord(C) < 128, 'Non-ASCII path requires UTF-16 mode');
    OldBytes := TEncoding.ASCII.GetBytes(AOld + #0);
    NewBytes := TEncoding.ASCII.GetBytes(ANew + #0);
  end;
  RestoreRequire(Length(NewBytes) <= Length(OldBytes), 'New path does not fit the existing string slot');
  CheckSpan(AImage, AOffset, Length(OldBytes));
  RestoreRequire(BytesEqual(Copy(AImage, Integer(AOffset), Length(OldBytes)), OldBytes), 'Original path bytes do not match');
  L := TRestoreLayout.Read(AImage);
  Index := -1;
  for I := 0 to High(L.Layout.Sections) do
  begin
    S := L.Layout.Sections[I];
    if (S.MappedRawPointer >= 0) and (AOffset >= S.MappedRawPointer) and
      (UInt64(AOffset - S.MappedRawPointer) + UInt64(Length(OldBytes)) <= S.MappedRawSize) then
    begin
      Index := I;
      Break;
    end;
  end;
  RestoreRequire(Index >= 0, 'Path must be in mapped section data');
  RestoreRequire((L.SectionFlags(AImage, Index) and $20000000) = 0, 'Path editing in executable sections is blocked');
  Rva := S.VirtualAddress + Cardinal(AOffset - S.MappedRawPointer);
  RestoreRequire(L.Offset(Rva, Length(OldBytes)) = AOffset, 'Ambiguous path offset');
  RestoreRequire((AOffset - S.MappedRawPointer >= Width) and ((not AUnicode) or ((AOffset mod 2) = 0)), 'Unsupported string boundary');
  for J := 1 to Width do RestoreRequire(AImage[AOffset - J] = 0, 'Path is not a standalone NUL-delimited string');
  for I := 0 to L.DirCount - 1 do
    if L.Directory(AImage, I, D, Size) and (Size > 0) then
    begin
      if I = 4 then P := D
      else
      begin
        // Directory pointers outside section data are not safe to reason about.
        P := L.Offset(D, Size);
      end;
      RestoreRequire((AOffset + Length(OldBytes) <= P) or (P + Int64(Size) <= AOffset), 'Path overlaps a PE data directory');
    end;
  Rows := RestoreResources(AImage);
  for Row in Rows do
    if Length(Row.Data) > 0 then
    begin
      P := L.Offset(Row.Rva, Length(Row.Data));
      RestoreRequire((AOffset + Length(OldBytes) <= P) or (P + Length(Row.Data) <= AOffset), 'Use the resource editor for resource strings');
    end;
  Result := Copy(AImage);
  FillChar(Result[AOffset], Length(OldBytes), 0);
  Move(NewBytes[0], Result[AOffset], Length(NewBytes));
end;

end.
