// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Run;

// The pseudo-Pascal of the routines of a file: the disassembler of NativeLens reads the code, the lifter and the structuring turn it into statements, the Delphi analysis
// of the same file gives the names (routines, imports, strings), and the catalogs of the run time library name the routines of the compilers.
//
// Nothing is run: the bytes of the file are read, and for a file that UPX, MPRESS or Petite packed the unpacked image that the analysis made in memory.

interface

uses
  System.SysUtils, System.Classes, NativeLens.Disasm, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Export;

type
  // A hint for a routine from outside (the knowledge base, see kb\README.md): gets the code of the routine (exactly the bytes that the flow reaches) and the pointer size (4 or 8),
  // returns a text for the header of the routine or ''. The hint is a candidate and is never taken as the name or the type of the routine.
  // ACode: the bytes from the start of the routine on (the code, then padding, constants and what follows); AMinLength: the length of the code that the flow reached;
  // ANextStart: the length up to the next known routine. The library entry is a routine that is at least AMinLength long and is not longer than ACode.
  // The name that the knowledge base gives a routine for the places that call it ('' when there is none or it is not unique): the same bytes as TPseudoKbLookup, the code is the start of the routine
  TPseudoKbNameLookup = function(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer): string of object;
  TPseudoKbLookup = function(const ACode: TBytes; const AWidth, AMinLength, ANextStart: Integer; out ALibrary: Boolean): string of object;

  TPseudoRunOptions = record
    // the folder with the catalogs of routine names (NLMAP1 files); '' for the folder "catalogs" next to the program or in data\catalogs of the checkout
    CatalogFolder: string;
    // only the routine that starts at this RVA (0: the routines of the file, in the order of their addresses)
    Rva: Cardinal;
    // how many routines at most (a Delphi program has thousands, most of them from the libraries)
    MaxRoutines: Integer;
    // routines longer than this many bytes are skipped
    MaxRoutineBytes: Integer;
    // the lifting stops after this many seconds (0: no limit; the reading for an outside reader has a limit of its own, see MaxSecondsOfAiExport): the routines that were done are kept
    MaxSeconds: Integer;
    // only the routines that have a name (methods from RTTI, routines that the scan knows by name)
    OnlyNamed: Boolean;
    // the address of the instruction behind each statement
    ShowAddresses: Boolean;
    // the exact text: every cast of a comparison is written (the readable text, the default, leaves out the casts that only repeat the type of the operand)
    Exact: Boolean;
    // routines that only jump (the stubs of the imports, "jmp [address]") are not counted as routines: they say nothing that the import table does not say
    SkipThunks: Boolean;
    // the routine that holds this address (0: not used); the start is the nearest start of a routine before it. Rva (the exact start) wins when both are set.
    ContainsRva: Cardinal;
    // only the methods of this class that have code in the file (the published methods of its RTTI), in the order of their addresses; '' for all routines
    OnlyClass: string;
    // only the code of the program itself, not the run time library and the components: from the unit behind the last library unit (see DelphiAppStart) to the end
    AppOnly: Boolean;
    // the reading for an outside reader (see NativeLens.Pseudo.Export): every routine of the file is read, with the addresses, and the stats get the files of the export. A Delphi file
    // is reduced to the code of the program when that can be found. The next three are only for the header of the facts.
    AiExport: Boolean;
    AiFileName: string;
    AiSha256: string;
    AiKind: string;
    // nil: no knowledge base
    KbLookup: TPseudoKbLookup;
    // nil: the calls of routines without a name show no library name
    KbNameLookup: TPseudoKbNameLookup;
  end;

// What happened to the routines. A routine is counted once, in one of these: lifted (a text was made), failed (it was tried and an error stopped it), or skipped (it was not tried, and
// the reason is named). The sum of all of them is the number of routines that the run looked at.
type
  TPseudoRunStats = record
    Lifted: Integer;
    Failed: Integer;
    SkippedLong: Integer;
    SkippedUnnamed: Integer;
    SkippedNotCode: Integer;
    SkippedNoBytes: Integer;
    SkippedThunks: Integer;
    // the time limit was reached: the routines behind the last lifted one were not read
    StoppedByTime: Boolean;
    // lifted routines whose end had to be moved because the estimated end cut the flow
    Extended: Integer;
    // the first failures as "name: reason"
    Failures: TArray<string>;
    // the index of the lifted routines as JSON Lines (see NativeLens.Pseudo.Index): the call graph, what each routine refers to, how sure its name is, how well it was read
    IndexJsonl: string;
    // the names of the imports that the lifted code calls and the strings that it refers to (without repeats): what the hypotheses read as "followed in the code"
    CodeImports: TArray<string>;
    CodeStrings: TArray<string>;
    // the names of the routines that have one (not the made-up ones)
    CodeNames: TArray<string>;
    // AiExport: the files of the export (name and text) and one line about them
    ExportFiles: TExportFiles;
    ExportSummary: string;
  end;

const
  // the reading for an outside reader of a very large file stops after this many seconds (the largest file of the corpus so far needed about 4 minutes)
  MaxSecondsOfAiExport = 1800;

function DefaultPseudoRunOptions: TPseudoRunOptions;
function PseudoStatsText(const AStats: TPseudoRunStats): string;
// The instructions of the disassembler as the lifter reads them
function LinesToInsns(const ALines: TArray<TDisasmLine>): TAsmInsns;
// The text for the file; AStats says what happened to each routine; ANote: why nothing was made
function PseudoPascalOfFile(const ABytes: TBytes; const AOptions: TPseudoRunOptions; out AStats: TPseudoRunStats; out ANote: string): string;

implementation

uses
  // the disassembler registers itself when its unit is linked: without this line a program that does not use it elsewhere (NativeLens.Auto) has none
  NativeLens.Disasm.NativeAsm, System.IOUtils, System.Diagnostics, System.Generics.Collections, NativeLens.AppPath, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi, NativeLens.Delphi.Deep, NativeLens.Delphi.Imports, NativeLens.Delphi.CodeInfer, NativeLens.Delphi.MapCatalog,
  NativeLens.Delphi.Signatures, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Structure, NativeLens.Pseudo.Print, NativeLens.Pseudo.Index, NativeLens.Pseudo.DelphiContext, NativeLens.Pseudo.RustCut, NativeLens.Pseudo.RustNames, NativeLens.Pseudo.GoCut, NativeLens.Delphi.Libraries, NativeLens.Delphi.UpxUnpack;

function DefaultPseudoRunOptions: TPseudoRunOptions;
begin
  Result.CatalogFolder := '';
  Result.Rva := 0;
  Result.MaxRoutines := 300;
  Result.MaxRoutineBytes := 16384;
  Result.MaxSeconds := 0;
  Result.OnlyNamed := False;
  Result.ShowAddresses := False;
  Result.Exact := False;
  Result.SkipThunks := False;
  Result.ContainsRva := 0;
  Result.OnlyClass := '';
  Result.AppOnly := False;
  Result.AiExport := False;
  Result.AiFileName := '';
  Result.AiSha256 := '';
  Result.AiKind := '';
  Result.KbLookup := nil;
  Result.KbNameLookup := nil;
end;

// A routine that begins with an unconditional jump out of itself: "jmp [address]" (an import stub), or "jmp rel" to an address outside the estimated routine. The jump ends
// the flow, so all the routine does is that jump; the bytes behind it are padding or the next routine, which the estimated end may not know yet, so the size of the
// estimate does not matter. A "jmp rel" into the estimated routine is code (a routine can begin with a jump over its own data) and is not a stub. The bytes are only
// looked at, nothing is lifted.
function IsJumpThunk(const AImage: TDelphiImage; const AStart, AEnd: Cardinal): Boolean;
var
  LSpan: TDelphiSpan;
  LTarget: Int64;
  LRel: Integer;
begin
  Result := False;
  if not AImage.Map(AStart, 2, LSpan) then
    Exit;
  if (AImage.Bytes[LSpan.Offset] = $FF) and (AImage.Bytes[LSpan.Offset + 1] = $25) then
    Exit(AImage.Map(AStart, 6, LSpan));
  if AImage.Bytes[LSpan.Offset] = $E9 then
  begin
    if not AImage.Map(AStart, 5, LSpan) then
      Exit;
    LRel := Integer(Cardinal(AImage.Bytes[LSpan.Offset + 1]) or (Cardinal(AImage.Bytes[LSpan.Offset + 2]) shl 8) or (Cardinal(AImage.Bytes[LSpan.Offset + 3]) shl 16) or
      (Cardinal(AImage.Bytes[LSpan.Offset + 4]) shl 24));
    LTarget := Int64(AStart) + 5 + LRel;
  end
  else if AImage.Bytes[LSpan.Offset] = $EB then
    LTarget := Int64(AStart) + 2 + ShortInt(AImage.Bytes[LSpan.Offset + 1])
  else
    Exit;
  Result := (LTarget < Int64(AStart)) or (LTarget >= Int64(AEnd));
end;

// 16 bytes of 00, FF or CC in a row (the fill of sections and units, and of the linker): not code. Read as "add [eax], al" zeros make thousands of statements of nothing, and a
// routine of up to 300000 bytes of it took minutes. 90 (nop) is not in the list: a sled of nops can be code.
function IsFillByte(const AValue: Byte): Boolean;
begin
  Result := (AValue = $00) or (AValue = $FF) or (AValue = $CC);
end;

function IsPadding(const AImage: TDelphiImage; const AStart: Cardinal): Boolean;
var
  LSpan: TDelphiSpan;
  I: Integer;
begin
  Result := False;
  if not AImage.Map(AStart, 16, LSpan) then
    Exit;
  if not IsFillByte(AImage.Bytes[LSpan.Offset]) then
    Exit;
  for I := 1 to 15 do
    if AImage.Bytes[LSpan.Offset + I] <> AImage.Bytes[LSpan.Offset] then
      Exit;
  Result := True;
end;

function LinesToInsns(const ALines: TArray<TDisasmLine>): TAsmInsns;
var
  I, LCount: Integer;
  LInsn: TAsmInsn;
begin
  SetLength(Result, Length(ALines));
  LCount := 0;
  for I := 0 to High(ALines) do
  begin
    // a byte that was not code
    if ALines[I].IsData then
      Continue;
    ParseInsn(ALines[I].Address, ALines[I].Size, ALines[I].Text, LInsn);
    // a branch with a known target: the disassembler resolved it
    if ALines[I].HasTarget and (LInsn.OpCount = 1) and (LInsn.Ops[0].Kind in [okImm, okRel]) and ((LInsn.Mnemonic = 'call') or (LInsn.Mnemonic = 'jmp') or
      IsCondJump(LInsn.Mnemonic) or (Copy(LInsn.Mnemonic, 1, 4) = 'loop')) then
    begin
      LInsn.Ops[0].Kind := okRel;
      LInsn.Ops[0].Target := ALines[I].Target;
    end;
    Result[LCount] := LInsn;
    Inc(LCount);
  end;
  SetLength(Result, LCount);
end;

function CatalogFolderOf(const AOptions: TPseudoRunOptions): string;
var
  LCandidate: string;
begin
  if AOptions.CatalogFolder <> '' then
    Exit(AOptions.CatalogFolder);
  LCandidate := IncludeTrailingPathDelimiter(ModuleDir) + 'catalogs';
  if DirectoryExists(LCandidate) then
    Exit(LCandidate);
  // bin\Win64\Release of a checkout: data\catalogs three levels up
  LCandidate := ExpandFileName(IncludeTrailingPathDelimiter(ModuleDir) + '..\..\..\data\catalogs');
  if DirectoryExists(LCandidate) then
    Exit(LCandidate);
  Result := '';
end;

// the catalogs for this image: the files whose second column names a profile of the same pointer width
procedure LoadCatalogs(const AFolder: string; const AWidth: Integer; const AContext: TDelphiPseudoContext; const AIndexes: TList);
var
  LFiles: TArray<string>;
  LFile, LLine, LProfile: string;
  LFirst: TStringList;
  LEntries: TArray<TDelphiRoutineSignature>;
  LIndex: TDelphiMapIndex;
  LParts: TArray<string>;
begin
  if (AFolder = '') or not DirectoryExists(AFolder) then
    Exit;
  LFiles := TDirectory.GetFiles(AFolder, '*.tsv');
  for LFile in LFiles do
  begin
    // NLMAP1<TAB>profile<TAB>width
    LFirst := TStringList.Create;
    try
      try
        LFirst.LoadFromFile(LFile, TEncoding.UTF8);
      except
        Continue;
      end;
      if LFirst.Count = 0 then
        Continue;
      LLine := LFirst[0];
    finally
      LFirst.Free;
    end;
    LParts := LLine.Split([#9]);
    if (Length(LParts) < 3) or (LParts[0] <> 'NLMAP1') then
      Continue;
    if StrToIntDef(LParts[2], 0) <> AWidth then
      Continue;
    LProfile := LParts[1];
    try
      LEntries := LoadMapCatalog(LFile, LProfile, AWidth);
      LIndex := TDelphiMapIndex.Create(LEntries, LProfile, AWidth);
      AIndexes.Add(LIndex);
      AContext.AddCatalog(LIndex, LProfile);
    except
      // a catalog that cannot be read is left out
    end;
  end;
end;

function RoutineLabel(const AName: string; const AStart: Cardinal): string;
begin
  if AName <> '' then
    Result := AName
  else
    Result := 'Sub_' + IntToHex(AStart, 8);
end;

// The initialization or finalization procedure of a library unit (`System.SysUtils.initialization`). Delphi 11 and later put the procedures of all units into a section of their own (.itext)
// behind all other code, so the cut of the program (by address) does not take them out; they are the same few bytes in every program.
function IsLibraryUnitInit(const AName: string): Boolean;
var
  LUnit, LGroup: string;
begin
  Result := False;
  if (Length(AName) > 15) and (Copy(AName, Length(AName) - 14, 15) = '.initialization') then
    LUnit := Copy(AName, 1, Length(AName) - 15)
  else if (Length(AName) > 13) and (Copy(AName, Length(AName) - 12, 13) = '.finalization') then
    LUnit := Copy(AName, 1, Length(AName) - 13)
  else
    Exit;
  Result := DelphiUnitOrigin(LUnit, LGroup) = uoLibrary;
end;

function IsKnownStart(const AStarts: TArray<Cardinal>; const ARva: Cardinal): Boolean;
var
  L, H, M: Integer;
begin
  L := 0;
  H := High(AStarts);
  while L <= H do
  begin
    M := (L + H) div 2;
    if AStarts[M] = ARva then
      Exit(True);
    if AStarts[M] < ARva then
      L := M + 1
    else
      H := M - 1;
  end;
  Result := False;
end;

// the first start behind ARva (0: none)
function StartAfter(const AStarts: TArray<Cardinal>; const ARva: Cardinal): Cardinal;
var
  L, H, M: Integer;
begin
  Result := 0;
  L := 0;
  H := High(AStarts);
  while L <= H do
  begin
    M := (L + H) div 2;
    if AStarts[M] > ARva then
    begin
      Result := AStarts[M];
      H := M - 1;
    end
    else
      L := M + 1;
  end;
end;

type
  TImageRoutineSource = class
  private
    FImage: TDelphiImage;
    FStarts: TArray<Cardinal>;
    FDisassembler: IDisassembler;
    FBase: UInt64;
    FIs64: Boolean;
  public
    constructor Create(const AImage: TDelphiImage; const AStarts: TArray<Cardinal>; const ADisassembler: IDisassembler; const ABase: UInt64; const AIs64: Boolean);
    function Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
  end;

constructor TImageRoutineSource.Create(const AImage: TDelphiImage; const AStarts: TArray<Cardinal>; const ADisassembler: IDisassembler; const ABase: UInt64; const AIs64: Boolean);
begin
  inherited Create;
  FImage := AImage;
  FStarts := AStarts;
  FDisassembler := ADisassembler;
  FBase := ABase;
  FIs64 := AIs64;
end;

function TImageRoutineSource.Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
var
  LRva, LNext: Cardinal;
  LSpan: TDelphiSpan;
  LSize, I: Integer;
  LBytes: TBytes;
begin
  Result := False;
  AInsns := nil;
  AEnd := 0;
  if (AIs64 <> FIs64) or (AAddress < FBase) or (AAddress > High(UInt64) - 512) or (AAddress - FBase > High(Cardinal) - 512) then Exit;
  LRva := Cardinal(AAddress - FBase);
  if not IsKnownStart(FStarts, LRva) or not FImage.IsCode(LRva) or not FImage.Tail(LRva, LSpan) then Exit;
  LSize := 512;
  if LSpan.Size < LSize then LSize := LSpan.Size;
  if LSize <= 0 then Exit;
  LNext := StartAfter(FStarts, LRva);
  if (LNext > LRva) and (LNext - LRva < Cardinal(LSize)) then LSize := LNext - LRva;
  if not FImage.Map(LRva, LSize, LSpan) or not FImage.IsCode(LRva + Cardinal(LSize) - 1) then Exit;
  SetLength(LBytes, LSize);
  for I := 0 to LSize - 1 do LBytes[I] := FImage.Bytes[LSpan.Offset + I];
  try
    AInsns := LinesToInsns(FDisassembler.Disassemble(LBytes, AAddress, AIs64, 128));
  except
    on E: EOutOfMemory do raise;
    on E: Exception do Exit;
  end;
  AEnd := AAddress + UInt64(LSize);
  Result := Length(AInsns) > 0;
end;

// More routine starts for a file that has no table of its functions (a Rust program): the code that nothing calls directly is not found by the scan (functions that are only called through
// a pointer: trait objects, tables of functions). Two kinds of starts, from the routines that were read (their extents are known by then):
//  - the target of a direct call that lies outside every routine that was read (certain),
//  - a pointer in a data section that points into code outside every routine, at a place that looks like a start (16 byte aligned, or behind a return, a break or padding).
// Measured in a Rust ransomware (GNU, 32 bit): 3750 such pointers outside the 5368 routines found by the scan, 6 MB of code between the routines. ALimit: the end of the code that is read
// (0: all). At most AMax starts. The result is sorted.
function DiscoverMoreStarts(const AImage: TDelphiImage; const AStarts: TArray<Cardinal>; const ARecords: TRoutineRecords; const ABase: UInt64; const ALimit: Cardinal;
  const AMax: Integer): TArray<Cardinal>;
var
  LLow, LHigh: Cardinal;
  LCovered, LSeed: TBytes;
  I, K, J, LCount, LStep: Integer;
  LSection: TDelphiSection;
  LSpan: TDelphiSpan;
  LValue: UInt64;
  LRva: Cardinal;
  LOffset, LRawEnd: NativeInt;
  LRecordStart, LRecordStop: Cardinal;

  function InCode(ARva: Cardinal): Boolean;
  begin
    Result := (ARva >= LLow) and (ARva < LHigh) and AImage.IsCode(ARva);
  end;

  procedure MarkCovered(AFrom, ATo: Cardinal);
  var
    X: Cardinal;
  begin
    if AFrom < LLow then
      AFrom := LLow;
    if ATo > LHigh then
      ATo := LHigh;
    X := AFrom;
    while X < ATo do
    begin
      LCovered[X - LLow] := 1;
      Inc(X);
    end;
  end;

  function Plausible(ARva: Cardinal): Boolean;
  var
    LBefore, LFirst: Byte;
  begin
    Result := False;
    // not padding: a pointer to the 16 or 4096 byte aligned filling between two routines (00, CC, 90 in a row) is no start (measured: 986 of the first 19975 new starts were such
    // places, they read as an empty routine)
    if not AImage.Map(ARva, 4, LSpan) then
      Exit;
    LFirst := AImage.Bytes[LSpan.Offset];
    if (LFirst = $00) or (LFirst = $CC) or (LFirst = $90) then
      Exit;
    if (AImage.Bytes[LSpan.Offset + 1] = LFirst) and (AImage.Bytes[LSpan.Offset + 2] = LFirst) and (AImage.Bytes[LSpan.Offset + 3] = LFirst) then
      Exit;
    if ARva mod 16 = 0 then
      Exit(True);
    if (ARva > LLow) and AImage.Map(ARva - 1, 1, LSpan) then
    begin
      LBefore := AImage.Bytes[LSpan.Offset];
      Result := (LBefore = $CC) or (LBefore = $90) or (LBefore = $C3);
    end;
  end;

  procedure AddSeed(ARva: Cardinal);
  begin
    if (not InCode(ARva)) or ((ALimit <> 0) and (ARva >= ALimit)) then
      Exit;
    if (LCovered[ARva - LLow] = 0) and (LSeed[ARva - LLow] = 0) and not IsKnownStart(AStarts, ARva) then
    begin
      LSeed[ARva - LLow] := 1;
      Inc(LCount);
    end;
  end;

begin
  SetLength(Result, 0);
  LLow := High(Cardinal);
  LHigh := 0;
  for I := 0 to AImage.SectionCount - 1 do
    if AImage.IsCode(AImage.Sections[I].RVA) then
    begin
      if AImage.Sections[I].RVA < LLow then
        LLow := AImage.Sections[I].RVA;
      if Cardinal(AImage.Sections[I].VirtualEnd) > LHigh then
        LHigh := Cardinal(AImage.Sections[I].VirtualEnd);
    end;
  if (LHigh <= LLow) or (LHigh - LLow > 64 * 1024 * 1024) then
    Exit;
  SetLength(LCovered, LHigh - LLow);
  SetLength(LSeed, LHigh - LLow);
  // what the routines that were read cover
  for I := 0 to High(ARecords) do
  begin
    if ARecords[I].Start < ABase then
      Continue;
    LRecordStart := Cardinal(ARecords[I].Start - ABase);
    LRecordStop := Cardinal(ARecords[I].Stop - ABase);
    if LRecordStop <= LRecordStart then
      LRecordStop := LRecordStart + 1;
    MarkCovered(LRecordStart, LRecordStop);
  end;
  LCount := 0;
  // the direct calls
  for I := 0 to High(ARecords) do
    for K := 0 to High(ARecords[I].Calls) do
      if (ARecords[I].Calls[K].Kind = 'direct') and (ARecords[I].Calls[K].Target >= ABase) and (ARecords[I].Calls[K].Target - ABase < High(Cardinal)) then
        AddSeed(Cardinal(ARecords[I].Calls[K].Target - ABase));
  // the pointers in the data sections
  LStep := 4;
  if AImage.Width = 8 then
    LStep := 8;
  for I := 0 to AImage.SectionCount - 1 do
  begin
    LSection := AImage.Sections[I];
    if AImage.IsCode(LSection.RVA) or (LSection.Raw.Size = 0) then
      Continue;
    LOffset := LSection.Raw.Offset;
    LRawEnd := LOffset + LSection.Raw.Size;
    if LRawEnd > Length(AImage.Bytes) then
      LRawEnd := Length(AImage.Bytes);
    while LOffset + LStep <= LRawEnd do
    begin
      LValue := UInt64(AImage.Bytes[LOffset]) or (UInt64(AImage.Bytes[LOffset + 1]) shl 8) or (UInt64(AImage.Bytes[LOffset + 2]) shl 16) or (UInt64(AImage.Bytes[LOffset + 3]) shl 24);
      if LStep = 8 then
        LValue := LValue or (UInt64(AImage.Bytes[LOffset + 4]) shl 32) or (UInt64(AImage.Bytes[LOffset + 5]) shl 40) or (UInt64(AImage.Bytes[LOffset + 6]) shl 48) or (UInt64(AImage.Bytes[LOffset + 7]) shl 56);
      if (LValue >= ABase) and (LValue - ABase < High(Cardinal)) then
      begin
        LRva := Cardinal(LValue - ABase);
        if InCode(LRva) and Plausible(LRva) then
          AddSeed(LRva);
      end;
      Inc(LOffset, LStep);
      if LCount >= AMax then
        Break;
    end;
    if LCount >= AMax then
      Break;
  end;
  SetLength(Result, LCount);
  J := 0;
  for I := 0 to High(LSeed) do
    if LSeed[I] <> 0 then
    begin
      if J >= LCount then
        Break;
      Result[J] := LLow + Cardinal(I);
      Inc(J);
    end;
  SetLength(Result, J);
end;

// The text of one routine. The end that the caller guessed (the next known start) is checked against the flow of the code: when the flow falls off it, or a jump that is no tail
// call goes past it, the end is moved to the next start and the routine is made again (a few times at most). A guess that lies far behind the reachable code is cut back to
// the end of that code (once). AEnd is the end that was used.
function OneRoutine(const AImage: TDelphiImage; const AAnalysis: TDelphiAnalysis; const AContext: TDelphiPseudoContext; const ADisassembler: IDisassembler;
  const AStarts: TArray<Cardinal>; const AStart: Cardinal; var AEnd: Cardinal; const AName: string; const AOptions: TPseudoRunOptions; out AExtended: Boolean;
  out AText: string; out AError: string; out ARecord: TRoutineRecord): Boolean;
var
  LSpan: TDelphiSpan;
  LBytes: TBytes;
  LLines: TArray<TDisasmLine>;
  LInsns: TAsmInsns;
  LLifter: TLifter;
  LStructurer: TStructurer;
  LPrint: TPrintOptions;
  LSize, I, LTries, LZero: Integer;
  LIs64, LAgain, LShrunk: Boolean;
  LNewEnd, LTarget: Cardinal;
  LNote: string;
  LNameSource: Integer;
  LNameInfo: TRoutineInfo;
  LHint: string;
  LReached: Integer;
  LNextStart: Cardinal;
  LWhole: TBytes;
  LWholeSize, LGap: Integer;
  LKbLibrary: Boolean;
begin
  Result := False;
  ARecord := Default(TRoutineRecord);
  AExtended := False;
  LShrunk := False;
  AText := '';
  AError := '';
  LIs64 := AAnalysis.PointerSize = 8;
  LNote := '';
  for LTries := 0 to 4 do
  begin
    LSize := Integer(AEnd - AStart);
    // the routine is inside one section: Map gives the bytes of the file
    while (LSize > 0) and not AImage.Map(AStart, LSize, LSpan) do
      Dec(LSize, 16);
    if LSize <= 0 then
    begin
      AError := 'the bytes of the routine are not in the file';
      Exit;
    end;
    SetLength(LBytes, LSize);
    for I := 0 to LSize - 1 do
      LBytes[I] := AImage.Bytes[LSpan.Offset + I];
    // 16 bytes of 00, FF or CC in a row are padding or data, not code: the entry point of a Delphi program ends in a call that never returns, and the bytes up to the next known
    // routine are zero (they were read as 500 instructions "add [eax], al"). The routine ends where the run starts.
    LZero := 0;
    for I := 0 to LSize - 1 do
    begin
      if IsFillByte(LBytes[I]) and (I > 0) and (LBytes[I] = LBytes[I - 1]) then
        Inc(LZero)
      else if IsFillByte(LBytes[I]) then
        LZero := 1
      else
        LZero := 0;
      if LZero >= 16 then
      begin
        if I - 15 > 0 then
        begin
          LSize := I - 15;
          SetLength(LBytes, LSize);
        end;
        Break;
      end;
    end;
    LLines := ADisassembler.Disassemble(LBytes, AAnalysis.ImageBase + AStart, LIs64, 1000000);
    LInsns := LinesToInsns(LLines);
    LLifter := TLifter.Create(LInsns, AAnalysis.ImageBase + AStart, AAnalysis.ImageBase + AStart + UInt64(LSize), LIs64, AContext);
    try
      // does the estimated end cut the flow?
      LAgain := False;
      LNewEnd := 0;
      if LTries < 4 then
      begin
        if LLifter.Cfg.FallsOffEnd then
        begin
          LNewEnd := StartAfter(AStarts, AEnd - 1);
          LAgain := True;
          LNote := 'the flow of the code runs past the estimated end of the routine';
        end;
        for I := 0 to High(LLifter.Cfg.OutsideTargets) do
        begin
          LTarget := Cardinal(LLifter.Cfg.OutsideTargets[I] - AAnalysis.ImageBase);
          // a conditional jump out, or a jump to something that is not a known routine, is part of this routine
          if (LLifter.Cfg.OutsideConditional[I] or not IsKnownStart(AStarts, LTarget)) and (LTarget > AStart) and (LTarget >= AEnd) and
            (LTarget - AStart < Cardinal(AOptions.MaxRoutineBytes)) then
          begin
            LNewEnd := StartAfter(AStarts, LTarget);
            LAgain := True;
            LNote := 'a jump goes past the estimated end of the routine to an address that is no known routine';
          end;
        end;
      end;
      if LAgain then
      begin
        if (LNewEnd = 0) or (LNewEnd <= AEnd) or (LNewEnd - AStart > Cardinal(AOptions.MaxRoutineBytes)) then
          LAgain := False;
      end;
      if LAgain then
      begin
        AEnd := LNewEnd;
        AExtended := True;
        Continue;
      end;
      // the guessed end lies far behind the code that the flow reaches (the next known start can be far away when data or a class table follows the routine):
      // the end is the end of the reachable code, once. Everything reachable stays: the targets of reachable blocks are reachable themselves.
      if (LTries < 4) and not LShrunk and not AExtended then
      begin
        LNewEnd := Cardinal(LLifter.Cfg.ReachedEnd - AAnalysis.ImageBase);
        if (LNewEnd > AStart) and (LNewEnd < AEnd) then
        begin
          AEnd := LNewEnd;
          LShrunk := True;
          Continue;
        end;
      end;
      LLifter.Run;
      if AExtended then
        LLifter.Notes.Add('the end of the routine was estimated: ' + LNote + '; it was moved to 0x' + IntToHex(AAnalysis.ImageBase + AEnd, 1));
      if LLifter.Cfg.FallsOffEnd then
        LLifter.Notes.Add('the end of the routine is not certain: the flow of the code runs to the end of the bytes that were looked at');
      LStructurer := TStructurer.Create(LLifter);
      try
        LPrint := DefaultPrintOptions;
        LPrint.Name := AName;
        LPrint.ShowAddresses := AOptions.ShowAddresses;
        LPrint.Readable := not AOptions.Exact;
        AText := PrintRoutine(LLifter, LStructurer.Build, LPrint);
      finally
        LStructurer.Free;
      end;
      LHint := '';
      LKbLibrary := False;
      // a candidate from the knowledge base for exactly the bytes that the flow reaches (it only matches when the extent is right)
      if Assigned(AOptions.KbLookup) and (LLifter.Cfg.ReachedEnd > AAnalysis.ImageBase + AStart) and
        (LLifter.Cfg.ReachedEnd - (AAnalysis.ImageBase + AStart) <= UInt64(LSize)) then
      begin
        LReached := Integer(LLifter.Cfg.ReachedEnd - (AAnalysis.ImageBase + AStart));
        // the library knows the whole routine: the code and the constants that sit behind it, but not the padding that the linker adds up to the next routine, and the
        // flow may not reach all of it (code behind a return, handlers). So up to 1 KB from the start is given, the lookup tries the ends that are possible.
        LWholeSize := 1024;
        LNextStart := StartAfter(AStarts, AStart);
        LGap := 0;
        if LNextStart > AStart then
          LGap := Integer(LNextStart - AStart);
        while (LWholeSize > LReached) and not AImage.Map(AStart, LWholeSize, LSpan) do
          Dec(LWholeSize, 16);
        if LWholeSize > LReached then
        begin
          SetLength(LWhole, LWholeSize);
          for I := 0 to High(LWhole) do
            LWhole[I] := AImage.Bytes[LSpan.Offset + I];
        end
        else
          LWhole := Copy(LBytes, 0, LReached);
        LHint := AOptions.KbLookup(LWhole, AAnalysis.PointerSize, LReached, LGap, LKbLibrary);
        if LHint <> '' then
          AText := '// ' + LHint + sLineBreak + AText;
      end;
      // the record for the index: the facts of the lifter, the measures of the text and where the name of the routine comes from
      LNameSource := NameNone;
      if AContext.RoutineAt(AAnalysis.ImageBase + AStart, LNameInfo) and LNameInfo.Known then
        LNameSource := LNameInfo.Source;
      ARecord := MakeRoutineRecord(LLifter, AText, AName, LNameSource);
      ARecord.KbLibrary := (LHint <> '') and LKbLibrary;
      Result := True;
      Exit;
    finally
      LLifter.Free;
    end;
  end;
end;

function PseudoStatsText(const AStats: TPseudoRunStats): string;
var
  LSkipped: Integer;
begin
  LSkipped := AStats.SkippedLong + AStats.SkippedUnnamed + AStats.SkippedNotCode + AStats.SkippedNoBytes + AStats.SkippedThunks;
  Result := IntToStr(AStats.Lifted) + ' lifted, ' + IntToStr(AStats.Failed) + ' failed, ' + IntToStr(LSkipped) + ' skipped';
  if LSkipped > 0 then
  begin
    Result := Result + ' (';
    if AStats.SkippedLong > 0 then
      Result := Result + IntToStr(AStats.SkippedLong) + ' too long, ';
    if AStats.SkippedUnnamed > 0 then
      Result := Result + IntToStr(AStats.SkippedUnnamed) + ' without a name, ';
    if AStats.SkippedNotCode > 0 then
      Result := Result + IntToStr(AStats.SkippedNotCode) + ' not code, ';
    if AStats.SkippedNoBytes > 0 then
      Result := Result + IntToStr(AStats.SkippedNoBytes) + ' without bytes, ';
    if AStats.SkippedThunks > 0 then
      Result := Result + IntToStr(AStats.SkippedThunks) + ' only a jump, ';
    Result := Copy(Result, 1, Length(Result) - 2) + ')';
  end;
  if AStats.Extended > 0 then
    Result := Result + '; the end of ' + IntToStr(AStats.Extended) + ' routine(s) was moved';
  if AStats.StoppedByTime then
    Result := Result + '; STOPPED at the time limit: the routines behind the last one were not read';
end;

function PseudoPascalOfFile(const ABytes: TBytes; const AOptions: TPseudoRunOptions; out AStats: TPseudoRunStats; out ANote: string): string;
var
  LOptions: TPseudoRunOptions;
  LImageBytes, LRebuilt: TBytes;
  LRebuiltAnalysis: TDelphiAnalysis;
  LUpxImports: TArray<TDelphiImportEntry>;
  LIsRebuilt: Boolean;
  LAnalysis: TDelphiAnalysis;
  LImage: TDelphiImage;
  LContext: TDelphiPseudoContext;
  LKbNames: TDictionary<UInt64, string>;
  LKbSize, LKbIdx, LKbGap: Integer;
  LKbSpan: TDelphiSpan;
  LKbCode: TBytes;
  LKbName: string;
  LRoutineSource: TImageRoutineSource;
  LIndexes: TList;
  LDisassembler: IDisassembler;
  LOut, LHead: TStringBuilder;
  LStarts: TArray<Cardinal>;
  I, LFirst, LLast: Integer;
  LName, LUnpackNote, LText, LError: string;
  LStart, LEnd: Cardinal;
  LIs64, LExtended, LClassMode: Boolean;
  LInfo: TRoutineInfo;
  LWanted: TArray<Cardinal>;
  K: Integer;
  LAppStart: Cardinal;
  LRec: TRoutineRecord;
  LRecords: TRoutineRecords;
  LScope: string;
  LCodeImports, LCodeStrings: TStringList;
  LAutoApp, LHasForm: Boolean;
  LAfter: Integer;
  LRustEnd: Cardinal;
  LRustProgram, LRustNamed: Boolean;
  LRustPlace: TRustPlace;
  LGoFunctions: TGoFunctions;
  LGoModule: string;
  LGoProgram: Boolean;
  LGoNames: TArray<string>;
  LGoIsProgram: TArray<Boolean>;
  LGoStarts: TArray<Cardinal>;
  LLastLibInit: Cardinal;
  LUpxGo: TUpxResult;
  LGoTry: TDelphiImage;
  LDone: TStringList;
  LRound, LNewCount: Integer;
  LMore, LMerged: TArray<Cardinal>;
  LMoreOK: Boolean;
  LMainSection: Integer;
  LUnitNamed: Boolean;
  LUnitOf: string;
  LWatch: TStopwatch;
  LLibMap: TDelphiLibraryMap;
  LHasLibMap, LByEvidence: Boolean;
  LExportOptions: TAiExportOptions;
  LExportResult: TAiExportResult;

  procedure Fail(const AName: string; const AReason: string);
  begin
    Inc(AStats.Failed);
    if Length(AStats.Failures) < 20 then
    begin
      SetLength(AStats.Failures, Length(AStats.Failures) + 1);
      AStats.Failures[High(AStats.Failures)] := AName + ': ' + AReason;
    end;
    LOut.AppendLine;
    LOut.AppendLine('// ' + AName + ': could not be lifted: ' + AReason);
  end;

  procedure AddRecord(const ARecord: TRoutineRecord);
  begin
    SetLength(LRecords, Length(LRecords) + 1);
    LRecords[High(LRecords)] := ARecord;
  end;

  // the routine that starts at ARva, which the scan may not know as a start: taken as the start of a routine if it is code
  procedure LiftAt(const ARva: Cardinal);
  var
    LAtStart, LAtEnd: Cardinal;
    LAtName: string;
  begin
    if not LImage.IsCode(ARva) then
    begin
      Inc(AStats.SkippedNotCode);
      ANote := 'the address 0x' + IntToHex(ARva, 1) + ' is not in code';
      Exit;
    end;
    LAtStart := ARva;
    LAtEnd := StartAfter(LStarts, LAtStart);
    if (LAtEnd = 0) or (Integer(LAtEnd - LAtStart) > LOptions.MaxRoutineBytes) then
      LAtEnd := LAtStart + Cardinal(LOptions.MaxRoutineBytes);
    LAtName := '';
    if LContext.RoutineAt(LAnalysis.ImageBase + LAtStart, LInfo) and LInfo.Known then
      LAtName := LInfo.Name;
    try
      if OneRoutine(LImage, LAnalysis, LContext, LDisassembler, LStarts, LAtStart, LAtEnd, LAtName, LOptions, LExtended, LText, LError, LRec) then
      begin
        Inc(AStats.Lifted);
        if LExtended then
          Inc(AStats.Extended);
        LOut.AppendLine;
        LOut.Append(LText);
        AddRecord(LRec);
      end
      else
        Fail(RoutineLabel(LAtName, LAtStart), LError);
    except
      on E: Exception do
        Fail(RoutineLabel(LAtName, LAtStart), E.ClassName + ': ' + E.Message);
    end;
  end;

begin
  Result := '';
  AStats := Default(TPseudoRunStats);
  ANote := '';
  LWatch := TStopwatch.StartNew;
  LOptions := AOptions;
  LAutoApp := False;
  if LOptions.AiExport then
  begin
    if LOptions.MaxSeconds = 0 then
      LOptions.MaxSeconds := MaxSecondsOfAiExport;
    // every routine with its addresses; routines that only jump say nothing
    LOptions.ShowAddresses := True;
    LOptions.SkipThunks := True;
    LOptions.MaxRoutines := 1000000;
    if LOptions.MaxRoutineBytes < 131072 then
      LOptions.MaxRoutineBytes := 131072;
  end;
  try
    LAnalysis := AnalyzeDelphiDeep(ABytes, LImageBytes, LUnpackNote);
  except
    on E: Exception do
    begin
      ANote := 'the file could not be read as an executable: ' + E.Message;
      Exit;
    end;
  end;
  // a Go program that UPX packed (AnalyzeDelphiDeep unpacks what is Delphi only): the unpacked image has the table of the functions, the packed file has not (measured: 3 files of
  // the corpus, one of them a stealer with the packages salat/screenshot ..., one a virus with main.add_startup / main.get_self_mutated_bytes)
  if LOptions.AiExport and (not LOptions.AppOnly) and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) and (LUnpackNote = '') and (Length(LAnalysis.Types.Classes) = 0) then
  try
    if UpxUnpackStatic(ABytes, LUpxGo) then
    begin
      // the image of a file that UPX packed has no PE header (the memory from RVA 0): read it by its load address and its pointer width
      try
        LGoTry := TDelphiImage.CreateMapped(LUpxGo.Image, LUpxGo.ImageBase);
      except
        on EDelphiRead do
          LGoTry := TDelphiImage.CreateHeaderless(LUpxGo.Image, LUpxGo.ImageBase, 4 + 4 * Ord(LUpxGo.Is64));
      end;
      try
        if LooksLikeGo(LGoTry) and GoFunctionTable(LGoTry, LGoFunctions, LGoModule) then
        begin
          LAnalysis := AnalyzeMappedDelphi(LUpxGo.Image, LUpxGo.ImageBase, TDelphiLimits.Standard);
          // the analysis of an image without header takes it for 32 bit
          LAnalysis.PointerSize := 4 + 4 * Ord(LUpxGo.Is64);
          LImageBytes := LUpxGo.Image;
          LUnpackNote := 'unpacked statically (nothing was run): ' + LUpxGo.Note;
        end;
      finally
        LGoTry.Free;
      end;
    end;
  except
    on Exception do
      LUnpackNote := LUnpackNote;
  end;
  // MPRESS: the file made from the unpacked image has the import directory that the image lacks; its analysis names the imports (same addresses as the image)
  LIsRebuilt := False;
  if (LUnpackNote <> '') and RebuildUnpackedFile(ABytes, LRebuilt) then
  try
    LRebuiltAnalysis := AnalyzeDelphi(LRebuilt);
    if (Length(LRebuiltAnalysis.Types.Classes) > 0) and (Length(LRebuiltAnalysis.Functions.Starts) > 0) then
    begin
      LAnalysis := LRebuiltAnalysis;
      LIsRebuilt := True;
    end;
  except
    on Exception do
      LIsRebuilt := False;
  end;
  // UPX: the image has no import directory; the list of UPX names the slots
  if (LUnpackNote <> '') and not LIsRebuilt and (Length(LAnalysis.Imports.Entries) = 0) and UpxImportEntries(ABytes, LUpxImports) then
    LAnalysis.Imports.Entries := LUpxImports;
  LStarts := LAnalysis.Functions.Starts;
  if Length(LStarts) = 0 then
  begin
    ANote := 'the analysis found no routines in the code';
    Exit;
  end;
  // a Delphi program: only its own code, when that can be found (the libraries of Delphi are thousands of routines that every program has)
  if LOptions.AiExport and not LOptions.AppOnly and (Length(LAnalysis.Types.Classes) > 0) then
  begin
    LOptions.AppOnly := True;
    LAutoApp := True;
  end;
  LIs64 := LAnalysis.PointerSize = 8;
  if LIs64 then
    LDisassembler := CreateDisassemblerFor(daX64)
  else
    LDisassembler := CreateDisassemblerFor(daX86);
  if LDisassembler = nil then
  begin
    ANote := 'no disassembler is available for this file';
    Exit;
  end;
  // the bytes of a file that was unpacked statically are the image as it lies in memory (byte index = RVA), not the layout of the file; MPRESS: the file that was
  // made from the image (it has the import directory, the image has none)
  if LIsRebuilt then
    LImage := TDelphiImage.Create(LRebuilt)
  else if LUnpackNote <> '' then
  begin
    // UPX and Petite: the image can lack its PE header (UPX without its header); the analysis reads such an image by its load address and pointer width
    try
      LImage := TDelphiImage.CreateMapped(LImageBytes, LAnalysis.ImageBase);
    except
      on EDelphiRead do
      begin
        LImage := TDelphiImage.CreateHeaderless(LImageBytes, LAnalysis.ImageBase, LAnalysis.PointerSize);
        // the whole image is one "code" section: data is read as code, and a routine of up to 300000 bytes made of it does not end in a useful time (a UPX file: the same
        // image with the usual limit is done in 2 seconds). The limit of the caller stays.
        LOptions.MaxRoutineBytes := AOptions.MaxRoutineBytes;
      end;
    end;
  end
  else
    LImage := TDelphiImage.Create(LImageBytes);
  // a Go program (reading for an outside reader): the function table of the program lists every function with its name; the program is the package main and the packages of its
  // module, the rest (runtime, standard library, other modules) is library and is not read (see NativeLens.Pseudo.GoCut). The names also serve the callers of the library routines.
  LGoProgram := False;
  if LOptions.AiExport and (not LOptions.AppOnly) and (Length(LAnalysis.Types.Classes) = 0) and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) then
  try
    if LooksLikeGo(LImage) and GoFunctionTable(LImage, LGoFunctions, LGoModule) then
    begin
      SetLength(LGoStarts, Length(LGoFunctions));
      SetLength(LGoNames, Length(LGoFunctions));
      SetLength(LGoIsProgram, Length(LGoFunctions));
      K := 0;
      for I := 0 to High(LGoFunctions) do
        if LImage.IsCode(LGoFunctions[I].RVA) and ((K = 0) or (LGoFunctions[I].RVA > LGoStarts[K - 1])) then
        begin
          LGoStarts[K] := LGoFunctions[I].RVA;
          LGoNames[K] := LGoFunctions[I].Name;
          LGoIsProgram[K] := LGoFunctions[I].IsProgram;
          Inc(K);
        end;
      SetLength(LGoStarts, K);
      SetLength(LGoNames, K);
      SetLength(LGoIsProgram, K);
      if K > 0 then
      begin
        LGoProgram := True;
        LStarts := LGoStarts;
        LAnalysis.Functions.Starts := LGoStarts;
        LAnalysis.Functions.StartNames := LGoNames;
      end;
    end;
  except
    on Exception do
      LGoProgram := False;
  end;
  LIndexes := TList.Create;
  LContext := TDelphiPseudoContext.Create(LImage, LAnalysis);
  LContext.GoAbi := LGoProgram;
  LContext.FixedLeaIsAddress := LGoProgram;
  LKbNames := nil;
  LOut := TStringBuilder.Create;
  LHead := TStringBuilder.Create;
  LRoutineSource := nil;
  try
    // the library names of the knowledge base for the routines of the file, for the places that call them (see TPseudoContext.SetKbNames)
    if Assigned(LOptions.KbNameLookup) then
    begin
      LKbNames := TDictionary<UInt64, string>.Create;
      for I := 0 to High(LStarts) do
      begin
        LKbSize := 1024;
        while (LKbSize >= 32) and not LImage.Map(LStarts[I], LKbSize, LKbSpan) do
          Dec(LKbSize, 16);
        if LKbSize < 32 then Continue;
        SetLength(LKbCode, LKbSize);
        for LKbIdx := 0 to High(LKbCode) do
          LKbCode[LKbIdx] := LImage.Bytes[LKbSpan.Offset + LKbIdx];
        LKbGap := 0;
        if I < High(LStarts) then LKbGap := Integer(LStarts[I + 1] - LStarts[I]);
        LKbName := LOptions.KbNameLookup(LKbCode, LAnalysis.PointerSize, 12, LKbGap);
        if LKbName <> '' then LKbNames.AddOrSetValue(LAnalysis.ImageBase + LStarts[I], LKbName);
      end;
      LContext.SetKbNames(LKbNames);
    end;
    LHead.AppendLine('// Pseudo-Pascal: a reading of the machine code by NativeLens, not source. The code was only read, nothing was run.');
    if LUnpackNote <> '' then
      LHead.AppendLine('// ' + StringReplace(LUnpackNote, sLineBreak, ' ', [rfReplaceAll]));
    if LGoProgram then
    begin
      LUnitOf := 'the package main';
      if LGoModule <> '' then
        LUnitOf := LUnitOf + ' and the packages of the module ' + LGoModule;
      LHead.AppendLine('// a Go program: the names are the ones of the function table of the program (package.Func), the program is ' + LUnitOf + '; the runtime and the standard library are not read');
    end;
    // a Rust program (reading for an outside reader): the code of the crate comes first, the standard library behind it; the end is where the allocator shims are (see NativeLens.Pseudo.RustCut)
    LRustEnd := 0;
    if LOptions.AiExport and (not LOptions.AppOnly) and (Length(LAnalysis.Types.Classes) = 0) and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) then
    try
      LRustEnd := RustProgramEnd(LImage);
    except
      on Exception do
        LRustEnd := 0;
    end;
    LRustProgram := (LRustEnd <> 0) or (LOptions.AiExport and (not LOptions.AppOnly) and (Length(LAnalysis.Types.Classes) = 0) and (LOptions.Rva = 0) and LooksLikeRust(LImage));
    // no allocator shims (GNU, 32 bit): the standard library is the dense run of routines with a place of panic in `library\...` at the end of the code (see RustLibraryTailStart)
    if LRustProgram and (LRustEnd = 0) and LOptions.AiExport and (not LOptions.AppOnly) and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) then
    try
      LRustEnd := RustLibraryTailStart(LImage, LStarts);
    except
      on Exception do
        LRustEnd := 0;
    end;
    if LRustProgram then
      LHead.AppendLine('// a Rust program: routines are named after a place of panic that they hold (std.sync.once.L55 = line 55 of std/src/sync/once.rs): a place in the source, not the name of the function; a routine without such a place has no name');
    if LRustEnd <> 0 then
      LHead.AppendLine('// a Rust program: the code of the crate (the program itself) ends at RVA 0x' + IntToHex(LRustEnd, 1) + '; behind it is the standard library, which is not read');
    LoadCatalogs(CatalogFolderOf(LOptions), LImage.Width, LContext, LIndexes);
    if LImage.Container = dcPE then
    begin
      LRoutineSource := TImageRoutineSource.Create(LImage, LStarts, LDisassembler, LAnalysis.ImageBase, LIs64);
      LContext.SetRoutineSource(LRoutineSource.Load);
    end;
    // the program without the libraries: where its units start
    LAppStart := 0;
    LHasLibMap := False;
    LByEvidence := False;
    if LOptions.AppOnly then
    begin
      // first by the evidence in the main code section (classes of library units against classes of the program, see DelphiAppStartInImage), then by the first handler
      try
        LAppStart := DelphiAppStartInImage(LAnalysis, LImage);
      except
        on Exception do
          LAppStart := 0;
      end;
      LByEvidence := LAppStart <> 0;
      if LAppStart = 0 then
        LAppStart := DelphiAppStart(LAnalysis);
      // no form is bound (a service, a DLL, a console program): the boundary comes from the init procedures of the library units and can lie behind most of the code (units of
      // the program that are named or built like library units, generic instances linked late). A cut that leaves under a tenth of the routines is not believed.
      if LAutoApp and (LAppStart <> 0) then
      begin
        LHasForm := False;
        for I := 0 to High(LAnalysis.Bindings) do
          if (LAnalysis.Bindings[I].State = bsResolved) and (LAnalysis.Bindings[I].CodeRVA <> 0) then
            LHasForm := True;
        LAfter := 0;
        for I := 0 to High(LStarts) do
          if LStarts[I] > LAppStart then
            Inc(LAfter);
        // the boundary of the evidence in the classes is believed more (all own symbols of 10 programs with a MAP were behind it): only a cut that leaves under 8 routines is not
        if (not LHasForm) and ((LByEvidence and (LAfter < 8)) or (not LByEvidence and (LAfter * 10 < Length(LStarts)))) then
          LAppStart := 0;
      end;
      if (LAppStart = 0) and LAutoApp then
      begin
        // the program cannot be found by its forms: all routines are read and told apart by the evidence in them
        LOptions.AppOnly := False;
        LAutoApp := False;
      end
      else if LAppStart = 0 then
      begin
        ANote := 'the code of the program cannot be told from the libraries: no event handler of a form is bound (only programs with forms are done)';
        Exit;
      end;
    end;
    if LOptions.AppOnly then
    begin
      // the init procedure of the last library unit is the boundary: the program starts with the next routine
      LAppStart := StartAfter(LStarts, LAppStart);
      // library units that the linker put behind the first unit of the program: the methods of their classes and the code between them are library code (see DelphiLibraryMap)
      LHasLibMap := False;
      try
        LLibMap := DelphiLibraryMap(LAnalysis);
        LHasLibMap := True;
        // a map that takes (nearly) everything behind the boundary for library code leaves nothing to read: the map is not believed (a program of a Delphi file whose classes all
        // belong to units that look like library units; measured: 1126 routines behind the boundary, 0 outside the map, nothing was lifted)
        LAfter := 0;
        for I := 0 to High(LStarts) do
          if (LStarts[I] >= LAppStart) and not InLibraryMap(LLibMap, LStarts[I]) then
            Inc(LAfter);
        if LAfter < 8 then
          LHasLibMap := False;
      except
        on Exception do
          LHasLibMap := False;
      end;
      LHead.AppendLine('// the code of the program itself: from RVA 0x' + IntToHex(LAppStart, 1) + ' (the unit behind the last library unit) to the end of the code');
    end;
    // an address inside a routine (the window asks for the routine under the cursor): the routine starts at the nearest start before it
    if (LOptions.Rva = 0) and (LOptions.ContainsRva <> 0) then
    begin
      if not LImage.IsCode(LOptions.ContainsRva) then
      begin
        Inc(AStats.SkippedNotCode);
        ANote := 'the address 0x' + IntToHex(LOptions.ContainsRva, 1) + ' is not in code';
        Exit;
      end;
      for I := High(LStarts) downto 0 do
        if LStarts[I] <= LOptions.ContainsRva then
        begin
          LOptions.Rva := LStarts[I];
          Break;
        end;
      if LOptions.Rva = 0 then
      begin
        Inc(AStats.SkippedNotCode);
        ANote := 'no routine starts before the address 0x' + IntToHex(LOptions.ContainsRva, 1);
        Exit;
      end;
    end;
    // the methods of one class (the Forms and Classes tabs of the Delphi window): the symbols of the analysis that belong to a class of this name
    LClassMode := (LOptions.Rva = 0) and (LOptions.OnlyClass <> '');
    if LClassMode then
    begin
      for I := 0 to High(LAnalysis.Symbols) do
        if (LAnalysis.Symbols[I].ClassIndex >= 0) and (LAnalysis.Symbols[I].ClassIndex <= High(LAnalysis.Types.Classes)) and
          SameText(LAnalysis.Types.Classes[LAnalysis.Symbols[I].ClassIndex].Name, LOptions.OnlyClass) then
        begin
          SetLength(LWanted, Length(LWanted) + 1);
          LWanted[High(LWanted)] := LAnalysis.Symbols[I].RVA;
        end;
      // in the order of the addresses
      for I := 0 to High(LWanted) - 1 do
        for K := I + 1 to High(LWanted) do
          if LWanted[K] < LWanted[I] then
          begin
            LStart := LWanted[I];
            LWanted[I] := LWanted[K];
            LWanted[K] := LStart;
          end;
      if Length(LWanted) = 0 then
        ANote := 'no method of the class ' + LOptions.OnlyClass + ' has code in this file (only published methods with code are known from the RTTI)';
      for I := 0 to High(LWanted) do
      begin
        if (I > 0) and (LWanted[I] = LWanted[I - 1]) then
          Continue;
        if AStats.Lifted + AStats.Failed >= LOptions.MaxRoutines then
          Break;
        LiftAt(LWanted[I]);
      end;
    end;
    // the routines to look at: one (--rva), or all in the order of the starts
    LFirst := 0;
    LLast := High(LStarts);
    if LClassMode then
      LLast := -1;
    if LOptions.Rva <> 0 then
    begin
      LFirst := -1;
      for I := 0 to High(LStarts) do
        if LStarts[I] = LOptions.Rva then
        begin
          LFirst := I;
          LLast := I;
          Break;
        end;
    end;
    if (LOptions.Rva <> 0) and (LFirst < 0) then
    begin
      // an address that the scan does not know as a start
      LiftAt(LOptions.Rva);
      LFirst := 0;
      LLast := -1;
    end;
    // the initialization procedures of the units lie in the order in which the units were linked, the library units in front of the units of the program: an `initialization` whose
    // unit is not named and that lies in front of the last initialization of a named library unit is a library unit too
    LLastLibInit := 0;
    LMainSection := LImage.SectionIndexOfRVA(LAppStart);
    if LOptions.AppOnly and (LAppStart <> 0) then
      for I := 0 to High(LStarts) do
        if (I <= High(LAnalysis.Functions.StartNames)) and IsLibraryUnitInit(LAnalysis.Functions.StartNames[I]) and (LStarts[I] > LLastLibInit) then
          LLastLibInit := LStarts[I];
    // a Rust program without a table of its functions: after the first round more starts are looked for in the code that was not read (see DiscoverMoreStarts)
    LMoreOK := LRustProgram and LOptions.AiExport and (not LOptions.AppOnly) and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) and (not LGoProgram);
    LDone := TStringList.Create;
    LDone.Sorted := True;
    LDone.Duplicates := dupIgnore;
    LRound := 0;
    repeat
    for I := LFirst to LLast do
    begin
      LStart := LStarts[I];
      if LMoreOK then
      begin
        if LDone.IndexOf(IntToStr(LStart)) >= 0 then
          Continue;
        LDone.Add(IntToStr(LStart));
      end;
      if (LAppStart <> 0) and (LStart < LAppStart) then
        Continue;
      if (LAppStart <> 0) and LHasLibMap and (LOptions.Rva = 0) and InLibraryMap(LLibMap, LStart) then
        Continue;
      if (LRustEnd <> 0) and (LStart >= LRustEnd) then
        Continue;
      if LGoProgram and (I <= High(LGoIsProgram)) and not LGoIsProgram[I] then
        Continue;
      // a Rust program: the place of a panic in the routine gives a name
      if (LOptions.MaxSeconds > 0) and (LWatch.ElapsedMilliseconds > Int64(LOptions.MaxSeconds) * 1000) then
      begin
        AStats.StoppedByTime := True;
        Break;
      end;
      if (LOptions.Rva = 0) and (AStats.Lifted + AStats.Failed >= LOptions.MaxRoutines) then
        Break;
      if not LImage.IsCode(LStart) then
      begin
        Inc(AStats.SkippedNotCode);
        Continue;
      end;
      if I < High(LStarts) then
        LEnd := LStarts[I + 1]
      else
        LEnd := LStart + 4096;
      if LEnd <= LStart then
      begin
        Inc(AStats.SkippedNoBytes);
        Continue;
      end;
      if LOptions.SkipThunks and (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) and IsJumpThunk(LImage, LStart, LEnd) then
      begin
        Inc(AStats.SkippedThunks);
        Continue;
      end;
      if (LOptions.Rva = 0) and (LOptions.ContainsRva = 0) and IsPadding(LImage, LStart) then
      begin
        Inc(AStats.SkippedNoBytes);
        Continue;
      end;
      // the name: the scan knows some, then the symbols of the classes and the catalogs of the run time library
      LName := '';
      if LContext.RoutineAt(LAnalysis.ImageBase + LStart, LInfo) and LInfo.Known then
        LName := LInfo.Name;
      if (LName = '') and (LRound = 0) and (I <= High(LAnalysis.Functions.StartNames)) then
        LName := LAnalysis.Functions.StartNames[I];
      if LGoProgram and (I <= High(LGoNames)) then
        LName := LGoNames[I];
      if LOptions.AppOnly and (LAppStart <> 0) and (LOptions.Rva = 0) and (LImage.SectionIndexOfRVA(LStart) <> LMainSection) and
        (IsLibraryUnitInit(LName) or ((LName = 'initialization') and (LStart < LLastLibInit))) then
        Continue;
      if LOptions.OnlyNamed and (LName = '') and (LOptions.Rva = 0) then
      begin
        Inc(AStats.SkippedUnnamed);
        Continue;
      end;
      // no name, but the place: between two methods of the classes of one unit the routine belongs to that unit
      LUnitNamed := False;
      if LName = '' then
      begin
        LUnitOf := DelphiUnitOfAddress(LAnalysis, LStart);
        if LUnitOf <> '' then
        begin
          LName := LUnitOf + '.Sub_' + IntToHex(LStart, 8);
          LUnitNamed := True;
        end;
      end;
      LRustNamed := False;
      if LRustProgram and (LName = '') then
      begin
        LRustPlace := RustPlaceOfRoutine(LImage, LStart, LEnd);
        if LRustPlace.Found then
        begin
          LName := LRustPlace.Name;
          LRustNamed := True;
        end;
      end;
      if Integer(LEnd - LStart) > LOptions.MaxRoutineBytes then
      begin
        if LOptions.Rva = 0 then
        begin
          Inc(AStats.SkippedLong);
          Continue;
        end;
        LEnd := LStart + Cardinal(LOptions.MaxRoutineBytes);
      end;
      try
        if OneRoutine(LImage, LAnalysis, LContext, LDisassembler, LStarts, LStart, LEnd, LName, LOptions, LExtended, LText, LError, LRec) then
        begin
          Inc(AStats.Lifted);
          if LUnitNamed and (LRec.NameSource = NameNone) then
            LRec.NameSource := NameUnit;
          if LRustNamed and (LRec.NameSource = NameNone) then
            LRec.NameSource := NamePanic;
          if LGoProgram and (LRec.NameSource = NameNone) then
            LRec.NameSource := NameGo;
          if LExtended then
            Inc(AStats.Extended);
          LOut.AppendLine;
          LOut.Append(LText);
          AddRecord(LRec);
        end
        else if (LOptions.Rva = 0) and (LError = 'the bytes of the routine are not in the file') then
          // a start that the scan found in memory the file does not hold (a section that is only in memory, or a damaged file): no bytes to read, not a failure of the reading
          Inc(AStats.SkippedNoBytes)
        else
          Fail(RoutineLabel(LName, LStart), LError);
      except
        on E: Exception do
          Fail(RoutineLabel(LName, LStart), E.ClassName + ': ' + E.Message);
      end;
    end;
      // the next round: starts in the code that no routine covers
      if (not LMoreOK) or (LRound >= 3) or AStats.StoppedByTime or (AStats.Lifted + AStats.Failed >= LOptions.MaxRoutines) then
        Break;
      LMore := DiscoverMoreStarts(LImage, LStarts, LRecords, LAnalysis.ImageBase, LRustEnd, 20000);
      if Length(LMore) = 0 then
        Break;
      // the old and the new starts, sorted (both are sorted)
      SetLength(LMerged, Length(LStarts) + Length(LMore));
      I := 0;
      K := 0;
      LNewCount := 0;
      while (I < Length(LStarts)) or (K < Length(LMore)) do
      begin
        if (K >= Length(LMore)) or ((I < Length(LStarts)) and (LStarts[I] <= LMore[K])) then
        begin
          LMerged[LNewCount] := LStarts[I];
          Inc(I);
        end
        else
        begin
          LMerged[LNewCount] := LMore[K];
          Inc(K);
        end;
        Inc(LNewCount);
      end;
      SetLength(LMerged, LNewCount);
      LStarts := LMerged;
      LFirst := 0;
      LLast := High(LStarts);
      Inc(LRound);
      LHead.AppendLine('// round ' + IntToStr(LRound) + ': ' + IntToStr(Length(LMore)) + ' more routine starts from calls and pointers in the code that no routine covered (not found by the scan)');
    until False;
    LDone.Free;
    // a Go program whose functions are named by the table but whose code is not in the file (a dump that lost the code: 21 files of the corpus, 5 functions of the program, all in
    // the part of the section that has no bytes in the file): the names are all that can be said
    if LGoProgram and (AStats.Lifted = 0) and (LOptions.Rva = 0) then
    begin
      // all functions of the program that the table names, also those whose code is not in the file (they are not in LGoNames)
      LUnitOf := '';
      K := 0;
      for I := 0 to High(LGoFunctions) do
        if LGoFunctions[I].IsProgram then
        begin
          Inc(K);
          if Length(LUnitOf) < 1200 then
          begin
            if LUnitOf <> '' then
              LUnitOf := LUnitOf + ', ';
            LUnitOf := LUnitOf + LGoFunctions[I].GoName + ' (0x' + IntToHex(LGoFunctions[I].RVA, 1) + ')';
          end;
        end;
      if K > 0 then
        ANote := 'a Go program: the function table names ' + IntToStr(K) + ' functions of the program, but their code is not in the file (the sections have no bytes there): ' + LUnitOf;
    end;
    LHead.AppendLine('// ' + PseudoStatsText(AStats));
    Result := LHead.ToString + LOut.ToString;
    // the index of the routines
    LScope := 'all routines';
    if LOptions.AppOnly then
      LScope := 'the code of the program'
    else if LOptions.OnlyClass <> '' then
      LScope := 'the methods of ' + LOptions.OnlyClass
    else if LOptions.Rva <> 0 then
      LScope := 'one routine';
    LinkCallers(LRecords);
    LCodeImports := TStringList.Create;
    LCodeStrings := TStringList.Create;
    try
      LCodeImports.Sorted := True;
      LCodeImports.Duplicates := dupIgnore;
      LCodeStrings.Sorted := True;
      LCodeStrings.Duplicates := dupIgnore;
      for I := 0 to High(LRecords) do
      begin
        for K := 0 to High(LRecords[I].Calls) do
          if (LRecords[I].Calls[K].Kind = 'import') and (LRecords[I].Calls[K].Name <> '') then
            LCodeImports.Add(LRecords[I].Calls[K].Name);
        for K := 0 to High(LRecords[I].Strings) do
          LCodeStrings.Add(LRecords[I].Strings[K]);
      end;
      SetLength(AStats.CodeImports, LCodeImports.Count);
      for I := 0 to LCodeImports.Count - 1 do
        AStats.CodeImports[I] := LCodeImports[I];
      SetLength(AStats.CodeNames, Length(LRecords));
      K := 0;
      for I := 0 to High(LRecords) do
        if (LRecords[I].Name <> '') and (Copy(LowerCase(LRecords[I].Name), 1, 4) <> 'sub_') then
        begin
          AStats.CodeNames[K] := LRecords[I].Name;
          Inc(K);
        end;
      SetLength(AStats.CodeNames, K);
      SetLength(AStats.CodeStrings, LCodeStrings.Count);
      for I := 0 to LCodeStrings.Count - 1 do
        AStats.CodeStrings[I] := LCodeStrings[I];
    finally
      LCodeImports.Free;
      LCodeStrings.Free;
    end;
    AStats.IndexJsonl := IndexJsonLines(IndexHeaderJson('', LAnalysis.ImageBase, LAnalysis.PointerSize * 8, LScope, PseudoStatsText(AStats), '', Length(LRecords)), LRecords);
    if LOptions.AiExport and (Length(LRecords) > 0) then
    begin
      LExportOptions := DefaultAiExportOptions;
      LExportOptions.FileName := LOptions.AiFileName;
      LExportOptions.Sha256 := LOptions.AiSha256;
      LExportOptions.Kind := LOptions.AiKind;
      LExportOptions.Size := Length(ABytes);
      LExportOptions.Warning := PackedHint(ABytes);
      if LUnpackNote <> '' then
      begin
        if LExportOptions.Warning <> '' then
          LExportOptions.Warning := LExportOptions.Warning + '; ';
        LExportOptions.Warning := LExportOptions.Warning + StringReplace(LUnpackNote, sLineBreak, ' ', [rfReplaceAll]);
      end;
      // a Delphi program that was cut down to its own code: everything that is left is the program
      LExportOptions.EverythingIsProgram := LOptions.AppOnly or (LRustEnd <> 0) or LGoProgram;
      LExportResult := BuildAiExport(LRecords, LAnalysis.ImageBase, LAnalysis.PointerSize * 8, LExportOptions);
      AStats.ExportFiles := LExportResult.Files;
      AStats.ExportSummary := LExportResult.Summary;
    end;
  finally
    LHead.Free;
    LOut.Free;
    LContext.Free;
    LKbNames.Free;
    LRoutineSource.Free;
    for I := 0 to LIndexes.Count - 1 do
      TObject(LIndexes[I]).Free;
    LIndexes.Free;
    LImage.Free;
  end;
end;

end.
