// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PseudoTool;
{$MODE DELPHIUNICODE}
// PseudoTool: the pseudo-Pascal lifter on listings (_dev\pseudo\gen_listing.py writes them from fixture builds; the instructions are text, so no disassembler is needed here).
//
//   PseudoTool --parse <listing>...      reads the instructions and lists the operands that were not understood
//   PseudoTool <listing> [symbols.tsv]   the pseudo-Pascal of the routine
uses SysUtils, Classes, StrUtils, NativeLens.Pseudo.Insn, NativeLens.Pseudo.Ir, NativeLens.Pseudo.Cfg, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Structure, NativeLens.Pseudo.Print, NativeLens.Pseudo.Index, NativeLens.Pseudo.Export, NativeLens.Pseudo.DelphiContext,
  NativeLens.Delphi.Image, NativeLens.Delphi, NativeLens.Delphi.MapCatalog, NativeLens.Delphi.Signatures, NativeLens.Pseudo.Flow, NativeLens.Pseudo.ProgramFlow, NativeLens.Pseudo.Memory, NativeLens.Pseudo.MicroIR;

type
  TListing = record
    Name: string;
    Start, Stop: UInt64;
    Bits: Integer;
    Insns: TAsmInsns;
  end;

function LoadListing(const AFile: string): TListing;
var
  LLines: TStringList;
  I, LTab1, LTab2: Integer;
  LLine, LHex, LText: string;
  LAddress: UInt64;
  LInsn: TAsmInsn;
  LHead: TStringList;
begin
  Result := Default(TListing);
  LLines := TStringList.Create;
  try
    LLines.LoadFromFile(AFile, TEncoding.UTF8);
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      if LLine = '' then
        Continue;
      if LLine[1] = '#' then
      begin
        LHead := TStringList.Create;
        try
          LHead.Delimiter := #9;
          LHead.StrictDelimiter := True;
          LHead.DelimitedText := Copy(LLine, 3, MaxInt);
          if LHead.Count >= 4 then
          begin
            Result.Name := LHead[0];
            Result.Start := StrToUInt64('$' + LHead[1]);
            Result.Stop := StrToUInt64('$' + LHead[2]);
            Result.Bits := StrToInt(LHead[3]);
          end;
        finally
          LHead.Free;
        end;
        Continue;
      end;
      LTab1 := Pos(#9, LLine);
      LTab2 := Pos(#9, Copy(LLine, LTab1 + 1, MaxInt)) + LTab1;
      LAddress := StrToUInt64('$' + Copy(LLine, 1, LTab1 - 1));
      LHex := Copy(LLine, LTab1 + 1, LTab2 - LTab1 - 1);
      LText := Copy(LLine, LTab2 + 1, MaxInt);
      ParseInsn(LAddress, Length(LHex) div 2, LText, LInsn);
      SetLength(Result.Insns, Length(Result.Insns) + 1);
      Result.Insns[High(Result.Insns)] := LInsn;
    end;
  finally
    LLines.Free;
  end;
end;

type
  TListingSourceEntry = class
  public
    FileName: string;
  end;

  TListingRoutineSource = class
  private
    FFiles: TStringList;
  public
    constructor Create(const AFolder: string);
    destructor Destroy; override;
    function Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
  end;

constructor TListingRoutineSource.Create(const AFolder: string);
var
  LRec: TSearchRec;
  LListing: TListing;
  LKey, LFile: string;
  I: Integer;
  LEntry: TListingSourceEntry;
begin
  inherited Create;
  FFiles := TStringList.Create;
  FFiles.Sorted := True;
  FFiles.OwnsObjects := True;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*.lst', faAnyFile, LRec) <> 0 then Exit;
  try
    repeat
      LFile := IncludeTrailingPathDelimiter(AFolder) + LRec.Name;
      if (LRec.Attr and faDirectory) <> 0 then Continue;
      try
        LListing := LoadListing(LFile);
      except
        on E: EOutOfMemory do raise;
        on E: EConvertError do Continue;
        on E: EStreamError do Continue;
      end;
      if not (LListing.Bits in [32, 64]) then Continue;
      LKey := IntToHex(LListing.Start, 16) + IntToStr(LListing.Bits);
      I := FFiles.IndexOf(LKey);
      if I >= 0 then
      begin
        TListingSourceEntry(FFiles.Objects[I]).FileName := '';
        Continue;
      end;
      LEntry := TListingSourceEntry.Create;
      try
        if (Length(LListing.Insns) > 0) and (Length(LListing.Insns) <= 128) then LEntry.FileName := LFile;
        FFiles.AddObject(LKey, LEntry);
      except
        LEntry.Free;
        raise;
      end;
    until FindNext(LRec) <> 0;
  finally
    FindClose(LRec);
  end;
end;

destructor TListingRoutineSource.Destroy;
begin
  FFiles.Free;
  inherited;
end;

function TListingRoutineSource.Load(const AAddress: UInt64; const AIs64: Boolean; out AInsns: TAsmInsns; out AEnd: UInt64): Boolean;
var
  LListing: TListing;
  LFile: string;
  I: Integer;
begin
  AInsns := nil;
  AEnd := 0;
  Result := False;
  I := FFiles.IndexOf(IntToHex(AAddress, 16) + IntToStr(32 + 32 * Ord(AIs64)));
  if I < 0 then Exit;
  LFile := TListingSourceEntry(FFiles.Objects[I]).FileName;
  if LFile = '' then Exit;
  try
    LListing := LoadListing(LFile);
  except
    on E: EOutOfMemory do raise;
    on E: EConvertError do Exit;
    on E: EStreamError do Exit;
  end;
  Result := (LListing.Start = AAddress) and (LListing.Bits = 32 + 32 * Ord(AIs64));
  if Result then
  begin
    AInsns := LListing.Insns;
    AEnd := LListing.Stop;
  end;
end;

procedure ParseCheck(const AFile: string);
var
  L: TListing;
  I, J: Integer;
  LBad: Integer;
begin
  L := LoadListing(AFile);
  LBad := 0;
  for I := 0 to High(L.Insns) do
    for J := 0 to L.Insns[I].OpCount - 1 do
      if L.Insns[I].Ops[J].Kind in [okOther, okNone] then
      begin
        WriteLn('  ', HexStr(Int64(L.Insns[I].Address), 8), '  ', L.Insns[I].Text, '   operand ', J, ': ', L.Insns[I].Ops[J].Text);
        Inc(LBad);
      end;
  WriteLn(ExtractFileName(AFile), ': ', Length(L.Insns), ' instructions, ', LBad, ' operands not understood');
end;


function RoleText(const ARole: TInsnRole): string;
begin
  case ARole of
    irPrologue: Result := 'prologue';
    irEpilogue: Result := 'epilogue';
    irFrameSet: Result := 'frame-set';
    irFramePop: Result := 'frame-pop';
    irFinallyPush: Result := 'finally-push';
    irFinallyReturn: Result := 'finally-return';
    irHandlerStub: Result := 'handler-stub';
  else
    Result := '';
  end;
end;

function RegMaskText(const AMask: Cardinal): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to 15 do
    if (AMask and (Cardinal(1) shl I)) <> 0 then
      Result := Result + RegName(I, 32) + ' ';
end;

procedure ShowCfg(const AFile: string);
var
  L: TListing;
  C: TCfg;
  I, J: Integer;
  B: TBlock;
  S: string;
begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    WriteLn('== ', L.Name, ': ', Length(L.Insns), ' instructions, ', C.BlockCount, ' blocks, ', Length(C.Frames), ' frame(s), returns a value: ', C.ReturnsValue);
    for I := 0 to C.BlockCount - 1 do
    begin
      B := C[I];
      S := '';
      for J := 0 to High(B.Succ) do
        S := S + ' B' + IntToStr(B.Succ[J]);
      WriteLn('B', I, '  ', HexStr(Int64(B.Start), 8), '  insns ', B.First, '..', B.Last, '  kind ', Ord(B.Kind), '  succ', S, IfThen(B.Reachable, '', '  UNREACHABLE'),
        '  use[', RegMaskText(B.UseMask), '] def[', RegMaskText(B.DefMask), '] liveout[', RegMaskText(B.LiveOut), ']');
    end;
    for I := 0 to High(L.Insns) do
      if C.Role[I] <> irNormal then
        WriteLn('  ', HexStr(Int64(L.Insns[I].Address), 8), '  ', L.Insns[I].Text, '   <', RoleText(C.Role[I]), '>');
    for I := 0 to High(C.Frames) do
      WriteLn('frame ', I, ': set ', C.Frames[I].SetFirst, '..', C.Frames[I].SetLast, ' pop ', C.Frames[I].PopFirst, '..', C.Frames[I].PopLast, ' push ', C.Frames[I].PushIndex,
        ' return ', C.Frames[I].ReturnIndex, ' handler ', HexStr(Int64(C.Frames[I].HandlerAddr), 8), ' continue ', HexStr(Int64(C.Frames[I].ContinueAddr), 8),
        ' finally ', HexStr(Int64(C.Frames[I].FinallyAddr), 8), ' blocks body B', C.Frames[I].BodyBlock, ' pop B', C.Frames[I].PopBlock, ' fin B', C.Frames[I].FinallyBlock,
        ' cont B', C.Frames[I].ContinueBlock);
  finally
    C.Free;
  end;
end;


type
  // the symbols of a MAP (symbols.tsv of gen_listing.py) as the context of the lifter
  TSymbolContext = class(TPseudoContext)
  private
    FNames: TStringList;
    FStrings: TStringList;
    // self.tsv next to the symbols: "routine<TAB>start<TAB>class", "field<TAB>offset<TAB>size<TAB>name" and "slot<TAB>offset<TAB>name" (offsets in hex, a slot may be negative)
    FSelfLines: TStringList;
    // the listing is C code (a MAP of a C build): the routines are cdecl, the imports (names with a module in front) stdcall
    FC: Boolean;
    FIs64: Boolean;
    FTableLines: TStringList;
  public
    constructor Create(const AFile: string; const AC: Boolean = False; const AIs64: Boolean = False);
    function CallConvOf(const AAddress: UInt64): TCallConv; override;
    function JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean; override;
    destructor Destroy; override;
    function SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean; override;
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; override;
    function StringAt(const AAddress: UInt64; out AText: string): Boolean; override;
  end;

// tables.tsv: "address<TAB>hex hex hex ..." (the first words of a table of code addresses; the listing has no data)
function TSymbolContext.JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean;
var
  I, J: Integer;
  LParts: TStringList;
begin
  ATargets := nil;
  Result := False;
  for I := 0 to FTableLines.Count - 1 do
    if StrToUInt64('$' + Copy(FTableLines[I], 1, Pos(#9, FTableLines[I]) - 1)) = ATable then
    begin
      LParts := TStringList.Create;
      try
        LParts.Delimiter := ' ';
        LParts.StrictDelimiter := True;
        LParts.DelimitedText := Copy(FTableLines[I], Pos(#9, FTableLines[I]) + 1, MaxInt);
        if LParts.Count < ACount then
          Exit;
        SetLength(ATargets, ACount);
        for J := 0 to ACount - 1 do
          ATargets[J] := StrToUInt64('$' + LParts[J]);
        Result := True;
      finally
        LParts.Free;
      end;
      Exit;
    end;
end;

function TSymbolContext.CallConvOf(const AAddress: UInt64): TCallConv;
begin
  if not FC then
    Exit(ccUnknown);
  if FIs64 then
    Result := ccWin64
  else
    Result := ccCdecl;
end;

constructor TSymbolContext.Create(const AFile: string; const AC: Boolean; const AIs64: Boolean);
var
  LLines: TStringList;
  I, LTab: Integer;
begin
  inherited Create;
  FC := AC;
  FIs64 := AIs64;
  FTableLines := TStringList.Create;
  if (AFile <> '') and FileExists(ExtractFilePath(AFile) + 'tables.tsv') then
    FTableLines.LoadFromFile(ExtractFilePath(AFile) + 'tables.tsv', TEncoding.UTF8);
  FNames := TStringList.Create;
  FNames.Sorted := True;
  FNames.Duplicates := dupIgnore;
  FStrings := TStringList.Create;
  FSelfLines := TStringList.Create;
  if (AFile <> '') and FileExists(ExtractFilePath(AFile) + 'self.tsv') then
    FSelfLines.LoadFromFile(ExtractFilePath(AFile) + 'self.tsv', TEncoding.UTF8);
  if (AFile <> '') and FileExists(ExtractFilePath(AFile) + 'strings.tsv') then
  begin
    LLines := TStringList.Create;
    try
      LLines.LoadFromFile(ExtractFilePath(AFile) + 'strings.tsv', TEncoding.UTF8);
      for I := 0 to LLines.Count - 1 do
      begin
        LTab := Pos(#9, LLines[I]);
        if LTab > 0 then
          FStrings.Add(UpperCase(Copy(LLines[I], 1, LTab - 1)) + '=' + StringReplace(StringReplace(StringReplace(StringReplace(
            Copy(LLines[I], LTab + 1, MaxInt), '\\', #1, [rfReplaceAll]), '\t', #9, [rfReplaceAll]), '\n', #10, [rfReplaceAll]), #1, '\', [rfReplaceAll]));
      end;
    finally
      LLines.Free;
    end;
  end;
  if (AFile <> '') and FileExists(AFile) then
  begin
    LLines := TStringList.Create;
    try
      LLines.LoadFromFile(AFile, TEncoding.UTF8);
      for I := 0 to LLines.Count - 1 do
      begin
        LTab := Pos(#9, LLines[I]);
        if LTab > 0 then
          FNames.Add(UpperCase(Copy(LLines[I], 1, LTab - 1)) + '=' + Copy(LLines[I], LTab + 1, MaxInt));
      end;
    finally
      LLines.Free;
    end;
  end;
end;

destructor TSymbolContext.Destroy;
begin
  FNames.Free;
  FStrings.Free;
  FSelfLines.Free;
  inherited;
end;

function TSymbolContext.SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean;
var
  I: Integer;
  LParts: TStringList;
  LField: TSelfField;
  LSlot: TSelfSlot;
begin
  AInfo := Default(TSelfInfo);
  Result := False;
  LParts := TStringList.Create;
  try
    LParts.Delimiter := #9;
    LParts.StrictDelimiter := True;
    for I := 0 to FSelfLines.Count - 1 do
    begin
      LParts.DelimitedText := FSelfLines[I];
      if (LParts.Count >= 3) and (LParts[0] = 'routine') and (StrToUInt64('$' + LParts[1]) = ARoutine) then
      begin
        AInfo.ClassName := LParts[2];
        Result := True;
      end;
    end;
    if not Result then
      Exit;
    for I := 0 to FSelfLines.Count - 1 do
    begin
      LParts.DelimitedText := FSelfLines[I];
      if (LParts.Count >= 4) and (LParts[0] = 'field') then
      begin
        LField.Offset := StrToInt('$' + LParts[1]);
        LField.Size := StrToInt(LParts[2]);
        LField.Name := LParts[3];
        SetLength(AInfo.Fields, Length(AInfo.Fields) + 1);
        AInfo.Fields[High(AInfo.Fields)] := LField;
      end
      else if (LParts.Count >= 3) and (LParts[0] = 'slot') then
      begin
        if Copy(LParts[1], 1, 1) = '-' then
          LSlot.Offset := -StrToInt('$' + Copy(LParts[1], 2, MaxInt))
        else
          LSlot.Offset := StrToInt('$' + LParts[1]);
        LSlot.Name := LParts[2];
        SetLength(AInfo.Slots, Length(AInfo.Slots) + 1);
        AInfo.Slots[High(AInfo.Slots)] := LSlot;
      end;
    end;
  finally
    LParts.Free;
  end;
end;

function TSymbolContext.StringAt(const AAddress: UInt64; out AText: string): Boolean;
var
  LKey: string;
  I: Integer;
begin
  LKey := UpperCase(IntToHex(AAddress, 1)) + '=';
  for I := 0 to FStrings.Count - 1 do
    if Copy(FStrings[I], 1, Length(LKey)) = LKey then
    begin
      AText := Copy(FStrings[I], Length(LKey) + 1, MaxInt);
      Exit(True);
    end;
  AText := '';
  Result := False;
end;

function TSymbolContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
var
  LKey, LName, LHelper: string;
  I: Integer;
begin
  AInfo := Default(TRoutineInfo);
  AInfo.ParamCount := -1;
  AInfo.Returns := -1;
  LKey := UpperCase(IntToHex(AAddress, 1)) + '=';
  Result := False;
  for I := 0 to FNames.Count - 1 do
    if Copy(FNames[I], 1, Length(LKey)) = LKey then
    begin
      LName := Copy(FNames[I], Length(LKey) + 1, MaxInt);
      Result := True;
      Break;
    end;
  if not Result then
    Exit;
  AInfo.Known := True;
  AInfo.Name := LName;
  AInfo.Source := NameMap;
  AInfo.Conv := ccRegister;
  if FC then
  begin
    if FIs64 then
      AInfo.Conv := ccWin64
    else if Pos('.', LName) > 0 then
      AInfo.Conv := ccStdcall
    else
      AInfo.Conv := ccCdecl;
  end;
  LHelper := HelperKey(LName);
  if (LHelper = 'LStrAsg') or (LHelper = 'UStrAsg') or (LHelper = 'LStrCmp') or (LHelper = 'UStrCmp') or (LHelper = 'UStrEqual') or (LHelper = 'LStrCat') or
    (LHelper = 'UStrCat') or (LHelper = 'LStrArrayClr') or (LHelper = 'UStrArrayClr') or (LHelper = 'WStrArrayClr') then
    AInfo.ParamCount := 2
  else if (LHelper = 'LStrClr') or (LHelper = 'UStrClr') or (LHelper = 'WStrClr') or (LHelper = 'FreeMem') or (LHelper = 'GetMem') or (LHelper = 'AfterConstruction') then
    AInfo.ParamCount := 1
  else if (LHelper = 'LStrCat3') or (LHelper = 'UStrCat3') then
    AInfo.ParamCount := 3
  else if LHelper = 'HandleFinally' then
    AInfo.ParamCount := 0;
end;

function StmtText(const AStmt: TStmt): string;
begin
  case AStmt.Kind of
    sAssign: Result := ExprText(AStmt.Target) + ' := ' + ExprText(AStmt.Value) + ';';
    sCall: Result := ExprText(AStmt.Value) + ';';
    sAsm, sComment: Result := '{ ' + AStmt.Text + ' }';
  else
    Result := '?';
  end;
end;

procedure ShowLift(const AFile, ASymbols: string);
var
  L: TListing;
  Lifter: TLifter;
  Ctx: TSymbolContext;
  I, J: Integer;
begin
  L := LoadListing(AFile);
  Ctx := TSymbolContext.Create(ASymbols);
  Lifter := TLifter.Create(L.Insns, L.Start, L.Stop, L.Bits = 64, Ctx);
  try
    Lifter.Run;
    WriteLn('== ', L.Name, '   returns a value: ', Lifter.Cfg.ReturnsValue, '   params: ', Lifter.Params.CommaText);
    for I := 0 to Lifter.Cfg.BlockCount - 1 do
    begin
      if not Lifter.Cfg[I].Reachable then
        Continue;
      Write('B', I, ' (', HexStr(Int64(Lifter.Cfg[I].Start), 8), ') ->');
      for J := 0 to High(Lifter.Cfg[I].Succ) do
        Write(' B', Lifter.Cfg[I].Succ[J]);
      WriteLn;
      for J := 0 to High(Lifter.Blocks[I].Stmts) do
        WriteLn('    ', StmtText(Lifter.Blocks[I].Stmts[J]));
      if Lifter.Blocks[I].Cond <> nil then
        WriteLn('    if ', ExprText(Lifter.Blocks[I].Cond), ' then goto B', Lifter.Cfg[I].Succ[0]);
      if Lifter.Blocks[I].CondNote <> '' then
        WriteLn('    ?? ', Lifter.Blocks[I].CondNote);
      if Lifter.Blocks[I].ReturnValue <> nil then
        WriteLn('    return ', ExprText(Lifter.Blocks[I].ReturnValue));
    end;
    for I := 0 to Lifter.Notes.Count - 1 do
      WriteLn('note: ', Lifter.Notes[I]);
  finally
    Lifter.Free;
    Ctx.Free;
  end;
end;

// the print options of the tool: the readable text, the exact text (every cast of a comparison) with --exact anywhere in the command line
function ToolPrintOptions: TPrintOptions;
var
  I: Integer;
begin
  Result := DefaultPrintOptions;
  Result.Readable := True;
  for I := 1 to ParamCount do
    if ParamStr(I) = '--exact' then
      Result.Readable := False;
end;

procedure ShowPascal(const AFile, ASymbols: string; const AC: Boolean = False; const AProgramFolder: string = ''; const ATypedReturn: Boolean = False);
var
  L: TListing;
  Lifter: TLifter;
  Ctx: TSymbolContext;
  Structurer: TStructurer;
  Opt: TPrintOptions;
  LArg: Integer;
  LSource: TListingRoutineSource;
begin
  LSource := nil;
  L := LoadListing(AFile);
  Ctx := TSymbolContext.Create(ASymbols, AC, False);
  if AC then
  begin
    Ctx.Free;
    Ctx := TSymbolContext.Create(ASymbols, True, L.Bits = 64);
  end;
  Lifter := nil;
  try
    if AProgramFolder <> '' then
    begin
      LSource := TListingRoutineSource.Create(AProgramFolder);
      Ctx.SetRoutineSource(LSource.Load);
    end;
    Lifter := TLifter.Create(L.Insns, L.Start, L.Stop, L.Bits = 64, Ctx);
    Lifter.Run;
    Structurer := TStructurer.Create(Lifter);
    try
      Opt := ToolPrintOptions;
      Opt.Name := L.Name;
      // --addr: the address of the instruction behind each statement
      for LArg := 2 to ParamCount do
        if ParamStr(LArg) = '--addr' then
          Opt.ShowAddresses := True;
      Write(PrintRoutine(Lifter, Structurer.Build, Opt, ATypedReturn));
    finally
      Structurer.Free;
    end;
  finally
    Lifter.Free;
    Ctx.Free;
    LSource.Free;
  end;
end;

// --index listing [symbols.tsv]: the index line of one routine (what the tests keep)
procedure ShowIndex(const AFile, ASymbols: string; const AC: Boolean = False);
var
  L: TListing;
  Lifter: TLifter;
  Ctx: TSymbolContext;
  Structurer: TStructurer;
  Opt: TPrintOptions;
  LText: string;
  LInfo: TRoutineInfo;
  LName: string;
begin
  L := LoadListing(AFile);
  Ctx := TSymbolContext.Create(ASymbols, AC, L.Bits = 64);
  Lifter := TLifter.Create(L.Insns, L.Start, L.Stop, L.Bits = 64, Ctx);
  try
    Lifter.Run;
    Structurer := TStructurer.Create(Lifter);
    try
      Opt := ToolPrintOptions;
      Opt.Name := L.Name;
      LText := PrintRoutine(Lifter, Structurer.Build, Opt);
    finally
      Structurer.Free;
    end;
    LName := L.Name;
    LInfo := Default(TRoutineInfo);
    if Ctx.RoutineAt(L.Start, LInfo) and LInfo.Known then
      LName := LInfo.Name;
    WriteLn(RoutineRecordJson(MakeRoutineRecord(Lifter, LText, LName, LInfo.Source)));
  finally
    Lifter.Free;
    Ctx.Free;
  end;
end;

procedure ShowContext(const AExe: string; const ACatalog, AProfile: string; const AFirstAddress: Integer);
var
  LBytes: TBytes;
  LStream: TFileStream;
  LImage: TDelphiImage;
  LAnalysis: TDelphiAnalysis;
  LCtx: TDelphiPseudoContext;
  LInfo: TRoutineInfo;
  LText: string;
  I, J: Integer;
  LSelf: TSelfInfo;
  LAddress: UInt64;
  LIndex: TDelphiMapIndex;
  LEntries: TArray<TDelphiRoutineSignature>;
begin
  LIndex := nil;
  LStream := TFileStream.Create(AExe, fmOpenRead or fmShareDenyNone);
  try
    SetLength(LBytes, LStream.Size);
    LStream.ReadBuffer(LBytes[0], LStream.Size);
  finally
    LStream.Free;
  end;
  LAnalysis := AnalyzeDelphi(LBytes);
  LImage := TDelphiImage.Create(LBytes);
  LCtx := TDelphiPseudoContext.Create(LImage, LAnalysis);
  if ACatalog <> '' then
  begin
    LEntries := LoadMapCatalog(ACatalog, AProfile, LImage.Width);
    LIndex := TDelphiMapIndex.Create(LEntries, AProfile, LImage.Width);
    LCtx.AddCatalog(LIndex, AProfile);
  end;
  try
    WriteLn('image base ', HexStr(Int64(LAnalysis.ImageBase), 8), ', starts ', Length(LAnalysis.Functions.Starts), ', named ', Length(LAnalysis.Symbols), ', imports ', Length(LAnalysis.Imports.Entries));
    for I := AFirstAddress to ParamCount do
    begin
      LAddress := StrToUInt64('$' + ParamStr(I));
      Write(HexStr(Int64(LAddress), 8), '  ');
      if LCtx.RoutineAt(LAddress, LInfo) then
        Write('routine ', LInfo.Name, '  ')
      else
        Write('no routine  ');
      if LCtx.StringAt(LAddress, LText) then
        Write('string ''', LText, '''  ')
      else
        Write('no string  ');
      if LCtx.DataName(LAddress, LText) then
        Write('data ', LText);
      WriteLn;
      if LCtx.SelfInfo(LAddress, LSelf) then
      begin
        WriteLn('    Self of ', LSelf.ClassName, ': ', Length(LSelf.Fields), ' named fields, ', Length(LSelf.Slots), ' named virtual methods');
        for J := 0 to High(LSelf.Fields) do
          WriteLn('      field ', HexStr(Int64(LSelf.Fields[J].Offset), 4), ' size ', LSelf.Fields[J].Size, '  ', LSelf.Fields[J].Name);
        for J := 0 to High(LSelf.Slots) do
          WriteLn('      slot  ', LSelf.Slots[J].Offset, '  ', LSelf.Slots[J].Name);
      end;
    end;
  finally
    LCtx.Free;
    LIndex.Free;
    LImage.Free;
  end;
end;

function LoadFileBytes(const AFile: string): TBytes;
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(AFile, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, LStream.Size);
    if LStream.Size > 0 then
      LStream.ReadBuffer(Result[0], LStream.Size);
  finally
    LStream.Free;
  end;
end;

// the catalogs of routine names of a folder (NLMAP1<TAB>profile<TAB>width in the first line of every *.tsv) for the context of this image
procedure AddCatalogs(const AFolder: string; const AWidth: Integer; const ACtx: TDelphiPseudoContext; const AIndexes: TList);
var
  LRec: TSearchRec;
  LFirst: TStringList;
  LParts: TStringList;
  LEntries: TArray<TDelphiRoutineSignature>;
  LIndex: TDelphiMapIndex;
  LFile, LProfile: string;
begin
  if (AFolder = '') or not DirectoryExists(AFolder) then
    Exit;
  if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*.tsv', faAnyFile, LRec) <> 0 then
    Exit;
  try
    repeat
      LFile := IncludeTrailingPathDelimiter(AFolder) + LRec.Name;
      LFirst := TStringList.Create;
      LParts := TStringList.Create;
      try
        LFirst.LoadFromFile(LFile, TEncoding.UTF8);
        if LFirst.Count = 0 then
          Continue;
        LParts.Delimiter := #9;
        LParts.StrictDelimiter := True;
        LParts.DelimitedText := LFirst[0];
        if (LParts.Count < 3) or (LParts[0] <> 'NLMAP1') or (StrToIntDef(LParts[2], 0) <> AWidth) then
          Continue;
        LProfile := LParts[1];
        LEntries := LoadMapCatalog(LFile, LProfile, AWidth);
        LIndex := TDelphiMapIndex.Create(LEntries, LProfile, AWidth);
        AIndexes.Add(LIndex);
        ACtx.AddCatalog(LIndex, LProfile);
      finally
        LParts.Free;
        LFirst.Free;
      end;
    until FindNext(LRec) <> 0;
  finally
    FindClose(LRec);
  end;
end;

// --starts exe: the image base, the width and every routine start that the Delphi analysis finds, with the name that the context knows
procedure ShowStarts(const AExe, ACatalogs: string);
var
  LBytes: TBytes;
  LImage: TDelphiImage;
  LAnalysis: TDelphiAnalysis;
  LCtx: TDelphiPseudoContext;
  LInfo: TRoutineInfo;
  LIndexes: TList;
  I: Integer;
  LName: string;
begin
  LBytes := LoadFileBytes(AExe);
  LAnalysis := AnalyzeDelphi(LBytes);
  LImage := TDelphiImage.Create(LBytes);
  LCtx := TDelphiPseudoContext.Create(LImage, LAnalysis);
  LIndexes := TList.Create;
  try
    AddCatalogs(ACatalogs, LImage.Width, LCtx, LIndexes);
    WriteLn('#', #9, IntToHex(Int64(LAnalysis.ImageBase), 1), #9, LAnalysis.PointerSize * 8);
    for I := 0 to High(LAnalysis.Functions.Starts) do
    begin
      LName := '';
      if LCtx.RoutineAt(LAnalysis.ImageBase + LAnalysis.Functions.Starts[I], LInfo) and LInfo.Known then
        LName := LInfo.Name;
      WriteLn(IntToHex(Int64(LAnalysis.Functions.Starts[I]), 1), #9, LName);
    end;
    // the published methods of the classes (the symbols of the analysis): code that the scan of the starts may not know
    for I := 0 to High(LAnalysis.Symbols) do
      WriteLn(IntToHex(Int64(LAnalysis.Symbols[I].RVA), 1), #9, LAnalysis.Symbols[I].Name);
  finally
    for I := 0 to LIndexes.Count - 1 do
      TObject(LIndexes[I]).Free;
    LIndexes.Free;
    LCtx.Free;
    LImage.Free;
  end;
end;

// --batch exe folder out.pas [catalogs]: the Pascal of every listing of the folder with the Delphi context of the executable (what NativeLens.Pseudo.Run does with its own
// disassembler); a routine that raises an exception is named and skipped
procedure RunBatch(const AExe, AFolder, AOut, ACatalogs: string);
var
  LBytes: TBytes;
  LImage: TDelphiImage;
  LAnalysis: TDelphiAnalysis;
  LCtx: TDelphiPseudoContext;
  LInfo: TRoutineInfo;
  LIndexes: TList;
  LFiles: TStringList;
  LRec: TSearchRec;
  LOut: TStringList;
  L: TListing;
  Lifter: TLifter;
  Structurer: TStructurer;
  Opt: TPrintOptions;
  I, LFailed: Integer;
  LName, LText: string;
  LRecords: TRoutineRecords;
  LFile: TStringList;
  LSource: TListingRoutineSource;
begin
  LBytes := LoadFileBytes(AExe);
  LAnalysis := AnalyzeDelphi(LBytes);
  LImage := TDelphiImage.Create(LBytes);
  LCtx := TDelphiPseudoContext.Create(LImage, LAnalysis);
  LIndexes := TList.Create;
  LFiles := TStringList.Create;
  LOut := TStringList.Create;
  LFailed := 0;
  LSource := nil;
  try
    AddCatalogs(ACatalogs, LImage.Width, LCtx, LIndexes);
    if FindFirst(IncludeTrailingPathDelimiter(AFolder) + '*.lst', faAnyFile, LRec) = 0 then
    begin
      repeat
        LFiles.Add(LRec.Name);
      until FindNext(LRec) <> 0;
      FindClose(LRec);
    end;
    LFiles.Sort;
    LSource := TListingRoutineSource.Create(AFolder);
    LCtx.SetRoutineSource(LSource.Load);
    for I := 0 to LFiles.Count - 1 do
    begin
      L := LoadListing(IncludeTrailingPathDelimiter(AFolder) + LFiles[I]);
      LName := '';
      if LCtx.RoutineAt(L.Start, LInfo) and LInfo.Known then
        LName := LInfo.Name;
      try
        Lifter := TLifter.Create(L.Insns, L.Start, L.Stop, L.Bits = 64, LCtx);
        try
          Lifter.Run;
          Structurer := TStructurer.Create(Lifter);
          try
            Opt := ToolPrintOptions;
            Opt.Name := LName;
            LText := PrintRoutine(Lifter, Structurer.Build, Opt);
            LOut.Add('');
            LOut.Add(LText);
            SetLength(LRecords, Length(LRecords) + 1);
            LRecords[High(LRecords)] := MakeRoutineRecord(Lifter, LText, LName, LInfo.Source);
          finally
            Structurer.Free;
          end;
        finally
          Lifter.Free;
        end;
      except
        on E: Exception do
        begin
          Inc(LFailed);
          LOut.Add('// ' + HexStr(Int64(L.Start), 8) + ' ' + LName + ': could not be lifted: ' + E.ClassName + ': ' + E.Message);
        end;
      end;
    end;
    LOut.SaveToFile(AOut, TEncoding.UTF8);
    // the index of the routines (JSON Lines) next to it
    LinkCallers(LRecords);
    LFile := TStringList.Create;
    try
      LFile.Text := IndexJsonLines(IndexHeaderJson(ExtractFileName(AExe), LAnalysis.ImageBase, LAnalysis.PointerSize * 8, 'listings', IntToStr(LFiles.Count) + ' listings, ' +
        IntToStr(LFailed) + ' failed', '', Length(LRecords)), LRecords);
      LFile.SaveToFile(AOut + '.index.jsonl', TEncoding.UTF8);
    finally
      LFile.Free;
    end;
    WriteLn(LFiles.Count, ' listings, ', LFailed, ' failed');
  finally
    LOut.Free;
    LFiles.Free;
    for I := 0 to LIndexes.Count - 1 do
      TObject(LIndexes[I]).Free;
    LIndexes.Free;
    LCtx.Free;
    LSource.Free;
    LImage.Free;
  end;
end;

// --export <folder with .lst files and symbols.tsv> <output folder>: the AI export (NativeLens.Pseudo.Export) of every listing of a folder, read as C
procedure ExportFolder(const AFolder, AOut: string);
var
  LFiles: TStringList;
  LCtx: TSymbolContext;
  LRecords: TRoutineRecords;
  LListing: TListing;
  Lifter: TLifter;
  Structurer: TStructurer;
  Opt: TPrintOptions;
  LFolder: string;
  LResult: TAiExportResult;
  LOptions: TAiExportOptions;
  LBits, I: Integer;
  LOut: TStringList;
  LSearch: TSearchRec;
  LSource: TListingRoutineSource;
begin
  LFiles := TStringList.Create;
  LOut := TStringList.Create;
  LCtx := nil;
  LSource := nil;
  try
    LFolder := IncludeTrailingPathDelimiter(AFolder);
    if FindFirst(LFolder + '*.lst', faAnyFile, LSearch) = 0 then
    begin
      repeat
        LFiles.Add(LSearch.Name);
      until FindNext(LSearch) <> 0;
      FindClose(LSearch);
    end;
    LFiles.Sort;
    LSource := TListingRoutineSource.Create(AFolder);
    LBits := 64;
    SetLength(LRecords, 0);
    for I := 0 to LFiles.Count - 1 do
    begin
      LListing := LoadListing(LFolder + LFiles[I]);
      LBits := LListing.Bits;
      if LCtx = nil then
      begin
        LCtx := TSymbolContext.Create(LFolder + 'symbols.tsv', True, LListing.Bits = 64);
        LCtx.SetRoutineSource(LSource.Load);
      end;
      Lifter := TLifter.Create(LListing.Insns, LListing.Start, LListing.Stop, LListing.Bits = 64, LCtx);
      try
        Lifter.Run;
        Structurer := TStructurer.Create(Lifter);
        try
          Opt := ToolPrintOptions;
          Opt.Name := LListing.Name;
          Opt.ShowAddresses := True;
          LOut.Text := PrintRoutine(Lifter, Structurer.Build, Opt);
          SetLength(LRecords, Length(LRecords) + 1);
          LRecords[High(LRecords)] := MakeRoutineRecord(Lifter, LOut.Text, '', NameNone);
        finally
          Structurer.Free;
        end;
      finally
        Lifter.Free;
      end;
    end;
    LOptions := DefaultAiExportOptions;
    LOptions.FileName := ExtractFileName(ExcludeTrailingPathDelimiter(AFolder));
    LResult := BuildAiExport(LRecords, 0, LBits, LOptions);
    ForceDirectories(AOut);
    for I := 0 to High(LResult.Files) do
    begin
      LOut.Text := LResult.Files[I].Text;
      LOut.SaveToFile(IncludeTrailingPathDelimiter(AOut) + LResult.Files[I].Name, TEncoding.UTF8);
    end;
    WriteLn(LResult.Summary);
  finally
    LCtx.Free;
    LSource.Free;
    LOut.Free;
    LFiles.Free;
  end;
end;

procedure ShowTypes(const AFile, AFolder: string; const APrototypes: Boolean = False);
const
  Names: array[TFlowTypeUse] of string = ('address_base', 'address_index', 'signed_compare', 'unsigned_compare',
    'signed_extend', 'unsigned_extend', 'access8', 'access16', 'access32', 'access64');
  Kinds: array[TFlowTypeKind] of string = ('unknown', 'signed', 'unsigned', 'mixed_integer', 'index', 'address', 'ambiguous');
var
  LListing: TListing;
  C: TCfg;
  G: TScalarFlow;
  LSource: TListingRoutineSource;
  LProgram: TProgramFlow;
  LLookup: TFlowCallLookup;
  R, I, LRegisters: Integer;
  Cnd: TFlowTypeCandidate;

  function UseText(const AUses: TFlowTypeUses): string;
  var U: TFlowTypeUse;
  begin
    Result := '';
    for U := Low(TFlowTypeUse) to High(TFlowTypeUse) do
      if U in AUses then
      begin
        if Result <> '' then Result := Result + ',';
        Result := Result + Names[U];
      end;
  end;

  procedure Report(const AReg, ABits, AOffset: Integer);
  var E: TFlowTypeEvidence; K: TFlowTypeCandidate;
  begin
    E := G.InputSliceTypeEvidence(AReg, ABits, AOffset);
    if E.Observed = [] then Exit;
    if APrototypes then
    begin
      K := ResolveTypeEvidence(ABits, E.Observed);
      WriteLn('entry', #9, RegName(AReg, LListing.Bits), #9, ABits, #9, AOffset, #9, Kinds[K.Kind], #9, UseText(K.Observed));
    end
    else WriteLn(RegName(AReg, LListing.Bits), #9, ABits, #9, AOffset, #9, UseText(E.Observed), #9, Ord(E.MixedIntegerInterpretation));
  end;

begin
  LListing := LoadListing(AFile);
  if not (LListing.Bits in [32, 64]) then raise EConvertError.Create('Unsupported listing width');
  C := nil; G := nil; LSource := nil; LProgram := nil; LLookup := nil;
  try
    if AFolder <> '' then
    begin
      LSource := TListingRoutineSource.Create(AFolder);
      LProgram := TProgramFlow.Create(LSource.Load, APrototypes);
      LLookup := LProgram.Lookup;
    end;
    C := TCfg.Create(LListing.Insns, LListing.Start, LListing.Stop, LListing.Bits = 64);
    G := TScalarFlow.Create(C, AFolder = '', 250000, 1000000, LLookup);
    if not G.TypeEvidenceAvailable then
    begin
      WriteLn('status', #9, 'unavailable');
      Exit;
    end;
    WriteLn('status', #9, 'available');
    if APrototypes then WriteLn('role', #9, 'register', #9, 'bits', #9, 'offset', #9, 'candidate', #9, 'observed_uses')
    else WriteLn('entry_register', #9, 'bits', #9, 'offset', #9, 'observed_uses', #9, 'mixed_integer_interpretation');
    LRegisters := 8;
    if LListing.Bits = 64 then LRegisters := 16;
    for R := 0 to LRegisters - 1 do
    begin
      Report(R, LListing.Bits, 0);
      Report(R, 8, 0);
      if R < 4 then Report(R, 8, 8);
      Report(R, 16, 0);
      if LListing.Bits = 64 then Report(R, 32, 0);
    end;
    if APrototypes then
    begin
      Cnd := G.ReturnRegisterCandidate;
      if Cnd.Bits > 0 then WriteLn('return_register', #9, RegName(RegEax, LListing.Bits), #9, Cnd.Bits, #9, 0, #9, Kinds[Cnd.Kind], #9, UseText(Cnd.Observed));
      for I := 0 to High(LListing.Insns) do
      begin
        Cnd := G.CallReturnRegisterCandidate(I);
        if Cnd.Bits > 0 then WriteLn('call_return@' + IntToHex(LListing.Insns[I].Address, 1), #9, RegName(RegEax, LListing.Bits), #9, Cnd.Bits, #9, 0, #9, Kinds[Cnd.Kind], #9, UseText(Cnd.Observed));
      end;
    end;
  finally
    G.Free;
    C.Free;
    LProgram.Free;
    LSource.Free;
  end;
end;

procedure ShowWin64Abi(const AFile: string);
const Regs: array[0..3] of Integer = (RegEcx, RegEdx, 8, 9);
var L: TListing; C: TCfg; G: TScalarFlow; M: TStackMemoryLayout;
  A: TMemoryAccess; I, B, K, Slot: Integer; Mask: Cardinal; Access: string;
begin
  L := LoadListing(AFile);
  if L.Bits <> 64 then
  begin
    WriteLn('status', #9, 'unsupported_width');
    Exit;
  end;
  C := nil; G := nil; M := nil;
  try
    C := TCfg.Create(L.Insns, L.Start, L.Stop, True);
    G := TScalarFlow.Create(C);
    if not G.TypeEvidenceAvailable then
    begin
      WriteLn('status', #9, 'unavailable');
      Exit;
    end;
    WriteLn('status', #9, 'available');
    WriteLn('abi', #9, 'win64_assumed');
    Mask := G.Win64EntrySlotMask;
    for I := 0 to High(Regs) do
      if (Mask and (Cardinal(1) shl I)) <> 0 then
        WriteLn('register_live_in', #9, I + 1, #9, RegName(Regs[I], 64));
    if G.ReturnRegisterZeroUpper32 then WriteLn('return_register', #9, 'rax', #9, 'upper32_zero')
    else WriteLn('return_register', #9, 'rax', #9, 'unproven');
    M := TStackMemoryLayout.Create(C);
    if not M.Ready then WriteLn('stack_layout', #9, 'unavailable')
    else
    begin
      WriteLn('stack_layout', #9, 'available');
      for I := 0 to High(C.Order) do
      begin
        B := C.Order[I];
        for K := C.Blocks[B].First to C.Blocks[B].Last do
        begin
          A := M.AccessAt(K);
          Slot := TStackMemoryLayout.Win64StackSlot(A);
          if Slot = 0 then Continue;
          Access := '';
          if meRead in A.Evidence then Access := 'read';
          if meWrite in A.Evidence then
          begin
            if Access <> '' then Access := Access + ',';
            Access := Access + 'write';
          end;
          WriteLn('stack_slot_access', #9, Slot, #9, A.Offset, #9, A.Bits, #9, Access, #9, IntToHex(L.Insns[K].Address, 1));
        end;
      end;
    end;
  finally
    M.Free;
    G.Free;
    C.Free;
  end;
end;

procedure ShowLoops(const AFile: string);
var
  L: TListing;
  C: TCfg;
  G: TScalarFlow;
  I, R, B: Integer;
  Info: TFlowInduction;
  Direction, Initial, Trips, Bound, FinalValue: string;
begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    G := TScalarFlow.Create(C);
    try
      if not G.Ready then
      begin
        WriteLn('status', #9, 'unavailable');
        Exit;
      end;
      WriteLn('status', #9, 'bounded_loop_analysis');
      for I := 0 to High(C.Order) do
      begin
        B := C.Order[I];
        for R := 0 to 15 do
          if G.LoopInduction(B, R, Info) then
          begin
            if Info.Descending then Direction := 'sub' else Direction := 'add';
            if Info.InitialKnown then Initial := UIntToStr(Info.Initial) else Initial := 'unknown';
            if Info.BoundKnown then Bound := UIntToStr(Info.Bound) else Bound := 'unknown';
            if Info.TripCountKnown then
            begin
              Trips := UIntToStr(Info.TripCount);
              FinalValue := UIntToStr(Info.FinalValue);
            end
            else
            begin
              Trips := 'unknown';
              FinalValue := 'unknown';
            end;
            WriteLn('induction', #9, IntToHex(C.Blocks[B].Start, 1), #9, RegName(R, Info.Bits), #9,
              Info.Bits, #9, Direction, #9, Info.Step, #9, Initial, #9, Trips, #9, Bound, #9, FinalValue, #9, Info.Condition, #9, IntToHex(C.Blocks[Info.Latch].Start, 1));
            if Info.PreTest then WriteLn('loop_test', #9, IntToHex(C.Blocks[B].Start, 1), #9, RegName(R, Info.Bits), #9, 'pre');
            if Info.BoundInvariant and not Info.BoundKnown then WriteLn('symbolic_bound', #9, IntToHex(C.Blocks[B].Start, 1), #9, RegName(R, Info.Bits), #9, Info.BoundNode);
            if Info.TripCountIsBound then WriteLn('trip_count_bound', #9, IntToHex(C.Blocks[B].Start, 1), #9, RegName(R, Info.Bits), #9, Info.BoundNode);
          end;
      end;
    finally
      G.Free;
    end;
  finally
    C.Free;
  end;
end;

procedure ShowMicroIR(const AFile: string);
var
  L: TListing;
  P: TMicroProgram;
  O: TMicroOp;
  I, J: Integer;
begin
  L := LoadListing(AFile);
  for I := 0 to High(L.Insns) do
  begin
    Write(IntToHex(L.Insns[I].Address, 16), #9, L.Insns[I].Mnemonic, #9);
    if not TryLiftMicroIR(L.Insns[I], L.Bits, P) then begin WriteLn('fallback'); Continue; end;
    if not ValidateMicroIR(P) then begin WriteLn('invalid'); Continue; end;
    WriteLn('micro', #9, P.Count, #9, Ord(P.Lowerable), #9, Ord(P.SummarySafe), #9, Ord(P.HasMemory), #9, Ord(P.MemoryBridge));
    for J := 1 to P.Count do
    begin
      O := P.Ops[J];
      Write('op', #9, J, #9, O.Kind, #9, O.Bits, #9, O.Reg, #9, O.Offset, #9, O.Left, #9, O.Right, #9, O.Third, #9,
        O.Flag, #9, O.Formula, #9, O.Condition, #9, O.WriteMode, #9, IntToHex(O.Value, 16));
      if O.Kind in [miAddress, miEffectiveAddress] then Write(#9, O.Address.Base, #9, O.Address.Index, #9, O.Address.Scale, #9, O.Address.Bits, #9, IntToHex(UInt64(O.Address.Disp), 16));
      WriteLn;
    end;
  end;
end;

procedure ShowSSASnapshot(const AFile: string; const AAllowAddressConstants: Boolean);
var
  L: TListing;
  C: TCfg;
  G: TScalarFlow;
  I, J, B, K, R: Integer;
  V: UInt64;
  VK: TFlowValue;
begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    G := TScalarFlow.Create(C, AAllowAddressConstants);
    try
      WriteLn('graph', #9, Ord(G.Ready), #9, Ord(G.AllScalar), #9, G.NodeCount, #9, G.EdgeCount);
      if not G.Ready then Exit;
      for I := 1 to G.NodeCount do
      begin
        G.DefinitionLocation(I, B, K, R);
        VK := G.ValueOf(I, V);
        Write(I, #9, G.NodeKind(I), #9, G.NodeBits(I), #9, G.NodeOffset(I), #9, B, #9, K, #9, R, #9,
          VK, #9, IntToHex(V, 16), #9, G.CanonicalVersion(I), #9, G.ValueNumber(I), #9, G.InputCount(I), #9, G.UserCount(I));
        for J := 0 to G.InputCount(I) - 1 do Write(#9, G.InputVersion(I, J));
        WriteLn;
      end;
      for I := 0 to High(L.Insns) do
      begin
        Write('state', #9, I);
        for R := 0 to FlowLastSlot do Write(#9, G.BeforeVersion(I, R), #9, G.AfterVersion(I, R));
        WriteLn(#9, G.MemoryLoadVersion(I), #9, G.MemoryIndexVersion(I));
      end;
    finally
      G.Free;
    end;
  finally
    C.Free;
  end;
end;

procedure ShowDivisionEffects(const AFile: string);
var L: TListing; C: TCfg; G: TScalarFlow; I: Integer; E: TFlowDivisionEffect; V: UInt64; State: TFlowState;

  procedure PrintValue(const N: Integer);
  begin
    Write(#9, N, ':');
    if G.ValueOf(N, V) = fvConstant then Write(IntToHex(V, 16)) else Write('?');
  end;

begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    G := TScalarFlow.CreateDivisionAnalysis(C, ParamStr(3) <> '--no-address-constants');
    try
      WriteLn('division-effects', #9, Ord(G.Ready), #9, 'local normal-path effects only; global trap reachability and exception CFG not modeled');
      for I := 0 to High(L.Insns) do
        if (L.Insns[I].Mnemonic = 'div') or (L.Insns[I].Mnemonic = 'idiv') then
        begin
          Write(IntToHex(L.Insns[I].Address, 16), #9, L.Insns[I].Mnemonic);
          if G.DivisionEffect(I, E) then
          begin
            Write(#9, E.Bits, #9, Ord(E.Signed));
            PrintValue(E.Fault); PrintValue(E.Quotient); PrintValue(E.Remainder);
            WriteLn(#9, 'normal=', Ord(G.DivisionState(I, fdpNormal, State)), #9, 'fault=', Ord(G.DivisionState(I, fdpFault, State)));
          end
          else WriteLn(#9, 'unavailable');
        end;
    finally G.Free; end;
  finally C.Free; end;
end;

procedure ShowTrapFlow(const AFile: string; const AIncludeMemory: Boolean = False);
const EdgeNames: array[TFlowTrapEdgeKind] of string = ('normal', 'boundary', 'divide-fault', 'unmodeled-division', 'memory-read-fault', 'memory-write-fault', 'unmodeled-instruction');
var L: TListing; C: TCfg; G: TScalarFlow; I, J, B, N, K: Integer; E: TFlowTrapEdge; State: TFlowState; Reach, Ready: Boolean;
begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    G := TScalarFlow.CreateDivisionAnalysis(C, ParamStr(3) <> '--no-address-constants');
    try
      if AIncludeMemory then Ready := G.BuildMemoryTrapFlow else Ready := G.BuildTrapFlow;
      if not Ready then
      begin
        WriteLn('trap-flow', #9, 'unavailable');
        Exit;
      end;
      if AIncludeMemory then WriteLn('trap-flow', #9, 'ordered-memory', #9, 'may-reach; operation order only, no mapping or handler resolution')
      else WriteLn('trap-flow', #9, 'division-only', #9, 'may-reach; no handler resolution or SSA re-solving');
      for I := 0 to High(L.Insns) do
      begin
        WriteLn('insn', #9, I, #9, IntToHex(L.Insns[I].Address, 16), #9, L.Insns[I].Mnemonic, #9, Ord(G.TrapReachable(I)));
        for J := 0 to G.TrapEdgeCount(I) - 1 do
          if G.TrapEdge(I, J, E) then
          begin
            Write('edge', #9, I, #9, EdgeNames[E.Kind], #9, E.Target, #9, E.Guard);
            if AIncludeMemory then Write(#9, E.Operation, #9, E.AccessBits);
            if G.TrapEdgeState(I, J, State) then
            begin
              Write(#9, 'state');
              for K := 0 to FlowLastSlot do Write(#9, State[K]);
            end
            else Write(#9, 'unavailable');
            WriteLn;
          end;
      end;
      for B := 0 to C.BlockCount - 1 do
      begin
        N := G.EntryVersion(B, RegEax);
        for J := 0 to G.InputCount(N) - 1 do
          if G.TrapPhiInput(N, J, Reach) then
            WriteLn('phi', #9, B, #9, J, #9, Ord(Reach));
      end;
    finally G.Free; end;
  finally C.Free; end;
end;

procedure ShowTrapValues(const AFile: string);
var L: TListing; C: TCfg; G: TScalarFlow; I, J, N: Integer; V, Original: UInt64; K, O: TFlowValue; E: TFlowTrapEdge; Normal: Boolean;
begin
  L := LoadListing(AFile);
  C := TCfg.Create(L.Insns, L.Start, L.Stop, L.Bits = 64);
  try
    G := TScalarFlow.CreateDivisionAnalysis(C, ParamStr(3) <> '--no-address-constants');
    try
      if not G.BuildMemoryTrapFlow or not G.BuildTrapValues then
      begin
        WriteLn('trap-values', #9, 'unavailable');
        Exit;
      end;
      WriteLn('trap-values', #9, 'reachable-phi', #9, 'fixed edge mask; no further graph pruning');
      for I := 1 to G.NodeCount do
      begin
        K := G.TrapValueOf(I, V);
        O := G.ValueOf(I, Original);
        if (K = fvConstant) and ((O <> fvConstant) or (Original <> V)) then
          WriteLn('refined', #9, I, #9, G.NodeBits(I), #9, IntToHex(V, 16));
      end;
      for I := 0 to High(L.Insns) do
        if G.TrapReachable(I) then
        begin
          Normal := False;
          for J := 0 to G.TrapEdgeCount(I) - 1 do
            if G.TrapEdge(I, J, E) and (E.Kind in [fteNormal, fteBoundary]) then Normal := True;
          if not Normal then Continue;
          Write('state', #9, I);
          for J := 0 to FlowLastSlot do
          begin
            N := G.AfterVersion(I, J);
            Write(#9, N, ':');
            if G.TrapValueOf(N, V) = fvConstant then Write(IntToHex(V, 16)) else Write('?');
          end;
          WriteLn;
        end;
    finally G.Free; end;
  finally C.Free; end;
end;

var
  I: Integer;
begin
  if (ParamCount >= 2) and (ParamStr(1) = '--pascal-batch') then
  begin
    for I := 2 to ParamCount do
    begin
      WriteLn('file', #9, ParamStr(I));
      ShowPascal(ParamStr(I), ExtractFilePath(ParamStr(I)) + 'symbols.tsv');
    end;
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--micro-ir-batch') then
  begin
    for I := 2 to ParamCount do
    begin
      WriteLn('file', #9, ParamStr(I));
      ShowMicroIR(ParamStr(I));
    end;
    Exit;
  end;
  if (ParamCount >= 3) and (ParamStr(1) = '--ssa-snapshot-batch') then
  begin
    for I := 3 to ParamCount do
    begin
      WriteLn('file', #9, ParamStr(I));
      ShowSSASnapshot(ParamStr(I), ParamStr(2) <> '--no-address-constants');
    end;
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--micro-ir') then
  begin
    ShowMicroIR(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--ssa-snapshot') then
  begin
    ShowSSASnapshot(ParamStr(2), ParamStr(3) <> '--no-address-constants');
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--trap-values') then
  begin
    ShowTrapValues(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--memory-trap-flow') then
  begin
    ShowTrapFlow(ParamStr(2), True);
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--trap-flow') then
  begin
    ShowTrapFlow(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--division-effects') then
  begin
    ShowDivisionEffects(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--loops') then
  begin
    ShowLoops(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--abi-win64') then
  begin
    ShowWin64Abi(ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--prototypes') then
  begin
    if ParamCount >= 3 then ShowTypes(ParamStr(2), ParamStr(3), True) else ShowTypes(ParamStr(2), '', True);
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--types') then
  begin
    if ParamCount >= 3 then ShowTypes(ParamStr(2), ParamStr(3)) else ShowTypes(ParamStr(2), '');
    Exit;
  end;
  if (ParamCount >= 3) and (ParamStr(1) = '--export') then
  begin
    ExportFolder(ParamStr(2), ParamStr(3));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--appstart') then
  begin
    WriteLn(IntToHex(DelphiAppStart(AnalyzeDelphi(LoadFileBytes(ParamStr(2)))), 1));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--starts') then
  begin
    if ParamCount >= 3 then
      ShowStarts(ParamStr(2), ParamStr(3))
    else
      ShowStarts(ParamStr(2), '');
    Exit;
  end;
  if (ParamCount >= 4) and (ParamStr(1) = '--batch') then
  begin
    if ParamCount >= 5 then
      RunBatch(ParamStr(2), ParamStr(3), ParamStr(4), ParamStr(5))
    else
      RunBatch(ParamStr(2), ParamStr(3), ParamStr(4), '');
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--ctx') then
  begin
    if (ParamCount >= 4) and (ParamStr(3) = '--catalog') then
      ShowContext(ParamStr(2), ParamStr(4), ParamStr(5), 6)
    else
      ShowContext(ParamStr(2), '', '', 3);
    Exit;
  end;
  if (ParamCount >= 3) and (ParamStr(1) = '--program') then
  begin
    ShowPascal(ParamStr(3), IncludeTrailingPathDelimiter(ParamStr(2)) + 'symbols.tsv', True, ParamStr(2));
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--typed-pascal') then
  begin
    ShowPascal(ParamStr(2), '', False, '', True);
    Exit;
  end;
  if (ParamCount >= 1) and (ParamStr(1) = '--pascal') then
  begin
    if ParamCount >= 3 then
      ShowPascal(ParamStr(2), ParamStr(3), (ParamCount >= 4) and (ParamStr(4) = '--c'))
    else
      ShowPascal(ParamStr(2), '');
    Exit;
  end;
  if (ParamCount >= 2) and (ParamStr(1) = '--index') then
  begin
    if ParamCount >= 3 then
      ShowIndex(ParamStr(2), ParamStr(3), (ParamCount >= 4) and (ParamStr(4) = '--c'))
    else
      ShowIndex(ParamStr(2), '');
    Exit;
  end;
  if (ParamCount >= 1) and (ParamStr(1) = '--lift') then
  begin
    if ParamCount >= 3 then
      ShowLift(ParamStr(2), ParamStr(3))
    else
      ShowLift(ParamStr(2), '');
    Exit;
  end;
  if (ParamCount >= 1) and (ParamStr(1) = '--parse') then
  begin
    for I := 2 to ParamCount do
      ParseCheck(ParamStr(I));
    Exit;
  end;
  if (ParamCount >= 1) and (ParamStr(1) = '--cfg') then
  begin
    for I := 2 to ParamCount do
      ShowCfg(ParamStr(I));
    Exit;
  end;
end.
