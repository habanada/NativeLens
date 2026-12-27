// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeXrefs;

// Function list and cross references of a PE image. The executable sections are
// disassembled linearly; every instruction with a branch/call/rip-relative target
// becomes a reference (from RVA, to RVA, kind). Functions come from the entry
// point, the exports, the x64 exception table (.pdata) and call targets.
// Works on copies of the bytes, so it can run on a worker thread. Linear sweep
// reads data in code as instructions now and then; references are hints.

interface

uses
  System.SysUtils, System.Generics.Collections, NativeLens.PeTree;

type
  TXrefKind = (xkCall, xkJump, xkConditional, xkData);

  TXref = record
    FromRva: UInt64;
    ToRva: UInt64;
    Kind: TXrefKind;
    // the instruction text
    Text: string;
  end;

  TPeFunction = record
    Rva: UInt64;
    // 0 when unknown (no exception table entry)
    EndRva: UInt64;
    Name: string;
    // entry point, export, exception table, call target
    Source: string;
    CallerCount: Integer;
  end;

  TXrefCancel = reference to function: Boolean;

  TPeXrefs = class
  private
    FRefs: TArray<TXref>;
    // index of the first reference to a target RVA in FSorted (sorted by ToRva)
    FSorted: TArray<Integer>;
    FFunctions: TArray<TPeFunction>;
    FBuilt: Boolean;
    FLimited: Boolean;
    procedure AddFunctions(const AModel: TPeModel; const ACalls: TDictionary<UInt64, Integer>);
  public
    // Disassembles the executable sections of AModel. ACancel may be nil. Returns False when no
    // disassembler backend is registered or the image has no code.
    function Build(const AModel: TPeModel; const ACancel: TXrefCancel; out AMessage: string): Boolean;
    function ReferencesTo(const ARva: UInt64): TArray<TXref>;
    // The function that contains ARva (nil-record with Rva = High(UInt64) when none).
    function FunctionAt(const ARva: UInt64; out AFunction: TPeFunction): Boolean;
    property Functions: TArray<TPeFunction> read FFunctions;
    property References: TArray<TXref> read FRefs;
    property Built: Boolean read FBuilt;
    // True when the code limit stopped the sweep before the end
    property Limited: Boolean read FLimited;
  end;

function XrefKindName(const AKind: TXrefKind): string;

implementation

uses
  System.Classes, System.Math, System.StrUtils, System.Generics.Defaults, NativeLens.Disasm;

const
  Chunk = 65536;
  CodeLimit = 24 * 1024 * 1024;
  MaxRefs = 3000000;

function XrefKindName(const AKind: TXrefKind): string;
begin
  case AKind of
    xkCall: Result := 'call';
    xkJump: Result := 'jump';
    xkConditional: Result := 'conditional jump';
    xkData: Result := 'data reference';
  else
    Result := '';
  end;
end;

function KindOfText(const AText: string): TXrefKind;
var
  LLower: string;
begin
  LLower := LowerCase(Trim(AText));
  if LLower.StartsWith('call') then
    Result := xkCall
  else if LLower.StartsWith('jmp') then
    Result := xkJump
  else if (Length(LLower) > 1) and (LLower[1] = 'j') then
    Result := xkConditional
  else if LLower.StartsWith('loop') then
    Result := xkConditional
  else
    Result := xkData;
end;

function TPeXrefs.Build(const AModel: TPeModel; const ACancel: TXrefCancel; out AMessage: string): Boolean;
var
  LDisassembler: IDisassembler;
  LLines: TArray<TDisasmLine>;
  LCode: TBytes;
  LList: TList<TXref>;
  LCalls: TDictionary<UInt64, Integer>;
  LRef: TXref;
  LSection: TPeSection;
  LStart, LCount, LPos, LEnd, LDone, LTotal: Int64;
  I, LLast, J, LKnown: Integer;
  LSizeOfImage: UInt64;
begin
  Result := False;
  AMessage := '';
  FBuilt := False;
  FLimited := False;
  FRefs := nil;
  FSorted := nil;
  FFunctions := nil;
  if (AModel = nil) or not AModel.Valid then
  begin
    AMessage := 'Not a valid PE image';
    Exit;
  end;
  if ArchOfMachine(AModel.Machine) in [daArm, daArm64] then
  begin
    AMessage := 'Functions and references are available for x86 and x64 files only';
    Exit;
  end;
  LDisassembler := CreateDisassembler;
  if LDisassembler = nil then
  begin
    AMessage := 'No disassembler backend is registered';
    Exit;
  end;
  LList := TList<TXref>.Create;
  LCalls := TDictionary<UInt64, Integer>.Create;
  try
    LTotal := 0;
    LSizeOfImage := 0;
    for LSection in AModel.Sections do
      LSizeOfImage := Max(LSizeOfImage, UInt64(LSection.VirtualAddress) + Max(LSection.VirtualSize, LSection.RawSize));
    for LSection in AModel.Sections do
    begin
      if (LSection.Characteristics and $20000000) = 0 then
        Continue;
      if AModel.Mapped then
      begin
        LStart := LSection.VirtualAddress;
        LCount := LSection.VirtualSize;
      end
      else
      begin
        LStart := LSection.RawPointer;
        LCount := LSection.RawSize;
      end;
      LEnd := Min(LStart + LCount, Int64(Length(AModel.Bytes)));
      LPos := LStart;
      while LPos < LEnd do
      begin
        if (Assigned(ACancel) and ACancel()) then
        begin
          AMessage := 'Cancelled';
          Exit;
        end;
        if (LTotal >= CodeLimit) or (LList.Count >= MaxRefs) then
        begin
          FLimited := True;
          Break;
        end;
        I := Integer(Min(Int64(Chunk), LEnd - LPos));
        SetLength(LCode, I);
        Move(AModel.Bytes[LPos], LCode[0], I);
        try
          LLines := LDisassembler.Disassemble(LCode,
            AModel.ImageBase + LSection.VirtualAddress + UInt64(LPos - LStart), AModel.Is64, Chunk);
        except
          // skip a block the decoder fails on
          Inc(LPos, I);
          Inc(LTotal, I);
          Continue;
        end;
        if Length(LLines) = 0 then
        begin
          Inc(LPos);
          Inc(LTotal);
          Continue;
        end;
        // the last instruction of a block may be cut off; it is decoded again with the next block
        LLast := Length(LLines);
        if LPos + I < LEnd then
          Dec(LLast);
        LDone := 0;
        for J := 0 to LLast - 1 do
        begin
          Inc(LDone, LLines[J].Size);
          if LLines[J].IsData or not LLines[J].HasTarget then
            Continue;
          if (LLines[J].Target < AModel.ImageBase) or
            (LLines[J].Target - AModel.ImageBase >= LSizeOfImage) then
            Continue;
          LRef.FromRva := LLines[J].Address - AModel.ImageBase;
          LRef.ToRva := LLines[J].Target - AModel.ImageBase;
          LRef.Text := LLines[J].Text;
          LRef.Kind := KindOfText(LRef.Text);
          LList.Add(LRef);
          if LRef.Kind = xkCall then
          begin
            if LCalls.TryGetValue(LRef.ToRva, LKnown) then
              LCalls[LRef.ToRva] := LKnown + 1
            else
              LCalls.Add(LRef.ToRva, 1);
          end;
        end;
        if LDone <= 0 then
          LDone := 1;
        Inc(LPos, LDone);
        Inc(LTotal, LDone);
      end;
    end;
    FRefs := LList.ToArray;
    SetLength(FSorted, Length(FRefs));
    for I := 0 to High(FSorted) do
      FSorted[I] := I;
    TArray.Sort<Integer>(FSorted, TComparer<Integer>.Construct(
      function(const ALeft, ARight: Integer): Integer
      begin
        Result := CompareValue(FRefs[ALeft].ToRva, FRefs[ARight].ToRva);
        if Result = 0 then
          Result := CompareValue(FRefs[ALeft].FromRva, FRefs[ARight].FromRva);
      end));
    AddFunctions(AModel, LCalls);
    FBuilt := True;
    Result := True;
    if Length(FRefs) = 0 then
      AMessage := 'The disassembly found no references'
    else if FLimited then
      AMessage := 'Limited to the first part of the code';
  finally
    LCalls.Free;
    LList.Free;
  end;
end;

function TPeXrefs.ReferencesTo(const ARva: UInt64): TArray<TXref>;
var
  LLow, LHigh, LMid, LFirst: Integer;
  LList: TList<TXref>;
begin
  Result := nil;
  LLow := 0;
  LHigh := High(FSorted);
  LFirst := -1;
  while LLow <= LHigh do
  begin
    LMid := (LLow + LHigh) div 2;
    if FRefs[FSorted[LMid]].ToRva < ARva then
      LLow := LMid + 1
    else
    begin
      if FRefs[FSorted[LMid]].ToRva = ARva then
        LFirst := LMid;
      LHigh := LMid - 1;
    end;
  end;
  if LFirst < 0 then
    Exit;
  LList := TList<TXref>.Create;
  try
    while (LFirst <= High(FSorted)) and (FRefs[FSorted[LFirst]].ToRva = ARva) do
    begin
      LList.Add(FRefs[FSorted[LFirst]]);
      Inc(LFirst);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

function TPeXrefs.FunctionAt(const ARva: UInt64; out AFunction: TPeFunction): Boolean;
var
  I: Integer;
  LBest: Integer;
begin
  LBest := -1;
  for I := 0 to High(FFunctions) do
    if FFunctions[I].Rva <= ARva then
    begin
      if (FFunctions[I].EndRva <> 0) and (ARva >= FFunctions[I].EndRva) then
        Continue;
      if (LBest < 0) or (FFunctions[I].Rva > FFunctions[LBest].Rva) then
        LBest := I;
    end;
  Result := LBest >= 0;
  if Result then
    AFunction := FFunctions[LBest]
  else
    AFunction := Default(TPeFunction);
end;

procedure TPeXrefs.AddFunctions(const AModel: TPeModel; const ACalls: TDictionary<UInt64, Integer>);
var
  LMap: TDictionary<UInt64, TPeFunction>;
  LItem, LEntry: TPeFunction;
  LNode, LChild: TPeNode;
  LField: TPeField;
  LOffset: Int64;
  I, LCount, LCallers: Integer;
  LPair: TPair<UInt64, Integer>;
  LRva, LEnd: UInt64;

  procedure Put(const ARva, AEndRva: UInt64; const AName, ASource: string);
  var
    LExisting: TPeFunction;
  begin
    if LMap.TryGetValue(ARva, LExisting) then
    begin
      // keep the first name, take the end from the exception table
      if (LExisting.EndRva = 0) and (AEndRva <> 0) then
        LExisting.EndRva := AEndRva;
      if (LExisting.Name = '') and (AName <> '') then
        LExisting.Name := AName;
      LMap[ARva] := LExisting;
      Exit;
    end;
    LItem.Rva := ARva;
    LItem.EndRva := AEndRva;
    LItem.Name := AName;
    LItem.Source := ASource;
    LItem.CallerCount := 0;
    LMap.Add(ARva, LItem);
  end;

begin
  LMap := TDictionary<UInt64, TPeFunction>.Create;
  try
    if AModel.EntryPointRva <> 0 then
      Put(AModel.EntryPointRva, 0, 'entry point', 'entry point');
    // exports: the function rows of the Exports node carry the code RVA as target
    for LNode in AModel.Root.Children do
      if LNode.Title = 'Exports' then
        for LChild in LNode.Children do
          if LChild.Title = 'Functions' then
            for LField in LChild.Fields do
              if LField.TargetRva > 0 then
                Put(UInt64(LField.TargetRva), 0, LField.Name, 'export');
    // x64 exception table: begin, end, unwind (12 bytes each)
    if AModel.Is64 and (AModel.DirCount > 3) and (AModel.DirRva[3] <> 0) and (AModel.DirSize[3] >= 12) then
    begin
      LOffset := AModel.RvaToOffset(AModel.DirRva[3]);
      if LOffset >= 0 then
      begin
        LCount := Integer(Min(Int64(AModel.DirSize[3] div 12), Int64(200000)));
        for I := 0 to LCount - 1 do
        begin
          if LOffset + (I + 1) * 12 > Length(AModel.Bytes) then
            Break;
          LRva := PCardinal(@AModel.Bytes[LOffset + I * 12])^;
          LEnd := PCardinal(@AModel.Bytes[LOffset + I * 12 + 4])^;
          if (LRva <> 0) and (LEnd > LRva) then
            Put(LRva, LEnd, '', 'exception table');
        end;
      end;
    end;
    for LPair in ACalls do
      Put(LPair.Key, 0, '', 'call target');
    SetLength(FFunctions, LMap.Count);
    I := 0;
    for LEntry in LMap.Values do
    begin
      FFunctions[I] := LEntry;
      if ACalls.TryGetValue(LEntry.Rva, LCallers) then
        FFunctions[I].CallerCount := LCallers;
      Inc(I);
    end;
    TArray.Sort<TPeFunction>(FFunctions, TComparer<TPeFunction>.Construct(
      function(const ALeft, ARight: TPeFunction): Integer
      begin
        Result := CompareValue(ALeft.Rva, ARight.Rva);
      end));
  finally
    LMap.Free;
  end;
end;

end.
