// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.DelphiContext;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What the pseudo-Pascal lifter learns from the Delphi analysis of the same file: the names of routines (published methods from RTTI, the starts that the scan knows by
// name, the symbols of the classes), the imports (a call through the import address table, or through the jump that Delphi puts in front of an import, is a call of
// "kernel32.CloseHandle"), and the strings that the code points to (Delphi long strings: the length stands in front of the characters).
//
// Nothing here runs anything: the bytes of the image are read.

interface

uses
  {$IFDEF FPC}SysUtils, Generics.Collections{$ELSE}System.SysUtils, System.Generics.Collections{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Imports, NativeLens.Delphi.CodeScan, NativeLens.Delphi,
  NativeLens.Delphi.Signatures, NativeLens.Delphi.MapCatalog, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti, NativeLens.Delphi.TypeInfo, NativeLens.Delphi.Libraries, NativeLens.Delphi.InitTable, NativeLens.Pseudo.Lift, NativeLens.Pseudo.GoTexts;

type
  TDelphiPseudoContext = class(TPseudoContext)
  private
    FImage: TDelphiImage;
    FAnalysis: TDelphiAnalysis;
    FBase: UInt64;
    FIs64: Boolean;
    FGoAbi: Boolean;
    // the texts of a Go program, collected when the first one is asked for
    FGoStrings: TGoStringMap;
    FCatalogs: array of TDelphiMapIndex;
    FProfiles: TArray<string>;
    FFound: array of Boolean;
    FFoundKeys: TArray<Cardinal>;
    FFoundNames: TArray<string>;
    FSignatures: TDictionary<Cardinal, TDelphiMethodSignature>;
    // where the name that NameOfStart found last comes from (one of the Name... constants of the lifter)
    FLastSource: Integer;
    procedure ApplySignature(const ARva: Cardinal; var AInfo: TRoutineInfo);
    function Bytes(const AVa: UInt64; const ACount: Integer; out AData: TBytes): Boolean;
    function ImportOfSlot(const AVa: UInt64; out AName: string): Boolean;
    function NameOfStart(const ARva: Cardinal; out AName: string): Boolean;
  public
    // the image and the analysis must stay alive as long as the context is used
    constructor Create(const AImage: TDelphiImage; const AAnalysis: TDelphiAnalysis);
    destructor Destroy; override;
    // A catalog of routine names by their first bytes (the run time library of one compiler); the index belongs to the caller. Only matches of the whole signature count.
    procedure AddCatalog(const AIndex: TDelphiMapIndex; const AProfile: string);
    function RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean; override;
    function SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean; override;
    function CallConvOf(const AAddress: UInt64): TCallConv; override;
    // a Go program: the 64 bit routines take their arguments in the registers of the Go ABI (see ccGo)
    property GoAbi: Boolean read FGoAbi write FGoAbi;
    function JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean; override;
    function JumpTableEntries(const ATable: UInt64; const ACount, AEntryBytes: Integer; const ARelativeBase: UInt64; const ARelative: Boolean; out ATargets: TArray<UInt64>; const ARelativeSigned: Boolean = True): Boolean; override;
    function DataName(const AAddress: UInt64; out AName: string): Boolean; override;
    function StringAt(const AAddress: UInt64; out AText: string): Boolean; override;
  end;

// Where the code of the program itself starts (an RVA; 0 when it cannot be told). The linker puts the units in the order of the uses clauses: the run time library and the
// components first, the units of the program last. The first event handler that a form binds (the form is part of the program) lies in the last units; the unit in front
// of it ends with its initialization procedure, and the init table knows where that is. So the program starts behind the nearest init or fini address below the first handler.
function DelphiAppStart(const AAnalysis: TDelphiAnalysis): Cardinal;

// The same question with the image: the run time library is told from the program by evidence of the main code section only (in Delphi 11 and later for Win32 the
// initialization procedures lie in a section of their own behind all other code, and a unit in front of the first handler is not always a library unit).
// Library evidence: the virtual methods of classes of library units and of known third party units (not generic instances, which are compiled where they are used), the init and fini procedures of library
// units. Program evidence: the methods of classes of other units, the handlers that a form binds. The boundary is the last library evidence in front of the first program
// evidence (when there is none of the second kind: the last library evidence). 0 when there is no library evidence or no main section.
function DelphiAppStartInImage(const AAnalysis: TDelphiAnalysis; const AImage: TDelphiImage): Cardinal;

// Library code behind the boundary of the program. The linker puts some library units behind the first unit of the program (a unit that a unit of the program uses is linked in front
// of it, and generic instances of the library are made where they are used). What the analysis knows about them: the start addresses of the methods of the classes of such units
// (virtual methods that the class declares or overrides, published methods; Starts, sorted), and where the code of a library unit lies (RangeLow/RangeHigh: the first and the last method of its
// classes that are not generic instances; a unit is one block of code, so a routine in between belongs to it). An address that more than two classes name, or that classes of
// different units name (the stub of an abstract method), says nothing about a unit and is left out of the ranges. Measured against the MAPs of own programs: no routine of the program
// was among them (0 of 4558 / 9317 / 12448), and every range lay inside the code of its unit (all of 11 / 29 / 41 / 47 units).
type
  TDelphiLibraryMap = record
    Starts: TArray<Cardinal>;
    RangeLow, RangeHigh: TArray<Cardinal>;
  end;

function DelphiLibraryMap(const AAnalysis: TDelphiAnalysis): TDelphiLibraryMap;
// True when the address is the start of a library method or lies inside the code of a library unit
function InLibraryMap(const AMap: TDelphiLibraryMap; AAddress: Cardinal): Boolean;

// The unit of a routine that has no name: the address lies between two methods of classes of the same unit (the code of a unit is one block). '' when that is not so.
// Measured against the MAPs of own programs: 0 wrong of 23092 (14267 told, the others lie in units without a class).
function DelphiUnitOfAddress(const AAnalysis: TDelphiAnalysis; AAddress: Cardinal): string;

implementation

function DelphiAppStart(const AAnalysis: TDelphiAnalysis): Cardinal;
var
  I: Integer;
  LFirst, LBoundary: Cardinal;
begin
  Result := 0;
  LFirst := High(Cardinal);
  for I := 0 to High(AAnalysis.Bindings) do
    if (AAnalysis.Bindings[I].State = bsResolved) and (AAnalysis.Bindings[I].CodeRVA <> 0) and (AAnalysis.Bindings[I].CodeRVA < LFirst) then
      LFirst := AAnalysis.Bindings[I].CodeRVA;
  LBoundary := 0;
  if LFirst = High(Cardinal) then
  begin
    // no form is bound (a console program or a service): the program starts behind the init and fini procedures of the last unit that ships with Delphi. Units without such a
    // procedure are not seen, so the start can be a little early (some library code is read too). Not tested on many files.
    for I := 0 to High(AAnalysis.InitTable.Entries) do
      if AAnalysis.InitTable.Entries[I].Origin = uoLibrary then
      begin
        if AAnalysis.InitTable.Entries[I].InitRVA > LBoundary then
          LBoundary := AAnalysis.InitTable.Entries[I].InitRVA;
        if AAnalysis.InitTable.Entries[I].FiniRVA > LBoundary then
          LBoundary := AAnalysis.InitTable.Entries[I].FiniRVA;
      end;
    Result := LBoundary;
    Exit;
  end;
  for I := 0 to High(AAnalysis.InitTable.Entries) do
  begin
    if (AAnalysis.InitTable.Entries[I].InitRVA <> 0) and (AAnalysis.InitTable.Entries[I].InitRVA < LFirst) and (AAnalysis.InitTable.Entries[I].InitRVA > LBoundary) then
      LBoundary := AAnalysis.InitTable.Entries[I].InitRVA;
    if (AAnalysis.InitTable.Entries[I].FiniRVA <> 0) and (AAnalysis.InitTable.Entries[I].FiniRVA < LFirst) and (AAnalysis.InitTable.Entries[I].FiniRVA > LBoundary) then
      LBoundary := AAnalysis.InitTable.Entries[I].FiniRVA;
  end;
  Result := LBoundary;
end;

function DelphiAppStartInImage(const AAnalysis: TDelphiAnalysis; const AImage: TDelphiImage): Cardinal;
var
  LCounts: TArray<Integer>;
  I, J, LSection, LMain, LRtti: Integer;
  LGroup: string;
  LLibrary, LHasLibrary: Boolean;
  LFirstProgram, LLastLibrary, LRva: Cardinal;
  LLibraryRvas, LProgramRvas: TArray<Cardinal>;
  LShared: TDictionary<Cardinal, Boolean>;

  function SectionOf(ARva: Cardinal): Integer;
  var
    K: Integer;
  begin
    Result := -1;
    for K := 0 to AImage.SectionCount - 1 do
      if (ARva >= AImage.Sections[K].RVA) and (UInt64(ARva) < AImage.Sections[K].VirtualEnd) then
        Exit(K);
  end;

  function InMain(ARva: Cardinal): Boolean;
  begin
    Result := (ARva <> 0) and (SectionOf(ARva) = LMain);
  end;

  procedure AddLibrary(ARva: Cardinal);
  begin
    if not InMain(ARva) then
      Exit;
    SetLength(LLibraryRvas, Length(LLibraryRvas) + 1);
    LLibraryRvas[High(LLibraryRvas)] := ARva;
  end;

  procedure AddProgram(ARva: Cardinal);
  begin
    if not InMain(ARva) then
      Exit;
    SetLength(LProgramRvas, Length(LProgramRvas) + 1);
    LProgramRvas[High(LProgramRvas)] := ARva;
  end;

begin
  Result := 0;
  if (AImage = nil) or (AImage.SectionCount = 0) then
    Exit;
  // the main code section: the one with the most routine starts
  SetLength(LCounts, AImage.SectionCount);
  for I := 0 to High(AAnalysis.Functions.Starts) do
  begin
    LSection := SectionOf(AAnalysis.Functions.Starts[I]);
    if (LSection >= 0) and (LSection <= High(LCounts)) then
      Inc(LCounts[LSection]);
  end;
  LMain := -1;
  for I := 0 to High(LCounts) do
    if (LCounts[I] > 0) and ((LMain < 0) or (LCounts[I] > LCounts[LMain])) then
      LMain := I;
  if LMain < 0 then
    Exit;
  LFirstProgram := High(Cardinal);
  for I := 0 to High(AAnalysis.Bindings) do
    if (AAnalysis.Bindings[I].State = bsResolved) and (AAnalysis.Bindings[I].CodeRVA <> 0) then
      AddProgram(AAnalysis.Bindings[I].CodeRVA);
  for I := 0 to High(AAnalysis.InitTable.Entries) do
    if AAnalysis.InitTable.Entries[I].Origin in [uoLibrary, uoThirdParty] then
    begin
      AddLibrary(AAnalysis.InitTable.Entries[I].InitRVA);
      AddLibrary(AAnalysis.InitTable.Entries[I].FiniRVA);
    end;
  for I := 0 to High(AAnalysis.Types.Classes) do
  begin
    if (AAnalysis.Types.Classes[I].UnitName = '') or (Pos('<', AAnalysis.Types.Classes[I].Name) > 0) then
      Continue;
    LLibrary := DelphiUnitOrigin(AAnalysis.Types.Classes[I].UnitName, LGroup) in [uoLibrary, uoThirdParty];
    // the RTTI of this class: the entry with the same index (the usual case), else the one that names the class
    LRtti := -1;
    if (I <= High(AAnalysis.Rtti.Classes)) and (AAnalysis.Rtti.Classes[I].ClassIndex = I) then
      LRtti := I
    else
      for J := 0 to High(AAnalysis.Rtti.Classes) do
        if AAnalysis.Rtti.Classes[J].ClassIndex = I then
        begin
          LRtti := J;
          Break;
        end;
    if LLibrary then
    begin
      if LRtti >= 0 then
        for LSection := 0 to High(AAnalysis.Rtti.Classes[LRtti].Slots) do
          if AAnalysis.Rtti.Classes[LRtti].Slots[LSection].Origin <> soInherited then
            AddLibrary(AAnalysis.Rtti.Classes[LRtti].Slots[LSection].CodeRVA);
    end
    else
    begin
      if LRtti >= 0 then
        for LSection := 0 to High(AAnalysis.Rtti.Classes[LRtti].Slots) do
          if AAnalysis.Rtti.Classes[LRtti].Slots[LSection].Origin <> soInherited then
            AddProgram(AAnalysis.Rtti.Classes[LRtti].Slots[LSection].CodeRVA);
      for J := 0 to High(AAnalysis.Types.Classes[I].Methods) do
        if AAnalysis.Types.Classes[I].Methods[J].HasLocalCode then
          AddProgram(AAnalysis.Types.Classes[I].Methods[J].CodeRVA);
    end;
  end;
  // an address that library classes use too (the stub of an abstract method) says nothing about the program
  LShared := TDictionary<Cardinal, Boolean>.Create;
  try
    for I := 0 to High(LLibraryRvas) do
      LShared.AddOrSetValue(LLibraryRvas[I], True);
    for I := 0 to High(LProgramRvas) do
      if (LProgramRvas[I] < LFirstProgram) and not LShared.ContainsKey(LProgramRvas[I]) then
        LFirstProgram := LProgramRvas[I];
  finally
    LShared.Free;
  end;
  LHasLibrary := False;
  LLastLibrary := 0;
  for I := 0 to High(LLibraryRvas) do
  begin
    LRva := LLibraryRvas[I];
    if (LRva < LFirstProgram) and (LRva > LLastLibrary) then
    begin
      LLastLibrary := LRva;
      LHasLibrary := True;
    end;
  end;
  if LHasLibrary then
    Result := LLastLibrary;
end;

function DelphiLibraryMap(const AAnalysis: TDelphiAnalysis): TDelphiLibraryMap;
var
  I, J, K, LRtti, LUnit, LCount, LGap: Integer;
  LGroup: string;
  LUnits: TDictionary<string, Integer>;
  LRvaCount: TDictionary<Cardinal, Integer>;
  LRvaOwner: TDictionary<Cardinal, Integer>;
  LRows: TArray<Cardinal>;
  LRowUnit: TArray<Integer>;
  LRowGeneric: TArray<Boolean>;
  LValue: Cardinal;
  LOwner, LNumber: Integer;

  procedure Put(ARva: Cardinal; AUnit: Integer; AGeneric: Boolean);
  begin
    if ARva = 0 then
      Exit;
    if LCount = Length(LRows) then
    begin
      SetLength(LRows, LCount * 2 + 256);
      SetLength(LRowUnit, Length(LRows));
      SetLength(LRowGeneric, Length(LRows));
    end;
    LRows[LCount] := ARva;
    LRowUnit[LCount] := AUnit;
    LRowGeneric[LCount] := AGeneric;
    Inc(LCount);
    if LRvaCount.TryGetValue(ARva, LNumber) then
    begin
      LRvaCount[ARva] := LNumber + 1;
      if LRvaOwner[ARva] <> AUnit then
        LRvaOwner[ARva] := -1;
    end
    else
    begin
      LRvaCount.Add(ARva, 1);
      LRvaOwner.Add(ARva, AUnit);
    end;
  end;

begin
  Result.Starts := nil;
  Result.RangeLow := nil;
  Result.RangeHigh := nil;
  LCount := 0;
  LUnits := TDictionary<string, Integer>.Create;
  LRvaCount := TDictionary<Cardinal, Integer>.Create;
  LRvaOwner := TDictionary<Cardinal, Integer>.Create;
  try
    for I := 0 to High(AAnalysis.Types.Classes) do
    begin
      if (AAnalysis.Types.Classes[I].UnitName = '') or (DelphiUnitOrigin(AAnalysis.Types.Classes[I].UnitName, LGroup) <> uoLibrary) then
        Continue;
      if not LUnits.TryGetValue(AAnalysis.Types.Classes[I].UnitName, LUnit) then
      begin
        LUnit := LUnits.Count;
        LUnits.Add(AAnalysis.Types.Classes[I].UnitName, LUnit);
      end;
      LRtti := -1;
      if (I <= High(AAnalysis.Rtti.Classes)) and (AAnalysis.Rtti.Classes[I].ClassIndex = I) then
        LRtti := I
      else
        for J := 0 to High(AAnalysis.Rtti.Classes) do
          if AAnalysis.Rtti.Classes[J].ClassIndex = I then
          begin
            LRtti := J;
            Break;
          end;
      if LRtti >= 0 then
        for J := 0 to High(AAnalysis.Rtti.Classes[LRtti].Slots) do
          if AAnalysis.Rtti.Classes[LRtti].Slots[J].Origin <> soInherited then
            Put(AAnalysis.Rtti.Classes[LRtti].Slots[J].CodeRVA, LUnit, Pos('<', AAnalysis.Types.Classes[I].Name) > 0);
      for J := 0 to High(AAnalysis.Types.Classes[I].Methods) do
        if AAnalysis.Types.Classes[I].Methods[J].HasLocalCode then
          Put(AAnalysis.Types.Classes[I].Methods[J].CodeRVA, LUnit, Pos('<', AAnalysis.Types.Classes[I].Name) > 0);
      for J := 0 to High(AAnalysis.Types.Classes[I].ExtendedMethods) do
        if AAnalysis.Types.Classes[I].ExtendedMethods[J].Method.HasLocalCode then
          Put(AAnalysis.Types.Classes[I].ExtendedMethods[J].Method.CodeRVA, LUnit, Pos('<', AAnalysis.Types.Classes[I].Name) > 0);
    end;
    // the code of a unit: its first and its last method that is no generic instance and that no other unit and no more than one other class names
    SetLength(Result.RangeLow, LUnits.Count);
    SetLength(Result.RangeHigh, LUnits.Count);
    for K := 0 to LUnits.Count - 1 do
    begin
      Result.RangeLow[K] := High(Cardinal);
      Result.RangeHigh[K] := 0;
    end;
    for K := 0 to LCount - 1 do
      if not LRowGeneric[K] then
      begin
        LOwner := LRvaOwner[LRows[K]];
        if (LOwner = LRowUnit[K]) and (LRvaCount[LRows[K]] <= 2) then
        begin
          if LRows[K] < Result.RangeLow[LOwner] then
            Result.RangeLow[LOwner] := LRows[K];
          if LRows[K] > Result.RangeHigh[LOwner] then
            Result.RangeHigh[LOwner] := LRows[K];
        end;
      end;
  finally
    LRvaOwner.Free;
    LRvaCount.Free;
    LUnits.Free;
  end;
  SetLength(Result.Starts, LCount);
  for K := 0 to LCount - 1 do
    Result.Starts[K] := LRows[K];
  // shell sort (no generic sort that both compilers have)
  LGap := LCount div 2;
  while LGap > 0 do
  begin
    for I := LGap to LCount - 1 do
    begin
      LValue := Result.Starts[I];
      J := I;
      while (J >= LGap) and (Result.Starts[J - LGap] > LValue) do
      begin
        Result.Starts[J] := Result.Starts[J - LGap];
        Dec(J, LGap);
      end;
      Result.Starts[J] := LValue;
    end;
    LGap := LGap div 2;
  end;
end;

function DelphiUnitOfAddress(const AAnalysis: TDelphiAnalysis; AAddress: Cardinal): string;
begin
  Result := DelphiUnitBetweenAnchors(AAnalysis.UnitAnchors, AAddress);
end;

function InLibraryMap(const AMap: TDelphiLibraryMap; AAddress: Cardinal): Boolean;
var
  LLow, LHigh, LMid, K: Integer;
begin
  Result := False;
  for K := 0 to High(AMap.RangeLow) do
    if (AMap.RangeLow[K] <= AMap.RangeHigh[K]) and (AAddress >= AMap.RangeLow[K]) and (AAddress <= AMap.RangeHigh[K]) then
      Exit(True);
  LLow := 0;
  LHigh := High(AMap.Starts);
  while LLow <= LHigh do
  begin
    LMid := (LLow + LHigh) div 2;
    if AMap.Starts[LMid] = AAddress then
      Exit(True);
    if AMap.Starts[LMid] < AAddress then
      LLow := LMid + 1
    else
      LHigh := LMid - 1;
  end;
end;

constructor TDelphiPseudoContext.Create(const AImage: TDelphiImage; const AAnalysis: TDelphiAnalysis);
var
  I, J, K: Integer;
  LMethod, LExisting: TDelphiMethodSignature;
  LSame: Boolean;
begin
  inherited Create;
  FImage := AImage;
  FAnalysis := AAnalysis;
  FBase := AAnalysis.ImageBase;
  FIs64 := AAnalysis.PointerSize = 8;
  FSignatures := TDictionary<Cardinal, TDelphiMethodSignature>.Create;
  for I := 0 to High(FAnalysis.Rtti.Classes) do
    for J := 0 to High(FAnalysis.Rtti.Classes[I].Methods) do
    begin
      LMethod := FAnalysis.Rtti.Classes[I].Methods[J];
      if not LMethod.HasSignature or (LMethod.CodeRVA = 0) then Continue;
      if FSignatures.TryGetValue(LMethod.CodeRVA, LExisting) then
      begin
        LSame := LExisting.HasSignature and (LExisting.CallConv = LMethod.CallConv) and (LExisting.ResultType = LMethod.ResultType) and (Length(LExisting.AbiParams) = Length(LMethod.AbiParams));
        if LSame then
          for K := 0 to High(LMethod.AbiParams) do
            if (LExisting.AbiParams[K].TypeName <> LMethod.AbiParams[K].TypeName) or (LExisting.AbiParams[K].Flags <> LMethod.AbiParams[K].Flags) or
              (LExisting.AbiParams[K].Offset <> LMethod.AbiParams[K].Offset) or (SameText(LExisting.AbiParams[K].Name, 'Self') <> SameText(LMethod.AbiParams[K].Name, 'Self')) then LSame := False;
        if not LSame then
        begin
          LExisting.HasSignature := False;
          FSignatures.AddOrSetValue(LMethod.CodeRVA, LExisting);
        end;
      end
      else
        FSignatures.Add(LMethod.CodeRVA, LMethod);
    end;
end;

destructor TDelphiPseudoContext.Destroy;
begin
  FGoStrings.Free;
  FSignatures.Free;
  inherited;
end;

procedure TDelphiPseudoContext.ApplySignature(const ARva: Cardinal; var AInfo: TRoutineInfo);
var
  LMethod: TDelphiMethodSignature;
  I: Integer;
  LExact, LSelf: Boolean;

  function ScalarType(const AName: string; const AResult: Boolean): Boolean;
  var
    LName: string;
    K: Integer;
    LKind: Integer;
  begin
    LName := LowerCase(AName);
    if Copy(LName, 1, 7) = 'system.' then Delete(LName, 1, 7);
    if (LName = 'byte') or (LName = 'shortint') or (LName = 'boolean') or (LName = 'bytebool') or (LName = 'ansichar') or (LName = 'char') or (LName = 'widechar') or
      (LName = 'word') or (LName = 'smallint') or (LName = 'wordbool') or (LName = 'integer') or (LName = 'cardinal') or (LName = 'longint') or (LName = 'longword') or
      (LName = 'longbool') or (LName = 'nativeint') or (LName = 'nativeuint') or (LName = 'pointer') or (LName = 'pchar') or (LName = 'pansichar') or (LName = 'pwidechar') then Exit(True);
    if (LName = 'int64') or (LName = 'uint64') then Exit(FIs64);
    if not AResult and ((LName = 'string') or (LName = 'ansistring') or (LName = 'unicodestring') or (LName = 'widestring') or (LName = 'utf8string') or (LName = 'rawbytestring')) then Exit(True);
    for K := 0 to High(FAnalysis.Rtti.Types.Types) do
      if SameDelphiName(FAnalysis.Rtti.Types.Types[K].Name, AName) then
      begin
        LKind := FAnalysis.Rtti.Types.Types[K].Kind;
        if LKind in [tkInteger, tkChar, tkWChar, tkEnumeration, tkClass, tkClassRef, tkPointer, tkProcedure] then Exit(True);
        if LKind = tkInt64 then Exit(FIs64);
        Exit(not AResult and (LKind in [tkLString, tkWString, tkUString, tkDynArray, tkInterface]));
      end;
    for K := 0 to High(FAnalysis.Types.Classes) do
      if SameDelphiName(FAnalysis.Types.Classes[K].Name, AName) then Exit(True);
    Result := False;
  end;

begin
  if not FSignatures.TryGetValue(ARva, LMethod) or not LMethod.HasSignature then Exit;
  if FIs64 then AInfo.Conv := ccWin64
  else if SameText(LMethod.CallConv, 'register') then AInfo.Conv := ccRegister
  else if SameText(LMethod.CallConv, 'cdecl') then AInfo.Conv := ccCdecl
  else if SameText(LMethod.CallConv, 'stdcall') then AInfo.Conv := ccStdcall
  else if SameText(LMethod.CallConv, 'pascal') then AInfo.Conv := ccPascal
  else Exit;
  LExact := (Length(LMethod.AbiParams) > 0) and (Length(LMethod.AbiParams) <= 128) and not SameText(LMethod.CallConv, 'safecall');
  LSelf := False;
  for I := 0 to High(LMethod.AbiParams) do
  begin
    if SameText(LMethod.AbiParams[I].Name, 'Self') then LSelf := True;
    if (LMethod.AbiParams[I].Flags and 4) <> 0 then LExact := False;
    if (LMethod.AbiParams[I].Mode <> 'var') and (LMethod.AbiParams[I].Mode <> 'out') and not ScalarType(LMethod.AbiParams[I].TypeName, False) then LExact := False;
  end;
  if LExact and LSelf then AInfo.ParamCount := Length(LMethod.AbiParams);
  if SameText(LMethod.Name, 'Create') or SameText(LMethod.Name, 'Destroy') or SameText(LMethod.CallConv, 'safecall') then Exit;
  if (LMethod.ResultType <> '') and ScalarType(LMethod.ResultType, True) then AInfo.Returns := 1;
end;

function TDelphiPseudoContext.Bytes(const AVa: UInt64; const ACount: Integer; out AData: TBytes): Boolean;
var
  LSpan: TDelphiSpan;
  I: Integer;
begin
  Result := False;
  AData := nil;
  if (FImage = nil) or (AVa < FBase) or (AVa - FBase > High(Cardinal)) or (ACount <= 0) then
    Exit;
  // Map returns the file bytes of an RVA range inside one section
  if not FImage.Map(Cardinal(AVa - FBase), ACount, LSpan) then
    Exit;
  SetLength(AData, ACount);
  for I := 0 to ACount - 1 do
    AData[I] := FImage.Bytes[LSpan.Offset + I];
  Result := True;
end;

function TDelphiPseudoContext.ImportOfSlot(const AVa: UInt64; out AName: string): Boolean;
var
  LIndex: Integer;
begin
  Result := False;
  AName := '';
  if (AVa < FBase) or (AVa - FBase > $7FFFFFFF) then
    Exit;
  LIndex := FindImportBySlot(FAnalysis.Imports, Cardinal(AVa - FBase));
  if LIndex < 0 then
    Exit;
  AName := ImportDisplayName(FAnalysis.Imports.Entries[LIndex]);
  // "kernel32.dll!CloseHandle" style names are shown as written by ImportDisplayName; the extension of the module is not part of how source names a function
  if (Pos('.dll!', LowerCase(AName)) > 0) then
    AName := Copy(AName, 1, Pos('.dll!', LowerCase(AName)) - 1) + '.' + Copy(AName, Pos('.dll!', LowerCase(AName)) + 5, MaxInt);
  Result := True;
end;

procedure TDelphiPseudoContext.AddCatalog(const AIndex: TDelphiMapIndex; const AProfile: string);
begin
  SetLength(FCatalogs, Length(FCatalogs) + 1);
  FCatalogs[High(FCatalogs)] := AIndex;
  SetLength(FProfiles, Length(FProfiles) + 1);
  FProfiles[High(FProfiles)] := AProfile;
end;

function TDelphiPseudoContext.NameOfStart(const ARva: Cardinal; out AName: string): Boolean;
var
  L, H, M: Integer;
  LSymbol, LUnitOf, LGroup: string;
begin
  Result := False;
  AName := '';
  L := 0;
  H := High(FAnalysis.Functions.Starts);
  while L <= H do
  begin
    M := (L + H) div 2;
    if FAnalysis.Functions.Starts[M] = ARva then
    begin
      if (M <= High(FAnalysis.Functions.StartNames)) and (FAnalysis.Functions.StartNames[M] <> '') then
      begin
        AName := FAnalysis.Functions.StartNames[M];
        FLastSource := NameScan;
        Exit(True);
      end;
      Break;
    end;
    if FAnalysis.Functions.Starts[M] < ARva then
      L := M + 1
    else
      H := M - 1;
  end;
  // the symbols of the classes (methods from RTTI)
  for M := 0 to High(FAnalysis.Symbols) do
    if (FAnalysis.Symbols[M].RVA = ARva) and (FAnalysis.Symbols[M].Name <> '') then
    begin
      AName := FAnalysis.Symbols[M].Name;
      FLastSource := NameRtti;
      Exit(True);
    end;
  // the run time library: the first bytes of the routine against the catalogs (asked once for each address)
  for M := 0 to High(FFoundKeys) do
    if FFoundKeys[M] = ARva then
    begin
      AName := FFoundNames[M];
      FLastSource := NameCatalog;
      Exit(AName <> '');
    end;
  for M := 0 to High(FCatalogs) do
    if FCatalogs[M].Lookup(FImage, ARva, FProfiles[M], LSymbol) = smCandidate then
    begin
      // a routine between two methods of a unit that is not a library unit is code of the program: the same first bytes are a guess that was wrong in 265 of 272 such routines
      // (own programs against their MAPs; the 7 right ones are instances of generic library types). The name stays empty; the unit is told by the caller.
      LUnitOf := DelphiUnitOfAddress(FAnalysis, ARva);
      if (LUnitOf <> '') and (DelphiUnitOrigin(LUnitOf, LGroup) <> uoLibrary) then
        Break;
      AName := LSymbol;
      FLastSource := NameCatalog;
      Break;
    end;
  SetLength(FFoundKeys, Length(FFoundKeys) + 1);
  SetLength(FFoundNames, Length(FFoundNames) + 1);
  FFoundKeys[High(FFoundKeys)] := ARva;
  FFoundNames[High(FFoundNames)] := AName;
  Result := AName <> '';
end;

function TDelphiPseudoContext.RoutineAt(const AAddress: UInt64; out AInfo: TRoutineInfo): Boolean;
var
  LName: string;
  LData: TBytes;
  LSlot: UInt64;
begin
  Result := inherited RoutineAt(AAddress, AInfo);
  // the slot of an import (call dword ptr [slot])
  if ImportOfSlot(AAddress, LName) then
  begin
    AInfo.Known := True;
    AInfo.Name := LName;
    AInfo.Source := NameImport;
    if FIs64 then
      AInfo.Conv := ccWin64
    else
      AInfo.Conv := ccStdcall;
    Exit(True);
  end;
  if (AAddress < FBase) or (AAddress - FBase > $7FFFFFFF) then
    Exit(False);
  // a known routine
  if NameOfStart(Cardinal(AAddress - FBase), LName) then
  begin
    AInfo.Known := True;
    AInfo.Name := LName;
    AInfo.Source := FLastSource;
    if FIs64 and FGoAbi then
      AInfo.Conv := ccGo
    else if FIs64 then
      AInfo.Conv := ccWin64
    else if Length(FAnalysis.Types.Classes) > 0 then
      AInfo.Conv := ccRegister
    else
      AInfo.Conv := ccCdecl;
    ApplySignature(Cardinal(AAddress - FBase), AInfo);
    Exit(True);
  end;
  // the jump that Delphi puts in front of an import: jmp dword ptr [slot] (x86) or jmp qword ptr [rip + d] (x64)
  if Bytes(AAddress, 6, LData) and (LData[0] = $FF) and (LData[1] = $25) then
  begin
    if FIs64 then
      LSlot := UInt64(Int64(AAddress) + 6 + Int64(Integer(LData[2] or (LData[3] shl 8) or (LData[4] shl 16) or (LData[5] shl 24))))
    else
      LSlot := UInt64(LData[2] or (LData[3] shl 8) or (LData[4] shl 16) or (UInt64(LData[5]) shl 24));
    if ImportOfSlot(LSlot, LName) then
    begin
      AInfo.Known := True;
      AInfo.Name := LName;
      AInfo.Source := NameImport;
      if FIs64 then
        AInfo.Conv := ccWin64
      else
        AInfo.Conv := ccStdcall;
      Exit(True);
    end;
  end;
  Result := False;
end;

// The index in the RTTI report of a class of the catalog (the report is in the order of the catalog, but the index is checked), -1 if there is none
function RttiIndexOfClass(const AAnalysis: TDelphiAnalysis; const AClass: Integer): Integer;
var
  I: Integer;
begin
  if (AClass >= 0) and (AClass <= High(AAnalysis.Rtti.Classes)) and (AAnalysis.Rtti.Classes[AClass].ClassIndex = AClass) then
    Exit(AClass);
  for I := 0 to High(AAnalysis.Rtti.Classes) do
    if AAnalysis.Rtti.Classes[I].ClassIndex = AClass then
      Exit(I);
  Result := -1;
end;

// The routine is a published method of a class (the symbols of the classes): its first parameter is an instance of the class, unless the RTTI says it is a class method.
// The fields that the RTTI names (published and extended fields of the class and of its ancestors, with the size that their type gives) and the virtual methods that it
// names. 32 bit only.
function TDelphiPseudoContext.SelfInfo(const ARoutine: UInt64; out AInfo: TSelfInfo): Boolean;
var
  LRva: Cardinal;
  I, J, K, LClass, LCurrent, LRtti, LGuard: Integer;
  LField: TSelfField;
  LLayout: TDelphiLayoutItem;
begin
  AInfo := Default(TSelfInfo);
  Result := False;
  if (ARoutine < FBase) or (ARoutine - FBase > High(Cardinal)) then
    Exit;
  LRva := Cardinal(ARoutine - FBase);
  LClass := -1;
  for I := 0 to High(FAnalysis.Symbols) do
    if (FAnalysis.Symbols[I].RVA = LRva) and (FAnalysis.Symbols[I].ClassIndex >= 0) then
    begin
      LClass := FAnalysis.Symbols[I].ClassIndex;
      Break;
    end;
  if (LClass < 0) or (LClass > High(FAnalysis.Types.Classes)) then
    Exit;
  LRtti := RttiIndexOfClass(FAnalysis, LClass);
  // a class method gets the class, not an instance
  if LRtti >= 0 then
    for K := 0 to High(FAnalysis.Rtti.Classes[LRtti].Methods) do
      if (FAnalysis.Rtti.Classes[LRtti].Methods[K].CodeRVA = LRva) and FAnalysis.Rtti.Classes[LRtti].Methods[K].ClassMethod then
        Exit;
  AInfo.ClassName := FAnalysis.Types.Classes[LClass].Name;
  // the fields of the class and of its ancestors
  LCurrent := LClass;
  LGuard := 0;
  while (LCurrent >= 0) and (LCurrent <= High(FAnalysis.Types.Classes)) and (LGuard < 64) do
  begin
    J := RttiIndexOfClass(FAnalysis, LCurrent);
    if J >= 0 then
      for K := 0 to High(FAnalysis.Rtti.Classes[J].Layout) do
      begin
        LLayout := FAnalysis.Rtti.Classes[J].Layout[K];
        // only fields with a name and a size that their type tells; the size of the gap up to the next item is no size of the field
        // a published field is always a class (or interface) reference: as big as a pointer; the size of any other field is the one that its type gives
        if (LLayout.Name <> '') and (LLayout.Kind = lkPublishedField) then
        begin
          LField.Offset := LLayout.Offset;
          LField.Size := FAnalysis.PointerSize;
          LField.Name := LLayout.Name;
          SetLength(AInfo.Fields, Length(AInfo.Fields) + 1);
          AInfo.Fields[High(AInfo.Fields)] := LField;
        end
        else if (LLayout.Kind = lkExtendedField) and (LLayout.Name <> '') and ((LLayout.Natural = 1) or (LLayout.Natural = 2) or (LLayout.Natural = 4) or (LLayout.Natural = 8)) then
        begin
          LField.Offset := LLayout.Offset;
          LField.Size := LLayout.Natural;
          LField.Name := LLayout.Name;
          SetLength(AInfo.Fields, Length(AInfo.Fields) + 1);
          AInfo.Fields[High(AInfo.Fields)] := LField;
        end;
      end;
    LCurrent := FAnalysis.Types.Classes[LCurrent].ParentIndex;
    Inc(LGuard);
  end;
  // the virtual methods that the class names
  if LRtti >= 0 then
    for K := 0 to High(FAnalysis.Rtti.Classes[LRtti].Slots) do
      if FAnalysis.Rtti.Classes[LRtti].Slots[K].Name <> '' then
      begin
        SetLength(AInfo.Slots, Length(AInfo.Slots) + 1);
        AInfo.Slots[High(AInfo.Slots)].Offset := FAnalysis.Rtti.Classes[LRtti].Slots[K].Offset;
        AInfo.Slots[High(AInfo.Slots)].Name := FAnalysis.Rtti.Classes[LRtti].Slots[K].Name;
      end;
  Result := True;
end;

// A file with Delphi classes is a Delphi program (every one has TObject): its routines take the first arguments in registers. Any other file is read as C or C++: cdecl in 32
// bit (the arguments are pushed, the caller removes them), the Windows 64 bit convention in 64 bit.
function TDelphiPseudoContext.CallConvOf(const AAddress: UInt64): TCallConv;
var
  LInfo: TRoutineInfo;
begin
  if FGoAbi and FIs64 then
    Exit(ccGo);
  if (AAddress >= FBase) and (AAddress - FBase <= High(Cardinal)) then
  begin
    LInfo := Default(TRoutineInfo);
    ApplySignature(Cardinal(AAddress - FBase), LInfo);
    if LInfo.Conv <> ccUnknown then Exit(LInfo.Conv);
  end;
  if Length(FAnalysis.Types.Classes) > 0 then
    Exit(ccUnknown);
  if FIs64 then
    Result := ccWin64
  else
    Result := ccCdecl;
end;

function TDelphiPseudoContext.JumpTable(const ATable: UInt64; const ACount: Integer; out ATargets: TArray<UInt64>): Boolean;
begin
  if FIs64 then Result := JumpTableEntries(ATable, ACount, 8, 0, False, ATargets)
  else Result := JumpTableEntries(ATable, ACount, 4, 0, False, ATargets);
end;

function TDelphiPseudoContext.JumpTableEntries(const ATable: UInt64; const ACount, AEntryBytes: Integer; const ARelativeBase: UInt64; const ARelative: Boolean; out ATargets: TArray<UInt64>; const ARelativeSigned: Boolean): Boolean;
var
  LBytes: TBytes;
  I, J: Integer;
  LValue, LTarget, LDelta: UInt64;
  LRva: Cardinal;
begin
  ATargets := nil;
  Result := False;
  if (ACount < 1) or (ACount > 256) or not (AEntryBytes in [4, 8]) or (ARelative and (AEntryBytes <> 4)) then Exit;
  if not Bytes(ATable, ACount * AEntryBytes, LBytes) then Exit;
  SetLength(ATargets, ACount);
  for I := 0 to ACount - 1 do
  begin
    LValue := 0;
    for J := 0 to AEntryBytes - 1 do LValue := LValue or (UInt64(LBytes[I * AEntryBytes + J]) shl (J * 8));
    LTarget := LValue;
    if ARelative then
    begin
      if ARelativeSigned and ((LValue and $80000000) <> 0) then
      begin
        LDelta := UInt64($100000000) - LValue;
        if ARelativeBase < LDelta then begin ATargets := nil; Exit; end;
        LTarget := ARelativeBase - LDelta;
      end
      else
      begin
        if ARelativeBase > High(UInt64) - LValue then begin ATargets := nil; Exit; end;
        LTarget := ARelativeBase + LValue;
      end;
    end;
    if not FImage.VAToRVA(LTarget, LRva) or not FImage.IsCode(LRva) then begin ATargets := nil; Exit; end;
    ATargets[I] := LTarget;
  end;
  Result := True;
end;

function TDelphiPseudoContext.DataName(const AAddress: UInt64; out AName: string): Boolean;
begin
  Result := ImportOfSlot(AAddress, AName);
end;

function TextCodePoint(const AValue: Cardinal): Boolean;
begin
  Result := (AValue = 9) or (AValue = 10) or (AValue = 13) or ((AValue >= $20) and not ((AValue >= $7F) and (AValue <= $9F)) and
    (AValue <= $10FFFF) and ((AValue and $FFFF) < $FFFE) and not ((AValue >= $D800) and (AValue <= $DFFF)));
end;

function DecodeStringBytes(const AData: TBytes; const ALength, AWidth, ACodePage: Integer; out AText: string): Boolean;
const
  CP1252: array[0..31] of Word = ($20AC,0,$201A,$0192,$201E,$2026,$2020,$2021,$02C6,$2030,$0160,$2039,$0152,0,$017D,0,0,$2018,$2019,$201C,$201D,$2022,$2013,$2014,$02DC,$2122,$0161,$203A,$0153,0,$017E,$0178);
var
  I, J, N, LOut: Integer;
  LCode, LNext, LMinimum: Cardinal;
begin
  Result := False;
  AText := '';
  if (ALength < 1) or (ALength > 4096) or not (AWidth in [1, 2]) or (ALength > Length(AData) div AWidth) then Exit;
  SetLength(AText, ALength * AWidth);
  I := 0;
  LOut := 0;
  while I < ALength do
  begin
    if AWidth = 2 then
    begin
      LCode := Cardinal(AData[I * 2]) or (Cardinal(AData[I * 2 + 1]) shl 8);
      Inc(I);
      if (LCode >= $D800) and (LCode <= $DBFF) then
      begin
        if I >= ALength then begin AText := ''; Exit; end;
        LNext := Cardinal(AData[I * 2]) or (Cardinal(AData[I * 2 + 1]) shl 8);
        if (LNext < $DC00) or (LNext > $DFFF) then begin AText := ''; Exit; end;
        LCode := $10000 + (LCode - $D800) * $400 + LNext - $DC00;
        Inc(I);
      end;
    end
    else
    begin
      LCode := AData[I];
      Inc(I);
      if (ACodePage = 65001) and (LCode >= $80) then
      begin
        if (LCode >= $C2) and (LCode <= $DF) then begin N := 1; LMinimum := $80; LCode := LCode and $1F; end
        else if (LCode >= $E0) and (LCode <= $EF) then begin N := 2; LMinimum := $800; LCode := LCode and $0F; end
        else if (LCode >= $F0) and (LCode <= $F4) then begin N := 3; LMinimum := $10000; LCode := LCode and 7; end
        else begin AText := ''; Exit; end;
        if N > ALength - I then begin AText := ''; Exit; end;
        for J := 1 to N do
        begin
          LNext := AData[I];
          Inc(I);
          if (LNext and $C0) <> $80 then begin AText := ''; Exit; end;
          LCode := (LCode shl 6) or (LNext and $3F);
        end;
        if LCode < LMinimum then begin AText := ''; Exit; end;
      end
      else if LCode >= $80 then
      begin
        if (ACodePage = 1252) and (LCode < $A0) then LCode := CP1252[LCode - $80]
        else if (ACodePage <> 1252) and (ACodePage <> 28591) then begin AText := ''; Exit; end;
      end;
    end;
    if not TextCodePoint(LCode) then begin AText := ''; Exit; end;
    Inc(LOut);
    if LCode <= $FFFF then AText[LOut] := Char(LCode)
    else
    begin
      LCode := LCode - $10000;
      AText[LOut] := Char($D800 + (LCode shr 10));
      Inc(LOut);
      AText[LOut] := Char($DC00 + (LCode and $3FF));
    end;
  end;
  SetLength(AText, LOut);
  Result := True;
end;

function TDelphiPseudoContext.StringAt(const AAddress: UInt64; out AText: string): Boolean;
var
  LHead, LBody: TBytes;
  LLength, LWidth, LCodePage, I, LCount: Integer;
  LRefCount, LStoredLength: UInt64;
  LSpan: TDelphiSpan;
begin
  Result := False;
  AText := '';
  LastStringWide := False;
  if (FImage = nil) or (AAddress < FBase) or (AAddress - FBase > High(Cardinal)) then Exit;
  // Go texts have no terminating zero: only a text whose length is known is shown, the other ways would run on into the next text
  if FGoAbi then
  begin
    if FGoStrings = nil then FGoStrings := FindGoStrings(FImage);
    if FGoStrings.TryGetValue(AAddress, LLength) then Result := GoStringAt(FImage, AAddress, LLength, AText);
    // a very long text (data kept in an encoding) is named with its size and its start, so that the routine that uses it is seen
    if Result and (Length(AText) > 4096) then
      AText := '[text of ' + IntToStr(Length(AText)) + ' characters at 0x' + IntToHex(AAddress, 1) + ', starts "' + Copy(AText, 1, 32) + '"]';
    Exit;
  end;
  if (AAddress - FBase >= 12) and Bytes(AAddress - 12, 12, LHead) then
  begin
    LCodePage := Integer(ReadLE(LHead, 0, 2));
    LWidth := Integer(ReadLE(LHead, 2, 2));
    LRefCount := ReadLE(LHead, 4, 4);
    LStoredLength := ReadLE(LHead, 8, 4);
    if (LWidth in [1, 2]) and ((LWidth = 1) or (LCodePage = 1200)) and ((LRefCount = $FFFFFFFF) or ((LRefCount > 0) and (LRefCount <= $7FFFFFFF))) and
      (LStoredLength > 0) and (LStoredLength <= 4096) then
    begin
      LLength := Integer(LStoredLength);
      if not Bytes(AAddress, (LLength + 1) * LWidth, LBody) or (LBody[LLength * LWidth] <> 0) then Exit;
      if (LWidth = 2) and (LBody[LLength * 2 + 1] <> 0) then Exit;
      Result := DecodeStringBytes(LBody, LLength, LWidth, LCodePage, AText);
      LastStringWide := Result and (LWidth = 2);
      Exit;
    end;
  end;
  if (AAddress - FBase >= 8) and Bytes(AAddress - 8, 8, LHead) then
  begin
    LRefCount := ReadLE(LHead, 0, 4);
    LStoredLength := ReadLE(LHead, 4, 4);
    if ((LRefCount = $FFFFFFFF) or ((LRefCount > 0) and (LRefCount <= $7FFFFFFF))) and (LStoredLength > 0) and (LStoredLength <= 4096) then
    begin
      LLength := Integer(LStoredLength);
      if Bytes(AAddress, LLength + 1, LBody) and (LBody[LLength] = 0) and DecodeStringBytes(LBody, LLength, 1, 20127, AText) then Exit(True);
    end;
  end;
  if not FImage.Tail(Cardinal(AAddress - FBase), LSpan) then Exit;
  LCount := 1024;
  if LSpan.Size < LCount then LCount := LSpan.Size;
  if (LCount < 4) or not Bytes(AAddress, LCount, LBody) then Exit;
  I := 0;
  while (I < Length(LBody)) and (LBody[I] <> 0) and (I < 512) do Inc(I);
  if (I >= 3) and (I < Length(LBody)) and (LBody[I] = 0) and DecodeStringBytes(LBody, I, 1, 20127, AText) then Exit(True);
  I := 0;
  while (I + 1 < Length(LBody)) and ((LBody[I] <> 0) or (LBody[I + 1] <> 0)) do Inc(I, 2);
  if (I >= 6) and (I + 1 < Length(LBody)) and (LBody[I] = 0) and (LBody[I + 1] = 0) and DecodeStringBytes(LBody, I div 2, 2, 1200, AText) then
  begin
    LastStringWide := True;
    Result := True;
  end;
end;

end.
