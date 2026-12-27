// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.LiveForms;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The forms and components of a running program, from a copy of its memory (NativeLens.Delphi.LiveProcess) and the analysis of the program file:
//   objects      every place in the copy that starts with the class pointer of a class of the file (NativeLens.Delphi.Snapshot), so the identity
//                of an object is its class pointer, found twice (two copies) for it to count as stable
//   name, owner  TComponent.FName and FOwner, at the offsets that the extended RTTI of TComponent gives; without them (Delphi 6/7) the layout of
//                TComponent of those versions (FOwner at +4, FName at +8 on 32 bit) is used and checked against what is read
//   parent link  an object that a published field of another object points to has that object as its owner (the form streams its components into
//                its published fields); the owner field is compared with it
//   properties   published properties whose reader is a field (Caption, Left, Top, Width, Height, Visible, Enabled ...), read at the field
//   volatile     a value that differs between the two copies is marked and not stated as a value
//   dangling     a published field of a live object that holds an address inside the copy where no object of that class starts (freed or moved),
//                and a pointer into pages that could not be read
// Nothing here writes into the process. A value is what the memory held at the time of the copy.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Classes, NativeLens.Delphi.Rtti, NativeLens.Delphi.TypeInfo,
  NativeLens.Delphi.Snapshot, NativeLens.Delphi.LiveProcess, NativeLens.Delphi;

type
  TLiveValue = record
    Name, TypeName: string;
    Text: string;              // the value as text; empty if it was not read
    Read: Boolean;
    Volatile: Boolean;         // different in the two copies
    Why: string;               // why it was not read
  end;

  TLiveObject = record
    VA: UInt64;
    ClassIndex: Integer;
    ClassName, UnitName: string;
    Name: string;
    OwnerIndex: Integer;       // in Objects, -1 if none or unknown
    OwnerFromField: Boolean;   // the owner follows from a published field of it
    OwnerFieldAgrees: Boolean; // the FOwner field names the same owner
    ParentIndex: Integer;      // FParent of controls where the layout is known, else -1
    IsForm: Boolean;
    Stable: Boolean;           // found at the same address in the second copy
    References: Integer;       // how many places in the copy hold its address (the owner's list, a published field, a global variable, a stack)
    Live: Boolean;             // References > 0: an object that nothing points to is a freed one (its memory still shows the old content) or is only held in a register
    OwnerSource: string;       // 'published field and FOwner' / 'FOwner' / 'published field' / ''
    Values: TArray<TLiveValue>;
  end;

  TLiveDangling = record
    ObjectIndex: Integer;
    FieldName: string;
    Target: UInt64;
    Reason: string;            // 'no object of that class starts there (freed or moved)' / 'on a page that could not be read'
  end;

  TLiveFormReport = record
    Objects: TArray<TLiveObject>;
    Forms: TArray<Integer>;    // indices of the live forms that have a name
    Unreferenced: Integer;     // objects of component classes that nothing points to (freed objects whose memory still has the old content)
    Dangling: TArray<TLiveDangling>;
    ObjectCandidates: Integer; // all objects of file classes found, not only components
    MissingPages: Integer;
    ScanLimited: Boolean;
    Notes: TArray<string>;
  end;

function BuildLiveForms(const Analysis: TDelphiAnalysis; const First, Second: TArray<TDelphiMemoryRegion>; const Missing: TArray<TLiveMissingRange>;
  LoadedBase: UInt64): TLiveFormReport;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

type
  TMemory = class
  private
    FRegions: TArray<TDelphiMemoryRegion>;
  public
    constructor Create(const ARegions: TArray<TDelphiMemoryRegion>);
    function Read(VA: UInt64; Count: Integer; out Value: UInt64): Boolean;
    function ReadBytes(VA: UInt64; Count: Integer; out Bytes: TBytes): Boolean;
    function Contains(VA: UInt64): Boolean;
  end;

constructor TMemory.Create(const ARegions: TArray<TDelphiMemoryRegion>);
begin
  inherited Create;
  FRegions := ARegions;
end;

function TMemory.ReadBytes(VA: UInt64; Count: Integer; out Bytes: TBytes): Boolean;
var
  Lo, Hi, Mid: Integer;
begin
  Result := False;
  Bytes := nil;
  Lo := 0;
  Hi := High(FRegions);
  while Lo <= Hi do
  begin
    Mid := (Lo + Hi) div 2;
    if VA < FRegions[Mid].VA then Hi := Mid - 1
    else if VA - FRegions[Mid].VA >= UInt64(Length(FRegions[Mid].Bytes)) then Lo := Mid + 1
    else
    begin
      if UInt64(Count) > UInt64(Length(FRegions[Mid].Bytes)) - (VA - FRegions[Mid].VA) then Exit;
      Bytes := Copy(FRegions[Mid].Bytes, Integer(VA - FRegions[Mid].VA), Count);
      Exit(True);
    end;
  end;
end;

function TMemory.Contains(VA: UInt64): Boolean;
var
  B: TBytes;
begin
  Result := ReadBytes(VA, 1, B);
end;

function TMemory.Read(VA: UInt64; Count: Integer; out Value: UInt64): Boolean;
var
  B: TBytes;
begin
  Value := 0;
  Result := ReadBytes(VA, Count, B);
  if Result then Value := ReadLE(B, 0, Count);
end;

function BuildLiveForms(const Analysis: TDelphiAnalysis; const First, Second: TArray<TDelphiMemoryRegion>; const Missing: TArray<TLiveMissingRange>;
  LoadedBase: UInt64): TLiveFormReport;
var
  Snap: TDelphiSnapshot;
  Mem1, Mem2: TMemory;
  Width: Integer;
  Unicode: Boolean;
  ByVA, AllByVA: TDictionary<UInt64, Integer>;
  CompIdx, ControlIdx, FormIdx, WinIdx, I, J, K, P, Idx: Integer;
  OwnerOff, NameOff, ParentOff, TextOff: Integer;
  Items: TList<TLiveObject>;
  SnapToItem: TArray<Integer>;
  Obj: TLiveObject;
  Notes: TList<string>;
  Dangling: TList<TLiveDangling>;
  D: TLiveDangling;
  V: UInt64;
  Name1, Name2: string;
  Seen, TextWide: Boolean;

  function ClassNamed(const N: string): Integer;
  var
    C: Integer;
  begin
    Result := -1;
    for C := 0 to High(Analysis.Types.Classes) do
      if Analysis.Types.Classes[C].Name = N then Result := C;
  end;

  function Descends(Cls, Root: Integer): Boolean;
  var
    N: Integer;
  begin
    Result := False;
    N := 0;
    while (Cls >= 0) and (N < 128) do
    begin
      if Cls = Root then Exit(True);
      Cls := Analysis.Types.Classes[Cls].ParentIndex;
      Inc(N);
    end;
  end;

  // the offset of a field by name in the layout of a class (own items only)
  function LayoutOffset(Cls: Integer; const FieldName: string): Integer;
  var
    L: Integer;
  begin
    Result := -1;
    if (Cls < 0) or (Cls > High(Analysis.Rtti.Classes)) then Exit;
    for L := 0 to High(Analysis.Rtti.Classes[Cls].Layout) do
      if (Analysis.Rtti.Classes[Cls].Layout[L].Kind in [lkExtendedField, lkPublishedField]) and SameDelphiName(Analysis.Rtti.Classes[Cls].Layout[L].Name, FieldName) then
        Exit(Integer(Analysis.Rtti.Classes[Cls].Layout[L].Offset));
  end;

  // a string at the address in a pointer: Delphi strings keep their length in front of the characters
  function ReadStringAt(Mem: TMemory; Pointer_: UInt64; Wide: Boolean; out Text: string): Boolean;
  var
    Len: UInt64;
    B: TBytes;
    N: Integer;
  begin
    Text := '';
    if Pointer_ = 0 then Exit(True);
    if not Mem.Read(Pointer_ - 4, 4, Len) or (Len > 4096) then Exit(False);
    if Len = 0 then Exit(True);
    if Wide then
    begin
      if not Mem.ReadBytes(Pointer_, Integer(Len) * 2, B) then Exit(False);
      SetLength(Text, Integer(Len));
      for N := 0 to Integer(Len) - 1 do Text[N + 1] := Char(Word(B[2 * N]) or (Word(B[2 * N + 1]) shl 8));
    end
    else
    begin
      if not Mem.ReadBytes(Pointer_, Integer(Len), B) then Exit(False);
      Text := ByteText(B, TDelphiSpan.At(0, Length(B)));
    end;
    Result := True;
  end;

  // a zero terminated string (PWideChar / PAnsiChar): TControl keeps its text so
  function ReadZ(Mem: TMemory; Pointer_: UInt64; Wide: Boolean; out Text: string): Boolean;
  var
    N: Integer;
    B: TBytes;
  begin
    Text := '';
    if Pointer_ = 0 then Exit(True);
    for N := 0 to 511 do
    begin
      if Wide then
      begin
        if not Mem.ReadBytes(Pointer_ + UInt64(N) * 2, 2, B) then Exit(N > 0);
        if (B[0] = 0) and (B[1] = 0) then Exit(True);
        Text := Text + Char(Word(B[0]) or (Word(B[1]) shl 8));
      end
      else
      begin
        if not Mem.ReadBytes(Pointer_ + UInt64(N), 1, B) then Exit(N > 0);
        if B[0] = 0 then Exit(True);
        Text := Text + Char(B[0]);
      end;
    end;
    Result := True;
  end;

  function LooksLikeName(const S: string): Boolean;
  var
    N: Integer;
  begin
    Result := S <> '';
    for N := 1 to Length(S) do
      if not (S[N] in ['A'..'Z', 'a'..'z', '0'..'9', '_']) then Exit(False);
  end;

  function ObjectName(Mem: TMemory; ObjVA: UInt64): string;
  var
    P_: UInt64;
  begin
    Result := '';
    if (NameOff >= 0) and Mem.Read(ObjVA + UInt64(NameOff), Width, P_) then
      if not ReadStringAt(Mem, P_, Unicode, Result) then Result := '';
  end;

  function PropertyValue(Mem: TMemory; ObjVA: UInt64; InstanceSize: Cardinal; const Prop: TDelphiProperty; out Text: string; out Why: string): Boolean;
  var
    Offset: Cardinal;
    TIdx, Size, N: Integer;
    T: TDelphiType;
    Raw: UInt64;
    S: string;
    Signed: Int64;
    Target: Integer;
  begin
    Result := False;
    Text := '';
    Why := '';
    if not TryDelphiPropertyField(Prop, Width, InstanceSize, Offset) then
    begin
      Why := 'the reader is a method, not a field';
      Exit;
    end;
    TIdx := FindDelphiType(Analysis.Rtti.Types, Prop.TypeInfoVA);
    if TIdx < 0 then
    begin
      Why := 'type not decoded';
      Exit;
    end;
    T := Analysis.Rtti.Types.Types[TIdx];
    case T.Kind of
      tkInteger, tkChar, tkWChar, tkEnumeration:
        begin
          case T.OrdType of
            0, 1: Size := 1;
            2, 3: Size := 2;
          else
            Size := 4;
          end;
          if not Mem.Read(ObjVA + Offset, Size, Raw) then
          begin
            Why := 'memory not read';
            Exit;
          end;
          case T.OrdType of
            0: Signed := ShortInt(Raw);
            2: Signed := SmallInt(Raw);
            4: Signed := Integer(Raw);
          else
            Signed := Int64(Raw);
          end;
          if (T.Kind = tkEnumeration) and (Signed >= 0) and (Signed < Length(T.EnumNames)) then Text := T.EnumNames[Signed]
          else Text := IntToStr(Signed);
        end;
      tkInt64:
        begin
          if not Mem.Read(ObjVA + Offset, 8, Raw) then
          begin
            Why := 'memory not read';
            Exit;
          end;
          Text := IntToStr(Int64(Raw));
        end;
      tkLString, tkUString, tkWString:
        begin
          if not Mem.Read(ObjVA + Offset, Width, Raw) then
          begin
            Why := 'memory not read';
            Exit;
          end;
          if not ReadStringAt(Mem, Raw, T.Kind <> tkLString, S) then
          begin
            Why := 'string memory not read';
            Exit;
          end;
          Text := S;
        end;
      tkClass:
        begin
          if not Mem.Read(ObjVA + Offset, Width, Raw) then
          begin
            Why := 'memory not read';
            Exit;
          end;
          if Raw = 0 then Text := 'nil'
          else if ByVA.TryGetValue(Raw, Target) then Text := '-> ' + Items[Target].ClassName + ' ' + Items[Target].Name
          else if AllByVA.TryGetValue(Raw, Target) then Text := '-> ' + Analysis.Types.Classes[Snap.Objects[Target].ClassIndex].Name
          else Text := '-> 0x' + IntToHex(Raw, 1) + ' (no object found there)';
        end;
    else
      Why := 'type kind ' + T.KindName + ' is not read';
      Exit;
    end;
    Result := True;
  end;

begin
  Result := Default(TLiveFormReport);
  Width := Analysis.PointerSize;
  Notes := TList<string>.Create;
  Items := TList<TLiveObject>.Create;
  Dangling := TList<TLiveDangling>.Create;
  ByVA := TDictionary<UInt64, Integer>.Create;
  AllByVA := TDictionary<UInt64, Integer>.Create;
  Mem1 := TMemory.Create(First);
  Mem2 := TMemory.Create(Second);
  try
    Unicode := False;
    for I := 0 to High(Analysis.Rtti.Types.Types) do
      if Analysis.Rtti.Types.Types[I].Kind = tkUString then Unicode := True;
    Snap := AnalyzeDelphiSnapshot(First, Analysis.Types, Analysis.ImageBase, LoadedBase, Width, UInt64(2) * 1024 * 1024 * 1024, 2000000, 20000000);
    Result.ObjectCandidates := Length(Snap.Objects);
    Result.ScanLimited := Snap.ScanLimited or Snap.LinkLimited;
    for I := 0 to High(Missing) do Inc(Result.MissingPages, Integer(Missing[I].Size div 4096));
    CompIdx := ClassNamed('TComponent');
    ControlIdx := ClassNamed('TControl');
    FormIdx := ClassNamed('TCustomForm');
    WinIdx := ClassNamed('TWinControl');
    if CompIdx < 0 then
    begin
      Notes.Add('TComponent is not in the program: no component can be named');
      Result.Notes := Notes.ToArray;
      Exit;
    end;
    // the offsets of the fields in TComponent
    OwnerOff := LayoutOffset(CompIdx, 'FOwner');
    NameOff := LayoutOffset(CompIdx, 'FName');
    if (OwnerOff < 0) or (NameOff < 0) then
    begin
      // Delphi 6/7 layout of TComponent on 32 bit: FOwner +4, FName +8 (checked below)
      if Width = 4 then
      begin
        OwnerOff := 4;
        NameOff := 8;
        Notes.Add('Offsets of FOwner and FName from the layout of TComponent in Delphi 6/7 (no extended RTTI): checked against the names read');
      end
      else Notes.Add('Offsets of FOwner and FName are unknown');
    end;
    ParentOff := -1;
    TextOff := -1;
    if ControlIdx >= 0 then TextOff := LayoutOffset(ControlIdx, 'FText');
    TextWide := Unicode;
    if (ControlIdx >= 0) and (ControlIdx <= High(Analysis.Rtti.Classes)) then
      for I := 0 to High(Analysis.Rtti.Classes[ControlIdx].Layout) do
        if SameDelphiName(Analysis.Rtti.Classes[ControlIdx].Layout[I].Name, 'FText') then TextWide := Pos('Wide', Analysis.Rtti.Classes[ControlIdx].Layout[I].TypeName) > 0;
    if ControlIdx >= 0 then ParentOff := LayoutOffset(ControlIdx, 'FParent');
    SetLength(SnapToItem, Length(Snap.Objects));
    for I := 0 to High(Snap.Objects) do AllByVA.AddOrSetValue(Snap.Objects[I].VA, I);
    // 1. the objects of components
    for I := 0 to High(Snap.Objects) do
    begin
      SnapToItem[I] := -1;
      if not Descends(Snap.Objects[I].ClassIndex, CompIdx) then Continue;
      Obj := Default(TLiveObject);
      Obj.VA := Snap.Objects[I].VA;
      Obj.ClassIndex := Snap.Objects[I].ClassIndex;
      Obj.ClassName := Analysis.Types.Classes[Obj.ClassIndex].Name;
      Obj.UnitName := Analysis.Types.Classes[Obj.ClassIndex].UnitName;
      Obj.OwnerIndex := -1;
      Obj.ParentIndex := -1;
      Obj.IsForm := (FormIdx >= 0) and Descends(Obj.ClassIndex, FormIdx);
      SnapToItem[I] := Items.Count;
      ByVA.Add(Obj.VA, Items.Count);
      Items.Add(Obj);
    end;
    // references: every aligned word of the copy that equals the address of an object
    for I := 0 to High(First) do
    begin
      P := (Width - Integer(First[I].VA mod UInt64(Width))) mod Width;
      while P <= Length(First[I].Bytes) - Width do
      begin
        V := ReadLE(First[I].Bytes, P, Width);
        if (V <> 0) and ByVA.TryGetValue(V, Idx) and (First[I].VA + UInt64(P) <> V) then
        begin
          Obj := Items[Idx];
          Inc(Obj.References);
          Items[Idx] := Obj;
        end;
        Inc(P, Width);
      end;
    end;
    for I := 0 to Items.Count - 1 do
    begin
      Obj := Items[I];
      Obj.Live := Obj.References > 0;
      if not Obj.Live then Inc(Result.Unreferenced);
      Items[I] := Obj;
    end;
    // 2. names (stable when both copies give the same), owners
    for I := 0 to Items.Count - 1 do
    begin
      Obj := Items[I];
      Name1 := ObjectName(Mem1, Obj.VA);
      Name2 := ObjectName(Mem2, Obj.VA);
      Obj.Stable := Mem2.Contains(Obj.VA) and (Name1 = Name2);
      if LooksLikeName(Name1) then Obj.Name := Name1;
      Items[I] := Obj;
    end;
    // owner from the published fields (the Links of the snapshot: the object whose field points to the target owns it)
    for K := 0 to High(Snap.Links) do
    begin
      I := SnapToItem[Snap.Links[K].SourceIndex];
      J := SnapToItem[Snap.Links[K].TargetIndex];
      if (I < 0) or (J < 0) or (I = J) then Continue;
      Obj := Items[J];
      if (Obj.OwnerIndex < 0) and Items[I].Live then
      begin
        Obj.OwnerIndex := I;
        Obj.OwnerFromField := True;
        Items[J] := Obj;
      end;
    end;
    // the owner field: where it agrees with what the fields say, both are confirmed; where it names an object that is known and no field did, it is used
    for I := 0 to Items.Count - 1 do
    begin
      Obj := Items[I];
      if Obj.OwnerFromField then Obj.OwnerSource := 'published field';
      if (OwnerOff >= 0) and Mem1.Read(Obj.VA + UInt64(OwnerOff), Width, V) then
      begin
        if V = 0 then
          Obj.OwnerFieldAgrees := Obj.OwnerIndex < 0
        else if ByVA.TryGetValue(V, Idx) then
        begin
          Obj.OwnerFieldAgrees := Obj.OwnerFromField and (Idx = Obj.OwnerIndex);
          if Obj.OwnerIndex < 0 then
          begin
            Obj.OwnerIndex := Idx;
            Obj.OwnerSource := 'FOwner';
          end
          else if Obj.OwnerFieldAgrees then Obj.OwnerSource := 'published field and FOwner';
        end;
      end;
      if (ParentOff >= 0) and Descends(Obj.ClassIndex, ControlIdx) and Mem1.Read(Obj.VA + UInt64(ParentOff), Width, V) and ByVA.TryGetValue(V, Idx) then
        Obj.ParentIndex := Idx;
      Items[I] := Obj;
    end;
    // 3. properties with a field as reader, through the class chain; read in both copies, a value that differs is volatile
    for I := 0 to Items.Count - 1 do
    begin
      Obj := Items[I];
      K := Obj.ClassIndex;
      P := 0;
      while (K >= 0) and (P < 128) do
      begin
        for J := 0 to High(Analysis.Types.Classes[K].Properties) do
        begin
          if Length(Obj.Values) > 200 then Break;
          Seen := False;
          for Idx := 0 to High(Obj.Values) do
            if SameDelphiName(Obj.Values[Idx].Name, Analysis.Types.Classes[K].Properties[J].Name) then Seen := True;
          if Seen then Continue;
          SetLength(Obj.Values, Length(Obj.Values) + 1);
          with Obj.Values[High(Obj.Values)] do
          begin
            Name := Analysis.Types.Classes[K].Properties[J].Name;
            Idx := FindDelphiType(Analysis.Rtti.Types, Analysis.Types.Classes[K].Properties[J].TypeInfoVA);
            if Idx >= 0 then TypeName := Analysis.Rtti.Types.Types[Idx].Name;
            Read := PropertyValue(Mem1, Obj.VA, Analysis.Types.Classes[Obj.ClassIndex].InstanceSize, Analysis.Types.Classes[K].Properties[J], Text, Why);
            if Read and Mem2.Contains(Obj.VA) then
            begin
              if PropertyValue(Mem2, Obj.VA, Analysis.Types.Classes[Obj.ClassIndex].InstanceSize, Analysis.Types.Classes[K].Properties[J], Name2, Name1) and (Name2 <> Text) then
              begin
                Volatile := True;
                Read := False;
                Why := 'the value differs between the two copies (' + Text + ' / ' + Name2 + ')';
                Text := '';
              end;
            end;
          end;
        end;
        K := Analysis.Types.Classes[K].ParentIndex;
        Inc(P);
      end;
      // the caption of a control: TControl.FText (the reader of Caption is a method, so it is read at the field behind it)
      if (TextOff >= 0) and Descends(Obj.ClassIndex, ControlIdx) then
      begin
        SetLength(Obj.Values, Length(Obj.Values) + 1);
        with Obj.Values[High(Obj.Values)] do
        begin
          Name := 'Caption';
          TypeName := 'TCaption (field FText)';
          if Mem1.Read(Obj.VA + UInt64(TextOff), Width, V) and ReadZ(Mem1, V, TextWide, Text) then
          begin
            Read := True;
            if Mem2.Contains(Obj.VA) and Mem2.Read(Obj.VA + UInt64(TextOff), Width, V) and ReadZ(Mem2, V, TextWide, Name2) and (Name2 <> Text) then
            begin
              Read := False;
              Volatile := True;
              Why := 'the value differs between the two copies';
              Text := '';
            end;
          end
          else Why := 'memory not read';
          // a control with a window keeps its text in the window, not in FText
          if Read and (Text = '') and (WinIdx >= 0) and Descends(Obj.ClassIndex, WinIdx) then
          begin
            Read := False;
            Why := 'the text of a control with a window is held by the window';
          end;
        end;
      end;
      Items[I] := Obj;
    end;
    // 4. dangling published fields: the address lies in the copy, no object of the program's classes starts there
    for I := 0 to Items.Count - 1 do
    begin
      K := Items[I].ClassIndex;
      P := 0;
      while (K >= 0) and (P < 128) do
      begin
        for J := 0 to High(Analysis.Types.Classes[K].Fields) do
          if (Analysis.Types.Classes[K].Fields[J].TypeClassVA <> 0) and
             Mem1.Read(Items[I].VA + Analysis.Types.Classes[K].Fields[J].InstanceOffset, Width, V) and (V <> 0) and not AllByVA.ContainsKey(V) then
          begin
            D := Default(TLiveDangling);
            D.ObjectIndex := I;
            D.FieldName := Analysis.Types.Classes[K].Fields[J].Name;
            D.Target := V;
            if Mem1.Contains(V) then D.Reason := 'no object of the program''s classes starts there (freed or moved)'
            else
            begin
              D.Reason := '';
              for Idx := 0 to High(Missing) do
                if (V >= Missing[Idx].VA) and (V < Missing[Idx].VA + Missing[Idx].Size) then D.Reason := 'on a page that could not be read';
            end;
            if D.Reason <> '' then Dangling.Add(D);
          end;
        K := Analysis.Types.Classes[K].ParentIndex;
        Inc(P);
      end;
    end;
    Result.Objects := Items.ToArray;
    for I := 0 to High(Result.Objects) do
      if Result.Objects[I].IsForm and Result.Objects[I].Live and (Result.Objects[I].Name <> '') then
      begin
        SetLength(Result.Forms, Length(Result.Forms) + 1);
        Result.Forms[High(Result.Forms)] := I;
      end;
    Result.Notes := Notes.ToArray;
    Result.Dangling := Dangling.ToArray;
  finally
    Mem2.Free;
    Mem1.Free;
    AllByVA.Free;
    ByVA.Free;
    Dangling.Free;
    Items.Free;
    Notes.Free;
  end;
end;

end.
