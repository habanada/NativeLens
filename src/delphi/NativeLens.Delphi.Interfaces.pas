// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Interfaces;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The interface tables of the classes (vmtIntfTable): per class the interfaces it implements, with the GUID (and a name if the GUID is a known one),
// the interface's vtable, the offset of the interface pointer in the instance and the getter for interfaces implemented by delegation (implements).
// Layout (verified on Delphi 12 builds, 32 and 64 bit): EntryCount in one pointer-sized slot, then per entry GUID (16), VTable pointer, IOffset (pointer-sized slot),
// ImplGetter (pointer-sized slot): 28 bytes on 32 bit, 40 on 64 bit. An all-zero GUID is legal (anonymous methods). An entry is plausible if its GUID is not null, its vtable lies in the image
// and its offset lies inside the instance.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi.Resources,
  NativeLens.Delphi.Classes;

type
  TDelphiInterfaceEntry = record
    Guid: string;               // {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}, empty if the entry has no GUID
    KnownName: string;          // empty if the GUID is not in the list of known interfaces
    GuidSource: TDelphiSpan;    // the 16 bytes in the file
    VTableVA: UInt64;
    VTableRVA: Cardinal;
    Slots: TArray<UInt64>;      // vtable entries that point into code (from the start, at most MaxVTableSlots)
    InstanceOffset: Cardinal;   // IOffset
    ImplGetter: Cardinal;       // 0 = no delegation
  end;

  TDelphiInterfaceTable = record
    ClassIndex: Integer;        // index in TDelphiClassCatalog.Classes
    ClassName, UnitName: string;
    TableVA: UInt64;
    TableSource: TDelphiSpan;
    Entries: TArray<TDelphiInterfaceEntry>;
  end;

  TDelphiInterfaceReport = record
    Tables: TArray<TDelphiInterfaceTable>;
    Issues: TArray<TDelphiIssue>;
  end;

const
  MaxVTableSlots = 64;
  MaxInterfaceEntries = 128;

function ReadDelphiInterfaces(Image: TDelphiImage; const Catalog: TDelphiClassCatalog): TDelphiInterfaceReport;
// the name of a known COM/shell interface GUID (compared case-insensitively, with or without braces), empty if it is not known
function KnownInterfaceName(const Guid: string): string;
function InterfaceSummaryText(const Table: TDelphiInterfaceTable): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  KnownCount = 56;
  Known: array[0..KnownCount - 1, 0..1] of string = (
    ('00000000-0000-0000-C000-000000000046', 'IUnknown'),
    ('00000001-0000-0000-C000-000000000046', 'IClassFactory'),
    ('00000002-0000-0000-C000-000000000046', 'IMalloc'),
    ('00000003-0000-0000-C000-000000000046', 'IMarshal'),
    ('0000000B-0000-0000-C000-000000000046', 'IStorage'),
    ('0000000C-0000-0000-C000-000000000046', 'IStream'),
    ('0000000E-0000-0000-C000-000000000046', 'IBindCtx'),
    ('0000000F-0000-0000-C000-000000000046', 'IMoniker'),
    ('00000100-0000-0000-C000-000000000046', 'IEnumUnknown'),
    ('00000101-0000-0000-C000-000000000046', 'IEnumString'),
    ('00000109-0000-0000-C000-000000000046', 'IPersistStream'),
    ('0000010B-0000-0000-C000-000000000046', 'IPersistFile'),
    ('0000010C-0000-0000-C000-000000000046', 'IPersist'),
    ('0000010E-0000-0000-C000-000000000046', 'IDataObject'),
    ('00000112-0000-0000-C000-000000000046', 'IOleObject'),
    ('00000113-0000-0000-C000-000000000046', 'IOleInPlaceObject'),
    ('00000114-0000-0000-C000-000000000046', 'IOleWindow'),
    ('00000115-0000-0000-C000-000000000046', 'IOleInPlaceUIWindow'),
    ('00000116-0000-0000-C000-000000000046', 'IOleInPlaceFrame'),
    ('00000118-0000-0000-C000-000000000046', 'IOleClientSite'),
    ('00000119-0000-0000-C000-000000000046', 'IOleInPlaceSite'),
    ('00000121-0000-0000-C000-000000000046', 'IDropSource'),
    ('00000122-0000-0000-C000-000000000046', 'IDropTarget'),
    ('00020400-0000-0000-C000-000000000046', 'IDispatch'),
    ('00020401-0000-0000-C000-000000000046', 'ITypeInfo'),
    ('00020402-0000-0000-C000-000000000046', 'ITypeLib'),
    ('00020404-0000-0000-C000-000000000046', 'IEnumVARIANT'),
    ('0002DF05-0000-0000-C000-000000000046', 'IWebBrowserApp'),
    ('000214E4-0000-0000-C000-000000000046', 'IContextMenu'),
    ('000214E6-0000-0000-C000-000000000046', 'IShellFolder'),
    ('000214E8-0000-0000-C000-000000000046', 'IShellExtInit'),
    ('000214EA-0000-0000-C000-000000000046', 'IPersistFolder'),
    ('000214EE-0000-0000-C000-000000000046', 'IShellLinkA'),
    ('000214F9-0000-0000-C000-000000000046', 'IShellLinkW'),
    ('0C733A30-2A1C-11CE-ADE5-00AA0044773D', 'ISequentialStream'),
    ('1CF2B120-547D-101B-8E65-08002B2BD119', 'IErrorInfo'),
    ('2FABA4C7-4DA9-4013-9697-20CC3FD40F85', 'ITaskService'),
    ('332C4425-26CB-11D0-B483-00C04FD90119', 'IHTMLDocument2'),
    ('34A715A0-6587-11D0-924A-0020AFC7AC4D', 'DWebBrowserEvents2'),
    ('5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C', 'IBackgroundCopyManager'),
    ('6D5140C1-7436-11CE-8034-00AA006009FA', 'IServiceProvider'),
    ('79EAC9EE-BAF9-11CE-8C82-00AA004BA90B', 'IInternetSecurityManager'),
    ('7BF80980-BF32-101A-8BBB-00AA00300CAB', 'IPicture'),
    ('9556DC99-828C-11CF-A37E-00AA003240C7', 'IWbemServices'),
    ('98325047-C671-4174-8D81-DEFCD3F03186', 'INetFwPolicy2'),
    ('B196B283-BAB4-101A-B69C-00AA00341D07', 'IProvideClassInfo'),
    ('B196B284-BAB4-101A-B69C-00AA00341D07', 'IConnectionPointContainer'),
    ('B196B286-BAB4-101A-B69C-00AA00341D07', 'IConnectionPoint'),
    ('B196B288-BAB4-101A-B69C-00AA00341D07', 'IOleControl'),
    ('B196B289-BAB4-101A-B69C-00AA00341D07', 'IOleControlSite'),
    ('BB1A2AE1-A4F9-11CF-8F20-00805F2CD064', 'IActiveScript'),
    ('BB1A2AE2-A4F9-11CF-8F20-00805F2CD064', 'IActiveScriptParse'),
    ('BD3F23C0-D43E-11CF-893B-00AA00BDCE1A', 'IDocHostUIHandler'),
    ('D30C1661-CDAF-11D0-8A3E-00C04FC9E26E', 'IWebBrowser2'),
    ('DC12A687-737F-11CF-884D-00AA004B2E24', 'IWbemLocator'),
    ('DF0B3D60-548F-101B-8E65-08002B2BD119', 'ISupportErrorInfo'));

function KnownInterfaceName(const Guid: string): string;
var
  G: string;
  I: Integer;
begin
  Result := '';
  G := UpperCase(Guid);
  if (G <> '') and (G[1] = '{') then G := Copy(G, 2, Length(G) - 2);
  for I := 0 to KnownCount - 1 do
    if Known[I, 0] = G then Exit(Known[I, 1]);
  // two more, listed apart because their text is long
  if G = 'EAB22AC1-30C1-11CF-A7EB-0000C05BAE0B' then Exit('IWebBrowser');
  if G = 'EAB22AC2-30C1-11CF-A7EB-0000C05BAE0B' then Exit('DWebBrowserEvents');
  if G = 'FC4801A3-2BA9-11CF-A229-00AA003D7352' then Exit('IObjectWithSite');
end;

function GuidText(const Bytes: TBytes; Offset: NativeInt): string;
var
  I: Integer;
begin
  Result := '{' + IntToHex(ReadLE(Bytes, Offset, 4), 8) + '-' + IntToHex(ReadLE(Bytes, Offset + 4, 2), 4) + '-' + IntToHex(ReadLE(Bytes, Offset + 6, 2), 4) + '-';
  for I := 8 to 9 do Result := Result + IntToHex(Bytes[Offset + I], 2);
  Result := Result + '-';
  for I := 10 to 15 do Result := Result + IntToHex(Bytes[Offset + I], 2);
  Result := Result + '}';
end;

function ReadDelphiInterfaces(Image: TDelphiImage; const Catalog: TDelphiClassCatalog): TDelphiInterfaceReport;
var
  Bytes: TBytes;
  Width, EntrySize: Integer;
  FailWhy: string;
  Tables: TList<TDelphiInterfaceTable>;
  Issues: TList<TDelphiIssue>;
  I: Integer;

  procedure Issue(Kind: TDelphiIssueKind; Offset: NativeInt; const Context, Detail: string);
  var
    V: TDelphiIssue;
  begin
    if Issues.Count >= 64 then Exit;
    V.Kind := Kind;
    V.Offset := Offset;
    V.Context := Context;
    V.Detail := Detail;
    Issues.Add(V);
  end;

  // file offset of a VA and the bytes that remain behind it in the section
  function Locate(VA: UInt64; out Offset: NativeInt; out Room: NativeInt): Boolean;
  var
    R: Cardinal;
    Range: TDelphiSpan;
  begin
    Result := (VA <> 0) and Image.VAToRVA(VA, R) and Image.Tail(R, Range);
    if Result then
    begin
      Offset := Range.Offset;
      Room := Range.Size;
    end;
  end;

  function TryLayout(const C: TDelphiClass; Offset, Room: NativeInt; Start, Count: Integer; var Entries: TArray<TDelphiInterfaceEntry>): Boolean;
  var
    K, S: Integer;
    At, VOff, VRoom: NativeInt;
    E: TDelphiInterfaceEntry;
    Zero: Boolean;
    Slot: UInt64;
    CodeRVA, R: Cardinal;
  begin
    Result := False;
    FailWhy := 'table exceeds the section';
    if Start + Count * EntrySize > Room then Exit;
    SetLength(Entries, Count);
    for K := 0 to Count - 1 do
    begin
      At := Offset + Start + K * EntrySize;
      E := Default(TDelphiInterfaceEntry);
      Zero := True;
      for S := 0 to 15 do
        if Bytes[At + S] <> 0 then Zero := False;
      E.GuidSource := TDelphiSpan.At(At, 16);
      // no GUID (all zero) is legal: anonymous methods (reference to) and interfaces declared without a GUID
      if Zero then E.Guid := '' else E.Guid := GuidText(Bytes, At);
      E.KnownName := KnownInterfaceName(E.Guid);
      E.VTableVA := ReadLE(Bytes, At + 16, Width);
      E.InstanceOffset := Cardinal(ReadLE(Bytes, At + 16 + Width, 4));
      E.ImplGetter := Cardinal(ReadLE(Bytes, At + 16 + 2 * Width, 4));
      if not Image.VAToRVA(E.VTableVA, E.VTableRVA) then begin FailWhy := 'vtable VA ' + IntToHex(E.VTableVA, 8) + ' outside the image'; Exit; end;
      if (C.InstanceSize > 0) and (E.InstanceOffset > C.InstanceSize) then begin FailWhy := 'IOffset ' + IntToStr(E.InstanceOffset) + ' > instance size ' + IntToStr(C.InstanceSize); Exit; end;
      if Locate(E.VTableVA, VOff, VRoom) then
      begin
        S := 0;
        while (S < MaxVTableSlots) and ((S + 1) * Width <= VRoom) do
        begin
          Slot := ReadLE(Bytes, VOff + S * Width, Width);
          if (Slot = 0) or not Image.VAToRVA(Slot, CodeRVA) or not Image.IsCode(CodeRVA) then Break;
          SetLength(E.Slots, Length(E.Slots) + 1);
          E.Slots[High(E.Slots)] := Slot;
          Inc(S);
        end;
      end;
      Entries[K] := E;
    end;
    R := 0;
    Result := R = 0;
  end;

  procedure ReadTable(Index: Integer);
  var
    C: TDelphiClass;
    Offset, Room: NativeInt;
    Count: Cardinal;
    T: TDelphiInterfaceTable;
    Entries: TArray<TDelphiInterfaceEntry>;
    Ok: Boolean;
  begin
    C := Catalog.Classes[Index];
    if C.InterfaceVA = 0 then Exit;
    if not Locate(C.InterfaceVA, Offset, Room) or (Room < Width + EntrySize) then
    begin
      Issue(diMalformed, 0, C.Name, 'Interface table pointer does not lead into the file');
      Exit;
    end;
    Count := Cardinal(ReadLE(Bytes, Offset, 4));
    if (Count = 0) or (Count > MaxInterfaceEntries) then
    begin
      Issue(diMalformed, Offset, C.Name, 'Interface table with an implausible entry count ' + IntToStr(Count));
      Exit;
    end;
    Ok := TryLayout(C, Offset, Room, Width, Count, Entries);
    if not Ok then
    begin
      Issue(diMalformed, Offset, C.Name, 'No entry layout makes all ' + IntToStr(Count) + ' interface entries plausible (' + FailWhy + ')');
      Exit;
    end;
    T := Default(TDelphiInterfaceTable);
    T.ClassIndex := Index;
    T.ClassName := C.Name;
    T.UnitName := C.UnitName;
    T.TableVA := C.InterfaceVA;
    T.TableSource := TDelphiSpan.At(Offset, Width + NativeInt(Count) * EntrySize);
    T.Entries := Entries;
    Tables.Add(T);
  end;

begin
  Result := Default(TDelphiInterfaceReport);
  Bytes := Image.Bytes;
  Width := Image.Width;
  EntrySize := 16 + 3 * Width;
  Tables := TList<TDelphiInterfaceTable>.Create;
  Issues := TList<TDelphiIssue>.Create;
  try
    for I := 0 to High(Catalog.Classes) do
      ReadTable(I);
    Result.Tables := Tables.ToArray;
    Result.Issues := Issues.ToArray;
  finally
    Issues.Free;
    Tables.Free;
  end;
end;

function InterfaceSummaryText(const Table: TDelphiInterfaceTable): string;
var
  I: Integer;
  Name: string;
begin
  Result := Table.ClassName + ':';
  for I := 0 to High(Table.Entries) do
  begin
    Name := Table.Entries[I].KnownName;
    if Name = '' then Name := Table.Entries[I].Guid;
    if Name = '' then Name := '(no GUID)';
    Result := Result + ' ' + Name;
  end;
end;

end.
