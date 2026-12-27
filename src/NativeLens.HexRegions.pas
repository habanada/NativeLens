// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexRegions;

// The named parts of a file, for every program that shows or reports a file (the hex window with its colour map, Auto with its step `regions`, the DLL): the headers, the sections,
// the data directories and the entry point of a PE file, the overlay, the files that lie inside the file (PeCarve) and the parts with an entropy near 8 or near 0. One place for the
// rules, so that the hex window and a file written by Auto say the same. No window code here.

interface

uses
  System.SysUtils, NativeLens.PeTree;

type
  // Tone: accent, success, warning, error, info, muted (the colours of the colour map). Lane: left or right of the track. Shape: bar, line, rectangle, circle.
  TLensRegion = record
    Start: Int64;
    Length: Int64;
    Name: string;
    Hint: string;
    Kind: string;
    Tone: string;
    Lane: string;
    Shape: string;
  end;
  TLensRegions = TArray<TLensRegion>;

function MakeLensRegion(const AStart, ALength: Int64; const AName, AKind, ATone: string; const ALane: string = 'left'; const AShape: string = 'bar'; const AHint: string = ''): TLensRegion;

// the headers, the sections (tone by entropy and rights), the data directories, the entry point and the overlay; nothing for a file that is no PE file or a memory image
function PeLensRegions(const AModel: TPeModel; const AFileLength: Int64): TLensRegions;

// the files inside the file: PE, ZIP, CAB, 7-Zip, RAR, gzip, OLE, PDF, RTF, ELF (at most AMaxItems)
function EmbeddedLensRegions(const ABytes: TBytes; const AMaxItems: Integer = 200): TLensRegions;

// the parts with an entropy over 7.2 (error), over 6.5 (warning) and under 0.5 (muted); blocks of 256 bytes or more (at most about 3000 blocks)
function EntropyLensRegions(const ABytes: TBytes): TLensRegions;

// all of them for a file, with the PE model read from the bytes
function FileLensRegions(const ABytes: TBytes; const AFileName: string): TLensRegions;

// the regions as JSON: {"file":..., "length":..., "regions":[{"start":..,"length":..,"name":..,"kind":..,"tone":..,"hint":..}]}
function LensRegionsJson(const ARegions: TLensRegions; const AFileName: string; const AFileLength: Int64): string;

// the reverse: the regions of a file written by LensRegionsJson (or by Auto, step `regions`); False with a message when the text is no such JSON
function LensRegionsFromJson(const AJson: string; out ARegions: TLensRegions; out AError: string): Boolean;

implementation

uses
  System.Math, System.StrUtils, System.JSON, NativeLens.PeCarve, NativeLens.HexStats;

function MakeLensRegion(const AStart, ALength: Int64; const AName, AKind, ATone: string; const ALane, AShape, AHint: string): TLensRegion;
begin
  Result.Start := AStart;
  Result.Length := ALength;
  Result.Name := AName;
  Result.Kind := AKind;
  Result.Tone := ATone;
  Result.Lane := ALane;
  Result.Shape := AShape;
  if AHint <> '' then
    Result.Hint := AHint
  else
    Result.Hint := AName;
end;

function PeLensRegions(const AModel: TPeModel; const AFileLength: Int64): TLensRegions;
const
  DirNames: array[0..14] of string = ('Exports', 'Imports', 'Resources', 'Exceptions', 'Certificate', 'Relocations', 'Debug', 'Architecture', 'Global pointer',
    'TLS', 'Load config', 'Bound imports', 'IAT', 'Delay imports', '.NET header');
var
  I: Integer;
  LEnd, LDirOffset: Int64;
  LTone: string;

  procedure Add(const ARegion: TLensRegion);
  begin
    SetLength(Result, System.Length(Result) + 1);
    Result[High(Result)] := ARegion;
  end;

begin
  SetLength(Result, 0);
  if (AModel = nil) or not AModel.Valid or AModel.Mapped then
    Exit;
  Add(MakeLensRegion(0, AModel.SizeOfHeaders, 'Headers', 'header', 'muted'));
  // inside the headers: the DOS header with its stub, then the PE headers up to the section table
  if (AModel.PeOffset > 64) and (AModel.PeOffset < AModel.SizeOfHeaders) then
  begin
    Add(MakeLensRegion(0, AModel.PeOffset, 'DOS header', 'header', 'muted', 'right', 'rectangle'));
    Add(MakeLensRegion(AModel.PeOffset, AModel.SizeOfHeaders - AModel.PeOffset, 'PE headers', 'header', 'muted', 'right', 'rectangle'));
  end;
  LEnd := AModel.SizeOfHeaders;
  for I := 0 to High(AModel.Sections) do
  begin
    // the colours of the PE window: packed or encrypted (entropy over 7.2) red, code accent, writable yellow, the rest green
    if AModel.Sections[I].Entropy > 7.2 then
      LTone := 'error'
    else if (AModel.Sections[I].Characteristics and $20000000) <> 0 then
      LTone := 'accent'
    else if (AModel.Sections[I].Characteristics and $80000000) <> 0 then
      LTone := 'warning'
    else
      LTone := 'success';
    if AModel.Sections[I].RawSize > 0 then
      Add(MakeLensRegion(AModel.Sections[I].RawPointer, AModel.Sections[I].RawSize, AModel.Sections[I].Name, 'section', LTone, 'left', 'bar',
        Format('%s (entropy %.1f)', [AModel.Sections[I].Name, AModel.Sections[I].Entropy])));
    LEnd := Max(LEnd, Int64(AModel.Sections[I].RawPointer) + AModel.Sections[I].RawSize);
  end;
  // the data directories (their place in the file); the certificate is the one directory that holds a file offset
  for I := 0 to Min(AModel.DirCount, 16) - 1 do
    if (AModel.DirRva[I] <> 0) and (AModel.DirSize[I] <> 0) and (I <= High(DirNames)) then
    begin
      if I = 4 then
        LDirOffset := AModel.DirRva[I]
      else
        LDirOffset := AModel.RvaToOffset(AModel.DirRva[I]);
      if (LDirOffset >= 0) and (LDirOffset < AFileLength) then
        Add(MakeLensRegion(LDirOffset, Min(Int64(AModel.DirSize[I]), AFileLength - LDirOffset), DirNames[I], 'directory', 'accent', 'right', 'rectangle',
          Format('%s directory (RVA 0x%x, %d bytes)', [DirNames[I], AModel.DirRva[I], AModel.DirSize[I]])));
    end;
  if (AModel.EntryPointRva <> 0) and (AModel.EntryPointOffset >= 0) and (AModel.EntryPointOffset < AFileLength) then
    Add(MakeLensRegion(AModel.EntryPointOffset, 1, 'Entry point', 'entry', 'warning', 'right', 'line',
      Format('Entry point (RVA 0x%x, file offset 0x%x)', [AModel.EntryPointRva, AModel.EntryPointOffset])));
  if LEnd < AFileLength then
    Add(MakeLensRegion(LEnd, AFileLength - LEnd, 'Overlay', 'overlay', 'info'));
end;

function EmbeddedLensRegions(const ABytes: TBytes; const AMaxItems: Integer): TLensRegions;
var
  LItems: TArray<TCarveItem>;
  I: Integer;
  LSize: Int64;
begin
  SetLength(Result, 0);
  if System.Length(ABytes) < 512 then
    Exit;
  // the first bytes of a container are no embedded file (AStart 1)
  LItems := FindEmbedded(ABytes, 1, AMaxItems);
  SetLength(Result, System.Length(LItems));
  for I := 0 to High(LItems) do
  begin
    LSize := LItems[I].Size;
    if LSize <= 0 then
      LSize := 16;
    Result[I] := MakeLensRegion(LItems[I].Offset, LSize, CarveKindName(LItems[I].Kind), 'embedded', 'error', 'right', 'rectangle',
      Format('%s at 0x%x%s %s', [CarveKindName(LItems[I].Kind), LItems[I].Offset, IfThen(LItems[I].Truncated, ' (cut)', ''), LItems[I].Info]));
  end;
end;

function EntropyLensRegions(const ABytes: TBytes): TLensRegions;
var
  LEntropy: TArray<Double>;
  LBlock, I, LClass, LRunClass: Integer;
  LRunStart: Int64;

  function ClassOf(const AValue: Double): Integer;
  begin
    if AValue > 7.2 then
      Result := 2
    else if AValue > 6.5 then
      Result := 1
    else if AValue < 0.5 then
      Result := 3
    else
      Result := 0;
  end;

  procedure Close(const AEndBlock: Integer);
  var
    LTone, LName: string;
  begin
    if (LRunClass <= 0) or (LRunStart < 0) then
      Exit;
    case LRunClass of
      2: begin LTone := 'error'; LName := 'High entropy'; end;
      1: begin LTone := 'warning'; LName := 'Raised entropy'; end;
    else
      begin LTone := 'muted'; LName := 'Empty'; end;
    end;
    SetLength(Result, System.Length(Result) + 1);
    Result[High(Result)] := MakeLensRegion(LRunStart, Min(Int64(AEndBlock) * LBlock, Int64(System.Length(ABytes))) - LRunStart, LName, 'entropy', LTone, 'right', 'bar',
      Format('%s (blocks of %d bytes)', [LName, LBlock]));
  end;

begin
  SetLength(Result, 0);
  if System.Length(ABytes) < 512 then
    Exit;
  LBlock := 256;
  while (System.Length(ABytes) div LBlock) > 3000 do
    LBlock := LBlock * 2;
  LEntropy := BlockEntropy(ABytes, LBlock);
  LRunClass := 0;
  LRunStart := -1;
  for I := 0 to High(LEntropy) do
  begin
    LClass := ClassOf(LEntropy[I]);
    if LClass <> LRunClass then
    begin
      Close(I);
      LRunClass := LClass;
      LRunStart := Int64(I) * LBlock;
    end;
  end;
  Close(System.Length(LEntropy));
end;

function FileLensRegions(const ABytes: TBytes; const AFileName: string): TLensRegions;
var
  LModel: TPeModel;
  LParts: TLensRegions;

  procedure AddAll(const AItems: TLensRegions);
  var
    K: Integer;
  begin
    for K := 0 to High(AItems) do
    begin
      SetLength(Result, System.Length(Result) + 1);
      Result[High(Result)] := AItems[K];
    end;
  end;

begin
  SetLength(Result, 0);
  LModel := ParsePeModel(ABytes, False, AFileName);
  try
    LParts := PeLensRegions(LModel, System.Length(ABytes));
  finally
    LModel.Free;
  end;
  AddAll(LParts);
  AddAll(EmbeddedLensRegions(ABytes));
  AddAll(EntropyLensRegions(ABytes));
end;

function LensRegionsFromJson(const AJson: string; out ARegions: TLensRegions; out AError: string): Boolean;
var
  LRoot: TJSONValue;
  LList: TJSONArray;
  LItem: TJSONValue;
  LRegion: TLensRegion;
  I: Integer;

  function Text(const AObject: TJSONValue; const AName, ADefault: string): string;
  begin
    if not AObject.TryGetValue<string>(AName, Result) then
      Result := ADefault;
  end;

  function Number(const AObject: TJSONValue; const AName: string; out AValue: Int64): Boolean;
  begin
    Result := AObject.TryGetValue<Int64>(AName, AValue);
  end;

begin
  SetLength(ARegions, 0);
  AError := '';
  LRoot := nil;
  try
    LRoot := TJSONObject.ParseJSONValue(AJson);
    if (LRoot = nil) or not LRoot.TryGetValue<TJSONArray>('regions', LList) then
    begin
      // a bare list is taken too
      if LRoot is TJSONArray then
        LList := TJSONArray(LRoot)
      else
      begin
        AError := 'no "regions" list in the file';
        Exit(False);
      end;
    end;
    for I := 0 to LList.Count - 1 do
    begin
      LItem := LList.Items[I];
      LRegion := Default(TLensRegion);
      // a place with a start and a length that make sense; the others are left out (untrusted file)
      if not Number(LItem, 'start', LRegion.Start) or not Number(LItem, 'length', LRegion.Length) or (LRegion.Start < 0) or (LRegion.Length <= 0) or
        (LRegion.Length > Int64(1) shl 40) then
        Continue;
      LRegion.Name := Text(LItem, 'name', '');
      LRegion.Kind := Text(LItem, 'kind', 'region');
      LRegion.Tone := Text(LItem, 'tone', 'info');
      LRegion.Lane := Text(LItem, 'lane', 'left');
      LRegion.Shape := Text(LItem, 'shape', 'bar');
      LRegion.Hint := Text(LItem, 'hint', '');
      SetLength(ARegions, Length(ARegions) + 1);
      ARegions[High(ARegions)] := LRegion;
    end;
  finally
    LRoot.Free;
  end;
  Result := True;
end;

function LensRegionsJson(const ARegions: TLensRegions; const AFileName: string; const AFileLength: Int64): string;
var
  LRoot, LItem: TJSONObject;
  LList: TJSONArray;
  I: Integer;
begin
  LRoot := TJSONObject.Create;
  try
    LRoot.AddPair('file', ExtractFileName(AFileName));
    LRoot.AddPair('length', TJSONNumber.Create(AFileLength));
    LList := TJSONArray.Create;
    for I := 0 to High(ARegions) do
    begin
      LItem := TJSONObject.Create;
      LItem.AddPair('start', TJSONNumber.Create(ARegions[I].Start));
      LItem.AddPair('length', TJSONNumber.Create(ARegions[I].Length));
      LItem.AddPair('name', ARegions[I].Name);
      LItem.AddPair('kind', ARegions[I].Kind);
      LItem.AddPair('tone', ARegions[I].Tone);
      LItem.AddPair('lane', ARegions[I].Lane);
      LItem.AddPair('shape', ARegions[I].Shape);
      LItem.AddPair('hint', ARegions[I].Hint);
      LList.AddElement(LItem);
    end;
    LRoot.AddPair('regions', LList);
    Result := LRoot.Format(2);
  finally
    LRoot.Free;
  end;
end;

end.
