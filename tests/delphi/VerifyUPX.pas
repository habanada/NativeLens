// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program VerifyUPX;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
uses SysUtils, Classes, NativeLens.Delphi, NativeLens.Delphi.Image, NativeLens.Delphi.Binary,
  NativeLens.Delphi.Packers, NativeLens.Delphi.Unpack;

function Load(const Path: string): TBytes;
var S: TFileStream;
begin
  S := TFileStream.Create(Path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, S.Size);
    S.ReadBuffer(Result[0], Length(Result));
  finally S.Free; end;
end;
procedure Check(V: Boolean);
begin
  if not V then raise Exception.Create('UPX regression failed');
end;
var
  Original, PackedBytes, Before, Mapped: TBytes;
  Capture: TDelphiAnalysis;
  Section: TDelphiSection;
  A: TDelphiAnalysis;
  R: TUnpackedDelphi;
  Image: TDelphiImage;
  Report: TPackerReport;
  P, TableAt, I, Pass: Integer;
begin
  if ParamCount <> 4 then Halt(2);
  Original := Load(ParamStr(1));
  Image := TDelphiImage.Create(Original);
  try
    P := ReadLE(Original, $3C, 4) + 24;
    SetLength(Mapped, ReadLE(Original, P+56, 4));
    Move(Original[0], Mapped[0], ReadLE(Original, P+60, 4));
    for I := 0 to Image.SectionCount - 1 do
    begin
      Section := Image.Sections[I];
      if Section.Raw.Size > 0 then Move(Original[Section.Raw.Offset], Mapped[Section.RVA], Section.Raw.Size);
    end;
    Capture := AnalyzeMappedDelphi(Mapped, Image.ImageBase, TDelphiLimits.Standard);
  finally Image.Free; end;
  PackedBytes := Load(ParamStr(2));
  A := AnalyzeDelphi(Original);
  Check(Capture.MappedLayout and (Length(Capture.Forms) = Length(A.Forms)) and
    (Length(Capture.Bindings) = Length(A.Bindings)));
  for I := 0 to High(A.Bindings) do Check((A.Bindings[I].HandlerName = Capture.Bindings[I].HandlerName)
    and (A.Bindings[I].CodeRVA = Capture.Bindings[I].CodeRVA));
  Check((Length(A.Forms) > 0) and (Length(A.Bindings) > 0));
  P := ReadLE(PackedBytes, $3c, 4);
  TableAt := P + 24 + Integer(ReadLE(PackedBytes, P+20, 2));
  for Pass := 0 to 1 do
  begin
    if Pass = 1 then
    begin
      FillChar(PackedBytes[TableAt], 8, Ord('A'));
      FillChar(PackedBytes[TableAt+40], 8, Ord('B'));
    end;
    Before := Copy(PackedBytes);
    R := AnalyzeUPX(PackedBytes, ParamStr(3), ParamStr(4), 32*1024*1024, TDelphiLimits.Standard);
    Check(CompareMem(@Before[0], @PackedBytes[0], Length(Before)));
    Check((R.PackedInfo.UPXState = usReady) and (Length(R.Bytes) > 0));
    Check(R.PackedInfo.FirstExecutableVirtualOnly.Size = 40);
    Check(Length(A.Forms) = Length(R.Analysis.Forms));
    for I := 0 to High(A.Forms) do
      Check(DelphiName(Original, A.Forms[I].Form.Nodes[0].Name) =
        DelphiName(R.Bytes, R.Analysis.Forms[I].Form.Nodes[0].Name));
    Check(Length(A.Types.Classes) = Length(R.Analysis.Types.Classes));
    for I := 0 to High(A.Types.Classes) do
      Check(A.Types.Classes[I].Name = R.Analysis.Types.Classes[I].Name);
    Check(Length(A.Bindings) = Length(R.Analysis.Bindings));
    for I := 0 to High(A.Bindings) do
      Check((A.Bindings[I].HandlerName = R.Analysis.Bindings[I].HandlerName) and
        (A.Bindings[I].CodeRVA = R.Analysis.Bindings[I].CodeRVA));
  end;
  Image := TDelphiImage.Create(PackedBytes);
  try
    Report := InspectPackers(Image, 1);
    Check(Report.UPXState = usOverBudget);
    PackedBytes[Report.Header.Offset+31] := PackedBytes[Report.Header.Offset+31] xor 1;
    Check(InspectPackers(Image, High(Cardinal)).UPXState = usInvalidHeader);
  finally Image.Free; end;
  P := ReadLE(Original, $3c, 4);
  TableAt := P + 24 + Integer(ReadLE(Original, P+20, 2));
  FillChar(Original[TableAt], 8, 0);
  Original[TableAt] := 85; Original[TableAt+1] := 80; Original[TableAt+2] := 88; Original[TableAt+3] := 48;
  Image := TDelphiImage.Create(Original);
  try
    Report := InspectPackers(Image, High(Cardinal));
    Check((Length(Report.Markers) > 0) and (Report.UPXState = usNoHeader));
  finally Image.Free; end;
  WriteLn('PASS original and renamed UPX sections, restored metadata and negative controls');
end.
