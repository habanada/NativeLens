// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program DocMetaTest;
{$MODE DELPHIUNICODE}
uses SysUtils, Classes, NativeLens.DocMeta;
var Fail: Integer;
procedure Check(const N: string; const Ok: Boolean);
begin
  if Ok then WriteLn('ok   ', N) else begin WriteLn('FAIL ', N); Inc(Fail); end;
end;
function Has(const A: TArray<string>; const S: string): Boolean;
var I: Integer;
begin
  Result := False;
  for I := 0 to High(A) do if Pos(S, A[I]) > 0 then Exit(True);
end;
procedure Dump(const A: TArray<string>);
var I: Integer;
begin
  for I := 0 to High(A) do WriteLn('     ', A[I]);
end;
var
  L: TArray<string>; B: TBytes; F: TFileStream; I: Integer; S: string;
begin
  Fail := 0;
  Check('filetime', MetaFileTime(133500000000000000) <> '');
  Check('filetime zero', MetaFileTime(0) = '');
  Check('later', MetaLater('2024-02-01 10:00:00 UTC', '2024-01-31 10:00:00 UTC') and not MetaLater('2024-01-01 00:00:00', '2024-01-01 00:00:00'));
  L := OoxmlMetaLines('<cp:coreProperties><dc:creator>Max &amp; Co</dc:creator><cp:lastModifiedBy>Anna</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">2024-01-15T10:30:00Z</dcterms:created><dc:title/></cp:coreProperties>',
    '<Properties><Application>Microsoft Office Word</Application><Company>ACME</Company><AppVersion>16.0000</AppVersion></Properties>');
  Check('ooxml author', Has(L, 'Author: Max & Co'));
  Check('ooxml last saved by', Has(L, 'Last saved by: Anna'));
  Check('ooxml created', Has(L, 'Created: 2024-01-15 10:30:00 UTC'));
  Check('ooxml company', Has(L, 'Company: ACME'));
  Check('ooxml empty title not listed', not Has(L, 'Title'));
  L := PdfMetaLines('%PDF-1.4 1 0 obj << /Producer (Microsoft\) Word) /Author <FEFF00480061006E0073> /CreationDate (D:20240115103000+01''00'') /Creator(Writer) >> endobj');
  Check('pdf producer with escaped bracket', Has(L, 'Producer (program): Microsoft) Word'));
  Check('pdf hex author', Has(L, 'Author: Hans'));
  Check('pdf date', Has(L, 'Created: 2024-01-15 10:30:00+01''00'''));
  Check('pdf creator without space', Has(L, 'Creator (program): Writer'));
  Check('pdf nothing', Length(PdfMetaLines('%PDF-1.4 nothing here')) = 0);
  // a property set of an old Office file made by hand: header (28) + one set entry (20) + the set
  SetLength(B, 28 + 20 + 8 + 16 + 16);
  FillChar(B[0], Length(B), 0);
  B[0] := $FE; B[1] := $FF;
  B[24] := 1;                       // number of sets
  B[44] := 48;                      // offset of the set
  B[48] := 40; B[52] := 1;          // size, count of properties
  B[56] := 4;                       // property id 4: author
  B[60] := 16;                      // offset inside the set
  B[48 + 16] := $1E;                // VT_LPSTR
  B[48 + 20] := 5;                  // length including the zero
  B[48 + 24] := Ord('E'); B[48 + 25] := Ord('v'); B[48 + 26] := Ord('a'); B[48 + 27] := Ord('!');
  L := OleMetaLines(B, False);
  Check('ole author', Has(L, 'Author: Eva!'));
  Check('ole too short', Length(OleMetaLines(nil, False)) = 0);
  for I := 1 to ParamCount do
  begin
    F := TFileStream.Create(ParamStr(I), fmOpenRead or fmShareDenyNone);
    try SetLength(B, F.Size); F.ReadBuffer(B[0], F.Size); finally F.Free; end;
    WriteLn('lnk ', ParamStr(I));
    Dump(LnkMetaLines(B));
  end;
  WriteLn(Fail, ' failed');
  if Fail > 0 then Halt(1);
end.
