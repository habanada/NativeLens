// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Binary;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TDelphiSpan = record
    Offset, Size: NativeInt;
    class function At(AOffset, ASize: NativeInt): TDelphiSpan; static;
  end;

  TDelphiIssueKind = (diMalformed, diTruncated, diUnsupported, diLimit, diAmbiguous);

  EDelphiRead = class(Exception)
  public
    Kind: TDelphiIssueKind;
    Offset: NativeInt;
    constructor CreateAt(AKind: TDelphiIssueKind; AOffset: NativeInt; const Detail: string);
  end;

  TDelphiCursor = record
  private
    FBytes: TBytes;
    FPos, FEnd: NativeInt;
  public
    class function Open(const Bytes: TBytes; const Span: TDelphiSpan): TDelphiCursor; static;
    procedure Require(Count: NativeInt);
    function Take(Count: NativeInt): TDelphiSpan;
    function Peek: Byte;
    function U8: Byte;
    function U16: Word;
    function U32: Cardinal;
    function U64: UInt64;
    function Ptr(Width: Integer): UInt64;
    function ShortBytes: TDelphiSpan;
    function ZeroTerminated(MaxBytes: Integer): TDelphiSpan;
    function Remaining: NativeInt;
    property Position: NativeInt read FPos;
  end;

function Fits(Offset, Size, Total: NativeInt): Boolean;
function ReadLE(const Bytes: TBytes; Offset: NativeInt; Width: Integer): UInt64;
function ByteText(const Bytes: TBytes; const Span: TDelphiSpan): string;
function Utf16Text(const Bytes: TBytes; const Span: TDelphiSpan): string;
// UTF-8 text that may be broken (names read from a file as data): TEncoding.UTF8.GetString raises EEncodingError for a byte that is no UTF-8, this
// writes U+FFFD for it. Valid text gives the same string as TEncoding.UTF8.
function Utf8Lenient(const Bytes: TBytes; Offset, Count: NativeInt): string;
function DelphiName(const Bytes: TBytes; const Span: TDelphiSpan): string;
function SameDelphiName(const Left, Right: string): Boolean;

implementation

class function TDelphiSpan.At(AOffset, ASize: NativeInt): TDelphiSpan;
begin
  Result.Offset := AOffset;
  Result.Size := ASize;
end;

constructor EDelphiRead.CreateAt(AKind: TDelphiIssueKind; AOffset: NativeInt; const Detail: string);
begin
  inherited Create(Detail);
  Kind := AKind;
  Offset := AOffset;
end;

function Fits(Offset, Size, Total: NativeInt): Boolean;
begin
  Result := (Offset >= 0) and (Size >= 0) and (Offset <= Total) and (Size <= Total - Offset);
end;

function ReadLE(const Bytes: TBytes; Offset: NativeInt; Width: Integer): UInt64;
var
  I: Integer;
begin
  if (Width < 1) or (Width > 8) or not Fits(Offset, Width, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, Offset, 'Invalid little-endian read');
  Result := 0;
  for I := Width - 1 downto 0 do
    Result := (Result shl 8) or Bytes[Offset + I];
end;

class function TDelphiCursor.Open(const Bytes: TBytes; const Span: TDelphiSpan): TDelphiCursor;
begin
  if not Fits(Span.Offset, Span.Size, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, Span.Offset, 'Span outside input');
  Result.FBytes := Bytes;
  Result.FPos := Span.Offset;
  Result.FEnd := Span.Offset + Span.Size;
end;

procedure TDelphiCursor.Require(Count: NativeInt);
begin
  if (Count < 0) or (Count > FEnd - FPos) then
    raise EDelphiRead.CreateAt(diTruncated, FPos, 'Value exceeds its containing span');
end;

function TDelphiCursor.Take(Count: NativeInt): TDelphiSpan;
begin
  Require(Count);
  Result := TDelphiSpan.At(FPos, Count);
  Inc(FPos, Count);
end;

function TDelphiCursor.Peek: Byte;
begin
  Require(1);
  Result := FBytes[FPos];
end;

function TDelphiCursor.U8: Byte;
begin
  Result := Peek;
  Inc(FPos);
end;

function TDelphiCursor.Ptr(Width: Integer): UInt64;
var
  Span: TDelphiSpan;
begin
  Span := Take(Width);
  Result := ReadLE(FBytes, Span.Offset, Width);
end;

function TDelphiCursor.U16: Word;
begin
  Result := Word(Ptr(2));
end;

function TDelphiCursor.U32: Cardinal;
begin
  Result := Cardinal(Ptr(4));
end;

function TDelphiCursor.U64: UInt64;
begin
  Result := Ptr(8);
end;

function TDelphiCursor.ShortBytes: TDelphiSpan;
var
  Count: Byte;
begin
  Count := U8;
  Result := Take(Count);
end;

function TDelphiCursor.ZeroTerminated(MaxBytes: Integer): TDelphiSpan;
var
  Start: NativeInt;
begin
  Start := FPos;
  while Peek <> 0 do
  begin
    if FPos - Start >= MaxBytes then
      raise EDelphiRead.CreateAt(diLimit, Start, 'Terminated string exceeds byte limit');
    Inc(FPos);
  end;
  Result := TDelphiSpan.At(Start, FPos - Start);
  Inc(FPos);
end;

function TDelphiCursor.Remaining: NativeInt;
begin
  Result := FEnd - FPos;
end;

function ByteText(const Bytes: TBytes; const Span: TDelphiSpan): string;
var
  I: NativeInt;
begin
  if not Fits(Span.Offset, Span.Size, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, Span.Offset, 'Text outside input');
  SetLength(Result, Span.Size);
  for I := 0 to Span.Size - 1 do
    Result[I + 1] := Char(Bytes[Span.Offset + I]);
end;

function Utf16Text(const Bytes: TBytes; const Span: TDelphiSpan): string;
var
  I, P: NativeInt;
begin
  if Odd(Span.Size) or not Fits(Span.Offset, Span.Size, Length(Bytes)) then
    raise EDelphiRead.CreateAt(diTruncated, Span.Offset, 'Invalid UTF-16 span');
  SetLength(Result, Span.Size div 2);
  P := Span.Offset;
  for I := 1 to Length(Result) do
  begin
    Result[I] := Char(Word(Bytes[P]) or (Word(Bytes[P + 1]) shl 8));
    Inc(P, 2);
  end;
end;

function Utf8Lenient(const Bytes: TBytes; Offset, Count: NativeInt): string;
var
  I, Stop, Need, J: NativeInt;
  B, Code: Cardinal;
  Ok: Boolean;
begin
  Result := '';
  if (Count <= 0) or not Fits(Offset, Count, Length(Bytes)) then
    Exit;
  Stop := Offset + Count;
  I := Offset;
  while I < Stop do
  begin
    B := Bytes[I];
    Inc(I);
    if B < $80 then
    begin
      Result := Result + Char(B);
      Continue;
    end;
    Need := 0;
    Code := 0;
    if (B >= $C2) and (B <= $DF) then begin Need := 1; Code := B and $1F; end
    else if (B >= $E0) and (B <= $EF) then begin Need := 2; Code := B and $0F; end
    else if (B >= $F0) and (B <= $F4) then begin Need := 3; Code := B and $07; end;
    Ok := (Need > 0) and (I + Need <= Stop);
    if Ok then
      for J := 0 to Need - 1 do
        if (Bytes[I + J] and $C0) <> $80 then
          Ok := False
        else
          Code := (Code shl 6) or (Bytes[I + J] and $3F);
    if Ok and (((Need = 2) and ((Code < $800) or ((Code >= $D800) and (Code <= $DFFF)))) or ((Need = 3) and ((Code < $10000) or (Code > $10FFFF)))) then
      Ok := False;
    if not Ok then
    begin
      Result := Result + #$FFFD;
      Continue;
    end;
    Inc(I, Need);
    if Code >= $10000 then
    begin
      Dec(Code, $10000);
      Result := Result + Char($D800 + (Code shr 10)) + Char($DC00 + (Code and $3FF));
    end
    else
      Result := Result + Char(Code);
  end;
end;

function DelphiName(const Bytes: TBytes; const Span: TDelphiSpan): string;
var
  I: NativeInt;
  B: Byte;
  NonAscii: Boolean;
begin
  Result := '';
  if (Span.Size = 0) or not Fits(Span.Offset, Span.Size, Length(Bytes)) then
    Exit;
  NonAscii := False;
  for I := Span.Offset to Span.Offset + Span.Size - 1 do
  begin
    B := Bytes[I];
    if not ((B in [Ord('a')..Ord('z'), Ord('A')..Ord('Z'), Ord('0')..Ord('9'),
      Ord('_'), Ord('.'), Ord('$'), Ord('<'), Ord('>'), Ord(','), Ord('&'),
      Ord('['), Ord(']'), Ord(' '), 128..255])) then
      Exit;
    if B >= 128 then
      NonAscii := True;
  end;
  if NonAscii then
    Result := Utf8Lenient(Bytes, Span.Offset, Span.Size)
  else
    Result := ByteText(Bytes, Span);
end;

function SameDelphiName(const Left, Right: string): Boolean;
var
  I: Integer;
  A, B: Char;
begin
  if Length(Left) <> Length(Right) then
    Exit(False);
  for I := 1 to Length(Left) do
  begin
    A := Left[I];
    B := Right[I];
    if (A >= 'a') and (A <= 'z') then
      A := Char(Ord(A) - 32);
    if (B >= 'a') and (B <= 'z') then
      B := Char(Ord(B) - 32);
    if A <> B then
      Exit(False);
  end;
  Result := True;
end;

end.
