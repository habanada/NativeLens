// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeExtras;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// String extraction and a readable preview of common resource types.

interface

uses
{$IFDEF FPC}
  SysUtils, Classes, Math, Generics.Collections, Generics.Defaults;
{$ELSE}
  System.SysUtils, System.Classes, System.Math, System.Generics.Collections,
  System.Generics.Defaults;
{$ENDIF}

type
  TFoundString = record
    Offset: Int64;
    Unicode: Boolean;
    Text: string;
  end;

// ASCII and UTF-16 strings of at least AMinLength characters, ordered by offset.
function ExtractStrings(const ABytes: TBytes; const AMinLength, AMaxCount: Integer): TArray<TFoundString>;

type
  // The strings of a long file, found piece by piece: Feed gets the consecutive pieces, Finish the end. A string that crosses the border of two pieces is found once,
  // whole. Full says that AMaxCount strings were found: the rest of the file was not looked at (and need not be read any more).
  TStringScanner = class
  private
    FMinLength, FMaxCount: Integer;
    FPos, FEmitFrom: Int64;
    FTail: TBytes;
    FTailBase: Int64;
    FList: TList<TFoundString>;
    FFull: Boolean;
    procedure Scan(const AData: TBytes; const ABase, AFrom, ATo: Int64);
  public
    constructor Create(const AMinLength, AMaxCount: Integer);
    destructor Destroy; override;
    procedure Feed(const APiece: TBytes);
    procedure Finish;
    function Strings: TArray<TFoundString>;
    property Full: Boolean read FFull;
  end;

// Resource type ids follow the RT_* constants (3 icon, 6 string table, 14 group
// icon, 24 manifest and so on).
function BuildResourcePreview(const AType: Integer; const AData: TBytes): string;

implementation

const
  MaxStringLength = 300;

{$IFDEF FPC}
function CompareFoundStrings(constref ALeft, ARight: TFoundString): Integer;
{$ELSE}
function CompareFoundStrings(const ALeft, ARight: TFoundString): Integer;
{$ENDIF}
begin
  if ALeft.Offset < ARight.Offset then Result := -1
  else if ALeft.Offset > ARight.Offset then Result := 1
  else Result := 0;
end;

function ExtractStrings(const ABytes: TBytes; const AMinLength, AMaxCount: Integer): TArray<TFoundString>;
var
  LList: TList<TFoundString>;
  I, LStart, LLength: Integer;
  LFound: TFoundString;
  LByte: Byte;
begin
  LList := TList<TFoundString>.Create;
  try
    // ASCII
    LStart := -1;
    for I := 0 to Length(ABytes) do
    begin
      if I < Length(ABytes) then LByte := ABytes[I] else LByte := 0;
      if (LByte >= $20) and (LByte <= $7E) or (LByte = 9) then
      begin
        if LStart < 0 then
          LStart := I;
      end
      else
      begin
        if (LStart >= 0) and (I - LStart >= AMinLength) and (LList.Count < AMaxCount) then
        begin
          LLength := Min(I - LStart, MaxStringLength);
          LFound.Offset := LStart;
          LFound.Unicode := False;
          LFound.Text := TEncoding.ANSI.GetString(ABytes, LStart, LLength);
          LList.Add(LFound);
        end;
        LStart := -1;
      end;
    end;
    // UTF-16 little endian, printable Latin range
    LStart := -1;
    I := 0;
    // up to the end of the bytes: a string that ends with the bytes is found too
    while I <= Length(ABytes) do
    begin
      if (I <= Length(ABytes) - 2) and (ABytes[I + 1] = 0) and (((ABytes[I] >= $20) and (ABytes[I] <= $7E)) or (ABytes[I] = 9)) then
      begin
        if LStart < 0 then
          LStart := I;
        Inc(I, 2);
      end
      else
      begin
        if (LStart >= 0) and ((I - LStart) div 2 >= AMinLength) and (LList.Count < AMaxCount * 2) then
        begin
          LLength := Min((I - LStart) div 2, MaxStringLength);
          LFound.Offset := LStart;
          LFound.Unicode := True;
          LFound.Text := TEncoding.Unicode.GetString(ABytes, LStart, LLength * 2);
          LList.Add(LFound);
        end;
        LStart := -1;
        Inc(I);
      end;
    end;
    LList.Sort(TComparer<TFoundString>.Construct(CompareFoundStrings));
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

{ TStringScanner }

const
  // the bytes of a piece that are kept in front of the next one: a string is at most MaxStringLength characters (UTF-16: twice as many bytes) long
  ScanOverlap = 2 * MaxStringLength + 64;

constructor TStringScanner.Create(const AMinLength, AMaxCount: Integer);
begin
  inherited Create;
  FMinLength := AMinLength;
  FMaxCount := AMaxCount;
  FList := TList<TFoundString>.Create;
end;

destructor TStringScanner.Destroy;
begin
  FList.Free;
  inherited;
end;

// The strings that start in [AFrom, ATo) of the bytes AData, which lie at ABase of the file
procedure TStringScanner.Scan(const AData: TBytes; const ABase, AFrom, ATo: Int64);
var
  LFound: TArray<TFoundString>;
  I: Integer;
begin
  LFound := ExtractStrings(AData, FMinLength, FMaxCount);
  for I := 0 to High(LFound) do
  begin
    if FList.Count >= FMaxCount then
    begin
      FFull := True;
      Exit;
    end;
    Inc(LFound[I].Offset, ABase);
    if (LFound[I].Offset >= AFrom) and (LFound[I].Offset < ATo) then
      FList.Add(LFound[I]);
  end;
end;

procedure TStringScanner.Feed(const APiece: TBytes);
var
  LData: TBytes;
  LKeep: Integer;
begin
  if FFull or (Length(APiece) = 0) then
    Exit;
  SetLength(LData, Length(FTail) + Length(APiece));
  if Length(FTail) > 0 then
    Move(FTail[0], LData[0], Length(FTail));
  Move(APiece[0], LData[Length(FTail)], Length(APiece));
  Inc(FPos, Length(APiece));
  // strings that start in the last bytes may go on in the next piece: they are left to it
  Scan(LData, FTailBase, FEmitFrom, FPos - MaxStringLength * 2 - 2);
  if FPos - MaxStringLength * 2 - 2 > FEmitFrom then
    FEmitFrom := FPos - MaxStringLength * 2 - 2;
  LKeep := Min(Length(LData), ScanOverlap);
  FTail := Copy(LData, Length(LData) - LKeep, LKeep);
  FTailBase := FPos - LKeep;
end;

procedure TStringScanner.Finish;
var
  LEnd: Int64;
begin
  if FFull then
    Exit;
  // the last piece is still in the tail: everything from the point that was left is looked at now
  LEnd := FPos;
  if Length(FTail) > 0 then
    Scan(FTail, FTailBase, FEmitFrom, LEnd + 1);
  FEmitFrom := LEnd + 1;
  FTail := nil;
end;

function TStringScanner.Strings: TArray<TFoundString>;
begin
  Result := FList.ToArray;
end;

function HexDump(const AData: TBytes; const AMax: Integer): string;
var
  LLines: TStringList;
  I, J, LCount: Integer;
  LHex, LText: string;
begin
  LLines := TStringList.Create;
  try
    LCount := Min(AMax, Length(AData));
    I := 0;
    while I < LCount do
    begin
      LHex := '';
      LText := '';
      for J := I to Min(I + 15, LCount - 1) do
      begin
        LHex := LHex + IntToHex(AData[J], 2) + ' ';
        if (AData[J] >= $20) and (AData[J] <= $7E) then
          LText := LText + Char(AData[J])
        else
          LText := LText + '.';
      end;
      LLines.Add(Format('%.8x  %-48s %s', [I, LHex, LText]));
      Inc(I, 16);
    end;
    if Length(AData) > LCount then
      LLines.Add(Format('... %d more bytes', [Length(AData) - LCount]));
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

function ReadWord(const AData: TBytes; const AOffset: Integer): Word;
begin
  if (AOffset >= 0) and (AOffset + 2 <= Length(AData)) then
    Result := PWord(@AData[AOffset])^
  else
    Result := 0;
end;

function ReadDword(const AData: TBytes; const AOffset: Integer): Cardinal;
begin
  if (AOffset >= 0) and (AOffset + 4 <= Length(AData)) then
    Result := PCardinal(@AData[AOffset])^
  else
    Result := 0;
end;

function TextOfBytes(const AData: TBytes): string;
var
  LStart: Integer;
begin
  LStart := 0;
  if (Length(AData) >= 2) and (AData[0] = $FF) and (AData[1] = $FE) then
    Exit(TEncoding.Unicode.GetString(AData, 2, Length(AData) - 2));
  if (Length(AData) >= 3) and (AData[0] = $EF) and (AData[1] = $BB) and (AData[2] = $BF) then
    LStart := 3;
  Result := TEncoding.UTF8.GetString(AData, LStart, Length(AData) - LStart);
end;

function StringTablePreview(const AData: TBytes): string;
var
  LLines: TStringList;
  LPos, I, LLength: Integer;
begin
  LLines := TStringList.Create;
  try
    LPos := 0;
    for I := 0 to 15 do
    begin
      LLength := ReadWord(AData, LPos);
      Inc(LPos, 2);
      if LPos + LLength * 2 > Length(AData) then
        Break;
      if LLength > 0 then
        LLines.Add(Format('[%d] %s', [I, TEncoding.Unicode.GetString(AData, LPos, LLength * 2)]));
      Inc(LPos, LLength * 2);
    end;
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

function GroupIconPreview(const AData: TBytes): string;
var
  LLines: TStringList;
  LCount, I, LPos: Integer;
  LWidth, LHeight: Integer;
begin
  LLines := TStringList.Create;
  try
    LCount := ReadWord(AData, 4);
    LLines.Add(Format('Icon group with %d image(s)', [LCount]));
    for I := 0 to Min(LCount, 64) - 1 do
    begin
      LPos := 6 + I * 14;
      if LPos + 14 > Length(AData) then
        Break;
      LWidth := AData[LPos];
      LHeight := AData[LPos + 1];
      if LWidth = 0 then LWidth := 256;
      if LHeight = 0 then LHeight := 256;
      LLines.Add(Format('%dx%d, %d bit, %d bytes, icon id %d', [LWidth, LHeight,
        ReadWord(AData, LPos + 6), ReadDword(AData, LPos + 8), ReadWord(AData, LPos + 12)]));
    end;
    Result := LLines.Text;
  finally
    LLines.Free;
  end;
end;

function BuildResourcePreview(const AType: Integer; const AData: TBytes): string;
begin
  if Length(AData) = 0 then
    Exit('(empty resource)');
  case AType of
    24: Result := TextOfBytes(AData);
    6: Result := StringTablePreview(AData);
    14, 12: Result := GroupIconPreview(AData);
    3:
      if (Length(AData) > 8) and (AData[0] = $89) and (AData[1] = $50) then
        Result := Format('PNG image, %d bytes', [Length(AData)])
      else
        Result := Format('Icon image (DIB), %d bytes' + #13#10 + '%s', [Length(AData), HexDump(AData, 128)]);
    2: Result := Format('Bitmap, %d bytes' + #13#10 + '%s', [Length(AData), HexDump(AData, 128)]);
    16, 23: Result := TextOfBytes(AData);
  else
    Result := HexDump(AData, 1024);
  end;
end;

end.
