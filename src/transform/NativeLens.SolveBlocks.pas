// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.SolveBlocks;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// The blocks of a PE file that may hold data a program keeps hidden: its resources (apart from icons, cursors, bitmaps, dialogs, menus, strings, version and manifest)
// and the overlay behind the last section. Bytes only; nothing is run. Every offset is checked against the size of the file.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TSolveBlock = record
    // `resource 10/DCDATA/2048`, `overlay`
    Name: string;
    Offset: Int64;
    Data: TBytes;
  end;
  TSolveBlocks = TArray<TSolveBlock>;

// AMinSize: smaller blocks are left out (a key or a short text is not worth the search); AMaxSize: larger ones as well
function ReadSolveBlocks(const AImage: TBytes; AMinSize, AMaxSize: Integer): TSolveBlocks;

implementation

const
  MaxResourceEntries = 4096;

function U16(const A: TBytes; AOffset: Int64): Integer;
begin
  if (AOffset < 0) or (AOffset + 2 > Length(A)) then
    Exit(0);
  Result := A[AOffset] or (A[AOffset + 1] shl 8);
end;

function U32(const A: TBytes; AOffset: Int64): Cardinal;
begin
  if (AOffset < 0) or (AOffset + 4 > Length(A)) then
    Exit(0);
  Result := Cardinal(A[AOffset]) or (Cardinal(A[AOffset + 1]) shl 8) or (Cardinal(A[AOffset + 2]) shl 16) or (Cardinal(A[AOffset + 3]) shl 24);
end;

function ReadSolveBlocks(const AImage: TBytes; AMinSize, AMaxSize: Integer): TSolveBlocks;
var
  LPe, LSections, LCount, LOptSize: Int64;
  LSectionRva, LSectionSize, LSectionRaw, LSectionRawSize: array of Cardinal;
  LRsrcRva, LRsrcSize: Cardinal;
  LEnd, LRsrcOffset: Int64;
  I: Integer;
  LEntries: Integer;
  LMagic: Integer;

  function RvaToOffset(ARva: Cardinal; out AOffset: Int64): Boolean;
  var
    K: Integer;
  begin
    Result := False;
    for K := 0 to High(LSectionRva) do
      if (ARva >= LSectionRva[K]) and (ARva < LSectionRva[K] + LSectionRawSize[K]) then
      begin
        AOffset := Int64(LSectionRaw[K]) + (ARva - LSectionRva[K]);
        Exit(True);
      end;
  end;

  procedure Add(const AName: string; AOffset: Int64; ASize: Int64);
  var
    LBlock: TSolveBlock;
  begin
    if (ASize < AMinSize) or (ASize > AMaxSize) or (AOffset < 0) or (AOffset + ASize > Length(AImage)) then
      Exit;
    LBlock.Name := AName;
    LBlock.Offset := AOffset;
    SetLength(LBlock.Data, ASize);
    Move(AImage[AOffset], LBlock.Data[0], ASize);
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := LBlock;
  end;

  function KeyName(AValue: Cardinal; ABase: Int64): string;
  var
    LAt: Int64;
    LLen, K: Integer;
  begin
    if AValue and $80000000 = 0 then
      Exit(IntToStr(AValue));
    LAt := ABase + (AValue and $7FFFFFFF);
    LLen := U16(AImage, LAt);
    if (LLen = 0) or (LLen > 64) then
      Exit('?');
    Result := '';
    for K := 0 to LLen - 1 do
      Result := Result + Char(U16(AImage, LAt + 2 + K * 2));
  end;

  function SkippedType(AType: Cardinal): Boolean;
  begin
    // cursor, bitmap, icon, menu, dialog, string table, font directory, font, group cursor, group icon, version, manifest, animated, html, message table
    Result := (AType in [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 16, 21, 22, 23, 24]);
  end;

  procedure Walk(ADir: Int64; ALevel: Integer; const APath: string; AType: Cardinal; ABase: Int64);
  var
    LNamed, LIds, K: Integer;
    LId, LTarget: Cardinal;
    LNext, LDataEntry: Int64;
    LRva, LSize: Cardinal;
    LDataAt: Int64;
    LName: string;
    LType: Cardinal;
  begin
    if (ALevel > 3) or (LEntries > MaxResourceEntries) then
      Exit;
    LNamed := U16(AImage, ADir + 12);
    LIds := U16(AImage, ADir + 14);
    if LNamed + LIds > 512 then
      Exit;
    for K := 0 to LNamed + LIds - 1 do
    begin
      Inc(LEntries);
      LId := U32(AImage, ADir + 16 + K * 8);
      LTarget := U32(AImage, ADir + 20 + K * 8);
      LName := KeyName(LId, ABase);
      LType := AType;
      if ALevel = 0 then
      begin
        if (LId and $80000000 = 0) and SkippedType(LId) then
          Continue;
        LType := LId and $7FFFFFFF;
        if LId and $80000000 <> 0 then
          LType := $FFFF;
      end;
      if LTarget and $80000000 <> 0 then
      begin
        LNext := ABase + (LTarget and $7FFFFFFF);
        Walk(LNext, ALevel + 1, APath + '/' + LName, LType, ABase);
      end
      else
      begin
        LDataEntry := ABase + LTarget;
        LRva := U32(AImage, LDataEntry);
        LSize := U32(AImage, LDataEntry + 4);
        if RvaToOffset(LRva, LDataAt) then
          Add('resource ' + Copy(APath + '/' + LName, 2, 200), LDataAt, LSize);
      end;
    end;
  end;

begin
  SetLength(Result, 0);
  if (Length(AImage) < 256) or (AImage[0] <> Ord('M')) or (AImage[1] <> Ord('Z')) then
    Exit;
  LPe := U32(AImage, 60);
  if (LPe < 64) or (LPe + 264 > Length(AImage)) or (U32(AImage, LPe) <> $4550) then
    Exit;
  LCount := U16(AImage, LPe + 6);
  LOptSize := U16(AImage, LPe + 20);
  LSections := LPe + 24 + LOptSize;
  if (LCount = 0) or (LCount > 96) or (LSections + LCount * 40 > Length(AImage)) then
    Exit;
  SetLength(LSectionRva, LCount);
  SetLength(LSectionSize, LCount);
  SetLength(LSectionRaw, LCount);
  SetLength(LSectionRawSize, LCount);
  LEnd := 0;
  for I := 0 to LCount - 1 do
  begin
    LSectionSize[I] := U32(AImage, LSections + I * 40 + 8);
    LSectionRva[I] := U32(AImage, LSections + I * 40 + 12);
    LSectionRawSize[I] := U32(AImage, LSections + I * 40 + 16);
    LSectionRaw[I] := U32(AImage, LSections + I * 40 + 20);
    if Int64(LSectionRaw[I]) + LSectionRawSize[I] > LEnd then
      LEnd := Int64(LSectionRaw[I]) + LSectionRawSize[I];
  end;
  LMagic := U16(AImage, LPe + 24);
  LRsrcRva := 0;
  LRsrcSize := 0;
  // data directory 2 (resources): the optional header holds 16 (PE32) or 16 (PE32+) entries at a different place
  if LMagic = $10B then
  begin
    LRsrcRva := U32(AImage, LPe + 24 + 96 + 16);
    LRsrcSize := U32(AImage, LPe + 24 + 96 + 20);
  end
  else if LMagic = $20B then
  begin
    LRsrcRva := U32(AImage, LPe + 24 + 112 + 16);
    LRsrcSize := U32(AImage, LPe + 24 + 112 + 20);
  end;
  LEntries := 0;
  if (LRsrcRva <> 0) and (LRsrcSize >= 16) and RvaToOffset(LRsrcRva, LRsrcOffset) then
    Walk(LRsrcOffset, 0, '', 0, LRsrcOffset);
  // the overlay: what lies behind the last section
  if (LEnd > 0) and (LEnd < Length(AImage)) then
    Add('overlay', LEnd, Length(AImage) - LEnd);
end;

end.
