// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.VclThunks;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// Recognises the instance blocks of the Delphi VCL (System.Classes.MakeObjectInstance): every Delphi program with
// windows allocates one 4 KB page as private memory that is readable, writable and executable, and fills it with
// small thunks that call the window procedure of an object. The page has a fixed layout, which is checked here
// slot by slot, so only a page made by the VCL (or one that copies the layout exactly) is recognised.
//
// 64 bit:  0x00 Next (8)  0x08 41 5B FF 25 00 00 00 00 (pop r11; jmp [rip])  0x10 address of StdWndProc (8)
//          from 0x18 slots of 21 bytes: E8 rel32 (call back to 0x08), method (16)
// 32 bit:  0x00 Next (4)  0x04 59 E9 rel32 (pop ecx; jmp StdWndProc)
//          from 0x0A slots of 13 bytes: E8 rel32 (call back to 0x04), method (8)
// Every slot of the page carries its call, used or not (the VCL fills the whole page when it allocates it).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

const
  VclInstanceBlockSize = 4096;

// ABytes: the whole page as read from the process, ABase its address there. ATarget: where the block code jumps
// (StdWndProc), which the caller should find inside a loaded module.
function IsVclInstanceBlock(const ABytes: TBytes; const ABase: UInt64; out ATarget: UInt64): Boolean;

implementation

function ReadInt32(const ABytes: TBytes; const AOffset: Integer): Integer;
begin
  Result := Integer(Cardinal(ABytes[AOffset]) or (Cardinal(ABytes[AOffset + 1]) shl 8) or
    (Cardinal(ABytes[AOffset + 2]) shl 16) or (Cardinal(ABytes[AOffset + 3]) shl 24));
end;

function ReadUInt64(const ABytes: TBytes; const AOffset: Integer): UInt64;
var
  I: Integer;
begin
  Result := 0;
  for I := 7 downto 0 do
    Result := (Result shl 8) or ABytes[AOffset + I];
end;

// Every slot from AFirst on, of ASize bytes, must be E8 with the call back to ACode.
function SlotsCallBack(const ABytes: TBytes; const AFirst, ASize, ACode: Integer): Boolean;
var
  LSlot, LCount: Integer;
begin
  Result := False;
  LCount := 0;
  LSlot := AFirst;
  while LSlot + ASize <= Length(ABytes) do
  begin
    if (ABytes[LSlot] <> $E8) or (ReadInt32(ABytes, LSlot + 1) <> ACode - (LSlot + 5)) then
      Exit;
    Inc(LCount);
    Inc(LSlot, ASize);
  end;
  Result := LCount >= 8;
end;

function IsVclInstanceBlock(const ABytes: TBytes; const ABase: UInt64; out ATarget: UInt64): Boolean;
begin
  ATarget := 0;
  Result := False;
  if Length(ABytes) <> VclInstanceBlockSize then
    Exit;
  // 64 bit
  if (ABytes[8] = $41) and (ABytes[9] = $5B) and (ABytes[10] = $FF) and (ABytes[11] = $25) and
     (ReadInt32(ABytes, 12) = 0) and SlotsCallBack(ABytes, $18, 21, 8) then
  begin
    ATarget := ReadUInt64(ABytes, $10);
    Exit(ATarget <> 0);
  end;
  // 32 bit
  if (ABytes[4] = $59) and (ABytes[5] = $E9) and SlotsCallBack(ABytes, $0A, 13, 4) then
  begin
    ATarget := UInt64(Cardinal(Int64(ABase) + $0A + ReadInt32(ABytes, 6)));
    Result := True;
  end;
end;

end.
