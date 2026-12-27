// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexShift;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Where a place or a part of the bytes is after bytes were inserted or deleted: the bookmarks, the notes and the parts of the hex editor follow the bytes they belong to. No window code
// (the hex window, Auto and the DLL use the same rules).

interface

// A part [AStart, AStart + ALength) after ADelta bytes were put in at AOffset (ADelta > 0) or -ADelta bytes were taken out from AOffset on (ADelta < 0).
// - put in before the part or at its first byte: the part moves; put in inside the part: it grows; put in at its end or behind it: it stays
// - taken out before the part: it moves back; taken out inside it or partly: it shrinks to the bytes that are left; taken out behind it: it stays
// False when no byte of the part is left (a part that had bytes); the values are then not changed.
function ShiftRange(var AStart, ALength: Int64; const AOffset, ADelta: Int64): Boolean;

// A place (a bookmark) after the same change. False when the byte is gone (taken out).
function ShiftPlace(var APlace: Int64; const AOffset, ADelta: Int64): Boolean;

implementation

function ShiftRange(var AStart, ALength: Int64; const AOffset, ADelta: Int64): Boolean;
var
  LEnd, LCut, LNewStart, LNewEnd: Int64;
begin
  Result := True;
  if ADelta = 0 then
    Exit;
  if ADelta > 0 then
  begin
    if AStart >= AOffset then
      AStart := AStart + ADelta
    else if AStart + ALength > AOffset then
      ALength := ALength + ADelta;
    Exit;
  end;
  LCut := AOffset - ADelta;       // the first byte behind the bytes that are taken out
  LEnd := AStart + ALength;
  if LEnd <= AOffset then
    Exit;                          // in front of the cut
  if AStart >= LCut then
  begin
    AStart := AStart + ADelta;     // behind the cut
    Exit;
  end;
  // the cut touches the part
  if AStart < AOffset then
    LNewStart := AStart
  else
    LNewStart := AOffset;
  if LEnd >= LCut then
    LNewEnd := LEnd + ADelta
  else
    LNewEnd := AOffset;
  if (ALength > 0) and (LNewEnd <= LNewStart) then
    Exit(False);
  AStart := LNewStart;
  ALength := LNewEnd - LNewStart;
end;

function ShiftPlace(var APlace: Int64; const AOffset, ADelta: Int64): Boolean;
begin
  Result := True;
  if ADelta = 0 then
    Exit;
  if ADelta > 0 then
  begin
    if APlace >= AOffset then
      APlace := APlace + ADelta;
    Exit;
  end;
  if APlace < AOffset then
    Exit;
  if APlace >= AOffset - ADelta then
    APlace := APlace + ADelta
  else
    Result := False;
end;

end.
