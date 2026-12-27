// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Unwrap;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// A wrapper that keeps the header of the real program inside a section and puts the sections of the real program into its own file at other addresses (each moved by the same amount): the
// wrapper has its own headers, its own entry point (or none) and a few small sections of its own. Nothing is encrypted; the real program is only taken apart. This unit puts it back
// together from the bytes (nothing is run): the header found inside, and for each of its sections the section of the wrapper that lies at the same address plus the shift.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

// True when a program was found inside the file and rebuilt (as a file on disk would be: header, then the sections at their raw offsets). ANote says where it lay and by how much it was moved.
function UnwrapShiftedImage(const AFile: TBytes; out AOriginal: TBytes; out ANote: string): Boolean;

implementation

type
  TSec = record
    VA, VSize, Raw, RawSize: Cardinal;
  end;

  TPeInfo = record
    Ok: Boolean;
    Machine: Cardinal;
    SizeOfHeaders: Cardinal;
    SizeOfImage: Cardinal;
    Secs: array of TSec;
  end;

function LE16(const B: TBytes; O: Int64): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function LE32(const B: TBytes; O: Int64): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

// The headers of a PE file that starts at AAt in B
function ParsePe(const B: TBytes; AAt: Int64): TPeInfo;
var
  LPe, LOpt, LSecAt: Int64;
  LNum, I: Integer;
begin
  Result := Default(TPeInfo);
  if (AAt < 0) or (AAt + $200 > Length(B)) or (LE16(B, AAt) <> $5A4D) then Exit;
  LPe := AAt + LE32(B, AAt + $3C);
  if (LE32(B, AAt + $3C) < $40) or (LE32(B, AAt + $3C) > $400) or (LPe + 24 > Length(B)) or (LE32(B, LPe) <> $4550) then Exit;
  LNum := Integer(LE16(B, LPe + 6));
  if (LNum < 1) or (LNum > 96) then Exit;
  LOpt := LPe + 24;
  if (LE16(B, LOpt) <> $10B) and (LE16(B, LOpt) <> $20B) then Exit;
  Result.Machine := LE16(B, LPe + 4);
  Result.SizeOfImage := LE32(B, LOpt + 56);
  Result.SizeOfHeaders := LE32(B, LOpt + 60);
  LSecAt := LOpt + LE16(B, LPe + 20);
  if LSecAt + Int64(LNum) * 40 > Length(B) then Exit;
  SetLength(Result.Secs, LNum);
  for I := 0 to LNum - 1 do
  begin
    Result.Secs[I].VSize := LE32(B, LSecAt + I * 40 + 8);
    Result.Secs[I].VA := LE32(B, LSecAt + I * 40 + 12);
    Result.Secs[I].RawSize := LE32(B, LSecAt + I * 40 + 16);
    Result.Secs[I].Raw := LE32(B, LSecAt + I * 40 + 20);
  end;
  Result.Ok := True;
end;

// The section of the outer file at AVA with the size AVSize (and data on disk); -1 if none
function FindOuter(const AOuter: TPeInfo; AVA: Int64; AVSize: Cardinal): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(AOuter.Secs) do
    if (Int64(AOuter.Secs[I].VA) = AVA) and (AOuter.Secs[I].VSize = AVSize) and (AOuter.Secs[I].RawSize > 0) then
      Exit(I);
end;

function UnwrapShiftedImage(const AFile: TBytes; out AOriginal: TBytes; out ANote: string): Boolean;
var
  LOuter, LInner: TPeInfo;
  LAt, LShift, LEnd: Int64;
  I, J, K, LFirst, LMatch: Integer;
  LMap: array of Integer;
  LAll: Boolean;
  LCount, LHeaderBytes: Int64;
begin
  Result := False;
  AOriginal := nil;
  ANote := '';
  if (Length(AFile) < $400) or (Length(AFile) > 256 * 1024 * 1024) then Exit;
  LOuter := ParsePe(AFile, 0);
  if not LOuter.Ok then Exit;
  LAt := $200;
  while LAt + $200 < Length(AFile) do
  begin
    if (AFile[LAt] = Ord('M')) and (AFile[LAt + 1] = Ord('Z')) then
    begin
      LInner := ParsePe(AFile, LAt);
      if LInner.Ok and (LInner.Machine = LOuter.Machine) then
      begin
        // the first section of the inner program that has data on disk gives the shift
        LFirst := -1;
        for I := 0 to High(LInner.Secs) do
          if (LInner.Secs[I].RawSize > 0) and (LInner.Secs[I].VSize > 0) then
          begin
            LFirst := I;
            Break;
          end;
        if LFirst >= 0 then
          for J := 0 to High(LOuter.Secs) do
          begin
            LShift := Int64(LOuter.Secs[J].VA) - Int64(LInner.Secs[LFirst].VA);
            if (LShift = 0) or (LOuter.Secs[J].VSize <> LInner.Secs[LFirst].VSize) then Continue;
            // all of its sections with data must be there, moved by the same amount
            SetLength(LMap, Length(LInner.Secs));
            LAll := True;
            LMatch := 0;
            for K := 0 to High(LInner.Secs) do
            begin
              LMap[K] := -1;
              if (LInner.Secs[K].RawSize = 0) or (LInner.Secs[K].VSize = 0) then Continue;
              LMap[K] := FindOuter(LOuter, Int64(LInner.Secs[K].VA) + LShift, LInner.Secs[K].VSize);
              if LMap[K] < 0 then LAll := False else Inc(LMatch);
            end;
            if not (LAll and (LMatch >= 1)) then Continue;
            // put it together: the header found, then each section at its raw offset
            LEnd := LInner.SizeOfHeaders;
            for K := 0 to High(LInner.Secs) do
              if (LMap[K] >= 0) and (Int64(LInner.Secs[K].Raw) + LInner.Secs[K].RawSize > LEnd) then LEnd := Int64(LInner.Secs[K].Raw) + LInner.Secs[K].RawSize;
            if (LEnd < $200) or (LEnd > 256 * 1024 * 1024) then Continue;
            SetLength(AOriginal, LEnd);
            FillChar(AOriginal[0], LEnd, 0);
            LHeaderBytes := LInner.SizeOfHeaders;
            if LAt + LHeaderBytes > Length(AFile) then LHeaderBytes := Length(AFile) - LAt;
            if LHeaderBytes > LEnd then LHeaderBytes := LEnd;
            Move(AFile[LAt], AOriginal[0], LHeaderBytes);
            for K := 0 to High(LInner.Secs) do
              if LMap[K] >= 0 then
              begin
                LCount := LInner.Secs[K].RawSize;
                if LCount > LOuter.Secs[LMap[K]].RawSize then LCount := LOuter.Secs[LMap[K]].RawSize;
                if Int64(LOuter.Secs[LMap[K]].Raw) + LCount > Length(AFile) then LCount := Length(AFile) - LOuter.Secs[LMap[K]].Raw;
                if LCount > 0 then Move(AFile[LOuter.Secs[LMap[K]].Raw], AOriginal[LInner.Secs[K].Raw], LCount);
              end;
            if not ParsePe(AOriginal, 0).Ok then
            begin
              AOriginal := nil;
              Continue;
            end;
            ANote := Format('a program is kept inside the file: its header lies at offset 0x%x and its %d sections lie in this file moved by 0x%x (a wrapper that only takes it apart); rebuilt as %d bytes',
              [LAt, LMatch, LShift, Length(AOriginal)]);
            Exit(True);
          end;
      end;
    end;
    Inc(LAt, 16);
  end;
end;

end.
