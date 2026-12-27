// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Changes;

// Turns the state of an edited document into a list of changes against its original: every place where
// bytes were overwritten, inserted or removed, with the old and the new bytes. The document keeps its
// content as pieces of the original and of a memory buffer, so the list is derived and never stale.

interface

uses
  System.SysUtils, System.Generics.Collections,
  NimbusForms.HexEditor.Document;

type
  TChangeKind = (ckWrite, ckReplace, ckInsert, ckDelete);

  TChange = record
    Kind: TChangeKind;
    // Where the change starts in the current content.
    Offset: Int64;
    // Where the replaced bytes started in the original (equals the original position for inserts).
    OrigOffset: Int64;
    // Bytes of the original that are gone.
    Old: TBytes;
    // Bytes that are there now instead.
    New: TBytes;
    // Old or New was cut at the size limit; such a change cannot be reverted from the list.
    Truncated: Boolean;
  end;

function ChangeKindText(const AKind: TChangeKind): string;
// At most AMaxChanges entries; AMore is True when the document has more.
// Changes closer together than AMergeGap bytes are merged into one entry.
function CollectChanges(const ADocument: THexDocument; const AMaxChanges: Integer; out AMore: Boolean;
  out AOriginalLength: Int64; const AMergeGap: Integer = 256): TArray<TChange>;
function BytesText(const ABytes: TBytes; const AMax: Integer): string;

implementation

uses
  System.Math, System.StrUtils,
  NimbusForms.HexEditor.Pieces, NimbusForms.HexEditor.Patch;

const
  MaxKeep = 4 * 1024 * 1024;

function ChangeKindText(const AKind: TChangeKind): string;
begin
  case AKind of
    ckWrite: Result := 'overwritten';
    ckReplace: Result := 'replaced';
    ckInsert: Result := 'inserted';
  else
    Result := 'removed';
  end;
end;

function BytesText(const ABytes: TBytes; const AMax: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Min(AMax, Length(ABytes)) - 1 do
    Result := Result + IfThen(I > 0, ' ', '') + IntToHex(ABytes[I], 2);
  if Length(ABytes) > AMax then
    Result := Result + ' ...';
end;

// Changes that lie close together (one action such as a realign or a rebase touches many places) become one entry: the
// bytes between them are unchanged and are part of both the old and the new bytes of the merged entry.
function MergeChanges(const ADocument: THexDocument; const AList: TArray<TChange>; const AGap: Integer): TArray<TChange>;
var
  LOut: TList<TChange>;
  LCur, LNext: TChange;
  LEnd, LGapLen: Int64;
  LGap: TBytes;
  LRead, I: Integer;
begin
  LOut := TList<TChange>.Create;
  try
    for I := 0 to High(AList) do
    begin
      LNext := AList[I];
      if LOut.Count > 0 then
      begin
        LCur := LOut[LOut.Count - 1];
        LEnd := LCur.Offset + Length(LCur.New);
        LGapLen := LNext.Offset - LEnd;
        if (LGapLen >= 0) and (LGapLen <= AGap) and not LCur.Truncated and not LNext.Truncated and
          (Int64(Length(LCur.New)) + LGapLen + Length(LNext.New) <= MaxKeep) and
          (Int64(Length(LCur.Old)) + LGapLen + Length(LNext.Old) <= MaxKeep) then
        begin
          SetLength(LGap, LGapLen);
          LRead := 0;
          if LGapLen > 0 then
            LRead := ADocument.Read(LEnd, LGap, Integer(LGapLen));
          if LRead = LGapLen then
          begin
            LCur.New := LCur.New + LGap + LNext.New;
            LCur.Old := LCur.Old + LGap + LNext.Old;
            if Length(LCur.Old) = 0 then
              LCur.Kind := ckInsert
            else if Length(LCur.New) = 0 then
              LCur.Kind := ckDelete
            else if Length(LCur.Old) = Length(LCur.New) then
              LCur.Kind := ckWrite
            else
              LCur.Kind := ckReplace;
            LOut[LOut.Count - 1] := LCur;
            Continue;
          end;
        end;
      end;
      LOut.Add(LNext);
    end;
    Result := LOut.ToArray;
  finally
    LOut.Free;
  end;
end;

function CollectChanges(const ADocument: THexDocument; const AMaxChanges: Integer; out AMore: Boolean;
  out AOriginalLength: Int64; const AMergeGap: Integer): TArray<TChange>;
var
  LPieces: TObjectList<THexPieceInfo>;
  LPiece: THexPieceInfo;
  LMemory, LNew, LOld: TBytes;
  LList: TList<TChange>;
  LPatch: THexPatchFile;
  LOut, LCursor, LRegionStart: Int64;
  LNewLength: Integer;

  procedure Emit(const AGap: Int64);
  var
    LChange: TChange;
    LCount: Integer;
  begin
    if LList.Count >= AMaxChanges then
    begin
      AMore := True;
      Exit;
    end;
    LChange := Default(TChange);
    LChange.Offset := LRegionStart;
    LChange.OrigOffset := LCursor;
    LChange.New := Copy(LNew, 0, LNewLength);
    LCount := Integer(Min(AGap, Int64(MaxKeep)));
    SetLength(LOld, LCount);
    if LCount > 0 then
      ADocument.ReadOriginal(LCursor, LOld, LCount);
    LChange.Old := LOld;
    // bytes written back to their original values are no change
    if (AGap = LNewLength) and (LNewLength > 0) and (Length(LOld) = LNewLength) and
      CompareMem(@LOld[0], @LChange.New[0], LNewLength) then
      Exit;
    LChange.Truncated := (AGap > MaxKeep) or (LNewLength > MaxKeep);
    if AGap = 0 then
      LChange.Kind := ckInsert
    else if LNewLength = 0 then
      LChange.Kind := ckDelete
    else if AGap = LNewLength then
      LChange.Kind := ckWrite
    else
      LChange.Kind := ckReplace;
    LList.Add(LChange);
  end;

begin
  AMore := False;
  AOriginalLength := 0;
  Result := nil;
  if ADocument = nil then
    Exit;
  LPatch := ADocument.CreatePatch;
  try
    AOriginalLength := LPatch.OriginalLength;
  finally
    LPatch.Free;
  end;
  LMemory := ADocument.ExportMemoryBuffer;
  LPieces := ADocument.ExportPieces;
  LList := TList<TChange>.Create;
  try
    LOut := 0;
    LCursor := 0;
    LNewLength := 0;
    LRegionStart := 0;
    SetLength(LNew, 0);
    for LPiece in LPieces do
    begin
      if LPiece.Source = hpsMemory then
      begin
        if LNewLength = 0 then
          LRegionStart := LOut;
        if LNewLength + LPiece.Length > MaxKeep then
          LPiece.Length := Max(0, MaxKeep - LNewLength);
        if LNewLength + LPiece.Length > Length(LNew) then
          SetLength(LNew, Max(Length(LNew) * 2, LNewLength + Integer(LPiece.Length)));
        if (LPiece.Length > 0) and (LPiece.SourceOffset + LPiece.Length <= Length(LMemory)) then
          Move(LMemory[LPiece.SourceOffset], LNew[LNewLength], LPiece.Length);
        Inc(LNewLength, Integer(LPiece.Length));
        Inc(LOut, LPiece.Length);
      end
      else
      begin
        if (LPiece.SourceOffset > LCursor) or (LNewLength > 0) then
        begin
          if LNewLength = 0 then
            LRegionStart := LOut;
          Emit(LPiece.SourceOffset - LCursor);
          LNewLength := 0;
        end;
        Inc(LOut, LPiece.Length);
        LCursor := LPiece.SourceOffset + LPiece.Length;
      end;
      if AMore then
        Break;
    end;
    if not AMore and ((AOriginalLength > LCursor) or (LNewLength > 0)) then
    begin
      if LNewLength = 0 then
        LRegionStart := LOut;
      Emit(AOriginalLength - LCursor);
    end;
    Result := MergeChanges(ADocument, LList.ToArray, AMergeGap);
  finally
    LList.Free;
    LPieces.Free;
  end;
end;

end.
