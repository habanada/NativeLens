// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PatchCheck;

// Safety data for the patch files of the hex editor. The component's patch format only holds insert and delete
// operations and the length of the file it was made for; two different builds of the same size cannot be told apart.
// This unit adds the hash of the base file and the bytes every delete removes to the JSON (the component ignores
// unknown keys, so older readers still load the file), and it checks a patch against a file before it is applied:
// every operation is replayed on a copy and listed with its offset.

interface

uses
  System.SysUtils, NimbusForms.HexEditor.Patch;

type
  TPatchOpPreview = record
    Kind: string;
    Offset: Int64;
    Size: Int64;
    // the first bytes that are written or removed
    Detail: string;
    // empty when the operation fits
    Problem: string;
  end;

  TPatchPreview = record
    Rows: TArray<TPatchOpPreview>;
    // operations that do not fit the file
    Problems: Integer;
    // the patch carries a hash of its base file
    HashChecked: Boolean;
    HashMatches: Boolean;
    LengthMatches: Boolean;
    // True when nothing speaks against applying the patch
    Fits: Boolean;
    Text: string;
  end;

// The JSON of the patch plus BaseSha256 (of ABase, the file the patch was made for) and OldData (base64) for every
// delete operation.
function PatchJsonWithCheckData(const APatch: THexPatchFile; const ABase: TBytes): string;

// ADisk: the file the patch is meant for (its hash is compared); ACurrent: the bytes the patch will be applied to.
function PreviewPatch(const AJson: string; const APatch: THexPatchFile; const ADisk, ACurrent: TBytes): TPatchPreview;

function Sha256Hex(const ABytes: TBytes): string;

implementation

uses
  System.Classes, System.Hash, System.JSON, System.NetEncoding, System.Math;

const
  KeyBaseHash = 'BaseSha256';
  KeyOldData = 'OldData';
  KeyOperations = 'Operations';
  MaxSimulatedBytes = 256 * 1024 * 1024;
  MaxListedRows = 24;

function Sha256Hex(const ABytes: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  if Length(ABytes) > 0 then
    LHash.Update(ABytes, Length(ABytes));
  Result := LowerCase(LHash.HashAsString);
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := Length(A) = Length(B);
  if Result and (Length(A) > 0) then
    Result := CompareMem(@A[0], @B[0], Length(A));
end;

function HexPreview(const ABytes: TBytes; const AMax: Integer = 12): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Min(Length(ABytes), AMax) - 1 do
    Result := Result + IntToHex(ABytes[I], 2) + ' ';
  Result := Trim(Result);
  if Length(ABytes) > AMax then
    Result := Result + ' ...';
end;

function Base64Of(const ABytes: TBytes): string;
var
  LEncoding: TBase64Encoding;
begin
  LEncoding := TBase64Encoding.Create(0);
  try
    Result := LEncoding.EncodeBytesToString(ABytes);
  finally
    LEncoding.Free;
  end;
end;

function BytesOfBase64(const AText: string): TBytes;
var
  LEncoding: TBase64Encoding;
begin
  LEncoding := TBase64Encoding.Create(0);
  try
    Result := LEncoding.DecodeStringToBytes(AText);
  finally
    LEncoding.Free;
  end;
end;

// Replays the operations in order on a copy of ABase (the way the editor applies them). AExpected holds, per
// operation, the bytes a delete is supposed to remove (nil = not known); AOld returns what was really there.
procedure Replay(const ABase: TBytes; const APatch: THexPatchFile; const AExpected: TArray<TBytes>;
  out ARows: TArray<TPatchOpPreview>; out AOld: TArray<TBytes>);
var
  LDoc, LRemoved: TBytes;
  I: Integer;
  LOp: THexPatchOperation;
  LRow: TPatchOpPreview;
  LOffset, LSize, LLength: Int64;
begin
  LDoc := Copy(ABase);
  SetLength(ARows, APatch.Operations.Count);
  SetLength(AOld, APatch.Operations.Count);
  for I := 0 to APatch.Operations.Count - 1 do
  begin
    LOp := APatch.Operations[I];
    LRow := Default(TPatchOpPreview);
    LRow.Offset := LOp.Offset;
    LOffset := LOp.Offset;
    LLength := Length(LDoc);
    case LOp.OperationType of
      hpoInsert:
        begin
          LRow.Kind := 'insert';
          LSize := Length(LOp.Data);
          LRow.Size := LSize;
          LRow.Detail := HexPreview(LOp.Data);
          if (LOffset < 0) or (LOffset > LLength) then
            LRow.Problem := Format('the offset lies behind the end of the file (0x%x bytes)', [LLength])
          else if LSize > 0 then
          begin
            SetLength(LDoc, LLength + LSize);
            if LLength > LOffset then
              Move(LDoc[LOffset], LDoc[LOffset + LSize], LLength - LOffset);
            Move(LOp.Data[0], LDoc[LOffset], LSize);
          end;
        end;
      hpoDelete:
        begin
          LRow.Kind := 'delete';
          LSize := LOp.Length;
          LRow.Size := LSize;
          if (LOffset < 0) or (LSize < 0) or (LOffset + LSize > LLength) then
            LRow.Problem := Format('the range reaches behind the end of the file (0x%x bytes)', [LLength])
          else
          begin
            LRemoved := Copy(LDoc, LOffset, LSize);
            AOld[I] := LRemoved;
            LRow.Detail := HexPreview(LRemoved);
            if (I < Length(AExpected)) and (AExpected[I] <> nil) and not SameBytes(AExpected[I], LRemoved) then
              LRow.Problem := 'these bytes differ from the ones the patch was made against (it expects ' +
                HexPreview(AExpected[I]) + ')';
            if LSize > 0 then
            begin
              if LLength > LOffset + LSize then
                Move(LDoc[LOffset + LSize], LDoc[LOffset], LLength - LOffset - LSize);
              SetLength(LDoc, LLength - LSize);
            end;
          end;
        end;
      hpoWrite:
        begin
          LRow.Kind := 'write';
          LSize := Length(LOp.Data);
          LRow.Size := LSize;
          LRow.Detail := HexPreview(LOp.Data);
          if (LOffset < 0) or (LOffset + LSize > LLength) then
            LRow.Problem := Format('the range reaches behind the end of the file (0x%x bytes)', [LLength])
          else if LSize > 0 then
          begin
            AOld[I] := Copy(LDoc, LOffset, LSize);
            Move(LOp.Data[0], LDoc[LOffset], LSize);
          end;
        end;
    end;
    ARows[I] := LRow;
  end;
end;

function PatchJsonWithCheckData(const APatch: THexPatchFile; const ABase: TBytes): string;
var
  LRoot: TJSONObject;
  LOps: TJSONArray;
  LRows: TArray<TPatchOpPreview>;
  LOld: TArray<TBytes>;
  I: Integer;
  LValue: TJSONValue;
begin
  Result := THexPatchSerializer.ToJson(APatch);
  LValue := TJSONObject.ParseJSONValue(Result);
  if not (LValue is TJSONObject) then
  begin
    LValue.Free;
    Exit;
  end;
  LRoot := TJSONObject(LValue);
  try
    LRoot.AddPair(KeyBaseHash, Sha256Hex(ABase));
    if (Length(ABase) <= MaxSimulatedBytes) and LRoot.TryGetValue<TJSONArray>(KeyOperations, LOps) then
    begin
      Replay(ABase, APatch, nil, LRows, LOld);
      for I := 0 to Min(LOps.Count, Length(LOld)) - 1 do
        if (APatch.Operations[I].OperationType = hpoDelete) and (LOld[I] <> nil) and (LOps.Items[I] is TJSONObject) then
          TJSONObject(LOps.Items[I]).AddPair(KeyOldData, Base64Of(LOld[I]));
    end;
    Result := LRoot.Format(2);
  finally
    LRoot.Free;
  end;
end;

function PreviewPatch(const AJson: string; const APatch: THexPatchFile; const ADisk, ACurrent: TBytes): TPatchPreview;
var
  LValue: TJSONValue;
  LRoot: TJSONObject;
  LOps: TJSONArray;
  LElement: TJSONValue;
  LExpected: TArray<TBytes>;
  LOld: TArray<TBytes>;
  LText, LHash: string;
  LIndex, I: Integer;
  LLines: TStringList;
  LRow: TPatchOpPreview;
begin
  Result := Default(TPatchPreview);
  Result.LengthMatches := APatch.OriginalLength = Length(ACurrent);
  SetLength(LExpected, APatch.Operations.Count);
  LHash := '';
  LValue := TJSONObject.ParseJSONValue(AJson);
  try
    if LValue is TJSONObject then
    begin
      LRoot := TJSONObject(LValue);
      if LRoot.TryGetValue<string>(KeyBaseHash, LHash) and (LHash <> '') then
      begin
        Result.HashChecked := True;
        Result.HashMatches := SameText(LHash, Sha256Hex(ADisk));
      end;
      if LRoot.TryGetValue<TJSONArray>(KeyOperations, LOps) then
      begin
        // the same counting as the component's reader: only objects are operations
        LIndex := 0;
        for LElement in LOps do
          if LElement is TJSONObject then
          begin
            if (LIndex < Length(LExpected)) and TJSONObject(LElement).TryGetValue<string>(KeyOldData, LText) then
              try
                LExpected[LIndex] := BytesOfBase64(LText);
              except
                LExpected[LIndex] := nil;
              end;
            Inc(LIndex);
          end;
      end;
    end;
  finally
    LValue.Free;
  end;

  if Length(ACurrent) <= MaxSimulatedBytes then
    Replay(ACurrent, APatch, LExpected, Result.Rows, LOld)
  else
    SetLength(Result.Rows, 0);
  for LRow in Result.Rows do
    if LRow.Problem <> '' then
      Inc(Result.Problems);

  Result.Fits := (Result.Problems = 0) and Result.LengthMatches and
    (not Result.HashChecked or Result.HashMatches);

  LLines := TStringList.Create;
  try
    if Result.Fits then
      LLines.Add('Nothing speaks against this patch.')
    else
      LLines.Add('This patch does NOT fit this file.');
    if Result.HashChecked then
    begin
      if Result.HashMatches then
        LLines.Add('Base file: the SHA-256 matches the file the patch was made for.')
      else
        LLines.Add('Base file: the SHA-256 differs - the patch was made for another file (same name or size is not enough).');
    end
    else
      LLines.Add('Base file: the patch has no hash (made by an older version); only the length and the ranges are checked.');
    if not Result.LengthMatches then
      LLines.Add(Format('Length: the patch was made for %d bytes, this file has %d.',
        [APatch.OriginalLength, Length(ACurrent)]));
    LLines.Add(Format('%d operation(s), %d that do not fit:', [APatch.Operations.Count, Result.Problems]));
    for I := 0 to Min(Length(Result.Rows), MaxListedRows) - 1 do
    begin
      LRow := Result.Rows[I];
      LText := Format('  %s at 0x%x, %d byte(s): %s', [LRow.Kind, LRow.Offset, LRow.Size, LRow.Detail]);
      if LRow.Problem <> '' then
        LText := LText + '  <-- ' + LRow.Problem;
      LLines.Add(LText);
    end;
    if Length(Result.Rows) > MaxListedRows then
      LLines.Add(Format('  ... and %d more', [Length(Result.Rows) - MaxListedRows]));
    Result.Text := Trim(LLines.Text);
  finally
    LLines.Free;
  end;
end;

end.
