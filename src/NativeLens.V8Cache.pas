// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.V8Cache;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

// V8 code cache ("JSC", bytenode, the cache of an Electron or Node program): the compiled form of JavaScript. The source text is not in it, but the constants of the code are:
// names, texts, paths, commands. This unit recognises the file by its header and reads those texts. Nothing is run.
//
// The header (little-endian words, as seen in files of V8 builds with a read-only snapshot checksum): [0] magic = 0xC0DE0000 xor a number of the V8 build, [4] hash of the V8
// version, [8] hash of the source (its length), [12] hash of the flags, [16] checksum of the read-only snapshot, [20] length of the payload, [24] checksum; the payload follows after
// 32 bytes. Older builds have no checksum of the snapshot and a header of 28 bytes. The test is the magic (upper 16 bits) together with a payload length that matches the size
// of the file; the position of the length field is tried at the known places.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TV8CacheInfo = record
    HeaderSize: Integer;
    // the number that the magic carries below 0xC0DE0000 (it belongs to the V8 build)
    BuildNumber: Cardinal;
    VersionHash: Cardinal;
    SourceHash: Cardinal;
    FlagHash: Cardinal;
    PayloadLength: Cardinal;
  end;

function DetectV8Cache(const ABytes: TBytes; out AInfo: TV8CacheInfo): Boolean;
// The readable texts of the payload (runs of printable characters of AMinLength or more), each once, in the order of their first place; at most AMax.
function V8CacheStrings(const ABytes: TBytes; const AInfo: TV8CacheInfo; const AMinLength, AMax: Integer): TArray<string>;
// A short description for a report: "V8 code cache, header 32 bytes, build 0x06BA, ...".
function V8CacheText(const AInfo: TV8CacheInfo): string;

implementation

function U32(const B: TBytes; const P: Integer): Cardinal;
begin
  if (P < 0) or (P + 4 > Length(B)) then
    Exit(0);
  Result := B[P] or (Cardinal(B[P + 1]) shl 8) or (Cardinal(B[P + 2]) shl 16) or (Cardinal(B[P + 3]) shl 24);
end;

function DetectV8Cache(const ABytes: TBytes; out AInfo: TV8CacheInfo): Boolean;
var
  LOffset: Integer;
  LLengths: array[0..3] of Integer;
  I: Integer;
begin
  AInfo := Default(TV8CacheInfo);
  Result := False;
  if Length(ABytes) < 64 then
    Exit;
  if (U32(ABytes, 0) shr 16) <> $C0DE then
    Exit;
  LLengths[0] := 12;
  LLengths[1] := 16;
  LLengths[2] := 20;
  LLengths[3] := 24;
  for I := 0 to 3 do
  begin
    LOffset := LLengths[I];
    // the header ends 12 bytes after the length field
    if Int64(U32(ABytes, LOffset)) = Int64(Length(ABytes)) - (LOffset + 12) then
    begin
      AInfo.HeaderSize := LOffset + 12;
      AInfo.BuildNumber := U32(ABytes, 0) and $FFFF;
      AInfo.VersionHash := U32(ABytes, 4);
      AInfo.SourceHash := U32(ABytes, 8);
      AInfo.FlagHash := U32(ABytes, 12);
      AInfo.PayloadLength := U32(ABytes, LOffset);
      Exit(True);
    end;
  end;
end;

function V8CacheStrings(const ABytes: TBytes; const AInfo: TV8CacheInfo; const AMinLength, AMax: Integer): TArray<string>;
var
  I, K, LStart: Integer;
  LText: string;
  LSeen: TStringList;
  C: Byte;
begin
  Result := nil;
  LSeen := TStringList.Create;
  try
    LSeen.Sorted := True;
    LSeen.Duplicates := dupIgnore;
    LStart := -1;
    for I := AInfo.HeaderSize to Length(ABytes) do
    begin
      if I < Length(ABytes) then
        C := ABytes[I]
      else
        C := 0;
      if (C >= $20) and (C <= $7E) then
      begin
        if LStart < 0 then
          LStart := I;
        Continue;
      end;
      if (LStart >= 0) and (I - LStart >= AMinLength) then
      begin
        SetLength(LText, I - LStart);
        for K := 0 to I - LStart - 1 do
          LText[K + 1] := Char(ABytes[LStart + K]);
        if LSeen.IndexOf(LText) < 0 then
        begin
          LSeen.Add(LText);
          SetLength(Result, Length(Result) + 1);
          Result[High(Result)] := LText;
          if Length(Result) >= AMax then
            Exit;
        end;
      end;
      LStart := -1;
    end;
  finally
    LSeen.Free;
  end;
end;

function V8CacheText(const AInfo: TV8CacheInfo): string;
begin
  Result := Format('V8 code cache (compiled JavaScript), header %d bytes, build number 0x%.4X, version hash 0x%.8X, source hash 0x%.8X (the length of the source: %d), flag hash 0x%.8X, payload %d bytes',
    [AInfo.HeaderSize, AInfo.BuildNumber, AInfo.VersionHash, AInfo.SourceHash, AInfo.SourceHash, AInfo.FlagHash, AInfo.PayloadLength]);
end;

end.
