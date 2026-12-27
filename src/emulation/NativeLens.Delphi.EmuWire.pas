// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EmuWire;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// The file in which the worker program (apps\NativeLens.EmuWorker) hands the result of an interpreted loader back to the program that started it. Binary, little endian:
//   'NLEW', version 1, Stop, Steps (int64), ImageBase64 (uint64), EntryRVA, OepRVA, Note (UTF-8 with a length), Image (length and bytes), Imports (count; per import Module, Name, Ordinal, SlotRVA).
// The reader checks every length against what is left in the file, so a damaged or hostile file cannot make it allocate or read more than the file holds.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Emu.X86;

procedure EmuResultSave(const AResult: TEmuResult; const AFileName: string);

// False when the file is not a result file of this version or is cut off
function EmuResultLoad(const AFileName: string; out AResult: TEmuResult): Boolean;

implementation

const
  Magic = $574C454E;      // 'NLEW'
  Version = 3;       // 3: engine name, audit log of the advanced engine, ImportsTruncated
  MaxAudit = 1200;
  MaxImage = $10000000;   // the interpreters accept images up to 256 MB
  MaxText = 4096;
  MaxImports = 65536;

procedure PutInt(AStream: TStream; AValue: Int64; ASize: Integer);
var
  LBytes: array[0..7] of Byte;
  I: Integer;
begin
  for I := 0 to ASize - 1 do
    LBytes[I] := Byte(AValue shr (8 * I));
  AStream.WriteBuffer(LBytes[0], ASize);
end;

procedure PutText(AStream: TStream; const AText: string);
var
  LBytes: TBytes;
begin
  LBytes := TEncoding.UTF8.GetBytes(AText);
  if Length(LBytes) > MaxText then SetLength(LBytes, MaxText);
  PutInt(AStream, Length(LBytes), 4);
  if Length(LBytes) > 0 then AStream.WriteBuffer(LBytes[0], Length(LBytes));
end;

procedure EmuResultSave(const AResult: TEmuResult; const AFileName: string);
var
  LStream: TFileStream;
  I, LFirst: Integer;
begin
  LStream := TFileStream.Create(AFileName, fmCreate);
  try
    PutInt(LStream, Magic, 4);
    PutInt(LStream, Version, 4);
    PutInt(LStream, Ord(AResult.Stop), 4);
    PutInt(LStream, AResult.Steps, 8);
    PutInt(LStream, Int64(AResult.ImageBase64), 8);
    PutInt(LStream, AResult.ImageBase, 4);
    PutInt(LStream, AResult.EntryRVA, 4);
    PutInt(LStream, AResult.OepRVA, 4);
    PutText(LStream, AResult.Note);
    PutInt(LStream, Length(AResult.Image), 4);
    if Length(AResult.Image) > 0 then LStream.WriteBuffer(AResult.Image[0], Length(AResult.Image));
    PutInt(LStream, Length(AResult.Imports), 4);
    for I := 0 to High(AResult.Imports) do
    begin
      PutText(LStream, AResult.Imports[I].Module);
      PutText(LStream, AResult.Imports[I].Name);
      PutInt(LStream, AResult.Imports[I].Ordinal, 4);
      PutInt(LStream, AResult.Imports[I].SlotRVA, 4);
    end;
    // the programs that a capture run found in memory
    PutInt(LStream, Length(AResult.Captures), 4);
    for I := 0 to High(AResult.Captures) do
    begin
      if I < Length(AResult.CaptureNotes) then PutText(LStream, AResult.CaptureNotes[I]) else PutText(LStream, '');
      PutInt(LStream, Length(AResult.Captures[I]), 4);
      if Length(AResult.Captures[I]) > 0 then LStream.WriteBuffer(AResult.Captures[I][0], Length(AResult.Captures[I]));
    end;
    // version 3: which engine, what its audit log said
    PutText(LStream, AResult.Engine);
    PutInt(LStream, Ord(AResult.ImportsTruncated), 1);
    // the last events only when the log is longer than the reader takes; the others count as dropped
    LFirst := Length(AResult.AuditLog) - MaxAudit;
    if LFirst < 0 then LFirst := 0;
    PutInt(LStream, Int64(AResult.AuditDropped) + LFirst, 8);
    PutInt(LStream, Length(AResult.AuditLog) - LFirst, 4);
    for I := LFirst to High(AResult.AuditLog) do
      PutText(LStream, AResult.AuditLog[I]);
  finally
    LStream.Free;
  end;
end;

type
  TReader = record
    Stream: TStream;
    Ok: Boolean;
  end;

function GetInt(var AReader: TReader; ASize: Integer): Int64;
var
  LBytes: array[0..7] of Byte;
  I: Integer;
begin
  Result := 0;
  if not AReader.Ok then Exit;
  if AReader.Stream.Size - AReader.Stream.Position < ASize then
  begin
    AReader.Ok := False;
    Exit;
  end;
  AReader.Stream.ReadBuffer(LBytes[0], ASize);
  for I := ASize - 1 downto 0 do
    Result := (Result shl 8) or LBytes[I];
end;

function GetText(var AReader: TReader): string;
var
  LLength: Integer;
  LBytes: TBytes;
begin
  Result := '';
  LLength := Integer(GetInt(AReader, 4));
  if (not AReader.Ok) or (LLength < 0) or (LLength > MaxText) or (AReader.Stream.Size - AReader.Stream.Position < LLength) then
  begin
    AReader.Ok := False;
    Exit;
  end;
  SetLength(LBytes, LLength);
  if LLength > 0 then AReader.Stream.ReadBuffer(LBytes[0], LLength);
  Result := TEncoding.UTF8.GetString(LBytes);
end;

function EmuResultLoad(const AFileName: string; out AResult: TEmuResult): Boolean;
var
  LStream: TFileStream;
  LReader: TReader;
  LLength, LCount, I: Integer;
  LStop: Integer;
begin
  Result := False;
  AResult := Default(TEmuResult);
  if not FileExists(AFileName) then Exit;
  LStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
  try
    LReader.Stream := LStream;
    LReader.Ok := True;
    if (GetInt(LReader, 4) <> Magic) or (GetInt(LReader, 4) <> Version) then Exit;
    LStop := Integer(GetInt(LReader, 4));
    if (LStop < Ord(Low(TEmuStop))) or (LStop > Ord(High(TEmuStop))) then Exit;
    AResult.Stop := TEmuStop(LStop);
    AResult.Steps := GetInt(LReader, 8);
    AResult.ImageBase64 := UInt64(GetInt(LReader, 8));
    AResult.ImageBase := Cardinal(GetInt(LReader, 4));
    AResult.EntryRVA := Cardinal(GetInt(LReader, 4));
    AResult.OepRVA := Cardinal(GetInt(LReader, 4));
    AResult.Note := GetText(LReader);
    LLength := Integer(GetInt(LReader, 4));
    if (not LReader.Ok) or (LLength < 0) or (LLength > MaxImage) or (LStream.Size - LStream.Position < LLength) then Exit;
    SetLength(AResult.Image, LLength);
    if LLength > 0 then LStream.ReadBuffer(AResult.Image[0], LLength);
    LCount := Integer(GetInt(LReader, 4));
    // an import takes at least 16 bytes in the file
    if (not LReader.Ok) or (LCount < 0) or (LCount > MaxImports) or (Int64(LCount) * 16 > LStream.Size - LStream.Position) then Exit;
    SetLength(AResult.Imports, LCount);
    for I := 0 to LCount - 1 do
    begin
      AResult.Imports[I].Module := GetText(LReader);
      AResult.Imports[I].Name := GetText(LReader);
      AResult.Imports[I].Ordinal := Integer(GetInt(LReader, 4));
      AResult.Imports[I].SlotRVA := Cardinal(GetInt(LReader, 4));
      if not LReader.Ok then Exit;
    end;
    LCount := Integer(GetInt(LReader, 4));
    if (not LReader.Ok) or (LCount < 0) or (LCount > 16) then Exit;
    SetLength(AResult.Captures, LCount);
    SetLength(AResult.CaptureNotes, LCount);
    for I := 0 to LCount - 1 do
    begin
      AResult.CaptureNotes[I] := GetText(LReader);
      LLength := Integer(GetInt(LReader, 4));
      if (not LReader.Ok) or (LLength < 0) or (LLength > MaxImage) or (LStream.Size - LStream.Position < LLength) then Exit;
      SetLength(AResult.Captures[I], LLength);
      if LLength > 0 then LStream.ReadBuffer(AResult.Captures[I][0], LLength);
    end;
    AResult.Engine := GetText(LReader);
    AResult.ImportsTruncated := GetInt(LReader, 1) <> 0;
    AResult.AuditDropped := UInt64(GetInt(LReader, 8));
    LCount := Integer(GetInt(LReader, 4));
    if (not LReader.Ok) or (LCount < 0) or (LCount > MaxAudit) or (Int64(LCount) * 4 > LStream.Size - LStream.Position) then Exit;
    SetLength(AResult.AuditLog, LCount);
    for I := 0 to LCount - 1 do
      AResult.AuditLog[I] := GetText(LReader);
    Result := LReader.Ok;
  finally
    LStream.Free;
  end;
end;

end.
