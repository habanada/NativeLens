// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.DisasmExport;

// Linear disassembly of the executable sections into a text file. It works on a copy of the bytes and reports its
// progress through IJobControl, so it can run on a worker thread while the window stays usable; a block that cannot
// be decoded is skipped (with a note in the file) instead of stopping the export.

interface

uses
  System.SysUtils, NativeLens.Disasm;

type
  // Implemented by the owner of a background job.
  IJobControl = interface
    ['{2E6A5B0C-7C1D-4F0B-9E3A-6D5B0F7A1C42}']
    procedure Report(const APercent: Integer);
    function Cancelled: Boolean;
  end;

  TExportSection = record
    Name: string;
    // where the code starts in the byte array, how many bytes, and the RVA of its first byte
    Start, Count: Int64;
    Rva: UInt64;
  end;

function ExportDisassembly(const ABytes: TBytes; const ASections: TArray<TExportSection>; const AImageBase: UInt64;
  const AArch: TDisasmArch; const AFileName: string; const AControl: IJobControl; const ACodeLimit: Int64;
  out ACount: Integer; out ALimited, ACancelled: Boolean; out AMessage: string): Boolean;

implementation

uses
  System.Classes, System.Math, System.StrUtils;

const
  Chunk = 65536;

function BytesHex(const ABytes: TBytes; const AMax: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Min(AMax, Length(ABytes)) - 1 do
    Result := Result + IfThen(I > 0, ' ', '') + IntToHex(ABytes[I], 2);
  if Length(ABytes) > AMax then
    Result := Result + ' ...';
end;

function ExportDisassembly(const ABytes: TBytes; const ASections: TArray<TExportSection>; const AImageBase: UInt64;
  const AArch: TDisasmArch; const AFileName: string; const AControl: IJobControl; const ACodeLimit: Int64;
  out ACount: Integer; out ALimited, ACancelled: Boolean; out AMessage: string): Boolean;
var
  LDisassembler: IDisassembler;
  LWriter: TStreamWriter;
  LLines: TArray<TDisasmLine>;
  LCode: TBytes;
  LSection: TExportSection;
  LPos, LEnd, LDone, LTotal, LWanted: Int64;
  LCount, LLast, J, LPercent, LLastPercent, LErrors: Integer;
begin
  Result := False;
  ACount := 0;
  ALimited := False;
  ACancelled := False;
  AMessage := '';
  LErrors := 0;
  LLastPercent := -1;
  try
    LDisassembler := CreateDisassemblerFor(AArch);
    if LDisassembler = nil then
    begin
      AMessage := Format('No disassembler backend can decode %s code (ARM needs capstone.dll)', [ArchName(AArch)]);
      Exit;
    end;
    LWanted := 0;
    for LSection in ASections do
      Inc(LWanted, Min(LSection.Count, Int64(Length(ABytes)) - LSection.Start));
    if LWanted <= 0 then
    begin
      AMessage := 'There is no code to export';
      Exit;
    end;
    LWanted := Min(LWanted, ACodeLimit);
    LTotal := 0;
    LWriter := TStreamWriter.Create(AFileName, False, TEncoding.UTF8);
    try
      for LSection in ASections do
      begin
        LEnd := Min(LSection.Start + LSection.Count, Int64(Length(ABytes)));
        if (LSection.Start < 0) or (LSection.Start >= LEnd) then
          Continue;
        LWriter.WriteLine('; section ' + LSection.Name);
        LPos := LSection.Start;
        while LPos < LEnd do
        begin
          if (AControl <> nil) and AControl.Cancelled then
          begin
            ACancelled := True;
            Break;
          end;
          if LTotal >= ACodeLimit then
          begin
            ALimited := True;
            Break;
          end;
          LCount := Integer(Min(Int64(Chunk), LEnd - LPos));
          SetLength(LCode, LCount);
          Move(ABytes[LPos], LCode[0], LCount);
          try
            LLines := LDisassembler.DisassembleArch(LCode, AImageBase + LSection.Rva + (LPos - LSection.Start), AArch, Chunk);
          except
            on E: Exception do
            begin
              // skip a block the decoder fails on, and say so
              Inc(LErrors);
              LWriter.WriteLine(Format('; block at file offset 0x%x skipped: %s', [LPos, E.Message]));
              Inc(LPos, LCount);
              Inc(LTotal, LCount);
              Continue;
            end;
          end;
          if Length(LLines) = 0 then
          begin
            Inc(LPos);
            Inc(LTotal);
            Continue;
          end;
          // the last instruction of a block may be cut off; it is decoded again with the next block
          LLast := Length(LLines);
          if LPos + LCount < LEnd then
            Dec(LLast);
          LDone := 0;
          for J := 0 to LLast - 1 do
          begin
            LWriter.WriteLine(Format('%.16x  %-30s  %s', [LLines[J].Address, BytesHex(LLines[J].Bytes, 10),
              LLines[J].Text]));
            Inc(LDone, LLines[J].Size);
            Inc(ACount);
          end;
          if LDone <= 0 then
            LDone := 1;
          Inc(LPos, LDone);
          Inc(LTotal, LDone);
          if AControl <> nil then
          begin
            LPercent := Integer(Min(Int64(99), (LTotal * 100) div LWanted));
            if LPercent <> LLastPercent then
            begin
              LLastPercent := LPercent;
              AControl.Report(LPercent);
            end;
          end;
        end;
        if ACancelled or ALimited then
          Break;
      end;
    finally
      LWriter.Free;
    end;
    if LErrors > 0 then
      AMessage := Format('%d block(s) could not be decoded and were skipped', [LErrors]);
    Result := True;
  except
    on E: Exception do
    begin
      AMessage := E.Message;
      Result := False;
    end;
  end;
end;

end.
