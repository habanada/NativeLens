// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeTimeline;

// Every time stamp a PE file carries (file header, debug directory, export
// directory, resources, load config, bound imports) plus the file system times,
// on one list sorted by time, with the contradictions marked. Tampered or
// fake-built files often disagree with themselves; a single odd stamp alone
// proves nothing (reproducible builds replace the stamp with a hash).

interface

uses
  System.SysUtils, NativeLens.PeTree;

type
  TTimeEntry = record
    Source: string;
    Raw: Cardinal;
    // False for 0, 0xFFFFFFFF and values that are no usable date
    Known: Boolean;
    Utc: TDateTime;
    Note: string;
  end;

  TTimeFinding = record
    // 1 notable, 2 contradiction
    Level: Integer;
    Text: string;
  end;

  TTimeline = record
    Entries: TArray<TTimeEntry>;
    Findings: TArray<TTimeFinding>;
  end;

function BuildTimeline(const AModel: TPeModel): TTimeline;
function TimeEntryText(const AEntry: TTimeEntry): string;

implementation

uses
  System.Classes, System.Math, System.DateUtils, System.IOUtils, System.Generics.Collections, System.Generics.Defaults;

const
  DebugTypeRepro = 16;
  OneDay = 1.0;
  // Windows NT 3.1 (1993); earlier stamps cannot come from a real build
  FirstPlausible = 33970.0;

function U32At(const AModel: TPeModel; const AOffset: Int64): Cardinal;
begin
  Result := 0;
  if (AOffset >= 0) and (AOffset + 4 <= Length(AModel.Bytes)) then
    Result := PCardinal(@AModel.Bytes[AOffset])^;
end;

function StampToDate(const AStamp: Cardinal; out ADate: TDateTime): Boolean;
begin
  Result := (AStamp <> 0) and (AStamp <> $FFFFFFFF);
  if Result then
    ADate := UnixToDateTime(AStamp, False);
end;

procedure AddEntry(const AList: TList<TTimeEntry>; const ASource: string; const AStamp: Cardinal;
  const ANote: string = '');
var
  LEntry: TTimeEntry;
begin
  LEntry.Source := ASource;
  LEntry.Raw := AStamp;
  LEntry.Note := ANote;
  LEntry.Utc := 0;
  LEntry.Known := StampToDate(AStamp, LEntry.Utc);
  if (AStamp = 0) and (LEntry.Note = '') then
    LEntry.Note := 'not set';
  if (AStamp = $FFFFFFFF) and (LEntry.Note = '') then
    LEntry.Note := 'placeholder value';
  AList.Add(LEntry);
end;

procedure AddFinding(const AList: TList<TTimeFinding>; const ALevel: Integer; const AText: string);
var
  LFinding: TTimeFinding;
begin
  LFinding.Level := ALevel;
  LFinding.Text := AText;
  AList.Add(LFinding);
end;

function TimeEntryText(const AEntry: TTimeEntry): string;
begin
  if AEntry.Known then
    Result := FormatDateTime('yyyy-mm-dd hh:nn:ss', AEntry.Utc) + ' UTC'
  else
    Result := '0x' + IntToHex(AEntry.Raw, 8);
  if AEntry.Note <> '' then
    Result := Result + '  (' + AEntry.Note + ')';
end;

function BuildTimeline(const AModel: TPeModel): TTimeline;
var
  LEntries: TList<TTimeEntry>;
  LFindings: TList<TTimeFinding>;
  LHeader, LStamp: Cardinal;
  LHeaderDate: TDateTime;
  LOffset: Int64;
  I, LCount: Integer;
  LType: Cardinal;
  LRepro, LHaveHeader: Boolean;
  LDebugSeen, LDebugDiffer: Boolean;
  LWrite, LCreate: TDateTime;
  LEntry: TTimeEntry;

  function DirOffset(const AIndex: Integer): Int64;
  begin
    Result := -1;
    if (AModel.DirCount > AIndex) and (AModel.DirRva[AIndex] <> 0) then
      Result := AModel.RvaToOffset(AModel.DirRva[AIndex]);
  end;

begin
  Result.Entries := nil;
  Result.Findings := nil;
  if (AModel = nil) or not AModel.Valid then
    Exit;
  LEntries := TList<TTimeEntry>.Create;
  LFindings := TList<TTimeFinding>.Create;
  try
    LHeader := U32At(AModel, AModel.PeOffset + 8);
    LHaveHeader := StampToDate(LHeader, LHeaderDate);
    AddEntry(LEntries, 'File header', LHeader);

    LRepro := False;
    LDebugSeen := False;
    LDebugDiffer := False;
    LOffset := DirOffset(6);
    if LOffset >= 0 then
    begin
      LCount := Min(Integer(AModel.DirSize[6] div 28), 16);
      for I := 0 to LCount - 1 do
      begin
        LStamp := U32At(AModel, LOffset + I * 28 + 4);
        LType := U32At(AModel, LOffset + I * 28 + 12);
        if LType = DebugTypeRepro then
        begin
          LRepro := True;
          AddEntry(LEntries, 'Debug entry ' + IntToStr(I), LStamp, 'reproducible build: a hash, not a date');
        end
        else
        begin
          AddEntry(LEntries, 'Debug entry ' + IntToStr(I), LStamp);
          if (LStamp <> 0) then
          begin
            LDebugSeen := True;
            if LStamp <> LHeader then
              LDebugDiffer := True;
          end;
        end;
      end;
    end;

    LOffset := DirOffset(0);
    if LOffset >= 0 then
      AddEntry(LEntries, 'Export directory', U32At(AModel, LOffset + 4));
    LOffset := DirOffset(2);
    if LOffset >= 0 then
      AddEntry(LEntries, 'Resource directory', U32At(AModel, LOffset + 4));
    LOffset := DirOffset(10);
    if LOffset >= 0 then
      AddEntry(LEntries, 'Load configuration', U32At(AModel, LOffset + 4));
    LOffset := DirOffset(11);
    if LOffset >= 0 then
    begin
      LCount := Min(Integer(AModel.DirSize[11] div 8), 32);
      for I := 0 to LCount - 1 do
      begin
        LStamp := U32At(AModel, LOffset + I * 8);
        if LStamp = 0 then
          Break;
        AddEntry(LEntries, 'Bound import ' + IntToStr(I), LStamp, 'time stamp of the bound DLL');
      end;
    end;

    // file system times of the file the model was read from
    if (AModel.FileName <> '') and not AModel.Mapped and TFile.Exists(AModel.FileName) then
    begin
      LWrite := TFile.GetLastWriteTimeUtc(AModel.FileName);
      LCreate := TFile.GetCreationTimeUtc(AModel.FileName);
      LEntry.Source := 'File last written';
      LEntry.Raw := 0;
      LEntry.Known := True;
      LEntry.Utc := LWrite;
      LEntry.Note := '';
      LEntries.Add(LEntry);
      LEntry.Source := 'File created on this disk';
      LEntry.Utc := LCreate;
      LEntries.Add(LEntry);
    end
    else
      LWrite := 0;

    // contradictions
    if not LHaveHeader then
    begin
      if LHeader = 0 then
        AddFinding(LFindings, 1, 'The file header has no time stamp (zeroed by a reproducible build or by a packer/cleaner).')
      else
        AddFinding(LFindings, 1, 'The file header time stamp is a placeholder (0xFFFFFFFF).');
    end
    else
    begin
      if LRepro then
        AddFinding(LFindings, 1, 'A reproducible-build marker is present: the header "time stamp" is a hash and means nothing as a date.')
      else
      begin
        if LHeaderDate > Now + OneDay then
          AddFinding(LFindings, 2, 'The compile time ' + FormatDateTime('yyyy-mm-dd', LHeaderDate) + ' lies in the future.');
        if LHeaderDate < FirstPlausible then
          AddFinding(LFindings, 2, 'The compile time ' + FormatDateTime('yyyy-mm-dd', LHeaderDate) +
            ' is before 1993: no Windows PE toolchain existed then (stamp edited?).');
        if LDebugSeen and LDebugDiffer then
          AddFinding(LFindings, 2, 'The debug directory time stamp differs from the file header time stamp: one of them was changed after linking.');
        if (LWrite > 0) and (LHeaderDate > LWrite + OneDay) then
          AddFinding(LFindings, 2, 'The file was last written before its own compile time: the stamp is later than the file.');
      end;
    end;
    for LEntry in LEntries do
      if LEntry.Known and (LEntry.Source = 'Export directory') and LHaveHeader and
        (LEntry.Utc <> LHeaderDate) and not LRepro then
        AddFinding(LFindings, 1, 'The export directory time stamp differs from the header time stamp.');

    LEntries.Sort(TComparer<TTimeEntry>.Construct(
      function(const ALeft, ARight: TTimeEntry): Integer
      begin
        // entries without a date go last
        if ALeft.Known <> ARight.Known then
          Exit(Ord(not ALeft.Known) - Ord(not ARight.Known));
        Result := CompareDateTime(ALeft.Utc, ARight.Utc);
      end));
    Result.Entries := LEntries.ToArray;
    Result.Findings := LFindings.ToArray;
  finally
    LFindings.Free;
    LEntries.Free;
  end;
end;

end.
