// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Capture;

// Saves evidence of a suspicious process right away: memory regions that look injected, PE images found in
// memory without a file (reflective loads, .NET assemblies loaded from bytes) and files of suspicious
// modules. Every capture is one folder with the raw data and capture.json that says where each piece came
// from. Short-lived findings are gone later, so this runs the moment a rule fires.

interface

uses
  System.SysUtils, System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Snapshots,
  NativeLens.Memory;

type
  TCaptureRequest = record
    Identity: TNativeProcessIdentity;
    ImageName: string;
    ImagePath: string;
    CommandLine: string;
    ParentName: string;
    ParentPid: UInt64;
    // 'auto' or 'manual'
    Trigger: string;
    RuleId: string;
    Severity: string;
    Score: Integer;
    Reason: string;
    // Empty: the memory map is read here.
    Memory: TMemoryList;
    Threads: TArray<TNativeThreadInfo>;
    // Files copied as they are (modules found by a rule).
    ModulePaths: TArray<string>;
    // Look for PE headers inside private and unnamed mapped memory.
    ScanForImages: Boolean;
    // Upper limit of bytes read for the PE search and bytes saved (0 = default).
    MaxBytes: UInt64;
  end;

  TCaptureResult = record
    Saved: Boolean;
    Folder: string;
    JsonFile: string;
    Message: string;
    Items: Integer;
    PeImages: Integer;
    DotNetImages: Integer;
    OwnCopies: Integer;
    Bytes: UInt64;
  end;

// Folder that holds all captures.
function CaptureRoot: string;
// Reads and writes only; safe to call from a worker thread.
function CaptureEvidence(const ARequest: TCaptureRequest): TCaptureResult;

implementation

uses
  Winapi.Windows, System.Classes, System.Math, System.IOUtils, System.JSON, System.Hash, System.SyncObjs,
  System.StrUtils, System.DateUtils,
  NativeLens.Layout, NativeLens.ProcInfo;

const
  PageSize = 4096;
  ChunkSize = 1024 * 1024;
  MaxRegionBytes = 16 * 1024 * 1024;
  DefaultMaxBytes = 128 * 1024 * 1024;
  MaxRegions = 24;
  MaxImages = 8;
  MaxModules = 8;
  MaxPerProcess = 4;
  MinSecondsBetween = 5;
  MaxCaptureStore = Int64(1024) * 1024 * 1024;
  MemCommit = $1000;
  MemPrivate = $20000;
  MemMapped = $40000;
  MemImage = $1000000;
  MaxStrings = 24;

type
  TFoundImage = record
    Address: UInt64;
    RegionBase: UInt64;
    Size: UInt64;
    Machine: Word;
    Stamp: Cardinal;
    Entry: Cardinal;
    Sections: Word;
    DotNet: Boolean;
    // same build as the file of the process itself (a copy of its own image, for example in a managed heap)
    OwnCopy: Boolean;
  end;

  TSavedItem = record
    Kind: string;
    FileName: string;
    Base: UInt64;
    Size: UInt64;
    Saved: UInt64;
    Truncated: Boolean;
    Unreadable: Integer;
    Sha256: string;
    Entropy: Double;
    HeaderHex: string;
    Strings: TArray<string>;
    Row: TMemoryRow;
    HasRow: Boolean;
    Image: TFoundImage;
    HasImage: Boolean;
  end;

var
  GLock: TCriticalSection;
  GSeen: TDictionary<string, Boolean>;
  GPerProcess: TDictionary<string, Integer>;
  GLastTick: UInt64;

function CaptureRoot: string;
begin
  Result := ExtractFilePath(LayoutFileName) + 'captures';
end;

function Hex(const AValue: UInt64): string;
begin
  Result := '0x' + IntToHex(AValue, 1);
end;

function FileTimeText(const AFileTime: Int64): string;
begin
  if AFileTime <= 0 then
    Exit('');
  Result := FormatDateTime('yyyy-mm-dd"T"hh:nn:ss"Z"', EncodeDate(1601, 1, 1) + AFileTime / 864000000000.0);
end;

function SafeName(const AName: string): string;
var
  I: Integer;
begin
  Result := AName;
  for I := 1 to Length(Result) do
    if CharInSet(Result[I], ['\', '/', ':', '*', '?', '"', '<', '>', '|', ' ']) or (Ord(Result[I]) < 32) then
      Result[I] := '_';
  if Result = '' then
    Result := 'process';
end;

function ProtectText(const AProtect: Cardinal): string;
begin
  Result := MemoryProtectText(AProtect);
end;

{ ---------------------------------------------------------------- reading }

// Reads a block; pages that cannot be read stay zero and are counted.
function ReadBlock(const AProcess: THandle; const AAddress: UInt64; const ASize: Integer; var ABuffer: TBytes;
  out AUnreadable: Integer): Boolean;
var
  LRead: SIZE_T;
  LOffset, LPart: Integer;
begin
  AUnreadable := 0;
  SetLength(ABuffer, ASize);
  if ASize <= 0 then
    Exit(False);
  if ReadProcessMemory(AProcess, Pointer(NativeUInt(AAddress)), @ABuffer[0], ASize, LRead) and
    (Integer(LRead) = ASize) then
    Exit(True);
  FillChar(ABuffer[0], ASize, 0);
  LOffset := 0;
  Result := False;
  while LOffset < ASize do
  begin
    LPart := Min(PageSize, ASize - LOffset);
    if ReadProcessMemory(AProcess, Pointer(NativeUInt(AAddress + UInt64(LOffset))), @ABuffer[LOffset], LPart,
      LRead) and (Integer(LRead) = LPart) then
      Result := True
    else
    begin
      FillChar(ABuffer[LOffset], LPart, 0);
      Inc(AUnreadable);
    end;
    Inc(LOffset, LPart);
  end;
end;

function HashOfBytes(const ABuffer: TBytes): string;
var
  LHash: THashSHA2;
begin
  LHash := THashSHA2.Create;
  if Length(ABuffer) > 0 then
    LHash.Update(ABuffer, Length(ABuffer));
  Result := LHash.HashAsString;
end;

function Rd16(const ABuffer: TBytes; const AAt: Integer): Word;
begin
  Result := ABuffer[AAt] or (Word(ABuffer[AAt + 1]) shl 8);
end;

function Rd32(const ABuffer: TBytes; const AAt: Integer): Cardinal;
begin
  Result := ABuffer[AAt] or (Cardinal(ABuffer[AAt + 1]) shl 8) or (Cardinal(ABuffer[AAt + 2]) shl 16) or
    (Cardinal(ABuffer[AAt + 3]) shl 24);
end;

// A PE header at ABuffer[AAt]; the whole header must lie inside the buffer.
function ParsePeHeader(const ABuffer: TBytes; const AAt: Integer; out AImage: TFoundImage): Boolean;
var
  LPe, LOpt, LDirs, LDirBase: Integer;
  LMagic: Word;
begin
  Result := False;
  AImage := Default(TFoundImage);
  if (AAt < 0) or (AAt + $200 > Length(ABuffer)) then
    Exit;
  if (ABuffer[AAt] <> Ord('M')) or (ABuffer[AAt + 1] <> Ord('Z')) then
    Exit;
  LPe := Integer(Rd32(ABuffer, AAt + $3C));
  if (LPe < $40) or (LPe > $400) or (AAt + LPe + $100 > Length(ABuffer)) then
    Exit;
  if Rd32(ABuffer, AAt + LPe) <> $00004550 then
    Exit;
  AImage.Machine := Rd16(ABuffer, AAt + LPe + 4);
  AImage.Sections := Rd16(ABuffer, AAt + LPe + 6);
  AImage.Stamp := Rd32(ABuffer, AAt + LPe + 8);
  if not ((AImage.Machine = $14C) or (AImage.Machine = $8664) or (AImage.Machine = $AA64) or (AImage.Machine = $1C4)) or
    (AImage.Sections = 0) or (AImage.Sections > 96) then
    Exit;
  LOpt := AAt + LPe + 24;
  LMagic := Rd16(ABuffer, LOpt);
  if (LMagic <> $10B) and (LMagic <> $20B) then
    Exit;
  AImage.Entry := Rd32(ABuffer, LOpt + 16);
  AImage.Size := Rd32(ABuffer, LOpt + 56);
  if (AImage.Size < $1000) or (AImage.Size > $20000000) then
    Exit;
  if LMagic = $20B then
  begin
    LDirs := Integer(Rd32(ABuffer, LOpt + 108));
    LDirBase := LOpt + 112;
  end
  else
  begin
    LDirs := Integer(Rd32(ABuffer, LOpt + 92));
    LDirBase := LOpt + 96;
  end;
  if (LDirs > 14) and (LDirBase + 15 * 8 <= Length(ABuffer)) then
    AImage.DotNet := Rd32(ABuffer, LDirBase + 14 * 8) <> 0;
  Result := True;
end;

{ ---------------------------------------------------------------- analysis helpers }

function ShannonEntropy(const ACounts: array of UInt64; const ATotal: UInt64): Double;
var
  I: Integer;
  P: Double;
begin
  Result := 0;
  if ATotal = 0 then
    Exit;
  for I := 0 to 255 do
    if ACounts[I] > 0 then
    begin
      P := ACounts[I] / ATotal;
      Result := Result - P * Log2(P);
    end;
end;

function HeaderText(const ABuffer: TBytes; const ACount: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to Min(ACount, Length(ABuffer)) - 1 do
    Result := Result + IntToHex(ABuffer[I], 2);
end;

// Printable ASCII and UTF-16 runs of the first block, for a quick look before opening the dump.
function ExtractStrings(const ABuffer: TBytes; const ALength: Integer): TArray<string>;
const
  MinLen = 8;
  MaxLen = 120;
var
  LList: TList<string>;
  I, LStart: Integer;
  LText: string;
begin
  LList := TList<string>.Create;
  try
    I := 0;
    LStart := -1;
    while (I < ALength) and (LList.Count < MaxStrings) do
    begin
      if (ABuffer[I] >= 32) and (ABuffer[I] < 127) then
      begin
        if LStart < 0 then
          LStart := I;
      end
      else
      begin
        if (LStart >= 0) and (I - LStart >= MinLen) then
        begin
          LText := TEncoding.ANSI.GetString(ABuffer, LStart, Min(I - LStart, MaxLen));
          LList.Add(LText);
        end;
        LStart := -1;
      end;
      Inc(I);
    end;
    if (LStart >= 0) and (ALength - LStart >= MinLen) and (LList.Count < MaxStrings) then
    begin
      LText := TEncoding.ANSI.GetString(ABuffer, LStart, Min(ALength - LStart, MaxLen));
      LList.Add(LText);
    end;
    I := 0;
    LStart := -1;
    while (I + 1 < ALength) and (LList.Count < MaxStrings * 2) do
    begin
      if (ABuffer[I] >= 32) and (ABuffer[I] < 127) and (ABuffer[I + 1] = 0) then
      begin
        if LStart < 0 then
          LStart := I;
        Inc(I, 2);
        Continue;
      end;
      if (LStart >= 0) and ((I - LStart) div 2 >= MinLen) then
      begin
        LText := TEncoding.Unicode.GetString(ABuffer, LStart, Min((I - LStart) div 2, MaxLen) * 2);
        LList.Add(LText);
      end;
      LStart := -1;
      Inc(I);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
  end;
end;

{ ---------------------------------------------------------------- saving }

// Copies a range of the process into a file; hash and entropy are computed on the way.
procedure SaveRange(const AProcess: THandle; const AFolder, AFileName: string; const ABase, ASize: UInt64;
  const AMaxBytes: UInt64; var AItem: TSavedItem);
var
  LStream: TFileStream;
  LHash: THashSHA2;
  LCounts: array[0..255] of UInt64;
  LBuffer: TBytes;
  LOffset, LWant: UInt64;
  LCount, LUnreadable, I: Integer;
  LTotal: UInt64;
begin
  AItem.FileName := AFileName;
  AItem.Base := ABase;
  AItem.Size := ASize;
  AItem.Saved := 0;
  AItem.Truncated := ASize > AMaxBytes;
  AItem.Unreadable := 0;
  FillChar(LCounts, SizeOf(LCounts), 0);
  LHash := THashSHA2.Create;
  LWant := Min(ASize, AMaxBytes);
  LOffset := 0;
  LTotal := 0;
  LStream := TFileStream.Create(TPath.Combine(AFolder, AFileName), fmCreate);
  try
    while LOffset < LWant do
    begin
      LCount := Integer(Min(UInt64(ChunkSize), LWant - LOffset));
      ReadBlock(AProcess, ABase + LOffset, LCount, LBuffer, LUnreadable);
      Inc(AItem.Unreadable, LUnreadable);
      if LOffset = 0 then
      begin
        AItem.HeaderHex := HeaderText(LBuffer, 64);
        AItem.Strings := ExtractStrings(LBuffer, LCount);
      end;
      LStream.WriteBuffer(LBuffer[0], LCount);
      LHash.Update(LBuffer, LCount);
      for I := 0 to LCount - 1 do
        Inc(LCounts[LBuffer[I]]);
      Inc(LTotal, LCount);
      Inc(LOffset, LCount);
    end;
  finally
    LStream.Free;
  end;
  AItem.Saved := LTotal;
  AItem.Sha256 := LHash.HashAsString;
  AItem.Entropy := ShannonEntropy(LCounts, LTotal);
end;

// Looks for PE headers (8 byte aligned) in private and unnamed mapped memory.
function FindImages(const AProcess: THandle; const AMemory: TMemoryList; const ABudget: UInt64;
  const AFound: TList<TFoundImage>): UInt64;
var
  LRow: TMemoryRow;
  LBuffer: TBytes;
  LOffset, LRegionEnd, LAddress: UInt64;
  LCount, LUnreadable, I: Integer;
  LImage: TFoundImage;
  LSpent: UInt64;
  LSeen: TDictionary<UInt64, Boolean>;
begin
  LSpent := 0;
  LSeen := TDictionary<UInt64, Boolean>.Create;
  try
    for LRow in AMemory do
    begin
      if (AFound.Count >= MaxImages) or (LSpent >= ABudget) then
        Break;
      if (LRow.State <> MemCommit) or (LRow.RegionSize < $1000) or ((LRow.Protect and $101) <> 0) then
        Continue;
      if not ((LRow.MemType = MemPrivate) or ((LRow.MemType = MemMapped) and (LRow.MappedName = ''))) then
        Continue;
      LOffset := 0;
      LRegionEnd := LRow.RegionSize;
      while (LOffset < LRegionEnd) and (AFound.Count < MaxImages) and (LSpent < ABudget) do
      begin
        // the block reaches one page past the scanned part so a header at its end is complete
        LCount := Integer(Min(UInt64(ChunkSize + PageSize), LRegionEnd - LOffset));
        ReadBlock(AProcess, LRow.BaseAddress + LOffset, LCount, LBuffer, LUnreadable);
        Inc(LSpent, LCount);
        I := 0;
        while I < Min(ChunkSize, LCount - 1) do
        begin
          if (LBuffer[I] = Ord('M')) and (LBuffer[I + 1] = Ord('Z')) and ParsePeHeader(LBuffer, I, LImage) then
          begin
            LAddress := LRow.BaseAddress + LOffset + UInt64(I);
            if not LSeen.ContainsKey(LAddress) then
            begin
              LSeen.Add(LAddress, True);
              LImage.Address := LAddress;
              LImage.RegionBase := LRow.BaseAddress;
              AFound.Add(LImage);
              if AFound.Count >= MaxImages then
                Break;
            end;
          end;
          Inc(I, 8);
        end;
        Inc(LOffset, ChunkSize);
      end;
    end;
  finally
    LSeen.Free;
  end;
  Result := LSpent;
end;

procedure PickRegions(const AMemory: TMemoryList; const AList: TList<TMemoryRow>);
var
  LRow: TMemoryRow;
  LPass: Integer;
begin
  // writable and executable private memory first, then the other flagged regions
  for LPass := 0 to 1 do
    for LRow in AMemory do
    begin
      if AList.Count >= MaxRegions then
        Exit;
      if LRow.State <> MemCommit then
        Continue;
      if (LPass = 0) and (LRow.Flag = mfPrivateRwx) and not LRow.VclThunks then // VCL window thunks: known pages
        AList.Add(LRow)
      else if (LPass = 1) and (LRow.Flag in [mfPrivateExecutable, mfUnnamedMappedExecutable, mfWritableImage]) then
        AList.Add(LRow);
    end;
end;

function SizeOfFolder(const AFolder: string): Int64;
var
  LFile: string;
begin
  Result := 0;
  try
    for LFile in TDirectory.GetFiles(AFolder, '*', TSearchOption.soAllDirectories) do
      Inc(Result, TFile.GetSize(LFile));
  except
    // a folder that vanishes while it is measured counts as empty
  end;
end;

// Keeps the capture store below its limit by removing the oldest folders (their names start with the time).
procedure PruneStore(const ARoot: string);
var
  LDirs: TArray<string>;
  LSizes: TArray<Int64>;
  LTotal: Int64;
  I: Integer;
begin
  try
    LDirs := TDirectory.GetDirectories(ARoot);
    TArray.Sort<string>(LDirs);
    SetLength(LSizes, Length(LDirs));
    LTotal := 0;
    for I := 0 to High(LDirs) do
    begin
      LSizes[I] := SizeOfFolder(LDirs[I]);
      Inc(LTotal, LSizes[I]);
    end;
    I := 0;
    while (LTotal > MaxCaptureStore * 8 div 10) and (I < High(LDirs)) do
    begin
      try
        TDirectory.Delete(LDirs[I], True);
        Dec(LTotal, LSizes[I]);
      except
        // keep going with the next one
      end;
      Inc(I);
    end;
  except
    // the store is a convenience; a failure here must not stop a capture
  end;
end;

{ ---------------------------------------------------------------- JSON }

function ItemToJson(const AItem: TSavedItem; const AThreads: TArray<TNativeThreadInfo>): TJSONObject;
var
  LStrings, LThreads: TJSONArray;
  LString: string;
  LThread: TNativeThreadInfo;
  LPe, LRegion: TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('kind', AItem.Kind);
  Result.AddPair('file', AItem.FileName);
  Result.AddPair('base_address', Hex(AItem.Base));
  Result.AddPair('size', TJSONNumber.Create(Int64(AItem.Size)));
  Result.AddPair('bytes_saved', TJSONNumber.Create(Int64(AItem.Saved)));
  Result.AddPair('truncated', TJSONBool.Create(AItem.Truncated));
  Result.AddPair('unreadable_pages', TJSONNumber.Create(AItem.Unreadable));
  Result.AddPair('sha256', AItem.Sha256);
  Result.AddPair('entropy', TJSONNumber.Create(RoundTo(AItem.Entropy, -3)));
  Result.AddPair('first_64_bytes_hex', AItem.HeaderHex);
  if AItem.HasRow then
  begin
    LRegion := TJSONObject.Create;
    LRegion.AddPair('allocation_base', Hex(AItem.Row.AllocationBase));
    LRegion.AddPair('region_size', TJSONNumber.Create(Int64(AItem.Row.RegionSize)));
    LRegion.AddPair('state', MemoryStateText(AItem.Row.State));
    LRegion.AddPair('type', MemoryTypeText(AItem.Row.MemType));
    LRegion.AddPair('protection', ProtectText(AItem.Row.Protect));
    LRegion.AddPair('mapped_name', AItem.Row.MappedName);
    LRegion.AddPair('flag', MemoryFlagText(AItem.Row.Flag));
    Result.AddPair('region', LRegion);
  end;
  if AItem.HasImage then
  begin
    LPe := TJSONObject.Create;
    LPe.AddPair('machine', '0x' + IntToHex(AItem.Image.Machine, 4));
    LPe.AddPair('size_of_image', Hex(AItem.Image.Size));
    LPe.AddPair('sections', TJSONNumber.Create(AItem.Image.Sections));
    LPe.AddPair('entry_point_rva', Hex(AItem.Image.Entry));
    LPe.AddPair('time_date_stamp', Hex(AItem.Image.Stamp));
    LPe.AddPair('has_clr_header', TJSONBool.Create(AItem.Image.DotNet));
    LPe.AddPair('found_in_region', Hex(AItem.Image.RegionBase));
    LPe.AddPair('matches_process_image', TJSONBool.Create(AItem.Image.OwnCopy));
    Result.AddPair('pe', LPe);
  end;
  LStrings := TJSONArray.Create;
  for LString in AItem.Strings do
    LStrings.Add(LString);
  Result.AddPair('strings_sample', LStrings);
  LThreads := TJSONArray.Create;
  for LThread in AThreads do
    if (UInt64(LThread.StartAddress) >= AItem.Base) and (UInt64(LThread.StartAddress) < AItem.Base + AItem.Size) then
      LThreads.AddElement(TJSONNumber.Create(Int64(LThread.ThreadId)));
  Result.AddPair('threads_starting_here', LThreads);
end;

function ModuleToJson(const APath, AFileName: string; const ATrust: TFileTrustInfo; const ASize: Int64): TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('kind', 'module-file');
  Result.AddPair('file', AFileName);
  Result.AddPair('original_path', APath);
  Result.AddPair('size', TJSONNumber.Create(ASize));
  Result.AddPair('sha256', ATrust.Sha256);
  Result.AddPair('authenticode', ATrust.Verdict);
  Result.AddPair('signer', ATrust.Signer);
end;

{ ---------------------------------------------------------------- capture }

function CaptureEvidence(const ARequest: TCaptureRequest): TCaptureResult;
var
  LProcess: THandle;
  LMemory: TMemoryList;
  LMessage, LKey, LFolder, LName, LSeenKey: string;
  LRegions: TList<TMemoryRow>;
  LImages: TList<TFoundImage>;
  LItems: TJSONArray;
  LRoot, LProc, LReason, LSummary, LLine: TJSONObject;
  LItem: TSavedItem;
  LRow: TMemoryRow;
  LImage: TFoundImage;
  LTrust: TFileTrustInfo;
  LModule: string;
  LMax, LUsed, LBudget: UInt64;
  LCount, LUnreadable, LStartCount: Integer;
  LHeader: TBytes;
  LPrivateExec, LRwx, LUnnamed, LWritable: Integer;
  LStamp: string;
  LTickNow: UInt64;
  LOk: Boolean;
  LEncoding: TUTF8Encoding;
  LOwn, LFoundImage: TFoundImage;
  LHasOwn: Boolean;
begin
  Result := Default(TCaptureResult);
  LKey := UIntToStr(ARequest.Identity.ProcessId) + ':' + IntToStr(ARequest.Identity.CreateTime);
  LMax := ARequest.MaxBytes;
  if LMax = 0 then
    LMax := DefaultMaxBytes;
  // limits: a few captures per process, a pause between captures, and never the same bytes twice. An automatic capture that falls into the pause waits it out on its
  // worker thread: two processes found one after the other must both keep their evidence.
  repeat
    GLock.Enter;
    try
      LTickNow := GetTickCount64;
      if (ARequest.Trigger <> 'auto') or (GLastTick = 0) or (LTickNow - GLastTick >= MinSecondsBetween * 1000) then
        Break;
    finally
      GLock.Leave;
    end;
    Sleep(200);
  until False;
  GLock.Enter;
  try
    LTickNow := GetTickCount64;
    if GPerProcess.TryGetValue(LKey, LCount) and (LCount >= MaxPerProcess) and (ARequest.Trigger = 'auto') then
    begin
      Result.Message := 'this process was captured ' + IntToStr(LCount) + ' times already';
      Exit;
    end;
    GLastTick := LTickNow;
  finally
    GLock.Leave;
  end;
  // a validly signed program is only saved for the strongest findings. The window applies this too, but it may not know the signature yet when it asks.
  if (ARequest.Trigger = 'auto') and not SameText(ARequest.Severity, 'High') and (ARequest.ImagePath <> '') and FileExists(ARequest.ImagePath) and
    SameText(QueryFileTrust(ARequest.ImagePath).Verdict, 'Trusted') then
  begin
    Result.Message := 'the program is signed and trusted, and no finding is high';
    Exit;
  end;
  LProcess := OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ, False, Cardinal(ARequest.Identity.ProcessId));
  if LProcess = 0 then
  begin
    Result.Message := Format('the process could not be opened (error %d)', [GetLastError]);
    Exit;
  end;
  LRegions := TList<TMemoryRow>.Create;
  LImages := TList<TFoundImage>.Create;
  LItems := TJSONArray.Create;
  LRoot := nil;
  try
    try
      LMemory := ARequest.Memory;
      if Length(LMemory) = 0 then
        if not CaptureMemoryMap(ARequest.Identity, nil, LMemory, LMessage) then
        begin
          Result.Message := 'the memory map could not be read: ' + LMessage;
          Exit;
        end;
      LPrivateExec := 0;
      LRwx := 0;
      LUnnamed := 0;
      LWritable := 0;
      for LRow in LMemory do
        case LRow.Flag of
          mfPrivateExecutable: Inc(LPrivateExec);
          mfPrivateRwx: if not LRow.VclThunks then Inc(LRwx);
          mfUnnamedMappedExecutable: Inc(LUnnamed);
          mfWritableImage: Inc(LWritable);
        end;
      PickRegions(LMemory, LRegions);
      LBudget := LMax * 2;
      if ARequest.ScanForImages then
        FindImages(LProcess, LMemory, LBudget, LImages);
      if (LRegions.Count = 0) and (LImages.Count = 0) and (Length(ARequest.ModulePaths) = 0) then
      begin
        Result.Message := 'nothing to capture';
        Exit;
      end;
      // skip what was saved before (same address, size and first bytes)
      LStamp := FormatDateTime('yyyymmdd-hhnnss', Now);
      LFolder := TPath.Combine(CaptureRoot, Format('%s_%d_%s', [LStamp, ARequest.Identity.ProcessId,
        SafeName(ARequest.ImageName)]));
      ForceDirectories(LFolder);
      LUsed := 0;
      LStartCount := 0;
      for LRow in LRegions do
      begin
        if LUsed >= LMax then
          Break;
        ReadBlock(LProcess, LRow.BaseAddress, Min(Integer(LRow.RegionSize), PageSize), LHeader, LUnreadable);
        LSeenKey := Format('%s:%x:%x:%s', [LKey, LRow.BaseAddress, LRow.RegionSize, HashOfBytes(LHeader)]);
        GLock.Enter;
        try
          LOk := not GSeen.ContainsKey(LSeenKey);
          if LOk then
            GSeen.Add(LSeenKey, True);
        finally
          GLock.Leave;
        end;
        if not LOk then
          Continue;
        LItem := Default(TSavedItem);
        LItem.Kind := 'memory-region';
        LItem.Row := LRow;
        LItem.HasRow := True;
        SaveRange(LProcess, LFolder, Format('region_%.16x.bin', [LRow.BaseAddress]), LRow.BaseAddress,
          LRow.RegionSize, Min(UInt64(MaxRegionBytes), LMax - LUsed), LItem);
        Inc(LUsed, LItem.Saved);
        LItems.AddElement(ItemToJson(LItem, ARequest.Threads));
        Inc(Result.Items);
        Inc(Result.Bytes, LItem.Saved);
      end;
      // the header of the process's own file, to tell copies of it from foreign images
      LHasOwn := False;
      if (ARequest.ImagePath <> '') and FileExists(ARequest.ImagePath) then
        try
          LHeader := TFile.ReadAllBytes(ARequest.ImagePath);
          LHasOwn := ParsePeHeader(LHeader, 0, LOwn);
        except
          LHasOwn := False;
        end;
      for LFoundImage in LImages do
      begin
        if LUsed >= LMax * 2 then
          Break;
        LImage := LFoundImage;
        LSeenKey := Format('%s:pe:%x:%x', [LKey, LImage.Address, LImage.Size]);
        GLock.Enter;
        try
          LOk := not GSeen.ContainsKey(LSeenKey);
          if LOk then
            GSeen.Add(LSeenKey, True);
        finally
          GLock.Leave;
        end;
        if not LOk then
          Continue;
        LItem := Default(TSavedItem);
        LItem.Kind := IfThen(LImage.DotNet, 'pe-image-dotnet', 'pe-image');
        LImage.OwnCopy := LHasOwn and (LImage.Stamp = LOwn.Stamp) and (LImage.Size = LOwn.Size) and
          (LImage.Machine = LOwn.Machine);
        LItem.Image := LImage;
        LItem.HasImage := True;
        for LRow in LMemory do
          if (LImage.Address >= LRow.BaseAddress) and (LImage.Address < LRow.BaseAddress + LRow.RegionSize) then
          begin
            LItem.Row := LRow;
            LItem.HasRow := True;
            Break;
          end;
        if LImage.OwnCopy then
        begin
          // recorded in the JSON only; the file of the process has the same bytes on disk
          LItem.Kind := 'pe-image-process-copy';
          LItem.Base := LImage.Address;
          LItem.Size := LImage.Size;
          LItems.AddElement(ItemToJson(LItem, ARequest.Threads));
          Inc(Result.OwnCopies);
          Continue;
        end;
        SaveRange(LProcess, LFolder, Format('pe_%.16x.bin', [LImage.Address]), LImage.Address, LImage.Size,
          Min(UInt64(MaxRegionBytes * 2), LMax), LItem);
        Inc(LUsed, LItem.Saved);
        LItems.AddElement(ItemToJson(LItem, ARequest.Threads));
        Inc(Result.Items);
        Inc(Result.PeImages);
        if LImage.DotNet then
          Inc(Result.DotNetImages);
        Inc(Result.Bytes, LItem.Saved);
      end;
      for LModule in ARequest.ModulePaths do
      begin
        if LStartCount >= MaxModules then
          Break;
        if not FileExists(LModule) then
          Continue;
        if TFile.GetSize(LModule) > 64 * 1024 * 1024 then
          Continue;
        LName := Format('module_%d_%s', [LStartCount, SafeName(ExtractFileName(LModule))]);
        try
          TFile.Copy(LModule, TPath.Combine(LFolder, LName), True);
        except
          Continue;
        end;
        LTrust := QueryFileTrust(LModule);
        LItems.AddElement(ModuleToJson(LModule, LName, LTrust, TFile.GetSize(LModule)));
        Inc(Result.Items);
        Inc(Result.Bytes, TFile.GetSize(LModule));
        Inc(LStartCount);
      end;
      if Result.Items = 0 then
      begin
        try
          TDirectory.Delete(LFolder, True);
        except
        end;
        Result.Message := 'everything found was already saved';
        Exit;
      end;
      // the JSON file
      LRoot := TJSONObject.Create;
      LRoot.AddPair('schema', 'nativelens-capture/1');
      LRoot.AddPair('created_utc', FormatDateTime('yyyy-mm-dd"T"hh:nn:ss"Z"', TTimeZone.Local.ToUniversalTime(Now)));
      LRoot.AddPair('trigger', ARequest.Trigger);
      LReason := TJSONObject.Create;
      LReason.AddPair('rule', ARequest.RuleId);
      LReason.AddPair('severity', ARequest.Severity);
      LReason.AddPair('score', TJSONNumber.Create(ARequest.Score));
      LReason.AddPair('text', ARequest.Reason);
      LRoot.AddPair('reason', LReason);
      LProc := TJSONObject.Create;
      LProc.AddPair('pid', TJSONNumber.Create(Int64(ARequest.Identity.ProcessId)));
      LProc.AddPair('create_time_utc', FileTimeText(ARequest.Identity.CreateTime));
      LProc.AddPair('image_name', ARequest.ImageName);
      LProc.AddPair('image_path', ARequest.ImagePath);
      LProc.AddPair('command_line', ARequest.CommandLine);
      LProc.AddPair('parent_pid', TJSONNumber.Create(Int64(ARequest.ParentPid)));
      LProc.AddPair('parent_name', ARequest.ParentName);
      if (ARequest.ImagePath <> '') and FileExists(ARequest.ImagePath) then
      begin
        LTrust := QueryFileTrust(ARequest.ImagePath);
        LProc.AddPair('image_sha256', LTrust.Sha256);
        LProc.AddPair('image_authenticode', LTrust.Verdict);
        LProc.AddPair('image_signer', LTrust.Signer);
      end;
      LRoot.AddPair('process', LProc);
      LSummary := TJSONObject.Create;
      LSummary.AddPair('regions_total', TJSONNumber.Create(Length(LMemory)));
      LSummary.AddPair('private_executable', TJSONNumber.Create(LPrivateExec));
      LSummary.AddPair('private_rwx', TJSONNumber.Create(LRwx));
      LSummary.AddPair('unnamed_mapped_executable', TJSONNumber.Create(LUnnamed));
      LSummary.AddPair('writable_image', TJSONNumber.Create(LWritable));
      LSummary.AddPair('pe_images_found_in_memory', TJSONNumber.Create(Result.PeImages));
      LSummary.AddPair('dotnet_images_found_in_memory', TJSONNumber.Create(Result.DotNetImages));
      LSummary.AddPair('copies_of_the_process_image', TJSONNumber.Create(Result.OwnCopies));
      LRoot.AddPair('memory_summary', LSummary);
      LRoot.AddPair('items', LItems);
      LItems := nil;
      Result.JsonFile := TPath.Combine(LFolder, 'capture.json');
      LEncoding := TUTF8Encoding.Create(False);
      try
        TFile.WriteAllText(Result.JsonFile, LRoot.Format(2), LEncoding);
        // one line per capture for later searching
        LLine := TJSONObject.Create;
        try
          LLine.AddPair('created_utc', LRoot.GetValue<string>('created_utc'));
          LLine.AddPair('folder', LFolder);
          LLine.AddPair('pid', TJSONNumber.Create(Int64(ARequest.Identity.ProcessId)));
          LLine.AddPair('image_name', ARequest.ImageName);
          LLine.AddPair('rule', ARequest.RuleId);
          LLine.AddPair('items', TJSONNumber.Create(Result.Items));
          LLine.AddPair('pe_images', TJSONNumber.Create(Result.PeImages));
          TFile.AppendAllText(TPath.Combine(CaptureRoot, 'index.jsonl'), LLine.ToJSON + sLineBreak, LEncoding);
        finally
          LLine.Free;
        end;
      finally
        LEncoding.Free;
      end;
      Result.Folder := LFolder;
      Result.Saved := True;
      GLock.Enter;
      try
        GPerProcess.TryGetValue(LKey, LCount);
        GPerProcess.AddOrSetValue(LKey, LCount + 1);
      finally
        GLock.Leave;
      end;
      PruneStore(CaptureRoot);
    except
      on E: Exception do
      begin
        Result.Saved := False;
        Result.Message := E.Message;
      end;
    end;
  finally
    CloseHandle(LProcess);
    LRegions.Free;
    LImages.Free;
    LItems.Free;
    LRoot.Free;
  end;
end;

initialization
  GLock := TCriticalSection.Create;
  GSeen := TDictionary<string, Boolean>.Create;
  GPerProcess := TDictionary<string, Integer>.Create;

finalization
  GPerProcess.Free;
  GSeen.Free;
  GLock.Free;

end.
