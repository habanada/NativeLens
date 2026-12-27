// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.HexSource;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Math,
  NimbusForms.HexEditor.DataSource;

type
  // A part of the range that cannot be read: it is shown as zero bytes, but they are not real zeros.
  TMemoryHole = record
    Start: Int64;       // offset from the base address
    Length: Int64;
    Reason: string;     // 'not allocated', 'reserved', 'no access', 'guard page' or 'not readable'
  end;

  // Read-only view of a range of another process's address space. Offsets are
  // relative to BaseAddress. Unreadable pages read as zero bytes so the editor
  // can scroll across guard pages and holes without failing.
  TProcessMemorySource = class(TInterfacedObject, IHexDataSource)
  private
    FProcess: THandle;
    FBaseAddress: UInt64;
    FLength: Int64;
    FOnLengthChanged: TNotifyEvent;
    function ReadChunk(const AAddress: UInt64; ADest: PByte; const ACount: Integer): Integer;
  public
    constructor Create(const AProcessId: Cardinal; const ABaseAddress: UInt64;
      const ALength: Int64);
    destructor Destroy; override;
    function GetLength: Int64;
    function GetCanWrite: Boolean;
    function Read(const AOffset: Int64; var ABuffer: TBytes; const ACount: Integer): Integer;
    procedure Write(const AOffset: Int64; const AData: TBytes);
    procedure Insert(const AOffset: Int64; const AData: TBytes);
    procedure Delete(const AOffset, ALength: Int64);
    // The parts of the range that cannot be read (the editor shows zero bytes there). Neighbouring parts with the same reason are one hole.
    function Holes: TArray<TMemoryHole>;
    function GetOnLengthChanged: TNotifyEvent;
    procedure SetOnLengthChanged(const AValue: TNotifyEvent);
    // Writes the whole range to a file; returns the number of unreadable bytes.
    function DumpToFile(const AFileName: string): Int64;
    property BaseAddress: UInt64 read FBaseAddress;
  end;

function DumpDirectory: string;

implementation

uses
  NativeLens.Config;

const
  ProcessQueryLimitedInformation = $1000;
  PageSize = 4096;
  DumpChunk = 1024 * 1024;

function DumpDirectory: string;
begin
  Result := IncludeTrailingPathDelimiter(DataFolder) + 'dumps';
end;

constructor TProcessMemorySource.Create(const AProcessId: Cardinal;
  const ABaseAddress: UInt64; const ALength: Int64);
begin
  inherited Create;
  FProcess := OpenProcess(PROCESS_VM_READ or ProcessQueryLimitedInformation, False, AProcessId);
  if FProcess = 0 then
    raise Exception.CreateFmt('Cannot open process %d for reading (error %d)',
      [AProcessId, GetLastError]);
  FBaseAddress := ABaseAddress;
  FLength := ALength;
end;

destructor TProcessMemorySource.Destroy;
begin
  if FProcess <> 0 then
    CloseHandle(FProcess);
  inherited;
end;

function TProcessMemorySource.GetLength: Int64;
begin
  Result := FLength;
end;

function TProcessMemorySource.GetCanWrite: Boolean;
begin
  Result := False;
end;

// Returns the number of bytes that could not be read (left as zero).
function TProcessMemorySource.Holes: TArray<TMemoryHole>;
const
  PageGuard = $100;
  PageNoAccess = 1;
var
  LInfo: TMemoryBasicInformation;
  LAddress, LEnd, LRegionEnd: UInt64;
  LReason: string;
  LStart: Int64;
  LByte: Byte;
  LRead: NativeUInt;
  LBad: Boolean;

  procedure Add(const AStart, ALength: Int64; const AReason: string);
  begin
    if ALength <= 0 then
      Exit;
    if (System.Length(Result) > 0) and (Result[High(Result)].Reason = AReason) and (Result[High(Result)].Start + Result[High(Result)].Length = AStart) then
    begin
      Inc(Result[High(Result)].Length, ALength);
      Exit;
    end;
    SetLength(Result, System.Length(Result) + 1);
    Result[High(Result)].Start := AStart;
    Result[High(Result)].Length := ALength;
    Result[High(Result)].Reason := AReason;
  end;

begin
  Result := nil;
  LAddress := FBaseAddress;
  LEnd := FBaseAddress + UInt64(FLength);
  if VirtualQueryEx(FProcess, Pointer(NativeUInt(LAddress)), LInfo, SizeOf(LInfo)) = 0 then
  begin
    // the process does not tell about its regions (too few rights): every page is tried with one byte
    while LAddress < LEnd do
    begin
      LBad := not ReadProcessMemory(FProcess, Pointer(NativeUInt(LAddress)), @LByte, 1, LRead) or (LRead <> 1);
      LStart := Int64(LAddress - FBaseAddress);
      if LBad then
        Add(LStart, Min(Int64(PageSize), FLength - LStart), 'not readable');
      LAddress := ((LAddress or (PageSize - 1)) + 1);
    end;
    Exit;
  end;
  while LAddress < LEnd do
  begin
    if VirtualQueryEx(FProcess, Pointer(NativeUInt(LAddress)), LInfo, SizeOf(LInfo)) = 0 then
    begin
      Add(Int64(LAddress - FBaseAddress), FLength - Int64(LAddress - FBaseAddress), 'not readable');
      Break;
    end;
    LRegionEnd := UInt64(NativeUInt(LInfo.BaseAddress)) + UInt64(LInfo.RegionSize);
    if LRegionEnd > LEnd then
      LRegionEnd := LEnd;
    if LRegionEnd <= LAddress then
      Break;
    LReason := '';
    if LInfo.State = MEM_FREE then
      LReason := 'not allocated'
    else if LInfo.State = MEM_RESERVE then
      LReason := 'reserved'
    else if (LInfo.Protect and PageGuard) <> 0 then
      LReason := 'guard page'
    else if (LInfo.Protect and $FF) = PageNoAccess then
      LReason := 'no access';
    if LReason <> '' then
      Add(Int64(LAddress - FBaseAddress), Int64(LRegionEnd - LAddress), LReason);
    LAddress := LRegionEnd;
  end;
end;

function TProcessMemorySource.ReadChunk(const AAddress: UInt64; ADest: PByte;
  const ACount: Integer): Integer;
var
  LRead: NativeUInt;
  LDone, LStep: Integer;
  LNextBoundary: UInt64;
begin
  if ReadProcessMemory(FProcess, Pointer(NativeUInt(AAddress)), ADest, ACount, LRead) and
    (LRead = NativeUInt(ACount)) then
    Exit(0);
  // Fall back to page-sized reads so one bad page does not hide its neighbours.
  Result := 0;
  LDone := 0;
  while LDone < ACount do
  begin
    LNextBoundary := ((AAddress + UInt64(LDone)) or (PageSize - 1)) + 1;
    LStep := Integer(LNextBoundary - (AAddress + UInt64(LDone)));
    if LStep > ACount - LDone then
      LStep := ACount - LDone;
    if not ReadProcessMemory(FProcess, Pointer(NativeUInt(AAddress + UInt64(LDone))),
      ADest + LDone, LStep, LRead) or (LRead <> NativeUInt(LStep)) then
    begin
      FillChar((ADest + LDone)^, LStep, 0);
      Inc(Result, LStep);
    end;
    Inc(LDone, LStep);
  end;
end;

function TProcessMemorySource.Read(const AOffset: Int64; var ABuffer: TBytes;
  const ACount: Integer): Integer;
var
  LCount: Integer;
begin
  if (AOffset < 0) or (AOffset >= FLength) or (ACount <= 0) then
    Exit(0);
  if ACount < FLength - AOffset then
    LCount := ACount
  else
    LCount := Integer(FLength - AOffset);
  if System.Length(ABuffer) < LCount then
    SetLength(ABuffer, LCount);
  ReadChunk(FBaseAddress + UInt64(AOffset), @ABuffer[0], LCount);
  Result := LCount;
end;

procedure TProcessMemorySource.Write(const AOffset: Int64; const AData: TBytes);
begin
  raise ENotSupportedException.Create('Process memory view is read-only.');
end;

procedure TProcessMemorySource.Insert(const AOffset: Int64; const AData: TBytes);
begin
  raise ENotSupportedException.Create('Process memory view is read-only.');
end;

procedure TProcessMemorySource.Delete(const AOffset, ALength: Int64);
begin
  raise ENotSupportedException.Create('Process memory view is read-only.');
end;

function TProcessMemorySource.GetOnLengthChanged: TNotifyEvent;
begin
  Result := FOnLengthChanged;
end;

procedure TProcessMemorySource.SetOnLengthChanged(const AValue: TNotifyEvent);
begin
  FOnLengthChanged := AValue;
end;

function TProcessMemorySource.DumpToFile(const AFileName: string): Int64;
var
  LStream: TFileStream;
  LBuffer: TBytes;
  LOffset: Int64;
  LCount: Integer;
begin
  Result := 0;
  ForceDirectories(ExtractFilePath(AFileName));
  LStream := TFileStream.Create(AFileName, fmCreate);
  try
    SetLength(LBuffer, DumpChunk);
    LOffset := 0;
    while LOffset < FLength do
    begin
      if FLength - LOffset < DumpChunk then
        LCount := Integer(FLength - LOffset)
      else
        LCount := DumpChunk;
      Inc(Result, ReadChunk(FBaseAddress + UInt64(LOffset), @LBuffer[0], LCount));
      LStream.WriteBuffer(LBuffer[0], LCount);
      Inc(LOffset, LCount);
    end;
  finally
    LStream.Free;
  end;
end;

end.
