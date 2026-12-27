// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Emu.X64;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}   // range checks stay ON in the product (an index outside an array stops the run with an exception, EmuUnpackImage turns it into "not unpacked"); overflow checks are off on purpose: the arithmetic of the processor wraps around

// The 64 bit twin of NativeLens.Emu.X86: an interpreter for x64 code that carries out the loader of a packed 64 bit program in memory of its own, WITHOUT running anything on the
// processor and without calling Windows (the calls a loader makes are answered with made-up values, see the comments of NativeLens.Emu.X86). It ends when the loader jumps into the code
// that it wrote, with the stack as it was at the start.
// Covered: the integer instructions of loaders (REX, 64 bit operands, RIP relative addresses, string instructions, the common 0F instructions, multi-byte NOPs). Not covered: SSE/AVX/FPU,
// exceptions (x64 uses tables, not a chain), anything with the segment registers except gs for the thread block.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Generics.Collections{$ELSE}System.SysUtils, System.Classes, Winapi.Windows, System.Generics.Collections{$ENDIF}, NativeLens.Emu.X86;

// Runs ONE routine of a 64 bit PE file (RVA ARva) with up to four arguments (rcx, rdx, r8, r9) until it returns, in memory of its own: for the test of a decoder or a
// decryption routine of a program on data that is in the file (nothing of it runs on the processor). A call into Windows that is not known is answered with 1 and counted
// (AResult.ApiCalls), so the run goes on; the memory that the run allocated is in AResult.Heap. Ok is True when the routine returned (Stop = esDone, Rax is the result).
// Where the export names of the made-up ntdll/kernel32/kernelbase come from in routine runs: the folder with the real DLLs (read as data only; the default is the Windows system
// folder). Without them a short built-in list is used.
var
  Emu64ModuleDir: string = '';

// Emu64Watch: RVAs at which a run in routine mode writes the registers (and 8 bytes at [register + displacement]) to AResult.ApiLog; 'rva:reg:disp' separated by commas, all hex
// (a test aid for finding out what a check compares)
var
  Emu64Watch: string = '';
  // Emu64Pokes: pairs (RVA, 8 byte value) written into the image before a routine run starts (to give a global the value an earlier part of the program would have set)
  Emu64Pokes: array of UInt64;
  // Emu64StopAt: RVA at which a routine run stops (esExit) the first time it gets there, with the memory as it is then; 0 = none
  Emu64StopAt: UInt64 = 0;

// AStubs: pairs (RVA, value): when the routine reaches such an RVA the code there is not run; the call returns at once with the value in rax (to get past a check that the
// test does not want to follow).
function Emu64CallRoutine(const AFile: TBytes; ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;

// Capture run: the program is started at its entry point in the interpreter, on a made-up machine (modules, system calls, clock; every call into Windows is answered by the interpreter,
// nothing is run on the processor) and watched for programs that it builds in its own memory: a PE file that appears in a block the program allocated is kept as it was before the program
// wiped, freed or finished it. AResult.Captures holds them. True when at least one was found. Used for loaders that decode or decrypt their payload and never write it into their own image.
function Emu64Capture(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;

// Runs the packed PE32+ file. Ok is True when the run ended in a tail jump. AResult.ImageBase64 is the base of the image.
function Emu64Unpack(const AFile: TBytes; AMaxSteps: Int64; AMaxMilliseconds: Cardinal; out AResult: TEmuResult): Boolean; overload;
function Emu64Unpack(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean; overload;

implementation

const
  PageBits = 12;
  PageSize = 4096;
  // the handles of the libraries that a program loads: the made-up module of each is mapped at its handle (at most 12)
  ModuleSpacing = UInt64($1000000);
  // the handles lie behind the three made-up system modules (7FF7F0000000...), within reach of the made-up functions (a program adds the 32 bit RVA of an export to the base)
  ModuleHandleBase = UInt64($7FF7F3000000);
  FakeApiBase = UInt64($00007FF800000000);
  FakeApiLimit = UInt64($00007FF800100000);
  ReturnStub = UInt64($00007FF8000FFFF0);
  StackTop = UInt64($0000000000140000);
  StackSize = $00100000;
  TebBase = UInt64($000000007FFDE000);
  PebBase = UInt64($000000007FFDF000);
  HeapBase = UInt64($0000000020000000);

type
  TAllocRec = record
    Base, Size: UInt64;
  end;

  TXmm = array[0..1] of UInt64;
  TXmmBytes = array[0..15] of Byte;

  EEmu64Fault = class(Exception);
  EEmu64Hard = class(EEmu64Fault);

  TCapTracker = record
    Base, Size: UInt64;
    Done: Boolean;
    Pages: Integer;
    Extent: UInt64;     // how far the PE file reaches from the base (what its section table says); a wipe counts only inside
    Stomp: UInt64;      // 0, or the offset of the COFF header when the start of the image was stomped (see StompedPeAt)
  end;

  // one write into a watched block: where, what was there, what was written
  TCapWrite = record
    Addr: UInt64;
    Old, New: Byte;
  end;

  TPageRec = record
    Track: Integer;     // 0, or the number (from 1) of the capture tracker that watches this page
    Data: TBytes;
    Wb: TBytes;
    Own: Boolean;
    Written: Boolean;
  end;

  TApi64 = record
    Module, Name: string;
    Ordinal: Integer;
  end;

  TEmu64 = class
  private
    FIndex: TDictionary<UInt64, Integer>;
    FRecs: array of TPageRec;
    FLastKey: UInt64;
    FLastIdx: Integer;
    R: array[0..15] of UInt64;
    FRip: UInt64;
    CF, PF, AF, ZF, SF, OF_, DF: Boolean;
    FImageBase: UInt64;
    FSizeOfImage: Cardinal;
    FStop: TEmuStop;
    FNote: string;
    FSteps: Int64;
    FTail, FEarly: UInt64;
    FEarlySteps: Int64;
    FRsp0: UInt64;
    FApis: array of TApi64;
    FModules: array of string;
    FHeapNext: UInt64;
    FRoutine, FLenient: Boolean;
    FAllocs: array of TAllocRec;
    FApiCalls: TDictionary<string, Integer>;
    FApiLog: TArray<string>;
    FTickN: UInt64;                  // counter for the made-up handles and times
    FLdrReady, FLdrWanted: Boolean;  // the lists of modules exist (SetupLoaderData ran) / are to be made before the next instruction
    FWatch: TDictionary<UInt64, UInt64>;
    FWatchCount: Integer;
    FKeyKind: Integer;
    FCapOn: Boolean;
    FCap: array of TCapTracker;
    FCapRing: array of TCapWrite;     // the last 32768 writes into watched blocks
    FCapHead: Integer;
    FCapScore: Integer;               // how many of the last 8192 of them replaced a byte that was not 0 by 0
    FCapAnyHit: Boolean;
    FCapScanStep: Int64;
    FCaptures: TArray<TBytes>;
    FCaptureNotes: TArray<string>;
    FSlots: TDictionary<UInt64, UInt64>;
    FSlotNext: UInt64;
    FCmdA, FCmdW, FEnvW: UInt64;
    FClock: Int64;
    FSsnNames: TArray<string>;
    FTraceBig: TArray<Cardinal>;
    FReadLog: TArray<string>;
    FStubs: TDictionary<UInt64, UInt64>;
    FMapped: Cardinal;
    FLimits: TEmuLimits;
    FMaxSteps: Int64;
    FDeadline: UInt64;
    FTick: Cardinal;
    FTrace: array[0..255] of UInt64;
    // the instruction being decoded
    FOp16, FAddr32, FRex, FRexW, FRexR, FRexX, FRexB: Boolean;
    FRep, FSeg: Integer;
    FMod, FReg, FRm: Integer;
    FEa: UInt64;
    FIsReg: Boolean;
    FXmm: array[0..15] of TXmm;
    FStart: UInt64;
    function XSrc(ABytes: Integer): TXmm;
    procedure XStoreRM(const AValue: TXmm; ABytes: Integer);
    function StepSse(AOp: Cardinal): Boolean;
    procedure Fault(const AText: string);
    procedure FaultHard(const AText: string);
    function FindPage(AAddr: UInt64): Integer;
    procedure MapPages(AAddr: UInt64; ASize: UInt64; AOwn: Boolean);
    function Mapped(AAddr: UInt64): Boolean;
    function ImageWritten: Boolean;
    function Read8(AAddr: UInt64): Cardinal;
    function ReadN(AAddr: UInt64; ASize: Integer): UInt64;
    procedure ReadN2(AAddr: UInt64; ASize: Integer; out AValue: UInt64);
    procedure Write8(AAddr: UInt64; AValue: Cardinal);
    procedure WriteN(AAddr: UInt64; ASize: Integer; AValue: UInt64);
    function Fetch8: Cardinal;
    function Fetch16: Cardinal;
    function Fetch32: Cardinal;
    function Fetch64: UInt64;
    function GetReg(AIndex, ASize: Integer): UInt64;
    procedure SetReg(AIndex, ASize: Integer; AValue: UInt64);
    procedure DecodeModRM(AImm: Integer);
    function GetRM(ASize: Integer): UInt64;
    procedure SetRM(ASize: Integer; AValue: UInt64);
    procedure Push(AValue: UInt64);
    function Pop: UInt64;
    function Mask(ASize: Integer): UInt64;
    function SignBit(ASize: Integer): UInt64;
    procedure SetSZP(AResult: UInt64; ASize: Integer);
    function Alu(AOp: Integer; A, B: UInt64; ASize: Integer): UInt64;
    function ShiftOp(AOp: Integer; A: UInt64; ACount: Integer; ASize: Integer): UInt64;
    function Cond(ACode: Integer): Boolean;
    function FlagsValue: UInt64;
    procedure SetFlagsValue(AValue: UInt64);
    procedure Jump(ATarget: UInt64);
    procedure StringOp(AOpcode: Cardinal);
    procedure Step;
    procedure Step0F;
    function HandleApi(AAddr: UInt64): Boolean;
    function Lznt1Decompress(ASrc, ASrcLen, ADst, ACap: UInt64; out AOut: UInt64): Boolean;
    function ModuleHandle(const AName: string): UInt64;
    procedure BuildExportModule(const AName: string; ABase: UInt64);
    function ReadCString(AAddr: UInt64): string;
    function NewApi(const AModule, AName: string; AOrdinal: Integer): UInt64;
    procedure SetupImports;
    procedure SetupLoaderData;
    procedure HandleSyscall;
    function PeAt(AAddr, ALimit: UInt64): Boolean;
    function StompedPeAt(AAddr, ALimit: UInt64; out ACoff: UInt64): Boolean;
    procedure ScanForPe;
    procedure CaptureWrittenBuffer(ABuffer, ASize: UInt64);
    procedure ProcessCapHits;
    procedure RecordCapWrite(AAddr: UInt64; AOld, ANew: Byte);
    procedure TakeCapture(AIndex: Integer; const AWhy: string);
    procedure FinishCaptures;
    procedure AdvanceClock(ATicks: Int64);
    function AllocHeap(ASize: UInt64): UInt64;
    function OpSize: Integer;
  public
    constructor Create;
    destructor Destroy; override;
    function Load(const AFile: TBytes): Boolean;
    procedure PrepareLoaderData;     // the lists of modules of the made-up machine (a loader that walks PEB.Ldr finds ntdll, kernel32, kernelbase) for a run that is not a routine run
    procedure SetLimits(const ALimits: TEmuLimits);
    property Note: string read FNote;
    procedure Run(AMaxSteps: Int64; AMaxMilliseconds: Cardinal);
    procedure Collect(var AResult: TEmuResult);
    procedure PrepareRoutine(ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64);
  end;

const
  ParityTable: array[0..15] of Byte = (1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1);

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function LE64(const B: TBytes; O: Integer): UInt64;
begin
  Result := UInt64(LE32(B, O)) or (UInt64(LE32(B, O + 4)) shl 32);
end;

{ TEmu64 }

constructor TEmu64.Create;
begin
  inherited Create;
  FLimits := EmuDefaultLimits;
  FSlots := TDictionary<UInt64, UInt64>.Create;
  FSlotNext := 1;
  FIndex := TDictionary<UInt64, Integer>.Create;
  FLastIdx := -1;
  FHeapNext := HeapBase;
  FApiCalls := TDictionary<string, Integer>.Create;
end;

destructor TEmu64.Destroy;
begin
  FIndex.Free;
  FApiCalls.Free;
  FWatch.Free;
  FSlots.Free;
  FStubs.Free;
  inherited Destroy;
end;

procedure TEmu64.Fault(const AText: string);
begin
  raise EEmu64Fault.Create(AText);
end;

procedure TEmu64.FaultHard(const AText: string);
begin
  raise EEmu64Hard.Create(AText);
end;

function TEmu64.FindPage(AAddr: UInt64): Integer;
var
  LKey: UInt64;
  LIdx: Integer;
begin
  LKey := AAddr shr PageBits;
  if (LKey = FLastKey) and (FLastIdx >= 0) then Exit(FLastIdx);
  if FIndex.TryGetValue(LKey, LIdx) then
  begin
    FLastKey := LKey;
    FLastIdx := LIdx;
    Result := LIdx;
  end
  else
    Result := -1;
end;

procedure TEmu64.MapPages(AAddr: UInt64; ASize: UInt64; AOwn: Boolean);
var
  LKey, LFirst, LLast: UInt64;
  LIdx: Integer;
begin
  if ASize = 0 then Exit;
  LFirst := AAddr shr PageBits;
  LLast := (AAddr + ASize - 1) shr PageBits;
  LKey := LFirst;
  while LKey <= LLast do
  begin
    if not FIndex.TryGetValue(LKey, LIdx) then
    begin
      if UInt64(FMapped) + PageSize > FLimits.MaxMemoryBytes then FaultHard('the memory limit of the run was reached (' + IntToStr(FLimits.MaxMemoryBytes div (1024 * 1024)) + ' MB)');
      Inc(FMapped, PageSize);
      LIdx := Length(FRecs);
      SetLength(FRecs, LIdx + 1);
      SetLength(FRecs[LIdx].Data, PageSize);
      FillChar(FRecs[LIdx].Data[0], PageSize, 0);
      FIndex.Add(LKey, LIdx);
    end;
    if AOwn then FRecs[LIdx].Own := True;
    Inc(LKey);
  end;
end;

function TEmu64.Mapped(AAddr: UInt64): Boolean;
begin
  Result := FindPage(AAddr) >= 0;
end;

// whether the run wrote any page of the image
function TEmu64.ImageWritten: Boolean;
var
  I, P: Integer;
begin
  Result := False;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    P := FindPage(FImageBase + UInt64(I) * PageSize);
    if (P >= 0) and FRecs[P].Written then Exit(True);
  end;
end;

function TEmu64.Read8(AAddr: UInt64): Cardinal;
var
  P: Integer;
begin
  P := FindPage(AAddr);
  if P < 0 then
  begin
    if (AAddr >= FakeApiBase) and (AAddr < FakeApiLimit) then
    begin
      if (AAddr and 1) = 0 then Exit($8B) else Exit($FF);
    end;
    Fault(Format('read at 0x%x', [AAddr]));
  end;
  Result := FRecs[P].Data[Integer(AAddr and (PageSize - 1))];
end;

function TEmu64.ReadN(AAddr: UInt64; ASize: Integer): UInt64;
var
  P, I: Integer;
  O: Cardinal;
begin
  if FRoutine and (((AAddr >= $7FFC0000) and (AAddr < $7FFD0000)) or ((AAddr >= UInt64($7FF7F0000000)) and (AAddr < UInt64($7FF7F2000000)))) and (Length(FReadLog) < 60000) then
  begin
    ReadN2(AAddr, ASize, Result);
    SetLength(FReadLog, Length(FReadLog) + 1);
    FReadLog[High(FReadLog)] := IntToHex(AAddr, 1) + ' size ' + IntToStr(ASize) + ' = 0x' + IntToHex(Result, 1) + ' at 0x' + IntToHex(FStart, 1);
    Exit;
  end;
  P := FindPage(AAddr);
  O := Cardinal(AAddr and (PageSize - 1));
  if (P >= 0) and (O + Cardinal(ASize) <= PageSize) then
  begin
    Result := 0;
    for I := ASize - 1 downto 0 do
      Result := (Result shl 8) or FRecs[P].Data[O + Cardinal(I)];
    Exit;
  end;
  Result := 0;
  for I := ASize - 1 downto 0 do
    Result := (Result shl 8) or Read8(AAddr + UInt64(I));
end;

procedure TEmu64.ReadN2(AAddr: UInt64; ASize: Integer; out AValue: UInt64);
var
  I: Integer;
begin
  AValue := 0;
  for I := ASize - 1 downto 0 do
    AValue := (AValue shl 8) or Read8(AAddr + UInt64(I));
end;

procedure TEmu64.Write8(AAddr: UInt64; AValue: Cardinal);
var
  P: Integer;
  O: Cardinal;
begin
  P := FindPage(AAddr);
  if P < 0 then Fault(Format('write at 0x%x', [AAddr]));
  O := Cardinal(AAddr and (PageSize - 1));
  if FRecs[P].Track > 0 then RecordCapWrite(AAddr, FRecs[P].Data[O], Byte(AValue));
  FRecs[P].Data[O] := Byte(AValue);
  FRecs[P].Written := True;
  if Length(FRecs[P].Wb) = 0 then
  begin
    SetLength(FRecs[P].Wb, PageSize);
    FillChar(FRecs[P].Wb[0], PageSize, 0);
  end;
  FRecs[P].Wb[O] := 1;
end;

procedure TEmu64.WriteN(AAddr: UInt64; ASize: Integer; AValue: UInt64);
var
  I: Integer;
begin
  for I := 0 to ASize - 1 do
    Write8(AAddr + UInt64(I), Cardinal(AValue shr (8 * I)) and $FF);
end;

function TEmu64.Fetch8: Cardinal;
begin
  Result := Read8(FRip);
  Inc(FRip);
end;

function TEmu64.Fetch16: Cardinal;
begin
  Result := Cardinal(ReadN(FRip, 2));
  Inc(FRip, 2);
end;

function TEmu64.Fetch32: Cardinal;
begin
  Result := Cardinal(ReadN(FRip, 4));
  Inc(FRip, 4);
end;

function TEmu64.Fetch64: UInt64;
begin
  Result := ReadN(FRip, 8);
  Inc(FRip, 8);
end;

function TEmu64.OpSize: Integer;
begin
  if FRexW then Result := 8 else if FOp16 then Result := 2 else Result := 4;
end;

function TEmu64.Mask(ASize: Integer): UInt64;
begin
  case ASize of
    1: Result := $FF;
    2: Result := $FFFF;
    4: Result := $FFFFFFFF;
  else
    Result := UInt64($FFFFFFFFFFFFFFFF);
  end;
end;

function TEmu64.SignBit(ASize: Integer): UInt64;
begin
  case ASize of
    1: Result := $80;
    2: Result := $8000;
    4: Result := $80000000;
  else
    Result := UInt64($8000000000000000);
  end;
end;

function TEmu64.GetReg(AIndex, ASize: Integer): UInt64;
begin
  case ASize of
    1:
      if (AIndex < 4) or FRex or (AIndex >= 8) then Result := R[AIndex] and $FF
      else Result := (R[AIndex - 4] shr 8) and $FF;
    2: Result := R[AIndex] and $FFFF;
    4: Result := R[AIndex] and $FFFFFFFF;
  else
    Result := R[AIndex];
  end;
end;

procedure TEmu64.SetReg(AIndex, ASize: Integer; AValue: UInt64);
begin
  case ASize of
    1:
      if (AIndex < 4) or FRex or (AIndex >= 8) then R[AIndex] := (R[AIndex] and not UInt64($FF)) or (AValue and $FF)
      else R[AIndex - 4] := (R[AIndex - 4] and not UInt64($FF00)) or ((AValue and $FF) shl 8);
    2: R[AIndex] := (R[AIndex] and not UInt64($FFFF)) or (AValue and $FFFF);
    4: R[AIndex] := AValue and $FFFFFFFF;
  else
    R[AIndex] := AValue;
  end;
end;

// AImm: the number of bytes of immediate that follow the operand (a RIP relative address counts from the end of the instruction)
procedure TEmu64.DecodeModRM(AImm: Integer);
var
  LModRM, LSib, LBase, LIndex, LScale: Cardinal;
  LEa: UInt64;
  LRip: Boolean;
  LDisp: Int64;
begin
  LModRM := Fetch8;
  FMod := Integer(LModRM shr 6);
  FReg := Integer((LModRM shr 3) and 7);
  if FRexR then FReg := FReg or 8;
  FRm := Integer(LModRM and 7);
  FIsReg := FMod = 3;
  if FIsReg then
  begin
    if FRexB then FRm := FRm or 8;
    Exit;
  end;
  LEa := 0;
  LRip := False;
  if FRm = 4 then
  begin
    LSib := Fetch8;
    LScale := LSib shr 6;
    LIndex := (LSib shr 3) and 7;
    if FRexX then LIndex := LIndex or 8;
    LBase := LSib and 7;
    if (LBase = 5) and (FMod = 0) then
      LEa := UInt64(Int64(Integer(Fetch32)))
    else
    begin
      if FRexB then LBase := LBase or 8;
      LEa := R[LBase];
    end;
    if LIndex <> 4 then
      LEa := LEa + (R[LIndex] shl LScale);
  end
  else if (FRm = 5) and (FMod = 0) then
  begin
    LRip := True;
    LDisp := Int64(Integer(Fetch32));
    LEa := UInt64(LDisp);
  end
  else
  begin
    LBase := Cardinal(FRm);
    if FRexB then LBase := LBase or 8;
    LEa := R[LBase];
  end;
  if FMod = 1 then
    LEa := LEa + UInt64(Int64(ShortInt(Byte(Fetch8))))
  else if FMod = 2 then
    LEa := LEa + UInt64(Int64(Integer(Fetch32)));
  if LRip then
    LEa := LEa + FRip + UInt64(AImm);
  if FAddr32 then LEa := LEa and $FFFFFFFF;
  if FSeg = 2 then
  begin
    LEa := LEa + TebBase;   // gs: the block of the thread
    // the first look into the block of the thread: the lists of modules of the made-up machine are made now (a program that walks PEB.Ldr finds ntdll, kernel32, kernelbase)
    if not FLdrReady then FLdrWanted := True;   // made between two instructions (see Run)
  end;
  FEa := LEa;
end;

function TEmu64.GetRM(ASize: Integer): UInt64;
begin
  if FIsReg then Result := GetReg(FRm, ASize) else Result := ReadN(FEa, ASize);
end;

procedure TEmu64.SetRM(ASize: Integer; AValue: UInt64);
begin
  if FIsReg then SetReg(FRm, ASize, AValue) else WriteN(FEa, ASize, AValue);
end;

procedure TEmu64.Push(AValue: UInt64);
var
  LNew: UInt64;
begin
  // the stack pointer changes only when the write worked
  LNew := R[4] - 8;
  WriteN(LNew, 8, AValue);
  R[4] := LNew;
end;

function TEmu64.Pop: UInt64;
begin
  Result := ReadN(R[4], 8);
  R[4] := R[4] + 8;
end;

procedure TEmu64.SetSZP(AResult: UInt64; ASize: Integer);
begin
  AResult := AResult and Mask(ASize);
  ZF := AResult = 0;
  SF := (AResult and SignBit(ASize)) <> 0;
  PF := ParityTable[Integer((AResult and $F) xor ((AResult shr 4) and $F))] <> 0;
end;

function TEmu64.Alu(AOp: Integer; A, B: UInt64; ASize: Integer): UInt64;
var
  LM, LSign, LC, T: UInt64;
begin
  LM := Mask(ASize);
  LSign := SignBit(ASize);
  A := A and LM;
  B := B and LM;
  case AOp of
    0, 2:
      begin
        LC := 0;
        if (AOp = 2) and CF then LC := 1;
        if ASize = 8 then
        begin
          Result := A + B + LC;
          CF := (Result < A) or ((LC = 1) and (Result = A));
        end
        else
        begin
          T := A + B + LC;
          Result := T and LM;
          CF := T > LM;
        end;
        OF_ := ((A xor Result) and (B xor Result) and LSign) <> 0;
        AF := ((A xor B xor Result) and $10) <> 0;
      end;
    3, 5, 7:
      begin
        LC := 0;
        if (AOp = 3) and CF then LC := 1;
        Result := (A - B - LC) and LM;
        if ASize = 8 then CF := (A < B) or ((LC = 1) and (A = B)) else CF := A < B + LC;
        OF_ := ((A xor B) and (A xor Result) and LSign) <> 0;
        AF := ((A xor B xor Result) and $10) <> 0;
      end;
    1: begin Result := A or B; CF := False; OF_ := False; AF := False; end;
    4: begin Result := A and B; CF := False; OF_ := False; AF := False; end;
  else
    begin Result := A xor B; CF := False; OF_ := False; AF := False; end;
  end;
  SetSZP(Result, ASize);
end;

function TEmu64.ShiftOp(AOp: Integer; A: UInt64; ACount: Integer; ASize: Integer): UInt64;
var
  LBits, N, I: Integer;
  LM, LSign: UInt64;
  LCarry, LOut: Boolean;
begin
  LBits := ASize * 8;
  LM := Mask(ASize);
  LSign := SignBit(ASize);
  A := A and LM;
  if ASize = 8 then N := ACount and 63 else N := ACount and 31;
  if N = 0 then Exit(A);
  Result := A;
  case AOp of
    0:
      begin
        N := N mod LBits;
        if N <> 0 then Result := ((A shl N) or (A shr (LBits - N))) and LM;
        CF := (Result and 1) <> 0;
        OF_ := ((Result and LSign) <> 0) <> CF;
      end;
    1:
      begin
        N := N mod LBits;
        if N <> 0 then Result := ((A shr N) or (A shl (LBits - N))) and LM;
        CF := (Result and LSign) <> 0;
        OF_ := ((Result and LSign) <> 0) <> ((Result and (LSign shr 1)) <> 0);
      end;
    2:
      begin
        N := N mod (LBits + 1);
        for I := 1 to N do
        begin
          LCarry := CF;
          CF := (Result and LSign) <> 0;
          Result := ((Result shl 1) and LM) or UInt64(Ord(LCarry));
        end;
        OF_ := ((Result and LSign) <> 0) <> CF;
      end;
    3:
      begin
        N := N mod (LBits + 1);
        for I := 1 to N do
        begin
          LCarry := CF;
          CF := (Result and 1) <> 0;
          Result := (Result shr 1) or (UInt64(Ord(LCarry)) * LSign);
        end;
        OF_ := ((Result and LSign) <> 0) <> ((Result and (LSign shr 1)) <> 0);
      end;
    4, 6:
      begin
        if N <= LBits then CF := ((A shr (LBits - N)) and 1) <> 0 else CF := False;
        Result := (A shl N) and LM;
        OF_ := ((Result and LSign) <> 0) <> CF;
        SetSZP(Result, ASize);
      end;
    5:
      begin
        CF := ((A shr (N - 1)) and 1) <> 0;
        Result := A shr N;
        OF_ := (A and LSign) <> 0;
        SetSZP(Result, ASize);
      end;
    7:
      begin
        LOut := (A and LSign) <> 0;
        CF := ((A shr (N - 1)) and 1) <> 0;
        Result := A shr N;
        if LOut then Result := (Result or (LM shl (LBits - N))) and LM;
        OF_ := False;
        SetSZP(Result, ASize);
      end;
  end;
end;

function TEmu64.Cond(ACode: Integer): Boolean;
begin
  case ACode shr 1 of
    0: Result := OF_;
    1: Result := CF;
    2: Result := ZF;
    3: Result := CF or ZF;
    4: Result := SF;
    5: Result := PF;
    6: Result := SF <> OF_;
  else
    Result := ZF or (SF <> OF_);
  end;
  if (ACode and 1) <> 0 then Result := not Result;
end;

function TEmu64.FlagsValue: UInt64;
begin
  Result := $202;
  if CF then Result := Result or 1;
  if PF then Result := Result or 4;
  if AF then Result := Result or $10;
  if ZF then Result := Result or $40;
  if SF then Result := Result or $80;
  if DF then Result := Result or $400;
  if OF_ then Result := Result or $800;
end;

procedure TEmu64.SetFlagsValue(AValue: UInt64);
begin
  CF := (AValue and 1) <> 0;
  PF := (AValue and 4) <> 0;
  AF := (AValue and $10) <> 0;
  ZF := (AValue and $40) <> 0;
  SF := (AValue and $80) <> 0;
  DF := (AValue and $400) <> 0;
  OF_ := (AValue and $800) <> 0;
end;

procedure TEmu64.Jump(ATarget: UInt64);
var
  P: Integer;
begin
  if FStop = esNone then
  begin
    P := FindPage(ATarget);
    if (P >= 0) and FRecs[P].Own and FRecs[P].Written and (Length(FRecs[P].Wb) <> 0) and (FRecs[P].Wb[Integer(ATarget and (PageSize - 1))] <> 0) and
       (ATarget >= FImageBase) and (ATarget < FImageBase + FSizeOfImage) then
    begin
      // the stack is where it was at the start: the loader has finished (a second stage of a packer jumps with its registers on the stack)
      if R[4] + 32 >= FRsp0 then
      begin
        FStop := esTailJump;
        FTail := ATarget;
      end
      else if FEarly = 0 then
      begin
        FEarly := ATarget;
        FEarlySteps := FSteps;
      end;
    end;
  end;
  FRip := ATarget;
end;

procedure TEmu64.StringOp(AOpcode: Cardinal);
var
  LSize: Integer;
  LStep, LCount: UInt64;
  A, B: UInt64;
  LCompare: Boolean;
begin
  if (AOpcode and 1) = 0 then LSize := 1 else LSize := OpSize;
  if DF then LStep := UInt64(-Int64(LSize)) else LStep := UInt64(LSize);
  LCompare := (AOpcode = $A6) or (AOpcode = $A7) or (AOpcode = $AE) or (AOpcode = $AF);
  if FRep <> 0 then LCount := R[1] else LCount := 1;
  while LCount > 0 do
  begin
    case AOpcode of
      $A4, $A5: begin WriteN(R[7], LSize, ReadN(R[6], LSize)); R[6] := R[6] + LStep; R[7] := R[7] + LStep; end;
      $AA, $AB: begin WriteN(R[7], LSize, GetReg(0, LSize)); R[7] := R[7] + LStep; end;
      $AC, $AD: begin SetReg(0, LSize, ReadN(R[6], LSize)); R[6] := R[6] + LStep; end;
      $A6, $A7: begin A := ReadN(R[6], LSize); B := ReadN(R[7], LSize); Alu(7, A, B, LSize); R[6] := R[6] + LStep; R[7] := R[7] + LStep; end;
      $AE, $AF: begin B := ReadN(R[7], LSize); Alu(7, GetReg(0, LSize), B, LSize); R[7] := R[7] + LStep; end;
    end;
    Inc(FSteps);
    // one instruction can repeat for billions of rounds (rep movs with ecx = $FFFFFFFF): the limits of the run are looked at here too
    if (FSteps >= FMaxSteps) or (((FSteps and $FFFF) = 0) and (GetTickCount64 > FDeadline)) then
    begin
      if FSteps >= FMaxSteps then FStop := esMaxSteps else FStop := esTimeLimit;
      Break;
    end;
    if FRep <> 0 then
    begin
      Dec(LCount);
      R[1] := LCount;
      if LCompare then
      begin
        if (FRep = 1) and not ZF then Break;
        if (FRep = 2) and ZF then Break;
      end;
    end
    else
      Break;
  end;
end;

function TEmu64.ReadCString(AAddr: UInt64): string;
var
  I: Integer;
  C: Cardinal;
begin
  Result := '';
  for I := 0 to 255 do
  begin
    if not Mapped(AAddr + UInt64(I)) then Break;
    C := Read8(AAddr + UInt64(I));
    if C = 0 then Break;
    Result := Result + Char(C);
  end;
end;

function TEmu64.ModuleHandle(const AName: string): UInt64;
var
  I: Integer;
  LName: string;
begin
  LName := LowerCase(AName);
  for I := 0 to High(FModules) do
    if FModules[I] = LName then Exit(ModuleHandleBase + UInt64(I) * ModuleSpacing);
  SetLength(FModules, Length(FModules) + 1);
  FModules[High(FModules)] := LName;
  Result := ModuleHandleBase + UInt64(High(FModules)) * ModuleSpacing;
  // a program that loads a library and then walks its export table (the names are hashed: the API hashing of loaders) finds a made-up module with the export names of
  // the real file; without it the walk reads memory that does not exist and the run ends there
  if (LName <> '') and (UInt64(Length(FModules)) <= 12) then
    BuildExportModule(LName, Result);
end;

function TEmu64.NewApi(const AModule, AName: string; AOrdinal: Integer): UInt64;
var
  I: Integer;
begin
  for I := 0 to High(FApis) do
    if (FApis[I].Module = AModule) and (FApis[I].Name = AName) and (FApis[I].Ordinal = AOrdinal) then
      Exit(FakeApiBase + UInt64(I) * 16);
  if UInt64(Length(FApis)) >= (FakeApiLimit - FakeApiBase) div 16 - 16 then FaultHard('too many functions');
  SetLength(FApis, Length(FApis) + 1);
  FApis[High(FApis)].Module := AModule;
  FApis[High(FApis)].Name := AName;
  FApis[High(FApis)].Ordinal := AOrdinal;
  Result := FakeApiBase + UInt64(High(FApis)) * 16;
end;

function TEmu64.AllocHeap(ASize: UInt64): UInt64;
begin
  ASize := (ASize + PageSize - 1) and not UInt64(PageSize - 1);
  if ASize = 0 then ASize := PageSize;
  if FHeapNext + ASize > UInt64($70000000) then FaultHard('out of memory');
  Result := FHeapNext;
  SetLength(FAllocs, Length(FAllocs) + 1);
  FAllocs[High(FAllocs)].Base := Result;
  FAllocs[High(FAllocs)].Size := ASize;
  MapPages(Result, ASize, False);
  FHeapNext := FHeapNext + ASize + PageSize;
end;

function Min2(A, B: Integer): Integer;
begin
  if A < B then Result := A else Result := B;
end;

// the answer to a call into Windows (x64: arguments in rcx, rdx, r8, r9, the return address on top of the stack)
// LZNT1 (the compression of RtlDecompressBuffer): done here on the memory of the made-up machine; False when the data is not valid LZNT1. AOut = bytes written.
function TEmu64.Lznt1Decompress(ASrc, ASrcLen, ADst, ACap: UInt64; out AOut: UInt64): Boolean;
var
  LIn, LOut, LChunkEnd, LChunkStart, LPos: UInt64;
  H, T, LFlags, B: Cardinal;
  I, K, LOffBits, LLen, LOff: Integer;
begin
  Result := False;
  AOut := 0;
  LIn := 0;
  LOut := 0;
  if (ACap = 0) or (ACap > $4000000) or (ASrcLen = 0) or (ASrcLen > $4000000) then Exit;
  if not (Mapped(ASrc) and Mapped(ASrc + ASrcLen - 1) and Mapped(ADst) and Mapped(ADst + ACap - 1)) then Exit;
  while LIn + 2 <= ASrcLen do
  begin
    H := Cardinal(ReadN(ASrc + LIn, 2));
    if H = 0 then Break;
    LChunkEnd := LIn + (H and $FFF) + 3;
    if LChunkEnd > ASrcLen then Exit;
    Inc(LIn, 2);
    LChunkStart := LOut;
    if (H and $8000) = 0 then
    begin
      while LIn < LChunkEnd do
      begin
        if LOut >= ACap then begin AOut := LOut; Exit(True); end;
        Write8(ADst + LOut, Cardinal(ReadN(ASrc + LIn, 1)));
        Inc(LOut); Inc(LIn);
      end;
    end
    else
      while LIn < LChunkEnd do
      begin
        LFlags := Cardinal(ReadN(ASrc + LIn, 1));
        Inc(LIn);
        for I := 0 to 7 do
        begin
          if LIn >= LChunkEnd then Break;
          if ((LFlags shr I) and 1) = 0 then
          begin
            if LOut >= ACap then begin AOut := LOut; Exit(True); end;
            B := Cardinal(ReadN(ASrc + LIn, 1));
            Inc(LIn);
            Write8(ADst + LOut, B);
            Inc(LOut);
          end
          else
          begin
            if LIn + 2 > LChunkEnd then Exit;
            T := Cardinal(ReadN(ASrc + LIn, 2));
            Inc(LIn, 2);
            LPos := LOut - LChunkStart;
            if LPos = 0 then Exit;
            LOffBits := 4;
            while (UInt64(1) shl LOffBits) < LPos do Inc(LOffBits);
            LLen := Integer(T and ((Cardinal(1) shl (16 - LOffBits)) - 1)) + 3;
            LOff := Integer(T shr (16 - LOffBits)) + 1;
            if UInt64(LOff) > LPos then Exit;
            for K := 0 to LLen - 1 do
            begin
              if LOut >= ACap then begin AOut := LOut; Exit(True); end;
              Write8(ADst + LOut, Cardinal(ReadN(ADst + LOut - UInt64(LOff), 1)));
              Inc(LOut);
            end;
          end;
        end;
      end;
    LIn := LChunkEnd;
  end;
  AOut := LOut;
  Result := True;
end;

function TEmu64.HandleApi(AAddr: UInt64): Boolean;
var
  LIndex: Integer;
  LName, LModule: string;
  LWide: string;
  LRet, A1, A2, A3, A4, LResult, LKey, LDst, LCopyOut: UInt64;
  I, LCopy, LN, LDstLen: Integer;
begin
  Result := True;
  LIndex := Integer((AAddr - FakeApiBase) div 16);
  if (LIndex < 0) or (LIndex > High(FApis)) then Exit(False);
  LName := FApis[LIndex].Name;
  LModule := FApis[LIndex].Module;
  LRet := ReadN(R[4], 8);
  A1 := R[1];
  A2 := R[2];
  A3 := R[8];
  A4 := R[9];
  LResult := 1;
  if FRoutine and (Length(FApiLog) < 100000) then
  begin
    SetLength(FApiLog, Length(FApiLog) + 1);
    FApiLog[High(FApiLog)] := LowerCase(LModule) + '!' + LName + ' from 0x' + IntToHex(LRet, 1) + ' (rcx 0x' + IntToHex(A1, 1) + ', rdx 0x' + IntToHex(A2, 1) + ')';
  end;
  if LName = 'VirtualAlloc' then
  begin
    if (A1 <> 0) and (A2 <> 0) and (A1 >= $10000) and (A1 + A2 < UInt64($70000000)) then
    begin
      MapPages(A1, A2, False);
      LResult := A1;
    end
    else
      LResult := AllocHeap(A2);
  end
  else if LName = 'VirtualProtect' then
  begin
    if (A4 <> 0) and Mapped(A4) then WriteN(A4, 4, 4);
    LResult := 1;
  end
  else if LName = 'VirtualFree' then LResult := 1
  else if LName = 'WriteProcessMemory' then
  begin
    CaptureWrittenBuffer(A3, A4);
    if (ReadN(R[4] + $28, 8) <> 0) and Mapped(ReadN(R[4] + $28, 8)) then WriteN(ReadN(R[4] + $28, 8), 8, A4);
    LResult := 1;
  end
  else if (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExW') then
  begin
    // the name is UTF-16
    LWide := '';
    if (A1 <> 0) and Mapped(A1) then
      for LCopy := 0 to 259 do
      begin
        LN := Integer(ReadN(A1 + UInt64(LCopy) * 2, 2));
        if LN = 0 then Break;
        LWide := LWide + Char(LN and $FF);
      end;
    LResult := ModuleHandle(LWide);
  end
  else if (LName = 'LoadLibraryA') or (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExA') then LResult := ModuleHandle(ReadCString(A1))
  else if (LName = 'GetModuleHandleA') or (LName = 'GetModuleHandleW') then
  begin
    if A1 = 0 then LResult := FImageBase else LResult := ModuleHandle(ReadCString(A1));
  end
  else if LName = 'GetProcAddress' then
  begin
    if (A1 >= ModuleHandleBase) and (((A1 - ModuleHandleBase) div ModuleSpacing) < UInt64(Length(FModules))) then LModule := FModules[(A1 - ModuleHandleBase) div ModuleSpacing]
    else if (A1 >= UInt64($7FF7F0000000)) and (A1 < UInt64($7FF7F0000000) + 3 * UInt64($1000000)) then
      // the three made-up system modules of the lists of the loader (ntdll, kernel32, kernelbase)
      case (A1 - UInt64($7FF7F0000000)) div UInt64($1000000) of 0: LModule := 'ntdll.dll'; 1: LModule := 'kernel32.dll'; else LModule := 'kernelbase.dll'; end
    else LModule := 'kernel32.dll';
    if A2 < $10000 then LResult := NewApi(LModule, '', Integer(A2)) else LResult := NewApi(LModule, ReadCString(A2), -1);
  end
  else if (LName = 'ExitProcess') or (LName = 'TerminateProcess') or (LName = 'ExitThread') then
  begin
    FStop := esExit;
    Exit(True);
  end
  else if LName = 'GetTickCount' then begin Inc(FTick, 15); LResult := FTick; end
  else if LName = 'GetCurrentProcess' then LResult := UInt64(-1)
  else if (LName = 'GetCurrentProcessId') or (LName = 'GetCurrentThreadId') then LResult := 1000
  else if LName = 'GetProcessHeap' then LResult := HeapBase - $1000
  else if LName = 'GetLastError' then LResult := 0
  else if (LName = 'SetLastError') or (LName = 'FlushInstructionCache') or (LName = 'Sleep') then LResult := 1
  else if (LName = 'FlsAlloc') or (LName = 'TlsAlloc') then
  begin
    LResult := FSlotNext;
    Inc(FSlotNext);
  end
  else if ((LName = 'FlsGetValue') or (LName = 'FlsGetValue2')) or (LName = 'TlsGetValue') then
  begin
    LKey := A1;
    if Copy(LName, 1, 11) = 'FlsGetValue' then Inc(LKey, $1000);
    if not FSlots.TryGetValue(LKey, LResult) then LResult := 0;
  end
  else if (LName = 'FlsSetValue') or (LName = 'TlsSetValue') then
  begin
    LKey := A1;
    if LName = 'FlsSetValue' then Inc(LKey, $1000);
    FSlots.AddOrSetValue(LKey, A2);
    LResult := 1;
  end
  else if (LName = 'FlsFree') or (LName = 'TlsFree') then LResult := 1
  else if (LName = 'WideCharToMultiByte') or (LName = 'MultiByteToWideChar') then
  begin
    // plain ASCII conversion; a size of 0 asks for the length needed
    LDst := ReadN(R[4] + $28, 8);
    LDstLen := Integer(ReadN(R[4] + $30, 8) and $FFFFFFFF);
    LN := Integer(A4 and $FFFFFFFF);
    if LName = 'WideCharToMultiByte' then
    begin
      if LN < 0 then begin LN := 0; while (LN < 100000) and Mapped(A3 + UInt64(LN) * 2) and (ReadN(A3 + UInt64(LN) * 2, 2) <> 0) do Inc(LN); Inc(LN); end;
      LResult := LN;
      if (LDstLen > 0) and (LDst <> 0) and Mapped(LDst) then
        for LCopy := 0 to Min2(LN, LDstLen) - 1 do Write8(LDst + UInt64(LCopy), Cardinal(ReadN(A3 + UInt64(LCopy) * 2, 2) and $FF));
    end
    else
    begin
      if LN < 0 then begin LN := 0; while (LN < 100000) and Mapped(A3 + UInt64(LN)) and (ReadN(A3 + UInt64(LN), 1) <> 0) do Inc(LN); Inc(LN); end;
      LResult := LN;
      if (LDstLen > 0) and (LDst <> 0) and Mapped(LDst) then
        for LCopy := 0 to Min2(LN, LDstLen) - 1 do WriteN(LDst + UInt64(LCopy) * 2, 2, ReadN(A3 + UInt64(LCopy), 1));
    end;
  end
  else if (LName = 'GetStdHandle') then LResult := 3 + (A1 and 7)
  else if (LName = 'GetFileType') then LResult := 2
  else if (LName = 'IsDebuggerPresent') or (LName = 'IsProcessorFeaturePresent') or (LName = 'CheckRemoteDebuggerPresent') then LResult := 0
  else if (LName = 'GetCommandLineA') or (LName = 'GetCommandLineW') then
  begin
    if FCmdA = 0 then
    begin
      FCmdA := AllocHeap(64);
      FCmdW := AllocHeap(128);
      for I := 1 to 7 do begin Write8(FCmdA + UInt64(I - 1), Ord('app.exe'[I])); WriteN(FCmdW + UInt64(I - 1) * 2, 2, Ord('app.exe'[I])); end;
    end;
    if LName = 'GetCommandLineA' then LResult := FCmdA else LResult := FCmdW;
  end
  else if (LName = 'GetEnvironmentStringsW') or (LName = 'GetEnvironmentStrings') then
  begin
    if FEnvW = 0 then FEnvW := AllocHeap(64);
    LResult := FEnvW;
  end
  else if (LName = 'QueryPerformanceCounter') or (LName = 'GetSystemTimeAsFileTime') or (LName = 'GetSystemTimePreciseAsFileTime') then
  begin
    AdvanceClock(20000);
    if (A1 <> 0) and Mapped(A1) then WriteN(A1, 8, UInt64(FClock));
    LResult := 1;
  end
  else if (LName = 'QueryPerformanceFrequency') then
  begin
    if (A1 <> 0) and Mapped(A1) then WriteN(A1, 8, 10000000);
    LResult := 1;
  end
  else if (LName = 'GetStartupInfoA') or (LName = 'GetStartupInfoW') then
  begin
    if (A1 <> 0) and Mapped(A1) then WriteN(A1, 4, 104);
    LResult := 0;
  end
  else if (LName = 'GetACP') then LResult := 1252
  else if (LName = 'GetCurrentThread') then LResult := UInt64(-2)
  else if (LName = 'HeapCreate') then LResult := HeapBase - $1000
  else if (LName = 'GetModuleHandleExW') or (LName = 'GetModuleHandleExA') then
  begin
    if (A3 <> 0) and Mapped(A3) then WriteN(A3, 8, FImageBase);
    LResult := 1;
  end
  else if (LName = 'HeapAlloc') or (LName = 'RtlAllocateHeap') then LResult := AllocHeap(A3)
  else if (LName = 'HeapReAlloc') or (LName = 'RtlReAllocateHeap') then
  begin
    LResult := AllocHeap(A4);
    if (A3 <> 0) and (A4 <= $1000000) and Mapped(A3) then
      for LCopy := 0 to Integer(A4) - 1 do
      begin
        if not Mapped(A3 + UInt64(LCopy)) then Break;
        Write8(LResult + UInt64(LCopy), Cardinal(ReadN(A3 + UInt64(LCopy), 1)));
      end;
  end
  else if LName = 'VirtualQuery' then
  begin
    // MEMORY_BASIC_INFORMATION of the page of the address: committed when the page exists, free when not (one page at a time)
    LResult := 0;
    if (A3 >= 48) and Mapped(A2) and Mapped(A2 + 47) then
    begin
      for LCopy := 0 to 11 do WriteN(A2 + UInt64(LCopy) * 4, 4, 0);
      WriteN(A2, 8, A1 and not UInt64($FFF));
      WriteN(A2 + 24, 8, $1000);
      if Mapped(A1) then
      begin
        WriteN(A2 + 8, 8, A1 and not UInt64($FFF));
        WriteN(A2 + 16, 4, $40);
        WriteN(A2 + 32, 4, $1000);
        WriteN(A2 + 36, 4, $40);
        WriteN(A2 + 40, 4, $20000);
      end
      else WriteN(A2 + 32, 4, $10000);
      LResult := 48;
    end;
  end
  else if (LName = 'InitializeCriticalSection') or (LName = 'EnterCriticalSection') or (LName = 'LeaveCriticalSection') or (LName = 'DeleteCriticalSection') or
    (LName = 'SetUnhandledExceptionFilter') or (LName = 'RtlAddFunctionTable') or (LName = 'RtlDeleteFunctionTable') then
    LResult := 0   // one thread only: a critical section never waits, so nothing is stored
  else if (LName = 'InitializeCriticalSectionAndSpinCount') or (LName = 'InitializeCriticalSectionEx') or (LName = 'TryEnterCriticalSection') or
    (LName = 'DisableThreadLibraryCalls') or (LName = 'ReleaseMutex') or (LName = 'SetEvent') or (LName = 'ResetEvent') then
    LResult := 1
  else if (LName = 'EncodePointer') or (LName = 'DecodePointer') then LResult := A1   // the pointer is not scrambled
  else if (LName = 'WaitForSingleObject') or (LName = 'WaitForSingleObjectEx') then LResult := 0
  else if (LName = 'CreateMutexA') or (LName = 'CreateMutexW') or (LName = 'CreateEventA') or (LName = 'CreateEventW') or (LName = 'CreateSemaphoreA') or (LName = 'CreateSemaphoreW') then
  begin
    Inc(FTickN);
    LResult := $F20 + (FTickN and $FF) * 4;
  end
  else if LName = 'GetTickCount64' then begin Inc(FTickN, 15); LResult := FTickN; end
  else if (LName = 'IsBadReadPtr') or (LName = 'IsBadWritePtr') or (LName = 'IsBadCodePtr') then LResult := 0   // every pointer is good (the answer 0 = readable)
  else if (LName = 'RtlDecompressBuffer') or (LName = 'RtlDecompressBufferEx') then
  begin
    // RtlDecompressBuffer(format, out buffer, out size, in buffer, in size, out final size): only LZNT1 (format 2); the result is computed here
    if (A1 and $FF) <> 2 then LResult := $C000025F
    else if Lznt1Decompress(A4, Cardinal(ReadN(R[4] + $28, 8)), A2, A3, LCopyOut) then
    begin
      LResult := 0;
      LDst := ReadN(R[4] + $30, 8);
      if (LDst <> 0) and Mapped(LDst) and Mapped(LDst + 3) then WriteN(LDst, 4, LCopyOut);
    end
    else LResult := $C0000242;
  end
  else if (LName = 'RtlMoveMemory') or (LName = 'RtlCopyMemory') or (LName = 'memcpy') or (LName = 'memmove') then
  begin
    LResult := A1;
    if (A3 <= $1000000) and Mapped(A1) and Mapped(A2) then
      for LCopy := 0 to Integer(A3) - 1 do
        Write8(A1 + UInt64(LCopy), Cardinal(ReadN(A2 + UInt64(LCopy), 1)));
  end
  else if (LName = 'RtlZeroMemory') or (LName = 'RtlSecureZeroMemory') then
  begin
    if (A2 <= $1000000) and Mapped(A1) then
      for LCopy := 0 to Integer(A2) - 1 do Write8(A1 + UInt64(LCopy), 0);
  end
  else if (LName = 'RtlFillMemory') or (LName = 'memset') then
  begin
    if LName = 'memset' then begin LResult := A1; LCopy := Integer(A3); A3 := A2; A2 := UInt64(LCopy); end;
    if (A2 <= $1000000) and Mapped(A1) then
      for LCopy := 0 to Integer(A2) - 1 do Write8(A1 + UInt64(LCopy), Cardinal(A3 and $FF));
  end
  else if (LName = 'GlobalAlloc') or (LName = 'LocalAlloc') then LResult := AllocHeap(A2)
  else if (LName = 'GetModuleFileNameA') or (LName = 'GetModuleFileNameW') then
  begin
    LResult := 0;
    if (A2 <> 0) and Mapped(A2) and (A3 > 24) then
    begin
      if LName = 'GetModuleFileNameA' then
      begin
        for I := 1 to 10 do Write8(A2 + UInt64(I - 1), Ord('C:\app.exe'[I]));
        Write8(A2 + 10, 0);
      end
      else
      begin
        for I := 1 to 10 do WriteN(A2 + UInt64(I - 1) * 2, 2, Ord('C:\app.exe'[I]));
        WriteN(A2 + 20, 2, 0);
      end;
      LResult := 10;
    end;
  end
  else if FLenient and ((LName = 'malloc') or (LName = '_malloc_base')) then LResult := AllocHeap(A1)
  else if FLenient and (LName = 'calloc') then LResult := AllocHeap(A1 * A2)
  else if FLenient and ((LName = 'free') or (LName = '_free_base') or (LName = 'HeapFree') or (LName = 'RtlFreeHeap')) then LResult := 1
  else if LName = 'GetSystemInfo' then
  begin
    if Mapped(A1) and Mapped(A1 + 47) then
    begin
      WriteN(A1 + 4, 4, 4096);
      WriteN(A1 + 8, 8, $10000);
      WriteN(A1 + 16, 8, UInt64($00007FFFFFFEFFFF));
      WriteN(A1 + 32, 4, 65536);
    end;
    LResult := 0;
  end
  else if FLenient then
  begin
    // not known: 1 (success for a BOOL, non-zero for a handle; the routine goes on, the list says which calls were answered so)
    LModule := LowerCase(LModule) + '!' + LName;
    if FApiCalls.ContainsKey(LModule) then FApiCalls[LModule] := FApiCalls[LModule] + 1 else FApiCalls.Add(LModule, 1);
    LResult := 1;
  end
  else
  begin
    FNote := 'call of ' + LModule + '!' + LName;
    if FApis[LIndex].Ordinal >= 0 then FNote := FNote + '#' + IntToStr(FApis[LIndex].Ordinal);
    FNote := FNote + ' from 0x' + IntToHex(LRet, 8);
    if (FEarly <> 0) and (FindPage(LRet - 1) >= 0) and (Length(FRecs[FindPage(LRet - 1)].Wb) <> 0) and (FRecs[FindPage(LRet - 1)].Wb[Integer((LRet - 1) and (PageSize - 1))] <> 0) then
    begin
      FStop := esTailJump;
      FTail := FEarly;
      FNote := FNote + ' (the program started; the end of the loader is not exact)';
    end
    else
    begin
      FStop := esUnknownApi;
      // the call comes from code of the image that the run did not write: that code lies in the file as it is (see the 32 bit interpreter)
      if (LRet - 1 >= FImageBase) and (LRet - 1 < FImageBase + FSizeOfImage) and (FindPage(LRet - 1) >= 0) and not FRecs[FindPage(LRet - 1)].Written then
      begin
        if ImageWritten then
          FNote := FNote + '; that code was not written by the loader'
        else
          FNote := FNote + '; the loader wrote nothing into the image: that code lies in the file as it is, not packed (a stub before a program that is not packed, or an unpacked dump)';
      end;
    end;
    Exit(True);
  end;
  R[0] := LResult;
  R[4] := R[4] + 8;
  FRip := LRet;
end;

// Routine mode: the list of loaded modules that programs walk to find Windows functions without an import table (PEB -> Ldr -> InMemoryOrderModuleList -> DllBase ->
// export table). The modules are made up: ntdll, kernel32 and kernelbase with the export names below; every export points to a made-up function that the interpreter answers.
function MinU(A, B: Cardinal): Cardinal;
begin
  if A < B then Result := A else Result := B;
end;

// The export table of a DLL file (data only): ANames gets 'name=function RVA' (RVA 0 for a forwarded export), ASize the SizeOfImage. False when the file is not readable.
function ExportTableOf(const APath: string; ANames: TStringList; out ASize: Cardinal; out AImage: TBytes): Boolean;
var
  LStream: TFileStream;
  B: TBytes;
  PE, LOpt, LSecs, LNum, LExp, LExpSize, I, LCountN, LAt, LFn, LOrd, LRva: Cardinal;
  LNameAt, LOrdAt, LFnAt: Integer;
  P: Integer;
  LName: string;
  function Off(ARva: Cardinal): Integer;
  var S: Cardinal;
  begin
    Result := -1;
    if ARva < LE32(B, Integer(LOpt + 60)) then Exit(Integer(ARva));
    for S := 0 to LNum - 1 do
    begin
      LAt := LSecs + S * 40;
      if (ARva >= LE32(B, Integer(LAt + 12))) and (ARva < LE32(B, Integer(LAt + 12)) + Cardinal(LE32(B, Integer(LAt + 16)))) then
        Exit(Integer(ARva - LE32(B, Integer(LAt + 12)) + LE32(B, Integer(LAt + 20))));
    end;
  end;
begin
  Result := False;
  ASize := 0;
  AImage := nil;
  if not FileExists(APath) then Exit;
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      if LStream.Size > 64 * 1024 * 1024 then Exit;
      SetLength(B, LStream.Size);
      if LStream.Size > 0 then LStream.ReadBuffer(B[0], LStream.Size);
    finally
      LStream.Free;
    end;
    if (Length(B) < 512) or (LE16(B, 0) <> $5A4D) then Exit;
    PE := LE32(B, $3C);
    if LE32(B, Integer(PE)) <> $4550 then Exit;
    LNum := LE16(B, Integer(PE + 6));
    LOpt := PE + 24;
    LSecs := LOpt + LE16(B, Integer(PE + 20));
    if LE16(B, Integer(LOpt)) <> $20B then Exit;
    ASize := LE32(B, Integer(LOpt + 56));
    // the mapped image: headers and sections at their virtual addresses (data only; the code is never run, but programs read it to look for byte patterns)
    if ASize <= 64 * 1024 * 1024 then
    begin
      SetLength(AImage, ASize);
      FillChar(AImage[0], ASize, 0);
      Move(B[0], AImage[0], MinU(Cardinal(Length(B)), MinU(LE32(B, Integer(LOpt + 60)), ASize)));
      for I := 0 to LNum - 1 do
      begin
        LAt := LSecs + I * 40;
        LRva := LE32(B, Integer(LAt + 12));
        LFn := MinU(LE32(B, Integer(LAt + 16)), LE32(B, Integer(LAt + 8)));
        LOrd := LE32(B, Integer(LAt + 20));
        if (LRva < ASize) and (LOrd < Cardinal(Length(B))) then
          Move(B[LOrd], AImage[LRva], MinU(LFn, MinU(ASize - LRva, Cardinal(Length(B)) - LOrd)));
      end;
    end;
    LExp := LE32(B, Integer(LOpt + 112));
    LExpSize := LE32(B, Integer(LOpt + 116));
    if LExp = 0 then Exit;
    P := Off(LExp);
    if P < 0 then Exit;
    LCountN := LE32(B, P + $18);
    LFnAt := Off(LE32(B, P + $1C));
    LNameAt := Off(LE32(B, P + $20));
    LOrdAt := Off(LE32(B, P + $24));
    if (LNameAt < 0) or (LOrdAt < 0) or (LFnAt < 0) or (LCountN > 20000) then Exit;
    for I := 0 to LCountN - 1 do
    begin
      P := Off(LE32(B, LNameAt + Integer(I) * 4));
      if P < 0 then Continue;
      LName := '';
      LAt := 0;
      while (P + Integer(LAt) < Length(B)) and (B[P + Integer(LAt)] <> 0) and (LAt < 120) do
      begin
        LName := LName + Chr(B[P + Integer(LAt)]);
        Inc(LAt);
      end;
      LOrd := LE16(B, LOrdAt + Integer(I) * 2);
      LFn := LE32(B, LFnAt + Integer(LOrd) * 4);
      LRva := LFn;
      if (LRva >= LExp) and (LRva < LExp + LExpSize) then LRva := 0;   // forwarded to another DLL
      ANames.Add(LName + '=' + IntToStr(LRva));
    end;
    Result := ANames.Count > 0;
  except
    Result := False;
  end;
end;

procedure TEmu64.PrepareLoaderData;
begin
  SetupLoaderData;
end;

// A library that the program loads (LoadLibrary, GetModuleHandle) as a made-up module at its handle: the PE header and the export directory with the names of the real file
// (System32 or Emu64ModuleDir), every export a made-up function that the interpreter answers. Like the three modules of the lists of the loader, but made when the program asks.
procedure TEmu64.BuildExportModule(const AName: string; ABase: UInt64);
var
  LDll, LName: string;
  LTable: TStringList;
  LRealSize, LPeAt: Cardinal;
  LImg: TBytes;
  LCount, J, K: Integer;
  LTotal, LExpRva, LStr, LFunc: UInt64;
begin
  if (Pos('.', AName) = 0) or (Pos(chr(92), AName) > 0) or (Pos('/', AName) > 0) then Exit;
  LDll := Emu64ModuleDir;
  if LDll = '' then LDll := GetEnvironmentVariable('SystemRoot') + chr(92) + 'System32';
  LTable := TStringList.Create;
  try
    if not ExportTableOf(LDll + chr(92) + AName, LTable, LRealSize, LImg) then Exit;
    LCount := LTable.Count;
    if LCount = 0 then Exit;
    LExpRva := (UInt64(LRealSize) + $FFF) and not UInt64($FFF);
    if LExpRva < $1000 then LExpRva := $1000;
    LTotal := LExpRva + $200 + 10 * UInt64(LCount);
    for J := 0 to LCount - 1 do LTotal := LTotal + UInt64(Length(LTable.Names[J])) + 1;
    LTotal := (LTotal + $FFF) and not UInt64($FFF);
    if LTotal > ModuleSpacing then Exit;
    MapPages(ABase, LTotal, False);
    WriteN(ABase, 2, $5A4D);
    WriteN(ABase + $3C, 4, $80);
    WriteN(ABase + $80, 4, $4550);
    WriteN(ABase + $84, 2, $8664);
    WriteN(ABase + $94, 2, $F0);
    WriteN(ABase + $98, 2, $20B);
    WriteN(ABase + $98 + $38, 4, LTotal);
    WriteN(ABase + $98 + $70, 4, LExpRva);
    WriteN(ABase + $98 + $74, 4, LTotal - LExpRva);
    if Length(LImg) > 0 then
    begin
      for K := 0 to High(LImg) do
        if LImg[K] <> 0 then Write8(ABase + UInt64(K), LImg[K]);
      LPeAt := Cardinal(LImg[$3C]) or (Cardinal(LImg[$3D]) shl 8);
      WriteN(ABase + LPeAt + 24 + 56, 4, LTotal);
      WriteN(ABase + LPeAt + 24 + 112, 4, LExpRva);
      WriteN(ABase + LPeAt + 24 + 116, 4, LTotal - LExpRva);
    end
    else
    begin
      // two sections, so that a program that checks that a function lies in a section is satisfied
      WriteN(ABase + $86, 2, 2);
      WriteN(ABase + $98 + $3C, 4, $1000);
      for K := 1 to 5 do Write8(ABase + $188 + UInt64(K - 1), Ord('.text'[K]));
      WriteN(ABase + $188 + 8, 4, LExpRva - $1000);
      WriteN(ABase + $188 + 12, 4, $1000);
      WriteN(ABase + $188 + 16, 4, LExpRva - $1000);
      WriteN(ABase + $188 + 20, 4, $1000);
      WriteN(ABase + $188 + 36, 4, $60000020);
      for K := 1 to 6 do Write8(ABase + $188 + 40 + UInt64(K - 1), Ord('.edata'[K]));
      WriteN(ABase + $188 + 40 + 8, 4, LTotal - LExpRva);
      WriteN(ABase + $188 + 40 + 12, 4, LExpRva);
      WriteN(ABase + $188 + 40 + 16, 4, LTotal - LExpRva);
      WriteN(ABase + $188 + 40 + 20, 4, LExpRva);
      WriteN(ABase + $188 + 40 + 36, 4, $40000040);
    end;
    LStr := LExpRva + $100 + 10 * UInt64(LCount);
    WriteN(ABase + LExpRva + $0C, 4, $90);
    WriteN(ABase + LExpRva + $10, 4, 1);
    WriteN(ABase + LExpRva + $14, 4, LCount);
    WriteN(ABase + LExpRva + $18, 4, LCount);
    WriteN(ABase + LExpRva + $1C, 4, LExpRva + $100);
    WriteN(ABase + LExpRva + $20, 4, LExpRva + $100 + 4 * UInt64(LCount));
    WriteN(ABase + LExpRva + $24, 4, LExpRva + $100 + 8 * UInt64(LCount));
    for J := 0 to LCount - 1 do
    begin
      LName := LTable.Names[J];
      LFunc := NewApi(AName, LName, -1);
      WriteN(ABase + LExpRva + $100 + 4 * UInt64(J), 4, LFunc - ABase);
      WriteN(ABase + LExpRva + $100 + 4 * UInt64(LCount) + 4 * UInt64(J), 4, LStr);
      WriteN(ABase + LExpRva + $100 + 8 * UInt64(LCount) + 2 * UInt64(J), 2, J);
      for K := 1 to Length(LName) do Write8(ABase + LStr + UInt64(K - 1), Ord(LName[K]));
      Write8(ABase + LStr + UInt64(Length(LName)), 0);
      LStr := LStr + UInt64(Length(LName)) + 1;
    end;
  finally
    LTable.Free;
  end;
end;

procedure TEmu64.SetupLoaderData;
const
  LdrBase = UInt64($7FFC0000);
  EntryAt = $1000;
  EntrySize = $200;
  Names: array[0..2] of string = ('ntdll.dll', 'kernel32.dll', 'kernelbase.dll');
  NtNames = 'NtAllocateVirtualMemory,NtFreeVirtualMemory,NtProtectVirtualMemory,NtQueryInformationProcess,NtSetInformationThread,NtClose,NtCreateFile,NtReadFile,NtWriteFile,' +
    'NtDelayExecution,NtQuerySystemInformation,NtTerminateProcess,NtCreateThreadEx,NtOpenProcess,NtReadVirtualMemory,NtWriteVirtualMemory,NtUnmapViewOfSection,' +
    'LdrLoadDll,LdrGetProcedureAddress,LdrGetDllHandle,RtlAllocateHeap,RtlFreeHeap,RtlReAllocateHeap,RtlGetVersion,RtlInitUnicodeString,RtlMoveMemory,RtlZeroMemory,RtlExitUserProcess,' +
    'RtlCreateHeap,RtlDestroyHeap,RtlAddFunctionTable,RtlLookupFunctionEntry,RtlUnwind,RtlCaptureContext,RtlRestoreContext,RtlCompareMemory,RtlRandomEx,RtlGetCurrentPeb,' +
    'RtlAllocateAndInitializeSid,RtlDosPathNameToNtPathName_U,RtlFillMemory,memcpy,memset,memmove,strlen,wcslen,strcmp,_stricmp,_wcsicmp,toupper,tolower';
  K32Names = 'AddVectoredExceptionHandler,AllocConsole,CloseHandle,CopyFileA,CopyFileW,CreateDirectoryA,CreateDirectoryW,CreateEventA,CreateEventW,CreateFileA,CreateFileW,' +
    'CreateFileMappingA,CreateFileMappingW,CreateMutexA,CreateMutexW,CreateProcessA,CreateProcessW,CreateRemoteThread,CreateThread,CreateToolhelp32Snapshot,DeleteFileA,DeleteFileW,' +
    'DeviceIoControl,DuplicateHandle,ExitProcess,ExitThread,ExpandEnvironmentStringsA,ExpandEnvironmentStringsW,FindClose,FindFirstFileA,FindFirstFileW,FindNextFileA,FindNextFileW,' +
    'FlushFileBuffers,FlushInstructionCache,FreeLibrary,GetACP,GetCommandLineA,GetCommandLineW,GetComputerNameA,GetComputerNameW,GetCurrentDirectoryA,GetCurrentDirectoryW,' +
    'GetCurrentProcess,GetCurrentProcessId,GetCurrentThread,GetCurrentThreadId,GetEnvironmentVariableA,GetEnvironmentVariableW,GetExitCodeProcess,GetFileAttributesA,GetFileAttributesW,' +
    'GetFileSize,GetFileSizeEx,GetLastError,GetLocalTime,GetLogicalDrives,GetModuleFileNameA,GetModuleFileNameW,GetModuleHandleA,GetModuleHandleExA,GetModuleHandleExW,GetModuleHandleW,' +
    'GetNativeSystemInfo,GetProcAddress,GetProcessHeap,GetStartupInfoA,GetStartupInfoW,GetSystemDirectoryA,GetSystemDirectoryW,GetSystemInfo,GetSystemTime,GetSystemTimeAsFileTime,' +
    'GetTempPathA,GetTempPathW,GetThreadContext,GetTickCount,GetTickCount64,GetUserDefaultLangID,GetVersion,GetVersionExA,GetVersionExW,GetWindowsDirectoryA,GetWindowsDirectoryW,' +
    'GlobalAlloc,GlobalFree,GlobalLock,GlobalUnlock,HeapAlloc,HeapCreate,HeapDestroy,HeapFree,HeapReAlloc,HeapSetInformation,HeapSize,InitializeCriticalSection,' +
    'InitializeCriticalSectionAndSpinCount,IsBadReadPtr,IsDebuggerPresent,IsProcessorFeaturePresent,LeaveCriticalSection,EnterCriticalSection,DeleteCriticalSection,LoadLibraryA,' +
    'LoadLibraryExA,LoadLibraryExW,LoadLibraryW,LocalAlloc,LocalFree,LockResource,LoadResource,FindResourceA,FindResourceW,SizeofResource,MapViewOfFile,MoveFileA,MoveFileW,MultiByteToWideChar,' +
    'OpenEventA,OpenMutexA,OpenProcess,OpenThread,OutputDebugStringA,OutputDebugStringW,Process32First,Process32FirstW,Process32Next,Process32NextW,QueryPerformanceCounter,' +
    'QueryPerformanceFrequency,ReadFile,ReadProcessMemory,ReleaseMutex,ResumeThread,SetEvent,SetFilePointer,SetFilePointerEx,SetLastError,SetThreadContext,SetUnhandledExceptionFilter,' +
    'Sleep,SuspendThread,TerminateProcess,TerminateThread,TlsAlloc,TlsFree,TlsGetValue,TlsSetValue,UnhandledExceptionFilter,UnmapViewOfFile,VirtualAlloc,VirtualAllocEx,VirtualFree,' +
    'VirtualProtect,VirtualProtectEx,VirtualQuery,VirtualQueryEx,WaitForMultipleObjects,WaitForSingleObject,WideCharToMultiByte,WinExec,WriteConsoleA,WriteConsoleW,WriteFile,' +
    'WriteProcessMemory,lstrcatA,lstrcmpA,lstrcmpiA,lstrcpyA,lstrlenA,lstrlenW,Wow64DisableWow64FsRedirection,K32EnumProcesses,K32GetModuleFileNameExA,CheckRemoteDebuggerPresent';
var
  I, J, K: Integer;
  LText, LName, LDll: string;
  LBase, LEntry, LHead, LAddr, LFunc, LNameRva, LStr: UInt64;
  LCount: Integer;
  LTotal, LExpRva, KuserBase: UInt64;
  LRealSize: Cardinal;
  LReal: Boolean;
  LTable, LSorted, LSsn: TStringList;
  LRvaN, LSsnNo: Integer;
  LImg: TBytes;
  LPeAt: Cardinal;
  LImageBases: array[0..3] of UInt64;
  LSizes: array[0..3] of UInt64;
  LNames: array[0..3] of string;

  procedure PutW(AAddr: UInt64; const AText: string);
  var N: Integer;
  begin
    for N := 1 to Length(AText) do WriteN(AAddr + UInt64(N - 1) * 2, 2, Ord(AText[N]));
    WriteN(AAddr + UInt64(Length(AText)) * 2, 2, 0);
  end;
begin
  MapPages(LdrBase, $10000, False);
  // module 0 is the program, then the made-up ntdll, kernel32, kernelbase
  LNames[0] := 'program.exe';
  LImageBases[0] := FImageBase;
  LSizes[0] := FSizeOfImage;
  KuserBase := UInt64($7FFE0000);
  if not Mapped(KuserBase) then MapPages(KuserBase, $1000, False);
  for I := 0 to 2 do
  begin
    LNames[I + 1] := Names[I];
    LBase := UInt64($7FF7F0000000) + UInt64(I) * UInt64($1000000);
    LImageBases[I + 1] := LBase;
    LDll := Emu64ModuleDir;
    if LDll = '' then LDll := GetEnvironmentVariable('SystemRoot') + chr(92) + 'System32';
    LTable := TStringList.Create;
    LSorted := TStringList.Create;
    try
      LReal := ExportTableOf(LDll + chr(92) + Names[I], LTable, LRealSize, LImg);
      SetLength(FApiLog, Length(FApiLog) + 1);
      if LReal then FApiLog[High(FApiLog)] := 'module list: ' + Names[I] + ' with the export names of ' + LDll + chr(92) + Names[I]
      else FApiLog[High(FApiLog)] := 'module list: ' + Names[I] + ' with a short built-in list of export names (' + LDll + ' not readable)';
      if not LReal then
      begin
        if I = 0 then LText := NtNames else LText := K32Names;
        if I = 2 then LText := 'GetProcAddress,LoadLibraryA,LoadLibraryW,LoadLibraryExA,LoadLibraryExW,VirtualAlloc,VirtualProtect,VirtualFree,CreateFileW,GetModuleHandleW,GetProcAddressForCaller,Sleep';
        LTable.CommaText := LText;
        for K := 0 to LTable.Count - 1 do LTable[K] := LTable[K] + '=0';
        LRealSize := 0;
      end;
      // the names in the order of the real table (ascending, as the loader keeps them); Name=RVA
      LCount := LTable.Count;
      LExpRva := (UInt64(LRealSize) + $FFF) and not UInt64($FFF);
      if LExpRva < $1000 then LExpRva := $1000;
      LTotal := LExpRva + $200 + 10 * UInt64(LCount);
      for J := 0 to LCount - 1 do LTotal := LTotal + UInt64(Length(LTable.Names[J])) + 1;
      LTotal := (LTotal + $FFF) and not UInt64($FFF);
      LSizes[I + 1] := LTotal;
      MapPages(LBase, LTotal, False);
      WriteN(LBase, 2, $5A4D);
      WriteN(LBase + $3C, 4, $80);
      WriteN(LBase + $80, 4, $4550);
      WriteN(LBase + $84, 2, $8664);
      WriteN(LBase + $94, 2, $F0);
      WriteN(LBase + $98, 2, $20B);
      WriteN(LBase + $98 + $38, 4, LTotal);
      WriteN(LBase + $98 + $70, 4, LExpRva);
      WriteN(LBase + $98 + $74, 4, LTotal - LExpRva);
      if Length(LImg) > 0 then
      begin
        for K := 0 to High(LImg) do
          if LImg[K] <> 0 then Write8(LBase + UInt64(K), LImg[K]);
        LPeAt := Cardinal(LImg[$3C]) or (Cardinal(LImg[$3D]) shl 8);
        WriteN(LBase + LPeAt + 24 + 56, 4, LTotal);
        WriteN(LBase + LPeAt + 24 + 112, 4, LExpRva);
        WriteN(LBase + LPeAt + 24 + 116, 4, LTotal - LExpRva);
      end;
      // two sections: .text (the functions) and .edata (the export directory); programs that walk the exports check that a function lies in a section
      if Length(LImg) = 0 then
      begin
        WriteN(LBase + $86, 2, 2);
        WriteN(LBase + $98 + $3C, 4, $1000);
        WriteN(LBase + $98 + $18 + 0, 4, 0);
        for K := 1 to 5 do Write8(LBase + $188 + UInt64(K - 1), Ord('.text'[K]));
        WriteN(LBase + $188 + 8, 4, LExpRva - $1000);
        WriteN(LBase + $188 + 12, 4, $1000);
        WriteN(LBase + $188 + 16, 4, LExpRva - $1000);
        WriteN(LBase + $188 + 20, 4, $1000);
        WriteN(LBase + $188 + 36, 4, $60000020);
        for K := 1 to 6 do Write8(LBase + $188 + 40 + UInt64(K - 1), Ord('.edata'[K]));
        WriteN(LBase + $188 + 40 + 8, 4, LTotal - LExpRva);
        WriteN(LBase + $188 + 40 + 12, 4, LExpRva);
        WriteN(LBase + $188 + 40 + 16, 4, LTotal - LExpRva);
        WriteN(LBase + $188 + 40 + 20, 4, LExpRva);
        WriteN(LBase + $188 + 40 + 36, 4, $40000040);
      end;
      // ntdll: the Nt/Zw functions get stubs at their real addresses, numbered in the order of their addresses (the system call number)
      if (I = 0) and LReal then
      begin
        LSsn := TStringList.Create;
        try
          for J := 0 to LCount - 1 do
            if (Length(LTable.Names[J]) > 2) and (Copy(LTable.Names[J], 1, 2) = 'Nt') and (LTable.Names[J][3] >= 'A') and (LTable.Names[J][3] <= 'Z') and (StrToIntDef(LTable.ValueFromIndex[J], 0) <> 0) then
              LSsn.Add(Format('%.10d=%s', [StrToIntDef(LTable.ValueFromIndex[J], 0), Copy(LTable.Names[J], 3, 200)]));
          LSsn.Sort;
          SetLength(FSsnNames, LSsn.Count);
          for J := 0 to LSsn.Count - 1 do FSsnNames[J] := 'Nt' + LSsn.ValueFromIndex[J];
          for J := 0 to LCount - 1 do
          begin
            LName := LTable.Names[J];
            LRvaN := StrToIntDef(LTable.ValueFromIndex[J], 0);
            if (LRvaN = 0) or (Length(LName) < 3) or not ((Copy(LName, 1, 2) = 'Nt') or (Copy(LName, 1, 2) = 'Zw')) or (LName[3] < 'A') or (LName[3] > 'Z') then Continue;
            LSsnNo := -1;
            for K := 0 to High(FSsnNames) do
              if FSsnNames[K] = 'Nt' + Copy(LName, 3, 200) then begin LSsnNo := K; Break; end;
            if LSsnNo < 0 then Continue;
            // mov r10,rcx; mov eax,ssn; test byte ptr [7FFE0308h],1; jne +3; syscall; ret; int 2Eh; ret
            LAddr := LBase + UInt64(LRvaN);
            Write8(LAddr, $4C); Write8(LAddr + 1, $8B); Write8(LAddr + 2, $D1); Write8(LAddr + 3, $B8);
            WriteN(LAddr + 4, 4, LSsnNo);
            Write8(LAddr + 8, $F6); Write8(LAddr + 9, $04); Write8(LAddr + 10, $25);
            WriteN(LAddr + 11, 4, $7FFE0308);
            Write8(LAddr + 15, 1); Write8(LAddr + 16, $75); Write8(LAddr + 17, 3); Write8(LAddr + 18, $0F); Write8(LAddr + 19, $05);
            Write8(LAddr + 20, $C3); Write8(LAddr + 21, $CD); Write8(LAddr + 22, $2E); Write8(LAddr + 23, $C3);
          end;
        finally
          LSsn.Free;
        end;
      end;
      // the export directory: names sorted by ordinal of the real table, function RVAs real where there are stubs, else made-up functions
      LStr := LExpRva + $100 + 10 * UInt64(LCount);
      WriteN(LBase + LExpRva + $0C, 4, $90);
      WriteN(LBase + LExpRva + $10, 4, 1);
      WriteN(LBase + LExpRva + $14, 4, LCount);
      WriteN(LBase + LExpRva + $18, 4, LCount);
      WriteN(LBase + LExpRva + $1C, 4, LExpRva + $100);
      WriteN(LBase + LExpRva + $20, 4, LExpRva + $100 + 4 * UInt64(LCount));
      WriteN(LBase + LExpRva + $24, 4, LExpRva + $100 + 8 * UInt64(LCount));
      for J := 0 to LCount - 1 do
      begin
        LName := LTable.Names[J];
        LRvaN := StrToIntDef(LTable.ValueFromIndex[J], 0);
        if (I = 0) and LReal and (LRvaN <> 0) and (Length(LName) > 2) and ((Copy(LName, 1, 2) = 'Nt') or (Copy(LName, 1, 2) = 'Zw')) and (LName[3] >= 'A') and (LName[3] <= 'Z') then
          WriteN(LBase + LExpRva + $100 + 4 * UInt64(J), 4, LRvaN)
        else
        begin
          LFunc := NewApi(Names[I], LName, -1);
          WriteN(LBase + LExpRva + $100 + 4 * UInt64(J), 4, LFunc - LBase);
        end;
        WriteN(LBase + LExpRva + $100 + 4 * UInt64(LCount) + 4 * UInt64(J), 4, LStr);
        WriteN(LBase + LExpRva + $100 + 8 * UInt64(LCount) + 2 * UInt64(J), 2, J);
        for K := 1 to Length(LName) do Write8(LBase + LStr + UInt64(K - 1), Ord(LName[K]));
        Write8(LBase + LStr + UInt64(Length(LName)), 0);
        LStr := LStr + UInt64(Length(LName)) + 1;
      end;
    finally
      LSorted.Free;
      LTable.Free;
    end;
  end;
  // PEB_LDR_DATA at LdrBase: the three lists (load order +0x10, memory order +0x20, initialisation order +0x30)
  WriteN(LdrBase, 4, $58);
  WriteN(LdrBase + 4, 4, 1);
  for I := 0 to 3 do
  begin
    LEntry := LdrBase + EntryAt + UInt64(I) * EntrySize;
    for K := 0 to 2 do
    begin
      LAddr := LEntry + UInt64(K) * $10;
      if I < 3 then WriteN(LAddr, 8, LAddr + EntrySize) else WriteN(LAddr, 8, LdrBase + $10 + UInt64(K) * $10);
      if I > 0 then WriteN(LAddr + 8, 8, LAddr - EntrySize) else WriteN(LAddr + 8, 8, LdrBase + $10 + UInt64(K) * $10);
    end;
    WriteN(LEntry + $30, 8, LImageBases[I]);
    WriteN(LEntry + $38, 8, 0);
    WriteN(LEntry + $40, 4, LSizes[I]);
    WriteN(LEntry + $48, 2, Length(LNames[I]) * 2);
    WriteN(LEntry + $4A, 2, Length(LNames[I]) * 2 + 2);
    WriteN(LEntry + $50, 8, LEntry + $100);
    WriteN(LEntry + $58, 2, Length(LNames[I]) * 2);
    WriteN(LEntry + $5A, 2, Length(LNames[I]) * 2 + 2);
    WriteN(LEntry + $60, 8, LEntry + $100);
    PutW(LEntry + $100, LNames[I]);
  end;
  // the list heads point at the first entry: head.Flink = first link, head.Blink = last link
  for K := 0 to 2 do
  begin
    LHead := LdrBase + $10 + UInt64(K) * $10;
    WriteN(LHead, 8, LdrBase + EntryAt + UInt64(K) * $10);
    WriteN(LHead + 8, 8, LdrBase + EntryAt + 3 * EntrySize + UInt64(K) * $10);
  end;
  WriteN(PebBase + $18, 8, LdrBase);
end;

procedure TEmu64.SetupImports;
var
  LDir, LDirSize, LDesc, LNameRva, LThunk, LOrig, LHint: UInt64;
  LModule, LFunc: string;
  LFake: UInt64;
  LGuard: Integer;
  LOrd: Cardinal;
  LPe: UInt64;
begin
  LPe := ReadN(FImageBase + $3C, 4);
  LDir := ReadN(FImageBase + LPe + $90, 4);
  LDirSize := ReadN(FImageBase + LPe + $94, 4);
  if (LDir = 0) or (LDirSize = 0) then Exit;
  LDesc := FImageBase + LDir;
  LGuard := 0;
  while LGuard < 256 do
  begin
    if not Mapped(LDesc) then Break;
    LNameRva := ReadN(LDesc + 12, 4);
    if LNameRva = 0 then Break;
    LModule := LowerCase(ReadCString(FImageBase + LNameRva));
    LThunk := ReadN(LDesc + 16, 4);
    LOrig := ReadN(LDesc, 4);
    if LOrig = 0 then LOrig := LThunk;
    if LThunk = 0 then begin Inc(LDesc, 20); Inc(LGuard); Continue; end;
    LOrd := 0;
    while LOrd < 4096 do
    begin
      LHint := ReadN(FImageBase + LOrig + UInt64(LOrd) * 8, 8);
      if LHint = 0 then Break;
      if (LHint and UInt64($8000000000000000)) <> 0 then
        LFake := NewApi(LModule, '', Integer(LHint and $FFFF))
      else
      begin
        LFunc := ReadCString(FImageBase + (LHint and $FFFFFFFF) + 2);
        LFake := NewApi(LModule, LFunc, -1);
      end;
      WriteN(FImageBase + LThunk + UInt64(LOrd) * 8, 8, LFake);
      Inc(LOrd);
    end;
    Inc(LDesc, 20);
    Inc(LGuard);
  end;
end;

function TEmu64.Load(const AFile: TBytes): Boolean;
var
  PE, Opt, NSec, I, SecAt: Integer;
  LHeaders: Cardinal;
  LBudget, LCount, LK: Int64;
  VA, VSize, RawSize, RawAt, LEnd, LEntry: Cardinal;
  LAddr: UInt64;
  P: Integer;
begin
  Result := False;
  if (Length(AFile) < $200) or (LE16(AFile, 0) <> $5A4D) then Exit;
  PE := Integer(LE32(AFile, $3C));
  if (PE < 0) or (PE + 24 > Length(AFile)) or (LE32(AFile, PE) <> $4550) then Exit;
  if LE16(AFile, PE + 4) <> $8664 then
  begin
    FNote := 'not a 64 bit program';
    Exit;
  end;
  NSec := Integer(LE16(AFile, PE + 6));
  Opt := PE + 24;
  if LE16(AFile, Opt) <> $20B then Exit;
  FImageBase := LE64(AFile, Opt + 24);
  FSizeOfImage := LE32(AFile, Opt + 56);
  LHeaders := LE32(AFile, Opt + 60);
  LEntry := LE32(AFile, Opt + 16);
  if FSizeOfImage > FLimits.MaxImageBytes then
  begin
    FNote := 'the image is ' + IntToStr(FSizeOfImage div (1024 * 1024)) + ' MB, more than the limit of ' + IntToStr(FLimits.MaxImageBytes div (1024 * 1024)) + ' MB (maxImageMb in the section emulation of settings.json)';
    Exit;
  end;
  if (FSizeOfImage < $1000) or (FImageBase < UInt64($10000)) or ((FImageBase and $FFF) <> 0) then
  begin
    FNote := 'the size or the base of the image is not plausible';
    Exit;
  end;
  MapPages(FImageBase, FSizeOfImage, True);
  // the headers: no more than the image holds and the file has
  if LHeaders > FSizeOfImage then LHeaders := FSizeOfImage;
  if LHeaders > Cardinal(Length(AFile)) then LHeaders := Cardinal(Length(AFile));
  for I := 0 to Integer(LHeaders) - 1 do
  begin
    LAddr := FImageBase + UInt64(I);
    P := FindPage(LAddr);
    FRecs[P].Data[Integer(LAddr and (PageSize - 1))] := AFile[I];
  end;
  SecAt := Opt + Integer(LE16(AFile, PE + 20));
  // the section table: at most 96 sections (what Windows accepts) and all of them inside the file; a damaged header can claim 60000
  if (NSec < 1) or (NSec > 96) or (Int64(SecAt) + Int64(NSec) * 40 > Length(AFile)) then
  begin
    FNote := 'the section table is not plausible (' + IntToStr(NSec) + ' sections)';
    Exit;
  end;
  // the sections of a file do not overlap in the image: what is copied in all is at most twice the image, otherwise the table is damaged
  LBudget := Int64(FSizeOfImage) * 2 + 65536;
  for I := 0 to NSec - 1 do
  begin
    VSize := LE32(AFile, SecAt + I * 40 + 8);
    VA := LE32(AFile, SecAt + I * 40 + 12);
    RawSize := LE32(AFile, SecAt + I * 40 + 16);
    RawAt := LE32(AFile, SecAt + I * 40 + 20);
    // at most what the section holds on disk (see the 32 bit interpreter)
    if (RawSize > VSize) and (RawSize > ((VSize + $FFF) and not Cardinal($FFF))) then RawSize := (VSize + $FFF) and not Cardinal($FFF);
    if (VA >= FSizeOfImage) or (RawAt >= Cardinal(Length(AFile))) then Continue;
    LCount := RawSize;
    if LCount > Int64(Length(AFile)) - RawAt then LCount := Int64(Length(AFile)) - RawAt;
    if LCount > Int64(FSizeOfImage) - VA then LCount := Int64(FSizeOfImage) - VA;
    LBudget := LBudget - LCount;
    if LBudget < 0 then
    begin
      FNote := 'the sections overlap or the section table is damaged (more data than twice the image)';
      Exit;
    end;
    for LK := 0 to LCount - 1 do
    begin
      LAddr := FImageBase + UInt64(VA) + UInt64(LK);
      P := FindPage(LAddr);
      if P < 0 then Break;
      FRecs[P].Data[Integer(LAddr and (PageSize - 1))] := AFile[Int64(RawAt) + LK];
    end;
  end;
  MapPages(StackTop - StackSize, StackSize + $1000, False);
  MapPages(TebBase, $2000, False);
  MapPages(UInt64($7FFE0000), $1000, False);   // the shared page of the made-up system (empty until SetupLoaderData fills it)
  WriteN(TebBase + 8, 8, StackTop);
  WriteN(TebBase + $10, 8, StackTop - StackSize);
  WriteN(TebBase + $30, 8, TebBase);
  WriteN(TebBase + $60, 8, PebBase);
  WriteN(PebBase + $10, 8, FImageBase);
  WriteN(PebBase + $30, 8, HeapBase - $1000);
  FillChar(R, SizeOf(R), 0);
  R[4] := StackTop - 64;
  // the entry point of a DLL is called like DllMain(hinstance, DLL_PROCESS_ATTACH, 0): rcx, edx, r8
  if (LE16(AFile, PE + 22) and $2000) <> 0 then
  begin
    WriteN(R[4], 8, ReturnStub);
    R[1] := FImageBase;
    R[2] := 1;
    R[8] := 0;
  end;
  FRsp0 := R[4];
  FRip := FImageBase + LEntry;
  SetFlagsValue($202);
  try
    SetupImports;
  except
    on EEmu64Fault do ;
  end;
  for I := 0 to High(FRecs) do
  begin
    FRecs[I].Written := False;
    FRecs[I].Wb := nil;
  end;
  Result := True;
end;

// The SSE/SSE2 instructions that the CRT routines and compilers use for copies, compares and simple arithmetic on 128 bit registers (xmm0..xmm15). Others stay "not supported".
function TEmu64.XSrc(ABytes: Integer): TXmm;
begin
  Result[0] := 0;
  Result[1] := 0;
  if FIsReg then
    Result := FXmm[FRm]
  else
  begin
    if ABytes >= 8 then Result[0] := ReadN(FEa, 8) else Result[0] := ReadN(FEa, ABytes);
    if ABytes > 8 then Result[1] := ReadN(FEa + 8, 8);
  end;
end;

procedure TEmu64.XStoreRM(const AValue: TXmm; ABytes: Integer);
begin
  if FIsReg then
    FXmm[FRm] := AValue
  else
  begin
    if ABytes >= 8 then WriteN(FEa, 8, AValue[0]) else WriteN(FEa, ABytes, AValue[0]);
    if ABytes > 8 then WriteN(FEa + 8, 8, AValue[1]);
  end;
end;

function TEmu64.StepSse(AOp: Cardinal): Boolean;
var
  S, D, T: TXmm;
  SB, DB, TB: TXmmBytes;
  I, LW, LN, LImm: Integer;
  V, X, Y: UInt64;
  LMask: Cardinal;
  function Pick(const AV: TXmmBytes; AIndex, AWidth: Integer): UInt64;
  var K: Integer;
  begin
    Result := 0;
    for K := AWidth - 1 downto 0 do Result := (Result shl 8) or AV[AIndex * AWidth + K];
  end;
  procedure Put(var AV: TXmmBytes; AIndex, AWidth: Integer; AValue: UInt64);
  var K: Integer;
  begin
    for K := 0 to AWidth - 1 do AV[AIndex * AWidth + K] := Byte(AValue shr (8 * K));
  end;
begin
  Result := True;
  case AOp of
    $10, $11:
      begin
        DecodeModRM(0);
        if FRep = 1 then
        begin
          // movss
          if AOp = $10 then
          begin
            S := XSrc(4);
            if FIsReg then begin D := FXmm[FReg]; D[0] := (D[0] and not UInt64($FFFFFFFF)) or (S[0] and $FFFFFFFF); end
            else begin D[0] := S[0] and $FFFFFFFF; D[1] := 0; end;
            FXmm[FReg] := D;
          end
          else
          begin
            D := FXmm[FReg];
            if FIsReg then begin T := FXmm[FRm]; T[0] := (T[0] and not UInt64($FFFFFFFF)) or (D[0] and $FFFFFFFF); FXmm[FRm] := T; end
            else WriteN(FEa, 4, D[0]);
          end;
        end
        else if FRep = 2 then
        begin
          // movsd
          if AOp = $10 then
          begin
            S := XSrc(8);
            if FIsReg then begin D := FXmm[FReg]; D[0] := S[0]; end else begin D[0] := S[0]; D[1] := 0; end;
            FXmm[FReg] := D;
          end
          else
          begin
            D := FXmm[FReg];
            if FIsReg then begin T := FXmm[FRm]; T[0] := D[0]; FXmm[FRm] := T; end else WriteN(FEa, 8, D[0]);
          end;
        end
        else if AOp = $10 then FXmm[FReg] := XSrc(16)
        else XStoreRM(FXmm[FReg], 16);
      end;
    $28: begin DecodeModRM(0); FXmm[FReg] := XSrc(16); end;
    $29: begin DecodeModRM(0); XStoreRM(FXmm[FReg], 16); end;
    $6F:
      if FOp16 or (FRep = 1) then begin DecodeModRM(0); FXmm[FReg] := XSrc(16); end
      else Result := False;
    $7F:
      if FOp16 or (FRep = 1) then begin DecodeModRM(0); XStoreRM(FXmm[FReg], 16); end
      else Result := False;
    $6E:
      if FOp16 then
      begin
        DecodeModRM(0);
        D[0] := GetRM(Ord(FRexW) * 4 + 4);
        D[1] := 0;
        FXmm[FReg] := D;
      end
      else Result := False;
    $7E:
      begin
        if FRep = 1 then
        begin
          DecodeModRM(0);
          S := XSrc(8);
          D[0] := S[0];
          D[1] := 0;
          FXmm[FReg] := D;
        end
        else if FOp16 then
        begin
          DecodeModRM(0);
          SetRM(Ord(FRexW) * 4 + 4, FXmm[FReg][0]);
        end
        else Result := False;
      end;
    $D6:
      if FOp16 then
      begin
        DecodeModRM(0);
        if FIsReg then begin D[0] := FXmm[FReg][0]; D[1] := 0; FXmm[FRm] := D; end else WriteN(FEa, 8, FXmm[FReg][0]);
      end
      else Result := False;
    $12, $13, $16, $17:
      begin
        // movlps/movlpd/movhps/movhpd with memory
        DecodeModRM(0);
        if FIsReg then Result := False
        else if AOp = $12 then begin D := FXmm[FReg]; D[0] := ReadN(FEa, 8); FXmm[FReg] := D; end
        else if AOp = $16 then begin D := FXmm[FReg]; D[1] := ReadN(FEa, 8); FXmm[FReg] := D; end
        else if AOp = $13 then WriteN(FEa, 8, FXmm[FReg][0])
        else WriteN(FEa, 8, FXmm[FReg][1]);
      end;
    $54, $55, $56, $57, $DB, $DF, $EB, $EF:
      begin
        DecodeModRM(0);
        S := XSrc(16);
        D := FXmm[FReg];
        case AOp of
          $54, $DB: begin D[0] := D[0] and S[0]; D[1] := D[1] and S[1]; end;
          $55, $DF: begin D[0] := (not D[0]) and S[0]; D[1] := (not D[1]) and S[1]; end;
          $56, $EB: begin D[0] := D[0] or S[0]; D[1] := D[1] or S[1]; end;
        else
          begin D[0] := D[0] xor S[0]; D[1] := D[1] xor S[1]; end;
        end;
        FXmm[FReg] := D;
      end;
    $74, $75, $76, $FC, $FD, $FE, $D4, $F8, $F9, $FA, $FB, $60, $61, $62, $6C, $68, $69, $6A, $6D:
      begin
        if not FOp16 then begin Result := False; Exit; end;
        DecodeModRM(0);
        S := XSrc(16);
        D := FXmm[FReg];
        Move(S, SB, 16);
        Move(D, DB, 16);
        FillChar(TB, 16, 0);
        case AOp of
          $74, $FC, $F8: LW := 1;
          $75, $FD, $F9: LW := 2;
          $76, $FE, $FA: LW := 4;
          $D4, $FB: LW := 8;
          $60, $68: LW := 1;
          $61, $69: LW := 2;
          $62, $6A: LW := 4;
        else
          LW := 8;
        end;
        if AOp in [$60, $61, $62, $6C, $68, $69, $6A, $6D] then
        begin
          // unpack low (60..62, 6C) or high (68..6A, 6D) halves: dst element, src element, alternating
          LN := 8 div LW;
          for I := 0 to LN - 1 do
          begin
            if AOp in [$68, $69, $6A, $6D] then
            begin
              Put(TB, 2 * I, LW, Pick(DB, LN + I, LW));
              Put(TB, 2 * I + 1, LW, Pick(SB, LN + I, LW));
            end
            else
            begin
              Put(TB, 2 * I, LW, Pick(DB, I, LW));
              Put(TB, 2 * I + 1, LW, Pick(SB, I, LW));
            end;
          end;
        end
        else
          for I := 0 to 16 div LW - 1 do
          begin
            X := Pick(DB, I, LW);
            Y := Pick(SB, I, LW);
            case AOp of
              $74, $75, $76: if X = Y then V := UInt64(-1) else V := 0;
              $FC, $FD, $FE, $D4: V := X + Y;
            else
              V := X - Y;
            end;
            Put(TB, I, LW, V);
          end;
        Move(TB, T, 16);
        FXmm[FReg] := T;
      end;
    $D7:
      if FOp16 then
      begin
        DecodeModRM(0);
        if not FIsReg then begin Result := False; Exit; end;
        Move(FXmm[FRm], SB, 16);
        LMask := 0;
        for I := 0 to 15 do
          if (SB[I] and $80) <> 0 then LMask := LMask or (Cardinal(1) shl I);
        SetReg(FReg, 4, LMask);
      end
      else Result := False;
    $50:
      begin
        // movmskps / movmskpd: the sign bits of the four (two) lanes of a register into a general register
        DecodeModRM(0);
        if not FIsReg then begin Result := False; Exit; end;
        Move(FXmm[FRm], SB, 16);
        LMask := 0;
        if FOp16 then
        begin
          for I := 0 to 1 do
            if (SB[I * 8 + 7] and $80) <> 0 then LMask := LMask or (Cardinal(1) shl I);
        end
        else
          for I := 0 to 3 do
            if (SB[I * 4 + 3] and $80) <> 0 then LMask := LMask or (Cardinal(1) shl I);
        SetReg(FReg, 4, LMask);
      end;
    $C6:
      begin
        // shufps (shufpd with the 66 prefix): the low half of the result from the destination, the high half from the source
        DecodeModRM(1);
        S := XSrc(16);
        LImm := Integer(Fetch8);
        Move(FXmm[FReg], DB, 16);
        Move(S, SB, 16);
        if FOp16 then
        begin
          Put(TB, 0, 8, Pick(DB, LImm and 1, 8));
          Put(TB, 1, 8, Pick(SB, (LImm shr 1) and 1, 8));
        end
        else
        begin
          Put(TB, 0, 4, Pick(DB, LImm and 3, 4));
          Put(TB, 1, 4, Pick(DB, (LImm shr 2) and 3, 4));
          Put(TB, 2, 4, Pick(SB, (LImm shr 4) and 3, 4));
          Put(TB, 3, 4, Pick(SB, (LImm shr 6) and 3, 4));
        end;
        Move(TB, T, 16);
        FXmm[FReg] := T;
      end;
    $70:
      if FOp16 then
      begin
        DecodeModRM(1);
        S := XSrc(16);
        LImm := Integer(Fetch8);
        Move(S, SB, 16);
        for I := 0 to 3 do Put(TB, I, 4, Pick(SB, (LImm shr (2 * I)) and 3, 4));
        Move(TB, T, 16);
        FXmm[FReg] := T;
      end
      else Result := False;
    $71, $72, $73:
      if FOp16 then
      begin
        DecodeModRM(1);
        LImm := Integer(Fetch8);
        if not FIsReg then begin Result := False; Exit; end;
        D := FXmm[FRm];
        Move(D, DB, 16);
        FillChar(TB, 16, 0);
        if AOp = $73 then
        begin
          // psrlq (2), psrldq (3), psllq (6), pslldq (7)
          case FReg and 7 of
            2: begin if LImm < 64 then begin T[0] := D[0] shr LImm; T[1] := D[1] shr LImm; end else begin T[0] := 0; T[1] := 0; end; end;
            6: begin if LImm < 64 then begin T[0] := D[0] shl LImm; T[1] := D[1] shl LImm; end else begin T[0] := 0; T[1] := 0; end; end;
            3: begin for I := 0 to 15 do if I + LImm < 16 then TB[I] := DB[I + LImm]; Move(TB, T, 16); end;
            7: begin for I := 0 to 15 do if I - LImm >= 0 then TB[I] := DB[I - LImm]; Move(TB, T, 16); end;
          else
            begin Result := False; Exit; end;
          end;
        end
        else
        begin
          if AOp = $72 then LW := 4 else LW := 2;
          for I := 0 to 16 div LW - 1 do
          begin
            X := Pick(DB, I, LW);
            case FReg and 7 of
              2: if LImm >= LW * 8 then V := 0 else V := X shr LImm;
              6: if LImm >= LW * 8 then V := 0 else V := X shl LImm;
              4: begin
                   if LImm >= LW * 8 then LImm := LW * 8 - 1;
                   if (X shr (LW * 8 - 1)) <> 0 then V := (X shr LImm) or (not UInt64(0) shl (LW * 8 - LImm)) else V := X shr LImm;
                 end;
            else
              begin Result := False; Exit; end;
            end;
            Put(TB, I, LW, V);
          end;
          Move(TB, T, 16);
        end;
        FXmm[FRm] := T;
      end
      else Result := False;
  else
    Result := False;
  end;
end;

// A PE header at AAddr in memory that exists: MZ, a PE offset in the first 2 KB, the signature, a believable section count and optional header
// A PE image in memory whose start the program stomped on purpose (no 'MZ', no 'PE' signature, the text of a PNG or other bytes in their place) but whose COFF header and optional
// header are intact: ACoff = the offset of the COFF header (the machine field) from the start of the block; False when the start is a real PE or does not look like one.
function TEmu64.StompedPeAt(AAddr, ALimit: UInt64; out ACoff: UInt64): Boolean;
var
  C: UInt64;
begin
  Result := False;
  ACoff := 0;
  if (AAddr + $1000 > ALimit) or not Mapped(AAddr) or not Mapped(AAddr + $FFF) then Exit;
  if (ReadN(AAddr, 2) = $5A4D) or (ReadN(AAddr, 4) = 0) then Exit;
  C := 8;
  while C <= $400 do
  begin
    if (ReadN(AAddr + C, 2) = $8664) and (ReadN(AAddr + C + 2, 2) >= 1) and (ReadN(AAddr + C + 2, 2) <= 96) and
       (ReadN(AAddr + C + 16, 2) >= $70) and (ReadN(AAddr + C + 16, 2) <= $200) and (ReadN(AAddr + C + 20, 2) = $20B) and
       (ReadN(AAddr + C + 20 + 56, 4) >= $1000) and (ReadN(AAddr + C + 20 + 56, 4) <= $20000000) then
    begin
      ACoff := C;
      Exit(True);
    end;
    Inc(C, 4);
  end;
end;

function TEmu64.PeAt(AAddr, ALimit: UInt64): Boolean;
var
  LPe: UInt64;
begin
  Result := False;
  if (AAddr + $200 > ALimit) or not Mapped(AAddr) or not Mapped(AAddr + $1FF) then Exit;
  if ReadN(AAddr, 2) <> $5A4D then Exit;
  LPe := ReadN(AAddr + $3C, 4);
  if (LPe < $40) or (LPe > $800) or (AAddr + LPe + $200 > ALimit) or not Mapped(AAddr + LPe + $1FF) then Exit;
  if ReadN(AAddr + LPe, 4) <> $4550 then Exit;
  if (ReadN(AAddr + LPe + 6, 2) < 1) or (ReadN(AAddr + LPe + 6, 2) > 96) then Exit;
  if (ReadN(AAddr + LPe + 24, 2) <> $10B) and (ReadN(AAddr + LPe + 24, 2) <> $20B) then Exit;
  Result := True;
end;

// A write into a watched block goes into the ring. A run of writes that replace bytes that are not 0 by 0 (three quarters of the last 8192) is a wipe: the program destroys what it has built
procedure TEmu64.RecordCapWrite(AAddr: UInt64; AOld, ANew: Byte);
var
  LAt, LOut: Integer;
begin
  if Length(FCapRing) = 0 then SetLength(FCapRing, 32768);
  LAt := FCapHead and 32767;
  LOut := (FCapHead - 8192) and 32767;
  if (FCapHead >= 8192) and (FCapRing[LOut].New = 0) and (FCapRing[LOut].Old <> 0) then Dec(FCapScore);
  FCapRing[LAt].Addr := AAddr;
  FCapRing[LAt].Old := AOld;
  FCapRing[LAt].New := ANew;
  if (ANew = 0) and (AOld <> 0) then Inc(FCapScore);
  Inc(FCapHead);
  // at once, in the middle of the instruction: one rep stos can wipe the whole block before the next instruction starts
  if FCapScore >= 6144 then ProcessCapHits;
end;

// Looks at the memory the program allocated for a PE file at the start of a page and starts to watch the whole block behind each one it finds
procedure TEmu64.ScanForPe;
var
  I, J, K, P: Integer;
  LAddr, LPe, LSecs, LStomp: UInt64;
  LKnown: Boolean;
  LTotal: UInt64;
begin
  FCapScanStep := FSteps;
  LTotal := 0;
  for K := 0 to High(FCap) do
    if not FCap[K].Done then Inc(LTotal, FCap[K].Size);
  for I := 0 to High(FAllocs) do
  begin
    if (FAllocs[I].Size < $1000) or (FAllocs[I].Size > UInt64(64) * 1024 * 1024) then Continue;
    for J := 0 to Integer(FAllocs[I].Size shr PageBits) - 1 do
    begin
      LAddr := FAllocs[I].Base + UInt64(J) * PageSize;
      LStomp := 0;
      if not PeAt(LAddr, FAllocs[I].Base + FAllocs[I].Size) then
        if not StompedPeAt(LAddr, FAllocs[I].Base + FAllocs[I].Size, LStomp) then Continue;
      LKnown := False;
      for K := 0 to High(FCap) do
        if FCap[K].Base = LAddr then LKnown := True;
      if LKnown or (Length(FCap) >= 16) or (LTotal + FAllocs[I].Size > UInt64(160) * 1024 * 1024) then Continue;
      SetLength(FCap, Length(FCap) + 1);
      K := High(FCap);
      FCap[K].Base := LAddr;
      FCap[K].Size := FAllocs[I].Base + FAllocs[I].Size - LAddr;
      FCap[K].Done := False;
      FCap[K].Stomp := LStomp;
      FCap[K].Pages := Integer(FCap[K].Size shr PageBits);
      if LStomp <> 0 then LPe := LStomp - 4 else LPe := ReadN(LAddr + $3C, 4);
      LSecs := LAddr + LPe + 24 + ReadN(LAddr + LPe + 20, 2);
      FCap[K].Extent := 0;
      for P := 0 to Integer(ReadN(LAddr + LPe + 6, 2)) - 1 do
        if Mapped(LSecs + UInt64(P) * 40 + 24) and (ReadN(LSecs + UInt64(P) * 40 + 20, 4) + ReadN(LSecs + UInt64(P) * 40 + 16, 4) > FCap[K].Extent) and (ReadN(LSecs + UInt64(P) * 40 + 16, 4) > 0) then
          FCap[K].Extent := ReadN(LSecs + UInt64(P) * 40 + 20, 4) + ReadN(LSecs + UInt64(P) * 40 + 16, 4);
      if FCap[K].Extent < $400 then FCap[K].Extent := ReadN(LAddr + LPe + 24 + 56, 4);
      if FCap[K].Extent > FCap[K].Size then FCap[K].Extent := FCap[K].Size;
      Inc(LTotal, FCap[K].Size);
      for P := 0 to FCap[K].Pages - 1 do
        if FindPage(LAddr + UInt64(P) * PageSize) >= 0 then FRecs[FindPage(LAddr + UInt64(P) * PageSize)].Track := K + 1;
    end;
  end;
end;

// The program writes a buffer into another process (WriteProcessMemory, NtWriteVirtualMemory): the PE file that lies in it is kept now, before the program frees or wipes the buffer.
// A loader that hollows a process builds the program in its own memory and copies it over.
procedure TEmu64.CaptureWrittenBuffer(ABuffer, ASize: UInt64);
var
  K: Integer;
begin
  if (ASize < $200) or not Mapped(ABuffer) then Exit;
  ScanForPe;
  for K := 0 to High(FCap) do
    if (not FCap[K].Done) and (FCap[K].Base >= ABuffer) and (FCap[K].Base < ABuffer + ASize) then
      TakeCapture(K, 'the program wrote it into another process');
end;

// A wipe is running: every watched block that it has touched is kept, as it was before the wipe (the bytes that the wipe has already zeroed come back from the ring)
procedure TEmu64.ProcessCapHits;
var
  K, N, LFrom: Integer;
  LTouched: Boolean;
begin
  FCapAnyHit := False;
  if FCapScore < 6144 then Exit;
  LFrom := FCapHead - 128;
  if LFrom < 0 then LFrom := 0;
  for K := 0 to High(FCap) do
  begin
    if FCap[K].Done then Continue;
    LTouched := False;
    for N := LFrom to FCapHead - 1 do
      if (FCapRing[N and 32767].New = 0) and (FCapRing[N and 32767].Old <> 0) and (FCapRing[N and 32767].Addr >= FCap[K].Base) and (FCapRing[N and 32767].Addr < FCap[K].Base + FCap[K].Extent) then
        LTouched := True;
    if LTouched then TakeCapture(K, 'the program wiped the block');
  end;
end;

// The PE file in a watched block: laid out as a file (sections at their raw offsets: a program that decoded the file) or as a mapped image (sections at their virtual addresses: a program
// that loaded it). When a wipe has begun, its zero writes are taken back first.
procedure TEmu64.TakeCapture(AIndex: Integer; const AWhy: string);
var
  LPe, LOpt, LSecs, LSize, LRaw, LSizeOfImage, LEnd, LFirstRaw, LFirstVa, LMax, LAt, LPrev: UInt64;
  LNum, I, P, N: Integer;
  LBlk, LData: TBytes;
  LMapped, LSame: Boolean;
  LNote, AWhy2: string;

  function G(AOff: UInt64; ACount: Integer): UInt64;
  var M: Integer;
  begin
    Result := 0;
    for M := ACount - 1 downto 0 do
      if AOff + UInt64(M) < UInt64(Length(LBlk)) then Result := (Result shl 8) or LBlk[AOff + UInt64(M)];
  end;
begin
  if FCap[AIndex].Done then Exit;
  FCap[AIndex].Done := True;
  for P := 0 to FCap[AIndex].Pages - 1 do
    if FindPage(FCap[AIndex].Base + UInt64(P) * PageSize) >= 0 then FRecs[FindPage(FCap[AIndex].Base + UInt64(P) * PageSize)].Track := 0;
  SetLength(LBlk, Integer(FCap[AIndex].Size));
  for P := 0 to FCap[AIndex].Pages - 1 do
    if FindPage(FCap[AIndex].Base + UInt64(P) * PageSize) >= 0 then Move(FRecs[FindPage(FCap[AIndex].Base + UInt64(P) * PageSize)].Data[0], LBlk[P * PageSize], PageSize);
  // take back the writes of the wipe: from the newest back while they zero a byte that was not 0
  N := FCapHead - 1;
  LPrev := FCapRing[(FCapHead - 1) and 32767].Addr;
  while (FCapScore >= 6144) and (N >= 0) and (N >= FCapHead - 32768) and (FCapRing[N and 32767].New = 0) do
  begin
    LAt := FCapRing[N and 32767].Addr;
    // the wipe is one run of nearby addresses: a jump means that what lies before it was written by the program itself (zeros at the end of its own file, for one)
    if (LAt + 256 < LPrev) or (LPrev + 256 < LAt) then Break;
    LPrev := LAt;
    if (LAt >= FCap[AIndex].Base) and (LAt < FCap[AIndex].Base + FCap[AIndex].Size) then LBlk[LAt - FCap[AIndex].Base] := FCapRing[N and 32767].Old;
    Dec(N);
  end;
  SetLength(FApiLog, Length(FApiLog) + 1);
  FApiLog[High(FApiLog)] := 'capture: ' + AWhy + ' base 0x' + IntToHex(FCap[AIndex].Base, 1) + ' pages ' + IntToStr(FCap[AIndex].Pages) + ' writes taken back ' + IntToStr(FCapHead - 1 - N) + ' step ' + IntToStr(FSteps);
  if FCap[AIndex].Stomp <> 0 then
  begin
    // put back what the program stomped: 'MZ', the pointer to the PE header and its signature (the rest of the header is the program's own)
    LBlk[0] := $4D; LBlk[1] := $5A;
    LPe := FCap[AIndex].Stomp - 4;
    LBlk[$3C] := Byte(LPe); LBlk[$3D] := Byte(LPe shr 8); LBlk[$3E] := 0; LBlk[$3F] := 0;
    LBlk[LPe] := $50; LBlk[LPe + 1] := $45; LBlk[LPe + 2] := 0; LBlk[LPe + 3] := 0;
    AWhy2 := ' (header stomped by the program, put back)';
  end;
  LPe := G($3C, 4);
  if (LPe < $40) or (LPe + $200 > Length(LBlk)) or (G(LPe, 4) <> $4550) then Exit;
  LNum := Integer(G(LPe + 6, 2));
  LOpt := LPe + 24;
  LSizeOfImage := G(LOpt + 56, 4);
  LSecs := LOpt + G(LPe + 20, 2);
  LEnd := 0;
  LFirstRaw := 0;
  LFirstVa := 0;
  for I := 0 to LNum - 1 do
  begin
    LAt := LSecs + UInt64(I) * 40;
    LRaw := G(LAt + 20, 4);
    LSize := G(LAt + 16, 4);
    if (LRaw > 0) and (LSize > 0) then
    begin
      if LRaw + LSize > LEnd then LEnd := LRaw + LSize;
      if LFirstRaw = 0 then
      begin
        LFirstRaw := LRaw;
        LFirstVa := G(LAt + 12, 4);
      end;
    end;
  end;
  // a file when the start of the first section lies at its raw offset and is not what lies at its virtual address
  LMapped := True;
  if (LFirstRaw > 0) and (LFirstRaw + 16 <= FCap[AIndex].Size) and (LFirstVa + 16 <= FCap[AIndex].Size) and (LEnd <= FCap[AIndex].Size) then
  begin
    LSame := True;
    for I := 0 to 15 do
      if G(LFirstRaw + UInt64(I), 1) <> G(LFirstVa + UInt64(I), 1) then LSame := False;
    if (not LSame) and (G(LFirstRaw, 8) <> 0) then LMapped := False;
  end;
  if LMapped then LMax := LSizeOfImage else LMax := LEnd;
  if (LMax < $400) or (LMax > FCap[AIndex].Size) then
  begin
    if (LMax > FCap[AIndex].Size) and (FCap[AIndex].Size >= $400) then LMax := FCap[AIndex].Size else Exit;
  end;
  SetLength(LData, Integer(LMax));
  Move(LBlk[0], LData[0], Integer(LMax));
  LNote := 'at 0x' + IntToHex(FCap[AIndex].Base, 1) + ', ' + IntToStr(Length(LData)) + ' bytes, ' + IntToStr(LNum) + ' sections, ';
  if LMapped then LNote := LNote + 'laid out as a mapped image' else LNote := LNote + 'laid out as a file';
  LNote := LNote + AWhy2 + '; kept because ' + AWhy + ' (step ' + IntToStr(FSteps) + ')';
  SetLength(FCaptures, Length(FCaptures) + 1);
  FCaptures[High(FCaptures)] := LData;
  SetLength(FCaptureNotes, Length(FCaptureNotes) + 1);
  FCaptureNotes[High(FCaptureNotes)] := LNote;
end;

// The end of the run: the programs that are still in memory are kept as well
procedure TEmu64.FinishCaptures;
var
  I: Integer;
begin
  if FCapAnyHit then ProcessCapHits;
  ScanForPe;
  FCapScore := 0;
  for I := 0 to High(FCap) do
    if not FCap[I].Done then TakeCapture(I, 'the run ended with it in memory');
end;

// The made-up clock (100 ns units): moves only when the program waits or asks for the time, and always forward; the shared data page (interrupt time, system time, tick count) follows it.
procedure TEmu64.AdvanceClock(ATicks: Int64);
var
  LMs: UInt64;
begin
  if FClock = 0 then FClock := Int64(133800000000000000);
  FClock := FClock + ATicks;
  LMs := UInt64(FClock - Int64(133800000000000000)) div 10000 + 400000;
  WriteN(UInt64($7FFE0000) + $8, 4, UInt64(FClock - Int64(133800000000000000) + 4000000000) and $FFFFFFFF);
  WriteN(UInt64($7FFE0000) + $C, 4, UInt64(FClock - Int64(133800000000000000) + 4000000000) shr 32);
  WriteN(UInt64($7FFE0000) + $14, 4, UInt64(FClock) and $FFFFFFFF);
  WriteN(UInt64($7FFE0000) + $18, 4, UInt64(FClock) shr 32);
  WriteN(UInt64($7FFE0000) + $4, 4, $0FA00000);
  WriteN(UInt64($7FFE0000) + $320, 8, LMs);
end;

// Routine mode: the system calls of the made-up ntdll stubs. Answered with what a program expects when nothing is wrong: the memory calls do what they say, a debugger is not
// there, everything else succeeds (STATUS_SUCCESS). The name comes from the number: the order of the Nt functions by address in the real ntdll.
procedure TEmu64.HandleSyscall;
var
  LNo, LI, LStrLen: Integer;
  LName, LObjName, LValueName, LText: string;
  A1, A2, A3, A4, A5, A6, LAddr, LSize, LBase, LStrAt: UInt64;
begin
  LNo := Integer(R[0] and $FFFF);
  if (LNo >= 0) and (LNo <= High(FSsnNames)) then LName := FSsnNames[LNo] else LName := 'Nt#' + IntToStr(LNo);
  A1 := R[10];
  A2 := R[2];
  A3 := R[8];
  A4 := R[9];
  A5 := ReadN(R[4] + $28, 8);
  A6 := ReadN(R[4] + $30, 8);
  if Length(FApiLog) < 100000 then
  begin
    SetLength(FApiLog, Length(FApiLog) + 1);
    FApiLog[High(FApiLog)] := 'syscall ' + LName + ' (' + IntToStr(LNo) + ') (r10 0x' + IntToHex(A1, 1) + ', rdx 0x' + IntToHex(A2, 1) + ', r8 0x' + IntToHex(A3, 1) + ', r9 0x' + IntToHex(A4, 1) + ')';
  end;
  if FApiCalls.ContainsKey('syscall ' + LName) then FApiCalls['syscall ' + LName] := FApiCalls['syscall ' + LName] + 1 else FApiCalls.Add('syscall ' + LName, 1);
  LObjName := '';
  if (LName = 'NtQueryValueKey') and (A2 <> 0) and Mapped(A2) and Mapped(ReadN(A2 + 8, 8)) then
  begin
    LStrAt := ReadN(A2 + 8, 8);
    LStrLen := Integer(ReadN(A2, 2)) div 2;
    for LI := 0 to LStrLen - 1 do LObjName := LObjName + Chr(Integer(ReadN(LStrAt + UInt64(LI) * 2, 2)) and $FF);
    if High(FApiLog) >= 0 then FApiLog[High(FApiLog)] := FApiLog[High(FApiLog)] + ' value "' + LObjName + '"';
    LValueName := LowerCase(LObjName);
    LObjName := '';
  end;
  if ((LName = 'NtOpenKey') or (LName = 'NtOpenKeyEx') or (LName = 'NtOpenFile') or (LName = 'NtCreateFile')) and (A3 <> 0) and Mapped(A3) and Mapped(ReadN(A3 + $10, 8)) then
  begin
    LObjName := '';
    LStrAt := ReadN(ReadN(A3 + $10, 8) + 8, 8);
    LStrLen := Integer(ReadN(ReadN(A3 + $10, 8), 2)) div 2;
    if (LStrLen > 0) and (LStrLen < 300) and Mapped(LStrAt) then
      for LI := 0 to LStrLen - 1 do LObjName := LObjName + Chr(Integer(ReadN(LStrAt + UInt64(LI) * 2, 2)) and $FF);
    if High(FApiLog) >= 0 then FApiLog[High(FApiLog)] := FApiLog[High(FApiLog)] + ' name "' + LObjName + '"';
  end;
  R[0] := 0;
  if (LName = 'NtQueryVirtualMemory') and (A4 <> 0) and (ReadN(R[8], 4) = 0) and Mapped(A4) and (A5 >= 48) and Mapped(A4 + 47) then
  begin
    // MemoryBasicInformation of the page of the address (one page at a time); the image of the program and the made-up modules are MEM_IMAGE with their base as allocation base
    for LI := 0 to 11 do WriteN(A4 + UInt64(LI) * 4, 4, 0);
    LAddr := A2 and not UInt64($FFF);
    WriteN(A4, 8, LAddr);
    WriteN(A4 + 24, 8, $1000);
    if Mapped(A2) then
    begin
      if (A2 >= FImageBase) and (A2 < FImageBase + FSizeOfImage) then
      begin
        WriteN(A4 + 8, 8, FImageBase);
        WriteN(A4 + 40, 4, $1000000);
      end
      else if (A2 >= UInt64($7FF7F0000000)) and (A2 < UInt64($7FF800000000)) then
      begin
        WriteN(A4 + 8, 8, UInt64($7FF7F0000000) + ((A2 - UInt64($7FF7F0000000)) div ModuleSpacing) * ModuleSpacing);
        WriteN(A4 + 40, 4, $1000000);
      end
      else
      begin
        WriteN(A4 + 8, 8, LAddr);
        WriteN(A4 + 40, 4, $20000);
      end;
      WriteN(A4 + 16, 4, $40);
      WriteN(A4 + 32, 4, $1000);
      WriteN(A4 + 36, 4, $40);
    end
    else WriteN(A4 + 32, 4, $10000);
    if (A6 <> 0) and Mapped(A6) then WriteN(A6, 8, 48);
  end;
  if LName = 'NtWriteVirtualMemory' then
  begin
    CaptureWrittenBuffer(A3, A4);
    if (A5 <> 0) and Mapped(A5) then WriteN(A5, 8, A4);
  end;
  if LName = 'NtAllocateVirtualMemory' then
  begin
    LBase := ReadN(A2, 8);
    LSize := ReadN(A4, 8);
    if High(FApiLog) >= 0 then FApiLog[High(FApiLog)] := FApiLog[High(FApiLog)] + ' base 0x' + IntToHex(LBase, 1) + ' size 0x' + IntToHex(LSize, 1) + ' type 0x' + IntToHex(A5, 1) + ' protect 0x' + IntToHex(ReadN(R[4] + $30, 8), 1);
    if (LBase <> 0) and (LBase >= $10000) and (LBase + LSize < UInt64($70000000)) then
    begin
      MapPages(LBase, LSize, False);
      LAddr := LBase;
    end
    else
      LAddr := AllocHeap(LSize);
    WriteN(A2, 8, LAddr);
    WriteN(A4, 8, (LSize + $FFF) and not UInt64($FFF));
  end
  else if LName = 'NtProtectVirtualMemory' then
  begin
    if (A5 <> 0) and Mapped(A5) then WriteN(A5, 4, 4);
  end
  else if LName = 'NtQueryInformationProcess' then
  begin
    // ProcessDebugPort (7) and ProcessDebugFlags (0x1F): no debugger; ProcessDebugObjectHandle (0x1E): no object
    if (A3 <> 0) and Mapped(A3) then
    begin
      if (A2 = 7) or (A2 = $1E) then WriteN(A3, 8, 0);
      if A2 = $1F then WriteN(A3, 4, 1);
    end;
    if A2 = $1E then R[0] := UInt64($C0000353);
  end
  else if ((LName = 'NtOpenKey') or (LName = 'NtOpenKeyEx')) and (Pos('currentcontrolset' + chr(92) + 'services', LowerCase(LObjName)) > 0) and (A1 <> 0) and Mapped(A1) then
  begin
    FKeyKind := 2;
    WriteN(A1, 8, $FC);
    R[0] := 0;
  end
  else if ((LName = 'NtOpenKey') or (LName = 'NtOpenKeyEx')) and (Pos(LowerCase(chr(92) + 'Registry' + chr(92) + 'Machine' + chr(92) + 'SYSTEM' + chr(92) + 'CurrentControlSet' + chr(92) + 'Control' + chr(92) + 'Class'), LowerCase(LObjName)) = 1) and (A1 <> 0) and Mapped(A1) then
  begin
    // a normal machine has the device class keys: hand out a handle; enumerating finds no children
    WriteN(A1, 8, $F4);
    R[0] := 0;
  end
  else if ((LName = 'NtOpenKey') or (LName = 'NtOpenKeyEx')) and (LObjName <> '') and (LObjName[1] <> Chr(92)) and (ReadN(A3 + 8, 8) = $F4) and (A1 <> 0) and Mapped(A1) then
  begin
    WriteN(A1, 8, $F8);   // a child of the device class key
    R[0] := 0;
  end
  else if (LName = 'NtQueryValueKey') and (A3 = 2) and (A4 <> 0) and Mapped(A4) then
  begin
    // KEY_VALUE_PARTIAL_INFORMATION: a plain text value of an ordinary graphics adapter
    LI := 0;
    WriteN(A4, 4, 0);
    if LValueName = 'count' then
    begin
      WriteN(A4 + 4, 4, 4);
      WriteN(A4 + 8, 4, 4);
      WriteN(A4 + 12, 4, 1);
      LI := 4;
      if (A6 <> 0) and Mapped(A6) then WriteN(A6, 4, 16);
    end
    else
    begin
      if FKeyKind = 2 then LText := 'SCSI' + chr(92) + 'Disk&Ven_Samsung&Prod_SSD_970_EVO' + chr(92) + '5&1a2b3c4d&0&000000' else LText := 'Intel(R) UHD Graphics 630';
      WriteN(A4 + 4, 4, 1);
      for LStrLen := 1 to Length(LText) do
      begin
        WriteN(A4 + 12 + UInt64(LStrLen - 1) * 2, 2, Ord(LText[LStrLen]));
        Inc(LI, 2);
      end;
      WriteN(A4 + 12 + UInt64(LI), 2, 0);
      WriteN(A4 + 8, 4, LI + 2);
      if (A6 <> 0) and Mapped(A6) then WriteN(A6, 4, 12 + LI + 2);
    end;
  end
  else if (LName = 'NtEnumerateKey') and (A2 = 0) and (A3 = 0) and (A4 <> 0) and Mapped(A4) then
  begin
    // the first child key, named 0000 (KEY_BASIC_INFORMATION: write time, title index, name length, name)
    WriteN(A4, 8, 0);
    WriteN(A4 + 8, 4, 0);
    WriteN(A4 + 12, 4, 8);
    for LI := 0 to 3 do WriteN(A4 + 16 + UInt64(LI) * 2, 2, Ord('0'));
    if (A6 <> 0) and Mapped(A6) then WriteN(A6, 4, 24);
  end
  else if (LName = 'NtEnumerateKey') or (LName = 'NtEnumerateValueKey') then
    R[0] := UInt64($8000001A)   // STATUS_NO_MORE_ENTRIES
  else if (LName = 'NtCreateFile') and (Copy(LObjName, 1, 6) = Chr(92) + '??' + Chr(92) + 'C:') and (A1 <> 0) and Mapped(A1) then
  begin
    WriteN(A1, 8, $100);
    if (A4 <> 0) and Mapped(A4) then begin WriteN(A4, 8, 0); WriteN(A4 + 8, 8, 1); end;
    R[0] := 0;
  end
  else if (LName = 'NtOpenKey') or (LName = 'NtOpenKeyEx') or (LName = 'NtOpenFile') or (LName = 'NtCreateFile') or (LName = 'NtOpenSection') or (LName = 'NtOpenEvent') or (LName = 'NtOpenMutant') then
    R[0] := UInt64($C0000034)   // STATUS_OBJECT_NAME_NOT_FOUND: nothing special exists on the made-up machine (no virtual machine keys, no analysis tool objects)
  else if LName = 'NtQuerySystemInformation' then
  begin
    // SystemBasicInformation (0): a small normal machine
    if (A1 = 0) and (A2 <> 0) and Mapped(A2) and (A3 >= $40) then
    begin
      WriteN(A2 + 4, 4, 156250);
      WriteN(A2 + 8, 4, $1000);
      WriteN(A2 + $C, 4, $200000);
      WriteN(A2 + $10, 4, 1);
      WriteN(A2 + $14, 4, $1FFFFF);
      WriteN(A2 + $18, 4, $10000);
      WriteN(A2 + $1C, 4, $10000);
      WriteN(A2 + $20, 8, $10000);
      WriteN(A2 + $28, 8, UInt64($7FFFFFFEFFFF));
      WriteN(A2 + $30, 8, $FF);
      Write8(A2 + $38, 8);
      if (A4 <> 0) and Mapped(A4) then WriteN(A4, 4, $40);
    end;
  end
  else if (LName = 'NtQueryVolumeInformationFile') and (A3 <> 0) and Mapped(A3) and (A4 >= $18) and (A5 = 3) then
  begin
    // FileFsSizeInformation: a 250 GB volume with 120 GB free
    WriteN(A3, 8, 61035156);
    WriteN(A3 + 8, 8, 29296875);
    WriteN(A3 + 16, 4, 8);
    WriteN(A3 + 20, 4, 512);
    if (A2 <> 0) and Mapped(A2) then begin WriteN(A2, 8, 0); WriteN(A2 + 8, 8, $18); end;
  end
  else if LName = 'NtQuerySystemTime' then
  begin
    AdvanceClock(20000);
    if (A1 <> 0) and Mapped(A1) then WriteN(A1, 8, UInt64(FClock));
  end
  else if (LName = 'NtDelayExecution') or (LName = 'NtWaitForSingleObject') or (LName = 'NtWaitForMultipleObjects') then
  begin
    // the time out (negative: relative, 100 ns units) passes at once; waiting for nothing that can happen ends with STATUS_TIMEOUT
    if LName = 'NtDelayExecution' then LAddr := A2 else if LName = 'NtWaitForSingleObject' then LAddr := A3 else LAddr := A5;
    if (LAddr <> 0) and Mapped(LAddr) and (Int64(ReadN(LAddr, 8)) < 0) then AdvanceClock(-Int64(ReadN(LAddr, 8))) else AdvanceClock(10000000);
    if LName <> 'NtDelayExecution' then R[0] := $102;
  end
  else if (LName = 'NtTerminateProcess') then
  begin
    FStop := esExit;
    FNote := 'NtTerminateProcess';
  end;
end;

procedure TEmu64.Step0F;
var
  LOp: Cardinal;
  LSz, LCount: Integer;
  I: Cardinal;
  A, B, LVal: UInt64;
begin
  LOp := Fetch8;
  LSz := OpSize;
  if (LOp in [$10..$17, $28, $29, $50, $54..$57, $60..$62, $68..$6A, $6C..$6F, $70..$76, $7E, $7F, $C6, $D4, $D6, $D7, $DB, $DF, $EB, $EF, $F8..$FE]) then
    if StepSse(LOp) then Exit;
  case LOp of
    $0B: begin FStop := esBadInstruction; FNote := 'ud2'; end;
    $05: if FRoutine then HandleSyscall else begin FStop := esBadInstruction; FNote := 'syscall'; end;
    $AE:
      begin
        // fences (lfence, mfence, sfence), ldmxcsr and stmxcsr: no other thread, no exceptions of the floating point unit
        DecodeModRM(0);
        if FIsReg then
        begin
          if not (FReg in [5..7]) then begin FStop := esBadInstruction; FNote := '0F AE /' + IntToStr(FReg); end;
        end
        else if FReg = 3 then WriteN(FEa, 4, $1F80)
        else if FReg <> 2 then begin FStop := esBadInstruction; FNote := '0F AE /' + IntToStr(FReg); end;
      end;
    $18..$1F: begin DecodeModRM(0); end;                       // prefetch and the multi-byte NOPs
    $31: begin Inc(FTick, 1000); R[0] := FTick; R[2] := 0; end;
    $A2: begin R[0] := 1; R[3] := 0; R[1] := 0; R[2] := 0; end;
    $80..$8F:
      begin
        A := UInt64(Int64(Integer(Fetch32)));
        if Cond(Integer(LOp and 15)) then Jump(FRip + A);
      end;
    $90..$9F:
      begin
        DecodeModRM(0);
        if Cond(Integer(LOp and 15)) then SetRM(1, 1) else SetRM(1, 0);
      end;
    $40..$4F:
      begin
        DecodeModRM(0);
        A := GetRM(LSz);
        if Cond(Integer(LOp and 15)) then SetReg(FReg, LSz, A) else if LSz = 4 then SetReg(FReg, 4, GetReg(FReg, 4));
      end;
    $A3, $AB, $B3, $BB, $BA:
      begin
        if LOp = $BA then DecodeModRM(1) else DecodeModRM(0);
        I := LOp;
        if LOp = $BA then
        begin
          A := GetRM(LSz);
          B := Fetch8;
          case FReg and 7 of
            4: I := $A3;
            5: I := $AB;
            6: I := $B3;
            7: I := $BB;
          else
            begin
              FStop := esBadInstruction;
              FNote := '0F BA';
              Exit;
            end;
          end;
          LCount := Integer(B and Cardinal(LSz * 8 - 1));
        end
        else
        begin
          B := GetReg(FReg, LSz);
          LCount := Integer(B and Cardinal(LSz * 8 - 1));
          A := GetRM(LSz);
        end;
        CF := ((A shr LCount) and 1) <> 0;
        case I of
          $AB: A := A or (UInt64(1) shl LCount);
          $B3: A := A and not (UInt64(1) shl LCount);
          $BB: A := A xor (UInt64(1) shl LCount);
        end;
        if I <> $A3 then SetRM(LSz, A);
      end;
    $A4, $A5, $AC, $AD:
      begin
        if (LOp = $A4) or (LOp = $AC) then DecodeModRM(1) else DecodeModRM(0);
        if (LOp = $A4) or (LOp = $AC) then LCount := Integer(Fetch8) else LCount := Integer(R[1] and $FF);
        if LSz = 8 then LCount := LCount and 63 else LCount := LCount and 31;
        A := GetRM(LSz);
        B := GetReg(FReg, LSz);
        if (LCount <> 0) and (LSz >= 4) then
        begin
          if (LOp = $A4) or (LOp = $A5) then
          begin
            CF := ((A shr (LSz * 8 - LCount)) and 1) <> 0;
            LVal := (A shl LCount) or (B shr (LSz * 8 - LCount));
          end
          else
          begin
            CF := ((A shr (LCount - 1)) and 1) <> 0;
            LVal := (A shr LCount) or (B shl (LSz * 8 - LCount));
          end;
          LVal := LVal and Mask(LSz);
          SetSZP(LVal, LSz);
          OF_ := ((A xor LVal) and SignBit(LSz)) <> 0;
          SetRM(LSz, LVal);
        end;
      end;
    $AF:
      begin
        DecodeModRM(0);
        A := GetRM(LSz);
        B := GetReg(FReg, LSz);
        if LSz = 8 then
        begin
          LVal := UInt64(Int64(A) * Int64(B));
          CF := False;
        end
        else if LSz = 4 then
        begin
          LVal := UInt64(Int64(Integer(A)) * Int64(Integer(B)));
          CF := Int64(LVal) <> Int64(Integer(Cardinal(LVal)));
        end
        else
        begin
          LVal := UInt64(Int64(SmallInt(Word(A))) * Int64(SmallInt(Word(B))));
          CF := Int64(LVal) <> Int64(SmallInt(Word(LVal)));
        end;
        SetReg(FReg, LSz, LVal);
        OF_ := CF;
      end;
    $B6, $B7, $BE, $BF:
      begin
        DecodeModRM(0);
        if (LOp and 1) = 0 then A := GetRM(1) else A := GetRM(2);
        if LOp >= $BE then
        begin
          if (LOp and 1) = 0 then A := UInt64(Int64(ShortInt(Byte(A)))) else A := UInt64(Int64(SmallInt(Word(A))));
        end;
        SetReg(FReg, LSz, A);
      end;
    $B0, $B1:
      begin
        DecodeModRM(0);
        if LOp = $B0 then LCount := 1 else LCount := LSz;
        A := GetRM(LCount);
        Alu(7, GetReg(0, LCount), A, LCount);
        if ZF then SetRM(LCount, GetReg(FReg, LCount)) else SetReg(0, LCount, A);
      end;
    $C0, $C1:
      begin
        DecodeModRM(0);
        if LOp = $C0 then LCount := 1 else LCount := LSz;
        A := GetRM(LCount);
        B := GetReg(FReg, LCount);
        LVal := Alu(0, A, B, LCount);
        SetReg(FReg, LCount, A);
        SetRM(LCount, LVal);
      end;
    $BC, $BD:
      begin
        DecodeModRM(0);
        A := GetRM(LSz);
        ZF := A = 0;
        if A <> 0 then
        begin
          if LOp = $BC then
          begin
            I := 0;
            while ((A shr I) and 1) = 0 do Inc(I);
          end
          else
          begin
            I := Cardinal(LSz * 8 - 1);
            while ((A shr I) and 1) = 0 do Dec(I);
          end;
          SetReg(FReg, LSz, I);
        end;
      end;
    $C8..$CF:
      begin
        I := LOp - $C8;
        if FRexB then I := I or 8;
        A := R[I];
        if LSz = 8 then
          R[I] := ((A and $FF) shl 56) or ((A and $FF00) shl 40) or ((A and $FF0000) shl 24) or ((A and $FF000000) shl 8) or ((A shr 8) and $FF000000) or
            ((A shr 24) and $FF0000) or ((A shr 40) and $FF00) or (A shr 56)
        else
          R[I] := ((A and $FF) shl 24) or ((A and $FF00) shl 8) or ((A shr 8) and $FF00) or ((A shr 24) and $FF);
      end;
  else
    begin
      FStop := esBadInstruction;
      FNote := Format('0F %.2X at 0x%x', [LOp, FStart]);
    end;
  end;
end;

procedure TEmu64.Step;
var
  LOp: Cardinal;
  LSz, I, LImm: Integer;
  A, B, LVal, LTarget: UInt64;
  LPrefix: Boolean;
  LSigned: Int64;
  T: UInt64;
  LHi: UInt64;
begin
  FStart := FRip;
  FTrace[FSteps and 255] := FStart;
  if FRoutine then FTraceBig[FSteps and $FFFFF] := Cardinal(FStart);
  FOp16 := False;
  FAddr32 := False;
  FRex := False;
  FRexW := False;
  FRexR := False;
  FRexX := False;
  FRexB := False;
  FRep := 0;
  FSeg := 0;
  LPrefix := True;
  LOp := 0;
  while LPrefix do
  begin
    LOp := Fetch8;
    case LOp of
      $66: FOp16 := True;
      $67: FAddr32 := True;
      $F3: FRep := 1;
      $F2: FRep := 2;
      $64: FSeg := 1;
      $65: FSeg := 2;
      $2E, $36, $3E, $26, $F0: ;
    else
      LPrefix := False;
    end;
  end;
  if (LOp and $F0) = $40 then
  begin
    FRex := True;
    FRexW := (LOp and 8) <> 0;
    FRexR := (LOp and 4) <> 0;
    FRexX := (LOp and 2) <> 0;
    FRexB := (LOp and 1) <> 0;
    LOp := Fetch8;
  end;
  LSz := OpSize;
  case LOp of
    $00..$3F:
      begin
        if (LOp and 7) < 6 then
        begin
          I := Integer(LOp shr 3);
          case LOp and 7 of
            0: begin DecodeModRM(0); A := GetRM(1); LVal := Alu(I, A, GetReg(FReg, 1), 1); if I <> 7 then SetRM(1, LVal); end;
            1: begin DecodeModRM(0); A := GetRM(LSz); LVal := Alu(I, A, GetReg(FReg, LSz), LSz); if I <> 7 then SetRM(LSz, LVal); end;
            2: begin DecodeModRM(0); B := GetRM(1); LVal := Alu(I, GetReg(FReg, 1), B, 1); if I <> 7 then SetReg(FReg, 1, LVal); end;
            3: begin DecodeModRM(0); B := GetRM(LSz); LVal := Alu(I, GetReg(FReg, LSz), B, LSz); if I <> 7 then SetReg(FReg, LSz, LVal); end;
            4: begin B := Fetch8; LVal := Alu(I, GetReg(0, 1), B, 1); if I <> 7 then SetReg(0, 1, LVal); end;
          else
            begin
              if LSz = 2 then B := Fetch16 else B := UInt64(Int64(Integer(Fetch32)));
              LVal := Alu(I, GetReg(0, LSz), B, LSz);
              if I <> 7 then SetReg(0, LSz, LVal);
            end;
          end;
        end
        else if LOp = $0F then
          Step0F
        else
        begin
          FStop := esBadInstruction;
          FNote := Format('%.2X at 0x%x', [LOp, FStart]);
        end;
      end;
    $50..$57: begin I := Integer(LOp - $50); if FRexB then I := I or 8; Push(R[I]); end;
    $58..$5F: begin I := Integer(LOp - $58); if FRexB then I := I or 8; A := Pop; R[I] := A; end;
    $63: begin DecodeModRM(0); A := GetRM(4); if LSz = 8 then SetReg(FReg, 8, UInt64(Int64(Integer(A)))) else SetReg(FReg, LSz, A); end;
    $68: begin A := UInt64(Int64(Integer(Fetch32))); Push(A); end;
    $6A: begin A := UInt64(Int64(ShortInt(Byte(Fetch8)))); Push(A); end;
    $69, $6B:
      begin
        if LOp = $6B then LImm := 1 else if LSz = 2 then LImm := 2 else LImm := 4;
        DecodeModRM(LImm);
        A := GetRM(LSz);
        if LOp = $6B then B := UInt64(Int64(ShortInt(Byte(Fetch8)))) else if LSz = 2 then B := UInt64(Int64(SmallInt(Word(Fetch16)))) else B := UInt64(Int64(Integer(Fetch32)));
        if LSz = 8 then begin LVal := UInt64(Int64(A) * Int64(B)); CF := False; end
        else if LSz = 4 then begin LVal := UInt64(Int64(Integer(A)) * Int64(Integer(B))); CF := Int64(LVal) <> Int64(Integer(Cardinal(LVal))); end
        else begin LVal := UInt64(Int64(SmallInt(Word(A))) * Int64(SmallInt(Word(B)))); CF := Int64(LVal) <> Int64(SmallInt(Word(LVal))); end;
        SetReg(FReg, LSz, LVal);
        OF_ := CF;
      end;
    $70..$7F:
      begin
        A := UInt64(Int64(ShortInt(Byte(Fetch8))));
        if Cond(Integer(LOp and 15)) then Jump(FRip + A);
      end;
    $80, $81, $83:
      begin
        if LOp = $81 then begin if LSz = 2 then LImm := 2 else LImm := 4; end else LImm := 1;
        DecodeModRM(LImm);
        if LOp = $80 then LSz := 1;
        A := GetRM(LSz);
        if LOp = $81 then
        begin
          if LSz = 2 then B := Fetch16 else B := UInt64(Int64(Integer(Fetch32)));
        end
        else if LOp = $83 then B := UInt64(Int64(ShortInt(Byte(Fetch8))))
        else B := Fetch8;
        LVal := Alu(FReg and 7, A, B, LSz);
        if (FReg and 7) <> 7 then SetRM(LSz, LVal);
      end;
    $84, $85:
      begin
        DecodeModRM(0);
        if LOp = $84 then LSz := 1;
        Alu(4, GetRM(LSz), GetReg(FReg, LSz), LSz);
      end;
    $86, $87:
      begin
        DecodeModRM(0);
        if LOp = $86 then LSz := 1;
        A := GetRM(LSz);
        B := GetReg(FReg, LSz);
        SetRM(LSz, B);
        SetReg(FReg, LSz, A);
      end;
    $88, $89:
      begin
        DecodeModRM(0);
        if LOp = $88 then LSz := 1;
        SetRM(LSz, GetReg(FReg, LSz));
      end;
    $8A, $8B:
      begin
        DecodeModRM(0);
        if LOp = $8A then LSz := 1;
        SetReg(FReg, LSz, GetRM(LSz));
      end;
    $8D:
      begin
        FSeg := 0;
        DecodeModRM(0);
        SetReg(FReg, LSz, FEa);
      end;
    $8F:
      begin
        // the address is calculated with the stack pointer AFTER the pop (pop qword [rsp+8]); a pop whose write faults leaves the stack pointer as it was
        LVal := R[4];
        A := Pop;
        DecodeModRM(0);
        try
          SetRM(8, A);
        except
          R[4] := LVal;
          raise;
        end;
      end;
    $90: if FRexB then begin A := R[0]; R[0] := R[8]; R[8] := A; end;
    $91..$97:
      begin
        I := Integer(LOp - $90);
        if FRexB then I := I or 8;
        A := GetReg(0, LSz);
        SetReg(0, LSz, GetReg(I, LSz));
        SetReg(I, LSz, A);
      end;
    $98: if LSz = 8 then R[0] := UInt64(Int64(Integer(R[0]))) else if LSz = 4 then SetReg(0, 4, UInt64(Int64(SmallInt(Word(R[0]))))) else SetReg(0, 2, UInt64(Int64(ShortInt(Byte(R[0])))));
    $99:
      if LSz = 8 then begin if (R[0] and UInt64($8000000000000000)) <> 0 then R[2] := UInt64($FFFFFFFFFFFFFFFF) else R[2] := 0; end
      else if LSz = 4 then begin if (R[0] and $80000000) <> 0 then SetReg(2, 4, $FFFFFFFF) else SetReg(2, 4, 0); end
      else begin if (R[0] and $8000) <> 0 then SetReg(2, 2, $FFFF) else SetReg(2, 2, 0); end;
    $9E: SetFlagsValue((FlagsValue and not UInt64($D5)) or ((R[0] shr 8) and $D5));
    $9F: R[0] := (R[0] and not UInt64($FF00)) or (((FlagsValue and $D5) or 2) shl 8);
    $9C: Push(FlagsValue);
    $9D: SetFlagsValue(Pop);
    $A4, $A5, $A6, $A7, $AA, $AB, $AC, $AD, $AE, $AF: StringOp(LOp);
    $A8: begin B := Fetch8; Alu(4, GetReg(0, 1), B, 1); end;
    $A9: begin if LSz = 2 then B := Fetch16 else B := UInt64(Int64(Integer(Fetch32))); Alu(4, GetReg(0, LSz), B, LSz); end;
    $B0..$B7: begin B := Fetch8; I := Integer(LOp - $B0); if FRexB then I := I or 8; SetReg(I, 1, B); end;
    $B8..$BF:
      begin
        I := Integer(LOp - $B8);
        if FRexB then I := I or 8;
        if LSz = 8 then B := Fetch64 else if LSz = 2 then B := Fetch16 else B := Fetch32;
        SetReg(I, LSz, B);
      end;
    $C0, $C1, $D0, $D1, $D2, $D3:
      begin
        if LOp < $D0 then DecodeModRM(1) else DecodeModRM(0);
        if (LOp and 1) = 0 then LSz := 1;
        A := GetRM(LSz);
        if LOp < $D0 then I := Integer(Fetch8) else if LOp < $D2 then I := 1 else I := Integer(R[1] and $FF);
        LVal := ShiftOp(FReg and 7, A, I, LSz);
        SetRM(LSz, LVal);
      end;
    $C2: begin I := Integer(Fetch16); LTarget := Pop; R[4] := R[4] + UInt64(I); Jump(LTarget); end;
    $C3: begin LTarget := Pop; Jump(LTarget); end;
    $C6, $C7:
      begin
        if LOp = $C6 then LImm := 1 else if LSz = 2 then LImm := 2 else LImm := 4;
        DecodeModRM(LImm);
        if LOp = $C6 then begin LSz := 1; B := Fetch8; end
        else if LSz = 2 then B := Fetch16
        else B := UInt64(Int64(Integer(Fetch32)));
        SetRM(LSz, B);
      end;
    $C9: begin R[4] := R[5]; R[5] := Pop; end;
    $CC: begin FStop := esBadInstruction; FNote := 'int3 at 0x' + IntToHex(FStart, 8); end;
    $E0, $E1, $E2, $E3:
      begin
        A := UInt64(Int64(ShortInt(Byte(Fetch8))));
        if LOp = $E3 then
        begin
          if R[1] = 0 then Jump(FRip + A);
        end
        else
        begin
          R[1] := R[1] - 1;
          if (R[1] <> 0) and ((LOp = $E2) or ((LOp = $E1) and ZF) or ((LOp = $E0) and not ZF)) then Jump(FRip + A);
        end;
      end;
    $E8: begin A := UInt64(Int64(Integer(Fetch32))); Push(FRip); Jump(FRip + A); end;
    $E9: begin A := UInt64(Int64(Integer(Fetch32))); Jump(FRip + A); end;
    $EB: begin A := UInt64(Int64(ShortInt(Byte(Fetch8)))); Jump(FRip + A); end;
    $F4: begin FStop := esBadInstruction; FNote := 'hlt'; end;
    $F5: CF := not CF;
    $F6, $F7:
      begin
        // the form test with an immediate has bytes behind the operand
        B := 0;
        if LOp = $F6 then LImm := 1 else if LSz = 2 then LImm := 2 else LImm := 4;
        // the register field decides: peek it without moving
        DecodeModRM(0);
        if (FReg and 7) < 2 then
        begin
          // a RIP relative operand was computed without the immediate: do it again (the immediate follows)
          if (not FIsReg) and (FMod = 0) and (FRm = 5) then FEa := FEa + UInt64(LImm);
        end;
        if LOp = $F6 then LSz := 1;
        case FReg and 7 of
          0, 1:
            begin
              A := GetRM(LSz);
              if LSz = 1 then B := Fetch8 else if LSz = 2 then B := Fetch16 else B := UInt64(Int64(Integer(Fetch32)));
              Alu(4, A, B, LSz);
            end;
          2: SetRM(LSz, not GetRM(LSz));
          3: begin A := GetRM(LSz); LVal := Alu(5, 0, A, LSz); CF := (A and Mask(LSz)) <> 0; SetRM(LSz, LVal); end;
          4, 5:
            begin
              A := GetRM(LSz);
              if LSz = 8 then
              begin
                if (FReg and 7) = 4 then
                begin
                  // 64 x 64 -> 128 bits by parts
                  LHi := ((R[0] shr 32) * (A shr 32)) + ((((R[0] and $FFFFFFFF) * (A shr 32)) + ((R[0] shr 32) * (A and $FFFFFFFF)) + (((R[0] and $FFFFFFFF) * (A and $FFFFFFFF)) shr 32)) shr 32);
                  LVal := R[0] * A;
                  R[0] := LVal;
                  R[2] := LHi;
                  CF := LHi <> 0;
                end
                else
                begin
                  LSigned := Int64(R[0]) * Int64(A);
                  R[2] := UInt64(LSigned shr 63);
                  R[0] := UInt64(LSigned);
                  CF := False;
                end;
              end
              else if LSz = 4 then
              begin
                if (FReg and 7) = 4 then T := UInt64(R[0] and $FFFFFFFF) * UInt64(A and $FFFFFFFF) else T := UInt64(Int64(Integer(R[0])) * Int64(Integer(A)));
                SetReg(0, 4, T);
                SetReg(2, 4, T shr 32);
                if (FReg and 7) = 4 then CF := (T shr 32) <> 0 else CF := Int64(T) <> Int64(Integer(Cardinal(T)));
              end
              else if LSz = 1 then
              begin
                // AX = AL * r/m8
                if (FReg and 7) = 4 then T := UInt64(R[0] and $FF) * UInt64(A and $FF) else T := UInt64(Int64(ShortInt(R[0] and $FF)) * Int64(ShortInt(A and $FF)));
                SetReg(0, 2, T and $FFFF);
                if (FReg and 7) = 4 then CF := (T shr 8) <> 0 else CF := Int64(ShortInt(T and $FF)) <> Int64(SmallInt(T and $FFFF));
              end
              else
              begin
                // DX:AX = AX * r/m16
                if (FReg and 7) = 4 then T := UInt64(R[0] and $FFFF) * UInt64(A and $FFFF) else T := UInt64(Int64(SmallInt(R[0] and $FFFF)) * Int64(SmallInt(A and $FFFF)));
                SetReg(0, 2, T and $FFFF);
                SetReg(2, 2, (T shr 16) and $FFFF);
                if (FReg and 7) = 4 then CF := ((T shr 16) and $FFFF) <> 0 else CF := Int64(SmallInt(T and $FFFF)) <> Int64(Integer(Cardinal(T)));
              end;
              OF_ := CF;
            end;
          6, 7:
            begin
              A := GetRM(LSz);
              if A = 0 then
              begin
                FStop := esBadInstruction;
                FNote := 'division by zero';
                Exit;
              end;
              if LSz = 8 then
              begin
                if (FReg and 7) = 6 then
                begin
                  if R[2] <> 0 then begin FStop := esBadInstruction; FNote := 'div with a 128 bit dividend'; Exit; end;
                  LVal := R[0] div A;
                  R[2] := R[0] mod A;
                  R[0] := LVal;
                end
                else
                begin
                  LSigned := Int64(R[0]);
                  if (R[2] <> 0) and (R[2] <> UInt64($FFFFFFFFFFFFFFFF)) then begin FStop := esBadInstruction; FNote := 'idiv with a 128 bit dividend'; Exit; end;
                  R[0] := UInt64(LSigned div Int64(A));
                  R[2] := UInt64(LSigned mod Int64(A));
                end;
              end
              else if LSz = 4 then
              begin
                if (FReg and 7) = 6 then
                begin
                  T := (UInt64(R[2] and $FFFFFFFF) shl 32) or (R[0] and $FFFFFFFF);
                  SetReg(0, 4, T div (A and $FFFFFFFF));
                  SetReg(2, 4, T mod (A and $FFFFFFFF));
                end
                else
                begin
                  LSigned := Int64((UInt64(R[2] and $FFFFFFFF) shl 32) or (R[0] and $FFFFFFFF));
                  SetReg(0, 4, UInt64(LSigned div Int64(Integer(A))));
                  SetReg(2, 4, UInt64(LSigned mod Int64(Integer(A))));
                end;
              end
              else
              begin
                FStop := esBadInstruction;
                FNote := 'div with 8 or 16 bits';
              end;
            end;
        end;
      end;
    $F8: CF := False;
    $F9: CF := True;
    $FC: DF := False;
    $FD: DF := True;
    $FE, $FF:
      begin
        DecodeModRM(0);
        if LOp = $FE then LSz := 1;
        case FReg and 7 of
          0: begin I := Ord(CF); LVal := Alu(0, GetRM(LSz), 1, LSz); CF := I <> 0; SetRM(LSz, LVal); end;
          1: begin I := Ord(CF); LVal := Alu(5, GetRM(LSz), 1, LSz); CF := I <> 0; SetRM(LSz, LVal); end;
          2: begin LTarget := GetRM(8); Push(FRip); Jump(LTarget); end;
          4: begin LTarget := GetRM(8); Jump(LTarget); end;
          6: begin A := GetRM(8); Push(A); end;
        else
          begin
            FStop := esBadInstruction;
            FNote := Format('FF /%d at 0x%x', [FReg and 7, FStart]);
          end;
        end;
      end;
  else
    begin
      FStop := esBadInstruction;
      FNote := Format('%.2X at 0x%x', [LOp, FStart]);
    end;
  end;
end;

procedure TEmu64.Run(AMaxSteps: Int64; AMaxMilliseconds: Cardinal);
var
  LStart, LWatchSpec: UInt64;
  LPage, LWatchI: Integer;
  LWatchText: string;
begin
  LStart := GetTickCount64;
  FMaxSteps := AMaxSteps;
  FDeadline := LStart + AMaxMilliseconds;
  FStop := esNone;
  FSteps := 0;
  try
    while FStop = esNone do
    begin
      if FLdrWanted and not FLdrReady then begin FLdrReady := True; FLdrWanted := False; SetupLoaderData; end;
      if FRip = ReturnStub then
      begin
        if FRoutine then
        begin
          FStop := esDone;
          FNote := 'the routine returned';
          Break;
        end;
        FStop := esExit;
        FNote := 'the entry point returned without a jump into the unpacked program';
        Break;
      end;
      if (FRip >= FakeApiBase) and (FRip < FakeApiLimit) then
      begin
        if not HandleApi(FRip) then
        begin
          FStop := esBadMemory;
          FNote := 'jump to 0x' + IntToHex(FRip, 8);
        end;
        Inc(FSteps);
        Continue;
      end;
      if FCapOn then
      begin
        if FCapAnyHit then ProcessCapHits;
        if FSteps - FCapScanStep >= 262144 then ScanForPe;
      end;
      if (Emu64StopAt <> 0) and FRoutine and (FRip = FImageBase + Emu64StopAt) then
      begin
        FStop := esExit;
        FNote := 'stop address reached';
        Break;
      end;
      if (FWatch <> nil) and FWatch.ContainsKey(FRip) and (FWatchCount < 3000) then
      begin
        LWatchSpec := FWatch[FRip];
        LWatchText := 'watch ' + IntToHex(FRip - FImageBase, 1) + ' step ' + IntToStr(FSteps) + ':';
        for LWatchI := 0 to 15 do LWatchText := LWatchText + ' ' + IntToHex(R[LWatchI], 1);
        if (LWatchSpec and $FF) <> 0 then
          LWatchText := LWatchText + ' mem ' + IntToHex(ReadN(R[(LWatchSpec and $FF) - 1] + UInt64(Int64(Integer(LWatchSpec shr 8))), 8), 1);
        if Length(FApiLog) < 100000 then
        begin
          SetLength(FApiLog, Length(FApiLog) + 1);
          FApiLog[High(FApiLog)] := LWatchText;
        end;
        Inc(FWatchCount);
      end;
      if (FStubs <> nil) and FStubs.ContainsKey(FRip) then
      begin
        R[0] := FStubs[FRip];
        FRip := ReadN(R[4], 8);
        R[4] := R[4] + 8;
        Inc(FSteps);
        Continue;
      end;
      Step;
      Inc(FSteps);
      if FStop <> esNone then Break;
      if FSteps >= AMaxSteps then FStop := esMaxSteps
      else if ((FSteps and $FFFF) = 0) and (GetTickCount64 - LStart > AMaxMilliseconds) then FStop := esTimeLimit;
    end;
  except
    on E: EEmu64Fault do
    begin
      FStop := esBadMemory;
      FNote := E.Message + ' at 0x' + IntToHex(FStart, 8);
    end;
  end;
  // the program itself ran for a good while after the first jump into written code and then stumbled: it was unpacked
  if (FStop in [esBadMemory, esBadInstruction]) and (FEarly <> 0) and (FSteps - FEarlySteps >= 3000) then
  begin
    LPage := FindPage(FStart);
    if (LPage >= 0) and (Length(FRecs[LPage].Wb) <> 0) and (FRecs[LPage].Wb[Integer(FStart and (PageSize - 1))] <> 0) then
    begin
      FNote := FNote + ' (the unpacked program was running: ' + IntToStr(FSteps - FEarlySteps) + ' steps after the jump)';
      FStop := esTailJump;
      FTail := FEarly;
    end;
  end;
end;

procedure TEmu64.Collect(var AResult: TEmuResult);
var
  I, J, K, LCount, P: Integer;
  LValue: UInt64;
  LImports: TArray<TEmuImport>;
  LWritten: TArray<Cardinal>;
  LAddr: UInt64;
  LNote: string;
begin
  AResult.Stop := FStop;
  if FNote <> '' then AResult.Note := FNote;
  AResult.Steps := FSteps;
  AResult.ImageBase64 := FImageBase;
  AResult.ImageBase := Cardinal(FImageBase);
  if FStop = esTailJump then AResult.OepRVA := Cardinal(FTail - FImageBase);
  SetLength(AResult.Image, FSizeOfImage);
  LWritten := nil;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    LAddr := FImageBase + UInt64(I) * PageSize;
    P := FindPage(LAddr);
    if P >= 0 then
    begin
      Move(FRecs[P].Data[0], AResult.Image[I * PageSize], PageSize);
      if FRecs[P].Written then
      begin
        SetLength(LWritten, Length(LWritten) + 1);
        LWritten[High(LWritten)] := Cardinal(I) * PageSize;
      end;
    end;
  end;
  AResult.Written := LWritten;
  SetLength(AResult.Trace, 256);
  for I := 0 to 255 do
    AResult.Trace[I] := Cardinal(FTrace[(FSteps + I) and 255]);
  if FRoutine and (Length(FTraceBig) > 0) then
  begin
    // routine runs: the last 200000 instructions (addresses as RVA + 0x40000000 as in the short trace)
    LCount := 200000;
    if FSteps < LCount then LCount := Integer(FSteps);
    SetLength(AResult.Trace, LCount);
    for I := 0 to LCount - 1 do
      AResult.Trace[I] := FTraceBig[(FSteps - LCount + I) and $FFFFF];
  end;
  LCount := 0;
  LImports := nil;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    P := FindPage(FImageBase + UInt64(I) * PageSize);
    if P < 0 then Continue;
    for J := 0 to (PageSize div 8) - 1 do
    begin
      LValue := UInt64(LE32(FRecs[P].Data, J * 8)) or (UInt64(LE32(FRecs[P].Data, J * 8 + 4)) shl 32);
      if (LValue >= FakeApiBase) and (LValue < FakeApiBase + UInt64(Length(FApis)) * 16) and ((LValue and 15) = 0) then
      begin
        K := Integer((LValue - FakeApiBase) div 16);
        if LCount = Length(LImports) then SetLength(LImports, LCount * 2 + 64);
        LImports[LCount].Module := FApis[K].Module;
        LImports[LCount].Name := FApis[K].Name;
        LImports[LCount].Ordinal := FApis[K].Ordinal;
        LImports[LCount].SlotRVA := Cardinal(I) * PageSize + Cardinal(J) * 8;
        Inc(LCount);
      end;
    end;
  end;
  SetLength(LImports, LCount);
  AResult.Imports := LImports;
  AResult.Rax := R[0];
  AResult.ApiLog := FApiLog;
  AResult.ReadLog := FReadLog;
  SetLength(AResult.Regs, 17);
  for I := 0 to 15 do AResult.Regs[I] := R[I];
  AResult.Regs[16] := FRip;
  if FRoutine then
  begin
    // the memory that the routine allocated (each block as it is now), at most 256 MB together
    LCount := 0;
    for I := 0 to High(FAllocs) do
    begin
      if (FAllocs[I].Size > 128 * 1024 * 1024) or (LCount + Int64(FAllocs[I].Size) > 256 * 1024 * 1024) then Continue;
      SetLength(AResult.Heap, Length(AResult.Heap) + 1);
      AResult.Heap[High(AResult.Heap)].Base := FAllocs[I].Base;
      SetLength(AResult.Heap[High(AResult.Heap)].Data, Integer(FAllocs[I].Size));
      for J := 0 to Integer(FAllocs[I].Size shr PageBits) - 1 do
      begin
        P := FindPage(FAllocs[I].Base + UInt64(J) * PageSize);
        if P >= 0 then Move(FRecs[P].Data[0], AResult.Heap[High(AResult.Heap)].Data[J * PageSize], PageSize);
      end;
      Inc(LCount, Integer(FAllocs[I].Size));
    end;
    for LNote in FApiCalls.Keys do
    begin
      SetLength(AResult.ApiCalls, Length(AResult.ApiCalls) + 1);
      AResult.ApiCalls[High(AResult.ApiCalls)] := LNote + ' x ' + IntToStr(FApiCalls[LNote]);
    end;
  end;
end;

procedure TEmu64.PrepareRoutine(ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64);
var
  I, LReg, LDisp: Integer;
  LParts, LItem: string;
  LRva: UInt64;
begin
  FStubs := TDictionary<UInt64, UInt64>.Create;
  for I := 0 to Length(AStubs) div 2 - 1 do FStubs.AddOrSetValue(FImageBase + AStubs[2 * I], AStubs[2 * I + 1]);
  FRoutine := True;
  FLenient := True;
  FWatch := TDictionary<UInt64, UInt64>.Create;
  for I := 0 to Length(Emu64Pokes) div 2 - 1 do WriteN(FImageBase + Emu64Pokes[2 * I], 8, Emu64Pokes[2 * I + 1]);
  LParts := Emu64Watch;
  while LParts <> '' do
  begin
    if Pos(',', LParts) > 0 then begin LItem := Copy(LParts, 1, Pos(',', LParts) - 1); Delete(LParts, 1, Pos(',', LParts)); end else begin LItem := LParts; LParts := ''; end;
    if LItem = '' then Continue;
    // rva[:reg:disp]
    LRva := StrToUInt64('$' + Copy(LItem, 1, Pos(':', LItem + ':') - 1));
    LReg := -1;
    LDisp := 0;
    if Pos(':', LItem) > 0 then
    begin
      Delete(LItem, 1, Pos(':', LItem));
      LReg := StrToInt('$' + Copy(LItem, 1, Pos(':', LItem + ':') - 1));
      if Pos(':', LItem) > 0 then begin Delete(LItem, 1, Pos(':', LItem)); LDisp := StrToInt('$' + LItem); end;
    end;
    FWatch.AddOrSetValue(FImageBase + LRva, UInt64(LReg + 1) or (UInt64(LDisp) shl 8));
  end;
  SetLength(FTraceBig, $100000);
  FLdrReady := True;
  SetupLoaderData;
  R[4] := StackTop - 128;
  WriteN(R[4], 8, ReturnStub);
  FRsp0 := R[4];
  if Length(AArgs) > 0 then R[1] := AArgs[0];
  if Length(AArgs) > 1 then R[2] := AArgs[1];
  if Length(AArgs) > 2 then R[8] := AArgs[2];
  if Length(AArgs) > 3 then R[9] := AArgs[3];
  FRip := FImageBase + ARva;
end;

function Emu64CallRoutine(const AFile: TBytes; ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu64;
begin
  AResult := Default(TEmuResult);
  LEmu := TEmu64.Create;
  LEmu.SetLimits(ALimits);
  try
    try
      if not LEmu.Load(AFile) then
      begin
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: Exception do
      begin
        AResult.Note := 'load: ' + E.Message;
        Exit(False);
      end;
    end;
    AResult.EntryRVA := ARva;
    LEmu.PrepareRoutine(ARva, AArgs, AStubs);
    LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
    LEmu.Collect(AResult);
    Result := AResult.Stop = esDone;
  finally
    LEmu.Free;
  end;
end;

function Emu64Capture(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu64;
  LEntry: Cardinal;
begin
  AResult := Default(TEmuResult);
  LEmu := TEmu64.Create;
  LEmu.SetLimits(ALimits);
  try
    try
      if not LEmu.Load(AFile) then
      begin
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: Exception do
      begin
        AResult.Note := 'load: ' + E.Message;
        Exit(False);
      end;
    end;
    LEntry := Cardinal(LEmu.FRip - LEmu.FImageBase);
    AResult.EntryRVA := LEntry;
    LEmu.PrepareRoutine(LEntry, [], []);
    LEmu.FCapOn := True;
    LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
    LEmu.FinishCaptures;
    LEmu.Collect(AResult);
    AResult.Captures := LEmu.FCaptures;
    AResult.CaptureNotes := LEmu.FCaptureNotes;
    Result := Length(AResult.Captures) > 0;
  finally
    LEmu.Free;
  end;
end;

function Emu64Unpack(const AFile: TBytes; AMaxSteps: Int64; AMaxMilliseconds: Cardinal; out AResult: TEmuResult): Boolean;
var
  LLimits: TEmuLimits;
begin
  LLimits := EmuDefaultLimits;
  LLimits.MaxSteps := AMaxSteps;
  LLimits.MaxMilliseconds := AMaxMilliseconds;
  Result := Emu64Unpack(AFile, LLimits, AResult);
end;

procedure TEmu64.SetLimits(const ALimits: TEmuLimits);
begin
  FLimits := ALimits;
end;

function Emu64Unpack(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu64;
begin
  AResult := Default(TEmuResult);
  LEmu := TEmu64.Create;
  LEmu.SetLimits(ALimits);
  try
    try
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esNone;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: Exception do
      begin
        AResult.Note := 'load: ' + E.Message;
        Exit(False);
      end;
    end;
    AResult.EntryRVA := LE32(AFile, Integer(LE32(AFile, $3C)) + 24 + 16);
    LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
    LEmu.Collect(AResult);
    Result := AResult.Stop = esTailJump;
  finally
    LEmu.Free;
  end;
end;

end.
