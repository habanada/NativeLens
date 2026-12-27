// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.EmuAdv.X64;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}   // range checks stay ON in the product (an index outside an array stops the run with an exception, EmuUnpackImage turns it into "not unpacked"); overflow checks are off on purpose: the arithmetic of the processor wraps around

// The 64 bit twin of NativeLens.EmuAdv.X86: an interpreter for x64 code that carries out the loader of a packed 64 bit program in memory of its own, WITHOUT running anything on the
// processor and without calling Windows (the calls a loader makes are answered with made-up values, see the comments of NativeLens.EmuAdv.X86). It ends when the loader jumps into the code
// that it wrote, with the stack as it was at the start.
// Covered: the integer instructions of loaders (REX, 64 bit operands, RIP relative addresses, string instructions, the common 0F instructions, multi-byte NOPs). Not covered: SSE/AVX/FPU,
// exceptions (x64 uses tables, not a chain), anything with the segment registers except gs for the thread block.

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Generics.Collections{$ELSE}System.SysUtils, System.Classes, Winapi.Windows, System.Generics.Collections{$ENDIF}, NativeLens.EmuAdv.X86, NativeLens.EmuAdv.Numeric, NativeLens.EmuAdv.Windows;

// Runs ONE routine of a 64 bit PE file (RVA ARva) with up to four arguments (rcx, rdx, r8, r9) until it returns, in memory of its own: for the test of a decoder or a
// decryption routine of a program on data that is in the file (nothing of it runs on the processor). Unsupported or forbidden calls stop the run;
// the memory that the run allocated is in AResult.Heap. Ok is True when the routine returned (Stop = esDone, Rax is the result).
// Where the export names of the made-up ntdll/kernel32/kernelbase come from in routine runs: the folder with the real DLLs (read as data only; a trusted
// folder only if explicitly configured by the caller). By default a short built-in list is used.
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
  TXmmBytes = TEmuPacked128;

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
    Rights: TEmuPageRights;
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

  TLocalSlot = record
    Active, IsFls: Boolean;
    Value: UInt64;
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
    FRoutine: Boolean;
    FAllocs: array of TAllocRec;
    FApiCalls: TDictionary<string, Integer>;
    FApiLog: TArray<string>;
    FTickN: UInt64;                  // counter for the made-up handles and times
    FLdrReady, FLdrWanted: Boolean;  // the lists of modules exist (SetupLoaderData ran) / are to be made before the next instruction
    FApiLogDropped: UInt64;
    FDiagnostics: TEmuDiagnostics;
    FLastError: Cardinal;
    FWindows: TEmuWindows;
    FWindowsWork: Cardinal;
    FWindowsModules: Integer;
    FSelf: TBytes;
    FCaptureBytes: UInt64;
    FWatch: TDictionary<UInt64, UInt64>;
    FWatchCount: Integer;
    FCapOn: Boolean;
    FCap: array of TCapTracker;
    FCapRing: array of TCapWrite;     // the last 32768 writes into watched blocks
    FCapHead: Int64;
    FCapScore: Integer;               // how many of the last 8192 of them replaced a byte that was not 0 by 0
    FCapAnyHit: Boolean;
    FCapScanStep: Int64;
    FCaptures: TArray<TBytes>;
    FCaptureNotes: TArray<string>;
    FSlots: array of TLocalSlot;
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
    FApiLookupWork: UInt64;
    FModuleLookupWork: UInt64;
    FAllocationRequests: Integer;
    FHeaders: Cardinal;
    FVirtualRegions: array of TEmuVirtualRegion;
    FImportsIncomplete: Boolean;
    FTick: Cardinal;
    FTrace: array[0..255] of UInt64;
    // the instruction being decoded
    FOp16, FAddr32, FRex, FRexW, FRexR, FRexX, FRexB: Boolean;
    FRep, FSeg: Integer;
    FMod, FReg, FRm: Integer;
    FEa: UInt64;
    FIsReg: Boolean;
    FXmm: array[0..31] of TXmm;
    FUpperXmm: array[0..31] of TEmuPacked128;
    FUpperYmm: array[0..31] of TEmuNumeric256;
    FFpu: TEmuFpuState;
    FStart: UInt64;
    function ReadNumeric(ABytes: Integer): TEmuNumeric256;
    procedure WriteNumeric(const AValue: TEmuNumeric256; ABytes: Integer);
    function VectorReg(AIndex, ABytes: Integer): TEmuNumeric256;
    procedure PutVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric256);
    procedure StepSha(AOp: Cardinal; ALock: Boolean);
    function StepMmx(AOp: Cardinal; ALock: Boolean): Boolean;
    procedure StepVex(ALead: Cardinal; ALock: Boolean);
    procedure StepEvex(ALock: Boolean);
    function WideVectorReg(AIndex: Integer): TEmuNumeric512;
    procedure PutWideVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric512);
    function ReadWideVector(ABytes: Integer): TEmuNumeric512;
    procedure WriteWideVector(const AValue: TEmuNumeric512; ABytes: Integer);
    procedure StepFpu(AOp: Cardinal; ALock: Boolean);

    function XSrc(ABytes: Integer): TXmm;
    procedure XStoreRM(const AValue: TXmm; ABytes: Integer);
    function StepSse(AOp: Cardinal): Boolean;
    procedure Fault(const AText: string);
    procedure FaultHard(const AText: string);
    procedure RecordAudit(AKind: TEmuAuditKind; const AText: string);
    procedure CollectDiagnostics(var AResult: TEmuResult);
    procedure DenyMemory(const AText: string);
    procedure DenyResource(const AText: string);
    procedure ResourceLimit(const AText: string);
    procedure ChargeAllocation;
    function RequireLocalSlot(AIndex: UInt64; AIsFls: Boolean; const AName: string): Integer;
    procedure CheckDeadline;
    procedure CheckApiWork(AIteration: Integer);
    function FindPage(AAddr: UInt64): Integer;
    procedure MapPages(AAddr: UInt64; ASize: UInt64; AOwn: Boolean);
    function Mapped(AAddr: UInt64): Boolean;
    function RequireAccess(AAddr: UInt64; AAccess: TEmuPageAccess): Integer;
    procedure CheckSpan(AAddr: UInt64; ASize: Integer);
    procedure SetPageRights(AAddr: UInt64; ASize: UInt64; ARights: TEmuPageRights);
    procedure TrackVirtualRegion(AAddr, ASize: UInt64);
    function ProtectVirtualRegion(AAddr, ASize: UInt64; AProtection: Cardinal; AOld: UInt64): Cardinal;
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
    procedure DecodeModRM(AImm: Integer; ADispScale: Integer = 1);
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
    procedure Step0F(ALock: Boolean);
    procedure CheckLocalSpan(AAddr: UInt64; ASize: Integer; AAccess: TEmuPageAccess);
    function ReadLocalRect(AAddr: UInt64): TEmuLocalRect;
    procedure WriteLocalRect(AAddr: UInt64; const ARect: TEmuLocalRect);
    function ReadLocalFileTime(AAddr: UInt64): UInt64;
    function LocalRectApi(const AName: string; A1, A2, A3, A4: UInt64): Cardinal;
    procedure CheckLocalWrites(A1: UInt64; S1: Integer; A2: UInt64; S2: Integer);
    function LocalCalendarApi(const AName: string; A1, A2, A3: UInt64): Cardinal;
    function LocalCharBufferApi(const AName: string; AAddr: UInt64; ACount: Cardinal): Cardinal;
    function ReadLocalOrdinal(AAddr: UInt64; ACount: Integer; out ABuffer: TEmuAsciiBuffer): Integer;
    function LocalCompareOrdinal(A1, A2, A3, A4: UInt64): Cardinal;
    function BudgetedMemory: UInt64;
    function WindowsRead(AAddress: UInt64): Cardinal;
    procedure WindowsWrite(AAddress: UInt64; AValue: Cardinal);
    procedure WindowsCheck(AAddress: UInt64; ASize: Integer; AWrite: Boolean);
    function WindowsAlloc(ASize: UInt64): UInt64;
    function DispatchWindows(const AModule, AName: string; out AResult: UInt64; out AArgs: Integer): Boolean;
    function HandleApi(AAddr: UInt64): Boolean;
    function Lznt1Decompress(ASrc, ASrcLen, ADst, ACap: UInt64; out AOut: UInt64): Boolean;
    function ModuleHandle(const AName: string): UInt64;
    function ReadCString(AAddr: UInt64; AEnd: UInt64 = 0): string;
    function NewApi(const AModule, AName: string; AOrdinal: Integer): UInt64;
    procedure SetupImports;
    procedure SetupLoaderData;
    procedure HandleSyscall;
    function PeAt(AAddr, ALimit: UInt64): Boolean;
    function StompedPeAt(AAddr, ALimit: UInt64; out ACoff: UInt64): Boolean;
    procedure ScanForPe;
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

function LoaderModuleName(AIndex: Integer): string;
begin
  case AIndex of
    0: Result := 'ntdll.dll'; 1: Result := 'kernel32.dll'; 2: Result := 'kernelbase.dll';
    3: Result := 'advapi32.dll'; 4: Result := 'psapi.dll';
  else Result := ''; end;
end;

function LoaderModuleIndex(ABase: UInt64): Integer;
var Offset: UInt64;
begin
  Result := -1; if ABase < UInt64($7FF7F0000000) then Exit;
  Offset := ABase - UInt64($7FF7F0000000);
  if (Offset mod $1000000 = 0) and (Offset div $1000000 < 5) then Result := Integer(Offset div $1000000);
end;

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O > Length(B) - 2) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O > Length(B) - 4) then Exit(0);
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
  EmuFpuInit(FFpu);
  FLimits := EmuDefaultLimits;
  FIndex := TDictionary<UInt64, Integer>.Create;
  FLastIdx := -1;
  FHeapNext := HeapBase;
  FApiCalls := TDictionary<string, Integer>.Create;
end;

destructor TEmu64.Destroy;
begin
  FWindows.Free;
  FIndex.Free;
  FApiCalls.Free;
  FWatch.Free;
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

procedure TEmu64.RecordAudit(AKind: TEmuAuditKind; const AText: string);
begin
  EmuRecordAudit(FDiagnostics, FApiLog, FApiLogDropped, AKind, FSteps, FStop, AText);
end;

procedure TEmu64.CollectDiagnostics(var AResult: TEmuResult);
begin
  FDiagnostics.StepsObserved := FSteps;
  FDiagnostics.BudgetedMemoryBytes := BudgetedMemory;
  FDiagnostics.AllocationRequests := Cardinal(FAllocationRequests);
  FDiagnostics.ModuleTokens := Cardinal(Length(FModules));
  FDiagnostics.ApiSymbols := Cardinal(Length(FApis));
  FDiagnostics.LocalSlotsAllocated := Cardinal(Length(FSlots));
  FDiagnostics.ApiLookupWork := FApiLookupWork;
  FDiagnostics.ModuleLookupWork := FModuleLookupWork;
  AResult.Diagnostics := FDiagnostics;
  AResult.ApiLog := FApiLog;
  AResult.ApiLogDropped := FApiLogDropped;
  AResult.ImportsTruncated := AResult.ImportsTruncated or FImportsIncomplete;
end;

procedure TEmu64.DenyMemory(const AText: string);
begin
  FStop := esMemoryProtection;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu64.DenyResource(const AText: string);
begin
  FStop := esPolicyDenied;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu64.ResourceLimit(const AText: string);
begin
  FStop := esResourceLimit;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu64.ChargeAllocation;
begin
  if FAllocationRequests >= EmuMaxAllocationRequests then ResourceLimit('guest allocation request limit');
  CheckDeadline;
  Inc(FAllocationRequests);
end;

function TEmu64.RequireLocalSlot(AIndex: UInt64; AIsFls: Boolean; const AName: string): Integer;
begin
  if (AIndex = 0) or (AIndex > UInt64(Length(FSlots))) then DenyResource(AName + ': invalid guest TLS/FLS slot');
  Result := Integer(AIndex) - 1;
  if not FSlots[Result].Active or (FSlots[Result].IsFls <> AIsFls) then
    DenyResource(AName + ': inactive or wrong-kind guest TLS/FLS slot');
end;

procedure TEmu64.CheckDeadline;
begin
  if (FDeadline <> 0) and (GetTickCount64 >= FDeadline) then
  begin
    FStop := esTimeLimit;
    FaultHard('analysis time limit');
  end;
end;

procedure TEmu64.CheckApiWork(AIteration: Integer);
begin
  if (AIteration and $FFF) = 0 then
    if GetTickCount64 >= FDeadline then
    begin
      FStop := esTimeLimit;
      FaultHard('time limit during API work');
    end;
  if FSteps >= FMaxSteps then
  begin
    FStop := esMaxSteps;
    FaultHard('step limit during API work');
  end;
  Inc(FSteps);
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
  if (AAddr >= UInt64($0000800000000000)) or (ASize > UInt64($0000800000000000) - AAddr) then FaultHard('mapping address overflow');
  LFirst := AAddr shr PageBits;
  LLast := (AAddr + ASize - 1) shr PageBits;
  if BudgetedMemory + (LLast - LFirst + 1) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('mapping exceeds memory budget');
  for LKey := LFirst to LLast do
  begin
    if (LKey and $FF) = 0 then CheckDeadline;
    if FIndex.ContainsKey(LKey) then
    begin DenyMemory('mapping overlaps existing page at 0x' + IntToHex(LKey shl PageBits, 1)); end;
  end;
  CheckDeadline;
  for LKey := LFirst to LLast do
  begin
    if (LKey and $FF) = 0 then CheckDeadline;
    LIdx := Length(FRecs);
    SetLength(FRecs, LIdx + 1);
    SetLength(FRecs[LIdx].Data, PageSize);
    FRecs[LIdx].Rights := [epaRead, epaWrite];
    FRecs[LIdx].Own := AOwn;
    FIndex.Add(LKey, LIdx);
    Inc(FMapped, PageSize);
  end;
end;

function TEmu64.Mapped(AAddr: UInt64): Boolean;
begin
  Result := FindPage(AAddr) >= 0;
end;

function TEmu64.RequireAccess(AAddr: UInt64; AAccess: TEmuPageAccess): Integer;
var
  P: Integer;
begin
  P := FindPage(AAddr);
  if P < 0 then
  begin
    Fault(EmuAccessName(AAccess) + ' at 0x' + IntToHex(AAddr, 1));
  end;
  if not (AAccess in FRecs[P].Rights) then
  begin
    DenyMemory('page policy denied ' + EmuAccessName(AAccess) + ' at 0x' + IntToHex(AAddr, 1));
  end;
  Result := P;
end;

procedure TEmu64.CheckSpan(AAddr: UInt64; ASize: Integer);
begin
  if (ASize <= 0) or (UInt64(AAddr) >= UInt64($0000800000000000)) or (UInt64(ASize) > UInt64($0000800000000000) - UInt64(AAddr)) then
  begin DenyMemory('memory span outside guest address space at 0x' + IntToHex(AAddr, 1) + ', size ' + IntToStr(ASize)); end;
end;

procedure TEmu64.SetPageRights(AAddr: UInt64; ASize: UInt64; ARights: TEmuPageRights);
var
  LKey, LLast: UInt64;
  P: Integer;
begin
  if ASize = 0 then Exit;
  if (UInt64(AAddr) >= UInt64($0000800000000000)) or (UInt64(ASize) > UInt64($0000800000000000) - UInt64(AAddr)) then
    FaultHard('invalid page rights range');
  LLast := (UInt64(AAddr) + ASize - 1) shr PageBits;
  for LKey := UInt64(AAddr) shr PageBits to LLast do
  begin
    if (LKey and $FF) = 0 then CheckDeadline;
    P := FindPage(LKey shl PageBits);
    if P < 0 then FaultHard('page rights range is not mapped');
    FRecs[P].Rights := ARights;
  end;
end;

procedure TEmu64.TrackVirtualRegion(AAddr, ASize: UInt64);
var N: Integer;
begin
  N := Length(FVirtualRegions);
  if N >= EmuMaxAllocationRequests then ResourceLimit('virtual region limit');
  SetLength(FVirtualRegions, N + 1);
  FVirtualRegions[N].First := AAddr;
  FVirtualRegions[N].Limit := UInt64(AAddr) + ((UInt64(ASize) + PageSize - 1) and not UInt64(PageSize - 1));
end;

function TEmu64.ProtectVirtualRegion(AAddr, ASize: UInt64; AProtection: Cardinal; AOld: UInt64): Cardinal;
var
  LFirst, LLimit, LKey: UInt64;
  LNewRights: TEmuPageRights;
  LPrevious: Cardinal;
  I, P: Integer;
  LOwned: Boolean;
begin
  if not EmuDecodeProtection(AProtection, LNewRights) then
    DenyResource('VirtualProtect: unsupported guest page protection');
  if (ASize = 0) or (UInt64(AAddr) >= UInt64($0000800000000000)) or
    (UInt64(ASize) > UInt64($0000800000000000) - UInt64(AAddr)) then
    DenyMemory('VirtualProtect: invalid guest range');
  if UInt64(ASize) > FLimits.MaxMemoryBytes then ResourceLimit('VirtualProtect: range exceeds memory budget');
  LFirst := UInt64(AAddr) and not UInt64(PageSize - 1);
  LLimit := (UInt64(AAddr) + UInt64(ASize) + PageSize - 1) and not UInt64(PageSize - 1);
  LOwned := (LFirst >= FImageBase) and (LLimit <= UInt64(FImageBase) + FSizeOfImage);
  if not LOwned then
    for I := 0 to High(FVirtualRegions) do
    begin
      if (I and $3F) = 0 then CheckDeadline;
      if (LFirst >= FVirtualRegions[I].First) and (LLimit <= FVirtualRegions[I].Limit) then
      begin LOwned := True; Break; end;
    end;
  if not LOwned then DenyMemory('VirtualProtect: range outside one guest image or VirtualAlloc region');
  LPrevious := 0;
  for LKey := LFirst shr PageBits to (LLimit shr PageBits) - 1 do
  begin
    if (LKey and $FF) = 0 then CheckDeadline;
    P := FindPage(LKey shl PageBits);
    if P < 0 then DenyMemory('VirtualProtect: unmapped guest page');
    if LKey = (LFirst shr PageBits) then LPrevious := EmuEncodeProtection(FRecs[P].Rights);
  end;
  if LPrevious = 0 then DenyResource('VirtualProtect: original rights have no supported protection value');
  CheckLocalWrites(AOld, 4, 0, 0);
  CheckDeadline;
  WriteN(AOld, 4, LPrevious);
  // All affected pages and the output have been checked. Commit only guest metadata.
  for LKey := LFirst shr PageBits to (LLimit shr PageBits) - 1 do
  begin
    P := FindPage(LKey shl PageBits);
    FRecs[P].Rights := LNewRights;
  end;
  RecordAudit(eakGuestDiagnostic, 'guest VirtualProtect: base 0x' + IntToHex(LFirst, 1) +
    ' size 0x' + IntToHex(LLimit - LFirst, 1) + ' old 0x' + IntToHex(LPrevious, 1) +
    ' new 0x' + IntToHex(AProtection, 1));
  Result := 1;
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
  RequireAccess(AAddr, epaRead);
  Result := FRecs[P].Data[Integer(AAddr and (PageSize - 1))];
end;

function TEmu64.ReadN(AAddr: UInt64; ASize: Integer): UInt64;
var
  P, I: Integer;
  O: Cardinal;
begin
  CheckSpan(AAddr, ASize);
  if FRoutine and (((AAddr >= $7FFC0000) and (AAddr < $7FFD0000)) or ((AAddr >= UInt64($7FF7F0000000)) and (AAddr < UInt64($7FF7F2000000)))) and (Length(FReadLog) < EmuMaxAuditEvents) then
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
    RequireAccess(AAddr, epaRead);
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
  CheckSpan(AAddr, ASize);
  AValue := 0;
  for I := ASize - 1 downto 0 do
    AValue := (AValue shl 8) or Read8(AAddr + UInt64(I));
end;

procedure TEmu64.Write8(AAddr: UInt64; AValue: Cardinal);
var
  P: Integer;
  O: Cardinal;
begin
  P := RequireAccess(AAddr, epaWrite);
  O := Cardinal(AAddr and (PageSize - 1));
  if Length(FRecs[P].Wb) = 0 then
  begin
    if BudgetedMemory + PageSize > FLimits.MaxMemoryBytes then begin FStop := esResourceLimit; FaultHard('write tracking exceeds memory budget'); end;
    Inc(FMapped, PageSize);
    SetLength(FRecs[P].Wb, PageSize);
    FillChar(FRecs[P].Wb[0], PageSize, 0);
  end;
  if FRecs[P].Track > 0 then RecordCapWrite(AAddr, FRecs[P].Data[O], Byte(AValue));
  FRecs[P].Data[O] := Byte(AValue);
  FRecs[P].Written := True;
  FRecs[P].Wb[O] := 1;
end;

procedure TEmu64.WriteN(AAddr: UInt64; ASize: Integer; AValue: UInt64);
var
  I: Integer;
begin
  CheckSpan(AAddr, ASize);
  RequireAccess(AAddr, epaWrite);
  if ASize > 1 then RequireAccess(AAddr + UInt64(ASize - 1), epaWrite);
  for I := 0 to ASize - 1 do
    Write8(AAddr + UInt64(I), Cardinal(AValue shr (8 * I)) and $FF);
end;

function TEmu64.Fetch8: Cardinal;
var
  P: Integer;
begin
  if UInt64(FRip) - UInt64(FStart) > 14 then FaultHard('instruction exceeds 15 bytes');
  P := RequireAccess(FRip, epaExecute);
  Result := FRecs[P].Data[Integer(FRip and (PageSize - 1))];
  Inc(FRip);
end;

function TEmu64.Fetch16: Cardinal;
var
  I: Integer;
begin
  CheckSpan(FRip, 2);
  Result := 0;
  for I := 0 to 1 do Result := Result or (Cardinal(Fetch8) shl (I * 8));
end;

function TEmu64.Fetch32: Cardinal;
var
  I: Integer;
begin
  CheckSpan(FRip, 4);
  Result := 0;
  for I := 0 to 3 do Result := Result or (Cardinal(Fetch8) shl (I * 8));
end;

function TEmu64.Fetch64: UInt64;
var
  I: Integer;
begin
  CheckSpan(FRip, 8);
  Result := 0;
  for I := 0 to 7 do Result := Result or (UInt64(Fetch8) shl (I * 8));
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
procedure TEmu64.DecodeModRM(AImm: Integer; ADispScale: Integer);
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
    LEa := LEa + UInt64(Int64(ShortInt(Byte(Fetch8))) * ADispScale)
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
        if N = 0 then Exit(A);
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
        if N = 0 then Exit(A);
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
        if N >= LBits then
        begin
          CF := LOut;
          if LOut then Result := LM else Result := 0;
        end
        else
        begin
          CF := ((A shr (N - 1)) and 1) <> 0;
          Result := A shr N;
          if LOut then Result := (Result or (LM shl (LBits - N))) and LM;
        end;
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
    if P >= 0 then RequireAccess(ATarget, epaExecute);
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

function TEmu64.ReadCString(AAddr: UInt64; AEnd: UInt64): string;
var
  I: Integer;
  C: Cardinal;
begin
  Result := '';
  for I := 0 to 255 do
  begin
    if (AEnd <> 0) and (UInt64(AAddr) + UInt64(I) >= AEnd) then FaultHard('unterminated import name');
    if not Mapped(AAddr + UInt64(I)) then
    begin
      if AEnd <> 0 then FaultHard('unmapped import name');
      Break;
    end;
    C := Read8(AAddr + UInt64(I));
    if C = 0 then Exit;
    Result := Result + Char(C);
  end;
  if AEnd <> 0 then FaultHard('unterminated or oversized import name');
end;

function TEmu64.ModuleHandle(const AName: string): UInt64;
var
  I: Integer;
  LName: string;
begin
  if AName = '' then DenyResource('module lookup: empty guest module name');
  LName := LowerCase(AName);
  for I := 0 to High(FModules) do
  begin
    if FModuleLookupWork >= EmuMaxModuleLookupWork then ResourceLimit('module lookup work limit');
    Inc(FModuleLookupWork);
    if (FModuleLookupWork and $FF) = 0 then CheckDeadline;
    if FModules[I] = LName then Exit(UInt64($10000000) + UInt64(I) * $10000);
  end;
  if Length(FModules) >= EmuMaxModules then ResourceLimit('guest module token limit');
  SetLength(FModules, Length(FModules) + 1);
  FModules[High(FModules)] := LName;
  Result := UInt64($10000000) + UInt64(High(FModules)) * $10000;
end;

function TEmu64.NewApi(const AModule, AName: string; AOrdinal: Integer): UInt64;
var
  I: Integer;
begin
  for I := 0 to High(FApis) do
  begin
    Inc(FApiLookupWork);
    if FApiLookupWork > EmuMaxApiLookupWork then ResourceLimit('API lookup work limit');
    if (FApiLookupWork and $FF) = 0 then CheckDeadline;
    if (FApis[I].Module = AModule) and (FApis[I].Name = AName) and (FApis[I].Ordinal = AOrdinal) then
      Exit(FakeApiBase + UInt64(I) * 16);
  end;
  if Length(FApis) >= EmuMaxApiSymbols then ResourceLimit('too many functions');
  SetLength(FApis, Length(FApis) + 1);
  FApis[High(FApis)].Module := AModule;
  FApis[High(FApis)].Name := AName;
  FApis[High(FApis)].Ordinal := AOrdinal;
  Result := FakeApiBase + UInt64(High(FApis)) * 16;
end;

function TEmu64.AllocHeap(ASize: UInt64): UInt64;
begin
  if (ASize > FLimits.MaxMemoryBytes) or (ASize > $70000000 - HeapBase - PageSize) then ResourceLimit('allocation too large');
  ASize := (ASize + PageSize - 1) and not UInt64(PageSize - 1);
  if ASize = 0 then ASize := PageSize;
  if FHeapNext + ASize + PageSize > UInt64($70000000) then ResourceLimit('out of memory');
  ChargeAllocation;
  Result := FHeapNext;
  MapPages(Result, ASize, False);
  SetLength(FAllocs, Length(FAllocs) + 1);
  FAllocs[High(FAllocs)].Base := Result;
  FAllocs[High(FAllocs)].Size := ASize;
  FHeapNext := FHeapNext + ASize + PageSize;
end;

function Min2(A, B: Integer): Integer;
begin
  if A < B then Result := A else Result := B;
end;

// the answer to a call into Windows (x64: arguments in rcx, rdx, r8, r9, the return address on top of the stack)
procedure TEmu64.CheckLocalSpan(AAddr: UInt64; ASize: Integer; AAccess: TEmuPageAccess);
var Page, Last: UInt64; P: Integer;
begin
  CheckSpan(AAddr, ASize);
  if AAddr = 0 then DenyMemory('invalid local API null buffer');
  Last := (UInt64(AAddr) + UInt64(ASize) - 1) shr PageBits;
  for Page := UInt64(AAddr) shr PageBits to Last do
  begin
    if (Page and $FF) = 0 then CheckDeadline;
    P := FindPage(Page shl PageBits);
    if (P < 0) or not (AAccess in FRecs[P].Rights) then DenyMemory('local API page policy denied ' + EmuAccessName(AAccess) + ' at 0x' + IntToHex(Page shl PageBits, 1));
  end;
end;

function TEmu64.ReadLocalRect(AAddr: UInt64): TEmuLocalRect;
var
  I: Integer;
begin
  CheckLocalSpan(AAddr, 16, epaRead);
  for I := 0 to 3 do Result[I] := Integer(Cardinal(ReadN(AAddr + UInt64(I * 4), 4)));
end;

procedure TEmu64.WriteLocalRect(AAddr: UInt64; const ARect: TEmuLocalRect);
var
  I, P1, P2, LPages: Integer;
begin
  CheckLocalSpan(AAddr, 16, epaWrite);
  P1 := RequireAccess(AAddr, epaWrite);
  P2 := RequireAccess(AAddr + 15, epaWrite);
  LPages := Ord(Length(FRecs[P1].Wb) = 0);
  if (P1 <> P2) and (Length(FRecs[P2].Wb) = 0) then Inc(LPages);
  if BudgetedMemory + UInt64(LPages) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('local API write tracking exceeds memory budget');
  for I := 0 to 3 do WriteN(AAddr + UInt64(I * 4), 4, Cardinal(ARect[I]));
end;

function TEmu64.ReadLocalFileTime(AAddr: UInt64): UInt64;
begin
  CheckLocalSpan(AAddr, 8, epaRead);
  Result := ReadN(AAddr, 8);
end;

function TEmu64.LocalRectApi(const AName: string; A1, A2, A3, A4: UInt64): Cardinal;
var
  A, B, D: TEmuLocalRect;
  X, Y, I: Integer;
  LWrite: Boolean;
begin
  for I := 0 to 3 do begin A[I] := 0; B[I] := 0; end;
  X := 0; Y := 0;
  if AName = 'SetRect' then
  begin
    CheckSpan(R[4], 48);
    A[0] := Integer(Cardinal(A2 and $FFFFFFFF)); A[1] := Integer(Cardinal(A3 and $FFFFFFFF)); A[2] := Integer(Cardinal(A4 and $FFFFFFFF));
    A[3] := Integer(Cardinal(ReadN(R[4] + 40, 4)));
  end
  else if AName = 'CopyRect' then A := ReadLocalRect(A2)
  else if (AName = 'IntersectRect') or (AName = 'UnionRect') or (AName = 'SubtractRect') then
  begin
    A := ReadLocalRect(A2); B := ReadLocalRect(A3);
  end
  else if AName <> 'SetRectEmpty' then
  begin
    A := ReadLocalRect(A1);
    if AName = 'EqualRect' then B := ReadLocalRect(A2)
    else if AName = 'PtInRect' then
    begin
      X := Integer(Cardinal(A2 and $FFFFFFFF)); Y := Integer(Cardinal(A2 shr 32));
    end
    else if (AName = 'OffsetRect') or (AName = 'InflateRect') then
    begin
      X := Integer(Cardinal(A2 and $FFFFFFFF)); Y := Integer(Cardinal(A3 and $FFFFFFFF));
    end;
  end;
  Result := EmuEvalRectApi(AName, A, B, X, Y, D, LWrite);
  if LWrite then WriteLocalRect(A1, D);
end;

procedure TEmu64.CheckLocalWrites(A1: UInt64; S1: Integer; A2: UInt64; S2: Integer);
var Pages: array[0..3] of Integer; N, Needed: Integer;
  procedure AddPage(P: Integer);
  var J: Integer;
  begin
    for J := 0 to N - 1 do if Pages[J] = P then Exit;
    Pages[N] := P; Inc(N);
    if Length(FRecs[P].Wb) = 0 then Inc(Needed);
  end;
  procedure AddSpan(A: UInt64; S: Integer);
  begin
    if S = 0 then Exit;
    CheckLocalSpan(A, S, epaWrite);
    AddPage(RequireAccess(A, epaWrite));
    AddPage(RequireAccess(A + UInt64(S - 1), epaWrite));
  end;
begin
  N := 0; Needed := 0;
  AddSpan(A1, S1); AddSpan(A2, S2);
  if BudgetedMemory + UInt64(Needed) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('local API write tracking exceeds memory budget');
end;

function TEmu64.LocalCharBufferApi(const AName: string; AAddr: UInt64; ACount: Cardinal): Cardinal;
var B: TEmuAsciiBuffer; I, W, N: Integer; V: Word; LUpper: Boolean;
begin
  Result := 0;
  if ACount = 0 then Exit;
  if ACount > EmuLocalStringLimit then ResourceLimit('local character buffer limit');
  N := Integer(ACount);
  if AName[Length(AName)] = 'W' then W := 2 else W := 1;
  LUpper := (AName = 'CharUpperBuffA') or (AName = 'CharUpperBuffW');
  CheckLocalSpan(AAddr, N * W, epaRead);
  CheckLocalWrites(AAddr, N * W, 0, 0);
  for I := 0 to N - 1 do
  begin
    V := Word(ReadN(AAddr + UInt64(I * W), W));
    if V > 127 then DenyResource('local character buffer: non-ASCII input outside model');
    B[I] := EmuAsciiCase(V, LUpper);
  end;
  for I := 0 to N - 1 do WriteN(AAddr + UInt64(I * W), W, B[I]);
  Result := ACount;
end;

function TEmu64.ReadLocalOrdinal(AAddr: UInt64; ACount: Integer; out ABuffer: TEmuAsciiBuffer): Integer;
var I, N: Integer; P: UInt64; V: Word;
begin
  Result := 0;
  if AAddr = 0 then DenyMemory('null local ordinal string');
  if ACount = 0 then Exit;
  if ACount = -1 then N := EmuLocalStringLimit else N := ACount;
  if (N < 0) or (N > EmuLocalStringLimit) then ResourceLimit('local ordinal string limit');
  if ACount >= 0 then CheckLocalSpan(AAddr, N * 2, epaRead);
  for I := 0 to N - 1 do
  begin
    if AAddr > High(UInt64) - UInt64(I * 2) then DenyMemory('local ordinal string address overflow');
    P := AAddr + UInt64(I * 2);
    CheckLocalSpan(P, 2, epaRead);
    V := Word(ReadN(P, 2));
    if (ACount = -1) and (V = 0) then Exit(I);
    if V > 127 then DenyResource('local ordinal string: non-ASCII input outside model');
    ABuffer[I] := V;
  end;
  if ACount = -1 then ResourceLimit('unterminated local ordinal string');
  Result := N;
end;

function TEmu64.LocalCompareOrdinal(A1, A2, A3, A4: UInt64): Cardinal;
var A, B: TEmuAsciiBuffer; N1, N2: Integer; LIgnore: Cardinal;
begin
  Result := 0;
  CheckLocalSpan(R[4], 44, epaRead);
  LIgnore := Cardinal(ReadN(R[4] + 40, 4));
  N1 := Integer(Cardinal(A2 and $FFFFFFFF)); N2 := Integer(Cardinal(A4 and $FFFFFFFF));
  if (N1 < -1) or (N2 < -1) or (LIgnore > 1) then
  begin
    FLastError := 87;
    Exit;
  end;
  N1 := ReadLocalOrdinal(A1, N1, A);
  N2 := ReadLocalOrdinal(A3, N2, B);
  Result := EmuCompareAscii(A, B, N1, N2, LIgnore = 1);
end;

function TEmu64.LocalCalendarApi(const AName: string; A1, A2, A3: UInt64): Cardinal;
var T, U: TEmuLocalTime; V, LEpoch: UInt64; I: Integer; D, H: Word; Ok: Boolean;
  procedure PutTicks(AAddr: UInt64);
  begin
    CheckLocalWrites(AAddr, 8, 0, 0);
    WriteN(AAddr, 8, V);
  end;
begin
  Result := 0;
  LEpoch := EmuRtlEpochBase(AName);
  if LEpoch <> 0 then
  begin
    if (AName = 'RtlSecondsSince1970ToTime') or (AName = 'RtlSecondsSince1980ToTime') then
    begin
      V := LEpoch + UInt64(A1 and $FFFFFFFF) * 10000000;
      PutTicks(A2);
    end
    else
    begin
      V := ReadLocalFileTime(A1);
      if V < LEpoch then Exit;
      V := (V - LEpoch) div 10000000;
      if V > High(Cardinal) then Exit;
      CheckLocalWrites(A2, 4, 0, 0);
      WriteN(A2, 4, Cardinal(V));
      Result := 1;
    end;
    Exit;
  end;
  Ok := False;
  if (AName = 'SystemTimeToFileTime') or (AName = 'RtlTimeFieldsToTime') then
  begin
    CheckLocalSpan(A1, 16, epaRead);
    for I := 0 to 7 do U[I] := Word(ReadN(A1 + UInt64(I * 2), 2));
    T := U;
    if AName = 'RtlTimeFieldsToTime' then
    begin
      T[2] := U[7];
      for I := 3 to 7 do T[I] := U[I - 1];
    end;
    Ok := EmuTimeToTicks(T, V);
    if Ok then PutTicks(A2);
  end
  else if AName = 'DosDateTimeToFileTime' then
  begin
    D := Word(A1 and $FFFF); H := Word(A2 and $FFFF);
    FillChar(T, SizeOf(T), 0);
    T[0] := 1980 + (D shr 9); T[1] := (D shr 5) and 15; T[3] := D and 31;
    T[4] := H shr 11; T[5] := (H shr 5) and 63; T[6] := (H and 31) * 2;
    Ok := EmuTimeToTicks(T, V);
    if Ok then PutTicks(A3);
  end
  else
  begin
    V := ReadLocalFileTime(A1);
    Ok := EmuTicksToTime(V, T);
    if AName = 'FileTimeToDosDateTime' then
    begin
      Ok := Ok and (T[0] >= 1980) and (T[0] <= 2107);
      if Ok then
      begin
        D := Word(((T[0] - 1980) shl 9) or (T[1] shl 5) or T[3]);
        H := Word((T[4] shl 11) or (T[5] shl 5) or (T[6] div 2));
        CheckLocalWrites(A2, 2, A3, 2);
        WriteN(A2, 2, D); WriteN(A3, 2, H);
      end;
    end
    else if Ok then
    begin
      U := T;
      if AName = 'RtlTimeToTimeFields' then
      begin
        for I := 2 to 6 do U[I] := T[I + 1];
        U[7] := T[2];
      end;
      CheckLocalWrites(A2, 16, 0, 0);
      for I := 0 to 7 do WriteN(A2 + UInt64(I * 2), 2, U[I]);
    end;
  end;
  if not Ok then
  begin
    if AName = 'RtlTimeToTimeFields' then
    begin
      FStop := esPolicyDenied;
      FNote := 'local RtlTimeToTimeFields: input outside supported calendar range';
      RecordAudit(eakTerminal, FNote);
      FaultHard(FNote);
    end;
    if not EmuIsRtlCalendar(AName) then FLastError := 87;
    Exit;
  end;
  if AName <> 'RtlTimeToTimeFields' then Result := 1;
end;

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

function TEmu64.BudgetedMemory: UInt64;
begin
  Result := FMapped; if FWindows <> nil then Result := Result + FWindows.BudgetedBytes;
end;

function TEmu64.WindowsRead(AAddress: UInt64): Cardinal;
begin
  Inc(FWindowsWork); if (FWindowsWork and $FFF) = 0 then CheckDeadline;
  Result := Read8(AAddress);
end;

procedure TEmu64.WindowsWrite(AAddress: UInt64; AValue: Cardinal);
begin
  Inc(FWindowsWork); if (FWindowsWork and $FFF) = 0 then CheckDeadline;
  Write8(AAddress, AValue);
end;

procedure TEmu64.WindowsCheck(AAddress: UInt64; ASize: Integer; AWrite: Boolean);
var First, Last, Page: UInt64; P, Needed: Integer; Access: TEmuPageAccess;
begin
  if ASize = 0 then Exit;
  CheckSpan(UInt64(AAddress), ASize);
  if AAddress = 0 then DenyMemory('virtual Windows null buffer');
  if AWrite then Access := epaWrite else Access := epaRead;
  CheckLocalSpan(UInt64(AAddress), ASize, Access);
  First := AAddress shr PageBits; Last := (AAddress + UInt64(ASize) - 1) shr PageBits; Needed := 0;
  for Page := First to Last do
  begin
    if (Page and $FF) = 0 then CheckDeadline;
    P := FindPage(Page shl PageBits);
    if AWrite and (Length(FRecs[P].Wb) = 0) then Inc(Needed);
  end;
  if BudgetedMemory + UInt64(Needed) * PageSize > FLimits.MaxMemoryBytes then ResourceLimit('virtual Windows write tracking limit');
  if AWrite and (Needed <> 0) then
    for Page := First to Last do
    begin
      P := FindPage(Page shl PageBits);
      if Length(FRecs[P].Wb) = 0 then begin SetLength(FRecs[P].Wb, PageSize); Inc(FMapped, PageSize); end;
    end;
  if FWindows <> nil then FWindows.SetMemoryBudget(UInt64(FLimits.MaxMemoryBytes) - FMapped);
end;

function TEmu64.WindowsAlloc(ASize: UInt64): UInt64;
begin
  Result := AllocHeap(ASize);
end;

function TEmu64.DispatchWindows(const AModule, AName: string; out AResult: UInt64; out AArgs: Integer): Boolean;
var A: TEmuWinArgs; I: Integer; B: UInt64;
begin
  AResult := 0; AArgs := EmuWindowsApiArgs(AModule, AName, True); Result := AArgs >= 0; if not Result then Exit;
  CheckDeadline;
  if (AName = 'CreateToolhelp32Snapshot') or (Pos('Process32', AName) = 1) or (Pos('Module32', AName) = 1) or
    (Pos('EnumProcesses', AName) <> 0) or (Pos('EnumProcessModules', AName) <> 0) or (Pos('GetModuleInformation', AName) <> 0) or
    (Pos('GetModuleBaseName', AName) <> 0) or (Pos('GetModuleFileNameEx', AName) <> 0) then PrepareLoaderData;
  if FWindows = nil then
  begin
    for I := 0 to High(FApis) do
      if (I = 0) or (FApis[I].Module <> FApis[I - 1].Module) then ModuleHandle(FApis[I].Module);
    FWindows := TEmuWindows.Create(True, WindowsRead, WindowsWrite, WindowsCheck, WindowsAlloc, ResourceLimit, UInt64(FLimits.MaxMemoryBytes) - FMapped, FSelf, FImageBase, FSizeOfImage);
  end;
  FWindows.SetMemoryBudget(UInt64(FLimits.MaxMemoryBytes) - FMapped);
  for I := FWindowsModules to High(FModules) do
  begin
    if (I and $3F) = 0 then CheckDeadline;
    if FModules[I] <> '<reserved>' then FWindows.AddModule(FModules[I], UInt64($10000000) + UInt64(I) * $10000, $10000);
  end;
  FWindowsModules := Length(FModules);
  if FLdrReady then
    for I := 0 to 4 do
    begin
      B := UInt64($7FF7F0000000) + UInt64(I) * $1000000;
      if Mapped(B) then FWindows.AddModule(LoaderModuleName(I), B, Cardinal(ReadN(B + $D0, 4)));
    end;
  FillChar(A, SizeOf(A), 0);
  if AArgs > 4 then CheckLocalSpan(R[4] + $28, (AArgs - 4) * 8, epaRead);
  if AArgs > 0 then A[0] := R[1]; if AArgs > 1 then A[1] := R[2]; if AArgs > 2 then A[2] := R[8]; if AArgs > 3 then A[3] := R[9];
  for I := 4 to AArgs - 1 do A[I] := ReadN(R[4] + $28 + UInt64(I - 4) * 8, 8);
  Result := FWindows.Dispatch(AModule, AName, A, FLastError, AResult);
  if Result then RecordAudit(eakGuestDiagnostic, 'virtual ' + EmuAuditSafe(FWindows.Operation) + ' => 0x' + IntToHex(AResult, 1));
end;

function TEmu64.HandleApi(AAddr: UInt64): Boolean;
var
  LIndex, LWindowsArgs: Integer;
  LName, LModule, LPolicyNote: string;
  LWide: string;
  LRet, A1, A2, A3, A4, LResult, LKey, LDst, LCopyOut, LWindowsResult: UInt64;
  I, LCopy, LN, LDstLen: Integer;
  LCharResult: Cardinal;
  LNewRights: TEmuPageRights;
begin
  Result := True;
  if ((AAddr - FakeApiBase) and 15) <> 0 then Exit(False);
  LIndex := Integer((AAddr - FakeApiBase) div 16);
  if (LIndex < 0) or (LIndex > High(FApis)) then Exit(False);
  LName := FApis[LIndex].Name;
  LModule := FApis[LIndex].Module;
  RecordAudit(eakApiDispatch, 'api ' + LModule + '!' + LName + ' at 0x' + IntToHex(AAddr, 1));
  FStop := EmuImportPolicyStop(LModule, LName, FApis[LIndex].Ordinal, True, FRoutine, LPolicyNote);
  if FStop <> esNone then
  begin
    FNote := LPolicyNote;
    // NativeLens change (from the basic interpreter): a call of the program itself, from code that the loader wrote, after the loader jumped into written code with the stack not
    // balanced: the program has started, so the memory is the unpacked program
    if (FStop = esUnknownApi) and (FEarly <> 0) and Mapped(R[4]) then
    begin
      LRet := ReadN(R[4], 8);
      if (LRet > 0) and (FindPage(LRet - 1) >= 0) and (Length(FRecs[FindPage(LRet - 1)].Wb) <> 0) and (FRecs[FindPage(LRet - 1)].Wb[Integer((LRet - 1) and (PageSize - 1))] <> 0) then
      begin
        FStop := esTailJump;
        FTail := FEarly;
        FNote := FNote + ' (the program started; the end of the loader is not exact)';
        RecordAudit(eakTerminal, 'program started: ' + FNote);
        Exit(True);
      end;
    end;
    if (FStop = esUnknownApi) and EmuIsCoreModule(LModule) then
    begin
      LModule := LowerCase(LModule) + '!' + LName;
      if FApis[LIndex].Ordinal >= 0 then LModule := LModule + '#' + IntToStr(FApis[LIndex].Ordinal);
      if FApiCalls.ContainsKey(LModule) then FApiCalls[LModule] := FApiCalls[LModule] + 1 else FApiCalls.Add(LModule, 1);
    end;
    RecordAudit(eakTerminal, FNote);
    Exit(True);
  end;
  LRet := ReadN(R[4], 8);
  A1 := R[1];
  A2 := R[2];
  A3 := R[8];
  A4 := R[9];
  LResult := 1;
  RecordAudit(eakApiArguments, 'call from 0x' + IntToHex(LRet, 1) + ' (rcx 0x' + IntToHex(A1, 1) + ', rdx 0x' + IntToHex(A2, 1) + ', r8 0x' + IntToHex(A3, 1) + ', r9 0x' + IntToHex(A4, 1) + ')');
  if ((LName = 'GetModuleFileNameA') or (LName = 'GetModuleFileNameW')) and (A1 <> 0) and (A1 <> FImageBase) and
    (EmuModuleTokenIndex(A1, Length(FModules)) < 0) and ((LoaderModuleIndex(A1) < 0) or not FLdrReady or not Mapped(A1)) then DenyResource(LName + ': unsupported guest module token');
  if (LName = 'GetFileType') and ((A1 < 7) or (A1 > 9)) and ((FWindows = nil) or not FWindows.IsFileHandle(A1)) then DenyResource('GetFileType: invalid guest stream token');
  if DispatchWindows(LModule, LName, LWindowsResult, LWindowsArgs) then LResult := LWindowsResult
  else if LName = 'VirtualAlloc' then
  begin
    if (A2 = 0) or (A2 > FLimits.MaxMemoryBytes) then ResourceLimit('invalid allocation size');
    // NativeLens change: at no fixed address a commit alone or a reserve alone (and the top-down flag) is answered like the combined call
    if not ((Cardinal(A3 and $FFFFFFFF) = $3000) or (((A3 and $1000) <> 0) and ((A3 and not UInt64($103000)) = 0))) or not EmuDecodeProtection(Cardinal(A4 and $FFFFFFFF), LNewRights) then
      DenyResource('VirtualAlloc: only combined reserve/commit and supported guest page protections');
    if (A1 <> 0) and (A1 < $70000000) then
    begin
      if (A1 < $10000) or ((A1 and $FFF) <> 0) or (A2 > UInt64($70000000) - A1) then
      begin DenyMemory('invalid fixed allocation range'); end;
      ChargeAllocation;
      MapPages(A1, A2, False);
      LResult := A1;
    end
    // NativeLens change (as in the basic interpreter): an address above the memory of the made-up machine is not kept; the block comes from the heap of the machine
    else LResult := AllocHeap(A2);
    SetPageRights(LResult, A2, LNewRights);
    TrackVirtualRegion(LResult, A2);
    RecordAudit(eakGuestDiagnostic, 'guest VirtualAlloc: protection 0x' + IntToHex(Cardinal(A4 and $FFFFFFFF), 1));
  end
  else if LName = 'VirtualProtect' then
    LResult := ProtectVirtualRegion(A1, A2, Cardinal(A3 and $FFFFFFFF), A4)
  else if (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExW') or (LName = 'GetModuleHandleW') then
  begin
    // the name is UTF-16
    LWide := '';
    if (A1 <> 0) and Mapped(A1) then
      for LCopy := 0 to 259 do
      begin
        LN := Integer(ReadN(A1 + UInt64(LCopy) * 2, 2));
        if LN = 0 then Break;
        LWide := LWide + Char(LN);
      end;
    if (A1 = 0) and (LName = 'GetModuleHandleW') then LResult := FImageBase
    else if LWide = '' then begin FLastError := 87; LResult := 0; end else LResult := ModuleHandle(LWide);
  end
  else if (LName = 'LoadLibraryA') or (LName = 'LoadLibraryExA') then LResult := ModuleHandle(ReadCString(A1))
  else if LName = 'GetModuleHandleA' then
  begin
    if A1 = 0 then LResult := FImageBase else LResult := ModuleHandle(ReadCString(A1));
  end
  else if LName = 'GetProcAddress' then
  begin
    LIndex := EmuModuleTokenIndex(A1, Length(FModules));
    if LIndex >= 0 then LModule := FModules[LIndex]
    else
    begin
      LIndex := LoaderModuleIndex(A1);
      if (LIndex < 0) or not FLdrReady or not Mapped(A1) then DenyResource('GetProcAddress: invalid guest module token');
      LModule := LoaderModuleName(LIndex);
    end;
    if A2 < $10000 then LResult := NewApi(LModule, '', Integer(A2)) else LResult := NewApi(LModule, ReadCString(A2), -1);
  end
  else if (LName = 'ExitProcess') or (LName = 'TerminateProcess') or (LName = 'ExitThread') then
  begin
    FStop := esExit;
    Exit(True);
  end
  else if (LName = 'GetTickCount') or (LName = 'GetTickCount64') then begin Inc(FTick, 15); LResult := FTick; end
  else if LName = 'GetCurrentProcess' then LResult := UInt64(-1)
  else if (LName = 'GetCurrentProcessId') or (LName = 'GetCurrentThreadId') then LResult := 1000
  else if LName = 'GetProcessHeap' then LResult := HeapBase - $1000
  else if LName = 'MulDiv' then LResult := EmuMulDiv32(Cardinal(A1 and $FFFFFFFF), Cardinal(A2 and $FFFFFFFF), Cardinal(A3 and $FFFFFFFF))
  else if LName = 'CompareFileTime' then LResult := EmuCompareFileTime(ReadLocalFileTime(A1), ReadLocalFileTime(A2))
  else if EmuIsCharApi(LName) then
  begin
    if not EmuEvalCharApi(LName, Cardinal(A1 and $FFFFFFFF), LCharResult) then
      DenyResource('local character API: non-ASCII input outside model');
    LResult := LCharResult;
  end
  else if EmuIsCharBufferApi(LName) then LResult := LocalCharBufferApi(LName, A1, Cardinal(A2 and $FFFFFFFF))
  else if LName = 'CompareStringOrdinal' then LResult := LocalCompareOrdinal(A1, A2, A3, A4)
  else if EmuCalendarApiArgs(LName) > 0 then LResult := LocalCalendarApi(LName, A1, A2, A3)
  else if EmuRectApiArgs(LName) > 0 then LResult := LocalRectApi(LName, A1, A2, A3, A4)
  else if LName = 'GetLastError' then LResult := FLastError
  else if LName = 'SetLastError' then begin FLastError := Cardinal(A1); LResult := 0; end
  else if LName = 'FlushInstructionCache' then
  begin
    if A1 <> High(UInt64) then DenyResource('FlushInstructionCache: invalid guest process token');
    LResult := 1;
  end
  else if LName = 'Sleep' then LResult := 1
  else if (LName = 'FlsAlloc') or (LName = 'TlsAlloc') then
  begin
    // NativeLens change: the callback of FlsAlloc is accepted and never called (the machine does not end threads or the process in the guest)
    if Length(FSlots) >= EmuMaxLocalSlots then ResourceLimit('guest TLS/FLS slot limit');
    SetLength(FSlots, Length(FSlots) + 1);
    FSlots[High(FSlots)].Active := True;
    FSlots[High(FSlots)].IsFls := LName = 'FlsAlloc';
    LResult := UInt64(Length(FSlots));
  end
  else if (LName = 'FlsGetValue') or (LName = 'FlsGetValue2') or (LName = 'TlsGetValue') then
  begin
    I := RequireLocalSlot(A1, LName <> 'TlsGetValue', LName);
    LResult := FSlots[I].Value;
  end
  else if (LName = 'FlsSetValue') or (LName = 'TlsSetValue') then
  begin
    I := RequireLocalSlot(A1, LName = 'FlsSetValue', LName);
    FSlots[I].Value := A2;
    LResult := 1;
  end
  else if (LName = 'FlsFree') or (LName = 'TlsFree') then
  begin
    I := RequireLocalSlot(A1, LName = 'FlsFree', LName);
    FSlots[I].Value := 0;
    FSlots[I].Active := False;
    LResult := 1;
  end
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
        for LCopy := 0 to Min2(LN, LDstLen) - 1 do
        begin
          CheckApiWork(LCopy);
          Write8(LDst + UInt64(LCopy), Cardinal(ReadN(A3 + UInt64(LCopy) * 2, 2) and $FF));
        end;
    end
    else
    begin
      if LN < 0 then begin LN := 0; while (LN < 100000) and Mapped(A3 + UInt64(LN)) and (ReadN(A3 + UInt64(LN), 1) <> 0) do Inc(LN); Inc(LN); end;
      LResult := LN;
      if (LDstLen > 0) and (LDst <> 0) and Mapped(LDst) then
        for LCopy := 0 to Min2(LN, LDstLen) - 1 do
        begin
          CheckApiWork(LCopy);
          WriteN(LDst + UInt64(LCopy) * 2, 2, ReadN(A3 + UInt64(LCopy), 1));
        end;
    end;
  end
  else if LName = 'GetStdHandle' then
  begin
    if (A1 and $FFFFFFFF) < $FFFFFFF4 then DenyResource('GetStdHandle: invalid standard stream selector');
    if (A1 and $FFFFFFFF) > $FFFFFFF6 then DenyResource('GetStdHandle: invalid standard stream selector');
    LResult := 3 + (A1 and 7);
  end
  else if LName = 'GetFileType' then
  begin
    if (A1 < 7) or (A1 > 9) then DenyResource('GetFileType: invalid guest stream token');
    LResult := 2;
  end
  else if LName = 'IsDebuggerPresent' then
  begin
    LResult := Read8(PebBase + 2);
    RecordAudit(eakGuestDiagnostic, 'debug query: synthetic guest PEB');
  end
  else if LName = 'CheckRemoteDebuggerPresent' then
  begin
    LResult := 0;
    if A1 <> High(UInt64) then FLastError := 6
    else if (A2 = 0) or (A2 > High(UInt64) - 3) or not Mapped(A2) or not Mapped(A2 + 3) then FLastError := 87
    else
    begin
      WriteN(A2, 4, Read8(PebBase + 2));
      LResult := 1;
    end;
    RecordAudit(eakGuestDiagnostic, 'debug query: synthetic guest only');
  end
  else if LName = 'IsProcessorFeaturePresent' then LResult := 0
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
  else if (LName = 'GetEnvironmentVariableA') or (LName = 'GetEnvironmentVariableW') then
  begin
    FLastError := 203;
    LResult := 0;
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
  else if (LName = 'HeapAlloc') or (LName = 'RtlAllocateHeap') then
  begin
    if A1 <> HeapBase - $1000 then DenyResource(LName + ': invalid guest heap token');
    LResult := AllocHeap(A3);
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
      begin
        CheckApiWork(LCopy);
        Write8(A1 + UInt64(LCopy), Cardinal(ReadN(A2 + UInt64(LCopy), 1)));
      end;
  end
  else if (LName = 'RtlZeroMemory') or (LName = 'RtlSecureZeroMemory') then
  begin
    if (A2 <= $1000000) and Mapped(A1) then
      for LCopy := 0 to Integer(A2) - 1 do
      begin
        CheckApiWork(LCopy);
        Write8(A1 + UInt64(LCopy), 0);
      end;
  end
  else if (LName = 'RtlFillMemory') or (LName = 'memset') then
  begin
    if LName = 'memset' then begin LResult := A1; LKey := A3; A3 := A2; A2 := LKey; end;
    if (A2 <= $1000000) and Mapped(A1) then
      for LCopy := 0 to Integer(A2) - 1 do
      begin
        CheckApiWork(LCopy);
        Write8(A1 + UInt64(LCopy), Cardinal(A3 and $FF));
      end;
  end
  else if (LName = 'GlobalAlloc') or (LName = 'LocalAlloc') then LResult := AllocHeap(A2)
  else if (LName = 'GlobalFree') or (LName = 'LocalFree') then LResult := 0
  else if (LName = 'HeapFree') or (LName = 'VirtualFree') then LResult := 1
  else if (LName = 'GetModuleFileNameA') or (LName = 'GetModuleFileNameW') then
  begin
    if (A1 <> 0) and (A1 <> FImageBase) then DenyResource(LName + ': unsupported guest module token');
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
  else if FRoutine and ((LName = 'malloc') or (LName = '_malloc_base')) then LResult := AllocHeap(A1)
  else if FRoutine and (LName = 'calloc') then
  begin
    if (A1 <> 0) and (A2 > UInt64(FLimits.MaxMemoryBytes) div A1) then ResourceLimit('calloc exceeds memory budget');
    LResult := AllocHeap(A1 * A2);
  end
  else if (LName = 'GetSystemInfo') or (LName = 'GetNativeSystemInfo') then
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
  else
  begin
    FNote := 'unsupported call of ' + EmuAuditSafe(LModule + '!' + LName) + ' from 0x' + IntToHex(LRet, 1);
    if FApis[LIndex].Ordinal >= 0 then FNote := FNote + '#' + IntToStr(FApis[LIndex].Ordinal);
    LModule := LowerCase(LModule) + '!' + LName;
    if FApiCalls.ContainsKey(LModule) then FApiCalls[LModule] := FApiCalls[LModule] + 1 else FApiCalls.Add(LModule, 1);
    RecordAudit(eakTerminal, FNote);
    FStop := esUnknownApi;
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
    if (PE > Cardinal(Length(B) - 24)) then Exit;
    if LE32(B, Integer(PE)) <> $4550 then Exit;
    LNum := LE16(B, Integer(PE + 6));
    LOpt := PE + 24;
    if (LNum < 1) or (LNum > 96) or (LE16(B, Integer(PE + 20)) < $F0) or
       (UInt64(LOpt) + LE16(B, Integer(PE + 20)) + UInt64(LNum) * 40 > UInt64(Length(B))) then Exit;
    LSecs := LOpt + LE16(B, Integer(PE + 20));
    if LE16(B, Integer(LOpt)) <> $20B then Exit;
    ASize := LE32(B, Integer(LOpt + 56));
    // the mapped image: headers and sections at their virtual addresses (data only; the code is never run, but programs read it to look for byte patterns)
    if (ASize < $1000) or (ASize > 15 * 1024 * 1024) then Exit;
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
    if (LNameAt < 0) or (LOrdAt < 0) or (LFnAt < 0) or (LCountN = 0) or (LCountN > 20000) then Exit;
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
  if FLdrReady then Exit;
  FLdrReady := True; FLdrWanted := False; SetupLoaderData;
end;

procedure TEmu64.SetupLoaderData;
const
  LdrBase = UInt64($7FFC0000);
  EntryAt = $1000;
  EntrySize = $200;
  Names: array[0..4] of string = ('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'advapi32.dll', 'psapi.dll');
  NtNames = 'NtAllocateVirtualMemory,NtFreeVirtualMemory,NtProtectVirtualMemory,NtQueryInformationProcess,NtSetInformationThread,NtClose,NtCreateFile,NtReadFile,NtWriteFile,' +
    'NtDelayExecution,NtQuerySystemInformation,NtTerminateProcess,NtCreateThreadEx,NtOpenProcess,NtReadVirtualMemory,NtWriteVirtualMemory,NtUnmapViewOfSection,' +
    'LdrLoadDll,LdrGetProcedureAddress,LdrGetDllHandle,RtlAllocateHeap,RtlFreeHeap,RtlReAllocateHeap,RtlGetVersion,RtlInitUnicodeString,RtlMoveMemory,RtlZeroMemory,RtlExitUserProcess,' +
    'RtlCreateHeap,RtlDestroyHeap,RtlAddFunctionTable,RtlLookupFunctionEntry,RtlUnwind,RtlCaptureContext,RtlRestoreContext,RtlCompareMemory,RtlRandomEx,RtlGetCurrentPeb,' +
    'RtlAllocateAndInitializeSid,RtlDosPathNameToNtPathName_U,RtlFillMemory,memcpy,memset,memmove,strlen,wcslen,strcmp,_stricmp,_wcsicmp,toupper,tolower,' +
    'RtlDecompressBuffer,RtlDecompressBufferEx,RtlCompressBuffer,RtlGetCompressionWorkSpaceSize,NtCreateSection,NtMapViewOfSection,NtWaitForSingleObject,NtQueryVirtualMemory,NtGetContextThread,NtSetContextThread,NtResumeThread,NtSuspendThread,' +
      'NtFlushInstructionCache,NtOpenFile,NtQueryInformationFile,NtQueryInformationThread,NtDeviceIoControlFile,NtOpenSection,NtCreateEvent,NtSetEvent,NtYieldExecution,NtOpenKey,NtQueryValueKey,NtSetValueKey,NtEnumerateKey,NtCreateKey,' +
      'NtQueryObject,NtDuplicateObject,NtOpenThread,NtTerminateThread,NtCreateUserProcess,NtLockVirtualMemory,NtWriteFile,NtSetInformationProcess,NtSetInformationFile,NtRaiseHardError,NtContinue,NtRaiseException,RtlInitAnsiString,' +
      'RtlAnsiStringToUnicodeString,RtlUnicodeStringToAnsiString,RtlFreeUnicodeString,RtlFreeAnsiString,RtlEqualUnicodeString,RtlUpcaseUnicodeString,RtlAddVectoredExceptionHandler,RtlRemoveVectoredExceptionHandler,RtlAcquirePebLock,' +
      'RtlReleasePebLock,RtlSizeHeap,RtlGetLastWin32Error,RtlSetLastWin32Error,RtlNtStatusToDosError,RtlImageNtHeader,RtlImageDirectoryEntryToData,RtlEnterCriticalSection,RtlLeaveCriticalSection,RtlInitializeCriticalSection,' +
      'RtlDeleteCriticalSection,RtlTryEnterCriticalSection,RtlAdjustPrivilege,RtlQueryEnvironmentVariable_U,RtlGetNtVersionNumbers,RtlIsProcessorFeaturePresent,RtlUnicodeToMultiByteN,RtlMultiByteToUnicodeN,RtlTimeToTimeFields,LdrUnloadDll,' +
      'LdrFindResource_U,LdrAccessResource,LdrGetProcedureAddressEx,LdrQueryProcessModuleInformation,LdrLoadDll,DbgBreakPoint,DbgUiRemoteBreakin,KiUserExceptionDispatcher,NtdllDefWindowProc_A,sprintf,sscanf,strcpy,strncpy,strcat,strchr,strrchr,' +
      'strstr,strncmp,wcscpy,wcscat,wcsncpy,wcsstr,wcschr,wcsrchr,_wcsnicmp,_strnicmp,_snprintf,_snwprintf,_vsnprintf,swprintf,atoi,atol,abs,qsort,bsearch,memcmp,memchr,isdigit,isalpha,isspace,towlower,towupper,_itoa,_ltoa,_ultoa,wcslen,' +
      '_alloca_probe,__chkstk';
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
    'WriteProcessMemory,lstrcatA,lstrcmpA,lstrcmpiA,lstrcpyA,lstrlenA,lstrlenW,Wow64DisableWow64FsRedirection,K32EnumProcesses,K32GetModuleFileNameExA,CheckRemoteDebuggerPresent,MulDiv';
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
  LImageBases: array[0..5] of UInt64;
  LSizes: array[0..5] of UInt64;
  LNames: array[0..5] of string;

  procedure PutW(AAddr: UInt64; const AText: string);
  var N: Integer;
  begin
    for N := 1 to Length(AText) do WriteN(AAddr + UInt64(N - 1) * 2, 2, Ord(AText[N]));
    WriteN(AAddr + UInt64(Length(AText)) * 2, 2, 0);
  end;
begin
  MapPages(LdrBase, $10000, False);
  // module 0 is the program, then the made-up ntdll, kernel32, kernelbase
  LNames[0] := 'app.exe';
  LImageBases[0] := FImageBase;
  LSizes[0] := FSizeOfImage;
  KuserBase := UInt64($7FFE0000);
  if not Mapped(KuserBase) then MapPages(KuserBase, $1000, False);
  for I := 0 to High(Names) do
  begin
    CheckDeadline;
    LNames[I + 1] := Names[I];
    LBase := UInt64($7FF7F0000000) + UInt64(I) * UInt64($1000000);
    LImageBases[I + 1] := LBase;
    LDll := Emu64ModuleDir;
    LTable := TStringList.Create;
    LSorted := TStringList.Create;
    try
      LImg := nil;
      LRealSize := 0;
      LReal := (LDll <> '') and ExportTableOf(IncludeTrailingPathDelimiter(LDll) + Names[I], LTable, LRealSize, LImg);
      CheckDeadline;
      if LReal then RecordAudit(eakSetup, 'module list: ' + Names[I] + ' (explicit offline reference)')
      else RecordAudit(eakSetup, 'module list: ' + Names[I] + ' (built-in exports)');
      if not LReal then
      begin
        LImg := nil;
        if I = 0 then LText := NtNames else if I = 1 then LText := K32Names else LText := '';
        if I = 2 then LText := 'GetProcAddress,LoadLibraryA,LoadLibraryW,LoadLibraryExA,LoadLibraryExW,VirtualAlloc,VirtualProtect,VirtualFree,CreateFileW,GetModuleHandleW,GetProcAddressForCaller,Sleep';
        if EmuWindowsExports(Names[I]) <> '' then begin if LText <> '' then LText := LText + ','; LText := LText + EmuWindowsExports(Names[I]); end;
        LTable.Sorted := True; LTable.Duplicates := dupIgnore;
        LSorted.CommaText := LText;
        for K := 0 to LSorted.Count - 1 do LTable.Add(LSorted[K]);
        LTable.Sorted := False;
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
        begin
          if (K and $FFF) = 0 then CheckDeadline;
          if LImg[K] <> 0 then Write8(LBase + UInt64(K), LImg[K]);
        end;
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
        if (J and $3F) = 0 then CheckDeadline;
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
  for I := 0 to High(LNames) do
  begin
    LEntry := LdrBase + EntryAt + UInt64(I) * EntrySize;
    for K := 0 to 2 do
    begin
      LAddr := LEntry + UInt64(K) * $10;
      if I < High(LNames) then WriteN(LAddr, 8, LAddr + EntrySize) else WriteN(LAddr, 8, LdrBase + $10 + UInt64(K) * $10);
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
    WriteN(LHead + 8, 8, LdrBase + EntryAt + UInt64(High(LNames)) * EntrySize + UInt64(K) * $10);
  end;
  WriteN(PebBase + $18, 8, LdrBase);
end;

procedure TEmu64.SetupImports;
type
  TImportPatch = record
    Address, Value: UInt64;
  end;
var
  LDir, LDirSize, LDesc, LNameRva, LThunk, LOrig, LHint: UInt64;
  LModule, LFunc: string;
  LFake: UInt64;
  LGuard, LTotalSlots, LSeenSlots, LStartSlots, LStartApis, I: Integer;
  LPatches: TArray<TImportPatch>;
  LSlot: UInt64;
  LDescriptorEnd: UInt64;
  LDirectoryAlias, LInvalidThunk: Boolean;
  LOrd: Cardinal;
  LPe: UInt64;
begin
  LPe := ReadN(FImageBase + $3C, 4);
  if ReadN(FImageBase + LPe + $84, 4) < 2 then Exit;
  LDir := ReadN(FImageBase + LPe + $90, 4);
  LDirSize := ReadN(FImageBase + LPe + $94, 4);
  if (LDir = 0) and (LDirSize = 0) then Exit;
  if (LDirSize < 20) or (LDir + LDirSize > FSizeOfImage) then FaultHard('invalid import directory');
  LDesc := FImageBase + LDir;
  LGuard := 0;
  LTotalSlots := 0;
  LSeenSlots := 0;
  SetLength(LPatches, EmuMaxImportSlots);
  while (LGuard < 256) and (UInt64(LGuard + 1) * 20 <= LDirSize) do
  begin
    CheckDeadline;
    if not Mapped(LDesc) then FaultHard('unmapped import descriptor');
    LNameRva := ReadN(LDesc + 12, 4);
    if LNameRva = 0 then
    begin
      if (ReadN(LDesc, 4) <> 0) or (ReadN(LDesc + 4, 4) <> 0) or
         (ReadN(LDesc + 8, 4) <> 0) or (ReadN(LDesc + 16, 4) <> 0) then FaultHard('invalid import descriptor terminator');
      // Validate the actual consumed descriptors, including the terminator, not
      // unrelated data covered by the directory's declared size. No write yet.
      LDescriptorEnd := UInt64(LDir) + UInt64(LGuard + 1) * 20;
      LDirectoryAlias := False;
      for I := 0 to LTotalSlots - 1 do
      begin
        if (I and $3F) = 0 then CheckDeadline;
        LSlot := LPatches[I].Address - FImageBase;
        if (UInt64(LSlot) < LDescriptorEnd) and (UInt64(LSlot) + 8 > LDir) then
          FaultHard('import slot overlaps descriptor table');
        if (UInt64(LSlot) < UInt64(LDir) + LDirSize) and (UInt64(LSlot) + 8 > LDir) then
          LDirectoryAlias := True;
        CheckLocalSpan(LPatches[I].Address, 8, epaWrite);
      end;
      if LDirectoryAlias then RecordAudit(eakSetup, 'IAT inside declared import directory, outside consumed descriptors');
      for I := 0 to LTotalSlots - 1 do
      begin
        if (I and $3F) = 0 then CheckDeadline;
        WriteN(LPatches[I].Address, 8, LPatches[I].Value);
      end;
      Exit;
    end;
    if LNameRva >= FSizeOfImage then FaultHard('invalid import module RVA');
    LModule := LowerCase(ReadCString(FImageBase + LNameRva, UInt64(FImageBase) + FSizeOfImage));
    LThunk := ReadN(LDesc + 16, 4);
    LOrig := ReadN(LDesc, 4);
    if LOrig = 0 then LOrig := LThunk;
    LStartSlots := LTotalSlots;
    LStartApis := Length(FApis);
    LInvalidThunk := (LThunk < FHeaders) or (LOrig < FHeaders);
    if LModule = '' then FaultHard('empty import module name');
    LOrd := 0;
    while (LOrd < 4096) and not LInvalidThunk do
    begin
      if (LOrig + UInt64(LOrd + 1) * 8 > FSizeOfImage) or
         (LThunk + UInt64(LOrd + 1) * 8 > FSizeOfImage) then
      begin
        LInvalidThunk := True;
        Break;
      end;
      LHint := ReadN(FImageBase + LOrig + UInt64(LOrd) * 8, 8);
      if LHint = 0 then Break;
      Inc(LSeenSlots);
      if LSeenSlots > EmuMaxImportSlots then begin FStop := esResourceLimit; FaultHard('import slot limit'); end;
      Inc(LTotalSlots);
      if (LSeenSlots and $3F) = 0 then CheckDeadline;
      if (LHint and UInt64($8000000000000000)) <> 0 then
        LFake := NewApi(LModule, '', Integer(LHint and $FFFF))
      else
      begin
        if (LHint >= FSizeOfImage) or (LHint + 2 >= FSizeOfImage) then FaultHard('invalid import name RVA');
        LFunc := ReadCString(FImageBase + LHint + 2, UInt64(FImageBase) + FSizeOfImage);
        if LFunc = '' then FaultHard('empty import function name');
        LFake := NewApi(LModule, LFunc, -1);
      end;
      LSlot := LThunk + UInt64(LOrd) * 8;

      LPatches[LTotalSlots - 1].Address := FImageBase + LSlot;
      LPatches[LTotalSlots - 1].Value := LFake;
      Inc(LOrd);
    end;
    if LOrd = 4096 then begin FStop := esResourceLimit; FaultHard('import thunk limit or missing terminator'); end;
    if LInvalidThunk then
    begin
      LTotalSlots := LStartSlots;
      SetLength(FApis, LStartApis);
      FImportsIncomplete := True;
      RecordAudit(eakSetup, 'invalid import thunk RVA: descriptor ' + IntToStr(LGuard) +
        ' skipped; no IAT patch for this descriptor');
    end;
    Inc(LDesc, 20);
    Inc(LGuard);
  end;
  if LGuard = 256 then FStop := esResourceLimit;
  FaultHard('import descriptor limit or missing terminator');
end;

function TEmu64.Load(const AFile: TBytes): Boolean;
var
  PE, Opt, NSec, I, SecAt: Integer;
  LHeaders: Cardinal;
  LCount, LK: Int64;
  VA, RawSize, RawAt, LEntry, LCopy: Cardinal;
  LRawWarning: string;
  LAddr: UInt64;
  P: Integer;
begin
  Result := False;
  FSelf := AFile;
  FDeadline := GetTickCount64 + EmuSetupMilliseconds;
  if (Length(AFile) < $200) or (LE16(AFile, 0) <> $5A4D) then Exit;
  PE := Integer(LE32(AFile, $3C));
  if (PE < 0) or (PE > Length(AFile) - 24) or (LE32(AFile, PE) <> $4550) then Exit;
  if LE16(AFile, PE + 4) <> $8664 then
  begin
    FNote := 'not a 64 bit program';
    Exit;
  end;
  NSec := Integer(LE16(AFile, PE + 6));
  Opt := PE + 24;
  if (LE16(AFile, PE + 20) < $F0) or (Opt > Length(AFile) - Integer(LE16(AFile, PE + 20))) then Exit;
  if LE16(AFile, Opt) <> $20B then Exit;
  FImageBase := LE64(AFile, Opt + 24);
  FSizeOfImage := LE32(AFile, Opt + 56);
  LHeaders := LE32(AFile, Opt + 60);
  FHeaders := LHeaders;
  LEntry := LE32(AFile, Opt + 16);
  if FSizeOfImage > FLimits.MaxImageBytes then
  begin
    FNote := 'the image is ' + IntToStr(FSizeOfImage div (1024 * 1024)) + ' MB, more than the limit of ' + IntToStr(FLimits.MaxImageBytes div (1024 * 1024)) + ' MB (maxImageMb in the section emulation of settings.json)';
    Exit;
  end;
  if (FSizeOfImage < $1000) or ((FSizeOfImage and $FFF) <> 0) or (LEntry >= FSizeOfImage) or (FImageBase < UInt64($10000)) or ((FImageBase and $FFF) <> 0) or (FImageBase >= UInt64($0000800000000000)) or (FSizeOfImage > UInt64($0000800000000000) - FImageBase) then
  begin
    FNote := 'the size or the base of the image is not plausible';
    Exit;
  end;
  if ((FImageBase < StackTop + $1000) and (FImageBase + FSizeOfImage > StackTop - StackSize)) or
     ((FImageBase < UInt64($7FFF0000)) and (FImageBase + FSizeOfImage > UInt64($7FFC0000))) or
     ((FImageBase < FakeApiLimit) and (FImageBase + FSizeOfImage > FakeApiBase)) or
     ((FImageBase < UInt64($7FF7F3000000)) and (FImageBase + FSizeOfImage > UInt64($7FF7F0000000))) then
  begin
    FNote := 'image overlaps reserved emulator memory';
    Exit;
  end;
  MapPages(FImageBase, FSizeOfImage, True);
  // Header and section spans were validated before creating the interpreter.
  for I := 0 to Integer(LHeaders) - 1 do
  begin
    if (I and $FFF) = 0 then CheckDeadline;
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
  for I := 0 to NSec - 1 do
  begin
    VA := LE32(AFile, SecAt + I * 40 + 12);
    RawSize := LE32(AFile, SecAt + I * 40 + 16);
    RawAt := LE32(AFile, SecAt + I * 40 + 20);
    if not EmuRawCopySize(UInt64(Length(AFile)), LHeaders, LE32(AFile, Opt + 36),
      LE32(AFile, SecAt + I * 40 + 8), RawAt, RawSize, LCopy, LRawWarning) then
      FaultHard('invalid raw section span during copy');
    if LRawWarning <> '' then RecordAudit(eakSetup, 'section ' + IntToStr(I) + ': ' + LRawWarning);
    LCount := LCopy;
    for LK := 0 to LCount - 1 do
    begin
      if (LK and $FFF) = 0 then CheckDeadline;
      LAddr := FImageBase + UInt64(VA) + UInt64(LK);
      P := FindPage(LAddr);
      if P < 0 then FaultHard('validated section is not mapped');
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
  SetupImports;
  SetPageRights(FImageBase, FSizeOfImage, []);
  SetPageRights(FImageBase, LHeaders, [epaRead]);
  for I := 0 to NSec - 1 do
  begin
    VA := LE32(AFile, SecAt + I * 40 + 12);
    RawSize := LE32(AFile, SecAt + I * 40 + 16);
    if LE32(AFile, SecAt + I * 40 + 8) > RawSize then RawSize := LE32(AFile, SecAt + I * 40 + 8);
    SetPageRights(FImageBase + VA, RawSize, EmuSectionRights(LE32(AFile, SecAt + I * 40 + 36)));
  end;
  for I := 0 to High(FRecs) do
  begin
    FRecs[I].Written := False;
    if Length(FRecs[I].Wb) <> 0 then Dec(FMapped, PageSize);
    FRecs[I].Wb := nil;
  end;
  CheckDeadline;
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
    CheckSpan(FEa, ABytes);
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
    CheckSpan(FEa, ABytes);
    RequireAccess(FEa, epaWrite);
    if ABytes > 1 then RequireAccess(FEa + UInt64(ABytes - 1), epaWrite);
    if ABytes >= 8 then WriteN(FEa, 8, AValue[0]) else WriteN(FEa, ABytes, AValue[0]);
    if ABytes > 8 then WriteN(FEa + 8, 8, AValue[1]);
  end;
end;

function TEmu64.StepSse(AOp: Cardinal): Boolean;
var
  S, D, T: TXmm;
  SB, DB, TB: TXmmBytes;
  I, LImm, LSourceBytes: Integer;
  V: UInt64;
  LMask, LOp38: Cardinal;
begin
  Result := True;
  case AOp of
    $38, $3A:
      begin
        LOp38 := Fetch8;
        if ((AOp = $38) and not EmuIsPacked38Op(LOp38)) or
          ((AOp = $3A) and not EmuIsPacked3AOp(LOp38)) then
        begin FStop := esBadInstruction; FNote := 'unsupported packed opcode map'; Exit; end;
        LImm := 0;
        if AOp = $3A then
        begin DecodeModRM(1); LImm := Integer(Fetch8); end
        else DecodeModRM(0);
        LSourceBytes := 16;
        if AOp = $38 then LSourceBytes := EmuPacked38SourceBytes(LOp38);
        if not FIsReg then
        begin
          if (LSourceBytes = 16) and ((FEa and 15) <> 0) then DenyMemory('unaligned packed memory operand');
          CheckLocalSpan(FEa, LSourceBytes, epaRead);
        end;
        S := XSrc(LSourceBytes); D := FXmm[FReg];
        Move(S, SB, 16); Move(D, DB, 16);
        if (AOp = $38) and (LOp38 = $17) then
        begin
          SetFlagsValue((FlagsValue and not UInt64($8D5)) or EmuPackedTestFlags(DB, SB));
          Exit;
        end;
        if AOp = $38 then TB := EmuPacked38Result(LOp38, DB, SB)
        else TB := EmuPacked3AResult(LOp38, Cardinal(LImm), DB, SB);
        Move(TB, T, 16); FXmm[FReg] := T;
      end;
    $60..$6D, $74..$76, $D1..$D5, $D8..$DF, $E0..$E5,
    $E8..$EF, $F1..$F6, $F8..$FE:
      begin
        DecodeModRM(0);
        if not FIsReg then
        begin
          if (FEa and 15) <> 0 then DenyMemory('unaligned packed memory operand');
          CheckLocalSpan(FEa, 16, epaRead);
        end;
        S := XSrc(16);
        D := FXmm[FReg];
        Move(S, SB, 16); Move(D, DB, 16);
        TB := EmuPackedResult(AOp, DB, SB);
        Move(TB, T, 16);
        FXmm[FReg] := T;
      end;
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
    $54, $55, $56, $57:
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
    $70:
      begin
        DecodeModRM(1);
        LImm := Integer(Fetch8);
        if not FIsReg then
        begin
          if (FEa and 15) <> 0 then DenyMemory('unaligned packed shuffle operand');
          CheckLocalSpan(FEa, 16, epaRead);
        end;
        S := XSrc(16); Move(S, SB, 16);
        TB := EmuPackedShuffle(FRep, Cardinal(LImm), SB);
        Move(TB, T, 16); FXmm[FReg] := T;
      end;
    $71, $72, $73:
      begin
        DecodeModRM(1);
        LImm := Integer(Fetch8);
        if not FIsReg then
        begin FStop := esBadInstruction; FNote := 'unsupported packed immediate shift'; Exit; end;
        D := FXmm[FRm]; Move(D, DB, 16);
        if not EmuPackedImmediateShift(AOp, Cardinal(FReg and 7), Cardinal(LImm), DB, TB) then
        begin FStop := esBadInstruction; FNote := 'unsupported packed immediate shift'; Exit; end;
        Move(TB, T, 16); FXmm[FRm] := T;
      end;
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

// A wipe is running: every watched block that it has touched is kept, as it was before the wipe (the bytes that the wipe has already zeroed come back from the ring)
procedure TEmu64.ProcessCapHits;
var
  K: Integer;
  N, LFrom: Int64;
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
  LNum, I, P: Integer;
  N: Int64;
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
  if (FCaptureBytes + FCap[AIndex].Size > UInt64(128) * 1024 * 1024) or
     (FCaptureBytes + FCap[AIndex].Size > FLimits.MaxMemoryBytes) then
  begin
    FCap[AIndex].Done := True;
    RecordAudit(eakCapture, 'capture skipped: output budget');
    Exit;
  end;
  FCap[AIndex].Done := True;
  for P := 0 to FCap[AIndex].Pages - 1 do
    if FindPage(FCap[AIndex].Base + UInt64(P) * PageSize) >= 0 then FRecs[FindPage(FCap[AIndex].Base + UInt64(P) * PageSize)].Track := 0;
  SetLength(LBlk, Integer(FCap[AIndex].Size));
  for P := 0 to FCap[AIndex].Pages - 1 do
    if FindPage(FCap[AIndex].Base + UInt64(P) * PageSize) >= 0 then Move(FRecs[FindPage(FCap[AIndex].Base + UInt64(P) * PageSize)].Data[0], LBlk[P * PageSize], PageSize);
  // take back the writes of the wipe: from the newest back while they zero a byte that was not 0
  N := FCapHead - 1;
  LPrev := 0;
  if (FCapHead > 0) and (Length(FCapRing) <> 0) then LPrev := FCapRing[(FCapHead - 1) and 32767].Addr;
  while (FCapScore >= 6144) and (N >= 0) and (N >= FCapHead - 32768) and (FCapRing[N and 32767].New = 0) do
  begin
    LAt := FCapRing[N and 32767].Addr;
    // the wipe is one run of nearby addresses: a jump means that what lies before it was written by the program itself (zeros at the end of its own file, for one)
    if (LAt + 256 < LPrev) or (LPrev + 256 < LAt) then Break;
    LPrev := LAt;
    if (LAt >= FCap[AIndex].Base) and (LAt < FCap[AIndex].Base + FCap[AIndex].Size) then LBlk[LAt - FCap[AIndex].Base] := FCapRing[N and 32767].Old;
    Dec(N);
  end;
  RecordAudit(eakCapture, 'capture: ' + AWhy + ' base 0x' + IntToHex(FCap[AIndex].Base, 1) + ' pages ' + IntToStr(FCap[AIndex].Pages) + ' writes taken back ' + IntToStr(FCapHead - 1 - N) + ' step ' + IntToStr(FSteps));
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
  if (LNum < 1) or (LNum > 96) or (LSecs + UInt64(LNum) * 40 > UInt64(Length(LBlk))) then Exit;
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
  Inc(FCaptureBytes, UInt64(Length(LData)));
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
  if (ATicks < 0) or (ATicks > High(Int64) - FClock) then FaultHard('virtual clock overflow');
  FClock := FClock + ATicks;
  if not Mapped(UInt64($7FFE0000)) then Exit;
  LMs := UInt64(FClock - Int64(133800000000000000)) div 10000 + 400000;
  WriteN(UInt64($7FFE0000) + $8, 4, UInt64(FClock - Int64(133800000000000000) + 4000000000) and $FFFFFFFF);
  WriteN(UInt64($7FFE0000) + $C, 4, UInt64(FClock - Int64(133800000000000000) + 4000000000) shr 32);
  WriteN(UInt64($7FFE0000) + $14, 4, UInt64(FClock) and $FFFFFFFF);
  WriteN(UInt64($7FFE0000) + $18, 4, UInt64(FClock) shr 32);
  WriteN(UInt64($7FFE0000) + $4, 4, $0FA00000);
  WriteN(UInt64($7FFE0000) + $320, 8, LMs);
end;

// System calls are interpreted locally; unknown or prohibited calls terminate the run. Numbers are only mapped for an explicitly supplied offline reference.
procedure TEmu64.HandleSyscall;
var
  LNo: UInt64;
  LName, LPolicyNote: string;
  A1: UInt64;
begin
  LNo := R[0] and $FFFFFFFF;
  if LNo < UInt64(Length(FSsnNames)) then LName := FSsnNames[Integer(LNo)] else LName := 'Nt#' + IntToStr(LNo);
  RecordAudit(eakSyscall, 'syscall ' + LName + ' at 0x' + IntToHex(FStart, 1));
  FStop := EmuApiPolicyStop('ntdll.dll', LName, -1, LPolicyNote);
  R[0] := $C0000002;
  if FStop <> esNone then
  begin
    FNote := LPolicyNote;
    if FStop = esPolicyDenied then R[0] := $C0000022;
    if FStop = esUnknownApi then FNote := 'unsupported syscall: ' + FNote;
    RecordAudit(eakTerminal, FNote);
    Exit;
  end;
  A1 := R[10];
  if LName = 'NtQuerySystemTime' then
  begin
    AdvanceClock(20000);
    WriteN(A1, 8, UInt64(FClock));
    R[0] := 0;
  end
  else if (LName = 'NtTerminateProcess') and (A1 = High(UInt64)) then
  begin
    FStop := esExit;
    FNote := 'NtTerminateProcess (guest)';
    R[0] := 0;
  end
  else if LName = 'NtTerminateProcess' then
  begin
    R[0] := $C0000022;
    FStop := esPolicyDenied;
    FNote := 'blocked process/thread: NtTerminateProcess (non-guest handle)';
    RecordAudit(eakTerminal, FNote);
  end
  else
  begin
    FStop := esUnknownApi;
    FNote := 'unsupported syscall ' + EmuAuditSafe(LName);
    RecordAudit(eakTerminal, FNote);
  end;
end;

procedure LocalMul64(A, B: UInt64; ASigned: Boolean; out L, H: UInt64);
var P0, P1, P2, P3, Mid: UInt64;
begin
  P0 := (A and $FFFFFFFF) * (B and $FFFFFFFF);
  P1 := (A and $FFFFFFFF) * (B shr 32);
  P2 := (A shr 32) * (B and $FFFFFFFF);
  P3 := (A shr 32) * (B shr 32);
  Mid := (P0 shr 32) + (P1 and $FFFFFFFF) + (P2 and $FFFFFFFF);
  L := (P0 and $FFFFFFFF) or (Mid shl 32);
  H := P3 + (P1 shr 32) + (P2 shr 32) + (Mid shr 32);
  if ASigned then
  begin
    if (A shr 63) <> 0 then H := H - B;
    if (B shr 63) <> 0 then H := H - A;
  end;
end;

function LocalSignedMulOverflow(L, H: UInt64): Boolean;
begin
  if (L shr 63) <> 0 then Result := H <> High(UInt64) else Result := H <> 0;
end;

function TEmu64.ReadNumeric(ABytes: Integer): TEmuNumeric256;
var I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  CheckLocalSpan(FEa, ABytes, epaRead);
  for I := 0 to ABytes - 1 do Result[I] := Byte(Read8(FEa + UInt64(I)));
end;

procedure TEmu64.WriteNumeric(const AValue: TEmuNumeric256; ABytes: Integer);
var I: Integer;
begin
  CheckLocalWrites(FEa, ABytes, 0, 0);
  for I := 0 to ABytes - 1 do Write8(FEa + UInt64(I), AValue[I]);
end;

function TEmu64.VectorReg(AIndex, ABytes: Integer): TEmuNumeric256;
begin
  FillChar(Result, SizeOf(Result), 0);
  Move(FXmm[AIndex], Result[0], 16);
  if ABytes = 32 then Move(FUpperXmm[AIndex], Result[16], 16);
end;

procedure TEmu64.PutVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric256);
begin
  Move(AValue[0], FXmm[AIndex], 16);
  if ABytes = 32 then Move(AValue[16], FUpperXmm[AIndex], 16)
  else FillChar(FUpperXmm[AIndex], SizeOf(FUpperXmm[AIndex]), 0);
  FillChar(FUpperYmm[AIndex], SizeOf(FUpperYmm[AIndex]), 0);
end;

procedure TEmu64.StepSha(AOp: Cardinal; ALock: Boolean);
var LOp, LImm: Cardinal; A, B, C, D: TEmuNumeric128; M: TEmuNumeric256;
begin
  LOp := Fetch8; LImm := 0;
  if ALock or ((AOp = $38) and not (LOp in [$C8..$CD])) or
    ((AOp = $3A) and (LOp <> $CC)) then
  begin FStop := esBadInstruction; FNote := 'unsupported unprefixed opcode map'; Exit; end;
  if AOp = $3A then
  begin DecodeModRM(1); LImm := Fetch8; LOp := $100; end
  else DecodeModRM(0);
  Move(FXmm[FReg], A, 16); Move(FXmm[0], C, 16);
  if FIsReg then Move(FXmm[FRm], B, 16)
  else begin M := ReadNumeric(16); Move(M[0], B, 16); end;
  D := EmuShaResult(LOp, LImm, A, B, C);
  Move(D, FXmm[FReg], 16);
end;

function TEmu64.StepMmx(AOp: Cardinal; ALock: Boolean): Boolean;
var A, B, D: TEmuPacked128; M: TEmuNumeric256; U, V: UInt64;
    LImm: Cardinal; I, W, LExt: Integer;
begin
  Result := AOp in [$60..$6B, $6E, $6F, $70..$77, $7E, $7F,
    $D1..$D5, $D7..$DF, $E0..$E5, $E8..$EF, $F1..$F6, $F8..$FE];
  if not Result then Exit;
  if ALock then begin FStop := esBadInstruction; FNote := 'LOCK with MMX'; Exit; end;
  if AOp = $77 then begin EmuMmxEmpty(FFpu); Exit; end;
  if AOp in [$70..$73] then begin DecodeModRM(1); LImm := Fetch8; end
  else begin DecodeModRM(0); LImm := 0; end;
  if ((FReg > 7) and (AOp <> $D7)) or (FIsReg and (FRm > 7) and not (AOp in [$6E, $7E])) then
  begin FStop := esBadInstruction; FNote := 'unsupported extended MMX register'; Exit; end;
  LExt := FReg and 7;
  if AOp in [$6E, $7E] then
  begin
    W := OpSize;
    if AOp = $6E then
    begin
      if not FIsReg then CheckLocalSpan(FEa, W, epaRead);
      U := GetRM(W); EmuMmxSet(FFpu, LExt, U);
    end else
    begin
      if not FIsReg then CheckLocalWrites(FEa, W, 0, 0);
      SetRM(W, UInt64(FFpu.Data[LExt].Significand)); EmuMmxEnter(FFpu);
    end;
    Exit;
  end;
  if AOp = $7F then
  begin
    U := FFpu.Data[LExt].Significand;
    if FIsReg then EmuMmxSet(FFpu, FRm, U)
    else begin Move(U, M[0], 8); WriteNumeric(M, 8); EmuMmxEnter(FFpu); end;
    Exit;
  end;
  if AOp = $D7 then
  begin
    if not FIsReg then begin FStop := esBadInstruction; FNote := 'invalid MMX mask operand'; Exit; end;
    U := FFpu.Data[FRm].Significand; V := 0;
    for I := 0 to 7 do V := V or (((U shr (I * 8 + 7)) and 1) shl I);
    SetReg(FReg, 4, UInt64(V)); EmuMmxEnter(FFpu); Exit;
  end;
  FillChar(A, SizeOf(A), 0); FillChar(B, SizeOf(B), 0);
  if AOp in [$71..$73] then
  begin
    if not FIsReg or ((AOp = $73) and not (LExt in [2,6])) then
    begin FStop := esBadInstruction; FNote := 'invalid MMX immediate shift'; Exit; end;
    Move(FFpu.Data[FRm].Significand, A[0], 8);
    if not EmuPackedImmediateShift(AOp, Cardinal(LExt), LImm, A, D) then
    begin FStop := esBadInstruction; FNote := 'invalid MMX shift extension'; Exit; end;
    Move(D[0], U, 8); EmuMmxSet(FFpu, FRm, U); Exit;
  end;
  if FIsReg then U := FFpu.Data[FRm].Significand
  else if AOp in [$60..$62] then
  begin M := ReadNumeric(4); U := 0; Move(M[0], U, 4); end
  else begin M := ReadNumeric(8); Move(M[0], U, 8); end;
  if AOp = $6F then begin EmuMmxSet(FFpu, LExt, U); Exit; end;
  Move(U, B[0], 8); Move(FFpu.Data[LExt].Significand, A[0], 8);
  if AOp = $70 then
  begin
    for I := 0 to 3 do Move(B[Integer((LImm shr (I * 2)) and 3) * 2], D[I * 2], 2);
  end else
  begin
    if AOp in [$68..$6A] then begin Move(A[4], A[8], 4); Move(B[4], B[8], 4); end;
    D := EmuPackedResult(AOp, A, B);
    if AOp in [$63, $67, $6B] then Move(D[8], D[4], 4);
  end;
  Move(D[0], U, 8); EmuMmxSet(FFpu, LExt, U);
end;

procedure TEmu64.StepVex(ALead: Cardinal; ALock: Boolean);
var P, Q, LOp, LImm, LFlags, LMask: Cardinal;
    LMap, LPP, LV, LBytes, LReadBytes, LSz, I, J, LExt, LCalc, W, K: Integer;
    LW, LL, LMove, LStore, LAligned, LShuffle, LShift, LBinary, LCountSource, LUnary, LMap3Imm: Boolean;
    LBmi: TEmuBmiKind; U, V, LHi: UInt64;
    A, B, D: TEmuNumeric256; X, Y, Z: TEmuPacked128;
    FA, FB, FD: TEmuFloat80;
  procedure Bad;
  begin FStop := esBadInstruction; FNote := 'unsupported VEX encoding'; end;
begin
  if ALock or FOp16 or (FRep <> 0) or FRex then begin Bad; Exit; end;
  P := Fetch8; LW := False;
  FRex := True; FRexR := (P and $80) = 0; FRexX := False; FRexB := False;
  if ALead = $C5 then begin LMap := 1; Q := P; end
  else
  begin
    LMap := Integer(P and $1F); Q := Fetch8; LW := (Q and $80) <> 0;
    FRexX := (P and $40) = 0; FRexB := (P and $20) = 0;
  end;
  LV := Integer((not Q shr 3) and 15);
  LL := (Q and 4) <> 0; LPP := Integer(Q and 3); LOp := Fetch8;
  FRexW := LW;
  if ((LMap = 2) and (LOp in [$F2, $F3, $F5..$F7])) or ((LMap = 3) and (LOp = $F0)) then
  begin
    if LL then begin Bad; Exit; end;
    LImm := 0;
    if LMap = 3 then begin DecodeModRM(1); LImm := Fetch8; end else DecodeModRM(0);
    LBmi := EmuBmiKind(LMap, Integer(LOp), LPP, FReg);
    if (LBmi = ebNone) or ((LBmi = ebRorx) and (LV <> 0)) then begin Bad; Exit; end;
    LSz := OpSize;
    if not FIsReg then CheckLocalSpan(FEa, LSz, epaRead);
    U := GetRM(LSz); V := GetReg(LV, LSz);
    EmuBmiValue(LBmi, LSz * 8, U, V, R[2], LImm, U, LHi, LFlags, LMask);
    if LBmi in [ebBlsr, ebBlsmsk, ebBlsi] then SetReg(LV, LSz, UInt64(U))
    else
    begin
      if LBmi = ebMulx then begin SetReg(LV, LSz, UInt64(U)); U := LHi; end;
      SetReg(FReg, LSz, UInt64(U));
    end;
    if LMask <> 0 then SetFlagsValue((FlagsValue and not UInt64(LMask)) or LFlags);
    Exit;
  end;
  if (LMap = 1) and (LOp = $77) and (LPP = 0) and (LV = 0) then
  begin
    for I := 0 to 15 do
    begin
      FillChar(FUpperXmm[I], SizeOf(FUpperXmm[I]), 0);
      FillChar(FUpperYmm[I], SizeOf(FUpperYmm[I]), 0);
      if LL then FillChar(FXmm[I], SizeOf(FXmm[I]), 0);
    end;
    Exit;
  end;
  LBytes := 16; if LL then LBytes := 32;
  if (LPP = 1) and (((LMap = 2) and (LOp in [$DB..$DF,$CF])) or
       ((LMap = 3) and (LOp in [$44,$CE,$CF,$DF]))) then
  begin
    LUnary := ((LMap = 2) and (LOp = $DB)) or ((LMap = 3) and (LOp = $DF));
    if (LUnary and (LL or (LV <> 0))) or
       ((LMap = 2) and (LOp = $CF) and LW) or
       ((LMap = 3) and (LOp in [$CE,$CF]) and not LW) then
    begin Bad; Exit; end;
    LImm := 0;
    if LMap = 3 then begin DecodeModRM(1); LImm := Fetch8; end else DecodeModRM(0);
    if FIsReg then B := VectorReg(FRm,LBytes) else B := ReadNumeric(LBytes);
    A := VectorReg(LV,LBytes);
    FillChar(D, SizeOf(D), 0);
    for I := 0 to LBytes div 16 - 1 do
    begin
      Move(A[I*16], X, 16); Move(B[I*16], Y, 16);
      if LMap = 2 then Z := EmuPacked38Result(LOp, X, Y)
      else Z := EmuPacked3AResult(LOp, LImm, X, Y);
      Move(Z, D[I*16], 16);
    end;
    PutVectorReg(FReg, LBytes, D); Exit;
  end;

  if (LMap = 1) and (LOp in [$6E,$7E]) and (LPP = 1) then
  begin
    if LL or (LV <> 0) then begin Bad; Exit; end;
    DecodeModRM(0); W := OpSize;
    if LOp = $6E then
    begin
      if not FIsReg then CheckLocalSpan(FEa,W,epaRead);
      U := GetRM(W); FillChar(D, SizeOf(D), 0); Move(U,D[0],W);
      PutVectorReg(FReg,16,D);
    end else
    begin
      D := VectorReg(FReg,16); U := 0; Move(D[0],U,W);
      if not FIsReg then CheckLocalWrites(FEa,W,0,0);
      SetRM(W,UInt64(U));
    end;
    Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp in [$58,$59,$78,$79]) then
  begin
    if LW or (LV <> 0) then begin Bad; Exit; end;
    DecodeModRM(0);
    case LOp of $78: W := 1; $79: W := 2; $58: W := 4; else W := 8; end;
    if FIsReg then B := VectorReg(FRm,16) else B := ReadNumeric(W);
    FillChar(D,SizeOf(D),0);
    for I := 0 to LBytes div W - 1 do Move(B[0],D[I*W],W);
    PutVectorReg(FReg,LBytes,D); Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp = $36) then
  begin
    if LW or not LL then begin Bad; Exit; end;
    DecodeModRM(0);
    A := VectorReg(LV,32);
    if FIsReg then B := VectorReg(FRm,32) else B := ReadNumeric(32);
    for I := 0 to 7 do Move(B[Integer(A[I*4] and 7)*4],D[I*4],4);
    PutVectorReg(FReg,32,D); Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp in [$45..$47]) then
  begin
    if LW and (LOp = $46) then begin Bad; Exit; end;
    DecodeModRM(0); W := 4; if LW then W := 8;
    A := VectorReg(LV,LBytes);
    if FIsReg then B := VectorReg(FRm,LBytes) else B := ReadNumeric(LBytes);
    FillChar(D,SizeOf(D),0);
    for I := 0 to LBytes div W - 1 do
    begin
      U := 0; V := 0; Move(A[I*W],U,W); Move(B[I*W],V,W);
      if V >= UInt64(W*8) then
      begin
        if (LOp = $46) and ((U and $80000000) <> 0) then U := $FFFFFFFF else U := 0;
      end else if V <> 0 then
      begin
        J := Integer(V);
        case LOp of
          $45: U := U shr J;
          $46: begin if (U and $80000000) <> 0 then U := (U shr J) or (UInt64($FFFFFFFF) shl (32-J)) else U := U shr J; end;
          $47: U := U shl J;
        end;
      end;
      Move(U,D[I*W],W);
    end;
    PutVectorReg(FReg,LBytes,D); Exit;
  end;
  if (LMap = 3) and (LPP = 1) and (LOp in [$00,$01,$06,$18,$19,$38,$39,$46]) then
  begin
    if not LL or (LW <> (LOp in [$00,$01])) or ((LOp in [$00,$01,$19,$39]) and (LV <> 0)) then begin Bad; Exit; end;
    DecodeModRM(1); LImm := Fetch8;
    if LOp in [$19,$39] then
    begin
      A := VectorReg(FReg,32); FillChar(D,SizeOf(D),0);
      Move(A[Integer(LImm and 1)*16],D[0],16);
      if FIsReg then PutVectorReg(FRm,16,D) else WriteNumeric(D,16);
      Exit;
    end;
    if LOp in [$18,$38] then
    begin
      D := VectorReg(LV,32);
      if FIsReg then B := VectorReg(FRm,16) else B := ReadNumeric(16);
      Move(B[0],D[Integer(LImm and 1)*16],16);
    end else
    begin
      if FIsReg then B := VectorReg(FRm,32) else B := ReadNumeric(32);
      FillChar(D,SizeOf(D),0);
      if LOp in [$00,$01] then
        for I := 0 to 3 do Move(B[Integer((LImm shr (I*2)) and 3)*8],D[I*8],8)
      else
      begin
        A := VectorReg(LV,32);
        for I := 0 to 1 do
          if ((LImm shr (I*4)) and 8) = 0 then
          begin
            K := Integer((LImm shr (I*4)) and 3);
            if K < 2 then Move(A[K*16],D[I*16],16) else Move(B[(K-2)*16],D[I*16],16);
          end;
      end;
    end;
    PutVectorReg(FReg,32,D); Exit;
  end;
  if (LMap = 1) and (LOp in [$58,$59,$5C,$5E]) then
  begin
    if (LPP in [2,3]) and LL then begin Bad; Exit; end;
    DecodeModRM(0);
    W := 4; if LPP in [1,3] then W := 8;
    LReadBytes := LBytes; if LPP in [2,3] then LReadBytes := W;
    A := VectorReg(LV,LBytes); D := A;
    if FIsReg then B := VectorReg(FRm,LBytes) else B := ReadNumeric(LReadBytes);
    case LOp of $58: K := 0; $59: K := 1; $5C: K := 4; else K := 6; end;
    for I := 0 to LReadBytes div W - 1 do
    begin
      U := 0; V := 0; Move(A[I*W],U,W); Move(B[I*W],V,W);
      if not EmuFpuLoadIEEE(U,W,FA) or not EmuFpuLoadIEEE(V,W,FB) or
         not EmuFpuExactBinary(K,FA,FB,$037F,FD) or not EmuFpuStoreIEEE(FD,W,U) then
      begin FStop := esBadInstruction; FNote := 'unsupported AVX floating-point numeric domain'; Exit; end;
      Move(U,D[I*W],W);
    end;
    PutVectorReg(FReg,LBytes,D); Exit;
  end;
  LMove := (LMap = 1) and (((LOp in [$6F,$7F]) and (LPP in [1,2])) or
    ((LOp in [$10,$11,$28,$29]) and (LPP in [0,1])));
  LStore := LMove and (LOp in [$7F,$11,$29]);
  LAligned := LMove and ((LOp in [$28,$29]) or ((LOp in [$6F,$7F]) and (LPP = 1)));
  LShuffle := (LMap = 1) and (LOp = $70) and (LPP in [1,2,3]);
  LShift := (LMap = 1) and (LOp in [$71..$73]) and (LPP = 1);
  LUnary := (LMap = 2) and (LPP = 1) and (LOp in [$1C..$1E]);
  LMap3Imm := (LMap = 3) and (LPP = 1) and not LW and (LOp in [$02,$0E,$0F]);
  LBinary := ((LMap = 1) and (((LPP = 1) and EmuIsPackedOp(LOp)) or
    ((LOp in [$54..$57]) and (LPP in [0,1])))) or
    ((LMap = 2) and (LPP = 1) and (LOp in [$00..$0A,$28,$29,$2B,$37..$40]));
  if not (LMove or LShuffle or LShift or LBinary or LUnary or LMap3Imm) or ((LMove or LShuffle or LUnary) and (LV <> 0)) then
  begin Bad; Exit; end;
  LImm := 0;
  if LShuffle or LShift or LMap3Imm then begin DecodeModRM(1); LImm := Fetch8; end else DecodeModRM(0);
  if LShift and (not FIsReg or (FReg > 7)) then begin Bad; Exit; end;
  if LAligned and not FIsReg and ((FEa and UInt64(LBytes - 1)) <> 0) then
    DenyMemory('unaligned VEX vector operand');
  if LStore then
  begin
    D := VectorReg(FReg, LBytes);
    if FIsReg then PutVectorReg(FRm, LBytes, D) else WriteNumeric(D, LBytes);
    Exit;
  end;
  LCountSource := (LMap = 1) and (LOp in [$D1..$D3,$E1,$E2,$F1..$F3]);
  LReadBytes := LBytes; if LCountSource then LReadBytes := 16;
  if FIsReg then B := VectorReg(FRm, LReadBytes) else B := ReadNumeric(LReadBytes);
  if LMove then begin PutVectorReg(FReg, LBytes, B); Exit; end;
  A := VectorReg(LV, LBytes); FillChar(D, SizeOf(D), 0);
  LExt := FReg; LCalc := Integer(LOp);
  if (LMap = 1) and (LOp in [$54..$57]) then
    case LOp of $54: LCalc := $DB; $55: LCalc := $DF; $56: LCalc := $EB; $57: LCalc := $EF; end;
  for I := 0 to LBytes div 16 - 1 do
  begin
    Move(A[I * 16], X, 16);
    if LCountSource then J := 0 else J := I * 16;
    Move(B[J], Y, 16);
    if LShift then
    begin
      if not EmuPackedImmediateShift(LOp, Cardinal(LExt), LImm, Y, Z) then begin Bad; Exit; end;
    end else if LShuffle then Z := EmuPackedShuffle(LPP - 1, LImm, Y)
    else if LMap = 1 then Z := EmuPackedResult(Cardinal(LCalc), X, Y)
    else if LMap = 3 then
    begin
      if LOp = $02 then
      begin
        Z := X;
        for K := 0 to 3 do if ((LImm shr (I*4+K)) and 1) <> 0 then Move(Y[K*4],Z[K*4],4);
      end else Z := EmuPacked3AResult(LOp,LImm,X,Y);
    end else Z := EmuPacked38Result(LOp, X, Y);
    Move(Z, D[I * 16], 16);
  end;
  if LShift then LExt := LV;
  PutVectorReg(LExt, LBytes, D);
end;


function TEmu64.WideVectorReg(AIndex: Integer): TEmuNumeric512;
begin
  Move(FXmm[AIndex], Result[0], 16);
  Move(FUpperXmm[AIndex], Result[16], 16);
  Move(FUpperYmm[AIndex], Result[32], 32);
end;

procedure TEmu64.PutWideVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric512);
begin
  Move(AValue[0], FXmm[AIndex], 16);
  if ABytes >= 32 then Move(AValue[16], FUpperXmm[AIndex], 16)
  else FillChar(FUpperXmm[AIndex], SizeOf(FUpperXmm[AIndex]), 0);
  if ABytes = 64 then Move(AValue[32], FUpperYmm[AIndex], 32)
  else FillChar(FUpperYmm[AIndex], SizeOf(FUpperYmm[AIndex]), 0);
end;

function TEmu64.ReadWideVector(ABytes: Integer): TEmuNumeric512;
var I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  CheckLocalSpan(FEa, ABytes, epaRead);
  for I := 0 to ABytes - 1 do Result[I] := Byte(Read8(FEa + UInt64(I)));
end;

procedure TEmu64.WriteWideVector(const AValue: TEmuNumeric512; ABytes: Integer);
var I: Integer;
begin
  CheckLocalWrites(FEa, ABytes, 0, 0);
  for I := 0 to ABytes - 1 do Write8(FEa + UInt64(I), AValue[I]);
end;

procedure TEmu64.StepEvex(ALock: Boolean);
var P, Q, T, LOp, LMap, LPP, LImm: Cardinal;
    LV, LBytes, I: Integer;
    LW, LImmediate, LMove, LStore, LAligned: Boolean;
    A, B, D: TEmuNumeric512;
    X, Y, Z: TEmuPacked128;
  procedure Bad;
  begin FStop := esBadInstruction; FNote := 'unsupported EVEX encoding'; end;
begin
  if ALock or FOp16 or (FRep <> 0) or FRex then begin Bad; Exit; end;
  P := Fetch8; Q := Fetch8; T := Fetch8;
  // Only original EVEX maps 1..3 and unmasked, full-vector tuple forms.
  if ((P and $0C) <> 0) or ((Q and 4) = 0) or ((T and $97) <> 0) then
  begin Bad; Exit; end;
  LMap := P and 3;
  LPP := Q and 3;
  LW := (Q and $80) <> 0;
  LV := Integer((not Q shr 3) and 15);
  case (T shr 5) and 3 of
    0: LBytes := 16;
    1: LBytes := 32;
    2: LBytes := 64;
  else begin Bad; Exit; end;
  end;
  LOp := Fetch8;
  if not EmuEvexForm(LMap, LPP, LOp, Cardinal(LBytes), LW,
     LImmediate, LMove, LStore, LAligned) then begin Bad; Exit; end;
  FRex := True;
  FRexR := (P and $80) = 0;
  FRexX := (P and $40) = 0;
  FRexB := (P and $20) = 0;
  FRexW := LW;
  if (T and 8) = 0 then LV := LV or 16;
  DecodeModRM(Ord(LImmediate), LBytes);
  if (P and $10) = 0 then FReg := FReg or 16;
  if FIsReg and FRexX then FRm := FRm or 16;
  if LMove and (LV <> 0) then begin Bad; Exit; end;
  LImm := 0;
  if LImmediate then LImm := Fetch8;
  if LAligned and not FIsReg and ((FEa and UInt64(LBytes - 1)) <> 0) then
    DenyMemory('unaligned EVEX vector operand');
  if LStore then
  begin
    D := WideVectorReg(FReg);
    if FIsReg then PutWideVectorReg(FRm, LBytes, D) else WriteWideVector(D, LBytes);
    Exit;
  end;
  if FIsReg then B := WideVectorReg(FRm) else B := ReadWideVector(LBytes);
  if LMove then begin PutWideVectorReg(FReg, LBytes, B); Exit; end;
  A := WideVectorReg(LV);
  FillChar(D, SizeOf(D), 0);
  for I := 0 to LBytes div 16 - 1 do
  begin
    Move(A[I*16], X, 16); Move(B[I*16], Y, 16);
    case LMap of
      1: Z := EmuPackedResult(LOp, X, Y);
      2: Z := EmuPacked38Result(LOp, X, Y);
    else Z := EmuPacked3AResult(LOp, LImm, X, Y);
    end;
    Move(Z, D[I*16], 16);
  end;
  PutWideVectorReg(FReg, LBytes, D);
end;

procedure TEmu64.StepFpu(AOp: Cardinal; ALock: Boolean);
var A, B, C: TEmuFloat80; M: TEmuNumeric256; U: UInt64; S: Int64;
    I, J, W, K, LExt: Integer; LPop, LInt, LStore: Boolean;
  procedure Bad;
  begin FStop := esBadInstruction; FNote := 'unsupported x87 operation or numeric domain'; end;
  function Slot(AIndex: Integer): Integer;
  begin Result := (FFpu.Top + AIndex) and 7; end;
  function GetValue(AIndex: Integer; out V: TEmuFloat80): Boolean;
  var P: Integer;
  begin
    P := Slot(AIndex); V := FFpu.Data[P];
    Result := (FFpu.Tags[P] <> 3) and EmuFpuFinite(V);
    if not Result then Bad;
  end;
  procedure PutValue(AIndex: Integer; const V: TEmuFloat80);
  var P: Integer;
  begin
    P := Slot(AIndex); FFpu.Data[P] := V; FFpu.Tags[P] := EmuFpuTag(V);
    FFpu.Status := FFpu.Status and not Word($0200);
  end;
  procedure PushValue(const V: TEmuFloat80);
  var P: Integer;
  begin
    P := (FFpu.Top + 7) and 7;
    if (FFpu.Tags[P] <> 3) or not EmuFpuFinite(V) then begin Bad; Exit; end;
    FFpu.Top := P; PutValue(0, V);
  end;
  procedure PopValue;
  begin FFpu.Tags[FFpu.Top] := 3; FFpu.Top := (FFpu.Top + 1) and 7; end;
  function StatusWord: Word;
  begin Result := (FFpu.Status and not Word($3800)) or Word(FFpu.Top shl 11); end;
  procedure CompareValues(const V1,V2: TEmuFloat80; AFlags: Boolean);
  var L: Integer;
  begin
    L := EmuFpuCompare(V1,V2);
    FFpu.Status := FFpu.Status and not Word($0200);
    if AFlags then
    begin CF := L < 0; ZF := L = 0; PF := False; OF_ := False; SF := False; AF := False; end
    else
    begin
      FFpu.Status := FFpu.Status and not Word($4500);
      if L < 0 then FFpu.Status := FFpu.Status or $0100;
      if L = 0 then FFpu.Status := FFpu.Status or $4000;
    end;
  end;
  function ReadValue(ABytes: Integer; AInteger: Boolean; out V: TEmuFloat80): Boolean;
  var N: TEmuNumeric256; Q: UInt64; L: Int64;
  begin
    N := ReadNumeric(ABytes); Q := 0;
    if AInteger then
    begin
      Move(N[0], Q, ABytes);
      case ABytes of 2: L := SmallInt(Word(Q)); 4: L := Integer(Cardinal(Q)); else Move(Q, L, 8); end;
      V := EmuFpuFromInt(L); Result := True;
    end else if ABytes = 10 then
    begin Move(N[0], V, 10); Result := EmuFpuFinite(V); end
    else begin Move(N[0], Q, ABytes); Result := EmuFpuLoadIEEE(Q, ABytes, V); end;
    if not Result then Bad;
  end;
begin
  if ALock or FOp16 or (FRep <> 0) then begin Bad; Exit; end;
  if AOp = $9B then Exit;
  DecodeModRM(0); LExt := FReg;
  if (LExt > 7) or (FIsReg and (FRm > 7)) then begin Bad; Exit; end;
  if FIsReg then
  begin
    I := FRm;
    if ((AOp = $D8) and (LExt in [2,3])) or ((AOp = $DD) and (LExt in [4,5])) or
       ((AOp = $DE) and (LExt = 3) and (I = 1)) or ((AOp = $DA) and (LExt = 5) and (I = 1)) then
    begin
      if not GetValue(0,A) or not GetValue(I,B) then Exit;
      CompareValues(A,B,False);
      if ((AOp = $D8) and (LExt = 3)) or ((AOp = $DD) and (LExt = 5)) or (AOp in [$DE,$DA]) then PopValue;
      if AOp in [$DE,$DA] then PopValue;
      Exit;
    end;
    if (AOp in [$DB,$DF]) and (LExt in [5,6]) then
    begin
      if not GetValue(0,A) or not GetValue(I,B) then Exit;
      CompareValues(A,B,True); if AOp = $DF then PopValue; Exit;
    end;
    case AOp of
      $D9:
        case LExt of
          0: if GetValue(I, A) then PushValue(A);
          1: if GetValue(0, A) and GetValue(I, B) then begin PutValue(I, A); PutValue(0, B); end;
          2: if I <> 0 then Bad;
          4: if I = 4 then begin if GetValue(0,A) then CompareValues(A,EmuFpuFromInt(0),False); end
             else if I in [0,1] then
             begin
               if not GetValue(0, A) then Exit;
               if I = 0 then A.Exponent := A.Exponent xor $8000 else A.Exponent := A.Exponent and $7FFF;
               PutValue(0, A);
             end else Bad;
          5: if I in [0,6] then PushValue(EmuFpuFromInt(Ord(I = 0))) else Bad;
          6: if I in [6,7] then
             begin if I = 6 then FFpu.Top := (FFpu.Top + 7) and 7 else FFpu.Top := (FFpu.Top + 1) and 7;
               FFpu.Status := FFpu.Status and not Word($0200); end else Bad;
        else Bad;
        end;
      $DB: if (LExt = 4) and (I in [2,3]) then
        begin if I = 3 then EmuFpuInit(FFpu) else FFpu.Status := FFpu.Status and not Word($80FF); end else Bad;
      $DF: if (LExt = 4) and (I = 0) then SetReg(0, 2, StatusWord) else Bad;
      $DD: case LExt of
        0: FFpu.Tags[Slot(I)] := 3;
        2,3: if GetValue(0, A) then begin PutValue(I, A); if LExt = 3 then PopValue; end;
      else Bad;
      end;
      $D8,$DC,$DE:
        begin
          K := LExt; J := 0; LPop := AOp = $DE;
          if AOp = $D8 then begin if not GetValue(0,A) or not GetValue(I,B) then Exit; end
          else
          begin
            J := I; if not GetValue(I,A) or not GetValue(0,B) then Exit;
            if K in [4..7] then K := K xor 1;
          end;
          if not EmuFpuExactBinary(K,A,B,FFpu.Control,C) then begin Bad; Exit; end;
          PutValue(J,C); if LPop then PopValue;
        end;
    else Bad;
    end;
    Exit;
  end;
  if AOp in [$D8,$DA,$DC,$DE] then
  begin
    W := 4; if AOp = $DC then W := 8 else if AOp = $DE then W := 2;
    if not GetValue(0,A) or not ReadValue(W,AOp in [$DA,$DE],B) then Exit;
    if LExt in [2,3] then begin CompareValues(A,B,False); if LExt = 3 then PopValue; Exit; end;
    if not EmuFpuExactBinary(LExt,A,B,FFpu.Control,C) then begin Bad; Exit; end;
    PutValue(0,C); Exit;
  end;
  if (AOp = $D9) and (LExt in [5,7]) then
  begin
    if LExt = 7 then
    begin U := FFpu.Control; Move(U,M[0],2); WriteNumeric(M,2); end
    else
    begin
      M := ReadNumeric(2); U := 0; Move(M[0],U,2);
      if ((U and $7F) <> $7F) or ((U and not UInt64($1F7F)) <> 0) or ((U and $300) = $100) then begin Bad; Exit; end;
      FFpu.Control := Word(U);
    end;
    Exit;
  end;
  if (AOp = $DD) and (LExt = 7) then
  begin U := StatusWord; Move(U,M[0],2); WriteNumeric(M,2); Exit; end;
  LInt := AOp in [$DB,$DF]; LStore := LExt in [2,3]; LPop := LExt = 3;
  W := 4;
  if AOp = $DD then W := 8 else if AOp = $DF then W := 2;
  if (AOp = $DB) and (LExt in [5,7]) then begin W := 10; LInt := False; LStore := LExt = 7; LPop := LStore; end
  else if (AOp = $DF) and (LExt in [5,7]) then begin W := 8; LStore := LExt = 7; LPop := LStore; end
  else if not (LExt in [0,2,3]) then begin Bad; Exit; end;
  if not LStore then
  begin if ReadValue(W,LInt,A) then PushValue(A); Exit; end;
  if not GetValue(0,A) then Exit;
  if LInt then
  begin
    if not EmuFpuToInt(A,S) or ((W = 2) and ((S < -32768) or (S > 32767))) or
      ((W = 4) and ((S < Low(Integer)) or (S > High(Integer)))) then begin Bad; Exit; end;
    Move(S,M[0],W);
  end else if W = 10 then Move(A,M[0],10)
  else
  begin if not EmuFpuStoreIEEE(A,W,U) then begin Bad; Exit; end; Move(U,M[0],W); end;
  WriteNumeric(M,W); FFpu.Status := FFpu.Status and not Word($0200);
  if LPop then PopValue;
end;

procedure TEmu64.Step0F(ALock: Boolean);
var
  LOp: Cardinal;
  LSz, LCount: Integer;
  I: Cardinal;
  A, B, LVal, LHi: UInt64;
begin
  LOp := Fetch8;
  if not FOp16 and (FRep = 0) then
  begin
    if LOp in [$38,$3A] then begin StepSha(LOp, ALock); Exit; end;
    if StepMmx(LOp, ALock) then Exit;
  end;

  LSz := OpSize;
  if LOp = $70 then
  begin
    if ALock or (FOp16 = (FRep <> 0)) then
    begin FStop := esBadInstruction; FNote := 'unsupported packed shuffle prefix'; Exit; end;
    StepSse(LOp);
    Exit;
  end;
  if EmuIsPackedOp(LOp) or (LOp in [$38, $3A, $71..$73]) then
  begin
    if ALock or not FOp16 or (FRep <> 0) then
    begin FStop := esBadInstruction; FNote := 'unsupported packed instruction prefix'; Exit; end;
    StepSse(LOp);
    Exit;
  end;
  if (LOp in [$10..$17, $28, $29, $54..$57, $60..$62, $68..$6A, $6C..$6F, $70..$76, $7E, $7F, $D4, $D6, $D7, $DB, $DF, $EB, $EF, $F8..$FE]) then
    if StepSse(LOp) then Exit;
  case LOp of
    $0B: begin FStop := esBadInstruction; FNote := 'ud2'; end;
    $05: HandleSyscall;
    $18..$1E: begin DecodeModRM(0); end;
    $1F:
      begin
        DecodeModRM(0);
        if (FReg and 7) <> 0 then
        begin
          FStop := esBadInstruction;
          FNote := '0F 1F: unsupported extension';
        end;
      end;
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
        if LCount > LSz * 8 then
        begin FStop := esBadInstruction; FNote := 'undefined double shift count'; Exit; end;
        A := GetRM(LSz);
        B := GetReg(FReg, LSz);
        if LCount <> 0 then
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
          LocalMul64(A, B, True, LVal, LHi);
          CF := LocalSignedMulOverflow(LVal, LHi);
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
        if (LOp = $BC) and (FRep = 1) then
        begin
          if ALock then begin FStop := esBadInstruction; FNote := 'LOCK with TZCNT'; Exit; end;
          I := 0; CF := A = 0;
          if CF then I := LSz * 8
          else while ((A shr I) and 1) = 0 do Inc(I);
          ZF := I = 0; SetReg(FReg, LSz, I); Exit;
        end;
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
        if LSz = 2 then begin FStop := esBadInstruction; FNote := 'undefined 16-bit bswap'; Exit; end;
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
  LPrefix, LLock: Boolean;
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
  LLock := False;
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
      $2E, $36, $3E, $26: ;
      $F0: LLock := True;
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
  if LOp in [$C4,$C5] then begin StepVex(LOp, LLock); Exit; end;
  if LOp = $62 then begin StepEvex(LLock); Exit; end;
  if LOp in [$9B,$D8..$DF] then begin StepFpu(LOp, LLock); Exit; end;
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
          Step0F(LLock)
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
        if LSz = 8 then begin LocalMul64(A, B, True, LVal, LHi); CF := LocalSignedMulOverflow(LVal, LHi); end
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
        if FIsReg then begin FStop := esBadInstruction; FNote := 'LEA requires a memory operand'; Exit; end;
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
    $90:
      if FRexB then
      begin
        A := GetReg(0, LSz);
        SetReg(0, LSz, GetReg(8, LSz));
        SetReg(8, LSz, A);
      end;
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
    $9C: Push(FlagsValue);
    $9D: SetFlagsValue(Pop);
    $9E:
      begin
        A := (R[0] shr 8) and $FF;
        CF := (A and 1) <> 0; PF := (A and 4) <> 0; AF := (A and $10) <> 0;
        ZF := (A and $40) <> 0; SF := (A and $80) <> 0;
      end;
    $9F: R[0] := (R[0] and not UInt64($FF00)) or ((FlagsValue and $FF) shl 8);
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
        if (FReg and 7) <> 0 then begin FStop := esBadInstruction; FNote := 'unsupported MOV immediate extension'; Exit; end;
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
                LocalMul64(R[0], A, (FReg and 7) = 5, LVal, LHi);
                R[0] := LVal; R[2] := LHi;
                if (FReg and 7) = 4 then CF := LHi <> 0 else CF := LocalSignedMulOverflow(LVal, LHi);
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
      if FSteps >= FMaxSteps then begin FStop := esMaxSteps; Break; end;
      if (AMaxMilliseconds = 0) or (((FSteps and $3FF) = 0) and (GetTickCount64 >= FDeadline)) then
      begin FStop := esTimeLimit; Break; end;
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
        if FSteps < FMaxSteps then Inc(FSteps);
        Continue;
      end;
      FStart := FRip;
      if Mapped(FRip) then RequireAccess(FRip, epaExecute);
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
        RecordAudit(eakWatch, LWatchText);
        Inc(FWatchCount);
      end;
      if (FStubs <> nil) and FStubs.ContainsKey(FRip) then
      begin
        RequireAccess(FRip, epaExecute);
        R[0] := FStubs[FRip];
        FRip := ReadN(R[4], 8);
        R[4] := R[4] + 8;
        Inc(FSteps);
        Continue;
      end;
      Step;
      if FSteps < FMaxSteps then Inc(FSteps);
      if FStop <> esNone then Break;
      if FSteps >= AMaxSteps then FStop := esMaxSteps
      else if ((FSteps and $FFFF) = 0) and (GetTickCount64 - LStart > AMaxMilliseconds) then FStop := esTimeLimit;
    end;
  except
    on E: EEmu64Fault do
    begin
      if E is EEmu64Hard then
      begin
        if FStop = esNone then FStop := esResourceLimit;
      end
      else FStop := esBadMemory;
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
  if FNote <> '' then AResult.Note := EmuAuditSafe(FNote);
  AResult.Steps := FSteps;
  AResult.ImageBase64 := FImageBase;
  AResult.ImageBase := Cardinal(FImageBase);
  if FStop = esTailJump then AResult.OepRVA := Cardinal(FTail - FImageBase);
  SetLength(AResult.Image, FSizeOfImage);
  SetLength(LWritten, FSizeOfImage shr PageBits);
  LCount := 0;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    LAddr := FImageBase + UInt64(I) * PageSize;
    P := FindPage(LAddr);
    if P >= 0 then
    begin
      Move(FRecs[P].Data[0], AResult.Image[I * PageSize], PageSize);
      if FRecs[P].Written then
      begin
        LWritten[LCount] := Cardinal(I) * PageSize;
        Inc(LCount);
      end;
    end;
  end;
  SetLength(LWritten, LCount);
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
  if Length(FApis) <> 0 then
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
        if LCount >= 65536 then begin AResult.ImportsTruncated := True; Break; end;
        if LCount = Length(LImports) then SetLength(LImports, LCount * 2 + 64);
        LImports[LCount].Module := FApis[K].Module;
        LImports[LCount].Name := FApis[K].Name;
        LImports[LCount].Ordinal := FApis[K].Ordinal;
        LImports[LCount].SlotRVA := Cardinal(I) * PageSize + Cardinal(J) * 8;
        Inc(LCount);
      end;
    end;
    if AResult.ImportsTruncated then Break;
  end;
  SetLength(LImports, LCount);
  AResult.Imports := LImports;
  AResult.Rax := R[0];
  AResult.ApiLog := FApiLog;
  AResult.ApiLogDropped := FApiLogDropped;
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
      if (FAllocs[I].Size > 128 * 1024 * 1024) or (LCount + Int64(FAllocs[I].Size) > 256 * 1024 * 1024) or
         (UInt64(LCount) + FAllocs[I].Size > FLimits.MaxMemoryBytes) then Continue;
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
      AResult.ApiCalls[High(AResult.ApiCalls)] := EmuAuditSafe(LNote + ' x ' + IntToStr(FApiCalls[LNote]));
    end;
  end;
end;

procedure TEmu64.PrepareRoutine(ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64);
var
  I, LReg, LDisp: Integer;
  LParts, LItem: string;
  LRva: UInt64;
begin
  CheckDeadline;
  FStubs := TDictionary<UInt64, UInt64>.Create;
  for I := 0 to Length(AStubs) div 2 - 1 do
  begin
    CheckDeadline;
    if AStubs[2 * I] >= FSizeOfImage then DenyMemory('routine stub outside image');
    RequireAccess(FImageBase + AStubs[2 * I], epaExecute);
    FStubs.AddOrSetValue(FImageBase + AStubs[2 * I], AStubs[2 * I + 1]);
  end;
  FRoutine := True;
  if ARva >= FSizeOfImage then FaultHard('routine RVA outside image');
  FWatch := TDictionary<UInt64, UInt64>.Create;
  for I := 0 to Length(Emu64Pokes) div 2 - 1 do
  begin
    CheckDeadline;
    if (FSizeOfImage < 8) or (Emu64Pokes[2 * I] > UInt64(FSizeOfImage) - 8) then
      DenyMemory('routine poke outside image');
    WriteN(FImageBase + Emu64Pokes[2 * I], 8, Emu64Pokes[2 * I + 1]);
  end;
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
    if (LRva >= FSizeOfImage) or (LReg < -1) or (LReg > 15) then FaultHard('invalid watch configuration');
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
  CheckDeadline;
end;

function Emu64CallRoutine(const AFile: TBytes; ARva: Cardinal; const AArgs: array of UInt64; const AStubs: array of UInt64; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu64;
begin
  AResult := Default(TEmuResult);
  AResult.Diagnostics.Version := EmuDiagnosticsVersion;
  AResult.Diagnostics.Mode := eamRoutine64;
  AResult.Diagnostics.LastPhase := eapValidation;
  if not EmuValidateImage(AFile, True, ALimits, AResult.Stop, AResult.Note) then Exit(False);
  AResult.Diagnostics.LastPhase := eapLoad;
  LEmu := nil;
  try
    try
      LEmu := TEmu64.Create;
      LEmu.FDiagnostics := AResult.Diagnostics;
      LEmu.SetLimits(ALimits);
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: EEmu64Hard do
      begin
        AResult.Stop := LEmu.FStop;
        if AResult.Stop = esNone then AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EEmu64Fault do
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EOutOfMemory do
      begin
        AResult.Stop := esResourceLimit;
        AResult.Note := 'host memory allocation failed during load';
        Exit(False);
      end;
      on E: Exception do
      begin
        AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('load: ' + E.ClassName + ': ' + E.Message);
        Exit(False);
      end;
    end;
    AResult.EntryRVA := ARva;
    try
      LEmu.FDiagnostics.LastPhase := eapPrepare;
      LEmu.PrepareRoutine(ARva, AArgs, AStubs);
      LEmu.FDiagnostics.LastPhase := eapRun;
      LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
      LEmu.FDiagnostics.RunCompleted := True;
      LEmu.FDiagnostics.RunStop := LEmu.FStop;
      LEmu.FDiagnostics.LastPhase := eapCollect;
      LEmu.Collect(AResult);
      Result := AResult.Stop = esDone;
    except
      on E: Exception do
      begin
        AResult := Default(TEmuResult);
        if E is EEmu64Hard then
        begin
          AResult.Stop := LEmu.FStop;
          if AResult.Stop = esNone then AResult.Stop := esResourceLimit;
        end
        else AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('analysis stopped: ' + E.Message);
        AResult.ApiLog := LEmu.FApiLog;
        AResult.ApiLogDropped := LEmu.FApiLogDropped;
        Result := False;
      end;
    end;
  finally
    try
      if LEmu <> nil then LEmu.CollectDiagnostics(AResult);
    finally
      LEmu.Free;
    end;
  end;
end;

function Emu64Capture(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu64;
  LEntry: Cardinal;
begin
  AResult := Default(TEmuResult);
  AResult.Diagnostics.Version := EmuDiagnosticsVersion;
  AResult.Diagnostics.Mode := eamCapture64;
  AResult.Diagnostics.LastPhase := eapValidation;
  if not EmuValidateImage(AFile, True, ALimits, AResult.Stop, AResult.Note) then Exit(False);
  AResult.Diagnostics.LastPhase := eapLoad;
  LEmu := nil;
  try
    try
      LEmu := TEmu64.Create;
      LEmu.FDiagnostics := AResult.Diagnostics;
      LEmu.SetLimits(ALimits);
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: EEmu64Hard do
      begin
        AResult.Stop := LEmu.FStop;
        if AResult.Stop = esNone then AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EEmu64Fault do
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EOutOfMemory do
      begin
        AResult.Stop := esResourceLimit;
        AResult.Note := 'host memory allocation failed during load';
        Exit(False);
      end;
      on E: Exception do
      begin
        AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('load: ' + E.ClassName + ': ' + E.Message);
        Exit(False);
      end;
    end;
    LEntry := Cardinal(LEmu.FRip - LEmu.FImageBase);
    AResult.EntryRVA := LEntry;
    try
      LEmu.FDiagnostics.LastPhase := eapPrepare;
      LEmu.PrepareRoutine(LEntry, [], []);
      LEmu.FCapOn := True;
      LEmu.FDiagnostics.LastPhase := eapRun;
      LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
      LEmu.FDiagnostics.RunCompleted := True;
      LEmu.FDiagnostics.RunStop := LEmu.FStop;
      LEmu.FDiagnostics.LastPhase := eapCaptureFinalize;
      if not (LEmu.FStop in [esMemoryProtection, esPolicyDenied, esUnknownApi, esResourceLimit]) then LEmu.FinishCaptures;
      LEmu.FDiagnostics.LastPhase := eapCollect;
      LEmu.Collect(AResult);
      AResult.Captures := LEmu.FCaptures;
      AResult.CaptureNotes := LEmu.FCaptureNotes;
      Result := (Length(AResult.Captures) > 0) and not (AResult.Stop in [esMemoryProtection, esPolicyDenied, esUnknownApi, esResourceLimit]);
    except
      on E: Exception do
      begin
        AResult := Default(TEmuResult);
        if E is EEmu64Hard then
        begin
          AResult.Stop := LEmu.FStop;
          if AResult.Stop = esNone then AResult.Stop := esResourceLimit;
        end
        else AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('analysis stopped: ' + E.Message);
        AResult.ApiLog := LEmu.FApiLog;
        AResult.ApiLogDropped := LEmu.FApiLogDropped;
        Result := False;
      end;
    end;
  finally
    try
      if LEmu <> nil then LEmu.CollectDiagnostics(AResult);
    finally
      LEmu.Free;
    end;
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
  AResult.Diagnostics.Version := EmuDiagnosticsVersion;
  AResult.Diagnostics.Mode := eamUnpack64;
  AResult.Diagnostics.LastPhase := eapValidation;
  if not EmuValidateImage(AFile, True, ALimits, AResult.Stop, AResult.Note) then Exit(False);
  AResult.Diagnostics.LastPhase := eapLoad;
  LEmu := nil;
  try
    try
      LEmu := TEmu64.Create;
      LEmu.FDiagnostics := AResult.Diagnostics;
      LEmu.SetLimits(ALimits);
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 64 bit PE image';
        Exit(False);
      end;
    except
      on E: EEmu64Hard do
      begin
        AResult.Stop := LEmu.FStop;
        if AResult.Stop = esNone then AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EEmu64Fault do
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EOutOfMemory do
      begin
        AResult.Stop := esResourceLimit;
        AResult.Note := 'host memory allocation failed during load';
        Exit(False);
      end;
      on E: Exception do
      begin
        AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('load: ' + E.ClassName + ': ' + E.Message);
        Exit(False);
      end;
    end;
    AResult.EntryRVA := LE32(AFile, Integer(LE32(AFile, $3C)) + 24 + 16);
    try
      LEmu.FDiagnostics.LastPhase := eapRun;
        LEmu.Run(ALimits.MaxSteps, ALimits.MaxMilliseconds);
      LEmu.FDiagnostics.RunCompleted := True;
      LEmu.FDiagnostics.RunStop := LEmu.FStop;
      LEmu.FDiagnostics.LastPhase := eapCollect;
      LEmu.Collect(AResult);
      Result := AResult.Stop = esTailJump;
    except
      on E: Exception do
      begin
        AResult := Default(TEmuResult);
        AResult.Stop := esInternalError;
        AResult.Note := EmuAuditSafe('analysis: ' + E.ClassName + ': ' + E.Message);
        AResult.ApiLog := LEmu.FApiLog;
        AResult.ApiLogDropped := LEmu.FApiLogDropped;
        Result := False;
      end;
    end;
  finally
    try
      if LEmu <> nil then LEmu.CollectDiagnostics(AResult);
    finally
      LEmu.Free;
    end;
  end;
end;

end.
