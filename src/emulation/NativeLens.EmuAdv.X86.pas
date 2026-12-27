// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.EmuAdv.X86;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}   // range checks stay ON in the product (an index outside an array stops the run with an exception, EmuUnpackImage turns it into "not unpacked"); overflow checks are off on purpose: the arithmetic of the processor wraps around

// An interpreter for 32 bit x86 code, to unpack packed programs WITHOUT running them on the processor.
//
// What it is: the bytes of the packed file are mapped as a PE image into a memory of its own (pages made here, nothing of the real process), and the instructions of the packer's
// loader are carried out one by one by this unit (registers, flags and memory are Pascal variables). What the packed file does ends in a jump into the code that it has just written
// (the "tail jump", the original entry point); the memory at that moment is the unpacked program.
// What it is not: nothing of the file runs on the processor. Calls into Windows (kernel32 and others) are not made: the few that a loader needs (VirtualAlloc,
// LoadLibrary, GetProcAddress, GetModuleHandle, ExitProcess ...) are answered by this unit with made-up values and the others stop the run. No file, no registry, no network, no
// other process is touched. The run ends after a number of steps and a time limit; every fault (unknown instruction, memory that is not there) ends it with a note.
//
// The imports: the import directory of the packed file is filled with addresses in a made-up range (one per function); when the loader fills the table of the original program with
// the results of GetProcAddress the table holds these addresses, and after the run they are turned into the list of imports of the unpacked program (module, function, address of the slot).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils, Winapi.Windows{$ENDIF}, NativeLens.EmuAdv.Numeric, NativeLens.EmuAdv.Windows;   // Winapi.Windows: GetTickCount64 (FPC has it in SysUtils)

type
  TEmuStop = (esNone, esTailJump, esMaxSteps, esTimeLimit, esBadInstruction, esBadMemory, esUnknownApi, esExit, esDone, esPolicyDenied, esResourceLimit, esInvalidImage, esInternalError, esMemoryProtection);

  TEmuPageAccess = (epaRead, epaWrite, epaExecute);
  TEmuPageRights = set of TEmuPageAccess;
  TEmuVirtualRegion = record
    First, Limit: UInt64;
  end;

  TEmuImport = record
    Module, Name: string;
    Ordinal: Integer;
    SlotRVA: Cardinal;
  end;

  TEmuRegion = record
    Base: UInt64;
    Data: TBytes;
  end;

  TEmuAnalysisMode = (eamUnpack32, eamUnpack64, eamRoutine64, eamCapture64);
  TEmuAnalysisPhase = (eapValidation, eapLoad, eapPrepare, eapRun, eapCaptureFinalize, eapCollect);
  TEmuAuditKind = (eakApiDispatch, eakApiArguments, eakSyscall, eakGuestDiagnostic,
    eakSetup, eakCapture, eakWatch, eakTerminal);

  TEmuAuditEvent = record
    Sequence: UInt64;
    Kind: TEmuAuditKind;
    Phase: TEmuAnalysisPhase;
    Step: Int64;
    Stop: TEmuStop;
    MessageText: string;
  end;

  TEmuDiagnostics = record
    Version: Cardinal;
    Mode: TEmuAnalysisMode;
    LastPhase: TEmuAnalysisPhase;
    Events: TArray<TEmuAuditEvent>;
    EventCounts: array[TEmuAuditKind] of UInt64;
    EventsSeen: UInt64;
    StepsObserved: Int64;
    RunCompleted: Boolean;
    RunStop: TEmuStop;
    BudgetedMemoryBytes: UInt64;
    AllocationRequests, ModuleTokens, ApiSymbols, LocalSlotsAllocated: Cardinal;
    ApiLookupWork, ModuleLookupWork: UInt64;
  end;

  TEmuResult = record
    Stop: TEmuStop;
    Note: string;
    Steps: Int64;
    ImageBase: Cardinal;
    ImageBase64: UInt64;         // the base of the image of a 64 bit file (ImageBase holds the low 32 bits)
    EntryRVA: Cardinal;          // the entry point of the packed file
    OepRVA: Cardinal;            // where the unpacked program starts (the tail jump), 0 if none
    Image: TBytes;               // the memory of the image after the run, byte index = RVA, up to SizeOfImage
    Imports: TArray<TEmuImport>;
    Written: TArray<Cardinal>;   // RVAs of the pages that the run wrote inside the image (4 KB each)
    Trace: TArray<Cardinal>;     // the addresses of the last 256 instructions, the oldest first (to see why a run ended)
    Heap: TArray<TEmuRegion>;    // routine runs (64 bit): the memory the run allocated, as it is after the run
    ApiCalls: TArray<string>;    // routine runs (64 bit): unsupported calls, module!name x count
    Rax: UInt64;                 // routine runs (64 bit): the value the routine returned
    Regs: TArray<UInt64>;        // routine runs (64 bit): rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15 and rip at the end
    ReadLog: TArray<string>;     // routine runs (64 bit): the first 600 reads of the made-up module list (offset from its start, size, value, instruction address)
    Captures: TArray<TBytes>;    // capture runs (64 bit): programs (PE files) that the run built in memory, as they were before the run wiped or ended them
    CaptureNotes: TArray<string>; // one text for each capture: where it lay, which layout, how big
    ApiLog: TArray<string>;      // bounded chronological API/diagnostic events, all modes
    ApiLogDropped: UInt64;       // additional events not retained
    ImportsTruncated: Boolean;
    Diagnostics: TEmuDiagnostics;
  end;

// The limits of a run. The defaults are meant for the programs of today; NativeLens.Delphi.EmuLimits reads them from the environment so that they can be raised (or lowered)
// without a new build: a larger image, a longer run, more memory.
type
  TEmuLimits = record
    MaxSteps: Int64;            // instructions
    MaxMilliseconds: Cardinal;  // time of the run (the interpreter looks at the clock every 65536 instructions)
    MaxImageBytes: Cardinal;    // the largest SizeOfImage that is accepted (a changed or damaged header can ask for much more than a program needs)
    MaxMemoryBytes: Cardinal;   // all memory of the run: image, stack and what the loader allocates
  end;

// 250 million steps, 20 seconds, images up to 64 MB, 768 MB of memory
function EmuDefaultLimits: TEmuLimits;

// Runs the packed PE file (32 bit). Ok is True when the run ended in a tail jump (Stop = esTailJump).
function EmuUnpack(const AFile: TBytes; AMaxSteps: Int64; AMaxMilliseconds: Cardinal; out AResult: TEmuResult): Boolean; overload;
function EmuUnpack(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean; overload;

function EmuStopText(AStop: TEmuStop): string;
function EmuSectionRights(AFlags: Cardinal): TEmuPageRights;
function EmuDecodeProtection(AProtection: Cardinal; out ARights: TEmuPageRights): Boolean;
function EmuEncodeProtection(ARights: TEmuPageRights): Cardinal;
function EmuAccessName(AAccess: TEmuPageAccess): string;

const
  EmuDiagnosticsVersion = 1;
  EmuMaxAuditEvents = 8192;
  EmuMaxInputBytes = 256 * 1024 * 1024;
  EmuMaxImportSlots = 8192;
  EmuMaxApiSymbols = 40000;
  EmuMaxApiLookupWork = 8 * 1024 * 1024;
  EmuSetupMilliseconds = 5000;
  EmuMaxModules = 4096;
  EmuMaxModuleLookupWork = 1024 * 1024;
  EmuMaxAllocationRequests = 4096;
  EmuMaxLocalSlots = 4096;
  EmuModuleTokenBase = $10000000;
  EmuModuleTokenStride = $10000;

const
  EmuLocalStringLimit = 512;

type
  TEmuAsciiBuffer = array[0..EmuLocalStringLimit - 1] of Word;
  TEmuLocalRect = array[0..3] of Integer;
  TEmuLocalTime = array[0..7] of Word;
  TEmuPacked128 = array[0..15] of Byte;

function EmuEvexForm(AMap, APrefix, AOp, AWidth: Cardinal; AWord: Boolean;
  out AImmediate, AMove, AStore, AAligned: Boolean): Boolean;
function EmuIsPacked3AOp(AOp: Cardinal): Boolean;
function EmuPacked3AResult(AOp, AImm: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
function EmuPackedImmediateShift(AOp, AExtension, AImm: Cardinal; const A: TEmuPacked128;
  out ADest: TEmuPacked128): Boolean;
function EmuIsPacked38Op(AOp: Cardinal): Boolean;
function EmuPacked38SourceBytes(AOp: Cardinal): Integer;
function EmuPackedTestFlags(const A, B: TEmuPacked128): Cardinal;
function EmuPacked38Result(AOp: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
function EmuPackedShuffle(ARep: Integer; AImm: Cardinal; const B: TEmuPacked128): TEmuPacked128;
function EmuRtlEpochBase(const AName: string): UInt64;
function EmuIsPackedOp(AOp: Cardinal): Boolean;
function EmuPackedResult(AOp: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
function EmuIsCharApi(const AName: string): Boolean;
function EmuIsCharBufferApi(const AName: string): Boolean;
function EmuAsciiCase(AValue: Word; AUpper: Boolean): Word;
function EmuCompareAscii(const A, B: TEmuAsciiBuffer; ACount, BCount: Integer; AIgnoreCase: Boolean): Cardinal;
function EmuEvalCharApi(const AName: string; AValue: Cardinal; out AResult: Cardinal): Boolean;

function EmuRectApiArgs(const AName: string): Integer;
function EmuEvalRectApi(const AName: string; const A, B: TEmuLocalRect;
  AX, AY: Integer; out ADest: TEmuLocalRect; out AWrite: Boolean): Cardinal;
function EmuCompareFileTime(A, B: UInt64): Cardinal;
function EmuCalendarApiArgs(const AName: string): Integer;
function EmuIsRtlCalendar(const AName: string): Boolean;
function EmuTimeToTicks(const ATime: TEmuLocalTime; out ATicks: UInt64): Boolean;
function EmuTicksToTime(ATicks: UInt64; out ATime: TEmuLocalTime): Boolean;

function EmuModuleTokenIndex(AToken: UInt64; ACount: Integer): Integer;
function EmuMulDiv32(ANumber, ANumerator, ADenominator: Cardinal): Cardinal;

function EmuRawCopySize(AFileSize: UInt64; AHeaders, AFileAlign, AVirtualSize, ARawAt, ARawSize: Cardinal;
  out ACopy: Cardinal; out AWarning: string): Boolean;
function EmuValidateImage(const AFile: TBytes; AIs64: Boolean; const ALimits: TEmuLimits;
  out AStop: TEmuStop; out ANote: string): Boolean;

function EmuExternalApiCategory(const AModule, AName: string): string;
function EmuIsCoreModule(const AModule: string): Boolean;
function EmuApiPolicyStop(const AModule, AName: string; AOrdinal: Integer; out ANote: string): TEmuStop;
function EmuImportPolicyStop(const AModule, AName: string; AOrdinal: Integer; AIs64, ARoutine: Boolean; out ANote: string): TEmuStop;
function EmuAuditSafe(const AText: string): string;
procedure EmuAppendAudit(var ALog: TArray<string>; var ADropped: UInt64; const AText: string);
procedure EmuAppendTerminalAudit(var ALog: TArray<string>; var ADropped: UInt64; const AText: string);

procedure EmuRecordAudit(var ADiagnostics: TEmuDiagnostics; var ALog: TArray<string>;
  var ADropped: UInt64; AKind: TEmuAuditKind; AStep: Int64; AStop: TEmuStop; const AText: string);
function EmuDiagnosticSummaryJson(const AResult: TEmuResult): string;

implementation

const
  PageBits = 12;
  PageSize = 4096;
  PageCount = 1 shl 20;            // 4 GB of address space in pages
  FakeApiBase = $7F000000;         // made-up addresses of the functions of Windows
  FakeApiLimit = $7F100000;
  StackTop = $0013F000;
  StackSize = $00100000;
  TebBase = $7FFDE000;
  PebBase = $7FFDF000;
  HeapBase = $20000000;            // where VirtualAlloc puts memory that is not asked for at an address
  SehReturn = $7F0FFFE0;           // where a handler of an exception returns to
  SelfHandle = $00000F10;          // the made-up handle of the file of the program itself
  ReturnStub = $10000800;          // the made-up return address of the entry point: an address inside the made-up kernel32 (the first module, see Load): a loader that scans down from its return address for the 'MZ' of kernel32 finds it

type
  EEmuFault = class(Exception);
  EEmuHard = class(EEmuFault);        // a limit of the run: no exception of the program is made of it

  TEmuApi = record
    Module, Name: string;
    Ordinal: Integer;
  end;

  TEmu = class
  private
    FPages: array of TBytes;
    FPageRights: array of TEmuPageRights;
    FWritten: array of Boolean;
    FWrittenBytes: array of TBytes;   // per page, made at the first write: which bytes the run wrote
    FOwn: array of Boolean;           // page of the image (the packer's own sections and the space the unpacked program is written to)
    R: array[0..7] of Cardinal;
    FEip: Cardinal;
    CF, PF, AF, ZF, SF, OF_, DF: Boolean;
    FImageBase, FSizeOfImage: Cardinal;
    FWindows: TEmuWindows;
    FWindowsWork: Cardinal;
    FWindowsModules: Integer;
    FSelf: TBytes;                    // the file that is analysed: the program can read it through the made-up handle SelfHandle (read only)
    FSelfPos: Int64;
    FSelfOpen: Boolean;
    FTlsBase, FTlsNext: Cardinal;     // slots of TlsAlloc (one page of the made-up machine)
    FBaseModules, FBaseApis: Integer;  // what Load made up before the program ran (not counted in the diagnostics)
    FStop: TEmuStop;
    FNote: string;
    FSteps: Int64;
    // delay loops (see LoopWatch)
    FWriteCount: Cardinal;
    FLoopHead, FLoopTail, FLoopWrites: Cardinal;
    FReadCount, FLoopReads: Cardinal;
    FLoopHits: Integer;
    FLoopStep0: Int64;
    FLoopRegs: array[0..2, 0..7] of Cardinal;
    FLoopAddrs: TArray<Cardinal>;
    FLoopSkips: Integer;
    FLoopSkipped: Int64;
    FTailTarget: Cardinal;
    FEsp0: Cardinal;                  // the stack pointer at the start: the loader has finished when the stack is balanced again
    FMappedBytes: Cardinal;
    FLimits: TEmuLimits;
    FMaxSteps: Int64;
    FDeadline: UInt64;
    FApiLookupWork: UInt64;
    FModuleLookupWork: UInt64;
    FAllocationRequests: Integer;
    FHeaders: Cardinal;
    FVirtualRegions: array of TEmuVirtualRegion;
    FImportsIncomplete: Boolean;
    FTrace: array[0..255] of Cardinal;
    FFaultAddr: Cardinal;
    FFaultWrite: Boolean;
    FExcCount: Integer;
    FSehCtx: array of Cardinal;       // contexts of the exceptions that are being handled
    FSehHead: array of Cardinal;
    FEarlyTarget: Cardinal;
    FEarlySteps: Int64;           // the first jump into written code with an unbalanced stack (a second stage of the packer), used when no balanced one comes
    FStageLo, FStageHi: Cardinal;  // the second stage of the loader that the run entered (code that ends in popad, popf, jmp): the jumps inside it are not the start of the program
    FTrapDelay: Integer;          // instructions until the single-step exception after a popf that set the trap flag
    FInCall: Boolean;             // the jump that follows is the call of a routine: the target is not the start of the program
    FStageTarget: Cardinal;       // where the second stage was entered: the answer when the run ends inside it
    FApis: array of TEmuApi;
    FApiIdx: array of Integer;       // hash index of FApis (slot holds the index + 1, 0 = empty)
    FApiIdxCount: Integer;           // the number of entries of FApis that the index holds
    FApiLog: TArray<string>;
    FApiLogDropped: UInt64;
    FDiagnostics: TEmuDiagnostics;
    FLastError: Cardinal;
    FModules: array of string;        // handle = $10000000 + index * $10000
    FHeapNext: Cardinal;
    FTick: Cardinal;
    // the instruction being decoded
    FOpSize16: Boolean;
    FAddr16: Boolean;                 // the prefix 67: the operand in memory is addressed as in 16 bit code
    FRep: Integer;                    // 0 none, 1 repe/rep, 2 repne
    FSeg: Integer;                    // 0 none, 1 fs
    FMod, FRegField, FRm: Integer;
    FEa: Cardinal;
    FIsReg: Boolean;
    FStart: Cardinal;
    FXmm: array[0..7] of TEmuPacked128;
    FUpperXmm: array[0..7] of TEmuPacked128;
    FUpperYmm: array[0..7] of TEmuNumeric256;
    FFpu: TEmuFpuState;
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

    procedure Fault(const AText: string);
    procedure FaultHard(const AText: string);
    procedure RecordAudit(AKind: TEmuAuditKind; const AText: string);
    procedure CollectDiagnostics(var AResult: TEmuResult);
    procedure DenyMemory(const AText: string);
    procedure DenyResource(const AText: string);
    procedure ResourceLimit(const AText: string);
    procedure ChargeAllocation;
    procedure CheckDeadline;
    function DeliverException(ACode, AAddress, AContextEip: Cardinal; AParams: Integer; AInfo0, AInfo1: Cardinal): Boolean;
    procedure ReturnFromHandler;
    function PageOf(AAddr: Cardinal): Integer; inline;
    procedure MapPages(AAddr, ASize: Cardinal; AOwn: Boolean);
    function Mapped(AAddr: Cardinal): Boolean;
    function RequireAccess(AAddr: Cardinal; AAccess: TEmuPageAccess): Integer;
    procedure CheckSpan(AAddr: Cardinal; ASize: Integer);
    procedure SetPageRights(AAddr: Cardinal; ASize: Cardinal; ARights: TEmuPageRights);
    procedure TrackVirtualRegion(AAddr, ASize: Cardinal);
    function ProtectVirtualRegion(AAddr, ASize: Cardinal; AProtection: Cardinal; AOld: Cardinal): Cardinal;
    function ImageWritten: Boolean;
    function Read8(AAddr: Cardinal): Cardinal;
    function Read16(AAddr: Cardinal): Cardinal;
    function Read32(AAddr: Cardinal): Cardinal;
    function ReadN(AAddr: Cardinal; ASize: Integer): Cardinal;
    procedure Write8(AAddr: Cardinal; AValue: Cardinal);
    procedure WriteN(AAddr: Cardinal; ASize: Integer; AValue: Cardinal);
    function Fetch8: Cardinal;
    function Fetch16: Cardinal;
    function Fetch32: Cardinal;
    function GetReg(AIndex, ASize: Integer): Cardinal;
    procedure SetReg(AIndex, ASize: Integer; AValue: Cardinal);
    procedure DecodeModRM(ADispScale: Integer = 1);
    function GetRM(ASize: Integer): Cardinal;
    procedure SetRM(ASize: Integer; AValue: Cardinal);
    procedure Push(AValue: Cardinal);
    function Pop: Cardinal;
    function Mask(ASize: Integer): Cardinal; inline;
    function SignBit(ASize: Integer): Cardinal; inline;
    procedure SetSZP(AResult: Cardinal; ASize: Integer);
    function Alu(AOp: Integer; A, B: Cardinal; ASize: Integer): Cardinal;
    function ShiftOp(AOp: Integer; A: Cardinal; ACount: Integer; ASize: Integer): Cardinal;
    function Cond(ACode: Integer): Boolean;
    function FlagsValue: Cardinal;
    procedure SetFlagsValue(AValue: Cardinal);
    procedure Jump(ATarget: Cardinal);
    function PeekByte(AAddr: Cardinal): Cardinal;
    function ReturnIsJump(ATarget: Cardinal): Boolean;
    function SecondStage(ATarget: Cardinal; out AEnd: Cardinal): Boolean;
    procedure StringOp(AOpcode: Cardinal);
    procedure Step;
    procedure Step0F(ALock: Boolean);
    function StepPacked(AOp: Cardinal; ALock: Boolean): Boolean;
    procedure CheckLocalSpan(AAddr: Cardinal; ASize: Integer; AAccess: TEmuPageAccess);
    function ReadLocalRect(AAddr: Cardinal): TEmuLocalRect;
    procedure WriteLocalRect(AAddr: Cardinal; const ARect: TEmuLocalRect);
    function ReadLocalFileTime(AAddr: Cardinal): UInt64;
    function LocalRectApi(const AName: string; A1, A2, A3, A4: Cardinal): Cardinal;
    procedure CheckLocalWrites(A1: Cardinal; S1: Integer; A2: Cardinal; S2: Integer);
    function LocalCalendarApi(const AName: string; A1, A2, A3: Cardinal): Cardinal;
    function LocalCharBufferApi(const AName: string; AAddr: Cardinal; ACount: Cardinal): Cardinal;
    function ReadLocalOrdinal(AAddr: Cardinal; ACount: Integer; out ABuffer: TEmuAsciiBuffer): Integer;
    function LocalCompareOrdinal(A1, A2, A3, A4: Cardinal): Cardinal;
    function BudgetedMemory: UInt64;
    function WindowsRead(AAddress: UInt64): Cardinal;
    procedure WindowsWrite(AAddress: UInt64; AValue: Cardinal);
    procedure WindowsCheck(AAddress: UInt64; ASize: Integer; AWrite: Boolean);
    function WindowsAlloc(ASize: UInt64): UInt64;
    function DispatchWindows(const AModule, AName: string; out AResult: UInt64; out AArgs: Integer): Boolean;
    function HandleApi(AAddr: Cardinal): Boolean;
    function ModuleHandle(const AName: string): Cardinal;
    procedure LoopWatch;
    procedure LoopSkip;
    procedure MapModuleImage(AIndex: Integer);
    function ReadCString(AAddr: Cardinal; AEnd: UInt64 = 0): string;
    function NewApi(const AModule, AName: string; AOrdinal: Integer): Cardinal;
    function ApiHash(const AModule, AName: string; AOrdinal: Integer): Cardinal;
    procedure ApiIndexAdd(AIndex: Integer);
    procedure SetupImports;
    function AllocHeap(ASize: Cardinal): Cardinal;
  public
    constructor Create;
    destructor Destroy; override;
    function Load(const AFile: TBytes): Boolean;
    procedure SetLimits(const ALimits: TEmuLimits);
    property Note: string read FNote;
    procedure Run(AMaxSteps: Int64; AMaxMilliseconds: Cardinal);
    procedure Collect(var AResult: TEmuResult);
  end;

const
  ParityTable: array[0..15] of Byte = (1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1);
  // the export names of the made-up ntdll / kernel32 / kernelbase of the 32 bit machine (a loader that reads the export table of a module finds these: the functions are the made-up addresses of the calls into Windows)
  BuiltInNtNames = 'NtAllocateVirtualMemory,NtFreeVirtualMemory,NtProtectVirtualMemory,NtQueryInformationProcess,NtSetInformationThread,NtClose,NtCreateFile,NtReadFile,NtWriteFile,' +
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
  BuiltInK32Names = 'AddVectoredExceptionHandler,AllocConsole,CloseHandle,CopyFileA,CopyFileW,CreateDirectoryA,CreateDirectoryW,CreateEventA,CreateEventW,CreateFileA,CreateFileW,' +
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


function EmuStopText(AStop: TEmuStop): string;
begin
  case AStop of
    esNone: Result := 'not run';
    esTailJump: Result := 'jump into the code that the loader wrote (the unpacked program)';
    esMaxSteps: Result := 'the limit of steps was reached';
    esTimeLimit: Result := 'the time limit was reached';
    esBadInstruction: Result := 'an instruction that is not supported';
    esBadMemory: Result := 'a memory access outside of the memory that exists';
    esUnknownApi: Result := 'a call into Windows that is not answered';
    esExit: Result := 'the program ended (ExitProcess)';
    esDone: Result := 'done';
    esPolicyDenied: Result := 'external operation blocked by analysis policy';
    esResourceLimit: Result := 'resource or address limit reached';
    esInvalidImage: Result := 'invalid or unsupported PE image';
    esInternalError: Result := 'internal analysis error';
    esMemoryProtection: Result := 'guest memory access denied by page policy';
  else
    Result := '?';
  end;
end;

function EmuDecodeProtection(AProtection: Cardinal; out ARights: TEmuPageRights): Boolean;
begin
  ARights := [];
  Result := True;
  case AProtection of
    1: ARights := [];
    2: ARights := [epaRead];
    4: ARights := [epaRead, epaWrite];
    $10: ARights := [epaExecute];
    $20: ARights := [epaExecute, epaRead];
    $40: ARights := [epaExecute, epaRead, epaWrite];
  else
    Result := False;
  end;
end;

function EmuEncodeProtection(ARights: TEmuPageRights): Cardinal;
begin
  Result := 0;
  if ARights = [] then Result := 1
  else if ARights = [epaRead] then Result := 2
  else if ARights = [epaRead, epaWrite] then Result := 4
  else if ARights = [epaExecute] then Result := $10
  else if ARights = [epaExecute, epaRead] then Result := $20
  else if ARights = [epaExecute, epaRead, epaWrite] then Result := $40;
end;

function EmuSectionRights(AFlags: Cardinal): TEmuPageRights;
begin
  Result := [];
  if (AFlags and $40000000) <> 0 then Include(Result, epaRead);
  if (AFlags and $80000000) <> 0 then Include(Result, epaWrite);
  if (AFlags and $20000000) <> 0 then Include(Result, epaExecute);
end;

function EmuAccessName(AAccess: TEmuPageAccess): string;
begin
  case AAccess of
    epaRead: Result := 'read';
    epaWrite: Result := 'write';
    epaExecute: Result := 'execute';
  else Result := 'access';
  end;
end;

function EmuIsCoreModule(const AModule: string): Boolean;
var
  M: string;
begin
  M := LowerCase(AModule);
  if (Length(M) >= 4) and (Copy(M, Length(M) - 3, 4) = '.dll') then SetLength(M, Length(M) - 4);
  Result := (M = 'kernel32') or (M = 'kernelbase') or (M = 'ntdll') or
    (M = 'msvcrt') or (M = 'ucrtbase') or (Copy(M, 1, 11) = 'api-ms-win-') or
    (Copy(M, 1, 11) = 'ext-ms-win-');
end;

function EmuAuditSafe(const AText: string): string;
var
  I: Integer;
begin
  Result := Copy(AText, 1, 1024);
  for I := 1 to Length(Result) do
    if (Ord(Result[I]) < 32) or ((Ord(Result[I]) >= $7F) and (Ord(Result[I]) <= $9F)) or
       (Ord(Result[I]) = $061C) or ((Ord(Result[I]) >= $200B) and (Ord(Result[I]) <= $200F)) or
       ((Ord(Result[I]) >= $2028) and (Ord(Result[I]) <= $202E)) or
       ((Ord(Result[I]) >= $2060) and (Ord(Result[I]) <= $206F)) or
       ((Ord(Result[I]) >= $D800) and (Ord(Result[I]) <= $DFFF)) or
       (Ord(Result[I]) = $FEFF) then
      Result[I] := '?';
end;

procedure EmuAppendAudit(var ALog: TArray<string>; var ADropped: UInt64; const AText: string);
begin
  if Length(ALog) >= EmuMaxAuditEvents then
  begin
    if ADropped < High(UInt64) then Inc(ADropped);
    Exit;
  end;
  SetLength(ALog, Length(ALog) + 1);
  ALog[High(ALog)] := EmuAuditSafe(AText);
end;

procedure EmuAppendTerminalAudit(var ALog: TArray<string>; var ADropped: UInt64; const AText: string);
begin
  if Length(ALog) < EmuMaxAuditEvents then
    EmuAppendAudit(ALog, ADropped, AText)
  else
  begin
    // Keep the terminal decision at the end of the bounded chronological log.
    ALog[High(ALog)] := EmuAuditSafe(AText);
    if ADropped < High(UInt64) then Inc(ADropped);
  end;
end;

procedure EmuRecordAudit(var ADiagnostics: TEmuDiagnostics; var ALog: TArray<string>;
  var ADropped: UInt64; AKind: TEmuAuditKind; AStep: Int64; AStop: TEmuStop; const AText: string);
var
  LIndex: Integer;
begin
  if ADiagnostics.EventsSeen < High(UInt64) then Inc(ADiagnostics.EventsSeen);
  if ADiagnostics.EventCounts[AKind] < High(UInt64) then Inc(ADiagnostics.EventCounts[AKind]);
  if (Length(ALog) >= EmuMaxAuditEvents) and (AKind <> eakTerminal) then
  begin
    if ADropped < High(UInt64) then Inc(ADropped);
    Exit;
  end;
  if AKind = eakTerminal then
    EmuAppendTerminalAudit(ALog, ADropped, AText)
  else
    EmuAppendAudit(ALog, ADropped, AText);
  if Length(ADiagnostics.Events) <> Length(ALog) then
    SetLength(ADiagnostics.Events, Length(ALog));
  LIndex := High(ALog);
  ADiagnostics.Events[LIndex].Sequence := ADiagnostics.EventsSeen;
  ADiagnostics.Events[LIndex].Kind := AKind;
  ADiagnostics.Events[LIndex].Phase := ADiagnostics.LastPhase;
  ADiagnostics.Events[LIndex].Step := AStep;
  if AKind = eakTerminal then ADiagnostics.Events[LIndex].Stop := AStop
  else ADiagnostics.Events[LIndex].Stop := esNone;
  ADiagnostics.Events[LIndex].MessageText := ALog[LIndex];
end;

function EmuDiagnosticSummaryJson(const AResult: TEmuResult): string;
const
  Names: array[TEmuAuditKind] of string = ('api_dispatch', 'api_arguments', 'syscall',
    'guest_diagnostic', 'setup', 'capture', 'watch', 'terminal');
var
  K: TEmuAuditKind;
  D: TEmuDiagnostics;
  LRunCompleted: string;
begin
  D := AResult.Diagnostics;
  if D.RunCompleted then LRunCompleted := 'true' else LRunCompleted := 'false';
  Result := '{"version":' + UIntToStr(D.Version) + ',"mode":' + IntToStr(Ord(D.Mode)) +
    ',"last_phase":' + IntToStr(Ord(D.LastPhase)) + ',"stop":' + IntToStr(Ord(AResult.Stop)) +
    ',"run_completed":' + LRunCompleted + ',"run_stop":' + IntToStr(Ord(D.RunStop)) +
    ',"steps_observed":' + IntToStr(D.StepsObserved) + ',"budgeted_memory_bytes":' + UIntToStr(D.BudgetedMemoryBytes) +
    ',"allocation_requests":' + UIntToStr(D.AllocationRequests) + ',"module_tokens":' + UIntToStr(D.ModuleTokens) +
    ',"api_symbols":' + UIntToStr(D.ApiSymbols) + ',"local_slots_allocated":' + UIntToStr(D.LocalSlotsAllocated) +
    ',"api_lookup_work":' + UIntToStr(D.ApiLookupWork) + ',"module_lookup_work":' + UIntToStr(D.ModuleLookupWork) +
    ',"events_seen":' + UIntToStr(D.EventsSeen) + ',"events_retained":' + IntToStr(Length(D.Events)) +
    ',"events_dropped":' + UIntToStr(AResult.ApiLogDropped) + ',"event_counts":{';
  for K := Low(TEmuAuditKind) to High(TEmuAuditKind) do
  begin
    if K <> Low(TEmuAuditKind) then Result := Result + ',';
    Result := Result + '"' + Names[K] + '":' + UIntToStr(D.EventCounts[K]);
  end;
  Result := Result + '}}';
end;

function EmuExternalApiCategory(const AModule, AName: string): string;
var
  M, N: string;
  function Prefix(const AValue, APrefix: string): Boolean;
  begin
    Result := Copy(AValue, 1, Length(APrefix)) = APrefix;
  end;
begin
  M := LowerCase(AModule);
  N := LowerCase(AName);
  if Prefix(N, 'zw') then N := 'nt' + Copy(N, 3, MaxInt);
  if Prefix(M, 'ws2_32') or Prefix(M, 'wsock32') or Prefix(M, 'winhttp') or
     Prefix(M, 'wininet') or Prefix(M, 'urlmon') or Prefix(M, 'dnsapi') or
     Prefix(M, 'iphlpapi') or Prefix(M, 'websocket') or Prefix(M, 'winrnr') or
     Prefix(N, 'internet') or Prefix(N, 'winhttp') or
     Prefix(N, 'wsa') or Prefix(N, 'urldownload') or Prefix(N, 'dnsquery') or
     (N = 'socket') or (N = 'connect') or (N = 'send') or (N = 'recv') or
     (N = 'bind') or (N = 'listen') or (N = 'accept') or (N = 'sendto') or (N = 'recvfrom') or
     (N = 'getaddrinfo') or (N = 'gethostbyname') or (N = 'closesocket') then Exit('network');
  if Prefix(N, 'createfile') or Prefix(N, 'readfile') or Prefix(N, 'writefile') or
     Prefix(N, 'deletefile') or Prefix(N, 'copyfile') or Prefix(N, 'movefile') or
     Prefix(N, 'replacefile') or Prefix(N, 'findfirstfile') or Prefix(N, 'findnextfile') or
     Prefix(N, 'getfileattributes') or Prefix(N, 'setfileattributes') or
     Prefix(N, 'getfilesize') or Prefix(N, 'setfilepointer') or Prefix(N, 'setendoffile') or
     Prefix(N, 'createdirectory') or Prefix(N, 'removedirectory') or Prefix(N, 'setcurrentdirectory') or
     Prefix(N, 'mapviewoffile') or Prefix(N, 'unmapviewoffile') or (N = 'flushfilebuffers') or
     (N = 'deviceiocontrol') or Prefix(N, 'ntcreatefile') or Prefix(N, 'ntopenfile') or
     Prefix(N, 'ntreadfile') or Prefix(N, 'ntwritefile') or Prefix(N, 'ntdeletefile') or
     Prefix(N, 'ntqueryinformationfile') or Prefix(N, 'ntsetinformationfile') or
     Prefix(N, 'ntquerydirectoryfile') or Prefix(N, 'ntqueryvolumeinformationfile') or
     Prefix(N, 'ntdeviceiocontrol') or Prefix(N, 'ntfscontrol') or
     Prefix(N, 'ntcreatesection') or Prefix(N, 'ntopensection') or Prefix(N, 'ntmapviewofsection') or
     Prefix(N, 'createfilemapping') or Prefix(N, 'ntunmapviewofsection') or
     Prefix(N, 'ntlockfile') or Prefix(N, 'ntunlockfile') or Prefix(N, 'ntflushbuffersfile') or
     Prefix(N, 'ntqueryattributesfile') or Prefix(N, 'ntqueryfullattributesfile') or
     Prefix(N, 'createhardlink') or Prefix(N, 'createsymboliclink') or Prefix(N, 'createnamedpipe') or
     Prefix(N, 'ntcreatenamedpipefile') or Prefix(N, 'ntcreatemailslotfile') or
     (N = 'fopen') or (N = '_wfopen') or (N = 'fwrite') or (N = 'fread') or (N = '_open') or
     (N = '_wopen') or (N = '_read') or (N = '_write') or (N = 'remove') or (N = 'rename') then Exit('file/device');
  if Prefix(N, 'regopen') or Prefix(N, 'regcreate') or Prefix(N, 'regset') or Prefix(N, 'regquery') or
     Prefix(N, 'regdelete') or Prefix(N, 'regenum') or Prefix(N, 'regload') or Prefix(N, 'regsave') or
     Prefix(N, 'ntopenkey') or Prefix(N, 'ntcreatekey') or Prefix(N, 'ntsetvaluekey') or
     Prefix(N, 'ntqueryvaluekey') or Prefix(N, 'ntquerykey') or Prefix(N, 'ntdeletekey') or
     Prefix(N, 'ntdeletevaluekey') or Prefix(N, 'ntenumeratekey') or Prefix(N, 'ntenumeratevaluekey') or
     Prefix(N, 'ntloadkey') or Prefix(N, 'ntunloadkey') or Prefix(N, 'ntsavekey') or
     Prefix(N, 'ntrestorekey') or Prefix(N, 'ntrenamekey') or Prefix(N, 'ntreplacekey') or
     Prefix(N, 'regrestore') or Prefix(N, 'regreplace') or Prefix(N, 'regunload') then Exit('registry');
  if Prefix(N, 'openprocesstoken') or Prefix(N, 'openthreadtoken') or Prefix(N, 'adjusttokenprivileges') or
     Prefix(N, 'duplicatetoken') or Prefix(N, 'impersonate') or Prefix(N, 'logonuser') or
     Prefix(N, 'ntadjustprivilegestoken') or Prefix(N, 'ntduplicatetoken') or
     Prefix(N, 'ntopenprocesstoken') or Prefix(N, 'ntopenthreadtoken') or
     Prefix(N, 'ntimpersonate') or Prefix(N, 'ntsetinformationtoken') or
     Prefix(N, 'settokeninformation') then Exit('security/token');
  if Prefix(N, 'createprocess') or Prefix(N, 'createremotethread') or Prefix(N, 'shellexecute') or
     Prefix(N, 'openprocess') or Prefix(N, 'openthread') or Prefix(N, 'writeprocessmemory') or
     Prefix(N, 'readprocessmemory') or Prefix(N, 'virtualallocex') or Prefix(N, 'virtualprotectex') or
     Prefix(N, 'virtualfreeex') or Prefix(N, 'virtualqueryex') or Prefix(N, 'queueuserapc') or
     Prefix(N, 'ntcreateprocess') or Prefix(N, 'ntcreatethread') or Prefix(N, 'ntopenprocess') or
     Prefix(N, 'ntopenthread') or Prefix(N, 'ntwritevirtualmemory') or Prefix(N, 'ntreadvirtualmemory') or
     Prefix(N, 'ntqueueapc') or Prefix(N, 'ntsetcontextthread') or Prefix(N, 'ntloaddriver') or
     (N = 'createthread') or (N = 'winexec') or (N = 'system') or (N = '_wsystem') or
     (N = 'terminateprocess') or (N = 'terminatethread') or (N = 'setthreadcontext') or
     (N = 'resumethread') or (N = 'suspendthread') or Prefix(N, 'ntcreateuserprocess') or
     Prefix(N, 'ntterminatethread') or Prefix(N, 'ntsuspendprocess') or Prefix(N, 'ntresumeprocess') or
     Prefix(N, 'ntsuspendthread') or Prefix(N, 'ntresumethread') or
     Prefix(N, 'ntsetinformationprocess') or Prefix(N, 'ntsetinformationthread') or
     Prefix(N, 'ntgetcontextthread') or Prefix(N, 'ntunloaddriver') then Exit('process/thread');
  if Prefix(N, 'createservice') or Prefix(N, 'openservice') or Prefix(N, 'openscmanager') or
     Prefix(N, 'startservice') or Prefix(N, 'controlservice') or Prefix(N, 'deleteservice') or
     Prefix(N, 'changeserviceconfig') then Exit('service');
  if Prefix(N, 'exitwindowsex') or Prefix(N, 'initiatesystemshutdown') or
     Prefix(N, 'ntshutdownsystem') or Prefix(N, 'ntsetsystemtime') or
     Prefix(N, 'ntsetsysteminformation') or (N = 'setsystemtime') or
     (N = 'setlocaltime') then Exit('system');
  Result := '';
end;

function EmuModuleTokenIndex(AToken: UInt64; ACount: Integer): Integer;
var
  LOffset: UInt64;
begin
  Result := -1;
  if (ACount <= 0) or (ACount > EmuMaxModules) or (AToken < EmuModuleTokenBase) then Exit;
  LOffset := AToken - EmuModuleTokenBase;
  if (LOffset mod EmuModuleTokenStride <> 0) or (LOffset div EmuModuleTokenStride >= UInt64(ACount)) then Exit;
  Result := Integer(LOffset div EmuModuleTokenStride);
end;

function EmuApiPolicyStop(const AModule, AName: string; AOrdinal: Integer; out ANote: string): TEmuStop;
var
  N, LCategory, LSymbol: string;
begin
  ANote := '';
  LSymbol := EmuAuditSafe(AModule + '!' + AName);
  LCategory := EmuExternalApiCategory(AModule, AName);
  if LCategory <> '' then
  begin
    ANote := 'blocked ' + LCategory + ': ' + LSymbol;
    Exit(esPolicyDenied);
  end;
  N := LowerCase(AName);
  if Copy(N, 1, 2) = 'zw' then N := 'nt' + Copy(N, 3, MaxInt);
  // NativeLens change: the release of memory of the guest (VirtualFree, HeapFree, GlobalFree, LocalFree) is answered locally with success (the memory is not given back; nothing outside the run is touched)
  if (N = 'rtlfreeheap') or
     (N = 'free') or (N = '_free_base') or (N = 'heaprealloc') or (N = 'rtlreallocateheap') or
     (N = 'heapdestroy') or (N = 'rtldestroyheap') then
  begin
    ANote := LSymbol + ': guest reallocation or release not supported';
    Exit(esPolicyDenied);
  end;
  if (N = 'heapcreate') or (N = 'rtlcreateheap') or
     (N = 'getmodulehandleexa') or (N = 'getmodulehandleexw') then
  begin
    ANote := LSymbol + ': independent resource semantics not supported';
    Exit(esPolicyDenied);
  end;
  if (N = 'ntallocatevirtualmemory') or (N = 'ntallocatevirtualmemoryex') or
     (N = 'ntprotectvirtualmemory') or (N = 'ntfreevirtualmemory') then
  begin
    ANote := LSymbol + ': NT virtual memory operations not supported by local page model';
    Exit(esPolicyDenied);
  end;
  if not EmuIsCoreModule(AModule) and not (((EmuRectApiArgs(AName) > 0) or EmuIsCharApi(AName) or EmuIsCharBufferApi(AName)) and
    (SameText(AModule, 'user32.dll') or SameText(AModule, 'user32'))) then
  begin
    ANote := 'unsupported module: ' + LSymbol;
    Exit(esUnknownApi);
  end;
  if AName = '' then
  begin
    ANote := 'unsupported symbol: ' + LSymbol;
    if AOrdinal >= 0 then ANote := ANote + '#' + IntToStr(AOrdinal);
    Exit(esUnknownApi);
  end;
  // No preliminary veto: this is not permission to execute an API.
  Result := esNone;
end;

// Only names with existing local handlers are eligible; the handler still checks its arguments.
function EmuHasApiHandler(const AName: string; AIs64, ARoutine: Boolean): Boolean;
begin
  if (EmuRectApiArgs(AName) > 0) or (EmuCalendarApiArgs(AName) > 0) or (AName = 'CompareFileTime') or EmuIsCharApi(AName) or
    EmuIsCharBufferApi(AName) or (AName = 'CompareStringOrdinal') then Exit(True);
  if (AName = 'CheckRemoteDebuggerPresent') or (AName = 'ExitProcess') or (AName = 'ExitThread') or
    (AName = 'FlushInstructionCache') or (AName = 'GetACP') or (AName = 'GetCommandLineA') or
    (AName = 'GetCommandLineW') or (AName = 'GetCurrentProcess') or (AName = 'GetCurrentProcessId') or
    (AName = 'GetCurrentThread') or (AName = 'GetCurrentThreadId') or (AName = 'GetEnvironmentVariableA') or
    (AName = 'GetEnvironmentVariableW') or (AName = 'GetLastError') or (AName = 'GetModuleFileNameA') or
    (AName = 'GetModuleFileNameW') or (AName = 'GetModuleHandleA') or (AName = 'GetModuleHandleW') or
    (AName = 'GetNativeSystemInfo') or (AName = 'GetProcAddress') or (AName = 'GetProcessHeap') or
    (AName = 'GetStartupInfoA') or (AName = 'GetSystemInfo') or (AName = 'GetTickCount') or
    (AName = 'LoadLibraryW') or (AName = 'LoadLibraryExW') or (AName = 'lstrcatA') or (AName = 'lstrcpyA') or (AName = 'lstrcmpA') or (AName = 'lstrcmpiA') or (AName = 'lstrlenW') or (AName = 'InitializeCriticalSection') or (AName = 'EnterCriticalSection') or (AName = 'LeaveCriticalSection') or (AName = 'DeleteCriticalSection') or (AName = 'InitializeCriticalSectionAndSpinCount') or (AName = 'InitializeCriticalSectionEx') or (AName = 'TryEnterCriticalSection') or (AName = 'GetSystemTimeAsFileTime') or (AName = 'DisableThreadLibraryCalls') or (AName = 'GetTopWindow') or (AName = '__set_app_type') or (AName = '_initterm') or (AName = '_initterm_e') or (AName = '_open_osfhandle') or (AName = '__p__fmode') or (AName = '__p__commode') or (AName = '_controlfp') or (AName = '_setmode') or (AName = '__getmainargs') or
    (AName = 'QueryPerformanceCounter') or (AName = 'CreateMutexA') or (AName = 'CreateMutexW') or (AName = 'CreateSemaphoreA') or (AName = 'CreateSemaphoreW') or (AName = 'CreateEventA') or (AName = 'CreateEventW') or (AName = 'ReleaseMutex') or (AName = 'SetEvent') or (AName = 'ResetEvent') or (AName = 'WaitForSingleObject') or (AName = 'SetActiveWindow') or (AName = 'SetForegroundWindow') or (AName = 'GetActiveWindow') or (AName = 'GetDesktopWindow') or (AName = 'ShowWindow') or (AName = 'UpdateWindow') or (AName = 'SetFocus') or (AName = 'GetFocus') or (AName = 'GetForegroundWindow') or (AName = '_fdopen') or (AName = '_fileno') or (AName = '_get_osfhandle') or (AName = '__p__environ') or (AName = '__p___argc') or (AName = '__p___argv') or (AName = '_lock') or (AName = '_unlock') or
    (AName = 'FindFirstFileA') or (AName = 'FindFirstFileW') or (AName = 'FindNextFileA') or (AName = 'FindNextFileW') or (AName = 'FindClose') or (AName = 'FreeEnvironmentStringsA') or (AName = 'FreeEnvironmentStringsW') or (AName = 'GetEnvironmentStrings') or (AName = 'GetEnvironmentStringsA') or (AName = 'GetStartupInfoW') or (AName = 'GetFileAttributesA') or (AName = 'GetFileAttributesW') or (AName = 'GetEnvironmentVariableW') or (AName = 'GetOEMCP') or (AName = 'GetCPInfo') or (AName = 'HeapSetInformation') or (AName = 'TlsAlloc') or (AName = 'TlsGetValue') or (AName = 'TlsSetValue') or (AName = 'TlsFree') or (AName = 'GetVersionExA') or (AName = 'GetVersionExW') or (AName = 'GetCurrentDirectoryA') or (AName = 'GetCurrentDirectoryW') or
    (AIs64 and ((AName = 'InitializeCriticalSection') or (AName = 'EnterCriticalSection') or (AName = 'LeaveCriticalSection') or (AName = 'DeleteCriticalSection') or (AName = 'SetUnhandledExceptionFilter') or (AName = 'RtlAddFunctionTable') or (AName = 'RtlDeleteFunctionTable') or
      (AName = 'InitializeCriticalSectionAndSpinCount') or (AName = 'InitializeCriticalSectionEx') or (AName = 'TryEnterCriticalSection') or (AName = 'DisableThreadLibraryCalls') or (AName = 'ReleaseMutex') or (AName = 'SetEvent') or (AName = 'ResetEvent') or (AName = 'EncodePointer') or
      (AName = 'DecodePointer') or (AName = 'WaitForSingleObject') or (AName = 'WaitForSingleObjectEx') or (AName = 'CreateMutexA') or (AName = 'CreateMutexW') or (AName = 'CreateEventA') or (AName = 'CreateEventW') or (AName = 'CreateSemaphoreA') or (AName = 'CreateSemaphoreW') or
      (AName = 'LoadLibraryW') or (AName = 'LoadLibraryExW') or (AName = 'VirtualQuery') or (AName = 'RtlDecompressBuffer') or (AName = 'RtlDecompressBufferEx') or (AName = 'IsBadReadPtr') or (AName = 'IsBadWritePtr') or (AName = 'IsBadCodePtr'))) or
    (AName = 'VirtualQuery') or (AName = 'HeapCreate') or (AName = 'HeapDestroy') or (AName = 'GetWindowsDirectoryA') or (AName = 'GetWindowsDirectoryW') or (AName = 'GetSystemDirectoryA') or (AName = 'GetSystemDirectoryW') or
    (AName = 'CreateFileA') or (AName = 'CreateFileW') or (AName = 'ReadFile') or (AName = 'SetFilePointer') or (AName = 'SetFilePointerEx') or
    (AName = 'GetFileSize') or (AName = 'GetFileSizeEx') or (AName = 'CloseHandle') or (AName = 'GetFileType') or
    (AName = 'GlobalAlloc') or (AName = 'HeapAlloc') or (AName = 'GlobalFree') or (AName = 'LocalFree') or (AName = 'HeapFree') or (AName = 'VirtualFree') or
    (AName = 'IsDebuggerPresent') or (AName = 'LoadLibraryA') or (AName = 'LoadLibraryExA') or
    (AName = 'LoadLibraryW') or (AName = 'LocalAlloc') or (AName = 'SetLastError') or
    (AName = 'Sleep') or (AName = 'VirtualAlloc') or (AName = 'VirtualProtect') or (AName = 'MulDiv') then Exit(True);
  if not AIs64 then
    Exit((AName = 'GetVersion') or (AName = 'SetUnhandledExceptionFilter') or (AName = 'lstrlenA') or (AName = 'EncodePointer') or (AName = 'DecodePointer') or
      (AName = 'FlsAlloc') or (AName = 'FlsFree') or (AName = 'FlsGetValue') or (AName = 'FlsSetValue') or
      (AName = 'InterlockedIncrement') or (AName = 'InterlockedDecrement') or (AName = 'InterlockedExchange') or (AName = 'InterlockedExchangeAdd') or (AName = 'InterlockedCompareExchange'));
  if (AName = 'FlsAlloc') or (AName = 'FlsFree') or (AName = 'FlsGetValue') or
    (AName = 'FlsGetValue2') or (AName = 'FlsSetValue') or (AName = 'GetEnvironmentStrings') or
    (AName = 'GetEnvironmentStringsW') or (AName = 'GetFileType') or (AName = 'GetStartupInfoW') or (AName = 'GetStdHandle') or
    (AName = 'GetSystemTimeAsFileTime') or (AName = 'GetSystemTimePreciseAsFileTime') or (AName = 'GetTickCount64') or
    (AName = 'IsProcessorFeaturePresent') or (AName = 'MultiByteToWideChar') or (AName = 'QueryPerformanceCounter') or
    (AName = 'QueryPerformanceFrequency') or (AName = 'RtlAllocateHeap') or (AName = 'RtlCopyMemory') or
    (AName = 'RtlFillMemory') or (AName = 'RtlMoveMemory') or (AName = 'RtlSecureZeroMemory') or
    (AName = 'RtlZeroMemory') or (AName = 'TlsAlloc') or (AName = 'TlsFree') or
    (AName = 'TlsGetValue') or (AName = 'TlsSetValue') or (AName = 'WideCharToMultiByte') or
    (AName = 'memcpy') or (AName = 'memmove') or (AName = 'memset') then Exit(True);
  Result := ARoutine and ((AName = '_malloc_base') or (AName = 'calloc') or (AName = 'malloc'));
end;

function EmuImportPolicyStop(const AModule, AName: string; AOrdinal: Integer; AIs64, ARoutine: Boolean; out ANote: string): TEmuStop;
begin
  if EmuWindowsApiArgs(AModule, AName, AIs64) >= 0 then begin ANote := ''; Exit(esNone); end;
  // NativeLens change: in the 32 bit interpreter these calls are answered locally and only for the file of the program itself (read only); the handler blocks every other file with the same stop as the category 'file/device'
  if (not AIs64) and ((AName = 'CreateFileA') or (AName = 'CreateFileW') or (AName = 'ReadFile') or (AName = 'SetFilePointer') or (AName = 'SetFilePointerEx') or
    (AName = 'GetFileSize') or (AName = 'GetFileSizeEx') or (AName = 'FindFirstFileA') or (AName = 'FindFirstFileW') or (AName = 'FindNextFileA') or (AName = 'FindNextFileW') or (AName = 'FindClose') or (AName = 'GetFileAttributesA') or (AName = 'GetFileAttributesW') or (AName = 'HeapCreate') or (AName = 'HeapDestroy')) and (SameText(AModule, 'kernel32.dll') or SameText(AModule, 'kernel32') or SameText(AModule, 'kernelbase.dll') or SameText(AModule, 'kernelbase')) then
  begin
    ANote := '';
    Exit(esNone);
  end;
  Result := EmuApiPolicyStop(AModule, AName, AOrdinal, ANote);
  if Result <> esNone then Exit;
  if ((EmuRectApiArgs(AName) > 0) or EmuIsCharApi(AName) or EmuIsCharBufferApi(AName)) and not (SameText(AModule, 'user32.dll') or
    SameText(AModule, 'user32')) then
  begin
    if EmuIsCharApi(AName) or EmuIsCharBufferApi(AName) then ANote := 'unsupported module for local character API: ' + EmuAuditSafe(AModule)
    else ANote := 'unsupported module for local rectangle API: ' + EmuAuditSafe(AModule);
    Exit(esUnknownApi);
  end;
  if EmuIsRtlCalendar(AName) and not (SameText(AModule, 'ntdll.dll') or SameText(AModule, 'ntdll')) then
  begin
    ANote := 'unsupported module for ' + AName + ': ' + EmuAuditSafe(AModule);
    Exit(esUnknownApi);
  end;
  if ((AName = 'VirtualProtect') or (AName = 'MulDiv') or (AName = 'CompareFileTime') or (AName = 'CompareStringOrdinal') or
    ((EmuCalendarApiArgs(AName) > 0) and not EmuIsRtlCalendar(AName))) and not (SameText(AModule, 'kernel32.dll') or
    SameText(AModule, 'kernel32') or SameText(AModule, 'kernelbase.dll') or
    SameText(AModule, 'kernelbase')) then
  begin
    ANote := 'unsupported module for ' + AName + ': ' + EmuAuditSafe(AModule);
    Exit(esUnknownApi);
  end;
  if not EmuHasApiHandler(AName, AIs64, ARoutine) then
  begin
    ANote := 'unsupported call of ' + EmuAuditSafe(AModule + '!' + AName);
    Result := esUnknownApi;
  end;
end;

function EmuMulDiv32(ANumber, ANumerator, ADenominator: Cardinal): Cardinal;
var
  LProduct, LDenominator, LMagnitude, LQuotient, LRemainder: Int64;
  LNegative: Boolean;
begin
  LDenominator := Integer(ADenominator);
  if LDenominator = 0 then Exit(High(Cardinal));
  LProduct := Int64(Integer(ANumber)) * Int64(Integer(ANumerator));
  LNegative := (LProduct < 0) <> (LDenominator < 0);
  LMagnitude := Abs(LProduct);
  LDenominator := Abs(LDenominator);
  LQuotient := LMagnitude div LDenominator;
  LRemainder := LMagnitude mod LDenominator;
  if LRemainder * 2 >= LDenominator then Inc(LQuotient);
  if LNegative then LQuotient := -LQuotient;
  if (LQuotient < Low(Integer)) or (LQuotient > High(Integer)) then Exit(High(Cardinal));
  Result := Cardinal(Integer(LQuotient));
end;

function EmuIsCharApi(const AName: string): Boolean;
begin
  Result := (AName = 'IsCharAlphaA') or (AName = 'IsCharAlphaW') or
    (AName = 'IsCharAlphaNumericA') or (AName = 'IsCharAlphaNumericW') or
    (AName = 'IsCharUpperA') or (AName = 'IsCharUpperW') or
    (AName = 'IsCharLowerA') or (AName = 'IsCharLowerW');
end;

function EmuIsCharBufferApi(const AName: string): Boolean;
begin
  Result := (AName = 'CharUpperBuffA') or (AName = 'CharUpperBuffW') or
    (AName = 'CharLowerBuffA') or (AName = 'CharLowerBuffW');
end;

function EmuAsciiCase(AValue: Word; AUpper: Boolean): Word;
begin
  Result := AValue;
  if AUpper and (AValue >= 97) and (AValue <= 122) then Result := AValue - 32
  else if not AUpper and (AValue >= 65) and (AValue <= 90) then Result := AValue + 32;
end;

function EmuCompareAscii(const A, B: TEmuAsciiBuffer; ACount, BCount: Integer; AIgnoreCase: Boolean): Cardinal;
var I, N: Integer; X, Y: Word;
begin
  if ACount < BCount then N := ACount else N := BCount;
  for I := 0 to N - 1 do
  begin
    X := A[I]; Y := B[I];
    if AIgnoreCase then begin X := EmuAsciiCase(X, True); Y := EmuAsciiCase(Y, True); end;
    if X < Y then Exit(1);
    if X > Y then Exit(3);
  end;
  if ACount < BCount then Result := 1
  else if ACount > BCount then Result := 3
  else Result := 2;
end;

function EmuEvalCharApi(const AName: string; AValue: Cardinal; out AResult: Cardinal): Boolean;
var C: Cardinal; U, L, N: Boolean;
begin
  AResult := 0;
  Result := False;
  if not EmuIsCharApi(AName) then Exit;
  if AName[Length(AName)] = 'A' then C := AValue and $FF else C := AValue and $FFFF;
  if C > 127 then Exit;
  U := (C >= 65) and (C <= 90);
  L := (C >= 97) and (C <= 122);
  N := (C >= 48) and (C <= 57);
  if (AName = 'IsCharAlphaA') or (AName = 'IsCharAlphaW') then AResult := Ord(U or L)
  else if (AName = 'IsCharAlphaNumericA') or (AName = 'IsCharAlphaNumericW') then AResult := Ord(U or L or N)
  else if (AName = 'IsCharUpperA') or (AName = 'IsCharUpperW') then AResult := Ord(U)
  else AResult := Ord(L);
  Result := True;
end;

function EmuPackedBits(const A: TEmuPacked128; AOffset, ABytes: Integer): UInt64;
var I: Integer;
begin
  Result := 0;
  for I := ABytes - 1 downto 0 do Result := (Result shl 8) or A[AOffset + I];
end;

function EmuPackedShift(const A: TEmuPacked128; AWidth, AKind: Integer;
  ACount: UInt64): TEmuPacked128;
var I, J, LBits, LCount: Integer; V, LMask: UInt64;
begin
  FillChar(Result, SizeOf(Result), 0);
  if ACount = 0 then Exit(A);
  if AKind in [3, 7] then
  begin
    if ACount >= 16 then Exit;
    LCount := Integer(ACount);
    for I := 0 to 15 do
    begin
      if AKind = 3 then J := I + LCount else J := I - LCount;
      if (J >= 0) and (J < 16) then Result[I] := A[J];
    end;
    Exit;
  end;
  LBits := AWidth * 8;
  if ACount >= UInt64(LBits) then
  begin
    if AKind <> 4 then Exit;
    LCount := LBits - 1;
  end
  else LCount := Integer(ACount);
  if LBits = 64 then LMask := High(UInt64)
  else LMask := (UInt64(1) shl LBits) - 1;
  for I := 0 to (16 div AWidth) - 1 do
  begin
    V := EmuPackedBits(A, I * AWidth, AWidth);
    case AKind of
      2: V := V shr LCount;
      4: begin
           if (V shr (LBits - 1)) <> 0 then
             V := (V shr LCount) or (LMask xor (LMask shr LCount))
           else V := V shr LCount;
         end;
      6: V := V shl LCount;
    end;
    for J := 0 to AWidth - 1 do Result[I * AWidth + J] := Byte((V shr (8 * J)) and $FF);
  end;
end;

function EmuPackedImmediateShift(AOp, AExtension, AImm: Cardinal; const A: TEmuPacked128;
  out ADest: TEmuPacked128): Boolean;
var W: Integer;
begin
  Result := False;
  case AOp of
    $71: W := 2;
    $72: W := 4;
    $73: W := 8;
  else Exit;
  end;
  if AOp = $73 then
  begin
    if not (AExtension in [2, 3, 6, 7]) then Exit;
  end
  else if not (AExtension in [2, 4, 6]) then Exit;
  ADest := EmuPackedShift(A, W, Integer(AExtension), AImm);
  Result := True;
end;

function EmuIsPackedOp(AOp: Cardinal): Boolean;
begin
  Result := AOp in [$60..$6D, $74..$76, $D1..$D5, $D8..$DF, $E0..$E5,
    $E8..$EF, $F1..$F6, $F8..$FE];
end;

function EmuPackedResult(AOp: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
var W, I, N, K, LStart: Integer; X, Y, V, Lo, Hi: Int64; U, Z: UInt64; SignedLane: Boolean;
  function Bits(const P: TEmuPacked128; Index, Width: Integer): UInt64;
  var J: Integer;
  begin
    Result := 0;
    for J := Width - 1 downto 0 do Result := (Result shl 8) or P[Index * Width + J];
  end;
  procedure PutBits(Index, Width: Integer; Value: UInt64);
  var J: Integer;
  begin
    for J := 0 to Width - 1 do Result[Index * Width + J] := Byte((Value shr (J * 8)) and $FF);
  end;
  function Lane(const P: TEmuPacked128; Index, Width: Integer; IsSigned: Boolean): Int64;
  var K: Integer;
  begin
    Result := 0;
    for K := Width - 1 downto 0 do Result := (Result shl 8) or P[Index * Width + K];
    if IsSigned and ((Result and (Int64(1) shl (Width * 8 - 1))) <> 0) then
      Result := Result - (Int64(1) shl (Width * 8));
  end;
  procedure PutLane(Index, Width: Integer; Value: Int64);
  var K: Integer;
  begin
    for K := 0 to Width - 1 do Result[Index * Width + K] := Byte((UInt64(Value) shr (K * 8)) and $FF);
  end;
  function Clamp(Value, LowValue, HighValue: Int64): Int64;
  begin
    if Value < LowValue then Result := LowValue
    else if Value > HighValue then Result := HighValue
    else Result := Value;
  end;
begin
  FillChar(Result, SizeOf(Result), 0);
  if not EmuIsPackedOp(AOp) then Exit;
  if AOp in [$DB, $DF, $EB, $EF] then
  begin
    for I := 0 to 15 do
      case AOp of
        $DB: Result[I] := A[I] and B[I];
        $DF: Result[I] := (A[I] xor $FF) and B[I];
        $EB: Result[I] := A[I] or B[I];
        $EF: Result[I] := A[I] xor B[I];
      end;
    Exit;
  end;
  if AOp in [$D1..$D3, $E1, $E2, $F1..$F3] then
  begin
    W := 2 shl Integer((AOp and 3) - 1);
    case AOp and $F0 of
      $D0: K := 2;
      $E0: K := 4;
    else K := 6;
    end;
    Exit(EmuPackedShift(A, W, K, EmuPackedBits(B, 0, 8)));
  end;
  if AOp in [$60..$62, $68..$6A, $6C, $6D] then
  begin
    case AOp of
      $60, $68: W := 1;
      $61, $69: W := 2;
      $62, $6A: W := 4;
    else W := 8;
    end;
    N := 8 div W;
    LStart := 0;
    if AOp in [$68..$6A, $6D] then LStart := N;
    for I := 0 to N - 1 do
    begin
      PutBits(I * 2, W, Bits(A, LStart + I, W));
      PutBits(I * 2 + 1, W, Bits(B, LStart + I, W));
    end;
    Exit;
  end;
  if AOp in [$74..$76, $D4, $F8..$FE] then
  begin
    case AOp of
      $74, $F8, $FC: W := 1;
      $75, $F9, $FD: W := 2;
      $76, $FA, $FE: W := 4;
    else W := 8;
    end;
    for I := 0 to 16 div W - 1 do
    begin
      U := Bits(A, I, W); Z := Bits(B, I, W);
      case AOp of
        $74..$76: if U = Z then U := High(UInt64) else U := 0;
        $D4, $FC..$FE: U := U + Z;
      else U := U - Z;
      end;
      PutBits(I, W, U);
    end;
    Exit;
  end;
  if AOp in [$D5, $E4, $E5] then
  begin
    for I := 0 to 7 do
    begin
      if AOp = $E5 then V := Lane(A, I, 2, True) * Lane(B, I, 2, True)
      else V := Lane(A, I, 2, False) * Lane(B, I, 2, False);
      U := UInt64(V);
      if AOp <> $D5 then U := U shr 16;
      PutBits(I, 2, U);
    end;
    Exit;
  end;
  if AOp = $F4 then
  begin
    for I := 0 to 1 do PutBits(I, 8, Bits(A, I * 2, 4) * Bits(B, I * 2, 4));
    Exit;
  end;
  if AOp = $F5 then
  begin
    for I := 0 to 3 do
    begin
      K := I * 2;
      V := Lane(A, K, 2, True) * Lane(B, K, 2, True) +
        Lane(A, K + 1, 2, True) * Lane(B, K + 1, 2, True);
      PutLane(I, 4, V);
    end;
    Exit;
  end;
  if AOp = $F6 then
  begin
    for I := 0 to 1 do
    begin
      V := 0;
      for K := I * 8 to I * 8 + 7 do Inc(V, Abs(Integer(A[K]) - Integer(B[K])));
      PutLane(I, 8, V);
    end;
    Exit;
  end;
  if AOp in [$63, $67, $6B] then
  begin
    if AOp = $6B then W := 2 else W := 1;
    if AOp = $67 then begin Lo := 0; Hi := 255; end
    else begin Hi := (Int64(1) shl (8 * W - 1)) - 1; Lo := -Hi - 1; end;
    N := 8 div W;
    for I := 0 to N - 1 do
    begin
      PutLane(I, W, Clamp(Lane(A, I, W * 2, True), Lo, Hi));
      PutLane(I + N, W, Clamp(Lane(B, I, W * 2, True), Lo, Hi));
    end;
    Exit;
  end;
  case AOp of
    $65, $D9, $DD, $E3, $E9, $EA, $ED, $EE: W := 2;
    $66: W := 4;
  else W := 1;
  end;
  SignedLane := AOp in [$64..$66, $E8..$EA, $EC..$EE];
  if SignedLane then begin Hi := (Int64(1) shl (8 * W - 1)) - 1; Lo := -Hi - 1; end
  else begin Hi := (Int64(1) shl (8 * W)) - 1; Lo := 0; end;
  for I := 0 to 16 div W - 1 do
  begin
    X := Lane(A, I, W, SignedLane); Y := Lane(B, I, W, SignedLane);
    case AOp of
      $64..$66: if X > Y then V := -1 else V := 0;
      $D8, $D9, $E8, $E9: V := Clamp(X - Y, Lo, Hi);
      $DC, $DD, $EC, $ED: V := Clamp(X + Y, Lo, Hi);
      $DA, $EA: if X < Y then V := X else V := Y;
      $DE, $EE: if X > Y then V := X else V := Y;
    else V := (X + Y + 1) div 2;
    end;
    PutLane(I, W, V);
  end;
end;

const
  EmuAesSBox: array[0..255] of Byte = (
    $63, $7C, $77, $7B, $F2, $6B, $6F, $C5, $30, $01, $67, $2B, $FE, $D7, $AB, $76,
    $CA, $82, $C9, $7D, $FA, $59, $47, $F0, $AD, $D4, $A2, $AF, $9C, $A4, $72, $C0,
    $B7, $FD, $93, $26, $36, $3F, $F7, $CC, $34, $A5, $E5, $F1, $71, $D8, $31, $15,
    $04, $C7, $23, $C3, $18, $96, $05, $9A, $07, $12, $80, $E2, $EB, $27, $B2, $75,
    $09, $83, $2C, $1A, $1B, $6E, $5A, $A0, $52, $3B, $D6, $B3, $29, $E3, $2F, $84,
    $53, $D1, $00, $ED, $20, $FC, $B1, $5B, $6A, $CB, $BE, $39, $4A, $4C, $58, $CF,
    $D0, $EF, $AA, $FB, $43, $4D, $33, $85, $45, $F9, $02, $7F, $50, $3C, $9F, $A8,
    $51, $A3, $40, $8F, $92, $9D, $38, $F5, $BC, $B6, $DA, $21, $10, $FF, $F3, $D2,
    $CD, $0C, $13, $EC, $5F, $97, $44, $17, $C4, $A7, $7E, $3D, $64, $5D, $19, $73,
    $60, $81, $4F, $DC, $22, $2A, $90, $88, $46, $EE, $B8, $14, $DE, $5E, $0B, $DB,
    $E0, $32, $3A, $0A, $49, $06, $24, $5C, $C2, $D3, $AC, $62, $91, $95, $E4, $79,
    $E7, $C8, $37, $6D, $8D, $D5, $4E, $A9, $6C, $56, $F4, $EA, $65, $7A, $AE, $08,
    $BA, $78, $25, $2E, $1C, $A6, $B4, $C6, $E8, $DD, $74, $1F, $4B, $BD, $8B, $8A,
    $70, $3E, $B5, $66, $48, $03, $F6, $0E, $61, $35, $57, $B9, $86, $C1, $1D, $9E,
    $E1, $F8, $98, $11, $69, $D9, $8E, $94, $9B, $1E, $87, $E9, $CE, $55, $28, $DF,
    $8C, $A1, $89, $0D, $BF, $E6, $42, $68, $41, $99, $2D, $0F, $B0, $54, $BB, $16
  );
  EmuAesInvSBox: array[0..255] of Byte = (
    $52, $09, $6A, $D5, $30, $36, $A5, $38, $BF, $40, $A3, $9E, $81, $F3, $D7, $FB,
    $7C, $E3, $39, $82, $9B, $2F, $FF, $87, $34, $8E, $43, $44, $C4, $DE, $E9, $CB,
    $54, $7B, $94, $32, $A6, $C2, $23, $3D, $EE, $4C, $95, $0B, $42, $FA, $C3, $4E,
    $08, $2E, $A1, $66, $28, $D9, $24, $B2, $76, $5B, $A2, $49, $6D, $8B, $D1, $25,
    $72, $F8, $F6, $64, $86, $68, $98, $16, $D4, $A4, $5C, $CC, $5D, $65, $B6, $92,
    $6C, $70, $48, $50, $FD, $ED, $B9, $DA, $5E, $15, $46, $57, $A7, $8D, $9D, $84,
    $90, $D8, $AB, $00, $8C, $BC, $D3, $0A, $F7, $E4, $58, $05, $B8, $B3, $45, $06,
    $D0, $2C, $1E, $8F, $CA, $3F, $0F, $02, $C1, $AF, $BD, $03, $01, $13, $8A, $6B,
    $3A, $91, $11, $41, $4F, $67, $DC, $EA, $97, $F2, $CF, $CE, $F0, $B4, $E6, $73,
    $96, $AC, $74, $22, $E7, $AD, $35, $85, $E2, $F9, $37, $E8, $1C, $75, $DF, $6E,
    $47, $F1, $1A, $71, $1D, $29, $C5, $89, $6F, $B7, $62, $0E, $AA, $18, $BE, $1B,
    $FC, $56, $3E, $4B, $C6, $D2, $79, $20, $9A, $DB, $C0, $FE, $78, $CD, $5A, $F4,
    $1F, $DD, $A8, $33, $88, $07, $C7, $31, $B1, $12, $10, $59, $27, $80, $EC, $5F,
    $60, $51, $7F, $A9, $19, $B5, $4A, $0D, $2D, $E5, $7A, $9F, $93, $C9, $9C, $EF,
    $A0, $E0, $3B, $4D, $AE, $2A, $F5, $B0, $C8, $EB, $BB, $3C, $83, $53, $99, $61,
    $17, $2B, $04, $7E, $BA, $77, $D6, $26, $E1, $69, $14, $63, $55, $21, $0C, $7D
  );

function EmuAesMul(A, B: Byte): Byte;
var I: Integer; X, Y, Z: Cardinal;
begin
  X := A; Y := B; Z := 0;
  for I := 0 to 7 do
  begin
    if (Y and 1) <> 0 then Z := Z xor X;
    if (X and $80) <> 0 then X := ((X shl 1) xor $11B) and $FF
    else X := X shl 1;
    Y := Y shr 1;
  end;
  Result := Byte(Z);
end;

procedure EmuAesMix(var A: TEmuPacked128; AInverse: Boolean);
const
  ForwardCoefficients: array[0..3] of Byte = (2, 3, 1, 1);
  InverseCoefficients: array[0..3] of Byte = (14, 11, 13, 9);
var C, R, K, LIndex: Integer; V, M: Byte; B: TEmuPacked128;
begin
  B := A;
  for C := 0 to 3 do
    for R := 0 to 3 do
    begin
      V := 0;
      for K := 0 to 3 do
      begin
        LIndex := (K - R + 4) and 3;
        if AInverse then M := InverseCoefficients[LIndex]
        else M := ForwardCoefficients[LIndex];
        V := V xor EmuAesMul(B[4 * C + K], M);
      end;
      A[4 * C + R] := V;
    end;
end;

function EmuAesRound(AOp: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
var C, R, I, LColumn: Integer; LInverse: Boolean;
begin
  if AOp = $DB then
  begin
    Result := B;
    EmuAesMix(Result, True);
    Exit;
  end;
  LInverse := AOp in [$DE, $DF];
  for C := 0 to 3 do
    for R := 0 to 3 do
    begin
      if LInverse then
      begin
        LColumn := (C - R + 4) and 3;
        Result[C * 4 + R] := EmuAesInvSBox[A[LColumn * 4 + R]];
      end
      else
      begin
        LColumn := (C + R) and 3;
        Result[C * 4 + R] := EmuAesSBox[A[LColumn * 4 + R]];
      end;
    end;
  if AOp in [$DC, $DE] then EmuAesMix(Result, LInverse);
  for I := 0 to 15 do Result[I] := Result[I] xor B[I];
end;

function EmuEvexForm(AMap, APrefix, AOp, AWidth: Cardinal; AWord: Boolean;
  out AImmediate, AMove, AStore, AAligned: Boolean): Boolean;
begin
  AImmediate := False;
  AMove := False;
  AStore := False;
  AAligned := False;
  Result := False;
  if not (AWidth in [16, 32, 64]) then Exit;
  if AMap = 1 then
  begin
    if (AOp in [$6F, $7F]) and (APrefix in [1, 2, 3]) then
    begin
      AMove := True;
      AStore := AOp = $7F;
      AAligned := APrefix = 1;
      Exit(True);
    end;
    if APrefix <> 1 then Exit;
    case AOp of
      // WIG byte/word arithmetic; W0/W1 dword/qword arithmetic.
      $FC, $FD, $F8, $F9, $D5: Exit(True);
      $FE, $FA: Exit(not AWord);
      $D4, $FB: Exit(AWord);
      $DB, $DF, $EB, $EF: Exit(True);
    end;
  end;
  if (AMap = 2) and (APrefix = 1) then
    case AOp of
      $00, $DC..$DF: Exit(True);
      $40, $CF: Exit(not AWord);
    end;
  if (AMap = 3) and (APrefix = 1) then
  begin
    if (AOp = $44) and not AWord or ((AOp in [$CE, $CF]) and AWord) then
    begin
      AImmediate := True;
      Exit(True);
    end;
  end;
end;

function EmuGfniAffine(AOp, AImm: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
var I, J, K: Integer; V, P, X, T: Byte;
begin
  for I := 0 to 15 do
  begin
    X := A[I];
    if AOp = $CF then
    begin
      // x^254 in GF(2^8); also yields zero for input zero.
      V := 1;
      T := X;
      for J := 0 to 7 do
      begin
        if J <> 0 then V := EmuAesMul(V, T);
        T := EmuAesMul(T, T);
      end;
      X := V;
    end;
    V := Byte(AImm and $FF);
    for J := 0 to 7 do
    begin
      T := B[(I and not 7) + 7 - J] and X;
      P := 0;
      for K := 0 to 7 do P := P xor ((T shr K) and 1);
      V := V xor Byte(P shl J);
    end;
    Result[I] := V;
  end;
end;

function EmuIsPacked3AOp(AOp: Cardinal): Boolean;
begin
  Result := AOp in [$0E, $0F, $44, $CE, $CF, $DF];
end;

function EmuPacked3AResult(AOp, AImm: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
var I, J, K: Integer; X, Y, LLow, LHigh: UInt64;
begin
  FillChar(Result, SizeOf(Result), 0);
  case AOp of
    $CE, $CF: Result := EmuGfniAffine(AOp, AImm, A, B);
    $0E: begin
      Result := A;
      for I := 0 to 7 do
        if ((AImm shr I) and 1) <> 0 then
        begin
          Result[I * 2] := B[I * 2];
          Result[I * 2 + 1] := B[I * 2 + 1];
        end;
    end;
    $0F: begin
      if AImm >= 32 then Exit;
      for I := 0 to 15 do
      begin
        J := I + Integer(AImm);
        if J < 16 then Result[I] := B[J]
        else if J < 32 then Result[I] := A[J - 16];
      end;
    end;
    $44: begin
      X := EmuPackedBits(A, Integer(AImm and 1) * 8, 8);
      Y := EmuPackedBits(B, Integer((AImm shr 4) and 1) * 8, 8);
      LLow := 0; LHigh := 0;
      for I := 0 to 63 do
        if ((Y shr I) and 1) <> 0 then
        begin
          LLow := LLow xor (X shl I);
          if I <> 0 then LHigh := LHigh xor (X shr (64 - I));
        end;
      for I := 0 to 7 do
      begin
        Result[I] := Byte((LLow shr (I * 8)) and $FF);
        Result[I + 8] := Byte((LHigh shr (I * 8)) and $FF);
      end;
    end;
    $DF: begin
      for I := 0 to 1 do
      begin
        K := I * 8;
        for J := 0 to 3 do Result[K + J] := EmuAesSBox[B[K + 4 + J]];
        for J := 0 to 3 do Result[K + 4 + J] := Result[K + ((J + 1) and 3)];
        Result[K + 4] := Result[K + 4] xor Byte(AImm and $FF);
      end;
    end;
  end;
end;

function EmuIsPacked38Op(AOp: Cardinal): Boolean;
begin
  Result := AOp in [$00..$0A, $17, $1C..$1E, $20..$25, $28, $29, $2B,
    $30..$35, $37..$41, $CF, $DB..$DF];
end;

function EmuPacked38SourceBytes(AOp: Cardinal): Integer;
begin
  case AOp of
    $20, $23, $25, $30, $33, $35: Result := 8;
    $21, $24, $31, $34: Result := 4;
    $22, $32: Result := 2;
  else Result := 16;
  end;
end;

function EmuPackedTestFlags(const A, B: TEmuPacked128): Cardinal;
var I: Integer;
begin
  Result := $41;
  for I := 0 to 15 do
  begin
    if (A[I] and B[I]) <> 0 then Result := Result and not Cardinal($40);
    if ((A[I] xor $FF) and B[I]) <> 0 then Result := Result and not Cardinal(1);
  end;
end;

function EmuPacked38Result(AOp: Cardinal; const A, B: TEmuPacked128): TEmuPacked128;
var W, N, I, K, LIndex, LOutWidth: Integer; X, Y, V, LMin: Int64;
  U, T: UInt64; LSigned: Boolean;
  function Lane(const P: TEmuPacked128; AIndex, AWidth: Integer; AIsSigned: Boolean): Int64;
  var J: Integer;
  begin
    Result := 0;
    for J := AWidth - 1 downto 0 do Result := (Result shl 8) or P[AIndex * AWidth + J];
    if AIsSigned and ((Result and (Int64(1) shl (AWidth * 8 - 1))) <> 0) then
      Result := Result - (Int64(1) shl (AWidth * 8));
  end;
  procedure PutLane(AIndex, AWidth: Integer; AValue: Int64);
  var J: Integer;
  begin
    for J := 0 to AWidth - 1 do Result[AIndex * AWidth + J] := Byte((UInt64(AValue) shr (J * 8)) and $FF);
  end;
  function Sat16(AValue: Int64): Int64;
  begin
    if AValue < -32768 then Result := -32768
    else if AValue > 32767 then Result := 32767 else Result := AValue;
  end;
  function Horizontal(const P: TEmuPacked128; AIndex: Integer): Int64;
  begin
    Result := Lane(P, AIndex * 2, W, True);
    if AOp in [$05..$07] then Result := Result - Lane(P, AIndex * 2 + 1, W, True)
    else Result := Result + Lane(P, AIndex * 2 + 1, W, True);
    if AOp in [$03, $07] then Result := Sat16(Result);
  end;
begin
  FillChar(Result, SizeOf(Result), 0);
  if not EmuIsPacked38Op(AOp) then Exit;
  if AOp in [$DB..$DF] then Exit(EmuAesRound(AOp, A, B));
  if AOp = $CF then
  begin
    for I := 0 to 15 do Result[I] := EmuAesMul(A[I], B[I]);
    Exit;
  end;
  if AOp = $00 then
  begin
    for I := 0 to 15 do
      if (B[I] and $80) = 0 then Result[I] := A[B[I] and $0F];
    Exit;
  end;
  if AOp in [$01..$03, $05..$07] then
  begin
    if AOp in [$02, $06] then W := 4 else W := 2;
    N := 8 div W;
    for I := 0 to N - 1 do
    begin
      PutLane(I, W, Horizontal(A, I));
      PutLane(I + N, W, Horizontal(B, I));
    end;
    Exit;
  end;
  if AOp = $04 then
  begin
    for I := 0 to 7 do
    begin
      K := I * 2;
      V := Lane(A, K, 1, False) * Lane(B, K, 1, True) +
        Lane(A, K + 1, 1, False) * Lane(B, K + 1, 1, True);
      PutLane(I, 2, Sat16(V));
    end;
    Exit;
  end;
  if AOp in [$08..$0A] then
  begin
    W := 1 shl (AOp - $08);
    for I := 0 to 16 div W - 1 do
    begin
      X := Lane(A, I, W, True);
      Y := Lane(B, I, W, True);
      if Y < 0 then V := -X else if Y = 0 then V := 0 else V := X;
      PutLane(I, W, V);
    end;
    Exit;
  end;
  if AOp in [$20..$25, $30..$35] then
  begin
    LSigned := AOp < $30;
    case AOp and $0F of
      0: begin W := 1; LOutWidth := 2; end;
      1: begin W := 1; LOutWidth := 4; end;
      2: begin W := 1; LOutWidth := 8; end;
      3: begin W := 2; LOutWidth := 4; end;
      4: begin W := 2; LOutWidth := 8; end;
    else begin W := 4; LOutWidth := 8; end;
    end;
    for I := 0 to 16 div LOutWidth - 1 do
      PutLane(I, LOutWidth, Lane(B, I, W, LSigned));
    Exit;
  end;
  if AOp in [$29, $37] then
  begin
    for I := 0 to 1 do
    begin
      U := EmuPackedBits(A, I * 8, 8);
      T := EmuPackedBits(B, I * 8, 8);
      if ((AOp = $29) and (U = T)) or ((AOp = $37) and
        ((U xor (UInt64(1) shl 63)) > (T xor (UInt64(1) shl 63)))) then
        PutLane(I, 8, -1);
    end;
    Exit;
  end;
  if AOp = $2B then
  begin
    for I := 0 to 7 do
    begin
      if I < 4 then V := Lane(A, I, 4, True) else V := Lane(B, I - 4, 4, True);
      if V < 0 then V := 0 else if V > 65535 then V := 65535;
      PutLane(I, 2, V);
    end;
    Exit;
  end;
  if AOp = $17 then Exit(A);
  if AOp in [$1C..$1E] then
  begin
    W := 1 shl (AOp - $1C);
    for I := 0 to 16 div W - 1 do PutLane(I, W, Abs(Lane(B, I, W, True)));
    Exit;
  end;
  if AOp = $28 then
  begin
    for I := 0 to 1 do PutLane(I, 8, Lane(A, I * 2, 4, True) * Lane(B, I * 2, 4, True));
    Exit;
  end;
  if AOp = $40 then
  begin
    for I := 0 to 3 do PutLane(I, 4, Lane(A, I, 4, True) * Lane(B, I, 4, True));
    Exit;
  end;
  if AOp = $41 then
  begin
    LMin := Lane(B, 0, 2, False);
    LIndex := 0;
    for I := 1 to 7 do
    begin
      X := Lane(B, I, 2, False);
      if X < LMin then begin LMin := X; LIndex := I; end;
    end;
    PutLane(0, 2, LMin); PutLane(1, 2, LIndex);
    Exit;
  end;
  case AOp of
    $38, $3C: W := 1;
    $3A, $3E: W := 2;
  else W := 4;
  end;
  LSigned := AOp in [$38, $39, $3C, $3D];
  for I := 0 to 16 div W - 1 do
  begin
    X := Lane(A, I, W, LSigned); Y := Lane(B, I, W, LSigned);
    if AOp <= $3B then begin if X < Y then V := X else V := Y; end
    else begin if X > Y then V := X else V := Y; end;
    PutLane(I, W, V);
  end;
end;

function EmuPackedShuffle(ARep: Integer; AImm: Cardinal; const B: TEmuPacked128): TEmuPacked128;
var W, LStart, I, J, K: Integer;
begin
  Result := B;
  if ARep = 0 then begin W := 4; LStart := 0; end
  else begin W := 2; if ARep = 1 then LStart := 4 else LStart := 0; end;
  for I := 0 to 3 do
  begin
    K := LStart + Integer((AImm shr (I * 2)) and 3);
    for J := 0 to W - 1 do Result[(LStart + I) * W + J] := B[K * W + J];
  end;
end;

function EmuRtlEpochBase(const AName: string): UInt64;
begin
  if (AName = 'RtlSecondsSince1970ToTime') or (AName = 'RtlTimeToSecondsSince1970') then
    Exit(UInt64(116444736000000000));
  if (AName = 'RtlSecondsSince1980ToTime') or (AName = 'RtlTimeToSecondsSince1980') then
    Exit(UInt64(119600064000000000));
  Result := 0;
end;

function EmuRectApiArgs(const AName: string): Integer;
begin
  if AName = 'SetRect' then Exit(5);
  if (AName = 'SetRectEmpty') or (AName = 'IsRectEmpty') then Exit(1);
  if (AName = 'CopyRect') or (AName = 'EqualRect') then Exit(2);
  if (AName = 'PtInRect') or (AName = 'OffsetRect') or (AName = 'InflateRect') or
    (AName = 'IntersectRect') or (AName = 'UnionRect') or (AName = 'SubtractRect') then Exit(3);
  Result := 0;
end;

function LocalRectEmpty(const A: TEmuLocalRect): Boolean;
begin
  Result := (A[2] <= A[0]) or (A[3] <= A[1]);
end;

function LocalMin(A, B: Integer): Integer;
begin
  if A < B then Result := A else Result := B;
end;

function LocalMax(A, B: Integer): Integer;
begin
  if A > B then Result := A else Result := B;
end;

function EmuEvalRectApi(const AName: string; const A, B: TEmuLocalRect;
  AX, AY: Integer; out ADest: TEmuLocalRect; out AWrite: Boolean): Cardinal;
var
  I: Integer;
  V: array[0..3] of Int64;
begin
  ADest := A;
  AWrite := False;
  if AName = 'IsRectEmpty' then Exit(Cardinal(Ord(LocalRectEmpty(A))));
  if AName = 'EqualRect' then
  begin
    for I := 0 to 3 do if A[I] <> B[I] then Exit(0);
    Exit(1);
  end;
  if AName = 'PtInRect' then
    Exit(Cardinal(Ord((AX >= A[0]) and (AX < A[2]) and (AY >= A[1]) and (AY < A[3]))));
  if AName = 'SetRectEmpty' then
    for I := 0 to 3 do ADest[I] := 0
  else if (AName = 'OffsetRect') or (AName = 'InflateRect') then
  begin
    V[0] := Int64(A[0]) + AX; V[1] := Int64(A[1]) + AY;
    V[2] := Int64(A[2]) + AX; V[3] := Int64(A[3]) + AY;
    if AName = 'InflateRect' then
    begin
      V[0] := Int64(A[0]) - AX; V[1] := Int64(A[1]) - AY;
    end;
    for I := 0 to 3 do
      if (V[I] < Low(Integer)) or (V[I] > High(Integer)) then Exit(0);
    for I := 0 to 3 do ADest[I] := Integer(V[I]);
  end
  else if AName = 'IntersectRect' then
  begin
    ADest[0] := LocalMax(A[0], B[0]); ADest[1] := LocalMax(A[1], B[1]);
    ADest[2] := LocalMin(A[2], B[2]); ADest[3] := LocalMin(A[3], B[3]);
  end
  else if AName = 'SubtractRect' then
  begin
    if not LocalRectEmpty(A) and not LocalRectEmpty(B) and
      (B[0] < A[2]) and (B[2] > A[0]) and (B[1] < A[3]) and (B[3] > A[1]) then
    begin
      if (B[0] <= A[0]) and (B[2] >= A[2]) then
      begin
        if B[1] <= A[1] then ADest[1] := LocalMin(A[3], B[3])
        else if B[3] >= A[3] then ADest[3] := B[1];
      end
      else if (B[1] <= A[1]) and (B[3] >= A[3]) then
      begin
        if B[0] <= A[0] then ADest[0] := LocalMin(A[2], B[2])
        else if B[2] >= A[2] then ADest[2] := B[0];
      end;
    end;
  end
  else if AName = 'UnionRect' then
  begin
    if LocalRectEmpty(A) then ADest := B
    else if not LocalRectEmpty(B) then
    begin
      ADest[0] := LocalMin(A[0], B[0]); ADest[1] := LocalMin(A[1], B[1]);
      ADest[2] := LocalMax(A[2], B[2]); ADest[3] := LocalMax(A[3], B[3]);
    end;
  end
  else if (AName <> 'SetRect') and (AName <> 'CopyRect') then Exit(0);
  AWrite := True;
  if ((AName = 'UnionRect') or (AName = 'IntersectRect') or (AName = 'SubtractRect')) and LocalRectEmpty(ADest) then
  begin
    for I := 0 to 3 do ADest[I] := 0;
    Exit(0);
  end;
  Result := 1;
end;

function EmuCompareFileTime(A, B: UInt64): Cardinal;
begin
  if A < B then Exit(High(Cardinal));
  if A > B then Exit(1);
  Result := 0;
end;

function EmuIsRtlCalendar(const AName: string): Boolean;
begin
  Result := (AName = 'RtlTimeFieldsToTime') or (AName = 'RtlTimeToTimeFields') or (EmuRtlEpochBase(AName) <> 0);
end;

function EmuCalendarApiArgs(const AName: string): Integer;
begin
  if (AName = 'SystemTimeToFileTime') or (AName = 'FileTimeToSystemTime') or
    EmuIsRtlCalendar(AName) then Exit(2);
  if (AName = 'DosDateTimeToFileTime') or (AName = 'FileTimeToDosDateTime') then Exit(3);
  Result := 0;
end;

function LocalLeapYear(Y: Integer): Boolean;
begin
  Result := (Y mod 4 = 0) and ((Y mod 100 <> 0) or (Y mod 400 = 0));
end;

function LocalMonthDays(Y, M: Integer): Integer;
const Days: array[1..12] of Integer = (31,28,31,30,31,30,31,31,30,31,30,31);
begin
  Result := Days[M];
  if (M = 2) and LocalLeapYear(Y) then Inc(Result);
end;

function LocalDaysBeforeYear(Y: Integer): Int64;
var N: Integer;
begin
  N := Y - 1;
  Result := Int64(N) * 365 + N div 4 - N div 100 + N div 400 - 584388;
end;

function EmuTimeToTicks(const ATime: TEmuLocalTime; out ATicks: UInt64): Boolean;
var Y, M, I: Integer; D: Int64;
begin
  Result := False;
  ATicks := 0;
  Y := ATime[0]; M := ATime[1];
  if (Y < 1601) or (Y > 30827) or (M < 1) or (M > 12) then Exit;
  if (ATime[3] < 1) or (ATime[3] > LocalMonthDays(Y, M)) or (ATime[4] > 23) or
    (ATime[5] > 59) or (ATime[6] > 59) or (ATime[7] > 999) then Exit;
  D := LocalDaysBeforeYear(Y) + ATime[3] - 1;
  for I := 1 to M - 1 do Inc(D, LocalMonthDays(Y, I));
  ATicks := ((UInt64(D) * 86400 + UInt64(ATime[4]) * 3600 + UInt64(ATime[5]) * 60 + ATime[6]) * 1000 + ATime[7]) * 10000;
  Result := ATicks < UInt64($8000000000000000);
end;

function EmuTicksToTime(ATicks: UInt64; out ATime: TEmuLocalTime): Boolean;
var D, Remain, Lo, Hi, Mid, Y, M: Integer; Ms: UInt64;
begin
  Result := False;
  FillChar(ATime, SizeOf(ATime), 0);
  if ATicks >= UInt64($8000000000000000) then Exit;
  Ms := ATicks div 10000;
  D := Integer(Ms div 86400000);
  if D >= LocalDaysBeforeYear(30828) then Exit;
  Lo := 1601; Hi := 30827;
  while Lo < Hi do
  begin
    Mid := (Lo + Hi + 1) div 2;
    if LocalDaysBeforeYear(Mid) <= D then Lo := Mid else Hi := Mid - 1;
  end;
  Y := Lo; M := 1;
  Remain := D - Integer(LocalDaysBeforeYear(Y));
  while Remain >= LocalMonthDays(Y, M) do
  begin
    Dec(Remain, LocalMonthDays(Y, M)); Inc(M);
  end;
  ATime[0] := Word(Y); ATime[1] := Word(M); ATime[2] := Word((D + 1) mod 7);
  ATime[3] := Word(Remain + 1);
  Ms := Ms mod 86400000;
  ATime[4] := Word(Ms div 3600000); Ms := Ms mod 3600000;
  ATime[5] := Word(Ms div 60000); Ms := Ms mod 60000;
  ATime[6] := Word(Ms div 1000); ATime[7] := Word(Ms mod 1000);
  Result := True;
end;

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O > Length(B) - 4) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O > Length(B) - 2) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

// Copy only bytes physically present; a validated image supplies zero-filled pages.
function EmuRawCopySize(AFileSize: UInt64; AHeaders, AFileAlign, AVirtualSize, ARawAt, ARawSize: Cardinal;
  out ACopy: Cardinal; out AWarning: string): Boolean;
var LAvailable, LRounded: UInt64;
begin
  Result := False;
  AWarning := '';
  ACopy := 0;
  if ARawSize = 0 then Exit(True);
  // advanced-engine change (basic-engine compatible): packers put the raw data of a section below SizeOfHeaders on purpose; the bytes are only read from the file, so this is a warning
  if (AFileAlign = 0) or (UInt64(ARawAt) > AFileSize) then Exit;
  LAvailable := AFileSize - ARawAt;
  if UInt64(ARawSize) > LAvailable then
  begin
    LRounded := ((UInt64(AVirtualSize) + AFileAlign - 1) div AFileAlign) * AFileAlign;
    ACopy := Cardinal(LAvailable);
    if (AVirtualSize <> 0) and (AVirtualSize < ARawSize) and
       (UInt64(AVirtualSize) <= LAvailable) and (UInt64(ARawSize) = LRounded) then
      AWarning := 'omitted raw alignment padding at EOF'
    else
      AWarning := 'raw section clipped at EOF; missing bytes zero-filled (' +
        IntToStr(UInt64(ARawSize) - LAvailable) + ' bytes)';
  end
  else ACopy := ARawSize;
  if ARawAt < AHeaders then
  begin
    if AWarning <> '' then AWarning := AWarning + '; ';
    AWarning := AWarning + 'raw data starts inside the header area of the file (' + IntToStr(ARawAt) + ' < ' + IntToStr(AHeaders) + ')';
  end;
  if ((ARawAt mod AFileAlign) <> 0) or ((ARawSize mod AFileAlign) <> 0) then
  begin
    if AWarning <> '' then AWarning := AWarning + '; ';
    AWarning := AWarning + 'noncanonical raw alignment';
  end;
  Result := True;
end;

// Strict subset accepted by both interpreters; no mappings or guest execution.
function EmuValidateImage(const AFile: TBytes; AIs64: Boolean; const ALimits: TEmuLimits;
  out AStop: TEmuStop; out ANote: string): Boolean;
type
  TSpan = record
    First, Limit: UInt64;
  end;
var
  PE, Opt, OptSize, NSec, SecAt, I, J, Dirs: Integer;
  LHeaders, LImage, LEntry, LSectionAlign, LFileAlign, LDir, LDirSize: Cardinal;
  RVA, VS, RS, RA, LBacked: Cardinal;
  LRawWarning: string;
  VEnd, LSpan: UInt64;
  V, Raw: array[0..95] of TSpan;
  LEntryCovered, LDirCovered: Boolean;
  function Reject(const AText: string): Boolean;
  begin
    ANote := AText;
    Result := False;
  end;
  function PowerOfTwo(AValue: Cardinal): Boolean;
  begin
    Result := (AValue <> 0) and ((AValue and (AValue - 1)) = 0);
  end;
  function Overlap(const A, B: TSpan): Boolean;
  begin
    Result := (A.First < A.Limit) and (B.First < B.Limit) and
      (A.First < B.Limit) and (B.First < A.Limit);
  end;
begin
  AStop := esInvalidImage;
  ANote := '';
  if UInt64(Length(AFile)) > EmuMaxInputBytes then
  begin
    AStop := esResourceLimit;
    Exit(Reject('input file exceeds analysis limit'));
  end;
  if (Length(AFile) < $200) or (LE16(AFile, 0) <> $5A4D) then Exit(Reject('invalid DOS header'));
  if (LE32(AFile, $3C) < $40) or (UInt64(LE32(AFile, $3C)) + 24 > UInt64(Length(AFile))) then
    Exit(Reject('invalid PE header offset'));
  PE := Integer(LE32(AFile, $3C));
  if LE32(AFile, PE) <> $4550 then Exit(Reject('invalid PE signature'));
  Opt := PE + 24;
  OptSize := Integer(LE16(AFile, PE + 20));
  if UInt64(Opt) + UInt64(OptSize) > UInt64(Length(AFile)) then Exit(Reject('truncated optional header'));
  if AIs64 then
  begin
    if (LE16(AFile, PE + 4) <> $8664) or (OptSize < $F0) or (LE16(AFile, Opt) <> $20B) then
      Exit(Reject('invalid PE32+ optional header or machine'));
    Dirs := 112;
  end
  else
  begin
    if (LE16(AFile, PE + 4) <> $14C) or (OptSize < $E0) or (LE16(AFile, Opt) <> $10B) then
      Exit(Reject('invalid PE32 optional header or machine'));
    Dirs := 96;
  end;
  if UInt64(LE32(AFile, Opt + Dirs - 4)) * 8 > UInt64(OptSize - Dirs) then
    Exit(Reject('data directories exceed optional header'));
  NSec := Integer(LE16(AFile, PE + 6));
  SecAt := Opt + OptSize;
  if (NSec < 1) or (NSec > 96) or (UInt64(SecAt) + UInt64(NSec) * 40 > UInt64(Length(AFile))) then
    Exit(Reject('invalid section table'));
  LHeaders := LE32(AFile, Opt + 60);
  LImage := LE32(AFile, Opt + 56);
  LEntry := LE32(AFile, Opt + 16);
  LSectionAlign := LE32(AFile, Opt + 32);
  LFileAlign := LE32(AFile, Opt + 36);
  if (LImage > ALimits.MaxImageBytes) or (LImage > ALimits.MaxMemoryBytes) or (LImage > EmuMaxInputBytes) then
  begin
    AStop := esResourceLimit;
    Exit(Reject('image exceeds analysis limit'));
  end;
  if (LSectionAlign < $1000) or not PowerOfTwo(LSectionAlign) or
     (LFileAlign < $200) or (LFileAlign > $10000) or not PowerOfTwo(LFileAlign) or
     (LFileAlign > LSectionAlign) or (LImage < $1000) then
    Exit(Reject('unsupported PE alignment or image size'));
  if (LHeaders < UInt64(SecAt) + UInt64(NSec) * 40) or (LHeaders > LImage) or
     (UInt64(LHeaders) > UInt64(Length(AFile))) or ((LHeaders mod LFileAlign) <> 0) then
    Exit(Reject('invalid SizeOfHeaders'));
  if LEntry >= LImage then Exit(Reject('entry RVA outside image'));
  LDir := 0;
  LDirSize := 0;
  if LE32(AFile, Opt + Dirs - 4) >= 2 then
  begin
    LDir := LE32(AFile, Opt + Dirs + 8);
    LDirSize := LE32(AFile, Opt + Dirs + 12);
    if (LDir <> 0) or (LDirSize <> 0) then
      if (LDir < LHeaders) or (LDirSize < 20) or (UInt64(LDir) + LDirSize > LImage) then
        Exit(Reject('invalid import directory span'));
  end;
  LEntryCovered := False;
  LDirCovered := LDir = 0;
  for I := 0 to NSec - 1 do
  begin
    VS := LE32(AFile, SecAt + I * 40 + 8);
    RVA := LE32(AFile, SecAt + I * 40 + 12);
    RS := LE32(AFile, SecAt + I * 40 + 16);
    RA := LE32(AFile, SecAt + I * 40 + 20);
    LSpan := VS;
    if RS > LSpan then LSpan := RS;
    VEnd := UInt64(RVA) + LSpan;
    if (LSpan = 0) or (RVA < LHeaders) or ((RVA mod LSectionAlign) <> 0) or (VEnd > UInt64(LImage) + LSectionAlign - 1) then
      Exit(Reject('invalid virtual section span ' + IntToStr(I)));
    if not EmuRawCopySize(UInt64(Length(AFile)), LHeaders, LFileAlign, VS, RA, RS,
      LBacked, LRawWarning) then Exit(Reject('invalid raw section span (file bounds) ' + IntToStr(I)));
    // Do not silently drop bytes beyond the old loader's rounded virtual size.
    if UInt64(RS) > ((UInt64(VS) + $FFF) and not UInt64($FFF)) then
      Exit(Reject('raw section exceeds supported virtual size ' + IntToStr(I)));
    V[I].First := RVA;
    V[I].Limit := VEnd;
    Raw[I].First := RA;
    Raw[I].Limit := UInt64(RA) + LBacked;
    for J := 0 to I - 1 do
      if Overlap(V[I], V[J]) or Overlap(Raw[I], Raw[J]) then
        Exit(Reject('overlapping sections ' + IntToStr(J) + '/' + IntToStr(I)));
    if (LDir >= RVA) and (UInt64(LDir) + LDirSize <= UInt64(RVA) + LBacked) then LDirCovered := True;
    if (LEntry >= RVA) and (UInt64(LEntry) < UInt64(RVA) + LBacked) and
       ((LE32(AFile, SecAt + I * 40 + 36) and $20000000) <> 0) then LEntryCovered := True;
  end;
  if not LDirCovered then Exit(Reject('import directory is not file-backed'));
  if not LEntryCovered then Exit(Reject('entry RVA is not backed by executable section data'));
  AStop := esNone;
  Result := True;
end;

{ TEmu }

constructor TEmu.Create;
begin
  inherited Create;
  EmuFpuInit(FFpu);
  FLimits := EmuDefaultLimits;
  SetLength(FPages, PageCount);
  SetLength(FPageRights, PageCount);
  SetLength(FWritten, PageCount);
  SetLength(FWrittenBytes, PageCount);
  SetLength(FOwn, PageCount);
  FHeapNext := HeapBase;
end;

destructor TEmu.Destroy;
begin
  FWindows.Free;
  inherited Destroy;
end;

procedure TEmu.Fault(const AText: string);
begin
  raise EEmuFault.Create(AText);
end;

procedure TEmu.FaultHard(const AText: string);
begin
  raise EEmuHard.Create(AText);
end;

procedure TEmu.RecordAudit(AKind: TEmuAuditKind; const AText: string);
begin
  EmuRecordAudit(FDiagnostics, FApiLog, FApiLogDropped, AKind, FSteps, FStop, AText);
end;

procedure TEmu.CollectDiagnostics(var AResult: TEmuResult);
begin
  FDiagnostics.StepsObserved := FSteps;
  FDiagnostics.BudgetedMemoryBytes := BudgetedMemory;
  FDiagnostics.AllocationRequests := Cardinal(FAllocationRequests);
  FDiagnostics.ModuleTokens := Cardinal(Length(FModules) - FBaseModules);
  FDiagnostics.ApiSymbols := Cardinal(Length(FApis) - FBaseApis);
  FDiagnostics.ApiLookupWork := FApiLookupWork;
  FDiagnostics.ModuleLookupWork := FModuleLookupWork;
  AResult.Diagnostics := FDiagnostics;
  AResult.ApiLog := FApiLog;
  AResult.ApiLogDropped := FApiLogDropped;
  AResult.ImportsTruncated := AResult.ImportsTruncated or FImportsIncomplete;
end;

procedure TEmu.DenyMemory(const AText: string);
begin
  FStop := esMemoryProtection;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu.DenyResource(const AText: string);
begin
  FStop := esPolicyDenied;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu.ResourceLimit(const AText: string);
begin
  FStop := esResourceLimit;
  RecordAudit(eakTerminal, AText);
  FaultHard(AText);
end;

procedure TEmu.ChargeAllocation;
begin
  if FAllocationRequests >= EmuMaxAllocationRequests then ResourceLimit('guest allocation request limit');
  CheckDeadline;
  Inc(FAllocationRequests);
end;

procedure TEmu.CheckDeadline;
begin
  if (FDeadline <> 0) and (GetTickCount64 >= FDeadline) then
  begin
    FStop := esTimeLimit;
    FaultHard('analysis time limit');
  end;
end;

// An exception of the program (a breakpoint, a division by zero, a memory fault): when the program has put a handler into the chain at fs:[0], the handler is called with the
// structures that Windows would make (EXCEPTION_RECORD, CONTEXT) and the run goes on where the handler says (many loaders use this on purpose). False: no handler.
function TEmu.DeliverException(ACode, AAddress, AContextEip: Cardinal; AParams: Integer; AInfo0, AInfo1: Cardinal): Boolean;
var
  LHead, LCtx, LRec, LSp: Cardinal;
  I: Integer;
begin
  Result := False;
  if FExcCount >= 200 then Exit;
  if not Mapped(TebBase) then Exit;
  LHead := Read32(TebBase);
  if (LHead = $FFFFFFFF) or (LHead = 0) or not Mapped(LHead) or not Mapped(LHead + 4) then Exit;
  Inc(FExcCount);
  LSp := (R[4] - $600) and not Cardinal(15);
  LCtx := LSp - $2D0;
  LRec := LCtx - $60;
  for I := 0 to (($2D0 + $60 + $40) div 4) - 1 do
    WriteN(LRec + Cardinal(I) * 4, 4, 0);
  // the record
  WriteN(LRec, 4, ACode);
  WriteN(LRec + $C, 4, AAddress);
  WriteN(LRec + $10, 4, Cardinal(AParams));
  WriteN(LRec + $14, 4, AInfo0);
  WriteN(LRec + $18, 4, AInfo1);
  // the context
  WriteN(LCtx, 4, $10007);
  WriteN(LCtx + $9C, 4, R[7]);
  WriteN(LCtx + $A0, 4, R[6]);
  WriteN(LCtx + $A4, 4, R[3]);
  WriteN(LCtx + $A8, 4, R[2]);
  WriteN(LCtx + $AC, 4, R[1]);
  WriteN(LCtx + $B0, 4, R[0]);
  WriteN(LCtx + $B4, 4, R[5]);
  WriteN(LCtx + $B8, 4, AContextEip);
  WriteN(LCtx + $BC, 4, $1B);
  WriteN(LCtx + $C0, 4, FlagsValue);
  WriteN(LCtx + $C4, 4, R[4]);
  WriteN(LCtx + $C8, 4, $23);
  // the call of the handler: handler(record, frame, context, dispatcher), the return address first
  // while the handler runs, fs:[0] is a frame of the dispatcher whose link is the frame that is handled (a handler of a loader walks from there to its own frame)
  WriteN(LRec - $20, 4, LHead);
  WriteN(LRec - $1C, 4, SehReturn);
  WriteN(TebBase, 4, LRec - $20);
  R[4] := LRec - $40;
  WriteN(R[4], 4, SehReturn);
  WriteN(R[4] + 4, 4, LRec);
  WriteN(R[4] + 8, 4, LHead);
  WriteN(R[4] + 12, 4, LCtx);
  WriteN(R[4] + 16, 4, LRec - $10);
  SetLength(FSehCtx, Length(FSehCtx) + 1);
  FSehCtx[High(FSehCtx)] := LCtx;
  SetLength(FSehHead, Length(FSehHead) + 1);
  FSehHead[High(FSehHead)] := LHead;
  FEip := Read32(LHead + 4);
  Result := True;
end;

// The handler returned: 0 = continue with the context (which the handler may have changed), anything else ends the run here
procedure TEmu.ReturnFromHandler;
var
  LCtx: Cardinal;
begin
  if Length(FSehCtx) = 0 then
  begin
    FStop := esBadInstruction;
    FNote := 'return of a handler without an exception';
    Exit;
  end;
  LCtx := FSehCtx[High(FSehCtx)];
  WriteN(TebBase, 4, FSehHead[High(FSehHead)]);
  SetLength(FSehCtx, Length(FSehCtx) - 1);
  SetLength(FSehHead, Length(FSehHead) - 1);
  if R[0] <> 0 then
  begin
    FStop := esBadInstruction;
    FNote := 'a handler of an exception did not continue (result ' + IntToStr(R[0]) + ')';
    Exit;
  end;
  R[7] := Read32(LCtx + $9C);
  R[6] := Read32(LCtx + $A0);
  R[3] := Read32(LCtx + $A4);
  R[2] := Read32(LCtx + $A8);
  R[1] := Read32(LCtx + $AC);
  R[0] := Read32(LCtx + $B0);
  R[5] := Read32(LCtx + $B4);
  SetFlagsValue(Read32(LCtx + $C0));
  R[4] := Read32(LCtx + $C4);
  FEip := Read32(LCtx + $B8);
end;

function TEmu.PageOf(AAddr: Cardinal): Integer;
begin
  Result := Integer(AAddr shr PageBits);
end;

procedure TEmu.MapPages(AAddr, ASize: Cardinal; AOwn: Boolean);
var
  LFirst, LLast, I: Integer;
begin
  if ASize = 0 then Exit;
  if UInt64(AAddr) + ASize > UInt64($100000000) then FaultHard('mapping address overflow');
  LFirst := PageOf(AAddr);
  LLast := Integer((UInt64(AAddr) + ASize - 1) shr PageBits);
  if BudgetedMemory + UInt64(LLast - LFirst + 1) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('mapping exceeds memory budget');
  for I := LFirst to LLast do
  begin
    if (I and $FF) = 0 then CheckDeadline;
    if Length(FPages[I]) <> 0 then
    begin DenyMemory('mapping overlaps existing page at 0x' + IntToHex(UInt64(I) shl PageBits, 1)); end;
  end;
  CheckDeadline;
  for I := LFirst to LLast do
  begin
    if (I and $FF) = 0 then CheckDeadline;
    SetLength(FPages[I], PageSize);
    FPageRights[I] := [epaRead, epaWrite];
    FOwn[I] := AOwn;
    Inc(FMappedBytes, PageSize);
  end;
end;

function TEmu.Mapped(AAddr: Cardinal): Boolean;
begin
  Result := Length(FPages[PageOf(AAddr)]) <> 0;
end;

function TEmu.RequireAccess(AAddr: Cardinal; AAccess: TEmuPageAccess): Integer;
var
  P: Integer;
begin
  P := PageOf(AAddr);
  if Length(FPages[P]) = 0 then
  begin
    FFaultAddr := AAddr;
    FFaultWrite := AAccess = epaWrite;
    Fault(EmuAccessName(AAccess) + ' at 0x' + IntToHex(AAddr, 1));
  end;
  if (AAccess = epaExecute) and (epaRead in FPageRights[P]) and (FImageBase <> 0) and (AAddr >= FImageBase) and (AAddr < FImageBase + FSizeOfImage) then
    Exit(P);   // a readable page of the program image may be executed (a 32 bit program without data execution prevention; the loaders of packers run code that they wrote into a data section)
  if not (AAccess in FPageRights[P]) and (AAddr >= FImageBase) and (AAddr < FImageBase + FSizeOfImage) and (FImageBase <> 0) then
  begin
    // a page of the program image that does not allow this access (the header page is read only): an access violation that the program can handle, as under Windows
    // (a loader of Petite ends its table of blocks with a write to the header page, and its handler continues the loader)
    FFaultAddr := AAddr;
    FFaultWrite := AAccess = epaWrite;
    Fault('page rights: ' + EmuAccessName(AAccess) + ' at 0x' + IntToHex(AAddr, 1));
  end;
  if not (AAccess in FPageRights[P]) then
  begin
    DenyMemory('page policy denied ' + EmuAccessName(AAccess) + ' at 0x' + IntToHex(AAddr, 1));
  end;
  Result := P;
end;

procedure TEmu.CheckSpan(AAddr: Cardinal; ASize: Integer);
begin
  if (ASize <= 0) or (UInt64(AAddr) >= UInt64($100000000)) or (UInt64(ASize) > UInt64($100000000) - UInt64(AAddr)) then
  begin DenyMemory('memory span outside guest address space at 0x' + IntToHex(AAddr, 1) + ', size ' + IntToStr(ASize)); end;
end;

procedure TEmu.SetPageRights(AAddr: Cardinal; ASize: Cardinal; ARights: TEmuPageRights);
var
  LKey, LLast: UInt64;
  P: Integer;
begin
  if ASize = 0 then Exit;
  if (UInt64(AAddr) >= UInt64($100000000)) or (UInt64(ASize) > UInt64($100000000) - UInt64(AAddr)) then
    FaultHard('invalid page rights range');
  LLast := (UInt64(AAddr) + ASize - 1) shr PageBits;
  for LKey := UInt64(AAddr) shr PageBits to LLast do
  begin
    if (LKey and $FF) = 0 then CheckDeadline;
    P := Integer(LKey);
    if Length(FPages[P]) = 0 then FaultHard('page rights range is not mapped');
    FPageRights[P] := ARights;
  end;
end;

procedure TEmu.TrackVirtualRegion(AAddr, ASize: Cardinal);
var N: Integer;
begin
  N := Length(FVirtualRegions);
  if N >= EmuMaxAllocationRequests then ResourceLimit('virtual region limit');
  SetLength(FVirtualRegions, N + 1);
  FVirtualRegions[N].First := AAddr;
  FVirtualRegions[N].Limit := UInt64(AAddr) + ((UInt64(ASize) + PageSize - 1) and not UInt64(PageSize - 1));
end;

function TEmu.ProtectVirtualRegion(AAddr, ASize: Cardinal; AProtection: Cardinal; AOld: Cardinal): Cardinal;
var
  LFirst, LLimit, LKey: UInt64;
  LNewRights: TEmuPageRights;
  LPrevious: Cardinal;
  I, P: Integer;
  LOwned: Boolean;
begin
  if not EmuDecodeProtection(AProtection, LNewRights) then
    DenyResource('VirtualProtect: unsupported guest page protection');
  if (ASize = 0) or (UInt64(AAddr) >= UInt64($100000000)) or
    (UInt64(ASize) > UInt64($100000000) - UInt64(AAddr)) then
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
    P := PageOf(Cardinal(LKey shl PageBits));
    if Length(FPages[P]) = 0 then DenyMemory('VirtualProtect: unmapped guest page');
    if LKey = (LFirst shr PageBits) then LPrevious := EmuEncodeProtection(FPageRights[P]);
  end;
  if LPrevious = 0 then DenyResource('VirtualProtect: original rights have no supported protection value');
  CheckLocalWrites(AOld, 4, 0, 0);
  CheckDeadline;
  WriteN(AOld, 4, LPrevious);
  // All affected pages and the output have been checked. Commit only guest metadata.
  for LKey := LFirst shr PageBits to (LLimit shr PageBits) - 1 do
  begin
    P := PageOf(Cardinal(LKey shl PageBits));
    FPageRights[P] := LNewRights;
  end;
  RecordAudit(eakGuestDiagnostic, 'guest VirtualProtect: base 0x' + IntToHex(LFirst, 1) +
    ' size 0x' + IntToHex(LLimit - LFirst, 1) + ' old 0x' + IntToHex(LPrevious, 1) +
    ' new 0x' + IntToHex(AProtection, 1));
  Result := 1;
end;

// whether the run wrote any page of the image
function TEmu.ImageWritten: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := PageOf(FImageBase) to PageOf(FImageBase + FSizeOfImage - 1) do
    if FWritten[I] then Exit(True);
end;

function TEmu.Read8(AAddr: Cardinal): Cardinal;
var
  P: Integer;
begin
  P := PageOf(AAddr);
  if Length(FPages[P]) = 0 then
  begin
    // the start of a function of Windows (a loader can look at the first bytes of an API for a breakpoint): the usual "mov edi, edi" of the functions of Windows
    if (AAddr >= FakeApiBase) and (AAddr < FakeApiLimit) then
    begin
      if (AAddr and 1) = 0 then Exit($8B) else Exit($FF);
    end;
    FFaultAddr := AAddr;
    FFaultWrite := False;
    Fault(Format('read at 0x%x', [AAddr]));
  end;
  RequireAccess(AAddr, epaRead);
  Result := FPages[P][AAddr and (PageSize - 1)];
end;

function TEmu.Read16(AAddr: Cardinal): Cardinal;
begin
  CheckSpan(AAddr, 2);
  Result := Read8(AAddr) or (Read8(AAddr + 1) shl 8);
end;

function TEmu.Read32(AAddr: Cardinal): Cardinal;
var
  P: Integer;
  O: Cardinal;
begin
  CheckSpan(AAddr, 4);
  P := PageOf(AAddr);
  O := AAddr and (PageSize - 1);
  if (O <= PageSize - 4) and (Length(FPages[P]) <> 0) then
  begin
    RequireAccess(AAddr, epaRead);
    Result := Cardinal(FPages[P][O]) or (Cardinal(FPages[P][O + 1]) shl 8) or (Cardinal(FPages[P][O + 2]) shl 16) or (Cardinal(FPages[P][O + 3]) shl 24);
  end
  else
    Result := Read8(AAddr) or (Read8(AAddr + 1) shl 8) or (Read8(AAddr + 2) shl 16) or (Read8(AAddr + 3) shl 24);
end;

function TEmu.ReadN(AAddr: Cardinal; ASize: Integer): Cardinal;
begin
  if (AAddr < StackTop - StackSize) or (AAddr >= StackTop + $1000) then Inc(FReadCount);
  case ASize of
    1: Result := Read8(AAddr);
    2: Result := Read16(AAddr);
  else
    Result := Read32(AAddr);
  end;
end;

procedure TEmu.Write8(AAddr: Cardinal; AValue: Cardinal);
var
  P: Integer;
begin
  P := RequireAccess(AAddr, epaWrite);
  if Length(FWrittenBytes[P]) = 0 then
  begin
    if BudgetedMemory + PageSize > FLimits.MaxMemoryBytes then begin FStop := esResourceLimit; FaultHard('write tracking exceeds memory budget'); end;
    Inc(FMappedBytes, PageSize);
    SetLength(FWrittenBytes[P], PageSize);
    FillChar(FWrittenBytes[P][0], PageSize, 0);
  end;
  FPages[P][AAddr and (PageSize - 1)] := Byte(AValue);
  FWritten[P] := True;
  FWrittenBytes[P][AAddr and (PageSize - 1)] := 1;
  if (AAddr < StackTop - StackSize) or (AAddr >= StackTop + $1000) then Inc(FWriteCount);
end;

procedure TEmu.WriteN(AAddr: Cardinal; ASize: Integer; AValue: Cardinal);
var
  I: Integer;
begin
  CheckSpan(AAddr, ASize);
  RequireAccess(AAddr, epaWrite);
  if ASize > 1 then RequireAccess(AAddr + Cardinal(ASize - 1), epaWrite);
  for I := 0 to ASize - 1 do
    Write8(AAddr + Cardinal(I), AValue shr (8 * I));
end;

function TEmu.Fetch8: Cardinal;
var
  P: Integer;
begin
  if UInt64(FEip) - UInt64(FStart) > 14 then FaultHard('instruction exceeds 15 bytes');
  P := RequireAccess(FEip, epaExecute);
  Result := FPages[P][Integer(FEip and (PageSize - 1))];
  Inc(FEip);
end;

function TEmu.Fetch16: Cardinal;
var
  I: Integer;
begin
  CheckSpan(FEip, 2);
  Result := 0;
  for I := 0 to 1 do Result := Result or (Cardinal(Fetch8) shl (I * 8));
end;

function TEmu.Fetch32: Cardinal;
var
  I: Integer;
begin
  CheckSpan(FEip, 4);
  Result := 0;
  for I := 0 to 3 do Result := Result or (Cardinal(Fetch8) shl (I * 8));
end;

function TEmu.Mask(ASize: Integer): Cardinal;
begin
  case ASize of
    1: Result := $FF;
    2: Result := $FFFF;
  else
    Result := $FFFFFFFF;
  end;
end;

function TEmu.SignBit(ASize: Integer): Cardinal;
begin
  case ASize of
    1: Result := $80;
    2: Result := $8000;
  else
    Result := $80000000;
  end;
end;

function TEmu.GetReg(AIndex, ASize: Integer): Cardinal;
begin
  case ASize of
    1: if AIndex < 4 then Result := R[AIndex] and $FF else Result := (R[AIndex - 4] shr 8) and $FF;
    2: Result := R[AIndex] and $FFFF;
  else
    Result := R[AIndex];
  end;
end;

procedure TEmu.SetReg(AIndex, ASize: Integer; AValue: Cardinal);
begin
  case ASize of
    1:
      if AIndex < 4 then R[AIndex] := (R[AIndex] and $FFFFFF00) or (AValue and $FF)
      else R[AIndex - 4] := (R[AIndex - 4] and $FFFF00FF) or ((AValue and $FF) shl 8);
    2: R[AIndex] := (R[AIndex] and $FFFF0000) or (AValue and $FFFF);
  else
    R[AIndex] := AValue;
  end;
end;

procedure TEmu.DecodeModRM(ADispScale: Integer);
var
  LModRM, LSib, LBase, LIndex, LScale: Cardinal;
  LEa: Cardinal;
begin
  LModRM := Fetch8;
  FMod := Integer(LModRM shr 6);
  FRegField := Integer((LModRM shr 3) and 7);
  FRm := Integer(LModRM and 7);
  FIsReg := FMod = 3;
  if FIsReg then Exit;
  LEa := 0;
  if FAddr16 then
  begin
    // 16 bit addressing: bx+si, bx+di, bp+si, bp+di, si, di, bp (disp16 when mod = 0), bx
    case FRm of
      0: LEa := (R[3] + R[6]) and $FFFF;
      1: LEa := (R[3] + R[7]) and $FFFF;
      2: LEa := (R[5] + R[6]) and $FFFF;
      3: LEa := (R[5] + R[7]) and $FFFF;
      4: LEa := R[6] and $FFFF;
      5: LEa := R[7] and $FFFF;
      6: if FMod = 0 then LEa := Fetch16 else LEa := R[5] and $FFFF;
    else
      LEa := R[3] and $FFFF;
    end;
    if FMod = 1 then
      LEa := (LEa + Cardinal(Integer(ShortInt(Byte(Fetch8))) * ADispScale)) and $FFFF
    else if FMod = 2 then
      LEa := (LEa + Fetch16) and $FFFF;
    if FSeg = 1 then
      LEa := Cardinal(LEa + TebBase);
    FEa := LEa;
    Exit;
  end;
  if FRm = 4 then
  begin
    LSib := Fetch8;
    LScale := LSib shr 6;
    LIndex := (LSib shr 3) and 7;
    LBase := LSib and 7;
    if (LBase = 5) and (FMod = 0) then
      LEa := Fetch32
    else
      LEa := R[LBase];
    if LIndex <> 4 then
      LEa := Cardinal(LEa + (R[LIndex] shl LScale));
  end
  else if (FRm = 5) and (FMod = 0) then
    LEa := Fetch32
  else
    LEa := R[FRm];
  if FMod = 1 then
    LEa := Cardinal(LEa + Cardinal(Integer(ShortInt(Byte(Fetch8))) * ADispScale))
  else if FMod = 2 then
    LEa := Cardinal(LEa + Fetch32);
  if FSeg = 1 then
    LEa := Cardinal(LEa + TebBase);
  FEa := LEa;
end;

function TEmu.GetRM(ASize: Integer): Cardinal;
begin
  if FIsReg then Result := GetReg(FRm, ASize) else Result := ReadN(FEa, ASize);
end;

procedure TEmu.SetRM(ASize: Integer; AValue: Cardinal);
begin
  if FIsReg then SetReg(FRm, ASize, AValue) else WriteN(FEa, ASize, AValue);
end;

procedure TEmu.Push(AValue: Cardinal);
var
  LNew: Cardinal;
begin
  // the stack pointer changes only when the write worked (a push that faults leaves it as it was: a handler of the exception sees the right value)
  LNew := Cardinal(R[4] - 4);
  WriteN(LNew, 4, AValue);
  R[4] := LNew;
end;

function TEmu.Pop: Cardinal;
begin
  Result := Read32(R[4]);
  R[4] := Cardinal(R[4] + 4);
end;

procedure TEmu.SetSZP(AResult: Cardinal; ASize: Integer);
begin
  AResult := AResult and Mask(ASize);
  ZF := AResult = 0;
  SF := (AResult and SignBit(ASize)) <> 0;
  PF := ParityTable[Integer((AResult and $F) xor ((AResult shr 4) and $F))] <> 0;
end;

function TEmu.Alu(AOp: Integer; A, B: Cardinal; ASize: Integer): Cardinal;
var
  LM, LSign, LC: Cardinal;
  T: UInt64;
begin
  LM := Mask(ASize);
  LSign := SignBit(ASize);
  A := A and LM;
  B := B and LM;
  case AOp of
    0, 2: // add, adc
      begin
        LC := 0;
        if (AOp = 2) and CF then LC := 1;
        T := UInt64(A) + UInt64(B) + LC;
        Result := Cardinal(T) and LM;
        CF := T > LM;
        OF_ := ((A xor Result) and (B xor Result) and LSign) <> 0;
        AF := ((A xor B xor Result) and $10) <> 0;
      end;
    3, 5, 7: // sbb, sub, cmp
      begin
        LC := 0;
        if (AOp = 3) and CF then LC := 1;
        T := UInt64(A) - UInt64(B) - LC;
        Result := Cardinal(T) and LM;
        CF := UInt64(A) < UInt64(B) + LC;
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

function TEmu.ShiftOp(AOp: Integer; A: Cardinal; ACount: Integer; ASize: Integer): Cardinal;
var
  LBits, N, I: Integer;
  LM, LSign: Cardinal;
  LCarry, LOut: Boolean;
  T: UInt64;
begin
  LBits := ASize * 8;
  LM := Mask(ASize);
  LSign := SignBit(ASize);
  A := A and LM;
  N := ACount and 31;
  if N = 0 then Exit(A);
  Result := A;
  case AOp of
    0: // rol
      begin
        N := N mod LBits;
        if N <> 0 then Result := ((A shl N) or (A shr (LBits - N))) and LM;
        CF := (Result and 1) <> 0;
        OF_ := ((Result and LSign) <> 0) <> CF;
      end;
    1: // ror
      begin
        N := N mod LBits;
        if N <> 0 then Result := ((A shr N) or (A shl (LBits - N))) and LM;
        CF := (Result and LSign) <> 0;
        OF_ := ((Result and LSign) <> 0) <> ((Result and (LSign shr 1)) <> 0);
      end;
    2: // rcl
      begin
        N := N mod (LBits + 1);
        if N = 0 then Exit(A);
        for I := 1 to N do
        begin
          LCarry := CF;
          CF := (Result and LSign) <> 0;
          Result := ((Result shl 1) and LM) or Cardinal(Ord(LCarry));
        end;
        OF_ := ((Result and LSign) <> 0) <> CF;
      end;
    3: // rcr
      begin
        N := N mod (LBits + 1);
        if N = 0 then Exit(A);
        for I := 1 to N do
        begin
          LCarry := CF;
          CF := (Result and 1) <> 0;
          Result := (Result shr 1) or (Cardinal(Ord(LCarry)) * LSign);
        end;
        OF_ := ((Result and LSign) <> 0) <> ((Result and (LSign shr 1)) <> 0);
      end;
    4, 6: // shl, sal
      begin
        T := UInt64(A) shl N;
        Result := Cardinal(T) and LM;
        if N <= LBits then CF := ((T shr LBits) and 1) <> 0 else CF := False;
        OF_ := ((Result and LSign) <> 0) <> CF;
        SetSZP(Result, ASize);
      end;
    5: // shr
      begin
        if N <= LBits then CF := ((A shr (N - 1)) and 1) <> 0 else CF := False;
        if N >= 32 then Result := 0 else Result := A shr N;
        OF_ := (A and LSign) <> 0;
        SetSZP(Result, ASize);
      end;
    7: // sar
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

function TEmu.Cond(ACode: Integer): Boolean;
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

function TEmu.FlagsValue: Cardinal;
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

procedure TEmu.SetFlagsValue(AValue: Cardinal);
begin
  CF := (AValue and 1) <> 0;
  PF := (AValue and 4) <> 0;
  AF := (AValue and $10) <> 0;
  ZF := (AValue and $40) <> 0;
  SF := (AValue and $80) <> 0;
  DF := (AValue and $400) <> 0;
  OF_ := (AValue and $800) <> 0;
  // the trap flag: the exception single step follows the instruction after this one (a loader of Petite continues in its handler this way)
  if (AValue and $100) <> 0 then FTrapDelay := 2;
end;

// a jump, call or return that goes somewhere else: into memory of the image that was written by the run = the unpacked program starts there
procedure TEmu.Jump(ATarget: Cardinal);
var
  P: Integer;
  LEnd: Cardinal;
  LCall: Boolean;
begin
  LCall := FInCall;
  FInCall := False;
  P := PageOf(ATarget);
  if (FStop = esNone) and (ATarget <> ReturnStub) and Mapped(ATarget) then RequireAccess(ATarget, epaExecute);
  if (FStop = esNone) and (FStageHi <> 0) and (ATarget >= FStageLo) and (ATarget < FStageHi) then
  begin
    // a jump inside the second stage of the loader (relocation, check of the file): not the start of the program
  end
  else if (FStop = esNone) and (FStageHi <> 0) and (ATarget >= FImageBase) and (ATarget < FImageBase + FSizeOfImage) then
  begin
    // the jump out of the second stage of the loader: the program starts here, also when the loader did not write this code (a section that the packer left as it was)
    FStop := esTailJump;
    FTailTarget := ATarget;
  end
  // the code at the target must be what the run wrote (its first bytes), not a page in which only variables were written
  else if FOwn[P] and FWritten[P] and (Length(FWrittenBytes[P]) <> 0) and (FWrittenBytes[P][ATarget and (PageSize - 1)] <> 0) and (ATarget >= FImageBase) and (ATarget < FImageBase + FSizeOfImage) and (FStop = esNone) and not LCall and (PageOf(FStart) <> P) then   // a jump inside the page of the code that makes it is a branch of that code, not the end of the loader
  begin
    if (FStageHi = 0) and SecondStage(ATarget, LEnd) then
    begin
      // the code here ends in popad, popf and a jump: the loader has one more stage (Petite) and the program starts at the target of that jump
      FStageLo := ATarget;
      FStageHi := LEnd;
      FStageTarget := ATarget;
    end
    // the stack is where it was at the start (pushad and popad are paired): the loader has finished. A jump with the registers still on the stack goes to a second stage of the packer.
    // a jump out of the second stage is the start of the program whatever the stack is (the stage has pushed and popped its own values)
    else if (FStageHi <> 0) or (R[4] + 16 >= FEsp0) then
    begin
      FStop := esTailJump;
      FTailTarget := ATarget;
    end
    else if FEarlyTarget = 0 then
    begin
      FEarlyTarget := ATarget;
      FEarlySteps := FSteps;
    end;
  end
  // the loader ends with a jump (or a return) with the stack balanced into a page of the image in which it wrote, to code that it left as it was in the file (a packer that stores a part
  // of the program as it is: the start of the program is in that part)
  else if (FStop = esNone) and not LCall and FOwn[P] and FWritten[P] and (FStageHi = 0) and (ATarget >= FImageBase) and (ATarget < FImageBase + FSizeOfImage) and
    (PageOf(FStart) <> P) and (FWriteCount > 4096) and (R[4] + 16 >= FEsp0) and (Length(FSehCtx) > 0) and (FEarlyTarget = 0) then
  begin
    FStop := esTailJump;
    FTailTarget := ATarget;
  end;
  FEip := ATarget;
end;

// The return of an API call to an address in the image that no call instruction precedes: the loader pushed that address and jumped to the API (the end of Petite 2.4: an API call
// that returns to the start of the program). It is a jump to the start of the program, not the return of a call.
function TEmu.ReturnIsJump(ATarget: Cardinal): Boolean;
begin
  Result := False;
  if (FStop <> esNone) or (ATarget < FImageBase) or (ATarget >= FImageBase + FSizeOfImage) or (ATarget - FImageBase < 6) then Exit;
  if PeekByte(ATarget - 5) = $E8 then Exit;
  if (PeekByte(ATarget - 6) = $FF) and (PeekByte(ATarget - 5) in [$15, $95]) then Exit;
  if (PeekByte(ATarget - 2) = $FF) and ((PeekByte(ATarget - 1) and $F8) = $D0) then Exit;
  if (PeekByte(ATarget - 3) = $FF) and ((PeekByte(ATarget - 2) and $F8) = $50) then Exit;
  Result := True;
end;

// The bytes of the image that the run holds, $100 for a page that is not there
function TEmu.PeekByte(AAddr: Cardinal): Cardinal;
var
  P: Integer;
begin
  P := PageOf(AAddr);
  if Length(FPages[P]) = 0 then Result := $100 else Result := FPages[P][AAddr and (PageSize - 1)];
end;

// True when the code that starts at ATarget has, in its first 768 bytes, popad, popf and a near jump into the image that leaves this code (the end of a loader that has a second stage);
// AEnd is the address behind that jump. The jump itself is not looked at as the start of the program until the run reaches it.
function TEmu.SecondStage(ATarget: Cardinal; out AEnd: Cardinal): Boolean;
var
  I, LPos, LLimit, LDest: Cardinal;
begin
  Result := False;
  AEnd := 0;
  LLimit := ATarget + $300;
  if LLimit > FImageBase + FSizeOfImage then LLimit := FImageBase + FSizeOfImage;
  I := ATarget;
  while I + 9 <= LLimit do
  begin
    if PeekByte(I) = $61 then
    begin
      LPos := I + 1;
      if (PeekByte(LPos) = $66) and (PeekByte(LPos + 1) = $9D) then
        Inc(LPos, 2)
      else if PeekByte(LPos) = $9D then
        Inc(LPos)
      else
        LPos := 0;
      if (LPos <> 0) and (PeekByte(LPos) = $E9) then
      begin
        LDest := LPos + 5 + (PeekByte(LPos + 1) or (PeekByte(LPos + 2) shl 8) or (PeekByte(LPos + 3) shl 16) or (PeekByte(LPos + 4) shl 24));
        if (LDest >= FImageBase) and (LDest < FImageBase + FSizeOfImage) and ((LDest < ATarget) or (LDest >= LPos + 5)) then
        begin
          AEnd := LPos + 5;
          Exit(True);
        end;
      end;
    end;
    Inc(I);
  end;
end;

procedure TEmu.StringOp(AOpcode: Cardinal);
var
  LSize: Integer;
  LStep: Cardinal;
  LCount: Cardinal;
  A, B: Cardinal;
  LCompare: Boolean;
begin
  if (AOpcode and 1) = 0 then LSize := 1 else if FOpSize16 then LSize := 2 else LSize := 4;
  if DF then LStep := Cardinal(-LSize) else LStep := Cardinal(LSize);
  LCompare := (AOpcode = $A6) or (AOpcode = $A7) or (AOpcode = $AE) or (AOpcode = $AF);
  if FRep <> 0 then LCount := R[1] else LCount := 1;
  while LCount > 0 do
  begin
    case AOpcode of
      $A4, $A5: begin WriteN(R[7], LSize, ReadN(R[6], LSize)); R[6] := Cardinal(R[6] + LStep); R[7] := Cardinal(R[7] + LStep); end;
      $AA, $AB: begin WriteN(R[7], LSize, GetReg(0, LSize)); R[7] := Cardinal(R[7] + LStep); end;
      $AC, $AD: begin SetReg(0, LSize, ReadN(R[6], LSize)); R[6] := Cardinal(R[6] + LStep); end;
      $A6, $A7: begin A := ReadN(R[6], LSize); B := ReadN(R[7], LSize); Alu(7, A, B, LSize); R[6] := Cardinal(R[6] + LStep); R[7] := Cardinal(R[7] + LStep); end;
      $AE, $AF: begin B := ReadN(R[7], LSize); Alu(7, GetReg(0, LSize), B, LSize); R[7] := Cardinal(R[7] + LStep); end;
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

function TEmu.ReadCString(AAddr: Cardinal; AEnd: UInt64): string;
var
  I: Integer;
  C: Cardinal;
begin
  Result := '';
  for I := 0 to 255 do
  begin
    if (AEnd <> 0) and (UInt64(AAddr) + UInt64(I) >= AEnd) then FaultHard('unterminated import name');
    if not Mapped(AAddr + Cardinal(I)) then
    begin
      if AEnd <> 0 then FaultHard('unmapped import name');
      Break;
    end;
    C := Read8(AAddr + Cardinal(I));
    if C = 0 then Exit;
    Result := Result + Char(C);
  end;
  if AEnd <> 0 then FaultHard('unterminated or oversized import name');
end;

// A delay loop: a few instructions that count a register up or down to a constant, for millions of rounds (a trick against interpreters; nothing is calculated). After 20000 rounds of the same
// small loop that writes no memory and has no other branch, the registers that change by the same amount every round are moved forward to a few rounds before the end; the other
// registers keep the value that they have (they hold no result of the loop, only junk). The steps that were left out are counted separately.
procedure TEmu.LoopWatch;
const
  Rounds = 20000;
var
  LB0, LB1: Byte;
begin
  if (FLoopHits > 0) and ((FStart < FLoopHead) or (FStart > FLoopTail)) then FLoopHits := 0;
  if FLoopHits >= Rounds then
  begin
    if Length(FLoopAddrs) < 512 then
    begin
      SetLength(FLoopAddrs, Length(FLoopAddrs) + 1);
      FLoopAddrs[High(FLoopAddrs)] := FStart;
    end;
  end;
  if (FEip < FStart) and (FStart - FEip < 160) then
  begin
    LB0 := Read8(FStart);
    LB1 := Read8(FStart + 1);
    if ((LB0 >= $70) and (LB0 <= $7F)) or ((LB0 = $0F) and (LB1 >= $80) and (LB1 <= $8F)) or ((LB0 >= $E0) and (LB0 <= $E2)) then
    begin
      if (FEip = FLoopHead) and (FStart = FLoopTail) then Inc(FLoopHits)
      else
      begin
        FLoopHead := FEip;
        FLoopTail := FStart;
        FLoopHits := 1;
        FLoopWrites := FWriteCount;
        FLoopAddrs := nil;
      end;
      if (FWriteCount <> FLoopWrites) or ((FLoopHits > Rounds) and (FReadCount <> FLoopReads)) then
      begin
        FLoopWrites := FWriteCount;
        FLoopHits := 1;
        FLoopAddrs := nil;
      end;
      if FLoopHits = Rounds then
      begin
        Move(R, FLoopRegs[0], SizeOf(R));
        FLoopStep0 := FSteps;
        FLoopReads := FReadCount;
        FLoopAddrs := nil;
      end
      else if FLoopHits = Rounds + 1 then Move(R, FLoopRegs[1], SizeOf(R))
      else if FLoopHits = Rounds + 2 then
      begin
        Move(R, FLoopRegs[2], SizeOf(R));
        LoopSkip;
        FLoopHits := 0;
      end;
    end;
  end;
end;

procedure TEmu.LoopSkip;
var
  LDelta: array[0..7] of Int64;
  LAffine: array[0..7] of Boolean;
  LAddrs: TArray<Cardinal>;
  I, J, K, LRound: Integer;
  LByte, LMod: Byte;
  LAddr, LImm: Cardinal;
  LJcc: Integer;
  LBest, N, LDiff, LD: Int64;
  LVal: Cardinal;
  LCand: array of Cardinal;
  LCandReg: array of Integer;
begin
  LRound := Integer((FSteps - FLoopStep0) div 2);
  // the distinct addresses of the round
  LAddrs := nil;
  for I := 0 to High(FLoopAddrs) do
  begin
    for J := 0 to High(LAddrs) do if LAddrs[J] = FLoopAddrs[I] then Break;
    if (Length(LAddrs) = 0) or (J > High(LAddrs)) or (LAddrs[J] <> FLoopAddrs[I]) then
    begin
      SetLength(LAddrs, Length(LAddrs) + 1);
      LAddrs[High(LAddrs)] := FLoopAddrs[I];
    end;
  end;
  if (Length(LAddrs) = 0) or (Length(LAddrs) > 200) then Exit;
  // no call, no return, no other conditional branch than the one at the end
  LJcc := 0;
  SetLength(LCand, 0);
  SetLength(LCandReg, 0);
  for I := 0 to High(LAddrs) do
  begin
    LAddr := LAddrs[I];
    repeat
      LByte := Read8(LAddr);
      if LByte in [$66, $67, $F0, $F2, $F3, $2E, $36, $3E, $26, $64, $65] then Inc(LAddr) else Break;
    until False;
    if (LByte >= $70) and (LByte <= $7F) then Inc(LJcc)
    else if (LByte = $0F) and (Read8(LAddr + 1) >= $80) and (Read8(LAddr + 1) <= $8F) then Inc(LJcc)
    else if (LByte >= $E0) and (LByte <= $E3) then Inc(LJcc)
    else if LByte in [$E8, $C2, $C3, $CA, $CB, $CC, $CD, $CF, $9A, $EA] then Exit
    else if LByte = $FF then
    begin
      LMod := (Read8(LAddr + 1) shr 3) and 7;
      if LMod in [2, 3, 4, 5] then Exit;
    end
    else if LByte = $3D then
    begin
      SetLength(LCand, Length(LCand) + 1);
      SetLength(LCandReg, Length(LCandReg) + 1);
      LCand[High(LCand)] := Read32(LAddr + 1);
      LCandReg[High(LCandReg)] := 0;
    end
    else if (LByte = $81) and (Read8(LAddr + 1) >= $F8) then
    begin
      SetLength(LCand, Length(LCand) + 1);
      SetLength(LCandReg, Length(LCandReg) + 1);
      LCand[High(LCand)] := Read32(LAddr + 2);
      LCandReg[High(LCandReg)] := Read8(LAddr + 1) and 7;
    end
    else if (LByte = $83) and (Read8(LAddr + 1) >= $F8) then
    begin
      SetLength(LCand, Length(LCand) + 1);
      SetLength(LCandReg, Length(LCandReg) + 1);
      LImm := Read8(LAddr + 2);
      if LImm >= $80 then LImm := LImm or $FFFFFF00;
      LCand[High(LCand)] := LImm;
      LCandReg[High(LCandReg)] := Read8(LAddr + 1) and 7;
    end;
  end;
  if LJcc <> 1 then Exit;
  // the registers that change by the same amount every round
  for I := 0 to 7 do
  begin
    LDelta[I] := Int64(Integer(FLoopRegs[1, I] - FLoopRegs[0, I]));
    LAffine[I] := (FLoopRegs[2, I] - FLoopRegs[1, I]) = (FLoopRegs[1, I] - FLoopRegs[0, I]);
  end;
  if (not LAffine[4]) or (LDelta[4] <> 0) or (not LAffine[5]) or (LDelta[5] <> 0) then Exit;
  // the number of rounds until a register reaches a constant that the loop compares with (or 0)
  LBest := -1;
  for I := 0 to 7 do
  begin
    if (not LAffine[I]) or (LDelta[I] = 0) or (I = 4) then Continue;
    for K := -1 to High(LCand) do
    begin
      if K < 0 then LVal := 0
      else if LCandReg[K] = I then LVal := LCand[K]
      else Continue;
      if LDelta[I] > 0 then begin LDiff := Int64((LVal - FLoopRegs[2, I]) and $FFFFFFFF); LD := LDelta[I]; end
      else begin LDiff := Int64((FLoopRegs[2, I] - LVal) and $FFFFFFFF); LD := -LDelta[I]; end;
      if (LDiff > 0) and (LDiff mod LD = 0) then
      begin
        N := LDiff div LD;
        if (LBest < 0) or (N < LBest) then LBest := N;
      end;
    end;
  end;
  if LBest <= 8 then Exit;
  N := LBest - 4;
  for I := 0 to 7 do
    if LAffine[I] and (LDelta[I] <> 0) then R[I] := Cardinal((Int64(R[I]) + N * LDelta[I]) and $FFFFFFFF);
  Inc(FLoopSkips);
  FLoopSkipped := FLoopSkipped + N * LRound;
end;

function TEmu.ModuleHandle(const AName: string): Cardinal;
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
    if FModules[I] = LName then Exit($10000000 + Cardinal(I) * $10000);
  end;
  if Length(FModules) >= EmuMaxModules then ResourceLimit('guest module token limit');
  SetLength(FModules, Length(FModules) + 1);
  FModules[High(FModules)] := LName;
  Result := $10000000 + Cardinal(High(FModules)) * $10000;
  MapModuleImage(High(FModules));
end;

// A module that the program asked for (GetModuleHandle, LoadLibrary) is a small PE image in the memory of the run: the headers and an export table with the names that the made-up machine
// knows. A program that walks the export table to find its functions (instead of GetProcAddress) finds the made-up addresses of the calls. Only data; nothing of it is run.
procedure TEmu.MapModuleImage(AIndex: Integer);
const
  Size = $10000;
  ExpAt = $200;
var
  LBase, LCursor, LMapSize: Cardinal;
  LNames: TArray<string>;
  LText, LModule, LTemp: string;
  LImage: TBytes;
  I, J, N, LP, LQ, LOrdinals: Integer;
  LNamesAt, LOrdsAt, LFuncsAt, LStrAt: Cardinal;

  procedure Put32(AOffset, AValue: Cardinal);
  begin
    LImage[AOffset] := Byte(AValue);
    LImage[AOffset + 1] := Byte(AValue shr 8);
    LImage[AOffset + 2] := Byte(AValue shr 16);
    LImage[AOffset + 3] := Byte(AValue shr 24);
  end;

begin
  LBase := $10000000 + Cardinal(AIndex) * $10000;
  LOrdinals := 0;
  LModule := FModules[AIndex];
  // not over the image of the program itself or anything that is there already
  if (UInt64(LBase) + Size > FImageBase) and (LBase < UInt64(FImageBase) + FSizeOfImage) then Exit;
  for I := PageOf(LBase) to PageOf(LBase + Size - 1) do
    if Length(FPages[I]) <> 0 then Exit;
  if LModule = '<reserved>' then
  begin
    MapPages(LBase, PageSize, False);
    SetPageRights(LBase, PageSize, [epaRead]);
    Exit;
  end;
  SetLength(LImage, Size);
  LImage[0] := Ord('M'); LImage[1] := Ord('Z');
  Put32($3C, $80);
  LImage[$80] := Ord('P'); LImage[$81] := Ord('E');
  LImage[$84] := $4C; LImage[$85] := $01;                    // machine: i386
  LImage[$96] := $02; LImage[$97] := $21;                    // a DLL
  LImage[$94] := $E0; LImage[$95] := $00;                    // size of the optional header (with the 16 directories)
  LImage[$98] := $0B; LImage[$99] := $01;                    // PE32
  Put32($98 + 28, LBase);                                      // image base
  Put32($98 + 32, $1000);                                      // section alignment
  Put32($98 + 36, $200);                                       // file alignment
  Put32($98 + 56, Size);                                       // size of image
  Put32($98 + 60, $200);                                       // size of headers
  Put32($98 + 92, 16);                                         // number of directories
  LText := '';
  if (Pos('kernel32', LModule) = 1) or (Pos('kernelbase', LModule) = 1) then LText := BuiltInK32Names
  else if Pos('ntdll', LModule) = 1 then LText := BuiltInNtNames;
  if EmuWindowsExports(LModule) <> '' then begin if LText <> '' then LText := LText + ','; LText := LText + EmuWindowsExports(LModule); end;
  // the names of the list, sorted in binary order (the export table of a module is searched with a binary search)
  LNames := nil;
  LP := 1;
  while LP <= Length(LText) do
  begin
    LQ := LP;
    while (LQ <= Length(LText)) and (LText[LQ] <> ',') do Inc(LQ);
    if LQ > LP then
    begin
      SetLength(LNames, Length(LNames) + 1);
      LNames[High(LNames)] := Copy(LText, LP, LQ - LP);
    end;
    LP := LQ + 1;
  end;
  for I := 1 to High(LNames) do
  begin
    LTemp := LNames[I];
    J := I - 1;
    while (J >= 0) and (CompareStr(LNames[J], LTemp) > 0) do
    begin
      LNames[J + 1] := LNames[J];
      Dec(J);
    end;
    LNames[J + 1] := LTemp;
  end;
  J := 0;
  for I := 0 to High(LNames) do
    if (J = 0) or (LNames[I] <> LNames[J - 1]) then begin LNames[J] := LNames[I]; Inc(J); end;
  SetLength(LNames, J);
  N := Length(LNames);
  if N > 1500 then N := 1500;
  // the export directory: sorted names (binary order), ordinals, function addresses (relative to the base: base + value = the made-up address)
  LFuncsAt := ExpAt + 40;
  LNamesAt := LFuncsAt + Cardinal(N) * 4;
  LOrdsAt := LNamesAt + Cardinal(N) * 4;
  LStrAt := LOrdsAt + Cardinal(N) * 2;
  Put32($98 + 96, ExpAt);                                      // export directory
  Put32($98 + 100, LStrAt - ExpAt);
  Put32(ExpAt + 16, 1);                                        // ordinal base
  Put32(ExpAt + 20, Cardinal(N));
  Put32(ExpAt + 24, Cardinal(N));
  Put32(ExpAt + 28, LFuncsAt);
  Put32(ExpAt + 32, LNamesAt);
  Put32(ExpAt + 36, LOrdsAt);
  LCursor := LStrAt;
  for I := 0 to N - 1 do
  begin
    if LCursor + Cardinal(Length(LNames[I])) + 1 >= Size then begin N := I; Break; end;
    Put32(LFuncsAt + Cardinal(I) * 4, NewApi(LModule, LNames[I], -1) - LBase);
    Put32(LNamesAt + Cardinal(I) * 4, LCursor);
    LImage[LOrdsAt + Cardinal(I) * 2] := Byte(I);
    LImage[LOrdsAt + Cardinal(I) * 2 + 1] := Byte(I shr 8);
    for LStrAt := 1 to Length(LNames[I]) do
      LImage[LCursor + Cardinal(LStrAt) - 1] := Ord(LNames[I][LStrAt]);
    Inc(LCursor, Cardinal(Length(LNames[I])) + 1);
  end;
  Put32(ExpAt + 20, Cardinal(N));
  Put32(ExpAt + 24, Cardinal(N));
  if N = 0 then
  begin
    // a module without a list of names: the first ordinals only (a loader that walks the export table resolves an import by ordinal from here); the MFC libraries have ordinals up to about 7000
    LOrdinals := 1024;
    if Pos('mfc', LModule) = 1 then LOrdinals := 7168;
    for I := 0 to LOrdinals - 1 do
      Put32(LFuncsAt + Cardinal(I) * 4, NewApi(LModule, '', I + 1) - LBase);
    Put32(ExpAt + 20, Cardinal(LOrdinals));
  end;
  // a module without names needs the pages of the headers and of its table of ordinals only (a program that asks for many modules must not use up the memory budget)
  LMapSize := Size;
  if N = 0 then LMapSize := (LFuncsAt + Cardinal(LOrdinals) * 4 + PageSize - 1) and not Cardinal(PageSize - 1);
  MapPages(LBase, LMapSize, False);
  SetPageRights(LBase, LMapSize, [epaRead]);
  for I := 0 to LMapSize div PageSize - 1 do
    Move(LImage[I * PageSize], FPages[PageOf(LBase) + I][0], PageSize);
end;

function TEmu.ApiHash(const AModule, AName: string; AOrdinal: Integer): Cardinal;
var
  I: Integer;
begin
  Result := 2166136261;
  for I := 1 to Length(AModule) do Result := Cardinal((UInt64(Result xor Cardinal(Ord(AModule[I]))) * 16777619) and $FFFFFFFF);
  Result := Cardinal((UInt64(Result xor 124) * 16777619) and $FFFFFFFF);
  for I := 1 to Length(AName) do Result := Cardinal((UInt64(Result xor Cardinal(Ord(AName[I]))) * 16777619) and $FFFFFFFF);
  Result := Cardinal((UInt64(Result xor Cardinal(AOrdinal)) * 16777619) and $FFFFFFFF);
end;

// The table of the known functions is searched by a hash (a program that asks for many modules makes thousands of lookups)
procedure TEmu.ApiIndexAdd(AIndex: Integer);
var
  LSlot: Cardinal;
begin
  LSlot := ApiHash(FApis[AIndex].Module, FApis[AIndex].Name, FApis[AIndex].Ordinal) and Cardinal(High(FApiIdx));
  while FApiIdx[LSlot] <> 0 do LSlot := (LSlot + 1) and Cardinal(High(FApiIdx));
  FApiIdx[LSlot] := AIndex + 1;
end;

function TEmu.NewApi(const AModule, AName: string; AOrdinal: Integer): Cardinal;
var
  I: Integer;
  LSlot: Cardinal;
begin
  // the index is made again when the table was cut back or is more than half full
  if (Length(FApiIdx) = 0) or (FApiIdxCount <> Length(FApis)) or (Length(FApis) * 2 > Length(FApiIdx)) then
  begin
    I := 1024;
    while I < Length(FApis) * 4 + 16 do I := I * 2;
    SetLength(FApiIdx, 0);
    SetLength(FApiIdx, I);
    for I := 0 to High(FApis) do ApiIndexAdd(I);
    FApiIdxCount := Length(FApis);
  end;
  Inc(FApiLookupWork);
  if FApiLookupWork > EmuMaxApiLookupWork then ResourceLimit('API lookup work limit');
  if (FApiLookupWork and $FF) = 0 then CheckDeadline;
  LSlot := ApiHash(AModule, AName, AOrdinal) and Cardinal(High(FApiIdx));
  while FApiIdx[LSlot] <> 0 do
  begin
    I := FApiIdx[LSlot] - 1;
    if (FApis[I].Module = AModule) and (FApis[I].Name = AName) and (FApis[I].Ordinal = AOrdinal) then
      Exit(FakeApiBase + Cardinal(I) * 16);
    LSlot := (LSlot + 1) and Cardinal(High(FApiIdx));
  end;
  if Length(FApis) >= EmuMaxApiSymbols then
    ResourceLimit('too many functions');
  SetLength(FApis, Length(FApis) + 1);
  FApis[High(FApis)].Module := AModule;
  FApis[High(FApis)].Name := AName;
  FApis[High(FApis)].Ordinal := AOrdinal;
  ApiIndexAdd(High(FApis));
  FApiIdxCount := Length(FApis);
  Result := FakeApiBase + Cardinal(High(FApis)) * 16;
end;

function TEmu.AllocHeap(ASize: Cardinal): Cardinal;
begin
  if (ASize > FLimits.MaxMemoryBytes) or (ASize > $70000000 - HeapBase - PageSize) then ResourceLimit('allocation too large');
  ASize := (ASize + PageSize - 1) and not Cardinal(PageSize - 1);
  if ASize = 0 then ASize := PageSize;
  if UInt64(FHeapNext) + ASize + PageSize > $70000000 then ResourceLimit('out of memory');
  ChargeAllocation;
  Result := FHeapNext;
  MapPages(Result, ASize, False);
  FHeapNext := FHeapNext + ASize + PageSize;
end;

// the answer to a call into Windows (stdcall: the arguments are on the stack, the return address on top)
procedure TEmu.CheckLocalSpan(AAddr: Cardinal; ASize: Integer; AAccess: TEmuPageAccess);
var Page, Last: UInt64; P: Integer;
begin
  CheckSpan(AAddr, ASize);
  if AAddr = 0 then DenyMemory('invalid local API null buffer');
  Last := (UInt64(AAddr) + UInt64(ASize) - 1) shr PageBits;
  for Page := UInt64(AAddr) shr PageBits to Last do
  begin
    if (Page and $FF) = 0 then CheckDeadline;
    P := Integer(Page);
    if (Length(FPages[P]) = 0) or not (AAccess in FPageRights[P]) then DenyMemory('local API page policy denied ' + EmuAccessName(AAccess) + ' at 0x' + IntToHex(Page shl PageBits, 1));
  end;
end;

function TEmu.ReadLocalRect(AAddr: Cardinal): TEmuLocalRect;
var
  I: Integer;
begin
  CheckLocalSpan(AAddr, 16, epaRead);
  for I := 0 to 3 do Result[I] := Integer(Cardinal(ReadN(AAddr + Cardinal(I * 4), 4)));
end;

procedure TEmu.WriteLocalRect(AAddr: Cardinal; const ARect: TEmuLocalRect);
var
  I, P1, P2, LPages: Integer;
begin
  CheckLocalSpan(AAddr, 16, epaWrite);
  P1 := RequireAccess(AAddr, epaWrite);
  P2 := RequireAccess(AAddr + 15, epaWrite);
  LPages := Ord(Length(FWrittenBytes[P1]) = 0);
  if (P1 <> P2) and (Length(FWrittenBytes[P2]) = 0) then Inc(LPages);
  if BudgetedMemory + UInt64(LPages) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('local API write tracking exceeds memory budget');
  for I := 0 to 3 do WriteN(AAddr + Cardinal(I * 4), 4, Cardinal(ARect[I]));
end;

function TEmu.ReadLocalFileTime(AAddr: Cardinal): UInt64;
begin
  CheckLocalSpan(AAddr, 8, epaRead);
  Result := UInt64(Read32(AAddr)) or (UInt64(Read32(AAddr + 4)) shl 32);
end;

function TEmu.LocalRectApi(const AName: string; A1, A2, A3, A4: Cardinal): Cardinal;
var
  A, B, D: TEmuLocalRect;
  X, Y, I: Integer;
  LWrite: Boolean;
begin
  for I := 0 to 3 do begin A[I] := 0; B[I] := 0; end;
  X := 0; Y := 0;
  if AName = 'SetRect' then
  begin
    CheckSpan(R[4], 24);
    A[0] := Integer(A2); A[1] := Integer(A3); A[2] := Integer(A4);
    A[3] := Integer(Read32(R[4] + 20));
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
      X := Integer(A2); Y := Integer(A3);
    end
    else if (AName = 'OffsetRect') or (AName = 'InflateRect') then
    begin
      X := Integer(A2); Y := Integer(A3);
    end;
  end;
  Result := EmuEvalRectApi(AName, A, B, X, Y, D, LWrite);
  if LWrite then WriteLocalRect(A1, D);
end;

procedure TEmu.CheckLocalWrites(A1: Cardinal; S1: Integer; A2: Cardinal; S2: Integer);
var Pages: array[0..3] of Integer; N, Needed: Integer;
  procedure AddPage(P: Integer);
  var J: Integer;
  begin
    for J := 0 to N - 1 do if Pages[J] = P then Exit;
    Pages[N] := P; Inc(N);
    if Length(FWrittenBytes[P]) = 0 then Inc(Needed);
  end;
  procedure AddSpan(A: Cardinal; S: Integer);
  begin
    if S = 0 then Exit;
    CheckLocalSpan(A, S, epaWrite);
    AddPage(RequireAccess(A, epaWrite));
    AddPage(RequireAccess(A + Cardinal(S - 1), epaWrite));
  end;
begin
  N := 0; Needed := 0;
  AddSpan(A1, S1); AddSpan(A2, S2);
  if BudgetedMemory + UInt64(Needed) * PageSize > FLimits.MaxMemoryBytes then
    ResourceLimit('local API write tracking exceeds memory budget');
end;

function TEmu.LocalCharBufferApi(const AName: string; AAddr: Cardinal; ACount: Cardinal): Cardinal;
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
    V := Word(ReadN(AAddr + Cardinal(I * W), W));
    if V > 127 then DenyResource('local character buffer: non-ASCII input outside model');
    B[I] := EmuAsciiCase(V, LUpper);
  end;
  for I := 0 to N - 1 do WriteN(AAddr + Cardinal(I * W), W, B[I]);
  Result := ACount;
end;

function TEmu.ReadLocalOrdinal(AAddr: Cardinal; ACount: Integer; out ABuffer: TEmuAsciiBuffer): Integer;
var I, N: Integer; P: Cardinal; V: Word;
begin
  Result := 0;
  if AAddr = 0 then DenyMemory('null local ordinal string');
  if ACount = 0 then Exit;
  if ACount = -1 then N := EmuLocalStringLimit else N := ACount;
  if (N < 0) or (N > EmuLocalStringLimit) then ResourceLimit('local ordinal string limit');
  if ACount >= 0 then CheckLocalSpan(AAddr, N * 2, epaRead);
  for I := 0 to N - 1 do
  begin
    if AAddr > High(Cardinal) - Cardinal(I * 2) then DenyMemory('local ordinal string address overflow');
    P := AAddr + Cardinal(I * 2);
    CheckLocalSpan(P, 2, epaRead);
    V := Word(ReadN(P, 2));
    if (ACount = -1) and (V = 0) then Exit(I);
    if V > 127 then DenyResource('local ordinal string: non-ASCII input outside model');
    ABuffer[I] := V;
  end;
  if ACount = -1 then ResourceLimit('unterminated local ordinal string');
  Result := N;
end;

function TEmu.LocalCompareOrdinal(A1, A2, A3, A4: Cardinal): Cardinal;
var A, B: TEmuAsciiBuffer; N1, N2: Integer; LIgnore: Cardinal;
begin
  Result := 0;
  CheckLocalSpan(R[4], 24, epaRead);
  LIgnore := Read32(R[4] + 20);
  N1 := Integer(A2); N2 := Integer(A4);
  if (N1 < -1) or (N2 < -1) or (LIgnore > 1) then
  begin
    FLastError := 87;
    Exit;
  end;
  N1 := ReadLocalOrdinal(A1, N1, A);
  N2 := ReadLocalOrdinal(A3, N2, B);
  Result := EmuCompareAscii(A, B, N1, N2, LIgnore = 1);
end;

function TEmu.LocalCalendarApi(const AName: string; A1, A2, A3: Cardinal): Cardinal;
var T, U: TEmuLocalTime; V, LEpoch: UInt64; I: Integer; D, H: Word; Ok: Boolean;
  procedure PutTicks(AAddr: Cardinal);
  begin
    CheckLocalWrites(AAddr, 8, 0, 0);
    WriteN(AAddr, 4, Cardinal(V and $FFFFFFFF)); WriteN(AAddr + 4, 4, Cardinal(V shr 32));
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
    for I := 0 to 7 do U[I] := Word(ReadN(A1 + Cardinal(I * 2), 2));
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
      for I := 0 to 7 do WriteN(A2 + Cardinal(I * 2), 2, U[I]);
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

function TEmu.BudgetedMemory: UInt64;
begin
  Result := FMappedBytes; if FWindows <> nil then Result := Result + FWindows.BudgetedBytes;
end;

function TEmu.WindowsRead(AAddress: UInt64): Cardinal;
begin
  Inc(FWindowsWork); if (FWindowsWork and $FFF) = 0 then CheckDeadline;
  Result := Read8(Cardinal(AAddress));
end;

procedure TEmu.WindowsWrite(AAddress: UInt64; AValue: Cardinal);
begin
  Inc(FWindowsWork); if (FWindowsWork and $FFF) = 0 then CheckDeadline;
  Write8(Cardinal(AAddress), AValue);
end;

procedure TEmu.WindowsCheck(AAddress: UInt64; ASize: Integer; AWrite: Boolean);
var First, Last, Page: UInt64; P, Needed: Integer; Access: TEmuPageAccess;
begin
  if ASize = 0 then Exit;
  if (AAddress > $FFFFFFFF) or (ASize < 0) or (UInt64(ASize) > UInt64($100000000) - AAddress) then DenyMemory('virtual Windows buffer overflow');
  CheckSpan(Cardinal(AAddress), ASize);
  if AAddress = 0 then DenyMemory('virtual Windows null buffer');
  if AWrite then Access := epaWrite else Access := epaRead;
  CheckLocalSpan(Cardinal(AAddress), ASize, Access);
  First := AAddress shr PageBits; Last := (AAddress + UInt64(ASize) - 1) shr PageBits; Needed := 0;
  for Page := First to Last do
  begin
    if (Page and $FF) = 0 then CheckDeadline;
    P := Integer(Page);
    if AWrite and (Length(FWrittenBytes[P]) = 0) then Inc(Needed);
  end;
  if BudgetedMemory + UInt64(Needed) * PageSize > FLimits.MaxMemoryBytes then ResourceLimit('virtual Windows write tracking limit');
  if AWrite and (Needed <> 0) then
    for Page := First to Last do
    begin
      P := Integer(Page);
      if Length(FWrittenBytes[P]) = 0 then begin SetLength(FWrittenBytes[P], PageSize); Inc(FMappedBytes, PageSize); end;
    end;
  if FWindows <> nil then FWindows.SetMemoryBudget(UInt64(FLimits.MaxMemoryBytes) - FMappedBytes);
end;

function TEmu.WindowsAlloc(ASize: UInt64): UInt64;
begin
  if ASize > $FFFFFFFF then ResourceLimit('virtual Windows allocation limit');
  Result := AllocHeap(Cardinal(ASize));
end;

function TEmu.DispatchWindows(const AModule, AName: string; out AResult: UInt64; out AArgs: Integer): Boolean;
var A: TEmuWinArgs; I: Integer;
begin
  AResult := 0; AArgs := EmuWindowsApiArgs(AModule, AName, False); Result := AArgs >= 0; if not Result then Exit;
  CheckDeadline;
  if FWindows = nil then FWindows := TEmuWindows.Create(False, WindowsRead, WindowsWrite, WindowsCheck, WindowsAlloc, ResourceLimit, UInt64(FLimits.MaxMemoryBytes) - FMappedBytes, FSelf, FImageBase, FSizeOfImage);
  FWindows.SetMemoryBudget(UInt64(FLimits.MaxMemoryBytes) - FMappedBytes);
  for I := FWindowsModules to High(FModules) do
  begin
    if (I and $3F) = 0 then CheckDeadline;
    if FModules[I] <> '<reserved>' then FWindows.AddModule(FModules[I], UInt64($10000000) + UInt64(I) * $10000, $10000);
  end;
  FWindowsModules := Length(FModules);
  FillChar(A, SizeOf(A), 0);
  CheckLocalSpan(R[4], (AArgs + 1) * 4, epaRead);
  for I := 0 to AArgs - 1 do A[I] := Read32(R[4] + Cardinal(I + 1) * 4);
  Result := FWindows.Dispatch(AModule, AName, A, FLastError, AResult);
  if Result then RecordAudit(eakGuestDiagnostic, 'virtual ' + EmuAuditSafe(FWindows.Operation) + ' => 0x' + IntToHex(AResult, 1));
end;

function TEmu.HandleApi(AAddr: Cardinal): Boolean;
var
  LIndex, LArgs, LK: Integer;
  LV64: Int64;
  LCnt: Cardinal;
  LText: string;
  LName, LModule, LPolicyNote: string;
  LRet, A1, A2, A3, A4: Cardinal;
  LResult: Cardinal;
  LWindowsResult: UInt64;
  LWindowsArgs: Integer;
  LSize: Cardinal;
  LNewRights: TEmuPageRights;
begin
  Result := True;
  if ((AAddr - FakeApiBase) and 15) <> 0 then Exit(False);
  LIndex := Integer((AAddr - FakeApiBase) div 16);
  if (LIndex < 0) or (LIndex > High(FApis)) then Exit(False);
  LName := FApis[LIndex].Name;
  LModule := FApis[LIndex].Module;
  RecordAudit(eakApiDispatch, 'api ' + LModule + '!' + LName + ' at 0x' + IntToHex(AAddr, 8));
  FStop := EmuImportPolicyStop(LModule, LName, FApis[LIndex].Ordinal, False, False, LPolicyNote);
  if FStop <> esNone then
  begin
    FNote := LPolicyNote;
    // advanced-engine change (from the basic engine): a call of the program itself, from code that the loader wrote, after the loader entered the unpacked code with the stack of
    // the loader not balanced: the program has started, so the memory is the unpacked program
    if (FStop = esUnknownApi) and (FEarlyTarget <> 0) and Mapped(R[4]) then
    begin
      LRet := Read32(R[4]);
      if (LRet > 0) and (Length(FWrittenBytes[PageOf(LRet - 1)]) <> 0) and (FWrittenBytes[PageOf(LRet - 1)][(LRet - 1) and (PageSize - 1)] <> 0) then
      begin
        FStop := esTailJump;
        FTailTarget := FEarlyTarget;
        FNote := FNote + ' (the program started; the end of the loader is not exact)';
        RecordAudit(eakTerminal, 'program started: ' + FNote);
        Exit(True);
      end;
    end;
    RecordAudit(eakTerminal, FNote);
    Exit(True);
  end;
  LRet := Read32(R[4]);
  A1 := Read32(R[4] + 4);
  A2 := Read32(R[4] + 8);
  A3 := Read32(R[4] + 12);
  A4 := Read32(R[4] + 16);
  RecordAudit(eakApiArguments, 'call from 0x' + IntToHex(LRet, 8) + ' args 0x' + IntToHex(A1, 8) + ' 0x' + IntToHex(A2, 8) + ' 0x' + IntToHex(A3, 8) + ' 0x' + IntToHex(A4, 8));
  LArgs := 0;
  LResult := 1;
  if ((LName = 'GetModuleFileNameA') or (LName = 'GetModuleFileNameW')) and (A1 <> 0) and (A1 <> FImageBase) and
    (EmuModuleTokenIndex(A1, Length(FModules)) < 0) then DenyResource(LName + ': unsupported guest module token');
  if (LName = 'GetFileType') and not ((A1 >= 7) and (A1 <= 9)) and not ((A1 >= $10) and (A1 <= $1C) and ((A1 and 3) = 0)) and ((FWindows = nil) or not FWindows.IsFileHandle(A1)) then DenyResource('GetFileType: invalid guest stream token');
  if DispatchWindows(LModule, LName, LWindowsResult, LWindowsArgs) then begin LResult := Cardinal(LWindowsResult and $FFFFFFFF); LArgs := LWindowsArgs; end
  else if LName = 'VirtualAlloc' then
  begin
    LArgs := 4;
    LSize := A2;
    if (LSize = 0) or (LSize > FLimits.MaxMemoryBytes) then ResourceLimit('invalid allocation size');
    // NativeLens change: at no fixed address a commit alone or a reserve alone (and the top-down flag) is answered like the combined call, as Windows does for a new region
    if not ((A3 = $3000) or ((A1 = 0) and ((A3 and $1000) <> 0) and ((A3 and not Cardinal($103000)) = 0))) or not EmuDecodeProtection(A4, LNewRights) then
      DenyResource('VirtualAlloc: only combined reserve/commit and supported guest page protections');
    if A1 <> 0 then
    begin
      if (A1 < $10000) or ((A1 and $FFF) <> 0) or (UInt64(A1) + LSize > $70000000) then
      begin DenyMemory('invalid fixed allocation range'); end;
      ChargeAllocation;
      MapPages(A1, LSize, False);
      LResult := A1;
    end
    else LResult := AllocHeap(LSize);
    SetPageRights(LResult, LSize, LNewRights);
    TrackVirtualRegion(LResult, LSize);
    RecordAudit(eakGuestDiagnostic, 'guest VirtualAlloc: protection 0x' + IntToHex(A4, 1));
  end
  else if LName = 'VirtualProtect' then
  begin
    LArgs := 4;
    LResult := ProtectVirtualRegion(A1, A2, A3, A4);
  end
  else if (LName = 'QueryPerformanceCounter') or (LName = 'QueryPerformanceFrequency') then
  begin
    LArgs := 1;
    LResult := 1;
    if LName = 'QueryPerformanceCounter' then
    begin
      Inc(FTick, 15);
      LV64 := Int64(1234567890) + Int64(FTick) * 3000;
    end
    else LV64 := 10000000;
    if Mapped(A1) and Mapped(A1 + 7) then
    begin
      WriteN(A1, 4, Cardinal(LV64 and $FFFFFFFF));
      WriteN(A1 + 4, 4, Cardinal((LV64 shr 32) and $FFFFFFFF));
    end
    else LResult := 0;
  end
  else if LName = 'GetStdHandle' then begin LArgs := 1; LResult := $10 + ((A1 + 10) and 3) * 4; end
  else if (LName = 'CreateMutexA') or (LName = 'CreateMutexW') or (LName = 'CreateSemaphoreA') or (LName = 'CreateSemaphoreW') or (LName = 'CreateEventA') or (LName = 'CreateEventW') then
  begin
    // an object for one thread: a handle, nothing is waited for
    if (LName = 'CreateMutexA') or (LName = 'CreateMutexW') then LArgs := 3 else LArgs := 4;
    Inc(FTick);
    LResult := $F20 + (FTick and $FF) * 4;
  end
  else if (LName = 'ReleaseMutex') or (LName = 'SetEvent') or (LName = 'ResetEvent') then begin LArgs := 1; LResult := 1; end
  else if LName = 'WaitForSingleObject' then begin LArgs := 2; LResult := 0; end
  else if (LName = 'SetActiveWindow') or (LName = 'SetForegroundWindow') or (LName = 'GetActiveWindow') or (LName = 'GetDesktopWindow') or (LName = 'ShowWindow') or
    (LName = 'UpdateWindow') or (LName = 'SetFocus') or (LName = 'GetFocus') or (LName = 'GetForegroundWindow') then
  begin
    // windows do not exist in the made-up machine: no window, nothing shown
    if (LName = 'ShowWindow') then LArgs := 2 else if (LName = 'GetActiveWindow') or (LName = 'GetDesktopWindow') or (LName = 'GetFocus') or (LName = 'GetForegroundWindow') then LArgs := 0 else LArgs := 1;
    LResult := 0;
  end
  else if (LName = '_fdopen') or (LName = '_fileno') or (LName = '_get_osfhandle') or (LName = '__p__environ') or (LName = '__p___argc') or (LName = '__p___argv') or (LName = '_lock') or (LName = '_unlock') then
  begin
    LArgs := 0;
    LResult := 0;
    if (LName = '__p__environ') or (LName = '__p___argc') or (LName = '__p___argv') then LResult := AllocHeap(8);
  end
  else if (LName = 'FindFirstFileA') or (LName = 'FindFirstFileW') then begin LArgs := 2; LResult := $FFFFFFFF; end
  else if (LName = 'FindNextFileA') or (LName = 'FindNextFileW') then begin LArgs := 2; LResult := 0; end
  else if (LName = 'FindClose') or (LName = 'FreeEnvironmentStringsA') or (LName = 'FreeEnvironmentStringsW') then begin LArgs := 1; LResult := 1; end
  else if (LName = 'GetEnvironmentStrings') or (LName = 'GetEnvironmentStringsA') or (LName = 'GetEnvironmentStringsW') then begin LArgs := 0; LResult := AllocHeap(16); end
  else if (LName = 'GetStartupInfoW') then begin LArgs := 1; LResult := 0; if Mapped(A1) and Mapped(A1 + 67) then for LK := 0 to 16 do WriteN(A1 + Cardinal(LK) * 4, 4, 0); end
  else if (LName = 'GetFileAttributesA') or (LName = 'GetFileAttributesW') then begin LArgs := 1; LResult := $FFFFFFFF; end
  else if (LName = 'GetEnvironmentVariableW') then begin LArgs := 3; LResult := 0; end
  else if (LName = 'GetACP') or (LName = 'GetOEMCP') then begin LArgs := 0; LResult := 1252; end
  else if (LName = 'GetCPInfo') then begin LArgs := 2; LResult := 0; end
  else if (LName = 'HeapSetInformation') then begin LArgs := 4; LResult := 1; end
  else if (LName = 'IsProcessorFeaturePresent') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'TlsAlloc') or (LName = 'FlsAlloc') then
  begin
    if LName = 'FlsAlloc' then LArgs := 1 else LArgs := 0;   // the callback of FlsAlloc is accepted and never called
    if FTlsBase = 0 then FTlsBase := AllocHeap(PageSize);
    LResult := FTlsNext;
    Inc(FTlsNext);
    if LResult >= 1000 then LResult := $FFFFFFFF;
  end
  else if (LName = 'TlsGetValue') or (LName = 'TlsSetValue') or (LName = 'TlsFree') or (LName = 'FlsGetValue') or (LName = 'FlsSetValue') or (LName = 'FlsFree') then
  begin
    // the slots live in a page of the made-up machine (one thread)
    if (LName = 'TlsSetValue') or (LName = 'FlsSetValue') then LArgs := 2 else LArgs := 1;
    LResult := 0;
    if FTlsBase = 0 then FTlsBase := AllocHeap(PageSize);
    if A1 < 1000 then
    begin
      if (LName = 'TlsGetValue') or (LName = 'FlsGetValue') then LResult := Read32(FTlsBase + A1 * 4)
      else begin if (LName = 'TlsSetValue') or (LName = 'FlsSetValue') then WriteN(FTlsBase + A1 * 4, 4, A2) else WriteN(FTlsBase + A1 * 4, 4, 0); LResult := 1; end;
    end;
  end
  else if (LName = 'GetVersionExA') or (LName = 'GetVersionExW') then
  begin
    LArgs := 1;
    LResult := 0;
    if Mapped(A1) and Mapped(A1 + 19) and (Read32(A1) >= 20) then
    begin
      WriteN(A1 + 4, 4, 10); WriteN(A1 + 8, 4, 0); WriteN(A1 + 12, 4, 19045); WriteN(A1 + 16, 4, 2);
      LResult := 1;
    end;
  end
  else if (LName = 'GetCurrentDirectoryA') or (LName = 'GetCurrentDirectoryW') then
  begin
    LArgs := 2;
    LResult := 3;
    if (A2 > 3) and Mapped(A1) and Mapped(A1 + 7) then
      if LName = 'GetCurrentDirectoryA' then begin Write8(A1, Ord('C')); Write8(A1 + 1, Ord(':')); Write8(A1 + 2, Ord('\')); Write8(A1 + 3, 0); end
      else begin WriteN(A1, 2, Ord('C')); WriteN(A1 + 2, 2, Ord(':')); WriteN(A1 + 4, 2, Ord('\')); WriteN(A1 + 6, 2, 0); end;
  end
  else if LName = 'VirtualQuery' then
  begin
    LArgs := 3;
    LResult := 0;
    if (A3 >= 28) and Mapped(A2) and Mapped(A2 + 27) then
    begin
      for LK := 0 to 6 do WriteN(A2 + Cardinal(LK) * 4, 4, 0);
      WriteN(A2, 4, A1 and not Cardinal($FFF));
      WriteN(A2 + 12, 4, $1000);
      if Mapped(A1) then
      begin
        WriteN(A2 + 4, 4, A1 and not Cardinal($FFF));
        WriteN(A2 + 8, 4, $40);
        WriteN(A2 + 16, 4, $1000);
        WriteN(A2 + 20, 4, $40);
        WriteN(A2 + 24, 4, $20000);
      end
      else WriteN(A2 + 16, 4, $10000);
      LResult := 28;
    end;
  end
  else if LName = 'HeapCreate' then begin LArgs := 3; LResult := HeapBase - $1000; end   // every heap is the one heap of the made-up machine
  else if LName = 'HeapDestroy' then begin LArgs := 1; LResult := 1; end
  else if (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExW') then
  begin
    // the name is UTF-16
    if LName = 'LoadLibraryExW' then LArgs := 3 else LArgs := 1;
    LText := '';
    if (A1 <> 0) and Mapped(A1) then
      for LK := 0 to 259 do
      begin
        LV64 := Read16(A1 + Cardinal(LK) * 2);
        if LV64 = 0 then Break;
        LText := LText + Char(LV64 and $FF);
      end;
    LResult := ModuleHandle(LText);
  end
  else if (LName = 'lstrcatA') or (LName = 'lstrcpyA') or (LName = 'lstrcmpA') or (LName = 'lstrcmpiA') or (LName = 'lstrlenW') then
  begin
    // string functions of kernel32, done here on the memory of the made-up machine
    LArgs := 2;
    if LName = 'lstrlenW' then
    begin
      LArgs := 1;
      LCnt := 0;
      while (LCnt < $10000) and Mapped(A1 + LCnt * 2) and (Read16(A1 + LCnt * 2) <> 0) do Inc(LCnt);
      LResult := LCnt;
    end
    else if (LName = 'lstrcmpA') or (LName = 'lstrcmpiA') then
    begin
      if LName = 'lstrcmpA' then LK := CompareStr(ReadCString(A1), ReadCString(A2)) else LK := CompareText(ReadCString(A1), ReadCString(A2));
      if LK < 0 then LResult := Cardinal(-1) else if LK > 0 then LResult := 1 else LResult := 0;
    end
    else
    begin
      LText := ReadCString(A2);
      LCnt := 0;
      if LName = 'lstrcatA' then
        while (LCnt < $10000) and Mapped(A1 + LCnt) and (Read8(A1 + LCnt) <> 0) do Inc(LCnt);
      if Mapped(A1) and Mapped(A1 + LCnt + Cardinal(Length(LText))) then
      begin
        for LK := 1 to Length(LText) do Write8(A1 + LCnt + Cardinal(LK - 1), Ord(LText[LK]));
        Write8(A1 + LCnt + Cardinal(Length(LText)), 0);
        LResult := A1;
      end
      else LResult := 0;
    end;
  end
  else if (LName = 'InitializeCriticalSection') or (LName = 'EnterCriticalSection') or (LName = 'LeaveCriticalSection') or (LName = 'DeleteCriticalSection') then
  begin
    // one thread only: a critical section never waits, so nothing is stored
    LArgs := 1;
    LResult := 0;
  end
  else if (LName = 'InitializeCriticalSectionAndSpinCount') or (LName = 'InitializeCriticalSectionEx') or (LName = 'TryEnterCriticalSection') then
  begin
    if LName = 'InitializeCriticalSectionEx' then LArgs := 3 else if LName = 'InitializeCriticalSectionAndSpinCount' then LArgs := 2 else LArgs := 1;
    LResult := 1;
  end
  else if LName = 'GetSystemTimeAsFileTime' then
  begin
    // a made-up time that moves forward a little with every call (100 ns units since 1601)
    LArgs := 1;
    LResult := 0;
    Inc(FTick, 15);
    LV64 := Int64($01D9A3E5C8D5E000) + Int64(FTick) * 10000;
    if Mapped(A1) and Mapped(A1 + 7) then
    begin
      WriteN(A1, 4, Cardinal(LV64 and $FFFFFFFF));
      WriteN(A1 + 4, 4, Cardinal((LV64 shr 32) and $FFFFFFFF));
    end;
  end
  else if LName = 'DisableThreadLibraryCalls' then begin LArgs := 1; LResult := 1; end
  else if LName = 'GetTopWindow' then begin LArgs := 1; LResult := 0; end
  else if (LName = '__set_app_type') or (LName = '_initterm') or (LName = '_initterm_e') or (LName = '_open_osfhandle') or (LName = '__p__fmode') or (LName = '__p__commode') or
    (LName = '_controlfp') or (LName = '_except_handler3') or (LName = '_setmode') or (LName = '__getmainargs') or (LName = '_XcptFilter') then
  begin
    // the C runtime (cdecl: the caller removes the arguments); the table calls of _initterm are not run, a file number comes back for the handle
    LArgs := 0;
    LResult := 0;
    if LName = '_open_osfhandle' then LResult := 3;
    if (LName = '__p__fmode') or (LName = '__p__commode') then LResult := AllocHeap(4);
  end
  else if (LName = 'LoadLibraryA') or (LName = 'LoadLibraryExA') then
  begin
    LArgs := 1;
    if LName = 'LoadLibraryExA' then LArgs := 3;
    LResult := ModuleHandle(ReadCString(A1));
  end
  else if (LName = 'GetModuleHandleW') or (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExW') then
  begin
    // the name is UTF-16
    LArgs := 1; if LName = 'LoadLibraryExW' then LArgs := 3;
    LText := '';
    if (A1 <> 0) and Mapped(A1) then
      for LK := 0 to 259 do
      begin
        LV64 := Read16(A1 + Cardinal(LK) * 2);
        if LV64 = 0 then Break;
        LText := LText + Char(LV64);
      end;
    if (A1 = 0) and (LName = 'GetModuleHandleW') then LResult := FImageBase
    else if LText = '' then begin FLastError := 87; LResult := 0; end else LResult := ModuleHandle(LText);
  end
  else if (LName = 'GetModuleHandleA') then
  begin
    LArgs := 1;
    if A1 = 0 then LResult := FImageBase else LResult := ModuleHandle(ReadCString(A1));
  end
  else if LName = 'GetProcAddress' then
  begin
    LArgs := 2;
    LIndex := EmuModuleTokenIndex(A1, Length(FModules));
    if LIndex < 0 then DenyResource('GetProcAddress: invalid guest module token');
    LModule := FModules[LIndex];
    if A2 < $10000 then LResult := NewApi(LModule, '', Integer(A2))
    else LResult := NewApi(LModule, ReadCString(A2), -1);
  end
  else if (LName = 'ExitProcess') or (LName = 'TerminateProcess') or (LName = 'ExitThread') then
  begin
    FStop := esExit;
    Exit(True);
  end
  else if LName = 'GetVersion' then begin LArgs := 0; LResult := $0A280105; end
  else if LName = 'GetTickCount' then begin LArgs := 0; Inc(FTick, 15); LResult := FTick; end
  else if (LName = 'GetCurrentProcess') then begin LArgs := 0; LResult := Cardinal(-1); end
  else if (LName = 'GetCurrentThread') then begin LArgs := 0; LResult := Cardinal(-2); end
  else if (LName = 'EncodePointer') or (LName = 'DecodePointer') then begin LArgs := 1; LResult := A1; end   // the pointer is not scrambled
  else if (LName = 'InterlockedIncrement') or (LName = 'InterlockedDecrement') or (LName = 'InterlockedExchange') or (LName = 'InterlockedExchangeAdd') or (LName = 'InterlockedCompareExchange') then
  begin
    // one thread: plain read and write of the 32 bit value
    if LName = 'InterlockedCompareExchange' then LArgs := 3 else if (LName = 'InterlockedIncrement') or (LName = 'InterlockedDecrement') then LArgs := 1 else LArgs := 2;
    LResult := 0;
    if (A1 <> 0) and Mapped(A1) and Mapped(A1 + 3) then
    begin
      LV64 := Read32(A1);
      if LName = 'InterlockedIncrement' then begin WriteN(A1, 4, Cardinal((LV64 + 1) and $FFFFFFFF)); LResult := Cardinal((LV64 + 1) and $FFFFFFFF); end
      else if LName = 'InterlockedDecrement' then begin WriteN(A1, 4, Cardinal((LV64 - 1) and $FFFFFFFF)); LResult := Cardinal((LV64 - 1) and $FFFFFFFF); end
      else if LName = 'InterlockedExchange' then begin WriteN(A1, 4, A2); LResult := Cardinal(LV64); end
      else if LName = 'InterlockedExchangeAdd' then begin WriteN(A1, 4, Cardinal((LV64 + A2) and $FFFFFFFF)); LResult := Cardinal(LV64); end
      else begin if LV64 = A3 then WriteN(A1, 4, A2); LResult := Cardinal(LV64); end;
    end;
  end
  else if (LName = 'GetACP') then begin LArgs := 0; LResult := 1252; end
  else if (LName = 'GetCurrentProcessId') or (LName = 'GetCurrentThreadId') then begin LArgs := 0; LResult := 1000; end
  else if (LName = 'GetProcessHeap') then begin LArgs := 0; LResult := HeapBase - $1000; end
  else if LName = 'IsDebuggerPresent' then
  begin
    LArgs := 0;
    LResult := Read8(PebBase + 2);
    RecordAudit(eakGuestDiagnostic, 'debug query: synthetic guest PEB');
  end
  else if LName = 'CheckRemoteDebuggerPresent' then
  begin
    LArgs := 2;
    LResult := 0;
    if A1 <> High(Cardinal) then FLastError := 6
    else if (A2 = 0) or (A2 > High(Cardinal) - 3) or not Mapped(A2) or not Mapped(A2 + 3) then FLastError := 87
    else
    begin
      WriteN(A2, 4, Read8(PebBase + 2));
      LResult := 1;
    end;
    RecordAudit(eakGuestDiagnostic, 'debug query: synthetic guest only');
  end
  else if (LName = 'MulDiv') then begin LArgs := 3; LResult := EmuMulDiv32(A1, A2, A3); end
  else if LName = 'CompareFileTime' then begin LArgs := 2; LResult := EmuCompareFileTime(ReadLocalFileTime(A1), ReadLocalFileTime(A2)); end
  else if EmuIsCharApi(LName) then
  begin
    LArgs := 1;
    if not EmuEvalCharApi(LName, A1, LResult) then DenyResource('local character API: non-ASCII input outside model');
  end
  else if EmuIsCharBufferApi(LName) then
  begin LArgs := 2; LResult := LocalCharBufferApi(LName, A1, A2); end
  else if LName = 'CompareStringOrdinal' then
  begin LArgs := 5; LResult := LocalCompareOrdinal(A1, A2, A3, A4); end
  else if EmuCalendarApiArgs(LName) > 0 then
  begin LArgs := EmuCalendarApiArgs(LName); LResult := LocalCalendarApi(LName, A1, A2, A3); end
  else if EmuRectApiArgs(LName) > 0 then
  begin LArgs := EmuRectApiArgs(LName); LResult := LocalRectApi(LName, A1, A2, A3, A4); end
  else if (LName = 'GetLastError') then begin LArgs := 0; LResult := FLastError; end
  else if (LName = 'SetLastError') then begin LArgs := 1; FLastError := A1; LResult := 0; end
  else if LName = 'FlushInstructionCache' then
  begin
    LArgs := 3;
    if A1 <> High(Cardinal) then DenyResource('FlushInstructionCache: invalid guest process token');
    LResult := 1;
  end
  else if (LName = 'lstrlenA') then begin LArgs := 1; LResult := Cardinal(Length(ReadCString(A1))); end
  else if (LName = 'GetCommandLineA') or (LName = 'GetCommandLineW') then begin LArgs := 0; LResult := PebBase + $800; end
  else if (LName = 'GetStartupInfoA') then begin LArgs := 1; LResult := 0; end
  else if LName = 'HeapAlloc' then
  begin
    LArgs := 3;
    if A1 <> HeapBase - $1000 then DenyResource('HeapAlloc: invalid guest heap token');
    LResult := AllocHeap(A3);
  end
  else if (LName = 'GlobalAlloc') or (LName = 'LocalAlloc') then begin LArgs := 2; LResult := AllocHeap(A2); end
  else if (LName = 'GlobalFree') or (LName = 'LocalFree') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'HeapFree') or (LName = 'VirtualFree') then begin LArgs := 3; LResult := 1; end
  else if (LName = 'CreateFileA') or (LName = 'CreateFileW') then
  begin
    // only the file of the program itself, for reading (its bytes are the file that is analysed, they are in the memory of the interpreter already); every other name is blocked by the policy (adv) or "not found" (basic)
    LArgs := 7;
    LResult := $FFFFFFFF;
    LText := '';
    if (A1 <> 0) and Mapped(A1) then
      for LK := 0 to 259 do
      begin
        if LName = 'CreateFileA' then LV64 := Read8(A1 + Cardinal(LK)) else LV64 := Read16(A1 + Cardinal(LK) * 2);
        if LV64 = 0 then Break;
        LText := LText + Char(LV64 and $FF);
      end;
    if ((A2 and ($40000000 or $10000000 or $6 or $100)) = 0) and (LowerCase(LText) = 'c:\app.exe') then
    begin
      FSelfOpen := True;
      FSelfPos := 0;
      LResult := SelfHandle;
    end
    else if FEarlyTarget = 0 then
    begin
      FStop := esPolicyDenied;
      FNote := 'blocked file/device: ' + EmuAuditSafe(LModule + '!' + LName);
      RecordAudit(eakTerminal, FNote);
      Exit(True);
    end;
  end
  else if LName = 'ReadFile' then
  begin
    LArgs := 5;
    LResult := 0;
    if not (FSelfOpen and (A1 = SelfHandle)) then
    begin
      FStop := esPolicyDenied;
      FNote := 'blocked file/device: ' + EmuAuditSafe(LModule + '!' + LName);
      RecordAudit(eakTerminal, FNote);
      Exit(True);
    end;
    if FSelfOpen and (A1 = SelfHandle) then
    begin
      LCnt := A3;
      if LCnt > $1000000 then LCnt := $1000000;
      if FSelfPos >= Length(FSelf) then LCnt := 0
      else if Int64(LCnt) > Int64(Length(FSelf)) - FSelfPos then LCnt := Cardinal(Int64(Length(FSelf)) - FSelfPos);
      for LK := 0 to Integer(LCnt) - 1 do Write8(A2 + Cardinal(LK), FSelf[FSelfPos + LK]);
      Inc(FSelfPos, LCnt);
      if (A4 <> 0) and Mapped(A4) then WriteN(A4, 4, LCnt);
      LResult := 1;
    end;
  end
  else if (LName = 'SetFilePointer') or (LName = 'SetFilePointerEx') then
  begin
    LResult := $FFFFFFFF;
    if LName = 'SetFilePointer' then
    begin
      LArgs := 4;
      if (A3 <> 0) and Mapped(A3) then LV64 := (Int64(Integer(Read32(A3))) shl 32) or Int64(A2) else LV64 := Int64(Integer(A2));
      LCnt := A4;
    end
    else
    begin
      LArgs := 5;
      LV64 := (Int64(Integer(A3)) shl 32) or Int64(A2);
      LCnt := Read32(R[4] + 20);
      LResult := 0;
    end;
    if not (FSelfOpen and (A1 = SelfHandle)) then
    begin
      FStop := esPolicyDenied;
      FNote := 'blocked file/device: ' + EmuAuditSafe(LModule + '!' + LName);
      RecordAudit(eakTerminal, FNote);
      Exit(True);
    end;
    if FSelfOpen and (A1 = SelfHandle) then
    begin
      case LCnt of
        1: LV64 := FSelfPos + LV64;
        2: LV64 := Int64(Length(FSelf)) + LV64;
      end;
      if LV64 >= 0 then
      begin
        FSelfPos := LV64;
        if LName = 'SetFilePointer' then
        begin
          LResult := Cardinal(LV64);
          if (A3 <> 0) and Mapped(A3) then WriteN(A3, 4, Cardinal(LV64 shr 32));
        end
        else
        begin
          if (A4 <> 0) and Mapped(A4) then begin WriteN(A4, 4, Cardinal(LV64)); WriteN(A4 + 4, 4, Cardinal(LV64 shr 32)); end;
          LResult := 1;
        end;
      end;
    end;
  end
  else if (LName = 'GetFileSize') or (LName = 'GetFileSizeEx') then
  begin
    LArgs := 2;
    LResult := $FFFFFFFF;
    if LName = 'GetFileSizeEx' then LResult := 0;
    if not (FSelfOpen and (A1 = SelfHandle)) then
    begin
      FStop := esPolicyDenied;
      FNote := 'blocked file/device: ' + EmuAuditSafe(LModule + '!' + LName);
      RecordAudit(eakTerminal, FNote);
      Exit(True);
    end;
    if FSelfOpen and (A1 = SelfHandle) then
    begin
      if LName = 'GetFileSize' then
      begin
        LResult := Cardinal(Length(FSelf));
        if (A2 <> 0) and Mapped(A2) then WriteN(A2, 4, 0);
      end
      else
      begin
        if (A2 <> 0) and Mapped(A2) then begin WriteN(A2, 4, Cardinal(Length(FSelf))); WriteN(A2 + 4, 4, 0); end;
        LResult := 1;
      end;
    end;
  end
  else if LName = 'CloseHandle' then begin LArgs := 1; LResult := 1; if A1 = SelfHandle then FSelfOpen := False; end
  else if LName = 'GetFileType' then begin LArgs := 1; LResult := 1; end
  else if (LName = 'GetWindowsDirectoryA') or (LName = 'GetWindowsDirectoryW') or (LName = 'GetSystemDirectoryA') or (LName = 'GetSystemDirectoryW') then
  begin
    // a made-up folder name (the buffer is A1, its size A2)
    LArgs := 2;
    LResult := 0;
    if (LName = 'GetWindowsDirectoryA') or (LName = 'GetWindowsDirectoryW') then LText := 'C:\Windows' else LText := 'C:\Windows\System32';
    if (A1 <> 0) and Mapped(A1) and (A2 > Cardinal(Length(LText))) then
    begin
      for LK := 1 to Length(LText) do
        if Copy(LName, Length(LName), 1) = 'A' then Write8(A1 + Cardinal(LK - 1), Ord(LText[LK])) else WriteN(A1 + Cardinal(LK - 1) * 2, 2, Ord(LText[LK]));
      if Copy(LName, Length(LName), 1) = 'A' then Write8(A1 + Cardinal(Length(LText)), 0) else WriteN(A1 + Cardinal(Length(LText)) * 2, 2, 0);
      LResult := Cardinal(Length(LText));
    end;
  end
  else if (LName = 'GetModuleFileNameA') or (LName = 'GetModuleFileNameW') then
  begin
    if (A1 <> 0) and (A1 <> FImageBase) then DenyResource(LName + ': unsupported guest module token');
    // the name of the program: a made-up one (the buffer is A2, its size A3)
    LArgs := 3;
    LResult := 0;
    if (A2 <> 0) and Mapped(A2) and (A3 > 24) then
    begin
      if LName = 'GetModuleFileNameA' then
      begin
        for LIndex := 1 to 10 do Write8(A2 + Cardinal(LIndex - 1), Ord('C:\app.exe'[LIndex]));
        Write8(A2 + 10, 0);
      end
      else
      begin
        for LIndex := 1 to 10 do WriteN(A2 + Cardinal(LIndex - 1) * 2, 2, Ord('C:\app.exe'[LIndex]));
        WriteN(A2 + 20, 2, 0);
      end;
      LResult := 10;
    end;
  end
  else if (LName = 'GetSystemInfo') or (LName = 'GetNativeSystemInfo') then
  begin
    LArgs := 1;
    if Mapped(A1) and Mapped(A1 + 35) then
    begin
      WriteN(A1 + 4, 4, 4096);          // page size
      WriteN(A1 + 8, 4, $10000);        // lowest address of an application
      WriteN(A1 + 12, 4, $7FFEFFFF);    // highest
      WriteN(A1 + 28, 4, 65536);        // allocation granularity
    end;
    LResult := 0;
  end
  else if (LName = 'GetEnvironmentVariableA') or (LName = 'GetEnvironmentVariableW') then begin LArgs := 3; FLastError := 203; LResult := 0; end
  else if (LName = 'SetUnhandledExceptionFilter') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'Sleep') then begin LArgs := 1; LResult := 0; end
  else
  begin
    FNote := 'call of ' + EmuAuditSafe(LModule + '!' + LName);
    if FApis[LIndex].Ordinal >= 0 then FNote := FNote + '#' + IntToStr(FApis[LIndex].Ordinal);
    FNote := FNote + ' from 0x' + IntToHex(LRet, 8);
    // advanced-engine change (from the basic engine): an API of the program itself, called from code that the loader wrote, after the loader entered the unpacked code with the stack
    // of the loader not balanced: the program has started, so the memory is the unpacked program (the entry found is the first jump into the written code)
    if (FEarlyTarget <> 0) and (Length(FWrittenBytes[PageOf(LRet - 1)]) <> 0) and (FWrittenBytes[PageOf(LRet - 1)][(LRet - 1) and (PageSize - 1)] <> 0) then
    begin
      FStop := esTailJump;
      FTailTarget := FEarlyTarget;
      FNote := FNote + ' (the program started; the end of the loader is not exact)';
      RecordAudit(eakTerminal, 'program started: ' + FNote);
    end
    else
    begin
      FStop := esUnknownApi;
      RecordAudit(eakTerminal, 'unsupported ' + FNote);
    end;
    Exit(True);
  end;
  R[0] := LResult;
  R[4] := Cardinal(R[4] + 4 + Cardinal(LArgs) * 4);
  if ReturnIsJump(LRet) then Jump(LRet) else FEip := LRet;
end;

procedure TEmu.SetupImports;
type
  TImportPatch = record
    Address, Value: Cardinal;
  end;
var
  LDir, LDirSize, LDesc, LNameRva, LThunk, LOrig, LHint: Cardinal;
  LModule, LFunc: string;
  LFake: Cardinal;
  LGuard, LTotalSlots, LSeenSlots, LStartSlots, LStartApis, I: Integer;
  LPatches: TArray<TImportPatch>;
  LSlot: Cardinal;
  LDescriptorEnd: UInt64;
  LDirectoryAlias, LInvalidThunk: Boolean;
  LOrd: Cardinal;
begin
  // the import directory of the packed file: every slot gets the address of a made-up function
  if Read32(FImageBase + Read32(FImageBase + $3C) + $74) < 2 then Exit;
  LDir := Read32(FImageBase + Read32(FImageBase + $3C) + $80);
  LDirSize := Read32(FImageBase + Read32(FImageBase + $3C) + $84);
  if (LDir = 0) and (LDirSize = 0) then Exit;
  if (LDirSize < 20) or (UInt64(LDir) + LDirSize > FSizeOfImage) then FaultHard('invalid import directory');
  LDesc := FImageBase + LDir;
  LGuard := 0;
  LTotalSlots := 0;
  LSeenSlots := 0;
  SetLength(LPatches, EmuMaxImportSlots);
  while (LGuard < 256) and (UInt64(LGuard + 1) * 20 <= LDirSize) do
  begin
    CheckDeadline;
    if not Mapped(LDesc) then FaultHard('unmapped import descriptor');
    LNameRva := Read32(LDesc + 12);
    if LNameRva = 0 then
    begin
      if (Read32(LDesc) <> 0) or (Read32(LDesc + 4) <> 0) or
         (Read32(LDesc + 8) <> 0) or (Read32(LDesc + 16) <> 0) then FaultHard('invalid import descriptor terminator');
      // Validate the actual consumed descriptors, including the terminator, not
      // unrelated data covered by the directory's declared size. No write yet.
      LDescriptorEnd := UInt64(LDir) + UInt64(LGuard + 1) * 20;
      LDirectoryAlias := False;
      for I := 0 to LTotalSlots - 1 do
      begin
        if (I and $3F) = 0 then CheckDeadline;
        LSlot := LPatches[I].Address - FImageBase;
        if (UInt64(LSlot) < LDescriptorEnd) and (UInt64(LSlot) + 4 > LDir) then
          FaultHard('import slot overlaps descriptor table');
        if (UInt64(LSlot) < UInt64(LDir) + LDirSize) and (UInt64(LSlot) + 4 > LDir) then
          LDirectoryAlias := True;
        CheckLocalSpan(LPatches[I].Address, 4, epaWrite);
      end;
      if LDirectoryAlias then RecordAudit(eakSetup, 'IAT inside declared import directory, outside consumed descriptors');
      for I := 0 to LTotalSlots - 1 do
      begin
        if (I and $3F) = 0 then CheckDeadline;
        WriteN(LPatches[I].Address, 4, LPatches[I].Value);
      end;
      Exit;
    end;
    if LNameRva >= FSizeOfImage then FaultHard('invalid import module RVA');
    LModule := LowerCase(ReadCString(FImageBase + LNameRva, UInt64(FImageBase) + FSizeOfImage));
    LThunk := Read32(LDesc + 16);
    LOrig := Read32(LDesc);
    if LOrig = 0 then LOrig := LThunk;
    LStartSlots := LTotalSlots;
    LStartApis := Length(FApis);
    LInvalidThunk := (LThunk < FHeaders) or (LOrig < FHeaders);
    if LModule = '' then FaultHard('empty import module name');
    LOrd := 0;
    while (LOrd < 4096) and not LInvalidThunk do
    begin
      if (UInt64(LOrig) + UInt64(LOrd + 1) * 4 > FSizeOfImage) or
         (UInt64(LThunk) + UInt64(LOrd + 1) * 4 > FSizeOfImage) then
      begin
        LInvalidThunk := True;
        Break;
      end;
      LHint := Read32(FImageBase + LOrig + LOrd * 4);
      if LHint = 0 then Break;
      Inc(LSeenSlots);
      if LSeenSlots > EmuMaxImportSlots then begin FStop := esResourceLimit; FaultHard('import slot limit'); end;
      Inc(LTotalSlots);
      if (LSeenSlots and $3F) = 0 then CheckDeadline;
      if (LHint and $80000000) <> 0 then
        LFake := NewApi(LModule, '', Integer(LHint and $FFFF))
      else
      begin
        if UInt64(LHint) + 2 >= FSizeOfImage then FaultHard('invalid import name RVA');
        LFunc := ReadCString(FImageBase + LHint + 2, UInt64(FImageBase) + FSizeOfImage);
        if LFunc = '' then FaultHard('empty import function name');
        LFake := NewApi(LModule, LFunc, -1);
      end;
      LSlot := LThunk + Cardinal(LOrd) * 4;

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

function TEmu.Load(const AFile: TBytes): Boolean;
var
  PE, Opt, NSec, I, SecAt: Integer;
  LHeaders: Cardinal;
  LCount, LK: Int64;
  VA, RawSize, RawAt, LCopy: Cardinal;
  LRawWarning: string;
  LEntry: Cardinal;
begin
  Result := False;
  FSelf := AFile;
  FDeadline := GetTickCount64 + EmuSetupMilliseconds;
  if (Length(AFile) < $200) or (LE16(AFile, 0) <> $5A4D) then Exit;
  PE := Integer(LE32(AFile, $3C));
  if (PE < 0) or (PE > Length(AFile) - 24) or (LE32(AFile, PE) <> $4550) then Exit;
  if LE16(AFile, PE + 4) <> $14C then
  begin
    FNote := 'not a 32 bit program';
    Exit;
  end;
  NSec := Integer(LE16(AFile, PE + 6));
  Opt := PE + 24;
  if (LE16(AFile, PE + 20) < $E0) or (Opt > Length(AFile) - Integer(LE16(AFile, PE + 20))) then Exit;
  if LE16(AFile, Opt) <> $10B then Exit;
  FImageBase := LE32(AFile, Opt + 28);
  FSizeOfImage := LE32(AFile, Opt + 56);
  FSizeOfImage := (FSizeOfImage + $FFF) and not Cardinal($FFF);   // advanced-engine change: an unaligned SizeOfImage is rounded up to pages (the basic engine maps pages as well)
  LHeaders := LE32(AFile, Opt + 60);
  FHeaders := LHeaders;
  LEntry := LE32(AFile, Opt + 16);
  if FSizeOfImage > FLimits.MaxImageBytes then
  begin
    FNote := 'the image is ' + IntToStr(FSizeOfImage div (1024 * 1024)) + ' MB, more than the limit of ' + IntToStr(FLimits.MaxImageBytes div (1024 * 1024)) + ' MB (maxImageMb in the section emulation of settings.json)';
    Exit;
  end;
  if (FSizeOfImage < $1000) or ((FSizeOfImage and $FFF) <> 0) or ((FImageBase and $FFF) <> 0) or (LEntry >= FSizeOfImage) or (FImageBase < $10000) or (UInt64(FImageBase) + FSizeOfImage > $70000000) then
  begin
    FNote := 'the size or the base of the image is not plausible';
    Exit;
  end;
  if (FImageBase < StackTop + $1000) and (UInt64(FImageBase) + FSizeOfImage > StackTop - StackSize) then
  begin
    FNote := 'image overlaps reserved stack';
    Exit;
  end;
  MapPages(FImageBase, FSizeOfImage, True);
  // Header and section spans were validated before creating the interpreter.
  for I := 0 to Integer(LHeaders) - 1 do
  begin
    if (I and $FFF) = 0 then CheckDeadline;
    FPages[PageOf(FImageBase + Cardinal(I))][(FImageBase + Cardinal(I)) and (PageSize - 1)] := AFile[I];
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
      FPages[PageOf(FImageBase + VA + Cardinal(LK))][(FImageBase + VA + Cardinal(LK)) and (PageSize - 1)] := AFile[Int64(RawAt) + LK];
    end;
  end;
  // a stack, the block of the thread (fs) and of the process
  MapPages(StackTop - StackSize, StackSize + $1000, False);
  MapPages(TebBase, $2000, False);
  WriteN(TebBase, 4, $FFFFFFFF);
  WriteN(TebBase + 4, 4, StackTop);
  WriteN(TebBase + 8, 4, StackTop - StackSize);
  WriteN(TebBase + $18, 4, TebBase);
  WriteN(TebBase + $30, 4, PebBase);
  WriteN(PebBase + 8, 4, FImageBase);
  FillChar(R, SizeOf(R), 0);
  R[4] := StackTop - 16;
  ModuleHandle('kernel32.dll');      // the first made-up module (base 0x10000000); the return address of the entry point lies in it
  ModuleHandle('<reserved>');        // the second 64 KB behind it: empty, readable (a loader that adds a constant to the return address and scans down for 'MZ' starts there)
  FBaseModules := Length(FModules);
  FBaseApis := Length(FApis);
  WriteN(R[4], 4, ReturnStub);
  // the entry point of a DLL is called like DllMain(hinstance, DLL_PROCESS_ATTACH, 0)
  if (LE16(AFile, PE + 22) and $2000) <> 0 then
  begin
    R[4] := StackTop - 32;
    WriteN(R[4], 4, ReturnStub);
    WriteN(R[4] + 4, 4, FImageBase);
    WriteN(R[4] + 8, 4, 1);
    WriteN(R[4] + 12, 4, 0);
  end;
  R[0] := FImageBase + LEntry;
  R[3] := PebBase;
  FEip := FImageBase + LEntry;
  FEsp0 := R[4];
  FEarlyTarget := 0;
  FTrapDelay := 0;
  FStageLo := 0;
  FStageHi := 0;
  FStageTarget := 0;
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
  // the writes of the setup are not the work of the loader
  for I := 0 to PageCount - 1 do
  begin
    FWritten[I] := False;
    if Length(FWrittenBytes[I]) <> 0 then Dec(FMappedBytes, PageSize);
    FWrittenBytes[I] := nil;
  end;
  CheckDeadline;
  Result := True;
end;

function TEmu.StepPacked(AOp: Cardinal; ALock: Boolean): Boolean;
var D, S: TEmuPacked128; I, LSourceBytes, LReadBytes: Integer; V, LOp38, LImm: Cardinal;
begin
  Result := EmuIsPackedOp(AOp) or (AOp in [$38, $3A, $6E, $6F, $70..$73, $7E, $7F]);
  if not Result then Exit;
  if AOp = $70 then
  begin
    if ALock or (FOpSize16 = (FRep <> 0)) then
    begin FStop := esBadInstruction; FNote := 'unsupported packed shuffle prefix'; Exit; end;
  end
  else if ALock or (not FOpSize16 and not ((AOp in [$6F, $7F]) and (FRep = 1))) or
    (FOpSize16 and (FRep <> 0)) or (FRep = 2) then
  begin FStop := esBadInstruction; FNote := 'unsupported packed instruction prefix'; Exit; end;
  LOp38 := 0; LImm := 0;
  if AOp in [$38, $3A] then
  begin
    LOp38 := Fetch8;
    if ((AOp = $38) and not EmuIsPacked38Op(LOp38)) or
      ((AOp = $3A) and not EmuIsPacked3AOp(LOp38)) then
    begin FStop := esBadInstruction; FNote := 'unsupported packed opcode map'; Exit; end;
  end;
  DecodeModRM;
  if AOp in [$3A, $70..$73] then LImm := Fetch8;
  if AOp in [$71..$73] then
  begin
    if not FIsReg or not EmuPackedImmediateShift(AOp, Cardinal(FRegField), LImm, FXmm[FRm], D) then
    begin FStop := esBadInstruction; FNote := 'unsupported packed immediate shift'; Exit; end;
    FXmm[FRm] := D;
    Exit;
  end;
  if AOp in [$6E, $7E] then
  begin
    if AOp = $6E then
    begin
      if not FIsReg then CheckLocalSpan(FEa, 4, epaRead);
      V := GetRM(4);
      FillChar(D, SizeOf(D), 0);
      Move(V, D[0], 4);
      FXmm[FRegField] := D;
    end
    else
    begin
      if not FIsReg then CheckLocalWrites(FEa, 4, 0, 0);
      Move(FXmm[FRegField][0], V, 4);
      SetRM(4, V);
    end;
    Exit;
  end;
  LSourceBytes := 16;
  if AOp = $38 then LSourceBytes := EmuPacked38SourceBytes(LOp38);
  if not FIsReg and (LSourceBytes = 16) and not ((AOp in [$6F, $7F]) and (FRep = 1)) and ((FEa and 15) <> 0) then
    DenyMemory('unaligned packed memory operand');
  if AOp = $7F then
  begin
    D := FXmm[FRegField];
    if FIsReg then FXmm[FRm] := D
    else
    begin
      CheckLocalWrites(FEa, 16, 0, 0);
      for I := 0 to 3 do
      begin Move(D[I * 4], V, 4); WriteN(FEa + Cardinal(I * 4), 4, V); end;
    end;
    Exit;
  end;
  if FIsReg then S := FXmm[FRm]
  else
  begin
    CheckLocalSpan(FEa, LSourceBytes, epaRead);
    FillChar(S, SizeOf(S), 0);
    I := 0;
    while I < LSourceBytes do
    begin
      LReadBytes := LSourceBytes - I;
      if LReadBytes > 4 then LReadBytes := 4;
      V := ReadN(FEa + Cardinal(I), LReadBytes);
      Move(V, S[I], LReadBytes);
      Inc(I, LReadBytes);
    end;
  end;
  if (AOp = $38) and (LOp38 = $17) then
    SetFlagsValue((FlagsValue and not Cardinal($8D5)) or EmuPackedTestFlags(FXmm[FRegField], S))
  else if AOp = $6F then FXmm[FRegField] := S
  else if AOp = $38 then FXmm[FRegField] := EmuPacked38Result(LOp38, FXmm[FRegField], S)
  else if AOp = $3A then FXmm[FRegField] := EmuPacked3AResult(LOp38, LImm, FXmm[FRegField], S)
  else if AOp = $70 then FXmm[FRegField] := EmuPackedShuffle(FRep, LImm, S)
  else FXmm[FRegField] := EmuPackedResult(AOp, FXmm[FRegField], S);
end;

function TEmu.ReadNumeric(ABytes: Integer): TEmuNumeric256;
var I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  CheckLocalSpan(FEa, ABytes, epaRead);
  for I := 0 to ABytes - 1 do Result[I] := Byte(Read8(FEa + Cardinal(I)));
end;

procedure TEmu.WriteNumeric(const AValue: TEmuNumeric256; ABytes: Integer);
var I: Integer;
begin
  CheckLocalWrites(FEa, ABytes, 0, 0);
  for I := 0 to ABytes - 1 do Write8(FEa + Cardinal(I), AValue[I]);
end;

function TEmu.VectorReg(AIndex, ABytes: Integer): TEmuNumeric256;
begin
  FillChar(Result, SizeOf(Result), 0);
  Move(FXmm[AIndex], Result[0], 16);
  if ABytes = 32 then Move(FUpperXmm[AIndex], Result[16], 16);
end;

procedure TEmu.PutVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric256);
begin
  Move(AValue[0], FXmm[AIndex], 16);
  if ABytes = 32 then Move(AValue[16], FUpperXmm[AIndex], 16)
  else FillChar(FUpperXmm[AIndex], SizeOf(FUpperXmm[AIndex]), 0);
  FillChar(FUpperYmm[AIndex], SizeOf(FUpperYmm[AIndex]), 0);
end;

procedure TEmu.StepSha(AOp: Cardinal; ALock: Boolean);
var LOp, LImm: Cardinal; A, B, C, D: TEmuNumeric128; M: TEmuNumeric256;
begin
  LOp := Fetch8; LImm := 0;
  if ALock or ((AOp = $38) and not (LOp in [$C8..$CD])) or
    ((AOp = $3A) and (LOp <> $CC)) then
  begin FStop := esBadInstruction; FNote := 'unsupported unprefixed opcode map'; Exit; end;
  if AOp = $3A then
  begin DecodeModRM; LImm := Fetch8; LOp := $100; end
  else DecodeModRM;
  Move(FXmm[FRegField], A, 16); Move(FXmm[0], C, 16);
  if FIsReg then Move(FXmm[FRm], B, 16)
  else begin M := ReadNumeric(16); Move(M[0], B, 16); end;
  D := EmuShaResult(LOp, LImm, A, B, C);
  Move(D, FXmm[FRegField], 16);
end;

function TEmu.StepMmx(AOp: Cardinal; ALock: Boolean): Boolean;
var A, B, D: TEmuPacked128; M: TEmuNumeric256; U, V: UInt64;
    LImm: Cardinal; I, W, LExt: Integer;
begin
  Result := AOp in [$60..$6B, $6E, $6F, $70..$77, $7E, $7F,
    $D1..$D5, $D7..$DF, $E0..$E5, $E8..$EF, $F1..$F6, $F8..$FE];
  if not Result then Exit;
  if ALock then begin FStop := esBadInstruction; FNote := 'LOCK with MMX'; Exit; end;
  if AOp = $77 then begin EmuMmxEmpty(FFpu); Exit; end;
  if AOp in [$70..$73] then begin DecodeModRM; LImm := Fetch8; end
  else begin DecodeModRM; LImm := 0; end;
  if ((FRegField > 7) and (AOp <> $D7)) or (FIsReg and (FRm > 7) and not (AOp in [$6E, $7E])) then
  begin FStop := esBadInstruction; FNote := 'unsupported extended MMX register'; Exit; end;
  LExt := FRegField and 7;
  if AOp in [$6E, $7E] then
  begin
    W := 4;
    if AOp = $6E then
    begin
      if not FIsReg then CheckLocalSpan(FEa, W, epaRead);
      U := GetRM(W); EmuMmxSet(FFpu, LExt, U);
    end else
    begin
      if not FIsReg then CheckLocalWrites(FEa, W, 0, 0);
      SetRM(W, Cardinal(FFpu.Data[LExt].Significand)); EmuMmxEnter(FFpu);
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
    SetReg(FRegField, 4, Cardinal(V)); EmuMmxEnter(FFpu); Exit;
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

procedure TEmu.StepVex(ALead: Cardinal; ALock: Boolean);
var P, Q, LOp, LImm, LFlags, LMask: Cardinal;
    LMap, LPP, LV, LBytes, LReadBytes, LSz, I, J, LExt, LCalc, W, K: Integer;
    LW, LL, LMove, LStore, LAligned, LShuffle, LShift, LBinary, LCountSource, LUnary, LMap3Imm: Boolean;
    LBmi: TEmuBmiKind; U, V, LHi: UInt64;
    A, B, D: TEmuNumeric256; X, Y, Z: TEmuPacked128;
    FA, FB, FD: TEmuFloat80;
  procedure Bad;
  begin FStop := esBadInstruction; FNote := 'unsupported VEX encoding'; end;
begin
  if ALock or FOpSize16 or (FRep <> 0) then begin Bad; Exit; end;
  P := Fetch8; LW := False;
  if (P and $C0) <> $C0 then begin Bad; Exit; end;
  if ALead = $C5 then begin LMap := 1; Q := P; end
  else
  begin
    LMap := Integer(P and $1F); Q := Fetch8; LW := (Q and $80) <> 0;
    if (P and $E0) <> $E0 then begin Bad; Exit; end;
  end;
  LV := Integer((not Q shr 3) and 15);
  LL := (Q and 4) <> 0; LPP := Integer(Q and 3); LOp := Fetch8;
  if LV > 7 then begin Bad; Exit; end;
  if ((LMap = 2) and (LOp in [$F2, $F3, $F5..$F7])) or ((LMap = 3) and (LOp = $F0)) then
  begin
    if LL then begin Bad; Exit; end;
    LImm := 0;
    if LMap = 3 then begin DecodeModRM; LImm := Fetch8; end else DecodeModRM;
    LBmi := EmuBmiKind(LMap, Integer(LOp), LPP, FRegField);
    if (LBmi = ebNone) or ((LBmi = ebRorx) and (LV <> 0)) then begin Bad; Exit; end;
    LSz := 4;
    if not FIsReg then CheckLocalSpan(FEa, LSz, epaRead);
    U := GetRM(LSz); V := GetReg(LV, LSz);
    EmuBmiValue(LBmi, LSz * 8, U, V, R[2], LImm, U, LHi, LFlags, LMask);
    if LBmi in [ebBlsr, ebBlsmsk, ebBlsi] then SetReg(LV, LSz, Cardinal(U))
    else
    begin
      if LBmi = ebMulx then begin SetReg(LV, LSz, Cardinal(U)); U := LHi; end;
      SetReg(FRegField, LSz, Cardinal(U));
    end;
    if LMask <> 0 then SetFlagsValue((FlagsValue and not Cardinal(LMask)) or LFlags);
    Exit;
  end;
  if (LMap = 1) and (LOp = $77) and (LPP = 0) and (LV = 0) then
  begin
    for I := 0 to 7 do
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
    if LMap = 3 then begin DecodeModRM; LImm := Fetch8; end else DecodeModRM;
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
    PutVectorReg(FRegField, LBytes, D); Exit;
  end;

  if (LMap = 1) and (LOp in [$6E,$7E]) and (LPP = 1) then
  begin
    if LL or (LV <> 0) then begin Bad; Exit; end;
    DecodeModRM; W := 4;
    if LOp = $6E then
    begin
      if not FIsReg then CheckLocalSpan(FEa,W,epaRead);
      U := GetRM(W); FillChar(D, SizeOf(D), 0); Move(U,D[0],W);
      PutVectorReg(FRegField,16,D);
    end else
    begin
      D := VectorReg(FRegField,16); U := 0; Move(D[0],U,W);
      if not FIsReg then CheckLocalWrites(FEa,W,0,0);
      SetRM(W,Cardinal(U));
    end;
    Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp in [$58,$59,$78,$79]) then
  begin
    if LW or (LV <> 0) then begin Bad; Exit; end;
    DecodeModRM;
    case LOp of $78: W := 1; $79: W := 2; $58: W := 4; else W := 8; end;
    if FIsReg then B := VectorReg(FRm,16) else B := ReadNumeric(W);
    FillChar(D,SizeOf(D),0);
    for I := 0 to LBytes div W - 1 do Move(B[0],D[I*W],W);
    PutVectorReg(FRegField,LBytes,D); Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp = $36) then
  begin
    if LW or not LL then begin Bad; Exit; end;
    DecodeModRM;
    A := VectorReg(LV,32);
    if FIsReg then B := VectorReg(FRm,32) else B := ReadNumeric(32);
    for I := 0 to 7 do Move(B[Integer(A[I*4] and 7)*4],D[I*4],4);
    PutVectorReg(FRegField,32,D); Exit;
  end;
  if (LMap = 2) and (LPP = 1) and (LOp in [$45..$47]) then
  begin
    if LW and (LOp = $46) then begin Bad; Exit; end;
    DecodeModRM; W := 4; if LW then W := 8;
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
    PutVectorReg(FRegField,LBytes,D); Exit;
  end;
  if (LMap = 3) and (LPP = 1) and (LOp in [$00,$01,$06,$18,$19,$38,$39,$46]) then
  begin
    if not LL or (LW <> (LOp in [$00,$01])) or ((LOp in [$00,$01,$19,$39]) and (LV <> 0)) then begin Bad; Exit; end;
    DecodeModRM; LImm := Fetch8;
    if LOp in [$19,$39] then
    begin
      A := VectorReg(FRegField,32); FillChar(D,SizeOf(D),0);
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
    PutVectorReg(FRegField,32,D); Exit;
  end;
  if (LMap = 1) and (LOp in [$58,$59,$5C,$5E]) then
  begin
    if (LPP in [2,3]) and LL then begin Bad; Exit; end;
    DecodeModRM;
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
    PutVectorReg(FRegField,LBytes,D); Exit;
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
  if LShuffle or LShift or LMap3Imm then begin DecodeModRM; LImm := Fetch8; end else DecodeModRM;
  if LShift and (not FIsReg or (FRegField > 7)) then begin Bad; Exit; end;
  if LAligned and not FIsReg and ((FEa and Cardinal(LBytes - 1)) <> 0) then
    DenyMemory('unaligned VEX vector operand');
  if LStore then
  begin
    D := VectorReg(FRegField, LBytes);
    if FIsReg then PutVectorReg(FRm, LBytes, D) else WriteNumeric(D, LBytes);
    Exit;
  end;
  LCountSource := (LMap = 1) and (LOp in [$D1..$D3,$E1,$E2,$F1..$F3]);
  LReadBytes := LBytes; if LCountSource then LReadBytes := 16;
  if FIsReg then B := VectorReg(FRm, LReadBytes) else B := ReadNumeric(LReadBytes);
  if LMove then begin PutVectorReg(FRegField, LBytes, B); Exit; end;
  A := VectorReg(LV, LBytes); FillChar(D, SizeOf(D), 0);
  LExt := FRegField; LCalc := Integer(LOp);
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


function TEmu.WideVectorReg(AIndex: Integer): TEmuNumeric512;
begin
  Move(FXmm[AIndex], Result[0], 16);
  Move(FUpperXmm[AIndex], Result[16], 16);
  Move(FUpperYmm[AIndex], Result[32], 32);
end;

procedure TEmu.PutWideVectorReg(AIndex, ABytes: Integer; const AValue: TEmuNumeric512);
begin
  Move(AValue[0], FXmm[AIndex], 16);
  if ABytes >= 32 then Move(AValue[16], FUpperXmm[AIndex], 16)
  else FillChar(FUpperXmm[AIndex], SizeOf(FUpperXmm[AIndex]), 0);
  if ABytes = 64 then Move(AValue[32], FUpperYmm[AIndex], 32)
  else FillChar(FUpperYmm[AIndex], SizeOf(FUpperYmm[AIndex]), 0);
end;

function TEmu.ReadWideVector(ABytes: Integer): TEmuNumeric512;
var I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  CheckLocalSpan(FEa, ABytes, epaRead);
  for I := 0 to ABytes - 1 do Result[I] := Byte(Read8(FEa + Cardinal(I)));
end;

procedure TEmu.WriteWideVector(const AValue: TEmuNumeric512; ABytes: Integer);
var I: Integer;
begin
  CheckLocalWrites(FEa, ABytes, 0, 0);
  for I := 0 to ABytes - 1 do Write8(FEa + Cardinal(I), AValue[I]);
end;

procedure TEmu.StepEvex(ALock: Boolean);
var P, Q, T, LOp, LMap, LPP, LImm: Cardinal;
    LV, LBytes, I: Integer;
    LW, LImmediate, LMove, LStore, LAligned: Boolean;
    A, B, D: TEmuNumeric512;
    X, Y, Z: TEmuPacked128;
  procedure Bad;
  begin FStop := esBadInstruction; FNote := 'unsupported EVEX encoding'; end;
begin
  if ALock or FOpSize16 or (FRep <> 0) then begin Bad; Exit; end;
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
  if ((P and $F0) <> $F0) or ((T and 8) = 0) or (LV > 7) then
  begin Bad; Exit; end;
  DecodeModRM(LBytes);
  if LMove and (LV <> 0) then begin Bad; Exit; end;
  LImm := 0;
  if LImmediate then LImm := Fetch8;
  if LAligned and not FIsReg and ((FEa and Cardinal(LBytes - 1)) <> 0) then
    DenyMemory('unaligned EVEX vector operand');
  if LStore then
  begin
    D := WideVectorReg(FRegField);
    if FIsReg then PutWideVectorReg(FRm, LBytes, D) else WriteWideVector(D, LBytes);
    Exit;
  end;
  if FIsReg then B := WideVectorReg(FRm) else B := ReadWideVector(LBytes);
  if LMove then begin PutWideVectorReg(FRegField, LBytes, B); Exit; end;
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
  PutWideVectorReg(FRegField, LBytes, D);
end;

procedure TEmu.StepFpu(AOp: Cardinal; ALock: Boolean);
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
  if ALock or FOpSize16 or (FRep <> 0) then begin Bad; Exit; end;
  if AOp = $9B then Exit;
  DecodeModRM; LExt := FRegField;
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

procedure TEmu.Step0F(ALock: Boolean);
var
  LOp, LSize, I: Cardinal;
  A, B, LVal: Cardinal;
  LSigned, LBitOff: Int64;
  LCount: Integer;
begin
  LOp := Fetch8;
  if not FOpSize16 and (FRep = 0) then
  begin
    if LOp in [$38,$3A] then begin StepSha(LOp, ALock); Exit; end;
    if StepMmx(LOp, ALock) then Exit;
  end;

  if StepPacked(LOp, ALock) then Exit;
  if FOpSize16 then LSize := 2 else LSize := 4;
  case LOp of
    $0B: begin if not DeliverException($C000001D, FStart, FStart, 0, 0, 0) then begin FStop := esBadInstruction; FNote := 'ud2'; end; end;
    $00:
      begin
        // sldt, str: a selector of 0
        DecodeModRM;
        if FRegField in [0, 1] then SetRM(2, 0)
        else begin FStop := esBadInstruction; FNote := '0F 00 /' + IntToStr(FRegField); end;
      end;
    $01:
      begin
        // sgdt, sidt (a program that looks for a virtual machine by the address of the tables), smsw: the values of an ordinary computer
        DecodeModRM;
        case FRegField of
          0, 1:
            if FIsReg then begin FStop := esBadInstruction; FNote := '0F 01 with a register'; end
            else
            begin
              WriteN(FEa, 2, $03FF);
              if FRegField = 0 then WriteN(FEa + 2, 4, $80B95000) else WriteN(FEa + 2, 4, $80B95400);
            end;
          4: SetRM(Integer(LSize), $80050033);
        else
          begin
            FStop := esBadInstruction;
            FNote := '0F 01 /' + IntToStr(FRegField);
          end;
        end;
      end;
    $1F:
      begin
        DecodeModRM;
        if FRegField <> 0 then
        begin
          FStop := esBadInstruction;
          FNote := '0F 1F: unsupported extension';
        end;
      end;
    $31: begin Inc(FTick, 1000); R[0] := FTick; R[2] := 0; end;                      // rdtsc
    $A2: begin R[0] := 1; R[3] := 0; R[1] := 0; R[2] := 0; end;                      // cpuid
    $80..$8F:
      begin
        A := Fetch32;
        if Cond(Integer(LOp and 15)) then Jump(Cardinal(FEip + A));
      end;
    $90..$9F:
      begin
        DecodeModRM;
        if Cond(Integer(LOp and 15)) then SetRM(1, 1) else SetRM(1, 0);
      end;
    $40..$4F:
      begin
        DecodeModRM;
        A := GetRM(Integer(LSize));
        if Cond(Integer(LOp and 15)) then SetReg(FRegField, Integer(LSize), A);
      end;
    $A3, $AB, $B3, $BB, $BA:
      begin
        DecodeModRM;
        I := LOp;
        if LOp = $BA then
        begin
          A := GetRM(Integer(LSize));
          B := Fetch8;
          case FRegField of
            4: I := $A3;
            5: I := $AB;
            6: I := $B3;
            7: I := $BB;
          else
            begin
              FStop := esBadInstruction;
              FNote := '0F BA /' + IntToStr(FRegField);
              Exit;
            end;
          end;
          LCount := Integer(B and (LSize * 8 - 1));
        end
        else
        begin
          B := GetReg(FRegField, Integer(LSize));
          LCount := Integer(B and (LSize * 8 - 1));
          if not FIsReg then
          begin
            // a bit string in memory: the offset can reach beyond the operand
            // (a signed bit offset: a negative one reaches below the operand; the word is the floor of the offset divided by the width)
            if LSize = 4 then
            begin
              if B >= $80000000 then LBitOff := Int64(B) - $100000000 else LBitOff := B;
              LBitOff := (LBitOff - (LBitOff and 31)) div 32;
              FEa := Cardinal((Int64(FEa) + LBitOff * 4) and $FFFFFFFF);
              LCount := Integer(B and 31);
            end
            else
            begin
              if B >= $8000 then LBitOff := Int64(B) - $10000 else LBitOff := B;
              LBitOff := (LBitOff - (LBitOff and 15)) div 16;
              FEa := Cardinal((Int64(FEa) + LBitOff * 2) and $FFFFFFFF);
              LCount := Integer(B and 15);
            end;
          end;
          A := GetRM(Integer(LSize));
        end;
        CF := ((A shr LCount) and 1) <> 0;
        case I of
          $AB: A := A or (Cardinal(1) shl LCount);
          $B3: A := A and not (Cardinal(1) shl LCount);
          $BB: A := A xor (Cardinal(1) shl LCount);
        end;
        if I <> $A3 then SetRM(Integer(LSize), A);
      end;
    $A4, $A5, $AC, $AD:
      begin
        DecodeModRM;
        if (LOp = $A4) or (LOp = $AC) then LCount := Integer(Fetch8) else LCount := Integer(R[1] and $FF);
        LCount := LCount and 31;
        // advanced-engine change: a count above the operand size is undefined in the manuals; a packer may still use it, the result is taken as for a 32 bit value
        if LCount > Integer(LSize * 8) then
        begin
          A := GetRM(Integer(LSize));
          B := GetReg(FRegField, Integer(LSize));
          if (LOp = $A4) or (LOp = $A5) then LVal := (A shl (LCount - 16)) or (B shr (32 - LCount))
          else LVal := (A shr (LCount - 16)) or (B shl (32 - LCount));
          LVal := LVal and $FFFF;
          SetSZP(LVal, 2);
          SetRM(2, LVal);
          Exit;
        end;
        A := GetRM(Integer(LSize));
        B := GetReg(FRegField, Integer(LSize));
        if LCount <> 0 then
        begin
          if (LOp = $A4) or (LOp = $A5) then
          begin
            CF := ((A shr (LSize * 8 - LCount)) and 1) <> 0;
            LVal := (A shl LCount) or (B shr (LSize * 8 - LCount));
          end
          else
          begin
            CF := ((A shr (LCount - 1)) and 1) <> 0;
            LVal := (A shr LCount) or (B shl (LSize * 8 - LCount));
          end;
          LVal := LVal and Mask(Integer(LSize));
          SetSZP(LVal, Integer(LSize));
          OF_ := ((A xor LVal) and SignBit(Integer(LSize))) <> 0;
          SetRM(Integer(LSize), LVal);
        end;
      end;
    $AF:
      begin
        DecodeModRM;
        A := GetRM(Integer(LSize));
        B := GetReg(FRegField, Integer(LSize));
        if LSize = 4 then LSigned := Int64(Integer(A)) * Int64(Integer(B)) else LSigned := Int64(SmallInt(Word(A))) * Int64(SmallInt(Word(B)));
        SetReg(FRegField, Integer(LSize), Cardinal(LSigned));
        if LSize = 4 then CF := LSigned <> Int64(Integer(Cardinal(LSigned))) else CF := LSigned <> Int64(SmallInt(Word(LSigned)));
        OF_ := CF;
      end;
    $B6, $B7, $BE, $BF:
      begin
        DecodeModRM;
        if (LOp and 1) = 0 then A := GetRM(1) else A := GetRM(2);
        if LOp >= $BE then
        begin
          if (LOp and 1) = 0 then A := Cardinal(Integer(ShortInt(Byte(A)))) else A := Cardinal(Integer(SmallInt(Word(A))));
        end;
        SetReg(FRegField, Integer(LSize), A);
      end;
    $B0, $B1:
      begin
        DecodeModRM;
        if LOp = $B0 then LCount := 1 else LCount := Integer(LSize);
        A := GetRM(LCount);
        Alu(7, GetReg(0, LCount), A, LCount);
        if ZF then SetRM(LCount, GetReg(FRegField, LCount)) else SetReg(0, LCount, A);
      end;
    $C0, $C1:
      begin
        DecodeModRM;
        if LOp = $C0 then LCount := 1 else LCount := Integer(LSize);
        A := GetRM(LCount);
        B := GetReg(FRegField, LCount);
        LVal := Alu(0, A, B, LCount);
        SetReg(FRegField, LCount, A);
        SetRM(LCount, LVal);
      end;
    $BC, $BD:
      begin
        DecodeModRM;
        A := GetRM(Integer(LSize));
        if (LOp = $BC) and (FRep = 1) then
        begin
          if ALock then begin FStop := esBadInstruction; FNote := 'LOCK with TZCNT'; Exit; end;
          I := 0; CF := A = 0;
          if CF then I := Integer(LSize) * 8
          else while ((A shr I) and 1) = 0 do Inc(I);
          ZF := I = 0; SetReg(FRegField, Integer(LSize), I); Exit;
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
            I := LSize * 8 - 1;
            while ((A shr I) and 1) = 0 do Dec(I);
          end;
          SetReg(FRegField, Integer(LSize), I);
        end;
      end;
    $C8..$CF:
      begin
        if LSize = 2 then begin SetReg(Integer(LOp - $C8), 2, 0); Exit; end;   // advanced-engine change: undefined in the manuals, the processors give 0 in the low 16 bits
        A := R[LOp - $C8];
        R[LOp - $C8] := ((A and $FF) shl 24) or ((A and $FF00) shl 8) or ((A shr 8) and $FF00) or (A shr 24);
      end;
  else
    begin
      FStop := esBadInstruction;
      FNote := Format('0F %.2X at 0x%x', [LOp, FStart]);
    end;
  end;
end;

procedure TEmu.Step;
var
  LOp: Cardinal;
  LSz: Integer;
  A, B, LVal, LTarget: Cardinal;
  LPrefix, LLock, LOldCF: Boolean;
  LSigned: Int64;
  T: UInt64;
  I: Integer;
begin
  FStart := FEip;
  FTrace[FSteps and 255] := FStart;
  FOpSize16 := False;
  FAddr16 := False;
  FRep := 0;
  FSeg := 0;
  LLock := False;
  LPrefix := True;
  LOp := 0;
  while LPrefix do
  begin
    LOp := Fetch8;
    case LOp of
      $66: FOpSize16 := True;
      $67: FAddr16 := True;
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
  if FOpSize16 then LSz := 2 else LSz := 4;
  if LLock and (LOp in [$27, $2F, $37, $3F, $D4, $D5]) then
  begin FStop := esBadInstruction; FNote := 'LOCK with decimal adjust'; Exit; end;
  if LOp in [$C4,$C5] then begin StepVex(LOp, LLock); Exit; end;
  if LOp = $62 then begin StepEvex(LLock); Exit; end;
  if LOp in [$9B,$D8..$DF] then begin StepFpu(LOp, LLock); Exit; end;
  case LOp of
    $00..$3F:
      begin
        if (LOp and 7) < 6 then
        begin
          // the eight arithmetic groups: add or adc sbb and sub xor cmp
          I := Integer(LOp shr 3);
          case LOp and 7 of
            0: begin DecodeModRM; A := GetRM(1); LVal := Alu(I, A, GetReg(FRegField, 1), 1); if I <> 7 then SetRM(1, LVal); end;
            1: begin DecodeModRM; A := GetRM(LSz); LVal := Alu(I, A, GetReg(FRegField, LSz), LSz); if I <> 7 then SetRM(LSz, LVal); end;
            2: begin DecodeModRM; B := GetRM(1); LVal := Alu(I, GetReg(FRegField, 1), B, 1); if I <> 7 then SetReg(FRegField, 1, LVal); end;
            3: begin DecodeModRM; B := GetRM(LSz); LVal := Alu(I, GetReg(FRegField, LSz), B, LSz); if I <> 7 then SetReg(FRegField, LSz, LVal); end;
            4: begin B := Fetch8; LVal := Alu(I, GetReg(0, 1), B, 1); if I <> 7 then SetReg(0, 1, LVal); end;
          else
            begin
              if LSz = 2 then B := Fetch16 else B := Fetch32;
              LVal := Alu(I, GetReg(0, LSz), B, LSz);
              if I <> 7 then SetReg(0, LSz, LVal);
            end;
          end;
        end
        else if LOp = $0F then
          Step0F(LLock)
        else if (LOp = $27) or (LOp = $2F) then
        begin
          A := GetReg(0, 1); LVal := A; LOldCF := CF;
          CF := False;
          AF := ((A and 15) > 9) or AF;
          if AF then
          begin
            if LOp = $27 then LVal := (A + 6) and $FF
            else begin LVal := (A - 6) and $FF; CF := LOldCF or (A < 6); end;
          end;
          if (A > $99) or LOldCF then
          begin
            if LOp = $27 then LVal := (LVal + $60) and $FF
            else LVal := (LVal - $60) and $FF;
            CF := True;
          end;
          SetReg(0, 1, LVal); SetSZP(LVal, 1);
        end
        else if (LOp = $37) or (LOp = $3F) then
        begin
          A := GetReg(0, 2);
          AF := ((A and 15) > 9) or AF; CF := AF;
          if AF then
          begin
            if LOp = $37 then A := A + $106 else A := A + $10000 - $106;
          end;
          SetReg(0, 2, A and $FF0F);
        end
        else
        begin
          FStop := esBadInstruction;
          FNote := Format('%.2X at 0x%x', [LOp, FStart]);
        end;
      end;
    $40..$47:
      begin
        A := Cardinal(Ord(CF));
        LVal := Alu(0, GetReg(Integer(LOp - $40), LSz), 1, LSz);
        CF := A <> 0;
        SetReg(Integer(LOp - $40), LSz, LVal);
      end;
    $48..$4F:
      begin
        A := Cardinal(Ord(CF));
        LVal := Alu(5, GetReg(Integer(LOp - $48), LSz), 1, LSz);
        CF := A <> 0;
        SetReg(Integer(LOp - $48), LSz, LVal);
      end;
    $50..$57: Push(R[LOp - $50]);
    $58..$5F: begin A := Pop; SetReg(Integer(LOp - $58), LSz, A); end;
    $60: begin A := R[4]; for I := 0 to 7 do if I = 4 then Push(A) else Push(R[I]); end;
    $61: begin for I := 7 downto 0 do begin A := Pop; if I <> 4 then R[I] := A; end; end;
    $68: begin A := Fetch32; Push(A); end;
    $6A: begin A := Cardinal(Integer(ShortInt(Byte(Fetch8)))); Push(A); end;
    $69, $6B:
      begin
        DecodeModRM;
        A := GetRM(LSz);
        if LOp = $6B then B := Cardinal(Integer(ShortInt(Byte(Fetch8)))) else if LSz = 2 then B := Fetch16 else B := Fetch32;
        if LSz = 4 then LSigned := Int64(Integer(A)) * Int64(Integer(B)) else LSigned := Int64(SmallInt(Word(A))) * Int64(SmallInt(Word(B)));
        SetReg(FRegField, LSz, Cardinal(LSigned));
        if LSz = 4 then CF := LSigned <> Int64(Integer(Cardinal(LSigned))) else CF := LSigned <> Int64(SmallInt(Word(LSigned)));
        OF_ := CF;
      end;
    $70..$7F:
      begin
        A := Cardinal(Integer(ShortInt(Byte(Fetch8))));
        if Cond(Integer(LOp and 15)) then Jump(Cardinal(FEip + A));
      end;
    $80, $81, $83:
      begin
        DecodeModRM;
        if LOp = $80 then LSz := 1;
        A := GetRM(LSz);
        if LOp = $81 then
        begin
          if LSz = 2 then B := Fetch16 else B := Fetch32;
        end
        else if LOp = $83 then B := Cardinal(Integer(ShortInt(Byte(Fetch8))))
        else B := Fetch8;
        LVal := Alu(FRegField, A, B, LSz);
        if FRegField <> 7 then SetRM(LSz, LVal);
      end;
    $84, $85:
      begin
        DecodeModRM;
        if LOp = $84 then LSz := 1;
        Alu(4, GetRM(LSz), GetReg(FRegField, LSz), LSz);
      end;
    $86, $87:
      begin
        DecodeModRM;
        if LOp = $86 then LSz := 1;
        A := GetRM(LSz);
        B := GetReg(FRegField, LSz);
        SetRM(LSz, B);
        SetReg(FRegField, LSz, A);
      end;
    $88, $89:
      begin
        DecodeModRM;
        if LOp = $88 then LSz := 1;
        SetRM(LSz, GetReg(FRegField, LSz));
      end;
    $8A, $8B:
      begin
        DecodeModRM;
        if LOp = $8A then LSz := 1;
        SetReg(FRegField, LSz, GetRM(LSz));
      end;
    $8D:
      begin
        FSeg := 0;
        DecodeModRM;
        if FIsReg then begin FStop := esBadInstruction; FNote := 'LEA requires a memory operand'; Exit; end;
        SetReg(FRegField, LSz, FEa);
      end;
    $8F:
      begin
        LTarget := R[4];
        A := Pop;
        DecodeModRM;
        try
          SetRM(4, A);
        except
          R[4] := LTarget;      // a pop whose write faults leaves the stack pointer as it was
          raise;
        end;
      end;      // the address is calculated with the stack pointer AFTER the pop (pop dword [esp+8])
    $90: ;
    $91..$97:
      begin
        A := GetReg(0, LSz);
        SetReg(0, LSz, GetReg(Integer(LOp - $90), LSz));
        SetReg(Integer(LOp - $90), LSz, A);
      end;
    $98: if LSz = 4 then R[0] := Cardinal(Integer(SmallInt(Word(R[0])))) else SetReg(0, 2, Cardinal(Integer(ShortInt(Byte(R[0])))));
    $99:
      if LSz = 4 then
      begin
        if (R[0] and $80000000) <> 0 then R[2] := $FFFFFFFF else R[2] := 0;
      end
      else
      begin
        if (R[0] and $8000) <> 0 then SetReg(2, 2, $FFFF) else SetReg(2, 2, 0);
      end;
    $9C:
      if FOpSize16 then
      begin
        // pushf with the prefix 66 pushes the low 16 bits of the flags and moves the stack pointer by 2
        R[4] := Cardinal(R[4] - 2);
        WriteN(R[4], 2, FlagsValue and $FFFF);
      end
      else
        Push(FlagsValue);
    $9D:
      if FOpSize16 then
      begin
        LTarget := Read16(R[4]);
        R[4] := Cardinal(R[4] + 2);
        SetFlagsValue((FlagsValue and $FFFF0000) or LTarget);
      end
      else
        SetFlagsValue(Pop);
    $9E: begin A := (R[0] shr 8) and $FF; CF := (A and 1) <> 0; PF := (A and 4) <> 0; AF := (A and $10) <> 0; ZF := (A and $40) <> 0; SF := (A and $80) <> 0; end;
    $9F: SetReg(4, 1, FlagsValue and $FF);
    $A0, $A1, $A2, $A3:
      begin
        A := Fetch32;
        if FSeg = 1 then A := Cardinal((Int64(A) + TebBase) and $FFFFFFFF);
        if (LOp and 1) = 0 then LSz := 1;
        if LOp < $A2 then SetReg(0, LSz, ReadN(A, LSz)) else WriteN(A, LSz, GetReg(0, LSz));
      end;
    $A4, $A5, $A6, $A7, $AA, $AB, $AC, $AD, $AE, $AF: StringOp(LOp);
    $A8: begin B := Fetch8; Alu(4, GetReg(0, 1), B, 1); end;
    $A9: begin if LSz = 2 then B := Fetch16 else B := Fetch32; Alu(4, GetReg(0, LSz), B, LSz); end;
    $B0..$B7: begin B := Fetch8; SetReg(Integer(LOp - $B0), 1, B); end;
    $B8..$BF: begin if LSz = 2 then B := Fetch16 else B := Fetch32; SetReg(Integer(LOp - $B8), LSz, B); end;
    $C0, $C1, $D0, $D1, $D2, $D3:
      begin
        DecodeModRM;
        if (LOp and 1) = 0 then LSz := 1;
        A := GetRM(LSz);
        if LOp < $D0 then I := Integer(Fetch8) else if LOp < $D2 then I := 1 else I := Integer(R[1] and $FF);
        LVal := ShiftOp(FRegField, A, I, LSz);
        SetRM(LSz, LVal);
      end;
    $C2: begin A := Fetch16; LTarget := Pop; R[4] := Cardinal(R[4] + A); Jump(LTarget); end;
    $C3: begin LTarget := Pop; Jump(LTarget); end;
    $C6, $C7:
      begin
        DecodeModRM;
        if FRegField <> 0 then
        begin
          if not DeliverException($C000001D, FStart, FStart, 0, 0, 0) then begin FStop := esBadInstruction; FNote := 'unsupported MOV immediate extension'; end;
          Exit;
        end;
        if LOp = $C6 then
        begin
          LSz := 1;
          B := Fetch8;
        end
        else if LSz = 2 then B := Fetch16
        else B := Fetch32;
        SetRM(LSz, B);
      end;
    $C9: begin R[4] := R[5]; R[5] := Pop; end;
    $C8:
      begin
        // enter size, level: a frame of the stack; the level copies the frames of the outer procedures
        A := Fetch16;
        LVal := Fetch8 and 31;
        Push(R[5]);
        B := R[4];
        if LVal > 0 then
        begin
          for I := 1 to Integer(LVal) - 1 do
          begin
            R[5] := R[5] - 4;
            Push(Read32(R[5]));
          end;
          Push(B);
        end;
        R[5] := B;
        R[4] := R[4] - A;
      end;
    $CA, $CB:
      begin
        // far return: the address and the selector come from the stack (the selector is not used)
        if LOp = $CA then A := Fetch16 else A := 0;
        LTarget := Pop;
        Pop;
        R[4] := R[4] + A;
        Jump(LTarget);
      end;
    $CC, $CD:
      begin
        if LOp = $CD then B := Fetch8 else B := 3;
        if ((B = 3) or (B = $2D)) and DeliverException($80000003, FStart, FEip, 0, 0, 0) then
          // the handler of a breakpoint was called
        else
        begin
          FStop := esBadInstruction;
          FNote := 'int at 0x' + IntToHex(FStart, 8);
        end;
      end;
    $D4, $D5:
      begin
        B := Fetch8;
        A := GetReg(0, 1);
        if LOp = $D4 then
        begin
          if B = 0 then begin FStop := esBadInstruction; FNote := 'aam zero base'; Exit; end;
          LVal := (A mod B) or ((A div B) shl 8);
        end
        else LVal := (A + GetReg(4, 1) * B) and $FF;
        SetReg(0, 2, LVal); SetSZP(LVal, 1);
      end;
    $D6: if CF then SetReg(0, 1, $FF) else SetReg(0, 1, 0);                      // salc (undocumented, used by kkrunchy)
    $D7: SetReg(0, 1, Read8(R[3] + (R[0] and $FF)));
    $E0, $E1, $E2, $E3:
      begin
        A := Cardinal(Integer(ShortInt(Byte(Fetch8))));
        if LOp = $E3 then
        begin
          if R[1] = 0 then Jump(Cardinal(FEip + A));
        end
        else
        begin
          R[1] := Cardinal(R[1] - 1);
          if (R[1] <> 0) and ((LOp = $E2) or ((LOp = $E1) and ZF) or ((LOp = $E0) and not ZF)) then Jump(Cardinal(FEip + A));
        end;
      end;
    $E8: begin A := Fetch32; Push(FEip); FInCall := True; Jump(Cardinal(FEip + A)); end;
    $E9: begin A := Fetch32; Jump(Cardinal(FEip + A)); end;
    $EB: begin A := Cardinal(Integer(ShortInt(Byte(Fetch8)))); Jump(Cardinal(FEip + A)); end;
    $F4: begin FStop := esBadInstruction; FNote := 'hlt'; end;
    $F5: CF := not CF;
    $F6, $F7:
      begin
        DecodeModRM;
        if LOp = $F6 then LSz := 1;
        case FRegField of
          0, 1:
            begin
              A := GetRM(LSz);
              if LSz = 1 then B := Fetch8 else if LSz = 2 then B := Fetch16 else B := Fetch32;
              Alu(4, A, B, LSz);
            end;
          2: SetRM(LSz, not GetRM(LSz));
          3: begin A := GetRM(LSz); LVal := Alu(5, 0, A, LSz); CF := (A and Mask(LSz)) <> 0; SetRM(LSz, LVal); end;
          4, 5:
            begin
              A := GetRM(LSz);
              if LSz = 1 then
              begin
                if FRegField = 4 then T := UInt64(GetReg(0, 1)) * UInt64(A and $FF) else T := UInt64(Int64(ShortInt(Byte(GetReg(0, 1)))) * Int64(ShortInt(Byte(A))));
                SetReg(0, 2, Cardinal(T));
                if FRegField = 4 then CF := (T and $FF00) <> 0 else CF := Int64(SmallInt(Word(T))) <> Int64(ShortInt(Byte(T)));
              end
              else if LSz = 2 then
              begin
                if FRegField = 4 then T := UInt64(GetReg(0, 2)) * UInt64(A and $FFFF) else T := UInt64(Int64(SmallInt(Word(GetReg(0, 2)))) * Int64(SmallInt(Word(A))));
                SetReg(0, 2, Cardinal(T));
                SetReg(2, 2, Cardinal(T shr 16));
                if FRegField = 4 then CF := ((T shr 16) and $FFFF) <> 0 else CF := Int64(Integer(Cardinal(T))) <> Int64(SmallInt(Word(T)));
              end
              else
              begin
                if FRegField = 4 then T := UInt64(R[0]) * UInt64(A) else T := UInt64(Int64(Integer(R[0])) * Int64(Integer(A)));
                R[0] := Cardinal(T);
                R[2] := Cardinal(T shr 32);
                if FRegField = 4 then CF := (T shr 32) <> 0 else CF := Int64(T) <> Int64(Integer(Cardinal(T)));
              end;
              OF_ := CF;
            end;
          6, 7:
            begin
              A := GetRM(LSz);
              if A = 0 then
              begin
                if not DeliverException($C0000094, FStart, FStart, 0, 0, 0) then
                begin
                  FStop := esBadInstruction;
                  FNote := 'division by zero';
                end;
                Exit;
              end;
              if LSz = 4 then
              begin
                if FRegField = 6 then
                begin
                  T := (UInt64(R[2]) shl 32) or R[0];
                  R[0] := Cardinal(T div A);
                  R[2] := Cardinal(T mod A);
                end
                else
                begin
                  LSigned := Int64((UInt64(R[2]) shl 32) or R[0]);
                  R[0] := Cardinal(LSigned div Int64(Integer(A)));
                  R[2] := Cardinal(LSigned mod Int64(Integer(A)));
                end;
              end
              else if LSz = 2 then
              begin
                T := (UInt64(GetReg(2, 2)) shl 16) or GetReg(0, 2);
                if FRegField = 6 then
                begin
                  SetReg(0, 2, Cardinal(T div (A and $FFFF)));
                  SetReg(2, 2, Cardinal(T mod (A and $FFFF)));
                end
                else
                begin
                  LSigned := Int64(Integer(T));
                  SetReg(0, 2, Cardinal(LSigned div Int64(SmallInt(Word(A)))));
                  SetReg(2, 2, Cardinal(LSigned mod Int64(SmallInt(Word(A)))));
                end;
              end
              else
              begin
                T := GetReg(0, 2);
                if FRegField = 6 then
                begin
                  SetReg(0, 1, Cardinal(T div (A and $FF)));
                  SetReg(4, 1, Cardinal(T mod (A and $FF)));
                end
                else
                begin
                  LSigned := Int64(SmallInt(Word(T)));
                  SetReg(0, 1, Cardinal(LSigned div Int64(ShortInt(Byte(A)))));
                  SetReg(4, 1, Cardinal(LSigned mod Int64(ShortInt(Byte(A)))));
                end;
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
        DecodeModRM;
        if LOp = $FE then LSz := 1;
        case FRegField of
          0: begin A := Cardinal(Ord(CF)); LVal := Alu(0, GetRM(LSz), 1, LSz); CF := A <> 0; SetRM(LSz, LVal); end;
          1: begin A := Cardinal(Ord(CF)); LVal := Alu(5, GetRM(LSz), 1, LSz); CF := A <> 0; SetRM(LSz, LVal); end;
          2: begin LTarget := GetRM(4); Push(FEip); FInCall := True; Jump(LTarget); end;
          4: begin LTarget := GetRM(4); Jump(LTarget); end;
          6: begin A := GetRM(4); Push(A); end;
        else
          begin
            FStop := esBadInstruction;
            FNote := Format('FF /%d at 0x%x', [FRegField, FStart]);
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

procedure TEmu.Run(AMaxSteps: Int64; AMaxMilliseconds: Cardinal);
var
  LStart: UInt64;
  LAgain, LDelivered: Boolean;
begin
  LStart := GetTickCount64;
  FMaxSteps := AMaxSteps;
  FDeadline := LStart + AMaxMilliseconds;
  FStop := esNone;
  FSteps := 0;
  repeat
    LAgain := False;
    try
      while FStop = esNone do
      begin
        if FSteps >= FMaxSteps then begin FStop := esMaxSteps; Break; end;
        if (AMaxMilliseconds = 0) or (((FSteps and $3FF) = 0) and (GetTickCount64 >= FDeadline)) then
        begin FStop := esTimeLimit; Break; end;
        if FEip = ReturnStub then
        begin
          FStop := esExit;
          FNote := 'the entry point returned without a jump into the unpacked program';
          Break;
        end;
        if FEip = SehReturn then
        begin
          ReturnFromHandler;
          Inc(FSteps);
          Continue;
        end;
        if (FEip >= FakeApiBase) and (FEip < FakeApiLimit) then
        begin
          if not HandleApi(FEip) then
          begin
            FStop := esBadMemory;
            FNote := 'jump to 0x' + IntToHex(FEip, 8);
          end;
          Inc(FSteps);
          Continue;
        end;
        Step;
        if FSteps < FMaxSteps then Inc(FSteps);
        if FStop <> esNone then Break;
        if FTrapDelay > 0 then
        begin
          Dec(FTrapDelay);
          if (FTrapDelay = 0) and (FStop = esNone) and (FEip <> SehReturn) then
            try
              DeliverException($80000004, FEip, FEip, 0, 0, 0);
            except
              on EEmuFault do ;
            end;
        end;
        try
          LoopWatch;
        except
          on EEmuFault do FLoopHits := 0;
        end;
        if FSteps >= AMaxSteps then FStop := esMaxSteps
        else if ((FSteps and $FFFF) = 0) and (GetTickCount64 - LStart > AMaxMilliseconds) then FStop := esTimeLimit;
      end;
    except
      on E: EEmuFault do
      begin
        // a memory fault of the program is an exception of the program (the handler that it made may continue); a limit of the run is not
        LDelivered := False;
        if E is EEmuHard then
        begin
          if FStop = esNone then FStop := esResourceLimit;
          FNote := E.Message;
          Break;
        end;
        Inc(FSteps);
        if FSteps < FMaxSteps then
        try
          LDelivered := DeliverException($C0000005, FStart, FStart, 2, Cardinal(Ord(FFaultWrite)), FFaultAddr);
        except
          on E: EEmuHard do begin if FStop = esNone then FStop := esResourceLimit; FNote := E.Message; end;
          on EEmuFault do LDelivered := False;
        end;
        if FStop in [esResourceLimit, esTimeLimit, esMemoryProtection] then Break;
        if FSteps >= FMaxSteps then begin FStop := esMaxSteps; Break; end;
        if LDelivered then
          LAgain := True
        else
        begin
          FStop := esBadMemory;
          FNote := E.Message + ' at 0x' + IntToHex(FStart, 8);
        end;
      end;
    end;
  until not LAgain;
  // The run ended with a fault or an instruction that is not supported, in code that the loader wrote, a good while after the loader entered the unpacked code with the stack of the
  // loader not balanced: the unpacked program was running (and stumbled over its environment), so the memory is the unpacked program. A loader that ends within a few hundred steps
  // after its jump (an anti-debug check, a second stage) is not accepted.
  if (FStop in [esBadMemory, esBadInstruction]) and (FEarlyTarget <> 0) and (FSteps - FEarlySteps >= 3000) and (Length(FWrittenBytes[PageOf(FStart)]) <> 0) and
    (FWrittenBytes[PageOf(FStart)][FStart and (PageSize - 1)] <> 0) then
  begin
    FNote := FNote + ' (the unpacked program was running: ' + IntToStr(FSteps - FEarlySteps) + ' steps after the jump)';
    FStop := esTailJump;
    FTailTarget := FEarlyTarget;
  end;
  // The run ended inside the second stage of the loader (an unknown call, a limit): the code that it entered is the best answer, as before the stage was followed
  if (FStop <> esTailJump) and (FStageTarget <> 0) then
  begin
    FNote := FNote + ' (the run ended inside the last stage of the loader; the start of the program is the entry of that stage)';
    FStop := esTailJump;
    FTailTarget := FStageTarget;
  end;
end;

procedure TEmu.Collect(var AResult: TEmuResult);
var
  I, J, K, LCount: Integer;
  LValue, LPage: Cardinal;
  LImports: TArray<TEmuImport>;
  LWritten: TArray<Cardinal>;
begin
  AResult.Stop := FStop;
  AResult.ApiLog := FApiLog;
  AResult.ApiLogDropped := FApiLogDropped;
  if FNote <> '' then AResult.Note := EmuAuditSafe(FNote);
  if (FStop <> esTailJump) and (FEarlyTarget <> 0) then
  begin
    // the run ended (an unknown call, a limit) after a jump into written code with the stack not balanced: that code is the best answer, but it is not sure
    AResult.OepRVA := FEarlyTarget - FImageBase;
    if AResult.Note <> '' then AResult.Note := AResult.Note + '; ';
    AResult.Note := AResult.Note + 'the unpacked code was entered at 0x' + IntToHex(AResult.OepRVA, 1) + ' with the stack of the loader not balanced (a second stage of the packer?)';
  end;
  AResult.Steps := FSteps;
  if FLoopSkips > 0 then
  begin
    if AResult.Note <> '' then AResult.Note := AResult.Note + '; ';
    AResult.Note := AResult.Note + IntToStr(FLoopSkips) + ' delay loop(s) shortened (about ' + IntToStr(FLoopSkipped) + ' steps left out)';
  end;
  AResult.ImageBase := FImageBase;
  AResult.ImageBase64 := FImageBase;
  AResult.Rax := R[0];
  SetLength(AResult.Regs, 9);
  for I := 0 to 7 do AResult.Regs[I] := R[I];
  AResult.Regs[8] := FEip;
  if FStop = esTailJump then AResult.OepRVA := FTailTarget - FImageBase;
  SetLength(AResult.Image, FSizeOfImage);
  SetLength(LWritten, FSizeOfImage shr PageBits);
  LCount := 0;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    LPage := (FImageBase shr PageBits) + Cardinal(I);
    if Length(FPages[LPage]) <> 0 then
      Move(FPages[LPage][0], AResult.Image[I * PageSize], PageSize);
    if FWritten[LPage] then
    begin
      LWritten[LCount] := Cardinal(I) * PageSize;
      Inc(LCount);
    end;
  end;
  SetLength(LWritten, LCount);
  AResult.Written := LWritten;
  SetLength(AResult.Trace, 256);
  for I := 0 to 255 do
    AResult.Trace[I] := FTrace[(FSteps + I) and 255];
  // the imports: every aligned word of the image that holds a made-up address of a function
  LCount := 0;
  LImports := nil;
  if Length(FApis) <> 0 then
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    LPage := (FImageBase shr PageBits) + Cardinal(I);
    if Length(FPages[LPage]) = 0 then Continue;
    for J := 0 to (PageSize div 4) - 1 do
    begin
      LValue := LE32(FPages[LPage], J * 4);
      if (LValue >= FakeApiBase) and (LValue < FakeApiBase + Cardinal(Length(FApis)) * 16) and ((LValue and 15) = 0) then
      begin
        K := Integer((LValue - FakeApiBase) div 16);
        if LCount >= 65536 then begin AResult.ImportsTruncated := True; Break; end;
        if LCount = Length(LImports) then SetLength(LImports, LCount * 2 + 64);
        LImports[LCount].Module := FApis[K].Module;
        LImports[LCount].Name := FApis[K].Name;
        LImports[LCount].Ordinal := FApis[K].Ordinal;
        LImports[LCount].SlotRVA := Cardinal(I) * PageSize + Cardinal(J) * 4;
        Inc(LCount);
      end;
    end;
    if AResult.ImportsTruncated then Break;
  end;
  SetLength(LImports, LCount);
  AResult.Imports := LImports;
end;

function EmuDefaultLimits: TEmuLimits;
begin
  Result.MaxSteps := 250000000;
  Result.MaxMilliseconds := 20000;
  Result.MaxImageBytes := 64 * 1024 * 1024;
  Result.MaxMemoryBytes := 768 * 1024 * 1024;
end;

function EmuUnpack(const AFile: TBytes; AMaxSteps: Int64; AMaxMilliseconds: Cardinal; out AResult: TEmuResult): Boolean;
var
  LLimits: TEmuLimits;
begin
  LLimits := EmuDefaultLimits;
  LLimits.MaxSteps := AMaxSteps;
  LLimits.MaxMilliseconds := AMaxMilliseconds;
  Result := EmuUnpack(AFile, LLimits, AResult);
end;

procedure TEmu.SetLimits(const ALimits: TEmuLimits);
begin
  FLimits := ALimits;
end;

function EmuUnpack(const AFile: TBytes; const ALimits: TEmuLimits; out AResult: TEmuResult): Boolean;
var
  LEmu: TEmu;
begin
  AResult := Default(TEmuResult);
  AResult.Diagnostics.Version := EmuDiagnosticsVersion;
  AResult.Diagnostics.Mode := eamUnpack32;
  AResult.Diagnostics.LastPhase := eapValidation;
  if not EmuValidateImage(AFile, False, ALimits, AResult.Stop, AResult.Note) then Exit(False);
  AResult.Diagnostics.LastPhase := eapLoad;
  LEmu := nil;
  try
    try
      LEmu := TEmu.Create;
      LEmu.FDiagnostics := AResult.Diagnostics;
      LEmu.SetLimits(ALimits);
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esInvalidImage;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 32 bit PE image';
        Exit(False);
      end;
    except
      on E: EEmuHard do
      begin
        AResult.Stop := LEmu.FStop;
        if AResult.Stop = esNone then AResult.Stop := esInvalidImage;
        AResult.Note := EmuAuditSafe('load: ' + E.Message);
        Exit(False);
      end;
      on E: EEmuFault do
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
