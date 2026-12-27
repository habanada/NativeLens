// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Emu.X86;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}   // range checks stay ON in the product (an index outside an array stops the run with an exception, EmuUnpackImage turns it into "not unpacked"); overflow checks are off on purpose: the arithmetic of the processor wraps around

// An interpreter for 32 bit x86 code, to unpack packed programs WITHOUT running them on the processor.
//
// What it is: the bytes of the packed file are mapped as a PE image into a memory of its own (pages made here, nothing of the real process), and the instructions of the packer's
// loader are carried out one by one by this unit (registers, flags and memory are Pascal variables). What the packed file does ends in a jump into the code that it has just written
// (the "tail jump", the original entry point); the memory at that moment is the unpacked program.
// What it is not: nothing of the file runs on the processor. Calls into Windows (kernel32 and others) are not made: the few that a loader needs (VirtualAlloc, VirtualProtect,
// LoadLibrary, GetProcAddress, GetModuleHandle, ExitProcess ...) are answered by this unit with made-up values and the others stop the run. No file, no registry, no network, no
// other process is touched. The run ends after a number of steps and a time limit; every fault (unknown instruction, memory that is not there) ends it with a note.
//
// The imports: the import directory of the packed file is filled with addresses in a made-up range (one per function); when the loader fills the table of the original program with
// the results of GetProcAddress the table holds these addresses, and after the run they are turned into the list of imports of the unpacked program (module, function, address of the slot).

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils, Winapi.Windows{$ENDIF};   // Winapi.Windows: GetTickCount64 (FPC has it in SysUtils)

type
  TEmuStop = (esNone, esTailJump, esMaxSteps, esTimeLimit, esBadInstruction, esBadMemory, esUnknownApi, esExit, esDone,
    // the values below are made by the advanced engine (NativeLens.EmuAdv.*) and carried over by NativeLens.Delphi.EmuAdvanced; the basic engine never sets them
    esPolicyDenied, esResourceLimit, esInvalidImage, esInternalError, esMemoryProtection);

  TEmuImport = record
    Module, Name: string;
    Ordinal: Integer;
    SlotRVA: Cardinal;
  end;

  TEmuRegion = record
    Base: UInt64;
    Data: TBytes;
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
    ApiCalls: TArray<string>;    // routine runs (64 bit): the calls into Windows that were answered with 1, 'module!name x count'
    Rax: UInt64;                 // routine runs (64 bit): the value the routine returned
    Regs: TArray<UInt64>;        // routine runs (64 bit): rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15 and rip at the end
    ReadLog: TArray<string>;     // routine runs (64 bit): the first 600 reads of the made-up module list (offset from its start, size, value, instruction address)
    Captures: TArray<TBytes>;    // capture runs (64 bit): programs (PE files) that the run built in memory, as they were before the run wiped or ended them
    CaptureNotes: TArray<string>; // one text for each capture: where it lay, which layout, how big
    ApiLog: TArray<string>;      // routine runs (64 bit): the first 400 calls into Windows in order, 'module!name from 0xADDRESS'
    // set by NativeLens.Delphi.EmuAdvanced / the worker (the basic engine leaves them empty): which engine made the result and what its audit log said
    Engine: string;              // 'basic' or 'advanced' ('' when not known)
    AuditLog: TArray<string>;    // advanced engine: the bounded chronological audit events of the run (what happened, in which phase, why it stopped)
    AuditDropped: UInt64;        // events that were not kept
    ImportsTruncated: Boolean;   // advanced engine: the import table was read only in part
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
    FWritten: array of Boolean;
    FWrittenBytes: array of TBytes;   // per page, made at the first write: which bytes the run wrote
    FOwn: array of Boolean;           // page of the image (the packer's own sections and the space the unpacked program is written to)
    R: array[0..7] of Cardinal;
    FEip: Cardinal;
    CF, PF, AF, ZF, SF, OF_, DF: Boolean;
    FImageBase, FSizeOfImage: Cardinal;
    FSelf: TBytes;                    // the file that is analysed: the program can read it through the made-up handle SelfHandle (read only)
    FSelfPos: Int64;
    FSelfOpen: Boolean;
    FTlsBase, FTlsNext: Cardinal;     // slots of TlsAlloc (one page of the made-up machine)
    FStop: TEmuStop;
    FNote: string;
    FSteps: Int64;
    // delay loops (a count of millions of steps that only waits): watched in LoopWatch, shortened in LoopSkip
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
    FTrace: array[0..255] of Cardinal;
    FFaultAddr: Cardinal;
    FFaultWrite: Boolean;
    FExcCount: Integer;
    FSehCtx: array of Cardinal;       // contexts of the exceptions that are being handled
    FSehHead: array of Cardinal;
    FEarlyTarget: Cardinal;
    FEarlySteps: Int64;           // the first jump into written code with an unbalanced stack (a second stage of the packer), used when no balanced one comes
    FStageLo, FStageHi: Cardinal;  // the second stage of the loader that the run entered (code that ends in popad, popf, jmp): the jumps inside it are not the start of the program
    FInCall: Boolean;             // the jump that follows is the call of a routine: the target is not the start of the program
    FStageTarget: Cardinal;       // where the second stage was entered: the answer when the run ends inside it
    FApis: array of TEmuApi;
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
    procedure Fault(const AText: string);
    procedure FaultHard(const AText: string);
    function DeliverException(ACode, AAddress, AContextEip: Cardinal; AParams: Integer; AInfo0, AInfo1: Cardinal): Boolean;
    procedure ReturnFromHandler;
    function PageOf(AAddr: Cardinal): Integer; inline;
    procedure MapPages(AAddr, ASize: Cardinal; AOwn: Boolean);
    function Mapped(AAddr: Cardinal): Boolean;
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
    procedure DecodeModRM;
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
    procedure Step0F;
    function HandleApi(AAddr: Cardinal): Boolean;
    function ModuleHandle(const AName: string): Cardinal;
    procedure LoopWatch;
    procedure LoopSkip;
    procedure MapModuleImage(AIndex: Integer);
    function ReadCString(AAddr: Cardinal): string;
    function NewApi(const AModule, AName: string; AOrdinal: Integer): Cardinal;
    procedure SetupImports;
    function AllocHeap(ASize: Cardinal): Cardinal;
  public
    constructor Create;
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
    'RtlAllocateAndInitializeSid,RtlDosPathNameToNtPathName_U,RtlFillMemory,memcpy,memset,memmove,strlen,wcslen,strcmp,_stricmp,_wcsicmp,toupper,tolower';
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

function LE32(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function LE16(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

{ TEmu }

constructor TEmu.Create;
begin
  inherited Create;
  FLimits := EmuDefaultLimits;
  SetLength(FPages, PageCount);
  SetLength(FWritten, PageCount);
  SetLength(FWrittenBytes, PageCount);
  SetLength(FOwn, PageCount);
  FHeapNext := HeapBase;
end;

procedure TEmu.Fault(const AText: string);
begin
  raise EEmuFault.Create(AText);
end;

procedure TEmu.FaultHard(const AText: string);
begin
  raise EEmuHard.Create(AText);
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
  LFirst := PageOf(AAddr);
  LLast := PageOf(AAddr + ASize - 1);
  for I := LFirst to LLast do
  begin
    if Length(FPages[I]) = 0 then
    begin
      if UInt64(FMappedBytes) + PageSize > FLimits.MaxMemoryBytes then FaultHard('the memory limit of the run was reached (' + IntToStr(FLimits.MaxMemoryBytes div (1024 * 1024)) + ' MB)');
      Inc(FMappedBytes, PageSize);
      SetLength(FPages[I], PageSize);
      FillChar(FPages[I][0], PageSize, 0);
    end;
    if AOwn then FOwn[I] := True;
  end;
end;

function TEmu.Mapped(AAddr: Cardinal): Boolean;
begin
  Result := Length(FPages[PageOf(AAddr)]) <> 0;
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
  Result := FPages[P][AAddr and (PageSize - 1)];
end;

function TEmu.Read16(AAddr: Cardinal): Cardinal;
begin
  Result := Read8(AAddr) or (Read8(AAddr + 1) shl 8);
end;

function TEmu.Read32(AAddr: Cardinal): Cardinal;
var
  P: Integer;
  O: Cardinal;
begin
  P := PageOf(AAddr);
  O := AAddr and (PageSize - 1);
  if (O <= PageSize - 4) and (Length(FPages[P]) <> 0) then
    Result := Cardinal(FPages[P][O]) or (Cardinal(FPages[P][O + 1]) shl 8) or (Cardinal(FPages[P][O + 2]) shl 16) or (Cardinal(FPages[P][O + 3]) shl 24)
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
  P := PageOf(AAddr);
  if Length(FPages[P]) = 0 then
  begin
    FFaultAddr := AAddr;
    FFaultWrite := True;
    Fault(Format('write at 0x%x', [AAddr]));
  end;
  FPages[P][AAddr and (PageSize - 1)] := Byte(AValue);
  FWritten[P] := True;
  if Length(FWrittenBytes[P]) = 0 then
  begin
    SetLength(FWrittenBytes[P], PageSize);
    FillChar(FWrittenBytes[P][0], PageSize, 0);
  end;
  FWrittenBytes[P][AAddr and (PageSize - 1)] := 1;
  // (the stack is not counted: push and pop in a delay loop write only the cells that they read again)
  if (AAddr < StackTop - StackSize) or (AAddr >= StackTop + $1000) then Inc(FWriteCount);
end;

procedure TEmu.WriteN(AAddr: Cardinal; ASize: Integer; AValue: Cardinal);
var
  I: Integer;
begin
  for I := 0 to ASize - 1 do
    Write8(AAddr + Cardinal(I), AValue shr (8 * I));
end;

function TEmu.Fetch8: Cardinal;
begin
  Result := Read8(FEip);
  Inc(FEip);
end;

function TEmu.Fetch16: Cardinal;
begin
  Result := Read16(FEip);
  Inc(FEip, 2);
end;

function TEmu.Fetch32: Cardinal;
begin
  Result := Read32(FEip);
  Inc(FEip, 4);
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

procedure TEmu.DecodeModRM;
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
      LEa := (LEa + Cardinal(Integer(ShortInt(Byte(Fetch8))))) and $FFFF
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
    LEa := Cardinal(LEa + Cardinal(Integer(ShortInt(Byte(Fetch8)))))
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
  else if FOwn[P] and FWritten[P] and (Length(FWrittenBytes[P]) <> 0) and (FWrittenBytes[P][ATarget and (PageSize - 1)] <> 0) and (ATarget >= FImageBase) and (ATarget < FImageBase + FSizeOfImage) and (FStop = esNone) and not LCall then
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

function TEmu.ReadCString(AAddr: Cardinal): string;
var
  I: Integer;
  C: Cardinal;
begin
  Result := '';
  for I := 0 to 255 do
  begin
    if not Mapped(AAddr + Cardinal(I)) then Break;
    C := Read8(AAddr + Cardinal(I));
    if C = 0 then Break;
    Result := Result + Char(C);
  end;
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
  LName := LowerCase(AName);
  for I := 0 to High(FModules) do
    if FModules[I] = LName then Exit($10000000 + Cardinal(I) * $10000);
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
  I, J, N, LP, LQ: Integer;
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
  LModule := FModules[AIndex];
  // not over the image of the program itself or anything that is there already
  if (UInt64(LBase) + Size > FImageBase) and (LBase < UInt64(FImageBase) + FSizeOfImage) then Exit;
  for I := PageOf(LBase) to PageOf(LBase + Size - 1) do
    if Length(FPages[I]) <> 0 then Exit;
  if LModule = '<reserved>' then
  begin
    MapPages(LBase, PageSize, False);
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
    // a module without a list of names: the first ordinals only (a loader that walks the export table resolves an import by ordinal from here)
    for I := 0 to 255 do
      Put32(LFuncsAt + Cardinal(I) * 4, NewApi(LModule, '', I + 1) - LBase);
    Put32(ExpAt + 20, 256);
  end;
  // a module without names needs only the page of the headers (a program that asks for many modules must not use up the memory budget)
  LMapSize := Size;
  if N = 0 then LMapSize := PageSize;
  MapPages(LBase, LMapSize, False);
  for I := 0 to LMapSize div PageSize - 1 do
    Move(LImage[I * PageSize], FPages[PageOf(LBase) + I][0], PageSize);
end;

function TEmu.NewApi(const AModule, AName: string; AOrdinal: Integer): Cardinal;
var
  I: Integer;
begin
  for I := 0 to High(FApis) do
    if (FApis[I].Module = AModule) and (FApis[I].Name = AName) and (FApis[I].Ordinal = AOrdinal) then
      Exit(FakeApiBase + Cardinal(I) * 16);
  if Length(FApis) >= (FakeApiLimit - FakeApiBase) div 16 then
    FaultHard('too many functions');
  SetLength(FApis, Length(FApis) + 1);
  FApis[High(FApis)].Module := AModule;
  FApis[High(FApis)].Name := AName;
  FApis[High(FApis)].Ordinal := AOrdinal;
  Result := FakeApiBase + Cardinal(High(FApis)) * 16;
end;

function TEmu.AllocHeap(ASize: Cardinal): Cardinal;
begin
  ASize := (ASize + PageSize - 1) and not Cardinal(PageSize - 1);
  if ASize = 0 then ASize := PageSize;
  if FHeapNext + ASize > $70000000 then FaultHard('out of memory');
  Result := FHeapNext;
  MapPages(Result, ASize, False);
  FHeapNext := FHeapNext + ASize + PageSize;
end;

// the answer to a call into Windows (stdcall: the arguments are on the stack, the return address on top)
function TEmu.HandleApi(AAddr: Cardinal): Boolean;
var
  LIndex, LArgs, LK: Integer;
  LV64: Int64;
  LCnt: Cardinal;
  LText: string;
  LName, LModule: string;
  LRet, A1, A2, A3, A4: Cardinal;
  LResult: Cardinal;
  LSize: Cardinal;
begin
  Result := True;
  LIndex := Integer((AAddr - FakeApiBase) div 16);
  if (LIndex < 0) or (LIndex > High(FApis)) then Exit(False);
  LName := FApis[LIndex].Name;
  LModule := FApis[LIndex].Module;
  LRet := Read32(R[4]);
  A1 := Read32(R[4] + 4);
  A2 := Read32(R[4] + 8);
  A3 := Read32(R[4] + 12);
  A4 := Read32(R[4] + 16);
  LArgs := 0;
  LResult := 1;
  if (LName = 'VirtualAlloc') or (LName = 'VirtualAllocEx') then
  begin
    if LName = 'VirtualAllocEx' then begin A1 := A2; A2 := A3; end;
    LArgs := 4;
    if LName = 'VirtualAllocEx' then LArgs := 5;
    LSize := A2;
    if (A1 <> 0) and (LSize <> 0) and (A1 >= $10000) and (A1 + LSize < $70000000) then
    begin
      MapPages(A1, LSize, False);
      LResult := A1;
    end
    else
      LResult := AllocHeap(LSize);
  end
  else if (LName = 'VirtualProtect') or (LName = 'VirtualProtectEx') then
  begin
    LArgs := 4;
    if LName = 'VirtualProtectEx' then LArgs := 5;
    if (LName = 'VirtualProtect') and (A4 <> 0) and Mapped(A4) then WriteN(A4, 4, 4);
    LResult := 1;
  end
  else if LName = 'VirtualFree' then begin LArgs := 3; LResult := 1; end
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
  else if (LName = 'LoadLibraryA') or (LName = 'LoadLibraryW') or (LName = 'LoadLibraryExA') then
  begin
    LArgs := 1;
    if LName = 'LoadLibraryExA' then LArgs := 3;
    LResult := ModuleHandle(ReadCString(A1));
  end
  else if LName = 'GetModuleHandleW' then
  begin
    // the name is UTF-16
    LArgs := 1;
    LText := '';
    if (A1 <> 0) and Mapped(A1) then
      for LK := 0 to 259 do
      begin
        LV64 := Read16(A1 + Cardinal(LK) * 2);
        if LV64 = 0 then Break;
        LText := LText + Char(LV64 and $FF);
      end;
    if A1 = 0 then LResult := FImageBase else LResult := ModuleHandle(LText);
  end
  else if (LName = 'GetModuleHandleA') then
  begin
    LArgs := 1;
    if A1 = 0 then LResult := FImageBase else LResult := ModuleHandle(ReadCString(A1));
  end
  else if LName = 'GetProcAddress' then
  begin
    LArgs := 2;
    if (A1 >= $10000000) and (((A1 - $10000000) shr 16) <= Cardinal(High(FModules))) then
      LModule := FModules[(A1 - $10000000) shr 16]
    else
      LModule := 'kernel32.dll';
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
  else if (LName = 'GetCurrentProcessId') or (LName = 'GetCurrentThreadId') then begin LArgs := 0; LResult := 1000; end
  else if (LName = 'GetProcessHeap') then begin LArgs := 0; LResult := HeapBase - $1000; end
  else if (LName = 'GetLastError') then begin LArgs := 0; LResult := 0; end
  else if (LName = 'SetLastError') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'FlushInstructionCache') then begin LArgs := 3; LResult := 1; end
  else if (LName = 'IsBadReadPtr') or (LName = 'IsBadWritePtr') then begin LArgs := 2; LResult := 0; end
  else if (LName = 'lstrlenA') then begin LArgs := 1; LResult := Cardinal(Length(ReadCString(A1))); end
  else if (LName = 'GetCommandLineA') or (LName = 'GetCommandLineW') then begin LArgs := 0; LResult := PebBase + $800; end
  else if (LName = 'GetStartupInfoA') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'HeapCreate') then begin LArgs := 3; LResult := HeapBase - $1000; end
  else if (LName = 'HeapAlloc') then begin LArgs := 3; LResult := AllocHeap(A3); end
  else if (LName = 'GlobalAlloc') or (LName = 'LocalAlloc') then begin LArgs := 2; LResult := AllocHeap(A2); end
  else if (LName = 'GlobalFree') or (LName = 'LocalFree') or (LName = 'HeapFree') then begin LArgs := 1; if LName = 'HeapFree' then LArgs := 3; LResult := 0; end
  else if (LName = 'CreateFileA') or (LName = 'CreateFileW') then
  begin
    // only the file of the program itself, for reading (its bytes are the file that is analysed, they are in the memory of the interpreter already); every other name is "not found"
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
    end;
  end
  else if LName = 'ReadFile' then
  begin
    LArgs := 5;
    LResult := 0;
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
  else if (LName = 'GetSystemInfo') then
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
  else if (LName = 'GetEnvironmentVariableA') or (LName = 'GetEnvironmentVariableW') then begin LArgs := 3; LResult := 0; end
  else if (LName = 'SetUnhandledExceptionFilter') then begin LArgs := 1; LResult := 0; end
  else if (LName = 'Sleep') then begin LArgs := 1; LResult := 0; end
  else
  begin
    FNote := 'call of ' + LModule + '!' + LName;
    if FApis[LIndex].Ordinal >= 0 then FNote := FNote + '#' + IntToStr(FApis[LIndex].Ordinal);
    FNote := FNote + ' from 0x' + IntToHex(LRet, 8);
    // the text of a message box tells why a loader gave up (a check of the loader failed)
    if (LName = 'MessageBoxA') and Mapped(A2) then FNote := FNote + ' with the text "' + ReadCString(A2) + '"';
    // an API of the program itself, called from code that the loader wrote, after the loader entered the unpacked code with the stack of the loader not balanced: the program has
    // started, so the memory is the unpacked program (the entry found is the first jump into the written code)
    if (FEarlyTarget <> 0) and (Length(FWrittenBytes[PageOf(LRet - 1)]) <> 0) and (FWrittenBytes[PageOf(LRet - 1)][(LRet - 1) and (PageSize - 1)] <> 0) then
    begin
      FStop := esTailJump;
      FTailTarget := FEarlyTarget;
      FNote := FNote + ' (the program started; the end of the loader is not exact)';
    end
    else
    begin
      FStop := esUnknownApi;
      // the call comes from code of the image that the run did not write: that code lies in the file as it is, the stub at the entry jumped to it without unpacking it
      // (section names of a packer before a program that is not packed, or a dump that was unpacked already); nothing is missing that an unpacker could give
      if (LRet - 1 >= FImageBase) and (LRet - 1 < FImageBase + FSizeOfImage) and not FWritten[PageOf(LRet - 1)] then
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
  R[4] := Cardinal(R[4] + 4 + Cardinal(LArgs) * 4);
  if ReturnIsJump(LRet) then Jump(LRet) else FEip := LRet;
end;

procedure TEmu.SetupImports;
var
  LDir, LDirSize, LDesc, LNameRva, LThunk, LOrig, LHint: Cardinal;
  LModule, LFunc: string;
  LFake: Cardinal;
  LGuard: Integer;
  LOrd: Cardinal;
begin
  // the import directory of the packed file: every slot gets the address of a made-up function
  LDir := Read32(FImageBase + Read32(FImageBase + $3C) + $80);
  LDirSize := Read32(FImageBase + Read32(FImageBase + $3C) + $84);
  if (LDir = 0) or (LDirSize = 0) then Exit;
  LDesc := FImageBase + LDir;
  LGuard := 0;
  while LGuard < 256 do
  begin
    if not Mapped(LDesc) then Break;
    LNameRva := Read32(LDesc + 12);
    if LNameRva = 0 then Break;
    LModule := LowerCase(ReadCString(FImageBase + LNameRva));
    LThunk := Read32(LDesc + 16);
    LOrig := Read32(LDesc);
    if LOrig = 0 then LOrig := LThunk;
    if LThunk = 0 then begin Inc(LDesc, 20); Inc(LGuard); Continue; end;
    LOrd := 0;
    while LOrd < 4096 do
    begin
      LHint := Read32(FImageBase + LOrig + LOrd * 4);
      if LHint = 0 then Break;
      if (LHint and $80000000) <> 0 then
        LFake := NewApi(LModule, '', Integer(LHint and $FFFF))
      else
      begin
        LFunc := ReadCString(FImageBase + LHint + 2);
        LFake := NewApi(LModule, LFunc, -1);
      end;
      WriteN(FImageBase + LThunk + LOrd * 4, 4, LFake);
      Inc(LOrd);
    end;
    Inc(LDesc, 20);
    Inc(LGuard);
  end;
end;

function TEmu.Load(const AFile: TBytes): Boolean;
var
  PE, Opt, NSec, I, SecAt: Integer;
  LHeaders: Cardinal;
  LBudget, LCount, LK: Int64;
  VA, VSize, RawSize, RawAt, LEnd: Cardinal;
  LEntry: Cardinal;
begin
  Result := False;
  FSelf := AFile;
  if (Length(AFile) < $200) or (LE16(AFile, 0) <> $5A4D) then Exit;
  PE := Integer(LE32(AFile, $3C));
  if (PE < 0) or (PE + 24 > Length(AFile)) or (LE32(AFile, PE) <> $4550) then Exit;
  if LE16(AFile, PE + 4) <> $14C then
  begin
    FNote := 'not a 32 bit program';
    Exit;
  end;
  NSec := Integer(LE16(AFile, PE + 6));
  Opt := PE + 24;
  if LE16(AFile, Opt) <> $10B then Exit;
  FImageBase := LE32(AFile, Opt + 28);
  FSizeOfImage := LE32(AFile, Opt + 56);
  LHeaders := LE32(AFile, Opt + 60);
  LEntry := LE32(AFile, Opt + 16);
  if FSizeOfImage > FLimits.MaxImageBytes then
  begin
    FNote := 'the image is ' + IntToStr(FSizeOfImage div (1024 * 1024)) + ' MB, more than the limit of ' + IntToStr(FLimits.MaxImageBytes div (1024 * 1024)) + ' MB (maxImageMb in the section emulation of settings.json)';
    Exit;
  end;
  if (FSizeOfImage < $1000) or (FImageBase < $10000) or (UInt64(FImageBase) + FSizeOfImage > $70000000) then
  begin
    FNote := 'the size or the base of the image is not plausible';
    Exit;
  end;
  MapPages(FImageBase, FSizeOfImage, True);
  // the headers: no more than the image holds and the file has
  if LHeaders > FSizeOfImage then LHeaders := FSizeOfImage;
  if LHeaders > Cardinal(Length(AFile)) then LHeaders := Cardinal(Length(AFile));
  for I := 0 to Integer(LHeaders) - 1 do
    FPages[PageOf(FImageBase + Cardinal(I))][(FImageBase + Cardinal(I)) and (PageSize - 1)] := AFile[I];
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
    // at most what the section holds on disk (Windows maps no more); the rounded virtual size can be larger than SizeOfRawData and would take bytes of the next section into the end of the page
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
      FPages[PageOf(FImageBase + VA + Cardinal(LK))][(FImageBase + VA + Cardinal(LK)) and (PageSize - 1)] := AFile[Int64(RawAt) + LK];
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
  FStageLo := 0;
  FStageHi := 0;
  FStageTarget := 0;
  SetFlagsValue($202);
  try
    SetupImports;
  except
    on EEmuFault do ;
  end;
  // the writes of the setup are not the work of the loader
  for I := 0 to PageCount - 1 do
  begin
    FWritten[I] := False;
    FWrittenBytes[I] := nil;
  end;
  Result := True;
end;

procedure TEmu.Step0F;
var
  LOp, LSize, I: Cardinal;
  A, B, LVal: Cardinal;
  LSigned, LBitOff: Int64;
  LCount: Integer;
  T: UInt64;
begin
  LOp := Fetch8;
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
        A := GetRM(Integer(LSize));
        B := GetReg(FRegField, Integer(LSize));
        if LCount <> 0 then
        begin
          if LSize = 4 then
          begin
            if (LOp = $A4) or (LOp = $A5) then
            begin
              CF := ((A shr (32 - LCount)) and 1) <> 0;
              LVal := (A shl LCount) or (B shr (32 - LCount));
            end
            else
            begin
              CF := ((A shr (LCount - 1)) and 1) <> 0;
              LVal := (A shr LCount) or (B shl (32 - LCount));
            end;
            SetSZP(LVal, 4);
            OF_ := ((A xor LVal) and $80000000) <> 0;
            SetRM(4, LVal);
          end
          else
          begin
            // 16 bit operands: the two operands are one 32 bit value (a count above 16 is undefined in the manuals; the same rule is used for it)
            if (LOp = $A4) or (LOp = $A5) then
            begin
              T := (UInt64(A and $FFFF) shl 16) or (B and $FFFF);
              CF := ((T shr (32 - LCount)) and 1) <> 0;
              LVal := Cardinal((T shl LCount) shr 16) and $FFFF;
            end
            else
            begin
              T := (UInt64(B and $FFFF) shl 16) or (A and $FFFF);
              CF := ((T shr (LCount - 1)) and 1) <> 0;
              LVal := Cardinal(T shr LCount) and $FFFF;
            end;
            SetSZP(LVal, 2);
            OF_ := ((A xor LVal) and $8000) <> 0;
            SetRM(2, LVal);
          end;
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
        A := R[LOp - $C8];
        // with the 16 bit prefix: what the processors do is 0 in the low 16 bits, the upper half stays
        if FOpSize16 then R[LOp - $C8] := A and $FFFF0000
        else R[LOp - $C8] := ((A and $FF) shl 24) or ((A and $FF00) shl 8) or ((A shr 8) and $FF00) or (A shr 24);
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
  LPrefix, LOldCF: Boolean;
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
      $2E, $36, $3E, $26, $F0: ;
    else
      LPrefix := False;
    end;
  end;
  if FOpSize16 then LSz := 2 else LSz := 4;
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
          Step0F
        else if (LOp = $27) or (LOp = $2F) then
        begin
          // daa / das (the packers that hide their code in junk use the decimal adjust instructions)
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
          // aaa / aas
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
        // C6/C7 with a register field other than 0 is no instruction: the processor raises an invalid opcode exception (packers use it on purpose, after a lock prefix)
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
        // aam / aad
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
        Inc(FSteps);
        if FStop <> esNone then Break;
        LoopWatch;
        if FSteps >= AMaxSteps then FStop := esMaxSteps
        else if ((FSteps and $FFFF) = 0) and (GetTickCount64 - LStart > AMaxMilliseconds) then FStop := esTimeLimit;
      end;
    except
      on E: EEmuFault do
      begin
        // a memory fault of the program is an exception of the program (the handler that it made may continue); a limit of the run is not
        LDelivered := False;
        if not (E is EEmuHard) then
        try
          LDelivered := DeliverException($C0000005, FStart, FStart, 2, Cardinal(Ord(FFaultWrite)), FFaultAddr);
        except
          on EEmuFault do LDelivered := False;
        end;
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
  if FNote <> '' then AResult.Note := FNote;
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
  if FStop = esTailJump then AResult.OepRVA := FTailTarget - FImageBase;
  SetLength(AResult.Image, FSizeOfImage);
  LWritten := nil;
  for I := 0 to Integer(FSizeOfImage shr PageBits) - 1 do
  begin
    LPage := (FImageBase shr PageBits) + Cardinal(I);
    if Length(FPages[LPage]) <> 0 then
      Move(FPages[LPage][0], AResult.Image[I * PageSize], PageSize);
    if FWritten[LPage] then
    begin
      SetLength(LWritten, Length(LWritten) + 1);
      LWritten[High(LWritten)] := Cardinal(I) * PageSize;
    end;
  end;
  AResult.Written := LWritten;
  SetLength(AResult.Trace, 256);
  for I := 0 to 255 do
    AResult.Trace[I] := FTrace[(FSteps + I) and 255];
  // the imports: every aligned word of the image that holds a made-up address of a function
  LCount := 0;
  LImports := nil;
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
        if LCount = Length(LImports) then SetLength(LImports, LCount * 2 + 64);
        LImports[LCount].Module := FApis[K].Module;
        LImports[LCount].Name := FApis[K].Name;
        LImports[LCount].Ordinal := FApis[K].Ordinal;
        LImports[LCount].SlotRVA := Cardinal(I) * PageSize + Cardinal(J) * 4;
        Inc(LCount);
      end;
    end;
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
  LEmu := TEmu.Create;
  LEmu.SetLimits(ALimits);
  try
    try
      if not LEmu.Load(AFile) then
      begin
        AResult.Stop := esNone;
        AResult.Note := LEmu.Note;
        if AResult.Note = '' then AResult.Note := 'the file cannot be loaded as a 32 bit PE image';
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
