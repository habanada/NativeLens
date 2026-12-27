// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Shellcode;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Static reading of raw code that is not inside a PE file (shellcode, a decoded payload, a dumped buffer): which signs of position independent code
// it carries, which Windows functions it names by hash, and which texts it builds on the stack. Nothing is run and nothing is emulated here.
// A sign is a hint: some of the shapes below occur by chance in data, so a score of three or more is needed before the file is called shellcode, and the
// report lists what led to the score.
// Signs: walking the PEB through FS:[30h] / GS:[60h] to find modules without imports, getting the own address (call + pop, fnstenv), hashes of function names
// (the ROR13 forms of the well known payload stagers, with and without the module name), strings built from pushes and byte moves, decoder loops (xor of
// a byte in memory in a short loop), direct system calls, a switch to 64 bit mode (the far jump to selector 0x33) and sleds of NOPs.

interface

uses
  {$IFDEF FPC}SysUtils, Math{$ELSE}System.SysUtils, System.Math{$ENDIF};

type
  TShellSign = record
    Offset: Integer;
    Title: string;
    Detail: string;
    Weight: Integer;      // what it adds to the score
  end;
  TShellSigns = array of TShellSign;

  TShellHash = record
    Offset: Integer;
    Hash: Cardinal;
    Module: string;
    Name: string;
    Form: string;         // 'with module name', 'name only'
  end;
  TShellHashes = array of TShellHash;

  TShellReport = record
    Score: Integer;
    LooksLikeShellcode: Boolean;
    Bits: Integer;        // 32, 64 or 0 (unknown)
    Signs: TShellSigns;
    Hashes: TShellHashes;
    StackStrings: TArray<string>;
    EmbeddedPe: TArray<Integer>;   // offsets of MZ/PE headers inside
  end;

// False for what is plainly something else: a PE file, an ELF file, an archive or compressed data, a very large file
function ShellcodeCandidate(const ABytes: TBytes): Boolean;

function AnalyzeShellcode(const ABytes: TBytes; AStart: Integer): TShellReport;

// only the texts that pushes and byte moves build (for the indicator scan of programs)
function ShellStackStrings(const ABytes: TBytes; AStart: Integer): TArray<string>;

function ShellcodeReportMd(const AFileName: string; const AReport: TShellReport): string;

// the hash of a function name in the form that stagers use (for the tests)
function ShellHashWithModule(const AModule, AName: string): Cardinal;
function ShellHashNameOnly(const AName: string; AWithTerminator: Boolean): Cardinal;

implementation

type
  TApiGroup = record
    Module: string;
    Names: string;       // separated by spaces
  end;

const
  Apis: array[0..14] of TApiGroup = (
    (Module: 'kernel32.dll'; Names:
      'LoadLibraryA LoadLibraryW LoadLibraryExA GetProcAddress GetModuleHandleA GetModuleHandleW VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx VirtualFree ' +
      'CreateProcessA CreateProcessW WinExec ExitProcess ExitThread CreateThread CreateRemoteThread OpenProcess WriteProcessMemory ReadProcessMemory ' +
      'CreateFileA CreateFileW ReadFile WriteFile CloseHandle Sleep GetLastError WaitForSingleObject TerminateProcess CopyFileA DeleteFileA GetTempPathA ' +
      'GetSystemDirectoryA LocalAlloc GlobalAlloc HeapAlloc GetProcessHeap lstrcpyA FindFirstFileA FindNextFileA CreateMutexA CreateToolhelp32Snapshot ' +
      'Process32First Process32Next MultiByteToWideChar SetUnhandledExceptionFilter GetStartupInfoA GetVersion GetModuleFileNameA FreeLibrary IsDebuggerPresent ' +
      'ResumeThread SuspendThread GetThreadContext SetThreadContext CreateFileMappingA MapViewOfFile UnmapViewOfFile FlushInstructionCache GetCurrentProcess ' +
      'GetCurrentProcessId SetFilePointer GetFileSize DeviceIoControl CreateEventA SetEvent CreatePipe SetHandleInformation GetComputerNameA GetTickCount ' +
      'Wow64DisableWow64FsRedirection QueueUserAPC GetCommandLineA'),
    (Module: 'ntdll.dll'; Names:
      'NtAllocateVirtualMemory NtProtectVirtualMemory NtWriteVirtualMemory NtReadVirtualMemory NtCreateThreadEx NtQueueApcThread NtMapViewOfSection NtCreateSection ' +
      'RtlMoveMemory RtlCreateUserThread NtResumeThread NtOpenProcess NtClose NtQuerySystemInformation LdrLoadDll LdrGetProcedureAddress RtlExitUserThread ' +
      'NtDelayExecution NtCreateFile NtReadFile NtWriteFile NtUnmapViewOfSection NtSetContextThread NtGetContextThread RtlDecompressBuffer NtTerminateProcess ' +
      'RtlZeroMemory NtCreateUserProcess NtOpenThread NtFreeVirtualMemory NtQueryInformationProcess RtlAllocateHeap'),
    (Module: 'user32.dll'; Names: 'MessageBoxA MessageBoxW GetAsyncKeyState SetWindowsHookExA SetWindowsHookExW CallNextHookEx FindWindowA ShowWindow GetForegroundWindow GetMessageA ExitWindowsEx GetDC GetKeyState'),
    (Module: 'advapi32.dll'; Names:
      'RegOpenKeyExA RegSetValueExA RegCreateKeyExA RegCloseKey OpenProcessToken AdjustTokenPrivileges LookupPrivilegeValueA CreateServiceA OpenSCManagerA ' +
      'StartServiceA GetUserNameA CryptAcquireContextA CryptGenRandom CreateProcessAsUserA RegQueryValueExA RegDeleteValueA CryptEncrypt CryptDecrypt'),
    (Module: 'ws2_32.dll'; Names:
      'WSAStartup WSASocketA WSASocketW socket connect send recv bind listen accept closesocket gethostbyname WSASend WSARecv WSAConnect inet_addr htons select ' +
      'ioctlsocket getaddrinfo shutdown setsockopt WSACleanup'),
    (Module: 'wininet.dll'; Names:
      'InternetOpenA InternetOpenW InternetConnectA InternetConnectW HttpOpenRequestA HttpOpenRequestW HttpSendRequestA HttpSendRequestW InternetReadFile ' +
      'InternetOpenUrlA InternetSetOptionA InternetCloseHandle InternetQueryOptionA HttpQueryInfoA InternetWriteFile'),
    (Module: 'urlmon.dll'; Names: 'URLDownloadToFileA URLDownloadToFileW URLDownloadToCacheFileA'),
    (Module: 'shell32.dll'; Names: 'ShellExecuteA ShellExecuteW ShellExecuteExA'),
    (Module: 'winhttp.dll'; Names: 'WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData'),
    (Module: 'dnsapi.dll'; Names: 'DnsQuery_A DnsQuery_W'),
    (Module: 'msvcrt.dll'; Names: 'system malloc memcpy memset free'),
    (Module: 'crypt32.dll'; Names: 'CryptUnprotectData CryptStringToBinaryA'),
    (Module: 'advapi32.dll'; Names: 'RegEnumKeyExA RegDeleteKeyA StartServiceCtrlDispatcherA'),
    (Module: 'kernel32.dll'; Names: 'GetSystemTime GetLocalTime GetSystemInfo GetVersionExA OutputDebugStringA CreateDirectoryA RemoveDirectoryA MoveFileA'),
    (Module: 'ole32.dll'; Names: 'CoInitialize CoCreateInstance CoUninitialize')
  );

function Ror32(AValue: Cardinal; ABits: Integer): Cardinal;
begin
  Result := (AValue shr ABits) or (AValue shl (32 - ABits));
end;

function ShellHashNameOnly(const AName: string; AWithTerminator: Boolean): Cardinal;
var
  I: Integer;
begin
  Result := 0;
  for I := 1 to Length(AName) do
    Result := Cardinal(Ror32(Result, 13) + Cardinal(Ord(AName[I]) and $FF));
  if AWithTerminator then
    Result := Ror32(Result, 13);
end;

// the form of the block that stagers carry: the module name as wide characters in upper case (every byte rotated), plus the name with its terminator
function ShellHashWithModule(const AModule, AName: string): Cardinal;
var
  I: Integer;
  LModule: Cardinal;
  LChar: Integer;
begin
  LModule := 0;
  for I := 1 to Length(AModule) do
  begin
    LChar := Ord(UpCase(AModule[I])) and $FF;
    LModule := Cardinal(Ror32(LModule, 13) + Cardinal(LChar));
    LModule := Ror32(LModule, 13);   // the zero byte of the wide character
  end;
  // the wide end mark of the name (two more rotations); the name of the function is hashed with its end mark
  LModule := Ror32(Ror32(LModule, 13), 13);
  Result := Cardinal(LModule + ShellHashNameOnly(AName, True));
end;

type
  THashEntry = record
    Hash: Cardinal;
    Module: string;
    Name: string;
    Form: string;
  end;

var
  GTable: array of THashEntry;
  GTableReady: Boolean;

procedure QuickSort(L, R: Integer);
var
  I, J: Integer;
  P: Cardinal;
  T: THashEntry;
begin
  I := L;
  J := R;
  P := GTable[(L + R) div 2].Hash;
  repeat
    while GTable[I].Hash < P do Inc(I);
    while GTable[J].Hash > P do Dec(J);
    if I <= J then
    begin
      T := GTable[I];
      GTable[I] := GTable[J];
      GTable[J] := T;
      Inc(I);
      Dec(J);
    end;
  until I > J;
  if L < J then QuickSort(L, J);
  if I < R then QuickSort(I, R);
end;

procedure BuildTable;
var
  G, P, Q: Integer;
  LName, LNames: string;

  procedure Add(AHash: Cardinal; const AModule, AFunction, AForm: string);
  begin
    SetLength(GTable, Length(GTable) + 1);
    GTable[High(GTable)].Hash := AHash;
    GTable[High(GTable)].Module := AModule;
    GTable[High(GTable)].Name := AFunction;
    GTable[High(GTable)].Form := AForm;
  end;

begin
  if GTableReady then Exit;
  GTableReady := True;
  SetLength(GTable, 0);
  for G := Low(Apis) to High(Apis) do
  begin
    LNames := Apis[G].Names + ' ';
    P := 1;
    while P <= Length(LNames) do
    begin
      Q := P;
      while (Q <= Length(LNames)) and (LNames[Q] <> ' ') do Inc(Q);
      LName := Copy(LNames, P, Q - P);
      if LName <> '' then
      begin
        Add(ShellHashWithModule(Apis[G].Module, LName), Apis[G].Module, LName, 'ROR13 with module name');
        Add(ShellHashNameOnly(LName, False), Apis[G].Module, LName, 'ROR13 of the name');
        Add(ShellHashNameOnly(LName, True), Apis[G].Module, LName, 'ROR13 of the name with its end mark');
      end;
      P := Q + 1;
    end;
  end;
  if Length(GTable) > 1 then QuickSort(0, High(GTable));
end;

function FindHash(AHash: Cardinal; out AFirst: Integer): Boolean;
var
  L, H, M: Integer;
begin
  L := 0;
  H := High(GTable);
  AFirst := -1;
  while L <= H do
  begin
    M := (L + H) div 2;
    if GTable[M].Hash < AHash then L := M + 1
    else if GTable[M].Hash > AHash then H := M - 1
    else
    begin
      while (M > 0) and (GTable[M - 1].Hash = AHash) do Dec(M);
      AFirst := M;
      Exit(True);
    end;
  end;
  Result := False;
end;

procedure AddSign(var AR: TShellReport; AOffset: Integer; const ATitle, ADetail: string; AWeight: Integer);
var
  I, LSame: Integer;
begin
  LSame := 0;
  for I := 0 to High(AR.Signs) do
    if AR.Signs[I].Title = ATitle then Inc(LSame);
  // the same sign is listed up to five times, and counts for the score once
  if LSame >= 5 then Exit;
  SetLength(AR.Signs, Length(AR.Signs) + 1);
  AR.Signs[High(AR.Signs)].Offset := AOffset;
  AR.Signs[High(AR.Signs)].Title := ATitle;
  AR.Signs[High(AR.Signs)].Detail := ADetail;
  if LSame = 0 then AR.Signs[High(AR.Signs)].Weight := AWeight else AR.Signs[High(AR.Signs)].Weight := 0;
  Inc(AR.Score, AR.Signs[High(AR.Signs)].Weight);
end;

function IsPrintable(B: Byte): Boolean;
begin
  Result := (B >= 32) and (B < 127);
end;

// the strings that pushes and byte moves build: "push imm32" chains (the text comes out backwards) and "mov byte [ebp-x], imm8" chains
procedure FindStackStrings(var AR: TShellReport; const B: TBytes; AStart: Integer);
var
  I, J, K, N: Integer;
  LText, LChunk: string;
  LGood: Boolean;
  LCount: Integer;
  LLast: Integer;

  procedure Flush;
  var
    LAll: Integer;
  begin
    if Length(LText) >= 4 then
    begin
      LAll := Length(AR.StackStrings);
      if LAll < 100 then
      begin
        SetLength(AR.StackStrings, LAll + 1);
        AR.StackStrings[LAll] := LText;
      end;
    end;
    LText := '';
  end;

begin
  N := Length(B);
  // in a text file every "h" followed by letters looks like a push of a text: a file that is mostly printable has no stack strings
  LCount := 0;
  for I := AStart to Min(N - 1, AStart + 4095) do
    if IsPrintable(B[I]) or (B[I] = 9) or (B[I] = 10) or (B[I] = 13) then Inc(LCount);
  if (Min(N, AStart + 4096) - AStart > 0) and (LCount * 100 > (Min(N, AStart + 4096) - AStart) * 85) then Exit;
  I := AStart;
  while I + 5 <= N do
  begin
    if B[I] = $68 then
    begin
      // a chain of pushes of four printable bytes (a zero byte is allowed as the end mark)
      LText := '';
      LCount := 0;
      J := I;
      while (J + 5 <= N) and (B[J] = $68) do
      begin
        LGood := True;
        LChunk := '';
        for K := 1 to 4 do
          if IsPrintable(B[J + K]) then LChunk := LChunk + Char(B[J + K])
          else if B[J + K] = 0 then LChunk := LChunk + ''
          else LGood := False;
        if not LGood then Break;
        LText := LChunk + LText;
        Inc(LCount);
        Inc(J, 5);
      end;
      if LCount >= 2 then
      begin
        Flush;
        LLast := J;
        I := LLast;
        Continue;
      end;
      LText := '';
    end
    else if (B[I] = $C7) and (B[I + 1] = $45) and (I + 7 <= N) and IsPrintable(B[I + 3]) and IsPrintable(B[I + 4]) and IsPrintable(B[I + 5]) then
    begin
      // mov dword [ebp+disp8], imm32 chains: the text comes forward, four bytes at a time
      LText := '';
      LCount := 0;
      J := I;
      while (J + 7 <= N) and (B[J] = $C7) and (B[J + 1] = $45) and IsPrintable(B[J + 3]) and IsPrintable(B[J + 4]) and IsPrintable(B[J + 5]) do
      begin
        LText := LText + Char(B[J + 3]) + Char(B[J + 4]) + Char(B[J + 5]);
        if IsPrintable(B[J + 6]) then LText := LText + Char(B[J + 6]);
        Inc(LCount);
        Inc(J, 7);
      end;
      if LCount >= 2 then
      begin
        Flush;
        I := J;
        Continue;
      end;
      LText := '';
    end
    else if (B[I] = $C6) and (B[I + 1] = $45) and (I + 4 <= N) then
    begin
      // mov byte [ebp+disp8], imm8 chains
      LText := '';
      LCount := 0;
      J := I;
      while (J + 4 <= N) and (B[J] = $C6) and (B[J + 1] = $45) and IsPrintable(B[J + 3]) do
      begin
        LText := LText + Char(B[J + 3]);
        Inc(LCount);
        Inc(J, 4);
      end;
      if LCount >= 4 then
      begin
        Flush;
        I := J;
        Continue;
      end;
      LText := '';
    end;
    Inc(I);
  end;
end;

function IfThenText(ACondition: Boolean; const AYes, ANo: string): string;
begin
  if ACondition then Result := AYes else Result := ANo;
end;

function ShellStackStrings(const ABytes: TBytes; AStart: Integer): TArray<string>;
var
  LReport: TShellReport;
begin
  LReport := Default(TShellReport);
  FindStackStrings(LReport, ABytes, AStart);
  Result := LReport.StackStrings;
end;

function HexOff(AOffset: Integer): string;
begin
  Result := '0x' + IntToHex(AOffset, 1);
end;

function ShellcodeCandidate(const ABytes: TBytes): Boolean;
begin
  Result := False;
  if (Length(ABytes) < 16) or (Length(ABytes) > 8 * 1024 * 1024) then Exit;
  if (ABytes[0] = Ord('M')) and (ABytes[1] = Ord('Z')) then Exit;
  if (ABytes[0] = $7F) and (ABytes[1] = Ord('E')) and (ABytes[2] = Ord('L')) and (ABytes[3] = Ord('F')) then Exit;
  if (ABytes[0] = Ord('R')) and (ABytes[1] = Ord('a')) and (ABytes[2] = Ord('r')) and (ABytes[3] = Ord('!')) then Exit;
  if (ABytes[0] = Ord('7')) and (ABytes[1] = Ord('z')) and (ABytes[2] = $BC) and (ABytes[3] = $AF) then Exit;
  if (ABytes[0] = $1F) and (ABytes[1] = $8B) then Exit;
  if (ABytes[0] = Ord('M')) and (ABytes[1] = Ord('S')) and (ABytes[2] = Ord('C')) and (ABytes[3] = Ord('F')) then Exit;
  if (ABytes[0] = Ord('B')) and (ABytes[1] = Ord('Z')) and (ABytes[2] = Ord('h')) then Exit;
  if (ABytes[0] = $FD) and (ABytes[1] = $37) and (ABytes[2] = $7A) and (ABytes[3] = $58) then Exit;
  if (ABytes[0] = Ord('P')) and (ABytes[1] = Ord('K')) and (ABytes[2] = 3) and (ABytes[3] = 4) then Exit;
  if (ABytes[0] = Ord('%')) and (ABytes[1] = Ord('P')) and (ABytes[2] = Ord('D')) and (ABytes[3] = Ord('F')) then Exit;
  if (ABytes[0] = $D0) and (ABytes[1] = $CF) and (ABytes[2] = $11) and (ABytes[3] = $E0) then Exit;
  Result := True;
end;

function AnalyzeShellcode(const ABytes: TBytes; AStart: Integer): TShellReport;
var
  N, I, J, LRun, LNops, LStreak: Integer;
  LValue: Cardinal;
  LFirst: Integer;
  LDistinct, LNeeded: Integer;
  LHits: Integer;
  LSeen: array of Cardinal;
  LAlready: Boolean;
  K: Integer;
  LBits32, LBits64: Integer;
begin
  Result := Default(TShellReport);
  BuildTable;
  N := Length(ABytes);
  if (AStart < 0) or (AStart >= N) then Exit;
  LBits32 := 0;
  LBits64 := 0;
  I := AStart;
  LNops := 0;
  LStreak := 0;
  while I < N do
  begin
    // NOP sled
    if ABytes[I] = $90 then
    begin
      Inc(LStreak);
      if LStreak = 24 then AddSign(Result, I - 23, 'NOP sled', '24 or more NOPs in a row', 1);
    end
    else
      LStreak := 0;
    // PEB through the segment registers (x86: fs:[30h]; x64: gs:[60h])
    if ABytes[I] = $64 then
    begin
      if (I + 6 <= N) and (ABytes[I + 1] = $A1) and (ABytes[I + 2] = $30) and (ABytes[I + 3] = 0) and (ABytes[I + 4] = 0) and (ABytes[I + 5] = 0) then
      begin
        AddSign(Result, I, 'Reads the PEB (mov eax, fs:[30h])', 'finds the loaded modules without an import table', 3);
        Inc(LBits32);
      end
      else if (I + 4 <= N) and (ABytes[I + 1] = $8B) and ((ABytes[I + 2] and $C0) = $40) and (ABytes[I + 3] = $30) then
      begin
        AddSign(Result, I, 'Reads the PEB (mov reg, fs:[reg+30h])', 'finds the loaded modules without an import table', 3);
        Inc(LBits32);
      end
      else if (I + 7 <= N) and (ABytes[I + 1] = $8B) and ((ABytes[I + 2] and $C7) = $05) and (ABytes[I + 3] = $30) and (ABytes[I + 4] = 0) and (ABytes[I + 5] = 0) and (ABytes[I + 6] = 0) then
      begin
        AddSign(Result, I, 'Reads the PEB (mov reg, fs:[30h])', 'finds the loaded modules without an import table', 3);
        Inc(LBits32);
      end
      else if (I + 6 <= N) and (ABytes[I + 1] = $A1) and (ABytes[I + 2] = $18) and (ABytes[I + 3] = 0) and (ABytes[I + 4] = 0) and (ABytes[I + 5] = 0) then
      begin
        AddSign(Result, I, 'Reads the TEB (mov eax, fs:[18h])', 'start of a walk to the PEB or the exception chain', 1);
        Inc(LBits32);
      end;
    end
    else if ABytes[I] = $65 then
    begin
      if (I + 9 <= N) and ((ABytes[I + 1] = $48) or (ABytes[I + 1] = $4C)) and (ABytes[I + 2] = $8B) and (ABytes[I + 4] = $25) and (ABytes[I + 5] = $60) and (ABytes[I + 6] = 0) and
         (ABytes[I + 7] = 0) and (ABytes[I + 8] = 0) then
      begin
        AddSign(Result, I, 'Reads the PEB (mov rax, gs:[60h])', 'finds the loaded modules without an import table', 3);
        Inc(LBits64);
      end
      else if (I + 5 <= N) and ((ABytes[I + 1] = $48) or (ABytes[I + 1] = $4C)) and (ABytes[I + 2] = $8B) and ((ABytes[I + 3] and $C0) = $40) and (ABytes[I + 4] = $60) then
      begin
        AddSign(Result, I, 'Reads the PEB (mov reg, gs:[reg+60h])', 'finds the loaded modules without an import table', 3);
        Inc(LBits64);
      end;
    end;
    // own address
    if (ABytes[I] = $E8) and (I + 6 <= N) and (ABytes[I + 1] = 0) and (ABytes[I + 2] = 0) and (ABytes[I + 3] = 0) and (ABytes[I + 4] = 0) and
       (ABytes[I + 5] >= $58) and (ABytes[I + 5] <= $5F) then
    begin
      AddSign(Result, I, 'Gets its own address (call $+5, pop)', 'position independent code', 2);
      Inc(LBits32);
    end;
    if (ABytes[I] = $D9) and (I + 7 <= N) and (ABytes[I + 1] = $EE) and (ABytes[I + 2] = $D9) and (ABytes[I + 3] = $74) and (ABytes[I + 4] = $24) and (ABytes[I + 5] = $F4) then
    begin
      AddSign(Result, I, 'Gets its own address (fldz, fnstenv)', 'position independent code, the shape of encoders', 2);
      Inc(LBits32);
    end;
    // the jump over a call that points back: EB xx E8 yy FF FF FF
    if (ABytes[I] = $EB) and (I + 8 <= N) and (ABytes[I + 2] = $E8) and (ABytes[I + 4] = $FF) and (ABytes[I + 5] = $FF) and (ABytes[I + 6] = $FF) then
      AddSign(Result, I, 'Jump / call / pop shape (jmp short, call back)', 'a classic way to get the address of data behind the code', 2);
    // direct system call (x64): mov r10, rcx; mov eax, imm32; syscall
    if (ABytes[I] = $4C) and (I + 10 <= N) and (ABytes[I + 1] = $8B) and (ABytes[I + 2] = $D1) and (ABytes[I + 3] = $B8) and (ABytes[I + 8] = $0F) and (ABytes[I + 9] = $05) then
    begin
      AddSign(Result, I, 'Direct system call (mov r10, rcx; mov eax, n; syscall)', 'calls the kernel without ntdll, which hides it from hooks', 2);
      Inc(LBits64);
    end;
    // far jump to selector 0x33 (Heaven's Gate)
    if (ABytes[I] = $EA) and (I + 7 <= N) and (ABytes[I + 5] = $33) and (ABytes[I + 6] = 0) then
      AddSign(Result, I, 'Far jump to selector 0x33 (Heaven''s Gate)', 'switches a 32 bit process to 64 bit code', 3);
    if (ABytes[I] = $6A) and (I + 12 <= N) and (ABytes[I + 1] = $33) and (ABytes[I + 2] = $E8) and (ABytes[I + 10] = $CB) then
      AddSign(Result, I, 'Push 0x33 and far return (Heaven''s Gate)', 'switches a 32 bit process to 64 bit code', 3);
    // xor decoder loop: xor byte [mem], imm8 ... a short jump back
    if (ABytes[I] = $80) and (I + 12 <= N) and (((ABytes[I + 1] shr 3) and 7) = 6) then
    begin
      for J := I + 3 to I + 11 do
        if (ABytes[J] = $E2) or (ABytes[J] = $75) or (ABytes[J] = $72) or (ABytes[J] = $7C) or (ABytes[J] = $EB) or (ABytes[J] = $7F) or (ABytes[J] = $76) then
          if (J + 1 < N) and (ABytes[J + 1] >= $E8) and (J + 2 - (256 - Integer(ABytes[J + 1])) <= I) and (J + 2 - (256 - Integer(ABytes[J + 1])) >= I - 24) then
          begin
            AddSign(Result, I, 'Decoder loop (xor byte in memory with a constant, loop back)', 'the shape of a self decoding payload', 1);
            Break;
          end;
    end;
    Inc(I);
  end;
  if (LBits32 > 0) and (LBits64 = 0) then Result.Bits := 32
  else if (LBits64 > 0) and (LBits32 = 0) then Result.Bits := 64
  else if (LBits32 > 0) and (LBits64 > 0) then Result.Bits := 32;
  // hashes of function names
  SetLength(LSeen, 0);
  LHits := 0;
  I := AStart;
  while (I + 4 <= N) and (LHits < 200) do
  begin
    LValue := ABytes[I] or (Cardinal(ABytes[I + 1]) shl 8) or (Cardinal(ABytes[I + 2]) shl 16) or (Cardinal(ABytes[I + 3]) shl 24);
    // zero and tiny values are everywhere; a hash that is looked for must be above 16 bits
    if (LValue > $0000FFFF) and FindHash(LValue, LFirst) then
    begin
      LAlready := False;
      for K := 0 to High(LSeen) do
        if LSeen[K] = LValue then LAlready := True;
      if not LAlready then
      begin
        SetLength(LSeen, Length(LSeen) + 1);
        LSeen[High(LSeen)] := LValue;
        // all names that share this value are listed (the forms collide rarely); the first is the one that is shown
        SetLength(Result.Hashes, Length(Result.Hashes) + 1);
        Result.Hashes[High(Result.Hashes)].Offset := I;
        Result.Hashes[High(Result.Hashes)].Hash := LValue;
        Result.Hashes[High(Result.Hashes)].Module := GTable[LFirst].Module;
        Result.Hashes[High(Result.Hashes)].Name := GTable[LFirst].Name;
        Result.Hashes[High(Result.Hashes)].Form := GTable[LFirst].Form;
        Inc(LHits);
      end;
    end;
    Inc(I);
  end;
  if Length(Result.Hashes) >= 2 then
  begin
    AddSign(Result, Result.Hashes[0].Offset, 'Names Windows functions by hash', IntToStr(Length(Result.Hashes)) + ' different values match the hashes of known function names', 4);
  end
  else if Length(Result.Hashes) = 1 then
    AddSign(Result, Result.Hashes[0].Offset, 'One value matches the hash of a known function name', Result.Hashes[0].Name, 1);
  FindStackStrings(Result, ABytes, AStart);
  if Length(Result.StackStrings) > 0 then
    AddSign(Result, 0, 'Builds text on the stack', IntToStr(Length(Result.StackStrings)) + ' string(s) from push or byte move chains', 1);
  // PE files inside
  I := AStart;
  while (I + 64 < N) and (Length(Result.EmbeddedPe) < 10) do
  begin
    if (ABytes[I] = Ord('M')) and (ABytes[I + 1] = Ord('Z')) then
    begin
      J := Integer(ABytes[I + 60] or (Cardinal(ABytes[I + 61]) shl 8) or (Cardinal(ABytes[I + 62]) shl 16));
      if (J > 0) and (J < 4096) and (I + J + 4 <= N) and (ABytes[I + J] = Ord('P')) and (ABytes[I + J + 1] = Ord('E')) and (ABytes[I + J + 2] = 0) and (ABytes[I + J + 3] = 0) then
      begin
        SetLength(Result.EmbeddedPe, Length(Result.EmbeddedPe) + 1);
        Result.EmbeddedPe[High(Result.EmbeddedPe)] := I;
      end;
    end;
    Inc(I);
  end;
  // the verdict: a score that grows with the size of the file (a big file holds every short pattern by chance), and two different signs unless the score is high
  LDistinct := 0;
  for K := 0 to High(Result.Signs) do
    if Result.Signs[K].Weight > 0 then Inc(LDistinct);
  if N <= 65536 then LNeeded := 3 else if N <= 1048576 then LNeeded := 6 else LNeeded := 8;
  Result.LooksLikeShellcode := (Result.Score >= LNeeded) and ((LDistinct >= 2) or (Result.Score >= 6));
end;

function ShellcodeReportMd(const AFileName: string; const AReport: TShellReport): string;
var
  I: Integer;
  LBits: string;
begin
  if AReport.Bits = 32 then LBits := '32 bit' else if AReport.Bits = 64 then LBits := '64 bit' else LBits := 'not clear';
  Result := '# Code without a PE header: ' + AFileName + sLineBreak + sLineBreak +
    'Static reading of the bytes; nothing was run or emulated. The signs below are hints.' + sLineBreak + sLineBreak +
    'Score ' + IntToStr(AReport.Score) + ' (a small file is called shellcode from a score of 3 with two kinds of signs, a big one needs more): ' +
    IfThenText(AReport.LooksLikeShellcode, '**looks like shellcode**', 'no clear sign') + '. Bit width from the signs: ' + LBits + '.' + sLineBreak + sLineBreak;
  if Length(AReport.Signs) > 0 then
  begin
    Result := Result + '## Signs' + sLineBreak + sLineBreak + '| Offset | Sign | Detail | Weight |' + sLineBreak + '| --- | --- | --- | --- |' + sLineBreak;
    for I := 0 to High(AReport.Signs) do
      Result := Result + '| ' + HexOff(AReport.Signs[I].Offset) + ' | ' + AReport.Signs[I].Title + ' | ' + AReport.Signs[I].Detail + ' | ' + IntToStr(AReport.Signs[I].Weight) + ' |' + sLineBreak;
    Result := Result + sLineBreak;
  end;
  if Length(AReport.Hashes) > 0 then
  begin
    Result := Result + '## Function hashes' + sLineBreak + sLineBreak + '| Offset | Value | Function | Form |' + sLineBreak + '| --- | --- | --- | --- |' + sLineBreak;
    for I := 0 to High(AReport.Hashes) do
      Result := Result + '| ' + HexOff(AReport.Hashes[I].Offset) + ' | 0x' + IntToHex(AReport.Hashes[I].Hash, 8) + ' | ' + AReport.Hashes[I].Module + '!' + AReport.Hashes[I].Name + ' | ' + AReport.Hashes[I].Form + ' |' + sLineBreak;
    Result := Result + sLineBreak + 'A value that matches is a candidate: a 32 bit value can match a name by chance, which is rare for one hit and unlikely for several.' + sLineBreak + sLineBreak;
  end;
  if Length(AReport.StackStrings) > 0 then
  begin
    Result := Result + '## Strings built on the stack' + sLineBreak + sLineBreak;
    for I := 0 to High(AReport.StackStrings) do
      Result := Result + '- `' + AReport.StackStrings[I] + '`' + sLineBreak;
    Result := Result + sLineBreak;
  end;
  if Length(AReport.EmbeddedPe) > 0 then
  begin
    Result := Result + '## Programs inside' + sLineBreak + sLineBreak;
    for I := 0 to High(AReport.EmbeddedPe) do
      Result := Result + '- a PE header at ' + HexOff(AReport.EmbeddedPe[I]) + sLineBreak;
    Result := Result + sLineBreak;
  end;
end;

end.
