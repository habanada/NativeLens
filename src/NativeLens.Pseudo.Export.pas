// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Export;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The reading of a whole program, made for a reader that does not have the file (a person, or a language model): the routines of the program (not the run time library of the
// compiler), how sure each reading is, who calls whom, which texts which routine points to, which calls could not be named, and a list of the routines that are worth reading
// first. Everything is text; nothing here runs, loads or copies the file.
//
// The separation of the program from the run time library is a heuristic and is reported with its numbers: the program is everything up to the last place where several
// routines in a row do something that only a program does (they call imports that are not run time plumbing, or call through a pointer that the program filled in); routines
// that point to the texts of the run time library, and routines that do nothing, are left out. "routine-list.txt" lists every routine with its scope, so nothing is hidden.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF}, NativeLens.Pseudo.Lift, NativeLens.Pseudo.Index;

type
  TExportFile = record
    Name: string;
    Text: string;
  end;
  TExportFiles = TArray<TExportFile>;

  TAiExportOptions = record
    // the largest size of one routines-NN.pas
    PartSize: Integer;
    // True: every routine is "the program" (a Delphi file where the program was found by other means)
    EverythingIsProgram: Boolean;
    // a first-page warning (a file that unpacks itself ...), '' for none
    Warning: string;
    // the file name, hashes: for the header of the facts
    FileName: string;
    Sha256: string;
    Size: Int64;
    Kind: string;
  end;

  TAiExportResult = record
    Files: TExportFiles;
    Routines: Integer;
    ProgramRoutines: Integer;
    CountHigh, CountMedium, CountLow: Integer;
    UnnamedCalls: Integer;
    Resolvers: Integer;
    Summary: string;
  end;

function DefaultAiExportOptions: TAiExportOptions;
// ARecords: the records of the routines of the whole file, with Text. AImageBase / ABits for the header of the index.
function BuildAiExport(const ARecords: TRoutineRecords; const AImageBase: UInt64; const ABits: Integer; const AOptions: TAiExportOptions): TAiExportResult;
// "high", "medium", "low" from how much of the routine was read as statements and how many callees have no name
function RoutineConfidence(const ARecord: TRoutineRecord): string;
// the name that a routine is shown by: its own, or sub_<address>
function ExportRoutineName(const ARecord: TRoutineRecord): string;
// an import that the run time library of the compiler needs; the name without the module
function IsPlumbingImport(const AShortName: string): Boolean;
// a text that only the run time library of the compiler or the standard library points to
function IsLibraryText(const AText: string): Boolean;
// a text that is worth a second look (url, path, command, key word)
function IsTellingText(const AText: string): Boolean;
// What the constants and texts in a routine point to: the names of well known algorithms ("sha256 constants", "crc32 table", "base64 alphabet" ...), comma separated, '' for none.
// A constant is a hint, not a proof: the same number can mean something else.
function RoutineLabels(const ARecord: TRoutineRecord): string;
// A warning for the first page when the file unpacks itself: an executable section that has no bytes in the file but a large size in memory (the unpacker is all that can be read). '' if not.
function PackedHint(const ABytes: TBytes): string;

implementation

uses
  NativeLens.Delphi.Libraries;

// the name that a catalog of the run time library gave the routine is "Unit.Routine" of a unit that ships with Delphi
function NameIsOfLibraryUnit(const AName: string): Boolean;
var
  LDot: Integer;
begin
  LDot := LastDelimiter('.', AName);
  Result := (LDot > 1) and IsDelphiLibraryUnit(Copy(AName, 1, LDot - 1));
end;

function PackedHint(const ABytes: TBytes): string;
var
  LPe, LCount, LOptSize, LTable, I, LEmpty: Integer;
  LVirtual, LRaw: Cardinal;
  LFirst: Cardinal;

  function U16(const AOffset: Integer): Integer;
  begin
    Result := ABytes[AOffset] or (ABytes[AOffset + 1] shl 8);
  end;

  function U32(const AOffset: Integer): Cardinal;
  begin
    Result := Cardinal(ABytes[AOffset]) or (Cardinal(ABytes[AOffset + 1]) shl 8) or (Cardinal(ABytes[AOffset + 2]) shl 16) or (Cardinal(ABytes[AOffset + 3]) shl 24);
  end;

begin
  Result := '';
  if (Length(ABytes) < 256) or (ABytes[0] <> Ord('M')) or (ABytes[1] <> Ord('Z')) then
    Exit;
  LPe := Integer(U32($3C));
  if (LPe < 64) or (LPe + 24 > Length(ABytes)) or (ABytes[LPe] <> Ord('P')) or (ABytes[LPe + 1] <> Ord('E')) then
    Exit;
  LCount := U16(LPe + 6);
  LOptSize := U16(LPe + 20);
  LTable := LPe + 24 + LOptSize;
  LEmpty := 0;
  LFirst := 0;
  for I := 0 to LCount - 1 do
  begin
    if LTable + I * 40 + 40 > Length(ABytes) then
      Break;
    LVirtual := U32(LTable + I * 40 + 8);
    LRaw := U32(LTable + I * 40 + 16);
    // only a section that can run counts (0x20000000 = executable, 0x20 = code): an empty data section (bss, tls) is normal in every compiler
    if (LRaw = 0) and (LVirtual > $10000) and ((U32(LTable + I * 40 + 36) and $20000020) <> 0) then
    begin
      Inc(LEmpty);
      if LFirst = 0 then
        LFirst := LVirtual;
    end;
  end;
  if LEmpty > 0 then
    Result := 'an executable section has no bytes in the file but ' + IntToStr(LFirst div 1024) + ' KB in memory (' + IntToStr(LEmpty) +
      ' such, it holds code): the file probably unpacks itself when it runs, and only the unpacker is visible here';
end;

const
  // the imports that the start-up code and the run time library of a compiler use; a routine that calls only these says nothing about the program. A trailing * is a prefix.
  Plumbing: array[0..89] of string = (
    'EncodePointer', 'DecodePointer', 'InitializeCriticalSection*', 'DeleteCriticalSection', 'EnterCriticalSection', 'LeaveCriticalSection', 'Fls*', 'Tls*', 'Heap*',
    'GetProcessHeap', 'IsProcessorFeaturePresent', 'IsDebuggerPresent', 'SetUnhandledExceptionFilter', 'UnhandledExceptionFilter', 'GetStartupInfo*', 'GetModuleHandle*',
    'GetStdHandle', 'SetStdHandle', 'GetFileType', 'GetCPInfo', 'GetACP', 'GetOEMCP', 'IsValidCodePage', 'GetStringType*', 'LCMapString*', 'MultiByteToWideChar',
    'WideCharToMultiByte', 'GetEnvironmentStrings*', 'FreeEnvironmentStrings*', 'GetCommandLine*', 'QueryPerformanceCounter', 'QueryPerformanceFrequency',
    'GetSystemTimeAsFileTime', 'GetSystemTimePreciseAsFileTime', 'GetCurrentProcess', 'GetCurrentProcessId', 'GetCurrentThread', 'GetCurrentThreadId', 'GetLastError',
    'SetLastError', 'Rtl*', 'RaiseException', 'TerminateProcess', 'ExitProcess', 'Interlocked*', 'GetLocaleInfo*', 'EnumSystemLocales*', 'GetUserDefaultL*',
    'IsValidLocale*', 'GetTimeZoneInformation', 'FindFirstFileEx*', 'FindNextFile*', 'FindClose', 'SetFilePointerEx', 'GetConsole*', 'WriteConsole*', 'ReadConsole*',
    'WriteFile', 'ReadFile', 'CreateFileW', 'CloseHandle', 'SetEndOfFile', 'FlushFileBuffers', 'LoadLibraryExW', 'FreeLibrary', 'GetProcAddress', 'AcquireSRW*',
    'ReleaseSRW*', 'SleepConditionVariable*', 'WakeAllCondition*', 'InitOnce*', 'VirtualQuery', 'VirtualProtect', 'Sleep', 'GetTickCount', 'SetFilePointer',
    'GetSystemInfo', 'GetVersion*', 'OutputDebugString*', 'DebugBreak', '__acrt_iob_func', 'fflush', 'fprintf', 'terminate', 'free', 'malloc', 'memcpy', 'memset',
    '_invalid_parameter*', 'CompareString*');

  LibraryTexts: array[0..32] of string = (
    'HEAP CORRUPTION', 'CRT detected', 'runtime error', '_matherr', 'Microsoft Visual C++ Runtime', 'Assertion failed', 'DOMAIN error', 'SING error', 'TLOSS',
    'CorExitProcess', '%hs block', '_CrtDbg', 'has no image-section', 'VirtualQuery failed', 'VirtualProtect failed', 'Unknown pseudo relocation', 'GCC: ', '__mingw',
    'api-ms-', 'ext-ms-', 'FlsAlloc', 'InitializeCriticalSectionEx', 'EncodePointer', 'bad allocation', 'bad array new', 'string too long', 'vector too long',
    'invalid string position', 'unordered_map/set too long', 'ios_base::', 'std::', 'Unhandled exception', 'abort() has been called');

  TellingTexts: array[0..63] of string = (
    'http://', 'https://', '.exe', '.dll', '.php', '.onion', 'powershell', 'cmd.exe', 'cmd /c', '\Software\', '\Run', 'password', 'passwd', 'login', 'cookie', 'wallet',
    'chrome', 'firefox', 'edge', 'telegram', 'discord', 'token', 'select ', 'insert ', 'sqlite', 'base64', 'aes', 'rsa', 'ransom', 'encrypt', 'decrypt', '.enc', 'user-agent',
    'mutex', 'startup', 'schtasks', 'taskkill', 'net user', 'wmic', 'vssadmin', 'bcdedit', 'keylog', 'screenshot', 'clipboard', 'bitcoin', 'monero', 'stealer', 'botnet',
    'c2', 'beacon', 'inject', 'shellcode', 'payload', 'dropper', 'download', 'upload', 'exfil', 'victim', 'bank', 'crypto', 'vpn', 'steam', 'minecraft', 'roblox');

  // numbers that well known algorithms are made of: the text of the routine must hold one of them (written as the lifter writes numbers: $ and upper case hex)
  LabelNumbers: array[0..27] of string = (
    '$428A2F98=sha256 constants', '$6A09E667=sha256 start values', '$D76AA478=md5 constants', '$67452301=md5 / sha1 start values', '$5A827999=sha1 constants',
    '$EDB88320=crc32 (reflected polynomial)', '$04C11DB7=crc32 polynomial', '$9E3779B9=tea / xtea / golden ratio constant', '$61C88647=tea / golden ratio constant',
    '$243F6A88=blowfish / pi digits', '$9908B0DF=mersenne twister', '$6C078965=mersenne twister', '$85EBCA6B=murmur3 hash', '$C2B2AE35=murmur3 hash',
    '$811C9DC5=fnv-1 hash (32 bit)', '$CBF29CE484222325=fnv-1 hash (64 bit)', '$637C777B=aes s-box', '$C66363A5=aes tables', '$7B777C63=aes s-box',
    '$A56363C6=aes tables', '$EFCDAB89=md4 / md5 start values', '$C3D2E1F0=sha1 start values', '$510E527F=sha256 start values', '$9B05688C=sha256 start values',
    '$1F83D9AB=sha256 start values', '$5BE0CD19=sha256 start values', '$79CC4519=sm3 constants', '$3C6EF372=chacha / sha constants');

  LabelTexts: array[0..7] of string = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=base64 alphabet', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=base32 alphabet',
    'expand 32-byte k=chacha20 / salsa20 constant', 'expand 16-byte k=salsa20 constant', 'SQLite format 3=sqlite database', '-----BEGIN=pem text',
    '0123456789abcdef=hex digits (hex encoding)', 'This program cannot be run in DOS mode=a PE file in a string (dropper or loader)');

  // the number of routines in a row in which the evidence of a program must show up, and how many of them
  DensityWindow = 40;
  DensityNeeded = 3;
  SmallProgramEvidence = 40;
  // a pointer that more routines than this call through is the compiler's (the dispatcher of control flow guard), not a function that the program looked up
  CommonSlotUsers = 6;

function HexText(const AValue: UInt64): string;
begin
  Result := '0x' + UpperCase(IntToHex(AValue, 1));
end;

function ExportRoutineName(const ARecord: TRoutineRecord): string;
begin
  Result := ARecord.Name;
  if Result = '' then
    Result := 'sub_' + LowerCase(IntToHex(ARecord.Start, 1));
end;

function NameMatches(const AName, APattern: string): Boolean;
begin
  if (APattern <> '') and (APattern[Length(APattern)] = '*') then
    Result := Copy(AName, 1, Length(APattern) - 1) = Copy(APattern, 1, Length(APattern) - 1)
  else
    Result := AName = APattern;
end;

function IsPlumbingImport(const AShortName: string): Boolean;
var
  I: Integer;
  LName: string;
begin
  LName := AShortName;
  while (LName <> '') and (LName[1] = '_') do
    Delete(LName, 1, 1);
  Result := False;
  for I := Low(Plumbing) to High(Plumbing) do
    if NameMatches(LName, Plumbing[I]) or NameMatches(AShortName, Plumbing[I]) then
      Exit(True);
end;

function IsLibraryText(const AText: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := Low(LibraryTexts) to High(LibraryTexts) do
    if Pos(LibraryTexts[I], AText) > 0 then
      Exit(True);
end;

function IsTellingText(const AText: string): Boolean;
var
  I: Integer;
  LLower: string;
begin
  Result := False;
  LLower := LowerCase(AText);
  for I := Low(TellingTexts) to High(TellingTexts) do
    if Pos(TellingTexts[I], LLower) > 0 then
      Exit(True);
end;

function RoutineLabels(const ARecord: TRoutineRecord): string;
var
  I, P: Integer;
  LText, LKey, LLabel: string;
  LFound: TStringList;
begin
  Result := '';
  LFound := TStringList.Create;
  try
    LFound.Sorted := True;
    LFound.Duplicates := dupIgnore;
    // the numbers: the text of the routine is searched (hex numbers are written upper case with a $)
    LText := UpperCase(ARecord.Text);
    for I := Low(LabelNumbers) to High(LabelNumbers) do
    begin
      P := Pos('=', LabelNumbers[I]);
      LKey := UpperCase(Copy(LabelNumbers[I], 1, P - 1));
      LLabel := Copy(LabelNumbers[I], P + 1, MaxInt);
      if Pos(LKey, LText) > 0 then
        LFound.Add(LLabel);
    end;
    // a hash that is made of a multiplication and a start value: djb2 (5381 * 33 + c)
    if (Pos('$1505', LText) > 0) and ((Pos('* $21', LText) > 0) or (Pos('SHL 5 +', LText) > 0)) then
      LFound.Add('djb2 hash');
    // the instructions of the processor for AES, carry-less multiplication and SHA: the lifter keeps them as `{ asm: <address>  aesenc ... }` lines (no tables are needed for these, so no
    // constant shows up: measured in a Rust ransomware, 6 routines with aesenc, 18 small ones with aeskeygenassist, one with pclmulqdq)
    if (Pos(' AESENC', LText) > 0) or (Pos(' AESDEC', LText) > 0) then
      LFound.Add('aes-ni (hardware AES rounds)');
    if (Pos(' AESKEYGENASSIST', LText) > 0) or (Pos(' AESIMC', LText) > 0) then
      LFound.Add('aes-ni (hardware AES key schedule)');
    if Pos(' PCLMULQDQ', LText) > 0 then
      LFound.Add('pclmulqdq (carry-less multiplication: aes-gcm / crc)');
    if (Pos(' SHA256RNDS2', LText) > 0) or (Pos(' SHA1RNDS4', LText) > 0) then
      LFound.Add('sha-ni (hardware SHA)');
    // the texts
    for I := 0 to High(ARecord.Strings) do
      for P := Low(LabelTexts) to High(LabelTexts) do
      begin
        LKey := Copy(LabelTexts[P], 1, Pos('=', LabelTexts[P]) - 1);
        if Pos(LKey, ARecord.Strings[I]) > 0 then
          LFound.Add(Copy(LabelTexts[P], Pos('=', LabelTexts[P]) + 1, MaxInt));
      end;
    for I := 0 to LFound.Count - 1 do
    begin
      if I > 0 then
        Result := Result + ', ';
      Result := Result + LFound[I];
    end;
  finally
    LFound.Free;
  end;
end;

function DefaultAiExportOptions: TAiExportOptions;
begin
  Result := Default(TAiExportOptions);
  Result.PartSize := 150000;
end;

function RoutineConfidence(const ARecord: TRoutineRecord): string;
var
  LLines: Integer;
  LBad, LUnnamed: Double;
begin
  LLines := ARecord.Lines;
  if LLines < 1 then
    LLines := 1;
  LBad := (ARecord.AsmLines * 3 + ARecord.Gotos + ARecord.Undefined * 2 + ARecord.FlagsOpen * 2) / LLines;
  LUnnamed := ARecord.UnknownCalls / LLines;
  if (LBad <= 0.05) and (LUnnamed <= 0.15) then
    Result := 'high'
  else if (LBad <= 0.25) and (LUnnamed <= 0.4) then
    Result := 'medium'
  else
    Result := 'low';
end;

// the part of an import name after the module: "kernel32.CreateFileW" -> "CreateFileW"
function ShortImportName(const AName: string): string;
var
  P: Integer;
begin
  P := Pos('.', AName);
  if P > 0 then
    Result := Copy(AName, P + 1, MaxInt)
  else
    Result := AName;
end;

// An import that says something about what the program does. The functions of the C run time (strcpy, malloc, printf ...) are the compiler's library even when they are imported
// from a DLL; of them only the ones that start programs or open files count.
function IsTellingImport(const AName: string): Boolean;
var
  LModule, LFunction: string;
  P: Integer;
begin
  P := Pos('.', AName);
  if P = 0 then
    Exit(False);
  LModule := LowerCase(Copy(AName, 1, P - 1));
  LFunction := Copy(AName, P + 1, MaxInt);
  if (Copy(LModule, 1, 14) = 'api-ms-win-crt') or (LModule = 'msvcrt') or (LModule = 'ucrtbase') or (Copy(LModule, 1, 9) = 'vcruntime') or (Copy(LModule, 1, 8) = 'msvcp140') or
    (Copy(LModule, 1, 6) = 'msvcr1') or (Copy(LModule, 1, 6) = 'msvcp1') then
  begin
    while (LFunction <> '') and (LFunction[1] = '_') do
      Delete(LFunction, 1, 1);
    LFunction := LowerCase(LFunction);
    Exit((LFunction = 'system') or (LFunction = 'wsystem') or (Copy(LFunction, 1, 5) = 'popen') or (Copy(LFunction, 1, 6) = 'wpopen') or (Copy(LFunction, 1, 5) = 'spawn') or
      (Copy(LFunction, 1, 5) = 'wspawn') or (Copy(LFunction, 1, 4) = 'exec') or (Copy(LFunction, 1, 5) = 'wexec') or (LFunction = 'getenv') or (LFunction = 'putenv') or
      (LFunction = 'remove') or (LFunction = 'wremove') or (LFunction = 'rename') or (LFunction = 'wrename') or (LFunction = 'unlink') or (Copy(LFunction, 1, 5) = 'fopen') or
      (Copy(LFunction, 1, 6) = 'wfopen') or (LFunction = 'wfsopen') or (LFunction = 'fsopen'));
  end;
  Result := not IsPlumbingImport(LFunction);
end;

function IsNamedImportCall(const ACall: TLiftCall): Boolean;
begin
  Result := (ACall.Kind = 'import') and (Pos('.', ACall.Name) > 0) and (ACall.NameSource <> NameNone);
end;

function IsUnnamedPointerCall(const ACall: TLiftCall): Boolean;
begin
  Result := ((ACall.Kind = 'slot') or (ACall.Kind = 'indirect') or (ACall.Kind = 'virtual')) and (ACall.NameSource = NameNone);
end;

// sorts the index array by the Start of the records
procedure SortByStart(const ARecords: TRoutineRecords; var AOrder: TArray<Integer>);
var
  I, J, LKey: Integer;
begin
  // the records come mostly sorted: an insertion sort that starts from the end is cheap
  for I := 1 to High(AOrder) do
  begin
    LKey := AOrder[I];
    J := I - 1;
    while (J >= 0) and (ARecords[AOrder[J]].Start > ARecords[LKey].Start) do
    begin
      AOrder[J + 1] := AOrder[J];
      Dec(J);
    end;
    AOrder[J + 1] := LKey;
  end;
end;

function FindStart(const ARecords: TRoutineRecords; const AOrder: TArray<Integer>; const AStart: UInt64): Integer;
var
  L, H, M: Integer;
begin
  Result := -1;
  L := 0;
  H := High(AOrder);
  while L <= H do
  begin
    M := (L + H) div 2;
    if ARecords[AOrder[M]].Start = AStart then
      Exit(AOrder[M]);
    if ARecords[AOrder[M]].Start < AStart then
      L := M + 1
    else
      H := M - 1;
  end;
end;

procedure AddFile(var AFiles: TExportFiles; const AName, AText: string);
begin
  SetLength(AFiles, Length(AFiles) + 1);
  AFiles[High(AFiles)].Name := AName;
  AFiles[High(AFiles)].Text := AText;
end;

function IsWideString(const ARecord: TRoutineRecord; const AText: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 0 to High(ARecord.WideStrings) do
    if ARecord.WideStrings[I] = AText then
      Exit(True);
end;

function OneLine(const AText: string; const AMax: Integer): string;
begin
  Result := StringReplace(StringReplace(StringReplace(AText, #13, ' ', [rfReplaceAll]), #10, ' ', [rfReplaceAll]), #9, ' ', [rfReplaceAll]);
  if Length(Result) > AMax then
    Result := Copy(Result, 1, AMax) + '...';
end;

function Join(const AList: TStringList; const ASeparator: string; const AMax: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to AList.Count - 1 do
  begin
    if I >= AMax then
    begin
      Result := Result + ASeparator + '...';
      Break;
    end;
    if I > 0 then
      Result := Result + ASeparator;
    Result := Result + AList[I];
  end;
end;

function NewSortedList: TStringList;
begin
  Result := TStringList.Create;
  Result.Sorted := True;
  Result.Duplicates := dupIgnore;
  Result.CaseSensitive := True;
end;

function BuildAiExport(const ARecords: TRoutineRecords; const AImageBase: UInt64; const ABits: Integer; const AOptions: TAiExportOptions): TAiExportResult;
var
  LOrder: TArray<Integer>;
  LLibrary, LEvidence, LApp, LKbKeep, LNameLib: TArray<Boolean>;
  LCalledBy: TArray<TStringList>;
  LSlotUsers: TStringList;
  LI, LJ, LK, LIdx, LTarget, LLast, LWindowSum, LTotalEvidence, LCount: Integer;
  LRec: TRoutineRecord;
  LName, LText, LLine, LConf: string;
  LKnown: TStringList;
  LAppRecords: TRoutineRecords;
  LParts: TStringList;
  LBlock, LCurrent: string;
  LPartNo: Integer;
  LFileList, LCallgraph, LUnresolved, LImportsCalled, LTelling, LTriage: TStringList;
  LXref: TStringList;
  LScore: TArray<Integer>;
  LRank: TArray<Integer>;
  LCalls: TStringList;
  LInner, LImports, LDyn, LTexts: TStringList;
  LTmp: Integer;
  LPos: Integer;
  LResolvers: TStringList;
  LImportCounts: TStringList;
  LUnnamedTotal: Integer;
  LAny: Boolean;
  LMember: TStringList;
  LHeader: string;
  LImportName: string;
begin
  Result := Default(TAiExportResult);
  Result.Routines := Length(ARecords);
  SetLength(LOrder, Length(ARecords));
  for LI := 0 to High(LOrder) do
    LOrder[LI] := LI;
  SortByStart(ARecords, LOrder);

  // which routine is library text, which does something that only a program does
  SetLength(LLibrary, Length(ARecords));
  SetLength(LEvidence, Length(ARecords));
  SetLength(LApp, Length(ARecords));
  LSlotUsers := NewSortedList;
  try
    for LI := 0 to High(ARecords) do
    begin
      LKnown := NewSortedList;
      try
        for LJ := 0 to High(ARecords[LI].Calls) do
          if (ARecords[LI].Calls[LJ].Kind = 'slot') and (ARecords[LI].Calls[LJ].NameSource = NameNone) then
            LKnown.Add(ARecords[LI].Calls[LJ].Name);
        for LJ := 0 to LKnown.Count - 1 do
        begin
          LPos := LSlotUsers.IndexOf(LKnown[LJ]);
          if LPos < 0 then
            LSlotUsers.AddObject(LKnown[LJ], TObject(NativeInt(1)))
          else
            LSlotUsers.Objects[LPos] := TObject(NativeInt(NativeInt(LSlotUsers.Objects[LPos]) + 1));
        end;
      finally
        LKnown.Free;
      end;
    end;
    // a match of the knowledge base counts only inside a run: the units of the library lie one behind the other, so a routine of the library has
    // another match within two places before or after it; a lone match is more likely a routine of the program that looks the same (a property setter)
    // a routine that a catalog names as a routine of a library unit counts only inside a run too (a catalog name is a guess; a routine of the program can have the same bytes)
    SetLength(LNameLib, Length(ARecords));
    for LI := 0 to High(LOrder) do
    begin
      LNameLib[LOrder[LI]] := False;
      if (ARecords[LOrder[LI]].NameSource = NameCatalog) and NameIsOfLibraryUnit(ARecords[LOrder[LI]].Name) then
        for LK := LI - 2 to LI + 2 do
          if (LK <> LI) and (LK >= 0) and (LK <= High(LOrder)) and (ARecords[LOrder[LK]].NameSource = NameCatalog) and NameIsOfLibraryUnit(ARecords[LOrder[LK]].Name) then
            LNameLib[LOrder[LI]] := True;
    end;
    SetLength(LKbKeep, Length(ARecords));
    for LI := 0 to High(LOrder) do
    begin
      LKbKeep[LOrder[LI]] := False;
      if ARecords[LOrder[LI]].KbLibrary then
        for LK := LI - 2 to LI + 2 do
          if (LK <> LI) and (LK >= 0) and (LK <= High(LOrder)) and ARecords[LOrder[LK]].KbLibrary then
            LKbKeep[LOrder[LI]] := True;
    end;
    for LI := 0 to High(ARecords) do
    begin
      LRec := ARecords[LI];
      for LJ := 0 to High(LRec.Strings) do
        if IsLibraryText(LRec.Strings[LJ]) then
          LLibrary[LI] := True;
      for LJ := 0 to High(LRec.Calls) do
      begin
        if IsNamedImportCall(LRec.Calls[LJ]) and IsTellingImport(LRec.Calls[LJ].Name) then
          LEvidence[LI] := True;
        if (LRec.Calls[LJ].Kind = 'slot') and (LRec.Calls[LJ].NameSource = NameNone) then
        begin
          LPos := LSlotUsers.IndexOf(LRec.Calls[LJ].Name);
          if (LPos >= 0) and (NativeInt(LSlotUsers.Objects[LPos]) <= CommonSlotUsers) then
            LEvidence[LI] := True;
        end;
      end;
      // the bytes are a routine of the library (knowledge base); also in a program that was cut down to the code behind its last library unit
      // (generic instances of the library are linked after the units of the program)
      if LKbKeep[LI] or LNameLib[LI] then
        LLibrary[LI] := True;
      if LLibrary[LI] then
        LEvidence[LI] := False;
    end;
  finally
    LSlotUsers.Free;
  end;

  // the program: up to the last place where the evidence is dense
  LTotalEvidence := 0;
  for LI := 0 to High(LEvidence) do
    if LEvidence[LI] then
      Inc(LTotalEvidence);
  LLast := -1;
  if AOptions.EverythingIsProgram then
    LLast := High(LOrder)
  else if LTotalEvidence <= SmallProgramEvidence then
  begin
    for LI := 0 to High(LOrder) do
      if LEvidence[LOrder[LI]] then
        LLast := LI;
  end
  else
    for LI := 0 to High(LOrder) do
    begin
      LWindowSum := 0;
      for LJ := LI to LI + DensityWindow - 1 do
        if (LJ <= High(LOrder)) and LEvidence[LOrder[LJ]] then
          Inc(LWindowSum);
      if LWindowSum >= DensityNeeded then
        for LJ := LI + DensityWindow - 1 downto LI do
          if (LJ <= High(LOrder)) and LEvidence[LOrder[LJ]] then
          begin
            if LJ > LLast then
              LLast := LJ;
            Break;
          end;
    end;
  for LI := 0 to High(LOrder) do
  begin
    LIdx := LOrder[LI];
    LApp[LIdx] := (LI <= LLast) and not LLibrary[LIdx];
    // a routine that only jumps somewhere else says nothing
    if LApp[LIdx] and not AOptions.EverythingIsProgram and (ARecords[LIdx].Lines <= 4) and (Length(ARecords[LIdx].Calls) = 0) and (Length(ARecords[LIdx].Strings) = 0) then
      LApp[LIdx] := False;
  end;

  // the records of the program, sorted, and who calls them
  SetLength(LAppRecords, 0);
  for LI := 0 to High(LOrder) do
    if LApp[LOrder[LI]] then
    begin
      SetLength(LAppRecords, Length(LAppRecords) + 1);
      LAppRecords[High(LAppRecords)] := ARecords[LOrder[LI]];
    end;
  Result.ProgramRoutines := Length(LAppRecords);
  SetLength(LCalledBy, Length(LAppRecords));
  for LI := 0 to High(LCalledBy) do
    LCalledBy[LI] := NewSortedList;
  try
    // LAppRecords is sorted by start: a binary search finds the target
    for LI := 0 to High(LAppRecords) do
      for LJ := 0 to High(LAppRecords[LI].Calls) do
        if LAppRecords[LI].Calls[LJ].Target <> 0 then
        begin
          LTarget := -1;
          LK := 0;
          LPos := High(LAppRecords);
          while LK <= LPos do
          begin
            LTmp := (LK + LPos) div 2;
            if LAppRecords[LTmp].Start = LAppRecords[LI].Calls[LJ].Target then
            begin
              LTarget := LTmp;
              Break;
            end;
            if LAppRecords[LTmp].Start < LAppRecords[LI].Calls[LJ].Target then
              LK := LTmp + 1
            else
              LPos := LTmp - 1;
          end;
          if LTarget >= 0 then
            LCalledBy[LTarget].Add(ExportRoutineName(LAppRecords[LI]));
        end;

    // ----------------------------------------------------------------------------------- the texts in parts
    LParts := TStringList.Create;
    try
      LCurrent := '';
      for LI := 0 to High(LAppRecords) do
      begin
        LRec := LAppRecords[LI];
        LCalls := LCalledBy[LI];
        LBlock := '// ===== ' + ExportRoutineName(LRec) + '  ' + HexText(LRec.Start) + ' .. ' + HexText(LRec.Stop) + '  confidence: ' + RoutineConfidence(LRec) +
          '  callers: ';
        if LCalls.Count = 0 then
          LBlock := LBlock + 'none among the routines of the program'
        else
          LBlock := LBlock + Join(LCalls, ', ', 12);
        LText := RoutineLabels(LRec);
        if LText <> '' then
          LBlock := LBlock + '  looks like: ' + LText;
        LBlock := LBlock + #10 + StringReplace(LRec.Text, #13#10, #10, [rfReplaceAll]) + #10;
        if (LCurrent <> '') and (Length(LCurrent) + Length(LBlock) > AOptions.PartSize) then
        begin
          LParts.Add(LCurrent);
          LCurrent := '';
        end;
        LCurrent := LCurrent + LBlock;
      end;
      if LCurrent <> '' then
        LParts.Add(LCurrent);
      for LPartNo := 0 to LParts.Count - 1 do
        AddFile(Result.Files, 'routines-' + Format('%.2d', [LPartNo + 1]) + '.pas', LParts[LPartNo]);
    finally
      LParts.Free;
    end;

    // ----------------------------------------------------------------------------------- routine list (every routine)
    LFileList := TStringList.Create;
    try
      LFileList.Add('# every routine of the file: address, bytes, scope (program = in routines-NN.pas, library = run time of the compiler or too small to say anything), confidence, calls, strings, looks like');
      for LI := 0 to High(LOrder) do
      begin
        LRec := ARecords[LOrder[LI]];
        if LApp[LOrder[LI]] then
          LText := 'program'
        else
          LText := 'library';
        LFileList.Add(HexText(LRec.Start) + #9 + IntToStr(Int64(LRec.Stop) - Int64(LRec.Start)) + #9 + LText + #9 + RoutineConfidence(LRec) + #9 + 'calls ' +
          IntToStr(Length(LRec.Calls)) + #9 + 'strings ' + IntToStr(Length(LRec.Strings)) + #9 + RoutineLabels(LRec));
      end;
      AddFile(Result.Files, 'routine-list.txt', LFileList.Text);
    finally
      LFileList.Free;
    end;

    // ----------------------------------------------------------------------------------- call graph, unresolved calls, imports, strings
    LCallgraph := TStringList.Create;
    LUnresolved := TStringList.Create;
    LImportsCalled := TStringList.Create;
    LXref := NewSortedList;
    LResolvers := TStringList.Create;
    LImportCounts := TStringList.Create;
    LImportCounts.Sorted := True;
    LImportCounts.Duplicates := dupIgnore;
    try
      LCallgraph.Add('# routine -> routines of the program that it calls; then the imports it calls; then who calls it');
      LUnresolved.Add('# calls that have no name: ICall = through a register or memory, Call_<address> = through a data slot (often a pointer that the program fills in at run time)');
      LUnnamedTotal := 0;
      for LI := 0 to High(LAppRecords) do
      begin
        LRec := LAppRecords[LI];
        LName := ExportRoutineName(LRec);
        LInner := NewSortedList;
        LImports := NewSortedList;
        LDyn := NewSortedList;
        try
          LLast := 0;
          for LJ := 0 to High(LRec.Calls) do
          begin
            if LRec.Calls[LJ].Target <> 0 then
            begin
              LK := 0;
              LPos := High(LAppRecords);
              while LK <= LPos do
              begin
                LTmp := (LK + LPos) div 2;
                if LAppRecords[LTmp].Start = LRec.Calls[LJ].Target then
                begin
                  LInner.Add(ExportRoutineName(LAppRecords[LTmp]));
                  Break;
                end;
                if LAppRecords[LTmp].Start < LRec.Calls[LJ].Target then
                  LK := LTmp + 1
                else
                  LPos := LTmp - 1;
              end;
            end;
            if IsNamedImportCall(LRec.Calls[LJ]) then
            begin
              LImports.Add(LRec.Calls[LJ].Name);
              LImportName := LRec.Calls[LJ].Name;
              LPos := LImportCounts.IndexOf(LImportName);
              if LPos < 0 then
                LImportCounts.AddObject(LImportName, TObject(NativeInt(1)))
              else
                LImportCounts.Objects[LPos] := TObject(NativeInt(NativeInt(LImportCounts.Objects[LPos]) + 1));
              if ShortImportName(LImportName) = 'GetProcAddress' then
                if LResolvers.IndexOf(LName) < 0 then
                  LResolvers.Add(LName);
            end;
            if IsUnnamedPointerCall(LRec.Calls[LJ]) then
            begin
              LDyn.Add(LRec.Calls[LJ].Name);
              Inc(LUnnamedTotal);
            end;
          end;
          LCallgraph.Add(LName + ' [' + HexText(LRec.Start) + ', ' + RoutineConfidence(LRec) + ']');
          if LInner.Count > 0 then
            LCallgraph.Add('  calls routines: ' + Join(LInner, ', ', 40))
          else
            LCallgraph.Add('  calls routines: -');
          if LImports.Count > 0 then
            LCallgraph.Add('  calls imports : ' + Join(LImports, ', ', 40))
          else
            LCallgraph.Add('  calls imports : -');
          if LCalledBy[LI].Count > 0 then
            LCallgraph.Add('  called by     : ' + Join(LCalledBy[LI], ', ', 40))
          else
            LCallgraph.Add('  called by     : -');
          if LDyn.Count > 0 then
            LUnresolved.Add(LName + ' [' + HexText(LRec.Start) + ']: ' + IntToStr(LDyn.Count) + ' unnamed call target(s): ' + Join(LDyn, ', ', 12));
        finally
          LInner.Free;
          LImports.Free;
          LDyn.Free;
        end;
        // the strings
        for LJ := 0 to High(LRec.Strings) do
        begin
          if IsWideString(LRec, LRec.Strings[LJ]) then
            LText := 'wide' + #9 + OneLine(LRec.Strings[LJ], 300)
          else
            LText := 'ascii' + #9 + OneLine(LRec.Strings[LJ], 300);
          LPos := LXref.IndexOf(LText);
          if LPos < 0 then
            LPos := LXref.AddObject(LText, NewSortedList);
          TStringList(LXref.Objects[LPos]).Add(LName);
        end;
      end;
      LUnresolved.Add('');
      if LResolvers.Count > 0 then
        LUnresolved.Add('# routines that call GetProcAddress (they look up functions at run time): ' + Join(LResolvers, ', ', 30))
      else
        LUnresolved.Add('# routines that call GetProcAddress (they look up functions at run time): none');
      LUnresolved.Add('# unnamed call targets in the routines of the program: ' + IntToStr(LUnnamedTotal));
      Result.UnnamedCalls := LUnnamedTotal;
      Result.Resolvers := LResolvers.Count;
      AddFile(Result.Files, 'callgraph.txt', LCallgraph.Text);
      AddFile(Result.Files, 'unresolved.txt', LUnresolved.Text);

      // imports: by number of call sites, most first (a simple selection sort on the counts)
      LImportsCalled.Add('# import<TAB>number of call sites in the routines of the program');
      SetLength(LRank, LImportCounts.Count);
      for LI := 0 to High(LRank) do
        LRank[LI] := LI;
      for LI := 0 to High(LRank) - 1 do
        for LJ := LI + 1 to High(LRank) do
          if NativeInt(LImportCounts.Objects[LRank[LJ]]) > NativeInt(LImportCounts.Objects[LRank[LI]]) then
          begin
            LTmp := LRank[LI];
            LRank[LI] := LRank[LJ];
            LRank[LJ] := LTmp;
          end;
      for LI := 0 to High(LRank) do
        LImportsCalled.Add(LImportCounts[LRank[LI]] + #9 + IntToStr(NativeInt(LImportCounts.Objects[LRank[LI]])));
      AddFile(Result.Files, 'imports-called.txt', LImportsCalled.Text);

      LTelling := TStringList.Create;
      try
        LTelling.Add('# strings of the program that look telling (urls, paths, commands, key words), with the routines that point to them');
        for LI := 0 to LXref.Count - 1 do
        begin
          LText := Copy(LXref[LI], Pos(#9, LXref[LI]) + 1, MaxInt);
          if IsTellingText(LText) then
            LTelling.Add(LXref[LI] + #9 + Join(TStringList(LXref.Objects[LI]), ', ', 12));
        end;
        AddFile(Result.Files, 'telling-strings.txt', LTelling.Text);
      finally
        LTelling.Free;
      end;
      LMember := TStringList.Create;
      try
        LMember.Add('# kind<TAB>text<TAB>routines of the program that point to it');
        for LI := 0 to LXref.Count - 1 do
          LMember.Add(LXref[LI] + #9 + Join(TStringList(LXref.Objects[LI]), ', ', 12));
        AddFile(Result.Files, 'string-xrefs.txt', LMember.Text);
      finally
        LMember.Free;
      end;

      // --------------------------------------------------------------------------------- triage: where to start
      SetLength(LScore, Length(LAppRecords));
      for LI := 0 to High(LAppRecords) do
      begin
        LRec := LAppRecords[LI];
        LTmp := 0;
        LImports := NewSortedList;
        LDyn := NewSortedList;
        try
          for LJ := 0 to High(LRec.Calls) do
          begin
            if IsNamedImportCall(LRec.Calls[LJ]) and IsTellingImport(LRec.Calls[LJ].Name) then
              LImports.Add(LRec.Calls[LJ].Name);
            if IsUnnamedPointerCall(LRec.Calls[LJ]) then
              LDyn.Add(LRec.Calls[LJ].Name);
          end;
          LTmp := LImports.Count * 3 + LDyn.Count * 2;
          if RoutineLabels(LRec) <> '' then
            Inc(LTmp, 6);
        finally
          LImports.Free;
          LDyn.Free;
        end;
        for LJ := 0 to High(LRec.Strings) do
          if IsTellingText(LRec.Strings[LJ]) then
            Inc(LTmp, 4);
        LScore[LI] := LTmp;
      end;
      SetLength(LRank, Length(LAppRecords));
      for LI := 0 to High(LRank) do
        LRank[LI] := LI;
      // the best 60 by score (selection; the order of equal scores stays the order of the addresses)
      LCount := 60;
      if LCount > Length(LRank) then
        LCount := Length(LRank);
      for LI := 0 to LCount - 1 do
      begin
        LPos := LI;
        for LJ := LI + 1 to High(LRank) do
          if LScore[LRank[LJ]] > LScore[LRank[LPos]] then
            LPos := LJ;
        LTmp := LRank[LI];
        LRank[LI] := LRank[LPos];
        LRank[LPos] := LTmp;
      end;
      LTriage := TStringList.Create;
      try
        LTriage.Add('# Where to start reading');
        LTriage.Add('');
        LTriage.Add('The routines of the program that do the most system work or point to telling texts. Score = 3 per import that is not run time plumbing, 2 per call through ' +
          'a pointer without a name, 4 per telling text. A heuristic, not a verdict.');
        LTriage.Add('');
        for LI := 0 to LCount - 1 do
        begin
          LJ := LRank[LI];
          if LScore[LJ] = 0 then
            Break;
          LRec := LAppRecords[LJ];
          LTriage.Add('## ' + ExportRoutineName(LRec) + '  ' + HexText(LRec.Start) + '  (score ' + IntToStr(LScore[LJ]) + ', confidence ' + RoutineConfidence(LRec) + ')');
          LImports := NewSortedList;
          LDyn := NewSortedList;
          LTexts := TStringList.Create;
          try
            for LK := 0 to High(LRec.Calls) do
            begin
              if IsNamedImportCall(LRec.Calls[LK]) and IsTellingImport(LRec.Calls[LK].Name) then
                LImports.Add(LRec.Calls[LK].Name);
              if IsUnnamedPointerCall(LRec.Calls[LK]) then
                LDyn.Add(LRec.Calls[LK].Name);
            end;
            for LK := 0 to High(LRec.Strings) do
              if IsTellingText(LRec.Strings[LK]) then
                LTexts.Add(OneLine(LRec.Strings[LK], 80));
            if LImports.Count > 0 then
              LTriage.Add('- imports: ' + Join(LImports, ', ', 14));
            if LDyn.Count > 0 then
              LTriage.Add('- calls through pointers without a name: ' + IntToStr(LDyn.Count) + ' (' + Join(LDyn, ', ', 6) + ')');
            if LTexts.Count > 0 then
              LTriage.Add('- texts: ' + Join(LTexts, ' | ', 6));
            if LCalledBy[LJ].Count > 0 then
              LTriage.Add('- called by: ' + Join(LCalledBy[LJ], ', ', 6));
            if RoutineLabels(LRec) <> '' then
              LTriage.Add('- looks like: ' + RoutineLabels(LRec));
          finally
            LImports.Free;
            LDyn.Free;
            LTexts.Free;
          end;
          LTriage.Add('');
        end;
        AddFile(Result.Files, 'triage.md', LTriage.Text);
      finally
        LTriage.Free;
      end;
    finally
      for LI := 0 to LXref.Count - 1 do
        LXref.Objects[LI].Free;
      LXref.Free;
      LCallgraph.Free;
      LUnresolved.Free;
      LImportsCalled.Free;
      LResolvers.Free;
      LImportCounts.Free;
    end;
  finally
    for LI := 0 to High(LCalledBy) do
      LCalledBy[LI].Free;
  end;

  // the index of the routines of the program
  LHeader := IndexHeaderJson('', AImageBase, ABits, 'routines of the program', IntToStr(Length(LAppRecords)) + ' of ' + IntToStr(Length(ARecords)) + ' routines', '', Length(LAppRecords));
  LinkCallers(LAppRecords);
  AddFile(Result.Files, 'index.jsonl', IndexJsonLines(LHeader, LAppRecords));

  for LI := 0 to High(LAppRecords) do
  begin
    LConf := RoutineConfidence(LAppRecords[LI]);
    if LConf = 'high' then
      Inc(Result.CountHigh)
    else if LConf = 'medium' then
      Inc(Result.CountMedium)
    else
      Inc(Result.CountLow);
  end;
  Result.Summary := IntToStr(Length(LAppRecords)) + ' of ' + IntToStr(Length(ARecords)) + ' routines are the program (confidence high ' + IntToStr(Result.CountHigh) + ', medium ' +
    IntToStr(Result.CountMedium) + ', low ' + IntToStr(Result.CountLow) + '); ' + IntToStr(Result.UnnamedCalls) + ' call targets have no name; ' + IntToStr(Result.Resolvers) +
    ' routine(s) call GetProcAddress';

  // facts and the note for the reader
  LMember := TStringList.Create;
  try
    LMember.Add('file name: ' + AOptions.FileName);
    if AOptions.Sha256 <> '' then
      LMember.Add('sha256: ' + AOptions.Sha256);
    if AOptions.Size > 0 then
      LMember.Add('size: ' + IntToStr(AOptions.Size) + ' bytes');
    if AOptions.Kind <> '' then
      LMember.Add('kind: ' + AOptions.Kind);
    LMember.Add('reading: ' + Result.Summary);
    LMember.Add('left out: ' + IntToStr(Length(ARecords) - Length(LAppRecords)) + ' routines (run time library of the compiler, routines that only jump); see routine-list.txt');
    if AOptions.Warning <> '' then
      LMember.Add('WARNING: ' + AOptions.Warning);
    AddFile(Result.Files, 'facts.txt', LMember.Text);
  finally
    LMember.Free;
  end;
  AddFile(Result.Files, 'README.md',
    '# Static reading of one program' + #10 + #10 +
    'The file was only read as bytes. It was not run, and it is not part of this folder.' + #10 + #10 +
    '* `routines-NN.pas` - pseudo-Pascal made from the machine code by NativeLens. It is **a reading, not the source**: the types are Integer or Int64, the names are registers and ' +
    'stack slots, imports and strings are named when the file says so. `{ asm: ... }` lines are instructions that were not turned into statements. `goto` marks flow that was ' +
    'not turned into loops or ifs. The trailing comment of a statement is the address of its instruction. The header of each routine says how well it was read (confidence).' + #10 +
    '* `triage.md` - where to start. `callgraph.txt`, `string-xrefs.txt`, `telling-strings.txt`, `unresolved.txt`, `imports-called.txt`, `routine-list.txt`, `index.jsonl` - the same facts as lists.' + #10 +
    '* `facts.txt` - hash, size and the numbers of the run.' + #10 + #10 +
    '**Only the routines of the program are in the text**: the run time library of the compiler is recognised by its texts and by the functions it calls, and left out (the number ' +
    'is in `facts.txt`, every routine is in `routine-list.txt`). A behaviour that is not in the text is not proven absent. `unresolved.txt` lists the calls that have no name; a ' +
    'program that looks up its functions at run time shows many of them, and then the names of the functions it uses are not visible here.' + #10 + #10 +
    'Question for the reader: what does this program do, which parts are certain from this text, and what would you need to see to be sure?' + #10);
end;

end.
