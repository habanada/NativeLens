unit NativeLens.EmuAdv.Windows;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}{$R+}{$Q-}

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TEmuWinRead = function(AAddress: UInt64): Cardinal of object;
  TEmuWinWrite = procedure(AAddress: UInt64; AValue: Cardinal) of object;
  TEmuWinCheck = procedure(AAddress: UInt64; ASize: Integer; AWrite: Boolean) of object;
  TEmuWinAlloc = function(ASize: UInt64): UInt64 of object;
  TEmuWinLimit = procedure(const AReason: string) of object;
  TEmuWinArgs = array[0..11] of UInt64;
  TEmuWinFile = record
    Path: string;
    Data: TBytes;
    Attributes: Cardinal;
    Active, PendingDelete: Boolean;
  end;
  TEmuWinValue = record
    Name: string;
    Kind: Cardinal;
    Data: TBytes;
  end;
  TEmuWinKey = record
    Path: string;
    Values: TArray<TEmuWinValue>;
    Active: Boolean;
  end;
  TEmuWinModule = record
    Name, Path: string;
    Base, Alias: UInt64;
    Size: Cardinal;
  end;
  TEmuWinHandle = record
    Kind, Item, Cursor: Integer;
    Position: Int64;
    Access, Share, Flags: Cardinal;
    Active: Boolean;
    Items: TArray<Integer>;
    Modules: TArray<TEmuWinModule>;
  end;
  TEmuWinEnvironment = record
    Name, Value: string;
  end;
  TEmuWinEnvironmentBlock = record
    Address: UInt64;
    Wide, Active: Boolean;
  end;
  TEmuWindows = class
  private
    FRead: TEmuWinRead;
    FWrite: TEmuWinWrite;
    FCheck: TEmuWinCheck;
    FAlloc: TEmuWinAlloc;
    FLimit: TEmuWinLimit;
    FFiles: TArray<TEmuWinFile>;
    FKeys: TArray<TEmuWinKey>;
    FHandles: TArray<TEmuWinHandle>;
    FModules: TArray<TEmuWinModule>;
    FEnv: TArray<TEmuWinEnvironment>;
    FEnvBlocks: TArray<TEmuWinEnvironmentBlock>;
    FCwd: string;
    FPointerBytes: Integer;
    FOperation: string;
    FUsed, FMaximum: UInt64;
    function ReadValue(AAddress: UInt64; ASize: Integer): UInt64;
    procedure WriteValue(AAddress: UInt64; ASize: Integer; AValue: UInt64);
    function ReadText(AAddress: UInt64; AWide: Boolean): string;
    procedure WriteText(AAddress: UInt64; const AText: string; AWide: Boolean);
    procedure Zero(AAddress: UInt64; ASize: Integer);
    function ReadData(AAddress: UInt64; ASize: Integer): TBytes;
    procedure WriteData(AAddress: UInt64; const AData: TBytes);
    procedure Budget(AOld, ANew: UInt64);
    function PathOf(const AText: string): string;
    function FindFile(const APath: string): Integer;
    function AddFile(const APath: string; AAttributes: Cardinal; const AData: TBytes): Integer;
    function FindKey(const APath: string): Integer;
    function AddKey(const APath: string): Integer;
    function FindValue(AKey: Integer; const AName: string): Integer;
    function NewHandle(AKind, AItem: Integer; AAccess: Cardinal = 0): UInt64;
    function HandleIndex(AHandle: UInt64; AKind: Integer = 0): Integer;
    function KeyIndex(AHandle: UInt64; ARights: Cardinal; out AError: Cardinal): Integer;
    function HasOpenFile(AFile: Integer; ADelete: Boolean): Boolean;
    function EnvIndex(const AName: string): Integer;
    procedure SetEnv(const AName, AValue: string);
    function Expand(const AText: string): string;
    function IsProcess(AHandle: UInt64): Boolean;
    procedure FindData(AAddress: UInt64; AFile: Integer; AWide: Boolean);
    function FileApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
    function RegistryApi(const AName: string; const A: TEmuWinArgs): UInt64;
    function ProcessApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
    function EnvironmentApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
  public
    constructor Create(AIs64: Boolean; ARead: TEmuWinRead; AWrite: TEmuWinWrite; ACheck: TEmuWinCheck; AAlloc: TEmuWinAlloc; ALimit: TEmuWinLimit; AMaximum: UInt64; const AFile: TBytes; ABase: UInt64; AImageSize: Cardinal);
    procedure AddModule(const AName: string; ABase: UInt64; ASize: Cardinal);
    property Operation: string read FOperation;
    property BudgetedBytes: UInt64 read FUsed;
    procedure SetMemoryBudget(AMaximum: UInt64);
    function IsFileHandle(AHandle: UInt64): Boolean;
    function Dispatch(const AModule, AName: string; const AArgs: TEmuWinArgs; var ALastError: Cardinal; out AResult: UInt64): Boolean;
  end;

function EmuWindowsApiArgs(const AModule, AName: string; AIs64: Boolean): Integer;
function EmuWindowsExports(const AModule: string): string;

implementation

const
  HandleBase = $31000000;
  hkFile = 1;
  hkFind = 2;
  hkKey = 3;
  hkSnapshot = 4;
  hkProcess = 5;
  GuestPid = 1000;
  MaxObjects = 4096;
  FileTimeValue: UInt64 = 133485408000000000;
  Cp1252: array[0..31] of Word = ($20AC,$81,$201A,$192,$201E,$2026,$2020,$2021,$2C6,$2030,$160,$2039,$152,$8D,$17D,$8F,$90,$2018,$2019,$201C,$201D,$2022,$2013,$2014,$2DC,$2122,$161,$203A,$153,$9D,$17E,$178);
  Cp437: array[0..127] of Word = (
    $C7,$FC,$E9,$E2,$E4,$E0,$E5,$E7,$EA,$EB,$E8,$EF,$EE,$EC,$C4,$C5,
    $C9,$E6,$C6,$F4,$F6,$F2,$FB,$F9,$FF,$D6,$DC,$A2,$A3,$A5,$20A7,$192,
    $E1,$ED,$F3,$FA,$F1,$D1,$AA,$BA,$BF,$2310,$AC,$BD,$BC,$A1,$AB,$BB,
    $2591,$2592,$2593,$2502,$2524,$2561,$2562,$2556,$2555,$2563,$2551,$2557,$255D,$255C,$255B,$2510,
    $2514,$2534,$252C,$251C,$2500,$253C,$255E,$255F,$255A,$2554,$2569,$2566,$2560,$2550,$256C,$2567,
    $2568,$2564,$2565,$2559,$2558,$2552,$2553,$256B,$256A,$2518,$250C,$2588,$2584,$258C,$2590,$2580,
    $3B1,$DF,$393,$3C0,$3A3,$3C3,$B5,$3C4,$3A6,$398,$3A9,$3B4,$221E,$3C6,$3B5,$2229,
    $2261,$B1,$2265,$2264,$2320,$2321,$F7,$2248,$B0,$2219,$B7,$221A,$207F,$B2,$25A0,$A0);
  KernelExports = 'GetACP,GetOEMCP,GetCPInfo,CreateFileA,CreateFileW,ReadFile,WriteFile,GetFileSize,GetFileSizeEx,SetFilePointer,SetFilePointerEx,SetEndOfFile,FlushFileBuffers,GetFileType,CloseHandle,' +
    'GetFileAttributesA,GetFileAttributesW,SetFileAttributesA,SetFileAttributesW,DeleteFileA,DeleteFileW,CopyFileA,CopyFileW,MoveFileA,MoveFileW,CreateDirectoryA,CreateDirectoryW,RemoveDirectoryA,RemoveDirectoryW,' +
    'FindFirstFileA,FindFirstFileW,FindNextFileA,FindNextFileW,FindClose,GetCurrentDirectoryA,GetCurrentDirectoryW,SetCurrentDirectoryA,SetCurrentDirectoryW,GetWindowsDirectoryA,GetWindowsDirectoryW,GetSystemDirectoryA,GetSystemDirectoryW,' +
    'GetTempPathA,GetTempPathW,GetFullPathNameA,GetFullPathNameW,GetEnvironmentVariableA,GetEnvironmentVariableW,SetEnvironmentVariableA,SetEnvironmentVariableW,ExpandEnvironmentStringsA,ExpandEnvironmentStringsW,' +
    'GetEnvironmentStrings,GetEnvironmentStringsW,FreeEnvironmentStringsA,FreeEnvironmentStringsW,GetComputerNameA,GetComputerNameW,GetModuleFileNameA,GetModuleFileNameW,CreateToolhelp32Snapshot,' +
    'Process32First,Process32FirstW,Process32Next,Process32NextW,Module32First,Module32FirstW,Module32Next,Module32NextW,OpenProcess,GetProcessId,GetExitCodeProcess,QueryFullProcessImageNameA,QueryFullProcessImageNameW,' +
    'K32EnumProcesses,K32EnumProcessModules,K32EnumProcessModulesEx,K32GetModuleFileNameExA,K32GetModuleFileNameExW,K32GetModuleBaseNameA,K32GetModuleBaseNameW,K32GetModuleInformation';
  RegistryExports = 'RegOpenKeyExA,RegOpenKeyExW,RegCreateKeyExA,RegCreateKeyExW,RegCloseKey,RegSetValueExA,RegSetValueExW,RegQueryValueExA,RegQueryValueExW,RegDeleteValueA,RegDeleteValueW,' +
    'RegDeleteKeyA,RegDeleteKeyW,RegEnumKeyExA,RegEnumKeyExW,RegEnumValueA,RegEnumValueW,RegQueryInfoKeyA,RegQueryInfoKeyW,GetUserNameA,GetUserNameW';
  PsapiExports = 'EnumProcesses,EnumProcessModules,EnumProcessModulesEx,GetModuleFileNameExA,GetModuleFileNameExW,GetModuleBaseNameA,GetModuleBaseNameW,GetModuleInformation';

function WinFold(C: Char): Char;
var V: Cardinal;
begin
  V := Ord(C);
  if ((V >= $61) and (V <= $7A)) or ((V >= $E0) and (V <= $F6)) or ((V >= $F8) and (V <= $FE)) or
     ((V >= $3B1) and (V <= $3C1)) or ((V >= $3C3) and (V <= $3CB)) or ((V >= $430) and (V <= $44F)) then Dec(V, $20)
  else if (V >= $450) and (V <= $45F) then Dec(V, $50)
  else case V of $FF: V := $178; $161: V := $160; $17E: V := $17D; $153: V := $152; $3C2: V := $3A3; end;
  Result := Char(V);
end;

function WinSameText(const A, B: string): Boolean;
var I: Integer;
begin
  if Length(A) <> Length(B) then Exit(False);
  for I := 1 to Length(A) do if WinFold(A[I]) <> WinFold(B[I]) then Exit(False);
  Result := True;
end;

function WinFoldText(const A: string): string;
var I: Integer;
begin
  Result := A; for I := 1 to Length(Result) do Result[I] := WinFold(Result[I]);
end;

function InNames(const AName, ANames: string): Boolean;
begin
  Result := (AName <> '') and (Pos(',' + AName + ',', ',' + ANames + ',') <> 0);
end;

function ModuleIs(const AModule, AName: string): Boolean;
begin
  Result := WinSameText(AModule, AName) or WinSameText(AModule, AName + '.dll');
end;

function EmuWindowsExports(const AModule: string): string;
begin
  Result := '';
  if ModuleIs(AModule, 'kernel32') or ModuleIs(AModule, 'kernelbase') then Result := KernelExports
  else if ModuleIs(AModule, 'advapi32') then Result := RegistryExports
  else if ModuleIs(AModule, 'psapi') then Result := PsapiExports;
end;

function BaseName(const AName: string): string;
begin
  Result := AName;
  if Copy(Result, 1, 3) = 'K32' then Delete(Result, 1, 3);
  if (Result <> '') and ((Result[Length(Result)] = 'A') or (Result[Length(Result)] = 'W')) then Delete(Result, Length(Result), 1);
end;

function EmuWindowsApiArgs(const AModule, AName: string; AIs64: Boolean): Integer;
var N: string;
begin
  Result := -1;
  if not InNames(AName, EmuWindowsExports(AModule)) then Exit;
  N := BaseName(AName);
  if InNames(N, 'GetEnvironmentStrings,GetACP,GetOEMCP') then Exit(0);
  if InNames(N, 'CloseHandle,GetFileType,FlushFileBuffers,SetEndOfFile,GetFileAttributes,DeleteFile,RemoveDirectory,FindClose,SetCurrentDirectory,FreeEnvironmentStrings,RegCloseKey,GetProcessId') then Exit(1);
  if InNames(N, 'GetCPInfo,GetFileSize,GetFileSizeEx,SetFileAttributes,MoveFile,CreateDirectory,FindFirstFile,FindNextFile,GetCurrentDirectory,GetWindowsDirectory,GetSystemDirectory,GetTempPath,SetEnvironmentVariable,GetComputerName,GetUserName,CreateToolhelp32Snapshot,Process32First,Process32Next,Module32First,Module32Next,GetExitCodeProcess,RegDeleteValue,RegDeleteKey') then Exit(2);
  if InNames(N, 'CopyFile,GetEnvironmentVariable,ExpandEnvironmentStrings,GetModuleFileName,EnumProcesses,OpenProcess') then Exit(3);
  if InNames(N, 'SetFilePointer,GetFullPathName,EnumProcessModules,GetModuleFileNameEx,GetModuleBaseName,GetModuleInformation,QueryFullProcessImageName') then Exit(4);
  if N = 'SetFilePointerEx' then begin if AIs64 then Exit(4) else Exit(5); end;
  if InNames(N, 'ReadFile,WriteFile,RegOpenKeyEx,EnumProcessModulesEx') then Exit(5);
  if InNames(N, 'RegSetValueEx,RegQueryValueEx') then Exit(6);
  if N = 'CreateFile' then Exit(7);
  if InNames(N, 'RegEnumKeyEx,RegEnumValue') then Exit(8);
  if N = 'RegCreateKeyEx' then Exit(9);
  if N = 'RegQueryInfoKey' then Exit(12);
end;

function DecodeAnsi(AValue: Byte): Char;
begin
  if (AValue >= $80) and (AValue <= $9F) then Result := Char(Cp1252[AValue - $80]) else Result := Char(AValue);
end;

function EncodeAnsi(AValue: Char): Byte;
var I: Integer;
begin
  if (Ord(AValue) < $80) or ((Ord(AValue) >= $A0) and (Ord(AValue) <= $FF)) then Exit(Byte(Ord(AValue)));
  for I := 0 to High(Cp1252) do if Ord(AValue) = Cp1252[I] then Exit(Byte(I + $80));
  Result := Ord('?');
end;

function EncodeOem(AValue: Char): Byte;
var I: Integer;
begin
  if Ord(AValue) < $80 then Exit(Byte(Ord(AValue)));
  for I := 0 to High(Cp437) do if Ord(AValue) = Cp437[I] then Exit(Byte(I + $80));
  Result := Ord('?');
end;

function TextData(const AText: string; AWide: Boolean): TBytes;
var I, W: Integer;
begin
  if AWide then W := 2 else W := 1;
  SetLength(Result, Length(AText) * W);
  for I := 1 to Length(AText) do
    if AWide then begin Result[(I - 1) * 2] := Byte(Ord(AText[I]) and $FF); Result[(I - 1) * 2 + 1] := Byte(Ord(AText[I]) shr 8); end
    else Result[I - 1] := EncodeAnsi(AText[I]);
end;

function DataText(const AData: TBytes; AWide: Boolean): string;
var I, N: Integer;
begin
  N := Length(AData); if AWide then N := N div 2;
  SetLength(Result, N);
  for I := 0 to N - 1 do
    if AWide then Result[I + 1] := Char(Cardinal(AData[I * 2]) or (Cardinal(AData[I * 2 + 1]) shl 8)) else Result[I + 1] := DecodeAnsi(AData[I]);
end;

function ParentPath(const APath: string): string;
var I: Integer;
begin
  I := Length(APath); while (I > 0) and (APath[I] <> '\') do Dec(I);
  if I = 3 then Result := Copy(APath, 1, 3) else Result := Copy(APath, 1, I - 1);
end;

function LeafName(const APath: string): string;
var I: Integer;
begin
  I := Length(APath); while (I > 0) and (APath[I] <> '\') do Dec(I);
  Result := Copy(APath, I + 1, MaxInt);
end;

function Matches(const AName, APattern: string): Boolean;
var N, P, Star, Back: Integer; S, T: string;
begin
  S := WinFoldText(AName); T := WinFoldText(APattern); if T = '*.*' then T := '*';
  N := 1; P := 1; Star := 0; Back := 0;
  while N <= Length(S) do
  begin
    if (P <= Length(T)) and ((T[P] = '?') or (T[P] = S[N])) then begin Inc(N); Inc(P); end
    else if (P <= Length(T)) and (T[P] = '*') then begin Star := P; Inc(P); Back := N; end
    else if Star <> 0 then begin P := Star + 1; Inc(Back); N := Back; end
    else Exit(False);
  end;
  while (P <= Length(T)) and (T[P] = '*') do Inc(P);
  Result := P > Length(T);
end;

constructor TEmuWindows.Create(AIs64: Boolean; ARead: TEmuWinRead; AWrite: TEmuWinWrite; ACheck: TEmuWinCheck; AAlloc: TEmuWinAlloc; ALimit: TEmuWinLimit; AMaximum: UInt64; const AFile: TBytes; ABase: UInt64; AImageSize: Cardinal);
var I: Integer; D: TBytes;
begin
  inherited Create;
  FRead := ARead; FWrite := AWrite; FCheck := ACheck; FAlloc := AAlloc; FLimit := ALimit;
  if AIs64 then FPointerBytes := 8 else FPointerBytes := 4;
  FMaximum := AMaximum; if FMaximum > UInt64(MaxInt) then FMaximum := MaxInt; FCwd := 'C:\';
  AddFile('C:\', $10, nil); AddFile('C:\Windows', $10, nil); AddFile('C:\Windows\System32', $10, nil);
  AddFile('C:\Users', $10, nil); AddFile('C:\Users\analyst', $10, nil); AddFile('C:\Users\analyst\AppData', $10, nil);
  AddFile('C:\Users\analyst\AppData\Local', $10, nil); AddFile('C:\Users\analyst\AppData\Local\Temp', $10, nil);
  AddFile('C:\Users\analyst\AppData\Roaming', $10, nil); AddFile('C:\ProgramData', $10, nil); AddFile('C:\Program Files', $10, nil);
  AddFile('C:\app.exe', $20, AFile);
  AddModule('C:\app.exe', ABase, AImageSize);
  SetEnv('SystemDrive', 'C:'); SetEnv('SystemRoot', 'C:\Windows'); SetEnv('windir', 'C:\Windows'); SetEnv('COMPUTERNAME', 'DESKTOP-ANALYSIS');
  SetEnv('USERNAME', 'analyst'); SetEnv('USERPROFILE', 'C:\Users\analyst'); SetEnv('APPDATA', 'C:\Users\analyst\AppData\Roaming');
  SetEnv('LOCALAPPDATA', 'C:\Users\analyst\AppData\Local'); SetEnv('TEMP', 'C:\Users\analyst\AppData\Local\Temp');
  SetEnv('TMP', 'C:\Users\analyst\AppData\Local\Temp'); SetEnv('ProgramData', 'C:\ProgramData'); SetEnv('ProgramFiles', 'C:\Program Files');
  SetEnv('ComSpec', 'C:\Windows\System32\cmd.exe'); SetEnv('NUMBER_OF_PROCESSORS', '4'); SetEnv('OS', 'Windows_NT');
  if AIs64 then SetEnv('PROCESSOR_ARCHITECTURE', 'AMD64') else SetEnv('PROCESSOR_ARCHITECTURE', 'x86');
  SetEnv('PATH', 'C:\Windows\System32;C:\Windows');
  AddKey('HKCR'); AddKey('HKCU'); AddKey('HKLM'); AddKey('HKU'); AddKey('HKCC');
  AddKey('HKCU\Software'); AddKey('HKLM\Software'); AddKey('HKLM\Software\Microsoft'); AddKey('HKLM\Software\Microsoft\Windows NT');
  I := AddKey('HKLM\Software\Microsoft\Windows NT\CurrentVersion');
  SetLength(FKeys[I].Values, 3);
  FKeys[I].Values[0].Name := 'ProductName'; FKeys[I].Values[0].Kind := 1; D := TextData('Windows 10 Pro' + #0, True); Budget(0, Length(D)); FKeys[I].Values[0].Data := D;
  FKeys[I].Values[1].Name := 'CurrentBuildNumber'; FKeys[I].Values[1].Kind := 1; D := TextData('19045' + #0, True); Budget(0, Length(D)); FKeys[I].Values[1].Data := D;
  FKeys[I].Values[2].Name := 'SystemRoot'; FKeys[I].Values[2].Kind := 1; D := TextData('C:\Windows' + #0, True); Budget(0, Length(D)); FKeys[I].Values[2].Data := D;
end;

function TEmuWindows.IsFileHandle(AHandle: UInt64): Boolean;
begin
  Result := HandleIndex(AHandle, hkFile) >= 0;
end;

procedure TEmuWindows.SetMemoryBudget(AMaximum: UInt64);
begin
  if AMaximum > UInt64(MaxInt) then AMaximum := MaxInt;
  if FUsed > AMaximum then FLimit('virtual Windows data exceeds remaining memory budget');
  FMaximum := AMaximum;
end;

procedure TEmuWindows.Budget(AOld, ANew: UInt64);
begin
  if (ANew > FMaximum) or (FUsed - AOld > FMaximum - ANew) then FLimit('virtual Windows data limit');
  FUsed := FUsed - AOld + ANew;
end;

function TEmuWindows.ReadValue(AAddress: UInt64; ASize: Integer): UInt64;
var I: Integer;
begin
  FCheck(AAddress, ASize, False); Result := 0;
  for I := 0 to ASize - 1 do Result := Result or (UInt64(FRead(AAddress + UInt64(I))) shl (I * 8));
end;

procedure TEmuWindows.WriteValue(AAddress: UInt64; ASize: Integer; AValue: UInt64);
var I: Integer;
begin
  FCheck(AAddress, ASize, True);
  for I := 0 to ASize - 1 do FWrite(AAddress + UInt64(I), Cardinal((AValue shr (I * 8)) and $FF));
end;

function TEmuWindows.ReadText(AAddress: UInt64; AWide: Boolean): string;
var I, W: Integer; V: Cardinal;
begin
  Result := ''; if AAddress = 0 then Exit;
  if AWide then W := 2 else W := 1;
  for I := 0 to 32766 do
  begin
    V := Cardinal(ReadValue(AAddress + UInt64(I * W), W)); if V = 0 then Exit;
    if AWide then Result := Result + Char(V) else Result := Result + DecodeAnsi(Byte(V));
  end;
  FLimit('virtual Windows unterminated string limit');
end;

procedure TEmuWindows.WriteText(AAddress: UInt64; const AText: string; AWide: Boolean);
begin
  WriteData(AAddress, TextData(AText + #0, AWide));
end;

procedure TEmuWindows.Zero(AAddress: UInt64; ASize: Integer);
var I: Integer;
begin
  FCheck(AAddress, ASize, True); for I := 0 to ASize - 1 do FWrite(AAddress + UInt64(I), 0);
end;

function TEmuWindows.ReadData(AAddress: UInt64; ASize: Integer): TBytes;
var I: Integer;
begin
  if (ASize < 0) or (UInt64(ASize) > FMaximum) then FLimit('virtual Windows transfer limit');
  FCheck(AAddress, ASize, False); SetLength(Result, ASize);
  for I := 0 to ASize - 1 do Result[I] := Byte(FRead(AAddress + UInt64(I)));
end;

procedure TEmuWindows.WriteData(AAddress: UInt64; const AData: TBytes);
var I: Integer;
begin
  FCheck(AAddress, Length(AData), True); for I := 0 to High(AData) do FWrite(AAddress + UInt64(I), AData[I]);
end;

function TEmuWindows.PathOf(const AText: string): string;
var S, Part: string; I, J: Integer;
begin
  Result := ''; S := AText; for I := 1 to Length(S) do if S[I] = '/' then S[I] := '\'; if S = '' then Exit;
  if Copy(S, 1, 4) = '\\?\' then Delete(S, 1, 4);
  if Copy(S, 1, 2) = '\\' then Exit;
  if (Length(S) < 2) or (S[2] <> ':') then
  begin
    if S[1] = '\' then S := Copy(FCwd, 1, 2) + S
    else if FCwd[Length(FCwd)] = '\' then S := FCwd + S else S := FCwd + '\' + S;
  end;
  if (Length(S) < 3) or (S[3] <> '\') or (UpCase(S[1]) <> 'C') then Exit;
  Result := 'C:\'; I := 4;
  while I <= Length(S) do
  begin
    J := I; while (J <= Length(S)) and (S[J] <> '\') do Inc(J); Part := Copy(S, I, J - I); I := J + 1;
    if (Part = '') or (Part = '.') then Continue;
    if Part = '..' then begin if Length(Result) > 3 then Result := ParentPath(Result); Continue; end;
    if Pos(':', Part) <> 0 then Exit('');
    if Result[Length(Result)] <> '\' then Result := Result + '\'; Result := Result + Part;
  end;
end;

function TEmuWindows.FindFile(const APath: string): Integer;
var I: Integer;
begin
  for I := 0 to High(FFiles) do if FFiles[I].Active and WinSameText(FFiles[I].Path, APath) then Exit(I);
  Result := -1;
end;

function TEmuWindows.AddFile(const APath: string; AAttributes: Cardinal; const AData: TBytes): Integer;
begin
  if Length(FFiles) >= MaxObjects then FLimit('virtual file object limit');
  Budget(0, UInt64(Length(AData)) + UInt64(Length(APath)) * 2 + 128); Result := Length(FFiles); SetLength(FFiles, Result + 1);
  FFiles[Result].Path := APath; FFiles[Result].Attributes := AAttributes; FFiles[Result].Data := Copy(AData); FFiles[Result].Active := True;
end;

function TEmuWindows.FindKey(const APath: string): Integer;
var I: Integer;
begin
  for I := 0 to High(FKeys) do if FKeys[I].Active and WinSameText(FKeys[I].Path, APath) then Exit(I);
  Result := -1;
end;

function TEmuWindows.AddKey(const APath: string): Integer;
begin
  Result := FindKey(APath); if Result >= 0 then Exit;
  if Length(FKeys) >= MaxObjects then FLimit('virtual registry key limit');
  Budget(0, UInt64(Length(APath)) * 2 + 128); Result := Length(FKeys); SetLength(FKeys, Result + 1); FKeys[Result].Path := APath; FKeys[Result].Active := True;
end;

function TEmuWindows.FindValue(AKey: Integer; const AName: string): Integer;
var I: Integer;
begin
  for I := 0 to High(FKeys[AKey].Values) do if WinSameText(FKeys[AKey].Values[I].Name, AName) then Exit(I);
  Result := -1;
end;

function TEmuWindows.NewHandle(AKind, AItem: Integer; AAccess: Cardinal): UInt64;
var I: Integer;
begin
  I := Length(FHandles); if I >= MaxObjects then FLimit('virtual Windows handle limit');
  Budget(0, 192); SetLength(FHandles, I + 1); FHandles[I].Active := True; FHandles[I].Kind := AKind; FHandles[I].Item := AItem; FHandles[I].Access := AAccess;
  Result := HandleBase + UInt64(I) * 16;
end;

function TEmuWindows.HandleIndex(AHandle: UInt64; AKind: Integer): Integer;
var I: UInt64;
begin
  Result := -1; if (AHandle < HandleBase) or ((AHandle - HandleBase) mod 16 <> 0) then Exit;
  I := (AHandle - HandleBase) div 16; if I >= UInt64(Length(FHandles)) then Exit;
  if not FHandles[I].Active or ((AKind <> 0) and (FHandles[I].Kind <> AKind)) then Exit;
  Result := Integer(I);
end;

function TEmuWindows.KeyIndex(AHandle: UInt64; ARights: Cardinal; out AError: Cardinal): Integer;
var H: Integer; R: Cardinal;
begin
  AError := 0; R := Cardinal(AHandle and $FFFFFFFF);
  if (AHandle = UInt64(R)) or (AHandle = (UInt64($FFFFFFFF00000000) or R)) then
    case R of
      $80000000: Exit(FindKey('HKCR')); $80000001: Exit(FindKey('HKCU')); $80000002: Exit(FindKey('HKLM'));
      $80000003: Exit(FindKey('HKU')); $80000005: Exit(FindKey('HKCC'));
    end;
  H := HandleIndex(AHandle, hkKey); Result := -1;
  if H < 0 then begin AError := 6; Exit; end;
  if (FHandles[H].Access and ARights) <> ARights then begin AError := 5; Exit; end;
  Result := FHandles[H].Item; if not FKeys[Result].Active then begin AError := 1018; Result := -1; end;
end;

function TEmuWindows.HasOpenFile(AFile: Integer; ADelete: Boolean): Boolean;
var I: Integer;
begin
  for I := 0 to High(FHandles) do
    if FHandles[I].Active and (FHandles[I].Kind = hkFile) and (FHandles[I].Item = AFile) and (not ADelete or ((FHandles[I].Share and 4) = 0)) then Exit(True);
  Result := False;
end;

procedure TEmuWindows.AddModule(const AName: string; ABase: UInt64; ASize: Cardinal);
var I: Integer;
begin
  for I := 0 to High(FModules) do
  begin
    if (FModules[I].Base = ABase) or (FModules[I].Alias = ABase) then Exit;
    if WinSameText(FModules[I].Name, LeafName(AName)) then
    begin
      if (ABase >= UInt64($100000000)) and (FModules[I].Base < UInt64($100000000)) then
      begin FModules[I].Alias := FModules[I].Base; FModules[I].Base := ABase; FModules[I].Size := ASize; end
      else if FModules[I].Alias = 0 then FModules[I].Alias := ABase;
      Exit;
    end;
  end;
  if Length(FModules) >= MaxObjects then FLimit('virtual module list limit');
  Budget(0, UInt64(Length(AName)) * 4 + 128); I := Length(FModules); SetLength(FModules, I + 1); FModules[I].Base := ABase; FModules[I].Size := ASize;
  FModules[I].Name := LeafName(AName); if Pos(':', AName) = 0 then FModules[I].Path := 'C:\Windows\System32\' + AName else FModules[I].Path := AName;
end;

function TEmuWindows.EnvIndex(const AName: string): Integer;
var I: Integer;
begin
  for I := 0 to High(FEnv) do if WinSameText(FEnv[I].Name, AName) then Exit(I); Result := -1;
end;

procedure TEmuWindows.SetEnv(const AName, AValue: string);
var I: Integer;
begin
  I := EnvIndex(AName);
  if I < 0 then begin if Length(FEnv) >= 512 then FLimit('virtual environment variable limit'); Budget(0, UInt64(Length(AName)) * 2 + 64); I := Length(FEnv); SetLength(FEnv, I + 1); FEnv[I].Name := AName; end;
  Budget(Length(FEnv[I].Value) * 2, Length(AValue) * 2); FEnv[I].Value := AValue;
end;

function TEmuWindows.Expand(const AText: string): string;
var I, J, K: Integer;
begin
  Result := ''; I := 1;
  while I <= Length(AText) do
  begin
    if AText[I] <> '%' then begin Result := Result + AText[I]; Inc(I); Continue; end;
    J := I + 1; while (J <= Length(AText)) and (AText[J] <> '%') do Inc(J);
    if J > Length(AText) then begin Result := Result + Copy(AText, I, MaxInt); Break; end;
    K := EnvIndex(Copy(AText, I + 1, J - I - 1));
    if K < 0 then Result := Result + Copy(AText, I, J - I + 1) else Result := Result + FEnv[K].Value;
    if Length(Result) > 32767 then FLimit('virtual environment expansion limit'); I := J + 1;
  end;
end;

procedure TEmuWindows.FindData(AAddress: UInt64; AFile: Integer; AWide: Boolean);
var N, W: Integer;
begin
  if AWide then begin N := 592; W := 2; end else begin N := 320; W := 1; end;
  FCheck(AAddress, N, True); Zero(AAddress, N);
  WriteValue(AAddress, 4, FFiles[AFile].Attributes); WriteValue(AAddress + 4, 8, FileTimeValue);
  WriteValue(AAddress + 12, 8, FileTimeValue); WriteValue(AAddress + 20, 8, FileTimeValue);
  WriteValue(AAddress + 28, 4, UInt64(Length(FFiles[AFile].Data)) shr 32); WriteValue(AAddress + 32, 4, Length(FFiles[AFile].Data));
  WriteText(AAddress + 44, Copy(LeafName(FFiles[AFile].Path), 1, 259), AWide); WriteValue(AAddress + 44 + 260 * UInt64(W), W, 0);
end;

function TEmuWindows.FileApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
var N, P, Q, Pattern: string; Wide: Boolean; I, J, H, K, C, Disposition: Integer; Access, Share: Cardinal;
  Offset, NewPos: Int64; OutAt, Method, Count, Start, NewSize: UInt64; D: TBytes; Exists: Boolean;
  function Fail(Code: Cardinal; Value: UInt64 = 0): UInt64;
  begin AError := Code; Result := Value; end;
  function Invalid: UInt64;
  begin if FPointerBytes = 8 then Result := High(UInt64) else Result := $FFFFFFFF; end;
begin
  Result := 0; N := BaseName(AName); Wide := AName[Length(AName)] = 'W';
  if N = 'CreateFile' then
  begin
    if A[0] = 0 then Exit(Fail(87, Invalid));
    P := PathOf(ReadText(A[0], Wide)); FOperation := AName + ' ' + P; if P = '' then Exit(Fail(123, Invalid));
    I := FindFile(P); Exists := I >= 0; Disposition := Integer(A[4] and $FFFFFFFF); Access := Cardinal(A[1]); Share := Cardinal(A[2]);
    if (Disposition < 1) or (Disposition > 5) or ((Share and not Cardinal(7)) <> 0) then Exit(Fail(87, Invalid));
    if (A[5] and $40000000) <> 0 then Exit(Fail(87, Invalid));
    if Exists and FFiles[I].PendingDelete then Exit(Fail(5, Invalid));
    if Exists and ((FFiles[I].Attributes and $10) <> 0) then Exit(Fail(5, Invalid));
    if Exists and (Disposition = 1) then Exit(Fail(80, Invalid));
    if not Exists and ((Disposition = 3) or (Disposition = 5)) then Exit(Fail(2, Invalid));
    if Exists and ((FFiles[I].Attributes and 1) <> 0) and ((Access and ($40000000 or $10000000 or 2 or 4)) <> 0) then Exit(Fail(5, Invalid));
    if ((Disposition = 2) or (Disposition = 5)) and ((Access and ($40000000 or $10000000 or 2)) = 0) then Exit(Fail(5, Invalid));
    for J := 0 to High(FHandles) do if Exists and FHandles[J].Active and (FHandles[J].Kind = hkFile) and (FHandles[J].Item = I) then
    begin
      if (((Access and ($80000000 or $10000000 or 1)) <> 0) and ((FHandles[J].Share and 1) = 0)) or
         (((Access and ($40000000 or $10000000 or 6)) <> 0) and ((FHandles[J].Share and 2) = 0)) or
         (((Access and $10000) <> 0) and ((FHandles[J].Share and 4) = 0)) or
         (((FHandles[J].Access and ($80000000 or $10000000 or 1)) <> 0) and ((Share and 1) = 0)) or
         (((FHandles[J].Access and ($40000000 or $10000000 or 6)) <> 0) and ((Share and 2) = 0)) or
         (((FHandles[J].Access and $10000) <> 0) and ((Share and 4) = 0)) then Exit(Fail(32, Invalid));
    end;
    if not Exists then
    begin
      J := FindFile(ParentPath(P)); if (J < 0) or ((FFiles[J].Attributes and $10) = 0) then Exit(Fail(3, Invalid));
      I := AddFile(P, Cardinal(A[5] and $27), nil); if FFiles[I].Attributes = 0 then FFiles[I].Attributes := $20;
    end;
    Result := NewHandle(hkFile, I, Access); H := HandleIndex(Result); FHandles[H].Share := Share; FHandles[H].Flags := Cardinal(A[5]);
    if Exists and ((Disposition = 2) or (Disposition = 5)) then begin Budget(Length(FFiles[I].Data), 0); FFiles[I].Data := nil; end;
    if (A[5] and $04000000) <> 0 then FFiles[I].PendingDelete := True;
    if (Disposition = 2) or (Disposition = 4) then begin if Exists then AError := 183 else AError := 0; end;
    Exit;
  end;
  if (N = 'CloseHandle') or (N = 'FindClose') then
  begin
    H := HandleIndex(A[0]);
    if (H < 0) or ((N = 'FindClose') and (FHandles[H].Kind <> hkFind)) or ((N = 'CloseHandle') and ((FHandles[H].Kind = hkFind) or (FHandles[H].Kind = hkKey))) then Exit(Fail(6));
    I := FHandles[H].Item; FHandles[H].Active := False; Budget(UInt64(Length(FHandles[H].Items)) * 4 + UInt64(Length(FHandles[H].Modules)) * SizeOf(TEmuWinModule), 0); FHandles[H].Items := nil; FHandles[H].Modules := nil;
    if (FHandles[H].Kind = hkFile) and FFiles[I].PendingDelete and not HasOpenFile(I, False) then
    begin Budget(Length(FFiles[I].Data), 0); FFiles[I].Data := nil; FFiles[I].Active := False; end;
    Exit(1);
  end;
  if (N = 'FindFirstFile') or (N = 'FindNextFile') then
  begin
    if N = 'FindFirstFile' then
    begin
      P := PathOf(ReadText(A[0], Wide)); Q := ParentPath(P); Pattern := LeafName(P); I := FindFile(Q);
      if (I < 0) or ((FFiles[I].Attributes and $10) = 0) then Exit(Fail(3, Invalid));
      FCheck(A[1], 320 + Ord(Wide) * 272, True); Result := NewHandle(hkFind, -1); H := HandleIndex(Result);
      for I := 0 to High(FFiles) do if FFiles[I].Active and not FFiles[I].PendingDelete and (LeafName(FFiles[I].Path) <> '') and WinSameText(ParentPath(FFiles[I].Path), Q) and Matches(LeafName(FFiles[I].Path), Pattern) then
      begin Budget(0, 4); C := Length(FHandles[H].Items); SetLength(FHandles[H].Items, C + 1); FHandles[H].Items[C] := I; end;
      if Length(FHandles[H].Items) = 0 then begin FHandles[H].Active := False; Exit(Fail(2, Invalid)); end;
    end
    else begin H := HandleIndex(A[0], hkFind); if H < 0 then Exit(Fail(6)); if FHandles[H].Cursor + 1 >= Length(FHandles[H].Items) then Exit(Fail(18)); FCheck(A[1], 320 + Ord(Wide) * 272, True); Inc(FHandles[H].Cursor); Result := 1; end;
    FindData(A[1], FHandles[H].Items[FHandles[H].Cursor], Wide); Exit;
  end;
  if InNames(N, 'GetFileAttributes,SetFileAttributes,DeleteFile,CopyFile,MoveFile,CreateDirectory,RemoveDirectory') then
  begin
    P := PathOf(ReadText(A[0], Wide)); FOperation := AName + ' ' + P; if P = '' then begin if N = 'GetFileAttributes' then Exit(Fail(123, $FFFFFFFF)) else Exit(Fail(123)); end;
    I := FindFile(P);
    if N = 'CreateDirectory' then
    begin
      if I >= 0 then Exit(Fail(183)); J := FindFile(ParentPath(P)); if (J < 0) or ((FFiles[J].Attributes and $10) = 0) then Exit(Fail(3));
      AddFile(P, $10, nil); Exit(1);
    end;
    if (I < 0) or FFiles[I].PendingDelete then begin if N = 'GetFileAttributes' then Exit(Fail(2, $FFFFFFFF)) else Exit(Fail(2)); end;
    if N = 'GetFileAttributes' then Exit(FFiles[I].Attributes);
    if N = 'SetFileAttributes' then begin FFiles[I].Attributes := (FFiles[I].Attributes and $10) or (Cardinal(A[1]) and $2127); if FFiles[I].Attributes = 0 then FFiles[I].Attributes := $80; Exit(1); end;
    if N = 'RemoveDirectory' then
    begin
      if (FFiles[I].Attributes and $10) = 0 then Exit(Fail(267)); if Length(P) = 3 then Exit(Fail(5));
      for J := 0 to High(FFiles) do if FFiles[J].Active and WinSameText(ParentPath(FFiles[J].Path), P) then Exit(Fail(145));
      if WinSameText(FCwd, P) then Exit(Fail(32)); FFiles[I].Active := False; Exit(1);
    end;
    if (FFiles[I].Attributes and $10) <> 0 then Exit(Fail(5));
    if N = 'DeleteFile' then
    begin
      if (FFiles[I].Attributes and 1) <> 0 then Exit(Fail(5)); if HasOpenFile(I, True) then Exit(Fail(32));
      if HasOpenFile(I, False) then FFiles[I].PendingDelete := True
      else begin Budget(Length(FFiles[I].Data), 0); FFiles[I].Data := nil; FFiles[I].Active := False; end;
      Exit(1);
    end;
    Q := PathOf(ReadText(A[1], Wide)); if Q = '' then Exit(Fail(123)); if WinSameText(P, Q) then Exit(Fail(32));
    J := FindFile(Q); K := FindFile(ParentPath(Q)); if (K < 0) or ((FFiles[K].Attributes and $10) = 0) then Exit(Fail(3));
    if (N = 'MoveFile') and (J >= 0) then Exit(Fail(183));
    if (N = 'CopyFile') and (J >= 0) and (A[2] <> 0) then Exit(Fail(80));
    if (J >= 0) and (((FFiles[J].Attributes and $11) <> 0) or FFiles[J].PendingDelete) then Exit(Fail(5));
    if (J >= 0) and HasOpenFile(J, False) then Exit(Fail(32));
    if N = 'MoveFile' then begin if HasOpenFile(I, True) then Exit(Fail(32)); Budget(UInt64(Length(FFiles[I].Path)) * 2, UInt64(Length(Q)) * 2); FFiles[I].Path := Q; Exit(1); end;
    for K := 0 to High(FHandles) do if FHandles[K].Active and (FHandles[K].Kind = hkFile) and (FHandles[K].Item = I) and ((FHandles[K].Share and 1) = 0) then Exit(Fail(32));
    if J < 0 then AddFile(Q, FFiles[I].Attributes, FFiles[I].Data)
    else begin Budget(Length(FFiles[J].Data), Length(FFiles[I].Data)); FFiles[J].Data := Copy(FFiles[I].Data); FFiles[J].Attributes := FFiles[I].Attributes; end;
    Exit(1);
  end;
  H := HandleIndex(A[0], hkFile);
  if H < 0 then
  begin
    if (N = 'GetFileType') and (((A[0] >= 7) and (A[0] <= 9)) or ((A[0] >= $10) and (A[0] <= $1C))) then Exit(2);
    if N = 'GetFileSize' then Exit(Fail(6, $FFFFFFFF)); Exit(Fail(6));
  end;
  I := FHandles[H].Item; FOperation := AName + ' ' + FFiles[I].Path;
  if N = 'GetFileType' then Exit(1);
  if N = 'FlushFileBuffers' then Exit(1);
  if (N = 'GetFileSize') or (N = 'GetFileSizeEx') then
  begin
    if N = 'GetFileSize' then begin if A[1] <> 0 then WriteValue(A[1], 4, 0); Exit(Length(FFiles[I].Data)); end;
    WriteValue(A[1], 8, Length(FFiles[I].Data)); Exit(1);
  end;
  if (N = 'SetFilePointer') or (N = 'SetFilePointerEx') then
  begin
    OutAt := 0;
    if N = 'SetFilePointer' then
    begin
      if A[2] <> 0 then Offset := Int64((ReadValue(A[2], 4) shl 32) or Cardinal(A[1])) else Offset := Integer(Cardinal(A[1]));
      Method := A[3]; if A[2] <> 0 then FCheck(A[2], 4, True);
    end
    else if FPointerBytes = 8 then begin Offset := Int64(A[1]); OutAt := A[2]; Method := A[3]; end
    else begin Offset := Int64((A[2] shl 32) or A[1]); OutAt := A[3]; Method := A[4]; end;
    if Method > 2 then begin if N = 'SetFilePointer' then Exit(Fail(87, $FFFFFFFF)) else Exit(Fail(87)); end;
    NewPos := Offset;
    if Method = 1 then begin if (Offset > 0) and (FHandles[H].Position > High(Int64) - Offset) then Exit(Fail(87)); NewPos := FHandles[H].Position + Offset; end;
    if Method = 2 then begin if Offset > High(Int64) - Length(FFiles[I].Data) then Exit(Fail(87)); NewPos := Length(FFiles[I].Data) + Offset; end;
    if NewPos < 0 then begin if N = 'SetFilePointer' then Exit(Fail(131, $FFFFFFFF)) else Exit(Fail(131)); end;
    if OutAt <> 0 then WriteValue(OutAt, 8, UInt64(NewPos));
    if (N = 'SetFilePointer') and (A[2] <> 0) then WriteValue(A[2], 4, UInt64(NewPos) shr 32);
    FHandles[H].Position := NewPos;
    if N = 'SetFilePointer' then begin AError := 0; Exit(UInt64(NewPos) and $FFFFFFFF); end;
    Exit(1);
  end;
  if N = 'SetEndOfFile' then
  begin
    if (FHandles[H].Access and ($40000000 or $10000000 or 2)) = 0 then Exit(Fail(5));
    NewSize := UInt64(FHandles[H].Position); if NewSize > UInt64(MaxInt) then Exit(Fail(112));
    Budget(Length(FFiles[I].Data), NewSize); SetLength(FFiles[I].Data, Integer(NewSize)); Exit(1);
  end;
  if (N = 'ReadFile') or (N = 'WriteFile') then
  begin
    if A[4] <> 0 then Exit(Fail(87)); if A[3] = 0 then Exit(Fail(87));
    FCheck(A[3], 4, True); Count := A[2] and $FFFFFFFF; FOperation := FOperation + ' bytes=' + IntToStr(Count) + ' offset=' + IntToStr(FHandles[H].Position);
    if Count > FMaximum then FLimit('virtual file transfer limit'); Start := UInt64(FHandles[H].Position);
    if N = 'ReadFile' then
    begin
      if (FHandles[H].Access and ($80000000 or $10000000 or 1)) = 0 then Exit(Fail(5));
      if Start >= UInt64(Length(FFiles[I].Data)) then Count := 0 else if Count > UInt64(Length(FFiles[I].Data)) - Start then Count := UInt64(Length(FFiles[I].Data)) - Start;
      FCheck(A[1], Integer(Count), True);
      for J := 0 to Integer(Count) - 1 do FWrite(A[1] + UInt64(J), FFiles[I].Data[Integer(Start) + J]);
    end
    else
    begin
      if (FHandles[H].Access and ($40000000 or $10000000 or 6)) = 0 then Exit(Fail(5));
      if Count = 0 then begin WriteValue(A[3], 4, 0); Exit(1); end;
      if ((FHandles[H].Access and 4) <> 0) and ((FHandles[H].Access and ($40000000 or $10000000 or 2)) = 0) then Start := Length(FFiles[I].Data);
      if (Start > FMaximum) or (Count > FMaximum - Start) then FLimit('virtual file size limit');
      D := ReadData(A[1], Integer(Count)); NewSize := Start + Count; if NewSize < UInt64(Length(FFiles[I].Data)) then NewSize := Length(FFiles[I].Data);
      Budget(Length(FFiles[I].Data), NewSize); SetLength(FFiles[I].Data, Integer(NewSize));
      if Count <> 0 then Move(D[0], FFiles[I].Data[Integer(Start)], Integer(Count));
    end;
    WriteValue(A[3], 4, Count); FHandles[H].Position := Int64(Start + Count); Exit(1);
  end;
end;

function TEmuWindows.RegistryApi(const AName: string; const A: TEmuWinArgs): UInt64;
var N, S, P, Child: string; Wide: Boolean; I, J, K, H, Count, Index, MaxName, MaxData: Integer; Err, Rights, Kind: Cardinal; OutAt, Cap, Size: UInt64; D: TBytes;
  function StringKind(AKind: Cardinal): Boolean;
  begin Result := (AKind = 1) or (AKind = 2) or (AKind = 7); end;
begin
  N := BaseName(AName); Wide := AName[Length(AName)] = 'W'; Result := 0;
  if N = 'RegCloseKey' then
  begin
    I := KeyIndex(A[0], 0, Err); if I < 0 then Exit(Err); H := HandleIndex(A[0], hkKey); if H >= 0 then FHandles[H].Active := False; Exit;
  end;
  Rights := 0;
  if InNames(N, 'RegQueryValueEx,RegEnumValue,RegQueryInfoKey') then Rights := 1
  else if InNames(N, 'RegSetValueEx,RegDeleteValue') then Rights := 2
  else if N = 'RegEnumKeyEx' then Rights := 8
  else if N = 'RegCreateKeyEx' then Rights := 4;
  I := KeyIndex(A[0], Rights, Err); if I < 0 then Exit(Err);
  if (N = 'RegOpenKeyEx') or (N = 'RegCreateKeyEx') then
  begin
    S := ReadText(A[1], Wide); P := FKeys[I].Path; if S <> '' then P := P + '\' + S; FOperation := AName + ' ' + P;
    if (Pos('\\', S) <> 0) or ((S <> '') and ((S[1] = '\') or (S[Length(S)] = '\'))) then Exit(87);
    if N = 'RegOpenKeyEx' then begin OutAt := A[4]; Rights := Cardinal(A[3]); if A[2] <> 0 then Exit(87); end
    else begin OutAt := A[7]; Rights := Cardinal(A[5]); if (A[2] <> 0) or (A[4] > 1) then Exit(87); if A[8] <> 0 then FCheck(A[8], 4, True); end;
    if (Rights and $300) = $300 then Exit(87); FCheck(OutAt, FPointerBytes, True); J := FindKey(P); Kind := 2;
    if J < 0 then
    begin
      if N = 'RegOpenKeyEx' then Exit(2); Kind := 1; Child := FKeys[I].Path; Index := 1;
      while Index <= Length(S) do
      begin
        K := Index; while (K <= Length(S)) and (S[K] <> '\') do Inc(K); Child := Child + '\' + Copy(S, Index, K - Index); J := AddKey(Child); Index := K + 1;
      end;
    end;
    if J < 0 then J := I;
    WriteValue(OutAt, FPointerBytes, NewHandle(hkKey, J, Rights)); if (N = 'RegCreateKeyEx') and (A[8] <> 0) then WriteValue(A[8], 4, Kind); Exit;
  end;
  if (N = 'RegSetValueEx') or (N = 'RegQueryValueEx') or (N = 'RegDeleteValue') then
  begin
    S := ReadText(A[1], Wide); FOperation := AName + ' ' + FKeys[I].Path + ' [' + S + ']'; J := FindValue(I, S);
    if N = 'RegDeleteValue' then
    begin
      if J < 0 then Exit(2); Budget(Length(FKeys[I].Values[J].Data), 0);
      for K := J to High(FKeys[I].Values) - 1 do FKeys[I].Values[K] := FKeys[I].Values[K + 1]; SetLength(FKeys[I].Values, Length(FKeys[I].Values) - 1); Exit;
    end;
    if A[2] <> 0 then Exit(87);
    if N = 'RegSetValueEx' then
    begin
      Kind := Cardinal(A[3]); if A[5] > FMaximum then FLimit('virtual registry value size limit');
      if StringKind(Kind) and Wide and ((A[5] and 1) <> 0) then Exit(87);
      if StringKind(Kind) and not Wide and (A[5] > FMaximum div 2) then FLimit('virtual registry string conversion limit');
      D := ReadData(A[4], Integer(A[5])); if StringKind(Kind) and not Wide then D := TextData(DataText(D, False), True);
      if J < 0 then begin J := Length(FKeys[I].Values); if J >= MaxObjects then FLimit('virtual registry value limit'); Budget(0, UInt64(Length(S)) * 2 + 64); SetLength(FKeys[I].Values, J + 1); FKeys[I].Values[J].Name := S; end;
      Budget(Length(FKeys[I].Values[J].Data), Length(D)); FKeys[I].Values[J].Data := D; FKeys[I].Values[J].Kind := Kind; Exit;
    end;
    if J < 0 then Exit(2); if (A[4] <> 0) and (A[5] = 0) then Exit(87);
    Kind := FKeys[I].Values[J].Kind; D := FKeys[I].Values[J].Data;
    if StringKind(Kind) and not Wide then D := TextData(DataText(D, True), False);
    Cap := 0; if A[5] <> 0 then begin Cap := ReadValue(A[5], 4); FCheck(A[5], 4, True); end;
    if A[3] <> 0 then FCheck(A[3], 4, True);
    if (A[4] <> 0) and (Cap >= UInt64(Length(D))) then FCheck(A[4], Length(D), True);
    if A[3] <> 0 then WriteValue(A[3], 4, Kind); if A[5] <> 0 then WriteValue(A[5], 4, Length(D));
    if A[4] = 0 then Exit; if Cap < UInt64(Length(D)) then Exit(234); WriteData(A[4], D); Exit;
  end;
  if N = 'RegDeleteKey' then
  begin
    S := ReadText(A[1], Wide); if S = '' then Exit(87); P := FKeys[I].Path + '\' + S; J := FindKey(P); if J < 0 then Exit(2);
    for K := 0 to High(FKeys) do if FKeys[K].Active and WinSameText(ParentPath(FKeys[K].Path), P) then Exit(5);
    for K := 0 to High(FKeys[J].Values) do Budget(Length(FKeys[J].Values[K].Data), 0);
    FKeys[J].Values := nil; FKeys[J].Active := False; Exit;
  end;
  if N = 'RegEnumKeyEx' then
  begin
    if A[4] <> 0 then Exit(87); Count := 0; J := -1;
    for K := 0 to High(FKeys) do if FKeys[K].Active and WinSameText(ParentPath(FKeys[K].Path), FKeys[I].Path) then
    begin if UInt64(Count) = A[1] then begin J := K; Break; end; Inc(Count); end;
    if J < 0 then Exit(259); S := LeafName(FKeys[J].Path); Cap := ReadValue(A[3], 4); FCheck(A[3], 4, True);
    if A[6] <> 0 then FCheck(A[6], 4, True); if A[7] <> 0 then FCheck(A[7], 8, True);
    if Cap <= UInt64(Length(S)) then begin WriteValue(A[3], 4, Length(S)); Exit(234); end;
    FCheck(A[2], (Length(S) + 1) * (1 + Ord(Wide)), True);
    if (A[5] <> 0) and ((A[6] = 0) or (ReadValue(A[6], 4) = 0)) then Exit(234);
    if A[5] <> 0 then FCheck(A[5], 1 + Ord(Wide), True);
    WriteText(A[2], S, Wide); WriteValue(A[3], 4, Length(S));
    if A[5] <> 0 then WriteText(A[5], '', Wide); if A[6] <> 0 then WriteValue(A[6], 4, 0); if A[7] <> 0 then WriteValue(A[7], 8, FileTimeValue); Exit;
  end;
  if N = 'RegEnumValue' then
  begin
    if A[4] <> 0 then Exit(87); if A[1] >= UInt64(Length(FKeys[I].Values)) then Exit(259); J := Integer(A[1]);
    S := FKeys[I].Values[J].Name; Kind := FKeys[I].Values[J].Kind; D := FKeys[I].Values[J].Data;
    if StringKind(Kind) and not Wide then D := TextData(DataText(D, True), False);
    Cap := ReadValue(A[3], 4); FCheck(A[3], 4, True); Size := 0;
    if A[7] <> 0 then begin Size := ReadValue(A[7], 4); FCheck(A[7], 4, True); end else if A[6] <> 0 then Exit(87);
    if A[5] <> 0 then FCheck(A[5], 4, True);
    if (Cap > UInt64(Length(S))) and ((A[6] = 0) or (Size >= UInt64(Length(D)))) then
    begin FCheck(A[2], (Length(S) + 1) * (1 + Ord(Wide)), True); if A[6] <> 0 then FCheck(A[6], Length(D), True); end;
    if A[5] <> 0 then WriteValue(A[5], 4, Kind); if A[7] <> 0 then WriteValue(A[7], 4, Length(D)); WriteValue(A[3], 4, Length(S));
    if (Cap <= UInt64(Length(S))) or ((A[6] <> 0) and (Size < UInt64(Length(D)))) then Exit(234);
    WriteText(A[2], S, Wide); if A[6] <> 0 then WriteData(A[6], D); Exit;
  end;
  if N = 'RegQueryInfoKey' then
  begin
    if A[3] <> 0 then Exit(87);
    for J := 2 to 11 do if (J <> 3) and (A[J] <> 0) then begin if J = 11 then FCheck(A[J], 8, True) else FCheck(A[J], 4, True); end;
    if A[1] <> 0 then begin if (A[2] = 0) or (ReadValue(A[2], 4) = 0) then Exit(234); FCheck(A[1], 1 + Ord(Wide), True); end;
    Count := 0; MaxName := 0;
    for J := 0 to High(FKeys) do if FKeys[J].Active and WinSameText(ParentPath(FKeys[J].Path), FKeys[I].Path) then
    begin Inc(Count); S := LeafName(FKeys[J].Path); if Length(S) > MaxName then MaxName := Length(S); end;
    if A[1] <> 0 then WriteText(A[1], '', Wide); if A[2] <> 0 then WriteValue(A[2], 4, 0);
    if A[4] <> 0 then WriteValue(A[4], 4, Count); if A[5] <> 0 then WriteValue(A[5], 4, MaxName); if A[6] <> 0 then WriteValue(A[6], 4, 0);
    MaxName := 0; MaxData := 0;
    for J := 0 to High(FKeys[I].Values) do
    begin
      if Length(FKeys[I].Values[J].Name) > MaxName then MaxName := Length(FKeys[I].Values[J].Name);
      Size := Length(FKeys[I].Values[J].Data); if not Wide and StringKind(FKeys[I].Values[J].Kind) then Size := Size div 2;
      if Size > UInt64(MaxData) then MaxData := Integer(Size);
    end;
    if A[7] <> 0 then WriteValue(A[7], 4, Length(FKeys[I].Values)); if A[8] <> 0 then WriteValue(A[8], 4, MaxName);
    if A[9] <> 0 then WriteValue(A[9], 4, MaxData); if A[10] <> 0 then WriteValue(A[10], 4, 0); if A[11] <> 0 then WriteValue(A[11], 8, FileTimeValue); Exit;
  end;
  Result := 120;
end;

function TEmuWindows.IsProcess(AHandle: UInt64): Boolean;
begin
  Result := (AHandle = High(UInt64)) or ((FPointerBytes = 4) and (AHandle = $FFFFFFFF)) or (HandleIndex(AHandle, hkProcess) >= 0);
end;

function TEmuWindows.ProcessApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
var N, S: string; Wide, First, IsModule: Boolean; H, I, W, Size, NameAt, BaseAt, K: Integer; Cap, Need: UInt64;
  function Fail(Code: Cardinal; Value: UInt64 = 0): UInt64;
  begin AError := Code; Result := Value; end;
begin
  Result := 0; N := BaseName(AName); Wide := AName[Length(AName)] = 'W'; if Wide then W := 2 else W := 1;
  if N = 'OpenProcess' then
  begin
    if A[2] <> GuestPid then Exit(Fail(87)); if (A[0] and not UInt64($101410)) <> 0 then Exit(Fail(5)); Exit(NewHandle(hkProcess, GuestPid, Cardinal(A[0])));
  end;
  if N = 'CreateToolhelp32Snapshot' then
  begin
    if ((A[0] and not UInt64($8000001F)) <> 0) or ((A[0] and $1F) = 0) then begin if FPointerBytes = 8 then Exit(Fail(87, High(UInt64))) else Exit(Fail(87, $FFFFFFFF)); end;
    if ((A[0] and $18) <> 0) and (A[1] <> 0) and (A[1] <> GuestPid) then begin if FPointerBytes = 8 then Exit(Fail(87, High(UInt64))) else Exit(Fail(87, $FFFFFFFF)); end;
    Result := NewHandle(hkSnapshot, 0); H := HandleIndex(Result); FHandles[H].Flags := Cardinal(A[0]); FHandles[H].Cursor := -1; FHandles[H].Position := -1;
    Budget(0, UInt64(Length(FModules)) * SizeOf(TEmuWinModule)); FHandles[H].Modules := Copy(FModules); Exit;
  end;
  if InNames(N, 'Process32First,Process32Next,Module32First,Module32Next') then
  begin
    H := HandleIndex(A[0], hkSnapshot); if H < 0 then Exit(Fail(6)); IsModule := Copy(N, 1, 6) = 'Module'; First := Pos('First', N) <> 0;
    if First then I := 0 else if IsModule then I := Integer(FHandles[H].Position) + 1 else I := FHandles[H].Cursor + 1;
    if IsModule then
    begin
      if ((FHandles[H].Flags and $18) = 0) or (I >= Length(FHandles[H].Modules)) then Exit(Fail(18));
      if FPointerBytes = 8 then begin NameAt := 48; BaseAt := 24; end else begin NameAt := 32; BaseAt := 20; end;
      Size := NameAt + 516 * W; if FPointerBytes = 8 then Size := (Size + 7) and not 7;
    end
    else
    begin
      if ((FHandles[H].Flags and 2) = 0) or (I > 0) then Exit(Fail(18));
      if FPointerBytes = 8 then NameAt := 44 else NameAt := 36; Size := NameAt + 260 * W; if FPointerBytes = 8 then Size := (Size + 7) and not 7; BaseAt := 0;
    end;
    if ReadValue(A[1], 4) <> UInt64(Size) then Exit(Fail(24)); FCheck(A[1], Size, True); Zero(A[1], Size); WriteValue(A[1], 4, Size);
    WriteValue(A[1] + 8, 4, GuestPid);
    if IsModule then
    begin
      WriteValue(A[1] + 4, 4, 1); WriteValue(A[1] + 12, 4, $FFFF); WriteValue(A[1] + 16, 4, $FFFF);
      WriteValue(A[1] + UInt64(BaseAt), FPointerBytes, FHandles[H].Modules[I].Base);
      WriteValue(A[1] + UInt64(BaseAt + FPointerBytes), 4, FHandles[H].Modules[I].Size);
      WriteValue(A[1] + UInt64(NameAt - FPointerBytes), FPointerBytes, FHandles[H].Modules[I].Base);
      WriteText(A[1] + UInt64(NameAt), Copy(FHandles[H].Modules[I].Name, 1, 255), Wide);
      WriteText(A[1] + UInt64(NameAt + 256 * W), Copy(FHandles[H].Modules[I].Path, 1, 259), Wide);
    end
    else
    begin
      WriteValue(A[1] + UInt64(NameAt - 16), 4, 1); WriteValue(A[1] + UInt64(NameAt - 12), 4, 4); WriteValue(A[1] + UInt64(NameAt - 8), 4, 8);
      WriteText(A[1] + UInt64(NameAt), 'app.exe', Wide);
    end;
    if IsModule then FHandles[H].Position := I else FHandles[H].Cursor := I; Exit(1);
  end;
  if N = 'EnumProcesses' then
  begin
    FCheck(A[2], 4, True); if A[1] >= 4 then begin FCheck(A[0], 4, True); WriteValue(A[0], 4, GuestPid); WriteValue(A[2], 4, 4); end else WriteValue(A[2], 4, 0); Exit(1);
  end;
  if not IsProcess(A[0]) then Exit(Fail(6));
  if N = 'GetProcessId' then Exit(GuestPid);
  if N = 'GetExitCodeProcess' then begin WriteValue(A[1], 4, 259); Exit(1); end;
  if N = 'QueryFullProcessImageName' then
  begin
    if A[1] > 1 then Exit(Fail(87)); S := 'C:\app.exe'; if A[1] = 1 then S := '\Device\HarddiskVolume1\app.exe';
    Cap := ReadValue(A[3], 4); FCheck(A[3], 4, True); if Cap <= UInt64(Length(S)) then Exit(Fail(122));
    FCheck(A[2], (Length(S) + 1) * W, True); WriteText(A[2], S, Wide); WriteValue(A[3], 4, Length(S)); Exit(1);
  end;
  if (N = 'EnumProcessModules') or (N = 'EnumProcessModulesEx') then
  begin
    if (N = 'EnumProcessModulesEx') and (A[4] > 3) then Exit(Fail(87));
    Need := UInt64(Length(FModules)) * UInt64(FPointerBytes); Cap := A[2] div UInt64(FPointerBytes); if Cap > UInt64(Length(FModules)) then Cap := Length(FModules);
    FCheck(A[3], 4, True); FCheck(A[1], Integer(Cap) * FPointerBytes, True);
    for I := 0 to Integer(Cap) - 1 do WriteValue(A[1] + UInt64(I * FPointerBytes), FPointerBytes, FModules[I].Base);
    WriteValue(A[3], 4, Need); Exit(1);
  end;
  I := -1; for K := 0 to High(FModules) do if (FModules[K].Base = A[1]) or ((FModules[K].Alias <> 0) and (FModules[K].Alias = A[1])) or ((K = 0) and (A[1] = 0)) then begin I := K; Break; end;
  if I < 0 then Exit(Fail(126));
  if N = 'GetModuleInformation' then
  begin
    Size := 12; if FPointerBytes = 8 then Size := 24; if A[3] < UInt64(Size) then Exit(Fail(122));
    FCheck(A[2], Size, True); Zero(A[2], Size); WriteValue(A[2], FPointerBytes, FModules[I].Base); WriteValue(A[2] + UInt64(FPointerBytes), 4, FModules[I].Size);
    Exit(1);
  end;
  if N = 'GetModuleBaseName' then S := FModules[I].Name else S := FModules[I].Path;
  if A[3] = 0 then Exit(Fail(122)); Cap := A[3]; if Cap > UInt64(Length(S)) then Cap := Length(S) + 1;
  WriteText(A[2], Copy(S, 1, Integer(Cap) - 1), Wide); if A[3] <= UInt64(Length(S)) then begin AError := 122; Exit(A[3]); end; Result := Length(S);
end;

function TEmuWindows.EnvironmentApi(const AName: string; const A: TEmuWinArgs; var AError: Cardinal): UInt64;
var N, S, P: string; Wide: Boolean; I, J, W: Integer; Buffer, Cap, Need: UInt64;
  function Fail(Code: Cardinal): UInt64;
  begin AError := Code; Result := 0; end;
begin
  Result := 0; N := BaseName(AName); Wide := AName[Length(AName)] = 'W'; W := 1 + Ord(Wide);
  if N = 'GetACP' then Exit(1252);
  if N = 'GetOEMCP' then Exit(437);
  if N = 'GetCPInfo' then
  begin
    if not ((A[0] = 0) or (A[0] = 1) or (A[0] = 1252) or (A[0] = 437) or (A[0] = 65001)) then Exit(Fail(87));
    FCheck(A[1], 20, True); Zero(A[1], 20); if A[0] = 65001 then WriteValue(A[1], 4, 4) else WriteValue(A[1], 4, 1);
    WriteValue(A[1] + 4, 1, Ord('?')); Exit(1);
  end;
  if N = 'SetEnvironmentVariable' then
  begin
    S := ReadText(A[0], Wide); if (S = '') or (Pos('=', S) <> 0) then Exit(Fail(87));
    if A[1] = 0 then
    begin
      I := EnvIndex(S); if I >= 0 then begin Budget(Length(FEnv[I].Value) * 2, 0); for J := I to High(FEnv) - 1 do FEnv[J] := FEnv[J + 1]; SetLength(FEnv, Length(FEnv) - 1); end;
    end
    else SetEnv(S, ReadText(A[1], Wide)); Exit(1);
  end;
  if N = 'SetCurrentDirectory' then
  begin
    P := PathOf(ReadText(A[0], Wide)); I := FindFile(P); if I < 0 then Exit(Fail(3)); if (FFiles[I].Attributes and $10) = 0 then Exit(Fail(267)); FCwd := FFiles[I].Path; Exit(1);
  end;
  if N = 'GetEnvironmentStrings' then
  begin
    if Length(FEnvBlocks) >= MaxObjects then FLimit('virtual environment block limit');
    S := ''; for I := 0 to High(FEnv) do S := S + FEnv[I].Name + '=' + FEnv[I].Value + #0;
    if S = '' then S := #0; Budget(0, SizeOf(TEmuWinEnvironmentBlock));
    Result := FAlloc(UInt64(Length(S) + 1) * UInt64(W));
    if Wide then WriteText(Result, S, True)
    else
    begin
      FCheck(Result, Length(S) + 1, True);
      for I := 1 to Length(S) do FWrite(Result + UInt64(I - 1), EncodeOem(S[I])); FWrite(Result + UInt64(Length(S)), 0);
    end;
    I := Length(FEnvBlocks); SetLength(FEnvBlocks, I + 1); FEnvBlocks[I].Address := Result; FEnvBlocks[I].Wide := Wide; FEnvBlocks[I].Active := True; Exit;
  end;
  if N = 'FreeEnvironmentStrings' then
  begin
    for I := 0 to High(FEnvBlocks) do if FEnvBlocks[I].Active and (FEnvBlocks[I].Address = A[0]) and (FEnvBlocks[I].Wide = Wide) then
    begin FEnvBlocks[I].Active := False; Exit(1); end;
    Exit(Fail(87));
  end;
  if N = 'GetEnvironmentVariable' then
  begin
    I := EnvIndex(ReadText(A[0], Wide)); if I < 0 then Exit(Fail(203)); S := FEnv[I].Value; Buffer := A[1]; Cap := A[2];
  end
  else if N = 'ExpandEnvironmentStrings' then begin S := Expand(ReadText(A[0], Wide)); Buffer := A[1]; Cap := A[2]; end
  else if N = 'GetCurrentDirectory' then begin S := FCwd; Buffer := A[1]; Cap := A[0]; end
  else if N = 'GetTempPath' then begin I := EnvIndex('TEMP'); if I >= 0 then S := FEnv[I].Value else S := 'C:\Windows'; if (S = '') or (S[Length(S)] <> '\') then S := S + '\'; Buffer := A[1]; Cap := A[0]; end
  else if N = 'GetWindowsDirectory' then begin S := 'C:\Windows'; Buffer := A[0]; Cap := A[1]; end
  else if N = 'GetSystemDirectory' then begin S := 'C:\Windows\System32'; Buffer := A[0]; Cap := A[1]; end
  else if (N = 'GetComputerName') or (N = 'GetUserName') then
  begin
    if N = 'GetComputerName' then S := 'DESKTOP-ANALYSIS' else S := 'analyst';
    Buffer := A[0]; Cap := ReadValue(A[1], 4); FCheck(A[1], 4, True);
    if Cap <= UInt64(Length(S)) then begin WriteValue(A[1], 4, Length(S) + 1); if N = 'GetComputerName' then Exit(Fail(111)) else Exit(Fail(122)); end;
    WriteText(Buffer, S, Wide); Need := Length(S); if N = 'GetUserName' then Inc(Need); WriteValue(A[1], 4, Need); Exit(1);
  end
  else if N = 'GetFullPathName' then
  begin
    S := PathOf(ReadText(A[0], Wide)); if S = '' then Exit(Fail(123)); Buffer := A[2]; Cap := A[1];
    if (Cap > UInt64(Length(S))) and (A[3] <> 0) then FCheck(A[3], FPointerBytes, True);
  end
  else if N = 'GetModuleFileName' then
  begin
    I := -1; for J := 0 to High(FModules) do if (FModules[J].Base = A[0]) or ((FModules[J].Alias <> 0) and (FModules[J].Alias = A[0])) or ((J = 0) and (A[0] = 0)) then begin I := J; Break; end;
    if I < 0 then Exit(Fail(126)); S := FModules[I].Path; Buffer := A[1]; Cap := A[2];
    if Cap = 0 then Exit(Fail(122));
    if Cap <= UInt64(Length(S)) then begin WriteText(Buffer, Copy(S, 1, Integer(Cap) - 1), Wide); AError := 122; Exit(Cap); end;
  end
  else Exit(Fail(120));
  Need := Length(S) + 1; if Cap < Need then Exit(Need); WriteText(Buffer, S, Wide);
  if (N = 'GetFullPathName') and (A[3] <> 0) then WriteValue(A[3], FPointerBytes, Buffer + UInt64(Length(S) - Length(LeafName(S))) * UInt64(W));
  if N = 'ExpandEnvironmentStrings' then Result := Need else Result := Length(S);
end;

function TEmuWindows.Dispatch(const AModule, AName: string; const AArgs: TEmuWinArgs; var ALastError: Cardinal; out AResult: UInt64): Boolean;
var N: string;
begin
  Result := EmuWindowsApiArgs(AModule, AName, FPointerBytes = 8) >= 0; AResult := 0; if not Result then Exit;
  N := BaseName(AName); FOperation := AName;
  if (N = 'CloseHandle') and (AArgs[0] >= $F20) and (AArgs[0] < $1330) and ((AArgs[0] and 3) = 0) then begin AResult := 1; Exit; end;
  if Copy(N, 1, 3) = 'Reg' then AResult := RegistryApi(AName, AArgs)
  else if InNames(N, 'CreateFile,ReadFile,WriteFile,GetFileSize,GetFileSizeEx,SetFilePointer,SetFilePointerEx,SetEndOfFile,FlushFileBuffers,GetFileType,CloseHandle,GetFileAttributes,SetFileAttributes,DeleteFile,CopyFile,MoveFile,CreateDirectory,RemoveDirectory,FindFirstFile,FindNextFile,FindClose') then AResult := FileApi(AName, AArgs, ALastError)
  else if InNames(N, 'CreateToolhelp32Snapshot,Process32First,Process32Next,Module32First,Module32Next,EnumProcesses,EnumProcessModules,EnumProcessModulesEx,GetModuleFileNameEx,GetModuleBaseName,GetModuleInformation,OpenProcess,GetProcessId,GetExitCodeProcess,QueryFullProcessImageName') then AResult := ProcessApi(AName, AArgs, ALastError)
  else AResult := EnvironmentApi(AName, AArgs, ALastError);
end;

end.
