// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.LiveProcess;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// A read-only view of a running process for the live form analysis. It opens the process with the right to read its memory and nothing else
// (PROCESS_VM_READ and PROCESS_QUERY_INFORMATION): the process is not suspended, nothing is written into it and no code is run in it. The private
// memory (the heap, where the objects live) is copied into memory regions of the snapshot unit, page by page where a read fails, and what could
// not be read is listed. Memory of a running program changes while it is read: the copy is not one moment, so the values that changed between two
// reads are marked by the caller (ReadProcessRegions twice) and are not stated as facts.
// Windows only.

interface

uses
  {$IFDEF FPC}Windows, SysUtils{$ELSE}Winapi.Windows, System.SysUtils{$ENDIF}, NativeLens.Delphi.Snapshot;

type
  TLiveMissingRange = record
    VA: UInt64;
    Size: UInt64;
  end;

  TLiveProcessInfo = record
    ProcessID: Cardinal;
    ModulePath: string;
    ModuleBase: UInt64;            // where the program was loaded
    ModuleSize: Cardinal;
    Is32Bit: Boolean;              // a 32 bit process (on 64 bit Windows: WOW64)
    RegionsRead: Integer;
    BytesRead: UInt64;
    Missing: TArray<TLiveMissingRange>;   // pages that could not be read
    Limited: Boolean;              // the byte budget ended the copy
    ErrorText: string;
  end;

const
  DefaultLiveBytes = UInt64(768) * 1024 * 1024;

// Opens the process, finds its main module and copies its private, readable memory. False with ErrorText if the process cannot be opened.
function ReadProcessRegions(ProcessID: Cardinal; MaxBytes: UInt64; out Regions: TArray<TDelphiMemoryRegion>; out Info: TLiveProcessInfo): Boolean;

// The memory image of the main module (from its base, the size of the image from its header): byte index = RVA, pages that cannot be read are zero and listed.
// This is the process dump of a packed program after it has unpacked itself; the bytes can be analysed with AnalyzeMappedDelphi.
function ReadModuleImage(ProcessID: Cardinal; out Image: TBytes; out Info: TLiveProcessInfo): Boolean;

implementation

type
  // MEMORY_BASIC_INFORMATION as the system writes it (the field names of the unit Windows differ between the compilers)
  TMemInfo = record
    BaseAddress: Pointer;
    AllocationBase: Pointer;
    AllocationProtect: DWORD;
    {$IF DEFINED(CPU64) OR DEFINED(CPU64BITS)}
    PartitionId: Word;
    {$IFEND}
    RegionSize: NativeUInt;
    State: DWORD;
    Protect: DWORD;
    MemType: DWORD;
  end;

function QueryMemory(Process: THandle; Address: Pointer; var Info: TMemInfo; Size: NativeUInt): NativeUInt; stdcall; external 'kernel32.dll' name 'VirtualQueryEx';

type
  TEnumModulesEx = function(Process: THandle; Modules: PHandle; Size: Cardinal; var Needed: Cardinal; Filter: Cardinal): LongBool; stdcall;
  TModuleInfoRec = record
    BaseOfDll: Pointer;
    SizeOfImage: Cardinal;
    EntryPoint: Pointer;
  end;
  TGetModuleInformation = function(Process: THandle; Module: THandle; var Info: TModuleInfoRec; Size: Cardinal): LongBool; stdcall;
  TGetModuleFileNameEx = function(Process: THandle; Module: THandle; Name: PWideChar; Size: Cardinal): Cardinal; stdcall;
  TIsWow64Process = function(Process: THandle; var Wow64: LongBool): LongBool; stdcall;

const
  LIST_MODULES_ALL = 3;
  PageSize = 4096;

function IsReadable(Protect: Cardinal): Boolean;
begin
  if (Protect and (PAGE_GUARD or PAGE_NOACCESS)) <> 0 then Exit(False);
  Result := (Protect and (PAGE_READONLY or PAGE_READWRITE or PAGE_WRITECOPY or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY)) <> 0;
end;

function ReadProcessRegions(ProcessID: Cardinal; MaxBytes: UInt64; out Regions: TArray<TDelphiMemoryRegion>; out Info: TLiveProcessInfo): Boolean;
var
  Process: THandle;
  Kernel: HMODULE;
  EnumModules: TEnumModulesEx;
  GetModInfo: TGetModuleInformation;
  GetModName: TGetModuleFileNameEx;
  Wow: TIsWow64Process;
  Mods: array[0..0] of THandle;
  Needed: Cardinal;
  MI: TModuleInfoRec;
  Name: array[0..1023] of WideChar;
  W: LongBool;
  Address, EndOfRegion: UInt64;
  MBI: TMemInfo;
  Region: TDelphiMemoryRegion;
  List: TArray<TDelphiMemoryRegion>;
  Count: Integer;
  Got: SIZE_T;
  Chunk: UInt64;
  Page: UInt64;
  Buf: TBytes;
  Miss: TArray<TLiveMissingRange>;
  MissCount: Integer;
  Total: UInt64;

  procedure Missed(VA, Size: UInt64);
  begin
    if (MissCount > 0) and (Miss[MissCount - 1].VA + Miss[MissCount - 1].Size = VA) then
    begin
      Inc(Miss[MissCount - 1].Size, Size);
      Exit;
    end;
    if MissCount = Length(Miss) then SetLength(Miss, MissCount * 2 + 16);
    Miss[MissCount].VA := VA;
    Miss[MissCount].Size := Size;
    Inc(MissCount);
  end;

begin
  Result := False;
  Regions := nil;
  Info := Default(TLiveProcessInfo);
  Info.ProcessID := ProcessID;
  Kernel := GetModuleHandle('kernel32.dll');
  EnumModules := TEnumModulesEx(GetProcAddress(Kernel, 'K32EnumProcessModulesEx'));
  GetModInfo := TGetModuleInformation(GetProcAddress(Kernel, 'K32GetModuleInformation'));
  GetModName := TGetModuleFileNameEx(GetProcAddress(Kernel, 'K32GetModuleFileNameExW'));
  Wow := TIsWow64Process(GetProcAddress(Kernel, 'IsWow64Process'));
  if not Assigned(EnumModules) or not Assigned(GetModInfo) then
  begin
    Info.ErrorText := 'The module functions of Windows are not available';
    Exit;
  end;
  // only the rights to read: no write, no thread, no execute
  Process := OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ, False, ProcessID);
  if Process = 0 then
  begin
    Info.ErrorText := 'The process cannot be opened for reading (error ' + IntToStr(GetLastError) + ')';
    Exit;
  end;
  try
    W := False;
    if Assigned(Wow) then Wow(Process, W);
    Info.Is32Bit := W;
    Needed := 0;
    if not EnumModules(Process, @Mods[0], SizeOf(Mods), Needed, LIST_MODULES_ALL) or (Needed = 0) then
    begin
      Info.ErrorText := 'The modules of the process cannot be listed (error ' + IntToStr(GetLastError) + ')';
      Exit;
    end;
    // the first module is the program
    if GetModInfo(Process, Mods[0], MI, SizeOf(MI)) then
    begin
      Info.ModuleBase := UInt64(NativeUInt(MI.BaseOfDll));
      Info.ModuleSize := MI.SizeOfImage;
    end;
    if Assigned(GetModName) then
    begin
      FillChar(Name, SizeOf(Name), 0);
      if GetModName(Process, Mods[0], @Name[0], Length(Name) - 1) > 0 then Info.ModulePath := Name;
    end;
    Count := 0;
    MissCount := 0;
    Total := 0;
    Address := 0;
    SetLength(Buf, 0);
    while Address < UInt64($7FFFFFFF0000) do
    begin
      if QueryMemory(Process, Pointer(NativeUInt(Address)), MBI, SizeOf(MBI)) = 0 then Break;
      EndOfRegion := UInt64(NativeUInt(MBI.BaseAddress)) + UInt64(MBI.RegionSize);
      if EndOfRegion <= Address then Break;
      // the heap and the stacks: committed private memory that can be read; of the program's own image only what is writable (its global variables)
      if (MBI.State = MEM_COMMIT) and IsReadable(MBI.Protect) and
         ((MBI.MemType = MEM_PRIVATE) or
          ((MBI.MemType = MEM_IMAGE) and (UInt64(NativeUInt(MBI.BaseAddress)) >= Info.ModuleBase) and
           (UInt64(NativeUInt(MBI.BaseAddress)) < Info.ModuleBase + Info.ModuleSize) and ((MBI.Protect and (PAGE_READWRITE or PAGE_EXECUTE_READWRITE)) <> 0))) then
      begin
        if Total + UInt64(MBI.RegionSize) > MaxBytes then
        begin
          Info.Limited := True;
          Break;
        end;
        SetLength(Region.Bytes, MBI.RegionSize);
        Region.VA := UInt64(NativeUInt(MBI.BaseAddress));
        // one read; where it fails, page by page
        Got := 0;
        if not ReadProcessMemory(Process, MBI.BaseAddress, @Region.Bytes[0], MBI.RegionSize, Got) or (Got <> MBI.RegionSize) then
        begin
          Page := 0;
          while Page < UInt64(MBI.RegionSize) do
          begin
            Chunk := PageSize;
            if Page + Chunk > UInt64(MBI.RegionSize) then Chunk := UInt64(MBI.RegionSize) - Page;
            Got := 0;
            if not ReadProcessMemory(Process, Pointer(NativeUInt(Region.VA + Page)), @Region.Bytes[Page], Chunk, Got) or (Got <> Chunk) then
            begin
              FillChar(Region.Bytes[Page], Chunk, 0);
              Missed(Region.VA + Page, Chunk);
            end;
            Inc(Page, Chunk);
          end;
        end;
        if Count = Length(List) then SetLength(List, Count * 2 + 64);
        List[Count] := Region;
        Inc(Count);
        Inc(Total, UInt64(MBI.RegionSize));
        Region.Bytes := nil;
      end;
      Address := EndOfRegion;
    end;
    SetLength(List, Count);
    SetLength(Miss, MissCount);
    Regions := List;
    Info.RegionsRead := Count;
    Info.BytesRead := Total;
    Info.Missing := Miss;
    Result := True;
  finally
    CloseHandle(Process);
  end;
end;

function ReadModuleImage(ProcessID: Cardinal; out Image: TBytes; out Info: TLiveProcessInfo): Boolean;
var
  Process: THandle;
  Kernel: HMODULE;
  EnumModules: TEnumModulesEx;
  GetModInfo: TGetModuleInformation;
  GetModName: TGetModuleFileNameEx;
  Wow: TIsWow64Process;
  Mods: array[0..0] of THandle;
  Needed: Cardinal;
  MI: TModuleInfoRec;
  Name: array[0..1023] of WideChar;
  W: LongBool;
  Offset: UInt64;
  Got: SIZE_T;
  Miss: TArray<TLiveMissingRange>;
  MissCount: Integer;
begin
  Result := False;
  Image := nil;
  Info := Default(TLiveProcessInfo);
  Info.ProcessID := ProcessID;
  Kernel := GetModuleHandle('kernel32.dll');
  EnumModules := TEnumModulesEx(GetProcAddress(Kernel, 'K32EnumProcessModulesEx'));
  GetModInfo := TGetModuleInformation(GetProcAddress(Kernel, 'K32GetModuleInformation'));
  GetModName := TGetModuleFileNameEx(GetProcAddress(Kernel, 'K32GetModuleFileNameExW'));
  Wow := TIsWow64Process(GetProcAddress(Kernel, 'IsWow64Process'));
  if not Assigned(EnumModules) or not Assigned(GetModInfo) then
  begin
    Info.ErrorText := 'The module functions of Windows are not available';
    Exit;
  end;
  Process := OpenProcess(PROCESS_QUERY_INFORMATION or PROCESS_VM_READ, False, ProcessID);
  if Process = 0 then
  begin
    Info.ErrorText := 'The process cannot be opened for reading (error ' + IntToStr(GetLastError) + ')';
    Exit;
  end;
  try
    W := False;
    if Assigned(Wow) then Wow(Process, W);
    Info.Is32Bit := W;
    Needed := 0;
    if not EnumModules(Process, @Mods[0], SizeOf(Mods), Needed, LIST_MODULES_ALL) or (Needed = 0) or
       not GetModInfo(Process, Mods[0], MI, SizeOf(MI)) then
    begin
      Info.ErrorText := 'The main module cannot be found (error ' + IntToStr(GetLastError) + ')';
      Exit;
    end;
    Info.ModuleBase := UInt64(NativeUInt(MI.BaseOfDll));
    Info.ModuleSize := MI.SizeOfImage;
    if Assigned(GetModName) then
    begin
      FillChar(Name, SizeOf(Name), 0);
      if GetModName(Process, Mods[0], @Name[0], Length(Name) - 1) > 0 then Info.ModulePath := Name;
    end;
    if (MI.SizeOfImage = 0) or (MI.SizeOfImage > 512 * 1024 * 1024) then
    begin
      Info.ErrorText := 'The size of the image is not plausible';
      Exit;
    end;
    SetLength(Image, MI.SizeOfImage);
    MissCount := 0;
    Offset := 0;
    while Offset < MI.SizeOfImage do
    begin
      Got := 0;
      if not ReadProcessMemory(Process, Pointer(NativeUInt(Info.ModuleBase + Offset)), @Image[Offset], PageSize, Got) or (Got <> PageSize) then
      begin
        FillChar(Image[Offset], PageSize, 0);
        if (MissCount > 0) and (Miss[MissCount - 1].VA + Miss[MissCount - 1].Size = Info.ModuleBase + Offset) then Inc(Miss[MissCount - 1].Size, PageSize)
        else
        begin
          if MissCount = Length(Miss) then SetLength(Miss, MissCount * 2 + 16);
          Miss[MissCount].VA := Info.ModuleBase + Offset;
          Miss[MissCount].Size := PageSize;
          Inc(MissCount);
        end;
      end;
      Inc(Offset, PageSize);
    end;
    SetLength(Miss, MissCount);
    Info.Missing := Miss;
    Info.BytesRead := MI.SizeOfImage;
    Result := True;
  finally
    CloseHandle(Process);
  end;
end;

end.
