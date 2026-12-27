// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.EmuUnpack;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The last way to unpack a packed 32 bit program: its loader is carried out by the interpreter of NativeLens.Emu.X86 (in memory; nothing is run on the processor, no call into Windows is
// made) until it jumps into the code that it has written. Used when no unpacker that knows the packer (UPX, MPRESS, Petite) has an answer: ASPack, Upack, PECompact, packers that were
// changed so that their names are not found, and so on. The run is only started for a file that looks packed (see LooksPacked), so an ordinary program is not interpreted.

interface

uses
  {$IFDEF FPC}SysUtils, SyncObjs{$ELSE}System.SysUtils, System.SyncObjs{$ENDIF}, NativeLens.Delphi.Imports;

// True when the entry point of the file is not in the first section (the compilers put the start code of the program there) or the first section is empty on disk and large in memory
// (the place that a packer unpacks to): 32 bit and 64 bit PE files (x86 and x64)
function LooksPacked(const AFile: TBytes): Boolean;

// The loader is interpreted. Image: the memory of the image after the run (byte index = RVA); Imports: the imports that the loader resolved, sorted by slot. False: the run did not end
// in a jump into the unpacked code (Note says why). The imports are kept for the same bytes (see EmuCachedImports).
// The interpreter runs in a worker process (NativeLens.EmuWorker.exe: job object, restricted token, watchdog; see NativeLens.Delphi.EmuWorker) when that program is there. Without it nothing is interpreted (the
// note says so), unless inProcess is set in the section emulation of settings.json (Auto: --emu-inprocess): then in this process.
function EmuUnpackImage(const AFile: TBytes; out AImage: TBytes; out AImageBase: UInt64; out AEntryRVA: Cardinal; out ANote: string): Boolean;

// The capture run: a 64 bit program (not .NET) is started at its entry point in the interpreter, on a made-up machine, and the PE files that it builds in its own memory (a loader that
// decodes or decrypts its payload) are returned as they were before the program wiped them. Same walls as EmuUnpackImage (worker process; without it nothing is interpreted unless
// inProcess in the section emulation of settings.json). The limits are four times those of the unpacker. False: nothing was found (ANote says why: where the run stopped, a limit, the worker).
function EmuCapturePrograms(const AFile: TBytes; out APrograms: TArray<TBytes>; out ANotes: TArray<string>; out ANote: string): Boolean;

// The unpacked program as a PE file for reading and analysis (never started): the loader is interpreted as in EmuUnpackImage, the memory image becomes a file with a real import
// directory (see BuildDumpPe). False: the file did not unpack, or its image cannot be written as a file (ANote says why).
function EmuUnpackToFile(const AFile: TBytes; out APe: TBytes; out ANote: string): Boolean;

// The imports of the last EmuUnpackImage of exactly this array of bytes (the same array, not a copy of equal content)
function EmuCachedImports(const AFile: TBytes; out AEntries: TArray<TDelphiImportEntry>): Boolean;

// True when the last EmuUnpackImage of a file with exactly this content ended only because the program itself had started (a call of the unpacked program from code that the loader wrote):
// the image that came back is then the one of the loader, and the payload that it builds in memory is better looked for by the capture run (EmuCapturePrograms).
function EmuUnpackStartedOnly(const AFile: TBytes): Boolean;

implementation

uses
  NativeLens.Emu.X86, NativeLens.Emu.X64, NativeLens.Delphi.EmuWorker, NativeLens.Delphi.EmuSettings, NativeLens.Delphi.EmuAdvanced, NativeLens.Delphi.DumpPe;

var
  GLock: TCriticalSection;
  GFile: TBytes;
  GImports: TArray<TDelphiImportEntry>;
  GStartedKey: UInt64;     // content key of the file whose last unpack ended with 'the program started' (0 = none)

function ContentKey(const AFile: TBytes): UInt64;
var
  I: Integer;
begin
  // FNV-1a over all bytes, and the length; 0 is kept for 'none'
  Result := UInt64($CBF29CE484222325) xor UInt64(Length(AFile));
  for I := 0 to High(AFile) do
    Result := (Result xor AFile[I]) * UInt64($100000001B3);
  if Result = 0 then Result := 1;
end;

function EmuUnpackStartedOnly(const AFile: TBytes): Boolean;
begin
  Result := False;
  if Length(AFile) = 0 then Exit;
  GLock.Enter;
  try
    Result := (GStartedKey <> 0) and (GStartedKey = ContentKey(AFile));
  finally
    GLock.Leave;
  end;
end;

function LE16At(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 2 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8);
end;

function LE32At(const B: TBytes; O: Integer): Cardinal;
begin
  if (O < 0) or (O + 4 > Length(B)) then Exit(0);
  Result := Cardinal(B[O]) or (Cardinal(B[O + 1]) shl 8) or (Cardinal(B[O + 2]) shl 16) or (Cardinal(B[O + 3]) shl 24);
end;

function LooksPacked(const AFile: TBytes): Boolean;
var
  PE, Opt, NSec, SecAt, I: Integer;
  LEntry, VA, VSize, RawSize: Cardinal;
begin
  Result := False;
  if (Length(AFile) < $200) or (LE16At(AFile, 0) <> $5A4D) then Exit;
  PE := Integer(LE32At(AFile, $3C));
  if (PE < 0) or (PE + 24 > Length(AFile)) or (LE32At(AFile, PE) <> $4550) then Exit;
  if not (((LE16At(AFile, PE + 4) = $14C) and (LE16At(AFile, PE + 24) = $10B)) or ((LE16At(AFile, PE + 4) = $8664) and (LE16At(AFile, PE + 24) = $20B))) then Exit;
  NSec := Integer(LE16At(AFile, PE + 6));
  Opt := PE + 24;
  if (NSec < 1) or (NSec > 96) then Exit;
  // a .NET program has no machine code of its own at the entry point
  if (LE16At(AFile, Opt) = $10B) and (LE32At(AFile, Opt + 96 + 14 * 8) <> 0) then Exit;
  if (LE16At(AFile, Opt) = $20B) and (LE32At(AFile, Opt + 112 + 14 * 8) <> 0) then Exit;
  LEntry := LE32At(AFile, Opt + 16);
  SecAt := Opt + Integer(LE16At(AFile, PE + 20));
  // Petite: a section named "petite" holds the data of the loader; the entry point can be in the first section
  for I := 0 to NSec - 1 do
    if (SecAt + I * 40 + 8 <= Length(AFile)) and (LE32At(AFile, SecAt + I * 40) = $69746570) and (LE16At(AFile, SecAt + I * 40 + 4) = $6574) then Exit(True);
  for I := 0 to NSec - 1 do
  begin
    VSize := LE32At(AFile, SecAt + I * 40 + 8);
    VA := LE32At(AFile, SecAt + I * 40 + 12);
    RawSize := LE32At(AFile, SecAt + I * 40 + 16);
    if (I = 0) and (RawSize = 0) and (VSize > $1000) then Exit(True);
    if (LEntry >= VA) and (LEntry < VA + VSize) then
      Exit(I > 0);
  end;
end;

// One run of one interpreter (basic or advanced), in the worker process or, when allowed, in this one. AFailNote: why it did not unpack (stop, note, the limits).
function RunOneEngine(const AFile: TBytes; AAdvanced, AUseWorker: Boolean; const ASettings: TEmuSettings; out AResult: TEmuResult; out AWorkerNote, AFailNote: string): Boolean;
var
  LEngineName: string;
begin
  AWorkerNote := '';
  AFailNote := '';
  AResult := Default(TEmuResult);
  if AAdvanced then LEngineName := 'advanced' else LEngineName := 'basic';
  if AUseWorker then
    Result := EmuUnpackInWorker(AFile, AResult, AWorkerNote, AAdvanced)
  else if AAdvanced then
    Result := EmuAdvUnpack(AFile, ASettings.Run, AResult)
  else if LE16At(AFile, Integer(LE32At(AFile, $3C)) + 4) = $8664 then
    Result := Emu64Unpack(AFile, ASettings.Run, AResult)
  else
    Result := EmuUnpack(AFile, ASettings.Run, AResult);
  if AResult.Engine = '' then AResult.Engine := LEngineName;
  if Result then Exit;
  if AUseWorker and (AResult.Stop = esNone) and (AResult.Note = '') then
    // the worker gave no result at all (stopped by the watchdog, crashed, a limit of the job): its note says why
    AFailNote := AWorkerNote
  else
  begin
    if AResult.Stop = esNone then
      AFailNote := 'not run'
    else
      AFailNote := EmuStopText(AResult.Stop);
    if AResult.Note <> '' then AFailNote := AFailNote + ' (' + AResult.Note + ')';
  end;
end;

function EmuUnpackImage(const AFile: TBytes; out AImage: TBytes; out AImageBase: UInt64; out AEntryRVA: Cardinal; out ANote: string): Boolean;
var
  LResult: TEmuResult;
  LEntries: TArray<TDelphiImportEntry>;
  I: Integer;
  LOk, LUsedWorker, LAdvanced: Boolean;
  LWorkerNote, LFailNote, LBasicFail: string;
  LSettings: TEmuSettings;
  LPass, LCount: Integer;
begin
  Result := False;
  AImage := nil;
  AImageBase := 0;
  AEntryRVA := 0;
  ANote := '';
  if not LooksPacked(AFile) then
  begin
    ANote := 'the entry point is in the first section: not interpreted';
    Exit;
  end;
  try
    LWorkerNote := '';
    LSettings := EmuSettings;
    LUsedWorker := FindEmuWorker <> '';
    if (not LUsedWorker) and (not LSettings.AllowInProcess) then
    begin
      ANote := 'interpreting the loader: not done, NativeLens.EmuWorker.exe was not found (keep it next to the programs; to run the interpreter inside this program on purpose set inProcess in the section emulation of settings.json, Auto: --emu-inprocess)';
      Exit;
    end;
    // the engines in the order in which they are tried: auto = the basic interpreter first, the advanced one as the second way
    case LSettings.Engine of
      eeBasic: LCount := 1;
      eeAdvanced: LCount := 1;
    else
      LCount := 2;
    end;
    LOk := False;
    LBasicFail := '';
    for LPass := 0 to LCount - 1 do
    begin
      LAdvanced := (LSettings.Engine = eeAdvanced) or ((LSettings.Engine = eeAuto) and (LPass = 1));
      LOk := RunOneEngine(AFile, LAdvanced, LUsedWorker, LSettings, LResult, LWorkerNote, LFailNote);
      if LOk then Break;
      if not LAdvanced then LBasicFail := LFailNote;
      // a limit of steps or time would be reached by the second interpreter as well: not tried again
      if (LPass = 0) and (LCount = 2) and (LResult.Stop in [esMaxSteps, esTimeLimit]) then Break;
    end;
    if not LOk then
    begin
      if LAdvanced and (LBasicFail <> '') then
        // both ran: the audit log of the advanced run says where it stopped
        ANote := 'interpreting the loader: ' + LBasicFail + '; the advanced interpreter: ' + EmuAdvDiagnosis(LResult)
      else
        ANote := 'interpreting the loader: ' + LFailNote;
      // a limit was the reason: say what the limits are and how to change them
      if (LResult.Stop in [esMaxSteps, esTimeLimit]) or (Pos('limit', ANote) > 0) then
        ANote := ANote + ' [' + EmuSettingsText(LSettings) + '; the section emulation of settings.json changes them]';
      Exit;
    end;
  except
    on E: Exception do
    begin
      ANote := 'interpreting the loader failed: ' + E.Message;
      Exit;
    end;
  end;
  SetLength(LEntries, Length(LResult.Imports));
  for I := 0 to High(LResult.Imports) do
  begin
    LEntries[I].Module := LResult.Imports[I].Module;
    LEntries[I].Name := LResult.Imports[I].Name;
    LEntries[I].Ordinal := LResult.Imports[I].Ordinal;
    LEntries[I].SlotRVA := LResult.Imports[I].SlotRVA;
  end;
  GLock.Enter;
  try
    GFile := AFile;
    GImports := LEntries;
    if Pos('the program started', LResult.Note) > 0 then GStartedKey := ContentKey(AFile) else GStartedKey := 0;
  finally
    GLock.Leave;
  end;
  AImage := LResult.Image;
  if LResult.ImageBase64 <> 0 then AImageBase := LResult.ImageBase64 else AImageBase := LResult.ImageBase;
  AEntryRVA := LResult.OepRVA;
  ANote := Format('the loader was interpreted in memory (%d steps, nothing was run); the unpacked program starts at RVA 0x%x, %d imports were resolved by the loader',
    [LResult.Steps, LResult.OepRVA, Length(LEntries)]);
  if LUsedWorker then ANote := ANote + '; ' + LWorkerNote else ANote := ANote + '; in this process (no worker program found)';
  ANote := ANote + '; interpreter: ' + LResult.Engine;
  if (LResult.Engine = 'advanced') and (LBasicFail <> '') then ANote := ANote + ' (the basic one did not unpack: ' + LBasicFail + ')';
  if LResult.ImportsTruncated then ANote := ANote + '; the imports were read only in part';
  Result := True;
end;

function EmuCapturePrograms(const AFile: TBytes; out APrograms: TArray<TBytes>; out ANotes: TArray<string>; out ANote: string): Boolean;
var
  LResult: TEmuResult;
  LSettings: TEmuSettings;
  LLimits: TEmuLimits;
  LWorkerNote, LBasicFail: string;
  LOk, LUsedWorker, LAdvanced: Boolean;
  PE, LPass, LCount: Integer;
begin
  Result := False;
  APrograms := nil;
  ANotes := nil;
  ANote := '';
  PE := Integer(LE32At(AFile, $3C));
  if (Length(AFile) < $200) or (LE16At(AFile, 0) <> $5A4D) or (PE <= 0) or (LE32At(AFile, PE) <> $4550) or (LE16At(AFile, PE + 4) <> $8664) or (LE16At(AFile, PE + 24) <> $20B) then
  begin
    ANote := 'not a 64 bit PE file';
    Exit;
  end;
  if LE32At(AFile, PE + 24 + 112 + 14 * 8) <> 0 then
  begin
    ANote := 'a .NET program has no machine code of its own at the entry point';
    Exit;
  end;
  try
    LSettings := EmuSettings;
    LUsedWorker := FindEmuWorker <> '';
    if (not LUsedWorker) and (not LSettings.AllowInProcess) then
    begin
      ANote := 'not done: NativeLens.EmuWorker.exe was not found (keep it next to the programs; to run the interpreter inside this program on purpose set inProcess in the section emulation of settings.json)';
      Exit;
    end;
    LWorkerNote := '';
    LLimits := LSettings.Run;
    LLimits.MaxSteps := LLimits.MaxSteps * 4;
    LLimits.MaxMilliseconds := LLimits.MaxMilliseconds * 4;
    if LSettings.Engine = eeAuto then LCount := 2 else LCount := 1;
    LOk := False;
    for LPass := 0 to LCount - 1 do
    begin
      LAdvanced := (LSettings.Engine = eeAdvanced) or ((LSettings.Engine = eeAuto) and (LPass = 1));
      if LUsedWorker then
        LOk := EmuCaptureInWorker(AFile, LResult, LWorkerNote, LAdvanced)
      else if LAdvanced then
        LOk := EmuAdvCapture(AFile, LLimits, LResult)
      else
        LOk := Emu64Capture(AFile, LLimits, LResult);
      if LResult.Engine = '' then
        if LAdvanced then LResult.Engine := 'advanced' else LResult.Engine := 'basic';
      if LOk then Break;
      // not tried again with the second interpreter: a limit of steps or time, or a worker that gave no result at all
      if (LResult.Stop in [esMaxSteps, esTimeLimit]) or (LUsedWorker and (LResult.Stop = esNone) and (LResult.Note = '')) then Break;
      if (LPass = 0) and (LCount = 2) then LBasicFail := EmuAdvDiagnosis(LResult, 0);
    end;
    if not LOk then
    begin
      if LUsedWorker and (LResult.Stop = esNone) and (LResult.Note = '') then
        ANote := LWorkerNote
      else
      begin
        ANote := 'the run ended: ' + EmuStopText(LResult.Stop);
        if LResult.Note <> '' then ANote := ANote + ' (' + LResult.Note + ')';
        if (LResult.Engine = 'advanced') and (LBasicFail <> '') then ANote := ANote + '; the basic interpreter before: ' + LBasicFail + '; the advanced one: ' + EmuAdvDiagnosis(LResult);
        ANote := ANote + '; no program was found in the memory of the run';
        if (LResult.Stop in [esMaxSteps, esTimeLimit]) then
          ANote := ANote + ' [four times ' + EmuSettingsText(LSettings) + '; the section emulation of settings.json changes the limits]';
      end;
      Exit;
    end;
  except
    on E: Exception do
    begin
      ANote := 'interpreting failed: ' + E.Message;
      Exit;
    end;
  end;
  APrograms := LResult.Captures;
  ANotes := LResult.CaptureNotes;
  ANote := Format('the program was interpreted in memory (%d steps, nothing was run), %d program(s) found in its memory; interpreter: %s', [LResult.Steps, Length(APrograms), LResult.Engine]);
  Result := True;
end;

function EmuUnpackToFile(const AFile: TBytes; out APe: TBytes; out ANote: string): Boolean;
var
  LImage: TBytes;
  LBase: UInt64;
  LEntry: Cardinal;
  LUnpackNote, LBuildNote: string;
  LImports: TArray<TDelphiImportEntry>;
begin
  APe := nil;
  Result := False;
  if not EmuUnpackImage(AFile, LImage, LBase, LEntry, LUnpackNote) then
  begin
    ANote := LUnpackNote;
    Exit;
  end;
  if not EmuCachedImports(AFile, LImports) then
    LImports := nil;
  if not BuildDumpPe(LImage, LEntry, LImports, APe, LBuildNote) then
  begin
    ANote := LBuildNote;
    Exit;
  end;
  ANote := LBuildNote + '; ' + LUnpackNote;
  Result := True;
end;

function EmuCachedImports(const AFile: TBytes; out AEntries: TArray<TDelphiImportEntry>): Boolean;
begin
  Result := False;
  AEntries := nil;
  GLock.Enter;
  try
    if (Length(GFile) > 0) and (Pointer(GFile) = Pointer(AFile)) and (Length(GImports) > 0) then
    begin
      AEntries := Copy(GImports);
      Result := True;
    end;
  finally
    GLock.Leave;
  end;
end;

initialization
  GLock := TCriticalSection.Create;

finalization
  GLock.Free;

end.
