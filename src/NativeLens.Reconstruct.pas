// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Reconstruct;

// Repairs an image that was read out of a process so that it becomes a usable file again: the sections are put back at
// their raw positions (or the other way round for a file that was read as it lies on disk), the image base is made to
// match where the image was found, the imports are rebuilt from the exports of the modules loaded in that process and a
// .NET entry point is restored. The work is done by NativePe (the PE processing library the project is built on, see
// THIRD-PARTY-NOTICES.md); this unit is the only place of NativeLens that talks to it.

interface

uses
  System.SysUtils, System.Classes;

type
  TReconstructMode = (rmAuto, rmVirtual, rmUnmap, rmRealign);

  // One module of the process, as it was read from memory (mapped layout).
  TReconstructModule = record
    Name: string;
    Base: UInt64;
    Image: TBytes;
  end;

// AImage is the image as read from memory at ABase; it is changed in place. AModules may be empty (no import repair).
// AModeUsed names the mode that was applied, ALog holds what NativePe reported.
function ReconstructImage(var AImage: TBytes; const ABase: UInt64; const AMode: TReconstructMode;
  const AModules: TArray<TReconstructModule>; const AOutPath: string; out AModeUsed: string;
  const ALog: TStrings): Boolean;

implementation

uses
  Winapi.Windows,
  NativePe.Logger,
  NativePe.ExportsMapper,
  NativePe.PeDumper;

var
  GLog: TStrings;

procedure LogSink(Level: TNativePeLogLevel; const Msg: string);
begin
  if GLog <> nil then
    GLog.Add(Msg);
end;

function ReconstructImage(var AImage: TBytes; const ABase: UInt64; const AMode: TReconstructMode;
  const AModules: TArray<TReconstructModule>; const AOutPath: string; out AModeUsed: string;
  const ALog: TStrings): Boolean;
var
  LMapper: TExportsMapper;
  LMode: TPeDumpMode;
  I: Integer;
begin
  Result := False;
  AModeUsed := '';
  if Length(AImage) < $200 then
    raise Exception.Create('The image is too small to be a PE file');
  case AMode of
    rmVirtual: LMode := PE_DUMP_VIRTUAL;
    rmUnmap: LMode := PE_DUMP_UNMAP;
    rmRealign: LMode := PE_DUMP_REALIGN;
  else
    LMode := PE_DUMP_AUTO;
  end;
  LMapper := nil;
  GLog := ALog;
  NativePeSetLogSink(LogSink);
  NativePeSetLogVerbosity(llWarning);
  try
    if Length(AModules) > 0 then
    begin
      LMapper := TExportsMapper.Create;
      for I := 0 to High(AModules) do
        if Length(AModules[I].Image) >= $200 then
          LMapper.AddToLookup(AModules[I].Name, HMODULE(NativeUInt(@AModules[I].Image[0])),
            NativeUInt(Length(AModules[I].Image)), AModules[I].Base);
    end;
    Result := DumpPe(AOutPath, @AImage[0], NativeUInt(Length(AImage)), ABase, LMode, LMapper);
    case LMode of
      PE_DUMP_VIRTUAL: AModeUsed := 'virtual (as in memory)';
      PE_DUMP_UNMAP: AModeUsed := 'unmapped (sections moved back to their raw positions)';
      PE_DUMP_REALIGN: AModeUsed := 'realigned (raw layout expanded to the virtual one)';
    else
      AModeUsed := 'unknown';
    end;
  finally
    NativePeSetLogSink(nil);
    NativePeSetLogVerbosity(llNone);
    GLog := nil;
    LMapper.Free;
  end;
end;

end.
