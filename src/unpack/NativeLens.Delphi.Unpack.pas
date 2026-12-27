// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Unpack;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
interface
uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  NativeLens.Delphi, NativeLens.Delphi.Packers, NativeLens.Delphi.StaticUnpack;

type
  TUnpackedDelphi = record
    PackedInfo: TPackerReport;
    Bytes: TBytes;
    Analysis: TDelphiAnalysis;
  end;

// Supply a trusted absolute UPX executable and an existing private work directory.
// Call on an isolated worker. Scratch files are removed before return.
function AnalyzeUPX(const Input: TBytes; const Decoder, WorkDirectory: string;
  MaxOutput: Integer; const Limits: TDelphiLimits): TUnpackedDelphi;

// MPRESS without running anything and without an external tool: an LZMA decoder written for this project and the stub's call filter. Unpacked is False with the reason in Note.
// Analysis is that of the unpacked image (as a dump of the running program would give, without import table and relocations that the stub rebuilds).
function AnalyzeMPRESSStatic(const Input: TBytes; const Limits: TDelphiLimits; out Unpacked: Boolean; out Note: string): TDelphiAnalysis;

// MPRESS without running anything: a PE file made from the unpacked image (entry, imports, resources, export and TLS directory; see BuildMpressExe in
// NativeLens.Delphi.StaticUnpack for what is and is not restored). The result is for reading and analysis and is never started.
function RebuildMPRESSFile(const Input: TBytes; out ExeBytes: TBytes; out Note: string): Boolean;

// Petite 1.3a without running anything: the image after the steps of its table (inflate with the Petite block types). The imports and the entry of the original
// are not rebuilt; the analysis reads classes, forms, types and strings of the image.
function AnalyzePetiteStatic(const Input: TBytes; const Limits: TDelphiLimits; out Unpacked: Boolean; out Note: string): TDelphiAnalysis;

implementation
uses {$IFDEF FPC}Classes{$ELSE}System.Classes{$ENDIF}, NativeLens.Delphi.Image
  {$IFDEF MSWINDOWS}, Windows{$ENDIF};

procedure Decode(const Tool, InputPath, OutputPath: string; MaxOutput: Integer);
{$IFDEF MSWINDOWS}
var
  Startup: {$IFDEF FPC}TStartupInfoW{$ELSE}TStartupInfo{$ENDIF};
  Proc: TProcessInformation;
  Cmd: string;
  Code: DWORD;
begin
  FillChar(Startup, SizeOf(Startup), 0);
  Startup.cb := SizeOf(Startup);
  Cmd := '"' + Tool + '" -q -d -o "' + OutputPath + '" "' + InputPath + '"';
  UniqueString(Cmd);
  if not {$IFDEF FPC}CreateProcessW{$ELSE}CreateProcess{$ENDIF}(PWideChar(Tool), PWideChar(Cmd), nil, nil, False, CREATE_NO_WINDOW,
    nil, PWideChar(ExtractFileDir(InputPath)), Startup, Proc) then RaiseLastOSError;
  try
    if WaitForSingleObject(Proc.hProcess, 30000) <> WAIT_OBJECT_0 then
    begin
      TerminateProcess(Proc.hProcess, 1);
      WaitForSingleObject(Proc.hProcess, 5000);
      raise Exception.Create('UPX worker timeout or wait failure');
    end;
    if not GetExitCodeProcess(Proc.hProcess, Code) then RaiseLastOSError;
    if Code <> 0 then raise Exception.CreateFmt('UPX rejected input (%d)', [Code]);
  finally
    CloseHandle(Proc.hThread);
    CloseHandle(Proc.hProcess);
  end;
end;
{$ELSE}
begin
  // Linux FPC worker. Hard file-size limit also covers preserved overlays.
  if ExecuteProcess('/usr/bin/timeout', ['-k', '2', '30', '/usr/bin/prlimit',
    '--fsize=' + IntToStr(MaxOutput), '--as=1073741824', '--', Tool, '-q',
    '-d', '-o', OutputPath, InputPath]) <> 0 then raise Exception.Create('UPX worker failed');
end;
{$ENDIF}

function AnalyzeUPX(const Input: TBytes; const Decoder, WorkDirectory: string;
  MaxOutput: Integer; const Limits: TDelphiLimits): TUnpackedDelphi;
var
  Image: TDelphiImage;
  PackedCopy: TBytes;
  ID: TGUID;
  Dir, Src, Dest: string;
  Stream: TFileStream;
begin
  Result := Default(TUnpackedDelphi);
  if (MaxOutput < 1) or (ExpandFileName(Decoder) <> Decoder) or
    not FileExists(Decoder) or not DirectoryExists(WorkDirectory) then
    raise EArgumentException.Create('Invalid decoder, private directory or output budget');
  Image := TDelphiImage.Create(Input);
  try
    Result.PackedInfo := PrepareUPX(Image, MaxOutput, PackedCopy);
  finally
    Image.Free;
  end;
  if Result.PackedInfo.UPXState <> usReady then Exit;
  if CreateGUID(ID) <> 0 then raise Exception.Create('Cannot allocate worker identity');
  Dir := IncludeTrailingPathDelimiter(ExpandFileName(WorkDirectory)) + GUIDToString(ID);
  if not CreateDir(Dir) then raise Exception.Create('Cannot create decoder work directory');
  Src := IncludeTrailingPathDelimiter(Dir) + 'packed.bin';
  Dest := IncludeTrailingPathDelimiter(Dir) + 'decoded.bin';
  try
    Stream := TFileStream.Create(Src, fmCreate);
    try
      Stream.WriteBuffer(PackedCopy[0], Length(PackedCopy));
    finally
      Stream.Free;
    end;
    PackedCopy := nil;
    Decode(Decoder, Src, Dest, MaxOutput);
    Stream := TFileStream.Create(Dest, fmOpenRead or fmShareDenyWrite);
    try
      if (Stream.Size <= 0) or (Stream.Size > MaxOutput) then
        raise Exception.Create('Decoded file outside output budget');
      SetLength(Result.Bytes, Stream.Size);
      Stream.ReadBuffer(Result.Bytes[0], Length(Result.Bytes));
    finally
      Stream.Free;
    end;
    Result.Analysis := AnalyzeDelphi(Result.Bytes, Limits);
  finally
    SysUtils.DeleteFile(Dest);
    SysUtils.DeleteFile(Src);
    SysUtils.RemoveDir(Dir);
  end;
end;
function AnalyzeMPRESSStatic(const Input: TBytes; const Limits: TDelphiLimits; out Unpacked: Boolean; out Note: string): TDelphiAnalysis;
var
  R: TStaticUnpackResult;
begin
  Unpacked := StaticUnpackMPRESS(Input, R);
  Note := R.Note;
  if Unpacked then Result := AnalyzeMappedDelphi(R.Mapped, R.ImageBase, Limits)
  else Result := Default(TDelphiAnalysis);
end;

function RebuildMPRESSFile(const Input: TBytes; out ExeBytes: TBytes; out Note: string): Boolean;
var
  R: TStaticUnpackResult;
begin
  ExeBytes := nil;
  if not StaticUnpackMPRESS(Input, R) then
  begin
    Note := R.Note;
    Exit(False);
  end;
  Result := BuildMpressExe(Input, R, ExeBytes, Note);
end;

function AnalyzePetiteStatic(const Input: TBytes; const Limits: TDelphiLimits; out Unpacked: Boolean; out Note: string): TDelphiAnalysis;
var
  R: TStaticUnpackResult;
begin
  Unpacked := StaticUnpackPetite(Input, R);
  Note := R.Note;
  if Unpacked then Result := AnalyzeMappedDelphi(R.Mapped, R.ImageBase, Limits)
  else Result := Default(TDelphiAnalysis);
end;

end.
