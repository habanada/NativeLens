// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.ProcInfo;

// Per-process details that the process snapshot does not carry: command line,
// user, integrity level, elevation, and per-file hash and signature.

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Hash, System.TypInfo,
  NativeProcesses.Signatures;

type
  TProcessDetails = record
    Queried: Boolean;
    CommandLine: string;
    UserName: string;
    Integrity: string;
    Elevated: Boolean;
    Note: string;
  end;

  TFileTrustInfo = record
    Checked: Boolean;
    Sha256: string;
    Verdict: string;
    Signer: string;
  end;

// Cheap queries, safe to call from a worker thread.
function QueryProcessDetails(const APid: Cardinal): TProcessDetails;
// Hash and Authenticode verdict of a file; can take noticeable time.
function QueryFileTrust(const APath: string): TFileTrustInfo;
// Short text for a list cell, e.g. "Microsoft Windows (Trusted)".
function SignerText(const AInfo: TFileTrustInfo): string;
// Common name of a certificate subject such as "CN=Microsoft Windows, O=..., C=US".
function SubjectCommonName(const ASubject: string): string;

implementation

const
  ProcessQueryLimitedInformation = $1000;
  ProcessCommandLineClass = 60;
  TokenIntegrityLevelClass = 25;
  TokenElevationClass = 20;
  StatusInfoLengthMismatch = Cardinal($C0000004);
  StatusBufferTooSmall = Cardinal($C0000023);

type
  TNtQueryInformationProcess = function(AProcess: THandle; AClass: Cardinal; AInfo: Pointer;
    ALength: Cardinal; AReturnLength: PCardinal): Cardinal; stdcall;

function ReadCommandLine(const AProcess: THandle): string;
var
  LQuery: TNtQueryInformationProcess;
  LBuffer: TBytes;
  LSize, LNeeded, LStatus: Cardinal;
  LLength: Word;
  LText: PWideChar;
begin
  Result := '';
  LQuery := TNtQueryInformationProcess(GetProcAddress(GetModuleHandle('ntdll.dll'),
    'NtQueryInformationProcess'));
  if not Assigned(LQuery) then
    Exit;
  LSize := 1024;
  repeat
    SetLength(LBuffer, LSize);
    LNeeded := 0;
    LStatus := LQuery(AProcess, ProcessCommandLineClass, @LBuffer[0], LSize, @LNeeded);
    if (LStatus = StatusInfoLengthMismatch) or (LStatus = StatusBufferTooSmall) then
    begin
      if (LNeeded <= LSize) or (LNeeded > 1024 * 1024) then
        Exit;
      LSize := LNeeded;
    end
    else
      Break;
  until False;
  if LStatus >= $80000000 then
    Exit;
  // UNICODE_STRING: Length (bytes), MaximumLength, padding, pointer into the same buffer.
  LLength := PWord(@LBuffer[0])^;
  LText := PWideChar(PPointer(@LBuffer[8])^);
  if (LLength > 0) and (LText <> nil) then
    SetString(Result, LText, LLength div 2);
end;

function SidText(const ASid: PSID): string;
var
  LName, LDomain: array[0..255] of WideChar;
  LNameLength, LDomainLength: DWORD;
  LUse: SID_NAME_USE;
begin
  Result := '';
  LNameLength := Length(LName);
  LDomainLength := Length(LDomain);
  if LookupAccountSidW(nil, ASid, LName, LNameLength, LDomain, LDomainLength, LUse) then
  begin
    if LDomainLength > 0 then
      Result := string(LDomain) + '\' + string(LName)
    else
      Result := string(LName);
  end;
end;

function QueryProcessDetails(const APid: Cardinal): TProcessDetails;
var
  LProcess, LToken: THandle;
  LBuffer: TBytes;
  LSize: DWORD;
  LSid: PSID;
  LCount: Byte;
  LRid: DWORD;
  LElevation: DWORD;
begin
  Result := Default(TProcessDetails);
  Result.Queried := True;
  LProcess := OpenProcess(ProcessQueryLimitedInformation, False, APid);
  if LProcess = 0 then
  begin
    Result.Note := 'access denied';
    Exit;
  end;
  try
    Result.CommandLine := ReadCommandLine(LProcess);
    if OpenProcessToken(LProcess, TOKEN_QUERY, LToken) then
    try
      LSize := 0;
      GetTokenInformation(LToken, TokenUser, nil, 0, LSize);
      if LSize > 0 then
      begin
        SetLength(LBuffer, LSize);
        if GetTokenInformation(LToken, TokenUser, @LBuffer[0], LSize, LSize) then
          Result.UserName := SidText(PSID(PPointer(@LBuffer[0])^));
      end;
      LSize := 0;
      GetTokenInformation(LToken, TTokenInformationClass(TokenIntegrityLevelClass), nil, 0, LSize);
      if LSize > 0 then
      begin
        SetLength(LBuffer, LSize);
        if GetTokenInformation(LToken, TTokenInformationClass(TokenIntegrityLevelClass), @LBuffer[0],
          LSize, LSize) then
        begin
          // TOKEN_MANDATORY_LABEL starts with the SID pointer of its SID_AND_ATTRIBUTES.
          LSid := PSID(PPointer(@LBuffer[0])^);
          LCount := GetSidSubAuthorityCount(LSid)^;
          LRid := GetSidSubAuthority(LSid, LCount - 1)^;
          case LRid of
            0..$0FFF: Result.Integrity := 'Untrusted';
            $1000..$1FFF: Result.Integrity := 'Low';
            $2000..$2FFF: Result.Integrity := 'Medium';
            $3000..$3FFF: Result.Integrity := 'High';
            $4000..$4FFF: Result.Integrity := 'System';
          else
            Result.Integrity := 'Protected';
          end;
        end;
      end;
      LSize := SizeOf(LElevation);
      if GetTokenInformation(LToken, TTokenInformationClass(TokenElevationClass), @LElevation,
        SizeOf(LElevation), LSize) then
        Result.Elevated := LElevation <> 0;
    finally
      CloseHandle(LToken);
    end
    else
      Result.Note := 'token not accessible';
  finally
    CloseHandle(LProcess);
  end;
end;

function SubjectCommonName(const ASubject: string): string;
var
  LPos, LEnd: Integer;
begin
  Result := ASubject;
  LPos := Pos('CN=', ASubject);
  if LPos = 0 then
    Exit;
  Result := Copy(ASubject, LPos + 3, MaxInt);
  LEnd := Pos(', ', Result);
  if LEnd > 0 then
    Result := Copy(Result, 1, LEnd - 1);
  Result := StringReplace(Result, '"', '', [rfReplaceAll]);
end;

function QueryFileTrust(const APath: string): TFileTrustInfo;
var
  LStream: TFileStream;
  LHash: THashSHA2;
  LBuffer: TBytes;
  LRead: Integer;
  LInspector: TNativeSignatureInspector;
  LReport: TNativeSignatureReport;
  I: Integer;
begin
  Result := Default(TFileTrustInfo);
  Result.Checked := True;
  if (APath = '') or not FileExists(APath) then
  begin
    Result.Verdict := 'No file';
    Exit;
  end;
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      LHash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
      SetLength(LBuffer, 1024 * 1024);
      repeat
        LRead := LStream.Read(LBuffer[0], Length(LBuffer));
        if LRead > 0 then
          LHash.Update(LBuffer, LRead);
      until LRead = 0;
      Result.Sha256 := LowerCase(LHash.HashAsString);
    finally
      LStream.Free;
    end;
  except
    Result.Sha256 := '';
  end;
  try
    LInspector := TNativeSignatureInspector.Create;
    try
      LReport := LInspector.InspectFile(APath);
      Result.Verdict := GetEnumName(TypeInfo(TNativeSignatureVerdict), Ord(LReport.Verdict));
      for I := 0 to High(LReport.Attempts) do
        if LReport.Attempts[I].Signer.Available then
        begin
          Result.Signer := LReport.Attempts[I].Signer.Subject;
          Break;
        end;
    finally
      LInspector.Free;
    end;
  except
    Result.Verdict := 'Unavailable';
  end;
end;

function SignerText(const AInfo: TFileTrustInfo): string;
begin
  if not AInfo.Checked then
    Exit('');
  if AInfo.Signer <> '' then
    Result := SubjectCommonName(AInfo.Signer) + ' (' + AInfo.Verdict + ')'
  else
    Result := AInfo.Verdict;
end;

end.
