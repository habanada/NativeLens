// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Runtime;

// Read-only observation of a user-selected, already-running process, and
// offline ProcMon CSV evidence. Never start, attach a debugger, or inject.
{$B-}

interface

uses System.SysUtils, System.JSON;

const
  RestoreMaxRuntimeRows = 8192;
  RestoreMaxRuntimeFile = 16 * 1024 * 1024;

type
  TRestoreRuntimeEvent = record
    Time, ProcessName, Operation, Path, Status, Detail, Category: string;
    Pid: Cardinal;
  end;
  TRestoreRuntimeEvidence = record
    Events: TArray<TRestoreRuntimeEvent>;
    TotalMatching, TotalRead: Integer;
    Truncated: Boolean;
    function ToJson: TJSONObject;
  end;

// ProcMon CSV with English column names. PID AND exact image name are required.
function ReadProcMonCsv(const APath, AProcessName: string; APid: Cardinal): TRestoreRuntimeEvidence;
function SnapshotModules(APid: Cardinal; const AExpectedPath: string): TJSONObject;

implementation

uses Winapi.Windows, Winapi.TlHelp32, System.Classes, System.Generics.Collections,
  NativeLens.Restore.Pe, NativeLens.Restore.Layout;

const
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
  TH32CS_SNAPMODULE32 = $00000010;

function RestoreQueryProcessImage(AProcess: THandle; AFlags: DWORD; AName: PWideChar;
  var ASize: DWORD): BOOL; stdcall; external 'kernel32.dll' name 'QueryFullProcessImageNameW';

function TRestoreRuntimeEvidence.ToJson: TJSONObject;
var R: TRestoreRuntimeEvent; Rows: TJSONArray; O: TJSONObject;
begin
  Result := TJSONObject.Create;
  try
    Result.AddPair('schema', 'nativelens.restore.runtime/1');
    Result.AddPair('source', 'imported-procmon-csv');
    Result.AddPair('totalRead', TJSONNumber.Create(TotalRead));
    Result.AddPair('totalMatching', TJSONNumber.Create(TotalMatching));
    Result.AddPair('truncated', TJSONBool.Create(Truncated));
    Result.AddPair('identityVerified', TJSONBool.Create(False));
    Rows := TJSONArray.Create;
    Result.AddPair('events', Rows);
    for R in Events do
    begin
      O := TJSONObject.Create;
      Rows.AddElement(O);
      O.AddPair('time', R.Time);
      O.AddPair('process', R.ProcessName);
      O.AddPair('pid', TJSONNumber.Create(Int64(R.Pid)));
      O.AddPair('operation', R.Operation);
      O.AddPair('path', R.Path);
      O.AddPair('status', R.Status);
      O.AddPair('detail', R.Detail);
      O.AddPair('category', R.Category);
    end;
  except Result.Free; raise; end;
end;

function ReadProcMonCsv(const APath, AProcessName: string; APid: Cardinal): TRestoreRuntimeEvidence;
var
  Bytes: TBytes;
  Text: string;
  P, I, TimeCol, ProcessCol, PidCol, OpCol, PathCol, ResultCol, DetailCol: Integer;
  Header, Fields: TArray<string>;
  Rows: TList<TRestoreRuntimeEvent>;
  R: TRestoreRuntimeEvent;
  Id: UInt64;

  function ReadRow: TArray<string>;
  var Parts: TList<string>; Field: TStringBuilder; C: Char; Quoted, Closed, Start: Boolean;
  begin
    Parts := TList<string>.Create;
    Field := nil;
    try
      Field := TStringBuilder.Create;
      Quoted := False;
      Closed := False;
      Start := True;
      while P <= Length(Text) do
      begin
        C := Text[P];
        Inc(P);
        if Quoted then
        begin
          if C = '"' then
          begin
            if (P <= Length(Text)) and (Text[P] = '"') then begin Field.Append('"'); Inc(P); end
            else begin Quoted := False; Closed := True; end;
          end
          else Field.Append(C);
        end
        else if CharInSet(C, [',', #13, #10]) then
        begin
          Parts.Add(Field.ToString);
          RestoreRequire(Parts.Count <= 64, 'Too many CSV fields');
          Field.Clear;
          Closed := False;
          Start := True;
          if C <> ',' then
          begin
            if (C = #13) and (P <= Length(Text)) and (Text[P] = #10) then Inc(P);
            Exit(Parts.ToArray);
          end;
        end
        else if (C = '"') and Start then begin Quoted := True; Start := False; end
        else
        begin
          RestoreRequire(not Closed and (C <> '"'), 'Malformed CSV quoting');
          Field.Append(C);
          Start := False;
        end;
        RestoreRequire(Field.Length <= 16384, 'CSV field too large');
      end;
      RestoreRequire(not Quoted, 'Unterminated CSV quote');
      Parts.Add(Field.ToString);
      RestoreRequire(Parts.Count <= 64, 'Too many CSV fields');
      Result := Parts.ToArray;
    finally Field.Free; Parts.Free; end;
  end;

  function Column(const AName: string): Integer;
  var J: Integer;
  begin
    Result := -1;
    for J := 0 to High(Header) do
      if SameText(Header[J], AName) then
      begin
        RestoreRequire(Result < 0, 'Duplicate CSV column: ' + AName);
        Result := J;
      end;
    RestoreRequire(Result >= 0, 'Missing CSV column: ' + AName);
  end;

begin
  RestoreRequire((APid > 0) and (AProcessName <> '') and (ExtractFileName(AProcessName) = AProcessName), 'Supply exact process basename and PID');
  Result := Default(TRestoreRuntimeEvidence);
  Bytes := ReadRestoreFile(APath, RestoreMaxRuntimeFile);
  if (Length(Bytes) >= 2) and (Bytes[0] = $FF) and (Bytes[1] = $FE) then Text := TEncoding.Unicode.GetString(Bytes, 2, Length(Bytes) - 2)
  else
  begin
    I := 0;
    if (Length(Bytes) >= 3) and (Bytes[0] = $EF) and (Bytes[1] = $BB) and (Bytes[2] = $BF) then I := 3;
    Text := TEncoding.UTF8.GetString(Bytes, I, Length(Bytes) - I);
  end;
  RestoreRequire(Pos(#0, Text) = 0, 'Unsupported CSV encoding');
  P := 1;
  Header := ReadRow;
  TimeCol := Column('Time of Day');
  ProcessCol := Column('Process Name');
  PidCol := Column('PID');
  OpCol := Column('Operation');
  PathCol := Column('Path');
  ResultCol := Column('Result');
  DetailCol := Column('Detail');
  Rows := TList<TRestoreRuntimeEvent>.Create;
  try
    while P <= Length(Text) do
    begin
      Fields := ReadRow;
      if (Length(Fields) = 1) and (Fields[0] = '') then Continue;
      RestoreRequire(Length(Fields) = Length(Header), 'CSV row has wrong column count');
      Inc(Result.TotalRead);
      if not SameText(Fields[ProcessCol], AProcessName) or not TryStrToUInt64(Fields[PidCol], Id) or (Id <> APid) then Continue;
      Inc(Result.TotalMatching);
      R := Default(TRestoreRuntimeEvent);
      R.Time := Fields[TimeCol];
      R.ProcessName := Fields[ProcessCol];
      R.Pid := APid;
      R.Operation := Fields[OpCol];
      R.Path := Fields[PathCol];
      R.Status := Fields[ResultCol];
      R.Detail := Fields[DetailCol];
      if SameText(R.Status, 'NAME NOT FOUND') or SameText(R.Status, 'PATH NOT FOUND') or SameText(R.Status, 'NO SUCH FILE') then R.Category := 'missing-path'
      else if SameText(R.Status, 'ACCESS DENIED') or SameText(R.Status, 'PRIVILEGE NOT HELD') then R.Category := 'access'
      else if SameText(R.Status, 'BAD IMAGE') or SameText(R.Status, 'INVALID IMAGE FORMAT') then R.Category := 'image-format'
      else if SameText(R.Status, 'SHARING VIOLATION') then R.Category := 'sharing'
      else Continue; // normal probing and successes are not errors
      if Rows.Count < RestoreMaxRuntimeRows then Rows.Add(R) else Result.Truncated := True;
    end;
    Result.Events := Rows.ToArray;
  finally Rows.Free; end;
end;

function SnapshotModules(APid: Cardinal; const AExpectedPath: string): TJSONObject;
var
  Proc, Snap: THandle;
  Entry: TModuleEntry32;
  Created, Exited, Kernel, User, CreatedAfter: TFileTime;
  Buffer: array[0..32767] of Char;
  N: DWORD;
  Path: string;
  Rows: TJSONArray;
  O: TJSONObject;
  Count, Attempt: Integer;
  Err: DWORD;
  Complete: Boolean;
begin
  RestoreRequire((APid > 0) and (AExpectedPath <> ''), 'Supply process PID and expected executable path');
  Proc := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION or SYNCHRONIZE, False, APid);
  if Proc = 0 then RaiseLastOSError;
  Result := nil;
  try
    N := Length(Buffer);
    if not RestoreQueryProcessImage(Proc, 0, @Buffer[0], N) then RaiseLastOSError;
    SetString(Path, Buffer, N);
    RestoreRequire(SameText(ExpandFileName(AExpectedPath), Path), 'Process executable path does not match');
    if not GetProcessTimes(Proc, Created, Exited, Kernel, User) then RaiseLastOSError;
    RestoreRequire(WaitForSingleObject(Proc, 0) = WAIT_TIMEOUT, 'Process already ended');
    Snap := INVALID_HANDLE_VALUE;
    for Attempt := 1 to 3 do
    begin
      Snap := CreateToolhelp32Snapshot(TH32CS_SNAPMODULE or TH32CS_SNAPMODULE32, APid);
      if Snap <> INVALID_HANDLE_VALUE then Break;
      if GetLastError <> ERROR_BAD_LENGTH then Break;
    end;
    if Snap = INVALID_HANDLE_VALUE then RaiseLastOSError;
    try
      Result := TJSONObject.Create;
      try
        Result.AddPair('schema', 'nativelens.restore.modules/1');
        Result.AddPair('pid', TJSONNumber.Create(Int64(APid)));
        Result.AddPair('path', Path);
        Result.AddPair('createdFileTime', IntToHex(Created.dwHighDateTime, 8) + IntToHex(Created.dwLowDateTime, 8));
        Rows := TJSONArray.Create;
        Result.AddPair('modules', Rows);
        FillChar(Entry, SizeOf(Entry), 0);
        Entry.dwSize := SizeOf(Entry);
        if not Module32First(Snap, Entry) then RaiseLastOSError;
        Count := 0;
        Complete := False;
        repeat
          O := TJSONObject.Create;
          Rows.AddElement(O);
          O.AddPair('name', string(PChar(@Entry.szModule[0])));
          O.AddPair('path', string(PChar(@Entry.szExePath[0])));
          O.AddPair('base', '0x' + IntToHex(UInt64(NativeUInt(Entry.modBaseAddr)), 16));
          O.AddPair('size', TJSONNumber.Create(Int64(Entry.modBaseSize)));
          Inc(Count);
          if Count >= RestoreMaxRuntimeRows then Break;
          if not Module32Next(Snap, Entry) then
          begin
            Err := GetLastError;
            if Err <> ERROR_NO_MORE_FILES then RaiseLastOSError(Integer(Err));
            Complete := True;
            Break;
          end;
        until False;
        if not GetProcessTimes(Proc, CreatedAfter, Exited, Kernel, User) then RaiseLastOSError;
        RestoreRequire((CreatedAfter.dwLowDateTime = Created.dwLowDateTime) and (CreatedAfter.dwHighDateTime = Created.dwHighDateTime) and
          (WaitForSingleObject(Proc, 0) = WAIT_TIMEOUT), 'Process exited during observation');
        Result.AddPair('complete', TJSONBool.Create(Complete));
        Result.AddPair('scope', 'Module snapshot only; no observed load failures, launchability or ABI verdict.');
      except FreeAndNil(Result); raise; end;
    finally CloseHandle(Snap); end;
  finally CloseHandle(Proc); end;
end;

end.
