// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Config;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The configuration of the programs: the file settings.json next to the program (the folder of the exe, or of nativelens.dll). Nothing is read from environment variables, so a copy of
// the folder is the whole installation (portable). The same file holds the options of the GUI (sections general, scan, knowledgeBase) and the entries read here:
//
//   "paths":     { "temp", "data", "sevenZip", "innoextract", "capa", "capaRules", "floss", "exiftool", "unthemidator", "netJson", "managedWorker", "solveWorker", "emuWorker",
//                  "cleanFolder", "guiFolder" }   a relative path is relative to the folder of the program
//   "emulation": { "maxImageMb", "memoryMb", "runSeconds", "timeoutSeconds", "stepsMillion", "inProcess", "engine" }
//   "scan":      { "peLimits" }
//   "debug":     { "diag" }
//
// The file is read again when it changes. A missing or damaged file means the defaults. This unit has no JSON library (the helper programs are built with other compilers too).

interface

// The folder of the program with a trailing delimiter
function AppFolder: string;

// The file settings.json
function ConfigFileName: string;

// The folder for what the programs keep between runs (reports, layout, trust list, dumps, downloaded signature files): paths.data, else the folder "data" next to the program, else (when
// that cannot be written, for example below Program Files) the folder of the user. No trailing delimiter; the folder exists.
function DataFolder: string;

// The folder for temporary files: paths.temp (made when it is not there), else the temporary folder of Windows. No trailing delimiter.
function TempFolder: string;

// The value of an entry ("paths.temp", "emulation.runSeconds"); ADefault when it is not there or empty
function ConfigText(const AKey: string; const ADefault: string = ''): string;

// A number, kept between AMin and AMax; ADefault when the entry is not there or no number
function ConfigInt(const AKey: string; const ADefault, AMin, AMax: Int64): Int64;

// true, 1, yes or on
function ConfigFlag(const AKey: string): Boolean;

// The path of an entry that names a file that exists ('' otherwise); a relative path is relative to the folder of the program
function ConfigFile(const AKey: string): string;

// The path of an entry that names a folder that exists ('' otherwise); a relative path is relative to the folder of the program
function ConfigFolder(const AKey: string): string;

// A value for this run only (a switch of the command line); it is stronger than the file
procedure SetConfigOverride(const AKey, AValue: string);

implementation

uses
  {$IFDEF FPC}Windows, SysUtils, Classes{$ELSE}Winapi.Windows, System.SysUtils, System.Classes{$ENDIF}, NativeLens.AppPath;

var
  GKeys, GValues: array of string;
  GOverrideKeys, GOverrideValues: array of string;
  GStamp: Int64 = -1;
  GLock: TRTLCriticalSection;
  GData, GTemp: string;

function AppFolder: string;
begin
  Result := IncludeTrailingPathDelimiter(ModuleDir);
end;

function ConfigFileName: string;
begin
  Result := AppFolder + 'settings.json';
end;

{ ---------------------------------------------------------------- the JSON reader: objects become dotted keys, only text, numbers and truth values are kept }

type
  TReader = record
    Text: string;
    Pos: Integer;
  end;

procedure AddEntry(const AKey, AValue: string);
begin
  SetLength(GKeys, Length(GKeys) + 1);
  SetLength(GValues, Length(GValues) + 1);
  GKeys[High(GKeys)] := LowerCase(AKey);
  GValues[High(GValues)] := AValue;
end;

procedure SkipBlanks(var R: TReader);
begin
  while (R.Pos <= Length(R.Text)) and (R.Text[R.Pos] <= ' ') do
    Inc(R.Pos);
end;

function ReadString(var R: TReader; out AValue: string): Boolean;
var
  LCode, I: Integer;
  C: Char;
begin
  Result := False;
  AValue := '';
  if (R.Pos > Length(R.Text)) or (R.Text[R.Pos] <> '"') then
    Exit;
  Inc(R.Pos);
  while R.Pos <= Length(R.Text) do
  begin
    C := R.Text[R.Pos];
    Inc(R.Pos);
    if C = '"' then
      Exit(True);
    if C <> '\' then
    begin
      AValue := AValue + C;
      Continue;
    end;
    if R.Pos > Length(R.Text) then
      Exit;
    C := R.Text[R.Pos];
    Inc(R.Pos);
    case C of
      'b': AValue := AValue + #8;
      'f': AValue := AValue + #12;
      'n': AValue := AValue + #10;
      'r': AValue := AValue + #13;
      't': AValue := AValue + #9;
      'u':
        begin
          LCode := 0;
          for I := 1 to 4 do
          begin
            if R.Pos > Length(R.Text) then
              Exit;
            case R.Text[R.Pos] of
              '0'..'9': LCode := LCode * 16 + Ord(R.Text[R.Pos]) - Ord('0');
              'a'..'f': LCode := LCode * 16 + Ord(R.Text[R.Pos]) - Ord('a') + 10;
              'A'..'F': LCode := LCode * 16 + Ord(R.Text[R.Pos]) - Ord('A') + 10;
            else
              Exit;
            end;
            Inc(R.Pos);
          end;
          AValue := AValue + Char(LCode);
        end;
    else
      AValue := AValue + C;
    end;
  end;
end;

function ReadValue(var R: TReader; const APrefix: string; ADepth: Integer): Boolean; forward;

function ReadObject(var R: TReader; const APrefix: string; ADepth: Integer): Boolean;
var
  LName: string;
begin
  Result := False;
  Inc(R.Pos);
  SkipBlanks(R);
  if (R.Pos <= Length(R.Text)) and (R.Text[R.Pos] = '}') then
  begin
    Inc(R.Pos);
    Exit(True);
  end;
  while R.Pos <= Length(R.Text) do
  begin
    SkipBlanks(R);
    if not ReadString(R, LName) then
      Exit;
    SkipBlanks(R);
    if (R.Pos > Length(R.Text)) or (R.Text[R.Pos] <> ':') then
      Exit;
    Inc(R.Pos);
    if APrefix = '' then
    begin
      if not ReadValue(R, LName, ADepth + 1) then
        Exit;
    end
    else if not ReadValue(R, APrefix + '.' + LName, ADepth + 1) then
      Exit;
    SkipBlanks(R);
    if R.Pos > Length(R.Text) then
      Exit;
    if R.Text[R.Pos] = ',' then
      Inc(R.Pos)
    else if R.Text[R.Pos] = '}' then
    begin
      Inc(R.Pos);
      Exit(True);
    end
    else
      Exit;
  end;
end;

// an array is skipped (its entries have no name)
function SkipArray(var R: TReader; ADepth: Integer): Boolean;
var
  LLevel: Integer;
  LText: string;
begin
  Result := False;
  LLevel := 0;
  while R.Pos <= Length(R.Text) do
  begin
    case R.Text[R.Pos] of
      '[', '{': Inc(LLevel);
      ']', '}':
        begin
          Dec(LLevel);
          if LLevel = 0 then
          begin
            Inc(R.Pos);
            Exit(True);
          end;
        end;
      '"':
        begin
          if not ReadString(R, LText) then
            Exit;
          Continue;
        end;
    end;
    Inc(R.Pos);
  end;
end;

function ReadValue(var R: TReader; const APrefix: string; ADepth: Integer): Boolean;
var
  LValue: string;
  LStart: Integer;
begin
  Result := False;
  if ADepth > 8 then
    Exit;
  SkipBlanks(R);
  if R.Pos > Length(R.Text) then
    Exit;
  case R.Text[R.Pos] of
    '{': Result := ReadObject(R, APrefix, ADepth);
    '[': Result := SkipArray(R, ADepth);
    '"':
      begin
        Result := ReadString(R, LValue);
        if Result then
          AddEntry(APrefix, LValue);
      end;
  else
    LStart := R.Pos;
    while (R.Pos <= Length(R.Text)) and not CharInSet(R.Text[R.Pos], [',', '}', ']']) and (R.Text[R.Pos] > ' ') do
      Inc(R.Pos);
    LValue := Copy(R.Text, LStart, R.Pos - LStart);
    Result := LValue <> '';
    if Result and (LValue <> 'null') then
      AddEntry(APrefix, LValue);
  end;
end;

function FileStamp(const AFileName: string): Int64;
var
  LData: TWin32FileAttributeData;
begin
  Result := 0;
  if GetFileAttributesExW(PWideChar(AFileName), GetFileExInfoStandard, @LData) then
    Result := (Int64(LData.ftLastWriteTime.dwHighDateTime) shl 32) xor Int64(LData.ftLastWriteTime.dwLowDateTime) xor (Int64(LData.nFileSizeLow) shl 7);
end;

function ReadFileText(const AFileName: string): string;
var
  LStream: TFileStream;
  LBytes: TBytes;
begin
  Result := '';
  try
    LStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyNone);
    try
      SetLength(LBytes, LStream.Size);
      if Length(LBytes) > 0 then
        LStream.ReadBuffer(LBytes[0], Length(LBytes));
    finally
      LStream.Free;
    end;
    if (Length(LBytes) >= 3) and (LBytes[0] = $EF) and (LBytes[1] = $BB) and (LBytes[2] = $BF) then
      Result := TEncoding.UTF8.GetString(LBytes, 3, Length(LBytes) - 3)
    else
      Result := TEncoding.UTF8.GetString(LBytes);
  except
    Result := '';
  end;
end;

// reads the file again when it changed; the lock is held by the caller
procedure Refresh;
var
  LStamp: Int64;
  R: TReader;
begin
  LStamp := FileStamp(ConfigFileName);
  if LStamp = GStamp then
    Exit;
  GStamp := LStamp;
  SetLength(GKeys, 0);
  SetLength(GValues, 0);
  GData := '';
  GTemp := '';
  if LStamp = 0 then
    Exit;
  R.Text := ReadFileText(ConfigFileName);
  R.Pos := 1;
  SkipBlanks(R);
  // a damaged file keeps what was read before the damage
  if (R.Pos <= Length(R.Text)) and (R.Text[R.Pos] = '{') then
    ReadObject(R, '', 0);
end;

function LookUp(const AKey: string): string;
var
  I: Integer;
  LKey: string;
begin
  Result := '';
  LKey := LowerCase(AKey);
  EnterCriticalSection(GLock);
  try
    for I := High(GOverrideKeys) downto 0 do
      if GOverrideKeys[I] = LKey then
        Exit(GOverrideValues[I]);
    Refresh;
    for I := High(GKeys) downto 0 do
      if GKeys[I] = LKey then
        Exit(GValues[I]);
  finally
    LeaveCriticalSection(GLock);
  end;
end;

function ConfigText(const AKey: string; const ADefault: string = ''): string;
begin
  Result := Trim(LookUp(AKey));
  if Result = '' then
    Result := ADefault;
end;

function ConfigInt(const AKey: string; const ADefault, AMin, AMax: Int64): Int64;
var
  LText: string;
  LValue: Int64;
begin
  Result := ADefault;
  LText := ConfigText(AKey);
  if (LText = '') or not TryStrToInt64(LText, LValue) then
    Exit;
  if LValue < AMin then
    LValue := AMin;
  if LValue > AMax then
    LValue := AMax;
  Result := LValue;
end;

function ConfigFlag(const AKey: string): Boolean;
var
  LText: string;
begin
  LText := LowerCase(ConfigText(AKey));
  Result := (LText = 'true') or (LText = '1') or (LText = 'yes') or (LText = 'on');
end;

function Absolute(const APath: string): string;
begin
  Result := StringReplace(APath, '/', '\', [rfReplaceAll]);
  if (Length(Result) >= 2) and ((Result[2] = ':') or ((Result[1] = '\') and (Result[2] = '\'))) then
    Exit;
  if (Result <> '') and (Result[1] = '\') then
    Exit;
  Result := AppFolder + Result;
end;

function ConfigFile(const AKey: string): string;
begin
  Result := ConfigText(AKey);
  if Result = '' then
    Exit;
  Result := Absolute(Result);
  if not FileExists(Result) then
    Result := '';
end;

function ConfigFolder(const AKey: string): string;
begin
  Result := ConfigText(AKey);
  if Result = '' then
    Exit;
  Result := ExcludeTrailingPathDelimiter(Absolute(Result));
  if not DirectoryExists(Result) then
    Result := '';
end;

procedure SetConfigOverride(const AKey, AValue: string);
begin
  EnterCriticalSection(GLock);
  try
    SetLength(GOverrideKeys, Length(GOverrideKeys) + 1);
    SetLength(GOverrideValues, Length(GOverrideValues) + 1);
    GOverrideKeys[High(GOverrideKeys)] := LowerCase(AKey);
    GOverrideValues[High(GOverrideValues)] := AValue;
  finally
    LeaveCriticalSection(GLock);
  end;
end;

{ ---------------------------------------------------------------- folders }

function CanWriteFolder(const AFolder: string): Boolean;
var
  LName: string;
  LHandle: THandle;
begin
  Result := False;
  if not ForceDirectories(AFolder) then
    Exit;
  LName := IncludeTrailingPathDelimiter(AFolder) + '.write-test-' + IntToStr(GetCurrentProcessId);
  LHandle := CreateFileW(PWideChar(LName), GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY or FILE_FLAG_DELETE_ON_CLOSE, 0);
  if LHandle <> INVALID_HANDLE_VALUE then
  begin
    CloseHandle(LHandle);
    Result := True;
  end;
end;

function UserFolder: string;
begin
  {$IFDEF FPC}Result := SysUtils.GetEnvironmentVariable('LOCALAPPDATA');{$ELSE}Result := System.SysUtils.GetEnvironmentVariable('LOCALAPPDATA');{$ENDIF}
  if Result <> '' then
    Result := IncludeTrailingPathDelimiter(Result) + 'NativeLens'
  else
    Result := AppFolder + 'data';
end;

function DataFolder: string;
var
  LConfigured: string;
begin
  LConfigured := ConfigText('paths.data');
  EnterCriticalSection(GLock);
  try
    Refresh;
    if GData <> '' then
      Exit(GData);
  finally
    LeaveCriticalSection(GLock);
  end;
  if LConfigured <> '' then
    Result := ExcludeTrailingPathDelimiter(Absolute(LConfigured))
  else
    Result := AppFolder + 'data';
  if not CanWriteFolder(Result) then
  begin
    Result := UserFolder;
    ForceDirectories(Result);
  end;
  EnterCriticalSection(GLock);
  try
    GData := Result;
  finally
    LeaveCriticalSection(GLock);
  end;
end;

function TempFolder: string;
var
  LConfigured: string;
  LBuffer: array[0..MAX_PATH] of WideChar;
  LLength: Cardinal;
begin
  EnterCriticalSection(GLock);
  try
    Refresh;
    if GTemp <> '' then
      Exit(GTemp);
  finally
    LeaveCriticalSection(GLock);
  end;
  LConfigured := ConfigText('paths.temp');
  Result := '';
  if LConfigured <> '' then
  begin
    Result := ExcludeTrailingPathDelimiter(Absolute(LConfigured));
    if not ForceDirectories(Result) then
      Result := '';
  end;
  if Result = '' then
  begin
    LLength := GetTempPathW(MAX_PATH, @LBuffer[0]);
    if LLength = 0 then
      Result := AppFolder + 'data'
    else
      Result := ExcludeTrailingPathDelimiter(string(PWideChar(@LBuffer[0])));
  end;
  EnterCriticalSection(GLock);
  try
    GTemp := Result;
  finally
    LeaveCriticalSection(GLock);
  end;
end;

initialization
  InitializeCriticalSection(GLock);

finalization
  DeleteCriticalSection(GLock);

end.
