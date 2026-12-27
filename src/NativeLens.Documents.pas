// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Documents;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// Static analysis of what is not a PE file but often starts an infection: script files (PowerShell, VBScript, JScript, batch, HTA/HTML), Office documents
// (old OLE files with VBA macros, new OOXML files in a ZIP), RTF, PDF, shortcut (LNK) files and ZIP archives. Nothing is opened by a program that
// runs it: the bytes are read, the structure is parsed (compound file, ZIP, PDF objects, shell link) and the texts are made readable (base64, hex, Chr(),
// fromCharCode, caret and escape tricks, deflate/gzip, VBA source). Findings are hints like the capability hints of a PE file, not a verdict.
// Every parser checks all offsets and lengths against the data it has (the files are hostile) and every loop is limited.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TDocFinding = record
    Level: Integer;       // 0 information, 1 notable, 2 suspicious
    Title: string;
    Detail: string;
    Technique: string;    // ATT&CK technique number, '' if none
  end;
  TDocFindings = array of TDocFinding;

  TDocReport = record
    Tag: string;          // ole, ooxml, zip, rtf, pdf, lnk, ps, vbs, js, bat, html, text; '' = not a document
    Kind: string;         // readable
    Findings: TDocFindings;
    Streams: TArray<string>;      // streams, entries, objects: what the container holds
    Decoded: string;              // readable text made from encoded parts and macro source (for the indicator scan and for the reader)
    Notes: TArray<string>;
    Metadata: TArray<string>;     // "Author: ...", "Created: ..." : what the file says about its maker (see NativeLens.DocMeta)
  end;

// the tag of the file ('' when it is a PE file or unknown binary data)
function DetectDocument(const ABytes: TBytes; const AFileName: string): string;

function AnalyzeDocument(const AFileName: string; const ABytes: TBytes): TDocReport;

function DocumentReportMd(const AFileName: string; const AReport: TDocReport): string;

// pieces that the tests use
function OvbaDecompress(const AData: TBytes; AStart: Integer): TBytes;
function DecodeEscapes(const AText: string): string;

implementation

uses
  {$IFDEF FPC}Classes, StrUtils, Math{$ELSE}System.Classes, System.StrUtils, System.Math{$ENDIF}, NativeLens.Inflate, NativeLens.V8Cache, NativeLens.DocMeta;

const
  MaxDecoded = 600000;       // characters of decoded text kept per file
  MaxStream = 48 * 1024 * 1024;
  MaxBlob = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------------------------------------------
// small helpers

function U16(const B: TBytes; P: Integer): Cardinal;
begin
  if (P < 0) or (P + 2 > Length(B)) then Exit(0);
  Result := B[P] or (Cardinal(B[P + 1]) shl 8);
end;

function U32(const B: TBytes; P: Integer): Cardinal;
begin
  if (P < 0) or (P + 4 > Length(B)) then Exit(0);
  Result := B[P] or (Cardinal(B[P + 1]) shl 8) or (Cardinal(B[P + 2]) shl 16) or (Cardinal(B[P + 3]) shl 24);
end;

function BytesToText(const B: TBytes; AStart, ACount: Integer): string;
var
  I: Integer;
  LEnd: Integer;
begin
  if AStart < 0 then AStart := 0;
  LEnd := AStart + ACount;
  if LEnd > Length(B) then LEnd := Length(B);
  SetLength(Result, 0);
  if LEnd <= AStart then Exit;
  SetLength(Result, LEnd - AStart);
  for I := AStart to LEnd - 1 do
    Result[I - AStart + 1] := Char(B[I]);
end;

// text of a file: UTF-16 with a byte order mark is converted, anything else is read byte for byte (the texts that are searched are ASCII)
function FileText(const B: TBytes): string;
var
  I, N: Integer;
begin
  if (Length(B) >= 2) and (B[0] = $FF) and (B[1] = $FE) then
  begin
    N := (Length(B) - 2) div 2;
    SetLength(Result, N);
    for I := 0 to N - 1 do
      Result[I + 1] := Char(U16(B, 2 + I * 2));
  end
  else if (Length(B) >= 3) and (B[0] = $EF) and (B[1] = $BB) and (B[2] = $BF) then
    Result := BytesToText(B, 3, Length(B))
  else
    Result := BytesToText(B, 0, Length(B));
end;

function PrintableRatio(const B: TBytes): Double;
var
  I, N, LGood: Integer;
begin
  N := Length(B);
  if N > 4096 then N := 4096;
  if N = 0 then Exit(0);
  LGood := 0;
  for I := 0 to N - 1 do
    if (B[I] = 9) or (B[I] = 10) or (B[I] = 13) or ((B[I] >= 32) and (B[I] < 127)) then
      Inc(LGood);
  Result := LGood / N;
end;

function IsUtf16Text(const B: TBytes): Boolean;
var
  I, N, LZero: Integer;
begin
  N := Length(B);
  if N < 8 then Exit(False);
  if N > 2048 then N := 2048;
  LZero := 0;
  for I := 0 to N div 2 - 1 do
    if (B[I * 2 + 1] = 0) and (B[I * 2] >= 9) and (B[I * 2] < 127) then Inc(LZero);
  Result := LZero > (N div 2) * 9 div 10;
end;

function Utf16ToText(const B: TBytes; AStart: Integer): string;
var
  I, N: Integer;
begin
  N := (Length(B) - AStart) div 2;
  if N < 0 then N := 0;
  SetLength(Result, N);
  for I := 0 to N - 1 do
    Result[I + 1] := Char(U16(B, AStart + I * 2));
end;

procedure AddFinding(var AR: TDocReport; ALevel: Integer; const ATitle, ADetail, ATechnique: string);
var
  I: Integer;
begin
  // the same title once
  for I := 0 to High(AR.Findings) do
    if (AR.Findings[I].Title = ATitle) and (AR.Findings[I].Detail = ADetail) then Exit;
  SetLength(AR.Findings, Length(AR.Findings) + 1);
  AR.Findings[High(AR.Findings)].Level := ALevel;
  AR.Findings[High(AR.Findings)].Title := ATitle;
  AR.Findings[High(AR.Findings)].Detail := ADetail;
  AR.Findings[High(AR.Findings)].Technique := ATechnique;
end;

// The metadata lines of a part of the file; AWhere names the part when it is not the file itself (an embedded document). A creation time later than the last save
// is a finding (the times were set by hand or by a tool).
procedure AddMetaLines(var AR: TDocReport; const ALines: TArray<string>; const AWhere: string);
var
  I: Integer;
  LCreated, LSaved: string;
begin
  LCreated := '';
  LSaved := '';
  for I := 0 to High(ALines) do
  begin
    if Length(AR.Metadata) < 120 then
    begin
      SetLength(AR.Metadata, Length(AR.Metadata) + 1);
      if AWhere <> '' then
        AR.Metadata[High(AR.Metadata)] := AWhere + ': ' + ALines[I]
      else
        AR.Metadata[High(AR.Metadata)] := ALines[I];
    end;
    if Copy(ALines[I], 1, 9) = 'Created: ' then LCreated := Copy(ALines[I], 10, MaxInt);
    if Copy(ALines[I], 1, 12) = 'Last saved: ' then LSaved := Copy(ALines[I], 13, MaxInt);
  end;
  if MetaLater(LCreated, LSaved) then
    AddFinding(AR, 1, 'The creation time is later than the last save', IfThen(AWhere <> '', AWhere + ': ', '') + 'created ' + LCreated + ', last saved ' + LSaved +
      ': the times were set by hand or by a tool', '');
end;

procedure AddNote(var AR: TDocReport; const AText: string);
begin
  SetLength(AR.Notes, Length(AR.Notes) + 1);
  AR.Notes[High(AR.Notes)] := AText;
end;

procedure AddStream(var AR: TDocReport; const AName: string);
begin
  if Length(AR.Streams) < 400 then
  begin
    SetLength(AR.Streams, Length(AR.Streams) + 1);
    AR.Streams[High(AR.Streams)] := AName;
  end;
end;

procedure AddDecoded(var AR: TDocReport; const ASource, AText: string);
begin
  if Length(AR.Decoded) > MaxDecoded then Exit;
  AR.Decoded := AR.Decoded + '#### ' + ASource + sLineBreak + AText + sLineBreak + sLineBreak;
end;

function HasText(const AText, ANeedle: string): Boolean;
begin
  Result := Pos(ANeedle, AText) > 0;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// the indicator tables of the script and macro text (a needle is searched in the lower case text)

type
  TIndicator = record
    Needle: string;
    Title: string;
    Level: Integer;
    Technique: string;
  end;

const
  PsIndicators: array[0..21] of TIndicator = (
    (Needle: 'downloadstring'; Title: 'Downloads text from a URL (DownloadString)'; Level: 2; Technique: 'T1105'),
    (Needle: 'downloadfile'; Title: 'Downloads a file (DownloadFile)'; Level: 2; Technique: 'T1105'),
    (Needle: 'invoke-webrequest'; Title: 'Web request (Invoke-WebRequest)'; Level: 1; Technique: 'T1105'),
    (Needle: 'net.webclient'; Title: 'WebClient object'; Level: 1; Technique: 'T1105'),
    (Needle: 'start-bitstransfer'; Title: 'BITS transfer'; Level: 1; Technique: 'T1197'),
    (Needle: 'invoke-expression'; Title: 'Runs text as code (Invoke-Expression)'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'iex '; Title: 'Runs text as code (IEX)'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'iex('; Title: 'Runs text as code (IEX)'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'frombase64string'; Title: 'Decodes base64 at run time'; Level: 1; Technique: 'T1027'),
    (Needle: '-encodedcommand'; Title: 'Encoded command line'; Level: 2; Technique: 'T1027'),
    (Needle: 'deflatestream'; Title: 'Decompresses a stream (DeflateStream)'; Level: 1; Technique: 'T1027'),
    (Needle: 'gzipstream'; Title: 'Decompresses a stream (GZipStream)'; Level: 1; Technique: 'T1027'),
    (Needle: '-windowstyle hidden'; Title: 'Hidden window'; Level: 1; Technique: 'T1564.003'),
    (Needle: '-executionpolicy bypass'; Title: 'Bypasses the execution policy'; Level: 1; Technique: 'T1685'),
    (Needle: 'amsiutils'; Title: 'Touches AMSI'; Level: 2; Technique: 'T1685'),
    (Needle: 'amsiinitfailed'; Title: 'Switches AMSI off'; Level: 2; Technique: 'T1685'),
    (Needle: 'reflection.assembly'; Title: 'Loads a .NET assembly from memory'; Level: 2; Technique: 'T1620'),
    (Needle: 'virtualalloc'; Title: 'Allocates memory for code (VirtualAlloc)'; Level: 2; Technique: 'T1106'),
    (Needle: 'add-mppreference'; Title: 'Changes Defender settings'; Level: 2; Technique: 'T1685'),
    (Needle: 'set-mppreference'; Title: 'Changes Defender settings'; Level: 2; Technique: 'T1685'),
    (Needle: 'register-scheduledtask'; Title: 'Creates a scheduled task'; Level: 1; Technique: 'T1053.005'),
    (Needle: 'get-credential'; Title: 'Asks for credentials'; Level: 1; Technique: 'T1056')
  );

  VbsIndicators: array[0..17] of TIndicator = (
    (Needle: 'wscript.shell'; Title: 'Shell object (WScript.Shell)'; Level: 1; Technique: 'T1059.005'),
    (Needle: 'shell.application'; Title: 'Shell.Application object'; Level: 1; Technique: 'T1059.005'),
    (Needle: 'createobject'; Title: 'Creates COM objects (CreateObject)'; Level: 0; Technique: ''),
    (Needle: 'msxml2.xmlhttp'; Title: 'HTTP request (MSXML2.XMLHTTP)'; Level: 2; Technique: 'T1105'),
    (Needle: 'winhttp.winhttprequest'; Title: 'HTTP request (WinHttp)'; Level: 2; Technique: 'T1105'),
    (Needle: 'adodb.stream'; Title: 'Writes bytes to a file (ADODB.Stream)'; Level: 2; Technique: 'T1105'),
    (Needle: 'urldownloadtofile'; Title: 'Downloads a file (URLDownloadToFile)'; Level: 2; Technique: 'T1105'),
    (Needle: 'winmgmts'; Title: 'WMI access'; Level: 1; Technique: 'T1047'),
    (Needle: 'powershell'; Title: 'Starts PowerShell'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'cmd /c'; Title: 'Starts a command line'; Level: 1; Technique: 'T1059.003'),
    (Needle: 'cmd.exe /c'; Title: 'Starts a command line'; Level: 1; Technique: 'T1059.003'),
    (Needle: 'regsvr32'; Title: 'Starts regsvr32'; Level: 2; Technique: 'T1218.010'),
    (Needle: 'mshta'; Title: 'Starts mshta'; Level: 2; Technique: 'T1218.005'),
    (Needle: 'rundll32'; Title: 'Starts rundll32'; Level: 1; Technique: 'T1218.011'),
    (Needle: 'environ('; Title: 'Reads environment variables'; Level: 0; Technique: ''),
    (Needle: 'schtasks'; Title: 'Creates a scheduled task'; Level: 1; Technique: 'T1053.005'),
    (Needle: 'currentversion\run'; Title: 'Writes an autorun key'; Level: 2; Technique: 'T1547.001'),
    (Needle: 'callbyname'; Title: 'Calls by name (CallByName)'; Level: 1; Technique: 'T1027')
  );

  JsIndicators: array[0..13] of TIndicator = (
    (Needle: 'activexobject'; Title: 'Creates COM objects (ActiveXObject)'; Level: 1; Technique: 'T1059.007'),
    (Needle: 'wscript.shell'; Title: 'Shell object (WScript.Shell)'; Level: 1; Technique: 'T1059.007'),
    (Needle: 'eval('; Title: 'Runs text as code (eval)'; Level: 1; Technique: 'T1027'),
    (Needle: 'new function('; Title: 'Builds code from text (Function)'; Level: 1; Technique: 'T1027'),
    (Needle: 'fromcharcode'; Title: 'Builds text from character codes'; Level: 1; Technique: 'T1027'),
    (Needle: 'unescape('; Title: 'Decodes escaped text (unescape)'; Level: 1; Technique: 'T1027'),
    (Needle: 'atob('; Title: 'Decodes base64 (atob)'; Level: 1; Technique: 'T1027'),
    (Needle: 'msxml2.xmlhttp'; Title: 'HTTP request (MSXML2.XMLHTTP)'; Level: 2; Technique: 'T1105'),
    (Needle: 'adodb.stream'; Title: 'Writes bytes to a file (ADODB.Stream)'; Level: 2; Technique: 'T1105'),
    (Needle: 'xmlhttprequest'; Title: 'HTTP request (XMLHttpRequest)'; Level: 1; Technique: 'T1071.001'),
    (Needle: 'document.write('; Title: 'Writes into the page (document.write)'; Level: 0; Technique: ''),
    (Needle: 'powershell'; Title: 'Starts PowerShell'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'mshta'; Title: 'Starts mshta'; Level: 2; Technique: 'T1218.005'),
    (Needle: 'location.href'; Title: 'Redirects the page'; Level: 0; Technique: '')
  );

  BatIndicators: array[0..17] of TIndicator = (
    (Needle: 'certutil'; Title: 'Uses certutil (download or decode)'; Level: 2; Technique: 'T1105'),
    (Needle: 'bitsadmin'; Title: 'Uses bitsadmin (download)'; Level: 2; Technique: 'T1197'),
    (Needle: 'powershell'; Title: 'Starts PowerShell'; Level: 1; Technique: 'T1059.001'),
    (Needle: 'mshta'; Title: 'Starts mshta'; Level: 2; Technique: 'T1218.005'),
    (Needle: 'regsvr32'; Title: 'Starts regsvr32'; Level: 2; Technique: 'T1218.010'),
    (Needle: 'rundll32'; Title: 'Starts rundll32'; Level: 1; Technique: 'T1218.011'),
    (Needle: 'schtasks'; Title: 'Creates a scheduled task'; Level: 1; Technique: 'T1053.005'),
    (Needle: 'reg add'; Title: 'Writes registry values'; Level: 1; Technique: 'T1112'),
    (Needle: 'currentversion\run'; Title: 'Writes an autorun key'; Level: 2; Technique: 'T1547.001'),
    (Needle: 'vssadmin'; Title: 'Uses vssadmin (shadow copies)'; Level: 2; Technique: 'T1490'),
    (Needle: 'wbadmin'; Title: 'Uses wbadmin (backups)'; Level: 2; Technique: 'T1490'),
    (Needle: 'bcdedit'; Title: 'Changes boot settings'; Level: 2; Technique: 'T1490'),
    (Needle: 'wevtutil'; Title: 'Clears event logs'; Level: 2; Technique: 'T1685.005'),
    (Needle: 'attrib +h'; Title: 'Hides files'; Level: 1; Technique: 'T1564.001'),
    (Needle: 'taskkill'; Title: 'Stops processes'; Level: 1; Technique: 'T1489'),
    (Needle: 'netsh'; Title: 'Changes network or firewall settings'; Level: 1; Technique: 'T1686'),
    (Needle: 'wmic'; Title: 'Uses WMI command line'; Level: 1; Technique: 'T1047'),
    (Needle: 'start /b'; Title: 'Starts a program in the background'; Level: 0; Technique: '')
  );

  VbaIndicators: array[0..24] of TIndicator = (
    (Needle: 'shell(' ; Title: 'Starts a program (Shell)'; Level: 2; Technique: 'T1059.005'),
    (Needle: 'wscript.shell'; Title: 'Shell object (WScript.Shell)'; Level: 2; Technique: 'T1059.005'),
    (Needle: 'shell.application'; Title: 'Shell.Application object'; Level: 2; Technique: 'T1059.005'),
    (Needle: 'createobject'; Title: 'Creates COM objects'; Level: 1; Technique: ''),
    (Needle: 'getobject'; Title: 'GetObject (WMI moniker or file)'; Level: 1; Technique: ''),
    (Needle: 'winmgmts'; Title: 'WMI access'; Level: 1; Technique: 'T1047'),
    (Needle: 'powershell'; Title: 'Starts PowerShell'; Level: 2; Technique: 'T1059.001'),
    (Needle: 'cmd /c'; Title: 'Starts a command line'; Level: 2; Technique: 'T1059.003'),
    (Needle: 'cmd.exe'; Title: 'Starts a command line'; Level: 2; Technique: 'T1059.003'),
    (Needle: 'urldownloadtofile'; Title: 'Downloads a file (URLDownloadToFile)'; Level: 2; Technique: 'T1105'),
    (Needle: 'msxml2.xmlhttp'; Title: 'HTTP request (XMLHTTP)'; Level: 2; Technique: 'T1105'),
    (Needle: 'winhttp'; Title: 'HTTP request (WinHttp)'; Level: 2; Technique: 'T1105'),
    (Needle: 'adodb.stream'; Title: 'Writes bytes to a file (ADODB.Stream)'; Level: 2; Technique: 'T1105'),
    (Needle: 'virtualalloc'; Title: 'Allocates memory for code'; Level: 2; Technique: 'T1106'),
    (Needle: 'rtlmovememory'; Title: 'Copies memory (shellcode loader shape)'; Level: 2; Technique: 'T1106'),
    (Needle: 'createthread'; Title: 'Starts a thread (shellcode loader shape)'; Level: 2; Technique: 'T1106'),
    (Needle: 'lib "kernel32"'; Title: 'Calls kernel32 functions directly (Declare)'; Level: 1; Technique: 'T1106'),
    (Needle: 'lib "urlmon"'; Title: 'Calls urlmon functions directly (Declare)'; Level: 2; Technique: 'T1105'),
    (Needle: 'regsvr32'; Title: 'Starts regsvr32'; Level: 2; Technique: 'T1218.010'),
    (Needle: 'mshta'; Title: 'Starts mshta'; Level: 2; Technique: 'T1218.005'),
    (Needle: 'currentversion\run'; Title: 'Writes an autorun key'; Level: 2; Technique: 'T1547.001'),
    (Needle: 'environ('; Title: 'Reads environment variables'; Level: 0; Technique: ''),
    (Needle: 'application.run'; Title: 'Runs a macro by name (Application.Run)'; Level: 1; Technique: ''),
    (Needle: 'savetofile'; Title: 'Saves a stream to a file'; Level: 1; Technique: 'T1105'),
    (Needle: 'application.visible = false'; Title: 'Hides the application window'; Level: 1; Technique: 'T1564.003')
  );

  AutoExecNames: array[0..14] of string = (
    'autoopen', 'auto_open', 'autoexec', 'autoclose', 'auto_close', 'autonew', 'auto_new', 'document_open', 'document_close', 'document_new',
    'workbook_open', 'workbook_activate', 'workbook_beforeclose', 'workbook_beforesave', 'worksheet_activate');

procedure ScanIndicators(var AR: TDocReport; const ALower: string; const ATable: array of TIndicator; const AWhere: string);
var
  I: Integer;
begin
  for I := Low(ATable) to High(ATable) do
    if Pos(ATable[I].Needle, ALower) > 0 then
      AddFinding(AR, ATable[I].Level, ATable[I].Title, AWhere, ATable[I].Technique);
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// making text readable: base64, hex, Chr(), fromCharCode, escapes, carets

function Base64Value(C: Char): Integer;
begin
  case C of
    'A'..'Z': Result := Ord(C) - 65;
    'a'..'z': Result := Ord(C) - 97 + 26;
    '0'..'9': Result := Ord(C) - 48 + 52;
    '+', '-': Result := 62;
    '/', '_': Result := 63;
  else
    Result := -1;
  end;
end;

function Base64Decode(const S: string): TBytes;
var
  I, LAcc, LBits, LCount, V: Integer;
begin
  SetLength(Result, Length(S) * 3 div 4 + 3);
  LCount := 0;
  LAcc := 0;
  LBits := 0;
  for I := 1 to Length(S) do
  begin
    if S[I] = '=' then Break;
    V := Base64Value(S[I]);
    if V < 0 then Continue;
    LAcc := (LAcc shl 6) or V;
    Inc(LBits, 6);
    if LBits >= 8 then
    begin
      Dec(LBits, 8);
      Result[LCount] := Byte((LAcc shr LBits) and $FF);
      Inc(LCount);
      LAcc := LAcc and ((1 shl LBits) - 1);
    end;
  end;
  SetLength(Result, LCount);
end;

function HexValue(C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - 48;
    'a'..'f': Result := Ord(C) - 87;
    'A'..'F': Result := Ord(C) - 55;
  else
    Result := -1;
  end;
end;

function HexDecode(const S: string): TBytes;
var
  I, LCount, H, L: Integer;
begin
  SetLength(Result, Length(S) div 2);
  LCount := 0;
  I := 1;
  while I < Length(S) do
  begin
    H := HexValue(S[I]);
    L := HexValue(S[I + 1]);
    if (H < 0) or (L < 0) then
    begin
      Inc(I);
      Continue;
    end;
    Result[LCount] := Byte(H * 16 + L);
    Inc(LCount);
    Inc(I, 2);
  end;
  SetLength(Result, LCount);
end;

// what a decoded blob is: text (ASCII or UTF-16), a PE file, an archive, compressed data that is expanded once more. Appends what it learns.
procedure ExplainBlob(var AR: TDocReport; const ABlob: TBytes; const ASource: string; ADepth: Integer);
var
  LUnpacked: TBytes;
  LComplete: Boolean;
  LText: string;
begin
  if Length(ABlob) < 4 then Exit;
  if (ABlob[0] = Ord('M')) and (ABlob[1] = Ord('Z')) then
  begin
    AddFinding(AR, 2, 'A program (PE file) is hidden in encoded data', ASource + ', ' + IntToStr(Length(ABlob)) + ' bytes', 'T1027.009');
    Exit;
  end;
  if (ABlob[0] = $1F) and (ABlob[1] = $8B) and (ADepth < 3) then
  begin
    LUnpacked := InflateGzip(ABlob, MaxBlob, LComplete);
    if Length(LUnpacked) > 0 then
    begin
      AddNote(AR, ASource + ': gzip data, ' + IntToStr(Length(LUnpacked)) + ' bytes after decompression');
      ExplainBlob(AR, LUnpacked, ASource + ' (gzip)', ADepth + 1);
      Exit;
    end;
  end;
  if (ABlob[0] = $78) and (ADepth < 3) then
  begin
    LUnpacked := InflateZlib(ABlob, 0, MaxBlob, LComplete);
    if Length(LUnpacked) > 0 then
    begin
      AddNote(AR, ASource + ': zlib data, ' + IntToStr(Length(LUnpacked)) + ' bytes after decompression');
      ExplainBlob(AR, LUnpacked, ASource + ' (zlib)', ADepth + 1);
      Exit;
    end;
  end;
  if IsUtf16Text(ABlob) then
  begin
    LText := Utf16ToText(ABlob, 0);
    AddDecoded(AR, ASource + ' (UTF-16 text)', Copy(LText, 1, 20000));
    Exit;
  end;
  if PrintableRatio(ABlob) >= 0.92 then
  begin
    LText := BytesToText(ABlob, 0, Length(ABlob));
    AddDecoded(AR, ASource + ' (text)', Copy(LText, 1, 20000));
    Exit;
  end;
  // raw deflate (the PowerShell DeflateStream pattern)
  if ADepth < 3 then
  begin
    LUnpacked := InflateRaw(ABlob, 0, MaxBlob, LComplete);
    if (Length(LUnpacked) > 8) and LComplete then
    begin
      AddNote(AR, ASource + ': deflate data, ' + IntToStr(Length(LUnpacked)) + ' bytes after decompression');
      ExplainBlob(AR, LUnpacked, ASource + ' (deflate)', ADepth + 1);
    end;
  end;
end;

function DistinctChars(const AText: string): Integer;
var
  LSeen: set of Byte;
  I: Integer;
begin
  LSeen := [];
  for I := 1 to Length(AText) do
    Include(LSeen, Byte(AText[I]) and $FF);
  Result := 0;
  for I := 0 to 255 do
    if I in LSeen then
      Inc(Result);
end;

procedure DecodeBase64Runs(var AR: TDocReport; const AText: string; const AWhere: string);
var
  I, J, LStart, LCount: Integer;
  LRun: string;
  LBlob: TBytes;
begin
  I := 1;
  LCount := 0;
  while (I <= Length(AText)) and (LCount < 60) do
  begin
    if Base64Value(AText[I]) >= 0 then
    begin
      LStart := I;
      J := I;
      while (J <= Length(AText)) and ((Base64Value(AText[J]) >= 0) or (AText[J] = '=')) do Inc(J);
      // the characters - and _ are base64url: they alone do not make a run
      if J - LStart >= 44 then
      begin
        LRun := Copy(AText, LStart, J - LStart);
        // a run of letters only (a long word, a path) is no base64: it needs digits or both cases
        if (Pos('+', LRun) > 0) or (Pos('/', LRun) > 0) or (Pos('=', LRun) > 0) or
           ((LowerCase(LRun) <> LRun) and (UpperCase(LRun) <> LRun)) then
        begin
          LBlob := Base64Decode(LRun);
          // a repeating pattern of a few characters ("43C43C43C...") is noise, no encoded data
          if (Length(LBlob) > 0) and (DistinctChars(LRun) >= 10) then
          begin
            Inc(LCount);
            ExplainBlob(AR, LBlob, 'base64 in ' + AWhere + ' at ' + IntToStr(LStart), 0);
          end;
        end;
      end;
      I := J;
    end
    else
      Inc(I);
  end;
end;

procedure DecodeHexRuns(var AR: TDocReport; const AText: string; const AWhere: string);
var
  I, J, LStart, LCount: Integer;
  LRun: string;
begin
  I := 1;
  LCount := 0;
  while (I <= Length(AText)) and (LCount < 30) do
  begin
    if HexValue(AText[I]) >= 0 then
    begin
      LStart := I;
      J := I;
      while (J <= Length(AText)) and (HexValue(AText[J]) >= 0) do Inc(J);
      if J - LStart >= 80 then
      begin
        LRun := Copy(AText, LStart, J - LStart);
        Inc(LCount);
        ExplainBlob(AR, HexDecode(LRun), 'hex in ' + AWhere + ' at ' + IntToStr(LStart), 0);
      end;
      I := J;
    end
    else
      Inc(I);
  end;
end;

// Chr(104) & Chr(116) ... and String.fromCharCode(104, 116 ...) and the escapes %68 \x68 h: the text they build
function DecodeCharCodes(const AText: string): string;
var
  I, J, LStart, LValue, LCount: Integer;
  LLower, LRun: string;

  function ReadNumber(var P: Integer; out V: Integer): Boolean;
  var
    LDigits: Integer;
  begin
    V := 0;
    LDigits := 0;
    while (P <= Length(AText)) and (AText[P] = ' ') do Inc(P);
    if (P + 1 <= Length(AText)) and (AText[P] = '&') and (UpCase(AText[P + 1]) = 'H') then
    begin
      Inc(P, 2);
      while (P <= Length(AText)) and (HexValue(AText[P]) >= 0) and (LDigits < 4) do
      begin
        V := V * 16 + HexValue(AText[P]);
        Inc(P);
        Inc(LDigits);
      end;
    end
    else
      while (P <= Length(AText)) and (AText[P] >= '0') and (AText[P] <= '9') and (LDigits < 5) do
      begin
        V := V * 10 + Ord(AText[P]) - 48;
        Inc(P);
        Inc(LDigits);
      end;
    while (P <= Length(AText)) and (AText[P] = ' ') do Inc(P);
    Result := LDigits > 0;
  end;

begin
  Result := '';
  LLower := LowerCase(AText);
  // Chr / ChrW / Chr$ / ChrB runs joined by & or +
  I := 1;
  while I <= Length(LLower) do
  begin
    if (Copy(LLower, I, 4) = 'chr(') or (Copy(LLower, I, 5) = 'chrw(') or (Copy(LLower, I, 5) = 'chr$(') or (Copy(LLower, I, 5) = 'chrb(') then
    begin
      LStart := I;
      LRun := '';
      LCount := 0;
      J := I;
      while True do
      begin
        if Copy(LLower, J, 4) = 'chr(' then Inc(J, 4)
        else if (Copy(LLower, J, 5) = 'chrw(') or (Copy(LLower, J, 5) = 'chr$(') or (Copy(LLower, J, 5) = 'chrb(') then Inc(J, 5)
        else Break;
        if not ReadNumber(J, LValue) then Break;
        if (J > Length(LLower)) or (LLower[J] <> ')') then Break;
        Inc(J);
        if (LValue > 0) and (LValue < 65536) then LRun := LRun + Char(LValue);
        Inc(LCount);
        while (J <= Length(LLower)) and (LLower[J] = ' ') do Inc(J);
        if (J <= Length(LLower)) and ((LLower[J] = '&') or (LLower[J] = '+')) then
        begin
          Inc(J);
          while (J <= Length(LLower)) and (LLower[J] = ' ') do Inc(J);
        end
        else
          Break;
      end;
      if LCount >= 4 then
        Result := Result + LRun + sLineBreak;
      if J > I then I := J else Inc(I);
    end
    else if Copy(LLower, I, 15) = 'fromcharcode(' then
      Inc(I)
    else if Copy(LLower, I, 13) = 'fromcharcode(' then
    begin
      J := I + 13;
      LRun := '';
      LCount := 0;
      while ReadNumber(J, LValue) do
      begin
        if (LValue > 0) and (LValue < 65536) then LRun := LRun + Char(LValue);
        Inc(LCount);
        if (J <= Length(LLower)) and (LLower[J] = ',') then Inc(J) else Break;
      end;
      if LCount >= 4 then
        Result := Result + LRun + sLineBreak;
      I := J;
    end
    else
      Inc(I);
  end;
end;

// the escapes %68, %u0068, \x68, h and \104 (octal): a run of at least eight turns into the text
function DecodeEscapes(const AText: string): string;
var
  I, LCount, LValue: Integer;
  LRun, LOut: string;

  function TryEscape(var P: Integer; out V: Integer): Boolean;
  var
    N, LDigits: Integer;
  begin
    Result := False;
    V := 0;
    if P > Length(AText) then Exit;
    if (AText[P] = '%') and (P + 1 <= Length(AText)) and (AText[P + 1] = 'u') then
    begin
      N := P + 2;
      LDigits := 0;
      while (N <= Length(AText)) and (HexValue(AText[N]) >= 0) and (LDigits < 4) do begin V := V * 16 + HexValue(AText[N]); Inc(N); Inc(LDigits); end;
      if LDigits = 4 then begin P := N; Exit(True); end;
      Exit;
    end;
    if (AText[P] = '%') and (P + 2 <= Length(AText)) and (HexValue(AText[P + 1]) >= 0) and (HexValue(AText[P + 2]) >= 0) then
    begin
      V := HexValue(AText[P + 1]) * 16 + HexValue(AText[P + 2]);
      Inc(P, 3);
      Exit(True);
    end;
    if (AText[P] = '\') and (P + 3 <= Length(AText)) and (AText[P + 1] = 'x') and (HexValue(AText[P + 2]) >= 0) and (HexValue(AText[P + 3]) >= 0) then
    begin
      V := HexValue(AText[P + 2]) * 16 + HexValue(AText[P + 3]);
      Inc(P, 4);
      Exit(True);
    end;
    if (AText[P] = '\') and (P + 3 <= Length(AText)) and CharInSet(AText[P + 1], ['0'..'3']) and CharInSet(AText[P + 2], ['0'..'7']) and CharInSet(AText[P + 3], ['0'..'7']) then
    begin
      V := (Ord(AText[P + 1]) - 48) * 64 + (Ord(AText[P + 2]) - 48) * 8 + (Ord(AText[P + 3]) - 48);
      Inc(P, 4);
      Exit(True);
    end;
    if (AText[P] = '\') and (P + 5 <= Length(AText)) and (AText[P + 1] = 'u') then
    begin
      N := P + 2;
      LDigits := 0;
      while (N <= Length(AText)) and (HexValue(AText[N]) >= 0) and (LDigits < 4) do begin V := V * 16 + HexValue(AText[N]); Inc(N); Inc(LDigits); end;
      if LDigits = 4 then begin P := N; Exit(True); end;
    end;
  end;

begin
  LOut := '';
  I := 1;
  while I <= Length(AText) do
  begin
    LRun := '';
    LCount := 0;
    while TryEscape(I, LValue) do
    begin
      if (LValue >= 9) and (LValue < 65536) then LRun := LRun + Char(LValue);
      Inc(LCount);
    end;
    if LCount >= 8 then
      LOut := LOut + LRun + sLineBreak;
    if LCount = 0 then Inc(I);
  end;
  Result := LOut;
end;

// batch files hide words with carets: p^o^w^e^r^s^h^e^l^l
function RemoveCarets(const AText: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(AText) do
    if AText[I] <> '^' then Result := Result + AText[I];
end;

// the whole decoding pass over a text: adds what it decodes to the report, and runs the indicator tables over text and decoded text
procedure DecodeText(var AR: TDocReport; const AText, AWhere: string);
var
  LCodes, LEsc: string;
begin
  DecodeBase64Runs(AR, AText, AWhere);
  DecodeHexRuns(AR, AText, AWhere);
  LCodes := DecodeCharCodes(AText);
  if LCodes <> '' then
    AddDecoded(AR, 'character codes in ' + AWhere, Copy(LCodes, 1, 20000));
  LEsc := DecodeEscapes(AText);
  if LEsc <> '' then
    AddDecoded(AR, 'escapes in ' + AWhere, Copy(LEsc, 1, 20000));
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// script files

function CountOf(const AText, ANeedle: string): Integer;
var
  P: Integer;
begin
  Result := 0;
  P := PosEx(ANeedle, AText, 1);
  while (P > 0) and (Result < 1000) do
  begin
    Inc(Result);
    P := PosEx(ANeedle, AText, P + Length(ANeedle));
  end;
end;

// which kind of text this is: a rough count of the words that belong to each language
function ClassifyText(const ALower: string; const AFileName: string): string;
var
  LPs, LVbs, LJs, LBat, LHtml: Integer;
  LExt: string;
begin
  LExt := LowerCase(ExtractFileExt(AFileName));
  if (Pos('<hta:application', ALower) > 0) or ((LExt = '.hta')) then Exit('html');
  LHtml := CountOf(ALower, '<script') + CountOf(ALower, '<html') + CountOf(ALower, '<body') + CountOf(ALower, '<iframe') + CountOf(ALower, '<!doctype html');
  LPs := CountOf(ALower, 'powershell') + CountOf(ALower, '$env:') + CountOf(ALower, 'invoke-') + CountOf(ALower, '-encodedcommand') +
    CountOf(ALower, 'new-object') + CountOf(ALower, 'frombase64string') + CountOf(ALower, 'param(') + CountOf(ALower, 'write-host') + CountOf(ALower, '[system.');
  LVbs := CountOf(ALower, 'createobject') + CountOf(ALower, 'wscript.') + CountOf(ALower, 'dim ') + CountOf(ALower, 'end sub') + CountOf(ALower, 'end function') +
    CountOf(ALower, 'on error resume next') + CountOf(ALower, 'chr(');
  LJs := CountOf(ALower, 'function(') + CountOf(ALower, 'function ') + CountOf(ALower, 'var ') + CountOf(ALower, 'eval(') + CountOf(ALower, '.length') +
    CountOf(ALower, 'document.') + CountOf(ALower, 'activexobject') + CountOf(ALower, 'fromcharcode') + CountOf(ALower, 'unescape(');
  LBat := CountOf(ALower, '@echo off') * 3 + CountOf(ALower, 'cmd /c') + CountOf(ALower, 'goto ') + CountOf(ALower, 'setlocal') + CountOf(ALower, '%~') +
    CountOf(ALower, 'errorlevel') + CountOf(ALower, 'start /') + CountOf(ALower, 'echo ') ;
  if LExt = '.ps1' then LPs := LPs + 5
  else if (LExt = '.vbs') or (LExt = '.vbe') then LVbs := LVbs + 5
  else if (LExt = '.js') or (LExt = '.jse') then LJs := LJs + 5
  else if (LExt = '.bat') or (LExt = '.cmd') then LBat := LBat + 5
  else if (LExt = '.html') or (LExt = '.htm') then LHtml := LHtml + 3;
  if (LHtml >= 2) and (LHtml * 2 >= LPs + LVbs + LJs) then Exit('html');
  if (LPs >= 2) and (LPs >= LVbs) and (LPs >= LJs) and (LPs >= LBat) then Exit('ps');
  if (LBat >= 3) and (LBat >= LVbs) and (LBat >= LJs) then Exit('bat');
  if (LVbs >= 3) and (LVbs >= LJs) then Exit('vbs');
  if LJs >= 3 then Exit('js');
  Result := 'text';
end;

function TagKind(const ATag: string): string;
begin
  if ATag = 'ps' then Result := 'PowerShell script'
  else if ATag = 'vbs' then Result := 'VBScript'
  else if ATag = 'js' then Result := 'JScript / JavaScript'
  else if ATag = 'bat' then Result := 'batch file'
  else if ATag = 'html' then Result := 'HTML / HTA page'
  else if ATag = 'ole' then Result := 'Office document (OLE compound file)'
  else if ATag = 'ooxml' then Result := 'Office document (OOXML, ZIP)'
  else if ATag = 'zip' then Result := 'ZIP archive'
  else if ATag = 'rtf' then Result := 'RTF document'
  else if ATag = 'pdf' then Result := 'PDF document'
  else if ATag = 'lnk' then Result := 'Windows shortcut (LNK)'
  else if ATag = 'jsc' then Result := 'compiled JavaScript (V8 code cache, JSC)'
  else if ATag = 'text' then Result := 'text file'
  else Result := ATag;
end;

procedure ScanLongLines(var AR: TDocReport; const AText: string);
var
  LStart, I, LMax: Integer;
begin
  LMax := 0;
  LStart := 1;
  for I := 1 to Length(AText) + 1 do
    if (I > Length(AText)) or (AText[I] = #10) then
    begin
      if I - LStart > LMax then LMax := I - LStart;
      LStart := I + 1;
    end;
  if LMax > 20000 then
    AddFinding(AR, 1, 'Very long line', IntToStr(LMax) + ' characters in one line: typical for packed or generated script', 'T1027');
end;

procedure AnalyzeScript(var AR: TDocReport; const AFileName: string; const ABytes: TBytes; const ATag: string);
var
  LText, LLower, LWhere, LDecodedLower: string;
begin
  LText := FileText(ABytes);
  LLower := LowerCase(LText);
  LWhere := 'the file';
  if ATag = 'ps' then ScanIndicators(AR, LLower, PsIndicators, LWhere)
  else if ATag = 'vbs' then ScanIndicators(AR, LLower, VbsIndicators, LWhere)
  else if ATag = 'js' then ScanIndicators(AR, LLower, JsIndicators, LWhere)
  else if ATag = 'bat' then
  begin
    ScanIndicators(AR, LLower, BatIndicators, LWhere);
    if Pos('^', LText) > 0 then
    begin
      // p^o^w^e^r: the words are searched again without the carets
      LDecodedLower := LowerCase(RemoveCarets(LText));
      if (CountOf(LText, '^') > 20) then
      begin
        AddFinding(AR, 1, 'Many carets', 'the batch file hides words with ^ between the letters', 'T1027');
        ScanIndicators(AR, LDecodedLower, BatIndicators, 'the file without carets');
      end;
    end;
  end
  else if ATag = 'html' then
  begin
    ScanIndicators(AR, LLower, JsIndicators, LWhere);
    ScanIndicators(AR, LLower, VbsIndicators, LWhere);
    if Pos('<iframe', LLower) > 0 then AddFinding(AR, 0, 'Frame in the page', 'iframe', '');
    if (Pos('width="0"', LLower) > 0) or (Pos('height="0"', LLower) > 0) or (Pos('display:none', LLower) > 0) then
      AddFinding(AR, 1, 'Hidden element', 'zero size or display:none', 'T1564');
    if Pos('<hta:application', LLower) > 0 then AddFinding(AR, 1, 'HTA application', 'runs with the rights of the user, outside the browser sandbox', 'T1218.005');
  end;
  ScanLongLines(AR, LText);
  // PowerShell: the encoded command line
  if (ATag = 'ps') or (ATag = 'bat') or (ATag = 'vbs') or (ATag = 'js') or (ATag = 'html') then
    DecodeText(AR, LText, LWhere);
  // the decoded text may hold more indicators
  if AR.Decoded <> '' then
  begin
    LDecodedLower := LowerCase(AR.Decoded);
    if ATag = 'ps' then ScanIndicators(AR, LDecodedLower, PsIndicators, 'decoded text')
    else if ATag = 'vbs' then ScanIndicators(AR, LDecodedLower, VbsIndicators, 'decoded text')
    else if ATag = 'bat' then ScanIndicators(AR, LDecodedLower, BatIndicators, 'decoded text')
    else begin ScanIndicators(AR, LDecodedLower, PsIndicators, 'decoded text'); ScanIndicators(AR, LDecodedLower, JsIndicators, 'decoded text'); end;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// VBA: the compression of MS-OVBA and the project of an Office file

function OvbaDecompress(const AData: TBytes; AStart: Integer): TBytes;
var
  LOut: TBytes;
  LLen, LPos, LChunkEnd, LChunkStart, LHeader, LFlagByte, LBit, LToken, LDiff, LBits, LOffset, LLength, K: Integer;
  LMaskLen: Integer;

  procedure Put(B: Byte);
  begin
    if LLen >= Length(LOut) then SetLength(LOut, Length(LOut) * 2 + 4096);
    LOut[LLen] := B;
    Inc(LLen);
  end;

begin
  Result := nil;
  if (AStart < 0) or (AStart >= Length(AData)) or (AData[AStart] <> 1) then Exit;
  LLen := 0;
  LOut := nil;
  SetLength(LOut, 4096);
  LPos := AStart + 1;
  while (LPos + 2 <= Length(AData)) and (LLen < MaxStream) do
  begin
    LHeader := Integer(U16(AData, LPos));
    if ((LHeader shr 12) and 7) <> 3 then Break;
    LChunkEnd := LPos + (LHeader and $0FFF) + 3;
    if LChunkEnd > Length(AData) then LChunkEnd := Length(AData);
    Inc(LPos, 2);
    LChunkStart := LLen;
    if (LHeader and $8000) = 0 then
    begin
      // an uncompressed chunk: 4096 bytes
      K := 0;
      while (K < 4096) and (LPos < LChunkEnd) do
      begin
        Put(AData[LPos]);
        Inc(LPos);
        Inc(K);
      end;
    end
    else
      while LPos < LChunkEnd do
      begin
        LFlagByte := AData[LPos];
        Inc(LPos);
        for LBit := 0 to 7 do
        begin
          if LPos >= LChunkEnd then Break;
          if ((LFlagByte shr LBit) and 1) = 0 then
          begin
            Put(AData[LPos]);
            Inc(LPos);
          end
          else
          begin
            if LPos + 2 > LChunkEnd then begin LPos := LChunkEnd; Break; end;
            LToken := Integer(U16(AData, LPos));
            Inc(LPos, 2);
            LDiff := LLen - LChunkStart;
            LBits := 4;
            while (LBits < 12) and ((1 shl LBits) < LDiff) do Inc(LBits);
            LMaskLen := $FFFF shr LBits;
            LLength := (LToken and LMaskLen) + 3;
            LOffset := (LToken shr (16 - LBits)) + 1;
            if LOffset > LDiff then begin LPos := LChunkEnd; Break; end;
            for K := 1 to LLength do
              Put(LOut[LLen - LOffset]);
          end;
        end;
      end;
    LPos := LChunkEnd;
  end;
  SetLength(LOut, LLen);
  Result := LOut;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// OLE compound file

type
  TOleEntry = record
    Name: string;
    Path: string;
    Kind: Integer;       // 1 storage, 2 stream, 5 root
    Start: Cardinal;
    Size: Int64;
  end;
  TOleEntries = array of TOleEntry;

  TOleFile = record
    Data: TBytes;
    SectorSize: Integer;
    MiniSize: Integer;
    MiniCutoff: Cardinal;
    Fat: TArray<Cardinal>;
    MiniFat: TArray<Cardinal>;
    MiniStream: TBytes;
    Entries: TOleEntries;
    Valid: Boolean;
  end;

function OleSectorOffset(const F: TOleFile; ASector: Cardinal): Int64;
begin
  Result := (Int64(ASector) + 1) * F.SectorSize;
end;

function OleChain(const F: TOleFile; AStart: Cardinal; AMaxBytes: Int64): TBytes;
var
  LSector: Cardinal;
  LOut: TBytes;
  LLen: Int64;
  LOffset: Int64;
  LGuard, N: Integer;
begin
  Result := nil;
  LSector := AStart;
  LLen := 0;
  LGuard := 0;
  SetLength(LOut, 0);
  while (LSector < $FFFFFFF0) and (LGuard <= Length(F.Fat)) and (LLen < AMaxBytes) do
  begin
    LOffset := OleSectorOffset(F, LSector);
    if (LOffset + F.SectorSize > Length(F.Data)) then
    begin
      // the last sector of a file may be cut short: what is there is taken
      if LOffset >= Length(F.Data) then Break;
      N := Length(F.Data) - Integer(LOffset);
    end
    else
      N := F.SectorSize;
    SetLength(LOut, LLen + N);
    Move(F.Data[LOffset], LOut[LLen], N);
    Inc(LLen, N);
    if LSector >= Cardinal(Length(F.Fat)) then Break;
    LSector := F.Fat[LSector];
    Inc(LGuard);
  end;
  Result := LOut;
end;

function OleMiniChain(const F: TOleFile; AStart: Cardinal; ASize: Int64): TBytes;
var
  LSector: Cardinal;
  LOut: TBytes;
  LLen: Int64;
  LOffset: Int64;
  LGuard, N: Integer;
begin
  Result := nil;
  LSector := AStart;
  LLen := 0;
  LGuard := 0;
  SetLength(LOut, 0);
  while (LSector < $FFFFFFF0) and (LGuard <= Length(F.MiniFat)) and (LLen < ASize) do
  begin
    LOffset := Int64(LSector) * F.MiniSize;
    if LOffset >= Length(F.MiniStream) then Break;
    N := F.MiniSize;
    if LOffset + N > Length(F.MiniStream) then N := Length(F.MiniStream) - Integer(LOffset);
    SetLength(LOut, LLen + N);
    Move(F.MiniStream[LOffset], LOut[LLen], N);
    Inc(LLen, N);
    if LSector >= Cardinal(Length(F.MiniFat)) then Break;
    LSector := F.MiniFat[LSector];
    Inc(LGuard);
  end;
  if LLen > ASize then SetLength(LOut, ASize);
  Result := LOut;
end;

function OleReadStream(const F: TOleFile; const E: TOleEntry): TBytes;
begin
  if (E.Size <= 0) or (E.Size > MaxStream) then Exit(nil);
  if E.Size < F.MiniCutoff then
    Result := OleMiniChain(F, E.Start, E.Size)
  else
  begin
    Result := OleChain(F, E.Start, E.Size);
    if Length(Result) > E.Size then SetLength(Result, E.Size);
  end;
end;

procedure OleWalk(var F: TOleFile; const ARaw: TBytes; AIndex: Integer; const APrefix: string; ADepth: Integer; var ACount: Integer);
var
  LBase: Integer;
  LLeft, LRight, LChild: Cardinal;
  LNameLen: Integer;
  LName: string;
  I: Integer;
  LKind: Byte;
begin
  if (AIndex < 0) or (AIndex >= Length(ARaw) div 128) or (ADepth > 40) or (ACount > 5000) then Exit;
  LBase := AIndex * 128;
  if ARaw[LBase + 66] = 0 then Exit;   // unused entry
  LNameLen := Integer(U16(ARaw, LBase + 64));
  if (LNameLen < 2) or (LNameLen > 64) then LNameLen := 2;
  LName := '';
  for I := 0 to LNameLen div 2 - 2 do
    LName := LName + Char(U16(ARaw, LBase + I * 2));
  LLeft := U32(ARaw, LBase + 68);
  LRight := U32(ARaw, LBase + 72);
  LChild := U32(ARaw, LBase + 76);
  LKind := ARaw[LBase + 66];
  Inc(ACount);
  SetLength(F.Entries, Length(F.Entries) + 1);
  with F.Entries[High(F.Entries)] do
  begin
    Name := LName;
    Kind := ARaw[LBase + 66];
    if APrefix = '' then Path := LName else Path := APrefix + '/' + LName;
    Start := U32(ARaw, LBase + 116);
    Size := U32(ARaw, LBase + 120);
    if F.SectorSize > 512 then Size := Size or (Int64(U32(ARaw, LBase + 124)) shl 32);
  end;
  // a duplicate visit (a loop in a damaged tree) is cut by the count and the depth limit
  if LLeft < $FFFFFFF0 then OleWalk(F, ARaw, Integer(LLeft), APrefix, ADepth + 1, ACount);
  if LRight < $FFFFFFF0 then OleWalk(F, ARaw, Integer(LRight), APrefix, ADepth + 1, ACount);
  if (LChild < $FFFFFFF0) and (LKind <> 2) then
  begin
    // the children belong to the entry that was added for this node, which is not the last one any more after the siblings: find it by its place
    // (the prefix of the children is the path of this node)
    OleWalk(F, ARaw, Integer(LChild), IfThen(AIndex = 0, '', IfThen(APrefix = '', LName, APrefix + '/' + LName)), ADepth + 1, ACount);
  end;
end;

function OleOpen(const AData: TBytes; out F: TOleFile): Boolean;
var
  LShift, LMiniShift, LNumFat, LDirStart, LNumMini, LMiniStart, LDifatStart, LNumDifat: Cardinal;
  LFatSectors: TArray<Cardinal>;
  I, J, LCount: Integer;
  LSectorBytes: TBytes;
  LRaw, LRoot: TBytes;
  LNext: Cardinal;
  LEntries: Integer;
  LGuard: Integer;
begin
  Result := False;
  F := Default(TOleFile);
  F.Data := AData;
  if (Length(AData) < 512) or (U32(AData, 0) <> $E011CFD0) then Exit;
  LShift := U16(AData, $1E);
  LMiniShift := U16(AData, $20);
  if (LShift <> 9) and (LShift <> 12) then Exit;
  if LMiniShift > 12 then Exit;
  F.SectorSize := 1 shl LShift;
  F.MiniSize := 1 shl LMiniShift;
  LNumFat := U32(AData, $2C);
  LDirStart := U32(AData, $30);
  F.MiniCutoff := U32(AData, $38);
  LMiniStart := U32(AData, $3C);
  LNumMini := U32(AData, $40);
  LDifatStart := U32(AData, $44);
  LNumDifat := U32(AData, $48);
  if LNumFat > 100000 then Exit;
  // the sectors of the FAT: 109 in the header, more through the DIFAT chain
  SetLength(LFatSectors, 0);
  for I := 0 to 108 do
    if (Cardinal(Length(LFatSectors)) < LNumFat) and (U32(AData, $4C + I * 4) < $FFFFFFF0) then
    begin
      SetLength(LFatSectors, Length(LFatSectors) + 1);
      LFatSectors[High(LFatSectors)] := U32(AData, $4C + I * 4);
    end;
  LNext := LDifatStart;
  LGuard := 0;
  while (LNext < $FFFFFFF0) and (LGuard < Integer(LNumDifat) + 1) and (LGuard < 4096) do
  begin
    I := Integer((Int64(LNext) + 1) * F.SectorSize);
    if (I < 0) or (I + F.SectorSize > Length(AData)) then Break;
    for J := 0 to F.SectorSize div 4 - 2 do
      if (U32(AData, I + J * 4) < $FFFFFFF0) and (Cardinal(Length(LFatSectors)) < LNumFat) then
      begin
        SetLength(LFatSectors, Length(LFatSectors) + 1);
        LFatSectors[High(LFatSectors)] := U32(AData, I + J * 4);
      end;
    LNext := U32(AData, I + F.SectorSize - 4);
    Inc(LGuard);
  end;
  LCount := 0;
  SetLength(F.Fat, Length(LFatSectors) * (F.SectorSize div 4));
  for I := 0 to High(LFatSectors) do
  begin
    J := Integer((Int64(LFatSectors[I]) + 1) * F.SectorSize);
    if (J < 0) or (J + F.SectorSize > Length(AData)) then Continue;
    for LEntries := 0 to F.SectorSize div 4 - 1 do
    begin
      F.Fat[LCount] := U32(AData, J + LEntries * 4);
      Inc(LCount);
    end;
  end;
  SetLength(F.Fat, LCount);
  if LCount = 0 then Exit;
  // the directory
  LRaw := OleChain(F, LDirStart, 5000 * 128);
  if Length(LRaw) < 128 then Exit;
  LCount := 0;
  OleWalk(F, LRaw, 0, '', 0, LCount);
  if Length(F.Entries) = 0 then Exit;
  // the mini FAT and the mini stream (the data of the root entry)
  if (LNumMini > 0) and (LMiniStart < $FFFFFFF0) then
  begin
    LSectorBytes := OleChain(F, LMiniStart, Int64(LNumMini) * F.SectorSize);
    SetLength(F.MiniFat, Length(LSectorBytes) div 4);
    for I := 0 to High(F.MiniFat) do
      F.MiniFat[I] := U32(LSectorBytes, I * 4);
  end;
  if F.Entries[0].Start < $FFFFFFF0 then
  begin
    LRoot := OleChain(F, F.Entries[0].Start, F.Entries[0].Size);
    if Int64(Length(LRoot)) > F.Entries[0].Size then SetLength(LRoot, F.Entries[0].Size);
    F.MiniStream := LRoot;
  end;
  F.Valid := True;
  Result := True;
end;

function EndsWithText(const S, ASuffix: string): Boolean;
begin
  Result := (Length(S) >= Length(ASuffix)) and SameText(Copy(S, Length(S) - Length(ASuffix) + 1, Length(ASuffix)), ASuffix);
end;

// the VBA project of an OLE file: modules with their source
procedure OleVba(var AR: TDocReport; var F: TOleFile; const AWhere: string);
type
  TModule = record
    Name, StreamName: string;
    Offset: Cardinal;
  end;
var
  I, J, LDirIndex, LPos, LCodepage: Integer;
  LStorage: string;
  LDir, LRecData, LStream, LSource: TBytes;
  LModules: array of TModule;
  LId, LSize: Cardinal;
  LText, LAllSource, LLower: string;
  LFound, LAuto: Boolean;
  LModCount: Integer;
begin
  LDirIndex := -1;
  for I := 0 to High(F.Entries) do
    if (F.Entries[I].Kind = 2) and SameText(F.Entries[I].Name, 'dir') and EndsWithText(F.Entries[I].Path, 'VBA/dir') then
    begin
      LDirIndex := I;
      Break;
    end;
  if LDirIndex < 0 then Exit;
  LStorage := Copy(F.Entries[LDirIndex].Path, 1, Length(F.Entries[LDirIndex].Path) - 3);
  LDir := OvbaDecompress(OleReadStream(F, F.Entries[LDirIndex]), 0);
  if Length(LDir) < 8 then
  begin
    AddNote(AR, AWhere + ': the VBA project directory could not be decompressed');
    Exit;
  end;
  LPos := 0;
  LCodepage := 1252;
  SetLength(LModules, 0);
  while LPos + 6 <= Length(LDir) do
  begin
    LId := U16(LDir, LPos);
    LSize := U32(LDir, LPos + 2);
    Inc(LPos, 6);
    if LId = $0009 then
    begin
      // PROJECTVERSION: the size field says 4 but 6 more bytes follow
      Inc(LPos, 6);
      Continue;
    end;
    if (Int64(LPos) + LSize > Length(LDir)) then Break;
    SetLength(LRecData, LSize);
    if LSize > 0 then Move(LDir[LPos], LRecData[0], LSize);
    Inc(LPos, Integer(LSize));
    case LId of
      $0003: if LSize >= 2 then LCodepage := Integer(U16(LRecData, 0));
      $0019:
        begin
          SetLength(LModules, Length(LModules) + 1);
          LModules[High(LModules)].Name := BytesToText(LRecData, 0, Length(LRecData));
        end;
      $001A:
        if Length(LModules) > 0 then
          LModules[High(LModules)].StreamName := BytesToText(LRecData, 0, Length(LRecData));
      $0031:
        if (Length(LModules) > 0) and (LSize >= 4) then
          LModules[High(LModules)].Offset := U32(LRecData, 0);
    end;
    if LId = $002B then Break;
  end;
  if LCodepage = 0 then LCodepage := 1252;
  LAllSource := '';
  LModCount := 0;
  for I := 0 to High(LModules) do
  begin
    LFound := False;
    for J := 0 to High(F.Entries) do
      if (F.Entries[J].Kind = 2) and SameText(F.Entries[J].Path, LStorage + LModules[I].StreamName) then
      begin
        LStream := OleReadStream(F, F.Entries[J]);
        LSource := OvbaDecompress(LStream, Integer(LModules[I].Offset));
        LText := BytesToText(LSource, 0, Length(LSource));
        Inc(LModCount);
        LFound := True;
        AddDecoded(AR, 'VBA module ' + LModules[I].Name + ' in ' + AWhere, Copy(LText, 1, 60000));
        LAllSource := LAllSource + LText + sLineBreak;
        Break;
      end;
    if not LFound then
      AddNote(AR, AWhere + ': the stream of the module ' + LModules[I].Name + ' was not found');
  end;
  AddFinding(AR, 1, 'VBA macros', IntToStr(LModCount) + ' module(s) in ' + AWhere, 'T1059.005');
  LLower := LowerCase(LAllSource);
  LAuto := False;
  for I := Low(AutoExecNames) to High(AutoExecNames) do
    if Pos(AutoExecNames[I], LLower) > 0 then
    begin
      AddFinding(AR, 2, 'Macro that starts by itself', AutoExecNames[I] + ' (runs when the document is opened or closed)', 'T1204.002');
      LAuto := True;
    end;
  ScanIndicators(AR, LLower, VbaIndicators, 'the macro source');
  DecodeText(AR, LAllSource, 'the macro source');
  if (LModCount > 0) and (Pos('attribute vb_name', LLower) = 0) and (Pos('sub ', LLower) = 0) and (Pos('function ', LLower) = 0) then
    AddNote(AR, AWhere + ': the macro source does not look like VBA text (stomped or damaged?)');
  if (not LAuto) and (LModCount > 0) then
    AddNote(AR, AWhere + ': no automatic start routine in the macros; they may be started by an event of a control or by a user action');
end;

procedure AnalyzeOleBytes(var AR: TDocReport; const ABytes: TBytes; const AWhere: string; ADepth: Integer);
var
  F: TOleFile;
  I, LWorkbook: Integer;
  LName, LLowerName, LStream: string;
  LData: TBytes;
  LText: string;
begin
  if not OleOpen(ABytes, F) then
  begin
    AddNote(AR, AWhere + ': the compound file structure could not be read (damaged or cut)');
    AddFinding(AR, 1, 'Damaged OLE structure', AWhere + ': the sectors or the directory do not hold together; scanning the raw bytes instead', '');
    Exit;
  end;
  LWorkbook := -1;
  for I := 0 to High(F.Entries) do
    if (F.Entries[I].Kind = 2) and ((F.Entries[I].Name = #5 + 'SummaryInformation') or (F.Entries[I].Name = #5 + 'DocumentSummaryInformation')) and
       (F.Entries[I].Size < 1000000) then
      AddMetaLines(AR, OleMetaLines(OleReadStream(F, F.Entries[I]), F.Entries[I].Name = #5 + 'DocumentSummaryInformation'), IfThen(ADepth > 0, AWhere, ''));
  for I := 0 to High(F.Entries) do
  begin
    LName := F.Entries[I].Path;
    LLowerName := LowerCase(F.Entries[I].Name);
    if F.Entries[I].Kind = 2 then
      AddStream(AR, LName + ' (' + IntToStr(F.Entries[I].Size) + ' bytes)');
    if LLowerName = 'workbook' then LWorkbook := I;
    if (LLowerName = 'equation native') or (Pos('equation', LLowerName) = 1) then
      AddFinding(AR, 2, 'Equation Editor object', LName + ': an old component that many exploits (CVE-2017-11882 and others) target', 'T1203');
    if (LLowerName = #1 + 'ole10native') or (LLowerName = 'ole10native') then
    begin
      AddFinding(AR, 2, 'Embedded file (Ole10Native)', LName + ' (' + IntToStr(F.Entries[I].Size) + ' bytes): a file packed into the document', 'T1204.002');
      LData := OleReadStream(F, F.Entries[I]);
      if Length(LData) > 4 then
      begin
        LText := BytesToText(LData, 0, Length(LData));
        AddDecoded(AR, 'embedded object ' + LName + ' (text of the first 4000 bytes)', Copy(LText, 1, 4000));
        // the file name and the paths are at the start of the structure; a PE file somewhere in it is noted
        if Pos('MZ', Copy(LText, 1, Length(LText))) > 0 then
          if Pos('This program cannot be run', LText) > 0 then
            AddFinding(AR, 2, 'A program (PE file) is embedded', LName, 'T1027.009');
      end;
    end;
    if LLowerName = 'encryptedpackage' then
      AddFinding(AR, 1, 'Encrypted document', 'the document is protected by a password; the content cannot be read without it', '');
    if (LLowerName = 'objectpool') or (LLowerName = 'package') then
      AddFinding(AR, 1, 'Embedded objects', LName, 'T1204.002');
    if (LLowerName = 'macros') and (F.Entries[I].Kind = 1) then
      AddFinding(AR, 1, 'Macro storage present', LName, 'T1059.005');
    if (LLowerName = '_vba_project_cur') or (LLowerName = 'vba') then
      AddFinding(AR, 1, 'Macro storage present', LName, 'T1059.005');
  end;
  OleVba(AR, F, AWhere);
  // old Excel macros (Excel 4.0 / XLM) live in sheets of the workbook stream
  if LWorkbook >= 0 then
  begin
    LData := OleReadStream(F, F.Entries[LWorkbook]);
    LText := LowerCase(BytesToText(LData, 0, Length(LData)));
    if (Pos('auto_open', LText) > 0) and ((Pos('exec(', LText) > 0) or (Pos('call(', LText) > 0) or (Pos('register(', LText) > 0) or (Pos('urldownloadtofile', LText) > 0)) then
      AddFinding(AR, 2, 'Excel 4.0 macro (XLM) with Auto_Open and a call', 'the workbook stream holds Auto_Open and EXEC/CALL/REGISTER', 'T1059');
    if Pos('auto_open', LText) > 0 then
      for I := 0 to 3 do
      begin
        case I of
          0: LStream := 'urldownloadtofilea';
          1: LStream := 'urldownloadtofilew';
          2: LStream := 'shell32';
          3: LStream := 'kernel32';
        end;
        if Pos(LStream, LText) > 0 then
        begin
          AddFinding(AR, 1, 'Workbook names an API with Auto_Open', LStream, 'T1106');
          Break;
        end;
      end;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// ZIP (OOXML and others)

type
  TZipEntry = record
    Name: string;
    Method: Integer;
    CompSize, Size: Cardinal;
    LocalOffset: Cardinal;
    Flags: Integer;
  end;
  TZipEntries = array of TZipEntry;

function ZipList(const AData: TBytes): TZipEntries;
var
  LEnd, I, LCount, LPos, LNameLen, LExtraLen, LCommentLen: Integer;
  LCentral: Cardinal;
begin
  SetLength(Result, 0);
  LEnd := -1;
  for I := Length(AData) - 22 downto Max(0, Length(AData) - 22 - 65535) do
    if (AData[I] = $50) and (AData[I + 1] = $4B) and (AData[I + 2] = 5) and (AData[I + 3] = 6) then
    begin
      LEnd := I;
      Break;
    end;
  if LEnd < 0 then Exit;
  LCount := Integer(U16(AData, LEnd + 10));
  LCentral := U32(AData, LEnd + 16);
  LPos := Integer(LCentral);
  if (LPos < 0) or (LPos >= Length(AData)) then Exit;
  while (LCount > 0) and (LPos + 46 <= Length(AData)) and (Length(Result) < 5000) do
  begin
    if U32(AData, LPos) <> $02014B50 then Break;
    LNameLen := Integer(U16(AData, LPos + 28));
    LExtraLen := Integer(U16(AData, LPos + 30));
    LCommentLen := Integer(U16(AData, LPos + 32));
    if LPos + 46 + LNameLen > Length(AData) then Break;
    SetLength(Result, Length(Result) + 1);
    with Result[High(Result)] do
    begin
      Flags := Integer(U16(AData, LPos + 8));
      Method := Integer(U16(AData, LPos + 10));
      CompSize := U32(AData, LPos + 20);
      Size := U32(AData, LPos + 24);
      LocalOffset := U32(AData, LPos + 42);
      Name := BytesToText(AData, LPos + 46, LNameLen);
    end;
    Inc(LPos, 46 + LNameLen + LExtraLen + LCommentLen);
    Dec(LCount);
  end;
end;

function ZipExtract(const AData: TBytes; const E: TZipEntry; AMax: Integer): TBytes;
var
  LPos, LDataStart: Integer;
  LComplete: Boolean;
  LRaw: TBytes;
begin
  Result := nil;
  if (E.Flags and 1) <> 0 then Exit;
  LPos := Integer(E.LocalOffset);
  if (LPos < 0) or (LPos + 30 > Length(AData)) or (U32(AData, LPos) <> $04034B50) then Exit;
  LDataStart := LPos + 30 + Integer(U16(AData, LPos + 26)) + Integer(U16(AData, LPos + 28));
  if (LDataStart < 0) or (LDataStart > Length(AData)) then Exit;
  if E.Method = 0 then
  begin
    if (Int64(LDataStart) + E.CompSize > Length(AData)) or (E.CompSize > Cardinal(AMax)) then Exit;
    SetLength(Result, E.CompSize);
    if E.CompSize > 0 then Move(AData[LDataStart], Result[0], E.CompSize);
  end
  else if E.Method = 8 then
  begin
    LRaw := AData;
    Result := InflateRaw(LRaw, LDataStart, AMax, LComplete);
  end;
end;

function FindAttrValues(const AXml, AAttr: string; AMax: Integer): TArray<string>;
var
  P, Q: Integer;
  LLower: string;
begin
  SetLength(Result, 0);
  LLower := LowerCase(AXml);
  P := 1;
  while Length(Result) < AMax do
  begin
    P := PosEx(LowerCase(AAttr) + '="', LLower, P);
    if P = 0 then Break;
    Inc(P, Length(AAttr) + 2);
    Q := PosEx('"', AXml, P);
    if Q = 0 then Break;
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := Copy(AXml, P, Q - P);
    P := Q;
  end;
end;

procedure AnalyzeZip(var AR: TDocReport; const ABytes: TBytes; ADepth: Integer);
var
  LEntries: TZipEntries;
  I, J: Integer;
  LName, LLowerName, LXml: string;
  LData: TBytes;
  LOoxml, LMacro, LJar: Boolean;
  LTargets: TArray<string>;
  LType, LCoreXml, LAppXml: string;
begin
  LEntries := ZipList(ABytes);
  LCoreXml := '';
  LAppXml := '';
  LOoxml := False;
  LMacro := False;
  LJar := False;
  for I := 0 to High(LEntries) do
  begin
    LName := LEntries[I].Name;
    LLowerName := LowerCase(LName);
    AddStream(AR, LName + ' (' + IntToStr(LEntries[I].Size) + ' bytes)');
    if LLowerName = '[content_types].xml' then LOoxml := True;
    if (ADepth = 0) and ((LLowerName = 'docprops/core.xml') or (LLowerName = 'docprops/app.xml')) and (LEntries[I].Size < 400000) then
    begin
      LData := ZipExtract(ABytes, LEntries[I], 400000);
      if LLowerName = 'docprops/core.xml' then LCoreXml := TEncoding.UTF8.GetString(LData) else LAppXml := TEncoding.UTF8.GetString(LData);
    end;
    if LLowerName = 'meta-inf/manifest.mf' then LJar := True;
    if (LEntries[I].Flags and 1) <> 0 then
      AddFinding(AR, 1, 'Encrypted entry', LName + ': the content cannot be read without the password', 'T1027.013');
    if EndsWithText(LLowerName, 'vbaproject.bin') then
    begin
      LMacro := True;
      AddFinding(AR, 1, 'VBA macros (vbaProject.bin)', LName, 'T1059.005');
      LData := ZipExtract(ABytes, LEntries[I], MaxBlob);
      if (Length(LData) > 0) and (ADepth < 2) then
        AnalyzeOleBytes(AR, LData, LName, ADepth + 1);
    end;
    if Pos('macrosheets/', LLowerName) > 0 then
    begin
      LMacro := True;
      AddFinding(AR, 2, 'Excel 4.0 macro sheet', LName, 'T1059');
    end;
    if (Pos('embeddings/', LLowerName) > 0) or (Pos('activex/', LLowerName) > 0) then
      AddFinding(AR, 1, 'Embedded object', LName, 'T1204.002');
    if EndsWithText(LLowerName, '.exe') or EndsWithText(LLowerName, '.dll') or EndsWithText(LLowerName, '.scr') or EndsWithText(LLowerName, '.js') or
       EndsWithText(LLowerName, '.vbs') or EndsWithText(LLowerName, '.lnk') or EndsWithText(LLowerName, '.bat') or EndsWithText(LLowerName, '.ps1') or
       EndsWithText(LLowerName, '.hta') or EndsWithText(LLowerName, '.jar') or EndsWithText(LLowerName, '.cmd') then
      if not LOoxml then
        AddFinding(AR, 1, 'The archive holds a program or script', LName, 'T1204.002');
    // the relationships: external targets (a template or an object that is fetched when the document is opened)
    if EndsWithText(LLowerName, '.rels') and (LEntries[I].Size < 4 * 1024 * 1024) then
    begin
      LData := ZipExtract(ABytes, LEntries[I], 4 * 1024 * 1024);
      if Length(LData) > 0 then
      begin
        LXml := BytesToText(LData, 0, Length(LData));
        if Pos('TargetMode="External"', LXml) > 0 then
        begin
          // each Relationship element
          LTargets := FindAttrValues(LXml, 'Target', 50);
          for J := 0 to High(LTargets) do
            if (Pos('://', LTargets[J]) > 0) or (Copy(LTargets[J], 1, 2) = '\\') then
            begin
              LType := '';
              if Pos('attachedTemplate', LXml) > 0 then LType := ' (the document has an attached template: template injection loads it from there)';
              AddFinding(AR, 2, 'External target in the relationships', LName + ': ' + LTargets[J] + LType, 'T1221');
              AddDecoded(AR, 'external target in ' + LName, LTargets[J]);
            end;
        end;
      end;
    end;
    if (LLowerName = 'word/document.xml') and (LEntries[I].Size < 16 * 1024 * 1024) then
    begin
      LData := ZipExtract(ABytes, LEntries[I], 16 * 1024 * 1024);
      LXml := LowerCase(BytesToText(LData, 0, Length(LData)));
      if (Pos('ddeauto', LXml) > 0) or (Pos('>dde ', LXml) > 0) then
        AddFinding(AR, 2, 'DDE field', 'the document starts a program through a DDE field (no macro needed)', 'T1559.002');
      if (Pos('includetext', LXml) > 0) or (Pos('includepicture', LXml) > 0) then
        AddFinding(AR, 1, 'Field that loads an external file', 'INCLUDETEXT or INCLUDEPICTURE', 'T1221');
    end;
    if (LLowerName = '[content_types].xml') then
    begin
      LData := ZipExtract(ABytes, LEntries[I], 1024 * 1024);
      LXml := LowerCase(BytesToText(LData, 0, Length(LData)));
      if (Pos('macroenabled', LXml) > 0) or (Pos('vbaproject', LXml) > 0) then
        LMacro := True;
    end;
  end;
  if Length(LEntries) = 0 then
    AddNote(AR, 'the ZIP directory could not be read (damaged, cut, or not a ZIP)');
  if (LCoreXml <> '') or (LAppXml <> '') then
    AddMetaLines(AR, OoxmlMetaLines(LCoreXml, LAppXml), '');
  if LOoxml and LMacro then
    AddFinding(AR, 1, 'Macro-enabled Office document', 'the content types or parts name macros', 'T1059.005');
  if LJar then
    AddNote(AR, 'a Java archive (META-INF/MANIFEST.MF present)');
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// RTF

procedure AnalyzeRtf(var AR: TDocReport; const ABytes: TBytes);
var
  LText, LLower, LHex: string;
  P, Q, LCount: Integer;
  LBlob: TBytes;
  LStart: Integer;
begin
  LText := BytesToText(ABytes, 0, Length(ABytes));
  LLower := LowerCase(LText);
  if Pos('\objdata', LLower) > 0 then
    AddFinding(AR, 1, 'Embedded object (\objdata)', 'an OLE object is stored in the document as hex text', 'T1204.002');
  if Pos('\objupdate', LLower) > 0 then
    AddFinding(AR, 1, 'Object that updates itself when the document is opened (\objupdate)', 'a trick that runs the object without a click', 'T1203');
  if Pos('\objautlink', LLower) > 0 then
    AddFinding(AR, 1, 'Linked object (\objautlink)', 'the object is fetched from a link', 'T1221');
  if Pos('\*\datastore', LLower) > 0 then
    AddFinding(AR, 1, 'Data store', 'a place that exploits use to hide data', '');
  if Pos('{\*\template', LLower) > 0 then
    AddFinding(AR, 1, 'Template reference', 'the template may be fetched from a URL', 'T1221');
  if Pos('equation.3', LLower) > 0 then
    AddFinding(AR, 2, 'Equation Editor object (Equation.3)', 'an old component that many exploits target (CVE-2017-11882 and others)', 'T1203');
  if CountOf(LLower, '{\*\') > 200 then
    AddFinding(AR, 1, 'Many ignorable groups', 'a damaged or obfuscated RTF; the hex data is searched anyway', 'T1027');
  // the hex data of the objects
  P := 1;
  LCount := 0;
  while (LCount < 20) do
  begin
    P := PosEx('\objdata', LLower, P);
    if P = 0 then Break;
    Inc(P, 8);
    LStart := P;
    Q := P;
    LHex := '';
    while (Q <= Length(LText)) and (LText[Q] <> '}') do
    begin
      if HexValue(LText[Q]) >= 0 then LHex := LHex + LText[Q];
      Inc(Q);
    end;
    P := Q;
    if Length(LHex) < 64 then Continue;
    Inc(LCount);
    LBlob := HexDecode(LHex);
    AddNote(AR, 'object data at ' + IntToStr(LStart) + ': ' + IntToStr(Length(LBlob)) + ' bytes');
    if U32(LBlob, 0) = $E011CFD0 then
      AnalyzeOleBytes(AR, LBlob, 'object at ' + IntToStr(LStart), 1)
    else
    begin
      // the OLE object header (version, format, class name) comes first; the real data is found by its own marks
      AddDecoded(AR, 'RTF object data at ' + IntToStr(LStart) + ' (printable parts)', Copy(BytesToText(LBlob, 0, Length(LBlob)), 1, 3000));
      if (Length(LBlob) > 0) and (Pos('This program cannot be run in DOS mode', BytesToText(LBlob, 0, Length(LBlob))) > 0) then
        AddFinding(AR, 2, 'A program (PE file) is in the object data', 'object at ' + IntToStr(LStart), 'T1027.009');
      if Pos('d0cf11e0', LowerCase(Copy(LHex, 1, 4000))) > 0 then
        AddNote(AR, 'an OLE compound file starts inside the object data');
    end;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// PDF

type
  TPdfFlag = record
    Needle: string;
    Title: string;
    Level: Integer;
    Technique: string;
  end;

const
  PdfFlags: array[0..13] of TPdfFlag = (
    (Needle: '/javascript'; Title: 'JavaScript'; Level: 2; Technique: 'T1059.007'),
    (Needle: '/js'; Title: 'JavaScript (/JS)'; Level: 2; Technique: 'T1059.007'),
    (Needle: '/openaction'; Title: 'Action when the document is opened'; Level: 1; Technique: 'T1204'),
    (Needle: '/aa'; Title: 'Additional actions (/AA)'; Level: 1; Technique: ''),
    (Needle: '/launch'; Title: 'Starts a program or file (/Launch)'; Level: 2; Technique: 'T1204.002'),
    (Needle: '/embeddedfile'; Title: 'Embedded file'; Level: 1; Technique: 'T1204.002'),
    (Needle: '/submitform'; Title: 'Submits a form to a server'; Level: 1; Technique: 'T1567'),
    (Needle: '/importdata'; Title: 'Imports data'; Level: 1; Technique: ''),
    (Needle: '/richmedia'; Title: 'Rich media (Flash)'; Level: 2; Technique: 'T1203'),
    (Needle: '/xfa'; Title: 'XFA form'; Level: 1; Technique: ''),
    (Needle: '/objstm'; Title: 'Object stream (objects hidden inside compressed data)'; Level: 0; Technique: ''),
    (Needle: '/encrypt'; Title: 'Encrypted'; Level: 0; Technique: ''),
    (Needle: '/gotor'; Title: 'Link to another document (/GoToR)'; Level: 1; Technique: ''),
    (Needle: '/uri'; Title: 'Link to a URL'; Level: 0; Technique: '')
  );

procedure AnalyzePdf(var AR: TDocReport; const ABytes: TBytes);
var
  LText, LLower, LStreamText, LDict, LUri: string;
  I, P, Q, LStart, LEnd, LStreams, LDecodedStreams, LCount: Integer;
  LData, LOut: TBytes;
  LComplete: Boolean;
begin
  LText := BytesToText(ABytes, 0, Length(ABytes));
  LLower := LowerCase(LText);
  AddMetaLines(AR, PdfMetaLines(LText), '');
  for I := Low(PdfFlags) to High(PdfFlags) do
  begin
    P := PosEx(PdfFlags[I].Needle, LLower, 1);
    LCount := 0;
    // a name must end: "/JS" is not "/JSON"; the next character is not a letter
    while P > 0 do
    begin
      Q := P + Length(PdfFlags[I].Needle);
      if (Q > Length(LLower)) or not CharInSet(LLower[Q], ['a'..'z']) then
        Inc(LCount);
      P := PosEx(PdfFlags[I].Needle, LLower, P + 1);
      if LCount > 1000 then Break;
    end;
    if LCount > 0 then
      AddFinding(AR, PdfFlags[I].Level, PdfFlags[I].Title, IntToStr(LCount) + ' time(s)', PdfFlags[I].Technique);
  end;
  AddNote(AR, IntToStr(CountOf(LLower, ' obj')) + ' objects, ' + IntToStr(CountOf(LLower, 'endstream')) + ' streams');
  // the URLs of the links
  P := 1;
  LCount := 0;
  while LCount < 100 do
  begin
    P := PosEx('/uri', LLower, P);
    if P = 0 then Break;
    Inc(P, 4);
    Q := P;
    while (Q <= Length(LText)) and CharInSet(LText[Q], [' ', #10, #13]) do Inc(Q);
    if (Q <= Length(LText)) and (LText[Q] = '(') then
    begin
      LEnd := PosEx(')', LText, Q);
      if (LEnd > 0) and (LEnd - Q < 2000) then
      begin
        LUri := Copy(LText, Q + 1, LEnd - Q - 1);
        AddDecoded(AR, 'link target', LUri);
        Inc(LCount);
      end;
    end;
  end;
  // the streams: deflate data is expanded and searched for script
  LStreams := 0;
  LDecodedStreams := 0;
  P := 1;
  while (LStreams < 400) do
  begin
    P := PosEx('stream', LLower, P);
    if P = 0 then Break;
    if (P > 3) and (Copy(LLower, P - 3, 3) = 'end') then begin Inc(P, 6); Continue; end;
    LStart := P + 6;
    if (LStart <= Length(LText)) and (LText[LStart] = #13) then Inc(LStart);
    if (LStart <= Length(LText)) and (LText[LStart] = #10) then Inc(LStart);
    LEnd := PosEx('endstream', LLower, LStart);
    if LEnd = 0 then Break;
    // the dictionary in front: the 600 characters before "stream"
    LDict := Copy(LLower, Max(1, P - 600), Min(600, P - 1));
    Inc(LStreams);
    if (Pos('flatedecode', LDict) > 0) and (LEnd - LStart > 8) and (LEnd - LStart < MaxBlob) then
    begin
      SetLength(LData, LEnd - LStart);
      Move(ABytes[LStart - 1], LData[0], LEnd - LStart);
      LOut := InflateZlib(LData, 0, 4 * 1024 * 1024, LComplete);
      if Length(LOut) > 0 then
      begin
        Inc(LDecodedStreams);
        LStreamText := BytesToText(LOut, 0, Length(LOut));
        // only streams that look like text are searched: pages, fonts and images are binary
        if PrintableRatio(LOut) > 0.9 then
        begin
          LDict := LowerCase(LStreamText);
          if (Pos('eval(', LDict) > 0) or (Pos('unescape(', LDict) > 0) or (Pos('app.', LDict) > 0) or (Pos('util.printf', LDict) > 0) or
             (Pos('collab.', LDict) > 0) or (Pos('exportdataobject', LDict) > 0) or (Pos('this.', LDict) > 0) and (Pos('function', LDict) > 0) then
          begin
            AddFinding(AR, 2, 'Script in a compressed stream', 'stream ' + IntToStr(LStreams) + ' holds JavaScript-like text', 'T1059.007');
            AddDecoded(AR, 'PDF stream ' + IntToStr(LStreams) + ' (script)', Copy(LStreamText, 1, 20000));
            DecodeText(AR, LStreamText, 'PDF stream ' + IntToStr(LStreams));
          end
          else if (Pos('http://', LDict) > 0) or (Pos('https://', LDict) > 0) then
            AddDecoded(AR, 'PDF stream ' + IntToStr(LStreams) + ' (holds a URL)', Copy(LStreamText, 1, 4000));
        end;
      end;
    end;
    P := LEnd + 9;
  end;
  if LDecodedStreams > 0 then
    AddNote(AR, IntToStr(LDecodedStreams) + ' of ' + IntToStr(LStreams) + ' streams were decompressed and searched');
  // the page count and the size: a document with a link and no content is a lure
  if (CountOf(LLower, '/type /page') + CountOf(LLower, '/type/page') <= 2) and (CountOf(LLower, '/uri') > 0) and (Length(ABytes) < 200000) then
    AddNote(AR, 'few pages and a link: such small documents are often only a lure for the link');
end;

// ---------------------------------------------------------------------------------------------------------------------------------
// LNK

function LnkString(const B: TBytes; var P: Integer; AUnicode: Boolean): string;
var
  LCount, I: Integer;
begin
  Result := '';
  if P + 2 > Length(B) then begin P := Length(B); Exit; end;
  LCount := Integer(U16(B, P));
  Inc(P, 2);
  if LCount > 32768 then begin P := Length(B); Exit; end;
  if AUnicode then
  begin
    for I := 0 to LCount - 1 do
      if P + 2 <= Length(B) then
      begin
        Result := Result + Char(U16(B, P));
        Inc(P, 2);
      end;
  end
  else
  begin
    for I := 0 to LCount - 1 do
      if P < Length(B) then
      begin
        Result := Result + Char(B[P]);
        Inc(P);
      end;
  end;
end;

procedure AnalyzeLnk(var AR: TDocReport; const ABytes: TBytes);
var
  LFlags: Cardinal;
  P, LIdSize, LInfoSize, LLocalOffset: Integer;
  LUnicode: Boolean;
  LName, LRelative, LWorking, LArgs, LIcon, LLocal, LLower: string;
  LTail: Integer;
begin
  if Length(ABytes) < 76 then Exit;
  AddMetaLines(AR, LnkMetaLines(ABytes), '');
  LFlags := U32(ABytes, $14);
  LUnicode := (LFlags and $80) <> 0;
  P := 76;
  if (LFlags and 1) <> 0 then
  begin
    LIdSize := Integer(U16(ABytes, P));
    Inc(P, 2 + LIdSize);
  end;
  LLocal := '';
  if (LFlags and 2) <> 0 then
  begin
    LInfoSize := Integer(U32(ABytes, P));
    if (LInfoSize >= 28) and (P + LInfoSize <= Length(ABytes)) then
    begin
      LLocalOffset := Integer(U32(ABytes, P + 16));
      if (LLocalOffset > 0) and (P + LLocalOffset < P + LInfoSize) then
      begin
        LLocal := '';
        while (P + LLocalOffset < Length(ABytes)) and (ABytes[P + LLocalOffset] <> 0) and (Length(LLocal) < 1024) do
        begin
          LLocal := LLocal + Char(ABytes[P + LLocalOffset]);
          Inc(LLocalOffset);
        end;
      end;
    end;
    if (LInfoSize <= 0) or (LInfoSize > Length(ABytes)) then P := Length(ABytes) else Inc(P, LInfoSize);
  end;
  LName := ''; LRelative := ''; LWorking := ''; LArgs := ''; LIcon := '';
  if (LFlags and 4) <> 0 then LName := LnkString(ABytes, P, LUnicode);
  if (LFlags and 8) <> 0 then LRelative := LnkString(ABytes, P, LUnicode);
  if (LFlags and 16) <> 0 then LWorking := LnkString(ABytes, P, LUnicode);
  if (LFlags and 32) <> 0 then LArgs := LnkString(ABytes, P, LUnicode);
  if (LFlags and 64) <> 0 then LIcon := LnkString(ABytes, P, LUnicode);
  AddNote(AR, 'target: ' + IfThen(LLocal <> '', LLocal, IfThen(LRelative <> '', LRelative, '(not named)')));
  if LRelative <> '' then AddNote(AR, 'relative path: ' + LRelative);
  if LWorking <> '' then AddNote(AR, 'working folder: ' + LWorking);
  if LName <> '' then AddNote(AR, 'description: ' + LName);
  if LIcon <> '' then AddNote(AR, 'icon: ' + LIcon);
  if LArgs <> '' then
  begin
    AddNote(AR, 'arguments: ' + Copy(LArgs, 1, 3000));
    AddDecoded(AR, 'shortcut arguments', LArgs);
    LLower := LowerCase(LArgs + ' ' + LLocal + ' ' + LRelative);
    ScanIndicators(AR, LLower, PsIndicators, 'the shortcut');
    ScanIndicators(AR, LLower, BatIndicators, 'the shortcut');
    if Length(LArgs) > 260 then
      AddFinding(AR, 1, 'Very long argument line', IntToStr(Length(LArgs)) + ' characters: shortcuts that carry a whole script in the arguments', 'T1204.002');
    DecodeText(AR, LArgs, 'the shortcut');
    if (Pos('javascript:', LowerCase(LArgs)) > 0) or (Pos('vbscript:', LowerCase(LArgs)) > 0) then
      AddFinding(AR, 2, 'Script in the arguments (javascript: or vbscript: URL)', 'the shortcut runs script text through a script host (often mshta)', 'T1218.005');
    ScanIndicators(AR, LowerCase(LArgs), JsIndicators, 'the shortcut');
    if AR.Decoded <> '' then
    begin
      ScanIndicators(AR, LowerCase(AR.Decoded), PsIndicators, 'decoded text');
      ScanIndicators(AR, LowerCase(AR.Decoded), JsIndicators, 'decoded text');
    end;
  end;
  LLower := LowerCase(LLocal + ' ' + LRelative);
  if (Pos('cmd.exe', LLower) > 0) or (Pos('powershell', LLower) > 0) or (Pos('mshta', LLower) > 0) or (Pos('wscript', LLower) > 0) or
     (Pos('cscript', LLower) > 0) or (Pos('rundll32', LLower) > 0) or (Pos('regsvr32', LLower) > 0) then
    AddFinding(AR, 2, 'The shortcut starts a script host or command line', IfThen(LLocal <> '', LLocal, LRelative), 'T1204.002');
  // data behind the structure: shortcuts that carry a payload are far bigger than the structure
  LTail := Length(ABytes) - P;
  if (LTail > 4096) or (Length(ABytes) > 16384) then
  begin
    AddFinding(AR, 1, 'The shortcut file is large', IntToStr(Length(ABytes)) + ' bytes: a shortcut is normally below 2 KB; the rest may be a payload', 'T1027.009');
    DecodeText(AR, BytesToText(ABytes, P, Min(Length(ABytes) - P, 2000000)), 'the data behind the shortcut');
    if Pos('This program cannot be run in DOS mode', BytesToText(ABytes, P, Min(Length(ABytes) - P, 4000000))) > 0 then
      AddFinding(AR, 2, 'A program (PE file) follows the shortcut data', '', 'T1027.009');
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------

function DetectDocument(const ABytes: TBytes; const AFileName: string): string;
var
  LHead, LLower: string;
  LEntries: TZipEntries;
  I: Integer;
  LV8: TV8CacheInfo;
begin
  Result := '';
  if Length(ABytes) < 4 then Exit;
  if (ABytes[0] = Ord('M')) and (ABytes[1] = Ord('Z')) then Exit;
  if DetectV8Cache(ABytes, LV8) then Exit('jsc');
  if U32(ABytes, 0) = $E011CFD0 then Exit('ole');
  if (ABytes[0] = $50) and (ABytes[1] = $4B) and (ABytes[2] = 3) and (ABytes[3] = 4) then
  begin
    LEntries := ZipList(ABytes);
    for I := 0 to High(LEntries) do
      if (LowerCase(LEntries[I].Name) = '[content_types].xml') or (Pos('word/', LowerCase(LEntries[I].Name)) = 1) or (Pos('xl/', LowerCase(LEntries[I].Name)) = 1) then
        Exit('ooxml');
    Exit('zip');
  end;
  LHead := BytesToText(ABytes, 0, 1024);
  if Pos('{\rtf', LHead) > 0 then Exit('rtf');
  if Pos('%PDF-', LHead) > 0 then Exit('pdf');
  if (U32(ABytes, 0) = $4C) and (U32(ABytes, 4) = $00021401) then Exit('lnk');
  if U32(ABytes, 0) = $464C457F then Exit('');
  // text: the first part must be mostly printable (or UTF-16 text with a byte order mark)
  if ((ABytes[0] = $FF) and (ABytes[1] = $FE)) or (PrintableRatio(ABytes) > 0.95) then
  begin
    LLower := LowerCase(FileText(ABytes));
    Result := ClassifyText(LLower, AFileName);
  end;
end;

// Compiled JavaScript (V8 code cache): the source is not in the file, the constants of the code are (names, texts, paths, commands). They are read as a script text, so that the
// tables of indicators (URLs, PowerShell, registry commands ...) apply to them.
procedure AnalyzeV8Code(var AR: TDocReport; const AFileName: string; const ABytes: TBytes);
var
  LInfo: TV8CacheInfo;
  LTexts: TArray<string>;
  LJoined: string;
  LAsBytes: TBytes;
  LModules, I, K: Integer;
  LSample, LLower: string;
begin
  if not DetectV8Cache(ABytes, LInfo) then
    Exit;
  AddStream(AR, V8CacheText(LInfo));
  AddFinding(AR, 1, 'Compiled JavaScript (V8 code cache)', 'The source text is not in the file; what can be read are the constants of the code (names, texts, paths, commands). The code itself is bytecode of V8 build ' +
    IntToHex(LInfo.BuildNumber, 4) + ' (version hash ' + IntToHex(LInfo.VersionHash, 8) + ') and needs a matching Node or Electron to be run or decompiled; it was not run here.', '');
  LTexts := V8CacheStrings(ABytes, LInfo, 6, 120000);
  LJoined := '';
  LModules := 0;
  LSample := '';
  for I := 0 to High(LTexts) do
  begin
    LJoined := LJoined + LTexts[I] + #10;
    if Pos('require_', LTexts[I]) = 1 then
    begin
      Inc(LModules);
      if LModules <= 8 then
      begin
        K := 9;
        while (K <= Length(LTexts[I])) and CharInSet(LTexts[I][K], ['a'..'z', 'A'..'Z', '0'..'9', '_']) do
          Inc(K);
        LSample := LSample + IfThen(LSample <> '', ', ', '') + Copy(LTexts[I], 9, K - 9);
      end;
    end;
  end;
  if LModules >= 5 then
    AddFinding(AR, 1, 'A bundled Node.js application', IntToStr(LModules) + ' bundled modules (names like require_x of a bundler such as esbuild), among them ' + LSample, '');
  AddNote(AR, IntToStr(Length(LTexts)) + ' texts of 6 or more characters were read from the code cache and scanned as a script');
  LLower := LowerCase(LJoined);
  // what a stealer written in Node.js carries in its constants (the texts are readable, whatever the bytecode does with them)
  if (Pos('discord', LLower) > 0) and ((Pos('token', LLower) > 0) or (Pos('injection', LLower) > 0)) then
    AddFinding(AR, 2, 'Discord token or credential theft', 'texts about Discord together with tokens or an injection (for example paths like /discord/injection/tokens/capture)', 'T1528');
  if (Pos('encrypted_value', LLower) > 0) or (Pos('login data', LLower) > 0) then
    AddFinding(AR, 2, 'Reads the credential or cookie store of a browser', 'a query on the cookie table (encrypted_value) or the name of the login database', 'T1555.003');
  if Pos('disallowrun', LLower) > 0 then
    AddFinding(AR, 2, 'Blocks programs by policy (DisallowRun)', 'registry commands that put browsers or tools on the list of programs that may not start', 'T1685');
  if (Pos('wallet', LLower) > 0) and ((Pos('copy', LLower) > 0) or (Pos('paths', LLower) > 0)) then
    AddFinding(AR, 1, 'Looks for crypto wallets', 'texts about wallet paths or copying wallets', 'T1005');
  if (Pos('child_process', LLower) > 0) or (Pos('executejavascript', LLower) > 0) then
    AddFinding(AR, 1, 'Starts programs or runs script in an application window', 'child_process or executeJavaScript in the constants', 'T1059.007');
  SetLength(LAsBytes, Length(LJoined));
  for K := 1 to Length(LJoined) do
    LAsBytes[K - 1] := Byte(LJoined[K]);
  AnalyzeScript(AR, AFileName, LAsBytes, 'js');
end;

function AnalyzeDocument(const AFileName: string; const ABytes: TBytes): TDocReport;
var
  LTag: string;
begin
  Result := Default(TDocReport);
  LTag := DetectDocument(ABytes, AFileName);
  Result.Tag := LTag;
  if LTag = '' then Exit;
  Result.Kind := TagKind(LTag);
  try
    if LTag = 'ole' then AnalyzeOleBytes(Result, ABytes, 'the document', 0)
    else if (LTag = 'ooxml') or (LTag = 'zip') then AnalyzeZip(Result, ABytes, 0)
    else if LTag = 'rtf' then AnalyzeRtf(Result, ABytes)
    else if LTag = 'pdf' then AnalyzePdf(Result, ABytes)
    else if LTag = 'lnk' then AnalyzeLnk(Result, ABytes)
    else if LTag = 'jsc' then AnalyzeV8Code(Result, AFileName, ABytes)
    else if LTag <> 'text' then AnalyzeScript(Result, AFileName, ABytes, LTag)
    else
    begin
      // plain text: only the decoding and the generic tables, so that a note with a URL or a base64 blob is not lost
      AnalyzeScript(Result, AFileName, ABytes, 'ps');
      if Length(Result.Findings) = 0 then
        AddNote(Result, 'plain text; no script indicators');
    end;
  except
    on E: Exception do
      AddNote(Result, 'the analysis stopped early: ' + E.ClassName + ': ' + E.Message);
  end;
end;

function DocumentReportMd(const AFileName: string; const AReport: TDocReport): string;
var
  I: Integer;
  LLevel: string;
begin
  Result := '# ' + AReport.Kind + ': ' + AFileName + sLineBreak + sLineBreak +
    'Static reading of the file; nothing was opened or run. A finding is a hint, not a verdict.' + sLineBreak + sLineBreak;
  if Length(AReport.Findings) = 0 then
    Result := Result + 'No finding.' + sLineBreak + sLineBreak
  else
  begin
    Result := Result + '## Findings' + sLineBreak + sLineBreak + '| Level | Finding | Detail | ATT&CK |' + sLineBreak + '| --- | --- | --- | --- |' + sLineBreak;
    for I := 0 to High(AReport.Findings) do
    begin
      case AReport.Findings[I].Level of
        0: LLevel := 'information';
        1: LLevel := 'notable';
      else
        LLevel := '**suspicious**';
      end;
      Result := Result + '| ' + LLevel + ' | ' + StringReplace(AReport.Findings[I].Title, '|', '/', [rfReplaceAll]) + ' | ' +
        StringReplace(StringReplace(AReport.Findings[I].Detail, '|', '/', [rfReplaceAll]), #10, ' ', [rfReplaceAll]) + ' | ' + AReport.Findings[I].Technique + ' |' + sLineBreak;
    end;
    Result := Result + sLineBreak;
  end;
  if Length(AReport.Metadata) > 0 then
  begin
    Result := Result + '## Metadata (what the file says about its maker; the text can be forged)' + sLineBreak + sLineBreak;
    for I := 0 to High(AReport.Metadata) do
      Result := Result + '- ' + StringReplace(AReport.Metadata[I], #10, ' ', [rfReplaceAll]) + sLineBreak;
    Result := Result + sLineBreak;
  end;
  if Length(AReport.Notes) > 0 then
  begin
    Result := Result + '## Notes' + sLineBreak + sLineBreak;
    for I := 0 to High(AReport.Notes) do
      Result := Result + '- ' + StringReplace(AReport.Notes[I], #10, ' ', [rfReplaceAll]) + sLineBreak;
    Result := Result + sLineBreak;
  end;
  if Length(AReport.Streams) > 0 then
  begin
    Result := Result + '## Parts of the file' + sLineBreak + sLineBreak;
    for I := 0 to High(AReport.Streams) do
      Result := Result + '- ' + AReport.Streams[I] + sLineBreak;
    Result := Result + sLineBreak;
  end;
  if AReport.Decoded <> '' then
    Result := Result + '## Decoded text (first 6000 characters)' + sLineBreak + sLineBreak + '```' + sLineBreak + Copy(AReport.Decoded, 1, 6000) + sLineBreak + '```' + sLineBreak +
      sLineBreak + 'The full text is in the file `<name>.document.decoded.txt`.' + sLineBreak;
end;

end.
