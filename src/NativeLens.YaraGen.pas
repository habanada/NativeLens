// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.YaraGen;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// A YARA rule suggestion for any file (not only Delphi programs, for which NativeLens.Delphi.Yara reads the names that the compiler leaves): the strings of the
// file are rated by how rare and how telling they look, strings that clean programs carry are dropped, and the best few go into a rule of the form
// "N of them". The result is a SUGGESTION for a person to check, not a finished detection: the rule is built from one sample and matches that sample
// by construction; whether it also matches the family and not clean programs is only known when it is tested against both.
// The list of clean programs is optional: call YaraGenCleanAdd for every clean file (a folder of programs that are known to be clean); each string that
// occurs in one of them is never used. Without the list only the built-in rules about common library and runtime texts apply, and the suggestion says so.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TYaraGenString = record
    Text: string;
    Wide: Boolean;
    Offset: Int64;
    Score: Integer;
    Why: string;
  end;
  TYaraGenStrings = array of TYaraGenString;

  TYaraGenResult = record
    Available: Boolean;
    Strings: TYaraGenStrings;
    Required: Integer;
    RuleName: string;
    RuleText: string;
    Reason: string;        // why there is no suggestion, or a remark (no clean list)
    CleanFiles: Integer;   // how many clean files were used to drop strings
  end;

procedure YaraGenCleanClear;
// the strings of one clean file go into the set that is never used in a rule
procedure YaraGenCleanAdd(const ABytes: TBytes);
function YaraGenCleanFiles: Integer;

function SuggestGenericYaraRule(const ABytes: TBytes; const AFileName, ASha256: string): TYaraGenResult;

implementation

uses
  {$IFDEF FPC}StrUtils, Math, Classes{$ELSE}System.StrUtils, System.Math, System.Classes{$ENDIF};

const
  MinAscii = 8;
  MinWide = 6;
  MaxCandidates = 30000;
  MaxClean = 24000000;
  MaxStrings = 8;
  MinScore = 16;
  MaxRuleText = 120;

var
  GClean: array of Int64;
  GCleanCount: Integer;
  GCleanSorted: Boolean;
  GCleanFiles: Integer;

function Fnv(const AText: string; AWide: Boolean): Int64;
var
  I: Integer;
  H: UInt64;
begin
  H := UInt64($CBF29CE484222325);
  for I := 1 to Length(AText) do
  begin
    H := H xor UInt64(Ord(AText[I]) and $FF);
    H := H * UInt64($100000001B3);
  end;
  Result := Int64(H and $7FFFFFFFFFFFFFFF);
end;

procedure SortInt64(L, R: Integer);
var
  I, J: Integer;
  P, T: Int64;
begin
  I := L;
  J := R;
  P := GClean[(L + R) div 2];
  repeat
    while GClean[I] < P do Inc(I);
    while GClean[J] > P do Dec(J);
    if I <= J then
    begin
      T := GClean[I];
      GClean[I] := GClean[J];
      GClean[J] := T;
      Inc(I);
      Dec(J);
    end;
  until I > J;
  if L < J then SortInt64(L, J);
  if I < R then SortInt64(I, R);
end;

procedure YaraGenCleanClear;
begin
  SetLength(GClean, 0);
  GCleanCount := 0;
  GCleanSorted := True;
  GCleanFiles := 0;
end;

function YaraGenCleanFiles: Integer;
begin
  Result := GCleanFiles;
end;

procedure CleanPut(AHash: Int64);
begin
  if GCleanCount >= MaxClean then Exit;
  if GCleanCount >= Length(GClean) then
    SetLength(GClean, Length(GClean) * 2 + 65536);
  GClean[GCleanCount] := AHash;
  Inc(GCleanCount);
  GCleanSorted := False;
end;

function InClean(AHash: Int64): Boolean;
var
  L, H, M: Integer;
begin
  if GCleanCount = 0 then Exit(False);
  if not GCleanSorted then
  begin
    SetLength(GClean, GCleanCount);
    SortInt64(0, GCleanCount - 1);
    GCleanSorted := True;
  end;
  L := 0;
  H := GCleanCount - 1;
  while L <= H do
  begin
    M := (L + H) div 2;
    if GClean[M] < AHash then L := M + 1
    else if GClean[M] > AHash then H := M - 1
    else Exit(True);
  end;
  Result := False;
end;

type
  // what takes the strings of a file (no anonymous methods: the unit is also built with Free Pascal for the tests)
  TStringSink = class
    procedure Take(const AText: string; AWide: Boolean; AOffset: Int64); virtual; abstract;
  end;

// the printable runs of the bytes: ASCII of at least MinAscii and UTF-16 of at least MinWide characters
procedure EachString(const ABytes: TBytes; ASink: TStringSink);
var
  N, I, LStart: Integer;
  S: string;
  LAnsi: AnsiString;
begin
  N := Length(ABytes);
  I := 0;
  while I < N do
  begin
    if (ABytes[I] >= 32) and (ABytes[I] < 127) then
    begin
      LStart := I;
      while (I < N) and (ABytes[I] >= 32) and (ABytes[I] < 127) do Inc(I);
      if I - LStart >= MinAscii then
      begin
        SetLength(LAnsi, I - LStart);
        Move(ABytes[LStart], LAnsi[1], I - LStart);
        S := string(LAnsi);
        ASink.Take(S, False, LStart);
      end;
    end
    else
      Inc(I);
  end;
  I := 0;
  while I + 1 < N do
  begin
    if (ABytes[I] >= 32) and (ABytes[I] < 127) and (ABytes[I + 1] = 0) then
    begin
      LStart := I;
      S := '';
      while (I + 1 < N) and (ABytes[I] >= 32) and (ABytes[I] < 127) and (ABytes[I + 1] = 0) do
      begin
        S := S + Char(ABytes[I]);
        Inc(I, 2);
      end;
      if Length(S) >= MinWide then
        ASink.Take(S, True, LStart);
    end
    else
      Inc(I);
  end;
end;

type
  TCleanSink = class(TStringSink)
    procedure Take(const AText: string; AWide: Boolean; AOffset: Int64); override;
  end;

procedure TCleanSink.Take(const AText: string; AWide: Boolean; AOffset: Int64);
begin
  CleanPut(Fnv(AText, AWide));
  // the part that a rule would use (the first MaxRuleText characters) of a longer text is known as well
  if Length(AText) > MaxRuleText then
    CleanPut(Fnv(Copy(AText, 1, MaxRuleText), AWide));
end;

procedure YaraGenCleanAdd(const ABytes: TBytes);
var
  LSink: TCleanSink;
begin
  Inc(GCleanFiles);
  LSink := TCleanSink.Create;
  try
    EachString(ABytes, LSink);
  finally
    LSink.Free;
  end;
end;

// ---------------------------------------------------------------------------------------------------------------------------------

const
  // texts of compilers, runtimes, certificates and manifests: a rule on them matches half of the world
  Boring: array[0..44] of string = (
    'microsoft', 'borland', 'embarcadero', 'visual c++', 'this program', 'runtime error', 'getprocaddress', 'kernel32', 'copyright', 'mscoree',
    'delphi', '<?xml', '<assembly', 'requestedexecutionlevel', 'schemas', 'w3.org', 'ocsp', 'crl.', 'verisign', 'digicert', 'sectigo', 'comodo', 'globalsign',
    'windows', 'system32', 'program files', 'software\', 'currentversion', 'usertrust', 'thawte', 'symantec', 'entrust', 'godaddy', 'adobe',
    'mozilla/', 'unicode', 'abcdefghijklmnop', '0123456789', 'assembly', 'msvcr', 'vcruntime', 'api-ms-win', 'rtl', '.rdata', '.reloc');

  // texts that tell something about the program (not about the compiler)
  Telling: array[0..21] of string = (
    'http://', 'https://', 'ftp://', '.onion', 'cmd.exe', 'powershell', 'rundll32', 'regsvr32', 'schtasks', 'wscript', 'cscript', 'mshta', 'bitsadmin',
    'certutil', 'vssadmin', 'wmic', 'currentversion\run', 'mutex', 'user-agent', '.pdb', 'password', 'bitcoin');

function LowerStr(const S: string): string;
begin
  Result := LowerCase(S);
end;

function DistinctChars(const S: string): Integer;
var
  I: Integer;
  LSeen: array[0..255] of Boolean;
begin
  FillChar(LSeen, SizeOf(LSeen), 0);
  Result := 0;
  for I := 1 to Length(S) do
    if (Ord(S[I]) < 256) and not LSeen[Ord(S[I])] then
    begin
      LSeen[Ord(S[I])] := True;
      Inc(Result);
    end;
end;

function IsApiOrDllName(const S: string): Boolean;
var
  LLower: string;
  I: Integer;
  LAllWord: Boolean;
begin
  LLower := LowerStr(S);
  if (Pos(' ', S) = 0) and ((EndsText('.dll', LLower)) or (EndsText('.exe', LLower)) or (EndsText('.sys', LLower)) or (EndsText('.ocx', LLower))) and (Length(S) < 40) then Exit(True);
  LAllWord := True;
  for I := 1 to Length(S) do
    if not (CharInSet(S[I], ['A'..'Z', 'a'..'z', '0'..'9', '_'])) then LAllWord := False;
  if not LAllWord then Exit(False);
  Result := (Copy(S, 1, 3) = 'Get') or (Copy(S, 1, 3) = 'Set') or (Copy(S, 1, 6) = 'Create') or (Copy(S, 1, 3) = 'Reg') or (Copy(S, 1, 2) = 'Nt') or
    (Copy(S, 1, 2) = 'Zw') or (Copy(S, 1, 3) = 'Rtl') or (Copy(S, 1, 7) = 'Virtual') or (Copy(S, 1, 4) = 'Load') or (Copy(S, 1, 4) = 'Open') or
    (Copy(S, 1, 5) = 'Write') or (Copy(S, 1, 4) = 'Read') or (Copy(S, 1, 4) = 'Find') or (Copy(S, 1, 3) = 'Is') or (Copy(S, 1, 6) = 'Internet') or
    (Copy(S, 1, 4) = 'Wsa') or (Copy(S, 1, 3) = 'Crypt') or (Copy(S, 1, 5) = 'Query');
end;

// the rating of one string: 0 or less means unusable; a reason is returned for the report
function Rate(const S: string; AWide: Boolean; out AWhy: string): Integer;
var
  LLower: string;
  I, LLetters, LDigits, LUpper, LSpace: Integer;
  LTelling: Boolean;
begin
  Result := 0;
  AWhy := '';
  if DistinctChars(S) < 5 then Exit;
  LLower := LowerStr(S);
  for I := Low(Boring) to High(Boring) do
    if Pos(Boring[I], LLower) > 0 then Exit;
  if IsApiOrDllName(S) then Exit;
  if (Pos('%s', S) > 0) or (Pos('%d', S) > 0) then Exit;
  LLetters := 0; LDigits := 0; LUpper := 0; LSpace := 0;
  for I := 1 to Length(S) do
  begin
    if CharInSet(S[I], ['a'..'z', 'A'..'Z']) then Inc(LLetters);
    if CharInSet(S[I], ['0'..'9']) then Inc(LDigits);
    if CharInSet(S[I], ['A'..'Z']) then Inc(LUpper);
    if S[I] = ' ' then Inc(LSpace);
  end;
  // a long text with many spaces is prose (a message, a licence): it is rare, but it is not about the program and changes between builds
  if (LSpace * 5 > Length(S)) and (Length(S) > 24) and (Pos('://', S) = 0) then Exit;
  Result := Min(Length(S), 36);
  LTelling := False;
  for I := Low(Telling) to High(Telling) do
    if Pos(Telling[I], LLower) > 0 then
    begin
      LTelling := True;
      AWhy := 'names ' + Telling[I];
      Inc(Result, 14);
      Break;
    end;
  if Pos('://', S) > 0 then begin Inc(Result, 10); AWhy := 'address'; end;
  if (Pos('\', S) > 0) and (Pos(':\', S) > 0) and (Pos('windows\system32', LLower) = 0) then begin Inc(Result, 6); if AWhy = '' then AWhy := 'path'; end;
  if (LDigits > 0) and (LLetters > 0) and (LUpper > 0) and (Length(S) >= 12) and (LSpace = 0) then
  begin
    Inc(Result, 8);
    if AWhy = '' then AWhy := 'identifier';
  end;
  // lower case words only, no digit: a word of the language or of a library
  if (LDigits = 0) and (LUpper = 0) and (LSpace = 0) and (Pos('.', S) = 0) and (Pos('\', S) = 0) and (Pos('/', S) = 0) and not LTelling then
    Dec(Result, 10);
  if AWide then Dec(Result, 2);
  if AWhy = '' then AWhy := 'rare text';
end;

function YaraEscape(const S: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(S) do
    case S[I] of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\';
      #9: Result := Result + '\t';
    else
      if (S[I] < ' ') or (S[I] > '~') then Result := Result + '\x' + IntToHex(Ord(S[I]) and $FF, 2)
      else Result := Result + S[I];
    end;
end;

function SafeName(const AText: string): string;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(AText) do
    if CharInSet(AText[I], ['a'..'z', 'A'..'Z', '0'..'9']) then Result := Result + AText[I]
    else if (Result <> '') and (Result[Length(Result)] <> '_') then Result := Result + '_';
  if Length(Result) > 30 then SetLength(Result, 30);
  while (Result <> '') and (Result[Length(Result)] = '_') do SetLength(Result, Length(Result) - 1);
  if Result = '' then Result := 'sample';
end;

type
  TCandSink = class(TStringSink)
    Cands: TYaraGenStrings;
    Count: Integer;
    Seen: TStringList;
    constructor Create;
    destructor Destroy; override;
    procedure Take(const AText: string; AWide: Boolean; AOffset: Int64); override;
  end;

constructor TCandSink.Create;
begin
  inherited Create;
  Seen := TStringList.Create;
  Seen.Sorted := True;
  Seen.Duplicates := dupIgnore;
  Seen.CaseSensitive := True;
end;

destructor TCandSink.Destroy;
begin
  Seen.Free;
  inherited;
end;

procedure TCandSink.Take(const AText: string; AWide: Boolean; AOffset: Int64);
var
  LScore, LIndex: Integer;
  LText, LWhy: string;
begin
  if Count >= MaxCandidates then Exit;
  LText := AText;
  if Length(LText) > MaxRuleText then SetLength(LText, MaxRuleText);
  if Seen.Find(LText, LIndex) then Exit;
  Seen.Add(LText);
  if InClean(Fnv(AText, AWide)) or InClean(Fnv(LText, AWide)) then Exit;
  LScore := Rate(LText, AWide, LWhy);
  if LScore < MinScore then Exit;
  if Count >= Length(Cands) then SetLength(Cands, Length(Cands) * 2 + 256);
  Cands[Count].Text := LText;
  Cands[Count].Wide := AWide;
  Cands[Count].Offset := AOffset;
  Cands[Count].Score := LScore;
  Cands[Count].Why := LWhy;
  Inc(Count);
end;

function SuggestGenericYaraRule(const ABytes: TBytes; const AFileName, ASha256: string): TYaraGenResult;
var
  LCands: TYaraGenStrings;
  LSink: TCandSink;
  I, J, LPick: Integer;
  LTemp: TYaraGenString;
  LHeader, LCond: string;
  LSub: Boolean;
begin
  Result := Default(TYaraGenResult);
  Result.CleanFiles := GCleanFiles;
  Result.RuleName := 'NL_' + SafeName(ChangeFileExt(ExtractFileName(AFileName), '')) + '_' + Copy(LowerCase(ASha256), 1, 8);
  LSink := TCandSink.Create;
  try
    EachString(ABytes, LSink);
    LCands := Copy(LSink.Cands, 0, LSink.Count);
  finally
    LSink.Free;
  end;
  // best first
  for I := 1 to High(LCands) do
  begin
    LTemp := LCands[I];
    J := I - 1;
    while (J >= 0) and (LCands[J].Score < LTemp.Score) do
    begin
      LCands[J + 1] := LCands[J];
      Dec(J);
    end;
    LCands[J + 1] := LTemp;
  end;
  // the picks: not a part of one already picked, and not the one that holds a pick; spread over the file by taking at most 3 from one 64 KB block
  SetLength(Result.Strings, 0);
  LPick := 0;
  for I := 0 to High(LCands) do
  begin
    if LPick >= MaxStrings then Break;
    LSub := False;
    for J := 0 to High(Result.Strings) do
      if (Pos(LowerCase(Result.Strings[J].Text), LowerCase(LCands[I].Text)) > 0) or (Pos(LowerCase(LCands[I].Text), LowerCase(Result.Strings[J].Text)) > 0) then
        LSub := True;
    if LSub then Continue;
    SetLength(Result.Strings, Length(Result.Strings) + 1);
    Result.Strings[High(Result.Strings)] := LCands[I];
    Inc(LPick);
  end;
  if Length(Result.Strings) < 3 then
  begin
    Result.Reason := 'fewer than three distinctive strings left' + IfThen(GCleanFiles = 0, ' (no list of clean programs was used; with one, fewer strings would remain, not more)', '');
    Exit;
  end;
  Result.Available := True;
  Result.Required := Max(2, (Length(Result.Strings) * 6 + 9) div 10);
  if GCleanFiles = 0 then
    Result.Reason := 'no list of clean programs was used: strings that clean programs also carry may be in the rule';
  LHeader := 'rule ' + Result.RuleName + sLineBreak + '{' + sLineBreak + '    meta:' + sLineBreak +
    '        description = "NativeLens suggestion from rare strings of one sample; test it against the family and against clean files before use"' + sLineBreak +
    '        sample_sha256 = "' + LowerCase(ASha256) + '"' + sLineBreak +
    '        clean_files_used = "' + IntToStr(GCleanFiles) + '"' + sLineBreak + '    strings:' + sLineBreak;
  for I := 0 to High(Result.Strings) do
    LHeader := LHeader + '        $s' + IntToStr(I + 1) + ' = "' + YaraEscape(Result.Strings[I].Text) + '"' + IfThen(Result.Strings[I].Wide, ' wide', ' ascii') +
      '    // ' + Result.Strings[I].Why + ', at 0x' + IntToHex(Result.Strings[I].Offset, 1) + sLineBreak;
  LCond := '        ';
  if (Length(ABytes) > 1) and (ABytes[0] = Ord('M')) and (ABytes[1] = Ord('Z')) then LCond := LCond + 'uint16(0) == 0x5A4D and ';
  LCond := LCond + 'filesize < ' + IntToStr(((Int64(Length(ABytes)) * 4) div 1048576 + 1)) + 'MB and ' + IntToStr(Result.Required) + ' of them';
  Result.RuleText := LHeader + '    condition:' + sLineBreak + LCond + sLineBreak + '}' + sLineBreak;
end;

end.
