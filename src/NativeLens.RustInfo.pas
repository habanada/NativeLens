// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.RustInfo;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What a Rust program says about how it was built, from text that every program that can panic carries (nothing is run):
//  - the crates (libraries) that it uses and their versions, from the paths of the cargo registry in its panic messages: `...\registry\src\index.crates.io-<hash>\memchr-2.5.0\src\x.rs`
//  - the version of the compiler, from the commit hash in `/rustc/<40 hex digits>/library/...` and the table data\rustc-commits.tsv (made by tools\rustc_commits_from_rift.py from the
//    data of RIFT, MIT, Microsoft; it has to be renewed now and then, see _dev\RUST-RIFT.md). A commit that is not in the table has no version: the hash is all there is.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

// The crates with version, sorted, without doubles ('memchr-2.5.0'); empty if there are none
function RustCratesOf(const ABytes: TBytes): TArray<string>;

// The 40 hex digits of the compiler commit ('' if there is none)
function RustcCommitOf(const ABytes: TBytes): string;

// Version, date of the release and channel (stable, beta, nightly) of a commit. ATable: the file data\rustc-commits.tsv ('' = look for it next to the program and in the folders
// above it). False if the file or the commit is not found.
function RustcVersionOfCommit(const ACommit: string; out AVersion, ADate, AChannel: string; const ATable: string = ''): Boolean;

implementation

uses
  NativeLens.AppPath;

function IsSep(AByte: Byte): Boolean;
begin
  Result := (AByte = Ord('/')) or (AByte = Ord('\'));
end;

function MatchAt(const B: TBytes; AAt: NativeInt; const AText: AnsiString): Boolean;
var
  I: Integer;
begin
  Result := False;
  if (AAt < 0) or (AAt + Length(AText) > Length(B)) then
    Exit;
  for I := 1 to Length(AText) do
    if B[AAt + I - 1] <> Ord(AText[I]) then
      Exit;
  Result := True;
end;

// the segment of a path that starts at AAt (up to a separator, a quote or a control character), at most 120 characters
function SegmentAt(const B: TBytes; AAt: NativeInt; out AEnd: NativeInt): string;
var
  I: NativeInt;
  LText: AnsiString;
begin
  I := AAt;
  while (I < Length(B)) and (I - AAt < 120) and (B[I] > 32) and (B[I] < 127) and not IsSep(B[I]) do
    Inc(I);
  SetLength(LText, I - AAt);
  if I > AAt then
    Move(B[AAt], LText[1], I - AAt);
  AEnd := I;
  Result := string(LText);
end;

// `name-1.2.3` or `name-1.2.3-beta.1`: a name, a dash and a version that starts with a digit
function IsCrateSegment(const ASegment: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := Length(ASegment) - 1 downto 2 do
    if (ASegment[I] = '-') and CharInSet(ASegment[I + 1], ['0'..'9']) then
    begin
      Result := (Pos('.', Copy(ASegment, I + 1, MaxInt)) > 0) and (Length(ASegment) <= 100);
      Exit;
    end;
end;

function RustCratesOf(const ABytes: TBytes): TArray<string>;
var
  LList: TStringList;
  I, LEnd: NativeInt;
  LSegment: string;
  K: Integer;
begin
  SetLength(Result, 0);
  LList := TStringList.Create;
  try
    LList.Sorted := True;
    LList.Duplicates := dupIgnore;
    I := 0;
    while I < Length(ABytes) - 20 do
    begin
      // registry/src/<index>/<crate>-<version>/
      if (ABytes[I] = Ord('r')) and MatchAt(ABytes, I, 'registry') and (I + 8 < Length(ABytes)) and IsSep(ABytes[I + 8]) then
      begin
        if MatchAt(ABytes, I + 9, 'src') and IsSep(ABytes[I + 12]) then
        begin
          // the index folder (index.crates.io-6f17d22bba15001f, github.com-1ecc6299db9ec823)
          SegmentAt(ABytes, I + 13, LEnd);
          if (LEnd < Length(ABytes)) and IsSep(ABytes[LEnd]) then
          begin
            LSegment := SegmentAt(ABytes, LEnd + 1, LEnd);
            if IsCrateSegment(LSegment) and (LEnd < Length(ABytes)) and IsSep(ABytes[LEnd]) then
              LList.Add(LSegment);
          end;
        end;
        Inc(I, 8);
      end
      else
        Inc(I);
    end;
    SetLength(Result, LList.Count);
    for K := 0 to LList.Count - 1 do
      Result[K] := LList[K];
  finally
    LList.Free;
  end;
end;

function RustcCommitOf(const ABytes: TBytes): string;
var
  I, J: NativeInt;
  LCommit: string;
  LOk: Boolean;
begin
  Result := '';
  I := 0;
  while I < Length(ABytes) - 48 do
  begin
    if (ABytes[I] = Ord('/')) and MatchAt(ABytes, I, '/rustc/') then
    begin
      LOk := True;
      LCommit := '';
      for J := 0 to 39 do
        if CharInSet(Chr(ABytes[I + 7 + J]), ['0'..'9', 'a'..'f']) then
          LCommit := LCommit + Chr(ABytes[I + 7 + J])
        else
        begin
          LOk := False;
          Break;
        end;
      if LOk then
        Exit(LCommit);
    end;
    Inc(I);
  end;
end;

function FindTable: string;
var
  LDir: string;
  I: Integer;
begin
  Result := '';
  LDir := ModuleDir;
  // next to the program, or in the data folder of the checkout (bin\Win64\Release is three folders below it)
  for I := 0 to 4 do
  begin
    if FileExists(LDir + 'data' + PathDelim + 'rustc-commits.tsv') then
      Exit(LDir + 'data' + PathDelim + 'rustc-commits.tsv');
    if FileExists(LDir + 'rustc-commits.tsv') then
      Exit(LDir + 'rustc-commits.tsv');
    LDir := ExtractFilePath(ExcludeTrailingPathDelimiter(LDir));
    if LDir = '' then
      Break;
  end;
end;

function RustcVersionOfCommit(const ACommit: string; out AVersion, ADate, AChannel: string; const ATable: string): Boolean;
var
  LFile, LShort, LLine: string;
  LLines: TStringList;
  LParts: TStringList;
  I: Integer;
begin
  Result := False;
  AVersion := '';
  ADate := '';
  AChannel := '';
  if Length(ACommit) < 9 then
    Exit;
  LShort := LowerCase(Copy(ACommit, 1, 9));
  LFile := ATable;
  if LFile = '' then
    LFile := FindTable;
  if (LFile = '') or not FileExists(LFile) then
    Exit;
  LLines := TStringList.Create;
  LParts := TStringList.Create;
  try
    try
      LLines.LoadFromFile(LFile, TEncoding.UTF8);
    except
      on Exception do
        Exit;
    end;
    for I := 0 to LLines.Count - 1 do
    begin
      LLine := LLines[I];
      if (LLine = '') or (LLine[1] = '#') or (Copy(LLine, 1, 9) <> LShort) then
        Continue;
      LParts.Text := StringReplace(LLine, #9, #10, [rfReplaceAll]);
      if LParts.Count < 5 then
        Continue;
      // the full hash, where the table has it, has to agree too
      if (LParts[1] <> '') and (Length(ACommit) = 40) and (LowerCase(ACommit) <> LParts[1]) then
        Continue;
      AVersion := LParts[2];
      ADate := LParts[3];
      AChannel := LParts[4];
      Exit(True);
    end;
  finally
    LParts.Free;
    LLines.Free;
  end;
end;

end.
