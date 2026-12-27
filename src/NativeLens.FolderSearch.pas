// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.FolderSearch;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R+}{$Q-}

// One search text (the boxes of the hex window: bytes with ?? wildcards, text as ASCII and UTF-16, numbers) over every file of a folder: the corpus search of the hex editor. The files
// are read in blocks (no file is held whole), a file that cannot be opened is skipped and counted. The same code runs under Delphi and Free Pascal; the caller runs it in a thread
// when it should not block a window.

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  // the bytes to find; Mask[I] = 0: any byte at this place
  TByteMask = record
    Pattern: TBytes;
    Mask: TBytes;
    Name: string;
  end;
  TByteMasks = TArray<TByteMask>;

  TFolderHit = record
    FileName: string;
    Offset: Int64;
    Name: string;
  end;
  TFolderHits = TArray<TFolderHit>;

  TFolderSearchStats = record
    FilesSearched: Integer;
    FilesSkipped: Integer;
    BytesSearched: Int64;
    HitsFound: Integer;
    // the list was cut at AMaxHits
    Truncated: Boolean;
    Cancelled: Boolean;
  end;

  // called for every file (name, number of the file); returns True to stop
  {$IFDEF FPC}
  TFolderProgress = function(const AFileName: string; const AIndex: Integer): Boolean;
  {$ELSE}
  TFolderProgress = reference to function(const AFileName: string; const AIndex: Integer): Boolean;
  {$ENDIF}

// The masks of a search text: bytes with ?? (48 8B ?? 05), a text (ASCII and UTF-16), a: / w: / x:, numbers (n:1234, u32:0x1F40). The kinds that need the whole file in memory
// (r: regular expression, p: pattern, i: any case) are not for folders.
function QueryMasks(const AText: string; out AMasks: TByteMasks; out AError: string): Boolean;

// All places of the masks in one file, at most AMaxHits. False if the file cannot be read.
function SearchFileForMasks(const APath: string; const AMasks: TByteMasks; const AMaxHits: Integer; var AHits: TFolderHits; var AStats: TFolderSearchStats): Boolean;

// All places of the masks in bytes that are in memory (a window of the hex editor): AName is what the hits say as their file. False when AMaxHits is reached (the list is cut).
function SearchBytesForMasks(const AData: TBytes; const AMasks: TByteMasks; const AMaxHits: Integer; const AName: string; var AHits: TFolderHits; var AStats: TFolderSearchStats): Boolean;

// All files of a folder (with the subfolders when ARecurse), the files larger than AMaxFileSize are skipped (0: no limit)
function SearchFolder(const AFolder: string; const AMasks: TByteMasks; const ARecurse: Boolean; const AMaxFileSize: Int64; const AMaxHits: Integer;
  out AHits: TFolderHits; const AProgress: TFolderProgress): TFolderSearchStats;

implementation

uses
  NativeLens.HexQuery;

function HexWord(const AWord: string; out AValue: Byte; out AWild: Boolean): Boolean;
var
  LHigh, LLow: Integer;

  function Digit(C: Char): Integer;
  begin
    case C of
      '0'..'9': Result := Ord(C) - Ord('0');
      'a'..'f': Result := Ord(C) - Ord('a') + 10;
      'A'..'F': Result := Ord(C) - Ord('A') + 10;
    else
      Result := -1;
    end;
  end;

begin
  AValue := 0;
  AWild := False;
  if (AWord = '?') or (AWord = '??') then
  begin
    AWild := True;
    Exit(True);
  end;
  if Length(AWord) <> 2 then
    Exit(False);
  LHigh := Digit(AWord[1]);
  LLow := Digit(AWord[2]);
  if (LHigh < 0) or (LLow < 0) then
    Exit(False);
  AValue := Byte(LHigh * 16 + LLow);
  Result := True;
end;

procedure AddMask(var AMasks: TByteMasks; const APattern: TBytes; const AName: string);
var
  LMask: TByteMask;
  I: Integer;
begin
  LMask.Pattern := APattern;
  SetLength(LMask.Mask, Length(APattern));
  for I := 0 to High(APattern) do
    LMask.Mask[I] := 1;
  LMask.Name := AName;
  SetLength(AMasks, Length(AMasks) + 1);
  AMasks[High(AMasks)] := LMask;
end;

function QueryMasks(const AText: string; out AMasks: TByteMasks; out AError: string): Boolean;
var
  LKind: THexQueryKind;
  LBody: string;
  LWords: TStringList;
  LMask: TByteMask;
  LValue: Byte;
  LWild: Boolean;
  I: Integer;
  LNumbers: TArray<TBytes>;
  LNames: TArray<string>;
  LAscii: TBytes;
  LUtf16: TBytes;
begin
  SetLength(AMasks, 0);
  AError := '';
  LKind := ClassifyHexQuery(AText, LBody);
  case LKind of
    hqInvalid:
      begin
        AError := 'type what to look for: bytes (48 8B ?? 05), a text (hello) or a number (n:1234, u32:0x1F40)';
        Exit(False);
      end;
    hqPattern, hqRegex, hqAsciiNoCase:
      begin
        AError := 'this kind of search (p:, r:, i:) works on one file in the hex window, not on a folder';
        Exit(False);
      end;
    hqSignature:
      begin
        LWords := TStringList.Create;
        try
          LWords.Delimiter := ' ';
          LWords.StrictDelimiter := True;
          LWords.DelimitedText := Trim(LBody);
          LMask.Name := 'bytes';
          for I := 0 to LWords.Count - 1 do
          begin
            if Trim(LWords[I]) = '' then
              Continue;
            if not HexWord(Trim(LWords[I]), LValue, LWild) then
            begin
              AError := '"' + LWords[I] + '" is not a byte';
              Exit(False);
            end;
            SetLength(LMask.Pattern, Length(LMask.Pattern) + 1);
            SetLength(LMask.Mask, Length(LMask.Mask) + 1);
            LMask.Pattern[High(LMask.Pattern)] := LValue;
            if LWild then
              LMask.Mask[High(LMask.Mask)] := 0
            else
              LMask.Mask[High(LMask.Mask)] := 1;
          end;
        finally
          LWords.Free;
        end;
        // the first and the last byte must be known, else the search matches everywhere
        if (Length(LMask.Pattern) = 0) or (LMask.Mask[0] = 0) or (LMask.Mask[High(LMask.Mask)] = 0) then
        begin
          AError := 'the first and the last byte of the search must be known (not ??)';
          Exit(False);
        end;
        SetLength(AMasks, 1);
        AMasks[0] := LMask;
      end;
    hqAscii, hqUtf16, hqBoth:
      begin
        if LKind in [hqAscii, hqBoth] then
        begin
          LAscii := TEncoding.ANSI.GetBytes(LBody);
          AddMask(AMasks, LAscii, 'ASCII');
        end;
        if LKind in [hqUtf16, hqBoth] then
        begin
          LUtf16 := TEncoding.Unicode.GetBytes(LBody);
          AddMask(AMasks, LUtf16, 'UTF-16');
        end;
      end;
    hqNumber:
      begin
        if not NumberQueryPatterns(LBody, LNumbers, LNames, AError) then
          Exit(False);
        for I := 0 to High(LNumbers) do
          AddMask(AMasks, LNumbers[I], LNames[I]);
      end;
  end;
  Result := Length(AMasks) > 0;
  if Result then
    for I := 0 to High(AMasks) do
      if Length(AMasks[I].Pattern) < 2 then
      begin
        AError := 'a search of one byte matches almost everywhere; take at least two bytes';
        Exit(False);
      end;
end;

function MatchAt(const AData: TBytes; const APos: Integer; const AMask: TByteMask): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(AMask.Pattern) do
    if (AMask.Mask[I] <> 0) and (AData[APos + I] <> AMask.Pattern[I]) then
      Exit(False);
  Result := True;
end;

function SearchFileForMasks(const APath: string; const AMasks: TByteMasks; const AMaxHits: Integer; var AHits: TFolderHits; var AStats: TFolderSearchStats): Boolean;
const
  BlockSize = 4 * 1024 * 1024;
var
  LStream: TFileStream;
  LBuffer: TBytes;
  LRead, LCarry, I, J, LMaxPattern, LLimit: Integer;
  LBase: Int64;
  LHit: TFolderHit;
begin
  Result := False;
  LMaxPattern := 0;
  for J := 0 to High(AMasks) do
    if Length(AMasks[J].Pattern) > LMaxPattern then
      LMaxPattern := Length(AMasks[J].Pattern);
  if LMaxPattern = 0 then
    Exit;
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  except
    Exit;
  end;
  try
    SetLength(LBuffer, BlockSize + LMaxPattern);
    LCarry := 0;
    LBase := 0;
    while True do
    begin
      LRead := LStream.Read(LBuffer[LCarry], BlockSize);
      if LRead <= 0 then
        Break;
      Inc(AStats.BytesSearched, LRead);
      LRead := LRead + LCarry;
      // places that start in the last (LMaxPattern - 1) bytes are found in the next block (after the carry), unless it is the last block
      if LStream.Position >= LStream.Size then
        LLimit := LRead
      else
        LLimit := LRead - (LMaxPattern - 1);
      for J := 0 to High(AMasks) do
      begin
        I := 0;
        while I + Length(AMasks[J].Pattern) <= LRead do
        begin
          if I >= LLimit then
            Break;
          if (LBuffer[I] = AMasks[J].Pattern[0]) and MatchAt(LBuffer, I, AMasks[J]) then
          begin
            if Length(AHits) >= AMaxHits then
            begin
              AStats.Truncated := True;
              Exit(True);
            end;
            LHit.FileName := APath;
            LHit.Offset := LBase + I;
            LHit.Name := AMasks[J].Name;
            SetLength(AHits, Length(AHits) + 1);
            AHits[High(AHits)] := LHit;
          end;
          Inc(I);
        end;
      end;
      if LStream.Position >= LStream.Size then
        Break;
      // the end of the block goes to the start of the next one
      LCarry := LRead - LLimit;
      if LCarry > 0 then
        Move(LBuffer[LLimit], LBuffer[0], LCarry);
      LBase := LBase + LLimit;
    end;
    Result := True;
  finally
    LStream.Free;
  end;
end;

function SearchBytesForMasks(const AData: TBytes; const AMasks: TByteMasks; const AMaxHits: Integer; const AName: string; var AHits: TFolderHits; var AStats: TFolderSearchStats): Boolean;
var
  I, J: Integer;
  LHit: TFolderHit;
begin
  Result := True;
  Inc(AStats.BytesSearched, Length(AData));
  for J := 0 to High(AMasks) do
  begin
    if Length(AMasks[J].Pattern) = 0 then
      Continue;
    I := 0;
    while I + Length(AMasks[J].Pattern) <= Length(AData) do
    begin
      if (AData[I] = AMasks[J].Pattern[0]) and MatchAt(AData, I, AMasks[J]) then
      begin
        if Length(AHits) >= AMaxHits then
        begin
          AStats.Truncated := True;
          Exit(False);
        end;
        LHit.FileName := AName;
        LHit.Offset := I;
        LHit.Name := AMasks[J].Name;
        SetLength(AHits, Length(AHits) + 1);
        AHits[High(AHits)] := LHit;
      end;
      Inc(I);
    end;
  end;
  Inc(AStats.FilesSearched);
  AStats.HitsFound := Length(AHits);
end;

procedure CollectFiles(const AFolder: string; const ARecurse: Boolean; const AMaxFileSize: Int64; const AList: TStringList; var AStats: TFolderSearchStats);
var
  LRec: TSearchRec;
  LPath: string;
begin
  LPath := IncludeTrailingPathDelimiter(AFolder);
  if FindFirst(LPath + '*', faAnyFile, LRec) <> 0 then
    Exit;
  try
    repeat
      if (LRec.Name = '.') or (LRec.Name = '..') then
        Continue;
      if (LRec.Attr and faDirectory) <> 0 then
      begin
        // no reparse points (a link could lead back into the folder)
        if ARecurse and ((LRec.Attr and faSymLink) = 0) then
          CollectFiles(LPath + LRec.Name, ARecurse, AMaxFileSize, AList, AStats);
      end
      else if (AMaxFileSize <= 0) or (LRec.Size <= AMaxFileSize) then
        AList.Add(LPath + LRec.Name)
      else
        Inc(AStats.FilesSkipped);
    until FindNext(LRec) <> 0;
  finally
    FindClose(LRec);
  end;
end;

function SearchFolder(const AFolder: string; const AMasks: TByteMasks; const ARecurse: Boolean; const AMaxFileSize: Int64; const AMaxHits: Integer;
  out AHits: TFolderHits; const AProgress: TFolderProgress): TFolderSearchStats;
var
  LFiles: TStringList;
  I: Integer;
begin
  SetLength(AHits, 0);
  Result := Default(TFolderSearchStats);
  LFiles := TStringList.Create;
  try
    CollectFiles(AFolder, ARecurse, AMaxFileSize, LFiles, Result);
    LFiles.Sort;
    for I := 0 to LFiles.Count - 1 do
    begin
      if Assigned(AProgress) and AProgress(LFiles[I], I) then
      begin
        Result.Cancelled := True;
        Break;
      end;
      if SearchFileForMasks(LFiles[I], AMasks, AMaxHits, AHits, Result) then
        Inc(Result.FilesSearched)
      else
        Inc(Result.FilesSkipped);
      Result.HitsFound := Length(AHits);
      if Result.Truncated then
        Break;
    end;
  finally
    LFiles.Free;
  end;
end;

end.
