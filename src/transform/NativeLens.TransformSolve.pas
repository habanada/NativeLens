// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.TransformSolve;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
{$R-}{$Q-}

// Finds how a block of data was made unreadable: the block is read as it is and after the decodings (hex text, base64, base85), and every method of the transformation
// chain is tried on it with keys that cost nothing to guess (one byte, a counter) and with keys that the program carries itself (the texts of its image, their hashes,
// a text that ends in a sign followed by a number found in the image). A result counts when it is readable text or a known file (PE, ZIP, gzip, zlib ...).
// Nothing is run. The work is divided among threads (one per processor by default): every thread takes the next key, tries every method on a short start of the data
// first and only decrypts the whole block when that start looks right. The same code runs under Delphi and Free Pascal (tests: FPC).

interface

uses
  {$IFDEF FPC}SysUtils, Classes{$ELSE}System.SysUtils, System.Classes{$ENDIF};

type
  TSolveHit = record
    // the steps as a chain text for the transformation dialog (`unhex | rc4 2335...`)
    Chain: string;
    // how the data was read first (`as it is`, `hex text`, `base64`, `base85`)
    Reading: string;
    Method: string;
    // the key as text, '' for a method without a key
    KeyText: string;
    // `text`, `text (UTF-16)`, `PE file`, `ZIP archive`, `gzip` ...
    Kind: string;
    // 0 to 1: the share of readable characters, 1 for a known file
    Score: Double;
    Output: TBytes;
  end;
  TSolveHits = TArray<TSolveHit>;

  // asked now and then; True stops the search
  TSolveCancel = function: Boolean of object;

  TSolveOptions = record
    // 0: one per processor
    Threads: Integer;
    // at most this many keys are taken from the image
    MaxKeys: Integer;
    // texts that the analyst knows or suspects (tried first, as they are)
    ExtraKeys: TArray<string>;
    // a text that ends in a sign is also tried with every number up to this many digits (0: only the numbers found in the image)
    SuffixDigits: Integer;
    // the search stops after this many seconds and gives what it found (0: no limit)
    MaxSeconds: Integer;
    // the hits are limited to this many
    MaxHits: Integer;
    // only these methods are tried (names as in the transformation chain: xor, rc4, aes ...); empty: all
    Methods: TArray<string>;
    // the work is divided in Parts and this call does the part number Part (0 to Parts - 1); Parts <= 1: all of it (used by NativeLens.SolveWorker)
    Part, Parts: Integer;
    // asked from every thread; True stops the search
    Cancel: TSolveCancel;
  end;

  TSolveStats = record
    Variants: Integer;
    Keys: Integer;
    Tries: Int64;
    Threads: Integer;
    Seconds: Double;
  end;

function DefaultSolveOptions: TSolveOptions;

// The texts of the image that may be a key: runs of printable characters (ASCII and UTF-16) of 3 to 40 characters, no repeats, then the combinations of a text that ends
// in a sign with the numbers of the image (and, with ADigits > 0, with every number of that many digits at most). AMaxKeys limits the count.
function CollectKeyCandidates(const AImage: TBytes; AMaxKeys: Integer; ADigits: Integer): TArray<string>;

// The texts of the image that end in a sign and look like the start of a key (6 characters or more, letters and digits in them, 20 characters at most): the cipher key of a program is often such a
// text with a number behind it. At most AMax, the likeliest first.
function CollectKeyPrefixes(const AImage: TBytes; AMax: Integer): TArray<string>;

// How readable AData is: 0 to 1, and what it is (a known file form or text). Looks at the first AMaxBytes.
function ScoreReadable(const AData: TBytes; AMaxBytes: Integer; out AKind: string): Double;

// The data in the forms that a method can work on, tried in this order: as it is (unless it is text already), hex text, base64, base85.
// Then every method with every key. The best hits first. AImage: the program that holds the data (the keys come from it); may be empty.
function SolveData(const AData, AImage: TBytes; const AOptions: TSolveOptions; out AStats: TSolveStats): TSolveHits;

// The hits and the numbers as bytes, for a worker program that hands its result to the program that started it
function SolveHitsToBytes(const AHits: TSolveHits; const AStats: TSolveStats): TBytes;
function SolveHitsFromBytes(const ABytes: TBytes; out AHits: TSolveHits; out AStats: TSolveStats): Boolean;

// Several results of the same data (the parts of a divided search) as one: the same output once, the best first, at most AMax
function MergeSolveHits(const AParts: array of TSolveHits; AMax: Integer): TSolveHits;

// A readable report of the hits for a text file
function SolveReport(const AHits: TSolveHits; const AStats: TSolveStats; const ASubject: string): string;

implementation

uses
  {$IFDEF FPC}md5, sha1, SyncObjs, Math, Generics.Collections,{$ELSE}System.Hash, System.SyncObjs, System.Math, System.Generics.Collections,{$ENDIF}
  NativeLens.Transform;

const
  PrefixBytes = 64;

type
  TVariant = record
    Reading: string;
    // the steps that make the variant from the data (the chain text and the steps)
    ChainPrefix: string;
    Data: TBytes;
    // data and a start of it that fits the block of the methods
    Head: TBytes;
    // 0: the data as it is; 16 or 8: the first 16 or 8 bytes were taken as the IV and are not in Data
    IvLen: Integer;
    Iv: TBytes;
  end;

  TWork = class
  public
    Variants: array of TVariant;
    Keys: TArray<string>;
    Prefixes: TArray<string>;
    SuffixCount: Integer;
    NextItem: Integer;
    Lock: TCriticalSection;
    Hits: TList;
    Tries: Int64;
    MaxHits: Integer;
    Deadline: TDateTime;
    Methods: TArray<string>;
    Part, Parts: Integer;
    Cancel: TSolveCancel;
    constructor Create;
    destructor Destroy; override;
  end;

  TSolveWorker = class(TThread)
  private
    FWork: TWork;
  protected
    procedure Execute; override;
  public
    constructor Create(AWork: TWork);
  end;

  PHit = ^TSolveHit;

function DefaultSolveOptions: TSolveOptions;
begin
  Result.Threads := 0;
  Result.MaxKeys := 50000;
  Result.MaxSeconds := 90;
  SetLength(Result.ExtraKeys, 0);
  SetLength(Result.Methods, 0);
  Result.SuffixDigits := 4;
  Result.MaxHits := 20;
  Result.Part := 0;
  Result.Parts := 1;
  Result.Cancel := nil;
end;

// ---------------------------------------------------------------- helpers

function ToHex(const ABytes: TBytes): string;
const
  Digits: array[0..15] of Char = '0123456789abcdef';
var
  I: Integer;
begin
  SetLength(Result, Length(ABytes) * 2);
  for I := 0 to High(ABytes) do
  begin
    Result[I * 2 + 1] := Digits[ABytes[I] shr 4];
    Result[I * 2 + 2] := Digits[ABytes[I] and 15];
  end;
end;

function TextBytes(const AText: string): TBytes;
var
  I: Integer;
begin
  SetLength(Result, Length(AText));
  for I := 1 to Length(AText) do
    Result[I - 1] := Byte(Ord(AText[I]));
end;

function Md5Of(const AData: TBytes): TBytes;
{$IFDEF FPC}
var
  LDigest: TMDDigest;
begin
  if Length(AData) = 0 then
    LDigest := MD5Buffer(Result, 0)
  else
    LDigest := MD5Buffer(AData[0], Length(AData));
  SetLength(Result, 16);
  Move(LDigest, Result[0], 16);
end;
{$ELSE}
var
  LHash: THashMD5;
begin
  LHash := THashMD5.Create;
  LHash.Update(AData);
  Result := LHash.HashAsBytes;
end;
{$ENDIF}

function Sha1Of(const AData: TBytes): TBytes;
{$IFDEF FPC}
var
  LDigest: TSHA1Digest;
begin
  if Length(AData) = 0 then
    LDigest := SHA1Buffer(Result, 0)
  else
    LDigest := SHA1Buffer(AData[0], Length(AData));
  SetLength(Result, 20);
  Move(LDigest, Result[0], 20);
end;
{$ELSE}
var
  LHash: THashSHA1;
begin
  LHash := THashSHA1.Create;
  LHash.Update(AData);
  Result := LHash.HashAsBytes;
end;
{$ENDIF}

function IsPrintableByte(B: Byte): Boolean; inline;
begin
  Result := ((B >= 32) and (B < 127)) or (B = 9) or (B = 10) or (B = 13);
end;

function ScoreReadable(const AData: TBytes; AMaxBytes: Integer; out AKind: string): Double;
var
  LN, I, LPrint, LWidePrint, LZeroOdd, LAlpha, LDistinct, LMostFrequent: Integer;
  LSeen: array[0..255] of Integer;
  LOffset: Cardinal;
begin
  Result := 0;
  AKind := '';
  LN := Length(AData);
  if LN = 0 then
    Exit;
  if (LN >= 64) and (AData[0] = Ord('M')) and (AData[1] = Ord('Z')) then
  begin
    LOffset := PCardinal(@AData[60])^;
    if (LOffset >= 64) and (Int64(LOffset) + 4 <= LN) and (AData[LOffset] = Ord('P')) and (AData[LOffset + 1] = Ord('E')) and (AData[LOffset + 2] = 0) and (AData[LOffset + 3] = 0) and (Int64(LOffset) + 6 <= LN) and
       (((AData[LOffset + 4] = $4C) and (AData[LOffset + 5] = $01)) or ((AData[LOffset + 4] = $64) and (AData[LOffset + 5] = $86)) or ((AData[LOffset + 4] = $C0) and (AData[LOffset + 5] = $01)) or ((AData[LOffset + 4] = $64) and (AData[LOffset + 5] = $AA))) then
    begin
      AKind := 'PE file';
      Result := 1;
      Exit;
    end;
  end;
  if (LN >= 8) and (AData[0] = $50) and (AData[1] = $4B) and (AData[2] = 3) and (AData[3] = 4) then begin AKind := 'ZIP archive'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $1F) and (AData[1] = $8B) and (AData[2] = 8) then begin AKind := 'gzip'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $78) and ((AData[1] = $9C) or (AData[1] = $DA) or (AData[1] = $01)) and (((Word(AData[0]) shl 8) or AData[1]) mod 31 = 0) then
  begin AKind := 'zlib'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $52) and (AData[1] = $61) and (AData[2] = $72) and (AData[3] = $21) then begin AKind := 'RAR archive'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $37) and (AData[1] = $7A) and (AData[2] = $BC) and (AData[3] = $AF) then begin AKind := '7-Zip archive'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $89) and (AData[1] = $50) and (AData[2] = $4E) and (AData[3] = $47) then begin AKind := 'PNG image'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $25) and (AData[1] = $50) and (AData[2] = $44) and (AData[3] = $46) then begin AKind := 'PDF'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $D0) and (AData[1] = $CF) and (AData[2] = $11) and (AData[3] = $E0) then begin AKind := 'OLE compound file'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $4D) and (AData[1] = $53) and (AData[2] = $43) and (AData[3] = $46) then begin AKind := 'cabinet'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $FF) and (AData[1] = $D8) and (AData[2] = $FF) then begin AKind := 'JPEG image'; Result := 1; Exit; end;
  if (LN >= 8) and (AData[0] = $47) and (AData[1] = $49) and (AData[2] = $46) and (AData[3] = $38) then begin AKind := 'GIF image'; Result := 1; Exit; end;
  if (LN >= 32) and (AData[0] = $42) and (AData[1] = $4D) and (PCardinal(@AData[2])^ = Cardinal(LN)) then begin AKind := 'bitmap'; Result := 1; Exit; end;
  if LN < 16 then
    Exit;
  if (AMaxBytes > 0) and (LN > AMaxBytes) then
    LN := AMaxBytes;
  LPrint := 0;
  LAlpha := 0;
  LWidePrint := 0;
  LZeroOdd := 0;
  for I := 0 to LN - 1 do
  begin
    if IsPrintableByte(AData[I]) then
      Inc(LPrint);
    if (AData[I] = 32) or ((AData[I] or 32 >= Ord('a')) and (AData[I] or 32 <= Ord('z'))) or ((AData[I] >= Ord('0')) and (AData[I] <= Ord('9'))) then
      Inc(LAlpha);
    if (I and 1 = 0) and IsPrintableByte(AData[I]) and (I + 1 < LN) and (AData[I + 1] = 0) then
      Inc(LWidePrint);
    if (I and 1 = 1) and (AData[I] = 0) then
      Inc(LZeroOdd);
  end;
  Result := LPrint / LN;
  AKind := 'text';
  if (LN >= 32) and (LWidePrint * 2 >= LN * 9 div 10) and (LZeroOdd * 2 >= LN * 9 div 10) then
  begin
    Result := LWidePrint * 2 / LN;
    AKind := 'text (UTF-16)';
  end;
  // punctuation and control characters that make up a third of the data are no text, whatever their values (a one-byte shift of binary data often gives printable signs)
  if (AKind = 'text') and (LAlpha < LN * 6 div 10) then
    Result := Result * 0.6;
  // a text of one or two kinds of byte (a block of zeros shifted to `1`) is no text
  if AKind <> '' then
  begin
    FillChar(LSeen, SizeOf(LSeen), 0);
    LMostFrequent := 0;
    for I := 0 to LN - 1 do
    begin
      Inc(LSeen[AData[I]]);
      if LSeen[AData[I]] > LMostFrequent then
        LMostFrequent := LSeen[AData[I]];
    end;
    LDistinct := 0;
    for I := 0 to 255 do
      if LSeen[I] > 0 then
        Inc(LDistinct);
    if (LDistinct < 8) or (LMostFrequent * 100 > LN * 40) then
      Result := Result * 0.5;
  end;
  if Result < 0.9 then
  begin
    AKind := '';
    Result := Result * 0.5;
  end;
end;

type
  TTextSet = class
  public
    Seen: TDictionary<string, Boolean>;
    Items: TList<string>;
    constructor Create;
    destructor Destroy; override;
    procedure Add(const AText: string; AMax: Integer);
  end;

constructor TTextSet.Create;
begin
  inherited Create;
  Seen := TDictionary<string, Boolean>.Create;
  Items := TList<string>.Create;
end;

destructor TTextSet.Destroy;
begin
  Items.Free;
  Seen.Free;
  inherited;
end;

procedure TTextSet.Add(const AText: string; AMax: Integer);
begin
  if Items.Count >= AMax then
    Exit;
  if not Seen.ContainsKey(AText) then
  begin
    Seen.Add(AText, True);
    Items.Add(AText);
  end;
end;

// the runs of printable characters of the image: ASCII and UTF-16, 3 to 40 characters
procedure ReadRuns(const AImage: TBytes; AAll, ANums, APunct: TTextSet; AMaxKeys: Integer);

  procedure TakeRun(AFrom, ACount, AStep: Integer);
  var
    K: Integer;
    LRun: string;
    LAllDigits: Boolean;
    LLast: AnsiChar;
  begin
    if (ACount < 3) or (ACount > 40) then
      Exit;
    SetLength(LRun, ACount);
    LAllDigits := True;
    for K := 0 to ACount - 1 do
    begin
      LRun[K + 1] := Char(AImage[AFrom + K * AStep]);
      if not (AnsiChar(AImage[AFrom + K * AStep]) in ['0'..'9']) then
        LAllDigits := False;
    end;
    if LAllDigits then
      ANums.Add(LRun, 4000)
    else
    begin
      AAll.Add(LRun, AMaxKeys);
      LLast := AnsiChar(AImage[AFrom + (ACount - 1) * AStep]);
      if (ACount <= 20) and not (LLast in ['0'..'9', 'a'..'z', 'A'..'Z']) then
        APunct.Add(LRun, 100000);
    end;
  end;

var
  I, LStart: Integer;
  C: Byte;
begin
  I := 0;
  LStart := -1;
  while I <= Length(AImage) do
  begin
    if I < Length(AImage) then C := AImage[I] else C := 0;
    if (C > 32) and (C < 127) then
    begin
      if LStart < 0 then LStart := I;
    end
    else
    begin
      if LStart >= 0 then
        TakeRun(LStart, I - LStart, 1);
      LStart := -1;
    end;
    Inc(I);
  end;
  I := 0;
  LStart := -1;
  while I < Length(AImage) do
  begin
    if (I + 1 < Length(AImage)) and (AImage[I] > 32) and (AImage[I] < 127) and (AImage[I + 1] = 0) then
    begin
      if LStart < 0 then LStart := I;
      Inc(I, 2);
    end
    else
    begin
      if LStart >= 0 then
        TakeRun(LStart, (I - LStart) div 2, 2);
      LStart := -1;
      Inc(I);
    end;
  end;
end;

function LooksLikeKey(const AText: string): Boolean;
var
  C: Char;
  LLetter, LOther: Boolean;
begin
  Result := False;
  if (Length(AText) < 6) or (Length(AText) > 32) then
    Exit;
  LLetter := False;
  LOther := False;
  for C in AText do
    if CharInSet(C, ['a'..'z', 'A'..'Z']) then
      LLetter := True
    else
      LOther := True;
  Result := LLetter and LOther;
end;

function CollectKeyCandidates(const AImage: TBytes; AMaxKeys: Integer; ADigits: Integer): TArray<string>;
var
  LAll, LNums, LPunct, LCombined: TTextSet;
  I, J: Integer;
begin
  LAll := TTextSet.Create;
  LNums := TTextSet.Create;
  LPunct := TTextSet.Create;
  LCombined := TTextSet.Create;
  try
    ReadRuns(AImage, LAll, LNums, LPunct, MaxInt);
    // the texts that look like a key first (6 to 32 characters, letters and something else), then the texts that end in a sign with a number of the image, then the rest
    for I := 0 to LAll.Items.Count - 1 do
      if LooksLikeKey(LAll.Items[I]) then
        LCombined.Add(LAll.Items[I], AMaxKeys);
    for I := 0 to LPunct.Items.Count - 1 do
      for J := 0 to LNums.Items.Count - 1 do
        if Length(LNums.Items[J]) <= 8 then
          LCombined.Add(LPunct.Items[I] + LNums.Items[J], AMaxKeys);
    for I := 0 to LAll.Items.Count - 1 do
      LCombined.Add(LAll.Items[I], AMaxKeys);
    SetLength(Result, LCombined.Items.Count);
    for I := 0 to LCombined.Items.Count - 1 do
      Result[I] := LCombined.Items[I];
  finally
    LCombined.Free;
    LPunct.Free;
    LNums.Free;
    LAll.Free;
  end;
end;

function CollectKeyPrefixes(const AImage: TBytes; AMax: Integer): TArray<string>;
var
  LAll, LNums, LPunct: TTextSet;
  I, LCount, LRank, LGoodRank: Integer;
  LText: string;
  LHasLetter, LHasDigit: Boolean;
  C: Char;
  LGood: TList<string>;
begin
  LAll := TTextSet.Create;
  LNums := TTextSet.Create;
  LPunct := TTextSet.Create;
  LGood := TList<string>.Create;
  try
    ReadRuns(AImage, LAll, LNums, LPunct, 1000000);
    // letters and digits in it, and a sign at the end: `#KCMDDC51#-`
    for LRank := 0 to 2 do
      for I := 0 to LPunct.Items.Count - 1 do
      begin
        LText := LPunct.Items[I];
        LHasLetter := False;
        LHasDigit := False;
        for C in LText do
        begin
          if CharInSet(C, ['a'..'z', 'A'..'Z']) then LHasLetter := True;
          if CharInSet(C, ['0'..'9']) then LHasDigit := True;
        end;
        if Length(LText) < 6 then
          LGoodRank := 2
        else if LHasLetter and LHasDigit then
          LGoodRank := 0
        else
          LGoodRank := 1;
        if LGoodRank = LRank then
          LGood.Add(LText);
      end;
    LCount := LGood.Count;
    if LCount > AMax then
      LCount := AMax;
    SetLength(Result, LCount);
    for I := 0 to LCount - 1 do
      Result[I] := LGood[I];
  finally
    LGood.Free;
    LPunct.Free;
    LNums.Free;
    LAll.Free;
  end;
end;

// ---------------------------------------------------------------- the work

constructor TWork.Create;
begin
  inherited Create;
  Lock := TCriticalSection.Create;
  Hits := TList.Create;
end;

destructor TWork.Destroy;
var
  I: Integer;
begin
  for I := 0 to Hits.Count - 1 do
    Dispose(PHit(Hits[I]));
  Hits.Free;
  Lock.Free;
  inherited;
end;

function Step1(const AName: string; const AArgs: array of string): TTransformStep;
var
  I: Integer;
begin
  Result.Name := AName;
  SetLength(Result.Args, Length(AArgs));
  for I := 0 to High(AArgs) do
    Result.Args[I] := AArgs[I];
end;

function Cancelled(AWork: TWork): Boolean;
begin
  Result := (Assigned(AWork.Cancel) and AWork.Cancel()) or ((AWork.Deadline > 0) and (Now > AWork.Deadline));
end;

procedure AddHit(AWork: TWork; const AVariant: TVariant; const AMethod, AKeyText, AStepText: string; const AOutput: TBytes; const AKind: string; AScore: Double);
var
  LHit: PHit;
  I: Integer;
  LSame: Boolean;
begin
  New(LHit);
  LHit^.Reading := AVariant.Reading;
  LHit^.Method := AMethod;
  LHit^.KeyText := AKeyText;
  LHit^.Kind := AKind;
  LHit^.Score := AScore;
  LHit^.Output := AOutput;
  LHit^.Chain := AVariant.ChainPrefix + AStepText;
  AWork.Lock.Enter;
  try
    LSame := False;
    for I := 0 to AWork.Hits.Count - 1 do
      if (Length(PHit(AWork.Hits[I])^.Output) = Length(AOutput)) and
         ((Length(AOutput) = 0) or CompareMem(@PHit(AWork.Hits[I])^.Output[0], @AOutput[0], Length(AOutput))) then
      begin
        LSame := True;
        Break;
      end;
    if (not LSame) and (AWork.Hits.Count < AWork.MaxHits * 4) then
      AWork.Hits.Add(LHit)
    else
      Dispose(LHit);
  finally
    AWork.Lock.Leave;
  end;
end;

// A known file form is recognized by a few bytes at the start; that happens by chance in a search of millions of tries. The whole block is checked for what such a file has further
// on (the end of a JPEG, PNG, GIF, ZIP or PDF, the checksum of a 7-Zip header, the size in a cabinet).
function VerifyKnownKind(const AData: TBytes; const AKind: string): Boolean;
var
  LN: Integer;

  function Tail(const ABytes: array of Byte; AWithin: Integer): Boolean;
  var
    K, J: Integer;
    LMatch: Boolean;
  begin
    Result := False;
    for K := LN - Length(ABytes) downto Max(0, LN - AWithin) do
    begin
      LMatch := True;
      for J := 0 to High(ABytes) do
        if AData[K + J] <> ABytes[J] then
        begin
          LMatch := False;
          Break;
        end;
      if LMatch then
        Exit(True);
    end;
  end;

  function Crc32Of(AFrom, ACount: Integer): Cardinal;
  var
    K, B: Integer;
    C: Cardinal;
  begin
    C := $FFFFFFFF;
    for K := AFrom to AFrom + ACount - 1 do
    begin
      C := C xor AData[K];
      for B := 0 to 7 do
        if C and 1 <> 0 then
          C := (C shr 1) xor $EDB88320
        else
          C := C shr 1;
    end;
    Result := not C;
  end;

begin
  LN := Length(AData);
  Result := True;
  if AKind = 'JPEG image' then
    Result := (LN >= 4) and (AData[3] >= $C0) and Tail([$FF, $D9], 16)
  else if AKind = 'PNG image' then
    Result := Tail([Ord('I'), Ord('E'), Ord('N'), Ord('D')], 24)
  else if AKind = 'GIF image' then
    Result := Tail([$3B], 8)
  else if AKind = 'ZIP archive' then
    Result := Tail([$50, $4B, 5, 6], 300)
  else if AKind = 'PDF' then
    Result := Tail([Ord('%'), Ord('%'), Ord('E'), Ord('O'), Ord('F')], 64)
  else if AKind = '7-Zip archive' then
    Result := (LN >= 32) and (Crc32Of(12, 20) = PCardinal(@AData[8])^)
  else if AKind = 'cabinet' then
    Result := (LN >= 16) and (PCardinal(@AData[8])^ = Cardinal(LN))
  else if AKind = 'RAR archive' then
    Result := (LN >= 8) and (AData[4] = $1A) and (AData[5] = 7) and (AData[6] <= 1);
end;

function MakeStep(const AName: string; const AArgs: array of string; out AText: string): TTransformStep;
var
  I: Integer;
begin
  Result := Step1(AName, AArgs);
  AText := AName;
  for I := 0 to High(AArgs) do
    AText := AText + ' ' + AArgs[I];
end;

// more than 40 % of the bytes (of the first 64 KB) are the same byte, or a third of the 16-byte blocks equal the block before
function MostlyOneByte(const AData: TBytes): Boolean;
var
  LCount: array[0..255] of Integer;
  I, LN, LMost, LSame: Integer;
begin
  FillChar(LCount, SizeOf(LCount), 0);
  LN := Min(Length(AData), 65536);
  LMost := 0;
  for I := 0 to LN - 1 do
  begin
    Inc(LCount[AData[I]]);
    if LCount[AData[I]] > LMost then
      LMost := LCount[AData[I]];
  end;
  Result := (LN > 0) and (LMost * 100 > LN * 40);
  if Result or (LN < 64) then
    Exit;
  // or a third of its 16-byte blocks repeat the block before (runs of padding)
  LSame := 0;
  for I := 1 to LN div 16 - 1 do
    if CompareMem(@AData[I * 16], @AData[I * 16 - 16], 16) then
      Inc(LSame);
  Result := LSame * 100 > (LN div 16) * 30;
end;

// A text with delimiters between its fields (the settings of Remcos: `host:port:0` then fields between control signs and UTF-16 strings): it starts with a run of printable signs and
// more than half of the block is printable or zero, which random data does not reach (a third of its bytes are printable). AStartOnly: only the run at the start.
function LooksStructured(const AData: TBytes; AStartOnly: Boolean): Boolean;
var
  I, LN, LRun, LGood: Integer;
begin
  Result := False;
  LN := Length(AData);
  if LN < 48 then
    Exit;
  LRun := 0;
  while (LRun < LN) and (AData[LRun] >= 32) and (AData[LRun] < 127) do
    Inc(LRun);
  if LRun < 16 then
    Exit;
  if AStartOnly then
    Exit(True);
  LGood := 0;
  for I := 0 to Min(LN, 4096) - 1 do
    if ((AData[I] >= 32) and (AData[I] < 127)) or (AData[I] = 0) then
      Inc(LGood);
  Result := LGood * 100 >= Min(LN, 4096) * 55;
end;

// False when the analyst chose methods and this one (`rc4`, `aes (CBC, IV in front)`, `xor (repeating, length 5)`) is not among them
function MethodAllowed(AWork: TWork; const AMethod: string): Boolean;
var
  LName: string;
  I, P: Integer;
begin
  if Length(AWork.Methods) = 0 then
    Exit(True);
  LName := LowerCase(AMethod);
  P := Pos(' ', LName);
  if P > 0 then
    LName := Copy(LName, 1, P - 1);
  for I := 0 to High(AWork.Methods) do
    if SameText(AWork.Methods[I], LName) then
      Exit(True);
  Result := False;
end;

// one method on one form of the data: the start first, the whole block only when the start is readable (AWholeOnly: the method needs the whole block)
procedure TryMethod(AWork: TWork; const AVariant: TVariant; const AMethod, AKeyText: string; const AStep: TTransformStep; const AStepText: string; AWholeOnly: Boolean = False; AWeak: Boolean = False);
var
  LOut, LInner: TBytes;
  LErr, LNote, LKind, LInnerKind, LChain, LInnerName: string;
  LScore, LInnerScore: Double;
begin
  if not MethodAllowed(AWork, AMethod) then
    Exit;
  if not AWholeOnly then
  begin
    if not ApplyTransformStep(AVariant.Head, AStep, LOut, LErr, LNote) then
      Exit;
    if Length(LOut) < 16 then
      Exit;
    if (ScoreReadable(LOut, PrefixBytes, LKind) < 0.9) and (AWeak or not LooksStructured(LOut, True)) then
      Exit;
  end;
  if not ApplyTransformStep(AVariant.Data, AStep, LOut, LErr, LNote) then
    Exit;
  LScore := ScoreReadable(LOut, 4096, LKind);
  if LScore < 0.93 then
  begin
    if AWeak or not LooksStructured(LOut, False) then
      Exit;
    LKind := 'text';
    LScore := 0.9;
  end;
  if (LKind <> 'text') and (LKind <> 'text (UTF-16)') and (LKind <> 'zlib') and (LKind <> 'gzip') and not VerifyKnownKind(LOut, LKind) then
    Exit;
  // a method with few keys (one byte) or a key that is fitted to the data gives readable-looking signs by chance: a higher bar
  if AWeak and (LKind = 'text') and (LScore < 0.985) then
    Exit;
  // a form of the data that is mostly readable already is not hidden: a hit on it only shifts the signs of a text into another text
  if (ScoreReadable(AVariant.Data, 4096, LInnerKind) >= 0.6) and ((LKind = 'text') or (LKind = 'text (UTF-16)') or (LKind = 'zlib') or (LKind = 'gzip')) then
    Exit;
  // a form of the data that is mostly one byte (zeros) gives the key back as a text
  if ((LKind = 'text') or (LKind = 'text (UTF-16)')) and MostlyOneByte(AVariant.Data) then
    Exit;
  LChain := AStepText;
  // compressed data behind the cipher: it counts only when it decompresses to something readable (two bytes of magic alone happen by chance)
  if (LKind = 'zlib') or (LKind = 'gzip') then
  begin
    if LKind = 'zlib' then
      LInnerName := 'zlib'
    else
      LInnerName := 'gunzip';
    if not ApplyTransformStep(LOut, Step1(LInnerName, []), LInner, LErr, LNote) then
      Exit;
    // the whole stream has to decode (a note says that it was cut or damaged)
    if (LNote <> '') or (Length(LInner) < 32) then
      Exit;
    LInnerScore := ScoreReadable(LInner, 4096, LInnerKind);
    if LInnerScore < 0.95 then
      Exit;
    LChain := LChain + ' | ' + LInnerName;
    LKind := LInnerKind + ' (' + LKind + ')';
    LOut := LInner;
    LScore := LInnerScore;
  end;
  AddHit(AWork, AVariant, AMethod, AKeyText, LChain, LOut, LKind, LScore);
end;

procedure TryKeyless(AWork: TWork; const AVariant: TVariant; AIndex: Integer);
var
  LText: string;
  LStep: TTransformStep;
  LNum: Integer;
begin
  if AVariant.IvLen <> 0 then
    Exit;
  if AIndex < 255 then
  begin
    LNum := AIndex + 1;
    LStep := MakeStep('xor', [IntToHex(LNum, 2)], LText);
    TryMethod(AWork, AVariant, 'xor', IntToHex(LNum, 2), LStep, LText, False, True);
  end
  else if AIndex < 510 then
  begin
    LNum := AIndex - 255 + 1;
    LStep := MakeStep('add', [IntToStr(LNum)], LText);
    TryMethod(AWork, AVariant, 'add', IntToStr(LNum), LStep, LText, False, True);
  end
  else if AIndex < 517 then
  begin
    LNum := AIndex - 510 + 1;
    LStep := MakeStep('rol', [IntToStr(LNum)], LText);
    TryMethod(AWork, AVariant, 'rol', IntToStr(LNum), LStep, LText, False, True);
  end
  else if AIndex = 517 then
  begin
    LStep := MakeStep('not', [], LText);
    TryMethod(AWork, AVariant, 'not', '', LStep, LText, False, True);
  end
  else if AIndex = 518 then
  begin
    LStep := MakeStep('neg', [], LText);
    TryMethod(AWork, AVariant, 'neg', '', LStep, LText, False, True);
  end
  else if AIndex = 519 then
  begin
    LStep := MakeStep('xorprev', [], LText);
    TryMethod(AWork, AVariant, 'xorprev', '', LStep, LText, False, True);
  end
  else
  begin
    LNum := AIndex - 520;
    LStep := MakeStep('xorinc', [IntToStr(LNum), '1'], LText);
    TryMethod(AWork, AVariant, 'xorinc', IntToStr(LNum), LStep, LText, False, True);
  end;
end;

const
  RepeatXorLengths: array[0..64] of Integer = (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 128, 256);
  BasicKeyless = 520 + 256;
  KeylessCount = BasicKeyless + 65 * 2 + 1;

procedure TryBlock(AWork: TWork; const AVariant: TVariant; const AName: string; const AKey: TBytes; const AKeyText: string; ABlock: Integer; AWholeOnly: Boolean);
var
  LText: string;
  LStep: TTransformStep;
  LZero: TBytes;
  LKeyHex: string;
begin
  LKeyHex := ToHex(AKey);
  if AVariant.IvLen = 0 then
  begin
    LStep := MakeStep(AName, [LKeyHex], LText);
    TryMethod(AWork, AVariant, AName + ' (ECB)', AKeyText, LStep, LText, AWholeOnly);
    if ABlock > 0 then
    begin
      SetLength(LZero, ABlock);
      FillChar(LZero[0], ABlock, 0);
      LStep := MakeStep(AName, [LKeyHex, ToHex(LZero)], LText);
      TryMethod(AWork, AVariant, AName + ' (CBC, IV zero)', AKeyText, LStep, LText);
      if Length(AKey) >= ABlock then
      begin
        LStep := MakeStep(AName, [LKeyHex, ToHex(Copy(AKey, 0, ABlock))], LText);
        TryMethod(AWork, AVariant, AName + ' (CBC, IV = key)', AKeyText, LStep, LText);
      end;
    end;
  end
  else if (ABlock > 0) and (AVariant.IvLen = ABlock) then
  begin
    LStep := MakeStep(AName, [LKeyHex, ToHex(AVariant.Iv)], LText);
    TryMethod(AWork, AVariant, AName + ' (CBC, IV in front)', AKeyText, LStep, 'skip ' + IntToStr(ABlock) + ' | ' + LText);
  end;
end;

procedure TryBlocks(AWork: TWork; const AVariant: TVariant; const AKeyBytes: TBytes; const ALabel: string);
var
  L: Integer;
begin
  L := Length(AKeyBytes);
  if (L = 16) or (L = 24) or (L = 32) then TryBlock(AWork, AVariant, 'aes', AKeyBytes, ALabel, 16, False);
  if L = 8 then TryBlock(AWork, AVariant, 'des', AKeyBytes, ALabel, 8, False);
  if (L = 16) or (L = 24) then TryBlock(AWork, AVariant, '3des', AKeyBytes, ALabel, 8, False);
  if (L >= 4) and (L <= 56) then TryBlock(AWork, AVariant, 'blowfish', AKeyBytes, ALabel, 8, False);
  if (L >= 5) and (L <= 16) and (AVariant.IvLen = 0) then TryBlock(AWork, AVariant, 'rc2', AKeyBytes, ALabel, 0, False);
  if (L = 16) and (AVariant.IvLen = 0) then
  begin
    TryBlock(AWork, AVariant, 'tea', AKeyBytes, ALabel, 0, False);
    TryBlock(AWork, AVariant, 'xtea', AKeyBytes, ALabel, 0, False);
    TryBlock(AWork, AVariant, 'xxtea', AKeyBytes, ALabel, 0, True);
  end;
end;

procedure TryStream(AWork: TWork; const AVariant: TVariant; const AName: string; const AKeyBytes: TBytes; const ALabel: string);
var
  LText: string;
  LStep: TTransformStep;
begin
  LStep := MakeStep(AName, [ToHex(AKeyBytes)], LText);
  TryMethod(AWork, AVariant, AName, ALabel, LStep, LText);
end;

procedure TryKey(AWork: TWork; const AVariant: TVariant; const AKeyText: string; ALight: Boolean);
var
  LKey, LMd5, LSha1: TBytes;
  LText: string;
  LStep: TTransformStep;
begin
  LKey := TextBytes(AKeyText);
  if AVariant.IvLen = 0 then
  begin
    TryStream(AWork, AVariant, 'rc4', LKey, AKeyText);
    LStep := MakeStep('xorstr', [AKeyText], LText);
    TryMethod(AWork, AVariant, 'xorstr', AKeyText, LStep, LText, False, True);
  end;
  if ALight then
    Exit;
  TryBlocks(AWork, AVariant, LKey, AKeyText);
  // the key as a hash of the text (the usual way to make a key of a password)
  LMd5 := Md5Of(LKey);
  LSha1 := Sha1Of(LKey);
  if AVariant.IvLen = 0 then
  begin
    TryStream(AWork, AVariant, 'rc4', LMd5, 'md5(' + AKeyText + ')');
    TryStream(AWork, AVariant, 'rc4', LSha1, 'sha1(' + AKeyText + ')');
  end;
  TryBlocks(AWork, AVariant, LMd5, 'md5(' + AKeyText + ')');
  TryBlocks(AWork, AVariant, Copy(LSha1, 0, 16), 'sha1(' + AKeyText + ')[0..15]');
end;

// A block that carries its own key: the first or the last bytes are the key, the rest is the data (the key is not secret, it only keeps a scanner from reading the data)
procedure TryKeyInData(AWork: TWork; const AVariant: TVariant);
const
  Sizes: array[0..8] of Integer = (4, 5, 8, 12, 16, 20, 24, 32, 64);
var
  I, LAtEnd, N: Integer;
  W: TVariant;
  LKey: TBytes;
  LLabel: string;
begin
  if AVariant.IvLen <> 0 then
    Exit;
  for I := 0 to High(Sizes) do
  begin
    N := Sizes[I];
    if Length(AVariant.Data) < N * 3 then
      Continue;
    for LAtEnd := 0 to 1 do
    begin
      W := AVariant;
      if LAtEnd = 0 then
      begin
        LKey := Copy(AVariant.Data, 0, N);
        W.Data := Copy(AVariant.Data, N, Length(AVariant.Data) - N);
        W.ChainPrefix := AVariant.ChainPrefix + 'skip ' + IntToStr(N) + ' | ';
        W.Reading := AVariant.Reading + ', key in front';
      end
      else
      begin
        LKey := Copy(AVariant.Data, Length(AVariant.Data) - N, N);
        W.Data := Copy(AVariant.Data, 0, Length(AVariant.Data) - N);
        W.ChainPrefix := AVariant.ChainPrefix + 'take ' + IntToStr(Length(W.Data)) + ' | ';
        W.Reading := AVariant.Reading + ', key at the end';
      end;
      W.Head := Copy(W.Data, 0, Min(PrefixBytes, Length(W.Data)));
      LLabel := ToHex(LKey) + ' (from the data)';
      TryStream(AWork, W, 'rc4', LKey, LLabel);
      TryStream(AWork, W, 'xor', LKey, LLabel);
      TryBlocks(AWork, W, LKey, LLabel);
    end;
  end;
  // a length byte in front, then the key, then the data (the layout of the settings of Remcos)
  N := AVariant.Data[0];
  if (N >= 4) and (Length(AVariant.Data) >= N * 3 + 1) then
  begin
    W := AVariant;
    LKey := Copy(AVariant.Data, 1, N);
    W.Data := Copy(AVariant.Data, N + 1, Length(AVariant.Data) - N - 1);
    W.ChainPrefix := AVariant.ChainPrefix + 'skip ' + IntToStr(N + 1) + ' | ';
    W.Reading := AVariant.Reading + ', key behind a length byte';
    W.Head := Copy(W.Data, 0, Min(PrefixBytes, Length(W.Data)));
    LLabel := ToHex(LKey) + ' (from the data)';
    TryStream(AWork, W, 'rc4', LKey, LLabel);
    TryStream(AWork, W, 'xor', LKey, LLabel);
  end;
end;

function TextWeight(B: Byte): Integer;
const
  // the letters of English text by frequency
  Letters = 'etaoinsrhldcumfpgwybvkxjqz';
var
  LAt: Integer;
begin
  if B = 32 then
    Exit(16);
  if (B >= Ord('a')) and (B <= Ord('z')) then
  begin
    LAt := Pos(Char(B), Letters);
    Exit(14 - LAt * 10 div 26);
  end;
  if (B >= Ord('A')) and (B <= Ord('Z')) then
    Exit(3);
  if (B >= Ord('0')) and (B <= Ord('9')) then
    Exit(4);
  case B of
    10, 13, 9: Result := 3;
    33..47, 58..64, 91..96, 123..126: Result := 1;
  else
    Result := -20;
  end;
end;

// A repeating XOR key of unknown length: for every length the key is read position by position, once taking the most frequent byte for a zero (binary data) and once as the
// byte that makes the position look most like text (letters, blanks, digits)
procedure TryRepeatXor(AWork: TWork; const AVariant: TVariant; AIndex: Integer);
var
  LLength, LTarget, I, J, LBest, LBestCount, LSample, LWeight: Integer;
  LCounts: array of Integer;
  LKey: TBytes;
  LText: string;
  LStep: TTransformStep;
  LSame: Boolean;
begin
  if AVariant.IvLen <> 0 then
    Exit;
  if AIndex < 65 * 2 then
  begin
    LLength := RepeatXorLengths[AIndex div 2];
    LTarget := (AIndex and 1) * 32;
    LSample := Length(AVariant.Data);
    if LSample > 65536 then
      LSample := 65536;
    if LSample < LLength * 12 then
      Exit;
    SetLength(LKey, LLength);
    SetLength(LCounts, 256);
    for I := 0 to LLength - 1 do
    begin
      for J := 0 to 255 do
        LCounts[J] := 0;
      J := I;
      while J < LSample do
      begin
        Inc(LCounts[AVariant.Data[J]]);
        Inc(J, LLength);
      end;
      LBest := 0;
      LBestCount := -MaxInt;
      if LTarget = 0 then
      begin
        // binary data: the most frequent byte of the position is a zero
        for J := 0 to 255 do
          if LCounts[J] > LBestCount then
          begin
            LBestCount := LCounts[J];
            LBest := J;
          end;
      end
      else
      begin
        // text: the key byte that makes the most bytes of the position look like letters, blanks and digits
        for LTarget := 0 to 255 do
        begin
          LWeight := 0;
          for J := 0 to 255 do
            if LCounts[J] > 0 then
              Inc(LWeight, LCounts[J] * TextWeight(Byte(J xor LTarget)));
          if LWeight > LBestCount then
          begin
            LBestCount := LWeight;
            LBest := LTarget;
          end;
        end;
        LTarget := 32;
      end;
      if LTarget = 0 then
        LKey[I] := Byte(LBest)
      else
        LKey[I] := Byte(LBest);
    end;
    LSame := True;
    for I := 1 to LLength - 1 do
      if LKey[I] <> LKey[0] then
        LSame := False;
    if LSame then
      Exit;
    LStep := MakeStep('xor', [ToHex(LKey)], LText);
    TryMethod(AWork, AVariant, 'xor (repeating, length ' + IntToStr(LLength) + ')', ToHex(LKey), LStep, LText, False, True);
  end;
end;

constructor TSolveWorker.Create(AWork: TWork);
begin
  inherited Create(True);
  FWork := AWork;
  FreeOnTerminate := False;
end;

function NextIndex(AWork: TWork): Integer;
begin
  {$IFDEF FPC}
  Result := InterlockedIncrement(AWork.NextItem) - 1;
  {$ELSE}
  Result := TInterlocked.Increment(AWork.NextItem) - 1;
  {$ENDIF}
end;

procedure TSolveWorker.Execute;
var
  LIndex, V, LTotal, LSuffix: Integer;
  LCount: Integer;
begin
  LTotal := KeylessCount + Length(FWork.Keys) + Length(FWork.Prefixes) * FWork.SuffixCount;
  LCount := 0;
  while not Terminated do
  begin
    if Cancelled(FWork) then
      Break;
    LIndex := NextIndex(FWork);
    if LIndex >= LTotal then
      Break;
    if (FWork.Parts > 1) and (LIndex mod FWork.Parts <> FWork.Part) then
      Continue;
    for V := 0 to High(FWork.Variants) do
    begin
      if LIndex < BasicKeyless then
        TryKeyless(FWork, FWork.Variants[V], LIndex)
      else if LIndex < KeylessCount - 1 then
        TryRepeatXor(FWork, FWork.Variants[V], LIndex - BasicKeyless)
      else if LIndex < KeylessCount then
        TryKeyInData(FWork, FWork.Variants[V])
      else if LIndex < KeylessCount + Length(FWork.Keys) then
        TryKey(FWork, FWork.Variants[V], FWork.Keys[LIndex - KeylessCount], False)
      else
      begin
        LSuffix := LIndex - KeylessCount - Length(FWork.Keys);
        TryKey(FWork, FWork.Variants[V], FWork.Prefixes[LSuffix div FWork.SuffixCount] + IntToStr(LSuffix mod FWork.SuffixCount), True);
      end;
      Inc(LCount);
    end;
    // enough hits: the rest of the keys is not needed
    if (LCount and 63 = 0) and (FWork.Hits.Count >= FWork.MaxHits * 4) then
      Break;
  end;
  FWork.Lock.Enter;
  try
    Inc(FWork.Tries, LCount);
  finally
    FWork.Lock.Leave;
  end;
end;

function MostlyHexText(const AData: TBytes): Boolean;
var
  I, LGood, LN: Integer;
begin
  LN := Length(AData);
  if LN < 32 then
    Exit(False);
  if LN > 4096 then
    LN := 4096;
  LGood := 0;
  for I := 0 to LN - 1 do
    if AData[I] in [Ord('0')..Ord('9'), Ord('a')..Ord('f'), Ord('A')..Ord('F'), 32, 9, 10, 13] then
      Inc(LGood);
  Result := LGood * 100 >= LN * 98;
end;

procedure AddVariant(var AList: TArray<TVariant>; const AReading, AChain: string; const AData: TBytes);
var
  V, W: TVariant;
  LHead, LIvIndex: Integer;

  procedure Put(const AValue: TVariant);
  begin
    SetLength(AList, Length(AList) + 1);
    AList[High(AList)] := AValue;
  end;

begin
  if Length(AData) < 16 then
    Exit;
  V.Reading := AReading;
  V.ChainPrefix := AChain;
  V.Data := AData;
  LHead := Length(AData);
  if LHead > PrefixBytes then
    LHead := PrefixBytes;
  V.Head := Copy(AData, 0, LHead);
  V.IvLen := 0;
  SetLength(V.Iv, 0);
  Put(V);
  // a block cipher often keeps its IV in front of the data
  for LIvIndex := 0 to 1 do
  begin
    LHead := 16 - LIvIndex * 8;
    if Length(AData) >= LHead * 3 then
    begin
      W := V;
      W.IvLen := LHead;
      W.Iv := Copy(AData, 0, LHead);
      W.Data := Copy(AData, LHead, Length(AData) - LHead);
      W.Head := Copy(W.Data, 0, Min(PrefixBytes, Length(W.Data)));
      W.Reading := AReading + ', IV in front';
      Put(W);
    end;
  end;
end;

procedure SortHits(var AHits: TSolveHits); forward;

function SolveData(const AData, AImage: TBytes; const AOptions: TSolveOptions; out AStats: TSolveStats): TSolveHits;
var
  LWork: TWork;
  LList: TArray<TVariant>;
  LKeys: TStringList;
  LCollected: TArray<string>;
  LOut: TBytes;
  LErr, LNote, LKind: string;
  LThreads, I, LCount: Integer;
  LWorkers: array of TSolveWorker;
  LStart: TDateTime;
  LMax: Integer;
begin
  AStats.Variants := 0;
  AStats.Keys := 0;
  AStats.Tries := 0;
  AStats.Threads := 0;
  AStats.Seconds := 0;
  SetLength(Result, 0);
  if Length(AData) < 16 then
    Exit;
  LStart := Now;
  SetLength(LList, 0);
  // a stream of a Delphi form (TPF0) is no cipher text
  if (Length(AData) >= 8) and (AData[0] = $54) and (AData[1] = $50) and (AData[2] = $46) and (AData[3] = $30) then
    Exit;
  // data that is a known file (a picture, an archive, a program) is not hidden
  if (ScoreReadable(AData, 4096, LKind) >= 1) and (LKind <> '') and (LKind <> 'text') and (LKind <> 'text (UTF-16)') then
    Exit;
  // the forms of the data
  if ScoreReadable(AData, 4096, LKind) < 0.9 then
    AddVariant(LList, 'as it is', '', AData)
  else
  begin
    // readable text: only the decodings make sense
  end;
  if MostlyHexText(AData) and ApplyTransformStep(AData, Step1('unhex', []), LOut, LErr, LNote) then
    AddVariant(LList, 'hex text', 'unhex | ', LOut);
  if ApplyTransformStep(AData, Step1('unbase64', []), LOut, LErr, LNote) and (Length(LOut) >= 16) and (Length(LOut) * 4 >= Length(AData) * 2) and
     (ScoreReadable(LOut, 4096, LKind) < 0.9) then
    AddVariant(LList, 'base64', 'unbase64 | ', LOut);
  if ApplyTransformStep(AData, Step1('unbase85', []), LOut, LErr, LNote) and (Length(LOut) >= 16) and (Length(LOut) * 4 >= Length(AData) * 2) and
     (ScoreReadable(LOut, 4096, LKind) < 0.9) and (ScoreReadable(AData, 4096, LKind) >= 0.9) then
    AddVariant(LList, 'base85', 'unbase85 | ', LOut);
  if Length(LList) = 0 then
    Exit;
  // the keys
  LKeys := TStringList.Create;
  LKeys.CaseSensitive := True;
  LWork := TWork.Create;
  try
    LKeys.Sorted := False;
    for I := 0 to High(AOptions.ExtraKeys) do
      if (AOptions.ExtraKeys[I] <> '') and (LKeys.IndexOf(AOptions.ExtraKeys[I]) < 0) then
        LKeys.Add(AOptions.ExtraKeys[I]);
    if Length(AImage) > 0 then
    begin
      LMax := AOptions.MaxKeys;
      if LMax <= 0 then LMax := 100000;
      LCollected := CollectKeyCandidates(AImage, LMax, AOptions.SuffixDigits);
      for I := 0 to High(LCollected) do
        LKeys.Add(LCollected[I]);
    end;
    LWork.Methods := AOptions.Methods;
    LWork.SuffixCount := 0;
    if (AOptions.SuffixDigits > 0) and (Length(AImage) > 0) then
    begin
      LWork.Prefixes := CollectKeyPrefixes(AImage, 60);
      LWork.SuffixCount := 1;
      for I := 1 to Min(AOptions.SuffixDigits, 5) do
        LWork.SuffixCount := LWork.SuffixCount * 10;
    end;
    if LWork.SuffixCount = 0 then
      LWork.SuffixCount := 1;
    SetLength(LWork.Keys, LKeys.Count);
    for I := 0 to LKeys.Count - 1 do
      LWork.Keys[I] := LKeys[I];
    SetLength(LWork.Variants, Length(LList));
    for I := 0 to High(LList) do
      LWork.Variants[I] := LList[I];
    if AOptions.MaxSeconds > 0 then
      LWork.Deadline := LStart + AOptions.MaxSeconds / 86400;
    LWork.Part := AOptions.Part;
    LWork.Parts := AOptions.Parts;
    LWork.MaxHits := AOptions.MaxHits;
    if LWork.MaxHits <= 0 then LWork.MaxHits := 20;
    LWork.Cancel := AOptions.Cancel;
    LThreads := AOptions.Threads;
    if LThreads <= 0 then
      LThreads := TThread.ProcessorCount;
    if LThreads < 1 then LThreads := 1;
    if LThreads > 64 then LThreads := 64;
    SetLength(LWorkers, LThreads);
    for I := 0 to LThreads - 1 do
      LWorkers[I] := TSolveWorker.Create(LWork);
    for I := 0 to LThreads - 1 do
      LWorkers[I].Start;
    for I := 0 to LThreads - 1 do
    begin
      LWorkers[I].WaitFor;
      LWorkers[I].Free;
    end;
    // the hits, the best first
    LCount := LWork.Hits.Count;
    SetLength(Result, LCount);
    for I := 0 to LCount - 1 do
      Result[I] := PHit(LWork.Hits[I])^;
    SortHits(Result);
    if Length(Result) > LWork.MaxHits then
      SetLength(Result, LWork.MaxHits);
    AStats.Variants := Length(LList);
    AStats.Keys := Length(LWork.Keys);
    AStats.Tries := LWork.Tries;
    AStats.Threads := LThreads;
  finally
    LWork.Free;
    LKeys.Free;
  end;
  AStats.Seconds := (Now - LStart) * 86400;
end;

function Preview(const AData: TBytes; AMax: Integer): string;
var
  I, N: Integer;
begin
  N := Length(AData);
  if N > AMax then N := AMax;
  SetLength(Result, N);
  for I := 0 to N - 1 do
    if IsPrintableByte(AData[I]) then
      Result[I + 1] := Char(AData[I])
    else
      Result[I + 1] := '.';
end;

procedure SortHits(var AHits: TSolveHits);
var
  I, LCount: Integer;
  LSwap: Boolean;
  LHit: TSolveHit;
begin
  LCount := Length(AHits);
  repeat
    LSwap := False;
    for I := 0 to LCount - 2 do
      if (AHits[I].Score < AHits[I + 1].Score) or
         ((AHits[I].Score = AHits[I + 1].Score) and (Length(AHits[I].KeyText) > Length(AHits[I + 1].KeyText))) then
      begin
        LHit := AHits[I];
        AHits[I] := AHits[I + 1];
        AHits[I + 1] := LHit;
        LSwap := True;
      end;
  until not LSwap;
end;

function MergeSolveHits(const AParts: array of TSolveHits; AMax: Integer): TSolveHits;
var
  I, J, K: Integer;
  LSame: Boolean;
begin
  SetLength(Result, 0);
  for I := 0 to High(AParts) do
    for J := 0 to High(AParts[I]) do
    begin
      LSame := False;
      for K := 0 to High(Result) do
        if (Length(Result[K].Output) = Length(AParts[I][J].Output)) and
           ((Length(Result[K].Output) = 0) or CompareMem(@Result[K].Output[0], @AParts[I][J].Output[0], Length(Result[K].Output))) then
        begin
          LSame := True;
          Break;
        end;
      if not LSame then
      begin
        SetLength(Result, Length(Result) + 1);
        Result[High(Result)] := AParts[I][J];
      end;
    end;
  SortHits(Result);
  if (AMax > 0) and (Length(Result) > AMax) then
    SetLength(Result, AMax);
end;

procedure PutInt(var AOut: TBytes; AValue: Int64);
var
  LAt: Integer;
begin
  LAt := Length(AOut);
  SetLength(AOut, LAt + 8);
  Move(AValue, AOut[LAt], 8);
end;

procedure PutBytes(var AOut: TBytes; const AData: TBytes);
var
  LAt: Integer;
begin
  PutInt(AOut, Length(AData));
  if Length(AData) > 0 then
  begin
    LAt := Length(AOut);
    SetLength(AOut, LAt + Length(AData));
    Move(AData[0], AOut[LAt], Length(AData));
  end;
end;

procedure PutText(var AOut: TBytes; const AText: string);
var
  LBytes: TBytes;
begin
  LBytes := TEncoding.UTF8.GetBytes(AText);
  PutBytes(AOut, LBytes);
end;

function SolveHitsToBytes(const AHits: TSolveHits; const AStats: TSolveStats): TBytes;
var
  I: Integer;
  LSeconds: Double;
begin
  SetLength(Result, 0);
  PutInt(Result, $314C534E);
  PutInt(Result, AStats.Variants);
  PutInt(Result, AStats.Keys);
  PutInt(Result, AStats.Tries);
  PutInt(Result, AStats.Threads);
  LSeconds := AStats.Seconds;
  PutInt(Result, Round(LSeconds * 1000));
  PutInt(Result, Length(AHits));
  for I := 0 to High(AHits) do
  begin
    PutText(Result, AHits[I].Chain);
    PutText(Result, AHits[I].Reading);
    PutText(Result, AHits[I].Method);
    PutText(Result, AHits[I].KeyText);
    PutText(Result, AHits[I].Kind);
    PutInt(Result, Round(AHits[I].Score * 1000000));
    PutBytes(Result, AHits[I].Output);
  end;
end;

function SolveHitsFromBytes(const ABytes: TBytes; out AHits: TSolveHits; out AStats: TSolveStats): Boolean;
var
  LAt: Integer;
  LOk: Boolean;

  function GetInt: Int64;
  begin
    Result := 0;
    if LAt + 8 > Length(ABytes) then
      LOk := False
    else
    begin
      Move(ABytes[LAt], Result, 8);
      Inc(LAt, 8);
    end;
  end;

  function GetBytes: TBytes;
  var
    LLen: Int64;
  begin
    SetLength(Result, 0);
    LLen := GetInt;
    if (not LOk) or (LLen < 0) or (LAt + LLen > Length(ABytes)) then
      LOk := False
    else if LLen > 0 then
    begin
      SetLength(Result, LLen);
      Move(ABytes[LAt], Result[0], LLen);
      Inc(LAt, LLen);
    end;
  end;

  function GetText: string;
  begin
    Result := TEncoding.UTF8.GetString(GetBytes);
  end;

var
  LCount, I: Int64;
begin
  SetLength(AHits, 0);
  AStats.Variants := 0;
  AStats.Keys := 0;
  AStats.Tries := 0;
  AStats.Threads := 0;
  AStats.Seconds := 0;
  LAt := 0;
  LOk := True;
  if GetInt <> $314C534E then
    Exit(False);
  AStats.Variants := GetInt;
  AStats.Keys := GetInt;
  AStats.Tries := GetInt;
  AStats.Threads := GetInt;
  AStats.Seconds := GetInt / 1000;
  LCount := GetInt;
  if (not LOk) or (LCount < 0) or (LCount > 100000) then
    Exit(False);
  SetLength(AHits, LCount);
  for I := 0 to LCount - 1 do
  begin
    AHits[I].Chain := GetText;
    AHits[I].Reading := GetText;
    AHits[I].Method := GetText;
    AHits[I].KeyText := GetText;
    AHits[I].Kind := GetText;
    AHits[I].Score := GetInt / 1000000;
    AHits[I].Output := GetBytes;
    if not LOk then
      Break;
  end;
  Result := LOk;
  if not Result then
    SetLength(AHits, 0);
end;

function SolveReport(const AHits: TSolveHits; const AStats: TSolveStats; const ASubject: string): string;
var
  I: Integer;
  LList: TStringList;
begin
  LList := TStringList.Create;
  try
    LList.Add('Decoding of ' + ASubject);
    LList.Add(Format('forms of the data: %d, keys: %d, tries: %d, threads: %d, seconds: %.1f', [AStats.Variants, AStats.Keys, AStats.Tries, AStats.Threads, AStats.Seconds]));
    LList.Add('Nothing was run; the data was only decoded and read. A hit is data that reads as text or as a known file; it can still be a coincidence for short data.');
    LList.Add('');
    if Length(AHits) = 0 then
      LList.Add('No method and key gave readable data.');
    for I := 0 to High(AHits) do
    begin
      LList.Add(Format('#%d  %s  (%.0f%% readable)  %d bytes', [I + 1, AHits[I].Kind, AHits[I].Score * 100, Length(AHits[I].Output)]));
      LList.Add('  read as: ' + AHits[I].Reading);
      LList.Add('  method:  ' + AHits[I].Method);
      if AHits[I].KeyText <> '' then
        LList.Add('  key:     ' + AHits[I].KeyText);
      LList.Add('  chain:   ' + AHits[I].Chain);
      LList.Add('  start:   ' + Preview(AHits[I].Output, 160));
      LList.Add('');
    end;
    Result := LList.Text;
  finally
    LList.Free;
  end;
end;

end.
