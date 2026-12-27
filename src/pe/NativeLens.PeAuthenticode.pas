// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeAuthenticode;

// What the Authenticode signature of a PE file contains, read from the file itself (Windows' own verdict comes from
// NativeLens.PeSecurity): the certificate table, the digest the signature promises and the digest the file really
// has (so a file that was changed after signing is seen without asking Windows), the times in the signature and its
// time stamp, a second signature, data appended behind the certificate table, and the certificates inside it.
// The PKCS #7 data is read with a small DER scan for the few object identifiers that matter; nothing is verified
// cryptographically here (that is Windows' job), only compared and reported.

interface

uses
  System.SysUtils, NativeLens.PeTree;

type
  // One certificate inside the signature (filled by NativeLens.PeSecurity through the CryptoAPI).
  TSignatureCert = record
    Subject: string;
    Issuer: string;
    NotBefore: string;
    NotAfter: string;
    Serial: string;
    Thumbprint: string;
    // this certificate signed the file
    IsSigner: Boolean;
    // issued by itself
    SelfSigned: Boolean;
  end;

  TSignatureInfo = record
    // WIN_CERTIFICATE header
    Offset: Int64;
    Length: Cardinal;
    Revision: Word;
    CertType: Word;
    DigestAlgorithm: string;
    SignedDigest: string;
    FileDigest: string;
    // 0 not known, 1 the digests are equal, 2 they differ (the file was changed after signing)
    DigestState: Integer;
    // the time the signer claims and the time of the countersignature or RFC 3161 token (empty when none)
    SigningTime: string;
    TimestampTime: string;
    // none, countersignature, RFC 3161
    TimestampKind: string;
    // the signature carries a second (nested) signature, usually SHA-256 next to SHA-1
    HasNested: Boolean;
  end;

  TAuthenticode = record
    HasTable: Boolean;
    TableOffset: Int64;
    TableSize: Int64;
    Signatures: TArray<TSignatureInfo>;
    // bytes of the file behind the certificate table (appended data)
    TrailingBytes: Int64;
    Certificates: TArray<TSignatureCert>;
    Notes: TArray<string>;
  end;

// ACertificates can be nil; AnalyzeAuthenticode only reads the file.
function AnalyzeAuthenticode(const AModel: TPeModel; const ACertificates: TArray<TSignatureCert>): TAuthenticode;
function DigestStateText(const AState: Integer): string;

implementation

uses
  System.Math, System.StrUtils, System.Hash, System.Generics.Collections, System.Generics.Defaults;

const
  OidSha1: array[0..6] of Byte = ($06, $05, $2B, $0E, $03, $02, $1A);
  OidSha256: array[0..10] of Byte = ($06, $09, $60, $86, $48, $01, $65, $03, $04, $02, $01);
  OidSha384: array[0..10] of Byte = ($06, $09, $60, $86, $48, $01, $65, $03, $04, $02, $02);
  OidSha512: array[0..10] of Byte = ($06, $09, $60, $86, $48, $01, $65, $03, $04, $02, $03);
  OidMd5: array[0..9] of Byte = ($06, $08, $2A, $86, $48, $86, $F7, $0D, $02, $05);
  // SPC_INDIRECT_DATA_OBJID 1.3.6.1.4.1.311.2.1.4
  OidIndirectData: array[0..11] of Byte = ($06, $0A, $2B, $06, $01, $04, $01, $82, $37, $02, $01, $04);
  // signingTime 1.2.840.113549.1.9.5
  OidSigningTime: array[0..10] of Byte = ($06, $09, $2A, $86, $48, $86, $F7, $0D, $01, $09, $05);
  // countersignature 1.2.840.113549.1.9.6
  OidCounterSignature: array[0..10] of Byte = ($06, $09, $2A, $86, $48, $86, $F7, $0D, $01, $09, $06);
  // Microsoft RFC 3161 timestamp 1.3.6.1.4.1.311.3.3.1
  OidMsTimestamp: array[0..11] of Byte = ($06, $0A, $2B, $06, $01, $04, $01, $82, $37, $03, $03, $01);
  // id-ct-TSTInfo 1.2.840.113549.1.9.16.1.4
  OidTstInfo: array[0..12] of Byte = ($06, $0B, $2A, $86, $48, $86, $F7, $0D, $01, $09, $10, $01, $04);
  // nested signature 1.3.6.1.4.1.311.2.4.1
  OidNested: array[0..11] of Byte = ($06, $0A, $2B, $06, $01, $04, $01, $82, $37, $02, $04, $01);

function DigestStateText(const AState: Integer): string;
begin
  case AState of
    1: Result := 'equal: the file is as it was signed';
    2: Result := 'different: the file was changed after it was signed';
  else
    Result := 'not compared';
  end;
end;

function HexOf(const ABytes: TBytes; const AFrom, ALength: Integer): string;
var
  I: Integer;
begin
  Result := '';
  for I := AFrom to AFrom + ALength - 1 do
    Result := Result + IntToHex(ABytes[I], 2);
  Result := LowerCase(Result);
end;

function FindPattern(const AData: TBytes; const APattern: array of Byte; const AFrom: Integer): Integer;
var
  P, I: Integer;
  LMatch: Boolean;
begin
  Result := -1;
  for P := Max(0, AFrom) to Length(AData) - Length(APattern) do
  begin
    if AData[P] <> APattern[0] then
      Continue;
    LMatch := True;
    for I := 1 to High(APattern) do
      if AData[P + I] <> APattern[I] then
      begin
        LMatch := False;
        Break;
      end;
    if LMatch then
      Exit(P);
  end;
end;

// "yymmddhhmmssZ" (UTCTime) or "yyyymmddhhmmssZ" (GeneralizedTime) as a readable UTC time.
function TimeText(const AData: TBytes; const AAt: Integer; const AGeneralized: Boolean): string;
var
  LText: string;
  LYear, LLength: Integer;
begin
  Result := '';
  if AGeneralized then
  begin
    // yyyymmddhhmmss[.fff]Z: time stamp authorities often add fractions of a second
    LLength := AData[AAt + 1];
    if (LLength < 15) or (LLength > 24) or (AAt + 2 + LLength > Length(AData)) then
      Exit;
    LText := TEncoding.ASCII.GetString(AData, AAt + 2, LLength);
    if LText[LLength] <> 'Z' then
      Exit;
    Result := Format('%s-%s-%s %s:%s:%s%s UTC', [Copy(LText, 1, 4), Copy(LText, 5, 2), Copy(LText, 7, 2),
      Copy(LText, 9, 2), Copy(LText, 11, 2), Copy(LText, 13, 2), IfThen(LLength > 15, Copy(LText, 15, LLength - 15), '')]);
  end
  else
  begin
    if AAt + 2 + 13 > Length(AData) then
      Exit;
    LText := TEncoding.ASCII.GetString(AData, AAt + 2, 13);
    if (Length(LText) < 13) or (LText[13] <> 'Z') then
      Exit;
    LYear := StrToIntDef(Copy(LText, 1, 2), -1);
    if LYear < 0 then
      Exit;
    LYear := IfThen(LYear >= 50, 1900 + LYear, 2000 + LYear);
    Result := Format('%d-%s-%s %s:%s:%s UTC', [LYear, Copy(LText, 3, 2), Copy(LText, 5, 2), Copy(LText, 7, 2),
      Copy(LText, 9, 2), Copy(LText, 11, 2)]);
  end;
end;

// The time that follows an object identifier: the SET after the OID holds a UTCTime or a GeneralizedTime.
function TimeAfter(const AData: TBytes; const AOidAt: Integer; const AOidLength: Integer): string;
var
  P, LLimit: Integer;
begin
  Result := '';
  P := AOidAt + AOidLength;
  LLimit := Min(Length(AData) - 2, P + 12);
  while P < LLimit do
  begin
    if (AData[P] = $17) and (AData[P + 1] = 13) then
      Exit(TimeText(AData, P, False))
    else if (AData[P] = $18) and (AData[P + 1] in [15..24]) then
      Exit(TimeText(AData, P, True));
    Inc(P);
  end;
end;

// The digest the signature promises: the DigestInfo inside the SpcIndirectData content.
procedure ReadSignedDigest(const ABlob: TBytes; var AInfo: TSignatureInfo);
type
  TAlgorithm = record
    Name: string;
    Length: Integer;
    Oid: TBytes;
  end;
var
  LStart, LAt, P, I: Integer;
  LAlgorithms: array[0..4] of TAlgorithm;
  LBest: Integer;
  LOidAt: Integer;

  procedure Setup(const AIndex: Integer; const AName: string; const ALength: Integer; const AOid: array of Byte);
  begin
    LAlgorithms[AIndex].Name := AName;
    LAlgorithms[AIndex].Length := ALength;
    SetLength(LAlgorithms[AIndex].Oid, System.Length(AOid));
    Move(AOid[0], LAlgorithms[AIndex].Oid[0], System.Length(AOid));
  end;

begin
  Setup(0, 'SHA-256', 32, OidSha256);
  Setup(1, 'SHA-1', 20, OidSha1);
  Setup(2, 'SHA-384', 48, OidSha384);
  Setup(3, 'SHA-512', 64, OidSha512);
  Setup(4, 'MD5', 16, OidMd5);
  LStart := FindPattern(ABlob, OidIndirectData, 0);
  if LStart < 0 then
    Exit;
  // the first algorithm identifier followed by an octet string of the matching length
  LBest := High(Integer);
  for I := 0 to High(LAlgorithms) do
  begin
    LAt := LStart + Length(OidIndirectData);
    while LAt >= 0 do
    begin
      LAt := FindPattern(ABlob, LAlgorithms[I].Oid, LAt);
      if (LAt < 0) or (LAt > LStart + 600) then
        Break;
      LOidAt := LAt;
      P := LAt + Length(LAlgorithms[I].Oid);
      // an optional NULL parameter
      if (P + 1 < Length(ABlob)) and (ABlob[P] = $05) and (ABlob[P + 1] = $00) then
        Inc(P, 2);
      if (P + 2 + LAlgorithms[I].Length <= Length(ABlob)) and (ABlob[P] = $04) and
        (ABlob[P + 1] = LAlgorithms[I].Length) then
      begin
        if LOidAt < LBest then
        begin
          LBest := LOidAt;
          AInfo.DigestAlgorithm := LAlgorithms[I].Name;
          AInfo.SignedDigest := HexOf(ABlob, P + 2, LAlgorithms[I].Length);
        end;
        Break;
      end;
      Inc(LAt);
    end;
  end;
end;

// The hash of the file as Authenticode defines it: everything except the checksum, the certificate table entry of
// the data directory and the certificate table itself.
function FileDigest(const AModel: TPeModel; const AAlgorithm: string): string;
var
  LBytes: TBytes;
  LChecksum, LDirEntry, LHeaders, LTableOffset, LTableSize, LEnd, LSumEnd: Int64;
  LOpt: Int64;
  LIs64: Boolean;
  LSections: TArray<TPeSection>;
  LSection: TPeSection;
  LSha1: THashSHA1;
  LSha2: THashSHA2;
  LMd5: THashMD5;
  LKind: Integer;

  procedure Feed(const AFrom, ATo: Int64);
  begin
    if (ATo <= AFrom) or (AFrom < 0) or (ATo > Length(LBytes)) then
      Exit;
    case LKind of
      0: LSha2.Update(LBytes[AFrom], Cardinal(ATo - AFrom));
      1: LSha1.Update(LBytes[AFrom], Cardinal(ATo - AFrom));
      2: LSha2.Update(LBytes[AFrom], Cardinal(ATo - AFrom));
      3: LSha2.Update(LBytes[AFrom], Cardinal(ATo - AFrom));
      4: LMd5.Update(LBytes[AFrom], Cardinal(ATo - AFrom));
    end;
  end;

begin
  Result := '';
  LBytes := AModel.Bytes;
  if (AModel.PeOffset < 0) or (AModel.Mapped) then
    Exit;
  LIs64 := AModel.Is64;
  LOpt := AModel.PeOffset + 24;
  LChecksum := LOpt + 64;
  LDirEntry := LOpt + IfThen(LIs64, 112, 96) + 4 * 8;
  LHeaders := AModel.SizeOfHeaders;
  if (LDirEntry + 8 > Length(LBytes)) or (LHeaders > Length(LBytes)) then
    Exit;
  LTableOffset := 0;
  LTableSize := 0;
  if AModel.DirCount > 4 then
  begin
    LTableOffset := AModel.DirRva[4];
    LTableSize := AModel.DirSize[4];
  end;
  if AAlgorithm = 'SHA-256' then
  begin
    LKind := 0;
    LSha2 := THashSHA2.Create(SHA256);
  end
  else if AAlgorithm = 'SHA-1' then
  begin
    LKind := 1;
    LSha1 := THashSHA1.Create;
  end
  else if AAlgorithm = 'SHA-384' then
  begin
    LKind := 2;
    LSha2 := THashSHA2.Create(SHA384);
  end
  else if AAlgorithm = 'SHA-512' then
  begin
    LKind := 3;
    LSha2 := THashSHA2.Create(SHA512);
  end
  else if AAlgorithm = 'MD5' then
  begin
    LKind := 4;
    LMd5 := THashMD5.Create;
  end
  else
    Exit;
  Feed(0, LChecksum);
  Feed(LChecksum + 4, LDirEntry);
  Feed(LDirEntry + 8, LHeaders);
  // the sections in the order of their raw data
  LSections := Copy(AModel.Sections);
  TArray.Sort<TPeSection>(LSections, TComparer<TPeSection>.Construct(
    function(const A, B: TPeSection): Integer
    begin
      Result := CompareValue(Int64(A.RawPointer), Int64(B.RawPointer));
    end));
  LSumEnd := LHeaders;
  for LSection in LSections do
    if LSection.RawSize > 0 then
    begin
      LEnd := Min(Int64(LSection.RawPointer) + LSection.RawSize, Int64(Length(LBytes)));
      Feed(LSection.RawPointer, LEnd);
      LSumEnd := Max(LSumEnd, LEnd);
    end;
  // data behind the last section, except the certificate table
  if LSumEnd < Length(LBytes) then
  begin
    if (LTableOffset > 0) and (LTableSize > 0) and (LTableOffset >= LSumEnd) then
    begin
      Feed(LSumEnd, LTableOffset);
      Feed(LTableOffset + LTableSize, Length(LBytes));
    end
    else
      Feed(LSumEnd, Length(LBytes));
  end;
  case LKind of
    0, 2, 3: Result := LowerCase(LSha2.HashAsString);
    1: Result := LowerCase(LSha1.HashAsString);
    4: Result := LowerCase(LMd5.HashAsString);
  end;
end;

function AnalyzeAuthenticode(const AModel: TPeModel; const ACertificates: TArray<TSignatureCert>): TAuthenticode;
var
  LBytes: TBytes;
  LPos, LEnd, LLength: Int64;
  LInfo: TSignatureInfo;
  LList: TList<TSignatureInfo>;
  LBlob: TBytes;
  LAt, LAtCounter, LAtMs, LAtTst, LCount: Integer;
  LNotes: TList<string>;
begin
  Result := Default(TAuthenticode);
  Result.Certificates := ACertificates;
  if (AModel = nil) or not AModel.Valid or AModel.Mapped or (AModel.DirCount < 5) then
    Exit;
  LBytes := AModel.Bytes;
  Result.TableOffset := AModel.DirRva[4];
  Result.TableSize := AModel.DirSize[4];
  if (Result.TableOffset <= 0) or (Result.TableSize < 8) then
    Exit;
  Result.HasTable := True;
  LList := TList<TSignatureInfo>.Create;
  LNotes := TList<string>.Create;
  try
    LEnd := Min(Result.TableOffset + Result.TableSize, Int64(Length(LBytes)));
    if Result.TableOffset + Result.TableSize > Length(LBytes) then
      LNotes.Add('The certificate table reaches beyond the end of the file');
    LPos := Result.TableOffset;
    while LPos + 8 <= LEnd do
    begin
      LInfo := Default(TSignatureInfo);
      LInfo.Offset := LPos;
      Move(LBytes[LPos], LInfo.Length, 4);
      Move(LBytes[LPos + 4], LInfo.Revision, 2);
      Move(LBytes[LPos + 6], LInfo.CertType, 2);
      LLength := LInfo.Length;
      if (LLength < 8) or (LPos + LLength > LEnd + 7) then
      begin
        LNotes.Add(Format('The certificate entry at 0x%x has the length %d, which does not fit the table', [LPos, LLength]));
        Break;
      end;
      if LInfo.CertType = 2 then
      begin
        LCount := Integer(Min(LLength - 8, Int64(Length(LBytes)) - LPos - 8));
        SetLength(LBlob, LCount);
        if LCount > 0 then
          Move(LBytes[LPos + 8], LBlob[0], LCount);
        ReadSignedDigest(LBlob, LInfo);
        if LInfo.DigestAlgorithm <> '' then
        begin
          LInfo.FileDigest := FileDigest(AModel, LInfo.DigestAlgorithm);
          if LInfo.FileDigest <> '' then
            LInfo.DigestState := IfThen(SameText(LInfo.FileDigest, LInfo.SignedDigest), 1, 2);
        end;
        // the times: the first signing time belongs to the signer (when it has one), a later one to the time stamp
        LAt := FindPattern(LBlob, OidSigningTime, 0);
        if LAt >= 0 then
          LInfo.SigningTime := TimeAfter(LBlob, LAt, Length(OidSigningTime));
        LAtCounter := FindPattern(LBlob, OidCounterSignature, 0);
        LAtMs := FindPattern(LBlob, OidMsTimestamp, 0);
        LAtTst := FindPattern(LBlob, OidTstInfo, 0);
        LInfo.TimestampKind := 'none';
        if LAtTst >= 0 then
        begin
          LInfo.TimestampKind := 'RFC 3161 time stamp token';
          // the generation time is the first GeneralizedTime after the token type
          LAt := LAtTst + Length(OidTstInfo);
          while LAt < Min(Length(LBlob) - 2, LAtTst + 400) do
          begin
            if (LBlob[LAt] = $18) and (LBlob[LAt + 1] in [15..24]) then
            begin
              LInfo.TimestampTime := TimeText(LBlob, LAt, True);
              Break;
            end;
            Inc(LAt);
          end;
        end
        else if (LAtMs >= 0) or (LAtCounter >= 0) then
        begin
          LInfo.TimestampKind := 'countersignature';
          if LAtCounter >= 0 then
          begin
            LAt := FindPattern(LBlob, OidSigningTime, LAtCounter);
            if LAt >= 0 then
              LInfo.TimestampTime := TimeAfter(LBlob, LAt, Length(OidSigningTime));
          end;
        end;
        // the first signing time attribute often is the one of the countersignature: then it is the time stamp, and the
        // signer did not claim a time of its own
        if (LInfo.SigningTime <> '') and (LInfo.SigningTime = LInfo.TimestampTime) then
          LInfo.SigningTime := '';
        LInfo.HasNested := FindPattern(LBlob, OidNested, 0) >= 0;
      end
      else
        LNotes.Add(Format('The certificate entry at 0x%x has the type 0x%x (not PKCS #7 signed data)', [LPos, LInfo.CertType]));
      LList.Add(LInfo);
      // the entries are padded to 8 bytes
      Inc(LPos, (LLength + 7) and not Int64(7));
    end;
    Result.Signatures := LList.ToArray;
    Result.TrailingBytes := Max(0, Int64(Length(LBytes)) - (Result.TableOffset + Result.TableSize));
    if Result.TrailingBytes > 0 then
      LNotes.Add(Format('%d byte(s) follow the certificate table: data appended behind the signature (it changes the digest, so the signature no longer matches)',
        [Result.TrailingBytes]));
    for LInfo in Result.Signatures do
    begin
      if LInfo.DigestState = 2 then
        LNotes.Add('The digest in the signature differs from the file: it was changed after signing');
      if LInfo.HasNested then
        LNotes.Add('Dual signature: a second signature (usually SHA-256) is nested in the first');
    end;
    if Length(Result.Signatures) > 1 then
      LNotes.Add(Format('%d signatures in the certificate table', [Length(Result.Signatures)]));
    Result.Notes := LNotes.ToArray;
  finally
    LNotes.Free;
    LList.Free;
  end;
end;

end.
