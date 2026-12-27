// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSecurity;

// Adds what Windows itself says about the Authenticode signature of a file to the
// Security node of a parsed PE: verdict, signer, issuer, validity and thumbprint.

interface

uses
  System.Classes, NativeLens.PeTree, NativeLens.PeAuthenticode;

procedure AddSignatureDetails(const AModel: TPeModel; const APath: string);
// Revocation list (CRL) and authority information (OCSP, issuer) addresses of the certificate that signed an
// embedded Authenticode signature; both lists stay empty without one.
procedure SignerUrls(const APath: string; const ACrl, AAuthority: TStrings);
// The certificates inside an embedded signature (signer, intermediates, root, time stamp authority).
function SignatureCertificates(const APath: string): TArray<TSignatureCert>;

implementation

uses
  Winapi.Windows, System.SysUtils, System.TypInfo, System.Math, System.StrUtils, System.Generics.Collections,
  NativeProcesses.Signatures, NativeLens.WinImageCheck;

type
  // the parts of the CryptoAPI structures this unit reads (x64 and x86 layout as in wincrypt.h)
  TCryptBlob = record
    cbData: DWORD;
    pbData: PByte;
  end;

  TCryptBitBlob = record
    cbData: DWORD;
    pbData: PByte;
    cUnusedBits: DWORD;
  end;

  TCryptAlgorithm = record
    pszObjId: PAnsiChar;
    Parameters: TCryptBlob;
  end;

  PCertExt = ^TCertExt;
  TCertExt = record
    pszObjId: PAnsiChar;
    fCritical: BOOL;
    Value: TCryptBlob;
  end;

  PCertInfoRec = ^TCertInfoRec;
  TCertInfoRec = record
    dwVersion: DWORD;
    SerialNumber: TCryptBlob;
    SignatureAlgorithm: TCryptAlgorithm;
    Issuer: TCryptBlob;
    NotBefore: TFileTime;
    NotAfter: TFileTime;
    Subject: TCryptBlob;
    SubjectAlgorithm: TCryptAlgorithm;
    SubjectPublicKey: TCryptBitBlob;
    IssuerUniqueId: TCryptBitBlob;
    SubjectUniqueId: TCryptBitBlob;
    cExtension: DWORD;
    rgExtension: PCertExt;
  end;

  PCertContextRec = ^TCertContextRec;
  TCertContextRec = record
    dwCertEncodingType: DWORD;
    pbCertEncoded: PByte;
    cbCertEncoded: DWORD;
    pCertInfo: PCertInfoRec;
    hCertStore: Pointer;
  end;

function CryptQueryObjectApi(AObjectType: DWORD; AObject: Pointer; AContentTypes, AFormatTypes, AFlags: DWORD;
  AEncoding, AContentType, AFormatType: PDWORD; AStore, AMessage: PPointer; AContext: PPointer): BOOL; stdcall;
  external 'crypt32.dll' name 'CryptQueryObject';
function CryptMsgGetParamApi(AMessage: Pointer; AParamType, AIndex: DWORD; AData: Pointer; ASize: PDWORD): BOOL; stdcall;
  external 'crypt32.dll' name 'CryptMsgGetParam';
function CryptMsgCloseApi(AMessage: Pointer): BOOL; stdcall; external 'crypt32.dll' name 'CryptMsgClose';
function CertGetSubjectApi(AStore: Pointer; AEncoding: DWORD; ACertId: Pointer): Pointer; stdcall;
  external 'crypt32.dll' name 'CertGetSubjectCertificateFromStore';
function CertCloseStoreApi(AStore: Pointer; AFlags: DWORD): BOOL; stdcall; external 'crypt32.dll' name 'CertCloseStore';
function CertFreeContextApi(AContext: Pointer): BOOL; stdcall; external 'crypt32.dll' name 'CertFreeCertificateContext';
function CertEnumApi(AStore: Pointer; APrevious: Pointer): Pointer; stdcall;
  external 'crypt32.dll' name 'CertEnumCertificatesInStore';
function CertNameApi(AContext: Pointer; AType, AFlags: DWORD; ATypePara: Pointer; AName: PWideChar;
  ASize: DWORD): DWORD; stdcall; external 'crypt32.dll' name 'CertGetNameStringW';
function CertPropertyApi(AContext: Pointer; AProperty: DWORD; AData: Pointer; ASize: PDWORD): BOOL; stdcall;
  external 'crypt32.dll' name 'CertGetCertificateContextProperty';

const
  QueryObjectFile = 1;
  QueryContentPkcs7SignedEmbed = $400;
  QueryFormatBinary = 2;
  MsgSignerCertInfoParam = 7;
  EncodingX509 = 1;
  EncodingPkcs7 = $10000;
  OidCrlDistribution = '2.5.29.31';
  CertNameSimpleDisplay = 4;
  CertNameIssuerFlag = 1;
  CertSha1HashProperty = 3;
  OidAuthorityInfo = '1.3.6.1.5.5.7.1.1';

// Every http(s) and ldap address inside the raw bytes of a certificate extension.
procedure CollectUrls(const AData: PByte; const ASize: Integer; const AUrls: TStrings);
var
  I, J: Integer;
  LText: string;
  LAnsi: AnsiString;

  function Starts(const APrefix: AnsiString): Boolean;
  var
    K: Integer;
  begin
    Result := I + Length(APrefix) <= ASize;
    if Result then
      for K := 1 to Length(APrefix) do
        if AnsiChar(AData[I + K - 1]) <> APrefix[K] then
          Exit(False);
  end;

begin
  I := 0;
  while I < ASize do
  begin
    if Starts('http://') or Starts('https://') or Starts('ldap://') then
    begin
      J := I;
      while (J < ASize) and (AData[J] >= $21) and (AData[J] <= $7E) do
        Inc(J);
      // a GeneralName uniformResourceIdentifier is [6] IA5String: tag 86 and the length stand right before
      // the text, which cuts off the bytes of the next element that are printable by chance ("...crl0N")
      if (I >= 2) and (AData[I - 2] = $86) and (I + AData[I - 1] <= J) then
        J := I + AData[I - 1]
      else if (I >= 3) and (AData[I - 3] = $86) and (AData[I - 2] = $81) and (I + AData[I - 1] <= J) then
        J := I + AData[I - 1];
      SetString(LAnsi, PAnsiChar(AData + I), J - I);
      LText := string(LAnsi);
      if AUrls.IndexOf(LText) < 0 then
        AUrls.Add(LText);
      I := J;
    end
    else
      Inc(I);
  end;
end;

procedure SignerUrls(const APath: string; const ACrl, AAuthority: TStrings);
var
  LStore, LMessage, LCert: Pointer;
  LEncoding, LContent, LFormat, LSize: DWORD;
  LInfo: Pointer;
  LContext: PCertContextRec;
  LExtension: PCertExt;
  LOid: string;
  I: Integer;
begin
  LStore := nil;
  LMessage := nil;
  LCert := nil;
  if not CryptQueryObjectApi(QueryObjectFile, PWideChar(APath), QueryContentPkcs7SignedEmbed, QueryFormatBinary, 0,
    @LEncoding, @LContent, @LFormat, @LStore, @LMessage, nil) then
    Exit;
  try
    LSize := 0;
    if not CryptMsgGetParamApi(LMessage, MsgSignerCertInfoParam, 0, nil, @LSize) or (LSize = 0) then
      Exit;
    GetMem(LInfo, LSize);
    try
      if not CryptMsgGetParamApi(LMessage, MsgSignerCertInfoParam, 0, LInfo, @LSize) then
        Exit;
      LCert := CertGetSubjectApi(LStore, EncodingX509 or EncodingPkcs7, LInfo);
      if LCert = nil then
        Exit;
      LContext := PCertContextRec(LCert);
      LExtension := LContext.pCertInfo.rgExtension;
      for I := 0 to Integer(LContext.pCertInfo.cExtension) - 1 do
      begin
        LOid := string(AnsiString(LExtension.pszObjId));
        if LOid = OidCrlDistribution then
          CollectUrls(LExtension.Value.pbData, Integer(LExtension.Value.cbData), ACrl)
        else if LOid = OidAuthorityInfo then
          CollectUrls(LExtension.Value.pbData, Integer(LExtension.Value.cbData), AAuthority);
        Inc(LExtension);
      end;
    finally
      FreeMem(LInfo);
      if LCert <> nil then
        CertFreeContextApi(LCert);
    end;
  finally
    if LMessage <> nil then
      CryptMsgCloseApi(LMessage);
    if LStore <> nil then
      CertCloseStoreApi(LStore, 0);
  end;
end;

function ContextName(const AContext: Pointer; const AIssuer: Boolean): string;
var
  LSize: DWORD;
begin
  Result := '';
  LSize := CertNameApi(AContext, CertNameSimpleDisplay, IfThen(AIssuer, CertNameIssuerFlag, 0), nil, nil, 0);
  if LSize <= 1 then
    Exit;
  SetLength(Result, LSize - 1);
  CertNameApi(AContext, CertNameSimpleDisplay, IfThen(AIssuer, CertNameIssuerFlag, 0), nil, PWideChar(Result), LSize);
end;

function ContextThumbprint(const AContext: Pointer): string;
var
  LSize: DWORD;
  LHash: TBytes;
  I: Integer;
begin
  Result := '';
  LSize := 0;
  if not CertPropertyApi(AContext, CertSha1HashProperty, nil, @LSize) or (LSize = 0) then
    Exit;
  SetLength(LHash, LSize);
  if not CertPropertyApi(AContext, CertSha1HashProperty, @LHash[0], @LSize) then
    Exit;
  for I := 0 to Integer(LSize) - 1 do
    Result := Result + IntToHex(LHash[I], 2);
  Result := LowerCase(Result);
end;

function FileTimeText(const AFileTime: TFileTime): string; forward;

function SignatureCertificates(const APath: string): TArray<TSignatureCert>;
var
  LStore, LMessage, LSigner, LContext: Pointer;
  LEncoding, LContent, LFormat, LSize: DWORD;
  LInfo: Pointer;
  LSignerThumbprint: string;
  LCert: TSignatureCert;
  LRec: PCertContextRec;
  I: Integer;
  LList: TList<TSignatureCert>;
begin
  Result := nil;
  LStore := nil;
  LMessage := nil;
  LSigner := nil;
  LInfo := nil;
  if not CryptQueryObjectApi(QueryObjectFile, PWideChar(APath), QueryContentPkcs7SignedEmbed, QueryFormatBinary, 0,
    @LEncoding, @LContent, @LFormat, @LStore, @LMessage, nil) then
    Exit;
  LList := TList<TSignatureCert>.Create;
  try
    // the certificate that signed the file
    LSignerThumbprint := '';
    LSize := 0;
    if CryptMsgGetParamApi(LMessage, MsgSignerCertInfoParam, 0, nil, @LSize) and (LSize > 0) then
    begin
      GetMem(LInfo, LSize);
      try
        if CryptMsgGetParamApi(LMessage, MsgSignerCertInfoParam, 0, LInfo, @LSize) then
        begin
          LSigner := CertGetSubjectApi(LStore, EncodingX509 or EncodingPkcs7, LInfo);
          if LSigner <> nil then
          begin
            LSignerThumbprint := ContextThumbprint(LSigner);
            CertFreeContextApi(LSigner);
          end;
        end;
      finally
        FreeMem(LInfo);
      end;
    end;
    LContext := CertEnumApi(LStore, nil);
    while LContext <> nil do
    begin
      LRec := PCertContextRec(LContext);
      LCert := Default(TSignatureCert);
      LCert.Subject := ContextName(LContext, False);
      LCert.Issuer := ContextName(LContext, True);
      LCert.NotBefore := FileTimeText(LRec.pCertInfo.NotBefore);
      LCert.NotAfter := FileTimeText(LRec.pCertInfo.NotAfter);
      LCert.Thumbprint := ContextThumbprint(LContext);
      // the serial number is stored with the least significant byte first
      for I := Integer(LRec.pCertInfo.SerialNumber.cbData) - 1 downto 0 do
        LCert.Serial := LCert.Serial + IntToHex(PByte(NativeUInt(LRec.pCertInfo.SerialNumber.pbData) + NativeUInt(I))^, 2);
      LCert.SelfSigned := (LCert.Subject <> '') and (LCert.Subject = LCert.Issuer);
      LCert.IsSigner := (LSignerThumbprint <> '') and (LCert.Thumbprint = LSignerThumbprint);
      LList.Add(LCert);
      // the enumeration releases the previous context itself
      LContext := CertEnumApi(LStore, LContext);
    end;
    Result := LList.ToArray;
  finally
    LList.Free;
    if LMessage <> nil then
      CryptMsgCloseApi(LMessage);
    if LStore <> nil then
      CertCloseStoreApi(LStore, 0);
  end;
end;

function FileTimeText(const AFileTime: TFileTime): string;
var
  LSystem: TSystemTime;
begin
  Result := '';
  if (AFileTime.dwLowDateTime = 0) and (AFileTime.dwHighDateTime = 0) then
    Exit;
  if FileTimeToSystemTime(AFileTime, LSystem) then
    Result := Format('%.4d-%.2d-%.2d %.2d:%.2d UTC', [LSystem.wYear, LSystem.wMonth, LSystem.wDay,
      LSystem.wHour, LSystem.wMinute]);
end;

// The certificate table, the digest the signature promises against the digest of the file, the times, appended data
// and the certificates inside the signature (see NativeLens.PeAuthenticode).
procedure AddAuthenticodeNode(const AModel: TPeModel; const APath: string; const ASecurity: TPeNode);
var
  LCerts: TArray<TSignatureCert>;
  LAuth: TAuthenticode;
  LNode, LList: TPeNode;
  LInfo: TSignatureInfo;
  LCert: TSignatureCert;
  LNote, LRole, LPrefix: string;
  I: Integer;
begin
  LCerts := nil;
  if (APath <> '') and FileExists(APath) then
    try
      LCerts := SignatureCertificates(APath);
    except
      // the certificates are an extra
    end;
  LAuth := AnalyzeAuthenticode(AModel, LCerts);
  if not LAuth.HasTable then
    Exit;
  LNode := ASecurity.AddChild('Authenticode details');
  LNode.AddField('Certificate table', LAuth.TableOffset, Integer(Min(LAuth.TableSize, Int64(MaxInt))),
    Format('offset 0x%x, %d bytes', [LAuth.TableOffset, LAuth.TableSize]), 'WIN_CERTIFICATE entries, outside the sections');
  for I := 0 to High(LAuth.Signatures) do
  begin
    LInfo := LAuth.Signatures[I];
    LPrefix := IfThen(Length(LAuth.Signatures) > 1, Format('Signature %d: ', [I + 1]), '');
    LNode.AddField(LPrefix + 'Entry', LInfo.Offset, 8, Format('%d bytes, revision 0x%x, type 0x%x', [LInfo.Length,
      LInfo.Revision, LInfo.CertType]), IfThen(LInfo.CertType = 2, 'PKCS #7 signed data', 'not PKCS #7 signed data'));
    if LInfo.DigestAlgorithm <> '' then
    begin
      LNode.AddField(LPrefix + 'Digest algorithm', -1, 0, LInfo.DigestAlgorithm, '');
      LNode.AddField(LPrefix + 'Digest in the signature', -1, 0, LInfo.SignedDigest, 'what the signer signed');
      if LInfo.FileDigest <> '' then
        LNode.AddField(LPrefix + 'Digest of the file', -1, 0, LInfo.FileDigest, 'calculated now, as Authenticode defines it');
      LNode.AddField(LPrefix + 'Digest check', -1, 0, DigestStateText(LInfo.DigestState), '');
    end;
    if LInfo.SigningTime <> '' then
      LNode.AddField(LPrefix + 'Signing time', -1, 0, LInfo.SigningTime, 'claimed by the signer');
    LNode.AddField(LPrefix + 'Time stamp', -1, 0, LInfo.TimestampKind +
      IfThen(LInfo.TimestampTime <> '', ': ' + LInfo.TimestampTime, ''),
      IfThen(LInfo.TimestampKind = 'none', 'the signature ends with the certificate validity', 'proves when the file was signed'));
    if LInfo.HasNested then
      LNode.AddField(LPrefix + 'Nested signature', -1, 0, 'yes', 'dual signature, usually SHA-1 and SHA-256');
  end;
  for LNote in LAuth.Notes do
    LNode.AddField('Note', -1, 0, LNote, '');
  if LAuth.TrailingBytes > 0 then
    LNode.AddField('Data behind the table', LAuth.TableOffset + LAuth.TableSize, 0,
      Format('%d bytes', [LAuth.TrailingBytes]), 'appended after signing');
  if Length(LAuth.Certificates) > 0 then
  begin
    LList := LNode.AddChild(Format('Certificates in the signature (%d)', [Length(LAuth.Certificates)]));
    for LCert in LAuth.Certificates do
    begin
      if LCert.IsSigner then
        LRole := 'signer'
      else if LCert.SelfSigned then
        LRole := 'root'
      else
        LRole := 'other (intermediate or time stamp)';
      LList.AddField(LRole, -1, 0, LCert.Subject, Format('issued by %s; valid %s to %s; serial %s; SHA-1 %s',
        [LCert.Issuer, LCert.NotBefore, LCert.NotAfter, LCert.Serial, LCert.Thumbprint]));
    end;
  end;
  // a changed file is the finding that matters
  for LInfo in LAuth.Signatures do
    if LInfo.DigestState = 2 then
      LNode.Severity := psSuspicious;
  if (LNode.Severity <> psSuspicious) and ((LAuth.TrailingBytes > 0) or (Length(LAuth.Notes) > 0)) then
    LNode.Severity := psWarning;
end;

// Windows' own answer to "is this a loadable image": mapped as an image section, nothing run (see
// NativeLens.WinImageCheck). Added to the Analysis node; a refusal makes the node a warning.
procedure AddWindowsImageNote(const AModel: TPeModel; const APath: string);
var
  LCheck: TWinImageCheck;
  LNode, LChild: TPeNode;
begin
  if (AModel = nil) or (AModel.Root = nil) or AModel.Mapped or (APath = '') then
    Exit;
  LCheck := CheckWindowsImage(APath);
  if not LCheck.Done then
    Exit;
  LNode := nil;
  for LChild in AModel.Root.Children do
    if LChild.Title = 'Analysis' then
      LNode := LChild;
  if LNode = nil then
    LNode := AModel.Root.AddChild('Analysis');
  if LCheck.Mapped then
    LNode.AddField('Windows image check', -1, 0, 'accepted', LCheck.Text)
  else
  begin
    LNode.AddField('Windows image check', -1, 0, Format('refused (error %d)', [LCheck.Error]), LCheck.Text);
    if LNode.Severity < psWarning then
      LNode.Severity := psWarning;
  end;
end;

procedure AddSignatureDetails(const AModel: TPeModel; const APath: string);
var
  LSecurity, LNode: TPeNode;
  LChild: TPeNode;
  LInspector: TNativeSignatureInspector;
  LReport: TNativeSignatureReport;
  I: Integer;
  LCrl, LAuthority: TStringList;
begin
  if (AModel = nil) or (AModel.Root = nil) then
    Exit;
  AddWindowsImageNote(AModel, APath);
  LSecurity := nil;
  for LChild in AModel.Root.Children do
    if Pos('Security', LChild.Title) = 1 then
      LSecurity := LChild;
  if LSecurity <> nil then
    AddAuthenticodeNode(AModel, APath, LSecurity);
  try
    LInspector := TNativeSignatureInspector.Create;
    try
      LReport := LInspector.InspectFile(APath);
    finally
      LInspector.Free;
    end;
  except
    Exit;
  end;
  if (LSecurity = nil) and (Length(LReport.Attempts) = 0) then
    Exit;
  if LSecurity = nil then
    LSecurity := AModel.Root.AddChild('Security (signature check)');
  LNode := LSecurity.AddChild('Windows signature check');
  LNode.AddField('Verdict', -1, 0, GetEnumName(TypeInfo(TNativeSignatureVerdict), Ord(LReport.Verdict)),
    'result of WinVerifyTrust for the selected policy');
  LNode.AddField('Presence', -1, 0, GetEnumName(TypeInfo(TNativeSignaturePresence), Ord(LReport.Presence)), '');
  if LReport.CatalogSearched then
    LNode.AddField('Catalog searched', -1, 0, 'yes', 'the file may be signed through a catalog');
  for I := 0 to High(LReport.Attempts) do
    if LReport.Attempts[I].Signer.Available then
    begin
      LNode.AddField('Subject', -1, 0, LReport.Attempts[I].Signer.Subject, '');
      LNode.AddField('Issuer', -1, 0, LReport.Attempts[I].Signer.Issuer, '');
      LNode.AddField('Valid from', -1, 0, FileTimeText(LReport.Attempts[I].Signer.CertificateNotBefore), '');
      LNode.AddField('Valid until', -1, 0, FileTimeText(LReport.Attempts[I].Signer.CertificateNotAfter), '');
      LNode.AddField('Certificate SHA-256', -1, 0, LReport.Attempts[I].Signer.CertificateSha256, '');
      if LReport.Attempts[I].CatalogPath <> '' then
        LNode.AddField('Catalog file', -1, 0, LReport.Attempts[I].CatalogPath, '');
      Break;
    end;
  LCrl := TStringList.Create;
  LAuthority := TStringList.Create;
  try
    try
      SignerUrls(APath, LCrl, LAuthority);
    except
      // an unreadable signature has no addresses to show
    end;
    for I := 0 to LCrl.Count - 1 do
      LNode.AddField('Revocation list (CRL)', -1, 0, LCrl[I], 'from the signing certificate');
    for I := 0 to LAuthority.Count - 1 do
      LNode.AddField('Authority information', -1, 0, LAuthority[I], 'OCSP responder or issuer certificate');
  finally
    LCrl.Free;
    LAuthority.Free;
  end;
  if LReport.Verdict <> TNativeSignatureVerdict.Trusted then
    LNode.Severity := psWarning;
end;

end.
