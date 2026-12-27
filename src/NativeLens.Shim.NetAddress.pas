unit NativeLens.Shim.NetAddress;

{$B-}

interface

uses Winapi.Windows;

type
  TNetSockAddrBuffer = array[0..127] of Byte;

function NetCanonicalHost(const AHost: string): string;
function NetNumericFamily(const AHost: string): Integer;
function NetSockAddress(AAddress: Pointer; ALength: Integer; out AHost: string; out APort: Word): Boolean;
function NetRewriteSockAddress(AAddress: Pointer; ALength: Integer; const AHost: string; APort: Word;
  out ABuffer: TNetSockAddrBuffer): Boolean;

implementation

uses System.SysUtils;

type
  PNetSockAddr4 = ^TNetSockAddr4;
  TNetSockAddr4 = packed record
    Family, Port: Word;
    Address: array[0..3] of Byte;
    Reserved: array[0..7] of Byte;
  end;
  PNetSockAddr6 = ^TNetSockAddr6;
  TNetSockAddr6 = packed record
    Family, Port: Word;
    Flow: Cardinal;
    Address: array[0..15] of Byte;
    Scope: Cardinal;
  end;

const
  NetAFInet = 2;
  NetAFInet6 = 23;

function NativeInetPtonW(Family: Integer; AddressString: PWideChar; AddressBuffer: Pointer): Integer;
  stdcall; external 'ws2_32.dll' name 'InetPtonW';
function NativeInetNtopW(Family: Integer; AddressBuffer: Pointer; StringBuffer: PWideChar;
  StringBufferSize: NativeUInt): PWideChar; stdcall; external 'ws2_32.dll' name 'InetNtopW';

function NetNumericFamily(const AHost: string): Integer;
var B: array[0..15] of Byte;
begin
  Result := 0;
  if AHost = '' then Exit;
  if NativeInetPtonW(NetAFInet, PWideChar(AHost), @B[0]) = 1 then Exit(NetAFInet);
  if NativeInetPtonW(NetAFInet6, PWideChar(AHost), @B[0]) = 1 then Exit(NetAFInet6);
end;

function NetCanonicalHost(const AHost: string): string;
var I, LabelLength, Family: Integer; B: array[0..15] of Byte; Text: array[0..64] of WideChar;
    S: string;
begin
  S := LowerCase(AHost);
  if (Length(S) = 0) or (Length(S) > 253) or (S[1] = '.') or (S[Length(S)] = '.') then
    raise EArgumentException.Create('Invalid network hostname');
  Family := NetNumericFamily(S);
  if Family <> 0 then
  begin
    if NativeInetPtonW(Family, PWideChar(S), @B[0]) <> 1 then
      raise EArgumentException.Create('Invalid IP literal');
    if NativeInetNtopW(Family, @B[0], @Text[0], Length(Text)) = nil then
      raise EArgumentException.Create('IP address normalization failed');
    Exit(LowerCase(string(PWideChar(@Text[0]))));
  end;
  if Pos(':', S) > 0 then raise EArgumentException.Create('Invalid IPv6 literal');
  LabelLength := 0;
  for I := 1 to Length(S) do
  begin
    if S[I] = '.' then
    begin
      if (LabelLength = 0) or (LabelLength > 63) or (S[I - 1] = '-') then
        raise EArgumentException.Create('Invalid DNS label');
      LabelLength := 0;
    end
    else
    begin
      if not CharInSet(S[I], ['a'..'z','0'..'9','-']) then
        raise EArgumentException.Create('Only ASCII/Punycode hostnames are supported');
      if (LabelLength = 0) and (S[I] = '-') then
        raise EArgumentException.Create('Invalid DNS label');
      Inc(LabelLength);
    end;
  end;
  if (LabelLength = 0) or (LabelLength > 63) or (S[Length(S)] = '-') then
    raise EArgumentException.Create('Invalid DNS label');
  Result := S;
end;

function SwapPort(P: Word): Word;
begin
  Result := (P shr 8) or (P shl 8);
end;

function NetSockAddress(AAddress: Pointer; ALength: Integer; out AHost: string; out APort: Word): Boolean;
var Family: Word; Text: array[0..64] of WideChar; Addr: Pointer;
begin
  Result := False;
  AHost := '';
  APort := 0;
  if (AAddress = nil) or (ALength < 16) or (ALength > SizeOf(TNetSockAddrBuffer)) then Exit;
  Family := PNetSockAddr4(AAddress)^.Family;
  if Family = NetAFInet then
  begin
    APort := SwapPort(PNetSockAddr4(AAddress)^.Port);
    Addr := @PNetSockAddr4(AAddress)^.Address[0];
  end
  else if (Family = NetAFInet6) and (ALength >= SizeOf(TNetSockAddr6)) then
  begin
    APort := SwapPort(PNetSockAddr6(AAddress)^.Port);
    Addr := @PNetSockAddr6(AAddress)^.Address[0];
  end
  else Exit;
  if NativeInetNtopW(Family, Addr, @Text[0], Length(Text)) = nil then Exit;
  AHost := LowerCase(string(PWideChar(@Text[0])));
  Result := True;
end;

function NetRewriteSockAddress(AAddress: Pointer; ALength: Integer; const AHost: string; APort: Word;
  out ABuffer: TNetSockAddrBuffer): Boolean;
var Family: Word; Addr: Pointer;
begin
  Result := False;
  if (AAddress = nil) or (ALength < 16) or (ALength > SizeOf(ABuffer)) or (APort = 0) then Exit;
  Family := PNetSockAddr4(AAddress)^.Family;
  if (Family <> NetAFInet) and (Family <> NetAFInet6) then Exit;
  if (Family = NetAFInet6) and ((ALength < SizeOf(TNetSockAddr6)) or
     (PNetSockAddr6(AAddress)^.Scope <> 0)) then Exit;
  if NetNumericFamily(AHost) <> Family then Exit;
  FillChar(ABuffer, SizeOf(ABuffer), 0);
  Move(PByte(AAddress)^, ABuffer[0], ALength);
  if Family = NetAFInet then
  begin
    PNetSockAddr4(@ABuffer[0])^.Port := SwapPort(APort);
    Addr := @PNetSockAddr4(@ABuffer[0])^.Address[0];
  end
  else
  begin
    PNetSockAddr6(@ABuffer[0])^.Port := SwapPort(APort);
    Addr := @PNetSockAddr6(@ABuffer[0])^.Address[0];
  end;
  Result := NativeInetPtonW(Family, PWideChar(AHost), Addr) = 1;
  if Result and (Family = NetAFInet6) then
    Result := not ((PNetSockAddr6(@ABuffer[0])^.Address[0] = $FE) and
      ((PNetSockAddr6(@ABuffer[0])^.Address[1] and $C0) = $80));
end;

end.
