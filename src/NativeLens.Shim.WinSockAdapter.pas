unit NativeLens.Shim.WinSockAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimGetAddrInfoA(pNodeName, pServiceName: PAnsiChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall;
function ShimGetAddrInfoW(pNodeName, pServiceName: PWideChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall;
function ShimGetHostByName(Name: PAnsiChar): Pointer; stdcall;
function ShimConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer): Integer; stdcall;
function ShimWSAConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer;
  ACallerData, ACalleeData, ASQOS, AGQOS: Pointer): Integer; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime, NativeLens.Shim.NetAddress;

const
  NetSocketError = -1;
  NetWSAEAccess = 10013;
  NetWSAEInvalid = 10022;
  NetWSAEWouldBlock = 10035;
  NetWSAEInProgress = 10036;
  NetWSANoRecovery = 11003;
  NetAICanonName = $2;

function NativeGetAddrInfoA(pNodeName, pServiceName: PAnsiChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall; external 'ws2_32.dll' name 'getaddrinfo';
function NativeGetAddrInfoW(pNodeName, pServiceName: PWideChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall; external 'ws2_32.dll' name 'GetAddrInfoW';
function NativeGetHostByName(Name: PAnsiChar): Pointer; stdcall; external 'ws2_32.dll' name 'gethostbyname';
function NativeConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer): Integer;
  stdcall; external 'ws2_32.dll' name 'connect';
function NativeWSAConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer;
  ACallerData, ACalleeData, ASQOS, AGQOS: Pointer): Integer;
  stdcall; external 'ws2_32.dll' name 'WSAConnect';
function NativeWSAGetLastError: Integer; stdcall; external 'ws2_32.dll' name 'WSAGetLastError';
procedure NativeWSASetLastError(AError: Integer); stdcall; external 'ws2_32.dll' name 'WSASetLastError';

function NetLogDecision(const D: TShimNetworkDecision): TShimDecision;
begin
  Result := Default(TShimDecision);
  Result.Matched := D.Matched;
  Result.Id := D.Id;
  Result.Mode := D.Mode;
  Result.Fallback := D.Fallback;
  Result.OriginalPath := D.Protocol + '://' + D.SourceHost + ':' + IntToStr(D.SourcePort);
  Result.VirtualPath := D.Protocol + '://' + D.TargetHost + ':' + IntToStr(D.TargetPort);
end;

function ServicePort(const AService: string): Word;
var N: Integer;
begin
  Result := 0;
  if TryStrToInt(AService, N) and (N > 0) and (N <= 65535) then Result := Word(N);
end;

function HandleGetAddrInfo(const ANode, AService: string; AIsWide: Boolean;
  ANodeA, AServiceA: PAnsiChar; ANodeW, AServiceW: PWideChar;
  AHints: Pointer; AResult: PPointer): Integer;
var D: TShimNetworkDecision; L: TShimDecision; TargetAnsi, PortAnsi: AnsiString;
    PortWide, Action: string; Port: Word; Err: Integer; TargetNodeA, TargetServiceA: PAnsiChar;
    TargetNodeW, TargetServiceW: PWideChar;
begin
  if not ShimEnter then
  begin
    if AIsWide then Exit(NativeGetAddrInfoW(ANodeW, AServiceW, AHints, AResult));
    Exit(NativeGetAddrInfoA(ANodeA, AServiceA, AHints, AResult));
  end;
  D := Default(TShimNetworkDecision);
  Action := 'forwarded';
  Result := NetWSANoRecovery;
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        NativeWSASetLastError(NetWSANoRecovery);
        Exit;
      end;
      Port := ServicePort(AService);
      if ANode <> '' then D := ShimDecideNetwork('winsock', ANode, Port);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        if AIsWide then Result := NativeGetAddrInfoW(ANodeW, AServiceW, AHints, AResult)
        else Result := NativeGetAddrInfoA(ANodeA, AServiceA, AHints, AResult);
        Exit;
      end;
      if (AHints <> nil) and ((PInteger(AHints)^ and NetAICanonName) <> 0) and
         not SameText(D.SourceHost, D.TargetHost) then
      begin
        Action := 'unsupported-canonical-name';
        NativeWSASetLastError(NetWSANoRecovery);
        Exit;
      end;
      Action := 'redirect-failed';
      PortWide := AService;
      if (D.SourcePort <> 0) and (Port <> 0) then PortWide := IntToStr(D.TargetPort);
      if AIsWide then
      begin
        TargetNodeW := PWideChar(D.TargetHost);
        TargetServiceW := nil;
        if PortWide <> '' then TargetServiceW := PWideChar(PortWide);
        Result := NativeGetAddrInfoW(TargetNodeW, TargetServiceW, AHints, AResult);
      end
      else
      begin
        TargetAnsi := AnsiString(D.TargetHost);
        PortAnsi := AnsiString(PortWide);
        TargetNodeA := PAnsiChar(TargetAnsi);
        TargetServiceA := nil;
        if PortAnsi <> '' then TargetServiceA := PAnsiChar(PortAnsi);
        Result := NativeGetAddrInfoA(TargetNodeA, TargetServiceA, AHints, AResult);
      end;
      if Result = 0 then Action := 'redirected'
      else if D.Fallback = sfOriginal then
      begin
        Action := 'fallback-original';
        if AIsWide then Result := NativeGetAddrInfoW(ANodeW, AServiceW, AHints, AResult)
        else Result := NativeGetAddrInfoA(ANodeA, AServiceA, AHints, AResult);
      end;
    except
      Result := NetWSANoRecovery;
      Action := 'adapter-error';
      NativeWSASetLastError(NetWSANoRecovery);
    end;
  finally
    Err := NativeWSAGetLastError;
    L := NetLogDecision(D);
    if AIsWide then ShimLog('GetAddrInfoW', Action, L, Result = 0, DWORD(Result))
    else ShimLog('getaddrinfo', Action, L, Result = 0, DWORD(Result));
    ShimLeave;
    NativeWSASetLastError(Err);
  end;
end;

function ShimGetAddrInfoA(pNodeName, pServiceName: PAnsiChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall;
var Node, Service: string;
begin
  Node := '';
  Service := '';
  if pNodeName <> nil then Node := string(AnsiString(pNodeName));
  if pServiceName <> nil then Service := string(AnsiString(pServiceName));
  Result := HandleGetAddrInfo(Node, Service, False, pNodeName, pServiceName, nil, nil, pHints, ppResult);
end;

function ShimGetAddrInfoW(pNodeName, pServiceName: PWideChar; pHints: Pointer;
  ppResult: PPointer): Integer; stdcall;
var Node, Service: string;
begin
  Node := '';
  Service := '';
  if pNodeName <> nil then Node := string(pNodeName);
  if pServiceName <> nil then Service := string(pServiceName);
  Result := HandleGetAddrInfo(Node, Service, True, nil, nil, pNodeName, pServiceName, pHints, ppResult);
end;

function ShimGetHostByName(Name: PAnsiChar): Pointer; stdcall;
var D: TShimNetworkDecision; L: TShimDecision; Node, Action: string; Target: AnsiString; Err: Integer;
begin
  if not ShimEnter then Exit(NativeGetHostByName(Name));
  Result := nil;
  D := Default(TShimNetworkDecision);
  Action := 'forwarded';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        NativeWSASetLastError(NetWSANoRecovery);
        Exit;
      end;
      if Name <> nil then
      begin
        Node := string(AnsiString(Name));
        D := ShimDecideNetwork('winsock', Node, 0);
      end;
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        Result := NativeGetHostByName(Name);
        Exit;
      end;
      Action := 'redirect-failed';
      if NetNumericFamily(D.TargetHost) = 23 then
      begin
        Action := 'unsupported-ipv6-gethostbyname';
        NativeWSASetLastError(NetWSANoRecovery);
        Exit;
      end;
      Target := AnsiString(D.TargetHost);
      Result := NativeGetHostByName(PAnsiChar(Target));
      if Result <> nil then Action := 'redirected'
      else if D.Fallback = sfOriginal then
      begin
        Action := 'fallback-original';
        Result := NativeGetHostByName(Name);
      end;
    except
      Result := nil;
      Action := 'adapter-error';
      NativeWSASetLastError(NetWSANoRecovery);
    end;
  finally
    Err := NativeWSAGetLastError;
    L := NetLogDecision(D);
    ShimLog('gethostbyname', Action, L, Result <> nil, DWORD(Err));
    ShimLeave;
    NativeWSASetLastError(Err);
  end;
end;

function HandleConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer;
  ACallerData, ACalleeData, ASQOS, AGQOS: Pointer; AIsWSA: Boolean): Integer;
var D: TShimNetworkDecision; L: TShimDecision; Host, Action: string; Port: Word;
    Buffer: TNetSockAddrBuffer; Target: Pointer; Err: Integer;

  function CallOriginal(AAddress: Pointer): Integer;
  begin
    if AIsWSA then Result := NativeWSAConnect(ASocket, AAddress, ANameLength, ACallerData, ACalleeData, ASQOS, AGQOS)
    else Result := NativeConnect(ASocket, AAddress, ANameLength);
  end;

begin
  if not ShimEnter then Exit(CallOriginal(AName));
  D := Default(TShimNetworkDecision);
  Result := NetSocketError;
  Action := 'forwarded';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        NativeWSASetLastError(NetWSAEInvalid);
        Exit;
      end;
      Host := '';
      Port := 0;
      if NetSockAddress(AName, ANameLength, Host, Port) and (Port <> 0) then
        D := ShimDecideNetwork('winsock', Host, Port);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        Result := CallOriginal(AName);
        Exit;
      end;
      if not NetRewriteSockAddress(AName, ANameLength, D.TargetHost, D.TargetPort, Buffer) then
      begin
        Action := 'unsupported-address-or-scope';
        if D.Fallback = sfOriginal then
        begin
          Action := 'fallback-original';
          Result := CallOriginal(AName);
        end
        else NativeWSASetLastError(NetWSAEAccess);
        Exit;
      end;
      Target := @Buffer[0];
      Action := 'redirect-failed';
      Result := CallOriginal(Target);
      if Result = 0 then Action := 'redirected'
      else if (NativeWSAGetLastError = NetWSAEWouldBlock) or
        (NativeWSAGetLastError = NetWSAEInProgress) then Action := 'redirect-pending';
    except
      Result := NetSocketError;
      Action := 'adapter-error';
      NativeWSASetLastError(NetWSAEInvalid);
    end;
  finally
    Err := NativeWSAGetLastError;
    L := NetLogDecision(D);
    if AIsWSA then ShimLog('WSAConnect', Action, L, Result = 0, DWORD(Err))
    else ShimLog('connect', Action, L, Result = 0, DWORD(Err));
    ShimLeave;
    NativeWSASetLastError(Err);
  end;
end;

function ShimConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer): Integer; stdcall;
begin
  Result := HandleConnect(ASocket, AName, ANameLength, nil, nil, nil, nil, False);
end;

function ShimWSAConnect(ASocket: NativeUInt; AName: Pointer; ANameLength: Integer;
  ACallerData, ACalleeData, ASQOS, AGQOS: Pointer): Integer; stdcall;
begin
  Result := HandleConnect(ASocket, AName, ANameLength, ACallerData, ACalleeData, ASQOS, AGQOS, True);
end;

end.
