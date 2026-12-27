unit NativeLens.Shim.HttpAdapter;

{$B-}

interface

uses Winapi.Windows;

function ShimWinHttpConnect(ASession: Pointer; AServerName: PWideChar; AServerPort: Word;
  AReserved: DWORD): Pointer; stdcall;
function ShimInternetConnectW(AInternet: Pointer; AServerName: PWideChar; AServerPort: Word;
  AUserName, APassword: PWideChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer; stdcall;
function ShimInternetConnectA(AInternet: Pointer; AServerName: PAnsiChar; AServerPort: Word;
  AUserName, APassword: PAnsiChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer; stdcall;

implementation

uses System.SysUtils, NativeLens.Shim.Rules, NativeLens.Shim.Runtime;

const
  NetInternetServiceHTTP = 3;

function NativeWinHttpConnect(ASession: Pointer; AServerName: PWideChar; AServerPort: Word;
  AReserved: DWORD): Pointer; stdcall; external 'winhttp.dll' name 'WinHttpConnect';
function NativeInternetConnectW(AInternet: Pointer; AServerName: PWideChar; AServerPort: Word;
  AUserName, APassword: PWideChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer;
  stdcall; external 'wininet.dll' name 'InternetConnectW';
function NativeInternetConnectA(AInternet: Pointer; AServerName: PAnsiChar; AServerPort: Word;
  AUserName, APassword: PAnsiChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer;
  stdcall; external 'wininet.dll' name 'InternetConnectA';

function NetworkLog(const D: TShimNetworkDecision): TShimDecision;
begin
  Result := Default(TShimDecision);
  Result.Matched := D.Matched;
  Result.Id := D.Id;
  Result.Mode := D.Mode;
  Result.Fallback := D.Fallback;
  Result.OriginalPath := D.Protocol + '://' + D.SourceHost + ':' + IntToStr(D.SourcePort);
  Result.VirtualPath := D.Protocol + '://' + D.TargetHost + ':' + IntToStr(D.TargetPort);
end;

function ShimWinHttpConnect(ASession: Pointer; AServerName: PWideChar; AServerPort: Word;
  AReserved: DWORD): Pointer; stdcall;
var D: TShimNetworkDecision; L: TShimDecision; Action: string; Err: DWORD;
begin
  if not ShimEnter then Exit(NativeWinHttpConnect(ASession, AServerName, AServerPort, AReserved));
  D := Default(TShimNetworkDecision);
  Result := nil;
  Action := 'forwarded';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      if AServerName <> nil then D := ShimDecideNetwork('winhttp', string(AServerName), AServerPort);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        Result := NativeWinHttpConnect(ASession, AServerName, AServerPort, AReserved);
      end
      else if not SameText(D.SourceHost, D.TargetHost) then
      begin
        Action := 'tls-identity-change-rejected';
        SetLastError(ERROR_NOT_SUPPORTED);
      end
      else
      begin
        Result := NativeWinHttpConnect(ASession, AServerName, D.TargetPort, AReserved);
        if Result <> nil then Action := 'redirected' else Action := 'redirect-failed';
        if (Result = nil) and (D.Fallback = sfOriginal) then
        begin
          Action := 'fallback-original';
          Result := NativeWinHttpConnect(ASession, AServerName, AServerPort, AReserved);
        end;
      end;
    except
      Result := nil;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    L := NetworkLog(D);
    ShimLog('WinHttpConnect', Action, L, Result <> nil, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function HandleInternetConnect(AInternet: Pointer; AServerW: PWideChar; AServerA: PAnsiChar;
  APort: Word; AUserW, APassW: PWideChar; AUserA, APassA: PAnsiChar; AService, AFlags: DWORD;
  AContext: NativeUInt; AIsAnsi: Boolean): Pointer;
var D: TShimNetworkDecision; L: TShimDecision; Action, Server: string; Err: DWORD;

  function CallOriginal(APortValue: Word): Pointer;
  begin
    if AIsAnsi then
      Result := NativeInternetConnectA(AInternet, AServerA, APortValue, AUserA, APassA, AService, AFlags, AContext)
    else
      Result := NativeInternetConnectW(AInternet, AServerW, APortValue, AUserW, APassW, AService, AFlags, AContext);
  end;

begin
  if not ShimEnter then Exit(CallOriginal(APort));
  Result := nil;
  D := Default(TShimNetworkDecision);
  Action := 'forwarded';
  try
    try
      if not ShimReady then
      begin
        Action := 'invalid-config';
        SetLastError(ERROR_INVALID_DATA);
        Exit;
      end;
      Server := '';
      if AIsAnsi and (AServerA <> nil) then Server := string(AnsiString(AServerA));
      if not AIsAnsi and (AServerW <> nil) then Server := string(AServerW);
      if Server <> '' then D := ShimDecideNetwork('wininet', Server, APort);
      if not D.Matched or (D.Mode <> smRedirect) then
      begin
        if D.Mode = smObserve then Action := 'observed';
        Result := CallOriginal(APort);
      end
      else if AService <> NetInternetServiceHTTP then
      begin
        Action := 'unsupported-service';
        if D.Fallback = sfOriginal then
        begin
          Action := 'fallback-original';
          Result := CallOriginal(APort);
        end
        else SetLastError(ERROR_NOT_SUPPORTED);
      end
      else if not SameText(D.SourceHost, D.TargetHost) then
      begin
        Action := 'tls-identity-change-rejected';
        SetLastError(ERROR_NOT_SUPPORTED);
      end
      else
      begin
        Result := CallOriginal(D.TargetPort);
        if Result <> nil then Action := 'redirected' else Action := 'redirect-failed';
        if (Result = nil) and (D.Fallback = sfOriginal) then
        begin
          Action := 'fallback-original';
          Result := CallOriginal(APort);
        end;
      end;
    except
      Result := nil;
      Action := 'adapter-error';
      SetLastError(ERROR_GEN_FAILURE);
    end;
  finally
    Err := GetLastError;
    L := NetworkLog(D);
    if AIsAnsi then ShimLog('InternetConnectA', Action, L, Result <> nil, Err)
    else ShimLog('InternetConnectW', Action, L, Result <> nil, Err);
    ShimLeave;
    SetLastError(Err);
  end;
end;

function ShimInternetConnectW(AInternet: Pointer; AServerName: PWideChar; AServerPort: Word;
  AUserName, APassword: PWideChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer; stdcall;
begin
  Result := HandleInternetConnect(AInternet, AServerName, nil, AServerPort, AUserName, APassword,
    nil, nil, AService, AFlags, AContext, False);
end;

function ShimInternetConnectA(AInternet: Pointer; AServerName: PAnsiChar; AServerPort: Word;
  AUserName, APassword: PAnsiChar; AService, AFlags: DWORD; AContext: NativeUInt): Pointer; stdcall;
begin
  Result := HandleInternetConnect(AInternet, nil, AServerName, AServerPort, nil, nil,
    AUserName, APassword, AService, AFlags, AContext, True);
end;

end.
