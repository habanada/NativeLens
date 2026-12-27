program ShimNetworkRuleWindowsChecks;

{$APPTYPE CONSOLE}
{$B-}

uses System.SysUtils, NativeLens.Shim.Rules;

var Rules: TShimRules; Passed, Failed: Integer;

procedure Check(AOk: Boolean; const AName: string);
begin
  if AOk then
  begin
    Inc(Passed);
    Writeln('PASS ',AName);
  end
  else
  begin
    Inc(Failed);
    Writeln('FAIL ',AName);
  end;
end;

function Rule(const AId, AProtocol, ASource, ATarget, AMode: string; ASourcePort, ATargetPort,
  APriority: Integer): string;
begin
  Result := Format('{"id":"%s","enabled":true,"group":"network","protocol":"%s",'+
    '"sourceHost":"%s","sourcePort":%d,"targetHost":"%s","targetPort":%d,'+
    '"mode":"%s","priority":%d,"fallback":"deny"}',
    [AId,AProtocol,ASource,ASourcePort,ATarget,ATargetPort,AMode,APriority]);
end;

function Config(const ARules: string; const ASchema: string = 'nativelens.shim/2'): string;
begin
  Result := '{"schema":"' + ASchema + '","diagnostics":{"logPaths":false},"rules":['+ARules+']}';
end;

procedure ExpectInvalid(const AConfig, AName: string);
var Rejected: Boolean;
begin
  Rejected := False;
  try Rules.LoadText(AConfig); except on E: EArgumentException do Rejected := True; end;
  Check(Rejected,AName);
end;

procedure Run;
var D: TShimNetworkDecision;
begin
  Rules := TShimRules.Create;
  try
    Rules.LoadText(Config(Rule('one','winsock','localhost','127.0.0.1','redirect',20001,20002,100)+','+
      Rule('two','winsock','localhost','127.0.0.2','redirect',20001,20003,200)+','+
      Rule('three','winhttp','localhost','localhost','observe',80,8080,50)+','+
      Rule('four','wininet','localhost','localhost','redirect',80,8080,50)));
    Check(Rules.HasActiveNetworkProtocol('winsock'),'winsock active');
    Check(Rules.HasActiveNetworkProtocol('winhttp'),'winhttp active');
    Check(Rules.HasActiveNetworkProtocol('wininet'),'wininet active');
    D := Rules.DecideNetwork('winsock','LOCALHOST',20001);
    Check(D.Matched and (D.Id = 'two') and (D.TargetPort = 20003),'deterministic priority');
    D := Rules.DecideNetwork('winsock','localhost',20005);
    Check(not D.Matched,'port-specific rule leaves unrelated connections unchanged');
    D := Rules.DecideNetwork('winhttp','localhost',80);
    Check(D.Matched and (D.Mode = smObserve) and (D.TargetPort = 8080),'WinHTTP observe decision');
    Check(Rules.HasApplicableNetworkApi('connect') = False,'hostname-only connect not falsely covered');
    Check(Rules.HasApplicableNetworkApi('WinHttpConnect'),'WinHTTP adapter applicable');
    Check(Rules.HasApplicableNetworkApi('InternetConnectW'),'WinINet adapter applicable');
    Rules.LoadText(Config(Rule('literal','winsock','127.0.0.1','127.0.0.2','redirect',4444,5555,100)));
    Check(Rules.HasApplicableNetworkApi('connect'),'numeric connect supported');
    Check(Rules.HasApplicableNetworkApi('WSAConnect'),'numeric WSAConnect supported');
    Rules.LoadText(Config(Rule('hostonly','winsock','legacy.invalid','localhost','redirect',0,0,100)));
    Check(Rules.HasApplicableNetworkApi('gethostbyname'),'host-only gethostbyname supported');
    Check(not Rules.HasApplicableNetworkApi('connect'),'hostname not converted into raw socket match');
    ExpectInvalid(Config(Rule('one','winhttp','legacy.invalid','new.invalid','redirect',80,443,100)),
      'WinHTTP unsafe host rewrite rejected');
    ExpectInvalid(Config(Rule('one','wininet','legacy.invalid','new.invalid','redirect',80,443,100)),
      'WinINet unsafe host rewrite rejected');
    ExpectInvalid(Config(Rule('one','winsock','legacy.invalid','new.invalid','redirect',0,443,100)),
      'DNS-only rule with conflicting port rejected');
    ExpectInvalid(Config(Rule('one','winsock','legacy.invalid','new.invalid','redirect',-1,443,100)),
      'negative port rejected');
    ExpectInvalid(Config(Rule('one','winsock','legacy.invalid','new.invalid','redirect',65536,443,100)),
      'port outside TCP range rejected');
    ExpectInvalid(Config(Rule('one','winsock','legacy.invalid','new.invalid','redirect',80,443,100)+','+
      Rule('two','winsock','legacy.invalid','third.invalid','redirect',80,444,100)),
      'duplicate equal-priority source rejected');
    ExpectInvalid(Config(Rule('one','winsock','legacy.invalid','new.invalid','redirect',80,443,100),
      'nativelens.shim/1'),'v1 network rules rejected');
    Rules.LoadText(Config('', 'nativelens.shim/1'));
    Check(not Rules.HasActiveNetworkProtocol('winsock'),'legacy schema still loadable');
  finally Rules.Free; end;
end;

begin
  try
    Run;
    Writeln('RESULT passed=',Passed,' failed=',Failed);
    if Failed <> 0 then Halt(1);
  except
    on E: Exception do
    begin
      Writeln('UNHANDLED ',E.ClassName,': ',E.Message);
      Halt(2);
    end;
  end;
end.
