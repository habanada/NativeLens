// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program flowtest;
{$MODE DELPHIUNICODE}
uses SysUtils, NativeLens.Flow;
var F: TFlow; I, J: Integer; Bad: Integer; P: TFlowGuiPlan; R: string;
begin
  F := ParseFlow('# x'#13#10'kind'#13#10'if delphi: delphi {file}'#13#10'if not dotnet: pe-json'#13#10'  PE.Delphi '#13#10'run pe.net'#13#10'goto r:1000'#13#10'delay 500'#13#10'quit'#13#10'if bad'#13#10'if x:'#13#10);
  for I := 0 to High(F.Steps) do
    WriteLn(F.Steps[I].Line, ' [', F.Steps[I].Condition, ' neg=', F.Steps[I].Negated, '] ', F.Steps[I].Verb, ' | ', F.Steps[I].Arg, ' applies(delphi)=', StepApplies(F.Steps[I], ['pe','delphi']), ' applies(dotnet)=', StepApplies(F.Steps[I], ['pe','dotnet']));
  for I := 0 to High(F.Errors) do WriteLn('ERR ', F.Errors[I]);
  P := FlowGuiPlan(F);
  WriteLn('runs=', Length(P.Runs), ' first=', P.Runs[0], ' goto=', P.GotoPlace, ' delay=', P.DelayMs, ' quit=', P.Quit);
  R := ExpandFlowText('{out}\{name}.html {Kind} {unknown} {', ['out','name','kind'], ['C:\o','a.exe','delphi']);
  WriteLn(R);
  WriteLn(Length(ParseFlow(DefaultAutoFlow).Steps), ' default steps');
  Bad := 0;
  for I := 0 to AutoStepCount - 1 do
    if not IsHeadlessVerb(AutoStepInfo(I).Verb) then begin WriteLn('NOT HEADLESS: ', AutoStepInfo(I).Verb); Inc(Bad); end
    else if Length(ParseFlow(AutoStepInfo(I).FlowLine).Steps) <> 1 then begin WriteLn('FLOW LINE: ', AutoStepInfo(I).FlowLine); Inc(Bad); end
    else if ParseFlow(AutoStepInfo(I).FlowLine).Steps[0].Verb <> AutoStepInfo(I).Verb then begin WriteLn('VERB MISMATCH: ', AutoStepInfo(I).Verb); Inc(Bad); end;
  for I := 0 to AutoBundleCount - 1 do
  begin
    F := ParseFlow(AutoBundleInfo(I).FlowText);
    if (Length(F.Errors) > 0) or (Length(F.Steps) = 0) then begin WriteLn('BUNDLE: ', AutoBundleInfo(I).Title); Inc(Bad); end;
    for J := 0 to High(F.Steps) do
      if not IsHeadlessVerb(F.Steps[J].Verb) then begin WriteLn('BUNDLE VERB: ', F.Steps[J].Verb); Inc(Bad); end;
  end;
  // every verb of the default flow must be offered in the menu
  F := ParseFlow(DefaultAutoFlow);
  for I := 0 to High(F.Steps) do
  begin
    J := AutoStepCount - 1;
    while (J >= 0) and (AutoStepInfo(J).Verb <> F.Steps[I].Verb) do Dec(J);
    if J < 0 then begin WriteLn('NOT IN MENU: ', F.Steps[I].Verb); Inc(Bad); end;
  end;
  F := ParseFlow(AutoWithParts('capa' + sLineBreak + 'unpack --extract'));
  if (Length(F.Errors) > 0) or (F.Steps[High(F.Steps)].Verb <> 'unpack') then begin WriteLn('WITH PARTS: bad'); Inc(Bad); end;
  J := 0;
  for I := 0 to High(F.Steps) do
    if F.Steps[I].Verb = 'unpack' then Inc(J);
  if J <> 1 then begin WriteLn('WITH PARTS: unpack twice'); Inc(Bad); end;
  if Length(F.Steps) <> 7 then begin WriteLn('WITH PARTS: steps ', Length(F.Steps)); Inc(Bad); end;
  WriteLn(AutoStepCount, ' steps, ', AutoBundleCount, ' bundles, problems: ', Bad);
end.
