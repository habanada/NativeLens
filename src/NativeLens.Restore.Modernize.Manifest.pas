// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Modernize.Manifest;

{$B-}

interface

uses System.SysUtils, NativeLens.Restore.Modernize.Core;

function ModernMergeManifest(const AData: TBytes; AOptions: TModernOptions): TBytes;

implementation

uses System.Variants, System.Win.ComObj, Winapi.ActiveX,
  NativeLens.Restore.ResourceTree, NativeLens.Restore.Resources, NativeLens.Restore.Workbench;

const
  Asm1 = 'urn:schemas-microsoft-com:asm.v1';
  Asm2 = 'urn:schemas-microsoft-com:asm.v2';
  Asm3 = 'urn:schemas-microsoft-com:asm.v3';
  Compat = 'urn:schemas-microsoft-com:compatibility.v1';
  Ws2005 = 'http://schemas.microsoft.com/SMI/2005/WindowsSettings';
  Ws2011 = 'http://schemas.microsoft.com/SMI/2011/WindowsSettings';
  Ws2013 = 'http://schemas.microsoft.com/SMI/2013/WindowsSettings';
  Ws2016 = 'http://schemas.microsoft.com/SMI/2016/WindowsSettings';
  Ws2017 = 'http://schemas.microsoft.com/SMI/2017/WindowsSettings';
  Ws2019 = 'http://schemas.microsoft.com/SMI/2019/WindowsSettings';
  Ws2020 = 'http://schemas.microsoft.com/SMI/2020/WindowsSettings';

function MergeInApartment(const AData: TBytes; O: TModernOptions): TBytes;
var Doc, Root, App, Settings, Nodes, Node, Parent, Child, Found: OleVariant;
  S, Mode, OldDpi, NewDpi, OsId, TrustNs: string; I, Count: Integer;
  function SelectChild(const P: OleVariant; const Name, Ns: string; CreateMissing: Boolean): OleVariant;
  var Matches: OleVariant;
  begin
    Result := Unassigned;
    Matches := P.selectNodes('./*[local-name()="' + Name + '" and namespace-uri()="' + Ns + '"]');
    ModernNeed(Integer(Matches.length) <= 1, 'Ambiguous manifest element: ' + Name);
    if Integer(Matches.length) = 1 then Result := Matches.item[0]
    else if CreateMissing then
    begin Result := Doc.createNode(1, Name, Ns); P.appendChild(Result); end;
  end;
  function Exists(const V: OleVariant): Boolean;
  begin Result := not VarIsEmpty(V) and not VarIsNull(V); end;
  procedure WindowsSetting(const Name, Ns, Value: string; Remove: Boolean = False);
  var Boxes, Matches, Box, Item, Target: OleVariant; X, Y, MatchesFound: Integer; ActualNs: string;
  begin
    App := SelectChild(Root, 'application', Asm3, True);
    Boxes := App.selectNodes('./*[local-name()="windowsSettings"]'); Target := Unassigned; MatchesFound := 0;
    ModernNeed(Integer(Boxes.length) <= 16, 'Too many manifest windowsSettings containers');
    for X := 0 to Integer(Boxes.length) - 1 do
    begin
      Box := Boxes.item[X]; ActualNs := VarToStr(Box.namespaceURI);
      ModernNeed((ActualNs = Asm3) or (ActualNs = Ws2005) or (ActualNs = Ws2011) or
        (ActualNs = Ws2013) or (ActualNs = Ws2016) or (ActualNs = Ws2017) or
        (ActualNs = Ws2019) or (ActualNs = Ws2020), 'Unknown windowsSettings namespace');
      Matches := Box.selectNodes('./*[local-name()="' + Name + '"]');
      for Y := 0 to Integer(Matches.length) - 1 do
      begin
        Item := Matches.item[Y]; Inc(MatchesFound);
        ModernNeed(VarToStr(Item.namespaceURI) = Ns, 'Wrong namespace for selected setting: ' + Name); Target := Item;
      end;
    end;
    ModernNeed(MatchesFound <= 1, 'Duplicate manifest setting: ' + Name);
    if Remove then
    begin if Exists(Target) then begin Box := Target.parentNode; Box.removeChild(Target); end; Exit; end;
    if not Exists(Target) then
    begin
      if Integer(Boxes.length) > 0 then Box := Boxes.item[0]
      else Box := SelectChild(App, 'windowsSettings', Asm3, True);
      Target := Doc.createNode(1, Name, Ns); Box.appendChild(Target);
    end;
    Target.text := Value;
  end;
  procedure BooleanSetting(const Key, Name, Ns: string);
  var Value: string;
  begin Value := O.Get(Key); if Value <> 'keep' then WindowsSetting(Name, Ns, Value); end;
begin
  Doc := Unassigned; Root := Unassigned; App := Unassigned; Settings := Unassigned;
  Nodes := Unassigned; Node := Unassigned; Parent := Unassigned; Child := Unassigned; Found := Unassigned;
  try
    Doc := CreateOleObject('Msxml2.DOMDocument.6.0'); Doc.async := False;
    Doc.validateOnParse := False; Doc.resolveExternals := False; Doc.preserveWhiteSpace := True;
    Doc.setProperty('ProhibitDTD', True);
    S := ModernDecodeXml(AData);
    if S = '' then
      S := '<assembly xmlns="' + Asm1 + '" manifestVersion="1.0"><assemblyIdentity type="win32" name="' +
        O.Get('identity', 'NativeLens.RestoredApplication') + '" version="1.0.0.0" processorArchitecture="*"/></assembly>';
    if not Boolean(Doc.loadXML(S)) then raise ERestoreWorkbench.Create('Invalid manifest XML: ' + VarToStr(Doc.parseError.reason));
    Root := Doc.documentElement;
    ModernNeed(Exists(Root) and (VarToStr(Root.baseName) = 'assembly') and (VarToStr(Root.namespaceURI) = Asm1), 'Expected an asm.v1 assembly manifest');
    ModernNeed(VarToStr(Root.getAttribute('manifestVersion')) = '1.0', 'Unsupported manifestVersion');
    Nodes := Doc.selectNodes('//*'); ModernNeed(Integer(Nodes.length) <= 4096, 'Manifest element budget reached');
    Mode := O.Get('dpi');
    if Mode <> 'keep' then
    begin
      OldDpi := 'false'; NewDpi := 'unaware';
      if Mode = 'system' then begin OldDpi := 'true'; NewDpi := 'system'; end
      else if Mode = 'permonitor' then begin OldDpi := 'true/pm'; NewDpi := 'PerMonitor, system'; end
      else if Mode = 'permonitorv2' then begin OldDpi := 'true/pm'; NewDpi := 'PerMonitorV2, PerMonitor, system'; end;
      WindowsSetting('dpiAware', Ws2005, OldDpi); WindowsSetting('dpiAwareness', Ws2016, NewDpi);
      if Mode = 'gdi-scaled' then WindowsSetting('gdiScaling', Ws2017, 'true')
      else WindowsSetting('gdiScaling', Ws2017, '', True);
    end;
    BooleanSetting('long-path', 'longPathAware', Ws2016);
    BooleanSetting('printer-isolation', 'printerDriverIsolation', Ws2011);
    BooleanSetting('high-resolution-scroll', 'highResolutionScrollingAware', Ws2013);
    BooleanSetting('ultra-resolution-scroll', 'ultraHighResolutionScrollingAware', Ws2013);
    Mode := O.Get('code-page'); if Mode <> 'keep' then WindowsSetting('activeCodePage', Ws2019, Mode);
    Mode := O.Get('heap');
    if Mode = 'segment' then WindowsSetting('heapType', Ws2020, 'SegmentHeap')
    else if Mode = 'default' then WindowsSetting('heapType', Ws2020, '', True);
    if O.Get('common-controls') = 'v6' then
    begin
      Nodes := Root.selectNodes('./*[local-name()="dependency" and namespace-uri()="' + Asm1 + '"]/*[local-name()="dependentAssembly" and namespace-uri()="' + Asm1 + '"]/*[local-name()="assemblyIdentity" and namespace-uri()="' + Asm1 + '"]');
      Count := 0; Found := Unassigned;
      for I := 0 to Integer(Nodes.length) - 1 do
      begin
        Node := Nodes.item[I];
        if SameText(VarToStr(Node.getAttribute('name')), 'Microsoft.Windows.Common-Controls') then begin Inc(Count); Found := Node; end;
      end;
      ModernNeed(Count <= 1, 'Duplicate Common-Controls dependencies');
      if Count = 0 then
      begin
        Parent := Doc.createNode(1, 'dependency', Asm1); Root.appendChild(Parent);
        Child := Doc.createNode(1, 'dependentAssembly', Asm1); Parent.appendChild(Child);
        Found := Doc.createNode(1, 'assemblyIdentity', Asm1); Child.appendChild(Found);
      end;
      Found.setAttribute('type', 'win32'); Found.setAttribute('name', 'Microsoft.Windows.Common-Controls');
      Found.setAttribute('version', '6.0.0.0'); Found.setAttribute('processorArchitecture', '*');
      Found.setAttribute('publicKeyToken', '6595b64144ccf1df'); Found.setAttribute('language', '*');
    end;
    Mode := O.Get('supported-os');
    if Mode <> 'keep' then
    begin
      if Mode = 'vista' then OsId := '{e2011457-1546-43c5-a5fe-008deee3d3f0}'
      else if Mode = 'windows7' then OsId := '{35138b9a-5d96-4fbd-8e2d-a2440225f93a}'
      else if Mode = 'windows8' then OsId := '{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}'
      else if Mode = 'windows81' then OsId := '{1f676c76-80e1-4239-95bb-83d0f6d0da78}'
      else OsId := '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}';
      Parent := SelectChild(Root, 'compatibility', Compat, True); Child := SelectChild(Parent, 'application', Compat, True);
      Nodes := Child.selectNodes('./*[local-name()="supportedOS" and namespace-uri()="' + Compat + '"]'); Count := 0;
      for I := 0 to Integer(Nodes.length) - 1 do
      begin Node := Nodes.item[I]; if SameText(VarToStr(Node.getAttribute('Id')), OsId) then Inc(Count); end;
      ModernNeed(Count <= 1, 'Duplicate selected supportedOS declaration');
      if Count = 0 then begin Node := Doc.createNode(1, 'supportedOS', Compat); Node.setAttribute('Id', OsId); Child.appendChild(Node); end;
    end;
    Mode := O.Get('execution-level');
    if Mode <> 'keep' then
    begin
      Nodes := Root.selectNodes('./*[local-name()="trustInfo" and (namespace-uri()="' + Asm2 + '" or namespace-uri()="' + Asm3 + '")]');
      ModernNeed(Integer(Nodes.length) <= 1, 'Ambiguous trustInfo containers');
      if Integer(Nodes.length) = 1 then Parent := Nodes.item[0] else Parent := SelectChild(Root, 'trustInfo', Asm3, True);
      TrustNs := VarToStr(Parent.namespaceURI); Child := SelectChild(Parent, 'security', TrustNs, True);
      Parent := SelectChild(Child, 'requestedPrivileges', Asm3, True); Node := SelectChild(Parent, 'requestedExecutionLevel', Asm3, True);
      Node.setAttribute('level', Mode);
      if VarToStr(Node.getAttribute('uiAccess')) = '' then Node.setAttribute('uiAccess', 'false');
    end;
    S := VarToStr(Doc.xml); Result := ManifestBytes(S);
  finally
    Found := Unassigned; Child := Unassigned; Parent := Unassigned; Node := Unassigned; Nodes := Unassigned;
    Settings := Unassigned; App := Unassigned; Root := Unassigned; Doc := Unassigned;
  end;
end;

function ModernMergeManifest(const AData: TBytes; AOptions: TModernOptions): TBytes;
var Init: HResult;
begin
  ModernNeed(AOptions <> nil, 'Missing modernization options');
  Init := CoInitializeEx(nil, COINIT_APARTMENTTHREADED);
  if (Init < 0) and (Init <> HResult($80010106)) then OleCheck(Init);
  try Result := MergeInApartment(AData, AOptions);
  finally if Init >= 0 then CoUninitialize; end;
end;

end.
