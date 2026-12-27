// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// Windows/MSXML checks. Run after DCC64 build; never executes a target image.
program ModernizeWindowsChecks;
{$APPTYPE CONSOLE}
{$B-}
{$R+}
{$Q+}
uses System.SysUtils, System.Variants, System.Win.ComObj, Winapi.ActiveX,
  NativeLens.Restore.Workbench, NativeLens.Restore.Modernize.Core, NativeLens.Restore.Modernize.Manifest;

procedure Check(OK: Boolean; const Why: string);
begin if not OK then raise Exception.Create(Why); end;

procedure Run;
const
  Source = '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">' +
    '<assemblyIdentity name="Preserve.Identity" version="5.6.7.8" type="win32"/><!--keep-comment-->' +
    '<dependency><dependentAssembly><assemblyIdentity name="Keep.Dependency" version="1.0.0.0" type="win32"/></dependentAssembly></dependency>' +
    '<x:extension xmlns:x="urn:test" value="keep"/>' +
    '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">' +
    '<requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>';
var O: TModernOptions; A, B, C: TBytes; Doc, Nodes, Node: OleVariant; Failed: Boolean;
  function TextAt(const XPath: string): string;
  var Selected: OleVariant;
  begin
    Selected := Doc.selectNodes(XPath); Check(Integer(Selected.length) = 1, 'Expected exactly one node: ' + XPath);
    Result := VarToStr(Selected.item[0].text);
  end;
begin
  O := TModernOptions.Create('dpi=permonitorv2'#13#10'common-controls=v6'#13#10'long-path=true'#13#10 +
    'code-page=UTF-8'#13#10'heap=segment'#13#10'supported-os=windows10'#13#10'execution-level=asInvoker');
  try
    A := TEncoding.Unicode.GetBytes(Source); B := ModernMergeManifest(A, O); C := ModernMergeManifest(B, O);
    Check(Length(B) = Length(C), 'Repeated manifest merge size drift');
    Check(CompareMem(@B[0], @C[0], Length(B)), 'Repeated manifest merge is not byte-stable');
    Doc := CreateOleObject('Msxml2.DOMDocument.6.0'); Doc.async := False; Doc.resolveExternals := False; Doc.setProperty('ProhibitDTD', True);
    Check(Boolean(Doc.loadXML(ModernDecodeXml(B))), 'Output XML does not parse');
    Check(TextAt('//*[local-name()="dpiAwareness" and namespace-uri()="http://schemas.microsoft.com/SMI/2016/WindowsSettings"]') = 'PerMonitorV2, PerMonitor, system', 'Wrong DPI fallback');
    Check(TextAt('//*[local-name()="longPathAware" and namespace-uri()="http://schemas.microsoft.com/SMI/2016/WindowsSettings"]') = 'true', 'Long path setting missing');
    Check(TextAt('//*[local-name()="activeCodePage" and namespace-uri()="http://schemas.microsoft.com/SMI/2019/WindowsSettings"]') = 'UTF-8', 'Code page setting missing');
    Check(TextAt('//*[local-name()="heapType" and namespace-uri()="http://schemas.microsoft.com/SMI/2020/WindowsSettings"]') = 'SegmentHeap', 'Heap setting missing');
    Nodes := Doc.selectNodes('//*[local-name()="assemblyIdentity" and @name="Keep.Dependency"]'); Check(Integer(Nodes.length) = 1, 'Dependency lost');
    Nodes := Doc.selectNodes('//*[local-name()="assemblyIdentity" and @name="Preserve.Identity" and @version="5.6.7.8"]'); Check(Integer(Nodes.length) = 1, 'Identity changed');
    Nodes := Doc.selectNodes('//*[namespace-uri()="urn:test" and @value="keep"]'); Check(Integer(Nodes.length) = 1, 'Extension lost');
    Nodes := Doc.selectNodes('//comment()[.="keep-comment"]'); Check(Integer(Nodes.length) = 1, 'Comment lost');
    Nodes := Doc.selectNodes('//*[local-name()="requestedExecutionLevel"]'); Check(Integer(Nodes.length) = 1, 'UAC duplication');
    Node := Nodes.item[0]; Check(VarToStr(Node.getAttribute('uiAccess')) = 'false', 'uiAccess changed');
    Failed := False;
    try C := ModernMergeManifest(TEncoding.UTF8.GetBytes('<!DOCTYPE assembly [<!ENTITY x "bad">]><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"/>'), O);
    except on E: Exception do Failed := True; end;
    Check(Failed, 'DTD was not rejected');
    Failed := False;
    try C := ModernMergeManifest(TEncoding.UTF8.GetBytes('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">false</dpiAware></windowsSettings></application></assembly>'), O);
    except on E: ERestoreWorkbench do Failed := True; end;
    Check(Failed, 'Duplicate DPI setting was not rejected');
    Writeln('PASS Windows MSXML merge, preservation, idempotence, namespaces, UAC, DTD and duplicate rejection.');
  finally Node := Unassigned; Nodes := Unassigned; Doc := Unassigned; O.Free; end;
end;

var Init: HResult;
begin
  try
    Init := CoInitializeEx(nil, COINIT_APARTMENTTHREADED); OleCheck(Init);
    try Run; finally CoUninitialize; end;
  except on E: Exception do begin Writeln(E.ClassName, ': ', E.Message); Halt(1); end; end;
end.
