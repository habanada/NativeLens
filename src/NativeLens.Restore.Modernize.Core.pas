// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Modernize.Core;

{$B-}

interface

uses System.SysUtils, System.Classes, NativeLens.Restore.Workbench,
  NativeLens.Restore.ResourceTree, NativeLens.Restore.VersionInfo;

type
  TModernOptions = class
  private
    FValues: TStringList;
  public
    constructor Create(const AText: string);
    destructor Destroy; override;
    function Get(const AKey: string; const ADefault: string = 'keep'): string;
    function Has(const AKey: string): Boolean;
    function Enabled(const AKey: string): Boolean;
    function Number(const AKey: string; ADefault, AMin, AMax: Integer): Integer;
    function ManifestWanted: Boolean;
    function VersionWanted: Boolean;
    function BehaviorChanged: Boolean;
    function VersionChanges: TVersionChanges;
    function Warnings: string;
    function Text: string;
  end;
  TModernFinding = record
    Category, Feature, State, Detail: string;
  end;

function ModernProfile(const AName: string): string;
function ModernAudit(const AImage: TBytes): TArray<TModernFinding>;
function ModernAuditText(const AImage: TBytes): string;
procedure ModernRequireEditable(const AImage: TBytes; AAllowSigned: Boolean);
function ModernApplyHeaders(const AImage: TBytes; AOptions: TModernOptions): TBytes;
function ModernApplicationOverlay(const AImage: TBytes): Boolean;
function ModernChecksum(const AImage: TBytes): TBytes;
function ModernField(Image: TWorkbenchImage; const AKey: string): TWorkbenchField;
function ModernDecodeXml(const AData: TBytes): string;

implementation

uses System.Math, System.Generics.Collections, NativeLens.PeLayout;

const
  BooleanKeys: array[0..5] of string = ('create-manifest', 'create-version', 'mark-patched', 'risk-accepted', 'allow-signature-invalidation', 'checksum');
  ManifestKeys: array[0..10] of string = ('dpi', 'common-controls', 'long-path', 'code-page', 'heap', 'supported-os', 'execution-level',
    'printer-isolation', 'high-resolution-scroll', 'ultra-resolution-scroll', 'create-manifest');
  BehaviorKeys: array[0..6] of string = ('nx', 'aslr', 'high-entropy', 'large-address', 'terminal-server', 'subsystem-version', 'os-version');
  VersionKeys: array[0..8] of string = ('CompanyName', 'FileDescription', 'ProductName',
    'InternalName', 'OriginalFilename', 'LegalCopyright', 'LegalTrademarks', 'Comments', 'PrivateBuild');

constructor TModernOptions.Create(const AText: string);
const Keys = '|manifest-id|manifest-language|create-manifest|identity|dpi|common-controls|long-path|' +
  'code-page|heap|supported-os|execution-level|printer-isolation|high-resolution-scroll|ultra-resolution-scroll|' +
  'nx|aslr|high-entropy|large-address|terminal-server|subsystem-version|os-version|checksum|' +
  'version-id|version-language|create-version|file-version|product-version|mark-patched|' +
  'risk-accepted|allow-signature-invalidation|CompanyName|FileDescription|ProductName|InternalName|' +
  'OriginalFilename|LegalCopyright|LegalTrademarks|Comments|PrivateBuild|';
var Lines: TStringList; Line, Key, Value: string; I, P: Integer;
  procedure Choice(const Name, Allowed: string);
  begin ModernNeed(Pos('|' + Get(Name) + '|', Allowed) > 0, 'Invalid modernization value for ' + Name); end;
begin
  inherited Create; FValues := TStringList.Create; Lines := nil;
  try
    ModernNeed((Length(AText) <= 65536) and (Pos(#0, AText) = 0), 'Modernization recipe exceeds budget or contains NUL');
    FValues.CaseSensitive := True; FValues.NameValueSeparator := '=';
    Lines := TStringList.Create; Lines.Text := AText;
    for I := 0 to Lines.Count - 1 do
    begin
      Line := Trim(Lines[I]); if (Line = '') or (Line[1] = ';') then Continue;
      P := Pos('=', Line); ModernNeed(P > 1, 'Expected key=value in modernization recipe');
      Key := Trim(Copy(Line, 1, P - 1)); Value := Trim(Copy(Line, P + 1, MaxInt));
      ModernNeed(Pos('|' + Key + '|', Keys) > 0, 'Unknown modernization key: ' + Key);
      ModernNeed(FValues.IndexOfName(Key) < 0, 'Duplicate modernization key: ' + Key);
      ModernNeed(Length(Value) <= 8192, 'Modernization value exceeds budget'); FValues.Add(Key + '=' + Value);
    end;
    Choice('dpi', '|keep|unaware|system|permonitor|permonitorv2|gdi-scaled|');
    Choice('common-controls', '|keep|v6|'); Choice('long-path', '|keep|true|false|');
    Choice('code-page', '|keep|UTF-8|Legacy|'); Choice('heap', '|keep|segment|default|');
    Choice('supported-os', '|keep|vista|windows7|windows8|windows81|windows10|');
    Choice('execution-level', '|keep|asInvoker|highestAvailable|requireAdministrator|');
    Choice('printer-isolation', '|keep|true|false|'); Choice('high-resolution-scroll', '|keep|true|false|');
    Choice('ultra-resolution-scroll', '|keep|true|false|');
    Choice('nx', '|keep|enable|'); Choice('aslr', '|keep|enable|'); Choice('high-entropy', '|keep|enable|');
    Choice('large-address', '|keep|enable|'); Choice('terminal-server', '|keep|enable|');
    Choice('subsystem-version', '|keep|6.0|6.1|6.2|6.3|10.0|'); Choice('os-version', '|keep|6.0|6.1|6.2|6.3|10.0|');
    for Key in BooleanKeys do
      Choice(Key, '|keep|true|false|');
    Number('manifest-id', 1, 1, 65535); Number('manifest-language', -1, -1, 65535);
    Number('version-id', 1, 1, 65535); Number('version-language', -1, -1, 65535);
    if Has('file-version') then ModernVersionNumber(Get('file-version'));
    if Has('product-version') then ModernVersionNumber(Get('product-version'));
    if Has('identity') then
    begin
      Value := Get('identity'); ModernNeed((Length(Value) > 0) and (Length(Value) <= 128), 'Invalid manifest identity');
      for P := 1 to Length(Value) do ModernNeed(CharInSet(Value[P], ['a'..'z', 'A'..'Z', '0'..'9', '.', '_', '-']), 'Invalid identity character');
    end;
  finally Lines.Free; end;
end;

destructor TModernOptions.Destroy;
begin FValues.Free; inherited; end;
function TModernOptions.Has(const AKey: string): Boolean;
begin Result := FValues.IndexOfName(AKey) >= 0; end;
function TModernOptions.Get(const AKey, ADefault: string): string;
var I: Integer;
begin I := FValues.IndexOfName(AKey); if I < 0 then Result := ADefault else Result := FValues.ValueFromIndex[I]; end;
function TModernOptions.Enabled(const AKey: string): Boolean;
begin Result := Get(AKey) = 'true'; end;
function TModernOptions.Number(const AKey: string; ADefault, AMin, AMax: Integer): Integer;
var S: string;
begin
  S := Get(AKey, IntToStr(ADefault));
  ModernNeed(TryStrToInt(S, Result) and (Result >= AMin) and (Result <= AMax), 'Invalid integer for ' + AKey);
end;
function TModernOptions.Text: string;
begin Result := FValues.Text; end;
function TModernOptions.ManifestWanted: Boolean;
var K: string;
begin
  Result := Enabled('create-manifest');
  for K in ManifestKeys do
    if (K <> 'create-manifest') and (Get(K) <> 'keep') then Exit(True);
end;
function TModernOptions.VersionWanted: Boolean;
var K: string;
begin
  Result := Enabled('create-version') or Has('file-version') or Has('product-version') or Enabled('mark-patched');
  for K in VersionKeys do if Has(K) then Exit(True);
end;
function TModernOptions.BehaviorChanged: Boolean;
var K: string;
begin
  Result := ManifestWanted;
  for K in BehaviorKeys do
    if Get(K) <> 'keep' then Exit(True);
end;
function TModernOptions.VersionChanges: TVersionChanges;
var K: string; N: Integer;
begin
  Result := Default(TVersionChanges); Result.FileVersion := Get('file-version', ''); Result.ProductVersion := Get('product-version', '');
  Result.MarkPatched := Enabled('mark-patched');
  for K in VersionKeys do if Has(K) then
  begin N := Length(Result.Text); SetLength(Result.Text, N + 1); Result.Text[N].Key := K; Result.Text[N].Value := Get(K, ''); end;
end;
function TModernOptions.Warnings: string;
var S: TStringList;
begin
  S := TStringList.Create;
  try
    S.Add('Metadata and loader opt-ins do not translate code, upgrade a runtime or prove compatibility.');
    if BehaviorChanged then S.Add('Behavior changes require risk-accepted=true and a separate Windows runtime check.');
    if Get('dpi') <> 'keep' then S.Add('DPI declarations do not add layout handling. Per-monitor modes require application support; GDI scaling does not scale every bitmap/control.');
    if Get('long-path') = 'true' then S.Add('Long paths also depend on system policy and compatible APIs/buffer handling.');
    if Get('code-page') <> 'keep' then S.Add('Changing the active code page can corrupt assumptions about ANSI text and external data; Legacy is a Windows 11 setting.');
    if Get('heap') <> 'keep' then S.Add('Heap selection affects Win32 heap APIs, not every custom allocator. Segment heap requires a supporting OS.');
    if Get('execution-level') <> 'keep' then S.Add('An explicit execution level disables file/registry virtualization; uiAccess is never newly enabled.');
    if Get('supported-os') <> 'keep' then S.Add('supportedOS changes compatibility behavior; it is a declaration, not a successful compatibility test.');
    if Get('nx') = 'enable' then S.Add('NX opt-in can break legacy executable data or improperly protected generated code.');
    if (Get('aslr') = 'enable') or (Get('high-entropy') = 'enable') then S.Add('Relocation validation proves table structure, not the completeness of absolute pointer fixups.');
    if Get('large-address') = 'enable' then S.Add('Large-address opt-in requires pointer arithmetic and dependencies that tolerate large addresses.');
    if (Get('subsystem-version') <> 'keep') or (Get('os-version') <> 'keep') then S.Add('Raising version headers does not upgrade the program and may exclude older operating systems.');
    if VersionWanted then S.Add('Version text is metadata only; selected text fields update all StringTables in the chosen version resource; unedited fields and translation records are retained.');
    S.Add('Resources are rebuilt without deleting unselected payloads. Application overlays require an explicit layout-risk acknowledgement; EOF-relative layouts and self-integrity checks may still break.');
    S.Add('Existing certificate bytes are retained. Any signature affected by changes must be re-created by its owner.');
    S.Add('CFG, CET, SafeSEH, x86-to-x64 conversion and Unicode API conversion are not fabricated by this editor.');
    Result := S.Text;
  finally S.Free; end;
end;

function ModernProfile(const AName: string): string;
begin
  if AName = 'legacy-gdi' then Result := 'create-manifest=true'#13#10'dpi=gdi-scaled'#13#10'common-controls=v6'#13#10
  else if AName = 'desktop' then Result := 'create-manifest=true'#13#10'dpi=permonitorv2'#13#10'common-controls=v6'#13#10'long-path=true'#13#10'supported-os=windows10'#13#10
  else if AName = 'headers' then Result := 'nx=enable'#13#10'aslr=enable'#13#10
  else if AName = 'metadata' then Result := 'mark-patched=true'#13#10
  else if AName = 'custom' then Result := ''
  else raise ERestoreWorkbench.Create('Unknown modernization profile');
  Result := Result + 'checksum=true'#13#10'risk-accepted=false'#13#10'allow-signature-invalidation=false'#13#10;
end;

function ModernField(Image: TWorkbenchImage; const AKey: string): TWorkbenchField;
var F: TWorkbenchField;
begin
  for F in Image.Fields do if F.Key = AKey then Exit(F);
  raise ERestoreWorkbench.Create('Missing PE field: ' + AKey);
end;

procedure ModernRequireEditable(const AImage: TBytes; AAllowSigned: Boolean);
var Image: TWorkbenchImage; D: TWorkbenchDirectory; P: Int64; Machine, Subsystem: UInt64;
begin
  Image := TWorkbenchImage.Create(AImage);
  try
    Image.ValidateForWrite; Machine := ModernField(Image, 'coff.machine').Value; Subsystem := ModernField(Image, 'windows.subsystem').Value;
    ModernNeed(((Machine = $014C) and not Image.Is64) or ((Machine = $8664) and Image.Is64), 'Modernization supports x86/x64 desktop images only');
    ModernNeed((Subsystem = 2) or (Subsystem = 3), 'Drivers, firmware and Windows CE are not desktop modernization targets');
    for D in Image.Directories do
    begin
      if (D.Index = 4) and ((D.Address <> 0) or (D.Size <> 0)) then
        ModernNeed(AAllowSigned, 'Certificate table present: explicitly acknowledge signature invalidation');
      if (D.Index = 14) and (D.Address <> 0) then
      begin
        ModernNeed(D.Mapped and (D.Size >= 72), 'Truncated CLR header'); P := D.Offset;
        ModernNeed(ModernRead(AImage, P, 4) >= 72, 'Invalid CLR header size');
        ModernNeed((ModernRead(AImage, P + 16, 4) and 8 = 0) and
          (ModernRead(AImage, P + 32, 4) = 0) and (ModernRead(AImage, P + 36, 4) = 0),
          'Strong-name signed/delay-signed assemblies require an owner-controlled rebuild and re-signing');
      end;
    end;
  finally Image.Free; end;
end;

function ModernApplicationOverlay(const AImage: TBytes): Boolean;
var Image: TWorkbenchImage; D: TWorkbenchDirectory; P, CertFirst, CertLast: Int64;
begin
  Result := False; CertFirst := -1; CertLast := -1; Image := TWorkbenchImage.Create(AImage);
  try
    for D in Image.Directories do if (D.Index = 4) and D.Mapped and (D.Address > 0) then
    begin CertFirst := D.Offset; CertLast := D.Offset + D.Size; end;
    P := Image.OverlayOffset;
    while P < Length(AImage) do
    begin
      if (CertFirst >= 0) and (P >= CertFirst) and (P < CertLast) then P := CertLast
      else
      begin
        if AImage[P] <> 0 then Exit(True);
        Inc(P);
      end;
    end;
  finally Image.Free; end;
end;

function ModernChecksum(const AImage: TBytes): TBytes;
var Image: TWorkbenchImage; P, I: Int64; Sum, W: UInt64;
begin
  Image := TWorkbenchImage.Create(AImage);
  try P := ModernField(Image, 'windows.checksum').Offset; finally Image.Free; end;
  Result := Copy(AImage); ModernStore(Result, P, 4, 0); Sum := 0; I := 0;
  while I < Length(Result) do
  begin
    W := Result[I]; if I + 1 < Length(Result) then W := W or (UInt64(Result[I + 1]) shl 8);
    Sum := Sum + W; Sum := (Sum and $FFFF) + (Sum shr 16); Inc(I, 2);
  end;
  Sum := (Sum and $FFFF) + (Sum shr 16); Sum := (Sum and $FFFF) + UInt64(Length(Result));
  ModernStore(Result, P, 4, Sum);
end;

// Unlike the UI inventory this validator does not stop at WorkbenchMaxRows.
// A valid table is necessary, but it does not prove that the producer listed every absolute pointer.
function ValidatedRelocationCount(const AImage: TBytes; Image: TWorkbenchImage): Integer;
var D, RelDir: TWorkbenchDirectory; L: TLayout; Targets: TList<Cardinal>;
  P, Stop, Entry, TargetOffset: Int64; PageRva, BlockSize, Token, Kind, Width: Cardinal;
  Target: UInt64; I, Section: Integer; S: TLayoutSection;
  function At(R: UInt64; N: Cardinal): Int64;
  begin
    ModernNeed((R <= High(Cardinal)) and (R + N <= UInt64(High(Cardinal)) + 1), 'Relocation RVA overflow');
    Result := LayoutRvaToOffset(L, R); Section := LayoutSectionOfRva(L, R);
    ModernNeed((Result >= 0) and (Result <= Length(AImage)) and (N <= UInt64(Length(AImage) - Result)), 'Relocation is not file-backed');
    if Section < 0 then ModernNeed(R + N <= L.SizeOfHeaders, 'Relocation crosses header mapping')
    else
    begin
      S := L.Sections[Section];
      ModernNeed((R - S.VirtualAddress + N <= S.MappedRawSize) and (R - S.VirtualAddress + N <= S.MappedVirtualSize), 'Relocation crosses mapped section');
    end;
  end;
begin
  Result := 0; RelDir := Default(TWorkbenchDirectory);
  for D in Image.Directories do if D.Index = 5 then begin RelDir := D; Break; end;
  if RelDir.Address = 0 then Exit;
  ModernNeed((RelDir.Size >= 8) and (RelDir.Size <= 16 * 1024 * 1024), 'Invalid relocation directory size');
  ModernNeed(LayoutFromImage(AImage, L), 'Invalid relocation image mapping');
  P := At(RelDir.Address, RelDir.Size); Stop := P + RelDir.Size;
  Width := 4; if Image.Is64 then Width := 8;
  Targets := TList<Cardinal>.Create;
  try
    while P < Stop do
    begin
      ModernNeed(Stop - P >= 8, 'Truncated relocation block');
      PageRva := Cardinal(ModernRead(AImage, P, 4)); BlockSize := Cardinal(ModernRead(AImage, P + 4, 4));
      ModernNeed((PageRva and $FFF = 0) and (BlockSize >= 8) and (BlockSize mod 4 = 0) and (BlockSize <= Stop - P), 'Invalid relocation page or block size');
      Entry := P + 8;
      while Entry < P + BlockSize do
      begin
        Token := Cardinal(ModernRead(AImage, Entry, 2)); Inc(Entry, 2); Kind := Token shr 12;
        if Kind = 0 then Continue;
        ModernNeed(((not Image.Is64) and (Kind = 3)) or (Image.Is64 and (Kind = 10)), 'Relocation type not supported for ASLR validation');
        Target := UInt64(PageRva) + (Token and $FFF); TargetOffset := At(Target, Width);
        ModernNeed((TargetOffset + Width <= RelDir.Offset) or (TargetOffset >= RelDir.Offset + RelDir.Size), 'Relocation target intersects its own table');
        ModernNeed(Targets.Count < 1048576, 'Relocation target budget reached'); Targets.Add(Cardinal(Target));
      end;
      Inc(P, BlockSize);
    end;
    Targets.Sort;
    for I := 1 to Targets.Count - 1 do ModernNeed(UInt64(Targets[I - 1]) + Width <= Targets[I], 'Overlapping or duplicate relocation targets');
    Result := Targets.Count;
  finally Targets.Free; end;
end;

function ModernApplyHeaders(const AImage: TBytes; AOptions: TModernOptions): TBytes;
var Image, Check: TWorkbenchImage; Flags, Coff: UInt64; Count: Integer;
  F: TWorkbenchField; S: string; Dot: Integer;
  procedure SetField(const Key: string; V: UInt64);
  begin F := ModernField(Image, Key); ModernStore(Result, F.Offset, F.Width, V); end;
  procedure Versions(const OptionName, MajorKey, MinorKey: string);
  begin
    S := AOptions.Get(OptionName); if S = 'keep' then Exit;
    Dot := Pos('.', S); SetField(MajorKey, StrToInt(Copy(S, 1, Dot - 1))); SetField(MinorKey, StrToInt(Copy(S, Dot + 1, MaxInt)));
  end;
begin
  ModernRequireEditable(AImage, AOptions.Enabled('allow-signature-invalidation'));
  ModernNeed(not AOptions.BehaviorChanged or AOptions.Enabled('risk-accepted'), 'Review behavior risks and set risk-accepted=true');
  Result := Copy(AImage); Image := TWorkbenchImage.Create(AImage);
  try
    Flags := ModernField(Image, 'windows.dllCharacteristics').Value; Coff := ModernField(Image, 'coff.characteristics').Value;
    if AOptions.Get('nx') = 'enable' then Flags := Flags or $100;
    if AOptions.Get('large-address') = 'enable' then Coff := Coff or $20;
    if AOptions.Get('terminal-server') = 'enable' then Flags := Flags or $8000;
    if (AOptions.Get('aslr') = 'enable') or (AOptions.Get('high-entropy') = 'enable') then
    begin
      ModernNeed(Coff and 1 = 0, 'ASLR requires non-stripped relocations'); Count := ValidatedRelocationCount(AImage, Image);
      ModernNeed(Count > 0, 'No usable base relocations: ASLR cannot be added by a flag'); Flags := Flags or $40;
    end;
    if AOptions.Get('high-entropy') = 'enable' then
    begin
      ModernNeed(Image.Is64 and (Coff and $20 <> 0), 'High entropy requires PE32+ and LARGE_ADDRESS_AWARE (enable it explicitly)');
      Flags := Flags or $20;
    end;
    SetField('windows.dllCharacteristics', Flags); SetField('coff.characteristics', Coff);
    Versions('subsystem-version', 'windows.subsystemMajor', 'windows.subsystemMinor');
    Versions('os-version', 'windows.osMajor', 'windows.osMinor');
  finally Image.Free; end;
  if AOptions.Get('checksum', 'true') = 'true' then Result := ModernChecksum(Result);
  Check := TWorkbenchImage.Create(Result); try Check.ValidateForWrite; finally Check.Free; end;
end;

function ModernAudit(const AImage: TBytes): TArray<TModernFinding>;
var Rows: TList<TModernFinding>; Image: TWorkbenchImage; F: TModernFinding; D: TWorkbenchDirectory;
  Flags, Coff, Machine, Subsystem: UInt64; R: TModernResource; Resources: TModernResourceList;
  Count: Integer; S: TWorkbenchSection;
  procedure Add(const Category, Feature, State, Detail: string);
  begin F.Category := Category; F.Feature := Feature; F.State := State; F.Detail := Detail; Rows.Add(F); end;
  procedure Flag(const Name: string; Value, Mask: UInt64; const Detail: string);
  var State: string;
  begin if Value and Mask <> 0 then State := 'declared' else State := 'not declared'; Add('Headers', Name, State, Detail); end;
begin
  Rows := TList<TModernFinding>.Create; Image := nil;
  try
    Image := TWorkbenchImage.Create(AImage); Flags := ModernField(Image, 'windows.dllCharacteristics').Value;
    Coff := ModernField(Image, 'coff.characteristics').Value; Machine := ModernField(Image, 'coff.machine').Value;
    Subsystem := ModernField(Image, 'windows.subsystem').Value;
    Add('Image', 'Machine / subsystem', '0x' + IntToHex(Machine, 4) + ' / ' + UIntToStr(Subsystem), 'No instruction-set or subsystem conversion is performed.');
    try Image.ValidateForWrite; Add('Image', 'Workbench write layout', 'accepted', 'Structural preflight, not a Windows loader execution test.');
    except on E: Exception do Add('Image', 'Workbench write layout', 'blocked', E.Message); end;
    Flag('NX / DEP', Flags, $100, 'A declared opt-in is not proof of executable-data compatibility.');
    Flag('ASLR', Flags, $40, 'Requires usable and complete relocations.');
    Flag('High entropy ASLR', Flags, $20, 'PE32+ plus ASLR and large-address compatibility are required.');
    Flag('Large address aware', Coff, $20, 'No pointer-width conversion is performed.');
    Flag('Terminal server aware', Flags, $8000, 'A loader compatibility declaration.');
    Flag('Control Flow Guard', Flags, $4000, 'Inventory only; this editor does not insert compiler instrumentation.');
    try
      Count := ValidatedRelocationCount(AImage, Image);
      Add('Headers', 'Base relocation targets', IntToStr(Count), 'Parsed targets; completeness cannot be inferred.');
    except on E: Exception do Add('Headers', 'Base relocation targets', 'not validated', E.Message); end;
    for S in Image.Sections do if (S.Characteristics and $A0000000) = $A0000000 then
      Add('Sections', S.Name, 'writable + executable', 'Not changed automatically: packers and generated-code runtimes may rely on this.');
    for D in Image.Directories do
    begin
      if (D.Index = 4) and (D.Address <> 0) then Add('Integrity', 'Certificate table', 'present', 'Signature validity is not verified; editing requires explicit acknowledgement.');
      if (D.Index = 14) and (D.Address <> 0) then Add('Runtime', 'CLR', 'present', 'Native edits do not upgrade the CLR; strong/delay-signed assemblies are blocked.');
    end;
    try
      Resources := ModernResources(AImage);
      for R in Resources do
        if (R.TypeKey = '#24') or (R.TypeKey = '#16') or (R.TypeKey = '#14') then
          Add('Resources', R.TypeKey + '/' + R.NameKey + '/' + IntToStr(R.Language), IntToStr(Length(R.Data)) + ' bytes',
            '24=manifest, 16=version, 14=icon group; resource languages are selected explicitly.');
      Add('Resources', 'Total leaves', IntToStr(Length(Resources)), 'Unselected resource payloads are preserved by the modernizer.');
    except on E: Exception do Add('Resources', 'Resource tree', 'invalid', E.Message); end;
    if ModernApplicationOverlay(AImage) then Add('Layout', 'Application overlay', 'present',
      'Resource rebuilding may change EOF-relative layout. Explicit risk acknowledgement is required; self-extracting/bundled application compatibility is not proven.');
    Add('Limits', 'Code modernization', 'not performed', 'No x86-to-x64, Unicode API rewriting, CFG/CET synthesis or dependency replacement.');
    Result := Rows.ToArray;
  finally Image.Free; Rows.Free; end;
end;

function ModernAuditText(const AImage: TBytes): string;
var R: TModernFinding; Lines: TStringList;
begin
  Lines := TStringList.Create;
  try
    for R in ModernAudit(AImage) do Lines.Add(R.Category + ' | ' + R.Feature + ' | ' + R.State + sLineBreak + '  ' + R.Detail);
    Result := Lines.Text;
  finally Lines.Free; end;
end;

function ModernDecodeXml(const AData: TBytes): string;
var Start, Count, I, Code: Integer; Big: Boolean; B: TBytes;
begin
  ModernNeed(Length(AData) <= 1024 * 1024, 'Manifest size exceeds budget');
  if Length(AData) = 0 then Exit(''); Start := 0; Big := False;
  if (Length(AData) >= 2) and (AData[0] = $FF) and (AData[1] = $FE) then Start := 2
  else if (Length(AData) >= 2) and (AData[0] = $FE) and (AData[1] = $FF) then begin Start := 2; Big := True; end
  else if (Length(AData) >= 4) and (AData[0] = $3C) and (AData[1] = 0) then Start := -1
  else if (Length(AData) >= 4) and (AData[0] = 0) and (AData[1] = $3C) then begin Start := -1; Big := True; end;
  if Start <> 0 then
  begin
    if Start < 0 then Start := 0; Count := Length(AData) - Start;
    ModernNeed(Count mod 2 = 0, 'Odd UTF-16 manifest size'); B := Copy(AData, Start, Count);
    if Big then for I := 0 to Count div 2 - 1 do
    begin Start := B[I * 2]; B[I * 2] := B[I * 2 + 1]; B[I * 2 + 1] := Byte(Start); end;
    I := 0;
    while I < Count do
    begin
      Code := Integer(ModernRead(B, I, 2)); Inc(I, 2);
      if (Code >= $D800) and (Code <= $DBFF) then
      begin
        ModernNeed(I < Count, 'Truncated UTF-16 surrogate pair'); Code := Integer(ModernRead(B, I, 2)); Inc(I, 2);
        ModernNeed((Code >= $DC00) and (Code <= $DFFF), 'Invalid UTF-16 low surrogate');
      end
      else ModernNeed((Code < $DC00) or (Code > $DFFF), 'Isolated UTF-16 low surrogate');
    end;
    Result := TEncoding.Unicode.GetString(B);
  end
  else Result := WorkbenchUtf8Text(AData);
  ModernNeed(Pos(#0, Result) = 0, 'Manifest contains NUL');
end;

end.
