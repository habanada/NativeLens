// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Restore.Abi;

// Export preflight and explicitly supplied ABI contracts. Matching names do not
// identify a signature. A declared contract match is not a runtime proof.
{$B-}

interface

uses System.SysUtils, System.JSON, NativeLens.Restore.Pe;

type
  TRestoreAbiContract = record
    Machine: Word;
    CallingConvention, ResultLayout, ParameterLayout, Packing, Ownership: string;
    Complete: Boolean;
  end;
  TRestoreAbiResult = record
    Status, Detail: string;
    function ToJson: TJSONObject;
  end;
  TRestoreForward = record
    ExportName: string; // '#ordinal' for ordinal-only export
    Ordinal: Integer;   // 0 for automatically assigned named export
    TargetName: string;
  end;
  TRestoreShimSource = record
    DefText, CText, BuildInstructions, TargetSha256: string;
  end;

function AbiDecorationHint(AMachine: Word; const ASymbol: string): string;
function CompareAbiContracts(const AExpected, AActual: TRestoreAbiContract): TRestoreAbiResult;
function InspectAbi(const AOriginalSymbol, ATargetSymbol: string; AMachine: Word;
  const ACandidate: TBytes): TJSONObject;
function BuildForwarderSource(const AShimName, ATargetName: string; AMachine: Word;
  const ATarget: TBytes; const AForwards: TArray<TRestoreForward>): TRestoreShimSource;

implementation

uses System.Classes, System.Generics.Collections, NativeLens.Restore.Layout, NativeLens.Restore.Edits;

function TRestoreAbiResult.ToJson: TJSONObject;
begin
  Result := TJSONObject.Create;
  Result.AddPair('status', Status);
  Result.AddPair('detail', Detail);
  Result.AddPair('abiProven', TJSONBool.Create(False));
end;

function AbiDecorationHint(AMachine: Word; const ASymbol: string): string;
var P, N: Integer;
begin
  if ASymbol.StartsWith('#') then Exit('Ordinal only; no signature evidence');
  if AMachine = $8664 then Exit('x64: platform ABI may apply; signature, vectorcall and ownership unknown');
  P := LastDelimiter('@', ASymbol);
  if (P > 1) and TryStrToInt(Copy(ASymbol, P + 1, MaxInt), N) and (N >= 0) and (N <= 65535) then
  begin
    if ASymbol.StartsWith('_') then Exit(Format('Possible x86 stdcall decoration (%d argument bytes)', [N]));
    if ASymbol.StartsWith('@') then Exit(Format('Possible x86 fastcall decoration (%d argument bytes)', [N]));
  end;
  if ASymbol.StartsWith('?') then Exit('Possible C++ mangled name; full ABI unknown');
  Result := 'Undecorated/unknown; calling convention cannot be established';
end;

function CompareAbiContracts(const AExpected, AActual: TRestoreAbiContract): TRestoreAbiResult;
begin
  Result.Status := 'unknown';
  Result.Detail := 'Supply both documented contracts; binary names are not type information.';
  if (AExpected.Machine <> 0) and (AActual.Machine <> 0) and (AExpected.Machine <> AActual.Machine) then
  begin
    Result.Status := 'mismatch';
    Result.Detail := 'Machine differs';
    Exit;
  end;
  if not (AExpected.Complete and AActual.Complete) or
    not ((AExpected.Machine = $014C) or (AExpected.Machine = $8664)) or (AActual.Machine = 0) or
    (Trim(AExpected.CallingConvention) = '') or (Trim(AActual.CallingConvention) = '') or
    (Trim(AExpected.ResultLayout) = '') or (Trim(AActual.ResultLayout) = '') or
    (Trim(AExpected.ParameterLayout) = '') or (Trim(AActual.ParameterLayout) = '') or
    (Trim(AExpected.Packing) = '') or (Trim(AActual.Packing) = '') or
    (Trim(AExpected.Ownership) = '') or (Trim(AActual.Ownership) = '') then Exit;
  if not SameText(AExpected.CallingConvention, AActual.CallingConvention) or
    (AExpected.ResultLayout <> AActual.ResultLayout) or (AExpected.ParameterLayout <> AActual.ParameterLayout) or
    (AExpected.Packing <> AActual.Packing) or (AExpected.Ownership <> AActual.Ownership) then
  begin
    Result.Status := 'mismatch';
    Result.Detail := 'Declared calling convention, result, parameter layout, packing or ownership differs';
    Exit;
  end;
  Result.Status := 'declared-match';
  Result.Detail := 'The supplied canonical contracts match; verify implementation, behavior and runtime separately.';
end;

function InspectAbi(const AOriginalSymbol, ATargetSymbol: string; AMachine: Word;
  const ACandidate: TBytes): TJSONObject;
var Pe: TRestorePe; Status: string;
begin
  Pe := TRestorePe.Create(ACandidate);
  try
    if not Pe.IsDll or (Pe.Machine <> AMachine) then Status := 'image-mismatch'
    else case Pe.ExportKind(ATargetSymbol) of
      ekPresent: Status := 'export-present';
      ekForwarded: Status := 'forwarder-unresolved';
    else Status := 'missing-export'; end;
    Result := TJSONObject.Create;
    try
      Result.AddPair('status', Status);
      Result.AddPair('original', AOriginalSymbol);
      Result.AddPair('target', ATargetSymbol);
      Result.AddPair('machine', RestoreMachineName(Pe.Machine));
      Result.AddPair('candidateSha256', RestoreHash(ACandidate));
      Result.AddPair('originalHint', AbiDecorationHint(AMachine, AOriginalSymbol));
      Result.AddPair('targetHint', AbiDecorationHint(Pe.Machine, ATargetSymbol));
      Result.AddPair('forwarder', Pe.ForwarderTarget(ATargetSymbol));
      Result.AddPair('abiProven', TJSONBool.Create(False));
    except Result.Free; raise; end;
  finally Pe.Free; end;
end;

// Restricted DEF spelling; refuse symbols requiring linker-specific quoting.
function SafeDefSymbol(const S: string): Boolean;
var C: Char;
begin
  Result := (S <> '') and (Length(S) <= 255);
  if Result then for C in S do
    if not CharInSet(C, ['A'..'Z', 'a'..'z', '0'..'9', '_', '@', '?', '$']) then Exit(False);
end;

function BuildForwarderSource(const AShimName, ATargetName: string; AMachine: Word;
  const ATarget: TBytes; const AForwards: TArray<TRestoreForward>): TRestoreShimSource;
var
  Pe: TRestorePe;
  Names: TDictionary<string, Boolean>;
  Ordinals: TDictionary<Integer, Boolean>;
  F: TRestoreForward;
  Lines: TStringList;
  N, TargetBase, ShimBase, Line, Flags: string;
  O: Integer;
begin
  RestoreRequire(ValidDllName(AShimName) and ValidDllName(ATargetName) and
    SameText(ExtractFileExt(AShimName), '.dll') and SameText(ExtractFileExt(ATargetName), '.dll') and
    not SameText(AShimName, ATargetName), 'Use different ordinary DLL names');
  ShimBase := ChangeFileExt(AShimName, '');
  TargetBase := ChangeFileExt(ATargetName, '');
  RestoreRequire(SafeDefSymbol(ShimBase) and SafeDefSymbol(TargetBase), 'DLL basename requires unsupported DEF quoting');
  RestoreRequire((Length(AForwards) > 0) and (Length(AForwards) <= 2048), 'Forwarder count outside limit');
  Pe := TRestorePe.Create(ATarget);
  Names := nil;
  Ordinals := nil;
  Lines := nil;
  try
    RestoreRequire(Pe.IsDll and (Pe.Machine = AMachine), 'Forwarder target architecture differs');
    Names := TDictionary<string, Boolean>.Create;
    Ordinals := TDictionary<Integer, Boolean>.Create;
    Lines := TStringList.Create;
    Lines.Add('LIBRARY ' + ShimBase);
    Lines.Add('EXPORTS');
    for F in AForwards do
    begin
      RestoreRequire(ValidRestoreSymbol(F.TargetName) and (F.TargetName.StartsWith('#') or SafeDefSymbol(F.TargetName)), 'Unsupported target export spelling');
      RestoreRequire(Pe.ExportKind(F.TargetName) = ekPresent, 'Target export missing or is itself forwarded: ' + F.TargetName);
      O := F.Ordinal;
      N := F.ExportName;
      Flags := '';
      if N.StartsWith('#') then
      begin
        RestoreRequire(ValidRestoreSymbol(N), 'Invalid ordinal export');
        RestoreRequire((O = 0) or (O = StrToInt(Copy(N, 2, MaxInt))), 'Ordinal mismatch');
        O := StrToInt(Copy(N, 2, MaxInt));
        RestoreRequire(O > 0, 'Ordinal zero is not supported by this DEF generator');
        N := 'NLOrdinal' + IntToStr(O);
        Flags := ' NONAME';
      end;
      RestoreRequire(SafeDefSymbol(N), 'Unsupported export spelling');
      RestoreRequire((O >= 0) and (O <= High(Word)), 'Ordinal outside range');
      RestoreRequire(not Names.ContainsKey(N), 'Duplicate export name');
      Names.Add(N, True);
      if O <> 0 then
      begin
        RestoreRequire(not Ordinals.ContainsKey(O), 'Duplicate export ordinal');
        Ordinals.Add(O, True);
      end;
      Line := '  ' + N + '=' + TargetBase + '.' + F.TargetName;
      if O <> 0 then Line := Line + ' @' + IntToStr(O);
      Lines.Add(Line + Flags);
    end;
    Result.DefText := Lines.Text;
    Result.CText := '/* Link anchor only. No fake success stubs or DllMain. */' + sLineBreak + 'int NativeLensRestoreLinkAnchor = 0;' + sLineBreak;
    Result.BuildInstructions := 'Save as shim.def and anchor.c; use a Visual Studio Developer Command Prompt for ' + RestoreMachineName(AMachine) + '.' + sLineBreak +
      'cl /nologo /c anchor.c' + sLineBreak + 'link /nologo /dll /noentry /def:shim.def /out:' + AShimName + ' anchor.obj' + sLineBreak +
      'Inspect the produced exports and deploy the exact target DLL. Forwarding preserves the caller ABI, not semantic compatibility. No compilation or installation is performed.';
    Result.TargetSha256 := RestoreHash(ATarget);
  finally
    Lines.Free;
    Ordinals.Free;
    Names.Free;
    Pe.Free;
  end;
end;

end.
