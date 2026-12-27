// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Compiler;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The compiler of a Delphi program, from independent features. The compiler version number (Delphi 6 = 14.0 ... Delphi 12 = 36.0) is the scale.
// Every feature says "at least" or "at most" a version (what the header of the class table looks like, which kinds of RTTI exist, unit names with a
// namespace, units that were added in a certain release); together they give a window. A version token of the compiler in the file (the string
// "Embarcadero ... 36.0") sets the version exactly: it counts as the strong feature, the others check it. Everything is a window, never more than
// the features show; a file that has no feature gets no profile.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Image, NativeLens.Delphi;

type
  TDelphiCompilerFeature = record
    Text: string;
    Min, Max: Double;          // the version window this feature allows (0 / 99 = open)
    Strong: Boolean;           // a version token
  end;

  TDelphiCompilerProfile = record
    Known: Boolean;            // at least one feature
    MinVersion, MaxVersion: Double;
    Exact: Boolean;            // a version token was found and the other features agree
    Conflict: Boolean;         // the features do not fit together (a token outside the window of the others)
    Product: string;           // "Delphi 12 Athens" or "Delphi 7 ... 2007"
    Features: TArray<TDelphiCompilerFeature>;
  end;

function BuildDelphiCompilerProfile(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiCompilerProfile;
function DelphiVersionName(Version: Double): string;
function CompilerProfileText(const Profile: TDelphiCompilerProfile): string;

implementation

uses NativeLens.Delphi.Resources, NativeLens.Delphi.Libraries, NativeLens.Delphi.TypeInfo;

const
  VersionCount = 25;
  Versions: array[0..VersionCount - 1] of record V: Double; N: string; end = (
    (V: 14.0; N: 'Delphi 6'), (V: 15.0; N: 'Delphi 7'), (V: 17.0; N: 'Delphi 2005'), (V: 18.0; N: 'Delphi 2006'), (V: 18.5; N: 'Delphi 2007'),
    (V: 20.0; N: 'Delphi 2009'), (V: 21.0; N: 'Delphi 2010'), (V: 22.0; N: 'Delphi XE'), (V: 23.0; N: 'Delphi XE2'), (V: 24.0; N: 'Delphi XE3'),
    (V: 25.0; N: 'Delphi XE4'), (V: 26.0; N: 'Delphi XE5'), (V: 27.0; N: 'Delphi XE6'), (V: 28.0; N: 'Delphi XE7'), (V: 29.0; N: 'Delphi XE8'),
    (V: 30.0; N: 'Delphi 10 Seattle'), (V: 31.0; N: 'Delphi 10.1 Berlin'), (V: 32.0; N: 'Delphi 10.2 Tokyo'), (V: 33.0; N: 'Delphi 10.3 Rio'),
    (V: 34.0; N: 'Delphi 10.4 Sydney'), (V: 35.0; N: 'Delphi 11 Alexandria'), (V: 36.0; N: 'Delphi 12 Athens'), (V: 37.0; N: 'Delphi 13'),
    (V: 38.0; N: 'Delphi 13.x'), (V: 99.0; N: 'later'));

function DelphiVersionName(Version: Double): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to VersionCount - 1 do
    if Abs(Versions[I].V - Version) < 0.01 then Exit(Versions[I].N);
end;

function ParseVersion(const Token: string): Double;
var
  P: Integer;
  Whole, Frac: string;
  W, F: Integer;
begin
  Result := 0;
  P := Pos('.', Token);
  if P = 0 then Exit;
  Whole := Copy(Token, 1, P - 1);
  Frac := Copy(Token, P + 1, MaxInt);
  if TryStrToInt(Whole, W) and TryStrToInt(Frac, F) then
  begin
    Result := W;
    if F = 5 then Result := Result + 0.5;
  end;
end;

function BuildDelphiCompilerProfile(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TDelphiCompilerProfile;
var
  List: TArray<TDelphiCompilerFeature>;
  Count: Integer;
  I, J, Header: Integer;
  HasKind: array[0..31] of Boolean;
  Namespaced, Ext: Boolean;
  Names: TArray<string>;
  Pkg: TDelphiPackageResource;
  V, Lo, Hi: Double;
  Unit_: string;

  procedure Add(const Text: string; AMin, AMax: Double; Strong: Boolean = False);
  begin
    if Count = Length(List) then SetLength(List, Count * 2 + 8);
    List[Count].Text := Text;
    List[Count].Min := AMin;
    List[Count].Max := AMax;
    List[Count].Strong := Strong;
    Inc(Count);
  end;

  function HasUnit(const Name: string): Boolean;
  var
    K: Integer;
  begin
    Result := False;
    for K := 0 to High(Names) do
      if Names[K] = Name then Exit(True);
  end;

begin
  Result := Default(TDelphiCompilerProfile);
  Count := 0;
  // the version token of the compiler
  for I := 0 to High(Analysis.CompilerEvidence) do
  begin
    V := ParseVersion(Analysis.CompilerEvidence[I].VersionToken);
    if V > 0 then Add('compiler version string "' + Analysis.CompilerEvidence[I].Vendor + ' ' + Analysis.CompilerEvidence[I].Target + ' ' +
      Analysis.CompilerEvidence[I].VersionToken + '"', V, V, True);
  end;
  // the header of the class table: 19 words up to Delphi 2007, 22 (32 bit) / 25 (64 bit) from Delphi 2009
  Header := 0;
  for I := 0 to High(Analysis.Types.Classes) do
    if Analysis.Types.Classes[I].HeaderSlots > 0 then
    begin
      Header := Analysis.Types.Classes[I].HeaderSlots;
      Break;
    end;
  if (Header = 19) and (Analysis.PointerSize = 4) then Add('class table header of 19 words (no Equals, GetHashCode, ToString)', 14.0, 18.5)
  else if ((Header = 22) and (Analysis.PointerSize = 4)) or ((Header = 25) and (Analysis.PointerSize = 8)) then
    Add('class table header with Equals, GetHashCode and ToString', 20.0, 99.0);
  // (the 64 bit target is added below, only when something else shows a Delphi compiler: every 64 bit program has it)
  // RTTI
  FillChar(HasKind, SizeOf(HasKind), 0);
  for I := 0 to High(Analysis.Rtti.Types.Types) do
    if Analysis.Rtti.Types.Types[I].Kind < 32 then HasKind[Analysis.Rtti.Types.Types[I].Kind] := True;
  if HasKind[tkUString] then Add('UnicodeString type in the RTTI', 20.0, 99.0);
  if HasKind[tkMRecord] then Add('managed record in the RTTI', 34.0, 99.0);
  if Analysis.InitTable.HasTypeTable then Add('type table behind the unit table', 21.0, 99.0);
  Ext := False;
  for I := 0 to High(Analysis.Rtti.Classes) do
    if (Length(Analysis.Rtti.Classes[I].Methods) > 0) or (Length(Analysis.Rtti.Classes[I].Properties) > 0) then
    begin
      Ext := True;
      Break;
    end;
  if Ext then Add('extended RTTI (methods, properties with visibility)', 21.0, 99.0);
  // units
  Namespaced := False;
  SetLength(Names, 0);
  for I := 0 to High(Analysis.Packages) do
  begin
    Pkg := Analysis.Packages[I];
    SetLength(Names, Length(Pkg.Info.Units));
    for J := 0 to High(Pkg.Info.Units) do
    begin
      Unit_ := LowerCase(ByteText(Bytes, Pkg.Info.Units[J].Name));
      Names[J] := Unit_;
      if (Pos('system.', Unit_) = 1) or (Pos('vcl.', Unit_) = 1) or (Pos('winapi.', Unit_) = 1) then Namespaced := True;
    end;
    Break;
  end;
  if Namespaced then Add('unit names with a scope (System., Vcl., Winapi.)', 23.0, 99.0);
  if HasUnit('system.threading') or HasUnit('system.net.httpclient') or HasUnit('system.hash') then Add('System.Threading / System.Net.HttpClient / System.Hash', 28.0, 99.0);
  if HasUnit('system.ansistrings') or HasUnit('ansistrings') then Add('AnsiStrings unit', 25.0, 99.0);
  if HasUnit('themes') or HasUnit('uxtheme') or HasUnit('vcl.themes') or HasUnit('vcl.uxtheme') then Add('Themes / UxTheme units', 15.0, 99.0);
  if (Count > 0) and (Analysis.PointerSize = 8) then Add('64 bit target', 23.0, 99.0);
  // the window
  SetLength(List, Count);
  Result.Features := List;
  Lo := 0;
  Hi := 99.0;
  for I := 0 to Count - 1 do
  begin
    if List[I].Min > Lo then Lo := List[I].Min;
    if List[I].Max < Hi then Hi := List[I].Max;
  end;
  if Count = 0 then Exit;
  Result.Known := True;
  if Lo > Hi then
  begin
    // the features do not fit together: the strong one decides, the conflict is said
    Result.Conflict := True;
    for I := 0 to Count - 1 do
      if List[I].Strong then
      begin
        Lo := List[I].Min;
        Hi := List[I].Max;
      end;
  end;
  Result.MinVersion := Lo;
  Result.MaxVersion := Hi;
  for I := 0 to Count - 1 do
    if List[I].Strong and (List[I].Min = Lo) and (List[I].Max = Hi) then Result.Exact := True;
  Result.Product := DelphiVersionName(Lo);
  if not Result.Exact then
  begin
    if Hi >= 99.0 then Result.Product := DelphiVersionName(Lo) + ' or later'
    else if Abs(Hi - Lo) > 0.01 then Result.Product := DelphiVersionName(Lo) + ' ... ' + DelphiVersionName(Hi);
    if Result.Product = '' then Result.Product := 'version ' + FormatFloat('0.0', Lo) + ' ... ' + FormatFloat('0.0', Hi);
  end;
end;

function CompilerProfileText(const Profile: TDelphiCompilerProfile): string;
var
  I: Integer;
begin
  if not Profile.Known then Exit('no feature that tells the compiler');
  Result := Profile.Product;
  if Profile.Exact then Result := Result + ' (version string in the file)' else Result := Result + ' (window from features, not exact)';
  if Profile.Conflict then Result := Result + ' - the features contradict each other';
  for I := 0 to High(Profile.Features) do
    Result := Result + #13#10 + '  - ' + Profile.Features[I].Text;
end;

end.
