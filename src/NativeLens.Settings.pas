// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Settings;

interface

type
  TLensSettings = record
    ThemeName: string;
    RefreshMs: Cardinal;
    AutoScan: Boolean;
    ScanHooks: Boolean;
    ScanShellcode: Boolean;
    ScanIat: Boolean;
    ScanThreads: Boolean;
    ScanData: Boolean;
    SaveReports: Boolean;
    // Window and background behaviour
    ProcessTree: Boolean;
    DeepSweep: Boolean;
    EtwTriggers: Boolean;
    // Scan details (indexes follow the NativeMirror enumerations)
    IatMode: Integer;
    ShellcodeMode: Integer;
    DataMode: Integer;
    ObfuscationMode: Integer;
    DotNetPolicy: Integer;
    // the interpreter for the loaders of packed programs: 0 automatic (basic first, advanced as the second way), 1 basic, 2 advanced
    EmuEngine: Integer;
    UseReflection: Boolean;
    IgnoredModules: string;
    // limits of the PE parsers, "name=number,name=number" (see NativeLens.PeTree.PeTreeLimitNames); empty = the defaults
    PeLimits: string;
    DumpSuspicious: Boolean;
    DumpMode: Integer;
    ImportRecovery: Integer;
    MiniDump: Boolean;
    // 0 nothing, 1 ask whether to suspend, 2 suspend automatically
    OnDetection: Integer;
    TrustMicrosoft: Boolean;
    // save memory and files of suspicious processes right away (captures folder)
    AutoCapture: Boolean;
    // knowledge base (.nlkb): '' = the file in the kb folder next to the program (see NativeLens.KbPath); the switch --kb is stronger than this
    KbFile: string;
    // the exact profile name of the build in the knowledge base (for example D13-Win64-Release); '' = every profile
    KbProfile: string;
    class function Default: TLensSettings; static;
    class function Load: TLensSettings; static;
    procedure Save;
  end;

// The file settings.json next to the program. Besides the options of this record it holds the entries of NativeLens.Config (paths, emulation, debug); Save keeps them.
function SettingsFileName: string;

implementation

uses
  System.SysUtils, System.IOUtils, System.JSON, NativeLens.Config;

const
  GeneralSection = 'general';
  ScanSection = 'scan';
  KbSection = 'knowledgeBase';

function SettingsFileName: string;
begin
  Result := ConfigFileName;
end;

// An own section replaces the one of the file; every other entry of the file stays
procedure PutSection(const ARoot: TJSONObject; const AName: string; const ASection: TJSONObject);
begin
  ARoot.RemovePair(AName).Free;
  ARoot.AddPair(AName, ASection);
end;

function ExistingRoot: TJSONObject;
var
  LValue: TJSONValue;
begin
  Result := nil;
  if not FileExists(SettingsFileName) then
    Exit;
  LValue := TJSONObject.ParseJSONValue(TFile.ReadAllText(SettingsFileName, TEncoding.UTF8));
  if LValue is TJSONObject then
    Result := TJSONObject(LValue)
  else
    LValue.Free;
end;

class function TLensSettings.Default: TLensSettings;
begin
  Result.ThemeName := 'Dark';
  Result.RefreshMs := 1000;
  Result.AutoScan := True;
  Result.AutoCapture := True;
  Result.ScanHooks := True;
  Result.ScanShellcode := True;
  Result.ScanIat := False;
  Result.ScanThreads := False;
  Result.ScanData := False;
  Result.SaveReports := True;
  Result.ProcessTree := True;
  Result.DeepSweep := True;
  Result.EtwTriggers := True;
  Result.IatMode := 1;
  Result.ShellcodeMode := 4;
  Result.DataMode := 0;
  Result.ObfuscationMode := 0;
  Result.DotNetPolicy := 0;
  Result.EmuEngine := 0;
  Result.UseReflection := False;
  Result.IgnoredModules := '';
  Result.PeLimits := '';
  Result.DumpSuspicious := False;
  Result.DumpMode := 0;
  Result.ImportRecovery := 0;
  Result.MiniDump := False;
  Result.OnDetection := 0;
  Result.TrustMicrosoft := True;
  Result.KbFile := '';
  Result.KbProfile := '';
end;

function Section(const ARoot: TJSONObject; const AName: string): TJSONObject;
var
  LValue: TJSONValue;
begin
  LValue := ARoot.GetValue(AName);
  if LValue is TJSONObject then
    Result := TJSONObject(LValue)
  else
    Result := nil;
end;

function ReadStr(const ASection: TJSONObject; const AName, ADefault: string): string;
begin
  if (ASection = nil) or not ASection.TryGetValue<string>(AName, Result) then
    Result := ADefault;
end;

function ReadInt(const ASection: TJSONObject; const AName: string; const ADefault: Integer): Integer;
begin
  if (ASection = nil) or not ASection.TryGetValue<Integer>(AName, Result) then
    Result := ADefault;
end;

function ReadBool(const ASection: TJSONObject; const AName: string; const ADefault: Boolean): Boolean;
begin
  if (ASection = nil) or not ASection.TryGetValue<Boolean>(AName, Result) then
    Result := ADefault;
end;

procedure AddInt(const ASection: TJSONObject; const AName: string; const AValue: Integer);
begin
  ASection.AddPair(AName, TJSONNumber.Create(AValue));
end;

procedure AddBool(const ASection: TJSONObject; const AName: string; const AValue: Boolean);
begin
  ASection.AddPair(AName, TJSONBool.Create(AValue));
end;

function FromJson(const ARoot: TJSONObject): TLensSettings;
var
  LGeneral, LScan, LKb: TJSONObject;
begin
  Result := TLensSettings.Default;
  LKb := Section(ARoot, KbSection);
  LGeneral := Section(ARoot, GeneralSection);
  LScan := Section(ARoot, ScanSection);
  Result.ThemeName := ReadStr(LGeneral, 'theme', Result.ThemeName);
  Result.RefreshMs := Cardinal(ReadInt(LGeneral, 'refreshMs', Integer(Result.RefreshMs)));
  Result.ProcessTree := ReadBool(LGeneral, 'processTree', Result.ProcessTree);
  Result.DeepSweep := ReadBool(LGeneral, 'deepSweep', Result.DeepSweep);
  Result.EtwTriggers := ReadBool(LGeneral, 'etwTriggers', Result.EtwTriggers);
  Result.TrustMicrosoft := ReadBool(LGeneral, 'trustMicrosoft', Result.TrustMicrosoft);
  Result.AutoCapture := ReadBool(LGeneral, 'autoCapture', Result.AutoCapture);
  Result.AutoScan := ReadBool(LScan, 'autoScan', Result.AutoScan);
  Result.ScanHooks := ReadBool(LScan, 'hooks', Result.ScanHooks);
  Result.ScanShellcode := ReadBool(LScan, 'shellcode', Result.ScanShellcode);
  Result.ScanIat := ReadBool(LScan, 'iat', Result.ScanIat);
  Result.ScanThreads := ReadBool(LScan, 'threads', Result.ScanThreads);
  Result.ScanData := ReadBool(LScan, 'data', Result.ScanData);
  Result.SaveReports := ReadBool(LScan, 'saveReports', Result.SaveReports);
  Result.IatMode := ReadInt(LScan, 'iatMode', Result.IatMode);
  Result.ShellcodeMode := ReadInt(LScan, 'shellcodeMode', Result.ShellcodeMode);
  Result.DataMode := ReadInt(LScan, 'dataMode', Result.DataMode);
  Result.ObfuscationMode := ReadInt(LScan, 'obfuscationMode', Result.ObfuscationMode);
  Result.DotNetPolicy := ReadInt(LScan, 'dotNetPolicy', Result.DotNetPolicy);
  Result.EmuEngine := ReadInt(LScan, 'emuEngine', Result.EmuEngine);
  Result.UseReflection := ReadBool(LScan, 'reflection', Result.UseReflection);
  Result.IgnoredModules := ReadStr(LScan, 'ignoredModules', Result.IgnoredModules);
  Result.PeLimits := ReadStr(LScan, 'peLimits', Result.PeLimits);
  Result.DumpSuspicious := ReadBool(LScan, 'dumpSuspicious', Result.DumpSuspicious);
  Result.DumpMode := ReadInt(LScan, 'dumpMode', Result.DumpMode);
  Result.ImportRecovery := ReadInt(LScan, 'importRecovery', Result.ImportRecovery);
  Result.MiniDump := ReadBool(LScan, 'miniDump', Result.MiniDump);
  Result.OnDetection := ReadInt(LScan, 'onDetection', Result.OnDetection);
  Result.KbFile := ReadStr(LKb, 'file', Result.KbFile);
  Result.KbProfile := ReadStr(LKb, 'profile', Result.KbProfile);
end;

class function TLensSettings.Load: TLensSettings;
var
  LValue: TJSONValue;
begin
  Result := Default;
  try
    if FileExists(SettingsFileName) then
    begin
      LValue := TJSONObject.ParseJSONValue(TFile.ReadAllText(SettingsFileName, TEncoding.UTF8));
      try
        if LValue is TJSONObject then
          Result := FromJson(TJSONObject(LValue));
      finally
        LValue.Free;
      end;
    end;
  except
    Result := Default;
  end;
  if Result.RefreshMs < 100 then
    Result.RefreshMs := 1000;
end;

procedure TLensSettings.Save;
var
  LRoot, LGeneral, LScan, LKb: TJSONObject;
begin
  try
    LRoot := nil;
    try
      LRoot := ExistingRoot;
    except
      LRoot := nil;
    end;
    if LRoot = nil then
      LRoot := TJSONObject.Create;
    try
      LGeneral := TJSONObject.Create;
      PutSection(LRoot, GeneralSection, LGeneral);
      LGeneral.AddPair('theme', ThemeName);
      AddInt(LGeneral, 'refreshMs', Integer(RefreshMs));
      AddBool(LGeneral, 'processTree', ProcessTree);
      AddBool(LGeneral, 'deepSweep', DeepSweep);
      AddBool(LGeneral, 'etwTriggers', EtwTriggers);
      AddBool(LGeneral, 'trustMicrosoft', TrustMicrosoft);
      AddBool(LGeneral, 'autoCapture', AutoCapture);
      LScan := TJSONObject.Create;
      PutSection(LRoot, ScanSection, LScan);
      AddBool(LScan, 'autoScan', AutoScan);
      AddBool(LScan, 'hooks', ScanHooks);
      AddBool(LScan, 'shellcode', ScanShellcode);
      AddBool(LScan, 'iat', ScanIat);
      AddBool(LScan, 'threads', ScanThreads);
      AddBool(LScan, 'data', ScanData);
      AddBool(LScan, 'saveReports', SaveReports);
      AddInt(LScan, 'iatMode', IatMode);
      AddInt(LScan, 'shellcodeMode', ShellcodeMode);
      AddInt(LScan, 'dataMode', DataMode);
      AddInt(LScan, 'obfuscationMode', ObfuscationMode);
      AddInt(LScan, 'dotNetPolicy', DotNetPolicy);
      AddInt(LScan, 'emuEngine', EmuEngine);
      AddBool(LScan, 'reflection', UseReflection);
      LScan.AddPair('ignoredModules', IgnoredModules);
      LScan.AddPair('peLimits', PeLimits);
      AddBool(LScan, 'dumpSuspicious', DumpSuspicious);
      AddInt(LScan, 'dumpMode', DumpMode);
      AddInt(LScan, 'importRecovery', ImportRecovery);
      AddBool(LScan, 'miniDump', MiniDump);
      AddInt(LScan, 'onDetection', OnDetection);
      LKb := TJSONObject.Create;
      PutSection(LRoot, KbSection, LKb);
      LKb.AddPair('file', KbFile);
      LKb.AddPair('profile', KbProfile);
      TFile.WriteAllText(SettingsFileName, LRoot.Format(2), TEncoding.UTF8);
    finally
      LRoot.Free;
    end;
  except
    // Settings are a convenience; a read-only profile must not stop the program.
  end;
end;

end.
