// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeSideload;

// DLL side-loading, seen from a file on disk (nothing is started, nothing is loaded).
//
// Windows looks for an imported DLL first in the folder of the program, unless the DLL is a KnownDLL (those always
// come from the system folder) or an API set. A DLL with the name of a Windows library that lies beside a program is
// loaded instead of the real one. The classic misuse: a signed program is copied next to a DLL that is not signed and
// carries the name of a library it imports; the trusted program then runs the foreign code.
//
// Two views:
//   program: the imports of the program against the files in its folder;
//   library: a DLL that carries the name of a Windows library but lies outside the Windows folder.
//
// What this is not: a model of the whole search order (SetDllDirectory, LoadLibraryEx flags, manifests, PATH and the
// current directory of the process change it), and nothing about DLLs that the program loads by name at run time.
// The imports of a DLL are looked up in the folder of the program that loads it, so for a DLL only the library view runs.

interface

uses
  Winapi.Windows, System.SysUtils, System.StrUtils, System.Generics.Collections, System.Win.Registry,
  NativeProcesses.Signatures;

type
  TSideloadHit = record
    // load.* tag for the hypotheses
    Tag: string;
    // 0 information, 1 worth a look, 2 notable, 3 the side-loading pattern
    Level: Integer;
    DllName: string;
    // the file the finding is about (the copy beside the program, or the analysed DLL)
    Path: string;
    Text: string;
  end;

  TSideloadCheck = record
    Done: Boolean;
    SignaturesChecked: Boolean;
    ProgramSigned: Boolean;
    // the current user may add files to the folder of the program (FILE_ADD_FILE, no file is written); asked for signed
    // programs with open Windows names and for programs whose manifest asks for administrator rights
    FolderWritable: Boolean;
    // requestedExecutionLevel of the manifest; Elevated: requireAdministrator or highestAvailable
    ExecutionLevel: string;
    Elevated: Boolean;
    // imported Windows DLL names that are no KnownDLL and are not beside the program: the folder decides what is loaded
    OpenNames: TArray<string>;
    Hits: TArray<TSideloadHit>;
  end;

// APath: the file on disk. AImportDlls: names of the imported and delay-imported DLLs. AProgramVerdict: the verdict of
// the signature of the file itself ('Trusted', 'Unsigned' ...; '' when not checked). AVerify: check the signatures of the
// DLLs found beside the program (WinVerifyTrust; takes time); without it the copies are reported with an unknown signature.
// AExecutionLevel: requestedExecutionLevel of the manifest ('' when there is none).
function CheckSideloading(const APath: string; const AImportDlls: TArray<string>; const AIsDll: Boolean;
  const AProgramVerdict: string; const AVerify: Boolean; const AExecutionLevel: string = ''): TSideloadCheck;

// The finding lines for the report (level >= 1, and the note on the open names of a signed program in a writable folder).
function SideloadWarnings(const ACheck: TSideloadCheck): TArray<string>;

implementation

uses
  System.Classes, System.IOUtils;

const
  MaxSignatureChecks = 32;
  FileAddFile = $0002;
  // libraries that programs ship beside themselves on purpose; their copies say nothing
  Redistributable: array[0..11] of string = ('vcruntime', 'msvcp', 'msvcr', 'concrt', 'vccorlib', 'ucrtbase',
    'mfc', 'atl', 'api-ms-', 'd3dcompiler', 'libcrypto', 'libssl');

var
  GKnownDlls: TDictionary<string, Boolean>;
  GLock: TObject;

function SystemRoot: string;
begin
  Result := IncludeTrailingPathDelimiter(GetEnvironmentVariable('SystemRoot'));
  if Result = '\' then
    Result := '';
end;

// The KnownDLLs of the registry; ntdll and kernelbase are not listed there but are always taken from the system.
function IsKnownDll(const AName: string): Boolean;
var
  LReg: TRegistry;
  LNames: TStringList;
  LValue, LKey: string;
  LKeys: TArray<string>;
begin
  TMonitor.Enter(GLock);
  try
    if GKnownDlls = nil then
    begin
      GKnownDlls := TDictionary<string, Boolean>.Create;
      GKnownDlls.AddOrSetValue('ntdll.dll', True);
      GKnownDlls.AddOrSetValue('kernelbase.dll', True);
      GKnownDlls.AddOrSetValue('kernel32.dll', True);
      LReg := TRegistry.Create(KEY_READ);
      LNames := TStringList.Create;
      try
        LReg.RootKey := HKEY_LOCAL_MACHINE;
        // KnownDLLs32 lists the ones of 32-bit programs on 64-bit Windows where it exists
        LKeys := ['KnownDLLs', 'KnownDLLs32'];
        for LKey in LKeys do
          if LReg.OpenKeyReadOnly('SYSTEM\CurrentControlSet\Control\Session Manager\' + LKey) then
          begin
            LNames.Clear;
            LReg.GetValueNames(LNames);
            for LValue in LNames do
              try
                if LReg.GetDataType(LValue) in [rdString, rdExpandString] then
                  GKnownDlls.AddOrSetValue(LowerCase(LReg.ReadString(LValue)), True);
              except
                // a value of another type is no DLL name
              end;
            LReg.CloseKey;
          end;
      finally
        LNames.Free;
        LReg.Free;
      end;
    end;
    Result := GKnownDlls.ContainsKey(LowerCase(AName));
  finally
    TMonitor.Exit(GLock);
  end;
end;

function IsWindowsDllName(const AName: string): Boolean;
var
  LRoot: string;
begin
  LRoot := SystemRoot;
  Result := (LRoot <> '') and (FileExists(LRoot + 'System32\' + AName) or FileExists(LRoot + 'SysWOW64\' + AName));
end;

function IsRedistributable(const AName: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to High(Redistributable) do
    if StartsText(Redistributable[I], AName) then
      Exit(True);
  Result := StartsText('ext-ms-', AName);
end;

function IsSignedFile(const APath: string): Boolean;
var
  LInspector: TNativeSignatureInspector;
begin
  try
    LInspector := TNativeSignatureInspector.Create;
    try
      Result := LInspector.InspectFile(APath).Verdict = TNativeSignatureVerdict.Trusted;
    finally
      LInspector.Free;
    end;
  except
    Result := False;
  end;
end;

// Asks for the right to add a file to the folder; the handle is closed again, nothing is written.
function FolderAcceptsFiles(const AFolder: string): Boolean;
var
  LHandle: THandle;
begin
  LHandle := CreateFile(PChar(ExcludeTrailingPathDelimiter(AFolder)), FileAddFile,
    FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0);
  Result := LHandle <> INVALID_HANDLE_VALUE;
  if Result then
    CloseHandle(LHandle);
end;

procedure AddHit(var ACheck: TSideloadCheck; const ATag: string; const ALevel: Integer; const ADll, APath, AText: string);
var
  LHit: TSideloadHit;
begin
  LHit.Tag := ATag;
  LHit.Level := ALevel;
  LHit.DllName := ADll;
  LHit.Path := APath;
  LHit.Text := AText;
  ACheck.Hits := ACheck.Hits + [LHit];
end;

function CheckSideloading(const APath: string; const AImportDlls: TArray<string>; const AIsDll: Boolean;
  const AProgramVerdict: string; const AVerify: Boolean; const AExecutionLevel: string): TSideloadCheck;
var
  LFolder, LRoot, LName, LLocal: string;
  LSeen: TDictionary<string, Boolean>;
  LChecks, LOwnUnsigned, LOwnTotal: Integer;
  LSigned: Boolean;
  LOwnSample: string;
begin
  Result := Default(TSideloadCheck);
  if (APath = '') or not FileExists(APath) then
    Exit;
  LRoot := SystemRoot;
  LFolder := IncludeTrailingPathDelimiter(ExtractFilePath(TPath.GetFullPath(APath)));
  // files of Windows itself are what the others are compared with
  if (LRoot <> '') and StartsText(LRoot, LFolder) then
    Exit;
  Result.Done := True;
  Result.SignaturesChecked := AVerify;
  Result.ProgramSigned := SameText(AProgramVerdict, 'Trusted');
  LChecks := 0;

  if AIsDll then
  begin
    // the library view: a Windows name outside the Windows folder
    LName := LowerCase(ExtractFileName(APath));
    if IsWindowsDllName(LName) and not IsRedistributable(LName) then
    begin
      if AProgramVerdict = '' then
        AddHit(Result, 'load.windows-name-dll', 1, LName, APath,
          Format('The DLL carries the name of the Windows library %s but lies outside the Windows folder ' +
            '(signature not checked)', [LName]))
      else if Result.ProgramSigned then
        AddHit(Result, 'load.windows-name-copy', 0, LName, APath,
          Format('The DLL carries the name of the Windows library %s and has a valid signature: a copy of a ' +
            'signed library', [LName]))
      else
        AddHit(Result, 'load.windows-name-dll.unsigned', 2, LName, APath,
          Format('The DLL carries the name of the Windows library %s, is not validly signed (%s) and lies outside ' +
            'the Windows folder: the form of a DLL that is put beside a program to be loaded instead of the real one',
            [LName, AProgramVerdict]));
    end;
    Exit;
  end;

  // the program view: what Windows would take from the folder of the program
  LSeen := TDictionary<string, Boolean>.Create;
  try
    LOwnUnsigned := 0;
    LOwnTotal := 0;
    LOwnSample := '';
    for LName in AImportDlls do
    begin
      if (LName = '') or LSeen.ContainsKey(LowerCase(LName)) then
        Continue;
      LSeen.Add(LowerCase(LName), True);
      if StartsText('api-ms-', LName) or StartsText('ext-ms-', LName) then
        Continue;
      LLocal := LFolder + LName;
      if IsWindowsDllName(LName) then
      begin
        if IsKnownDll(LName) or IsRedistributable(LName) then
          Continue;
        if not FileExists(LLocal) then
        begin
          Result.OpenNames := Result.OpenNames + [LowerCase(LName)];
          Continue;
        end;
        if not AVerify or (LChecks >= MaxSignatureChecks) then
        begin
          AddHit(Result, 'load.local-copy', 1, LName, LLocal,
            Format('%s, a Windows library the program imports, lies beside the program: Windows loads this copy ' +
              'instead of the one in the system folder (signature not checked)', [LName]));
          Continue;
        end;
        Inc(LChecks);
        LSigned := IsSignedFile(LLocal);
        if LSigned then
          AddHit(Result, 'load.signed-copy', 0, LName, LLocal,
            Format('%s, a Windows library the program imports, lies beside the program with a valid signature; ' +
              'Windows loads this copy', [LName]))
        else if Result.ProgramSigned then
          AddHit(Result, 'load.local-copy.unsigned-beside-signed', 3, LName, LLocal,
            Format('The program is signed and imports the Windows library %s; beside it lies a copy that is not ' +
              'validly signed, and Windows loads that copy instead of the real one: the pattern of DLL side-loading ' +
              '(a trusted program runs foreign code)', [LName]))
        else
          AddHit(Result, 'load.local-copy.unsigned', 2, LName, LLocal,
            Format('The program imports the Windows library %s; beside it lies a copy that is not validly signed, ' +
              'and Windows loads that copy instead of the real one', [LName]));
      end
      else if Result.ProgramSigned and AVerify and FileExists(LLocal) and (LChecks < MaxSignatureChecks) then
      begin
        // its own libraries: many vendors sign only the program, so this is context
        Inc(LChecks);
        Inc(LOwnTotal);
        if not IsSignedFile(LLocal) then
        begin
          Inc(LOwnUnsigned);
          if LOwnUnsigned <= 3 then
            LOwnSample := LOwnSample + IfThen(LOwnSample <> '', ', ') + LName;
        end;
      end;
    end;
    if LOwnUnsigned > 0 then
      AddHit(Result, 'load.own-dll-unsigned', 0, '', LFolder,
        Format('The program is signed, %d of the %d own libraries beside it that were checked are not (%s); ' +
          'many vendors sign only the program', [LOwnUnsigned, LOwnTotal, LOwnSample]));
  finally
    LSeen.Free;
  end;
  Result.ExecutionLevel := AExecutionLevel;
  Result.Elevated := SameText(AExecutionLevel, 'requireAdministrator') or SameText(AExecutionLevel, 'highestAvailable');
  if (Result.ProgramSigned and (Length(Result.OpenNames) > 0)) or Result.Elevated then
    Result.FolderWritable := FolderAcceptsFiles(LFolder);
  // a program that asks for administrator rights runs every DLL of its folder with them; if the user can add files to the
  // folder, a DLL put there gains those rights (the place, not the file: strength 1)
  if Result.Elevated and Result.FolderWritable then
    AddHit(Result, 'load.elevated-writable-folder', 1, '', LFolder,
      Format('The manifest asks for administrator rights (%s) and the folder of the program accepts new files from the ' +
        'current user: a DLL placed there would run with administrator rights when the program is started', [AExecutionLevel]));
end;

function SideloadWarnings(const ACheck: TSideloadCheck): TArray<string>;
var
  LHit: TSideloadHit;
  LNames: string;
  I: Integer;
begin
  Result := nil;
  for LHit in ACheck.Hits do
    if LHit.Level >= 1 then
      Result := Result + ['DLL side-loading: ' + LHit.Text];
  if ACheck.ProgramSigned and ACheck.FolderWritable and (Length(ACheck.OpenNames) > 0) then
  begin
    LNames := '';
    for I := 0 to High(ACheck.OpenNames) do
      if I < 5 then
        LNames := LNames + IfThen(LNames <> '', ', ') + ACheck.OpenNames[I];
    if Length(ACheck.OpenNames) > 5 then
      LNames := LNames + ', ...';
    Result := Result + [Format('DLL side-loading: the program is signed and lies in a folder the current user can ' +
      'write to; %d imported Windows library name(s) that are no KnownDLL would be taken from this folder first (%s). ' +
      'This describes the place, not the file', [Length(ACheck.OpenNames), LNames])];
  end;
end;

initialization
  GLock := TObject.Create;

finalization
  GKnownDlls.Free;
  GLock.Free;

end.
