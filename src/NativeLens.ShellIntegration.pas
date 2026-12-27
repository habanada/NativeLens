// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.ShellIntegration;

// "Open with NativeLens PE" in the Explorer context menu of PE files. Everything goes into the registry of the
// current user (HKCU\Software\Classes), so no administrator rights are needed and nothing else is touched.

interface

function ShellIntegrationInstalled: Boolean;
function InstallShellIntegration(const AProgram: string): Boolean;
function RemoveShellIntegration: Boolean;

implementation

uses
  System.SysUtils, System.Win.Registry, Winapi.Windows;

const
  MenuKey = 'NativeLensPE';
  MenuText = 'Open with NativeLens PE';
  Extensions: array[0..8] of string = ('.exe', '.dll', '.sys', '.ocx', '.scr', '.efi', '.cpl', '.drv', '.mui');

function VerbKey(const AExtension: string): string;
begin
  Result := 'Software\Classes\SystemFileAssociations\' + AExtension + '\shell\' + MenuKey;
end;

function ShellIntegrationInstalled: Boolean;
var
  LRegistry: TRegistry;
begin
  LRegistry := TRegistry.Create(KEY_READ);
  try
    LRegistry.RootKey := HKEY_CURRENT_USER;
    Result := LRegistry.KeyExists(VerbKey(Extensions[0]));
  finally
    LRegistry.Free;
  end;
end;

function InstallShellIntegration(const AProgram: string): Boolean;
var
  LRegistry: TRegistry;
  LExtension: string;
begin
  Result := False;
  LRegistry := TRegistry.Create(KEY_WRITE);
  try
    LRegistry.RootKey := HKEY_CURRENT_USER;
    for LExtension in Extensions do
    begin
      if not LRegistry.OpenKey(VerbKey(LExtension), True) then
        Exit;
      LRegistry.WriteString('', MenuText);
      LRegistry.WriteString('Icon', '"' + AProgram + '",0');
      LRegistry.CloseKey;
      if not LRegistry.OpenKey(VerbKey(LExtension) + '\command', True) then
        Exit;
      LRegistry.WriteString('', '"' + AProgram + '" "%1"');
      LRegistry.CloseKey;
    end;
    Result := True;
  finally
    LRegistry.Free;
  end;
end;

function RemoveShellIntegration: Boolean;
var
  LRegistry: TRegistry;
  LExtension: string;
begin
  Result := True;
  LRegistry := TRegistry.Create(KEY_WRITE);
  try
    LRegistry.RootKey := HKEY_CURRENT_USER;
    for LExtension in Extensions do
      if LRegistry.KeyExists(VerbKey(LExtension)) then
      begin
        // a key with subkeys cannot be deleted: the command goes first
        LRegistry.DeleteKey(VerbKey(LExtension) + '\command');
        if not LRegistry.DeleteKey(VerbKey(LExtension)) then
          Result := False;
      end;
  finally
    LRegistry.Free;
  end;
end;

end.
