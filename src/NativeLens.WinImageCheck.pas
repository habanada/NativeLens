// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.WinImageCheck;

// Asks Windows itself whether it accepts a file as a program or DLL image: the file is mapped as an image section
// (SEC_IMAGE) and unmapped again. Nothing is executed: no entry point, no TLS callback, no DllMain. The rules of the
// loader are many (alignments, sizes, machine, subsystem, signature policy), so the answer of the system is better
// than a copy of them. Corpus runs showed it differs from every simple rule: 30 of 394 odd files are refused for
// reasons that range from SizeOfImage to an unsupported machine type.

interface

uses
  System.SysUtils;

type
  TWinImageCheck = record
    // False when the check could not be made (file cannot be opened, not a file)
    Done: Boolean;
    Mapped: Boolean;
    // the Windows error when the image section could not be created (0 when mapped)
    Error: Cardinal;
    Text: string;
  end;

function CheckWindowsImage(const APath: string): TWinImageCheck;

implementation

uses
  Winapi.Windows;

const
  SecImage = $01000000;

function ErrorText(const AError: Cardinal): string;
begin
  case AError of
    193: Result := 'Windows says this is not a valid Win32 application (error 193): it cannot be loaded as a program or DLL on this system';
    577: Result := 'Windows cannot verify the digital signature of the image (error 577): the image demands a valid signature';
    216: Result := 'The image is not compatible with this version of Windows (error 216)';
    8: Result := 'Windows has too little memory to map the image (error 8)';
  else
    Result := Format('Windows refuses the image (error %d: %s)', [AError, SysErrorMessage(AError)]);
  end;
end;

function CheckWindowsImage(const APath: string): TWinImageCheck;
var
  LFile, LMapping: THandle;
  LView: Pointer;
begin
  Result := Default(TWinImageCheck);
  if (APath = '') or not FileExists(APath) then
    Exit;
  LFile := CreateFile(PChar(APath), GENERIC_READ, FILE_SHARE_READ or FILE_SHARE_WRITE, nil, OPEN_EXISTING,
    FILE_ATTRIBUTE_NORMAL, 0);
  if LFile = INVALID_HANDLE_VALUE then
    Exit;
  try
    Result.Done := True;
    LMapping := CreateFileMapping(LFile, nil, PAGE_READONLY or SecImage, 0, 0, nil);
    if LMapping = 0 then
    begin
      Result.Error := GetLastError;
      Result.Text := ErrorText(Result.Error);
      Exit;
    end;
    try
      LView := MapViewOfFile(LMapping, FILE_MAP_READ, 0, 0, 0);
      if LView = nil then
      begin
        Result.Error := GetLastError;
        Result.Text := ErrorText(Result.Error);
        Exit;
      end;
      UnmapViewOfFile(LView);
      Result.Mapped := True;
      Result.Text := 'Windows accepts the file as an image (mapped as a section, nothing run)';
    finally
      CloseHandle(LMapping);
    end;
  finally
    CloseHandle(LFile);
  end;
end;

end.
