// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.WinHash;

// MD5 and SHA through the hash functions of Windows (CNG, bcrypt.dll): they use what the processor offers and are many times faster than hashing in Pascal. For bytes that
// come in pieces: Create, Add for every piece, Hex once at the end. One object belongs to one thread at a time.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TWinHash = class
  private
    FAlgorithm, FHash: Pointer;
    FSize: Integer;
  public
    // AName: 'MD5', 'SHA1', 'SHA256', 'SHA384' or 'SHA512'
    constructor Create(const AName: string);
    destructor Destroy; override;
    procedure Add(const AData: TBytes);
    // the hash in lower case hex digits; the object cannot take more bytes after it
    function Hex: string;
  end;

implementation

function BCryptOpenAlgorithmProvider(var phAlgorithm: Pointer; pszAlgId, pszImplementation: PWideChar; dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
function BCryptCloseAlgorithmProvider(hAlgorithm: Pointer; dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
function BCryptCreateHash(hAlgorithm: Pointer; var phHash: Pointer; pbHashObject: PByte; cbHashObject: Cardinal; pbSecret: PByte; cbSecret, dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
function BCryptHashData(hHash: Pointer; pbInput: PByte; cbInput, dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
function BCryptFinishHash(hHash: Pointer; pbOutput: PByte; cbOutput, dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
function BCryptDestroyHash(hHash: Pointer): Integer; stdcall; external 'bcrypt.dll';

procedure Check(const AStatus: Integer; const AWhat: string);
begin
  if AStatus < 0 then
    raise Exception.Create(Format('Windows cannot hash (%s, status %.8x)', [AWhat, Cardinal(AStatus)]));
end;

constructor TWinHash.Create(const AName: string);
var
  LName: UnicodeString;
begin
  inherited Create;
  if AName = 'MD5' then
    FSize := 16
  else if AName = 'SHA1' then
    FSize := 20
  else if AName = 'SHA256' then
    FSize := 32
  else if AName = 'SHA384' then
    FSize := 48
  else if AName = 'SHA512' then
    FSize := 64
  else
    raise Exception.Create('unknown hash: ' + AName);
  LName := UnicodeString(AName);
  Check(BCryptOpenAlgorithmProvider(FAlgorithm, PWideChar(LName), nil, 0), 'open');
  Check(BCryptCreateHash(FAlgorithm, FHash, nil, 0, nil, 0, 0), 'create');
end;

destructor TWinHash.Destroy;
begin
  if FHash <> nil then
    BCryptDestroyHash(FHash);
  if FAlgorithm <> nil then
    BCryptCloseAlgorithmProvider(FAlgorithm, 0);
  inherited;
end;

procedure TWinHash.Add(const AData: TBytes);
begin
  if Length(AData) > 0 then
    Check(BCryptHashData(FHash, @AData[0], Length(AData), 0), 'data');
end;

function TWinHash.Hex: string;
var
  LValue: array[0..63] of Byte;
  I: Integer;
begin
  Check(BCryptFinishHash(FHash, @LValue[0], FSize, 0), 'finish');
  Result := '';
  for I := 0 to FSize - 1 do
    Result := Result + LowerCase(IntToHex(LValue[I], 2));
end;

end.
