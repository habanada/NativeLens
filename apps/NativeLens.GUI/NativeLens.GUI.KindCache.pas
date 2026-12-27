// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.GUI.KindCache;

// The kind of the program of a file (NativeLens.PeKind) by path, found once on a worker thread and remembered: the process list shows it in a cell without
// reading a file while it paints.

interface

uses
  NativeLens.PeKind;

// The kind found by an earlier ComputeKind; False if there is none (yet)
function CachedKind(const APath: string; out AInfo: TPeKindInfo): Boolean;

// Reads the file (the first 24 MB) and remembers its kind; for a worker thread. Returns the kind (Valid = False if the file is not a PE file or cannot be read).
function ComputeKind(const APath: string): TPeKindInfo;

implementation

uses
  NativeLens.PeKindDeep, System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections;

var
  GLock: TCriticalSection;
  GKinds: TDictionary<string, TPeKindInfo>;

function CachedKind(const APath: string; out AInfo: TPeKindInfo): Boolean;
begin
  GLock.Enter;
  try
    Result := GKinds.TryGetValue(LowerCase(APath), AInfo);
  finally
    GLock.Leave;
  end;
end;

function ComputeKind(const APath: string): TPeKindInfo;
const
  MaxRead = 24 * 1024 * 1024;
var
  LStream: TFileStream;
  LBytes: TBytes;
  LCount: Integer;
begin
  Result := Default(TPeKindInfo);
  try
    LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      LCount := LStream.Size;
      if LCount > MaxRead then
        LCount := MaxRead;
      SetLength(LBytes, LCount);
      if LCount > 0 then
        LStream.ReadBuffer(LBytes[0], LCount);
    finally
      LStream.Free;
    end;
    // a program behind UPX, MPRESS or Petite is read after unpacking in memory (nothing is run)
    Result := ClassifyPeDeep(LBytes);
  except
    on Exception do
      Result := Default(TPeKindInfo);
  end;
  GLock.Enter;
  try
    GKinds.AddOrSetValue(LowerCase(APath), Result);
  finally
    GLock.Leave;
  end;
end;

initialization
  GLock := TCriticalSection.Create;
  GKinds := TDictionary<string, TPeKindInfo>.Create;

finalization
  GKinds.Free;
  GLock.Free;

end.
