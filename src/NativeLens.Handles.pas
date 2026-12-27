// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Handles;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs,
  System.Generics.Collections,
  NativeProcesses.Processes, NativeProcesses.Handles,
  NativeProcesses.NtApi.Types, NativeProcesses.NtApi.ObjectQuery,
  NativeProcesses.NtApi.Provider, NativeProcesses.NtApi.Ntdll,
  NativeLens.Jobs, NativeLens.Modules;

type
  THandleRow = record
    HandleValue: NativeUInt;
    TypeIndex: Word;
    TypeName: string;
    GrantedAccess: Cardinal;
    Attributes: Cardinal;
  end;

  THandleList = TArray<THandleRow>;

  THandlesLoadedEvent = reference to procedure(const AIdentity: TNativeProcessIdentity;
    const ARows: THandleList; const ASuccess: Boolean; const AMessage: string);

  // Captures the handle table of one process on the shared worker pool and
  // delivers only the newest request to the UI thread. Type names come from the
  // object type table, queried once and cached.
  THandleLoader = class
  private
    FPool: TJobPool;
    FToken: ILoaderToken;
    FOnLoaded: THandlesLoadedEvent;
    FTypeLock: TCriticalSection;
    FTypeNames: TDictionary<Word, string>;
    FTypesLoaded: Boolean;
    procedure EnsureTypeNames;
    function TypeNameOf(const AIndex: Word): string;
  public
    constructor Create(const APool: TJobPool; const AOnLoaded: THandlesLoadedEvent);
    destructor Destroy; override;
    procedure Request(const AIdentity: TNativeProcessIdentity);
    procedure Shutdown;
  end;

function AttributesText(const AAttributes: Cardinal): string;

implementation

function AttributesText(const AAttributes: Cardinal): string;
begin
  Result := '';
  if (AAttributes and $2) <> 0 then
    Result := Result + 'Inherit ';
  if (AAttributes and $1) <> 0 then
    Result := Result + 'ProtectClose ';
  if (AAttributes and $4) <> 0 then
    Result := Result + 'Audit ';
  Result := Trim(Result);
end;

constructor THandleLoader.Create(const APool: TJobPool; const AOnLoaded: THandlesLoadedEvent);
begin
  inherited Create;
  FPool := APool;
  FToken := TLoaderToken.Create;
  FOnLoaded := AOnLoaded;
  FTypeLock := TCriticalSection.Create;
  FTypeNames := TDictionary<Word, string>.Create;
end;

destructor THandleLoader.Destroy;
begin
  Shutdown;
  FTypeNames.Free;
  FTypeLock.Free;
  inherited;
end;

procedure THandleLoader.Shutdown;
begin
  if FToken <> nil then
    FToken.Deactivate;
  FOnLoaded := nil;
end;

// OBJECT_TYPES_INFORMATION: a count, then OBJECT_TYPE_INFORMATION records whose
// name buffers follow the fixed part; each record is pointer aligned.
procedure THandleLoader.EnsureTypeNames;
{$IFDEF WIN64}
const
  TypeEntryNameOffset = 8;
  TypeEntryIndexOffset = 90;
  ObjectTypesInformationClass = 3;
var
  LQuery: INtObjectQuery;
  LBuffer: TBytes;
  LLength, LReturned: Cardinal;
  LStatus: TNtStatus;
  LCount, I: Integer;
  LPos, LNameOffset: Integer;
  LRawOffset: Int64;
  LNameLength, LNameMax: Word;
  LBase: NativeUInt;
  LName: string;
{$ENDIF}
begin
  FTypeLock.Enter;
  try
    if FTypesLoaded then
      Exit;
    FTypesLoaded := True;
{$IFDEF WIN64}
    try
      LQuery := TNtdllObjectQuery.Create;
      LLength := 64 * 1024;
      repeat
        SetLength(LBuffer, LLength);
        LStatus := LQuery.QueryObject(0, ObjectTypesInformationClass, @LBuffer[0], LLength,
          LReturned);
        if (LStatus = NtStatusInfoLengthMismatch) or (LStatus = NtStatusBufferTooSmall) then
        begin
          if LReturned > LLength then
            LLength := LReturned + 4096
          else
            LLength := LLength * 2;
        end;
      until ((LStatus <> NtStatusInfoLengthMismatch) and (LStatus <> NtStatusBufferTooSmall)) or
        (LLength > 8 * 1024 * 1024);
      if LStatus < 0 then
        Exit;
      LBase := NativeUInt(@LBuffer[0]);
      LCount := Integer(PCardinal(@LBuffer[0])^);
      LPos := 8;
      for I := 0 to LCount - 1 do
      begin
        if LPos + 104 > Length(LBuffer) then
          Break;
        LNameLength := PWord(@LBuffer[LPos])^;
        LNameMax := PWord(@LBuffer[LPos + 2])^;
        // The name pointer refers into this same buffer.
        LRawOffset := Int64(PNativeUInt(@LBuffer[LPos + TypeEntryNameOffset])^) - Int64(LBase);
        if (LRawOffset < 0) or (LRawOffset + LNameLength > Length(LBuffer)) or (LNameLength = 0) then
          Break;
        LNameOffset := Integer(LRawOffset);
        SetString(LName, PWideChar(@LBuffer[LNameOffset]), LNameLength div 2);
        FTypeNames.AddOrSetValue(LBuffer[LPos + TypeEntryIndexOffset], LName);
        LPos := (LNameOffset + LNameMax + 7) and not 7;
      end;
    except
      // Without type names the list falls back to numeric type indexes.
    end;
{$ENDIF}
  finally
    FTypeLock.Leave;
  end;
end;

function THandleLoader.TypeNameOf(const AIndex: Word): string;
begin
  FTypeLock.Enter;
  try
    if not FTypeNames.TryGetValue(AIndex, Result) then
      Result := 'Type ' + IntToStr(AIndex);
  finally
    FTypeLock.Leave;
  end;
end;

procedure THandleLoader.Request(const AIdentity: TNativeProcessIdentity);
var
  LToken: ILoaderToken;
  LGeneration: Integer;
  LOnLoaded: THandlesLoadedEvent;
begin
  LToken := FToken;
  LOnLoaded := FOnLoaded;
  LGeneration := LToken.NextGeneration;
  FPool.Submit(
    procedure
    var
      LEnumerator: TNativeHandleEnumerator;
      LSnapshot: TNativeHandleSnapshot;
      LRows: THandleList;
      LMessage: string;
      LOk: Boolean;
      I: Integer;
    begin
      LRows := nil;
      LMessage := '';
      LOk := True;
      try
        if not LToken.IsCurrent(LGeneration) then
          Exit;
        EnsureTypeNames;
        LEnumerator := TNativeHandleEnumerator.Create(TNtdllSystemInformation.Create);
        try
          LSnapshot := LEnumerator.Capture(AIdentity.ProcessId);
        finally
          LEnumerator.Free;
        end;
        SetLength(LRows, Length(LSnapshot.Handles));
        for I := 0 to High(LSnapshot.Handles) do
        begin
          LRows[I].HandleValue := LSnapshot.Handles[I].HandleValue;
          LRows[I].TypeIndex := LSnapshot.Handles[I].ObjectTypeIndex;
          LRows[I].TypeName := TypeNameOf(LSnapshot.Handles[I].ObjectTypeIndex);
          LRows[I].GrantedAccess := LSnapshot.Handles[I].GrantedAccess;
          LRows[I].Attributes := LSnapshot.Handles[I].Attributes;
        end;
      except
        on E: Exception do
        begin
          LOk := False;
          LMessage := E.Message;
          LRows := nil;
        end;
      end;
      TThread.Queue(nil,
        procedure
        begin
          if LToken.IsCurrent(LGeneration) and Assigned(LOnLoaded) then
            LOnLoaded(AIdentity, LRows, LOk, LMessage);
        end);
    end);
end;

end.
