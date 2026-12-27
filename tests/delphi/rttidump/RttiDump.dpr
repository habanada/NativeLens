// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program RttiDump;

// Dumps the classes of the program itself with System.Rtti (what the Delphi runtime says), one tab separated line per item, into rttidump.tsv next to the
// program (or into the file given as the first parameter). The scanner dumps the same program from the file bytes (RttiDumpScanner.exe); compare.py then
// compares the two. Nothing else is done: no window, no network, no file except the dump.

{$APPTYPE CONSOLE}

uses
  System.SysUtils, System.Classes, System.Rtti, System.TypInfo, System.Generics.Collections;

type
  // a few classes with everything the scanner reads: visibility, virtual / dynamic / message methods, fields with offsets, properties, attributes, an interface
  TProbeAttribute = class(TCustomAttribute)
  private
    FText: string;
    FNumber: Integer;
  public
    constructor Create(const AText: string; ANumber: Integer);
    property Text: string read FText;
  end;

  IProbe = interface
    ['{7A1C0F4E-5D2B-4B7A-9F3C-1E2D3C4B5A69}']
    procedure Ping(Value: Integer);
  end;

  TProbeBase = class(TInterfacedObject, IProbe)
  private
    FSecret: Integer;
    FName: string;
  protected
    FCounter: Cardinal;
    procedure Ping(Value: Integer); virtual;
  public
    FTag: Pointer;
    constructor Create(const AName: string);
    destructor Destroy; override;
    procedure Run; virtual;
    procedure Quick; dynamic;
    procedure Notify(var Msg); message 1234;
    function Compute(A: Integer; const B: string; var C: Double): Boolean;
    class function Make: TProbeBase; static;
    property Name: string read FName write FName;
    property Counter: Cardinal read FCounter;
  published
    property Secret: Integer read FSecret write FSecret default 7;
  end;

  [TProbe('hello', 42)]
  TProbeChild = class(TProbeBase)
  private
    FItems: TList<Integer>;
    FFlag: Boolean;
  public
    procedure Run; override;
    procedure Extra(Value: Int64);
    [TProbe('on a property', 1)]
    property Flag: Boolean read FFlag write FFlag;
  end;

{ TProbeAttribute }

constructor TProbeAttribute.Create(const AText: string; ANumber: Integer);
begin
  FText := AText;
  FNumber := ANumber;
end;

{ TProbeBase }

constructor TProbeBase.Create(const AName: string);
begin
  inherited Create;
  FName := AName;
end;

destructor TProbeBase.Destroy;
begin
  inherited;
end;

procedure TProbeBase.Ping(Value: Integer);
begin
  FCounter := FCounter + Cardinal(Value);
end;

procedure TProbeBase.Run;
begin
  Ping(1);
end;

procedure TProbeBase.Quick;
begin
  Inc(FSecret);
end;

procedure TProbeBase.Notify(var Msg);
begin
end;

function TProbeBase.Compute(A: Integer; const B: string; var C: Double): Boolean;
begin
  C := A + Length(B);
  Result := C > 0;
end;

class function TProbeBase.Make: TProbeBase;
begin
  Result := TProbeBase.Create('made');
end;

{ TProbeChild }

procedure TProbeChild.Run;
begin
  inherited;
  FFlag := not FFlag;
end;

procedure TProbeChild.Extra(Value: Int64);
begin
  Ping(Integer(Value));
end;

function VisibilityName(V: TMemberVisibility): string;
begin
  case V of
    mvPrivate: Result := 'private';
    mvProtected: Result := 'protected';
    mvPublic: Result := 'public';
  else
    Result := 'published';
  end;
end;

function DispatchName(D: TDispatchKind): string;
begin
  case D of
    dkStatic: Result := 'static';
    dkVtable: Result := 'virtual';
    dkDynamic: Result := 'dynamic';
  else
    Result := 'message';
  end;
end;

function TypeNameOf(T: TRttiType): string;
begin
  if T = nil then Result := '' else Result := T.Name;
end;

var
  Context: TRttiContext;
  Writer: TStreamWriter;
  T: TRttiType;
  Inst: TRttiInstanceType;
  M: TRttiMethod;
  F: TRttiField;
  P: TRttiProperty;
  A: TCustomAttribute;
  Q, Parent, Target: string;
  Rva: NativeUInt;
begin
  if ParamCount > 0 then Target := ParamStr(1) else Target := ExtractFilePath(ParamStr(0)) + 'rttidump.tsv';
  Context := TRttiContext.Create;
  Writer := TStreamWriter.Create(Target, False, TEncoding.UTF8);
  try
    // keep the probe classes in the program
    TProbeBase.Make.Free;
    for T in Context.GetTypes do
    begin
      if not T.IsInstance then Continue;
      Inst := T.AsInstance;
      Q := Inst.QualifiedName;
      if Inst.BaseType <> nil then Parent := Inst.BaseType.QualifiedName else Parent := '';
      Writer.WriteLine('class'#9 + Q + #9 + Parent + #9 + IntToStr(Inst.InstanceSize));
      for M in Inst.GetDeclaredMethods do
      begin
        Rva := 0;
        if M.CodeAddress <> nil then Rva := NativeUInt(M.CodeAddress) - NativeUInt(HInstance);
        Writer.WriteLine('method'#9 + Q + #9 + M.Name + #9 + VisibilityName(M.Visibility) + #9 + DispatchName(M.DispatchKind) + #9 +
          IntToStr(Length(M.GetParameters)) + #9 + TypeNameOf(M.ReturnType) + #9 + IntToHex(Rva, 8));
      end;
      for F in Inst.GetDeclaredFields do
        Writer.WriteLine('field'#9 + Q + #9 + F.Name + #9 + IntToStr(F.Offset) + #9 + TypeNameOf(F.FieldType) + #9 + VisibilityName(F.Visibility));
      for P in Inst.GetDeclaredProperties do
        Writer.WriteLine('property'#9 + Q + #9 + P.Name + #9 + TypeNameOf(P.PropertyType) + #9 + VisibilityName(P.Visibility));
      for A in Inst.GetAttributes do
        Writer.WriteLine('attribute'#9 + Q + #9 + A.ClassName);
    end;
  finally
    Writer.Free;
    Context.Free;
  end;
end.
