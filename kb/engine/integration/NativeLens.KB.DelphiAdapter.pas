// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.DelphiAdapter;
{$B-}
interface
uses System.SysUtils, NativeLens.Delphi.Image, NativeLens.KB.Types, NativeLens.KB.Service;
// The caller must supply independently known routine boundaries, NOT merely the next discovered start.
// Does not write symbols, modify image bytes, execute code or supply ABI assumptions.
function FindKBCandidates(Service: TKBService; Image: TDelphiImage; RVA: Cardinal;
  RoutineSize: Integer; const Profile: string): TKBResult;
implementation
uses NativeLens.Delphi.Binary;
function FindKBCandidates(Service: TKBService; Image: TDelphiImage; RVA: Cardinal;
  RoutineSize: Integer; const Profile: string): TKBResult;
var Span: TDelphiSpan; B, Raw: TBytes; Last: UInt64;
begin
  Result := Default(TKBResult);
  if (Service=nil) or (Image=nil) or (RoutineSize<KBMinFixed) or (RoutineSize>KBMaxCode) then Exit;
  if (Image.Container<>dcPE) or (Image.OverlapOffset>=0) or Image.MappedLayout then Exit;
  if ((Image.Width=4) and (Image.Machine<>$014C)) or ((Image.Width=8) and (Image.Machine<>$8664)) then Exit;
  Last:=UInt64(RVA)+UInt64(RoutineSize)-1;
  if (Last>High(Cardinal)) or not Image.IsCode(RVA) or not Image.IsCode(Cardinal(Last)) then Exit;
  if not Image.Map(RVA,RoutineSize,Span) then Exit;
  Raw:=Image.Bytes;
  if (Span.Offset<0) or (Span.Offset>Length(Raw)) or (RoutineSize>Length(Raw)-Span.Offset) then Exit;
  B:=Copy(Raw,Span.Offset,RoutineSize);
  Result:=Service.Match(B,Image.Width,Profile);
end;
end.
