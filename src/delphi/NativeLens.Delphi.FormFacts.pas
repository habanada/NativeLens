// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.FormFacts;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi,
  NativeLens.Delphi.Forms, NativeLens.Delphi.Binary;

type
  TFormFactKind = (ffEndpoint, ffPort, ffAccount, ffSecret, ffConnectionString,
    ffTextLine, ffVisibility, ffPlacement, ffTaskbar, ffTimer);
  TFormFact = record
    Kind: TFormFactKind;
    FormIndex, ObjectNode, PropertyNode: Integer;
    ObjectName, ClassName, PropertyName: string;
    ValueNode: TDelphiFormNode;
  end;

// Returns stored declarations. Read values lazily from ValueNode using the DFM
// scalar/text readers. Credentials and memo text are not copied into reports.
function StoredFormFacts(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  MaxFacts: Integer; out Limited: Boolean): TArray<TFormFact>;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function Classify(const Name, ClassName: string; Root: Boolean; out Kind: TFormFactKind): Boolean;
begin
  Result := True;
  if (Name = 'host') or (Name = 'hostname') or (Name = 'server') or (Name = 'url') then Kind := ffEndpoint
  else if (Name = 'port') or (Name = 'defaultport') then Kind := ffPort
  else if (Name = 'username') or (Name = 'userid') then Kind := ffAccount
  else if (Name = 'password') or (Name = 'saslmechanisms.password') then Kind := ffSecret
  else if Name = 'connectionstring' then Kind := ffConnectionString
  else if Name = 'lines.strings' then Kind := ffTextLine
  else if Root and (Name = 'visible') then Kind := ffVisibility
  else if Root and ((Name = 'left') or (Name = 'top') or (Name = 'position') or
    (Name = 'width') or (Name = 'height')) then Kind := ffPlacement
  else if Root and (Name = 'showintaskbar') then Kind := ffTaskbar
  else if SameDelphiName(ClassName, 'TTimer') and ((Name = 'enabled') or
    (Name = 'interval') or (Name = 'ontimer')) then Kind := ffTimer
  else Result := False;
end;

function StoredFormFacts(const Bytes: TBytes; const Analysis: TDelphiAnalysis;
  MaxFacts: Integer; out Limited: Boolean): TArray<TFormFact>;
var
  Items: TList<TFormFact>;
  Nodes: TArray<TDelphiFormNode>;
  Fact: TFormFact;
  I, J, P, Owner: Integer;
begin
  if MaxFacts < 1 then raise EArgumentException.Create('MaxFacts must be positive');
  Limited := False;
  Items := TList<TFormFact>.Create;
  try
    for I := 0 to High(Analysis.Forms) do
    begin
      Nodes := Analysis.Forms[I].Form.Nodes;
      for J := 1 to High(Nodes) do
      begin
        if Nodes[J].Kind <> fnValue then Continue;
        P := Nodes[J].Parent;
        if (P >= 0) and (Nodes[P].Kind = fnValue) and (Nodes[P].Tag = 1) then P := Nodes[P].Parent;
        if (P < 0) or (Nodes[P].Kind <> fnProperty) then Continue;
        Owner := Nodes[P].Parent;
        if (Owner < 0) or (Nodes[Owner].Kind <> fnObject) then Continue;
        if not (Nodes[J].Tag in [2,3,4,6,7,8,9,12,18,19,20,22]) and
          not ((Nodes[J].Tag = 21) and (Nodes[J].Profile = fpFreePascal)) then Continue;
        Fact.PropertyName := DelphiName(Bytes, Nodes[P].Name);
        Fact.ClassName := DelphiName(Bytes, Nodes[Owner].Data);
        if not Classify(LowerCase(Fact.PropertyName), Fact.ClassName, Owner = 0, Fact.Kind) then Continue;
        if Items.Count >= MaxFacts then
        begin
          Limited := True;
          Exit(Items.ToArray);
        end;
        Fact.FormIndex := I;
        Fact.ObjectNode := Owner;
        Fact.PropertyNode := P;
        Fact.ObjectName := DelphiName(Bytes, Nodes[Owner].Name);
        Fact.ValueNode := Nodes[J];
        Items.Add(Fact);
      end;
    end;
    Result := Items.ToArray;
  finally
    Items.Free;
  end;
end;

end.
