// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.FormValues;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What the form files say once everything that is not written in them is added:
//   effective value  a property of an object of a form: the value stored in the form, else the value stored in the form it is inherited from
//                    (a form that descends from another form: same object name there), else the default of the property (the Default of its RTTI,
//                    for instance Interval = 1000 and Enabled = True of a timer). The answer says where the value comes from; with none of the three
//                    it is unknown, never guessed.
//   connections      host, port, user, password and connection string of one object put together: "smtp.example:25, user, password stored"
//   links            addresses (http, https, ftp, mailto and file paths of scripts) in the text lines of memos and similar properties, with the
//                    place in the file
//   placement        where a form is: the stored position and size and, only if the monitor layout is given, whether it lies inside it. A negative
//                    coordinate on its own is no proof of "outside" (a second monitor on the left has them).
// Values of the form file are design time values: the program can change them while it runs.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Binary, NativeLens.Delphi.Forms, NativeLens.Delphi.Classes, NativeLens.Delphi.TypeInfo, NativeLens.Delphi;

type
  TEffectiveSource = (esStored, esInherited, esDefault, esUnknown);

  TEffectiveValue = record
    Known: Boolean;
    Text: string;
    Source: TEffectiveSource;
    FormIndex, ObjectNode: Integer;     // where the value is stored (esStored, esInherited)
  end;

  TFormConnection = record
    FormIndex, ObjectNode: Integer;
    ObjectName, ClassName: string;
    Endpoint, Port, Account, Summary: string;
    HasSecret: Boolean;                 // a password is stored (its value is not copied)
    HasConnectionString: Boolean;
  end;

  TFormLink = record
    FormIndex, ObjectNode: Integer;
    ObjectName, PropertyName: string;
    Url: string;
    Offset: NativeInt;                  // in the file
    Kind: string;                       // url, mail, script
  end;

  TMonitorRect = record
    Left, Top, Right, Bottom: Integer;
  end;

  TFormPlacement = record
    FormIndex: Integer;
    FormName: string;
    HasPosition, HasSize: Boolean;
    Left, Top, Width, Height: Integer;
    Visible: TEffectiveValue;
    Verdict: string;                    // 'inside the given monitors' / 'outside the given monitors' / 'no monitor layout given' / 'position not stored'
  end;

function EffectiveFormValue(const Bytes: TBytes; const Analysis: TDelphiAnalysis; FormIndex, ObjectNode: Integer; const PropName: string): TEffectiveValue;
function FormConnections(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TFormConnection>;
function FormLinks(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TFormLink>;
function FormPlacements(const Bytes: TBytes; const Analysis: TDelphiAnalysis; const Monitors: TArray<TMonitorRect>): TArray<TFormPlacement>;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

function NodeName(const Bytes: TBytes; const N: TDelphiFormNode): string;
begin
  Result := DelphiName(Bytes, N.Name);
end;

function ClassIndexByName(const Analysis: TDelphiAnalysis; const Name: string): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(Analysis.Types.Classes) do
    if SameDelphiName(Analysis.Types.Classes[I].Name, Name) then Exit(I);
end;

// the text of the value behind a property node
function ValueTextOf(const Bytes: TBytes; const Form: TDelphiForm; PropNode: Integer; out Found: Boolean): string;
var
  K: Integer;
  Sc: TDelphiScalar;
begin
  Result := '';
  Found := False;
  for K := 0 to High(Form.Nodes) do
    if (Form.Nodes[K].Parent = PropNode) and (Form.Nodes[K].Kind = fnValue) then
    begin
      Found := True;
      if TryReadFormScalar(Bytes, Form.Nodes[K], Sc) then
      begin
        if Sc.Kind = fsBoolean then
        begin
          if Sc.SignedValue <> 0 then Result := 'True' else Result := 'False';
        end
        else Result := IntToStr(Sc.SignedValue);
      end
      else
        try
          Result := ReadFormText(Bytes, Form.Nodes[K]);
        except
          // a set, a collection or a binary value: no text
          on EArgumentException do Result := '(not a simple value)';
        end;
      Exit;
    end;
end;

function FindObjectNode(const Bytes: TBytes; const Form: TDelphiForm; const Name: string): Integer;
var
  K: Integer;
begin
  Result := -1;
  for K := 0 to High(Form.Nodes) do
    if (Form.Nodes[K].Kind = fnObject) and SameDelphiName(NodeName(Bytes, Form.Nodes[K]), Name) then Exit(K);
end;

function StoredValue(const Bytes: TBytes; const Form: TDelphiForm; ObjectNode: Integer; const PropName: string; out Text: string): Boolean;
var
  K: Integer;
begin
  Result := False;
  Text := '';
  for K := 0 to High(Form.Nodes) do
    if (Form.Nodes[K].Parent = ObjectNode) and (Form.Nodes[K].Kind = fnProperty) and SameDelphiName(NodeName(Bytes, Form.Nodes[K]), PropName) then
    begin
      Text := ValueTextOf(Bytes, Form, K, Result);
      Exit;
    end;
end;

function DefaultText(const Analysis: TDelphiAnalysis; ClassIdx: Integer; const PropName: string; out Text: string): Boolean;
var
  C, J, T, N: Integer;
  P: TDelphiProperty;
  Ty: TDelphiType;
  V: Int64;
begin
  Result := False;
  Text := '';
  C := ClassIdx;
  N := 0;
  while (C >= 0) and (N < 128) do
  begin
    for J := 0 to High(Analysis.Types.Classes[C].Properties) do
    begin
      P := Analysis.Types.Classes[C].Properties[J];
      if not SameDelphiName(P.Name, PropName) then Continue;
      // no default: $80000000
      if P.DefaultBits = $80000000 then Exit(False);
      T := FindDelphiType(Analysis.Rtti.Types, P.TypeInfoVA);
      if T < 0 then Exit(False);
      Ty := Analysis.Rtti.Types.Types[T];
      V := Int32(P.DefaultBits);
      case Ty.Kind of
        tkInteger, tkChar, tkWChar: Text := IntToStr(V);
        tkEnumeration:
          if (V >= 0) and (V < Length(Ty.EnumNames)) then Text := Ty.EnumNames[V] else Exit(False);
      else
        Exit(False);
      end;
      Exit(True);
    end;
    C := Analysis.Types.Classes[C].ParentIndex;
    Inc(N);
  end;
end;

function EffectiveFormValue(const Bytes: TBytes; const Analysis: TDelphiAnalysis; FormIndex, ObjectNode: Integer; const PropName: string): TEffectiveValue;
var
  Form: TDelphiForm;
  ObjName, Text, ClassName: string;
  ClassIdx, Root, Parent, J, Depth, Node: Integer;
  CurForm: Integer;
begin
  Result := Default(TEffectiveValue);
  Result.Source := esUnknown;
  Result.FormIndex := -1;
  Result.ObjectNode := -1;
  if (FormIndex < 0) or (FormIndex > High(Analysis.Forms)) then Exit;
  Form := Analysis.Forms[FormIndex].Form;
  if (ObjectNode < 0) or (ObjectNode > High(Form.Nodes)) or (Form.Nodes[ObjectNode].Kind <> fnObject) then Exit;
  ObjName := NodeName(Bytes, Form.Nodes[ObjectNode]);
  ClassName := DelphiName(Bytes, Form.Nodes[ObjectNode].Data);
  // 1. stored here
  if StoredValue(Bytes, Form, ObjectNode, PropName, Text) then
  begin
    Result.Known := True;
    Result.Text := Text;
    Result.Source := esStored;
    Result.FormIndex := FormIndex;
    Result.ObjectNode := ObjectNode;
    Exit;
  end;
  // 2. stored in the forms this one is inherited from: the form of the parent class of the root, the object of the same name there
  CurForm := FormIndex;
  Root := Analysis.Forms[CurForm].RootClassIndex;
  Depth := 0;
  while (Root >= 0) and (Depth < 32) do
  begin
    Parent := Analysis.Types.Classes[Root].ParentIndex;
    if (Parent < 0) or (Parent = Root) then Break;
    CurForm := -1;
    for J := 0 to High(Analysis.Forms) do
      if Analysis.Forms[J].RootClassIndex = Parent then
      begin
        CurForm := J;
        Break;
      end;
    if CurForm < 0 then Break;
    // the root object of the ancestor form has the name of the root object here when the object is the root
    if Form.Nodes[ObjectNode].Parent < 0 then Node := 0 else Node := FindObjectNode(Bytes, Analysis.Forms[CurForm].Form, ObjName);
    if Node >= 0 then
    begin
      if StoredValue(Bytes, Analysis.Forms[CurForm].Form, Node, PropName, Text) then
      begin
        Result.Known := True;
        Result.Text := Text;
        Result.Source := esInherited;
        Result.FormIndex := CurForm;
        Result.ObjectNode := Node;
        Exit;
      end;
    end;
    Root := Parent;
    Inc(Depth);
  end;
  // 3. the default of the property
  ClassIdx := ClassIndexByName(Analysis, ClassName);
  if (ClassIdx >= 0) and DefaultText(Analysis, ClassIdx, PropName, Text) then
  begin
    Result.Known := True;
    Result.Text := Text;
    Result.Source := esDefault;
  end;
end;

function FormConnections(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TFormConnection>;
var
  List: TList<TFormConnection>;
  I, J, K: Integer;
  Form: TDelphiForm;
  C: TFormConnection;
  Name, V: string;
  Found: Boolean;
begin
  List := TList<TFormConnection>.Create;
  try
    for I := 0 to High(Analysis.Forms) do
    begin
      Form := Analysis.Forms[I].Form;
      for J := 0 to High(Form.Nodes) do
      begin
        if Form.Nodes[J].Kind <> fnObject then Continue;
        C := Default(TFormConnection);
        C.FormIndex := I;
        C.ObjectNode := J;
        C.ObjectName := NodeName(Bytes, Form.Nodes[J]);
        C.ClassName := DelphiName(Bytes, Form.Nodes[J].Data);
        Found := False;
        for K := 0 to High(Form.Nodes) do
        begin
          if (Form.Nodes[K].Parent <> J) or (Form.Nodes[K].Kind <> fnProperty) then Continue;
          Name := LowerCase(NodeName(Bytes, Form.Nodes[K]));
          V := ValueTextOf(Bytes, Form, K, Found);
          if (Name = 'host') or (Name = 'hostname') or (Name = 'server') or (Name = 'url') or (Name = 'databasename') then C.Endpoint := V
          else if (Name = 'port') or (Name = 'defaultport') then C.Port := V
          else if (Name = 'username') or (Name = 'userid') or (Name = 'user') then C.Account := V
          else if (Name = 'password') then C.HasSecret := V <> ''
          else if Name = 'connectionstring' then
          begin
            C.HasConnectionString := True;
            if C.Endpoint = '' then C.Endpoint := 'connection string';
          end;
        end;
        if (C.Endpoint <> '') or C.HasConnectionString then
        begin
          C.Summary := C.Endpoint;
          if C.Port <> '' then C.Summary := C.Summary + ':' + C.Port;
          if C.Account <> '' then C.Summary := C.Summary + ', user ' + C.Account;
          if C.HasSecret then C.Summary := C.Summary + ', password stored';
          List.Add(C);
        end;
      end;
    end;
    Result := List.ToArray;
  finally
    List.Free;
  end;
end;

function FormLinks(const Bytes: TBytes; const Analysis: TDelphiAnalysis): TArray<TFormLink>;
var
  List: TList<TFormLink>;
  I, J, K, P, E: Integer;
  Form: TDelphiForm;
  PropName, Text, Low: string;
  Link: TFormLink;
  Prefixes: array[0..4] of string;
  Q: Integer;
begin
  Prefixes[0] := 'http://';
  Prefixes[1] := 'https://';
  Prefixes[2] := 'ftp://';
  Prefixes[3] := 'mailto:';
  Prefixes[4] := 'file://';
  List := TList<TFormLink>.Create;
  try
    for I := 0 to High(Analysis.Forms) do
    begin
      Form := Analysis.Forms[I].Form;
      for J := 0 to High(Form.Nodes) do
      begin
        if (Form.Nodes[J].Kind <> fnProperty) or (Form.Nodes[J].Parent < 0) then Continue;
        PropName := LowerCase(NodeName(Bytes, Form.Nodes[J]));
        // text properties: the lines of memos and lists, captions, hints, URLs
        if not ((PropName = 'lines.strings') or (PropName = 'text') or (PropName = 'caption') or (PropName = 'hint') or (PropName = 'url') or (PropName = 'items.strings') or (PropName = 'script.strings')) then Continue;
        for K := 0 to High(Form.Nodes) do
          if (Form.Nodes[K].Parent = J) and (Form.Nodes[K].Kind in [fnValue, fnSetMember]) then
          begin
            try
              Text := ReadFormText(Bytes, Form.Nodes[K]);
            except
              on EArgumentException do Continue;
            end;
            Low := LowerCase(Text);
            for Q := 0 to High(Prefixes) do
            begin
              P := Pos(Prefixes[Q], Low);
              if P = 0 then Continue;
              E := P;
              while (E <= Length(Text)) and not (Text[E] in [' ', #9, #13, #10, '"', '''', '<', '>']) do Inc(E);
              Link := Default(TFormLink);
              Link.FormIndex := I;
              Link.ObjectNode := Form.Nodes[J].Parent;
              Link.ObjectName := NodeName(Bytes, Form.Nodes[Link.ObjectNode]);
              Link.PropertyName := NodeName(Bytes, Form.Nodes[J]);
              Link.Url := Copy(Text, P, E - P);
              Link.Offset := Form.Nodes[K].Source.Offset;
              if Q = 3 then Link.Kind := 'mail' else if Q = 4 then Link.Kind := 'file' else Link.Kind := 'url';
              List.Add(Link);
            end;
            if (Pos('powershell', Low) > 0) or (Pos('wscript', Low) > 0) or (Pos('cmd.exe', Low) > 0) or (Pos('.vbs', Low) > 0) or (Pos('.bat', Low) > 0) then
            begin
              Link := Default(TFormLink);
              Link.FormIndex := I;
              Link.ObjectNode := Form.Nodes[J].Parent;
              Link.ObjectName := NodeName(Bytes, Form.Nodes[Link.ObjectNode]);
              Link.PropertyName := NodeName(Bytes, Form.Nodes[J]);
              Link.Url := Copy(Text, 1, 120);
              Link.Offset := Form.Nodes[K].Source.Offset;
              Link.Kind := 'script';
              List.Add(Link);
            end;
          end;
      end;
    end;
    Result := List.ToArray;
  finally
    List.Free;
  end;
end;

function FormPlacements(const Bytes: TBytes; const Analysis: TDelphiAnalysis; const Monitors: TArray<TMonitorRect>): TArray<TFormPlacement>;
var
  List: TList<TFormPlacement>;
  I, M: Integer;
  F: TFormPlacement;
  V: TEffectiveValue;
  Inside: Boolean;
begin
  List := TList<TFormPlacement>.Create;
  try
    for I := 0 to High(Analysis.Forms) do
    begin
      if Length(Analysis.Forms[I].Form.Nodes) = 0 then Continue;
      F := Default(TFormPlacement);
      F.FormIndex := I;
      F.FormName := NodeName(Bytes, Analysis.Forms[I].Form.Nodes[0]);
      V := EffectiveFormValue(Bytes, Analysis, I, 0, 'Left');
      if V.Known and (V.Source <> esDefault) then
      begin
        F.Left := StrToIntDef(V.Text, 0);
        F.HasPosition := True;
      end;
      V := EffectiveFormValue(Bytes, Analysis, I, 0, 'Top');
      if V.Known and (V.Source <> esDefault) then F.Top := StrToIntDef(V.Text, 0) else F.HasPosition := False;
      V := EffectiveFormValue(Bytes, Analysis, I, 0, 'Width');
      if V.Known and (V.Source <> esDefault) then
      begin
        F.Width := StrToIntDef(V.Text, 0);
        F.HasSize := True;
      end;
      V := EffectiveFormValue(Bytes, Analysis, I, 0, 'Height');
      if V.Known and (V.Source <> esDefault) then F.Height := StrToIntDef(V.Text, 0) else F.HasSize := False;
      F.Visible := EffectiveFormValue(Bytes, Analysis, I, 0, 'Visible');
      if not F.HasPosition then F.Verdict := 'position not stored'
      else if Length(Monitors) = 0 then F.Verdict := 'no monitor layout given (a negative coordinate alone does not mean outside)'
      else
      begin
        // inside when the form overlaps one of the monitors
        Inside := False;
        for M := 0 to High(Monitors) do
          if (F.Left < Monitors[M].Right) and (F.Left + F.Width > Monitors[M].Left) and (F.Top < Monitors[M].Bottom) and (F.Top + F.Height > Monitors[M].Top) then Inside := True;
        if Inside then F.Verdict := 'inside the given monitors' else F.Verdict := 'outside the given monitors';
      end;
      List.Add(F);
    end;
    Result := List.ToArray;
  finally
    List.Free;
  end;
end;

end.
