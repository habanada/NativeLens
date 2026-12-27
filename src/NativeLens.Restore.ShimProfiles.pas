unit NativeLens.Restore.ShimProfiles;

{$B-}

interface

uses System.SysUtils, System.JSON;

const
  ShimProfileSchema = 'nativelens.shim.profile/1';
  ShimProfileAbiExport = 'NativeLensShimAbiV4';
  ShimProfileRuntimeVersion = '4.1';
  ShimProfileMaxBytes = 1024 * 1024;
  ShimProfileFileName = 'NativeLensShim.profile.json';

function ShimProfileCreate(const AImage: TBytes; const AFileName, AId, ADescription, ARulesText: string): string;
function ShimProfileValidate(const AText: string; const AImage: TBytes; const AFileName: string): TJSONObject;
function ShimProfileRules(const AText: string; const AImage: TBytes; const AFileName: string): string;
function ShimProfileUpdate(const AText, AId, ADescription, ARulesText: string): string;
function ShimProfileDuplicate(const AText, AId: string): string;
function ShimProfileBindRuntime(const AText, ARuntimePath: string): string;
function ShimProfileDiff(const ALeft, ARight: string): TJSONObject;
procedure ShimProfileRequireRuntime(const AText, ARuntimePath: string);

implementation

uses System.Classes, System.IOUtils, NativeLens.Restore.Pe, NativeLens.Restore.Shim;

function RequireField(AObject: TJSONObject; const AName: string): TJSONValue;
begin
  Result := AObject.GetValue(AName);
  if Result = nil then raise ERestore.Create('Missing profile field: ' + AName);
end;

function RequireText(AObject: TJSONObject; const AName: string): string;
var V: TJSONValue;
begin
  V := RequireField(AObject, AName);
  if not (V is TJSONString) then raise ERestore.Create('Invalid profile string: ' + AName);
  Result := V.Value;
end;

function RequireObject(AObject: TJSONObject; const AName: string): TJSONObject;
var V: TJSONValue;
begin
  V := RequireField(AObject, AName);
  if not (V is TJSONObject) then raise ERestore.Create('Invalid profile object: ' + AName);
  Result := TJSONObject(V);
end;

function RequireArray(AObject: TJSONObject; const AName: string; AMax: Integer): TJSONArray;
var V: TJSONValue;
begin
  V := RequireField(AObject, AName);
  if not (V is TJSONArray) or (TJSONArray(V).Count > AMax) then
    raise ERestore.Create('Invalid profile array: ' + AName);
  Result := TJSONArray(V);
end;

procedure CheckFields(AObject: TJSONObject; const ANames: array of string);
var I, J: Integer; S: string; Found: Boolean;
begin
  for I := 0 to AObject.Count - 1 do
  begin
    S := AObject.Pairs[I].JsonString.Value;
    Found := False;
    for J := Low(ANames) to High(ANames) do
      if S = ANames[J] then begin Found := True; Break; end;
    if not Found then raise ERestore.Create('Unknown profile field: ' + S);
    for J := 0 to I - 1 do
      if AObject.Pairs[J].JsonString.Value = S then raise ERestore.Create('Duplicate profile field: ' + S);
  end;
end;

procedure CheckId(const AId: string);
var C: Char;
begin
  if (Length(AId) < 1) or (Length(AId) > 80) then raise ERestore.Create('Invalid profile id length');
  for C in AId do
    if not CharInSet(C, ['A'..'Z','a'..'z','0'..'9','-','_','.']) then
      raise ERestore.Create('Invalid profile id character');
end;

procedure CheckHash(const AValue: string; AOptional: Boolean);
var C: Char;
begin
  if AOptional and (AValue = '') then Exit;
  if Length(AValue) <> 64 then raise ERestore.Create('Invalid SHA-256 profile hash');
  for C in AValue do
    if not CharInSet(C, ['0'..'9','a'..'f','A'..'F']) then raise ERestore.Create('Invalid SHA-256 profile hash');
end;

function ReadProfile(const AText: string): TJSONObject;
var V: TJSONValue; Target, Runtime, Item: TJSONObject; Imports, Limits: TJSONArray;
    I, J, Version: Integer; Name, Dll: string;
begin
  if (AText = '') or (Length(AText) > ShimProfileMaxBytes) or
     (Length(TEncoding.UTF8.GetBytes(AText)) > ShimProfileMaxBytes) then raise ERestore.Create('Invalid profile size');
  V := TJSONObject.ParseJSONValue(AText);
  if not (V is TJSONObject) then begin V.Free; raise ERestore.Create('Profile must be a JSON object'); end;
  Result := TJSONObject(V);
  try
    CheckFields(Result, ['schema','id','version','description','target','runtime','rules','limitations']);
    if RequireText(Result,'schema') <> ShimProfileSchema then raise ERestore.Create('Unsupported profile schema');
    CheckId(RequireText(Result,'id'));
    if not (RequireField(Result,'version') is TJSONNumber) or
       not TryStrToInt(RequireField(Result,'version').Value,Version) or
       (Version < 1) or (Version > 10000) then raise ERestore.Create('Invalid profile version');
    if Length(RequireText(Result,'description')) > 2048 then raise ERestore.Create('Profile description too long');
    Target := RequireObject(Result,'target');
    CheckFields(Target,['fileName','machine','sha256','imports']);
    Name := RequireText(Target,'fileName');
    if (Name = '') or (Length(Name) > 260) or (ExtractFileName(Name) <> Name) or
       (Pos(':',Name) > 0) or (Pos('/',Name) > 0) then raise ERestore.Create('Invalid target file name');
    Name := RequireText(Target,'machine');
    if (Name <> 'x86') and (Name <> 'x64') then raise ERestore.Create('Unsupported target architecture');
    CheckHash(RequireText(Target,'sha256'),False);
    Imports := RequireArray(Target,'imports',256);
    if Imports.Count = 0 then raise ERestore.Create('Profile has no covered static imports');
    for I := 0 to Imports.Count - 1 do
    begin
      if not (Imports.Items[I] is TJSONObject) then raise ERestore.Create('Invalid required import');
      Item := TJSONObject(Imports.Items[I]);
      CheckFields(Item,['dll','name']);
      Dll := RequireText(Item,'dll');
      Name := RequireText(Item,'name');
      if (Dll = '') or (Length(Dll) > 128) or (Name = '') or (Length(Name) > 128) or
         (ShimApiGroup(Name) = '') then raise ERestore.Create('Unsupported required import');
      for J := 0 to I - 1 do
        if SameText(RequireText(TJSONObject(Imports.Items[J]),'dll'),Dll) and
           (RequireText(TJSONObject(Imports.Items[J]),'name') = Name) then
          raise ERestore.Create('Duplicate required import');
    end;
    Runtime := RequireObject(Result,'runtime');
    CheckFields(Runtime,['name','abiExport','version','sha256']);
    if RequireText(Runtime,'name') <> ShimRuntimeName then raise ERestore.Create('Unknown shim DLL name');
    if RequireText(Runtime,'abiExport') <> ShimProfileAbiExport then raise ERestore.Create('Unsupported shim runtime ABI');
    if RequireText(Runtime,'version') <> ShimProfileRuntimeVersion then raise ERestore.Create('Unsupported shim runtime version');
    CheckHash(RequireText(Runtime,'sha256'),True);
    if not (RequireField(Result,'rules') is TJSONObject) then raise ERestore.Create('Invalid profile rules');
    ShimValidateRules(TEncoding.UTF8.GetBytes(RequireObject(Result,'rules').ToJSON),'');
    Limits := RequireArray(Result,'limitations',16);
    for I := 0 to Limits.Count - 1 do
      if not (Limits.Items[I] is TJSONString) or (Length(Limits.Items[I].Value) > 512) then
        raise ERestore.Create('Invalid profile limitation');
  except Result.Free; raise; end;
end;

function ShimProfileCreate(const AImage: TBytes; const AFileName, AId, ADescription, ARulesText: string): string;
var Pe: TRestorePe; Root, Target, Runtime, RuleObject, Item: TJSONObject; Imports, Limits: TJSONArray;
    Count: Integer; V: TJSONValue; Target2: TShimTarget;
begin
  CheckId(AId);
  if Length(ADescription) > 2048 then raise ERestore.Create('Profile description too long');
  ShimValidateRules(TEncoding.UTF8.GetBytes(ARulesText),'');
  V := TJSONObject.ParseJSONValue(ARulesText);
  if not (V is TJSONObject) then begin V.Free; raise ERestore.Create('Invalid rule JSON'); end;
  RuleObject := TJSONObject(V);
  Pe := nil;
  try
    Pe := TRestorePe.Create(AImage);
    Root := TJSONObject.Create;
    try
      Root.AddPair('schema',ShimProfileSchema);
      Root.AddPair('id',AId);
      Root.AddPair('version',TJSONNumber.Create(1));
      Root.AddPair('description',ADescription);
      Target := TJSONObject.Create; Root.AddPair('target',Target);
      Target.AddPair('fileName',ExtractFileName(AFileName));
      Target.AddPair('machine',RestoreMachineName(Pe.Machine));
      Target.AddPair('sha256',RestoreHash(AImage));
      Imports := TJSONArray.Create; Target.AddPair('imports',Imports);
      Count := 0;
      for Target2 in ShimCandidates(Pe) do
      begin
        if Count >= 256 then raise ERestore.Create('Too many supported imports for profile');
        Item := TJSONObject.Create; Imports.AddElement(Item);
        Item.AddPair('dll',Target2.Dll);
        Item.AddPair('name',Target2.Func);
        Inc(Count);
      end;
      if Count = 0 then raise ERestore.Create('The program imports no function the shim can take over');
      Runtime := TJSONObject.Create; Root.AddPair('runtime',Runtime);
      Runtime.AddPair('name',ShimRuntimeName);
      Runtime.AddPair('abiExport',ShimProfileAbiExport);
      Runtime.AddPair('version',ShimProfileRuntimeVersion);
      Runtime.AddPair('sha256','');
      Root.AddPair('rules',RuleObject);
      RuleObject := nil;
      Limits := TJSONArray.Create; Root.AddPair('limitations',Limits);
      Limits.Add('Only eligible static import descriptors are covered');
      Limits.Add('Dynamic imports, already loaded modules and non-shim code paths are not observed');
      Limits.Add('Windows behavior requires explicit execution of harmless owned test programs');
      Result := Root.ToJSON;
    finally Root.Free; end;
  finally Pe.Free; RuleObject.Free; end;
end;

function ShimProfileValidate(const AText: string; const AImage: TBytes; const AFileName: string): TJSONObject;
var Profile, Target, Item: TJSONObject; Imports, Issues: TJSONArray; Pe: TRestorePe;
    I: Integer; Found: Boolean; Dll, Name: string; Target2: TShimTarget;
  procedure Issue(const AText: string);
  begin Issues.Add(AText); end;
begin
  Profile := ReadProfile(AText);
  try
    Result := TJSONObject.Create;
    try
      Result.AddPair('schema','nativelens.shim.profile.match/1');
      Result.AddPair('id',RequireText(Profile,'id'));
      Result.AddPair('version',TJSONNumber.Create(StrToInt(RequireField(Profile,'version').Value)));
      Issues := TJSONArray.Create; Result.AddPair('issues',Issues);
      Target := RequireObject(Profile,'target');
      Pe := TRestorePe.Create(AImage);
      try
        if not SameText(RequireText(Target,'fileName'),ExtractFileName(AFileName)) then Issue('Target file name differs');
        if RequireText(Target,'machine') <> RestoreMachineName(Pe.Machine) then Issue('Architecture differs');
        if not SameText(RequireText(Target,'sha256'),RestoreHash(AImage)) then Issue('Original SHA-256 differs');
        Imports := RequireArray(Target,'imports',256);
        for I := 0 to Imports.Count - 1 do
        begin
          Item := TJSONObject(Imports.Items[I]);
          Dll := RequireText(Item,'dll');
          Name := RequireText(Item,'name');
          Found := False;
          for Target2 in ShimCandidates(Pe) do
            if SameText(Target2.Dll,Dll) and (Target2.Func = Name) then Found := True;
          if not Found then Issue('Required eligible static import missing: ' + Dll + '!' + Name);
        end;
      finally Pe.Free; end;
      Result.AddPair('compatible',TJSONBool.Create(Issues.Count = 0));
    except Result.Free; raise; end;
  finally Profile.Free; end;
end;

function ShimProfileRules(const AText: string; const AImage: TBytes; const AFileName: string): string;
var Match, Profile: TJSONObject;
begin
  Match := ShimProfileValidate(AText,AImage,AFileName);
  try
    if not SameText(RequireField(Match,'compatible').Value,'true') then
      raise ERestore.Create('Shim profile does not match the original target: ' + RequireArray(Match,'issues',256).ToJSON);
  finally Match.Free; end;
  Profile := ReadProfile(AText);
  try Result := RequireObject(Profile,'rules').ToJSON; finally Profile.Free; end;
end;

procedure SetText(AObject: TJSONObject; const AName, AValue: string);
var P: TJSONPair;
begin
  P := AObject.RemovePair(AName);
  P.Free;
  AObject.AddPair(AName,AValue);
end;

function ShimProfileUpdate(const AText, AId, ADescription, ARulesText: string): string;
var Profile: TJSONObject; V: TJSONValue; P: TJSONPair; Version: Integer;
begin
  CheckId(AId);
  if Length(ADescription) > 2048 then raise ERestore.Create('Profile description too long');
  ShimValidateRules(TEncoding.UTF8.GetBytes(ARulesText),'');
  V := TJSONObject.ParseJSONValue(ARulesText);
  if not (V is TJSONObject) then begin V.Free; raise ERestore.Create('Invalid rule JSON'); end;
  Profile := nil;
  try
    Profile := ReadProfile(AText);
    Version := StrToInt(RequireField(Profile,'version').Value);
    if (RequireText(Profile,'id') = AId) and (RequireText(Profile,'description') = ADescription) and
       (RequireObject(Profile,'rules').ToJSON = V.ToJSON) then
    begin
      Result := Profile.ToJSON;
      Exit;
    end;
    if Version >= 10000 then raise ERestore.Create('Maximum profile version reached');
    SetText(Profile,'id',AId);
    SetText(Profile,'description',ADescription);
    P := Profile.RemovePair('version'); P.Free;
    Profile.AddPair('version',TJSONNumber.Create(Version + 1));
    P := Profile.RemovePair('rules'); P.Free;
    Profile.AddPair('rules',V);
    V := nil;
    Result := Profile.ToJSON;
  finally Profile.Free; V.Free; end;
end;

function ShimProfileBindRuntime(const AText, ARuntimePath: string): string;
var Profile, Runtime: TJSONObject; Version: Integer; Hash: string; P: TJSONPair;
begin
  ShimProfileRequireRuntime(AText,ARuntimePath);
  Hash := RestoreHash(ReadRestoreFile(ARuntimePath));
  Profile := ReadProfile(AText);
  try
    Runtime := RequireObject(Profile,'runtime');
    if SameText(RequireText(Runtime,'sha256'),Hash) then Exit(Profile.ToJSON);
    Version := StrToInt(RequireField(Profile,'version').Value);
    if Version >= 10000 then raise ERestore.Create('Maximum profile version reached');
    SetText(Runtime,'sha256',Hash);
    P := Profile.RemovePair('version'); P.Free;
    Profile.AddPair('version',TJSONNumber.Create(Version + 1));
    Result := Profile.ToJSON;
  finally Profile.Free; end;
end;

function ShimProfileDuplicate(const AText, AId: string): string;
var Profile: TJSONObject; P: TJSONPair;
begin
  CheckId(AId);
  Profile := ReadProfile(AText);
  try
    if SameText(RequireText(Profile,'id'),AId) then raise ERestore.Create('Duplicate profile needs a new id');
    SetText(Profile,'id',AId);
    P := Profile.RemovePair('version'); P.Free;
    Profile.AddPair('version',TJSONNumber.Create(1));
    Result := Profile.ToJSON;
  finally Profile.Free; end;
end;

function ShimProfileDiff(const ALeft, ARight: string): TJSONObject;
var L, R: TJSONObject; LA, RA, Changes: TJSONArray; I, J: Integer; Li, Ri: TJSONObject;
    Found: Boolean; Id: string;
  procedure Change(const AId, AKind: string);
  var O: TJSONObject;
  begin
    O := TJSONObject.Create; Changes.AddElement(O);
    O.AddPair('id',AId); O.AddPair('change',AKind);
  end;
begin
  L := ReadProfile(ALeft);
  try
    R := ReadProfile(ARight);
    try
      Result := TJSONObject.Create;
      try
        Result.AddPair('schema','nativelens.shim.profile.diff/1');
        Changes := TJSONArray.Create; Result.AddPair('changes',Changes);
        if RequireText(L,'id') <> RequireText(R,'id') then Change('profile.id','changed');
        if RequireField(L,'version').Value <> RequireField(R,'version').Value then Change('profile.version','changed');
        if RequireText(L,'description') <> RequireText(R,'description') then Change('profile.description','changed');
        if RequireObject(L,'target').ToJSON <> RequireObject(R,'target').ToJSON then Change('profile.target','changed');
        if RequireObject(L,'runtime').ToJSON <> RequireObject(R,'runtime').ToJSON then Change('profile.runtime','changed');
        if RequireArray(L,'limitations',16).ToJSON <> RequireArray(R,'limitations',16).ToJSON then Change('profile.limitations','changed');
        LA := RequireArray(RequireObject(L,'rules'),'rules',128);
        RA := RequireArray(RequireObject(R,'rules'),'rules',128);
        for I := 0 to LA.Count - 1 do
        begin
          Li := TJSONObject(LA.Items[I]);
          Id := RequireText(Li,'id');
          Found := False;
          for J := 0 to RA.Count - 1 do
          begin
            Ri := TJSONObject(RA.Items[J]);
            if RequireText(Ri,'id') <> Id then Continue;
            Found := True;
            if Li.ToJSON <> Ri.ToJSON then Change(Id,'changed');
            Break;
          end;
          if not Found then Change(Id,'removed');
        end;
        for J := 0 to RA.Count - 1 do
        begin
          Ri := TJSONObject(RA.Items[J]);
          Id := RequireText(Ri,'id');
          Found := False;
          for I := 0 to LA.Count - 1 do
            if RequireText(TJSONObject(LA.Items[I]),'id') = Id then Found := True;
          if not Found then Change(Id,'added');
        end;
        Result.AddPair('different',TJSONBool.Create(Changes.Count <> 0));
      except Result.Free; raise; end;
    finally R.Free; end;
  finally L.Free; end;
end;

procedure ShimProfileRequireRuntime(const AText, ARuntimePath: string);
var Profile, Runtime: TJSONObject; Image: TBytes; Pe: TRestorePe; Expected: string;
begin
  Profile := ReadProfile(AText);
  try
    Runtime := RequireObject(Profile,'runtime');
    if not SameText(ExtractFileName(ARuntimePath),RequireText(Runtime,'name')) then
      raise ERestore.Create('Wrong shim runtime DLL name');
    if RequireText(Runtime,'version') <> ShimProfileRuntimeVersion then
      raise ERestore.Create('Unsupported shim runtime version');
    Image := ReadRestoreFile(ARuntimePath);
    Pe := TRestorePe.Create(Image);
    try
      if not Pe.IsDll or (Pe.ExportKind(RequireText(Runtime,'abiExport')) <> ekPresent) then
        raise ERestore.Create('Shim runtime lacks the required Stage 4 ABI export');
      Expected := RequireText(Runtime,'sha256');
      if (Expected <> '') and not SameText(Expected,RestoreHash(Image)) then
        raise ERestore.Create('Shim runtime SHA-256 differs from profile');
      if RestoreMachineName(Pe.Machine) <> RequireText(RequireObject(Profile,'target'),'machine') then
        raise ERestore.Create('Shim runtime architecture differs from profile target');
    finally Pe.Free; end;
  finally Profile.Free; end;
end;

end.
