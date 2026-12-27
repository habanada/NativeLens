// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program MapDump;
{$MODE DELPHIUNICODE}
// MapDump file <path>                 : the structures of a file (class and method addresses, forms, handlers) as lines
// MapDump pid <pid> <dump.bin>        : the same from the memory image of the main module of a running process (a packed program after it unpacked itself);
//                                        the image is also saved as <dump.bin> (data, never executable)
// Own harmless programs only: the process is only read.
uses Windows, SysUtils, Classes, NativeLens.Delphi.Binary, NativeLens.Delphi.Snapshot, NativeLens.Delphi.LiveProcess, NativeLens.Delphi.Classes, NativeLens.Delphi.StaticUnpack, NativeLens.Delphi;

var
  A: TDelphiAnalysis;
  B, Img: TBytes;
  F: TFileStream;
  Info: TLiveProcessInfo;
  SU: TStaticUnpackResult;
  I, J: Integer;

begin
  if ParamStr(1) = 'static' then
  begin
    F := TFileStream.Create(ParamStr(2), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size);
    F.ReadBuffer(B[0], F.Size);
    F.Free;
    if not StaticUnpackMPRESS(B, SU) then
    begin
      WriteLn('static'#9, 'NOT UNPACKED'#9, SU.Note);
      Halt(0);
    end;
    WriteLn('static'#9, SU.Note);
    if ParamCount >= 3 then
    begin
      F := TFileStream.Create(ParamStr(3), fmCreate);
      F.WriteBuffer(SU.Mapped[0], Length(SU.Mapped));
      F.Free;
    end;
    A := AnalyzeMappedDelphi(SU.Mapped, SU.ImageBase, TDelphiLimits.Standard);
  end
  else if ParamStr(1) = 'petite' then
  begin
    F := TFileStream.Create(ParamStr(2), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size);
    F.ReadBuffer(B[0], F.Size);
    F.Free;
    if not StaticUnpackPetite(B, SU) then
    begin
      WriteLn('static'#9, 'NOT UNPACKED'#9, SU.Note);
      Halt(0);
    end;
    WriteLn('static'#9, SU.Note);
    if ParamCount >= 3 then
    begin
      F := TFileStream.Create(ParamStr(3), fmCreate);
      F.WriteBuffer(SU.Mapped[0], Length(SU.Mapped));
      F.Free;
    end;
    A := AnalyzeMappedDelphi(SU.Mapped, SU.ImageBase, TDelphiLimits.Standard);
  end
  else if ParamStr(1) = 'mapped' then
  begin
    F := TFileStream.Create(ParamStr(2), fmOpenRead or fmShareDenyNone);
    SetLength(Img, F.Size);
    F.ReadBuffer(Img[0], F.Size);
    F.Free;
    A := AnalyzeMappedDelphi(Img, StrToInt64('$' + ParamStr(3)), TDelphiLimits.Standard);
    WriteLn('init'#9, A.InitTable.Found, #9, Length(A.InitTable.Entries), #9, A.InitTable.HasTypeTable, #9, IntToHex(A.InitTable.TableVA, 8));
  end
  else if ParamStr(1) = 'file' then
  begin
    F := TFileStream.Create(ParamStr(2), fmOpenRead or fmShareDenyNone);
    SetLength(B, F.Size);
    F.ReadBuffer(B[0], F.Size);
    F.Free;
    A := AnalyzeDelphi(B);
  end
  else
  begin
    if not ReadModuleImage(StrToInt(ParamStr(2)), Img, Info) then
    begin
      WriteLn('error'#9, Info.ErrorText);
      Halt(1);
    end;
    F := TFileStream.Create(ParamStr(3), fmCreate);
    F.WriteBuffer(Img[0], Length(Img));
    F.Free;
    WriteLn('module'#9, IntToHex(Info.ModuleBase, 8), #9, Info.ModuleSize, #9, 'missingpages=', Length(Info.Missing), #9, Info.ModulePath);
    A := AnalyzeMappedDelphi(Img, Info.ModuleBase, TDelphiLimits.Standard);
  end;
  WriteLn('edition'#9, A.EditionHash);
  WriteLn('summary'#9, 'classes=', Length(A.Types.Classes), #9, 'forms=', Length(A.Forms), #9, 'bindings=', Length(A.Bindings), #9, 'packages=', Length(A.Packages), #9, 'types=', Length(A.Rtti.Types.Types),
    #9, 'init=', Length(A.InitTable.Entries), #9, 'interfaces=', Length(A.Interfaces.Tables), #9, 'resources=', Length(A.Resources.Entries), #9, 'issues=', Length(A.Issues));
  for I := 0 to High(A.Types.Classes) do
  begin
    WriteLn('class'#9, A.Types.Classes[I].UnitName, '.', A.Types.Classes[I].Name, #9, IntToHex(A.Types.Classes[I].ClassRVA, 8));
    for J := 0 to High(A.Types.Classes[I].Methods) do
      WriteLn('method'#9, A.Types.Classes[I].Name, '.', A.Types.Classes[I].Methods[J].Name, #9, IntToHex(A.Types.Classes[I].Methods[J].CodeRVA, 8));
  end;
  for I := 0 to High(A.Bindings) do
    WriteLn('handler'#9, A.Bindings[I].HandlerName, #9, IntToHex(A.Bindings[I].CodeRVA, 8), #9, Ord(A.Bindings[I].State));
  for I := 0 to High(A.Rtti.Classes) do
    WriteLn('slots'#9, A.Types.Classes[I].Name, #9, Length(A.Rtti.Classes[I].Slots), #9, Length(A.Rtti.Classes[I].Methods));
end.
