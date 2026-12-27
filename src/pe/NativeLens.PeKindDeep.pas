// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.PeKindDeep;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// The kind of a program behind its packer: a file that UPX, MPRESS or Petite packed is unpacked in memory (the unpackers of the Delphi analysis; nothing is run) and the
// language is read from the unpacked data. What the plain classification says about the file stays (the packer is in Packers); Language and Evidence say what is inside.

interface

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.PeKind;

// ClassifyPe, and for a packed file the language of the content when the packer can be unpacked statically
function ClassifyPeDeep(const ABytes: TBytes): TPeKindInfo;

implementation

uses
  NativeLens.Delphi.StaticUnpack, NativeLens.Delphi.UpxUnpack, NativeLens.Delphi.EmuUnpack;

function ClassifyPeDeep(const ABytes: TBytes): TPeKindInfo;
var
  LInner: TPeKindInfo;
  LUpx: TUpxResult;
  LMpress: TStaticUnpackResult;
  LFrom, LNote: string;
  LImage: TBytes;
  LList: TArray<string>;
  LByCode: Boolean;
  LEmuBase: UInt64;
  LEmuEntry: Cardinal;
  I: Integer;
begin
  Result := ClassifyPe(ABytes);
  if not Result.Valid then
    Exit;
  // no packer named by the section names (they can be removed): the unpackers look at the loader at the entry point themselves and give up at once when it is not theirs
  LList := Result.Packers;
  // (a dump that ClassifyPe recognised as already unpacked stays what it says: its sections have the names of UPX, the program in them is unpacked)
  LByCode := (Length(LList) = 0) and (Pos('already unpacked', Result.Note) = 0);
  if LByCode then
    LList := TArray<string>.Create('UPX', 'MPRESS', 'Petite');
  LImage := nil;
  LFrom := '';
  LNote := '';
  for I := 0 to High(LList) do
  begin
    if LList[I] = 'UPX' then
    begin
      if UpxUnpackStatic(ABytes, LUpx) then
      begin
        LImage := LUpx.Image;
        LFrom := 'UPX';
        LNote := LUpx.Note;
      end;
      if (LFrom <> '') or not LByCode then Break;
    end
    else if LList[I] = 'MPRESS' then
    begin
      if StaticUnpackMPRESS(ABytes, LMpress) then
      begin
        LImage := LMpress.Mapped;
        LFrom := 'MPRESS';
        LNote := LMpress.Note;
      end;
      if (LFrom <> '') or not LByCode then Break;
    end
    else if LList[I] = 'Petite' then
    begin
      if StaticUnpackPetite(ABytes, LMpress) then
      begin
        LImage := LMpress.Mapped;
        LFrom := 'Petite';
        LNote := LMpress.Note;
      end;
      if (LFrom <> '') or not LByCode then Break;
    end;
  end;
  // no unpacker knows the packer: its loader is interpreted in memory (ASPack, Upack, PECompact ...; nothing is run on the processor)
  if LFrom = '' then
  begin
    if EmuUnpackImage(ABytes, LImage, LEmuBase, LEmuEntry, LNote) then
    begin
      if Length(Result.Packers) > 0 then LFrom := Result.Packers[0] else LFrom := 'unknown packer';
      LByCode := Length(Result.Packers) = 0;
    end
    else if (Length(Result.Packers) > 0) and (LNote <> '') then
    begin
      // a packer is named and nothing undid it: say why (where the interpreter stopped, a limit, the worker), not only that the file stays packed
      if Result.Note <> '' then Result.Note := Result.Note + '; ';
      Result.Note := Result.Note + 'not unpacked: ' + LNote;
    end;
  end;
  if (LFrom = '') or (Length(LImage) = 0) then
    Exit;
  if LByCode then
  begin
    Result.Packers := TArray<string>.Create(LFrom);
    Result.Evidence := Result.Evidence + '; packed with ' + LFrom + ' (found by its loader at the entry point, not by section names)';
  end;
  LInner := ClassifyImageBytes(LImage);
  if (LInner.Language = '') or (LInner.Language = 'Native') then
  begin
    Result.Evidence := Result.Evidence + '; unpacked statically (' + LFrom + '), no marker of a language inside';
    // what the packer left readable in the file (the script of an AutoIt program lies behind the image) still names the language
    if Pos('AutoIt script data is readable', Result.Evidence) > 0 then
      Result.Language := 'AutoIt'
    else if Pos('Go build information is readable', Result.Evidence) > 0 then
      Result.Language := 'Go'
    else if Pos('runtime of Visual Basic 6', Result.Evidence) > 0 then
      Result.Language := 'Visual Basic 6';
    Exit;
  end;
  Result.Language := LInner.Language;
  Result.IsDelphi := LInner.IsDelphi;
  Result.IsDotNet := Result.IsDotNet or LInner.IsDotNet;
  Result.Evidence := LInner.Evidence + ' (inside ' + LFrom + ', unpacked statically: ' + LNote + ')';
end;

end.
