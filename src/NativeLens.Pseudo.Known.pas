// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Pseudo.Known;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// What the lifter knows about the routines of the Delphi run time library and the commonly used functions of the units SysUtils, Classes and Windows: how many
// parameters they take, whether they return a string through a hidden parameter, how they are written in source. The names come from a MAP file, from the signatures of
// NativeLens.Delphi.MapCatalog or from an import table; the table is the meaning of the names, not a way to find them.
//
// A string result in Delphi is passed as a hidden last parameter: "Trim(S)" is called as Trim(S, @Result). The lifter turns the call back into "Result := Trim(S)".
// The helpers of the compiler ("_UStrPos", "_LStrAsg") are shown by the name that the source uses ("Pos") or as a statement.

interface

type
  TKnownRoutine = record
    // the name in the output
    Display: string;
    // the declared parameters (without the hidden result)
    Params: Integer;
    // the result is a string that the callee writes through a hidden last parameter
    StringResult: Boolean;
    // the result is a value in eax (a function that returns something), a procedure otherwise
    ValueResult: Boolean;
    // parameters at the end that the source does not have (the start position that _UStrPos takes)
    DropLast: Integer;
    // a bit for each argument (0 is the first) that is a string, or the address of a string variable
    StringArgs: Integer;
  end;

// The key is the name without unit and without the compiler's "@" or "_": 'System.SysUtils.Trim' -> 'trim', 'System._UStrPos' -> 'ustrpos'.
function KnownKey(const AName: string): string;
function LookupKnown(const AName: string; out AInfo: TKnownRoutine): Boolean;
// the name as it is written in source: the unit in front is dropped unless a class follows ('System.Classes.TStrings.Add' -> 'TStrings.Add')
function SourceName(const AName: string): string;

implementation

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TEntry = record
    Key: string;
    Display: string;
    Params: Integer;
    StringResult: Boolean;
    ValueResult: Boolean;
    DropLast: Integer;
    StringArgs: Integer;
  end;

const
  Entries: array[0..92] of TEntry = (
    (Key: 'trim'; Display: 'Trim'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'trimleft'; Display: 'TrimLeft'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'trimright'; Display: 'TrimRight'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'uppercase'; Display: 'UpperCase'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lowercase'; Display: 'LowerCase'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ansiuppercase'; Display: 'AnsiUpperCase'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ansilowercase'; Display: 'AnsiLowerCase'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'extractfilename'; Display: 'ExtractFileName'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'extractfilepath'; Display: 'ExtractFilePath'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'extractfileext'; Display: 'ExtractFileExt'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'extractfiledir'; Display: 'ExtractFileDir'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'changefileext'; Display: 'ChangeFileExt'; Params: 2; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'includetrailingpathdelimiter'; Display: 'IncludeTrailingPathDelimiter'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'excludetrailingpathdelimiter'; Display: 'ExcludeTrailingPathDelimiter'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'inttostr'; Display: 'IntToStr'; Params: 1; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'inttohex'; Display: 'IntToHex'; Params: 2; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'strtoint'; Display: 'StrToInt'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'strtointdef'; Display: 'StrToIntDef'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'format'; Display: 'Format'; Params: 3; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'now'; Display: 'Now'; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'date'; Display: 'Date'; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'fileexists'; Display: 'FileExists'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'directoryexists'; Display: 'DirectoryExists'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'deletefile'; Display: 'DeleteFile'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'sleep'; Display: 'Sleep'; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'showmessage'; Display: 'ShowMessage'; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'comparetext'; Display: 'CompareText'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 3),
    (Key: 'comparestr'; Display: 'CompareStr'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 3),
    (Key: 'sametext'; Display: 'SameText'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 3),
    (Key: 'lstrlen'; Display: 'Length'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'ustrlen'; Display: 'Length'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'wstrlen'; Display: 'Length'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'lstrpos'; Display: 'Pos'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 3),
    (Key: 'ustrpos'; Display: 'Pos'; Params: 3; StringResult: False; ValueResult: True; DropLast: 1; StringArgs: 3),
    (Key: 'wstrpos'; Display: 'Pos'; Params: 3; StringResult: False; ValueResult: True; DropLast: 1; StringArgs: 3),
    (Key: 'lstrcopy'; Display: 'Copy'; Params: 3; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustrcopy'; Display: 'Copy'; Params: 3; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lstrdelete'; Display: 'Delete'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustrdelete'; Display: 'Delete'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lstrinsert'; Display: 'Insert'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrinsert'; Display: 'Insert'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrsetlength'; Display: 'SetLength'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustrsetlength'; Display: 'SetLength'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lstrtopchar'; Display: 'PAnsiChar'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'ustrtopwchar'; Display: 'PWideChar'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 1),
    (Key: 'lstrarrayclr'; Display: 'Finalize'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustrarrayclr'; Display: 'Finalize'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'wstrarrayclr'; Display: 'Finalize'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lstrcmp'; Display: 'CompareStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrcmp'; Display: 'CompareStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrequal'; Display: 'SameStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrlasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrlasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrclr'; Display: ':= '''''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustrclr'; Display: ':= '''''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'lstrcat'; Display: '+='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'ustrcat'; Display: '+='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrcat3'; Display: '+'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 7),
    (Key: 'ustrcat3'; Display: '+'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 7),
    (Key: 'getmem'; Display: 'GetMem'; Params: 1; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 0),
    (Key: 'freemem'; Display: 'FreeMem'; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'reallocmem'; Display: 'ReallocMem'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'fillchar'; Display: 'FillChar'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'move'; Display: 'Move'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'afterconstruction'; Display: '_AfterConstruction'; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'beforedestruction'; Display: '_BeforeDestruction'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'classcreate'; Display: '_ClassCreate'; Params: 2; StringResult: False; ValueResult: True; DropLast: 0; StringArgs: 0),
    (Key: 'classdestroy'; Display: '_ClassDestroy'; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'handlefinally'; Display: '_HandleFinally'; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'wstrasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'wstrlasg'; Display: ':='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'wstrclr'; Display: ':= '''''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'wstrcat'; Display: '+='; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'wstrcat3'; Display: '+'; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 7),
    (Key: 'wstrcopy'; Display: 'Copy'; Params: 3; StringResult: True; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'wstrsetlength'; Display: 'SetLength'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'wstrcmp'; Display: 'CompareStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'wstrequal'; Display: 'SameStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstrequal'; Display: 'SameStr'; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 3),
    (Key: 'lstraddref'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'ustraddref'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 1),
    (Key: 'intfcopy'; Display: ''; Params: 2; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'intfclear'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'intfcast'; Display: ''; Params: 3; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'intfaddref'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'intfrelease'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'handleanyexception'; Display: ''; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'handleonexception'; Display: ''; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'doneexcept'; Display: ''; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'raiseexcept'; Display: ''; Params: 1; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0),
    (Key: 'reraise'; Display: ''; Params: 0; StringResult: False; ValueResult: False; DropLast: 0; StringArgs: 0)
  );

function KnownKey(const AName: string): string;
var
  LText: string;
  P: Integer;
begin
  LText := AName;
  // the last part after a dot (not the dots inside the argument list of a generic)
  P := LastDelimiter('.', LText);
  if P > 0 then
    LText := Copy(LText, P + 1, MaxInt);
  while (LText <> '') and ((LText[1] = '@') or (LText[1] = '_')) do
    LText := Copy(LText, 2, MaxInt);
  Result := LowerCase(LText);
end;

function LookupKnown(const AName: string; out AInfo: TKnownRoutine): Boolean;
var
  LKey: string;
  I: Integer;
begin
  AInfo.Display := '';
  AInfo.Params := 0;
  AInfo.StringResult := False;
  AInfo.ValueResult := False;
  AInfo.DropLast := 0;
  AInfo.StringArgs := 0;
  LKey := KnownKey(AName);
  // a method of a class is not the function of the same name ("TStrings.Add" is not "Add"): only names without a class
  if Pos('.T', AName) > 0 then
    Exit(False);
  for I := 0 to High(Entries) do
    if Entries[I].Key = LKey then
    begin
      AInfo.Display := Entries[I].Display;
      AInfo.Params := Entries[I].Params;
      AInfo.StringResult := Entries[I].StringResult;
      AInfo.ValueResult := Entries[I].ValueResult;
      AInfo.DropLast := Entries[I].DropLast;
      AInfo.StringArgs := Entries[I].StringArgs;
      Exit(True);
    end;
  Result := False;
end;

function SourceName(const AName: string): string;
var
  LParts: TArray<string>;
  I, J: Integer;
  LText: string;
begin
  LText := StringReplace(AName, '@', '_', [rfReplaceAll]);
  if Pos('.', LText) = 0 then
    Exit(LText);
  // split at the dots
  SetLength(LParts, 0);
  J := 1;
  for I := 1 to Length(LText) + 1 do
    if (I > Length(LText)) or (LText[I] = '.') then
    begin
      SetLength(LParts, Length(LParts) + 1);
      LParts[High(LParts)] := Copy(LText, J, I - J);
      J := I + 1;
    end;
  // from the first part that looks like a class (T followed by a capital letter)
  for I := 0 to High(LParts) - 1 do
    if (Length(LParts[I]) > 1) and (LParts[I][1] = 'T') and (LParts[I][2] >= 'A') and (LParts[I][2] <= 'Z') then
    begin
      Result := '';
      for J := I to High(LParts) do
      begin
        if Result <> '' then
          Result := Result + '.';
        Result := Result + LParts[J];
      end;
      Exit;
    end;
  Result := LParts[High(LParts)];
end;

end.
