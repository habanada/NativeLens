// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Import.DCU;
{$B-}

interface
uses NativeLens.KB.Builder;
function ImportDCU(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string; const DCUHash:string=''):Boolean;
implementation
function ImportDCU(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string; const DCUHash:string):Boolean;
begin Result:=B.ImportFile(Path,Profile,LibraryName,LibraryVersion,'DCU32INT-object-model',DCUHash) end;
end.
