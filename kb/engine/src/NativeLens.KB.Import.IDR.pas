// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.KB.Import.IDR;
{$B-}

interface
uses NativeLens.KB.Builder;
function ImportIDR(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string):Boolean;
implementation
// JSONL produced by the existing NativeLensIdrImport. Do not silently guess legacy compiler profiles.
function ImportIDR(B:TKBBuilder; const Path,Profile,LibraryName,LibraryVersion:string):Boolean;
begin Result:=B.ImportFile(Path,Profile,LibraryName,LibraryVersion,'IDR-KB-v2') end;
end.
