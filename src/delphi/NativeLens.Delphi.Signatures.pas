// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Signatures;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}
interface
uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF}, NativeLens.Delphi.Image;

type
  TDelphiRoutineSignature = record
    Symbol, Profile: string;
    Width: Integer;
    Pattern: TBytes;
  end;
  TSignatureMatch = (smAbsent, smCandidate, smAmbiguous, smLimited);

// Caller supplies a trusted symbol and a verified contiguous instruction range.
// Exact signatures deliberately retain operands. A different link layout can miss.
function MakeRoutineSignature(Image: TDelphiImage; RVA: Cardinal; Size: Integer;
  const Symbol, Profile: string): TDelphiRoutineSignature;
// Query at a known function start. Profile is supplied by the caller.
// A candidate is a byte match. Its name is not proof of authorship.
function MatchRoutineSignature(Image: TDelphiImage; RVA: Cardinal; const Profile: string;
  const Database: array of TDelphiRoutineSignature; MaxChecks: Integer;
  out SignatureIndex: Integer): TSignatureMatch;
implementation
uses NativeLens.Delphi.Binary;

function MakeRoutineSignature(Image: TDelphiImage; RVA: Cardinal; Size: Integer;
  const Symbol, Profile: string): TDelphiRoutineSignature;
var
  Span: TDelphiSpan;
begin
  if (Size < 16) or (Size > 256) or (Symbol = '') or (Profile = '') or
    not Image.IsCode(RVA) or not Image.Map(RVA, Size, Span) then
    raise EArgumentException.Create('Expected named executable range of 16..256 bytes');
  Result.Width := Image.Width;
  Result.Profile := Profile;
  Result.Symbol := Symbol;
  Result.Pattern := Copy(Image.Bytes, Span.Offset, Span.Size);
end;

function MatchRoutineSignature(Image: TDelphiImage; RVA: Cardinal; const Profile: string;
  const Database: array of TDelphiRoutineSignature; MaxChecks: Integer;
  out SignatureIndex: Integer): TSignatureMatch;
var
  I, Candidate, Size: Integer;
  Span: TDelphiSpan;
begin
  if MaxChecks < 1 then raise EArgumentException.Create('MaxChecks must be positive');
  SignatureIndex := -1;
  Candidate := -1;
  if not Image.IsCode(RVA) then Exit(smAbsent);
  for I := 0 to High(Database) do
  begin
    if I >= MaxChecks then Exit(smLimited);
    Size := Length(Database[I].Pattern);
    if (Size < 16) or (Size > 256) or (Database[I].Width <> Image.Width) or
      (Profile = '') or (Database[I].Profile <> Profile) or (Database[I].Symbol = '') or
      not Image.Map(RVA, Size, Span) then Continue;
    if not CompareMem(@Image.Bytes[Span.Offset], @Database[I].Pattern[0], Size) then Continue;
    if Candidate >= 0 then
    begin
      if Database[Candidate].Symbol <> Database[I].Symbol then Exit(smAmbiguous);
    end
    else Candidate := I;
  end;
  if Candidate < 0 then Exit(smAbsent);
  SignatureIndex := Candidate;
  Result := smCandidate;
end;
end.
