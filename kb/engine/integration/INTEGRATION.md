# Using the knowledge base in NativeLens

The connection is `kb\NativeLens.Pseudo.KbHints.pas` (candidates as a comment in the header of each routine, see `kb\README.md`). `NativeLens.KB.DelphiAdapter.pas` in this folder is an optional adapter that applies the engine to bounded code ranges of a `TDelphiImage`. It uses `TDelphiImage.Map`, `IsCode`, `Width`, `Machine`, `Container`, `OverlapOffset`, `MappedLayout` and `Bytes`; it changes none of them. It is not part of the two standalone projects.

```pascal
var KB: TKBService;
    R: TKBResult;
    C: TKBCandidate;
begin
  KB := TKBService.Create('NativeLens.nlkb');
  try
    // KnownBytes: an x86 routine with an independently known end.
    R := KB.Match(KnownBytes, 4, 'D13-Win32-Release');
    for C in R.Candidates do
      Writeln(C.Symbol, ' ', C.Score, ' ', C.Source.Profile);
    // KB.Declaration(C) returns the raw JSON; KB.SourceType(C, Id) the local type.
  finally
    KB.Free;
  end;
end;
```

1. Open the service once per snapshot, not per routine. It owns the index and the read-only storage.
2. Apply it only to routines with an independently determined end, or through the adapter on bounded code ranges. The start of a function does not prove its end; the distance to the next scan start is not enough. An existing MAP catalog can still be used without the engine.
3. Show the results in a separate candidate and evidence model. Keep the RVA, profile, source hash, kind, fixed bytes, collisions, truncation and the raw declaration. Never overwrite a stronger name from imports, RTTI, a MAP file or the user. `SuggestedSymbol` is a suggestion, not proof.
4. Do not adopt candidates automatically in `TDelphiPseudoContext.NameOfStart`. That function already uses names from the scan, RTTI and MAP files, and `RoutineAt` also sets a calling convention, so unverified candidates must not pass through it. A later adoption needs its own `NameKB` provenance value and a separate approval of types and ABI.
5. Before types are adopted automatically, check self-compiled fixtures (debug and release, Win32 and Win64, `MAP`, known Pascal code). Raw fields such as `call_kind_raw`, `return_type_id` and `class_type_id` are not reconstructed ABI facts. No unknown sample has to be run.

Use the existing `NativeLens.Delphi.CodeMask` unit; do not put two copies of it on the search path.
