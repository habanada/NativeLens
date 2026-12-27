# Additive JSON contracts

## Existing base

The schema remains `nativelens.netjson/2`. Existing findings, `summary`, `dataflow`, IL lists and the graph stay at their positions. New fields:

* `artifactOrigin`: SHA-256, MVID and module identity and the kind of the analysed artefact; no publisher trust.
* `runtimeCode`: an own contract `nativelens.runtime-code/1` with version, events, chains, findings, signatureContext and coverage; optional details contain call references and CFGs. The details are limited and are no complete virtual call graph.
* `analysisCoverage`: the existing numbers of the method corpus and of errors, and the explicitly not measured completeness of the old data flow model.
* `codeCoverage`: limits of selection and presentation; single listings carry their own instruction counts and truncation.
* `runtimeCorrelation`: optional with `--runtime-report`.
* `graph.coverage`: nodes and edges that were cut off become transparent; there are no dangling edges.

Every event has an ID, kind, category, method token, IL offset, method name, target signature, declared assembly, `identityVerified:false`, `reachableInModel`, `unknownInput`, inputs and the kind of observation. Tokens and IL offsets apply only within the analysed module or report. For global IDs always carry the artefact or capture identity along.

Chains give a set of evidence IDs, not a sequence that is proven in time. `executed:false`, `pathFeasibilityProven:false` and the May-Flow precision are intended. `confidence:high` for a capability means the declared API call site that was found, not that something is malicious or was executed at run time. `signatureContext.checkCallsObserved` proves no guard. The engine has no calibrated malware probability model.

## Separate worker contracts

| Schema | Purpose |
|---|---|
| `nativelens.decompiler/1` | ILSpy method text, resolution of references, errors and limits |
| `nativelens.managed-memory/1` | session, runtime, modules, metadata, PE derivatives, follow-up analysis and coverage |
| `nativelens.runtime-trace/1` | session, module events, timeline of load, JIT and rundown, lost events |
| `nativelens.runtime-correlation/1` | identity matches and the strength of their proof |
| `nativelens.runtime-diff/1` | MVID-based comparison of sets and bytes with the limits of the capture |
| `nativelens.managed-worker/1` | general worker error before or outside the mode |

For a supervisor error the superordinate error message can carry the base schema `/2`: always evaluate `valid`, `error` and `isolation` first, and do not parse by the expected mode schema alone. Regular worker reports additionally get `isolation` from the parent process. A consumer that embeds the output must tolerate unknown additive fields, accept output limits and make `partial` visible.

A successful parse is no proof that a file is harmless. A PE section that was read completely does not mean a complete process scan. `originalFileReconstructed:false` stays even when a PE derivative was created successfully. An external runtime report is read with structural limits, but it is not authenticated cryptographically.
