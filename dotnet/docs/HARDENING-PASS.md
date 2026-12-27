# Hardening pass (source-only)

The previous merge and both upstream archives are retained. The standard analyzer and GUI contract are not replaced.

## Memory CLI
Legacy aliases: `monitor PID --transport eventpipe|etw`, `decompile FILE --method TOKEN`, `correlate A B`, `diff A B`, `--analyze-images`, `--overwrite` (current Worker already atomically replaces output). New optional settings: `--max-modules` (1..4096), `--max-image-mb` (1..64), `--max-total-mb` (1..256), `--image-analysis true|false`, `--max-methods` (1..50000, opt-in metadata/native-code-address inventory), `--max-events` (1..12000), `--timeout-seconds` (1..600). These limits are deliberately tighter than the old CLI; the 32-image and 85-second internal limits still apply. The existing required trusted DAC hash is unchanged. `--disk-root` is not ported: matching untrusted module paths to host files needs a verified allowlist design; explicit `compare-il` remains supported. Old report schema and cancellation semantics are not fully replicated. Old tests remain in the upstream archive; no claim of API parity.

## A/B analysis
Run NetJson on a labeled fixture with `--all --runtime-compat --out comparison.json`, then `python tools/compare-runtime-reports.py comparison.json --out delta.json`. The tool matches method token and IL offset, preserving distinct classifications, evidence, coverage and chains. Review unique findings and shared-site semantic differences manually, then measure precision/recall against an independently labeled corpus. Do not remove the legacy engine before this evidence exists. Two synthetic Python tests cover the comparator, not the engines. No real corpus run or false-positive/negative estimate is provided here.

## IL comparison
Compares IL bytes, MaxStack, InitLocals, local signature token, and ordered exception regions (kind, try/handler offsets and lengths, catch token or filter offset). It does not resolve semantic equivalence of metadata tokens or compare native JIT code. Native address inventory is not native code comparison or proof of execution. A proper JIT comparison needs consistent runtime/version/architecture, code versions, tiering, generics, relocations and a trusted reference capture; that is still open.

## Deployment
Stop GUI/workers before deployment. `dotnet\deploy-runtime-core.cmd C:\path\to\NativeLens` now builds, stages the existing directory and updated files, verifies both catalogs, swaps directories, verifies again and attempts rollback on errors. A lock serializes cooperating deployments; the previous installation is retained. If the machine or process dies mid-swap, inspect `.nativelens-dotnet-backup` and `.nativelens-stage-*`; if `dotnet` is absent, rename the backup back to `dotnet`. Never delete the only good copy. This is rollback-oriented staging, NOT an atomic transaction across two directory renames, and it does not transactionally deploy the entire GUI/Worker. It needs Windows integration and fault-injection tests.

## Security boundary
Windows Job Objects still constrain resources, not permissions. Do not analyze hostile inputs on a trusted host solely on the strength of the Worker. For offline untrusted artifacts, run the entire analysis stack in a disposable VM without network, credentials, writable host shares, clipboard or device passthrough. For live snapshots/ETW, run authorized target and analysis stack inside the isolated guest; an AppContainer may prevent diagnostics and cannot substitute for a VM in this scenario. Restricted-token/AppContainer integration, access-denial tests, and an external VM harness are not implemented. No claim of full sandboxing or antivirus-quality detection.

## Verification
Python comparator tests executed. C# and PowerShell not compiled/executed in this environment; Windows DAC, runtime, deploy, sandbox, and GUI tests pending.
