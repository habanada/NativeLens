# NativeLens.Core.dll - the analysis of NativeLens for other programs

`NativeLens.Core.dll` gives the analysis of `NativeLens.Auto` as a C interface: the same steps (kind, pe-json, pe-report, delphi, net, embedded, autoit, matlab, yara), the same texts, as one JSON result in memory.
Files are only read; nothing is run. UTF-8 everywhere, `cdecl`, 32 and 64 bit. Header: `include\nativelens.h`. Python: `bindings\python\nativelens.py` (ctypes, no packages).

| Function | |
|---|---|
| `nl_interface_version()` | 1; check it first |
| `nl_version()` | "1.0.0" |
| `nl_analyze_file(path, options_json)` | the analysis as JSON (free it with `nl_free`) |
| `nl_describe()` | the steps, their options, the options of the call, the default steps |
| `nl_reset()` | forget the compiled YARA rules |
| `nl_free(p)` | free a result |

Options: `steps`, `flow`, `yara_rules`, `include_outputs`, `include_log`, `output_dir`, `reset_yara`, `max_file_mb` (see the header or `nl_describe`).
A failing step does not stop the others: it is in `failed`, the other steps deliver their outputs. A failure of the call (no file, bad option) is `{"ok":false,"error":"..."}`.
One analysis runs at a time; the YARA rules are compiled once and reused by the next calls. The DLL looks for its helpers (libyara.dll, capstone, the signature databases, `rules`) in its own folder.

```python
from nativelens import NativeLens
nl = NativeLens()
r = nl.analyze(r"C:\samples\a.exe", steps=["kind", "pe-json --functions", "delphi"], yara_rules=r"C:\rules\forge-core")
print(r["kind"], r["tags"], r.failed)
print(r.output("a.exe.delphi.txt"))
```

Build: `apps\NativeLens.Core\NativeLens.Core.dproj` (Delphi 12, Win32 or Win64) writes `bin\<Platform>\Release\NativeLens.Core.dll`. Test against the exe: `python -I tools\dll_vs_exe.py`.
