# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Compares nativelens.dll with NativeLens.Auto.exe on the same files: the same steps, the texts must be identical.
Files are only read by both. Run:   python -I tools\\dll_vs_exe.py [file or folder ...]
Without arguments a few files of the corpora are used (read only). Exit code 0: all identical, 1: a difference, 2: the DLL or the exe is missing.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))
from nativelens import NativeLens, NativeLensError  # noqa: E402

EXE = os.path.join(ROOT, "bin", "Win64", "Release", "NativeLens.Auto.exe")
FLOW = "\n".join(["kind", "if pe: pe-json --no-tree", "if pe: pe-report html", "if delphi: delphi", "if dotnet: net", "if pe: embedded", "if autoit: autoit", "if matlab: matlab"]) + "\n"
DEFAULT_FILES = [
    r"E:\PE-Corpus\unbedenklicheprogramme\delphitrojan",
    r"E:\PE-Corpus\intewild\NewCorpus\e6a16f714067a23b7034ca38dc402594263b0087a0364dd3a27503a0aadf2099.bin",
]
# the lines of a text that may differ between two runs (a time stamp in a report, the path of the output folder)
VOLATILE = ("generated", "Generated", "created", "Created", "timestamp", "report_time")


def files_of(args):
    for a in args:
        if os.path.isdir(a):
            for name in sorted(os.listdir(a)):
                full = os.path.join(a, name)
                if os.path.isfile(full):
                    yield full
        elif os.path.isfile(a):
            yield a


def norm(text):
    text = text.lstrip("\ufeff").replace("\r\n", "\n")
    return "\n".join(line for line in text.split("\n") if not any(v in line for v in VOLATILE))


def exe_outputs(path, flow_file):
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([EXE, path, "--out", out, "--flow", flow_file, "--quiet"], check=False, timeout=600, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result = {}
        for dirpath, _, names in os.walk(out):
            for name in names:
                if name in ("auto-summary.json", "auto-families.json"):
                    continue
                with open(os.path.join(dirpath, name), "rb") as f:
                    result[name] = f.read().decode("utf-8", errors="replace")
        return result


def main():
    if not os.path.isfile(EXE):
        print("missing:", EXE)
        return 2
    try:
        nl = NativeLens()
    except NativeLensError as exc:
        print("DLL:", exc)
        return 2
    print("DLL", nl.path, "version", nl.version)
    paths = list(files_of(sys.argv[1:] or DEFAULT_FILES))
    flow_file = os.path.join(tempfile.gettempdir(), "dll_vs_exe.flow")
    with open(flow_file, "w", encoding="utf-8") as f:
        f.write(FLOW)
    bad = 0
    for path in paths:
        res = nl.analyze(path, flow=FLOW)
        dll_out = {item["name"]: item["text"] for item in res.get("outputs", [])}
        exe_out = exe_outputs(path, flow_file)
        problems = []
        for name in sorted(set(dll_out) | set(exe_out)):
            if name not in dll_out:
                problems.append("only the exe wrote " + name)
            elif name not in exe_out:
                problems.append("only the DLL has " + name)
            elif norm(dll_out[name]) != norm(exe_out[name]):
                a, b = norm(dll_out[name]).split("\n"), norm(exe_out[name]).split("\n")
                first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                problems.append("%s differs at line %d (DLL %d lines, exe %d lines)" % (name, first + 1, len(a), len(b)))
        status = "identical" if not problems else "DIFFERENT"
        print("%-60s %-10s %d outputs, %d failed steps" % (os.path.basename(path)[:60], status, len(dll_out), len(res.failed)))
        for p in problems:
            print("    ", p)
        bad += bool(problems)
    # the call itself: errors are answers, not exceptions
    for label, call in (("missing file", lambda: nl.analyze(r"C:\does\not\exist.exe")), ("bad option", lambda: nl.analyze(paths[0], nope=1)), ("window step", lambda: nl.analyze(paths[0], steps=["pe.delphi"]))):
        try:
            call()
            print("%-60s NO ERROR (wrong)" % label)
            bad += 1
        except NativeLensError as exc:
            print("%-60s error as expected: %s" % (label, str(exc)[:70]))
    print("describe:", [s["step"] for s in nl.describe()["steps"]])
    print("all identical" if not bad else "%d problem(s)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
