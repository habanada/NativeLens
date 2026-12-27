# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Compares the 32 bit nativelens DLL with the 64 bit one: the same steps, the texts must be identical.
A 64 bit Python cannot load a 32 bit DLL, so a small 32 bit caller (h32.exe, built from tools\\dll32_caller.c) loads it and prints the JSON result.
    python -I tools\\dll32_vs_dll64.py <h32.exe> <32 bit DLL> [file or folder ...]
Files are only read.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))
from nativelens import NativeLens  # noqa: E402

FLOW = "\n".join(["kind", "if pe: pe-json --no-tree", "if pe: pe-report html", "if delphi: delphi", "if dotnet: net", "if pe: embedded", "if autoit: autoit", "if matlab: matlab"]) + "\n"
DEFAULT = [
    r"E:\PE-Corpus\unbedenklicheprogramme\delphitrojan",
    r"E:\PE-Corpus\intewild\NewCorpus\e6a16f714067a23b7034ca38dc402594263b0087a0364dd3a27503a0aadf2099.bin",
]


def files_of(args):
    for a in args:
        if os.path.isdir(a):
            for name in sorted(os.listdir(a)):
                if os.path.isfile(os.path.join(a, name)):
                    yield os.path.join(a, name)
        elif os.path.isfile(a):
            yield a


def run32(caller, dll, path, options):
    proc = subprocess.run([caller, dll, path, json.dumps(options)], capture_output=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError("32 bit caller failed (%d): %s" % (proc.returncode, proc.stderr.decode("utf-8", "replace")))
    return json.loads(proc.stdout.decode("utf-8")), proc.stderr.decode("utf-8", "replace").strip()


def main():
    caller, dll = sys.argv[1], sys.argv[2]
    nl64 = NativeLens()
    print("64 bit:", nl64.path)
    bad = 0
    for path in files_of(sys.argv[3:] or DEFAULT):
        r32, info = run32(caller, dll, path, {"flow": FLOW})
        r64 = nl64.analyze(path, flow=FLOW)
        o32 = {x["name"]: x["text"] for x in r32.get("outputs", [])}
        o64 = {x["name"]: x["text"] for x in r64.get("outputs", [])}
        problems = []
        for name in sorted(set(o32) | set(o64)):
            if name not in o32:
                problems.append("only 64 bit: " + name)
            elif name not in o64:
                problems.append("only 32 bit: " + name)
            elif o32[name] != o64[name]:
                a, b = o32[name].split("\n"), o64[name].split("\n")
                first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                problems.append("%s differs at line %d" % (name, first + 1))
        if r32.get("failed") != r64.get("failed"):
            problems.append("failed steps differ: %s | %s" % (r32.get("failed"), r64.get("failed")))
        print("%-50s %-10s %d outputs" % (os.path.basename(path)[:50], "identical" if not problems else "DIFFERENT", len(o32)))
        for p in problems:
            print("    ", p)
        bad += bool(problems)
    print(info)
    print("all identical" if not bad else "%d file(s) differ" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
