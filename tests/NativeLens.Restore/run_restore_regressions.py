#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Deterministic Restore PE Workbench regression runner.

Runs real production portable Pascal algorithms with FPC bounds/overflow/heap checks,
then optionally exercises real user PE files as DATA and independently validates
outputs using a separate Python PE reader (+ GNU objdump where available).

The DCC64/VCL/MSXML and Windows-session/CoreTool integration gates are separate,
not falsely presented as executed in a Linux run. See CORETOOL-WINDOWS.md.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SRC = ("Workbench", "ResourceTree", "VersionInfo", "Icons", "Modernize.Core")
TESTS = ("WorkbenchChecks", "ModernizeChecks", "ShimOverlayChecks", "DeepRegression")


def run(cmd: list[str], cwd: Path, timeout: int, log_path: Path) -> str:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout)
    output = proc.stdout + proc.stderr
    log_path.write_text(output, encoding="utf-8")
    if proc.returncode != 0:
        print(output[-3500:], file=sys.stderr)
        raise RuntimeError(f"Command failed (exit={proc.returncode}): {cmd[0]} (see {log_path})")
    return output


def collect_pass(output: str, name: str) -> dict:
    lines = [line.strip() for line in output.splitlines() if line.startswith("PASS ")]
    if not lines or any(line.startswith("FAIL ") for line in output.splitlines()):
        raise AssertionError(f"Missing success marker for {name}")
    leaks = re.findall(r"(\d+) unfreed memory blocks\s*:", output)
    if leaks and any(int(number) != 0 for number in leaks):
        raise AssertionError(f"Heap trace reports unfreed allocations for {name}: {leaks}")
    return {"status": "passed", "result": lines[-2:],
            "fpc_heap_trace": "zero unfreed blocks" if leaks else "not reported"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="fpc", help="FPC compiler driver or ppcx64")
    parser.add_argument("--units", help="FPC RTL units path/glob; use -n to disable config")
    parser.add_argument("--corpus-list", type=Path, help="Optional newline-delimited PE paths, as data only")
    parser.add_argument("--report-dir", type=Path, help="Logs and report directory (must be empty / new)")
    parser.add_argument("--objdump", default=shutil.which("objdump") or "none",
                        help="Independent binutils reader, or none")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    tests = Path(__file__).resolve().parent
    if args.corpus_list and not args.corpus_list.is_file():
        parser.error("--corpus-list must reference an existing file")
    if args.report_dir:
        logs = args.report_dir.resolve()
        if logs.exists() and any(logs.iterdir()):
            parser.error("--report-dir must not contain existing files")
        logs.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nativelens-deep-regressions-") as temp:
        scratch = Path(temp)
        if not args.report_dir:
            logs = scratch / "logs"
            logs.mkdir()
        for src in [root / f"src/NativeLens.Restore.{name}.pas" for name in SRC] + [
            root / "src/pe/NativeLens.PeLayout.pas", root / "src/pe/NativeLens.PeSections.pas",
            root / "src/pe/NativeLens.PeImportEdit.pas"] + [tests / f"{name}.dpr" for name in (*TESTS, "CorpusRegression")]:
            text = src.read_text(encoding="utf-8-sig")
            # Portable FPC build shim: only Delphi RTL namespace prefixes are removed.
            # All production algorithms and checks remain untouched.
            for name in ("SysUtils", "Math", "Classes", "Generics.Collections", "StrUtils"):
                text = text.replace("System." + name, name)
            text = text.replace(").TrimRight([#0])", ")")
            (scratch / src.name).write_text(text, encoding="utf-8")
        report: dict = {
            "compiler": args.compiler, "modes": ["range-check", "overflow-check", "heap-tracing"],
            "scope": "Portable production sources; no execution of Windows target PE images",
            "programs": {}, "windows": {
                "dcc64_build": "not attempted here", "msxml_manifest": "not attempted here",
                "coretool_session": "not attempted here", "gui": "not attempted here"
            }
        }
        def compile_prog(name: str) -> Path:
            cmd = [args.compiler]
            if args.units:
                cmd += ["-n", "-Fu" + args.units]
            cmd += ["-Mdelphiunicode", "-B", "-Cr", "-Co", "-gh", "-gl", "-vewn",
                    "-Fu" + str(scratch), "-FE" + str(scratch), "-FU" + str(scratch),
                    str(scratch / (name + ".dpr"))]
            run(cmd, scratch, 120, logs / f"{name}.build.txt")
            exe = scratch / (name + (".exe" if sys.platform == "win32" else ""))
            if not exe.is_file():
                raise RuntimeError(f"Compiler returned success but no executable exists: {exe}")
            return exe
        for name in TESTS:
            exe = compile_prog(name)
            output = run([str(exe)], scratch, 120, logs / f"{name}.run.txt")
            result = collect_pass(output, name)
            report["programs"][name] = result
            print(f"PASS {name}: " + "; ".join(result["result"]))
        if args.corpus_list:
            exe = compile_prog("CorpusRegression")
            artifacts = scratch / "corpus-bytes"
            artifacts.mkdir()
            output = run([str(exe), str(args.corpus_list.resolve()), str(artifacts)], scratch,
                         240, logs / "CorpusRegression.run.txt")
            result = collect_pass(output, "CorpusRegression")
            if not any(line.startswith("PASS corpus ") for line in result["result"]):
                raise AssertionError("CorpusRegression did not report final success")
            report["programs"]["CorpusRegression"] = result
            checker = tests / "verify_deep_corpus.py"
            oracle_report = logs / "corpus-oracle.json"
            out = run([sys.executable, "-B", str(checker), "--run-log", str(logs / "CorpusRegression.run.txt"),
                       "--outputs", str(artifacts), "--report", str(oracle_report),
                       "--objdump", args.objdump], scratch, 240, logs / "corpus-oracle.run.txt")
            report["programs"]["independent_oracle"] = {"status": "passed", "result": out.strip()}
            print("; ".join(result["result"])); print(out.strip())
        else:
            report["programs"]["CorpusRegression"] = {"status": "skipped; pass --corpus-list"}
        if args.report_dir:
            (logs / "summary.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print("PASS Restore portable regression suite. Windows/Delphi GUI and session integration remains a separate build gate.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, AssertionError, RuntimeError, subprocess.SubprocessError) as err:
        raise SystemExit(f"FAIL Restore regression suite: {err}") from err
