#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Compile/run the real portable modernization core with FPC; not a Delphi/VCL build.

Only RTL unit namespace imports are adapted in a temporary build directory.
Neither production algorithms nor expectations are substituted. PE fixtures
are synthesized as byte arrays in the checks and are never executed.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="fpc", help="FPC driver or ppcx64 path")
    parser.add_argument("--units", help="RTL unit path/glob; disables compiler config with -n")
    parser.add_argument("--log-dir", type=Path, help="Optional location for build and run logs")
    parser.add_argument("--corpus-list", type=Path, help="Optional list of PE paths for static corpus processing")
    parser.add_argument("--corpus-output", type=Path, help="Fresh output directory for corpus byte artifacts")
    args = parser.parse_args()
    if args.corpus_list and not args.corpus_output:
        parser.error("--corpus-output is required with --corpus-list")
    root = Path(__file__).resolve().parents[2]
    program = "ModernizeCorpus" if args.corpus_list else "ModernizeChecks"
    sources = [root / ("src/NativeLens.Restore." + name + ".pas") for name in
               ("Workbench", "ResourceTree", "VersionInfo", "Icons", "Modernize.Core")]
    sources += [root / "src/pe/NativeLens.PeLayout.pas", Path(__file__).with_name(program + ".dpr")]
    with tempfile.TemporaryDirectory(prefix="nativelens-modernize-") as temp:
        build = Path(temp)
        for source in sources:
            text = source.read_text(encoding="utf-8-sig")
            for name in ("SysUtils", "Math", "Classes", "Generics.Collections"):
                text = text.replace("System." + name, name)
            (build / source.name).write_text(text, encoding="utf-8")
        command = [args.compiler]
        if args.units:
            command.extend(["-n", "-Fu" + args.units])
        command.extend(["-Mdelphiunicode", "-B", "-Cr", "-Co", "-gl", "-vewn",
                        "-Fu" + str(build), "-FE" + str(build), "-FU" + str(build),
                        str(build / (program + ".dpr"))])
        compiled = subprocess.run(command, cwd=build, capture_output=True,
                                  text=True, errors="replace", timeout=120)
        build_log = compiled.stdout + compiled.stderr
        if args.log_dir:
            args.log_dir.mkdir(parents=True, exist_ok=True)
            (args.log_dir / "modernize-build.log").write_text(build_log, encoding="utf-8")
        if compiled.returncode:
            print(build_log)
            return compiled.returncode
        exe = build / (program + (".exe" if os.name == "nt" else ""))
        run_command = [str(exe)]
        if args.corpus_list:
            run_command += [str(args.corpus_list.resolve()), str(args.corpus_output.resolve())]
        tested = subprocess.run(run_command, cwd=build, capture_output=True,
                                text=True, errors="replace", timeout=120)
        run_log = tested.stdout + tested.stderr
        print(run_log, end="")
        if args.log_dir:
            (args.log_dir / "modernize-run.log").write_text(run_log, encoding="utf-8")
        print("Scope: portable modernization/resource/Workbench code only; no MSXML merge, RestoreSession, CoreTool, VCL or PE execution.")
        return tested.returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Modernization checks could not complete: {error}") from error
