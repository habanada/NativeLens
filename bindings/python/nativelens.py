# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
nativelens.py - Python access to NativeLens.Core.dll (the analysis of NativeLens), with ctypes only.

    from nativelens import NativeLens
    nl = NativeLens()                                   # finds nativelens.dll (see below)
    result = nl.analyze(r"C:\\samples\\a.exe", steps=["kind", "pe-json --functions", "delphi"])
    print(result["kind"], result["tags"])
    print(result.output("a.exe.delphi.txt"))            # the text of a step
    print(nl.describe()["steps"])                       # the steps and their options

Files are only read; nothing is run. The DLL is searched in this order: the argument, the folder of this file,
..\\..\\bin\\Win64\\Release (a checkout of the project). Use a 64 bit Python with the 64 bit DLL and a 32 bit Python with the 32 bit DLL.
"""
import ctypes
import json
import os
import struct

INTERFACE_VERSION = 1


class NativeLensError(Exception):
    """The call failed as a whole (no file, bad options, DLL missing). A step that fails is in result.failed.
    code / name: 1 bad_options, 2 file_not_found, 3 file_too_large, 4 bad_steps, 9 internal (0 / "" when the DLL could not be used)."""

    def __init__(self, message, code=0, name=""):
        super().__init__(message)
        self.code = code
        self.name = name


class AnalysisResult(dict):
    """The JSON object of nl_analyze_file as a dict, with a few helpers."""

    @property
    def ok(self):
        return bool(self.get("ok"))

    @property
    def failed(self):
        return self.get("failed", [])

    def output(self, name):
        """The text of the output with this name (for example "a.exe.json"); KeyError when there is none or the texts were left out."""
        for item in self.get("outputs", []):
            if item["name"] == name:
                if "text" not in item:
                    raise KeyError(name + ": the result has no texts (include_outputs was false)")
                return item["text"]
        raise KeyError(name)

    def output_names(self):
        return [item["name"] for item in self.get("outputs", [])]


def _candidates(explicit):
    if explicit:
        yield explicit
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("NativeLens.Core.dll", "nativelens.dll"):
        yield os.path.join(here, name)
    arch = "Win64" if struct.calcsize("P") == 8 else "Win32"
    for name in ("NativeLens.Core.dll", "nativelens.dll"):
        yield os.path.normpath(os.path.join(here, "..", "..", "bin", arch, "Release", name))


class NativeLens:
    def __init__(self, dll_path=None):
        last = None
        self._dll = None
        for candidate in _candidates(dll_path):
            if not os.path.isfile(candidate):
                continue
            try:
                # the DLL finds its helper files (libyara.dll, capstone ...) next to itself
                if hasattr(os, "add_dll_directory"):
                    os.add_dll_directory(os.path.dirname(os.path.abspath(candidate)))
                self._dll = ctypes.CDLL(candidate)
                self.path = os.path.abspath(candidate)
                break
            except OSError as exc:
                last = exc
        if self._dll is None:
            raise NativeLensError("NativeLens.Core.dll not found or not loadable" + (": %s" % last if last else ""))
        d = self._dll
        d.nl_interface_version.restype = ctypes.c_int
        d.nl_version.restype = ctypes.c_char_p
        d.nl_analyze_file.restype = ctypes.c_void_p
        d.nl_analyze_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        d.nl_describe.restype = ctypes.c_void_p
        d.nl_reset.restype = None
        d.nl_free.restype = None
        d.nl_free.argtypes = [ctypes.c_void_p]
        if d.nl_interface_version() != INTERFACE_VERSION:
            raise NativeLensError("the DLL has interface version %d, this module expects %d" % (d.nl_interface_version(), INTERFACE_VERSION))

    @property
    def version(self):
        return self._dll.nl_version().decode("ascii")

    def _take(self, pointer):
        if not pointer:
            raise NativeLensError("the library returned no result (out of memory)")
        try:
            return json.loads(ctypes.string_at(pointer).decode("utf-8"))
        finally:
            self._dll.nl_free(pointer)

    def analyze(self, path, **options):
        """Analyses a file. Options: steps (list), flow (text), yara_rules (folder), include_outputs, include_log, output_dir, reset_yara, max_file_mb."""
        opts = json.dumps(options).encode("utf-8") if options else None
        data = self._take(self._dll.nl_analyze_file(os.fspath(path).encode("utf-8"), opts))
        if data.get("interface_version") != INTERFACE_VERSION:
            raise NativeLensError("unexpected answer of the library")
        if "error" in data:
            raise NativeLensError(data["error"], data.get("error_code", 0), data.get("error_name", ""))
        return AnalysisResult(data)

    def describe(self):
        return self._take(self._dll.nl_describe())

    def reset(self):
        self._dll.nl_reset()


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("usage: python nativelens.py <file> [step ...]")
        raise SystemExit(2)
    lib = NativeLens()
    res = lib.analyze(sys.argv[1], steps=sys.argv[2:]) if len(sys.argv) > 2 else lib.analyze(sys.argv[1])
    print("kind:", res.get("kind"), "| tags:", ", ".join(res.get("tags", [])))
    for name in res.output_names():
        print("output:", name)
    for line in res.failed:
        print("FAILED:", line)
