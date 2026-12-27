# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
Stress and contract test of NativeLens.Core.dll with ctypes: parallel calls, memory growth, non-ASCII paths, the exported names, the errors.
Files are only read.   python -I tools\\dll_stress.py [dll]
"""
import ctypes
import os
import shutil
import struct
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))
from nativelens import NativeLens, NativeLensError  # noqa: E402

FILES = [
    r"E:\PE-Corpus\unbedenklicheprogramme\delphitrojan\Trojii.exe",
    r"E:\PE-Corpus\unbedenklicheprogramme\delphitrojan\CayaServer.exe",
]
RULES = os.path.join(ROOT, "_dev", "yara-rules", "forge-core")
failures = []


def check(name, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + name + (" " + str(detail) if detail else ""))
    if not ok:
        failures.append(name)


def rss_mb():
    class PMC(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    pmc = PMC()
    pmc.cb = ctypes.sizeof(pmc)
    k32 = ctypes.WinDLL('kernel32')
    ps = ctypes.WinDLL('psapi')
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    ps.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
    ps.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
    return pmc.WorkingSetSize / 1048576.0


def exports(path):
    b = open(path, "rb").read()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    ns, = struct.unpack_from("<H", b, pe + 6)
    osz, = struct.unpack_from("<H", b, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from("<H", b, opt)
    dd = opt + (112 if magic == 0x20B else 96)
    secs = []
    for i in range(ns):
        _, vs, va, rs, rp = struct.unpack_from("<8sIIII", b, opt + osz + 40 * i)[:5]
        secs.append((va, max(vs, rs), rp))

    def off(r):
        for va, vs, rp in secs:
            if va <= r < va + vs:
                return r - va + rp

    erva, = struct.unpack_from("<I", b, dd)
    o = off(erva)
    n, = struct.unpack_from("<I", b, o + 24)
    names_rva, = struct.unpack_from("<I", b, o + 32)
    out = []
    for i in range(n):
        nr, = struct.unpack_from("<I", b, off(names_rva) + 4 * i)
        p = off(nr)
        out.append(b[p:b.index(b"\0", p)].decode("ascii"))
    return sorted(out)


def _raise_if_error(data):
    if 'error' in data:
        raise NativeLensError(data['error'], data.get('error_code', 0), data.get('error_name', ''))
    return data


def main():
    nl = NativeLens(sys.argv[1] if len(sys.argv) > 1 else None)
    print("DLL", nl.path, nl.version)
    steps = ["kind", "pe-json --no-tree", "embedded"]

    # 1. exported names: exactly the interface, undecorated
    names = [n for n in exports(nl.path) if n not in ("__dbk_fcall_wrapper", "dbkFCallWrapperAddr")]   # two debugger helpers of every Delphi DLL
    want = sorted(["nl_interface_version", "nl_version", "nl_analyze_file", "nl_describe", "nl_reset", "nl_free"])
    check("exports are exactly the interface and undecorated", names == want, names)

    # 2. the same answer every time (serial reference), then in parallel
    ref = {}
    for f in FILES:
        if os.path.isfile(f):
            t1 = time.time()
            ref[f] = nl.analyze(f, steps=steps)
            print('      serial %.2fs %s (%d MB)' % (time.time() - t1, os.path.basename(f), os.path.getsize(f) // 1048576))
    bad = []

    calls = []

    def work(idx):
        # an exception in a thread counts as a failure (it must not vanish)
        try:
            for k in range(4):
                f = list(ref)[(idx + k) % len(ref)]
                r = nl.analyze(f, steps=steps)
                calls.append(1)
                if r.ok != ref[f].ok or {o["name"]: o["text"] for o in r["outputs"]} != {o["name"]: o["text"] for o in ref[f]["outputs"]}:
                    bad.append((idx, f, "different result"))
        except Exception as exc:  # noqa: BLE001
            bad.append((idx, repr(exc)))

    t0 = time.time()
    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("8 threads x 4 calls give the serial results", not bad and len(calls) == 32, "%d calls, %d problems, %.1fs %s" % (len(calls), len(bad), time.time() - t0, bad[:2]))

    # 3. parallel with YARA, reset and describe in the middle
    errors = []

    def mixed(idx):
        try:
            for k in range(4):
                if idx % 4 == 0:
                    nl.reset()
                elif idx % 4 == 1:
                    nl.describe()
                else:
                    nl.analyze(FILES[0], steps=["kind", "yara"], yara_rules=RULES)
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=mixed, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("parallel analyse + yara + reset + describe", not errors, errors[:2])

    # 4. memory: many calls must not grow the process
    nl.analyze(FILES[0], steps=["kind", "pe-json --no-tree"])
    before = rss_mb()
    for _ in range(400):
        nl.analyze(FILES[0], steps=["kind", "pe-json --no-tree"])
    after = rss_mb()
    check("memory after 400 calls (growth under 60 MB)", after - before < 60, "%.1f -> %.1f MB" % (before, after))

    # 5. a path with letters outside ANSI, and a long text
    tmp = tempfile.mkdtemp()
    odd = os.path.join(tmp, "Dateiname äöü ß 日本語 😀.exe")
    shutil.copyfile(FILES[0], odd)
    r = nl.analyze(odd, steps=["kind"])
    check("non-ASCII path", r.ok and r["file"] == odd, r.get("kind"))
    try:
        nl.analyze(os.path.join(tmp, "gibt es nicht äö.exe"))
        check("missing non-ASCII path is an error", False)
    except NativeLensError as exc:
        check("missing non-ASCII path is an error", True, str(exc)[:50])

    # 6. errors are answers with a code (when the DLL has them) and never raise inside the DLL
    for label, call in (("bad options text", lambda: nl.analyze(FILES[0], steps="kind")),
                        ("not json", lambda: _raise_if_error(nl._take(nl._dll.nl_analyze_file(FILES[0].encode(), b"{not json")))),
                        ("empty path", lambda: nl.analyze("")),
                        ("directory", lambda: nl.analyze(tmp)),
                        ):
        try:
            res = call()
            check(label + " -> answer", False, "no error: " + str(res)[:80])
        except NativeLensError as exc:
            check(label + " -> answer with a code", exc.code != 0 or "DLL" in str(exc), "code %s %s: %s" % (exc.code, exc.name, str(exc)[:50]))
        except Exception as exc:  # noqa: BLE001
            check(label + " -> answer", False, repr(exc))
    # a file that is not a PE file
    junk = os.path.join(tmp, "junk.bin")
    with open(junk, "wb") as f:
        f.write(os.urandom(5000))
    empty = os.path.join(tmp, "e.bin")
    open(empty, "wb").close()
    r = nl.analyze(empty)
    check("an empty file is answered (no PE file)", r.ok and r.get("kind") == "", {k: r.get(k) for k in ("ok", "kind", "failed")})
    r = nl.analyze(junk)
    check("a file that is no PE file", "ok" in r, {k: r.get(k) for k in ("ok", "kind", "failed")})
    # NULL pointers
    d = nl._dll
    d.nl_free(None)
    p = d.nl_analyze_file(None, None)
    check("NULL path and NULL options do not crash", True)
    if p:
        d.nl_free(p)
    print('test files are in', tmp, '(not deleted by the test)')
    print("\nFAILURES:" if failures else "\nall ok", failures if failures else "")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
