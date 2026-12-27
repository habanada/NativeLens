#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent Python/objdump oracle for the real-PE CorpusRegression binary outputs.

The Pascal core performs mutations; this module reads the resulting bytes using
Python stdlib struct and separately validates invariants. Does not execute targets.
Never run this module with python -O (assertions are part of the oracle).
"""
from __future__ import annotations

import argparse
import array
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

# Shared independent resource reader, distinct from production Pascal writer.
from verify_modernize_corpus import PE


def pe_checksum(buf: bytes, check_at: int) -> int:
    data = bytearray(buf)
    data[check_at:check_at + 4] = b"\x00" * 4
    data.extend(b"\x00" * (-len(data) % 4))
    words = array.array("I", data)
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total >> 32:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total & 0xFFFF) + len(buf)


def verify_original_headers(orig: PE, new: PE) -> None:
    assert orig.pe == new.pe and orig.opt == new.opt, "PE/optional header moved"
    assert orig.b[:orig.pe + 6] == new.b[:new.pe + 6], "DOS signature or machine changed"
    assert orig.u32(orig.opt + 16) == new.u32(new.opt + 16), "Entry point changed"
    assert orig.u16(orig.pe + 4) == new.u16(new.pe + 4), "Machine changed"
    assert orig.magic == new.magic, "PE32 / PE32+ changed"
    assert orig.u16(orig.opt + 68) == new.u16(new.opt + 68), "Subsystem changed"


def cert_image(p: PE) -> bytes:
    off, size = struct.unpack_from("<II", p.b, p.dirs + 4 * 8)
    if not off or not size:
        return b""
    assert off + size <= len(p.b), "Certificate outside file"
    return p.b[off:off + size]


def normalized_exec_bytes(old: PE, new: PE, sec_old: dict, sec_new: dict) -> tuple[bytes, bytes]:
    start = sec_old["raw"]
    out = bytearray(new.b[sec_new["raw"]:sec_new["raw"] + sec_old["size"]])
    before = old.b[start:start + sec_old["size"]]
    debug_rva, debug_size = struct.unpack_from("<II", old.b, old.dirs + 6 * 8)
    if debug_rva and debug_size:
        assert debug_size % 28 == 0, "Malformed debug records"
        assert struct.unpack_from("<II", new.b, new.dirs + 6 * 8) == (debug_rva, debug_size)
        for entry in range(debug_size // 28):
            at_old = old.off(debug_rva + entry * 28, 28)
            at_new = new.off(debug_rva + entry * 28, 28)
            old_size = old.u32(at_old + 16)
            new_size = new.u32(at_new + 16)
            old_rva, new_rva = old.u32(at_old + 20), new.u32(at_new + 20)
            old_ptr, new_ptr = old.u32(at_old + 24), new.u32(at_new + 24)
            assert (old_size, old_rva) == (new_size, new_rva)
            if old_ptr != new_ptr:
                assert old_ptr + old_size <= len(old.b)
                assert new_ptr + old_size <= len(new.b)
                assert old.b[old_ptr:old_ptr + old_size] == new.b[new_ptr:new_ptr + old_size], "Debug payload changed"
                assert old_ptr != 0 and new_ptr != 0, "Debug pointer became null"
            if sec_old["rva"] <= debug_rva + entry * 28 + 24 < sec_old["rva"] + sec_old["size"]:
                loc = debug_rva + entry * 28 + 24 - sec_old["rva"]
                assert 0 <= loc <= len(out) - 4
                out[loc:loc + 4] = before[loc:loc + 4]
    return before, bytes(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-log", required=True, type=Path)
    parser.add_argument("--outputs", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Assertions must be enabled: do not run with -O")
    if args.report.exists():
        parser.error("Report path exists; refusing to overwrite evidence")
    cases = {}
    for line in args.run_log.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[0].startswith("case-") or parts[1] not in {"checksum", "headers", "resource"}:
            continue
        key, action, filepath = parts
        cases.setdefault(key, {})[action] = filepath
    checked = Counter()
    details = []
    checked_objdump = 0
    for case, paths in sorted(cases.items()):
        # Original path comes from the test runner, never from untrusted PE data.
        original = Path(next(iter(paths.values())))
        a = PE(original.read_bytes())
        one = {"case": case, "original_sha256": hashlib.sha256(a.b).hexdigest(), "checks": []}
        for action in ("checksum", "headers", "resource"):
            if action not in paths:
                continue
            buf = (args.outputs / f"{case}.{action}.bin").read_bytes()
            b = PE(buf)
            verify_original_headers(a, b)
            assert b.u32(b.opt + 64) == pe_checksum(buf, b.opt + 64), f"{case}: invalid checksum {action}"
            assert cert_image(a) == cert_image(b), f"{case}: certificate bytes changed {action}"
            if action == "checksum":
                x = bytearray(buf)
                x[b.opt + 64:b.opt + 68] = a.b[a.opt + 64:a.opt + 68]
                assert bytes(x) == a.b, f"{case}: checksum operation changed unrelated bytes"
                checked["checksum_byte_isolation"] += 1
            elif action == "headers":
                x = bytearray(buf)
                for off, size in ((b.opt + 64, 4), (b.opt + 70, 2), (b.pe + 22, 2)):
                    x[off:off + size] = a.b[off:off + size]
                assert bytes(x) == a.b, f"{case}: header operation changed unrelated bytes"
                assert (b.u16(b.opt + 70) & 0x100) != 0, f"{case}: NX flag missing"
                assert (b.u16(b.pe + 22) & 0x20) != 0, f"{case}: large-address flag missing"
                checked["header_byte_isolation"] += 1
            elif action == "resource":
                old, new = a.resources(), b.resources()
                insert_key = ("#10", "name:NL_TEST", "#1033")
                assert len(new) == len(old) + 1 and insert_key in new, f"{case}: inserted resource missing"
                assert new[insert_key][0] == 65001
                assert new[insert_key][2] == b"NativeLens resource regression. Static fixture only."
                assert old.keys() <= new.keys(), f"{case}: resource identities lost"
                for key, payload in old.items():
                    assert new[key] == payload, f"{case}: resource changed: {key}"
                    checked["preserved_resource_leaves"] += 1
                assert len(b.sections) >= len(a.sections), f"{case}: section count shrank"
                for old_sec, sec in zip(a.sections, b.sections):
                    assert old_sec["rva"] == sec["rva"], f"{case}: RVA moved in {old_sec['name']}"
                    assert old_sec["flags"] == sec["flags"], f"{case}: section flags changed"
                    if old_sec["flags"] & 0x20000000:
                        old_contents, new_contents = normalized_exec_bytes(a, b, old_sec, sec)
                        assert old_contents == new_contents, f"{case}: executable section altered outside verified debug pointers"
                checked["resource_independent_roundtrip"] += 1
                if args.objdump != "none" and checked_objdump < 12:
                    proc = subprocess.run([args.objdump, "-p", str(args.outputs / f"{case}.{action}.bin")],
                                          capture_output=True, text=True, timeout=20)
                    assert proc.returncode == 0, f"{case}: objdump rejected PE: {proc.stderr[:300]}"
                    checked_objdump += 1
            one["checks"].append(action)
            checked["total_outputs"] += 1
        details.append(one)
    assert checked["checksum_byte_isolation"] >= 35
    assert checked["header_byte_isolation"] >= 35
    assert checked["resource_independent_roundtrip"] >= 35
    assert checked["preserved_resource_leaves"] >= 100
    result = {"kind": "static PE file verification", "summary": dict(checked),
              "objdump_validated": checked_objdump,
              "scope": "Independent stdlib byte and resource reader; no native execution or Windows GUI build",
              "cases": details}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("PASS independent PE oracle", json.dumps({"summary": dict(checked), "objdump": checked_objdump}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, AssertionError, KeyError, struct.error, subprocess.SubprocessError) as err:
        raise SystemExit(f"FAIL independent PE oracle: {err}") from err
