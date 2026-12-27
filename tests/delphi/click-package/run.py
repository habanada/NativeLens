# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Run in a RAD Studio command prompt: python run.py dcc32  (or dcc64).
Requires GNU objdump on PATH. Only the reader test executable is run.
"""
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def output(*args):
    return subprocess.check_output(args, text=True, errors="replace")


def layout(path):
    with path.open("rb") as f:
        f.seek(0x3C)
        f.seek(int.from_bytes(f.read(4), "little"))
        header = f.read(24)
        if header[:4] != b"PE\0\0":
            raise ValueError(f"Invalid fixture PE: {path}")
        opt = f.read(struct.unpack_from("<H", header, 20)[0])
        magic = struct.unpack_from("<H", opt)[0]
        if magic not in (0x10B, 0x20B):
            raise ValueError("Unknown fixture architecture")
        base = (struct.unpack_from("<I", opt, 28) if magic == 0x10B else
                struct.unpack_from("<Q", opt, 24))[0]
        section = f.read(40)
        if section[:8].rstrip(b"\0") not in (b".text", b"CODE"):
            raise ValueError("Unexpected MAP segment 0001")
        size, rva = struct.unpack_from("<II", section, 8)
        return base, rva, size


def mapped_symbol(path, suffix):
    base, text, size = layout(path)
    rows = re.findall(r"^\s*0001:([0-9a-fA-F]+)\s+(\S+)\s*$",
                      path.with_suffix(".map").read_text(errors="replace"), re.M)
    entries = [(text + int(off, 16), name.lower()) for off, name in rows]
    matches = {addr for addr, name in entries if name.endswith(suffix.lower())}
    if len(matches) != 1:
        raise ValueError(f"Expected one MAP address for {suffix}: {matches}")
    start = matches.pop()
    end = min([addr for addr, _ in entries if addr > start] + [text + size])
    return base, start, end


def find_call(host, base, start, end):
    dump = output("objdump", "-d", f"--start-address={base + start}",
                  f"--stop-address={base + end}", str(host))
    found = []
    for line in dump.splitlines():
        if re.search(r"\sret[qwl]?\s*$", line):
            break
        match = re.match(r"\s*([\da-f]+):\s+((?:[\da-f]{2}\s+)+)\s*call\w*\s+(.*)", line, re.I)
        if not match:
            continue
        addr, raw, operand = match.groups()
        data = bytes.fromhex(raw)
        if data[:1] == b"\xe8" and len(data) == 5:
            target = int(operand.split()[0], 16)
            kind = "direct"
        elif data[:2] == b"\xff\x15" and len(data) == 6:
            addresses = re.findall(r"0x([0-9a-f]+)", operand, re.I)
            target = int(addresses[-1], 16)
            kind = "indirect"
        else:
            raise ValueError(f"Unsupported fixture call: {line}")
        found.append((int(addr, 16) - base, target - base, kind))
    if len(found) != 1:
        raise ValueError(f"Expected one call before handler return: {found}")
    return found[0]


def main(compiler):
    src = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="nativelens-click-") as directory:
        work = Path(directory)
        for file in src.iterdir():
            if file.suffix.lower() in {".pas", ".dpr", ".dpk", ".dfm"}:
                shutil.copyfile(file, work / file.name)
        for folder in ("delphi", "emulation", "unpack"):
            for file in (src.parents[2] / "src" / folder).glob("*.pas"):
                shutil.copyfile(file, work / file.name)
        for name in ("NativeLens.Pseudo.DelphiContext.pas", "NativeLens.Pseudo.GoCut.pas", "NativeLens.Pseudo.RustCut.pas", "NativeLens.Pseudo.RustNames.pas"):
            shutil.copyfile(src.parents[2] / "src" / name, work / name)
        for args in [("ClickPackage.dpk",), ("-LUrtl;vcl;ClickPackage", "ClickHost.dpr"),
                     ("VerifyClick.pas",)]:
            subprocess.run([compiler, "-B", "-GD", "-LE.", "-LN.", *args], cwd=work, check=True)
        host = work / "ClickHost.exe"
        pkg = work / "ClickPackage.bpl"
        base, start, end = mapped_symbol(host, "TProbeForm.ProbeButtonClick")
        _, target, _ = mapped_symbol(pkg, "FixtureValue.ReadFixtureValue")
        site, operand, kind = find_call(host, base, start, end)
        print(f"handler={start:#x} call={site:#x} operand={operand:#x} export={target:#x}", flush=True)
        digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
        host_digest = hashlib.sha256(host.read_bytes()).hexdigest()
        report = output(str(work / "VerifyClick.exe"), str(host), str(pkg), digest,
                        str(start), str(site), str(end), str(operand), kind, str(target), host_digest)
        event = json.loads(report.splitlines()[0])
        reference, = event["references"]
        if (event["path"] != ["ProbeFrame", "ProbeButton"] or
            event["host"] != host_digest or event["binding"]["codeRva"] != start or
            reference["package"] != digest or reference["instructionRva"] != site or
            reference["exportRva"] != target):
            raise ValueError("JSON evidence differs from the fixture oracle")
        print(report, end="")



if __name__ == "__main__":
    main(sys.argv[1])
