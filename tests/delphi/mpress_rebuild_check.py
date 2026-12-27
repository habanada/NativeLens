# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""
MPRESS rebuild check: own harmless fixtures are packed by MPRESS (copies in a private folder, on the explicit instruction of the user), the packed file is
unpacked WITHOUT running anything (tests/MpressRebuild.pas) and the PE file that comes out is compared with the original: entry, imports (DLL, function, IAT address),
TLS directory, the bytes of every original section, the resource tree. Nothing is started.

  python tests/mpress_rebuild_check.py
"""
import os
import shutil
import struct
import subprocess

TEMP = os.environ.get('TEMP', '.')
TOOL = os.path.join(TEMP, 'view_build', 'MpressRebuild.exe')
DEV = r'E:\Projects\NativeLens\_dev'
FIX = os.path.join(DEV, 'fixtures')
MPRESS = os.path.join(DEV, 'packtest', 'tools', 'mpress', 'mpress.exe')
WORK = os.path.join(DEV, 'packtest', 'work', 'mpress_rebuild')
SOURCES = {
    'd6_win32_A': os.path.join(FIX, 'builds', 'd6_win32', 'A', 'FixtureA.exe'),
    'd12_win32_A': os.path.join(FIX, 'builds', 'd12_win32', 'A', 'FixtureA.exe'),
    'd12_win64_A': os.path.join(FIX, 'builds', 'd12_win64', 'A', 'FixtureA.exe'),
    'ruleprobe_d6': os.path.join(FIX, 'ruleprobe', 'build', 'RuleProbe.exe'),
}
MODES = [('default', []), ('-s', ['-s']), ('-r', ['-r']), ('-x', ['-x']), ('-m', ['-m'])]


class PE:
    def __init__(self, data):
        self.d = data
        self.pe = struct.unpack_from('<I', data, 0x3c)[0]
        self.n = struct.unpack_from('<H', data, self.pe + 6)[0]
        self.opt = self.pe + 24
        self.magic = struct.unpack_from('<H', data, self.opt)[0]
        self.x64 = self.magic == 0x20b
        self.dirs = self.opt + (112 if self.x64 else 96)
        tab = self.opt + struct.unpack_from('<H', data, self.pe + 20)[0]
        self.secs = []
        for i in range(self.n):
            nm, vs, va, rs, ro = struct.unpack_from('<8sIIII', data, tab + i * 40)
            self.secs.append((nm.rstrip(b'\0').decode('latin1'), va, vs, ro, rs))
        self.entry = struct.unpack_from('<I', data, self.opt + 16)[0]
        self.size = struct.unpack_from('<I', data, self.opt + 56)[0]

    def image(self):
        img = bytearray(self.size + 0x1000)
        for nm, va, vs, ro, rs in self.secs:
            n = min(vs, rs) if rs else 0
            img[va:va + n] = self.d[ro:ro + n]
        return img

    def off(self, rva):
        for nm, va, vs, ro, rs in self.secs:
            if va <= rva < va + max(rs, 0) and rs:
                return rva - va + ro
        return None

    def dir(self, i):
        return struct.unpack_from('<II', self.d, self.dirs + i * 8)

    def imports(self):
        rva, size = self.dir(1)
        res = []
        if not rva:
            return res
        p = self.off(rva)
        elem = 8 if self.x64 else 4
        while True:
            oft, td, fc, name, ft = struct.unpack_from('<IIIII', self.d, p)
            if not name:
                break
            dll = self.d[self.off(name):].split(b'\0')[0].decode('latin1')
            q = self.off(oft or ft)
            names = []
            k = 0
            while True:
                v = int.from_bytes(self.d[q + k * elem:q + k * elem + elem], 'little')
                if not v:
                    break
                if v >> (elem * 8 - 1):
                    names.append('#%d' % (v & 0xffff))
                else:
                    names.append(self.d[self.off(v) + 2:].split(b'\0')[0].decode('latin1'))
                k += 1
            res.append((dll.lower(), ft, tuple(names)))
            p += 20
        return res

    def exports(self):
        rva, size = self.dir(0)
        if not rva:
            return None
        p = self.off(rva)
        nfun, nname, af, an, ao = struct.unpack_from('<IIIII', self.d, p + 20)
        res = []
        for i in range(nname):
            nr = struct.unpack_from('<I', self.d, self.off(an) + i * 4)[0]
            ordn = struct.unpack_from('<H', self.d, self.off(ao) + i * 2)[0]
            fn = struct.unpack_from('<I', self.d, self.off(af) + ordn * 4)[0]
            res.append((self.d[self.off(nr):].split(bytes([0]))[0].decode('latin1'), fn))
        return sorted(res)

    def tls(self):
        rva, size = self.dir(9)
        return (rva, size)


def resource_tree(pe):
    rva, size = pe.dir(2)
    if not rva:
        return None
    base = pe.off(rva)
    out = []

    def walk(at, path):
        nn, ni = struct.unpack_from('<HH', pe.d, base + at + 12)
        for i in range(nn + ni):
            nm, dt = struct.unpack_from('<II', pe.d, base + at + 16 + i * 8)
            if nm & 0x80000000:
                ln = struct.unpack_from('<H', pe.d, base + (nm & 0x7fffffff))[0]
                label = pe.d[base + (nm & 0x7fffffff) + 2:base + (nm & 0x7fffffff) + 2 + ln * 2].decode('utf-16le')
            else:
                label = nm
            key = path + (label,)
            if dt & 0x80000000:
                walk(dt & 0x7fffffff, key)
            else:
                r, sz = struct.unpack_from('<II', pe.d, base + dt)
                o = pe.off(r)
                out.append((key, sz, bytes(pe.d[o:o + sz]) if o is not None else None))
    walk(0, ())
    return sorted(out, key=lambda t: str(t[0]))


def compare(orig, rebuilt):
    notes = []
    po, pr = PE(orig), PE(rebuilt)
    notes.append('entry %s' % ('ok' if po.entry == pr.entry else 'DIFFERENT 0x%x / 0x%x' % (po.entry, pr.entry)))
    io, ir = po.imports(), pr.imports()
    notes.append('imports %s (%d DLL blocks)' % ('equal incl. IAT addresses' if io == ir else 'DIFFERENT', len(io)))
    to, tr = po.tls(), pr.tls()
    notes.append('TLS dir %s' % ('ok' if to == tr else 'orig %s rebuilt %s' % (to, tr)))
    eo, er = po.exports(), pr.exports()
    notes.append('exports %s' % ('equal (%d names)' % len(eo) if eo and eo == er else ('none' if eo is None and er is None else 'DIFFERENT')))
    ro, rr = resource_tree(po), resource_tree(pr)
    notes.append('resources %s' % ('equal (%d items)' % len(ro) if ro == rr else 'DIFFERENT'))
    img_o, img_r = po.image(), pr.image()
    skip = []
    for dll, ft, names in io:
        skip.append((ft, ft + (len(names) + 1) * (8 if po.x64 else 4)))
    rv, rsz = po.dir(2)
    bad = []
    for nm, va, vs, ro_, rs in po.secs:
        if nm.lower() in ('.idata', '.reloc', '.rsrc', '.edata'):
            continue
        n = vs
        diff = 0
        for i in range(va, va + n):
            if any(a <= i < b for a, b in skip):
                continue
            if i < len(img_r) and img_o[i] != img_r[i]:
                diff += 1
        if diff:
            bad.append('%s:%d' % (nm, diff))
    notes.append('section bytes %s' % ('all equal' if not bad else 'differences ' + ' '.join(bad)))
    ok = io == ir and po.entry == pr.entry and ro == rr and eo == er and to == tr and not bad
    return ok, notes


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    report = ['# MPRESS rebuild check', '',
              'MPRESS 2.19 on copies of own harmless fixtures; the packed file is unpacked without running anything and a PE file is built from the unpacked image; compared with the original.', '',
              '| program | mode | result |', '|---|---|---|']
    total = good = 0
    for name, src in SOURCES.items():
        if not os.path.exists(src):
            continue
        orig = open(src, 'rb').read()
        for label, opts in MODES:
            work = os.path.join(WORK, name + '.' + label)
            os.makedirs(work)
            exe = os.path.join(work, 'in.exe')
            shutil.copyfile(src, exe)
            r = subprocess.run([MPRESS, '-q'] + opts + [exe], capture_output=True, timeout=300, cwd=work)
            if r.returncode != 0 or os.path.getsize(exe) == os.path.getsize(src):
                report.append('| %s | %s | not packed |' % (name, label))
                continue
            total += 1
            out = os.path.join(work, 'out.bin')
            t = subprocess.run([TOOL, exe, out], capture_output=True, timeout=600)
            text = t.stdout.decode('utf-8', 'replace').strip().replace('\r', '').replace('\n', ' / ')
            if t.returncode != 0 or not os.path.exists(out):
                report.append('| %s | %s | not rebuilt: %s |' % (name, label, text.split('\t')[-1][:110]))
                continue
            ok, notes = compare(orig, open(out, 'rb').read())
            good += ok
            report.append('| %s | %s | %s: %s |' % (name, label, 'EQUAL' if ok else 'differences', '; '.join(notes)))
            shutil.rmtree(work, ignore_errors=True)
    report += ['', 'Rebuilt equal to the original (entry, imports, resources, section bytes): %d of %d packed files.' % (good, total)]
    text = '\n'.join(report) + '\n'
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'MPRESS_REBUILD.md'), 'w', encoding='utf-8').write(text)
    print(text)


main()
