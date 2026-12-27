# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Checks the steps aplib, lznt1, xpress and xpresshuff of NativeLens.TransformPack.
LZNT1 and Xpress data comes from RtlCompressBuffer of ntdll (Windows only); aPLib data from the encoder below, which follows the documented stream format
(there is no aPLib compressor to ask). Build TransformTool.pas, run: python transform_pack_check.py <TransformTool.exe> [work folder]"""
import os, random, subprocess, sys

TOOL = sys.argv[1]
WORK = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(TOOL))
random.seed(11)
fails = 0
n = 0


def tf(data, chain):
    fn = os.path.join(WORK, 'pack_input.bin')
    open(fn, 'wb').write(data)
    r = subprocess.run([TOOL, '@' + fn, chain], capture_output=True, text=True)
    return r.stdout.strip().split('\n')[0]


def check(name, got, exp):
    global fails, n
    n += 1
    if got != exp:
        fails += 1
        print('FAIL', name, '\n got', got[:80], '\n exp', exp[:80])


class ApEncoder:
    def __init__(self):
        self.out = bytearray()
        self.tag_pos = -1
        self.tag = 0
        self.bits = 0
        self.lwm = False
        self.r0 = 0

    def bit(self, b):
        if self.bits == 0:
            self.tag_pos = len(self.out)
            self.out.append(0)
            self.tag = 0
        self.tag |= b << (7 - self.bits)
        self.bits += 1
        self.out[self.tag_pos] = self.tag
        if self.bits == 8:
            self.bits = 0

    def gamma(self, v):
        top = v.bit_length() - 1
        for i in range(top - 1, -1, -1):
            self.bit((v >> i) & 1)
            self.bit(1 if i > 0 else 0)

    def literal(self, b):
        self.bit(0)
        self.out.append(b)
        self.lwm = False

    def four(self, off):
        self.bit(1); self.bit(1); self.bit(1)
        for i in range(3, -1, -1):
            self.bit((off >> i) & 1)
        self.lwm = False

    def short(self, off, ln):
        self.bit(1); self.bit(1); self.bit(0)
        self.out.append((off << 1) | (ln - 2))
        self.lwm = True
        self.r0 = off

    def normal(self, off, ln):
        self.bit(1); self.bit(0)
        hi = (off >> 8) + (2 if self.lwm else 3)
        self.gamma(hi)
        self.out.append(off & 255)
        adj = ln - (1 if off >= 32000 else 0) - (1 if off >= 1280 else 0) - (2 if off < 128 else 0)
        self.gamma(adj)
        self.lwm = True
        self.r0 = off

    def repeat(self, ln):
        self.bit(1); self.bit(0)
        self.gamma(2)
        self.gamma(ln)
        self.lwm = True

    def end(self):
        self.bit(1); self.bit(1); self.bit(0)
        self.out.append(0)


def aplib_pack(data):
    e = ApEncoder()
    e.out.append(data[0])
    pos = 1
    while pos < len(data):
        best_len, best_off = 0, 0
        for off in range(1, min(pos, 6000) + 1):
            ln = 0
            while pos + ln < len(data) and data[pos + ln] == data[pos + ln - off] and ln < 300:
                ln += 1
            if ln > best_len:
                best_len, best_off = ln, off
        done = False
        if best_len >= 2:
            if (not e.lwm) and best_off == e.r0 and best_len >= 2:
                e.repeat(best_len); done = True
            elif best_off < 128 and best_len <= 3:
                e.short(best_off, best_len); done = True
            else:
                adj = best_len - (1 if best_off >= 32000 else 0) - (1 if best_off >= 1280 else 0) - (2 if best_off < 128 else 0)
                if adj >= 2:
                    e.normal(best_off, best_len); done = True
            if done:
                pos += best_len
                continue
        if data[pos] == 0 and random.random() < 0.7:
            e.four(0)
        elif pos >= 1 and any(pos - o >= 0 and data[pos] == data[pos - o] for o in range(1, min(15, pos) + 1)):
            o = next(o for o in range(1, min(15, pos) + 1) if data[pos] == data[pos - o])
            e.four(o)
        else:
            e.literal(data[pos])
        pos += 1
    e.end()
    return bytes(e.out)


def rb(k):
    return bytes(random.randrange(256) for _ in range(k))


samples = {
    'text': b'The quick brown fox jumps over the lazy dog. ' * 40,
    'mixed': bytes(random.choice([0, 1, 2, 65, 66, 67, 200]) for _ in range(3000)),
    'rand': rb(700),
    'runs': b''.join(bytes([random.randrange(4)]) * random.randrange(1, 40) for _ in range(300)),
    'far': rb(2000) + b'x' * 10 + rb(2000) + b'x' * 10,
    'zeros': bytes(1500),
}
for name, d in samples.items():
    check('aplib ' + name, tf(aplib_pack(d), 'aplib'), d.hex())
check('aplib one byte', tf(aplib_pack(b'a'), 'aplib'), '61')
check('aplib cut off', tf(aplib_pack(samples['text'])[:30], 'aplib')[:8], samples['text'][:4].hex())
check('aplib bad offset', tf(bytes([0x41, 0x80, 0x03, 0x01]), 'aplib')[:5], 'ERROR')

if os.name == 'nt':
    import ctypes
    from ctypes import wintypes
    nt = ctypes.WinDLL('ntdll')

    def rtl_compress(fmt, data):
        ws = wintypes.ULONG()
        fr = wintypes.ULONG()
        if nt.RtlGetCompressionWorkSpaceSize(wintypes.USHORT(fmt), ctypes.byref(ws), ctypes.byref(fr)):
            return None
        wsb = ctypes.create_string_buffer(ws.value)
        dst = ctypes.create_string_buffer(len(data) * 2 + 4096)
        fin = wintypes.ULONG()
        if nt.RtlCompressBuffer(wintypes.USHORT(fmt), data, len(data), dst, len(dst), wintypes.ULONG(4096), ctypes.byref(fin), wsb):
            return None
        return dst.raw[:fin.value]

    big = bytes(random.choice(b'abcdefghijklmnop ') for _ in range(150000)) + bytes(70000) + b'xyz' * 30000
    wsamples = dict(samples)
    wsamples['big'] = big
    wsamples['long'] = b'abcdefgh' * 9000
    for name, fmt in (('lznt1', 2), ('xpress', 3), ('xpresshuff', 4)):
        for sn, d in wsamples.items():
            c = rtl_compress(fmt, d)
            if c is None:
                continue
            check(f'{name} {sn}', tf(c, f'{name} size={len(d)}'), d.hex())
            if name != 'xpresshuff':
                check(f'{name} {sn} without size', tf(c, name), d.hex())
    c = rtl_compress(4, samples['text'])
    got = tf(c, 'xpresshuff')
    check('xpresshuff without size starts right', got[:len(samples['text'].hex())], samples['text'].hex())
check('lznt1 bad copy', tf(bytes([0x04, 0xB0, 0x01, 0x00, 0x20]), 'lznt1')[:5], 'ERROR')
print(n, 'checks', fails, 'failed')
