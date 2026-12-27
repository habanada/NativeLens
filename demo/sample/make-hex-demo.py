# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Makes demo-config.bin for the hex editor demo: a file with a header, a block with a repeating-key mask, a Base64 text, a block in the layout
length byte + key + RC4 data (the layout of some remote access tools) and noise. All texts are made up; the host uses the reserved top level domain .invalid.
Usage: python -I make-hex-demo.py <output file>"""
import base64, random, sys


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def main():
    rnd = random.Random(2026)
    noise = lambda n: bytes(rnd.randrange(256) for _ in range(n))
    header = b'DEMOCFG1' + (2).to_bytes(2, 'little') + b'\x00' * 6 + b'demo configuration container\x00' + b'\x00' * 27
    masked = bytes(b ^ 0x37 for b in b'http://update.demo.invalid/stage2.bin?id=7' + b'\x00')
    b64 = base64.b64encode(b'note: this text is hidden in Base64 and starts a second chain step') + b'\x00'
    key = b'demo-key-2026'
    settings = b'host=c2.demo.invalid;port=2404;mutex=DEMO-MUTEX-7F3A;copy=%APPDATA%\\demo\\demo.exe;interval=60'
    block = bytes([len(key)]) + key + rc4(key, settings)
    out = header + noise(96) + masked + noise(160) + b64 + noise(200) + block + noise(512)
    with open(sys.argv[1], 'wb') as f:
        f.write(out)
    print('%d bytes' % len(out))


main()
