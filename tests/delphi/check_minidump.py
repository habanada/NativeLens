# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Construct synthetic dump containers around benign mapped reference images.
Usage: python check_minidump.py VERIFY_CAPTURED_FORM gtforms.exe
Requires the matching gtforms.map.
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'click-package'))
from run import mapped_symbol


def check(reader, source):
    base, handler, _ = mapped_symbol(source, 'TGTMainForm.Button1Click')
    data = source.read_bytes()
    pe, = struct.unpack_from('<I', data, 60)
    count, = struct.unpack_from('<H', data, pe + 6)
    optsize, = struct.unpack_from('<H', data, pe + 20)
    size, headers = struct.unpack_from('<II', data, pe + 24 + 56)
    mapped = bytearray(size)
    mapped[:headers] = data[:headers]
    for index in range(count):
        virtual, rva, rawsize, offset = struct.unpack_from('<4I', data, pe + 24 + optsize + 40*index + 8)
        n = min(virtual or rawsize, rawsize)
        mapped[rva:rva+n] = data[offset:offset+n]
    with tempfile.TemporaryDirectory() as directory:
        dump = Path(directory) / 'fixture.dmp'
        for kind in (5, 9):
            for mode in ('complete', 'missing', 'overlap', 'truncated'):
                split = size//2
                start = split + {'missing': 1, 'overlap': -1}.get(mode, 0)
                ranges = [(start,size-start), (0,split)]
                header = 16 if kind == 9 else 4
                payload = 44+header+16*len(ranges)
                buf = bytearray(payload)
                struct.pack_into('<4I', buf, 0, 0x504d444d, 0xa793, 1, 32)
                struct.pack_into('<III', buf, 32, kind, payload-44, 44)
                if kind == 9:
                    struct.pack_into('<QQ',buf,44,len(ranges),payload)
                else:
                    struct.pack_into('<I',buf,44,len(ranges))
                for i,(rva,length) in enumerate(ranges):
                    at = 44+header+16*i
                    if kind == 9:
                        struct.pack_into('<QQ',buf,at,base+rva,length)
                    else:
                        struct.pack_into('<QII',buf,at,base+rva,length,len(buf))
                    buf.extend(mapped[rva:rva+length])
                if mode == 'truncated':
                    del buf[-1]
                dump.write_bytes(buf)
                result = subprocess.run([reader,str(source),str(dump),str(base),str(size),
                    'GTChildForm','OnClick','Button1Click',str(handler),'Button1'],
                    capture_output=True,text=True)
                expected = {'missing':'Capture state 1', 'overlap':'Capture state 2',
                            'truncated':'Minidump range outside file'}
                if mode == 'complete':
                    if result.returncode or 'PASS Button1Click' not in result.stdout:
                        raise RuntimeError(result.stdout+result.stderr)
                elif result.returncode == 0 or expected[mode] not in result.stderr:
                    raise RuntimeError(f'{kind} {mode}: {result.stdout}{result.stderr}')
                print(kind,mode,'PASS')


if __name__ == '__main__':
    check(sys.argv[1],Path(sys.argv[2]))
