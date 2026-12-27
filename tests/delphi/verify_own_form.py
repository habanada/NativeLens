# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""verify_own_form.py READER EXE FORM EVENT MAP_SYMBOL [COMPONENT ...].
Build VerifyOwnForm.pas with FPC. Put a detailed Delphi MAP next to EXE.
The sample is only read by objdump and the reader. Requires GNU objdump.
"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "click-package"))
from run import mapped_symbol


def verify(reader, image, form, event, symbol, *components):
    image = Path(image)
    base, start, end = mapped_symbol(image, symbol)
    # The linker MAP supplies the independent entry address. Delphi can place
    # literal data between procedures, so start the decoder at that address.
    dump = subprocess.check_output(["objdump", "-d", f"--start-address={base+start}",
                                    f"--stop-address={base+min(start+32,end)}", str(image)],
                                   text=True, errors="replace")
    first = re.search(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(\S+)", dump, re.M)
    if not first or int(first[1], 16) != base+start or first[2] in {".byte", "(bad)"}:
        raise ValueError("No decoded instruction at the MAP entry")
    subprocess.run([reader, str(image), form, event, symbol.rsplit(".", 1)[-1],
                    str(start), *components], check=True)


if __name__ == "__main__":
    verify(*sys.argv[1:])
