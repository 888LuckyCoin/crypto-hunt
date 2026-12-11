#!/usr/bin/env python3
"""Convert the big-endian prefix file to native uint64 once, so bigcrack.py can
load it with a single 640MB allocation (np.fromfile) instead of a 1.3GB
peak from fromfile().astype()."""
import os
import numpy as np

SRC = r"C:\opt\crypto\rich\union_full.pfx8.bin"
DST = r"C:\opt\crypto\rich\union_full.pfx8.native.bin"

if os.path.exists(DST) and os.path.getsize(DST) == os.path.getsize(SRC):
    print("exists", os.path.getsize(DST))
else:
    a = np.fromfile(SRC, dtype=">u8").astype(np.uint64)
    a.tofile(DST)
    print("wrote", len(a), "->", os.path.getsize(DST))
