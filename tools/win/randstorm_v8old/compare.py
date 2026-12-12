"""Given node's printed T0 and pool bytes, find the (p, skiprand) that the
V8 3.20 MWC model reproduces.  Proves or refutes the rsjs seed model.
"""
import re
import sys

sys.path.insert(0, r"C:\opt\crypto\hunt\weakrng\rs")
import rsmodel


def main(path):
    raw = open(path, "rb").read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        txt = raw.decode("utf-16", "replace")
    else:
        txt = raw.decode("utf-8", "replace")
    m = re.search(r"T0 (\d+) T1 (\d+)", txt)
    pool = re.search(r"POOL ([\d,]+)", txt)
    if not m or not pool:
        print("no T0/POOL in", path)
        return
    t0 = int(m.group(1))
    want = bytearray(int(x) for x in pool.group(1).split(","))
    print("T0", t0, "poollen", len(want))
    for sr in range(0, 12):
        for p in range(t0 - 5000, t0 + 5):
            if rsmodel.fill(p, 1, sr, 0) == want:
                print("MATCH p=%d sr=%d delta=%d" % (p, sr, t0 - p))
                return
    print("NO MATCH")
    # Show the first bytes for the best-effort nearest candidate
    print("want[0:16]", want[:16].hex())
    print("model[0:16] p=T0 sr=0", rsmodel.fill(t0, 1, 0, 0)[:16].hex())


if __name__ == "__main__":
    main(sys.argv[1])
