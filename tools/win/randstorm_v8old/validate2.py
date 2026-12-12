"""Reproduce the real bitcoinjs-0.1.3 private key from jsbn_test.js output.

Given T0 (pool build), T1 (first getByte) and the observed PRIV, find the
process-start p and skiprand that make rsmodel reproduce PRIV.  This is the
end-to-end proof of the Randstorm pipeline (V8 3.20 + bitcoinjs 0.1.3).
"""
import re
import sys

sys.path.insert(0, r"C:\opt\crypto\hunt\weakrng\rs")
import rsmodel


def main(path):
    raw = open(path, "rb").read()
    txt = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
    t0 = int(re.search(r"GETTIMES \[(\d+),", txt).group(1))
    t1 = int(re.search(r"GETTIMES \[\d+,(\d+)\]", txt).group(1))
    priv = re.search(r"PRIV ([0-9a-f]+)", txt).group(1)
    want = priv.rjust(64, "0")
    print("T0", t0, "T1", t1, "d1", t1 - t0)
    for sr in range(0, 13):
        for p in range(t0 - 6000, t0 + 1):
            k = rsmodel.key(p, 1, (t0 - p) & 0xFFFFFFFF,
                            (t1 - p) & 0xFFFFFFFF, sr, 0)
            if k.hex() == want:
                print("MATCH p=%d sr=%d d0=%d d1=%d" % (p, sr, t0 - p, t1 - p))
                return
    print("NO MATCH; want", want[:24])


if __name__ == "__main__":
    main(sys.argv[1])
