#!/usr/bin/env python3
"""Instant sweep of live PHPCoinAddress leftovers as phpco16 finds them.

The funded set was established by a live balance scan of all 17,691
MT_RAND_PHP PHPCoinAddress victims: 14 BSV (~0.1187 BSV) and 150 BTG
(~0.1436 BTG).  phpco16 prints the private key into matches.txt; this
watcher sweeps each funded address the moment its key appears.

Idempotent: swept keys are recorded in hunt/win/php_swept.txt.
Run from watchdog every 60 s, or standalone: php_watch.py
"""
import json, os, subprocess, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
GH = os.path.join(ROOT, "hunt", "github")
TOOLS = os.path.join(ROOT, "tools", "win")
PY = sys.executable
MATCHES = os.path.join(GH, "matches.txt")
DONE = os.path.join(WIN, "php_swept.txt")

# funded address -> (coin, sats)
BAL_FILES = {
    "bsv": "phpall_bsv_bal.json",
    "btg": "phpall_btg_bal.json",
}
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58d(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def funded():
    out = {}
    for coin, name in BAL_FILES.items():
        p = os.path.join(WIN, name)
        if not os.path.exists(p):
            continue
        d = json.load(open(p))
        for a, v in d.items():
            if v and v > 0:
                try:
                    h = b58d(a)[1:21].hex()
                except Exception:
                    continue
                out[h] = (coin, int(v))
    return out


def hits(fund):
    res = []
    if not os.path.exists(MATCHES):
        return res
    for ln in open(MATCHES, errors="replace"):
        f = ln.rstrip("\n").split("\t")
        if len(f) < 5 or len(f[3]) != 64:
            continue
        h = f[4].lower()
        if h in fund:
            res.append((h, f[3].lower(), f[1], fund[h]))
    return res


def main():
    fund = funded()
    done = set()
    if os.path.exists(DONE):
        done = {l.strip().lower() for l in open(DONE) if l.strip()}
    seen = set()
    for h, key, seed, (coin, sats) in hits(fund):
        if (h, key) in seen:
            continue
        seen.add((h, key))
        if key in done:
            continue
        # BTG is a dust coin (max ~0.14 BTG total).  Do not spend runner
        # time / fees sweeping it; only BSV (and other real-value coins).
        if coin == "btg":
            continue
        print("FOUND %s %s seed=%s %d sat" % (coin, h, seed, sats), flush=True)
        p = subprocess.run([PY, os.path.join(TOOLS, "sweep.py"),
                            "--coin", coin, "--key", key, "--broadcast"],
                           capture_output=True, text=True, timeout=1800)
        print(p.stdout.strip()[-1500:], flush=True)
        if p.stderr.strip():
            print("ERR", p.stderr.strip()[-500:], flush=True)
        if p.returncode == 0:
            with open(DONE, "a", encoding="utf-8") as f:
                f.write(key + "\n")


if __name__ == "__main__":
    main()
