#!/usr/bin/env python3
"""Sweep every recovered BTG key to the collection wallet.

Reads key hex values from hunt/win/FUNDED_RECOVERED.txt and
hunt/RECOVERED_KEYS.tsv, then runs btg_sweep.py in batch mode.  It is
idempotent: keys whose UTXOs are already spent simply contribute nothing,
so it is safe to run on every supervisor tick.

Only UTXOs >= --min-value are spent (default 1,000,000 sat = 0.01 BTG);
smaller dust is ignored.
"""
import argparse, json, os, re, subprocess, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
HUNT = os.path.join(ROOT, "hunt")
SWEEP = os.path.join(ROOT, "tools", "win", "btg_sweep.py")
KEYFILE = os.path.join(WIN, "sweep_keys.txt")
LOG = os.path.join(WIN, "sweep.log")
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def collect():
    keys = set()
    rec = os.path.join(WIN, "FUNDED_RECOVERED.txt")
    if os.path.exists(rec):
        for ln in open(rec, errors="replace"):
            for m in HEX64.finditer(ln):
                keys.add(m.group().lower())
    tsv = os.path.join(HUNT, "RECOVERED_KEYS.tsv")
    if os.path.exists(tsv):
        for ln in open(tsv, errors="replace"):
            parts = ln.rstrip("\n").split("\t")
            if len(parts) > 4 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[4].strip()):
                keys.add(parts[4].strip().lower())
    return sorted(keys)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-value", type=int, default=1_000_000)
    ap.add_argument("--fee-rate", type=float, default=2.0)
    ap.add_argument("--dry", action="store_true")
    args = ap.parse_args()

    keys = collect()
    if not keys:
        print("no keys")
        return 0
    with open(KEYFILE, "w") as f:
        f.write("\n".join(keys) + "\n")
    cmd = [sys.executable, SWEEP, "--keys", KEYFILE,
           "--dest", "GbEbmo9unz9TEYo6MK2AH7ottRAfpS8Gmd",
           "--min-value", str(args.min_value),
           "--fee-rate", str(args.fee_rate), "--broadcast"]
    if args.dry:
        cmd.append("--dry")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    out = (p.stdout or "") + (p.stderr or "")
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(out)
    # only echo the interesting lines
    for ln in out.splitlines():
        if ln.startswith(("inputs ", "txid ", "broadcast ", "total ", "no spendable", "broadcast failed")):
            print(ln)
    return 0


if __name__ == "__main__":
    sys.exit(main())
