#!/usr/bin/env python3
"""Sweep every funded key discovered by bigcrack.py (and bw_crack.py).

Reads hunt/win/bigcrack_hits.tsv + bw_matches.tsv, takes the unique private
keys, and for each coin runs sweep.py --broadcast.  Any UTXO above the
per-coin dust threshold is swept to that coin's destination wallet
(hunt/win/wallets.json).

Usage: sweep_hits.py [--dry] [--coins btc,bch,bsv,btg,doge]
"""
import os, subprocess, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
TOOLS = os.path.join(ROOT, "tools", "win")
PY = sys.executable


def keys_from(files):
    ks = set()
    for fp in files:
        if not os.path.exists(fp):
            continue
        for ln in open(fp, errors="replace"):
            for tok in ln.replace("\t", " ").split():
                if len(tok) == 64:
                    try:
                        int(tok, 16)
                    except ValueError:
                        continue
                    ks.add(tok.lower())
    return sorted(ks)


def main():
    dry = "--dry" in sys.argv
    coins = "btc,bch,bsv,btg,doge"
    if "--coins" in sys.argv:
        coins = sys.argv[sys.argv.index("--coins") + 1]
    ks = keys_from([os.path.join(WIN, "bigcrack_hits.tsv"),
                    os.path.join(WIN, "bw_matches.tsv")])
    print("unique keys", len(ks), flush=True)
    if not ks:
        return
    kf = os.path.join(WIN, "sweep_keys.txt")
    open(kf, "w").write("\n".join(ks) + "\n")
    for coin in coins.split(","):
        cmd = [PY, os.path.join(TOOLS, "sweep.py"), "--coin", coin, "--keys", kf]
        cmd += ["--dry"] if dry else ["--broadcast"]
        print("=== sweep", coin, "===", flush=True)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
            print(p.stdout.strip()[-2000:])
            if p.stderr.strip():
                print("ERR", p.stderr.strip()[-500:])
        except Exception as e:
            print("sweep err", coin, e)


if __name__ == "__main__":
    main()
