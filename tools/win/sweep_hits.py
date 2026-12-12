#!/usr/bin/env python3
"""Sweep funded keys discovered by bigcrack.py (and optionally bw_crack.py).

Reads hunt/win/bigcrack_hits.tsv (and bw_matches.tsv with --with-bw), takes
unique private keys not yet processed, and for each coin runs
sweep.py --broadcast.  Any UTXO above the per-coin dust threshold is swept
to that coin's destination wallet (hunt/win/wallets.json).

Idempotent: processed keys are recorded in hunt/win/swept_keys.txt so the
watchdog can call this every few minutes cheaply.

Usage: sweep_hits.py [--dry] [--coins btc,bch,bsv,btg,doge] [--with-bw]
"""
import os, subprocess, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
TOOLS = os.path.join(ROOT, "tools", "win")
PY = sys.executable
DONE = os.path.join(WIN, "swept_keys.txt")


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
    return ks


def main():
    dry = "--dry" in sys.argv
    coins = "btc,bch,bsv,doge"  # no BTG: dust coin
    if "--coins" in sys.argv:
        coins = sys.argv[sys.argv.index("--coins") + 1]
    import glob
    files = [os.path.join(WIN, "bigcrack_hits.tsv")]
    files += sorted(glob.glob(os.path.join(WIN, "bigcrack_crack_*.tsv")))
    if "--with-bw" in sys.argv:
        files.append(os.path.join(WIN, "bw_matches.tsv"))
    ks = keys_from(files)
    done = set()
    if os.path.exists(DONE):
        done = {l.strip().lower() for l in open(DONE) if len(l.strip()) == 64}
    todo = sorted(ks - done)
    print("crack keys", len(ks), "already swept", len(done), "todo", len(todo), flush=True)
    if not todo:
        return
    kf = os.path.join(WIN, "sweep_keys.txt")
    open(kf, "w").write("\n".join(todo) + "\n")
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
    if not dry:
        with open(DONE, "a", encoding="utf-8") as f:
            for k in todo:
                f.write(k + "\n")


if __name__ == "__main__":
    main()
