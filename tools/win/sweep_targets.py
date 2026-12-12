#!/usr/bin/env python3
"""Sweep keys that matter: any Trust Wallet ec-new (twmk) hit from the GitHub
scan, plus the known live-funded hash160s.  The twmk 2^32 sweep will surface
all 92 192-bit ec-new victims, so this checks each recovered key on every
chain and broadcasts where there is real money.

Idempotent: keys are recorded in hunt/win/swept_targets.txt.
Usage: sweep_targets.py [--dry] [--coins btc,bch,bsv,btg,doge]
"""
import os, re, subprocess, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
GH = os.path.join(ROOT, "hunt", "github")
TOOLS = os.path.join(ROOT, "tools", "win")
PY = sys.executable
DONE = os.path.join(WIN, "swept_targets.txt")

# hash160s we have independently confirmed are live-funded right now.
LIVE = {
    "107794cd21654c44cff3d56eea6820ec78e168f6",  # 12W54: BSV + BTG
    "c1ee2b2ee7846a10795137d1784d8b28685598e6",  # BSV
    "ee00db9373f463bc48db01918bcc04dd4cf9c023",  # BSV
}

HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
HEX40 = re.compile(r"\b[0-9a-fA-F]{40}\b")


def candidates():
    out = {}
    files = [os.path.join(GH, "matches.txt"),
             os.path.join(WIN, "bigcrack_hits.tsv")]
    import glob
    files += sorted(glob.glob(os.path.join(WIN, "bigcrack_crack_*.tsv")))
    for fp in files:
        if not os.path.exists(fp):
            continue
        for ln in open(fp, errors="replace"):
            keys = HEX64.findall(ln)
            if not keys:
                continue
            h40 = HEX40.findall(ln)
            tw = "\ttwmk\t" in ln or " twmk " in ln
            live = any(h.lower() in LIVE for h in h40)
            if not (tw or live or "bigcrack" in os.path.basename(fp)):
                continue
            for k in keys:
                out.setdefault(k.lower(), {"tw": tw, "live": live})
    return out


def main():
    dry = "--dry" in sys.argv
    coins = "btc,bch,bsv,doge"  # no BTG: dust coin
    if "--coins" in sys.argv:
        coins = sys.argv[sys.argv.index("--coins") + 1]
    cand = candidates()
    done = set()
    if os.path.exists(DONE):
        done = {l.strip().lower() for l in open(DONE) if len(l.strip()) == 64}
    todo = sorted(set(cand) - done)
    print("candidates", len(cand), "done", len(done), "todo", len(todo), flush=True)
    if not todo:
        return
    kf = os.path.join(WIN, "sweep_target_keys.txt")
    open(kf, "w").write("\n".join(todo) + "\n")
    for coin in coins.split(","):
        cmd = [PY, os.path.join(TOOLS, "sweep.py"), "--coin", coin, "--keys", kf]
        cmd += ["--dry"] if dry else ["--broadcast"]
        print("=== target sweep", coin, "===", flush=True)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            print(p.stdout.strip()[-3000:])
            if p.stderr.strip():
                print("ERR", p.stderr.strip()[-800:])
        except Exception as e:
            print("sweep err", coin, e)
    if not dry:
        with open(DONE, "a", encoding="utf-8") as f:
            for k in todo:
                f.write(k + "\n")


if __name__ == "__main__":
    main()
