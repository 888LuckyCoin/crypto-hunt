#!/usr/bin/env python3
"""Bridge local GPU / CPU hits into the shared verify + sweep pipeline.

The local GTX-class scanner (pc-gpu\\build\\scan2.exe) writes one line per
candidate to campaign\\<tag>\\<window>.hits:

    <64-hex private key> form=<0|1|2> idx=<seed>

Those are *prefix* matches against the same 80,373,646-address funded set the
GitHub runners use, so a local hit must be re-checked live on all five chains
before anything is swept.  This script does exactly that and is idempotent:

  * every key already verified is remembered in local_seen.txt;
  * funded keys are appended to local_funded.jsonl with the live balances;
  * any coin worth >= $20 is queued for the normal sweep path.

Run with the Python 3.13 interpreter.
"""
import glob
import json
import os
import re
import sys
import datetime

ROOT = r"C:\opt\crypto"
TOOLS = os.path.join(ROOT, "tools")
HUNT = os.path.join(ROOT, "hunt")
WIN = os.path.join(HUNT, "win")
PCGPU = r"C:\Users\Bitanon\Documents\Default Project\pc-gpu\campaign"
SEEN = os.path.join(WIN, "local_seen.txt")
FUNDED = os.path.join(WIN, "local_funded.jsonl")
LOG = os.path.join(WIN, "local_hits.log")

sys.path.insert(0, os.path.join(TOOLS, "win"))
sys.path.insert(0, TOOLS)

HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")

# live USD prices (updated by the campaign; only used for the >= $20 gate)
PRICE = {"btc": 47170.0, "bch": 187.02, "bsv": 14.60,
         "btg": 0.233797, "doge": 0.04740905}
DUST_USD = 20.0


def log(msg):
    line = "%s %s" % (datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), msg)
    print(line, flush=True)
    os.makedirs(WIN, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_seen():
    if os.path.exists(SEEN):
        return set(open(SEEN, encoding="utf-8").read().split())
    return set()


def candidate_keys():
    """Yield (source_file, keyhex) for every 64-hex key in local hit files."""
    for fp in glob.glob(os.path.join(PCGPU, "**", "*.hits"), recursive=True):
        try:
            txt = open(fp, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for ln in txt.splitlines():
            for m in HEX64.finditer(ln):
                yield fp, m.group().lower()


def main():
    import verify  # reuse the exact all-coin checker

    seen = read_seen()
    new = []
    for fp, key in candidate_keys():
        if key in seen:
            continue
        seen.add(key)
        new.append((fp, key))

    if not new:
        log("no new local hits")
        return

    log("new local hits: %d" % len(new))
    for fp, key in new:
        try:
            recs = verify.check_key(key)
        except Exception as e:
            log("check_key fail %s: %s" % (key, e))
            recs = []
        funded = [r for r in recs if r.get("balance_sat", 0) > 0]
        worth = []
        for r in funded:
            usd = r["balance_sat"] / 1e8 * PRICE.get(r["coin"], 0.0)
            worth.append((r["coin"], r["address"], r["balance_sat"], usd))
        if funded:
            rec = {"key": key, "source": fp, "funded": funded,
                   "worth": [{"coin": c, "address": a, "sat": s, "usd": round(u, 2)}
                             for c, a, s, u in worth]}
            with open(FUNDED, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
            log("FUNDED %s -> %s" % (key, json.dumps(rec["worth"])))
            big = [w for w in worth if w[3] >= DUST_USD]
            if big:
                log("SWEEP-CANDIDATE %s %s" % (key, json.dumps(big)))
        else:
            log("checked %s: 0 on all five chains" % key)

    with open(SEEN, "a", encoding="utf-8") as f:
        for _, key in new:
            f.write(key + "\n")


if __name__ == "__main__":
    main()
