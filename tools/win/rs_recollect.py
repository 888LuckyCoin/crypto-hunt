"""Safety net: re-download logs of recent completed `rsjs` sweeps and record
any hit lines that the live driver may have missed (GitHub finalises logs a
few seconds after a run completes; the driver used to collect too early).

Idempotent: rc.collect() de-duplicates by (run, key) against rs_hits.jsonl.
Selftest runs (count=1) are skipped; only real sweeps (count>100) are read.
"""
import json
import os
import sys
import time

sys.path.insert(0, r"C:\opt\crypto\tools\win")
import rs_campaign as rc

COLLECTED = r"C:\opt\crypto\hunt\win\rs_collected.json"


def load():
    try:
        return set(json.load(open(COLLECTED)))
    except Exception:
        return set()


def main():
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                           time.gmtime(time.time() - days * 86400))
    done = load()
    new = 0
    scanned = 0
    for r in rc.runs("completed"):
        name = r.get("name", "")
        if not name.startswith("rsjs"):
            continue
        parts = name.split()
        try:
            count = int(parts[2])
        except Exception:
            continue
        if count <= 100:          # selftest
            continue
        rid = r["id"]
        if rid in done:
            continue
        if r.get("created_at", "") < cutoff:
            continue
        n = rc.collect(rid, "recollect")
        done.add(rid)
        scanned += 1
        new += n
        if n:
            print("NEW HITS run=%s n=%d" % (rid, n), flush=True)
    json.dump(sorted(done), open(COLLECTED, "w"))
    print("recollect: scanned=%d new_hits=%d" % (scanned, new), flush=True)


if __name__ == "__main__":
    main()
