#!/usr/bin/env python3
"""Check the recovered Android nonce-reuse keys against live balances on all
five coins.  Writes hunt/android_check.json and hunt/VERIFIED.txt entries."""
import json, os, sys, datetime

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import verify  # noqa: E402

SRC = os.path.join(ROOT, "rich", "android_recovered.json")
OUT = os.path.join(ROOT, "hunt", "android_check.json")
VER = os.path.join(ROOT, "hunt", "VERIFIED.txt")


def log(msg):
    print("%s %s" % (datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), msg), flush=True)


def main():
    recs = json.load(open(SRC))
    keys = []
    for r in recs:
        d = r.get("d", "").lower()
        if d and d not in keys:
            keys.append(d)
    log("unique keys %d" % len(keys))
    results = {}
    for i, k in enumerate(keys, 1):
        try:
            rows = verify.check_key(k)
        except Exception as e:
            log("%d/%d %s ERROR %s" % (i, len(keys), k, e))
            results[k] = {"error": str(e)}
            continue
        funded = [r for r in rows if r.get("balance_sat", 0) > 0]
        results[k] = rows
        if funded:
            log("%d/%d %s FUNDED %s" % (i, len(keys), k, json.dumps(funded)))
            with open(VER, "a", encoding="utf-8") as f:
                for r in funded:
                    f.write("%s\t%s:%s:%d\n" % (k, r["coin"], r["address"], r["balance_sat"]))
        else:
            log("%d/%d %s no live balance" % (i, len(keys), k))
        with open(OUT, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)
    log("done")


if __name__ == "__main__":
    main()
