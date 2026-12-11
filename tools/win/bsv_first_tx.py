#!/usr/bin/env python3
"""Fetch the first-seen block time of every funded BSV address.

A Milk Sad PHPCoinAddress seed is mt_srand(time()) at key generation, so the
first funding tx of the address is a tight upper bound on the seed.  This
turns the 2^32 sweep into a window of a few million seeds around each hit.
"""
import json, os, sys, time, urllib.request

BASE = r"C:\opt\crypto\hunt\win\milksad_x"
UA = {"User-Agent": "hunt-pc"}


def get(url):
    for a in range(6):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=45) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            if a == 5:
                raise
            time.sleep(1.5 * (a + 1))


def load_retry(path, tries=30):
    """bsv_bulk rewrites this file in place while it runs."""
    for a in range(tries):
        try:
            return json.load(open(path))
        except Exception:
            time.sleep(2)
    raise SystemExit("could not read " + path)


def main():
    bal = load_retry(os.path.join(BASE, "bsv_bal.json"))
    fund = sorted([(b, a) for a, b in bal.items() if b > 0], reverse=True)
    out = {}
    outfile = os.path.join(BASE, "bsv_first_tx.json")
    if os.path.exists(outfile):
        out = json.load(open(outfile))
    for b, a in fund:
        if a in out:
            continue
        try:
            h = get("https://api.whatsonchain.com/v1/bsv/main/address/%s/history" % a)
            if not h:
                out[a] = {"bal": b, "first_height": None, "first_time": None}
                continue
            first = min(h, key=lambda x: x["height"])
            d = get("https://api.whatsonchain.com/v1/bsv/main/tx/hash/%s" % first["tx_hash"])
            t = d.get("blocktime") or d.get("time")
            out[a] = {"bal": b, "first_height": first["height"],
                      "first_time": t, "txid": first["tx_hash"]}
            print(a, b, first["height"], t, flush=True)
        except Exception as e:
            print("ERR", a, e, flush=True)
        json.dump(out, open(outfile, "w"), indent=1)
        time.sleep(0.5)
    print("wrote", outfile, len(out))


if __name__ == "__main__":
    main()
