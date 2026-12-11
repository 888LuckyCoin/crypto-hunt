#!/usr/bin/env python3
"""Resumable BSV balance scan of a BTC-format address list via Bitails.

Bitails is far more reliable than WhatsOnChain (which 429s constantly).
BSV P2PKH addresses use the same version bytes as BTC, so a BTC address
string can be queried directly.

Usage: bsv_scan.py <addrs.txt> <out.json> [workers]
Resumes from out.json; writes funded rows as it goes.
"""
import json, os, sys, threading, time, urllib.request

UA = {"User-Agent": "crypto-hunt", "Accept": "application/json"}
LOCK = threading.Lock()


def bal(addr, tries=4):
    u = "https://api.bitails.io/address/%s/balance" % addr
    for t in range(tries):
        try:
            d = json.load(urllib.request.urlopen(
                urllib.request.Request(u, headers=UA), timeout=30))
            return int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
        except Exception:
            time.sleep(0.5 + t)
    return -1


def main():
    infile, outfile = sys.argv[1:3]
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    addrs = [l.strip() for l in open(infile, errors="replace") if l.strip()]
    out = {}
    if os.path.exists(outfile):
        try:
            out = json.load(open(outfile))
        except Exception:
            out = {}
    todo = [a for a in addrs if a not in out]
    print("total", len(addrs), "todo", len(todo), flush=True)
    idx = [0]
    done = [0]

    def checkpoint():
        tmp = outfile + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f, indent=0)
        os.replace(tmp, outfile)

    def work():
        while True:
            with LOCK:
                if idx[0] >= len(todo):
                    return
                a = todo[idx[0]]
                idx[0] += 1
            v = bal(a)
            with LOCK:
                out[a] = v
                done[0] += 1
                if done[0] % 500 == 0:
                    checkpoint()
                    funded = sum(1 for x in out.values() if x > 0)
                    print("done", done[0], "/", len(todo), "funded", funded, flush=True)

    ths = [threading.Thread(target=work, daemon=True) for _ in range(workers)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    checkpoint()
    funded = {a: v for a, v in out.items() if v > 0}
    print("checked", len(out), "funded", len(funded), flush=True)
    for a, v in sorted(funded.items(), key=lambda kv: -kv[1])[:80]:
        print("FUNDED", a, v, flush=True)


if __name__ == "__main__":
    main()
