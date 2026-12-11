#!/usr/bin/env python3
"""Concurrent BSV balance check via WhatsOnChain (BSV has no free Electrum).

Usage: bsv_bal.py <addrs.txt> <out.json> [workers]
Resumes from out.json; only writes funded/checked entries.
"""
import json, os, sys, threading, time, urllib.request

UA = {"User-Agent": "crypto-hunt"}
LOCK = threading.Lock()


def bal(addr):
    u = "https://api.whatsonchain.com/v1/bsv/main/address/%s/balance" % addr
    for _ in range(3):
        try:
            d = json.load(urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=30))
            return int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
        except Exception:
            time.sleep(1.0)
    return -1


def main():
    infile, outfile = sys.argv[1:3]
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    addrs = [l.strip() for l in open(infile, errors="replace") if l.strip()]
    out = {}
    if os.path.exists(outfile):
        try:
            out = json.load(open(outfile))
        except Exception:
            out = {}
    todo = [a for a in addrs if a not in out]
    print("total", len(addrs), "todo", len(todo), flush=True)
    lock = threading.Lock()
    idx = [0]

    def work():
        while True:
            with lock:
                i = idx[0]
                idx[0] += 1
            if i >= len(todo):
                return
            a = todo[i]
            b = bal(a)
            if b < 0:
                with lock:
                    out.pop(a, None)
                continue
            with lock:
                out[a] = b
                if len(out) % 2000 == 0:
                    json.dump(out, open(outfile, "w"))
                    print("progress", len(out), flush=True)

    ths = [threading.Thread(target=work, daemon=True) for _ in range(workers)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    json.dump(out, open(outfile, "w"))
    funded = {a: b for a, b in out.items() if b > 0}
    print("done", len(out), "funded", len(funded), flush=True)
    for a, b in sorted(funded.items(), key=lambda kv: -kv[1])[:50]:
        print(a, b)


if __name__ == "__main__":
    main()
