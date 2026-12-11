#!/usr/bin/env python3
"""Bulk BSV balance check via WhatsOnChain (20 addresses per POST).

Usage: bsv_bulk.py <address-file> <out-json> [workers]
Resumes: addresses already present in out-json are skipped.
"""
import json, os, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

URL = "https://api.whatsonchain.com/v1/bsv/main/addresses/balance"
UA = {"User-Agent": "hunt-pc", "Content-Type": "application/json"}


def post(batch):
    body = json.dumps({"addresses": batch}).encode()
    for a in range(8):
        try:
            req = urllib.request.Request(URL, data=body, headers=UA, method="POST")
            with urllib.request.urlopen(req, timeout=40) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if a == 7:
                raise
            time.sleep(4.0 * (a + 1) if e.code == 429 else 1.5 * (a + 1))
        except Exception:
            if a == 7:
                raise
            time.sleep(1.5 * (a + 1))


def main():
    infile, outfile = sys.argv[1:3]
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    addrs = [l.strip() for l in open(infile, errors="replace") if l.strip()]
    addrs = list(dict.fromkeys(addrs))
    out = {}
    if os.path.exists(outfile):
        try:
            out = json.load(open(outfile))
        except Exception:
            out = {}
    # negative values are failed/unknown chunks: retry them
    out = {a: b for a, b in out.items() if b >= 0}
    todo = [a for a in addrs if a not in out]
    print("addresses", len(addrs), "done", len(out), "todo", len(todo), flush=True)
    chunks = [todo[i:i + 20] for i in range(0, len(todo), 20)]
    lock_n = [0]

    def work(chunk):
        try:
            res = post(chunk)
        except Exception as e:
            return {a: -2 for a in chunk}, str(e)
        got = {}
        if isinstance(res, dict):
            res = [res]
        for r in res or []:
            a = r.get("address")
            b = r.get("balance") or {}
            got[a] = int(b.get("confirmed", 0)) + int(b.get("unconfirmed", 0))
        for a in chunk:
            got.setdefault(a, -1)
        return got, None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, (got, err) in enumerate(ex.map(work, chunks)):
            out.update(got)
            if i % 50 == 0:
                json.dump(out, open(outfile, "w"))
                print("progress", i * 20, "/", len(todo), "err", err, flush=True)
    # second pass for rate-limited chunks
    for rnd in range(3):
        left = [a for a in todo if out.get(a, -1) < 0]
        if not left:
            break
        print("retry pass", rnd, "left", len(left), flush=True)
        chunks = [left[i:i + 20] for i in range(0, len(left), 20)]
        with ThreadPoolExecutor(max_workers=max(2, workers // 2)) as ex:
            for got, err in ex.map(work, chunks):
                out.update(got)
        json.dump(out, open(outfile, "w"))
    json.dump(out, open(outfile, "w"))
    funded = {a: b for a, b in out.items() if b > 0}
    print("done checked", len(out), "funded", len(funded), flush=True)
    for a, b in sorted(funded.items(), key=lambda kv: -kv[1])[:60]:
        print("FUNDED", a, b, flush=True)


if __name__ == "__main__":
    main()
