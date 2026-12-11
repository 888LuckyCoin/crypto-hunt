#!/usr/bin/env python3
"""Tiny GitHub Actions helper for the crypto-hunt repo.

  gh.py dispatch <mode> <start> <count> <eb> <pfx>   -> prints new run id
  gh.py status <run_id>                              -> status/conclusion
  gh.py log <run_id> [tail]                          -> last lines of 0_scan.txt
  gh.py cancel <run_id>
"""
import json, sys, time, io, zipfile, urllib.request

TOK = open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"
H = {"Authorization": "Bearer " + TOK, "Accept": "application/vnd.github+json",
     "User-Agent": "hunt", "Content-Type": "application/json"}


def api(path, body=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("https://api.github.com/repos/%s%s" % (REPO, path),
                                 data=data, method="POST" if body is not None else "GET",
                                 headers=H)
    with urllib.request.urlopen(req, timeout=120) as r:
        b = r.read()
    return b if raw else (json.loads(b.decode() or "{}") if b else {})


def newest_id():
    d = api("/actions/runs?per_page=1")
    return d["workflow_runs"][0]["id"]


def dispatch(mode, start, count, eb, pfx):
    before = newest_id()
    api("/actions/workflows/scan.yml/dispatches",
        {"ref": "main", "inputs": {"mode": mode, "start": str(start),
                                   "count": str(count), "eb": str(eb), "pfx": pfx}})
    for _ in range(20):
        time.sleep(2)
        n = newest_id()
        if n != before:
            return n
    return None


def log(run_id, tail=3000):
    b = api("/actions/runs/%s/logs" % run_id, raw=True)
    z = zipfile.ZipFile(io.BytesIO(b))
    out = ""
    for n in z.namelist():
        if n.endswith("0_scan.txt") or "scan.txt" in n:
            out += z.read(n).decode("utf-8", "replace")
    return out[-tail:]


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "dispatch":
        pfx = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] != "-" else ""
        rid = dispatch(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], pfx)
        print(rid)
    elif cmd == "status":
        d = api("/actions/runs/%s" % sys.argv[2])
        print(d["status"], d["conclusion"])
    elif cmd == "log":
        t = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
        print(log(sys.argv[2], t))
    elif cmd == "cancel":
        api("/actions/runs/%s/cancel" % sys.argv[2], {})
        print("cancelled", sys.argv[2])
