#!/usr/bin/env python3
"""Cancel *queued* scan.yml runs that are not the priority mode (default twmk),
so the priority block reaches the runners first.  In-progress runs are left
alone (their partial work is nearly done).

Usage: cancel_nonpriority.py [--keep twmk] [--dry]
"""
import json, sys, time, urllib.request, urllib.error

TOK = open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
H = {"Authorization": "Bearer " + TOK, "Accept": "application/vnd.github+json",
     "User-Agent": "hunt-pc", "X-GitHub-Api-Version": "2022-11-28"}
BASE = "https://api.github.com/repos/888LuckyCoin/crypto-hunt"


def api(path, method="GET"):
    req = urllib.request.Request(BASE + path, method=method, headers=H)
    with urllib.request.urlopen(req, timeout=120) as r:
        b = r.read()
    return json.loads(b.decode() or "{}") if b else {}


def main():
    dry = "--dry" in sys.argv
    keep = "twmk"
    if "--keep" in sys.argv:
        keep = sys.argv[sys.argv.index("--keep") + 1]
    runs = []
    for p in (1, 2, 3):
        runs += api("/actions/runs?per_page=100&page=%d" % p).get("workflow_runs", [])
    q = [r for r in runs
         if (r.get("path") or "").endswith("/scan.yml")
         and r["status"] == "queued"
         and not (r.get("name") or "").startswith(keep)]
    print("queued non-%s" % keep, len(q))
    for r in q:
        name = (r.get("name") or "")[:48]
        if dry:
            print("would cancel", r["id"], r["head_sha"][:7], name)
            continue
        try:
            api("/actions/runs/%d/cancel" % r["id"], "POST")
            print("cancelled", r["id"], r["head_sha"][:7], name)
        except urllib.error.HTTPError as e:
            print("err", r["id"], e.code)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
