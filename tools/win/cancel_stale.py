#!/usr/bin/env python3
"""Cancel queued AND in-progress scan.yml runs whose head_sha is older than the
current twmk-entropy fix (279f42c).  Those runs scan the wrong derivation, so
their partial work is worthless; freeing the slots lets the corrected runs start
immediately.

Usage: cancel_stale.py [--sha PREFIX] [--dry]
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
    keep = "279f42c"
    if "--sha" in sys.argv:
        keep = sys.argv[sys.argv.index("--sha") + 1]
    runs = []
    for p in (1, 2, 3):
        runs += api("/actions/runs?per_page=100&page=%d" % p).get("workflow_runs", [])
    stale = [r for r in runs
             if (r.get("path") or "").endswith("/scan.yml")
             and r["status"] in ("queued", "in_progress")
             and not r["head_sha"].startswith(keep)]
    print("stale", len(stale), "keep", keep)
    for r in stale:
        name = (r.get("name") or "")[:48]
        if dry:
            print("would cancel", r["id"], r["status"], r["head_sha"][:7], name)
            continue
        try:
            api("/actions/runs/%d/cancel" % r["id"], "POST")
            print("cancelled", r["id"], r["status"], r["head_sha"][:7], name)
        except urllib.error.HTTPError as e:
            print("err", r["id"], e.code)
        time.sleep(0.3)


if __name__ == "__main__":
    main()
