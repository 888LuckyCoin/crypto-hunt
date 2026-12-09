#!/usr/bin/env python3
"""Dispatch a range of scan.yml jobs.

  dispatch.py <mode> <total_count> <chunk_count> [eb]

Splits [0, total_count) into chunks and fires one workflow_dispatch per chunk.
Prints the chunk -> start mapping so results can be attributed.
"""
import json, os, sys, time, urllib.request

REPO = "888LuckyCoin/crypto-hunt"
WF = "scan.yml"
TOKEN = os.environ.get("GH_TOKEN") or open("/root/.gh_token").read().strip()


def api(path, body=None):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"token {TOKEN}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
        method="POST" if body is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode() or "{}")


def main():
    mode = sys.argv[1]
    total = int(sys.argv[2])
    chunk = int(sys.argv[3])
    eb = sys.argv[4] if len(sys.argv) > 4 else "32"
    starts = list(range(0, total, chunk))
    print(f"dispatching {len(starts)} jobs of {chunk} seeds, mode={mode} eb={eb}")
    for i, s in enumerate(starts):
        c = min(chunk, total - s)
        body = {"ref": "main", "inputs": {"mode": mode, "start": str(s), "count": str(c), "eb": eb}}
        for attempt in range(5):
            try:
                api(f"/actions/workflows/{WF}/dispatches", body)
                print(f"  job {i+1}/{len(starts)} start={s} count={c}")
                break
            except Exception as e:
                print(f"  retry {i+1} ({e})")
                time.sleep(3 * (attempt + 1))
        else:
            print(f"  FAILED start={s}")
        time.sleep(1.0)


if __name__ == "__main__":
    main()
