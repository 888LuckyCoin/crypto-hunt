#!/usr/bin/env python3
"""Dispatch scan.yml jobs over an explicit [start, end) range.

  dispatch_range.py <mode> <start> <end> <chunk> [eb]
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
    start0 = int(sys.argv[2])
    end = int(sys.argv[3])
    chunk = int(sys.argv[4])
    eb = sys.argv[5] if len(sys.argv) > 5 else "32"
    starts = list(range(start0, end, chunk))
    print(f"dispatching {len(starts)} jobs of {chunk}, mode={mode} eb={eb} range={start0}..{end}")
    ok = 0
    for i, s in enumerate(starts):
        c = min(chunk, end - s)
        body = {"ref": "main", "inputs": {"mode": mode, "start": str(s), "count": str(c), "eb": eb}}
        for attempt in range(5):
            try:
                api(f"/actions/workflows/{WF}/dispatches", body)
                print(f"  job {i+1}/{len(starts)} start={s} count={c}")
                ok += 1
                break
            except Exception as e:
                print(f"  retry {i+1} ({e})")
                time.sleep(3 * (attempt + 1))
        else:
            print(f"  FAILED start={s}")
        time.sleep(0.7)
    print(f"dispatched {ok}/{len(starts)}")


if __name__ == "__main__":
    main()
