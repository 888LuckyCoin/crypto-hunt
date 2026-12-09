#!/usr/bin/env python3
"""Collect scan.yml run status and any matches from recent runs."""
import json, os, sys, urllib.request

REPO = "888LuckyCoin/crypto-hunt"
TOKEN = os.environ.get("GH_TOKEN") or open("/root/.gh_token").read().strip()


def api(path):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}{path}",
        headers={"Authorization": f"token {TOKEN}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    runs = api(f"/actions/workflows/scan.yml/runs?per_page={n}")["workflow_runs"]
    print(f"{len(runs)} runs")
    for r in runs:
        inputs = ""
        print(f"{r['id']} {r['status']:10} {r['conclusion'] or '-':10} {r['created_at']} {r['head_sha'][:7]}")
    if "--logs" in sys.argv:
        for r in runs:
            if r["status"] != "completed":
                continue
            try:
                req = urllib.request.Request(
                    f"https://api.github.com/repos/{REPO}/actions/runs/{r['id']}/logs",
                    headers={"Authorization": f"token {TOKEN}", "Accept": "application/vnd.github+json"},
                )
                data = urllib.request.urlopen(req, timeout=120).read()
                open(f"/tmp/opencode/run_{r['id']}.zip", "wb").write(data)
                print("logs", r["id"], len(data))
            except Exception as e:
                print("logerr", r["id"], e)


if __name__ == "__main__":
    main()
