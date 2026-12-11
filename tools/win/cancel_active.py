import os, json, urllib.request

TOK = os.environ.get("GH_TOKEN") or open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"


def api(path, method="GET"):
    req = urllib.request.Request(
        "https://api.github.com/repos/%s%s" % (REPO, path),
        method=method,
        headers={"Authorization": "Bearer " + TOK,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "hunt-pc"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        b = r.read()
    return json.loads(b.decode() or "{}") if b else {}


if __name__ == "__main__":
    import sys
    do = "--yes" in sys.argv
    n = 0
    for p in (1, 2, 3):
        for r in api("/actions/runs?per_page=100&page=%d" % p).get("workflow_runs", []):
            if r.get("name") == "scan" and r.get("status") in ("queued", "in_progress"):
                print(r["id"], r["status"], r["created_at"])
                if do:
                    try:
                        api("/actions/runs/%s/cancel" % r["id"], method="POST")
                    except Exception as e:
                        print(" cancel err", e)
                n += 1
    print("active:", n, "cancelled" if do else "dry-run")
