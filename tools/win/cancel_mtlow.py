import json, urllib.request, time
tok = open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
H = {"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json", "User-Agent": "x"}
base = "https://api.github.com/repos/888LuckyCoin/crypto-hunt"
runs = []
for p in (1, 2, 3):
    d = json.load(urllib.request.urlopen(urllib.request.Request(base + "/actions/runs?per_page=100&page=%d" % p, headers=H), timeout=60))
    runs += d["workflow_runs"]
kill = [r for r in runs if (r.get("path") or "").endswith("/scan.yml")
        and r["status"] in ("queued", "in_progress")
        and (r.get("name") or "").startswith("mtlow")]
print("cancelling", len(kill))
ok = 0
for r in kill:
    try:
        urllib.request.urlopen(urllib.request.Request(base + "/actions/runs/%d/cancel" % r["id"], method="POST", headers=H), timeout=60)
        ok += 1
    except Exception:
        pass
print("sent", ok)
