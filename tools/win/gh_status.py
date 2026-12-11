import os, json, urllib.request, urllib.error

TOK = os.environ.get("GH_TOKEN") or open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"


def api(path):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + TOK,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "hunt-pc"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode() or "{}")


def main():
    q = ip = 0
    seen = []
    for p in (1, 2, 3):
        d = api("/repos/%s/actions/runs?per_page=100&page=%d" % (REPO, p))
        for r in d.get("workflow_runs", []):
            if r["name"] != "scan":
                continue
            if r["status"] == "queued":
                q += 1
            elif r["status"] == "in_progress":
                ip += 1
            if len(seen) < 25:
                seen.append(r)
    print("queued=%d in_progress=%d" % (q, ip))
    for r in seen:
        print(r["id"], r["status"], r["conclusion"] or "-", r["created_at"])


if __name__ == "__main__":
    main()
