import os, json, urllib.request, urllib.error

TOK = os.environ.get("GH_TOKEN") or open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"


def api(path, method="GET", data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=body,
        method=method,
        headers={
            "Authorization": "Bearer " + TOK,
            "Accept": "application/vnd.github+json",
            "User-Agent": "hunt-pc",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
    return json.loads(raw) if raw else {}


if __name__ == "__main__":
    try:
        u = api("/user")
        print("user:", u["login"])
        r = api("/repos/" + REPO)
        print("repo:", r["full_name"], "private=" + str(r["private"]), "pushed=" + r["pushed_at"])
        runs = api("/repos/%s/actions/runs?per_page=15" % REPO)
        print("total runs:", runs["total_count"])
        for w in runs["workflow_runs"][:15]:
            print(w["id"], w["name"], w["status"], w["conclusion"], w["created_at"])
    except urllib.error.HTTPError as e:
        print("HTTP", e.code, e.read()[:400])
    except Exception as e:
        print("ERR", type(e).__name__, e)
