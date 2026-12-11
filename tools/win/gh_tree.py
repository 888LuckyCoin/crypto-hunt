import os, json, urllib.request, urllib.error, base64

TOK = os.environ.get("GH_TOKEN") or open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"


def api(path, raw=False):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + TOK,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "hunt-pc"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        b = r.read()
    return b if raw else json.loads(b)


def main():
    tree = api("/repos/%s/git/trees/main?recursive=1" % REPO)
    for e in tree["tree"]:
        print(e["type"], e.get("size", ""), e["path"])
    print("--- matches.txt ---")
    try:
        b = api("/repos/%s/contents/matches.txt" % REPO, raw=True)
        print(b.decode(errors="replace")[:2000] or "(empty)")
    except urllib.error.HTTPError as e:
        print("matches HTTP", e.code)
    print("--- latest run ---")
    runs = api("/repos/%s/actions/runs?per_page=3" % REPO)["workflow_runs"]
    for w in runs:
        print(w["id"], w["created_at"], w["status"], w["conclusion"])
        try:
            jobs = api("/repos/%s/actions/runs/%s/jobs" % (REPO, w["id"]))["jobs"]
            for j in jobs:
                print("  job", j["name"], j["status"], j["conclusion"])
                for s in j["steps"]:
                    print("    step", s["number"], s["name"], s["status"], s["conclusion"])
        except Exception as ex:
            print("  joberr", ex)


if __name__ == "__main__":
    main()
