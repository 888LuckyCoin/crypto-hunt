#!/usr/bin/env python3
"""Review the GitHub repo and all workflow runs via the API."""
import json, os, urllib.request, datetime, collections

TOK = open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
REPO = "888LuckyCoin/crypto-hunt"


def api(path):
    req = urllib.request.Request("https://api.github.com/repos/%s%s" % (REPO, path),
                                 headers={"Authorization": "Bearer " + TOK,
                                          "Accept": "application/vnd.github+json",
                                          "User-Agent": "hunt-pc"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def main():
    repo = api("")
    print("repo", repo["full_name"], "size_kb", repo.get("size"), "default", repo.get("default_branch"))
    print("pushed", repo.get("pushed_at"), "updated", repo.get("updated_at"))
    print("open_issues", repo.get("open_issues_count"), "forks", repo.get("forks_count"), "stars", repo.get("stargazers_count"))
    print("--- branches ---")
    for b in api("/branches"):
        print(" ", b["name"], b["commit"]["sha"][:8])
    print("--- releases ---")
    try:
        for r in api("/releases")[:10]:
            print(" ", r["tag_name"], r["created_at"], [(a["name"], a["size"]) for a in r.get("assets", [])])
    except Exception as e:
        print("  err", e)
    print("--- issues ---")
    try:
        for i in api("/issues?state=all&per_page=20"):
            print(" ", i["number"], i["state"], i["title"][:80])
    except Exception as e:
        print("  err", e)

    runs = []
    for p in range(1, 20):
        d = api("/actions/runs?per_page=100&page=%d" % p)
        batch = d.get("workflow_runs", [])
        runs.extend(batch)
        if len(batch) < 100:
            break
    print("--- runs:", len(runs), "---")
    by_status = collections.Counter(r["status"] for r in runs)
    by_concl = collections.Counter((r["conclusion"] or "?") for r in runs if r["status"] == "completed")
    print("status", dict(by_status))
    print("conclusions", dict(by_concl))
    by_day = collections.Counter(r["created_at"][:10] for r in runs)
    for day in sorted(by_day):
        print(" ", day, by_day[day])
    # durations of completed runs (created->updated)
    durs = []
    for r in runs:
        if r["status"] == "completed" and r.get("run_started_at"):
            a = datetime.datetime.fromisoformat(r["run_started_at"].replace("Z", "+00:00"))
            b = datetime.datetime.fromisoformat(r["updated_at"].replace("Z", "+00:00"))
            durs.append((b - a).total_seconds())
    if durs:
        durs.sort()
        print("duration_s p50=%.0f p90=%.0f max=%.0f" % (durs[len(durs)//2], durs[int(len(durs)*0.9)], durs[-1]))
    # last 15 runs
    print("--- last 15 ---")
    for r in runs[:15]:
        print(" ", r["id"], r["status"], r["conclusion"], r["created_at"], r.get("run_started_at"))


if __name__ == "__main__":
    main()
