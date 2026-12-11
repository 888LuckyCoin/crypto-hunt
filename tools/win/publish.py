#!/usr/bin/env python3
"""Mirror hunt results to the Windows Downloads folder (PC equivalent of
/sdcard/Download/crypto-hunt)."""
import os, shutil, datetime

ROOT = r"C:\opt\crypto"
DST = os.path.join(os.environ.get("USERPROFILE", r"C:\Users\Bitanon"), "Downloads", "crypto-hunt")
SRC = os.path.join(ROOT, "hunt")
GH = os.path.join(SRC, "github")

FILES = [
    (os.path.join(SRC, "MATCHES.txt"), "MATCHES.txt"),
    (os.path.join(SRC, "VERIFIED.txt"), "VERIFIED.txt"),
    (os.path.join(SRC, "STATUS.txt"), "STATUS.txt"),
    (os.path.join(SRC, "README.txt"), "README.txt"),
    (os.path.join(SRC, "RESULTS.md"), "RESULTS.md"),
    (os.path.join(SRC, "STATUS.md"), "STATUS.md"),
    (os.path.join(SRC, "RECOVERED_KEYS.tsv"), "RECOVERED_KEYS.tsv"),
    (os.path.join(SRC, "win", "RECOVERED_TW.tsv"), "RECOVERED_TW.tsv"),
    (os.path.join(SRC, "win", "tw_funded.csv"), "tw_funded.csv"),
    (os.path.join(SRC, "win", "FUNDED_RECOVERED.txt"), "raw/funded_recovered.txt"),
    (os.path.join(ROOT, "HUNT.md"), "HUNT.md"),
    (os.path.join(ROOT, "TARGETS.md"), "TARGETS.md"),
    (os.path.join(GH, "matches.txt"), "raw/github_matches.txt"),
    (os.path.join(GH, "runs.log"), "logs/github_runs.log"),
    (os.path.join(GH, "lcg_cover_win.log"), "logs/lcg_cover.log"),
    (os.path.join(SRC, "queue.log"), "logs/queue.log"),
]


def main():
    os.makedirs(DST, exist_ok=True)
    os.makedirs(os.path.join(DST, "raw"), exist_ok=True)
    os.makedirs(os.path.join(DST, "logs"), exist_ok=True)
    for s, rel in FILES:
        if os.path.exists(s):
            d = os.path.join(DST, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            try:
                shutil.copy2(s, d)
            except Exception as e:
                print("copy fail", s, e)
    with open(os.path.join(DST, "PC_STATUS.txt"), "w", encoding="utf-8") as f:
        f.write("mirrored %s\n" % datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
        for s, rel in FILES:
            f.write("%-40s %s\n" % (rel, "ok" if os.path.exists(s) else "missing"))
    print("published to", DST)


if __name__ == "__main__":
    main()
