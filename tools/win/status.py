#!/usr/bin/env python3
"""Write hunt/STATUS.txt from the live GitHub ledger."""
import os, re, json, datetime, sys

ROOT = r"C:\opt\crypto"
BASE = os.path.join(ROOT, "hunt", "github")
RUNS = os.path.join(BASE, "runs.log")
STATE = os.path.join(BASE, "lcg_state_win.json")
OUT = os.path.join(ROOT, "hunt", "STATUS.txt")
GHDIR = os.path.join(BASE, "ghlogs")
MATCHES = os.path.join(BASE, "matches.txt")
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import feed  # noqa: E402


def main():
    done = feed.successful()
    try:
        pend = len(json.load(open(STATE)).get("pending", {}))
    except Exception:
        pend = 0
    nm = 0
    if os.path.exists(MATCHES):
        nm = sum(1 for ln in open(MATCHES) if ln.strip())
    lines = []
    lines.append("crypto hunt status")
    lines.append("updated: %s" % datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lines.append("engine : GitHub Actions fan-out (20 concurrent), PC feeder")
    lines.append("pending: %d" % pend)
    lines.append("union matches: %d" % nm)
    lines.append("")
    lines.append("coverage:")
    for part in feed.ledger_summary(done).split():
        if not part.endswith("=100.0%"):
            lines.append("  " + part)
    lines.append("")
    lines.append("(all other tasks 100%)")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
