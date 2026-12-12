"""Continue the Randstorm sweep after the C0 stage.

Waits for the C0 runs already on GitHub to finish, collects their logs with the
fixed match regex, then drives a prioritised list of follow-up stages.

Usage:  python rs_drive.py [TAG ...]
"""
import json
import os
import sys
import time

import rs_campaign as rc

C0_RUNS = r"C:\opt\crypto\hunt\win\c0_runs.json"
STATE = r"C:\opt\crypto\hunt\win\rs_drive_state.json"

TX = 1395042082000
# Most likely creation window: 1MdQN99 funded at 1395037220, forward to
# 1NUhcfv at 1395042082 (81 min).
WIN = 1395037220000

STAGES = [
    # Chrome<=30 / V8 3.20 on Windows, auto-generating page at load.
    # p in the 81-min window, renderer-start -> script load up to 1 s,
    # script load -> first getByte 0..2 ms.
    dict(tag="F0", base=WIN, span=TX - WIN, d0=1000, d1=2, sr=2, sm=0),
    dict(tag="F1", base=WIN, span=TX - WIN, d0=1000, d1=2, sr=2, sm=1),
    dict(tag="F2", base=WIN, span=TX - WIN, d0=1000, d1=2, sr=2, sm=2),
    # Slow renderer / older machine: process start up to 5 s before load.
    dict(tag="H0", base=WIN, span=TX - WIN, d0=5000, d1=0, sr=2, sm=0),
    # Alternate skiprand if the isolate private RNG was not used first.
    dict(tag="F3", base=WIN, span=TX - WIN, d0=1000, d1=2, sr=1, sm=0),
    dict(tag="F4", base=WIN, span=TX - WIN, d0=1000, d1=2, sr=3, sm=0),
    # Broader 24 h before the funding tx, quick startup.
    dict(tag="G0", base=TX - 86400000, span=86400000, d0=250, d1=0, sr=2, sm=0),
]


def load_state():
    if os.path.exists(STATE):
        try:
            return json.load(open(STATE))
        except Exception:
            pass
    return {"done": []}


def save_state(st):
    json.dump(st, open(STATE, "w"))


def run_status(rid):
    st, d = rc.api("/actions/runs/%d" % rid)
    if st == "ERR":
        return None
    return d.get("status"), d.get("conclusion")


def wait_runs(ids, tag):
    while True:
        pend = []
        for i in ids:
            s = run_status(i)
            if s is None or s[0] != "completed":
                pend.append(i)
        rc.log("%s: waiting %d/%d" % (tag, len(pend), len(ids)))
        if not pend:
            return
        time.sleep(60)


def main():
    only = sys.argv[1:] or None
    st = load_state()
    ids = json.load(open(C0_RUNS))
    if "C0" not in st["done"]:
        wait_runs(ids, "C0")
        n = 0
        for rid in ids:
            n += rc.collect(rid, "C0")
        rc.log("C0 collected hits=%d" % n)
        st["done"].append("C0")
        save_state(st)

    for stage in STAGES:
        if only and stage["tag"] not in only:
            continue
        if stage["tag"] in st["done"]:
            continue
        ok = rc.run_stage(stage)
        if ok:
            st["done"].append(stage["tag"])
            save_state(st)
    rc.log("rs_drive finished")


if __name__ == "__main__":
    main()
