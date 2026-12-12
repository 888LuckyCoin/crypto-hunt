#!/usr/bin/env python3
"""Reliable supervisor for the PC hunter.

- Owns feed.py as a child process; restarts it if it exits.
- Every 60s runs watch_funded.py (instant funded-key detector).
- Every 10 min runs status.py and publish.py.

Run detached with pythonw.exe watchdog.py
"""
import datetime, os, subprocess, sys, time

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
PY = sys.executable
FEED = os.path.join(ROOT, "tools", "win", "feed.py")
WATCH = os.path.join(ROOT, "tools", "win", "watch_funded.py")
TWWATCH = os.path.join(ROOT, "tools", "win", "tw_watch.py")
PHPWATCH = os.path.join(ROOT, "tools", "win", "php_watch.py")
STATUS = os.path.join(ROOT, "tools", "win", "status.py")
PUBLISH = os.path.join(ROOT, "tools", "win", "publish.py")
AGGREGATE = os.path.join(ROOT, "tools", "win", "aggregate.py")
SWEEPALL = os.path.join(ROOT, "tools", "win", "sweep_all.py")
SWEEPHITS = os.path.join(ROOT, "tools", "win", "sweep_hits.py")
SWEEPTARGETS = os.path.join(ROOT, "tools", "win", "sweep_targets.py")
LOG = os.path.join(WIN, "supervisor.log")

CREATE_NO_WINDOW = 0x08000000


def log(msg):
    line = "%s %s" % (datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), msg)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def spawn(args, out_name):
    out = open(os.path.join(WIN, out_name), "ab", buffering=0)
    return subprocess.Popen(args, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT,
                            creationflags=CREATE_NO_WINDOW)


def main():
    os.makedirs(WIN, exist_ok=True)
    log("supervisor start pid=%d" % os.getpid())
    feed = spawn([PY, "-u", FEED], "feed.out")
    log("feeder pid=%d" % feed.pid)
    tick = 0
    while True:
        try:
            rc = feed.poll()
            if rc is not None:
                log("feeder exited rc=%s; restarting" % rc)
                feed = spawn([PY, "-u", FEED], "feed.out")
                log("feeder pid=%d" % feed.pid)
            # detector (cheap, string-only unless a funded hit appears)
            subprocess.run([PY, WATCH], cwd=ROOT, timeout=900,
                           stdout=open(os.path.join(WIN, "watch_funded.out"), "ab"),
                           stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW)
            # Instant sweep of the known live 12W54 key the moment it is found.
            subprocess.run([PY, TWWATCH], cwd=ROOT, timeout=1800,
                           stdout=open(os.path.join(WIN, "tw_watch.out"), "ab"),
                           stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW)
            # Instant sweep of live PHPCoinAddress leftovers as phpco16 finds them.
            subprocess.run([PY, PHPWATCH], cwd=ROOT, timeout=1800,
                           stdout=open(os.path.join(WIN, "php_watch.out"), "ab"),
                           stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW)
            if tick % 10 == 0:
                # SWEEPALL (BTG-only dust) is disabled; BTG is not swept.
                for script, name in ((AGGREGATE, "aggregate.log"),
                                     (SWEEPHITS, "sweep_hits.log"),
                                     (SWEEPTARGETS, "sweep_targets.log"),
                                     (STATUS, "status.log"), (PUBLISH, "publish.log")):
                    subprocess.run([PY, script], cwd=ROOT, timeout=900,
                                   stdout=open(os.path.join(WIN, name), "ab"),
                                   stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW)
        except Exception as e:
            log("loop error %s: %s" % (type(e).__name__, e))
        tick += 1
        time.sleep(60)


if __name__ == "__main__":
    main()
