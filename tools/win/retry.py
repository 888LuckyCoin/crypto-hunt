#!/usr/bin/env python3
"""Run a command, restarting it on failure (it resumes from its own output).
Usage: retry.py -- <cmd> [args...]
"""
import subprocess, sys, time

args = sys.argv[1:]
if args and args[0] == "--":
    args = args[1:]
if args and args[0].endswith(".py"):
    args = [sys.executable] + args
while True:
    try:
        rc = subprocess.call(args)
    except Exception as e:
        print("launch error", e, flush=True)
        rc = 1
    if rc == 0:
        print("done rc=0", flush=True)
        break
    print("rc=%s, restarting in 10s" % rc, flush=True)
    time.sleep(10)
