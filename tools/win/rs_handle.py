"""Turn Randstorm sweep hits (rs_hits.jsonl) into verified, swept funds.

For every non-selftest key in rs_hits.jsonl:
  * derive compressed + uncompressed addresses on all five coins,
  * check live balances via tools/balance.py,
  * record any funded form in hunt/VERIFIED.txt + hunt/MATCHES.txt,
  * sweep each funded coin to its destination in hunt/win/wallets.json.

Idempotent via hunt/win/rs_handled.json.  Use --dry to skip broadcasting.
"""
import json
import os
import subprocess
import sys

HUNT = r"C:\opt\crypto\hunt"
WIN = os.path.join(HUNT, "win")
TOOLS = r"C:\opt\crypto\tools"
sys.path.insert(0, TOOLS)
sys.path.insert(0, os.path.join(TOOLS, "win"))

import verify  # noqa: E402

HITS = os.path.join(WIN, "rs_hits.jsonl")
HANDLED = os.path.join(WIN, "rs_handled.json")
VERIFIED = os.path.join(HUNT, "VERIFIED.txt")
MATCHES = os.path.join(HUNT, "MATCHES.txt")
SELFTEST = {
    "f118e94d9963a5dd2cc4ff65d2f293e93df86af0",
    "62543409778b61ce836d13e5f5f5f84e5796d3bb",
}


def load_handled():
    try:
        return set(json.load(open(HANDLED)))
    except Exception:
        return set()


def main():
    dry = "--dry" in sys.argv
    handled = load_handled()
    todo = []
    if os.path.exists(HITS):
        for line in open(HITS, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            key = r["key"].lower()
            if key in handled or r["h160"] in SELFTEST:
                handled.add(key)
                continue
            if key not in [t[0] for t in todo]:
                todo.append((key, r))
    print("todo keys", len(todo), flush=True)
    for key, r in todo:
        print("check", key, r["h160"], flush=True)
        try:
            recs = verify.check_key(key)
        except Exception as e:
            print("  verify error", e, flush=True)
            continue
        funded = [x for x in recs if x.get("balance_sat", 0) > 0]
        for x in funded:
            print("  FUNDED %s %s %s" % (x["coin"], x["address"], x["balance_sat"]),
                  flush=True)
            with open(VERIFIED, "a", encoding="utf-8") as f:
                f.write("%s\t%s:%s:%d\n" % (key, x["coin"], x["address"],
                                             x["balance_sat"]))
            with open(MATCHES, "a", encoding="utf-8") as f:
                f.write("FUNDED %s %s\n" % (key, json.dumps(funded)))
        if funded and not dry:
            kf = os.path.join(WIN, "rs_sweep_keys.txt")
            open(kf, "w").write(key + "\n")
            coins = sorted({x["coin"] for x in funded})
            for coin in coins:
                cmd = [sys.executable, os.path.join(TOOLS, "win", "sweep.py"),
                       "--coin", coin, "--keys", kf, "--broadcast"]
                print("  sweep", coin, flush=True)
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True,
                                       timeout=1800)
                    print(p.stdout.strip()[-1500:], flush=True)
                    if p.stderr.strip():
                        print("  sweep err", p.stderr.strip()[-400:], flush=True)
                except Exception as e:
                    print("  sweep exception", e, flush=True)
        handled.add(key)
        json.dump(sorted(handled), open(HANDLED, "w"))
    print("rs_handle done", flush=True)


if __name__ == "__main__":
    main()
