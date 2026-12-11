#!/usr/bin/env python3
"""Verify GitHub union matches: derive all coin address forms for each key,
check live balances, and record funded keys.

Run with the Python 3.13 interpreter (has bip_utils).
"""
import os, re, sys, json, subprocess, datetime

ROOT = r"C:\opt\crypto"
TOOLS = os.path.join(ROOT, "tools")
HUNT = os.path.join(ROOT, "hunt")
GH = os.path.join(HUNT, "github")
SEEN = os.path.join(HUNT, "win", "verify_seen.txt")
VERIFIED = os.path.join(HUNT, "VERIFIED.txt")
MATCHES = os.path.join(HUNT, "MATCHES.txt")
LOG = os.path.join(HUNT, "win", "verify.log")
sys.path.insert(0, TOOLS)
import coinlib  # noqa: E402

HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def log(msg):
    line = "%s %s" % (datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), msg)
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_seen():
    if os.path.exists(SEEN):
        return set(open(SEEN).read().split())
    return set()


def candidate_keys():
    files = [os.path.join(GH, "matches.txt")]
    for name in os.listdir(HUNT):
        if name.endswith(".found.txt"):
            files.append(os.path.join(HUNT, name))
    out = []
    for fp in files:
        if not os.path.exists(fp):
            continue
        try:
            txt = open(fp, errors="replace").read()
        except Exception:
            continue
        for ln in txt.splitlines():
            # Victim-target matches are bulk key recoveries; watch_funded.py
            # cross-checks them against the known-funded set.  Verifying all
            # of them here would take hours.  Only live-UTXO hits (no pfx=
            # victim tag) need an immediate all-coin balance check.
            if "pfx=victim" in ln:
                continue
            for m in HEX64.finditer(ln):
                out.append((fp, m.group().lower()))
    return out


def check_key(keyhex):
    raw = bytes.fromhex(keyhex)
    n = int.from_bytes(raw, "big")
    if not (0 < n < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141):
        return []
    priv = coinlib.priv_from_bytes(raw)
    pub_c, pub_u = coinlib.pubkeys(priv)
    addrs = []
    for coin in coinlib.COINS:
        try:
            a = coinlib.addresses_for_pub(pub_c, pub_u, coin)
            addrs.extend(a.values())
        except Exception:
            pass
    addrs = sorted(set(addrs))
    tmp = os.path.join(HUNT, "win", "verify_addrs.txt")
    with open(tmp, "w") as f:
        f.write("\n".join(addrs) + "\n")
    p = subprocess.run([sys.executable, os.path.join(TOOLS, "balance.py"),
                        "-f", tmp, "--coin", "all", "--json", "--retries", "1"],
                       capture_output=True, text=True, timeout=600)
    try:
        return json.loads(p.stdout or "[]")
    except Exception:
        log("balance parse fail: %s %s" % (p.stdout[:200], p.stderr[:200]))
        return []


def main():
    os.makedirs(os.path.join(HUNT, "win"), exist_ok=True)
    seen = read_seen()
    log("verify start")
    for fp, key in candidate_keys():
        if key in seen:
            continue
        seen.add(key)
        with open(SEEN, "a") as f:
            f.write(key + "\n")
        recs = check_key(key)
        funded = [r for r in recs if r.get("balance_sat", 0) > 0]
        if funded:
            with open(VERIFIED, "a", encoding="utf-8") as f:
                for r in funded:
                    f.write("%s\t%s:%s:%d\n" % (key, r["coin"], r["address"], r["balance_sat"]))
            with open(MATCHES, "a", encoding="utf-8") as f:
                f.write("FUNDED %s %s\n" % (key, json.dumps(funded)))
            log("FUNDED %s %s" % (key, json.dumps(funded)))
        else:
            log("checked %s: no live balance" % key)


if __name__ == "__main__":
    main()
