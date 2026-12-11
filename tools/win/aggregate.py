#!/usr/bin/env python3
"""Aggregate recovered funded keys into human-ready artifacts.

Reads hunt/win/FUNDED_RECOVERED.txt (written by watch_funded.py) and the
match lines (for the seed), re-checks the exact funded address live, and
writes:
  hunt/RECOVERED_KEYS.tsv  key, coin, address, sats, wif, compressed, seed
  hunt/RESULTS.md          summary + table
"""
import json, os, re, subprocess, sys, datetime

ROOT = r"C:\opt\crypto"
HUNT = os.path.join(ROOT, "hunt")
WIN = os.path.join(HUNT, "win")
GH = os.path.join(HUNT, "github")
REC = os.path.join(WIN, "FUNDED_RECOVERED.txt")
TSV = os.path.join(HUNT, "RECOVERED_KEYS.tsv")
MD = os.path.join(HUNT, "RESULTS.md")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa

HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def seed_map():
    """key -> seed from every match line we have."""
    m = {}
    for fp in [os.path.join(GH, "matches.txt")]:
        if not os.path.exists(fp):
            continue
        for ln in open(fp, errors="replace"):
            parts = re.split(r"[\t ]+", ln.strip())
            key = next((x.lower() for x in parts if re.fullmatch(r"[0-9a-fA-F]{64}", x)), None)
            seed = next((x for x in parts if x.isdigit()), None)
            if key and seed and key not in m:
                m[key] = int(seed)
    return m


def live(address, coin):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "balance.py"),
                        address, "--coin", coin, "--json", "--retries", "2"],
                       capture_output=True, text=True, timeout=300)
    try:
        for r in json.loads(p.stdout or "[]"):
            if r.get("address") == address:
                return int(r.get("balance_sat", 0))
    except Exception:
        pass
    return None


def main():
    if not os.path.exists(REC):
        print("no recovered file")
        return
    seeds = seed_map()
    rows = []
    for ln in open(REC, errors="replace"):
        parts = ln.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        key = parts[1].strip().lower()
        targets = json.loads(parts[3])
        for coin, addr, sats in targets:
            rows.append({"key": key, "coin": coin, "address": addr, "sats": int(sats)})
    # de-dup
    seen = set()
    uniq = []
    for r in rows:
        k = (r["key"], r["coin"], r["address"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(r)
    rows = uniq

    with open(TSV, "w", encoding="utf-8") as f:
        f.write("coin\taddress\tsats\tbalance\tkey_hex\twif\tcompressed\tseed\n")
        for r in rows:
            priv = coinlib.priv_from_bytes(bytes.fromhex(r["key"]))
            pub_c, pub_u = coinlib.pubkeys(priv)
            comp = coinlib.p2pkh(pub_c, r["coin"], True) == r["address"]
            wif = coinlib.wif(priv, r["coin"], compressed=comp)
            bal = live(r["address"], r["coin"])
            r["live"] = bal
            r["wif"] = wif
            r["comp"] = comp
            f.write("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n" % (
                r["coin"], r["address"], r["sats"],
                "" if bal is None else bal, r["key"], wif,
                "yes" if comp else "no", seeds.get(r["key"], "")))

    tot = {}
    for r in rows:
        tot[r["coin"]] = tot.get(r["coin"], 0) + r["sats"]
    rows.sort(key=lambda r: -r["sats"])
    with open(MD, "w", encoding="utf-8") as f:
        f.write("# Recovered funded keys\n\n")
        f.write("Updated %s\n\n" % datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
        f.write("## Totals\n\n")
        for c, s in sorted(tot.items()):
            f.write("- %s: %d sat (%.8f)\n" % (c, s, s / 1e8))
        f.write("\n## Keys\n\n")
        f.write("| coin | address | sats | live | seed | WIF | key hex |\n")
        f.write("|---|---|---:|---:|---:|---|---|\n")
        for r in rows:
            f.write("| %s | `%s` | %d | %s | %s | `%s` | `%s` |\n" % (
                r["coin"], r["address"], r["sats"],
                "" if r.get("live") is None else r["live"],
                seeds.get(r["key"], ""), r["wif"], r["key"]))
    print("rows", len(rows), "totals", tot)
    print("wrote", TSV, MD)


if __name__ == "__main__":
    main()
