#!/usr/bin/env python3
"""Aggregate recovered funded keys into human-ready artifacts, reported in
COINS and live USD (not raw satoshi).

Reads hunt/win/FUNDED_RECOVERED.txt (written by watch_funded.py) and the
match lines (for the seed), re-checks the exact funded address live, and
writes:
  hunt/RECOVERED_KEYS.tsv  key, coin, address, coins, usd, wif, compressed, seed
  hunt/RESULTS.md          summary + table in coins + USD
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
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import coinlib  # noqa
import prices  # noqa

HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def seed_map():
    """key -> seed from every match line we have."""
    m = {}
    for fp in [os.path.join(GH, "matches.txt"), os.path.join(WIN, "bigcrack_hits.tsv")]:
        if not os.path.exists(fp):
            continue
        for ln in open(fp, errors="replace"):
            parts = re.split(r"[\t ]+", ln.strip())
            key = next((x.lower() for x in parts if re.fullmatch(r"[0-9a-fA-F]{64}", x)), None)
            seed = next((x for x in parts if x.isdigit()), None)
            if key and key not in m:
                m[key] = seed or ""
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
    pr = prices.load()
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
        try:
            targets = json.loads(parts[3])
        except Exception:
            continue
        for coin, addr, sats in targets:
            rows.append({"key": key, "coin": coin, "address": addr, "sats": int(sats)})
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
        f.write("coin\taddress\tcoins\tusd\tbalance_sats\tkey_hex\twif\tcompressed\tseed\n")
        for r in rows:
            priv = coinlib.priv_from_bytes(bytes.fromhex(r["key"]))
            pub_c, pub_u = coinlib.pubkeys(priv)
            comp = coinlib.p2pkh(pub_c, r["coin"], True) == r["address"]
            wif = coinlib.wif(priv, r["coin"], compressed=comp)
            bal = live(r["address"], r["coin"])
            r["live"] = bal
            r["wif"] = wif
            r["comp"] = comp
            coins = r["sats"] / 1e8
            usd = coins * pr.get(r["coin"], 0.0)
            f.write("%s\t%s\t%.8f\t%.2f\t%s\t%s\t%s\t%s\t%s\n" % (
                r["coin"], r["address"], coins, usd,
                "" if bal is None else bal, r["key"], wif,
                "yes" if comp else "no", seeds.get(r["key"], "")))

    tot_coins = {}
    tot_usd = 0.0
    for r in rows:
        c = r["coin"]
        tot_coins[c] = tot_coins.get(c, 0.0) + r["sats"] / 1e8
        tot_usd += (r["sats"] / 1e8) * pr.get(c, 0.0)
    rows.sort(key=lambda r: -((r["sats"] / 1e8) * pr.get(r["coin"], 0.0)))
    with open(MD, "w", encoding="utf-8") as f:
        f.write("# Recovered funded keys\n\n")
        f.write("Updated %s\n\n" % datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
        f.write("Prices (USD): " + ", ".join("%s $%s" % (c.upper(), format(pr.get(c, 0), ",.6g"))
                                               for c in ("btc", "bch", "bsv", "btg", "doge")) + "\n\n")
        f.write("## Totals\n\n")
        for c in sorted(tot_coins):
            coins = tot_coins[c]
            f.write("- **%s**: %.8f %s  =  **$%s**\n" % (c, coins, c.upper(),
                    format(coins * pr.get(c, 0.0), ",.2f")))
        f.write("\n**Total value: $%s**\n\n" % format(tot_usd, ",.2f"))
        f.write("## Keys\n\n")
        f.write("| coin | address | coins | USD | live | seed | WIF | key hex |\n")
        f.write("|---|---|---:|---:|---:|---:|---|---|\n")
        for r in rows:
            coins = r["sats"] / 1e8
            usd = coins * pr.get(r["coin"], 0.0)
            f.write("| %s | `%s` | %.8f | $%s | %s | %s | `%s` | `%s` |\n" % (
                r["coin"], r["address"], coins, format(usd, ",.2f"),
                "" if r.get("live") is None else r["live"],
                seeds.get(r["key"], ""), r["wif"], r["key"]))
    print("rows", len(rows), "coins", tot_coins, "usd %.2f" % tot_usd)
    print("wrote", TSV, MD)


if __name__ == "__main__":
    main()
