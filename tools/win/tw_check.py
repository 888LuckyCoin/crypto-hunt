#!/usr/bin/env python3
"""Balance-check every recovered Trust Wallet ec-new key on all five chains.

Reads unique (privkey, hash160) pairs from hunt/github/matches.txt that came
from victim_tw.pfx8, derives the compressed and uncompressed P2PKH address for
BTC/BCH/BSV/BTG/DOGE, queries each chain, and prints every non-zero balance
with a USD estimate.

Usage: tw_check.py [--keys file] [--csv out.csv]
"""
import hashlib, json, os, sys, time, urllib.request


def h160(data):
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import coinlib  # noqa
import electrum_batch as eb  # noqa

MATCHES = os.path.join(ROOT, "hunt", "github", "matches.txt")

SERVERS = {
    "btc": [("fortress.qtornado.com", 50002), ("electrum.blockstream.info", 50002)],
    "bch": [("bch.imaginary.cash", 50002), ("electroncash.dk", 50002)],
    "btg": [("electrumx-us.btgofficial.org", 50002)],
    "doge": [("doge.aftrek.org", 50002), ("electrum.dogecoin.com", 50002)],
}

DEC = {"btc": 1e8, "bch": 1e8, "bsv": 1e8, "btg": 1e8, "doge": 1e8}
FALLBACK = {"btc": 46790.0, "bch": 190.26, "bsv": 14.88, "btg": 0.2338, "doge": 0.04707}


def prices():
    ids = {"btc": "bitcoin", "bch": "bitcoin-cash", "bsv": "bitcoin-cash-sv",
           "btg": "bitcoin-gold", "doge": "dogecoin"}
    out = dict(FALLBACK)
    try:
        u = ("https://api.coingecko.com/api/v3/simple/price?ids=%s&vs_currencies=usd"
             % ",".join(ids.values()))
        d = json.load(urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "x"}), timeout=30))
        for c, i in ids.items():
            v = (d.get(i) or {}).get("usd")
            if v:
                out[c] = float(v)
    except Exception as e:
        print("price fetch failed (%s); using cached" % e, file=sys.stderr)
    return out


def woc_bal(addr, tries=7):
    u = "https://api.whatsonchain.com/v1/bsv/main/address/%s/balance" % addr
    for t in range(tries):
        try:
            d = json.load(urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "x"}), timeout=30))
            return int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
        except Exception:
            time.sleep(2 + 2 * t)
    return None


def elec_balances(coin, addrs):
    """Return {addr: sats or None} for one coin, reusing one connection."""
    res = {a: None for a in addrs}
    for host, port in SERVERS.get(coin, []):
        try:
            c = eb.Client(host, port)
            ok = 0
            for a in addrs:
                try:
                    sh = eb.scripthash(eb.script_of(a, coin))
                    r = c.rpc({"id": 1, "method": "blockchain.scripthash.get_balance",
                               "params": [sh]})
                    d = r.get("result") or {}
                    res[a] = int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
                    ok += 1
                except Exception:
                    pass
            c.close()
            if ok:
                return res
        except Exception:
            continue
    return res


def load_keys():
    seen = {}
    if not os.path.exists(MATCHES):
        return seen
    for ln in open(MATCHES, errors="replace"):
        if "victim_tw.pfx8" not in ln:
            continue
        f = ln.rstrip("\n").split("\t")
        if len(f) < 5:
            continue
        seen.setdefault((f[3].lower(), f[4].lower()), f[1])
    return seen


def main():
    keys = load_keys()
    if "--keys" in sys.argv:
        keys = {}
        for ln in open(sys.argv[sys.argv.index("--keys") + 1]):
            t = ln.split()
            if len(t) >= 2:
                keys[(t[0].lower(), t[1].lower())] = "?"
    print("unique keys", len(keys))
    pr = prices()
    print("prices", " ".join("%s=%.4f" % (c, pr[c]) for c in pr))

    rows = []
    for (kh, hit_h160), seed in sorted(keys.items()):
        priv = coinlib.priv_from_bytes(bytes.fromhex(kh))
        pc, pu = coinlib.pubkeys(priv)
        for comp, pub in ((True, pc), (False, pu)):
            hh = h160(pub).hex()
            # only the form that matched the victim prefix can be the one;
            # still check both (cheap) in case of a collision-free mismatch.
            addrs = {c: coinlib.p2pkh(pub, c, comp) for c in ("btc", "bch", "bsv", "btg", "doge")}
            rows.append({"key": kh, "seed": seed, "comp": comp, "h160": hh,
                         "hit": hh == hit_h160, "addr": addrs})

    bal = {}
    for coin in ("btc", "bch", "btg", "doge"):
        addrs = sorted({r["addr"][coin] for r in rows})
        print("query", coin, len(addrs), "addresses ...", flush=True)
        bal[coin] = elec_balances(coin, addrs)

    # BSV via WOC (slow, rate-limited): only the matching form per key.
    bsv_addrs = sorted({r["addr"]["bsv"] for r in rows if r["hit"]})
    print("query bsv", len(bsv_addrs), "addresses (WOC) ...", flush=True)
    for i, a in enumerate(bsv_addrs):
        bal.setdefault("bsv", {})[a] = woc_bal(a)
        if i % 10 == 9:
            time.sleep(1.5)

    total_usd = 0.0
    found = []
    for r in rows:
        for coin in ("btc", "bch", "bsv", "btg", "doge"):
            sats = (bal.get(coin) or {}).get(r["addr"][coin])
            if not sats:
                continue
            usd = sats / DEC[coin] * pr[coin]
            total_usd += usd
            found.append((coin, sats, usd, r, r["addr"][coin]))
    found.sort(key=lambda x: -x[2])
    print("\n=== NON-ZERO ===")
    for coin, sats, usd, r, a in found:
        print("%-4s %14d sat  $%9.4f  %s %s seed=%s %s" % (
            coin.upper(), sats, usd, r["key"][:16], a, r["seed"],
            "C" if r["comp"] else "U"))
    print("TOTAL $%.4f across %d utxo-addresses" % (total_usd, len(found)))

    if "--csv" in sys.argv:
        out = sys.argv[sys.argv.index("--csv") + 1]
        with open(out, "w", encoding="utf-8") as f:
            f.write("coin,sats,usd,privkey,address,seed,form\n")
            for coin, sats, usd, r, a in found:
                f.write("%s,%d,%.6f,%s,%s,%s,%s\n" % (
                    coin, sats, usd, r["key"], a, r["seed"], "C" if r["comp"] else "U"))
        print("wrote", out)


if __name__ == "__main__":
    main()
