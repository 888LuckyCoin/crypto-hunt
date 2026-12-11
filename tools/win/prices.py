#!/usr/bin/env python3
"""Fetch and cache USD prices for the hunted coins.

Writes hunt/win/prices.json.  Falls back to the last cache (then to
hard-coded defaults) if the network is unavailable.
"""
import json, os, sys, time, urllib.request

WIN = r"C:\opt\crypto\hunt\win"
CACHE = os.path.join(WIN, "prices.json")
IDS = {
    "btc": "bitcoin",
    "bch": "bitcoin-cash",
    "bsv": "bitcoin-cash-sv",
    "btg": "bitcoin-gold",
    "doge": "dogecoin",
}
DEFAULT = {"btc": 46910.0, "bch": 184.3, "bsv": 14.42, "btg": 0.2338, "doge": 0.0469}


def fetch():
    q = ",".join(IDS.values())
    u = "https://api.coingecko.com/api/v3/simple/price?ids=%s&vs_currencies=usd" % q
    req = urllib.request.Request(u, headers={"User-Agent": "crypto-hunt"})
    d = json.load(urllib.request.urlopen(req, timeout=30))
    return {coin: float(d[gid]["usd"]) for coin, gid in IDS.items() if gid in d}


def load():
    try:
        j = json.load(open(CACHE))
        if isinstance(j, dict) and "prices" in j:
            return j["prices"]
    except Exception:
        pass
    return dict(DEFAULT)


def refresh():
    prices = load()
    try:
        fresh = fetch()
        prices.update(fresh)
    except Exception as e:
        print("price fetch failed: %s (using cache)" % e, file=sys.stderr)
    os.makedirs(WIN, exist_ok=True)
    json.dump({"updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "prices": prices}, open(CACHE, "w"), indent=1)
    return prices


def main():
    p = refresh()
    for c in ("btc", "bch", "bsv", "btg", "doge"):
        print("%-4s $%s" % (c.upper(), format(p.get(c, 0), ",.6f").rstrip("0").rstrip(".")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
