#!/usr/bin/env python3
"""Create (once) a destination wallet per coin and save its private key.

Stored locally at hunt/win/wallets.json.  Never commit this file to the
public repo.  Addresses use P2PKH so every chain can pay into them.
"""
import json, os, secrets, sys

ROOT = r"C:\opt\crypto"
WIN = os.path.join(ROOT, "hunt", "win")
OUT = os.path.join(WIN, "wallets.json")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa

COINS = ("btc", "bch", "bsv", "btg", "doge")


def main():
    os.makedirs(WIN, exist_ok=True)
    if os.path.exists(OUT):
        w = json.load(open(OUT))
    else:
        w = {}
    changed = False
    for coin in COINS:
        if coin in w and w[coin].get("key_hex"):
            continue
        raw = secrets.token_bytes(32)
        priv = coinlib.priv_from_bytes(raw)
        pub_c, _ = coinlib.pubkeys(priv)
        w[coin] = {
            "coin": coin,
            "key_hex": raw.hex(),
            "wif": coinlib.wif(priv, coin, compressed=True),
            "address": coinlib.p2pkh(pub_c, coin, True),
            "compressed": True,
        }
        changed = True
    if changed:
        json.dump(w, open(OUT, "w"), indent=1)
    for coin in COINS:
        print("%-4s %s  wif=%s" % (coin, w[coin]["address"], w[coin]["wif"]))
    print("saved", OUT)


if __name__ == "__main__":
    main()
