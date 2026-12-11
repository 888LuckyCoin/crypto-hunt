#!/usr/bin/env python3
"""Report live balances for every address in the 96-wallet Trust Wallet
ec-new victim list, on BTC/BCH/BTG/DOGE (electrum) and BSV (WOC).

This measures the remaining prize pool of the twmk scan: which victims still
hold fork coins after their BTC was swept.
"""
import json, os, sys, time, urllib.request

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import electrum_batch as eb  # noqa

VICTIMS = os.path.join(
    ROOT, "milksad-data", "MT19937__trust_wallet_pattern", "BIP32", "master_key",
    "victim_addresses_bitcoin_sorted_collection_all_key_sizes_2024_10__mt_tw1_ec")

SERVERS = {
    "btc": [("fortress.qtornado.com", 50002), ("electrum.blockstream.info", 50002)],
    "bch": [("bch.imaginary.cash", 50002), ("electroncash.dk", 50002)],
    "btg": [("electrumx-us.btgofficial.org", 50002)],
    "doge": [("doge.aftrek.org", 50002), ("electrum.dogecoin.com", 50002)],
}
PRICE = {"btc": 46623.0, "bch": 189.31, "bsv": 14.76, "btg": 0.2338, "doge": 0.0471}


def elec_balances(coin, addrs):
    res = {a: 0 for a in addrs}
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


def woc_bal(addr, tries=8):
    u = "https://api.whatsonchain.com/v1/bsv/main/address/%s/balance" % addr
    for t in range(tries):
        try:
            d = json.load(urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "x"}), timeout=30))
            return int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
        except Exception:
            time.sleep(2 + 2 * t)
    return None


def main():
    addrs = [l.strip() for l in open(VICTIMS) if l.strip()]
    print("victims", len(addrs))
    bal = {}
    for coin in ("btc", "bch", "btg", "doge"):
        print("query", coin, flush=True)
        bal[coin] = elec_balances(coin, addrs)
    if "--no-bsv" not in sys.argv:
        print("query bsv (WOC, slow)", flush=True)
        bal["bsv"] = {}
        for i, a in enumerate(addrs):
            bal["bsv"][a] = woc_bal(a)
            if i % 5 == 4:
                time.sleep(1.0)
    total = 0.0
    for a in addrs:
        row = {c: (bal.get(c) or {}).get(a) or 0 for c in ("btc", "bch", "bsv", "btg", "doge")}
        usd = sum(row[c] / 1e8 * PRICE[c] for c in row)
        if usd > 0.0001:
            total += usd
            print("%-36s btc=%d bch=%d bsv=%d btg=%d doge=%d  $%.4f" % (
                a, row["btc"], row["bch"], row["bsv"], row["btg"], row["doge"], usd))
    print("TOTAL $%.4f" % total)


if __name__ == "__main__":
    main()
