#!/usr/bin/env python3
"""Live balances for all 96 TW ec-new victims, queried by hash160 script.

The victim list is in Bitcoin (version 0x00) address form.  BTG and DOGE use
different address version bytes, but the P2PKH *script* is the same
OP_DUP OP_HASH160 <h160> ..., so we decode each address once and query the
script directly on every chain.  This avoids the address-version mismatch that
made the earlier BTG/DOGE pass read zero.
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
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def script_of_h160(h):
    return b"\x76\xa9\x14" + h + b"\x88\xac"


def elec(coin, shs):
    res = {s: 0 for s in shs}
    for host, port in SERVERS.get(coin, []):
        try:
            c = eb.Client(host, port)
            ok = 0
            for sh in shs:
                try:
                    r = c.rpc({"id": 1, "method": "blockchain.scripthash.get_balance",
                               "params": [sh]})
                    d = r.get("result") or {}
                    res[sh] = int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
                    ok += 1
                except Exception:
                    pass
            c.close()
            if ok:
                return res
        except Exception:
            continue
    return res


def woc(addr, tries=5):
    u = "https://api.whatsonchain.com/v1/bsv/main/address/%s/balance" % addr
    for t in range(tries):
        try:
            d = json.load(urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "x"}), timeout=30))
            return int(d.get("confirmed", 0)) + int(d.get("unconfirmed", 0))
        except Exception:
            time.sleep(1 + t)
    return None


def main():
    addrs = [l.strip() for l in open(VICTIMS) if l.strip()]
    items = []
    for a in addrs:
        raw = b58decode(a)
        h = raw[1:21]
        items.append((a, h, eb.scripthash(script_of_h160(h))))
    print("victims", len(items))
    bal = {}
    for coin in ("btc", "bch", "btg", "doge"):
        print("query", coin, flush=True)
        bal[coin] = elec(coin, [s for _, _, s in items])
    if "--no-bsv" not in sys.argv:
        print("query bsv (WOC)", flush=True)
        bal["bsv"] = {}
        for i, (a, h, s) in enumerate(items):
            bal["bsv"][s] = woc(a)
            if i % 5 == 4:
                time.sleep(0.8)
    total = 0.0
    for a, h, s in items:
        row = {c: (bal.get(c) or {}).get(s) or 0 for c in ("btc", "bch", "bsv", "btg", "doge")}
        usd = sum(row[c] / 1e8 * PRICE[c] for c in row)
        if usd > 0.0001:
            total += usd
            print("%-36s btc=%d bch=%d bsv=%d btg=%d doge=%d  $%.4f" % (
                a, row["btc"], row["bch"], row["bsv"], row["btg"], row["doge"], usd))
    print("TOTAL $%.4f" % total)


if __name__ == "__main__":
    main()
