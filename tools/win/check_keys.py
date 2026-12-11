#!/usr/bin/env python3
"""Derive every coin address for the raw victim keys published in milksad-data
and check live fork balances.  These keys are given directly (no PRNG sweep),
so any remaining BCH/BSV/BTG/DOGE balance is an immediate recovery.

Sources:
  brainwallet/direct_others/*raw_secp256k1_hex_sorted.txt  (57 keys)
  simple_privkey/*raw_secp256k1_hex_sorted.txt             (4 keys)
"""
import json, os, sys, time
from concurrent.futures import ThreadPoolExecutor

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib
import bip_utils as b
import balance

KEYFILES = [
    os.path.join(ROOT, "milksad-data", "brainwallet", "direct_others",
                 "brainwallet_victim_keys_brainwallet_other_raw_secp256k1_hex_sorted.txt"),
    os.path.join(ROOT, "milksad-data", "simple_privkey",
                 "simple_victim_keys_simple_raw_secp256k1_hex_sorted.txt"),
]
OUT = os.path.join(ROOT, "hunt", "win", "milksad_x", "rawkey_balances.json")


def load_keys():
    keys = []
    for p in KEYFILES:
        if not os.path.exists(p):
            continue
        for line in open(p):
            s = line.strip().lower()
            if len(s) == 64:
                try:
                    int(s, 16)
                    keys.append(s)
                except ValueError:
                    pass
    return sorted(set(keys))


def addresses_for(priv_hex):
    """Return [(coin, address, form)] for all plausible spend paths."""
    priv = b.Secp256k1PrivateKey.FromBytes(bytes.fromhex(priv_hex))
    out = []
    for comp in (True, False):
        mode = b.P2PKHPubKeyModes.COMPRESSED if comp else b.P2PKHPubKeyModes.UNCOMPRESSED
        pub = priv.PublicKey().RawCompressed().ToBytes() if comp else priv.PublicKey().RawUncompressed().ToBytes()
        tag = "p2pkh" + ("" if comp else "_u")
        for coin in ("btc", "bch", "bsv", "btg", "doge"):
            c = coinlib.COINS[coin]
            out.append((coin, b.P2PKHAddrEncoder.EncodeKey(pub, net_ver=c["p2pkh"],
                                                           pub_key_mode=mode), tag))
        # segwit / nested / taproot (BTC and BTG)
        for coin in ("btc", "btg"):
            c = coinlib.COINS[coin]
            out.append((coin, b.P2SHAddrEncoder.EncodeKey(pub, net_ver=c["p2sh"],
                                                          pub_key_mode=mode), "p2sh-p2wpkh"))
            if c.get("segwit"):
                out.append((coin, b.P2WPKHAddrEncoder.EncodeKey(pub, hrp=c["hrp"],
                                                                pub_key_mode=mode), "p2wpkh"))
            if c.get("taproot"):
                out.append((coin, b.P2TRAddrEncoder.EncodeKey(priv.PublicKey(), hrp=c["hrp"]), "taproot"))
    # dedupe per (coin, address)
    seen, res = set(), []
    for coin, addr, form in out:
        k = (coin, addr)
        if k not in seen:
            seen.add(k)
            res.append((coin, addr, form))
    return res


def main():
    keys = load_keys()
    print("keys", len(keys), flush=True)
    jobs = []
    for kh in keys:
        for coin, addr, form in addresses_for(kh):
            jobs.append((kh, coin, addr, form))
    print("address checks", len(jobs), flush=True)

    def work(j):
        kh, coin, addr, form = j
        try:
            sats, src = balance.HANDLERS[coin](addr)
            return kh, coin, addr, form, sats, src, None
        except Exception as e:
            return kh, coin, addr, form, 0, "", str(e)

    results = []
    errs = 0
    with ThreadPoolExecutor(max_workers=24) as ex:
        for r in ex.map(work, jobs):
            results.append(r)
            if r[6]:
                errs += 1
    hits = [r for r in results if r[4] and r[4] > 0]
    print("done checked", len(results), "errors", errs, "funded", len(hits), flush=True)
    for kh, coin, addr, form, sats, src, err in sorted(hits, key=lambda x: -x[4]):
        print("HIT %-4s %-42s %-12s %d sat  key=%s  (%s)" % (coin, addr, form, sats, kh, src), flush=True)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump([{"key": r[0], "coin": r[1], "address": r[2], "form": r[3],
                    "sats": r[4], "source": r[5], "error": r[6]} for r in results], f, indent=1)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
