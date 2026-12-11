#!/usr/bin/env python3
"""Check the private keys *published* in milksad-data (simple_privkey and
brainwallet/direct_others) against the live balance files for all five coins.

These key files give us the actual secret, so a funded hit is immediately
spendable.  Addresses are derived compressed and uncompressed.
"""
import json, os, sys

ROOT = r"C:\opt\crypto"
SRC = os.path.join(ROOT, "milksad-data")
BASE = os.path.join(ROOT, "hunt", "win", "milksad_x")

from bip_utils import (
    Base58Encoder, BchBech32Encoder,
    Secp256k1PrivateKey, Secp256k1PublicKey,
    Ripemd160, Sha256,
)


def h160(pub: bytes) -> bytes:
    return Ripemd160.QuickDigest(Sha256.QuickDigest(pub))


def b58(ver: bytes, h: bytes) -> str:
    return Base58Encoder.CheckEncode(ver + h)


def addrs_for(priv_int: int):
    """Return {coin: [addresses]} for one private key."""
    pk = Secp256k1PrivateKey.FromBytes(priv_int.to_bytes(32, "big"))
    out = {}
    for comp in (True, False):
        pub = bytes(pk.PublicKey().RawCompressed().ToBytes()) if comp \
            else bytes(pk.PublicKey().RawUncompressed().ToBytes())
        h = h160(pub)
        out.setdefault("btc", []).append(b58(b"\x00", h))
        out.setdefault("bsv", []).append(b58(b"\x00", h))
        out.setdefault("btg", []).append(b58(b"\x26", h))
        out.setdefault("doge", []).append(b58(b"\x1e", h))
        out.setdefault("bch", []).append(b58(b"\x00", h))
        try:
            out.setdefault("bch_cash", []).append(
                BchBech32Encoder.Encode("bitcoincash", b"\x00", h))
        except Exception:
            pass
    return out


def load_keys():
    keys = []  # (key_int, source)
    files = [
        os.path.join(SRC, "simple_privkey",
                     "simple_victim_keys_simple_raw_secp256k1_hex_sorted.txt"),
        os.path.join(SRC, "brainwallet", "direct_others",
                     "brainwallet_victim_keys_brainwallet_other_raw_secp256k1_hex_sorted.txt"),
    ]
    for f in files:
        if not os.path.exists(f):
            continue
        with open(f, errors="replace") as fh:
            for ln in fh:
                s = ln.strip()
                if not s:
                    continue
                try:
                    keys.append((int(s, 16), os.path.basename(f)))
                except ValueError:
                    pass
    return keys


def load_funded():
    """coin -> {address: balance}."""
    funded = {}
    for coin in ("btc", "bch", "bsv", "btg", "doge"):
        f = os.path.join(BASE, coin + "_bal.json")
        if not os.path.exists(f):
            continue
        try:
            d = json.load(open(f))
        except Exception:
            continue
        nz = {a: v for a, v in d.items()
              if isinstance(v, (int, float)) and v > 0}
        funded[coin] = nz
    return funded


def main():
    keys = load_keys()
    funded = load_funded()
    print("published keys:", len(keys))
    for c, d in funded.items():
        print("funded %-4s addresses: %d" % (c, len(d)))
    print("--- scanning ---")
    hits = 0
    alladdr = {}
    for ki, src in keys:
        a = addrs_for(ki)
        for coin, lst in a.items():
            base_coin = "bch" if coin == "bch_cash" else coin
            for addr in lst:
                bal = funded.get(coin, {}).get(addr)
                if bal is None and coin == "bch":
                    bal = funded.get("bch", {}).get(addr)
                alladdr.setdefault(addr, []).append((ki, src, coin))
                if bal:
                    hits += 1
                    print("FUNDED %s %s bal=%s key=%064x src=%s" %
                          (coin, addr, bal, ki, src))
    if not hits:
        print("no funded published key found")
    # Save the mapping so a later balance refresh can be re-intersected.
    with open(os.path.join(BASE, "published_key_addrs.json"), "w") as f:
        json.dump({a: [{"key": "%064x" % ki, "src": s, "coin": c}
                       for ki, s, c in v]
                   for a, v in alladdr.items()}, f)


if __name__ == "__main__":
    main()
