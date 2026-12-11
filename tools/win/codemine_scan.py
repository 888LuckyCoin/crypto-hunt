#!/usr/bin/env python3
"""Derive all-coin addresses for keys extracted from the GitHub code corpus,
write per-coin address lists, then let electrum_batch check live balances.

Usage: codemine_scan.py [keys-file]
"""
import os, sys, hashlib
ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa: E402
import bip_utils as b  # noqa: E402

OUT = os.path.join(ROOT, "hunt", "win", "codemine_x")
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def b58(ver, h):
    return b.Base58Encoder.CheckEncode(ver + h)


def h160(data):
    return b.Hash160.QuickDigest(data)


def addr_forms(raw):
    """Return dict coin -> [addresses] for one 32-byte key."""
    priv = b.Secp256k1PrivateKey.FromBytes(raw)
    pub_c = priv.PublicKey().RawCompressed().ToBytes()
    pub_u = priv.PublicKey().RawUncompressed().ToBytes()
    out = {"btc": [], "bch": [], "bsv": [], "btg": [], "doge": []}
    hc, hu = h160(pub_c), h160(pub_u)
    # BTC
    out["btc"].append(b58(b"\x00", hc))
    out["btc"].append(b58(b"\x00", hu))
    out["btc"].append(b58(b"\x05", h160(b"\x00\x14" + hc)))       # p2sh-p2wpkh
    out["btc"].append(b.SegwitBech32Encoder.Encode("bc", 0, hc))
    try:
        out["btc"].append(b.P2TRAddrEncoder.EncodeKey(pub_c))
    except Exception:
        pass
    # BCH cashaddr
    out["bch"].append(b.BchBech32Encoder.Encode("bitcoincash", b"\x00", hc))
    out["bch"].append(b.BchBech32Encoder.Encode("bitcoincash", b"\x00", hu))
    out["bch"].append(b.BchBech32Encoder.Encode("bitcoincash", b"\x05", h160(b"\x00\x14" + hc)))
    # BSV (legacy base58)
    out["bsv"].append(b58(b"\x00", hc))
    out["bsv"].append(b58(b"\x00", hu))
    out["bsv"].append(b58(b"\x05", h160(b"\x00\x14" + hc)))
    # BTG
    out["btg"].append(b58(b"\x26", hc))
    out["btg"].append(b58(b"\x26", hu))
    out["btg"].append(b.SegwitBech32Encoder.Encode("btg", 0, hc))
    # DOGE
    out["doge"].append(b58(b"\x1e", hc))
    out["doge"].append(b58(b"\x1e", hu))
    return out


def main():
    keys_file = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "hunt", "win", "codemine_keys.txt")
    os.makedirs(OUT, exist_ok=True)
    keys = []
    for line in open(keys_file):
        h = line.strip().lower()
        if len(h) == 64:
            try:
                v = int(h, 16)
            except ValueError:
                continue
            if 0 < v < N:
                keys.append(bytes.fromhex(h))
    # expand xprv
    xf = keys_file + ".xprv"
    if os.path.exists(xf):
        for line in open(xf):
            x = line.strip()
            try:
                root = b.Bip32Secp256k1.FromExtendedKey(x)
            except Exception:
                continue
            for chain in (0, 1):
                for idx in range(10):
                    try:
                        keys.append(root.ChildKey(chain).ChildKey(idx).PrivateKey().Raw().ToBytes())
                    except Exception:
                        pass
    keys = list(dict.fromkeys(keys))
    print("keys", len(keys), flush=True)
    acc = {c: [] for c in ("btc", "bch", "bsv", "btg", "doge")}
    for i, raw in enumerate(keys):
        try:
            f = addr_forms(raw)
        except Exception:
            continue
        for c, a in f.items():
            acc[c].extend(a)
        if (i + 1) % 1000 == 0:
            print("derived", i + 1, flush=True)
    for c, addrs in acc.items():
        addrs = list(dict.fromkeys(addrs))
        with open(os.path.join(OUT, c + "_addrs.txt"), "w") as fh:
            fh.write("\n".join(addrs) + "\n")
        print(c, len(addrs), flush=True)


if __name__ == "__main__":
    main()
