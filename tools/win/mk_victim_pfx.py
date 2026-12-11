#!/usr/bin/env python3
"""Build per-pattern 8-byte-prefix target files from the full milksad victim
address lists (BTC + BCH + LTC).  A single sweep against all victim
hash160s recovers every weak-PRNG key for that pattern; fork balances are
then checked on the recovered keys.

Usage: mk_victim_pfx.py [pattern ...]   (default: PHPCoinAddress patterns)
"""
import glob, hashlib, os, sys

ROOT = r"C:\opt\crypto"
SRC = os.path.join(ROOT, "milksad-data")
OUT = os.path.join(ROOT, "gh", "crypto-hunt", "targets")
AL = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

PATTERNS = {
    "phpold": "MT_RAND_PHP__PHPCoinAddress_pattern",
    "phpnew": "MT19937__PHPCoinAddress_pattern",
    "tw": "MT19937__trust_wallet_pattern",
    "bx": "MT19937__bx_pattern",
    "minstd": "LCG48271_MINSTD_RAND__trezor_crypto_A_pattern",
    "minstd0": "LCG16807_MINSTD_RAND0__trezor_crypto_A_pattern",
    "bw1": "brainwallet\\direct_sha256_1_iteration",
    "bw2": "brainwallet\\direct_sha256_2_iterations",
}


def b58d(s):
    n = 0
    for ch in s:
        n = n * 58 + AL.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def addr_h160(a):
    a = a.strip()
    low = a.lower()
    try:
        if low.startswith(("bc1", "btg1")):
            import bip_utils as b
            hrp = "bc" if low.startswith("bc1") else "btg"
            _ver, prog = b.SegwitBech32Decoder.Decode(hrp, a)
            return prog if len(prog) == 20 else None
        if ":" in low or (not low.startswith(("1", "3", "m", "n", "2", "G", "D", "L")) and len(low) > 40):
            import bip_utils as b
            full = a if ":" in a else "bitcoincash:" + a
            try:
                return b.BchP2PKHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x00")
            except Exception:
                return b.BchP2SHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x05")
        raw = b58d(a)
        body = raw[:-4]
        if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != raw[-4:]:
            return None
        return body[1:21]
    except Exception:
        return None


def build(name):
    root = os.path.join(SRC, PATTERNS[name])
    hs = set()
    n = 0
    # Some Milk Sad collections are stored without a .txt suffix (e.g. the
    # trust_wallet BIP32 master_key files); include every non-doc file.
    for p in glob.glob(os.path.join(root, "**", "*"), recursive=True):
        if not os.path.isfile(p) or os.path.getsize(p) > 60_000_000:
            continue
        if p.lower().endswith((".md", ".json", ".csv", ".tsv")):
            continue
        try:
            for line in open(p, errors="replace"):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                n += 1
                h = addr_h160(s)
                if h and len(h) == 20:
                    hs.add(h)
        except Exception:
            continue
    path = os.path.join(OUT, "victim_%s.pfx8" % name)
    with open(path, "wb") as f:
        for h in sorted(hs):
            f.write(h[:8])
    print("%-8s lines=%-8d unique=%-6d -> %s" % (name, n, len(hs), os.path.basename(path)))
    return len(hs)


def main():
    names = sys.argv[1:] or ["phpold", "phpnew"]
    os.makedirs(OUT, exist_ok=True)
    for nm in names:
        if nm not in PATTERNS:
            print("unknown", nm)
            continue
        build(nm)


if __name__ == "__main__":
    main()
