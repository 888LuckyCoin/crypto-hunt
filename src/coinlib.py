#!/usr/bin/env python3
"""Shared helpers for multi-coin key/address work (BTC, BCH, BSV, BTG, DOGE)."""
from __future__ import annotations
import hashlib
import bip_utils as b

COINS = {
    "btc":  dict(name="Bitcoin",      p2pkh=b"\x00", p2sh=b"\x05", wif=b"\x80", hrp="bc",           segwit=True,  taproot=True,  cashaddr=None),
    "bch":  dict(name="Bitcoin Cash", p2pkh=b"\x00", p2sh=b"\x05", wif=b"\x80", hrp=None,           segwit=False, taproot=False, cashaddr="bitcoincash"),
    "bsv":  dict(name="Bitcoin SV",   p2pkh=b"\x00", p2sh=b"\x05", wif=b"\x80", hrp=None,           segwit=False, taproot=False, cashaddr=None),
    "btg":  dict(name="Bitcoin Gold", p2pkh=b"\x26", p2sh=b"\x17", wif=b"\x80", hrp="btg",          segwit=True,  taproot=False, cashaddr=None),
    "doge": dict(name="Dogecoin",     p2pkh=b"\x1e", p2sh=b"\x16", wif=b"\x9e", hrp=None,           segwit=False, taproot=False, cashaddr=None),
}
COIN_ALIASES = {
    "bitcoin": "btc", "btc": "btc",
    "bitcoincash": "bch", "bch": "bch", "cash": "bch",
    "bitcoinsv": "bsv", "bsv": "bsv",
    "bitcoingold": "btg", "btg": "btg",
    "dogecoin": "doge", "doge": "doge", "doge": "doge",
}


def norm_coin(c: str) -> str:
    k = c.lower().replace("-", "").replace("_", "")
    if k in COIN_ALIASES:
        return COIN_ALIASES[k]
    raise ValueError(f"unknown coin {c!r}")


def hash160(data: bytes) -> bytes:
    # bip_utils >= 2.x exposes QuickDigest directly on the hash class.
    try:
        return b.Ripemd160.QuickDigest(b.Sha256.QuickDigest(data))
    except AttributeError:  # older API
        return b.Ripemd160.Hasher().QuickDigest(b.Sha256.Hasher().QuickDigest(data))


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def priv_from_bytes(raw: bytes):
    return b.Secp256k1PrivateKey.FromBytes(raw)


def pubkeys(priv):
    return (priv.PublicKey().RawCompressed().ToBytes(),
            priv.PublicKey().RawUncompressed().ToBytes())


def wif(priv, coin: str, compressed: bool = True) -> str:
    c = COINS[norm_coin(coin)]
    mode = b.P2PKHPubKeyModes.COMPRESSED if compressed else b.P2PKHPubKeyModes.UNCOMPRESSED
    return b.WifEncoder.Encode(priv.Raw().ToBytes(), net_ver=c["wif"], pub_key_mode=mode)


def p2pkh(pub: bytes, coin: str, compressed: bool = True) -> str:
    mode = b.P2PKHPubKeyModes.COMPRESSED if compressed else b.P2PKHPubKeyModes.UNCOMPRESSED
    return b.P2PKHAddrEncoder.EncodeKey(pub, net_ver=COINS[norm_coin(coin)]["p2pkh"], pub_key_mode=mode)


def p2sh_p2wpkh(pub: bytes, coin: str) -> str:
    return b.P2SHAddrEncoder.EncodeKey(pub, net_ver=COINS[norm_coin(coin)]["p2sh"])


def p2wpkh(pub: bytes, coin: str) -> str:
    c = COINS[norm_coin(coin)]
    return b.P2WPKHAddrEncoder.EncodeKey(pub, hrp=c["hrp"], net_ver=b"\x00")


def p2tr(pub: bytes, coin: str) -> str:
    c = COINS[norm_coin(coin)]
    return b.P2TRAddrEncoder.EncodeKey(pub, hrp=c["hrp"])


def cashaddr(pub: bytes, coin: str) -> str:
    c = COINS[norm_coin(coin)]
    return b.BchP2PKHAddrEncoder.EncodeKey(pub, hrp=c["cashaddr"], net_ver=c["p2pkh"])


def addresses_for_pub(pub_c: bytes, pub_u: bytes, coin: str) -> dict:
    c = COINS[norm_coin(coin)]
    out = {"p2pkh": p2pkh(pub_c, coin, True), "p2pkh_uncompressed": p2pkh(pub_u, coin, False)}
    if c["segwit"]:
        out["p2sh-p2wpkh"] = p2sh_p2wpkh(pub_c, coin)
        out["p2wpkh"] = p2wpkh(pub_c, coin)
    if c["taproot"]:
        out["p2tr"] = p2tr(pub_c, coin)
    if c["cashaddr"]:
        out["cashaddr"] = cashaddr(pub_c, coin)
    return out


def plausible_coins(addr: str):
    """Coins whose address format could match this string (cheap heuristic)."""
    a = addr.strip()
    low = a.lower()
    if ":" in a and not low.startswith(("bc1", "tb1", "bcrt1", "btg1")):
        return ["bch"]
    for hrp, coin in (("bc", "btc"), ("tb", "btc"), ("bcrt", "btc"), ("btg", "btg")):
        if low.startswith(hrp + "1"):
            return [coin]
    try:
        payload = b.Base58Decoder.CheckDecode(a)
        ver = payload[0]
    except Exception:
        return list(COINS)
    out = []
    for coin, c in COINS.items():
        if ver in (c["p2pkh"][0], c["p2sh"][0]):
            out.append(coin)
    return out or list(COINS)


def decode_address(addr: str):
    """Return (kind, payload, coin_guess). kind in {p2pkh,p2sh,segwit,taproot}."""
    a = addr.strip()
    low = a.lower()
    # cashaddr (bitcoincash:...)
    if ":" in a and not low.startswith(("bc1", "tb1", "bcrt1", "btg1")):
        prefix, rest = a.split(":", 1)
        for kind, dec in (("p2pkh", b.BchP2PKHAddrDecoder), ("p2sh", b.BchP2SHAddrDecoder)):
            try:
                net = COINS["bch"]["p2pkh"] if kind == "p2pkh" else COINS["bch"]["p2sh"]
                return kind, dec.DecodeAddr(a, hrp=prefix, net_ver=net), "bch"
            except Exception:
                pass
        raise ValueError(f"unrecognised cashaddr {addr!r}")
    # bech32 / bech32m
    for hrp, coin in (("bc", "btc"), ("tb", "btc"), ("bcrt", "btc"), ("btg", "btg")):
        if low.startswith(hrp + "1"):
            ver, prog = b.SegwitBech32Decoder.Decode(hrp, a)
            kind = "taproot" if ver == 1 else "segwit"
            return kind, (ver, prog), coin
    # base58check
    payload = b.Base58Decoder.CheckDecode(a)
    ver, h = payload[0], payload[1:]
    for coin, c in COINS.items():
        if ver == c["p2pkh"][0]:
            return "p2pkh", h, coin
        if ver == c["p2sh"][0]:
            return "p2sh", h, coin
    raise ValueError(f"unknown base58 version 0x{ver:02x}")


def script_pubkey(addr: str) -> bytes:
    kind, payload, _ = decode_address(addr)
    if kind == "p2pkh":
        return b"\x76\xa9\x14" + payload + b"\x88\xac"
    if kind == "p2sh":
        return b"\xa9\x14" + payload + b"\x87"
    ver, prog = payload
    if ver == 0:
        return b"\x00" + bytes([len(prog)]) + prog
    return bytes([0x50 + ver]) + bytes([len(prog)]) + prog


def electrum_scripthash(addr: str) -> str:
    """Electrum scripthash: sha256(scriptPubKey), bytes reversed, hex."""
    return sha256(script_pubkey(addr))[::-1].hex()


if __name__ == "__main__":
    import sys
    for a in sys.argv[1:]:
        kind, payload, coin = decode_address(a)
        h = payload if isinstance(payload, bytes) else payload[1]
        print(f"{a}\t{coin}\t{kind}\t{h.hex()}\t{electrum_scripthash(a)}")
