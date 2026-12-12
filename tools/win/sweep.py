#!/usr/bin/env python3
"""Unified multi-coin sweeper for recovered P2PKH keys.

Supports BTC, BCH, BSV, BTG, DOGE.  Builds a single transaction spending
all UTXOs of the supplied keys, signs with the correct sighash for the
chain, and optionally broadcasts.

Sighash rules:
  * BTC, DOGE  -> legacy Bitcoin sighash (SIGHASH_ALL)
  * BCH, BSV   -> BIP143 + SIGHASH_FORKID, fork id 0
  * BTG        -> BIP143 + SIGHASH_FORKID, fork id 79

Usage:
  sweep.py --coin bch --key <hex> [--key ...] --dest <addr> --broadcast
  sweep.py --coin doge --keys file.txt --dry
"""
import argparse, hashlib, json, os, sys, time, urllib.request

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "win"))
import coinlib  # noqa
import electrum_batch as eb  # noqa

SIGHASH_ALL = 0x01
SIGHASH_FORKID = 0x40

ELECTRUM = {
    "btc": [("electrum.blockstream.info", 50002), ("fortress.qtornado.com", 50002)],
    "bch": [("bch.imaginary.cash", 50002), ("electroncash.dk", 50002)],
    "btg": [("electrumx-us.btgofficial.org", 50002), ("btg.electrumx.run", 50002)],
    "doge": [("doge.aftrek.org", 50002), ("electrum.dogechain.info", 50002)],
}
WOC = "https://api.whatsonchain.com/v1/bsv/main"
BITAILS = "https://api.bitails.io"

DEFAULTS = {
    # fee sat/vB, dust skip (sat), sighash
    "btc":  dict(fee_rate=10.0, min_value=2000, sighash="legacy", fork_id=0),
    "bch":  dict(fee_rate=1.0, min_value=600, sighash="forkid", fork_id=0),
    "bsv":  dict(fee_rate=0.5, min_value=600, sighash="forkid", fork_id=0),
    "btg":  dict(fee_rate=2.0, min_value=1_000_000, sighash="forkid", fork_id=79),
    "doge": dict(fee_rate=1000.0, min_value=1_000_000, sighash="legacy", fork_id=0),
}


def sha256(b):
    return hashlib.sha256(b).digest()


def dsha(b):
    return sha256(sha256(b))


def varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    return b"\x4c" + bytes([len(data)]) + data


def legacy_sighash(version, ins, outs, idx, script_code, sighash_type):
    prev = b""
    for i, it in enumerate(ins):
        sc = script_code if i == idx else b""
        prev += (it["txid_le"] + it["vout"].to_bytes(4, "little") +
                 varint(len(sc)) + sc + it["sequence"].to_bytes(4, "little"))
    out = b""
    for o in outs:
        out += o["value"].to_bytes(8, "little") + varint(len(o["script"])) + o["script"]
    pre = (version.to_bytes(4, "little") + varint(len(ins)) + prev +
           varint(len(outs)) + out + (0).to_bytes(4, "little") +
           sighash_type.to_bytes(4, "little"))
    return dsha(pre)


def forkid_sighash(version, ins, outs, idx, script_code, amount, sighash_type, fork_id):
    hash_prevouts = dsha(b"".join(it["txid_le"] + it["vout"].to_bytes(4, "little") for it in ins))
    hash_sequence = dsha(b"".join(it["sequence"].to_bytes(4, "little") for it in ins))
    hash_outputs = dsha(b"".join(o["value"].to_bytes(8, "little") +
                                 varint(len(o["script"])) + o["script"] for o in outs))
    it = ins[idx]
    nht = sighash_type | (fork_id << 8)
    pre = (version.to_bytes(4, "little") + hash_prevouts + hash_sequence +
           it["txid_le"] + it["vout"].to_bytes(4, "little") +
           varint(len(script_code)) + script_code +
           amount.to_bytes(8, "little") + it["sequence"].to_bytes(4, "little") +
           hash_outputs + (0).to_bytes(4, "little") + nht.to_bytes(4, "little"))
    return dsha(pre)


def sign_digest(keyhex, digest):
    from ecdsa import SigningKey, SECP256k1, util
    sk = SigningKey.from_string(bytes.fromhex(keyhex), curve=SECP256k1)
    return sk.sign_digest_deterministic(digest, hashfunc=hashlib.sha256,
                                        sigencode=util.sigencode_der_canonize)


def serialize(version, ins, outs):
    b = version.to_bytes(4, "little") + varint(len(ins))
    for it in ins:
        b += it["txid_le"] + it["vout"].to_bytes(4, "little")
        b += varint(len(it["script_sig"])) + it["script_sig"]
        b += it["sequence"].to_bytes(4, "little")
    b += varint(len(outs))
    for o in outs:
        b += o["value"].to_bytes(8, "little")
        b += varint(len(o["script"])) + o["script"]
    b += (0).to_bytes(4, "little")
    return b


def electrum_utxos(coin, addr):
    if coin not in ELECTRUM:
        return None
    script = coinlib.script_pubkey(addr)
    sh = coinlib.sha256(script)[::-1].hex()
    last = None
    for host, port in ELECTRUM[coin]:
        try:
            c = eb.Client(host, port)
            r = c.rpc({"id": 1, "method": "blockchain.scripthash.listunspent", "params": [sh]})
            c.close()
            return [{"txid": u["tx_hash"], "vout": int(u["tx_pos"]), "value": int(u["value"])}
                    for u in (r.get("result") or [])]
        except Exception as e:
            last = e
    print("  utxo err %s %s: %s" % (coin, addr, last), file=sys.stderr)
    return []


def woc_utxos(addr, tries=6):
    u = "%s/address/%s/unspent" % (WOC, addr)
    last = None
    for t in range(tries):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "crypto-hunt"})
            d = json.load(urllib.request.urlopen(req, timeout=60))
            return [{"txid": x["tx_hash"], "vout": int(x["tx_pos"]), "value": int(x["value"])} for x in d]
        except Exception as e:
            last = e
            time.sleep(2 + 2 * t)
    raise last


def bitails_utxos(addr, tries=4):
    """Bitails is far more reliable than WOC for BSV (no 429 storm)."""
    u = "%s/address/%s/unspent" % (BITAILS, addr)
    last = None
    for t in range(tries):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "crypto-hunt",
                                                      "Accept": "application/json"})
            d = json.load(urllib.request.urlopen(req, timeout=60))
            return [{"txid": x["txid"], "vout": int(x["vout"]),
                     "value": int(x.get("satoshis", x.get("value", 0)))}
                    for x in d.get("unspent", [])]
        except Exception as e:
            last = e
            time.sleep(1 + t)
    raise last


def get_utxos(coin, addr):
    if coin == "bsv":
        # Do NOT swallow the error: an empty list on a rate-limited request
        # would look like "no money" and skip a real sweep.  Bitails also
        # runs in pruned mode and returns [] for old addresses, so an empty
        # result must fall through to WhatsOnChain too.
        try:
            u = bitails_utxos(addr)
            if u:
                return u
        except Exception:
            pass
        return woc_utxos(addr)
    return electrum_utxos(coin, addr)


def bitails_broadcast(rawhex, tries=3):
    """Bitails accepts {"raw": hex}; WOC 429s constantly."""
    u = BITAILS + "/tx/broadcast"
    last = None
    for t in range(tries):
        req = urllib.request.Request(
            u, method="POST", data=json.dumps({"raw": rawhex}).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "crypto-hunt",
                     "Accept": "application/json"})
        try:
            d = urllib.request.urlopen(req, timeout=90).read().decode()
            j = json.loads(d)
            if isinstance(j, str):
                return j
            for k in ("txid", "txHash", "hash"):
                if isinstance(j, dict) and j.get(k):
                    return j[k]
            err = (j.get("error") or {}).get("message", "") if isinstance(j, dict) else ""
            if "already" in d.lower() or "duplicate" in d.lower():
                return rawhex
            last = "ERR %s" % d[:300]
            if err and "already" in err.lower():
                return rawhex
        except Exception as e:
            body = ""
            try:
                body = e.read().decode()[:300]
            except Exception:
                pass
            if "already" in body.lower() or "duplicate" in body.lower():
                return rawhex
            last = "ERR %s %s" % (e, body)
        time.sleep(1 + t)
    return last


def broadcast(coin, rawhex):
    if coin == "bsv":
        # Try Bitails first (reliable), then WOC as a fallback.
        r = bitails_broadcast(rawhex)
        if r and not str(r).startswith("ERR"):
            return r
        last = r
        for t in range(5):
            req = urllib.request.Request(WOC + "/tx/raw", method="POST",
                                         data=json.dumps({"txhex": rawhex}).encode(),
                                         headers={"Content-Type": "application/json", "User-Agent": "crypto-hunt"})
            try:
                return urllib.request.urlopen(req, timeout=90).read().decode().strip().strip('"')
            except Exception as e:
                body = ""
                try:
                    body = e.read().decode()[:300]
                except Exception:
                    pass
                last = "ERR %s %s" % (e, body)
                # "already in mempool"/"txn-already-known" is success.
                if "already" in body.lower() or "txn-already" in body.lower():
                    return rawhex
                time.sleep(3 + 3 * t)
        return last
    last = None
    for host, port in ELECTRUM[coin]:
        try:
            c = eb.Client(host, port)
            r = c.rpc({"id": 1, "method": "blockchain.transaction.broadcast", "params": [rawhex]})
            c.close()
            res = r.get("result")
            if res:
                return res
            last = r.get("error") or r
        except Exception as e:
            last = e
    return "ERR %s" % last


def load_dest(coin):
    p = os.path.join(ROOT, "hunt", "win", "wallets.json")
    try:
        return json.load(open(p))[coin]["address"]
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--coin", required=True)
    ap.add_argument("--key", action="append", default=[])
    ap.add_argument("--keys")
    ap.add_argument("--dest")
    ap.add_argument("--fee-rate", type=float)
    ap.add_argument("--min-value", type=int)
    ap.add_argument("--sighash", choices=["legacy", "forkid"])
    ap.add_argument("--fork-id", type=int)
    ap.add_argument("--broadcast", action="store_true")
    ap.add_argument("--dry", action="store_true")
    args = ap.parse_args()

    coin = coinlib.norm_coin(args.coin)
    d = DEFAULTS[coin]
    fee_rate = args.fee_rate if args.fee_rate is not None else d["fee_rate"]
    min_value = args.min_value if args.min_value is not None else d["min_value"]
    sighash = args.sighash or d["sighash"]
    fork_id = args.fork_id if args.fork_id is not None else d["fork_id"]
    dest = args.dest or load_dest(coin)
    if not dest:
        print("no destination address")
        return 1

    keys = list(args.key)
    if args.keys:
        for ln in open(args.keys):
            s = ln.strip().split()[0] if ln.strip() else ""
            if len(s) == 64:
                keys.append(s)
    keys = sorted(set(k.lower() for k in keys if len(k) == 64))
    if not keys:
        print("no keys")
        return 1

    utxos = []
    for kh in keys:
        priv = coinlib.priv_from_bytes(bytes.fromhex(kh))
        pub_c, pub_u = coinlib.pubkeys(priv)
        for comp, pub in ((True, pub_c), (False, pub_u)):
            addr = coinlib.p2pkh(pub, coin, comp)
            for u in get_utxos(coin, addr):
                if u["value"] < min_value:
                    continue
                u.update({"key": kh, "addr": addr, "comp": comp, "pub": pub,
                          "script": coinlib.script_pubkey(addr)})
                utxos.append(u)
    if not utxos:
        print("no spendable UTXOs")
        return 0

    utxos.sort(key=lambda u: -u["value"])
    total = sum(u["value"] for u in utxos)
    est = 10 + 148 * len(utxos) + 34
    fee = int(max(1.0, fee_rate) * est)
    if total <= fee + 546:
        print("total %d <= fee %d + dust" % (total, fee))
        return 0

    version = 2
    ins = [{"txid_le": bytes.fromhex(u["txid"])[::-1], "vout": u["vout"],
            "sequence": 0xffffffff, "value": u["value"], "script_code": u["script"],
            "key": u["key"], "pub": u["pub"], "script_sig": b""} for u in utxos]
    outs = [{"value": total - fee, "script": coinlib.script_pubkey(dest)}]

    st = SIGHASH_ALL | (SIGHASH_FORKID if sighash == "forkid" else 0)
    for idx, it in enumerate(ins):
        if sighash == "forkid":
            digest = forkid_sighash(version, ins, outs, idx, it["script_code"],
                                    it["value"], st, fork_id)
        else:
            digest = legacy_sighash(version, ins, outs, idx, it["script_code"], st)
        sig = sign_digest(it["key"], digest) + bytes([st])
        it["script_sig"] = push(sig) + push(it["pub"])

    raw = serialize(version, ins, outs)
    txid = dsha(raw)[::-1].hex()
    print("coin %s inputs %d total %d fee %d dest %s" % (coin, len(ins), total, fee, dest))
    print("txid %s size %d" % (txid, len(raw)))
    for u in utxos:
        print("  in %s %s:%d %d" % (u["addr"], u["txid"], u["vout"], u["value"]))
    if args.dry:
        print("rawtx", raw.hex())
        return 0
    if args.broadcast:
        res = broadcast(coin, raw.hex())
        print("broadcast", res)
        return 0 if res and not str(res).startswith("ERR") else 2
    print("rawtx", raw.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
