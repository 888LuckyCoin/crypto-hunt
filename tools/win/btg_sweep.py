#!/usr/bin/env python3
"""Sweep recovered Bitcoin Gold keys to a collection address.

Builds a single transaction spending every UTXO of the supplied keys,
signs each P2PKH input with the BTG fork-id sighash (BIP143 style,
SIGHASH_ALL|SIGHASH_FORKID = 0x41; --sighash legacy for the old rule),
and optionally broadcasts through the BTG Electrum server.

Usage:
  btg_sweep.py --key <hex> [--key <hex> ...] --dest <btg-addr> [--broadcast]
  btg_sweep.py --keys <file> --dest <addr> --fee-rate 2 --dry

By default it prints the raw tx and the fee; nothing is sent unless
--broadcast is given.
"""
import argparse, hashlib, json, os, sys, time

sys.path.insert(0, r"C:\opt\crypto\tools")
sys.path.insert(0, r"C:\opt\crypto\tools\win")
import coinlib  # noqa
import electrum_batch as eb  # noqa

BTG_SERVERS = [("electrumx-us.btgofficial.org", 50002),
               ("btg.electrumx.run", 50002)]
SIGHASH_ALL = 0x01
SIGHASH_FORKID = 0x40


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


def addr_script(addr):
    raw = eb.b58decode(addr)
    ver, h = raw[0], raw[1:21]
    if ver == 0x26:
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    if ver == 0x17:
        return b"\xa9\x14" + h + b"\x87"
    raise ValueError("not a BTG address: %s" % addr)


def pubkeys_for(keyhex):
    priv = coinlib.priv_from_bytes(bytes.fromhex(keyhex))
    pub_c, pub_u = coinlib.pubkeys(priv)
    return priv, pub_c, pub_u


def sign_digest(keyhex, digest):
    from ecdsa import SigningKey, SECP256k1, util
    sk = SigningKey.from_string(bytes.fromhex(keyhex), curve=SECP256k1)
    sig = sk.sign_digest_deterministic(digest, hashfunc=hashlib.sha256,
                                       sigencode=util.sigencode_der_canonize)
    return sig


def legacy_sighash(version, ins, outs, idx, script_code, sighash_type):
    """Classic Bitcoin sighash (SIGHASH_ALL)."""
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


def forkid_sighash(version, ins, outs, idx, script_code, amount, sighash_type,
                   fork_id=79):
    """BIP143-style BTG sighash with SIGHASH_FORKID.

    BTG (BTCGPU) sets FORKID_BTG = 79 and, in SignatureHash(), does
    ``nForkHashType |= forkid << 8`` before writing the 4-byte hashtype
    into the preimage.  The signature's trailing byte stays 0x41.
    """
    hash_prevouts = dsha(b"".join(it["txid_le"] + it["vout"].to_bytes(4, "little") for it in ins))
    hash_sequence = dsha(b"".join(it["sequence"].to_bytes(4, "little") for it in ins))
    hash_outputs = dsha(b"".join(o["value"].to_bytes(8, "little") +
                                 varint(len(o["script"])) + o["script"] for o in outs))
    n_fork_hash_type = sighash_type | (fork_id << 8)
    it = ins[idx]
    pre = (version.to_bytes(4, "little") + hash_prevouts + hash_sequence +
           it["txid_le"] + it["vout"].to_bytes(4, "little") +
           varint(len(script_code)) + script_code +
           amount.to_bytes(8, "little") + it["sequence"].to_bytes(4, "little") +
           hash_outputs + (0).to_bytes(4, "little") +
           n_fork_hash_type.to_bytes(4, "little"))
    return dsha(pre)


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", action="append", default=[])
    ap.add_argument("--keys")
    ap.add_argument("--dest", required=True)
    ap.add_argument("--fee-rate", type=float, default=2.0, help="sat/vB")
    ap.add_argument("--sighash", choices=["forkid", "legacy"], default="forkid")
    ap.add_argument("--broadcast", action="store_true")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--min-value", type=int, default=1000,
                    help="skip UTXOs below this value")
    args = ap.parse_args()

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

    # gather UTXOs for both compression forms of every key
    utxos = []
    keyinfo = {}
    for kh in keys:
        priv, pub_c, pub_u = pubkeys_for(kh)
        for comp, pub in ((True, pub_c), (False, pub_u)):
            addr = coinlib.p2pkh(pub, "btg", comp)
            script = addr_script(addr)
            sh = eb.scripthash(script)
            got = None
            for host, port in BTG_SERVERS:
                try:
                    c = eb.Client(host, port)
                    r = c.rpc({"id": 1, "method": "blockchain.scripthash.listunspent",
                               "params": [sh]})
                    c.close()
                    got = r.get("result", [])
                    break
                except Exception as e:
                    print("server err", host, e)
            for u in got or []:
                if int(u["value"]) < args.min_value:
                    continue
                utxos.append({"key": kh, "addr": addr, "script": script,
                              "txid": u["tx_hash"], "vout": int(u["tx_pos"]),
                              "value": int(u["value"]), "comp": comp, "pub": pub})
                keyinfo.setdefault(kh, []).append((addr, u["tx_hash"], u["tx_pos"], u["value"]))
    if not utxos:
        print("no spendable UTXOs")
        return 0

    utxos.sort(key=lambda u: -u["value"])
    total = sum(u["value"] for u in utxos)
    # estimate size: 10 + 148*inputs + 34*outputs
    est = 10 + 148 * len(utxos) + 34 * 1
    fee = int(max(1, args.fee_rate) * est)
    if total <= fee + 546:
        print("total %d <= fee %d + dust; nothing profitable" % (total, fee))
        return 0

    version = 2
    ins = []
    for u in utxos:
        ins.append({"txid_le": bytes.fromhex(u["txid"])[::-1], "vout": u["vout"],
                    "sequence": 0xffffffff, "value": u["value"],
                    "script_code": u["script"], "key": u["key"],
                    "pub": u["pub"], "script_sig": b""})
    outs = [{"value": total - fee, "script": addr_script(args.dest)}]

    sighash_type = (SIGHASH_ALL | SIGHASH_FORKID) if args.sighash == "forkid" else SIGHASH_ALL
    for idx, it in enumerate(ins):
        if args.sighash == "forkid":
            digest = forkid_sighash(version, ins, outs, idx, it["script_code"],
                                    it["value"], sighash_type)
        else:
            digest = legacy_sighash(version, ins, outs, idx, it["script_code"],
                                    sighash_type)
        sig = sign_digest(it["key"], digest) + bytes([sighash_type])
        it["script_sig"] = push(sig) + push(it["pub"])

    raw = serialize(version, ins, outs)
    txid = dsha(raw)[::-1].hex()
    print("inputs", len(ins), "total", total, "fee", fee, "dest", args.dest)
    print("txid", txid, "size", len(raw))
    for u in utxos:
        print("  in", u["addr"], u["txid"], u["vout"], u["value"])
    print("rawtx", raw.hex())

    if args.broadcast and not args.dry:
        last = None
        for host, port in BTG_SERVERS:
            try:
                c = eb.Client(host, port)
                r = c.rpc({"id": 1, "method": "blockchain.transaction.broadcast",
                           "params": [raw.hex()]})
                c.close()
                print("broadcast", host, json.dumps(r))
                if r.get("result"):
                    return 0
                last = r
            except Exception as e:
                last = e
                print("broadcast err", host, e)
        print("broadcast failed", last)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
