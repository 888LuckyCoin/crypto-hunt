#!/usr/bin/env python3
"""Check address balances for BTC, BCH, BSV, BTG and DOGE.

Uses public APIs where available and Electrum (SSL) for BCH. BTG public
infrastructure is unreliable; Blockchair is tried first.

Examples:
  balance.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
  balance.py --coin doge DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L
  balance.py -f addresses.txt --json
"""
from __future__ import annotations
import argparse, json, socket, ssl, sys, time, urllib.request
from decimal import Decimal
import coinlib

UA = {"User-Agent": "Mozilla/5.0", "Accept": "application/json"}


def http_json(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def electrum_balance(host, scripthash, port=50002, timeout=20):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            f = s.makefile("rwb")
            f.write(json.dumps({"id": 1, "method": "server.version", "params": ["balance.py", "1.4"]}).encode() + b"\n")
            f.flush(); f.readline()
            f.write(json.dumps({"id": 2, "method": "blockchain.scripthash.get_balance",
                                "params": [scripthash]}).encode() + b"\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    raise IOError("electrum closed connection")
                msg = json.loads(line)
                if msg.get("id") == 2:
                    if "error" in msg:
                        raise IOError(msg["error"])
                    res = msg["result"]
                    return int(res.get("confirmed", 0)) + int(res.get("unconfirmed", 0))


def btc(addr):
    # Electrum first: public ElectrumX servers do not 429 like blockstream.info.
    sh = coinlib.electrum_scripthash(addr)
    last = None
    for host in ("electrum.blockstream.info", "electrum.emzy.de",
                 "electrum.bitaroo.net"):
        try:
            return electrum_balance(host, sh), f"electrum:{host}"
        except Exception as e:
            last = e
    try:
        j = http_json(f"https://blockstream.info/api/address/{addr}")
        st = j["chain_stats"]
        return int(st["funded_txo_sum"]) - int(st["spent_txo_sum"]), "blockstream"
    except Exception:
        pass
    raise IOError(f"no working BTC endpoint ({last})")


def doge(addr):
    try:
        j = http_json(f"https://dogechain.info/api/v1/address/balance/{addr}")
        return int(Decimal(str(j["balance"])) * 100_000_000), "dogechain"
    except Exception:
        j = http_json(f"https://api.blockcypher.com/v1/doge/main/addrs/{addr}/balance")
        return int(j["balance"]), "blockcypher"


def bsv(addr):
    j = http_json(f"https://api.whatsonchain.com/v1/bsv/main/address/{addr}/balance")
    return int(j.get("confirmed", 0)) + int(j.get("unconfirmed", 0)), "whatsonchain"


def bch(addr):
    sh = coinlib.electrum_scripthash(addr)
    last = None
    for host in ("bch.imaginary.cash", "bch.cyberbits.eu", "electrum.imaginary.cash"):
        try:
            return electrum_balance(host, sh), f"electrum:{host}"
        except Exception as e:
            last = e
    raise IOError(f"all BCH electrum servers failed: {last}")


def btg(addr):
    # 1) ElectrumX (the only reliable public BTG endpoint as of 2026)
    sh = coinlib.electrum_scripthash(addr)
    last = None
    for host in ("electrumx-us.btgofficial.org", "electrumx-eu.btgofficial.org"):
        try:
            return electrum_balance(host, sh), f"electrum:{host}"
        except Exception as e:
            last = e
    # 2) Blockchair (often rate limited)
    try:
        j = http_json(f"https://api.blockchair.com/bitcoin-gold/dashboards/address/{addr}?limit=1")
        return int(j["data"][addr]["address"]["balance"]), "blockchair"
    except Exception:
        pass
    raise IOError(f"no working BTG endpoint ({last})")


HANDLERS = {"btc": btc, "bch": bch, "bsv": bsv, "btg": btg, "doge": doge}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("addresses", nargs="*")
    ap.add_argument("-f", "--file")
    ap.add_argument("--coin", default="all", help="btc,bch,bsv,btg,doge,all (default all)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--retries", type=int, default=2)
    args = ap.parse_args()

    addrs = list(args.addresses)
    if args.file:
        addrs += [l.strip() for l in open(args.file) if l.strip() and not l.startswith("#")]
    if not addrs:
        addrs = [l.strip() for l in sys.stdin if l.strip()]

    all_coins = args.coin == "all"
    coins = list(coinlib.COINS) if all_coins else [coinlib.norm_coin(x) for x in args.coin.split(",")]
    out = []
    for addr in addrs:
        # With --coin all, only query chains whose address format can match.
        addr_coins = coinlib.plausible_coins(addr) if all_coins else coins
        for coin in [c for c in coins if c in addr_coins]:
            rec = {"address": addr, "coin": coin}
            for attempt in range(args.retries + 1):
                try:
                    sats, src = HANDLERS[coin](addr)
                    rec.update(balance_sat=sats, balance=sats / 1e8, source=src)
                    break
                except Exception as e:
                    rec["error"] = str(e)
                    if attempt < args.retries:
                        time.sleep(1.5)
            out.append(rec)
            if not args.json:
                if "balance" in rec:
                    print(f"{coin:5} {addr}  {rec['balance']:.8f}  ({rec['source']})")
                else:
                    print(f"{coin:5} {addr}  ERROR {rec['error']}")
    if args.json:
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
