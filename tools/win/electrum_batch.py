#!/usr/bin/env python3
"""Batch Electrum balance lookups.

Usage:
  electrum_batch.py <coin> <address-file> <out-json> [batch]
coin: btc | bch | doge | btg
"""
import json, socket, ssl, sys, hashlib, time, os

SERVERS = {
    "btc": [("fortress.qtornado.com", 50002), ("electrum.emzy.de", 50002),
            ("electrum.blockstream.info", 50002)],
    "bch": [("bch.imaginary.cash", 50002), ("electroncash.dk", 50002),
            ("bch.loping.net", 50002)],
    "doge": [("electrum.dogechain.info", 50002), ("doge.aftrek.org", 50002)],
    "btg": [("electrumx-us.btgofficial.org", 50002), ("btg.electrumx.run", 50002)],
}
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def script_of(addr, coin):
    a = addr.strip()
    if not a:
        return None
    low = a.lower()
    # bech32 / bech32m
    if "1" in low and low.split("1", 1)[0] in ("bc", "btg", "tb"):
        hrp, data = low.split("1", 1)
        CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        vals = [CH.index(c) for c in data if c in CH]
        if len(vals) < 7:
            return None
        vals = vals[:-6]
        ver = vals[0]
        acc = 0; bits = 0; prog = []
        for v in vals[1:]:
            acc = (acc << 5) | v; bits += 5
            while bits >= 8:
                bits -= 8; prog.append((acc >> bits) & 0xFF)
        p = bytes(prog)
        if ver == 0 and len(p) == 20:
            return b"\x00\x14" + p
        if ver == 1 and len(p) == 32:
            return b"\x51\x20" + p
        return None
    # cashaddr
    if ":" in a or (len(a) == 42 and a[0] in "qp"):
        try:
            import bip_utils as b
            full = a if ":" in a else "bitcoincash:" + a
            try:
                h = b.BchP2PKHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x00")
                return b"\x76\xa9\x14" + h + b"\x88\xac"
            except Exception:
                h = b.BchP2SHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x05")
                return b"\xa9\x14" + h + b"\x87"
        except Exception:
            return None
    try:
        raw = b58decode(a)
    except Exception:
        return None
    if len(raw) != 25:
        return None
    ver, h = raw[0], raw[1:21]
    if coin == "doge":
        if ver == 0x1e:
            return b"\x76\xa9\x14" + h + b"\x88\xac"
        if ver == 0x16:
            return b"\xa9\x14" + h + b"\x87"
        return None
    if coin == "btg":
        if ver == 0x26:
            return b"\x76\xa9\x14" + h + b"\x88\xac"
        if ver == 0x17:
            return b"\xa9\x14" + h + b"\x87"
        return None
    if ver == 0x00:
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    if ver == 0x05:
        return b"\xa9\x14" + h + b"\x87"
    return None


def scripthash(script):
    return hashlib.sha256(script).digest()[::-1].hex()


class Client:
    def __init__(self, host, port):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.raw = socket.create_connection((host, port), timeout=30)
        self.s = ctx.wrap_socket(self.raw, server_hostname=host)
        self.f = self.s.makefile("rwb")
        self.rpc({"id": 1, "method": "server.version",
                  "params": ["milksad-live", "1.4"]})

    def rpc(self, req):
        self.f.write(json.dumps(req).encode() + b"\n")
        self.f.flush()
        line = self.f.readline()
        if not line:
            raise IOError("closed")
        return json.loads(line)

    def batch(self, reqs):
        self.f.write(json.dumps(reqs).encode() + b"\n")
        self.f.flush()
        line = self.f.readline()
        if not line:
            raise IOError("closed")
        return json.loads(line)

    def close(self):
        try:
            self.f.close(); self.s.close()
        except Exception:
            pass


def main():
    import threading
    coin, infile, outfile = sys.argv[1:4]
    bs = int(sys.argv[4]) if len(sys.argv) > 4 else 500
    workers = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    addrs = [l.strip() for l in open(infile, errors="replace") if l.strip()]
    seen = set(); items = []
    for a in addrs:
        if a in seen:
            continue
        seen.add(a)
        sc = script_of(a, coin)
        if sc:
            items.append((a, scripthash(sc)))
    print("addresses", len(addrs), "unique", len(seen), "usable", len(items), flush=True)
    out = {}
    if os.path.exists(outfile):
        try:
            out = json.load(open(outfile))
        except Exception:
            out = {}
    # negative values are failed/unknown chunks: retry them
    out = {a: b for a, b in out.items() if isinstance(b, int) and b >= 0}
    print("todo", len(items) - len(out), flush=True)

    lock = threading.Lock()

    def checkpoint():
        tmp = outfile + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f, indent=0)
        os.replace(tmp, outfile)

    def worker(host, port, part):
        c = None
        since = 0
        for chunk in part:
            reqs = [{"id": j, "method": "blockchain.scripthash.get_balance",
                     "params": [sh]} for j, (a, sh) in enumerate(chunk)]
            res = None
            for _try in range(3):
                try:
                    if c is None:
                        c = Client(host, port)
                    res = c.batch(reqs)
                    break
                except Exception as e:
                    print("batch err", type(e).__name__, e, "reconnect", flush=True)
                    try:
                        c.close()
                    except Exception:
                        pass
                    c = None
            if res is None:
                continue
            if isinstance(res, dict):
                res = [res]
            # Electrum batch replies are NOT ordered: map by request id.
            upd = {}
            for r in res:
                try:
                    j = int(r["id"])
                    a, sh = chunk[j]
                    upd[a] = (int(r["result"].get("confirmed", 0)) +
                              int(r["result"].get("unconfirmed", 0)))
                except Exception:
                    continue
            with lock:
                out.update(upd)
                since += len(upd)
                if since >= 2000:
                    checkpoint(); since = 0
                    print("progress", len(out), "/", len(items), flush=True)
        if c:
            c.close()

    def run_pass(host, port, work, nworkers):
        chunks = [work[i:i + bs] for i in range(0, len(work), bs)]
        parts = [chunks[i::nworkers] for i in range(nworkers)]
        ths = [threading.Thread(target=worker, args=(host, port, p), daemon=True)
               for p in parts if p]
        for t in ths:
            t.start()
        for t in ths:
            t.join()

    last_err = None
    for host, port in SERVERS[coin]:
        try:
            probe = Client(host, port)
            probe.close()
            print("connected", host, "workers", workers, flush=True)
            run_pass(host, port, [(a, sh) for a, sh in items if a not in out], workers)
            last_err = None
            break
        except Exception as e:
            last_err = e
            print("server err", host, e, flush=True)

    # Fill holes left by server timeouts before declaring the set done.
    for rnd in range(4):
        left = [(a, sh) for a, sh in items if a not in out]
        if not left:
            break
        print("retry", rnd, "left", len(left), flush=True)
        host, port = SERVERS[coin][0]
        try:
            run_pass(host, port, left, min(workers, 4))
        except Exception as e:
            print("retry err", e, flush=True)

    checkpoint()
    funded = {a: b for a, b in out.items() if b > 0}
    print("done checked", len(out), "funded", len(funded), "last_err", last_err, flush=True)
    for a, b in sorted(funded.items(), key=lambda kv: -kv[1])[:50]:
        print("FUNDED", a, b, flush=True)


if __name__ == "__main__":
    main()
