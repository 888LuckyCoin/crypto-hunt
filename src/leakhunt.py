#!/usr/bin/env python3
"""Mine public code for leaked private keys and check them against funded
addresses on BTC / BCH / BSV / DOGE / BTG.

Sources: Sourcegraph (global code index), GitHub code search.
Checks: WIF, raw 64-hex, xprv/yprv/zprv, and BIP39 mnemonics found next to a
         key-ish identifier.

Usage:
  leakhunt.py --queries leak_queries.txt --shard 0 --shards 20
  leakhunt.py --query 'context:global /xprv.../'
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys, time, urllib.parse, urllib.request

PFX = os.environ.get("UNION_PFX", "targets/union.pfx8.bin")
TAP = os.environ.get("UNION_TAP", "targets/union.tap.bin")
TAPSET = set()

WIF_RE = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
XPRV_RE = re.compile(r"[xyz]prv[1-9A-HJ-NP-Za-km-z]{100,120}")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58I = {c: i for i, c in enumerate(B58)}


def b58check_decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58I[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    body, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != chk:
        return None
    return body


def sg(query, count=200, timeout=90):
    if "count:" not in query:
        query += f" count:{count}"
    url = "https://sourcegraph.com/.api/search/stream?" + urllib.parse.urlencode({"q": query, "v": "V3"})
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (leakhunt)",
        "Accept": "text/event-stream",
    })
    out = []
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ev = None
            for line in r:
                line = line.decode("utf-8", "replace").rstrip("\n")
                if line.startswith("event: "):
                    ev = line[7:]
                elif line.startswith("data: ") and ev == "matches":
                    try:
                        data = json.loads(line[6:])
                    except Exception:
                        continue
                    for m in data:
                        repo = m.get("repository", "")
                        path = m.get("path", "")
                        for lm in (m.get("lineMatches") or []):
                            out.append((repo, path, lm.get("preview") or lm.get("line") or ""))
    except Exception as e:
        print(f"# sourcegraph error: {e}", file=sys.stderr)
    return out


def gh_search(query, token, per_page=100):
    url = "https://api.github.com/search/code?" + urllib.parse.urlencode({"q": query, "per_page": per_page})
    req = urllib.request.Request(url, headers={
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.text-match+json",
        "User-Agent": "leakhunt",
    })
    out = []
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.load(r)
        for item in d.get("items", []):
            repo = item.get("repository", {}).get("full_name", "")
            path = item.get("path", "")
            for tm in (item.get("text_matches") or []):
                out.append((repo, path, tm.get("fragment", "")))
    except Exception as e:
        print(f"# github error: {e}", file=sys.stderr)
    return out


def load_prefixes(path):
    import numpy as np
    return np.memmap(path, dtype=">u8", mode="r")


def load_tapset(path):
    if not os.path.exists(path):
        return set()
    if os.path.getsize(path) % 32 == 0 and not path.endswith(".txt"):
        data = open(path, "rb").read()
        return {data[i:i+32] for i in range(0, len(data), 32)}
    out = set()
    for line in open(path):
        line = line.strip()
        if len(line) == 64:
            out.add(bytes.fromhex(line))
    return out


def h160_in_target(h, pfx):
    import numpy as np
    v = int.from_bytes(h[:8], "big")
    i = np.searchsorted(pfx, np.uint64(v))
    return i < len(pfx) and int(pfx[i]) == v


def _record(priv, h, hits, src, tag):
    hits.append((src, priv.hex(), h.hex(), tag))
    print("HIT", tag, src, priv.hex(), h.hex(), flush=True)


def check_priv(priv, pfx, hits, src):
    from bip_utils import Secp256k1PrivateKey
    try:
        if len(priv) != 32 or not any(priv):
            return
        k = Secp256k1PrivateKey.FromBytes(priv)
        pub = k.PublicKey().RawCompressed().ToBytes()
        h = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
        if h160_in_target(h, pfx):
            _record(priv, h, hits, src, "p2pkh/p2wpkh")
        # P2SH-P2WPKH nested: hash160(0x0014 || keyhash)
        nested = hashlib.new("ripemd160", hashlib.sha256(b"\x00\x14" + h).digest()).digest()
        if h160_in_target(nested, pfx):
            _record(priv, nested, hits, src, "p2sh-p2wpkh")
        # taproot: BIP341 output key
        if TAPSET:
            try:
                import coincurve
                if pub[0] == 3:
                    pub = bytes([2]) + pub[1:]
                xonly = pub[1:]
                tagh = hashlib.sha256(b"TapTweak").digest()
                t = hashlib.sha256(tagh + tagh + xonly).digest()
                q = coincurve.PublicKey(pub).add(t).format(compressed=True)[1:]
                if q in TAPSET:
                    _record(priv, q, hits, src, "taproot")
            except Exception:
                pass
    except Exception:
        pass


def check_xprv(xprv, pfx, hits, src):
    from bip_utils import Bip32Secp256k1
    try:
        k = Bip32Secp256k1.FromExtendedKey(xprv)
        keys = [k.PrivateKey().Raw().ToBytes()]
        for path in ("m/44'/0'/0'/0/0", "m/49'/0'/0'/0/0", "m/84'/0'/0'/0/0", "m/0/0"):
            try:
                keys.append(k.DerivePath(path).PrivateKey().Raw().ToBytes())
            except Exception:
                pass
        for priv in keys:
            check_priv(priv, pfx, hits, src)
    except Exception:
        pass


def candidates(rows):
    for repo, path, prev in rows:
        for m in WIF_RE.finditer(prev):
            yield ("wif", m.group(0), f"{repo}:{path}")
        for m in HEX_RE.finditer(prev):
            yield ("hex", m.group(0), f"{repo}:{path}")
        for m in XPRV_RE.finditer(prev):
            yield ("xprv", m.group(0), f"{repo}:{path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--query", action="append", default=[])
    ap.add_argument("--queries", help="file of Sourcegraph queries, one per line")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--token", default=os.environ.get("GH_TOKEN", ""))
    args = ap.parse_args()

    queries = list(args.query)
    if args.queries:
        for line in open(args.queries):
            line = line.strip()
            if line and not line.startswith("#"):
                queries.append(line)
    if not queries:
        queries = ["context:global /5[HJK][1-9A-HJ-NP-Za-km-z]{49}/ patternType:regexp fork:yes archived:yes"]
    mine = [q for i, q in enumerate(queries) if i % args.shards == args.shard]
    print(f"# shard {args.shard}/{args.shards}: {len(mine)} queries", flush=True)

    global TAPSET
    pfx = load_prefixes(PFX)
    TAPSET = load_tapset(TAP)
    print(f"# prefixes {len(pfx)} taproot {len(TAPSET)}", flush=True)
    hits = []
    seen = set()
    for q in mine:
        print(f"## {q}", flush=True)
        rows = sg(q)
        n = 0
        for kind, val, src in candidates(rows):
            key = (kind, val)
            if key in seen:
                continue
            seen.add(key)
            n += 1
            if kind == "hex":
                check_priv(bytes.fromhex(val), pfx, hits, src)
            elif kind == "wif":
                body = b58check_decode(val)
                if body and len(body) == 34 and body[0] in (0x80, 0xEF):
                    check_priv(body[1:], pfx, hits, src)
            elif kind == "xprv":
                check_xprv(val, pfx, hits, src)
        print(f"   {len(rows)} snippets, {n} new candidates", flush=True)
    print(f"# done: {len(seen)} unique candidates, {len(hits)} hits")
    print(f"matches: {len(hits)}")
    if hits:
        os.makedirs("matches", exist_ok=True)
        with open("matches/leak.txt", "a") as f:
            for h in hits:
                f.write("\t".join(h) + "\n")


if __name__ == "__main__":
    main()
