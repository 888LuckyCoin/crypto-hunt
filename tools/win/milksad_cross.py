#!/usr/bin/env python3
"""Harvest every address published in milksad-data, reduce to hash160/witness
programs, and emit equivalent addresses for BTC, BCH, BSV, BTG and DOGE.

The Milk Sad data sets are the complete 'ever seen on chain' address sets for
each weak-PRNG pattern they studied.  A private key's hash160 is identical on
every UTXO chain, so an address discovered on BTC/LTC/BCH also yields the
DOGE/BSV/BTG address for the same key -- no seed re-scan required.

Outputs (under hunt/win/milksad_x/):
  summary.txt
  btc_addrs.txt bch_addrs.txt bsv_addrs.txt btg_addrs.txt doge_addrs.txt
  h160.json    {kind: [hex,...]}   (dedup, for later key matching)
"""
from __future__ import annotations
import json, os, sys, collections

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa: E402
import bip_utils as b  # noqa: E402

SRC = os.path.join(ROOT, "milksad-data")
OUT = os.path.join(ROOT, "hunt", "win", "milksad_x")


def read_lines(path):
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                a = line.strip()
                if a and not a.startswith("#"):
                    yield a
    except Exception:
        return


def harvest():
    h160 = set()      # 20-byte hash160 (p2pkh/p2sh share the space; kept apart below)
    p2pkh = set()
    p2sh = set()
    wit20 = set()
    wit32 = set()
    files = 0
    lines = 0
    bad = 0
    perdir = collections.Counter()
    for dirpath, _dirs, names in os.walk(SRC):
        if ".git" in dirpath:
            continue
        for name in names:
            if not name.lower().endswith((".txt", ".csv", "")):
                continue
            if not (name.startswith(("victim", "attacker", "canary", "observed")) or
                    "address" in name.lower()):
                continue
            path = os.path.join(dirpath, name)
            n = 0
            for a in read_lines(path):
                n += 1
                lines += 1
                try:
                    kind, payload, _coin = coinlib.decode_address(a)
                except Exception:
                    bad += 1
                    continue
                if kind == "p2pkh" and len(payload) == 20:
                    p2pkh.add(payload)
                elif kind == "p2sh" and len(payload) == 20:
                    p2sh.add(payload)
                elif kind == "segwit" and len(payload[1]) == 20:
                    wit20.add(payload[1])
                elif kind == "taproot" and len(payload[1]) == 32:
                    wit32.add(payload[1])
                else:
                    bad += 1
            if n:
                files += 1
                perdir[os.path.relpath(dirpath, SRC)] += n
    return dict(files=files, lines=lines, bad=bad,
                p2pkh=p2pkh, p2sh=p2sh, wit20=wit20, wit32=wit32,
                perdir=perdir)


def b58check(payload):
    return b.Base58Encoder.CheckEncode(payload)


def b58(ver, h):
    return b58check(ver + h)


def main():
    os.makedirs(OUT, exist_ok=True)
    d = harvest()
    print("files", d["files"], "lines", d["lines"], "bad", d["bad"], flush=True)
    print("unique p2pkh=%d p2sh=%d wit20=%d wit32=%d" % (
        len(d["p2pkh"]), len(d["p2sh"]), len(d["wit20"]), len(d["wit32"])), flush=True)

    # --- BTC ---
    btc = []
    for h in d["p2pkh"]:
        btc.append(b58(b"\x00", h))
    for h in d["p2sh"]:
        btc.append(b58(b"\x05", h))
    for w in d["wit20"]:
        btc.append(b.SegwitBech32Encoder.Encode("bc", 0, w))
    for w in d["wit32"]:
        btc.append(b.SegwitBech32Encoder.Encode("bc", 1, w))

    # --- BCH (cashaddr) ---
    bch = []
    for h in d["p2pkh"]:
        bch.append(b.BchBech32Encoder.Encode("bitcoincash", b"\x00", h))
    for h in d["p2sh"]:
        bch.append(b.BchBech32Encoder.Encode("bitcoincash", b"\x05", h))

    # --- BSV (same legacy base58 as BTC) ---
    bsv = [b58(b"\x00", h) for h in d["p2pkh"]] + [b58(b"\x05", h) for h in d["p2sh"]]

    # --- BTG ---
    btg = [b58(b"\x26", h) for h in d["p2pkh"]] + [b58(b"\x17", h) for h in d["p2sh"]]
    for w in d["wit20"]:
        btg.append(b.SegwitBech32Encoder.Encode("btg", 0, w))

    # --- DOGE ---
    doge = [b58(b"\x1e", h) for h in d["p2pkh"]] + [b58(b"\x16", h) for h in d["p2sh"]]

    out = dict(btc=btc, bch=bch, bsv=bsv, btg=btg, doge=doge)
    for coin, addrs in out.items():
        # dedup, preserve nothing
        seen = list(dict.fromkeys(addrs))
        with open(os.path.join(OUT, "%s_addrs.txt" % coin), "w", encoding="utf-8") as f:
            f.write("\n".join(seen) + "\n")
        print("%s %d" % (coin, len(seen)), flush=True)

    with open(os.path.join(OUT, "h160.json"), "w", encoding="utf-8") as f:
        json.dump(dict(
            p2pkh=sorted(h.hex() for h in d["p2pkh"]),
            p2sh=sorted(h.hex() for h in d["p2sh"]),
            wit20=sorted(h.hex() for h in d["wit20"]),
            wit32=sorted(h.hex() for h in d["wit32"]),
        ), f)
    with open(os.path.join(OUT, "summary.txt"), "w", encoding="utf-8") as f:
        f.write("files %d lines %d bad %d\n" % (d["files"], d["lines"], d["bad"]))
        f.write("unique p2pkh=%d p2sh=%d wit20=%d wit32=%d\n" % (
            len(d["p2pkh"]), len(d["p2sh"]), len(d["wit20"]), len(d["wit32"])))
        for k in sorted(d["perdir"]):
            f.write("%-80s %d\n" % (k, d["perdir"][k]))
    print("wrote", OUT, flush=True)


if __name__ == "__main__":
    main()
