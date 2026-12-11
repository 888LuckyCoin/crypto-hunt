#!/usr/bin/env python3
"""Instant win detector for the phpold victim sweep.

As the GitHub sweep recovers victim keys, each match reports
    seed <tag> <privkey-hex> <hash160-hex>
Compare the hash160 against the set of *known funded* fork addresses
(BTG + BSV + DOGE balance scans).  A hit means the recovered key controls
a coin that still holds funds.  Verify with balance.py and record.

Runs cheaply; safe to loop from the watchdog.
"""
import glob, json, os, re, subprocess, sys, datetime

ROOT = r"C:\opt\crypto"
HUNT = os.path.join(ROOT, "hunt")
WIN = os.path.join(HUNT, "win")
MILK = os.path.join(WIN, "milksad_x")
GH = os.path.join(HUNT, "github")
MATCHES = os.path.join(GH, "matches.txt")
STATE = os.path.join(WIN, "watch_funded_state.json")
OUT = os.path.join(WIN, "FUNDED_RECOVERED.txt")
LOG = os.path.join(WIN, "watch_funded.log")
sys.path.insert(0, os.path.join(ROOT, "tools"))

HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
HEX40 = re.compile(r"\b[0-9a-fA-F]{40}\b")
AL = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58d(s):
    n = 0
    for c in s:
        n = n * 58 + AL.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def h160_of(addr):
    try:
        raw = b58d(addr)
        return raw[1:21].hex()
    except Exception:
        return None


def log(msg):
    line = "%s %s" % (datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), msg)
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_funded():
    """hash160 -> [(coin, address, sats), ...] for every known funded fork addr."""
    m = {}
    for coin in ("btg", "bsv", "doge", "bch"):
        p = os.path.join(MILK, "%s_bal.json" % coin)
        if not os.path.exists(p):
            continue
        try:
            j = json.load(open(p))
        except Exception:
            continue
        for a, v in j.items():
            try:
                v = int(v)
            except Exception:
                continue
            if v > 0:
                h = h160_of(a)
                if h:
                    m.setdefault(h, []).append((coin, a, v))
    return m


def match_lines():
    """Yield (source, line) from matches.txt plus cached run logs."""
    seen_files = set()
    for fp in [MATCHES] + glob.glob(os.path.join(GH, "ghlogs", "*", "**", "*.txt"), recursive=True):
        if fp in seen_files or not os.path.isfile(fp):
            continue
        seen_files.add(fp)
        try:
            for ln in open(fp, errors="replace"):
                if "\t" in ln and HEX64.search(ln):
                    yield fp, ln.rstrip("\n")
        except Exception:
            continue


def verify(keyhex):
    """Derive every coin address for the key and check live balances."""
    import coinlib
    raw = bytes.fromhex(keyhex)
    n = int.from_bytes(raw, "big")
    if not (0 < n < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141):
        return []
    priv = coinlib.priv_from_bytes(raw)
    pub_c, pub_u = coinlib.pubkeys(priv)
    addrs = []
    for coin in coinlib.COINS:
        try:
            addrs.extend(coinlib.addresses_for_pub(pub_c, pub_u, coin).values())
        except Exception:
            pass
    tmp = os.path.join(WIN, "watch_verify_%s.txt" % keyhex[:12])
    with open(tmp, "w") as f:
        f.write("\n".join(sorted(set(addrs))) + "\n")
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "balance.py"),
                        "-f", tmp, "--coin", "all", "--json", "--retries", "2"],
                       capture_output=True, text=True, timeout=600)
    try:
        return json.loads(p.stdout or "[]")
    except Exception:
        return []


def main():
    os.makedirs(WIN, exist_ok=True)
    funded = load_funded()
    log("watch start funded_hash160=%d" % len(funded))
    st = {"done": []}
    if os.path.exists(STATE):
        try:
            st = json.load(open(STATE))
        except Exception:
            pass
    done = set(st.get("done", []))
    for src, ln in match_lines():
        # keep only real match lines: seed, tag, 64-hex key, 40-hex hash160
        parts = [x for x in re.split(r"[\t ]+", ln) if x]
        key = next((x.lower() for x in parts if HEX64.fullmatch(x)), None)
        h160 = next((x.lower() for x in parts if HEX40.fullmatch(x)), None)
        if not key or not h160:
            continue
        tag = key + ":" + h160
        if tag in done:
            continue
        if h160 not in funded:
            continue
        done.add(tag)
        targets = funded[h160]
        recs = verify(key)
        with open(OUT, "a", encoding="utf-8") as f:
            f.write("%s\t%s\t%s\t%s\n" % (
                datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                key, h160, json.dumps(targets)))
        log("FUNDED-CANDIDATE key=%s h160=%s targets=%s verify=%s" % (
            key, h160, targets, json.dumps(recs)[:400]))
    st["done"] = sorted(done)
    with open(STATE, "w") as f:
        json.dump(st, f, indent=1)


if __name__ == "__main__":
    main()
