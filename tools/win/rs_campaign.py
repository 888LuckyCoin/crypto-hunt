"""Drive the Randstorm (V8 3.20 / Chrome<=32 Windows) sweep on GitHub Actions.

Model: pool seeded from MWC1616 state = (rand(), rand()) after srand(p_ms);
pool XOR T0 at bytes 0..3 (script load), T1 at 4..7 (first getByte);
RC4(pool) -> key = ks[1:33] mod (n-1) + 1.

Stage parameters (all times in ms):
  s   = p, the C-runtime seed time (browser process start)
  d0  = T0 - s  (script load - process start)
  d1  = T1 - T0 (key generation - script load)
  sr  = extra rand() draws before the two MWC seed draws
  sm  = extra Math.random draws before the 128-call pool fill

Every stage is split into 20 chunks (one per runner).  Before each stage all
non-rsjs runs are cancelled so the 20 slots are free.
"""
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile

TOKEN = open(r"C:\opt\crypto\tools\win\gh_token.txt").read().strip()
BASE = "https://api.github.com/repos/888LuckyCoin/crypto-hunt"
LOG = r"C:\opt\crypto\hunt\win\rs_campaign.log"
STATE = r"C:\opt\crypto\hunt\win\rs_campaign_state.json"
HITS = r"C:\opt\crypto\hunt\win\rs_hits.jsonl"

TX = 1395042082000          # funding tx block time
FULL_BASE = 1393635661000   # README range start
FULL_END = TX               # README range end
NCHUNK = 20
MAXKEYS = 2400000000        # keys per chunk that fit in the 5.6 h timeout

# rsjs (single seed):  s \t rsjs[cu] \t key \t h160
# rsjs2 (2-D sweep):   s \t t0 \t t1 \t rsjs2[oNN][cu] \t key \t h160
# NOTE: t0/t1 are 32-bit (they wrap at 2^32), so they are 10 digits, not 13.
MATCH_RE = re.compile(
    r"(\d{13})\t(?:(\d+)\t(\d+)\t)?(rsjs2?o?\d*[cu])\t([0-9a-f]{64})\t([0-9a-f]{40})")


def log(msg):
    line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def api(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Authorization": "Bearer " + TOKEN,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "rs-campaign",
                 "Content-Type": "application/json"})
    for attempt in range(5):
        try:
            r = urllib.request.urlopen(req, timeout=40)
            b = r.read()
            return r.status, (json.loads(b) if b else {})
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                time.sleep(30 + attempt * 30)
                continue
            return "ERR", "HTTP %d %s" % (e.code, e.reason)
        except Exception as e:
            if attempt == 4:
                return "ERR", str(e)
            time.sleep(3 + attempt * 3)


def runs(status):
    out = []
    for page in range(1, 4):
        st, d = api("/actions/runs?per_page=100&status=%s&page=%d" % (status, page))
        if st == "ERR":
            return out
        rs = d.get("workflow_runs") or []
        out.extend(rs)
        if len(rs) < 100:
            break
    return out


def cancel_others():
    n = 0
    for st in ("queued", "in_progress"):
        for r in runs(st):
            if r["name"].startswith("rsjs"):
                continue
            api("/actions/runs/%d/cancel" % r["id"], "POST")
            n += 1
    return n


def dispatch(start, count, stage):
    body = {"ref": "main", "inputs": {
        "mode": "rsjs", "start": str(start), "count": str(count),
        "eb": "32", "pfx": "", "rbase": str(stage["base"]), "rtarget": "",
        "rd0max": str(stage["d0"]) if stage["d0"] else "",
        "rd1max": str(stage["d1"]) if stage["d1"] else "",
        "rt1rel": "1",
        "rskiprand": str(stage["sr"]), "rskipmath": str(stage["sm"]),
        "rsoff": str(stage.get("off", 0)),
        "rwin": str(stage.get("win", 1))}}
    return api("/actions/workflows/scan.yml/dispatches", "POST", body)


def job_log(job_id):
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None
    op = urllib.request.build_opener(NR)
    req = urllib.request.Request(
        BASE + "/actions/jobs/%d/logs" % job_id,
        headers={"Authorization": "Bearer " + TOKEN,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "rs-campaign"})
    try:
        r = op.open(req, timeout=60)
        loc, b = r.headers.get("Location"), r.read()
    except urllib.error.HTTPError as e:
        loc, b = e.headers.get("Location"), b""
    if loc:
        b = urllib.request.urlopen(urllib.request.Request(
            loc, headers={"User-Agent": "x"}), timeout=90).read()
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
        return "\n".join(z.read(n).decode("utf-8", "replace") for n in z.namelist())
    except Exception:
        return b.decode("utf-8", "replace")


def collect(rid, tag):
    st, j = api("/actions/runs/%d/jobs" % rid)
    if st == "ERR" or not j.get("jobs"):
        return 0
    jid = j["jobs"][0]["id"]
    txt = ""
    # GitHub finalises the job log a few seconds after the run completes; an
    # immediate fetch can return an empty/error body.  Retry until the setup
    # banner is present.
    for attempt in range(10):
        txt = job_log(jid)
        if "MODE:" in txt or "prefixes" in txt:
            break
        time.sleep(12)
    seen = set()
    if os.path.exists(HITS):
        for line in open(HITS, encoding="utf-8"):
            try:
                r = json.loads(line)
                seen.add((r.get("run"), r.get("key")))
            except Exception:
                pass
    n = 0
    for m in MATCH_RE.finditer(txt):
        key = m.group(5)
        if (rid, key) in seen:
            continue
        seen.add((rid, key))
        rec = {"stage": tag, "run": rid, "s": int(m.group(1)),
               "t0": int(m.group(2)) if m.group(2) else None,
               "t1": int(m.group(3)) if m.group(3) else None,
               "tag": m.group(4), "key": key, "h160": m.group(6)}
        with open(HITS, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        log("MATCH stage=%s run=%s %s" % (tag, rid, json.dumps(rec)))
        n += 1
    return n


def wait_slots_free(timeout=600):
    """The remote feeder dispatches every ~10 s, so one cancel pass is not
    enough: keep cancelling until no non-rsjs job is running."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        cancel_others()
        time.sleep(6)
        busy = [r for r in runs("in_progress") if not r["name"].startswith("rsjs")]
        if not busy:
            return True
    return False


def run_stage(stage):
    tag = stage["tag"]
    span = stage["span"]
    per = span // NCHUNK
    keys = per * (stage["d0"] + 1) * (stage["d1"] + 1)
    log("stage %s base=%d span=%d d0=%d d1=%d sr=%d sm=%d win=%d keys/chunk=%.3g est=%.1f h"
        % (tag, stage["base"], span, stage["d0"], stage["d1"], stage["sr"],
           stage["sm"], stage.get("win", 1), keys, keys / 125000.0 / 3600))
    if keys > MAXKEYS:
        log("stage %s TOO BIG for one chunk (%.3g)" % (tag, keys))
        return False

    n = cancel_others()
    log("stage %s cancelled %d non-rsjs runs" % (tag, n))
    wait_slots_free()

    expect = {}
    for i in range(NCHUNK):
        start = i * per
        cnt = per if i < NCHUNK - 1 else (span - (NCHUNK - 1) * per)
        expect[(start, cnt)] = None
    before = {r["id"] for r in runs("queued") + runs("in_progress") + runs("completed")}

    sent = 0
    for (start, cnt) in expect:
        st, d = dispatch(start, cnt, stage)
        if st == "ERR":
            log("stage %s dispatch err start=%d cnt=%d: %s" % (tag, start, cnt, d))
        else:
            sent += 1
        time.sleep(1.2)
    log("stage %s dispatched %d/%d chunks" % (tag, sent, NCHUNK))

    deadline = time.time() + 6.5 * 3600
    mine = set()
    while time.time() < deadline:
        time.sleep(60)
        # keep the remote feeder from taking back slots as chunks finish
        cancel_others()
        cur = {r["id"]: r for r in runs("queued") + runs("in_progress") + runs("completed")}
        for rid, r in cur.items():
            if rid not in before and r["name"].startswith("rsjs"):
                mine.add(rid)
        pend = [rid for rid in mine if cur.get(rid, {}).get("status") != "completed"]
        log("stage %s: runs=%d pending=%d" % (tag, len(mine), len(pend)))
        if mine and not pend:
            break

    hits = 0
    for rid in mine:
        hits += collect(rid, tag)
    log("stage %s done hits=%d" % (tag, hits))
    return True


# V8 3.20 on Windows: srand(p) at OS::SetUp.  The first Assembler created
# for the page script seeds the *isolate* private RNG (2 rand() draws), then
# the first Math.random in the page seeds the context MWC (2 more draws), so
# the pool normally starts at skiprand=2.  sr=0..4 covers a snapshot-only
# isolate that never builds an assembler and small embedder draws.
STAGES = [
    dict(tag="A0", base=FULL_BASE, span=FULL_END - FULL_BASE, d0=0, d1=0, sr=0, sm=0),
    dict(tag="A1", base=FULL_BASE, span=FULL_END - FULL_BASE, d0=0, d1=0, sr=1, sm=0),
    dict(tag="A2", base=FULL_BASE, span=FULL_END - FULL_BASE, d0=0, d1=0, sr=2, sm=0),

    # Wallet page auto-generates the key at script load (d1 ~ 0) and the
    # renderer started up to 1 s before the script ran; 6 h before the tx.
    dict(tag="C0", base=TX - 21600000, span=21600000, d0=1000, d1=0, sr=2, sm=0),
    # 10 min before the funding tx: renderer start -> script load (d0) and
    # load -> first getByte (d1) both small (auto-generating wallet page).
    dict(tag="B0", base=TX - 600000, span=600000, d0=200, d1=200, sr=2, sm=0),
    # 2 h before the tx, user clicked generate within 5 s of page load.
    dict(tag="D0", base=TX - 7200000, span=7200000, d0=0, d1=5000, sr=2, sm=0),
]


def main():
    only = sys.argv[1:] or None
    state = {"done": []}
    if os.path.exists(STATE):
        try:
            state = json.load(open(STATE))
        except Exception:
            pass
    for stage in STAGES:
        if only and stage["tag"] not in only:
            continue
        if stage["tag"] in state.get("done", []):
            continue
        ok = run_stage(stage)
        if ok:
            state.setdefault("done", []).append(stage["tag"])
            json.dump(state, open(STATE, "w"))
    log("campaign finished")


if __name__ == "__main__":
    main()
