import os, re, json

GHDIR = r"C:\opt\crypto\hunt\github\ghlogs"
seen = set()
rows = []
for rid in sorted(os.listdir(GHDIR)):
    d = os.path.join(GHDIR, rid)
    if not os.path.isdir(d):
        continue
    txt = ""
    for dp, _dn, fns in os.walk(d):
        for fn in fns:
            try:
                txt += open(os.path.join(dp, fn), errors="replace").read() + "\n"
            except Exception:
                pass
    m = re.search(r"mode=\S+ start=\d+ count=\d+(?: eb=\d+)?(?: pfx=(\S*))?", txt)
    mode = re.search(r"mode=(\S+)", txt)
    pfx = (m.group(1) if m and m.group(1) is not None else "") if m else "?"
    for ln in txt.splitlines():
        if "\t" in ln and re.search(r"\t[0-9a-fA-F]{64}\t", ln):
            s = re.sub(r"^\S+Z\s+", "", ln.strip())
            key = (rid, s)
            if key in seen:
                continue
            seen.add(key)
            rows.append((rid, mode.group(1) if mode else "?", pfx, s))

print("unique match lines:", len(rows))
from collections import Counter
c = Counter((r[1], r[2]) for r in rows)
for k, v in c.most_common():
    print("  mode=%-20s pfx=%-24s %d" % (k[0], k[1] or "(union)", v))
print("--- non-victim (pfx empty) matches ---")
for r in rows:
    if not r[2] or r[2] == "(union)":
        print(r[0], r[1], r[3])
