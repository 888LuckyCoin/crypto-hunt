import os, re

GHDIR = r"C:\opt\crypto\hunt\github\ghlogs"
BASE = r"C:\opt\crypto\hunt\github"
val, real = [], []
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
    mm = re.search(r"mode=\S+ start=\d+ count=\d+(?: eb=\d+)?(?: pfx=(\S*))?", txt)
    pfx = (mm.group(1) if mm and mm.group(1) else "") if mm else ""
    mode = re.search(r"mode=(\S+)", txt)
    for ln in txt.splitlines():
        if "\t" in ln and re.search(r"\t[0-9a-fA-F]{64}\t", ln):
            s = re.sub(r"^\S+Z\s+", "", ln.strip())
            if pfx.startswith("victim"):
                val.append((rid, mode.group(1) if mode else "?", pfx, s))
            else:
                real.append((rid, mode.group(1) if mode else "?", s))
seen = set()
with open(os.path.join(BASE, "matches_validation.txt"), "w", encoding="utf-8") as f:
    for rid, mode, pfx, s in val:
        k = (pfx, s)
        if k in seen:
            continue
        seen.add(k)
        f.write("%s\t%s\t%s\n" % (pfx, rid, s))
seen = set()
with open(os.path.join(BASE, "matches.txt"), "w", encoding="utf-8") as f:
    for rid, mode, s in real:
        k = s
        if k in seen:
            continue
        seen.add(k)
        f.write("%s\t%s\n" % (rid, s))
print("validation unique:", len(seen) if False else len(val), "real:", len(real))
print("wrote", os.path.join(BASE, "matches_validation.txt"), "and matches.txt")
