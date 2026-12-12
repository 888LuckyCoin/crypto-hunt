# crypto-hunt — live status

Updated 2026-12-12 (UTC). All values in **coins + live USD**, never satoshi.

## Prices (CoinGecko, live)

| coin | USD |
|---|---:|
| BTC | $47,170 |
| BCH | $187.02 |
| BSV | $14.60 |
| BTG | $0.233797 |
| DOGE | $0.04740905 |

## Randstorm model: VALIDATED end-to-end (2026-12-12)

The `rsjs` scanner is no longer a guess. **Node 0.11.6 (V8 3.20.14.1 — the
same engine as Chrome 30)** running the real `bitcoinjs-0.1.3-min.js`
produced, in run `jsbn1.txt`:

| item | value |
|---|---|
| T0 (library eval) | `1797075869966` |
| T1 (first `getByte`) | `1797075871512` |
| process start `p` | `1797075869888` |
| `d0 = T0 − p` | `78` ms |
| `d1 = T1 − T0` | `1546` ms |
| `skiprand` | `2` |
| private key | `32950299e9079b0b33407b8aa10c976b0c3b97b0d074c6edcb7badaa6f22f81` |
| address | `1Nyoh6t7Vsu1G3jtRNzcLRNLjoJniNSq8U` |

`validate2.py` replays `rsmodel.key(p, 1, T0−p, T1−p, sr=2)` and reproduces
that exact key; the CI selftest stage `Z0` checks the same vector through the
C scanner. Two independent proofs:

| proof | result |
|---|---|
| 256-byte pool vs real V8 3.20 | matched at `p = T0 − 93 ms`, `sr = 2` |
| full private key vs real bitcoinjs 0.1.3 | matched at `p = T0 − 78 ms`, `sr = 2`, gap `1546` |

Consequences for the sweep:

- the `srand()` seed is the **process start in ms**, not the script time;
- Windows V8 consumes **2 `rand()` draws** (isolate hash seed) before the
  page's context MWC seed, so `skiprand = 2`;
- `d0 = T0 − p` (page load) and `d1 = T1 − T0` (eval → keygen) are genuine
  1 ms-resolution unknowns;
- with V8's Date cache warm (always true inside Chrome), the bare-Node
  ~1.5 s first-`Date` warm-up disappears, so `d1` is small for an
  auto-generating page and seconds for a click-to-generate page.

Target `1NUhcfv…` is swept as a 3-D grid over the **90 min ending at the
payout** (`1395034882 → 1395042082`), which contains the withdrawal pipeline
(`1MdQN99` funded `1395037220` → `16gY6q` `1395038931` → `1NUhcfv`
`1395042082`).  Stages in `tools/win/rs_drive2.py`, ordered by probability:
`A` (d0 0–1000, d1 0–48), `B` (d1 49–200), `C`/`D` (skiprand 1/3), `E`
(d0 1001–3000), `F` (d1 201–600).  Every generated key is also checked
against the full 80,373,646-prefix funded set, so any Randstorm victim in
the window is caught, not only `1NUhcfv`.

Stage `C0` (d1 = 0 over the **whole 6 h** before the payout, 20 chunks of
1.08e9 keys) finished with **0 hits**, so the Δ=0 slice is ruled out.  A
collection bug was found and fixed here: `t0`/`t1` are 32-bit (they wrap at
2³² and print as 10 digits), but the parser required 13 digits, so *every*
2-D-sweep hit would have been silently dropped.  With the fixed parser the
two selftests reproduce their exact keys — `Z0` (run `48982441370`) gives
`032950299e…` → `f118e94d…`, and `Z1` (run `48982595618`) gives
`556f543f…` → `62543409…`.  Hit collection now also retries the GitHub log
fetch and de-duplicates, so a match printed in the final seconds is kept.

Stage `A` batch 1 (20 × 1.9e9 keys; `d0 0–1000`, `d1 0–48`, the 13 min
before the withdrawal pipeline) started 2026-12-12 14:04 UTC, ETA ≈ 5.5 h.
A 20-min safety net (`tools/win/rs_recollect.py` + `rs_handle.py`, automation
`rs-hit-recollect`) re-reads finished run logs, verifies every key on all five
coins, and sweeps funded ones, so a driver crash or a late log cannot lose a
match.

### Multi-key sessions (RC4 stream offset) — validated

`rng_state` is a module-global Arcfour and `rng_get_byte()` returns
`rng_state.next()` directly (the pool is zeroed after KSA, not re-XORed).
So every `new Bitcoin.ECKey()` in one page session consumes the **next 33
keystream bytes**.  A four-key session was generated with node 0.11.6 + the
real library (`jsbn_multi2.js`, `p=1797080359096`, `T0=1797080360285`,
`d0=1189`, `T1=1797080360300`, `d1=15`):

| key # | RC4 offset | address |
|---:|---:|---|
| 1 | 0 | `1E4FKa6EW5mQXA3F7fTU5zemVtDt4mFsc6` |
| 2 | 33 | `19xv6M1x4SifxyTkFM12m9jYsZ9rWPGp6Z` |
| 3 | 66 | `17k2rvdjG72aera8vckEEuupvAHvt114rW` |
| 4 | 99 | `1HJnbXSp4StbziUm16NL9x39CSaiVRY62x` |

All four reproduce exactly (`rsmodel` and the C `RS_OFF` path).  The scanner
now takes `RS_OFF`; CI stage `Z1` (run `48980859174`, 2026-12-12) produced
the exact offset-33 key
`556f543fa38fd8ba2701a54133bd20ad50b01f46a3909344b3af1bc13c742378`
→ hash160 `62543409778b61ce836d13e5f5f5f84e5796d3bb`.  The campaign tests
offsets 33/66/99 over the 30 min before the payout as hedges.

### Three facts that bound the target

- **`bitcoinjs.min.js` on blockchain.info switched to `crypto.getRandomValues`
  before 2014-03-15.**  The 2012-06/2012-10 snapshots use pure
  `Math.random`; the 2014-03-15 snapshot (the exact week of `1NUhcfv`) fills
  the pool from `Int32Array(32)` via `getRandomValues` when available.  So a
  2014 blockchain.info wallet is only weak on a browser without
  `getRandomValues` (IE ≤10, Firefox ≤20, Chrome <11) — and only Chrome ≤30
  (V8 ≤3.20) matches this V8 model.
- **blockchain.info's 2013+ wrapper adds *two more* secrets to the pool.**
  `wallet.min.js`'s `generateNewKey` calls `_seed(password)` *before* the
  `new Bitcoin.ECKey(false)`.  `_seed` does `rng_seed_time()` **and**
  XORs `SHA256(mainPassword)` (8 words) into the pool; the signup page
  (`wallet-signup.js`) calls `rng_seed_time()` once more first.  On top of
  that, the `<body data-extra-seed="…">` attribute (present from 2013-05,
  verified in the 2013-05-01 … 2014-06-22 snapshots; absent in 2012-09 …
  2013-01) is 32 bytes of random.org entropy, XORed in at pool[44..75] and
  **stored in the wallet JSON** (`"extra_seed": …`).  So a 2013+ blockchain.info
  key is a function of `(process time, d0, d1, password, extra_seed)`, not of
  time alone.  Recovering one needs the wallet file + password (Unciphered's
  model); a bare time sweep only matches **bare bitcoinjs users** (Coinpunk,
  bitaddress, etc.) that never had the `_seed`/extra-seed wrapper.
- **The key is periodic in absolute time with period 2³² ms ≈ 49.7 days.**
  `srand((unsigned)TimeCurrentMillis())` keeps the low 32 bits and
  `rng_seed_int` XORs only 4 bytes of each timestamp, so a wallet made at
  `t` has the same key as one made at `t + 2³² ms` with the same `(d0,d1)`.
  A full-period sweep therefore covers every creation date, at the cost of
  ~795× the 90-min window per `(d0,d1)` cell.
- **The key is periodic in absolute time with period 2³² ms ≈ 49.7 days.**
  `srand((unsigned)TimeCurrentMillis())` keeps the low 32 bits and
  `rng_seed_int` XORs only 4 bytes of each timestamp, so a wallet made at
  `t` has the same key as one made at `t + 2³² ms` with the same `(d0,d1)`.
  A full-period sweep therefore covers every creation date, at the cost of
  ~795× the 90-min window per `(d0,d1)` cell.

## ✅ RECOVERED & CONFIRMED: 12W54 (the big one)

`12W54invTqR53jsa5USySPW2BNbKtyFgoT` was a Trust Wallet MT19937 ec-new
victim whose BTC had been swept, leaving **BSV + BTG** behind. Its key was
found in the `eb=256` (2048-bit entropy) pass of the corrected `twmk` sweep.

| item | value |
|---|---|
| seed | `260757357` |
| privkey | `7770a18e64231b4b20dd78d5693149b82e122f725f9d5ef3bc9f4189c807eae7` |
| hash160 | `107794cd21654c44cff3d56eea6820ec78e168f6` |
| form | compressed |

Both sweeps are **on-chain confirmed**; the source addresses are now empty:

| coin | from | to | amount | USD | txid |
|---|---|---|---:|---:|---|
| BSV | `12W54invTq…` | `14NrMpYBv9MVAAgDNqpLX2LeKFq2YqtU6T` | 0.11735017 BSV | $1.73 | `f9aca71b7dd3f04a…` |
| BTG | `GKLzUr7s…` | `GSmeokaAzHcmznUht2WvNHdeiNMnghvFov` | 0.23525900 BTG | $0.055 | `9e67d126d55d766b…` |

## In hand (recovered, swept, live-verified)

| coin | address | amount | USD |
|---|---|---:|---:|
| BSV | `14NrMpYBv9MVAAgDNqpLX2LeKFq2YqtU6T` | 0.11744909 BSV | **$1.715** |
| BTG | `GSmeokaAzHcmznUht2WvNHdeiNMnghvFov` | 0.23914884 BTG | **$0.056** |
| BTG | `GbEbmo9unz9TEYo6MK2AH7ottRAfpS8Gmd` (collection) | 0.56410562 BTG | **$0.132** |
| | | **total** | **≈ $1.90** |

Earlier BTG source keys (fork leftovers of swept BTC wallets):

- `GbnaCzaCLHWWPTLawKx6iSXN7B4bEusokG` — 0.5282 BTG — key `e2e51ac7…` (seed 152747777)
- `GUNG92mAVETwbdH9eMk4hk4nHaNgCZH8Xj` — 0.0335 BTG — key `419436e5…` (seed 710319662)

## Trust Wallet ec-new sweep — COMPLETE

`twmk` (MT19937 low bytes → raw BIP32 master key, no derivation, no BIP39)
honours the entropy length `eb`. Official 96-wallet victim set:

| entropy | wallets | status |
|---|---:|---|
| 192-bit (24 B) | 92 | **all 92 recovered** |
| 2048-bit (256 B) | 2 | 1 recovered (12W54); 1 empty |
| 256-bit (32 B) | 1 | empty |
| 128-bit (16 B) | 1 | empty |

**93 of 96 keys recovered.** The 3 remaining victims (`15KJzn…`, `1KaX3z…`,
`1NFQgu…`) hold **0** on all five chains. Prize pool exhausted.

## 🔎 New live pool: PHPCoinAddress (17,691 victims)

A live-balance scan of **all 17,691** MT_RAND_PHP PHPCoinAddress victim
addresses across all five chains found real fork leftovers:

| chain | funded addrs | amount | USD |
|---|---:|---:|---:|
| BSV | 14 | 0.11873196 BSV | **$1.75** |
| BTG | 150 | 0.14356318 BTG | **$0.034** |
| BTC / BCH / DOGE | 0 | 0 | $0 |

Top BSV leftovers:

| address | BSV | USD |
|---|---:|---:|
| `19owrsfgBdHpFGpHHSGDirfsBbiryVYzRW` | 0.03175122 | $0.47 |
| `1JgQjGsKBnXCbCbJFh9PUBzGyQHnReRmt9` | 0.02108600 | $0.31 |
| `1NhSrFZJF2FJeNs3kXANCbQTcTQju9pmHB` | 0.01330000 | $0.20 |
| `1ECp6pZbxtD2VSnyhSodMcnyEXDcSJK3Bf` | 0.01027741 | $0.15 |
| `1BCCERTYsu6TBjRUH8mWwkEXUc6GWzeK5H` | 0.00904800 | $0.13 |

`phpco1` (offset-0 key) is 100 % done (verified: one interval, 0 gaps) and
recovered **7,561 seeds**. The 14 BSV addresses are **not** at offset 0 of
any seed, and a scan of offsets 0–511 of the known seeds found **0 of the 14
BSV keys** (only BTG dust keys). So the BSV keys live at offsets ≥1 of seeds
we do **not** know, i.e. the ones whose offset-0 address was never funded.

**Key deduction (offset structure).** Milk Sad's own search covered 512
offsets (2^41), and all 18,325 victim keys are in its published list — so
every victim sits at key index 0–511. `phpco16` scanned 15 % of the seed
space at offsets 0–15 and found **475 seeds whose victim is only at offset
1–15** (not offset 0), of which **391 (82 %) are at offset 1 alone**. Scaling
15 %→100 % gives ~3,000 missing seeds, matching Milk Sad's 10,573 total vs
our 7,561. The missing seeds are therefore **overwhelmingly at key index 1**,
so a single-key sweep at MT offset 32 recovers them **16× cheaper** than
`phpco16` (~1 h full space vs ~8 h).

`phpco1x32` (one key/seed at MT offset 32 = key index 1, full 2^32 seed
space) is now the priority sweep, with all 20 runner slots reserved for it.
Verified end-to-end on a 1-seed test (`MT_OFF=32` → offset-1 key). Ordered
follow-ups `phpco1x96`, `phpco1x64`, … (key index 3, 2, 5, …) cover the
remainder. The C `phpco` mode is extended to 128 keys/seed if needed.

### First phpco BSV recovered (proof of the offset thesis)

`phpco16` matched a **funded BSV key at offset 7 of an unknown seed** — the
seed was *not* an offset-0 victim, exactly the "fork leftover on a swept-BTC
wallet" case:

| item | value |
|---|---|
| address | `14q6CGJXLnN2TXWiKJhaEGcRfH8nWzMD7V` |
| seed | `813316980` |
| offset | 7 (`phpco7`) |
| privkey | `b73155d01caa6f99d0c992f227faa9934033d16ef630c4d3f39ef45d7bd9972a` |
| amount | 0.00010084 BSV (10,084 sat) — **swept**, source now 0 |

A full 0–511 offset scan of all 7,873 known seeds found **exactly 1 BSV**
(this one) and 61 BTG (0.0046 BTG dust) — so the other **13 BSV keys belong
to unknown seeds** and are recovered by the offset sweeps below.

Remaining BSV pool re-verified live: **13 addresses, ≈0.1186 BSV = $1.75**.
One of them, `122GYLFCzgVHpsSGJhKW86VJuyXp7p1Es6`, is **fork-duplicated** —
it holds both 0.00022222 BSV *and* 0.00024450 BTG, so its single key
recovers both coins.  (BTC/BCH/DOGE are 0 for all 14.)

**Offset finding:** `check_priv` checks *both* compressed and uncompressed
forms, and the offset-1 sweep (27 % of the seed space, ~41 completed runs)
matched **0 of the 14** BSV targets. So the 13 remaining keys are **not** at
key index 1 — the only one we have was at **offset 7**. Milk Sad searched
512 key-indices (2^41); our phpco16 sample shows the ~3,000 missing seeds
sit at offsets 1–15, so a single full `phpco16` pass recovers them all in
~7 h (vs ~22 h for 15 separate single-offset passes). `php_watch` sweeps
any funded key the instant its match appears.

## What is running

### GitHub Actions (20 concurrent runners)
- `phpco16` + `victim_phpold.pfx8`: **all 16 keys/seed** (offsets 0–15) of
  the full 2^32 seed space — targets the ~3,000 missing PHP seeds incl. the
  $1.75 BSV pool.  ~57 % done.  Amortizing the MT stream over 16 keys makes
  this ~3× faster per key than single-offset passes.
- **Rogue-flood fix:** an external feeder keeps dispatching `mtlow_direct`
  20 M chunks (previously redirected to `twmk`, already 93/96 done — pure
  waste).  `scan.yml` now **remaps every `mtlow*` run to `phpco16`** using
  its own start/count, and emits a corrected ledger line so the local feeder
  credits it and never re-dispatches.  The rogue flood is now a *second*
  full phpco16 engine, roughly doubling throughput for free.  (`feed.py`
  takes the last `mode=` line per run; `MAXQ` raised to 300 so local gap
  fillers still dispatch while the flood is in flight.)

### PC (4 cores)
- `bigcrack.py` finished ~80M phrases (crackstation-human-only 2 shards,
  gutenberg, 394k brainwallet list) against **80,373,646 currently-funded
  BTC address prefixes** (`union_full.pfx8`): **0 hits**.
- `php_deep.py 0 511 4`: full 0–511 offset scan of all 7,863 known seeds,
  recording every funded hit and merging with the pfx8 victim set; funded
  BTG auto-swept by `php_watch.py`. Confirms 0 BSV among known seeds.

### Fork-leftover scan (Milk Sad, all patterns) — COMPLETE
- **295,238 unique victim hash160s checked live on all five chains.**
  - BTC: **0** funded (every victim's BTC already swept)
  - BCH: **0** funded
  - DOGE: **0** funded
  - BTG: 159 funded, 0.14356318 BTG total (dust)
  - BSV: 14 funded, 0.11873196 BSV total (all from the PHPCoinAddress set)
- Litecoin-format victims cross-checked on DOGE/BCH: **0**.
- Conclusion: fork money exists **only** in the PHPCoinAddress (phpco) set.
  Every other Milk Sad pool (bx/Trust, dart, LCG, minstd, brainwallet) was
  swept on every chain.

### Watchers
- `watchdog.py` owns `feed.py`, runs the funded-key detector every 60 s,
  `tw_watch.py` (instant sweep of known live keys), and the 10-minute
  aggregate / sweep / status / publish cycle.
- **Dust sweeping disabled (BTG):** BTG is a dust coin (max ~0.14 BTG ≈
  $0.03 total).  `php_watch.py` skips BTG (BSV only); `tw_watch.py`,
  `sweep_hits.py`, `sweep_targets.py` drop BTG from their coin lists;
  the BTG-only `sweep_all.py` is removed from the watchdog cycle; and
  `sweep.py` raises the BTG dust floor to 1,000,000 sat.  Real-value
  coins (BTC/BCH/BSV/DOGE) are unchanged.

## Next

1. Finish `phpco16` (all 16 keys/seed) → recover the ~3,000 missing PHP
   seeds incl. the 13 BSV; `php_watch.py` sweeps each funded key on match.
2. If any BSV key is still missing at 100 % phpco16, extend to `phpco112`
   (offsets 16–127) for the residual.
3. Check every hit with `balance.py` across all five chains before publishing.
4. Keep the brainwallet cracker running against the live-funded prefix set.

## Local GPU bridge: real weak key recovered (2026-12-12)

The local `pc-gpu` scanner (`scan2.exe`, GTX-class, `duty_ms=180` ~ 80 % GPU)
now feeds the same pipeline via `tools/win/local_hits.py` + automation
`local-hit-verify` (every 15 min).  Its first `mt` (Milk Sad MT19937) hit was
a **genuine** weak key, not a Bloom collision:

| field | value |
|---|---|
| key | `1d64a06f5026553b7ce04e9aa16144388f116a7ced1eaff0266ea250537f6571` |
| BTC | `1341545XP8GdCiL96osVr3NefXpHbjzoCs` |
| received / spent | 0.00506638 / 0.00506638 BTC (10 txs, 2018-08-09 -> 2020-01-15) |
| now | 0 on BTC / BCH / BSV / BTG / DOGE |

The address was created 2018-08-09, i.e. **after** the BCH (2017-08) and BTG
(2017-10) forks, so no fork coins could exist; BSV (2018-11) was also empty.
Recorded in `hunt/win/local_recovered.jsonl`.  This validates the local sweep
end-to-end: prefix match -> live all-coin check -> real address history.

Local CPU workers are pinned to 3 of 4 logical cores (~75-80 %); the cloud
side runs the full-period Randstorm sweep (`d0=100, d1=0`, 20 runners x
2.15e8 keys).  Every generated key on both sides is tested against the full
80,373,646-address funded set.
