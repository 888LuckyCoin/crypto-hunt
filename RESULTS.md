# crypto-hunt — live status

Updated 2026-12-12 (UTC). All values in **coins + live USD**, never satoshi.

## Prices (CoinGecko, live)

| coin | USD |
|---|---:|
| BTC | $46,738 |
| BCH | $190.80 |
| BSV | $14.74 |
| BTG | $0.233797 |
| DOGE | $0.047165 |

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
| BSV | `14NrMpYBv9MVAAgDNqpLX2LeKFq2YqtU6T` | 0.11735017 BSV | **$1.73** |
| BTG | `GSmeokaAzHcmznUht2WvNHdeiNMnghvFov` | 0.23525900 BTG | **$0.055** |
| BTG | `GbEbmo9unz9TEYo6MK2AH7ottRAfpS8Gmd` (collection) | 0.56334172 BTG | **$0.132** |
| | | **total** | **≈ $1.92** |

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
recovered 7,158 seeds. The 14 BSV addresses are **not** at offset 0 of any
seed, and a scan of offsets 0–511 of the 7,158 known seeds found **0 of the
14 BSV keys** (only 51 BTG dust keys, 0.0030 BTG). So the BSV keys live at
offsets ≥1 of seeds we do **not** know, i.e. the ones whose offset-0 address
was never funded.

All 14 BSV prefixes are present in `victim_phpold.pfx8`, so `phpco16` will
match them **if** their offset is ≤ 15. `phpco16` (all 16 keys/seed, full
2^32 seed space) is running with **all 20 runner slots reserved** for it
(~74 min/job, ~8 h total). The C `phpco` mode was extended to 128 keys/seed
so a follow-up `phpco64` (offsets 16–63) is ready if needed.

All 14 BSV balances re-verified live just now: **0.11873196 BSV = $1.75**,
14/14 still funded.

## What is running

### GitHub Actions (20 concurrent runners)
- `phpco16` + `victim_phpold.pfx8`: full seed space, all 16 keys/seed —
  targets the $1.75 BSV + $0.034 BTG pool.
- `twmk` eb=256/32/16 tail (low value, fills spare slots).

### PC (4 cores)
- `bigcrack.py` finished ~80M phrases (crackstation-human-only 2 shards,
  gutenberg, 394k brainwallet list) against **80,373,646 currently-funded
  BTC address prefixes** (`union_full.pfx8`): **0 hits**.
- Investigating the phpco **stream-offset** structure: victims appear at
  stream offsets well beyond the first 16 keys, so a plain `phpco16` sweep
  may not cover the whole victim set. Verifying which of the 7,158 known
  seeds reproduce the 14 funded BSV addresses at higher offsets.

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

## Next

1. Finish `phpco16` → recover the 14 BSV + 150 BTG keys, sweep, verify.
2. Check every hit with `balance.py` across all five chains before publishing.
3. Keep the brainwallet cracker running against the live-funded prefix set.
