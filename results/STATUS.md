# crypto-hunt — live status

Updated 2026-12-12 (UTC). All values in **coins + live USD**, never satoshi.

## Prices (CoinGecko)

| coin | USD |
|---|---:|
| BTC | $46,790 |
| BCH | $190.26 |
| BSV | $14.88 |
| BTG | $0.2338 |
| DOGE | $0.04707 |

## In hand (recovered, swept, live-verified)

| coin | address | amount | USD |
|---|---|---:|---:|
| BTG | `GbEbmo9unz9TEYo6MK2AH7ottRAfpS8Gmd` (collection) | 0.56302941 BTG | **$0.13** |

Source keys (both BTG, fork of a swept BTC wallet):

- `GbnaCzaCLHWWPTLawKx6iSXN7B4bEusokG` — 0.5282 BTG — key `e2e51ac7…` (seed 152747777)
- `GUNG92mAVETwbdH9eMk4hk4nHaNgCZH8Xj` — 0.0335 BTG — key `419436e5…` (seed 710319662)

Their BCH and BSV fork twins were checked: **0 BCH, 0 BSV** (no hidden fork money).

## Confirmed live, key still being searched (fork leftovers)

These addresses are **live-funded right now** but their private keys are not yet
recovered. They are BTC wallets that were swept, leaving the fork coins behind —
exactly the fork-leftover thesis.

| coin | address | amount | USD |
|---|---|---:|---:|
| BSV | `12W54invTqR53jsa5USySPW2BNbKtyFgoT` | 0.11741573 BSV | $1.75 |
| BTG | `GKLzUr7sSh2N8DAs1R75s9qv6YPAvML4bL` (same hash160 as 12W54) | 0.23552628 BTG | $0.055 |
| BSV | `1JgQjGsKBnXCbCbJFh9PUBzGyQHnReRmt9` | 0.02108600 BSV | $0.31 |
| BSV | `1NhSrFZJF2FJeNs3kXANCbQTcTQju9pmHB` | 0.01330000 BSV | $0.20 |

**Pending total ≈ $2.31** (12W54 alone is $1.80).

## What is running

### GitHub Actions (20 concurrent runners)
- `lcg48271A_direct` → `victim_minstd.pfx8` (4 targets, 2 recovered): **52.2 %**
  of the 2^32 seed space. Completes the remaining 2 minstd keys.
- `twmk` → `victim_tw.pfx8` (26,976 Trust Wallet victims, includes 12W54):
  the old `mtlow_direct` flood was redirected here (was scanning the useless
  *funded-BTC* set with the wrong derivation).

### PC (4 cores)
- Three `bigcrack.py` workers matching **80,373,646 currently-funded BTC
  address prefixes** (`union_full.pfx8`) against:
  - `crackstation-human-only.txt` (100 M lines, 2 shards)
  - `rockyou.txt` (14 M) + `gutenberg_phrases.txt` + `brainwallet_394k.txt`
  A match is a **live-funded brainwallet** (verified: the genesis address is in
  the set; an emptied BTC address is not).
- DOGE live-balance pass over 739,668 derived brainwallet addresses (resumes).
- BSV live-balance pass over 32,716 recovered brainwallet addresses.

## Honest scale

The whole Milk Sad vulnerable-wallet pool is small: roughly **0.94 BTG + 0.24
BSV ≈ $3.6** in total across every fork. We already hold ~$0.13 and are chasing
the rest. The `union_full` brainwallet crack is the one open-ended upside (a
single hit on a funded address is real spendable BTC).
