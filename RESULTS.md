# crypto-hunt — live status

Updated 2026-12-12 (UTC). All values in **coins + live USD**, never satoshi.

## Prices (CoinGecko, live)

| coin | USD |
|---|---:|
| BTC | $46,623 |
| BCH | $189.31 |
| BSV | $14.76 |
| BTG | $0.2338 |
| DOGE | $0.0471 |

## In hand (recovered, swept, live-verified)

| coin | address | amount | USD |
|---|---|---:|---:|
| BTG | `GbEbmo9unz9TEYo6MK2AH7ottRAfpS8Gmd` (collection) | 0.56302941 BTG | **$0.13** |

Source keys (both BTG, fork leftovers of swept BTC wallets):

- `GbnaCzaCLHWWPTLawKx6iSXN7B4bEusokG` — 0.5282 BTG — key `e2e51ac7…` (seed 152747777)
- `GUNG92mAVETwbdH9eMk4hk4nHaNgCZH8Xj` — 0.0335 BTG — key `419436e5…` (seed 710319662)

Their BCH and BSV twins were checked: **0 BCH, 0 BSV**.

## Live targets (keys still being searched)

| coin | address | amount | USD |
|---|---|---:|---:|
| BSV | `12W54invTqR53jsa5USySPW2BNbKtyFgoT` | 0.11741573 BSV | $1.73 |
| BTG | `GKLzUr7sSh2N8DAs1R75s9qv6YPAvML4bL` (same hash160) | 0.23552628 BTG | $0.06 |
| BSV | `1JgQjGsKBnXCbCbJFh9PUBzGyQHnReRmt9` | 0.02108600 BSV | $0.31 |
| BSV | `1NhSrFZJF2FJeNs3kXANCbQTcTQju9pmHB` | 0.01330000 BSV | $0.20 |

**Pending total ≈ $2.30** (12W54 alone ≈ $1.79).

## Breakthrough: the Trust Wallet ec-new sweep is now correct

The Milk Sad `MT19937 → BIP32 master_key` (ec-new) range uses **one MT19937
low byte per call** as the raw BIP32 seed, with **no derivation** and **no
BIP39**.  The old `twmk` code hardcoded a 32-byte seed, but the official
96-wallet victim list is:

| entropy | wallets |
|---|---:|
| 128-bit (16 B) | 1 |
| **192-bit (24 B)** | **92** (84 compressed + 8 uncompressed) |
| 256-bit (32 B) | 1 |
| 2048-bit (256 B) | 2 |

So **92 of 96 victims — including 12W54 — are 24-byte seeds**. `src/mtbip.c`
now honours the entropy length, and every `mtlow*` flood run is redirected to
`twmk` / `victim_tw.pfx8` at `eb=24`.

Validation: **74 unique victim keys already recovered** and every one of the
first 10 sampled maps to an address in the official 96-wallet list (no
false positives). Recovered keys: `hunt/win/RECOVERED_TW.tsv`.

All recovered TW keys checked on BTC / BCH / BSV / BTG / DOGE: **no balance
yet** — the remaining value is in the victims not yet hit, chiefly 12W54.

Seed coverage of the 2^32 space: **≈73 %** and rising; full sweep expected
within ~20 minutes at 20 runners.

## What is running

### GitHub Actions (20 concurrent runners, all at `279f42c`)
- `twmk` + `victim_tw.pfx8`, `eb=24`: full 2^32 sweep of the 92 192-bit
  Trust Wallet ec-new victims (includes 12W54).
- The redirected `mtlow*` flood covers the same space from the other end;
  their union is the whole seed space.
- `phpco1` + `victim_phpold.pfx8` (56.6 %): the PHPCoinAddress victims
  (`1JgQjG…`, `1NhSrF…`), temporarily paused behind twmk.

### PC (4 cores)
- Three `bigcrack.py` workers matching **80,373,646 currently-funded BTC
  address prefixes** (`union_full.pfx8`) against crackstation-human-only
  (2 shards), rockyou, gutenberg phrases and the 394k brainwallet list.
- DOGE and BSV live-balance passes over recovered brainwallet addresses.

### Watchers
- `watchdog.py` owns `feed.py`, runs the funded-key detector every 60 s,
  `tw_watch.py` (instant sweep of 12W54 the moment its key appears), and the
  10-minute aggregate / sweep / status / publish cycle.

## Next

1. Finish the 2^32 `eb=24` sweep → recover 12W54 and sweep BSV + BTG.
2. Then `eb=256` (the two 2048-bit wallets), then `eb=16`, `eb=32`.
3. Resume `phpco1` for the two live PHPCoinAddress BSV wallets.
4. Verify every hit with `balance.py` across all five chains before publishing.
