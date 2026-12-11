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

## 🎯 RECOVERED: 12W54 (the big one)

`12W54invTqR53jsa5USySPW2BNbKtyFgoT` was a Trust Wallet MT19937 ec-new
victim whose BTC had been swept, leaving **BSV + BTG** behind. Its key was
found in the `eb=256` (2048-bit entropy) pass of the corrected `twmk` sweep.

| item | value |
|---|---|
| seed | `260757357` |
| privkey | `7770a18e64231b4b20dd78d5693149b82e122f725f9d5ef3bc9f4189c807eae7` |
| hash160 | `107794cd21654c44cff3d56eea6820ec78e168f6` |
| form | compressed |

Swept immediately (both txs in mempool, source addresses now empty):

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

Their BCH and BSV twins were checked: **0 BCH, 0 BSV**.

## Trust Wallet ec-new sweep — COMPLETE

`twmk` (MT19937 low bytes → raw BIP32 master key, no derivation, no BIP39)
honours the entropy length `eb`. The official 96-wallet victim set is:

| entropy | wallets | status |
|---|---:|---|
| 192-bit (24 B) | 92 | **all 92 recovered** |
| 2048-bit (256 B) | 2 | 1 recovered (12W54); 1 empty |
| 256-bit (32 B) | 1 | empty |
| 128-bit (16 B) | 1 | empty |

**93 of 96 keys recovered.** The 3 remaining victims
(`15KJzn…`, `1KaX3z…`, `1NFQgu…`) were verified to hold **0** on all five
chains, so the TW prize pool is exhausted. Recovered keys:
`hunt/win/RECOVERED_TW.tsv`; all 96 balances: `hunt/win/bsv96.json` +
the `tw96_h160.py` scan (only 12W54 ever funded).

## Now running — PHPCoinAddress (phpco1)

The last meaningful pool: `phpco1` offset-0 sweep of all 17,691
PHPCoinAddress victims. 178 are known funded (≈94M sat BTG + ≈23M sat BSV);
coverage is **73.8 %**, and the remaining 36 chunks (1.13e9 seeds) were just
dispatched. Known live targets inside it:

| coin | address | amount | USD |
|---|---|---:|---:|
| BSV | `1JgQjGsKBnXCbCbJFh9PUBzGyQHnReRmt9` | 0.02108600 BSV | $0.31 |
| BSV | `1NhSrFZJF2FJeNs3kXANCbQTcTQju9pmHB` | 0.01330000 BSV | $0.20 |

## What is running

### GitHub Actions (20 concurrent runners)
- `phpco1` + `victim_phpold.pfx8`: final 26.2 % of the 2^32 seed space.
- `twmk` eb=256/32/16 tail (low value, fills spare slots).

### PC (4 cores)
- Three `bigcrack.py` workers matching **80,373,646 currently-funded BTC
  address prefixes** (`union_full.pfx8`) against crackstation-human-only
  (2 shards), rockyou, gutenberg phrases and the 394k brainwallet list.

### Watchers
- `watchdog.py` owns `feed.py`, runs the funded-key detector every 60 s,
  `tw_watch.py` (instant sweep of known live keys), and the 10-minute
  aggregate / sweep / status / publish cycle.

## Next

1. Finish `phpco1` → recover the funded PHPCoinAddress seeds, sweep BSV/BTG/BCH.
2. Verify every hit with `balance.py` across all five chains before publishing.
3. Keep the brainwallet cracker running against the live-funded prefix set.
