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

`phpco1` (offset-0 key) is 100 % done and recovered 7,158 seeds, but the live
money sits at **offsets 1–15** of seeds whose offset-0 address was never a
victim. Regenerating all 16 keys for the 7,158 known seeds recovered 46 more
BTG dust keys (0.00298 BTG) but none of the BSV ones.

**`phpco16` (all 16 keys per seed) is now the top task**, full 2^32 sweep,
~7 h at 20 runners. It recovers every one of the 164 live addresses.

## What is running

### GitHub Actions (20 concurrent runners)
- `phpco16` + `victim_phpold.pfx8`: full seed space, all 16 keys/seed —
  targets the $1.75 BSV + $0.034 BTG pool.
- `twmk` eb=256/32/16 tail (low value, fills spare slots).

### PC (4 cores)
- Three `bigcrack.py` workers matching **80,373,646 currently-funded BTC
  address prefixes** (`union_full.pfx8`) against crackstation-human-only
  (2 shards), rockyou, gutenberg phrases and the 394k brainwallet list.

### Fork-leftover scan (Milk Sad, all patterns)
- 295,238 unique victim hash160s checked live on BTG (done: 0.1436 BTG
  funded), BCH (0), DOGE (0), BSV (in progress, 1 dust so far). Fork money
  concentrates in the PHPCoinAddress and Trust Wallet sets.

### Watchers
- `watchdog.py` owns `feed.py`, runs the funded-key detector every 60 s,
  `tw_watch.py` (instant sweep of known live keys), and the 10-minute
  aggregate / sweep / status / publish cycle.

## Next

1. Finish `phpco16` → recover the 14 BSV + 150 BTG keys, sweep, verify.
2. Check every hit with `balance.py` across all five chains before publishing.
3. Keep the brainwallet cracker running against the live-funded prefix set.
