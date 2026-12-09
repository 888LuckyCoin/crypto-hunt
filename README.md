# crypto-hunt

CPU scanners for the Milk Sad / CVE-2023-39910 seed space (and related
32-bit-seeded wallets), checked against a funded-address set.

The target file `targets/union.pfx8.bin.gz` holds the sorted 8-byte prefixes
of **10,246,946** currently-funded hash160s taken from the BTC, BCH and DOGE
rich lists (a legacy/P2WPKH address is `hash160(pubkey)`, so this one set also
covers BSV and BTG legacy addresses). A false positive rate of `n/2^64`
(~5e-13) means any hit is almost certainly real; it is verified exactly before
printing.

## Modes

| mode | key derivation |
|---|---|
| `direct` | privkey = 32 MT19937 bytes |
| `masterkey` | privkey = `HMAC-SHA512("Bitcoin seed", bytes)[:32]` (`bx ec-new`) |
| `bip32` | seed = 32 MT bytes → `m/44'|49'|84'/0'/0'/0/0` |
| `bip39` | MT bytes → BIP39 mnemonic → PBKDF2 → same paths |

## Run locally

```sh
make
UNION_PFX=targets/union.pfx8.bin OMP_NUM_THREADS=4 ./mtbip bip32 0 4294967296
```

## Run on GitHub Actions

```sh
gh workflow run scan.yml -f mode=bip32 -f start=0 -f count=100000000
```

Public repos get 4 vCPU runners and unlimited minutes. A 6-hour job covers
roughly 100M BIP32 seeds or 40M BIP39 seeds.
