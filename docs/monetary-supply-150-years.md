# Atho Monetary Supply Model: 150 Years

This document is the code-aligned monetary reference for Launch V1. Consensus
uses block height and integer atoms; years are explanatory estimates using a
35-second target interval and 365-day years.

## Consensus Schedule

- Genesis subsidy: 0 ATHO
- Precision: 8 decimals; 100,000,000 atoms per ATHO
- Halving interval: 1,000,000 blocks
- Finite-era rewards: 8, 4, 2, 1, 0.5, 0.25, and 0.125 ATHO
- Permanent tail: 0.0625 ATHO from height 7,000,001 onward
- Soft cap: 15.875 million ATHO
- Exact finite-era issuance through height 7,000,000: 15,875,000 ATHO
- Hard maximum supply: none; the soft cap deliberately excludes permanent tail issuance
- Premine: none

| Reward height | Subsidy | Era issuance |
| --- | ---: | ---: |
| 0 | 0 ATHO | 0 ATHO |
| 1–1,000,000 | 8 ATHO | 8,000,000 ATHO |
| 1,000,001–2,000,000 | 4 ATHO | 4,000,000 ATHO |
| 2,000,001–3,000,000 | 2 ATHO | 2,000,000 ATHO |
| 3,000,001–4,000,000 | 1 ATHO | 1,000,000 ATHO |
| 4,000,001–5,000,000 | 0.5 ATHO | 500,000 ATHO |
| 5,000,001–6,000,000 | 0.25 ATHO | 250,000 ATHO |
| 6,000,001–7,000,000 | 0.125 ATHO | 125,000 ATHO |
| 7,000,001 onward | 0.0625 ATHO | permanent |

Protocol annualization uses 2,468 whole blocks/day and 900,820 blocks/year.
The tail therefore issues 154.25 ATHO/protocol day and 56,301.25 ATHO/protocol
year. Transaction fees transfer
existing ATHO and do not increase supply.

## 150-Year Checkpoints

The following checkpoints reproduce the attached October 2026 community brief.

| Year | Modeled supply (ATHO) |
| ---: | ---: |
| 5 | 15,252,050 |
| 10 | 16,000,512.5 |
| 25 | 16,845,031.25 |
| 50 | 18,252,562.5 |
| 100 | 21,067,625 |
| 150 | 23,882,687.5 |

Supply continues to increase after year 150. The annual percentage increase
declines because the permanent absolute tail is divided by a growing supply.
Spendable circulation can be lower than scheduled issuance when coins are
lost, locked, immature, or burned.

In Atho materials, **soft cap** always means the 15.875 million
ATHO finite-era milestone—exactly 15,875,000 ATHO at height 7,000,000. It must
not be presented as a hard maximum. The permanent tail begins with the next
block, keeps absolute protocol-year issuance fixed at 56,301.25 ATHO per year,
and therefore produces a percentage inflation rate that trends toward zero but
never becomes zero under continued block production.

## Validation Rules

For candidate block height `h`, full nodes independently derive the subsidy:

```text
h == 0                          -> 0 atoms
1 <= h <= 7,000,000            -> one of seven 1,000,000-block rewards
h >= 7,000,001                 -> 6,250,000 atoms
allowed coinbase value         -> subsidy + included transaction fees
```

Coinbase overpayment by even one atom is invalid. Wallets, miners, explorers,
and exchanges must not substitute wall-clock estimates for height-based rules.

## Security and Economic Limits

A permanent tail provides a continuing base miner reward but does not guarantee
adequate proof-of-work security or stable purchasing power. Fees, coin value,
miner diversity, liquidity, adoption, and attack cost remain material. This
model is a protocol calculation, not an investment or price projection.
