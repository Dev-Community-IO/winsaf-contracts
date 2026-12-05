# Changelog

All notable changes to the **winsaf** CosmWasm contract are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- Code 25 (mainnet, 2026-12-05): ticket sales stop at `closes_at`, and a round
  binds the first drand beacon published after `closes_at + 180 s`
  (`DRAND_BEACON_DELAY_SECONDS`). drand genesis, period and the rollover flag
  can no longer change while a round is open. This closes a buy-after-beacon
  exploit used on SAF rounds 121-138 and USDC round 49.
- `migrate` can void listed winning tickets that were minted after sales
  closed (`void_tickets`, `void_to_treasury`). The SAF migration voided 56
  tickets (8,062.43 SAF) into the round 139 pool.

### Added

- Open-source repository bootstrap (CI, issue templates, docs)
- Consolidated single-contract architecture (lottery + treasury + referral + randomness)

## [0.1.0] - 2026-07-02

### Added

- Initial public release of the `winsaf` contract
- Fund split: 7500 / 1000 / 1500 bps (prize / referral / treasury)
- Randomness modes: drand (BLS verify), commit-reveal, mock (dev)
- Permissionless `CloseRound` and `Draw`
- Pull-based `ClaimReward` and `ClaimReferral`
- Admin: `Pause`, `SetConfig`, `WithdrawTreasury`, `migrate`
- Testnet deployment on `safro-testnet-1` (code ID 142)

[Unreleased]: https://github.com/Dev-Community-IO/winsaf-contracts/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Dev-Community-IO/winsaf-contracts/releases/tag/v0.1.0
