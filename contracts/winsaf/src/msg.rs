//! Message & response types for the consolidated WinSaf contract.
//!
//! All types derive `JsonSchema` (via `cw_serde` / `cosmwasm_schema`) so the
//! `schema` binary can emit a JSON API consumed by the CosmJS client SDK.
//!
//! The deploy script depends on [`InstantiateMsg`]'s exact shape — every
//! `Option` field has a sane default so a bare `{}`-ish instantiate works.

use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Coin, HexBinary, Uint128};
use winsaf_shared::{FundSplitBps, RoundStatus};

use crate::state::{PrizeTiers, RandomnessMode, RandomnessRequest, Ticket, VerifyMode};

// ===========================================================================
// Instantiate
// ===========================================================================

/// Instantiate parameters. Every `Option` has a sane default (see the field
/// docs); the deploy script relies on this exact layout.
#[cw_serde]
pub struct InstantiateMsg {
    /// Admin address. `None` → the instantiator (`info.sender`).
    pub admin: Option<String>,
    /// Base denom. `None` → `"usaf"`.
    pub denom: Option<String>,
    /// Ticket price. `None` → 5_000_000 usaf. Denom must equal `denom`.
    pub ticket_price: Option<Coin>,
    /// Round duration in seconds. `None` → 86400 (24h).
    pub draw_interval: Option<u64>,
    /// Numbers per ticket. `None` → 6.
    pub numbers_per_ticket: Option<u8>,
    /// Number domain upper bound. `None` → 45.
    pub number_max: Option<u8>,
    /// Revenue split. `None` → 7500/1000/1500 (must sum to 10000).
    pub split: Option<FundSplitBps>,
    /// Rollover leftover pool to next round on no jackpot winner. `None` → true.
    pub rollover_on_no_winner: Option<bool>,
    /// Randomness mechanism. `None` → `Drand` in production builds, `Mock` with
    /// the `dev-randomness` feature.
    pub randomness_mode: Option<RandomnessMode>,
    /// drand verification strategy. `None` → `Bls` in production builds, `Dev`
    /// with the `dev-randomness` feature.
    pub verify_mode: Option<VerifyMode>,
    /// drand group public key — required for drand + bls.
    pub drand_pubkey: Option<HexBinary>,
    /// drand chain hash — required for drand.
    pub drand_chain_hash: Option<String>,
    /// drand beacon genesis time (unix seconds). `None` → drand quicknet default
    /// (1692803367). Only meaningful in drand mode.
    pub drand_genesis_time: Option<u64>,
    /// drand beacon period (seconds). `None` → drand quicknet default (3).
    pub drand_period: Option<u64>,
    /// Randomness submitters (relayer / keeper). Defaults to empty (admin-only).
    #[serde(default)]
    pub authorized_submitters: Vec<String>,
    /// Referral claim floor (usaf). `None` → 0 (no floor).
    pub min_claim_usaf: Option<Uint128>,
    /// Commit-reveal reveal timeout (seconds). `None` → 3600.
    pub reveal_timeout: Option<u64>,
    /// Allow permissionless `RegisterCode`. `None`/`false` → admin-only code
    /// registration (prevents referral-code squatting).
    pub open_code_registration: Option<bool>,
    /// Optional "Must Be Won" cap. `None` → 0 (unlimited rollover). `0`
    /// disables forced rolldown. Non-zero forces jackpot down after that many
    /// dry rounds.
    pub max_dry_rounds: Option<u64>,
    /// Optional draw-schedule anchor (unix seconds). When set, rounds close on
    /// the fixed grid `anchor + k * draw_interval` so the schedule never drifts.
    /// Two instances sharing an anchor and interval draw at the same time.
    /// `None` → legacy floating schedule (`opens_at + draw_interval`).
    pub schedule_anchor: Option<u64>,
}

// ===========================================================================
// Execute
// ===========================================================================

#[cw_serde]
#[allow(clippy::large_enum_variant)]
pub enum ExecuteMsg {
    /// Buy `count` tickets for the current open round. Must send exactly
    /// `count * ticket_price` in `denom`. `numbers` (when provided) sets the
    /// picks for the FIRST ticket; remaining tickets (and all tickets when
    /// omitted) are quick-picked. `referral_code` binds/uses a referral code.
    BuyTickets {
        count: u32,
        /// Explicit picks for the first ticket; `None` = quick-pick all.
        numbers: Option<Vec<u8>>,
        /// Optional referral code identifying the buyer's referrer.
        referral_code: Option<String>,
    },

    /// Authorized-submitter-or-admin only: mint `count` operator-sponsored bonus
    /// tickets OWNED BY `owner`, flagged free, into the current open round. Backs
    /// an off-chain "redeem XP for a free ticket" feature. The caller MUST attach
    /// exactly `count * ticket_price` in `denom` (the operator sponsors the pool
    /// contribution so the user pays nothing); the full amount is added to the
    /// round pool so the granted tickets are honestly funded and can win / be
    /// claimed by `owner` like any paid ticket. `numbers` (when provided) sets the
    /// picks for the FIRST ticket; remaining tickets (and all when omitted) are
    /// quick-picked — exactly like `BuyTickets`.
    GrantBonusTicket {
        /// Beneficiary who OWNS the minted bonus tickets.
        owner: String,
        count: u32,
        /// Explicit picks for the first ticket; `None` = quick-pick all.
        numbers: Option<Vec<u8>>,
    },

    /// Admin-only: mint `count` bonus tickets OWNED BY `owner`, flagged free,
    /// into the current open round, funded from the in-contract TREASURY balance
    /// (NOT from attached funds). Backs the "redeem XP for a free ticket" feature
    /// without any external SAF float: the caller sends NO funds, `count *
    /// ticket_price` is debited from the treasury and added to the round pool so
    /// the granted tickets are honestly funded and can win / be claimed by
    /// `owner` like any paid ticket. Fails with `InsufficientTreasury` if the
    /// treasury cannot cover the grant. Rejected while the contract is paused.
    /// `numbers` (when provided) sets the picks for the FIRST ticket; the rest
    /// are quick-picked — exactly like `GrantBonusTicket`.
    GrantBonusTicketFromTreasury {
        /// Beneficiary who OWNS the minted bonus tickets.
        owner: String,
        count: u32,
        /// Explicit picks for the first ticket; `None` = quick-pick all.
        numbers: Option<Vec<u8>>,
    },

    /// Permissionless: close the current round once `closes_at` has passed.
    /// Transitions `Open → Drawing`.
    CloseRound {},

    /// Authorized-submitter-only: deliver randomness for a closed round and
    /// (once verified per mode) mark it fulfilled so it can be drawn.
    SubmitRandomness {
        round_id: u64,
        /// 32-byte beacon output (hex).
        randomness: HexBinary,
        /// drand/nois BLS signature (verified in drand mode; ignored in mock).
        signature: Option<HexBinary>,
    },

    /// Commit-reveal mode only — step 1. An authorized submitter commits to
    /// `sha256(value)` for a closed round without revealing `value`.
    CommitRandomness {
        round_id: u64,
        commitment: HexBinary,
    },

    /// Commit-reveal mode only — step 2. Reveal the pre-image `value`; the
    /// contract checks `sha256(value) == commitment` then fulfils the round.
    RevealRandomness { round_id: u64, value: HexBinary },

    /// Compute matches per ticket, fix per-tier prizes from the pool, mark
    /// winners and finalize. Consumes the round's fulfilled randomness. If no
    /// jackpot winner and rollover is enabled the leftover pool moves to the
    /// next round. Transitions `Drawing → Settled` and opens the next round.
    Draw { round_id: u64 },

    /// Recover a stuck `Drawing` round whose randomness never fulfilled.
    /// Admin may call at any time; anyone may call once
    /// `closes_at + CANCEL_GRACE_SECONDS` has passed (or, in commit-reveal, once
    /// the commitment's `reveal_deadline` has passed). Marks the round
    /// `Cancelled`, converts the retained pool into pro-rata pull-refunds for
    /// ticket buyers (claimed via `ClaimReward`), and opens the next round so the
    /// lifecycle is never permanently blocked.
    CancelRound { round_id: u64 },

    /// Pull-based prize payout (or, for a `Cancelled` round, the buyer's pro-rata
    /// refund). Only the ticket owner may claim, only if the assigned amount is
    /// non-zero and not yet claimed.
    ClaimReward { round_id: u64, ticket_id: String },

    /// Bind the caller (referee) to a referrer, once and immutably. Provide a
    /// `referrer` address and/or a `code` that resolves to one. Self-referral is
    /// rejected.
    BindReferrer {
        referrer: Option<String>,
        code: Option<String>,
    },

    /// Register a unique, case-insensitive referral `code` for the caller.
    RegisterCode { code: String },

    /// Referrer pulls their accrued, unclaimed earnings (subject to
    /// `min_claim_usaf`). Sends the full pending balance.
    ClaimReferral {},

    /// Admin-only: move `amount` usaf from the tracked treasury balance to `to`.
    WithdrawTreasury { to: String, amount: Uint128 },

    /// Admin-only: seed a round's prize pool without minting tickets. Caller
    /// attaches a non-zero amount of `denom`. If `round_id` is the current Open
    /// round, funds are added to `round.pool` immediately. If `round_id` is a
    /// future round (not yet opened), funds are escrowed and folded into that
    /// round's pool when it opens. Rejected for Drawing/Settled/Cancelled or
    /// past round ids. Tier BPS at draw are unchanged; absolute prizes scale.
    TopUpPool { round_id: u64 },

    /// Admin-only: refund escrowed `TopUpPool` funds for a future (not yet
    /// opened) round back to the admin. No-op amount fails if nothing pending.
    CancelPendingTopUp { round_id: u64 },

    /// Admin-only: update mutable config fields (any `None` field is unchanged).
    SetConfig {
        admin: Option<String>,
        ticket_price: Option<Coin>,
        draw_interval: Option<u64>,
        split: Option<FundSplitBps>,
        rollover_on_no_winner: Option<bool>,
        randomness_mode: Option<RandomnessMode>,
        verify_mode: Option<VerifyMode>,
        drand_pubkey: Option<HexBinary>,
        drand_chain_hash: Option<String>,
        drand_genesis_time: Option<u64>,
        drand_period: Option<u64>,
        min_claim_usaf: Option<Uint128>,
        /// Commit-reveal reveal timeout (seconds).
        reveal_timeout: Option<u64>,
        /// Toggle permissionless referral-code registration.
        open_code_registration: Option<bool>,
        /// Optional "Must Be Won" cap. `0` = unlimited rollover (default).
        /// Non-zero forces jackpot down after that many dry rounds.
        max_dry_rounds: Option<u64>,
        /// Set the fixed draw-schedule anchor (unix seconds). Takes effect for
        /// rounds opened AFTER this call; the open round keeps its `closes_at`.
        schedule_anchor: Option<u64>,
        /// Clear the anchor and return to the floating schedule. Ignored when
        /// `schedule_anchor` is also set in the same call.
        #[serde(default)]
        clear_schedule_anchor: bool,
        /// Submitters to ADD to the authorized set.
        add_submitters: Option<Vec<String>>,
        /// Submitters to REMOVE from the authorized set.
        remove_submitters: Option<Vec<String>>,
    },

    /// Admin-only kill switch (blocks buys).
    Pause {},
    /// Admin-only resume.
    Unpause {},
}

// ===========================================================================
// Query
// ===========================================================================

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Current protocol config.
    #[returns(crate::state::Config)]
    Config {},

    /// The round currently accepting tickets.
    #[returns(RoundResponse)]
    CurrentRound {},

    /// A specific round by id.
    #[returns(RoundResponse)]
    Round { round_id: u64 },

    /// Paginated tickets for a round, optionally filtered by owner.
    #[returns(TicketsResponse)]
    Tickets {
        round_id: u64,
        owner: Option<String>,
        start_after: Option<String>,
        limit: Option<u32>,
    },

    /// Total prize owed to `owner` across their tickets in a round, split into
    /// claimable (unclaimed) and already-claimed totals.
    #[returns(PrizeResponse)]
    Prize { round_id: u64, owner: String },

    /// The referrer a referee is bound to (if any).
    #[returns(ReferrerResponse)]
    Referrer { referee: String },

    /// Full referrer summary: pending + lifetime aggregates.
    #[returns(ReferralSummaryResponse)]
    ReferralSummary { addr: String },

    /// The in-contract treasury balance (usaf).
    #[returns(TreasuryBalanceResponse)]
    TreasuryBalance {},

    /// Escrowed promotional seed for a round that has not opened yet.
    #[returns(PendingTopUpResponse)]
    PendingTopUp { round_id: u64 },
}

/// Migration parameters. All fields are optional; a bare `{}` performs a plain
/// version bump (the legacy behaviour). The fields let an admin rewrite config
/// values that `SetConfig` cannot change — chiefly the number domain — during a
/// code migration, so a live contract can adopt real parameters WITHOUT a fresh
/// instantiate (preserving its address, pool and outstanding claims).
#[cw_serde]
#[derive(Default)]
pub struct MigrateMsg {
    /// Overwrite `Config.number_max` (number-domain upper bound). Re-validates
    /// the domain against the effective `numbers_per_ticket`.
    pub number_max: Option<u8>,
    /// Overwrite `Config.numbers_per_ticket`.
    pub numbers_per_ticket: Option<u8>,
    /// Overwrite `Config.draw_interval` (seconds). Only affects rounds opened
    /// AFTER the migration — an already-open round keeps its fixed `closes_at`.
    pub draw_interval: Option<u64>,
    /// Overwrite `Config.max_dry_rounds` (`0` = unlimited jackpot rollover).
    pub max_dry_rounds: Option<u64>,
    /// Reset the global "Must Be Won" dry streak to 0 (clears an inflated streak
    /// accumulated before the empty/single-player-neutral fix).
    #[serde(default)]
    pub reset_dry_streak: bool,
    /// Set the fixed draw-schedule anchor (unix seconds) during migration, so a
    /// live contract can adopt a drift-free schedule without a separate call.
    /// Only affects rounds opened after the migration.
    pub schedule_anchor: Option<u64>,
    /// Switch the randomness mechanism (e.g. `commit_reveal` -> `drand`).
    /// `SetConfig` can never change it on a live contract (a round is always
    /// open), so this is the upgrade path. Allowed only while the current round
    /// is `open` with no randomness requested, so no draw is in flight; the next
    /// close binds the new mechanism. Validated like instantiate.
    #[serde(default)]
    pub randomness_mode: Option<RandomnessMode>,
    #[serde(default)]
    pub verify_mode: Option<VerifyMode>,
    /// drand group public key (quicknet: 96-byte G2, hex).
    #[serde(default)]
    pub drand_pubkey: Option<HexBinary>,
    #[serde(default)]
    pub drand_chain_hash: Option<String>,
    #[serde(default)]
    pub drand_genesis_time: Option<u64>,
    #[serde(default)]
    pub drand_period: Option<u64>,
    /// Backfill `Round.rollover_in` of the CURRENT round, which opened before the
    /// field existed: the exact amount it was seeded with from the previous round
    /// (the previous draw's `rollover` event attribute). Must not exceed
    /// `pool - top_up_total`. Rounds opened after this upgrade track it on-chain.
    #[serde(default)]
    pub current_round_rollover_in: Option<Uint128>,
    /// Void winning tickets minted after their round's sales had closed (bought
    /// once the bound drand beacon was public, then closed and drawn in the same
    /// transaction). Each ticket must be unclaimed with a non-zero prize: its
    /// prize is zeroed, it is flagged `voided`, and the amount leaves the settled
    /// round's pool. Requires the current round to be open.
    #[serde(default)]
    pub void_tickets: Vec<TicketRef>,
    /// Where voided prizes go: `false` (default) adds them to the current round's
    /// pool as carried-over jackpot, `true` credits the treasury.
    #[serde(default)]
    pub void_to_treasury: bool,
}

/// A ticket address: its round and zero-padded ticket id.
#[cw_serde]
pub struct TicketRef {
    pub round_id: u64,
    pub ticket_id: String,
}

// ===========================================================================
// Response types
// ===========================================================================

#[cw_serde]
pub struct RoundResponse {
    pub id: u64,
    pub status: RoundStatus,
    pub pool: Uint128,
    pub ticket_count: u64,
    pub player_count: u64,
    pub opens_at: u64,
    pub closes_at: u64,
    pub winning_numbers: Option<Vec<u8>>,
    pub prize_tiers: PrizeTiers,
    pub rolled_over_from: Option<u64>,
    pub winning_tickets: u64,
    /// Randomness state for this round, if any has been requested/delivered.
    pub randomness: Option<RandomnessRequest>,
    /// "Must Be Won" dry streak: consecutive QUALIFYING rounds (>= 2 distinct
    /// players) that settled with no jackpot winner and were not force-
    /// distributed. Empty and single-player rounds are neutral and never advance
    /// it. Lets the UI show "must be won in K rounds" where `K = max_dry_rounds -
    /// dry_streak`.
    ///
    /// For a `Settled` round this is the streak AS OF that round (snapshotted at
    /// draw); for the open/drawing round it is the live global streak.
    ///
    /// `#[serde(default)]` so responses/clients predating this field still
    /// deserialize.
    #[serde(default)]
    pub dry_streak: u64,
    /// Cumulative promotional top-up usaf for this round (included in `pool`).
    #[serde(default)]
    pub top_up_total: Uint128,
    /// Prize money carried into this round from earlier rounds (included in
    /// `pool`, excludes top-ups). The UI can show "includes X rolled over".
    #[serde(default)]
    pub rollover_in: Uint128,
}

/// A ticket paired with its stable id (round-local sequence).
#[cw_serde]
pub struct TicketInfo {
    pub ticket_id: String,
    pub ticket: Ticket,
}

#[cw_serde]
pub struct TicketsResponse {
    pub tickets: Vec<TicketInfo>,
}

#[cw_serde]
pub struct PrizeResponse {
    pub round_id: u64,
    pub owner: String,
    /// Sum of prizes on unclaimed winning tickets (still claimable).
    pub claimable: Uint128,
    /// Sum of prizes already paid out.
    pub claimed: Uint128,
    /// The owner's winning ticket ids in this round.
    pub winning_ticket_ids: Vec<String>,
}

#[cw_serde]
pub struct ReferrerResponse {
    /// `None` when the referee is unbound.
    pub referrer: Option<String>,
}

#[cw_serde]
pub struct ReferralSummaryResponse {
    pub addr: String,
    pub denom: String,
    /// Accrued, unclaimed usaf.
    pub pending: Uint128,
    /// Number of referees bound to this referrer.
    pub referees: u64,
    /// Lifetime earnings attributed (claimed + pending).
    pub lifetime_earned: Uint128,
    /// Lifetime earnings already claimed.
    pub lifetime_claimed: Uint128,
}

#[cw_serde]
pub struct TreasuryBalanceResponse {
    /// In-contract treasury balance in usaf (withdrawable by the admin).
    pub balance: Uint128,
    pub denom: String,
}

#[cw_serde]
pub struct PendingTopUpResponse {
    pub round_id: u64,
    /// Escrowed usaf awaiting that round's open (zero if none).
    pub amount: Uint128,
    pub denom: String,
}
