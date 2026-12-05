//! Consolidated WinSaf contract: instantiate / execute / query / migrate.
//!
//! This one contract internalizes the treasury, referral and randomness logic
//! that used to live in three sibling contracts — there are NO inter-contract
//! calls. Money flow on `BuyTickets`:
//!
//! ```text
//!   paid = ticket_price * count               (exact usaf, nothing else)
//!   split = config.split.apply(paid)          (prize / referral / treasury)
//!     prize    -> Round.pool                   (stays in-contract, pull claims)
//!     referral -> referrer's earnings ledger   (or folds into prize if unbound)
//!     treasury -> TREASURY balance             (admin withdraws)
//! ```
//!
//! Round lifecycle (statuses from [`winsaf_shared::RoundStatus`]):
//!
//! ```text
//!   Open ──BuyTickets──▶ Open
//!   Open ──CloseRound(after closes_at)──▶ Drawing
//!   Drawing ──SubmitRandomness / CommitRandomness+RevealRandomness──▶ Drawing
//!             (randomness fulfilled in-contract, verified per mode)
//!   Drawing ──Draw──▶ Settled (prizes fixed, next round opened, maybe rollover)
//!   Drawing ──CancelRound (randomness never fulfilled)──▶ Cancelled
//!             (this round's ticket money becomes pro-rata pull-refunds; money
//!              carried in from earlier rounds rolls forward; next round opened)
//! ```
//!
//! # Randomness fairness & recommended production mode
//!
//! For PRODUCTION the configuration is **Drand + BLS** (`randomness_mode =
//! Drand`, `verify_mode = Bls`) wired to drand quicknet (`drand_pubkey` +
//! `drand_chain_hash`). Each round is bound at close to the first drand beacon
//! published AFTER `closes_at`, which nobody (operator included) can know or
//! influence in advance. [`crate::verify::verify_drand`] enforces the BLS
//! pairing, so in this mode delivery is permissionless: anyone may relay the
//! beacon, and nobody (admin included) may cancel the round early to discard an
//! outcome. The winning numbers come from `sha256(randomness || contract
//! address)`, so instances closing on the same beacon still draw independently.
//!
//! `CommitReveal` is a defense-in-depth fallback for testnet. It is hardened so a
//! single submitter cannot pick the outcome: the finalised seed mixes a
//! per-round ticket-entropy accumulator and the reveal block's height/time
//! (neither known when the commitment must be posted during `Open`), the
//! commitment is bound to the committer, and the reveal is forced to a strictly
//! later block. `Mock`/`Dev` remain localnet-only and can never be switched into
//! a production wasm via `SetConfig` (compile-gated behind `dev-randomness`).

#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Addr, Attribute, BankMsg, Binary, Coin, CosmosMsg, Deps, DepsMut, Env, Event,
    HexBinary, MessageInfo, Order, Response, StdResult, Uint128,
};
use cw2::{get_contract_version, set_contract_version};
use cw_storage_plus::Bound;
use cw_utils::nonpayable;

use winsaf_shared::{
    assert_exact_denom, must_pay_denom_only, FundSplitBps, RoundStatus,
    DEFAULT_DRAW_INTERVAL_SECONDS, DEFAULT_NUMBER_MAX, DEFAULT_PICK_COUNT,
    DEFAULT_TICKET_PRICE_USAF, DENOM,
};

use crate::error::ContractError;
use crate::msg::{
    ExecuteMsg, InstantiateMsg, MigrateMsg, PendingTopUpResponse, PrizeResponse, QueryMsg,
    ReferralSummaryResponse, ReferrerResponse, RoundResponse, TicketInfo, TicketsResponse,
    TreasuryBalanceResponse,
};
use crate::state::{
    default_max_dry_rounds, Config, PrizeTiers, RandomnessMode, RandomnessRequest,
    RandomnessStatus, Round, Ticket, VerifyMode, CANCEL_GRACE_SECONDS, CONFIG, CURRENT_ROUND,
    DEFAULT_REVEAL_TIMEOUT_SECONDS, DRAND_BEACON_DELAY_SECONDS, DRAND_QUICKNET_GENESIS,
    DRAND_QUICKNET_PERIOD, DRY_STREAK, MIN_PLAYERS_FOR_DRY_STREAK, MIN_REVEAL_DELAY_BLOCKS,
    PENDING_TOPUPS, PLAYERS, RANDOMNESS, REFERRAL_CODES, REFERRAL_EARNINGS, REFERRAL_TOTALS,
    REFERRER, ROUNDS, TICKETS, TICKET_SEQ, TREASURY,
};
use crate::verify::{sha256, verify_drand, verify_mock, verify_reveal, G2_LEN};

// --- Contract identity (cw2) ------------------------------------------------

pub const CONTRACT_NAME: &str = "crates.io:winsaf";
pub const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Max tickets buyable in a single transaction (bounds gas / loop size).
const MAX_TICKETS_PER_TX: u32 = 1000;
/// Hard per-round ticket cap so `Draw` / `CancelRound` stay within block gas.
/// Tuned for Safrochain; raise only with paginated settle.
const MAX_TICKETS_PER_ROUND: u64 = 10_000;
/// Default & max page size for the `Tickets` query.
const DEFAULT_QUERY_LIMIT: u32 = 30;
const MAX_QUERY_LIMIT: u32 = 100;
/// Width of the zero-padded ticket sequence, so ids sort lexically = numerically.
const TICKET_ID_WIDTH: usize = 12;
/// Max referral-code length; codes are `[a-z0-9_-]`, case-insensitive.
const MAX_CODE_LEN: usize = 32;

// ===========================================================================
// Instantiate
// ===========================================================================

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin = match msg.admin {
        Some(a) => deps.api.addr_validate(&a)?,
        None => info.sender.clone(),
    };

    let denom = msg.denom.unwrap_or_else(|| DENOM.to_string());
    if denom.is_empty() {
        return Err(ContractError::InvalidConfig {
            reason: "denom must not be empty".to_string(),
        });
    }

    let ticket_price = msg
        .ticket_price
        .unwrap_or_else(|| Coin::new(DEFAULT_TICKET_PRICE_USAF, denom.clone()));
    if ticket_price.denom != denom {
        return Err(ContractError::InvalidConfig {
            reason: format!("ticket_price denom must be '{denom}'"),
        });
    }
    if ticket_price.amount.is_zero() {
        return Err(ContractError::InvalidConfig {
            reason: "ticket_price must be non-zero".to_string(),
        });
    }

    let draw_interval = msg.draw_interval.unwrap_or(DEFAULT_DRAW_INTERVAL_SECONDS);
    if draw_interval == 0 {
        return Err(ContractError::InvalidConfig {
            reason: "draw_interval must be non-zero".to_string(),
        });
    }

    let numbers_per_ticket = msg.numbers_per_ticket.unwrap_or(DEFAULT_PICK_COUNT);
    let number_max = msg.number_max.unwrap_or(DEFAULT_NUMBER_MAX);
    validate_number_domain(numbers_per_ticket, number_max)?;

    let split = msg.split.unwrap_or_default();
    split.validate()?; // enforces sum == 10000 and each bucket in range

    // Production wasm defaults to Drand+Bls. Mock/Dev defaults are only for
    // unit tests and builds with the `dev-randomness` feature.
    #[cfg(not(any(test, feature = "dev-randomness")))]
    let randomness_mode = msg.randomness_mode.unwrap_or(RandomnessMode::Drand);
    #[cfg(not(any(test, feature = "dev-randomness")))]
    let verify_mode = msg.verify_mode.unwrap_or(VerifyMode::Bls);
    #[cfg(any(test, feature = "dev-randomness"))]
    let randomness_mode = msg.randomness_mode.unwrap_or(RandomnessMode::Mock);
    #[cfg(any(test, feature = "dev-randomness"))]
    let verify_mode = msg.verify_mode.unwrap_or(VerifyMode::Dev);
    let drand_pubkey = msg.drand_pubkey.unwrap_or_default();
    let drand_chain_hash = msg.drand_chain_hash.unwrap_or_default();
    let drand_genesis_time = msg.drand_genesis_time.unwrap_or(DRAND_QUICKNET_GENESIS);
    let drand_period = msg.drand_period.unwrap_or(DRAND_QUICKNET_PERIOD);

    let authorized_submitters = validate_addrs(deps.as_ref(), &msg.authorized_submitters)?;

    let config = Config {
        admin: admin.clone(),
        denom: denom.clone(),
        ticket_price: ticket_price.clone(),
        draw_interval,
        numbers_per_ticket,
        number_max,
        split,
        rollover_on_no_winner: msg.rollover_on_no_winner.unwrap_or(true),
        paused: false,
        randomness_mode,
        verify_mode,
        drand_pubkey,
        drand_chain_hash,
        drand_genesis_time,
        drand_period,
        authorized_submitters,
        min_claim_usaf: msg.min_claim_usaf.unwrap_or_default(),
        reveal_timeout: msg.reveal_timeout.unwrap_or(DEFAULT_REVEAL_TIMEOUT_SECONDS),
        open_code_registration: msg.open_code_registration.unwrap_or(false),
        max_dry_rounds: msg.max_dry_rounds.unwrap_or_else(default_max_dry_rounds),
        schedule_anchor: msg.schedule_anchor,
    };
    validate_randomness_config(&config)?;
    CONFIG.save(deps.storage, &config)?;

    // Zero the treasury balance.
    TREASURY.save(deps.storage, &Uint128::zero())?;

    // No dry rounds yet ("Must Be Won" streak starts at 0).
    DRY_STREAK.save(deps.storage, &0u64)?;

    // Open the first round (id 1).
    let round_id = 1u64;
    let opens_at = env.block.time.seconds();
    let closes_at = next_close_at(&config, opens_at)?;
    let round = Round::new_open(round_id, opens_at, closes_at, Uint128::zero(), None);
    ROUNDS.save(deps.storage, round_id, &round)?;
    CURRENT_ROUND.save(deps.storage, &round_id)?;
    TICKET_SEQ.save(deps.storage, round_id, &0u64)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/instantiate")
            .add_attribute("admin", admin)
            .add_attribute("denom", denom)
            .add_attribute("ticket_price", ticket_price.amount)
            .add_attribute("numbers_per_ticket", numbers_per_ticket.to_string())
            .add_attribute("number_max", number_max.to_string())
            .add_attribute("randomness_mode", config.randomness_mode.as_str())
            .add_attribute("round_id", round_id.to_string()),
    ))
}

// ===========================================================================
// Execute
// ===========================================================================

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::BuyTickets {
            count,
            numbers,
            referral_code,
        } => execute_buy_tickets(deps, env, info, count, numbers, referral_code),
        ExecuteMsg::GrantBonusTicket {
            owner,
            count,
            numbers,
        } => execute_grant_bonus_ticket(deps, env, info, owner, count, numbers),
        ExecuteMsg::GrantBonusTicketFromTreasury {
            owner,
            count,
            numbers,
        } => execute_grant_bonus_ticket_from_treasury(deps, env, info, owner, count, numbers),
        ExecuteMsg::CloseRound {} => execute_close_round(deps, env, info),
        ExecuteMsg::SubmitRandomness {
            round_id,
            randomness,
            signature,
        } => execute_submit_randomness(deps, env, info, round_id, randomness, signature),
        ExecuteMsg::CommitRandomness {
            round_id,
            commitment,
        } => execute_commit_randomness(deps, env, info, round_id, commitment),
        ExecuteMsg::RevealRandomness { round_id, value } => {
            execute_reveal_randomness(deps, env, info, round_id, value)
        }
        ExecuteMsg::Draw { round_id } => execute_draw(deps, env, info, round_id),
        ExecuteMsg::CancelRound { round_id } => execute_cancel_round(deps, env, info, round_id),
        ExecuteMsg::ClaimReward {
            round_id,
            ticket_id,
        } => execute_claim_reward(deps, info, round_id, ticket_id),
        ExecuteMsg::BindReferrer { referrer, code } => {
            execute_bind_referrer(deps, info, referrer, code)
        }
        ExecuteMsg::RegisterCode { code } => execute_register_code(deps, info, code),
        ExecuteMsg::ClaimReferral {} => execute_claim_referral(deps, info),
        ExecuteMsg::WithdrawTreasury { to, amount } => {
            execute_withdraw_treasury(deps, info, to, amount)
        }
        ExecuteMsg::TopUpPool { round_id } => execute_top_up_pool(deps, info, round_id),
        ExecuteMsg::CancelPendingTopUp { round_id } => {
            execute_cancel_pending_top_up(deps, info, round_id)
        }
        ExecuteMsg::SetConfig {
            admin,
            ticket_price,
            draw_interval,
            split,
            rollover_on_no_winner,
            randomness_mode,
            verify_mode,
            drand_pubkey,
            drand_chain_hash,
            drand_genesis_time,
            drand_period,
            min_claim_usaf,
            reveal_timeout,
            open_code_registration,
            max_dry_rounds,
            schedule_anchor,
            clear_schedule_anchor,
            add_submitters,
            remove_submitters,
        } => execute_set_config(
            deps,
            info,
            SetConfigArgs {
                admin,
                ticket_price,
                draw_interval,
                split,
                rollover_on_no_winner,
                randomness_mode,
                verify_mode,
                drand_pubkey,
                drand_chain_hash,
                drand_genesis_time,
                drand_period,
                min_claim_usaf,
                reveal_timeout,
                open_code_registration,
                max_dry_rounds,
                schedule_anchor,
                clear_schedule_anchor,
                add_submitters,
                remove_submitters,
            },
        ),
        ExecuteMsg::Pause {} => execute_set_paused(deps, info, true),
        ExecuteMsg::Unpause {} => execute_set_paused(deps, info, false),
    }
}

// ---------------------------------------------------------------------------
// Buy
// ---------------------------------------------------------------------------

fn execute_buy_tickets(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    count: u32,
    numbers: Option<Vec<u8>>,
    referral_code: Option<String>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if config.paused {
        return Err(ContractError::Paused);
    }
    if count == 0 || count > MAX_TICKETS_PER_TX {
        return Err(ContractError::InvalidTicketCount {
            count,
            max: MAX_TICKETS_PER_TX,
        });
    }

    // Exact payment == count * ticket_price in this instance's settlement denom,
    // and nothing else. A SAF instance rejects USDC and vice versa.
    let unit = config.ticket_price.amount;
    let total = unit
        .checked_mul(Uint128::from(count))
        .map_err(ContractError::Overflow)?;
    assert_exact_denom(&info.funds, &config.denom, total)?;

    let round_id = CURRENT_ROUND.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;
    if !round.status.accepts_tickets() {
        return Err(ContractError::RoundNotOpen {
            round_id,
            status: status_str(&round.status),
        });
    }

    // Split the *total* once: treasury accrues in-contract, referral credits the
    // referrer's ledger, prize grows this round's pool.
    let split = config.split.apply(total)?;

    // --- Treasury cut → in-contract balance --------------------------------
    if !split.treasury.is_zero() {
        TREASURY.update(deps.storage, |t| -> Result<_, ContractError> {
            Ok(t.checked_add(split.treasury)?)
        })?;
    }

    // --- Referral cut → referrer's earnings ledger (or fold into prize) -----
    // Resolve the buyer's referrer: an explicit code takes precedence, else any
    // previously-bound referrer. A code that resolves also binds the buyer once
    // (convenience; self-referral / already-bound are handled gracefully).
    let mut prize_cut = split.prize;
    let mut credited_referrer: Option<Addr> = None;

    if !split.referral.is_zero() {
        let referrer = resolve_buyer_referrer(deps.as_ref(), &info.sender, &referral_code)?;
        match referrer {
            Some(referrer) => {
                credit_referral(deps.storage, &referrer, split.referral)?;
                credited_referrer = Some(referrer);
            }
            None => {
                // No referrer: fold the referral cut into the prize pool so no
                // usaf is left stranded (invariant: every usaf is accounted).
                prize_cut = prize_cut
                    .checked_add(split.referral)
                    .map_err(ContractError::Overflow)?;
            }
        }
    }

    // --- Prize cut stays in-contract → grow this round's pool ---------------
    round.pool = round
        .pool
        .checked_add(prize_cut)
        .map_err(ContractError::Overflow)?;

    // Materialise each ticket. `numbers` configures the first ticket only;
    // remaining tickets (and all when omitted) are quick-picked. Shared with the
    // bonus-ticket grant path via `mint_tickets` (which handles id allocation,
    // entropy folding, ticket storage, player and ticket-count accounting).
    let minted = mint_tickets(
        deps.storage,
        &env,
        &config,
        &mut round,
        round_id,
        &info.sender,
        count,
        numbers.as_deref(),
        false, // paid ticket
    )?;
    let (first_id, last_id, new_player) = (minted.first_id, minted.last_id, minted.new_player);
    ROUNDS.save(deps.storage, round_id, &round)?;

    let event = Event::new("winsaf/buy")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("buyer", info.sender.to_string())
        .add_attribute("count", count.to_string())
        .add_attribute("paid", total)
        .add_attribute("prize_added", prize_cut)
        .add_attribute("treasury_added", split.treasury)
        .add_attribute(
            "referral_credited",
            credited_referrer
                .as_ref()
                .map(|_| split.referral)
                .unwrap_or_default(),
        )
        .add_attribute(
            "referrer",
            credited_referrer.map(|a| a.to_string()).unwrap_or_default(),
        )
        .add_attribute("pool", round.pool)
        .add_attribute("first_ticket_id", first_id)
        .add_attribute("last_ticket_id", last_id)
        .add_attribute("new_player", new_player.to_string());

    Ok(Response::new().add_event(event))
}

/// Outcome of materialising a batch of tickets into a round.
struct MintOutcome {
    /// Id of the first minted ticket.
    first_id: String,
    /// Id of the last minted ticket.
    last_id: String,
    /// Whether `owner` was newly counted as a player in this round.
    new_player: bool,
}

/// Materialise `count` tickets owned by `owner` into `round` (in-memory) and
/// storage. Shared by the paid `BuyTickets` path and the operator-sponsored
/// `GrantBonusTicket` path so the two mint tickets identically:
///
/// - `numbers` (when `Some`) configures the FIRST ticket only; remaining tickets
///   (and all tickets when `None`) are quick-picked — exactly as `BuyTickets`.
/// - each ticket is folded into the round's ticket-entropy accumulator,
/// - ticket ids are the zero-padded per-round sequence,
/// - `owner` is counted once in the distinct-player presence set,
/// - `round.ticket_count`, `round.ticket_entropy` and `TICKET_SEQ` are updated.
///
/// Pool accounting stays with the caller (buy splits the payment; grant adds the
/// full sponsored price), and the caller persists `round` after any further
/// mutations. `free` flags the tickets as operator-granted bonus tickets.
#[allow(clippy::too_many_arguments)]
fn mint_tickets(
    storage: &mut dyn cosmwasm_std::Storage,
    env: &Env,
    config: &Config,
    round: &mut Round,
    round_id: u64,
    owner: &Addr,
    count: u32,
    numbers: Option<&[u8]>,
    free: bool,
) -> Result<MintOutcome, ContractError> {
    // Sales end at `closes_at` even while the round is still `Open` waiting for
    // someone to close it. Without this, a ticket could be minted once the bound
    // drand beacon was public (closes_at + delay) and then closed and drawn in the
    // same transaction, with the winning numbers already known.
    let now = env.block.time.seconds();
    if now >= round.closes_at {
        return Err(ContractError::SalesClosed {
            round_id,
            closes_at: round.closes_at,
            now,
        });
    }

    let next = round
        .ticket_count
        .checked_add(u64::from(count))
        .ok_or_else(|| ContractError::RoundTicketCap {
            current: round.ticket_count,
            requested: count,
            max: MAX_TICKETS_PER_ROUND,
        })?;
    if next > MAX_TICKETS_PER_ROUND {
        return Err(ContractError::RoundTicketCap {
            current: round.ticket_count,
            requested: count,
            max: MAX_TICKETS_PER_ROUND,
        });
    }

    let mut seq = TICKET_SEQ.load(storage, round_id)?;
    let mut first_id = String::new();
    let mut last_id = String::new();
    // Running ticket-entropy accumulator (defense-in-depth for commit-reveal).
    let mut entropy = round.ticket_entropy;

    for i in 0..count {
        let picks = if i == 0 {
            match numbers {
                Some(nums) => validate_ticket_numbers(nums, config)?,
                None => quick_pick(env, owner, round_id, seq, config),
            }
        } else {
            quick_pick(env, owner, round_id, seq, config)
        };

        let id = ticket_id(seq);
        if i == 0 {
            first_id = id.clone();
        }
        last_id = id.clone();

        // Fold this ticket into the per-round entropy accumulator:
        // entropy = sha256(entropy || owner || ticket_id || picks). The final
        // value is unknown until the round closes, so a commit-reveal submitter
        // cannot grind it while committing during the Open phase.
        entropy = fold_ticket_entropy(&entropy, owner, &id, &picks);

        let ticket = Ticket {
            owner: owner.clone(),
            numbers: picks,
            matches: 0,
            prize: Uint128::zero(),
            claimed: false,
            free,
            voided: false,
        };
        TICKETS.save(storage, (round_id, id.as_str()), &ticket)?;
        seq += 1;
    }
    round.ticket_entropy = entropy;

    // Distinct player accounting (idempotent presence set).
    let mut new_player = false;
    if PLAYERS.may_load(storage, (round_id, owner))?.is_none() {
        PLAYERS.save(storage, (round_id, owner), &1u8)?;
        round.player_count = round.player_count.saturating_add(1);
        new_player = true;
    }

    round.ticket_count = round.ticket_count.saturating_add(count as u64);
    TICKET_SEQ.save(storage, round_id, &seq)?;

    Ok(MintOutcome {
        first_id,
        last_id,
        new_player,
    })
}

// ---------------------------------------------------------------------------
// Grant bonus ticket (operator-sponsored, off-chain "redeem XP for a free ticket")
// ---------------------------------------------------------------------------

/// Mint `count` operator-sponsored bonus tickets OWNED BY `owner`, flagged
/// `free`, into the current open round. Backs an off-chain "redeem XP for a free
/// ticket" feature: the caller (admin or an authorized submitter) attaches the
/// full `count * ticket_price` so the pool stays honest — the granted tickets are
/// fully funded and can win / be claimed by `owner` exactly like paid tickets.
///
/// Unlike a paid buy, the ENTIRE attached amount goes to the round pool (no
/// treasury/referral split): the operator sponsors the prize contribution
/// directly so the user pays nothing and the pool is never diluted.
fn execute_grant_bonus_ticket(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    owner: String,
    count: u32,
    numbers: Option<Vec<u8>>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    if config.paused {
        return Err(ContractError::Paused);
    }

    // Authorization: admin or an authorized submitter, exactly like the check
    // `SubmitRandomness` uses.
    if !config.is_submitter(&info.sender) {
        return Err(ContractError::UnauthorizedSubmitter);
    }

    if count == 0 || count > MAX_TICKETS_PER_TX {
        return Err(ContractError::InvalidTicketCount {
            count,
            max: MAX_TICKETS_PER_TX,
        });
    }

    // Validate / normalize the beneficiary address, like other addr params.
    let owner_addr = deps.api.addr_validate(&owner)?;

    // Honesty funding: require exactly `count * ticket_price` in the settlement
    // denom attached — the same guard a paid buy of `count` tickets uses — and
    // add ALL of it to the pool so the bonus ticket is fully funded.
    let unit = config.ticket_price.amount;
    let total = unit
        .checked_mul(Uint128::from(count))
        .map_err(ContractError::Overflow)?;
    assert_exact_denom(&info.funds, &config.denom, total)?;

    let round_id = CURRENT_ROUND.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;
    if !round.status.accepts_tickets() {
        return Err(ContractError::RoundNotOpen {
            round_id,
            status: status_str(&round.status),
        });
    }

    // Sponsored funds grow this round's pool in full.
    round.pool = round
        .pool
        .checked_add(total)
        .map_err(ContractError::Overflow)?;

    // Mint the tickets owned by `owner`, flagged free.
    let minted = mint_tickets(
        deps.storage,
        &env,
        &config,
        &mut round,
        round_id,
        &owner_addr,
        count,
        numbers.as_deref(),
        true, // free bonus ticket
    )?;
    ROUNDS.save(deps.storage, round_id, &round)?;

    let event = Event::new("winsaf/grant_bonus_ticket")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("granted_by", info.sender.to_string())
        .add_attribute("owner", owner_addr.to_string())
        .add_attribute("count", count.to_string())
        .add_attribute("sponsored", total)
        .add_attribute("pool", round.pool)
        .add_attribute("first_ticket_id", minted.first_id)
        .add_attribute("last_ticket_id", minted.last_id)
        .add_attribute("new_player", minted.new_player.to_string());

    Ok(Response::new().add_event(event))
}

// ---------------------------------------------------------------------------
// Grant bonus ticket funded from the in-contract treasury (no external float)
// ---------------------------------------------------------------------------

/// Mint `count` bonus tickets OWNED BY `owner`, flagged `free`, into the current
/// open round, funded from the in-contract TREASURY balance instead of attached
/// funds. This lets the backend redeem "XP for a free ticket" without holding any
/// SAF float: the caller attaches NO funds, `count * ticket_price` is moved from
/// the treasury into the round pool, and the granted tickets are fully funded so
/// they can win / be claimed by `owner` exactly like paid tickets.
///
/// The treasury already holds the accrued fee cut of every buy; spending it here
/// simply routes ops revenue back to loyalty rewards, keeping the system
/// self-funding. Fails with `InsufficientTreasury` if the balance is too low.
fn execute_grant_bonus_ticket_from_treasury(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    owner: String,
    count: u32,
    numbers: Option<Vec<u8>>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    if config.paused {
        return Err(ContractError::Paused);
    }

    // Treasury debit is admin-only: submitters deliver randomness, not spend
    // the ops cut. The rewards hot wallet must be (or act as) contract admin.
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }

    // The pool contribution comes from the treasury, not the caller — reject any
    // stray attached funds so accounting stays exact.
    nonpayable(&info)?;

    if count == 0 || count > MAX_TICKETS_PER_TX {
        return Err(ContractError::InvalidTicketCount {
            count,
            max: MAX_TICKETS_PER_TX,
        });
    }

    // Validate / normalize the beneficiary address, like other addr params.
    let owner_addr = deps.api.addr_validate(&owner)?;

    // Total pool contribution = `count * ticket_price`, debited from treasury.
    let unit = config.ticket_price.amount;
    let total = unit
        .checked_mul(Uint128::from(count))
        .map_err(ContractError::Overflow)?;

    let available = TREASURY.load(deps.storage)?;
    if total > available {
        return Err(ContractError::InsufficientTreasury {
            requested: total.to_string(),
            available: available.to_string(),
        });
    }
    let treasury_remaining = available
        .checked_sub(total)
        .map_err(ContractError::Overflow)?;

    let round_id = CURRENT_ROUND.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;
    if !round.status.accepts_tickets() {
        return Err(ContractError::RoundNotOpen {
            round_id,
            status: status_str(&round.status),
        });
    }

    // Move the funds from treasury into this round's pool (conservation: the
    // contract's total bank balance is unchanged; only the internal split shifts).
    TREASURY.save(deps.storage, &treasury_remaining)?;
    round.pool = round
        .pool
        .checked_add(total)
        .map_err(ContractError::Overflow)?;

    // Mint the tickets owned by `owner`, flagged free.
    let minted = mint_tickets(
        deps.storage,
        &env,
        &config,
        &mut round,
        round_id,
        &owner_addr,
        count,
        numbers.as_deref(),
        true, // free bonus ticket
    )?;
    ROUNDS.save(deps.storage, round_id, &round)?;

    let event = Event::new("winsaf/grant_bonus_ticket")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("granted_by", info.sender.to_string())
        .add_attribute("owner", owner_addr.to_string())
        .add_attribute("count", count.to_string())
        .add_attribute("sponsored", total)
        .add_attribute("source", "treasury")
        .add_attribute("treasury_remaining", treasury_remaining)
        .add_attribute("pool", round.pool)
        .add_attribute("first_ticket_id", minted.first_id)
        .add_attribute("last_ticket_id", minted.last_id)
        .add_attribute("new_player", minted.new_player.to_string());

    Ok(Response::new().add_event(event))
}

// ---------------------------------------------------------------------------
// Close
// ---------------------------------------------------------------------------

/// The first drand beacon round published strictly AFTER `close_time`. drand
/// round `R` is published at `genesis + (R-1) * period`, so this returns the
/// smallest `R` whose publish time is `> close_time`. Binding a WinSaf round to
/// a beacon that does not yet exist at close is what makes the draw unpredictable
/// and un-grindable by whoever relays it.
fn drand_round_after(close_time: u64, genesis: u64, period: u64) -> u64 {
    if period == 0 || close_time < genesis {
        // Defensive fallback (config validation rejects drand mode with a zero
        // period; clock skew before genesis cannot happen for a live round).
        return 1;
    }
    // publish(R) = genesis + (R-1)*period > close_time
    //   => R = floor((close_time - genesis) / period) + 2
    (close_time - genesis) / period + 2
}

fn execute_close_round(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
) -> Result<Response, ContractError> {
    // Permissionless: anyone may close once the window has elapsed.
    let round_id = CURRENT_ROUND.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;

    if !round.status.accepts_tickets() {
        return Err(ContractError::UnexpectedStatus {
            round_id,
            status: status_str(&round.status),
            expected: status_str(&RoundStatus::Open),
        });
    }

    let now = env.block.time.seconds();
    if now < round.closes_at {
        return Err(ContractError::RoundNotClosed {
            round_id,
            closes_at: round.closes_at,
            now,
        });
    }

    round.status = RoundStatus::Drawing;
    ROUNDS.save(deps.storage, round_id, &round)?;

    // Bind the beacon this round will consume. In drand mode it is the first
    // drand round published strictly after `closes_at + DRAND_BEACON_DELAY_SECONDS`,
    // so it does not exist yet in any block that can still sell a ticket, and the
    // submitter cannot grind it. In mock/commit-reveal modes there is no external
    // beacon, so we keep `round_id` as an inert placeholder.
    let config = CONFIG.load(deps.storage)?;
    let beacon_round = match config.randomness_mode {
        RandomnessMode::Drand => drand_round_after(
            round.closes_at.saturating_add(DRAND_BEACON_DELAY_SECONDS),
            config.drand_genesis_time,
            config.drand_period,
        ),
        _ => round_id,
    };

    // Create the pending randomness slot for this round so submitters can act.
    let request = RandomnessRequest {
        round_id,
        beacon_round,
        status: RandomnessStatus::Pending,
        commitment: None,
        randomness: None,
        signature: None,
        committer: None,
        commit_height: None,
        reveal_deadline: None,
    };
    RANDOMNESS.save(deps.storage, round_id, &request)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/close")
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("ticket_count", round.ticket_count.to_string())
            .add_attribute("pool", round.pool),
    ))
}

// ---------------------------------------------------------------------------
// Randomness: submit / commit / reveal
// ---------------------------------------------------------------------------

fn execute_submit_randomness(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    round_id: u64,
    randomness: HexBinary,
    signature: Option<HexBinary>,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    // A BLS-verified drand beacon proves itself: anyone may relay it, so the
    // operator cannot delay or withhold a draw. Every other mode (mock, drand
    // with the dev verifier) still requires an authorized submitter.
    let self_verifying = matches!(config.randomness_mode, RandomnessMode::Drand)
        && matches!(config.verify_mode, VerifyMode::Bls);
    if !self_verifying && !config.is_submitter(&info.sender) {
        return Err(ContractError::UnauthorizedSubmitter);
    }

    // Commit-reveal never accepts a direct SubmitRandomness.
    if matches!(config.randomness_mode, RandomnessMode::CommitReveal) {
        return Err(ContractError::WrongMode {
            mode: config.randomness_mode.as_str().to_string(),
        });
    }

    let mut request = load_pending_randomness(deps.as_ref(), round_id)?;

    // Verify according to mode.
    match config.randomness_mode {
        RandomnessMode::Drand => {
            let sig = signature.clone().ok_or_else(|| {
                ContractError::verification_failed("drand mode requires a signature")
            })?;
            verify_drand(
                deps.api,
                &config.verify_mode,
                config.drand_pubkey.as_slice(),
                request.beacon_round,
                &randomness,
                sig.as_slice(),
            )?;
        }
        RandomnessMode::Mock => {
            // Structural check only. NEVER for mainnet.
            verify_mock(&randomness)?;
        }
        RandomnessMode::CommitReveal => unreachable!("guarded above"),
    }

    request.status = RandomnessStatus::Fulfilled;
    request.randomness = Some(randomness.clone());
    request.signature = signature;
    RANDOMNESS.save(deps.storage, round_id, &request)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/submit_randomness")
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("mode", config.randomness_mode.as_str())
            .add_attribute("randomness", randomness.to_hex()),
    ))
}

fn execute_commit_randomness(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    round_id: u64,
    commitment: HexBinary,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    if !matches!(config.randomness_mode, RandomnessMode::CommitReveal) {
        return Err(ContractError::WrongMode {
            mode: config.randomness_mode.as_str().to_string(),
        });
    }
    if !config.is_submitter(&info.sender) {
        return Err(ContractError::UnauthorizedSubmitter);
    }
    if commitment.len() != 32 {
        return Err(ContractError::verification_failed(
            "commitment hash must be 32 bytes (sha256)",
        ));
    }

    let mut request = load_pending_randomness(deps.as_ref(), round_id)?;
    // One commitment per round. Replacing it would let the submitter retry until
    // it liked the outcome and keep pushing the reveal deadline back.
    if matches!(request.status, RandomnessStatus::Committed) || request.commitment.is_some() {
        return Err(ContractError::AlreadyCommitted { round_id });
    }
    // Bind the commitment to its committer and record the commit height/time so
    // (a) only the same submitter may reveal, (b) the reveal is forced to a
    // strictly later block, and (c) a never-revealed commitment can be recovered
    // via CancelRound after `reveal_deadline`.
    // A zero timeout (e.g. after a migration that defaulted the field) falls back
    // to the sane default so a never-revealed round isn't instantly cancellable.
    let timeout = if config.reveal_timeout == 0 {
        DEFAULT_REVEAL_TIMEOUT_SECONDS
    } else {
        config.reveal_timeout
    };
    request.commitment = Some(commitment.clone());
    request.status = RandomnessStatus::Committed;
    request.committer = Some(info.sender.clone());
    request.commit_height = Some(env.block.height);
    request.reveal_deadline = Some(env.block.time.seconds().saturating_add(timeout));
    RANDOMNESS.save(deps.storage, round_id, &request)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/commit_randomness")
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("committer", info.sender)
            .add_attribute("commit_height", env.block.height.to_string())
            .add_attribute(
                "reveal_deadline",
                request.reveal_deadline.unwrap_or_default().to_string(),
            )
            .add_attribute("commitment", commitment.to_hex()),
    ))
}

fn execute_reveal_randomness(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    round_id: u64,
    value: HexBinary,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;

    if !matches!(config.randomness_mode, RandomnessMode::CommitReveal) {
        return Err(ContractError::WrongMode {
            mode: config.randomness_mode.as_str().to_string(),
        });
    }
    if !config.is_submitter(&info.sender) {
        return Err(ContractError::UnauthorizedSubmitter);
    }

    let mut request = RANDOMNESS
        .may_load(deps.storage, round_id)?
        .ok_or(ContractError::RoundNotFound { round_id })?;
    if matches!(request.status, RandomnessStatus::Fulfilled) {
        return Err(ContractError::AlreadyFulfilled { round_id });
    }
    let commitment = request
        .commitment
        .clone()
        .ok_or(ContractError::NoCommitment { round_id })?;

    // Bind the reveal to the committer: only the address that posted the
    // commitment may reveal it (HIGH #7). Falls back to the submitter check
    // above for legacy requests with no recorded committer.
    if let Some(committer) = &request.committer {
        if *committer != info.sender {
            return Err(ContractError::NotCommitter { round_id });
        }
    }

    // Enforce the minimum reveal-delay window: the reveal must land at a
    // strictly-later block than the commit (CRITICAL #1c). The reveal block's
    // height/time are mixed into the seed below and are unknown at commit time,
    // so the outcome cannot be precomputed when the commitment is posted.
    if let Some(commit_height) = request.commit_height {
        let min_height = commit_height.saturating_add(MIN_REVEAL_DELAY_BLOCKS);
        if env.block.height < min_height {
            return Err(ContractError::RevealTooEarly {
                round_id,
                commit_height,
                min_height,
            });
        }
    }

    // Reveal must match the earlier commitment.
    verify_reveal(&commitment, &value)?;

    // Defense-in-depth seed derivation (CRITICAL #1b). The consumed seed is NOT
    // just sha256(value) — it also folds in inputs the submitter did not control
    // when committing:
    //   randomness = sha256( value
    //                      || round.ticket_entropy      (fixed at close, unknown at commit)
    //                      || reveal block time (be)     (unknown at commit)
    //                      || reveal block height (be) ) (unknown at commit)
    // so grinding `value` offline can no longer steer the draw outcome.
    let round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;
    let mut preimage: Vec<u8> = Vec::with_capacity(value.len() + 32 + 8 + 8);
    preimage.extend_from_slice(value.as_slice());
    preimage.extend_from_slice(&round.ticket_entropy);
    preimage.extend_from_slice(&env.block.time.seconds().to_be_bytes());
    preimage.extend_from_slice(&env.block.height.to_be_bytes());
    let randomness = HexBinary::from(sha256(&preimage));

    request.status = RandomnessStatus::Fulfilled;
    request.randomness = Some(randomness.clone());
    RANDOMNESS.save(deps.storage, round_id, &request)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/reveal_randomness")
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("randomness", randomness.to_hex()),
    ))
}

// ---------------------------------------------------------------------------
// Draw
// ---------------------------------------------------------------------------

fn execute_draw(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
    round_id: u64,
) -> Result<Response, ContractError> {
    // Permissionless: a keeper runs the draw once randomness is fulfilled.
    let config = CONFIG.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;

    // Must be closed (Drawing) and not already settled.
    if round.status != RoundStatus::Drawing {
        return Err(ContractError::UnexpectedStatus {
            round_id,
            status: status_str(&round.status),
            expected: status_str(&RoundStatus::Drawing),
        });
    }

    // Consume the fulfilled randomness for this round.
    let request = RANDOMNESS
        .may_load(deps.storage, round_id)?
        .ok_or(ContractError::NoCommitment { round_id })?;
    let randomness = match (&request.status, &request.randomness) {
        (RandomnessStatus::Fulfilled, Some(r)) => r.clone(),
        _ => {
            return Err(ContractError::VerificationFailed {
                reason: format!("randomness for round {round_id} not yet fulfilled"),
            })
        }
    };

    // Derive the winning numbers from the verified randomness mixed with this
    // contract's address, so lotteries sharing a beacon draw independently.
    let winning = winning_numbers_for(
        randomness.as_slice(),
        env.contract.address.as_str(),
        config.numbers_per_ticket,
        config.number_max,
    );
    round.winning_numbers = Some(winning.clone());

    // Pass 1: count winners per tier (3/4/5/6 matches).
    let mut counts = TierCounts::default();
    let ticket_ids: Vec<String> = TICKETS
        .prefix(round_id)
        .keys(deps.storage, None, None, Order::Ascending)
        .collect::<StdResult<_>>()?;

    let mut ticket_matches: Vec<(String, u8)> = Vec::with_capacity(ticket_ids.len());
    for id in &ticket_ids {
        let ticket = TICKETS.load(deps.storage, (round_id, id.as_str()))?;
        let m = count_matches(&ticket.numbers, &winning);
        counts.add(m);
        ticket_matches.push((id.clone(), m));
    }

    // Fix per-tier per-winner payouts from the pool.
    let mut tiers = compute_prize_tiers(round.pool, &counts);

    // --- "Must Be Won" forced rolldown ------------------------------------
    // The jackpot pool must never roll over more than `max_dry_rounds`
    // consecutive dry rounds (no match-6 winner). On the round that would push
    // the streak to the cap, we FORCE the tier-6 (jackpot) allocation to roll
    // DOWN to the best-matching lower tier present, guaranteeing distribution.
    let jackpot_won = counts.six > 0;
    let dry_streak = DRY_STREAK.may_load(deps.storage)?.unwrap_or(0);
    // A round only counts toward the dry streak once it has genuine competition:
    // at least `MIN_PLAYERS_FOR_DRY_STREAK` distinct players. Empty rounds (which
    // previously grew the streak past the cap without ever having a winner to roll
    // down into) and single-player rounds (where the sole buyer would merely
    // harvest their own rolled-over pool) are NEUTRAL — they neither advance nor
    // reset the streak. This keeps the "Must Be Won" cap sound: it only counts
    // real rounds, where the forced rolldown can always find a lower-tier winner.
    let counts_toward_streak = round.player_count >= MIN_PLAYERS_FOR_DRY_STREAK;
    // Would settling this qualifying round WITHOUT a jackpot winner reach the cap?
    let force = counts_toward_streak
        && !jackpot_won
        && config.max_dry_rounds > 0
        && (dry_streak + 1) >= config.max_dry_rounds;

    let mut forced_paid = false;
    let mut boost_tier: u8 = 0;
    let mut rolldown_amount = Uint128::zero();
    if force {
        // Pick the best present lower tier in order [5, 4, 3].
        if let Some(b) = [5u8, 4u8, 3u8]
            .into_iter()
            .find(|t| counts.for_tier(*t) > 0)
        {
            // The jackpot (tier-6) allocation that would otherwise roll over.
            // Same checked math as `compute_prize_tiers` (guard div-by-zero).
            let jackpot_alloc = match round.pool.checked_mul(Uint128::from(TIER6_BPS)) {
                Ok(scaled) => scaled
                    .checked_div(Uint128::from(10_000u128))
                    .unwrap_or_default(),
                Err(_) => Uint128::zero(),
            };
            let winners = counts.for_tier(b);
            // Redistribute the jackpot allocation equally among tier-b winners.
            // Any integer remainder/dust (jackpot_alloc % winners) is NOT added
            // to any per-winner payout, so it stays in `leftover` and
            // rolls/sweeps as today — every usaf remains accounted for.
            let per_winner = jackpot_alloc
                .checked_div(Uint128::from(winners))
                .unwrap_or_default();
            if !per_winner.is_zero() {
                tiers.boost_tier(b, per_winner);
                forced_paid = true;
                boost_tier = b;
                // Amount actually redistributed to winners (excludes the dust
                // remainder, which rolls/sweeps unchanged).
                rolldown_amount = per_winner
                    .checked_mul(Uint128::from(winners))
                    .unwrap_or_default();
            }
        }
        // Edge case: if NO lower tier has any winner (no ticket matched >= 3),
        // we cannot force a payout from nothing. `forced_paid` stays false, the
        // jackpot allocation rolls over as usual, and the streak persists. The
        // "Must Be Won" guarantee therefore holds whenever the forced round has
        // any ticket matching >= 3 — which is the only case a payout is possible.
    }

    // Pass 2: assign each ticket its prize and mark winners.
    let mut winning_tickets: u64 = 0;
    let mut distributed = Uint128::zero();
    for (id, m) in &ticket_matches {
        let prize = tiers.payout_for_matches(*m);
        if !prize.is_zero() {
            winning_tickets += 1;
            distributed = distributed
                .checked_add(prize)
                .map_err(ContractError::Overflow)?;
        }
        TICKETS.update(deps.storage, (round_id, id.as_str()), |t| -> StdResult<_> {
            let mut t = t.expect("ticket exists (iterated above)");
            t.matches = *m;
            t.prize = prize;
            Ok(t)
        })?;
    }

    // Pool accounting: distributed must never exceed the pool.
    if distributed > round.pool {
        return Err(ContractError::PoolUnderflow {
            round_id,
            pool: round.pool.to_string(),
            requested: distributed.to_string(),
        });
    }
    let leftover = round
        .pool
        .checked_sub(distributed)
        .map_err(ContractError::Overflow)?;

    round.prize_tiers = tiers;
    round.winning_tickets = winning_tickets;
    round.status = RoundStatus::Settled;

    // Dust disposal (LOW #25): every usaf must be accounted. `distributed` backs
    // this round's pull-claims; the remainder `leftover` (unassigned tier
    // allocations for tiers with no winners + rounding dust) must go somewhere or
    // it strands as untracked contract balance. Previously it only rolled over on
    // a no-jackpot round with rollover enabled — on a jackpot win (or with
    // rollover disabled) it leaked and quietly accumulated. We now dispose of the
    // FULL leftover in every branch:
    //   - roll it into the next round when rollover is enabled (player-favourable,
    //     keeps funds in the prize system), OR
    //   - sweep it to the treasury when rollover is disabled, so WithdrawTreasury
    //     can reconcile it.
    // By construction `distributed + leftover == round.pool` (pre-draw), so
    // either disposition keeps every usaf accounted for.
    let rollover_amount = if config.rollover_on_no_winner {
        leftover
    } else {
        if !leftover.is_zero() {
            TREASURY.update(deps.storage, |t| -> Result<_, ContractError> {
                Ok(t.checked_add(leftover)?)
            })?;
        }
        Uint128::zero()
    };
    // The pool retained on this round is exactly what claims can draw down.
    round.pool = distributed;

    // Update the "Must Be Won" dry streak:
    //   - reset to 0 when the jackpot was won (naturally) or forced down to a
    //     lower tier;
    //   - grow by one on a qualifying (>= MIN_PLAYERS) dry round;
    //   - leave UNCHANGED on empty / single-player rounds (neutral) so the cap
    //     only ever counts rounds with real competition.
    let new_dry_streak = if jackpot_won || forced_paid {
        0
    } else if counts_toward_streak {
        dry_streak + 1
    } else {
        dry_streak
    };
    DRY_STREAK.save(deps.storage, &new_dry_streak)?;

    // Snapshot the streak onto the round so historical queries report the value
    // as of this round, not the live global streak. Save the round AFTER this.
    round.dry_streak_after = new_dry_streak;
    ROUNDS.save(deps.storage, round_id, &round)?;

    // Open the next round (id + 1) seeded with any rollover.
    let next_id = open_next_round(
        deps.storage,
        round_id,
        &config,
        env.block.time.seconds(),
        rollover_amount,
    )?;

    let mut event = Event::new("winsaf/draw")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("winning_numbers", numbers_csv(&winning))
        .add_attribute("winners_3", counts.three.to_string())
        .add_attribute("winners_4", counts.four.to_string())
        .add_attribute("winners_5", counts.five.to_string())
        .add_attribute("winners_6", counts.six.to_string())
        .add_attribute("distributed", distributed)
        .add_attribute("rollover", rollover_amount)
        .add_attribute("dry_streak", new_dry_streak.to_string())
        .add_attribute("dry_streak_counted", counts_toward_streak.to_string())
        .add_attribute("rolldown", forced_paid.to_string())
        .add_attribute("next_round_id", next_id.to_string());
    if forced_paid {
        event = event
            .add_attribute("rolldown_tier", boost_tier.to_string())
            .add_attribute("rolldown_amount", rolldown_amount);
    }

    Ok(Response::new().add_event(event))
}

/// The `closes_at` for a round opening at `opens_at`.
///
/// Without `Config.schedule_anchor` this is the legacy `opens_at +
/// draw_interval`, which drifts forward by the keeper latency between a round's
/// close and the `Draw` that opens its successor. With an anchor the close snaps
/// to the first grid point `anchor + k * draw_interval` strictly after
/// `opens_at`, so the schedule is stable and two instances sharing an anchor
/// draw together.
///
/// A round is never shorter than one full interval: if the next grid point is
/// less than `draw_interval / 4` away (a draw landing just before a grid point),
/// the following grid point is used so sales always have a usable window.
fn next_close_at(config: &Config, opens_at: u64) -> Result<u64, ContractError> {
    let interval = config.draw_interval;
    let overflow = || ContractError::InvalidConfig {
        reason: "draw_interval overflows round close time".to_string(),
    };
    let floating = opens_at.checked_add(interval).ok_or_else(overflow)?;

    let Some(anchor) = config.schedule_anchor else {
        return Ok(floating);
    };
    // Before the anchor, wait for the grid to start.
    if anchor > opens_at {
        return Ok(anchor);
    }
    // First grid point strictly after `opens_at`.
    let elapsed = opens_at - anchor;
    let steps = elapsed
        .checked_div(interval)
        .ok_or_else(overflow)?
        .checked_add(1)
        .ok_or_else(overflow)?;
    let mut candidate = steps
        .checked_mul(interval)
        .and_then(|off| anchor.checked_add(off))
        .ok_or_else(overflow)?;
    // Guarantee a usable sales window.
    if candidate - opens_at < interval / 4 {
        candidate = candidate.checked_add(interval).ok_or_else(overflow)?;
    }
    Ok(candidate)
}

/// Open the round following `prev_id`, seeded with `rollover_amount`, and make it
/// the current round. Shared by `execute_draw` (settle) and `execute_cancel_round`
/// (recovery) so the lifecycle always advances and never permanently halts.
/// Returns the new round id.
fn open_next_round(
    storage: &mut dyn cosmwasm_std::Storage,
    prev_id: u64,
    config: &Config,
    now: u64,
    rollover_amount: Uint128,
) -> Result<u64, ContractError> {
    let next_id = prev_id
        .checked_add(1)
        .ok_or_else(|| ContractError::InvalidConfig {
            reason: "round id overflow".to_string(),
        })?;
    let closes_at = next_close_at(config, now)?;
    let rolled_from = if rollover_amount.is_zero() {
        None
    } else {
        Some(prev_id)
    };
    // Fold any advance TopUpPool escrow into the new round's prize pool.
    let pending = PENDING_TOPUPS
        .may_load(storage, next_id)?
        .unwrap_or_default();
    if !pending.is_zero() {
        PENDING_TOPUPS.remove(storage, next_id);
    }
    let seed = rollover_amount
        .checked_add(pending)
        .map_err(ContractError::Overflow)?;
    let next_round =
        Round::new_open_with_top_up(next_id, now, closes_at, seed, rolled_from, pending);
    ROUNDS.save(storage, next_id, &next_round)?;
    TICKET_SEQ.save(storage, next_id, &0u64)?;
    CURRENT_ROUND.save(storage, &next_id)?;
    Ok(next_id)
}

// ---------------------------------------------------------------------------
// Cancel (recovery) — MEDIUM #15 / HIGH #7
// ---------------------------------------------------------------------------

/// Recover a `Drawing` round whose randomness never fulfilled, so buyer funds are
/// never trapped and the protocol never halts on an unfulfillable round.
///
/// Authorization / timing:
///   - drand + BLS mode: anyone (the admin included) may cancel only once
///     `closes_at + CANCEL_GRACE_SECONDS` has elapsed. The beacon is public
///     `DRAND_BEACON_DELAY_SECONDS` after close and anyone can relay it, so an
///     early cancel could only serve to discard an outcome someone dislikes.
///   - other modes: the admin may cancel a stuck round at any time; anyone may
///     once EITHER the commit-reveal `reveal_deadline` has passed OR
///     `closes_at + CANCEL_GRACE_SECONDS` has elapsed.
///
/// A round whose randomness is already `Fulfilled` must be drawn, not cancelled.
///
/// Effect:
///   - marks the round `Cancelled`,
///   - refunds ONLY what this round's tickets paid into the pool
///     (`Round::ticket_contributions`), pro-rata per ticket as a pull-refund
///     (assigned to `Ticket.prize`, claimed via `ClaimReward`, double-refund
///     guarded by `Ticket.claimed`),
///   - carries everything else (rollover from earlier rounds, promotional
///     top-ups, rounding dust) into the next round, so a cancel can never hand
///     the accumulated jackpot to the cancelled round's buyers, and
///   - opens the next round so `CURRENT_ROUND` advances and sales resume.
fn execute_cancel_round(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    round_id: u64,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;

    // Only a stuck round awaiting randomness can be cancelled.
    if round.status != RoundStatus::Drawing {
        return Err(ContractError::CannotCancel {
            round_id,
            reason: format!("round is {}, not drawing", status_str(&round.status)),
        });
    }

    // If randomness is already fulfilled the round must be drawn, not cancelled.
    let request = RANDOMNESS.may_load(deps.storage, round_id)?;
    if let Some(req) = &request {
        if matches!(req.status, RandomnessStatus::Fulfilled) {
            return Err(ContractError::CannotCancel {
                round_id,
                reason: "randomness already fulfilled — draw it instead".to_string(),
            });
        }
    }

    // Authorization: see the doc comment. In self-verifying drand mode nobody
    // gets an early cancel; otherwise the admin may cancel any time.
    let now = env.block.time.seconds();
    let is_admin = config.is_admin(&info.sender);
    let self_verifying = matches!(config.randomness_mode, RandomnessMode::Drand)
        && matches!(config.verify_mode, VerifyMode::Bls);
    if self_verifying {
        let grace_passed = now >= round.closes_at.saturating_add(CANCEL_GRACE_SECONDS);
        if !grace_passed {
            return Err(ContractError::CannotCancel {
                round_id,
                reason: "drand beacon can still be delivered; cancel opens after the grace period"
                    .to_string(),
            });
        }
    } else if !is_admin {
        let reveal_deadline_passed = request
            .as_ref()
            .and_then(|r| r.reveal_deadline)
            .map(|d| now > d)
            .unwrap_or(false);
        let grace_passed = now >= round.closes_at.saturating_add(CANCEL_GRACE_SECONDS);
        if !reveal_deadline_passed && !grace_passed {
            return Err(ContractError::CannotCancel {
                round_id,
                reason: "not admin and recovery timeout has not elapsed".to_string(),
            });
        }
    }

    // Trustless pro-rata refund of THIS round's ticket money only: the prize cut
    // (and any folded referral cut) its tickets paid in. Treasury/referral cuts
    // already left the pool, and money carried in from earlier rounds or added
    // as a promotional top-up is not this round's buyers' to take. Floor
    // division caps refunds at `contributions`, so `PoolUnderflow` can never
    // trigger; the remainder rolls forward.
    let ticket_count = round.ticket_count;
    let pool = round.pool;
    let contributions = round.ticket_contributions();
    let per_ticket = if ticket_count == 0 {
        Uint128::zero()
    } else {
        contributions
            .checked_div(Uint128::from(ticket_count))
            .unwrap_or_default()
    };

    let mut assigned = Uint128::zero();
    if !per_ticket.is_zero() {
        let ids: Vec<String> = TICKETS
            .prefix(round_id)
            .keys(deps.storage, None, None, Order::Ascending)
            .collect::<StdResult<_>>()?;
        for id in &ids {
            TICKETS.update(deps.storage, (round_id, id.as_str()), |t| -> StdResult<_> {
                let mut t = t.expect("ticket exists (iterated above)");
                // Refund overrides any (non-existent) prize; not yet claimed.
                t.prize = per_ticket;
                t.matches = 0;
                t.claimed = false;
                Ok(t)
            })?;
            assigned = assigned
                .checked_add(per_ticket)
                .map_err(ContractError::Overflow)?;
        }
    }

    // Everything not refunded (carried-in rollover, top-ups, rounding dust)
    // rolls into the next round.
    let carried = pool
        .checked_sub(assigned)
        .map_err(ContractError::Overflow)?;

    round.status = RoundStatus::Cancelled;
    // Retain exactly the assigned refunds on this round to back pull-claims.
    round.pool = assigned;
    ROUNDS.save(deps.storage, round_id, &round)?;

    // CRITICAL for liveness: advance the lifecycle so future rounds/sales resume.
    let next_id = open_next_round(deps.storage, round_id, &config, now, carried)?;

    let event = Event::new("winsaf/cancel")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("by", info.sender.to_string())
        .add_attribute("admin", is_admin.to_string())
        .add_attribute("refund_per_ticket", per_ticket)
        .add_attribute("refund_total", assigned)
        .add_attribute("carried_forward", carried)
        .add_attribute("next_round_id", next_id.to_string());

    Ok(Response::new().add_event(event))
}

// ---------------------------------------------------------------------------
// Claim prize
// ---------------------------------------------------------------------------

fn execute_claim_reward(
    deps: DepsMut,
    info: MessageInfo,
    round_id: u64,
    ticket_id: String,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let mut round = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;

    let mut ticket = TICKETS
        .may_load(deps.storage, (round_id, ticket_id.as_str()))?
        .ok_or_else(|| ContractError::TicketNotFound {
            round_id,
            ticket_id: ticket_id.clone(),
        })?;

    // Only the owner may claim.
    if ticket.owner != info.sender {
        return Err(ContractError::unauthorized("ticket owner"));
    }
    if ticket.prize.is_zero() {
        return Err(ContractError::NoPrize {
            round_id,
            ticket_id,
        });
    }
    if ticket.claimed {
        return Err(ContractError::AlreadyClaimed {
            round_id,
            ticket_id,
        });
    }

    // Pool accounting: never pay out more than the round holds.
    if ticket.prize > round.pool {
        return Err(ContractError::PoolUnderflow {
            round_id,
            pool: round.pool.to_string(),
            requested: ticket.prize.to_string(),
        });
    }

    let prize = ticket.prize;
    ticket.claimed = true;
    TICKETS.save(deps.storage, (round_id, ticket_id.as_str()), &ticket)?;

    round.pool = round
        .pool
        .checked_sub(prize)
        .map_err(ContractError::Overflow)?;
    ROUNDS.save(deps.storage, round_id, &round)?;

    let payout = CosmosMsg::Bank(BankMsg::Send {
        to_address: ticket.owner.to_string(),
        amount: vec![Coin::new(prize, config.denom.clone())],
    });

    let event = Event::new("winsaf/claim")
        .add_attribute("round_id", round_id.to_string())
        .add_attribute("ticket_id", ticket_id)
        .add_attribute("owner", ticket.owner.to_string())
        .add_attribute("prize", prize);

    Ok(Response::new().add_message(payout).add_event(event))
}

// ---------------------------------------------------------------------------
// Referral: bind / register code / claim
// ---------------------------------------------------------------------------

fn execute_bind_referrer(
    deps: DepsMut,
    info: MessageInfo,
    referrer: Option<String>,
    code: Option<String>,
) -> Result<Response, ContractError> {
    let referee = info.sender;

    // Bind-once: a present key is an existing, immutable binding.
    if REFERRER.has(deps.storage, &referee) {
        return Err(ContractError::AlreadyBound {
            referee: referee.to_string(),
        });
    }

    // Resolve the referrer from an explicit address or a referral code.
    let referrer = match (referrer, code) {
        (Some(addr), _) => deps.api.addr_validate(&addr)?,
        (None, Some(code)) => {
            let normalized = normalize_code(&code);
            REFERRAL_CODES
                .may_load(deps.storage, &normalized)?
                .ok_or(ContractError::UnknownReferralCode { code })?
        }
        (None, None) => {
            return Err(ContractError::InvalidConfig {
                reason: "provide either `referrer` or `code`".to_string(),
            })
        }
    };

    // Anti-abuse: no self-referral / no trivial cycle (referrer != referee).
    if referrer == referee {
        return Err(ContractError::SelfReferral);
    }

    bind_referrer(deps.storage, &referee, &referrer)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/bind_referrer")
            .add_attribute("referee", referee)
            .add_attribute("referrer", referrer),
    ))
}

fn execute_register_code(
    deps: DepsMut,
    info: MessageInfo,
    code: String,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    validate_code(&code)?;
    let normalized = normalize_code(&code);

    if let Some(existing) = REFERRAL_CODES.may_load(deps.storage, &normalized)? {
        // Idempotent for the same owner; conflict for a different one.
        if existing != info.sender {
            return Err(ContractError::unauthorized("code owner"));
        }
    } else if !config.open_code_registration && !config.is_admin(&info.sender) {
        // Anti-squatting (LOW #26): when permissionless registration is off
        // (default), only the admin may claim a NEW code, so reserved
        // brand/influencer codes cannot be front-run. Owners may still
        // re-register (idempotently) their existing codes above regardless.
        return Err(ContractError::unauthorized(
            "admin (code registration is closed)",
        ));
    }
    REFERRAL_CODES.save(deps.storage, &normalized, &info.sender)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/register_code")
            .add_attribute("code", normalized)
            .add_attribute("owner", info.sender),
    ))
}

fn execute_claim_referral(deps: DepsMut, info: MessageInfo) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let claimant = info.sender;

    let pending = REFERRAL_EARNINGS
        .may_load(deps.storage, &claimant)?
        .unwrap_or_default();

    if pending.is_zero() || pending < config.min_claim_usaf {
        return Err(ContractError::NothingToClaim);
    }

    // Zero out first (checks-effects-interactions); the bank send is dispatched
    // after this handler returns Ok.
    REFERRAL_EARNINGS.save(deps.storage, &claimant, &Uint128::zero())?;
    REFERRAL_TOTALS.update(deps.storage, &claimant, |t| -> Result<_, ContractError> {
        let mut totals = t.unwrap_or_default();
        totals.lifetime_claimed = totals.lifetime_claimed.checked_add(pending)?;
        Ok(totals)
    })?;

    let payout = CosmosMsg::Bank(BankMsg::Send {
        to_address: claimant.to_string(),
        amount: vec![Coin::new(pending, config.denom.clone())],
    });

    Ok(Response::new().add_message(payout).add_event(
        Event::new("winsaf/claim_referral")
            .add_attribute("referrer", claimant)
            .add_attribute("amount", pending),
    ))
}

// ---------------------------------------------------------------------------
// Treasury withdraw
// ---------------------------------------------------------------------------

fn execute_withdraw_treasury(
    deps: DepsMut,
    info: MessageInfo,
    to: String,
    amount: Uint128,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }
    if amount.is_zero() {
        return Err(ContractError::ZeroWithdraw);
    }

    let recipient = deps.api.addr_validate(&to)?;

    let available = TREASURY.load(deps.storage)?;
    if amount > available {
        return Err(ContractError::InsufficientTreasury {
            requested: amount.to_string(),
            available: available.to_string(),
        });
    }
    let remaining = available
        .checked_sub(amount)
        .map_err(ContractError::Overflow)?;
    TREASURY.save(deps.storage, &remaining)?;

    let send = CosmosMsg::Bank(BankMsg::Send {
        to_address: recipient.to_string(),
        amount: vec![Coin::new(amount, config.denom.clone())],
    });

    Ok(Response::new().add_message(send).add_event(
        Event::new("winsaf/withdraw_treasury")
            .add_attribute("by", info.sender)
            .add_attribute("to", recipient)
            .add_attribute("amount", amount)
            .add_attribute("remaining", remaining),
    ))
}

// ---------------------------------------------------------------------------
// TopUpPool / CancelPendingTopUp (promotional seed, no tickets)
// ---------------------------------------------------------------------------

/// Admin seeds a round prize pool without minting tickets. Immediate credit if
/// the round is Open; otherwise escrow for a future `round_id`.
fn execute_top_up_pool(
    deps: DepsMut,
    info: MessageInfo,
    round_id: u64,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }

    let amount = must_pay_denom_only(&info.funds, &config.denom)?;

    if let Some(mut round) = ROUNDS.may_load(deps.storage, round_id)? {
        if !round.status.accepts_tickets() {
            return Err(ContractError::RoundNotOpenForTopUp {
                round_id,
                status: status_str(&round.status),
            });
        }
        round.pool = round
            .pool
            .checked_add(amount)
            .map_err(ContractError::Overflow)?;
        round.top_up_total = round
            .top_up_total
            .checked_add(amount)
            .map_err(ContractError::Overflow)?;
        ROUNDS.save(deps.storage, round_id, &round)?;

        return Ok(Response::new().add_event(
            Event::new("winsaf/top_up_pool")
                .add_attribute("by", info.sender)
                .add_attribute("round_id", round_id.to_string())
                .add_attribute("amount", amount)
                .add_attribute("mode", "immediate")
                .add_attribute("pool", round.pool)
                .add_attribute("top_up_total", round.top_up_total),
        ));
    }

    let current = CURRENT_ROUND.load(deps.storage)?;
    if round_id <= current {
        // Missing round at/before current means a gap or past id — reject.
        return Err(ContractError::RoundNotFound { round_id });
    }

    let pending = PENDING_TOPUPS
        .may_load(deps.storage, round_id)?
        .unwrap_or_default();
    let pending_total = pending
        .checked_add(amount)
        .map_err(ContractError::Overflow)?;
    PENDING_TOPUPS.save(deps.storage, round_id, &pending_total)?;

    Ok(Response::new().add_event(
        Event::new("winsaf/top_up_pool")
            .add_attribute("by", info.sender)
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("amount", amount)
            .add_attribute("mode", "pending")
            .add_attribute("pending_total", pending_total),
    ))
}

/// Admin refunds escrowed top-up for a future round that has not opened yet.
fn execute_cancel_pending_top_up(
    deps: DepsMut,
    info: MessageInfo,
    round_id: u64,
) -> Result<Response, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }
    nonpayable(&info)?;

    // Once a round exists it has already absorbed (or rejected) the escrow.
    if ROUNDS.may_load(deps.storage, round_id)?.is_some() {
        return Err(ContractError::NoPendingTopUp { round_id });
    }

    let amount = PENDING_TOPUPS
        .may_load(deps.storage, round_id)?
        .unwrap_or_default();
    if amount.is_zero() {
        return Err(ContractError::NoPendingTopUp { round_id });
    }
    PENDING_TOPUPS.remove(deps.storage, round_id);

    let send = CosmosMsg::Bank(BankMsg::Send {
        to_address: info.sender.to_string(),
        amount: vec![Coin::new(amount, config.denom.clone())],
    });

    Ok(Response::new().add_message(send).add_event(
        Event::new("winsaf/cancel_pending_top_up")
            .add_attribute("by", info.sender)
            .add_attribute("round_id", round_id.to_string())
            .add_attribute("amount", amount),
    ))
}

// ---------------------------------------------------------------------------
// SetConfig / pause
// ---------------------------------------------------------------------------

/// Grouped `SetConfig` args to keep the function signature under control.
struct SetConfigArgs {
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
    reveal_timeout: Option<u64>,
    open_code_registration: Option<bool>,
    max_dry_rounds: Option<u64>,
    schedule_anchor: Option<u64>,
    clear_schedule_anchor: bool,
    add_submitters: Option<Vec<String>>,
    remove_submitters: Option<Vec<String>>,
}

fn execute_set_config(
    deps: DepsMut,
    info: MessageInfo,
    args: SetConfigArgs,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }

    // --- MEDIUM #16 guardrails ---------------------------------------------
    // (1) Refuse security downgrades to Mock randomness / Dev verify unless this
    //     wasm was compiled with the `dev-randomness` feature. The deployable
    //     artifact is built WITHOUT it (scripts/optimize.sh), so a live/testnet
    //     contract holding real funds can never be switched to attacker-chosen
    //     randomness via SetConfig.
    #[cfg(not(feature = "dev-randomness"))]
    if matches!(args.randomness_mode, Some(RandomnessMode::Mock)) {
        return Err(ContractError::InvalidConfig {
            reason: "Mock randomness cannot be enabled in a production build".to_string(),
        });
    }
    #[cfg(not(feature = "dev-randomness"))]
    if matches!(args.verify_mode, Some(VerifyMode::Dev)) {
        return Err(ContractError::InvalidConfig {
            reason: "Dev verify mode cannot be enabled in a production build".to_string(),
        });
    }

    // (2) Freeze fairness/economics-affecting config while a round is in flight
    //     (Open or Drawing) so tickets sold under the old economics/randomness
    //     are never re-priced or re-randomized mid-round. These changes apply
    //     from the NEXT round only. Admin/min_claim/submitter/timeout edits
    //     stay allowed mid-round.
    let round_id = CURRENT_ROUND.load(deps.storage)?;
    let status = ROUNDS.load(deps.storage, round_id)?.status;
    let in_flight = matches!(status, RoundStatus::Open | RoundStatus::Drawing);
    // drand genesis/period decide which beacon a close binds (a past, public one
    // if moved), and the rollover flag decides whether an unwon jackpot stays
    // with players or sweeps to the treasury, so both are frozen mid-round too.
    if in_flight
        && (args.randomness_mode.is_some()
            || args.verify_mode.is_some()
            || args.ticket_price.is_some()
            || args.split.is_some()
            || args.drand_pubkey.is_some()
            || args.drand_chain_hash.is_some()
            || args.drand_genesis_time.is_some()
            || args.drand_period.is_some()
            || args.rollover_on_no_winner.is_some())
    {
        return Err(ContractError::InvalidConfig {
            reason:
                "randomness/verify/price/split/rollover changes are only allowed between rounds"
                    .to_string(),
        });
    }

    let mut changed: Vec<Attribute> = Vec::new();

    if let Some(a) = args.admin {
        config.admin = deps.api.addr_validate(&a)?;
        changed.push(Attribute::new("admin", config.admin.to_string()));
    }
    if let Some(p) = args.ticket_price {
        if p.denom != config.denom {
            return Err(ContractError::InvalidConfig {
                reason: format!("ticket_price denom must be '{}'", config.denom),
            });
        }
        if p.amount.is_zero() {
            return Err(ContractError::InvalidConfig {
                reason: "ticket_price must be non-zero".to_string(),
            });
        }
        config.ticket_price = p.clone();
        changed.push(Attribute::new("ticket_price", p.amount));
    }
    if let Some(d) = args.draw_interval {
        if d == 0 {
            return Err(ContractError::InvalidConfig {
                reason: "draw_interval must be non-zero".to_string(),
            });
        }
        config.draw_interval = d;
        changed.push(Attribute::new("draw_interval", d.to_string()));
    }
    if let Some(s) = args.split {
        s.validate()?;
        config.split = s;
        changed.push(Attribute::new("split_prize_bps", s.prize_bps.to_string()));
        changed.push(Attribute::new(
            "split_referral_bps",
            s.referral_bps.to_string(),
        ));
        changed.push(Attribute::new(
            "split_treasury_bps",
            s.treasury_bps.to_string(),
        ));
    }
    if let Some(ro) = args.rollover_on_no_winner {
        config.rollover_on_no_winner = ro;
        changed.push(Attribute::new("rollover_on_no_winner", ro.to_string()));
    }
    if let Some(m) = args.randomness_mode {
        changed.push(Attribute::new("randomness_mode", m.as_str()));
        config.randomness_mode = m;
    }
    if let Some(v) = args.verify_mode {
        config.verify_mode = v;
        changed.push(Attribute::new(
            "verify_mode",
            verify_mode_str(&config.verify_mode),
        ));
    }
    if let Some(pk) = args.drand_pubkey {
        config.drand_pubkey = pk;
        changed.push(Attribute::new("drand_pubkey", "updated"));
    }
    if let Some(ch) = args.drand_chain_hash {
        config.drand_chain_hash = ch;
        changed.push(Attribute::new("drand_chain_hash", "updated"));
    }
    if let Some(g) = args.drand_genesis_time {
        config.drand_genesis_time = g;
        changed.push(Attribute::new("drand_genesis_time", g.to_string()));
    }
    if let Some(p) = args.drand_period {
        config.drand_period = p;
        changed.push(Attribute::new("drand_period", p.to_string()));
    }
    if let Some(v) = args.min_claim_usaf {
        config.min_claim_usaf = v;
        changed.push(Attribute::new("min_claim_usaf", v));
    }
    if let Some(t) = args.reveal_timeout {
        config.reveal_timeout = t;
        changed.push(Attribute::new("reveal_timeout", t.to_string()));
    }
    if let Some(o) = args.open_code_registration {
        config.open_code_registration = o;
        changed.push(Attribute::new("open_code_registration", o.to_string()));
    }
    if let Some(mdr) = args.max_dry_rounds {
        config.max_dry_rounds = mdr;
        changed.push(Attribute::new("max_dry_rounds", mdr.to_string()));
    }
    // Setting an anchor wins over clearing it, so a single call is unambiguous.
    if let Some(anchor) = args.schedule_anchor {
        config.schedule_anchor = Some(anchor);
        changed.push(Attribute::new("schedule_anchor", anchor.to_string()));
    } else if args.clear_schedule_anchor {
        config.schedule_anchor = None;
        changed.push(Attribute::new("schedule_anchor", "cleared"));
    }
    if let Some(add) = args.add_submitters {
        for a in add {
            let addr = deps.api.addr_validate(&a)?;
            if !config.authorized_submitters.contains(&addr) {
                config.authorized_submitters.push(addr.clone());
                changed.push(Attribute::new("add_submitter", addr));
            }
        }
    }
    if let Some(remove) = args.remove_submitters {
        for r in remove {
            let addr = deps.api.addr_validate(&r)?;
            config.authorized_submitters.retain(|a| *a != addr);
            changed.push(Attribute::new("remove_submitter", addr));
        }
    }

    validate_randomness_config(&config)?;
    CONFIG.save(deps.storage, &config)?;

    Ok(Response::new().add_event(Event::new("winsaf/set_config").add_attributes(changed)))
}

fn execute_set_paused(
    deps: DepsMut,
    info: MessageInfo,
    paused: bool,
) -> Result<Response, ContractError> {
    let mut config = CONFIG.load(deps.storage)?;
    if !config.is_admin(&info.sender) {
        return Err(ContractError::unauthorized("admin"));
    }
    config.paused = paused;
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new()
        .add_event(Event::new("winsaf/pause").add_attribute("paused", paused.to_string())))
}

// ===========================================================================
// Query
// ===========================================================================

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> Result<Binary, ContractError> {
    match msg {
        QueryMsg::Config {} => Ok(to_json_binary(&CONFIG.load(deps.storage)?)?),
        QueryMsg::CurrentRound {} => {
            let id = CURRENT_ROUND.load(deps.storage)?;
            Ok(to_json_binary(&query_round(deps, id)?)?)
        }
        QueryMsg::Round { round_id } => Ok(to_json_binary(&query_round(deps, round_id)?)?),
        QueryMsg::Tickets {
            round_id,
            owner,
            start_after,
            limit,
        } => Ok(to_json_binary(&query_tickets(
            deps,
            round_id,
            owner,
            start_after,
            limit,
        )?)?),
        QueryMsg::Prize { round_id, owner } => {
            Ok(to_json_binary(&query_prize(deps, round_id, owner)?)?)
        }
        QueryMsg::Referrer { referee } => Ok(to_json_binary(&query_referrer(deps, referee)?)?),
        QueryMsg::ReferralSummary { addr } => {
            Ok(to_json_binary(&query_referral_summary(deps, addr)?)?)
        }
        QueryMsg::TreasuryBalance {} => Ok(to_json_binary(&query_treasury_balance(deps)?)?),
        QueryMsg::PendingTopUp { round_id } => {
            Ok(to_json_binary(&query_pending_top_up(deps, round_id)?)?)
        }
    }
}

fn query_round(deps: Deps, round_id: u64) -> Result<RoundResponse, ContractError> {
    let r = ROUNDS
        .load(deps.storage, round_id)
        .map_err(|_| ContractError::RoundNotFound { round_id })?;
    let randomness = RANDOMNESS.may_load(deps.storage, round_id)?;
    // For a Settled round report the streak snapshot taken at its draw; for a
    // still open/drawing (or cancelled) round report the live global streak,
    // which is what "must be won in K rounds" is measured against right now.
    let dry_streak = if matches!(r.status, RoundStatus::Settled) {
        r.dry_streak_after
    } else {
        DRY_STREAK.may_load(deps.storage)?.unwrap_or(0)
    };
    Ok(RoundResponse {
        id: r.id,
        status: r.status,
        pool: r.pool,
        ticket_count: r.ticket_count,
        player_count: r.player_count,
        opens_at: r.opens_at,
        closes_at: r.closes_at,
        winning_numbers: r.winning_numbers,
        prize_tiers: r.prize_tiers,
        rolled_over_from: r.rolled_over_from,
        winning_tickets: r.winning_tickets,
        randomness,
        dry_streak,
        top_up_total: r.top_up_total,
        rollover_in: r.rollover_in,
    })
}

fn query_tickets(
    deps: Deps,
    round_id: u64,
    owner: Option<String>,
    start_after: Option<String>,
    limit: Option<u32>,
) -> Result<TicketsResponse, ContractError> {
    let owner = owner.map(|o| deps.api.addr_validate(&o)).transpose()?;
    let limit = limit.unwrap_or(DEFAULT_QUERY_LIMIT).min(MAX_QUERY_LIMIT) as usize;
    let start = start_after.as_deref().map(Bound::exclusive);

    let mut out: Vec<TicketInfo> = Vec::new();
    for item in TICKETS
        .prefix(round_id)
        .range(deps.storage, start, None, Order::Ascending)
    {
        if out.len() >= limit {
            break;
        }
        let (ticket_id, ticket) = item?;
        if let Some(o) = &owner {
            if ticket.owner != *o {
                continue;
            }
        }
        out.push(TicketInfo { ticket_id, ticket });
    }

    Ok(TicketsResponse { tickets: out })
}

fn query_prize(deps: Deps, round_id: u64, owner: String) -> Result<PrizeResponse, ContractError> {
    let owner_addr = deps.api.addr_validate(&owner)?;
    if !ROUNDS.has(deps.storage, round_id) {
        return Err(ContractError::RoundNotFound { round_id });
    }

    let mut claimable = Uint128::zero();
    let mut claimed = Uint128::zero();
    let mut winning_ticket_ids: Vec<String> = Vec::new();

    for item in TICKETS
        .prefix(round_id)
        .range(deps.storage, None, None, Order::Ascending)
    {
        let (id, ticket) = item?;
        if ticket.owner != owner_addr || ticket.prize.is_zero() {
            continue;
        }
        winning_ticket_ids.push(id);
        if ticket.claimed {
            claimed = claimed.checked_add(ticket.prize)?;
        } else {
            claimable = claimable.checked_add(ticket.prize)?;
        }
    }

    Ok(PrizeResponse {
        round_id,
        owner,
        claimable,
        claimed,
        winning_ticket_ids,
    })
}

fn query_referrer(deps: Deps, referee: String) -> Result<ReferrerResponse, ContractError> {
    let referee = deps.api.addr_validate(&referee)?;
    let referrer = REFERRER.may_load(deps.storage, &referee)?;
    Ok(ReferrerResponse {
        referrer: referrer.map(|a| a.to_string()),
    })
}

fn query_referral_summary(
    deps: Deps,
    addr: String,
) -> Result<ReferralSummaryResponse, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let addr = deps.api.addr_validate(&addr)?;
    let pending = REFERRAL_EARNINGS
        .may_load(deps.storage, &addr)?
        .unwrap_or_default();
    let totals = REFERRAL_TOTALS
        .may_load(deps.storage, &addr)?
        .unwrap_or_default();
    Ok(ReferralSummaryResponse {
        addr: addr.to_string(),
        denom: config.denom,
        pending,
        referees: totals.referees,
        lifetime_earned: totals.lifetime_earned,
        lifetime_claimed: totals.lifetime_claimed,
    })
}

fn query_pending_top_up(deps: Deps, round_id: u64) -> Result<PendingTopUpResponse, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let amount = PENDING_TOPUPS
        .may_load(deps.storage, round_id)?
        .unwrap_or_default();
    Ok(PendingTopUpResponse {
        round_id,
        amount,
        denom: config.denom,
    })
}

fn query_treasury_balance(deps: Deps) -> Result<TreasuryBalanceResponse, ContractError> {
    let config = CONFIG.load(deps.storage)?;
    let balance = TREASURY.load(deps.storage)?;
    Ok(TreasuryBalanceResponse {
        balance,
        denom: config.denom,
    })
}

// ===========================================================================
// Migrate
// ===========================================================================

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, _env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    let current = get_contract_version(deps.storage)?;
    if current.contract != CONTRACT_NAME {
        return Err(ContractError::InvalidMigration {
            expected: CONTRACT_NAME.to_string(),
            found: current.contract,
        });
    }
    // Serde-default field additions (Config / Round / RandomnessRequest across the
    // security-hardening + rolldown upgrades) migrate WITHOUT an explicit data step
    // (reveal_timeout=0, open_code_registration=false, ticket_entropy=zero,
    // committer/commit_height/reveal_deadline=None, max_dry_rounds=0, DRY_STREAK
    // absent→0, Round.dry_streak_after=0). The admin may `SetConfig` a non-zero
    // `reveal_timeout` post-migration.
    //
    // Optional config rewrites: adopt parameters `SetConfig` cannot change — the
    // number domain (`number_max` / `numbers_per_ticket`) chiefly — so a live
    // contract can move to real params in place. Applied atomically with the same
    // validation as instantiate.
    let mut config = CONFIG.load(deps.storage)?;
    let mut config_changed = false;
    if let Some(nm) = msg.number_max {
        config.number_max = nm;
        config_changed = true;
    }
    if let Some(npt) = msg.numbers_per_ticket {
        config.numbers_per_ticket = npt;
        config_changed = true;
    }
    if msg.number_max.is_some() || msg.numbers_per_ticket.is_some() {
        validate_number_domain(config.numbers_per_ticket, config.number_max)?;
    }
    if let Some(di) = msg.draw_interval {
        if di == 0 {
            return Err(ContractError::InvalidConfig {
                reason: "draw_interval must be non-zero".to_string(),
            });
        }
        config.draw_interval = di;
        config_changed = true;
    }
    if let Some(mdr) = msg.max_dry_rounds {
        config.max_dry_rounds = mdr;
        config_changed = true;
    }
    if let Some(anchor) = msg.schedule_anchor {
        config.schedule_anchor = Some(anchor);
        config_changed = true;
    }

    // Randomness mechanism switch (e.g. commit-reveal -> drand). Only safe while
    // no draw is in flight: the current round must still be open, with no
    // randomness requested. Its close then binds the new mechanism.
    let randomness_switch = msg.randomness_mode.is_some()
        || msg.verify_mode.is_some()
        || msg.drand_pubkey.is_some()
        || msg.drand_chain_hash.is_some()
        || msg.drand_genesis_time.is_some()
        || msg.drand_period.is_some();
    if randomness_switch {
        let current_id = CURRENT_ROUND.load(deps.storage)?;
        let current_round = ROUNDS.load(deps.storage, current_id)?;
        if !current_round.status.accepts_tickets()
            || RANDOMNESS.may_load(deps.storage, current_id)?.is_some()
        {
            return Err(ContractError::MigrationBlocked {
                reason: format!(
                    "round {current_id} has a draw in flight; switch randomness while it is open"
                ),
            });
        }
        if let Some(mode) = msg.randomness_mode {
            config.randomness_mode = mode;
        }
        if let Some(verify) = msg.verify_mode {
            config.verify_mode = verify;
        }
        if let Some(pk) = msg.drand_pubkey {
            config.drand_pubkey = pk;
        }
        if let Some(hash) = msg.drand_chain_hash {
            config.drand_chain_hash = hash;
        }
        if let Some(genesis) = msg.drand_genesis_time {
            config.drand_genesis_time = genesis;
        }
        if let Some(period) = msg.drand_period {
            config.drand_period = period;
        }
        // Drand needs genesis/period to bind the future beacon; default to
        // quicknet when the stored config never had them (commit-reveal era).
        if matches!(config.randomness_mode, RandomnessMode::Drand) {
            if config.drand_genesis_time == 0 {
                config.drand_genesis_time = DRAND_QUICKNET_GENESIS;
            }
            if config.drand_period == 0 {
                config.drand_period = DRAND_QUICKNET_PERIOD;
            }
        }
        validate_randomness_config(&config)?;
        config_changed = true;
    }

    if config_changed {
        CONFIG.save(deps.storage, &config)?;
    }

    // Backfill how much of the current round's pool was carried in from earlier
    // rounds (rounds opened before `rollover_in` existed default to zero).
    let mut rollover_backfill = Uint128::zero();
    if let Some(rollover_in) = msg.current_round_rollover_in {
        let current_id = CURRENT_ROUND.load(deps.storage)?;
        let mut current_round = ROUNDS.load(deps.storage, current_id)?;
        let carried_max = current_round
            .pool
            .saturating_sub(current_round.top_up_total);
        if rollover_in > carried_max {
            return Err(ContractError::MigrationBlocked {
                reason: format!(
                    "rollover_in {rollover_in} exceeds round {current_id} pool minus top-ups ({carried_max})"
                ),
            });
        }
        current_round.rollover_in = rollover_in;
        ROUNDS.save(deps.storage, current_id, &current_round)?;
        rollover_backfill = rollover_in;
    }

    // Optionally clear an inflated "Must Be Won" streak (pre-fix empty rounds).
    if msg.reset_dry_streak {
        DRY_STREAK.save(deps.storage, &0u64)?;
    }

    // Void prizes won by tickets minted after sales had closed. The amount leaves
    // the settled round's pool (which only backs its outstanding claims) and goes
    // back to players as carried-over jackpot, or to the treasury.
    let mut void_events: Vec<Event> = Vec::new();
    let mut voided_total = Uint128::zero();
    if !msg.void_tickets.is_empty() {
        let current_id = CURRENT_ROUND.load(deps.storage)?;
        if !msg.void_to_treasury
            && !ROUNDS
                .load(deps.storage, current_id)?
                .status
                .accepts_tickets()
        {
            return Err(ContractError::MigrationBlocked {
                reason: format!("round {current_id} must be open to receive voided prizes"),
            });
        }
        for r in &msg.void_tickets {
            let key = (r.round_id, r.ticket_id.as_str());
            let mut ticket = TICKETS.may_load(deps.storage, key)?.ok_or_else(|| {
                ContractError::TicketNotFound {
                    round_id: r.round_id,
                    ticket_id: r.ticket_id.clone(),
                }
            })?;
            if ticket.claimed {
                return Err(ContractError::AlreadyClaimed {
                    round_id: r.round_id,
                    ticket_id: r.ticket_id.clone(),
                });
            }
            if ticket.prize.is_zero() {
                return Err(ContractError::NoPrize {
                    round_id: r.round_id,
                    ticket_id: r.ticket_id.clone(),
                });
            }
            let prize = ticket.prize;
            let mut settled = ROUNDS.load(deps.storage, r.round_id).map_err(|_| {
                ContractError::RoundNotFound {
                    round_id: r.round_id,
                }
            })?;
            settled.pool = settled
                .pool
                .checked_sub(prize)
                .map_err(ContractError::Overflow)?;
            ROUNDS.save(deps.storage, r.round_id, &settled)?;

            ticket.prize = Uint128::zero();
            ticket.voided = true;
            TICKETS.save(deps.storage, key, &ticket)?;

            voided_total = voided_total
                .checked_add(prize)
                .map_err(ContractError::Overflow)?;
            void_events.push(
                Event::new("winsaf/void_ticket")
                    .add_attribute("round_id", r.round_id.to_string())
                    .add_attribute("ticket_id", r.ticket_id.clone())
                    .add_attribute("owner", ticket.owner.to_string())
                    .add_attribute("prize", prize),
            );
        }
        if msg.void_to_treasury {
            TREASURY.update(deps.storage, |t| -> Result<_, ContractError> {
                Ok(t.checked_add(voided_total)?)
            })?;
        } else {
            let mut current_round = ROUNDS.load(deps.storage, current_id)?;
            current_round.pool = current_round
                .pool
                .checked_add(voided_total)
                .map_err(ContractError::Overflow)?;
            current_round.rollover_in = current_round
                .rollover_in
                .checked_add(voided_total)
                .map_err(ContractError::Overflow)?;
            ROUNDS.save(deps.storage, current_id, &current_round)?;
        }
    }

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    Ok(Response::new().add_events(void_events).add_event(
        Event::new("winsaf/migrate")
            .add_attribute("from_version", current.version)
            .add_attribute("to_version", CONTRACT_VERSION)
            .add_attribute("config_rewritten", config_changed.to_string())
            .add_attribute("number_max", config.number_max.to_string())
            .add_attribute("draw_interval", config.draw_interval.to_string())
            .add_attribute(
                "schedule_anchor",
                config
                    .schedule_anchor
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".to_string()),
            )
            .add_attribute("dry_streak_reset", msg.reset_dry_streak.to_string())
            .add_attribute("randomness_mode", config.randomness_mode.as_str())
            .add_attribute("verify_mode", verify_mode_str(&config.verify_mode))
            .add_attribute("drand_chain_hash", config.drand_chain_hash.clone())
            .add_attribute("rollover_backfill", rollover_backfill)
            .add_attribute("voided_count", msg.void_tickets.len().to_string())
            .add_attribute("voided_total", voided_total)
            .add_attribute(
                "voided_to",
                if msg.void_to_treasury {
                    "treasury"
                } else {
                    "current_round"
                },
            ),
    ))
}

// ===========================================================================
// Helpers
// ===========================================================================

/// Zero-padded, lexically-sortable ticket id from a per-round sequence.
pub fn ticket_id(seq: u64) -> String {
    format!("{seq:0width$}", width = TICKET_ID_WIDTH)
}

fn status_str(s: &RoundStatus) -> String {
    match s {
        RoundStatus::Open => "open",
        RoundStatus::Drawing => "drawing",
        RoundStatus::Drawn => "drawn",
        RoundStatus::Settled => "settled",
        RoundStatus::Cancelled => "cancelled",
    }
    .to_string()
}

fn verify_mode_str(v: &VerifyMode) -> &'static str {
    match v {
        VerifyMode::Bls => "bls",
        VerifyMode::Dev => "dev",
    }
}

fn numbers_csv(numbers: &[u8]) -> String {
    numbers
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn validate_addrs(deps: Deps, addrs: &[String]) -> Result<Vec<Addr>, ContractError> {
    let mut out: Vec<Addr> = Vec::with_capacity(addrs.len());
    for a in addrs {
        let addr = deps.api.addr_validate(a)?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    Ok(out)
}

/// Cross-field randomness config validation. drand+bls needs a well-formed group
/// public key and a chain hash. Production builds reject Mock/Dev and require
/// Bls whenever randomness_mode is Drand.
fn validate_randomness_config(config: &Config) -> Result<(), ContractError> {
    // Production wasm (not unit tests, not `dev-randomness`) rejects Mock/Dev.
    #[cfg(not(any(test, feature = "dev-randomness")))]
    {
        if matches!(config.randomness_mode, RandomnessMode::Mock) {
            return Err(ContractError::InvalidConfig {
                reason: "Mock randomness cannot be enabled in a production build".to_string(),
            });
        }
        if matches!(config.verify_mode, VerifyMode::Dev) {
            return Err(ContractError::InvalidConfig {
                reason: "Dev verify mode cannot be enabled in a production build".to_string(),
            });
        }
    }

    if matches!(config.randomness_mode, RandomnessMode::Drand) {
        if config.drand_chain_hash.is_empty() {
            return Err(ContractError::InvalidConfig {
                reason: "drand_chain_hash is required in drand mode".to_string(),
            });
        }
        // The beacon round a round consumes is derived from `closes_at` using the
        // genesis/period, so both must be set for the future-round binding to work.
        if config.drand_period == 0 || config.drand_genesis_time == 0 {
            return Err(ContractError::InvalidConfig {
                reason: "drand mode requires non-zero drand_genesis_time and drand_period"
                    .to_string(),
            });
        }
        // Drand without BLS is Mock-level control under a production-looking mode.
        #[cfg(not(any(test, feature = "dev-randomness")))]
        if !matches!(config.verify_mode, VerifyMode::Bls) {
            return Err(ContractError::InvalidConfig {
                reason: "drand mode requires Bls verification in a production build".to_string(),
            });
        }
        if matches!(config.verify_mode, VerifyMode::Bls) && config.drand_pubkey.len() != G2_LEN {
            return Err(ContractError::InvalidPubkey {
                reason: format!(
                    "drand mode with BLS verification requires a {G2_LEN}-byte G2 public key"
                ),
            });
        }
    }
    Ok(())
}

fn validate_number_domain(numbers_per_ticket: u8, number_max: u8) -> Result<(), ContractError> {
    if numbers_per_ticket == 0 {
        return Err(ContractError::InvalidConfig {
            reason: "numbers_per_ticket must be > 0".to_string(),
        });
    }
    if number_max == 0 || (number_max as u16) < numbers_per_ticket as u16 {
        return Err(ContractError::InvalidConfig {
            reason: "number_max must be >= numbers_per_ticket".to_string(),
        });
    }
    Ok(())
}

/// Validate a buyer-supplied set of picks: exactly `numbers_per_ticket` distinct
/// numbers, each in `1..=number_max`. Returns them sorted ascending.
fn validate_ticket_numbers(numbers: &[u8], config: &Config) -> Result<Vec<u8>, ContractError> {
    validate_number_domain(config.numbers_per_ticket, config.number_max)?;
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    if sorted.len() != config.numbers_per_ticket as usize {
        return Err(ContractError::InvalidNumbers {
            expected: config.numbers_per_ticket,
            number_max: config.number_max,
            reason: format!("count {}", sorted.len()),
        });
    }
    for w in sorted.windows(2) {
        if w[0] == w[1] {
            return Err(ContractError::InvalidNumbers {
                expected: config.numbers_per_ticket,
                number_max: config.number_max,
                reason: format!("duplicate {}", w[0]),
            });
        }
    }
    if let Some(&first) = sorted.first() {
        if first < 1 {
            return Err(ContractError::InvalidNumbers {
                expected: config.numbers_per_ticket,
                number_max: config.number_max,
                reason: "value < 1".to_string(),
            });
        }
    }
    if let Some(&last) = sorted.last() {
        if last > config.number_max {
            return Err(ContractError::InvalidNumbers {
                expected: config.numbers_per_ticket,
                number_max: config.number_max,
                reason: format!("value {last} > {}", config.number_max),
            });
        }
    }
    Ok(sorted)
}

/// Deterministic quick-pick used when the buyer supplies no numbers.
///
/// NOTE: This is a quick-pick convenience for the buyer's OWN ticket numbers,
/// NOT the source of the draw's randomness. The winning numbers are derived
/// separately from the verified randomness (`derive_winning_numbers`). Quick-pick
/// only needs to be well-distributed, not unpredictable.
fn quick_pick(env: &Env, sender: &Addr, round_id: u64, seq: u64, config: &Config) -> Vec<u8> {
    let mut seed: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            seed ^= *b as u64;
            seed = seed.wrapping_mul(0x100000001b3);
        }
    };
    mix(sender.as_bytes());
    mix(&round_id.to_be_bytes());
    mix(&seq.to_be_bytes());
    mix(&env.block.height.to_be_bytes());
    mix(&env.block.time.nanos().to_be_bytes());

    pick_distinct(seed, config.numbers_per_ticket, config.number_max)
}

/// Fold one ticket into a round's ticket-entropy accumulator (CRITICAL #1a).
///
/// `new = sha256(prev || buyer_bytes || ticket_id_bytes || picks)`. Chaining the
/// previous accumulator makes the result depend on the full ordered ticket set,
/// which is not known when a commit-reveal submitter must post their commitment
/// during the `Open` phase — so it cannot be ground offline to steer the draw.
fn fold_ticket_entropy(prev: &[u8; 32], buyer: &Addr, ticket_id: &str, picks: &[u8]) -> [u8; 32] {
    let mut buf: Vec<u8> =
        Vec::with_capacity(32 + buyer.as_bytes().len() + ticket_id.len() + picks.len());
    buf.extend_from_slice(prev);
    buf.extend_from_slice(buyer.as_bytes());
    buf.extend_from_slice(ticket_id.as_bytes());
    buf.extend_from_slice(picks);
    sha256(&buf)
}

/// The winning numbers a draw produces for the lottery at `contract`:
/// `derive_winning_numbers(sha256(randomness || contract))`.
///
/// Instances that close together (SAF and USDC share the 08:36 UTC grid) consume
/// the same drand beacon. Mixing in the contract address (its bech32 string)
/// gives each lottery its own numbers, and anyone can recompute them from the
/// public beacon and the address.
fn winning_numbers_for(randomness: &[u8], contract: &str, count: u8, number_max: u8) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(randomness.len() + contract.len());
    preimage.extend_from_slice(randomness);
    preimage.extend_from_slice(contract.as_bytes());
    derive_winning_numbers(&sha256(&preimage), count, number_max)
}

/// Derive the winning numbers from verified randomness: `count` distinct values
/// in `1..=number_max`, sorted ascending.
fn derive_winning_numbers(randomness: &[u8], count: u8, number_max: u8) -> Vec<u8> {
    let mut seed: u64 = 0xcbf29ce484222325;
    for b in randomness {
        seed ^= *b as u64;
        seed = seed.wrapping_mul(0x100000001b3);
    }
    pick_distinct(seed, count, number_max)
}

/// Pick `count` distinct numbers in `1..=number_max` from a seed using a
/// xorshift64* stream + rejection to avoid duplicates. Result is sorted.
fn pick_distinct(mut seed: u64, count: u8, number_max: u8) -> Vec<u8> {
    if seed == 0 {
        seed = 0x9e3779b97f4a7c15; // avoid the xorshift zero fixed-point
    }
    let mut next = move || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545F4914F6CDD1D)
    };

    let domain = number_max as u64; // values 1..=number_max
    let mut chosen: Vec<u8> = Vec::with_capacity(count as usize);
    let max_iterations = (count as u64).saturating_mul(64).max(1024);
    let mut iterations = 0u64;
    while (chosen.len() as u8) < count && iterations < max_iterations {
        iterations += 1;
        let v = (next() % domain) as u8 + 1; // 1..=number_max
        if !chosen.contains(&v) {
            chosen.push(v);
        }
    }
    // Deterministic fallback fill (only reachable if count > domain, forbidden by
    // config validation) to keep length correct.
    let mut n: u8 = 1;
    while (chosen.len() as u8) < count && n <= number_max {
        if !chosen.contains(&n) {
            chosen.push(n);
        }
        n += 1;
    }
    chosen.sort_unstable();
    chosen
}

/// Number of `picks` present in `winning`.
fn count_matches(picks: &[u8], winning: &[u8]) -> u8 {
    picks.iter().filter(|p| winning.contains(p)).count() as u8
}

/// Load the randomness slot for a round, requiring it to exist and not be
/// already fulfilled.
fn load_pending_randomness(deps: Deps, round_id: u64) -> Result<RandomnessRequest, ContractError> {
    let request = RANDOMNESS
        .may_load(deps.storage, round_id)?
        .ok_or(ContractError::RoundNotFound { round_id })?;
    if matches!(request.status, RandomnessStatus::Fulfilled) {
        return Err(ContractError::AlreadyFulfilled { round_id });
    }
    Ok(request)
}

// --- Referral helpers -------------------------------------------------------

/// Resolve which referrer a buy should credit. A supplied `code` binds the buyer
/// (once) and takes precedence; otherwise any existing binding is used. Returns
/// `None` when the buyer has (and gets) no valid referrer.
fn resolve_buyer_referrer(
    deps: Deps,
    buyer: &Addr,
    referral_code: &Option<String>,
) -> Result<Option<Addr>, ContractError> {
    // Already bound? Use that binding (immutable).
    if let Some(existing) = REFERRER.may_load(deps.storage, buyer)? {
        return Ok(Some(existing));
    }

    // Not bound yet: try to bind via code if one was supplied.
    if let Some(code) = referral_code {
        let normalized = normalize_code(code);
        if let Some(referrer) = REFERRAL_CODES.may_load(deps.storage, &normalized)? {
            if referrer == *buyer {
                // Self-referral via code: ignore silently (no crediting).
                return Ok(None);
            }
            return Ok(Some(referrer));
        }
    }

    Ok(None)
}

/// Persist a `referee -> referrer` binding and bump the referrer's referee count.
fn bind_referrer(
    storage: &mut dyn cosmwasm_std::Storage,
    referee: &Addr,
    referrer: &Addr,
) -> Result<(), ContractError> {
    REFERRER.save(storage, referee, referrer)?;
    REFERRAL_TOTALS.update(storage, referrer, |t| -> StdResult<_> {
        let mut totals = t.unwrap_or_default();
        totals.referees = totals.referees.saturating_add(1);
        Ok(totals)
    })?;
    Ok(())
}

/// Credit `amount` usaf to a referrer's earnings ledger and lifetime total. If
/// the buyer supplied a code that resolved to a referrer they are not yet bound
/// to, this also creates the (immutable) binding.
fn credit_referral(
    storage: &mut dyn cosmwasm_std::Storage,
    referrer: &Addr,
    amount: Uint128,
) -> Result<(), ContractError> {
    REFERRAL_EARNINGS.update(storage, referrer, |e| -> Result<_, ContractError> {
        Ok(e.unwrap_or_default().checked_add(amount)?)
    })?;
    REFERRAL_TOTALS.update(storage, referrer, |t| -> Result<_, ContractError> {
        let mut totals = t.unwrap_or_default();
        totals.lifetime_earned = totals.lifetime_earned.checked_add(amount)?;
        Ok(totals)
    })?;
    Ok(())
}

/// Lowercase a referral code so lookups are case-insensitive.
fn normalize_code(code: &str) -> String {
    code.trim().to_lowercase()
}

/// Validate a referral code: 1..=32 chars from `[a-z0-9_-]` (case-insensitive).
fn validate_code(code: &str) -> Result<(), ContractError> {
    let normalized = normalize_code(code);
    if normalized.is_empty() || normalized.len() > MAX_CODE_LEN {
        return Err(ContractError::InvalidConfig {
            reason: format!("code length must be 1..={MAX_CODE_LEN}"),
        });
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ContractError::InvalidConfig {
            reason: "code may only contain [a-z0-9_-]".to_string(),
        });
    }
    Ok(())
}

// --- Prize tier computation -------------------------------------------------

/// Winner counts per prize tier.
#[derive(Default)]
struct TierCounts {
    three: u64,
    four: u64,
    five: u64,
    six: u64,
}

impl TierCounts {
    fn add(&mut self, matches: u8) {
        match matches {
            3 => self.three += 1,
            4 => self.four += 1,
            5 => self.five += 1,
            m if m >= 6 => self.six += 1,
            _ => {}
        }
    }

    /// Winner count for an exact tier (3/4/5/6); 0 for any other tier.
    fn for_tier(&self, tier: u8) -> u64 {
        match tier {
            3 => self.three,
            4 => self.four,
            5 => self.five,
            6 => self.six,
            _ => 0,
        }
    }
}

impl PrizeTiers {
    /// Per-winner payout for a given match count.
    fn payout_for_matches(&self, matches: u8) -> Uint128 {
        match matches {
            3 => self.tier_3,
            4 => self.tier_4,
            5 => self.tier_5,
            m if m >= 6 => self.tier_6,
            _ => Uint128::zero(),
        }
    }

    /// Add `add` to the per-winner payout of an exact tier (3/4/5). Used by the
    /// "Must Be Won" forced rolldown to boost the best present lower tier with
    /// the jackpot allocation. Tier 6 (the jackpot itself) is never boosted here.
    fn boost_tier(&mut self, tier: u8, add: Uint128) {
        match tier {
            3 => self.tier_3 = self.tier_3.saturating_add(add),
            4 => self.tier_4 = self.tier_4.saturating_add(add),
            5 => self.tier_5 = self.tier_5.saturating_add(add),
            _ => {}
        }
    }
}

/// Fixed tier weights in bps of the prize pool: tier_6 (jackpot) 60%, tier_5 20%,
/// tier_4 12%, tier_3 8% (sum 100%). Each tier's allocation is split equally
/// among its winners; tiers with no winners keep their share in the pool so it
/// can roll over.
const TIER6_BPS: u128 = 6000;
const TIER5_BPS: u128 = 2000;
const TIER4_BPS: u128 = 1200;
const TIER3_BPS: u128 = 800;

fn compute_prize_tiers(pool: Uint128, counts: &TierCounts) -> PrizeTiers {
    let per_winner = |tier_bps: u128, winners: u64| -> Uint128 {
        if winners == 0 {
            return Uint128::zero();
        }
        let allocation = match pool.checked_mul(Uint128::from(tier_bps)) {
            Ok(scaled) => scaled
                .checked_div(Uint128::from(10_000u128))
                .unwrap_or_default(),
            Err(_) => Uint128::zero(),
        };
        allocation
            .checked_div(Uint128::from(winners))
            .unwrap_or_default()
    };

    PrizeTiers {
        tier_3: per_winner(TIER3_BPS, counts.three),
        tier_4: per_winner(TIER4_BPS, counts.four),
        tier_5: per_winner(TIER5_BPS, counts.five),
        tier_6: per_winner(TIER6_BPS, counts.six),
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::TicketRef;
    use cosmwasm_std::testing::{
        message_info, mock_dependencies, mock_env, MockApi, MockQuerier, MockStorage,
    };
    use cosmwasm_std::{coins, from_json, Coin, CosmosMsg, HexBinary, OwnedDeps, Timestamp};
    use winsaf_shared::FundSplitBps;

    const TICKET_PRICE: u128 = 5_000_000;
    const DRAW_INTERVAL: u64 = 3600;

    type OD = OwnedDeps<MockStorage, MockApi, MockQuerier>;

    fn mk(api: &MockApi, s: &str) -> Addr {
        api.addr_make(s)
    }

    /// Instantiate with mock randomness, dev verify, one authorized submitter.
    fn setup() -> (OD, MockApi, Env, Addr, Addr) {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "relayer");

        let msg = InstantiateMsg {
            admin: Some(admin.to_string()),
            denom: None,
            ticket_price: None,
            draw_interval: Some(DRAW_INTERVAL),
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: Some(true),
            randomness_mode: None, // Mock
            verify_mode: None,     // Dev
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![submitter.to_string()],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        let info = message_info(&admin, &[]);
        instantiate(deps.as_mut(), env.clone(), info, msg).unwrap();
        (deps, api, env, admin, submitter)
    }

    fn buy(
        deps: &mut OD,
        env: &Env,
        buyer: &Addr,
        count: u32,
        numbers: Option<Vec<u8>>,
        referral_code: Option<String>,
    ) -> Result<Response, ContractError> {
        let funds = coins(TICKET_PRICE * count as u128, DENOM);
        let info = message_info(buyer, &funds);
        execute(
            deps.as_mut(),
            env.clone(),
            info,
            ExecuteMsg::BuyTickets {
                count,
                numbers,
                referral_code,
            },
        )
    }

    fn advance(env: &mut Env, secs: u64) {
        env.block.time = Timestamp::from_seconds(env.block.time.seconds() + secs);
        env.block.height += 1;
    }

    /// Close + submit mock randomness + draw round 1, returning the derived
    /// winning numbers.
    fn run_draw(deps: &mut OD, env: &Env, submitter: &Addr, randomness: HexBinary) -> Vec<u8> {
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        let keeper = mk(&deps.api, "keeper");
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&keeper, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: randomness.clone(),
                signature: None,
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env2,
            message_info(&keeper, &[]),
            ExecuteMsg::Draw { round_id: 1 },
        )
        .unwrap();
        winning_for(randomness.as_slice())
    }

    /// What a draw of this (mock) contract yields for `randomness`.
    fn winning_for(randomness: &[u8]) -> Vec<u8> {
        winning_numbers_for(randomness, mock_env().contract.address.as_str(), 6, 45)
    }

    fn cfg(deps: &OD) -> Config {
        from_json(query(deps.as_ref(), mock_env(), QueryMsg::Config {}).unwrap()).unwrap()
    }

    fn round(deps: &OD, id: u64) -> RoundResponse {
        from_json(query(deps.as_ref(), mock_env(), QueryMsg::Round { round_id: id }).unwrap())
            .unwrap()
    }

    fn current(deps: &OD) -> RoundResponse {
        from_json(query(deps.as_ref(), mock_env(), QueryMsg::CurrentRound {}).unwrap()).unwrap()
    }

    // --- instantiate --------------------------------------------------------

    #[test]
    fn instantiate_defaults() {
        let (deps, _api, _env, admin, submitter) = setup();
        let c = cfg(&deps);
        assert_eq!(c.admin, admin);
        assert_eq!(c.denom, "usaf");
        assert_eq!(c.ticket_price.amount, Uint128::new(TICKET_PRICE));
        assert_eq!(c.ticket_price.denom, "usaf");
        assert_eq!(c.numbers_per_ticket, 6);
        assert_eq!(c.number_max, 45);
        assert_eq!(c.split, FundSplitBps::default_split());
        assert!(c.rollover_on_no_winner);
        assert!(!c.paused);
        assert!(matches!(c.randomness_mode, RandomnessMode::Mock));
        assert!(matches!(c.verify_mode, VerifyMode::Dev));
        assert!(c.is_submitter(&submitter));
        assert!(c.is_submitter(&admin));
        assert_eq!(c.min_claim_usaf, Uint128::zero());

        let r = current(&deps);
        assert_eq!(r.id, 1);
        assert_eq!(r.status, RoundStatus::Open);
        assert_eq!(r.pool, Uint128::zero());

        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        assert_eq!(tb.balance, Uint128::zero());
        assert_eq!(tb.denom, "usaf");

        let ver = get_contract_version(&deps.storage).unwrap();
        assert_eq!(ver.contract, CONTRACT_NAME);
        assert_eq!(ver.version, CONTRACT_VERSION);
    }

    #[test]
    fn instantiate_defaults_admin_to_sender() {
        let mut deps = mock_dependencies();
        let sender = deps.api.addr_make("sender");
        let msg = InstantiateMsg {
            admin: None,
            denom: None,
            ticket_price: None,
            draw_interval: None,
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: None,
            randomness_mode: None,
            verify_mode: None,
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        instantiate(deps.as_mut(), mock_env(), message_info(&sender, &[]), msg).unwrap();
        let c: Config =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::Config {}).unwrap()).unwrap();
        assert_eq!(c.admin, sender);
        assert_eq!(c.draw_interval, DEFAULT_DRAW_INTERVAL_SECONDS);
    }

    #[test]
    fn instantiate_rejects_bad_ticket_denom() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let msg = InstantiateMsg {
            admin: None,
            denom: None,
            ticket_price: Some(Coin::new(1u128, "uatom")),
            draw_interval: None,
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: None,
            randomness_mode: None,
            verify_mode: None,
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        let err =
            instantiate(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));
    }

    #[test]
    fn instantiate_rejects_bad_split() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        let msg = InstantiateMsg {
            admin: None,
            denom: None,
            ticket_price: None,
            draw_interval: None,
            numbers_per_ticket: None,
            number_max: None,
            split: Some(FundSplitBps::new_unchecked(5000, 1000, 1500)), // sums to 7500
            rollover_on_no_winner: None,
            randomness_mode: None,
            verify_mode: None,
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        let err =
            instantiate(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn instantiate_drand_requires_chain_hash_and_pubkey() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");
        // Missing chain hash.
        let msg = InstantiateMsg {
            admin: None,
            denom: None,
            ticket_price: None,
            draw_interval: None,
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: None,
            randomness_mode: Some(RandomnessMode::Drand),
            verify_mode: Some(VerifyMode::Bls),
            drand_pubkey: Some(HexBinary::from(vec![1u8; G2_LEN])),
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        let err =
            instantiate(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));

        // Bad pubkey length.
        let msg = InstantiateMsg {
            admin: None,
            denom: None,
            ticket_price: None,
            draw_interval: None,
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: None,
            randomness_mode: Some(RandomnessMode::Drand),
            verify_mode: Some(VerifyMode::Bls),
            drand_pubkey: Some(HexBinary::from(vec![1u8; 10])),
            drand_chain_hash: Some("abcd".to_string()),
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
        };
        let err =
            instantiate(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidPubkey { .. }));
    }

    // --- buy: split accounting + funds validation ---------------------------

    #[test]
    fn buy_splits_75_10_15_no_referrer_folds_referral() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");

        buy(&mut deps, &env, &buyer, 2, None, None).unwrap();

        let total = 2 * TICKET_PRICE;
        // No referrer bound and no code: referral cut (10%) folds into the pool.
        // pool = prize(75%) + referral(10%) = 85%.
        let r = current(&deps);
        assert_eq!(r.pool, Uint128::new(total * 8500 / 10000));
        assert_eq!(r.ticket_count, 2);
        assert_eq!(r.player_count, 1);

        // Treasury accrues 15%.
        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        assert_eq!(tb.balance, Uint128::new(total * 1500 / 10000));
    }

    #[test]
    fn buy_credits_referrer_and_treasury() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let referrer = mk(&api, "referrer");

        // buyer binds to referrer first
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();

        buy(&mut deps, &env, &buyer, 2, None, None).unwrap();

        let total = 2 * TICKET_PRICE;
        // With a referrer, referral 10% credits their ledger; pool = 75%.
        let r = current(&deps);
        assert_eq!(r.pool, Uint128::new(total * 7500 / 10000));

        let summary: ReferralSummaryResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ReferralSummary {
                    addr: referrer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary.pending, Uint128::new(total * 1000 / 10000));
        assert_eq!(summary.lifetime_earned, Uint128::new(total * 1000 / 10000));
        assert_eq!(summary.referees, 1);

        // Treasury still 15%.
        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        assert_eq!(tb.balance, Uint128::new(total * 1500 / 10000));
    }

    #[test]
    fn buy_by_code_binds_and_credits() {
        let (mut deps, api, env, admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let referrer = mk(&api, "referrer");

        // Enable permissionless code registration so a non-admin referrer may
        // self-register (default is admin-only to prevent squatting, LOW #26).
        open_code_registration(&mut deps, &env, &admin);

        // referrer registers a code
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&referrer, &[]),
            ExecuteMsg::RegisterCode {
                code: "WinBig".to_string(),
            },
        )
        .unwrap();

        // buyer buys with the code (case-insensitive); should credit referrer.
        buy(&mut deps, &env, &buyer, 1, None, Some("winbig".to_string())).unwrap();

        let summary: ReferralSummaryResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ReferralSummary {
                    addr: referrer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary.pending, Uint128::new(TICKET_PRICE * 1000 / 10000));
    }

    #[test]
    fn buy_wrong_payment_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let info = message_info(&buyer, &coins(TICKET_PRICE, DENOM)); // pays for 1 but buys 2
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::BuyTickets {
                count: 2,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn buy_foreign_denom_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let info = message_info(&buyer, &coins(TICKET_PRICE, "uatom"));
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::BuyTickets {
                count: 1,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn buy_zero_count_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let info = message_info(&buyer, &[]);
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::BuyTickets {
                count: 0,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidTicketCount { .. }));
    }

    #[test]
    fn buy_too_many_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let over = MAX_TICKETS_PER_TX + 1;
        let info = message_info(&buyer, &coins(TICKET_PRICE * over as u128, DENOM));
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::BuyTickets {
                count: over,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidTicketCount { .. }));
    }

    #[test]
    fn buy_custom_numbers_validated_and_sorted() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");

        // Wrong count.
        let err = buy(&mut deps, &env, &buyer, 1, Some(vec![1, 2, 3]), None).unwrap_err();
        assert!(matches!(err, ContractError::InvalidNumbers { .. }));

        // Valid, unsorted -> stored sorted.
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![6, 5, 4, 3, 2, 1]),
            None,
        )
        .unwrap();
        let tickets: TicketsResponse = from_json(
            query(
                deps.as_ref(),
                env,
                QueryMsg::Tickets {
                    round_id: 1,
                    owner: Some(buyer.to_string()),
                    start_after: None,
                    limit: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tickets.tickets.len(), 1);
        assert_eq!(tickets.tickets[0].ticket.numbers, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn buy_duplicate_numbers_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let err = buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 1, 2, 3, 4, 5]),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidNumbers { .. }));
    }

    #[test]
    fn buy_out_of_range_number_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let err = buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 2, 3, 4, 5, 46]),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidNumbers { .. }));
    }

    #[test]
    fn buy_first_ticket_custom_rest_quickpicked() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        buy(
            &mut deps,
            &env,
            &buyer,
            3,
            Some(vec![1, 2, 3, 4, 5, 6]),
            None,
        )
        .unwrap();
        let tickets: TicketsResponse = from_json(
            query(
                deps.as_ref(),
                env,
                QueryMsg::Tickets {
                    round_id: 1,
                    owner: None,
                    start_after: None,
                    limit: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tickets.tickets.len(), 3);
        assert_eq!(tickets.tickets[0].ticket.numbers, vec![1, 2, 3, 4, 5, 6]);
        // Others are quick-picked: 6 distinct numbers in range.
        for t in &tickets.tickets[1..] {
            assert_eq!(t.ticket.numbers.len(), 6);
            assert!(t.ticket.numbers.iter().all(|n| (1..=45).contains(n)));
        }
    }

    // --- pause --------------------------------------------------------------

    #[test]
    fn pause_blocks_buys_unpause_restores() {
        let (mut deps, api, env, admin, _sub) = setup();
        let buyer = mk(&api, "buyer");

        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::Pause {},
        )
        .unwrap();
        let err = buy(&mut deps, &env, &buyer, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::Paused));

        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::Unpause {},
        )
        .unwrap();
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
    }

    #[test]
    fn pause_admin_only() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let notadmin = mk(&api, "notadmin");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&notadmin, &[]),
            ExecuteMsg::Pause {},
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
    }

    // --- close --------------------------------------------------------------

    #[test]
    fn close_requires_elapsed_window() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let anyone = mk(&api, "anyone");

        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&anyone, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::RoundNotClosed { .. }));

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2,
            message_info(&anyone, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Drawing);
    }

    #[test]
    fn buy_rejected_after_close() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let err = buy(&mut deps, &env2, &buyer, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::RoundNotOpen { .. }));
    }

    // --- randomness ---------------------------------------------------------

    #[test]
    fn submit_randomness_authorized_only() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let stranger = mk(&api, "stranger");
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            env2,
            message_info(&stranger, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 32]),
                signature: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnauthorizedSubmitter));
    }

    #[test]
    fn submit_randomness_mock_length_checked() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        // Wrong length in mock mode still rejected structurally.
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 16]),
                signature: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidRandomnessLength { .. }));

        // Correct length accepted.
        execute(
            deps.as_mut(),
            env2,
            message_info(&submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 32]),
                signature: None,
            },
        )
        .unwrap();
        let r = round(&deps, 1);
        assert!(matches!(
            r.randomness.unwrap().status,
            RandomnessStatus::Fulfilled
        ));
    }

    #[test]
    fn double_submit_randomness_rejected() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let submit = ExecuteMsg::SubmitRandomness {
            round_id: 1,
            randomness: HexBinary::from(vec![2u8; 32]),
            signature: None,
        };
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            submit.clone(),
        )
        .unwrap();
        let err = execute(deps.as_mut(), env2, message_info(&submitter, &[]), submit).unwrap_err();
        assert!(matches!(err, ContractError::AlreadyFulfilled { .. }));
    }

    #[test]
    fn submit_before_close_rejected() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        // No randomness slot exists until CloseRound.
        let err = execute(
            deps.as_mut(),
            env,
            message_info(&submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 32]),
                signature: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::RoundNotFound { .. }));
    }

    #[test]
    fn draw_before_randomness_rejected() {
        let (mut deps, _api, env, _admin, _sub) = setup();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        let keeper = mk(&deps.api, "keeper");
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&keeper, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            env2,
            message_info(&keeper, &[]),
            ExecuteMsg::Draw { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::VerificationFailed { .. }));
    }

    #[test]
    fn commit_reveal_flow() {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "operator");

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: Some(RandomnessMode::CommitReveal),
                verify_mode: Some(VerifyMode::Dev),
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![submitter.to_string()],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        // SubmitRandomness rejected in commit-reveal mode.
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 32]),
                signature: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::WrongMode { .. }));

        // Commit.
        let value = HexBinary::from(vec![0xABu8; 32]);
        let commitment = HexBinary::from(sha256(value.as_slice()));
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CommitRandomness {
                round_id: 1,
                commitment: commitment.clone(),
            },
        )
        .unwrap();

        // Reveal at the SAME block as the commit is rejected: the min-delay
        // window forces the reveal to a strictly later block (CRITICAL #1c).
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::RevealRandomness {
                round_id: 1,
                value: value.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::RevealTooEarly { .. }));

        // Advance one block so the reveal window opens.
        let mut env3 = env2.clone();
        env3.block.height += 1;
        env3.block.time = Timestamp::from_seconds(env3.block.time.seconds() + 6);

        // Wrong reveal (bad pre-image) is rejected.
        let err = execute(
            deps.as_mut(),
            env3.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::RevealRandomness {
                round_id: 1,
                value: HexBinary::from(vec![0u8; 32]),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::RevealMismatch));

        // A different authorized submitter cannot reveal someone else's commit.
        let other = mk(&api, "other-op");
        execute(
            deps.as_mut(),
            env3.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::SetConfig {
                admin: None,
                ticket_price: None,
                draw_interval: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
                clear_schedule_anchor: false,
                add_submitters: Some(vec![other.to_string()]),
                remove_submitters: None,
            },
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            env3.clone(),
            message_info(&other, &[]),
            ExecuteMsg::RevealRandomness {
                round_id: 1,
                value: value.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::NotCommitter { .. }));

        // Correct reveal by the committer fulfils. The consumed seed is the
        // hardened derivation: sha256(value || ticket_entropy || time_be || height_be).
        execute(
            deps.as_mut(),
            env3.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::RevealRandomness {
                round_id: 1,
                value: value.clone(),
            },
        )
        .unwrap();
        let r = round(&deps, 1);
        let req = r.randomness.unwrap();
        assert!(matches!(req.status, RandomnessStatus::Fulfilled));
        let mut preimage = value.to_vec();
        preimage.extend_from_slice(&[0u8; 32]); // no tickets bought => zero entropy
        preimage.extend_from_slice(&env3.block.time.seconds().to_be_bytes());
        preimage.extend_from_slice(&env3.block.height.to_be_bytes());
        assert_eq!(req.randomness.unwrap(), HexBinary::from(sha256(&preimage)));
        // The hardened seed differs from the naive sha256(value).
        assert_ne!(
            HexBinary::from(sha256(&preimage)),
            HexBinary::from(sha256(value.as_slice()))
        );

        // Draw succeeds.
        execute(
            deps.as_mut(),
            env3,
            message_info(&admin, &[]),
            ExecuteMsg::Draw { round_id: 1 },
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Settled);
    }

    // --- draw: matches / tiers / rollover -----------------------------------

    #[test]
    fn draw_computes_matches_tiers_and_opens_next_round() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());

        // Jackpot ticket (matches winning) + a quick-pick.
        buy(&mut deps, &env, &buyer, 1, Some(winning.clone()), None).unwrap();
        let buyer2 = mk(&api, "buyer2");
        buy(&mut deps, &env, &buyer2, 1, None, None).unwrap();

        let derived = run_draw(&mut deps, &env, &submitter, randomness);
        assert_eq!(derived, winning);

        // Next round opened.
        assert_eq!(current(&deps).id, 2);
        let r1 = round(&deps, 1);
        assert_eq!(r1.status, RoundStatus::Settled);
        assert_eq!(r1.winning_numbers.unwrap(), winning);
        assert!(r1.winning_tickets >= 1);
        assert!(r1.prize_tiers.tier_6 > Uint128::zero());

        // Buyer's jackpot prize is claimable.
        let prize: PrizeResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::Prize {
                    round_id: 1,
                    owner: buyer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(prize.claimable > Uint128::zero());
        assert_eq!(prize.claimed, Uint128::zero());
    }

    #[test]
    fn draw_rollover_on_no_jackpot() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        // Buy tickets that (almost certainly) don't hit the jackpot: use a low
        // fixed set; if it happens to match the derived winners the assertion
        // below tolerates it via the branch on jackpot count.
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 2, 3, 4, 5, 6]),
            None,
        )
        .unwrap();

        let randomness = HexBinary::from(vec![0x11u8; 32]);
        let winning = winning_for(randomness.as_slice());
        let matches = winning
            .iter()
            .filter(|w| [1, 2, 3, 4, 5, 6].contains(w))
            .count();

        run_draw(&mut deps, &env, &submitter, randomness);

        let r1 = round(&deps, 1);
        let r2 = round(&deps, 2);
        if matches < 6 {
            // No jackpot: leftover pool rolls into round 2.
            assert!(r2.pool > Uint128::zero());
            assert_eq!(r2.rolled_over_from, Some(1));
            // Round 1 pool retained only for assigned lower-tier prizes.
            assert!(r1.pool <= Uint128::new(TICKET_PRICE));
        } else {
            assert!(r2.pool.is_zero() || r2.rolled_over_from.is_none());
        }
    }

    #[test]
    fn draw_no_rollover_when_disabled() {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "relayer");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: Some(false),
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![submitter.to_string()],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        let buyer = mk(&api, "buyer");
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 2, 3, 4, 5, 6]),
            None,
        )
        .unwrap();

        run_draw(
            &mut deps,
            &env,
            &submitter,
            HexBinary::from(vec![0x22u8; 32]),
        );
        let r2 = round(&deps, 2);
        assert_eq!(r2.rolled_over_from, None);
        assert_eq!(r2.pool, Uint128::zero());
    }

    // --- "Must Be Won" forced rolldown --------------------------------------

    /// Instantiate with an explicit `max_dry_rounds` (mock randomness, dev
    /// verify, one submitter). Mirrors `setup()` but parameterizes the cap.
    fn setup_cap(max_dry_rounds: u64) -> (OD, MockApi, Env, Addr, Addr) {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "relayer");
        let msg = InstantiateMsg {
            admin: Some(admin.to_string()),
            denom: None,
            ticket_price: None,
            draw_interval: Some(DRAW_INTERVAL),
            numbers_per_ticket: None,
            number_max: None,
            split: None,
            rollover_on_no_winner: Some(true),
            randomness_mode: None,
            verify_mode: None,
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            authorized_submitters: vec![submitter.to_string()],
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: Some(max_dry_rounds),
            schedule_anchor: None,
        };
        instantiate(deps.as_mut(), env.clone(), message_info(&admin, &[]), msg).unwrap();
        (deps, api, env, admin, submitter)
    }

    /// Build a valid 6-number pick (distinct, 1..=45) that matches EXACTLY `n`
    /// of `winning`: take `n` winning numbers, fill the rest from `1..=45`
    /// values NOT present in `winning`.
    fn picks_matching(winning: &[u8], n: usize) -> Vec<u8> {
        let mut picks: Vec<u8> = winning.iter().copied().take(n).collect();
        let mut v: u8 = 1;
        while picks.len() < 6 && v <= 45 {
            if !winning.contains(&v) && !picks.contains(&v) {
                picks.push(v);
            }
            v += 1;
        }
        picks.sort_unstable();
        picks
    }

    /// Close + submit mock randomness + draw an arbitrary `round_id`. Returns
    /// the derived winning numbers for that round.
    fn run_draw_round(
        deps: &mut OD,
        env: &mut Env,
        submitter: &Addr,
        round_id: u64,
        randomness: HexBinary,
    ) -> Vec<u8> {
        advance(env, DRAW_INTERVAL + 1);
        let keeper = mk(&deps.api, "keeper");
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&keeper, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id,
                randomness: randomness.clone(),
                signature: None,
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&keeper, &[]),
            ExecuteMsg::Draw { round_id },
        )
        .unwrap();
        winning_for(randomness.as_slice())
    }

    #[test]
    fn rolldown_forces_after_cap() {
        // max_dry_rounds = 3: rounds 1 & 2 roll over (streak 1, 2); round 3
        // FORCES the jackpot allocation down to the best present lower tier.
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(3);
        let buyer = mk(&api, "buyer");
        // Second player so each round reaches MIN_PLAYERS_FOR_DRY_STREAK and thus
        // COUNTS toward the streak. Their ticket matches 0 (never wins), so it only
        // bumps player_count without changing any tier's winner count.
        let filler = mk(&api, "filler");

        // For each of 3 rounds: buy a ticket matching exactly 5 (never 6), so a
        // dry round always has a tier-5 winner to roll DOWN into.
        let rand_bytes: [u8; 3] = [0x11, 0x22, 0x33];
        let mut r1_pool_pre = Uint128::zero();
        for (i, b) in rand_bytes.iter().enumerate() {
            let round_id = (i + 1) as u64;
            let randomness = HexBinary::from(vec![*b; 32]);
            let winning = winning_for(randomness.as_slice());
            buy(
                &mut deps,
                &env,
                &buyer,
                1,
                Some(picks_matching(&winning, 5)),
                None,
            )
            .unwrap();
            buy(
                &mut deps,
                &env,
                &filler,
                1,
                Some(picks_matching(&winning, 0)),
                None,
            )
            .unwrap();
            if round_id == 3 {
                r1_pool_pre = round(&deps, 3).pool; // pre-draw pool of round 3
            }
            run_draw_round(
                &mut deps,
                &mut env,
                &submitter,
                round_id,
                randomness.clone(),
            );
        }

        // Rounds 1 & 2 were dry with no forced rolldown: they rolled over.
        let r1 = round(&deps, 1);
        let r2 = round(&deps, 2);
        assert_eq!(r1.winning_tickets, 1); // the tier-5 winner
        assert_eq!(r2.winning_tickets, 1);
        assert_eq!(r2.rolled_over_from, Some(1)); // round 1 leftover rolled into 2

        // Round 3 is the forced round: tier-6 allocation rolled DOWN to tier 5.
        let r3 = round(&deps, 3);
        // Without the rolldown, tier_5 would be 20% of pool / 1 winner. With the
        // forced rolldown it also receives the 60% jackpot allocation.
        let tier5_base = r1_pool_pre.multiply_ratio(TIER5_BPS, 10_000u128);
        let tier6_alloc = r1_pool_pre.multiply_ratio(TIER6_BPS, 10_000u128);
        assert_eq!(r3.prize_tiers.tier_5, tier5_base + tier6_alloc);
        // No jackpot paid (tier_6 per-winner stays zero — no 6-match ticket).
        assert_eq!(r3.prize_tiers.tier_6, Uint128::zero());

        // dry_streak reset to 0 after the forced rolldown.
        assert_eq!(r3.dry_streak, 0);
        // The next round did NOT get the jackpot allocation rolled over (it was
        // distributed): its seeded pool is only the leftover dust, well under a
        // full jackpot allocation.
        let r4 = round(&deps, 4);
        assert!(r4.pool < tier6_alloc);

        // Pool accounting holds: distributed (= r3.pool retained) <= pre pool.
        assert!(r3.pool <= r1_pool_pre);
    }

    #[test]
    fn rolldown_streak_increments_then_resets() {
        // Observe dry_streak grow 1 -> 2 across two dry rounds under a high cap
        // (5) so no forced rolldown fires, then a jackpot win resets to 0.
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(5);
        let buyer = mk(&api, "buyer");
        // Filler player so every round counts toward the streak (>= 2 players).
        let filler = mk(&api, "filler");

        // Round 1: dry (match 4 only) -> streak 1.
        let rnd1 = HexBinary::from(vec![0x41; 32]);
        let w1 = winning_for(rnd1.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w1, 4)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w1, 0)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 1, rnd1);
        assert_eq!(round(&deps, 1).dry_streak, 1);

        // Round 2: dry again -> streak 2.
        let rnd2 = HexBinary::from(vec![0x42; 32]);
        let w2 = winning_for(rnd2.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w2, 4)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w2, 0)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 2, rnd2);
        assert_eq!(round(&deps, 2).dry_streak, 2);

        // Round 3: NATURAL jackpot win (match 6) -> resets streak to 0, no force.
        let rnd3 = HexBinary::from(vec![0x43; 32]);
        let w3 = winning_for(rnd3.as_slice());
        buy(&mut deps, &env, &buyer, 1, Some(w3.clone()), None).unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w3, 0)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 3, rnd3);
        let r3 = round(&deps, 3);
        assert!(r3.prize_tiers.tier_6 > Uint128::zero()); // jackpot actually paid
        assert_eq!(r3.dry_streak, 0);
    }

    #[test]
    fn rolldown_cannot_fabricate_winner() {
        // Forced round with NO ticket matching >= 3: the guarantee can't create a
        // winner, so it rolls over and the streak persists (reaches the cap).
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(2);
        let buyer = mk(&api, "buyer");
        // Filler player so the rounds count toward the streak (>= 2 players) even
        // though neither player matches >= 3.
        let filler = mk(&api, "filler");

        // Round 1: dry, no lower-tier winner (match 0) -> streak 1.
        let rnd1 = HexBinary::from(vec![0x51; 32]);
        let w1 = winning_for(rnd1.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w1, 0)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w1, 0)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 1, rnd1);
        assert_eq!(round(&deps, 1).dry_streak, 1);

        // Round 2: hits the cap and would force, but NO ticket matches >= 3.
        let rnd2 = HexBinary::from(vec![0x52; 32]);
        let w2 = winning_for(rnd2.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w2, 0)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w2, 0)),
            None,
        )
        .unwrap();
        let pool_pre = round(&deps, 2).pool;
        run_draw_round(&mut deps, &mut env, &submitter, 2, rnd2);

        let r2 = round(&deps, 2);
        // Nothing distributed (no winner at any tier), streak persisted past cap.
        assert_eq!(r2.winning_tickets, 0);
        assert_eq!(r2.dry_streak, 2); // NOT reset — no forced payout possible
        assert_eq!(r2.pool, Uint128::zero()); // retained pool = distributed = 0
                                              // The full pool rolled over to round 3 (rollover enabled).
        assert_eq!(round(&deps, 3).pool, pool_pre);
        assert_eq!(round(&deps, 3).rolled_over_from, Some(2));
    }

    #[test]
    fn rolldown_pool_accounting_holds() {
        // Under a forced rolldown, distributed <= pool and every usaf is
        // accounted for (distributed retained + rollover seeds next round).
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(1);
        let buyer = mk(&api, "buyer");

        // max_dry_rounds = 1: the very first dry round forces immediately.
        let rnd = HexBinary::from(vec![0x61; 32]);
        let w = winning_for(rnd.as_slice());
        // Two tier-3 winners so the jackpot alloc splits (exercises remainder).
        let buyer2 = mk(&api, "buyer2");
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w, 3)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &buyer2,
            1,
            Some(picks_matching(&w, 3)),
            None,
        )
        .unwrap();
        let pool_pre = round(&deps, 1).pool;
        run_draw_round(&mut deps, &mut env, &submitter, 1, rnd);

        let r1 = round(&deps, 1);
        let r2 = round(&deps, 2);
        // Forced rolldown to tier 3 fired: streak reset, jackpot boosted tier_3.
        assert_eq!(r1.dry_streak, 0);
        let tier3_base = pool_pre.multiply_ratio(TIER3_BPS, 10_000u128);
        let tier6_alloc = pool_pre.multiply_ratio(TIER6_BPS, 10_000u128);
        // Two winners share (tier-3 alloc + jackpot alloc); per-winner is the
        // floor of each split, so tier_3 >= base per-winner.
        let per_winner_base = tier3_base.multiply_ratio(1u128, 2u128);
        assert!(r1.prize_tiers.tier_3 >= per_winner_base);
        // distributed = retained pool never exceeds the pre-draw pool.
        assert!(r1.pool <= pool_pre);
        // Every usaf accounted: retained (distributed) + rolled-over == pool_pre.
        assert_eq!(r1.pool + r2.pool, pool_pre);
        // The boost really moved the jackpot allocation into tier 3 (not tier 6).
        assert_eq!(r1.prize_tiers.tier_6, Uint128::zero());
        assert!(tier6_alloc > Uint128::zero());
    }

    #[test]
    fn dry_streak_neutral_on_empty_and_single_player_rounds() {
        // Empty rounds and single-player rounds are NEUTRAL: they do not advance
        // the "Must Be Won" streak. Only rounds with >= MIN_PLAYERS_FOR_DRY_STREAK
        // distinct players count — so a long stretch of empty rounds can never
        // exhaust the cap (the bug that let dry_streak grow to 132 with cap 5).
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(5);
        let buyer = mk(&api, "buyer");
        let filler = mk(&api, "filler");

        // Round 1: EMPTY (no buys). Draw it — streak must stay 0.
        let rnd1 = HexBinary::from(vec![0x71; 32]);
        run_draw_round(&mut deps, &mut env, &submitter, 1, rnd1);
        assert_eq!(
            round(&deps, 1).dry_streak,
            0,
            "empty round advanced the streak"
        );

        // Round 2: SINGLE player, dry (match 4 winner). Still neutral -> streak 0.
        let rnd2 = HexBinary::from(vec![0x72; 32]);
        let w2 = winning_for(rnd2.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w2, 4)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 2, rnd2);
        assert_eq!(
            round(&deps, 2).dry_streak,
            0,
            "single-player round advanced the streak"
        );

        // Round 3: TWO players, dry -> now it counts -> streak 1.
        let rnd3 = HexBinary::from(vec![0x73; 32]);
        let w3 = winning_for(rnd3.as_slice());
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&w3, 4)),
            None,
        )
        .unwrap();
        buy(
            &mut deps,
            &env,
            &filler,
            1,
            Some(picks_matching(&w3, 0)),
            None,
        )
        .unwrap();
        run_draw_round(&mut deps, &mut env, &submitter, 3, rnd3);
        assert_eq!(round(&deps, 3).dry_streak, 1);

        // Round 4: EMPTY again -> streak held at 1 (not incremented, not reset).
        let rnd4 = HexBinary::from(vec![0x74; 32]);
        run_draw_round(&mut deps, &mut env, &submitter, 4, rnd4);
        assert_eq!(round(&deps, 4).dry_streak, 1);
        // Live global streak is also 1.
        assert_eq!(current(&deps).dry_streak, 1);
    }

    #[test]
    fn query_round_reports_historical_dry_streak_snapshot() {
        // A settled round reports the streak AS OF its own draw, not the live
        // global streak (which previously leaked into every historical query).
        let (mut deps, api, mut env, _admin, submitter) = setup_cap(5);
        let buyer = mk(&api, "buyer");
        let filler = mk(&api, "filler");

        // Two qualifying dry rounds: streak 1 then 2.
        for (i, byte) in [0x81u8, 0x82u8].into_iter().enumerate() {
            let round_id = (i + 1) as u64;
            let rnd = HexBinary::from(vec![byte; 32]);
            let w = winning_for(rnd.as_slice());
            buy(
                &mut deps,
                &env,
                &buyer,
                1,
                Some(picks_matching(&w, 4)),
                None,
            )
            .unwrap();
            buy(
                &mut deps,
                &env,
                &filler,
                1,
                Some(picks_matching(&w, 0)),
                None,
            )
            .unwrap();
            run_draw_round(&mut deps, &mut env, &submitter, round_id, rnd);
        }

        // Historical snapshots differ per round even though the live streak is 2.
        assert_eq!(round(&deps, 1).dry_streak, 1);
        assert_eq!(round(&deps, 2).dry_streak, 2);
        // The open round (and live global) reflects the current streak.
        assert_eq!(current(&deps).dry_streak, 2);
    }

    // --- claim --------------------------------------------------------------

    #[test]
    fn claim_once_guard_and_payout() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());
        buy(&mut deps, &env, &buyer, 1, Some(winning.clone()), None).unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        run_draw(&mut deps, &env, &submitter, randomness);

        let ticket_id = ticket_id(0);
        // First claim pays out.
        let res = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: ticket_id.clone(),
            },
        )
        .unwrap();
        assert!(res.messages.iter().any(|m| matches!(
            &m.msg,
            CosmosMsg::Bank(BankMsg::Send { to_address, .. }) if to_address == &buyer.to_string()
        )));

        // Second claim rejected.
        let err = execute(
            deps.as_mut(),
            env2,
            message_info(&buyer, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::AlreadyClaimed { .. }));
    }

    #[test]
    fn claim_zero_prize_rejected() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        // Fixed picks; run draw. If it happens to match, adjust: pick numbers
        // guaranteed not to be all-winning is impossible to know a priori, so we
        // assert on the specific ticket's prize being zero via query first.
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 2, 3, 4, 5, 6]),
            None,
        )
        .unwrap();
        run_draw(
            &mut deps,
            &env,
            &submitter,
            HexBinary::from(vec![0x33u8; 32]),
        );

        let prize: PrizeResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::Prize {
                    round_id: 1,
                    owner: buyer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        if prize.claimable.is_zero() {
            let err = execute(
                deps.as_mut(),
                mock_env(),
                message_info(&buyer, &[]),
                ExecuteMsg::ClaimReward {
                    round_id: 1,
                    ticket_id: ticket_id(0),
                },
            )
            .unwrap_err();
            assert!(matches!(err, ContractError::NoPrize { .. }));
        }
    }

    #[test]
    fn claim_non_owner_rejected() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let stranger = mk(&api, "stranger");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());
        buy(&mut deps, &env, &buyer, 1, Some(winning), None).unwrap();
        run_draw(&mut deps, &env, &submitter, randomness);

        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&stranger, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: ticket_id(0),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
    }

    #[test]
    fn claim_unknown_ticket_rejected() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&buyer, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: ticket_id(999),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::TicketNotFound { .. }));
    }

    // --- referral bind / self-referral / claim ------------------------------

    #[test]
    fn bind_is_immutable() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referee = mk(&api, "referee");
        let r1 = mk(&api, "r1");
        let r2 = mk(&api, "r2");
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(r1.to_string()),
                code: None,
            },
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(r2.to_string()),
                code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::AlreadyBound { .. }));
    }

    #[test]
    fn bind_self_referral_blocked() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referee = mk(&api, "referee");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referee.to_string()),
                code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::SelfReferral));
    }

    #[test]
    fn bind_requires_referrer_or_code() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referee = mk(&api, "referee");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: None,
                code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));
    }

    #[test]
    fn bind_by_unknown_code_fails() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referee = mk(&api, "referee");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: None,
                code: Some("nope".to_string()),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::UnknownReferralCode { .. }));
    }

    #[test]
    fn register_code_conflict_for_other_owner() {
        let (mut deps, api, env, admin, _sub) = setup();
        open_code_registration(&mut deps, &env, &admin);
        let a = mk(&api, "a");
        let b = mk(&api, "b");
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&a, &[]),
            ExecuteMsg::RegisterCode {
                code: "dup".to_string(),
            },
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&b, &[]),
            ExecuteMsg::RegisterCode {
                code: "DUP".to_string(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
    }

    /// Test helper: enable permissionless referral-code registration.
    fn open_code_registration(deps: &mut OD, env: &Env, admin: &Addr) {
        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig {
            open_code_registration,
            ..
        } = &mut msg
        {
            *open_code_registration = Some(true);
        }
        execute(deps.as_mut(), env.clone(), message_info(admin, &[]), msg).unwrap();
    }

    #[test]
    fn register_code_admin_only_by_default() {
        // Default (closed) registration: a non-admin cannot claim a new code,
        // but the admin can (anti-squatting, LOW #26).
        let (mut deps, api, _env, admin, _sub) = setup();
        let squatter = mk(&api, "squatter");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&squatter, &[]),
            ExecuteMsg::RegisterCode {
                code: "brand".to_string(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));

        // Admin reserves it.
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            ExecuteMsg::RegisterCode {
                code: "brand".to_string(),
            },
        )
        .unwrap();
    }

    #[test]
    fn referral_claim_pays_and_zeroes() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let referrer = mk(&api, "referrer");
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();

        let earned = Uint128::new(TICKET_PRICE * 1000 / 10000);
        let res = execute(
            deps.as_mut(),
            env,
            message_info(&referrer, &[]),
            ExecuteMsg::ClaimReferral {},
        )
        .unwrap();
        assert!(res.messages.iter().any(|m| matches!(
            &m.msg,
            CosmosMsg::Bank(BankMsg::Send { to_address, amount })
                if to_address == &referrer.to_string() && amount[0].amount == earned
        )));

        let summary: ReferralSummaryResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ReferralSummary {
                    addr: referrer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary.pending, Uint128::zero());
        assert_eq!(summary.lifetime_claimed, earned);
    }

    #[test]
    fn referral_claim_nothing_fails() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referrer = mk(&api, "referrer");
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referrer, &[]),
            ExecuteMsg::ClaimReferral {},
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::NothingToClaim));
    }

    #[test]
    fn referral_claim_below_floor_fails() {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![],
                min_claim_usaf: Some(Uint128::new(10_000_000)), // high floor
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        let buyer = mk(&api, "buyer");
        let referrer = mk(&api, "referrer");
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap(); // earns 500_000 < floor

        let err = execute(
            deps.as_mut(),
            env,
            message_info(&referrer, &[]),
            ExecuteMsg::ClaimReferral {},
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::NothingToClaim));
    }

    #[test]
    fn referrer_query_reflects_binding() {
        let (mut deps, api, _env, _admin, _sub) = setup();
        let referee = mk(&api, "referee");
        let referrer = mk(&api, "referrer");
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referee, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        let q: ReferrerResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::Referrer {
                    referee: referee.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(q.referrer, Some(referrer.to_string()));
    }

    // --- treasury withdraw --------------------------------------------------

    #[test]
    fn withdraw_treasury_admin_only_and_bounded() {
        let (mut deps, api, env, admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let recipient = mk(&api, "recipient");
        let stranger = mk(&api, "stranger");

        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let treasury_bal = Uint128::new(TICKET_PRICE * 1500 / 10000);

        // Stranger cannot withdraw.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&stranger, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: recipient.to_string(),
                amount: Uint128::new(1),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));

        // Zero withdraw rejected.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: recipient.to_string(),
                amount: Uint128::zero(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::ZeroWithdraw));

        // Over-balance rejected.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: recipient.to_string(),
                amount: treasury_bal + Uint128::new(1),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InsufficientTreasury { .. }));

        // Admin withdraws part.
        let res = execute(
            deps.as_mut(),
            env,
            message_info(&admin, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: recipient.to_string(),
                amount: Uint128::new(100_000),
            },
        )
        .unwrap();
        assert!(res.messages.iter().any(|m| matches!(
            &m.msg,
            CosmosMsg::Bank(BankMsg::Send { to_address, amount })
                if to_address == &recipient.to_string() && amount[0].amount == Uint128::new(100_000)
        )));

        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        assert_eq!(tb.balance, treasury_bal - Uint128::new(100_000));
    }

    // --- set_config ---------------------------------------------------------

    #[test]
    fn set_config_admin_only_and_validates_split() {
        let (mut deps, api, _env, admin, _sub) = setup();
        let notadmin = mk(&api, "notadmin");

        // Not admin.
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&notadmin, &[]),
            set_config_none(),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));

        // Changing `split` while a round is Open (in-flight) is rejected by the
        // MEDIUM #16 guardrail before split validation even runs; economics may
        // only change between rounds.
        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig { split, .. } = &mut msg {
            *split = Some(FundSplitBps::new_unchecked(5000, 1000, 1500));
        }
        let err = execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));

        // Valid mid-round update: draw_interval is always allowed (it only
        // affects the next round; closes_at is frozen at open).
        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig { draw_interval, .. } = &mut msg {
            *draw_interval = Some(7200);
        }
        execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap();
        assert_eq!(cfg(&deps).draw_interval, 7200);
    }

    #[test]
    fn set_config_freezes_beacon_timing_and_rollover_mid_round() {
        let (mut deps, _api, _env, admin, _sub) = setup();
        let edits: [fn(&mut ExecuteMsg); 3] = [
            // Moving genesis/period would let the next close bind a past beacon.
            |m| {
                if let ExecuteMsg::SetConfig {
                    drand_genesis_time, ..
                } = m
                {
                    *drand_genesis_time = Some(1);
                }
            },
            |m| {
                if let ExecuteMsg::SetConfig { drand_period, .. } = m {
                    *drand_period = Some(30);
                }
            },
            // Turning rollover off right before a draw would sweep the jackpot.
            |m| {
                if let ExecuteMsg::SetConfig {
                    rollover_on_no_winner,
                    ..
                } = m
                {
                    *rollover_on_no_winner = Some(false);
                }
            },
        ];
        for edit in edits {
            let mut msg = set_config_none();
            edit(&mut msg);
            let err =
                execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
            assert!(matches!(err, ContractError::InvalidConfig { .. }));
        }
        let c = cfg(&deps);
        assert!(c.rollover_on_no_winner);
        assert_eq!(c.drand_genesis_time, DRAND_QUICKNET_GENESIS);
    }

    #[test]
    fn set_config_add_remove_submitters() {
        let (mut deps, api, _env, admin, _sub) = setup();
        let new_sub = mk(&api, "new_sub");

        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig { add_submitters, .. } = &mut msg {
            *add_submitters = Some(vec![new_sub.to_string()]);
        }
        execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap();
        assert!(cfg(&deps).is_submitter(&new_sub));

        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig {
            remove_submitters, ..
        } = &mut msg
        {
            *remove_submitters = Some(vec![new_sub.to_string()]);
        }
        execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap();
        assert!(!cfg(&deps).is_submitter(&new_sub));
    }

    fn set_config_none() -> ExecuteMsg {
        ExecuteMsg::SetConfig {
            admin: None,
            ticket_price: None,
            draw_interval: None,
            split: None,
            rollover_on_no_winner: None,
            randomness_mode: None,
            verify_mode: None,
            drand_pubkey: None,
            drand_chain_hash: None,
            drand_genesis_time: None,
            drand_period: None,
            min_claim_usaf: None,
            reveal_timeout: None,
            open_code_registration: None,
            max_dry_rounds: None,
            schedule_anchor: None,
            clear_schedule_anchor: false,
            add_submitters: None,
            remove_submitters: None,
        }
    }

    // --- migrate ------------------------------------------------------------

    #[test]
    fn migrate_bumps_version() {
        let (mut deps, _api, env, _admin, _sub) = setup();
        let res = migrate(deps.as_mut(), env, MigrateMsg::default()).unwrap();
        assert!(res.events.iter().any(|e| e.ty == "winsaf/migrate"));
        let v = get_contract_version(&deps.storage).unwrap();
        assert_eq!(v.contract, CONTRACT_NAME);
        assert_eq!(v.version, CONTRACT_VERSION);
    }

    #[test]
    fn migrate_wrong_contract_rejected() {
        let (mut deps, _api, _env, _admin, _sub) = setup();
        set_contract_version(deps.as_mut().storage, "crates.io:some-other", "0.1.0").unwrap();
        let err = migrate(deps.as_mut(), mock_env(), MigrateMsg::default()).unwrap_err();
        assert!(matches!(err, ContractError::InvalidMigration { .. }));
    }

    #[test]
    fn migrate_rewrites_number_domain_and_resets_dry_streak() {
        // Simulate the in-place migration of the live contract: change the number
        // domain (which SetConfig cannot) and clear an inflated dry streak.
        let (mut deps, _api, env, _admin, _sub) = setup();
        // Pretend a large streak accumulated pre-fix.
        DRY_STREAK.save(deps.as_mut().storage, &132u64).unwrap();
        let before = cfg(&deps);
        assert_eq!(before.number_max, 45); // setup default

        // Migrate from a 12-domain-like state to real params + reset streak.
        // (Set number_max=12 first to prove the rewrite really moves it.)
        let mut c = CONFIG.load(&deps.storage).unwrap();
        c.number_max = 12;
        CONFIG.save(deps.as_mut().storage, &c).unwrap();

        let msg = MigrateMsg {
            number_max: Some(45),
            numbers_per_ticket: Some(6),
            draw_interval: Some(300),
            max_dry_rounds: Some(5),
            reset_dry_streak: true,
            schedule_anchor: None,
            ..Default::default()
        };
        migrate(deps.as_mut(), env, msg).unwrap();

        let after = cfg(&deps);
        assert_eq!(after.number_max, 45);
        assert_eq!(after.numbers_per_ticket, 6);
        assert_eq!(after.draw_interval, 300);
        assert_eq!(after.max_dry_rounds, 5);
        assert_eq!(DRY_STREAK.load(&deps.storage).unwrap(), 0);
    }

    #[test]
    fn migrate_rejects_invalid_number_domain() {
        // numbers_per_ticket must not exceed number_max — validated on migrate.
        let (mut deps, _api, env, _admin, _sub) = setup();
        let msg = MigrateMsg {
            number_max: Some(4),
            numbers_per_ticket: Some(6),
            ..Default::default()
        };
        assert!(migrate(deps.as_mut(), env, msg).is_err());
    }

    // --- full lifecycle -----------------------------------------------------

    #[test]
    fn full_lifecycle_buy_close_submit_draw_claim() {
        let (mut deps, api, env, admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let referrer = mk(&api, "referrer");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());

        // buyer binds a referrer, buys a jackpot ticket + extras.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        buy(&mut deps, &env, &buyer, 1, Some(winning.clone()), None).unwrap();

        // referrer earned the referral cut.
        let summary: ReferralSummaryResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ReferralSummary {
                    addr: referrer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary.pending, Uint128::new(TICKET_PRICE * 1000 / 10000));

        run_draw(&mut deps, &env, &submitter, randomness);
        assert_eq!(round(&deps, 1).status, RoundStatus::Settled);

        // buyer claims jackpot.
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&buyer, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: ticket_id(0),
            },
        )
        .unwrap();

        // admin withdraws treasury.
        let recipient = mk(&api, "ops");
        execute(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: recipient.to_string(),
                amount: Uint128::new(TICKET_PRICE * 1500 / 10000),
            },
        )
        .unwrap();
        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        assert_eq!(tb.balance, Uint128::zero());
    }

    // --- GrantBonusTicket (operator-sponsored bonus tickets) ---------------

    /// Grant `count` operator-sponsored bonus tickets to `owner`, attaching the
    /// (optionally overridden) funds. Mirrors the `buy` test helper.
    fn grant(
        deps: &mut OD,
        env: &Env,
        caller: &Addr,
        owner: &Addr,
        count: u32,
        numbers: Option<Vec<u8>>,
        funds: Option<Vec<Coin>>,
    ) -> Result<Response, ContractError> {
        let funds = funds.unwrap_or_else(|| coins(TICKET_PRICE * count as u128, DENOM));
        let info = message_info(caller, &funds);
        execute(
            deps.as_mut(),
            env.clone(),
            info,
            ExecuteMsg::GrantBonusTicket {
                owner: owner.to_string(),
                count,
                numbers,
            },
        )
    }

    /// Fetch all tickets in a round owned by `owner`.
    fn tickets_of(deps: &OD, round_id: u64, owner: &Addr) -> Vec<TicketInfo> {
        let res: TicketsResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::Tickets {
                    round_id,
                    owner: Some(owner.to_string()),
                    start_after: None,
                    limit: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        res.tickets
    }

    #[test]
    fn grant_mints_free_tickets_owned_by_owner_and_funds_pool() {
        let (mut deps, api, env, admin, submitter) = setup();
        let owner = mk(&api, "xp_redeemer");

        // A submitter (not admin) grants 2 bonus tickets to `owner`.
        let pool_before = current(&deps).pool;
        grant(&mut deps, &env, &submitter, &owner, 2, None, None).unwrap();

        // Pool grew by count * ticket_price in full (no split).
        let r = current(&deps);
        assert_eq!(r.pool, pool_before + Uint128::new(2 * TICKET_PRICE));
        assert_eq!(r.ticket_count, 2);
        // `owner` is counted as a player.
        assert_eq!(r.player_count, 1);

        // The two tickets are owned by `owner` and flagged free with valid picks.
        let owned = tickets_of(&deps, 1, &owner);
        assert_eq!(owned.len(), 2);
        for t in &owned {
            assert!(t.ticket.free);
            assert_eq!(t.ticket.owner, owner);
            assert_eq!(t.ticket.numbers.len(), 6);
            assert!(t.ticket.numbers.iter().all(|n| (1..=45).contains(n)));
        }

        // Admin may also grant (auth = admin OR submitter).
        grant(&mut deps, &env, &admin, &owner, 1, None, None).unwrap();
        assert_eq!(current(&deps).ticket_count, 3);
    }

    #[test]
    fn grant_unauthorized_caller_rejected() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let stranger = mk(&api, "stranger");
        let owner = mk(&api, "owner");
        let err = grant(&mut deps, &env, &stranger, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::UnauthorizedSubmitter));
    }

    #[test]
    fn grant_wrong_or_missing_funds_rejected() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let owner = mk(&api, "owner");

        // Too little for 2 tickets.
        let err = grant(
            &mut deps,
            &env,
            &submitter,
            &owner,
            2,
            None,
            Some(coins(TICKET_PRICE, DENOM)),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));

        // No funds at all.
        let err = grant(&mut deps, &env, &submitter, &owner, 1, None, Some(vec![])).unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));

        // Foreign denom.
        let err = grant(
            &mut deps,
            &env,
            &submitter,
            &owner,
            1,
            None,
            Some(coins(TICKET_PRICE, "uatom")),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn grant_on_non_open_round_rejected() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let owner = mk(&api, "owner");

        // Close the round → status Drawing, no longer accepts tickets.
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        let err = grant(&mut deps, &env2, &submitter, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::RoundNotOpen { .. }));
    }

    #[test]
    fn grant_out_of_domain_numbers_rejected_none_quickpicks() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let owner = mk(&api, "owner");

        // Out-of-domain explicit picks are rejected (46 > number_max 45).
        let err = grant(
            &mut deps,
            &env,
            &submitter,
            &owner,
            1,
            Some(vec![1, 2, 3, 4, 5, 46]),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidNumbers { .. }));

        // Duplicate picks rejected too.
        let err = grant(
            &mut deps,
            &env,
            &submitter,
            &owner,
            1,
            Some(vec![1, 1, 3, 4, 5, 6]),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidNumbers { .. }));

        // `None` quick-picks valid in-range numbers.
        grant(&mut deps, &env, &submitter, &owner, 1, None, None).unwrap();
        let owned = tickets_of(&deps, 1, &owner);
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].ticket.numbers.len(), 6);
        assert!(owned[0].ticket.numbers.iter().all(|n| (1..=45).contains(n)));
    }

    #[test]
    fn granted_bonus_ticket_can_win_and_be_claimed() {
        // Full cycle: a paid buy + a granted bonus ticket that matches the drawn
        // numbers WINS and is claimable by `owner`.
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "xp_redeemer");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());

        // A normal paid buy (non-winning quick-pick would be fine, but give it a
        // 3-match so the pool has multiple tiers) and a granted JACKPOT ticket.
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(picks_matching(&winning, 3)),
            None,
        )
        .unwrap();
        grant(
            &mut deps,
            &env,
            &submitter,
            &owner,
            1,
            Some(winning.clone()),
            None,
        )
        .unwrap();

        // The granted ticket is free and owned by `owner`.
        let owned = tickets_of(&deps, 1, &owner);
        assert_eq!(owned.len(), 1);
        assert!(owned[0].ticket.free);
        let bonus_ticket_id = owned[0].ticket_id.clone();

        // Close → submit randomness → draw.
        run_draw(&mut deps, &env, &submitter, randomness);
        assert_eq!(round(&deps, 1).status, RoundStatus::Settled);

        // The bonus ticket matched all 6 (jackpot) and carries a non-zero prize.
        let owned = tickets_of(&deps, 1, &owner);
        assert_eq!(owned[0].ticket.matches, 6);
        let prize = owned[0].ticket.prize;
        assert!(!prize.is_zero());
        assert!(owned[0].ticket.free); // still flagged free after the draw

        // `owner` claims the bonus ticket's prize.
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&owner, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: bonus_ticket_id.clone(),
            },
        )
        .unwrap();
        assert!(res.messages.iter().any(|m| matches!(
            &m.msg,
            CosmosMsg::Bank(BankMsg::Send { to_address, amount })
                if to_address == &owner.to_string() && amount[0].amount == prize
        )));

        // Double-claim guarded.
        let err = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&owner, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: bonus_ticket_id,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::AlreadyClaimed { .. }));
    }

    // --- GrantBonusTicketFromTreasury (treasury-funded, no external float) --

    /// Read the tracked in-contract treasury balance.
    fn treasury_bal(deps: &OD) -> Uint128 {
        let tb: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        tb.balance
    }

    /// Grant `count` treasury-funded bonus tickets to `owner` (attaches `funds`,
    /// which SHOULD be empty for the treasury path).
    fn grant_from_treasury(
        deps: &mut OD,
        env: &Env,
        caller: &Addr,
        owner: &Addr,
        count: u32,
        numbers: Option<Vec<u8>>,
        funds: Option<Vec<Coin>>,
    ) -> Result<Response, ContractError> {
        let info = message_info(caller, &funds.unwrap_or_default());
        execute(
            deps.as_mut(),
            env.clone(),
            info,
            ExecuteMsg::GrantBonusTicketFromTreasury {
                owner: owner.to_string(),
                count,
                numbers,
            },
        )
    }

    #[test]
    fn grant_from_treasury_debits_treasury_and_funds_pool() {
        let (mut deps, api, env, admin, _submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "xp_redeemer");

        // Seed the treasury via paid buys: each 5 SAF buy accrues 1500 bps =
        // 750_000 usaf. 14 buys → 10_500_000 usaf, enough for two 5 SAF bonuses.
        for _ in 0..14 {
            buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        }
        let treasury_before = treasury_bal(&deps);
        assert_eq!(treasury_before, Uint128::new(14 * 750_000));
        let pool_before = current(&deps).pool;

        // Admin grants 1 treasury-funded bonus ticket (no funds attached).
        grant_from_treasury(&mut deps, &env, &admin, &owner, 1, None, None).unwrap();

        // Treasury dropped by exactly one ticket price; pool grew by the same.
        assert_eq!(
            treasury_bal(&deps),
            treasury_before - Uint128::new(TICKET_PRICE)
        );
        let r = current(&deps);
        assert_eq!(r.pool, pool_before + Uint128::new(TICKET_PRICE));

        // The ticket is owned by `owner` and flagged free.
        let owned = tickets_of(&deps, 1, &owner);
        assert_eq!(owned.len(), 1);
        assert!(owned[0].ticket.free);
        assert_eq!(owned[0].ticket.owner, owner);

        // Admin may grant again.
        grant_from_treasury(&mut deps, &env, &admin, &owner, 1, None, None).unwrap();
        assert_eq!(tickets_of(&deps, 1, &owner).len(), 2);
    }

    #[test]
    fn grant_from_treasury_insufficient_balance_rejected() {
        let (mut deps, api, env, admin, _submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "owner");

        // One buy accrues only 750_000 usaf — far below a 5 SAF ticket price.
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let err = grant_from_treasury(&mut deps, &env, &admin, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::InsufficientTreasury { .. }));
    }

    #[test]
    fn grant_from_treasury_rejects_attached_funds() {
        let (mut deps, api, env, admin, _submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "owner");

        // Fund the treasury so the ONLY failure is the attached funds.
        for _ in 0..7 {
            buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        }
        let err = grant_from_treasury(
            &mut deps,
            &env,
            &admin,
            &owner,
            1,
            None,
            Some(coins(TICKET_PRICE, DENOM)),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Payment(_)));
    }

    #[test]
    fn grant_from_treasury_unauthorized_caller_rejected() {
        let (mut deps, api, env, _admin, submitter) = setup();
        let stranger = mk(&api, "stranger");
        let owner = mk(&api, "owner");
        // Submitters deliver randomness; treasury debit is admin-only.
        let err =
            grant_from_treasury(&mut deps, &env, &submitter, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
        let err =
            grant_from_treasury(&mut deps, &env, &stranger, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
    }

    #[test]
    fn grant_from_treasury_on_non_open_round_rejected() {
        let (mut deps, api, env, admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "owner");

        // Seed treasury, then close the round so it no longer accepts tickets.
        for _ in 0..7 {
            buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        }
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        let err = grant_from_treasury(&mut deps, &env2, &admin, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::RoundNotOpen { .. }));
    }

    #[test]
    fn grant_from_treasury_count_bounds_enforced() {
        let (mut deps, api, env, admin, _submitter) = setup();
        let owner = mk(&api, "owner");

        // Zero count rejected (before any treasury check).
        let err = grant_from_treasury(&mut deps, &env, &admin, &owner, 0, None, None).unwrap_err();
        assert!(matches!(err, ContractError::InvalidTicketCount { .. }));

        // Over the per-tx cap rejected.
        let err = grant_from_treasury(
            &mut deps,
            &env,
            &admin,
            &owner,
            MAX_TICKETS_PER_TX + 1,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidTicketCount { .. }));
    }

    #[test]
    fn grant_from_treasury_rejected_when_paused() {
        let (mut deps, api, env, admin, _submitter) = setup();
        let buyer = mk(&api, "buyer");
        let owner = mk(&api, "owner");
        for _ in 0..7 {
            buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        }
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::Pause {},
        )
        .unwrap();
        let err = grant_from_treasury(&mut deps, &env, &admin, &owner, 1, None, None).unwrap_err();
        assert!(matches!(err, ContractError::Paused));
    }

    // --- TopUpPool (promotional seed, no tickets) ---------------------------

    fn top_up(
        deps: &mut OD,
        env: &Env,
        caller: &Addr,
        round_id: u64,
        amount: u128,
    ) -> Result<Response, ContractError> {
        let info = message_info(caller, &coins(amount, DENOM));
        execute(
            deps.as_mut(),
            env.clone(),
            info,
            ExecuteMsg::TopUpPool { round_id },
        )
    }

    fn pending_top_up(deps: &OD, round_id: u64) -> PendingTopUpResponse {
        from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::PendingTopUp { round_id },
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn top_up_pool_immediate_on_open_round() {
        let (mut deps, api, env, admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let pool_before = current(&deps).pool;
        let tickets_before = current(&deps).ticket_count;

        let seed = 10_000_000u128; // 10 SAF
        top_up(&mut deps, &env, &admin, 1, seed).unwrap();

        let r = current(&deps);
        assert_eq!(r.pool, pool_before + Uint128::new(seed));
        assert_eq!(r.top_up_total, Uint128::new(seed));
        assert_eq!(r.ticket_count, tickets_before);
        assert_eq!(pending_top_up(&deps, 1).amount, Uint128::zero());
    }

    #[test]
    fn top_up_pool_unauthorized_rejected() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        let err = top_up(&mut deps, &env, &submitter, 1, 1_000_000).unwrap_err();
        assert!(matches!(err, ContractError::Unauthorized { .. }));
    }

    #[test]
    fn top_up_pool_pending_folds_into_next_round() {
        let (mut deps, api, env, admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();

        let seed = 25_000_000u128;
        top_up(&mut deps, &env, &admin, 2, seed).unwrap();
        assert_eq!(pending_top_up(&deps, 2).amount, Uint128::new(seed));

        // Draw round 1 (no jackpot rollover needed — empty leftover ok).
        run_draw(&mut deps, &env, &submitter, HexBinary::from([7u8; 32]));

        let r2 = round(&deps, 2);
        assert_eq!(r2.status, RoundStatus::Open);
        // Pool = any rollover dust + pending top-up. With one ticket and mock
        // draw there may be leftover rollover; pending must be included.
        assert!(r2.pool >= Uint128::new(seed));
        assert_eq!(r2.top_up_total, Uint128::new(seed));
        assert_eq!(pending_top_up(&deps, 2).amount, Uint128::zero());
        assert_eq!(r2.ticket_count, 0);
    }

    #[test]
    fn top_up_pool_rejected_when_drawing() {
        let (mut deps, api, env, admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Drawing);

        let err = top_up(&mut deps, &env2, &admin, 1, 1_000_000).unwrap_err();
        assert!(matches!(err, ContractError::RoundNotOpenForTopUp { .. }));
    }

    #[test]
    fn cancel_pending_top_up_refunds_admin() {
        let (mut deps, _api, env, admin, _sub) = setup();
        let seed = 3_000_000u128;
        top_up(&mut deps, &env, &admin, 2, seed).unwrap();

        let res = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::CancelPendingTopUp { round_id: 2 },
        )
        .unwrap();

        assert_eq!(pending_top_up(&deps, 2).amount, Uint128::zero());
        assert!(res.messages.iter().any(|m| {
            matches!(
                &m.msg,
                CosmosMsg::Bank(BankMsg::Send { to_address, amount })
                    if to_address == &admin.to_string()
                        && amount == &coins(seed, DENOM)
            )
        }));
    }

    #[test]
    fn top_up_pool_scales_draw_tiers_without_extra_tickets() {
        let (mut deps, api, env, admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        // Two buyers so dry-streak / pool accounting is non-trivial.
        buy(&mut deps, &env, &buyer, 2, None, None).unwrap();
        let pool_from_buys = current(&deps).pool;
        let seed = 100_000_000u128; // 100 SAF promotional seed
        top_up(&mut deps, &env, &admin, 1, seed).unwrap();
        assert_eq!(current(&deps).ticket_count, 2);
        assert_eq!(current(&deps).pool, pool_from_buys + Uint128::new(seed));

        run_draw(&mut deps, &env, &submitter, HexBinary::from([9u8; 32]));
        // Round 1 settled; prize tiers were computed from the enlarged pool.
        let r1 = round(&deps, 1);
        assert_eq!(r1.status, RoundStatus::Settled);
        assert_eq!(r1.ticket_count, 2);
        // At least one tier slot is non-zero when there are winners, or the
        // leftover rolled — either way the settled round recorded prize_tiers
        // derived from the topped-up pool (pool before draw was buys+seed).
        let pre_draw_pool = pool_from_buys + Uint128::new(seed);
        let distributed = r1.pool; // retained for claims after draw
        assert!(distributed <= pre_draw_pool);
    }

    // --- CancelRound recovery (MEDIUM #15 / HIGH #7) ------------------------

    /// Instantiate a commit-reveal contract with one submitter, returning
    /// (deps, api, env, admin, submitter).
    fn setup_commit_reveal() -> (OD, MockApi, Env, Addr, Addr) {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "operator");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: Some(RandomnessMode::CommitReveal),
                verify_mode: Some(VerifyMode::Dev),
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![submitter.to_string()],
                min_claim_usaf: None,
                reveal_timeout: Some(3600),
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        (deps, api, env, admin, submitter)
    }

    #[test]
    fn cancel_stuck_round_refunds_and_advances_lifecycle() {
        // A round is closed, randomness never fulfilled; admin cancels it. Buyers
        // get pro-rata refunds and the next round opens so sales resume.
        let (mut deps, api, env, admin, _sub) = setup_commit_reveal();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 2, None, None).unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Drawing);

        // Non-admin cannot cancel before the recovery timeout.
        let stranger = mk(&api, "stranger");
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&stranger, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::CannotCancel { .. }));

        // Admin cancels immediately.
        let retained_pool = round(&deps, 1).pool;
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap();

        // Round 1 cancelled, next round open and current.
        assert_eq!(round(&deps, 1).status, RoundStatus::Cancelled);
        let r2 = current(&deps);
        assert_eq!(r2.id, 2);
        assert_eq!(r2.status, RoundStatus::Open);

        // New round accepts tickets.
        buy(&mut deps, &env2, &buyer, 1, None, None).unwrap();

        // Buyer pulls a refund on each cancelled-round ticket (pro-rata).
        let per_ticket = retained_pool / Uint128::from(2u128);
        for id in [ticket_id(0), ticket_id(1)] {
            let res = execute(
                deps.as_mut(),
                env2.clone(),
                message_info(&buyer, &[]),
                ExecuteMsg::ClaimReward {
                    round_id: 1,
                    ticket_id: id,
                },
            )
            .unwrap();
            assert!(res.messages.iter().any(|m| matches!(
                &m.msg,
                CosmosMsg::Bank(BankMsg::Send { to_address, amount })
                    if to_address == &buyer.to_string() && amount[0].amount == per_ticket
            )));
        }
        // Cancelled round's pool is fully drained by the two refunds.
        assert!(round(&deps, 1).pool <= retained_pool - per_ticket * Uint128::from(2u128));
    }

    #[test]
    fn cancel_permissionless_after_grace() {
        // After closes_at + CANCEL_GRACE_SECONDS anyone may cancel a stuck round.
        let (mut deps, api, env, _admin, _sub) = setup_commit_reveal();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        // Warp past the grace window.
        let mut env3 = env2.clone();
        env3.block.time =
            Timestamp::from_seconds(round(&deps, 1).closes_at + CANCEL_GRACE_SECONDS + 1);
        let anyone = mk(&api, "anyone");
        execute(
            deps.as_mut(),
            env3,
            message_info(&anyone, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Cancelled);
        assert_eq!(current(&deps).id, 2);
    }

    #[test]
    fn cancel_rejected_when_randomness_fulfilled() {
        // A round whose randomness is fulfilled must be drawn, not cancelled.
        let (mut deps, _api, env, admin, submitter) = setup();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: HexBinary::from(vec![1u8; 32]),
                signature: None,
            },
        )
        .unwrap();
        let err = execute(
            deps.as_mut(),
            env2,
            message_info(&admin, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::CannotCancel { .. }));
    }

    #[test]
    fn cancel_rejected_on_open_round() {
        let (mut deps, _api, env, admin, _sub) = setup();
        let err = execute(
            deps.as_mut(),
            env,
            message_info(&admin, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::CannotCancel { .. }));
    }

    // --- Randomness hardening (CRITICAL #1 / HIGH #7) -----------------------

    #[test]
    fn reveal_seed_depends_on_ticket_entropy() {
        // Two contracts with the SAME committed value but DIFFERENT ticket sets
        // must produce DIFFERENT consumed randomness, proving the seed mixes the
        // per-round ticket-entropy accumulator (CRITICAL #1a/#1b).
        fn run(with_extra_ticket: bool) -> HexBinary {
            let (mut deps, api, env, _admin, submitter) = setup_commit_reveal();
            let buyer = mk(&api, "buyer");
            buy(
                &mut deps,
                &env,
                &buyer,
                1,
                Some(vec![1, 2, 3, 4, 5, 6]),
                None,
            )
            .unwrap();
            if with_extra_ticket {
                let buyer2 = mk(&api, "buyer2");
                buy(
                    &mut deps,
                    &env,
                    &buyer2,
                    1,
                    Some(vec![7, 8, 9, 10, 11, 12]),
                    None,
                )
                .unwrap();
            }

            let mut env2 = env.clone();
            advance(&mut env2, DRAW_INTERVAL + 1);
            execute(
                deps.as_mut(),
                env2.clone(),
                message_info(&submitter, &[]),
                ExecuteMsg::CloseRound {},
            )
            .unwrap();

            let value = HexBinary::from(vec![0x5Au8; 32]);
            let commitment = HexBinary::from(sha256(value.as_slice()));
            execute(
                deps.as_mut(),
                env2.clone(),
                message_info(&submitter, &[]),
                ExecuteMsg::CommitRandomness {
                    round_id: 1,
                    commitment,
                },
            )
            .unwrap();

            // Reveal at a fixed later block so time/height are equal across runs;
            // only ticket_entropy differs.
            let mut env3 = env2.clone();
            env3.block.height += 1;
            execute(
                deps.as_mut(),
                env3,
                message_info(&submitter, &[]),
                ExecuteMsg::RevealRandomness { round_id: 1, value },
            )
            .unwrap();
            round(&deps, 1).randomness.unwrap().randomness.unwrap()
        }

        let a = run(false);
        let b = run(true);
        assert_ne!(a, b, "ticket entropy must change the consumed seed");
    }

    #[test]
    fn set_config_rejects_mock_and_dev_in_production_build() {
        // In the shipped wasm (no `dev-randomness` feature) SetConfig cannot
        // switch into Mock randomness or Dev verify (MEDIUM #16). This test runs
        // under the default feature set, matching the deployable artifact.
        // (Skipped when the crate is compiled WITH the dev-randomness feature.)
        if cfg!(feature = "dev-randomness") {
            return;
        }
        // Use a Drand/Bls contract so we're not already in Mock/Dev, and there's
        // no in-flight economics guard collision for these specific fields.
        let mut deps = mock_dependencies();
        let api = deps.api;
        let admin = mk(&api, "admin");
        instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: Some(RandomnessMode::Drand),
                verify_mode: Some(VerifyMode::Bls),
                drand_pubkey: Some(HexBinary::from(vec![1u8; G2_LEN])),
                drand_chain_hash: Some("abcd".to_string()),
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();

        // Switch to Mock rejected.
        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig {
            randomness_mode, ..
        } = &mut msg
        {
            *randomness_mode = Some(RandomnessMode::Mock);
        }
        let err = execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));

        // Switch to Dev verify rejected.
        let mut msg = set_config_none();
        if let ExecuteMsg::SetConfig { verify_mode, .. } = &mut msg {
            *verify_mode = Some(VerifyMode::Dev);
        }
        let err = execute(deps.as_mut(), mock_env(), message_info(&admin, &[]), msg).unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));
    }

    // --- Dust disposal (LOW #25) --------------------------------------------

    #[test]
    fn draw_jackpot_win_rolls_dust_to_next_round() {
        // On a jackpot win, tier allocations for empty tiers + rounding dust used
        // to strand in the settled round. They must now roll to the next round so
        // nothing leaks. (rollover enabled: setup() default.)
        let (mut deps, api, env, _admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let randomness = HexBinary::from(vec![7u8; 32]);
        let winning = winning_for(randomness.as_slice());
        // Single jackpot ticket: tiers 3/4/5 have no winners, so ~40% of the pool
        // is unassigned leftover that must roll forward.
        buy(&mut deps, &env, &buyer, 1, Some(winning.clone()), None).unwrap();

        let pool_before = current(&deps).pool;
        run_draw(&mut deps, &env, &submitter, randomness);

        let r1 = round(&deps, 1);
        let r2 = round(&deps, 2);
        // Round 1 retains only the jackpot payout (distributed).
        assert_eq!(r1.pool, r1.prize_tiers.tier_6);
        // The remainder rolled into round 2; nothing stranded.
        assert_eq!(r1.pool + r2.pool, pool_before);
        assert!(r2.pool > Uint128::zero());
        assert_eq!(r2.rolled_over_from, Some(1));
    }

    #[test]
    fn draw_no_rollover_sweeps_dust_to_treasury() {
        // With rollover disabled, unassigned leftover is swept to the treasury
        // (not stranded, not rolled) so every usaf stays accounted (LOW #25).
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "relayer");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: Some(false),
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![submitter.to_string()],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        let buyer = mk(&api, "buyer");
        buy(
            &mut deps,
            &env,
            &buyer,
            1,
            Some(vec![1, 2, 3, 4, 5, 6]),
            None,
        )
        .unwrap();

        let treasury_before: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        let pool_before = current(&deps).pool;

        run_draw(
            &mut deps,
            &env,
            &submitter,
            HexBinary::from(vec![0x22u8; 32]),
        );

        let r1 = round(&deps, 1);
        let r2 = round(&deps, 2);
        // Nothing rolled forward.
        assert_eq!(r2.rolled_over_from, None);
        assert_eq!(r2.pool, Uint128::zero());
        // The leftover (pool minus any assigned lower-tier prizes) went to treasury.
        let treasury_after: TreasuryBalanceResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::TreasuryBalance {}).unwrap())
                .unwrap();
        let swept = treasury_after.balance - treasury_before.balance;
        assert_eq!(r1.pool + swept, pool_before, "every usaf accounted");
    }

    // =======================================================================
    // Multi-currency: a second instance settling in IBC USDC
    // =======================================================================

    /// The live Injective USDC denom on Safrochain (`transfer/channel-2`).
    const USDC_DENOM: &str = "ibc/1E180C085A3A2688CDF2A781E5990BE8AA92CE69CB62A8CC6BB9F5EE17DD5C38";
    /// 1 USDC = 1_000_000 base units (6 decimals, same as usaf).
    const USDC_TICKET_PRICE: u128 = 1_000_000;

    /// Instantiate a USDC-settled WinSaf instance (mock randomness, dev verify).
    /// Mirrors `setup()` but pins `denom` / `ticket_price` to IBC USDC.
    fn setup_usdc() -> (OD, MockApi, Env, Addr, Addr) {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let env = mock_env();
        let admin = mk(&api, "admin");
        let submitter = mk(&api, "relayer");

        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: Some(USDC_DENOM.to_string()),
                ticket_price: Some(Coin::new(USDC_TICKET_PRICE, USDC_DENOM)),
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: Some(true),
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![submitter.to_string()],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        (deps, api, env, admin, submitter)
    }

    fn buy_usdc(
        deps: &mut OD,
        env: &Env,
        buyer: &Addr,
        count: u32,
        referral_code: Option<String>,
    ) -> Result<Response, ContractError> {
        let funds = coins(USDC_TICKET_PRICE * count as u128, USDC_DENOM);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(buyer, &funds),
            ExecuteMsg::BuyTickets {
                count,
                numbers: None,
                referral_code,
            },
        )
    }

    #[test]
    fn usdc_instance_accepts_usdc_and_prices_in_usdc() {
        let (mut deps, api, env, _admin, _sub) = setup_usdc();
        let buyer = mk(&api, "buyer");

        let cfg = cfg(&deps);
        assert_eq!(cfg.denom, USDC_DENOM);
        assert_eq!(cfg.ticket_price.denom, USDC_DENOM);
        assert_eq!(cfg.ticket_price.amount, Uint128::new(USDC_TICKET_PRICE));
        // Same economics as the SAF instance.
        assert_eq!(cfg.split.prize_bps, 7_500);
        assert_eq!(cfg.split.referral_bps, 1_000);
        assert_eq!(cfg.split.treasury_bps, 1_500);

        buy_usdc(&mut deps, &env, &buyer, 3, None).unwrap();
        let r = current(&deps);
        assert_eq!(r.ticket_count, 3);
        // 3 USDC in: 75% prize, 15% treasury, referral folds into prize (unbound).
        let total = USDC_TICKET_PRICE * 3;
        assert_eq!(r.pool, Uint128::new(total * 8_500 / 10_000));
        assert_eq!(treasury_bal(&deps), Uint128::new(total * 1_500 / 10_000));
    }

    #[test]
    fn usdc_instance_rejects_usaf_payment() {
        let (mut deps, api, env, _admin, _sub) = setup_usdc();
        let buyer = mk(&api, "buyer");
        let err = execute(
            deps.as_mut(),
            env,
            message_info(&buyer, &coins(USDC_TICKET_PRICE, DENOM)),
            ExecuteMsg::BuyTickets {
                count: 1,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn saf_instance_rejects_usdc_payment() {
        let (mut deps, api, env, _admin, _sub) = setup();
        let buyer = mk(&api, "buyer");
        let err = execute(
            deps.as_mut(),
            env,
            message_info(&buyer, &coins(TICKET_PRICE, USDC_DENOM)),
            ExecuteMsg::BuyTickets {
                count: 1,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn usdc_instance_rejects_mixed_funds() {
        let (mut deps, api, env, _admin, _sub) = setup_usdc();
        let buyer = mk(&api, "buyer");
        let funds = vec![
            Coin::new(USDC_TICKET_PRICE, USDC_DENOM),
            Coin::new(1u128, DENOM),
        ];
        let err = execute(
            deps.as_mut(),
            env,
            message_info(&buyer, &funds),
            ExecuteMsg::BuyTickets {
                count: 1,
                numbers: None,
                referral_code: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));
    }

    #[test]
    fn usdc_prize_claim_pays_usdc() {
        let (mut deps, api, env, _admin, submitter) = setup_usdc();
        let buyer = mk(&api, "buyer");

        // Buy enough tickets that at least one wins a tier.
        buy_usdc(&mut deps, &env, &buyer, 50, None).unwrap();
        run_draw(
            &mut deps,
            &env,
            &submitter,
            HexBinary::from(vec![0x31u8; 32]),
        );

        let prize: PrizeResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::Prize {
                    round_id: 1,
                    owner: buyer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!prize.claimable.is_zero(), "expected a winning tier");

        let ticket_id = prize.winning_ticket_ids[0].clone();
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&buyer, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id,
            },
        )
        .unwrap();

        let sent = res
            .messages
            .iter()
            .find_map(|m| match &m.msg {
                CosmosMsg::Bank(BankMsg::Send { amount, .. }) => Some(amount.clone()),
                _ => None,
            })
            .expect("bank send");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].denom, USDC_DENOM, "prize must pay in USDC");
    }

    #[test]
    fn usdc_referral_and_treasury_payouts_use_usdc() {
        let (mut deps, api, env, admin, _sub) = setup_usdc();
        let referrer = mk(&api, "referrer");
        let buyer = mk(&api, "buyer");

        // Bind, then buy so the referral cut accrues in USDC.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        buy_usdc(&mut deps, &env, &buyer, 10, None).unwrap();

        let summary: ReferralSummaryResponse = from_json(
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ReferralSummary {
                    addr: referrer.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary.denom, USDC_DENOM);
        assert_eq!(
            summary.pending,
            Uint128::new(USDC_TICKET_PRICE * 10 * 1_000 / 10_000)
        );

        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&referrer, &[]),
            ExecuteMsg::ClaimReferral {},
        )
        .unwrap();
        let sent = res
            .messages
            .iter()
            .find_map(|m| match &m.msg {
                CosmosMsg::Bank(BankMsg::Send { amount, .. }) => Some(amount.clone()),
                _ => None,
            })
            .expect("bank send");
        assert_eq!(sent[0].denom, USDC_DENOM, "referral must pay in USDC");

        // Treasury withdrawal also settles in USDC.
        let available = treasury_bal(&deps);
        assert!(!available.is_zero());
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            ExecuteMsg::WithdrawTreasury {
                to: admin.to_string(),
                amount: available,
            },
        )
        .unwrap();
        let sent = res
            .messages
            .iter()
            .find_map(|m| match &m.msg {
                CosmosMsg::Bank(BankMsg::Send { amount, .. }) => Some(amount.clone()),
                _ => None,
            })
            .expect("bank send");
        assert_eq!(sent[0].denom, USDC_DENOM, "treasury must pay in USDC");
    }

    #[test]
    fn usdc_top_up_and_cancel_pending_use_usdc() {
        let (mut deps, _api, env, admin, _sub) = setup_usdc();

        // Immediate top-up of the open round in USDC.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &coins(5_000_000, USDC_DENOM)),
            ExecuteMsg::TopUpPool { round_id: 1 },
        )
        .unwrap();
        assert_eq!(current(&deps).pool, Uint128::new(5_000_000));

        // usaf top-up must be rejected on a USDC instance.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &coins(5_000_000, DENOM)),
            ExecuteMsg::TopUpPool { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::Shared(_)));

        // Escrow a future round, then refund it in USDC.
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &coins(2_000_000, USDC_DENOM)),
            ExecuteMsg::TopUpPool { round_id: 5 },
        )
        .unwrap();
        let res = execute(
            deps.as_mut(),
            env,
            message_info(&admin, &[]),
            ExecuteMsg::CancelPendingTopUp { round_id: 5 },
        )
        .unwrap();
        let sent = res
            .messages
            .iter()
            .find_map(|m| match &m.msg {
                CosmosMsg::Bank(BankMsg::Send { amount, .. }) => Some(amount.clone()),
                _ => None,
            })
            .expect("bank send");
        assert_eq!(sent[0].denom, USDC_DENOM);
        assert_eq!(sent[0].amount, Uint128::new(2_000_000));
    }

    #[test]
    fn usdc_instance_rejects_ticket_price_denom_mismatch() {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let admin = mk(&api, "admin");
        let err = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: None,
                denom: Some(USDC_DENOM.to_string()),
                // usaf price on a USDC instance must be refused.
                ticket_price: Some(Coin::new(5_000_000u128, DENOM)),
                draw_interval: None,
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: None,
                randomness_mode: None,
                verify_mode: None,
                drand_pubkey: None,
                drand_chain_hash: None,
                drand_genesis_time: None,
                drand_period: None,
                authorized_submitters: vec![],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidConfig { .. }));
    }

    // =======================================================================
    // Fixed draw schedule (schedule_anchor)
    // =======================================================================

    fn anchored_cfg(anchor: Option<u64>, interval: u64) -> Config {
        let api = MockApi::default();
        Config {
            admin: api.addr_make("admin"),
            denom: DENOM.to_string(),
            ticket_price: Coin::new(TICKET_PRICE, DENOM),
            draw_interval: interval,
            numbers_per_ticket: 6,
            number_max: 45,
            split: FundSplitBps::default(),
            rollover_on_no_winner: true,
            paused: false,
            randomness_mode: RandomnessMode::Mock,
            verify_mode: VerifyMode::Dev,
            drand_pubkey: HexBinary::default(),
            drand_chain_hash: String::new(),
            drand_genesis_time: 0,
            drand_period: 0,
            authorized_submitters: vec![],
            min_claim_usaf: Uint128::zero(),
            reveal_timeout: 3600,
            open_code_registration: false,
            max_dry_rounds: 0,
            schedule_anchor: anchor,
        }
    }

    #[test]
    fn schedule_without_anchor_floats() {
        let c = anchored_cfg(None, 3600);
        assert_eq!(next_close_at(&c, 1_000).unwrap(), 4_600);
        assert_eq!(next_close_at(&c, 1_500).unwrap(), 5_100);
    }

    #[test]
    fn schedule_with_anchor_snaps_to_grid() {
        // Grid: 1000, 4600, 8200, ... (anchor 1000, interval 3600)
        let c = anchored_cfg(Some(1_000), 3600);
        // Opening a hair after the grid point still closes on the next one.
        assert_eq!(next_close_at(&c, 1_005).unwrap(), 4_600);
        assert_eq!(next_close_at(&c, 2_000).unwrap(), 4_600);
        // Exactly on a grid point moves to the following one.
        assert_eq!(next_close_at(&c, 4_600).unwrap(), 8_200);
    }

    #[test]
    fn schedule_anchor_keeps_a_usable_sales_window() {
        // Opening at 4_500 leaves only 100s to the 4_600 grid point (< interval/4),
        // so the round must close at the following grid point instead.
        let c = anchored_cfg(Some(1_000), 3600);
        assert_eq!(next_close_at(&c, 4_500).unwrap(), 8_200);
    }

    #[test]
    fn schedule_anchor_in_the_future_waits_for_the_grid() {
        let c = anchored_cfg(Some(10_000), 3600);
        assert_eq!(next_close_at(&c, 1_000).unwrap(), 10_000);
    }

    #[test]
    fn schedule_anchor_does_not_drift_across_rounds() {
        // Two instances sharing an anchor stay aligned even when each Draw lands
        // late: every round closes on the same grid regardless of open time.
        let c = anchored_cfg(Some(0), 86_400);
        // Round opens 5 min late after the previous close.
        assert_eq!(next_close_at(&c, 86_400 + 300).unwrap(), 172_800);
        // Next one opens 20 min late; still the same grid.
        assert_eq!(next_close_at(&c, 172_800 + 1_200).unwrap(), 259_200);
    }

    #[test]
    fn set_config_sets_and_clears_schedule_anchor() {
        let (mut deps, _api, env, admin, _sub) = setup();

        let set =
            |deps: &mut OD, anchor: Option<u64>, clear: bool| -> Result<Response, ContractError> {
                execute(
                    deps.as_mut(),
                    env.clone(),
                    message_info(&admin, &[]),
                    ExecuteMsg::SetConfig {
                        admin: None,
                        ticket_price: None,
                        draw_interval: None,
                        split: None,
                        rollover_on_no_winner: None,
                        randomness_mode: None,
                        verify_mode: None,
                        drand_pubkey: None,
                        drand_chain_hash: None,
                        drand_genesis_time: None,
                        drand_period: None,
                        min_claim_usaf: None,
                        reveal_timeout: None,
                        open_code_registration: None,
                        max_dry_rounds: None,
                        schedule_anchor: anchor,
                        clear_schedule_anchor: clear,
                        add_submitters: None,
                        remove_submitters: None,
                    },
                )
            };

        // Anchor edits are allowed mid-round (they only affect future rounds).
        set(&mut deps, Some(1_700_000_000), false).unwrap();
        assert_eq!(cfg(&deps).schedule_anchor, Some(1_700_000_000));

        set(&mut deps, None, true).unwrap();
        assert_eq!(cfg(&deps).schedule_anchor, None);
    }

    #[test]
    fn migrate_can_adopt_schedule_anchor() {
        let (mut deps, _api, _env, _admin, _sub) = setup();
        assert_eq!(cfg(&deps).schedule_anchor, None);

        // Simulate the pre-upgrade code version so migrate() accepts the call.
        set_contract_version(deps.as_mut().storage, CONTRACT_NAME, "0.0.1").unwrap();
        migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                schedule_anchor: Some(1_700_000_000),
                ..Default::default()
            },
        )
        .unwrap();

        let after = cfg(&deps);
        assert_eq!(after.schedule_anchor, Some(1_700_000_000));
        // Everything else is untouched by the migration.
        assert_eq!(after.denom, DENOM);
        assert_eq!(after.ticket_price.amount, Uint128::new(TICKET_PRICE));
        assert_eq!(after.split.prize_bps, 7_500);
    }

    #[test]
    fn migrate_preserves_live_state_and_balances() {
        // A code-only migration must not disturb the open round, its pool, the
        // treasury, or outstanding referral credit.
        let (mut deps, api, env, _admin, _sub) = setup();
        let referrer = mk(&api, "referrer");
        let buyer = mk(&api, "buyer");
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::BindReferrer {
                referrer: Some(referrer.to_string()),
                code: None,
            },
        )
        .unwrap();
        buy(&mut deps, &env, &buyer, 4, None, None).unwrap();

        let round_before = current(&deps);
        let treasury_before = treasury_bal(&deps);
        let pending_before = REFERRAL_EARNINGS
            .load(&deps.storage, &referrer)
            .unwrap_or_default();
        let current_id_before = CURRENT_ROUND.load(&deps.storage).unwrap();

        set_contract_version(deps.as_mut().storage, CONTRACT_NAME, "0.0.1").unwrap();
        migrate(deps.as_mut(), mock_env(), MigrateMsg::default()).unwrap();

        let round_after = current(&deps);
        assert_eq!(round_after.id, round_before.id);
        assert_eq!(round_after.pool, round_before.pool);
        assert_eq!(round_after.ticket_count, round_before.ticket_count);
        assert_eq!(round_after.closes_at, round_before.closes_at);
        assert_eq!(treasury_bal(&deps), treasury_before);
        assert_eq!(
            REFERRAL_EARNINGS
                .load(&deps.storage, &referrer)
                .unwrap_or_default(),
            pending_before
        );
        assert_eq!(
            CURRENT_ROUND.load(&deps.storage).unwrap(),
            current_id_before
        );
        // A bare migrate leaves the schedule floating.
        assert_eq!(cfg(&deps).schedule_anchor, None);
    }

    // --- drand quicknet (real beacons) / fair cancel / one commitment ------

    /// drand quicknet group public key (G2), chain hash and two published
    /// beacons, cross-checked on api.drand.sh and drand.cloudflare.com.
    const QUICKNET_PUBKEY: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
    const QUICKNET_HASH: &str = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
    const BEACON_1M_SIG: &str = "83ad29e4c409f9470fc2ef02f90214df49e02b441a1a241a82d622d9f608ef98fd8b11a029f1bee9d9e83b45088abe72";
    const BEACON_1M_RND: &str = "b22aad4794f7451896f7a371aa46106fd84d919f3f569acd5b2fddf1d1440af3";
    const BEACON_32M_SIG: &str = "b1c90cc3c290ae966b9b5230cd3c93389bd95ae0274f7dce8ef43979745fa747c72fbebe7ddafb79088120565d91b91f";
    const BEACON_32M_RND: &str = "ea1bdeb86e62a543551740bf792d78a296861de06a8bbd64b2b0e2134f40b166";

    fn hex(s: &str) -> HexBinary {
        HexBinary::from_hex(s).unwrap()
    }

    /// Mainnet 2026-10-05: SAF round 77 and USDC round 6 consumed the same drand
    /// quicknet beacon (round 32795333) and, under code 11, drew the same numbers.
    /// With the contract address mixed in, each lottery gets its own. Expected
    /// values cross-checked with an independent Python port of the derivation.
    #[test]
    fn lotteries_sharing_a_beacon_draw_different_numbers() {
        let beacon = hex("861afd5c293e3525d437b5960f0757e352c63bc74ff8ff29ef0c57d2f818ac3f");
        let saf = "addr_safro1ufs3tlq4umljk0qfe8k5ya0x6hpavn897u2cnf9k0en9jr7qarqq3sdf24";
        let usdc = "addr_safro1x3960tw9cml6xsqtvzt4gmw3scauaxdd83rhs9dmlpjfjf9z9s7q7nqm50";
        // Code 11 behaviour (what both lotteries actually drew that day).
        assert_eq!(
            derive_winning_numbers(beacon.as_slice(), 6, 45),
            vec![5, 12, 28, 29, 40, 45]
        );
        assert_eq!(
            winning_numbers_for(beacon.as_slice(), saf, 6, 45),
            vec![8, 22, 24, 28, 37, 39]
        );
        assert_eq!(
            winning_numbers_for(beacon.as_slice(), usdc, 6, 45),
            vec![11, 21, 22, 25, 35, 45]
        );
    }

    #[test]
    fn bls_verifies_real_quicknet_beacons() {
        let api = MockApi::default();
        let pk = hex(QUICKNET_PUBKEY);
        for (round_no, sig, rnd) in [
            (1_000_000u64, BEACON_1M_SIG, BEACON_1M_RND),
            (32_000_000u64, BEACON_32M_SIG, BEACON_32M_RND),
        ] {
            verify_drand(
                &api,
                &VerifyMode::Bls,
                pk.as_slice(),
                round_no,
                &hex(rnd),
                hex(sig).as_slice(),
            )
            .unwrap_or_else(|e| panic!("round {round_no} must verify: {e}"));
        }
        // A real signature presented for another round must fail the pairing.
        let err = verify_drand(
            &api,
            &VerifyMode::Bls,
            pk.as_slice(),
            1_000_001,
            &hex(BEACON_1M_RND),
            hex(BEACON_1M_SIG).as_slice(),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::VerificationFailed { .. }));
    }

    /// Instantiate in drand + BLS mode on quicknet, with the round closing so it
    /// binds to beacon 32,000,000 (published at genesis + 31,999,999 * 3).
    fn setup_drand() -> (OD, MockApi, Env, Addr, Addr) {
        let mut deps = mock_dependencies();
        let api = deps.api;
        let mut env = mock_env();
        // close + DRAND_BEACON_DELAY_SECONDS = 1_788_803_361, so the bound beacon
        // is 32,000,000 (published at 1_788_803_364).
        env.block.time =
            Timestamp::from_seconds(1_788_803_361 - DRAND_BEACON_DELAY_SECONDS - DRAW_INTERVAL);
        let admin = mk(&api, "admin");
        let keeper = mk(&api, "keeper-submitter");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: Some(admin.to_string()),
                denom: None,
                ticket_price: None,
                draw_interval: Some(DRAW_INTERVAL),
                numbers_per_ticket: None,
                number_max: None,
                split: None,
                rollover_on_no_winner: Some(true),
                randomness_mode: Some(RandomnessMode::Drand),
                verify_mode: Some(VerifyMode::Bls),
                drand_pubkey: Some(hex(QUICKNET_PUBKEY)),
                drand_chain_hash: Some(QUICKNET_HASH.to_string()),
                drand_genesis_time: Some(DRAND_QUICKNET_GENESIS),
                drand_period: Some(DRAND_QUICKNET_PERIOD),
                authorized_submitters: vec![keeper.to_string()],
                min_claim_usaf: None,
                reveal_timeout: None,
                open_code_registration: None,
                max_dry_rounds: None,
                schedule_anchor: None,
            },
        )
        .unwrap();
        (deps, api, env, admin, keeper)
    }

    #[test]
    fn drand_round_binds_future_beacon_and_anyone_can_relay_it() {
        let (mut deps, api, env, _admin, _keeper) = setup_drand();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 3, None, None).unwrap();

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let req = RANDOMNESS.load(&deps.storage, 1).unwrap();
        assert_eq!(req.beacon_round, 32_000_000);
        let published = DRAND_QUICKNET_GENESIS + (req.beacon_round - 1) * DRAND_QUICKNET_PERIOD;
        assert!(published > round(&deps, 1).closes_at + DRAND_BEACON_DELAY_SECONDS);

        // A beacon for another round is rejected by the pairing check.
        let stranger = mk(&api, "anyone");
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&stranger, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: hex(BEACON_1M_RND),
                signature: Some(hex(BEACON_1M_SIG)),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::VerificationFailed { .. }));

        // The real bound beacon is accepted from ANY address (not a submitter).
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&stranger, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: hex(BEACON_32M_RND),
                signature: Some(hex(BEACON_32M_SIG)),
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&stranger, &[]),
            ExecuteMsg::Draw { round_id: 1 },
        )
        .unwrap();
        let settled = round(&deps, 1);
        assert_eq!(settled.status, RoundStatus::Settled);
        assert_eq!(
            settled.winning_numbers.unwrap(),
            winning_for(hex(BEACON_32M_RND).as_slice())
        );
    }

    /// Mainnet SAF rounds 121-138 and USDC round 49: one transaction bought
    /// tickets built from the already-public bound beacon, then ran CloseRound,
    /// SubmitRandomness and Draw. The buy must now fail, which reverts the tx.
    #[test]
    fn tickets_cannot_be_bought_once_the_beacon_is_public() {
        let (mut deps, api, env, _admin, _keeper) = setup_drand();
        let player = mk(&api, "player");
        buy(&mut deps, &env, &player, 2, None, None).unwrap();

        let attacker = mk(&api, "attacker");
        let known = winning_for(hex(BEACON_32M_RND).as_slice());
        let mut late = env.clone();
        late.block.time = Timestamp::from_seconds(1_788_803_364); // beacon 32M is out
        late.block.height += 30;
        assert_eq!(current(&deps).status, RoundStatus::Open);
        let err = buy(&mut deps, &late, &attacker, 1, Some(known), None).unwrap_err();
        assert!(matches!(
            err,
            ContractError::SalesClosed { round_id: 1, .. }
        ));

        execute(
            deps.as_mut(),
            late.clone(),
            message_info(&attacker, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        execute(
            deps.as_mut(),
            late.clone(),
            message_info(&attacker, &[]),
            ExecuteMsg::SubmitRandomness {
                round_id: 1,
                randomness: hex(BEACON_32M_RND),
                signature: Some(hex(BEACON_32M_SIG)),
            },
        )
        .unwrap();
        execute(
            deps.as_mut(),
            late,
            message_info(&attacker, &[]),
            ExecuteMsg::Draw { round_id: 1 },
        )
        .unwrap();
        let settled = round(&deps, 1);
        assert_eq!(settled.status, RoundStatus::Settled);
        assert_eq!(settled.ticket_count, 2);
    }

    #[test]
    fn sales_stop_at_closes_at_on_every_mint_path() {
        let (mut deps, api, env, admin, submitter) = setup();
        let buyer = mk(&api, "buyer");
        let closes_at = current(&deps).closes_at;

        // The last second before the close still sells (and funds the treasury
        // enough for a treasury-paid grant below).
        let mut last = env.clone();
        last.block.time = Timestamp::from_seconds(closes_at - 1);
        buy(&mut deps, &last, &buyer, 10, None, None).unwrap();

        let mut late = env.clone();
        late.block.time = Timestamp::from_seconds(closes_at);
        let err = buy(&mut deps, &late, &buyer, 1, None, None).unwrap_err();
        assert!(matches!(
            err,
            ContractError::SalesClosed { round_id: 1, .. }
        ));

        let err = execute(
            deps.as_mut(),
            late.clone(),
            message_info(&submitter, &coins(TICKET_PRICE, DENOM)),
            ExecuteMsg::GrantBonusTicket {
                owner: buyer.to_string(),
                count: 1,
                numbers: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::SalesClosed { .. }));

        let err = execute(
            deps.as_mut(),
            late,
            message_info(&admin, &[]),
            ExecuteMsg::GrantBonusTicketFromTreasury {
                owner: buyer.to_string(),
                count: 1,
                numbers: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::SalesClosed { .. }));
        assert_eq!(current(&deps).ticket_count, 10);
    }

    /// Buys a 6-match ticket for `cheat` (id 000000000001) next to a quick pick,
    /// draws round 1 and returns the cheat's prize.
    fn settle_with_jackpot_ticket(deps: &mut OD, env: &Env, submitter: &Addr) -> (Addr, Uint128) {
        let randomness = HexBinary::from(vec![9u8; 32]);
        let honest = mk(&deps.api, "honest");
        let cheat = mk(&deps.api, "cheat");
        buy(deps, env, &honest, 1, None, None).unwrap();
        buy(
            deps,
            env,
            &cheat,
            1,
            Some(winning_for(randomness.as_slice())),
            None,
        )
        .unwrap();
        run_draw(deps, env, submitter, randomness);
        let ticket = TICKETS.load(&deps.storage, (1, "000000000001")).unwrap();
        assert_eq!(ticket.matches, 6);
        assert!(!ticket.prize.is_zero());
        (cheat, ticket.prize)
    }

    fn void_msg(ids: &[&str], to_treasury: bool) -> MigrateMsg {
        MigrateMsg {
            void_tickets: ids
                .iter()
                .map(|id| TicketRef {
                    round_id: 1,
                    ticket_id: id.to_string(),
                })
                .collect(),
            void_to_treasury: to_treasury,
            ..Default::default()
        }
    }

    #[test]
    fn migrate_voids_a_late_ticket_back_into_the_jackpot() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        let (cheat, prize) = settle_with_jackpot_ticket(&mut deps, &env, &submitter);
        let settled_pool = round(&deps, 1).pool;
        let next = current(&deps);
        let treasury = TREASURY.load(&deps.storage).unwrap();

        migrate(
            deps.as_mut(),
            env.clone(),
            void_msg(&["000000000001"], false),
        )
        .unwrap();

        let ticket = TICKETS.load(&deps.storage, (1, "000000000001")).unwrap();
        assert!(ticket.voided);
        assert!(ticket.prize.is_zero());
        assert_eq!(ticket.matches, 6);
        assert_eq!(round(&deps, 1).pool, settled_pool - prize);
        let after = current(&deps);
        assert_eq!(after.id, next.id);
        assert_eq!(after.pool, next.pool + prize);
        assert_eq!(after.rollover_in, next.rollover_in + prize);
        assert_eq!(TREASURY.load(&deps.storage).unwrap(), treasury);

        let err = execute(
            deps.as_mut(),
            env.clone(),
            message_info(&cheat, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: "000000000001".to_string(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::NoPrize { .. }));

        // A second void of the same ticket finds nothing to move.
        let err = migrate(deps.as_mut(), env, void_msg(&["000000000001"], false)).unwrap_err();
        assert!(matches!(err, ContractError::NoPrize { .. }));
    }

    #[test]
    fn migrate_void_to_treasury_and_claimed_tickets_are_refused() {
        let (mut deps, _api, env, _admin, submitter) = setup();
        let (_, prize) = settle_with_jackpot_ticket(&mut deps, &env, &submitter);
        let treasury = TREASURY.load(&deps.storage).unwrap();
        let next_pool = current(&deps).pool;

        migrate(
            deps.as_mut(),
            env.clone(),
            void_msg(&["000000000001"], true),
        )
        .unwrap();
        assert_eq!(TREASURY.load(&deps.storage).unwrap(), treasury + prize);
        assert_eq!(current(&deps).pool, next_pool);

        // An already-paid prize cannot be voided, and the whole migration fails.
        let (mut deps, _api, env, _admin, submitter) = setup();
        let (cheat, _) = settle_with_jackpot_ticket(&mut deps, &env, &submitter);
        execute(
            deps.as_mut(),
            env.clone(),
            message_info(&cheat, &[]),
            ExecuteMsg::ClaimReward {
                round_id: 1,
                ticket_id: "000000000001".to_string(),
            },
        )
        .unwrap();
        let err = migrate(
            deps.as_mut(),
            env.clone(),
            void_msg(&["000000000001"], false),
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::AlreadyClaimed { .. }));
        let err = migrate(deps.as_mut(), env, void_msg(&["000000000099"], false)).unwrap_err();
        assert!(matches!(err, ContractError::TicketNotFound { .. }));
    }

    #[test]
    fn drand_mode_admin_cannot_cancel_before_grace() {
        let (mut deps, api, env, admin, _keeper) = setup_drand();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        // The beacon is public seconds after close: no early cancel, admin included.
        let err = execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::CannotCancel { .. }));

        // After the grace period anyone may recover the round.
        let mut env3 = env2.clone();
        advance(&mut env3, CANCEL_GRACE_SECONDS);
        execute(
            deps.as_mut(),
            env3,
            message_info(&mk(&api, "anyone"), &[]),
            ExecuteMsg::CancelRound { round_id: 1 },
        )
        .unwrap();
        assert_eq!(round(&deps, 1).status, RoundStatus::Cancelled);
    }

    #[test]
    fn commit_reveal_rejects_a_second_commitment() {
        let (mut deps, api, env, _admin, submitter) = setup_commit_reveal();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        let commit = |seed: u8| ExecuteMsg::CommitRandomness {
            round_id: 1,
            commitment: HexBinary::from(sha256(&[seed; 32])),
        };
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&submitter, &[]),
            commit(1),
        )
        .unwrap();
        let deadline = RANDOMNESS.load(&deps.storage, 1).unwrap().reveal_deadline;

        let mut env3 = env2.clone();
        advance(&mut env3, 600);
        let err = execute(
            deps.as_mut(),
            env3,
            message_info(&submitter, &[]),
            commit(2),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ContractError::AlreadyCommitted { round_id: 1 }
        ));
        // The original commitment and its deadline are untouched.
        let req = RANDOMNESS.load(&deps.storage, 1).unwrap();
        assert_eq!(req.commitment, Some(HexBinary::from(sha256(&[1u8; 32]))));
        assert_eq!(req.reveal_deadline, deadline);
    }

    #[test]
    fn cancel_refunds_only_the_rounds_own_ticket_money() {
        // Round 1 settles with no winner, so its pool rolls into round 2. Round 2
        // is then cancelled: its buyers get back what THEY paid in, and the
        // rolled-over jackpot moves on to round 3 instead of being shared out.
        let (mut deps, api, env, admin, _sub) = setup_commit_reveal();
        let p1 = mk(&api, "p1");
        let p2 = mk(&api, "p2");
        let picks = |v: [u8; 6]| Some(v.to_vec());

        // Round 1: run it through commit-reveal with picks that cannot win.
        buy(&mut deps, &env, &p1, 2, picks([1, 2, 3, 4, 5, 6]), None).unwrap();
        let r1_pool = round(&deps, 1).pool;
        // Force a no-winner settle: simulate the draw outcome directly.
        let mut r1 = ROUNDS.load(&deps.storage, 1).unwrap();
        r1.status = RoundStatus::Settled;
        r1.pool = Uint128::zero();
        ROUNDS.save(deps.as_mut().storage, 1, &r1).unwrap();
        let cfg_now = CONFIG.load(&deps.storage).unwrap();
        let next = open_next_round(
            deps.as_mut().storage,
            1,
            &cfg_now,
            env.block.time.seconds(),
            r1_pool,
        )
        .unwrap();
        assert_eq!(next, 2);
        let r2_open = round(&deps, 2);
        assert_eq!(r2_open.rollover_in, r1_pool);
        assert_eq!(r2_open.rolled_over_from, Some(1));

        // Round 2: three tickets bought, then the round gets stuck and is cancelled.
        buy(&mut deps, &env, &p2, 3, None, None).unwrap();
        let r2 = ROUNDS.load(&deps.storage, 2).unwrap();
        let contributions = r2.ticket_contributions();
        assert_eq!(r2.pool, r1_pool + contributions);

        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&p2, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();
        execute(
            deps.as_mut(),
            env2.clone(),
            message_info(&admin, &[]),
            ExecuteMsg::CancelRound { round_id: 2 },
        )
        .unwrap();

        let per_ticket = contributions / Uint128::from(3u128);
        let refunded = per_ticket * Uint128::from(3u128);
        for seq in 0..3u64 {
            let t = TICKETS
                .load(&deps.storage, (2, ticket_id(seq).as_str()))
                .unwrap();
            assert_eq!(t.prize, per_ticket);
        }
        assert_eq!(round(&deps, 2).pool, refunded);
        // The jackpot carried in (plus rounding dust) opens round 3.
        let r3 = current(&deps);
        assert_eq!(r3.id, 3);
        assert_eq!(r3.pool, r1_pool + (contributions - refunded));
        assert_eq!(r3.rollover_in, r3.pool);
        assert_eq!(r3.rolled_over_from, Some(2));
    }

    #[test]
    fn migrate_switches_commit_reveal_to_drand_and_backfills_rollover() {
        let (mut deps, api, env, _admin, _sub) = setup_commit_reveal();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 2, None, None).unwrap();
        let pool = round(&deps, 1).pool;

        set_contract_version(deps.as_mut().storage, CONTRACT_NAME, "0.0.1").unwrap();
        // A backfill larger than the pool is refused.
        let too_big = MigrateMsg {
            current_round_rollover_in: Some(pool + Uint128::one()),
            ..Default::default()
        };
        assert!(matches!(
            migrate(deps.as_mut(), mock_env(), too_big),
            Err(ContractError::MigrationBlocked { .. })
        ));

        migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                randomness_mode: Some(RandomnessMode::Drand),
                verify_mode: Some(VerifyMode::Bls),
                drand_pubkey: Some(hex(QUICKNET_PUBKEY)),
                drand_chain_hash: Some(QUICKNET_HASH.to_string()),
                current_round_rollover_in: Some(Uint128::new(1_000_000)),
                ..Default::default()
            },
        )
        .unwrap();
        let c = cfg(&deps);
        assert!(matches!(c.randomness_mode, RandomnessMode::Drand));
        assert!(matches!(c.verify_mode, VerifyMode::Bls));
        assert_eq!(c.drand_chain_hash, QUICKNET_HASH);
        // Genesis/period default to quicknet when the old config had none.
        assert_eq!(c.drand_genesis_time, DRAND_QUICKNET_GENESIS);
        assert_eq!(c.drand_period, DRAND_QUICKNET_PERIOD);
        assert_eq!(round(&deps, 1).rollover_in, Uint128::new(1_000_000));
        // Everything that holds money is untouched.
        assert_eq!(round(&deps, 1).pool, pool);
        assert_eq!(round(&deps, 1).ticket_count, 2);
    }

    #[test]
    fn migrate_refuses_randomness_switch_with_a_draw_in_flight() {
        let (mut deps, api, env, _admin, _sub) = setup_commit_reveal();
        let buyer = mk(&api, "buyer");
        buy(&mut deps, &env, &buyer, 1, None, None).unwrap();
        let mut env2 = env.clone();
        advance(&mut env2, DRAW_INTERVAL + 1);
        execute(
            deps.as_mut(),
            env2,
            message_info(&buyer, &[]),
            ExecuteMsg::CloseRound {},
        )
        .unwrap();

        set_contract_version(deps.as_mut().storage, CONTRACT_NAME, "0.0.1").unwrap();
        let err = migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                randomness_mode: Some(RandomnessMode::Drand),
                verify_mode: Some(VerifyMode::Bls),
                drand_pubkey: Some(hex(QUICKNET_PUBKEY)),
                drand_chain_hash: Some(QUICKNET_HASH.to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::MigrationBlocked { .. }));
        assert!(matches!(
            cfg(&deps).randomness_mode,
            RandomnessMode::CommitReveal
        ));
    }
}
