//! The transaction execution flow (spec §8.6), ported from old
//! protocol/src/exec/tx.rs + exec/gas.rs + exec/tex.rs onto the generic
//! base types. Free functions over `StandardTx<A>` (base cannot impl a
//! foreign trait on its own `StandardTx` from here, so the leaf wires
//! `TxExec` through these functions — spec §5.4 leaves the impl to the
//! leaf aliases).
//!
//! Step order is AUTHORITATIVE per spec §8.6 (quoted at each step). The
//! fast-sync rule of §8.6 tail + orchestrator contract: `ExecMode::Sync`
//! keeps the fee cap, type-3 signer cap and opt-in chain ID authorization in precheck
//! and skips prepare entirely. The separate fully trusted bootstrap entry
//! also omits this precheck for already authorized canonical bodies;
//! the three TEX checks re-run inside the action loop because execute runs
//! under fast sync too.
//!
//! Split of gas responsibilities (old exec/gas.rs, mirrored by base
//! `GasMeter`'s doc): the meter owns the counter state machine; THIS layer
//! owns the escrow — decode the budget, price the max burn from the tx fee
//! (`GasPrice`), debit it from the main account at type-3 init, and refund
//! `max_charge − used` at close, booking the used burn into the
//! `ast_vm_gas_burn_238` accumulator analogue.

use base::action::{ActionConf, ActionExec, RepeatShape};
use base::corestate::{
    hac_add, hac_sub, total_add_amount_238, total_add_u12, with_base_total, CoreState,
};
use base::exec_session::ExecSession;
use base::ledger::Ledger;
use base::tx_view::{Env, ExecMode};
use base::types::{SealedStandardTx, StandardTx, TxProtocol, TxSign, TX_TYPE_3};
use field::{Amount, Encode as _, Hash};
use sys::{Rerr, Ret};

use crate::facts;
use crate::level::{precheck_tx_actions, TEX_SEGMENT_KINDS};
use crate::params::{calc_burn_amount_238, ProtocolParams, FEE_PRICING_UNIT};

/// Read-only location of the transaction being prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRuleContext {
    pub chain_id: u32,
    pub block_hash: Hash,
    pub height: u64,
    /// Zero-based position, including the prelude. Absent outside block execution.
    pub tx_index: Option<usize>,
}

/// Chain rules consulted during full preparation of a standard transaction.
pub trait TxRules: Send + Sync {
    /// Decide if a transaction with an existing marker can execute again.
    /// `seen_height` is the height stored in that marker.
    fn allow_duplicate(&self, context: &TxRuleContext, hash: &Hash, seen_height: u64) -> bool;
}

/// Ordinary transaction uniqueness. Every existing marker blocks a replay.
pub struct RejectDuplicateTxs;

impl TxRules for RejectDuplicateTxs {
    fn allow_duplicate(&self, _: &TxRuleContext, _: &Hash, _: u64) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// Parameter read + the macro seam type
// ---------------------------------------------------------------------------

/// The per-execution parameter slice the macro-generated AST entries read
/// (`ExecParams { ast_snapshot_try_gas, tx_actions_max }` seam, see the
/// action-derive README). Read from the caller-passed table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecParams {
    /// Top-level action count cap.
    pub tx_actions_max: usize,
    /// Gas charged before every AST child run.
    pub ast_snapshot_try_gas: i64,
}

/// Read [`ExecParams`] off a ledger (the `exec_params:` seam path of
/// `baseline_types!`). A missing section is an error, never a default (D12).
pub fn exec_params(ledger: &dyn Ledger) -> Ret<ExecParams> {
    let params = ledger.params().get_shared::<ProtocolParams>()?;
    Ok(ExecParams {
        tx_actions_max: params.tx_actions_max as usize,
        ast_snapshot_try_gas: params.ast_snapshot_try_gas,
    })
}

/// Read the full protocol param section off a ledger.
pub fn protocol_params(ledger: &dyn Ledger) -> Ret<ProtocolParams> {
    ledger.params().get::<ProtocolParams>()
}

// ---------------------------------------------------------------------------
// Accounting (§8.6 step 3) — old mainnet state layout. The tx-exist mark
// lives at `[0x0a] ‖ hash` → BlockHeight and the u238 totals accumulate in
// the `BaseTotal` record at `[0x01]` (old `CoreState`, byte-exact keys and
// value encodings — the replay comparison depends on them).
// ---------------------------------------------------------------------------

/// Mark the transaction as existing at `height` (§8.6 step 3, old
/// `mark_tx_exist`).
fn mark_tx_exist(ledger: &mut dyn Ledger, hash: &Hash, height: u64) -> Ret<()> {
    let mut state = CoreState::wrap(ledger.layer());
    state.tx_exist_set(hash, &field::BlockHeight::from(height));
    Ok(())
}

/// Read the height a transaction was marked at, if any (old `tx_exist`).
fn tx_exist(ledger: &mut dyn Ledger, hash: &Hash) -> Ret<Option<u64>> {
    let state = CoreState::wrap(ledger.layer());
    Ok(state.tx_exist(hash)?.map(|h| h.uint()))
}

/// Record the fee pay/got totals (§8.6 step 3, old `record_tx_fee_totals`):
/// both sides convert to the u238 settlement unit and accumulate checked.
fn record_tx_fee_totals<T: base::types::TxProtocol>(ledger: &mut dyn Ledger, tx: &T) -> Ret<()> {
    let fee_pay = tx.fee_pay().to_238_u64()? as u128;
    let fee_got = tx.fee_got().to_238_u64()? as u128;
    let mut state = CoreState::wrap(ledger.layer());
    with_base_total(&mut state, |total| {
        total_add_u12(
            &mut total.tx_fee_pay_total_238,
            fee_pay,
            "tx_fee_pay_total_238",
        )?;
        total_add_u12(
            &mut total.tx_fee_got_total_238,
            fee_got,
            "tx_fee_got_total_238",
        )
    })
}

/// Legacy extra9 discount books as a burn total for non-type-3 (old
/// `record_legacy_extra9_burn`): burn = fee − fee_got.
fn record_legacy_extra9_burn(ledger: &mut dyn Ledger, fee: &Amount, fee_got: &Amount) -> Ret<()> {
    let burn = fee.sub_mode_u128(fee_got)?;
    if !burn.is_positive() {
        return Ok(());
    }
    let mut state = CoreState::wrap(ledger.layer());
    with_base_total(&mut state, |total| {
        total_add_amount_238(
            &mut total.tx_fee_burn90_238,
            &burn,
            "legacy_tx_extra9_burn_238",
        )
    })?;
    if ledger.receipt_features() & base::receipt::BURN != 0 {
        let owner = ledger.env().tx.main;
        ledger.record_event(base::receipt::EventData::Burn {
            owner, asset: base::TransferAsset::Hac(burn), kind: base::receipt::BURN_LEGACY_FEE_KIND,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Gas pricing (old exec/gas.rs GasPrice)
// ---------------------------------------------------------------------------

/// Gas unit price of one transaction: `purity_fee = max(raw_fee, floor ×
/// purity_size)`, all figures in the u232 pricing unit (old `GasPrice`).
#[derive(Clone, Copy)]
struct GasPrice {
    purity_fee: i128,
    purity_size: i128,
}

impl GasPrice {
    /// Pure core (old `GasPrice::from_parts`).
    fn from_parts(raw_fee: u128, purity_size: u128, floor: u128) -> Ret<Self> {
        let floor_fee = floor
            .checked_mul(purity_size)
            .ok_or_else(|| sys::Error::fault("tx gas price invalid"))?;
        let purity_fee = raw_fee.max(floor_fee);
        if purity_fee > i128::MAX as u128 || purity_size > i128::MAX as u128 {
            return Err(sys::errf!("tx gas price invalid"));
        }
        let purity_fee = purity_fee as i128;
        let purity_size = purity_size as i128;
        if purity_fee <= 0 || purity_size <= 0 {
            return Err(sys::errf!("tx gas price invalid"));
        }
        Ok(GasPrice {
            purity_fee,
            purity_size,
        })
    }

    /// Price from the ledger surface (old `GasPrice::from_context`): the
    /// declared fee reads directly in the pricing unit (a fee mantissa
    /// below 238 is preserved, not truncated), the size is the billing
    /// size, the floor comes from the caller-passed params at the env
    /// height.
    fn from_ledger<T: base::types::TxProtocol>(
        ledger: &dyn Ledger,
        params: &ProtocolParams,
        tx: &T,
    ) -> Ret<Self> {
        let raw_fee = tx
            .fee_got()
            .to_unit_u128(FEE_PRICING_UNIT)
            .map_err(|e| sys::Error::fault(format!("tx gas price invalid: {}", e)))?;
        let purity_size = tx.billing_size()? as u128;
        let floor = params.floor_fee_purity_at(ledger.env().height) as u128;
        Self::from_parts(raw_fee, purity_size, floor)
    }
}

/// Max burn of `budget` gas units under `price` (u238, ceiled).
fn burn_of(cost: i64, price: &GasPrice) -> Ret<Amount> {
    calc_burn_amount_238(cost, price.purity_fee, price.purity_size)
}

// ---------------------------------------------------------------------------
// TEX repeat precheck helpers (old exec/tx.rs:13-102)
// ---------------------------------------------------------------------------

/// The three TEX checks, re-run inside the action loop (fast sync runs
/// them THERE; precheck repeats them only as an early failure).
fn check_tex_repeat_window(
    env: &Env,
    params: &ProtocolParams,
    actions_repeat_present: bool,
) -> Rerr {
    if !actions_repeat_present {
        return Ok(());
    }
    let height = env.height;
    if params.tex_repeat_enabled_at(height) {
        return Ok(());
    }
    Err(sys::errf!(
        "TexCellRepeat not enabled at height {height} (refused on [{}, {}))",
        params.tex_repeat_disabled_from_height,
        params.tex_repeat_disabled_until_height
    ))
}

/// Per-action ceilings + tx-wide sums (old `check_tex_repeat_caps`): the
/// expanded-cell cap sums repeat actions only — kind-22 cells are not
/// counted, so historical transactions stay valid after activation.
fn check_tex_repeat_caps(params: &ProtocolParams, shapes: &[(bool, RepeatShape, bool)]) -> Rerr {
    let mut expanded_actions: usize = 0;
    let mut expanded_cells: usize = 0;
    for (is_repeat, shape, has_asset) in shapes {
        let _ = has_asset;
        if !*is_repeat {
            expanded_actions += 1;
            continue;
        }
        let times = shape.repeats as usize;
        if times > params.tex_repeat_times_max as usize {
            return Err(sys::errf!(
                "TexCellRepeat times {} exceeds max {}",
                times,
                params.tex_repeat_times_max
            ));
        }
        let expanded = times.saturating_mul(shape.cells as usize);
        if expanded > params.tex_repeat_cells_max as usize {
            return Err(sys::errf!(
                "TexCellRepeat expands to {} cell executions per action, exceeding max {}",
                expanded,
                params.tex_repeat_cells_max
            ));
        }
        expanded_actions += times;
        expanded_cells = expanded_cells.saturating_add(expanded);
    }
    if expanded_actions > params.tx_actions_max as usize {
        return Err(sys::errf!(
            "tx expanded actions exceed limit {} > {}",
            expanded_actions,
            params.tx_actions_max
        ));
    }
    if expanded_cells > params.tex_repeat_cells_max_per_tx as usize {
        return Err(sys::errf!(
            "tx repeat cells exceed limit {} > {}",
            expanded_cells,
            params.tex_repeat_cells_max_per_tx
        ));
    }
    Ok(())
}

/// A `TexCellRepeat` always charges gas (times ≥ 2 bills at least one extra
/// payload), so a type-3 envelope with `gas_max = 0` can never run one
/// (old `check_tex_repeat_gas`).
fn check_tex_repeat_gas(
    gas_max_byte: Option<u8>,
    params: &ProtocolParams,
    ty: u8,
    repeat_present: bool,
) -> Rerr {
    if !repeat_present {
        return Ok(());
    }
    let budget = match gas_max_byte {
        Some(byte) => params.effective_tx_gas_budget(byte),
        None => return Err(sys::errf!("tx type {} gas_max must exist", ty)),
    };
    if budget <= 0 {
        return Err(sys::errf!(
            "transaction carrying TexCellRepeat (kind {}) requires gas_max > 0",
            crate::tex::TexCellRepeat::KIND
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TEX settlement — ported to `tex::exec::do_settlement` (the typed escrow
// ledger + FIFO diamond delivery live with the cells). Top-only, once per
// transaction, contiguous-segment rule enforced by `execute_actions`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The flow
// ---------------------------------------------------------------------------

/// §8.6 step 1 — precheck (old `precheck_tx`). Fast sync keeps the type-3
/// signer cap, fee cap and opt-in chain ID authorization.
pub fn precheck_tx<A: ActionConf>(tx: &StandardTx<A>, params: &ProtocolParams, env: &Env) -> Rerr {
    check_fee_cap(params, tx.fee())?;
    if tx.ty() == TX_TYPE_3 {
        tx.validate_signer_limit(params.max_type3_signers as usize)?;
    }
    let actions = tx.actions();
    if env.protocol_rules.require_chain_id {
        // A nested guard is a branch condition. Only the immediate actions
        // authorize the whole transaction, and each must allow this chain.
        let mut has_chain_allow = false;
        for result in actions
            .iter()
            .filter_map(|action| action.chain_id_guard(env.chain_id))
        {
            result?;
            has_chain_allow = true;
        }
        if !has_chain_allow {
            return Err(sys::errc(
                sys::codes::INVALID_FORMAT,
                "transaction requires a top-level ChainAllow",
            ));
        }
    }
    if env.mode == ExecMode::Sync {
        return Ok(());
    }
    if actions.is_empty() {
        return Err(sys::errf!("transaction actions cannot be empty"));
    }
    if actions.len() > params.tx_actions_max as usize {
        return Err(sys::errf!(
            "tx actions exceed limit {} > {}",
            actions.len(),
            params.tx_actions_max
        ));
    }
    // TEX facts: the §8.8 reader gives the repeat shapes; extra9 rides the
    // repeat only for the gas-budget check (a repeat always charges).
    let mut shapes: Vec<(bool, RepeatShape, bool)> = Vec::with_capacity(actions.len());
    let mut repeat_present = false;
    for act in actions {
        match act.repeat_expand() {
            Some(shape) => {
                repeat_present = true;
                shapes.push((true, shape, act.extra9()));
            }
            None => shapes.push((
                false,
                RepeatShape {
                    repeats: 0,
                    cells: 0,
                },
                act.extra9(),
            )),
        }
    }
    check_tex_repeat_window(env, params, repeat_present)?;
    check_tex_repeat_caps(params, &shapes)?;
    check_tex_repeat_gas(tx.gas_max_byte(), params, tx.ty(), repeat_present)?;
    if let Some(note) = facts::activation_finding(tx.ty(), tx.required_flags(), env.flags.0) {
        return Err(sys::errf!("{}", note));
    }
    precheck_tx_actions(
        tx.ty(),
        actions,
        env.flags.0,
        params.ast_tree_depth_max as usize,
        params.tx_actions_max as usize,
    )
}

fn check_fee_cap(params: &ProtocolParams, fee: &Amount) -> Rerr {
    if let Some(note) = facts::fee_cap_finding(params, fee) {
        return Err(sys::errf!("{}", note));
    }
    Ok(())
}

/// §8.6 step 4 — type-3 gas init (old `tx_gas_initialize` +
/// `gas_initialize_on`). Returns `Ok(None)` when the budget is 0 (skip),
/// `Ok(Some(escrow))` with the debited max burn otherwise.
pub fn tx_gas_initialize<T: base::types::TxProtocol>(
    session: &mut ExecSession<'_, '_>,
    tx: &T,
    params: &ProtocolParams,
) -> Ret<Option<Amount>> {
    let txty = tx.ty();
    let Some(gas_max_byte) = tx.gas_max_byte() else {
        return Err(sys::errf!("tx type {} gas_max must exist", txty));
    };
    let budget = params.effective_tx_gas_budget(gas_max_byte);
    if budget <= 0 {
        return Ok(None);
    }
    let price = GasPrice::from_ledger(session.ledger(), params, tx)?;
    let max_burn_amt = burn_of(budget, &price)?;
    let main = session.ledger().env().tx.main;
    hac_sub(session.ledger_mut().layer(), &main, &max_burn_amt)?;
    session.ledger_mut().gas().initialize(budget)?;
    Ok(Some(max_burn_amt))
}

/// §8.6 step 6 refund half (old `gas_refund_on`): settle the meter, credit
/// the unused escrow back to main, book the used burn into the
/// `ast_vm_gas_burn_238` accumulator analogue. `escrow` is the amount the
/// init step debited.
fn gas_refund_on<T: base::types::TxProtocol>(
    session: &mut ExecSession<'_, '_>,
    params: &ProtocolParams,
    tx: &T,
    escrow: Amount,
) -> Ret<()> {
    let price = GasPrice::from_ledger(session.ledger(), params, tx)?;
    let used_net = session.ledger_mut().gas().settle()?;
    let used_charge = if used_net <= 0 {
        Amount::zero()
    } else {
        burn_of(used_net, &price)?
    };
    let refund = escrow.sub_mode_u128(&used_charge)?;
    if refund.is_positive() {
        let main = session.ledger().env().tx.main;
        hac_add(session.ledger_mut().layer(), &main, &refund)?;
    }
    if used_charge.is_positive() {
        let used_238 = used_charge.to_238_u64()? as u128;
        if used_238 != 0 {
            let mut state = CoreState::wrap(session.ledger_mut().layer());
            with_base_total(&mut state, |total| {
                total_add_u12(
                    &mut total.ast_vm_gas_burn_238,
                    used_238,
                    "ast_vm_gas_burn_238",
                )
            })?;
        }
    }
    let features = session.ledger().receipt_features();
    if features & base::receipt::BURN != 0 && used_charge.is_positive() {
        let owner = session.ledger().env().tx.main;
        session.ledger_mut().record_event(base::receipt::EventData::Burn {
            owner, asset: base::TransferAsset::Hac(used_charge.clone()), kind: base::receipt::BURN_GAS_FEE_KIND,
        });
    }
    if features & base::receipt::GAS_FEE != 0 {
        let payer = session.ledger().env().tx.main;
        session.ledger_mut().record_event(base::receipt::EventData::GasFee {
            payer, escrow, refund, burned: used_charge,
        });
    }
    Ok(())
}

/// Execute the top-level action list (§8.6 step 5, old `execute_actions`):
/// TEX actions (per-instance kinds 22/23) must form one contiguous
/// segment; the segment settles once on its end and once after the last
/// action (only once per transaction). Each action runs the five §8.2
/// admission checks — `Dispatcher::admit` runs 1-4, the inline
/// save/set/restore is check 5 (c4 resolution: session-based execute
/// replicates the old dispatcher's inline sequence) — then executes, fires
/// hooks (top path only; no Call here), and settles gas per §8.4
/// (extra9 × 9 to the meter, type 3 only).
fn execute_actions<A: ActionConf + ActionExec>(
    session: &mut ExecSession<'_, '_>,
    tx: &StandardTx<A>,
    params: &ProtocolParams,
    is_type3: bool,
) -> Rerr {
    let actions = tx.actions();
    let addrs = tx.addrs();
    // The three TEX checks re-run here (mandatory under fast sync).
    let mut shapes: Vec<(bool, RepeatShape, bool)> = Vec::with_capacity(actions.len());
    let mut repeat_present = false;
    for act in actions {
        match act.repeat_expand() {
            Some(shape) => {
                repeat_present = true;
                shapes.push((true, shape, act.extra9()));
            }
            None => shapes.push((
                false,
                RepeatShape {
                    repeats: 0,
                    cells: 0,
                },
                act.extra9(),
            )),
        }
    }
    let env: Env = session.ledger().env().clone();
    check_tex_repeat_window(&env, params, repeat_present)?;
    check_tex_repeat_caps(params, &shapes)?;
    check_tex_repeat_gas(tx.gas_max_byte(), params, tx.ty(), repeat_present)?;

    let mut in_tex = false;
    let mut settled = false;
    for (index, act) in actions.iter().enumerate() {
        let kind = act.kind();
        let is_tex = TEX_SEGMENT_KINDS.contains(&kind);
        if in_tex && !is_tex {
            crate::tex::exec::do_settlement(session)?;
            in_tex = false;
            settled = true;
        }
        if is_tex && settled {
            return Err(sys::errf!(
                "tex settlement can only run once per transaction"
            ));
        }
        if is_tex {
            in_tex = true;
        }
        let collect = session.ledger().receipt_features() != 0;
        if collect {
            session.ledger_mut().push_action_path(index as u32);
        }
        let result = base::action_runtime::top(session, act, &addrs);
        if collect {
            session.ledger_mut().pop_action_path();
        }
        let out = result?;
        // §8.4 settlement AFTER execute: ONLY an extra9-tier action charges
        // gas × 9 (saturating), and only in a type-3 transaction (old
        // `charge_top_extra9` behind the `charge_extra9` gate; plain actions
        // add no top-path gas charge — their cost is the fee discount). Type
        // 1/2 settle no gas (no budget — gas_max must be 0 for them).
        if is_type3 && act.extra9() {
            session.ledger_mut().gas().charge(i64::from(out.gas.saturating_mul(9)))?;
        }
    }
    // The segment runs through the last action, so the loop never saw a
    // non-TEX boundary. A segment already closed, or a transaction with no
    // TEX, does not settle here.
    if in_tex {
        crate::tex::exec::do_settlement(session)?;
    }
    Ok(())
}

/// The §8.6 flow over a standard transaction (old
/// `impl TransactionExecute for StdTransaction`). Step order per spec:
/// precheck → prepare → accounting → type-3 gas init → action loop →
/// type-3 close (deferred LIFO, then refund) → fee deduct (+ legacy
/// extra9 burn for non-type-3).
///
/// Uses ordinary transaction uniqueness. The configured engine calls
/// [`execute_sealed_standard_with_rules`] with its configured rules and block position.
///
pub fn execute_standard<A: ActionConf + ActionExec>(
    tx: &StandardTx<A>,
    session: &mut ExecSession<'_, '_>,
) -> Rerr {
    execute_standard_with_rules(tx, session, &RejectDuplicateTxs, None)
}

/// Execute a standard transaction using the chain's configured rules.
pub fn execute_standard_with_rules<A: ActionConf + ActionExec>(
    tx: &StandardTx<A>,
    session: &mut ExecSession<'_, '_>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
) -> Rerr {
    execute_standard_inner(
        StandardTxInput::Bare(tx),
        session,
        rules,
        tx_index,
        false,
    )
}

/// Execute a sealed standard transaction using the chain's rules and the package's digests.
pub fn execute_sealed_standard_with_rules<A: ActionConf + ActionExec>(
    tx: SealedStandardTx<'_, A>,
    session: &mut ExecSession<'_, '_>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
) -> Rerr {
    execute_standard_inner(
        StandardTxInput::Sealed(tx),
        session,
        rules,
        tx_index,
        false,
    )
}

/// Execute a pre-authorized canonical body. Only admission is bypassed:
/// action semantics (including contract-visible signature data), fees,
/// duplicate markers and accounting still execute.
pub fn execute_trusted_standard<A: ActionConf + ActionExec>(
    tx: SealedStandardTx<'_, A>,
    session: &mut ExecSession<'_, '_>,
) -> Rerr {
    execute_standard_inner(
        StandardTxInput::Sealed(tx), session, &RejectDuplicateTxs, None, true,
    )
}

enum StandardTxInput<'a, A> {
    Bare(&'a StandardTx<A>),
    Sealed(SealedStandardTx<'a, A>),
}

fn execute_standard_inner<A: ActionConf + ActionExec>(
    input: StandardTxInput<'_, A>,
    session: &mut ExecSession<'_, '_>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
    trusted_body: bool,
) -> Rerr {
    let tx = match &input {
        StandardTxInput::Bare(tx) => tx,
        StandardTxInput::Sealed(view) => view.tx(),
    };
    let params = session.ledger().params().get_shared::<ProtocolParams>()?;
    let env: Env = session.ledger().env().clone();
    let is_type3 = tx.ty() == TX_TYPE_3;
    let fast_sync = env.mode == ExecMode::Sync;

    // ---- §8.6 step 1: precheck.
    if !trusted_body || !fast_sync {
        precheck_tx(tx, &params, &env)?;
    } else {
        check_fee_cap(&params, tx.fee())?;
    }

    // ---- §8.6 step 2: prepare (skipped under fast sync).
    let tx_hash = match &input {
        StandardTxInput::Bare(_) => tx.hash(),
        StandardTxInput::Sealed(view) => view.hash(),
    };
    let main = tx.main();
    let fee = tx.fee().clone();

    if !fast_sync {
        if let Some(note) = facts::main_address_findings(main).into_iter().next() {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::addr_version_findings(&tx.addrs()).into_iter().next() {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::fee_size_finding(&params, fee.size(), env.height) {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::type1_deprecated_finding(&params, tx.ty(), env.height) {
            return Err(sys::errf!("{}", note));
        }
        match &input {
            StandardTxInput::Bare(_) => tx.verify_signature(),
            StandardTxInput::Sealed(view) => view.verify_signature(),
        }?;
        if let Some(seen_height) = tx_exist(session.ledger_mut(), &tx_hash)? {
            let context = TxRuleContext {
                chain_id: env.chain_id,
                block_hash: env.block_hash,
                height: env.height,
                tx_index,
            };
            if !rules.allow_duplicate(&context, &tx_hash, seen_height) {
                return Err(sys::errf!(
                    "tx {} already exists in height {}",
                    sys::ToHex::to_hex(tx_hash.as_ref()),
                    seen_height
                ));
            }
        }
    }

    // The non-type-3 AST rejection is a prepare-stage fact of the old flow
    // (exec/tx.rs:297-302); fast sync skips it with the rest of prepare.
    if !fast_sync && !is_type3 && tx.actions().iter().any(|a| a.nested().is_some()) {
        return Err(sys::errf!(
            "tx type {} cannot include AST control-flow actions; requires at least type 3",
            tx.ty()
        ));
    }
    if !fast_sync {
        if let Some(note) = facts::ano_mark_finding(tx.ty(), tx.ano_mark_byte().unwrap_or(0)) {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::gas_max_finding(&params, tx.ty(), tx.gas_max_byte().unwrap_or(0))
        {
            return Err(sys::errf!("{}", note));
        }
    }

    // ---- §8.6 step 3: accounting.
    mark_tx_exist(session.ledger_mut(), &tx_hash, env.height)?;
    record_tx_fee_totals(session.ledger_mut(), tx)?;

    // ---- §8.6 step 4: type-3 gas init (escrow the max burn).
    let mut escrow = Amount::zero();
    let mut gas_initialized = false;
    if is_type3 {
        if let Some(e) = tx_gas_initialize(session, tx, &params)? {
            escrow = e;
            gas_initialized = true;
        }
    }

    // ---- §8.6 step 5: the action loop (TEX segment settles once).
    execute_actions(session, tx, &params, is_type3)?;

    // ---- §8.6 step 6: type-3 close — deferred callbacks LIFO, then the
    // refund of the unused escrow (burn stays booked).
    if is_type3 {
        session.vm_drain_deferred()?;
        if gas_initialized {
            gas_refund_on(session, &params, tx, escrow)?;
        }
    }

    // ---- §8.6 step 7: fee deduct from main (+ the legacy extra9 burn
    // record for non-type-3: fee − fee_got as a burn total).
    hac_sub(session.ledger_mut().layer(), &main, &fee)?;
    if !is_type3 {
        record_legacy_extra9_burn(session.ledger_mut(), &fee, &tx.fee_got())?;
    }
    let features = session.ledger().receipt_features();
    if features & base::receipt::FEE != 0 {
        session.ledger_mut().record_event(base::receipt::EventData::Fee {
            payer: main, paid: fee, received: tx.fee_got(),
        });
    }
    Ok(())
}

/// Execute a type-0 prelude body (§8.7): credit the reward to the address
/// (old `impl TransactionExecute for DefaultPreludeTx` — the composite
/// `hac_add` leg, so a genesis author address that is the blackhole burns
/// instead of accumulating). Mint's CoinbaseTx wires its own shape.
pub fn execute_prelude_default(
    t0: &crate::prelude::DefaultPreludeTx,
    session: &mut ExecSession<'_, '_>,
) -> Rerr {
    hac_add(session.ledger_mut().layer(), &t0.address, &t0.reward)?;
    Ok(())
}

/// Bookkeeping read for tests/engines: the u238 totals of the old
/// `BaseTotal` record (pay, got, legacy extra9 burn, gas burn).
pub fn totals_of(ledger: &mut dyn Ledger) -> Ret<[u128; 4]> {
    let state = CoreState::wrap(ledger.layer());
    let total = state.get_base_total()?;
    Ok([
        total.tx_fee_pay_total_238.uint(),
        total.tx_fee_got_total_238.uint(),
        total.tx_fee_burn90_238.uint(),
        total.ast_vm_gas_burn_238.uint(),
    ])
}

/// Read the tx-existence record (used by engines and tests).
pub fn tx_height_of(ledger: &mut dyn Ledger, hash: &Hash) -> Ret<Option<u64>> {
    tx_exist(ledger, hash)
}

// ---------------------------------------------------------------------------
// Sibling adapter (contract 5): the exec flow attaches this before running
// the action list; envfunc actions read message/blob bytes through it.
// ---------------------------------------------------------------------------

/// [`SiblingActions`] over the typed action list (§8.8: message/blob reads
/// go through the trait methods, never downcasts).
pub struct TxSiblings<'a, A: ActionConf> {
    actions: &'a [A],
}

impl<'a, A: ActionConf> TxSiblings<'a, A> {
    /// Attach over the transaction's action list.
    pub fn new(actions: &'a [A]) -> Self {
        TxSiblings { actions }
    }
}

impl<'a, A: ActionConf> base::exec_session::SiblingActions for TxSiblings<'a, A> {
    fn messages(&self) -> Vec<&[u8]> {
        self.actions
            .iter()
            .filter_map(|a| a.message_bytes())
            .collect()
    }

    fn blobs(&self) -> Vec<&[u8]> {
        self.actions.iter().filter_map(|a| a.blob_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::{total_add_u12, with_base_total};
    use base::tx_view::GasMeter;
    use field::Address;

    fn privkey(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = n;
        Address::from(bytes)
    }

    fn params() -> ProtocolParams {
        ProtocolParams::default()
    }

    /// A context prepped with the param section, an unstarted meter and a
    /// funded main (the shape the flow tests drive). Funding rides the
    /// composite hac_add leg (old-layout balance record).
    fn prepared_ctx<'a>(fund: &[(&'a Address, u64)]) -> TestContext<'a> {
        let mut ctx = TestContext::new();
        let mut table = base::params::ParamTable::new();
        table.put(params()).unwrap();
        ctx.params = table;
        ctx.gas = GasMeter::unstarted();
        for (addr, zhu) in fund {
            hac_add(ctx.layer(), addr, &Amount::zhu(*zhu)).unwrap();
        }
        ctx
    }

    // The full-flow tests live in tests/exec_flow.rs (they need the macro
    // enum); this module pins the unit-level facts.

    /// GasPrice pricing rules (old exec/gas.rs tests): floor dominance and
    /// the fee-mantissa preservation.
    #[test]
    fn gas_price_floor_rules() {
        let price = GasPrice::from_parts(70_000, 3, 50_000_000_000).unwrap();
        assert_eq!(price.purity_fee, 150_000_000_000);
        assert_eq!(price.purity_size, 3);
        let price = GasPrice::from_parts(10 * 150_000_000_000, 3, 50_000_000_000).unwrap();
        assert_eq!(price.purity_fee, 1_500_000_000_000);
        assert!(GasPrice::from_parts(0, 3, 0).is_err());

        // sub-u238 fee ceils to exactly 1 u238 at settle.
        let fee = Amount::from("7:236").unwrap();
        let raw = fee.to_unit_u128(FEE_PRICING_UNIT).unwrap();
        assert_eq!(raw, 70_000);
        let out = burn_of(1, &GasPrice::from_parts(raw, 3, 0).unwrap()).unwrap();
        assert_eq!(out.to_unit_u128(field::UNIT_238).unwrap(), 1);
    }

    /// Accounting slots: checked adds, overflow faults, tx-exist marks —
    /// through the old BaseTotal record.
    #[test]
    fn totals_and_tx_exist() {
        let mut ctx = prepared_ctx(&[]);
        {
            let mut state = CoreState::wrap(ctx.layer());
            with_base_total(&mut state, |total| {
                total_add_u12(&mut total.tx_fee_pay_total_238, 5, "pay")?;
                total_add_u12(&mut total.tx_fee_pay_total_238, 7, "pay")
            })
            .unwrap();
            let r = with_base_total(&mut state, |total| {
                total_add_u12(&mut total.tx_fee_got_total_238, u128::MAX, "got")
            });
            assert!(r.is_err(), "Uint12 range guard");
        }
        let totals = totals_of(&mut ctx).unwrap();
        assert_eq!(totals[0], 12, "pay total accumulated");
        assert_eq!(totals[1], 0, "absent slot reads 0");

        let h = Hash::from(sys::calculate_hash(b"exec-tx"));
        assert_eq!(tx_exist(&mut ctx, &h).unwrap(), None);
        mark_tx_exist(&mut ctx, &h, 77_777).unwrap();
        assert_eq!(tx_exist(&mut ctx, &h).unwrap(), Some(77_777));

        // The tx-exist record sits at the OLD layout `[0x0a] ‖ hash`.
        let mut key = Vec::with_capacity(1 + Hash::SIZE);
        key.push(0x0a);
        key.extend_from_slice(h.as_array());
        let raw = ctx.layer().get(&key).unwrap().expect("record at 0x0a");
        let (height, used) = <field::BlockHeight as field::Decode>::decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(height.uint(), 77_777);
    }

    /// The repeat caps (tx-wide sums; per-action rules live in tex.rs).
    #[test]
    fn tex_repeat_tx_caps() {
        let p = params();
        let shape = |repeats: u32, cells: u32| (true, RepeatShape { repeats, cells }, false);
        let other = (
            false,
            RepeatShape {
                repeats: 0,
                cells: 0,
            },
            false,
        );

        check_tex_repeat_caps(&p, &[shape(100, 5), shape(100, 5)]).unwrap();
        assert!(check_tex_repeat_caps(&p, &[shape(101, 5), shape(101, 5)]).is_err());
        assert!(check_tex_repeat_caps(&p, &[shape(100, 6), shape(100, 6)]).is_err());
        // Kind-22 actions count 1 each and their cells never count.
        let kind22: Vec<_> = (0..200).map(|_| other).collect();
        check_tex_repeat_caps(&p, &kind22).unwrap();
        // Mixed counting: others count 1, the repeat counts its times.
        let mut mixed: Vec<_> = (0..150).map(|_| other).collect();
        mixed.push(shape(60, 1));
        assert!(check_tex_repeat_caps(&p, &mixed).is_err());
        mixed.pop();
        mixed.push(shape(50, 1));
        check_tex_repeat_caps(&p, &mixed).unwrap();
    }

    /// The TEX repeat window and gas rules (window [800000, 802500)).
    #[test]
    fn tex_repeat_window_and_gas() {
        let p = params();
        let mut env = Env::default();
        env.height = 800_500;
        let e = check_tex_repeat_window(&env, &p, true).unwrap_err();
        assert!(e.msg.contains("refused on [800000, 802500)"), "{}", e.msg);
        env.height = 799_999;
        check_tex_repeat_window(&env, &p, true).unwrap();
        env.height = 802_500;
        check_tex_repeat_window(&env, &p, true).unwrap();
        env.height = 802_499;
        assert!(check_tex_repeat_window(&env, &p, true).is_err());
        // No repeats: window never checked.
        env.height = 800_500;
        check_tex_repeat_window(&env, &p, false).unwrap();

        // Repeat requires gas_max > 0.
        let e = check_tex_repeat_gas(Some(0), &p, TX_TYPE_3, true).unwrap_err();
        assert!(e.msg.contains("requires gas_max > 0"), "{}", e.msg);
        let budget = p.decode_gas_budget(99);
        check_tex_repeat_gas(Some(99), &p, TX_TYPE_3, true).unwrap();
        assert!(budget > 0);
        // No repeats: skipped even with gas_max 0.
        check_tex_repeat_gas(Some(0), &p, TX_TYPE_3, false).unwrap();
    }

    /// Privkey helper sanity for the flow tests.
    #[test]
    fn privkey_shape() {
        assert!(privkey(9).is_privkey());
        let ctx = prepared_ctx(&[]);
        let _ = &ctx;
    }
}
