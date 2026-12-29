//! Stateless transaction checks. TEX window, capacity and gas checks also
//! run immediately before action dispatch, including during sync.

use base::action::{ActionConf, RepeatShape};
use base::tx_view::{Env, ExecMode};
use base::types::{StandardTx, TxProtocol, TX_TYPE_3};
use field::Amount;
use sys::Rerr;

use crate::facts;
use crate::level::precheck_tx_actions;
use crate::params::ProtocolParams;

pub(super) use crate::facts::{check_tex_repeat_caps, check_tex_repeat_gas};

pub(super) fn check_tex_repeat_window(
    env: &Env,
    params: &ProtocolParams,
    actions_repeat_present: bool,
) -> Rerr {
    facts::check_tex_repeat_window(env.height, params, actions_repeat_present)
}

/// §8.6 step 1 — precheck (old `precheck_tx`). Fast sync keeps the type-3
/// signer cap, fee cap and opt-in chain ID authorization.
pub fn precheck_tx<A: ActionConf>(tx: &StandardTx<A>, params: &ProtocolParams, env: &Env) -> Rerr {
    check_execution_caps(tx, params, env)?;
    let actions = tx.actions();
    if env.protocol_rules.require_chain_id {
        facts::check_chain_authorization(actions, env.chain_id)?;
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
    TexRepeats::collect(actions).check(tx, params, env)?;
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

/// Execution limits retained even for pre-authorized canonical bodies.
pub(super) fn check_execution_caps<A: ActionConf>(
    tx: &StandardTx<A>,
    params: &ProtocolParams,
    env: &Env,
) -> Rerr {
    check_fee_cap(params, tx.fee())?;
    if tx.ty() == TX_TYPE_3 {
        tx.validate_signer_limit(params.max_type3_signers as usize, &env.address_policy)?;
    }
    Ok(())
}

pub(super) fn check_fee_cap(params: &ProtocolParams, fee: &Amount) -> Rerr {
    if let Some(note) = facts::fee_cap_finding(params, fee) {
        return Err(sys::errf!("{}", note));
    }
    Ok(())
}

/// Keep the single-action case on the stack. Neither stage skips the
/// callbacks, even for a non-TEX action.
pub(super) enum TexRepeats {
    One(Option<RepeatShape>),
    NoRepeats(usize),
    Many(Vec<Option<RepeatShape>>),
}

impl TexRepeats {
    pub(super) fn collect<A: ActionConf>(actions: &[A]) -> Self {
        fn observe<A: ActionConf>(action: &A) -> Option<RepeatShape> {
            let shape = action.repeat_expand();
            let _ = action.extra9();
            shape
        }
        if let [one] = actions {
            return Self::One(observe(one));
        }
        for (index, action) in actions.iter().enumerate() {
            if let Some(first) = observe(action) {
                // Restore the plain prefix without calling its callbacks again.
                let mut shapes = Vec::with_capacity(actions.len());
                shapes.resize(index, None);
                shapes.push(Some(first));
                shapes.extend(actions[index + 1..].iter().map(observe));
                return Self::Many(shapes);
            }
        }
        Self::NoRepeats(actions.len())
    }

    /// Admission and dispatch must report failures in the same order.
    pub(super) fn check<A: ActionConf>(
        &self,
        tx: &StandardTx<A>,
        params: &ProtocolParams,
        env: &Env,
    ) -> Rerr {
        let (shapes, present) = match self {
            Self::One(shape) => (std::slice::from_ref(shape), shape.is_some()),
            // No repeat window, repeat cells or gas requirement applies.
            // Ordinary actions still count toward the expanded limit in Sync.
            Self::NoRepeats(len) => return facts::check_expanded_action_count(params, *len),
            Self::Many(shapes) => (shapes.as_slice(), true),
        };
        check_tex_repeat_window(env, params, present)?;
        check_tex_repeat_caps(params, shapes)?;
        check_tex_repeat_gas(tx.gas_max_byte(), params, tx.ty(), present)
    }
}
