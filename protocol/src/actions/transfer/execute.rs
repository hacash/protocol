//! Resolve transfer endpoints once for all transfer variants.

use super::{
    TransferAssetFrom, TransferAssetFromTo, TransferAssetTo, TransferHacFrom, TransferHacFromTo,
    TransferHacTo, TransferHacdFrom, TransferHacdFromTo, TransferHacdSingleTo, TransferHacdTo,
    TransferSatFrom, TransferSatFromTo, TransferSatTo,
};
use field::DiamondNameListMax200;
use sys::Ret;

use crate::params::ProtocolParams;
use base::action::{
    AccountOperation, ActOut, ActionConf, ActionExec, ResolvedTransfer, TransferAsset,
    TransferIntent,
};
use base::corestate::{asset_transfer, hac_transfer, hacd_transfer, sat_transfer};
use base::ledger::Ledger;

/// Named diamond moves are user-to-user: every `privkey_unknown` recipient,
/// including the blackhole and the TEX settlement address, is rejected
/// (old `exec/apply.rs::check_diamond_recipient`).
pub(crate) fn check_diamond_recipient(
    to: &field::Address,
    policy: &chain_policy::ChainPolicy,
) -> sys::Rerr {
    if policy.is_unknown(&to) {
        return Err(sys::errf!(
            "cannot transfer diamond to system address {}",
            to.to_readable()
        ));
    }
    Ok(())
}

/// Whether the named-diamond owned-list maintenance is active: the
/// consensus-flag mask comes from the caller-passed params, the flag set
/// from the injected env (old `exec/apply.rs::diamond_form`).
pub(crate) fn diamond_form(ctx: &dyn Ledger) -> Ret<bool> {
    let params = ctx.params().get_shared::<ProtocolParams>()?;
    Ok(ctx.env().flags.0 & params.diamond_form_flag != 0)
}

/// Named diamonds transfer with the recipient guard + form flag resolved
/// (old `exec/apply.rs::diamonds_transfer`). Shared with the TEX directed
/// cells and the settlement delivery.
pub(crate) fn diamonds_transfer(
    ctx: &mut dyn Ledger,
    from: &field::Address,
    to: &field::Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<Vec<u8>> {
    check_diamond_recipient(to, &ctx.env().address_policy)?;
    let form = diamond_form(ctx)?;
    hacd_transfer(ctx.layer(), from, to, diamonds, form)
}

/// Shared execute body (old `impl_transfer_execute!` +
/// `apply_transfer_intent`). The endpoints resolve against the tx main and
/// the tx address table.
fn exec_transfer<T: ActionConf>(
    action: &T,
    intent: TransferIntent,
    ctx: &mut dyn Ledger,
) -> Ret<ActOut> {
    let (from, to) = intent.resolve_endpoints(ctx)?;
    match &intent.asset {
        TransferAsset::Hac(amount) => {
            let skip_balance_check = ctx
                .env()
                .protocol_rules
                .skip_hac_self_transfer_balance_check;
            hac_transfer(ctx.layer(), &from, &to, amount, skip_balance_check)?;
        }
        TransferAsset::Sat(satoshi) => {
            sat_transfer(ctx.layer(), &from, &to, satoshi)?;
        }
        TransferAsset::Asset(asset) => {
            asset_transfer(ctx.layer(), &from, &to, asset)?;
        }
        TransferAsset::Diamond(list) => {
            diamonds_transfer(ctx, &from, &to, list)?;
        }
    }
    let transfer = ResolvedTransfer {
        from,
        to,
        asset: intent.asset,
        action_kind: T::KIND,
    };
    let features = ctx.receipt_features();
    if from != to {
        if features.any(crate::receipt::TRANSFER) {
            ctx.record_event(
                crate::receipt::EventData::Transfer {
                    transfer: transfer.clone(),
                }
                .into(),
            );
        }
        if features.any(crate::receipt::BURN) && to == base::BLACKHOLE_ADDR {
            ctx.record_event(
                crate::receipt::EventData::Burn {
                    owner: from,
                    asset: transfer.asset.clone(),
                    kind: T::KIND,
                }
                .into(),
            );
        }
    }
    Ok(ActOut {
        gas: field::Encode::size(action) as u32,
        ret: Vec::new(),
        op: Some(AccountOperation::Transfer(transfer)),
    })
}

/// Generate the `ActionExec` impl for a transfer type with its intent fields.
macro_rules! transfer_exec {
    ($ty:ty) => {
        impl ActionExec for $ty {
            fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                let Some(intent) = ActionConf::declared_intent(self) else {
                    return Err(sys::errf!(
                        "action kind {} missing transfer intent",
                        <$ty as ActionConf>::KIND
                    ));
                };
                exec_transfer(self, intent, ctx)
            }
        }
    };
}

transfer_exec!(TransferHacTo);
transfer_exec!(TransferHacFrom);
transfer_exec!(TransferHacFromTo);
transfer_exec!(TransferSatTo);
transfer_exec!(TransferSatFrom);
transfer_exec!(TransferSatFromTo);
transfer_exec!(TransferAssetTo);
transfer_exec!(TransferAssetFrom);
transfer_exec!(TransferAssetFromTo);
transfer_exec!(TransferHacdSingleTo);
transfer_exec!(TransferHacdFromTo);
transfer_exec!(TransferHacdTo);
transfer_exec!(TransferHacdFrom);
