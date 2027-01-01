use super::AssetCreate;
use field::{Amount, AssetSmelt};

use base::action::{ActOut, ActionExec};
use base::ledger::Ledger;
use base::tx_view::ExecMode;
use field::Encode;
use sys::Ret;

use crate::mainnet::params::AssetRules;
use crate::mainnet::state::{with_mint_total, MintState};
use crate::params::RewardTable;
use base::corestate::{total_add_amount_238, total_add_u8};

/// The block-reward window pair of the ACTIVE chain comes from the
/// caller-passed sections (old `check_alive_blk_hei` selected the mainnet
/// or non-mainnet pair from the chain id; the composing chain makes that
/// choice when building its parameter table).
fn execute_asset_create(
    ctx: &mut dyn Ledger,
    metadata: &AssetSmelt,
    protocol_cost: &Amount,
) -> sys::Rerr {
    let rules = ctx.params().get_shared::<AssetRules>()?;
    let reward_table = ctx.params().get_shared::<RewardTable>()?;
    let fast_sync = ctx.env().mode == ExecMode::Sync;
    let serial = metadata.serial.uint();
    let chei = ctx.env().height;
    let issuer = &metadata.issuer;
    if !fast_sync {
        let alive_hei = rules.alive_height;
        let minsri = rules.min_serial;
        if alive_hei > chei {
            return Err(sys::errf!("The asset issuance has not yet begun"));
        }
        if serial < minsri {
            return Err(sys::errf!("serial cannot be less than {}", minsri));
        }
        if serial > minsri + (chei - alive_hei) {
            return Err(sys::errf!("asset serial overflow"));
        }
        if !issuer.is_supported_by(ctx.env().address_policy.admission()) {
            return Err(sys::errf!(
                "issuer address version {} is not supported",
                issuer.version()
            ));
        }
        if ctx.env().address_policy.is_unknown(&issuer) {
            return Err(sys::errf!(
                "issuer cannot be system address {} (privakey unknown)",
                issuer.to_readable()
            ));
        }
        let tl = metadata.ticket.length();
        let nl = metadata.name.length();
        if !(1..=10).contains(&tl) {
            return Err(sys::errf!("ticket length must be 1 ~ 10"));
        }
        if !(1..=32).contains(&nl) {
            return Err(sys::errf!("name length must be 1 ~ 32"));
        }
        if !sys::check_readable_string(metadata.ticket.as_ref()) {
            return Err(sys::errf!("ticket must be ascii2 readable string"));
        }
        if !sys::check_readable_string(metadata.name.as_ref()) {
            return Err(sys::errf!("name must be ascii2 readable string"));
        }
        if metadata.decimal.uint() > 16 {
            return Err(sys::errf!("decimal cannot exceed 16"));
        }
        if metadata.supply.is_zero() {
            return Err(sys::errf!("supply must be greater than zero"));
        }
        let reward_mei = reward_table.reward_at(chei)?;
        let reward_number = u8::try_from(reward_mei)
            .map_err(|_| sys::Error::fault("block reward number overflow u8"))?;
        let required_fee = Amount::small(reward_number, field::UNIT_MEI);
        if protocol_cost != &required_fee {
            return Err(sys::errf!(
                "Protocol fee must be {} but got {}",
                required_fee.to_fin_string(),
                protocol_cost.to_fin_string()
            ));
        }
    }

    let main_addr = ctx.env().tx.main;
    base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, protocol_cost)?;

    let mut state = MintState::wrap(ctx.layer());
    if !fast_sync && state.read().asset(&metadata.serial)?.is_some() {
        return Err(sys::errf!("Asset serial {} already exists", serial));
    }
    state.asset_set(&metadata.serial, metadata);
    with_mint_total(&mut state, |ttcount| {
        total_add_u8(&mut ttcount.created_asset, 1, "created_asset")?;
        total_add_amount_238(
            &mut ttcount.asset_issue_burn_238,
            protocol_cost,
            "asset_issue_burn_238",
        )?;
        Ok(())
    })?;

    // Old body tail: credit the ISSUER's composite balance record with
    // `AssetAmt { serial, supply }` (old code wrote the record directly —
    // `asset_set` on the issuer's composite balance — with no blackhole
    // engulf on this leg).
    let asset_obj = field::AssetAmt {
        serial: metadata.serial,
        amount: metadata.supply,
    }
    .checked()?;
    let mut balance = state.read().balance(issuer)?.unwrap_or_default();
    balance.asset_set(asset_obj)?;
    state.balance_set(issuer, &balance)?;
    Ok(())
}

impl ActionExec for AssetCreate {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        execute_asset_create(ctx, &self.metadata, &self.protocol_cost)?;
        let payer = ctx.env().tx.main;
        let features = ctx.receipt_features();
        if features.any(crate::mainnet::receipt::ASSET_CREATE) {
            ctx.record_event(crate::mainnet::receipt::MainnetEvent::AssetCreated.into_event());
        }
        if features.any(crate::receipt::BURN) {
            ctx.record_event(
                crate::receipt::EventData::Burn {
                    owner: payer,
                    asset: base::TransferAsset::Hac(self.protocol_cost.clone()),
                    kind: 16,
                }
                .into(),
            );
        }
        Ok(ActOut {
            gas: Encode::size(self) as u32,
            ret: Vec::new(),
            op: None,
        })
    }
}
