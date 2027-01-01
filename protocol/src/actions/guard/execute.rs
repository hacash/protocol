//! Enforce the guard conditions in the current transaction context.

use super::{
    validate_balance_floor_struct, BalanceFloor, Blob, ChainAllow, HeightScope, Message,
    RequiredSigners,
};
use field::AssetAmt;
use sys::Ret;

use base::action::{ActOut, ActionExec};
use base::corestate::CoreState;
use base::ledger::Ledger;

/// Common execute shape: zero ret, gas = encoded size (spec §4.1 default),
/// no declared intent (guards move nothing).
fn guard_out<T: base::ActionWire>(action: &T) -> ActOut {
    ActOut {
        gas: field::Encode::size(action) as u32,
        ret: Vec::new(),
        op: None,
    }
}

impl ActionExec for Message {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Ok(guard_out(self))
    }
}

impl ActionExec for Blob {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Ok(guard_out(self))
    }
}

impl ActionExec for ChainAllow {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        self.check_chain_id_revertible(ctx.env().chain_id)?;
        Ok(guard_out(self))
    }
}

impl ActionExec for HeightScope {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let left = self.start.uint();
        let right = match self.end.uint() {
            0 => u64::MAX,
            h => h,
        };
        if left > right {
            return Err(sys::errf!(
                "left height {} cannot exceed right height {}",
                left,
                right
            ));
        }
        let height = ctx.env().height;
        if height < left || height > right {
            return Err(sys::revertf!(
                "transaction must be submitted in height between {} and {}",
                left,
                right
            ));
        }
        Ok(guard_out(self))
    }
}

impl ActionExec for BalanceFloor {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let (check_hac, check_sat, check_dia, _check_assets) = validate_balance_floor_struct(self)?;
        let addr = ctx.resolve(&self.addr)?;
        // The composite balance record of the OLD mainnet layout (old
        // `CoreState::wrap(ctx.layer()).balance(&addr)`).
        let balance = {
            let state = CoreState::wrap(ctx.layer());
            state.balance(&addr)?.unwrap_or_default()
        };
        if check_hac && balance.hacash < self.hacash {
            return Err(sys::revertf!(
                "address {} hacash {} is lower than floor {}",
                addr.to_readable(),
                balance.hacash.to_fin_string(),
                self.hacash.to_fin_string()
            ));
        }
        if check_sat {
            let sat = balance.satoshi.to_satoshi();
            if sat < self.satoshi {
                return Err(sys::revertf!(
                    "address {} satoshi {} is lower than floor {}",
                    addr.to_readable(),
                    sat.uint(),
                    self.satoshi.uint()
                ));
            }
        }
        if check_dia {
            let dia = balance.diamond.to_diamond()?;
            if dia < self.diamond {
                return Err(sys::revertf!(
                    "address {} diamond {} is lower than floor {}",
                    addr.to_readable(),
                    dia.uint(),
                    self.diamond.uint()
                ));
            }
        }
        for floor in self.assets.as_list() {
            let cur = balance
                .asset(floor.serial)
                .unwrap_or(AssetAmt::from_serial(floor.serial)?);
            if cur.amount < floor.amount {
                return Err(sys::revertf!(
                    "address {} asset {}:{} is lower than floor {}:{}",
                    addr.to_readable(),
                    cur.serial.uint(),
                    cur.amount.uint(),
                    floor.serial.uint(),
                    floor.amount.uint()
                ));
            }
        }
        Ok(guard_out(self))
    }
}

impl ActionExec for RequiredSigners {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        // Old body: re-validate E against the tx address table.
        self.validate_against(&ctx.env().tx.addrs, &ctx.env().address_policy)?;
        Ok(guard_out(self))
    }
}
