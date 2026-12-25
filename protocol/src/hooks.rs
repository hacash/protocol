//! The hook-list helper shared by the pay-shaped transfers (D17/D18):
//! builds the declared transfer intent and runs THE single judgment copy.
//! Requires the `execute` feature (the judgment lives behind it in base).

#[cfg(feature = "execute")]
use base::action::{judge_hooks, AddrOrPtr, HookList, TransferAsset, TransferIntent};
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use field::Amount;

/// Build the hook list for a pay-shaped HAC transfer: `from`/`to` endpoints
/// are resolved by the judgment (`None` = tx main); address versions decide
/// authorize/receive items — never action-written state (D17/D18).
#[cfg(feature = "execute")]
pub fn pay_hooks(
    from: Option<AddrOrPtr>,
    to: AddrOrPtr,
    amount: Amount,
    ctx: &dyn Ledger,
) -> sys::Ret<HookList> {
    let intent = TransferIntent {
        from,
        to: Some(to),
        asset: TransferAsset::Hac(amount),
    };
    judge_hooks(Some(&intent), ctx)
}

#[cfg(all(test, feature = "execute"))]
mod tests {
    use super::*;
    use base::context::TestContext;

    // Local address builders (base::testutil is cfg(test) of base itself).
    fn build(version: u8, fill: &[u8; 19]) -> field::Address {
        let mut bytes = [0u8; 21];
        bytes[0] = version;
        bytes[1..20].copy_from_slice(fill);
        field::Address::from(bytes)
    }
    fn privkey(n: u8) -> field::Address {
        build(field::Address::VERSION_PRIVAKEY, &[n; 19])
    }
    fn contract(n: u8) -> field::Address {
        build(field::Address::VERSION_CONTRACT, &[n; 19])
    }

    #[test]
    fn pay_hooks_routes_by_address_versions() {
        let ctx = TestContext::new();
        // privkey -> privkey: no items.
        let hooks = pay_hooks(
            Some(AddrOrPtr::Addr(privkey(1))),
            AddrOrPtr::Addr(privkey(2)),
            Amount::zhu(5),
            &ctx,
        )
        .unwrap();
        assert!(hooks.is_empty());

        // privkey -> contract: receive only.
        let hooks = pay_hooks(None, AddrOrPtr::Addr(contract(3)), Amount::zhu(6), &ctx).unwrap();
        assert!(hooks.authorize.is_empty());
        assert_eq!(hooks.receive.len(), 1);
        assert_eq!(hooks.receive[0].to, contract(3));
        assert_eq!(hooks.receive[0].asset, TransferAsset::Hac(Amount::zhu(6)));

        // contract -> privkey: authorize only.
        let hooks = pay_hooks(
            Some(AddrOrPtr::Addr(contract(3))),
            AddrOrPtr::Addr(privkey(4)),
            Amount::zhu(7),
            &ctx,
        )
        .unwrap();
        assert_eq!(hooks.authorize.len(), 1);
        assert!(hooks.receive.is_empty());
    }
}
