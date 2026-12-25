//! Hac / Sat / Asset / Diamond transfer actions (13 kinds), ported from old
//! protocol/src/codec/action/transfer.rs onto `#[action]` types with the
//! kind-prefixed wire. Fields, scopes, min tx types, `req_sign` and the
//! declared transfer intents match the old codec line for line; the asset
//! transfers are `extra9` (spec §8.4 surcharge tier).
//!
//! Execute bodies (feature `execute`) apply the declared intent through the
//! OLD-mainnet core state legs (`base::corestate`: hac / sat / asset
//! transfer over the composite balance record, hacd transfer over the
//! diamond store), with the old recipient guards and the diamond-form flag
//! rule (old `protocol::exec::apply.rs`).

use base::action::AddrOrPtr;
#[cfg(test)]
use base::ActScope;
use field::{Amount, AssetAmt, DiamondName, DiamondNameListMax200, Satoshi};
use sys::Ret;

#[cfg(feature = "execute")]
use crate::params::ProtocolParams;
#[cfg(feature = "execute")]
use base::action::{judge_hooks, ActOut, ActionConf, ActionExec, TransferAsset, TransferIntent};
#[cfg(feature = "execute")]
use base::corestate::{asset_transfer, hac_transfer, hacd_transfer, sat_transfer};
#[cfg(feature = "execute")]
use base::ledger::Ledger;

// Wire note: `#[action]` derives Encode/Decode writing the u16 BE kind
// prefix first, then each field in declaration order — byte-identical to
// the old codec (whose leading `kind: Uint2` field carried the same bytes).

/// Readable rendering of a wire destination / source (address or pointer).
pub fn addr_or_ptr_readable(ptr: &AddrOrPtr) -> String {
    match ptr {
        AddrOrPtr::Addr(a) => a.to_readable(),
        AddrOrPtr::Ptr(i) => format!("<address pointer {i}>"),
    }
}

/// Named diamond moves are user-to-user: every `privkey_unknown` recipient,
/// including the blackhole and the TEX settlement address, is rejected
/// (old `exec/apply.rs::check_diamond_recipient`).
#[cfg(feature = "execute")]
pub(crate) fn check_diamond_recipient(to: &field::Address) -> sys::Rerr {
    if to.is_privkey_unknown() {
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
#[cfg(feature = "execute")]
pub(crate) fn diamond_form(ctx: &dyn Ledger) -> Ret<bool> {
    let params = ctx.params().get_shared::<ProtocolParams>()?;
    Ok(ctx.env().flags.0 & params.diamond_form_flag != 0)
}

/// Named diamonds transfer with the recipient guard + form flag resolved
/// (old `exec/apply.rs::diamonds_transfer`). Shared with the TEX directed
/// cells and the settlement delivery.
#[cfg(feature = "execute")]
pub(crate) fn diamonds_transfer(
    ctx: &mut dyn Ledger,
    from: &field::Address,
    to: &field::Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<Vec<u8>> {
    check_diamond_recipient(to)?;
    let form = diamond_form(ctx)?;
    hacd_transfer(ctx.layer(), from, to, diamonds, form)
}

/// Shared execute body (old `impl_transfer_execute!` +
/// `apply_transfer_intent`). The endpoints resolve against the tx main and
/// the tx address table; hooks are judged by THE single judgment copy.
#[cfg(feature = "execute")]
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
    let features = ctx.receipt_features();
    if from != to {
        if features & base::receipt::TRANSFER != 0 {
            ctx.record_event(base::receipt::EventData::Transfer {
                transfer: base::action::ResolvedTransfer {
                    from, to, asset: intent.asset.clone(), action_kind: T::KIND,
                },
            });
        }
        if features & base::receipt::BURN != 0 && to == base::BLACKHOLE_ADDR {
            ctx.record_event(base::receipt::EventData::Burn {
                owner: from, asset: intent.asset.clone(), kind: T::KIND,
            });
        }
    }
    let mut hooks = judge_hooks(Some(&intent), ctx)?;
    hooks.set_action_kind(<T as ActionConf>::KIND);
    Ok(ActOut {
        gas: field::Encode::size(action) as u32,
        ret: Vec::new(),
        hooks,
    })
}

/// Generate the `ActionExec` impl for a transfer type with its intent fields.
#[cfg(feature = "execute")]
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

// --- HAC (tx_min 1) ---------------------------------------------------------

/// Main address pays HAC to `to` (kind 1).
#[action_derive::action(
    kind = 1,
    tx_min = 1,
    scope = CALL,
    transfer(to = to, payload = Hac(hacash)),
    name = "TransferHacTo",
)]
pub struct TransferHacTo {
    /// Destination (inline address or address-table pointer).
    pub to: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}

/// `from` pays HAC to the transaction main address (kind 13).
#[action_derive::action(
    kind = 13,
    tx_min = 1,
    scope = CALL,
    transfer(from = from, payload = Hac(hacash)),
    req_sign = from,
    name = "TransferHacFrom",
)]
pub struct TransferHacFrom {
    /// Source (must be a tx signer through `req_sign`).
    pub from: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}

/// `from` pays HAC to `to` (kind 14).
#[action_derive::action(
    kind = 14,
    tx_min = 1,
    scope = CALL,
    transfer(to = to, from = from, payload = Hac(hacash)),
    req_sign = from,
    name = "TransferHacFromTo",
)]
pub struct TransferHacFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}

// --- Satoshi (tx_min 2) ------------------------------------------------------

/// Main address pays SAT to `to` (kind 10).
#[action_derive::action(
    kind = 10,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, payload = Sat(satoshi)),
    name = "TransferSatTo",
)]
pub struct TransferSatTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}

/// `from` pays SAT to the transaction main address (kind 11).
#[action_derive::action(
    kind = 11,
    tx_min = 2,
    scope = CALL,
    transfer(from = from, payload = Sat(satoshi)),
    req_sign = from,
    name = "TransferSatFrom",
)]
pub struct TransferSatFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}

/// `from` pays SAT to `to` (kind 12).
#[action_derive::action(
    kind = 12,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, from = from, payload = Sat(satoshi)),
    req_sign = from,
    name = "TransferSatFromTo",
)]
pub struct TransferSatFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}

// --- Asset (tx_min 2, extra9) ------------------------------------------------

/// Main address pays asset atoms to `to` (kind 17, extra9).
#[action_derive::action(
    kind = 17,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(to = to, payload = Asset(asset)),
    name = "TransferAssetTo",
)]
pub struct TransferAssetTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}

/// `from` pays asset atoms to the transaction main address (kind 18, extra9).
#[action_derive::action(
    kind = 18,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(from = from, payload = Asset(asset)),
    req_sign = from,
    name = "TransferAssetFrom",
)]
pub struct TransferAssetFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}

/// `from` pays asset atoms to `to` (kind 19, extra9).
#[action_derive::action(
    kind = 19,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(to = to, from = from, payload = Asset(asset)),
    req_sign = from,
    name = "TransferAssetFromTo",
)]
pub struct TransferAssetFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}

// --- Diamond (tx_min 2) ------------------------------------------------------

/// Main address pays one diamond to `to` (kind 5).
#[action_derive::action(
    kind = 5,
    tx_min = 2,
    scope = CALL,
    validate = self::validate_diamond_single,
    transfer(to = to, payload = Hacd(1, diamond)),
    name = "TransferHacdSingleTo",
)]
pub struct TransferHacdSingleTo {
    /// The single diamond name.
    pub diamond: DiamondName,
    /// Destination.
    pub to: AddrOrPtr,
}

/// `from` pays diamonds to `to` (kind 6).
#[action_derive::action(
    kind = 6,
    tx_min = 2,
    scope = CALL,
    validate = self::validate_diamond_list_ft,
    transfer(to = to, from = from, payload = Hacd(1, diamonds)),
    req_sign = from,
    name = "TransferHacdFromTo",
)]
pub struct TransferHacdFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Main address pays diamonds to `to` (kind 7).
#[action_derive::action(
    kind = 7,
    tx_min = 2,
    scope = CALL,
    validate = self::validate_diamond_list_to,
    transfer(to = to, payload = Hacd(1, diamonds)),
    name = "TransferHacdTo",
)]
pub struct TransferHacdTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// `from` pays diamonds to the transaction main address (kind 8).
#[action_derive::action(
    kind = 8,
    tx_min = 2,
    scope = CALL,
    validate = self::validate_diamond_list_from,
    transfer(from = from, payload = Hacd(1, diamonds)),
    req_sign = from,
    name = "TransferHacdFrom",
)]
pub struct TransferHacdFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Decode-time diamond checks (old `validate_codec` impls): the single-name
/// wire bytes re-check, the list types run their codec check.
fn validate_diamond_single(action: &TransferHacdSingleTo) -> Ret<()> {
    DiamondName::check_bytes(action.diamond.as_ref())
}

fn validate_diamond_list_ft(action: &TransferHacdFromTo) -> Ret<()> {
    action.diamonds.check().map(|_| ())
}

fn validate_diamond_list_to(action: &TransferHacdTo) -> Ret<()> {
    action.diamonds.check().map(|_| ())
}

fn validate_diamond_list_from(action: &TransferHacdFrom) -> Ret<()> {
    action.diamonds.check().map(|_| ())
}

// Execute bodies (feature `execute`): one shared shape per kind.
#[cfg(feature = "execute")]
transfer_exec!(TransferHacTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacFrom);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacFromTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferSatTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferSatFrom);
#[cfg(feature = "execute")]
transfer_exec!(TransferSatFromTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferAssetTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferAssetFrom);
#[cfg(feature = "execute")]
transfer_exec!(TransferAssetFromTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacdSingleTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacdFromTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacdTo);
#[cfg(feature = "execute")]
transfer_exec!(TransferHacdFrom);

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionConf as _;
    use field::Address;
    use field::Decode as _;
    use field::Encode as _;
    use field::Fold64;

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[1] = n;
        Address::from(bytes)
    }

    /// Transfer intent shapes match the thirteen kinds (old test port).
    #[test]
    fn transfer_intent_shapes_match_the_thirteen_kinds() {
        let a = AddrOrPtr::Addr(addr(1));
        let b = AddrOrPtr::Addr(addr(2));
        let hac = Amount::from("1:244").unwrap();
        let sat = Satoshi::from(7);
        let diamonds = DiamondNameListMax200::from_readable("WTYUIA,HYXYHY").unwrap();
        let diamond = diamonds.as_list()[0];
        let asset = AssetAmt {
            serial: Fold64::from(1).unwrap(),
            amount: Fold64::from(9).unwrap(),
        };

        let cases: Vec<(u16, Option<base::TransferIntent>, &'static str)> = vec![
            (
                TransferHacTo::KIND,
                TransferHacTo::new(a, hac.clone()).declared_intent(),
                "hac",
            ),
            (
                TransferHacFrom::KIND,
                TransferHacFrom::new(a, hac.clone()).declared_intent(),
                "hac",
            ),
            (
                TransferHacFromTo::KIND,
                TransferHacFromTo::new(a, b, hac).declared_intent(),
                "hac",
            ),
            (
                TransferSatTo::KIND,
                TransferSatTo::new(a, sat).declared_intent(),
                "sat",
            ),
            (
                TransferSatFrom::KIND,
                TransferSatFrom::new(a, sat).declared_intent(),
                "sat",
            ),
            (
                TransferSatFromTo::KIND,
                TransferSatFromTo::new(a, b, sat).declared_intent(),
                "sat",
            ),
            (
                TransferAssetTo::KIND,
                TransferAssetTo::new(a, asset.clone()).declared_intent(),
                "asset",
            ),
            (
                TransferAssetFrom::KIND,
                TransferAssetFrom::new(a, asset.clone()).declared_intent(),
                "asset",
            ),
            (
                TransferAssetFromTo::KIND,
                TransferAssetFromTo::new(a, b, asset).declared_intent(),
                "asset",
            ),
            (
                TransferHacdSingleTo::KIND,
                TransferHacdSingleTo::new(diamond, a).declared_intent(),
                "diamond",
            ),
            (
                TransferHacdFromTo::KIND,
                TransferHacdFromTo::new(a, b, diamonds.clone()).declared_intent(),
                "diamond",
            ),
            (
                TransferHacdTo::KIND,
                TransferHacdTo::new(a, diamonds.clone()).declared_intent(),
                "diamond",
            ),
            (
                TransferHacdFrom::KIND,
                TransferHacdFrom::new(a, diamonds).declared_intent(),
                "diamond",
            ),
        ];

        let expected = [
            (1u16, false, true),
            (13, true, false),
            (14, true, true),
            (10, false, true),
            (11, true, false),
            (12, true, true),
            (17, false, true),
            (18, true, false),
            (19, true, true),
            (5, false, true),
            (6, true, true),
            (7, false, true),
            (8, true, false),
        ];
        for ((kind, intent, tag), (ekind, efrom, eto)) in cases.iter().zip(expected) {
            assert_eq!(*kind, ekind);
            let intent = intent.as_ref().expect("transfer actions declare an intent");
            let tag_seen = match &intent.asset {
                base::TransferAsset::Hac(_) => "hac",
                base::TransferAsset::Sat(_) => "sat",
                base::TransferAsset::Diamond(_) => "diamond",
                base::TransferAsset::Asset(_) => "asset",
            };
            assert_eq!(tag_seen, *tag, "kind {kind} asset tag");
            assert_eq!(intent.from.is_some(), efrom, "kind {kind} from endpoint");
            assert_eq!(intent.to.is_some(), eto, "kind {kind} to endpoint");
        }
    }

    /// Wire roundtrips keep the kind prefix and byte-exact re-encoding; a
    /// wrong kind in the prefix is rejected by the arm codec.
    #[test]
    fn wire_roundtrip_and_kind_prefix() {
        let action = TransferSatFromTo::new(
            AddrOrPtr::Addr(addr(1)),
            AddrOrPtr::Addr(addr(2)),
            Satoshi::from(7),
        );
        let wire = action.encode();
        assert_eq!(&wire[..2], &12u16.to_be_bytes());
        let (decoded, used) = TransferSatFromTo::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded.satoshi.uint(), 7);

        let wrong_kind = TransferSatTo::new(AddrOrPtr::Addr(addr(3)), Satoshi::from(7)).encode();
        assert!(TransferSatFromTo::decode(&wrong_kind).is_err());
        assert_eq!(TransferHacTo::MIN_TX_TYPE, 1);
        assert_eq!(TransferSatTo::MIN_TX_TYPE, 2);
        assert_eq!(TransferHacTo::SCOPE, ActScope::CALL);
    }

    /// Extra9 rides the asset transfers only (old codec facts).
    #[test]
    fn asset_transfers_are_extra9() {
        let asset = AssetAmt {
            serial: Fold64::from(1).unwrap(),
            amount: Fold64::from(1).unwrap(),
        };
        assert!(TransferAssetTo::new(AddrOrPtr::Addr(addr(1)), asset.clone()).extra9());
        assert!(TransferAssetFrom::new(AddrOrPtr::Addr(addr(1)), asset.clone()).extra9());
        assert!(TransferAssetFromTo::new(
            AddrOrPtr::Addr(addr(1)),
            AddrOrPtr::Addr(addr(2)),
            asset
        )
        .extra9());
        assert!(!TransferHacTo::new(AddrOrPtr::Addr(addr(1)), Amount::zhu(1)).extra9());
        assert!(!TransferSatTo::new(AddrOrPtr::Addr(addr(1)), Satoshi::from(1)).extra9());
        // req_sign: From-form transfers require the source's signature; the
        // To-forms require the destination's (both resolve via the table).
        let from = TransferHacFrom::new(AddrOrPtr::Addr(addr(9)), Amount::zhu(1))
            .req_sign(&[])
            .unwrap();
        assert_eq!(from, vec![addr(9)]);
    }
}

/// Execution legs (feature `execute`): the satoshi / asset / diamond legs
/// move the OLD-layout composite balance record and the diamond store.
#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::{
        asset_add, hac_add, hacd_add, sat_add, CoreState, DIAMOND_STATUS_NORMAL,
    };
    use base::upgrade::UpgradeFlags;
    use field::{Address, BlockHeight, DiamondSto, Fold64, Inscripts};

    fn privkey(n: u8) -> Address {
        let mut b = [0u8; 21];
        b[0] = Address::VERSION_PRIVAKEY;
        b[1] = n;
        Address::from(b)
    }

    fn hacd_name(i: usize) -> DiamondName {
        const ALPHA: &[u8; 16] = b"WTYUIAHXVMEKBSZN";
        let mut raw = [b'W'; 6];
        let mut n = i;
        for slot in (0..6).rev() {
            raw[slot] = ALPHA[n % 16];
            n /= 16;
        }
        DiamondName::from(raw)
    }

    fn seed_diamond(ctx: &mut TestContext<'static>, owner: &Address, name: &DiamondName) {
        let mut state = CoreState::wrap(ctx.layer());
        state.diamond_set(
            name,
            &DiamondSto {
                status: DIAMOND_STATUS_NORMAL,
                address: *owner,
                prev_engraved_height: BlockHeight::from(0),
                inscripts: Inscripts::default(),
            },
        );
    }

    fn ctx_with_params(flags: u64) -> TestContext<'static> {
        let mut ctx = TestContext::new();
        let mut table = base::params::ParamTable::new();
        table.put(ProtocolParams::default()).unwrap();
        ctx.params = table;
        ctx.env.flags = UpgradeFlags(flags);
        ctx.env.tx.main = privkey(1);
        ctx
    }

    #[test]
    fn hac_self_transfer_uses_chain_rules_at_any_height() {
        let main = privkey(1);
        let mut ctx = ctx_with_params(0);
        let action = TransferHacTo::new(AddrOrPtr::Addr(main), Amount::zhu(10));
        hac_add(ctx.layer(), &main, &Amount::zhu(1)).unwrap();
        for height in [1, 199_999, 200_000] {
            ctx.env.height = height;
            assert!(action.execute(&mut ctx).unwrap_err().is_revert());
        }
        ctx.env.protocol_rules.skip_hac_self_transfer_balance_check = true;
        action.execute(&mut ctx).unwrap();
        let balance = CoreState::wrap(ctx.layer())
            .balance(&main)
            .unwrap()
            .unwrap();
        assert_eq!(balance.hacash, Amount::zhu(1));
    }

    /// SAT leg: the satoshi segment of the composite record moves, the hac
    /// segment stays put; insufficiency reverts.
    #[test]
    fn sat_transfer_leg_moves_the_satoshi_segment() {
        let main = privkey(1);
        let to = privkey(3);
        let mut ctx = ctx_with_params(0);
        hac_add(ctx.layer(), &main, &Amount::zhu(100)).unwrap();
        sat_add(ctx.layer(), &main, &Satoshi::from(50)).unwrap();

        TransferSatTo::new(AddrOrPtr::Addr(to), Satoshi::from(20))
            .execute(&mut ctx)
            .unwrap();
        let (b_from, b_to) = {
            let read = CoreState::wrap(ctx.layer());
            (
                read.balance(&main).unwrap().unwrap(),
                read.balance(&to).unwrap().unwrap(),
            )
        };
        assert_eq!(b_from.satoshi.uint(), 30);
        assert_eq!(b_to.satoshi.uint(), 20);
        assert_eq!(b_from.hacash, Amount::zhu(100), "hac segment untouched");
        assert_eq!(b_to.hacash, Amount::zero());

        let e = TransferSatTo::new(AddrOrPtr::Addr(to), Satoshi::from(31))
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.is_revert(), "insufficient sat leg reverts: {:?}", e);
    }

    /// Asset leg: atoms move between the composite records; zero amounts
    /// are refused by the shared nonzero check.
    #[test]
    fn asset_transfer_leg_moves_atoms() {
        let main = privkey(1);
        let to = privkey(3);
        let mut ctx = ctx_with_params(0);
        let asset = AssetAmt {
            serial: Fold64::from(11).unwrap(),
            amount: Fold64::from(9).unwrap(),
        };
        asset_add(ctx.layer(), &main, &asset).unwrap();

        TransferAssetTo::new(AddrOrPtr::Addr(to), asset.clone())
            .execute(&mut ctx)
            .unwrap();
        let read = CoreState::wrap(ctx.layer());
        let from_amt = read
            .balance(&main)
            .unwrap()
            .unwrap()
            .asset(Fold64::from(11).unwrap())
            .map(|a| a.amount.uint())
            .unwrap_or(0);
        let to_amt = read
            .balance(&to)
            .unwrap()
            .unwrap()
            .asset(Fold64::from(11).unwrap())
            .map(|a| a.amount.uint())
            .unwrap_or(0);
        drop(read);
        assert_eq!(from_amt, 0, "zeroing a bucket removes it from the record");
        assert_eq!(to_amt, 9);

        let e = TransferAssetTo::new(AddrOrPtr::Addr(to), asset)
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.msg.contains("insufficient"), "{}", e.msg);
    }

    /// Diamond leg: records + owned list + count move together under the
    /// diamond-form flag; the recipient guard rejects system addresses.
    #[test]
    fn diamond_transfer_leg_moves_records_counts_and_owned_list() {
        let from = privkey(2);
        let to = privkey(3);
        let names = vec![hacd_name(1), hacd_name(2)];
        let list = DiamondNameListMax200::from(names.clone()).unwrap();
        let mut ctx = ctx_with_params(1); // diamond-form flag ON (mainnet mask 1)
        for name in &names {
            seed_diamond(&mut ctx, &from, name);
        }
        hacd_add(ctx.layer(), &from, &field::DiamondNumber::from(2)).unwrap();
        // Owned record for `from` (old diamond_owned_move needs it).
        let mut owned = field::DiamondOwnedForm::default();
        for name in &names {
            owned.push_one(name).unwrap();
        }
        CoreState::wrap(ctx.layer()).diamond_owned_set(&from, &owned);

        TransferHacdFromTo::new(AddrOrPtr::Addr(from), AddrOrPtr::Addr(to), list.clone())
            .execute(&mut ctx)
            .unwrap();

        let read = CoreState::wrap(ctx.layer());
        for name in &names {
            assert_eq!(read.diamond(name).unwrap().unwrap().address, to);
        }
        assert_eq!(
            read.balance(&from).unwrap().unwrap().diamond.uint(),
            0,
            "count debited"
        );
        assert_eq!(read.balance(&to).unwrap().unwrap().diamond.uint(), 2);
        assert!(
            read.diamond_owned(&from).unwrap().is_none(),
            "emptied owned record is deleted"
        );
        assert_eq!(
            read.diamond_owned(&to)
                .unwrap()
                .unwrap()
                .names
                .as_ref()
                .len(),
            2 * DiamondName::SIZE,
            "two names (6 bytes each) joined the owned record"
        );
        drop(read);

        // System-address recipients (settlement addr, blackhole) are refused.
        for system in [crate::params::SETTLEMENT_ADDR, Address::from([0u8; 21])] {
            let e = TransferHacdTo::new(AddrOrPtr::Addr(system), list.clone())
                .execute(&mut ctx)
                .unwrap_err();
            assert!(
                e.msg.contains("cannot transfer diamond to system address"),
                "{}",
                e.msg
            );
        }
    }

    /// With the diamond-form flag OFF the owned lists stay untouched (the
    /// flag mask comes from the params, the flag set from the env).
    #[test]
    fn diamond_form_off_skips_the_owned_list() {
        let from = privkey(2);
        let to = privkey(3);
        let names = vec![hacd_name(4)];
        let list = DiamondNameListMax200::from(names.clone()).unwrap();
        let mut ctx = ctx_with_params(0); // flag OFF
        for name in &names {
            seed_diamond(&mut ctx, &from, name);
        }
        hacd_add(ctx.layer(), &from, &field::DiamondNumber::from(1)).unwrap();
        let mut owned = field::DiamondOwnedForm::default();
        owned.push_one(&names[0]).unwrap();
        CoreState::wrap(ctx.layer()).diamond_owned_set(&from, &owned);

        TransferHacdFromTo::new(AddrOrPtr::Addr(from), AddrOrPtr::Addr(to), list)
            .execute(&mut ctx)
            .unwrap();
        let read = CoreState::wrap(ctx.layer());
        // The named record still moves; the owned lists stay as they were.
        assert_eq!(read.diamond(&names[0]).unwrap().unwrap().address, to);
        assert_eq!(
            read.diamond_owned(&from)
                .unwrap()
                .unwrap()
                .names
                .as_ref()
                .len(),
            DiamondName::SIZE,
            "the owned record stays untouched (1 name)"
        );
        assert!(read.diamond_owned(&to).unwrap().is_none());
        drop(read);
    }

    /// HAC leg: composite movement, the recipient guard, and blackhole burn.
    #[test]
    fn hac_leg_moves_and_checks_the_recipient() {
        let main = privkey(1);
        let to = privkey(3);
        let mut ctx = ctx_with_params(0);
        hac_add(ctx.layer(), &main, &Amount::zhu(10)).unwrap();

        TransferHacTo::new(AddrOrPtr::Addr(to), Amount::zhu(4))
            .execute(&mut ctx)
            .unwrap();
        let read = CoreState::wrap(ctx.layer());
        let (a, b) = (
            read.balance(&main).unwrap().unwrap().hacash,
            read.balance(&to).unwrap().unwrap().hacash,
        );
        drop(read);
        assert_eq!(a, Amount::zhu(6));
        assert_eq!(b, Amount::zhu(4));

        // System recipient (not the blackhole) refused.
        let e = TransferHacTo::new(
            AddrOrPtr::Addr(crate::params::SETTLEMENT_ADDR),
            Amount::zhu(1),
        )
        .execute(&mut ctx)
        .unwrap_err();
        assert!(
            e.msg.contains("cannot transfer to system address"),
            "{}",
            e.msg
        );
        // The blackhole IS allowed: the credit burns.
        TransferHacTo::new(AddrOrPtr::Addr(Address::from([0u8; 21])), Amount::zhu(2))
            .execute(&mut ctx)
            .unwrap();
        let read = CoreState::wrap(ctx.layer());
        let burn = read.get_base_total().unwrap().blackhole_hac_burn_238.uint();
        drop(read);
        assert_eq!(burn, Amount::zhu(2).to_238_u64().unwrap() as u128);
    }
}
