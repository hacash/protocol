//! Guard actions (ChainAllow 0x0411 / HeightScope 0x0412 / BalanceFloor
//! 0x0413 / RequiredSigners 0x0414) and the guard-scoped payload carriers
//! (Message 0x0401 / Blob 0x0402), ported from old
//! protocol/src/codec/action/{guard.rs,blob.rs} + exec/action/guard.rs onto
//! `#[action]` types.
//!
//! `RequiredSigners` carries the type-3 declared extra signer set E: its
//! [`base::ActionConf::extra_signers`] returns the VALIDATED resolved list
//! (old `RequiredSigners::validate_against`), and its `req_sign` resolves
//! the same pointers for admission (old `req_sign: this.signers`).

use base::action::AddrOrPtr;
#[cfg(test)]
use base::ActScope;
#[cfg(feature = "execute")]
use field::AssetAmt;
use field::{
    Address, Amount, AssetAmtW1, BlockHeight, BytesW1, BytesW2, ChainIDList, DiamondNumber, ListW2,
    Satoshi,
};
use sys::{Rerr, Ret};

#[cfg(feature = "execute")]
use base::action::{ActOut, ActionExec};
#[cfg(feature = "execute")]
use base::corestate::CoreState;
#[cfg(feature = "execute")]
use base::ledger::Ledger;

/// Common execute shape: zero ret, gas = encoded size (spec §4.1 default),
/// no declared intent (guards move nothing).
#[cfg(feature = "execute")]
fn guard_out<T: base::ActionWire>(action: &T) -> ActOut {
    ActOut {
        gas: field::Encode::size(action) as u32,
        ret: Vec::new(),
        hooks: base::action::HookList::empty(),
    }
}

// --- payload carriers (GUARD, constrain nothing) -----------------------------

/// Attach a message payload (kind 0x0401). Sibling syscalls read the bytes
/// through [`base::ActionConf::message_bytes`].
#[action_derive::action(
    kind = 0x0401,
    tx_min = 2,
    scope = GUARD,
    name = "Message",
    message_bytes = self::message_content,
)]
pub struct Message {
    /// Payload bytes (u8-length-prefixed).
    pub data: BytesW1,
}

/// Attach a blob payload (kind 0x0402). Sibling syscalls read the bytes
/// through [`base::ActionConf::blob_bytes`].
#[action_derive::action(
    kind = 0x0402,
    tx_min = 2,
    scope = GUARD,
    name = "Blob",
    blob_bytes = self::blob_content,
)]
pub struct Blob {
    /// Payload bytes (u16-length-prefixed).
    pub data: BytesW2,
}

#[cfg(feature = "execute")]
impl ActionExec for Message {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Ok(guard_out(self))
    }
}

#[cfg(feature = "execute")]
impl ActionExec for Blob {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Ok(guard_out(self))
    }
}

/// §8.8 reader of the `Message` payload.
pub fn message_content(action: &Message) -> Option<&[u8]> {
    Some(action.data.as_ref())
}

/// §8.8 reader of the `Blob` payload.
pub fn blob_content(action: &Blob) -> Option<&[u8]> {
    Some(action.data.as_ref())
}

// --- ChainAllow (GUARD) ------------------------------------------------------

/// Restrict the transaction to a set of chain ids (kind 0x0411).
#[action_derive::action(
    kind = 0x0411,
    tx_min = 2,
    scope = GUARD,
    name = "ChainAllow",
    ctor = none,
    chain_id_guard = ChainAllow::check_chain_id,
)]
pub struct ChainAllow {
    /// Allowed chain ids.
    pub chains: ChainIDList,
}

impl ChainAllow {
    /// Plain constructor.
    pub fn new(chains: ChainIDList) -> Self {
        ChainAllow { chains }
    }

    fn check_chain_id(&self, cid: u32) -> Rerr {
        if !self.chains.as_list().iter().any(|id| id.uint() == cid) {
            let cids = self
                .chains
                .as_list()
                .iter()
                .map(|id| id.uint().to_string())
                .collect::<Vec<_>>()
                .join(",");
            // Old body was a REVERT: an AST child failure stays swallowable
            // by an enclosing Select.
            return Err(sys::revertf!(
                "transaction must belong to chains {} but on chain {}",
                cids,
                cid
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for ChainAllow {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        self.check_chain_id(ctx.env().chain_id)?;
        Ok(guard_out(self))
    }
}

// --- HeightScope (GUARD) -----------------------------------------------------

/// Restrict the valid height range of the transaction (kind 0x0412); `end`
/// 0 = unlimited.
#[action_derive::action(
    kind = 0x0412,
    tx_min = 2,
    scope = GUARD,
    name = "HeightScope",
    ctor = none,
)]
pub struct HeightScope {
    /// First valid height.
    pub start: BlockHeight,
    /// Last valid height (0 = unlimited).
    pub end: BlockHeight,
}

impl HeightScope {
    /// Plain constructor.
    pub fn new(start: BlockHeight, end: BlockHeight) -> Self {
        HeightScope { start, end }
    }
}

/// Height-range predicate of `HeightScope`: `end == 0` means unlimited,
/// `start > end` (non-zero `end`) is never in range. Old
/// `guard::height_in_range` (single copy shared by review and execute).
pub fn height_in_range(start: u64, end: u64, height: u64) -> bool {
    if start > end && end != 0 {
        return false;
    }
    height >= start && (end == 0 || height <= end)
}

#[cfg(feature = "execute")]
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

// --- BalanceFloor (GUARD) ----------------------------------------------------

/// Require the balance of `addr` to be at least the declared floor
/// (kind 0x0413). Zero components impose no check (old
/// `validate_balance_floor_struct`).
#[action_derive::action(
    kind = 0x0413,
    tx_min = 2,
    scope = GUARD,
    name = "BalanceFloor",
    ctor = none,
)]
pub struct BalanceFloor {
    /// The checked account (address or pointer).
    pub addr: AddrOrPtr,
    /// HAC floor (zero = unchecked).
    pub hacash: Amount,
    /// SAT floor (zero = unchecked).
    pub satoshi: Satoshi,
    /// HACD count floor (zero = unchecked).
    pub diamond: DiamondNumber,
    /// Per-asset floors (empty = unchecked).
    pub assets: AssetAmtW1,
}

impl BalanceFloor {
    /// Constructor with an empty asset floor (old `BalanceFloor::new`).
    pub fn new(addr: AddrOrPtr, hacash: Amount, satoshi: Satoshi, diamond: DiamondNumber) -> Self {
        BalanceFloor {
            addr,
            hacash,
            satoshi,
            diamond,
            assets: AssetAmtW1::default(),
        }
    }
}

/// Structural (chain-state-free) validation of a `BalanceFloor`; returns the
/// per-asset check flags (old `validate_balance_floor_struct`).
pub fn validate_balance_floor_struct(floor: &BalanceFloor) -> Ret<(bool, bool, bool, bool)> {
    if floor.hacash.is_negative() {
        return Err(sys::errf!(
            "balance floor hacash {} cannot be negative",
            floor.hacash
        ));
    }
    check_balance_floor_assets(&floor.assets)?;
    let check_hac = !floor.hacash.is_zero();
    let check_sat = floor.satoshi.uint() > 0;
    let check_dia = floor.diamond.uint() > 0;
    let check_assets = floor.assets.length() > 0;
    if !(check_hac || check_sat || check_dia || check_assets) {
        return Err(sys::errf!("balance floor is empty"));
    }
    Ok((check_hac, check_sat, check_dia, check_assets))
}

fn check_balance_floor_assets(assets: &AssetAmtW1) -> Rerr {
    const BALANCE_ASSET_MAX: usize = 20;
    if assets.length() > BALANCE_ASSET_MAX {
        return Err(sys::errf!(
            "balance floor assets item quantity cannot exceed {}",
            BALANCE_ASSET_MAX
        ));
    }
    let mut seen: Vec<u64> = Vec::new();
    for ast in assets.as_list() {
        let serial = ast.serial.uint();
        let amount = ast.amount.uint();
        if serial == 0 {
            return Err(sys::errf!("balance floor asset serial cannot be zero"));
        }
        if amount == 0 {
            return Err(sys::errf!(
                "balance floor asset {} amount cannot be zero",
                serial
            ));
        }
        if seen.contains(&serial) {
            return Err(sys::errf!(
                "balance floor asset serial {} is duplicated",
                serial
            ));
        }
        seen.push(serial);
    }
    Ok(())
}

#[cfg(feature = "execute")]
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

// --- RequiredSigners (TOP_GUARD_UNIQUE) --------------------------------------

/// Explicit extra required signers beyond the intrinsic req_sign set
/// (kind 0x0414). Type 3 uses the validated list as E in D = R0 ∪ E with
/// the exact-match SignW2 verification (old `RequiredSigners`).
#[action_derive::action(
    kind = 0x0414,
    tx_min = 2,
    scope = TOP_GUARD_UNIQUE,
    name = "RequiredSigners",
    req_sign = self::resolve_signers,
    extra_signers = self::required_signers_validated,
    ctor = none,
    validate = validate_required_signers,
)]
pub struct RequiredSigners {
    /// Declared extra signers (addresses or address-table pointers).
    pub signers: ListW2<AddrOrPtr>,
}

impl RequiredSigners {
    /// Construct from pointers, re-checking the decode rule.
    pub fn create_by(signers: Vec<AddrOrPtr>) -> Ret<Self> {
        let value = RequiredSigners {
            signers: ListW2::from(signers)?,
        };
        validate_required_signers(&value)?;
        Ok(value)
    }

    /// Construct from concrete addresses.
    pub fn create_by_addrs(addrs: Vec<Address>) -> Ret<Self> {
        let ptrs = addrs.into_iter().map(AddrOrPtr::Addr).collect();
        Self::create_by(ptrs)
    }

    /// Resolve and validate E: non-empty, unique, PRIVAKEY, not unknown
    /// system (old `validate_against`). Signer lists are short; a `Vec`
    /// with a linear duplicate scan keeps the hash-table machinery out.
    pub fn validate_against(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        if self.signers.as_list().is_empty() {
            return Err(sys::errf!("RequiredSigners cannot be empty"));
        }
        let mut e: Vec<Address> = Vec::new();
        for ptr in self.signers.as_list() {
            let adr = ptr.real(addrs)?;
            if !adr.is_privkey() {
                return Err(sys::errf!(
                    "RequiredSigners address {} must be PRIVAKEY type",
                    adr.to_readable()
                ));
            }
            if adr.is_privkey_unknown() {
                return Err(sys::errf!(
                    "RequiredSigners address {} is a system address with unknown private key",
                    adr.to_readable()
                ));
            }
            if e.contains(&adr) {
                return Err(sys::errf!(
                    "RequiredSigners address {} is duplicated",
                    adr.to_readable()
                ));
            }
            e.push(adr);
        }
        Ok(e)
    }
}

/// Decode rule: the list cannot be empty (old `validate_codec`).
fn validate_required_signers(action: &RequiredSigners) -> Ret<()> {
    if action.signers.as_list().is_empty() {
        return Err(sys::errf!("RequiredSigners cannot be empty"));
    }
    Ok(())
}

/// Admission req_sign: resolve every pointer against the tx address table
/// (the dispatcher dedups and checks the privkey members).
fn resolve_signers(action: &RequiredSigners, addrs: &[Address]) -> Ret<Vec<Address>> {
    let mut out = Vec::with_capacity(action.signers.length());
    for ptr in action.signers.as_list() {
        out.push(ptr.real(addrs)?);
    }
    Ok(out)
}

/// The §8.8 read: the validated resolved list E (type-3 deterministic set).
/// The trait amendment (base 141c7b5) hands the tx address table in, so
/// `AddrOrPtr` entries resolve exactly like the old
/// `validate_against(&addrs)` downcast point (tx.rs:362).
fn required_signers_validated(action: &RequiredSigners, addrs: &[Address]) -> Ret<Vec<Address>> {
    action.validate_against(addrs)
}

#[cfg(feature = "execute")]
impl ActionExec for RequiredSigners {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        // Old body: re-validate E against the tx address table.
        self.validate_against(&ctx.env().tx.addrs)?;
        Ok(guard_out(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionConf as _;
    use field::Decode as _;
    use field::Encode as _;

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[1] = n;
        Address::from(bytes)
    }

    fn privkey(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = n;
        Address::from(bytes)
    }

    /// Message/Blob expose their payload through the §8.8 readers; wire
    /// roundtrips keep the kind prefix.
    #[test]
    fn payload_carriers_expose_and_roundtrip() {
        let msg = Message::new(BytesW1::from(b"hello".to_vec()).unwrap());
        assert_eq!(msg.message_bytes().unwrap(), b"hello");
        let wire = msg.encode();
        assert_eq!(&wire[..2], &0x0401u16.to_be_bytes());
        let (back, used) = Message::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.data.as_ref(), b"hello");

        let blob = Blob::new(BytesW2::from(vec![1, 2, 3]).unwrap());
        assert_eq!(blob.blob_bytes().unwrap(), &[1, 2, 3][..]);
        assert!(Blob::decode(&blob.encode()).is_ok());
        assert!(msg.blob_bytes().is_none());
        assert!(blob.message_bytes().is_none());
        assert_eq!(Message::SCOPE, ActScope::GUARD);
        assert_eq!(Blob::SCOPE, ActScope::GUARD);
    }

    /// RequiredSigners validation rules (old `validate_against`).
    #[test]
    fn required_signers_validate_against() {
        assert!(
            RequiredSigners::create_by(Vec::new()).is_err(),
            "empty list refused"
        );

        let ok = RequiredSigners::create_by_addrs(vec![privkey(1), privkey(2)]).unwrap();
        assert_eq!(
            ok.validate_against(&[]).unwrap(),
            vec![privkey(1), privkey(2)]
        );

        // Non-privkey refused.
        let contract = {
            let mut b = [0u8; 21];
            b[0] = Address::VERSION_CONTRACT;
            b[1] = 3;
            Address::from(b)
        };
        let e = RequiredSigners::create_by_addrs(vec![contract])
            .unwrap()
            .validate_against(&[])
            .unwrap_err();
        assert!(e.msg.contains("must be PRIVAKEY type"), "{e}");

        // Duplicate refused.
        let e = RequiredSigners::create_by_addrs(vec![privkey(4), privkey(4)])
            .unwrap()
            .validate_against(&[])
            .unwrap_err();
        assert!(e.msg.contains("duplicated"), "{e}");

        // Unknown system address refused: a privkey whose big-endian body
        // sits below u32::MAX is the system (unknown-key) range.
        let unknown = {
            let mut b = [0u8; 21];
            b[20] = 1; // tail < u32::MAX, prefix all-zero
            Address::from(b)
        };
        let e = RequiredSigners::create_by_addrs(vec![unknown])
            .unwrap()
            .validate_against(&[])
            .unwrap_err();
        assert!(e.msg.contains("unknown private key"), "{e}");

        // Out-of-range pointer resolution errors.
        let ptr = RequiredSigners::create_by(vec![AddrOrPtr::from_ptr(3)]).unwrap();
        assert!(ptr.validate_against(&[addr(1)]).is_err());
        assert_eq!(
            ptr.validate_against(&[addr(1), addr(2), addr(3), addr(4)])
                .unwrap(),
            vec![addr(4)]
        );

        // Wire roundtrip + TOP_GUARD_UNIQUE scope.
        let action = RequiredSigners::create_by_addrs(vec![privkey(7)]).unwrap();
        let wire = action.encode();
        assert_eq!(&wire[..2], &0x0414u16.to_be_bytes());
        let (back, used) = RequiredSigners::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.signers.as_list().len(), 1);
        assert_eq!(RequiredSigners::SCOPE, ActScope::TOP_GUARD_UNIQUE);
    }

    /// Height-range predicate (old `height_in_range`).
    #[test]
    fn height_scope_predicate() {
        assert!(height_in_range(100, 200, 150));
        assert!(!height_in_range(100, 200, 99));
        assert!(!height_in_range(100, 200, 201));
        assert!(height_in_range(100, 0, u64::MAX), "end 0 = unlimited");
        assert!(
            !height_in_range(200, 100, 150),
            "inverted range never matches"
        );
    }
}

/// BalanceFloor execution legs (feature `execute`): the composite balance
/// segments of the OLD mainnet layout.
#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::{asset_add, hac_add, hacd_add, sat_add};
    use field::{DiamondNumber, Fold64};

    fn privkey(n: u8) -> Address {
        let mut b = [0u8; 21];
        b[0] = Address::VERSION_PRIVAKEY;
        b[1] = n;
        Address::from(b)
    }

    fn ctx() -> TestContext<'static> {
        let mut ctx = TestContext::new();
        let mut table = base::params::ParamTable::new();
        table.put(crate::params::ProtocolParams::default()).unwrap();
        ctx.params = table;
        ctx
    }

    /// The hac leg reverts under the floor; sat/dia/assets pass when
    /// unchecked (zero floors impose no check).
    #[test]
    fn hac_floor_and_zero_floors() {
        let a = privkey(1);
        let mut ctx = ctx();
        hac_add(ctx.layer(), &a, &field::Amount::zhu(5)).unwrap();

        let floor = BalanceFloor::new(
            AddrOrPtr::Addr(a),
            Amount::zhu(6),
            field::Satoshi::from(0),
            DiamondNumber::from(0),
        );
        let e = floor.execute(&mut ctx).unwrap_err();
        assert!(e.is_revert(), "floor miss is a revert: {:?}", e);
        assert!(
            e.msg.contains("hacash 5:240 is lower than floor 6:240"),
            "{}",
            e.msg
        );

        // Zero sat/dia floors never check.
        let floor = BalanceFloor::new(
            AddrOrPtr::Addr(a),
            Amount::zhu(5),
            field::Satoshi::from(0),
            DiamondNumber::from(0),
        );
        floor.execute(&mut ctx).unwrap();
    }

    /// The satoshi and diamond segments compare against the composite
    /// record; misses revert with the old texts.
    #[test]
    fn sat_and_dia_floors() {
        let a = privkey(2);
        let mut ctx = ctx();
        hac_add(ctx.layer(), &a, &field::Amount::zhu(1)).unwrap();
        sat_add(ctx.layer(), &a, &field::Satoshi::from(50)).unwrap();
        hacd_add(ctx.layer(), &a, &DiamondNumber::from(3)).unwrap();

        let floor = BalanceFloor::new(
            AddrOrPtr::Addr(a),
            Amount::zero(),
            field::Satoshi::from(51),
            DiamondNumber::from(0),
        );
        let e = floor.execute(&mut ctx).unwrap_err();
        assert!(
            e.msg.contains("satoshi 50 is lower than floor 51"),
            "{}",
            e.msg
        );

        let floor = BalanceFloor::new(
            AddrOrPtr::Addr(a),
            Amount::zero(),
            field::Satoshi::from(50),
            DiamondNumber::from(4),
        );
        let e = floor.execute(&mut ctx).unwrap_err();
        assert!(
            e.msg.contains("diamond 3 is lower than floor 4"),
            "{}",
            e.msg
        );

        let floor = BalanceFloor::new(
            AddrOrPtr::Addr(a),
            Amount::zero(),
            field::Satoshi::from(50),
            DiamondNumber::from(3),
        );
        floor.execute(&mut ctx).unwrap();
    }

    /// Asset floors: an absent serial reads a zero-amount bucket (fails any
    /// positive floor); present atoms compare bucket by bucket.
    #[test]
    fn asset_floors() {
        let a = privkey(3);
        let mut ctx = ctx();
        hac_add(ctx.layer(), &a, &field::Amount::zhu(1)).unwrap();
        asset_add(
            ctx.layer(),
            &a,
            &field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(4).unwrap(),
            },
        )
        .unwrap();

        let pass = BalanceFloor {
            addr: AddrOrPtr::Addr(a),
            hacash: Amount::zero(),
            satoshi: field::Satoshi::from(0),
            diamond: DiamondNumber::from(0),
            assets: field::AssetAmtW1::from(vec![field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(4).unwrap(),
            }])
            .unwrap(),
        };
        pass.execute(&mut ctx).unwrap();

        let miss = BalanceFloor {
            addr: AddrOrPtr::Addr(a),
            hacash: Amount::zero(),
            satoshi: field::Satoshi::from(0),
            diamond: DiamondNumber::from(0),
            assets: field::AssetAmtW1::from(vec![field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(5).unwrap(),
            }])
            .unwrap(),
        };
        let e = miss.execute(&mut ctx).unwrap_err();
        assert!(
            e.msg.contains("asset 11:4 is lower than floor 11:5"),
            "{}",
            e.msg
        );

        // An absent serial reads zero: any positive floor misses.
        let absent = BalanceFloor {
            addr: AddrOrPtr::Addr(a),
            hacash: Amount::zero(),
            satoshi: field::Satoshi::from(0),
            diamond: DiamondNumber::from(0),
            assets: field::AssetAmtW1::from(vec![field::AssetAmt {
                serial: Fold64::from(12).unwrap(),
                amount: Fold64::from(1).unwrap(),
            }])
            .unwrap(),
        };
        let e = absent.execute(&mut ctx).unwrap_err();
        assert!(
            e.msg.contains("asset 12:0 is lower than floor 12:1"),
            "{}",
            e.msg
        );
    }
}
