//! VM syscall actions: ACTENV (0x07xx) / ACTVIEW (0x06xx), ported from old
//! protocol/src/codec/action/envfunc.rs (kinds/scopes/fields) +
//! exec/action/envfunc.rs (bodies) onto `#[action]` types.
//!
//! Sibling content (the `Message` / `Blob` payloads of the SAME transaction)
//! is read through the object-safe [`base::SiblingActions`] adapter attached
//! to the session by the exec flow (contract 5, spec §8.8); signature
//! queries run through `check_sign_data` (mode-independent, spec §8.1);
//! HAC balances read the Amount-typed [`base::corestate::CoreStateRead`]. The legs whose state
//! lives in the batch-4 store tables are `C7-DEFER(store table)` at their
//! exact sites with the old error text in comments.

use field::{Address, AddressW1, AssetAmtW1, DiamondName, DiamondNameListMax200, DiamondNumber, Fold64, ListW1, Uint1, Uint2};

#[cfg(feature = "execute")]
use base::action::{ActionExec, ActOut};
#[cfg(feature = "execute")]
use sys::codes;
#[cfg(feature = "execute")]
use field::Encode as _;
#[cfg(feature = "execute")]
use sys::Ret;
#[cfg(feature = "execute")]
use base::exec_session::SiblingActions;
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use base::corestate::CoreState;

/// Helper: the ActOut of a syscall (ret bytes; gas = encoded size, spec
/// §4.1 default; syscalls never declare transfers so no hooks).
#[cfg(feature = "execute")]
fn out<T: field::Encode>(action: &T, ret: Vec<u8>) -> Ret<ActOut> {
    Ok(ActOut {
        gas: field::Encode::size(action) as u32,
        ret,
        hooks: base::action::HookList::empty(),
    })
}

/// The sibling-adapter error for the host-ledger path (`execute` without a
/// session): the flow-attached adapter is the only content source.
#[cfg(feature = "execute")]
fn no_siblings() -> sys::Error {
    sys::errc(
        codes::UNSUPPORTED,
        "message/blob syscalls need the sibling adapter of the execution session",
    )
}

/// Read the sibling adapter off a session as an immutable re-borrow (the
/// macro binds it to a name so bodies never touch the session again while
/// the adapter is alive).

// ===== ACTENV (0x07xx) ======================================================

/// Syscall: query current block height (kind 0x0701).
#[action_derive::action(kind = 0x0701, tx_min = 3, scope = CALL_ONLY, name = "EnvHeight")]
pub struct EnvHeight {}

/// Syscall: query transaction main address (kind 0x0702).
#[action_derive::action(kind = 0x0702, tx_min = 3, scope = CALL_ONLY, name = "TxMainAddr")]
pub struct TxMainAddr {}

/// Syscall: query current block author address (kind 0x0703).
#[action_derive::action(kind = 0x0703, tx_min = 3, scope = CALL_ONLY, name = "BlockAuthorAddr")]
pub struct BlockAuthorAddr {}

/// Syscall: query transaction message count (kind 0x0704).
#[action_derive::action(kind = 0x0704, tx_min = 3, scope = CALL_ONLY, name = "TxMessageNum")]
pub struct TxMessageNum {}

/// Syscall: query transaction blob count (kind 0x0705).
#[action_derive::action(kind = 0x0705, tx_min = 3, scope = CALL_ONLY, name = "TxBlobNum")]
pub struct TxBlobNum {}

// ===== ACTVIEW (0x06xx) =====================================================

/// Syscall: query native balance (HACD count, SAT, HAC) of `addr`
/// (kind 0x0601).
#[action_derive::action(kind = 0x0601, tx_min = 3, scope = CALL_ONLY, name = "BalanceCoin")]
pub struct BalanceCoin {
    /// The queried account.
    pub addr: Address,
}

/// Syscall: query Asset #serial balance in atoms for `addr` (kind 0x0602).
#[action_derive::action(kind = 0x0602, tx_min = 3, scope = CALL_ONLY, name = "BalanceAsset")]
pub struct BalanceAsset {
    /// The queried account.
    pub addr: Address,
    /// Asset serial.
    pub serial: Fold64,
}

/// Syscall: fungible serial balance for `addr` (1 = HAC in zhu, 2 = SAT,
/// 3 = HACD count, above 10 = asset atoms; kind 0x0603).
#[action_derive::action(kind = 0x0603, tx_min = 3, scope = CALL_ONLY, name = "BalanceFungible")]
pub struct BalanceFungible {
    /// The queried account.
    pub addr: Address,
    /// Fungible serial.
    pub serial: Fold64,
}

/// Syscall: query Asset #serial metadata (decimals, supply, issuer;
/// kind 0x0604).
#[action_derive::action(kind = 0x0604, tx_min = 3, scope = CALL_ONLY, name = "AssetMeta")]
pub struct AssetMeta {
    /// Asset serial.
    pub serial: Fold64,
}

/// Syscall: check fungible balances of `addr` equal the expected table;
/// returns 1 only if every entry matches (kind 0x0605).
#[action_derive::action(kind = 0x0605, tx_min = 3, scope = CALL_ONLY, name = "BalanceTableCheck")]
pub struct BalanceTableCheck {
    /// The queried account.
    pub addr: Address,
    /// (serial, expected) pairs.
    pub table: AssetAmtW1,
}

/// Syscall: ordered, bounded fungible balance snapshot (kind 0x0606).
#[action_derive::action(kind = 0x0606, tx_min = 3, scope = CALL_ONLY, name = "BalanceFungibleBatch")]
pub struct BalanceFungibleBatch {
    /// The queried account.
    pub addr: Address,
    /// Serials in order.
    pub serials: ListW1<Fold64>,
}

/// Syscall: check whether `addr` signed this transaction; returns 0 or 1
/// (kind 0x0609).
#[action_derive::action(kind = 0x0609, tx_min = 3, scope = CALL_ONLY, name = "CheckSignature")]
pub struct CheckSignature {
    /// The queried signer.
    pub addr: Address,
}

/// Syscall: count signatures present among `keys` (kind 0x060A).
#[action_derive::action(kind = 0x060A, tx_min = 3, scope = CALL_ONLY, name = "SigsetCount")]
pub struct SigsetCount {
    /// The key set.
    pub keys: AddressW1,
}

/// Syscall: check at least `threshold` of `keys` signed (kind 0x060B).
#[action_derive::action(kind = 0x060B, tx_min = 3, scope = CALL_ONLY, name = "SigsetAtLeast")]
pub struct SigsetAtLeast {
    /// The key set.
    pub keys: AddressW1,
    /// Required count.
    pub threshold: Uint1,
}

/// Syscall: query inscription count of HACD (kind 0x0611).
#[action_derive::action(kind = 0x0611, tx_min = 3, scope = CALL_ONLY, name = "HacdInscNum")]
pub struct HacdInscNum {
    /// The diamond.
    pub diamond: DiamondName,
}

/// Syscall: query inscription at index `inscidx` of HACD (kind 0x0612).
#[action_derive::action(kind = 0x0612, tx_min = 3, scope = CALL_ONLY, name = "HacdInscGet")]
pub struct HacdInscGet {
    /// The diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub inscidx: Uint1,
}

/// Syscall: query HACD names owned by `addr`, page/limit (kind 0x0613).
#[action_derive::action(kind = 0x0613, tx_min = 3, scope = CALL_ONLY, name = "HacdNameList")]
pub struct HacdNameList {
    /// The queried account.
    pub addr: Address,
    /// Page index.
    pub page: DiamondNumber,
    /// Page size (≤ 200).
    pub limit: DiamondNumber,
}

/// Syscall: query owner addresses of HACD (kind 0x0614).
#[action_derive::action(kind = 0x0614, tx_min = 3, scope = CALL_ONLY, name = "HacdOwnerAddrs")]
pub struct HacdOwnerAddrs {
    /// Up to 50 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query smelt of HACD — per entry number u64 BE, visual gene 10,
/// life gene 32 (kind 0x0615).
#[action_derive::action(kind = 0x0615, tx_min = 3, scope = CALL_ONLY, name = "HacdSmelt")]
pub struct HacdSmelt {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query diamond numbers of HACD as u64 big-endian (kind 0x0616).
#[action_derive::action(kind = 0x0616, tx_min = 3, scope = CALL_ONLY, name = "HacdNumberBatch")]
pub struct HacdNumberBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query visual genes of HACD, 10 bytes each (kind 0x0617).
#[action_derive::action(kind = 0x0617, tx_min = 3, scope = CALL_ONLY, name = "HacdVisualGeneBatch")]
pub struct HacdVisualGeneBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query life genes of HACD, 32 bytes each (kind 0x0618).
#[action_derive::action(kind = 0x0618, tx_min = 3, scope = CALL_ONLY, name = "HacdLifeGeneBatch")]
pub struct HacdLifeGeneBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query transaction message at index `idx` (kind 0x0621).
#[action_derive::action(kind = 0x0621, tx_min = 3, scope = CALL_ONLY, name = "TxMessage")]
pub struct TxMessage {
    /// 0-based message index.
    pub idx: Uint1,
}

/// Syscall: query the only transaction message (kind 0x0622).
#[action_derive::action(kind = 0x0622, tx_min = 3, scope = CALL_ONLY, name = "TxMessageSingle")]
pub struct TxMessageSingle {}

/// Syscall: query transaction blob byte range `start..end` (kind 0x0623).
#[action_derive::action(kind = 0x0623, tx_min = 3, scope = CALL_ONLY, name = "TxBlob")]
pub struct TxBlob {
    /// 0-based blob index.
    pub idx: Uint1,
    /// Inclusive start.
    pub start: Uint2,
    /// Exclusive end.
    pub end: Uint2,
}

/// Syscall: query transaction blob size in bytes (kind 0x0624).
#[action_derive::action(kind = 0x0624, tx_min = 3, scope = CALL_ONLY, name = "TxBlobSize")]
pub struct TxBlobSize {
    /// 0-based blob index.
    pub idx: Uint1,
}

// ===== execute bodies =======================================================

/// Fungible serial semantics shared by `balance_fungible` and
/// `balance_table_check` (old `fungible_balance_of`): 0 and 4..=10 are hard
/// errors, 1 = HAC in exact zhu, 2 = satoshi, 3 = diamond count, above 10
/// is an asset lookup. Reads the composite balance record of the OLD
/// mainnet layout.
#[cfg(feature = "execute")]
fn fungible_balance_of(
    addr: &Address,
    serial: u64,
    ctx: &mut dyn Ledger,
) -> Ret<u64> {
    let balances = {
        let state = CoreState::wrap(ctx.layer());
        state.balance(addr)?.unwrap_or_default()
    };
    match serial {
        0 | 4..=10 => Err(sys::errf!(
            "fungible serial {} is not hac, sat, hacd, or an asset above 10",
            serial
        )),
        // 1 = HAC as exact zhu. Sub-zhu residue or a value above u64 aborts. Zero is 0.
        1 => Ok(balances.hacash.to_zhu_u64_exact()?),
        2 => Ok(balances.satoshi.uint()),
        // 3 = HACD count. The same number is not an asset through this ABI.
        3 => Ok(balances.diamond.uint()),
        _ => Ok(balances
            .assets
            .as_list()
            .iter()
            .find(|a| a.serial.uint() == serial)
            .map(|a| a.amount.uint())
            .unwrap_or(0)),
    }
}

/// Validate a sigset (old `sigset_validate_keys`): 1..=200 keys, each
/// privkey, not the zero address, not unknown-system, not duplicated.
#[cfg(feature = "execute")]
fn sigset_validate_keys(keys: &AddressW1) -> Ret<u8> {
    const SIGSET_MAX: usize = 200;
    let n = keys.length();
    if n == 0 || n > SIGSET_MAX {
        return Err(sys::errf!("sigset key count {} not in 1..={}", n, SIGSET_MAX));
    }
    let list = keys.as_list();
    for (i, addr) in list.iter().enumerate() {
        addr.must_privkey()?;
        if addr.as_ref() == &[0u8; Address::SIZE] {
            return Err(sys::errf!("sigset address cannot be the zero address"));
        }
        if addr.is_privkey_unknown() {
            return Err(sys::errf!(
                "sigset address {} is a system address with unknown private key",
                addr.to_readable()
            ));
        }
        if list[..i].contains(addr) {
            return Err(sys::errf!("sigset address {} is duplicated", addr.to_readable()));
        }
    }
    Ok(n as u8)
}

// -- pure env reads (execute works on the ledger alone; execute_in forwards
//    through the trait default) ----------------------------------------------

#[cfg(feature = "execute")]
impl ActionExec for EnvHeight {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        out(self, ctx.env().height.to_be_bytes().to_vec())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for TxMainAddr {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        out(self, ctx.env().tx.main.as_bytes().to_vec())
    }
}

// D10 (orchestrator): `base::tx_view::Env` carries `block_author`, so the
// old `ctx.env().block.author` downcast point (exec/action/envfunc.rs:147)
// runs for real: the 21 author bytes; an absent author (no block context /
// authorless chain) errors.

#[cfg(feature = "execute")]
impl ActionExec for BlockAuthorAddr {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        match ctx.env().block_author {
            Some(author) => out(self, author.as_bytes().to_vec()),
            None => Err(sys::errc(
                codes::UNSUPPORTED,
                "block author address needs the block environment of the execution engine",
            )),
        }
    }
}

#[cfg(feature = "execute")]
impl ActionExec for CheckSignature {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        // Consensus-visible: resolves through check_sign_data (mode
        // independent, spec §8.1), never the admission check.
        let ok = match ctx.check_sign_data(&self.addr) {
            Ok(()) => 1u8,
            Err(_) => 0u8,
        };
        out(self, vec![ok])
    }
}

#[cfg(feature = "execute")]
impl ActionExec for SigsetCount {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let n = sigset_validate_keys(&self.keys)?;
        let _ = n;
        let mut count = 0u8;
        for addr in self.keys.as_list() {
            if ctx.check_sign_data(addr).is_ok() {
                count += 1;
            }
        }
        out(self, vec![count])
    }
}

#[cfg(feature = "execute")]
impl ActionExec for SigsetAtLeast {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let n = sigset_validate_keys(&self.keys)?;
        let threshold = self.threshold.uint();
        if threshold == 0 || threshold as usize > n as usize {
            return Err(sys::errf!("sigset threshold {} not in 1..={}", threshold, n));
        }
        let mut count = 0u8;
        for addr in self.keys.as_list() {
            if ctx.check_sign_data(addr).is_ok() {
                count += 1;
            }
        }
        out(self, vec![u8::from(count >= threshold)])
    }
}

// -- HAC balance read --------------------------------------------------------

#[cfg(feature = "execute")]
impl ActionExec for BalanceCoin {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        // Old fixed ABI: [diamond u32 BE][satoshi u64 BE][hac amount bytes],
        // read from the composite balance record (old `BalanceCoin` body).
        let bls = {
            let state = CoreState::wrap(ctx.layer());
            state.balance(&self.addr)?.unwrap_or_default()
        };
        let dia = bls.diamond.uint();
        if dia > u32::MAX as u64 {
            return Err(sys::errf!(
                "address {} diamond count {} exceeds u32::MAX",
                self.addr.to_readable(),
                dia
            ));
        }
        let hac = bls.hacash;
        let mut res = Vec::with_capacity(12 + hac.size());
        res.extend_from_slice(&(dia as u32).to_be_bytes());
        res.extend_from_slice(&bls.satoshi.uint().to_be_bytes());
        res.extend_from_slice(&hac.encode());
        out(self, res)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for BalanceAsset {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let serial = self.serial.uint();
        if serial == 0 {
            return Err(sys::errf!("asset serial cannot be zero"));
        }
        // Old body: look the serial up in the composite asset segment only
        // (a reserved fungible serial 4..=10 reads 0 here, unlike
        // balance_fungible which hard-errors).
        let amt = {
            let state = CoreState::wrap(ctx.layer());
            state.balance(&self.addr)?.unwrap_or_default()
        }
        .assets
        .as_list()
        .iter()
        .find(|a| a.serial.uint() == serial)
        .map(|a| a.amount.uint())
        .unwrap_or(0);
        out(self, amt.to_be_bytes().to_vec())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for BalanceFungible {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let serial = self.serial.uint();
        if serial == 0 || (4..=10).contains(&serial) {
            return Err(sys::errf!(
                "fungible serial {} is not hac, sat, hacd, or an asset above 10",
                serial
            ));
        }
        let value = fungible_balance_of(&self.addr, serial, ctx)?;
        out(self, value.to_be_bytes().to_vec())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for BalanceFungibleBatch {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        const MAX_BATCH: usize = 32;
        let serials = self.serials.as_list();
        if serials.len() > MAX_BATCH {
            return Err(sys::errf!("fungible balance batch cannot exceed {} entries", MAX_BATCH));
        }
        // Keep the single-value syscall's hard-error semantics for every
        // serial, even when a later item is invalid.
        for serial in serials {
            if matches!(serial.uint(), 0 | 4..=10) {
                return Err(sys::errf!(
                    "fungible serial {} is not hac, sat, hacd, or an asset above 10",
                    serial.uint()
                ));
            }
        }
        let mut buf = Vec::with_capacity(1 + serials.len() * 8);
        buf.push(serials.len() as u8);
        for serial in serials {
            buf.extend_from_slice(&fungible_balance_of(&self.addr, serial.uint(), ctx)?.to_be_bytes());
        }
        out(self, buf)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for BalanceTableCheck {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        // Verdict is deferred: the loop never short-circuits, so every
        // entry's serial passes validation even when an earlier entry
        // already mismatches (old `BalanceTableCheck` body).
        let mut mismatch = false;
        for entry in self.table.as_list() {
            let serial = entry.serial.uint();
            let expected = entry.amount.uint();
            if fungible_balance_of(&self.addr, serial, ctx)? != expected {
                mismatch = true;
            }
        }
        out(self, vec![if mismatch { 0 } else { 1 }])
    }
}

// -- sibling-content reads (session-attached adapter) ------------------------

/// Sibling byte readers run in `execute_in` (the adapter lives on the
/// session); the ledger-only host path reports the missing adapter.
#[cfg(feature = "execute")]
struct LedgerSiblings {
    messages: Vec<Vec<u8>>,
    blobs: Vec<Vec<u8>>,
}

#[cfg(feature = "execute")]
impl SiblingActions for LedgerSiblings {
    fn messages(&self) -> Vec<&[u8]> {
        self.messages.iter().map(|m| m.as_slice()).collect()
    }
    fn blobs(&self) -> Vec<&[u8]> {
        self.blobs.iter().map(|b| b.as_slice()).collect()
    }
}

macro_rules! sibling_exec {
    ($ty:ty, |$this:ident, $siblings:ident| $body:expr) => {
        #[cfg(feature = "execute")]
        impl ActionExec for $ty {
            fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                let owned = LedgerSiblings {
                    messages: ctx.sibling_messages().ok_or_else(no_siblings)?,
                    blobs: ctx.sibling_blobs().ok_or_else(no_siblings)?,
                };
                let $this = self;
                let $siblings: &dyn SiblingActions = &owned;
                let ret: Vec<u8> = $body;
                out($this, ret)
            }

            fn execute_in(
                &self,
                session: &mut base::exec_session::ExecSession<'_, '_>,
            ) -> Ret<ActOut> {
                let $this = self;
                let $siblings: &dyn SiblingActions =
                    session.siblings().ok_or_else(no_siblings)?;
                let ret: Vec<u8> = $body;
                out($this, ret)
            }
        }
    };
}

sibling_exec!(TxMessage, |this, siblings| {
    let idx = this.idx.uint() as usize;
    let n = siblings.messages().len();
    if idx >= n {
        return Err(sys::errf!("transaction message index {} out of range", this.idx.uint()));
    }
    siblings.messages()[idx].to_vec()
});

sibling_exec!(TxMessageSingle, |this, siblings| {
    let mut it = siblings.messages().into_iter();
    let Some(message) = it.next() else {
        return Err(sys::errf!("transaction must contain exactly one message"));
    };
    if it.next().is_some() {
        return Err(sys::errf!("transaction must contain exactly one message"));
    }
    let _ = this;
    message.to_vec()
});

sibling_exec!(TxBlob, |this, siblings| {
    let idx = this.idx.uint() as usize;
    let start = this.start.uint() as usize;
    let end = this.end.uint() as usize;
    let blobs = siblings.blobs();
    if idx >= blobs.len() {
        return Err(sys::errf!("transaction blob index {} out of range", this.idx.uint()));
    }
    let data = blobs[idx];
    if start > end || end > data.len() {
        return Err(sys::errf!(
            "blob range [{}..{}] out of range for size {}",
            start,
            end,
            data.len()
        ));
    }
    data[start..end].to_vec()
});

sibling_exec!(TxBlobSize, |this, siblings| {
    let idx = this.idx.uint() as usize;
    let blobs = siblings.blobs();
    if idx >= blobs.len() {
        return Err(sys::errf!("transaction blob index {} out of range", this.idx.uint()));
    }
    let len = blobs[idx].len();
    if len > u16::MAX as usize {
        return Err(sys::errf!(
            "transaction blob {} size {} exceeds u16::MAX",
            this.idx.uint(),
            len
        ));
    }
    (len as u16).to_be_bytes().to_vec()
});

sibling_exec!(TxMessageNum, |_this, siblings| {
    let n = siblings.messages().len();
    if n > u8::MAX as usize {
        return Err(sys::errf!("message count exceeds u8"));
    }
    vec![n as u8]
});

sibling_exec!(TxBlobNum, |_this, siblings| {
    let n = siblings.blobs().len();
    if n > u8::MAX as usize {
        return Err(sys::errf!("blob count exceeds u8"));
    }
    vec![n as u8]
});

// -- store reads over the OLD mainnet core state (diamond store, smelt
//    tables, owned-name lists, asset metadata; old exec bodies verbatim) ---

#[cfg(feature = "execute")]
impl ActionExec for AssetMeta {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let serial = self.serial.uint();
        if serial == 0 {
            return Err(sys::errf!("asset serial cannot be zero"));
        }
        // Canonical fixed layout (30 bytes): `[decimal u8][supply u64 BE]
        // [issuer raw21]`. Frozen consensus ABI: fields are never
        // reordered/widened/removed.
        let meta = {
            let state = CoreState::wrap(ctx.layer());
            match state.asset(&self.serial)? {
                Some(m) => m,
                None => return Err(sys::errf!("asset serial {} not found", serial)),
            }
        };
        let mut res = Vec::with_capacity(30);
        res.push(meta.decimal.uint() as u8);
        res.extend_from_slice(&meta.supply.uint().to_be_bytes());
        res.extend_from_slice(meta.issuer.as_ref());
        out(self, res)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscNum {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let diaobj = {
            let state = CoreState::wrap(ctx.layer());
            match state.diamond(&self.diamond)? {
                Some(d) => d,
                None => return Err(sys::errf!("diamond {} not found", self.diamond.to_readable())),
            }
        };
        let num = diaobj.inscripts.length();
        if num > u8::MAX as usize {
            return Err(sys::errf!(
                "diamond {} inscripts number invalid",
                self.diamond.to_readable()
            ));
        }
        out(self, vec![num as u8])
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscGet {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let diaobj = {
            let state = CoreState::wrap(ctx.layer());
            match state.diamond(&self.diamond)? {
                Some(d) => d,
                None => return Err(sys::errf!("diamond {} not found", self.diamond.to_readable())),
            }
        };
        let num = diaobj.inscripts.length();
        let idx = self.inscidx.uint() as usize;
        if idx >= num {
            return Err(sys::errf!(
                "diamond {} inscripts number overflow",
                self.diamond.to_readable()
            ));
        }
        out(self, diaobj.inscripts.as_list()[idx].content.to_vec())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdNameList {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        const DNM_SZ: usize = DiamondName::SIZE;
        let owned = {
            let state = CoreState::wrap(ctx.layer());
            state.diamond_owned(&self.addr)?.unwrap_or_default()
        };
        let names = owned.names.as_ref();
        if names.len() % DNM_SZ != 0 {
            return Err(sys::errf!(
                "address {} diamond names length {} invalid",
                self.addr.to_readable(),
                names.len()
            ));
        }
        let limit = self.limit.uint() as usize;
        if limit > 200 {
            return Err(sys::errf!("limit {} cannot exceed 200", limit));
        }
        if limit == 0 {
            return out(self, vec![]);
        }
        let page = self.page.uint() as usize;
        let unit = limit * DNM_SZ;
        let start = page.saturating_mul(unit);
        if start >= names.len() {
            return out(self, vec![]);
        }
        let end = start.saturating_add(unit).min(names.len());
        out(self, names[start..end].to_vec())
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdOwnerAddrs {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let num = self.diamonds.check()?;
        if num > 50 {
            return Err(sys::errf!("diamond list length {} cannot exceed 50", num));
        }
        let mut res = Vec::with_capacity(num * Address::SIZE);
        for dian in self.diamonds.as_list() {
            let diaobj = {
                let state = CoreState::wrap(ctx.layer());
                match state.diamond(dian)? {
                    Some(d) => d,
                    None => return Err(sys::errf!("diamond {} not found", dian.to_readable())),
                }
            };
            res.extend_from_slice(diaobj.address.as_ref());
        }
        out(self, res)
    }
}

/// One diamond's appraisal fields. `number` is the `DiamondNumber`
/// zero-extended to u64 (old `HacdSmeltFields`).
#[cfg(feature = "execute")]
struct HacdSmeltFields {
    number: u64,
    visual: [u8; 10],
    life: [u8; 32],
}

#[cfg(feature = "execute")]
fn load_hacd_smelt_fields(
    state: &CoreState<'_>,
    name: &DiamondName,
) -> Ret<HacdSmeltFields> {
    let Some(smelt) = state.diamond_smelt(name)? else {
        return Err(sys::errf!("diamond {} smelt not found", name.to_readable()));
    };
    let visual = field::diamond_visual_gene(name, &smelt.life_gene);
    let mut life = [0u8; 32];
    life.copy_from_slice(smelt.life_gene.as_ref());
    let mut visual_bytes = [0u8; 10];
    visual_bytes.copy_from_slice(visual.as_ref());
    Ok(HacdSmeltFields {
        number: u64::from(smelt.number.uint()),
        visual: visual_bytes,
        life,
    })
}

#[cfg(feature = "execute")]
fn each_smelt(
    state: &CoreState<'_>,
    diamonds: &DiamondNameListMax200,
) -> Ret<Vec<HacdSmeltFields>> {
    let _n = diamonds.check()?;
    let mut out = Vec::with_capacity(diamonds.length());
    for name in diamonds.as_list() {
        out.push(load_hacd_smelt_fields(state, name)?);
    }
    Ok(out)
}

#[cfg(feature = "execute")]
impl ActionExec for HacdSmelt {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let state = CoreState::wrap(ctx.layer());
        let rows = each_smelt(&state, &self.diamonds)?;
        let mut res = Vec::with_capacity(rows.len() * (8 + 10 + 32));
        for row in rows {
            res.extend_from_slice(&row.number.to_be_bytes());
            res.extend_from_slice(&row.visual);
            res.extend_from_slice(&row.life);
        }
        out(self, res)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdNumberBatch {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let state = CoreState::wrap(ctx.layer());
        let rows = each_smelt(&state, &self.diamonds)?;
        let mut res = Vec::with_capacity(rows.len() * 8);
        for row in rows {
            res.extend_from_slice(&row.number.to_be_bytes());
        }
        out(self, res)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdVisualGeneBatch {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let state = CoreState::wrap(ctx.layer());
        let rows = each_smelt(&state, &self.diamonds)?;
        let mut res = Vec::with_capacity(rows.len() * 10);
        for row in rows {
            res.extend_from_slice(&row.visual);
        }
        out(self, res)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdLifeGeneBatch {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        let state = CoreState::wrap(ctx.layer());
        let rows = each_smelt(&state, &self.diamonds)?;
        let mut res = Vec::with_capacity(rows.len() * 32);
        for row in rows {
            res.extend_from_slice(&row.life);
        }
        out(self, res)
    }
}

#[cfg(test)]
mod tests {
    use base::ActScope;
    use super::*;
    #[cfg(not(feature = "execute"))]
    use field::Encode as _;
    use field::Decode as _;

    fn privkey_addr(n: u8) -> Address {
        let mut bytes = [0u8; Address::SIZE];
        bytes[1] = n;
        Address::from(bytes)
    }

    /// Kinds and scopes of the whole syscall family (old codec facts).
    #[test]
    fn kinds_and_scopes() {
        assert_eq!(EnvHeight::KIND, 0x0701);
        assert_eq!(TxMessage::KIND, 0x0621);
        assert_eq!(TxBlobSize::KIND, 0x0624);
        assert_eq!(SigsetCount::KIND, 0x060A);
        assert_eq!(SigsetAtLeast::KIND, 0x060B);
        assert_eq!(HacdSmelt::KIND, 0x0615);
        assert_eq!(BalanceCoin::SCOPE, ActScope::CALL_ONLY);
        assert_eq!(EnvHeight::SCOPE, ActScope::CALL_ONLY);
        assert_eq!(BalanceCoin::MIN_TX_TYPE, 3);
        // CALL_ONLY never admits at top level (precheck rejects the tx).
        assert!(!BalanceCoin::SCOPE.allows(base::ExecFrom::Top));
        assert!(BalanceCoin::SCOPE.allows(base::ExecFrom::Call));
    }

    /// Wire roundtrips incl. the n-key address list sizing (old tests).
    #[test]
    fn sigset_wire_roundtrips() {
        let one = AddressW1::from(vec![privkey_addr(1)]).unwrap();
        let count = SigsetCount { keys: one.clone() };
        let wire = count.encode();
        assert_eq!(count.size(), wire.len());
        let (decoded, used) = SigsetCount::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.encode(), wire);

        let at_least = SigsetAtLeast { keys: one, threshold: Uint1::from(1) };
        let wire = at_least.encode();
        let (decoded, used) = SigsetAtLeast::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.threshold.uint(), 1);

        let n200 = AddressW1::from((1u8..=200).map(privkey_addr).collect()).unwrap();
        assert_eq!(n200.encode().len(), 1 + 21 * 200);
        let count200 = SigsetCount { keys: n200 };
        assert_eq!(count200.size(), 2 + 4201);

        // Malformed bodies fail decode.
        let mut truncated = SigsetCount::KIND.to_be_bytes().to_vec();
        truncated.push(1);
        assert!(SigsetCount::decode(&truncated).is_err());
    }

    /// BalanceTableCheck wire layout: kind(2) + addr(21) + count(1) + rows.
    #[test]
    fn balance_table_check_wire() {
        let action = BalanceTableCheck {
            addr: privkey_addr(1),
            table: AssetAmtW1::from(
                vec![
                    field::AssetAmt { serial: Fold64::from(1).unwrap(), amount: Fold64::from(100).unwrap() },
                    field::AssetAmt { serial: Fold64::from(11).unwrap(), amount: Fold64::from(7).unwrap() },
                ],
            )
            .unwrap(),
        };
        let wire = action.encode();
        // Fold64 is variable-length in the ported field: 1 byte for values
        // < 256, so each row contributes serial + amount = 2 bytes; the
        // list itself adds a 1-byte length prefix.
        let row_size = 2 * Fold64::from(1).unwrap().size();
        assert_eq!(wire.len(), 2 + 21 + 1 + 1 + 2 * row_size);
        let (decoded, used) = BalanceTableCheck::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.table.length(), 2);
    }
}

/// Execution legs (feature `execute`): the composite balance reads, the
/// asset metadata and the HACD store views, against the OLD mainnet state
/// layout.
#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::{asset_add, CoreState, DIAMOND_STATUS_NORMAL, hac_add, hacd_add};
    use field::{
        AssetSmelt, BlockHeight, BytesW1, DiamondSmelt, DiamondSto, Fixed8, Fold64, Inscripts,
    };

    fn privkey(n: u8) -> Address {
        let mut b = [0u8; Address::SIZE];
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

    fn ctx_with_params() -> TestContext<'static> {
        let mut ctx = TestContext::new();
        let mut table = base::params::ParamTable::new();
        table.put(crate::params::ProtocolParams::default()).unwrap();
        ctx.params = table;
        ctx
    }

    fn ret_of<A: ActionExec>(action: &A, ctx: &mut TestContext<'static>) -> Vec<u8> {
        action.execute(ctx).unwrap().ret
    }

    fn seeded_ctx(hac_zhu: u64, sat: u64, diamonds: u64, assets: &[(u64, u64)]) -> TestContext<'static> {
        let mut ctx = ctx_with_params();
        let addr = privkey(7);
        hac_add(ctx.layer(), &addr, &field::Amount::zhu(hac_zhu)).unwrap();
        {
            let mut state = CoreState::wrap(ctx.layer());
            let mut bal = state.balance(&addr).unwrap().unwrap_or_default();
            bal.satoshi = field::SatoshiAuto::from_satoshi(&field::Satoshi::from(sat)).unwrap();
            bal.diamond = field::DiamondNumberAuto::from_diamond(&field::DiamondNumber::from(diamonds as u32));
            state.balance_set(&addr, &bal);
        }
        for (serial, amount) in assets {
            asset_add(
                ctx.layer(),
                &addr,
                &field::AssetAmt {
                    serial: Fold64::from(*serial).unwrap(),
                    amount: Fold64::from(*amount).unwrap(),
                },
            )
            .unwrap();
        }
        ctx
    }

    /// BalanceCoin keeps the old fixed ABI [dia u32][sat u64][hac] and the
    /// u32 diamond-cap error.
    #[test]
    fn balance_coin_abi_and_cap() {
        let addr = privkey(7);
        let mut ctx = seeded_ctx(100, 500, 3, &[]);
        let ret = ret_of(&BalanceCoin { addr }, &mut ctx);
        assert_eq!(&ret[0..4], &3u32.to_be_bytes());
        assert_eq!(&ret[4..12], &500u64.to_be_bytes());
        let (hac, used) = <field::Amount as field::Decode>::decode(&ret[12..]).unwrap();
        assert_eq!(used, ret.len() - 12);
        assert_eq!(hac, field::Amount::zhu(100));

        // A diamond count above u32::MAX is a fault (old text); the cap is
        // unreachable through the legs (DiamondNumberAuto decodes only
        // in-range counts), so the record-image guard stays code-pinned
        // and the happy path is what runs here.
        let addr = privkey(8);
        hacd_add(ctx.layer(), &addr, &field::DiamondNumber::from(4_000)).unwrap();
        let ret = BalanceCoin { addr }.execute(&mut ctx).unwrap().ret;
        assert_eq!(&ret[0..4], &4_000u32.to_be_bytes());
    }

    /// BalanceFungible serials: 1 exact zhu, 2 sat, 3 dia, >10 asset atoms
    /// (absent = 0), reserved serials hard-error. Sub-zhu HAC residue is a
    /// hard error, not a truncation.
    #[test]
    fn balance_fungible_serials() {
        let addr = privkey(7);
        let mut ctx = seeded_ctx(100, 500, 3, &[(11, 7)]);
        let q = |serial: u64, ctx: &mut TestContext<'static>| -> Ret<ActOut> {
            BalanceFungible {
                addr,
                serial: Fold64::from(serial).unwrap(),
            }
            .execute(ctx)
        };
        assert_eq!(q(1, &mut ctx).unwrap().ret, 100u64.to_be_bytes());
        assert_eq!(q(2, &mut ctx).unwrap().ret, 500u64.to_be_bytes());
        assert_eq!(q(3, &mut ctx).unwrap().ret, 3u64.to_be_bytes());
        assert_eq!(q(11, &mut ctx).unwrap().ret, 7u64.to_be_bytes());
        // An absent asset reads 0.
        assert_eq!(q(12, &mut ctx).unwrap().ret, 0u64.to_be_bytes());
        for serial in [0u64, 4, 5, 6, 7, 8, 9, 10] {
            let e = q(serial, &mut ctx).unwrap_err();
            assert!(
                e.msg.contains("is not hac, sat, hacd, or an asset above 10"),
                "serial {serial}: {}",
                e.msg
            );
        }

        // Sub-zhu residue is a hard error (old to_zhu_u64_exact): the
        // balance record is written in the dusty image directly.
        let dusty = privkey(9);
        {
            let mut state = CoreState::wrap(ctx.layer());
            state.balance_set(
                &dusty,
                &field::Balance {
                    hacash: field::Amount::coin_u128(7, 239),
                    ..Default::default()
                },
            );
        }
        let e = BalanceFungible {
            addr: dusty,
            serial: Fold64::from(1).unwrap(),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert!(e.msg.contains("precision below unit 240"), "{}", e.msg);
    }

    /// BalanceAsset reads only the asset segment (reserved serials read 0).
    #[test]
    fn balance_asset_reads_the_asset_segment() {
        let addr = privkey(7);
        let mut ctx = seeded_ctx(100, 500, 3, &[(11, 7)]);
        let ret = ret_of(
            &BalanceAsset {
                addr,
                serial: Fold64::from(11).unwrap(),
            },
            &mut ctx,
        );
        assert_eq!(ret, 7u64.to_be_bytes());
        let ret = ret_of(
            &BalanceAsset {
                addr,
                serial: Fold64::from(5).unwrap(),
            },
            &mut ctx,
        );
        assert_eq!(ret, 0u64.to_be_bytes(), "reserved serial reads 0, no error");
        let e = BalanceAsset {
            addr,
            serial: Fold64::from(0).unwrap(),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert_eq!(e.msg, "asset serial cannot be zero");
    }

    /// BalanceFungibleBatch keeps order and the count prefix; a hard error
    /// on ANY serial wins.
    #[test]
    fn balance_fungible_batch_order_and_errors() {
        let addr = privkey(7);
        let mut ctx = seeded_ctx(100, 500, 3, &[(11, 7)]);
        let action = BalanceFungibleBatch {
            addr,
            serials: ListW1::from(vec![
                Fold64::from(1).unwrap(),
                Fold64::from(2).unwrap(),
                Fold64::from(11).unwrap(),
            ])
            .unwrap(),
        };
        let ret = ret_of(&action, &mut ctx);
        let mut expect = vec![3u8];
        expect.extend_from_slice(&100u64.to_be_bytes());
        expect.extend_from_slice(&500u64.to_be_bytes());
        expect.extend_from_slice(&7u64.to_be_bytes());
        assert_eq!(ret, expect);

        // A reserved serial anywhere is a hard error.
        let bad = BalanceFungibleBatch {
            addr,
            serials: ListW1::from(vec![Fold64::from(1).unwrap(), Fold64::from(6).unwrap()]).unwrap(),
        };
        let e = bad.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("is not hac, sat"), "{}", e.msg);
        // Over the batch cap.
        let many = BalanceFungibleBatch {
            addr,
            serials: ListW1::from((0..33).map(|_| Fold64::from(1).unwrap()).collect::<Vec<_>>())
                .unwrap(),
        };
        let e = many.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("cannot exceed 32"), "{}", e.msg);
    }

    /// BalanceTableCheck: deferred verdict (mismatch answers 0, a hard
    /// error anywhere wins, absent serials match literal 0).
    #[test]
    fn balance_table_check_verdict_laws() {
        let addr = privkey(7);
        let mut ctx = seeded_ctx(100, 500, 3, &[(11, 7)]);
        let run = |entries: &[(u64, u64)], ctx: &mut TestContext<'static>| -> Ret<ActOut> {
            let table = AssetAmtW1::from(
                entries
                    .iter()
                    .map(|(s, v)| field::AssetAmt {
                        serial: Fold64::from(*s).unwrap(),
                        amount: Fold64::from(*v).unwrap(),
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            BalanceTableCheck { addr, table }.execute(ctx)
        };
        assert_eq!(run(&[(1, 100), (2, 500), (11, 7)], &mut ctx).unwrap().ret, vec![1]);
        assert_eq!(run(&[(1, 999)], &mut ctx).unwrap().ret, vec![0]);
        assert_eq!(run(&[(99, 0)], &mut ctx).unwrap().ret, vec![1]);
        // Mismatch first, reserved serial after: the hard error wins.
        assert!(run(&[(1, 999), (4, 0)], &mut ctx).is_err());
        assert!(run(&[(4, 0), (1, 999)], &mut ctx).is_err());
    }

    /// AssetMeta: the frozen 30-byte layout [decimal u8][supply u64][issuer 21].
    #[test]
    fn asset_meta_frozen_layout() {
        let issuer = privkey(4);
        let mut ctx = ctx_with_params();
        {
            let mut state = CoreState::wrap(ctx.layer());
            state.asset_set(
                &Fold64::from(11).unwrap(),
                &AssetSmelt {
                    serial: Fold64::from(11).unwrap(),
                    supply: Fold64::from(1_000_000).unwrap(),
                    decimal: field::Uint1::from(8),
                    issuer,
                    ticket: BytesW1::default(),
                    name: BytesW1::default(),
                },
            );
        }
        let ret = ret_of(
            &AssetMeta {
                serial: Fold64::from(11).unwrap(),
            },
            &mut ctx,
        );
        assert_eq!(ret.len(), 30);
        assert_eq!(ret[0], 8);
        assert_eq!(&ret[1..9], &1_000_000u64.to_be_bytes());
        assert_eq!(&ret[9..], issuer.as_ref());
        let e = AssetMeta {
            serial: Fold64::from(12).unwrap(),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert_eq!(e.msg, "asset serial 12 not found");
    }

    /// HACD store views: inscriptions, owner addresses (≤ 50 cap), the
    /// owned-name paging, and the smelt batch layout.
    #[test]
    fn hacd_store_views() {
        let owner = privkey(2);
        let mut ctx = ctx_with_params();
        {
            let mut state = CoreState::wrap(ctx.layer());
            let name = hacd_name(1);
            let mut inscripts = Inscripts::default();
            inscripts
                .push(field::DiamondInscript {
                    engraved_type: field::Uint1::from(1),
                    content: BytesW1::from(b"hello".to_vec()).unwrap(),
                })
                .unwrap();
            state.diamond_set(
                &name,
                &DiamondSto {
                    status: DIAMOND_STATUS_NORMAL,
                    address: owner,
                    prev_engraved_height: BlockHeight::from(0),
                    inscripts,
                },
            );
            state.diamond_set(
                &hacd_name(2),
                &DiamondSto {
                    status: DIAMOND_STATUS_NORMAL,
                    address: privkey(3),
                    prev_engraved_height: BlockHeight::from(0),
                    inscripts: Inscripts::default(),
                },
            );
            let mut life = [0u8; 32];
            life[31] = 0xAB;
            state.diamond_smelt_set(
                &hacd_name(1),
                &DiamondSmelt {
                    diamond: hacd_name(1),
                    number: field::DiamondNumber::from(0x010203),
                    born_height: BlockHeight::from(0),
                    born_hash: field::Hash::default(),
                    prev_hash: field::Hash::default(),
                    miner_address: Address::default(),
                    bid_fee: field::Amount::zero(),
                    nonce: Fixed8::default(),
                    average_bid_burn: field::Uint2::from(0),
                    life_gene: field::Hash::from(life),
                },
            );
            let mut owned = field::DiamondOwnedForm::default();
            for i in 0..5 {
                owned.push_one(&hacd_name(i)).unwrap();
            }
            state.diamond_owned_set(&owner, &owned);
        }

        // Inscription count + content.
        let ret = ret_of(&HacdInscNum { diamond: hacd_name(1) }, &mut ctx);
        assert_eq!(ret, vec![1]);
        let ret = ret_of(
            &HacdInscGet {
                diamond: hacd_name(1),
                inscidx: field::Uint1::from(0),
            },
            &mut ctx,
        );
        assert_eq!(ret, b"hello");
        let e = HacdInscGet {
            diamond: hacd_name(1),
            inscidx: field::Uint1::from(1),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert!(e.msg.contains("inscripts number overflow"), "{}", e.msg);
        let e = HacdInscNum {
            diamond: hacd_name(9),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert!(e.msg.contains("not found"), "{}", e.msg);

        // Owner addresses: input order, 50 cap.
        let list = DiamondNameListMax200::from(vec![hacd_name(1), hacd_name(2)]).unwrap();
        let ret = ret_of(&HacdOwnerAddrs { diamonds: list }, &mut ctx);
        assert_eq!(&ret[..21], owner.as_ref());
        assert_eq!(&ret[21..], privkey(3).as_ref());
        let many = DiamondNameListMax200::from((0..51).map(hacd_name).collect::<Vec<_>>()).unwrap();
        let e = HacdOwnerAddrs { diamonds: many }.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("cannot exceed 50"), "{}", e.msg);

        // Name list paging: 5 names, page 1 limit 2 = names 2..4.
        let ret = ret_of(
            &HacdNameList {
                addr: owner,
                page: field::DiamondNumber::from(1),
                limit: field::DiamondNumber::from(2),
            },
            &mut ctx,
        );
        assert_eq!(ret.len(), 2 * DiamondName::SIZE);
        assert_eq!(&ret[..6], hacd_name(2).as_ref());
        assert_eq!(&ret[6..], hacd_name(3).as_ref());
        // Beyond the end: empty.
        let ret = ret_of(
            &HacdNameList {
                addr: owner,
                page: field::DiamondNumber::from(3),
                limit: field::DiamondNumber::from(2),
            },
            &mut ctx,
        );
        assert!(ret.is_empty());
        let e = HacdNameList {
            addr: owner,
            page: field::DiamondNumber::from(0),
            limit: field::DiamondNumber::from(201),
        }
        .execute(&mut ctx)
        .unwrap_err();
        assert_eq!(e.msg, "limit 201 cannot exceed 200");

        // Smelt batch: number u64 BE || visual 10 || life 32 per entry.
        let list = DiamondNameListMax200::from(vec![hacd_name(1)]).unwrap();
        let ret = ret_of(&HacdNumberBatch { diamonds: list.clone() }, &mut ctx);
        assert_eq!(ret, 0x010203u64.to_be_bytes());
        let ret = ret_of(&HacdSmelt { diamonds: list.clone() }, &mut ctx);
        assert_eq!(ret.len(), 50);
        assert_eq!(&ret[..8], &0x010203u64.to_be_bytes());
        assert_eq!(ret[18 + 31], 0xAB, "smelt row = number||visual||life");
        let ret = ret_of(&HacdVisualGeneBatch { diamonds: list.clone() }, &mut ctx);
        assert_eq!(ret.len(), 10);
        let ret = ret_of(&HacdLifeGeneBatch { diamonds: list }, &mut ctx);
        assert_eq!(ret[31], 0xAB);
        let missing = DiamondNameListMax200::from(vec![hacd_name(8)]).unwrap();
        let e = HacdSmelt { diamonds: missing }.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("smelt not found"), "{}", e.msg);
    }

    /// hacd_add seeds counts the same way the mint does (a helper pin).
    #[test]
    fn hacd_count_seed_matches_balance_segment() {
        let addr = privkey(6);
        let mut ctx = ctx_with_params();
        hacd_add(ctx.layer(), &addr, &field::DiamondNumber::from(5)).unwrap();
        let state = CoreState::wrap(ctx.layer());
        assert_eq!(state.balance(&addr).unwrap().unwrap().diamond.uint(), 5);
    }

    /// Satoshi segment wire shape pin.
    #[test]
    fn satoshi_wire_shape_pin() {
        let s = field::SatoshiAuto::from_satoshi(&field::Satoshi::from(500)).unwrap();
        assert_eq!(s.uint(), 500);
    }
}
