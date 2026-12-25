//! Core chain data types (CORE-TYPES spec §5/§6/§7/§9): the transaction and
//! block layer, rewritten on top of the ported `field` codecs and c4's
//! action/runtime layer (ActionConf, ExecSession, BlockHashFn).
//!
//! Everything here is handwritten generic code over `A` (the leaf's
//! macro-generated closed action enum, used through the
//! [`ActionConf`](crate::action::ActionConf) trait) and `T0` (the chain's
//! type-0 prelude body; protocol ships `DefaultPreludeTx`, mainnet mint
//! ships `CoinbaseTx`). There is NO dyn action and NO boxed transaction:
//! the leaf aliases these generics into concrete types (spec §1).
//!
//! # Layout (inline `pub mod` scopes for file organization)
//!
//! * [`header`] — [`BlockHeader`] and the 89-byte intro image (spec §7.3).
//! * [`tx`] — [`Transaction`] / [`StandardTx`], the `TxProtocol`/`TxSign`/
//!   `TxExec` trait set (spec §5.4), hash mirrors (spec §7.1), signature
//!   rules (spec §7.2 / old codec/tx.rs), fee purity and [`TxBuilder`].
//! * [`merkle`] — merkle root math (spec §7.4, old codec/block.rs:277-331).
//! * [`pkg`] — the Pkg/Ref family and the object-safe view traits
//!   (`TxPkgView` / `BlockView` / `BlockPkgView`, pinned contract #6).
//! * [`block`] — [`Block`], block decode (spec §9.1) and [`BlockBuilder`].
//!
//! Every name is re-exported at the module root so callers keep writing
//! `base::types::TxRef` etc. (spec §12: this module owns the whole family).
//!
//! # Object safety of the views
//!
//! The three view traits carry no associated types on purpose: base state
//! ([`crate::state::chunk`]) and consensus ([`crate::consensus`]) consume
//! `Arc<dyn BlockView>` / `&dyn TxPkgView` / `Arc<dyn BlockPkgView>` as
//! trait objects (kit's `ConsensusParts` holds five `Arc<dyn ...>`).
//! Typed transaction access stays on the concrete `Block<A, T0>`; the view
//! exposes the merkle-ordered tx identity list instead.

use std::sync::Arc;

use field::{
    AddrOrList, Address, Amount, Decode, Encode, Fixed16, Hash, Reader, Sign, SignW2, Timestamp,
    Uint1, Uint2, Uint4, UNIT_SHUO,
};
use sys::{codes, errc, errf, Account, Bytes, Ret, Rerr};

use crate::action::ActionConf;
use crate::registry::BlockHashFn;

#[cfg(feature = "execute")]
use crate::exec_session::ExecSession;

pub use block::{decode_block_prefix, Block, BlockBuilder};
pub use header::{BlockHeader, BLOCK_INTRO_SIZE};
pub use merkle::{
    calculate_mrkl_prelude_modify, calculate_mrkl_prelude_update, calculate_mrklroot,
};
pub use pkg::{
    BlockPkg, BlockPkgView, BlockRef, BlockView, SealedStandardTx, TransactionView, TxPkg,
    TxPkgView, TxRef,
};
pub use tx::{
    insert_sign, sign_hash_for, sign_address, verify_one_sign, MempoolPolicy, StandardTx,
    Transaction, TxBuilder, TxProtocol, TxSign, REQUIRED_SIGNERS_KIND, TX_TYPE_1, TX_TYPE_2,
    TX_TYPE_3, TX_TYPE_PRELUDE,
};
#[cfg(feature = "execute")]
pub use tx::TxExec;

/// Fixed header image size in bytes (spec §7.3): version(1) + height(5) +
/// timestamp(5) + prev hash(32) + mrkl root(32) + tx count(4) + nonce(4) +
/// difficulty(4) + witness stage(2).
const _: () = assert!(BLOCK_INTRO_SIZE == 89);

pub mod header {
    //! Block header (spec §6/§7.3): the mainnet-intro widths, encoded and
    //! decoded in field order so a re-encoded intro equals the original
    //! bytes (all fields carry range checks through their fixed-width
    //! codecs, so the block hash never depends on the read buffer).

    use super::*;

    /// Fixed intro size: 1 + 5 + 5 + 32 + 32 + 4 + 4 + 4 + 2 = 89 bytes.
    pub const BLOCK_INTRO_SIZE: usize = 89;

    /// The only legal wire version of the intro (spec §6: `version != 1`
    /// is rejected on decode; blocks always encode version 1).
    pub const BLOCK_VERSION: u8 = 1;

    /// Block header with mainnet wire widths (spec §6). `nonce` and
    /// `difficulty` are plain u32 fields: PoW consensus reads them, every
    /// other consensus ignores them. `witness_stage` is never interpreted
    /// and is written back verbatim (mainnet blocks carry `[0, 0]`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BlockHeader {
        /// Wire version; always [`BLOCK_VERSION`].
        pub version: u8,
        /// Block height. Wire: `Uint5` (5-byte big-endian).
        pub height: u64,
        /// Producer-chosen timestamp, validated by consensus only.
        /// Wire: `Uint5`.
        pub timestamp: Timestamp,
        /// Hash of the parent block.
        pub prev_hash: Hash,
        /// Merkle root over the tx `hash_with_fee()` leaves (spec §7.4).
        pub mrkl_root: Hash,
        /// Transaction count carried by the block. Wire: `Uint4`.
        pub tx_count: u32,
        /// Opaque consensus slot (PoW nonce). Wire: `Uint4`.
        pub nonce: u32,
        /// Opaque consensus slot (PoW difficulty). Wire: `Uint4`.
        pub difficulty: u32,
        /// Two reserved bytes; decoded and written back verbatim (spec §6).
        pub witness_stage: [u8; 2],
    }

    impl Default for BlockHeader {
        fn default() -> Self {
            BlockHeader {
                version: BLOCK_VERSION,
                height: 0,
                timestamp: Timestamp::default(),
                prev_hash: Hash::default(),
                mrkl_root: Hash::default(),
                tx_count: 0,
                nonce: 0,
                difficulty: 0,
                witness_stage: [0, 0],
            }
        }
    }

    impl BlockHeader {
        /// Intro header size (89).
        pub const INTRO_SIZE: usize = BLOCK_INTRO_SIZE;

        /// Encode the 89-byte fixed intro image in field order (spec §7.3).
        pub fn encode_intro(&self) -> [u8; BLOCK_INTRO_SIZE] {
            let mut out = Vec::with_capacity(BLOCK_INTRO_SIZE);
            self.encode_intro_to(&mut out);
            out.try_into().expect("intro encode is exactly 89 bytes")
        }

        /// Append the intro image to `out`.
        pub fn encode_intro_to(&self, out: &mut Vec<u8>) {
            Uint1::from(self.version).encode_to(out);
            Uint5Wire(self.height).encode_to(out);
            self.timestamp.encode_to(out);
            self.prev_hash.encode_to(out);
            self.mrkl_root.encode_to(out);
            Uint4Wire(self.tx_count).encode_to(out);
            Uint4Wire(self.nonce).encode_to(out);
            Uint4Wire(self.difficulty).encode_to(out);
            Fixed2Wire(self.witness_stage).encode_to(out);
        }

        /// Read the intro fields from the front of `buf`. `version != 1`
        /// is rejected; a short buffer is an `invalid_format` error.
        /// Returns the header and the consumed length (always 89).
        pub fn read_intro(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let version: Uint1 = r.read()?;
            let version = version.uint();
            if version != BLOCK_VERSION {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("block version {} not supported", version),
                ));
            }
            let height = Uint5Wire::read(&mut r)?;
            let timestamp: Timestamp = r.read()?;
            let prev_hash: Hash = r.read()?;
            let mrkl_root: Hash = r.read()?;
            let tx_count = Uint4Wire::read(&mut r)?;
            let nonce = Uint4Wire::read(&mut r)?;
            let difficulty = Uint4Wire::read(&mut r)?;
            let witness_stage = Fixed2Wire::read(&mut r)?;
            let header = BlockHeader {
                version,
                height,
                timestamp,
                prev_hash,
                mrkl_root,
                tx_count,
                nonce,
                difficulty,
                witness_stage,
            };
            Ok((header, r.used()))
        }

        /// Decode an intro from exactly 89 bytes (single-intro form; any
        /// trailing or missing byte is an error, matching the old
        /// `BlockV1::decode_intro`).
        pub fn decode_intro(buf: &[u8]) -> Ret<Self> {
            let (header, used) = Self::read_intro(buf)?;
            if used != buf.len() {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!(
                        "block intro length mismatch: consumed {} but payload length is {}",
                        used,
                        buf.len()
                    ),
                ));
            }
            Ok(header)
        }
    }

    impl Encode for BlockHeader {
        fn size(&self) -> usize {
            BLOCK_INTRO_SIZE
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            self.encode_intro_to(out);
        }
    }

    impl Decode for BlockHeader {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            Self::read_intro(buf)
        }
    }

    /// u64 written as a 5-byte big-endian `Uint5` (range-checked on decode:
    /// a value above `2^40 - 1` never round-trips, spec §7.3).
    struct Uint5Wire(u64);

    impl Uint5Wire {
        fn read(r: &mut Reader<'_>) -> Ret<u64> {
            let raw: field::Uint5 = r.read()?;
            Ok(raw.uint())
        }
    }

    impl Encode for Uint5Wire {
        fn size(&self) -> usize {
            5
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint5::from(self.0).encode_to(out);
        }
    }

    /// u32 written as a 4-byte big-endian `Uint4`.
    struct Uint4Wire(u32);

    impl Uint4Wire {
        fn read(r: &mut Reader<'_>) -> Ret<u32> {
            let raw: field::Uint4 = r.read()?;
            Ok(raw.uint())
        }
    }

    impl Encode for Uint4Wire {
        fn size(&self) -> usize {
            4
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint4::from(self.0).encode_to(out);
        }
    }

    /// `[u8; 2]` written verbatim (`Fixed2`, the old `witness_stage`).
    struct Fixed2Wire([u8; 2]);

    impl Fixed2Wire {
        fn read(r: &mut Reader<'_>) -> Ret<[u8; 2]> {
            let raw: field::Fixed2 = r.read()?;
            Ok(raw.into_array())
        }
    }

    impl Encode for Fixed2Wire {
        fn size(&self) -> usize {
            2
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Fixed2::from(self.0).encode_to(out);
        }
    }
}

pub mod merkle {
    //! Merkle root math (spec §7.4): leaves are the tx `hash_with_fee()`
    //! values in block order; each layer merges pairwise with
    //! sha3-256(left || right), an odd tail merges with itself, and the
    //! empty list is the zero hash. Ported from old codec/block.rs:277-331.

    use super::*;

    /// One merge layer: `sha3(left || right)`, odd last element merged
    /// with itself.
    fn mrkl_merge(list: &[Hash]) -> Vec<Hash> {
        let mut res = Vec::with_capacity(list.len().div_ceil(2));
        let mut i = 0usize;
        while i < list.len() {
            let lh = &list[i];
            let rh = if i + 1 < list.len() { &list[i + 1] } else { lh };
            let mut pair = Vec::with_capacity(lh.size() + rh.size());
            pair.extend_from_slice(lh.as_ref());
            pair.extend_from_slice(rh.as_ref());
            res.push(Hash::from(sys::calculate_hash(pair)));
            i += 2;
        }
        res
    }

    /// Merkle root of the leaf list; empty list is the zero hash.
    pub fn calculate_mrklroot(list: &[Hash]) -> Hash {
        if list.is_empty() {
            return Hash::default();
        }
        let mut layer = list.to_vec();
        while layer.len() > 1 {
            layer = mrkl_merge(&layer);
        }
        layer[0]
    }

    /// Mining helper (old `calculate_mrkl_prelude_modify`): the sibling
    /// hashes that sit right of the prelude (coinbase) leaf at every merge
    /// layer. Empty when the block holds a single transaction.
    pub fn calculate_mrkl_prelude_modify(list: &[Hash]) -> Vec<Hash> {
        assert!(!list.is_empty(), "merkle prelude list is empty");
        if list.len() == 1 {
            return Vec::new();
        }
        if list.len() == 2 {
            return vec![list[1]];
        }
        let mut out = Vec::new();
        let mut layer = list.to_vec();
        while layer.len() > 1 {
            if layer.len() >= 2 {
                out.push(layer[1]);
            }
            layer = mrkl_merge(&layer);
        }
        out
    }

    /// Mining helper (old `calculate_mrkl_prelude_update`): folds the new
    /// coinbase hash through the modify list to get the updated root
    /// without re-hashing every leaf.
    pub fn calculate_mrkl_prelude_update(cbhx: Hash, list: &[Hash]) -> Hash {
        let mut res = cbhx;
        for hx in list {
            let mut pair = Vec::with_capacity(res.size() + hx.size());
            pair.extend_from_slice(res.as_ref());
            pair.extend_from_slice(hx.as_ref());
            res = Hash::from(sys::calculate_hash(pair));
        }
        res
    }
}

pub mod tx {
    //! Transaction layer (spec §5/§7.1/§7.2): [`Transaction`] and
    //! [`StandardTx`], the trait set (spec §5.4), hash mirrors, signature
    //! rules, fee math and the [`TxBuilder`].

    use super::*;

    /// Wire type of the block prelude (coinbase on PoW chains).
    pub const TX_TYPE_PRELUDE: u8 = 0;
    /// Wire type of the deprecated transfer format.
    pub const TX_TYPE_1: u8 = 1;
    /// Wire type of the standard transaction.
    pub const TX_TYPE_2: u8 = 2;
    /// Wire type of the contract transaction.
    pub const TX_TYPE_3: u8 = 3;

    /// Wire kind of the `RequiredSigners` guard action: the type-3
    /// intrinsic signer set skips it (its signers arrive through
    /// [`ActionConf::extra_signers`] instead). Old RequiredSigners::KIND.
    pub const REQUIRED_SIGNERS_KIND: u16 = 0x0414;

    /// One sign item on the wire: compressed public key (33) + signature
    /// (64). Kept as a checked constant (old `SIGN_ITEM_SIZE`).
    pub const SIGN_ITEM_SIZE: usize = Sign::PUBLICKEY_SIZE + Sign::SIGNATURE_SIZE;

    /// Mempool admission policy of a transaction (old base
    /// `MempoolPolicy`): the prelude is [`MempoolPolicy::Forbidden`],
    /// everything standard is [`MempoolPolicy::Allowed`]; `OnlyLocal`
    /// stays reserved for chain policies.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MempoolPolicy {
        /// May enter the mempool.
        Allowed,
        /// Must never enter the mempool (block prelude).
        Forbidden,
        /// Local submission only (reserved).
        OnlyLocal,
    }

    /// The standard user transaction (wire types 1/2/3, spec §5.1). `ty`
    /// is a data field set at construct/decode time; all semantics branch
    /// on it. Fields are private: every modification goes through
    /// [`TxBuilder`] (spec §9.1) and every read through the
    /// [`TxProtocol`] trait accessors. (The `ActionConf` bound lives on
    /// the impls, not the struct, so `Transaction<A, T0>` keeps the
    /// spec §5 bound-free shape.)
    #[derive(Clone, Debug)]
    pub struct StandardTx<A> {
        ty: u8,
        timestamp: Timestamp,
        addrlist: AddrOrList,
        fee: Amount,
        actions: Vec<A>,
        signs: SignW2,
        gas_max: u8,
        ano_mark: u8,
    }

    impl<A: PartialEq> PartialEq for StandardTx<A> {
        fn eq(&self, other: &Self) -> bool {
            self.ty == other.ty
                && self.timestamp == other.timestamp
                && self.addrlist == other.addrlist
                && self.fee == other.fee
                && self.actions == other.actions
                && self.signs == other.signs
                && self.gas_max == other.gas_max
                && self.ano_mark == other.ano_mark
        }
    }

    impl<A: Eq> Eq for StandardTx<A> {}

    /// Wire: `Uint2` count, then each action's own kind-prefixed encoding
    /// (spec §5.1 field 5; the same byte image is the action-list section
    /// of both hash mirrors, spec §7.1).
    pub(crate) fn action_list_size<A: Encode>(actions: &[A]) -> usize {
        Uint2::SIZE + actions.iter().map(|a| a.size()).sum::<usize>()
    }

    pub(crate) fn encode_action_list<A: Encode>(actions: &[A], out: &mut Vec<u8>) {
        Uint2::from_usize(actions.len())
            .expect("action list length overflow")
            .encode_to(out);
        for act in actions {
            act.encode_to(out);
        }
    }

    fn decode_action_list<A: ActionConf>(buf: &[u8]) -> Ret<(Vec<A>, usize)> {
        let mut r = Reader::new(buf);
        let count: Uint2 = r.read()?;
        // The count comes from the wire. Allocate only for decoded actions.
        let mut actions = Vec::new();
        for _ in 0..count.uint() {
            let act = r.read_with(|rest| {
                let mut cur = Reader::new(rest);
                let act = A::decode_in(&mut cur, 0)?;
                Ok((act, cur.used()))
            })?;
            actions.push(act);
        }
        Ok((actions, r.used()))
    }

    impl<A: ActionConf> StandardTx<A> {
        /// Create an empty standard transaction of wire type `ty`
        /// (1/2/3), address list = single `main` (old `StdTransaction::new`).
        pub fn new(ty: u8, main: Address, fee: Amount) -> Ret<Self> {
            Self::new_by(ty, main, fee, 0)
        }

        /// [`Self::new`] with a timestamp (old `new_by`).
        pub fn new_by(ty: u8, main: Address, fee: Amount, ts: u64) -> Ret<Self> {
            if !matches!(ty, TX_TYPE_1 | TX_TYPE_2 | TX_TYPE_3) {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("unsupported standard user transaction type {}", ty),
                ));
            }
            Ok(Self {
                ty,
                timestamp: Timestamp::from(ts),
                addrlist: AddrOrList::from_addr(main),
                fee,
                actions: Vec::new(),
                signs: SignW2::default(),
                gas_max: 0,
                ano_mark: 0,
            })
        }

        /// Intrinsic signer set R0 of a type-3 transaction (old
        /// `intrinsic_req_sign`): main plus every action's resolved
        /// `req_sign`, keeping only privkey addresses in insertion order,
        /// SKIPPING actions that DECLARE extra signers through
        /// [`ActionConf::extra_signers`] (old kind-0x0414
        /// `RequiredSigners` check: their signers arrive via the declared
        /// set, not the intrinsic one — re-checking them here would raise
        /// a false overlap). The skip is per INSTANCE because the leaf
        /// enum's `KIND` const is a fail-closed placeholder (contract #3).
        pub fn intrinsic_req_sign(&self) -> Ret<Vec<Address>> {
            let addrs = self.addrlist.to_list();
            let mut adrsets = vec![self.main()];
            for act in &self.actions {
                if matches!(act.extra_signers(&addrs), Ok(list) if !list.is_empty()) {
                    continue;
                }
                for adr in act.req_sign(&addrs)? {
                    if adr.is_privkey() && !adrsets.contains(&adr) {
                        adrsets.push(adr);
                    }
                }
            }
            Ok(adrsets)
        }

        /// Declared extra signers E (old `declared_extra_signers`): the
        /// resolved list of the single `RequiredSigners` action, read
        /// through [`ActionConf::extra_signers`]. Two actions declaring
        /// extras are the old duplicate-instance error (the scope is
        /// TOP_GUARD_UNIQUE); per-action validation (non-empty, unique,
        /// privkey, known) is the action impl's job.
        pub fn declared_extra_signers(&self) -> Ret<Vec<Address>> {
            let addrs = self.addrlist.to_list();
            let mut found = false;
            let mut e: Vec<Address> = Vec::new();
            for act in &self.actions {
                let list = act.extra_signers(&addrs)?;
                if list.is_empty() {
                    continue;
                }
                if found {
                    return Err(errf!("RequiredSigners must be TOP_GUARD_UNIQUE (duplicate found)"));
                }
                found = true;
                e = list;
            }
            Ok(e)
        }

        /// Deterministic signer set D = R0 ∪ E with the overlap rule
        /// (old `deterministic_signers`).
        pub fn deterministic_signers(&self) -> Ret<Vec<Address>> {
            let mut d = self.intrinsic_req_sign()?;
            let e = self.declared_extra_signers()?;
            for adr in &e {
                if d.contains(adr) {
                    return Err(errf!(
                        "RequiredSigners address {} overlaps intrinsic req_sign",
                        adr.to_readable()
                    ));
                }
            }
            d.extend(e);
            Ok(d)
        }

        /// D sorted and deduplicated — the exact-match verification
        /// target (old `deterministic_signers_vec`).
        pub fn deterministic_signers_vec(&self) -> Ret<Vec<Address>> {
            let mut v = self.deterministic_signers()?;
            sort_addresses(&mut v);
            Ok(v)
        }

        /// Protocol signer-cap rule: only type 3 caps its required signer
        /// set D at `max` (execute-time precheck; old
        /// `validate_signer_limit`).
        pub fn validate_signer_limit(&self, max: usize) -> Rerr {
            let count = self.deterministic_signers()?.len();
            if count > max {
                return Err(errf!("Type3 signer count {} exceeds maximum {}", count, max));
            }
            Ok(())
        }

        /// Canonical billing size of a type-3 transaction (old
        /// `canonical_billing_size`): encoded size with the observed sign
        /// list replaced by the canonical `SignW2` over D (2-byte prefix
        /// + |D| x 97).
        fn canonical_billing_size(&self) -> Ret<usize> {
            let d = self.deterministic_signers()?;
            let base_size = self
                .size()
                .checked_sub(self.signs.size())
                .ok_or_else(|| sys::Error::fault("Type3 billing size underflow"))?;
            let sign_item_size = Sign::SIZE;
            if sign_item_size != SIGN_ITEM_SIZE {
                return Err(errf!(
                    "Type3 Sign encoding size must be {}, got {}",
                    SIGN_ITEM_SIZE,
                    sign_item_size
                ));
            }
            let prefix_size = SignW2::default().size();
            let canonical_signs_size = prefix_size
                .checked_add(
                    d.len()
                        .checked_mul(sign_item_size)
                        .ok_or_else(|| sys::Error::fault("Type3 canonical signs size overflow"))?,
                )
                .ok_or_else(|| sys::Error::fault("Type3 canonical signs size overflow"))?;
            base_size
                .checked_add(canonical_signs_size)
                .ok_or_else(|| sys::Error::fault("Type3 billing size overflow"))
        }

        /// Type-3 fee purity numerator (old `type3_fee_purity_u128`):
        /// fee in the chain pricing unit (u232) over the canonical billing
        /// size, exact u128.
        fn type3_fee_purity_u128(&self) -> Ret<u128> {
            let txsz = self.canonical_billing_size()?;
            if txsz == 0 {
                return Ok(0);
            }
            let fee = self.fee.to_unit_u128(UNIT_SHUO)?;
            Ok(fee / txsz as u128)
        }

        /// The wire prefix through the action list. Both hash mirrors share
        /// this layout, with the fee omitted from the basic hash.
        fn encode_before_signs(
            &self,
            out: &mut Vec<u8>,
            include_fee: bool,
        ) -> std::ops::Range<usize> {
            Uint1::from(self.ty).encode_to(out);
            self.timestamp.encode_to(out);
            self.addrlist.encode_to(out);
            let fee_start = out.len();
            if include_fee {
                self.fee.encode_to(out);
            }
            let fee_end = out.len();
            encode_action_list(&self.actions, out);
            fee_start..fee_end
        }

        fn encode_tail(&self, out: &mut Vec<u8>) {
            Uint1::from(self.gas_max).encode_to(out);
            Uint1::from(self.ano_mark).encode_to(out);
        }

        fn encode_hash_tail(&self, out: &mut Vec<u8>) {
            if self.ty == TX_TYPE_3 {
                self.encode_tail(out);
            }
        }

        fn hash_ex(&self, include_fee: bool) -> Hash {
            let mut image = Vec::new();
            self.encode_before_signs(&mut image, include_fee);
            self.encode_hash_tail(&mut image);
            Hash::from(sys::calculate_hash(image))
        }

        pub(super) fn seal(&self, original_bytes: Option<Bytes>) -> (Bytes, Hash, Hash) {
            // Hash both mirrors from the typed fields' encoding. Retain the
            // input bytes even when decoding normalizes a field.
            let mut image = Vec::new();
            let fee = self.encode_before_signs(&mut image, true);
            let action_end = image.len();
            self.encode_hash_tail(&mut image);
            let no_fee = [&image[..fee.start], &image[fee.end..]].concat();
            let hash = Hash::from(sys::calculate_hash(no_fee));
            let hash_with_fee = Hash::from(sys::calculate_hash(&image));
            let bytes = original_bytes.unwrap_or_else(|| {
                image.truncate(action_end);
                self.signs.encode_to(&mut image);
                self.encode_tail(&mut image);
                Bytes::from_vec(image)
            });
            (bytes, hash, hash_with_fee)
        }

        /// Legacy required-signer resolution for types 1/2 (old
        /// `req_sign_for`, codec/tx.rs:259-273): main first, then each
        /// action's resolved `req_sign`, keeping only privkey addresses
        /// (a SCRIPTMH target cannot sign), insertion-order dedup.
        fn legacy_req_sign(&self) -> Ret<Vec<Address>> {
            let addrs = self.addrlist.to_list();
            let mut required = vec![self.main()];
            for act in &self.actions {
                for addr in act.req_sign(&addrs)? {
                    if addr.is_privkey() && !required.contains(&addr) {
                        required.push(addr);
                    }
                }
            }
            Ok(required)
        }

        pub(super) fn verify_signature_with(&self, digest_for: impl Fn(&Address) -> Hash) -> Rerr {
            if self.ty == TX_TYPE_3 {
                return verify_type3_signatures_with(self, digest_for);
            }
            for adr in self.legacy_req_sign()? {
                verify_one_sign(&digest_for(&adr), &adr, self.signs())?;
            }
            Ok(())
        }
    }

    /// Sort + dedup an address list (old `sort_addresses`).
    pub(crate) fn sort_addresses(addrs: &mut Vec<Address>) {
        addrs.sort();
        addrs.dedup();
    }

    /// Address behind a signature item: derived from the compressed
    /// public key (old `sign_address`).
    pub fn sign_address(sign: &Sign) -> Address {
        Address::from(Account::get_address_by_public_key(
            sign.publickey.into_array(),
        ))
    }

    /// Canonical per-signer digest (old `sign_hash_for`, codec/tx.rs
    /// 526-532): the main signer of a type-2/3 transaction signs
    /// `hash_with_fee()`, everyone else (and every type-1 signer) signs
    /// `hash()`.
    pub fn sign_hash_for<T: TxSign + ?Sized>(tx: &T, adr: &Address) -> Hash {
        if signer_uses_fee(tx, adr) {
            tx.hash_with_fee()
        } else {
            tx.hash()
        }
    }

    pub(super) fn signer_uses_fee<T: TxProtocol + ?Sized>(tx: &T, adr: &Address) -> bool {
        *adr == tx.main() && tx.ty() != TX_TYPE_1
    }

    /// Verify one required signer against a sign list (old
    /// `verify_one_sign`): any item whose derived address matches and
    /// whose ECDSA verifies wins; otherwise an error.
    pub fn verify_one_sign(hash: &Hash, addr: &Address, signs: &[Sign]) -> Ret<bool> {
        for sig in signs {
            if sign_address(sig) == *addr
                && Account::verify_signature(
                    &hash.0,
                    sig.publickey.as_array(),
                    sig.signature.as_array(),
                )
            {
                return Ok(true);
            }
        }
        Err(errf!("{:?} signature verification failed", addr))
    }

    /// Insert-or-replace a signature by public key; the later signature
    /// replaces the earlier one for the same key (spec §7.2; old
    /// `insert_sign`). Returns the address the signature claims.
    pub fn insert_sign(signs: &mut SignW2, signobj: Sign) -> Ret<Address> {
        if signs.length() >= u16::MAX as usize - 1 {
            return Err(errf!("too many sign objects"));
        }
        let curaddr = sign_address(&signobj);
        let istid = signs
            .as_list()
            .iter()
            .position(|sg| sg.publickey == signobj.publickey);
        if let Some(i) = istid {
            signs.as_mut()[i] = signobj;
        } else {
            signs.push(signobj)?;
        }
        Ok(curaddr)
    }

    /// Exact type-3 signature verification (old
    /// `verify_type3_signatures_exact`): the sign list must be exactly D —
    /// same length, no duplicate public key, no duplicate address, every
    /// signer declared, every digest verified per the type-3 digest rule,
    /// and the sorted address set equal to D.
    pub fn verify_type3_signatures_exact<A: ActionConf>(tx: &StandardTx<A>) -> Rerr {
        verify_type3_signatures_with(tx, |adr| sign_hash_for(tx, adr))
    }

    fn verify_type3_signatures_with<A: ActionConf>(
        tx: &StandardTx<A>,
        digest_for: impl Fn(&Address) -> Hash,
    ) -> Rerr {
        let d = tx.deterministic_signers_vec()?;
        if tx.signs.length() != d.len() {
            return Err(errf!(
                "Type3 SignW2 length {} != deterministic signer count {}",
                tx.signs.length(),
                d.len()
            ));
        }
        let mut present_keys: Vec<[u8; Sign::PUBLICKEY_SIZE]> = Vec::new();
        for sig in tx.signs.as_list() {
            if sig.size() != SIGN_ITEM_SIZE {
                return Err(errf!(
                    "Type3 Sign encoding size must be {}, got {}",
                    SIGN_ITEM_SIZE,
                    sig.size()
                ));
            }
            if present_keys.contains(sig.publickey.as_array()) {
                return Err(errf!("Type3 SignW2 contains duplicate public key"));
            }
            present_keys.push(*sig.publickey.as_array());
        }
        let mut present_addrs: Vec<Address> = Vec::new();
        for sig in tx.signs.as_list() {
            let adr = sign_address(sig);
            if present_addrs.contains(&adr) {
                return Err(errf!(
                    "Type3 SignW2 contains duplicate signer address {}",
                    adr.to_readable()
                ));
            }
            present_addrs.push(adr);
            if !d.contains(&adr) {
                return Err(errf!("undeclared Type3 signer {}", adr.to_readable()));
            }
            let hx = digest_for(&adr);
            if !Account::verify_signature(
                &hx.0,
                sig.publickey.as_array(),
                sig.signature.as_array(),
            ) {
                return Err(errf!("{:?} signature verification failed", adr));
            }
        }
        sort_addresses(&mut present_addrs);
        if present_addrs != d {
            return Err(errf!("Type3 signer address set does not equal deterministic set D"));
        }
        Ok(())
    }

    impl<A: ActionConf> Encode for StandardTx<A> {
        fn size(&self) -> usize {
            1
                + self.timestamp.size()
                + self.addrlist.size()
                + self.fee.size()
                + action_list_size(&self.actions)
                + self.signs.size()
                + 1
                + 1
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            // Wire field order (spec §5.1): ty, timestamp, addrlist, fee,
            // actions, signs, gas_max, ano_mark.
            self.encode_before_signs(out, true);
            self.signs.encode_to(out);
            self.encode_tail(out);
        }
    }

    impl<A: ActionConf> Decode for StandardTx<A> {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let ty: field::Uint1 = r.read()?;
            let timestamp: Timestamp = r.read()?;
            let addrlist: AddrOrList = r.read()?;
            let fee: Amount = r.read()?;
            let actions = r.read_with(|rest| decode_action_list::<A>(rest))?;
            let signs: SignW2 = r.read()?;
            let gas_max: field::Uint1 = r.read()?;
            let ano_mark: field::Uint1 = r.read()?;
            Ok((
                Self {
                    ty: ty.uint(),
                    timestamp,
                    addrlist,
                    fee,
                    actions,
                    signs,
                    gas_max: gas_max.uint(),
                    ano_mark: ano_mark.uint(),
                },
                r.used(),
            ))
        }
    }

    impl<A: ActionConf> TxProtocol for StandardTx<A> {
        type Action = A;

        fn ty(&self) -> u8 {
            self.ty
        }

        fn main(&self) -> Address {
            // AddrOrList is never empty (Single or a non-empty list).
            self.addrlist.to_list()[0]
        }

        fn addrs(&self) -> Vec<Address> {
            self.addrlist.to_list()
        }

        fn addrlist(&self) -> Option<AddrOrList> {
            Some(self.addrlist.clone())
        }

        fn fee(&self) -> &Amount {
            &self.fee
        }

        fn fee_got(&self) -> Amount {
            // Legacy extra9 discount (old fee_got, codec/tx.rs:762-771):
            // type 3 never discounts; any extra9 action lowers the miner
            // fee by one unit when the unit allows it.
            if self.ty == TX_TYPE_3 {
                return self.fee.clone();
            }
            let mut fee = self.fee.clone();
            if self.actions.iter().any(|action| action.extra9()) && fee.unit() > 1 {
                fee = fee.unit_sub(1).expect("fee unit is greater than one");
            }
            fee
        }

        fn required_flags(&self) -> u64 {
            self.actions
                .iter()
                .fold(0u64, |acc, a| acc | a.required_flags())
        }

        fn timestamp(&self) -> &Timestamp {
            &self.timestamp
        }

        fn gas_max_byte(&self) -> Option<u8> {
            // Raw wire byte for EVERY type (old facts.rs wire_gas_max):
            // the "must be zero for non-type-3" rule is a precheck
            // finding on top of this reader, not a reader gate.
            Some(self.gas_max)
        }

        fn ano_mark_byte(&self) -> Option<u8> {
            // Same raw-wire convention as gas_max_byte (old facts.rs
            // wire_ano_mark).
            Some(self.ano_mark)
        }

        fn actions(&self) -> &[A] {
            &self.actions
        }

        fn signs(&self) -> &[Sign] {
            self.signs.as_list()
        }

        fn author(&self) -> Option<Address> {
            Some(self.main())
        }

        fn fee_receiver(&self) -> Option<Address> {
            Some(self.main())
        }

        fn is_block_prelude(&self) -> bool {
            false
        }

        fn billing_size(&self) -> Ret<usize> {
            if self.ty == TX_TYPE_3 {
                return self.canonical_billing_size();
            }
            Ok(Encode::size(self))
        }

        fn fee_purity(&self) -> u64 {
            if self.ty == TX_TYPE_3 {
                // Saturating mempool view (old type3_fee_purity).
                return match self.type3_fee_purity_u128() {
                    Ok(p) => p.min(u64::MAX as u128) as u64,
                    Err(_) => 0,
                };
            }
            // Non-type3: fee_got over the encoded size, u232 (old
            // fee_purity -> fee_purity_in(FEE_PRICING_UNIT)).
            self.fee_purity_in(UNIT_SHUO)
        }

        fn fee_purity_checked(&self) -> Ret<u64> {
            // Consensus protocol-fee pricing: exact, overflow errors
            // (old fee_purity_checked, codec/tx.rs:802-819).
            let purity = if self.ty == TX_TYPE_3 {
                self.type3_fee_purity_u128()?
            } else {
                let size = self.billing_size()?;
                if size == 0 {
                    return Ok(0);
                }
                self.fee_got().to_unit_u128(UNIT_SHUO)? / size as u128
            };
            u64::try_from(purity).map_err(|_| {
                sys::Error::fault(format!(
                    "tx fee purity {} overflows u64 (unit {})",
                    purity, UNIT_SHUO
                ))
            })
        }
    }

    impl<A: ActionConf> TxSign for StandardTx<A> {
        fn hash(&self) -> Hash {
            self.hash_ex(false)
        }

        fn hash_with_fee(&self) -> Hash {
            self.hash_ex(true)
        }

        fn req_sign(&self) -> Ret<Vec<Address>> {
            if self.ty == TX_TYPE_3 {
                return self.deterministic_signers_vec();
            }
            self.legacy_req_sign()
        }

        fn verify_signature(&self) -> Rerr {
            self.verify_signature_with(|adr| sign_hash_for(self, adr))
        }
    }

    /// The transaction envelope (spec §5): the chain's type-0 prelude
    /// body (`Prelude`) or a standard user transaction (`Standard`).
    /// One chain has exactly one prelude body, chosen by the leaf.
    #[derive(Clone, Debug)]
    pub enum Transaction<A, T0> {
        /// Type-0 block prelude body (`DefaultPreludeTx` in protocol,
        /// `CoinbaseTx` in mint). Its encoding starts with byte 0.
        Prelude(T0),
        /// Standard user transaction (wire types 1/2/3).
        Standard(StandardTx<A>),
    }

    impl<A: ActionConf + PartialEq, T0: PartialEq> PartialEq for Transaction<A, T0> {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::Prelude(a), Self::Prelude(b)) => a == b,
                (Self::Standard(a), Self::Standard(b)) => a == b,
                _ => false,
            }
        }
    }

    impl<A: ActionConf + Eq, T0: Eq> Eq for Transaction<A, T0> {}

    impl<A: ActionConf, T0: Encode> Encode for Transaction<A, T0> {
        fn size(&self) -> usize {
            match self {
                Self::Prelude(t0) => t0.size(),
                Self::Standard(tx) => tx.size(),
            }
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            match self {
                Self::Prelude(t0) => t0.encode_to(out),
                Self::Standard(tx) => tx.encode_to(out),
            }
        }
    }

    impl<A: ActionConf, T0: Decode> Decode for Transaction<A, T0> {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let Some(&ty) = buf.first() else {
                return Err(errc(codes::INVALID_FORMAT, "buffer too short for transaction"));
            };
            match ty {
                TX_TYPE_PRELUDE => {
                    let (t0, used) = T0::decode(buf)?;
                    Ok((Self::Prelude(t0), used))
                }
                TX_TYPE_1 | TX_TYPE_2 | TX_TYPE_3 => {
                    let (tx, used) = StandardTx::<A>::decode(buf)?;
                    Ok((Self::Standard(tx), used))
                }
                other => Err(errc(
                    codes::INVALID_FORMAT,
                    format!("transaction type {} not supported", other),
                )),
            }
        }
    }

    impl<A: ActionConf, T0: TxProtocol> TxProtocol for Transaction<A, T0> {
        type Action = A;

        fn ty(&self) -> u8 {
            match self {
                Self::Prelude(t0) => t0.ty(),
                Self::Standard(tx) => tx.ty(),
            }
        }

        fn main(&self) -> Address {
            match self {
                Self::Prelude(t0) => t0.main(),
                Self::Standard(tx) => tx.main(),
            }
        }

        fn addrs(&self) -> Vec<Address> {
            match self {
                Self::Prelude(t0) => t0.addrs(),
                Self::Standard(tx) => tx.addrs(),
            }
        }

        fn addrlist(&self) -> Option<AddrOrList> {
            match self {
                Self::Prelude(t0) => t0.addrlist(),
                Self::Standard(tx) => tx.addrlist(),
            }
        }

        fn fee(&self) -> &Amount {
            match self {
                Self::Prelude(t0) => t0.fee(),
                Self::Standard(tx) => tx.fee(),
            }
        }

        fn fee_pay(&self) -> Amount {
            match self {
                Self::Prelude(t0) => t0.fee_pay(),
                Self::Standard(tx) => tx.fee_pay(),
            }
        }

        fn fee_got(&self) -> Amount {
            match self {
                Self::Prelude(t0) => t0.fee_got(),
                Self::Standard(tx) => tx.fee_got(),
            }
        }

        fn required_flags(&self) -> u64 {
            match self {
                Self::Prelude(t0) => t0.required_flags(),
                Self::Standard(tx) => tx.required_flags(),
            }
        }

        fn timestamp(&self) -> &Timestamp {
            match self {
                Self::Prelude(t0) => t0.timestamp(),
                Self::Standard(tx) => tx.timestamp(),
            }
        }

        fn actions(&self) -> &[A] {
            match self {
                Self::Prelude(_) => &[],
                Self::Standard(tx) => tx.actions(),
            }
        }

        fn signs(&self) -> &[Sign] {
            match self {
                Self::Prelude(t0) => t0.signs(),
                Self::Standard(tx) => tx.signs(),
            }
        }

        fn author(&self) -> Option<Address> {
            match self {
                Self::Prelude(t0) => t0.author(),
                Self::Standard(tx) => tx.author(),
            }
        }

        fn block_reward(&self) -> Option<&Amount> {
            match self {
                Self::Prelude(t0) => t0.block_reward(),
                Self::Standard(tx) => tx.block_reward(),
            }
        }

        fn block_message(&self) -> Option<&Fixed16> {
            match self {
                Self::Prelude(t0) => t0.block_message(),
                Self::Standard(tx) => tx.block_message(),
            }
        }

        fn fee_receiver(&self) -> Option<Address> {
            match self {
                Self::Prelude(t0) => t0.fee_receiver(),
                Self::Standard(tx) => tx.fee_receiver(),
            }
        }

        fn mempool_policy(&self) -> MempoolPolicy {
            match self {
                Self::Prelude(t0) => t0.mempool_policy(),
                Self::Standard(tx) => tx.mempool_policy(),
            }
        }

        fn is_block_prelude(&self) -> bool {
            match self {
                Self::Prelude(t0) => t0.is_block_prelude(),
                Self::Standard(tx) => tx.is_block_prelude(),
            }
        }

        fn gas_max_byte(&self) -> Option<u8> {
            match self {
                Self::Prelude(t0) => t0.gas_max_byte(),
                Self::Standard(tx) => tx.gas_max_byte(),
            }
        }

        fn ano_mark_byte(&self) -> Option<u8> {
            match self {
                Self::Prelude(t0) => t0.ano_mark_byte(),
                Self::Standard(tx) => tx.ano_mark_byte(),
            }
        }

        fn billing_size(&self) -> Ret<usize> {
            match self {
                Self::Prelude(t0) => t0.billing_size(),
                Self::Standard(tx) => tx.billing_size(),
            }
        }

        fn fee_purity(&self) -> u64 {
            match self {
                Self::Prelude(t0) => t0.fee_purity(),
                Self::Standard(tx) => tx.fee_purity(),
            }
        }

        fn fee_purity_checked(&self) -> Ret<u64> {
            match self {
                Self::Prelude(t0) => t0.fee_purity_checked(),
                Self::Standard(tx) => tx.fee_purity_checked(),
            }
        }
    }

    impl<A: ActionConf, T0: TxSign> TxSign for Transaction<A, T0> {
        fn hash(&self) -> Hash {
            match self {
                // Prelude mirror: the full encoding (spec §7.1 type 0).
                Self::Prelude(t0) => t0.hash(),
                Self::Standard(tx) => tx.hash(),
            }
        }

        fn hash_with_fee(&self) -> Hash {
            match self {
                // Prelude: equals hash() (spec §7.1 type 0 row).
                Self::Prelude(t0) => t0.hash_with_fee(),
                Self::Standard(tx) => tx.hash_with_fee(),
            }
        }

        fn req_sign(&self) -> Ret<Vec<Address>> {
            match self {
                Self::Prelude(t0) => t0.req_sign(),
                Self::Standard(tx) => tx.req_sign(),
            }
        }

        fn verify_signature(&self) -> Rerr {
            match self {
                Self::Prelude(t0) => t0.verify_signature(),
                Self::Standard(tx) => tx.verify_signature(),
            }
        }
    }

    /// Read-only transaction semantics trait (spec §5.4, old
    /// `Transaction` trait; members correspond item by item).
    pub trait TxProtocol: Encode + Decode + Send + Sync {
        /// The closed action set this transaction carries (the leaf
        /// enum, used through its `ActionConf` impl only).
        type Action: ActionConf;

        /// Wire type byte (0 prelude, 1/2/3 standard).
        fn ty(&self) -> u8;
        /// The main (first) address.
        fn main(&self) -> Address;
        /// The full address table.
        fn addrs(&self) -> Vec<Address> {
            vec![self.main()]
        }
        /// The wire `AddrOrList` shape when preserved.
        fn addrlist(&self) -> Option<AddrOrList> {
            None
        }
        /// Offered fee.
        fn fee(&self) -> &Amount;
        /// Fee actually paid by the main account (default: the offered fee).
        fn fee_pay(&self) -> Amount {
            self.fee().clone()
        }
        /// Fee received by the miner after the extra9 discount (default:
        /// the offered fee).
        fn fee_got(&self) -> Amount {
            self.fee().clone()
        }
        /// Activation flags this transaction requires (union of the
        /// actions' flags).
        fn required_flags(&self) -> u64 {
            0
        }
        /// Transaction timestamp.
        fn timestamp(&self) -> &Timestamp {
            Timestamp::zero_ref()
        }
        /// The typed action list.
        fn actions(&self) -> &[Self::Action] {
            &[]
        }
        /// Signature items.
        fn signs(&self) -> &[Sign] {
            &[]
        }
        /// Author (reward receiver candidate) when meaningful.
        fn author(&self) -> Option<Address> {
            None
        }
        /// Block reward of the prelude.
        fn block_reward(&self) -> Option<&Amount> {
            None
        }
        /// Block message of the prelude.
        fn block_message(&self) -> Option<&Fixed16> {
            None
        }
        /// Fee receiver.
        fn fee_receiver(&self) -> Option<Address> {
            self.author()
        }
        /// Mempool admission policy.
        fn mempool_policy(&self) -> MempoolPolicy {
            MempoolPolicy::Allowed
        }
        /// True for the block prelude body.
        fn is_block_prelude(&self) -> bool {
            false
        }
        /// Raw `gas_max` wire byte (None for bodies without the field).
        /// The zero rules are precheck findings on top of this reader.
        fn gas_max_byte(&self) -> Option<u8> {
            None
        }
        /// Raw `ano_mark` wire byte (None for bodies without the field).
        fn ano_mark_byte(&self) -> Option<u8> {
            None
        }
        /// Size used for fee purity / gas pricing. Type 3 uses the
        /// canonical SignW2 size (spec §5.1).
        fn billing_size(&self) -> Ret<usize> {
            Ok(Encode::size(self))
        }
        /// Fee purity in the chain pricing unit (u232 per billing byte),
        /// SATURATED to `u64::MAX` (mempool ordering view). `Err` from
        /// billing/unit conversion reads as 0 — decoding never fails on
        /// it (spec §5.3).
        fn fee_purity(&self) -> u64 {
            0
        }
        /// Fee purity explicitly in `unit` sub-units:
        /// `fee_got / billing_size`, saturated to `u64::MAX` (old
        /// `fee_purity_in`).
        fn fee_purity_in(&self, unit: u8) -> u64 {
            let Ok(size) = self.billing_size() else {
                return 0;
            };
            if size == 0 {
                return 0;
            }
            let fee = self.fee_got().to_unit_u128(unit).unwrap_or(u128::MAX);
            (fee / size as u128).min(u64::MAX as u128) as u64
        }
        /// Unsaturated fee purity in the chain pricing unit (u232 per
        /// billing byte). Errors instead of saturating when the quotient
        /// exceeds `u64::MAX` (~1844 HAC/byte): consensus protocol-fee
        /// pricing must use this variant (spec §5.3).
        fn fee_purity_checked(&self) -> Ret<u64> {
            let size = self.billing_size()?;
            if size == 0 {
                return Ok(0);
            }
            let fee = self.fee_got().to_unit_u128(UNIT_SHUO)?;
            let purity = fee / size as u128;
            u64::try_from(purity).map_err(|_| {
                sys::Error::fault(format!(
                    "tx fee purity {} overflows u64 (unit {})",
                    purity, UNIT_SHUO
                ))
            })
        }
    }

    /// Offline hashing/signing semantics (spec §5.4, old
    /// `TransactionSign`): tx hashes, required signer set, signature
    /// verification. No state needed — the SDK's inspect/attach surface
    /// builds on this view.
    pub trait TxSign: TxProtocol {
        /// Basic hash mirror (spec §7.1).
        fn hash(&self) -> Hash;
        /// Fee-carrying hash mirror (spec §7.1). Default equals `hash`
        /// (the prelude shape).
        fn hash_with_fee(&self) -> Hash {
            self.hash()
        }
        /// Required signer set (spec §5.1 table; type 3 returns the
        /// sorted deterministic set D). The signer-cap rule is a separate
        /// parameterized precheck ([`StandardTx::validate_signer_limit`]).
        fn req_sign(&self) -> Ret<Vec<Address>> {
            Ok(vec![self.main()])
        }
        /// Verify the attached signatures (spec §5.1 verify rules).
        fn verify_signature(&self) -> Rerr;
    }

    /// Consensus execution view (spec §5.4, old `TransactionExecute`).
    /// Defined here under the `execute` feature; the seven-step flow of
    /// spec §8.6 is implemented by the protocol crate against this
    /// signature.
    #[cfg(feature = "execute")]
    pub trait TxExec: TxSign {
        fn execute(&self, session: &mut ExecSession<'_, '_>) -> Rerr;
    }

    /// Transaction builder (spec §9.1): the ONLY mutation path. Built
    /// blank, from a [`Transaction`], or from an existing [`TxRef`]
    /// (that is how signing works: clone through the ref, push the
    /// signature, finalize re-encodes once).
    pub struct TxBuilder<A: ActionConf, T0> {
        tx: Transaction<A, T0>,
    }

    impl<A: ActionConf, T0> TxBuilder<A, T0> {
        /// Wrap a prelude body.
        pub fn prelude(t0: T0) -> Self {
            Self { tx: Transaction::Prelude(t0) }
        }

        /// Wrap any transaction (encode happens at finalize).
        pub fn from_transaction(tx: Transaction<A, T0>) -> Self {
            Self { tx }
        }

        /// Clone an existing ref for modification (signing path).
        pub fn from_tx_ref(tx: &crate::types::TxRef<A, T0>) -> Self
        where
            A: Clone,
            T0: Clone,
        {
            Self { tx: tx.tx().clone() }
        }

        /// Take the built transaction without encoding.
        pub fn build(self) -> Transaction<A, T0> {
            self.tx
        }
    }

    impl<A: ActionConf, T0> TxBuilder<A, T0> {
        fn standard_mut(&mut self) -> Ret<&mut StandardTx<A>> {
            match &mut self.tx {
                Transaction::Standard(tx) => Ok(tx),
                Transaction::Prelude(_) => {
                    Err(errc(codes::UNSUPPORTED, "prelude tx does not support this build step"))
                }
            }
        }

        /// New blank standard transaction (types 1/2/3 only).
        pub fn standard(ty: u8, main: Address, fee: Amount) -> Ret<Self> {
            Ok(Self { tx: Transaction::Standard(StandardTx::new(ty, main, fee)?) })
        }

        /// [`Self::standard`] with a timestamp.
        pub fn standard_by(ty: u8, main: Address, fee: Amount, ts: u64) -> Ret<Self> {
            Ok(Self { tx: Transaction::Standard(StandardTx::new_by(ty, main, fee, ts)?) })
        }

        /// Push a typed action (up to the u16 wire count).
        pub fn push_action(&mut self, act: A) -> Rerr {
            let tx = self.standard_mut()?;
            Uint2::from_usize(tx.actions.len() + 1)?;
            tx.actions.push(act);
            Ok(())
        }

        /// Set the fee.
        pub fn set_fee(&mut self, fee: Amount) -> Ret<()> {
            self.standard_mut()?.fee = fee;
            Ok(())
        }

        /// Set the timestamp.
        pub fn set_timestamp(&mut self, ts: u64) -> Ret<()> {
            self.standard_mut()?.timestamp = Timestamp::from(ts);
            Ok(())
        }

        /// Set the raw `gas_max` byte (wire-legal on any type; the
        /// type-1/2 zero rule is an execute-time finding).
        pub fn set_gas_max(&mut self, gas_max: u8) -> Ret<()> {
            self.standard_mut()?.gas_max = gas_max;
            Ok(())
        }

        /// Set the raw `ano_mark` byte.
        pub fn set_ano_mark(&mut self, ano_mark: u8) -> Ret<()> {
            self.standard_mut()?.ano_mark = ano_mark;
            Ok(())
        }

        /// Set the address list shape.
        pub fn set_addrlist(&mut self, addrlist: AddrOrList) -> Ret<()> {
            self.standard_mut()?.addrlist = addrlist;
            Ok(())
        }

        /// Insert or replace a signature by public key WITHOUT digest
        /// verification (old `insert_sign`). Returns the signer address.
        pub fn push_sign(&mut self, sign: Sign) -> Ret<Address> {
            let tx = self.standard_mut()?;
            insert_sign(&mut tx.signs, sign)
        }

        /// Insert and then verify the digest for the signer (old
        /// `push_sign`): fails when the signature does not answer the
        /// canonical digest rule for its address.
        pub fn push_sign_checked(&mut self, sign: Sign) -> Rerr {
            let addr = self.push_sign(sign)?;
            let tx = self.standard_mut()?;
            if verify_one_sign(&sign_hash_for(tx, &addr), &addr, tx.signs()).unwrap_or(false) {
                return Ok(());
            }
            Err(errf!("address {:?} signature verification failed", addr))
        }

        /// Mechanically sign with `acc` (old `fill_sign_account`): the
        /// digest follows the canonical rule (main of a type-2/3 tx signs
        /// `hash_with_fee`, everything else `hash`), the signature is
        /// inserted (pubkey replacement) and returned.
        pub fn fill_sign_account(&mut self, acc: &Account) -> Ret<Sign> {
            let tx = self.standard_mut()?;
            let digest = sign_hash_for(tx, &Address::from(*acc.address()));
            let signobj = Sign::create_by(acc, &digest);
            insert_sign(&mut tx.signs, signobj.clone())?;
            Ok(signobj)
        }
    }

    impl<A: ActionConf, T0: TxSign> TxBuilder<A, T0> {
        /// Finalize: encode once and seal into a [`TxRef`] (hashes and
        /// fee purity computed at construction, spec §7.5/§9.1).
        pub fn finalize(self) -> crate::types::TxRef<A, T0> {
            crate::types::TxRef::from_transaction(self.tx)
        }
    }
}

pub mod pkg {
    //! Pkg/Ref family and view traits (spec §9): decoded or assembled
    //! protocol data sealed with its hashes, fee purity and bytes; all
    //! fields private behind accessors; immutable after construction;
    //! cloning copies a handle.

    use super::*;

    /// Read view of a transaction package (pinned contract #6): the two
    /// hashes, fee purity and wire bytes. Object safe on purpose — base
    /// mempool/consensus consume `&dyn TxPkgView`.
    pub trait TxPkgView: Send + Sync {
        /// Identity hash (basic mirror, spec §7.5 usage table).
        fn hash(&self) -> Hash;
        /// Merkle-leaf hash (`hash_with_fee`, spec §7.5).
        fn hash_with_fee(&self) -> Hash;
        /// Fee purity in u232 per billing byte, saturated (spec §5.3).
        fn fee_purity(&self) -> u64;
        /// The sealed wire bytes.
        fn bytes(&self) -> Bytes;
    }

    /// Read view of a block BODY (pinned contract #6): header plus the
    /// tx identity list in merkle order. Object safe; typed tx access
    /// stays on the concrete `Block<A, T0>` (leaf aliases).
    pub trait BlockView: Send + Sync {
        /// The header (intro fields).
        fn header(&self) -> &BlockHeader;
        /// Tx identities in block order — the merkle leaf list (each
        /// tx's `hash_with_fee`, spec §7.4).
        fn tx_hashes(&self) -> Vec<Hash>;
    }

    /// Pkg-backed block view: adds the block hash and the sealed wire
    /// bytes (spec §9).
    pub trait BlockPkgView: BlockView {
        /// Block identity: `hasher(height, intro)` (spec §7.3).
        fn hash(&self) -> Hash;
        /// The sealed wire bytes (intro || tx bytes, spec §9.2).
        fn bytes(&self) -> Bytes;
    }

    /// Sealed transaction package (spec §9): the typed transaction plus
    /// both hashes, fee purity and bytes, all computed at construction.
    pub struct TxPkg<A, T0> {
        tx: Transaction<A, T0>,
        hash: Hash,
        hash_with_fee: Hash,
        fee_purity: u64,
        bytes: Bytes,
    }

    /// A typed transaction borrowed from a sealed [`TxRef`].
    pub enum TransactionView<'a, A, T0> {
        /// The chain's prelude body.
        Prelude(&'a T0),
        /// A standard transaction and its cached digests.
        Standard(SealedStandardTx<'a, A>),
    }

    /// An immutable standard transaction and the digests from its own package.
    pub struct SealedStandardTx<'a, A> {
        tx: &'a StandardTx<A>,
        hash: &'a Hash,
        hash_with_fee: &'a Hash,
    }

    impl<'a, A> SealedStandardTx<'a, A> {
        /// The standard transaction in the package.
        pub fn tx(&self) -> &'a StandardTx<A> {
            self.tx
        }

        /// The cached basic hash.
        pub fn hash(&self) -> Hash {
            *self.hash
        }

        /// The cached fee-carrying hash.
        pub fn hash_with_fee(&self) -> Hash {
            *self.hash_with_fee
        }
    }

    impl<A: ActionConf> SealedStandardTx<'_, A> {
        /// Select the signer's canonical digest from the cached hashes.
        pub fn sign_hash_for(&self, adr: &Address) -> Hash {
            if super::tx::signer_uses_fee(self.tx, adr) {
                self.hash_with_fee()
            } else {
                self.hash()
            }
        }

        /// Verify the attached signatures using the cached hashes.
        pub fn verify_signature(&self) -> Rerr {
            self.tx.verify_signature_with(|adr| self.sign_hash_for(adr))
        }
    }

    impl<A, T0> TxPkg<A, T0> {
        /// The typed transaction.
        pub fn tx(&self) -> &Transaction<A, T0> {
            &self.tx
        }
        /// Identity hash (basic mirror).
        pub fn hash(&self) -> Hash {
            self.hash
        }
        /// Merkle-leaf hash.
        pub fn hash_with_fee(&self) -> Hash {
            self.hash_with_fee
        }
        /// Saturated u232 fee purity.
        pub fn fee_purity(&self) -> u64 {
            self.fee_purity
        }
        /// Sealed wire bytes.
        pub fn bytes(&self) -> Bytes {
            self.bytes.clone()
        }
    }

    impl<A: ActionConf, T0: TxSign> TxPkg<A, T0> {
        /// Seal a typed transaction: encode once, hash twice, price once
        /// (spec §7.5 invariant).
        pub fn from_transaction(tx: Transaction<A, T0>) -> Self {
            Self::seal(tx, None)
        }

        /// Seal a decoded transaction whose bytes slice already exists
        /// (block decode path: tx bytes are sub-ranges of the block
        /// buffer, spec §9.3 — no per-tx copy).
        pub(crate) fn from_decoded(tx: Transaction<A, T0>, bytes: Bytes) -> Self {
            Self::seal(tx, Some(bytes))
        }

        fn seal(tx: Transaction<A, T0>, original_bytes: Option<Bytes>) -> Self {
            let (bytes, hash, hash_with_fee) = match &tx {
                Transaction::Standard(standard) => standard.seal(original_bytes),
                Transaction::Prelude(_) => (
                    original_bytes.unwrap_or_else(|| Bytes::from_vec(tx.encode())),
                    tx.hash(),
                    tx.hash_with_fee(),
                ),
            };
            TxPkg {
                hash,
                hash_with_fee,
                fee_purity: tx.fee_purity(),
                bytes,
                tx,
            }
        }
    }

    impl<A: ActionConf, T0: TxSign> From<Transaction<A, T0>> for TxPkg<A, T0> {
        fn from(tx: Transaction<A, T0>) -> Self {
            TxPkg::from_transaction(tx)
        }
    }

    impl<A: ActionConf, T0: TxSign> TxPkgView for TxPkg<A, T0> {
        fn hash(&self) -> Hash {
            TxPkg::hash(self)
        }
        fn hash_with_fee(&self) -> Hash {
            TxPkg::hash_with_fee(self)
        }
        fn fee_purity(&self) -> u64 {
            TxPkg::fee_purity(self)
        }
        fn bytes(&self) -> Bytes {
            TxPkg::bytes(self)
        }
    }

    /// Shared immutable transaction handle (spec §9): `Arc<TxPkg>` with
    /// cheap clone. Constructed by decode, builder finalize or
    /// `From<Transaction>`; immutable afterwards.
    pub struct TxRef<A, T0>(Arc<TxPkg<A, T0>>);

    impl<A, T0> Clone for TxRef<A, T0> {
        fn clone(&self) -> Self {
            Self(Arc::clone(&self.0))
        }
    }

    impl<A, T0> TxRef<A, T0> {
        /// The typed transaction.
        pub fn tx(&self) -> &Transaction<A, T0> {
            self.0.tx()
        }
        /// Borrow the typed transaction with its cached digests for standard transactions.
        pub fn transaction_view(&self) -> TransactionView<'_, A, T0> {
            match self.tx() {
                Transaction::Prelude(tx) => TransactionView::Prelude(tx),
                Transaction::Standard(tx) => TransactionView::Standard(SealedStandardTx {
                    tx,
                    hash: &self.0.hash,
                    hash_with_fee: &self.0.hash_with_fee,
                }),
            }
        }
        /// Identity hash (basic mirror).
        pub fn hash(&self) -> Hash {
            self.0.hash()
        }
        /// Merkle-leaf hash.
        pub fn hash_with_fee(&self) -> Hash {
            self.0.hash_with_fee()
        }
        /// Saturated u232 fee purity.
        pub fn fee_purity(&self) -> u64 {
            self.0.fee_purity()
        }
        /// Sealed wire bytes.
        pub fn bytes(&self) -> Bytes {
            self.0.bytes()
        }
        /// The inner pkg (rare structural access).
        pub fn pkg(&self) -> &Arc<TxPkg<A, T0>> {
            &self.0
        }
    }

    impl<A: ActionConf, T0: TxSign> TxRef<A, T0> {
        /// Select the canonical signer digest from the package's cached hashes.
        pub fn sign_hash_for(&self, adr: &Address) -> Hash {
            if super::tx::signer_uses_fee(self.tx(), adr) {
                self.hash_with_fee()
            } else {
                self.hash()
            }
        }

        /// Decode from exactly-consumed bytes (spec §9.1 construction
        /// path 1). Broadcast transactions each own their buffer.
        pub fn decode(bytes: Bytes) -> Ret<Self> {
            let buf = bytes.as_ref();
            let (tx, used) = Transaction::<A, T0>::decode(buf)?;
            if used != buf.len() {
                return Err(errc(codes::INVALID_FORMAT, "trailing bytes after transaction"));
            }
            Ok(Self(Arc::new(TxPkg::from_decoded(tx, bytes))))
        }

        /// Seal a typed transaction (spec §9.1 construction path 2;
        /// also the [`TxBuilder::finalize`] target).
        pub fn from_transaction(tx: Transaction<A, T0>) -> Self {
            Self(Arc::new(TxPkg::from_transaction(tx)))
        }

        /// Erased view handle for dyn consumers.
        pub fn as_view(&self) -> Arc<dyn TxPkgView>
        where
            A: 'static,
            T0: 'static,
        {
            Arc::clone(&self.0) as Arc<dyn TxPkgView>
        }

        /// Seal with an existing bytes slice (block decode path).
        pub(crate) fn from_decoded(tx: Transaction<A, T0>, bytes: Bytes) -> Self {
            Self(Arc::new(TxPkg::from_decoded(tx, bytes)))
        }
    }

    impl<A: ActionConf, T0: TxSign> From<Transaction<A, T0>> for TxRef<A, T0> {
        fn from(tx: Transaction<A, T0>) -> Self {
            TxRef::from_transaction(tx)
        }
    }

    impl<A: ActionConf, T0: TxSign> TxPkgView for TxRef<A, T0> {
        fn hash(&self) -> Hash {
            TxRef::hash(self)
        }
        fn hash_with_fee(&self) -> Hash {
            TxRef::hash_with_fee(self)
        }
        fn fee_purity(&self) -> u64 {
            TxRef::fee_purity(self)
        }
        fn bytes(&self) -> Bytes {
            TxRef::bytes(self)
        }
    }

    /// Sealed block package (spec §9): the typed block, its hash and its
    /// bytes (`intro || tx bytes`, spec §9.2 invariant).
    pub struct BlockPkg<A, T0> {
        block: Block<A, T0>,
        hash: Hash,
        bytes: Bytes,
    }

    impl<A, T0> BlockPkg<A, T0> {
        /// The typed block.
        pub fn block(&self) -> &Block<A, T0> {
            &self.block
        }
        /// Block hash (`hasher(height, intro)`).
        pub fn hash(&self) -> Hash {
            self.hash
        }
        /// Sealed wire bytes.
        pub fn bytes(&self) -> Bytes {
            self.bytes.clone()
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockPkg<A, T0> {
        /// Seal an assembled block: bytes = intro || each tx's bytes
        /// (assembled once), hash = hasher(height, intro) (spec §9.1
        /// construction path 2).
        pub fn from_block(block: Block<A, T0>, hasher: BlockHashFn) -> Self {
            let intro = block.header.encode_intro();
            let mut bytes = Vec::with_capacity(BLOCK_INTRO_SIZE + block.tx_bytes_len());
            bytes.extend_from_slice(&intro);
            for tx in &block.txs {
                bytes.extend_from_slice(tx.bytes().as_ref());
            }
            let hash = hasher(block.header.height, &intro);
            BlockPkg { block, hash, bytes: Bytes::from_vec(bytes) }
        }

        /// Seal a decoded block whose byte range already exists.
        pub(crate) fn from_decoded(
            block: Block<A, T0>,
            bytes: Bytes,
            hasher: BlockHashFn,
        ) -> Self {
            let intro = block.header.encode_intro();
            let hash = hasher(block.header.height, &intro);
            BlockPkg { block, hash, bytes }
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockView for BlockPkg<A, T0> {
        fn header(&self) -> &BlockHeader {
            &self.block.header
        }
        fn tx_hashes(&self) -> Vec<Hash> {
            self.block.tx_hashes()
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockPkgView for BlockPkg<A, T0> {
        fn hash(&self) -> Hash {
            BlockPkg::hash(self)
        }
        fn bytes(&self) -> Bytes {
            BlockPkg::bytes(self)
        }
    }

    /// Shared immutable block handle (spec §9).
    pub struct BlockRef<A, T0>(Arc<BlockPkg<A, T0>>);

    impl<A, T0> Clone for BlockRef<A, T0> {
        fn clone(&self) -> Self {
            Self(Arc::clone(&self.0))
        }
    }

    impl<A, T0> BlockRef<A, T0> {
        /// The typed block.
        pub fn block(&self) -> &Block<A, T0> {
            self.0.block()
        }
        /// Block hash.
        pub fn hash(&self) -> Hash {
            self.0.hash()
        }
        /// Sealed wire bytes.
        pub fn bytes(&self) -> Bytes {
            self.0.bytes()
        }
        /// The inner pkg.
        pub fn pkg(&self) -> &Arc<BlockPkg<A, T0>> {
            &self.0
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockRef<A, T0> {
        /// Prefix decode (spec §9.1 construction path 1): decode one
        /// block from the front of `buf` and return it with the consumed
        /// length. Batch callers split on the length; a caller that
        /// requires a single block checks `consumed == buf.len()`
        /// (or uses [`BlockRef::decode_exact`]).
        pub fn decode(buf: &[u8], hasher: BlockHashFn) -> Ret<(Self, usize)> {
            Self::decode_with(buf, hasher, false, |used| Bytes::from_vec(buf[..used].to_vec()))
        }

        /// Single-block decode: the whole buffer must be consumed.
        pub fn decode_exact(buf: &[u8], hasher: BlockHashFn) -> Ret<Self> {
            Self::decode_with(buf, hasher, true, |used| Bytes::from_vec(buf[..used].to_vec()))
                .map(|(block, _)| block)
        }

        /// Decode one block while sharing its input buffer with its transactions.
        pub fn decode_owned(bytes: Bytes, hasher: BlockHashFn) -> Ret<(Self, usize)> {
            Self::decode_with(&bytes, hasher, false, |used| bytes.slice(0, used))
        }

        /// Decode exactly one block while retaining its original input buffer.
        pub fn decode_exact_owned(bytes: Bytes, hasher: BlockHashFn) -> Ret<Self> {
            Self::decode_with(&bytes, hasher, true, |_| bytes.clone()).map(|(block, _)| block)
        }

        fn decode_with(
            buf: &[u8],
            hasher: BlockHashFn,
            exact: bool,
            original: impl FnOnce(usize) -> Bytes,
        ) -> Ret<(Self, usize)> {
            let (block, bytes, used) = super::block::decode_with(buf, exact, original)?;
            Ok((Self(Arc::new(BlockPkg::from_decoded(block, bytes, hasher))), used))
        }

        /// Seal an assembled block (builder finalize target).
        pub fn from_block(block: Block<A, T0>, hasher: BlockHashFn) -> Self {
            Self(Arc::new(BlockPkg::from_block(block, hasher)))
        }

        /// Erased pkg view for dyn consumers (state chunks, consensus).
        pub fn as_view(&self) -> Arc<dyn BlockPkgView>
        where
            A: 'static,
            T0: 'static,
        {
            Arc::clone(&self.0) as Arc<dyn BlockPkgView>
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockView for BlockRef<A, T0> {
        fn header(&self) -> &BlockHeader {
            BlockView::header(&*self.0)
        }
        fn tx_hashes(&self) -> Vec<Hash> {
            self.0.tx_hashes()
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockPkgView for BlockRef<A, T0> {
        fn hash(&self) -> Hash {
            BlockRef::hash(self)
        }
        fn bytes(&self) -> Bytes {
            BlockRef::bytes(self)
        }
    }
}

pub mod block {
    //! Block layer (spec §6/§9.1): the typed block, the prefix/exact
    //! decode pair and the assembling builder.

    use super::*;

    /// A full block (spec §6): header plus the typed transaction refs.
    /// The wire image is `intro || tx bytes` with each transaction
    /// self-delimiting from its `ty` byte (spec §9.2 invariant).
    #[derive(Clone)]
    pub struct Block<A, T0> {
        /// Header fields (intro).
        pub header: BlockHeader,
        /// Transactions in block order; tx 0 of a real block is the
        /// `Prelude`, checked by consensus (spec §8.7).
        pub txs: Vec<TxRef<A, T0>>,
    }

    impl<A, T0> std::fmt::Debug for Block<A, T0> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Block")
                .field("header", &self.header)
                .field("tx_count", &self.txs.len())
                .finish()
        }
    }

    impl<A, T0> Default for Block<A, T0> {
        fn default() -> Self {
            Block { header: BlockHeader::default(), txs: Vec::new() }
        }
    }

    impl<A, T0> Block<A, T0> {
        /// Empty block under `header`.
        pub fn new(header: BlockHeader) -> Self {
            Block { header, txs: Vec::new() }
        }

        /// Total byte length of the sealed tx images (assembly helper).
        pub fn tx_bytes_len(&self) -> usize {
            self.txs.iter().map(|t| t.bytes().len()).sum()
        }

        /// Tx identities in block order (merkle leaves, spec §7.4).
        pub fn tx_hashes(&self) -> Vec<Hash> {
            self.txs.iter().map(|t| t.hash_with_fee()).collect()
        }
    }

    impl<A: ActionConf, T0: TxSign> crate::types::BlockView for Block<A, T0> {
        fn header(&self) -> &BlockHeader {
            &self.header
        }
        fn tx_hashes(&self) -> Vec<Hash> {
            Block::tx_hashes(self)
        }
    }

    impl<A: ActionConf, T0: TxSign> Block<A, T0> {
        /// Single-block decode: intro followed by exactly `tx_count`
        /// self-delimiting transactions; any trailing byte is an error
        /// (spec §6). Batch inputs use [`decode_block_prefix`].
        pub fn decode_exact(buf: &[u8], hasher: BlockHashFn) -> Ret<BlockRef<A, T0>> {
            BlockRef::decode_exact(buf, hasher)
        }
    }

    /// Prefix decode of one block (spec §9.1): intro, then `tx_count`
    /// transactions, each self-delimiting from its `ty` byte (no length
    /// prefix — the consumed length is what splits a batch). Returns the
    /// block and the number of bytes consumed. The block hash is NOT
    /// computed here: it is sealed at [`BlockRef`] construction with the
    /// chain-provided hasher (spec §7.3).
    pub fn decode_block_prefix<A: ActionConf, T0: TxSign>(
        buf: &[u8],
    ) -> Ret<(Block<A, T0>, usize)> {
        decode_with(buf, false, |used| Bytes::from_vec(buf[..used].to_vec()))
            .map(|(block, _, used)| (block, used))
    }

    pub(super) fn decode_with<A: ActionConf, T0: TxSign>(
        buf: &[u8],
        exact: bool,
        original: impl FnOnce(usize) -> Bytes,
    ) -> Ret<(Block<A, T0>, Bytes, usize)> {
        let (header, intro_used) = BlockHeader::read_intro(buf)?;
        let mut r = Reader::new(buf);
        r.skip(intro_used)?;

        // Do not preallocate from the untrusted wire count (old comment
        // stands): a malformed u32::MAX count fails during bounded
        // decoding, not at allocation.
        let mut raw = Vec::new();
        for _ in 0..header.tx_count {
            let start = r.used();
            let tx = r.read_with(|rest| Transaction::<A, T0>::decode(rest))?;
            let used = r.used() - start;
            raw.push((tx, start, used));
        }
        let consumed = r.used();

        if exact && consumed != buf.len() {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("trailing bytes after block: consumed {consumed} of {}", buf.len()),
            ));
        }
        let block_bytes = original(consumed);
        let txs = raw
            .into_iter()
            .map(|(tx, start, used)| {
                TxRef::from_decoded(tx, block_bytes.slice(start, used))
            })
            .collect();

        Ok((Block { header, txs }, block_bytes, consumed))
    }

    /// Block builder (spec §9.1/§9.4): the only mutation path. Mining
    /// touches the header (nonce) without tx bytes; a coinbase change
    /// replaces tx 0 and recomputes the root through the merkle helpers.
    pub struct BlockBuilder<A, T0> {
        header: BlockHeader,
        txs: Vec<TxRef<A, T0>>,
    }

    impl<A, T0> BlockBuilder<A, T0> {
        /// Start from a header (fields editable below).
        pub fn new(header: BlockHeader) -> Self {
            BlockBuilder { header, txs: Vec::new() }
        }

        pub fn set_height(&mut self, height: u64) -> &mut Self {
            self.header.height = height;
            self
        }

        pub fn set_timestamp(&mut self, ts: u64) -> &mut Self {
            self.header.timestamp = Timestamp::from(ts);
            self
        }

        pub fn set_prev_hash(&mut self, h: Hash) -> &mut Self {
            self.header.prev_hash = h;
            self
        }

        pub fn set_mrklroot(&mut self, root: Hash) -> &mut Self {
            self.header.mrkl_root = root;
            self
        }

        pub fn set_nonce(&mut self, nonce: u32) -> &mut Self {
            self.header.nonce = nonce;
            self
        }

        pub fn set_difficulty(&mut self, difficulty: u32) -> &mut Self {
            self.header.difficulty = difficulty;
            self
        }

        pub fn set_witness_stage(&mut self, stage: [u8; 2]) -> &mut Self {
            self.header.witness_stage = stage;
            self
        }

        /// Push a transaction; the header count is kept in sync (old
        /// `push_transaction` + `sync_transaction_count`).
        pub fn push_transaction(&mut self, tx: TxRef<A, T0>) -> Rerr {
            Uint4::from_usize(self.txs.len() + 1)?;
            self.txs.push(tx);
            self.header.tx_count = self.txs.len() as u32;
            Ok(())
        }

        /// Replace a transaction and recompute the merkle root (old
        /// `replace_transaction`).
        pub fn replace_transaction(&mut self, idx: usize, tx: TxRef<A, T0>) -> Rerr {
            if idx >= self.txs.len() {
                return Err(errf!("transaction index {} out of range", idx));
            }
            self.txs[idx] = tx;
            self.update_mrklroot();
            Ok(())
        }

        /// Recompute the merkle root over the tx leaves in block order
        /// (spec §7.4; old `update_mrklroot`).
        pub fn update_mrklroot(&mut self) {
            let hashes = self.txs.iter().map(|t| t.hash_with_fee()).collect::<Vec<_>>();
            self.header.mrkl_root = calculate_mrklroot(&hashes);
        }

        /// Take the built block without sealing.
        pub fn build(self) -> Block<A, T0> {
            Block { header: self.header, txs: self.txs }
        }
    }

    impl<A: ActionConf, T0: TxSign> BlockBuilder<A, T0> {
        /// Seal: assemble the bytes as `intro || each tx's bytes` once
        /// and hash the intro with the chain hasher (spec §9.1 path 2).
        pub fn finalize(self, hasher: BlockHashFn) -> BlockRef<A, T0> {
            BlockRef::from_block(self.build(), hasher)
        }
    }
}


// ===========================================================================
// Acceptance tests (the byte-compat core). All golden data comes from the
// committed `fixtures` crate; provenance comments there point into the old
// implementation. The test action/prelude types below hand-implement the
// four-layer action traits (spec 4.1) with the exact wire layout of the
// mainnet `TransferHacTo` (kind 1) and `CoinbaseTx` (type 0) — the real
// types live in protocol/mint (batch 3), and action-derive is not a base
// dependency, so the base tests carry the smallest possible stand-ins.
// C5-ADAPTER note: the pinned `ActionConf::extra_signers()` has no address
// table parameter (contract #3), so the stand-in RequiredSigners carries
// INLINE addresses; the real mainnet RequiredSigners holds AddrOrPtr and
// needs `extra_signers(&self, addrs: &[Address])` — flagged in the progress
// file as a contract amendment for batch 3/8 and the macro.
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{resolve_ptr, ActionWire, ActScope};
    use crate::registry::sys_block_hasher;
    use fixtures::{genesis as fx_genesis, tx as fx_tx, wire_amount as fx_wa};
    use fixtures::{hex_decode, hex_encode};
    use std::sync::Arc;
    use sys::Account;

    use super::tx::sort_addresses;

    /// Big-endian array builder for fixed-size test constants.
    fn fixed_arr<const N: usize>(bytes: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        out
    }

    fn scriptmh_addr(n: u8) -> Address {
        let mut raw = [0u8; 21];
        raw[0] = Address::VERSION_SCRIPTMH;
        raw[1..].copy_from_slice(&[n; 20]);
        Address::from(raw)
    }

    // ---- test action set --------------------------------------------------

    /// Stand-in for the mainnet `TransferHacTo` (kind 1): wire = kind u16 BE
    /// || to AddrOrPtr::Addr (21) || hacash Amount. Its encoding for the
    /// fixture values is byte-identical to `STD_TX_ACTION_PAYLOAD_HEX`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TransferToAction {
        to: Address,
        hacash: Amount,
    }

    impl TransferToAction {
        fn new(to: Address, hacash: Amount) -> Self {
            TransferToAction { to, hacash }
        }
    }

    impl Encode for TransferToAction {
        fn size(&self) -> usize {
            2 + field::AddrOrPtr::Addr(self.to).size() + self.hacash.size()
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint2::from(Self::KIND).encode_to(out);
            field::AddrOrPtr::Addr(self.to).encode_to(out);
            self.hacash.encode_to(out);
        }
    }

    impl Decode for TransferToAction {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let kind: field::Uint2 = r.read()?;
            if kind.uint() != Self::KIND {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("kind {} is not {}", kind.uint(), Self::KIND),
                ));
            }
            let to: field::AddrOrPtr = r.read()?;
            let hacash: Amount = r.read()?;
            let to = to.real(&[])?;
            Ok((TransferToAction { to, hacash }, r.used()))
        }
    }

    impl ActionWire for TransferToAction {
        const NAME: &'static str = "transfer_hac_to";
    }

    impl ActionConf for TransferToAction {
        const KIND: u16 = 1;
        const SCOPE: ActScope = ActScope::TOP;
        const MIN_TX_TYPE: u8 = TX_TYPE_1;
    }

    /// Action whose `req_sign` declares extra targets resolved against the
    /// tx address table (old `TransferHacFromTo` shape, kind kept off the
    /// reserved 0x0414). `extra9` mirrors the legacy discount flag.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ReqSignAction {
        targets: Vec<field::AddrOrPtr>,
        extra9: bool,
    }

    impl Encode for ReqSignAction {
        fn size(&self) -> usize {
            2 + field::Uint1::SIZE + self.targets.iter().map(|t| t.size()).sum::<usize>()
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint2::from(Self::KIND).encode_to(out);
            field::ListW1::from(self.targets.clone())
                .expect("req_sign targets overflow")
                .encode_to(out);
        }
    }

    impl Decode for ReqSignAction {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let kind: field::Uint2 = r.read()?;
            if kind.uint() != Self::KIND {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("kind {} is not {}", kind.uint(), Self::KIND),
                ));
            }
            let targets: field::ListW1<field::AddrOrPtr> = r.read()?;
            Ok((ReqSignAction { targets: targets.into_vec(), extra9: false }, r.used()))
        }
    }

    impl ActionWire for ReqSignAction {
        const NAME: &'static str = "req_sign_test";
    }

    impl ActionConf for ReqSignAction {
        const KIND: u16 = 0x0901;
        const SCOPE: ActScope = ActScope::TOP;
        const MIN_TX_TYPE: u8 = TX_TYPE_1;

        fn req_sign(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
            self.targets.iter().map(|ptr| resolve_ptr(ptr, addrs)).collect()
        }

        fn extra9(&self) -> bool {
            self.extra9
        }
    }

    /// Stand-in for the `RequiredSigners` guard (kind 0x0414): declares the
    /// type-3 extra signer set E through [`ActionConf::extra_signers`].
    /// C5-ADAPTER: carries INLINE addresses because the pinned
    /// `extra_signers()` signature has no address table (see module docs).
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RequiredSignersAction {
        signers: Vec<Address>,
    }

    impl Encode for RequiredSignersAction {
        fn size(&self) -> usize {
            2 + field::Uint2::SIZE + self.signers.iter().map(|t| t.size()).sum::<usize>()
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint2::from(Self::KIND).encode_to(out);
            field::ListW2::from(self.signers.clone())
                .expect("RequiredSigners overflow")
                .encode_to(out);
        }
    }

    impl Decode for RequiredSignersAction {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let kind: field::Uint2 = r.read()?;
            if kind.uint() != Self::KIND {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("kind {} is not {}", kind.uint(), Self::KIND),
                ));
            }
            let signers: field::ListW2<Address> = r.read()?;
            Ok((RequiredSignersAction { signers: signers.into_vec() }, r.used()))
        }
    }

    impl ActionWire for RequiredSignersAction {
        const NAME: &'static str = "required_signers_test";
    }

    impl ActionConf for RequiredSignersAction {
        const KIND: u16 = REQUIRED_SIGNERS_KIND;
        const SCOPE: ActScope = ActScope::TOP_GUARD_UNIQUE;
        const MIN_TX_TYPE: u8 = TX_TYPE_2;

        fn extra_signers(&self, _addrs: &[Address]) -> Ret<Vec<Address>> {
            Ok(self.signers.clone())
        }
    }

    /// The closed test action set — the stand-in shape of the leaf's
    /// macro-generated enum: per-instance kind dispatch, fail-closed
    /// trait consts (contract #3 convention), Encode/Decode keeping the
    /// kind prefix, unlisted kinds rejected.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TestAction {
        Transfer(TransferToAction),
        ReqSign(ReqSignAction),
        Signers(RequiredSignersAction),
    }

    impl Encode for TestAction {
        fn size(&self) -> usize {
            match self {
                Self::Transfer(a) => a.size(),
                Self::ReqSign(a) => a.size(),
                Self::Signers(a) => a.size(),
            }
        }
        fn encode_to(&self, out: &mut Vec<u8>) {
            match self {
                Self::Transfer(a) => a.encode_to(out),
                Self::ReqSign(a) => a.encode_to(out),
                Self::Signers(a) => a.encode_to(out),
            }
        }
    }

    impl Decode for TestAction {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            if buf.len() < 2 {
                return Err(errc(codes::INVALID_FORMAT, "truncated action kind"));
            }
            let kind = u16::from_be_bytes([buf[0], buf[1]]);
            match kind {
                TransferToAction::KIND => {
                    let (a, used) = TransferToAction::decode(buf)?;
                    Ok((Self::Transfer(a), used))
                }
                ReqSignAction::KIND => {
                    let (a, used) = ReqSignAction::decode(buf)?;
                    Ok((Self::ReqSign(a), used))
                }
                RequiredSignersAction::KIND => {
                    let (a, used) = RequiredSignersAction::decode(buf)?;
                    Ok((Self::Signers(a), used))
                }
                other => Err(errc(
                    codes::INVALID_FORMAT,
                    format!("kind {} is not on the TestAction list", other),
                )),
            }
        }
    }

    impl ActionWire for TestAction {
        const NAME: &'static str = "TestAction";
    }

    impl ActionConf for TestAction {
        // Fail-closed placeholders (contract #3 convention): the enum
        // dispatches per instance; these exist only to satisfy the bound.
        const KIND: u16 = 0;
        const SCOPE: ActScope = ActScope::CALL_ONLY;
        const MIN_TX_TYPE: u8 = u8::MAX;

        fn req_sign(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
            match self {
                Self::Transfer(a) => a.req_sign(addrs),
                Self::ReqSign(a) => a.req_sign(addrs),
                Self::Signers(a) => a.req_sign(addrs),
            }
        }

        fn extra_signers(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
            match self {
                Self::Transfer(a) => a.extra_signers(addrs),
                Self::ReqSign(a) => a.extra_signers(addrs),
                Self::Signers(a) => a.extra_signers(addrs),
            }
        }

        fn extra9(&self) -> bool {
            match self {
                Self::Transfer(a) => a.extra9(),
                Self::ReqSign(a) => a.extra9(),
                Self::Signers(a) => a.extra9(),
            }
        }
    }

    // ---- test type-0 prelude body (mainnet CoinbaseTx wire) ---------------

    /// Stand-in for mint's `CoinbaseTx` (spec 5.2): wire = ty(0) || address
    /// || reward || message (Fixed16) || exist(1); exist=1 extends with
    /// miner_nonce(32) + witness_count(Uint1). The genesis fixture's
    /// coinbase has exist=0 and encodes to exactly
    /// `GENESIS_COINBASE_TX_HEX`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestPreludeTx {
        address: Address,
        reward: Amount,
        message: field::Fixed16,
        exist: bool,
        miner_nonce: Hash,
        witness_count: u8,
    }

    impl TestPreludeTx {
        /// The genesis fixture's coinbase, typed.
        fn genesis_fixture() -> Self {
            TestPreludeTx {
                address: Address::from(fixed_arr::<21>(&hex_decode(
                    fx_genesis::GENESIS_REWARD_ADDRESS_HEX,
                ))),
                reward: Amount::decode(&hex_decode(fx_genesis::GENESIS_COINBASE_REWARD_HEX))
                    .expect("reward")
                    .0,
                message: field::Fixed16::from(fixed_arr::<16>(&hex_decode(
                    fx_genesis::GENESIS_COINBASE_MESSAGE_HEX,
                ))),
                exist: false,
                miner_nonce: Hash::default(),
                witness_count: 0,
            }
        }
    }

    impl Encode for TestPreludeTx {
        fn size(&self) -> usize {
            let base =
                1 + self.address.size() + self.reward.size() + self.message.size() + 1;
            if self.exist {
                base + self.miner_nonce.size() + 1
            } else {
                base
            }
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            field::Uint1::from(TX_TYPE_PRELUDE).encode_to(out);
            self.address.encode_to(out);
            self.reward.encode_to(out);
            self.message.encode_to(out);
            field::Uint1::from(u8::from(self.exist)).encode_to(out);
            if self.exist {
                self.miner_nonce.encode_to(out);
                field::Uint1::from(self.witness_count).encode_to(out);
            }
        }
    }

    impl Decode for TestPreludeTx {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let ty: field::Uint1 = r.read()?;
            if ty.uint() != TX_TYPE_PRELUDE {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("prelude codec got type {}", ty.uint()),
                ));
            }
            let address: Address = r.read()?;
            let reward: Amount = r.read()?;
            let message: field::Fixed16 = r.read()?;
            let exist: field::Uint1 = r.read()?;
            let exist = exist.uint() != 0;
            let (miner_nonce, witness_count) = if exist {
                let nonce: Hash = r.read()?;
                let count: field::Uint1 = r.read()?;
                (nonce, count.uint())
            } else {
                (Hash::default(), 0)
            };
            Ok((
                TestPreludeTx { address, reward, message, exist, miner_nonce, witness_count },
                r.used(),
            ))
        }
    }

    impl TxProtocol for TestPreludeTx {
        type Action = TestAction;

        fn ty(&self) -> u8 {
            TX_TYPE_PRELUDE
        }
        fn main(&self) -> Address {
            self.address
        }
        fn fee(&self) -> &Amount {
            Amount::zero_ref()
        }
        fn fee_pay(&self) -> Amount {
            Amount::zero()
        }
        fn fee_got(&self) -> Amount {
            Amount::zero()
        }
        fn author(&self) -> Option<Address> {
            Some(self.address)
        }
        fn block_reward(&self) -> Option<&Amount> {
            Some(&self.reward)
        }
        fn block_message(&self) -> Option<&field::Fixed16> {
            Some(&self.message)
        }
        fn fee_receiver(&self) -> Option<Address> {
            Some(self.address)
        }
        fn mempool_policy(&self) -> MempoolPolicy {
            MempoolPolicy::Forbidden
        }
        fn is_block_prelude(&self) -> bool {
            true
        }
    }

    impl TxSign for TestPreludeTx {
        fn hash(&self) -> Hash {
            Hash::from(sys::calculate_hash(self.encode()))
        }
        fn verify_signature(&self) -> Rerr {
            Err(sys::errf!("cannot verify signature on prelude tx"))
        }
    }

    // ---- golden vectors (spec 7.1 / old std_tx_golden_vectors) -----------

    /// The locked type-1/2/3 vectors: typed construction, wire bytes, both
    /// hash mirrors, the sign digest rule, the signed roundtrip and the
    /// real ECDSA verification.
    #[test]
    fn std_tx_golden_vectors_typed_roundtrip_and_hashes() {
        let acc = Account::create_by("123456").expect("fixture account");
        let main = Address::from(*acc.address());
        assert_eq!(hex_encode(main.as_bytes()), fx_tx::STD_TX_MAIN_ADDRESS_HEX);
        assert_eq!(
            hex_encode(&acc.public_key().serialize_compressed()),
            fx_tx::STD_TX_PUBLIC_KEY_HEX
        );
        let fee = Amount::from("1:244").expect("fixture fee");
        let act = TransferToAction::new(main, Amount::from("1:244").expect("action amount"));

        // The hand-implemented action must be byte-identical to the locked
        // payload (kind prefix + 21-byte address + Amount) and must decode
        // back to the same typed value.
        assert_eq!(hex_encode(&act.encode()), fx_tx::STD_TX_ACTION_PAYLOAD_HEX);
        let (back, used) =
            TransferToAction::decode(&hex_decode(fx_tx::STD_TX_ACTION_PAYLOAD_HEX)).unwrap();
        assert_eq!(used, 26);
        assert_eq!(back, act);

        for v in fx_tx::STD_TX_VECTORS {
            // Typed construction of the unsigned transaction (wire per
            // spec 5.1: ty Uint1, ts Uint5, addrlist, fee, Uint2-count
            // kind-prefixed actions, SignW2, gas_max Uint1, ano_mark F1).
            let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard_by(
                v.tx_type,
                main,
                fee.clone(),
                fx_tx::STD_TX_TIMESTAMP,
            )
            .expect("standard tx build");
            if v.tx_type == TX_TYPE_3 {
                b.set_gas_max(fx_tx::STD_TX_TYPE3_GAS_MAX).expect("gas_max");
            }
            b.push_action(TestAction::Transfer(act.clone())).expect("push action");
            let tx = b.build();

            // Wire == locked unsigned bytes.
            assert_eq!(hex_encode(&tx.encode()), v.unsigned_hex, "{} unsigned", v.name);
            // Both hash mirrors (spec 7.1).
            assert_eq!(hex_encode(tx.hash().as_ref()), v.hash_hex, "{} hash", v.name);
            assert_eq!(
                hex_encode(tx.hash_with_fee().as_ref()),
                v.hash_with_fee_hex,
                "{} hash_with_fee",
                v.name
            );
            // Main signer digest rule (spec 7.2 / old sign_hash_for).
            assert_eq!(
                hex_encode(sign_hash_for(&tx, &main).as_ref()),
                v.main_sign_digest_hex,
                "{} sign digest",
                v.name
            );

            // Signing through the builder reproduces the locked signed
            // bytes byte for byte (fill_sign_account digest rule included).
            let mut sb = TxBuilder::from_transaction(tx.clone());
            sb.fill_sign_account(&acc).expect("fill sign");
            let signed = sb.build();
            assert_eq!(hex_encode(&signed.encode()), v.signed_hex, "{} signed", v.name);

            // Decode the signed bytes: re-encode identity, and the hashes
            // computed once at TxRef construction match the mirrors
            // (spec 7.5). The attached fixture signature verifies with real
            // ECDSA over the canonical digest.
            let r = TxRef::<TestAction, TestPreludeTx>::decode(sys::Bytes::from_vec(
                hex_decode(v.signed_hex),
            ))
            .expect("signed decode");
            assert_eq!(hex_encode(r.bytes().as_ref()), v.signed_hex);
            assert_eq!(hex_encode(r.hash().as_ref()), v.hash_hex);
            assert_eq!(hex_encode(r.hash_with_fee().as_ref()), v.hash_with_fee_hex);
            r.tx().verify_signature().expect("signature verify");

            // Truncated input must not decode; trailing bytes are rejected
            // (exact consumption).
            let short = hex_decode(v.signed_hex);
            let mut cut = short.clone();
            cut.pop();
            assert!(
                TxRef::<TestAction, TestPreludeTx>::decode(sys::Bytes::from_vec(cut))
                    .is_err()
            );
            let mut long = short.clone();
            long.push(0xFF);
            assert!(
                TxRef::<TestAction, TestPreludeTx>::decode(sys::Bytes::from_vec(long))
                    .is_err()
            );
        }
    }

    #[test]
    fn block_owned_codecs_retain_input_and_transaction_ranges() {
        let wire = hex_decode(fx_genesis::GENESIS_BLOCK_HEX);
        let bytes = sys::Bytes::from_vec(wire.repeat(2));
        type Ref = BlockRef<TestAction, TestPreludeTx>;
        let (first, used) = Ref::decode_owned(bytes.clone(), sys_block_hasher).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(first.bytes().as_ptr(), bytes.as_ptr());
        assert_eq!(first.block().txs[0].bytes().as_ptr(), bytes[BLOCK_INTRO_SIZE..].as_ptr());
        assert!(Ref::decode_exact_owned(bytes.clone(), sys_block_hasher).is_err());
        let second = Ref::decode_exact_owned(bytes.slice(used, used), sys_block_hasher).unwrap();
        assert_eq!(second.bytes().as_ptr(), bytes[used..].as_ptr());
        assert_eq!(second.hash(), first.hash());
        assert!(Ref::decode_owned(bytes.slice(0, used - 1), sys_block_hasher).is_err());
    }

    #[test]
    fn truncated_transaction_rejects_untrusted_action_count() {
        let bytes = hex_decode(fx_tx::STD_TX_VECTORS[1].signed_hex);
        let mut reader = field::Reader::new(&bytes);
        let _: field::Uint1 = reader.read().unwrap();
        let _: Timestamp = reader.read().unwrap();
        let _: field::AddrOrList = reader.read().unwrap();
        let _: Amount = reader.read().unwrap();
        let mut malformed = bytes[..reader.used()].to_vec();
        malformed.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(TxRef::<TestAction, TestPreludeTx>::decode(sys::Bytes::from_vec(malformed)).is_err());
    }

    /// Genesis block fixture: intro fields, coinbase prelude decode, intro
    /// re-encode identity, and the single-leaf merkle root over the
    /// coinbase `hash_with_fee`. The BLOCK hash itself is x16rs on mainnet
    /// (out of this wave's scope per the orchestrator note), so only the
    /// hasher-delegation fact is asserted (via the injected test hasher).
    #[test]
    fn genesis_block_intro_coinbase_and_merkle_leaf() {
        let block_bytes = hex_decode(fx_genesis::GENESIS_BLOCK_HEX);
        assert_eq!(block_bytes.len(), 131);

        // Intro-only decode matches the sliced consts.
        let intro = hex_decode(fx_genesis::GENESIS_INTRO_HEX);
        let header = BlockHeader::decode_intro(&intro).expect("intro decode");
        assert_eq!(header.version, 1);
        assert_eq!(header.height, fx_genesis::GENESIS_HEIGHT);
        assert_eq!(header.timestamp.value(), fx_genesis::GENESIS_TIMESTAMP);
        assert_eq!(header.prev_hash, Hash::default());
        assert_eq!(hex_encode(header.mrkl_root.as_ref()), fx_genesis::GENESIS_MRKL_ROOT_HEX);
        assert_eq!(header.tx_count, 1);
        assert_eq!(header.nonce, fx_genesis::GENESIS_NONCE);
        assert_eq!(header.difficulty, fx_genesis::GENESIS_DIFFICULTY);
        assert_eq!(header.witness_stage, fx_genesis::GENESIS_WITNESS_STAGE);
        // Re-encode intro == original bytes (spec 7.3 invariant).
        assert_eq!(hex_encode(&header.encode_intro()), fx_genesis::GENESIS_INTRO_HEX);

        // Full block prefix decode (self-delimiting tx after the intro).
        let (block, used) =
            decode_block_prefix::<TestAction, TestPreludeTx>(&block_bytes)
                .expect("genesis decode");
        assert_eq!(used, block_bytes.len());
        assert_eq!(block.header, header);
        assert_eq!(block.txs.len(), 1);

        // The coinbase decodes as the Prelude variant with the genesis
        // reward address / 1 HAC reward / message, exist flag clear.
        let cb = &block.txs[0];
        assert_eq!(hex_encode(cb.bytes().as_ref()), fx_genesis::GENESIS_COINBASE_TX_HEX);
        match cb.tx() {
            Transaction::Prelude(p) => {
                assert_eq!(p, &TestPreludeTx::genesis_fixture());
                assert_eq!(p.ty(), TX_TYPE_PRELUDE);
                assert!(p.is_block_prelude());
                assert_eq!(p.mempool_policy(), MempoolPolicy::Forbidden);
                assert_eq!(
                    hex_encode(p.block_reward().expect("reward").encode().as_slice()),
                    fx_genesis::GENESIS_COINBASE_REWARD_HEX
                );
                let msg = p.block_message().expect("message");
                assert_eq!(msg.as_bytes(), fx_genesis::GENESIS_COINBASE_MESSAGE.as_bytes());
                assert!(p.verify_signature().is_err(), "prelude has no signature");
            }
            Transaction::Standard(_) => panic!("genesis coinbase must decode as Prelude"),
        }

        // Prelude hash mirror: hash_with_fee == hash == sha3(full encode).
        assert_eq!(cb.hash(), cb.hash_with_fee());
        assert_eq!(
            hex_encode(cb.hash_with_fee().as_ref()),
            hex_encode(&sys::calculate_hash(cb.bytes().as_ref()))
        );

        // Single-leaf merkle root equals the genesis mrkl-root const.
        assert_eq!(
            calculate_mrklroot(&[cb.hash_with_fee()]),
            Hash::from(fixed_arr::<32>(&hex_decode(fx_genesis::GENESIS_MRKL_ROOT_HEX)))
        );

        // Genesis block hash: the mainnet value needs x16rs (not ported in
        // this wave). With the injected TEST hasher the pkg hash is exactly
        // hasher(height, intro) — the delegation fact, not the PoW value.
        let gref = BlockRef::<TestAction, TestPreludeTx>::decode_exact(
            &block_bytes,
            sys_block_hasher,
        )
        .expect("genesis block ref");
        assert_eq!(
            gref.hash(),
            sys_block_hasher(fx_genesis::GENESIS_HEIGHT, &header.encode_intro())
        );
        // Sealed bytes == intro || tx bytes (spec 9.2 invariant).
        let mut expect_bytes = header.encode_intro().to_vec();
        expect_bytes.extend_from_slice(cb.bytes().as_ref());
        assert_eq!(gref.bytes().as_ref(), &expect_bytes[..]);
    }

    /// WireAmount semantics: non-canonical semantic zeros are accepted ONLY
    /// by the WireAmount codec (action payload fields such as
    /// HacdInscPush.protocol_cost, batch 3); the tx fee field is a plain
    /// `Amount` (spec 5.1) and rejects them. Canonical amounts flowing
    /// through the tx fee path re-encode byte-identically.
    #[test]
    fn wire_amount_semantics_and_fee_wire_preservation() {
        // Accepted non-canonical semantic zeros: wire preserved verbatim.
        for case in [
            fx_wa::WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX,
            fx_wa::WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX,
        ] {
            let raw = hex_decode(case);
            let (wa, used) = field::WireAmount::decode(&raw).expect(case);
            assert_eq!(used, raw.len(), "{} consumed length", case);
            assert_eq!(wa.wire(), &raw[..], "{} wire preserved", case);
            assert_eq!(wa.encode(), raw, "{} re-encode preserves bytes", case);
            assert_eq!(wa.amount(), &Amount::zero(), "{} semantic zero", case);
            assert!(!wa.is_canonical_wire(), "{} not canonical", case);
            // ... while the plain Amount decode (the tx fee path) rejects.
            assert!(
                Amount::decode(&raw).is_err(),
                "{} must be rejected by the tx fee (Amount) path",
                case
            );
        }

        // Canonical zero and canonical one-HAC are plain amounts.
        let (zero, used) =
            field::WireAmount::decode(&hex_decode(fx_wa::WIRE_AMOUNT_CANONICAL_ZERO_HEX))
                .unwrap();
        assert_eq!(used, 2);
        assert!(zero.is_canonical_wire());
        let raw_one = hex_decode(fx_wa::WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX);
        let (one, used) = field::WireAmount::decode(&raw_one).unwrap();
        assert_eq!(used, 3);
        assert_eq!(one.amount(), &Amount::from("1:248").unwrap());

        // The rejected shapes fail in both decoders.
        for case in [
            fx_wa::WIRE_AMOUNT_REJECT_LEADING_ZERO_HEX,
            fx_wa::WIRE_AMOUNT_REJECT_MULTIBYTE_ALL_ZERO_HEX,
            fx_wa::WIRE_AMOUNT_REJECT_DIST_MIN_HEX,
        ] {
            let raw = hex_decode(case);
            assert!(field::WireAmount::decode(&raw).is_err(), "{}", case);
            assert!(Amount::decode(&raw).is_err(), "{}", case);
        }

        // Fee wire preservation through the tx path: build a type-2 tx with
        // the canonical fixture fee; the re-encoded fee section equals the
        // original wire bytes (offsets per the vector layout: ty 1 + ts 5 +
        // single addrlist 21 = fee at 27).
        let acc = Account::create_by_secret_key_value([11u8; 32]).unwrap();
        let main = Address::from(*acc.address());
        let (fee, used) = Amount::decode(&raw_one).unwrap();
        assert_eq!(used, raw_one.len());
        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard_by(
            TX_TYPE_2,
            main,
            fee,
            1_755_223_764,
        )
        .unwrap();
        b.push_action(TestAction::Transfer(TransferToAction::new(main, Amount::mei(1)))).unwrap();
        let wire = b.build().encode();
        assert_eq!(&wire[27..30], &raw_one[..], "fee bytes preserved in re-encode");
    }

    /// Batch decode: genesis + a synthetic height-1 block split correctly
    /// by the consumed length; single-block decode rejects trailing bytes;
    /// version != 1 is rejected; the builder assembles bytes once and the
    /// block hash delegates to the injected hasher; the intro width checks
    /// make a re-encoded intro equal the read bytes.
    #[test]
    fn block_batch_prefix_decode_exact_and_version_rules() {
        let genesis = hex_decode(fx_genesis::GENESIS_BLOCK_HEX);
        let intro = hex_decode(fx_genesis::GENESIS_INTRO_HEX);

        // Synthetic height-1 block with one signed type-2 tx (real keys).
        let acc = Account::create_by_secret_key_value([7u8; 32]).unwrap();
        let main = Address::from(*acc.address());
        let mut tb = TxBuilder::<TestAction, TestPreludeTx>::standard_by(
            TX_TYPE_2,
            main,
            Amount::mei(1),
            1_755_223_765,
        )
        .unwrap();
        tb.push_action(TestAction::Transfer(TransferToAction::new(main, Amount::mei(1)))).unwrap();
        tb.fill_sign_account(&acc).unwrap();
        let txref = tb.finalize();
        let mut bb = BlockBuilder::new(BlockHeader {
            height: 1,
            prev_hash: Hash::from(sys::calculate_hash(&genesis[..89])),
            timestamp: field::Timestamp::from(1_755_223_770),
            ..BlockHeader::default()
        });
        bb.push_transaction(txref).expect("push tx");
        bb.update_mrklroot();
        let second = bb.finalize(sys_block_hasher);

        // Sealed bytes = intro || tx bytes (assembled once, spec 9.1), and
        // the header tx count stays in sync with the pushed transactions.
        let mut expect = second.block().header.encode_intro().to_vec();
        expect.extend_from_slice(&second.bytes().as_ref()[89..]);
        assert_eq!(second.bytes().as_ref(), &expect[..]);
        assert_eq!(second.block().header.tx_count, 1);
        // The pkg hash delegates: hasher(height, intro).
        assert_eq!(
            second.hash(),
            sys_block_hasher(1, &second.block().header.encode_intro())
        );

        // Batch: prefix decode splits exactly at the genesis boundary.
        let mut batch = genesis.clone();
        batch.extend_from_slice(second.bytes().as_ref());
        let (g1, used) = decode_block_prefix::<TestAction, TestPreludeTx>(&batch)
            .expect("batch block 1");
        assert_eq!(used, genesis.len(), "prefix consumed the whole first block");
        assert_eq!(g1.txs.len(), 1);
        // The genesis tx bytes are sub-ranges of the block's own buffer.
        assert_eq!(
            hex_encode(g1.txs[0].bytes().as_ref()),
            fx_genesis::GENESIS_COINBASE_TX_HEX
        );

        let (b2, used2) = decode_block_prefix::<TestAction, TestPreludeTx>(&batch[used..])
            .expect("batch block 2");
        assert_eq!(used + used2, batch.len(), "batch fully consumed");
        assert_eq!(b2.header.height, 1);
        assert_eq!(b2.txs.len(), 1);
        assert_eq!(b2.txs[0].hash(), second.block().txs[0].hash());

        // Single-block decode rejects trailing bytes (whole batch input) ...
        assert!(
            BlockRef::<TestAction, TestPreludeTx>::decode_exact(&batch, sys_block_hasher)
                .is_err(),
            "trailing bytes after one block must fail"
        );
        // ... but each block alone decodes exactly.
        BlockRef::<TestAction, TestPreludeTx>::decode_exact(&genesis, sys_block_hasher)
            .expect("genesis exact");
        let b2ref = BlockRef::<TestAction, TestPreludeTx>::decode_exact(
            &batch[used..],
            sys_block_hasher,
        )
        .expect("second exact");
        assert_eq!(b2ref.bytes().as_ref(), &batch[used..]);

        // version != 1 rejected at the intro read.
        let mut bad = genesis.clone();
        bad[0] = 2;
        assert!(decode_block_prefix::<TestAction, TestPreludeTx>(&bad).is_err());
        assert!(
            BlockRef::<TestAction, TestPreludeTx>::decode_exact(&bad, sys_block_hasher)
                .is_err()
        );

        // Intro width checks: truncated / overlong intros are rejected, and
        // ANY 89-byte version-1 intro round-trips byte-identically (nonce,
        // difficulty and witness_stage are opaque fields, spec 7.3).
        assert!(BlockHeader::decode_intro(&intro[..88]).is_err());
        let mut over = intro.clone();
        over.push(0);
        assert!(BlockHeader::decode_intro(&over).is_err());
        let mut patched = intro.clone();
        patched[80] = 0xAB; // inside the nonce field
        patched[88] = 0x07; // witness stage byte 2
        let back = BlockHeader::decode_intro(&patched).unwrap();
        assert_eq!(back.encode_intro().to_vec(), patched);
    }

    /// Merkle math (spec 7.4): empty = zero, single = identity, pairwise
    /// merge with odd self-merge, and the prelude modify/update helpers
    /// equal a full recompute after a coinbase change (2..5 leaves).
    #[test]
    fn merkle_pairwise_odd_empty_and_prelude_helpers() {
        let leaf = |i: u8| Hash::from(sys::calculate_hash([i]));
        let merge = |l: &Hash, r: &Hash| {
            let mut pair = Vec::with_capacity(64);
            pair.extend_from_slice(l.as_ref());
            pair.extend_from_slice(r.as_ref());
            Hash::from(sys::calculate_hash(pair))
        };

        // Empty list is the zero hash; a single leaf is its own root.
        assert_eq!(calculate_mrklroot(&[]), Hash::default());
        let l0 = leaf(0);
        assert_eq!(calculate_mrklroot(&[l0]), l0);

        // Odd count: the last leaf merges with itself.
        let (a, b, c) = (leaf(1), leaf(2), leaf(3));
        let layer = [merge(&a, &b), merge(&c, &c)];
        assert_eq!(calculate_mrklroot(&[a, b, c]), merge(&layer[0], &layer[1]));

        // Even count: plain pairwise.
        let (d, e, f, g) = (leaf(4), leaf(5), leaf(6), leaf(7));
        let layer = [merge(&d, &e), merge(&f, &g)];
        assert_eq!(calculate_mrklroot(&[d, e, f, g]), merge(&layer[0], &layer[1]));

        // Prelude helpers: update(new_cb, modify(old)) == root of the list
        // with leaf 0 replaced (old codec/block.rs:303-331 port).
        for n in [2usize, 3, 4, 5] {
            let leaves: Vec<Hash> = (0..n as u8).map(leaf).collect();
            let new_cb = leaf(200);
            let modified = calculate_mrkl_prelude_modify(&leaves);
            let updated = calculate_mrkl_prelude_update(new_cb, &modified);
            let mut rebuilt = vec![new_cb];
            rebuilt.extend_from_slice(&leaves[1..]);
            assert_eq!(updated, calculate_mrklroot(&rebuilt), "n = {}", n);
        }
        // A single-leaf block has no modify entries.
        assert!(calculate_mrkl_prelude_modify(&[l0]).is_empty());
    }

    /// Fee purity pricing (old test port): the u232 mempool view saturates
    /// to `u64::MAX`, the consensus checked view errors past it, and the
    /// nested-floor relation between the 232 and 238 views holds.
    #[test]
    fn fee_purity_u232_saturating_checked_and_238_relation() {
        let acc = Account::create_by_secret_key_value([3u8; 32]).unwrap();
        let main = Address::from(*acc.address());

        // Saturation: fee ~ u128::MAX/2 over a small billing size.
        let huge = Amount::coin_u128(u128::MAX / 2, UNIT_SHUO);
        let tx = StandardTx::<TestAction>::new(TX_TYPE_2, main, huge).unwrap();
        assert_eq!(tx.fee_purity(), u64::MAX);
        assert_eq!(tx.fee_purity_in(UNIT_SHUO), u64::MAX);
        assert!(
            tx.fee_purity_checked().is_err(),
            "protocol-fee path must reject purity above u64::MAX"
        );

        // Moderate fee: exact u232 quotient plus the 238 nested-floor rule.
        let fee = Amount::coin_u128(123_456_789_000_555, UNIT_SHUO);
        let tx = StandardTx::<TestAction>::new(TX_TYPE_2, main, fee).unwrap();
        let size = tx.billing_size().expect("billing size") as u128;
        let p232 = tx.fee_purity_in(UNIT_SHUO);
        assert_eq!(p232, (123_456_789_000_555 / size) as u64);
        assert!(p232 < u64::MAX);
        assert_eq!(tx.fee_purity_checked().expect("checked"), p232);
        let p238 = tx.fee_purity_in(field::UNIT_238);
        assert!(
            (p238 as u128) * 1_000_000 <= p232 as u128
                && (p232 as u128) < (p238 as u128 + 1) * 1_000_000,
            "p232={p232} p238={p238}"
        );

        // A decimal "1:244"-style fee through the checked path (fee_got ==
        // fee without extra9 actions; empty-action billing size).
        let fee244 = Amount::from("1:244").unwrap();
        let tx = StandardTx::<TestAction>::new(TX_TYPE_2, main, fee244).unwrap();
        let expected =
            tx.fee_got().to_unit_u128(UNIT_SHUO).unwrap() / tx.billing_size().unwrap() as u128;
        assert_eq!(tx.fee_purity_checked().unwrap() as u128, expected);

        // Type-3 purity divides by the canonical (SignW2-normalized) size:
        // empty sign list (2 bytes) becomes prefix + one 97-byte item.
        let mut t3 = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_3,
            main,
            Amount::from("1:244").unwrap(),
        )
        .unwrap();
        t3.push_action(TestAction::Transfer(TransferToAction::new(main, Amount::mei(1))))
            .unwrap();
        let tx3 = t3.build();
        let canonical = tx3.billing_size().unwrap();
        assert_eq!(canonical, Encode::size(&tx3) - 2 + 2 + 97);
        let expected = tx3.fee_got().to_unit_u128(UNIT_SHUO).unwrap() / canonical as u128;
        assert_eq!(tx3.fee_purity_checked().unwrap() as u128, expected);
        assert_eq!(tx3.fee_purity(), expected.min(u64::MAX as u128) as u64);
    }

    /// Legacy extra9 fee_got discount: non-type-3 with an extra9 action
    /// lowers the miner fee by one unit (only when the unit allows); type 3
    /// never discounts.
    #[test]
    fn extra9_fee_got_discount_rule() {
        let main = Address::from([0u8; 21]);
        let fee = Amount::from("1:244").unwrap();

        // unit 244 > 1: discount applies for a non-type-3 tx.
        let mut t2 = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_2, main, fee.clone(),
        )
        .unwrap();
        t2.push_action(TestAction::ReqSign(ReqSignAction { targets: Vec::new(), extra9: true })).unwrap();
        let tx = t2.build();
        assert_eq!(tx.fee_got(), fee.unit_sub(1).unwrap());
        assert_ne!(tx.fee_got(), *tx.fee());

        // Type 3: no discount, even with extra9 actions.
        let mut t3 = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_3, main, fee.clone(),
        )
        .unwrap();
        t3.push_action(TestAction::ReqSign(ReqSignAction { targets: Vec::new(), extra9: true })).unwrap();
                let built3 = t3.build();
        assert_eq!(built3.fee_got(), *built3.fee());

        // No extra9 action: fee_got == fee.
        let mut plain = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_2, main, fee.clone(),
        )
        .unwrap();
        plain.push_action(TestAction::ReqSign(ReqSignAction { targets: Vec::new(), extra9: false })).unwrap();
                let built_plain = plain.build();
        assert_eq!(built_plain.fee_got(), *built_plain.fee());

        // Unit <= 1: no discount (old guard `fee.unit() > 1`).
        let mut low = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_2, main, Amount::coin(5, 1),
        )
        .unwrap();
        low.push_action(TestAction::ReqSign(ReqSignAction { targets: Vec::new(), extra9: true })).unwrap();
                let built_low = low.build();
        assert_eq!(built_low.fee_got(), *built_low.fee());
    }

    // ---- signer rules -----------------------------------------------------

    /// Type-1/2 req_sign: main first, action targets resolved against the
    /// address table keeping only privkey addresses, insertion-order dedup
    /// (old req_sign_for; a SCRIPTMH target cannot sign).
    #[test]
    fn legacy_req_sign_filters_privkey_and_dedups() {
        let acc = Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let main = Address::from(*acc.address());
        let other = Account::create_by_secret_key_value([10u8; 32]).unwrap();
        let other_addr = Address::from(*other.address());
        let scriptmh = scriptmh_addr(7);

        let addrlist = AddrOrList::from_list(vec![main, scriptmh, other_addr]).expect("addrlist");
        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_1,
            main,
            Amount::mei(1),
        )
        .unwrap();
        b.set_addrlist(addrlist.clone()).unwrap();
        // Targets: scriptmh (dropped), other twice (deduped), main again
        // (deduped against the head), one out-of-range ptr later.
        b.push_action(TestAction::ReqSign(ReqSignAction {
            targets: vec![
                field::AddrOrPtr::Addr(scriptmh),
                field::AddrOrPtr::Addr(other_addr),
                field::AddrOrPtr::Ptr(2),
                field::AddrOrPtr::Addr(main),
            ],
            extra9: false,
        }))
        .unwrap();
        let tx = b.build();
        assert_eq!(tx.req_sign().expect("req_sign"), vec![main, other_addr]);

        // Ptr(5) is out of the 3-entry table and errors.
        let mut bad = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_1, main, Amount::mei(1),
        )
        .unwrap();
        bad.set_addrlist(addrlist).unwrap();
        bad.push_action(TestAction::ReqSign(ReqSignAction {
            targets: vec![field::AddrOrPtr::Ptr(5)],
            extra9: false,
        }))
        .unwrap();
        assert!(bad.build().req_sign().is_err());
    }

    /// Type-1/2 signature verification: every required signer must answer
    /// its canonical digest; the tx verifies only when all do.
    #[test]
    fn legacy_verify_requires_all_required_signers() {
        let acc_main = Account::create_by_secret_key_value([21u8; 32]).unwrap();
        let acc_b = Account::create_by_secret_key_value([22u8; 32]).unwrap();
        let main = Address::from(*acc_main.address());
        let b_addr = Address::from(*acc_b.address());

        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_1,
            main,
            Amount::mei(1),
        )
        .unwrap();
        b.set_addrlist(AddrOrList::from_list(vec![main, b_addr]).unwrap()).unwrap();
        b.push_action(TestAction::ReqSign(ReqSignAction {
            targets: vec![field::AddrOrPtr::Addr(b_addr)],
            extra9: false,
        }))
        .unwrap();
        let tx = b.build();

        // Main signature alone is not enough (b is required too).
        let mut sb = TxBuilder::from_transaction(tx.clone());
        sb.fill_sign_account(&acc_main).unwrap();
        let partial = sb.finalize();
        assert!(partial.tx().verify_signature().is_err(), "missing b signature");
        assert_eq!(partial.tx().req_sign().unwrap(), vec![main, b_addr]);

        // Adding b's signature over ITS digest (hash() — non-main, type 1)
        // completes verification.
        let b_sign = Sign::create_by(&acc_b, &sign_hash_for(&tx, &b_addr));
        let mut sb = TxBuilder::from_transaction(partial.tx().clone());
        sb.push_sign_checked(b_sign.clone()).expect("b signature accepted");
        let full = sb.finalize();
        full.tx().verify_signature().expect("all required signed");
        assert_eq!(full.tx().signs().len(), 2);

        // A wrong-digest signature is rejected by the checked push (b of a
        // type-1 tx must sign hash(), not hash_with_fee()).
        let wrong = Sign::create_by(&acc_b, &tx.hash_with_fee());
        let mut sb = TxBuilder::from_transaction(tx.clone());
        assert!(sb.push_sign_checked(wrong).is_err());
    }

    /// Duplicate public key in SignW2: the later signature replaces the
    /// earlier one (spec 7.2).
    #[test]
    fn duplicate_pubkey_later_replaces_earlier() {
        let acc_main = Account::create_by_secret_key_value([31u8; 32]).unwrap();
        let acc_b = Account::create_by_secret_key_value([32u8; 32]).unwrap();
        let main = Address::from(*acc_main.address());
        let b_addr = Address::from(*acc_b.address());

        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_1,
            main,
            Amount::mei(1),
        )
        .unwrap();
        b.set_addrlist(AddrOrList::from_list(vec![main, b_addr]).unwrap()).unwrap();
        b.push_action(TestAction::ReqSign(ReqSignAction {
            targets: vec![field::AddrOrPtr::Addr(b_addr)],
            extra9: false,
        }))
        .unwrap();
        let tx = b.build();

        let mut sb = TxBuilder::from_transaction(tx.clone());
        sb.fill_sign_account(&acc_main).unwrap();
        // First a WRONG b signature, then the right one replaces it in
        // place (same pubkey slot, list length stays 2).
        sb.push_sign(Sign::create_by(&acc_b, &tx.hash_with_fee())).unwrap();
        let mid = sb.build();
        assert_eq!(mid.signs().len(), 2, "replacement, not append");
        let mut sb = TxBuilder::from_transaction(mid);
        sb.push_sign(Sign::create_by(&acc_b, &sign_hash_for(&tx, &b_addr))).unwrap();
        let signed = sb.finalize();
        assert_eq!(signed.tx().signs().len(), 2);
        signed.tx().verify_signature().expect("replaced signature verifies");
    }

    /// Type-3 deterministic signer set: intrinsic skips the 0x0414 kind,
    /// extras join through extra_signers, overlap is an error, and the
    /// exact-match verification holds with real signatures (digests per
    /// the type-3 rule; main signs hash_with_fee). Duplicate signers are
    /// rejected by patching the wire and re-decoding (fields are private;
    /// decode applies no signature rules, verification does).
    #[test]
    fn type3_deterministic_set_exact_verification() {
        let acc_main = Account::create_by_secret_key_value([1u8; 32]).unwrap();
        let acc_b = Account::create_by_secret_key_value([2u8; 32]).unwrap();
        let acc_c = Account::create_by_secret_key_value([3u8; 32]).unwrap();
        let main = Address::from(*acc_main.address());
        let b_addr = Address::from(*acc_b.address());
        let c_addr = Address::from(*acc_c.address());

        let build = || -> Transaction<TestAction, TestPreludeTx> {
            let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
                TX_TYPE_3,
                main,
                Amount::mei(1),
            )
            .unwrap();
            b.set_addrlist(AddrOrList::from_list(vec![main, b_addr, c_addr]).unwrap())
                .unwrap();
            // Intrinsic: b via a 0x0901 action target.
            b.push_action(TestAction::ReqSign(ReqSignAction {
                targets: vec![field::AddrOrPtr::Addr(b_addr)],
                extra9: false,
            }))
            .unwrap();
            // Extras: c via the RequiredSigners guard (0x0414).
            b.push_action(TestAction::Signers(RequiredSignersAction { signers: vec![c_addr] })).unwrap();
            b.build()
        };
        let tx = build();

        // Intrinsic skips the 0x0414 kind: [main, b] only.
        let std = match &tx {
            Transaction::Standard(s) => s.clone(),
            Transaction::Prelude(_) => unreachable!(),
        };
        assert_eq!(std.intrinsic_req_sign().unwrap(), vec![main, b_addr]);
        // Full D (sorted): [b, c, main].
        let d = std.deterministic_signers_vec().unwrap();
        let mut want = vec![main, b_addr, c_addr];
        sort_addresses(&mut want);
        assert_eq!(d, want);

        // Overlap: RequiredSigners declaring an intrinsic signer errors.
        let mut overlap = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_3, main, Amount::mei(1),
        )
        .unwrap();
        overlap
            .push_action(TestAction::ReqSign(ReqSignAction {
                targets: vec![field::AddrOrPtr::Addr(b_addr)],
                extra9: false,
            }))
            .unwrap();
        overlap.push_action(TestAction::Signers(RequiredSignersAction { signers: vec![b_addr] })).unwrap();
                let overlap_tx = overlap.build();
        match &overlap_tx {
            Transaction::Standard(s) => assert!(s.deterministic_signers().is_err()),
            Transaction::Prelude(_) => unreachable!(),
        }

        // Sign all three with the type-3 digest rule: exact verify passes.
        let signs = vec![
            Sign::create_by(&acc_main, &sign_hash_for(&tx, &main)),
            Sign::create_by(&acc_b, &sign_hash_for(&tx, &b_addr)),
            Sign::create_by(&acc_c, &sign_hash_for(&tx, &c_addr)),
        ];
        let mut sb = TxBuilder::from_transaction(tx.clone());
        for s in signs {
            sb.push_sign(s).unwrap();
        }
        let r = sb.finalize();
        r.tx().verify_signature().expect("exact match verifies");

        // Signer cap: D of 3 exceeds a cap of 2, passes at 3.
        assert!(std.validate_signer_limit(2).is_err());
        std.validate_signer_limit(3).expect("cap ok");

        // Missing signer: sign-list length != |D|.
        let mut sb = TxBuilder::from_transaction(tx.clone());
        sb.push_sign(Sign::create_by(&acc_main, &sign_hash_for(&tx, &main))).unwrap();
        sb.push_sign(Sign::create_by(&acc_b, &sign_hash_for(&tx, &b_addr))).unwrap();
        let short = sb.finalize();
        assert!(short.tx().verify_signature().is_err(), "2 signs vs D of 3");

        // Wrong main digest: main of a type-3 tx must sign hash_with_fee.
        let mut sb = TxBuilder::from_transaction(tx.clone());
        sb.push_sign(Sign::create_by(&acc_main, &tx.hash())).unwrap();
        sb.push_sign(Sign::create_by(&acc_b, &sign_hash_for(&tx, &b_addr))).unwrap();
        sb.push_sign(Sign::create_by(&acc_c, &sign_hash_for(&tx, &c_addr))).unwrap();
        let wrong_digest = sb.finalize();
        assert!(wrong_digest.tx().verify_signature().is_err());

        // Duplicate signer: patch the third sign item's pubkey (33 bytes)
        // with the second's on the wire, decode, then verification must
        // reject the duplicate.
        let mut wire = r.bytes().into_vec();
        let signs_start = wire.len() - 2 - 3 * 97 - 2; // signs, gas_max, ano_mark
        assert_eq!(&wire[signs_start..signs_start + 2], &[0u8, 3], "sign count prefix");
        let item = |i: usize| signs_start + 2 + 97 * i;
        assert_eq!(
            &wire[item(0)..item(0) + 33],
            acc_main.public_key().serialize_compressed().as_slice(),
            "item 0 is the main pubkey"
        );
        let (src, dst) = (item(1), item(2));
        let pubkey: [u8; 33] = wire[src..src + 33].try_into().expect("pubkey");
        wire[dst..dst + 33].copy_from_slice(&pubkey);
        let dup = TxRef::<TestAction, TestPreludeTx>::decode(sys::Bytes::from_vec(wire))
            .expect("decode accepts the raw bytes");
        let err = dup.tx().verify_signature().expect_err("duplicate signer");
        assert!(err.msg.contains("duplicate"), "got {}", err.msg);
    }

    /// View traits through the erased handles: TxRef/TxPkg expose the same
    /// hashes/purity/bytes via `TxPkgView`; BlockRef/BlockPkg/Block expose
    /// header + merkle-ordered tx identities via `BlockView`, and the pkg
    /// layer adds hash + bytes.
    #[test]
    fn view_traits_are_consistent_over_refs_and_pkgs() {
        let acc = Account::create_by_secret_key_value([41u8; 32]).unwrap();
        let main = Address::from(*acc.address());
        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_2, main, Amount::mei(2),
        )
        .unwrap();
        b.push_action(TestAction::Transfer(TransferToAction::new(main, Amount::mei(1)))).unwrap();
        b.fill_sign_account(&acc).unwrap();
        let txref = b.finalize();

        let view: &dyn TxPkgView = &txref;
        assert_eq!(view.hash(), txref.hash());
        assert_eq!(view.hash_with_fee(), txref.hash_with_fee());
        assert_eq!(view.fee_purity(), txref.fee_purity());
        assert_eq!(view.bytes(), txref.bytes());
        // Identity hash and merkle hash differ (fee in the second mirror).
        assert_ne!(view.hash(), view.hash_with_fee());

        let header = BlockHeader { height: 3, ..BlockHeader::default() };
        let mut bb = BlockBuilder::new(header);
        bb.push_transaction(txref.clone()).unwrap();
        bb.update_mrklroot();
        let bref = bb.finalize(sys_block_hasher);

        let body: &dyn BlockView = &bref;
        assert_eq!(body.header(), &bref.block().header);
        assert_eq!(body.tx_hashes(), vec![txref.hash_with_fee()]);
        let pkg: &dyn BlockPkgView = &bref;
        assert_eq!(pkg.hash(), bref.hash());
        assert_eq!(pkg.bytes(), bref.bytes());
        // Merkle root over the view's identity list == header root.
        assert_eq!(calculate_mrklroot(&pkg.tx_hashes()), bref.block().header.mrkl_root);

        // Erased Arc handles (state chunk / consensus consumption shape).
        let erased: Arc<dyn BlockPkgView> = bref.as_view();
        assert_eq!(erased.hash(), bref.hash());
        assert_eq!(erased.header().height, 3);
    }

    /// TxProtocol read surface over the enum: the prelude arm forwards
    /// (reward/message/forbidden mempool), the standard arm reports its
    /// raw wire bytes for gas_max/ano_mark on EVERY type (facts.rs
    /// convention) and the extra9 union lands in required_flags.
    #[test]
    fn tx_protocol_read_surface_over_enum_arms() {
        let prelude = Transaction::Prelude::<TestAction, _>(TestPreludeTx::genesis_fixture());
        assert_eq!(TxProtocol::ty(&prelude), TX_TYPE_PRELUDE);
        assert!(prelude.is_block_prelude());
        assert_eq!(prelude.mempool_policy(), MempoolPolicy::Forbidden);
        assert_eq!(
            prelude.block_reward().map(Amount::encode),
            Some(Amount::mei(1).encode())
        );
        assert_eq!(prelude.fee_got(), Amount::zero());
        assert_eq!(prelude.gas_max_byte(), None);
        assert_eq!(prelude.ano_mark_byte(), None);
        assert_eq!(prelude.actions().len(), 0);
        assert_eq!(prelude.hash(), prelude.hash_with_fee());

        let acc = Account::create_by_secret_key_value([51u8; 32]).unwrap();
        let main = Address::from(*acc.address());
        let mut b = TxBuilder::<TestAction, TestPreludeTx>::standard(
            TX_TYPE_2, main, Amount::mei(1),
        )
        .unwrap();
        b.push_action(TestAction::ReqSign(ReqSignAction { targets: Vec::new(), extra9: false }))
        .unwrap();
        let tx = b.build();
        assert_eq!(tx.gas_max_byte(), Some(0), "raw wire byte on every type");
        assert_eq!(tx.ano_mark_byte(), Some(0));
        assert!(!tx.is_block_prelude());
        assert_eq!(tx.mempool_policy(), MempoolPolicy::Allowed);
        assert_eq!(tx.author(), Some(main));
        assert_eq!(tx.fee_receiver(), Some(main));
        assert!(tx.block_reward().is_none());
        assert!(tx.block_message().is_none());
        assert_eq!(tx.addrs(), vec![main]);
        assert_eq!(tx.addrlist().map(|l| l.to_list()), Some(vec![main]));
        assert_eq!(tx.required_flags(), 0);
        assert_eq!(tx.timestamp().value(), 0);

        // Transaction enum forwarding over the standard arm.
        let tx_std = match &tx {
            Transaction::Standard(s) => s.clone(),
            Transaction::Prelude(_) => unreachable!(),
        };
        let wrapped = Transaction::<TestAction, TestPreludeTx>::Standard(tx_std);
        assert_eq!(TxProtocol::ty(&wrapped), TX_TYPE_2);
        assert_eq!(wrapped.hash(), tx.hash());
        assert_eq!(wrapped.hash_with_fee(), tx.hash_with_fee());
    }
}
