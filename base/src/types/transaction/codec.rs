//! Encode the body, derive both transaction hashes and retain the original wire image.

use super::{StandardTx, TX_TYPE_3};
use crate::ActionConf;
use field::{AddrOrList, Amount, Decode, Encode, Hash, Reader, SignW2, Timestamp, Uint1, Uint2};
use sys::{Bytes, Ret};

/// Wire: `Uint2` count, then each action's own kind-prefixed encoding
/// (spec §5.1 field 5; the same byte image is the action-list section
/// of both id mirrors, spec §7.1).
fn action_list_size<A: Encode>(actions: &[A]) -> usize {
    Uint2::SIZE + actions.iter().map(|a| a.size()).sum::<usize>()
}

fn encode_action_list<A: Encode>(actions: &[A], out: &mut Vec<u8>) {
    Uint2::from_usize(actions.len())
        .expect("action list length overflow")
        .encode_to(out);
    for act in actions {
        act.encode_to(out);
    }
}

fn decode_action_list<A: ActionConf>(
    buf: &[u8],
    ctx: chain_policy::DecodeContext,
) -> Ret<(Vec<A>, usize)> {
    let mut r = Reader::new(buf, ctx);
    let count: Uint2 = r.read()?;
    // Never reserve an unbounded wire count. Wait for a decoded item.
    let mut actions = Vec::new();
    for _ in 0..count.uint() {
        let act = r.read_with(|rest| {
            let mut cur = Reader::new(rest, ctx);
            let act = A::decode_in(&mut cur, 0)?;
            Ok((act, cur.used()))
        })?;
        // The first push otherwise reserves four slots even for one action.
        if actions.is_empty() && count.uint() <= 3 {
            actions.reserve_exact(count.uint() as usize);
        }
        actions.push(act);
    }
    Ok((actions, r.used()))
}

impl<A: ActionConf> StandardTx<A> {
    /// The wire prefix through the action list. Both id mirrors share
    /// this layout, with the fee omitted from the transaction ID.
    fn encode_before_signs(&self, out: &mut Vec<u8>, include_fee: bool) -> std::ops::Range<usize> {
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

    /// Full wire body with an empty signature list, including both tail
    /// bytes for all envelope types. This differs from either signing id.
    pub fn encode_without_signs(&self) -> Vec<u8> {
        let mut image = Vec::new();
        self.encode_before_signs(&mut image, true);
        SignW2::default().encode_to(&mut image);
        self.encode_tail(&mut image);
        image
    }

    fn encode_hash_tail(&self, out: &mut Vec<u8>) {
        if self.ty == TX_TYPE_3 {
            self.encode_tail(out);
        }
    }

    pub(super) fn hash_ex(&self, include_fee: bool) -> Hash {
        let mut image = Vec::new();
        self.encode_before_signs(&mut image, include_fee);
        self.encode_hash_tail(&mut image);
        Hash::from(sys::calculate_hash(image))
    }

    pub(in crate::types) fn seal(&self, original_bytes: Option<Bytes>) -> (Bytes, Hash, Hash) {
        // Hash both mirrors from the typed fields' encoding. Retain the
        // input bytes even when decoding normalizes a field.
        // A decoded transaction owns a bounded wire slice. Its length without
        // the SignW2 section is only a hint: action encoders can normalize bytes.
        let capacity = original_bytes.as_ref().map_or(0, |bytes| {
            let signs_len = Uint2::SIZE + self.signs.length() * super::SIGN_ITEM_SIZE;
            bytes.len().saturating_sub(signs_len)
        });
        let mut image = Vec::with_capacity(capacity);
        let fee = self.encode_before_signs(&mut image, true);
        let action_end = image.len();
        self.encode_hash_tail(&mut image);
        if let Some(bytes) = original_bytes {
            let hash = Hash::from(sys::calculate_hash(&image));
            // Only the temporary typed image can be overwritten. Slide the
            // prefix against the action list, keeping a possibly large tail in place.
            let skip = fee.len();
            image.copy_within(..fee.start, skip);
            let id = Hash::from(sys::calculate_hash(&image[skip..]));
            return (bytes, id, hash);
        }
        let no_fee = [&image[..fee.start], &image[fee.end..]].concat();
        let id = Hash::from(sys::calculate_hash(no_fee));
        let hash = Hash::from(sys::calculate_hash(&image));
        image.truncate(action_end);
        self.signs.encode_to(&mut image);
        self.encode_tail(&mut image);
        let bytes = Bytes::from_vec(image);
        (bytes, id, hash)
    }
}

impl<A: ActionConf> Encode for StandardTx<A> {
    fn size(&self) -> usize {
        1 + self.timestamp.size()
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

impl<A: ActionConf> Decode<chain_policy::DecodeContext<'_>> for StandardTx<A> {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.addrlist.validate(ctx)?;
        for a in &self.actions {
            a.validate(ctx)?;
        }
        Ok(())
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
        let ty: field::Uint1 = r.read()?;
        let timestamp: Timestamp = r.read()?;
        let addrlist: AddrOrList = r.read()?;
        let fee: Amount = r.read()?;
        let actions = r.read_with(|rest| decode_action_list::<A>(rest, ctx))?;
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
