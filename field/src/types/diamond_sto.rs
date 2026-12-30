//! Diamond ownership, mint records and stored inscriptions.

use super::InscriptsExt;

use sys::Ret;

use crate::types::address::Address;
use crate::types::amount::Amount;
use crate::types::diamond::{
    DiamondName, DiamondNameListMax200, DiamondNameListMax60000, DiamondNumber, DIAMOND_LIST_MAX,
};
use crate::ListW1;
use crate::{BlockHeight, Uint1, Uint2, Uint4};
use crate::{BytesW1, BytesW4};
use crate::{Fixed8, Hash};

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct DiamondInscript {
    pub engraved_type: Uint1,
    pub content: BytesW1,
}

impl DiamondInscript {
    pub fn to_readable_or_hex(&self) -> String {
        self.content.to_readable_or_hex()
    }
}

pub type Inscripts = ListW1<DiamondInscript>;

impl InscriptsExt for Inscripts {
    fn array(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|item| item.to_readable_or_hex())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct DiamondSto {
    pub status: Uint1,
    pub address: Address,
    pub prev_engraved_height: BlockHeight,
    pub inscripts: Inscripts,
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct DiamondSmelt {
    pub diamond: DiamondName,
    pub number: DiamondNumber,
    pub born_height: BlockHeight,
    pub born_hash: Hash,
    pub prev_hash: Hash,
    pub miner_address: Address,
    pub bid_fee: Amount,
    pub nonce: Fixed8,
    pub average_bid_burn: Uint2,
    pub life_gene: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct DiamondOwnedForm {
    pub names: BytesW4,
}

impl DiamondOwnedForm {
    pub fn readable(&self) -> String {
        String::from_utf8_lossy(self.names.as_ref()).to_string()
    }

    pub fn push_one(&mut self, name: &DiamondName) -> Ret<()> {
        self.edit(|buf| buf.push_one(name))
    }

    pub fn push(&mut self, list: &DiamondNameListMax200) -> Ret<()> {
        self.edit(|buf| buf.push_names(list.as_list()))
    }

    pub fn push_many(&mut self, list: &DiamondNameListMax60000) -> Ret<()> {
        self.edit(|buf| buf.push_names(list.as_list()))
    }

    pub fn drop_one(&mut self, dian: &DiamondName) -> Ret<usize> {
        // The old one-element list validated the name before inspecting the form.
        DiamondName::check_bytes(dian.as_ref())?;
        self.edit(|buf| buf.drop_names(std::slice::from_ref(dian)))
    }

    pub fn drop(&mut self, dian: &DiamondNameListMax200) -> Ret<usize> {
        self.edit(|buf| buf.drop_names(dian.as_list()))
    }

    // Even a failed batch may have replaced earlier slots. Restore the
    // modified bytes before returning the original error to the caller.
    fn edit<T>(&mut self, f: impl FnOnce(&mut Names<0>) -> Ret<T>) -> Ret<T> {
        let mut bytes = std::mem::take(&mut self.names).into_vec();
        let result = f(&mut Names(&mut bytes));
        self.names = BytesW4::from(bytes)?;
        result
    }
}

/// Internal bridge to the base crate. Keep the four-byte prefix in place
/// and update it only when returning the record to storage.
#[doc(hidden)]
pub struct DiamondOwnedFrame(Vec<u8>);

impl DiamondOwnedFrame {
    /// Start an absent record with room for one bounded incoming list.
    pub fn with_capacity(count: usize) -> Self {
        let mut bytes = Vec::with_capacity(Uint4::SIZE + count * DiamondName::SIZE);
        bytes.extend_from_slice(&[0; Uint4::SIZE]);
        Self(bytes)
    }

    /// Take an exact BytesW4 frame. Return other inputs for typed decoding
    /// so the caller can preserve its normal error and trailing-byte rules.
    pub fn from_exact(bytes: Vec<u8>) -> Result<Self, Vec<u8>> {
        match bytes.split_first_chunk::<{ Uint4::SIZE }>() {
            Some((prefix, names)) if u32::from_be_bytes(*prefix) as usize == names.len() => {
                Ok(Self(bytes))
            }
            _ => Err(bytes),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.len() == Uint4::SIZE
    }

    /// Verify only the names involved in this operation, in one pass over
    /// the account. The scratch map is bounded by the request, not the account.
    pub fn check_batch(
        &self,
        count: usize,
        names: &[DiamondName],
        belongs: impl Fn(usize) -> bool,
    ) -> Ret<()> {
        let bytes = &self.0[Uint4::SIZE..];
        if count.checked_mul(DiamondName::SIZE) != Some(bytes.len()) {
            return errf!("diamond owned form length disagrees with balance");
        }
        let filter = NameFilter::for_scan(count, names);
        let mut expected: std::collections::HashMap<_, _> = names
            .iter()
            .enumerate()
            .map(|(i, name)| (*name, belongs(i)))
            .collect();
        for chunk in bytes.chunks_exact(DiamondName::SIZE) {
            let name = DiamondName::from(chunk.try_into().expect("fixed diamond name"));
            if filter.as_ref().is_some_and(|f| !f.may_contain(&name)) {
                continue;
            }
            if let Some(required) = expected.get_mut(&name) {
                if !*required {
                    return errf!(
                        "unexpected or repeated diamond {} in owned form",
                        name.to_readable()
                    );
                }
                *required = false;
            }
        }
        if expected.values().any(|required| *required) {
            return errf!("diamond names not found in owned form");
        }
        Ok(())
    }

    pub fn push_one(&mut self, name: &DiamondName) -> Ret<()> {
        Names::<{ Uint4::SIZE }>(&mut self.0).push_one(name)
    }

    pub fn push(&mut self, list: &DiamondNameListMax200) -> Ret<()> {
        Names::<{ Uint4::SIZE }>(&mut self.0).push_batch(list.as_list())
    }

    pub fn push_many(&mut self, list: &DiamondNameListMax60000) -> Ret<()> {
        Names::<{ Uint4::SIZE }>(&mut self.0).push_names(list.as_list())
    }

    pub fn remove(&mut self, list: &DiamondNameListMax200) -> Ret<usize> {
        Names::<{ Uint4::SIZE }>(&mut self.0).drop_names(list.as_list())
    }

    pub fn into_bytes(mut self) -> Vec<u8> {
        // Construction and each append check the payload fits a Uint4.
        let len = (self.0.len() - Uint4::SIZE) as u32;
        self.0[..Uint4::SIZE].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

impl From<DiamondOwnedForm> for DiamondOwnedFrame {
    fn from(form: DiamondOwnedForm) -> Self {
        Self(crate::Encode::encode(&form))
    }
}

// A clear bit rules out a match. Never clear a bit on removal: different
// names (including ones with identical four-byte prefixes) may share it.
struct NameFilter([u64; 32]);

impl NameFilter {
    fn position(name: &DiamondName) -> usize {
        let prefix = u32::from_le_bytes(name.as_ref()[..4].try_into().unwrap());
        (prefix.wrapping_mul(2_654_435_761) >> 21) as usize
    }

    fn for_scan(count: usize, names: &[DiamondName]) -> Option<Self> {
        // Small forms don't amortize the setup. Long import lists can
        // saturate the bitmap, so keep using the set directly for those.
        if count < 256 || !(2..=DIAMOND_LIST_MAX).contains(&names.len()) {
            return None;
        }
        let mut filter = Self([0; 32]);
        for name in names {
            let bit = Self::position(name);
            filter.0[bit / 64] |= 1 << (bit % 64);
        }
        Some(filter)
    }

    fn may_contain(&self, name: &DiamondName) -> bool {
        let bit = Self::position(name);
        self.0[bit / 64] & (1 << (bit % 64)) != 0
    }
}

// Typed forms and stored frames share all name lookup and mutation rules.
// Offsets used by the algorithms below are relative to the names only.
struct Names<'a, const PREFIX: usize>(&'a mut Vec<u8>);

impl<const PREFIX: usize> Names<'_, PREFIX> {
    fn find_diamond(bytes: &[u8], dian: &DiamondName) -> Option<usize> {
        // Reject most misses on the first four bytes. A match still needs
        // both remaining bytes and an aligned record.
        let (names, rem) = bytes.as_chunks::<{ DiamondName::SIZE }>();
        let key = dian.as_ref();
        if !rem.is_empty() {
            return None;
        }
        names
            .iter()
            .position(|n| n[..4] == key[..4] && n[4..] == key[4..])
    }

    fn push_one(&mut self, name: &DiamondName) -> Ret<()> {
        if Self::find_diamond(&self.0[PREFIX..], name).is_none() {
            self.append_name(name, 1)?;
        }
        Ok(())
    }

    fn append_name(&mut self, name: &DiamondName, reserve: usize) -> Ret<()> {
        Uint4::from_usize(self.0.len() - PREFIX + DiamondName::SIZE)?;
        if PREFIX != 0 && reserve != 0 {
            // Only grow a stored record on the first miss. Replaying an
            // already present batch need not allocate a larger buffer.
            self.0.reserve_exact(reserve * DiamondName::SIZE);
        }
        self.0.extend_from_slice(name.as_ref());
        Ok(())
    }

    // Both list types guarantee distinct incoming names. Search only
    // the original record and append missing names in their input order.
    fn append_missing<'a>(
        &mut self,
        start: usize,
        names: impl Iterator<Item = &'a DiamondName>,
    ) -> Ret<()> {
        let end = self.0.len();
        let mut reserve = names.size_hint().1.unwrap_or(0);
        for name in names {
            if Self::find_diamond(&self.0[PREFIX + start..end], name).is_none() {
                self.append_name(name, reserve)?;
                reserve = 0;
            }
        }
        Ok(())
    }

    const LINEAR_TAIL: usize = 16;
    const MIN_BATCH: usize = 64;
    const FRONT: usize = 128 * DiamondName::SIZE;

    // Callers have already checked record alignment and the available length.
    fn matches_tail(bytes: &[u8], names: &[DiamondName]) -> bool {
        let start = bytes.len() - names.len() * DiamondName::SIZE;
        bytes[start..]
            .chunks_exact(DiamondName::SIZE)
            .zip(names)
            .all(|(a, b)| a == b.as_ref())
    }

    // Only stored Max200 transfers take this path. For medium batches a
    // second linear scan of a large receiver can cost more than the index.
    fn push_batch(&mut self, names: &[DiamondName]) -> Ret<()> {
        if !(2..Self::MIN_BATCH).contains(&names.len()) {
            return self.push_names(names);
        }
        let bytes = &self.0[PREFIX..];
        let count = bytes.len() / DiamondName::SIZE;
        if count >= 256 && bytes.len().is_multiple_of(DiamondName::SIZE) {
            if Self::matches_tail(bytes, names) {
                return Ok(());
            }
            // Repeated early hits are cheaper to find directly. All probes
            // are read-only and the first miss still controls allocation.
            if names.len() > Self::LINEAR_TAIL
                && count.saturating_mul(names.len()) >= 32 * 1024
                && Self::find_diamond(&bytes[..Self::FRONT], &names[0]).is_none()
            {
                return self.push_indexed(names);
            }
        }
        self.append_missing(0, names.iter())
    }

    fn push_names(&mut self, mut names: &[DiamondName]) -> Ret<()> {
        // Compare only the original span on small inputs. These thresholds
        // choose a search strategy, never a limit on accepted records.
        const MIN_COMPARISONS: usize = 64 * 1024;
        let bytes = &self.0[PREFIX..];
        let count = bytes.len() / DiamondName::SIZE;
        if names.len() < Self::MIN_BATCH
            || count < Self::MIN_BATCH
            || count.saturating_mul(names.len()) < MIN_COMPARISONS
            || !bytes.len().is_multiple_of(DiamondName::SIZE)
        {
            return self.append_missing(0, names.iter());
        }

        // A replay of a previously appended batch needs no index.
        if count >= names.len() && Self::matches_tail(bytes, names) {
            return Ok(());
        }

        // Handle early hits without hashing the entire batch.
        let front = &bytes[..bytes.len().min(Self::FRONT)];
        while let Some((first, rest)) = names.split_first() {
            if Self::find_diamond(front, first).is_none() {
                break;
            }
            names = rest;
        }
        if names.len() <= Self::LINEAR_TAIL {
            return self.append_missing(0, names.iter());
        }

        self.push_indexed(names)
    }

    #[inline(never)]
    fn push_indexed(&mut self, names: &[DiamondName]) -> Ret<()> {
        let bytes = &self.0[PREFIX..];
        let filter = NameFilter::for_scan(bytes.len() / DiamondName::SIZE, names);
        // Index the incoming names, never the owner's balance. Once only
        // a few are left, direct searches of the unvisited suffix are cheaper
        // than hashing every remaining record for a mostly repeated batch.
        let mut pending: std::collections::HashSet<_> = names.iter().copied().collect();
        let mut scanned = 0;
        for chunk in bytes.chunks_exact(DiamondName::SIZE) {
            scanned += DiamondName::SIZE;
            let name = DiamondName::from(chunk.try_into().expect("fixed diamond name"));
            if filter.as_ref().is_none_or(|f| f.may_contain(&name))
                && pending.remove(&name)
                && pending.len() <= Self::LINEAR_TAIL
            {
                break;
            }
        }
        // Mutations and per-name length checks must follow the input order.
        self.append_missing(scanned, names.iter().filter(|name| pending.remove(*name)))
    }

    fn drop_names(&mut self, names: &[DiamondName]) -> Ret<usize> {
        let form = &mut self.0[PREFIX..];
        if !form.len().is_multiple_of(DiamondName::SIZE) {
            return errf!("DiamondOwnedForm names length invalid");
        }
        if let [one] = names {
            // Use the first hit even if an old stored record repeats a name.
            let Some(slot) = Self::find_diamond(form, one) else {
                return errf!("diamond names not found in owned form");
            };
            let end = form.len() - DiamondName::SIZE;
            let offset = slot * DiamondName::SIZE;
            if offset != end {
                form.copy_within(end.., offset);
            }
            self.0.truncate(PREFIX + end);
            return Ok(1);
        }

        self.drop_batch(names)
    }

    #[inline(never)]
    fn drop_batch(&mut self, names: &[DiamondName]) -> Ret<usize> {
        let form = &mut self.0[PREFIX..];
        let mut length = form.len() / DiamondName::SIZE;
        let filter = NameFilter::for_scan(length, names);
        let mut index = 0;
        let mut removed = 0;
        let mut pending: std::collections::HashSet<_> = names.iter().copied().collect();
        while index < length {
            let offset = index * DiamondName::SIZE;
            let name = DiamondName::from(
                form[offset..offset + DiamondName::SIZE]
                    .try_into()
                    .expect("diamond name has fixed width"),
            );
            if filter.as_ref().is_none_or(|f| f.may_contain(&name)) && pending.remove(&name) {
                removed += 1;
                length -= 1;
                if index < length {
                    form.copy_within(
                        length * DiamondName::SIZE..(length + 1) * DiamondName::SIZE,
                        offset,
                    );
                }
                if pending.is_empty() {
                    break;
                }
            } else {
                index += 1;
            }
        }
        if !pending.is_empty() {
            return errf!("diamond names not found in owned form");
        }
        self.0.truncate(PREFIX + length * DiamondName::SIZE);
        Ok(removed)
    }
}
