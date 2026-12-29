//! Strict Amount codecs and the wire-preserving transaction wrapper.

use super::Amount;
use crate::{json_expect_quoted_decoded, Decode, Encode, FromJSON, JSONFormater, Reader, ToJSON};
use std::fmt;
use std::ops::Deref;
use sys::{Rerr, Ret};

impl Amount {
    /// Replace an existing amount field only if the encoded width is unchanged.
    /// Leave the whole slice untouched on a width mismatch.
    #[doc(hidden)]
    pub fn overwrite_encoding(&self, field: &mut [u8]) -> bool {
        if self.size() != field.len() {
            return false;
        }
        field[0] = self.unit;
        field[1] = self.dist as u8;
        field[2..].copy_from_slice(&self.byte);
        true
    }

    pub fn check_store_long(&self) -> Ret<()> {
        if self.size() > Self::AMOUNT_STORE_MAX_SIZE {
            return errf!(
                "amount {} size exceeds max {}",
                self,
                Self::AMOUNT_STORE_MAX_SIZE
            );
        }
        Ok(())
    }
}

impl Encode for Amount {
    fn size(&self) -> usize {
        2 + self.byte.len()
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.unit);
        out.push(self.dist as u8);
        out.extend_from_slice(&self.byte);
    }
}

impl<C: Copy> Decode<C> for Amount {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let unit = r.read_bytes(1)?[0];
        let dist_u = r.read_bytes(1)?[0];
        if dist_u == i8::MIN as u8 {
            return normalf!("dist cannot be {}", i8::MIN);
        }
        let dist = dist_u as i8;
        let len = dist.unsigned_abs() as usize;
        let byte = r.read_bytes(len)?.to_vec();
        if len > 1 && byte.iter().all(|b| *b == 0) {
            return normalf!("multi-byte amount cannot be all zero");
        }
        if len > 1 && byte[0] == 0 {
            return normalf!("amount leading zero byte is not canonical");
        }
        if byte.iter().all(|b| *b == 0) && (unit != 0 || dist != 0 || !byte.is_empty()) {
            return normalf!("amount semantic zero is not canonical");
        }
        Ok((Self { unit, dist, byte }, r.used()))
    }
}

/// Keep original bytes alongside the decoded value. This preserves legacy
/// zero encodings when a transaction must be serialized byte for byte.
#[derive(Clone, PartialEq, Eq)]
pub struct WireAmount {
    amount: Amount,
    wire: Vec<u8>,
}

impl Default for WireAmount {
    fn default() -> Self {
        Self::from_amount(Amount::zero())
    }
}

impl fmt::Debug for WireAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireAmount")
            .field("amount", &self.amount)
            .field("wire", &self.wire)
            .finish()
    }
}

impl fmt::Display for WireAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.amount)
    }
}

impl WireAmount {
    pub fn from_amount(amount: Amount) -> Self {
        let wire = amount.encode();
        Self { amount, wire }
    }

    pub fn amount(&self) -> &Amount {
        &self.amount
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn is_canonical_wire(&self) -> bool {
        self.wire == self.amount.encode()
    }

    pub fn require_canonical_wire(&self) -> Rerr {
        if self.is_canonical_wire() {
            Ok(())
        } else {
            errf!("amount wire encoding is not canonical")
        }
    }
}

impl Deref for WireAmount {
    type Target = Amount;
    fn deref(&self) -> &Amount {
        &self.amount
    }
}

impl From<Amount> for WireAmount {
    fn from(amount: Amount) -> Self {
        Self::from_amount(amount)
    }
}

fn try_decode_non_canonical_semantic_zero(buf: &[u8]) -> Ret<(Amount, usize)> {
    if buf.len() < 2 {
        return normalf!("buffer too short for WireAmount");
    }
    let unit = buf[0];
    let dist_raw = buf[1];
    if dist_raw == i8::MIN as u8 {
        return normalf!("dist cannot be {}", i8::MIN);
    }
    let dist = dist_raw as i8;
    let len = dist.unsigned_abs() as usize;
    if buf.len() < 2 + len {
        return normalf!("buffer too short for WireAmount");
    }
    let byte = &buf[2..2 + len];
    if len > 1 && byte.iter().all(|b| *b == 0) {
        return normalf!("multi-byte amount cannot be all zero");
    }
    if len > 1 && byte[0] == 0 {
        return normalf!("amount leading zero byte is not canonical");
    }
    if byte.iter().any(|b| *b != 0) {
        return normalf!("wire amount fallback only accepts semantic zero");
    }
    if unit == 0 && dist == 0 && byte.is_empty() {
        return normalf!("canonical zero must use Amount decode");
    }
    Ok((Amount::zero(), 2 + len))
}

impl Encode for WireAmount {
    fn size(&self) -> usize {
        self.wire.len()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.wire);
    }
}

impl<C: Copy> Decode<C> for WireAmount {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        if let Ok((amount, used)) = Amount::decode(buf, ()) {
            let wire = buf[..used].to_vec();
            return Ok((Self { amount, wire }, used));
        }
        let (amount, used) = try_decode_non_canonical_semantic_zero(buf)?;
        let wire = buf[..used].to_vec();
        Ok((Self { amount, wire }, used))
    }
}

impl ToJSON for WireAmount {
    fn to_json_fmt(&self, fmt: &JSONFormater) -> String {
        self.amount.to_json_fmt(fmt)
    }
}

impl<C: Copy> FromJSON<C> for WireAmount {
    fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
        let amount = Amount::from(&json_expect_quoted_decoded(json)?)?;
        *self = Self::from_amount(amount);
        Ok(())
    }
}
