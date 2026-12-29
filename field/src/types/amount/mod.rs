//! HAC amount representation and constructors.
//!
//! `decimal` handles text input and display, `unit` scales to integer
//! units and `arithmetic` implements checked operations and comparisons.
//! `wire` separates strict decoding from byte-preserving [`WireAmount`].
//! Wide mantissas use the base-256 helpers in `amount_base256.rs`.
//! The BigInt reference implementation lives exclusively in tests.

mod arithmetic;
mod decimal;

mod unit;
mod wire;

pub use wire::WireAmount;

use std::sync::OnceLock;
use sys::Ret;

// Amount units: `value:unit` = value × 10^(unit−248) HAC, i.e. the anchor is
// 1 HAC = 1:248 (MEI). A smaller unit means a smaller amount: converting
// U → 248 divides by 10^(248−U) (e.g. 549:244 = 0.0549:248 = 0.0549 HAC).
//   UNIT_MEI  = 248  → 1:248 = 1 HAC
//   UNIT_244  = 244  → 1:244 = 10⁻⁴ HAC
//   UNIT_ZHU  = 240  → 1:240 = 10⁻⁸ HAC
//   UNIT_238  = 238  → 1:238 = 10⁻¹⁰ HAC (gas settlement unit + ledger accumulator unit: `*_238` totals)
//   UNIT_SHUO = 232  → 1:232 = 10⁻¹⁶ HAC (protocol fee_purity / gas pricing unit)
//   UNIT_AI   = 224  → 1:224 = 10⁻²⁴ HAC
//   UNIT_MIAO = 216  → 1:216 = 10⁻³² HAC
pub const UNIT_MEI: u8 = 248;
pub const UNIT_244: u8 = 244;
pub const UNIT_ZHU: u8 = 240;
pub const UNIT_238: u8 = 238;
pub const UNIT_SHUO: u8 = 232;
pub const UNIT_AI: u8 = 224;
pub const UNIT_MIAO: u8 = 216;

/// Compress policy when shortening the mantissa byte length.
pub enum AmtCpr {
    Discard, // Truncate toward zero (`/10`)
    Grow,    // Round up after divide (`/10 + 1`) — used by diamond bid fees
}

/// A signed integer mantissa with a decimal unit. The magnitude is stored
/// as big-endian bytes. The signed length `dist` carries the sign.
/// Ordering compares numeric values. Derived equality and hashing compare
/// the stored representation, which need not be unique for a given value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Amount {
    unit: u8,
    dist: i8,
    byte: Vec<u8>,
}

impl Amount {
    pub const AMOUNT_STORE_MAX_SIZE: usize = 12;

    pub fn zero() -> Self {
        Self::default()
    }

    pub fn zero_ref() -> &'static Amount {
        static Z: OnceLock<Amount> = OnceLock::new();
        Z.get_or_init(Amount::zero)
    }

    pub fn unit(&self) -> u8 {
        self.unit
    }

    pub fn dist(&self) -> i8 {
        self.dist
    }

    pub fn byte(&self) -> &Vec<u8> {
        &self.byte
    }

    pub fn tail_len(&self) -> usize {
        self.dist.unsigned_abs() as usize
    }

    pub fn is_zero(&self) -> bool {
        // Match BigUint: leading zeros are insignificant, all-zero bytes are 0.
        // Production constructors/decode already collapse this to empty bytes.
        self.byte.iter().all(|&b| b == 0)
    }

    pub fn not_zero(&self) -> bool {
        !self.is_zero()
    }

    pub fn is_positive(&self) -> bool {
        self.dist > 0 && self.not_zero()
    }

    pub fn is_negative(&self) -> bool {
        self.dist < 0 && self.not_zero()
    }

    pub fn first_byte(&self) -> Option<u8> {
        self.byte.first().copied()
    }

    pub fn small(v: u8, u: u8) -> Self {
        if v == 0 {
            return Self::zero();
        }
        Self {
            unit: u,
            dist: 1,
            byte: vec![v],
        }
    }

    pub fn mei(v: u64) -> Self {
        Self::coin(v, UNIT_MEI)
    }

    pub fn zhu(v: u64) -> Self {
        Self::coin(v, UNIT_ZHU)
    }

    pub fn unit238(v: u64) -> Self {
        Self::coin(v, UNIT_238)
    }

    pub fn unit232(v: u64) -> Self {
        Self::coin(v, UNIT_SHUO)
    }

    pub fn coin(v: u64, u: u8) -> Self {
        Self::coin_u64(v, u)
    }

    pub fn coin_u64(v: u64, u: u8) -> Self {
        Self::coin_u128(v as u128, u)
    }

    /// Same as `coin_u64` but for `u128` values (e.g. `fee_purity * bytes * periods`
    /// can overflow `u64` for large contract deployments).
    pub fn coin_u128(v: u128, u: u8) -> Self {
        Self::coin_in(v, u, Vec::new())
    }

    fn coin_in(mut v: u128, mut u: u8, mut byte: Vec<u8>) -> Self {
        if v == 0 {
            return Self::zero();
        }
        while v.is_multiple_of(10) {
            if u == 255 {
                break;
            }
            v /= 10;
            u += 1;
        }
        let bytes = v.to_be_bytes();
        let significant = &bytes[v.leading_zeros() as usize / 8..];
        if byte.capacity() < significant.len() {
            byte = significant.to_vec();
        } else {
            byte.clear();
            byte.extend_from_slice(significant);
        }
        Self {
            unit: u,
            dist: byte.len() as i8,
            byte,
        }
    }

    pub fn from_unit_byte(unit: u8, byte: Vec<u8>) -> Ret<Self> {
        if byte.len() > 127 {
            return errf!("amount bytes len overflow 127.");
        }
        let byte = drop_left_zero(&byte);
        if byte.is_empty() {
            return Ok(Self::zero());
        }
        Ok(Self {
            unit,
            dist: byte.len() as i8,
            byte,
        })
    }
}

fn drop_left_zero(v: &[u8]) -> Vec<u8> {
    match v.iter().position(|&b| b != 0) {
        Some(i) => v[i..].to_vec(),
        None => Vec::new(),
    }
}
