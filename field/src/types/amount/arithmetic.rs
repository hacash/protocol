//! Checked addition, subtraction, scaling, compression and numeric ordering.

use super::{Amount, AmtCpr};
use std::borrow::Cow;
use std::cmp::Ordering;
use sys::Ret;

use super::drop_left_zero;
use crate::types::amount_base256 as b256;

impl Amount {
    /// Exact nonnegative arithmetic. Only the normalized result must fit the
    /// Amount codec (127 mantissa bytes). Unit alignment may be wider.
    pub fn add_exact(&self, rhs: &Self) -> Ret<Self> {
        self.add_mode_u128(rhs)
            .or_else(|_| self.compute_wide(rhs, true))
    }

    pub fn sub_exact(&self, rhs: &Self) -> Ret<Self> {
        self.sub_mode_u128(rhs)
            .or_else(|_| self.compute_wide(rhs, false))
    }

    fn compute_wide(&self, rhs: &Self, add: bool) -> Ret<Self> {
        if self.is_negative() || rhs.is_negative() {
            return errf!("amount operands cannot be negative");
        }
        let mut unit = self.unit.min(rhs.unit);
        let lhs = b256::mul_pow10_b256(&self.byte, self.unit - unit);
        let rhs = b256::mul_pow10_b256(&rhs.byte, rhs.unit - unit);
        let mut value = if add {
            b256::add_b256(&lhs, &rhs)
        } else {
            b256::sub_b256(lhs, &rhs)?
        };
        while !value.is_empty() && unit < u8::MAX {
            let (next, rem) = b256::divmod_u64_b256(&value, 10);
            if rem != 0 {
                break;
            }
            unit += 1;
            value = next;
        }
        Self::from_unit_byte(unit, value)
    }

    /// Greatest nonnegative account amount <= self. Only for miner settlement.
    pub fn floor_to_store(&self) -> Ret<Self> {
        if self.is_negative() {
            return errf!("cannot round a negative balance");
        }
        const WIDTH: usize = Amount::AMOUNT_STORE_MAX_SIZE - 2;
        const MAX: u128 = (1u128 << (8 * WIDTH)) - 1;
        if self.tail_len() <= WIDTH {
            return Ok(self.clone());
        }
        let mut unit = self.unit;
        let mut value = self.byte.clone();
        while value.len() > WIDTH {
            if unit == u8::MAX {
                return Ok(Self::coin_u128(MAX, unit));
            }
            value = b256::divmod_u64_b256(&value, 10).0;
            unit += 1;
        }
        // The last finer scale may hold more than the rounded quotient:
        // MAX + 1 at that scale would otherwise round down to MAX - 5.
        let coarse = Self::coin_u128(tail_to_u128(&value, MAX)?, unit);
        Ok(coarse.max(Self::coin_u128(MAX, unit - 1)))
    }

    pub fn add_mode_u128(&self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Borrowed(self), rhs, u128::MAX, true)
    }

    pub fn sub_mode_u128(&self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Borrowed(self), rhs, u128::MAX, false)
    }

    pub fn add_mode_u64(&self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Borrowed(self), rhs, u64::MAX as u128, true)
    }

    pub fn sub_mode_u64(&self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Borrowed(self), rhs, u64::MAX as u128, false)
    }

    /// The balance update owns its decoded amount and can reuse the mantissa.
    #[doc(hidden)]
    pub fn add_owned_u128(self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Owned(self), rhs, u128::MAX, true)
    }

    #[doc(hidden)]
    pub fn sub_owned_u128(self, rhs: &Amount) -> Ret<Self> {
        Self::compute_unsigned(Cow::Owned(self), rhs, u128::MAX, false)
    }

    fn compute_unsigned(left: Cow<'_, Self>, rhs: &Amount, limit: u128, add: bool) -> Ret<Self> {
        if left.is_negative() || rhs.is_negative() {
            return errf!("amount operands cannot be negative");
        }
        if left.is_zero() {
            if add || rhs.is_zero() {
                return Ok(rhs.clone());
            }
            return errf!("amount computing size overflow");
        }
        if rhs.is_zero() {
            return Ok(left.into_owned());
        }
        let mut lhs = tail_to_u128(&left.byte, limit)?;
        let mut rhs_value = tail_to_u128(&rhs.byte, limit)?;
        let base_unit = left.unit.min(rhs.unit);
        if left.unit > base_unit {
            lhs = scale_u128(lhs, left.unit - base_unit, limit)?;
        } else if rhs.unit > base_unit {
            rhs_value = scale_u128(rhs_value, rhs.unit - base_unit, limit)?;
        }
        let value = if add {
            lhs.checked_add(rhs_value)
        } else {
            lhs.checked_sub(rhs_value)
        }
        .filter(|value| *value <= limit)
        .ok_or_else(|| sys::Error::fault("amount computing size overflow"))?;
        let buffer = match left {
            Cow::Borrowed(_) => Vec::new(),
            Cow::Owned(old) => old.byte,
        };
        Ok(Self::coin_in(value, base_unit, buffer))
    }

    /// Lower the amount's unit exponent without changing its mantissa.
    /// Legacy Type1/Type2 extra9 fee accounting uses this to expose the miner-side fee one unit below the paid fee.
    pub fn unit_sub(&self, sub: u8) -> Ret<Self> {
        if sub == 0 {
            return Ok(self.clone());
        }
        if sub > self.unit {
            return errf!("unit_sub failed: unit must be greater than {}", sub);
        }
        let mut result = self.clone();
        result.unit -= sub;
        Ok(result)
    }

    pub fn dist_mul(&self, n: u128) -> Ret<Self> {
        if self.is_zero() {
            return Ok(Self::zero());
        }
        if self.is_negative() {
            return errf!("dist_mul not supported for negative amount");
        }
        let value = tail_to_u128(&self.byte, u128::MAX)?
            .checked_mul(n)
            .ok_or_else(|| sys::Error::fault("dist_mul failed: u128 overflow"))?;
        Ok(Self::coin_u128(value, self.unit))
    }

    /// Shorten mantissa to at most `btn` bytes by raising `unit` (÷10 each step).
    /// Matches fullnodedev diamond-bid fee encoding (`compress(2, AmtCpr::Grow)`).
    pub fn compress(&self, btn: usize, cpr: AmtCpr) -> Ret<Self> {
        if self.dist < 0 {
            return errf!("cannot compress negative amount");
        }
        const U128S: usize = (u128::BITS / 8) as usize;
        if self.tail_len() > U128S {
            return errf!("amount bytes too long to compress");
        }
        let mut value = tail_to_u128(&self.byte, u128::MAX)?;
        let mut unit = self.unit;
        while u128_byte_len(value) > btn {
            if unit == 255 {
                return errf!("amount uint too large to compress");
            }
            value /= 10;
            if let AmtCpr::Grow = cpr {
                value += 1;
            }
            unit += 1;
        }
        if value == 0 {
            return Ok(Self::zero());
        }
        let byte = drop_left_zero(&value.to_be_bytes());
        Ok(Self {
            unit,
            dist: byte.len() as i8,
            byte,
        })
    }
}

impl Ord for Amount {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_negative(), other.is_negative()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (true, true) => magnitude_cmp(self, other).reverse(),
            (false, false) => magnitude_cmp(self, other),
        }
    }
}

impl PartialOrd for Amount {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(super) fn tail_to_u128(bytes: &[u8], limit: u128) -> Ret<u128> {
    if bytes.len() > size_of::<u128>() {
        return errf!("amount computing size overflow");
    }
    let mut padded = [0u8; size_of::<u128>()];
    padded[size_of::<u128>() - bytes.len()..].copy_from_slice(bytes);
    let value = u128::from_be_bytes(padded);
    if value > limit {
        return errf!("amount computing size overflow");
    }
    Ok(value)
}

pub(super) fn scale_u128(value: u128, exp: u8, limit: u128) -> Ret<u128> {
    let factor = 10u128
        .checked_pow(exp as u32)
        .ok_or_else(|| sys::Error::fault("amount computing size overflow"))?;
    value
        .checked_mul(factor)
        .filter(|value| *value <= limit)
        .ok_or_else(|| sys::Error::fault("amount computing size overflow"))
}

fn u128_byte_len(value: u128) -> usize {
    ((u128::BITS - value.leading_zeros()) as usize).div_ceil(8)
}

fn magnitude_cmp(lhs: &Amount, rhs: &Amount) -> Ordering {
    if lhs.is_zero() || rhs.is_zero() {
        return lhs.not_zero().cmp(&rhs.not_zero());
    }
    if lhs.unit == rhs.unit {
        return b256::cmp_b256(&lhs.byte, &rhs.byte);
    }
    if lhs.byte.len() <= size_of::<u128>() && rhs.byte.len() <= size_of::<u128>() {
        let lhs_value = tail_to_u128(&lhs.byte, u128::MAX).expect("16-byte amount fits u128");
        let rhs_value = tail_to_u128(&rhs.byte, u128::MAX).expect("16-byte amount fits u128");
        let base_unit = lhs.unit.min(rhs.unit);
        let scaled_lhs = scale_u128(lhs_value, lhs.unit - base_unit, u128::MAX);
        let scaled_rhs = scale_u128(rhs_value, rhs.unit - base_unit, u128::MAX);
        if let (Ok(scaled_lhs), Ok(scaled_rhs)) = (scaled_lhs, scaled_rhs) {
            return scaled_lhs.cmp(&scaled_rhs);
        }
    }
    // Arbitrary-precision fallback: base-256 aligned comparison (the BigUint
    // reference is exercised by the test oracle).
    magnitude_cmp_wide(lhs, rhs)
}

/// Arbitrary-precision comparison goes through base-256 alignment (the BigUint
/// reference is exercised by the test oracle).
fn magnitude_cmp_wide(lhs: &Amount, rhs: &Amount) -> Ordering {
    let base_unit = lhs.unit.min(rhs.unit);
    let lhs_value = b256::mul_pow10_b256(&lhs.byte, lhs.unit - base_unit);
    let rhs_value = b256::mul_pow10_b256(&rhs.byte, rhs.unit - base_unit);
    b256::cmp_b256(&lhs_value, &rhs_value)
}
