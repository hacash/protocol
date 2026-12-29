//! Scale mantissas to a target unit. Exact conversions also reject lost precision.

use super::arithmetic::{scale_u128, tail_to_u128};
use super::{Amount, UNIT_238, UNIT_244, UNIT_MEI, UNIT_SHUO, UNIT_ZHU};
use sys::Ret;

use crate::types::amount_base256 as b256;

impl Amount {
    pub fn to_mei_u64(&self) -> Ret<u64> {
        u64::try_from(self.to_unit_u128(UNIT_MEI)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow mei u64", self)))
    }

    pub fn to_mei_u128(&self) -> Ret<u128> {
        self.to_unit_u128(UNIT_MEI)
    }

    pub fn to_244_u64(&self) -> Ret<u64> {
        u64::try_from(self.to_unit_u128(UNIT_244)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow 244 u64", self)))
    }

    pub fn to_244_u128(&self) -> Ret<u128> {
        self.to_unit_u128(UNIT_244)
    }

    pub fn to_zhu_u64(&self) -> Ret<u64> {
        u64::try_from(self.to_unit_u128(UNIT_ZHU)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow zhu u64", self)))
    }

    pub fn to_zhu_u128(&self) -> Ret<u128> {
        self.to_unit_u128(UNIT_ZHU)
    }

    pub fn to_238_u64(&self) -> Ret<u64> {
        u64::try_from(self.to_unit_u128(UNIT_238)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow unit238 u64", self)))
    }

    pub fn to_238_u128(&self) -> Ret<u128> {
        self.to_unit_u128(UNIT_238)
    }

    pub fn to_232_u64(&self) -> Ret<u64> {
        u64::try_from(self.to_unit_u128(UNIT_SHUO)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow unit232 u64", self)))
    }

    pub fn to_232_u128(&self) -> Ret<u128> {
        self.to_unit_u128(UNIT_SHUO)
    }

    /// Whether `to_unit_u128(base_unit)` is lossless for this amount: true when
    /// the amount carries no precision below `base_unit`. Decoded wire amounts
    /// are not canonicalized (`10:239` stays as-is), so this is a numeric test,
    /// not `unit >= base_unit` — `10:239` is exactly 1 zhu and returns true.
    pub fn is_exact_unit(&self, base_unit: u8) -> Ret<bool> {
        if self.is_negative() {
            return errf!("amount {} cannot be negative", self);
        }
        if self.is_zero() || self.unit >= base_unit {
            return Ok(true);
        }
        let k = (base_unit - self.unit) as usize;
        if self.byte.len() <= size_of::<u128>() {
            let magnitude = tail_to_u128(&self.byte, u128::MAX)?;
            // magnitude >= 1 and < 10^39, so any 10^k with k > 38 drops digits.
            if k > 38 {
                return Ok(false);
            }
            return Ok(magnitude % 10u128.pow(k as u32) == 0);
        }
        let mut magnitude = self.byte.clone();
        for _ in 0..k {
            let (quotient, rem) = b256::divmod_u64_b256(&magnitude, 10);
            if rem != 0 {
                return Ok(false);
            }
            magnitude = quotient;
            if magnitude.is_empty() {
                return Ok(true);
            }
        }
        Ok(true)
    }

    /// `to_unit_u128`, but refuses to drop precision: an amount carrying a
    /// non-zero component below `base_unit` errors instead of truncating.
    pub fn to_unit_u128_exact(&self, base_unit: u8) -> Ret<u128> {
        if !self.is_exact_unit(base_unit)? {
            return errf!(
                "amount {} has precision below unit {}",
                self.to_fin_string(),
                base_unit
            );
        }
        self.to_unit_u128(base_unit)
    }

    /// `to_unit_u128_exact` at a u64 width, matching the `to_*_u64` accessors.
    pub fn to_unit_u64_exact(&self, base_unit: u8) -> Ret<u64> {
        u64::try_from(self.to_unit_u128_exact(base_unit)?)
            .map_err(|_| sys::Error::fault(format!("amount {} overflow unit u64", self)))
    }

    /// `is_exact_unit` for the 1-zhu scale (UNIT_ZHU = 240 = 10⁻⁸ HAC).
    pub fn is_exact_zhu(&self) -> Ret<bool> {
        self.is_exact_unit(UNIT_ZHU)
    }

    pub fn to_zhu_u128_exact(&self) -> Ret<u128> {
        self.to_unit_u128_exact(UNIT_ZHU)
    }

    pub fn to_zhu_u64_exact(&self) -> Ret<u64> {
        self.to_unit_u64_exact(UNIT_ZHU)
    }

    /// u128 value of the amount scaled to `base_unit`, identical to the BigUint
    /// path (negative values, wide quotients and scaling overflow all error).
    pub fn to_unit_u128(&self, base_unit: u8) -> Ret<u128> {
        if self.is_negative() {
            return errf!("amount {} overflow unit u128", self);
        }
        if self.unit >= base_unit {
            let magnitude = tail_to_u128(&self.byte, u128::MAX)?;
            scale_u128(magnitude, self.unit - base_unit, u128::MAX)
        } else if self.byte.len() <= size_of::<u128>() {
            let magnitude = tail_to_u128(&self.byte, u128::MAX)?;
            let k = (base_unit - self.unit) as u32;
            if k > 38 {
                // 10^k exceeds u128 range (magnitude <= u128::MAX < 10^39 <= 10^k),
                // so the exact quotient is always 0, matching the BigUint path.
                Ok(0)
            } else {
                Ok(magnitude / 10u128.pow(k))
            }
        } else {
            // Arbitrary-precision division (>16-byte mantissa): the quotient may
            // still fit in u128 (e.g. 0 after a large enough 10^k).
            let quotient = b256::div_pow10_b256(&self.byte, base_unit - self.unit);
            tail_to_u128(&quotient, u128::MAX)
        }
    }
}
