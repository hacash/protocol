//! Parse and render HAC amounts in decimal or mantissa:unit notation.

use super::{Amount, UNIT_AI, UNIT_MEI, UNIT_MIAO, UNIT_SHUO, UNIT_ZHU};
use std::fmt;
use sys::Ret;

use super::drop_left_zero;
use crate::types::amount_base256 as b256;

impl Amount {
    pub fn from(v: &str) -> Ret<Self> {
        let v = normalize_grouping(v.trim())?;
        if v.contains(':') {
            return Self::from_fin(&v);
        }
        Self::from_mei(&v)
    }

    fn from_fin(v: &str) -> Ret<Self> {
        let Some((number, unit)) = v.split_once(':') else {
            return errf!("amount format invalid: {}", v);
        };
        if unit.contains(':') {
            return errf!("amount format invalid: {}", v);
        }
        let unit = unit
            .parse::<u8>()
            .map_err(|_| sys::Error::fault(format!("amount unit invalid: {}", unit)))?;
        let (negative, digits) = split_sign(number);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return errf!("amount value invalid: {}", number);
        }
        Self::from_decimal_digits(negative, digits, unit)
    }

    fn from_mei(v: &str) -> Ret<Self> {
        let (negative, digits) = split_sign(v);
        let parts: Vec<&str> = digits.split('.').collect();
        if parts.len() > 2 {
            return errf!("amount value invalid: {}", v);
        }
        let int_part = parts[0];
        let frac_part = if parts.len() == 2 { parts[1] } else { "" };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return errf!("amount value invalid: {}", v);
        }
        let frac_trimmed = frac_part.trim_end_matches('0');
        if frac_trimmed.len() > UNIT_MEI as usize {
            return errf!("amount value invalid: {}", v);
        }
        let unit = UNIT_MEI - frac_trimmed.len() as u8;
        let mut body = String::with_capacity(int_part.len() + frac_trimmed.len());
        body.push_str(int_part);
        body.push_str(frac_trimmed);
        Self::from_decimal_digits(negative, &body, unit)
    }

    fn from_decimal_digits(negative: bool, digits: &str, mut unit: u8) -> Ret<Self> {
        let mut digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            return Ok(Self::zero());
        }
        while unit < u8::MAX && digits.ends_with('0') {
            digits = &digits[..digits.len() - 1];
            unit += 1;
        }
        if let Ok(magnitude) = digits.parse::<u128>() {
            let byte = drop_left_zero(&magnitude.to_be_bytes());
            let mut dist = byte.len() as i8;
            if negative {
                dist *= -1;
            }
            return Ok(Self { unit, dist, byte });
        }
        // >u128 (>39 decimal digits): base-256 byte-array core (the BigUint
        // reference path is exercised by the test oracle).
        let byte = b256::from_decimal_b256(digits)?;
        if byte.len() > 127 {
            return errf!("Amount is too wide.");
        }
        let mut dist = byte.len() as i8;
        if negative {
            dist *= -1;
        }
        Ok(Self { unit, dist, byte })
    }
}

impl Amount {
    pub fn to_fin_string(&self) -> String {
        if self.is_zero() {
            return "0:0".to_owned();
        }
        let digits = mantissa_string(&self.byte);
        let mut s = String::with_capacity(digits.len() + 5);
        if self.is_negative() {
            s.push('-');
        }
        s.push_str(&digits);
        s.push(':');
        // unit is a 0..=255 decimal exponent; write it without the fmt machinery
        let mut buf = [0u8; 3];
        let mut n = 0;
        let mut unit = self.unit;
        loop {
            buf[n] = b'0' + unit % 10;
            n += 1;
            unit /= 10;
            if unit == 0 {
                break;
            }
        }
        for i in (0..n).rev() {
            s.push(buf[i] as char);
        }
        s
    }

    pub fn to_unit_string(&self, unit_str: &str) -> String {
        let unit = unit_str.parse::<u8>().ok().or(match unit_str {
            "mei" => Some(UNIT_MEI),
            "zhu" => Some(UNIT_ZHU),
            "shuo" => Some(UNIT_SHUO),
            "ai" => Some(UNIT_AI),
            "miao" => Some(UNIT_MIAO),
            _ => None,
        });
        match unit {
            Some(unit) if unit > 0 => self.to_unit_decimal_string(unit),
            _ => self.to_fin_string(),
        }
    }

    fn to_unit_decimal_string(&self, base_unit: u8) -> String {
        if self.is_zero() {
            return "0".to_owned();
        }
        let mut digits = mantissa_string(&self.byte);
        if self.unit >= base_unit {
            digits.extend(std::iter::repeat_n('0', (self.unit - base_unit) as usize));
        } else {
            let decimal_places = (base_unit - self.unit) as usize;
            if digits.len() <= decimal_places {
                let mut value = String::with_capacity(2 + decimal_places);
                value.push_str("0.");
                value.extend(std::iter::repeat_n('0', decimal_places - digits.len()));
                value.push_str(&digits);
                digits = value;
            } else {
                digits.insert(digits.len() - decimal_places, '.');
            }
            while digits.ends_with('0') {
                digits.pop();
            }
            if digits.ends_with('.') {
                digits.pop();
            }
        }
        if self.is_negative() {
            digits.insert(0, '-');
        }
        digits
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_fin_string())
    }
}

fn split_sign(value: &str) -> (bool, &str) {
    match value.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, value),
    }
}

fn normalize_grouping(value: &str) -> Ret<String> {
    if !value.contains(',') {
        return Ok(value.to_owned());
    }
    let number_end = value.find(['.', ':']).unwrap_or(value.len());
    let (number, suffix) = value.split_at(number_end);
    if suffix.contains(',') {
        return errf!("amount comma grouping invalid: {}", value);
    }
    let unsigned = number.strip_prefix('-').unwrap_or(number);
    let groups: Vec<&str> = unsigned.split(',').collect();
    let valid_first = groups.first().is_some_and(|group| {
        !group.is_empty() && group.len() <= 3 && group.bytes().all(|b| b.is_ascii_digit())
    });
    let valid_rest = groups
        .iter()
        .skip(1)
        .all(|group| group.len() == 3 && group.bytes().all(|b| b.is_ascii_digit()));
    if groups.len() < 2 || !valid_first || !valid_rest {
        return errf!("amount comma grouping invalid: {}", value);
    }
    Ok(value.replace(',', ""))
}

pub(super) fn mantissa_string(bytes: &[u8]) -> String {
    if bytes.len() <= size_of::<u128>() {
        // bytes.len() <= 16 means `tail_to_u128(bytes, u128::MAX)` cannot fail;
        // copy in place so no panic path is linked into the wasm.
        let mut padded = [0u8; size_of::<u128>()];
        padded[size_of::<u128>() - bytes.len()..].copy_from_slice(bytes);
        u128_to_decimal(u128::from_be_bytes(padded))
    } else {
        b256::to_decimal_b256(bytes)
    }
}

/// u128 → decimal string without the `core::fmt::num` machinery (amount
/// formatting is on the JSON hot path; avoids pulling u128 Display into wasm).
fn u128_to_decimal(value: u128) -> String {
    if value == 0 {
        return "0".to_owned();
    }
    let mut buf = [0u8; 39]; // max 39 decimal digits for u128
    let mut i = buf.len();
    let mut v = value;
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    // Digits written above are ASCII, so this conversion cannot fail; the
    // branch cost is bounded by the 39-byte buffer.
    String::from_utf8(buf[i..].to_vec()).expect("decimal digits are valid UTF-8")
}
