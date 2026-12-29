//! Base-256 byte-array big-number core — the single production implementation of
//! `Amount`'s big-integer path; `num-bigint` survives only as a test oracle.

use std::cmp::Ordering;

use sys::Ret;

/// Decimal string -> canonical mantissa bytes (no leading zeros; all zeros -> empty).
/// Values over 127 bytes (>306 digits) error, matching the `Amount` wire limit.
pub(crate) fn from_decimal_b256(digits: &str) -> Ret<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new(); // little-endian while accumulating
    for ch in digits.bytes() {
        debug_assert!(ch.is_ascii_digit());
        let digit = ch - b'0';
        // bytes = bytes * 10 + digit (carry from the low end, reversed at the end)
        let mut carry = digit as u16;
        for b in bytes.iter_mut() {
            let v = (*b as u16) * 10 + carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
        if bytes.len() > 127 {
            return errf!("Amount is too wide.");
        }
    }
    bytes.reverse(); // big-endian
    Ok(drop_left_zero_b256(&bytes))
}

/// Canonical mantissa bytes -> decimal string (empty / all-zero bytes -> "0").
pub(crate) fn to_decimal_b256(bytes: &[u8]) -> String {
    let bytes = skip_left_zero(bytes);
    if bytes.is_empty() {
        return "0".to_owned();
    }
    let mut buf = bytes.to_vec(); // big-endian
    let mut digits = Vec::with_capacity(40);
    loop {
        // Divide the whole number by 10; the remainder is the current lowest digit
        let mut rem = 0u16;
        for b in buf.iter_mut() {
            let v = (rem << 8) | (*b as u16);
            *b = (v / 10) as u8;
            rem = v % 10;
        }
        digits.push(b'0' + rem as u8);
        // Check whether done after stripping leading zeros
        let mut nonzero = false;
        for &b in &buf {
            if b != 0 {
                nonzero = true;
                break;
            }
        }
        if !nonzero {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("decimal digits are ascii")
}

/// Multiply by `10^exp` (no upper-bound check; cost bounded). Leading zeros are
/// insignificant, matching `BigUint`; the result is Amount-canonical.
pub(crate) fn mul_pow10_b256(bytes: &[u8], exp: u8) -> Vec<u8> {
    let mut out = skip_left_zero(bytes).to_vec();
    for _ in 0..exp {
        mul10_in_place(&mut out);
    }
    drop_left_zero_b256(&out)
}

/// Divide by `10^exp` (truncating division, same semantics as BigUint `/`;
/// the result stays canonical). Leading zeros in `bytes` are insignificant.
pub(crate) fn div_pow10_b256(bytes: &[u8], exp: u8) -> Vec<u8> {
    let mut out = skip_left_zero(bytes).to_vec();
    for _ in 0..exp {
        div10_in_place(&mut out);
    }
    drop_left_zero_b256(&out)
}

/// Compare big-endian magnitudes like `BigUint::from_bytes_be` (leading zeros
/// insignificant, empty/all-zero = 0). Callers align units first.
pub(crate) fn cmp_b256(a: &[u8], b: &[u8]) -> Ordering {
    let a = skip_left_zero(a);
    let b = skip_left_zero(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Multiply a canonical mantissa by a small u64 constant (exact), byte-identical to
/// BigUint's `* m`. Used by the channel-interest execute body (protocol).
pub fn mul_u64_b256(bytes: &[u8], m: u64) -> Vec<u8> {
    let bytes = skip_left_zero(bytes);
    if bytes.is_empty() || m == 0 {
        return Vec::new();
    }
    let mut out = bytes.to_vec();
    let mut carry = 0u128;
    for b in out.iter_mut().rev() {
        let v = (*b as u128) * (m as u128) + carry;
        *b = (v & 0xff) as u8;
        carry = v >> 8;
    }
    while carry > 0 {
        out.insert(0, (carry & 0xff) as u8);
        carry >>= 8;
    }
    drop_left_zero_b256(&out)
}

/// Divide a canonical mantissa by a small nonzero u64 constant (truncating, like
/// `BigUint /`), returning the canonical quotient and remainder.
pub fn divmod_u64_b256(bytes: &[u8], d: u64) -> (Vec<u8>, u64) {
    debug_assert!(d != 0, "division by zero");
    let mut out = skip_left_zero(bytes).to_vec();
    let mut rem = 0u128;
    for b in out.iter_mut() {
        let v = (rem << 8) | (*b as u128);
        *b = (v / (d as u128)) as u8;
        rem = v % (d as u128);
    }
    (drop_left_zero_b256(&out), rem as u64)
}

pub(crate) fn add_b256(lhs: &[u8], rhs: &[u8]) -> Vec<u8> {
    let mut out = vec![0; lhs.len().max(rhs.len()) + 1];
    let mut a = lhs.iter().rev();
    let mut b = rhs.iter().rev();
    let mut carry = 0u16;
    for digit in out.iter_mut().rev() {
        carry += u16::from(*a.next().unwrap_or(&0)) + u16::from(*b.next().unwrap_or(&0));
        *digit = carry as u8;
        carry >>= 8;
    }
    drop_left_zero_b256(&out)
}

/// Exact unsigned difference at a common unit. The inputs may be wider than
/// a machine integer before the channel's compounding scale is removed.
pub fn sub_b256(mut lhs: Vec<u8>, rhs: &[u8]) -> Ret<Vec<u8>> {
    if cmp_b256(&lhs, rhs) == Ordering::Less {
        return errf!("unsigned mantissa subtraction underflow");
    }
    let mut rhs = rhs.iter().rev().copied();
    let mut borrow = false;
    for digit in lhs.iter_mut().rev() {
        let (value, b1) = digit.overflowing_sub(rhs.next().unwrap_or(0));
        let (value, b2) = value.overflowing_sub(u8::from(borrow));
        *digit = value;
        borrow = b1 || b2;
    }
    Ok(drop_left_zero_b256(&lhs))
}

fn mul10_in_place(bytes: &mut Vec<u8>) {
    // Big-endian: carry from the low byte (end) toward the high byte
    let mut carry = 0u16;
    for b in bytes.iter_mut().rev() {
        let v = (*b as u16) * 10 + carry;
        *b = (v & 0xff) as u8;
        carry = v >> 8;
    }
    while carry > 0 {
        bytes.insert(0, (carry & 0xff) as u8);
        carry >>= 8;
    }
}

fn div10_in_place(bytes: &mut [u8]) {
    // Big-endian: propagate the remainder from the high byte toward the low byte
    let mut rem = 0u16;
    for b in bytes.iter_mut() {
        let v = (rem << 8) | (*b as u16);
        *b = (v / 10) as u8;
        rem = v % 10;
    }
}

/// Strip leading zeros; all-zero (including empty) becomes empty.
fn skip_left_zero(v: &[u8]) -> &[u8] {
    match v.iter().position(|&b| b != 0) {
        Some(i) => &v[i..],
        None => &[],
    }
}

fn drop_left_zero_b256(v: &[u8]) -> Vec<u8> {
    skip_left_zero(v).to_vec()
}
