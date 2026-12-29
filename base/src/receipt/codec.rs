//! Shared field encodings and relative action paths.

use super::{ActionPath, PathStorage};
use crate::action::TransferAsset;
use field::{Decode, Encode};
use std::sync::Arc;

use sys::{codes, errc, Ret};

pub fn invalid(message: &str) -> sys::Error {
    errc(codes::INVALID_FORMAT, message)
}

/// Write a canonical unsigned LEB128 integer.
pub fn put_var(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Read a canonical unsigned LEB128 integer, rejecting overflow and overlong encodings.
pub fn get_var(input: &mut &[u8]) -> Ret<u64> {
    let mut value = 0;
    for i in 0..10 {
        let byte = get_u8(input)?;
        if i == 9 && byte > 1 {
            return Err(invalid("event variable integer overflow"));
        }
        value |= u64::from(byte & 127) << (i * 7);
        if byte & 128 == 0 {
            if i != 0 && byte == 0 {
                return Err(invalid("noncanonical event variable integer"));
            }
            return Ok(value);
        }
    }
    Err(invalid("event variable integer overflow"))
}

pub fn take<'a>(input: &mut &'a [u8], length: usize) -> Ret<&'a [u8]> {
    if length > input.len() {
        return Err(invalid("event length exceeds payload"));
    }
    let (bytes, rest) = input.split_at(length);
    *input = rest;
    Ok(bytes)
}

pub fn get_u8(input: &mut &[u8]) -> Ret<u8> {
    Ok(take(input, 1)?[0])
}

pub fn get_u16(input: &mut &[u8]) -> Ret<u16> {
    u16::try_from(get_var(input)?).map_err(|_| invalid("event u16 overflow"))
}

pub fn get_u32(input: &mut &[u8]) -> Ret<u32> {
    u32::try_from(get_var(input)?).map_err(|_| invalid("event u32 overflow"))
}

pub fn get_len(input: &mut &[u8]) -> Ret<usize> {
    usize::try_from(get_var(input)?).map_err(|_| invalid("event length overflow"))
}

pub fn get_bool(input: &mut &[u8]) -> Ret<bool> {
    match get_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid event boolean")),
    }
}

pub fn get_field<T: Decode<()>>(input: &mut &[u8]) -> Ret<T> {
    let (value, used) = T::decode(input, ())?;
    take(input, used)?;
    Ok(value)
}

pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_var(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub fn get_bytes(input: &mut &[u8]) -> Ret<Vec<u8>> {
    let length = get_len(input)?;
    Ok(take(input, length)?.to_vec())
}

pub fn put_asset(out: &mut Vec<u8>, asset: &TransferAsset) {
    match asset {
        TransferAsset::Hac(value) => {
            out.push(1);
            value.encode_to(out);
        }
        TransferAsset::Sat(value) => {
            out.push(2);
            value.encode_to(out);
        }
        TransferAsset::Diamond(value) => {
            out.push(3);
            value.encode_to(out);
        }
        TransferAsset::Asset(value) => {
            out.push(4);
            value.encode_to(out);
        }
    }
}

pub fn get_asset(input: &mut &[u8]) -> Ret<TransferAsset> {
    match get_u8(input)? {
        1 => Ok(TransferAsset::Hac(get_field(input)?)),
        2 => Ok(TransferAsset::Sat(get_field(input)?)),
        3 => Ok(TransferAsset::Diamond(get_field(input)?)),
        4 => Ok(TransferAsset::Asset(get_field(input)?)),
        _ => Err(invalid("unknown transfer asset")),
    }
}

// Bound the amount copied by relative parent/sibling paths. Long paths
// can still be encoded absolutely or shared with the same-path mode.
const MAX_RELATIVE_PATH: usize = 65;

pub fn path_mode(path: &[u32], previous: &[u32]) -> u8 {
    if path.is_empty() {
        return 0;
    }
    if path == [0] {
        return 8;
    }
    if path == previous {
        return 9;
    }
    if previous.len() <= MAX_RELATIVE_PATH
        && previous.len() == path.len() + 1
        && previous.starts_with(path)
    {
        return 10;
    }
    if let (Some((last, prefix)), Some((prev_last, prev_prefix))) =
        (path.split_last(), previous.split_last())
    {
        if previous.len() <= MAX_RELATIVE_PATH
            && prefix == prev_prefix
            && prev_last.checked_add(1) == Some(*last)
        {
            return 11;
        }
    }
    if path.len() <= 7 && path.iter().all(|&index| index <= u8::MAX as u32) {
        return path.len() as u8;
    }
    15
}

pub fn put_path(out: &mut Vec<u8>, path: &[u32], mode: u8) {
    match mode {
        1..=7 => out.extend(path.iter().map(|&index| index as u8)),
        15 => {
            put_var(out, path.len() as u64);
            for &index in path {
                put_var(out, u64::from(index));
            }
        }
        _ => {}
    }
}

pub fn get_path(input: &mut &[u8], mode: u8, predecessor: Option<&ActionPath>) -> Ret<ActionPath> {
    let previous = predecessor.map_or(&[][..], ActionPath::as_slice);
    match mode {
        0 => Ok(ActionPath::default()),
        1..=7 => {
            let mut indexes = [0; 7];
            let length = mode as usize;
            for (index, &byte) in indexes.iter_mut().zip(take(input, length)?) {
                *index = u32::from(byte);
            }
            Ok(ActionPath::from_slice(&indexes[..length]))
        }
        8 => Ok(ActionPath::from_slice(&[0])),
        9 if !previous.is_empty() => Ok(predecessor.unwrap().clone()),
        10 if (2..=MAX_RELATIVE_PATH).contains(&previous.len()) => {
            Ok(ActionPath::from_slice(&previous[..previous.len() - 1]))
        }
        11 if (1..=MAX_RELATIVE_PATH).contains(&previous.len()) => {
            let mut path = ActionPath::from_slice(previous);
            let indexes = match &mut path.0 {
                PathStorage::Inline { len, indexes } => &mut indexes[..*len as usize],
                PathStorage::Heap(indexes) => Arc::make_mut(indexes),
            };
            let last = indexes.last_mut().unwrap();
            *last = last
                .checked_add(1)
                .ok_or_else(|| invalid("event sibling index overflow"))?;
            Ok(path)
        }
        15 => {
            let length = get_len(input)?;
            if length == 0 || length > input.len() {
                return Err(invalid("invalid event path length"));
            }
            if length <= 7 {
                let mut indexes = [0; 7];
                for index in &mut indexes[..length] {
                    *index = get_u32(input)?;
                }
                Ok(ActionPath::from_slice(&indexes[..length]))
            } else {
                let mut indexes = Vec::new();
                for _ in 0..length {
                    indexes.push(get_u32(input)?);
                }
                Ok(ActionPath(PathStorage::Heap(indexes.into())))
            }
        }
        _ => Err(invalid("invalid event path mode")),
    }
}
