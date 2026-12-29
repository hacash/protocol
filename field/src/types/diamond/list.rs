//! Checked name lists. Both wire widths share validation and FIFO operations.

use super::{DiamondName, DIAMOND_LIST_MAX};
use crate::{Decode, Encode, ListW1, ListW2};
use std::collections::HashSet;
use sys::{Rerr, Ret};

// Accept only unambiguous valid lists here. All errors and collision-heavy
// inputs go through the ordered set check below, preserving its first error.
fn valid_distinct_batch(names: &[DiamondName]) -> bool {
    if names.len() <= 8 {
        return names
            .iter()
            .enumerate()
            .all(|(i, name)| DiamondName::is_valid(name.as_ref()) && !names[..i].contains(name));
    }

    let mut seen = [0u64; 32];
    let mut collisions = 0;
    for (i, name) in names.iter().enumerate() {
        let bytes = name.as_ref();
        if !DiamondName::is_valid(bytes) {
            return false;
        }
        // Mix both ends so common four-byte prefixes don't fill a single slot.
        let [a, b, c, d, e, f] = name.0.into_array();
        let prefix = u32::from_le_bytes([a, b, c, d]);
        let suffix = u16::from_le_bytes([e, f]);
        let key = prefix ^ u32::from(suffix).wrapping_mul(0x9e37_79b1);
        let slot = (key.wrapping_mul(0x85eb_ca6b) >> 21) as usize;
        let bit = 1u64 << (slot % 64);
        let word = &mut seen[slot / 64];
        if *word & bit != 0 {
            collisions += 1;
            if collisions > 16 || names[..i].contains(name) {
                return false;
            }
        }
        *word |= bit;
    }
    true
}

/// Diamond name list with the legacy CSV-string JSON contract and the full
/// format-checking/formatting surface (`define_diamond_name_list!` in the
/// legacy codebase), wrapping the generic wire list so the binary layout
/// stays `W1/W2 count + 6n`. `check` runs at wire decode time too — a
/// manually crafted duplicate/invalid payload never enters the graph.
macro_rules! define_diamond_name_list {
    ($class:ident, $inner:ident, $max:expr) => {
        #[derive(Clone, Default, PartialEq, Eq)]
        pub struct $class($inner<DiamondName>);

        impl std::fmt::Debug for $class {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "[list {}]", self.length())
            }
        }

        impl<'a> IntoIterator for &'a $class {
            type Item = &'a DiamondName;
            type IntoIter = std::slice::Iter<'a, DiamondName>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.iter()
            }
        }

        impl Encode for $class {
            fn size(&self) -> usize {
                self.0.size()
            }

            fn encode_to(&self, out: &mut Vec<u8>) {
                self.0.encode_to(out);
            }
        }

        impl<C: Copy> Decode<C> for $class {
            fn validate(&self, _ctx: C) -> sys::Ret<()> {
                Ok(())
            }
            fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
                let (list, used) = <$inner<DiamondName>>::decode(buf, ())?;
                let value = Self(list);
                value.check()?;
                Ok((value, used))
            }
        }

        impl $class {
            pub fn from(v: Vec<DiamondName>) -> Ret<Self> {
                let value = Self($inner::from(v)?);
                value.check()?;
                Ok(value)
            }

            pub fn one(dia: DiamondName) -> Ret<Self> {
                Self::from(vec![dia])
            }

            pub fn length(&self) -> usize {
                self.0.len()
            }

            pub fn as_list(&self) -> &Vec<DiamondName> {
                &self.0 .0
            }

            pub fn into_vec(self) -> Vec<DiamondName> {
                self.0 .0
            }

            pub fn push(&mut self, v: DiamondName) -> Rerr {
                DiamondName::check_bytes(v.as_ref())?;
                if self.contains(v.as_ref()) {
                    return errf!("diamond name {} is duplicated", v.to_readable());
                }
                if self.length() + 1 > $max {
                    return errf!("diamond list max {} overflow", $max);
                }
                self.0.push(v)
            }

            pub fn drop(&mut self, i: usize) -> Rerr {
                self.0.drop(i).map(|_| ())
            }

            pub fn replace(&mut self, i: usize, v: DiamondName) -> Rerr {
                if i >= self.length() {
                    return errf!("list index overflow");
                }
                DiamondName::check_bytes(v.as_ref())?;
                if self
                    .0
                     .0
                    .iter()
                    .enumerate()
                    .any(|(j, name)| j != i && name.as_ref() == v.as_ref())
                {
                    return errf!("diamond name {} is duplicated", v.to_readable());
                }
                self.0 .0[i] = v;
                Ok(())
            }

            pub fn append(&mut self, dias: Vec<DiamondName>) -> Rerr {
                if self.length() + dias.len() > $max {
                    return errf!("diamond list max {} overflow", $max);
                }
                let mut seen = HashSet::with_capacity(self.length() + dias.len());
                for name in &self.0 .0 {
                    seen.insert(*name);
                }
                for d in &dias {
                    DiamondName::check_bytes(d.as_ref())?;
                    if !seen.insert(*d) {
                        return errf!("diamond name {} is duplicated", d.to_readable());
                    }
                }
                self.0 .0.extend(dias);
                Ok(())
            }

            pub fn pop(&mut self) -> Option<DiamondName> {
                if self.length() == 0 {
                    return None;
                }
                self.0 .0.pop()
            }

            pub fn fetch_list(&mut self, n: usize) -> Ret<Vec<DiamondName>> {
                let m = self.length();
                if n > m {
                    return errf!("list data length is {} but will fetch {}", m, n);
                }
                Ok(self.0 .0.split_off(m - n))
            }

            pub fn fetch_head_list(&mut self, n: usize) -> Ret<Vec<DiamondName>> {
                let m = self.length();
                if n > m {
                    return errf!("list data length is {} but will fetch {}", m, n);
                }
                if n == 0 {
                    return Ok(vec![]);
                }
                if n == m {
                    return Ok(std::mem::take(&mut self.0 .0));
                }
                // Preserve FIFO extraction without repeated front-removes.
                let mut head = std::mem::take(&mut self.0 .0);
                let tail = head.split_off(n);
                self.0 .0 = tail;
                Ok(head)
            }

            pub fn check(&self) -> Ret<usize> {
                // The legacy list kept a stored count checked against `len()`;
                // here the inner `ListW1` derives its length from the vec, so
                // that invariant is structurally guaranteed.
                let reallen = self.length();
                if reallen == 0 {
                    return errf!("diamonds quantity cannot be zero");
                }
                if reallen > $max {
                    return errf!("diamonds quantity cannot exceed {}", $max);
                }
                if $max == DIAMOND_LIST_MAX && valid_distinct_batch(self.as_list()) {
                    return Ok(reallen);
                }
                let mut seen = HashSet::with_capacity(reallen);
                for name in &self.0 .0 {
                    if !DiamondName::is_valid(name.as_ref()) {
                        return errf!("diamond name {} is not valid", name.to_readable());
                    }
                    if !seen.insert(*name) {
                        return errf!("diamond name {} is duplicated", name.to_readable());
                    }
                }
                Ok(reallen)
            }

            pub fn contains(&self, x: &[u8]) -> bool {
                self.0 .0.iter().any(|name| x == name.as_ref())
            }

            pub fn splitstr(&self) -> String {
                self.0
                    .iter()
                    .map(|name| name.to_readable())
                    .collect::<Vec<_>>()
                    .join(",")
            }

            pub fn readable(&self) -> String {
                self.0
                    .iter()
                    .map(|name| name.to_readable())
                    .collect::<Vec<_>>()
                    .concat()
            }

            pub fn form(&self) -> Vec<u8> {
                let mut out = Vec::with_capacity(self.length() * DiamondName::SIZE);
                for name in self {
                    name.encode_to(&mut out);
                }
                out
            }

            pub fn hashset(&self) -> HashSet<DiamondName> {
                self.0 .0.iter().copied().collect()
            }

            pub fn from_readable(stuff: &str) -> Ret<Self> {
                let s = stuff
                    .replace(' ', "")
                    .replace('\n', "")
                    .replace('|', "")
                    .replace(',', "");
                if s.is_empty() {
                    return errf!("diamond list is empty");
                }
                if s.len() % DiamondName::SIZE != 0 {
                    return errf!("diamond list format invalid");
                }
                let num = s.len() / DiamondName::SIZE;
                if num > $max {
                    return errf!("diamond list max {} overflow", $max);
                }
                let mut obj = Self::default();
                let bs = s.as_bytes();
                for i in 0..num {
                    let x = i * DiamondName::SIZE;
                    obj.push(DiamondName::from_readable(&bs[x..x + DiamondName::SIZE])?)?;
                }
                obj.check()?;
                Ok(obj)
            }
        }
    };
}

define_diamond_name_list!(DiamondNameListMax200, ListW1, DIAMOND_LIST_MAX);
define_diamond_name_list!(DiamondNameListMax60000, ListW2, 60_000);
