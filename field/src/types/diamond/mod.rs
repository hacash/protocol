//! Diamond names, number encodings and visual genes.

use sys::{Rerr, Ret};

use crate::Fold64;
use crate::Uint3;
use crate::{Decode, Encode};
use crate::{Fixed10, Fixed6, Hash};

mod list;
pub use list::{DiamondNameListMax200, DiamondNameListMax60000};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiamondName(Fixed6);
pub type DiamondNumber = Uint3;
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiamondNumberAuto(Fold64);
pub type DiamondVisualGene = Fixed10;
pub type DiamondLifeGene = Fixed10;

const ALPHABET: &[u8; 16] = b"WTYUIAHXVMEKBSZN";

/// Visual gene derived from a diamond name and its 32-byte life gene.
///
/// This is the mint formula (`calculate_diamond_visual_gene`): hex nibbles of
/// the name and of `life_gene[20..31]`, then byte 0 is replaced by
/// `life_gene[31]`. Invalid name bytes panic; callers pass a checked
/// `DiamondName`.
pub fn diamond_visual_gene(name: &DiamondName, life_gene: &Hash) -> DiamondVisualGene {
    const HEX_CHARS: &[u8; 16] = b"0123456789ABCDEF";
    let mut genehexstr = [b'0'; 20];
    let searchgx = |x: u8| {
        for (i, a) in ALPHABET.iter().enumerate() {
            if *a == x {
                return HEX_CHARS[i];
            }
        }
        panic!("not supply diamond char");
    };
    for i in 0..DiamondName::SIZE {
        genehexstr[i + 2] = searchgx(name.as_ref()[i]);
    }
    let mut idx = 8;
    for i in 20..31 {
        let k = (life_gene.as_ref()[i] as usize) % 16;
        genehexstr[idx] = HEX_CHARS[k];
        idx += 1;
    }
    let mut genehex = hex::decode(genehexstr).expect("visual gene hex");
    genehex[0] = life_gene.as_ref()[31];
    DiamondVisualGene::from(genehex.try_into().expect("visual gene is 10 bytes"))
}

/// Semantic cap of `DiamondNameListMax200` (u8-counted wire form, so a semantic rule).
/// Single source — this module's checks and the SDK's codec profile both read it.
pub const DIAMOND_LIST_MAX: usize = 200;

impl DiamondNumberAuto {
    pub fn uint(&self) -> u64 {
        self.0.uint()
    }

    pub fn from_diamond(diamond: &DiamondNumber) -> Self {
        Self(Fold64::from(diamond.uint() as u64).expect("DiamondNumber fits Fold64"))
    }

    pub fn to_diamond(&self) -> Ret<DiamondNumber> {
        if self.0.uint() > DiamondNumber::MAX as u64 {
            return errf!("diamond number {} exceeds max", self.0.uint());
        }
        Ok(DiamondNumber::from(self.0.uint() as u32))
    }
}

impl Encode for DiamondNumberAuto {
    fn size(&self) -> usize {
        self.0.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for DiamondNumberAuto {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let (value, used) = Fold64::decode(buf, ())?;
        let auto = Self(value);
        auto.to_diamond()?;
        Ok((auto, used))
    }
}

impl DiamondName {
    pub const SIZE: usize = Fixed6::SIZE;

    pub const fn from(value: [u8; Self::SIZE]) -> Self {
        Self(Fixed6::from(value))
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    #[inline]
    pub fn is_valid(stuff: &[u8]) -> bool {
        const VALID: [bool; 256] = {
            let mut table = [false; 256];
            let mut i = 0;
            while i < ALPHABET.len() {
                table[ALPHABET[i] as usize] = true;
                i += 1;
            }
            table
        };
        stuff.len() == Self::SIZE && stuff.iter().all(|&c| VALID[c as usize])
    }

    pub fn check_bytes(stuff: &[u8]) -> Rerr {
        if Self::is_valid(stuff) {
            return Ok(());
        }
        errf!(
            "diamond name {} is not valid",
            String::from_utf8_lossy(stuff)
        )
    }

    pub fn from_readable(stuff: impl AsRef<[u8]>) -> Ret<Self> {
        let raw = stuff.as_ref();
        Self::check_bytes(raw)?;
        let mut out = [0u8; Self::SIZE];
        out.copy_from_slice(raw);
        Ok(Self::from(out))
    }

    pub fn to_readable(&self) -> String {
        String::from_utf8_lossy(self.as_ref()).to_string()
    }
}

impl From<[u8; DiamondName::SIZE]> for DiamondName {
    fn from(value: [u8; DiamondName::SIZE]) -> Self {
        Self::from(value)
    }
}

impl From<Fixed6> for DiamondName {
    fn from(value: Fixed6) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for DiamondName {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Encode for DiamondName {
    fn size(&self) -> usize {
        self.0.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for DiamondName {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let (fixed, used) = Fixed6::decode(buf, ())?;
        let name = Self(fixed);
        if !Self::is_valid(name.as_ref()) {
            return normalf!("diamond name {} is not valid", name.to_readable());
        }
        Ok((name, used))
    }
}
