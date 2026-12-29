use base58check::{FromBase58Check, ToBase58Check};
use sys::Ret;

use crate::Fixed21;
use crate::{Decode, Encode};

/// A wire address requires the caller's policy, including inside containers.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(Fixed21);

impl Default for Address {
    fn default() -> Self {
        Self(Fixed21::DEFAULT)
    }
}

impl Address {
    pub const SIZE: usize = Fixed21::SIZE;

    pub const fn from(v: [u8; Self::SIZE]) -> Self {
        Self(Fixed21::from(v))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn as_array(&self) -> &[u8; Fixed21::SIZE] {
        self.0.as_array()
    }

    pub fn version(&self) -> u8 {
        self.0.as_array()[0]
    }

    /// Test this address against the supplied chain policy.
    pub fn is_supported_by(&self, policy: field::AddressPolicy) -> bool {
        policy.accepts(self.version())
    }

    pub fn from_readable(addr: &str, ctx: impl crate::Admission) -> Ret<Self> {
        let (version, body) = addr
            .from_base58check()
            .map_err(|e| sys::Error::fault(format!("base58check failed: {:?}", e)))?;
        if body.len() != Self::SIZE - 1 {
            return errf!(
                "address body length {} invalid, expected {}",
                body.len(),
                Self::SIZE - 1
            );
        }
        let mut bytes = [0u8; Self::SIZE];
        bytes[0] = version;
        bytes[1..].copy_from_slice(&body);
        let address = Self::from(bytes);
        if !address.is_supported_by(ctx.admission()) {
            return errf!("address version {} not supported", address.version());
        }
        Ok(address)
    }

    pub fn to_readable(&self) -> String {
        self.0.as_array()[1..].to_base58check(self.version())
    }
}

impl From<[u8; Address::SIZE]> for Address {
    fn from(v: [u8; Address::SIZE]) -> Self {
        Self::from(v)
    }
}

impl From<Fixed21> for Address {
    fn from(v: Fixed21) -> Self {
        Self(v)
    }
}

impl AsRef<[u8]> for Address {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Encode for Address {
    fn size(&self) -> usize {
        self.0.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl<C: crate::Admission> Decode<C> for Address {
    fn validate(&self, ctx: C) -> sys::Ret<()> {
        if self.is_supported_by(ctx.admission()) {
            Ok(())
        } else {
            normalf!("address version {} not supported", self.version())
        }
    }
    fn decode(buf: &[u8], ctx: C) -> Ret<(Self, usize)> {
        if buf.len() < Self::SIZE {
            return normalf!("buffer too short for Address");
        }
        let (fixed, used) = Fixed21::decode(buf, ())?;
        let address = Self(fixed);
        if !address.is_supported_by(ctx.admission()) {
            return normalf!("address version {} invalid", address.version());
        }
        Ok((address, used))
    }
}
