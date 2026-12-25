//! Mainnet-specific successful execution events.

use base::receipt::EventData;
use field::{
    Address, Amount, Decode, DiamondInscript, DiamondName, Encode, FieldCodec, Hash,
    Satoshi, Uint1, Uint2, Uint4, Uint8,
};
use sys::{Ret, codes, errc};

pub const DIAMOND_MINT: u64 = 1 << 16;
pub const INSCRIPTION: u64 = 1 << 17;
pub const CHANNEL: u64 = 1 << 18;
pub const ASSET_CREATE: u64 = 1 << 19;

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct InscriptionClean {
    pub removed: Uint8,
}

/// Contract-callable edits carry the original action fields because their
/// dynamically constructed action may not appear in the transaction.
#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct InscriptionEdit {
    pub payer: Address,
    pub owner: Address,
    pub cost: Amount,
    pub diamond: DiamondName,
    pub index: Uint1,
    pub inscription: DiamondInscript,
}

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct InscriptionMove {
    pub from_owner: Address,
    pub to_owner: Address,
    pub target_index: Uint4,
    pub inscription: DiamondInscript,
}

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct InscriptionDrop {
    pub owner: Address,
}

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct ChannelOpened {
    pub reuse_version: Uint4,
}

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct ChannelClosed {
    pub reuse_version: Uint4,
    pub left: Address,
    pub left_locked: Amount,
    pub left_paid: Amount,
    pub left_sat: Satoshi,
    pub right: Address,
    pub right_locked: Amount,
    pub right_paid: Amount,
    pub right_sat: Satoshi,
    pub interest_238: Uint8,
}

#[derive(Clone, Debug, PartialEq, Eq, FieldCodec)]
pub struct DiamondMinted {
    pub average_bid_burn: Uint2,
    pub life_gene: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MainnetEvent {
    ChannelOpened(ChannelOpened),
    ChannelClosed(ChannelClosed),
    DiamondMinted(DiamondMinted),
    AssetCreated,
    InscriptionPush,
    InscriptionClean(InscriptionClean),
    InscriptionEdit(InscriptionEdit),
    InscriptionMove(InscriptionMove),
    InscriptionDrop(InscriptionDrop),
}

fn exact<T: Decode>(data: &[u8]) -> Ret<T> {
    let (value, consumed) = T::decode(data)?;
    if consumed != data.len() {
        return Err(errc(codes::INVALID_FORMAT, "trailing mainnet event bytes"));
    }
    Ok(value)
}

impl MainnetEvent {
    pub fn into_event(self) -> EventData {
        let (kind, data) = match self {
            Self::ChannelOpened(value) => (2, value.encode()),
            Self::ChannelClosed(value) => (3, value.encode()),
            Self::DiamondMinted(value) => (4, value.encode()),
            Self::AssetCreated => (16, Vec::new()),
            Self::InscriptionPush => (32, Vec::new()),
            Self::InscriptionClean(value) => (33, value.encode()),
            Self::InscriptionEdit(value) => (34, value.encode()),
            Self::InscriptionMove(value) => (35, value.encode()),
            Self::InscriptionDrop(value) => (36, value.encode()),
        };
        EventData::Protocol { kind, data }
    }

    pub fn decode_event(kind: u16, data: &[u8]) -> Ret<Self> {
        Ok(match kind {
            2 => Self::ChannelOpened(exact(data)?),
            3 => Self::ChannelClosed(exact(data)?),
            4 => Self::DiamondMinted(exact(data)?),
            16 if data.is_empty() => Self::AssetCreated,
            32 if data.is_empty() => Self::InscriptionPush,
            33 => Self::InscriptionClean(exact(data)?),
            34 => Self::InscriptionEdit(exact(data)?),
            35 => Self::InscriptionMove(exact(data)?),
            36 => Self::InscriptionDrop(exact(data)?),
            16 | 32 => return Err(errc(codes::INVALID_FORMAT, "trailing mainnet event bytes")),
            _ => return Err(errc(codes::INVALID_FORMAT, "unknown mainnet receipt event")),
        })
    }
}
