//! Mainnet-specific successful execution events.

use crate::receipt::{EventKind, Record, Selector};
use field::{
    Address, Amount, Decode, DiamondInscript, DiamondName, Encode, FieldCodec, Hash, Satoshi,
    Uint1, Uint2, Uint4, Uint8,
};
use sys::{codes, errc, Ret};

pub const DIAMOND_MINTED: EventKind = EventKind::new(5, 4, 1);
pub const INSCRIPTION_PUSH: EventKind = EventKind::new(5, 32, 1);
pub const INSCRIPTION_CLEAN: EventKind = EventKind::new(5, 33, 1);
pub const INSCRIPTION_EDIT: EventKind = EventKind::new(5, 34, 1);
pub const INSCRIPTION_MOVE: EventKind = EventKind::new(5, 35, 1);
pub const INSCRIPTION_DROP: EventKind = EventKind::new(5, 36, 1);
pub const CHANNEL_OPENED: EventKind = EventKind::new(6, 2, 1);
pub const CHANNEL_CLOSED: EventKind = EventKind::new(6, 3, 1);
pub const ASSET_CREATED: EventKind = EventKind::new(7, 16, 1);

pub const DIAMOND_MINT: &[Selector] = &[DIAMOND_MINTED.selector()];
pub const INSCRIPTION: &[Selector] = &[
    INSCRIPTION_PUSH.selector(),
    INSCRIPTION_CLEAN.selector(),
    INSCRIPTION_EDIT.selector(),
    INSCRIPTION_MOVE.selector(),
    INSCRIPTION_DROP.selector(),
];
pub const CHANNEL: &[Selector] = &[CHANNEL_OPENED.selector(), CHANNEL_CLOSED.selector()];
pub const ASSET_CREATE: &[Selector] = &[ASSET_CREATED.selector()];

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

fn exact<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
    data: &[u8],
    ctx: chain_policy::DecodeContext,
) -> Ret<T> {
    field::decode_exact(data, ctx, |_, _| {
        errc(codes::INVALID_FORMAT, "trailing mainnet event bytes")
    })
}

impl MainnetEvent {
    pub fn into_event(self) -> Record {
        let (kind, data) = match self {
            Self::ChannelOpened(value) => (CHANNEL_OPENED, value.encode()),
            Self::ChannelClosed(value) => (CHANNEL_CLOSED, value.encode()),
            Self::DiamondMinted(value) => (DIAMOND_MINTED, value.encode()),
            Self::AssetCreated => (ASSET_CREATED, Vec::new()),
            Self::InscriptionPush => (INSCRIPTION_PUSH, Vec::new()),
            Self::InscriptionClean(value) => (INSCRIPTION_CLEAN, value.encode()),
            Self::InscriptionEdit(value) => (INSCRIPTION_EDIT, value.encode()),
            Self::InscriptionMove(value) => (INSCRIPTION_MOVE, value.encode()),
            Self::InscriptionDrop(value) => (INSCRIPTION_DROP, value.encode()),
        };
        Record { kind, data }
    }

    pub fn decode_event(
        kind: EventKind,
        data: &[u8],
        ctx: chain_policy::DecodeContext,
    ) -> Ret<Option<Self>> {
        Ok(Some(match kind {
            CHANNEL_OPENED => Self::ChannelOpened(exact(data, ctx)?),
            CHANNEL_CLOSED => Self::ChannelClosed(exact(data, ctx)?),
            DIAMOND_MINTED => Self::DiamondMinted(exact(data, ctx)?),
            ASSET_CREATED if data.is_empty() => Self::AssetCreated,
            INSCRIPTION_PUSH if data.is_empty() => Self::InscriptionPush,
            INSCRIPTION_CLEAN => Self::InscriptionClean(exact(data, ctx)?),
            INSCRIPTION_EDIT => Self::InscriptionEdit(exact(data, ctx)?),
            INSCRIPTION_MOVE => Self::InscriptionMove(exact(data, ctx)?),
            INSCRIPTION_DROP => Self::InscriptionDrop(exact(data, ctx)?),
            ASSET_CREATED | INSCRIPTION_PUSH => {
                return Err(errc(codes::INVALID_FORMAT, "trailing mainnet event bytes"))
            }
            _ => return Ok(None),
        }))
    }
}
