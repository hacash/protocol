//! Standard protocol receipt producers and interpretation. New independent
//! producers can submit a Record without extending this module.
mod decode;
mod encode;

use base::action::{ResolvedTransfer, TransferAsset};
pub use base::receipt::*;
use base::tx_view::LogEntry;
use field::{Address, Amount};

pub const FEE_PAID: EventKind = EventKind::new(1, 1, 1);
pub const FEE_CREDIT: EventKind = EventKind::new(1, 2, 1);
pub const GAS_FEE_KIND: EventKind = EventKind::new(1, 3, 1);
pub const REWARD_KIND: EventKind = EventKind::new(1, 4, 1);
pub const TRANSFER_KIND: EventKind = EventKind::new(2, 1, 1);
pub const TEX_DIRECTED: EventKind = EventKind::new(8, 1, 1);
pub const TEX_ESCROW: EventKind = EventKind::new(8, 2, 1);
pub const TEX_DELIVERY: EventKind = EventKind::new(8, 3, 1);

pub const FEE: &[Selector] = &[FEE_PAID.selector(), FEE_CREDIT.selector()];
pub const GAS_FEE: &[Selector] = &[GAS_FEE_KIND.selector()];
pub const REWARD: &[Selector] = &[REWARD_KIND.selector()];
pub const TRANSFER: &[Selector] = &[TRANSFER_KIND.selector()];
pub const TEX: &[Selector] = &[
    TEX_DIRECTED.selector(),
    TEX_ESCROW.selector(),
    TEX_DELIVERY.selector(),
];
pub const DEFAULT_FEATURES: &[&[Selector]] = &[GAS, AST, TRANSFER, LOG, TEX];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TexValue {
    Asset(TransferAsset),
    DiamondCount(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventData {
    AstSelect {
        count: u32,
        selected: Vec<u8>,
    },
    AstIf {
        condition: bool,
    },
    Transfer {
        transfer: ResolvedTransfer,
    },
    Log(LogEntry),
    TexDirected {
        kind: u16,
        repeat: u32,
        cell: u32,
        from: Address,
        to: Address,
        asset: TransferAsset,
    },
    TexEscrow {
        kind: u16,
        repeat: u32,
        cell: u32,
        owner: Address,
        pay: bool,
        value: TexValue,
    },
    /// FIFO named-diamond settlement, including a self-delivery that
    /// satisfies the booking without moving ownership.
    TexDelivery {
        from: Address,
        to: Address,
        asset: TransferAsset,
    },
    Fee {
        payer: Address,
        paid: Amount,
        received: Amount,
    },
    GasFee {
        payer: Address,
        escrow: Amount,
        refund: Amount,
        burned: Amount,
    },
    Reward {
        receiver: Address,
        amount: Amount,
    },
    /// Actual destruction. Fee, transfer and issuance records also describe
    /// the associated flows; use this event for aggregate destruction totals.
    Burn {
        owner: Address,
        asset: TransferAsset,
        kind: u16,
    },
    FeeCredit {
        receiver: Address,
        amount: Amount,
    },
    Extension {
        kind: EventKind,
        data: Vec<u8>,
    },
}

impl From<EventData> for Record {
    fn from(event: EventData) -> Self {
        encode::record(event)
    }
}

impl EventData {
    /// Reward and fee events report gross income. A blackhole burns that
    /// entire credit, while a regular miner can lose only the unstoreable part.
    pub fn miner_burn(
        owner: Address,
        gross: &Amount,
        loss: Amount,
        blackhole_kind: u16,
    ) -> Option<Self> {
        let (kind, amount) = if owner == base::BLACKHOLE_ADDR {
            (blackhole_kind, gross.clone())
        } else if loss.is_positive() {
            (BURN_MINER_PRECISION_KIND, loss)
        } else {
            return None;
        };
        Some(Self::Burn {
            owner,
            asset: TransferAsset::Hac(amount),
            kind,
        })
    }

    /// Validate a known standard schema. Unrecognized identities and
    /// versions remain opaque extensions.
    pub fn decode(event: &Event, ctx: chain_policy::DecodeContext) -> sys::Ret<Self> {
        decode::payload(event, ctx)
    }
}
