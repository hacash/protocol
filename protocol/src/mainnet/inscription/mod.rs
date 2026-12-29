//! Diamond inscriptions (kinds 32–36). All require tx type 2 or higher
//! and charge the extra9 tier. Mainnet push preserves the original fee
//! bytes for historical transaction hashes. Other chains can opt into
//! [`CanonicalHacdInscPush`] for canonical amount encoding.

mod validation;
pub use validation::*;
#[cfg(feature = "execute")]
mod execute;
#[cfg(feature = "execute")]
mod records;
#[cfg(feature = "execute")]
use execute::{diamond_inscription_push, insc_act_out};

use field::descfmt::user_text;
use field::{Amount, BytesW1, DiamondName, DiamondNameListMax200, Uint1, WireAmount};
#[cfg(feature = "execute")]
use sys::Ret;

#[cfg(feature = "execute")]
use base::{ActOut, ActionExec, Ledger};

pub fn clean_protocol_cost(average_bid_burn: u16) -> Amount {
    Amount::mei(u64::from(average_bid_burn))
}

/// Shared protocol-fee segment: the fee is only mentioned when it is
/// actually charged — a zero cost imposes no burn, so rendering it would
/// claim a payment that does not happen.
fn protocol_fee_segment(protocol_cost: &Amount) -> String {
    if protocol_cost.is_positive() {
        format!(
            "; pay {} HAC protocol fee",
            protocol_cost.to_unit_string("mei")
        )
    } else {
        String::new()
    }
}

macro_rules! inscription_push_action {
    ($(#[$doc:meta])* $name:ident, $fee:ty) => {
        $(#[$doc])*
        #[action_derive::action(
            kind = 32,
            tx_min = 2,
            scope = TOP,
            name = "hacd_insc_push",
            extra9 = true,
            description = |this: &$name| -> String {
                format!(
                    "Append inscription type {} {} to {} HACD ({}){}",
                    this.engraved_type.uint(),
                    user_text(this.engraved_content.as_ref()),
                    this.diamonds.length(),
                    this.diamonds.splitstr(),
                    protocol_fee_segment(&this.protocol_cost)
                )
            },
        )]
        #[derive(Clone, Debug, PartialEq, Eq, Default)]
        pub struct $name {
            /// Diamonds to engrave (at most 200 names).
            pub diamonds: DiamondNameListMax200,
            /// Protocol fee.
            pub protocol_cost: $fee,
            /// Engraving type code.
            pub engraved_type: Uint1,
            /// Engraved content bytes.
            pub engraved_content: BytesW1,
        }

        #[cfg(feature = "execute")]
        impl ActionExec for $name {
            fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                diamond_inscription_push(
                    &self.diamonds,
                    &self.protocol_cost,
                    self.engraved_type.uint(),
                    &self.engraved_content,
                    ctx,
                )?;
                insc_act_out(self, ctx)
            }
        }
    };
}

inscription_push_action! {
    /// Mainnet kind 32, preserving historical protocol fee encodings.
    HacdInscPush, WireAmount
}

inscription_push_action! {
    /// Kind 32 with a canonical protocol fee.
    CanonicalHacdInscPush, Amount
}

/// Remove all inscriptions from diamonds (kind 33, `TOP`).
#[action_derive::action(
    kind = 33,
    tx_min = 2,
    scope = TOP,
    name = "hacd_insc_clean",
    extra9 = true,
    description = |this: &HacdInscClean| -> String {
        format!(
            "Remove all inscriptions from {} HACD ({}){}",
            this.diamonds.length(),
            this.diamonds.splitstr(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscClean {
    /// Diamonds to clean.
    pub diamonds: DiamondNameListMax200,
    /// Protocol fee.
    pub protocol_cost: Amount,
}

/// Replace one inscription of a diamond by index (kind 34, `CALL`).
#[action_derive::action(
    kind = 34,
    tx_min = 2,
    scope = CALL,
    name = "hacd_insc_edit",
    extra9 = true,
    description = |this: &HacdInscEdit| -> String {
        format!(
            "Replace inscription at index {} (0-based) of HACD {} with type {} {}{}",
            this.index.uint(),
            this.diamond.to_readable(),
            this.engraved_type.uint(),
            user_text(this.engraved_content.as_ref()),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscEdit {
    /// Target diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
    /// Engraving type code.
    pub engraved_type: Uint1,
    /// Engraved content bytes.
    pub engraved_content: BytesW1,
}

/// Move an inscription between diamonds (kind 35, `AST`).
#[action_derive::action(
    kind = 35,
    tx_min = 2,
    scope = AST,
    name = "hacd_insc_move",
    extra9 = true,
    description = |this: &HacdInscMove| -> String {
        format!(
            "Move inscription at index {} (0-based) from HACD {} to HACD {}{}",
            this.index.uint(),
            this.from_diamond.to_readable(),
            this.to_diamond.to_readable(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscMove {
    /// Source diamond.
    pub from_diamond: DiamondName,
    /// Target diamond.
    pub to_diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
}

/// Delete one inscription of a diamond by index (kind 36, `TOP`).
#[action_derive::action(
    kind = 36,
    tx_min = 2,
    scope = TOP,
    name = "hacd_insc_drop",
    extra9 = true,
    description = |this: &HacdInscDrop| -> String {
        format!(
            "Delete inscription at index {} (0-based) from HACD {}{}",
            this.index.uint(),
            this.diamond.to_readable(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscDrop {
    /// Target diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
}
