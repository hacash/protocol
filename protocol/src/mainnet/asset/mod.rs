//! Asset issuance (kind 16, `TOP_UNIQUE`). The kind prefix is followed by
//! `AssetSmelt` metadata and the protocol cost.
//!
//! With `execute`, validate the issuance window, serial, issuer, text and
//! block reward before writing the registry record (prefix `0x11`), issuer
//! balance (prefix `0x0B`) and mint totals.

use field::{Amount, AssetSmelt};

#[cfg(feature = "execute")]
mod execute;

/// Register one asset serial (kind 16, `TOP_UNIQUE` — at most one of this
/// kind per transaction, tx type 2 minimum).
#[action_derive::action(
    kind = 16,
    tx_min = 2,
    scope = TOP_UNIQUE,
    name = "asset_create",
    description = |this: &AssetCreate| -> String {
        let meta = &this.metadata;
        let mut desc = format!(
            "Register Asset #{} {} (name {}, supply {} atoms, {} decimals, issuer {})",
            meta.serial.uint(),
            field::descfmt::user_text(meta.ticket.as_ref()),
            field::descfmt::user_text(meta.name.as_ref()),
            meta.supply.uint(),
            meta.decimal.uint(),
            meta.issuer.to_readable()
        );
        if this.protocol_cost.is_positive() {
            desc.push_str(&format!(
                "; pay {} HAC protocol fee",
                this.protocol_cost.to_unit_string("mei")
            ));
        }
        desc
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AssetCreate {
    /// Asset registration metadata (serial, supply, decimals, issuer,
    /// ticket and name texts).
    pub metadata: AssetSmelt,
    /// HAC protocol fee burned from the tx main address.
    pub protocol_cost: Amount,
}
