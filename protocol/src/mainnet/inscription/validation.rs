//! Check the encoded protocol fee, inscription bytes, type and index before execution.

use field::{Amount, BytesW1, Encode};
use sys::{codes, errc, Rerr};

use crate::mainnet::consts::{
    INSCRIPTION_CONTENT_MAX_BYTES, INSCRIPTION_MAX_PER_DIAMOND, INSCRIPTION_READABLE_TYPE_MAX,
};
/// The protocol fee must be non-negative and at most 4 bytes of mantissa
/// (old `check_protocol_cost`).
pub fn check_protocol_cost(pfee: &Amount) -> Rerr {
    if pfee.is_negative() {
        return Err(errc(codes::LEDGER_RULE, "protocol cost cannot be negative"));
    }
    if pfee.size() > 4 {
        return Err(errc(
            codes::LEDGER_RULE,
            "protocol cost amount size cannot exceed 4 bytes",
        ));
    }
    Ok(())
}

/// Validate an engraved (type, content) pair against the mainnet rule
/// constants (old `check_inscription_content`); see
/// [`check_inscription_content_with_rules`] for the parameterized form.
pub fn check_inscription_content(engraved_type: u8, content: &BytesW1) -> Rerr {
    check_inscription_content_with_rules(
        INSCRIPTION_READABLE_TYPE_MAX,
        INSCRIPTION_CONTENT_MAX_BYTES,
        engraved_type,
        content,
    )
}

/// Parameterized validation of an engraved pair: non-empty, within the
/// content cap, and readable-text-only for readable types (old
/// `check_inscription_content_with_rules`).
pub fn check_inscription_content_with_rules(
    readable_type_max: u8,
    content_max_bytes: usize,
    engraved_type: u8,
    content: &BytesW1,
) -> Rerr {
    let insc_len = content.length();
    if insc_len == 0 {
        return Err(errc(codes::LEDGER_RULE, "engraved content cannot be empty"));
    }
    if insc_len > content_max_bytes {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "engraved content size cannot exceed {} bytes",
                content_max_bytes
            ),
        ));
    }
    if engraved_type <= readable_type_max && !sys::check_readable_string(content.as_ref()) {
        return Err(errc(
            codes::LEDGER_RULE,
            "engraved content must be a readable string",
        ));
    }
    Ok(())
}

/// Build-time index range check for edit/move/drop: enforces only the
/// protocol maximum; the executor validates against the diamond's live
/// list (old `check_inscription_index_max`).
pub fn check_inscription_index_max(index: u8) -> Rerr {
    if index as usize >= INSCRIPTION_MAX_PER_DIAMOND {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "inscription index out of range, max per diamond is {}",
                INSCRIPTION_MAX_PER_DIAMOND
            ),
        ));
    }
    Ok(())
}
