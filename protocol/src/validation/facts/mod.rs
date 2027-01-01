//! Transaction checks that need no ledger. The executor can reject the first
//! finding. Inspection tools can collect findings across all fields.
//! Read the original wire flags via [`base::types::TxProtocol`].

use base::types::TxProtocol;
use base::types::{TX_TYPE_1, TX_TYPE_3};
use field::{Address, Amount, Encode as _};

/// Check the opt-in chain restriction without requiring execution state.
pub fn check_chain_authorization<A: base::action::ActionConf>(
    actions: &[A],
    chain_id: u32,
) -> sys::Rerr {
    // A nested guard is a branch condition. Only the immediate actions
    // authorize the whole transaction, and each must allow this chain.
    let mut has_chain_allow = false;
    for result in actions
        .iter()
        .filter_map(|action| action.chain_id_guard(chain_id))
    {
        result.map_err(sys::Error::into_fault)?;
        has_chain_allow = true;
    }
    if !has_chain_allow {
        return Err(sys::errc(
            sys::codes::INVALID_FORMAT,
            "transaction requires a top-level ChainAllow",
        ));
    }
    Ok(())
}

/// Type 1/2 carry a `gas_max` byte on the wire but execute requires it 0.
/// (`params` rides the findings signature for symmetry with the height-gated
/// legs; the gas_max rule itself is height-independent.)
pub fn gas_max_finding(
    _params: &crate::params::ProtocolParams,
    ty: u8,
    gas_max: u8,
) -> Option<String> {
    if ty != TX_TYPE_3 && gas_max != 0 {
        Some(format!("tx type {ty} gas_max must be zero"))
    } else {
        None
    }
}

pub fn ano_mark_finding(ty: u8, ano_mark: u8) -> Option<String> {
    if ano_mark != 0 {
        Some(format!("tx type {ty} ano_mark must be zero"))
    } else {
        None
    }
}

pub fn type1_deprecated_finding(
    params: &crate::params::ProtocolParams,
    ty: u8,
    height: u64,
) -> Option<String> {
    if ty > TX_TYPE_1 {
        return None;
    }
    let cutoff = params.type1_deprecated_after_height;
    if cutoff == 0 {
        return Some("Type 1 transactions are disabled".to_owned());
    }
    if height <= cutoff {
        return None;
    }
    let digits = cutoff.to_string();
    let mut display = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            display.push(',');
        }
        display.push(digit);
    }
    Some(format!(
        "Type 1 transactions have been deprecated after height {display}"
    ))
}

pub fn fee_cap_finding(params: &crate::params::ProtocolParams, fee: &Amount) -> Option<String> {
    if params.max_fee != u64::MAX && fee > &Amount::zhu(params.max_fee) {
        Some(format!("tx fee {fee} exceeds max {} zhu", params.max_fee))
    } else {
        None
    }
}

pub fn fee_size_finding(
    params: &crate::params::ProtocolParams,
    fee_size: usize,
    height: u64,
) -> Option<String> {
    if height > params.fee_size_limit_after_height
        && fee_size > params.max_fee_size_after_limit_height as usize
    {
        Some("tx fee size cannot exceed 6 bytes when block height above 200,000".to_owned())
    } else {
        None
    }
}

pub fn main_address_findings(main: Address, policy: &chain_policy::ChainPolicy) -> Vec<String> {
    let mut findings = Vec::new();
    if !policy.is_signer(&main) {
        findings.push("tx fee address version must be PRIVAKEY type".to_owned());
    }
    if policy.is_unknown(&main) {
        findings.push(format!(
            "tx main address {} is a system address with unknown private key",
            main.to_readable()
        ));
    }
    findings
}

pub fn addr_version_findings(addrs: &[Address], policy: &chain_policy::ChainPolicy) -> Vec<String> {
    addrs
        .iter()
        .filter(|addr| !addr.is_supported_by(policy.admission()))
        .map(|addr| format!("address version {} not supported", addr.version()))
        .collect()
}

pub fn activation_finding(ty: u8, need: u64, flags: u64) -> Option<String> {
    if need & !flags != 0 {
        Some(format!("tx type {ty} not activated (flags need {need:#x})"))
    } else {
        None
    }
}

/// Envelope / height / flag findings for one transaction body (old
/// `schedule_facts`): `height = None` skips height-scheduled rules; `flags
/// = None` skips activation.
pub fn schedule_facts<T: TxProtocol>(
    params: &crate::params::ProtocolParams,
    tx: &T,
    height: Option<u64>,
    flags: Option<u64>,
    policy: &chain_policy::ChainPolicy,
) -> Vec<String> {
    let mut findings = Vec::new();
    findings.extend(main_address_findings(tx.main(), policy));
    findings.extend(addr_version_findings(&tx.addrs(), policy));
    if let Some(gas_max) = tx.gas_max_byte() {
        if let Some(note) = gas_max_finding(params, tx.ty(), gas_max) {
            findings.push(note);
        }
    }
    if let Some(ano_mark) = tx.ano_mark_byte() {
        if let Some(note) = ano_mark_finding(tx.ty(), ano_mark) {
            findings.push(note);
        }
    }
    if let Some(note) = fee_cap_finding(params, tx.fee()) {
        findings.push(note);
    }
    if let Some(height) = height {
        if let Some(note) = type1_deprecated_finding(params, tx.ty(), height) {
            findings.push(note);
        }
        if let Some(note) = fee_size_finding(params, tx.fee().size(), height) {
            findings.push(note);
        }
    }
    if let Some(flags) = flags {
        if let Some(note) = activation_finding(tx.ty(), tx.required_flags(), flags) {
            findings.push(note);
        }
    }
    findings
}

mod repeat;
#[cfg(feature = "execute")]
pub(crate) use repeat::check_expanded_action_count;
pub use repeat::{check_tex_repeat_caps, check_tex_repeat_gas, check_tex_repeat_window};
