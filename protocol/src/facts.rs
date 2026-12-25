//! Execute-adjacent protocol facts that do not need ledger state, ported
//! from old protocol/src/facts.rs (the execute path gates on the first
//! finding; the SDK reports the full list
//! and never refuses to inspect or construct because of them).
//!
//! The old `wire_gas_max` / `wire_ano_mark` downcasts (facts.rs:20,26) map
//! to [`base::TxProtocol::gas_max_byte`] / [`base::TxProtocol::ano_mark_byte`]
//! (spec §8.8), so the findings here are generic over the tx trait.

use base::types::TxProtocol;
use base::types::{TX_TYPE_1, TX_TYPE_3};
use field::{Address, Amount, Encode as _};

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

pub fn main_address_findings(main: Address) -> Vec<String> {
    let mut findings = Vec::new();
    if !main.is_privkey() {
        findings.push("tx fee address version must be PRIVAKEY type".to_owned());
    }
    if main.is_privkey_unknown() {
        findings.push(format!(
            "tx main address {} is a system address with unknown private key",
            main.to_readable()
        ));
    }
    findings
}

pub fn addr_version_findings(addrs: &[Address]) -> Vec<String> {
    addrs
        .iter()
        .filter(|addr| !addr.is_supported())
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
) -> Vec<String> {
    let mut findings = Vec::new();
    findings.extend(main_address_findings(tx.main()));
    findings.extend(addr_version_findings(&tx.addrs()));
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

#[cfg(test)]
mod tests {
    use super::*;
    use base::types::TxBuilder;

    #[test]
    fn unlimited_fee_cap_bypasses_comparison() {
        let fee = Amount::from("100000:255").unwrap();
        let mut params = crate::params::ProtocolParams {
            max_fee: u64::MAX - 1,
            ..crate::params::ProtocolParams::default()
        };
        assert!(fee_cap_finding(&params, &fee).is_some());
        params.max_fee = u64::MAX;
        assert!(fee_cap_finding(&params, &fee).is_none());
        params.max_fee = 0;
        assert!(fee_cap_finding(&params, &Amount::zero()).is_none());
        assert!(fee_cap_finding(&params, &Amount::from("1:239").unwrap()).is_some());
    }

    fn main_addr() -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = 0x10;
        bytes[20] = 0xEE;
        Address::from(bytes)
    }

    /// Type 2 with a nonzero gas_max byte is a finding, not a constructor
    /// error (old test shape).
    #[test]
    fn type2_nonzero_gas_max_is_a_finding_not_a_constructor_error() {
        let mut b =
            TxBuilder::<crate::prelude::PreludeNoAction, crate::prelude::DefaultPreludeTx>::standard(
                2,
                main_addr(),
                field::Amount::from("1:244").unwrap(),
            )
            .unwrap();
        b.set_gas_max(10).unwrap();
        let tx = b.build();
        let params = crate::params::ProtocolParams::default();
        let findings = schedule_facts(&params, &tx, None, None);
        assert!(
            findings.iter().any(|f| f.contains("gas_max must be zero")),
            "{:?}",
            findings
        );
    }

    /// Height-gated findings only fire with a height.
    #[test]
    fn type1_deprecated_only_with_height() {
        let params = crate::params::ProtocolParams {
            type1_deprecated_after_height: 12_345,
            ..Default::default()
        };
        let tx =
            TxBuilder::<crate::prelude::PreludeNoAction, crate::prelude::DefaultPreludeTx>::standard(
                1,
                main_addr(),
                field::Amount::from("1:244").unwrap(),
            )
            .unwrap()
            .build();
        assert!(schedule_facts(&params, &tx, None, None)
            .iter()
            .all(|f| !f.contains("deprecated")),);
        let findings = schedule_facts(&params, &tx, Some(12_346), None);
        assert_eq!(
            findings,
            ["Type 1 transactions have been deprecated after height 12,345"]
        );
        assert!(type1_deprecated_finding(&params, 1, 12_345).is_none());
    }

    #[test]
    fn type1_default_is_disabled_at_every_height() {
        let params = crate::params::ProtocolParams::default();
        for height in [0, 1, 33_033, 33_034, u64::MAX] {
            assert_eq!(
                type1_deprecated_finding(&params, 1, height).as_deref(),
                Some("Type 1 transactions are disabled")
            );
            assert!(type1_deprecated_finding(&params, 2, height).is_none());
        }
    }

    /// Fee size finding above the schedule height (old message).
    #[test]
    fn fee_size_finding_message() {
        let params = crate::params::ProtocolParams::default();
        assert_eq!(
            fee_size_finding(&params, 7, 200_001).unwrap(),
            "tx fee size cannot exceed 6 bytes when block height above 200,000"
        );
        assert!(fee_size_finding(&params, 7, 200_000).is_none());
        assert!(fee_size_finding(&params, 6, 200_001).is_none());
    }

    /// Main-address and address-version findings keep the old texts.
    #[test]
    fn address_findings() {
        let findings = main_address_findings(main_addr());
        assert!(findings.is_empty(), "{:?}", findings);
        let contract = {
            let mut b = [0u8; 21];
            b[0] = Address::VERSION_CONTRACT;
            Address::from(b)
        };
        let findings = main_address_findings(contract);
        assert_eq!(
            findings,
            vec!["tx fee address version must be PRIVAKEY type".to_owned()]
        );

        let unsupported = {
            let mut b = [0u8; 21];
            b[0] = 2;
            Address::from(b)
        };
        assert_eq!(
            addr_version_findings(&[main_addr(), unsupported]),
            vec!["address version 2 not supported".to_owned()],
        );
    }

    /// Activation finding format.
    #[test]
    fn activation_finding_format() {
        assert_eq!(
            activation_finding(2, 0b11, 0b01).unwrap(),
            "tx type 2 not activated (flags need 0x3)"
        );
        assert!(activation_finding(2, 0b01, 0b11).is_none());
    }
}
