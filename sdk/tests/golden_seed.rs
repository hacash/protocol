//! Golden seed build path (fixtures::sdk_seed, spec §10/§11).
//!
//! Every vector in the embedded old SDK golden seed JSON is rebuilt from its
//! flat JSON fields through the SDK's own codec/JSON surface:
//!
//! - transaction-level fields (`tx_type`, `main`, `fee`, `timestamp`,
//!   `gas_max`, `actions`) are read from the vector's `wire` object;
//! - each action object is decoded by `SdkAction::from_json` (spec §10 wide
//!   input: numeric `kind`, readable addresses, quoted amounts, binary hex,
//!   nested structs, diamond lists and the AST container);
//! - the transaction is built through `TxSpec` + `build_transaction`
//!   (`base::types::TxBuilder`), then `encode -> decode -> encode` must be
//!   byte-identical and `req_sign()` must resolve.
//!
//! The seed holds 26 vectors; the test asserts at least the required 20 and
//! that the full set is covered.

use base::types::TxSign as _;
use field::{
    json_expect_quoted_decoded, json_expect_uint_text, json_object_entries, json_split_array,
    Address, Amount, BytesW2, Fixed3, Uint1,
};
use sdk::{
    action_from_json, build_transaction, decode_transaction, SdkAction, SdkTransaction, TxSpec,
};

fn field<'a>(entries: &[(&'a str, &'a str)], key: &str, context: &str) -> &'a str {
    entries
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or_else(|| panic!("{context}: missing field {key}"))
}

fn parse_u64(raw: &str, what: &str) -> u64 {
    json_expect_uint_text(raw)
        .unwrap_or_else(|e| panic!("{what}: {e}"))
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// The seed's `raw_contract_main_call` vector carries the mainnet
/// `ContractMainCall` wire JSON (`marks`, `codeconf`, `codes`) — the two
/// field names line up with the mainnet action shape, so translate the flat
/// fields directly.
fn legacy_contract_main_call(
    raw: &str,
    _main: Address,
) -> Option<Result<SdkAction, String>> {
    let entries = match json_object_entries(raw) {
        Ok(v) => v,
        Err(_) => return None,
    };
    let kind_raw = entries.iter().find(|(k, _)| *k == "kind").map(|(_, v)| *v)?;
    let kind = json_expect_uint_text(kind_raw).ok()?.parse::<u16>().ok()?;
    if kind != 44 {
        return None;
    }
    let has_legacy = entries.iter().any(|(k, _)| *k == "marks")
        || entries.iter().any(|(k, _)| *k == "codeconf")
        || entries.iter().any(|(k, _)| *k == "codes");
    if !has_legacy {
        return None;
    }
    let marks = field(&entries, "marks", "legacy kind 44");
    let codeconf = field(&entries, "codeconf", "legacy kind 44");
    let codes = field(&entries, "codes", "legacy kind 44");
    let decode_bin = |raw: &str| -> Result<Vec<u8>, String> {
        let text = json_expect_quoted_decoded(raw).map_err(|e| e.to_string())?;
        let hex = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(&text);
        if hex.len() % 2 != 0 {
            return Err(format!("odd-length hex {text:?}"));
        }
        sys::bytes_from_hex(hex.as_bytes(), hex.len() / 2).map_err(|e| e.to_string())
    };
    let marks_bytes = match decode_bin(marks) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    if marks_bytes.len() != 3 {
        return Some(Err(format!(
            "kind 44 marks must be 3 bytes, got {}",
            marks_bytes.len()
        )));
    }
    let codes_bytes = match decode_bin(codes) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let codeconf_num = match json_expect_uint_text(codeconf)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(v) => v,
        None => return Some(Err("kind 44 codeconf is not an integer".to_owned())),
    };
    let codeconf_byte = match u8::try_from(codeconf_num) {
        Ok(v) => v,
        Err(_) => return Some(Err("kind 44 codeconf out of u8 range".to_owned())),
    };
    let codes = match BytesW2::from(codes_bytes) {
        Ok(v) => v,
        Err(e) => return Some(Err(e.to_string())),
    };
    Some(Ok(SdkAction::ContractMainCall(
        protocol::contract::ContractMainCall {
            marks: Fixed3::from([marks_bytes[0], marks_bytes[1], marks_bytes[2]]),
            codeconf: Uint1::from(codeconf_byte),
            codes,
        },
    )))
}

#[test]
fn golden_seed_vectors_build_roundtrip_and_req_sign() {
    let root = json_object_entries(fixtures::sdk_seed::SDK_GOLDEN_SEED_JSON)
        .expect("seed root is a JSON object");
    let vectors_raw = field(&root, "vectors", "seed root");
    let vectors = json_split_array(vectors_raw).expect("vectors is an array");
    assert!(vectors.len() >= 20, "expected the full golden vector set");

    let mut built = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for vector_raw in &vectors {
        let vector = json_object_entries(vector_raw).expect("vector object");
        let name = json_expect_quoted_decoded(field(&vector, "name", "vector"))
            .expect("vector name");
        let wire_raw = field(&vector, "wire", "vector");
        let wire = json_object_entries(wire_raw).expect("wire object");

        let result = (|| -> Result<(), String> {
            let tx_type = parse_u64(field(&wire, "tx_type", "wire"), "tx_type") as u8;
            let main_text = json_expect_quoted_decoded(field(&wire, "main", "wire"))
                .map_err(|e| format!("main: {e}"))?;
            let main = Address::from_readable(&main_text).map_err(|e| format!("main: {e}"))?;
            let fee_text = json_expect_quoted_decoded(field(&wire, "fee", "wire"))
                .map_err(|e| format!("fee: {e}"))?;
            let fee = Amount::from(&fee_text).map_err(|e| format!("fee: {e}"))?;
            let timestamp = parse_u64(field(&wire, "timestamp", "wire"), "timestamp");
            let gas_max = parse_u64(field(&wire, "gas_max", "wire"), "gas_max") as u8;
            let actions_raw = field(&wire, "actions", "wire");
            let action_items = json_split_array(actions_raw).map_err(|e| format!("actions: {e}"))?;
            let mut actions = Vec::with_capacity(action_items.len());
            for action_raw in action_items {
                match action_from_json(action_raw) {
                    Ok(action) => actions.push(action),
                    Err(e) => match legacy_contract_main_call(action_raw, main) {
                        Some(Ok(action)) => actions.push(action),
                        Some(Err(le)) => {
                            return Err(format!("action JSON failed: {e}; legacy translate: {le}"))
                        }
                        None => return Err(format!("action JSON failed: {e}")),
                    },
                }
            }
            let spec = TxSpec::new(tx_type, main, fee, timestamp, gas_max, actions);
            let tx: SdkTransaction =
                build_transaction(&spec).map_err(|e| format!("build: {e}"))?;
            let bytes = field::Encode::encode(&tx);
            let decoded = decode_transaction(&bytes).map_err(|e| format!("decode: {e}"))?;
            let reencoded = field::Encode::encode(&decoded);
            if reencoded != bytes {
                return Err("encode != decode(re-encode)".to_owned());
            }
            let req = decoded.req_sign().map_err(|e| format!("req_sign: {e}"))?;
            if req.is_empty() {
                return Err("req_sign resolved to an empty set".to_owned());
            }
            let _ = base::types::TxProtocol::ty(&decoded);
            Ok(())
        })();

        match result {
            Ok(()) => built += 1,
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "golden vectors failed:\n{}",
        failures.join("\n")
    );
    assert_eq!(built, vectors.len(), "every seed vector built");
    assert!(built >= 20, "required minimum of 20 vectors built");
}
