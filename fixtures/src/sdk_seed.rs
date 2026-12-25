//! SDK golden seed JSON, embedded verbatim.
//!
//! Provenance: copied byte-for-byte from the old file
//! `old/sdk/tests/golden_seed.json` (11,760 bytes, trailing newline included).
//! The old SDK loads it at build time (`old/sdk/src/build.rs:403`, via
//! `CARGO_MANIFEST_DIR/tests/golden_seed.json`) to golden-test its wire
//! builder. The literal is pasted here rather than `include_str!`-ed because
//! the file lives in a separate read-only repo.
//!
//! # Structure
//!
//! A single JSON object `{"vectors": [...]}` with 26 vectors. Each vector is
//! `{"name": <str>, "wire": {...}}` where `wire` holds the transaction-level
//! fields `tx_type` (all 2), `main` (readable address string), `fee`
//! (amount text like `"1:244"`), `timestamp` (integer), `gas_max` (integer,
//! all 0) and `actions` (a one-element array). Each action object starts with
//! the numeric `kind` and then the action's own JSON fields:
//!
//! - kinds 1/10/14/17 (hac/sat transfers, asset transfer), 2/3 (channel
//!   open/close), 4/5/6/7 (diamond mint and transfers), 16 (asset create),
//!   32-36 (inscription push/clean/edit/move/drop, each carrying
//!   `"protocol_cost"` as a string amount), 44 (contract main call),
//!   25 (AST select with a nested transfer), 1025/1026 (message/blob),
//!   1041-1044 (chain allow, height scope, balance floor, required signers).
//! - Binary values use the `"0x…"` hex form; amounts use quoted amount text;
//!   addresses use readable strings (the JSON wide-input forms of spec
//!   section 10).

/// The golden seed file contents, verbatim (see module docs for structure and
/// provenance).
pub const SDK_GOLDEN_SEED_JSON: &str = r#"{
  "vectors": [
    {
      "name": "hac_transfer_to",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1,
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "hacash": "12:244"
          }
        ]
      }
    },
    {
      "name": "hac_transfer_from",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 14,
            "from": "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr",
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "hacash": "12:244"
          }
        ]
      }
    },
    {
      "name": "sat_transfer",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 10,
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "satoshi": 500
          }
        ]
      }
    },
    {
      "name": "sat_transfer_from",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 12,
            "from": "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr",
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "satoshi": 500
          }
        ]
      }
    },
    {
      "name": "hacd_single",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 5,
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "diamond": "WTYUIA"
          }
        ]
      }
    },
    {
      "name": "hacd_list",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 7,
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "diamonds": "WTYUIA,XVMEKB"
          }
        ]
      }
    },
    {
      "name": "hacd_from",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 6,
            "from": "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr",
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "diamonds": "WTYUIA,XVMEKB"
          }
        ]
      }
    },
    {
      "name": "asset_transfer",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 17,
            "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "asset": {
              "serial": 7,
              "amount": 100
            }
          }
        ]
      }
    },
    {
      "name": "height_scope",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1042,
            "start": 1000000,
            "end": 0
          }
        ]
      }
    },
    {
      "name": "chain_allow",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1041,
            "chains": [
              1,
              2
            ]
          }
        ]
      }
    },
    {
      "name": "required_signers",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1044,
            "signers": [
              "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
              "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr"
            ]
          }
        ]
      }
    },
    {
      "name": "message",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1025,
            "data": "0x686920686163617368"
          }
        ]
      }
    },
    {
      "name": "blob",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1026,
            "data": "0x01020304"
          }
        ]
      }
    },
    {
      "name": "insc_push",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 32,
            "diamonds": "WTYUIA",
            "engraved_content": "0x68656c6c6f",
            "engraved_type": 2,
            "protocol_cost": "0"
          }
        ]
      }
    },
    {
      "name": "insc_clean",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 33,
            "diamonds": "WTYUIA",
            "protocol_cost": "0"
          }
        ]
      }
    },
    {
      "name": "insc_edit",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 34,
            "diamond": "WTYUIA",
            "index": 1,
            "engraved_content": "0x00ff",
            "protocol_cost": "0",
            "engraved_type": 0
          }
        ]
      }
    },
    {
      "name": "insc_move",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 35,
            "from_diamond": "WTYUIA",
            "to_diamond": "XVMEKB",
            "index": 2,
            "protocol_cost": "0"
          }
        ]
      }
    },
    {
      "name": "insc_drop",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 36,
            "diamond": "WTYUIA",
            "index": 0,
            "protocol_cost": "0"
          }
        ]
      }
    },
    {
      "name": "channel_open",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 2,
            "channel_id": "0xabababababababababababababababab",
            "left_bill": {
              "address": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
              "amount": "1:244"
            },
            "right_bill": {
              "address": "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr",
              "amount": "2:244"
            }
          }
        ]
      }
    },
    {
      "name": "channel_close",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 3,
            "channel_id": "0xabcdabcdabcdabcdabcdabcdabcdabcd"
          }
        ]
      }
    },
    {
      "name": "asset_create",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 16,
            "protocol_cost": "0",
            "metadata": {
              "serial": 1,
              "supply": 100,
              "decimal": 2,
              "issuer": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
              "ticket": "0x7469636b657431",
              "name": "0x6173736574"
            }
          }
        ]
      }
    },
    {
      "name": "hacd_mint",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 4,
            "mint": {
              "diamond": "WTYUIA",
              "number": 20001,
              "prev_hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "nonce": "0xbbbbbbbbbbbbbbbb",
              "address": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
              "custom_message": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            }
          }
        ]
      }
    },
    {
      "name": "diamond_mint_no_custom",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 4,
            "mint": {
              "diamond": "WTYUIA",
              "number": 100,
              "prev_hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "nonce": "0xbbbbbbbbbbbbbbbb",
              "address": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
            }
          }
        ]
      }
    },
    {
      "name": "raw_balance_floor",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 1043,
            "addr": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
            "hacash": "12:244",
            "satoshi": 100,
            "diamond": 5,
            "assets": [
              {
                "serial": 7,
                "amount": 100
              }
            ]
          }
        ]
      }
    },
    {
      "name": "raw_contract_main_call",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 44,
            "marks": "0x000000",
            "codeconf": 1,
            "codes": "0x010203"
          }
        ]
      }
    },
    {
      "name": "raw_ast_select",
      "wire": {
        "tx_type": 2,
        "main": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
        "fee": "1:244",
        "timestamp": 1755223764,
        "gas_max": 0,
        "actions": [
          {
            "kind": 25,
            "exe_min": 1,
            "exe_max": 1,
            "actions": [
              {
                "kind": 1,
                "to": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
                "hacash": "12:244"
              }
            ]
          }
        ]
      }
    }
  ]
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_non_empty_and_structurally_shaped() {
        assert!(SDK_GOLDEN_SEED_JSON.starts_with("{\n  \"vectors\""));
        assert!(SDK_GOLDEN_SEED_JSON.ends_with("}\n"));
        // 26 vectors, one `wire` object each. Vector names plus the asset
        // metadata "name" field make 27 occurrences of `"name":`.
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"wire\":").count(), 26);
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"name\":").count(), 27);
        // Every vector shares the five transaction-level field names.
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"tx_type\":").count(), 26);
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"main\":").count(), 26);
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"fee\":").count(), 26);
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"timestamp\":").count(), 26);
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"gas_max\":").count(), 26);
        // 26 top-level action arrays plus the nested one inside raw_ast_select.
        assert_eq!(SDK_GOLDEN_SEED_JSON.matches("\"actions\":").count(), 27);
    }
}
