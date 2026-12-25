//! `AssetCreate` (kind 16, `TOP_UNIQUE`) — CORE-TYPES port of old
//! mint-core/src/action/asset.rs + exec/asset.rs.
//!
//! Wire: `kind(u16 BE) ‖ metadata(AssetSmelt) ‖ protocol_cost(Amount)`.
//! Execution (feature `execute`) ports the old body: the issuance window
//! and per-height serial cap (`mint.asset_rules` section), issuer and text
//! rules, the protocol fee that must equal the block reward of the height
//! (`mint.reward` section), the byte-exact `0x11 ‖ Fold64(serial)` asset
//! registry write, the issuer supply credit on the byte-exact composite
//! balance record (`0x0B ‖ address`), and the `_mint.total` counters.

use field::{Amount, AssetSmelt};

#[cfg(feature = "execute")]
use base::action::{judge_hooks, ActOut, ActionConf as _, ActionExec};
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use base::tx_view::ExecMode;
#[cfg(feature = "execute")]
use field::Encode;
#[cfg(feature = "execute")]
use sys::Ret;

#[cfg(feature = "execute")]
use crate::mainnet::params::AssetRules;
#[cfg(feature = "execute")]
use crate::params::RewardTable;
#[cfg(feature = "execute")]
use base::corestate::{total_add_amount_238, total_add_u8};
#[cfg(feature = "execute")]
use crate::mainnet::state::{hac_sub, with_mint_total, MintState};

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

/// The block-reward window pair of the ACTIVE chain comes from the
/// caller-passed sections (old `check_alive_blk_hei` selected the mainnet
/// or non-mainnet pair from the chain id; the composing chain makes that
/// choice when building its parameter table).
#[cfg(feature = "execute")]
fn execute_asset_create(
    ctx: &mut dyn Ledger,
    metadata: &AssetSmelt,
    protocol_cost: &Amount,
) -> sys::Rerr {
    let rules = ctx.params().get_shared::<AssetRules>()?;
    let reward_table = ctx.params().get_shared::<RewardTable>()?;
    let fast_sync = ctx.env().mode == ExecMode::Sync;
    let serial = metadata.serial.uint();
    let chei = ctx.env().height;
    let issuer = &metadata.issuer;
    if !fast_sync {
        let alive_hei = rules.alive_height;
        let minsri = rules.min_serial;
        if alive_hei > chei {
            return Err(sys::errf!("The asset issuance has not yet begun"));
        }
        if serial < minsri {
            return Err(sys::errf!("serial cannot be less than {}", minsri));
        }
        if serial > minsri + (chei - alive_hei) {
            return Err(sys::errf!("asset serial overflow"));
        }
        if !issuer.is_supported() {
            return Err(sys::errf!(
                "issuer address version {} is not supported",
                issuer.version()
            ));
        }
        if issuer.is_privkey_unknown() {
            return Err(sys::errf!(
                "issuer cannot be system address {} (privakey unknown)",
                issuer.to_readable()
            ));
        }
        let tl = metadata.ticket.length();
        let nl = metadata.name.length();
        if !(1..=10).contains(&tl) {
            return Err(sys::errf!("ticket length must be 1 ~ 10"));
        }
        if !(1..=32).contains(&nl) {
            return Err(sys::errf!("name length must be 1 ~ 32"));
        }
        if !sys::check_readable_string(metadata.ticket.as_ref()) {
            return Err(sys::errf!("ticket must be ascii2 readable string"));
        }
        if !sys::check_readable_string(metadata.name.as_ref()) {
            return Err(sys::errf!("name must be ascii2 readable string"));
        }
        if metadata.decimal.uint() > 16 {
            return Err(sys::errf!("decimal cannot exceed 16"));
        }
        if metadata.supply.is_zero() {
            return Err(sys::errf!("supply must be greater than zero"));
        }
        let reward_mei = reward_table.reward_at(chei)?;
        let reward_number = u8::try_from(reward_mei)
            .map_err(|_| sys::Error::fault("block reward number overflow u8"))?;
        let required_fee = Amount::small(reward_number, field::UNIT_MEI);
        if protocol_cost != &required_fee {
            return Err(sys::errf!(
                "Protocol fee must be {} but got {}",
                required_fee.to_fin_string(),
                protocol_cost.to_fin_string()
            ));
        }
    }

    let main_addr = ctx.env().tx.main;
    hac_sub(ctx, &main_addr, protocol_cost)?;

    let mut state = MintState::wrap(ctx.layer());
    if !fast_sync && state.read().asset(&metadata.serial)?.is_some() {
        return Err(sys::errf!("Asset serial {} already exists", serial));
    }
    state.asset_set(&metadata.serial, metadata);
    with_mint_total(&mut state, |ttcount| {
        total_add_u8(&mut ttcount.created_asset, 1, "created_asset")?;
        total_add_amount_238(
            &mut ttcount.asset_issue_burn_238,
            protocol_cost,
            "asset_issue_burn_238",
        )?;
        Ok(())
    })?;

    // Old body tail: credit the ISSUER's composite balance record with
    // `AssetAmt { serial, supply }` (old code wrote the record directly —
    // `asset_set` on the issuer's composite balance — with no blackhole
    // engulf on this leg).
    let asset_obj = field::AssetAmt {
        serial: metadata.serial,
        amount: metadata.supply,
    }
    .checked()?;
    let mut bls = state.read().balance(issuer)?.unwrap_or_default();
    bls.asset_set(asset_obj)?;
    state.balance_set(issuer, &bls);
    Ok(())
}

#[cfg(feature = "execute")]
impl ActionExec for AssetCreate {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        execute_asset_create(ctx, &self.metadata, &self.protocol_cost)?;
        let payer = ctx.env().tx.main;
        let features = ctx.receipt_features();
        if features & crate::mainnet::receipt::ASSET_CREATE != 0 {
            ctx.record_event(crate::mainnet::receipt::MainnetEvent::AssetCreated.into_event());
        }
        if features & base::receipt::BURN != 0 {
            ctx.record_event(base::receipt::EventData::Burn {
                owner: payer, asset: base::TransferAsset::Hac(self.protocol_cost.clone()), kind: 16,
            });
        }
        let mut hooks = judge_hooks(self.declared_intent().as_ref(), ctx)?;
        hooks.set_action_kind(<Self as base::action::ActionConf>::KIND);
        Ok(ActOut {
            gas: Encode::size(self) as u32,
            ret: Vec::new(),
            hooks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionDescribe as _;
    use field::{Address, BytesW1, Decode, Encode, Fold64, Uint1};

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 0; // privkey version
        bytes[1] = 0xAB; // a non-zero prefix: a KNOWN private key
        bytes[20] = n;
        Address::from(bytes)
    }

    /// Helper: a `BytesW1` from bytes (the field type has no From<&[u8]>).
    fn bytes_w1_of(bytes: &[u8]) -> BytesW1 {
        BytesW1::from(bytes.to_vec()).unwrap()
    }

    fn sample() -> AssetCreate {
        AssetCreate {
            metadata: AssetSmelt {
                serial: Fold64::from(1025).unwrap(),
                supply: Fold64::from(1_000).unwrap(),
                decimal: Uint1::from(2),
                issuer: addr(1),
                ticket: bytes_w1_of(b"SAT"),
                name: bytes_w1_of(b"Satoshi"),
            },
            protocol_cost: Amount::mei(1),
        }
    }

    /// Wire: kind prefix, then the smelt, then the fee; decode validates
    /// kind and exact length. Scope/kind/tx_min per the attribute.
    #[test]
    fn wire_roundtrip_and_scope() {
        let act = sample();
        let bytes = Encode::encode(&act);
        assert_eq!(&bytes[..2], &[0u8, 16]);
        let (back, used) = AssetCreate::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, act);
        assert_eq!(AssetCreate::KIND, 16);
        assert_eq!(AssetCreate::MIN_TX_TYPE, 2);
        assert_eq!(
            <AssetCreate as base::ActionConf>::SCOPE,
            base::ActScope::TOP_UNIQUE
        );

        // Trailing bytes stay unconsumed (the exact-consume rule lives at
        // the tx/Ref layer, spec 9.1).
        let mut bad = bytes.clone();
        bad.push(0);
        let (_, used) = AssetCreate::decode(&bad).unwrap();
        assert_eq!(used, bad.len() - 1);
        let mut wrong_kind = bytes;
        wrong_kind[1] = 17;
        assert!(AssetCreate::decode(&wrong_kind).is_err());
    }

    /// JSON roundtrip; kind by number or NAME; description text.
    #[test]
    fn json_roundtrip_and_description() {
        let act = sample();
        let json = {
            let mut out = field::Json::new();
            base::ActionDescribe::to_json(&act, &mut out);
            out.into_string()
        };
        assert!(json.starts_with("{\"kind\":16,\"metadata\":"), "got {json}");
        assert_eq!(AssetCreate::from_json(&json, 0).unwrap(), act);
        let named = json.replacen("\"kind\":16", "\"kind\":\"asset_create\"", 1);
        assert_eq!(AssetCreate::from_json(&named, 0).unwrap(), act);

        let desc = act.description();
        assert!(
            desc.starts_with("Register Asset #1025 \"SAT\""),
            "got {desc}"
        );
        assert!(desc.contains("; pay 1 HAC protocol fee"), "got {desc}");
        let free = AssetCreate {
            protocol_cost: Amount::zero(),
            ..act
        };
        assert!(!free.description().contains("protocol fee"));
    }

    /// Execution (feature `execute`): the mainnet windows at a fake late
    /// height, the required-fee rule, the byte-exact registry write and
    /// the mint totals.
    #[cfg(all(test, feature = "execute"))]
    mod exec_tests {
        use super::*;
        use crate::params::RewardTable;
        use crate::mainnet::params::MAINNET_ASSET_RULES;
        use base::corestate::asset_key;
        use crate::mainnet::state::MintStateRead;
        use base::context::TestContext;
        use base::params::ParamTable;
        use base::state::StateRead as _;
        use base::tx_view::ExecMode;
        use sys::codes;

        fn stub_sign() -> field::Sign {
            field::Sign {
                publickey: field::Fixed::from([0u8; 33]),
                signature: field::Fixed::from([0u8; 64]),
            }
        }

        /// Table with the mainnet asset windows and a flat reward of 1 mei
        /// at every height (the schedule collapses to 1 after 6.6M blocks;
        /// the test height sits in the 1-mei range).
        fn rules_table() -> ParamTable {
            let mut t = ParamTable::new();
            t.put(MAINNET_ASSET_RULES).unwrap();
            t.put(RewardTable {
                steps: vec![(0, 1)],
            })
            .unwrap();
            t
        }

        const HEIGHT: u64 = 1_000_000;

        fn ctx_with(main: &Address) -> base::context::TestContext<'static> {
            let mut ctx = TestContext::new();
            ctx.params = rules_table();
            ctx.env.height = HEIGHT;
            ctx.env.tx.main = *main;
            ctx.sign = Some(stub_sign());
            ctx
        }

        /// Happy path at a legal height/serial/fee: registry write (raw
        /// key bytes pinned), fee debit, totals.
        #[test]
        fn execute_registers_and_debits() {
            let main = addr(9);
            let mut ctx = ctx_with(&main);
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &main, &Amount::mei(50));

            let act = sample();
            let out = act
                .execute(&mut ctx)
                .unwrap_or_else(|e| panic!("create failed: {:?}", e));
            assert_eq!(out.gas as usize, Encode::size(&act));
            assert!(out.hooks.is_empty());
            assert_eq!(
                MintStateRead::wrap(&ctx.state).balance_hac(&main).unwrap(),
                Amount::mei(49),
                "the reward-sized fee is burned"
            );
            let tt = MintStateRead::wrap(&ctx.state).get_mint_total().unwrap();
            assert_eq!(tt.created_asset.uint(), 1);
            assert_eq!(
                tt.asset_issue_burn_238.uint(),
                Amount::mei(1).to_238_u64().unwrap() as u128
            );

            // Byte-exact registry: key `0x11 ‖ Fold64(serial)`, value the
            // AssetSmelt codec image.
            let key = asset_key(&act.metadata.serial);
            assert_eq!(key[0], 0x11);
            let raw = ctx.state.get(&key).unwrap().expect("asset record");
            assert_eq!(&raw, &act.metadata.encode());

            // A second registration of the same serial fails.
            let e = act.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("already exists"), "got {:?}", e);
            assert_eq!(
                MintStateRead::wrap(&ctx.state)
                    .get_mint_total()
                    .unwrap()
                    .created_asset
                    .uint(),
                1,
                "no counter movement on failure"
            );
        }

        /// The window and rule rejections, in the old check order.
        #[test]
        fn execute_enforces_rules() {
            let main = addr(1);
            let mut ctx = ctx_with(&main);
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &main, &Amount::mei(50));

            // Before the alive height.
            ctx.env.height = 765_431;
            let e = sample().execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("has not yet begun"), "got {:?}", e);
            ctx.env.height = HEIGHT;

            // Serial below the mainnet floor.
            let low_serial = AssetCreate {
                metadata: AssetSmelt {
                    serial: Fold64::from(1024).unwrap(),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = low_serial.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("serial cannot be less than"), "got {:?}", e);

            // Serial above the per-height cap (min + (height - alive)).
            let over_cap = 1025 + (HEIGHT - 765_432) + 1;
            let high_serial = AssetCreate {
                metadata: AssetSmelt {
                    serial: Fold64::from(over_cap).unwrap(),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = high_serial.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("asset serial overflow"), "got {:?}", e);

            // Serial exactly at the per-height cap passes the window and
            // fails later on the FEE (order check).
            let at_cap = 1025 + (HEIGHT - 765_432);
            let boundary = AssetCreate {
                metadata: AssetSmelt {
                    serial: Fold64::from(at_cap).unwrap(),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = AssetCreate {
                protocol_cost: Amount::mei(5),
                ..boundary
            }
            .execute(&mut ctx)
            .unwrap_err();
            assert!(e.msg.contains("Protocol fee must be"), "got {:?}", e);

            // Zero supply / long texts / bad decimal / system issuer.
            let zero_supply = AssetCreate {
                metadata: AssetSmelt {
                    supply: Fold64::from(0).unwrap(),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = zero_supply.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("supply must be greater"), "got {:?}", e);

            let long_ticket = AssetCreate {
                metadata: AssetSmelt {
                    ticket: bytes_w1_of(&[b'a'; 11]),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = long_ticket.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("ticket length must be"), "got {:?}", e);

            let long_name = AssetCreate {
                metadata: AssetSmelt {
                    name: bytes_w1_of(&[b'a'; 33]),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = long_name.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("name length must be"), "got {:?}", e);

            let wrong_decimal = AssetCreate {
                metadata: AssetSmelt {
                    decimal: Uint1::from(17),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = wrong_decimal.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("decimal cannot exceed 16"), "got {:?}", e);

            let system_issuer = AssetCreate {
                metadata: AssetSmelt {
                    issuer: Address::from([0u8; 21]),
                    ..sample().metadata
                },
                ..sample()
            };
            let e = system_issuer.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("privakey unknown"), "got {:?}", e);

            // Zero protocol fee: the old hac_sub rejects a non-positive
            // amount even before the fee-equality rule could pass it.
            let free = AssetCreate {
                protocol_cost: Amount::zero(),
                ..sample()
            };
            let e = free.execute(&mut ctx).unwrap_err();
            assert!(
                e.msg.contains("Protocol fee must be"),
                "the fee-equality rule fires before the debit: got {:?}",
                e
            );
        }

        /// Wrong fee (not the block reward) is rejected; the exact reward
        /// number passes. Reward here is the flat 1 mei of the test table.
        #[test]
        fn execute_requires_reward_sized_fee() {
            let main = addr(2);
            let mut ctx = ctx_with(&main);
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &main, &Amount::mei(50));
            let wrong = AssetCreate {
                protocol_cost: Amount::mei(10),
                ..sample()
            };
            let e = wrong.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("Protocol fee must be 1"), "got {:?}", e);

            let right = AssetCreate {
                protocol_cost: Amount::mei(1),
                ..sample()
            };
            right.execute(&mut ctx).unwrap();
        }

        /// Fast sync (Sync mode) skips the windows, text rules and the
        /// duplicate check — replay parity with the old `fast_sync` gate —
        /// but the fee debit still applies.
        #[test]
        fn fast_sync_skips_windows_but_debits() {
            let main = addr(3);
            let mut ctx = ctx_with(&main);
            ctx.env.height = 1_000;
            ctx.env.mode = ExecMode::Sync;
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &main, &Amount::mei(1_000));

            let weird = AssetCreate {
                metadata: AssetSmelt {
                    serial: Fold64::from(1).unwrap(),
                    supply: Fold64::from(0).unwrap(),
                    decimal: Uint1::from(200),
                    ticket: bytes_w1_of(&[0xff; 3]),
                    name: bytes_w1_of(b"x"),
                    issuer: Address::from([0u8; 21]),
                },
                protocol_cost: Amount::mei(777),
            };
            weird.execute(&mut ctx).unwrap();
            assert_eq!(
                MintStateRead::wrap(&ctx.state).balance_hac(&main).unwrap(),
                Amount::mei(1_000).sub_mode_u128(&Amount::mei(777)).unwrap()
            );
            let tt = MintStateRead::wrap(&ctx.state).get_mint_total().unwrap();
            assert_eq!(tt.created_asset.uint(), 1);
        }

        /// Insufficient balance for the fee is a REVERT (old hac_sub).
        #[test]
        fn insufficient_fee_is_revert() {
            let main = addr(4);
            let mut ctx = ctx_with(&main);
            let poor = AssetCreate {
                protocol_cost: Amount::mei(1),
                ..sample()
            };
            let e = poor.execute(&mut ctx).unwrap_err();
            assert!(e.is_revert(), "got {:?}", e);
        }

        /// A missing section (no `mint.asset_rules`) is
        /// missing_param_section — values come from the table or nowhere.
        #[test]
        fn missing_rules_section_is_param_error() {
            let main = addr(5);
            let mut ctx = TestContext::new();
            ctx.env.tx.main = main;
            ctx.sign = Some(stub_sign());
            let mut table = ParamTable::new();
            table
                .put(RewardTable {
                    steps: vec![(0, 1)],
                })
                .unwrap();
            ctx.params = table;
            let e = sample().execute(&mut ctx).unwrap_err();
            assert!(e.is(codes::MISSING_PARAM_SECTION), "got {:?}", e);
        }
    }
}
