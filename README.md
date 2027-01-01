# Hacash protocol

The sibling [base repository](../base/README.md) provides generic codecs. This workspace owns the [base crate](base/src/lib.rs) that defines transactions, actions and ledger interfaces. The [protocol crate](protocol/src/lib.rs) supplies concrete actions and execution rules. Default builds support encoding and inspection. Enable `execute` to run actions.

## Feature selection

The default `protocol/mainnet` feature exports `protocol::mainnet`. Generic chains can disable default features and enable `execute` independently. Cargo combines features from every active dependency, so check a generic chain in its own build.

The default `field/signing` feature supplies `Sign::create_by`. A codec consumer can disable default features on `field` and still read and write signatures. The account implementation then drops out of that dependency path.

### Generating dispatch in a third-party package

The [standalone action-chain example](examples/action-chain/Cargo.toml) disables the protocol default features. Its [two action groups](examples/action-chain/src/main.rs) produce a codec-only SDK profile by default. To run them, the consumer declares `execute = ["protocol/execute"]`. An alternative command-line feature forwards to that **local** feature with `run = ["execute"]`. Forwarding `run` straight to `protocol/execute` would compile the dependency's executors while leaving the generated enum's local `cfg(feature = "execute")` off. The example checks the dispatch trait at compile time.

Run these commands from `protocol/examples/action-chain`.

```sh
cargo run --no-default-features
cargo run --no-default-features --features execute
cargo run --no-default-features --features run
```

### Fields and error classes

The protocol `field::FieldCodec` includes layout metadata by default. The basic `hacash-field` export generates only binary and JSON codecs by default. Explicit `schema = false` and `schema = true` override the default. The latter requires the protocol layout traits. Both entries support `json_only` for handwritten binary codecs.

Use `sys::errc` or `sys::errfc!` from [protocol/sys](sys/src/error.rs) for protocol and generic errors. Reconstruct numeric protocol diagnostics with `sys::error::from_parts` or `sys::error::fault_origin`. The shared `Error::class()` and `Error::is()` work across crate boundaries. The low-level `Error::from_parts` and `Error::from_class` only know generic origins. Use `sys::error::from_class` when migrating a domain string. Parameter-table and registry errors are owned by the protocol catalog alongside ledger and execution failures. The `accounts` feature enables signing by default. Turning it off retains the error catalog without account operations.

An [AST scope](base/src/action_runtime.rs) can catch a `Revert` after rolling back its child. The [standard transaction boundary](protocol/src/exec/standard.rs) converts every uncaught `Revert` to `Fault`, including failures during finalization and trusted replay. The conversion preserves the diagnostic code, origin and message.

Stored [balances](field/src/types/balance.rs) require nonnegative HAC. The typed ledger setter returns an error before writing a negative balance. Reading a negative balance from storage raises a fatal `STATE_DECODE_FAILED`. Ordinary insufficient funds can still trigger an AST fallback.

## Address policy boundaries

[Field codecs](field/src/lib.rs) ask only whether a version is admitted. Use `AddressPolicy::new(bits)` and its context to read addresses, including nested binary and JSON fields. Versions 20 and above are reserved for wire markers. Passing validation grants no authority.

[ChainPolicy](policy/src/lib.rs) pairs admission with a required signer. `Signer::Version(v)` selects an admitted version. `Signer::ReservedLow32(v)` also identifies the historical reserved payload range below `u32::MAX`. Use `Signer::Custom(Arc::new(configured_signer))` to recognize multiple versions or inspect the payload. Use `derive_signer` to check derived public-key addresses before signing. Transaction and block codecs require the chain context.

An execution layer can implement `AddressExtension` to expose named rules through borrowed `AddressRule` interfaces. The [HVM adapter](../hvm/address/src/lib.rs) supplies contract and script recognition and derivation. [Mainnet](../mainnet/params/src/lib.rs) binds both policies. The [non-VM example](../sdk/core/tests/custom_chain.rs) supplies only a signer. The protocol workspace has no HVM dependency.

Build one `ChainPolicy` per configuration. Cloning shares its immutable snapshot. A `DecodeContext` borrows it, while an engine or a sealed transaction retains it. To update rules, build a new snapshot and pass it to new consumers. Keep custom implementations immutable. Their IDs must uniquely identify the rules and parameters across processes. Update them when behavior changes. Engine and SDK digests include the admission mask and policy identities. A cached transaction crossing policies must be decoded again from its wire bytes.

## Follow a HAC transfer

Start with the [transaction vectors](../fullnodetest/protocol-tests/base/src/types/tests/transactions.rs) for byte preservation and the [fee tests](../fullnodetest/protocol-tests/protocol/tests/exec_flow/fees.rs) for the resulting account changes.

| Question | Entry point | Follow next |
| --- | --- | --- |
| What is in a transaction? | [Transaction](base/src/types/transaction/envelope.rs) separates the type-0 prelude from standard transactions | [StandardTx](base/src/types/transaction/mod.rs) · [Wire order](base/src/types/transaction/codec.rs) · [Protocol implementation](base/src/types/transaction/standard.rs) |
| Who signs? | [TxProtocol and TxSign](base/src/types/transaction/traits.rs) | [TxBuilder](base/src/types/transaction/builder.rs) · [Signer selection](base/src/types/transaction/signing.rs) · [Billing size](base/src/types/transaction/billing.rs) |
| What does kind 1 mean? | [TransferHacTo](protocol/src/actions/transfer/hac.rs) carries the destination and amount | [ActionWire and ActionConf](base/src/action/mod.rs) · [Transfer intent](base/src/action/transfer.rs) |
| Is this action allowed here? | [Tree placement](protocol/src/validation/level/mod.rs) · [Field checks](protocol/src/validation/facts/mod.rs) | [precheck_tx](protocol/src/exec/admission.rs) · [Runtime admission](base/src/execution/runtime/mod.rs) |
| When are funds debited? | [execute_standard](protocol/src/exec/standard.rs) | [Dispatch](protocol/src/exec/actions.rs) → [Shared execution](base/src/action_runtime.rs) → [Transfer implementation](protocol/src/actions/transfer/execute.rs) |
| Where do writes go? | [Ledger](base/src/execution/ledger/mod.rs) | [Balances](base/src/corestate/balances.rs) → [CoreState](base/src/corestate/write.rs) → [Storage keys](base/src/corestate/keys.rs) |

The main signer includes the fee in the digest for types 2 and 3. Type 1 retains its historical rule. The [transaction package](base/src/types/package/mod.rs) caches bytes and hashes. A [block](base/src/types/block.rs) commits to fee-inclusive hashes in transaction order through its [Merkle tree](base/src/types/merkle.rs). Compare the [signing tests](../fullnodetest/protocol-tests/base/src/types/tests/signing.rs) with the [block tests](../fullnodetest/protocol-tests/base/src/types/tests/blocks.rs).

For a transaction proof, use `base::types::merkle::transaction_path` with the full ordered hash list, including the prelude at index zero. Pass the fee-inclusive transaction hash, its index, the trusted header's `tx_count` as `usize`, the sibling path and the header's `mrkl_root` to `verify_transaction_path`. The proof covers inclusion only. Repeated odd tails appear explicitly in the path.

A [transaction package](base/src/types/package/transaction.rs) keeps its original bytes and cached hashes. A [block package](base/src/types/package/block.rs) seals the ordered transactions together. Consensus reads both through [view traits](base/src/types/package/views.rs).

The [action families](protocol/src/actions/) share [validation](protocol/src/validation/) and [transaction execution](protocol/src/exec/). For a specific transfer, start with its wire fields in [HAC](protocol/src/actions/transfer/hac.rs), [satoshi](protocol/src/actions/transfer/satoshi.rs), [diamonds](protocol/src/actions/transfer/diamond.rs) or [assets](protocol/src/actions/transfer/asset.rs).

## Execution paths

- [Gas budgeting and refunds](protocol/src/exec/gas.rs) apply to type 3 with a positive decoded budget. Types 1 and 2 require zero `gas_max`. [Accounting](protocol/src/exec/accounting.rs) records fees.
- [ExecSession](base/src/execution/exec_session/session.rs) borrows the ledger, transaction gas meter and extension together. The [scope tests](../fullnodetest/protocol-tests/base/src/execution/exec_session/tests.rs) cover rollback and error priority.
- The [TEX integration tests](../fullnodetest/protocol-tests/protocol/tests/exec_flow/tex.rs) exercise a contiguous segment. Follow [cell definitions](protocol/src/actions/tex/cell.rs), [dispatch](protocol/src/actions/tex/exec/apply/mod.rs), [escrow](protocol/src/actions/tex/exec/apply/escrow.rs), [direct transfers](protocol/src/actions/tex/exec/apply/directed.rs), [conditions](protocol/src/actions/tex/exec/apply/conditions.rs) and [settlement](protocol/src/actions/tex/exec/settlement.rs).
- [TxExtension](base/src/execution/exec_session/mod.rs) handles account operations, nested scopes and transaction completion. [Action dispatch](base/src/action_runtime.rs) calls the configured extension. The [Leaf chain](../fullnodetest/kit-tests/chain/tests/leaf/config.rs) uses `()` and [mainnet](../fullnode/mainnet/src/execution/transaction_rules.rs) binds HVM.

## Chain bindings

`compose_actions!` combines [action groups](protocol/src/action_sets.rs). [action-derive](action-derive/src/lib.rs) generates static dispatch. The [mainnet groups](../mainnet/params/src/lib.rs) serve both the [node](../fullnode/mainnet/src/actions.rs) and the [offline transaction library](../mainnet/tx/src/lib.rs). The SDK profile omits `CALL_ONLY` actions. Each chain uses [chain_types!](base/src/chain_types.rs) to bind its action enum and prelude.

See [field](field/src/lib.rs) for addresses, amounts and diamonds, and [sys](sys/src/lib.rs) for accounts and signing. Chains install [ProtocolParams](protocol/src/params/mod.rs) in a [ParamTable](base/src/params/table/mod.rs). [hacash-params](../mainnet/params/src/lib.rs) supplies mainnet values, including
the inscription, diamond mint and asset rules. Their [types and codecs](protocol/src/mainnet/params.rs)
remain here. Use the chain's explicit profile when executing transactions.
`ProtocolParams::default()` retains the compatibility defaults used by existing callers.

## Tests

Place `base` and `protocol` side by side. Run from this workspace.

```sh
python3 ../fullnodetest/scripts/test-workspace.py protocol test --locked --workspace
python3 ../fullnodetest/scripts/test-workspace.py protocol test --locked -p protocol --features execute --test exec_flow
python3 ../fullnodetest/scripts/test-workspace.py protocol test --locked --workspace --all-features
```
