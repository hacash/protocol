//! Contract deployment, updates, main calls and P2SH proofs.

#[cfg(feature = "execute")]
use base::action::ActOut;
#[cfg(feature = "execute")]
use base::contract_vm::{ContractDeployLeg, ContractMainCallLeg, ContractUpdateLeg, P2shProveLeg};
#[cfg(feature = "execute")]
use base::action::ExecFrom;
#[cfg(feature = "execute")]
use base::exec_session::ExecSession;
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use base::port::VmRequest;
#[cfg(feature = "execute")]
use base::tx_view::ExecMode;
#[cfg(test)]
use base::ActScope;
use field::{Address, BytesW2, Fixed2, Fixed3, Fixed4, Uint1, Uint4};
#[cfg(feature = "execute")]
use sys::{errf, Ret};

use vmwire::rt::{ContractAddrListW1, ContractEdit, ContractSto, MerkelStuffs};

/// Live `ContractDeploy` (kind 40): installs the contract object at
/// `ContractAddress::calculate(tx_main, nonce)` and runs its Construct hook
/// with `construct_argv` (old `action/contract.rs` wire, field order
/// pinned).
#[action_derive::action(
    kind = 40,
    tx_min = 3,
    scope = TOP,
    name = "ContractDeploy",
)]
pub struct ContractDeploy {
    /// The storage protocol fee the tx pays (the two-tier storage-fee
    /// boundary validates it against the priced minimum).
    pub protocol_cost: field::Amount,
    /// Contract nonce (the address derivation input).
    pub nonce: Uint4,
    /// Construct hook argv (checked against `SpaceCap::value_size`).
    pub construct_argv: BytesW2,
    /// Reserved marks (must stay zero; strict replay only — old fast-sync
    /// skips the check).
    pub marks: Fixed4,
    /// The whole contract object (header + functions + libraries).
    pub contract: ContractSto,
}

#[cfg(feature = "execute")]
impl base::action::ActionExec for ContractDeploy {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Err(errf!("{} requires a transaction VM session", <Self as base::ActionWire>::NAME))
    }

    /// Old `contract_deploy_execute`: marks check (strict only), address
    /// derivation, then the deploy leg (admission, static store analysis,
    /// unified storage-fee boundary, burn totals, save, Construct entry).
    fn execute_in(&self, session: &mut ExecSession<'_, '_>) -> Ret<ActOut> {
        let fast_sync = session.ledger().env().mode == ExecMode::Sync;
        if !fast_sync && !self.marks.is_zero() {
            // reserved marks must stay zero
            return Err(errf!("marks bytes invalid"));
        }
        let caddr = vmwire::rt::ContractAddress::calculate(&session.ledger().env().tx.main, &self.nonce);
        session.vm_execute(VmRequest::Deploy(ContractDeployLeg {
            address: caddr.to_addr(),
            protocol_cost: self.protocol_cost.clone(),
            nonce: self.nonce,
            construct_argv: self.construct_argv.to_vec(),
            contract: self.contract.clone(),
        }))?;
        Ok(out_none(self))
    }
}

/// Live `ContractUpdate` (kind 41): applies `edit` to the contract at
/// `address` behind the CURRENT contract's Change/Append hook (old wire,
/// field order pinned).
#[action_derive::action(
    kind = 41,
    tx_min = 3,
    scope = TOP_ONLY_CAN_WITH_GUARD,
    name = "ContractUpdate",
)]
pub struct ContractUpdate {
    /// The storage protocol fee the tx pays.
    pub protocol_cost: field::Amount,
    /// The CONTRACT address (must exist).
    pub address: Address,
    /// Reserved marks (must stay zero; strict replay only).
    pub marks: Fixed2,
    /// The update payload (revision, slot replacements, function edits).
    pub edit: ContractEdit,
}

#[cfg(feature = "execute")]
impl base::action::ActionExec for ContractUpdate {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Err(errf!("{} requires a transaction VM session", <Self as base::ActionWire>::NAME))
    }

    /// Old `contract_update_execute`: marks check (strict only), then the
    /// update leg (edit application, analysis, fee boundary, Change/Append
    /// hook on the CURRENT contract, save).
    fn execute_in(&self, session: &mut ExecSession<'_, '_>) -> Ret<ActOut> {
        let fast_sync = session.ledger().env().mode == ExecMode::Sync;
        if !fast_sync && !self.marks.is_zero() {
            return Err(errf!("marks bytes invalid"));
        }
        session.vm_execute(VmRequest::Update(ContractUpdateLeg {
            protocol_cost: self.protocol_cost.clone(),
            address: self.address,
            edit: self.edit.clone(),
        }))?;
        Ok(out_none(self))
    }
}

/// Live `ContractMainCall` (kind 44): runs arbitrary VM bytecode at tx
/// scope under the MAIN entry with the old zero-return policy (old
/// `action/maincall.rs` wire, field order pinned).
#[action_derive::action(
    kind = 44,
    tx_min = 3,
    scope = AST,
    name = "ContractMainCall",
)]
pub struct ContractMainCall {
    /// Reserved marks (must stay zero; checked on every replay mode).
    pub marks: Fixed3,
    /// Low bits: `CodeType` (0 = bytecode); the rest is reserved.
    pub codeconf: Uint1,
    /// The raw code body (verified against the runtime caps before entry).
    pub codes: BytesW2,
}

#[cfg(feature = "execute")]
impl base::action::ActionExec for ContractMainCall {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Err(errf!("{} requires a transaction VM session", <Self as base::ActionWire>::NAME))
    }

    /// Old `contract_main_call_execute`: marks check (every mode), then the
    /// main-call leg (convert-and-check, MAIN entry, "main call"
    /// zero-return policy).
    fn execute_in(&self, session: &mut ExecSession<'_, '_>) -> Ret<ActOut> {
        if !self.marks.is_zero() {
            return Err(errf!("marks bytes format invalid"));
        }
        session.vm_execute(VmRequest::Main(ContractMainCallLeg {
            codeconf: self.codeconf.uint(),
            codes: self.codes.to_vec(),
        }))?;
        Ok(out_none(self))
    }
}

/// Live `P2SHScriptProve` (kind 46): derives the SCRIPTMH address from the
/// lib list + codeconf + lockbox + merkle proof and registers the
/// tx-scoped unlock record (old `action/p2sh.rs` wire, field order
/// pinned).
#[action_derive::action(
    kind = 46,
    tx_min = 3,
    scope = TOP,
    name = "P2SHScriptProve",
)]
pub struct P2SHScriptProve {
    /// Unlock witness bytes (not executed; the authorize hook receives
    /// them).
    pub argvkey: BytesW2,
    /// Lib address list for pure and codecall sites.
    pub adrlibs: ContractAddrListW1,
    /// Low bits: `CodeType`; the rest is reserved.
    pub codeconf: Uint1,
    /// The lockbox body (verified as bytecode).
    pub lockbox: BytesW2,
    /// The merkle proof path (`PosiHash` steps).
    pub merkels: MerkelStuffs,
    /// Reserved marks (must stay zero; checked on every replay mode).
    pub marks: Fixed2,
}

#[cfg(feature = "execute")]
impl base::action::ActionExec for P2SHScriptProve {
    fn execute(&self, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
        Err(errf!("{} requires a transaction VM session", <Self as base::ActionWire>::NAME))
    }

    /// Old `p2sh_script_prove_execute`: marks check (every mode), then the
    /// prove leg (TOP-context guard, p2sh_set budget, merkle depth, address
    /// derivation, unlock-input re-validation, tx-scoped record).
    fn execute_in(&self, session: &mut ExecSession<'_, '_>) -> Ret<ActOut> {
        let from = session.ledger().exec_from();
        if from != ExecFrom::Top {
            return Err(errf!("P2SHScriptProve can only run in TOP context, got {}", from));
        }
        if !self.marks.is_zero() {
            return Err(errf!("marks bytes format invalid"));
        }
        session.vm_execute(VmRequest::Prove(P2shProveLeg {
            argvkey: self.argvkey.to_vec(),
            adrlibs: self.adrlibs.clone(),
            codeconf: self.codeconf.uint(),
            lockbox: self.lockbox.to_vec(),
            merkels: self.merkels.clone(),
        }))?;
        Ok(out_none(self))
    }
}

/// D9 output shape: gas = encoded size, no ret, no hooks.
#[cfg(feature = "execute")]
fn out_none(act: &impl field::Encode) -> ActOut {
    ActOut {
        gas: field::Encode::size(act) as u32,
        ret: Vec::new(),
        hooks: base::action::HookList::empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use field::Decode as _;
    use field::Encode as _;

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[1] = n;
        Address::from(bytes)
    }

    fn caddr_list(n: u8) -> ContractAddrListW1 {
        let raw = {
            let mut b = [0u8; 21];
            b[0] = Address::VERSION_CONTRACT;
            b[1] = n;
            Address::from(b)
        };
        ContractAddrListW1::from(vec![vmwire::rt::ContractAddress::from_addr(raw).unwrap()])
            .unwrap()
    }

    /// The MAINNET wire shapes: field order and the kind prefix are the old
    /// `old/vm/src/action/*.rs` records (the one-byte abstcall selector
    /// lesson: wire order IS consensus).
    #[test]
    fn mainnet_wire_roundtrips_and_kinds() {
        let deploy = ContractDeploy {
            protocol_cost: field::Amount::zhu(100),
            nonce: Uint4::from(7),
            construct_argv: BytesW2::from(vec![1, 2, 3]).unwrap(),
            marks: Fixed4::default(),
            contract: vmwire::rt::ContractSto::default(),
        };
        let wire = deploy.encode();
        assert_eq!(&wire[..2], &40u16.to_be_bytes());
        let (back, used) = ContractDeploy::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.encode(), wire);
        assert_eq!(ContractDeploy::KIND, crate::consts::KIND_CONTRACT_DEPLOY);
        assert_eq!(ContractDeploy::SCOPE, ActScope::TOP);

        let update = ContractUpdate {
            protocol_cost: field::Amount::zhu(1),
            address: addr(3),
            marks: Fixed2::default(),
            edit: vmwire::rt::ContractEdit {
                new_revision: field::Uint2::from(1u16),
                inherit_add: ContractAddrListW1::from(vec![]).unwrap(),
                inherit_replace_at: vmwire::rt::ContractAddrReplaceAtList::from(vec![]).unwrap(),
                library_add: ContractAddrListW1::from(vec![]).unwrap(),
                library_replace_at: vmwire::rt::ContractAddrReplaceAtList::from(vec![]).unwrap(),
                abstcalls: vmwire::rt::ContractAbstCallList::from(vec![]).unwrap(),
                userfuncs: vmwire::rt::ContractUserFuncList::from(vec![]).unwrap(),
                calcfuncs: vmwire::rt::ContractCalcFuncList::from(vec![]).unwrap(),
            },
        };
        let wire = update.encode();
        assert_eq!(&wire[..2], &41u16.to_be_bytes());
        let (back, used) = ContractUpdate::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.encode(), wire);
        assert_eq!(ContractUpdate::SCOPE, ActScope::TOP_ONLY_CAN_WITH_GUARD);

        let call = ContractMainCall {
            marks: Fixed3::default(),
            codeconf: Uint1::from(0u8),
            codes: BytesW2::from(vec![0xef]).unwrap(),
        };
        let wire = call.encode();
        assert_eq!(&wire[..2], &44u16.to_be_bytes());
        let (back, used) = ContractMainCall::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.encode(), wire);
        assert_eq!(ContractMainCall::SCOPE, ActScope::AST);

        let prove = P2SHScriptProve {
            argvkey: BytesW2::from(b"sig".to_vec()).unwrap(),
            adrlibs: caddr_list(4),
            codeconf: Uint1::from(0u8),
            lockbox: BytesW2::from(vec![0xef]).unwrap(),
            merkels: vmwire::rt::MerkelStuffs::from(vec![vmwire::rt::PosiHash {
                posi: Uint1::from(1u8),
                hash: field::Hash::from(sys::calculate_hash(b"sib")),
            }])
            .unwrap(),
            marks: Fixed2::default(),
        };
        let wire = prove.encode();
        assert_eq!(&wire[..2], &46u16.to_be_bytes());
        let (back, used) = P2SHScriptProve::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back.encode(), wire);
        assert_eq!(P2SHScriptProve::KIND, crate::consts::KIND_P2SH_SCRIPT_PROVE);

    }

    /// The marks rules: deploy/update enforce on strict replay only;
    /// main-call/prove enforce on every replay mode.
    #[cfg(feature = "execute")]
    #[test]
    fn marks_rules_match_the_old_modes() {
        use base::context::TestContext;
        use base::ActionExec as _;

        let dirty_deploy = ContractDeploy {
            protocol_cost: field::Amount::zero(),
            nonce: Uint4::from(1),
            construct_argv: BytesW2::default(),
            marks: Fixed4::from([1u8, 0, 0, 0]),
            contract: vmwire::rt::ContractSto::default(),
        };
        // Strict (Rebuild): rejected.
        let mut ctx = TestContext::new();
        let e = dirty_deploy.execute_in(&mut ctx.session()).unwrap_err();
        assert_eq!(e.msg, "marks bytes invalid");
        // Fast sync skips the marks check and reaches the VM boundary.
        ctx.env.mode = ExecMode::Sync;
        ctx.env.tx.ty = 3;
        let e = dirty_deploy.execute_in(&mut ctx.session()).unwrap_err();
        assert_eq!(e.origin, sys::origin::NO_PORT);

        let dirty_call = ContractMainCall {
            marks: Fixed3::from([0u8, 0, 1]),
            codeconf: Uint1::from(0u8),
            codes: BytesW2::from(vec![0xef]).unwrap(),
        };
        // Every mode: rejected.
        let mut ctx = TestContext::new();
        let e = dirty_call.execute_in(&mut ctx.session()).unwrap_err();
        assert_eq!(e.msg, "marks bytes format invalid");
        ctx.env.mode = ExecMode::Sync;
        let e = dirty_call.execute_in(&mut ctx.session()).unwrap_err();
        assert_eq!(e.msg, "marks bytes format invalid");
    }

    /// A proof requests the same transaction VM as other contract actions.
    #[cfg(feature = "execute")]
    #[test]
    fn prove_requires_a_vm() {
        use base::context::TestContext;
        use base::ActionExec as _;

        let mut ctx = TestContext::new();
        ctx.env.tx.ty = 3;
        let prove = P2SHScriptProve {
            argvkey: BytesW2::from(b"sig".to_vec()).unwrap(),
            adrlibs: caddr_list(4),
            codeconf: Uint1::from(0u8),
            lockbox: BytesW2::from(vec![0xef]).unwrap(),
            merkels: vmwire::rt::MerkelStuffs::from(vec![]).unwrap(),
            marks: Fixed2::default(),
        };
        let e = prove.execute_in(&mut ctx.session()).unwrap_err();
        assert_eq!(e.origin, sys::origin::NO_PORT);
    }
}
