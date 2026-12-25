//! Contract object wire types, ported from `old/vm/src/contract/mod.rs`.
//! These records are BOTH tx payload (deploy / update actions) AND
//! persistent state (state namespace 0xc9), so the byte layout is consensus
//! wire in both roles. Codec stability rules from the old tree apply
//! verbatim: retired records stay in the codec, new fields must not appear.

use field::{
    Decode, Encode, Fixed1, Fixed2, Fixed3, Fixed4, Hash, ListW1, ListW2, Reader, Uint1, Uint2,
    Uint4, Uint8,
};
use sys::Ret;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use super::bytecode::Bytecode;
use super::calc;
use super::cap::SpaceCap;
use super::code::{CodePkg, CodeStuff, CodeType};
use super::error::{itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use super::func_argv::FuncArgvTypes;
use super::callsite::FnSign;
use super::code::CodeConf;
use super::verify;
use super::value::{ContractAddress, ValueTy};

pub type ContractAddrListW1 = ListW1<ContractAddress>;
pub type ContractAbstCallList = ListW1<ContractAbstCall>;
pub type ContractUserFuncList = ListW2<ContractUserFunc>;
pub type ContractCalcFuncList = ListW2<ContractCalcFunc>;
pub type ContractAddrReplaceAtList = ListW1<ContractAddrReplaceAt>;

/// Reserved abstract-call selector bytes (old `AbstCall`). The numbering IS
/// the one-byte sign of every `ContractSto.abstcalls` record (consensus
/// wire): `old/vm/src/rt/abst_call.rs` pins
/// Construct=0, Change=1, Append=2, Deferred=50, PermitHAC=55, PermitSAT=56,
/// PermitHACD=57, PermitAsset=58, PayableHAC=65, PayableSAT=66,
/// PayableHACD=67, PayableAsset=68.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AbstCall {
    Construct = 0,
    Change = 1,
    Append = 2,
    Deferred = 50,
    PermitHAC = 55,
    PermitSAT = 56,
    PermitHACD = 57,
    PermitAsset = 58,
    PayableHAC = 65,
    PayableSAT = 66,
    PayableHACD = 67,
    PayableAsset = 68,
}

impl AbstCall {
    /// The known reserved selector bytes (old `AbstCall::check` set).
    pub const ALL: [AbstCall; 12] = [
        AbstCall::Construct,
        AbstCall::Change,
        AbstCall::Append,
        AbstCall::Deferred,
        AbstCall::PermitHAC,
        AbstCall::PermitSAT,
        AbstCall::PermitHACD,
        AbstCall::PermitAsset,
        AbstCall::PayableHAC,
        AbstCall::PayableSAT,
        AbstCall::PayableHACD,
        AbstCall::PayableAsset,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a reserved selector byte (old `AbstCall::try_from_u8`).
    pub fn try_from_u8(v: u8) -> VmrtRes<Self> {
        Self::ALL
            .iter()
            .find(|c| c.as_u8() == v)
            .copied()
            .ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::AbstTypeError,
                    &format!("abstract call type 0x{v:02x} not found"),
                )
            })
    }

    /// Validation of one abstcall sign byte (old `AbstCall::check`).
    pub fn check(v: u8) -> VmrtErr {
        Self::try_from_u8(v).map(|_| ())
    }

    /// Selector is above the Deferred boundary (old `can_register_defer`):
    /// only Permit*/Payable* hooks may register deferred registrations.
    pub const fn can_register_defer(self) -> bool {
        self.as_u8() > AbstCall::Deferred.as_u8()
    }

    /// Declared parameter types (old `AbstCall::param_types`). Abstcall
    /// records carry no `pmdf`; this table is the fixed ABI of each hook.
    pub fn param_types(self) -> Vec<ValueTy> {
        use ValueTy::*;
        match self {
            AbstCall::Construct => vec![Bytes],
            AbstCall::Change | AbstCall::Append | AbstCall::Deferred => vec![],
            AbstCall::PermitHAC | AbstCall::PayableHAC => vec![Address, Bytes],
            AbstCall::PermitSAT | AbstCall::PayableSAT => vec![Address, U64],
            AbstCall::PermitHACD | AbstCall::PayableHACD => vec![Address, U32, Bytes],
            AbstCall::PermitAsset | AbstCall::PayableAsset => vec![Address, U64, U64],
        }
    }
}

// `FuncArgvTypes` lives in `func_argv.rs` (nibble-packed wire, verbatim
// old codec) and is re-exported from the `rt` module root.

/// Contract header record (old `ContractMeta`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractMeta {
    pub vrsn: Fixed1,
    pub revision: Uint2,
    pub mark: Fixed3,
    pub mext: Fixed4,
}

/// Abstract (reserved-selector) function record (old `ContractAbstCall`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractAbstCall {
    pub sign: Fixed1,
    pub mark: Fixed2,
    pub fncnf: Fixed1,
    pub code_stuff: CodeStuff,
}

/// User function record (old `ContractUserFunc`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractUserFunc {
    pub sign: Fixed4,
    pub mark: Fixed3,
    pub fncnf: Fixed1,
    pub pmdf: FuncArgvTypes,
    pub code_stuff: CodeStuff,
}

/// Permanently retired wire record, kept only for codec stability — it will
/// never be activated. Calc kernels are `ContractUserFunc` values whose
/// `code_stuff` uses `CodeType::RV64IM`; `ContractSto.calcfuncs` must stay
/// empty forever.
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractCalcFunc {
    pub sign: Fixed4,
    pub mark: Fixed1,
    pub fncnf: Fixed1,
    pub code_stuff: CodeStuff,
}

/// Library/inherit slot replacement entry (old `ContractAddrReplaceAt`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractAddrReplaceAt {
    pub idx: Uint1,
    pub addr: ContractAddress,
}

/// Contract update payload (old `ContractEdit`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractEdit {
    pub new_revision: Uint2,
    pub inherit_add: ContractAddrListW1,
    pub inherit_replace_at: ContractAddrReplaceAtList,
    pub library_add: ContractAddrListW1,
    pub library_replace_at: ContractAddrReplaceAtList,
    pub abstcalls: ContractAbstCallList,
    pub userfuncs: ContractUserFuncList,
    pub calcfuncs: ContractCalcFuncList,
}

/// The contract object: tx payload of a deploy AND the persistent state
/// record at state namespace 0xc9 (old `ContractSto`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractSto {
    pub metas: ContractMeta,
    pub inherit: ContractAddrListW1,
    pub library: ContractAddrListW1,
    pub abstcalls: ContractAbstCallList,
    pub userfuncs: ContractUserFuncList,
    pub calcfuncs: ContractCalcFuncList,
    pub morextend: Uint8,
}

/// Content commitment of the stored contract object (old `ContractEdition`),
/// the state record at namespace 0xca.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractEdition {
    pub revision: Uint2,
    pub raw_size: Uint4,
    pub hash: Hash,
}

impl Encode for ContractEdition {
    fn size(&self) -> usize {
        Encode::size(&self.revision) + Encode::size(&self.raw_size) + Encode::size(&self.hash)
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.revision.encode_to(out);
        self.raw_size.encode_to(out);
        self.hash.encode_to(out);
    }
}

impl Decode for ContractEdition {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let revision = r.read()?;
        let raw_size = r.read()?;
        let hash = r.read()?;
        Ok((Self { revision, raw_size, hash }, r.used()))
    }
}

/// Function config flag: the only defined bit (old `FnConf::External`).
pub const FN_CONF_EXTERNAL: u8 = 0x80;

impl ContractAddrReplaceAt {
    /// Replace slot index as usize (used by the update application path).
    #[allow(dead_code)]
    pub(crate) fn idx_usize(&self) -> usize {
        self.idx.uint() as usize
    }
}

impl ContractMeta {
    /// Header validation (old `ContractMeta::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.vrsn.is_zero() || !self.mark.is_zero() || !self.mext.is_zero() {
            return itr_err_fmt!(ItrErrCode::ContractError, "contract format invalid");
        }
        Ok(())
    }
}

impl ContractAbstCall {
    /// Record validation (old `ContractAbstCall::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.mark.is_zero() || !self.fncnf.is_zero() {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractAbstCall format invalid"
            );
        }
        Ok(())
    }
}

impl ContractUserFunc {
    /// Record validation (old `ContractUserFunc::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.mark.is_zero() {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractUserFunc format invalid"
            );
        }
        let known = FN_CONF_EXTERNAL;
        if self.fncnf[0] & !known != 0 {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractUserFunc format invalid"
            );
        }
        Ok(())
    }
}

impl ContractSto {
    /// Content commitment (old `calc_edition`): revision, encoded size and
    /// the sha3-256 of the encoded record.
    pub fn calc_edition(&self) -> ContractEdition {
        ContractEdition {
            revision: self.metas.revision,
            raw_size: Uint4::from(Encode::size(self) as u32),
            hash: Hash::from(sys::calculate_hash(self.encode())),
        }
    }

    pub fn have_abst_call(&self, ac: AbstCall) -> bool {
        self.abstcalls.as_list().iter().any(|a| ac.as_u8() == a.sign[0])
    }

    /// The retired `calcfuncs` wire record must be empty at every boundary
    /// (old `reject_calcfuncs`).
    pub fn reject_calcfuncs(len: usize) -> VmrtErr {
        if len > 0 {
            return itr_err_fmt!(ItrErrCode::ContractError, "calcfuncs reserved, must be empty");
        }
        Ok(())
    }

    /// Total wire size (old `ContractSto::size`).
    pub fn size(&self) -> usize {
        Encode::size(self)
    }
}

impl ContractEdit {
    /// The retired record must be empty here too.
    pub fn reject_calcfuncs(&self) -> VmrtErr {
        Self::reject_calcfuncs_static(self.calcfuncs.length())
    }

    fn reject_calcfuncs_static(len: usize) -> VmrtErr {
        if len > 0 {
            return itr_err_fmt!(ItrErrCode::ContractError, "calcfuncs reserved, must be empty");
        }
        Ok(())
    }
}


/*************************/

// Admission core, ported from `old/vm/src/contract/mod.rs`
// (`convert_and_check`, `verify_user_func_code`, `ContractSto::check`
// / `check_content`, `ContractSto::apply_edit`). Execution callers supply
// the host catalog check used by the old registry-aware verifier.
//
// Code-type policy of this port: `CodeType::Bytecode` verifies as stored;
// `CodeType::IRNode` is compiled by the ported old IR compiler
// (`rt::ir::runtime_irs_to_exec_bytecodes`, which also verifies the
// generated runtime stream) before the cap/verifier checks; `CodeType::RV64IM`
// is only valid on contract user functions and is handled by the calc
// container verifier/loader path.

fn convert_pkg_and_check(
    cap: &SpaceCap,
    code_pkg: &CodePkg,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    let bytecodes = match code_pkg.code_type()? {
        CodeType::Bytecode => code_pkg.data.clone(),
        CodeType::IRNode => {
            crate::rt::ir::runtime_irs_to_exec_bytecodes(&code_pkg.data)?
        }
        CodeType::RV64IM => {
            return itr_err_fmt!(
                ItrErrCode::CodeTypeError,
                "calc code type is only valid on contract user functions"
            );
        }
    };
    if bytecodes.len() > cap.function_size {
        return itr_err_fmt!(
            ItrErrCode::CodeTooLong,
            "code is {} bytes, over this chain's function cap of {} bytes \
             (SpaceCap::function_size)",
            bytecodes.len(),
            cap.function_size
        );
    }
    verify::verify_bytecodes_for_cap_with_actions(&bytecodes, cap.value_size, check_action)?;
    Ok(bytecodes)
}

/// Convert one code payload to executable bytecode and verify it against
/// the function cap (old `convert_and_check`).
pub fn convert_and_check(cap: &SpaceCap, code_stuff: &CodeStuff) -> VmrtRes<Vec<u8>> {
    convert_and_check_with_actions(cap, code_stuff, &mut |_, _| Ok(()))
}

/// Convert and verify a code payload against the chain's host catalog.
pub fn convert_and_check_with_actions(
    cap: &SpaceCap,
    code_stuff: &CodeStuff,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    let code_pkg = CodePkg::try_from(code_stuff)?;
    convert_pkg_and_check(cap, &code_pkg, check_action)
}

fn reject_calc_image(len: usize, cap: &SpaceCap) -> VmrtErr {
    // One rule, shared with the calc packers: the encoded container is
    // admitted under `calc_image_max` (also capped by the u16 body prefix).
    calc::reject_image_len(len, cap)
}

fn reject_calc_hvm_io(c: &calc::container::CalcContainer, cap: &SpaceCap) -> VmrtErr {
    if c.input_max as usize > cap.call_data_size {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "calcfunc input_max exceeds call_data_size"
        );
    }
    if c.output_max as usize > cap.value_size {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "calcfunc output_max exceeds HVM value_size"
        );
    }
    Ok(())
}

fn check_rv64im_pmdf(pmdf: &FuncArgvTypes) -> VmrtErr {
    let params = pmdf
        .param_types()
        .map_err(|e| ItrErr::new(ItrErrCode::ContractError, &e.1))?;
    match params.as_slice() {
        [] | [ValueTy::Bytes] => {}
        _ => {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "calc pmdf params must be empty or one bytes"
            );
        }
    }
    match pmdf
        .output_type()
        .map_err(|e| ItrErr::new(ItrErrCode::ContractError, &e.1))?
    {
        None | Some(ValueTy::Bytes) => Ok(()),
        _ => itr_err_fmt!(
            ItrErrCode::ContractError,
            "calc pmdf output must be none or bytes"
        ),
    }
}

/// User-function code verification incl. the calc record rules (old
/// `verify_user_func_code`).
pub fn verify_user_func_code(cap: &SpaceCap, func: &ContractUserFunc) -> VmrtErr {
    verify_user_func_code_with_actions(cap, func, &mut |_, _| Ok(()))
}

fn verify_user_func_code_with_actions(
    cap: &SpaceCap,
    func: &ContractUserFunc,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtErr {
    let code_pkg = CodePkg::try_from(&func.code_stuff)?;
    match code_pkg.code_type()? {
        CodeType::Bytecode | CodeType::IRNode => {
            convert_pkg_and_check(cap, &code_pkg, check_action).map(|_| ())
        }
        CodeType::RV64IM => {
            if func.fncnf[0] != 0 {
                return itr_err_fmt!(
                    ItrErrCode::ContractError,
                    "calc function cannot be external"
                );
            }
            reject_calc_image(code_pkg.data.len(), cap)?;
            let (c, _used) = calc::container::CalcContainer::decode(&code_pkg.data)
                .map_err(|e| {
                    ItrErr::new(
                        ItrErrCode::ContractError,
                        &format!("calcfunc container: {}", e.1),
                    )
                })?;
            reject_calc_hvm_io(&c, cap)?;
            check_rv64im_pmdf(&func.pmdf)?;
            calc::verify::verify_container_with_cap(&c, cap)
                .map_err(|e| {
                    ItrErr::new(
                        ItrErrCode::ContractError,
                        &format!("calcfunc verify: {}", e.1),
                    )
                })?;
            Ok(())
        }
    }
}

fn list_replace<T>(list: &mut [T], idx: usize, value: T, err: ItrErrCode) -> VmrtErr {
    if idx >= list.len() {
        return Err(ItrErr::code(err));
    }
    list[idx] = value;
    Ok(())
}

fn merge_abst_funcs(dst: &mut ContractAbstCallList, src: &ContractAbstCallList) -> VmrtRes<bool> {
    let mut edit = false;
    for func in src.as_list() {
        let mut replaced = false;
        for item in dst.as_mut() {
            if item.sign == func.sign {
                *item = func.clone();
                replaced = true;
                edit = true;
                break;
            }
        }
        if !replaced {
            dst.push(func.clone())
                .map_err(|e| ItrErr::new(ItrErrCode::ContractUpgradeErr, &e.msg))?;
        }
    }
    Ok(edit)
}

fn merge_user_funcs(dst: &mut ContractUserFuncList, src: &ContractUserFuncList) -> VmrtRes<bool> {
    let mut edit = false;
    for func in src.as_list() {
        let mut replaced = false;
        for item in dst.as_mut() {
            if item.sign == func.sign {
                *item = func.clone();
                replaced = true;
                edit = true;
                break;
            }
        }
        if !replaced {
            dst.push(func.clone())
                .map_err(|e| ItrErr::new(ItrErrCode::ContractUpgradeErr, &e.msg))?;
        }
    }
    Ok(edit)
}

impl ContractSto {
    /// Deploy/update content validation (old `check` / `check_content`).
    pub fn check_content(&self, height: u64, cap: &SpaceCap) -> VmrtErr {
        self.check_content_with_actions(height, cap, &mut |_, _| Ok(()))
    }

    pub fn check_content_with_actions(
        &self,
        height: u64,
        cap: &SpaceCap,
        check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    ) -> VmrtErr {
        self.metas.check(height)?;
        if self.morextend.uint() != 0 {
            return itr_err_fmt!(ItrErrCode::ContractError, "morextend reserved, must be zero");
        }
        if self.size() > cap.contract_size {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract size overflow, max {}",
                cap.contract_size
            );
        }
        ContractSto::reject_calcfuncs(self.calcfuncs.length())?;
        if self.inherit.length() > cap.inherit {
            return itr_err_fmt!(ItrErrCode::InheritError, "inherit number overflow");
        }
        if self.library.length() > cap.library {
            return itr_err_fmt!(ItrErrCode::LibraryError, "library link number overflow");
        }

        let mut inhset = HashSet::new();
        for a in self.inherit.as_list() {
            a.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            if !inhset.insert(*a) {
                return itr_err_fmt!(ItrErrCode::InheritError, "inherit already exists");
            }
        }
        let mut libset = HashSet::new();
        for a in self.library.as_list() {
            a.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            if !libset.insert(*a) {
                return itr_err_fmt!(ItrErrCode::LibraryError, "library already exists");
            }
        }

        let mut abst_seen = HashSet::new();
        for a in self.abstcalls.as_list() {
            if !abst_seen.insert(a.sign[0]) {
                return itr_err_fmt!(ItrErrCode::ContractError, "abstcall sign already exists");
            }
            a.check(height)?;
            AbstCall::check(a.sign[0])?;
            convert_and_check_with_actions(cap, &a.code_stuff, check_action)?;
        }

        let mut user_seen = HashSet::new();
        for a in self.userfuncs.as_list() {
            let key: [u8; 4] = a.sign.into_array();
            if !user_seen.insert(key) {
                return itr_err_fmt!(ItrErrCode::ContractError, "userfunc sign already exists");
            }
            a.check(height)?;
            verify_user_func_code_with_actions(cap, a, check_action)?;
        }

        Ok(())
    }

    /// Apply an update edit in memory (old `apply_edit`). Returns whether
    /// the edit structurally changed the contract (replaced functions or
    /// slot replacements) as opposed to a purely additive one.
    pub fn apply_edit(
        &mut self,
        edit: &ContractEdit,
        height: u64,
        cap: &SpaceCap,
    ) -> VmrtRes<bool> {
        self.apply_edit_with_actions(edit, height, cap, &mut |_, _| Ok(()))
    }

    pub fn apply_edit_with_actions(
        &mut self,
        edit: &ContractEdit,
        height: u64,
        cap: &SpaceCap,
        check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    ) -> VmrtRes<bool> {
        let old_rev = self.metas.revision.uint();
        let Some(next_rev) = old_rev.checked_add(1) else {
            return itr_err_fmt!(ItrErrCode::ContractError, "contract revision overflow");
        };
        if edit.new_revision.uint() != next_rev {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract revision mismatch: requested new_revision {} but next revision must be {}",
                edit.new_revision.uint(),
                next_rev
            );
        }

        // v0 inheritance is fixed at deployment; retain the edit fields on the wire.
        if edit.inherit_add.length() > 0 || edit.inherit_replace_at.length() > 0 {
            return itr_err_fmt!(
                ItrErrCode::InheritError,
                "contract inherit cannot be changed after deployment"
            );
        }

        let edit_empty = edit.inherit_add.length() == 0
            && edit.inherit_replace_at.length() == 0
            && edit.library_add.length() == 0
            && edit.library_replace_at.length() == 0
            && edit.abstcalls.length() == 0
            && edit.userfuncs.length() == 0
            && edit.calcfuncs.length() == 0;
        if edit_empty {
            return itr_err_fmt!(ItrErrCode::ContractError, "contract edit is empty");
        }
        let mut did_change = false;

        ContractSto::reject_calcfuncs(edit.calcfuncs.length())?;

        let inh_len = self.inherit.length();
        let lib_len = self.library.length();

        if edit.inherit_replace_at.length() > 0 {
            did_change = true;
            let mut idxs = HashSet::new();
            for r in edit.inherit_replace_at.as_list() {
                r.addr.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
                let idx = r.idx.uint() as usize;
                if !idxs.insert(r.idx.uint()) {
                    return itr_err_fmt!(
                        ItrErrCode::InheritError,
                        "inherit replace index already exists"
                    );
                }
                if idx >= inh_len {
                    return itr_err_fmt!(ItrErrCode::InheritError, "inherit replace index overflow");
                }
                list_replace(self.inherit.as_mut(), idx, r.addr, ItrErrCode::InheritError)?;
            }
        }

        if edit.library_replace_at.length() > 0 {
            did_change = true;
            let mut idxs = HashSet::new();
            for r in edit.library_replace_at.as_list() {
                r.addr.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
                let idx = r.idx.uint() as usize;
                if !idxs.insert(r.idx.uint()) {
                    return itr_err_fmt!(
                        ItrErrCode::LibraryError,
                        "library replace index already exists"
                    );
                }
                if idx >= lib_len {
                    return itr_err_fmt!(ItrErrCode::LibraryError, "library replace index overflow");
                }
                list_replace(self.library.as_mut(), idx, r.addr, ItrErrCode::LibraryError)?;
            }
        }

        if self.inherit.length() + edit.inherit_add.length() > cap.inherit {
            return itr_err_fmt!(ItrErrCode::InheritError, "inherit number overflow");
        }
        if self.library.length() + edit.library_add.length() > cap.library {
            return itr_err_fmt!(ItrErrCode::LibraryError, "library link number overflow");
        }

        if edit.inherit_add.length() > 0 {
            for a in edit.inherit_add.as_list() {
                a.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            }
            for a in edit.inherit_add.as_list() {
                self.inherit
                    .push(*a)
                    .map_err(|e| ItrErr::new(ItrErrCode::InheritError, &e.msg))?;
            }
        }
        if edit.library_add.length() > 0 {
            for a in edit.library_add.as_list() {
                a.check().map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            }
            for a in edit.library_add.as_list() {
                self.library
                    .push(*a)
                    .map_err(|e| ItrErr::new(ItrErrCode::LibraryError, &e.msg))?;
            }
        }

        if edit.abstcalls.length() > 0 {
            did_change = true;
            let mut seen = HashSet::new();
            for a in edit.abstcalls.as_list() {
                if a.sign[0] == AbstCall::Construct.as_u8() {
                    return itr_err_fmt!(
                        ItrErrCode::ContractUpgradeErr,
                        "contract update cannot carry Construct abstcall"
                    );
                }
                if !seen.insert(a.sign[0]) {
                    return itr_err_fmt!(
                        ItrErrCode::ContractUpgradeErr,
                        "abstcall sign already exists in edit"
                    );
                }
            }
            for a in edit.abstcalls.as_list() {
                a.check(height)?;
                AbstCall::check(a.sign[0])?;
                convert_and_check_with_actions(cap, &a.code_stuff, check_action)?;
            }
            merge_abst_funcs(&mut self.abstcalls, &edit.abstcalls)?;
        }

        if edit.userfuncs.length() > 0 {
            let mut seen = HashSet::new();
            for a in edit.userfuncs.as_list() {
                let key: [u8; 4] = a.sign.into_array();
                if !seen.insert(key) {
                    return itr_err_fmt!(
                        ItrErrCode::ContractUpgradeErr,
                        "userfunc sign already exists in edit"
                    );
                }
            }
            for a in edit.userfuncs.as_list() {
                a.check(height)?;
                verify_user_func_code_with_actions(cap, a, check_action)?;
            }
            if merge_user_funcs(&mut self.userfuncs, &edit.userfuncs)? {
                did_change = true;
            }
        }

        self.metas.revision = Uint2::from(next_rev);
        self.check_content_with_actions(height, cap, check_action)?;
        Ok(did_change)
    }
}

/// Loaded function object (old `FnObj`): config byte, optional argv types,
/// code type, the raw code payload as stored on the wire and the lazy
/// compiled-bytecode cache. Lives here so the loader (hvm) and verifier
/// share one type.
#[derive(Debug, Clone)]
pub struct FnObj {
    pub confs: u8,
    pub agvty: Option<FuncArgvTypes>,
    /// Engine selector of the raw `codes` payload.
    pub ctype: CodeType,
    /// Raw function payload (old `FnObj::codes`): bytecode for
    /// `CodeType::Bytecode`, serialized IR for `CodeType::IRNode`.
    pub codes: Arc<Vec<u8>>,
    /// Lazily compiled runtime bytecode cache (old `FnObj::compiled`).
    compiled: Arc<OnceLock<Arc<Vec<u8>>>>,
    /// Verified calc kernel attached to `CodeType::RV64IM` user functions
    /// (old `FnObj::rv64im`).
    rv64im: Option<Arc<calc::CalcFnObj>>,
}

impl FnObj {
    /// Build from an already-decoded `CodePkg` without compiling (old
    /// `FnObj::create`).
    pub fn create(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
    ) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        Ok(Self::plain(ctype, pkg.data, fncnf, agvty))
    }

    /// Build from a `CodePkg` with a pre-verified compiled form (loader
    /// path): the raw payload is preserved for IR-format gas accounting and
    /// the compiled form seeds the cache.
    pub fn create_checked(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
        compiled: Option<Vec<u8>>,
    ) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        let obj = Self::plain(ctype, pkg.data, fncnf, agvty);
        if let Some(compiled) = compiled {
            let _ = obj.compiled.set(Arc::new(compiled));
        }
        Ok(obj)
    }

    /// Attach an already-verified calc kernel (old
    /// `FnObj::create_with_rv64im`). The caller decoded the container once;
    /// this path does not decode or apply an admission cap.
    pub fn create_with_rv64im(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
        rv64im: Arc<calc::CalcFnObj>,
    ) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        if ctype != CodeType::RV64IM {
            return Err(ItrErr::code(ItrErrCode::CodeTypeError));
        }
        Ok(Self {
            confs: fncnf,
            agvty,
            ctype,
            codes: pkg.data.into(),
            compiled: Arc::new(OnceLock::new()),
            rv64im: Some(rv64im),
        })
    }

    /// Raw constructor (old `FnObj::plain`).
    pub fn plain(
        ctype: CodeType,
        codes: impl Into<Arc<Vec<u8>>>,
        confs: u8,
        agvty: Option<FuncArgvTypes>,
    ) -> Self {
        Self {
            confs,
            agvty,
            ctype,
            codes: codes.into(),
            compiled: Arc::new(OnceLock::new()),
            rv64im: None,
        }
    }

    /// The external-config bit (old `FnConf::External`).
    pub fn is_external(&self) -> bool {
        self.confs & FN_CONF_EXTERNAL == FN_CONF_EXTERNAL
    }

    pub fn is_irnode(&self) -> bool {
        matches!(self.ctype, CodeType::IRNode)
    }

    pub fn is_rv64im(&self) -> bool {
        matches!(self.ctype, CodeType::RV64IM)
    }

    /// Verified calc kernel attached to this function, if any.
    pub fn rv64im_fn(&self) -> Option<&Arc<calc::CalcFnObj>> {
        self.rv64im.as_ref()
    }

    /// Runtime bytecode for this function (old `FnObj::exec_bytecodes`):
    /// Bytecode returns the raw payload; IRNode lazily compiles with the
    /// cached result; RV64IM is rejected at the frame boundary.
    pub fn exec_bytecodes(&self) -> VmrtRes<Arc<Vec<u8>>> {
        match self.ctype {
            CodeType::RV64IM => Err(ItrErr::code(ItrErrCode::CodeTypeError)),
            CodeType::Bytecode => Ok(self.codes.clone()),
            CodeType::IRNode => {
                if let Some(cached) = self.compiled.get() {
                    return Ok(cached.clone());
                }
                let compiled = Arc::new(crate::rt::ir::runtime_irs_to_exec_bytecodes(
                    self.codes.as_slice(),
                )?);
                let _ = self.compiled.set(compiled.clone());
                Ok(compiled)
            }
        }
    }
}

/// Loaded contract object (old `ContractObj`, bytecode-only face).
#[derive(Debug, Clone)]
pub struct ContractObj {
    pub sto: ContractSto,
    /// Reserved-selector hooks by selector byte.
    pub abstfns: HashMap<u8, Arc<FnObj>>,
    /// User functions by 4-byte signature.
    pub userfns: HashMap<FnSign, Arc<FnObj>>,
}

/// Load a contract object (old `ContractSto::into_obj_with`): every
/// function is checked/converted against the runtime caps (IRNode bodies
/// compile through the old IR compiler and seed the function's compiled
/// cache) while the raw payload stays on `FnObj::codes` for IR-format gas
/// accounting. The calcfuncs record stays rejected-empty; RV64IM user
/// functions decode and verify their calc container and attach a
/// `CalcFnObj` built on the interpreter.
pub fn load_contract(sto: &ContractSto, cap: &SpaceCap) -> VmrtRes<ContractObj> {
    ContractSto::reject_calcfuncs(sto.calcfuncs.length())?;
    let mut abstfns = HashMap::with_capacity(sto.abstcalls.length());
    for a in sto.abstcalls.as_list() {
        let pkg = CodePkg::try_from(&a.code_stuff)?;
        let bytecodes = convert_pkg_and_check(cap, &pkg, &mut |_, _| Ok(()))?;
        let obj = FnObj::create_checked(a.fncnf[0], pkg, None, Some(bytecodes))?;
        abstfns.insert(a.sign[0], Arc::new(obj));
    }
    let mut userfns = HashMap::with_capacity(sto.userfuncs.length());
    for a in sto.userfuncs.as_list() {
        let pkg = CodePkg::try_from(&a.code_stuff)?;
        let obj = if pkg.code_type()? == CodeType::RV64IM {
            if a.fncnf[0] != 0 {
                return itr_err_fmt!(
                    ItrErrCode::ContractError,
                    "calc function cannot be external"
                );
            }
            reject_calc_image(pkg.data.len(), cap)?;
            let (c, _) = calc::container::CalcContainer::decode(&pkg.data)?;
            reject_calc_hvm_io(&c, cap)?;
            check_rv64im_pmdf(&a.pmdf)?;
            let built = calc::CalcFnObj::build(c, cap, calc::CalcHostConfig::new())?;
            FnObj::create_with_rv64im(
                a.fncnf[0],
                pkg,
                Some(a.pmdf.clone()),
                Arc::new(built),
            )?
        } else {
            let bytecodes = convert_pkg_and_check(cap, &pkg, &mut |_, _| Ok(()))?;
            FnObj::create_checked(
                a.fncnf[0],
                pkg,
                Some(a.pmdf.clone()),
                Some(bytecodes),
            )?
        };
        let sign: [u8; 4] = a.sign.into_array();
        userfns.insert(sign, Arc::new(obj));
    }
    Ok(ContractObj {
        sto: sto.clone(),
        abstfns,
        userfns,
    })
}

/// Self-reference guard (old `check_contract_self_reference`).
pub fn check_contract_self_reference(
    root_addr: &ContractAddress,
    root_contract: &ContractSto,
) -> VmrtErr {
    let to_addr = root_addr.to_addr();
    if root_contract
        .inherit
        .as_list()
        .iter()
        .any(|a| a.to_addr() == to_addr)
    {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract cannot inherit itself {}",
            root_addr.to_readable()
        );
    }
    if root_contract
        .library
        .as_list()
        .iter()
        .any(|a| a.to_addr() == to_addr)
    {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract cannot link itself as library {}",
            root_addr.to_readable()
        );
    }
    Ok(())
}

/// Function lookup by reserved selector.
pub fn lookup_abst(obj: &ContractObj, sel: AbstCall) -> Option<Arc<FnObj>> {
    obj.abstfns.get(&sel.as_u8()).cloned()
}

/// Function lookup by user signature.
pub fn lookup_user(obj: &ContractObj, sign: FnSign) -> Option<Arc<FnObj>> {
    obj.userfns.get(&sign).cloned()
}

/// The external-config byte helper (old `FnConf::External` bit).
pub fn fn_conf_is_external(fncnf: u8) -> bool {
    fncnf & FN_CONF_EXTERNAL != 0
}

/// CodeConf helper for callers building wire records.
pub fn code_conf_bytecode() -> u8 {
    CodeConf::from_type(CodeType::Bytecode).raw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use field::BytesW2;
    use crate::rt::ValueTy;
    use std::sync::Arc;

    fn sto() -> ContractSto {
        ContractSto {
            metas: ContractMeta {
                vrsn: Fixed1::default(),
                revision: Uint2::from(0),
                mark: Fixed3::default(),
                mext: Fixed4::default(),
            },
            inherit: ContractAddrListW1::from(vec![]).unwrap(),
            library: ContractAddrListW1::from(vec![]).unwrap(),
            abstcalls: ContractAbstCallList::from(vec![]).unwrap(),
            userfuncs: ContractUserFuncList::from(vec![]).unwrap(),
            calcfuncs: ContractCalcFuncList::from(vec![]).unwrap(),
            morextend: Uint8::from(0u64),
        }
    }

    fn user_func() -> ContractUserFunc {
        ContractUserFunc {
            sign: Fixed4::from([0x11, 0x22, 0x33, 0x44]),
            mark: Fixed3::default(),
            fncnf: Fixed1::from([0u8]),
            pmdf: FuncArgvTypes::from_types(Some(ValueTy::U64), vec![ValueTy::U64]).unwrap(),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(vec![0x24, 0xee]).unwrap(), // P0; END
            },
        }
    }

    /// Full ContractSto byte round-trip and edition stability: the edition
    /// hash is the sha3 of the encoded record, the size matches.
    #[test]
    fn sto_roundtrip_and_edition() {
        let mut s = sto();
        s.userfuncs.push(user_func()).unwrap();
        let wire = s.encode();
        let (back, used) = ContractSto::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back, s);
        let ed = s.calc_edition();
        assert_eq!(ed.revision.uint(), 0);
        assert_eq!(ed.raw_size.uint(), wire.len() as u32);
        let ed2 = s.calc_edition();
        assert_eq!(ed, ed2);
        // Any content change moves the edition.
        s.userfuncs.push(user_func()).unwrap();
        assert_ne!(s.calc_edition(), ed);
    }

    /// Record validations: zero marks required, external flag is the only
    /// userfunc config bit, abstcall signs must be reserved selectors.
    #[test]
    fn record_validation() {
        let mut f = user_func();
        assert!(f.check(100).is_ok());
        f.mark = Fixed3::from([1, 2, 3]);
        assert!(f.check(100).is_err());
        let mut f = user_func();
        f.fncnf = Fixed1::from([FN_CONF_EXTERNAL]);
        assert!(f.check(100).is_ok(), "external flag is known");
        let mut f = user_func();
        f.fncnf = Fixed1::from([0xfe]);
        assert!(f.check(100).is_err());

        let mut a = ContractAbstCall {
            sign: Fixed1::from([AbstCall::Construct.as_u8()]),
            mark: Fixed2::default(),
            fncnf: Fixed1::default(),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(vec![0xef]).unwrap(),
            },
        };
        assert!(a.check(100).is_ok());
        a.mark = Fixed2::from([9, 9]);
        assert!(a.check(100).is_err());

        assert!(AbstCall::check(0x01).is_ok());
        assert!(AbstCall::check(0x7f).is_err());
        assert!(ContractSto::reject_calcfuncs(0).is_ok());
        assert!(ContractSto::reject_calcfuncs(1).is_err());
    }

    /// The abstcall sign byte is MAINNET WIRE (`ContractSto.abstcalls`
    /// selector): the numbering is pinned to the old
    /// `rt/abst_call.rs` table exactly.
    #[test]
    fn abstcall_selector_numbering_is_the_old_wire() {
        use AbstCall::*;
        let want: [(AbstCall, u8); 12] = [
            (Construct, 0),
            (Change, 1),
            (Append, 2),
            (Deferred, 50),
            (PermitHAC, 55),
            (PermitSAT, 56),
            (PermitHACD, 57),
            (PermitAsset, 58),
            (PayableHAC, 65),
            (PayableSAT, 66),
            (PayableHACD, 67),
            (PayableAsset, 68),
        ];
        for (call, byte) in want {
            assert_eq!(call.as_u8(), byte, "{call:?}");
            assert_eq!(AbstCall::try_from_u8(byte).unwrap(), call);
        }
        // The hooks sit above the Deferred boundary (old can_register_defer).
        for call in [PermitHAC, PermitSAT, PermitHACD, PermitAsset] {
            assert!(call.can_register_defer());
        }
        for call in [Construct, Change, Append, Deferred] {
            assert!(!call.can_register_defer());
        }
        // The Permit/Payable ABI table (old `param_types`).
        assert_eq!(
            PermitHAC.param_types(),
            vec![ValueTy::Address, ValueTy::Bytes]
        );
        assert_eq!(
            PayableAsset.param_types(),
            vec![ValueTy::Address, ValueTy::U64, ValueTy::U64]
        );
        assert!(Change.param_types().is_empty());
        assert_eq!(Construct.param_types(), vec![ValueTy::Bytes]);
    }

    /// IRNode function bodies load with their raw payload preserved, the
    /// pre-verified compiled bytecode cached, and `exec_bytecodes` returns
    /// the same cached buffer on repeated calls.
    #[test]
    fn irnode_load_keeps_raw_and_caches_compiled() {
        let cap = SpaceCap::new(0);
        let mut s = sto();
        let mut f = user_func();
        // Raw IR: CU8(P0), END -> compiled [P0, CU8, POP, END].
        f.code_stuff = CodeStuff {
            conf: Uint1::from(CodeType::IRNode as u8),
            data: BytesW2::from(vec![0x30, 0x24, 0xef]).unwrap(),
        };
        s.userfuncs.push(f).unwrap();
        let obj = load_contract(&s, &cap).unwrap();
        let fnobj = lookup_user(&obj, [0x11, 0x22, 0x33, 0x44]).unwrap();
        assert_eq!(fnobj.ctype, CodeType::IRNode);
        assert_eq!(fnobj.codes.as_slice(), &[0x30, 0x24, 0xef]);
        let a = fnobj.exec_bytecodes().unwrap();
        assert_eq!(a.as_slice(), &[0x24, 0x30, 0x42, 0xef]);
        let b = fnobj.exec_bytecodes().unwrap();
        assert!(Arc::ptr_eq(&a, &b), "compiled cache must be reused");

        // Malformed IR rejects through the IR parser at admission/load.
        let mut bad = sto();
        let mut f = user_func();
        f.code_stuff = CodeStuff {
            conf: Uint1::from(CodeType::IRNode as u8),
            data: BytesW2::from(vec![0x01]).unwrap(),
        };
        bad.userfuncs.push(f).unwrap();
        let e = load_contract(&bad, &cap).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
    }

    /// The empty contract (default fields) round-trips; zero-valued fields
    /// keep their exact wire widths (list prefixes, fixed fields).
    #[test]
    fn empty_sto_layout() {
        let s = sto();
        let wire = s.encode();
        let (back, _used) = ContractSto::decode(&wire).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.encode(), wire);
    }

    /// HALT ecall kernel body (a0 = 0, a1 = 0, a7 = 0, ecall).
    const KERNEL_CODE: [u8; 16] = [
        0x13, 0x05, 0, 0, 0x93, 0x05, 0, 0, 0x93, 0x08, 0, 0, 0x73, 0, 0, 0,
    ];

    fn calc_user(input_max: u16, output_max: u16) -> ContractUserFunc {
        let c = crate::rt::calc::pack_code(
            &SpaceCap::new(0),
            crate::rt::calc::CALC_PROFILE_RV64IM,
            64,
            crate::rt::calc::CALC_CODE_BASE as u32,
            input_max,
            output_max,
            KERNEL_CODE.to_vec(),
        )
        .expect("test container must pack");
        ContractUserFunc {
            sign: Fixed4::from([1, 2, 3, 4]),
            mark: Fixed3::default(),
            fncnf: Fixed1::from([0u8]),
            pmdf: FuncArgvTypes::from_types(Some(ValueTy::Bytes), vec![ValueTy::Bytes]).unwrap(),
            code_stuff: CodeStuff {
                conf: Uint1::from(CodeType::RV64IM as u8),
                data: BytesW2::from(c.encode().unwrap()).unwrap(),
            },
        }
    }

    #[test]
    fn rv64im_user_func_checks_and_loads() {
        let cap = SpaceCap::new(0);
        let mut s = sto();
        let f = calc_user(16, 16);
        let sign = f.sign.into_array();
        s.userfuncs.push(f).unwrap();
        s.check_content(100, &cap).unwrap();

        let obj = load_contract(&s, &cap).unwrap();
        let fnobj = lookup_user(&obj, sign).unwrap();
        assert!(fnobj.is_rv64im());
        let attached = fnobj.rv64im_fn().expect("calc object attached");
        assert_eq!(attached.mem_kib(), 64);
        assert_eq!(attached.output_max(), 16);
        let e = fnobj.exec_bytecodes().unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeTypeError);
    }

    #[test]
    fn rv64im_cap_and_pmdf_rules() {
        let cap = SpaceCap::new(0);

        let mut s = sto();
        let mut f = calc_user(16, 16);
        f.fncnf = Fixed1::from([FN_CONF_EXTERNAL]);
        s.userfuncs.push(f).unwrap();
        let e = s.check_content(100, &cap).unwrap_err();
        assert!(e.1.contains("calc function cannot be external"), "{e:?}");
        let e = load_contract(&s, &cap).unwrap_err();
        assert!(e.1.contains("calc function cannot be external"), "{e:?}");

        let mut s = sto();
        s.userfuncs.push(calc_user(16, 4096)).unwrap();
        let e = s.check_content(100, &cap).unwrap_err();
        assert!(e.1.contains("output_max exceeds HVM value_size"), "{e:?}");
        let e = load_contract(&s, &cap).unwrap_err();
        assert!(e.1.contains("output_max exceeds HVM value_size"), "{e:?}");

        let mut s = sto();
        s.userfuncs.push(calc_user(6000, 16)).unwrap();
        let e = s.check_content(100, &cap).unwrap_err();
        assert!(e.1.contains("call_data_size"), "{e:?}");

        let mut s = sto();
        let mut f = calc_user(16, 16);
        f.pmdf =
            FuncArgvTypes::from_types(Some(ValueTy::U64), vec![ValueTy::U64]).unwrap();
        s.userfuncs.push(f).unwrap();
        let e = s.check_content(100, &cap).unwrap_err();
        assert!(e.1.contains("calc pmdf"), "{e:?}");
    }

    #[test]
    fn rv64im_abstcall_is_rejected() {
        let cap = SpaceCap::new(0);
        let mut s = sto();
        s.abstcalls
            .push(ContractAbstCall {
                sign: Fixed1::from([AbstCall::Construct.as_u8()]),
                mark: Fixed2::default(),
                fncnf: Fixed1::default(),
                code_stuff: CodeStuff {
                    conf: Uint1::from(CodeType::RV64IM as u8),
                    data: BytesW2::from(vec![0xee]).unwrap(),
                },
            })
            .unwrap();
        let e = s.check_content(100, &cap).unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeTypeError);
        assert!(
            e.1.contains("calc code type is only valid on contract user functions"),
            "{e:?}"
        );
    }
}
