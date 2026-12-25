//! User-call sites, ported from `old/vm/src/rt/call_site.rs` (decode face)
//! and `old/vm/src/rt/function.rs` (`FnSign`). The call instruction bodies
//! are consensus wire: target tags, effect bits and the 4-byte function
//! signature layout must match the old compiler byte-for-byte.

use super::bytecode::Bytecode;
use super::error::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, VmrtRes};
use super::value::ContractAddress;
use field::Address;

/// Old `FN_SIGN_WIDTH` / `FnSign`.
pub const FN_SIGN_WIDTH: usize = 4;
pub type FnSign = [u8; FN_SIGN_WIDTH];

/// Function name -> selector (old `calc_func_sign`): first 4 bytes of the
/// sha3-256 of the name.
pub fn calc_func_sign(name: &str) -> FnSign {
    let hash = sys::calculate_hash(name.as_bytes());
    [
        hash[0], hash[1], hash[2], hash[3],
    ]
}

/// Validated signature slice (old `checked_func_sign`).
pub fn checked_func_sign(s: &[u8]) -> VmrtRes<FnSign> {
    if s.len() != FN_SIGN_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "fn signature size invalid");
    }
    Ok([s[0], s[1], s[2], s[3]])
}

/// Execution effect declared at the call site (old `EffectMode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EffectMode {
    Edit,
    View,
    Pure,
}

/// Resolved call destination (old `CallTarget`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CallTarget {
    This,
    Self_,
    Upper,
    Super,
    Ext(u8),
    Use(u8),
}

/// Decoded call site (old `CallSpec`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CallSpec {
    /// `CODE_CALL`: library splice by library index.
    Splice { lib: u8, selector: FnSign },
    /// All invoke forms.
    Invoke {
        target: CallTarget,
        effect: EffectMode,
        selector: FnSign,
    },
}

/// Old `AnchorSource` (private in the old tree; resolution face of a tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorSource {
    StateThis,
    CodeOwner,
    Lib(u8),
}

/// Old `CandidateSet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSet {
    AnchorOnly,
    ParentsOnly,
    AnchorAndParents,
}

impl CallSpec {
    const fn invoke(target: CallTarget, effect: EffectMode, selector: FnSign) -> Self {
        CallSpec::Invoke {
            target,
            effect,
            selector,
        }
    }

    const fn splice(lib: u8, selector: FnSign) -> Self {
        CallSpec::Splice { lib, selector }
    }

    /// Old `CallSpec::anchor_semantics`.
    fn anchor_semantics(&self) -> (AnchorSource, CandidateSet) {
        match *self {
            CallSpec::Invoke {
                target: CallTarget::This,
                ..
            } => (AnchorSource::StateThis, CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Self_,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorOnly),
            CallSpec::Invoke {
                target: CallTarget::Upper,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Super,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::ParentsOnly),
            CallSpec::Invoke {
                target: CallTarget::Ext(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Use(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
            CallSpec::Splice { lib, .. } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
        }
    }

    /// Old `CallSpec::selector`.
    pub const fn selector(&self) -> FnSign {
        match *self {
            CallSpec::Invoke { selector, .. } | CallSpec::Splice { selector, .. } => selector,
        }
    }

    /// Old `CallSpec::callee_effect`: an Invoke declares the callee effect;
    /// a splice keeps the caller's effect.
    pub const fn callee_effect(&self, current: EffectMode) -> EffectMode {
        match *self {
            CallSpec::Invoke { effect, .. } => effect,
            CallSpec::Splice { .. } => current,
        }
    }

    /// Old `CallSpec::resolve_anchor`.
    pub fn resolve_anchor(
        &self,
        bindings: &super::exec::FrameBindings,
    ) -> VmrtRes<ContractAddress> {
        self.resolve_anchor_from(
            bindings.this_contract.as_ref(),
            bindings.code_contract.as_ref(),
            &bindings.lib_table,
        )
    }

    /// Old `CallSpec::resolve_anchor_from` (shared with the static
    /// deploy-time precheck, which binds `this` to the stored contract).
    pub fn resolve_anchor_from(
        &self,
        this_contract: Option<&ContractAddress>,
        code_contract: Option<&ContractAddress>,
        lib_table: &[Address],
    ) -> VmrtRes<ContractAddress> {
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::StateThis => this_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CallInvalid)),
            AnchorSource::CodeOwner => code_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CallInvalid)),
            AnchorSource::Lib(lib) => {
                let libidx = lib as usize;
                if libidx >= lib_table.len() {
                    return itr_err_code!(ItrErrCode::CallLibIdxOverflow);
                }
                ContractAddress::from_addr(lib_table[libidx])
                    .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))
            }
        }
    }

    /// Old `CallSpec::resolve_candidates`.
    pub fn resolve_candidates(
        &self,
        anchor: &ContractAddress,
        parents: &[ContractAddress],
    ) -> Vec<ContractAddress> {
        let (_, set) = self.anchor_semantics();
        match set {
            CandidateSet::AnchorOnly => vec![*anchor],
            CandidateSet::ParentsOnly => parents.to_vec(),
            CandidateSet::AnchorAndParents => {
                let mut out = Vec::with_capacity(1 + parents.len());
                out.push(*anchor);
                out.extend(parents.iter().cloned());
                out
            }
        }
    }

    /// Old `CallSpec::needs_inherit_chain`.
    pub fn needs_inherit_chain(&self) -> bool {
        let (_, set) = self.anchor_semantics();
        matches!(
            set,
            CandidateSet::ParentsOnly | CandidateSet::AnchorAndParents
        )
    }

    /// Old `CallSpec::lib_index`.
    pub fn lib_index(&self) -> Option<u8> {
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::Lib(l) => Some(l),
            _ => None,
        }
    }

    /// Old `CallSpec::requires_external_visibility`: an Ext(lib) call in
    /// Edit mode requires the `FnConf::External` bit on the resolved target.
    pub const fn requires_external_visibility(&self) -> bool {
        matches!(
            *self,
            CallSpec::Invoke {
                target: CallTarget::Ext(_),
                effect: EffectMode::Edit,
                ..
            }
        )
    }

    /// Old `CallSpec::switches_context`: only Ext(lib) switches `this`.
    pub const fn switches_context(&self) -> bool {
        matches!(
            *self,
            CallSpec::Invoke {
                target: CallTarget::Ext(_),
                ..
            }
        )
    }
}

pub const CALL_BODY_WIDTH: usize = 6;
pub const SPLICE_BODY_WIDTH: usize = 5;

const CALL_TARGET_MASK: u8 = 0b0000_0111;
const CALL_EFFECT_MASK: u8 = 0b0001_1000;
const CALL_RESERVED_MASK: u8 = 0b1110_0000;
const SHORT_CALL_BODY_WIDTH: usize = FN_SIGN_WIDTH;
const SHORT_LIB_CALL_BODY_WIDTH: usize = 1 + FN_SIGN_WIDTH;

fn decode_call_target(tag: u8, arg: u8) -> VmrtRes<CallTarget> {
    Ok(match tag {
        0..=3 => {
            if arg != 0 {
                return itr_err_code!(ItrErrCode::CallInvalid);
            }
            match tag {
                0 => CallTarget::This,
                1 => CallTarget::Self_,
                2 => CallTarget::Upper,
                3 => CallTarget::Super,
                _ => unreachable!(),
            }
        }
        4 => CallTarget::Ext(arg),
        5 => CallTarget::Use(arg),
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    })
}

fn decode_short_call_body(s: &[u8], target: CallTarget, effect: EffectMode) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(target, effect, checked_func_sign(s)?))
}

fn decode_short_indexed_call_body(
    s: &[u8],
    effect: EffectMode,
    target: fn(u8) -> CallTarget,
) -> VmrtRes<CallSpec> {
    if s.len() != SHORT_LIB_CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call shortcut body size invalid");
    }
    Ok(CallSpec::invoke(
        target(s[0]),
        effect,
        checked_func_sign(&s[1..])?,
    ))
}

fn decode_call_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != CALL_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "call body size invalid");
    }
    let flags = s[0];
    if flags & CALL_RESERVED_MASK != 0 {
        return itr_err_code!(ItrErrCode::CallInvalid);
    }
    let effect = match (flags & CALL_EFFECT_MASK) >> 3 {
        0 => EffectMode::Edit,
        1 => EffectMode::View,
        2 => EffectMode::Pure,
        _ => return itr_err_code!(ItrErrCode::CallInvalid),
    };
    let call = CallSpec::invoke(
        decode_call_target(flags & CALL_TARGET_MASK, s[1])?,
        effect,
        checked_func_sign(&s[2..6])?,
    );
    Ok(call)
}

fn decode_splice_body(s: &[u8]) -> VmrtRes<CallSpec> {
    if s.len() != SPLICE_BODY_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "splice body size invalid");
    }
    Ok(CallSpec::splice(s[0], checked_func_sign(&s[1..])?))
}

fn encode_call_target(target: CallTarget) -> (u8, u8) {
    match target {
        CallTarget::This => (0, 0),
        CallTarget::Self_ => (1, 0),
        CallTarget::Upper => (2, 0),
        CallTarget::Super => (3, 0),
        CallTarget::Ext(idx) => (4, idx),
        CallTarget::Use(idx) => (5, idx),
    }
}

fn encode_short_call_body(selector: FnSign) -> Vec<u8> {
    selector.to_vec()
}

fn encode_short_lib_call_body(lib: u8, selector: FnSign) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + FN_SIGN_WIDTH);
    out.push(lib);
    out.extend_from_slice(&selector);
    out
}

/// Old `encode_call_body`: the 6-byte `CALL` body.
pub fn encode_call_body(
    target: CallTarget,
    effect: EffectMode,
    selector: FnSign,
) -> [u8; CALL_BODY_WIDTH] {
    let (tag, arg) = encode_call_target(target);
    let mut out = [0u8; CALL_BODY_WIDTH];
    out[0] = tag
        | match effect {
            EffectMode::Edit => 0,
            EffectMode::View => 0b0000_1000,
            EffectMode::Pure => 0b0001_0000,
        };
    out[1] = arg;
    out[2..6].copy_from_slice(&selector);
    out
}

/// Old `encode_splice_body`: the 5-byte `CODE_CALL` body.
pub fn encode_splice_body(lib: u8, selector: FnSign) -> [u8; SPLICE_BODY_WIDTH] {
    let mut out = [0u8; SPLICE_BODY_WIDTH];
    out[0] = lib;
    out[1..].copy_from_slice(&selector);
    out
}

/// Old `encode_user_call_site`: choose the shortest call instruction for a
/// resolved `CallSpec` and encode its parameter body.
pub fn encode_user_call_site(call: CallSpec) -> (Bytecode, Vec<u8>) {
    match call {
        CallSpec::Splice { lib, selector } => (
            Bytecode::CODE_CALL,
            encode_splice_body(lib, selector).to_vec(),
        ),
        CallSpec::Invoke {
            target,
            effect,
            selector,
        } => match (target, effect) {
            (CallTarget::This, EffectMode::Edit) => {
                (Bytecode::CALLTHIS, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Edit) => {
                (Bytecode::CALLSELF, encode_short_call_body(selector))
            }
            (CallTarget::Super, EffectMode::Edit) => {
                (Bytecode::CALLSUPER, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::View) => {
                (Bytecode::CALLSELFVIEW, encode_short_call_body(selector))
            }
            (CallTarget::Self_, EffectMode::Pure) => {
                (Bytecode::CALLSELFPURE, encode_short_call_body(selector))
            }
            (CallTarget::Ext(lib), EffectMode::Edit) => {
                (Bytecode::CALLEXT, encode_short_lib_call_body(lib, selector))
            }
            (CallTarget::Ext(lib), EffectMode::View) => (
                Bytecode::CALLEXTVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::View) => (
                Bytecode::CALLUSEVIEW,
                encode_short_lib_call_body(lib, selector),
            ),
            (CallTarget::Use(lib), EffectMode::Pure) => (
                Bytecode::CALLUSEPURE,
                encode_short_lib_call_body(lib, selector),
            ),
            _ => (
                Bytecode::CALL,
                encode_call_body(target, effect, selector).to_vec(),
            ),
        },
    }
}

/// Decode any user-call instruction body (old `decode_user_call_site`).
pub fn decode_user_call_site(inst: Bytecode, s: &[u8]) -> VmrtRes<CallSpec> {
    match inst {
        Bytecode::CODE_CALL => decode_splice_body(s),
        Bytecode::CALL => decode_call_body(s),
        Bytecode::CALLEXT => decode_short_indexed_call_body(s, EffectMode::Edit, CallTarget::Ext),
        Bytecode::CALLEXTVIEW => {
            decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Ext)
        }
        Bytecode::CALLUSEVIEW => decode_short_indexed_call_body(s, EffectMode::View, CallTarget::Use),
        Bytecode::CALLUSEPURE => decode_short_indexed_call_body(s, EffectMode::Pure, CallTarget::Use),
        Bytecode::CALLTHIS => decode_short_call_body(s, CallTarget::This, EffectMode::Edit),
        Bytecode::CALLSELF => decode_short_call_body(s, CallTarget::Self_, EffectMode::Edit),
        Bytecode::CALLSUPER => decode_short_call_body(s, CallTarget::Super, EffectMode::Edit),
        Bytecode::CALLSELFVIEW => decode_short_call_body(s, CallTarget::Self_, EffectMode::View),
        Bytecode::CALLSELFPURE => decode_short_call_body(s, CallTarget::Self_, EffectMode::Pure),
        _ => itr_err_code!(ItrErrCode::CallInvalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire layouts of every call body shape.
    #[test]
    fn call_body_layouts() {
        let spec = decode_user_call_site(Bytecode::CALL, &[0x00, 0x00, 1, 2, 3, 4]).unwrap();
        assert_eq!(
            spec,
            CallSpec::invoke(CallTarget::This, EffectMode::Edit, [1, 2, 3, 4])
        );

        // View effect bit (0b1000) + Ext target tag (4) with lib idx 7.
        let spec = decode_user_call_site(Bytecode::CALL, &[0x0c, 0x07, 1, 2, 3, 4]).unwrap();
        assert_eq!(
            spec,
            CallSpec::invoke(CallTarget::Ext(7), EffectMode::View, [1, 2, 3, 4])
        );

        // Reserved high bits reject.
        assert_eq!(
            decode_user_call_site(Bytecode::CALL, &[0x20, 0x00, 1, 2, 3, 4])
                .unwrap_err()
                .0,
            ItrErrCode::CallInvalid
        );

        // CODE_CALL splice: lib idx + sign.
        let spec = decode_user_call_site(Bytecode::CODE_CALL, &[3, 9, 9, 9, 9]).unwrap();
        assert_eq!(spec, CallSpec::splice(3, [9, 9, 9, 9]));

        // CALLTHIS shortcut body is the bare 4-byte sign.
        let spec = decode_user_call_site(Bytecode::CALLTHIS, &[1, 2, 3, 4]).unwrap();
        assert_eq!(
            spec,
            CallSpec::invoke(CallTarget::This, EffectMode::Edit, [1, 2, 3, 4])
        );

        // Wrong widths reject.
        assert!(decode_user_call_site(Bytecode::CALLTHIS, &[1, 2, 3]).is_err());
        assert!(decode_user_call_site(Bytecode::CALL, &[1, 2, 3, 4, 5]).is_err());
    }

    /// calc_func_sign matches the old derivation (sha3 first 4 bytes).
    #[test]
    fn func_sign_derivation() {
        let s = calc_func_sign("open");
        let full = sys::calculate_hash(b"open");
        assert_eq!(s, [full[0], full[1], full[2], full[3]]);
        assert_eq!(FN_SIGN_WIDTH, 4);
        assert!(checked_func_sign(&[0; 4]).is_ok());
        assert!(checked_func_sign(&[0; 3]).is_err());
    }
}
