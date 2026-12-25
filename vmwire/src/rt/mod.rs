//! `rt`: the old-VM consensus wire layer, ported from `old/vm/src/rt` +
//! `old/vm/src/value` + `old/vm/src/contract` codecs.
//!
//! Scope of this port: everything mainnet block replay needs BEFORE and
//! AROUND execution — the bytecode table and stream decode, the storage
//! value codec, the code packaging (`CodeStuff`/`CodeConf`), the contract
//! object wire (`ContractSto`/`ContractEdit`), address derivation, the
//! space caps, the gas table, the bytecode verifier, and the RV64IM calc
//! engine (`rt::calc`). The fitshc/lang/ir compiler stack is not ported.

pub mod bytecode;
pub mod calc;
pub mod callsite;
pub mod cap;
pub mod code;
pub mod contract;
pub mod error;
pub mod exec;
pub mod func_argv;
pub mod gas;
pub mod ir;
pub mod p2sh;
pub mod value;
pub mod verify;

pub use bytecode::{Bytecode, BytecodeMetadata};
pub use callsite::{
    calc_func_sign, checked_func_sign, decode_user_call_site, CallSpec, CallTarget, EffectMode,
    FnSign, FN_SIGN_WIDTH,
};
pub use cap::{NativeFnEnv, SpaceCap, CALL_DATA_MAX};
pub use code::{ByteView, CodeConf, CodePkg, CodeStuff, CodeType};
pub use contract::{
    code_conf_bytecode, convert_and_check, fn_conf_is_external, load_contract, lookup_abst,
    lookup_user, AbstCall, ContractAbstCall, ContractAddrListW1, ContractAddrReplaceAt,
    ContractAddrReplaceAtList, ContractAbstCallList, ContractCalcFunc, ContractCalcFuncList,
    ContractEdit, ContractEdition, ContractMeta, ContractObj, ContractSto, ContractUserFunc,
    ContractUserFuncList, FnObj, FN_CONF_EXTERNAL,
};
pub use error::{ItrErr, ItrErrCode, VmrtErr, VmrtRes};
pub use exec::{BoundIntentId, EntryKind, ExecCtx, FrameBindings, IntentScope};
pub use crate::{itr_err_code, itr_err_fmt};
pub use func_argv::{FuncArgvTypes, MAX_FUNC_PARAM_LEN};
pub use gas::GasTable;
pub use ir::{
    convert_ir_to_bytecode, convert_ir_to_runtime_bytecode, runtime_irs_to_exec_bytecodes,
    verify_ir_runtime_safe_bytecodes,
};
pub mod fin;
pub mod native;
pub mod packed_argv;
pub mod xop;
pub use fin::{
    fin_family_argc, fin_spec_lookup, fin_specs, is_fin_family, verify_fin_runtime_supported,
    FinKernel, FinRoundPolicy, FinSpec,
};
pub use native::{NativeArgvPack, NativeCtl, NativeEnv, NativeFunc};
pub use xop::{decode_local_logic_mark, decode_local_operand_mark, LxLg, LxOp};
pub use packed_argv::{packed_item_count, packed_payload_bytes};
pub use p2sh::{calc_scriptmh_from_lockbox, create_scriptmh_addr, parse_p2sh_entry_payload, MerkelStuffs, PosiHash, ScriptmhCalc};
pub use value::{
    bytes_try_to_readable_string, decode_canonical_bool_byte, encode_canonical_bool_byte,
    fit_be_bytes, parse_cto_target_ty_param, parse_value_ty_param, trim_leading_zero_bytes,
    uint_key_bytes, value_content_eq, CompoItem, CompoInner, ContractAddress, HandleItem, IntentId,
    TupleItem, Value, ValueKey, ValueTy,
};

/// Old `REF_DUP_SIZE`: accounting size of a reference-typed value.
pub const REF_DUP_SIZE: usize = 8;
