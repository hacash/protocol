//! Old-VM runtime error codes, ported verbatim from `old/vm/src/rt/error.rs`.
//!
//! The numeric codes are consensus-visible classification (diag, revert vs
//! fault); they ride inside [`sys::Error::code`] where the boundary subset
//! defines them and inside the message text otherwise. Only three codes map
//! to a special [`sys::ErrorKind`]: `ActCallRevert` is the one revert class,
//! `StateReadFailed` / `StateDecodeFailed` are the fatal storage classes.

use sys::Error;

/// Old VM `ItrErrCode`: same variant names and numeric values as
/// `old/vm/src/rt/error.rs` so classification survives the port unchanged.
#[repr(u8)]
#[derive(Default, Debug, PartialEq, Eq, Clone, Copy)]
#[allow(non_camel_case_types)]
pub enum ItrErrCode {
    ContractError = 1,
    NotFindContract = 2,
    AbstTypeError = 3,
    CodeTypeError = 4,
    InheritError = 5,
    LibraryError = 6,
    CompileError = 7,
    ContractAddrErr = 8,
    ContractUpgradeErr = 9,

    CodeError = 11,
    CodeTooLong = 12,
    CodeOverflow = 13,
    CodeEmpty = 14,
    CodeNotWithEnd = 15,
    JumpOverflow = 16,
    JumpInDataSeg = 17,

    IRNodeOverDepth = 20,

    InstInvalid = 21,
    InstDisabled = 22,
    ActDisabled = 23,
    InstNeverTouch = 24,
    InstParamsErr = 25,

    OutOfGas = 31,
    OutOfStack = 32,
    OutOfLocal = 33,
    OutOfHeap = 34,
    OutOfMemory = 35,
    OutOfGlobal = 36,
    OutOfCallDepth = 37,
    OutOfLoadContract = 38,
    OutOfValueSize = 39,
    OutOfCompoLen = 40,

    GasError = 41,
    StackError = 42,
    LocalError = 43,
    HeapError = 44,
    MemoryError = 45,
    GlobalError = 46,
    StorageError = 47,
    OutOfLogSize = 48,
    LogError = 49,

    CallNotExist = 51,
    CallLibIdxOverflow = 52,
    CallInvalid = 53,
    CallExitInvalid = 54,
    CallInAbst = 56,
    CallOtherInMain = 57,
    CallLocInView = 58,
    CallInPure = 59,
    CallOtherInP2sh = 60,
    CallNoReturn = 61,
    CallNotExternal = 62,
    CallArgvTypeFail = 63,

    CastFail = 71,
    CastParamFail = 72,
    CastBeKeyFail = 73,
    CastBeUintFail = 74,
    CastBeBytesFail = 75,
    CastBeValueFail = 76,
    CastBeFnArgvFail = 77,
    CastBeCallDataFail = 78,
    CastBeFnRetvFail = 79,

    CompoOpInvalid = 80,
    CompoOpOverflow = 81,
    CompoToSerialize = 82,
    CompoOpNotMatch = 83,
    CompoPackError = 84,
    CompoNoFindItem = 85,

    Arithmetic = 90,
    BytesHandle = 91,
    NativeFuncError = 92,
    NativeEnvError = 93,
    NativeCtlError = 94,
    ActCallError = 95,
    ActCallRevert = 96,
    ItemNoSize = 97,

    StorageKeyInvalid = 101,
    StorageKeyNotFind = 102,
    StorageExpired = 103,
    StorageNotExpired = 104,
    StoragePeriodErr = 105,
    StorageValSizeErr = 106,
    StorageRestoreNotMatch = 107,
    StorageNotActive = 108,
    StorageKeyExists = 109,
    StorageNilNotAllowed = 110,
    StoragePatchExpected = 111,
    StoragePatchInvalid = 112,

    MemoryKeyExists = 131,

    /// `require <errorValue>, <condition>` with a failing condition.
    UserAbort = 150,
    /// User `throw`.
    ThrowAbort = 151,
    DeferredError = 152,
    IntentError = 153,
    ExecutionDeadline = 154,
    /// Calc kernel trap (bad memory access, unknown ecall, output overflow).
    CalcTrap = 155,
    CalcEngineMismatch = 156,

    /// Canonical state backend read failure: fatal, never downgraded.
    StateReadFailed = 161,
    /// Persisted state decode failure: fatal, never downgraded.
    StateDecodeFailed = 162,

    #[default]
    NeverError = 255,
}

impl ItrErrCode {
    /// The `sys::Error::code` boundary value where one is defined.
    pub fn sys_code(self) -> u8 {
        match self {
            ItrErrCode::ActCallRevert => sys::itr::ACT_CALL_REVERT,
            ItrErrCode::UserAbort => sys::itr::USER_ABORT,
            ItrErrCode::ThrowAbort => sys::itr::THROW_ABORT,
            ItrErrCode::CastBeValueFail => sys::itr::CAST_BE_VALUE_FAIL,
            ItrErrCode::ActCallError => sys::itr::ACT_CALL_ERROR,
            ItrErrCode::StateReadFailed => sys::itr::STATE_READ_FAILED,
            ItrErrCode::StateDecodeFailed => sys::itr::STATE_DECODE_FAILED,
            other => other as u8,
        }
    }
}

/// Old VM runtime error: code + message, mirroring `old/vm` `ItrErr`.
#[derive(Debug)]
pub struct ItrErr(pub ItrErrCode, pub String);

impl std::fmt::Display for ItrErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}({}): {}", self.0, self.0 as u8, self.1)
    }
}

impl ItrErr {
    pub fn new(n: ItrErrCode, tip: &str) -> ItrErr {
        ItrErr(n, tip.to_owned())
    }

    pub fn code(n: ItrErrCode) -> ItrErr {
        ItrErr(n, String::new())
    }
}

impl From<ItrErr> for Error {
    fn from(e: ItrErr) -> Error {
        let origin = match e.0 {
            ItrErrCode::StateReadFailed | ItrErrCode::StateDecodeFailed => sys::origin::STORAGE_READ,
            _ => sys::origin::VM_OTHER,
        };
        Error::from_itr(e.0.sys_code(), origin, format!("{e:?}"))
    }
}

/// Old VM runtime result.
pub type VmrtRes<T> = Result<T, ItrErr>;
/// Old VM runtime unit result.
pub type VmrtErr = Result<(), ItrErr>;

/// `itr_err_code!` port: an error with no message body.
#[macro_export]
macro_rules! itr_err_code {
    ($code: expr) => {
        Err($crate::rt::ItrErr($code, String::new()))
    };
}

/// `itr_err_fmt!` port: a formatted message body.
#[macro_export]
macro_rules! itr_err_fmt {
    ($code: expr, $($v: expr),+) => {
        Err($crate::rt::ItrErr::new($code, &format!($($v),+)))
    };
}

pub use itr_err_code;
pub use itr_err_fmt;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_rt_errors_with_the_original_codes_and_origins() {
        for (code, origin, revert, fatal) in [
            (ItrErrCode::ActCallRevert, sys::origin::VM_OTHER, true, false),
            (ItrErrCode::ThrowAbort, sys::origin::VM_OTHER, false, false),
            (ItrErrCode::StateReadFailed, sys::origin::STORAGE_READ, false, true),
            (ItrErrCode::StateDecodeFailed, sys::origin::STORAGE_READ, false, true),
        ] {
            let error = Error::from(ItrErr::new(code, "test"));
            assert_eq!(error.code, code.sys_code());
            assert_eq!(error.origin, origin);
            assert_eq!(error.is_revert(), revert);
            assert_eq!(error.is_fatal(), fatal);
            assert!(error.value.is_none());
        }
    }
}
