//! The old-VM bytecode table, ported verbatim from `old/vm/src/rt/bytecode.rs`.
//!
//! Variant names and opcode bytes are consensus wire naming: mainnet deployed
//! code (the nine P2SH lockboxes at heights 768358..784301 pinned in the old
//! tree's tests) was validated by the live network under exactly this map.
//! Reserved slots stay invalid; renaming or renumbering anything here forks
//! mainnet replay.

use super::error::{ItrErr, ItrErrCode, VmrtRes};

/// One bytecode with its metadata (param bytes, stack input/output, mnemonic).
#[derive(Default, Debug, Copy, Clone)]
pub struct BytecodeMetadata {
    pub valid: bool,
    pub param: u8,
    pub input: u8,
    pub output: u8,
    pub intro: &'static str,
}

#[repr(u8)]
#[allow(non_camel_case_types)]
#[derive(Default, PartialEq, Debug, Clone, Copy)]
pub enum Bytecode {
    // row 0: protocol-family window, opcode == action family byte
    #[default]
    ACTION = 0x00,
    ____________01 = 0x01,
    ____________02 = 0x02,
    ____________03 = 0x03,
    ____________04 = 0x04,
    ____________05 = 0x05,
    ACTVIEW = 0x06,
    ACTENV = 0x07,
    NTENV = 0x08,
    NTCTL = 0x09,
    NTFUNC = 0x0a,
    ____________0b = 0x0b,
    ____________0c = 0x0c,
    ____________0d = 0x0d,
    ____________0e = 0x0e,
    ____________0f = 0x0f,

    // row 1: code-call family (0x12..=0x1c)
    ____________10 = 0x10,
    ____________11 = 0x11, // permanently retired, stays invalid forever
    CODE_CALL = 0x12,
    CALL = 0x13,
    CALLEXT = 0x14,
    CALLEXTVIEW = 0x15,
    CALLUSEVIEW = 0x16,
    CALLUSEPURE = 0x17,
    CALLTHIS = 0x18,
    CALLSELF = 0x19,
    CALLSUPER = 0x1a,
    CALLSELFVIEW = 0x1b,
    CALLSELFPURE = 0x1c,
    ____________1d = 0x1d,
    ____________1e = 0x1e,
    ____________1f = 0x1f,

    // row 2: push immediates
    PU8 = 0x20,
    PU16 = 0x21,
    PBUF = 0x22,
    PBUFL = 0x23,
    P0 = 0x24,
    P1 = 0x25,
    P2 = 0x26,
    P3 = 0x27,
    PNIL = 0x28,
    PNBUF = 0x29,
    PTRUE = 0x2a,
    PFALSE = 0x2b,
    ____________2c = 0x2c,
    ____________2d = 0x2d,
    ____________2e = 0x2e,
    ____________2f = 0x2f,

    // row 3: cast 0x30-0x37 / type 0x38-0x3C
    CU8 = 0x30,
    CU16 = 0x31,
    CU32 = 0x32,
    CU64 = 0x33,
    CU128 = 0x34,
    ____________35 = 0x35,
    CBYTES = 0x36,
    CTO = 0x37,
    TNIL = 0x38,
    TLIST = 0x39,
    TMAP = 0x3a,
    TIS = 0x3b,
    TID = 0x3c,
    ____________3d = 0x3d,
    ____________3e = 0x3e,
    ____________3f = 0x3f,

    // row 4: stack 0x40-0x47 / bytes+buffer 0x48-0x4F
    DUP = 0x40,
    DUPN = 0x41,
    POP = 0x42,
    POPN = 0x43,
    ROLL0 = 0x44,
    ROLL = 0x45,
    SWAP = 0x46,
    REV = 0x47,
    CAT = 0x48,
    JOIN = 0x49,
    BYTE = 0x4a,
    CUT = 0x4b,
    LEFT = 0x4c,
    RIGHT = 0x4d,
    LDROP = 0x4e,
    RDROP = 0x4f,

    // row 5: overflow 0x50-0x51 / bytes write 0x52 / compo 0x58-0x5F
    SIZE = 0x50,
    CHOOSE = 0x51,
    BUFSET = 0x52,
    ____________53 = 0x53,
    ____________54 = 0x54,
    ____________55 = 0x55,
    ____________56 = 0x56,
    ____________57 = 0x57,
    NEWLIST = 0x58,
    NEWMAP = 0x59,
    PACKLIST = 0x5a,
    PACKMAP = 0x5b,
    INSERT = 0x5c,
    REMOVE = 0x5d,
    CLEAR = 0x5e,
    MERGE = 0x5f,

    // row 6: compo read / transform
    LENGTH = 0x60,
    HASKEY = 0x61,
    ITEMGET = 0x62,
    KEYS = 0x63,
    VALUES = 0x64,
    TAKEFIRST = 0x65,
    TAKELAST = 0x66,
    APPEND = 0x67,
    CLONE = 0x68,
    UNPACK = 0x69,
    PACKTUPLE = 0x6a,
    TUPLE2LIST = 0x6b,
    ITEMSET = 0x6c,
    ITEMCAT = 0x6d,
    ____________6e = 0x6e,
    ____________6f = 0x6f,

    // row 7: global/memory 0x70-0x76 + locals 0x79-0x7F
    GPUT = 0x70,
    GGET = 0x71,
    MPUT = 0x72,
    MGET = 0x73,
    MONCE = 0x74,
    MTAKE = 0x75,
    MPATCH = 0x76,
    ____________77 = 0x77,
    ____________78 = 0x78,
    XLG = 0x79,
    XOP = 0x7a,
    GET = 0x7b,
    PUT = 0x7c,
    GETX = 0x7d,
    PUTX = 0x7e,
    ALLOC = 0x7f,

    // row 8: locals 0x80-0x83 / free 0x84-0x88 / heap 0x89-0x8F
    GET0 = 0x80,
    GET1 = 0x81,
    GET2 = 0x82,
    GET3 = 0x83,
    ____________84 = 0x84,
    ____________85 = 0x85,
    ____________86 = 0x86,
    ____________87 = 0x87,
    ____________88 = 0x88,
    HREADUL = 0x89,
    HREADU = 0x8a,
    HWRITEXL = 0x8b,
    HWRITEX = 0x8c,
    HREAD = 0x8d,
    HWRITE = 0x8e,
    HGROW = 0x8f,

    // row 9: log 0x90-0x93 / status 0x96-0x97 / storage 0x98-0x9F
    LOG1 = 0x90,
    LOG2 = 0x91,
    LOG3 = 0x92,
    LOG4 = 0x93,
    ____________94 = 0x94,
    ____________95 = 0x95,
    SPUT = 0x96,
    SGET = 0x97,
    SSTAT = 0x98,
    SLOAD = 0x99,
    SPATCH = 0x9a,
    SEDIT = 0x9b,
    SDEL = 0x9c,
    SNEW = 0x9d,
    SRECV = 0x9e,
    SRENT = 0x9f,

    // row A: logic+compare 0xA0-0xA8 / bit 0xAB-0xAF
    AND = 0xa0,
    OR = 0xa1,
    EQ = 0xa2,
    NEQ = 0xa3,
    LT = 0xa4,
    GT = 0xa5,
    LE = 0xa6,
    GE = 0xa7,
    NOT = 0xa8,
    ____________a9 = 0xa9,
    ____________aa = 0xaa,
    BSHR = 0xab,
    BSHL = 0xac,
    BXOR = 0xad,
    BOR = 0xae,
    BAND = 0xaf,

    // row B: scalar arithmetic 0xB0-0xBD
    ADD = 0xb0,
    SUB = 0xb1,
    MUL = 0xb2,
    DIV = 0xb3,
    MOD = 0xb4,
    POW = 0xb5,
    SQRT = 0xb6,
    SQRTUP = 0xb7,
    MAX = 0xb8,
    MIN = 0xb9,
    CLAMP = 0xba,
    ABSDIFF = 0xbb,
    INC = 0xbc,
    DEC = 0xbd,
    ____________be = 0xbe,
    ____________bf = 0xbf,

    // row C: multi-operand arithmetic 0xC0-0xC7 / finance 0xCA-0xCF
    ADDMOD = 0xc0,
    MULMOD = 0xc1,
    MULADD = 0xc2,
    MULSUB = 0xc3,
    DIVUP = 0xc4,
    DIVEXACT = 0xc5,
    MULDIV = 0xc6,
    MULDIVUP = 0xc7,
    ____________c8 = 0xc8,
    ____________c9 = 0xc9,
    FINPOW3 = 0xca,
    FINP4 = 0xcb,
    FINP3 = 0xcc,
    FIN4 = 0xcd,
    FIN3 = 0xce,
    FIN2 = 0xcf,

    // row D: reserved for future opcode families
    ____________d0 = 0xd0,
    ____________d1 = 0xd1,
    ____________d2 = 0xd2,
    ____________d3 = 0xd3,
    ____________d4 = 0xd4,
    ____________d5 = 0xd5,
    ____________d6 = 0xd6,
    ____________d7 = 0xd7,
    ____________d8 = 0xd8,
    ____________d9 = 0xd9,
    ____________da = 0xda,
    ____________db = 0xdb,
    ____________dc = 0xdc,
    ____________dd = 0xdd,
    ____________de = 0xde,
    ____________df = 0xdf,

    // row E: branch 0xE0-0xE6 / control+return 0xE7-0xEF
    JMPL = 0xe0,
    JMPS = 0xe1,
    JMPSL = 0xe2,
    BRL = 0xe3,
    BRS = 0xe4,
    BRSL = 0xe5,
    BRSLN = 0xe6,
    ____________e7 = 0xe7,
    ____________e8 = 0xe8,
    ____________e9 = 0xe9,
    REQ = 0xea,
    AST = 0xeb,
    ERR = 0xec,
    ABT = 0xed,
    RET = 0xee,
    END = 0xef,

    // row F: IR nodes (never in runtime bytecode) / gas+misc 0xFD-0xFF
    IRBYTECODE = 0xf0,
    IRLIST = 0xf1,
    IRBLOCK = 0xf2,
    IRBLOCKR = 0xf3,
    IRIF = 0xf4,
    IRIFR = 0xf5,
    IRWHILE = 0xf6,
    IRBREAK = 0xf7,
    IRCONTINUE = 0xf8,
    ____________f9 = 0xf9,
    ____________fa = 0xfa,
    ____________fb = 0xfb,
    ____________fc = 0xfc,
    BURN = 0xfd,
    NOP = 0xfe,
    NT = 0xff,
}

use Bytecode::*;

macro_rules! bytecode_metadata_define {
    ( $( $inst:ident : $p:expr, $i:expr, $o:expr , $s:ident)+ ) => {
        impl Bytecode {
            pub fn metadata(&self) -> BytecodeMetadata {
                match self {
                    $(
                    $inst => BytecodeMetadata { valid: true, param: $p, input: $i, output: $o, intro: stringify!($s)},
                    )+
                    _ => BytecodeMetadata::default(),
                }
            }

            pub fn try_from_u8(v: u8) -> VmrtRes<Self> {
                match v {
                    $(
                    x if x == $inst as u8 => Ok($inst),
                    )+
                    _ => Err(ItrErr::new(ItrErrCode::InstInvalid, &format!("bytecode 0x{:02x} is invalid", v))),
                }
            }
        }
    };
}

/* params, stack input, stack output */
bytecode_metadata_define! {
    ACTION     : 1, 1, 0,     action
    ACTVIEW    : 1, 1, 1,     actview
    ACTENV     : 1, 0, 1,     actenv
    NTENV      : 1, 0, 1,     native_env
    NTCTL      : 1, 1, 1,     native_ctl
    NTFUNC     : 1, 1, 1,     native_func

    CODE_CALL    : 1+4, 1, 0,   code_call
    CALL         :   6, 1, 1,   call
    CALLEXT      : 1+4, 1, 1,   callext
    CALLEXTVIEW  : 1+4, 1, 1,   callextview
    CALLUSEVIEW  : 1+4, 1, 1,   calluseview
    CALLUSEPURE  : 1+4, 1, 1,   callusepure
    CALLTHIS     :   4, 1, 1,   callthis
    CALLSELF     :   4, 1, 1,   callself
    CALLSUPER    :   4, 1, 1,   callsuper
    CALLSELFVIEW :   4, 1, 1,   callselfview
    CALLSELFPURE :   4, 1, 1,   callselfpure

    PU8        : 1, 0, 1,     push_u8
    PU16       : 2, 0, 1,     push_u16
    PBUF       : 1, 0, 1,     push_buf
    PBUFL      : 2, 0, 1,     push_buf_long
    P0         : 0, 0, 1,     push_0
    P1         : 0, 0, 1,     push_1
    P2         : 0, 0, 1,     push_2
    P3         : 0, 0, 1,     push_3
    PNBUF      : 0, 0, 1,     push_empty_buf
    PNIL       : 0, 0, 1,     push_nil
    PTRUE      : 0, 0, 1,     push_true
    PFALSE     : 0, 0, 1,     push_false

    CU8        : 0, 1, 1,     cast_u8
    CU16       : 0, 1, 1,     cast_u16
    CU32       : 0, 1, 1,     cast_u32
    CU64       : 0, 1, 1,     cast_u64
    CU128      : 0, 1, 1,     cast_u128
    CBYTES     : 0, 1, 1,     cast_bytes
    CTO        : 1, 1, 1,     cast_to
    TNIL       : 0, 1, 1,     type_is_nil
    TLIST      : 0, 1, 1,     type_is_list
    TMAP       : 0, 1, 1,     type_is_map
    TIS        : 1, 1, 1,     type_is
    TID        : 0, 1, 1,     type_id

    DUP        : 0, 0, 1,     dup
    DUPN       : 1, 0, 255,   dup_n
    POP        : 0, 255, 0,   pop
    POPN       : 1, 255, 0,   pop_n
    ROLL0      : 0, 0, 1,     roll_0
    ROLL       : 1, 0, 1,     roll
    SWAP       : 0, 2, 2,     swap
    REV        : 1, 255, 255, reverse
    CAT        : 0, 2, 1,     concat
    JOIN       : 1, 255, 1,   join
    BYTE       : 0, 2, 1,     byte
    CUT        : 0, 3, 1,     buf_cut
    LEFT       : 1, 1, 1,     buf_left
    RIGHT      : 1, 1, 1,     buf_right
    LDROP      : 1, 1, 1,     buf_left_drop
    RDROP      : 1, 1, 1,     buf_right_drop
    SIZE       : 0, 1, 1,     size
    CHOOSE     : 0, 3, 1,     choose
    BUFSET     : 0, 3, 1,     buf_set

    NEWLIST    : 0, 0, 1,     new_list
    NEWMAP     : 0, 0, 1,     new_map
    PACKLIST   : 0, 255, 1,   pack_list
    PACKMAP    : 0, 255, 1,   pack_map
    INSERT     : 0, 3, 1,     insert
    REMOVE     : 0, 2, 1,     remove
    CLEAR      : 0, 1, 1,     clear
    MERGE      : 0, 2, 1,     merge
    LENGTH     : 0, 1, 1,     length
    HASKEY     : 0, 2, 1,     has_key
    ITEMGET    : 0, 2, 1,     item_get
    KEYS       : 0, 1, 1,     keys
    VALUES     : 0, 1, 1,     values
    TAKEFIRST  : 0, 1, 1,     take_first
    TAKELAST   : 0, 1, 1,     take_last
    APPEND     : 0, 2, 1,     append
    CLONE      : 0, 1, 1,     clone
    PACKTUPLE  : 0, 255, 1,   pack_tuple
    TUPLE2LIST : 0, 1, 1,     tuple_to_list
    ITEMSET    : 0, 3, 1,     item_set
    ITEMCAT    : 0, 1, 1,     item_concat
    UNPACK     : 0, 2, 0,     unpack

    XLG        : 1, 1, 1,     local_logic
    XOP        : 1, 1, 0,     local_operand
    GET        : 1, 0, 1,     local
    PUT        : 1, 1, 0,     local_put
    GETX       : 0, 1, 1,     local_x
    PUTX       : 0, 2, 0,     local_x_put
    ALLOC      : 1, 0, 0,     local_alloc
    GET0       : 0, 0, 1,     local_0
    GET1       : 0, 0, 1,     local_1
    GET2       : 0, 0, 1,     local_2
    GET3       : 0, 0, 1,     local_3

    LOG1       : 0, 2, 0,     log_1
    LOG2       : 0, 3, 0,     log_2
    LOG3       : 0, 4, 0,     log_3
    LOG4       : 0, 5, 0,     log_4

    HREADUL    : 2, 0, 1,     heap_read_uint_long
    HREADU     : 1, 0, 1,     heap_read_uint
    HWRITEXL   : 2, 1, 0,     heap_write_xl
    HWRITEX    : 1, 1, 0,     heap_write_x
    HREAD      : 0, 2, 1,     heap_read
    HWRITE     : 0, 2, 0,     heap_write
    HGROW      : 1, 0, 0,     heap_grow

    GPUT       : 0, 2, 0,     global_put
    GGET       : 0, 1, 1,     global_get
    MPUT       : 0, 2, 0,     memory_put
    MGET       : 0, 1, 1,     memory_get
    MONCE      : 0, 2, 0,     memory_once
    MTAKE      : 0, 1, 1,     memory_take
    MPATCH     : 0, 3, 1,     memory_patch
    SPUT       : 0, 2, 0,     status_put
    SGET       : 0, 1, 1,     status_get

    SSTAT      : 0, 1, 1,     storage_stat
    SLOAD      : 0, 1, 1,     storage_load
    SPATCH     : 0, 3, 1,     storage_patch
    SEDIT      : 0, 2, 0,     storage_edit
    SDEL       : 0, 1, 0,     storage_del
    SNEW       : 0, 3, 0,     storage_new
    SRECV      : 0, 2, 0,     storage_recv
    SRENT      : 0, 2, 0,     storage_rent

    AND        : 0, 2, 1,     and
    OR         : 0, 2, 1,     or
    EQ         : 0, 2, 1,     equal
    NEQ        : 0, 2, 1,     not_equal
    LT         : 0, 2, 1,     less_than
    GT         : 0, 2, 1,     greater_than
    LE         : 0, 2, 1,     less_equal
    GE         : 0, 2, 1,     greater_equal
    NOT        : 0, 1, 1,     not

    BSHR       : 0, 2, 1,     bit_shr
    BSHL       : 0, 2, 1,     bit_shl
    BXOR       : 0, 2, 1,     bit_xor
    BOR        : 0, 2, 1,     bit_or
    BAND       : 0, 2, 1,     bit_and

    ADD        : 0, 2, 1,     add
    SUB        : 0, 2, 1,     sub
    MUL        : 0, 2, 1,     mul
    DIV        : 0, 2, 1,     div
    DIVUP      : 0, 2, 1,     div_up
    DIVEXACT   : 0, 2, 1,     div_exact_op
    MOD        : 0, 2, 1,     mod
    POW        : 0, 2, 1,     pow
    SQRT       : 0, 1, 1,     sqrt
    SQRTUP     : 0, 1, 1,     sqrt_up
    MAX        : 0, 2, 1,     max
    MIN        : 0, 2, 1,     min
    CLAMP      : 0, 3, 1,     clamp
    ABSDIFF    : 0, 2, 1,     abs_diff
    INC        : 1, 1, 1,     increase
    DEC        : 1, 1, 1,     decrease

    ADDMOD     : 0, 3, 1,     add_mod
    MULMOD     : 0, 3, 1,     mul_mod
    MULADD     : 0, 3, 1,     mul_add
    MULSUB     : 0, 3, 1,     mul_sub
    MULDIV     : 0, 3, 1,     mul_div
    MULDIVUP   : 0, 3, 1,     mul_div_up

    FIN2       : 1, 2, 1,     fin_2
    FIN3       : 1, 3, 1,     fin_3
    FIN4       : 1, 4, 1,     fin_4
    FINP3      : 1, 3, 1,     fin_p3
    FINP4      : 1, 4, 1,     fin_p4
    FINPOW3    : 1, 3, 1,     fin_pow3

    JMPL       : 2, 0, 0,     jump_long
    JMPS       : 1, 0, 0,     jump_offset
    JMPSL      : 2, 0, 0,     jump_offset_long
    BRL        : 2, 1, 0,     branch_long
    BRS        : 1, 1, 0,     branch_offset
    BRSL       : 2, 1, 0,     branch_offset_long
    BRSLN      : 2, 1, 0,     branch_offset_long_not

    RET        : 0, 1, 0,     return
    END        : 0, 0, 0,     end
    AST        : 0, 1, 0,     assert
    ERR        : 0, 1, 0,     throw
    ABT        : 0, 0, 0,     abort
    REQ        : 0, 2, 0,     require

    IRBYTECODE : 2, 255, 0,   ir_bytecode
    IRLIST     : 2, 255, 1,   ir_list
    IRBLOCK    : 2, 255, 0,   ir_block
    IRBLOCKR   : 2, 255, 1,   ir_block_expr
    IRIF       : 0, 3, 0,     ir_if
    IRIFR      : 0, 3, 1,     ir_if_expr
    IRWHILE    : 0, 2, 0,     ir_while
    IRBREAK    : 0, 0, 0,     ir_break
    IRCONTINUE : 0, 0, 0,     ir_continue

    BURN       : 2, 0, 0,     gas_burn
    NOP        : 0, 0, 0,     nop
    NT         : 0, 0, 0,     never_touch
}

impl Bytecode {
    /// Whether the opcode belongs to the user-call family (0x12..=0x1c).
    pub fn is_user_call_inst(self) -> bool {
        (self as u8) >= Bytecode::CODE_CALL as u8 && (self as u8) <= Bytecode::CALLSELFPURE as u8
    }

    /// Whether the opcode belongs to the FIN family (0xca..=0xcf).
    pub fn is_fin_family(self) -> bool {
        (self as u8) >= Bytecode::FINPOW3 as u8 && (self as u8) <= Bytecode::FIN2 as u8
    }

    /// The IR node opcodes (f0..f8): never valid in runtime bytecode.
    pub fn is_ir_node(self) -> bool {
        (self as u8) >= Bytecode::IRBYTECODE as u8 && (self as u8) <= Bytecode::IRCONTINUE as u8
    }

    /// Byte length of the instruction starting at `codes[pc]`, including the
    /// opcode byte and all immediate bytes. `PBUF`/`PBUFL` carry a length
    /// prefix inside their parameter area, so the plain `metadata().param`
    /// is not the whole story (this is the desync the old tree's lockbox
    /// test guards against). Returns `None` on truncation.
    pub fn inst_len_at(codes: &[u8], pc: usize) -> Option<usize> {
        let inst = Bytecode::try_from_u8(codes.get(pc).copied()?).ok()?;
        let meta = inst.metadata();
        // PBUF/PBUFL: the metadata `param` bytes are a length prefix whose
        // value counts payload bytes, so the total is `1 + param + len`.
        // Every other instruction is exactly `1 + param` bytes.
        let total = match inst {
            Bytecode::PBUF => {
                let len = *codes.get(pc + 1)? as usize;
                2usize.saturating_add(len)
            }
            Bytecode::PBUFL => {
                let len = u16::from_be_bytes([*codes.get(pc + 1)?, *codes.get(pc + 2)?]) as usize;
                3usize.saturating_add(len)
            }
            _ => 1usize.saturating_add(meta.param as usize),
        };
        if pc + total > codes.len() {
            None
        } else {
            Some(total)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mainnet P2SH lockboxes (old/vm/src/rt/bytecode.rs
    /// `onchain_p2sh_lockboxes_keep_their_deployed_encoding`): the bytecode
    /// map must decode these exact bytes to the same instruction sequence.
    #[test]
    fn onchain_p2sh_lockboxes_keep_their_deployed_encoding() {
        const LOCKBOXES: &[&str] = &[
            "7f0107027c00070122030bba7c32a7e5001f80221500b11f3f59601a0da2e0c471e460fb03bf156f46f33709a2ebe2001c8022150039e26861b8743434b95a1af10cb7051a429a9ce73709a2eb24ee",
        ];
        const EXPECTED: &[&str] = &[
            "ALLOC", "ACTENV", "PUT", "ACTENV", "PBUF", "CU32", "GE", "BRSL", "GET0", "PBUF",
            "CTO", "EQ", "AST", "JMPSL", "GET0", "PBUF", "CTO", "EQ", "AST", "P0", "RET",
        ];
        for hex_lockbox in LOCKBOXES {
            let codes = decode_hex(hex_lockbox);
            let mut got = Vec::new();
            let mut pc = 0usize;
            while pc < codes.len() {
                let inst = Bytecode::try_from_u8(codes[pc])
                    .unwrap_or_else(|e| panic!("0x{:02x} is not an opcode: {}", codes[pc], e));
                got.push(format!("{:?}", inst));
                let len = Bytecode::inst_len_at(&codes, pc).expect("stream ends on a boundary");
                pc += len;
            }
            assert_eq!(pc, codes.len());
            assert_eq!(codes.len(), 79);
            assert_eq!(got, EXPECTED);
        }
    }

    /// Reserved and free bytes stay invalid; the named set round-trips and
    /// the family range helpers agree with the old tree.
    #[test]
    fn reserved_slots_are_invalid_and_named_slots_round_trip() {
        let mut named = 0usize;
        for op in 0u8..=255 {
            match Bytecode::try_from_u8(op) {
                Ok(inst) => {
                    named += 1;
                    assert_eq!(inst as u8, op);
                    assert!(inst.metadata().valid);
                }
                Err(e) => assert_eq!(e.0, ItrErrCode::InstInvalid),
            }
        }
        assert_eq!(named, 188, "184 existing opcodes + MPATCH + ITEMSET/BUFSET/ITEMCAT");
        for op in [0x01u8, 0x04, 0x05, 0x10, 0x11, 0x77, 0x84, 0x85, 0x86, 0x87, 0x88, 0xbe, 0xc8, 0xd0, 0xdf] {
            assert!(Bytecode::try_from_u8(op).is_err(), "0x{op:02x} must stay free/reserved");
        }
        assert!(Bytecode::CODE_CALL.is_user_call_inst());
        assert!(Bytecode::CALLSELFPURE.is_user_call_inst());
        assert!(!Bytecode::CALL.is_fin_family());
        assert!(Bytecode::FIN2.is_fin_family());
        assert!(Bytecode::FINPOW3.is_fin_family());
        assert!(Bytecode::IRBYTECODE.is_ir_node());
        assert!(Bytecode::IRCONTINUE.is_ir_node());
        assert!(!Bytecode::NOP.is_ir_node());
    }

    /// Gas-table spot checks ported from the old tree (MPATCH tier).
    #[test]
    fn mpatch_metadata_gas() {
        let meta = Bytecode::MPATCH.metadata();
        assert!(meta.valid);
        assert_eq!((meta.param, meta.input, meta.output), (0, 3, 1));
        assert_eq!(meta.intro, "memory_patch");
        let spatch = Bytecode::SPATCH.metadata();
        assert_eq!(
            (meta.param, meta.input, meta.output),
            (spatch.param, spatch.input, spatch.output)
        );
        let gst = crate::rt::GasTable::new(0);
        assert_eq!(gst.gas(Bytecode::MPATCH as u8), 12);
        assert!(gst.gas(Bytecode::MPATCH as u8) >= gst.gas(Bytecode::MPUT as u8));
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
