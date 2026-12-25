//! Non-consensus execution events and their block-local wire format.

use crate::action::{ResolvedTransfer, TransferAsset};
use crate::tx_view::LogEntry;
use field::{Address, Amount, Decode, Encode};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use sys::{Ret, codes, errc};

pub const GAS: u64 = 1 << 0;
pub const AST: u64 = 1 << 1;
pub const MAINCALL_RETURN: u64 = 1 << 2;
pub const TRANSFER: u64 = 1 << 3;
pub const CONTRACT_LOG: u64 = 1 << 4;
pub const TEX: u64 = 1 << 5;
pub const FEE: u64 = 1 << 6;
pub const GAS_FEE: u64 = 1 << 7;
pub const REWARD: u64 = 1 << 8;
pub const BURN: u64 = 1 << 9;
pub const BURN_FEE_CREDIT_KIND: u16 = 0xffff;
pub const BURN_REWARD_KIND: u16 = 0xfffe;
pub const BURN_LEGACY_FEE_KIND: u16 = 0xfffd;
pub const BURN_GAS_FEE_KIND: u16 = 0xfffc;
pub const DEFAULT_FEATURES: u64 = GAS | AST | MAINCALL_RETURN | TRANSFER | CONTRACT_LOG | TEX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TexValue {
    Asset(TransferAsset),
    DiamondCount(u32),
}

/// Transaction-local events, emitted in execution order. An action path
/// starts with its transaction action index and continues with AST child
/// indexes. An IF uses indexes 0 (condition), 1 (then), 2 (else).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub path: ActionPath,
    pub data: EventData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventData {
    AstSelect {
        count: u32,
        selected: Vec<u8>,
    },
    AstIf {
        condition: bool,
    },
    MainCallReturn {
        /// Actual main entry return encoded with the VM scalar value codec.
        value: Vec<u8>,
    },
    Transfer {
        transfer: ResolvedTransfer,
    },
    ContractLog(LogEntry),
    TexDirected {
        kind: u16,
        repeat: u32,
        cell: u32,
        from: Address,
        to: Address,
        asset: TransferAsset,
    },
    TexEscrow {
        kind: u16,
        repeat: u32,
        cell: u32,
        owner: Address,
        pay: bool,
        value: TexValue,
    },
    /// FIFO named-diamond settlement, including a self-delivery that
    /// satisfies the booking without moving ownership.
    TexDelivery {
        from: Address,
        to: Address,
        asset: TransferAsset,
    },
    Fee {
        payer: Address,
        paid: Amount,
        received: Amount,
    },
    GasFee {
        payer: Address,
        escrow: Amount,
        refund: Amount,
        burned: Amount,
    },
    Reward {
        receiver: Address,
        amount: Amount,
    },
    /// Actual destruction. Fee, transfer and issuance records also describe
    /// the associated flows; use this event for aggregate destruction totals.
    Burn {
        owner: Address,
        asset: TransferAsset,
        kind: u16,
    },
    FeeCredit {
        receiver: Address,
        amount: Amount,
    },
    Protocol {
        kind: u16,
        data: Vec<u8>,
    },
}

/// Paths of up to seven indexes are stored inline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPath(PathStorage);

#[derive(Clone, Debug, PartialEq, Eq)]
enum PathStorage {
    Inline { len: u8, indexes: [u32; 7] },
    Heap(Arc<[u32]>),
}

impl Default for ActionPath {
    fn default() -> Self {
        Self::from_slice(&[])
    }
}

impl ActionPath {
    pub fn from_slice(path: &[u32]) -> Self {
        if path.len() <= 7 {
            let mut indexes = [0; 7];
            indexes[..path.len()].copy_from_slice(path);
            Self(PathStorage::Inline {
                len: path.len() as u8,
                indexes,
            })
        } else {
            Self(PathStorage::Heap(path.into()))
        }
    }

    pub fn as_slice(&self) -> &[u32] {
        match &self.0 {
            PathStorage::Inline { len, indexes } => &indexes[..*len as usize],
            PathStorage::Heap(indexes) => indexes,
        }
    }
}

fn invalid(message: &str) -> sys::Error {
    errc(codes::INVALID_FORMAT, message)
}

/// Write a canonical unsigned LEB128 integer.
pub fn put_var(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Read a canonical unsigned LEB128 integer, rejecting overflow and overlong encodings.
pub fn get_var(input: &mut &[u8]) -> Ret<u64> {
    let mut value = 0;
    for i in 0..10 {
        let byte = get_u8(input)?;
        if i == 9 && byte > 1 {
            return Err(invalid("event variable integer overflow"));
        }
        value |= u64::from(byte & 127) << (i * 7);
        if byte & 128 == 0 {
            if i != 0 && byte == 0 {
                return Err(invalid("noncanonical event variable integer"));
            }
            return Ok(value);
        }
    }
    Err(invalid("event variable integer overflow"))
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Ret<&'a [u8]> {
    if length > input.len() {
        return Err(invalid("event length exceeds payload"));
    }
    let (bytes, rest) = input.split_at(length);
    *input = rest;
    Ok(bytes)
}

fn get_u8(input: &mut &[u8]) -> Ret<u8> {
    Ok(take(input, 1)?[0])
}

fn get_u16(input: &mut &[u8]) -> Ret<u16> {
    u16::try_from(get_var(input)?).map_err(|_| invalid("event u16 overflow"))
}

fn get_u32(input: &mut &[u8]) -> Ret<u32> {
    u32::try_from(get_var(input)?).map_err(|_| invalid("event u32 overflow"))
}

fn get_len(input: &mut &[u8]) -> Ret<usize> {
    usize::try_from(get_var(input)?).map_err(|_| invalid("event length overflow"))
}

fn get_bool(input: &mut &[u8]) -> Ret<bool> {
    match get_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid event boolean")),
    }
}

fn get_field<T: Decode>(input: &mut &[u8]) -> Ret<T> {
    let (value, used) = T::decode(input)?;
    take(input, used)?;
    Ok(value)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_var(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn get_bytes(input: &mut &[u8]) -> Ret<Vec<u8>> {
    let length = get_len(input)?;
    Ok(take(input, length)?.to_vec())
}

fn put_asset(out: &mut Vec<u8>, asset: &TransferAsset) {
    match asset {
        TransferAsset::Hac(value) => {
            out.push(1);
            value.encode_to(out);
        }
        TransferAsset::Sat(value) => {
            out.push(2);
            value.encode_to(out);
        }
        TransferAsset::Diamond(value) => {
            out.push(3);
            value.encode_to(out);
        }
        TransferAsset::Asset(value) => {
            out.push(4);
            value.encode_to(out);
        }
    }
}

fn get_asset(input: &mut &[u8]) -> Ret<TransferAsset> {
    match get_u8(input)? {
        1 => Ok(TransferAsset::Hac(get_field(input)?)),
        2 => Ok(TransferAsset::Sat(get_field(input)?)),
        3 => Ok(TransferAsset::Diamond(get_field(input)?)),
        4 => Ok(TransferAsset::Asset(get_field(input)?)),
        _ => Err(invalid("unknown transfer asset")),
    }
}

// Bound the amount copied by relative parent/sibling paths. Long paths
// can still be encoded absolutely or shared with the same-path mode.
const MAX_RELATIVE_PATH: usize = 65;

fn path_mode(path: &[u32], previous: &[u32]) -> u8 {
    if path.is_empty() {
        return 0;
    }
    if path == [0] {
        return 8;
    }
    if path == previous {
        return 9;
    }
    if previous.len() <= MAX_RELATIVE_PATH
        && previous.len() == path.len() + 1
        && previous.starts_with(path)
    {
        return 10;
    }
    if let (Some((last, prefix)), Some((prev_last, prev_prefix))) =
        (path.split_last(), previous.split_last())
    {
        if previous.len() <= MAX_RELATIVE_PATH
            && prefix == prev_prefix
            && prev_last.checked_add(1) == Some(*last)
        {
            return 11;
        }
    }
    if path.len() <= 7 && path.iter().all(|&index| index <= u8::MAX as u32) {
        return path.len() as u8;
    }
    15
}

fn put_path(out: &mut Vec<u8>, path: &[u32], mode: u8) {
    match mode {
        1..=7 => out.extend(path.iter().map(|&index| index as u8)),
        15 => {
            put_var(out, path.len() as u64);
            for &index in path {
                put_var(out, u64::from(index));
            }
        }
        _ => {}
    }
}

fn get_path(input: &mut &[u8], mode: u8, predecessor: Option<&ActionPath>) -> Ret<ActionPath> {
    let previous = predecessor.map_or(&[][..], ActionPath::as_slice);
    match mode {
        0 => Ok(ActionPath::default()),
        1..=7 => {
            let mut indexes = [0; 7];
            let length = mode as usize;
            for (index, &byte) in indexes.iter_mut().zip(take(input, length)?) {
                *index = u32::from(byte);
            }
            Ok(ActionPath::from_slice(&indexes[..length]))
        }
        8 => Ok(ActionPath::from_slice(&[0])),
        9 if !previous.is_empty() => Ok(predecessor.unwrap().clone()),
        10 if (2..=MAX_RELATIVE_PATH).contains(&previous.len()) => {
            Ok(ActionPath::from_slice(&previous[..previous.len() - 1]))
        }
        11 if (1..=MAX_RELATIVE_PATH).contains(&previous.len()) => {
            let mut path = ActionPath::from_slice(previous);
            let indexes = match &mut path.0 {
                PathStorage::Inline { len, indexes } => &mut indexes[..*len as usize],
                PathStorage::Heap(indexes) => Arc::make_mut(indexes),
            };
            let last = indexes.last_mut().unwrap();
            *last = last
                .checked_add(1)
                .ok_or_else(|| invalid("event sibling index overflow"))?;
            Ok(path)
        }
        15 => {
            let length = get_len(input)?;
            if length == 0 || length > input.len() {
                return Err(invalid("invalid event path length"));
            }
            if length <= 7 {
                let mut indexes = [0; 7];
                for index in &mut indexes[..length] {
                    *index = get_u32(input)?;
                }
                Ok(ActionPath::from_slice(&indexes[..length]))
            } else {
                let mut indexes = Vec::new();
                for _ in 0..length {
                    indexes.push(get_u32(input)?);
                }
                Ok(ActionPath(PathStorage::Heap(indexes.into())))
            }
        }
        _ => Err(invalid("invalid event path mode")),
    }
}

/// One encoder per block, with an address dictionary shared by its event lists.
#[derive(Default)]
pub struct EventEncoder {
    addresses: HashMap<Address, u64>,
}

impl EventEncoder {
    fn put_address(&mut self, out: &mut Vec<u8>, address: &Address) {
        if let Some(&index) = self.addresses.get(address) {
            put_var(out, index);
        } else {
            put_var(out, 0);
            address.encode_to(out);
            self.addresses
                .insert(*address, self.addresses.len() as u64 + 1);
        }
    }

    pub fn encode_events(&mut self, out: &mut Vec<u8>, events: &[Event]) {
        put_var(out, events.len() as u64);
        let mut previous = &[][..];
        for event in events {
            let path = event.path.as_slice();
            let mode = path_mode(path, previous);
            let tag = match &event.data {
                EventData::AstIf { condition: true } => 1,
                EventData::AstSelect { .. } => 2,
                EventData::AstIf { condition: false } => 3,
                EventData::MainCallReturn { .. } => 4,
                EventData::Transfer { .. } => 5,
                EventData::ContractLog(_) => 6,
                EventData::TexDirected { .. } => 7,
                EventData::TexEscrow { .. } => 8,
                EventData::TexDelivery { .. } => 9,
                EventData::Fee { .. } => 10,
                EventData::GasFee { .. } => 11,
                EventData::Reward { .. } => 12,
                EventData::Burn { .. } => 13,
                EventData::FeeCredit { .. } => 14,
                EventData::Protocol { .. } => 15,
            };
            out.push((mode << 4) | tag);
            put_path(out, path, mode);
            self.put_data(out, &event.data);
            previous = path;
        }
    }

    fn put_data(&mut self, out: &mut Vec<u8>, data: &EventData) {
        match data {
            EventData::AstSelect { count, selected } => {
                if *count < 255 {
                    out.push(*count as u8);
                } else {
                    out.push(255);
                    put_var(out, u64::from(*count - 255));
                }
                out.extend_from_slice(selected);
            }
            EventData::AstIf { .. } => {}
            EventData::MainCallReturn { value } => put_bytes(out, value),
            EventData::Transfer { transfer } => {
                self.put_address(out, &transfer.from);
                self.put_address(out, &transfer.to);
                put_asset(out, &transfer.asset);
                put_var(out, u64::from(transfer.action_kind));
            }
            EventData::ContractLog(log) => {
                if log.topic == "vm.log" {
                    put_var(out, 0);
                } else {
                    put_var(out, log.topic.len() as u64 + 1);
                    out.extend_from_slice(log.topic.as_bytes());
                }
                put_bytes(out, &log.data);
            }
            EventData::TexDirected {
                kind,
                repeat,
                cell,
                from,
                to,
                asset,
            } => {
                put_var(out, u64::from(*kind));
                put_var(out, u64::from(*repeat));
                put_var(out, u64::from(*cell));
                self.put_address(out, from);
                self.put_address(out, to);
                put_asset(out, asset);
            }
            EventData::TexEscrow {
                kind,
                repeat,
                cell,
                owner,
                pay,
                value,
            } => {
                put_var(out, u64::from(*kind));
                put_var(out, u64::from(*repeat));
                put_var(out, u64::from(*cell));
                self.put_address(out, owner);
                out.push(u8::from(*pay));
                match value {
                    TexValue::Asset(asset) => {
                        out.push(1);
                        put_asset(out, asset);
                    }
                    TexValue::DiamondCount(count) => {
                        out.push(2);
                        put_var(out, u64::from(*count));
                    }
                }
            }
            EventData::TexDelivery { from, to, asset } => {
                self.put_address(out, from);
                self.put_address(out, to);
                put_asset(out, asset);
            }
            EventData::Fee {
                payer,
                paid,
                received,
            } => {
                self.put_address(out, payer);
                paid.encode_to(out);
                out.push(u8::from(paid != received));
                if paid != received {
                    received.encode_to(out);
                }
            }
            EventData::GasFee {
                payer,
                escrow,
                refund,
                burned,
            } => {
                self.put_address(out, payer);
                escrow.encode_to(out);
                burned.encode_to(out);
                // Amount equality compares the exact representation, including unit.
                let derived = escrow
                    .sub_mode_u128(burned)
                    .is_ok_and(|value| value == *refund);
                out.push(u8::from(!derived));
                if !derived {
                    refund.encode_to(out);
                }
            }
            EventData::Reward { receiver, amount } | EventData::FeeCredit { receiver, amount } => {
                self.put_address(out, receiver);
                amount.encode_to(out);
            }
            EventData::Burn { owner, asset, kind } => {
                self.put_address(out, owner);
                put_asset(out, asset);
                put_var(out, u64::from(*kind));
            }
            EventData::Protocol { kind, data } => {
                put_var(out, u64::from(*kind));
                put_bytes(out, data);
            }
        }
    }
}

/// One decoder per block, with an address dictionary shared by its event lists.
#[derive(Default)]
pub struct EventDecoder {
    addresses: Vec<Address>,
    seen: HashSet<Address>,
}

impl EventDecoder {
    fn get_address(&mut self, input: &mut &[u8]) -> Ret<Address> {
        let index = get_var(input)?;
        if index == 0 {
            let address = get_field(input)?;
            if !self.seen.insert(address) {
                return Err(invalid("duplicate event address literal"));
            }
            self.addresses.push(address);
            return Ok(address);
        }
        let index =
            usize::try_from(index - 1).map_err(|_| invalid("event address index overflow"))?;
        self.addresses
            .get(index)
            .copied()
            .ok_or_else(|| invalid("unknown event address index"))
    }

    pub fn decode_events(&mut self, input: &mut &[u8]) -> Ret<Vec<Event>> {
        let count = get_len(input)?;
        if count > input.len() {
            return Err(invalid("event count exceeds payload"));
        }
        let mut events: Vec<Event> = Vec::new();
        for _ in 0..count {
            let header = get_u8(input)?;
            let previous = events.last().map(|event| &event.path);
            let path = get_path(input, header >> 4, previous)?;
            let data = self.get_data(input, header & 15)?;
            events.push(Event { path, data });
        }
        Ok(events)
    }

    fn get_data(&mut self, input: &mut &[u8], tag: u8) -> Ret<EventData> {
        Ok(match tag {
            1 | 3 => EventData::AstIf {
                condition: tag == 1,
            },
            2 => {
                let prefix = get_u8(input)?;
                let count = if prefix == 255 {
                    get_u32(input)?
                        .checked_add(255)
                        .ok_or_else(|| invalid("AST selection count overflow"))?
                } else {
                    u32::from(prefix)
                };
                let selected = take(input, (count as usize).div_ceil(8))?.to_vec();
                if count % 8 != 0 && selected.last().is_some_and(|last| last >> (count % 8) != 0) {
                    return Err(invalid("invalid AST selection bitmap"));
                }
                EventData::AstSelect { count, selected }
            }
            4 => EventData::MainCallReturn {
                value: get_bytes(input)?,
            },
            5 => EventData::Transfer {
                transfer: ResolvedTransfer {
                    from: self.get_address(input)?,
                    to: self.get_address(input)?,
                    asset: get_asset(input)?,
                    action_kind: get_u16(input)?,
                },
            },
            6 => {
                let length = get_len(input)?;
                let topic = if length == 0 {
                    "vm.log".to_owned()
                } else {
                    String::from_utf8(take(input, length - 1)?.to_vec())
                        .map_err(|_| invalid("invalid log topic UTF-8"))?
                };
                EventData::ContractLog(LogEntry {
                    topic,
                    data: get_bytes(input)?,
                })
            }
            7 => EventData::TexDirected {
                kind: get_u16(input)?,
                repeat: get_u32(input)?,
                cell: get_u32(input)?,
                from: self.get_address(input)?,
                to: self.get_address(input)?,
                asset: get_asset(input)?,
            },
            8 => EventData::TexEscrow {
                kind: get_u16(input)?,
                repeat: get_u32(input)?,
                cell: get_u32(input)?,
                owner: self.get_address(input)?,
                pay: get_bool(input)?,
                value: match get_u8(input)? {
                    1 => TexValue::Asset(get_asset(input)?),
                    2 => TexValue::DiamondCount(get_u32(input)?),
                    _ => return Err(invalid("unknown TEX value")),
                },
            },
            9 => EventData::TexDelivery {
                from: self.get_address(input)?,
                to: self.get_address(input)?,
                asset: get_asset(input)?,
            },
            10 => {
                let payer = self.get_address(input)?;
                let paid: Amount = get_field(input)?;
                let received = if get_bool(input)? {
                    get_field(input)?
                } else {
                    paid.clone()
                };
                EventData::Fee {
                    payer,
                    paid,
                    received,
                }
            }
            11 => {
                let payer = self.get_address(input)?;
                let escrow: Amount = get_field(input)?;
                let burned: Amount = get_field(input)?;
                let refund = if get_bool(input)? {
                    get_field(input)?
                } else {
                    escrow
                        .sub_mode_u128(&burned)
                        .map_err(|_| invalid("invalid derived gas refund"))?
                };
                EventData::GasFee {
                    payer,
                    escrow,
                    refund,
                    burned,
                }
            }
            12 => EventData::Reward {
                receiver: self.get_address(input)?,
                amount: get_field(input)?,
            },
            13 => EventData::Burn {
                owner: self.get_address(input)?,
                asset: get_asset(input)?,
                kind: get_u16(input)?,
            },
            14 => EventData::FeeCredit {
                receiver: self.get_address(input)?,
                amount: get_field(input)?,
            },
            15 => EventData::Protocol {
                kind: get_u16(input)?,
                data: get_bytes(input)?,
            },
            _ => return Err(invalid("unknown execution event")),
        })
    }
}

impl Event {
    /// Maximum encoded size of this event including literal addresses and
    /// an absolute path, excluding the enclosing event-list count.
    pub fn encoded_len_upper_bound(&self) -> usize {
        let path = self.path.as_slice();
        let path_size = if path.is_empty() {
            0
        } else if path.len() <= 7 && path.iter().all(|&index| index <= u8::MAX as u32) {
            path.len()
        } else {
            10 + path.len() * 5
        };
        let address = 1 + Address::SIZE;
        let bytes = |length: usize| 10 + length;
        let asset = |asset: &TransferAsset| {
            1 + match asset {
                TransferAsset::Hac(value) => value.size(),
                TransferAsset::Sat(value) => value.size(),
                TransferAsset::Diamond(value) => value.size(),
                TransferAsset::Asset(value) => value.size(),
            }
        };
        let data_size = match &self.data {
            EventData::AstSelect { selected, .. } => 1 + 5 + selected.len(),
            EventData::AstIf { .. } => 0,
            EventData::MainCallReturn { value } => bytes(value.len()),
            EventData::Transfer { transfer } => address * 2 + asset(&transfer.asset) + 3,
            EventData::ContractLog(log) => bytes(log.topic.len()) + bytes(log.data.len()),
            EventData::TexDirected { asset: value, .. } => 3 + 5 + 5 + address * 2 + asset(value),
            EventData::TexEscrow { value, .. } => {
                3 + 5
                    + 5
                    + address
                    + 2
                    + match value {
                        TexValue::Asset(value) => asset(value),
                        TexValue::DiamondCount(_) => 5,
                    }
            }
            EventData::TexDelivery { asset: value, .. } => address * 2 + asset(value),
            EventData::Fee { paid, received, .. } => address + 1 + paid.size() + received.size(),
            EventData::GasFee {
                escrow,
                refund,
                burned,
                ..
            } => address + 1 + escrow.size() + refund.size() + burned.size(),
            EventData::Reward { amount, .. } | EventData::FeeCredit { amount, .. } => {
                address + amount.size()
            }
            EventData::Burn { asset: value, .. } => address + asset(value) + 3,
            EventData::Protocol { data, .. } => 3 + bytes(data.len()),
        };
        1 + path_size + data_size
    }
}
