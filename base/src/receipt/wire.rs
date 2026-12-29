//! Only framing and selection live here. A payload belongs to its producer.
//! Version is part of the wire identity. Selection deliberately spans versions.
use super::codec::*;
use super::{ActionPath, Event};
use std::sync::Arc;
use sys::Ret;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventKind {
    pub namespace: u16,
    pub code: u16,
    pub version: u8,
}

impl EventKind {
    pub const fn new(namespace: u16, code: u16, version: u8) -> Self {
        Self {
            namespace,
            code,
            version,
        }
    }

    pub const fn selector(self) -> Selector {
        Selector::new(self.namespace, self.code)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Selector {
    pub namespace: u16,
    pub code: u16,
}

impl Selector {
    pub const fn new(namespace: u16, code: u16) -> Self {
        Self { namespace, code }
    }

    fn encode(self, out: &mut Vec<u8>) {
        put_var(out, self.namespace.into());
        put_var(out, self.code.into());
    }

    fn decode(input: &mut &[u8]) -> Ret<Self> {
        Ok(Self::new(get_u16(input)?, get_u16(input)?))
    }
}

/// Sorted and deduplicated once per configuration. Cloning is constant time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Features(Arc<[Selector]>);

impl Features {
    pub fn new(selectors: impl IntoIterator<Item = Selector>) -> Self {
        let mut selectors: Vec<_> = selectors.into_iter().collect();
        selectors.sort_unstable();
        selectors.dedup();
        Self(selectors.into())
    }

    pub fn from_groups<'a>(groups: impl IntoIterator<Item = &'a [Selector]>) -> Self {
        Self::new(groups.into_iter().flatten().copied())
    }

    pub fn contains(&self, selector: Selector) -> bool {
        self.0.binary_search(&selector).is_ok()
    }

    pub fn any(&self, group: &[Selector]) -> bool {
        group.iter().any(|&s| self.contains(s))
    }

    pub fn selectors(&self) -> &[Selector] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn without(&self, selector: Selector) -> Self {
        Self::new(self.0.iter().copied().filter(|&s| s != selector))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        put_var(out, self.0.len() as u64);
        for selector in self.0.iter() {
            selector.encode(out);
        }
    }

    pub fn decode(input: &mut &[u8]) -> Ret<Self> {
        let count = get_len(input)?;
        if count > input.len() / 2 {
            return Err(invalid("receipt feature count exceeds payload"));
        }
        let mut selectors = Vec::new();
        for _ in 0..count {
            let next = Selector::decode(input)?;
            if selectors.last().is_some_and(|&last| last >= next) {
                return Err(invalid("unordered or duplicate receipt feature"));
            }
            selectors.push(next);
        }
        Ok(Self(selectors.into()))
    }
}

impl Event {
    pub fn encoded_len_upper_bound(&self) -> usize {
        // mode + path length + indexes + namespace/code + version + data length
        28usize
            .saturating_add(self.path.as_slice().len().saturating_mul(5))
            .saturating_add(self.data.len())
    }
}

pub fn encode_events(out: &mut Vec<u8>, events: &[Event]) {
    put_var(out, events.len() as u64);
    let mut previous = &[][..];
    for event in events {
        let path = event.path.as_slice();
        let mode = path_mode(path, previous);
        out.push(mode);
        put_path(out, path, mode);
        event.kind.selector().encode(out);
        out.push(event.kind.version);
        put_bytes(out, &event.data);
        previous = path;
    }
}

pub fn decode_events(input: &mut &[u8]) -> Ret<Vec<Event>> {
    let count = get_len(input)?;
    if count > input.len() / 5 {
        return Err(invalid("event count exceeds payload"));
    }
    let mut events = Vec::<Event>::new();
    for _ in 0..count {
        let mode = get_u8(input)?;
        let path: ActionPath = get_path(input, mode, events.last().map(|e| &e.path))?;
        let kind = EventKind::new(get_u16(input)?, get_u16(input)?, get_u8(input)?);
        events.push(Event {
            path,
            kind,
            data: get_bytes(input)?,
        });
    }
    Ok(events)
}
