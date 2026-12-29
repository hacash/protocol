use super::ParamSection;

use std::any::{Any, TypeId};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use field::{Decode, Encode, Reader, Uint4};
use sys::{codes, errc, Ret};

/// A section's canonical bytes and its decoded views. Different consumers
/// can decode the same section name into different types (E-T5b).
struct SectionEntry {
    encoded: Vec<u8>,
    decoded: RwLock<BTreeMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl SectionEntry {
    fn new(encoded: Vec<u8>) -> Self {
        Self {
            encoded,
            decoded: RwLock::default(),
        }
    }
}

fn decode_exact<T: Decode<()>>(data: &[u8]) -> Ret<T> {
    field::decode_exact(data, (), |_, _| {
        errc(codes::INVALID_FORMAT, "trailing bytes after value")
    })
}

/// Big-endian u32 length followed by that many bytes; preserves the old
/// table wire reader errors (`u32 name len | name bytes | u32 len | bytes`).
fn read_bytes32(r: &mut Reader<'_, ()>) -> Ret<Vec<u8>> {
    let len = r
        .read_bytes(4)
        .map_err(|_| errc(codes::INVALID_FORMAT, "unexpected end of input"))?;
    let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
    let bytes = r
        .read_bytes(len)
        .map_err(|_| errc(codes::INVALID_FORMAT, "unexpected end of input"))?;
    Ok(bytes.to_vec())
}

/// The parameter table: section name -> encoded bytes (D12). Sections are
/// looked up by the requested type's `SECTION_NAME`; a missing section is
/// an error, never a default (D12). The whole table serializes to
/// name-tagged records so chain specs can carry it.
#[derive(Default)]
pub struct ParamTable {
    entries: BTreeMap<&'static str, SectionEntry>,
}

impl ParamTable {
    /// New empty table.
    pub fn new() -> Self {
        ParamTable {
            entries: BTreeMap::new(),
        }
    }

    /// Register a section. A duplicate section name is an
    /// `already_registered` error — explicit `put_replace` is the only
    /// overwrite path.
    pub fn put<T: ParamSection>(&mut self, section: T) -> Ret<()> {
        if self.entries.contains_key(T::SECTION_NAME) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!("param section '{}' already registered", T::SECTION_NAME),
            ));
        }
        self.entries
            .insert(T::SECTION_NAME, SectionEntry::new(section.encode()));
        Ok(())
    }

    /// Overwrite (or insert) a section explicitly.
    pub fn put_replace<T: ParamSection>(&mut self, section: T) {
        self.entries
            .insert(T::SECTION_NAME, SectionEntry::new(section.encode()));
    }

    /// Decode section `T` from the table. Missing name =>
    /// `missing_param_section` (no fallback, ever, D12). The section NAME
    /// is the persistent identity (the type that installed the table may
    /// differ from the type that reads it — engine and base declare the
    /// same section shape for cross-crate sharing, E-T5b); the exact-
    /// consumption decode is the real compatibility gate, and any layout
    /// drift fails loudly there.
    pub fn get<T: ParamSection>(&self) -> Ret<T> {
        decode_exact::<T>(&self.entry::<T>()?.encoded)
    }

    /// Share an immutable decoded view. Each section and reader type has
    /// its own cache entry, populated by the same exact decode as `get`.
    /// Replacing the section invalidates its cache. Previously returned
    /// views continue to describe the section bytes they were built from.
    /// Use `get` for types with interior state that readers may mutate.
    pub fn get_shared<T: ParamSection>(&self) -> Ret<Arc<T>> {
        let section = self.entry::<T>()?;
        let type_id = TypeId::of::<T>();
        let cached = section
            .decoded
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&type_id)
            .cloned();
        let decoded = match cached {
            Some(value) => value,
            None => {
                let mut decoded = section
                    .decoded
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                match decoded.entry(type_id) {
                    Entry::Occupied(entry) => Arc::clone(entry.get()),
                    Entry::Vacant(entry) => {
                        // A failed decode leaves the cache untouched.
                        let value = Arc::new(decode_exact::<T>(&section.encoded)?);
                        Arc::clone(entry.insert(value))
                    }
                }
            }
        };
        Ok(decoded
            .downcast()
            .expect("parameter cache value matches its type id"))
    }

    fn entry<T: ParamSection>(&self) -> Ret<&SectionEntry> {
        self.entries.get(T::SECTION_NAME).ok_or_else(|| {
            errc(
                codes::MISSING_PARAM_SECTION,
                format!("param section '{}' missing from the table", T::SECTION_NAME),
            )
        })
    }

    /// True when the section name is present (any owning type).
    pub fn has(&self, section_name: &str) -> bool {
        self.entries.contains_key(section_name)
    }

    /// Serialize the whole table as name-tagged records:
    /// `u32 name len | name bytes | u32 len | bytes`, sorted by name for a
    /// deterministic byte image (chain spec data).
    pub fn encode_all(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, entry) in &self.entries {
            Uint4::from(name.len() as u32).encode_to(&mut out);
            out.extend_from_slice(name.as_bytes());
            Uint4::from(entry.encoded.len() as u32).encode_to(&mut out);
            out.extend_from_slice(&entry.encoded);
        }
        out
    }

    /// Rebuild a table from `encode_all` bytes. Entries decode without a
    /// TypeId (names are the persistent identity; `get::<T>` still works by
    /// `T::SECTION_NAME`).
    pub fn decode_all(data: &[u8]) -> Ret<ParamTable> {
        let mut r = Reader::new(data, ());
        let mut table = ParamTable::new();
        while r.remaining() > 0 {
            let raw_name = read_bytes32(&mut r)?;
            let name = String::from_utf8(raw_name)
                .map_err(|_| errc(codes::INVALID_FORMAT, "param section name is not utf-8"))?;
            let encoded = read_bytes32(&mut r)?;
            let leaked: &'static str = Box::leak(name.into_boxed_str());
            table.entries.insert(leaked, SectionEntry::new(encoded));
        }
        Ok(table)
    }

    /// All section names in sorted order.
    pub fn section_names(&self) -> Vec<&'static str> {
        self.entries.keys().copied().collect()
    }
}
