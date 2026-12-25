//! Typed parameter sections and the caller-passed parameter table (D12).
//!
//! There is NO default profile anywhere in the skeleton: a missing section
//! is always a `missing_param_section` error (contract 3.7).

use std::any::{Any, TypeId};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use field::{Decode, Encode, Reader, Uint4};
use sys::{codes, errc, Ret};

/// One typed parameter section: a serializable value with a stable section
/// name. Section types are declared by their owning crates (protocol,
/// fullnodenext/mint, tests).
pub trait ParamSection: Encode + Decode + Clone + Send + Sync + 'static {
    /// Stable name of the section inside the table.
    const SECTION_NAME: &'static str;
}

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

/// Decode `T` from a section image with exact-consumption semantics: the
/// old `decode_bytes` behavior (every byte belongs to
/// the value).
fn decode_exact<T: Decode>(data: &[u8]) -> Ret<T> {
    let (value, used) = T::decode(data)?;
    if used != data.len() {
        return Err(errc(codes::INVALID_FORMAT, "trailing bytes after value"));
    }
    Ok(value)
}

/// Big-endian u32 length followed by that many bytes; preserves the old
/// table wire reader errors (`u32 name len | name bytes | u32 len | bytes`).
fn read_bytes32(r: &mut Reader<'_>) -> Ret<Vec<u8>> {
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
        let mut r = Reader::new(data);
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

#[cfg(test)]
mod tests {
    use super::*;
    use field::Uint8;

    /// Test section A (u64 payload).
    #[derive(Clone, Debug, PartialEq)]
    struct SectA {
        value: u64,
    }

    impl Encode for SectA {
        fn size(&self) -> usize {
            Uint8::SIZE
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            Uint8::from(self.value).encode_to(out);
        }
    }

    impl Decode for SectA {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let value: Uint8 = r.read()?;
            Ok((
                SectA {
                    value: value.uint(),
                },
                r.used(),
            ))
        }
    }

    impl ParamSection for SectA {
        const SECTION_NAME: &'static str = "test.sect_a";
    }

    #[derive(Clone, Debug, PartialEq)]
    struct SectAView(SectA);

    impl Encode for SectAView {
        fn size(&self) -> usize {
            self.0.size()
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            self.0.encode_to(out);
        }
    }

    impl Decode for SectAView {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let (value, used) = SectA::decode(buf)?;
            Ok((Self(value), used))
        }
    }

    impl ParamSection for SectAView {
        const SECTION_NAME: &'static str = SectA::SECTION_NAME;
    }

    /// Test section B (byte payload).
    #[derive(Clone, Debug, PartialEq)]
    struct SectB {
        blob: Vec<u8>,
    }

    impl Encode for SectB {
        fn size(&self) -> usize {
            Uint4::SIZE + self.blob.len()
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            Uint4::from(self.blob.len() as u32).encode_to(out);
            out.extend_from_slice(&self.blob);
        }
    }

    impl Decode for SectB {
        fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
            let mut r = Reader::new(buf);
            let len: Uint4 = r.read()?;
            let blob = r.read_bytes(len.uint() as usize)?.to_vec();
            Ok((SectB { blob }, r.used()))
        }
    }

    impl ParamSection for SectB {
        const SECTION_NAME: &'static str = "test.sect_b";
    }

    /// Missing section errors with `missing_param_section` — never a
    /// default (D12).
    #[test]
    fn missing_section_is_an_error() {
        let table = ParamTable::new();
        let e = table.get::<SectA>().unwrap_err();
        assert!(e.is(codes::MISSING_PARAM_SECTION), "got {:?}", e);
    }

    /// Duplicate put fails; put_replace overwrites; get decodes.
    #[test]
    fn put_dup_and_replace() {
        let mut table = ParamTable::new();
        table.put(SectA { value: 7 }).unwrap();
        let e = table.put(SectA { value: 8 }).unwrap_err();
        assert!(e.is(codes::ALREADY_REGISTERED));

        table.put_replace(SectA { value: 9 });
        assert_eq!(table.get::<SectA>().unwrap(), SectA { value: 9 });
    }

    /// Two different section structs coexist; encode_all/decode_all
    /// roundtrips both through the name-tagged record format.
    #[test]
    fn encode_decode_all_roundtrip() {
        let mut table = ParamTable::new();
        table.put(SectA { value: 123 }).unwrap();
        table
            .put(SectB {
                blob: vec![1, 2, 3],
            })
            .unwrap();
        assert_eq!(
            table.section_names(),
            vec!["test.sect_a", "test.sect_b"],
            "names come out sorted"
        );

        let bytes = table.encode_all();
        let back = ParamTable::decode_all(&bytes).unwrap();
        assert_eq!(back.get::<SectA>().unwrap(), SectA { value: 123 });
        assert_eq!(
            back.get::<SectB>().unwrap(),
            SectB {
                blob: vec![1, 2, 3]
            }
        );
        assert_eq!(back.encode_all(), bytes, "re-encoding is byte-stable");
    }

    #[test]
    fn shared_sections_are_isolated_by_table_and_reader_type() {
        let mut table = ParamTable::new();
        table.put(SectA { value: 7 }).unwrap();
        let encoded = table.encode_all();
        let mut other = ParamTable::decode_all(&encoded).unwrap();

        let original = table.get_shared::<SectA>().unwrap();
        let projection = table.get_shared::<SectAView>().unwrap();
        let roundtrip = other.get_shared::<SectA>().unwrap();
        assert_eq!(*original, SectA { value: 7 });
        assert_eq!(*projection, SectAView(SectA { value: 7 }));
        assert_eq!(*roundtrip, *original);
        assert!(!Arc::ptr_eq(&roundtrip, &original));

        other.put_replace(SectA { value: 9 });
        assert_eq!(*other.get_shared::<SectA>().unwrap(), SectA { value: 9 });
        assert!(Arc::ptr_eq(
            &original,
            &table.get_shared::<SectA>().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &projection,
            &table.get_shared::<SectAView>().unwrap(),
        ));
        assert_eq!(table.encode_all(), encoded);

        table.put_replace(SectA { value: 11 });
        assert_eq!(*original, SectA { value: 7 });
        assert_eq!(*table.get_shared::<SectA>().unwrap(), SectA { value: 11 });
        assert_eq!(
            *table.get_shared::<SectAView>().unwrap(),
            SectAView(SectA { value: 11 }),
        );
    }

    #[test]
    fn shared_sections_preserve_missing_and_exact_decode_errors() {
        let mut table = ParamTable::new();
        let absent = table.get_shared::<SectA>().unwrap_err();
        assert_eq!(absent, table.get::<SectA>().unwrap_err());

        table.put(SectA { value: 7 }).unwrap();
        let mut bytes = table.encode_all();
        let size_offset = Uint4::SIZE + SectA::SECTION_NAME.len();
        bytes[size_offset..size_offset + Uint4::SIZE]
            .copy_from_slice(&((Uint8::SIZE + 1) as u32).to_be_bytes());
        bytes.push(0);
        let malformed = ParamTable::decode_all(&bytes).unwrap();
        let trailing = malformed.get_shared::<SectA>().unwrap_err();
        assert_eq!(trailing, malformed.get::<SectA>().unwrap_err());
        assert!(trailing.is(codes::INVALID_FORMAT));
    }

    /// Corrupt record streams fail cleanly.
    #[test]
    fn decode_all_rejects_garbage() {
        let mut good = ParamTable::new();
        good.put(SectA { value: 1 }).unwrap();
        let bytes = good.encode_all();
        assert!(ParamTable::decode_all(&bytes[..bytes.len() - 1]).is_err());
    }
}
