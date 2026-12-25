//! Host catalog description types (D15).
//!
//! Rows come from the chain or SDK assembly.
//! Interpreters, verifiers and the disassembler read an injected sealed
//! catalog; nothing may keep a hardcoded or fallback copy. Sealing fails when
//! an expected row is missing: assembly fails loudly instead of diverging.

use std::collections::BTreeMap;

use sys::{codes, errc, Ret};

use crate::rt::ValueTy;

/// Ext-A identity and return type. HVM passes a raw byte body to the registered
/// action decoder. Only that decoder knows the input serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRowDesc {
    pub id: u8,
    /// Opcode family. Different families may share the same ID.
    pub family: u8,
    pub name: &'static str,
    /// Fitsh compiler metadata only. Empty does not imply a zero-length wire body.
    pub params: &'static [ValueTy],
    pub ret: ValueTy,
}

impl HostRowDesc {
    /// HVM Ext-A accepts the raw action body, without a typed argument list.
    pub const fn raw(kind: u16, name: &'static str, ret: ValueTy) -> Self {
        let [family, id] = kind.to_be_bytes();
        Self {
            family,
            id,
            name,
            params: &[],
            ret,
        }
    }

    /// Full Ext-A kind `(family << 8) | id`.
    pub const fn kind(&self) -> u16 {
        ((self.family as u16) << 8) | (self.id as u16)
    }
}

#[derive(Clone, Debug, Default)]
pub struct HostCatalog {
    rows: BTreeMap<u16, HostRowDesc>,
}

fn row_key(id: u8, family: u8) -> u16 {
    ((family as u16) << 8) | (id as u16)
}

impl HostCatalog {
    pub fn builder() -> HostCatalogBuilder {
        HostCatalogBuilder::new()
    }

    /// Exact family+id lookup (mainnet Ext-A: `kind = (family << 8) | id`).
    pub fn get_kind(&self, kind: u16) -> Option<&HostRowDesc> {
        self.rows.get(&kind)
    }

    /// Resolve a row's full kind by name.
    pub fn find_kind(&self, name: &str) -> Option<u16> {
        self.rows.values().find(|r| r.name == name).map(|r| r.kind())
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn rows(&self) -> impl Iterator<Item = &HostRowDesc> {
        self.rows.values()
    }
}

pub struct HostCatalogBuilder {
    rows: BTreeMap<u16, HostRowDesc>,
}

impl Default for HostCatalogBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HostCatalogBuilder {
    pub fn new() -> Self {
        HostCatalogBuilder { rows: BTreeMap::new() }
    }

    /// Register one row. Registering the same `(family, id)` or the same
    /// name twice fails (`ALREADY_REGISTERED`); there is no silent overwrite
    /// and no ambiguous name lookup.
    pub fn add(&mut self, row: HostRowDesc) -> Ret<()> {
        let key = row_key(row.id, row.family);
        if self.rows.contains_key(&key) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!("host row {} ({}) already registered", row.id, row.name),
            ));
        }
        if let Some(existing) = self.rows.values().find(|r| r.name == row.name) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!("host row name {} already registered (id {})", row.name, existing.id),
            ));
        }
        self.rows.insert(key, row);
        Ok(())
    }

    /// Freeze the catalog with expected full kinds `(family << 8) | id`
    /// (mainnet Ext-A rows, where ids collide across families).
    pub fn seal_kinds(self, expected: &[u16]) -> Ret<HostCatalog> {
        for kind in expected {
            if !self.rows.contains_key(kind) {
                return Err(errc(
                    codes::MISSING_REGISTRY_ENTRY,
                    format!("host catalog missing required row kind {kind:#06x}"),
                ));
            }
        }
        Ok(HostCatalog { rows: self.rows })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u8, name: &'static str) -> HostRowDesc {
        HostRowDesc { id, name, family: 0, params: &[], ret: ValueTy::U64 }
    }

    /// Distinct ids and names register and seal normally; `find` resolves
    /// the name uniquely.
    #[test]
    fn distinct_rows_seal_and_find() {
        let mut b = HostCatalogBuilder::new();
        b.add(row(1, "demo.one")).unwrap();
        b.add(row(2, "demo.two")).unwrap();
        let cat = b.seal_kinds(&[1, 2]).unwrap();
        assert_eq!(cat.len(), 2);
        assert_eq!(cat.find_kind("demo.one"), Some(1));
        assert_eq!(cat.find_kind("demo.two"), Some(2));
        assert!(cat.find_kind("demo.missing").is_none());
    }

    /// Duplicate row ids fail without overwriting the first row.
    #[test]
    fn duplicate_id_rejected() {
        let mut b = HostCatalogBuilder::new();
        b.add(row(1, "demo.one")).unwrap();
        let e = b.add(row(1, "demo.other")).unwrap_err();
        assert!(e.is(codes::ALREADY_REGISTERED), "got {e:?}");
        let cat = b.seal_kinds(&[1]).unwrap();
        assert_eq!(cat.len(), 1);
        assert_eq!(cat.get_kind(1).unwrap().name, "demo.one");
    }

    /// Duplicate row names are rejected even under a different id: `find`
    /// can never silently resolve to one of two rows.
    #[test]
    fn duplicate_name_rejected() {
        let mut b = HostCatalogBuilder::new();
        b.add(row(1, "demo.dup")).unwrap();
        let e = b.add(row(2, "demo.dup")).unwrap_err();
        assert!(e.is(codes::ALREADY_REGISTERED), "got {e:?}");
        let cat = b.seal_kinds(&[1]).unwrap();
        assert_eq!(cat.len(), 1);
        assert_eq!(cat.find_kind("demo.dup"), Some(1));
        assert!(cat.get_kind(2).is_none());
    }
}
