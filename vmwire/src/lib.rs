//! HVM runtime wire types and host catalog.
pub mod catalog;
pub mod rt;
pub use catalog::{HostCatalog, HostCatalogBuilder, HostRowDesc};
