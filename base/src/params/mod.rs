//! Typed parameter sections. Each chain supplies a [`ParamTable`].
//! A missing section returns `missing_param_section` at the read site.

use field::{Decode, Encode};

/// A serializable value with a stable section name. Each module declares
/// the parameter types it consumes. A chain supplies their values.
pub trait ParamSection: Encode + Decode<()> + Clone + Send + Sync + 'static {
    /// Stable name of the section inside the table.
    const SECTION_NAME: &'static str;
}

mod table;
pub use table::ParamTable;
