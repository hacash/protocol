use hacash_field::{ListW1, Uint4, Uint5};

mod addr_or_list;
mod addr_or_ptr;
mod address;
mod amount;
mod amount_base256;
mod asset;
mod balance;
mod channel;
mod diamond;
mod diamond_sto;

mod json_impls;
mod satoshi;
mod sign;

pub use addr_or_list::*;
pub use addr_or_ptr::*;
pub use address::*;
pub use amount::*;
pub use amount_base256::{divmod_u64_b256, mul_u64_b256, sub_b256};
pub use asset::*;
pub use balance::*;
pub use channel::*;
pub use diamond::*;
pub use diamond_sto::*;
pub use satoshi::*;
pub use sign::*;

pub type AddressW1 = ListW1<Address>;
pub type BlockHeight = Uint5;
pub type ChainIDList = ListW1<Uint4>;

/// Readable strings for the inscriptions in a diamond.
pub trait InscriptsExt {
    fn array(&self) -> Vec<String>;
}
