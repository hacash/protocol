//! Per-chain signing and optional VM capabilities. Field decoding sees only admission.
#![forbid(unsafe_code)]
pub use field::Address;
pub use field::AddressPolicy;
use std::sync::Arc;
use sys::{Error, Ret};

/// A named address class supplied by an execution layer.
pub trait AddressRule: Send + Sync {
    fn matches(&self, address: &Address) -> bool;
    fn derive(&self, payload: [u8; 20]) -> Address;
    fn version(&self) -> Option<u8>;
}

/// An immutable execution extension owns its rules. Its canonical identity
/// must include its namespace and all parameters that change their behavior.
pub trait AddressExtension: Send + Sync {
    fn identity(&self) -> Vec<u8>;
    fn rule(&self, name: &str) -> Option<&dyn AddressRule>;
}

/// The identity must be stable across processes and commit to the complete
/// signing rules. Implementations must be deterministic and immutable.
pub trait SignerPolicy: Send + Sync {
    fn identity(&self) -> [u8; 32];
    fn is_signer(&self, address: &Address) -> bool;
    fn is_unknown(&self, address: &Address) -> bool;
    fn derive(&self, payload: [u8; 20]) -> Address;
}

/// A custom rule must own its configuration. Borrowed policy objects cannot
/// escape into transactions, engines or caches.
#[derive(Clone)]
pub enum Signer {
    Version(u8),
    ReservedLow32(u8),
    Custom(Arc<dyn SignerPolicy>),
}

/// No signing or VM policy is inferred from an admission mask.
#[derive(Clone)]
pub struct ChainPolicy(Arc<Snapshot>);

struct Snapshot {
    admission: AddressPolicy,
    signer: Signer,
    extension: Option<Arc<dyn AddressExtension>>,
    identity: Vec<u8>,
}

impl ChainPolicy {
    pub fn from_bits(bits: u32, signer: Signer) -> Option<Self> {
        Self::new(AddressPolicy::new(bits)?, signer)
    }
    pub fn new(admission: AddressPolicy, signer: Signer) -> Option<Self> {
        if let Signer::Version(v) | Signer::ReservedLow32(v) = &signer {
            if !admission.accepts(*v) {
                return None;
            }
        }
        Some(Self::snapshot(admission, signer, None))
    }
    fn snapshot(
        admission: AddressPolicy,
        signer: Signer,
        extension: Option<Arc<dyn AddressExtension>>,
    ) -> Self {
        let mut identity = match &signer {
            Signer::ReservedLow32(v) => vec![*v],
            Signer::Version(v) => vec![254, *v],
            Signer::Custom(p) => {
                let mut out = vec![255];
                out.extend(p.identity());
                out
            }
        };
        if let Some(ext) = &extension {
            identity.extend(ext.identity());
        }
        Self(Arc::new(Snapshot {
            admission,
            signer,
            extension,
            identity,
        }))
    }
    pub fn with_extension(&self, extension: Arc<dyn AddressExtension>) -> Self {
        Self::snapshot(self.admission(), self.signer().clone(), Some(extension))
    }
    pub fn rule(&self, name: &str) -> Option<&dyn AddressRule> {
        self.0.extension.as_ref()?.rule(name)
    }
    pub fn identity(&self) -> &[u8] {
        &self.0.identity
    }
    pub fn admission(&self) -> AddressPolicy {
        self.0.admission
    }
    pub fn signer(&self) -> &Signer {
        &self.0.signer
    }
    pub fn bits(&self) -> u32 {
        self.admission().bits()
    }
    pub fn accepts(&self, v: u8) -> bool {
        self.admission().accepts(v)
    }
    pub fn versions(&self) -> impl Iterator<Item = u8> {
        self.admission().versions()
    }
    pub fn context(&self) -> DecodeContext<'_> {
        DecodeContext {
            address_policy: self,
        }
    }
    pub fn is_signer(&self, a: &Address) -> bool {
        self.accepts(a.version())
            && match self.signer() {
                Signer::Version(v) | Signer::ReservedLow32(v) => a.version() == *v,
                Signer::Custom(p) => p.is_signer(a),
            }
    }
    pub fn is_unknown(&self, a: &Address) -> bool {
        self.is_signer(a)
            && match self.signer() {
                Signer::Version(_) => false,
                Signer::ReservedLow32(_) => {
                    let b = a.as_array();
                    b[1..17] == [0; 16] && b[17..] != [255; 4]
                }
                Signer::Custom(p) => p.is_unknown(a),
            }
    }
    pub fn must_signer(&self, a: &Address) -> Ret<()> {
        if self.is_signer(a) {
            Ok(())
        } else {
            Err(Error::fault(format!(
                "address {} must be PRIVAKEY type",
                a.to_readable()
            )))
        }
    }
    /// Discard the prefix from the key library. Only the injected signer
    /// defines the address corresponding to the public key payload.
    pub fn account_address(&self, mut raw: [u8; 21]) -> Address {
        match self.signer() {
            Signer::Version(v) | Signer::ReservedLow32(v) => {
                raw[0] = *v;
                Address::from(raw)
            }
            Signer::Custom(p) => {
                let mut body = [0; 20];
                body.copy_from_slice(&raw[1..]);
                p.derive(body)
            }
        }
    }

    /// Validate the output before using a public key as a signer.
    pub fn derive_signer(&self, raw: [u8; 21]) -> Ret<Address> {
        let address = self.account_address(raw);
        self.must_signer(&address)?;
        Ok(address)
    }
}
impl PartialEq for ChainPolicy {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.admission() == other.admission() && self.identity() == other.identity())
    }
}
impl Eq for ChainPolicy {}
impl std::hash::Hash for ChainPolicy {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.bits().hash(h);
        self.identity().hash(h);
    }
}
impl std::fmt::Debug for ChainPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainPolicy")
            .field("admission", &self.admission())
            .field("identity", &self.identity())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeContext<'p> {
    pub address_policy: &'p ChainPolicy,
}
impl field::Admission for DecodeContext<'_> {
    fn admission(self) -> AddressPolicy {
        self.address_policy.admission()
    }
}
pub type Cursor<'a, 'p> = field::Reader<'a, DecodeContext<'p>>;
