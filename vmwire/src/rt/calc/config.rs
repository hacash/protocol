//! Host-only build knobs for the calc micro-VM.
//!
//! There is deliberately **no consensus configuration struct** here. Every
//! guest-visible execution capability — the ISA profile cells, HALT, the
//! memory layout and read-only regions — is unconditional
//! and frozen for v1: a later config must never be able to reject or
//! reinterpret a previously legal container, so no such switch exists.
//!
//! The only admission parameter is the chain's own
//! [`SpaceCap::calc_mem_kib_max`](crate::rt::SpaceCap::calc_mem_kib_max),
//! passed directly to the verifier and to the packers. Chain caps only rise,
//! so a kernel that passed admission still loads after an upgrade.
//!
//! [`CalcHostConfig`] is retained as a host-side placeholder. This port runs
//! the interpreter only: there is no x86-64 AOT image to mount.

/// Host knobs applied when a container is built. The interpreter is
/// consensus canonical here, so the configuration carries no engine switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CalcHostConfig;

impl CalcHostConfig {
    pub const fn new() -> Self {
        Self
    }
}
