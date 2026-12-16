//! Core static analysis library for auditing Cargo crates and AUR packages.

pub mod model;

/// Exposes the crate version baked in from Cargo metadata.
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
