//! Core static analysis library for auditing Cargo crates and AUR packages.

/// Return the core library crate version from Cargo metadata.
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}