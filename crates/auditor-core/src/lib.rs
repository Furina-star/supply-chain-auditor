//! Core static analysis library for auditing Cargo crates and AUR packages.

#![forbid(unsafe_code)]

pub mod config;
pub mod diff;
pub mod engines;
pub mod export;
pub mod model;
pub mod rules;
pub mod scoring;

/// Exposes the crate version baked in from Cargo metadata.
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
