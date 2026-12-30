//! `wjd password` — a local, zero-knowledge password manager.
//!
//! The crate provides a single binary (`wjd`) plus a library exposing the
//! cryptographic core, vault storage, generator, clipboard helpers, browser
//! extension bridge, and native messaging host for testing and integration.

pub mod browser;
pub mod cli;
pub mod clipboard;
pub mod crypto;
pub mod error;
pub mod extension_assets;
pub mod generator;
pub mod guide;
pub mod native_host;
pub mod platform;
pub mod storage;
pub mod ui;

pub use error::{Error, Result};

/// Current package version from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
