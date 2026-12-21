//! Standalone CLI and stdio MCP server for full-text academic and technical literature retrieval.
//!
//! `adfontes` is distributed as an executable (`adfontes`) and does **not** expose a public Rust
//! library API. The `#[doc(hidden)]` modules below exist solely to support `src/bin/adfontes.rs`
//! and the `adfontes-py` wheel bridge.

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

pub(crate) mod app;
#[doc(hidden)]
pub mod architecture;
pub(crate) mod archive;
#[doc(hidden)]
pub mod cli;
pub(crate) mod extract;
pub(crate) mod mcp;
pub(crate) mod model;
pub(crate) mod pdf;
pub(crate) mod resolve;
pub(crate) mod stage;
pub(crate) mod transport;
