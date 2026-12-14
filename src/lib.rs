//! Standalone CLI and stdio MCP server for full-text academic and technical literature retrieval.
//!
//! `adfontes` is distributed as an executable (`adfontes`) and does **not** expose a public Rust
//! library API. The `#[doc(hidden)]` modules below exist solely to support `src/bin/adfontes.rs`,
//! the `adfontes-py` wheel bridge, and architecture conformance tests.

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

/// Declares the [`crate::architecture::ArchitectureComponent`] that the enclosing root module belongs to.
#[doc(hidden)]
#[macro_export]
macro_rules! architecture_component {
    ($component:ident) => {
        const _ARCHITECTURE_COMPONENT: $crate::architecture::ArchitectureComponent =
            $crate::architecture::ArchitectureComponent::$component;
    };
}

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
