//! Newline-delimited JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.
//!
//! Supports MCP protocol revision `2026-07-28` statelessly (via per-request `_meta` and
//! `server/discover`) alongside the handshake-based revisions `2025-11-25` and `2025-06-18`,
//! exposing non-destructive, idempotent `fetch` and `slice_pdf` staging tools over bounded
//! (`<= 1 MiB`) newline-delimited frames. Rejects JSON-RPC batch arrays and incoming `"id": null`
//! requests (`-32600` per MCP), reports tool argument validation failures as Tool Execution Errors
//! (`isError: true` per MCP SEP-1303) while keeping `-32602` for malformed `CallToolRequest`
//! envelopes and unknown tools, treats absent `id` as a notification, retries interrupted (`EINTR`)
//! reads unless signaled to stop, and treats `BrokenPipe` (`EPIPE`) on stdout as a clean exit.

omnicoach_arch::architecture_component!(Mcp);

mod jsonrpc;
mod protocol;
mod tools;

pub use self::protocol::serve_io_until;
pub use self::tools::McpTools;
