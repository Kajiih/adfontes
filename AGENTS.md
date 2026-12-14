# Agent Guidelines

## Verification Scope

Run the narrowest verification checks covering your changes, and run the full gate before committing:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked`
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --document-private-items --locked`
- `omnicoach code`
- `cargo publish --dry-run --locked`
- `uv run --no-project --with 'pytest>=8.3,<10' pytest -q -p no:cacheprovider tests/wheel --wheel-dir <wheels> --sdist-dir <sdist> --reference-binary target/release/adfontes --python 3.10 --python 3.14`

## Architecture & Component Boundaries

`src/architecture.rs` is the single source of truth for the component DAG, submodule layout, and `owns_external` crate ownership; `tests/architecture_conformance.rs` enforces root declarations, top-level module parity, the `#[doc(hidden)]`-only `src/lib.rs` surface (no public Rust library API), and the `crates/adfontes-py` → `adfontes::cli` boundary.

- **Effect boundaries:** `Resolve` is strictly filesystem-free (no `std::fs` writes or staging); `Stage` is strictly network-free; `Mcp` is strictly synchronous, network-free, and filesystem-free; `Cli` is strictly synchronous and delegates retrieval and staging to `App`.
- **Dependency encapsulation:** Never bypass `owns_external` boundaries in production code or unit tests (for example, `Stage` tests call `crate::pdf::build_test_pdf` rather than importing `lopdf`); `omnicoach` enforces `owns_external` on production code, while unit-test and `std::fs`/`std::net` effect rules remain review-enforced. `tokio` is owned by `Transport`, `Resolve`, and `App` (keeping all other components, including `Cli`, `Mcp`, and `Stage`, free of `tokio`); `serde_json` remains a shared workspace crate.
- **Entrypoint delegation:** `src/bin/adfontes.rs` delegates to `adfontes::cli::run_from_args`, and `crates/adfontes-py` delegates to `adfontes::cli::run_from_args_with_interrupt` so Python `SIGINT`/`KeyboardInterrupt` interrupts blocked MCP stdio reads and async `fetch` network I/O cleanly.

## Runtime & Security Invariants

- **EPIPE-safe output:** Write CLI and MCP output via unlocked `io::stdout()` / `io::stderr()` handles (avoiding long-held global locks across network/stdin waits) and treat `io::ErrorKind::BrokenPipe` as exit code `0`.
- **Propagate `AdfontesError::SafetyBlock` fail-closed:** Never swallow SSRF, XML DTD, archive-bomb, symlink, or confinement safety blocks when falling back across upstream endpoints.
