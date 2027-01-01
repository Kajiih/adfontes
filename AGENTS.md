# Agent Guidelines

## Verification Scope

Run the narrowest verification checks covering your changes, and run the full gate before committing:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked`
- `omnicoach code`
- `omnicoach arch`
- `ruff check .`
- `ruff format --check .`
- `cargo deny --workspace --locked check`
- `zizmor --offline --strict-collection .` *(when editing `.github/workflows/`)*
- `cargo publish --dry-run --locked --allow-dirty`

When touching CLI or Python packaging, also build and verify the wheel and sdist:

```bash
cargo build --locked --release --bin adfontes
uvx --from 'maturin>=1.15,<2.0' maturin build --release --locked --out dist/wheels
uvx --from 'maturin>=1.15,<2.0' maturin sdist --out dist/sdist
uv run --no-project --with 'pytest>=8.3,<10' pytest -q -p no:cacheprovider tests/wheel \
  --wheel-dir dist/wheels --sdist-dir dist/sdist \
  --reference-binary target/release/adfontes --python 3.10 --python 3.14
```

## Architecture & Component Boundaries

`src/architecture.rs` is the single source of truth for the component DAG, submodule layout, and `owns_external` crate ownership via `omnicoach_arch::define_architecture!`; `omnicoach arch` enforces root declarations, module coverage, intra-crate component and submodule edges, and `owns_external` crate ownership, while `tests/architecture_conformance.rs` enforces the `#[doc(hidden)]`-only `src/lib.rs` surface (no public Rust library API or `#[macro_export]`), the `crates/adfontes-py` → `adfontes::cli` boundary, and collocated skill metadata.

- **Effect boundaries:** `Resolve` is strictly filesystem-free (no `std::fs` writes or staging); `Stage` is strictly network-free; `Mcp` is strictly synchronous, network-free, and filesystem-free; `Cli` is strictly synchronous and delegates retrieval and staging to `App`.
- **Dependency encapsulation:** Never bypass `owns_external` boundaries in production code or unit tests (for example, `Stage` tests call `crate::pdf::build_test_pdf` rather than importing `lopdf`); `omnicoach` enforces `owns_external` on production code, while unit-test and `std::fs`/`std::net` effect rules remain review-enforced. `tokio` is owned by `Transport`, `Resolve`, and `App` (keeping all other components, including `Cli`, `Mcp`, and `Stage`, free of `tokio`); `serde_json` remains a shared workspace crate.
- **Entrypoint delegation:** `src/bin/adfontes.rs` delegates to `adfontes::cli::run_from_args`, and `crates/adfontes-py` delegates to `adfontes::cli::run_from_args_with_interrupt` so Python `SIGINT`/`KeyboardInterrupt` interrupts blocked MCP stdio reads and async `fetch` network I/O cleanly.

## Runtime & Security Invariants

- **EPIPE-safe output:** Write CLI and MCP output via unlocked `io::stdout()` / `io::stderr()` handles (avoiding long-held global locks across network/stdin waits) and treat `io::ErrorKind::BrokenPipe` as exit code `0`.
- **Propagate `AdfontesError::SafetyBlock` fail-closed:** Never swallow SSRF, XML DTD, archive-bomb, symlink, or confinement safety blocks when falling back across upstream endpoints.
- **Release license files:** Every distribution ships `LICENSE` and `THIRD_PARTY_NOTICES`. When adding or renaming a license or notice file, list it in `Cargo.toml` (`include`), `.github/workflows/release.yml` (`build` and `build-windows` `with.license_files`), and `pyproject.toml` (`license-files`, plus `license` if the SPDX expression changes).
