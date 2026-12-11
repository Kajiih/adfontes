# `adfontes` Roadmap

Tracked follow-up directions and enhancements to evaluate after `v0.4.0`. Items here represent scoped design areas rather than fixed commitments.

## 1. First-Class Text Path for PDFs

- **Shipped (manifest, slicer & positioned text extraction):** Staged companion Markdown (`<slug>.extracted.md` with `## Page N` anchors and `<slug>.pages.md` `L<start>-L<end>` anchors alongside `STAGED_PDF`), on-demand companion `.extracted.md` extraction in `slice_pdf` / `slice-pdf` anchored to original source pages, ISO 32000-1 §9.4 positioned text extraction (`cm`/`Tm`/`Td`/`TJ`/`Tc` with font glyph widths, `/Encoding` `/Differences`, and embedded Type 1 `/FontFile` glyph vectors), and reader-aware `TEXT_LAYER:` / `NAVIGATION:` manifest directives flagging scanned, sparse, and unindexed pages.
- **Agent skill guidance (remaining)**: Document the text-first + visual-fallback PDF workflow inside the collocated agent skill once Section 3 ships.

## 2. Large-PDF Support & Structured Size Limits

- **Shipped (aligned PDF ceilings, per-call overrides & outline page numbers):** Default HTTP download ceiling raised to `100 MiB` for PDFs with a decoupled `90s` body deadline and `20s` header/idle timeout (while keeping tighter defaults for HTML/XML/JSON), per-call `--max-pdf-mib` CLI flag and `max_pdf_mib` MCP argument (`1..=256 MiB`, aligned with the `256 MiB` local `slice-pdf` ceiling), distinct `PayloadTooLarge` error handling (mirror-skippable across scholarly waterfalls when a smaller copy exists, and actionable on both direct URLs and scholarly waterfalls whose only open-access PDF exceeds the active limit), graceful whole-page cutoff for cumulative indexing decompression (`32 MiB`) alongside page-count (`250`) and normalized-text (`8 MiB`) budgets, and PDF `/Outlines` destination resolution (`/Dest`, `/A /GoTo`, `/Dests`, and `/Names /Dests` name trees) to 1-indexed page numbers.
- **Decided (keep `PayloadTooLarge` as an error; no `STATUS: TOO_LARGE` manifest):** Oversized direct URLs and scholarly waterfalls with no smaller open-access copy return an actionable `PayloadTooLarge` error (CLI exit `1`, MCP `isError: true`) instructing callers to retry with `--max-pdf-mib` / `max_pdf_mib` up to `256` instead of writing empty metadata stubs or exiting `0` on an unretrieved artifact.

## 2b. Structured Output (`outputSchema` / `structuredContent` / `--json`) Validation Gate

- **Deferred by design (validation-gated):** Both the CLI and MCP server intentionally emit the compact (`<= 3,600 B`) key-value text manifest without MCP `outputSchema` / `structuredContent` or CLI `--json`. Under MCP `2025-11-25`, returning `structuredContent` recommends duplicating serialized JSON into `content[].text`, which adds ~31–67% payload bytes on representative `adfontes` manifests and inflates `tools/list` on every session turn. Do not add `outputSchema`, `structuredContent`, or `--json` speculatively; gate any future addition behind an empirical agent evaluation or concrete programmatic consumer proving net benefit over the compact text manifest.

## 3. Agent Skill Collocation

- **In-repo `skills/adfontes/SKILL.md`**: Ship a self-contained [`agentskills.io`](https://agentskills.io/specification) skill directly inside this repository so CLI flags, stdio MCP schemas (`fetch`, `slice_pdf`), and adaptive PDF-slicing workflows stay version-locked to releases and directly consumable by coding-agent skill installers.

## 4. Claim & Citation Verification

- **Lightweight post-hoc verification against staged full text**: Evaluate a local verification subcommand or companion workflow (borrowing post-hoc citation-grounding patterns from [PaperQA2](https://arxiv.org/abs/2409.13740) and [OpenScholar](https://doi.org/10.1038/s41586-025-10072-4) without requiring a hosted index or vector database) that checks quoted claims, equations, and bibliographic metadata against staged `.md` and `.pdf` artifacts.

## 5. Source Coverage & Extractors

- **Additional specification shorthands**: Evaluate first-class identifier parsers and canonical waterfalls for Python PEPs (`PEP 695`), Rust RFCs, and W3C technical reports alongside `RFC <N>`.
- **TeX source flattening fidelity**: Improve custom macro expansion (`\newcommand` / `\DeclareMathOperator`) and `.bbl` / bibliography inclusion when flattening arXiv TeX tarballs that separate notation macros from theorem statements.
- **Keyless bibliographic discovery (evaluate)**: Assess whether a read-only `search` subcommand over OpenAlex, Crossref, and arXiv APIs (returning compact candidate lists with open-access indicators ready for `fetch`) belongs in `adfontes` or should stay outside its primary-source reader scope.

## 6. Distribution & Maintenance

- **Signed macOS standalone binaries**: Sign and notarize standalone `aarch64-apple-darwin` GitHub Release binaries with an Apple Developer ID certificate so Gatekeeper hosts can run archives without clearing quarantine attributes (PyPI `cp310-abi3` wheels already run cleanly via `dlopen`).
- **Remove `from_env` helper suppressions**: Drop the two `// omni:ignore [environment-variable-in-function]` comments inside `first_non_empty_env` ([src/transport.rs](src/transport.rs)) once `omnicoach` propagates `from_env` configuration-boundary ownership across intra-file `ScopeGraph` call edges.

## References

- [Agent Skills Specification (`agentskills.io`)](https://agentskills.io/specification) — Progressive-disclosure `<skill>/SKILL.md` packaging convention for in-repo agent skills.
- [PaperQA2 (Skarlinski et al., 2024)](https://arxiv.org/abs/2409.13740) — Full-text staging, contextual evidence gathering, and citation verification workflows.
- [OpenScholar (Asai et al., Nature 2026)](https://doi.org/10.1038/s41586-025-10072-4) — Post-hoc citation attribution and claim verification against retrieved full-text passages.
