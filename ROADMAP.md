# `adfontes` Roadmap

Tracked follow-up directions and explicit non-goals after `v0.4.0`. Items here represent scoped design areas rather than fixed commitments.

## 1. Claim & Citation Verification

- **Lightweight post-hoc verification against staged full text**: Evaluate a local verification subcommand or companion workflow (borrowing post-hoc citation-grounding patterns from [PaperQA2](https://arxiv.org/abs/2409.13740) and [OpenScholar](https://doi.org/10.1038/s41586-025-10072-4) without requiring a hosted index or vector database) that checks quoted claims, equations, and bibliographic metadata against staged `.md` and `.pdf` artifacts.

## 2. Source Coverage & Extractors

- **Additional specification shorthands**: Evaluate first-class identifier parsers and canonical waterfalls for Python PEPs (`PEP 695`), Rust RFCs, and W3C technical reports alongside `RFC <N>`.
- **TeX source flattening fidelity**: Add custom macro expansion (`\newcommand` / `\DeclareMathOperator`) and `.bbl` / bibliography inclusion when flattening arXiv TeX tarballs. Neither is implemented yet: archive extraction currently keeps only `.tex` files and drops `\bibliography` and `\bibliographystyle`, while custom macro expansion requires replacing the current prefix scanner with a tokenizer.
- **Keyless bibliographic discovery (evaluate)**: Assess whether a read-only `search` subcommand over OpenAlex, Crossref, and arXiv APIs (returning compact candidate lists with open-access indicators ready for `fetch`) belongs in `adfontes` or should stay outside its primary-source reader scope.

## 3. Explicit Non-Goals & Deferred Decisions

- **Keep `PayloadTooLarge` as an error (no `STATUS: TOO_LARGE` manifest):** Oversized direct URLs and scholarly waterfalls with no smaller open-access copy return an actionable `PayloadTooLarge` error (CLI exit `1`, MCP `isError: true`) instructing callers to retry with `--max-pdf-mib` / `max_pdf_mib` up to `256` instead of writing empty metadata stubs or exiting `0` on an unretrieved artifact.
- **Structured output (`outputSchema` / `structuredContent` / `--json`) is validation-gated:** Both the CLI and MCP server emit the compact (`≤ 3,600 B`) key-value text manifest without MCP `outputSchema` / `structuredContent` or CLI `--json`. Under MCP `2025-11-25`, returning `structuredContent` recommends duplicating serialized JSON into `content[].text`, which adds ~31–67% payload bytes on representative `adfontes` manifests and inflates `tools/list`. Gate any future addition behind an empirical evaluation or concrete programmatic consumer proving net benefit.

## References

- [PaperQA2 (Skarlinski et al., 2024)](https://arxiv.org/abs/2409.13740) — Full-text staging, contextual evidence gathering, and citation verification workflows.
- [OpenScholar (Asai et al., Nature 2026)](https://doi.org/10.1038/s41586-025-10072-4) — Post-hoc citation attribution and claim verification against retrieved full-text passages.
