---
name: adfontes
description: >-
  Retrieves and stages verbatim full primary sources across academic papers
  (arXiv, DOI, PMCID, PMID), IETF RFCs, GitHub files, PDFs, and technical web
  articles with preserved equations, tables, and lossless PDF page slicing. Use
  when reading, citing, or verifying formulas, methods, tables, or
  specifications from external literature or public URLs instead of relying on
  search summaries. Do not use for interactive client-rendered SPAs or
  private/internal networks.
license: MIT
compatibility: >-
  Linux, macOS, and Windows (x86_64, Tier 2) with the `adfontes` CLI or stdio
  MCP server and outbound HTTP(S) access.
metadata:
  author: Julian Paquerot
  repository: https://github.com/Kajiih/adfontes
---

# `adfontes` Full-Text Literature Reader

Use `adfontes` whenever a task requires verbatim primary-source verification beyond search snippets. It prefers structured digital text (`text/markdown`, `LaTeXML` HTML, Europe PMC `JATS` XML, `RFCXML`, flattened `TeX`) ahead of binary PDFs, strips boilerplate and hidden-CSS prompt-injection vectors while preserving `LaTeX` math and tables, and writes normalized files into confined local staging storage.

## 1. Retrieving Full-Text Sources (`fetch`)

Call the MCP `fetch` tool (`target`, optional `output_dir`, `include_pdf_index`, `max_pdf_mib`) or run the CLI:

```bash
adfontes fetch <target> [-o|--output-dir <dir>] [--no-pdf-index] [--max-pdf-mib <1..=256>]
```

Supported `<target>` inputs:

- **arXiv:** `2409.13740`, `arXiv:2409.13740v2`, or an `arxiv.org` / `ar5iv` URL
- **DOI / Preprints:** `10.1038/...`, `https://doi.org/...`, or `bioRxiv` / `medRxiv` URLs
- **PubMed / PMC:** `PMC11456789` or `PMID:38123456`
- **IETF RFC:** `RFC 9110` or `rfc9110`
- **Web / GitHub:** any public `http(s)://` URL (GitHub `/blob/` URLs rewrite to raw files automatically)

Inspect the bounded (`≤ 3,600 B`) provenance manifest returned by `fetch`:

- **`STATUS: OK` with text `CONTENT_KIND`** (`MARKDOWN`, `HTML_MARKDOWN`, `LATEX_SOURCE_MARKDOWN`, `JATS_XML_MARKDOWN`, `RFCXML_MARKDOWN`, `RFC_TEXT_MARKDOWN`, `PLAIN_TEXT`) → read `STAGED_PATH` by line range using the `TOC:` anchors.
- **`STATUS: OK` with `CONTENT_KIND: PDF`** → follow the text-first + visual-fallback workflow below.
- **`STATUS: METADATA_ONLY`** → no open-access full text is legally available (`UNAVAILABLE_REASON`). Report unavailability honestly; never derive unverified formulas or empirical claims from an abstract alone.
- **Oversized PDF error (`PayloadTooLarge`):** PDFs default to `100 MiB`. When a direct URL or a scholarly work's only open-access PDF exceeds the active limit, retry with `max_pdf_mib` (MCP) or `--max-pdf-mib` (CLI) up to `256`.

## 2. Text-First + Visual-Fallback PDF Workflow (`slice_pdf`)

- **Readable prose (`TEXT_LAYER: READABLE` or `PARTIAL`):** Read `EXTRACTED_TEXT_PATH` (`<slug>.extracted.md`) by line range using `PDF_PAGE_MAP:` or `PAGE_INDEX_PATH` (`<slug>.pages.md`, including resolved `(p. N)` bookmark destinations).
- **Equations, figures, tables, scanned/unindexed pages, or visual verification:**
  - **Single PDF `≤ 20` pages:** Inspect `STAGED_PDF` directly with a multimodal file reader.
  - **PDF `> 20` pages or multi-paper surveys:**
    1. Locate target page numbers in `PDF_PAGE_MAP:` or `PAGE_INDEX_PATH`.
    2. Call MCP `slice_pdf` (`pdf_path`, `start_page`, optional `end_page`, optional `output_dir`) or run:

       ```bash
       adfontes slice-pdf <pdf_path> -p|--pages <start[-end]> [-o|--output-dir <dir>]
       ```

       Target `1`–`5` pages per slice (hard maximum `8` pages). The slicer emits a lossless standalone vector PDF (`SLICE_PDF`) plus companion extracted Markdown (`SLICE_TEXT`) anchored to the original source page numbers.
    3. Read `SLICE_TEXT` for prose or `SLICE_PDF` visually for exact equations, figures, and tables.

## 3. Staging & Safety Rules

- **Use confined staging directories:** Omit `output_dir` (uses `ADFONTES_STAGING_DIR`, `$TMPDIR/adfontes-<uid>` on Unix, or `%TEMP%\adfontes` on Windows) or pass a permitted temp/allowed root (`ADFONTES_EXTRA_ALLOWED_ROOTS`). VCS metadata (`.git`, `.jj`, `.hg`), credential directories (`.ssh`, `.aws`, `.kube`), symlinks/junctions, and configured forbidden prefixes are rejected fail-closed.
- **Escalate client-rendered SPAs:** If a dynamic web page yields `METADATA_ONLY` with no readable body text, switch to a browser tool rather than scraping raw HTML.
- **MCP server mode:** Start the stdio JSON-RPC `2.0` server with `adfontes mcp`.
