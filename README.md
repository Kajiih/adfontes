# `adfontes`

Full-text academic and technical literature reader CLI and stdio Model Context Protocol (**MCP**) server for coding agents.

Given a paper identifier (`arXiv`, `DOI`, `PMCID`, `PMID`), specification (`IETF RFC`), or URL (including GitHub blobs and PDFs), `adfontes` fetches open-access full text, stages it locally, and prints a compact provenance manifest with a Table of Contents. Paywalled works return bibliographic metadata without fabricating full text.

## Installation

```bash
uv tool install adfontes         # Python package (prebuilt wheels)
cargo binstall adfontes          # standalone GitHub Release binary
cargo install adfontes --locked  # compile from source
```

Prebuilt packages are published for Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`, Tier 2 best-effort).

## Quickstart

```bash
adfontes fetch 2409.13740                  # arXiv paper
adfontes fetch 10.1038/s41586-025-10072-4  # DOI
adfontes fetch PMC11456789                 # PubMed Central (or PMID:38123456)
adfontes fetch "RFC 9110"                  # IETF RFC
adfontes fetch https://example.org/article # web page, Markdown, GitHub blob, or PDF
adfontes slice-pdf /path/to/paper.pdf -p 8-10
```

Run `adfontes --help` (or `adfontes <command> --help`) for flags, defaults, and environment variables (staging roots, polite-pool email, and proxy/host filters).

## MCP Server & Agent Skill

Register `adfontes` in your MCP client configuration (for example, `mcp_config.json`) to expose the `fetch` and `slice_pdf` tools over stdio:

```json
{
  "mcpServers": {
    "adfontes": {
      "command": "/absolute/path/to/adfontes",
      "args": ["mcp"]
    }
  }
}
```

An agent skill is bundled at [`skills/adfontes/`](https://github.com/Kajiih/adfontes/tree/main/skills/adfontes).
