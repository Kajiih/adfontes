//! Architectural component catalog and Directed Acyclic Graph (DAG) contract.
//!
//! Defines [`ArchitectureComponent`] and compile-time topological acyclicity assertions across
//! the declared catalog. `tests/architecture_conformance.rs` verifies root declarations,
//! top-level module parity, the narrowed `pub` surface of `src/lib.rs`, and the
//! `crates/adfontes-py` -> `adfontes::cli` boundary, while intra-crate component edges and
//! external crate ownership document the structural contract checked via `omnicoach graph`.

architecture_component!(Architecture);

macro_rules! define_submodules {
    ($(
        $sub:ident => [ $( $sub_dep:ident ),* $(,)? ] $( (modules: { $($nested:tt)* }) )?
    ),* $(,)?) => {
        const _: () = {
            struct _SubmoduleOrder {
                $( $sub: usize, )*
            }
            let mut _index = 0usize;
            let _order = _SubmoduleOrder {
                $(
                    $sub: {
                        let current = _index;
                        _index += 1;
                        current
                    },
                )*
            };
            let _ = ( $( _order.$sub, )* );
            $(
                $(
                    assert!(
                        _order.$sub_dep < _order.$sub,
                        concat!(
                            "submodule `",
                            stringify!($sub),
                            "` cannot depend on sibling `",
                            stringify!($sub_dep),
                            "`: dependencies must be declared before their dependents in `modules: {{ ... }}` to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($nested)* )?);
            )*
        };
    };
}

/// Defines `pub enum ArchitectureComponent` and compile-time `const` assertions requiring every
/// component and submodule dependency to be declared before its dependent.
macro_rules! define_architecture {
    ($(
        $(#[$meta:meta])*
        $node:ident => [ $( $dep:ident ),* $(,)? ]
            $( (owns_external: [ $( $ext:literal ),* $(,)? ]) )?
            $( (modules: { $($mods:tt)* }) )?
    ),* $(,)?) => {
        /// Architectural components representing bounded functional units across `adfontes`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ArchitectureComponent {
            $(
                $(#[$meta])*
                $node,
            )*
        }

        impl ArchitectureComponent {
            /// Returns every declared [`ArchitectureComponent`] in topological order.
            #[must_use]
            pub const fn all() -> &'static [Self] {
                &[$( Self::$node, )*]
            }

            /// Returns the `PascalCase` variant name for this component.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$node => stringify!($node), )*
                }
            }
        }

        impl AsRef<str> for ArchitectureComponent {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        const _: () = {
            $(
                let _ = ( $( $( $ext, )* )? );
                $(
                    assert!(
                        (ArchitectureComponent::$dep as usize) < (ArchitectureComponent::$node as usize),
                        concat!(
                            "ArchitectureComponent::",
                            stringify!($node),
                            " cannot depend on ArchitectureComponent::",
                            stringify!($dep),
                            ": dependencies must be declared before their dependents in define_architecture! to guarantee acyclicity",
                        ),
                    );
                )*
                define_submodules!($( $($mods)* )?);
            )*
        };
    };
}

define_architecture! {
    /// Architectural component catalog and compile-time DAG assertions (`architecture`).
    Architecture => [],
    /// Validated scholarly identifiers, URLs, page spans, and document domain models (`model`).
    Model        => [] (owns_external: ["thiserror", "url", "percent_encoding"]) (modules: {
        error    => [],
        id       => [error],
        url      => [error],
        target   => [error, id, url],
        document => [error, target, url],
    }),
    /// Bounded pure-Rust gzip/deflate decompression and `tar` unpacking (`archive`).
    Archive      => [Model] (owns_external: ["flate2", "tar"]),
    /// SSRF-pinned async HTTP(S) client and charset decoder (`transport`).
    Transport    => [Archive, Model] (owns_external: ["reqwest", "ipnet", "mime", "encoding_rs", "tokio"]) (modules: {
        body  => [],
        proxy => [body],
        ssrf  => [],
    }),
    /// Pure-Rust PDF page indexing and lossless vector page slicing (`pdf`).
    Pdf          => [Model] (owns_external: ["lopdf"]) (modules: {
        object  => [],
        load    => [object],
        pages   => [object],
        outline => [object],
        cmap    => [],
        font    => [cmap, object] (modules: {
            agl      => [],
            metrics  => [],
            encoding => [agl],
        }),
        text    => [font, object],
        slice   => [load, object, pages, text],
    }),
    /// Math-preserving HTML5, JATS/RFCXML/Atom XML, RFC, TeX, Markdown, and title extractors (`extract`).
    Extract      => [Archive, Model] (owns_external: ["cssparser", "cssparser_color", "html5ever", "scraper", "roxmltree", "pulldown_cmark"]) (modules: {
        css      => [],
        markdown => [],
        title    => [markdown],
        html     => [css, markdown] (modules: {
            parse   => [],
            visible => [],
        }),
        xml      => [markdown] (modules: {
            safe   => [],
            inline => [],
            jats   => [inline],
            rfcxml => [inline],
        }),
        rfc      => [markdown],
        tex      => [markdown],
    }),
    /// Keyless scholarly retrieval waterfalls and format dispatch (`resolve`).
    Resolve      => [Extract, Pdf, Transport, Model] (owns_external: ["tokio"]) (modules: {
        providers    => [],
        content      => [],
        config       => [],
        session      => [providers],
        http         => [providers, session],
        repositories => [config, content, http, providers, session],
        oa_pool      => [content, http, session],
    }),
    /// Confined filesystem staging, TOC/page indexing, PDF slicing, and compact manifests (`stage`).
    Stage        => [Extract, Pdf, Model] (owns_external: ["sha2", "rustix"]) (modules: {
        outcome   => [],
        naming    => [],
        companion => [outcome],
        manifest  => [outcome],
        sandbox   => [] (modules: {
            policy   => [],
            confined => [policy],
        }),
    }),
    /// Newline-delimited JSON-RPC 2.0 stdio MCP protocol server exposing `fetch` and `slice_pdf` (`mcp`).
    Mcp          => [Model] (owns_external: ["serde"]) (modules: {
        jsonrpc  => [],
        tools    => [],
        protocol => [jsonrpc, tools],
    }),
    /// Process configuration, interruptible async retrieval runtime, and `fetch`/`slice_pdf` orchestration (`app`).
    App          => [Resolve, Transport, Stage, Model] (owns_external: ["tokio"]),
    /// Command-line argument parsing, EPIPE-safe stdio dispatch, and top-level wiring (`cli`).
    Cli          => [App, Mcp, Model] (owns_external: ["clap"]),
    /// Thin binary executable entrypoint (`src/bin/adfontes.rs`).
    Bin          => [Cli],
}
