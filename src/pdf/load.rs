//! Bounded `lopdf` document loading and `%PDF-` signature detection for the `Pdf` component.

use lopdf::{DecompressError, Document, Error as LopdfError, LoadOptions};

use super::object::PDF_FORMAT_LABEL;
use crate::model::AdfontesError;

const ENCRYPT_NAME: &[u8] = b"Encrypt";
const PDF_MAGIC: &[u8] = b"%PDF-";
const PDF_MAGIC_SCAN_WINDOW: usize = 1024;
const MAX_PDF_LOAD_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Returns `true` if `bytes` contains the `%PDF-` signature within its first 1,024 bytes.
#[must_use]
pub fn is_pdf_magic(bytes: &[u8]) -> bool {
    let window_len = bytes.len().min(PDF_MAGIC_SCAN_WINDOW);
    let prefix = bytes.get(..window_len).unwrap_or_default();
    prefix
        .windows(PDF_MAGIC.len())
        .any(|window| window == PDF_MAGIC)
}

/// Loads and validates a decrypted `lopdf::Document` from untrusted raw PDF bytes under `lopdf`'s
/// per-stream decompression ceiling (`filter: None` preserves `lopdf`'s built-in xref recovery).
pub(super) fn load_decrypted_pdf(bytes: &[u8]) -> Result<Document, AdfontesError> {
    if !is_pdf_magic(bytes) {
        return Err(AdfontesError::Extraction {
            format: PDF_FORMAT_LABEL,
            detail: "input bytes do not begin with `%PDF-` signature".to_owned(),
        });
    }

    let options = LoadOptions {
        max_decompressed_size: Some(MAX_PDF_LOAD_STREAM_BYTES),
        ..Default::default()
    };
    let doc =
        Document::load_mem_with_options(bytes, options).map_err(|pdf_error| match pdf_error {
            LopdfError::Decompress(DecompressError::MemoryLimitExceeded { limit }) => {
                AdfontesError::SafetyBlock {
                    reason: format!("PDF stream decompression exceeded {limit}-byte ceiling"),
                }
            }
            other => AdfontesError::Extraction {
                format: PDF_FORMAT_LABEL,
                detail: format!("failed to parse PDF: {other}"),
            },
        })?;

    if (doc.is_encrypted() || doc.trailer.has(ENCRYPT_NAME)) && doc.encryption_state.is_none() {
        return Err(AdfontesError::Extraction {
            format: PDF_FORMAT_LABEL,
            detail: "PDF is password-encrypted and cannot be opened".to_owned(),
        });
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use lopdf::{Dictionary, Object, Stream};

    use super::*;

    #[test]
    fn blocks_oversized_compressed_xref_stream_during_load() {
        let mut xref = Stream::new(
            Dictionary::from_iter([
                ("Type", Object::Name(b"XRef".to_vec())),
                ("Size", Object::Integer(2)),
                (
                    "W",
                    Object::Array(vec![
                        Object::Integer(1),
                        Object::Integer(2),
                        Object::Integer(1),
                    ]),
                ),
            ]),
            vec![0_u8; MAX_PDF_LOAD_STREAM_BYTES + 1024],
        );
        xref.compress().unwrap();
        let compressed = &xref.content;
        let xref_offset = b"%PDF-1.5\n".len();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"%PDF-1.5\n");
        let header = indoc::formatdoc! {
            "1 0 obj
             << /Type /XRef /Size 2 /W [1 2 1] /Filter /FlateDecode /Length {} >>
             stream
             ",
            compressed.len()
        };
        let footer = indoc::formatdoc! {
            "
             endstream
             endobj
             startxref
             {xref_offset}
             %%EOF
             "
        };
        raw.extend_from_slice(header.as_bytes());
        raw.extend_from_slice(compressed);
        raw.extend_from_slice(footer.as_bytes());

        assert!(matches!(
            load_decrypted_pdf(&raw).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn loads_pdf_containing_literal_filter_syntax_in_page_text() {
        let pdf = crate::pdf::build_test_pdf(&["Example /Filter [/FlateDecode /FlateDecode]"]);
        assert!(load_decrypted_pdf(&pdf).is_ok());
    }
}
