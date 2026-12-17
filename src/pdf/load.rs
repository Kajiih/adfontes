//! Bounded `lopdf` document loading for the `Pdf` component.

use lopdf::{DecompressError, Document, Error as LopdfError, LoadOptions};

use super::object::{DocumentLimitViolation, PDF_FORMAT_LABEL, PdfError};
use crate::model::{AdfontesError, has_pdf_magic};

const ENCRYPT_NAME: &[u8] = b"Encrypt";
const MAX_PDF_LOAD_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Loads and validates a decrypted `lopdf::Document` from untrusted raw PDF bytes under `lopdf`'s
/// per-stream decompression ceiling (`filter: None` preserves `lopdf`'s built-in xref recovery).
pub(super) fn load_decrypted_pdf(bytes: &[u8]) -> Result<Document, PdfError> {
    if !has_pdf_magic(bytes) {
        return Err(PdfError::Other(AdfontesError::Extraction {
            format: PDF_FORMAT_LABEL,
            detail: "input bytes do not begin with `%PDF-` signature".to_owned(),
        }));
    }

    let options = LoadOptions {
        max_decompressed_size: Some(MAX_PDF_LOAD_STREAM_BYTES),
        ..Default::default()
    };
    let doc =
        Document::load_mem_with_options(bytes, options).map_err(|pdf_error| match pdf_error {
            LopdfError::Decompress(DecompressError::MemoryLimitExceeded { limit }) => {
                DocumentLimitViolation::LoadStreamTooLarge { limit }.into()
            }
            LopdfError::Decompress(DecompressError::TooManyFilters { .. }) => {
                DocumentLimitViolation::LoadTooManyFilters {
                    detail: pdf_error.to_string(),
                }
                .into()
            }
            other => PdfError::Other(AdfontesError::Extraction {
                format: PDF_FORMAT_LABEL,
                detail: format!("failed to parse PDF: {other}"),
            }),
        })?;

    if (doc.is_encrypted() || doc.trailer.has(ENCRYPT_NAME)) && doc.encryption_state.is_none() {
        return Err(PdfError::Other(AdfontesError::Extraction {
            format: PDF_FORMAT_LABEL,
            detail: "PDF is password-encrypted and cannot be opened".to_owned(),
        }));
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
            PdfError::DocumentLimit(DocumentLimitViolation::LoadStreamTooLarge {
                limit: MAX_PDF_LOAD_STREAM_BYTES
            })
        ));
    }

    #[test]
    fn loads_pdf_containing_literal_filter_syntax_in_page_text() {
        let pdf = crate::pdf::build_test_pdf(&["Example /Filter [/FlateDecode /FlateDecode]"]);
        assert!(load_decrypted_pdf(&pdf).is_ok());
    }
}
