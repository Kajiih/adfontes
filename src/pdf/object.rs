//! Shared `lopdf::Object` dereferencing and numeric conversion helpers for the `Pdf` component.

use lopdf::{Dictionary, Document, Object};

/// Converts a PDF integer or real object to `f64`, returning `None` for non-numeric objects.
pub(super) fn object_as_f64(object: &Object) -> Option<f64> {
    match *object {
        Object::Real(value) => Some(f64::from(value)),
        #[expect(
            clippy::cast_precision_loss,
            reason = "PDF coordinates and font metrics are bounded numeric values"
        )]
        Object::Integer(value) => Some(value as f64),
        _ => None,
    }
}

/// Resolves a direct or single-hop indirect PDF dictionary object.
pub(super) fn resolve_dictionary<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(table) => Some(table),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    }
}

/// Resolves a direct or single-hop indirect PDF array object, returning an empty slice otherwise.
pub(super) fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> &'a [Object] {
    match obj {
        Object::Array(items) => items.as_slice(),
        Object::Reference(id) => doc
            .get_object(*id)
            .ok()
            .map_or(&[], |resolved| match resolved {
                Object::Array(items) => items.as_slice(),
                _ => &[],
            }),
        _ => &[],
    }
}
