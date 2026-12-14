//! Iterative PDF `/Pages` tree traversal and inherited page-attribute materialization.

use std::collections::{BTreeMap, BTreeSet};

use lopdf::{Dictionary, Document, Object, ObjectId};

use super::object::{MAX_PARENT_TREE_DEPTH, resolve_array};
use crate::model::AdfontesError;

pub(super) const KEY_PAGES: &[u8] = b"Pages";

const KEY_PAGE: &[u8] = b"Page";
const KEY_KIDS: &[u8] = b"Kids";
const MAX_PDF_PAGES: usize = 50_000;
const MAX_PAGE_TREE_NODES: usize = 100_000;
const INHERITABLE_PAGE_KEYS: &[&[u8]] = &[b"Resources", b"MediaBox", b"CropBox", b"Rotate"];
const STRIPPED_PAGE_KEYS: &[&[u8]] = &[b"Annots", b"StructParents", b"B", b"AA"];

pub(super) fn collect_document_pages(
    doc: &Document,
) -> Result<BTreeMap<u32, ObjectId>, AdfontesError> {
    let Ok(catalog) = doc.catalog() else {
        return Ok(BTreeMap::new());
    };
    let Ok(root_pages_id) = catalog.get(KEY_PAGES).and_then(Object::as_reference) else {
        return Ok(BTreeMap::new());
    };
    let Ok(root_node) = doc.get_dictionary(root_pages_id) else {
        return Ok(BTreeMap::new());
    };
    if !is_pages_tree_node(root_node) {
        return Ok(BTreeMap::new());
    }

    let mut pages = BTreeMap::new();
    let mut visited_nodes = BTreeSet::new();
    let mut visited_steps: usize = 0;
    let mut stack = vec![PageTreeStep {
        object_id: root_pages_id,
        depth: 0,
    }];

    while let Some(step) = stack.pop() {
        visited_steps = visited_steps.saturating_add(1);
        if visited_steps > MAX_PAGE_TREE_NODES {
            return Err(page_tree_limit_error());
        }
        if !visited_nodes.insert(step.object_id) {
            continue;
        }

        match doc.get_dictionary(step.object_id) {
            Ok(node) if is_pages_tree_node(node) => {
                if step.depth > MAX_PARENT_TREE_DEPTH {
                    continue;
                }
                let Ok(kids_obj) = node.get(KEY_KIDS) else {
                    continue;
                };
                let kids = resolve_array(doc, kids_obj);
                let pending = visited_steps.saturating_add(stack.len());
                if kids.len() > MAX_PAGE_TREE_NODES.saturating_sub(pending) {
                    return Err(page_tree_limit_error());
                }
                for kid in kids.iter().rev() {
                    if let Ok(kid_id) = kid.as_reference() {
                        stack.push(PageTreeStep {
                            object_id: kid_id,
                            depth: step.depth.saturating_add(1),
                        });
                    }
                }
            }
            Ok(node) if node.get_type().is_ok_and(|kind| kind != KEY_PAGE) => {}
            Ok(_) | Err(_) => {
                if pages.len() >= MAX_PDF_PAGES {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!(
                            "PDF page count exceeded {MAX_PDF_PAGES}-page safety ceiling"
                        ),
                    });
                }
                let page_number = u32::try_from(pages.len().saturating_add(1)).unwrap_or(u32::MAX);
                pages.insert(page_number, step.object_id);
            }
        }
    }

    Ok(pages)
}

pub(super) fn materialize_inherited_page_attributes(doc: &mut Document, page_id: ObjectId) {
    let mut inherited: Vec<(&'static [u8], Object)> = Vec::new();
    let missing_keys: Vec<&'static [u8]> = {
        let Ok(page) = doc.get_dictionary(page_id) else {
            return;
        };
        INHERITABLE_PAGE_KEYS
            .iter()
            .copied()
            .filter(|&key| !page.has(key))
            .collect()
    };

    for key in missing_keys {
        if let Some(found) = lookup_or_hoist_inherited_key(doc, page_id, key) {
            inherited.push((key, found));
        }
    }

    if let Ok(Object::Dictionary(page_mut)) = doc.get_object_mut(page_id) {
        for (key, value) in inherited {
            page_mut.set(key, value);
        }
    }
}

pub(super) fn strip_cross_page_page_keys(doc: &mut Document, page_id: ObjectId) {
    if let Ok(Object::Dictionary(page_mut)) = doc.get_object_mut(page_id) {
        for &key in STRIPPED_PAGE_KEYS {
            page_mut.remove(key);
        }
    }
}

struct PageTreeStep {
    object_id: ObjectId,
    depth: usize,
}

fn is_pages_tree_node(node: &Dictionary) -> bool {
    node.get_type().ok() == Some(KEY_PAGES)
        || (node.get_type().ok() != Some(KEY_PAGE) && node.has(KEY_KIDS))
}

fn page_tree_limit_error() -> AdfontesError {
    AdfontesError::SafetyBlock {
        reason: format!(
            "PDF page tree traversal exceeded {MAX_PAGE_TREE_NODES}-node safety ceiling"
        ),
    }
}

fn lookup_or_hoist_inherited_key(
    doc: &mut Document,
    start_id: ObjectId,
    key: &'static [u8],
) -> Option<Object> {
    let mut visited = BTreeSet::new();
    let mut current_id = start_id;
    for _ in 0..MAX_PARENT_TREE_DEPTH {
        if !visited.insert(current_id) {
            break;
        }
        let parent_id = {
            let current_node = doc.get_dictionary(current_id).ok()?;
            match *current_node.get(b"Parent").ok()? {
                Object::Reference(parent_id) => parent_id,
                _ => break,
            }
        };
        match doc.get_dictionary(parent_id).ok()?.get(key) {
            Ok(Object::Dictionary(_) | Object::Array(_)) => {}
            Ok(scalar_or_ref) => return Some(scalar_or_ref.clone()),
            Err(_) => {
                current_id = parent_id;
                continue;
            }
        }
        let extracted = match doc.get_object_mut(parent_id).ok()? {
            Object::Dictionary(parent_mut) => parent_mut.remove(key)?,
            _ => return None,
        };
        let shared = Object::Reference(doc.add_object(extracted));
        // Replace the direct ancestor attribute in place so sibling retained pages reuse the same
        // hoisted indirect object without an external lookup map.
        if let Ok(Object::Dictionary(parent_mut)) = doc.get_object_mut(parent_id) {
            parent_mut.set(key, shared.clone());
        }
        return Some(shared);
    }
    None
}
