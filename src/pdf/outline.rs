//! Bounded PDF `/Outlines` bookmark tree and `/Names`/`/Dests` destination resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use lopdf::{Dictionary, Document, Object, ObjectId, decode_text_string};

use super::object::{object_as_bytes, resolve_array, resolve_dictionary};
use crate::model::PdfOutlineEntry;

const KEY_FIRST: &[u8] = b"First";
const KEY_DESTS: &[u8] = b"Dests";
const KEY_NAMES: &[u8] = b"Names";
const KEY_KIDS: &[u8] = b"Kids";
const MAX_OUTLINE_ITEMS: usize = 200;
const MAX_OUTLINE_DEPTH: usize = 8;
const MAX_NAME_TREE_NODES: usize = 64;
const MAX_NAME_TREE_DEPTH: usize = 8;

pub(super) fn extract_outlines(
    doc: &Document,
    page_ids: &BTreeMap<u32, ObjectId>,
) -> Vec<PdfOutlineEntry> {
    let Ok(catalog) = doc.catalog() else {
        return Vec::new();
    };
    let Ok(outlines_ref) = catalog.get(b"Outlines") else {
        return Vec::new();
    };
    let Some(outlines) = resolve_dictionary(doc, outlines_ref) else {
        return Vec::new();
    };
    let Some(first_id) = outlines
        .get(KEY_FIRST)
        .ok()
        .and_then(|obj| obj.as_reference().ok())
    else {
        return Vec::new();
    };

    let page_by_id: BTreeMap<ObjectId, NonZeroU32> = page_ids
        .iter()
        .filter_map(|(&page_number, &id)| NonZeroU32::new(page_number).map(|nz| (id, nz)))
        .collect();

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack: Vec<(ObjectId, usize)> = vec![(first_id, 0)];

    while let Some((node_id, depth)) = stack.pop() {
        if entries.len() >= MAX_OUTLINE_ITEMS {
            break;
        }
        if depth > MAX_OUTLINE_DEPTH || !visited.insert(node_id) {
            continue;
        }
        let Ok(node) = doc.get_dictionary(node_id) else {
            continue;
        };
        if let Ok(raw_title) = node.get(b"Title")
            && let Ok((_, resolved)) = doc.dereference(raw_title)
            && let Ok(decoded) = decode_text_string(resolved)
        {
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                let page = resolve_outline_page(doc, catalog, node, &page_by_id);
                entries.push(PdfOutlineEntry {
                    title: trimmed.to_owned(),
                    page,
                    depth: u8::try_from(depth).unwrap_or(u8::MAX),
                });
            }
        }
        // Push `/Next` first so `/First` children are popped and visited immediately in pre-order.
        if let Ok(Object::Reference(next_id)) = node.get(b"Next") {
            stack.push((*next_id, depth));
        }
        if depth < MAX_OUTLINE_DEPTH
            && let Ok(Object::Reference(child_id)) = node.get(KEY_FIRST)
        {
            stack.push((*child_id, depth + 1));
        }
    }

    entries
}

fn resolve_outline_page(
    doc: &Document,
    catalog: &Dictionary,
    node: &Dictionary,
    page_by_id: &BTreeMap<ObjectId, NonZeroU32>,
) -> Option<NonZeroU32> {
    if let Ok(dest_obj) = node.get(b"Dest") {
        return resolve_destination_page(doc, catalog, dest_obj, page_by_id, 0);
    }
    let action = node
        .get(b"A")
        .ok()
        .and_then(|obj| resolve_dictionary(doc, obj))?;
    let action_type = action.get(b"S").ok().and_then(|obj| obj.as_name().ok())?;
    if action_type != b"GoTo" {
        return None;
    }
    let dest_obj = action.get(b"D").ok()?;
    resolve_destination_page(doc, catalog, dest_obj, page_by_id, 0)
}

fn resolve_destination_page(
    doc: &Document,
    catalog: &Dictionary,
    dest_obj: &Object,
    page_by_id: &BTreeMap<ObjectId, NonZeroU32>,
    depth: usize,
) -> Option<NonZeroU32> {
    if depth > 2 {
        return None;
    }
    let resolved = match dest_obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match resolved {
        Object::Array(items) => {
            let first = items.first()?;
            if let Object::Reference(page_id) = *first {
                return page_by_id.get(&page_id).copied();
            }
            None
        }
        Object::Dictionary(dest_table) => {
            let inner = dest_table.get(b"D").ok()?;
            resolve_destination_page(doc, catalog, inner, page_by_id, depth + 1)
        }
        Object::Name(name_bytes) | Object::String(name_bytes, _) => {
            let named = lookup_named_destination(doc, catalog, name_bytes)?;
            resolve_destination_page(doc, catalog, named, page_by_id, depth + 1)
        }
        _ => None,
    }
}

fn lookup_named_destination<'a>(
    doc: &'a Document,
    catalog: &'a Dictionary,
    target_name: &[u8],
) -> Option<&'a Object> {
    if let Ok(dests_obj) = catalog.get(KEY_DESTS)
        && let Some(dests_table) = resolve_dictionary(doc, dests_obj)
        && let Ok(found) = dests_table.get(target_name)
    {
        return Some(found);
    }
    let names_table = catalog
        .get(KEY_NAMES)
        .ok()
        .and_then(|obj| resolve_dictionary(doc, obj))?;
    let dests_tree = names_table
        .get(KEY_DESTS)
        .ok()
        .and_then(|obj| resolve_dictionary(doc, obj))?;
    let mut visited_nodes: usize = 0;
    search_name_tree(doc, dests_tree, target_name, 0, &mut visited_nodes)
}

fn search_name_tree<'a>(
    doc: &'a Document,
    node: &'a Dictionary,
    target_name: &[u8],
    depth: usize,
    visited_nodes: &mut usize,
) -> Option<&'a Object> {
    if depth > MAX_NAME_TREE_DEPTH || *visited_nodes >= MAX_NAME_TREE_NODES {
        return None;
    }
    *visited_nodes += 1;

    if let Ok(limits_obj) = node.get(b"Limits") {
        let limits = resolve_array(doc, limits_obj);
        if limits.len() == 2
            && let (Some(low), Some(high)) = (
                object_as_bytes(limits.first()?),
                object_as_bytes(limits.get(1)?),
            )
            && (target_name < low || target_name > high)
        {
            return None;
        }
    }

    if let Ok(names_obj) = node.get(KEY_NAMES) {
        let names = resolve_array(doc, names_obj);
        for [key_obj, val] in names.as_chunks::<2>().0 {
            if let Some(key) = object_as_bytes(key_obj)
                && key == target_name
            {
                return Some(val);
            }
        }
    }

    if let Ok(kids_obj) = node.get(KEY_KIDS) {
        let kids = resolve_array(doc, kids_obj);
        for kid in kids {
            if let Some(kid_node) = resolve_dictionary(doc, kid)
                && let Some(found) =
                    search_name_tree(doc, kid_node, target_name, depth + 1, visited_nodes)
            {
                return Some(found);
            }
        }
    }
    None
}
