//! Bounded incremental WHATWG HTML5 parsing via `html5ever` and `scraper::HtmlTreeSink`.
//!
//! Feeds HTML in 4 KiB UTF-8-aligned chunks through a custom `TreeSink` wrapper enforcing hard
//! caps on DOM nesting depth, cumulative node allocation, and cumulative element attribute
//! allocation before pathological nesting or active-formatting reconstruction can cause quadratic
//! CPU stalls or multi-gigabyte memory growth.

use std::borrow::Cow;
use std::cell::{Cell, Ref};
use std::rc::Rc;

use html5ever::buffer_queue::BufferQueue;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use html5ever::tree_builder::{
    ElementFlags, NodeOrText, QuirksMode, TreeBuilder, TreeBuilderOpts, TreeSink,
};
use html5ever::{Attribute, QualName, TokenizerResult};
use scraper::node::Node;
use scraper::{Html, HtmlTreeSink};

use crate::model::AdfontesError;

pub(super) const HTML_FORMAT_LABEL: &str = "HTML";

/// Matches Blink's HTML DOM nesting cap; bounds quadratic `html5ever` open-element stack walks.
pub(super) const MAX_HTML_DOM_DEPTH: u32 = 512;
/// Bounds total DOM nodes allocated per document (covers 16 MiB specifications such as WHATWG HTML
/// while capping formatting-element amplification).
pub(super) const MAX_HTML_DOM_NODES: usize = 1_000_000;
/// Bounds cumulative element attributes allocated per document (7.6× WHATWG HTML's ~262k attributes
/// while capping formatting-element attribute-list cloning amplification).
pub(super) const MAX_HTML_DOM_ATTRIBUTES: usize = 2_000_000;
/// Bounds total DOM nodes allocated when sanitizing inline metadata HTML fragments.
pub(super) const MAX_HTML_FRAGMENT_NODES: usize = 100_000;
/// Bounds cumulative element attributes allocated when sanitizing inline metadata HTML fragments.
pub(super) const MAX_HTML_FRAGMENT_ATTRIBUTES: usize = 200_000;

pub(super) const HTML_PARSE_CHUNK_BYTES: usize = 4 * 1024;

const HTML_DEPTH_CACHE_SIZE: usize = 4;
const TAG_BODY: &str = "body";

#[derive(Clone, Copy)]
pub(super) struct HtmlParseLimits {
    pub(super) depth: u32,
    pub(super) nodes: usize,
    pub(super) attributes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HtmlParseLimit {
    Depth { max_depth: u32 },
    Nodes { max_nodes: usize },
    Attributes { max_attrs: usize },
}

impl HtmlParseLimit {
    pub(super) fn into_error(self) -> AdfontesError {
        let detail = match self {
            Self::Depth { max_depth } => {
                format!("HTML DOM nesting exceeded {max_depth}-level limit")
            }
            Self::Nodes { max_nodes } => {
                format!("HTML DOM node count exceeded {max_nodes}-node limit")
            }
            Self::Attributes { max_attrs } => {
                format!("HTML DOM attribute count exceeded {max_attrs}-attribute limit")
            }
        };
        AdfontesError::Extraction {
            format: HTML_FORMAT_LABEL,
            detail,
        }
    }
}

pub(super) fn parse_html_document_bounded(
    html: &str,
    limits: HtmlParseLimits,
) -> Result<Html, HtmlParseLimit> {
    let exceeded = Rc::new(Cell::new(None));
    let sink = BoundedHtmlTreeSink::new(Html::new_document(), limits, Rc::clone(&exceeded));
    let tree_builder = TreeBuilder::new(sink, TreeBuilderOpts::default());
    drive_bounded_tokenizer(html, tree_builder, TokenizerOpts::default(), &exceeded)
}

pub(super) fn parse_html_fragment_bounded(
    fragment: &str,
    limits: HtmlParseLimits,
) -> Result<Html, HtmlParseLimit> {
    let exceeded = Rc::new(Cell::new(None));
    let sink = BoundedHtmlTreeSink::new(Html::new_fragment(), limits, Rc::clone(&exceeded));
    let context_name = QualName::new(
        None,
        html5ever::ns!(html),
        html5ever::LocalName::from(TAG_BODY),
    );
    let context_elem = html5ever::tree_builder::create_element(&sink, context_name, Vec::new());
    let tree_builder =
        TreeBuilder::new_for_fragment(sink, context_elem, None, TreeBuilderOpts::default());
    let tokenizer_opts = TokenizerOpts {
        initial_state: Some(tree_builder.tokenizer_state_for_context_elem(false)),
        ..TokenizerOpts::default()
    };
    drive_bounded_tokenizer(fragment, tree_builder, tokenizer_opts, &exceeded)
}

fn drive_bounded_tokenizer(
    input: &str,
    tree_builder: TreeBuilder<InnerNodeHandle, BoundedHtmlTreeSink>,
    tokenizer_opts: TokenizerOpts,
    exceeded: &Rc<Cell<Option<HtmlParseLimit>>>,
) -> Result<Html, HtmlParseLimit> {
    let token_sink = BoundedTokenSink {
        inner: tree_builder,
        exceeded: Rc::clone(exceeded),
    };
    let tokenizer = Tokenizer::new(token_sink, tokenizer_opts);
    let input_buffer = BufferQueue::default();
    let mut next_reparent_audit = 1_u64;

    let mut offset = 0_usize;
    while offset < input.len() {
        let end = input.ceil_char_boundary(offset.saturating_add(HTML_PARSE_CHUNK_BYTES));
        input_buffer.push_back(StrTendril::from_slice(&input[offset..end]));
        offset = end;

        while exceeded.get().is_none()
            && !matches!(tokenizer.feed(&input_buffer), TokenizerResult::Done)
        {}

        if let Some(limit) = exceeded.get() {
            return Err(limit);
        }
        let reparents = tokenizer.sink.inner.sink.reparent_ops.get();
        if reparents >= next_reparent_audit {
            tokenizer.sink.inner.sink.audit_tree_depth();
            if let Some(limit) = exceeded.get() {
                return Err(limit);
            }
            next_reparent_audit = reparents.saturating_mul(2).max(1);
        }
    }

    tokenizer.end();
    if let Some(limit) = exceeded.get() {
        return Err(limit);
    }
    if tokenizer.sink.inner.sink.reparented_since_audit.get() {
        tokenizer.sink.inner.sink.audit_tree_depth();
        if let Some(limit) = exceeded.get() {
            return Err(limit);
        }
    }
    Ok(tokenizer.sink.inner.sink.finish())
}

struct BoundedTokenSink {
    inner: TreeBuilder<InnerNodeHandle, BoundedHtmlTreeSink>,
    exceeded: Rc<Cell<Option<HtmlParseLimit>>>,
}

impl TokenSink for BoundedTokenSink {
    type Handle = InnerNodeHandle;

    fn process_token(&self, token: Token, line_number: u64) -> TokenSinkResult<Self::Handle> {
        if self.exceeded.get().is_some() {
            return TokenSinkResult::Continue;
        }
        self.inner.process_token(token, line_number)
    }

    fn end(&self) {
        if self.exceeded.get().is_none() {
            self.inner.end();
        }
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.exceeded.get().is_none()
            && self
                .inner
                .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

struct BoundedHtmlTreeSink {
    inner: HtmlTreeSink,
    depth_cache: Cell<[Option<(InnerNodeHandle, u32)>; HTML_DEPTH_CACHE_SIZE]>,
    next_cache_slot: Cell<usize>,
    attr_count: Cell<usize>,
    reparent_ops: Cell<u64>,
    reparented_since_audit: Cell<bool>,
    exceeded: Rc<Cell<Option<HtmlParseLimit>>>,
    limits: HtmlParseLimits,
}

impl BoundedHtmlTreeSink {
    fn new(
        html: Html,
        limits: HtmlParseLimits,
        exceeded: Rc<Cell<Option<HtmlParseLimit>>>,
    ) -> Self {
        Self {
            inner: HtmlTreeSink::new(html),
            depth_cache: Cell::new([None; HTML_DEPTH_CACHE_SIZE]),
            next_cache_slot: Cell::new(0),
            attr_count: Cell::new(0),
            reparent_ops: Cell::new(0),
            reparented_since_audit: Cell::new(false),
            exceeded,
            limits,
        }
    }

    fn audit_tree_depth(&self) {
        self.reparented_since_audit.set(false);
        let html = self.inner.0.borrow();
        let mut stack = vec![(html.tree.root(), 0_u32)];
        while let Some((node, depth)) = stack.pop() {
            if depth > self.limits.depth {
                self.record_limit(HtmlParseLimit::Depth {
                    max_depth: self.limits.depth,
                });
                return;
            }
            let next_depth = depth.saturating_add(1);
            for child in node.children() {
                stack.push((child, next_depth));
            }
        }
    }

    fn record_attrs(&self, added: usize) -> bool {
        if added == 0 {
            return false;
        }
        let total = self.attr_count.get().saturating_add(added);
        self.attr_count.set(total);
        if total > self.limits.attributes {
            self.record_limit(HtmlParseLimit::Attributes {
                max_attrs: self.limits.attributes,
            });
            return true;
        }
        false
    }

    fn after_node_attached(&self, node_id: InnerNodeHandle, depth: u32, shape: ChildShape) {
        match shape {
            ChildShape::Empty => self.cache_depth(node_id, depth),
            ChildShape::EmptyTemplate => {
                self.check_depth(depth.saturating_add(1));
                self.cache_depth(node_id, depth);
            }
            ChildShape::Subtree => {
                self.note_reparent();
                self.cache_depth(node_id, depth);
            }
        }
    }

    fn classify_children(&self, node_id: InnerNodeHandle) -> ChildShape {
        let html = self.inner.0.borrow();
        let Some(node) = html.tree.get(node_id) else {
            return ChildShape::Empty;
        };
        let mut saw_empty_fragment = false;
        for child in node.children() {
            if matches!(child.value(), Node::Fragment) && !child.has_children() {
                saw_empty_fragment = true;
            } else {
                return ChildShape::Subtree;
            }
        }
        if saw_empty_fragment {
            ChildShape::EmptyTemplate
        } else {
            ChildShape::Empty
        }
    }

    fn parent_of(&self, node_id: InnerNodeHandle) -> Option<InnerNodeHandle> {
        self.inner
            .0
            .borrow()
            .tree
            .get(node_id)
            .and_then(|node| node.parent().map(|parent| parent.id()))
    }

    /// Returns the node's depth in `ego_tree`, accelerated by a small cache invalidated on detach
    /// or subtree reparenting so `ego_tree` remains the sole source of truth.
    fn node_depth(&self, node_id: InnerNodeHandle) -> u32 {
        for entry in self.depth_cache.get() {
            if let Some((cached_id, depth)) = entry
                && cached_id == node_id
            {
                return depth;
            }
        }
        let depth = self.compute_exact_depth(node_id);
        self.cache_depth(node_id, depth);
        depth
    }

    fn compute_exact_depth(&self, node_id: InnerNodeHandle) -> u32 {
        let html = self.inner.0.borrow();
        let Some(mut current) = html.tree.get(node_id) else {
            return 0;
        };
        let mut depth = 0_u32;
        while let Some(parent) = current.parent() {
            depth = depth.saturating_add(1);
            if depth > self.limits.depth {
                return depth;
            }
            current = parent;
        }
        depth
    }

    fn note_reparent(&self) {
        self.reparent_ops
            .set(self.reparent_ops.get().saturating_add(1));
        self.reparented_since_audit.set(true);
        self.clear_depth_cache();
    }

    fn cache_depth(&self, node_id: InnerNodeHandle, depth: u32) {
        let mut cache = self.depth_cache.get();
        for slot in &mut cache {
            if slot.is_some_and(|(cached_id, _)| cached_id == node_id) {
                *slot = Some((node_id, depth));
                self.depth_cache.set(cache);
                return;
            }
        }
        let index = self.next_cache_slot.get();
        cache[index] = Some((node_id, depth));
        self.depth_cache.set(cache);
        self.next_cache_slot
            .set((index + 1) % HTML_DEPTH_CACHE_SIZE);
    }

    fn clear_depth_cache(&self) {
        self.depth_cache.set([None; HTML_DEPTH_CACHE_SIZE]);
        self.next_cache_slot.set(0);
    }

    fn check_nodes(&self) {
        let count = self.inner.0.borrow().tree.values().len();
        if count > self.limits.nodes {
            self.record_limit(HtmlParseLimit::Nodes {
                max_nodes: self.limits.nodes,
            });
        }
    }

    fn check_depth(&self, depth: u32) {
        if depth > self.limits.depth {
            self.record_limit(HtmlParseLimit::Depth {
                max_depth: self.limits.depth,
            });
        }
    }

    fn record_limit(&self, limit: HtmlParseLimit) {
        if self.exceeded.get().is_none() {
            self.exceeded.set(Some(limit));
        }
    }
}

impl TreeSink for BoundedHtmlTreeSink {
    type Output = Html;
    type Handle = InnerNodeHandle;
    type ElemName<'a> = Ref<'a, QualName>;

    fn finish(self) -> Html {
        self.inner.finish()
    }

    fn parse_error(&self, message: Cow<'static, str>) {
        self.inner.parse_error(message);
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.inner.set_quirks_mode(mode);
    }

    fn get_document(&self) -> Self::Handle {
        self.inner.get_document()
    }

    fn same_node(&self, left: &Self::Handle, right: &Self::Handle) -> bool {
        self.inner.same_node(left, right)
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        self.inner.elem_name(target)
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        let attrs = if self.record_attrs(attrs.len()) {
            Vec::new()
        } else {
            attrs
        };
        let id = self.inner.create_element(name, attrs, flags);
        self.check_nodes();
        id
    }

    fn create_comment(&self, text: StrTendril) -> Self::Handle {
        let id = self.inner.create_comment(text);
        self.check_nodes();
        id
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Self::Handle {
        let id = self.inner.create_pi(target, data);
        self.check_nodes();
        id
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        let child_depth = self.node_depth(*parent).saturating_add(1);
        self.check_depth(child_depth);
        match child {
            NodeOrText::AppendNode(node_id) => {
                let shape = self.classify_children(node_id);
                self.inner.append(parent, NodeOrText::AppendNode(node_id));
                self.after_node_attached(node_id, child_depth, shape);
            }
            NodeOrText::AppendText(text) => {
                self.inner.append(parent, NodeOrText::AppendText(text));
                self.check_nodes();
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        if self.parent_of(*element).is_some() {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        self.inner
            .append_doctype_to_document(name, public_id, system_id);
        self.check_nodes();
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        let frag_depth = self.node_depth(*target).saturating_add(1);
        self.check_depth(frag_depth);
        let frag_id = self.inner.get_template_contents(target);
        self.cache_depth(frag_id, frag_depth);
        frag_id
    }

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        let Some(parent_id) = self.parent_of(*sibling) else {
            if let NodeOrText::AppendNode(node_id) = new_node {
                self.clear_depth_cache();
                self.inner
                    .append_before_sibling(sibling, NodeOrText::AppendNode(node_id));
            }
            return;
        };
        let depth = self.node_depth(parent_id).saturating_add(1);
        self.check_depth(depth);
        match new_node {
            NodeOrText::AppendNode(node_id) => {
                let shape = self.classify_children(node_id);
                self.inner
                    .append_before_sibling(sibling, NodeOrText::AppendNode(node_id));
                self.after_node_attached(node_id, depth, shape);
            }
            NodeOrText::AppendText(text) => {
                self.inner
                    .append_before_sibling(sibling, NodeOrText::AppendText(text));
                self.check_nodes();
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        if self.record_attrs(attrs.len()) {
            return;
        }
        self.inner.add_attrs_if_missing(target, attrs);
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        self.clear_depth_cache();
        self.inner.remove_from_parent(target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        self.note_reparent();
        self.inner.reparent_children(node, new_parent);
    }

    fn mark_script_already_started(&self, node: &Self::Handle) {
        self.inner.mark_script_already_started(node);
    }
}

type InnerNodeHandle = <HtmlTreeSink as TreeSink>::Handle;

#[derive(Clone, Copy)]
enum ChildShape {
    Empty,
    EmptyTemplate,
    Subtree,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_from_parent_and_detached_sibling_reset_depth_without_false_positives() {
        let exceeded = Rc::new(Cell::new(None));
        let sink = BoundedHtmlTreeSink::new(
            Html::new_document(),
            HtmlParseLimits {
                depth: 3,
                nodes: 100,
                attributes: 100,
            },
            Rc::clone(&exceeded),
        );
        let div_name = QualName::new(
            None,
            html5ever::ns!(html),
            html5ever::LocalName::from("div"),
        );
        let doc = sink.get_document();
        let level_one = sink.create_element(div_name.clone(), Vec::new(), ElementFlags::default());
        let level_two = sink.create_element(div_name.clone(), Vec::new(), ElementFlags::default());
        let level_three =
            sink.create_element(div_name.clone(), Vec::new(), ElementFlags::default());
        let detached_child =
            sink.create_element(div_name.clone(), Vec::new(), ElementFlags::default());
        let detached_orphan = sink.create_element(div_name, Vec::new(), ElementFlags::default());

        // Attach chain to exact max_depth (3), then detach `level_three` and append to it while detached.
        sink.append(&doc, NodeOrText::AppendNode(level_one));
        sink.append(&level_one, NodeOrText::AppendNode(level_two));
        sink.append(&level_two, NodeOrText::AppendNode(level_three));
        sink.remove_from_parent(&level_three);
        sink.append(&level_three, NodeOrText::AppendNode(detached_child));
        // Appending before a detached sibling matches `scraper` (no-op detach, no depth violation).
        sink.append_before_sibling(&level_three, NodeOrText::AppendNode(detached_orphan));
        // Re-attaching `level_three` (now with one child) at depth 1 keeps total depth at 2 <= 3.
        sink.append(&doc, NodeOrText::AppendNode(level_three));

        assert_eq!(exceeded.get(), None);
        assert_eq!(sink.node_depth(detached_child), 2);
    }
}
