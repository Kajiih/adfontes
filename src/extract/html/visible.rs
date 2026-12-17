//! Visibility-filtered iterative view over a parsed `scraper::Html` tree.
//!
//! Enforces the boilerplate and hidden-subtree exclusion policy (skipped tags, `hidden`,
//! `aria-hidden="true"`, `cssparser`-validated invisible inline styles, and `KaTeX`/`LaTeXML`
//! duplicate/chrome classes) at construction time so content walkers cannot descend into hidden
//! subtrees by omission.

use scraper::node::{Element, Node};
use scraper::{ElementRef, Html};

use crate::extract::css::is_hidden_inline_style;

const TAG_SCRIPT: &str = "script";
const SKIPPED_HTML_TAGS: &[&str] = &[
    "head", "style", "noscript", "svg", "canvas", "template", "iframe", "nav", "footer", "aside",
    "form", "button", "select", "textarea", "input",
];

/// An `HTML5` element verified to pass visibility and boilerplate filtering along with every
/// ancestor visited to reach it.
///
/// Never wraps a `<script>` element; visible `MathJax` v2 scripts are surfaced separately as
/// [`MathTexScript`].
#[derive(Clone, Copy)]
pub(super) struct VisibleElement<'a>(ElementRef<'a>);

impl<'a> VisibleElement<'a> {
    /// Returns the document's root element when present and visible, without panicking on empty
    /// fragment trees.
    #[must_use]
    pub(super) fn from_document(document: &'a Html) -> Option<Self> {
        let root = document.tree.root().children().find_map(ElementRef::wrap)?;
        visible_element(root)
    }

    /// Returns the lowercase `HTML5` element tag name.
    #[must_use]
    pub(super) fn tag(self) -> &'a str {
        self.0.value().name()
    }

    /// Returns the raw value of attribute `name`, if present.
    #[must_use]
    pub(super) fn attr(self, name: &str) -> Option<&'a str> {
        self.0.value().attr(name)
    }

    /// Returns `true` when `target` appears as a whitespace-separated token in `class`.
    #[must_use]
    pub(super) fn has_class(self, target: &str) -> bool {
        has_class_attr(self.0.value(), target)
    }

    /// Iterates direct visible child elements in document order, skipping all `<script>` tags.
    pub(super) fn child_elements(self) -> impl Iterator<Item = Self> + 'a {
        self.0
            .children()
            .filter_map(ElementRef::wrap)
            .filter_map(visible_element)
    }

    /// Collects raw descendant text excluding `<script>` and all hidden or skipped subtrees.
    #[must_use]
    pub(super) fn collect_raw_text(self) -> String {
        let mut collector = RawTextCollector {
            output: String::new(),
        };
        let mut stack = Vec::new();
        push_children_reversed(self.0, &mut stack);
        drain_visible_stack(stack, ScriptPolicy::SkipAll, &mut collector);
        collector.output
    }

    /// Searches visible descendant elements in iterative pre-order, skipping all `<script>` tags
    /// and returning the first value yielded by `predicate`.
    pub(super) fn find_descendant<T>(
        self,
        mut predicate: impl FnMut(Self) -> DescendantMatch<T>,
    ) -> Option<T> {
        let mut stack: Vec<ElementRef<'a>> = self
            .0
            .children()
            .rev()
            .filter_map(ElementRef::wrap)
            .collect();
        while let Some(element) = stack.pop() {
            let Some(visible) = visible_element(element) else {
                continue;
            };
            match predicate(visible) {
                DescendantMatch::Found(found) => return Some(found),
                DescendantMatch::SkipSubtree => continue,
                DescendantMatch::Descend => {}
            }
            stack.extend(element.children().rev().filter_map(ElementRef::wrap));
        }
        None
    }

    /// Walks `self` and its visible descendants iteratively, surfacing non-hidden `MathJax` v2
    /// `<script type="math/tex...">` nodes via [`VisibleVisitor::math_script`].
    pub(super) fn walk_subtree<V: VisibleVisitor<'a>>(self, visitor: &mut V) {
        let mut stack = Vec::new();
        if enter_visible(self, visitor, &mut stack) {
            drain_visible_stack(stack, ScriptPolicy::IncludeMathTex, visitor);
        }
    }

    /// Walks the visible children of `self` iteratively without visiting `self`, surfacing
    /// non-hidden `MathJax` v2 `<script type="math/tex...">` nodes.
    pub(super) fn walk_children<V: VisibleVisitor<'a>>(self, visitor: &mut V) {
        let mut stack = Vec::new();
        push_children_reversed(self.0, &mut stack);
        drain_visible_stack(stack, ScriptPolicy::IncludeMathTex, visitor);
    }
}

/// A non-hidden `MathJax` v2 `<script type="math/tex...">` element with its display mode parsed.
#[derive(Clone, Copy)]
pub(super) struct MathTexScript<'a> {
    element: ElementRef<'a>,
    is_display: bool,
}

impl<'a> MathTexScript<'a> {
    /// Returns `true` when the script's `type` attribute includes `mode=display`.
    #[must_use]
    pub(super) const fn is_display(self) -> bool {
        self.is_display
    }

    /// Invokes `on_chunk` for each raw text child of the `<script>` element without allocating.
    pub(super) fn for_each_text(self, mut on_chunk: impl FnMut(&'a str)) {
        for child in self.element.children() {
            if let Node::Text(chunk) = child.value() {
                on_chunk(chunk.text.as_ref());
            }
        }
    }
}

/// Traversal decision returned by [`VisibleVisitor::enter`].
pub(super) enum WalkAction<S> {
    /// Do not descend into this element's children or call [`VisibleVisitor::exit`].
    Skip,
    /// Descend into visible children without scheduling an [`VisibleVisitor::exit`] callback.
    Descend,
    /// Descend into visible children and pass the payload to [`VisibleVisitor::exit`] afterward.
    DescendWith(S),
}

/// Search decision returned by [`VisibleElement::find_descendant`].
pub(super) enum DescendantMatch<T> {
    /// Stop traversal immediately and return this match.
    Found(T),
    /// Continue traversal without visiting this element's descendants.
    SkipSubtree,
    /// Visit this element's visible descendants.
    Descend,
}

/// Visitor driven by the iterative visibility-filtered tree walker.
pub(super) trait VisibleVisitor<'a> {
    /// State carried to [`Self::exit`] when [`Self::enter`] returns [`WalkAction::DescendWith`].
    type Exit;

    /// Called when entering a visible non-script element.
    fn enter(&mut self, element: VisibleElement<'a>) -> WalkAction<Self::Exit>;

    /// Called after leaving an element whose [`Self::enter`] returned [`WalkAction::DescendWith`].
    fn exit(&mut self, exit: Self::Exit);

    /// Called for each text node inside a visible subtree.
    fn text(&mut self, text: &'a str);

    /// Called for non-hidden `MathJax` v2 `<script type="math/tex...">` elements during document
    /// walks; fragment and raw-text walks skip all scripts.
    fn math_script(&mut self, _script: MathTexScript<'a>) {}
}

/// Walks all visible nodes in a parsed `HTML5` fragment iteratively, skipping every `<script>`.
pub(super) fn walk_fragment<'a, V: VisibleVisitor<'a>>(fragment: &'a Html, visitor: &mut V) {
    let mut stack = Vec::new();
    for child in fragment.tree.root().children().rev() {
        if let Some(element) = ElementRef::wrap(child) {
            stack.push(WalkFrame::Element(element));
        } else if let Node::Text(chunk) = child.value() {
            stack.push(WalkFrame::Text(chunk.text.as_ref()));
        }
    }
    drain_visible_stack(stack, ScriptPolicy::SkipAll, visitor);
}

struct RawTextCollector {
    output: String,
}

impl<'a> VisibleVisitor<'a> for RawTextCollector {
    type Exit = ();

    fn enter(&mut self, _element: VisibleElement<'a>) -> WalkAction<Self::Exit> {
        WalkAction::Descend
    }

    fn exit(&mut self, (): Self::Exit) {}

    fn text(&mut self, text: &'a str) {
        self.output.push_str(text);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptPolicy {
    SkipAll,
    IncludeMathTex,
}

enum WalkFrame<'a, S> {
    Element(ElementRef<'a>),
    Exit(S),
    Text(&'a str),
}

fn drain_visible_stack<'a, V: VisibleVisitor<'a>>(
    mut stack: Vec<WalkFrame<'a, V::Exit>>,
    scripts: ScriptPolicy,
    visitor: &mut V,
) {
    while let Some(frame) = stack.pop() {
        match frame {
            WalkFrame::Text(text) => visitor.text(text),
            WalkFrame::Exit(exit) => visitor.exit(exit),
            WalkFrame::Element(raw) => match classify_element(raw, scripts) {
                ClassifiedElement::Skip => {}
                ClassifiedElement::MathTex(script) => visitor.math_script(script),
                ClassifiedElement::Visible(visible) => {
                    let _ = enter_visible(visible, visitor, &mut stack);
                }
            },
        }
    }
}

fn enter_visible<'a, V: VisibleVisitor<'a>>(
    visible: VisibleElement<'a>,
    visitor: &mut V,
    stack: &mut Vec<WalkFrame<'a, V::Exit>>,
) -> bool {
    match visitor.enter(visible) {
        WalkAction::Skip => false,
        WalkAction::Descend => {
            push_children_reversed(visible.0, stack);
            true
        }
        WalkAction::DescendWith(exit) => {
            stack.push(WalkFrame::Exit(exit));
            push_children_reversed(visible.0, stack);
            true
        }
    }
}

fn push_children_reversed<'a, S>(element: ElementRef<'a>, stack: &mut Vec<WalkFrame<'a, S>>) {
    for child in element.children().rev() {
        if let Some(child_element) = ElementRef::wrap(child) {
            stack.push(WalkFrame::Element(child_element));
        } else if let Node::Text(chunk) = child.value() {
            stack.push(WalkFrame::Text(chunk.text.as_ref()));
        }
    }
}

fn visible_element(element: ElementRef<'_>) -> Option<VisibleElement<'_>> {
    match classify_element(element, ScriptPolicy::SkipAll) {
        ClassifiedElement::Visible(visible) => Some(visible),
        ClassifiedElement::Skip | ClassifiedElement::MathTex(_) => None,
    }
}

enum ClassifiedElement<'a> {
    Skip,
    Visible(VisibleElement<'a>),
    MathTex(MathTexScript<'a>),
}

fn classify_element(element: ElementRef<'_>, scripts: ScriptPolicy) -> ClassifiedElement<'_> {
    let value = element.value();
    let tag = value.name();
    if should_skip_element(tag, value) {
        return ClassifiedElement::Skip;
    }
    if tag == TAG_SCRIPT {
        if scripts == ScriptPolicy::IncludeMathTex
            && let Some(script) = parse_math_tex_script(element)
        {
            return ClassifiedElement::MathTex(script);
        }
        return ClassifiedElement::Skip;
    }
    ClassifiedElement::Visible(VisibleElement(element))
}

fn should_skip_element(tag_lower: &str, element: &Element) -> bool {
    SKIPPED_HTML_TAGS.contains(&tag_lower)
        || is_explicitly_hidden(element)
        || has_aria_hidden_true(element)
        || has_class_attr(element, "katex-html")
        || has_class_attr(element, "ltx_page_navbar")
        || has_class_attr(element, "ltx_page_footer")
}

fn parse_math_tex_script(element: ElementRef<'_>) -> Option<MathTexScript<'_>> {
    let script_type = element.value().attr("type")?;
    if !contains_ascii_case_insensitive(script_type, "math/tex") {
        return None;
    }
    Some(MathTexScript {
        element,
        is_display: contains_ascii_case_insensitive(script_type, "mode=display"),
    })
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle_bytes.len())
        .any(|window| window.eq_ignore_ascii_case(needle_bytes))
}

fn is_explicitly_hidden(element: &Element) -> bool {
    element.attr("hidden").is_some() || element.attr("style").is_some_and(is_hidden_inline_style)
}

fn has_aria_hidden_true(element: &Element) -> bool {
    element
        .attr("aria-hidden")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

fn has_class_attr(element: &Element, target: &str) -> bool {
    element
        .attr("class")
        .is_some_and(|classes| classes.split_whitespace().any(|token| token == target))
}
