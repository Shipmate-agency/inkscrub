use std::borrow::Cow;

pub const NONE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Tag {
    Document,
    Html,
    Head,
    Title,
    Body,
    Header,
    Footer,
    Nav,
    Main,
    Aside,
    Section,
    Article,
    Div,
    Span,
    P,
    H1,
    H2,
    H3,
    H4,
    H5,
    H6,
    A,
    Button,
    Input,
    Select,
    Option,
    Optgroup,
    Textarea,
    Label,
    Form,
    Fieldset,
    Legend,
    Dialog,
    Details,
    Summary,
    Table,
    Thead,
    Tbody,
    Tfoot,
    Tr,
    Th,
    Td,
    Caption,
    Ul,
    Ol,
    Li,
    Dl,
    Dt,
    Dd,
    Pre,
    Code,
    Blockquote,
    Img,
    Svg,
    Script,
    Style,
    Noscript,
    Template,
    Iframe,
    Br,
    Hr,
    Strong,
    Em,
    B,
    I,
    Small,
    Mark,
    Time,
    Other(Box<str>),
}

impl Tag {
    #[inline]
    pub fn from_bytes(raw: &[u8]) -> Self {
        let mut buf = [0u8; 16];
        if raw.len() <= 16 {
            for (i, &b) in raw.iter().enumerate() {
                buf[i] = b.to_ascii_lowercase();
            }
            match &buf[..raw.len()] {
                b"html" => return Tag::Html,
                b"head" => return Tag::Head,
                b"title" => return Tag::Title,
                b"body" => return Tag::Body,
                b"header" => return Tag::Header,
                b"footer" => return Tag::Footer,
                b"nav" => return Tag::Nav,
                b"main" => return Tag::Main,
                b"aside" => return Tag::Aside,
                b"section" => return Tag::Section,
                b"article" => return Tag::Article,
                b"div" => return Tag::Div,
                b"span" => return Tag::Span,
                b"p" => return Tag::P,
                b"h1" => return Tag::H1,
                b"h2" => return Tag::H2,
                b"h3" => return Tag::H3,
                b"h4" => return Tag::H4,
                b"h5" => return Tag::H5,
                b"h6" => return Tag::H6,
                b"a" => return Tag::A,
                b"button" => return Tag::Button,
                b"input" => return Tag::Input,
                b"select" => return Tag::Select,
                b"option" => return Tag::Option,
                b"optgroup" => return Tag::Optgroup,
                b"textarea" => return Tag::Textarea,
                b"label" => return Tag::Label,
                b"form" => return Tag::Form,
                b"fieldset" => return Tag::Fieldset,
                b"legend" => return Tag::Legend,
                b"dialog" => return Tag::Dialog,
                b"details" => return Tag::Details,
                b"summary" => return Tag::Summary,
                b"table" => return Tag::Table,
                b"thead" => return Tag::Thead,
                b"tbody" => return Tag::Tbody,
                b"tfoot" => return Tag::Tfoot,
                b"tr" => return Tag::Tr,
                b"th" => return Tag::Th,
                b"td" => return Tag::Td,
                b"caption" => return Tag::Caption,
                b"ul" => return Tag::Ul,
                b"ol" => return Tag::Ol,
                b"li" => return Tag::Li,
                b"dl" => return Tag::Dl,
                b"dt" => return Tag::Dt,
                b"dd" => return Tag::Dd,
                b"pre" => return Tag::Pre,
                b"code" => return Tag::Code,
                b"blockquote" => return Tag::Blockquote,
                b"img" => return Tag::Img,
                b"svg" => return Tag::Svg,
                b"script" => return Tag::Script,
                b"style" => return Tag::Style,
                b"noscript" => return Tag::Noscript,
                b"template" => return Tag::Template,
                b"iframe" => return Tag::Iframe,
                b"br" => return Tag::Br,
                b"hr" => return Tag::Hr,
                b"strong" => return Tag::Strong,
                b"em" => return Tag::Em,
                b"b" => return Tag::B,
                b"i" => return Tag::I,
                b"small" => return Tag::Small,
                b"mark" => return Tag::Mark,
                b"time" => return Tag::Time,
                _ => {}
            }
        }
        let s = String::from_utf8_lossy(raw).to_ascii_lowercase();
        Tag::Other(s.into_boxed_str())
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Tag::Document => "#document",
            Tag::Html => "html",
            Tag::Head => "head",
            Tag::Title => "title",
            Tag::Body => "body",
            Tag::Header => "header",
            Tag::Footer => "footer",
            Tag::Nav => "nav",
            Tag::Main => "main",
            Tag::Aside => "aside",
            Tag::Section => "section",
            Tag::Article => "article",
            Tag::Div => "div",
            Tag::Span => "span",
            Tag::P => "p",
            Tag::H1 => "h1",
            Tag::H2 => "h2",
            Tag::H3 => "h3",
            Tag::H4 => "h4",
            Tag::H5 => "h5",
            Tag::H6 => "h6",
            Tag::A => "a",
            Tag::Button => "button",
            Tag::Input => "input",
            Tag::Select => "select",
            Tag::Option => "option",
            Tag::Optgroup => "optgroup",
            Tag::Textarea => "textarea",
            Tag::Label => "label",
            Tag::Form => "form",
            Tag::Fieldset => "fieldset",
            Tag::Legend => "legend",
            Tag::Dialog => "dialog",
            Tag::Details => "details",
            Tag::Summary => "summary",
            Tag::Table => "table",
            Tag::Thead => "thead",
            Tag::Tbody => "tbody",
            Tag::Tfoot => "tfoot",
            Tag::Tr => "tr",
            Tag::Th => "th",
            Tag::Td => "td",
            Tag::Caption => "caption",
            Tag::Ul => "ul",
            Tag::Ol => "ol",
            Tag::Li => "li",
            Tag::Dl => "dl",
            Tag::Dt => "dt",
            Tag::Dd => "dd",
            Tag::Pre => "pre",
            Tag::Code => "code",
            Tag::Blockquote => "blockquote",
            Tag::Img => "img",
            Tag::Svg => "svg",
            Tag::Script => "script",
            Tag::Style => "style",
            Tag::Noscript => "noscript",
            Tag::Template => "template",
            Tag::Iframe => "iframe",
            Tag::Br => "br",
            Tag::Hr => "hr",
            Tag::Strong => "strong",
            Tag::Em => "em",
            Tag::B => "b",
            Tag::I => "i",
            Tag::Small => "small",
            Tag::Mark => "mark",
            Tag::Time => "time",
            Tag::Other(s) => s,
        }
    }

    #[inline]
    pub fn is_void(&self) -> bool {
        match self {
            Tag::Br | Tag::Hr | Tag::Img | Tag::Input => true,
            Tag::Other(s) => matches!(
                s.as_ref(),
                "area"
                    | "base"
                    | "col"
                    | "embed"
                    | "link"
                    | "meta"
                    | "param"
                    | "source"
                    | "track"
                    | "wbr"
            ),
            _ => false,
        }
    }
}

#[derive(Debug)]
pub enum NodeKind<'a> {
    Document,
    Element(Tag),
    Text(Cow<'a, str>),
}

#[derive(Debug)]
pub struct Attr<'a> {
    pub name: Cow<'a, str>,
    pub value: Cow<'a, str>,
}

#[derive(Debug)]
pub struct DomNode<'a> {
    pub kind: NodeKind<'a>,
    pub parent: u32,
    pub first_child: u32,
    pub last_child: u32,
    pub next_sibling: u32,
    pub attr_start: u32,
    pub attr_len: u16,
}

pub struct ArenaDom<'a> {
    pub nodes: Vec<DomNode<'a>>,
    pub attrs: Vec<Attr<'a>>,
    pub stylesheets: Vec<&'a str>,
    pub comments: Vec<&'a str>,
    pub templates: Vec<&'a str>,
    pub svgs: Vec<&'a str>,
    pub(crate) svg_ids: Vec<Cow<'a, str>>,
    pub(crate) svg_testids: Vec<Cow<'a, str>>,
    pub(crate) svg_hrefs: Vec<Cow<'a, str>>,
    pub title_node: Option<u32>,
    pub body_node: Option<u32>,
}

impl<'a> ArenaDom<'a> {
    #[inline]
    pub fn node(&self, id: u32) -> &DomNode<'a> {
        &self.nodes[id as usize]
    }

    #[inline]
    pub fn tag(&self, id: u32) -> Option<&Tag> {
        match &self.nodes[id as usize].kind {
            NodeKind::Element(t) => Some(t),
            _ => None,
        }
    }

    #[inline]
    pub fn attrs(&self, id: u32) -> &[Attr<'a>] {
        let n = &self.nodes[id as usize];
        let s = n.attr_start as usize;
        let e = s + n.attr_len as usize;
        &self.attrs[s..e]
    }

    #[inline]
    pub fn attr(&self, id: u32, name: &str) -> Option<&str> {
        for a in self.attrs(id) {
            if a.name.as_ref() == name {
                return Some(a.value.as_ref());
            }
        }
        None
    }

    #[inline]
    pub fn has_attr(&self, id: u32, name: &str) -> bool {
        self.attrs(id).iter().any(|a| a.name.as_ref() == name)
    }

    #[inline]
    pub fn children(&self, id: u32) -> ChildIter<'_, 'a> {
        ChildIter {
            dom: self,
            cur: self.nodes[id as usize].first_child,
        }
    }

    #[inline]
    fn append_child(&mut self, parent: u32, child: u32) {
        self.nodes[child as usize].parent = parent;
        let last = self.nodes[parent as usize].last_child;
        if last == NONE {
            self.nodes[parent as usize].first_child = child;
            self.nodes[parent as usize].last_child = child;
        } else {
            self.nodes[last as usize].next_sibling = child;
            self.nodes[parent as usize].last_child = child;
        }
    }
}

pub struct ChildIter<'d, 'a> {
    dom: &'d ArenaDom<'a>,
    cur: u32,
}

impl<'d, 'a> Iterator for ChildIter<'d, 'a> {
    type Item = u32;
    #[inline]
    fn next(&mut self) -> Option<u32> {
        if self.cur == NONE {
            return None;
        }
        let id = self.cur;
        self.cur = self.dom.nodes[id as usize].next_sibling;
        Some(id)
    }
}

/// Maximum open-element stack depth to prevent stack-overflow DoS on pathological
/// deeply-nested malformed HTML (e.g., 50,000 unclosed `<div>` tags).
pub const MAX_NESTING_DEPTH: usize = 256;

/// Parse HTML into a flat, zero-copy intrusive arena DOM.
pub fn parse_html<'a>(html: &'a str) -> ArenaDom<'a> {
    let bytes = html.as_bytes();
    let len = bytes.len();

    let est_nodes = (len / 48).clamp(64, 262_144);
    let mut dom = ArenaDom {
        nodes: Vec::with_capacity(est_nodes),
        attrs: Vec::with_capacity(est_nodes),
        stylesheets: Vec::with_capacity(4),
        comments: Vec::new(),
        templates: Vec::new(),
        svgs: Vec::new(),
        svg_ids: Vec::new(),
        svg_testids: Vec::new(),
        svg_hrefs: Vec::new(),
        title_node: None,
        body_node: None,
    };

    // Node 0: #document
    dom.nodes.push(DomNode {
        kind: NodeKind::Document,
        parent: NONE,
        first_child: NONE,
        last_child: NONE,
        next_sibling: NONE,
        attr_start: 0,
        attr_len: 0,
    });

    let mut stack: Vec<u32> = Vec::with_capacity(64);
    stack.push(0);

    let mut i = 0usize;
    while i < len {
        // Fast scan to next '<'
        let text_start = i;
        match bytes[i..].iter().position(|&b| b == b'<') {
            Some(rel) => i += rel,
            None => i = len,
        }
        if i > text_start {
            let slice = &html[text_start..i];
            if !is_all_ascii_whitespace(slice.as_bytes()) {
                let decoded = decode_entities(slice);
                let parent = *stack.last().unwrap_or(&0);
                let tid = dom.nodes.len() as u32;
                dom.nodes.push(DomNode {
                    kind: NodeKind::Text(decoded),
                    parent: NONE,
                    first_child: NONE,
                    last_child: NONE,
                    next_sibling: NONE,
                    attr_start: 0,
                    attr_len: 0,
                });
                dom.append_child(parent, tid);
            }
        }
        if i >= len {
            break;
        }

        // Now bytes[i] == b'<'
        if i + 1 >= len {
            break;
        }
        let next = bytes[i + 1];

        // Comment / DOCTYPE / CDATA
        if next == b'!' {
            if i + 3 < len && bytes[i + 2] == b'-' && bytes[i + 3] == b'-' {
                let cstart = i + 4;
                if let Some(end_rel) = find_bytes(&bytes[cstart..], b"-->") {
                    let comment_str = &html[cstart..cstart + end_rel];
                    let trimmed = comment_str.trim();
                    if !trimmed.is_empty() {
                        dom.comments.push(trimmed);
                    }
                    i = cstart + end_rel + 3;
                } else {
                    let comment_str = html[cstart..].trim();
                    if !comment_str.is_empty() {
                        dom.comments.push(comment_str);
                    }
                    break;
                }
                continue;
            }
            if i + 8 < len && &bytes[i + 2..i + 9] == b"[CDATA[" {
                let cstart = i + 9;
                if let Some(end_rel) = find_bytes(&bytes[cstart..], b"]]>") {
                    i = cstart + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }
            // DOCTYPE or other declaration: skip to '>'
            i += 2;
            while i < len && bytes[i] != b'>' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }

        // Processing instruction <?...?>
        if next == b'?' {
            i += 2;
            while i < len && bytes[i] != b'>' {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            continue;
        }

        // Closing tag </tag>
        if next == b'/' {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let name_start = j;
            while j < len && is_tag_name_byte(bytes[j]) {
                j += 1;
            }
            let close_tag = Tag::from_bytes(&bytes[name_start..j]);
            while j < len && bytes[j] != b'>' {
                j += 1;
            }
            i = if j < len { j + 1 } else { len };

            // Pop matching tag from stack (exact match to Python HTMLParser / standard recovery)
            for idx in (1..stack.len()).rev() {
                if dom.tag(stack[idx]) == Some(&close_tag) {
                    stack.truncate(idx);
                    break;
                }
            }
            continue;
        }

        // Start tag <tag ...>
        if !next.is_ascii_alphabetic() {
            // Stray '<' treated as literal text
            let parent = *stack.last().unwrap_or(&0);
            let tid = dom.nodes.len() as u32;
            dom.nodes.push(DomNode {
                kind: NodeKind::Text(Cow::Borrowed("<")),
                parent: NONE,
                first_child: NONE,
                last_child: NONE,
                next_sibling: NONE,
                attr_start: 0,
                attr_len: 0,
            });
            dom.append_child(parent, tid);
            i += 1;
            continue;
        }

        let name_start = i + 1;
        let mut j = name_start + 1;
        while j < len && is_tag_name_byte(bytes[j]) {
            j += 1;
        }
        let tag = Tag::from_bytes(&bytes[name_start..j]);
        let attr_start = dom.attrs.len() as u32;
        let mut self_closing = false;

        // Parse attributes
        while j < len {
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= len {
                break;
            }
            if bytes[j] == b'>' {
                j += 1;
                break;
            }
            if bytes[j] == b'/' {
                if j + 1 < len && bytes[j + 1] == b'>' {
                    self_closing = true;
                    j += 2;
                    break;
                }
                j += 1;
                continue;
            }

            // Attribute name
            let an_start = j;
            while j < len
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'='
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            if j == an_start {
                j += 1;
                continue;
            }
            let raw_name = &html[an_start..j];
            let attr_name = lowercase_ascii_cow(raw_name);

            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }

            let attr_val = if j < len && bytes[j] == b'=' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    j += 1;
                    let vstart = j;
                    while j < len && bytes[j] != quote {
                        j += 1;
                    }
                    let raw_val = &html[vstart..j];
                    if j < len {
                        j += 1;
                    }
                    decode_entities(raw_val)
                } else {
                    let vstart = j;
                    while j < len && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                        j += 1;
                    }
                    decode_entities(&html[vstart..j])
                }
            } else {
                Cow::Borrowed("")
            };

            if (dom.attrs.len() as u32 - attr_start) < u16::MAX as u32
                && !dom.attrs[attr_start as usize..].iter().any(|attr| attr.name == attr_name)
            {
                dom.attrs.push(Attr {
                    name: attr_name,
                    value: attr_val,
                });
            }
        }

        let attr_len = (dom.attrs.len() as u32 - attr_start) as u16;
        i = j;

        let is_void = tag.is_void() || (self_closing && tag == Tag::Svg);
        let is_raw_skip = matches!(
            tag,
            Tag::Script | Tag::Style | Tag::Noscript | Tag::Svg | Tag::Template | Tag::Iframe
        );

        // Apply HTML5 implicit auto-closing rules for unclosed tags (<li>, <td>, <tr>, <p>, <option>, etc.)
        auto_close_implicit(&dom, &mut stack, &tag);

        let parent = *stack.last().unwrap_or(&0);
        let nid = dom.nodes.len() as u32;
        if tag == Tag::Title && dom.title_node.is_none() {
            dom.title_node = Some(nid);
        } else if tag == Tag::Body && dom.body_node.is_none() {
            dom.body_node = Some(nid);
        }

        let tag_for_skip = if is_raw_skip && !is_void {
            Some(tag.clone())
        } else {
            None
        };

        dom.nodes.push(DomNode {
            kind: NodeKind::Element(tag),
            parent: NONE,
            first_child: NONE,
            last_child: NONE,
            next_sibling: NONE,
            attr_start,
            attr_len,
        });
        dom.append_child(parent, nid);

        if let Some(skip_tag) = tag_for_skip {
            let content_start = i;
            let (content_end, next_pos) = match skip_tag {
                Tag::Script => find_raw_end_tag(bytes, i, b"script"),
                Tag::Style => find_raw_end_tag(bytes, i, b"style"),
                Tag::Noscript => find_raw_end_tag(bytes, i, b"noscript"),
                Tag::Iframe => find_raw_end_tag(bytes, i, b"iframe"),
                Tag::Svg => scan_nested_markup(bytes, i, b"svg", |token| {
                    if !token.closing {
                        let is_a = token.name.eq_ignore_ascii_case(b"a");
                        scan_markup_attrs(&html[token.attrs_start..token.end - 1], |name, val| {
                            if val.is_empty() {
                                return;
                            }
                            if name.eq_ignore_ascii_case("id") {
                                dom.svg_ids.push(decode_entities(val));
                            } else if name.eq_ignore_ascii_case("data-testid") {
                                dom.svg_testids.push(decode_entities(val));
                            } else if is_a && name.eq_ignore_ascii_case("href") {
                                dom.svg_hrefs.push(decode_entities(val));
                            }
                        });
                    }
                }),
                Tag::Template => scan_nested_markup(bytes, i, b"template", |token| {
                    if !token.closing {
                        scan_markup_attrs(&html[token.attrs_start..token.end - 1], |name, val| {
                            if !val.is_empty() {
                                if name.eq_ignore_ascii_case("id") {
                                    dom.svg_ids.push(decode_entities(val));
                                } else if name.eq_ignore_ascii_case("data-testid") {
                                    dom.svg_testids.push(decode_entities(val));
                                }
                            }
                        });
                    }
                }),
                _ => (i, i),
            };
            match skip_tag {
                Tag::Style => {
                    let css = &html[content_start..content_end];
                    if !css.trim().is_empty() {
                        dom.stylesheets.push(css);
                    }
                }
                Tag::Template => {
                    let inner = &html[content_start..content_end];
                    if !inner.trim().is_empty() {
                        dom.templates.push(inner);
                    }
                }
                Tag::Svg => {
                    let inner = &html[content_start..content_end];
                    if !inner.is_empty() {
                        dom.svgs.push(inner);
                    }
                }
                _ => {}
            }
            i = next_pos;
        } else if !is_void {
            let can_push = if stack.len() < MAX_NESTING_DEPTH {
                true
            } else if stack.len() < MAX_NESTING_DEPTH + 32 {
                // Even under pathological deep `<div>` nesting, still allow semantic/leaf
                // elements onto the stack so their text & option children attach properly.
                !matches!(
                    dom.tag(nid),
                    Some(
                        Tag::Div
                            | Tag::Span
                            | Tag::Section
                            | Tag::Article
                            | Tag::Main
                            | Tag::Header
                            | Tag::Footer
                            | Tag::Nav
                            | Tag::Aside
                            | Tag::Other(_)
                    )
                )
            } else {
                false
            };
            if can_push {
                stack.push(nid);
            }
        }
    }

    dom
}

/// Apply standard HTML5 implicit closing rules when a start tag implicitly
/// closes an unclosed sibling/ancestor element (e.g. `<p>a<p>b`, `<li>1<li>2`,
/// `<tr><td>a<td>b<tr><td>c`).
fn auto_close_implicit(dom: &ArenaDom<'_>, stack: &mut Vec<u32>, tag: &Tag) {
    if stack.len() <= 1 {
        return;
    }
    match tag {
        Tag::P
        | Tag::Div
        | Tag::Section
        | Tag::Article
        | Tag::Main
        | Tag::Header
        | Tag::Footer
        | Tag::Nav
        | Tag::Aside
        | Tag::H1
        | Tag::H2
        | Tag::H3
        | Tag::H4
        | Tag::H5
        | Tag::H6
        | Tag::Ul
        | Tag::Ol
        | Tag::Table
        | Tag::Form
        | Tag::Fieldset
        | Tag::Dialog
        | Tag::Blockquote
        | Tag::Pre
        | Tag::Hr
        | Tag::Dl => {
            if let Some(&top) = stack.last() {
                if dom.tag(top) == Some(&Tag::P) {
                    stack.pop();
                }
            }
        }
        Tag::Li => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Li) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Ul | Tag::Ol | Tag::Body | Tag::Html | Tag::Table) => break,
                    _ => {}
                }
            }
        }
        Tag::Td | Tag::Th => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Td | Tag::Th) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Tr | Tag::Table | Tag::Thead | Tag::Tbody | Tag::Tfoot) => break,
                    _ => {}
                }
            }
        }
        Tag::Tr => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Tr) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Table | Tag::Thead | Tag::Tbody | Tag::Tfoot) => break,
                    _ => {}
                }
            }
        }
        Tag::Thead | Tag::Tbody | Tag::Tfoot => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Thead | Tag::Tbody | Tag::Tfoot) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Table) => break,
                    _ => {}
                }
            }
        }
        Tag::Option => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Option) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Select | Tag::Optgroup | Tag::Body) => break,
                    _ => {}
                }
            }
        }
        Tag::Optgroup => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Optgroup | Tag::Option) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Select | Tag::Body) => break,
                    _ => {}
                }
            }
        }
        Tag::Dt | Tag::Dd => {
            for idx in (1..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Dt | Tag::Dd) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Dl | Tag::Body) => break,
                    _ => {}
                }
            }
        }
        Tag::A => {
            let floor = stack.len().saturating_sub(8).max(1);
            for idx in (floor..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::A) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Body | Tag::Table | Tag::Form) => break,
                    _ => {}
                }
            }
        }
        Tag::Button => {
            let floor = stack.len().saturating_sub(8).max(1);
            for idx in (floor..stack.len()).rev() {
                match dom.tag(stack[idx]) {
                    Some(Tag::Button) => {
                        stack.truncate(idx);
                        break;
                    }
                    Some(Tag::Body | Tag::Table | Tag::Form) => break,
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

#[inline]
fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_'
}

#[inline]
fn is_all_ascii_whitespace(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| b.is_ascii_whitespace())
}

#[inline]
fn lowercase_ascii_cow<'a>(s: &'a str) -> Cow<'a, str> {
    if s.bytes().all(|b| !b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.to_ascii_lowercase())
    }
}

#[inline]
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - nlen + 1;
    let mut i = 0;
    while i < limit {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Fast case-insensitive scan for `</tag...>` inside rawtext elements (`<script>`, `<style>`, etc.).
/// Returns `(content_end_idx, after_close_tag_idx)`.
fn find_raw_end_tag(bytes: &[u8], start: usize, tag_lower: &[u8]) -> (usize, usize) {
    let len = bytes.len();
    let tlen = tag_lower.len();
    let mut i = start;
    while i + 2 + tlen <= len {
        let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            return (len, len);
        };
        i += rel;
        if i + 2 + tlen > len {
            return (len, len);
        }
        if bytes[i + 1] == b'/' {
            let mut ok = true;
            for k in 0..tlen {
                if bytes[i + 2 + k].to_ascii_lowercase() != tag_lower[k] {
                    ok = false;
                    break;
                }
            }
            if ok {
                let after = i + 2 + tlen;
                if after == len
                    || bytes[after] == b'>'
                    || bytes[after].is_ascii_whitespace()
                    || bytes[after] == b'/'
                {
                    let end = match bytes[after..].iter().position(|&b| b == b'>') {
                        Some(r) => after + r,
                        None => len,
                    };
                    return (i, if end < len { end + 1 } else { len });
                }
            }
        }
        i += 1;
    }
    (len, len)
}

pub(crate) struct MarkupToken<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) start: usize,
    attrs_start: usize,
    pub(crate) end: usize,
    pub(crate) closing: bool,
    pub(crate) self_closing: bool,
}

/// Find complete tags without interpreting markup inside quoted attributes or comments.
pub(crate) fn next_markup(bytes: &[u8], mut pos: usize) -> Option<MarkupToken<'_>> {
    while pos < bytes.len() {
        let start = pos + bytes[pos..].iter().position(|&b| b == b'<')?;
        let mut next = start + 1;
        let tail = &bytes[next..];
        if tail.starts_with(b"!--") {
            pos = next + 3 + find_bytes(&tail[3..], b"-->")? + 3;
            continue;
        }
        if tail.starts_with(b"![CDATA[") {
            pos = next + 8 + find_bytes(&tail[8..], b"]]>")? + 3;
            continue;
        }
        let closing = tail.first() == Some(&b'/');
        next += usize::from(closing);
        if !bytes.get(next).is_some_and(u8::is_ascii_alphabetic) {
            pos = next;
            continue;
        }
        let name_start = next;
        while bytes.get(next).is_some_and(|b| is_tag_name_byte(*b)) {
            next += 1;
        }
        let attrs_start = next;
        let name = &bytes[name_start..attrs_start];
        // Invalid name suffixes are part of an unknown tag, never a matching close.
        let valid_name = bytes
            .get(next)
            .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'));
        let mut self_closing = false;
        while next < bytes.len() {
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            let Some(&b) = bytes.get(next) else {
                return None;
            };
            if b == b'>' {
                break;
            }
            if b == b'/' {
                if bytes.get(next + 1) == Some(&b'>') {
                    self_closing = true;
                    next += 1;
                    break;
                }
                next += 1;
                continue;
            }
            while let Some(&ab) = bytes.get(next) {
                if ab.is_ascii_whitespace() || matches!(ab, b'=' | b'>' | b'/') {
                    break;
                }
                next += 1;
            }
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if bytes.get(next) == Some(&b'=') {
                next += 1;
                while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                    next += 1;
                }
                if let Some(&quote @ (b'"' | b'\'')) = bytes.get(next) {
                    next += 1;
                    while next < bytes.len() && bytes[next] != quote {
                        next += 1;
                    }
                    if next < bytes.len() {
                        next += 1;
                    }
                } else {
                    while let Some(&vb) = bytes.get(next) {
                        if vb.is_ascii_whitespace() || vb == b'>' {
                            break;
                        }
                        next += 1;
                    }
                }
            }
        }
        if next >= bytes.len() {
            return None;
        }
        pos = next + 1;
        if valid_name {
            return Some(MarkupToken {
                name,
                start,
                attrs_start,
                end: pos,
                closing,
                self_closing,
            });
        }
    }
    None
}

pub(crate) fn find_nested_end_tag(bytes: &[u8], start: usize, tag: &[u8]) -> (usize, usize) {
    scan_nested_markup(bytes, start, tag, |_| {})
}

fn scan_nested_markup(
    bytes: &[u8],
    start: usize,
    tag: &[u8],
    mut visit: impl FnMut(&MarkupToken<'_>),
) -> (usize, usize) {
    let mut depth = 1;
    let mut pos = start;
    while let Some(token) = next_markup(bytes, pos) {
        pos = token.end;
        if token.name.eq_ignore_ascii_case(tag) {
            if token.closing {
                depth -= 1;
                if depth == 0 {
                    return (token.start, token.end);
                }
            } else if !token.self_closing || tag == b"template" {
                depth += 1;
            }
        }
        visit(&token);
        if !token.closing {
            let raw = [b"script".as_slice(), b"style", b"textarea", b"iframe", b"xmp", b"noembed"]
                .into_iter().find(|name| token.name.eq_ignore_ascii_case(name));
            if let Some(raw) = raw {
                if !token.self_closing || tag == b"template" {
                    pos = find_raw_end_tag(bytes, pos, raw).1;
                }
            }
        }
    }
    (bytes.len(), bytes.len())
}

/// Scan first-seen attributes on skipped foreign/inert elements without allocating path data.
fn scan_markup_attrs<'a>(mut attrs: &'a str, mut on_attr: impl FnMut(&'a str, &'a str)) {
    let mut seen_id = false;
    let mut seen_testid = false;
    let mut seen_href = false;
    while !attrs.is_empty() {
        attrs = attrs.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        let len = attrs
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/'))
            .unwrap_or(attrs.len());
        if len == 0 {
            attrs = attrs.get(1..).unwrap_or("");
            continue;
        }
        let (name, next) = attrs.split_at(len);
        attrs = next.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let mut value = "";
        if let Some(next) = attrs.strip_prefix('=') {
            let next = next.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if let Some(quote @ ('\'' | '"')) = next.chars().next() {
                let Some((v, rest)) = next[1..].split_once(quote) else {
                    return;
                };
                value = v;
                attrs = rest;
            } else {
                let end = next
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(next.len());
                (value, attrs) = next.split_at(end);
            }
        }
        // HTML5 ignores duplicate attributes on the same start tag (first wins).
        if name.eq_ignore_ascii_case("id") {
            if !seen_id {
                seen_id = true;
                on_attr(name, value);
            }
        } else if name.eq_ignore_ascii_case("data-testid") {
            if !seen_testid {
                seen_testid = true;
                on_attr(name, value);
            }
        } else if name.eq_ignore_ascii_case("href") && !seen_href {
            seen_href = true;
            on_attr(name, value);
        }
    }
}

/// Zero-copy HTML entity decoder: returns `Cow::Borrowed` whenever no `&` exists.
pub fn decode_entities<'a>(s: &'a str) -> Cow<'a, str> {
    let bytes = s.as_bytes();
    if !bytes.contains(&b'&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'&' {
            if let Some(semi_rel) = bytes[i + 1..len.min(i + 12)].iter().position(|&b| b == b';') {
                let ent = &s[i + 1..i + 1 + semi_rel];
                if let Some(ch) = decode_single_entity(ent) {
                    out.push(ch);
                    i += 2 + semi_rel;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Cow::Owned(out)
}

#[inline]
fn decode_single_entity(ent: &str) -> Option<char> {
    if let Some(rest) = ent.strip_prefix('#') {
        let code = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            rest.parse::<u32>().ok()?
        };
        return char::from_u32(code);
    }
    match ent {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "hellip" => Some('…'),
        "copy" => Some('©'),
        "reg" => Some('®'),
        "trade" => Some('™'),
        "times" => Some('×'),
        "middot" => Some('·'),
        "bull" => Some('•'),
        "rarr" => Some('→'),
        "larr" => Some('←'),
        "euro" => Some('€'),
        "pound" => Some('£'),
        "yen" => Some('¥'),
        "laquo" => Some('«'),
        "raquo" => Some('»'),
        _ => None,
    }
}
