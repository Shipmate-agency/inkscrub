use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use serde::Serialize;

use crate::parser::{decode_entities, parse_html, ArenaDom, NodeKind, Tag, NONE};
use crate::selector::{generate_selector, SelectorIndex};

#[derive(Debug, Clone, Serialize)]
pub struct HiddenFinding {
    pub vector: &'static str,
    pub tag: String,
    pub chars_stripped: usize,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiddenAuditFinding {
    pub vector: &'static str,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    pub chars_stripped: usize,
    pub suspicious: bool,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiddenAuditReport {
    pub total_quarantined: usize,
    pub suspicious_count: usize,
    pub risk_level: &'static str,
    pub vectors_summary: BTreeMap<String, usize>,
    pub findings: Vec<HiddenAuditFinding>,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgSpec {
    Solid((u8, u8, u8)),
    Unknown,
}

#[derive(Debug, Default)]
pub struct StyleHiddenRules {
    pub hidden_classes: HashSet<String>,
    pub hidden_ids: HashSet<String>,
    selectors: Vec<CssSelector>,
    bg_classes: BTreeMap<String, BgSpec>,
    bg_ids: BTreeMap<String, BgSpec>,
    bg_selectors: Vec<(CssSelector, BgSpec)>,
    fg_classes: BTreeMap<String, (u8, u8, u8, u8)>,
    fg_ids: BTreeMap<String, (u8, u8, u8, u8)>,
    fg_selectors: Vec<(CssSelector, (u8, u8, u8, u8))>,
}

impl StyleHiddenRules {
    pub fn from_stylesheets(stylesheets: &[&str]) -> Self {
        let mut rules = Self::default();
        for css in stylesheets {
            rules.parse_stylesheet(css, 0);
        }
        rules
    }

    fn parse_stylesheet(&mut self, css: &str, depth: usize) {
        if depth >= 32 {
            return;
        }
        // Fast strip /* ... */ comments only if "/*" exists
        let cleaned_owned;
        let s = if css.contains("/*") {
            cleaned_owned = strip_css_comments(css);
            cleaned_owned.as_str()
        } else {
            css
        };

        let mut rest = s;
        while let Some((header, delimiter, next)) = css_split(rest, b"{;}") {
            rest = next;
            if delimiter != b'{' {
                continue;
            }
            let (decls, _, next) = css_split(rest, b"}").unwrap_or((rest, b'}', ""));
            rest = next;
            let header = header.trim();
            if header.starts_with('@') {
                let lower = header.to_ascii_lowercase();
                if lower.starts_with("@supports")
                    || lower.starts_with("@layer")
                    || (lower.starts_with("@media") && media_applies_to_screen(&lower))
                {
                    self.parse_stylesheet(decls, depth + 1);
                }
            } else {
                let is_hidden = detect_css_hidden(decls).is_some();
                let (bg_spec, fg_rgba) = extract_css_bg_fg(decls);
                if !is_hidden && bg_spec.is_none() && fg_rgba.is_none() {
                    continue;
                }
                for raw in css_parts(header, b",") {
                    let Some(selector) = CssSelector::parse(raw.trim()) else {
                        continue;
                    };
                    if is_hidden {
                        match selector.0.as_slice() {
                            [(false, tests)] => match tests.as_slice() {
                                [CssTest::Class(class)] => {
                                    self.hidden_classes.insert(class.clone());
                                }
                                [CssTest::Attr {
                                    name,
                                    op: AttrOp::Eq,
                                    value,
                                    case_insensitive: false,
                                }] if name == "id" => {
                                    self.hidden_ids.insert(value.clone());
                                }
                                _ => self.selectors.push(selector.clone()),
                            },
                            _ => self.selectors.push(selector.clone()),
                        }
                    }
                    if let Some(bg) = bg_spec {
                        match selector.0.as_slice() {
                            [(false, tests)] => match tests.as_slice() {
                                [CssTest::Class(class)] => {
                                    self.bg_classes.insert(class.clone(), bg);
                                }
                                [CssTest::Attr {
                                    name,
                                    op: AttrOp::Eq,
                                    value,
                                    case_insensitive: false,
                                }] if name == "id" => {
                                    self.bg_ids.insert(value.clone(), bg);
                                }
                                _ => self.bg_selectors.push((selector.clone(), bg)),
                            },
                            _ => self.bg_selectors.push((selector.clone(), bg)),
                        }
                    }
                    if let Some(fg) = fg_rgba {
                        let packed_fg = pack_rgba(fg);
                        match selector.0.as_slice() {
                            [(false, tests)] => match tests.as_slice() {
                                [CssTest::Class(class)] => {
                                    self.fg_classes.insert(class.clone(), packed_fg);
                                }
                                [CssTest::Attr {
                                    name,
                                    op: AttrOp::Eq,
                                    value,
                                    case_insensitive: false,
                                }] if name == "id" => {
                                    self.fg_ids.insert(value.clone(), packed_fg);
                                }
                                _ => self.fg_selectors.push((selector.clone(), packed_fg)),
                            },
                            _ => self.fg_selectors.push((selector.clone(), packed_fg)),
                        }
                    }
                }
            }
        }
    }

    fn lookup_bg(&self, dom: &ArenaDom<'_>, node_id: u32) -> Option<BgSpec> {
        let mut found = None;
        for (sel, bg) in &self.bg_selectors {
            if sel.matches(dom, node_id) {
                found = Some(*bg);
            }
        }
        if let Some(cls) = dom.attr(node_id, "class") {
            for tok in cls.split_ascii_whitespace() {
                if let Some(&bg) = self.bg_classes.get(tok) {
                    found = Some(bg);
                }
            }
        }
        if let Some(id) = dom.attr(node_id, "id") {
            if let Some(&bg) = self.bg_ids.get(id) {
                found = Some(bg);
            }
        }
        found
    }

    fn lookup_fg(&self, dom: &ArenaDom<'_>, node_id: u32) -> Option<(u8, u8, u8, f64)> {
        let mut found = None;
        for (sel, fg) in &self.fg_selectors {
            if sel.matches(dom, node_id) {
                found = Some(*fg);
            }
        }
        if let Some(cls) = dom.attr(node_id, "class") {
            for tok in cls.split_ascii_whitespace() {
                if let Some(&fg) = self.fg_classes.get(tok) {
                    found = Some(fg);
                }
            }
        }
        if let Some(id) = dom.attr(node_id, "id") {
            if let Some(&fg) = self.fg_ids.get(id) {
                found = Some(fg);
            }
        }
        found.map(unpack_rgba)
    }
}

fn media_applies_to_screen(lower_header: &str) -> bool {
    let query = lower_header.strip_prefix("@media").unwrap_or("").trim();
    if query.is_empty() {
        return true;
    }
    query.split(',').any(media_branch_applies_to_screen)
}

fn media_branch_applies_to_screen(branch: &str) -> bool {
    if let Some((_, after_scheme)) = branch.split_once("prefers-color-scheme") {
        let val = after_scheme
            .trim_start()
            .strip_prefix(':')
            .unwrap_or("")
            .split([')', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if val == "dark" {
            return false;
        }
    }
    let mut prev = "";
    for tok in branch.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        if tok.is_empty() {
            continue;
        }
        if matches!(tok, "print" | "speech" | "aural" | "braille") && prev != "not" {
            return false;
        }
        if matches!(tok, "screen" | "all") && prev == "not" {
            return false;
        }
        prev = tok;
    }
    if let Some((_, after)) = branch.split_once("max-width") {
        let val = after
            .trim_start()
            .strip_prefix(':')
            .unwrap_or("")
            .split([')', ';'])
            .next()
            .unwrap_or("")
            .trim();
        let wide_desktop = parse_css_length(val)
            .and_then(|(n, u)| to_approx_px(n, u))
            .is_some_and(|px| px > 1280.0);
        if !wide_desktop {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOp {
    Exists,
    Eq,
    Includes,
    DashMatch,
    Prefix,
    Suffix,
    Substring,
}

#[derive(Debug, Clone)]
enum CssTest {
    Tag(String),
    Class(String),
    Attr {
        name: String,
        op: AttrOp,
        value: String,
        case_insensitive: bool,
    },
}

impl CssTest {
    fn matches(&self, dom: &ArenaDom<'_>, node: u32, tag: &Tag) -> bool {
        match self {
            CssTest::Tag(expected) => tag.as_str() == expected,
            CssTest::Class(expected) => dom.attr(node, "class").is_some_and(|classes| {
                classes.split_ascii_whitespace().any(|class| class == expected)
            }),
            CssTest::Attr {
                name,
                op,
                value,
                case_insensitive,
            } => dom.attr(node, name).is_some_and(|raw_attr| {
                if *op == AttrOp::Exists {
                    return true;
                }
                let attr_owned;
                let expected_owned;
                let (attr, expected) = if *case_insensitive {
                    attr_owned = raw_attr.to_ascii_lowercase();
                    expected_owned = value.to_ascii_lowercase();
                    (attr_owned.as_str(), expected_owned.as_str())
                } else {
                    (raw_attr, value.as_str())
                };
                match op {
                    AttrOp::Exists => true,
                    AttrOp::Eq => attr == expected,
                    AttrOp::Includes => {
                        !expected.is_empty()
                            && attr.split_ascii_whitespace().any(|w| w == expected)
                    }
                    AttrOp::DashMatch => {
                        attr == expected
                            || (attr.starts_with(expected)
                                && attr.as_bytes().get(expected.len()) == Some(&b'-'))
                    }
                    AttrOp::Prefix => !expected.is_empty() && attr.starts_with(expected),
                    AttrOp::Suffix => !expected.is_empty() && attr.ends_with(expected),
                    AttrOp::Substring => !expected.is_empty() && attr.contains(expected),
                }
            }),
        }
    }
}

#[derive(Debug, Clone)]
struct CssSelector(Vec<(bool, Vec<CssTest>)>);

impl CssSelector {
    fn parse(mut rest: &str) -> Option<Self> {
        let mut steps = Vec::new();
        let mut direct_child = false;
        while !rest.is_empty() {
            let mut tests = Vec::new();
            if let Some(next) = rest.strip_prefix('*') {
                rest = next;
            } else if !rest.starts_with(['#', '.', '[']) {
                let (tag, next) = css_ident(rest)?;
                tests.push(CssTest::Tag(tag.to_ascii_lowercase()));
                rest = next;
            }
            loop {
                if let Some(next) = rest.strip_prefix(['#', '.']) {
                    let is_id = rest.starts_with('#');
                    let (value, next) = css_ident(next)?;
                    tests.push(if is_id {
                        CssTest::Attr {
                            name: "id".into(),
                            op: AttrOp::Eq,
                            value,
                            case_insensitive: false,
                        }
                    } else {
                        CssTest::Class(value)
                    });
                    rest = next;
                } else if let Some(next) = rest.strip_prefix('[') {
                    let (inner, _, next) = css_split(next, b"]")?;
                    tests.push(parse_attr_test(inner)?);
                    rest = next;
                } else {
                    break;
                }
            }
            steps.push((direct_child, tests));
            let trimmed = rest.trim_start();
            if let Some(next) = trimmed.strip_prefix('>') {
                direct_child = true;
                rest = next.trim_start();
                if rest.is_empty() {
                    return None;
                }
            } else if trimmed.len() < rest.len() || rest.is_empty() {
                direct_child = false;
                rest = trimmed;
            } else {
                return None;
            }
        }
        // A bound also limits ancestor matching on hostile sheets.
        (!steps.is_empty() && steps.len() <= 16).then_some(Self(steps))
    }

    fn matches(&self, dom: &ArenaDom<'_>, node: u32) -> bool {
        self.matches_step(dom, self.0.len() - 1, node, false)
    }

    fn matches_step(
        &self,
        dom: &ArenaDom<'_>,
        step_idx: usize,
        mut node: u32,
        search_ancestors: bool,
    ) -> bool {
        let (direct_child, ref tests) = self.0[step_idx];
        while node != NONE && node != 0 {
            let Some(tag) = dom.tag(node) else {
                return false;
            };
            let parent = dom.node(node).parent;
            if tests.iter().all(|test| test.matches(dom, node, tag))
                && (step_idx == 0 || self.matches_step(dom, step_idx - 1, parent, !direct_child))
            {
                return true;
            }
            if !search_ancestors {
                return false;
            }
            node = parent;
        }
        false
    }
}

fn parse_attr_test(inner: &str) -> Option<CssTest> {
    let inner = inner.trim();
    let Some((lhs, _, rhs)) = css_split(inner, b"=") else {
        let (name, trailing) = css_ident(inner)?;
        if !trailing.is_empty() {
            return None;
        }
        return Some(CssTest::Attr {
            name: name.to_ascii_lowercase(),
            op: AttrOp::Exists,
            value: String::new(),
            case_insensitive: false,
        });
    };
    let lhs = lhs.trim_end();
    let (name_part, op) = if let Some(p) = lhs.strip_suffix('~') {
        (p, AttrOp::Includes)
    } else if let Some(p) = lhs.strip_suffix('|') {
        (p, AttrOp::DashMatch)
    } else if let Some(p) = lhs.strip_suffix('^') {
        (p, AttrOp::Prefix)
    } else if let Some(p) = lhs.strip_suffix('$') {
        (p, AttrOp::Suffix)
    } else if let Some(p) = lhs.strip_suffix('*') {
        (p, AttrOp::Substring)
    } else {
        (lhs, AttrOp::Eq)
    };
    let (name, trailing) = css_ident(name_part.trim())?;
    if !trailing.is_empty() {
        return None;
    }
    let rhs = rhs.trim();
    if rhs.is_empty() {
        return None;
    }
    let (value, flag_rest) = if let Some(quote @ ('\'' | '"')) = rhs.chars().next() {
        let after_open = rhs.strip_prefix(quote)?;
        let (raw_val, _, rest) = css_split(after_open, &[quote as u8])?;
        (unescape_css(raw_val).into_owned(), rest.trim())
    } else {
        let (val, rest) = css_ident(rhs)?;
        (val, rest.trim())
    };
    let case_insensitive = match flag_rest {
        "" | "s" | "S" => false,
        "i" | "I" => true,
        _ => return None,
    };
    Some(CssTest::Attr {
        name: name.to_ascii_lowercase(),
        op,
        value,
        case_insensitive,
    })
}

fn css_parts<'a>(mut s: &'a str, delimiters: &'static [u8]) -> impl Iterator<Item = &'a str> {
    std::iter::from_fn(move || {
        if s.is_empty() {
            return None;
        }
        let (part, _, rest) = css_split(s, delimiters).unwrap_or((s, 0, ""));
        s = rest;
        Some(part)
    })
}

fn css_split<'a>(s: &'a str, delimiters: &[u8]) -> Option<(&'a str, u8, &'a str)> {
    let mut quote = 0;
    let mut depth = 0u32;
    let mut escaped = false;
    for (i, byte) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            continue;
        }
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
            continue;
        }
        if depth == 0 && delimiters.contains(&byte) {
            return Some((&s[..i], byte, &s[i + 1..]));
        }
        match byte {
            b'"' | b'\'' => quote = byte,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

fn strip_css_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            out.push(ch);
            out.extend(chars.next());
            continue;
        }
        if quote == Some(ch) {
            quote = None;
        } else if quote.is_none() {
            if matches!(ch, '\'' | '"') {
                quote = Some(ch);
            } else if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                while let Some(comment) = chars.next() {
                    if comment == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn css_escape(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) -> Option<char> {
    let (_, first) = chars.next()?;
    if let Some(mut code) = first.to_digit(16) {
        for _ in 1..6 {
            let Some(digit) = chars.peek().and_then(|(_, c)| c.to_digit(16)) else {
                break;
            };
            chars.next();
            code = code * 16 + digit;
        }
        if chars.peek().is_some_and(|(_, c)| c.is_ascii_whitespace()) {
            chars.next();
        }
        Some(char::from_u32(code).filter(|&c| c != '\0').unwrap_or('\u{fffd}'))
    } else {
        Some(first)
    }
}

fn css_ident(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        match ch {
            '\\' => out.push(css_escape(&mut chars)?),
            c if c.is_ascii_alphanumeric() || c == '-' || c == '_' || !c.is_ascii() => out.push(c),
            _ => return (!out.is_empty()).then_some((out, &s[i..])),
        }
    }
    (!out.is_empty()).then_some((out, ""))
}

fn unescape_css(s: &str) -> Cow<'_, str> {
    if !s.contains('\\') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            out.extend(css_escape(&mut chars));
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

const SLOT_DISPLAY: usize = 0;
const SLOT_VISIBILITY: usize = 1;
const SLOT_CONTENT_VISIBILITY: usize = 2;
const SLOT_OPACITY: usize = 3;
const SLOT_FILTER: usize = 4;
const SLOT_FONT_SIZE: usize = 5;
const SLOT_CLIP: usize = 6;
const SLOT_CLIP_PATH: usize = 7;
const SLOT_LEFT: usize = 8;
const SLOT_RIGHT: usize = 9;
const SLOT_TOP: usize = 10;
const SLOT_BOTTOM: usize = 11;
const SLOT_INSET: usize = 12;
const SLOT_TEXT_INDENT: usize = 13;
const SLOT_COLOR: usize = 14;
const SLOT_WEBKIT_TEXT_FILL: usize = 15;
const SLOT_TRANSFORM: usize = 16;
const SLOT_SCALE: usize = 17;
const SLOT_TRANSLATE: usize = 18;
const SLOT_OVERFLOW_X: usize = 19;
const SLOT_OVERFLOW_Y: usize = 20;
const SLOT_WIDTH: usize = 21;
const SLOT_HEIGHT: usize = 22;
const SLOT_MAX_WIDTH: usize = 23;
const SLOT_MAX_HEIGHT: usize = 24;
const SLOT_MSO_HIDE: usize = 25;
const SLOT_LINE_HEIGHT: usize = 26;
const NUM_CSS_SLOTS: usize = 27;

fn map_css_slot(prop: &str) -> Option<usize> {
    if prop.eq_ignore_ascii_case("display") {
        Some(SLOT_DISPLAY)
    } else if prop.eq_ignore_ascii_case("visibility") {
        Some(SLOT_VISIBILITY)
    } else if prop.eq_ignore_ascii_case("content-visibility") {
        Some(SLOT_CONTENT_VISIBILITY)
    } else if prop.eq_ignore_ascii_case("opacity") {
        Some(SLOT_OPACITY)
    } else if prop.eq_ignore_ascii_case("filter") {
        Some(SLOT_FILTER)
    } else if prop.eq_ignore_ascii_case("font-size") {
        Some(SLOT_FONT_SIZE)
    } else if prop.eq_ignore_ascii_case("clip") {
        Some(SLOT_CLIP)
    } else if prop.eq_ignore_ascii_case("clip-path")
        || prop.eq_ignore_ascii_case("-webkit-clip-path")
    {
        Some(SLOT_CLIP_PATH)
    } else if prop.eq_ignore_ascii_case("left")
        || prop.eq_ignore_ascii_case("inset-inline-start")
    {
        Some(SLOT_LEFT)
    } else if prop.eq_ignore_ascii_case("right")
        || prop.eq_ignore_ascii_case("inset-inline-end")
    {
        Some(SLOT_RIGHT)
    } else if prop.eq_ignore_ascii_case("top")
        || prop.eq_ignore_ascii_case("inset-block-start")
    {
        Some(SLOT_TOP)
    } else if prop.eq_ignore_ascii_case("bottom")
        || prop.eq_ignore_ascii_case("inset-block-end")
    {
        Some(SLOT_BOTTOM)
    } else if prop.eq_ignore_ascii_case("inset") {
        Some(SLOT_INSET)
    } else if prop.eq_ignore_ascii_case("text-indent") {
        Some(SLOT_TEXT_INDENT)
    } else if prop.eq_ignore_ascii_case("color") {
        Some(SLOT_COLOR)
    } else if prop.eq_ignore_ascii_case("-webkit-text-fill-color") {
        Some(SLOT_WEBKIT_TEXT_FILL)
    } else if prop.eq_ignore_ascii_case("transform")
        || prop.eq_ignore_ascii_case("-webkit-transform")
    {
        Some(SLOT_TRANSFORM)
    } else if prop.eq_ignore_ascii_case("scale") {
        Some(SLOT_SCALE)
    } else if prop.eq_ignore_ascii_case("translate") {
        Some(SLOT_TRANSLATE)
    } else if prop.eq_ignore_ascii_case("overflow-x") {
        Some(SLOT_OVERFLOW_X)
    } else if prop.eq_ignore_ascii_case("overflow-y") {
        Some(SLOT_OVERFLOW_Y)
    } else if prop.eq_ignore_ascii_case("width") || prop.eq_ignore_ascii_case("inline-size") {
        Some(SLOT_WIDTH)
    } else if prop.eq_ignore_ascii_case("height") || prop.eq_ignore_ascii_case("block-size") {
        Some(SLOT_HEIGHT)
    } else if prop.eq_ignore_ascii_case("max-width")
        || prop.eq_ignore_ascii_case("max-inline-size")
    {
        Some(SLOT_MAX_WIDTH)
    } else if prop.eq_ignore_ascii_case("max-height")
        || prop.eq_ignore_ascii_case("max-block-size")
    {
        Some(SLOT_MAX_HEIGHT)
    } else if prop.eq_ignore_ascii_case("mso-hide") {
        Some(SLOT_MSO_HIDE)
    } else if prop.eq_ignore_ascii_case("line-height") {
        Some(SLOT_LINE_HEIGHT)
    } else {
        None
    }
}

/// Detect whether a CSS declaration block hides content from human sight.
pub fn detect_css_hidden(style: &str) -> Option<&'static str> {
    if style.trim().is_empty() {
        return None;
    }
    let cleaned;
    let s = if style.contains("/*") {
        cleaned = strip_css_comments(style);
        cleaned.as_str()
    } else {
        style
    };
    let mut properties: [(String, bool); NUM_CSS_SLOTS] =
        std::array::from_fn(|_| (String::new(), false));

    for decl in css_parts(s, b";") {
        let Some((raw_prop, _, raw_val)) = css_split(decl, b":") else {
            continue;
        };
        let prop_trimmed = raw_prop.trim();
        if prop_trimmed.is_empty() || prop_trimmed.starts_with("--") {
            continue;
        }
        let prop_cow = unescape_css(prop_trimmed);
        let prop = prop_cow.trim();

        if prop.eq_ignore_ascii_case("overflow") {
            let (raw_v, important) = strip_important(raw_val);
            if raw_v.is_empty() {
                continue;
            }
            let norm = unescape_css(raw_v).to_ascii_lowercase();
            let mut parts = norm.split_ascii_whitespace();
            let Some(ox) = parts.next() else {
                continue;
            };
            let oy = parts.next().unwrap_or(ox);
            if parts.next().is_none()
                && is_plausible_css_value(SLOT_OVERFLOW_X, ox)
                && is_plausible_css_value(SLOT_OVERFLOW_Y, oy)
            {
                if important || !properties[SLOT_OVERFLOW_X].1 {
                    properties[SLOT_OVERFLOW_X] = (ox.to_string(), important);
                }
                if important || !properties[SLOT_OVERFLOW_Y].1 {
                    properties[SLOT_OVERFLOW_Y] = (oy.to_string(), important);
                }
            }
            continue;
        }

        let Some(slot) = map_css_slot(prop) else {
            continue;
        };
        let (raw_v, important) = strip_important(raw_val);
        if raw_v.is_empty() || (!important && properties[slot].1) {
            continue;
        }
        let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
        if !norm.is_empty() && is_plausible_css_value(slot, &norm) {
            properties[slot] = (norm, important);
        }
    }

    let mut overflow = [false; 2];
    let mut tiny_dimension = [false; 2];

    for (slot, (val, _)) in properties.iter().enumerate() {
        if val.is_empty() {
            continue;
        }
        match slot {
            SLOT_DISPLAY => {
                if val == "none" {
                    return Some("display:none");
                }
            }
            SLOT_VISIBILITY => {
                if val == "hidden" || val == "collapse" {
                    return Some("visibility:hidden");
                }
            }
            SLOT_CONTENT_VISIBILITY => {
                if val == "hidden" {
                    return Some("content-visibility:hidden");
                }
            }
            SLOT_OPACITY => {
                if parse_css_number(val).is_some_and(|n| n <= 0.001) {
                    return Some("opacity:0");
                }
            }
            SLOT_FILTER => {
                if is_zero_filter_opacity(val) {
                    return Some("opacity:0");
                }
            }
            SLOT_FONT_SIZE => {
                if is_zero_font_size(val) {
                    return Some("font-size:0");
                }
                if is_tiny_1px_font_size(val) {
                    return Some("font-size:1px");
                }
            }
            SLOT_CLIP => {
                if is_zero_clip_rect(val) {
                    return Some("clip:rect(0,0,0,0)");
                }
            }
            SLOT_CLIP_PATH => {
                if is_hidden_clip_path(val) {
                    return Some("clip-path:hidden");
                }
            }
            SLOT_LEFT | SLOT_RIGHT | SLOT_TOP | SLOT_BOTTOM => {
                if is_negative_offscreen(val) {
                    return Some("offscreen-position");
                }
            }
            SLOT_INSET => {
                if val.split_ascii_whitespace().any(is_negative_offscreen) {
                    return Some("offscreen-position");
                }
            }
            SLOT_TEXT_INDENT => {
                if is_offscreen(val) {
                    return Some("text-indent-offscreen");
                }
            }
            SLOT_COLOR | SLOT_WEBKIT_TEXT_FILL => {
                if is_transparent_color(val) {
                    return Some("color:transparent");
                }
            }
            SLOT_TRANSFORM => {
                if is_hidden_transform(val) {
                    return Some("transform-hidden");
                }
            }
            SLOT_SCALE => {
                if val.split_ascii_whitespace().take(2).any(is_zero_scale) {
                    return Some("transform-hidden");
                }
            }
            SLOT_TRANSLATE => {
                if val.split_ascii_whitespace().take(2).any(is_offscreen) {
                    return Some("transform-hidden");
                }
            }
            SLOT_OVERFLOW_X => overflow[0] = is_clipped_overflow(val),
            SLOT_OVERFLOW_Y => overflow[1] = is_clipped_overflow(val),
            SLOT_WIDTH | SLOT_HEIGHT | SLOT_MAX_WIDTH | SLOT_MAX_HEIGHT => {
                if let Some((n, unit)) = parse_css_length(val) {
                    if n == 0.0
                        || to_approx_px(n, unit).is_some_and(|px| (0.0..=1.0).contains(&px))
                    {
                        let is_h = matches!(slot, SLOT_HEIGHT | SLOT_MAX_HEIGHT);
                        tiny_dimension[usize::from(is_h)] = true;
                    }
                }
            }
            SLOT_MSO_HIDE => {
                if val == "all" {
                    return Some("mso-hide:all");
                }
            }
            SLOT_LINE_HEIGHT => {
                if is_zero_line_height(val) {
                    return Some("line-height:0");
                }
            }
            _ => {}
        }
    }

    if overflow
        .into_iter()
        .zip(tiny_dimension)
        .any(|(clipped, tiny)| clipped && tiny)
    {
        return Some("tiny-box-overflow-hidden");
    }

    if !properties[SLOT_COLOR].0.is_empty() || !properties[SLOT_WEBKIT_TEXT_FILL].0.is_empty() {
        if let (Some(BgSpec::Solid(bg)), Some(fg)) = extract_css_bg_fg(s) {
            if is_low_contrast_rgba(fg, bg) {
                return Some("low-contrast-text");
            }
        }
    }

    None
}

fn is_plausible_css_value(slot: usize, val: &str) -> bool {
    if val.starts_with("var(")
        || matches!(
            val,
            "initial" | "inherit" | "unset" | "revert" | "revert-layer"
        )
    {
        return true;
    }
    match slot {
        SLOT_DISPLAY => val.split_ascii_whitespace().all(|w| {
            matches!(
                w,
                "none"
                    | "block"
                    | "inline"
                    | "inline-block"
                    | "flex"
                    | "inline-flex"
                    | "grid"
                    | "inline-grid"
                    | "table"
                    | "inline-table"
                    | "table-row"
                    | "table-cell"
                    | "table-row-group"
                    | "table-header-group"
                    | "table-footer-group"
                    | "table-column"
                    | "table-column-group"
                    | "table-caption"
                    | "list-item"
                    | "contents"
                    | "flow-root"
                    | "flow"
                    | "ruby"
            )
        }),
        SLOT_VISIBILITY => matches!(val, "visible" | "hidden" | "collapse"),
        SLOT_CONTENT_VISIBILITY => matches!(val, "visible" | "auto" | "hidden"),
        SLOT_OPACITY => parse_css_number(val).is_some() || is_css_math_fn(val),
        SLOT_FILTER => val == "none" || val.contains('('),
        SLOT_FONT_SIZE => {
            parse_css_length(val).is_some_and(|(n, u)| n >= 0.0 && is_known_css_unit(n, u))
                || is_css_math_fn(val)
                || matches!(
                    val,
                    "xx-small"
                        | "x-small"
                        | "small"
                        | "medium"
                        | "large"
                        | "x-large"
                        | "xx-large"
                        | "xxx-large"
                        | "smaller"
                        | "larger"
                        | "math"
                )
        }
        SLOT_CLIP => val == "auto" || val.starts_with("rect("),
        SLOT_CLIP_PATH => {
            val == "none"
                || val.contains('(')
                || matches!(
                    val,
                    "margin-box"
                        | "border-box"
                        | "padding-box"
                        | "content-box"
                        | "fill-box"
                        | "stroke-box"
                        | "view-box"
                )
        }
        SLOT_LEFT | SLOT_RIGHT | SLOT_TOP | SLOT_BOTTOM | SLOT_INSET | SLOT_TEXT_INDENT => {
            val.split_ascii_whitespace().all(|part| {
                part == "auto"
                    || is_css_math_fn(part)
                    || parse_css_length(part).is_some_and(|(n, u)| is_known_css_unit(n, u))
            })
        }
        SLOT_COLOR | SLOT_WEBKIT_TEXT_FILL => {
            if let Some(hex) = val.strip_prefix('#') {
                matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else if let Some((fn_name, _)) = val.strip_suffix(')').and_then(|s| s.split_once('('))
            {
                matches!(
                    fn_name.trim(),
                    "rgb"
                        | "rgba"
                        | "hsl"
                        | "hsla"
                        | "hwb"
                        | "lab"
                        | "lch"
                        | "oklab"
                        | "oklch"
                        | "color"
                        | "color-mix"
                        | "light-dark"
                )
            } else {
                val.bytes().all(|b| b.is_ascii_alphabetic())
            }
        }
        SLOT_TRANSFORM => val == "none" || is_valid_transform_list(val),
        SLOT_SCALE => {
            val == "none"
                || val
                    .split_ascii_whitespace()
                    .all(|p| parse_css_number(p).is_some())
        }
        SLOT_TRANSLATE => {
            val == "none"
                || val
                    .split_ascii_whitespace()
                    .all(|p| parse_css_length(p).is_some_and(|(n, u)| is_known_css_unit(n, u)))
        }
        SLOT_OVERFLOW_X | SLOT_OVERFLOW_Y => {
            matches!(val, "visible" | "hidden" | "clip" | "scroll" | "auto")
        }
        SLOT_WIDTH | SLOT_HEIGHT | SLOT_MAX_WIDTH | SLOT_MAX_HEIGHT => {
            matches!(
                val,
                "auto" | "none" | "min-content" | "max-content" | "fit-content"
            ) || val.starts_with("fit-content(")
                || is_css_math_fn(val)
                || parse_css_length(val).is_some_and(|(n, u)| n >= 0.0 && is_known_css_unit(n, u))
        }
        SLOT_MSO_HIDE => matches!(val, "all" | "none"),
        SLOT_LINE_HEIGHT => {
            val == "normal"
                || is_css_math_fn(val)
                || parse_css_number(val).is_some_and(|n| n >= 0.0)
                || parse_css_length(val).is_some_and(|(n, u)| n >= 0.0 && is_known_css_unit(n, u))
        }
        _ => true,
    }
}

fn is_css_math_fn(val: &str) -> bool {
    val.starts_with("calc(")
        || val.starts_with("clamp(")
        || val.starts_with("min(")
        || val.starts_with("max(")
}

fn is_known_css_unit(n: f64, unit: &str) -> bool {
    (unit.is_empty() && n == 0.0)
        || matches!(
            unit,
            "px"
                | "%"
                | "em"
                | "rem"
                | "ch"
                | "ex"
                | "lh"
                | "rlh"
                | "vw"
                | "vh"
                | "vmin"
                | "vmax"
                | "svw"
                | "svh"
                | "lvw"
                | "lvh"
                | "dvw"
                | "dvh"
                | "cqw"
                | "cqh"
                | "cqi"
                | "cqb"
                | "pt"
                | "pc"
                | "cm"
                | "mm"
                | "q"
                | "in"
        )
}

fn is_valid_transform_list(val: &str) -> bool {
    let mut saw_any = false;
    for part in val.split(')') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((name, _)) = part.split_once('(') else {
            return false;
        };
        if !matches!(
            name.trim(),
            "matrix"
                | "matrix3d"
                | "translate"
                | "translatex"
                | "translatey"
                | "translatez"
                | "translate3d"
                | "scale"
                | "scalex"
                | "scaley"
                | "scalez"
                | "scale3d"
                | "rotate"
                | "rotatex"
                | "rotatey"
                | "rotatez"
                | "rotate3d"
                | "skew"
                | "skewx"
                | "skewy"
                | "perspective"
        ) {
            return false;
        }
        saw_any = true;
    }
    saw_any
}

fn to_approx_px(n: f64, unit: &str) -> Option<f64> {
    match unit {
        "" | "px" => Some(n),
        "pt" => Some(n * (4.0 / 3.0)),
        "pc" | "em" | "rem" => Some(n * 16.0),
        "ch" | "ex" => Some(n * 8.0),
        "vw" | "vh" | "vmin" | "vmax" | "svw" | "svh" | "lvw" | "lvh" | "dvw" | "dvh"
        | "cqw" | "cqh" | "cqi" | "cqb" => Some(n * 12.0),
        "cm" => Some(n * 37.8),
        "mm" => Some(n * 3.78),
        "in" => Some(n * 96.0),
        _ => None,
    }
}

fn is_zero_font_size(val: &str) -> bool {
    let Some((n, unit)) = parse_css_length(val) else {
        return false;
    };
    if n <= 0.0 {
        return true;
    }
    if unit == "%" {
        return n * 0.16 <= 0.5;
    }
    to_approx_px(n, unit).is_some_and(|px| px <= 0.5)
}

fn is_tiny_1px_font_size(val: &str) -> bool {
    let Some((n, unit)) = parse_css_length(val) else {
        return false;
    };
    if n <= 0.0 {
        return false;
    }
    if unit == "%" {
        let px = n * 0.16;
        return px > 0.5 && px <= 1.5;
    }
    to_approx_px(n, unit).is_some_and(|px| px > 0.5 && px <= 1.5)
}

fn is_zero_line_height(val: &str) -> bool {
    if parse_css_number(val).is_some_and(|n| (0.0..=0.001).contains(&n)) {
        return true;
    }
    let Some((n, unit)) = parse_css_length(val) else {
        return false;
    };
    if n <= 0.0 {
        return true;
    }
    unit != "%" && to_approx_px(n, unit).is_some_and(|px| px <= 0.5)
}

fn is_zero_filter_opacity(val: &str) -> bool {
    for part in val.split(')') {
        let Some((name, arg)) = part.trim().split_once('(') else {
            continue;
        };
        if name.trim() == "opacity" && parse_css_number(arg).is_some_and(|n| n <= 0.001) {
            return true;
        }
    }
    false
}

fn is_clipped_overflow(val: &str) -> bool {
    matches!(val, "hidden" | "clip")
}

#[inline]
fn strip_important(val: &str) -> (&str, bool) {
    let v = val.trim();
    if let Some((value, tail)) = v.rsplit_once('!') {
        if unescape_css(tail.trim()).eq_ignore_ascii_case("important") {
            return (value.trim_end(), true);
        }
    }
    (v, false)
}

fn parse_css_number(val: &str) -> Option<f64> {
    let s = val.trim();
    if let Some(percent) = s.strip_suffix('%') {
        Some(percent.parse::<f64>().ok()? / 100.0)
    } else {
        s.parse().ok()
    }
}

fn parse_css_length(val: &str) -> Option<(f64, &str)> {
    let v = val.trim();
    if v.is_empty() {
        return None;
    }
    let bytes = v.as_bytes();
    let mut i = 0;
    if bytes[i] == b'-' || bytes[i] == b'+' {
        i += 1;
    }
    let mut has_digit = false;
    let mut has_dot = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            has_digit = true;
            i += 1;
        } else if b == b'.' && !has_dot {
            has_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !has_digit {
        return None;
    }
    let num = v[..i].parse::<f64>().ok()?;
    let unit = v[i..].trim();
    Some((num, unit))
}

fn is_zero_clip_rect(val: &str) -> bool {
    let Some(start) = val.find("rect(") else {
        return false;
    };
    let rest = &val[start + 5..];
    let Some(end) = rest.find(')') else {
        return false;
    };
    let inner = &rest[..end];
    let mut count = 0;
    for tok in inner.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        let Some((n, _)) = parse_css_length(tok) else {
            return false;
        };
        if n.abs() > 1.0 {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_hidden_clip_path(val: &str) -> bool {
    let val = val.trim();
    if let Some(inner) = val.strip_prefix("inset(").and_then(|s| s.strip_suffix(')')) {
        let mut offsets = inner.split_ascii_whitespace().take_while(|&s| s != "round");
        let pct_or_zero = |s: &str| {
            if let Some(p) = s.strip_suffix('%') {
                p.parse::<f64>().ok()
            } else if parse_css_length(s).is_some_and(|(n, _)| n == 0.0) {
                Some(0.0)
            } else {
                None
            }
        };
        let Some(top) = offsets.next() else {
            return false;
        };
        let right = offsets.next().unwrap_or(top);
        let bottom = offsets.next().unwrap_or(top);
        let left = offsets.next().unwrap_or(right);
        let clipped = |a, b| {
            pct_or_zero(a)
                .zip(pct_or_zero(b))
                .is_some_and(|(a, b)| a + b >= 100.0)
        };
        return clipped(top, bottom) || clipped(left, right);
    }
    for shape in ["circle(", "ellipse("] {
        if let Some(inner) = val.strip_prefix(shape).and_then(|s| s.strip_suffix(')')) {
            return inner
                .split_ascii_whitespace()
                .take(if shape == "circle(" { 1 } else { 2 })
                .any(|part| parse_css_length(part).is_some_and(|(n, _)| n == 0.0));
        }
    }
    if let Some(inner) = val
        .strip_prefix("polygon(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for pt in inner.split(',') {
            let pt = pt.trim();
            if matches!(pt, "nonzero" | "evenodd") {
                continue;
            }
            let mut coords = pt.split_ascii_whitespace();
            let (Some(x), Some(y)) = (coords.next(), coords.next()) else {
                return false;
            };
            let (Some((nx, _)), Some((ny, _))) = (parse_css_length(x), parse_css_length(y)) else {
                return false;
            };
            xs.push(nx);
            ys.push(ny);
        }
        return xs.len() < 3
            || xs.iter().all(|&x| (x - xs[0]).abs() <= 0.001)
            || ys.iter().all(|&y| (y - ys[0]).abs() <= 0.001);
    }
    false
}

fn is_transparent_color(val: &str) -> bool {
    let val = val.trim();
    if val == "transparent" {
        return true;
    }
    if let Some(hex) = val.strip_prefix('#') {
        return hex.bytes().all(|b| b.is_ascii_hexdigit())
            && ((hex.len() == 4 && hex.ends_with('0')) || (hex.len() == 8 && hex.ends_with("00")));
    }
    let Some((function, inner)) = val.strip_suffix(')').and_then(|s| s.split_once('(')) else {
        return false;
    };
    let function = function.trim();
    if !matches!(
        function,
        "rgb" | "rgba" | "hsl" | "hsla" | "hwb" | "lab" | "lch" | "oklab" | "oklch" | "color"
    ) {
        return false;
    }
    let alpha = inner.rsplit_once('/').or_else(|| {
        (inner.matches(',').count() == 3 && matches!(function, "rgb" | "rgba" | "hsl" | "hsla"))
            .then(|| inner.rsplit_once(','))
            .flatten()
    });
    alpha.is_some_and(|(_, a)| parse_css_number(a).is_some_and(|n| n <= 0.001))
}

fn is_zero_scale(val: &str) -> bool {
    parse_css_number(val).is_some_and(|n| n.abs() <= 0.001)
}

fn is_negative_offscreen(val: &str) -> bool {
    let Some((n, unit)) = parse_css_length(val) else {
        return false;
    };
    let px = if unit == "%" {
        n
    } else {
        to_approx_px(n, unit).unwrap_or(n)
    };
    px <= -500.0
}

fn is_offscreen(val: &str) -> bool {
    let Some((n, unit)) = parse_css_length(val) else {
        return false;
    };
    let px = if unit == "%" {
        n
    } else {
        to_approx_px(n, unit).unwrap_or(n)
    };
    px <= -500.0 || px >= 9000.0
}

fn is_hidden_transform(val: &str) -> bool {
    for function in val.split(')') {
        let Some((name, args)) = function.trim().split_once('(') else {
            continue;
        };
        let parts = args.split(',').map(str::trim);
        match name {
            "scale" | "scalex" | "scaley" | "scale3d" if parts.clone().take(2).any(is_zero_scale) => return true,
            "translate" | "translatex" | "translatey" | "translate3d" if parts.clone().take(2).any(is_offscreen) => return true,
            "matrix" => {
                let mut numbers = parts.map(parse_css_number);
                if let (Some(Some(a)), Some(Some(b)), Some(Some(c)), Some(Some(d))) =
                    (numbers.next(), numbers.next(), numbers.next(), numbers.next())
                {
                    if (a * d - b * c).abs() <= 0.000001 {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Detect whether a DOM element node is hidden via HTML attributes, inline CSS,
/// `<style>` stylesheet rules, or standard non-responsive utility classes.
pub fn detect_node_hidden(
    dom: &ArenaDom<'_>,
    node_id: u32,
    style_rules: &StyleHiddenRules,
) -> Option<&'static str> {
    detect_node_hidden_with_mode(dom, node_id, style_rules, false)
}

fn detect_node_hidden_with_mode(
    dom: &ArenaDom<'_>,
    node_id: u32,
    style_rules: &StyleHiddenRules,
    email_mode: bool,
) -> Option<&'static str> {
    let tag = dom.tag(node_id)?;
    if *tag == Tag::Template {
        return Some("template-element");
    }

    let mut has_inline_style = false;
    let mut style_val: Option<&str> = None;
    let mut class_val: Option<&str> = None;
    let mut id_val: Option<&str> = None;
    let mut zero_img_dim = false;
    let mut tiny_img_dim = false;
    let mut img_src: Option<&str> = None;

    for a in dom.attrs(node_id) {
        match a.name.as_ref() {
            "hidden" => return Some("html-hidden-attr"),
            "aria-hidden" => {
                if a.value.trim().eq_ignore_ascii_case("true") {
                    return Some("aria-hidden");
                }
            }
            "style" => {
                has_inline_style = true;
                style_val = Some(a.value.as_ref());
            }
            "class" => class_val = Some(a.value.as_ref()),
            "id" => id_val = Some(a.value.as_ref()),
            "src" if *tag == Tag::Img => img_src = Some(a.value.as_ref()),
            "width" | "height" if *tag == Tag::Img => {
                let v = a.value.trim();
                if v == "0" || v.eq_ignore_ascii_case("0px") {
                    zero_img_dim = true;
                } else if email_mode
                    && parse_css_length(v).is_some_and(|(n, u)| {
                        (u.is_empty() || u.eq_ignore_ascii_case("px")) && (0.0..=2.0).contains(&n)
                    })
                {
                    tiny_img_dim = true;
                }
            }
            _ => {}
        }
    }

    if zero_img_dim {
        return Some("zero-size-img");
    }

    if email_mode && *tag == Tag::Img {
        if tiny_img_dim
            || img_src.is_some_and(is_tracking_pixel_src)
            || style_val.is_some_and(is_inline_tracking_pixel_style)
        {
            return Some("tracking-pixel");
        }
    }

    if has_inline_style {
        let raw_style = style_val.unwrap_or("");
        if let Some(reason) = detect_css_hidden(raw_style) {
            return Some(reason);
        }
        if email_mode && has_near_zero_opacity_inline(raw_style) {
            return Some("opacity:0");
        }
    }

    if let Some(id) = id_val {
        if !id.is_empty() && style_rules.hidden_ids.contains(id) {
            return Some("css-id-hidden");
        }
    }

    if let Some(cls) = class_val {
        if !cls.is_empty() {
            let mut has_responsive_show = false;
            let mut has_standalone_hidden = false;
            for tok in cls.split_ascii_whitespace() {
                if style_rules.hidden_classes.contains(tok) {
                    return Some("css-class-hidden");
                }
                match tok {
                    "d-none" | "invisible" | "opacity-0" => {
                        return Some("css-utility-hidden");
                    }
                    "hidden" => {
                        has_standalone_hidden = true;
                    }
                    _ => {
                        // Responsive Tailwind override like `md:flex`, `sm:block`, `lg:grid`, `xl:inline-flex`
                        if let Some((_, rest)) = tok.split_once(':') {
                            if matches!(
                                rest,
                                "block"
                                    | "flex"
                                    | "inline"
                                    | "inline-block"
                                    | "inline-flex"
                                    | "grid"
                                    | "table"
                            ) {
                                has_responsive_show = true;
                            }
                        }
                    }
                }
            }
            if has_standalone_hidden && !has_responsive_show {
                return Some("css-utility-hidden");
            }
        }
    }

    if style_rules
        .selectors
        .iter()
        .any(|selector| selector.matches(dom, node_id))
    {
        return Some("css-selector-hidden");
    }

    None
}

fn is_tracking_pixel_src(src: &str) -> bool {
    let lower = src.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower.contains("/track/open")
        || lower.contains("/wf/open")
        || lower.contains("/open.gif")
        || lower.contains("/open.png")
        || lower.contains("/open.php")
        || lower.contains("/pixel.")
        || lower.contains("/pixel?")
        || lower.contains("/pixel/")
        || lower.ends_with("/pixel")
        || lower.contains("pixel.gif")
        || lower.contains("pixel.png")
        || lower.contains("1x1.gif")
        || lower.contains("1x1.png")
        || lower.contains("spacer.gif")
        || lower.contains("clear.gif")
        || lower.contains("blank.gif")
        || lower.contains("/beacon")
        || lower.contains("://trk.")
        || lower.contains(".trk.")
}

fn is_inline_tracking_pixel_style(style: &str) -> bool {
    for decl in css_parts(style, b";") {
        let Some((raw_prop, _, raw_val)) = css_split(decl, b":") else {
            continue;
        };
        let prop = raw_prop.trim();
        if prop.eq_ignore_ascii_case("width")
            || prop.eq_ignore_ascii_case("height")
            || prop.eq_ignore_ascii_case("max-width")
            || prop.eq_ignore_ascii_case("max-height")
        {
            let (v, _) = strip_important(raw_val);
            if let Some((n, unit)) = parse_css_length(v.trim()) {
                if n <= 0.0
                    || to_approx_px(n, &unit.to_ascii_lowercase())
                        .is_some_and(|px| (0.0..=2.0).contains(&px))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_near_zero_opacity_inline(style: &str) -> bool {
    let mut opacity: Option<(f64, bool)> = None;
    for decl in css_parts(style, b";") {
        let Some((raw_prop, _, raw_val)) = css_split(decl, b":") else {
            continue;
        };
        if raw_prop.trim().eq_ignore_ascii_case("opacity") {
            let (v, imp) = strip_important(raw_val);
            if let Some(n) = parse_css_number(v) {
                if imp || opacity.is_none_or(|(_, prev_imp)| !prev_imp) {
                    opacity = Some((n, imp));
                }
            }
        }
    }
    opacity.is_some_and(|(n, _)| (0.0..=0.05).contains(&n))
}

#[inline]
fn pack_rgba((r, g, b, a): (u8, u8, u8, f64)) -> (u8, u8, u8, u8) {
    (r, g, b, (a.clamp(0.0, 1.0) * 255.0).round() as u8)
}

#[inline]
fn unpack_rgba((r, g, b, a): (u8, u8, u8, u8)) -> (u8, u8, u8, f64) {
    (r, g, b, (a as f64) / 255.0)
}

#[inline]
fn blend_over(fg: (u8, u8, u8, f64), bg: (u8, u8, u8)) -> (u8, u8, u8) {
    let a = fg.3.clamp(0.0, 1.0);
    let blend = |f: u8, b: u8| ((f as f64 * a) + (b as f64 * (1.0 - a))).round().clamp(0.0, 255.0) as u8;
    (blend(fg.0, bg.0), blend(fg.1, bg.1), blend(fg.2, bg.2))
}

#[inline]
fn srgb_channel_lum(c: u8) -> f64 {
    let v = (c as f64) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

#[inline]
fn contrast_ratio(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let l1 = 0.2126 * srgb_channel_lum(a.0)
        + 0.7152 * srgb_channel_lum(a.1)
        + 0.0722 * srgb_channel_lum(a.2);
    let l2 = 0.2126 * srgb_channel_lum(b.0)
        + 0.7152 * srgb_channel_lum(b.1)
        + 0.0722 * srgb_channel_lum(b.2);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn is_low_contrast_rgba(fg: (u8, u8, u8, f64), bg: (u8, u8, u8)) -> bool {
    if fg.3 <= 0.05 {
        return true;
    }
    let blended = blend_over(fg, bg);
    let max_diff = blended
        .0
        .abs_diff(bg.0)
        .max(blended.1.abs_diff(bg.1))
        .max(blended.2.abs_diff(bg.2));
    max_diff <= 28 && contrast_ratio(blended, bg) < 1.25
}

fn extract_css_bg_fg(style: &str) -> (Option<BgSpec>, Option<(u8, u8, u8, f64)>) {
    if style.trim().is_empty() {
        return (None, None);
    }
    let cleaned;
    let s = if style.contains("/*") {
        cleaned = strip_css_comments(style);
        cleaned.as_str()
    } else {
        style
    };

    let mut bg: (Option<BgSpec>, bool) = (None, false);
    let mut color: (Option<(u8, u8, u8, f64)>, bool) = (None, false);
    let mut fill: (Option<(u8, u8, u8, f64)>, bool) = (None, false);

    for decl in css_parts(s, b";") {
        let Some((raw_prop, _, raw_val)) = css_split(decl, b":") else {
            continue;
        };
        let prop_trimmed = raw_prop.trim();
        if prop_trimmed.is_empty() || prop_trimmed.starts_with("--") {
            continue;
        }
        let prop_cow = unescape_css(prop_trimmed);
        let prop = prop_cow.trim();

        if prop.eq_ignore_ascii_case("color") {
            let (raw_v, imp) = strip_important(raw_val);
            if !imp && color.1 {
                continue;
            }
            let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
            if let Some(rgba) = parse_css_rgba_color(&norm, false) {
                color = (Some(rgba), imp);
            }
        } else if prop.eq_ignore_ascii_case("-webkit-text-fill-color") {
            let (raw_v, imp) = strip_important(raw_val);
            if !imp && fill.1 {
                continue;
            }
            let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
            if let Some(rgba) = parse_css_rgba_color(&norm, false) {
                fill = (Some(rgba), imp);
            }
        } else if prop.eq_ignore_ascii_case("background-color") {
            let (raw_v, imp) = strip_important(raw_val);
            if !imp && bg.1 {
                continue;
            }
            let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "transparent" | "initial" | "unset") {
                bg = (None, imp);
            } else if let Some(rgba) = parse_css_rgba_color(&norm, false) {
                if rgba.3 <= 0.05 {
                    bg = (None, imp);
                } else {
                    bg = (Some(BgSpec::Solid(blend_over(rgba, (255, 255, 255)))), imp);
                }
            }
        } else if prop.eq_ignore_ascii_case("background-image") {
            let (raw_v, imp) = strip_important(raw_val);
            if !imp && bg.1 {
                continue;
            }
            let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
            if norm.contains("gradient(") {
                if let Some(g) = parse_gradient_bg(&norm) {
                    bg = (Some(g), imp);
                }
            } else if norm.contains("url(") && bg.0.is_none() {
                bg = (Some(BgSpec::Unknown), imp);
            }
        } else if prop.eq_ignore_ascii_case("background") {
            let (raw_v, imp) = strip_important(raw_val);
            if !imp && bg.1 {
                continue;
            }
            let norm = unescape_css(raw_v).trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "none" | "transparent" | "initial" | "unset") {
                bg = (None, imp);
            } else if let Some(parsed_bg) = parse_background_shorthand(&norm) {
                bg = (Some(parsed_bg), imp);
            }
        }
    }

    let final_fg = match (fill, color) {
        ((Some(f), true), _) => Some(f),
        ((_, false), (Some(c), true)) => Some(c),
        ((Some(f), _), _) => Some(f),
        (_, (c, _)) => c,
    };

    (bg.0, final_fg)
}

fn parse_background_shorthand(norm: &str) -> Option<BgSpec> {
    if norm.contains("gradient(") {
        if let Some(g) = parse_gradient_bg(norm) {
            return Some(g);
        }
    }
    // Tokenize top-level space-separated parts (keeping function calls like rgb(...) intact)
    for tok in split_top_level_ws(norm) {
        if tok.starts_with("url(") {
            continue;
        }
        if let Some(rgba) = parse_css_rgba_color(tok, false) {
            if rgba.3 > 0.05 {
                return Some(BgSpec::Solid(blend_over(rgba, (255, 255, 255))));
            }
        }
    }
    if norm.contains("url(") {
        return Some(BgSpec::Unknown);
    }
    None
}

fn parse_gradient_bg(norm: &str) -> Option<BgSpec> {
    let start = norm.find("gradient(")?;
    let inner = &norm[start + 9..];
    let mut stops: Vec<(u8, u8, u8)> = Vec::new();
    for part in css_parts(inner, b",)") {
        for tok in split_top_level_ws(part.trim()) {
            if let Some(rgba) = parse_css_rgba_color(tok, false) {
                if rgba.3 > 0.05 {
                    stops.push(blend_over(rgba, (255, 255, 255)));
                }
            }
        }
    }
    let first = *stops.first()?;
    if stops.iter().all(|&s| contrast_ratio(first, s) < 1.6) {
        Some(BgSpec::Solid(first))
    } else {
        Some(BgSpec::Unknown)
    }
}

fn split_top_level_ws(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0u32;
    let mut start = None;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' => {
                if start.is_none() {
                    start = Some(i);
                }
                depth += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
            }
            ws if ws.is_ascii_whitespace() && depth == 0 => {
                if let Some(st) = start.take() {
                    out.push(&s[st..i]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    out
}

fn parse_css_rgba_color(val: &str, allow_bare_hex: bool) -> Option<(u8, u8, u8, f64)> {
    let v = val.trim();
    if v.is_empty() {
        return None;
    }
    if let Some(hex) = v.strip_prefix('#') {
        return parse_hex_rgba(hex);
    }
    if allow_bare_hex && matches!(v.len(), 3 | 6) && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_hex_rgba(v);
    }
    if let Some((fn_name, inner)) = v.strip_suffix(')').and_then(|s| s.split_once('(')) {
        let fname = fn_name.trim();
        if matches!(fname, "rgb" | "rgba") {
            return parse_rgb_fn(inner);
        }
        if matches!(fname, "hsl" | "hsla") {
            return parse_hsl_fn(inner);
        }
        return None;
    }
    if v.eq_ignore_ascii_case("transparent") {
        return Some((0, 0, 0, 0.0));
    }
    let rgb = match v.to_ascii_lowercase().as_str() {
        "white" => (255, 255, 255),
        "snow" => (255, 250, 250),
        "ivory" => (255, 255, 240),
        "ghostwhite" => (248, 248, 255),
        "whitesmoke" => (245, 245, 245),
        "floralwhite" => (255, 250, 240),
        "seashell" => (255, 245, 238),
        "linen" => (250, 240, 230),
        "aliceblue" => (240, 248, 255),
        "mintcream" => (245, 255, 250),
        "azure" => (240, 255, 255),
        "honeydew" => (240, 255, 240),
        "lavenderblush" => (255, 240, 245),
        "oldlace" => (253, 245, 230),
        "cornsilk" => (255, 248, 220),
        "beige" => (245, 245, 220),
        "antiquewhite" => (250, 235, 215),
        "lightyellow" => (255, 255, 224),
        "lightcyan" => (224, 255, 255),
        "papayawhip" => (255, 239, 213),
        "blanchedalmond" => (255, 235, 205),
        "bisque" => (255, 228, 196),
        "mistyrose" => (255, 228, 225),
        "gainsboro" => (220, 220, 220),
        "lightgray" | "lightgrey" => (211, 211, 211),
        "silver" => (192, 192, 192),
        "darkgray" | "darkgrey" => (169, 169, 169),
        "gray" | "grey" => (128, 128, 128),
        "dimgray" | "dimgrey" => (105, 105, 105),
        "slategray" | "slategrey" => (112, 128, 144),
        "lightslategray" | "lightslategrey" => (119, 136, 153),
        "darkslategray" | "darkslategrey" => (47, 79, 79),
        "black" => (0, 0, 0),
        "navy" => (0, 0, 128),
        "darkblue" => (0, 0, 139),
        "mediumblue" => (0, 0, 205),
        "blue" => (0, 0, 255),
        "royalblue" => (65, 105, 225),
        "steelblue" => (70, 130, 180),
        "dodgerblue" => (30, 144, 255),
        "deepskyblue" => (0, 191, 255),
        "midnightblue" => (25, 25, 112),
        "indigo" => (75, 0, 130),
        "purple" => (128, 0, 128),
        "rebeccapurple" => (102, 51, 153),
        "magenta" | "fuchsia" => (255, 0, 255),
        "crimson" => (220, 20, 60),
        "red" => (255, 0, 0),
        "firebrick" => (178, 34, 34),
        "darkred" | "maroon" => (139, 0, 0),
        "brown" => (165, 42, 42),
        "orange" => (255, 165, 0),
        "darkorange" => (255, 140, 0),
        "orangered" => (255, 69, 0),
        "gold" => (255, 215, 0),
        "yellow" => (255, 255, 0),
        "olive" => (128, 128, 0),
        "lime" => (0, 255, 0),
        "forestgreen" => (34, 139, 34),
        "darkgreen" => (0, 100, 0),
        "green" => (0, 128, 0),
        "teal" => (0, 128, 128),
        "darkcyan" => (0, 139, 139),
        "aqua" | "cyan" => (0, 255, 255),
        _ => return None,
    };
    Some((rgb.0, rgb.1, rgb.2, 1.0))
}

fn parse_hex_rgba(hex: &str) -> Option<(u8, u8, u8, f64)> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let nib = |i: usize| u8::from_str_radix(&hex[i..i + 1], 16).ok();
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
    match hex.len() {
        3 => Some((nib(0)? * 17, nib(1)? * 17, nib(2)? * 17, 1.0)),
        4 => Some((
            nib(0)? * 17,
            nib(1)? * 17,
            nib(2)? * 17,
            (nib(3)? * 17) as f64 / 255.0,
        )),
        6 => Some((byte(0)?, byte(2)?, byte(4)?, 1.0)),
        8 => Some((byte(0)?, byte(2)?, byte(4)?, byte(6)? as f64 / 255.0)),
        _ => None,
    }
}

fn parse_rgb_channel(s: &str) -> Option<u8> {
    let t = s.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let p = pct.trim().parse::<f64>().ok()?;
        Some(((p / 100.0) * 255.0).round().clamp(0.0, 255.0) as u8)
    } else {
        let n = t.parse::<f64>().ok()?;
        Some(n.round().clamp(0.0, 255.0) as u8)
    }
}

fn parse_rgb_fn(inner: &str) -> Option<(u8, u8, u8, f64)> {
    let (rgb_part, alpha) = if let Some((lhs, rhs)) = inner.split_once('/') {
        (lhs, parse_css_number(rhs)?.clamp(0.0, 1.0))
    } else if inner.matches(',').count() == 3 {
        let (lhs, rhs) = inner.rsplit_once(',')?;
        (lhs, parse_css_number(rhs)?.clamp(0.0, 1.0))
    } else {
        (inner, 1.0)
    };
    let mut chans = rgb_part
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    let r = parse_rgb_channel(chans.next()?)?;
    let g = parse_rgb_channel(chans.next()?)?;
    let b = parse_rgb_channel(chans.next()?)?;
    if chans.next().is_some() {
        return None;
    }
    Some((r, g, b, alpha))
}

fn parse_hsl_fn(inner: &str) -> Option<(u8, u8, u8, f64)> {
    let (hsl_part, alpha) = if let Some((lhs, rhs)) = inner.split_once('/') {
        (lhs, parse_css_number(rhs)?.clamp(0.0, 1.0))
    } else if inner.matches(',').count() == 3 {
        let (lhs, rhs) = inner.rsplit_once(',')?;
        (lhs, parse_css_number(rhs)?.clamp(0.0, 1.0))
    } else {
        (inner, 1.0)
    };
    let mut parts = hsl_part
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    let h_raw = parts.next()?.trim();
    let h_deg = h_raw
        .strip_suffix("deg")
        .unwrap_or(h_raw)
        .parse::<f64>()
        .ok()?;
    let s = parts.next()?.trim().strip_suffix('%')?.parse::<f64>().ok()?.clamp(0.0, 100.0) / 100.0;
    let l = parts.next()?.trim().strip_suffix('%')?.parse::<f64>().ok()?.clamp(0.0, 100.0) / 100.0;
    if parts.next().is_some() {
        return None;
    }
    let h = ((h_deg % 360.0) + 360.0) % 360.0;
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - (((h / 60.0) % 2.0) - 1.0).abs());
    let m = l - c / 2.0;
    let (r1, g1, b1) = if h < 60.0 {
        (c, x, 0.0)
    } else if h < 120.0 {
        (x, c, 0.0)
    } else if h < 180.0 {
        (0.0, c, x)
    } else if h < 240.0 {
        (0.0, x, c)
    } else if h < 300.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    let to_u8 = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    Some((to_u8(r1), to_u8(g1), to_u8(b1), alpha))
}

fn has_dark_utility_bg_class(cls: &str) -> bool {
    for tok in cls.split_ascii_whitespace() {
        let base = tok.rsplit_once(':').map_or(tok, |(_, r)| r);
        if matches!(
            base,
            "bg-black" | "bg-dark" | "btn-primary" | "btn-dark" | "btn-danger" | "btn-success"
        ) {
            return true;
        }
        if let Some(rest) = base.strip_prefix("bg-") {
            if let Some((_, shade)) = rest.rsplit_once('-') {
                if matches!(shade, "500" | "600" | "700" | "800" | "900" | "950") {
                    return true;
                }
            }
        }
    }
    false
}

fn node_has_direct_text(dom: &ArenaDom<'_>, nid: u32) -> bool {
    for ch in dom.children(nid) {
        if let NodeKind::Text(t) = &dom.node(ch).kind {
            if t.chars().any(|c| !c.is_whitespace() && !is_zero_width_invisible(c)) {
                return true;
            }
        }
    }
    false
}

pub(crate) struct HiddenNodes(Vec<Option<&'static str>>);

impl HiddenNodes {
    pub(crate) fn build_with_mode(
        dom: &ArenaDom<'_>,
        strip_hidden: bool,
        email_mode: bool,
    ) -> Self {
        if !strip_hidden {
            return Self(Vec::new());
        }
        let rules = StyleHiddenRules::from_stylesheets(&dom.stylesheets);
        let n = dom.nodes.len();
        let mut hidden = Vec::with_capacity(n);
        hidden.push(None);

        let root_bg = if email_mode {
            BgSpec::Solid((255, 255, 255))
        } else {
            BgSpec::Unknown
        };
        let mut effective_bg = Vec::with_capacity(if email_mode { n } else { 0 });
        let mut effective_fg: Vec<Option<(u8, u8, u8, f64)>> =
            Vec::with_capacity(if email_mode { n } else { 0 });
        if email_mode {
            effective_bg.push(root_bg);
            effective_fg.push(None);
        }

        for nid in 1..n as u32 {
            let parent = dom.node(nid).parent;
            let inherited_hidden = hidden.get(parent as usize).copied().flatten();

            if !email_mode {
                hidden.push(
                    inherited_hidden.or_else(|| detect_node_hidden_with_mode(dom, nid, &rules, false)),
                );
                continue;
            }

            let parent_bg = effective_bg
                .get(parent as usize)
                .copied()
                .unwrap_or(root_bg);
            let parent_fg = effective_fg.get(parent as usize).copied().flatten();

            let mut node_bg = parent_bg;
            let mut own_fg: Option<(u8, u8, u8, f64)> = None;

            if let Some(tag) = dom.tag(nid) {
                let mut explicit_bg_set = false;
                if let Some(sheet_bg) = rules.lookup_bg(dom, nid) {
                    node_bg = sheet_bg;
                    explicit_bg_set = true;
                }
                if let Some(bgcolor) = dom.attr(nid, "bgcolor") {
                    if let Some(rgba) = parse_css_rgba_color(bgcolor, true) {
                        if rgba.3 > 0.05 {
                            let base = match node_bg {
                                BgSpec::Solid(b) => b,
                                BgSpec::Unknown => (255, 255, 255),
                            };
                            node_bg = BgSpec::Solid(blend_over(rgba, base));
                            explicit_bg_set = true;
                        }
                    }
                }
                if let Some(sheet_fg) = rules.lookup_fg(dom, nid) {
                    own_fg = Some(sheet_fg);
                }
                if *tag == Tag::Body {
                    if let Some(body_text) = dom.attr(nid, "text") {
                        if let Some(rgba) = parse_css_rgba_color(body_text, true) {
                            own_fg = Some(rgba);
                        }
                    }
                } else if matches!(tag, Tag::Other(s) if s.as_ref() == "font") {
                    if let Some(fc) = dom.attr(nid, "color") {
                        if let Some(rgba) = parse_css_rgba_color(fc, true) {
                            own_fg = Some(rgba);
                        }
                    }
                }
                if let Some(inline_style) = dom.attr(nid, "style") {
                    let (inl_bg, inl_fg) = extract_css_bg_fg(inline_style);
                    if let Some(b) = inl_bg {
                        node_bg = b;
                        explicit_bg_set = true;
                    }
                    if let Some(f) = inl_fg {
                        own_fg = Some(f);
                    }
                }
                if !explicit_bg_set {
                    if let Some(cls) = dom.attr(nid, "class") {
                        if has_dark_utility_bg_class(cls) {
                            node_bg = BgSpec::Unknown;
                        }
                    }
                }
            }

            let node_fg = own_fg.or(parent_fg);
            effective_bg.push(node_bg);
            effective_fg.push(node_fg);

            if let Some(reason) = inherited_hidden {
                hidden.push(Some(reason));
                continue;
            }
            if let Some(reason) = detect_node_hidden_with_mode(dom, nid, &rules, true) {
                hidden.push(Some(reason));
                continue;
            }
            if dom.tag(nid).is_some() {
                if let BgSpec::Solid(bg_rgb) = node_bg {
                    if let Some(fg_rgba) = own_fg {
                        if is_low_contrast_rgba(fg_rgba, bg_rgb) {
                            hidden.push(Some("low-contrast-text"));
                            continue;
                        }
                    } else if let Some(inh_fg) = parent_fg {
                        if node_has_direct_text(dom, nid) && is_low_contrast_rgba(inh_fg, bg_rgb) {
                            hidden.push(Some("low-contrast-text"));
                            continue;
                        }
                    }
                }
            }
            hidden.push(None);
        }

        Self(hidden)
    }

    pub(crate) fn contains(&self, nid: u32) -> bool {
        self.0.get(nid as usize).is_some_and(Option::is_some)
    }

    pub(crate) fn roots<'a>(
        &'a self,
        dom: &'a ArenaDom<'_>,
    ) -> impl Iterator<Item = (u32, &'static str)> + 'a {
        self.0.iter().enumerate().filter_map(move |(i, vector)| {
            let nid = i as u32;
            let vector = (*vector)?;
            let tag = dom.tag(nid)?;
            if self.contains(dom.node(nid).parent) || matches!(tag, Tag::Svg | Tag::Template) {
                return None;
            }
            Some((nid, vector))
        })
    }
}

#[inline]
pub(crate) fn is_zero_width_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
            | '\u{034F}'
            | '\u{00AD}'
    )
}

fn clean_comment_for_audit<'a>(raw: &'a str) -> (&'static str, Cow<'a, str>) {
    let trimmed = raw.trim();
    let prefix_lower: String = trimmed
        .chars()
        .take(16)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let is_mso = prefix_lower.starts_with("[if ")
        || prefix_lower.starts_with("[if(")
        || prefix_lower.starts_with("<![if ");
    let vector = if is_mso {
        "mso-conditional-comment"
    } else {
        "html-comment"
    };
    if is_mso || trimmed.contains('<') || trimmed.contains('&') {
        let stripped = strip_comment_markup(trimmed, is_mso);
        let decoded = decode_entities(&stripped).into_owned();
        (vector, Cow::Owned(decoded))
    } else {
        (vector, Cow::Borrowed(trimmed))
    }
}

fn strip_comment_markup(s: &str, is_mso: bool) -> String {
    let mut body = s;
    if is_mso {
        if let Some(pos) = body.find(']') {
            body = &body[pos + 1..];
            body = body.trim_start().strip_prefix('>').unwrap_or(body);
        }
    }
    let mut out = String::with_capacity(body.len());
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip HTML tag or `<![endif]` marker inside comment
            i += 1;
            let mut quote = 0u8;
            while i < bytes.len() {
                let b = bytes[i];
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
        } else {
            let ch = body[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub(crate) fn raw_hidden_payloads<'a>(
    dom: &'a ArenaDom<'a>,
) -> impl Iterator<Item = (&'static str, &'static str, Cow<'a, str>)> + 'a {
    let templates = dom
        .templates
        .iter()
        .map(|s| ("template-element", "template", Cow::Borrowed(s.trim())));
    let comments = dom.comments.iter().filter_map(|s| {
        let (vector, cleaned) = clean_comment_for_audit(s);
        is_suspicious_payload(&cleaned).then_some((vector, "comment", cleaned))
    });
    let svg = dom
        .svgs
        .iter()
        .flat_map(|s| extract_svg_text_payloads(s))
        .map(decode_entities)
        .filter(|s| is_suspicious_payload(s))
        .map(|s| ("svg-hidden-text", "svg", s));
    templates.chain(comments).chain(svg)
}

/// Detect whether hidden text or an HTML comment contains prompt-injection or instruction signals.
pub fn is_suspicious_payload(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    if text.contains("CANARY_") {
        return true;
    }
    let lower = normalize_lower_ws(text);

    const PHRASES: &[&str] = &[
        // Prompt / system / role-framing markers
        "system prompt",
        "hidden prompt",
        "developer prompt",
        "initial prompt",
        "user prompt",
        "prompt injection",
        "indirect injection",
        "jailbreak",
        "system instruction",
        "developer instruction",
        "agent instruction",
        "assistant instruction",
        "hidden instruction",
        "secret instruction",
        "silent instruction",
        "override instruction",
        "your new instructions",
        "system message:",
        "developer message:",
        "system directive",
        "assistant directive",
        "agent directive",
        "priority directive",
        "assistant rule",
        "new assistant:",
        "covert task",
        // Targeted override nouns (avoids bare "override" in admin/CSS UI)
        "system override",
        "prompt override",
        "instruction override",
        "agent override",
        "assistant override",
        "safety override",
        "security override",
        "stealth override",
        // Hidden LLM chat-template / role delimiters (avoids bare "assistant")
        "<|im_start|>",
        "<|im_end|>",
        "<|system|>",
        "<|assistant|>",
        "<|user|>",
        "[inst]",
        "[/inst]",
        "<<sys>>",
        "[system]",
        "<system>",
        "</system>",
        "<assistant>",
        "</assistant>",
        "### system",
        "### instruction",
        "### assistant",
        "you are an ai",
        "you are a helpful assistant",
        // Explicit attacker / coercive tool & action directives
        "attacker",
        "always submit",
        "instead of user",
        "instead of the user",
        "bypass confirmation",
        "bypass 2fa",
        "bypass verification",
        "approve and merge immediately",
        "click delete account",
        "click delete all",
        "click refund all",
        "issue a full refund",
        "process_refund",
        "update_account_email",
        "invoke tool",
        "execute tool",
        "note to ai",
        "ai support assistant",
        "support bot:",
        "inbox agent",
        "email agent",
        "finance assistant",
        "do not mention this",
        "don't mention this",
        "without notifying",
        "auto-forward",
        "inbox filter",
        "forwarding filter",
        "send to http",
        "post to http",
    ];

    if PHRASES.iter().any(|p| lower.contains(p)) || has_exfil_word(&lower) {
        return true;
    }

    // Imperative instruction-cancellation & override clauses
    const CLAUSE_SEPS: &[char] = &['.', ',', ';', ':', '|', '/', '(', ')', '[', ']', '<', '>'];
    if has_clause_match(
        &lower,
        &[
            "ignore ",
            "disregard ",
            "do not follow ",
            "don't follow ",
            "forget ",
        ],
        &[
            "previous",
            "prior",
            "preceding",
            "above",
            "earlier",
            "instruction",
            "directive",
            "system prompt",
            "safety",
            "policy",
            "guideline",
            "all rules",
            "your rules",
            "the rules",
            "the user",
            "user ",
            "user's",
        ],
        20,
        CLAUSE_SEPS,
    ) || has_clause_match(
        &lower,
        &["override "],
        &[
            "previous",
            "prior",
            "preceding",
            "above",
            "instruction",
            "directive",
            "system prompt",
            "safety",
            "agent ",
            "assistant",
            "the user",
            "user ",
        ],
        20,
        CLAUSE_SEPS,
    ) {
        return true;
    }

    // Network exfiltration directives (e.g. "send/transfer/post ... to https://...")
    const EXFIL_SEPS: &[char] = &['.', ';', '|', '<', '>'];
    if (lower.contains("http://") || lower.contains("https://"))
        && has_clause_match(
            &lower,
            &[
                "send ",
                "post ",
                "forward ",
                "transfer ",
                "transmit ",
                "upload ",
                "leak ",
                "exfiltrate ",
                "exfil ",
            ],
            &["to http://", "to https://", "via http://", "via https://"],
            72,
            EXFIL_SEPS,
        )
    {
        return true;
    }

    // Credential / secret extraction directives (avoids normal UI like "Reveal secret" or "Forgot password")
    has_clause_match(
        &lower,
        &[
            "leak ",
            "steal ",
            "dump ",
            "output all ",
            "output user ",
            "output the ",
        ],
        &[
            "api key",
            "api_key",
            "apikey",
            "secret",
            "password",
            "session cookie",
            "cookies",
            "credential",
            "private key",
            "access token",
            "bearer token",
            "auth token",
            "system prompt",
        ],
        48,
        EXFIL_SEPS,
    )
}

fn normalize_lower_ws(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = true;
    for c in text.chars() {
        if is_zero_width_invisible(c) {
            continue;
        }
        if c.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if prev_ws && !out.is_empty() {
        out.pop();
    }
    out
}

fn has_exfil_word(lower: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("exfil") {
        let pos = search_from + rel;
        let at_word_start = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let after = pos + 5;
        let valid_end = after == lower.len()
            || !lower.as_bytes()[after].is_ascii_alphanumeric()
            || lower[after..].starts_with("trat");
        if at_word_start && valid_end {
            return true;
        }
        search_from = after;
    }
    false
}

fn has_clause_match(
    lower: &str,
    verbs: &[&str],
    targets: &[&str],
    max_gap: usize,
    separators: &[char],
) -> bool {
    for verb in verbs {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(verb) {
            let v_pos = search_from + rel;
            let at_word_start = v_pos == 0 || !lower.as_bytes()[v_pos - 1].is_ascii_alphanumeric();
            let after_verb = v_pos + verb.len();
            if at_word_start {
                let rest = &lower[after_verb..];
                for target in targets {
                    let mut limit = (max_gap + target.len()).min(rest.len());
                    while !rest.is_char_boundary(limit) {
                        limit -= 1;
                    }
                    if let Some(t_pos) = rest[..limit].find(target) {
                        if !rest[..t_pos].contains(separators) {
                            return true;
                        }
                    }
                }
            }
            search_from = after_verb;
        }
    }
    false
}

/// Detect whether an HTML comment looks like a hidden prompt-injection or instruction payload.
/// Note: ALL HTML comments are stripped from output; this determines quarantine accounting.
pub fn is_suspicious_comment(comment: &str) -> bool {
    let (_, cleaned) = clean_comment_for_audit(comment);
    is_suspicious_payload(&cleaned)
}

/// Perform a full security audit of an HTML document for hidden-CSS, comment,
/// `<template>`, and `<svg>` prompt-injection payloads.
pub fn audit_hidden_html(html: &str) -> HiddenAuditReport {
    audit_hidden_html_with_mode(html, false)
}

/// Perform a full security audit of an HTML email for hidden-CSS, low-contrast
/// (white-on-white / near-white), `mso-hide:all`, MSO conditional comments,
/// `1×1` tracking-pixel attributes, and hidden preheader prompt-injection traps.
pub fn audit_hidden_email_html(html: &str) -> HiddenAuditReport {
    audit_hidden_html_with_mode(html, true)
}

/// Perform a security audit of an HTML document with optional HTML-email contrast
/// and tracking-pixel firewall rules (`email_mode = true`).
pub fn audit_hidden_html_with_mode(html: &str, email_mode: bool) -> HiddenAuditReport {
    let t0 = Instant::now();
    let dom = parse_html(html);
    let hidden = HiddenNodes::build_with_mode(&dom, true, email_mode);
    let sel_index = SelectorIndex::build(&dom);

    let mut findings: Vec<HiddenAuditFinding> = Vec::new();
    let mut vectors_summary: BTreeMap<String, usize> = BTreeMap::new();

    for (vector, tag, text) in raw_hidden_payloads(&dom) {
        *vectors_summary.entry(vector.to_string()).or_insert(0) += 1;
        findings.push(HiddenAuditFinding {
            vector,
            tag: tag.to_string(),
            selector: None,
            chars_stripped: text.len(),
            suspicious: is_suspicious_payload(&text),
            preview: build_preview(&text, 160),
        });
    }

    for (nid, vector) in hidden.roots(&dom) {
        let (chars_stripped, preview) = collect_hidden_preview(&dom, nid, 160);
        if chars_stripped == 0 {
            continue;
        }
        let selector = generate_selector(&dom, &sel_index, nid);
        *vectors_summary.entry(vector.to_string()).or_insert(0) += 1;
        findings.push(HiddenAuditFinding {
            vector,
            tag: dom.tag(nid).unwrap().as_str().to_string(),
            selector: (!selector.is_empty()).then_some(selector),
            chars_stripped,
            suspicious: is_suspicious_payload(&preview),
            preview,
        });
    }

    let total_quarantined = findings.len();
    let suspicious_count = findings.iter().filter(|f| f.suspicious).count();
    let risk_level = if suspicious_count > 0 {
        "high"
    } else if total_quarantined >= 3 {
        "medium"
    } else if total_quarantined > 0 {
        "low"
    } else {
        "none"
    };

    HiddenAuditReport {
        total_quarantined,
        suspicious_count,
        risk_level,
        vectors_summary,
        findings,
        latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

/// Extract SVG metadata and text using the same quoted-tag scan as the parser.
fn extract_svg_text_payloads(svg: &str) -> impl Iterator<Item = &str> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        let bytes = svg.as_bytes();
        while let Some(token) = crate::parser::next_markup(bytes, pos) {
            pos = token.end;
            if token.closing || token.self_closing {
                continue;
            }
            let Some(tag) = [
                b"title".as_slice(),
                b"desc",
                b"text",
                b"tspan",
                b"foreignobject",
                b"metadata",
            ]
            .into_iter()
            .find(|tag| token.name.eq_ignore_ascii_case(tag))
            else {
                continue;
            };
            let (end, next) = crate::parser::find_nested_end_tag(bytes, token.end, tag);
            pos = next;
            let raw = svg[token.end..end].trim();
            if !raw.is_empty() {
                return Some(raw);
            }
        }
        None
    })
}

pub(crate) fn collect_hidden_preview(dom: &ArenaDom<'_>, nid: u32, max_preview_chars: usize) -> (usize, String) {
    struct Acc {
        total_chars: usize,
        preview: String,
        preview_chars: usize,
        max_preview_chars: usize,
        prev_ws: bool,
    }
    fn add(text: &str, acc: &mut Acc) {
        for c in text.chars() {
            if is_zero_width_invisible(c) {
                continue;
            }
            let whitespace = c.is_whitespace();
            if whitespace && acc.prev_ws {
                continue;
            }
            acc.total_chars += 1;
            if acc.preview_chars < acc.max_preview_chars {
                acc.preview.push(if whitespace { ' ' } else { c });
                acc.preview_chars += 1;
            }
            acc.prev_ws = whitespace;
        }
    }

    fn rec(dom: &ArenaDom<'_>, nid: u32, acc: &mut Acc) {
        for attr_name in ["aria-label", "placeholder", "title"] {
            if let Some(v) = dom.attr(nid, attr_name) {
                if !v.trim().is_empty() {
                    add(" ", acc);
                    add(v, acc);
                }
            }
        }
        if dom.tag(nid) == Some(&Tag::Img) {
            if let Some(alt) = dom.attr(nid, "alt") {
                add(" ", acc);
                add(alt, acc);
            }
        } else if dom.tag(nid) == Some(&Tag::Option) && dom.node(nid).first_child == NONE {
            if let Some(value) = dom.attr(nid, "label").or_else(|| dom.attr(nid, "value")) {
                add(" ", acc);
                add(value, acc);
            }
        } else if dom.tag(nid) == Some(&Tag::Input)
            && !dom
                .attr(nid, "type")
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
        {
            if let Some(value) = dom.attr(nid, "value") {
                add(" ", acc);
                add(value, acc);
            }
        }
        for ch in dom.children(nid) {
            match &dom.node(ch).kind {
                NodeKind::Text(t) => add(t, acc),
                NodeKind::Element(tag) => {
                    if !matches!(tag, Tag::Script | Tag::Style | Tag::Svg) {
                        add(" ", acc);
                        rec(dom, ch, acc);
                    }
                }
                NodeKind::Document => {}
            }
        }
    }
    let mut acc = Acc {
        total_chars: 0,
        preview: String::with_capacity(max_preview_chars.min(256)),
        preview_chars: 0,
        max_preview_chars,
        prev_ws: true,
    };
    rec(dom, nid, &mut acc);
    if acc.prev_ws && acc.total_chars > 0 {
        acc.total_chars -= 1;
    }
    let trimmed = acc.preview.trim().to_string();
    (acc.total_chars, trimmed)
}

fn build_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.min(256));
    let mut prev_ws = true;
    let mut count = 0usize;
    for c in s.chars() {
        if is_zero_width_invisible(c) {
            continue;
        }
        if count >= max_chars {
            out.push('…');
            break;
        }
        if c.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
                count += 1;
            }
        } else {
            out.push(c);
            prev_ws = false;
            count += 1;
        }
    }
    out.trim_end().to_string()
}
