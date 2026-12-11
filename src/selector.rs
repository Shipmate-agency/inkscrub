use std::collections::HashMap;

use crate::parser::{ArenaDom, NodeKind, Tag, NONE};

pub struct SelectorIndex {
    id_counts: HashMap<String, u32>,
    testid_counts: HashMap<String, u32>,
    tag_name_counts: HashMap<(String, String), u32>,
    tag_aria_counts: HashMap<(String, String), u32>,
    href_counts: HashMap<String, u32>,
}

impl SelectorIndex {
    pub fn build(dom: &ArenaDom<'_>) -> Self {
        let mut id_counts: HashMap<String, u32> = HashMap::with_capacity(64);
        let mut testid_counts: HashMap<String, u32> = HashMap::with_capacity(32);
        let mut tag_name_counts: HashMap<(String, String), u32> = HashMap::with_capacity(32);
        let mut tag_aria_counts: HashMap<(String, String), u32> = HashMap::with_capacity(32);
        let mut href_counts: HashMap<String, u32> = HashMap::with_capacity(32);

        for nid in 1..dom.nodes.len() as u32 {
            let tag = match &dom.nodes[nid as usize].kind {
                NodeKind::Element(t) => t,
                _ => continue,
            };
            let tag_s = tag.as_str();
            for a in dom.attrs(nid) {
                match a.name.as_ref() {
                    "id" if !a.value.is_empty() => {
                        *id_counts.entry(a.value.to_string()).or_insert(0) += 1;
                    }
                    "data-testid" if !a.value.is_empty() => {
                        *testid_counts.entry(a.value.to_string()).or_insert(0) += 1;
                    }
                    "name"
                        if !a.value.is_empty()
                            && matches!(
                                tag,
                                Tag::Input | Tag::Select | Tag::Textarea | Tag::Button
                            ) =>
                    {
                        *tag_name_counts
                            .entry((tag_s.to_string(), a.value.to_string()))
                            .or_insert(0) += 1;
                    }
                    "aria-label" if !a.value.is_empty() && a.value.len() <= 80 => {
                        *tag_aria_counts
                            .entry((tag_s.to_string(), a.value.to_string()))
                            .or_insert(0) += 1;
                    }
                    "href"
                        if *tag == Tag::A
                            && !a.value.is_empty()
                            && a.value.as_ref() != "#"
                            && a.value.len() <= 80
                            && !a.value.starts_with("javascript:") =>
                    {
                        *href_counts.entry(a.value.to_string()).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }
        }

        for id in &dom.svg_ids {
            *id_counts.entry(id.to_string()).or_insert(0) += 1;
        }
        for tid in &dom.svg_testids {
            *testid_counts.entry(tid.to_string()).or_insert(0) += 1;
        }
        for href in &dom.svg_hrefs {
            if href.as_ref() != "#" && href.len() <= 80 && !href.starts_with("javascript:") {
                *href_counts.entry(href.to_string()).or_insert(0) += 1;
            }
        }

        Self {
            id_counts,
            testid_counts,
            tag_name_counts,
            tag_aria_counts,
            href_counts,
        }
    }

    pub fn unique_id(&self, id: &str) -> bool {
        !id.is_empty() && self.id_counts.get(id).copied().unwrap_or(0) == 1
    }

    pub fn unique_testid(&self, tid: &str) -> bool {
        !tid.is_empty() && self.testid_counts.get(tid).copied().unwrap_or(0) == 1
    }
}

/// Generate a deterministic, compact, uniquely-resolving CSS selector for `node_id`.
pub fn generate_selector(dom: &ArenaDom<'_>, index: &SelectorIndex, node_id: u32) -> String {
    let tag = match dom.tag(node_id) {
        Some(t) => t,
        None => return String::new(),
    };
    let raw_tag = tag.as_str();
    let escaped_tag;
    let tag_s = if raw_tag.contains(':') {
        escaped_tag = raw_tag.replace(':', "\\:");
        escaped_tag.as_str()
    } else {
        raw_tag
    };

    // 1. Unique #id
    if let Some(id) = dom.attr(node_id, "id") {
        if index.unique_id(id) && is_safe_attr_val(id) {
            return format_id_selector(tag_s, id);
        }
    }

    // 2. Unique data-testid
    if let Some(tid) = dom.attr(node_id, "data-testid") {
        if index.unique_testid(tid) && is_safe_attr_val(tid) {
            return format!(r#"{}[data-testid="{}"]"#, tag_s, escape_css_attr(tid));
        }
    }

    // 3. Unique form control name
    if matches!(tag, Tag::Input | Tag::Select | Tag::Textarea | Tag::Button) {
        if let Some(name) = dom.attr(node_id, "name") {
            if !name.is_empty()
                && is_safe_attr_val(name)
                && index
                    .tag_name_counts
                    .get(&(tag_s.to_string(), name.to_string()))
                    .copied()
                    .unwrap_or(0)
                    == 1
            {
                return format!(r#"{}[name="{}"]"#, tag_s, escape_css_attr(name));
            }
        }
    }

    // 4. Unique (tag, aria-label)
    if let Some(aria) = dom.attr(node_id, "aria-label") {
        if !aria.is_empty()
            && aria.len() <= 80
            && is_safe_attr_val(aria)
            && index
                .tag_aria_counts
                .get(&(tag_s.to_string(), aria.to_string()))
                .copied()
                .unwrap_or(0)
                == 1
        {
            return format!(r#"{}[aria-label="{}"]"#, tag_s, escape_css_attr(aria));
        }
    }

    // 5. Unique a[href="..."]
    if *tag == Tag::A {
        if let Some(href) = dom.attr(node_id, "href") {
            if !href.is_empty()
                && href != "#"
                && href.len() <= 80
                && is_safe_attr_val(href)
                && !href.starts_with("javascript:")
                && index.href_counts.get(href).copied().unwrap_or(0) == 1
            {
                return format!(r#"a[href="{}"]"#, escape_css_attr(href));
            }
        }
    }

    // 6. Guaranteed-unique structural child path anchored at nearest unique ancestor
    let mut parts: Vec<String> = Vec::with_capacity(8);
    let mut cur = node_id;

    while cur != NONE && cur != 0 {
        if cur != node_id {
            if let Some(id) = dom.attr(cur, "id") {
                if index.unique_id(id) && is_safe_attr_val(id) {
                    let t = dom.tag(cur).map(escape_tag_name).unwrap_or_else(|| "*".into());
                    parts.push(format_id_selector(&t, id));
                    break;
                }
            }
            if let Some(tid) = dom.attr(cur, "data-testid") {
                if index.unique_testid(tid) && is_safe_attr_val(tid) {
                    let t = dom.tag(cur).map(escape_tag_name).unwrap_or_else(|| "*".into());
                    parts.push(format!(r#"{}[data-testid="{}"]"#, t, escape_css_attr(tid)));
                    break;
                }
            }
        }

        let Some(t) = dom.tag(cur) else {
            break;
        };
        let t_escaped = escape_tag_name(t);
        let parent = dom.node(cur).parent;
        let (nth, total) = nth_of_type(dom, parent, cur, t);
        if total > 1 {
            parts.push(format!("{}:nth-of-type({})", t_escaped, nth));
        } else {
            parts.push(t_escaped);
        }
        cur = parent;
    }

    parts.reverse();
    parts.join(" > ")
}

fn nth_of_type(dom: &ArenaDom<'_>, parent: u32, target: u32, tag: &Tag) -> (u32, u32) {
    if parent == NONE {
        return (1, 1);
    }
    let mut idx = 0u32;
    let mut found = 1u32;
    for child in dom.children(parent) {
        if dom.tag(child) == Some(tag) {
            idx += 1;
            if child == target {
                found = idx;
            }
        }
    }
    (found, idx)
}

#[inline]
fn escape_tag_name(t: &Tag) -> String {
    let s = t.as_str();
    if s.contains(':') {
        s.replace(':', "\\:")
    } else {
        s.to_string()
    }
}

#[inline]
fn is_simple_css_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[inline]
fn format_id_selector(tag: &str, id: &str) -> String {
    if is_simple_css_ident(id) {
        format!("#{}", id)
    } else {
        format!(r#"{}[id="{}"]"#, tag, escape_css_attr(id))
    }
}

#[inline]
fn is_safe_attr_val(s: &str) -> bool {
    !s.bytes().any(|b| b == b'\n' || b == b'\r' || b == b'\0')
}

fn escape_css_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_ascii_control() => {
                use std::fmt::Write;
                write!(out, "\\{:x} ", c as u32).unwrap();
            }
            _ => out.push(ch),
        }
    }
    out
}
