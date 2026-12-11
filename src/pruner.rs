use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::budget::{normalize_pattern, pack_lines, LineKind, OutputLine};
use crate::hidden::{
    collect_hidden_preview, is_suspicious_payload, is_zero_width_invisible, raw_hidden_payloads,
    HiddenFinding, HiddenNodes,
};
use crate::parser::{ArenaDom, NodeKind, Tag, NONE};
use crate::selector::{generate_selector, SelectorIndex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistillMode {
    Interactive,
    Read,
    Form,
    Email,
}

impl DistillMode {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "interactive" => Some(Self::Interactive),
            "read" => Some(Self::Read),
            "form" => Some(Self::Form),
            "email" => Some(Self::Email),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DistillOptions {
    pub mode: DistillMode,
    pub strip_hidden: bool,
    pub include_selectors_in_text: bool,
    pub budget_tokens: Option<usize>,
}

impl Default for DistillOptions {
    fn default() -> Self {
        Self {
            mode: DistillMode::Interactive,
            strip_hidden: true,
            include_selectors_in_text: false,
            budget_tokens: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RefEntry {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub role: String,
    pub tag: String,
    pub label: String,
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    #[serde(skip_serializing_if = "is_false")]
    pub disabled: bool,
}

#[inline]
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize)]
pub struct DistillStats {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub estimated_tokens: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<usize>,
    pub nodes_parsed: usize,
    pub refs_count: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub dropped_lines: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub dropped_refs: usize,
    pub quarantined_hidden: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub suspicious_hidden: usize,
}

#[inline]
fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct DistillResult {
    pub output: String,
    pub refs: Vec<RefEntry>,
    pub stats: DistillStats,
    pub hidden_findings: Vec<HiddenFinding>,
    pub latency_ms: f64,
}

pub(crate) struct StructuredDistill {
    pub lines: Vec<OutputLine>,
    pub refs: Vec<RefEntry>,
    pub hidden_findings: Vec<HiddenFinding>,
    pub nodes_parsed: usize,
}

pub fn distill_dom(dom: &ArenaDom<'_>, input_bytes: usize, opts: &DistillOptions) -> DistillResult {
    let structured = distill_dom_structured(dom, opts);
    let quarantined_hidden = structured.hidden_findings.len();
    let suspicious_hidden = structured
        .hidden_findings
        .iter()
        .filter(|f| f.suspicious)
        .count();
    let nodes_parsed = structured.nodes_parsed;

    let packed = pack_lines(structured.lines, structured.refs, opts.budget_tokens);
    let output_bytes = packed.output.len();
    let refs_count = packed.refs.len();

    DistillResult {
        output: packed.output,
        refs: packed.refs,
        stats: DistillStats {
            input_bytes,
            output_bytes,
            estimated_tokens: packed.estimated_tokens,
            budget_tokens: opts.budget_tokens,
            nodes_parsed,
            refs_count,
            dropped_lines: packed.dropped_lines,
            dropped_refs: packed.dropped_refs,
            quarantined_hidden,
            suspicious_hidden,
        },
        hidden_findings: structured.hidden_findings,
        latency_ms: 0.0,
    }
}

pub(crate) fn distill_dom_structured(
    dom: &ArenaDom<'_>,
    opts: &DistillOptions,
) -> StructuredDistill {
    let email_mode = opts.mode == DistillMode::Email;
    let hidden = HiddenNodes::build_with_mode(dom, opts.strip_hidden, email_mode);
    let sel_index = SelectorIndex::build(dom);

    // Pre-collect visible <label for="..."> and visible id -> node_id for aria-labelledby resolution
    let mut label_for: HashMap<String, String> = HashMap::new();
    let mut id_to_node: HashMap<String, u32> = HashMap::new();

    for nid in 1..dom.nodes.len() as u32 {
        if hidden.contains(nid) {
            continue;
        }
        let Some(tag) = dom.tag(nid) else {
            continue;
        };
        if let Some(id) = dom.attr(nid, "id") {
            if !id.is_empty() {
                id_to_node.entry(id.to_string()).or_insert(nid);
            }
        }
        if *tag == Tag::Label {
            if let Some(target_id) = dom.attr(nid, "for") {
                if !target_id.is_empty() {
                    let txt = collect_visible_text(dom, nid, &hidden);
                    if !txt.is_empty() {
                        label_for.entry(target_id.to_string()).or_insert(txt);
                    }
                }
            }
        }
    }

    let mut hidden_findings: Vec<HiddenFinding> = Vec::new();

    if opts.strip_hidden {
        for (vector, tag, text) in raw_hidden_payloads(dom) {
            if !text.is_empty() {
                let suspicious = is_suspicious_payload(&text);
                hidden_findings.push(HiddenFinding {
                    vector,
                    tag: tag.to_string(),
                    chars_stripped: text.len(),
                    suspicious,
                });
            }
        }
        for (nid, vector) in hidden.roots(dom) {
            let (chars_stripped, preview) = collect_hidden_preview(dom, nid, 160);
            if chars_stripped > 0 {
                if let Some(tag) = dom.tag(nid) {
                    let suspicious = is_suspicious_payload(&preview);
                    hidden_findings.push(HiddenFinding {
                        vector,
                        tag: tag.as_str().to_string(),
                        chars_stripped,
                        suspicious,
                    });
                }
            }
        }
    }

    let mut walker = PruneWalker {
        dom,
        opts,
        hidden: &hidden,
        sel_index: &sel_index,
        label_for: &label_for,
        id_to_node: &id_to_node,
        lines: Vec::with_capacity(128),
        refs: Vec::with_capacity(64),
        hidden_findings,
        pending_landmarks: Vec::new(),
        active_landmark_line: None,
        seen_long_texts: HashSet::new(),
        in_form_depth: 0,
        in_dialog_depth: 0,
        in_nav_depth: 0,
        in_footer_depth: 0,
        in_quote_depth: 0,
        email_top_paras: 0,
        email_quote_d1_lines: 0,
        plain_text_lines_emitted: 0,
        next_table_id: 1,
    };

    // Emit page title if available and not hidden
    if let Some(tid) = dom.title_node {
        let title = collect_visible_text(dom, tid, &hidden);
        if !title.is_empty() {
            walker.lines.push(OutputLine {
                text: format!("# {}", truncate_str(&title, 120)),
                kind: LineKind::Title,
                landmark_line: None,
                table_id: None,
                pattern_key: None,
                ref_indices: Vec::new(),
                salience_hint: 0,
            });
        }
    }

    // Reserve slot for quarantine notice (inserted right after title if count > 0)
    let quarantine_slot = walker.lines.len();

    let root = dom.body_node.unwrap_or(0);
    walker.walk(root);

    let quarantined_hidden = walker.hidden_findings.len();
    let suspicious_hidden = walker
        .hidden_findings
        .iter()
        .filter(|f| f.suspicious)
        .count();
    let banner_text = if email_mode {
        if suspicious_hidden > 0 {
            let plural = if suspicious_hidden == 1 { "" } else { "s" };
            Some(format!(
                "[quarantined: {} suspicious hidden payload{} stripped]",
                suspicious_hidden, plural
            ))
        } else {
            None
        }
    } else if quarantined_hidden > 0 {
        let plural = if quarantined_hidden == 1 { "" } else { "s" };
        Some(format!(
            "[quarantined: {} hidden payload{} stripped]",
            quarantined_hidden, plural
        ))
    } else {
        None
    };

    if let Some(banner) = banner_text {
        walker.lines.insert(
            quarantine_slot,
            OutputLine {
                text: banner,
                kind: LineKind::Quarantine,
                landmark_line: None,
                table_id: None,
                pattern_key: None,
                ref_indices: Vec::new(),
                salience_hint: 0,
            },
        );
        // Shift landmark_line references past the inserted quarantine banner
        for line in walker.lines.iter_mut().skip(quarantine_slot + 1) {
            if let Some(ref mut lm) = line.landmark_line {
                if *lm >= quarantine_slot {
                    *lm += 1;
                }
            }
        }
    }

    StructuredDistill {
        lines: walker.lines,
        refs: walker.refs,
        hidden_findings: walker.hidden_findings,
        nodes_parsed: dom.nodes.len(),
    }
}

struct PruneWalker<'a, 'd> {
    dom: &'d ArenaDom<'a>,
    opts: &'d DistillOptions,
    hidden: &'d HiddenNodes,
    sel_index: &'d SelectorIndex,
    label_for: &'d HashMap<String, String>,
    id_to_node: &'d HashMap<String, u32>,
    lines: Vec<OutputLine>,
    refs: Vec<RefEntry>,
    hidden_findings: Vec<HiddenFinding>,
    pending_landmarks: Vec<String>,
    active_landmark_line: Option<usize>,
    seen_long_texts: HashSet<String>,
    in_form_depth: usize,
    in_dialog_depth: usize,
    in_nav_depth: usize,
    in_footer_depth: usize,
    in_quote_depth: usize,
    email_top_paras: usize,
    email_quote_d1_lines: usize,
    plain_text_lines_emitted: usize,
    next_table_id: u32,
}

impl<'a, 'd> PruneWalker<'a, 'd> {
    fn flush_landmarks(&mut self) {
        if !self.pending_landmarks.is_empty() {
            for lm in self.pending_landmarks.drain(..) {
                let idx = self.lines.len();
                self.lines.push(OutputLine {
                    text: lm,
                    kind: LineKind::Landmark,
                    landmark_line: None,
                    table_id: None,
                    pattern_key: None,
                    ref_indices: Vec::new(),
                    salience_hint: 0,
                });
                self.active_landmark_line = Some(idx);
            }
        }
    }

    fn emit_structured(
        &mut self,
        mut text: String,
        kind: LineKind,
        table_id: Option<u32>,
        pattern_key: Option<String>,
        ref_indices: Vec<usize>,
        mut salience_hint: i32,
    ) {
        if text.is_empty() {
            return;
        }
        if self.opts.mode == DistillMode::Email
            && self.in_quote_depth > 0
            && !matches!(
                kind,
                LineKind::Title | LineKind::Quarantine | LineKind::Landmark
            )
        {
            if !text.starts_with('>') {
                let prefix = if self.in_quote_depth >= 2 { ">> " } else { "> " };
                text = format!("{}{}", prefix, text);
            }
            if self.in_quote_depth == 1 && self.email_quote_d1_lines < 2 {
                self.email_quote_d1_lines += 1;
                salience_hint += 120;
            } else {
                salience_hint -= (self.in_quote_depth.min(3) as i32) * 55;
            }
        }
        self.flush_landmarks();
        self.lines.push(OutputLine {
            text,
            kind,
            landmark_line: self.active_landmark_line,
            table_id,
            pattern_key,
            ref_indices,
            salience_hint,
        });
    }

    fn walk(&mut self, nid: u32) {
        match &self.dom.node(nid).kind {
            NodeKind::Document => {
                for ch in self.dom.children(nid) {
                    self.walk(ch);
                }
            }
            NodeKind::Text(t) => {
                if self.opts.mode == DistillMode::Form && self.in_form_depth == 0 {
                    return;
                }
                let cleaned = normalize_ws(t);
                if cleaned.is_empty() {
                    return;
                }
                self.emit_context_text(&cleaned);
            }
            NodeKind::Element(tag) => {
                self.walk_element(nid, tag);
            }
        }
    }

    fn walk_element(&mut self, nid: u32, tag: &Tag) {
        // Skip non-visual tags completely
        if matches!(
            tag,
            Tag::Head
                | Tag::Script
                | Tag::Style
                | Tag::Noscript
                | Tag::Svg
                | Tag::Template
                | Tag::Iframe
        ) {
            return;
        }

        // Hidden prompt-injection quarantine check (findings pre-collected via HiddenNodes::roots)
        if self.hidden.contains(nid) {
            return;
        }

        // Skip <input type="hidden">
        if *tag == Tag::Input {
            if let Some(it) = self.dom.attr(nid, "type") {
                if it.eq_ignore_ascii_case("hidden") {
                    return;
                }
            }
        }

        // Alerts / status banners (always important across all modes)
        if let Some(role) = self.dom.attr(nid, "role") {
            let role_l = role.to_ascii_lowercase();
            if role_l == "alert" || role_l == "status" {
                let txt = collect_visible_text(self.dom, nid, self.hidden);
                if !txt.is_empty() {
                    let boost = if role_l == "alert" { 20 } else { 0 };
                    self.emit_structured(
                        format!("[{}] {}", role_l, truncate_str(&txt, 220)),
                        LineKind::Alert,
                        None,
                        None,
                        Vec::new(),
                        boost,
                    );
                }
                // Still walk children only if there are interactive controls inside the alert
                if self.subtree_has_interactive(nid) {
                    for ch in self.dom.children(nid) {
                        self.walk_interactive_only(ch);
                    }
                }
                return;
            }
        }

        // Interactive element check
        if let Some(role) = classify_interactive(self.dom, nid, tag) {
            if self.should_skip_email_interactive(nid, tag) {
                return;
            }
            let is_native_leaf = matches!(
                tag,
                Tag::A | Tag::Button | Tag::Input | Tag::Select | Tag::Textarea | Tag::Summary
            );
            let should_emit = match self.opts.mode {
                DistillMode::Form => {
                    self.in_form_depth > 0
                        || matches!(tag, Tag::Input | Tag::Select | Tag::Textarea | Tag::Button)
                        || matches!(
                            role.as_str(),
                            "textbox"
                                | "combobox"
                                | "checkbox"
                                | "radio"
                                | "switch"
                                | "spinbutton"
                                | "searchbox"
                        )
                }
                DistillMode::Email => {
                    is_native_leaf || matches!(role.as_str(), "button" | "link")
                }
                _ => true,
            };

            if should_emit {
                self.emit_interactive(nid, tag, role);
            } else if self.opts.mode == DistillMode::Email {
                for ch in self.dom.children(nid) {
                    self.walk(ch);
                }
                return;
            }

            // If non-native interactive container (e.g. <div onclick="..."> or <div role="button">)
            // has nested interactive descendants, still capture them so we never lose recall!
            if !is_native_leaf && self.subtree_has_interactive(nid) {
                for ch in self.dom.children(nid) {
                    self.walk_interactive_only(ch);
                }
            }
            return;
        }

        // Headings (h1..h4)
        if matches!(tag, Tag::H1 | Tag::H2 | Tag::H3 | Tag::H4) {
            if self.opts.mode == DistillMode::Form && self.in_form_depth == 0 {
                // Keep H1 even in form mode for page orientation
                if *tag != Tag::H1 {
                    return;
                }
            }
            // If heading wraps an interactive link/button, walk children instead of swallowing it
            if self.subtree_has_interactive(nid) {
                for ch in self.dom.children(nid) {
                    self.walk(ch);
                }
                return;
            }
            let txt = collect_visible_text(self.dom, nid, self.hidden);
            if !txt.is_empty() {
                let (prefix, level) = match tag {
                    Tag::H1 => ("#", 1u8),
                    Tag::H2 => ("##", 2u8),
                    Tag::H3 => ("###", 3u8),
                    _ => ("####", 4u8),
                };
                let pkey = format!("h{}:{}", level, normalize_pattern(&txt));
                let boost = if self.in_dialog_depth > 0 {
                    120
                } else if self.in_footer_depth > 0 {
                    -140
                } else {
                    0
                };
                self.emit_structured(
                    format!("{} {}", prefix, truncate_str(&txt, 140)),
                    LineKind::Heading(level),
                    None,
                    Some(pkey),
                    Vec::new(),
                    boost,
                );
            }
            return;
        }

        // Tables: compact header + sample rows + all interactive rows
        if *tag == Tag::Table {
            self.walk_table(nid);
            return;
        }

        // Pre / Code blocks
        if *tag == Tag::Pre {
            if matches!(self.opts.mode, DistillMode::Read | DistillMode::Email) {
                if self.opts.mode == DistillMode::Email && self.subtree_has_interactive(nid) {
                    for ch in self.dom.children(nid) {
                        self.walk(ch);
                    }
                } else {
                    let txt = collect_visible_text(self.dom, nid, self.hidden);
                    if !txt.is_empty() {
                        self.emit_structured(
                            format!("`{}`", truncate_str(&txt, 600)),
                            LineKind::Code,
                            None,
                            Some("code".to_string()),
                            Vec::new(),
                            40,
                        );
                    }
                }
            } else if self.opts.mode == DistillMode::Interactive {
                if self.subtree_has_interactive(nid) {
                    for ch in self.dom.children(nid) {
                        self.walk(ch);
                    }
                } else {
                    let txt = collect_visible_text(self.dom, nid, self.hidden);
                    if !txt.is_empty() {
                        self.emit_structured(
                            format!("[code: {}]", truncate_str(&txt, 80)),
                            LineKind::Code,
                            None,
                            Some("code".to_string()),
                            Vec::new(),
                            0,
                        );
                    }
                }
            }
            return;
        }

        // Paragraph / inline text container optimization
        if *tag == Tag::P
            && self.opts.mode != DistillMode::Email
            && !self.subtree_has_interactive(nid)
        {
            if self.opts.mode == DistillMode::Form && self.in_form_depth == 0 {
                return;
            }
            let txt = collect_visible_text(self.dom, nid, self.hidden);
            if !txt.is_empty() {
                self.emit_context_text(&txt);
            }
            return;
        }

        // Labels: avoid duplicating label text already attached to the target or wrapped control
        if *tag == Tag::Label {
            if self.subtree_has_interactive(nid) {
                for ch in self.dom.children(nid) {
                    self.walk_interactive_only(ch);
                }
                return;
            }
            if let Some(for_id) = self.dom.attr(nid, "for") {
                if !for_id.is_empty() && self.id_to_node.contains_key(for_id) {
                    // Already attached to the target control via label_for
                    return;
                }
            }
            // Also skip sibling <label> immediately preceding a form control with identical label/placeholder
            let lbl_txt = collect_visible_text(self.dom, nid, self.hidden);
            if !lbl_txt.is_empty() {
                let mut sib = self.dom.node(nid).next_sibling;
                while sib != NONE {
                    if self.hidden.contains(sib) {
                        sib = self.dom.node(sib).next_sibling;
                        continue;
                    }
                    if let Some(st) = self.dom.tag(sib) {
                        if matches!(st, Tag::Input | Tag::Select | Tag::Textarea) {
                            let target_lbl = self.resolve_accessible_label(sib, st);
                            if target_lbl.eq_ignore_ascii_case(&lbl_txt) {
                                return;
                            }
                        }
                        break;
                    }
                    sib = self.dom.node(sib).next_sibling;
                }
            }
        }

        // Semantic landmarks (emitted lazily only when children emit content)
        let landmark = if self.opts.mode == DistillMode::Email {
            None
        } else {
            self.landmark_label(nid, tag)
        };
        let is_dialog = *tag == Tag::Dialog
            || self.dom.attr(nid, "role").is_some_and(|r| {
                r.eq_ignore_ascii_case("dialog")
                    || r.eq_ignore_ascii_case("alertdialog")
                    || r.eq_ignore_ascii_case("menu")
            })
            || self
                .dom
                .attr(nid, "aria-modal")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let is_nav = *tag == Tag::Nav
            || self
                .dom
                .attr(nid, "role")
                .is_some_and(|r| r.eq_ignore_ascii_case("navigation"));

        let saved_active_landmark = self.active_landmark_line;
        let pushed_landmark = if let Some(lm) = landmark {
            self.pending_landmarks.push(lm);
            true
        } else {
            false
        };
        let saved_pending_len = self.pending_landmarks.len();

        let is_form = *tag == Tag::Form;
        let is_footer = *tag == Tag::Footer;
        let is_quote = self.opts.mode == DistillMode::Email && self.is_email_quote_node(nid, tag);
        if is_form {
            self.in_form_depth += 1;
        }
        if is_dialog {
            self.in_dialog_depth += 1;
        }
        if is_nav {
            self.in_nav_depth += 1;
        }
        if is_footer {
            self.in_footer_depth += 1;
        }
        if is_quote {
            self.in_quote_depth += 1;
        }

        if self.opts.mode == DistillMode::Email && is_email_block_container(tag) {
            let bullet = (*tag == Tag::Li).then_some("- ");
            self.walk_email_block_children(nid, bullet);
        } else {
            for ch in self.dom.children(nid) {
                self.walk(ch);
            }
        }

        if is_quote {
            self.in_quote_depth = self.in_quote_depth.saturating_sub(1);
        }
        if is_form {
            self.in_form_depth = self.in_form_depth.saturating_sub(1);
        }
        if is_dialog {
            self.in_dialog_depth = self.in_dialog_depth.saturating_sub(1);
        }
        if is_nav {
            self.in_nav_depth = self.in_nav_depth.saturating_sub(1);
        }
        if is_footer {
            self.in_footer_depth = self.in_footer_depth.saturating_sub(1);
        }

        if pushed_landmark {
            if self.pending_landmarks.len() >= saved_pending_len {
                // Landmark had no emitted content; pop it cleanly
                self.pending_landmarks.truncate(saved_pending_len - 1);
            }
            self.active_landmark_line = saved_active_landmark;
        }
    }

    fn walk_interactive_only(&mut self, nid: u32) {
        let Some(tag) = self.dom.tag(nid) else {
            return;
        };
        if matches!(
            tag,
            Tag::Head
                | Tag::Script
                | Tag::Style
                | Tag::Noscript
                | Tag::Svg
                | Tag::Template
                | Tag::Iframe
        ) {
            return;
        }
        if self.hidden.contains(nid) {
            return;
        }
        if *tag == Tag::Input {
            if let Some(it) = self.dom.attr(nid, "type") {
                if it.eq_ignore_ascii_case("hidden") {
                    return;
                }
            }
        }
        if let Some(role) = classify_interactive(self.dom, nid, tag) {
            if self.should_skip_email_interactive(nid, tag) {
                return;
            }
            self.emit_interactive(nid, tag, role);
            if !matches!(
                tag,
                Tag::A | Tag::Button | Tag::Input | Tag::Select | Tag::Textarea | Tag::Summary
            ) {
                for ch in self.dom.children(nid) {
                    self.walk_interactive_only(ch);
                }
            }
            return;
        }
        for ch in self.dom.children(nid) {
            self.walk_interactive_only(ch);
        }
    }

    fn walk_table(&mut self, table_id_node: u32) {
        if self.opts.mode == DistillMode::Email
            && !is_email_data_table(self.dom, table_id_node, self.hidden)
        {
            self.walk_email_layout_table(table_id_node);
            return;
        }

        let mut rows: Vec<u32> = Vec::new();
        collect_table_rows(self.dom, table_id_node, &mut rows, self.hidden);
        if rows.is_empty() {
            return;
        }

        let table_group_id = self.next_table_id;
        self.next_table_id += 1;
        let row_pattern = format!("table:{}:row", table_group_id);

        let max_plain_rows = match self.opts.mode {
            DistillMode::Interactive => 3,
            DistillMode::Read => 40,
            DistillMode::Email => 50,
            DistillMode::Form => 0,
        };
        let cell_max_chars = if self.opts.mode == DistillMode::Email {
            96
        } else {
            48
        };

        let mut header_emitted = false;
        let mut plain_rows_emitted = 0usize;
        let mut skipped_plain_rows = 0usize;

        for row_id in rows {
            let row_has_interactive = self.subtree_has_interactive(row_id);
            let is_header = row_is_header(self.dom, row_id);

            if is_header && !header_emitted {
                if self.opts.mode != DistillMode::Form || row_has_interactive {
                    let cells =
                        collect_row_cell_texts(self.dom, row_id, self.hidden, cell_max_chars);
                    if cells.iter().any(|c| !c.is_empty()) {
                        self.emit_structured(
                            format!("| {} |", cells.join(" | ")),
                            LineKind::TableHeader,
                            Some(table_group_id),
                            None,
                            Vec::new(),
                            0,
                        );
                        header_emitted = true;
                    }
                }
                if row_has_interactive {
                    self.walk_interactive_only(row_id);
                }
                continue;
            }

            if row_has_interactive {
                if self.opts.mode == DistillMode::Form {
                    self.walk_interactive_only(row_id);
                } else {
                    let ref_start = self.refs.len();
                    let cells = self.render_interactive_row_cells(row_id, cell_max_chars);
                    let ref_end = self.refs.len();
                    if cells.iter().any(|c| !c.is_empty()) {
                        let ref_indices: Vec<usize> = (ref_start..ref_end).collect();
                        self.emit_structured(
                            format!("| {} |", cells.join(" | ")),
                            LineKind::TableRow,
                            Some(table_group_id),
                            Some(row_pattern.clone()),
                            ref_indices,
                            if self.opts.mode == DistillMode::Email { 80 } else { 0 },
                        );
                    }
                }
            } else if plain_rows_emitted < max_plain_rows {
                let cells = collect_row_cell_texts(self.dom, row_id, self.hidden, cell_max_chars);
                if cells.iter().any(|c| !c.is_empty()) {
                    let boost = if self.opts.mode == DistillMode::Email {
                        email_line_salience_boost(&cells.join(" "))
                    } else {
                        0
                    };
                    self.emit_structured(
                        format!("| {} |", cells.join(" | ")),
                        LineKind::TableRow,
                        Some(table_group_id),
                        Some(format!("table:{}:plain", table_group_id)),
                        Vec::new(),
                        boost,
                    );
                    plain_rows_emitted += 1;
                }
            } else {
                skipped_plain_rows += 1;
            }
        }

        if skipped_plain_rows > 0 && self.opts.mode != DistillMode::Form {
            self.emit_structured(
                format!("... (+{} more rows)", skipped_plain_rows),
                LineKind::Note,
                Some(table_group_id),
                None,
                Vec::new(),
                0,
            );
        }
    }

    fn render_interactive_row_cells(&mut self, row_id: u32, cell_max_chars: usize) -> Vec<String> {
        let mut cells = Vec::new();
        for ch in self.dom.children(row_id) {
            if let Some(tag @ (Tag::Td | Tag::Th)) = self.dom.tag(ch) {
                if self.hidden.contains(ch) {
                    continue;
                }
                if let Some(role) = classify_interactive(self.dom, ch, tag) {
                    if !self.should_skip_email_interactive(ch, tag) {
                        let mut tokens = vec![self.register_interactive(ch, tag, role, true)];
                        self.collect_interactive_inline(ch, &mut tokens);
                        cells.push(tokens.join(" "));
                    }
                } else if self.subtree_has_interactive(ch) {
                    let mut tokens = Vec::new();
                    self.collect_interactive_inline(ch, &mut tokens);
                    if !tokens.is_empty() {
                        cells.push(tokens.join(" "));
                    } else {
                        let t = collect_visible_text(self.dom, ch, self.hidden);
                        cells.push(truncate_str(&t, cell_max_chars));
                    }
                } else {
                    let t = collect_visible_text(self.dom, ch, self.hidden);
                    cells.push(truncate_str(&t, cell_max_chars));
                }
            }
        }
        cells
    }

    fn collect_interactive_inline(&mut self, nid: u32, out: &mut Vec<String>) {
        for ch in self.dom.children(nid) {
            let Some(tag) = self.dom.tag(ch) else {
                continue;
            };
            if matches!(
                tag,
                Tag::Head
                    | Tag::Script
                    | Tag::Style
                    | Tag::Noscript
                    | Tag::Svg
                    | Tag::Template
                    | Tag::Iframe
            ) {
                continue;
            }
            if self.hidden.contains(ch) {
                continue;
            }
            if *tag == Tag::Input
                && self
                    .dom
                    .attr(ch, "type")
                    .is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
            {
                continue;
            }
            if let Some(role) = classify_interactive(self.dom, ch, tag) {
                if self.should_skip_email_interactive(ch, tag) {
                    continue;
                }
                let inline = self.register_interactive(ch, tag, role, true);
                out.push(inline);
                if !matches!(
                    tag,
                    Tag::A
                        | Tag::Button
                        | Tag::Input
                        | Tag::Select
                        | Tag::Textarea
                        | Tag::Summary
                ) {
                    self.collect_interactive_inline(ch, out);
                }
            } else {
                self.collect_interactive_inline(ch, out);
            }
        }
    }

    fn emit_context_text(&mut self, text: &str) {
        if self.opts.mode == DistillMode::Email {
            let trimmed = text.trim_matches(|c: char| {
                c.is_whitespace() || matches!(c, '|' | '•' | '·')
            });
            if trimmed.is_empty()
                || matches!(trimmed, "-" | "–" | "—")
                || is_email_marketing_boilerplate(trimmed)
            {
                return;
            }
            if trimmed.len() > 24 && !self.seen_long_texts.insert(trimmed.to_string()) {
                return;
            }
            let pkey = Some(format!("ctx:{}", normalize_pattern(trimmed)));
            let mut hint = email_line_salience_boost(trimmed);
            if self.in_quote_depth == 0 && self.in_footer_depth == 0 && self.email_top_paras < 3 {
                hint += 210 - (self.email_top_paras as i32 * 30);
                self.email_top_paras += 1;
            }
            if self.in_footer_depth > 0 {
                hint -= 140;
            }
            self.emit_structured(
                truncate_str(trimmed, 1200),
                LineKind::Context,
                None,
                pkey,
                Vec::new(),
                hint,
            );
            return;
        }

        let pkey = Some(format!("ctx:{}", normalize_pattern(text)));
        let is_price_or_metric =
            text.len() <= 48 && (text.contains('$') || text.contains('%') || text.contains(':'));
        let hint = if is_price_or_metric {
            160
        } else if self.in_dialog_depth > 0 {
            140
        } else if self.in_footer_depth > 0 {
            -120
        } else {
            0
        };

        if self.opts.mode == DistillMode::Read {
            self.emit_structured(
                truncate_str(text, 1200).to_string(),
                LineKind::Context,
                None,
                pkey,
                Vec::new(),
                hint,
            );
            return;
        }
        // Interactive / Form mode: keep concise informative context, drop repetitive/long bloat
        if text.len() > 28 {
            if !self.seen_long_texts.insert(text.to_string()) {
                return;
            }
        }
        if self.opts.mode == DistillMode::Interactive {
            // Keep short prices, metrics, badges, and up to a bounded number of lead text lines
            if !is_price_or_metric {
                if self.plain_text_lines_emitted >= 18 {
                    return;
                }
                self.plain_text_lines_emitted += 1;
            }
            self.emit_structured(
                truncate_str(text, 120).to_string(),
                LineKind::Context,
                None,
                pkey,
                Vec::new(),
                hint,
            );
        } else {
            // Form mode
            if self.plain_text_lines_emitted < 12 {
                self.plain_text_lines_emitted += 1;
                self.emit_structured(
                    truncate_str(text, 120).to_string(),
                    LineKind::Context,
                    None,
                    pkey,
                    Vec::new(),
                    hint,
                );
            }
        }
    }

    fn emit_interactive(&mut self, nid: u32, tag: &Tag, role: String) {
        let ref_idx = self.refs.len();
        let line = self.register_interactive(nid, tag, role, false);
        let entry = &self.refs[ref_idx];
        let kind = self.classify_interactive_line_kind(tag, &entry.role, &entry.label);
        let pkey = format!("{}:{}", entry.role, normalize_pattern(&entry.label));
        let mut hint = 0i32;
        if self.in_nav_depth > 0 {
            hint += 15;
        }
        if self.in_form_depth > 0 {
            hint += 20;
        }
        self.emit_structured(line, kind, None, Some(pkey), vec![ref_idx], hint);
    }

    fn classify_interactive_line_kind(&self, tag: &Tag, role: &str, label: &str) -> LineKind {
        if self.in_dialog_depth > 0 {
            return LineKind::DialogControl;
        }
        if matches!(
            role,
            "textbox"
                | "searchbox"
                | "combobox"
                | "listbox"
                | "checkbox"
                | "radio"
                | "switch"
                | "spinbutton"
                | "slider"
        ) || matches!(tag, Tag::Input | Tag::Select | Tag::Textarea)
        {
            return LineKind::FormControl;
        }
        if self.in_form_depth > 0 && role == "button" {
            return LineKind::FormControl;
        }
        if role == "button" || (self.opts.mode == DistillMode::Email && role == "link") {
            let l = label.to_ascii_lowercase();
            let is_primary = l.contains("submit")
                || l.contains("buy")
                || l.contains("pay")
                || l.contains("invoice")
                || l.contains("receipt")
                || l.contains("ticket")
                || l.contains("order")
                || l.contains("track")
                || l.contains("pull request")
                || l.contains("zendesk")
                || l.contains("reset")
                || l.contains("verify")
                || l.contains("approve")
                || l.contains("download")
                || l.contains("join")
                || l.contains("checkout")
                || l.contains("add to cart")
                || l.contains("confirm")
                || l.contains("delete")
                || l.contains("save")
                || l.contains("apply")
                || l.contains("upgrade")
                || l.contains("continue")
                || l.contains("sign in")
                || l.contains("log in")
                || l.contains("accept")
                || l.contains("reject")
                || l.contains("load more")
                || l.contains("export")
                || l.contains("refresh")
                || l.contains("acknowledge")
                || l.contains("cancel")
                || l.contains("close")
                || l.contains("update")
                || l.contains("create")
                || l.contains("copy")
                || l.contains("merge")
                || l.contains("review");
            if is_primary {
                return LineKind::PrimaryCta;
            }
        }
        LineKind::Interactive
    }

    fn register_interactive(
        &mut self,
        nid: u32,
        tag: &Tag,
        role: String,
        compact_table_cell: bool,
    ) -> String {
        let ref_id = format!("@e{}", self.refs.len() + 1);
        let selector = generate_selector(self.dom, self.sel_index, nid);
        let label = self.resolve_accessible_label(nid, tag);

        let href = if *tag == Tag::A {
            self.dom
                .attr(nid, "href")
                .filter(|h| !h.is_empty() && !h.starts_with("javascript:"))
                .map(|h| h.to_string())
        } else {
            None
        };

        let input_type = if *tag == Tag::Input {
            Some(
                self.dom
                    .attr(nid, "type")
                    .unwrap_or("text")
                    .to_ascii_lowercase(),
            )
        } else {
            None
        };

        let value = match tag {
            Tag::Input => self
                .dom
                .attr(nid, "value")
                .filter(|v| !v.is_empty())
                .map(|v| v.to_string()),
            Tag::Textarea => {
                let t = collect_visible_text(self.dom, nid, self.hidden);
                if t.is_empty() { None } else { Some(t) }
            }
            _ => None,
        };

        let checked = if matches!(role.as_str(), "checkbox" | "radio" | "switch") {
            let is_checked = self.dom.has_attr(nid, "checked")
                || self
                    .dom
                    .attr(nid, "aria-checked")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            Some(is_checked)
        } else {
            None
        };

        let disabled = self.dom.has_attr(nid, "disabled")
            || self
                .dom
                .attr(nid, "aria-disabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        // Format compact LLM representation
        let mut line = String::with_capacity(64);
        line.push_str(&ref_id);
        line.push(' ');
        line.push_str(&role);
        if !label.is_empty() {
            line.push_str(" \"");
            line.push_str(&truncate_str(&label, 80));
            line.push('"');
        }

        if !compact_table_cell || self.opts.mode == DistillMode::Email {
            if let Some(ref h) = href {
                if h != "#" {
                    let display_href = if self.opts.mode == DistillMode::Email {
                        clean_email_display_url(h)
                    } else {
                        h.clone()
                    };
                    let max_url = if self.opts.mode == DistillMode::Email {
                        80
                    } else {
                        60
                    };
                    line.push_str(" (");
                    line.push_str(&truncate_str(&display_href, max_url));
                    line.push(')');
                }
            }
        }

        if *tag == Tag::Select {
            let opts_summary = summarize_select_options(self.dom, nid, self.hidden);
            if !opts_summary.is_empty() {
                line.push(' ');
                line.push_str(&opts_summary);
            }
        }

        if let Some(ref v) = value {
            if !matches!(input_type.as_deref(), Some("submit" | "button" | "reset")) {
                line.push_str(" val=\"");
                line.push_str(&truncate_str(v, 40));
                line.push('"');
            }
        }

        if let Some(c) = checked {
            line.push_str(if c { " [checked]" } else { " [unchecked]" });
        }

        if self
            .dom
            .attr(nid, "aria-selected")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            line.push_str(" [selected]");
        }

        if self.dom.has_attr(nid, "required") {
            line.push_str(" [required]");
        }

        if disabled {
            line.push_str(" [disabled]");
        }

        if self.opts.include_selectors_in_text {
            line.push_str(" => ");
            line.push_str(&selector);
        }

        self.refs.push(RefEntry {
            ref_id,
            role,
            tag: tag.as_str().to_string(),
            label,
            selector,
            href,
            input_type,
            value,
            checked,
            disabled,
        });

        line
    }

    fn resolve_accessible_label(&self, nid: u32, tag: &Tag) -> String {
        // 1. aria-label (highest priority per WAI-ARIA AccName)
        if let Some(al) = self.dom.attr(nid, "aria-label") {
            let cleaned = normalize_ws(al);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }

        // 2. aria-labelledby
        if let Some(ids) = self.dom.attr(nid, "aria-labelledby") {
            let mut parts = Vec::new();
            for ref_id in ids.split_ascii_whitespace() {
                if let Some(&target) = self.id_to_node.get(ref_id) {
                    let t = collect_visible_text(self.dom, target, self.hidden);
                    if !t.is_empty() {
                        parts.push(t);
                    }
                }
            }
            if !parts.is_empty() {
                return parts.join(" ");
            }
        }

        // 3. Associated <label for="id">
        if let Some(id) = self.dom.attr(nid, "id") {
            if let Some(lbl) = self.label_for.get(id) {
                if !lbl.is_empty() {
                    return lbl.clone();
                }
            }
        }

        // 4. Form control attributes (placeholder / value for submit / name)
        if matches!(tag, Tag::Input | Tag::Select | Tag::Textarea) {
            if let Some(ph) = self.dom.attr(nid, "placeholder") {
                let cleaned = normalize_ws(ph);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
            if *tag == Tag::Input {
                let itype = self.dom.attr(nid, "type").unwrap_or("text");
                if itype.eq_ignore_ascii_case("submit")
                    || itype.eq_ignore_ascii_case("button")
                    || itype.eq_ignore_ascii_case("reset")
                {
                    if let Some(val) = self.dom.attr(nid, "value") {
                        let cleaned = normalize_ws(val);
                        if !cleaned.is_empty() {
                            return cleaned;
                        }
                    }
                }
            }
            // Check wrapping <label> ancestor
            let mut p = self.dom.node(nid).parent;
            while p != NONE && p != 0 {
                if self.dom.tag(p) == Some(&Tag::Label) {
                    let lbl = collect_visible_text(self.dom, p, self.hidden);
                    if !lbl.is_empty() {
                        return lbl;
                    }
                    break;
                }
                p = self.dom.node(p).parent;
            }
            if let Some(title) = self.dom.attr(nid, "title") {
                let cleaned = normalize_ws(title);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
            if let Some(name) = self.dom.attr(nid, "name") {
                let cleaned = normalize_ws(name);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
            return String::new();
        }

        // 5. Visible inner text (for <a>, <button>, role="button", contenteditable, etc.)
        let inner = collect_visible_text(self.dom, nid, self.hidden);
        if !inner.is_empty() {
            return inner;
        }

        // 6. title or child <img alt="...">
        if let Some(title) = self.dom.attr(nid, "title") {
            let cleaned = normalize_ws(title);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
        if let Some(alt) = find_first_img_alt(self.dom, nid, self.hidden) {
            return alt;
        }

        String::new()
    }

    fn landmark_label(&self, nid: u32, tag: &Tag) -> Option<String> {
        if let Some(role) = self.dom.attr(nid, "role") {
            match role.to_ascii_lowercase().as_str() {
                "dialog" | "alertdialog" => {
                    let lbl = self
                        .dom
                        .attr(nid, "aria-label")
                        .map(normalize_ws)
                        .filter(|s| !s.is_empty());
                    return Some(match lbl {
                        Some(l) => format!("[dialog: {}]", truncate_str(&l, 60)),
                        None => "[dialog]".to_string(),
                    });
                }
                "menu" => return Some("[menu]".to_string()),
                "tablist" => return Some("[tabs]".to_string()),
                "navigation" => return Some("[nav]".to_string()),
                _ => {}
            }
        }
        match tag {
            Tag::Dialog => Some("[dialog]".to_string()),
            Tag::Nav => Some("[nav]".to_string()),
            Tag::Main => Some("[main]".to_string()),
            Tag::Form => Some("[form]".to_string()),
            Tag::Aside => Some("[aside]".to_string()),
            Tag::Footer => Some("[footer]".to_string()),
            _ => None,
        }
    }

    fn subtree_has_interactive(&self, nid: u32) -> bool {
        for ch in self.dom.children(nid) {
            if let Some(t) = self.dom.tag(ch) {
                if matches!(
                    t,
                    Tag::Head
                        | Tag::Script
                        | Tag::Style
                        | Tag::Noscript
                        | Tag::Svg
                        | Tag::Template
                        | Tag::Iframe
                ) {
                    continue;
                }
                if self.hidden.contains(ch) {
                    continue;
                }
                if *t == Tag::Input
                    && self
                        .dom
                        .attr(ch, "type")
                        .is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
                {
                    continue;
                }
                if classify_interactive(self.dom, ch, t).is_some()
                    && !self.should_skip_email_interactive(ch, t)
                {
                    return true;
                }
                if self.subtree_has_interactive(ch) {
                    return true;
                }
            }
        }
        false
    }

    fn should_skip_email_interactive(&self, nid: u32, tag: &Tag) -> bool {
        if self.opts.mode != DistillMode::Email {
            return false;
        }
        if *tag == Tag::A {
            let raw_href = self.dom.attr(nid, "href").unwrap_or("").trim();
            if raw_href.is_empty()
                || raw_href == "#"
                || raw_href.to_ascii_lowercase().starts_with("javascript:")
            {
                return true;
            }
            let lbl = self.resolve_accessible_label(nid, tag);
            if lbl.is_empty() || is_email_boilerplate_link(&lbl, raw_href) {
                return true;
            }
        } else if !matches!(
            tag,
            Tag::Button | Tag::Input | Tag::Select | Tag::Textarea | Tag::Summary
        ) && self.dom.attr(nid, "role").is_none()
        {
            // JavaScript onclick handlers on wrapper <div>/<td> never execute in HTML emails
            return true;
        }
        false
    }

    fn is_email_quote_node(&self, nid: u32, tag: &Tag) -> bool {
        if *tag == Tag::Blockquote {
            return true;
        }
        if self.in_quote_depth > 0 {
            return false;
        }
        if let Some(id) = self.dom.attr(nid, "id") {
            let id_l = id.to_ascii_lowercase();
            if id_l == "divrplyfwdmsg" || id_l == "appendonsend" {
                return true;
            }
        }
        if let Some(cls) = self.dom.attr(nid, "class") {
            for tok in cls.split_ascii_whitespace() {
                let tl = tok.to_ascii_lowercase();
                if matches!(
                    tl.as_str(),
                    "yahoo_quoted" | "zendesk_quote" | "intercom-quote"
                ) {
                    return true;
                }
            }
        }
        false
    }

    fn walk_email_layout_table(&mut self, table_nid: u32) {
        for ch in self.dom.children(table_nid) {
            if self.hidden.contains(ch) {
                continue;
            }
            match self.dom.tag(ch) {
                Some(Tag::Thead | Tag::Tbody | Tag::Tfoot) => {
                    self.walk_email_layout_table(ch);
                }
                Some(Tag::Tr) => self.walk_email_layout_row(ch),
                Some(_) => self.walk(ch),
                None => {}
            }
        }
    }

    fn walk_email_layout_row(&mut self, row_id: u32) {
        if !self.subtree_has_interactive(row_id) && !subtree_has_email_layout_blocks(self.dom, row_id, self.hidden) {
            let mut non_empty_cells = Vec::new();
            for ch in self.dom.children(row_id) {
                if let Some(Tag::Td | Tag::Th) = self.dom.tag(ch) {
                    if self.hidden.contains(ch) {
                        continue;
                    }
                    let t = collect_visible_text(self.dom, ch, self.hidden);
                    if !t.is_empty() {
                        non_empty_cells.push(t);
                    }
                }
            }
            if (2..=4).contains(&non_empty_cells.len())
                && non_empty_cells.iter().all(|c| c.len() <= 80)
            {
                let joined = if non_empty_cells.len() == 2 && !non_empty_cells[0].ends_with(':') {
                    format!("{}: {}", non_empty_cells[0], non_empty_cells[1])
                } else {
                    non_empty_cells.join(" | ")
                };
                self.emit_context_text(&joined);
                return;
            }
        }

        for ch in self.dom.children(row_id) {
            if !self.hidden.contains(ch) {
                self.walk(ch);
            }
        }
    }

    fn walk_email_block_children(&mut self, parent_nid: u32, bullet_prefix: Option<&str>) {
        let mut buf = String::new();
        let mut emitted_first = false;

        let flush = |walker: &mut Self, buf: &mut String, emitted_first: &mut bool| {
            let norm = normalize_ws(buf);
            buf.clear();
            if !norm.is_empty() {
                let out = if !*emitted_first {
                    *emitted_first = true;
                    match bullet_prefix {
                        Some(p) => format!("{}{}", p, norm),
                        None => norm,
                    }
                } else {
                    norm
                };
                walker.emit_context_text(&out);
            }
        };

        for ch in self.dom.children(parent_nid) {
            match &self.dom.node(ch).kind {
                NodeKind::Text(t) => append_inline_piece(&mut buf, t),
                NodeKind::Element(ctag) => {
                    if matches!(
                        ctag,
                        Tag::Head
                            | Tag::Script
                            | Tag::Style
                            | Tag::Noscript
                            | Tag::Svg
                            | Tag::Template
                            | Tag::Iframe
                    ) || self.hidden.contains(ch)
                    {
                        continue;
                    }
                    if matches!(ctag, Tag::Br | Tag::Hr) {
                        flush(self, &mut buf, &mut emitted_first);
                    } else if *ctag == Tag::A && self.should_skip_email_interactive(ch, ctag) {
                        continue;
                    } else if self.can_coalesce_email_inline(ch, ctag) {
                        self.collect_email_inline_into(ch, &mut buf, &mut emitted_first, bullet_prefix);
                    } else {
                        flush(self, &mut buf, &mut emitted_first);
                        self.walk(ch);
                    }
                }
                NodeKind::Document => {}
            }
        }
        flush(self, &mut buf, &mut emitted_first);
    }

    fn can_coalesce_email_inline(&self, nid: u32, tag: &Tag) -> bool {
        if !is_email_inline_tag(tag) {
            return false;
        }
        if self
            .dom
            .attr(nid, "role")
            .is_some_and(|r| r.eq_ignore_ascii_case("alert") || r.eq_ignore_ascii_case("status"))
        {
            return false;
        }
        if classify_interactive(self.dom, nid, tag).is_some()
            && !self.should_skip_email_interactive(nid, tag)
        {
            return false;
        }
        !self.subtree_has_interactive(nid) && !subtree_has_non_inline_element(self.dom, nid, self.hidden)
    }

    fn collect_email_inline_into(
        &mut self,
        nid: u32,
        buf: &mut String,
        emitted_first: &mut bool,
        bullet_prefix: Option<&str>,
    ) {
        for ch in self.dom.children(nid) {
            match &self.dom.node(ch).kind {
                NodeKind::Text(t) => append_inline_piece(buf, t),
                NodeKind::Element(ctag) => {
                    if matches!(
                        ctag,
                        Tag::Head
                            | Tag::Script
                            | Tag::Style
                            | Tag::Noscript
                            | Tag::Svg
                            | Tag::Template
                            | Tag::Iframe
                    ) || self.hidden.contains(ch)
                    {
                        continue;
                    }
                    if *ctag == Tag::Br {
                        let norm = normalize_ws(buf);
                        buf.clear();
                        if !norm.is_empty() {
                            let out = if !*emitted_first {
                                *emitted_first = true;
                                match bullet_prefix {
                                    Some(p) => format!("{}{}", p, norm),
                                    None => norm,
                                }
                            } else {
                                norm
                            };
                            self.emit_context_text(&out);
                        }
                    } else if *ctag == Tag::A && self.should_skip_email_interactive(ch, ctag) {
                        continue;
                    } else if is_email_inline_tag(ctag) {
                        self.collect_email_inline_into(ch, buf, emitted_first, bullet_prefix);
                    }
                }
                NodeKind::Document => {}
            }
        }
    }
}

fn classify_interactive(dom: &ArenaDom<'_>, nid: u32, tag: &Tag) -> Option<String> {
    let explicit_role = dom
        .attr(nid, "role")
        .map(|r| r.trim().to_ascii_lowercase());

    if let Some(ref r) = explicit_role {
        if matches!(
            r.as_str(),
            "button"
                | "link"
                | "tab"
                | "menuitem"
                | "menuitemcheckbox"
                | "menuitemradio"
                | "checkbox"
                | "radio"
                | "switch"
                | "combobox"
                | "listbox"
                | "option"
                | "searchbox"
                | "spinbutton"
                | "slider"
                | "textbox"
                | "treeitem"
        ) {
            return Some(r.clone());
        }
    }

    match tag {
        Tag::A => {
            if dom.has_attr(nid, "href")
                || dom.has_attr(nid, "onclick")
                || dom.has_attr(nid, "tabindex")
            {
                return Some("link".to_string());
            }
            None
        }
        Tag::Button => Some("button".to_string()),
        Tag::Input => {
            let itype = dom.attr(nid, "type").unwrap_or("text").to_ascii_lowercase();
            if itype == "hidden" {
                return None;
            }
            let role = match itype.as_str() {
                "checkbox" => "checkbox",
                "radio" => "radio",
                "search" => "searchbox",
                "number" => "spinbutton",
                "range" => "slider",
                "submit" | "button" | "reset" => "button",
                _ => "textbox",
            };
            Some(role.to_string())
        }
        Tag::Select => {
            if dom.has_attr(nid, "multiple") {
                Some("listbox".to_string())
            } else {
                Some("combobox".to_string())
            }
        }
        Tag::Textarea => Some("textbox".to_string()),
        Tag::Summary => Some("button".to_string()),
        _ => {
            if let Some(ce) = dom.attr(nid, "contenteditable") {
                if !ce.eq_ignore_ascii_case("false") {
                    return Some("textbox".to_string());
                }
            }
            if dom.has_attr(nid, "onclick") {
                return Some("button".to_string());
            }
            None
        }
    }
}

fn summarize_select_options(dom: &ArenaDom<'_>, select_id: u32, hidden: &HiddenNodes) -> String {
    let mut opts: Vec<String> = Vec::new();
    let mut total = 0usize;
    collect_select_opts_rec(dom, select_id, hidden, &mut opts, &mut total);
    if opts.is_empty() {
        return String::new();
    }
    let mut s = String::from("[");
    s.push_str(&opts.join(", "));
    if total > opts.len() {
        s.push_str(&format!(", +{} more", total - opts.len()));
    }
    s.push(']');
    s
}

fn collect_select_opts_rec(
    dom: &ArenaDom<'_>,
    nid: u32,
    hidden: &HiddenNodes,
    out: &mut Vec<String>,
    total: &mut usize,
) {
    if hidden.contains(nid) {
        return;
    }
    for ch in dom.children(nid) {
        if hidden.contains(ch) {
            continue;
        }
        match dom.tag(ch) {
            Some(Tag::Option) => {
                *total += 1;
                if out.len() < 5 {
                    let mut txt = collect_visible_text(dom, ch, hidden);
                    if txt.is_empty() && dom.node(ch).first_child == NONE {
                        txt = normalize_ws(
                            dom.attr(ch, "label")
                                .or_else(|| dom.attr(ch, "value"))
                                .unwrap_or(""),
                        );
                    }
                    if !txt.is_empty() {
                        let mut label = truncate_str(&txt, 24).to_string();
                        if dom.has_attr(ch, "selected") {
                            label.push('*');
                        }
                        out.push(label);
                    }
                }
            }
            Some(Tag::Optgroup) => collect_select_opts_rec(dom, ch, hidden, out, total),
            _ => {}
        }
    }
}

fn collect_table_rows(
    dom: &ArenaDom<'_>,
    nid: u32,
    out: &mut Vec<u32>,
    hidden: &HiddenNodes,
) {
    for ch in dom.children(nid) {
        let Some(tag) = dom.tag(ch) else {
            continue;
        };
        if hidden.contains(ch) {
            continue;
        }
        match tag {
            Tag::Tr => out.push(ch),
            Tag::Thead | Tag::Tbody | Tag::Tfoot => {
                collect_table_rows(dom, ch, out, hidden);
            }
            _ => {}
        }
    }
}

fn row_is_header(dom: &ArenaDom<'_>, row_id: u32) -> bool {
    let parent = dom.node(row_id).parent;
    if parent != NONE && dom.tag(parent) == Some(&Tag::Thead) {
        return true;
    }
    let mut has_th = false;
    for ch in dom.children(row_id) {
        if let Some(t) = dom.tag(ch) {
            if *t == Tag::Th {
                has_th = true;
            } else if *t == Tag::Td {
                return false;
            }
        }
    }
    has_th
}

fn collect_row_cell_texts(
    dom: &ArenaDom<'_>,
    row_id: u32,
    hidden: &HiddenNodes,
    max_chars: usize,
) -> Vec<String> {
    let mut cells = Vec::new();
    for ch in dom.children(row_id) {
        if let Some(Tag::Td | Tag::Th) = dom.tag(ch) {
            if hidden.contains(ch) {
                continue;
            }
            let t = collect_visible_text(dom, ch, hidden);
            cells.push(truncate_str(&t, max_chars).to_string());
        }
    }
    cells
}

fn find_first_img_alt(dom: &ArenaDom<'_>, nid: u32, hidden: &HiddenNodes) -> Option<String> {
    if hidden.contains(nid) {
        return None;
    }
    for ch in dom.children(nid) {
        if hidden.contains(ch) {
            continue;
        }
        if let Some(Tag::Img) = dom.tag(ch) {
            if let Some(alt) = dom.attr(ch, "alt") {
                let cleaned = normalize_ws(alt);
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        } else if dom.tag(ch).is_some() {
            if let Some(alt) = find_first_img_alt(dom, ch, hidden) {
                return Some(alt);
            }
        }
    }
    None
}

fn collect_visible_text(dom: &ArenaDom<'_>, nid: u32, hidden: &HiddenNodes) -> String {
    if hidden.contains(nid) {
        return String::new();
    }
    let mut buf = String::new();
    collect_visible_text_rec(dom, nid, hidden, &mut buf);
    normalize_ws(&buf)
}

fn collect_visible_text_rec(
    dom: &ArenaDom<'_>,
    nid: u32,
    hidden: &HiddenNodes,
    buf: &mut String,
) {
    for ch in dom.children(nid) {
        match &dom.node(ch).kind {
            NodeKind::Text(t) => {
                if !buf.is_empty() && !buf.ends_with(' ') {
                    buf.push(' ');
                }
                buf.push_str(t);
            }
            NodeKind::Element(tag) => {
                if matches!(
                    tag,
                    Tag::Script
                        | Tag::Style
                        | Tag::Noscript
                        | Tag::Svg
                        | Tag::Template
                        | Tag::Iframe
                ) {
                    continue;
                }
                if hidden.contains(ch) {
                    continue;
                }
                collect_visible_text_rec(dom, ch, hidden, buf);
            }
            NodeKind::Document => {}
        }
    }
}

#[inline]
pub fn normalize_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256));
    let mut prev_ws = true;
    for ch in s.chars() {
        if is_zero_width_invisible(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn is_email_block_container(tag: &Tag) -> bool {
    matches!(
        tag,
        Tag::Body
            | Tag::Div
            | Tag::Td
            | Tag::Th
            | Tag::P
            | Tag::Li
            | Tag::Blockquote
            | Tag::Section
            | Tag::Article
            | Tag::Main
            | Tag::Header
            | Tag::Footer
            | Tag::Aside
    ) || matches!(tag, Tag::Other(s) if s.as_ref() == "center")
}

fn is_email_inline_tag(tag: &Tag) -> bool {
    matches!(
        tag,
        Tag::Span
            | Tag::Strong
            | Tag::Em
            | Tag::B
            | Tag::I
            | Tag::Small
            | Tag::Mark
            | Tag::Code
            | Tag::Time
            | Tag::Label
            | Tag::A
    ) || matches!(
        tag,
        Tag::Other(s)
            if matches!(
                s.as_ref(),
                "font" | "u" | "s" | "sub" | "sup" | "abbr" | "cite" | "q"
            )
    )
}

fn subtree_has_non_inline_element(dom: &ArenaDom<'_>, nid: u32, hidden: &HiddenNodes) -> bool {
    for ch in dom.children(nid) {
        if hidden.contains(ch) {
            continue;
        }
        if let Some(tag) = dom.tag(ch) {
            if matches!(
                tag,
                Tag::Head
                    | Tag::Script
                    | Tag::Style
                    | Tag::Noscript
                    | Tag::Svg
                    | Tag::Template
                    | Tag::Iframe
                    | Tag::Br
                    | Tag::Img
            ) {
                continue;
            }
            if !is_email_inline_tag(tag) || subtree_has_non_inline_element(dom, ch, hidden) {
                return true;
            }
        }
    }
    false
}

fn append_inline_piece(buf: &mut String, piece: &str) {
    if piece.is_empty() {
        return;
    }
    let first_non_zw = piece.chars().find(|&c| !is_zero_width_invisible(c));
    let Some(first_ch) = first_non_zw else {
        return;
    };
    if !buf.is_empty()
        && !buf.ends_with(char::is_whitespace)
        && !first_ch.is_whitespace()
        && !matches!(first_ch, ',' | '.' | '!' | '?' | ':' | ';' | ')' | ']')
    {
        buf.push(' ');
    }
    buf.push_str(piece);
}

fn subtree_has_email_layout_blocks(dom: &ArenaDom<'_>, nid: u32, hidden: &HiddenNodes) -> bool {
    for ch in dom.children(nid) {
        if hidden.contains(ch) {
            continue;
        }
        if let Some(tag) = dom.tag(ch) {
            if matches!(
                tag,
                Tag::Table
                    | Tag::H1
                    | Tag::H2
                    | Tag::H3
                    | Tag::H4
                    | Tag::Blockquote
                    | Tag::Ul
                    | Tag::Ol
                    | Tag::Pre
                    | Tag::Form
            ) {
                return true;
            }
            if subtree_has_email_layout_blocks(dom, ch, hidden) {
                return true;
            }
        }
    }
    false
}

fn is_email_data_table(dom: &ArenaDom<'_>, table_nid: u32, hidden: &HiddenNodes) -> bool {
    if subtree_has_email_layout_blocks(dom, table_nid, hidden) {
        return false;
    }
    let mut rows = Vec::new();
    collect_table_rows(dom, table_nid, &mut rows, hidden);
    if rows.len() < 2 {
        return false;
    }

    let is_presentation = dom.attr(table_nid, "role").is_some_and(|r| {
        let rl = r.trim();
        rl.eq_ignore_ascii_case("presentation") || rl.eq_ignore_ascii_case("none")
    });

    let mut has_header = false;
    let mut non_empty_rows = 0usize;
    let mut multi_col_rows = 0usize;
    let mut max_cols = 0usize;
    let mut max_cell_len = 0usize;

    for &row_id in &rows {
        if row_is_header(dom, row_id) {
            has_header = true;
        }
        let mut row_non_empty_cols = 0usize;
        let mut row_total_cols = 0usize;
        for ch in dom.children(row_id) {
            if let Some(Tag::Td | Tag::Th) = dom.tag(ch) {
                if hidden.contains(ch) {
                    continue;
                }
                row_total_cols += 1;
                let txt = collect_visible_text(dom, ch, hidden);
                if !txt.is_empty() {
                    row_non_empty_cols += 1;
                    max_cell_len = max_cell_len.max(txt.len());
                }
            }
        }
        if row_non_empty_cols > 0 {
            non_empty_rows += 1;
            max_cols = max_cols.max(row_total_cols);
            if row_non_empty_cols >= 2 {
                multi_col_rows += 1;
            }
        }
    }

    if non_empty_rows < 2 || max_cols < 2 || max_cols > 8 {
        return false;
    }
    if max_cell_len > 140 {
        return false;
    }
    if is_presentation && !has_header && multi_col_rows < 2 {
        return false;
    }
    has_header || multi_col_rows >= 2
}

fn is_email_boilerplate_link(label: &str, href: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    let h = href.trim().to_ascii_lowercase();

    if matches!(
        l.as_str(),
        "view in browser"
            | "view this email in your browser"
            | "view online"
            | "view web version"
            | "open in browser"
            | "unsubscribe"
            | "unsubscribe here"
            | "manage preferences"
            | "manage email preferences"
            | "email preferences"
            | "update preferences"
            | "subscription preferences"
    ) {
        return true;
    }

    let is_social_domain = h.contains("twitter.com/")
        || h.contains("x.com/")
        || h.contains("facebook.com/")
        || h.contains("instagram.com/")
        || h.contains("linkedin.com/company/")
        || h.contains("youtube.com/")
        || h.contains("tiktok.com/")
        || h.contains("pinterest.com/");
    if is_social_domain
        && matches!(
            l.as_str(),
            "twitter"
                | "x"
                | "facebook"
                | "instagram"
                | "linkedin"
                | "youtube"
                | "tiktok"
                | "pinterest"
                | "follow us"
                | "follow us on x"
                | "follow us on twitter"
                | "follow us on linkedin"
        )
    {
        return true;
    }

    false
}

fn is_email_marketing_boilerplate(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("having trouble viewing this email")
        || lower.starts_with("trouble viewing this email")
        || lower.starts_with("if you cannot read this email")
        || lower == "view this email in your browser"
        || lower == "view in browser"
        || lower.starts_with("you are receiving this email because")
        || lower.starts_with("you're receiving this email because")
        || lower.starts_with("you received this email because")
        || lower.starts_with("you received this message because")
        || lower.starts_with("add us to your address book")
        || lower.starts_with("to ensure delivery to your inbox")
    {
        return true;
    }
    if text.len() <= 140
        && !text.contains('$')
        && !lower.contains("inv-")
        && !lower.contains("ord-")
        && (lower.starts_with("copyright ©") || lower.starts_with("© 202"))
        && lower.contains("all rights reserved")
    {
        return true;
    }
    false
}

fn clean_email_display_url(href: &str) -> String {
    let Some((base, rest)) = href.split_once('?') else {
        return href.to_string();
    };
    let (query, frag) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        if key.starts_with("utm_")
            || matches!(
                key.as_str(),
                "mc_cid"
                    | "mc_eid"
                    | "mkt_tok"
                    | "_hsenc"
                    | "_hsmi"
                    | "vero_id"
                    | "vero_conv"
                    | "oly_enc_id"
                    | "oly_anon_id"
                    | "gclid"
                    | "fbclid"
                    | "yclid"
                    | "trk"
            )
        {
            continue;
        }
        kept.push(pair);
    }
    let mut out = String::with_capacity(href.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn email_line_salience_boost(text: &str) -> i32 {
    let lower = text.to_ascii_lowercase();
    if lower.contains("amount due")
        || lower.contains("total charged")
        || lower.contains("net settlement")
        || lower.contains("projected cycle total")
    {
        return 320;
    }
    let has_money_or_id = text.contains('$')
        || text.contains('€')
        || text.contains('£')
        || text.contains('#')
        || lower.contains("inv-")
        || lower.contains("ord-")
        || lower.contains("zd-")
        || lower.contains("sup-")
        || lower.contains("rem-")
        || lower.contains("invoice")
        || lower.contains("order ")
        || lower.contains("ticket")
        || lower.contains("amount")
        || lower.contains("total")
        || lower.contains("due ")
        || lower.contains("due:")
        || lower.contains("code:")
        || lower.contains("code ");
    if has_money_or_id {
        return 175;
    }
    if (lower.starts_with("on ") && lower.ends_with("wrote:"))
        || lower.starts_with("from:")
        || lower.starts_with("subject:")
        || lower.starts_with("sent:")
        || lower.contains("2025")
        || lower.contains("2026")
        || lower.contains("2027")
    {
        return 95;
    }
    0
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}
