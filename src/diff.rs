use std::collections::HashMap;
use std::time::Instant;

use serde::Serialize;

use crate::budget::{
    estimate_tokens, pack_lines, rewrite_ref_ids, strip_ref_tokens, LineKind, OutputLine,
};
use crate::hidden::HiddenFinding;
use crate::parser::parse_html;
use crate::pruner::{distill_dom_structured, DistillOptions, RefEntry};

#[derive(Debug, Clone, Serialize)]
pub struct DiffStats {
    pub prev_input_bytes: usize,
    pub next_input_bytes: usize,
    pub prev_tokens: usize,
    pub next_tokens: usize,
    pub diff_tokens: usize,
    pub savings_vs_next_pct: f64,
    pub added_refs: usize,
    pub modified_refs: usize,
    pub removed_refs: usize,
    pub unchanged_refs: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub quarantined_hidden: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffResult {
    pub output: String,
    pub refs: Vec<RefEntry>,
    pub stats: DiffStats,
    pub hidden_findings: Vec<HiddenFinding>,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefStatus {
    Added,
    Modified,
    Unchanged,
}

/// Compute a structural DOM delta between `prev_html` and `next_html`.
///
/// Emits ONLY newly added, state-modified, or removed interactive affordances,
/// alerts, dialogs, headings, and table rows — assigning fresh actionable `@e1..@eK`
/// refs mapped to deterministic CSS selectors in `next_html`.
pub fn diff_html(prev_html: &str, next_html: &str, opts: &DistillOptions) -> DiffResult {
    let t0 = Instant::now();

    // Distill both snapshots unbounded first so budget windows never create false diffs
    let mut unbounded_opts = opts.clone();
    unbounded_opts.budget_tokens = None;

    let prev_dom = parse_html(prev_html);
    let next_dom = parse_html(next_html);

    let prev = distill_dom_structured(&prev_dom, &unbounded_opts);
    let next = distill_dom_structured(&next_dom, &unbounded_opts);

    let prev_tokens: usize = prev.lines.iter().map(|l| estimate_tokens(&l.text)).sum();
    let next_tokens: usize = next.lines.iter().map(|l| estimate_tokens(&l.text)).sum();

    // Build canonical rendered text per ref (for detecting [selected], select options, etc.)
    let prev_ref_rendered = collect_ref_rendered_lines(&prev.lines, prev.refs.len());
    let next_ref_rendered = collect_ref_rendered_lines(&next.lines, next.refs.len());

    // 1. Match interactive refs between prev and next (shift-invariant)
    let (next_ref_status, prev_matched) = match_refs(
        &prev.refs,
        &next.refs,
        &prev_ref_rendered,
        &next_ref_rendered,
    );

    let mut added_refs = 0usize;
    let mut modified_refs = 0usize;
    let mut unchanged_refs = 0usize;
    for st in &next_ref_status {
        match st {
            RefStatus::Added => added_refs += 1,
            RefStatus::Modified => modified_refs += 1,
            RefStatus::Unchanged => unchanged_refs += 1,
        }
    }
    let removed_refs = prev_matched.iter().filter(|&&m| !m).count();

    // 2. Build multiset of canonical prev lines (for detecting added/changed non-ref lines & table rows)
    let mut prev_line_counts: HashMap<String, usize> = HashMap::with_capacity(prev.lines.len());
    let mut prev_title: Option<String> = None;
    for line in &prev.lines {
        match line.kind {
            LineKind::Title => {
                prev_title = Some(line.text.clone());
            }
            LineKind::Quarantine | LineKind::Landmark | LineKind::Note => {}
            _ => {
                let canon = strip_ref_tokens(&line.text);
                *prev_line_counts.entry(canon).or_insert(0) += 1;
            }
        }
    }

    // Track remaining prev non-ref lines so we can report removed alerts/headings concisely
    let mut next_nonref_counts: HashMap<String, usize> = HashMap::new();
    for line in &next.lines {
        if line.ref_indices.is_empty()
            && !matches!(
                line.kind,
                LineKind::Title | LineKind::Quarantine | LineKind::Landmark | LineKind::Note
            )
        {
            *next_nonref_counts.entry(line.text.clone()).or_insert(0) += 1;
        }
    }

    // Build table_id -> (header text, row count) lookup for `next`
    let mut next_table_headers: HashMap<u32, String> = HashMap::new();
    let mut next_table_row_counts: HashMap<u32, usize> = HashMap::new();
    for line in &next.lines {
        if line.kind == LineKind::TableHeader {
            if let Some(tid) = line.table_id {
                next_table_headers.entry(tid).or_insert_with(|| line.text.clone());
            }
        } else if line.kind == LineKind::TableRow {
            if let Some(tid) = line.table_id {
                *next_table_row_counts.entry(tid).or_insert(0) += 1;
            }
        }
    }
    // Count prev table rows to detect dramatic table filtering (e.g. 90 rows -> 1..5 rows)
    let prev_table_rows = prev
        .lines
        .iter()
        .filter(|l| l.kind == LineKind::TableRow)
        .count();

    // 3. Walk `next.lines` in DOM order and emit ONLY changed/added lines + lazy landmarks/table headers
    let mut diff_lines: Vec<OutputLine> = Vec::with_capacity(64);
    let mut diff_refs: Vec<RefEntry> = Vec::with_capacity(added_refs + modified_refs);
    let mut old_to_new_ref_num: HashMap<usize, usize> = HashMap::new();

    let mut emitted_landmark: Option<usize> = None;
    let mut active_diff_landmark: Option<usize> = None;
    let mut emitted_table_headers: HashMap<u32, bool> = HashMap::new();
    let mut added_lines = 0usize;

    // Emit title header (shows change if title changed, otherwise compact `# Diff: ...`)
    let next_title = next
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Title)
        .map(|l| l.text.as_str());
    match (prev_title.as_deref(), next_title) {
        (Some(pt), Some(nt)) if pt != nt => {
            diff_lines.push(OutputLine {
                text: format!("~ {} (was: {})", nt, pt.trim_start_matches("# ")),
                kind: LineKind::Title,
                landmark_line: None,
                table_id: None,
                pattern_key: None,
                ref_indices: Vec::new(),
                salience_hint: 0,
            });
        }
        (_, Some(nt)) => {
            diff_lines.push(OutputLine {
                text: format!("# Diff: {}", nt.trim_start_matches("# ")),
                kind: LineKind::Title,
                landmark_line: None,
                table_id: None,
                pattern_key: None,
                ref_indices: Vec::new(),
                salience_hint: 0,
            });
        }
        _ => {}
    }

    // Always surface hidden-injection quarantine banner from `next`
    let quarantined_hidden = next.hidden_findings.len();
    if quarantined_hidden > 0 {
        let plural = if quarantined_hidden == 1 { "" } else { "s" };
        diff_lines.push(OutputLine {
            text: format!(
                "[quarantined: {} hidden payload{} stripped]",
                quarantined_hidden, plural
            ),
            kind: LineKind::Quarantine,
            landmark_line: None,
            table_id: None,
            pattern_key: None,
            ref_indices: Vec::new(),
            salience_hint: 0,
        });
    }

    for line in &next.lines {
        if matches!(
            line.kind,
            LineKind::Title | LineKind::Quarantine | LineKind::Landmark | LineKind::TableHeader | LineKind::Note
        ) {
            continue;
        }

        let prefix: Option<&str> = if !line.ref_indices.is_empty() {
            let mut has_added = false;
            let mut has_modified = false;
            for &r_idx in &line.ref_indices {
                match next_ref_status[r_idx] {
                    RefStatus::Added => has_added = true,
                    RefStatus::Modified => has_modified = true,
                    RefStatus::Unchanged => {}
                }
            }
            if has_added {
                Some("+")
            } else if has_modified {
                Some("~")
            } else {
                // All refs on this line matched unchanged; check if surrounding row text changed
                let canon = strip_ref_tokens(&line.text);
                if let Some(cnt) = prev_line_counts.get_mut(&canon) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        // Surface surviving rows when a large table was just filtered down to <= 5 rows
                        let is_filtered_survivor = line.kind == LineKind::TableRow
                            && line.table_id.is_some_and(|tid| {
                                let cur_rows = next_table_row_counts.get(&tid).copied().unwrap_or(0);
                                cur_rows >= 1
                                    && cur_rows <= 5
                                    && prev_table_rows >= cur_rows + 5
                            });
                        if is_filtered_survivor {
                            Some("=")
                        } else {
                            None
                        }
                    } else {
                        Some("~")
                    }
                } else {
                    Some("~")
                }
            }
        } else {
            // Non-interactive line (alert, heading, context, code, plain table row)
            let canon = strip_ref_tokens(&line.text);
            if let Some(cnt) = prev_line_counts.get_mut(&canon) {
                if *cnt > 0 {
                    *cnt -= 1;
                    None
                } else {
                    Some("+")
                }
            } else {
                Some("+")
            }
        };

        let Some(marker) = prefix else {
            continue;
        };

        // Lazily emit enclosing landmark when it changes
        if line.landmark_line != emitted_landmark {
            emitted_landmark = line.landmark_line;
            if let Some(lm_idx) = line.landmark_line {
                if let Some(lm_line) = next.lines.get(lm_idx) {
                    let dl_idx = diff_lines.len();
                    diff_lines.push(OutputLine {
                        text: lm_line.text.clone(),
                        kind: LineKind::Landmark,
                        landmark_line: None,
                        table_id: None,
                        pattern_key: None,
                        ref_indices: Vec::new(),
                        salience_hint: 0,
                    });
                    active_diff_landmark = Some(dl_idx);
                }
            } else {
                active_diff_landmark = None;
            }
        }

        // Lazily emit table header before the first changed row of a table
        if line.kind == LineKind::TableRow {
            if let Some(tid) = line.table_id {
                if !emitted_table_headers.contains_key(&tid) {
                    if let Some(hdr_text) = next_table_headers.get(&tid) {
                        diff_lines.push(OutputLine {
                            text: hdr_text.clone(),
                            kind: LineKind::TableHeader,
                            landmark_line: active_diff_landmark,
                            table_id: Some(tid),
                            pattern_key: None,
                            ref_indices: Vec::new(),
                            salience_hint: 0,
                        });
                    }
                    emitted_table_headers.insert(tid, true);
                }
            }
        }

        // Register all refs on this emitted line in `diff_refs` with fresh consecutive @e1..@eK
        let mut line_new_ref_indices = Vec::with_capacity(line.ref_indices.len());
        old_to_new_ref_num.clear();
        for &old_r_idx in &line.ref_indices {
            let new_r_idx = diff_refs.len();
            let new_num = new_r_idx + 1;
            old_to_new_ref_num.insert(old_r_idx + 1, new_num);
            let mut entry = next.refs[old_r_idx].clone();
            entry.ref_id = format!("@e{}", new_num);
            diff_refs.push(entry);
            line_new_ref_indices.push(new_r_idx);
        }

        let rewritten = if line.ref_indices.is_empty() {
            line.text.clone()
        } else {
            rewrite_ref_ids(&line.text, &old_to_new_ref_num)
        };

        diff_lines.push(OutputLine {
            text: format!("{} {}", marker, rewritten),
            kind: line.kind,
            landmark_line: active_diff_landmark,
            table_id: line.table_id,
            pattern_key: line.pattern_key.clone(),
            ref_indices: line_new_ref_indices,
            salience_hint: line.salience_hint,
        });
        added_lines += 1;
    }

    // 4. Compact summary of removed interactive controls & removed alerts/headings
    let mut removed_summaries: Vec<String> = Vec::new();
    let mut removed_lines = 0usize;

    for (p_idx, matched) in prev_matched.iter().enumerate() {
        if !matched {
            removed_lines += 1;
            if removed_summaries.len() < 4 {
                let r = &prev.refs[p_idx];
                if r.label.is_empty() {
                    removed_summaries.push(format!("- {} ({})", r.role, r.selector));
                } else {
                    removed_summaries.push(format!("- {} \"{}\"", r.role, r.label));
                }
            }
        }
    }

    for line in &prev.lines {
        if line.ref_indices.is_empty() && matches!(line.kind, LineKind::Alert | LineKind::Heading(1 | 2)) {
            if let Some(cnt) = next_nonref_counts.get_mut(&line.text) {
                if *cnt > 0 {
                    *cnt -= 1;
                    continue;
                }
            }
            removed_lines += 1;
            if removed_summaries.len() < 4 {
                removed_summaries.push(format!("- {}", line.text));
            }
        }
    }

    for s in &removed_summaries {
        diff_lines.push(OutputLine {
            text: s.clone(),
            kind: LineKind::Note,
            landmark_line: None,
            table_id: None,
            pattern_key: None,
            ref_indices: Vec::new(),
            salience_hint: -20,
        });
    }
    if removed_lines > removed_summaries.len() {
        diff_lines.push(OutputLine {
            text: format!("- ... (+{} more removed)", removed_lines - removed_summaries.len()),
            kind: LineKind::Note,
            landmark_line: None,
            table_id: None,
            pattern_key: None,
            ref_indices: Vec::new(),
            salience_hint: -30,
        });
    }

    // 5. Concise delta status line
    let delta_summary = if added_lines == 0 && removed_lines == 0 {
        format!(
            "[no visible DOM changes | {} unchanged controls]",
            unchanged_refs
        )
    } else {
        format!(
            "[delta: +{} added, ~{} modified, -{} removed | {} unchanged controls omitted]",
            added_refs, modified_refs, removed_refs, unchanged_refs
        )
    };
    diff_lines.push(OutputLine {
        text: delta_summary,
        kind: LineKind::Note,
        landmark_line: None,
        table_id: None,
        pattern_key: None,
        ref_indices: Vec::new(),
        salience_hint: 100,
    });

    // 6. Optional token budget packing on the diff output
    let packed = pack_lines(diff_lines, diff_refs, opts.budget_tokens);
    let diff_tokens = packed.estimated_tokens;
    let savings_vs_next_pct = if next_tokens > 0 {
        (1.0 - (diff_tokens as f64 / next_tokens as f64)) * 100.0
    } else {
        0.0
    };

    DiffResult {
        output: packed.output,
        refs: packed.refs,
        stats: DiffStats {
            prev_input_bytes: prev_html.len(),
            next_input_bytes: next_html.len(),
            prev_tokens,
            next_tokens,
            diff_tokens,
            savings_vs_next_pct,
            added_refs,
            modified_refs,
            removed_refs,
            unchanged_refs,
            added_lines,
            removed_lines,
            quarantined_hidden,
            budget_tokens: opts.budget_tokens,
        },
        hidden_findings: next.hidden_findings,
        latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

fn collect_ref_rendered_lines(lines: &[OutputLine], ref_count: usize) -> Vec<String> {
    let mut out = vec![String::new(); ref_count];
    for line in lines {
        if line.ref_indices.len() == 1 {
            let idx = line.ref_indices[0];
            if idx < ref_count {
                out[idx] = strip_ref_tokens(&line.text);
            }
        } else if line.ref_indices.len() > 1 {
            // Multiple refs in one table row: store the stripped row for context
            let stripped = strip_ref_tokens(&line.text);
            for &idx in &line.ref_indices {
                if idx < ref_count {
                    out[idx] = stripped.clone();
                }
            }
        }
    }
    out
}

#[inline]
fn is_stable_selector(sel: &str) -> bool {
    sel.starts_with('#')
        || sel.contains("[id=")
        || sel.contains("[data-testid=")
        || sel.contains("[name=")
        || sel.contains("[aria-label=")
        || sel.starts_with("a[href=")
}

fn match_refs(
    prev: &[RefEntry],
    next: &[RefEntry],
    prev_rendered: &[String],
    next_rendered: &[String],
) -> (Vec<RefStatus>, Vec<bool>) {
    let mut next_status = vec![RefStatus::Added; next.len()];
    let mut prev_matched = vec![false; prev.len()];
    let mut next_matched = vec![false; next.len()];

    // Index prev refs by selector
    let mut prev_by_sel: HashMap<&str, Vec<usize>> = HashMap::with_capacity(prev.len());
    for (i, r) in prev.iter().enumerate() {
        prev_by_sel.entry(r.selector.as_str()).or_default().push(i);
    }

    // Pass 1: Exact selector match (for stable selectors, or structural selectors with same tag+role)
    for (n_idx, nr) in next.iter().enumerate() {
        if let Some(candidates) = prev_by_sel.get(nr.selector.as_str()) {
            let stable = is_stable_selector(&nr.selector);
            for &p_idx in candidates {
                if prev_matched[p_idx] {
                    continue;
                }
                let pr = &prev[p_idx];
                if stable || (pr.tag == nr.tag && pr.role == nr.role) {
                    prev_matched[p_idx] = true;
                    next_matched[n_idx] = true;
                    next_status[n_idx] = if ref_changed(
                        pr,
                        nr,
                        &prev_rendered[p_idx],
                        &next_rendered[n_idx],
                    ) {
                        RefStatus::Modified
                    } else {
                        RefStatus::Unchanged
                    };
                    break;
                }
            }
        }
    }

    // Pass 2: Semantic fallback match for remaining refs (handles structural :nth-of-type shifts)
    let mut prev_by_sem: HashMap<(&str, &str, &str, Option<&str>), Vec<usize>> = HashMap::new();
    for (p_idx, pr) in prev.iter().enumerate() {
        if !prev_matched[p_idx] {
            prev_by_sem
                .entry((
                    pr.role.as_str(),
                    pr.tag.as_str(),
                    pr.label.as_str(),
                    pr.href.as_deref(),
                ))
                .or_default()
                .push(p_idx);
        }
    }

    for (n_idx, nr) in next.iter().enumerate() {
        if next_matched[n_idx] {
            continue;
        }
        let key = (
            nr.role.as_str(),
            nr.tag.as_str(),
            nr.label.as_str(),
            nr.href.as_deref(),
        );
        if let Some(candidates) = prev_by_sem.get(&key) {
            for &p_idx in candidates {
                if !prev_matched[p_idx] {
                    let pr = &prev[p_idx];
                    prev_matched[p_idx] = true;
                    next_matched[n_idx] = true;
                    next_status[n_idx] = if ref_changed(
                        pr,
                        nr,
                        &prev_rendered[p_idx],
                        &next_rendered[n_idx],
                    ) {
                        RefStatus::Modified
                    } else {
                        RefStatus::Unchanged
                    };
                    break;
                }
            }
        }
    }

    (next_status, prev_matched)
}

fn ref_changed(pr: &RefEntry, nr: &RefEntry, p_rend: &str, n_rend: &str) -> bool {
    if pr.role != nr.role
        || pr.label != nr.label
        || pr.href != nr.href
        || pr.value != nr.value
        || pr.checked != nr.checked
        || pr.disabled != nr.disabled
        || pr.input_type != nr.input_type
    {
        return true;
    }
    // Catch aria-selected, required, select option changes, etc. via canonical rendered text
    !p_rend.is_empty() && !n_rend.is_empty() && p_rend != n_rend
}
