use std::collections::HashMap;

use crate::pruner::RefEntry;

/// Semantic category of an emitted distilled line, used for salience-ranked
/// token-budget packing and structural DOM diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Title,
    Quarantine,
    Landmark,
    Alert,
    DialogControl,
    FormControl,
    PrimaryCta,
    Interactive,
    TableHeader,
    TableRow,
    Heading(u8),
    Code,
    Context,
    Note,
}

/// Structured intermediate representation of a single emitted output line.
#[derive(Debug, Clone)]
pub struct OutputLine {
    pub text: String,
    pub kind: LineKind,
    /// Index of the most recent landmark line scoping this line (if any).
    pub landmark_line: Option<usize>,
    /// Table group ID (shared by a table's header and rows).
    pub table_id: Option<u32>,
    /// Normalized structural skeleton for repetition decay (digits collapsed to `#`).
    pub pattern_key: Option<String>,
    /// Indices into `refs` owned by this line.
    pub ref_indices: Vec<usize>,
    /// Optional salience adjustment (positive for high-signal metrics/dialogs, negative for boilerplate).
    pub salience_hint: i32,
}

/// Result of token-budget packing.
pub struct PackOutcome {
    pub output: String,
    pub refs: Vec<RefEntry>,
    pub estimated_tokens: usize,
    pub dropped_lines: usize,
    pub dropped_refs: usize,
}

/// Fast, allocation-free deterministic BPE-like token estimator matching
/// `bench/eval.py` (`[A-Za-z0-9_]+ | [^\sA-Za-z0-9_]`, `len <= 4 ? 1 : (len + 3) / 4`).
#[inline]
pub fn estimate_tokens(text: &str) -> usize {
    let mut total = 0usize;
    let mut run_len = 0usize;

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            run_len += 1;
        } else {
            if run_len > 0 {
                total += if run_len <= 4 { 1 } else { (run_len + 3) / 4 };
                run_len = 0;
            }
            if !ch.is_whitespace() {
                total += 1;
            }
        }
    }
    if run_len > 0 {
        total += if run_len <= 4 { 1 } else { (run_len + 3) / 4 };
    }
    total
}

/// Normalize text into a repetition-detection skeleton by lowercasing and
/// collapsing contiguous ASCII digit runs into `#`.
pub fn normalize_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(64));
    let mut in_digits = false;
    let mut chars_written = 0usize;

    for ch in s.chars() {
        if chars_written >= 64 {
            break;
        }
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
                chars_written += 1;
            }
        } else {
            in_digits = false;
            out.push(ch.to_ascii_lowercase());
            chars_written += 1;
        }
    }
    out
}

/// Strip transient `@e<digits>` ref prefixes for semantic comparison across DOM versions.
pub fn strip_ref_tokens(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'e'
            && bytes[i + 2].is_ascii_digit()
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j == bytes.len() || bytes[j] == b' ' {
                i = if j < bytes.len() && bytes[j] == b' ' {
                    j + 1
                } else {
                    j
                };
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Rewrite `@e<old>` ref tokens in `line` according to `old_to_new` (1-indexed ref numbers)
/// in a single linear pass with zero collision risk.
pub fn rewrite_ref_ids(line: &str, old_to_new: &HashMap<usize, usize>) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'e'
            && bytes[i + 2].is_ascii_digit()
            && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'|' || bytes[i - 1] == b'(')
        {
            let mut j = i + 2;
            let mut num: Option<usize> = Some(0);
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                num = num
                    .and_then(|v| v.checked_mul(10))
                    .and_then(|v| v.checked_add((bytes[j] - b'0') as usize));
                j += 1;
            }
            if j == bytes.len() || !bytes[j].is_ascii_alphanumeric() {
                if let Some(parsed_num) = num {
                    if let Some(&new_num) = old_to_new.get(&parsed_num) {
                        out.push_str("@e");
                        out.push_str(&new_num.to_string());
                        i = j;
                        continue;
                    }
                }
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Pack structured `OutputLine`s into `budget_tokens` using salience ranking while
/// preserving original DOM order, parent landmarks, table headers, and exact ref sync.
///
/// Guarantees:
/// - Fast path (zero renumbering overhead) when `budget_tokens` is `None` or output already fits.
/// - When packing triggers, `estimate_tokens(&result.output) <= budget` strictly holds.
/// - Critical elements (quarantine banners, alerts, active dialog controls, form inputs,
///   primary CTAs, unique nav/tabs) always outrank repetitive table rows, feed cards,
///   boilerplate headings, and prose.
pub fn pack_lines(
    lines: Vec<OutputLine>,
    refs: Vec<RefEntry>,
    budget_tokens: Option<usize>,
) -> PackOutcome {
    let total_tokens: usize = lines.iter().map(|l| estimate_tokens(&l.text)).sum();

    let Some(budget) = budget_tokens else {
        let output = join_lines(&lines);
        return PackOutcome {
            output,
            refs,
            estimated_tokens: total_tokens,
            dropped_lines: 0,
            dropped_refs: 0,
        };
    };

    if total_tokens <= budget {
        let output = join_lines(&lines);
        return PackOutcome {
            output,
            refs,
            estimated_tokens: total_tokens,
            dropped_lines: 0,
            dropped_refs: 0,
        };
    }

    if budget == 0 || lines.is_empty() {
        let dropped_lines = lines.len();
        let dropped_refs = refs.len();
        return PackOutcome {
            output: String::new(),
            refs: Vec::new(),
            estimated_tokens: 0,
            dropped_lines,
            dropped_refs,
        };
    }

    // 1. Precompute per-line token costs and repetition ranks
    let n = lines.len();
    let line_tokens: Vec<usize> = lines.iter().map(|l| estimate_tokens(&l.text)).collect();

    let mut pattern_totals: HashMap<&str, usize> = HashMap::new();
    for line in &lines {
        if let Some(ref pk) = line.pattern_key {
            *pattern_totals.entry(pk.as_str()).or_insert(0) += 1;
        }
    }

    let mut pattern_seen: HashMap<&str, usize> = HashMap::new();
    let mut pattern_ranks: Vec<(usize, usize)> = vec![(0, 1); n];
    for (idx, line) in lines.iter().enumerate() {
        if let Some(ref pk) = line.pattern_key {
            let total = pattern_totals.get(pk.as_str()).copied().unwrap_or(1);
            let rank_entry = pattern_seen.entry(pk.as_str()).or_insert(0);
            let rank = *rank_entry;
            *rank_entry += 1;
            pattern_ranks[idx] = (rank, total);
        }
    }

    // Map table_id -> table header line index
    let mut table_headers: HashMap<u32, usize> = HashMap::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.kind == LineKind::TableHeader {
            if let Some(tid) = line.table_id {
                table_headers.entry(tid).or_insert(idx);
            }
        }
    }

    // 2. Score every content line (scaffolding: Landmark & TableHeader are pulled in on demand)
    let mut scored: Vec<(i32, usize)> = Vec::with_capacity(n);
    for (idx, line) in lines.iter().enumerate() {
        if matches!(line.kind, LineKind::Landmark | LineKind::TableHeader) {
            continue;
        }
        let (rank, total) = pattern_ranks[idx];
        let score = compute_salience(line, rank, total);
        scored.push((score, idx));
    }

    // Sort descending by salience; tie-break by original DOM order (ascending index)
    scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    // Reserve small allowance for omission summary note(s) if budget is big enough
    let summary_reserve = if budget >= 100 { 22 } else if budget >= 48 { 12 } else { 0 };
    let target_budget = budget.saturating_sub(summary_reserve);

    // 3. Greedy admission with dependency accounting (landmark + table header)
    let mut selected = vec![false; n];
    let mut used_tokens = 0usize;

    for &(_score, idx) in &scored {
        let mut needed = line_tokens[idx];
        let mut deps: [Option<usize>; 2] = [None, None];
        let mut dep_count = 0usize;

        if let Some(lm_idx) = lines[idx].landmark_line {
            if lm_idx < n && !selected[lm_idx] {
                needed += line_tokens[lm_idx];
                deps[dep_count] = Some(lm_idx);
                dep_count += 1;
            }
        }
        if lines[idx].kind == LineKind::TableRow {
            if let Some(tid) = lines[idx].table_id {
                if let Some(&hdr_idx) = table_headers.get(&tid) {
                    if !selected[hdr_idx] && deps[0] != Some(hdr_idx) {
                        needed += line_tokens[hdr_idx];
                        deps[dep_count] = Some(hdr_idx);
                        dep_count += 1;
                    }
                }
            }
        }

        if used_tokens + needed <= target_budget {
            selected[idx] = true;
            for d in deps.iter().take(dep_count).flatten() {
                selected[*d] = true;
            }
            used_tokens += needed;
        } else if used_tokens + line_tokens[idx] <= target_budget
            && matches!(
                lines[idx].kind,
                LineKind::Title
                    | LineKind::Quarantine
                    | LineKind::Alert
                    | LineKind::DialogControl
                    | LineKind::FormControl
                    | LineKind::PrimaryCta
            )
        {
            // High-priority control fits even without its landmark scaffolding
            selected[idx] = true;
            used_tokens += line_tokens[idx];
        }
    }

    // 4. Filter & renumber refs in DOM order so output `@e1..@eK` matches `refs` 1-to-1
    let mut kept_ref_flags = vec![false; refs.len()];
    for (idx, line) in lines.iter().enumerate() {
        if selected[idx] {
            for &r_idx in &line.ref_indices {
                if r_idx < kept_ref_flags.len() {
                    kept_ref_flags[r_idx] = true;
                }
            }
        }
    }

    let mut new_refs: Vec<RefEntry> = Vec::with_capacity(refs.len());
    let mut old_to_new_ref_num: HashMap<usize, usize> = HashMap::new();
    let mut dropped_refs = 0usize;

    for (old_idx, mut entry) in refs.into_iter().enumerate() {
        if kept_ref_flags[old_idx] {
            let new_num = new_refs.len() + 1;
            old_to_new_ref_num.insert(old_idx + 1, new_num);
            entry.ref_id = format!("@e{}", new_num);
            new_refs.push(entry);
        } else {
            dropped_refs += 1;
        }
    }

    // 5. Count dropped table rows per table & total dropped content lines
    let mut dropped_table_rows: HashMap<u32, usize> = HashMap::new();
    let mut last_kept_table_line: HashMap<u32, usize> = HashMap::new();
    let mut dropped_content_lines = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        if selected[idx] {
            if matches!(line.kind, LineKind::TableHeader | LineKind::TableRow) {
                if let Some(tid) = line.table_id {
                    last_kept_table_line.insert(tid, idx);
                }
            }
        } else if !matches!(line.kind, LineKind::Landmark | LineKind::TableHeader) {
            dropped_content_lines += 1;
            if line.kind == LineKind::TableRow {
                if let Some(tid) = line.table_id {
                    *dropped_table_rows.entry(tid).or_insert(0) += 1;
                }
            }
        }
    }

    // 6. Reassemble kept lines in original DOM order with renumbered refs + compact omission notes
    let mut final_lines: Vec<String> = Vec::with_capacity(n);
    let mut running_tokens = 0usize;
    let mut table_rows_accounted = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        if !selected[idx] {
            continue;
        }
        let rendered = if dropped_refs > 0 && !line.ref_indices.is_empty() {
            rewrite_ref_ids(&line.text, &old_to_new_ref_num)
        } else {
            line.text.clone()
        };
        let tok = estimate_tokens(&rendered);
        if running_tokens + tok <= budget {
            running_tokens += tok;
            final_lines.push(rendered);
        }

        // If this is the last kept line of a table that had rows omitted, insert an inline table note
        if let Some(tid) = line.table_id {
            if last_kept_table_line.get(&tid).copied() == Some(idx) {
                if let Some(&omitted_rows) = dropped_table_rows.get(&tid) {
                    if omitted_rows > 0 {
                        let note = format!("... (+{} more table rows omitted)", omitted_rows);
                        let note_tok = estimate_tokens(&note);
                        if running_tokens + note_tok <= budget {
                            running_tokens += note_tok;
                            final_lines.push(note);
                            table_rows_accounted += omitted_rows;
                        }
                    }
                }
            }
        }
    }

    // Add concise global budget omission summary if remaining dropped lines exist and fit
    let other_dropped = dropped_content_lines.saturating_sub(table_rows_accounted);
    if other_dropped > 0 || (table_rows_accounted == 0 && dropped_content_lines > 0) {
        let note = if dropped_refs > 0 {
            format!(
                "[... {} items ({} refs) omitted to fit {}-token budget]",
                dropped_content_lines, dropped_refs, budget
            )
        } else {
            format!(
                "[... {} items omitted to fit {}-token budget]",
                dropped_content_lines, budget
            )
        };
        let note_tok = estimate_tokens(&note);
        if running_tokens + note_tok <= budget {
            final_lines.push(note);
        }
    }

    let output = final_lines.join("\n");
    let exact_tokens = estimate_tokens(&output);
    debug_assert!(
        exact_tokens <= budget,
        "budget packer exceeded budget: {} > {}",
        exact_tokens,
        budget
    );

    PackOutcome {
        output,
        refs: new_refs,
        estimated_tokens: exact_tokens,
        dropped_lines: dropped_content_lines,
        dropped_refs,
    }
}

fn compute_salience(line: &OutputLine, rank: usize, total: usize) -> i32 {
    let base = match line.kind {
        LineKind::Title => 1000,
        LineKind::Quarantine => 995,
        LineKind::Alert => 960,
        LineKind::DialogControl => 935,
        LineKind::FormControl => {
            if total <= 3 {
                905
            } else if rank < 5 {
                860 - (rank as i32 * 10)
            } else {
                480 - (rank as i32).min(300)
            }
        }
        LineKind::PrimaryCta => {
            if total <= 2 {
                875
            } else if rank < 4 {
                760 - (rank as i32 * 15)
            } else {
                380 - (rank as i32).min(300)
            }
        }
        LineKind::Interactive => {
            if total <= 2 {
                // Unique standalone links, tabs, menuitems, nav items
                815
            } else if rank < 4 {
                // First 4 items of a repetitive feed/grid/list
                745 - (rank as i32 * 12)
            } else if rank == 4 {
                620
            } else {
                // Tail of a repetitive feed/grid decays sharply so later unique CTAs/dialogs win
                360 - (rank as i32).min(320)
            }
        }
        LineKind::TableRow => {
            let has_refs = !line.ref_indices.is_empty();
            if has_refs {
                if rank < 4 {
                    740 - (rank as i32 * 12)
                } else if rank < 8 {
                    520 - ((rank - 4) as i32 * 25)
                } else {
                    340 - (rank as i32).min(300)
                }
            } else if rank < 3 {
                540 - (rank as i32 * 20)
            } else {
                260 - (rank as i32).min(220)
            }
        }
        LineKind::Heading(level) => {
            if total <= 2 {
                match level {
                    1 => 780,
                    2 => 640,
                    3 => 520,
                    _ => 460,
                }
            } else if rank < 2 {
                560 - (rank as i32 * 40)
            } else {
                220 - (rank as i32).min(180)
            }
        }
        LineKind::Code => {
            if rank == 0 {
                540
            } else if rank == 1 {
                430
            } else {
                210 - (rank as i32).min(180)
            }
        }
        LineKind::Context => {
            if total <= 2 {
                510
            } else if rank < 2 {
                400
            } else {
                160 - (rank as i32).min(140)
            }
        }
        LineKind::Note => 350,
        LineKind::Landmark | LineKind::TableHeader => 0,
    };

    base + line.salience_hint
}

fn join_lines(lines: &[OutputLine]) -> String {
    let total_bytes: usize = lines.iter().map(|l| l.text.len() + 1).sum();
    let mut out = String::with_capacity(total_bytes);
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&l.text);
    }
    out
}
