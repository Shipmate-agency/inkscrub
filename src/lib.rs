pub mod budget;
pub mod diff;
pub mod hidden;
pub mod mcp;
pub mod parser;
pub mod pruner;
pub mod selector;

use std::time::Instant;

pub use budget::estimate_tokens;
pub use diff::{diff_html, DiffResult, DiffStats};
pub use hidden::{
    audit_hidden_email_html, audit_hidden_html, audit_hidden_html_with_mode, HiddenAuditFinding,
    HiddenAuditReport, HiddenFinding,
};
pub use mcp::McpServer;
pub use parser::{parse_html, ArenaDom};
pub use pruner::{
    distill_dom, DistillMode, DistillMode as Mode, DistillOptions, DistillResult, DistillStats,
    RefEntry,
};

/// Distill an HTML document string into an agent-ready compact affordance tree
/// with deterministic CSS selectors and hidden prompt-injection quarantine.
pub fn distill_html(html: &str, opts: &DistillOptions) -> DistillResult {
    let t0 = Instant::now();
    let dom = parse_html(html);
    let mut res = distill_dom(&dom, html.len(), opts);
    res.latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
    res
}
