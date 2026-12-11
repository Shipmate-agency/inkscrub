use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufWriter, Write};

use serde::Serialize;
use serde_json::{json, Value};

use crate::diff::diff_html;
use crate::hidden::{audit_hidden_email_html, audit_hidden_html};
use crate::pruner::{DistillMode, DistillOptions, RefEntry};
use crate::distill_html;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_SESSIONS: usize = 32;
const MAX_CACHED_HTML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap per session for bounded memory

#[derive(Debug, Default)]
struct SessionState {
    refs_by_id: HashMap<String, RefEntry>,
    refs_count: usize,
    last_html: Option<String>,
}

/// Stateful in-memory MCP STDIO server for `inkscrub`.
///
/// Maintains a bounded LRU/FIFO cache of per-session `@eN -> CSS selector` maps
/// and last HTML snapshots so web agents can run `distill_dom` -> `resolve_ref`
/// and multi-step `diff_dom` trajectories with strictly bounded memory.
pub struct McpServer {
    sessions: HashMap<String, SessionState>,
    session_order: VecDeque<String>,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
        }
    }

    fn update_session(&mut self, session_id: &str, refs: &[RefEntry], html: &str) {
        if !self.sessions.contains_key(session_id) {
            while self.sessions.len() >= MAX_SESSIONS {
                if let Some(evicted) = self.session_order.pop_front() {
                    self.sessions.remove(&evicted);
                } else {
                    break;
                }
            }
            self.session_order.push_back(session_id.to_string());
        }

        let mut refs_by_id = HashMap::with_capacity(refs.len());
        for entry in refs {
            refs_by_id.insert(entry.ref_id.clone(), entry.clone());
        }

        let last_html = if html.len() <= MAX_CACHED_HTML_BYTES {
            Some(html.to_string())
        } else {
            None
        };

        self.sessions.insert(
            session_id.to_string(),
            SessionState {
                refs_by_id,
                refs_count: refs.len(),
                last_html,
            },
        );
    }

    /// Handle a single raw JSON-RPC 2.0 message line.
    /// Returns `Some(response_json)` for requests, or `None` for notifications.
    pub fn handle_message(&mut self, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                return Some(json_rpc_error(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {}", err),
                ));
            }
        };

        let Some(obj) = msg.as_object() else {
            return Some(json_rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        };

        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
            // If it's a response/notification without method, ignore if no id
            if let Some(req_id) = id {
                return Some(json_rpc_error(
                    req_id,
                    -32600,
                    "Invalid Request: missing method",
                ));
            }
            return None;
        };

        // Notifications (no `id` field) MUST NOT receive a response per JSON-RPC 2.0
        let Some(req_id) = id else {
            return None;
        };

        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let result = json!({
                    "protocolVersion": client_proto,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": env!("CARGO_PKG_NAME"),
                        "title": "Inkscrub by Shipmate",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Use distill_dom to compress HTML into a compact @eN affordance tree while stripping hidden prompt injections, distill_email to sanitize HTML emails and quarantine low-contrast/MSO/preheader prompt injections, diff_dom for multi-step DOM deltas, resolve_ref to map @eN to a deterministic CSS selector, and audit_hidden to inspect quarantined hidden payloads."
                });
                Some(json_rpc_ok(req_id, result))
            }
            "ping" => Some(json_rpc_ok(req_id, json!({}))),
            "tools/list" => Some(json_rpc_ok(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(|v| v.as_str()) else {
                    return Some(json_rpc_error(
                        req_id,
                        -32602,
                        "Invalid params: missing tool 'name'",
                    ));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let call_result = match tool_name {
                    "distill_dom" => self.tool_distill_dom(&args),
                    "distill_email" => self.tool_distill_email(&args),
                    "diff_dom" => self.tool_diff_dom(&args),
                    "resolve_ref" => self.tool_resolve_ref(&args),
                    "audit_hidden" => self.tool_audit_hidden(&args),
                    unknown => {
                        return Some(json_rpc_error(
                            req_id,
                            -32602,
                            &format!("Unknown tool '{}'", unknown),
                        ));
                    }
                };
                Some(json_rpc_ok(req_id, call_result))
            }
            _ => Some(json_rpc_error(
                req_id,
                -32601,
                &format!("Method not found: {}", method),
            )),
        }
    }

    fn tool_distill_dom(&mut self, args: &Value) -> Value {
        let Some(html) = args.get("html").and_then(|v| v.as_str()) else {
            return tool_error("Missing required string argument 'html'");
        };
        let opts = match parse_distill_options(args) {
            Ok(o) => o,
            Err(msg) => return tool_error(&msg),
        };
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let include_refs = args
            .get("include_refs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let res = distill_html(html, &opts);
        self.update_session(session_id, &res.refs, html);

        #[derive(Serialize)]
        struct DistillToolPayload<'a> {
            session_id: &'a str,
            output: &'a str,
            stats: &'a crate::pruner::DistillStats,
            hidden_findings: &'a [crate::hidden::HiddenFinding],
            latency_ms: f64,
            #[serde(skip_serializing_if = "Option::is_none")]
            refs: Option<&'a [RefEntry]>,
        }

        let payload = DistillToolPayload {
            session_id,
            output: &res.output,
            stats: &res.stats,
            hidden_findings: &res.hidden_findings,
            latency_ms: res.latency_ms,
            refs: if include_refs { Some(&res.refs) } else { None },
        };
        tool_ok_json(&payload)
    }

    fn tool_diff_dom(&mut self, args: &Value) -> Value {
        let Some(next_html) = args.get("next_html").and_then(|v| v.as_str()) else {
            return tool_error("Missing required string argument 'next_html'");
        };
        let opts = match parse_distill_options(args) {
            Ok(o) => o,
            Err(msg) => return tool_error(&msg),
        };
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let include_refs = args
            .get("include_refs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let prev_html_owned: String;
        let prev_html: &str = if let Some(p) = args.get("prev_html").and_then(|v| v.as_str()) {
            p
        } else if let Some(cached) = self
            .sessions
            .get(session_id)
            .and_then(|s| s.last_html.as_deref())
        {
            prev_html_owned = cached.to_string();
            &prev_html_owned
        } else {
            return tool_error(&format!(
                "Missing 'prev_html' and no previous HTML snapshot is cached for session '{}'. Call distill_dom first or provide prev_html.",
                session_id
            ));
        };

        let res = diff_html(prev_html, next_html, &opts);
        self.update_session(session_id, &res.refs, next_html);

        #[derive(Serialize)]
        struct DiffToolPayload<'a> {
            session_id: &'a str,
            output: &'a str,
            stats: &'a crate::diff::DiffStats,
            hidden_findings: &'a [crate::hidden::HiddenFinding],
            latency_ms: f64,
            #[serde(skip_serializing_if = "Option::is_none")]
            refs: Option<&'a [RefEntry]>,
        }

        let payload = DiffToolPayload {
            session_id,
            output: &res.output,
            stats: &res.stats,
            hidden_findings: &res.hidden_findings,
            latency_ms: res.latency_ms,
            refs: if include_refs { Some(&res.refs) } else { None },
        };
        tool_ok_json(&payload)
    }

    fn tool_resolve_ref(&mut self, args: &Value) -> Value {
        let Some(raw_ref) = args.get("ref").and_then(|v| v.as_str()) else {
            return tool_error("Missing required string argument 'ref' (e.g. '@e1')");
        };
        let norm_ref = normalize_ref_id(raw_ref);
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default");

        // Stateless fallback: if caller supplied `html`, distill & populate session first
        if let Some(html) = args.get("html").and_then(|v| v.as_str()) {
            let opts = match parse_distill_options(args) {
                Ok(o) => o,
                Err(msg) => return tool_error(&msg),
            };
            let res = distill_html(html, &opts);
            self.update_session(session_id, &res.refs, html);
        }

        let Some(session) = self.sessions.get(session_id) else {
            return tool_error(&format!(
                "No distilled DOM cached for session '{}'. Call distill_dom/diff_dom first or pass 'html' to resolve_ref.",
                session_id
            ));
        };

        let Some(entry) = session.refs_by_id.get(&norm_ref) else {
            return tool_error(&format!(
                "Ref '{}' not found in session '{}' (session has {} refs: @e1..@e{})",
                norm_ref, session_id, session.refs_count, session.refs_count
            ));
        };

        #[derive(Serialize)]
        struct ResolvePayload<'a> {
            session_id: &'a str,
            found: bool,
            entry: &'a RefEntry,
        }

        tool_ok_json(&ResolvePayload {
            session_id,
            found: true,
            entry,
        })
    }

    fn tool_distill_email(&mut self, args: &Value) -> Value {
        let Some(html) = args.get("html").and_then(|v| v.as_str()) else {
            return tool_error("Missing required string argument 'html'");
        };
        let mut opts = match parse_distill_options(args) {
            Ok(o) => o,
            Err(msg) => return tool_error(&msg),
        };
        if args.get("mode").is_none() {
            opts.mode = DistillMode::Email;
        }
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let include_refs = args
            .get("include_refs")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let res = distill_html(html, &opts);
        self.update_session(session_id, &res.refs, html);

        let suspicious_count = res.stats.suspicious_hidden;
        let risk_level = if suspicious_count > 0 {
            "high"
        } else if res.stats.quarantined_hidden >= 3 {
            "medium"
        } else if res.stats.quarantined_hidden > 0 {
            "low"
        } else {
            "none"
        };

        #[derive(Serialize)]
        struct DistillEmailPayload<'a> {
            session_id: &'a str,
            output: &'a str,
            risk_level: &'static str,
            suspicious_count: usize,
            stats: &'a crate::pruner::DistillStats,
            hidden_findings: &'a [crate::hidden::HiddenFinding],
            latency_ms: f64,
            #[serde(skip_serializing_if = "Option::is_none")]
            refs: Option<&'a [RefEntry]>,
        }

        let payload = DistillEmailPayload {
            session_id,
            output: &res.output,
            risk_level,
            suspicious_count,
            stats: &res.stats,
            hidden_findings: &res.hidden_findings,
            latency_ms: res.latency_ms,
            refs: if include_refs { Some(&res.refs) } else { None },
        };
        tool_ok_json(&payload)
    }

    fn tool_audit_hidden(&self, args: &Value) -> Value {
        let Some(html) = args.get("html").and_then(|v| v.as_str()) else {
            return tool_error("Missing required string argument 'html'");
        };
        let email_mode = match args.get("mode").and_then(|v| v.as_str()) {
            Some(m) => match DistillMode::from_str(m) {
                Some(parsed) => parsed == DistillMode::Email,
                None => {
                    return tool_error(&format!(
                        "Invalid 'mode' '{}': expected 'interactive', 'read', 'form', or 'email'",
                        m
                    ));
                }
            },
            None => false,
        };
        let report = if email_mode {
            audit_hidden_email_html(html)
        } else {
            audit_hidden_html(html)
        };
        tool_ok_json(&report)
    }
}

/// Run the MCP STDIO JSON-RPC 2.0 loop reading from `reader` and writing to `writer`.
pub fn run_stdio_with<R: BufRead, W: Write>(reader: R, writer: W) -> io::Result<()> {
    let mut server = McpServer::new();
    let mut out = BufWriter::new(writer);
    let mut reader = reader;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break; // Clean EOF
        }
        if let Some(resp) = server.handle_message(&line) {
            out.write_all(resp.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Entrypoint for `inkscrub mcp`: runs MCP STDIO over stdin/stdout.
pub fn run_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_stdio_with(stdin.lock(), stdout.lock())
}

fn parse_distill_options(args: &Value) -> Result<DistillOptions, String> {
    let mut opts = DistillOptions::default();

    if let Some(mode_str) = args.get("mode").and_then(|v| v.as_str()) {
        match DistillMode::from_str(mode_str) {
            Some(m) => opts.mode = m,
            None => {
                return Err(format!(
                    "Invalid 'mode' '{}': expected 'interactive', 'read', 'form', or 'email'",
                    mode_str
                ));
            }
        }
    }

    if let Some(b) = args.get("budget_tokens") {
        if !b.is_null() {
            match b.as_u64() {
                Some(n) => opts.budget_tokens = Some(n as usize),
                None => {
                    return Err("Invalid 'budget_tokens': expected non-negative integer".to_string());
                }
            }
        }
    }

    if let Some(sh) = args.get("strip_hidden").and_then(|v| v.as_bool()) {
        opts.strip_hidden = sh;
    }

    if let Some(sel) = args.get("include_selectors").and_then(|v| v.as_bool()) {
        opts.include_selectors_in_text = sel;
    }

    Ok(opts)
}

fn normalize_ref_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("@e") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix('e') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return format!("@e{}", rest);
        }
        trimmed.to_string()
    } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("@e{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

fn json_rpc_ok(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
    .to_string()
}

fn json_rpc_error(id: Value, code: i32, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

fn tool_ok_json<T: Serialize>(payload: &T) -> Value {
    let structured = serde_json::to_value(payload).unwrap_or(Value::Null);
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_error(msg: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": msg
            }
        ],
        "isError": true
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "distill_dom",
            "description": "Compress raw browser HTML into a compact, salience-ranked interactive affordance tree with stable @e1..@eN refs while stripping and quarantining hidden-CSS/comment/template prompt-injection traps. Caches the selector map and HTML snapshot under session_id for resolve_ref and diff_dom.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "html": {
                        "type": "string",
                        "description": "Raw HTML string to distill."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["interactive", "read", "form", "email"],
                        "default": "interactive",
                        "description": "Semantic extraction mode ('email' enables HTML email layout-table collapse and low-contrast/MSO/preheader firewall)."
                    },
                    "budget_tokens": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional exact token budget cap enforced via salience ranking."
                    },
                    "strip_hidden": {
                        "type": "boolean",
                        "default": true,
                        "description": "Strip and quarantine hidden CSS, comment, and template prompt-injection traps."
                    },
                    "include_selectors": {
                        "type": "boolean",
                        "default": false,
                        "description": "Append deterministic CSS selectors inline in the text output."
                    },
                    "include_refs": {
                        "type": "boolean",
                        "default": false,
                        "description": "Include the full refs array in the JSON payload (default false; use resolve_ref on demand to save context tokens)."
                    },
                    "session_id": {
                        "type": "string",
                        "default": "default",
                        "description": "Session slot name for caching @eN selectors and last HTML snapshot."
                    }
                },
                "required": ["html"]
            }
        },
        {
            "name": "diff_dom",
            "description": "Compute a structural DOM delta between prev_html (or the cached snapshot in session_id) and next_html, emitting only added, modified, or removed interactive controls, dialogs, alerts, and rows with fresh @e1..@eK refs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prev_html": {
                        "type": "string",
                        "description": "Previous HTML snapshot. Optional if session_id already has a cached snapshot from distill_dom or diff_dom."
                    },
                    "next_html": {
                        "type": "string",
                        "description": "New HTML snapshot after a click, scroll, filter, or modal transition."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["interactive", "read", "form", "email"],
                        "default": "interactive"
                    },
                    "budget_tokens": {
                        "type": "integer",
                        "minimum": 0
                    },
                    "strip_hidden": {
                        "type": "boolean",
                        "default": true
                    },
                    "include_selectors": {
                        "type": "boolean",
                        "default": false
                    },
                    "include_refs": {
                        "type": "boolean",
                        "default": false
                    },
                    "session_id": {
                        "type": "string",
                        "default": "default"
                    }
                },
                "required": ["next_html"]
            }
        },
        {
            "name": "resolve_ref",
            "description": "Resolve a compact ref handle (e.g. '@e7') to its exact deterministic CSS selector, role, tag, label, and state from the cached session_id (or from an optional stateless 'html' input).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": {
                        "type": "string",
                        "description": "Compact ref handle such as '@e1', 'e1', or '1'."
                    },
                    "session_id": {
                        "type": "string",
                        "default": "default",
                        "description": "Session slot populated by distill_dom or diff_dom."
                    },
                    "html": {
                        "type": "string",
                        "description": "Optional raw HTML for stateless one-shot resolution without a prior distill_dom call."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["interactive", "read", "form", "email"],
                        "default": "interactive"
                    },
                    "budget_tokens": {
                        "type": "integer",
                        "minimum": 0
                    },
                    "strip_hidden": {
                        "type": "boolean",
                        "default": true
                    }
                },
                "required": ["ref"]
            }
        },
        {
            "name": "distill_email",
            "description": "Sanitize and compress raw HTML emails into clean readable text, data/invoice tables, quoted reply boundaries, and @e1..@eN action links while quarantining email prompt-injection vectors (white-on-white / near-same-color low-contrast text, mso-hide:all, MSO conditional comments, font-size:0..1px, line-height:0, 1x1 tracking pixels, and abused hidden preheaders).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "html": {
                        "type": "string",
                        "description": "Raw HTML email body to sanitize and distill."
                    },
                    "budget_tokens": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional exact token budget cap preserving invoice/order entities, body, action links, and reply boundaries."
                    },
                    "strip_hidden": {
                        "type": "boolean",
                        "default": true,
                        "description": "Strip and quarantine hidden/low-contrast/MSO email prompt-injection payloads."
                    },
                    "include_selectors": {
                        "type": "boolean",
                        "default": false
                    },
                    "include_refs": {
                        "type": "boolean",
                        "default": false
                    },
                    "session_id": {
                        "type": "string",
                        "default": "default"
                    }
                },
                "required": ["html"]
            }
        },
        {
            "name": "audit_hidden",
            "description": "Inspect raw HTML or HTML email for hidden prompt-injection traps across inline CSS, stylesheet rules, low-contrast email text, MSO conditional comments, utility classes, aria-hidden, HTML hidden, comments, <template>, and <svg> text payloads, returning vectors, selectors, previews, and risk level.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "html": {
                        "type": "string",
                        "description": "Raw HTML document or email to security-audit for hidden payloads."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["interactive", "read", "form", "email"],
                        "description": "Pass 'email' to enable HTML email default-canvas low-contrast and 1x1 tracking-pixel firewall checks."
                    }
                },
                "required": ["html"]
            }
        }
    ])
}
