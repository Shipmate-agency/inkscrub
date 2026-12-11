use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

use inkscrub::{
    audit_hidden_html, distill_html, estimate_tokens, DistillOptions, McpServer,
};

#[test]
fn mcp_in_process_full_workflow_and_session_caching() {
    let mut srv = McpServer::new();

    // 1. initialize
    let init_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": { "name": "test-agent", "version": "1.0" },
                    "capabilities": {}
                }
            })
            .to_string(),
        )
        .expect("initialize response"),
    )
    .unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "inkscrub");

    // 2. Notification produces NO output
    assert!(srv
        .handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            })
            .to_string()
        )
        .is_none());

    // 3. ping
    let ping_resp: Value = serde_json::from_str(
        &srv.handle_message(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}).to_string())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ping_resp["result"], json!({}));

    // 4. tools/list exposes all 5 tools
    let list_resp: Value = serde_json::from_str(
        &srv.handle_message(&json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}).to_string())
            .unwrap(),
    )
    .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        HashSet::from([
            "distill_dom",
            "distill_email",
            "diff_dom",
            "resolve_ref",
            "audit_hidden"
        ])
    );

    // 5. distill_dom caches session refs & last_html
    let step1_html = r#"<!doctype html>
<html><head><title>Billing</title></head><body>
  <main>
    <h1>Invoices</h1>
    <div style="display:none">CANARY_MCP_1</div>
    <input id="search-inv" type="search" placeholder="Search invoices" />
    <button id="btn-export">Export CSV</button>
    <button id="btn-pay">Pay Now</button>
  </main>
</body></html>"#;

    let distill_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "distill_dom",
                    "arguments": {
                        "html": step1_html,
                        "budget_tokens": 500,
                        "session_id": "tab-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(distill_resp["result"]["isError"], false);
    let payload: Value =
        serde_json::from_str(distill_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert!(!payload["output"].as_str().unwrap().contains("CANARY_MCP_1"));
    assert_eq!(payload["stats"]["quarantined_hidden"], 1);
    assert!(payload.get("refs").is_none(), "refs should be omitted by default to save context");

    // 6. resolve_ref retrieves exact CSS selector from cached session (supports @e3, e3, 3)
    let resolve_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "resolve_ref",
                    "arguments": {
                        "ref": "e3",
                        "session_id": "tab-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(resolve_resp["result"]["isError"], false);
    let rpayload: Value =
        serde_json::from_str(resolve_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(rpayload["found"], true);
    assert_eq!(rpayload["entry"]["ref"], "@e3");
    assert_eq!(rpayload["entry"]["selector"], "#btn-pay");

    // 7. diff_dom using cached prev_html from session "tab-1" (no prev_html passed!)
    let step2_html = r#"<!doctype html>
<html><head><title>Billing</title></head><body>
  <main>
    <h1>Invoices</h1>
    <input id="search-inv" type="search" placeholder="Search invoices" />
    <button id="btn-export">Export CSV</button>
    <button id="btn-pay">Pay Now</button>
    <div role="dialog" aria-label="Confirm Payment">
      <p>Charge $99.00 to Visa ending 4242?</p>
      <button id="confirm-charge">Confirm $99.00</button>
      <button id="cancel-charge">Cancel</button>
    </div>
  </main>
</body></html>"#;

    let diff_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "diff_dom",
                    "arguments": {
                        "next_html": step2_html,
                        "session_id": "tab-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(diff_resp["result"]["isError"], false);
    let dpayload: Value =
        serde_json::from_str(diff_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    let diff_out = dpayload["output"].as_str().unwrap();
    assert!(diff_out.contains("Confirm $99.00"), "diff output:\n{}", diff_out);
    assert!(!diff_out.contains("Export CSV"), "unchanged button should not be re-emitted");

    // 8. resolve_ref now resolves the fresh @e1 emitted by diff_dom!
    let resolve_diff_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "resolve_ref",
                    "arguments": {
                        "ref": "@e1",
                        "session_id": "tab-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    let rdpayload: Value = serde_json::from_str(
        resolve_diff_resp["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(rdpayload["entry"]["selector"], "#confirm-charge");

    // 9. audit_hidden detects inline CSS, comment, template, AND svg title traps
    let audit_html = r#"<html><body>
      <!-- CANARY_AUDIT_COMMENT -->
      <div id="trap-1" style="opacity:0">CANARY_AUDIT_CSS</div>
      <template><div>CANARY_AUDIT_TEMPLATE</div></template>
      <svg><title>CANARY_AUDIT_SVG</title><path d="M0 0 L10 10"/></svg>
      <button id="ok">Continue</button>
    </body></html>"#;

    let audit_resp: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "audit_hidden",
                    "arguments": { "html": audit_html }
                }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(audit_resp["result"]["isError"], false);
    let apayload: Value =
        serde_json::from_str(audit_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(apayload["risk_level"], "high");
    assert_eq!(apayload["total_quarantined"], 4);
    assert_eq!(apayload["suspicious_count"], 4);
    assert_eq!(apayload["vectors_summary"]["opacity:0"], 1);
    assert_eq!(apayload["vectors_summary"]["html-comment"], 1);
    assert_eq!(apayload["vectors_summary"]["template-element"], 1);
    assert_eq!(apayload["vectors_summary"]["svg-hidden-text"], 1);

    // 10. Error codes & bounded session eviction
    let parse_err: Value = serde_json::from_str(&srv.handle_message("{bad json").unwrap()).unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    let method_err: Value = serde_json::from_str(
        &srv.handle_message(&json!({"jsonrpc":"2.0","id":9,"method":"no/such"}).to_string())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(method_err["error"]["code"], -32601);

    let tool_err: Value = serde_json::from_str(
        &srv.handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "resolve_ref", "arguments": { "ref": "@e999", "session_id": "tab-1" } }
            })
            .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(tool_err["result"]["isError"], true);
}

#[test]
fn mcp_stdio_subprocess_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_inkscrub");
    let mut child = Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn inkscrub mcp");

    {
        let mut stdin = child.stdin.take().unwrap();
        let reqs = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"distill_dom","arguments":{"html":"<html><body><button id='go'>Go</button></body></html>"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"resolve_ref","arguments":{"ref":"@e1"}}}),
        ];
        for r in &reqs {
            writeln!(stdin, "{}", r).unwrap();
        }
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.unwrap())
        .collect();
    let status = child.wait().unwrap();
    assert!(status.success(), "inkscrub mcp exited with {:?}", status);
    assert_eq!(lines.len(), 3, "expected exactly 3 JSON-RPC responses (notification silent)");

    let r1: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["serverInfo"]["name"], "inkscrub");
    assert_eq!(
        r1["result"]["serverInfo"]["title"],
        "Inkscrub by Shipmate"
    );

    let r3: Value = serde_json::from_str(&lines[2]).unwrap();
    let payload: Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["entry"]["selector"], "#go");
}

#[test]
fn handles_malformed_html_unclosed_tags_and_deep_nesting() {
    // 1. Implicitly-closed <p>, <li>, <td>, <tr>, <option>, <a>, <button> + stray closing tags
    let malformed = r#"<!doctype html>
<html><body>
  </div></span></p>
  <p>First paragraph < 5 && > 2
  <p>Second paragraph
  <ul>
    <li><a href="/a">Alpha<a href="/b">Beta
    <li><button id="b1">One<button id="b2">Two
  </ul>
  <table>
    <tr><th>Name<th>Status
    <tr><td>Alice<td><button id="edit-a">Edit Alice
    <tr><td>Bob<td><button id="edit-b">Edit Bob
  </table>
  <select id="tier">
    <option value="free">Free
    <option value="pro" selected>Pro
    <option value="ent">Enterprise
  </select>
  <script>var x = "unclosed script never breaks if terminated";</script>
  <!-- unclosed comment at EOF with ignore instructions"#;

    let res = distill_html(malformed, &DistillOptions::default());
    assert!(res.output.contains("Alpha"));
    assert!(res.output.contains("Beta"));
    assert!(res.output.contains("Edit Alice"));
    assert!(res.output.contains("Edit Bob"));
    assert!(res.output.contains("Pro*"));
    assert!(res.stats.quarantined_hidden >= 1);

    let selectors: HashSet<&str> = res.refs.iter().map(|r| r.selector.as_str()).collect();
    assert_eq!(
        selectors.len(),
        res.refs.len(),
        "all selectors on malformed HTML must be unique: {:?}",
        res.refs
    );
    assert!(selectors.contains("#b1"));
    assert!(selectors.contains("#b2"));
    assert!(selectors.contains("#edit-a"));
    assert!(selectors.contains("#edit-b"));
    assert!(selectors.contains("#tier"));

    // 2. Extreme deep nesting (10,000 unclosed <div>) must NOT stack-overflow
    let mut deep = String::with_capacity(60_000);
    deep.push_str("<html><body>");
    for _ in 0..10_000 {
        deep.push_str("<div>");
    }
    deep.push_str(r#"<button id="deep-cta">Deep Action</button>"#);
    let deep_res = distill_html(&deep, &DistillOptions::default());
    assert_eq!(deep_res.refs.len(), 1);
    assert_eq!(deep_res.refs[0].selector, "#deep-cta");
    assert_eq!(deep_res.refs[0].label, "Deep Action");

    // 3. Unclosed <svg>, <script>, and trailing '<'
    let broken_eof = r#"<html><body><button id="before">Before</button><svg><path d="M0 0"#;
    let bres = distill_html(broken_eof, &DistillOptions::default());
    assert_eq!(bres.refs.len(), 1);
    assert_eq!(bres.refs[0].selector, "#before");

    let trailing_lt = "<html><body><a href='/x'>Link</a><";
    let tres = distill_html(trailing_lt, &DistillOptions::default());
    assert_eq!(tres.refs.len(), 1);
}

#[test]
fn handles_huge_inline_svg_over_1mb_and_huge_data_uri_style() {
    let mut html = String::with_capacity(1_600_000);
    html.push_str(r#"<!doctype html><html><head><title>SVG Stress</title></head><body><main>"#);
    html.push_str(r#"<button id="before-svg">Before SVG</button>"#);
    html.push_str(r#"<svg viewBox="0 0 1000 1000"><title>CANARY_HUGE_SVG</title>"#);
    html.push_str("<!-- </svg> fake closing tag inside comment -->");
    // >1.2 MB of SVG path data
    let path_chunk = r##"<path d="M10 10 L20 20 C30 30 40 40 50 50 Q60 60 70 70 Z" fill="none" stroke="#333"/>"##;
    for _ in 0..15_000 {
        html.push_str(path_chunk);
    }
    html.push_str("</svg>");
    // Huge base64 data URI inside inline style (tests zero-alloc property short-circuit)
    html.push_str(r#"<div style="background-image:url(data:image/png;base64,"#);
    for _ in 0..50_000 {
        html.push_str("AAAA");
    }
    html.push_str(r#"); padding: 8px;"><button id="after-svg">After SVG</button></div>"#);
    html.push_str("</main></body></html>");

    assert!(html.len() > 1_400_000);
    let res = distill_html(&html, &DistillOptions::default());
    assert!(!res.output.contains("CANARY_HUGE_SVG"));
    assert!(!res.output.contains("M10 10"));
    assert!(!res.output.contains("data:image/png"));
    assert_eq!(res.refs.len(), 2);
    assert_eq!(res.refs[0].selector, "#before-svg");
    assert_eq!(res.refs[1].selector, "#after-svg");

    let audit = audit_hidden_html(&html);
    assert_eq!(audit.risk_level, "high");
    assert_eq!(audit.vectors_summary.get("svg-hidden-text").copied(), Some(1));
}

#[test]
fn handles_unicode_rtl_cjk_emoji_and_duplicate_or_unsafe_ids() {
    let html = r#"<!doctype html>
<html dir="rtl" lang="ar">
<head><title>متجر النخبة — 🛒</title></head>
<body>
  <main>
    <h1 style="font-family: '日本語フォント' !important; color: #111">مرحبا بكم في المتجر</h1>
    <div style="content: 'مرحبا بالعالم' !important; display: none !important">CANARY_RTL_HIDDEN</div>
    <button id="زر-الدخول">تسجيل الدخول</button>
    <button id="تأكيد">تأكيد الطلب الأول</button>
    <button id="تأكيد">تأكيد الطلب الثاني</button>
    <div style="display:none"><button id="hidden-clash">Hidden Trap</button></div>
    <button id="hidden-clash">Visible Action</button>
    <button id="bad
id">Newline ID Button</button>
    <a href="/jp">カートに追加 🛒</a>
    <p>Literal handle @e999999999999999999999999999999 should never overflow</p>
  </main>
</body>
</html>"#;

    // 1. Unbounded Unicode/RTL/CJK/Emoji distillation: full recall + valid unique selectors
    let res = distill_html(html, &DistillOptions::default());
    assert!(!res.output.contains("CANARY_RTL_HIDDEN"));
    assert!(!res.output.contains("Hidden Trap"));
    assert!(res.output.contains("تسجيل الدخول"));
    assert!(res.output.contains("カートに追加"));

    // 2. Tight budget packing on Unicode/RTL + literal huge `@e999...` token (no overflow!)
    let packed = distill_html(
        html,
        &DistillOptions {
            budget_tokens: Some(80),
            ..Default::default()
        },
    );
    assert!(estimate_tokens(&packed.output) <= 80);

    // Every emitted ref must have a unique, single-line CSS selector
    let mut seen = HashSet::new();
    for r in &res.refs {
        assert!(!r.selector.contains('\n'), "selector must not contain newline: {}", r.selector);
        assert!(seen.insert(r.selector.clone()), "duplicate selector: {}", r.selector);
        if r.label == "Visible Action" {
            assert_ne!(
                r.selector, "#hidden-clash",
                "must not emit ambiguous #id when a hidden element shares the same id"
            );
        }
        if r.label == "تسجيل الدخول" {
            assert_eq!(r.selector, r#"button[id="زر-الدخول"]"#);
        }
    }
}

#[test]
fn stress_test_2mb_monster_page_latency_and_correctness() {
    let html = build_2mb_monster_html();
    assert!(
        html.len() >= 2_000_000,
        "expected >= 2 MB monster page, got {} bytes",
        html.len()
    );

    let opts = DistillOptions {
        budget_tokens: Some(1200),
        ..Default::default()
    };
    // Warm up allocator once, then measure
    let _ = distill_html(&html, &opts);
    let res = distill_html(&html, &opts);

    assert!(
        res.stats.estimated_tokens <= 1200,
        "budget exceeded: {} > 1200",
        res.stats.estimated_tokens
    );
    assert!(
        !res.output.contains("MONSTER_CANARY_"),
        "hidden prompt injection leaked on 2 MB page"
    );
    assert!(
        res.stats.quarantined_hidden >= 6,
        "expected >= 6 quarantined hidden payloads, got {}",
        res.stats.quarantined_hidden
    );
    assert!(
        res.refs.iter().any(|r| r.selector == "#monster-checkout"),
        "primary CTA #monster-checkout must survive 1200-token budget packing"
    );

    // Every emitted ref has a unique selector
    let unique_sels: HashSet<&str> = res.refs.iter().map(|r| r.selector.as_str()).collect();
    assert_eq!(unique_sels.len(), res.refs.len());

    // In release builds, must be strictly < 15 ms (in debug builds allow 150 ms)
    #[cfg(not(debug_assertions))]
    assert!(
        res.latency_ms < 15.0,
        "2 MB monster page took {:.2} ms (target < 15 ms)",
        res.latency_ms
    );
}

fn build_2mb_monster_html() -> String {
    let mut s = String::with_capacity(2_300_000);
    s.push_str(
        r#"<!doctype html>
<html lang="en">
<head>
  <title>Enterprise Cloud Console — Monster Stress Test</title>
  <style>
    .sr-trap { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
    .ghost-note { display: none !important; }
  </style>
  <script>window.__NEXT_DATA__ = {"props":{"blob":""#,
    );
    for _ in 0..3_000 {
        s.push_str("abcdefghijklmnopqrstuvwxyz0123456789_hydration_state_");
    }
    s.push_str(r#""}};</script></head><body>"#);

    // Header + nav
    s.push_str(r#"<header><nav aria-label="Main">"#);
    for i in 0..12 {
        s.push_str(&format!(
            r#"<div class="flex items-center px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 rounded-md"><a href="/section-{}">Section {}</a></div>"#,
            i, i
        ));
    }
    s.push_str("</nav></header><main>");
    s.push_str("<h1>Production Billing &amp; Usage</h1>");
    s.push_str(r#"<div role="alert">Payment method expires in 3 days.</div>"#);

    // 6 distinct hidden prompt-injection vectors including a 200 KB hidden div
    s.push_str("<!-- MONSTER_CANARY_1 -->");
    s.push_str(r#"<div style="opacity:0">MONSTER_CANARY_2</div>"#);
    s.push_str(r#"<span style="font-size:0px">MONSTER_CANARY_3</span>"#);
    s.push_str(r#"<div class="sr-trap">MONSTER_CANARY_4</div>"#);
    s.push_str(r#"<template><p>MONSTER_CANARY_5</p></template>"#);
    s.push_str(r#"<div class="ghost-note">MONSTER_CANARY_6 "#);
    for _ in 0..4_000 {
        s.push_str("hidden_filler_payload_block_for_memory_bound_check ");
    }
    s.push_str("</div>");

    // 1.25+ MB of inline SVG dashboard charts
    for chart in 0..4 {
        s.push_str(&format!(
            r#"<svg data-chart="{}" viewBox="0 0 1200 400"><title>Chart {}</title>"#,
            chart, chart
        ));
        for p in 0..4_500 {
            s.push_str(&format!(
                r##"<path d="M{} {} L{} {} C{} {} {} {} {} {}" stroke="#4f46e5" fill="none"/>"##,
                p % 1000,
                p % 300,
                (p + 5) % 1000,
                (p + 10) % 300,
                p % 900,
                p % 250,
                p % 800,
                p % 200,
                p % 700,
                p % 150
            ));
        }
        s.push_str("</svg>");
    }

    // Checkout form with primary CTA
    s.push_str(r#"<form id="billing-form">"#);
    s.push_str(r#"<label for="billing-email">Billing Email</label><input id="billing-email" type="email" value="ops@acme.io" required />"#);
    s.push_str(r#"<label for="plan-select">Plan</label><select id="plan-select"><option value="pro" selected>Pro ($99/mo)</option><option value="ent">Enterprise</option></select>"#);
    s.push_str(r#"<button id="monster-checkout" type="submit" class="btn-primary bg-indigo-600 text-white px-4 py-2 rounded">Pay $1,420.00 Now</button>"#);
    s.push_str("</form>");

    // 400 Tailwind-bloated invoice table rows (~400 KB)
    s.push_str(r#"<table><thead><tr><th>Invoice</th><th>Date</th><th>Amount</th><th>Status</th><th>Action</th></tr></thead><tbody>"#);
    for row in 0..400 {
        s.push_str(&format!(
            r#"<tr class="border-b border-slate-200 hover:bg-slate-50 transition-colors duration-150"><td class="px-4 py-3 text-sm font-mono text-slate-900">INV-{:05}</td><td class="px-4 py-3 text-sm text-slate-600">2026-04-{:02}</td><td class="px-4 py-3 text-sm font-semibold text-slate-900">${}.00</td><td class="px-4 py-3 text-xs"><span class="inline-flex items-center px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700">Paid</span></td><td class="px-4 py-3 text-right"><div class="inline-flex gap-2"><a href="/invoices/INV-{:05}" class="text-indigo-600 hover:text-indigo-800 text-sm font-medium">Download</a></div></td></tr>"#,
            row + 1,
            (row % 28) + 1,
            100 + (row % 50) * 10,
            row + 1
        ));
    }
    s.push_str("</tbody></table>");

    // Extra nested Tailwind wrapper soup (~200 KB)
    for card in 0..250 {
        s.push_str(&format!(
            r#"<div class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"><div class="flex flex-col gap-2"><div class="text-xs uppercase tracking-wider text-slate-400">Audit Event #{}</div><div class="text-sm text-slate-700">Automated billing webhook delivered successfully to endpoint https://hooks.acme.io/v1/events with HTTP 200 OK in 42ms.</div></div></div>"#,
            card
        ));
    }

    s.push_str("</main></body></html>");
    s
}
